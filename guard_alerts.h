#pragma once
#include "guard.h"
#include <map>

namespace alerts {
constexpr UINT64 period=300000;
inline bool due(bool enabled,bool ready,bool visible,bool busy,UINT64 now,UINT64 next){
    return enabled&&ready&&!visible&&!busy&&next&&now>=next;
}
inline const wchar_t* routeProblem(const Net& n){
    if(n.conflict)return L"双栈路由冲突";
    if(!n.pid)return L"代理核心已退出";
    if(!n.luid)return L"虚拟网卡已断开";
    if(!n.v4&&!n.v6)return L"双栈路由未就绪";
    if(!n.v4)return L"IPv4 路由异常";
    if(!n.v6)return L"IPv6 路由异常";
    return L"正在核对保护规则";
}
constexpr const wchar_t* appNames[]={L"Claude",L"ChatGPT",L"Codex"};
struct Sample{
    unsigned running=0,direct4=0,direct6=0;
    bool complete=false;
    unsigned risk()const{return direct4|direct6;}
};
struct Address{
    std::array<BYTE,16> bytes={};
    bool v6;
    Address(const void* p,bool ipv6):v6(ipv6){memcpy(bytes.data(),p,ipv6?16:4);}
    bool operator==(const Address& x)const{return v6==x.v6&&bytes==x.bytes;}
    bool internet()const{
        const auto& a=bytes;
        if(v6)return (a[0]&0xe0)==0x20&&!(a[0]==0x20&&a[1]==1&&a[2]==0xd&&a[3]==0xb8);
        if(!a[0]||a[0]==10||a[0]==127||a[0]>=224||(a[0]==169&&a[1]==254)||
           (a[0]==100&&(a[1]&192)==64)||(a[0]==172&&(a[1]&240)==16)||
           (a[0]==192&&a[1]==168)||(a[0]==198&&(a[1]==18||a[1]==19)))return false;
        if((a[0]==192&&a[1]==0&&(a[2]==0||a[2]==2))||
           (a[0]==198&&a[1]==51&&a[2]==100)||(a[0]==203&&a[1]==0&&a[2]==113))return false;
        return true;
    }
};
using Sources=std::vector<Address>;
inline bool sources(Sources& result){
    PMIB_UNICASTIPADDRESS_TABLE table=nullptr;
    if(GetUnicastIpAddressTable(AF_UNSPEC,&table)!=NO_ERROR)return false;
    std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE,decltype(&FreeMibTable)> hold(table,FreeMibTable);
    for(ULONG i=0;i<table->NumEntries;i++){
        auto& a=table->Table[i];
        if(a.DadState!=IpDadStatePreferred&&a.DadState!=IpDadStateDeprecated)continue;
        if(a.InterfaceLuid.Info.IfType!=IF_TYPE_ETHERNET_CSMACD&&a.InterfaceLuid.Info.IfType!=IF_TYPE_IEEE80211)continue;
        MIB_IF_ROW2 row={};row.InterfaceLuid=a.InterfaceLuid;
        if(GetIfEntry2(&row)!=NO_ERROR)return false;
        if(row.OperStatus!=IfOperStatusUp||!row.InterfaceAndOperStatusFlags.HardwareInterface)continue;
        if(a.Address.si_family==AF_INET)result.emplace_back(&a.Address.Ipv4.sin_addr,false);
        if(a.Address.si_family==AF_INET6)result.emplace_back(&a.Address.Ipv6.sin6_addr,true);
    }
    return !result.empty();
}
inline bool possibleDirect(const Sources& from,DWORD state,const Address& local,const Address& remote){
    return state==MIB_TCP_STATE_ESTAB&&local.v6==remote.v6&&remote.internet()&&
        std::find(from.begin(),from.end(),local)!=from.end()&&std::find(from.begin(),from.end(),remote)==from.end();
}
using Owners=std::map<DWORD,unsigned>;
inline bool rows(bool v6,const Owners& apps,const Sources& src,unsigned& hits){
    std::vector<BYTE> buffer(65536);
    for(int i=0;i<3;++i){
        DWORD size=DWORD(buffer.size());
        auto rc=GetExtendedTcpTable(buffer.data(),&size,FALSE,v6?AF_INET6:AF_INET,TCP_TABLE_OWNER_PID_CONNECTIONS,0);
        if(rc==ERROR_INSUFFICIENT_BUFFER&&size<=32*1024*1024){buffer.resize(size);continue;}
        if(rc)return false;
        if(v6){
            auto t=reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(buffer.data());
            for(DWORD j=0;j<t->dwNumEntries;++j){
                auto& r=t->table[j];auto p=apps.find(r.dwOwningPid);
                if(p!=apps.end()&&possibleDirect(src,r.dwState,{r.ucLocalAddr,true},{r.ucRemoteAddr,true}))hits|=p->second;
            }
        }else{
            auto t=reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buffer.data());
            for(DWORD j=0;j<t->dwNumEntries;++j){
                auto& r=t->table[j];auto p=apps.find(r.dwOwningPid);
                if(p!=apps.end()&&possibleDirect(src,r.dwState,{&r.dwLocalAddr,false},{&r.dwRemoteAddr,false}))hits|=p->second;
            }
        }
        return true;
    }
    return false;
}
inline Sample scan(){
    Sample s;Owners apps;
    Handle processes(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    PROCESSENTRY32W entry={};entry.dwSize=sizeof(entry);
    if(processes.h==INVALID_HANDLE_VALUE||!Process32FirstW(processes.h,&entry))return s;
    const wchar_t* names[]={L"Claude.exe",L"ChatGPT.exe",L"codex.exe"};
    do{
        for(unsigned i=0;i<3;i++)if(!_wcsicmp(entry.szExeFile,names[i])){
            apps[entry.th32ProcessID]=1u<<i;s.running|=1u<<i;
        }
    }while(Process32NextW(processes.h,&entry));
    if(GetLastError()!=ERROR_NO_MORE_FILES)return s;
    if(apps.empty()){s.complete=true;return s;}
    Sources physical;
    if(!sources(physical))return s;
    bool four=rows(false,apps,physical,s.direct4);
    bool six=rows(true,apps,physical,s.direct6);
    s.complete=four&&six;
    return s;
}
enum class Change { None,Address,Region,Local,Missing,Recovered };
struct ExitWatch{
    wstring address;
    std::string country;
    unsigned failures=0;
    bool local=false;
    Change observe(const wstring& ip,const std::string& code,const wstring& physical){
        if(ip.empty()){
            local=false;
            if(failures<3)++failures;
            return failures==2?Change::Missing:Change::None;
        }
        bool match=!physical.empty()&&ip==physical;
        auto event=Change::None;
        if(match&&!local)event=Change::Local;
        else if(!country.empty()&&!code.empty()&&country!=code)event=Change::Region;
        else if(!address.empty()&&address!=ip)event=Change::Address;
        else if(failures>=2||(!match&&local))event=Change::Recovered;
        if(address!=ip||!code.empty())country=code;
        address=ip;local=match;failures=0;
        return event;
    }
};
inline bool tests(){
    BYTE lan[]={192,168,2,3},wan[]={1,1,1,1},loop[]={127,0,0,1},tun[]={28,0,0,1};
    BYTE ip6[16]={0x24,0x00,0x12,0x34},pub6[16]={0x26,6,0x47},ula[16]={0xfd};
    Sources physical={{lan,false},{ip6,true}};
    auto tcp=[&](Address a,Address b,DWORD state=MIB_TCP_STATE_ESTAB){return possibleDirect(physical,state,a,b);};
    if(!tcp({lan,false},{wan,false})||!tcp({ip6,true},{pub6,true})||tcp({ip6,true},{ula,true})||
       tcp({lan,false},{loop,false})||tcp({tun,false},{wan,false})||tcp({lan,false},{wan,false},MIB_TCP_STATE_CLOSE_WAIT))return false;
    ExitWatch w;
    return w.observe(L"a","SG",L"x")==Change::None&&w.observe(L"a","SG",L"x")==Change::None&&
        w.observe(L"b","SG",L"x")==Change::Address&&w.observe(L"c","KR",L"x")==Change::Region&&
        w.observe(L"","",L"x")==Change::None&&w.observe(L"","",L"x")==Change::Missing&&
        w.observe(L"","",L"x")==Change::None&&w.observe(L"c","KR",L"x")==Change::Recovered&&
        w.observe(L"x","KR",L"x")==Change::Local&&w.observe(L"x","KR",L"x")==Change::None&&
        w.observe(L"","",L"x")==Change::None&&!w.local&&
        w.observe(L"x","",L"x")==Change::Local&&w.observe(L"x","SG",L"y")==Change::Region&&
        !due(true,false,false,false,period,period)&&!due(true,true,true,false,period,period)&&
        !due(false,true,false,false,period,period)&&!due(true,true,false,true,period,period)&&
        !due(true,true,false,false,period-1,period)&&due(true,true,false,false,period,period);
}
}
