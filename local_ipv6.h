#pragma once
#include "guard.h"
#include "exit_ip.h"

namespace native6 {
enum Status {NoAdapter,NoIP,HasIP,Online,Unreachable,Missing,Stale,Skipped};
struct Result{
    Status state=NoAdapter;
    wstring time;
    wstring method;
    const wchar_t* label()const{
        switch(state){
        case NoAdapter:return L"网卡未连接";
        case NoIP:return L"无公网地址";
        case HasIP:return L"有地址，未探测";
        case Online:return L"成功";
        case Unreachable:return L"失败";
        case Missing:return L"等待采样";
        case Stale:return L"采样已过期";
        case Skipped:return L"未探测";
        }
        return L"未知";
    }
    bool showCaution(Mode mode)const{
        return state==Unreachable&&(mode==Mode::On||mode==Mode::Trial);
    }
};
struct Addresses {
    wstring v4,v6,name;
    bool operator==(const Addresses& a)const{return v4==a.v4&&v6==a.v6&&name==a.name;}
};
inline Addresses addresses(){
    ULONG size=16384;
    std::vector<BYTE> data(size);
    Addresses selected;int best=-1;
    for(int i=0;i<3;++i){
        auto first=reinterpret_cast<PIP_ADAPTER_ADDRESSES>(data.data());
        auto rc=GetAdaptersAddresses(AF_UNSPEC,GAA_FLAG_INCLUDE_GATEWAYS|GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST|GAA_FLAG_SKIP_DNS_SERVER,
            nullptr,first,&size);
        if(rc==ERROR_BUFFER_OVERFLOW){data.resize(size);continue;}
        if(rc)return {};
        for(auto a=first;a;a=a->Next){
            if(a->OperStatus!=IfOperStatusUp||(a->IfType!=IF_TYPE_IEEE80211&&a->IfType!=IF_TYPE_ETHERNET_CSMACD))continue;
            MIB_IF_ROW2 row={};row.InterfaceLuid=a->Luid;
            if(GetIfEntry2(&row)!=NO_ERROR||!row.InterfaceAndOperStatusFlags.HardwareInterface)continue;
            Addresses candidate;candidate.name=a->IfType==IF_TYPE_IEEE80211?L"Wi-Fi":L"以太网";
            for(auto p=a->FirstUnicastAddress;p;p=p->Next){
                if(p->DadState!=IpDadStatePreferred||!p->Address.lpSockaddr)continue;
                auto sa=p->Address.lpSockaddr;
                if(sa->sa_family==AF_INET){
                    auto& ip=reinterpret_cast<SOCKADDR_IN*>(sa)->sin_addr;
                    wchar_t buf[INET_ADDRSTRLEN]={};
                    if((ntohl(ip.s_addr)>>16)!=0xa9fe&&candidate.v4.empty()&&InetNtopW(AF_INET,&ip,buf,INET_ADDRSTRLEN))
                        candidate.v4=buf;
                }else if(sa->sa_family==AF_INET6){
                    auto& ip=reinterpret_cast<SOCKADDR_IN6*>(sa)->sin6_addr;
                    if((ip.u.Byte[0]&0xe0)!=0x20)continue;
                    if(candidate.v6.empty()||p->SuffixOrigin==IpSuffixOriginRandom)
                        candidate.v6=egress::compact(ip);
                }
            }
            int score=(a->FirstGatewayAddress?4:0)+(!candidate.v4.empty()?2:0)+(!candidate.v6.empty()?1:0);
            if(score>best){best=score;selected=candidate;}
        }
        break;
    }
    return selected;
}
// Only read a local file. Never invoke the probe or send its samples to a server.
inline std::string tail(const wstring& path){
    if(path.size()<4||path[1]!=L':'||path[2]!=L'\\'||path.find(L':',2)!=wstring::npos)return {};
    if(GetDriveTypeW(path.substr(0,3).c_str())!=DRIVE_FIXED)return {};
    Handle h(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
    LARGE_INTEGER n={};
    if(h.h==INVALID_HANDLE_VALUE||!GetFileSizeEx(h.h,&n)||n.QuadPart<=0)return {};
    if(n.QuadPart>4096){n.QuadPart-=4096;if(!SetFilePointerEx(h.h,n,nullptr,FILE_BEGIN))return {};}
    char block[4096];DWORD count=0;
    if(!ReadFile(h.h,block,sizeof(block),&count,nullptr)||!count)return {};
    std::string line(block,count);
    auto end=line.find_last_not_of("\r\n ");
    if(end==std::string::npos)return {};
    line.resize(end+1);
    auto start=line.rfind('\n');if(start!=std::string::npos)line.erase(0,start+1);
    if(line.compare(0,3,"\xef\xbb\xbf")==0)line.erase(0,3);
    return line;
}
inline Result parse(const std::string& s,ULONGLONG now){
    Result r{Missing};SYSTEMTIME t={},utc={};FILETIME f={};
    if(s.size()<23||s[20]!=']'||s[21]!=' '||
        sscanf_s(s.c_str(),"[%4hu-%2hu-%2hu %2hu:%2hu:%2hu]",&t.wYear,&t.wMonth,&t.wDay,&t.wHour,&t.wMinute,&t.wSecond)!=6||
        !TzSpecificLocalTimeToSystemTime(nullptr,&t,&utc)||!SystemTimeToFileTime(&utc,&f))return r;
    ULARGE_INTEGER stamp={};stamp.LowPart=f.dwLowDateTime;stamp.HighPart=f.dwHighDateTime;
    wchar_t time[16];swprintf_s(time,L"%02u:%02u:%02u",t.wHour,t.wMinute,t.wSecond);r.time=time;
    auto status=s.substr(22,s.find(' ',22)-22);
    if(stamp.QuadPart>now+100000000ULL||now>stamp.QuadPart+1550000000ULL)r.state=Stale;
    else if(status=="SKIP")r.state=Skipped;
    else if(status=="NO_ADDR")r.state=NoIP;
    else if(status=="UP"||status=="DOWN"){
        r.state=status=="UP"?Online:Unreachable;
        auto start=s.find(" probes=");
        if(start!=std::string::npos){
            if(r.state==Unreachable&&s.find("=failed",start)!=std::string::npos)r.method=L"Ping 和 HTTPS";
            else if(s.find("=ping",start)!=std::string::npos)r.method=L"Ping";
            else if(s.find("=https",start)!=std::string::npos)r.method=L"HTTPS";
        }
    }
    return r;
}
inline Result read(const Addresses& addrs){
    auto fallback=addrs.name.empty()?NoAdapter:addrs.v6.empty()?NoIP:HasIP;
    if(addrs.name!=L"Wi-Fi")return {fallback};
    wchar_t base[MAX_PATH]={};auto length=GetEnvironmentVariableW(L"LOCALAPPDATA",base,MAX_PATH);
    if(!length||length>=MAX_PATH)return {fallback};
    auto config=tail(wstring(base)+L"\\FlClashGuard\\ipv6-source.txt");
    if(config.empty())return {fallback};
    wchar_t name[1024]={};
    if(!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,config.c_str(),-1,name,1024))return {Missing};
    FILETIME f={};GetSystemTimeAsFileTime(&f);ULARGE_INTEGER stamp={};
    stamp.LowPart=f.dwLowDateTime;stamp.HighPart=f.dwHighDateTime;
    return parse(tail(name),stamp.QuadPart);
}
inline bool tests(){
    const std::string prefix="[2026-12-23 17:20:08] ";
    SYSTEMTIME local={2026,12,0,23,17,20,8,0},utc={};FILETIME f={};
    if(!TzSpecificLocalTimeToSystemTime(nullptr,&local,&utc)||!SystemTimeToFileTime(&utc,&f))return false;
    ULARGE_INTEGER stamp={};stamp.LowPart=f.dwLowDateTime;stamp.HighPart=f.dwHighDateTime;
    auto now=stamp.QuadPart;
    auto down=parse(prefix+"DOWN addr=1 route=True probes=Dhcp=failed",now);
    auto up=parse(prefix+"UP probes=Random=failed,Dhcp=https",now);
    return down.state==Unreachable&&down.time==L"17:20:08"&&down.method==L"Ping 和 HTTPS"&&
        down.showCaution(Mode::On)&&down.showCaution(Mode::Trial)&&!down.showCaution(Mode::Off)&&
        !down.showCaution(Mode::Paused)&&!down.showCaution(Mode::Unknown)&&
        up.state==Online&&up.method==L"HTTPS"&&!up.showCaution(Mode::On)&&
        parse(prefix+"UP probes=Random=ping",now).method==L"Ping"&&
        parse(prefix+"NO_ADDR",now).state==NoIP&&parse(prefix+"SKIP reason=other_network",now).state==Skipped&&
        parse(prefix+"DOWN",now+1560000000ULL).state==Stale&&parse("",now).state==Missing;
}
}
