#pragma once
// Called from guard.h. Only these Program Files binaries may receive the core exception.
enum class Client : BYTE { Fl, Verge, Alpha };
constexpr Client clients[]={Client::Fl,Client::Verge,Client::Alpha};
inline const wchar_t* clientName(Client c){return c==Client::Fl?L"FlClash":L"Clash Verge";}
inline const wchar_t* coreName(Client c){
    return c==Client::Fl?L"FlClashCore.exe":c==Client::Verge?L"verge-mihomo.exe":L"verge-mihomo-alpha.exe";
}
inline wstring clientDir(Client c){
    static const wstring base=[]{
        PWSTR dir=nullptr;
        check(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64,0,nullptr,&dir),L"无法定位 Program Files");
        wstring path=dir;CoTaskMemFree(dir);return path;
    }();
    return base+L"\\"+clientName(c)+L"\\";
}
inline wstring coreFile(Client c){return clientDir(c)+coreName(c);}
inline wstring clientFile(Client c){return clientDir(c)+(c==Client::Fl?L"FlClash.exe":L"clash-verge.exe");}
inline bool installed(Client c){return GetFileAttributesW(clientFile(c).c_str())!=INVALID_FILE_ATTRIBUTES;}
struct Net {
    UINT64 luid=0;
    DWORD pid=0,index=0;
    bool v4=false,v6=false;
    Client client=Client::Fl;
    bool conflict=false;
    bool ready()const{return !conflict&&pid&&luid&&v4&&v6;}
};
inline bool knownTunnel(const MIB_IF_ROW2& row,bool fl){
    if(row.OperStatus!=IfOperStatusUp||row.InterfaceAndOperStatusFlags.HardwareInterface)return false;
    auto alias=[&](const wchar_t* name){return !_wcsicmp(row.Alias,name);};
    if(fl?!alias(L"FlClash"):(!alias(L"Mihomo")&&!alias(L"Meta")&&!alias(L"Clash Verge")))return false;
    for(auto prefix:{L"Meta Tunnel",L"Mihomo Tunnel",L"Wintun Userspace Tunnel"}){
        size_t len=wcslen(prefix);
        if(!_wcsnicmp(row.Description,prefix,len)&&(!row.Description[len]||row.Description[len]==L' '))return true;
    }
    return false;
}
inline UINT64 routeLuid(int family){
    SOCKADDR_INET dst={},src={};dst.si_family=(ADDRESS_FAMILY)family;
    if(family==AF_INET)InetPtonW(AF_INET,L"1.1.1.1",&dst.Ipv4.sin_addr);
    else InetPtonW(AF_INET6,L"2606:4700:4700::1111",&dst.Ipv6.sin6_addr);
    MIB_IPFORWARD_ROW2 best={};
    return GetBestRoute2(nullptr,0,nullptr,&dst,0,&best,&src)==NO_ERROR?best.InterfaceLuid.Value:0;
}
using Cores=std::array<DWORD,3>;
inline Net chooseClient(const Cores& pids,const std::vector<Net>& tunnels,UINT64 v4,UINT64 v6){
    Net choice;
    for(Client c:clients)if(pids[size_t(c)]){choice.client=c;choice.pid=pids[size_t(c)];break;}
    bool owns4=false,owns6=false;
    for(auto n:tunnels){
        if(n.client!=Client::Fl){
            n.client=pids[1]?Client::Verge:Client::Alpha;
            n.conflict=pids[1]&&pids[2];
        }
        n.pid=pids[size_t(n.client)];
        if(!n.pid||!n.luid)continue;
        n.v4=v4==n.luid;n.v6=v6==n.luid;
        owns4|=n.v4;owns6|=n.v6;
        if(n.v4&&n.v6)return n;
        if(!choice.luid||n.v4||(!choice.v4&&n.v6))choice=n;
    }
    if(owns4&&owns6)choice.conflict=true;
    return choice;
}
inline Net network(bool verify=false){
    Cores pids={};
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    PROCESSENTRY32W pe={};pe.dwSize=sizeof(pe);
    if(snap.h!=INVALID_HANDLE_VALUE&&Process32FirstW(snap.h,&pe))do{
        for(Client c:clients){
            if(_wcsicmp(pe.szExeFile,coreName(c)))continue;
            if(verify){
                Handle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pe.th32ProcessID));
                wchar_t file[32768];DWORD len=32768;
                if(!proc.h||!QueryFullProcessImageNameW(proc.h,0,file,&len)||_wcsicmp(file,coreFile(c).c_str()))continue;
            }
            pids[size_t(c)]=pe.th32ProcessID;
        }
    }while(Process32NextW(snap.h,&pe));
    std::vector<Net> tunnels;
    for(auto alias:{L"FlClash",L"Mihomo",L"Meta",L"Clash Verge"}){
        bool fl=!_wcsicmp(alias,L"FlClash");
        if(fl?!pids[0]:(!pids[1]&&!pids[2]))continue;
        MIB_IF_ROW2 row={};
        if(ConvertInterfaceAliasToLuid(alias,&row.InterfaceLuid)!=NO_ERROR||GetIfEntry2(&row)!=NO_ERROR||!knownTunnel(row,fl))continue;
        tunnels.push_back({row.InterfaceLuid.Value,0,row.InterfaceIndex,false,false,fl?Client::Fl:Client::Verge});
    }
    auto n=chooseClient(pids,tunnels,routeLuid(AF_INET),routeLuid(AF_INET6));
    if(!n.pid&&!verify&&!installed(Client::Fl)&&installed(Client::Verge))n.client=Client::Verge;
    return n;
}
