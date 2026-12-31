#pragma once
// Called from guard.h. Only these Program Files binaries may receive the core exception.
// Values are also persisted in both WFP core filters. Keep legacy IDs stable.
enum class Client : BYTE { Fl=0, Verge=1, Alpha=2, FlHelper=3 };
inline bool isFl(Client c){return c==Client::Fl||c==Client::FlHelper;}
constexpr Client clients[]={Client::Fl,Client::Verge,Client::Alpha,Client::FlHelper};
inline const wchar_t* clientName(Client c){return isFl(c)?L"FlClash":L"Clash Verge";}
inline const wchar_t* coreName(Client c){
    return isFl(c)?L"FlClashCore.exe":c==Client::Verge?L"verge-mihomo.exe":L"verge-mihomo-alpha.exe";
}
inline const wstring& programFiles(){
    static const wstring base=[]{
        PWSTR dir=nullptr;
        check(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64,0,nullptr,&dir),L"无法定位 Program Files");
        wstring path=dir;CoTaskMemFree(dir);return path;
    }();
    return base;
}
inline wstring clientDir(Client c){
    return programFiles()+L"\\"+clientName(c)+L"\\";
}
inline wstring coreDir(Client c){
    return c==Client::FlHelper?programFiles()+L"\\FlClashHelperService\\":clientDir(c);
}
inline wstring coreFile(Client c){return coreDir(c)+coreName(c);}
inline bool matchesImage(Client c,const wchar_t* path){return !_wcsicmp(coreFile(c).c_str(),path);}
inline bool plainCore(Client c){
    auto dir=coreDir(c);dir.pop_back();
    auto d=GetFileAttributesW(dir.c_str()),f=GetFileAttributesW(coreFile(c).c_str());
    return d!=INVALID_FILE_ATTRIBUTES&&(d&FILE_ATTRIBUTE_DIRECTORY)&&!(d&FILE_ATTRIBUTE_REPARSE_POINT)&&
        f!=INVALID_FILE_ATTRIBUTES&&!(f&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY));
}
inline wstring clientFile(Client c){return clientDir(c)+(isFl(c)?L"FlClash.exe":L"clash-verge.exe");}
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
    if(fl&&!_wcsicmp(row.Description,L"FlClash Tunnel"))return true;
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
using Cores=std::array<DWORD,4>;
inline Net chooseClient(const Cores& pids,const std::vector<Net>& tunnels,UINT64 v4,UINT64 v6){
    Net choice;
    for(Client c:clients)if(pids[size_t(c)]){choice.client=c;choice.pid=pids[size_t(c)];break;}
    bool owns4=false,owns6=false;
    for(auto n:tunnels){
        if(isFl(n.client)){
            n.client=pids[0]?Client::Fl:Client::FlHelper;
            n.conflict=pids[0]&&pids[3];
        }else{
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
    DWORD helperPid=0;
    std::vector<std::pair<DWORD,DWORD>> unreadable;
    if(snap.h!=INVALID_HANDLE_VALUE&&Process32FirstW(snap.h,&pe))do{
        if(!_wcsicmp(pe.szExeFile,L"FlClashHelperService.exe"))helperPid=pe.th32ProcessID;
        for(Client c:{Client::Fl,Client::Verge,Client::Alpha}){
            if(_wcsicmp(pe.szExeFile,coreName(c)))continue;
            Handle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pe.th32ProcessID));
            wchar_t file[32768];DWORD len=32768;
            if(!proc.h||!QueryFullProcessImageNameW(proc.h,0,file,&len)){
                // UI hint only. Never select a WFP exception from a name or parent PID.
                if(!verify){
                    if(isFl(c))unreadable.emplace_back(pe.th32ProcessID,pe.th32ParentProcessID);
                    else pids[size_t(c)]=pe.th32ProcessID;
                }
                continue;
            }
            if(isFl(c)&&matchesImage(Client::FlHelper,file))c=Client::FlHelper;
            if(matchesImage(c,file)&&plainCore(c))pids[size_t(c)]=pe.th32ProcessID;
        }
    }while(Process32NextW(snap.h,&pe));
    for(auto [pid,parent]:unreadable){
        auto c=helperPid&&parent==helperPid&&plainCore(Client::FlHelper)?Client::FlHelper:Client::Fl;
        pids[size_t(c)]=pid;
    }
    std::vector<Net> tunnels;
    for(auto alias:{L"FlClash",L"Mihomo",L"Meta",L"Clash Verge"}){
        bool fl=!_wcsicmp(alias,L"FlClash");
        if(fl?(!pids[0]&&!pids[3]):(!pids[1]&&!pids[2]))continue;
        MIB_IF_ROW2 row={};
        if(ConvertInterfaceAliasToLuid(alias,&row.InterfaceLuid)!=NO_ERROR||GetIfEntry2(&row)!=NO_ERROR||!knownTunnel(row,fl))continue;
        tunnels.push_back({row.InterfaceLuid.Value,0,row.InterfaceIndex,false,false,fl?Client::Fl:Client::Verge});
    }
    auto n=chooseClient(pids,tunnels,routeLuid(AF_INET),routeLuid(AF_INET6));
    if(!n.pid&&!verify&&!installed(Client::Fl)&&installed(Client::Verge))n.client=Client::Verge;
    return n;
}
