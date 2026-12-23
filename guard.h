#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <fwpmu.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <shlobj.h>
#include <commctrl.h>
#include <winhttp.h>
#include <objidl.h>
#include <gdiplus.h>
#include <string>
#include <vector>
#include <array>
#include <memory>
#include <algorithm>
#include <functional>
#include <cstdio>
#include <cstdint>
#include <cwctype>
using std::wstring;
using std::to_wstring;
constexpr auto TITLE=L"FlClash Guard";
constexpr auto CLASSNAME=L"FlClashGuard.Tray.6c13c9e7";
constexpr auto CANCEL_EVENT=L"Local\\FlClashGuard.EndPause.6c13c9e7";
struct Handle {
    HANDLE h;
    explicit Handle(HANDLE v=nullptr):h(v){}
    ~Handle(){if(h && h!=INVALID_HANDLE_VALUE) CloseHandle(h);}
    Handle(const Handle&)=delete;
};
struct Error {DWORD code; wstring step;};
inline void check(DWORD code,const wchar_t* context){if(code)throw Error{code,context};}
inline wstring explain(const Error& e){
    wchar_t buf[512]={},hex[32]={};
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM|FORMAT_MESSAGE_IGNORE_INSERTS,nullptr,e.code,0,buf,512,nullptr);
    swprintf_s(hex,L" (0x%08lX)",e.code);
    return e.step+hex+L"\n"+buf;
}
inline wstring coreFile(){
    PWSTR dir=nullptr;
    check(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64,0,nullptr,&dir),L"无法定位 Program Files");
    wstring path=dir; CoTaskMemFree(dir);
    return path+L"\\FlClash\\FlClashCore.exe";
}
struct Net {
    UINT64 luid=0;
    DWORD pid=0,index=0;
    bool v4=false,v6=false;
    bool ready() const {return pid && luid && v4 && v6;}
};
inline Net network(bool verify=false){
    Net n;
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    PROCESSENTRY32W pe={};pe.dwSize=sizeof(pe);
    if(snap.h!=INVALID_HANDLE_VALUE && Process32FirstW(snap.h,&pe))do {
        if(_wcsicmp(pe.szExeFile,L"FlClashCore.exe"))continue;
        if(verify){
            Handle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pe.th32ProcessID));
            wchar_t file[32768];DWORD len=32768;
            if(!proc.h|| !QueryFullProcessImageNameW(proc.h,0,file,&len) || _wcsicmp(file,coreFile().c_str())) continue;
        }
        n.pid=pe.th32ProcessID;break;
    }while(Process32NextW(snap.h,&pe));
    MIB_IF_ROW2 row={};
    if(ConvertInterfaceAliasToLuid(L"FlClash",&row.InterfaceLuid)!=NO_ERROR || GetIfEntry2(&row)!=NO_ERROR ||
        row.OperStatus!=IfOperStatusUp || row.InterfaceAndOperStatusFlags.HardwareInterface ||
        wcsncmp(row.Description,L"Meta Tunnel",11)!=0) return n;
    n.luid=row.InterfaceLuid.Value;n.index=row.InterfaceIndex;
    for(auto family:{AF_INET,AF_INET6}){
        SOCKADDR_INET dst={},src={};dst.si_family=(ADDRESS_FAMILY)family;
        if(family==AF_INET)InetPtonW(AF_INET,L"1.1.1.1",&dst.Ipv4.sin_addr);
        else InetPtonW(AF_INET6,L"2606:4700:4700::1111",&dst.Ipv6.sin6_addr);
        MIB_IPFORWARD_ROW2 best={};
        bool ok=GetBestRoute2(nullptr,0,nullptr,&dst,0,&best,&src)==NO_ERROR && best.InterfaceLuid.Value==n.luid;
        (family==AF_INET?n.v4:n.v6)=ok;
    }
    return n;
}
enum class Mode {Off,Trial,On,Paused,Fault,Unknown};
struct State {
    Mode mode=Mode::Unknown;
    UINT64 luid=0,until=0;
    DWORD error=0;
    bool operator==(const State& o)const {return mode==o.mode && luid==o.luid && until==o.until && error==o.error;}
    bool operator!=(const State& o)const {return !(*this==o);}
};
State inspect();
int worker(const wstring& arg,DWORD trayPid=0,UINT64 request=0);
int policyTests();
int tray(bool preview);
