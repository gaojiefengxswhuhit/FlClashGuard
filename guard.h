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
#include "clients.h"
enum class Mode {Off,Trial,On,Paused,Fault,Unknown};
struct State {
    Mode mode=Mode::Unknown;
    UINT64 luid=0,until=0;
    DWORD error=0;
    Client client=Client::Fl;
    bool operator==(const State& o)const {return client==o.client && mode==o.mode && luid==o.luid && until==o.until && error==o.error;}
    bool operator!=(const State& o)const {return !(*this==o);}
};
State inspect();
int worker(const wstring& arg,DWORD trayPid=0,UINT64 request=0);
int policyTests();
int tray(bool preview);
