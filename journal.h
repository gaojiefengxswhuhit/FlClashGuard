#pragma once
#include "guard.h"
#include "version.h"

// Never write elevated diagnostics into a user-selected directory.
// Only fixed event labels, route flags and numeric errors go into these files.
namespace journal {
constexpr auto primaryName=L"Local\\FlClashGuard.Monitor.6c13c9e7";
constexpr auto retryName=L"Local\\FlClashGuard.Retrying.6c13c9e7";
inline wstring file(bool worker,bool create=false){
    PWSTR base=nullptr;
    if(FAILED(SHGetKnownFolderPath(worker?FOLDERID_ProgramFilesX64:FOLDERID_LocalAppData,0,nullptr,&base)))return {};
    wstring dir=base;CoTaskMemFree(base);dir+=L"\\FlClashGuard";
    if(create&&!CreateDirectoryW(dir.c_str(),nullptr)&&GetLastError()!=ERROR_ALREADY_EXISTS)return {};
    auto flags=GetFileAttributesW(dir.c_str());
    if(flags==INVALID_FILE_ATTRIBUTES||!(flags&FILE_ATTRIBUTE_DIRECTORY)||(flags&FILE_ATTRIBUTE_REPARSE_POINT))return {};
    return dir+(worker?L"\\monitor.log":L"\\panel.log");
}
inline bool append(const wstring& path,const wchar_t* label,DWORD code,unsigned count,DWORD elapsed){
    if(path.empty())return false;
    SYSTEMTIME t;GetLocalTime(&t);
    wchar_t line[512];
    int n=swprintf_s(line,L"%04d-%02d-%02d %02d:%02d:%02d.%03d  " GUARD_VERSION_W L"  %.256s",
        t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,t.wMilliseconds,label);
    if(n<0)return false;
    if(code)swprintf_s(line+n,512-n,L"  error=0x%08lX attempt=%u elapsed_ms=%lu",code,count,elapsed);
    wcscat_s(line,L"\r\n");
    char bytes[2048];
    int size=WideCharToMultiByte(CP_UTF8,0,line,-1,bytes,sizeof(bytes),nullptr,nullptr)-1;
    if(size<=0)return false;
    auto attr=GetFileAttributesW(path.c_str());
    if(attr!=INVALID_FILE_ATTRIBUTES){
        if(attr&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))return false;
        WIN32_FILE_ATTRIBUTE_DATA a={};
        if(GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&a)&&
           (a.nFileSizeHigh||a.nFileSizeLow+UINT64(size)>512*1024)){
            if(!MoveFileExW(path.c_str(),(path+L".1").c_str(),MOVEFILE_REPLACE_EXISTING))return false;
        }
    }
    Handle out(CreateFileW(path.c_str(),FILE_APPEND_DATA|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    BY_HANDLE_FILE_INFORMATION info={};
    if(out.h==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(out.h,&info)||info.nNumberOfLinks!=1||
        (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return false;
    DWORD written=0;
    return WriteFile(out.h,bytes,DWORD(size),&written,nullptr)&&written==DWORD(size);
}
inline void write(bool worker,const wchar_t* label,DWORD code=0,unsigned count=0,DWORD elapsed=0) noexcept {
    try{append(file(worker,true),label,code,count,elapsed);}catch(...){}
}
}
