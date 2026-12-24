#pragma once
#include "guard.h"
#include <wrl/client.h>

namespace startup {
using Microsoft::WRL::ComPtr;
enum class Setting { Off, Panel, Other, Unavailable };
inline bool active(Setting s){return s==Setting::Panel;}
constexpr auto name=L"FlClash Guard.lnk";
inline wstring path(){
    PWSTR dir=nullptr;
    if(FAILED(SHGetKnownFolderPath(FOLDERID_Startup,0,nullptr,&dir)))return {};
    wstring result=dir;CoTaskMemFree(dir);
    return result+L"\\"+name;
}
// Read the link itself, without resolving missing files or changing Windows startup approval.
inline Setting read(const wstring& file,const wstring& exe){
    if(file.empty()||exe.empty())return Setting::Unavailable;
    auto attr=GetFileAttributesW(file.c_str());
    if(attr==INVALID_FILE_ATTRIBUTES)return GetLastError()==ERROR_FILE_NOT_FOUND?Setting::Off:Setting::Unavailable;
    if(attr&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))return Setting::Other;
    ComPtr<IShellLinkW> link;
    ComPtr<IPersistFile> storage;
    if(FAILED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&link)))||
       FAILED(link.As(&storage))||FAILED(storage->Load(file.c_str(),STGM_READ)))return Setting::Unavailable;
    wchar_t target[32768]={},args[512]={};
    if(link->GetPath(target,32768,nullptr,SLGP_RAWPATH)!=S_OK||_wcsicmp(target,exe.c_str())||
       FAILED(link->GetArguments(args,512)))return Setting::Other;
    if(!*args)return Setting::Panel;
    return Setting::Other;
}
inline bool change(const wstring& file,const wstring& exe,Setting from,Setting to){
    if((!active(from)&&from!=Setting::Off)||read(file,exe)!=from)return false;
    if(from==to)return true;
    if(to==Setting::Off)return active(from)&&DeleteFileW(file.c_str());
    if(!active(to))return false;
    ComPtr<IShellLinkW> link;
    ComPtr<IPersistFile> storage;
    if(FAILED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&link)))||
       FAILED(link.As(&storage))||FAILED(link->SetPath(exe.c_str()))||
       FAILED(link->SetWorkingDirectory(exe.substr(0,exe.find_last_of(L'\\')).c_str()))||
       FAILED(link->SetDescription(L"FlClash Guard · 任务栏网速")))return false;
    GUID id={};wchar_t suffix[48]={};
    if(FAILED(CoCreateGuid(&id))||!StringFromGUID2(id,suffix,48))return false;
    auto temp=file+suffix+L".tmp";
    if(FAILED(storage->Save(temp.c_str(),FALSE)))return false;
    storage.Reset();link.Reset();
    bool ok=read(temp,exe)==to&&read(file,exe)==from&&MoveFileExW(temp.c_str(),file.c_str(),
        MOVEFILE_WRITE_THROUGH);
    if(!ok)DeleteFileW(temp.c_str());
    return ok&&read(file,exe)==to;
}
}
