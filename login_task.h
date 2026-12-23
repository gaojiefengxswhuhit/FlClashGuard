#pragma once
#include "guard.h"
#include <taskschd.h>
#include <sddl.h>
#include <wrl/client.h>
#pragma comment(lib,"taskschd.lib")
#pragma comment(lib,"oleaut32.lib")

namespace login_task {
using Microsoft::WRL::ComPtr;
inline void require(HRESULT result){
    if(FAILED(result))throw Error{DWORD(result),L"无法访问 Windows 任务计划程序"};
}
struct Text {
    BSTR value;
    explicit Text(const wstring& s):value(SysAllocString(s.c_str())){if(!value)throw std::bad_alloc();}
    ~Text(){SysFreeString(value);}
    operator BSTR()const{return value;}
    VARIANT variant()const{VARIANT v={};v.vt=VT_BSTR;v.bstrVal=value;return v;}
    Text(const Text&)=delete;
};
inline wstring account(HANDLE process=GetCurrentProcess()){
    HANDLE raw=nullptr;
    if(!OpenProcessToken(process,TOKEN_QUERY,&raw))throw Error{GetLastError(),L"无法确认用户账户"};
    Handle token(raw);
    DWORD n=0;GetTokenInformation(token.h,TokenUser,nullptr,0,&n);
    std::vector<BYTE> buf(n);
    if(!GetTokenInformation(token.h,TokenUser,buf.data(),n,&n))throw Error{GetLastError(),L"无法读取用户账户"};
    LPWSTR str=nullptr;
    if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid,&str))throw Error{GetLastError(),L"无法识别用户账户"};
    wstring result=str;LocalFree(str);return result;
}
inline wstring directory(){
    PWSTR p=nullptr;require(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64,0,nullptr,&p));
    wstring base=p;CoTaskMemFree(p);
    return base+L"\\FlClashGuard";
}
inline wstring program(){return directory()+L"\\GuardLogon-1.7.1.exe";}
inline wstring xml(const wstring& sid){
    wstring file=program();
    for(size_t i=0;(i=file.find(L'&',i))!=wstring::npos;i+=5)file.replace(i,1,L"&amp;");
    return wstring(LR"(<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>FlClash Guard - 登录后等待代理双栈就绪，再开启保护。</Description></RegistrationInfo>
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>)")+sid+LR"(</UserId></LogonTrigger></Triggers>
<Principals><Principal id="User"><UserId>)"+sid+LR"(</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
<Actions Context="User"><Exec><Command>)"+file+LR"(</Command><Arguments>--logon</Arguments></Exec></Actions></Task>)";
}
struct Scheduler {
    wstring sid=account();
    Text name{L"FlClashGuard-Logon-6c13c9e7-"+sid};
    ComPtr<ITaskService> service;
    ComPtr<ITaskFolder> folder;
    ComPtr<IRegisteredTask> task;
    Scheduler(){
        require(CoCreateInstance(CLSID_TaskScheduler,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&service)));
        require(service->Connect({},{},{},{}));
        require(service->GetFolder(Text(L"\\"),&folder));
        auto hr=folder->GetTask(name,&task);
        if(hr!=HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)&&hr!=HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND))require(hr);
    }
    bool enabled(){
        if(!task)return false;
        VARIANT_BOOL on=VARIANT_FALSE;require(task->get_Enabled(&on));return on!=VARIANT_FALSE;
    }
    void validate(){
        Text definition(xml(sid));ComPtr<IRegisteredTask> ignored;
        require(folder->RegisterTask(nullptr,definition,TASK_VALIDATE_ONLY,{},{},TASK_LOGON_INTERACTIVE_TOKEN,{},&ignored));
    }
    void enable(){
        Text definition(xml(sid)),user(sid),acl(L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;"+sid+L")");
        task.Reset();
        require(folder->RegisterTask(name,definition,TASK_CREATE_OR_UPDATE|TASK_DONT_ADD_PRINCIPAL_ACE,
            user.variant(),{},TASK_LOGON_INTERACTIVE_TOKEN,acl.variant(),&task));
        if(!enabled())throw Error{ERROR_INVALID_STATE,L"登录任务未启用"};
    }
    void disable(){
        if(task)require(task->put_Enabled(VARIANT_FALSE));
        if(enabled())throw Error{ERROR_INVALID_STATE,L"登录任务仍在运行"};
    }
};
inline int query(){
    try{return Scheduler().enabled()?1:0;}catch(...){return -1;}
}
#ifndef GUARD_LOGIN_ONLY
inline void deploy(){
    auto dir=directory(),path=program();
    if(!CreateDirectoryW(dir.c_str(),nullptr)&&GetLastError()!=ERROR_ALREADY_EXISTS)
        throw Error{GetLastError(),L"无法创建保护程序目录"};
    auto attr=GetFileAttributesW(dir.c_str());
    if(attr==INVALID_FILE_ATTRIBUTES||!(attr&FILE_ATTRIBUTE_DIRECTORY)||(attr&FILE_ATTRIBUTE_REPARSE_POINT))
        throw Error{ERROR_INVALID_DATA,L"保护程序目录无效"};
    auto resource=FindResourceW(nullptr,MAKEINTRESOURCEW(103),RT_RCDATA);
    if(!resource)throw Error{ERROR_RESOURCE_DATA_NOT_FOUND,L"未找到登录保护组件"};
    auto data=static_cast<const BYTE*>(LockResource(LoadResource(nullptr,resource)));
    DWORD size=SizeofResource(nullptr,resource);
    if(!data||!size)throw Error{ERROR_INVALID_DATA,L"无法读取登录保护组件"};
    auto tmp=path+L"."+to_wstring(GetCurrentProcessId())+L".tmp";
    bool written=false;
    {
        Handle output(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
        if(output.h==INVALID_HANDLE_VALUE)throw Error{GetLastError(),L"无法创建保护组件"};
        DWORD count=0;
        written=WriteFile(output.h,data,size,&count,nullptr)&&count==size&&FlushFileBuffers(output.h);
    }
    if(written&&MoveFileExW(tmp.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))return;
    auto err=GetLastError();DeleteFileW(tmp.c_str());
    // A previous copy can be monitoring the current session. Only reuse identical bytes.
    Handle file(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    LARGE_INTEGER len={};DWORD count=0;std::vector<BYTE> bytes(size);
    if(file.h==INVALID_HANDLE_VALUE||!GetFileSizeEx(file.h,&len)||len.QuadPart!=size||
       !ReadFile(file.h,bytes.data(),size,&count,nullptr)||count!=size||memcmp(bytes.data(),data,size))
        throw Error{err?err:ERROR_WRITE_FAULT,L"无法更新登录保护组件"};
}
inline void configure(bool enable,DWORD pid){
    Handle caller(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid));
    if(!pid||!caller.h||account(caller.h)!=account())throw Error{ERROR_ACCESS_DENIED,L"请使用当前账户授权"};
    Scheduler scheduler;
    if(enable){scheduler.validate();deploy();scheduler.enable();}
    else scheduler.disable();
}
#endif
}
