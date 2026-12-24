#pragma once
#include "guard.h"
#include <wrl/client.h>
#include <taskschd.h>
#include <sddl.h>
#include <aclapi.h>
#pragma comment(lib,"taskschd.lib")
#pragma comment(lib,"oleaut32.lib")

// Optional, visible task. Only the logged-in administrator can opt in via UAC.
// No password, SYSTEM task, user-writable action path or command interpreter.
namespace login_task {
using Microsoft::WRL::ComPtr;
enum class Status { Off, On, Disabled, Missing, Unknown };
inline void require(HRESULT hr,const wchar_t* step){
    if(FAILED(hr))throw Error{DWORD(hr),step};
}
struct Text {
    BSTR b=nullptr;
    Text()=default;
    explicit Text(const wstring& s):b(SysAllocString(s.c_str())){if(!b)throw Error{ERROR_OUTOFMEMORY,L"内存不足"};}
    Text(const Text&)=delete;
    ~Text(){SysFreeString(b);}
    wstring str()const{return b?wstring(b,SysStringLen(b)):wstring{};}
    VARIANT value()const{VARIANT v={};v.vt=VT_BSTR;v.bstrVal=b;return v;}
};
inline wstring account(){
    HANDLE raw=nullptr;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw))check(GetLastError(),L"无法核对登录账户");
    Handle token(raw);BYTE data[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE]={};DWORD len=0;
    if(!GetTokenInformation(token.h,TokenUser,data,sizeof(data),&len))check(GetLastError(),L"无法读取登录账户");
    PWSTR ptr=nullptr;
    if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data)->User.Sid,&ptr))check(GetLastError(),L"无法核对账户标识");
    wstring result=ptr;LocalFree(ptr);return result;
}
inline wstring folder(const wstring& sid){
    PWSTR base=nullptr;
    require(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64,0,nullptr,&base),L"无法定位 Program Files");
    wstring dir=base;CoTaskMemFree(base);
    return dir+L"\\FlClash Guard "+sid;
}
inline wstring module(){
    wchar_t file[32768]={};GetModuleFileNameW(nullptr,file,32768);return file;
}
inline wstring escape(const wstring& s){
    wstring out;for(wchar_t c:s){if(c=='&')out+=L"&amp;";else if(c=='<')out+=L"&lt;";else if(c=='>')out+=L"&gt;";else out+=c;}return out;
}
constexpr auto argument=L"--protect-at-logon";
enum class Decision { Wait, Start, Exit };
inline Decision decide(Mode mode,const Net& n){
    if(mode==Mode::Unknown)return Decision::Wait;
    if(mode!=Mode::Off)return Decision::Exit;
    return n.ready()?Decision::Start:Decision::Wait;
}
inline bool tests(){
    Net n={12,34,1,true,false,Client::Fl};
    if(decide(Mode::Off,n)!=Decision::Wait)return false;
    n.v6=true;n.conflict=true;
    if(decide(Mode::Off,n)!=Decision::Wait)return false;
    n.conflict=false;
    if(decide(Mode::Off,n)!=Decision::Start||decide(Mode::Unknown,n)!=Decision::Wait)return false;
    for(auto m:{Mode::On,Mode::Paused,Mode::Trial,Mode::Fault})
        if(decide(m,n)!=Decision::Exit)return false;
    return true;
}
// Create a fresh file inheriting only the protected directory ACL. Do not copy the source ACL.
inline void installImage(const wstring& dest){
    Handle src(CreateFileW(module().c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
    if(src.h==INVALID_HANDLE_VALUE)check(GetLastError(),L"无法打开当前程序");
    Handle out(CreateFileW(dest.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
    if(out.h==INVALID_HANDLE_VALUE)check(GetLastError(),L"无法创建保护程序");
    BYTE data[32768];DWORD n=0,w=0;
    for(;;){
        if(!ReadFile(src.h,data,sizeof(data),&n,nullptr))check(GetLastError(),L"无法读取当前程序");
        if(!n)break;
        if(!WriteFile(out.h,data,n,&w,nullptr)||w!=n)throw Error{ERROR_WRITE_FAULT,L"无法写入保护程序"};
    }
    if(!FlushFileBuffers(out.h))check(GetLastError(),L"无法保存保护程序");
}
struct Task {
    wstring sid=account(),name=L"FlClash Guard - Login Protection "+sid;
    wstring dir=folder(sid),image=dir+L"\\FlClashGuard.exe";
    ComPtr<ITaskService> service;
    ComPtr<ITaskFolder> root;
    ComPtr<IRegisteredTask> existing;
    Task(){
        require(CoCreateInstance(CLSID_TaskScheduler,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&service)),L"无法打开任务计划程序");
        require(service->Connect({},{},{},{}),L"无法连接任务计划程序");
        require(service->GetFolder(Text(L"\\").b,&root),L"无法读取任务目录");
    }
    ComPtr<ITaskDefinition> definition(){
        wstring xml=LR"(<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Author>FlClash Guard</Author><Description>登录后等待代理接管 IPv4 和 IPv6，自动开启断线保护。可在 Guard 设置中关闭。</Description></RegistrationInfo>
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>)"+sid+LR"(</UserId></LogonTrigger></Triggers>
<Principals><Principal id="Owner"><UserId>)"+sid+LR"(</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
<Actions Context="Owner"><Exec><Command>)"+escape(image)+L"</Command><Arguments>"+argument+L"</Arguments><WorkingDirectory>"+escape(dir)+L"</WorkingDirectory></Exec></Actions></Task>";
        ComPtr<ITaskDefinition> def;
        require(service->NewTask(0,&def),L"无法准备任务");
        require(def->put_XmlText(Text(xml).b),L"登录任务格式无效");return def;
    }
    bool matches(ITaskDefinition* def){
        ComPtr<IActionCollection> actions;ComPtr<IAction> action;ComPtr<IExecAction> exec;
        ComPtr<ITriggerCollection> triggers;ComPtr<ITrigger> trigger;ComPtr<ILogonTrigger> logon;
        ComPtr<IPrincipal> principal;LONG count=0;Text file,args;
        TASK_RUNLEVEL_TYPE level{};TASK_LOGON_TYPE type{};VARIANT_BOOL enabled=VARIANT_FALSE;
        return SUCCEEDED(def->get_Actions(&actions))&&SUCCEEDED(actions->get_Count(&count))&&count==1&&
            SUCCEEDED(actions->get_Item(1,&action))&&SUCCEEDED(action.As(&exec))&&
            SUCCEEDED(exec->get_Path(&file.b))&&file.str()==image&&SUCCEEDED(exec->get_Arguments(&args.b))&&args.str()==argument&&
            SUCCEEDED(def->get_Principal(&principal))&&SUCCEEDED(principal->get_RunLevel(&level))&&level==TASK_RUNLEVEL_HIGHEST&&
            SUCCEEDED(principal->get_LogonType(&type))&&type==TASK_LOGON_INTERACTIVE_TOKEN&&
            SUCCEEDED(def->get_Triggers(&triggers))&&SUCCEEDED(triggers->get_Count(&count))&&count==1&&
            SUCCEEDED(triggers->get_Item(1,&trigger))&&SUCCEEDED(trigger.As(&logon))&&SUCCEEDED(trigger->get_Enabled(&enabled))&&enabled;
    }
    Status read(){
        existing.Reset();
        auto result=root->GetTask(Text(name).b,&existing);
        if(result==HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))return Status::Off;
        require(result,L"无法读取登录保护任务");
        ComPtr<ITaskDefinition> def;VARIANT_BOOL enabled=VARIANT_FALSE;
        require(existing->get_Definition(&def),L"无法读取登录任务配置");
        if(!matches(def.Get()))return Status::Unknown;
        require(existing->get_Enabled(&enabled),L"无法确认登录任务状态");
        auto attr=GetFileAttributesW(image.c_str());
        if(attr==INVALID_FILE_ATTRIBUTES||attr&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))return Status::Missing;
        return enabled?Status::On:Status::Disabled;
    }
    void validate(){
        auto def=definition();
        if(!matches(def.Get()))throw Error{ERROR_INVALID_DATA,L"登录触发器或权限不符合预期"};
        ComPtr<IRegisteredTask> unused;
        require(root->RegisterTaskDefinition(Text(name).b,def.Get(),TASK_VALIDATE_ONLY,Text(sid).value(),{},
            TASK_LOGON_INTERACTIVE_TOKEN,{},&unused),L"Windows 未通过任务预检");
    }
    void enable(){
        auto state=read();
        if(state==Status::On)return;
        if(state==Status::Disabled){
            require(existing->put_Enabled(VARIANT_TRUE),L"无法恢复登录任务");
            if(read()!=Status::On)throw Error{ERROR_INVALID_DATA,L"任务回读失败"};
            return;
        }
        if(state!=Status::Off)throw Error{ERROR_ALREADY_EXISTS,L"请先核对并移除旧登录任务"};
        validate();
        // A protected directory and a new file, never overwrite an existing executable.
        PSECURITY_DESCRIPTOR sd=nullptr;
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BU)",SDDL_REVISION_1,&sd,nullptr))
            check(GetLastError(),L"无法设置程序目录权限");
        SECURITY_ATTRIBUTES sa={sizeof(sa),sd,FALSE};
        BOOL made=CreateDirectoryW(dir.c_str(),&sa);DWORD error=GetLastError();LocalFree(sd);
        if(!made)throw Error{error,L"无法创建独立保护目录，请检查 Program Files 中是否有旧版残留"};
        bool registered=false;
        try{
            installImage(image);
            auto def=definition();ComPtr<IRegisteredTask> result;
            Text permissions(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;"+sid+L")");
            require(root->RegisterTaskDefinition(Text(name).b,def.Get(),TASK_CREATE|TASK_DONT_ADD_PRINCIPAL_ACE,
                Text(sid).value(),{},TASK_LOGON_INTERACTIVE_TOKEN,permissions.value(),&result),L"Windows 未能注册登录任务");
            registered=true;
            if(read()!=Status::On)throw Error{ERROR_INVALID_DATA,L"任务回读失败"};
        }catch(...){
            if(registered)root->DeleteTask(Text(name).b,0);
            DeleteFileW(image.c_str());RemoveDirectoryW(dir.c_str());throw;
        }
    }
    void disable(){
        auto s=read();if(s==Status::Off)return;
        if(s==Status::Unknown)throw Error{ERROR_INVALID_DATA,L"同名任务配置不匹配，未修改"};
        // A task can be the current live monitor. Never stop it or delete its in-use image.
        TASK_STATE state=TASK_STATE_UNKNOWN;
        require(existing->get_State(&state),L"无法确认任务是否在运行");
        if(s==Status::On&&(state==TASK_STATE_RUNNING||state==TASK_STATE_QUEUED)){
            require(existing->put_Enabled(VARIANT_FALSE),L"无法停用登录任务");
            if(read()!=Status::Disabled)throw Error{ERROR_INVALID_DATA,L"登录任务仍然启用"};
            return;
        }
        require(root->DeleteTask(Text(name).b,0),L"无法移除登录任务");
        if(read()!=Status::Off)throw Error{ERROR_INVALID_DATA,L"登录任务仍然存在"};
        auto attr=GetFileAttributesW(dir.c_str());
        if(attr!=INVALID_FILE_ATTRIBUTES&&!(attr&FILE_ATTRIBUTE_REPARSE_POINT)){
            DeleteFileW(image.c_str());RemoveDirectoryW(dir.c_str());
        }
    }
};
inline Status status()noexcept{
    try{return Task().read();}catch(...){return Status::Unknown;}
}
}
