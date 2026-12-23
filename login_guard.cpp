#define GUARD_LOGIN_ONLY
#include "policy.cpp"
#include "login_task.h"

namespace {
struct ReadyGate {
    Net previous;
    bool observe(const Net& n){
        bool stable=n.ready()&&previous.ready()&&previous.client==n.client&&
                    previous.pid==n.pid&&previous.luid==n.luid;
        previous=n;
        return stable;
    }
};
int testGate(){
    ReadyGate gate;
    Net fl{11,123,1,true,true},verge{22,321,2,true,true,Client::Verge};
    if(gate.observe({})||gate.observe(fl)||!gate.observe(fl)||gate.observe(verge)||!gate.observe(verge))return 1;
    verge.v6=false;if(gate.observe(verge))return 2;
    verge.v6=true;if(gate.observe(verge))return 3;
    verge.pid++;if(gate.observe(verge))return 4;
    verge.conflict=true;if(gate.observe(verge))return 5;
    return policyTests()?6:0;
}
int logon(){
    ReadyGate gate;
    Handle cancel(CreateEventW(nullptr,TRUE,FALSE,CANCEL_EVENT));
    if(!cancel.h)throw Error{GetLastError(),L"创建取消信号失败"};
    const auto begin=GetTickCount64();
    for(;;){
        if(!login_task::Scheduler().enabled())return 0;
        if(WaitForSingleObject(cancel.h,0)!=WAIT_TIMEOUT)return ERROR_CANCELLED;
        const auto state=inspect();
        if(state.mode==Mode::On||state.mode==Mode::Paused){
            CloseHandle(cancel.h);cancel.h=nullptr;
            Engine e;monitor(e);return 0;
        }
        if(state.mode==Mode::Trial)return 0;
        if(state.mode==Mode::Fault)throw Error{ERROR_INVALID_DATA,L"请检查现有保护规则"};
        if(state.mode==Mode::Unknown&&GetTickCount64()-begin>60000)
            throw Error{state.error,L"无法确认保护状态"};
        auto n=state.mode==Mode::Off?network(true):Net{};
        if(gate.observe(n)){
            Engine e;
            WfpMem<FWP_BYTE_BLOB> app;appId(n.client,app);
            auto current=status(e.h);
            if(current.mode!=Mode::Off)return 0;
            if(!login_task::Scheduler().enabled()||WaitForSingleObject(cancel.h,0)!=WAIT_TIMEOUT)return 0;
            install(e,false,n.luid,app.p,false,n.client);
            try{
                auto applied=status(e.h);
                if(applied.mode!=Mode::On||applied.client!=n.client||applied.luid!=n.luid)
                    throw Error{ERROR_INVALID_DATA,L"登录保护规则核对失败"};
            }catch(...){removeOwn(e);throw;}
            CloseHandle(cancel.h);cancel.h=nullptr;
            monitor(e);
            return 0; // Manual off or recovery ends this logon session's automatic action.
        }
        Sleep(2000);
    }
}
}
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR cmd,int){
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    WSADATA ws={};if(WSAStartup(MAKEWORD(2,2),&ws))return 2;
    try{
        if(wstring(cmd)==L"--test-gate")return testGate();
        wchar_t path[32768]={};
        if(wstring(cmd)!=L"--logon"||!GetModuleFileNameW(nullptr,path,32768)||
           _wcsicmp(path,login_task::program().c_str())||!IsUserAnAdmin())return ERROR_ACCESS_DENIED;
        return logon();
    }catch(const Error& e){
        MessageBoxW(nullptr,(explain(e)+L"\n请在任务栏网速面板检查保护状态。").c_str(),TITLE,MB_ICONWARNING);
        return int(e.code);
    }catch(...){return ERROR_UNHANDLED_EXCEPTION;}
}