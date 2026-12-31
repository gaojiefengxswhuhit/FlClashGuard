#include "guard.h"
#include "journal.h"
#include "login_protection.h"

namespace {
// A panel request can return text only to the original instance of this executable.
DWORD panelPid=0;
UINT64 panelRequest=0;
HWND panelWindow(){
    if(!panelPid||!panelRequest)return nullptr;
    HWND target=FindWindowW(CLASSNAME,TITLE);
    DWORD pid=0;
    if(!target||!GetWindowThreadProcessId(target,&pid)||pid!=panelPid)return nullptr;
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid));
    wchar_t mine[32768]={},other[32768]={};DWORD count=32768;
    if(!process.h||!GetModuleFileNameW(nullptr,mine,32768)||
       !QueryFullProcessImageNameW(process.h,0,other,&count)||_wcsicmp(mine,other))return nullptr;
    return target;
}
bool sendResult(const wstring& title,const wstring& body){
    HWND panel=panelWindow();
    if(!panel)return false;
    wstring value=title+L"\n"+body;
    COPYDATASTRUCT data={panelRequest,DWORD(value.size()*sizeof(wchar_t)),value.data()};
    DWORD_PTR accepted=0;
    return SendMessageTimeoutW(panel,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&data),
        SMTO_ABORTIFHUNG|SMTO_BLOCK,1800,&accepted)&&accepted;
}
void report(const wstring& title,const wstring& body,bool error=false){
    if(sendResult(title,body))return;
    if(!panelPid||error)
        MessageBoxW(nullptr,(title+L"\n\n"+body).c_str(),TITLE,error?MB_ICONERROR:MB_ICONINFORMATION);
}
void positionCountdown(HWND dlg){
    RECT panel={},box={};
    HWND target=panelWindow();
    if(!target||!GetWindowRect(target,&panel)||!GetWindowRect(dlg,&box))return;
    MONITORINFO mon={sizeof(mon)};
    if(!GetMonitorInfoW(MonitorFromRect(&panel,MONITOR_DEFAULTTONEAREST),&mon))return;
    LONG w=box.right-box.left,h=box.bottom-box.top;
    RECT work=mon.rcWork;
    LONG x=std::clamp((panel.left+panel.right-w)/2,work.left,std::max(work.left,work.right-w));
    LONG y=std::clamp(panel.bottom-h,work.top,std::max(work.top,work.bottom-h));
    SetWindowPos(dlg,nullptr,x,y,0,0,SWP_NOSIZE|SWP_NOZORDER|SWP_NOACTIVATE);
}
// A standard tray must be able to inspect the rules installed by its elevated
// counterpart. Grant that account only WFP read access, never edit rights.
struct RuleSecurity {
    SECURITY_DESCRIPTOR sd={};
    std::vector<BYTE> user,acl;
    RuleSecurity(){
        HANDLE raw=nullptr;
        if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw))check(GetLastError(),L"打开用户令牌失败");
        Handle token(raw);
        DWORD size=0;
        GetTokenInformation(token.h,TokenUser,nullptr,0,&size);
        user.resize(size);
        if(!GetTokenInformation(token.h,TokenUser,user.data(),size,&size))check(GetLastError(),L"读取账户信息失败");
        acl.resize(1024);
        auto access=reinterpret_cast<PACL>(acl.data());
        if(!InitializeAcl(access,(DWORD)acl.size(),ACL_REVISION))check(GetLastError(),L"初始化权限失败");
        auto allow=[&](PSID sid,DWORD mask){
            if(!AddAccessAllowedAce(access,ACL_REVISION,mask,sid))check(GetLastError(),L"设置读取权限失败");
        };
        for(auto type:{WinLocalSystemSid,WinBuiltinAdministratorsSid}){
            BYTE sid[SECURITY_MAX_SID_SIZE];DWORD n=sizeof(sid);
            if(!CreateWellKnownSid(type,nullptr,sid,&n))check(GetLastError(),L"读取系统账户失败");
            allow(sid,GENERIC_ALL);
        }
        allow(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid,FWPM_ACTRL_READ);
        if(!InitializeSecurityDescriptor(&sd,SECURITY_DESCRIPTOR_REVISION)||
           !SetSecurityDescriptorDacl(&sd,TRUE,access,FALSE))check(GetLastError(),L"设置规则权限失败");
    }
};
PSECURITY_DESCRIPTOR ownSecurity(){
    static RuleSecurity access;
    return &access.sd;
}
struct Engine {
    HANDLE h=nullptr;
    explicit Engine(bool dynamic=false){connect(dynamic);}
    void connect(bool dynamic=false){
        if(h){FwpmEngineClose0(h);h=nullptr;}
        FWPM_SESSION0 session={};
        session.displayData.name=const_cast<wchar_t*>(TITLE);
        session.txnWaitTimeoutInMSec=3500;
        if(dynamic)session.flags=FWPM_SESSION_FLAG_DYNAMIC;
        HANDLE opened=nullptr;
        check(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&opened),L"连接 Windows 筛选引擎失败");
        h=opened;
    }
    ~Engine(){if(h)FwpmEngineClose0(h);}
    Engine(const Engine&)=delete;
    template<class F>void transaction(F operation,bool dryRun=false){
        check(FwpmTransactionBegin0(h,0),L"无法开始规则事务");
        try {
            operation();
            if(dryRun)check(FwpmTransactionAbort0(h),L"结束预检事务失败");
            else check(FwpmTransactionCommit0(h),L"提交规则失败");
        }catch(...){FwpmTransactionAbort0(h);throw;}
    }
};
template<class T>struct WfpMem {
    T* p=nullptr;
    ~WfpMem(){if(p)FwpmFreeMemory0(reinterpret_cast<void**>(&p));}
};
enum Kind:unsigned {Layer=0,Block,Loop,Core,Tun,Dhcp,RouterSolicit,RouterAdvert,NeighborSolicit,NeighborAdvert,Pause};
GUID id(bool trial,unsigned family=0,Kind kind=Layer){
    GUID g={0x6c13c9e7,0x231d,0x4f65,{0x85,0x87,0x8b,0x64,0x6e,0,0,0}};
    g.Data4[5]=trial?1:0;g.Data4[6]=(BYTE)family;g.Data4[7]=(BYTE)kind;return g;
}
const GUID& layer(unsigned family){return family==4?FWPM_LAYER_ALE_AUTH_CONNECT_V4:FWPM_LAYER_ALE_AUTH_CONNECT_V6;}
const wchar_t* label(Kind k){
    static const wchar_t* names[]={L"FlClash Guard",L"Block direct",L"Loopback",L"Proxy Core",
        L"Proxy TUN",L"DHCP",L"Router solicitation",L"Router advertisement",L"Neighbor solicitation",L"Neighbor advertisement",L"Temporary pause"};
    return names[k];
}
struct Rule {unsigned family;Kind kind;};
std::vector<Rule> plan(UINT64 tun){
    std::vector<Rule> result;
    for(unsigned f:{4u,6u}){
        for(Kind k:{Block,Loop,Core,Dhcp})result.push_back({f,k});
        if(tun)result.push_back({f,Tun});
    }
    for(Kind k:{RouterSolicit,RouterAdvert,NeighborSolicit,NeighborAdvert})result.push_back({6,k});
    return result;
}
struct Filter {
    FWPM_FILTER0 f={};
    FWPM_FILTER_CONDITION0 c[3]={};
    UINT64 weight=0,luid=0,expires=0;
    wstring name;
    Client client;
    Filter(Rule r,bool trial,UINT64 tun,FWP_BYTE_BLOB* app,UINT64 until=0,Client selected=Client::Fl):luid(tun),client(selected){
        auto k=r.kind;auto v4=r.family==4;
        f.filterKey=id(trial,r.family,k);f.layerKey=layer(r.family);f.subLayerKey=id(trial);
        name=wstring(L"FlClash Guard / ")+label(k)+(v4?L" IPv4":L" IPv6");
        f.displayData.name=name.data();
        f.weight.type=FWP_UINT64;f.weight.uint64=&weight;
        weight=k==Block?1:(k==Pause?100:50+static_cast<unsigned>(k));
        f.action.type=k==Block?FWP_ACTION_BLOCK:FWP_ACTION_PERMIT;
        // Non-callout permit/block filters must have zero rawContext.
        if(k==Pause){
            expires=until;
            f.providerData.size=sizeof(expires);
            f.providerData.data=reinterpret_cast<UINT8*>(&expires);
        }
        auto condition=[&](const GUID& field,FWP_DATA_TYPE type)->FWP_CONDITION_VALUE0&{
            auto &v=c[f.numFilterConditions++];v.fieldKey=field;v.matchType=FWP_MATCH_EQUAL;
            v.conditionValue.type=type;f.filterCondition=c;return v.conditionValue;
        };
        switch(k){
        case Loop:
            condition(FWPM_CONDITION_FLAGS,FWP_UINT32).uint32=FWP_CONDITION_FLAG_IS_LOOPBACK;
            c[0].matchType=FWP_MATCH_FLAGS_ALL_SET;break;
        case Core:
            f.providerData.size=sizeof(client);f.providerData.data=reinterpret_cast<UINT8*>(&client);
            condition(FWPM_CONDITION_ALE_APP_ID,FWP_BYTE_BLOB_TYPE).byteBlob=app;break;
        case Tun: condition(FWPM_CONDITION_IP_LOCAL_INTERFACE,FWP_UINT64).uint64=&luid;break;
        case Dhcp:
            condition(FWPM_CONDITION_IP_PROTOCOL,FWP_UINT8).uint8=IPPROTO_UDP;
            condition(FWPM_CONDITION_IP_LOCAL_PORT,FWP_UINT16).uint16=v4?68:546;
            condition(FWPM_CONDITION_IP_REMOTE_PORT,FWP_UINT16).uint16=v4?67:547;break;
        case RouterSolicit:case RouterAdvert:case NeighborSolicit:case NeighborAdvert:
            condition(FWPM_CONDITION_IP_PROTOCOL,FWP_UINT8).uint8=IPPROTO_ICMPV6;
            condition(FWPM_CONDITION_ICMP_TYPE,FWP_UINT16).uint16=(UINT16)(133+k-RouterSolicit);break;
        default:break;
        }
    }
    Filter(const Filter&)=delete;
    void add(HANDLE engine){check(FwpmFilterAdd0(engine,&f,ownSecurity(),nullptr),name.c_str());}
};
bool hasLayer(HANDLE engine,bool trial){
    GUID g=id(trial);WfpMem<FWPM_SUBLAYER0> v;
    auto status=FwpmSubLayerGetByKey0(engine,&g,&v.p);
    if(status==DWORD(FWP_E_SUBLAYER_NOT_FOUND))return false;
    check(status,L"无法读取筛选子层");return true;
}
bool get(HANDLE engine,bool trial,Rule rule,UINT64* context=nullptr,const FWP_BYTE_BLOB* expected=nullptr){
    if(context)*context=0;
    GUID g=id(trial,rule.family,rule.kind);WfpMem<FWPM_FILTER0> v;
    DWORD rc=FwpmFilterGetByKey0(engine,&g,&v.p);
    if(rc==FWP_E_FILTER_NOT_FOUND)return false;
    check(rc,L"无法读取筛选规则");
    auto &f=*v.p;
    if(f.subLayerKey!=id(trial)||f.layerKey!=layer(rule.family)||
       f.action.type!=FWP_ACTION_TYPE(rule.kind==Block?FWP_ACTION_BLOCK:FWP_ACTION_PERMIT)||
       ((rule.kind==Block||rule.kind==Pause)&&f.numFilterConditions!=0) ||
       (f.flags&FWPM_FILTER_FLAG_DISABLED))throw Error{ERROR_INVALID_DATA,L"规则状态异常"};
    if(rule.kind==Tun){
        if(f.numFilterConditions!=1||f.filterCondition[0].fieldKey!=FWPM_CONDITION_IP_LOCAL_INTERFACE||
           f.filterCondition[0].conditionValue.type!=FWP_UINT64||!f.filterCondition[0].conditionValue.uint64)
            throw Error{ERROR_INVALID_DATA,L"TUN 规则无法识别"};
        if(context)*context=*f.filterCondition[0].conditionValue.uint64;
    }
    if(rule.kind==Core){
        if(f.numFilterConditions!=1||f.filterCondition[0].fieldKey!=FWPM_CONDITION_ALE_APP_ID||
           f.filterCondition[0].matchType!=FWP_MATCH_EQUAL||f.filterCondition[0].conditionValue.type!=FWP_BYTE_BLOB_TYPE||
           !f.filterCondition[0].conditionValue.byteBlob)throw Error{ERROR_INVALID_DATA,L"核心规则无法识别"};
        auto actual=f.filterCondition[0].conditionValue.byteBlob;
        if(expected&&(!actual->data||actual->size!=expected->size||memcmp(actual->data,expected->data,actual->size)))
            throw Error{ERROR_INVALID_DATA,L"核心路径与实际放行规则不一致"};
        // Older releases did not tag the single FlClash core.
        if(f.providerData.size){
            if(f.providerData.size!=1||!f.providerData.data||*f.providerData.data>BYTE(Client::FlHelper))
                throw Error{ERROR_INVALID_DATA,L"无法识别保护客户端"};
            if(context)*context=*f.providerData.data;
        }
    }
    if(context&&rule.kind==Pause){
        if(f.providerData.size!=sizeof(UINT64)||!f.providerData.data)
            throw Error{ERROR_INVALID_DATA,L"无法读取放行时间"};
        memcpy(context,f.providerData.data,sizeof(UINT64));
    }
    return true;
}
template<class Lookup>State readRules(bool trial,Lookup read){
    State s={trial?Mode::Trial:Mode::On};
    UINT64 v6=0;
    bool a=read(Rule{4,Tun},&s.luid),b=read(Rule{6,Tun},&v6);
    if(a!=b||s.luid!=v6)return {Mode::Fault};
    UINT64 app4=0,app6=0;
    if(!read(Rule{4,Core},&app4)||!read(Rule{6,Core},&app6)||app4!=app6||app4>BYTE(Client::FlHelper))return {Mode::Fault};
    s.client=Client(app4);
    for(auto r:plan(0))if(r.kind!=Core&&!read(r,nullptr))return {Mode::Fault};
    if(!trial){
        UINT64 pause6=0;
        a=read(Rule{4,Pause},&s.until);b=read(Rule{6,Pause},&pause6);
        if(a!=b||pause6!=s.until)return {Mode::Fault};
        if(a)s.mode=Mode::Paused;
    }
    return s;
}
State status(HANDLE engine){
    bool trial=hasLayer(engine,true);
    if(!trial&&!hasLayer(engine,false))return {Mode::Off};
    return readRules(trial,[&](Rule r,UINT64 *ctx){return get(engine,trial,r,ctx);});
}
void erase(HANDLE h,Rule r){
    GUID g=id(false,r.family,r.kind);
    auto rc=FwpmFilterDeleteByKey0(h,&g);
    if(rc!=FWP_E_FILTER_NOT_FOUND)check(rc,L"撤销本工具规则失败");
}
void removeOwn(Engine& e){
    e.transaction([&]{
        if(!hasLayer(e.h,false))return;
        for(auto r:plan(1))erase(e.h,r);
        GUID g=id(false);check(FwpmSubLayerDeleteByKey0(e.h,&g),L"删除子层失败，请先结束临时放行");
    });
}
void install(Engine& e,bool trial,UINT64 luid,FWP_BYTE_BLOB* app,bool dryRun=false,Client client=Client::Fl){
    e.transaction([&]{
        FWPM_SUBLAYER0 sub={};sub.subLayerKey=id(trial);
        sub.displayData.name=const_cast<LPWSTR>(trial?L"FlClash Guard / Trial":L"FlClash Guard");
        sub.weight=0x7e00;
        check(FwpmSubLayerAdd0(e.h,&sub,ownSecurity()),L"创建保护子层失败");
        for(auto r:plan(luid))Filter(r,trial,luid,app,0,client).add(e.h);
        if(dryRun){
            for(unsigned family:{4u,6u}){
                UINT64 bound=0,until=0,core=0;
                Filter({family,Pause},trial,0,nullptr,12345).add(e.h);
                if(!get(e.h,trial,{family,Core},&core,app)||core!=BYTE(client)||
                   !get(e.h,trial,{family,Tun},&bound)||bound!=luid||
                   !get(e.h,trial,{family,Pause},&until)||until!=12345)
                    throw Error{ERROR_INVALID_DATA,L"预检事务内读取失败"};
            }
        }
    },dryRun);
}
void appId(Client c,WfpMem<FWP_BYTE_BLOB>& app){
    check(FwpmGetAppIdFromFileName0(coreFile(c).c_str(),&app.p),L"无法识别代理核心文件");
}
bool needsCoreSwitch(const State& current,const Net& net){
    return net.ready()&&net.client!=current.client;
}
bool rebind(Engine& e,const Net& net){
    const auto current=status(e.h);
    if(current.mode==Mode::Fault)throw Error{ERROR_INVALID_DATA,L"规则不完整，暂缓更新网卡"};
    if(current.mode!=Mode::On&&current.mode!=Mode::Paused)return false;
    UINT64 luid=net.ready()?net.luid:0;
    bool switchCore=needsCoreSwitch(current,net);
    if(!switchCore&&luid==current.luid)return false;
    WfpMem<FWP_BYTE_BLOB> app;
    if(switchCore)appId(net.client,app);
    bool changed=false;
    e.transaction([&]{
        // A concurrent repair, pause or manual stop wins. Never write a stale plan.
        if(!hasLayer(e.h,false)||status(e.h)!=current)return;
        for(auto family:{4u,6u}){
            if(switchCore){
                erase(e.h,{family,Core});
                Filter({family,Core},false,0,app.p,0,net.client).add(e.h);
                UINT64 selected=0;
                if(!get(e.h,false,{family,Core},&selected,app.p)||selected!=BYTE(net.client))
                    throw Error{ERROR_INVALID_DATA,L"核心路径切换校验失败"};
            }
            erase(e.h,{family,Tun});
            if(luid)Filter({family,Tun},false,luid,nullptr).add(e.h);
        }
        changed=true;
    });
    if(changed&&switchCore)journal::write(true,L"已同步切换双栈核心路径和虚拟网卡");
    else if(changed)journal::write(true,luid?L"已更新双栈虚拟网卡放行，保留默认拦截":L"已收回虚拟网卡放行，保留默认拦截");
    return changed;
}
void validate(bool interactive){
    Engine stat;
    if(status(stat.h).mode!=Mode::Off)throw Error{ERROR_BUSY,L"请在未开启保护时检查规则"};
    auto n=network(true);
    if(!n.ready())throw Error{ERROR_NOT_READY,L"请检查代理核心路径，确保 IPv4 和 IPv6 经过同一虚拟网卡"};
    WfpMem<FWP_BYTE_BLOB> app;
    appId(n.client,app);
    Engine trial(true);
    install(trial,true,n.luid,app.p,true,n.client);
    install(stat,false,n.luid,app.p,true,n.client);
    if(status(stat.h).mode!=Mode::Off)throw Error{ERROR_INVALID_DATA,L"预检后状态变化，请核查"};
    if(interactive)report(L"检查通过",L"可以试用保护。检查用的规则已撤销，保护尚未开启。");
}
void drops(){
    Engine e;auto s=status(e.h);
    if(s.mode==Mode::Off){report(L"没有保护规则",L"只能查看当前保护规则命中的 Windows 事件。");return;}
    UINT64 filters[2]={};
    for(int i=0;i<2;i++){
        auto g=id(s.mode==Mode::Trial,i==0?4:6,Block);
        WfpMem<FWPM_FILTER0> block;
        check(FwpmFilterGetByKey0(e.h,&g,&block.p),L"无法读取拦截规则");
        filters[i]=block.p->filterId;
    }
    FWPM_NET_EVENT_ENUM_TEMPLATE0 query={};
    GetSystemTimeAsFileTime(&query.endTime);ULARGE_INTEGER t={};
    t.LowPart=query.endTime.dwLowDateTime;t.HighPart=query.endTime.dwHighDateTime;
    t.QuadPart-=900ULL*10000000;
    query.startTime={t.LowPart,t.HighPart};
    HANDLE enumeration=nullptr;
    check(FwpmNetEventCreateEnumHandle0(e.h,&query,&enumeration),L"无法读取 Windows 网络事件");
    std::vector<std::pair<UINT64,wstring>> rows;
    for(int page=0;page<16;page++){
        WfpMem<FWPM_NET_EVENT0*> buf;
        UINT32 count=0;
        check(FwpmNetEventEnum0(e.h,enumeration,256,&buf.p,&count),L"无法枚举网络事件");
        for(UINT32 i=0;i<count;i++){
            auto ev=buf.p[i];
            if(ev->type!=FWPM_NET_EVENT_TYPE_CLASSIFY_DROP||!ev->classifyDrop)continue;
            auto fid=ev->classifyDrop->filterId;
            if(fid!=filters[0]&&fid!=filters[1])continue;
            auto &hdr=ev->header;auto &app=hdr.appId;
            wstring name=L"未知进程";
            if((hdr.flags&FWPM_NET_EVENT_FLAG_APP_ID_SET)&&app.data&&app.size>=2){
                auto raw=reinterpret_cast<LPCWSTR>(app.data);
                wstring full(raw,wcsnlen_s(raw,app.size/sizeof(wchar_t)));
                name=full.substr(full.find_last_of(L"\\/")+1,50);
            }
            FILETIME local={};SYSTEMTIME st={};
            FileTimeToLocalFileTime(&hdr.timeStamp,&local);FileTimeToSystemTime(&local,&st);
            wchar_t pre[48];swprintf_s(pre,L"%02d:%02d:%02d    IPv%d    ",st.wHour,st.wMinute,st.wSecond,fid==filters[0]?4:6);
            t.LowPart=hdr.timeStamp.dwLowDateTime;t.HighPart=hdr.timeStamp.dwHighDateTime;
            rows.emplace_back(t.QuadPart,wstring(pre)+name);
        }
        if(count<256)break;
    }
    FwpmNetEventDestroyEnumHandle0(e.h,enumeration);
    std::sort(rows.rbegin(),rows.rend());
    wstring out;
    if(rows.empty())out+=L"Windows 没有返回匹配事件。";
    for(size_t i=0;i<std::min<size_t>(rows.size(),12);i++)out+=rows[i].second+L"\n";
    if(panelPid)sendResult(L"拦截记录",out);
    else report(L"近 15 分钟 · 当前规则的拦截记录",out+L"\n只读 Windows 已有的事件缓存，最多显示 12 条。记录可能缺失。");
}
struct Countdown {UINT64 deadline;HANDLE cancel;bool trial;int shown=-1;};
HRESULT CALLBACK tick(HWND win,UINT msg,WPARAM,LPARAM,LONG_PTR ptr){
    auto &c=*reinterpret_cast<Countdown*>(ptr);
    if(msg==TDN_CREATED)positionCountdown(win);
    if(msg==TDN_TIMER||msg==TDN_CREATED){
        auto now=GetTickCount64();
        if(now>=c.deadline||(c.cancel&&WaitForSingleObject(c.cancel,0)==WAIT_OBJECT_0)){
            PostMessageW(win,TDM_CLICK_BUTTON,IDCANCEL,0);return S_OK;
        }
        int left=int((c.deadline-now+999)/1000);
        if(left!=c.shown){
            c.shown=left;
            wstring txt=to_wstring(left)+(c.trial?L" 秒后自动撤销试用":L" 秒后自动恢复保护");
            SendMessageW(win,TDM_SET_ELEMENT_TEXT,TDE_FOOTER,(LPARAM)txt.c_str());
        }
    }
    return S_OK;
}
bool countdown(Countdown c){
    TASKDIALOG_BUTTON choices[]={{101,L"保留保护"},{IDCANCEL,c.trial?L"撤销试用":L"立即恢复保护"}};
    TASKDIALOGCONFIG cfg={sizeof(cfg)};
    cfg.dwFlags=TDF_ALLOW_DIALOG_CANCELLATION|TDF_CALLBACK_TIMER|TDF_SIZE_TO_CONTENT;
    cfg.pszWindowTitle=TITLE;cfg.pszMainIcon=TD_SHIELD_ICON;
    cfg.pszMainInstruction=c.trial?L"先试一下能不能上网":L"已暂停保护 10 分钟";
    cfg.pszContent=c.trial?
        L"请打开常用网页。能上网就点「保留保护」，打不开就点「撤销试用」。\n\n保留后，退出代理会限制联网。登录自动保护可在「更多」中单独设置。":
        L"应用现在可以直接联网。关闭这个窗口即可提前恢复保护。";
    cfg.pszFooter=L"倒计时";cfg.cButtons=c.trial?2:1;cfg.pButtons=choices+(c.trial?0:1);
    cfg.nDefaultButton=IDCANCEL;cfg.pfCallback=tick;cfg.lpCallbackData=(LONG_PTR)&c;
    int result=0;check(TaskDialogIndirect(&cfg,&result,nullptr,nullptr),L"无法显示计时窗口");
    return result==101&&GetTickCount64()<c.deadline;
}
// Re-open the non-dynamic management session on failure. The default blocks
// stay installed. Always re-read the rules and the route before trying again.
template<class Probe,class Wait,class Signal>
void monitorLoop(Probe probe,Wait wait,Signal signal){
    unsigned failures=0;
    for(;;){
        auto started=GetTickCount64();
        try{
            if(!probe(failures!=0))return;
            if(failures)signal(nullptr,failures,0);
            failures=0;
        }catch(const Error& err){
            ++failures;
            if(failures<=3||failures%20==0)
                signal(&err,failures,DWORD(GetTickCount64()-started));
        }
        wait(failures?std::min(15000u,1000u<<std::min(4u,failures-1)):2400u);
    }
}
bool recoveryTest(){
    int calls=0,notices=0,recovered=0,delays=0;
    bool ok=true;
    monitorLoop([&](bool reopen){
        ++calls;
        ok=ok&&(reopen==(calls>1&&calls<=7));
        if(calls<=6)throw Error{DWORD(FWP_E_TIMEOUT),L"simulation"};
        return calls<8;
    },[&](DWORD delay){
        const DWORD expected[]={1000,2000,4000,8000,15000,15000,2400};
        ok=ok&&delays<7&&delay==expected[delays];++delays;
    },[&](const Error* err,unsigned count,DWORD){
        if(err)++notices;else if(count==6)++recovered;
    });
    return ok&&calls==8&&delays==7&&notices==3&&recovered==1;
}
#include "drop_counts.h"
void monitor(Engine& e){
    Handle singleton(CreateMutexW(nullptr,FALSE,journal::primaryName));
    if(!singleton.h)throw Error{GetLastError(),L"无法创建监测标记"};
    bool duplicate=GetLastError()==ERROR_ALREADY_EXISTS;
    if(duplicate)return;
    Handle retry;
    DropCounts counts;
    journal::write(true,L"后台监测启动");
    bool first=true;
    monitorLoop([&](bool reopen){
        if(reopen)e.connect();
        if(!hasLayer(e.h,false))return false;
        auto n=network(true);
        bool changed=rebind(e,n);
        counts.poll(e.h);
        if(first||changed||reopen){
            journal::write(true,n.ready()?L"已核对双栈路由和网卡放行规则":L"双栈未就绪，等待代理恢复");
            first=false;
        }
        return true;
    },[](DWORD delay){Sleep(delay);},[&](const Error* err,unsigned count,DWORD elapsed){
        if(err){
            if(!retry.h)retry.h=CreateMutexW(nullptr,FALSE,journal::retryName);
            journal::write(true,err->step.c_str(),err->code,count,elapsed);
        }else{
            if(retry.h){CloseHandle(retry.h);retry.h=nullptr;}
            journal::write(true,L"已重连 Windows 筛选引擎，监测恢复");
        }
    });
    journal::write(true,L"保护子层已移除，监测结束");
}
void start(bool login){
    Engine permanent;
    if(status(permanent.h).mode!=Mode::Off)throw Error{ERROR_BUSY,L"保护已开启或需要先恢复网络"};
    WfpMem<FWP_BYTE_BLOB> app;
    {
        Engine trial(true);
        Handle cancel(CreateEventW(nullptr,TRUE,FALSE,CANCEL_EVENT));
        if(!cancel.h)check(GetLastError(),L"创建试用撤销信号失败");
        Net n=network(true);
        if(!n.ready())throw Error{ERROR_NOT_READY,L"请先打开一个代理客户端的虚拟网卡（TUN），等首页显示「已就绪」后再试。"};
        appId(n.client,app);
        install(trial,true,n.luid,app.p,false,n.client);
        if(status(trial.h).mode!=Mode::Trial)throw Error{ERROR_INVALID_DATA,L"无法核对试用规则"};
        // Only the installed, user-approved task skips the manual trial dialog.
        if(!login&&!countdown({GetTickCount64()+60000,cancel.h,true}))return;
        if(WaitForSingleObject(cancel.h,0)!=WAIT_TIMEOUT)return;
        Net current=network(true);
        if(!current.ready()||current.luid!=n.luid||current.client!=n.client||current.pid!=n.pid)throw Error{ERROR_RETRY,L"开启期间接口或核心已变化，已取消"};
        // Overlap the two sublayers. Closing the trial session only removes its dynamic rules.
        install(permanent,false,n.luid,app.p,false,n.client);
    }
    try {
        if(status(permanent.h).mode!=Mode::On)throw Error{ERROR_INVALID_DATA,L"保护规则校验失败"};
    }catch(...){removeOwn(permanent);throw;}
    monitor(permanent);
}
void startAtLogon(){
    using namespace login_task;
    Task task;
    if(_wcsicmp(module().c_str(),task.image.c_str())||task.read()!=Status::On)
        throw Error{ERROR_INVALID_DATA,L"登录保护任务与已安装程序不匹配"};
    journal::write(true,L"登录保护启动，等待代理双栈就绪");
    for(;;){
        auto decision=decide(inspect().mode,network(true));
        if(decision==Decision::Exit){
            journal::write(true,L"已有保护状态，本次登录不重复开启");return;
        }
        if(task.read()!=Status::On){journal::write(true,L"登录任务已取消，停止等待");return;}
        if(decision==Decision::Start){
            try{start(true);return;}
            catch(const Error& err){
                if(err.code!=ERROR_NOT_READY&&err.code!=ERROR_RETRY)throw;
            }
        }
        Sleep(2500);
    }
}
void pauseGuard(){
    Engine pause(true);
    if(status(pause.h).mode!=Mode::On)throw Error{ERROR_NOT_READY,L"请先开启保护"};
    Handle cancel(CreateEventW(nullptr,TRUE,FALSE,CANCEL_EVENT));
    if(!cancel.h)check(GetLastError(),L"创建恢复信号失败");
    UINT64 until=GetTickCount64()+600000;
    pause.transaction([&]{
        for(auto family:{4u,6u})Filter({family,Pause},false,0,nullptr,until).add(pause.h);
    });
    if(status(pause.h).mode!=Mode::Paused)throw Error{ERROR_INVALID_DATA,L"放行状态核对失败"};
    countdown({until,cancel.h,false});
}
}
State inspect(){
    try{Engine e;return status(e.h);}
    catch(const Error& x){return {Mode::Unknown,0,0,x.code};}
    catch(...){return {Mode::Unknown,0,0,ERROR_UNHANDLED_EXCEPTION};}
}
int worker(const wstring& arg,DWORD trayPid,UINT64 request){
    panelPid=trayPid;panelRequest=request;
    try{
        if(arg==login_task::argument)startAtLogon();
        else if(arg==L"--enable-login"||arg==L"--disable-login"){
            login_task::Task task;
            bool enable=arg==L"--enable-login";
            if(enable)task.enable();else task.disable();
            journal::write(true,enable?L"已开启登录自动保护":L"已关闭登录自动保护");
            if(enable&&inspect().mode==Mode::On){
                // Validate the installed action on an already protected system: it should just exit.
                login_task::ComPtr<IRunningTask> run;
                auto hr=task.existing->Run({},&run);
                if(FAILED(hr))journal::write(true,L"已注册但任务启动验证失败",DWORD(hr));
            }
            if(panelPid)sendResult(enable?L"登录自动保护已开启":L"已关闭登录自动保护",
                enable?L"下次登录会等待代理接管 IPv4 和 IPv6，再自动开启保护。等待期间仍可能直连。":L"下次登录不再自动开启保护。当前保护不变。");
        }
        else if(arg==L"--arm")start(false);
        else if(arg==L"--validate"||arg==L"--validate-only")validate(arg==L"--validate");
        else if(arg==L"--drops")drops();
        else if(arg==L"--pause")pauseGuard();
        else if(arg==L"--resume"||arg==L"--recover"||arg==L"--off"){
            Engine e;
            Handle event(OpenEventW(EVENT_MODIFY_STATE,FALSE,CANCEL_EVENT));
            if(event.h)SetEvent(event.h);
            for(int i=0;i<40&&(get(e.h,false,{4,Pause})||hasLayer(e.h,true));i++)Sleep(100);
            if(arg==L"--resume"){
                if(get(e.h,false,{4,Pause}))throw Error{ERROR_BUSY,L"请关闭临时放行窗口"};
                if(panelPid)sendResult(L"已恢复保护",L"临时放行已结束。");
                return 0;
            }
            removeOwn(e);
            if(hasLayer(e.h,true))throw Error{ERROR_BUSY,L"请关闭正在倒计时的试用窗口，撤销临时规则"};
            if(arg==L"--recover")report(L"已解除保护",L"FlClash Guard 的保护规则已解除。其他防火墙规则保持不变。");
            else if(panelPid)sendResult(L"已关闭保护",L"现在允许应用直接上网。");
        }else if(arg==L"--refresh"){
            Engine e;if(status(e.h).mode!=Mode::On)throw Error{ERROR_NOT_READY,L"未开启保护"};
            Net n=network(true);
            Handle current(OpenMutexW(SYNCHRONIZE,FALSE,journal::primaryName));
            if(current.h)rebind(e,n);
            if(panelPid)sendResult(L"已重新检查网卡",n.ready()?wstring(L"已识别 ")+clientName(n.client)+L" 虚拟网卡。":L"仍在等待代理连接。");
            if(!current.h)monitor(e);
        }else return 2;
        return 0;
    }catch(const Error& x){
        journal::write(true,x.step.c_str(),x.code);
        if(arg==login_task::argument||arg==L"--validate-only")return static_cast<int>(x.code);
        if(arg==L"--enable-login"||arg==L"--disable-login"){
            if(panelPid)sendResult(L"请核对登录任务",explain(x));
            return static_cast<int>(x.code);
        }
        auto text=explain(x)+(arg==L"--validate"?L"\n预检未提交规则。":L"\n请点击左下角网速检查保护状态。如仍受限，可使用紧急恢复或重启电脑。");
        report(L"操作失败",text,true);return static_cast<int>(x.code);
    }
}
int policyTests(){
    int bad=recoveryTest()?0:1;
    std::vector<Net> adapters={{11,0,1,false,false,Client::Fl},{22,0,2,false,false,Client::Verge}};
    auto select=[&](Cores p,UINT64 a,UINT64 b){return chooseClient(p,adapters,a,b);};
    auto fl=select({100,200,0},11,11),vg=select({100,200,0},22,22),alpha=select({0,0,300},22,22);
    if(!fl.ready()||fl.client!=Client::Fl||!vg.ready()||vg.client!=Client::Verge||vg.pid!=200||
       !alpha.ready()||alpha.client!=Client::Alpha||alpha.pid!=300)bad++;
    if(!select({100,200,0},11,22).conflict||select({100,200,0},11,22).ready()||
       select({0,200,300},22,22).ready()||select({100,0,0},22,22).ready()||
       select({0,200,0},22,0).ready()||select({},22,22).ready()||select({0,200,0},77,77).ready())bad++;
    auto helper=select({0,0,0,400},11,11);
    State legacy={Mode::On,11},updated=legacy;updated.client=Client::FlHelper;
    if(!helper.ready()||helper.client!=Client::FlHelper||helper.pid!=400||
       !needsCoreSwitch(legacy,helper)||!needsCoreSwitch(updated,fl)||needsCoreSwitch(updated,helper)||
       select({100,0,0,400},11,11).ready()||select({0,0,0,400},11,22).ready()||
       !matchesImage(Client::FlHelper,(programFiles()+L"\\FlClashHelperService\\FlClashCore.exe").c_str())||
       matchesImage(Client::FlHelper,coreFile(Client::Fl).c_str())||
       matchesImage(Client::FlHelper,L"C:\\Temp\\FlClashCore.exe")||
       clientFile(Client::Fl)!=clientFile(Client::FlHelper))bad++;
    MIB_IF_ROW2 testRow={};testRow.OperStatus=IfOperStatusUp;
    wcscpy_s(testRow.Description,L"FlClash Tunnel");wcscpy_s(testRow.Alias,L"FlClash");
    if(!knownTunnel(testRow,true)||knownTunnel(testRow,false))bad++;
    testRow.InterfaceAndOperStatusFlags.HardwareInterface=1;
    if(knownTunnel(testRow,true))bad++;
    testRow.InterfaceAndOperStatusFlags.HardwareInterface=0;
    wcscpy_s(testRow.Description,L"FlClash Tunnel Fake");
    if(knownTunnel(testRow,true))bad++;
    wcscpy_s(testRow.Description,L"Meta Tunnel");wcscpy_s(testRow.Alias,L"Mihomo");
    if(!knownTunnel(testRow,false)||knownTunnel(testRow,true))bad++;
    testRow.InterfaceAndOperStatusFlags.HardwareInterface=1;
    if(knownTunnel(testRow,false))bad++;
    for(auto c:clients){
        FWP_BYTE_BLOB app={};
        for(unsigned family:{4u,6u}){
            Filter f({family,Core},false,0,&app,0,c);
            if(f.f.providerData.size!=1||*f.f.providerData.data!=BYTE(c)||f.c[0].conditionValue.byteBlob!=&app)bad++;
        }
        auto bound=readRules(false,[&](Rule r,UINT64* ctx){
            if(r.kind==Core)*ctx=BYTE(c);
            return r.kind!=Pause&&r.kind!=Tun;
        });
        if(bound.mode!=Mode::On||bound.client!=c)bad++;
    }
    if(readRules(false,[](Rule r,UINT64* ctx){
        if(r.kind==Core)*ctx=r.family==4?0:1;
        return r.kind!=Pause&&r.kind!=Tun;
    }).mode!=Mode::Fault)bad++;
    // Missing pause rules must not reuse an interface identifier as a deadline.
    for(int tunMask=0;tunMask<4;tunMask++)for(int pauseMask=0;pauseMask<4;pauseMask++){
        auto r=readRules(false,[&](Rule it,UINT64* ctx){
            if(it.kind!=Tun&&it.kind!=Pause)return true;
            if(!((it.kind==Tun?tunMask:pauseMask)&(it.family==4?1:2)))return false;
            *ctx=it.kind==Tun?123456:678910;
            return true;
        });
        bool missingPair=(tunMask==1||tunMask==2||pauseMask==1||pauseMask==2);
        if(r.mode!=(missingPair?Mode::Fault:pauseMask?Mode::Paused:Mode::On))bad++;
    }
    for(bool trial:{false,true})for(UINT64 luid:{0ull,129ull}){
        auto rules=plan(luid);
        if(rules.size()!=(luid?14:12))bad++;
        for(unsigned family:{4u,6u}){
            int blocks=0,tuns=0,cores=0;std::vector<GUID> ids;
            FWP_BYTE_BLOB app={};
            for(auto r:rules)if(r.family==family){
                Filter x(r,trial,luid,&app);auto &f=x.f;
                if(f.rawContext!=0||f.subLayerKey==id(!trial)||f.layerKey!=layer(family)||std::find(ids.begin(),ids.end(),f.filterKey)!=ids.end())bad++;
                ids.push_back(f.filterKey);
                if(r.kind==Block){blocks++;if(f.action.type!=FWP_ACTION_BLOCK||f.numFilterConditions!=0)bad++;}
                else if(!f.numFilterConditions||f.action.type!=FWP_ACTION_PERMIT||x.weight<=1||x.weight>=100)bad++;
                if(r.kind==Tun){tuns++;if(*x.c[0].conditionValue.uint64!=luid)bad++;}
                if(r.kind==Core){cores++;if(x.c[0].conditionValue.byteBlob!=&app)bad++;}
                if(r.kind==Dhcp&&(x.c[0].conditionValue.uint8!=17||x.c[2].conditionValue.uint16!=(family==4?67:547)))bad++;
            }
            Filter pause({family,Pause},false,0,nullptr,1000);
            if(pause.weight!=100||pause.f.numFilterConditions||pause.f.rawContext!=0||pause.f.providerData.size!=8||pause.expires!=1000)bad++;
            if(blocks!=1||cores!=1||tuns!=(luid?1:0))bad++;
        }
    }
    return bad;
}
