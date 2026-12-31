#include "guard.h"
#include "startup.h"
#include "login_protection.h"
#include "journal.h"
#include "meter.h"
#include "traffic.h"
#include "exit_ip.h"
#include "panel_text.h"
#include "local_ipv6.h"
#include "offline_geo.h"
#include "flag_codes.h"
#include "updates.h"
#include "guard_alerts.h"
#include "profile_check.h"
#include <future>
#include <shlwapi.h>
#pragma comment(lib,"shlwapi.lib")
#include <dwmapi.h>
#include <windowsx.h>
#include <thread>
using namespace Gdiplus;
namespace {
constexpr int WIDTH=344,HEIGHT=370;
native6::Addresses localIPs;
offline::Pair localPlaces;
offline::Pair locateNetwork(const native6::Addresses& ips){
    wchar_t base[MAX_PATH]={};
    auto n=GetEnvironmentVariableW(L"LOCALAPPDATA",base,MAX_PATH);
    return offline::locate(ips.v4,ips.v6,n&&n<MAX_PATH?
        native6::tail(wstring(base)+L"\\FlClashGuard\\region-48.txt"):std::string{});
}
native6::Result native;
std::unique_ptr<Bitmap> flags;
IStream* flagStream=nullptr;
bool drawFlag(Graphics& g,const std::string& code,float x,float y){
    if(code.size()!=2)return false;
    if(!flags){
        auto h=FindResourceW(nullptr,MAKEINTRESOURCEW(101),RT_RCDATA);
        if(!h)return false;
        auto ptr=static_cast<const BYTE*>(LockResource(LoadResource(nullptr,h)));
        if(!ptr)return false;
        flagStream=SHCreateMemStream(ptr,SizeofResource(nullptr,h));
        if(!flagStream)return false;
        flags.reset(Bitmap::FromStream(flagStream));
    }
    if(!flags||flags->GetLastStatus()!=Ok)return false;
    for(int i=0;i<int((sizeof(flagCodes)-1)/2);i++){
        if(code.compare(0,2,flagCodes+2*i,2)!=0)continue;
        auto save=g.Save();
        g.SetInterpolationMode(InterpolationModeHighQualityBicubic);
        g.SetPixelOffsetMode(PixelOffsetModeHalf);
        auto rc=g.DrawImage(flags.get(),RectF(x,y,18,13.5f),float(i%16*64+1),float(i/16*48+1),62.f,46.f,UnitPixel);
        Pen border(Color(0x30000000),.5f);g.DrawRectangle(&border,x,y,18.f,13.5f);
        g.Restore(save);return rc==Ok;
    }
    return false;
}
constexpr DWORD WINDOW_STYLE=WS_POPUP;
constexpr DWORD WINDOW_EX=WS_EX_TOOLWINDOW|WS_EX_NOACTIVATE|WS_EX_TOPMOST;
constexpr UINT SHOW=WM_APP+5,IPDONE=WM_APP+6,REPORT=WM_APP+7;
constexpr DWORD white=0xfff4f8fe,muted=0xffa0afc3,blue=0xff87b4ff,green=0xff58deb1,amber=0xffffbd68,red=0xffff8889;
enum Action {None,Primary,CheckIP,More,Pause,Validate,Recover,Exit,Refresh,History,Tools,Open,Drops,Copy4,Copy6,Mask,
             Back,Previous,Next,Confirm,Notice,Waiting,Quit,Start,Resume,Stop,Local4,Local6,Versions,Install,OpenVerge,
             LaunchAtLogin,AutoProtect,ShowSpeed,Alerts,Background,AlertHistory,TurnOff,Settings,PanelLog,MonitorLog,TemplateCheck,
             Traffic,ImportHistory,MergeHistory,Older,Later,CalendarTab,DailyTab,YearTab,GoToday,
             ChooseDay=100,ChooseMonth=140};
constexpr auto alertKey=L"Software\\FlClashGuard";
alerts::Sample aiSample;
alerts::ExitWatch watch4,watch6;
bool unread=false;
unsigned missedScans=0;
wstring lastAlert;
profile_check::Watch profileWatch;
bool templateCheck=false;
bool profileRisk(){return profile_check::risk(profileWatch.status);}
bool alertActive(){return profileRisk()||aiSample.risk()!=0||watch4.local||watch6.local;}
bool alertBadge(){return unread||alertActive();}
HWND win=nullptr;
constexpr UINT UPDATE_DONE=WM_APP+12,STARTED=WM_APP+13;
updates::Release releaseInfo,offeredRelease;
bool updatePending=false,updateManual=false,installing=false;
updates::Handoff handoff;
bool swapped=false,restoreFailed=false;
wstring installedLoginVersion;
bool differentLoginVersion(){
    return !installedLoginVersion.empty()&&installedLoginVersion!=GUARD_VERSION_W;
}
std::thread updater;
updates::Release checkedRelease;
HWND widget=nullptr;
bool meterAnchor=false,meterHover=false;
bool showSpeed=true;
meter::Sample previousSpeed;
meter::Rate speed;
traffic::Book book;
traffic::Days pendingHistory;
DWORD preference(const wchar_t* path,const wchar_t* key,DWORD fallback){
    DWORD size=sizeof(DWORD),value=0;
    return RegGetValueW(HKEY_CURRENT_USER,path,key,RRF_RT_REG_DWORD,nullptr,&value,&size)==ERROR_SUCCESS?value:fallback;
}
UINT taskbarCreated;
State state;
Net net;
bool smoke=false,testNetwork=false;
using startup::Setting;
Setting loginSetting=Setting::Off;
using LoginStatus=login_task::Status;
LoginStatus protectionAtLogin=LoginStatus::Off;
wstring exe();
void readLogin(){
    if(!smoke){
        loginSetting=startup::read(startup::path(),exe());protectionAtLogin=login_task::status();
        installedLoginVersion.clear();
        if(protectionAtLogin==LoginStatus::On||protectionAtLogin==LoginStatus::Disabled){
            try{installedLoginVersion=updates::fileVersion(login_task::folder(login_task::account())+L"\\FlClashGuard.exe");}
            catch(...){}
        }
    }
}
float scale=1;
int hover=0,pressed=None;
std::vector<wstring> events,alertEvents;
std::vector<int> parents;
int page=None,offset=0,confirmAction=None;
wstring heading,body,confirmLabel;
std::vector<wstring> rows;
UINT64 requestId=0,replyDeadline=0;
// Only persistent pages are parents. Notices, prompts and worker results
// replace each other so Back never replays a confirmation or a pending task.
bool menuPage(int p){return p==More||p==Tools||p==Settings;}
void setPage(int next){
    if(next==Settings)readLogin();
    if(page==Notice&&confirmAction==MergeHistory)pendingHistory.clear();
    page=next;offset=0;hover=pressed=None;
    replyDeadline=0;
    rows.clear();confirmAction=None;
    if(win)InvalidateRect(win,nullptr,FALSE);
}
void navigate(int next){
    if(next==None)parents.clear();
    else if(next!=page&&(menuPage(page)||page==Alerts||page==Traffic))parents.push_back(page);
    setPage(next);
}
void goBack(){
    int next=parents.empty()?None:parents.back();
    if(!parents.empty())parents.pop_back();
    setPage(next);
}
void note(const wstring& title,const wstring& description,int id=None,const wstring& label=L""){
    navigate(Notice);heading=title;body=description;confirmAction=id;confirmLabel=label;
}
bool elevated(){
    BOOL admin=FALSE;SID_IDENTIFIER_AUTHORITY a=SECURITY_NT_AUTHORITY;PSID sid=nullptr;
    if(AllocateAndInitializeSid(&a,2,SECURITY_BUILTIN_DOMAIN_RID,DOMAIN_ALIAS_RID_ADMINS,0,0,0,0,0,0,&sid)){
        CheckTokenMembership(nullptr,sid,&admin);FreeSid(sid);
    }
    return admin!=FALSE;
}
wstring exe(){
    wchar_t path[32768]={};GetModuleFileNameW(nullptr,path,32768);return path;
}
bool runAdmin(const wstring& arg,bool fromPanel=false){
    auto file=exe();
    wstring parameters=arg;
    if(fromPanel){
        GUID token={};
        if(FAILED(CoCreateGuid(&token))){note(L"无法发起操作",L"请稍后重试。");return false;}
        memcpy(&requestId,&token,sizeof(requestId));
        parameters+=L" /panel "+to_wstring(GetCurrentProcessId())+L" "+to_wstring(requestId);
        navigate(Waiting);heading=L"正在处理";body=L"请在 Windows 授权窗口中确认。";
        UpdateWindow(win);
    }
    SHELLEXECUTEINFOW sh={sizeof(sh)};
    sh.fMask=SEE_MASK_NOASYNC|SEE_MASK_FLAG_NO_UI;sh.lpVerb=L"runas";sh.lpFile=file.c_str();
    sh.lpParameters=parameters.c_str();sh.nShow=SW_SHOWNORMAL;
    if(ShellExecuteExW(&sh)){
        if(fromPanel&&page==Waiting){
            replyDeadline=GetTickCount64()+30000;
            body=L"正在等待 Windows 返回结果…";InvalidateRect(win,nullptr,FALSE);
        }
        return true;
    }
    DWORD rc=GetLastError();
    if(fromPanel){
        requestId=0;
        note(rc==ERROR_CANCELLED?L"已取消":L"无法启动操作",rc==ERROR_CANCELLED?L"没有执行本次操作。":explain({rc,L"管理员授权失败"}));
        return false;
    }
    if(rc!=ERROR_CANCELLED)MessageBoxW(nullptr,explain({rc,L"无法启动管理操作"}).c_str(),TITLE,MB_ICONERROR);
    return false;
}
constexpr DWORD neutral=0xffb6c3d5;
bool monitorMissing=false,retrying=false;
bool monitorRetrying(){
    Handle signal(OpenMutexW(SYNCHRONIZE,FALSE,journal::retryName));
    return signal.h||GetLastError()==ERROR_ACCESS_DENIED;
}
bool monitorStopped(){
    Handle found(OpenMutexW(SYNCHRONIZE,FALSE,journal::primaryName));
    return !found.h&&GetLastError()==ERROR_FILE_NOT_FOUND;
}
enum class Health {Off,Trial,Paused,Ready,Waiting,Stopped,Retrying,Fault,Unknown};
Health health(){
    switch(state.mode){
    case Mode::Off:return Health::Off;
    case Mode::Trial:return Health::Trial;
    case Mode::Paused:return Health::Paused;
    case Mode::On:
        if(retrying)return Health::Retrying;
        if(monitorMissing)return Health::Stopped;
        return net.ready()&&state.luid==net.luid&&state.client==net.client?Health::Ready:Health::Waiting;
    case Mode::Fault:return Health::Fault;
    default:return Health::Unknown;
    }
}
bool updateAllowed(Health h,bool admin){
    return !admin&&(h==Health::Off||h==Health::Ready);
}
bool stillProtectedAs(const State& expected){
    if(inspect()!=expected)return false;
    if(expected.mode==Mode::Off)return true;
    if(expected.mode!=Mode::On||monitorRetrying())return false;
    Handle primary(OpenMutexW(SYNCHRONIZE,FALSE,journal::primaryName));
    if(!primary.h&&GetLastError()!=ERROR_ACCESS_DENIED)return false;
    auto n=network();
    return n.ready()&&n.luid==expected.luid&&n.client==expected.client;
}
struct Summary {wstring heading,desc,action;DWORD color;};
Summary summary(){
    switch(health()){
        case Health::Off:
            if(net.conflict)return {L"保护未开启",L"请只保留一个代理核心接管双栈路由",L"重新检查",amber};
            if(!net.ready())return {L"保护未开启",net.pid?L"请检查虚拟网卡和 IPv4、IPv6 路由":L"请先启动代理并开启虚拟网卡",L"重新检查",neutral};
            return {L"保护未开启",L"开启后，代理掉线时会阻止应用直接上网",L"开启保护",neutral};
        case Health::Trial:return {L"正在试用保护",L"请打开常用网页，能上网就点「保留保护」",L"查看试用说明",amber};
        case Health::Paused:{
            UINT64 now=GetTickCount64(),s=state.until>now?(state.until-now+999)/1000:0;
            wchar_t txt[80];swprintf_s(txt,L"%02llu:%02llu 后恢复，现在允许直接联网",s/60,s%60);
            return {L"保护已暂停",txt,L"立即恢复保护",amber};}
        case Health::Ready:
            if(profileRisk())return {L"配置有风险",L"请检查 FlClash 分流",L"打开 FlClash",amber};
            return {L"保护已开启",L"代理掉线时阻止直连",L"保护详情",green};
        case Health::Waiting:
            if(net.ready())return {L"网卡尚未放行",L"仍在拦截直连，部分应用可能断网",L"重新核对网卡",amber};
            return {L"等待代理连接",wstring(alerts::routeProblem(net))+L"，直连拦截仍在",L"重新检查",amber};
        case Health::Retrying:return {L"正在恢复监测",L"系统暂时繁忙，正在自动重试",L"查看最近状态",amber};
        case Health::Stopped:return {L"后台监测已停止",L"保护规则仍在，请恢复监测",L"恢复监测",red};
        case Health::Fault:return {L"保护异常",L"请先解除残留限制，再重新开启保护",L"解除网络限制",red};
        default:return {L"无法确认保护状态",L"请重新检查，或在「更多」中查看详情",L"重新检查",red};
    }
}
wstring connection(){
    if(net.conflict)return L"路由冲突";
    if(!net.pid)return L"未启动";
    if(profileRisk())return L"请检查";
    if(!net.luid)return L"未连接";
    if(!net.ready())return L"连接不完整";
    return L"已就绪";
}
wstring clientStatus(){
    if(net.conflict)return L"代理冲突";
    if(!net.pid&&state.mode==Mode::Off)return L"代理未启动";
    return wstring(clientName(net.pid?net.client:state.client))+L" "+connection();
}
#include "exit_cache.h"
ExitCache lookup;
bool masked=false;
int copied=None;
UINT64 copyUntil=0;
void checkIP(bool background=false);
void ensureHomeIP(bool opening=false){
    if(!smoke&&!lookup.busy()&&page==None&&(opening||IsWindowVisible(win))&&!lookup.freshIP(GetTickCount64()))checkIP();
}
struct View {
    State rules;Net path;Health condition;int screen,choice;bool risky=false;
    bool operator==(const View& v)const{
        return risky==v.risky&&rules==v.rules&&condition==v.condition&&screen==v.screen&&choice==v.choice&&path.luid==v.path.luid&&
               path.pid==v.path.pid&&path.v4==v.path.v4&&path.v6==v.path.v6&&path.client==v.path.client&&path.conflict==v.path.conflict;
    }
};
View view(){return {state,net,health(),page,confirmAction,profileRisk()};}
View painted={},pressedView={};
UINT64 hintUntil=0;
void record(const wstring& text,bool alert=false){
    SYSTEMTIME now;GetLocalTime(&now);wchar_t t[24];swprintf_s(t,L"%02d:%02d:%02d   ",now.wHour,now.wMinute,now.wSecond);
    if(events.size()>=14)events.erase(events.begin());events.emplace_back(wstring(t)+text);
    if(alert){
        if(!smoke)journal::write(false,text.c_str());
        if(alertEvents.size()>=14)alertEvents.erase(alertEvents.begin());
        alertEvents.push_back(events.back());
    }
}
void roundRect(Graphics& g,float x,float y,float w,float h,float rad,DWORD col){
    GraphicsPath p;float d=2*rad;
    p.AddArc(x,y,d,d,180,90);p.AddArc(x+w-d,y,d,d,270,90);
    p.AddArc(x+w-d,y+h-d,d,d,0,90);p.AddArc(x,y+h-d,d,d,90,90);p.CloseFigure();
    SolidBrush b{Color(col)};g.FillPath(&b,&p);
}
void text(Graphics& g,const wstring& s,float x,float y,float w,float h,float size,DWORD col,bool bold=false,int align=0,const wchar_t* face=L"Microsoft YaHei UI"){
    if(panel_text::collecting){
        panel_text::collecting->push_back({s,x,y,w,h,size,col,bold,align,face});return;
    }
    FontFamily family(face);Font f(&family,size,bold?FontStyleBold:FontStyleRegular,UnitPixel);
    StringFormat sf;sf.SetLineAlignment(StringAlignmentCenter);sf.SetAlignment(static_cast<StringAlignment>(align));
    sf.SetFormatFlags(StringFormatFlagsNoWrap);sf.SetTrimming(StringTrimmingEllipsisCharacter);
    SolidBrush b{Color(col)};g.DrawString(s.c_str(),-1,&f,RectF(x,y,w,h),&sf,&b);
}
void shield(Graphics& g,float x,float y,float sz,DWORD col,bool active){
    auto save=g.Save();g.TranslateTransform(x,y);g.ScaleTransform(sz/32,sz/32);
    GraphicsPath p;p.AddLine(16,1,29,6);p.AddBezier(29,6,30,20,27,25,16,31);
    p.AddBezier(16,31,5,25,2,20,3,6);p.CloseFigure();
    SolidBrush fill{Color(col)};g.FillPath(&fill,&p);
    Pen line(Color(0xff102139),3.1f);line.SetLineJoin(LineJoinRound);line.SetLineCap(LineCapRound,LineCapRound,DashCapRound);
    if(active){Point pts[]={{10,15},{14,19},{22,11}};g.DrawLines(&line,pts,3);}
    else g.DrawLine(&line,11,15,21,15);
    g.Restore(save);
}

struct Anchor {
    RECT icon={},host={};
};
Anchor anchor;

unsigned panelFlags=0;
unsigned leftClicks=0,rightClicks=0;
HWND foregroundAtOpen=nullptr;

ULONGLONG openedAt=0;
// The same bounds drive rendering, pointer input and DPI tests.
#include "panel.inl"
#include "traffic_tip.inl"

wstring meterNotice;
bool meterWarning=false;
UINT64 noticeUntil=0;
void notify(const wchar_t* description,bool warning){
    if(smoke)return;
    meterNotice=description;meterWarning=warning;noticeUntil=GetTickCount64()+6000;
}
#include "alert_watch.inl"
#include "monitoring.inl"

POINT middle(RECT r){return {(r.left+r.right)/2,(r.top+r.bottom)/2};}
bool visibleHost(HWND host,RECT &r){
    DWORD cloaked=0;
    if(!host||!IsWindowVisible(host)||IsIconic(host)||!GetWindowRect(host,&r)||IsRectEmpty(&r))return false;
    DwmGetWindowAttribute(host,DWMWA_CLOAKED,&cloaked,sizeof(cloaked));
    return !cloaked;
}
Anchor getAnchor(){
    Anchor a;
    if(!visibleHost(widget,a.icon)){
        RECT bar={};
        if(!GetWindowRect(FindWindowW(L"Shell_TrayWnd",nullptr),&bar))
            bar.top=GetSystemMetrics(SM_CYSCREEN);
        a.icon={bar.left,bar.top,bar.left+1,bar.top+1};
    }
    a.host=a.icon;return a;
}
RECT layout(const RECT& work,const Anchor& a,float density,float& factor){
    int gap=std::max(3,int(6*density+.5f));
    const RECT& bound=a.host;
    auto center=middle(a.icon);
    LONG space[]={bound.top-work.top,work.bottom-bound.bottom,bound.left-work.left,work.right-bound.right};
    int dir=0;
    float best=-1;
    for(int i=0;i<4;i++){
        float aw=float(i<2?work.right-work.left:space[i])-2*gap;
        float ah=float(i<2?space[i]:work.bottom-work.top)-2*gap;
        float fit=std::min({aw/WIDTH,ah/HEIGHT,density});
        if(fit>best){dir=i;best=fit;}
        if(fit>=density)break;
    }
    factor=std::max(best,.25f);
    int w=int(WIDTH*factor+.5f),h=int(HEIGHT*factor+.5f);
    LONG x=center.x-w/2,y=center.y-h/2;
    if(dir==0)y=bound.top-gap-h;
    if(dir==1)y=bound.bottom+gap;
    if(dir==2)x=bound.left-gap-w;
    if(dir==3)x=bound.right+gap;
    x=std::clamp(x,work.left+gap,std::max(work.left+gap,work.right-gap-w));
    y=std::clamp(y,work.top+gap,std::max(work.top+gap,work.bottom-gap-h));
    return {x,y,x+w,y+h};
}
void hidePanel(){
    navigate(None);
    KillTimer(win,2);
    ShowWindow(win,SW_HIDE);
    hintUntil=0;panelFlags&=~1U;
}
bool panelInFront(){
    RECT bounds={};
    return visibleHost(win,bounds)&&WindowFromPoint(middle(bounds))==win;
}
void raisePanel(){
    SetWindowPos(win,HWND_TOPMOST,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_NOACTIVATE|SWP_NOOWNERZORDER);
}
void place(){
    MONITORINFO mon={sizeof(mon)};
    auto monitor=MonitorFromRect(&anchor.icon,MONITOR_DEFAULTTONEAREST);
    if(!GetMonitorInfoW(monitor,&mon))return;
    UINT dpi=GetDpiForWindow(FindWindowW(L"Shell_TrayWnd",nullptr));
    if(!dpi)dpi=GetDpiForWindow(win);
    RECT r=layout(mon.rcWork,anchor,dpi/96.f,scale);
    SetWindowPos(win,nullptr,r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_NOACTIVATE|SWP_NOZORDER|SWP_SHOWWINDOW);
    raisePanel();
    RedrawWindow(win,nullptr,nullptr,RDW_INVALIDATE|RDW_UPDATENOW);
}
void showPanel(bool fromMeter=false){
    hideSpeedTip();
    if(fromMeter&&panelInFront()){hidePanel();return;}
    refresh(false,true);meterAnchor=fromMeter;
    anchor=getAnchor();
    navigate(None);
    ensureHomeIP(true);
    openedAt=GetTickCount64();
    foregroundAtOpen=GetForegroundWindow();
    place();
    panelFlags=(IsWindowVisible(win)?1U:0U)|(fromMeter?2U:0U);
    if(GetForegroundWindow()==foregroundAtOpen)panelFlags|=8U;
    SetTimer(win,2,75,nullptr);
}
void syncPanel(){
    if(copied&&GetTickCount64()>=copyUntil){copied=None;InvalidateRect(win,nullptr,FALSE);}
    if(!IsWindowVisible(win))return;
    if(meterAnchor&&!smoke&&!IsWindowVisible(widget)){hidePanel();return;}
    if(IsWindowVisible(widget)){
        auto updated=getAnchor();
        if(!EqualRect(&updated.icon,&anchor.icon)){anchor=updated;place();}
    }
    if(GetTickCount64()-openedAt<150)return;
    if((GetAsyncKeyState(VK_ESCAPE)&0x8000)!=0){hidePanel();return;}
    if((GetAsyncKeyState(VK_LBUTTON)|GetAsyncKeyState(VK_RBUTTON))&0x8000){
        RECT bounds;POINT p;
        GetWindowRect(win,&bounds);GetCursorPos(&p);
        if(!PtInRect(&bounds,p)&&!PtInRect(&anchor.icon,p))hidePanel();
    }
}
#include "speed_widget.inl"

void checkIP(bool background){
    if(installing||profileRisk()||!lookup.start(background))return;
    copied=None;
    InvalidateRect(win,nullptr,FALSE);
    for(unsigned bit:{1u,2u}){
        try{
            lookup.jobs[bit-1]=std::async(std::launch::async,[bit,window=win]{
                egress::Endpoint end;
                try{end=egress::get(bit==2);}catch(...){}
                PostMessageW(window,IPDONE,bit,0);
                return end;
            });
        }catch(...){PostMessageW(win,IPDONE,bit,0);}
    }
}
void finishTest(unsigned bit){
    if(!lookup.waiting(bit))return;
    refresh();
    auto& job=lookup.jobs[bit-1];
    egress::Endpoint end;
    if(job.valid())try{end=job.get();}catch(...){}
    auto done=lookup.complete(bit,std::move(end),GetTickCount64());
    if(done==ExitCache::Completed&&!smoke&&health()==Health::Ready&&!profileRisk()){
        compareExit();
        lookup.reschedule();
    }else if(done==ExitCache::Discarded)ensureHomeIP();
    InvalidateRect(win,nullptr,FALSE);
}
bool copyAddress(const wstring& value){
    if(value.empty()||masked)return false;
    const SIZE_T size=(value.size()+1)*sizeof(wchar_t);
    HGLOBAL mem=GlobalAlloc(GMEM_MOVEABLE,size);
    if(!mem)return false;
    void* target=GlobalLock(mem);
    if(!target){GlobalFree(mem);return false;}
    memcpy(target,value.c_str(),size);GlobalUnlock(mem);
    bool ok=false;
    if(OpenClipboard(win)){
        ok=EmptyClipboard()&&SetClipboardData(CF_UNICODETEXT,mem);
        CloseClipboard();
    }
    if(!ok)GlobalFree(mem);
    return ok;
}
void showHint(){
    hintUntil=GetTickCount64()+3500;
    hover=pressed=None;
    InvalidateRect(win,nullptr,FALSE);
}
View prompted={};
void ask(const wstring& title,const wstring& description,int command,const wstring& label){
    note(title,description,command,label);
    prompted=view();
}
void offer(){
    if(!updates::newer(releaseInfo)){
        if(releaseInfo.version.empty())note(L"检查更新失败",L"无法连接 GitHub 或更新签名无效，已保留当前版本。");
        else note(L"已是最新版本",L"FlClash Guard " GUARD_VERSION_W L"\n启动后及运行期间每 12 小时检查一次。只有确认安装才会下载新版程序。");
    }else if(!updateAllowed(health(),elevated()))
        note(L"发现新版 "+releaseInfo.label(),elevated()?L"请用普通权限打开面板后更新。":L"请等保护状态稳定后重试，无需关闭保护。");
    else{
        offeredRelease=releaseInfo;
        auto message=releaseInfo.notes.empty()?wstring(L"下载后将验证新版并保留旧版备份。"):releaseInfo.notes;
        message+=health()==Health::Ready?L"\n\n只重启面板，网络保护保持开启。":L"\n\n只重启面板，当前保护仍将关闭。";
        message+=L"\n启动失败时尝试恢复旧版。";
        ask(L"发现新版 "+releaseInfo.label(),message,Install,L"立即更新");
    }
}
void beginUpdate(bool install,bool manual){
    if(updatePending)return;
    if(install&&(!updateAllowed(health(),elevated())||!updates::newer(offeredRelease)||
        offeredRelease.hash!=releaseInfo.hash||offeredRelease.version!=releaseInfo.version||!stillProtectedAs(state))){
        note(L"暂不能更新",L"版本或保护状态已变化，请用普通权限重新检查。无需关闭保护。");return;
    }
    if(install&&book.dirty&&!book.blocked&&!book.save()){
        note(L"暂不能更新",L"流量记录保存失败，请检查磁盘空间后重试。");return;
    }
    swapped=restoreFailed=false;
    installing=install;updateManual=manual;
    if(manual){navigate(Versions);heading=install?L"正在更新面板":L"正在检查更新";body=install?L"正在下载、验证并启动新版。\n当前保护设置保持不变。":L"正在连接 GitHub…";}
    try{
        updatePending=true;
        updater=std::thread([release=offeredRelease,install,target=win,expected=state,file=exe()]{
            try{
                if(install){
                    auto data=updates::download(release);
                    if(!data.empty())swapped=updates::replace(file,release,data,
                        [expected]{return stillProtectedAs(expected);},restoreFailed);
                }
                else checkedRelease=updates::latest();
            }catch(...){checkedRelease={};}
            PostMessageW(target,UPDATE_DONE,0,0);
        });
    }catch(...){updatePending=installing=false;if(manual)note(L"稍后再试",L"无法启动更新检查。");}
}
void finishUpdate(){
    if(!updatePending)return;
    if(updater.joinable())updater.join();
    updatePending=false;
    if(installing){
        installing=false;
        if(swapped){
            journal::write(false,L"新版面板启动并核对保护状态，交接完成");
            DestroyWindow(win);return;
        }
        journal::write(false,restoreFailed?L"还原文件失败，检查程序目录中的备份":L"更新未完成，保留原面板");
        if(restoreFailed)note(L"请检查程序文件",L"还原文件失败，旧面板仍在运行。请核对程序目录中的 .bak 备份，暂勿退出面板。");
        else if(page==Versions)note(L"未安装更新",L"已保留原面板。请确认网络正常、程序目录可写且保护状态稳定后重试。");
        else notify(L"更新未完成",true);
    }else{
        bool failed=checkedRelease.version.empty();
        if(!failed)releaseInfo=std::move(checkedRelease);
        checkedRelease={};
        if(failed&&!updateManual)return;
        if(failed&&page==Versions)note(L"检查更新失败",L"无法连接 GitHub 或更新签名无效，已保留当前版本。");
        else if(updateManual&&page==Versions)offer();
        else if(updates::newer(releaseInfo))notify(L"发现新版本",false);
    }
    InvalidateRect(win,nullptr,FALSE);
}
#include "panel_actions.inl"

bool receiveResult(const COPYDATASTRUCT* data){
    if(!requestId||!data||data->dwData!=requestId||!data->lpData||
        data->cbData<4||data->cbData>8192||data->cbData%sizeof(wchar_t))return false;
    wstring response(static_cast<const wchar_t*>(data->lpData),data->cbData/sizeof(wchar_t));
    auto split=response.find(L'\n');
    if(split==wstring::npos||!split||split>48)return false;
    auto title=response.substr(0,split);
    requestId=0;
    record(title);
    readLogin();
    if(page!=Waiting){
        if(!IsWindowVisible(win))notify(title.c_str(),title==L"操作失败");
        return true;
    }
    if(title==L"拦截记录"){
        navigate(Drops);
        while(split!=wstring::npos&&split+1<response.size()&&rows.size()<12){
            auto pos=response.find(L'\n',split+1);
            if(pos>split+1)rows.push_back(response.substr(split+1,pos-split-1));
            split=pos;
        }
        if(rows.empty())rows.push_back(L"Windows 没有返回匹配事件。");
    }else note(title,response.substr(split+1));
    return true;
}
LRESULT CALLBACK proc(HWND h,UINT msg,WPARAM wp,LPARAM lp){
    if(taskbarCreated&&msg==taskbarCreated){hidePanel();updateMeter(true);return 0;}
    switch(msg){
    case STARTED:
        if(!handoff.token.empty()){
            if(!updateAllowed(health(),false)||!stillProtectedAs(state)||!handoff.acknowledge()){
                book.blocked=true;DestroyWindow(win);return 0;
            }
            handoff.token.clear();
            SetWindowTextW(win,TITLE);
            journal::write(false,L"网速面板启动 · 更新完成");
            notify(L"更新完成",false);
            updateMeter(true);
        }
        return 0;
    case SHOW:showPanel();return 0;
    case WM_COPYDATA:return receiveResult(reinterpret_cast<const COPYDATASTRUCT*>(lp));
    case REPORT:
        if(wp==14)return 256|(showSpeed?512:0)|(page==Settings?128:0)|(int(protectionAtLogin)<<4)|int(loginSetting);
        if(wp==11)return LRESULT(book.days.size());
        if(wp==12)return LRESULT(book.points.size());
        if(wp==13)return page==Traffic?1:page==Notice&&confirmAction==MergeHistory?2:page==More?3:0;
        if(wp==10)return 0x5354424C;
        if(wp==9)return 100+int(health());
        if(wp==8)return 100+int(profileWatch.status);
        if(wp==7)return (lookup.backgroundEnabled?1:0)|(aiSample.complete?2:0)|(unread?4:0)|
            (aiSample.running<<3)|(aiSample.risk()<<6)|(lookup.nextBackground?512:0)|(lookup.backgroundBatches<<10);
        if(wp==6)return lookup.queryBatches;
        if(wp==5)return (!localIPs.v4.empty()?1:0)|(egress::canonical(localIPs.v6)?2:0)|(egress::canonical(lookup.last.v6)?4:0)|
            (!native.time.empty()?8:0)|(!releaseInfo.version.empty()?16:0)|(updates::newer(releaseInfo)?32:0)|
            (!localPlaces.v4.code.empty()?64:0)|(!localPlaces.v6.code.empty()?128:0)|(localPlaces.v4.shared?256:0);
        if(wp==4)return (lookup.busy()?1:0)|(!lookup.last.v4.empty()?2:0)|(!lookup.last.v6.empty()?4:0)|
            (!lookup.last.country4.empty()?8:0)|(!lookup.last.country6.empty()?16:0);
        if(wp==3)return 1|(IsWindowVisible(widget)?2:0)|(speed.valid?4:0)|(meterAnchor?8:0);
        return wp==1?leftClicks:wp==2?rightClicks:panelFlags;
    case UPDATE_DONE:finishUpdate();return 0;
    case WM_TIMER:
        if(wp==4){
            SetTimer(win,4,43200000,nullptr);
            if(!smoke&&!updatePending)beginUpdate(false,false);
        }else if(wp==2)syncPanel();else if(wp==3){if(!installing){updateMeter();updateSpeedTip();}}else{refresh();sampleTick();}
        return 0;
    case WM_MOUSEACTIVATE:return MA_NOACTIVATE;
    case WM_DPICHANGED:
        if(IsWindowVisible(h))PostMessageW(h,WM_APP+9,0,0);
        return 0;
    case WM_APP+9:
        if(IsWindowVisible(h)){updateMeter(true);anchor=getAnchor();place();}
        return 0;
    case WM_DISPLAYCHANGE:hideSpeedTip();if(IsWindowVisible(h))hidePanel();return 0;
    case WM_PAINT:{
        PAINTSTRUCT ps;HDC dc=BeginPaint(h,&ps);RECT r;GetClientRect(h,&r);
        if(r.right&&r.bottom){
            panel_text::Surface frame(r.right,r.bottom);
            if(frame.bits){
                paintPanel(frame.dc,r.right,r.bottom,scale);
                BitBlt(dc,0,0,r.right,r.bottom,frame.dc,0,0,SRCCOPY);
            }else paintPanel(dc,r.right,r.bottom,scale);
        }
        EndPaint(h,&ps);return 0;}
    case WM_MOUSEMOVE:{
        int id=hit(GET_X_LPARAM(lp),GET_Y_LPARAM(lp));
        if(id!=hover){hover=id;InvalidateRect(h,nullptr,FALSE);}
        SetCursor(LoadCursorW(nullptr,id?IDC_HAND:IDC_ARROW));
        TRACKMOUSEEVENT ev={sizeof(ev),TME_LEAVE,h,0};TrackMouseEvent(&ev);return 0;}
    case WM_MOUSELEAVE:hover=0;InvalidateRect(h,nullptr,FALSE);return 0;
    case WM_LBUTTONDOWN:
        pressed=hit(GET_X_LPARAM(lp),GET_Y_LPARAM(lp));pressedView=painted;
        return 0;
    case WM_LBUTTONUP:{
        int id=pressed;pressed=None;
        if(!id)return 0;
        refresh();
        if(!(pressedView==view())||!(pressedView==painted)){
            navigate(None);showHint();return 0;
        }
        if(id==hit(GET_X_LPARAM(lp),GET_Y_LPARAM(lp)))action(id);
        return 0;
    }
    case WM_RBUTTONUP:action(More);return 0;
    case WM_KEYDOWN:if(wp==VK_ESCAPE)hidePanel();return 0;
    case IPDONE:finishTest(static_cast<unsigned>(wp));return 0;
    case WM_CLOSE:hidePanel();return 0;
    case WM_POWERBROADCAST:
        if(!smoke){
            if(wp==PBT_APMSUSPEND){book.save();hideSpeedTip();journal::write(false,L"系统准备睡眠");}
            if(wp==PBT_APMRESUMEAUTOMATIC){
                previousSpeed={};speed={};book.points.clear();
                journal::write(false,L"系统唤醒，重新核对保护");
                PostMessageW(h,WM_TIMER,1,0);
            }
        }
        return TRUE;
    case WM_QUERYENDSESSION:if(!smoke)book.save();return TRUE;
    case WM_DESTROY:{
        KillTimer(h,1);KillTimer(h,2);KillTimer(h,3);KillTimer(h,4);
        if(widget)DestroyWindow(widget);
        PostQuitMessage(0);return 0;}
    }
    return DefWindowProcW(h,msg,wp,lp);
}
#include "checks.inl"

int tray(bool show){
    Handle single(CreateMutexW(nullptr,FALSE,smoke?L"Local\\FlClashGuard.Test.6c13c9e7":L"Local\\FlClashGuard.Tray.6c13c9e7"));
    bool receiving=!handoff.token.empty();
    bool existing=GetLastError()==ERROR_ALREADY_EXISTS;
    if(receiving&&(!existing||!single.h||elevated()))return 5;
    if(!single.h||(existing&&!receiving)){
        if(smoke)return 4;
        HWND other=FindWindowW(CLASSNAME,TITLE);
        if(other){DWORD pid=0;GetWindowThreadProcessId(other,&pid);AllowSetForegroundWindow(pid);PostMessageW(other,SHOW,0,0);return 0;}
        return 1;
    }
    auto instance=GetModuleHandleW(nullptr);
    WNDCLASSW wc={};wc.hInstance=instance;wc.lpfnWndProc=proc;wc.lpszClassName=CLASSNAME;
    wc.hIcon=LoadIconW(instance,MAKEINTRESOURCEW(1));wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);
    if(!RegisterClassW(&wc))return 2;
    taskbarCreated=RegisterWindowMessageW(L"TaskbarCreated");
    win=CreateWindowExW(WINDOW_EX,CLASSNAME,smoke?L"Guard UI test":receiving?L"Guard update":TITLE,WINDOW_STYLE,0,0,WIDTH,HEIGHT,nullptr,nullptr,instance,nullptr);
    if(!win)return 3;
    DWORD corner=2;DwmSetWindowAttribute(win,DWMWA_WINDOW_CORNER_PREFERENCE,&corner,sizeof(corner));
    scale=GetDpiForWindow(win)/96.f;
    templateCheck=preference(alertKey,L"CheckFlClashTemplate",0)==1;
    lookup.backgroundEnabled=preference(alertKey,L"MonitorExit",0)==1;
    if(!smoke){
        showSpeed=preference(alertKey,L"ShowSpeed",1)!=0;
        readLogin();
        if(!receiving)journal::write(false,L"网速面板启动");
    }
    refresh(true);sampleTick();SetTimer(win,1,2000,nullptr);
    if(smoke)return runPanelTests();
    if(!elevated())book.open();else book.blocked=true;
    wc.lpfnWndProc=meterProc;wc.lpszClassName=meter::CLASS;wc.hCursor=LoadCursorW(nullptr,IDC_HAND);
    if(RegisterClassW(&wc)){
        if(!receiving)updateMeter(true);
        else if(!ensureMeter(FindWindowW(L"Shell_TrayWnd",nullptr)))return 6;
        SetTimer(win,3,1000,nullptr);
    }else if(receiving)return 6;
    SetTimer(win,4,15000,nullptr);
    if(receiving&&!PostMessageW(win,STARTED,0,0))return 7;
    if(show)showPanel();
    MSG msg;while(GetMessageW(&msg,nullptr,0,0)>0){TranslateMessage(&msg);DispatchMessageW(&msg);}
    if(updater.joinable())updater.join();
    if(!swapped)book.save();
    if(speedTip)DestroyWindow(speedTip);
    journal::write(false,L"网速面板退出");
    return 0;
}
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR cmd,int){
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    INITCOMMONCONTROLSEX controls={sizeof(controls),ICC_STANDARD_CLASSES};InitCommonControlsEx(&controls);
    CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    WSADATA ws;WSAStartup(MAKEWORD(2,2),&ws);
    ULONG_PTR token=0;GdiplusStartupInput input;GdiplusStartup(&token,&input,nullptr);
    int rc=0;wstring arg=cmd;
    DWORD panelPid=0;UINT64 panelRequest=0;
    auto suffix=arg.find(L" /panel ");
    if(suffix!=wstring::npos&&elevated()&&
       swscanf_s(arg.c_str()+suffix,L" /panel %lu %llu",&panelPid,&panelRequest)==2&&panelPid&&panelRequest)
        arg.resize(suffix);
    try{
        if(arg==L"--self-test"||arg==L"--probe")rc=diagnostics(arg==L"--probe");
        else if(arg==L"--meter-test")rc=meter::test();
        else if(arg==L"--update-test")rc=updates::test(true);
        else if(arg.rfind(updates::handoffArg,0)==0){
            handoff.token=arg.substr(wcslen(updates::handoffArg));
            rc=handoff.open(false)?tray(false):5;
        }
        else if(arg.rfind(L"--after-update ",0)==0){
            DWORD pid=wcstoul(arg.c_str()+15,nullptr,10);
            Handle old(OpenProcess(SYNCHRONIZE,FALSE,pid));
            if(old.h)WaitForSingleObject(old.h,10000);
            rc=tray(false);
        }
        else if(arg==L"--test-network"){smoke=testNetwork=true;rc=tray(false);}
        else if(arg==L"--preview"||arg==L"--preview-more"){navigate(arg==L"--preview-more"?More:None);rc=previewImage();}
        else if(arg==L"--ui-test"){smoke=true;rc=tray(false);}
        else if(arg==L"--panel-status"){
            HWND running=FindWindowW(CLASSNAME,TITLE);DWORD_PTR bits=0;
            if(!running||!SendMessageTimeoutW(running,REPORT,0,0,SMTO_ABORTIFHUNG,1000,&bits))rc=1;
            else{
                char buf[512];DWORD bytes;
                RECT wr={};GetWindowRect(running,&wr);
                sprintf_s(buf,"visible=%d from_meter=%d focus_kept=%d panel=%ld,%ld,%ld,%ld\n",
                    !!(bits&1),!!(bits&2),!!(bits&8),wr.left,wr.top,wr.right,wr.bottom);
                WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                if(IsWindowVisible(running)){
                    sprintf_s(buf,"front=%d topmost=%d minimized=%d\n",
                        WindowFromPoint(middle(wr))==running,!!(GetWindowLongPtrW(running,GWL_EXSTYLE)&WS_EX_TOPMOST),
                        !!IsIconic(running));
                    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                }
                DWORD_PTR left=0,right=0;
                DWORD_PTR probes=0;
                if(SendMessageTimeoutW(running,REPORT,10,0,SMTO_ABORTIFHUNG,1000,&probes)&&probes==0x5354424C){
                    DWORD_PTR days=0,points=0;
                    SendMessageTimeoutW(running,REPORT,11,0,SMTO_ABORTIFHUNG,1000,&days);
                    SendMessageTimeoutW(running,REPORT,12,0,SMTO_ABORTIFHUNG,1000,&points);
                    sprintf_s(buf,"channel=stable traffic_days=%llu graph_samples=%llu\n",days,points);
                    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                }
                if(SendMessageTimeoutW(running,REPORT,14,0,SMTO_ABORTIFHUNG,1000,&probes)&&(probes&256)){
                    sprintf_s(buf,"login_panel=%d login_protection=%d settings_open=%d show_speed=%d\n",int(probes&15),int((probes>>4)&7),!!(probes&128),!!(probes&512));
                    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                }
                if(SendMessageTimeoutW(running,REPORT,9,0,SMTO_ABORTIFHUNG,1000,&probes)&&probes>=100){
                    sprintf_s(buf,"monitor_missing=%d retrying=%d protection_ready=%d\n",probes==100+int(Health::Stopped),probes==100+int(Health::Retrying),probes==100+int(Health::Ready));
                    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                }
                if(SendMessageTimeoutW(running,REPORT,8,0,SMTO_ABORTIFHUNG,1000,&probes)&&probes>=100){
                    sprintf_s(buf,"config_checked=%d config_risk=%d config_status=%u\n",probes!=100,probes>101,unsigned(probes-100));
                    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                }
                if(SendMessageTimeoutW(running,REPORT,7,0,SMTO_ABORTIFHUNG,1000,&probes)){
                    sprintf_s(buf,"exit_watch=%d tcp_sample=%d unread=%d apps_mask=%u possible_direct=%u scheduled=%d bg_batches=%u\n",
                        !!(probes&1),!!(probes&2),!!(probes&4),unsigned(probes>>3)&7,unsigned(probes>>6)&7,!!(probes&512),unsigned(probes>>10));
                    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                }
                if(SendMessageTimeoutW(running,REPORT,6,0,SMTO_ABORTIFHUNG,1000,&probes)){
                    sprintf_s(buf,"ip_query_batches=%llu\n",probes);
                    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                }
                if(SendMessageTimeoutW(running,REPORT,1,0,SMTO_ABORTIFHUNG,1000,&left)&&
                   SendMessageTimeoutW(running,REPORT,2,0,SMTO_ABORTIFHUNG,1000,&right)){
                    sprintf_s(buf,"left=%llu right=%llu enabled=%d\n",left,right,!!IsWindowEnabled(running));
                    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                    DWORD_PTR status=0;
                    if(SendMessageTimeoutW(running,REPORT,4,0,SMTO_ABORTIFHUNG,1000,&status)){
                        sprintf_s(buf,"busy=%d ipv4=%d ipv6=%d country4=%d country6=%d\n",
                            !!(status&1),!!(status&2),!!(status&4),!!(status&8),!!(status&16));
                        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                    }
                    if(SendMessageTimeoutW(running,REPORT,5,0,SMTO_ABORTIFHUNG,1000,&status)){
                        sprintf_s(buf,"local4=%d local6_compact=%d exit6_compact=%d probe_sample=%d release_verified=%d newer=%d geo4=%d geo6=%d shared=%d\n",
                            !!(status&1),!!(status&2),!!(status&4),!!(status&8),!!(status&16),!!(status&32),!!(status&64),!!(status&128),!!(status&256));
                        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
                    }
                }
            }
        }
        else if(arg==login_task::argument||arg==L"--validate-only"||arg==L"--enable-login"||arg==L"--disable-login")
            rc=elevated()?worker(arg,panelPid,panelRequest):ERROR_ACCESS_DENIED;
        else if(arg.empty()||arg==L"--show")rc=tray(!arg.empty());
        else if(arg==L"--arm"||arg==L"--off"||arg==L"--pause"||arg==L"--recover"||arg==L"--refresh"||arg==L"--resume"||arg==L"--validate"||arg==L"--drops")
            rc=elevated()?worker(arg,panelPid,panelRequest):(runAdmin(arg)?0:1);
        else rc=2;
    }catch(...){if(!smoke)journal::write(elevated(),L"程序异常退出",ERROR_UNHANDLED_EXCEPTION);rc=5;}
    panel_text::renderer.reset();
    flags.reset();if(flagStream)flagStream->Release();
    GdiplusShutdown(token);WSACleanup();CoUninitialize();return rc;
}
