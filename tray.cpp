#include "guard.h"
#include "meter.h"
#include "exit_ip.h"
#include "panel_text.h"
#include "local_ipv6.h"
#include "offline_geo.h"
#include "flag_codes.h"
#include "updates.h"
#include <shlwapi.h>
#pragma comment(lib,"shlwapi.lib")
#include <dwmapi.h>
#include <windowsx.h>
#include <thread>
#include <mutex>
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
             Back,Previous,Next,Confirm,Notice,Waiting,Quit,Start,Resume,Stop,Local4,Local6,Versions,Install,OpenVerge};
HWND win=nullptr;
constexpr UINT UPDATE_DONE=WM_APP+12;
updates::Release releaseInfo;
bool updatePending=false,updateManual=false,installing=false;
std::thread updater;
updates::Release checkedRelease;
std::string checkedImage;
HWND widget=nullptr;
bool meterAnchor=false,meterHover=false;
meter::Sample previousSpeed;
meter::Rate speed;
DWORD preference(const wchar_t* path,const wchar_t* key,DWORD fallback){
    DWORD size=sizeof(DWORD),value=0;
    return RegGetValueW(HKEY_CURRENT_USER,path,key,RRF_RT_REG_DWORD,nullptr,&value,&size)==ERROR_SUCCESS?value:fallback;
}
UINT taskbarCreated;
State state;
Net net;
bool busy=false,smoke=false,testNetwork=false;
float scale=1;
int hover=0,keyFocus=0,pressed=None;
std::vector<wstring> events;
bool expanded=false;
int page=None,offset=0,confirmAction=None;
wstring heading,body,confirmLabel;
std::vector<wstring> rows;
UINT64 requestId=0,replyDeadline=0;
void navigate(int next){
    page=next;offset=0;hover=keyFocus=pressed=None;
    replyDeadline=0;
    rows.clear();confirmAction=None;
    if(win)InvalidateRect(win,nullptr,FALSE);
}
void note(const wstring& title,const wstring& description,int id=None,const wstring& label=L""){
    navigate(Notice);heading=title;body=description;confirmAction=id;confirmLabel=label;
}
std::mutex ipMutex;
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
bool monitorMissing=false;
bool monitorStopped(){
    Handle found(OpenMutexW(SYNCHRONIZE,FALSE,L"Local\\FlClashGuard.Monitor.6c13c9e7"));
    return !found.h&&GetLastError()==ERROR_FILE_NOT_FOUND;
}
enum class Health {Off,Trial,Paused,Ready,Waiting,Stopped,Fault,Unknown};
Health health(){
    switch(state.mode){
    case Mode::Off:return Health::Off;
    case Mode::Trial:return Health::Trial;
    case Mode::Paused:return Health::Paused;
    case Mode::On:
        if(monitorMissing)return Health::Stopped;
        return net.ready()&&state.luid==net.luid&&state.client==net.client?Health::Ready:Health::Waiting;
    case Mode::Fault:return Health::Fault;
    default:return Health::Unknown;
    }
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
        case Health::Ready:return {L"保护已开启",L"电脑重启后，记得重新开启保护",L"关闭保护",green};
        case Health::Waiting:return {L"等待代理连接",net.conflict?L"请只保留一个代理核心接管双栈路由":L"保护仍在，请检查代理连接",L"重新检查",amber};
        case Health::Stopped:return {L"后台监测已停止",L"保护规则仍在，请恢复监测",L"恢复监测",red};
        case Health::Fault:return {L"保护异常",L"请先解除残留限制，再重新开启保护",L"解除网络限制",red};
        default:return {L"无法确认保护状态",L"请重新检查，或在「更多」中查看详情",L"重新检查",red};
    }
}
wstring connection(){
    if(net.conflict)return L"路由冲突";
    if(!net.pid)return L"未启动";
    if(!net.luid)return L"未连接";
    if(!net.ready())return L"连接不完整";
    return L"已就绪";
}
wstring clientStatus(){
    if(net.conflict)return L"代理冲突";
    if(!net.pid&&state.mode==Mode::Off)return L"代理未启动";
    return wstring(clientName(net.pid?net.client:state.client))+L" "+connection();
}
enum class Test {NotRun,Online,Partial,Failed};
Test result=Test::NotRun;
UINT64 resultAt=0,revision=0;
struct Answer {wstring v4,v6;UINT64 revision=0;wstring country4,country6;std::string code4,code6;};
Answer reply,last;
unsigned pending=0;
bool masked=false,insideTools=false;
int copied=None;
UINT64 copyUntil=0;
void checkIP();
void ensureHomeIP(){
    if(!smoke&&!busy&&!expanded&&page==None&&!resultAt&&IsWindowVisible(win))checkIP();
}
struct View {
    State rules;Net path;Health condition;bool more;int screen,choice;
    bool operator==(const View& v)const{
        return rules==v.rules&&condition==v.condition&&more==v.more&&screen==v.screen&&choice==v.choice&&path.luid==v.path.luid&&
               path.pid==v.path.pid&&path.v4==v.path.v4&&path.v6==v.path.v6&&path.client==v.path.client&&path.conflict==v.path.conflict;
    }
};
View view(){return {state,net,health(),expanded,page,confirmAction};}
View painted={},pressedView={};
UINT64 hintUntil=0;
void record(const wstring& text){
    SYSTEMTIME now;GetLocalTime(&now);wchar_t t[24];swprintf_s(t,L"%02d:%02d:%02d   ",now.wHour,now.wMinute,now.wSecond);
    if(events.size()>=14)events.erase(events.begin());events.emplace_back(wstring(t)+text);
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
struct Entry {int id;const wchar_t* name;};
std::vector<Entry> entries(){
    std::vector<Entry> list;
    if(page==Tools){
        if(state.mode==Mode::Off)list.push_back({Validate,L"检查能否开启保护"});
        if(state.mode==Mode::On)list.push_back({Refresh,L"重新识别网卡"});
        list.push_back({History,L"最近状态"});
        return list;
    }
    auto active=net.pid||state.mode==Mode::Off?net.client:state.client;
    if(active==Client::Fl||(!net.pid&&installed(Client::Fl)))list.push_back({Open,L"打开 FlClash"});
    if(active!=Client::Fl||(!net.pid&&installed(Client::Verge)))list.push_back({OpenVerge,L"打开 Clash Verge"});
    list.push_back({Mask,masked?L"显示 IP 地址":L"隐藏 IP 地址"});
    if(state.mode==Mode::On)list.push_back({Pause,L"暂停保护 10 分钟"});
    if(state.mode==Mode::Trial||state.mode==Mode::On||state.mode==Mode::Paused)
        list.push_back({Drops,L"拦截记录"});
    list.push_back({Tools,L"保护工具"});
    list.push_back({Versions,updates::newer(releaseInfo)?L"发现新版本":L"检查更新"});
    if(state.mode!=Mode::Off)list.push_back({Recover,L"紧急恢复网络"});
    list.push_back({Exit,L"退出 Guard"});
    return list;
}
bool lightPanel=false;
DWORD panelInk(DWORD c){
    if(!lightPanel)return c;
    switch(c){
    case white:return 0xff1a1b1e;
    case muted:case neutral:return 0xff555b65;
    case blue:return 0xff0067b8;
    case green:return 0xff087652;
    case amber:return 0xff955208;
    case red:return 0xffb42318;
    default:return c;
    }
}
DWORD divider(){return lightPanel?0xffe1e3e6:0xff3d4044;}
DWORD card(){return lightPanel?0xffffffff:0xff323337;}
DWORD highlight(){return lightPanel?0xffe8eaed:0xff3d3e42;}
void glyph(Graphics& g,wchar_t code,float x,float cy,float size,DWORD color){
    text(g,wstring(1,code),x-13,cy-13,26,26,size,color,false,1,L"Segoe Fluent Icons");
}
void header(Graphics& g,const wstring& title){
    if(hover==More||hover==Back)roundRect(g,10,6,32,32,5,highlight());
    glyph(g,0xe72b,26,22,15,panelInk(white));
    text(g,title,51,5,277,34,14.5f,panelInk(white),true);
    roundRect(g,0,43,344,.5f,.25f,divider());
}
wchar_t itemSymbol(int id){
    switch(id){
    case Pause:return 0xe769;
    case Validate:return 0xea18;
    case Open:case OpenVerge:return 0xe8a7;
    case Mask:return masked?0xe7b3:0xed1a;
    case Tools:return 0xe713;
    case Versions:return 0xe895;
    case Refresh:return 0xe72c;
    case History:return 0xe81c;
    case Drops:return 0xe7e7;
    case Recover:return 0xe90f;
    case Exit:return 0xf3b1;
    default:return 0xe946;
    }
}
int menuHeight(size_t count){return std::min(56,310/int(count));}
void renderMore(Graphics& g){
    auto list=entries();
    header(g,page==Tools?L"保护工具":L"更多操作");
    float h=float(menuHeight(list.size()));
    for(size_t i=0;i<list.size();i++){
        float y=48.f+float(i)*h;
        auto item=list[i];
        if(item.id==Exit)roundRect(g,14,y-.5f,316,.5f,.25f,divider());
        if(item.id==Tools)glyph(g,0xe76c,309,y+h*.5f,11,panelInk(muted));
        if(hover==item.id)roundRect(g,8,y+1,328,h-2,5,highlight());
        glyph(g,itemSymbol(item.id),27,y+h*.5f,16,panelInk(item.id==Recover?amber:muted));
        text(g,item.name,51,y,268,h,14,panelInk(white));
        if(item.id==Versions)text(g,updates::newer(releaseInfo)?L"v"+releaseInfo.label():L"v1.7.0",182,y,132,h,12,panelInk(blue),false,2);
    }
}


constexpr int perPage=5;
void renderPage(Graphics& g){
    auto button=[&](int id,const wstring& label,float x,float w,bool primary=false){
        bool hot=hover==id;
        roundRect(g,x,210,w,35,8,primary?(hot?(lightPanel?0xff1775bb:0xffa9ccff):panelInk(blue)):(hot?highlight():card()));
        text(g,label,x,210,w,35,14,primary?(lightPanel?0xffffffff:0xff0d1a2a):panelInk(white),false,1);
    };
    if(page==Tools){
        renderMore(g);
        auto statusRow=[&](int y,const wchar_t* label,bool via){
            text(g,label,20,float(y),116,26,12,panelInk(muted));
            text(g,via?wstring(L"通过 ")+clientName(net.client):L"未检测到代理路由",126,float(y),198,26,12,panelInk(via?green:amber),false,2);
        };
        roundRect(g,14,171,316,.5f,.25f,divider());
        statusRow(181,L"IPv4 路由",net.v4);statusRow(209,L"IPv6 路由",net.v6);
        text(g,L"本地 IPv6 探测",20,240,145,26,12,panelInk(muted));
        text(g,native.label(),164,240,160,26,12,panelInk(native.state==native6::Online?green:muted),false,2);
        if(!native.time.empty())text(g,L"最近采样    "+native.time+L"   "+native.method,20,269,300,26,12,panelInk(muted));
        wchar_t error[80]={};
        if(state.error)swprintf_s(error,L"读取保护状态失败  0x%08lX",state.error);
        text(g,state.error?error:L"出口地址仅代表本工具的查询结果。",18,311,308,30,12,panelInk(muted));
        return;
    }
    if(page==History||page==Drops){
        header(g,page==History?L"最近状态":L"拦截记录");
        text(g,page==History?L"仅保留本次运行的最近 14 条状态":L"近 15 分钟的 Windows 记录，可能不完整",18,47,308,24,11,panelInk(muted));
        for(int i=0;i<perPage&&offset+i<int(rows.size());++i){
            float y=73.f+i*26;
            if(i%2==0)roundRect(g,16,y,312,26,5,card());
            text(g,rows[offset+i],22,y,300,26,12,panelInk(white));
        }
        if(!offset&&rows.size()<=perPage)button(Back,L"返回",16,312);
        else{
            if(offset)button(Previous,L"上一页",16,100);
            if(offset+perPage<int(rows.size()))button(Next,L"下一页",228,100);
            text(g,to_wstring(offset/perPage+1)+L" / "+to_wstring((rows.size()+perPage-1)/perPage),118,210,108,35,12,panelInk(muted),false,1);
        }
        return;
    }
    header(g,heading);
    if(panel_text::collecting)
        panel_text::collecting->push_back({body,23,52,298,147,14,panelInk(white),false,0,L"Microsoft YaHei UI",true});
    else{
        FontFamily family(L"Microsoft YaHei UI");Font font(&family,14,FontStyleRegular,UnitPixel);
        StringFormat sf;sf.SetLineAlignment(StringAlignmentCenter);sf.SetTrimming(StringTrimmingEllipsisCharacter);
        SolidBrush ink{Color(panelInk(white))};
        g.DrawString(body.c_str(),-1,&font,RectF(23,52,298,147),&sf,&ink);
    }
    if(confirmAction){
        button(Back,L"取消",16,128);
        button(Confirm,confirmLabel,154,174,true);
    }else button(Back,L"返回",16,312);
}
void render(Graphics& g,float factor){
    lightPanel=preference(L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",L"AppsUseLightTheme",1)!=0;
    g.Clear(Color(lightPanel?0xfff6f7f9:0xff252629));g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetPageUnit(UnitPixel);
    g.SetTextRenderingHint(TextRenderingHintAntiAliasGridFit);g.ScaleTransform(factor,factor);
    painted=view();
    if(page!=None){renderPage(g);return;}
    if(expanded){renderMore(g);return;}
    auto s=summary();
    auto hot=[](int id){return hover==id;};
    glyph(g,s.color==green?0xe73e:0xea18,28,28,23,panelInk(s.color));
    text(g,s.heading,49,5,160,26,15.5f,panelInk(white),true);
    text(g,clientStatus(),174,5,153,26,12,panelInk(net.ready()?green:amber),false,2);
    text(g,GetTickCount64()<hintUntil?L"状态刚刚变化，请重新选择":s.desc,49,29,283,23,12,panelInk(muted));
    for(float y:{60.f,171.f}){
        roundRect(g,15,y,314,104,8,divider());
        roundRect(g,15.6f,y+.6f,312.8f,102.8f,7.5f,card());
    }
    auto row=[&](float y,bool v6,const wstring& ip,const wstring& country,bool local=false){
        int id=local?(v6?Local6:Local4):(v6?Copy6:Copy4);
        bool available=!ip.empty();
        bool loading=!local&&!!(pending&(v6?2u:1u));
        bool success=copied==id;
        if(!masked&&available&&hot(id))roundRect(g,18,y+1,308,49,5,highlight());
        const auto& place=v6?localPlaces.v6:localPlaces.v4;
        wstring title=wstring(local?L"本地 ":L"出口 ")+(v6?L"IPv6":L"IPv4");
        if(local&&place.shared&&!masked)title+=L"（同网）";
        text(g,title,27,y+2,115,23,12,panelInk(muted),true);
        wstring placeLabel=local?(masked?L"":place.label.empty()?country:place.label):
            loading?L"":!available?L"未获取":country.empty()?L"地区未知":country;
        bool flag=!success&&available&&!loading&&!(local&&masked)&&drawFlag(g,local?place.code:(v6?last.code6:last.code4),299,y+7);
        text(g,success?L"已复制":placeLabel,141,y+2,flag?152.f:176.f,23,placeLabel.size()>13?11.f:13.f,
            panelInk(success?green:available?white:muted),false,2);
        wstring label=loading?L"正在查询…":!available?(local&&v6?L"未分配公网 IPv6":L"暂时无法获取地址"):masked?L"地址已隐藏":ip;
        text(g,label,27,y+22,273,25,v6?11.6f:12.4f,panelInk(available&&!masked?white:muted),false,0,
             available&&!masked?L"Consolas":L"Microsoft YaHei UI");
        if(available&&!masked)glyph(g,success?0xe73e:0xe8c8,310,y+35,12,panelInk(success?green:hot(id)?blue:muted));
    };
    row(61,false,last.v4,last.country4);
    roundRect(g,27,112,290,.5f,.25f,divider());
    row(112,true,last.v6,last.country6);
    row(172,false,localIPs.v4,localIPs.name,true);
    roundRect(g,27,223,290,.5f,.25f,divider());
    row(223,true,localIPs.v6,localIPs.name,true);
    bool active=health()==Health::Ready;
    DWORD accent=lightPanel?(hot(Primary)?0xff1775bb:0xff0067b8):(hot(Primary)?0xffa9ccff:blue);
    roundRect(g,16,283,312,37,5,active?(hot(Primary)?highlight():card()):accent);
    text(g,s.action,16,283,312,37,14,active?panelInk(white):lightPanel?0xffffffff:0xff0d1a2a,false,1);
    if(hot(CheckIP)&&!busy)roundRect(g,16,325,148,37,5,highlight());
    if(hot(More))roundRect(g,180,325,148,37,5,highlight());
    glyph(g,0xe72c,51,343,14,panelInk(busy?muted:white));
    text(g,busy?L"刷新中…":L"刷新出口",69,325,95,37,13,panelInk(busy?muted:white));
    glyph(g,0xe712,229,343,15,panelInk(white));
    text(g,L"更多",245,325,71,37,13,panelInk(white));
    if(updates::newer(releaseInfo)){
        SolidBrush dot(Color(panelInk(blue)));g.FillEllipse(&dot,275.f,334.f,6.f,6.f);
    }
    roundRect(g,171,336,.6f,15,.3f,divider());
}
void paintPanel(HDC dc,int width,int height,float density){
    using namespace panel_text;
    if(!renderer)renderer=std::make_unique<Renderer>();
    std::vector<Label> labels;
    collecting=&labels;
    {Graphics g(dc);render(g,density);}
    collecting=nullptr;
    usedDirectWrite=renderer->paint(dc,width,height,density,labels);
    if(!usedDirectWrite){Graphics g(dc);render(g,density);}
}
int hit(int px,int py){
    int x=int(px/scale),y=int(py/scale);
    if(page!=None&&page!=Tools){
        if(x>=8&&x<46&&y>=4&&y<41)return Back;
        if(x<16||x>=328||y<210||y>=245)return None;
        if(page==History||page==Drops){
            if(rows.size()<=perPage)return Back;
            if(x<116&&offset)return Previous;
            return x>=228&&offset+perPage<int(rows.size())?Next:None;
        }
        if(!confirmAction||x<144)return Back;
        return x>=154?Confirm:None;
    }
    if(expanded){
        if(x>=8&&x<46&&y>=4&&y<41)return page==Tools?Back:More;
        if(x>=8&&x<336&&y>=48){
            auto list=entries();size_t index=size_t((y-48)/menuHeight(list.size()));
            if(index<list.size())return list[index].id;
        }
        return None;
    }
    if(x>=16&&x<328&&y>=61&&y<163&&!masked){
        if(y<112&&!last.v4.empty())return Copy4;
        if(y>=112&&!last.v6.empty())return Copy6;
    }
    if(!masked&&x>=16&&x<328&&y>=172&&y<274){
        if(y<223&&!localIPs.v4.empty())return Local4;
        if(y>=223&&!localIPs.v6.empty())return Local6;
    }
    y-=110;
    if(x>=16&&x<328&&y>=173&&y<210)return Primary;
    if(y>=215&&y<252){
        if(x>=16&&x<164)return busy?None:CheckIP;
        if(x>=180&&x<328)return More;
    }
    return None;
}
wstring meterNotice;
bool meterWarning=false;
UINT64 noticeUntil=0;
void notify(const wchar_t* description,bool warning){
    if(smoke)return;
    meterNotice=description;meterWarning=warning;noticeUntil=GetTickCount64()+6000;
}
void refresh(bool initial=false){
    auto prior=view();
    state=inspect();net=network();
    bool addressChanged=false;
    if(initial||IsWindowVisible(win)){
        auto ips=native6::addresses();
        addressChanged=!(localIPs==ips);
        if(addressChanged){InvalidateRect(win,nullptr,FALSE);localIPs=std::move(ips);copied=None;
            localPlaces=locateNetwork(localIPs);}
        auto sample=native6::read(state.mode!=Mode::Off,localIPs);
        if(sample.time!=native.time||sample.state!=native.state)InvalidateRect(win,nullptr,FALSE);
        native=std::move(sample);
    }
    monitorMissing=state.mode==Mode::On&&monitorStopped();
    auto now=GetTickCount64();
    if(page==Waiting&&replyDeadline&&now>=replyDeadline)
        note(L"尚未收到结果",L"请返回首页核对当前保护状态。操作可能仍在进行。");
    bool change=!(prior==view())||addressChanged;
    bool expire=resultAt&&now-resultAt>=60000;
    if(initial||change||expire){
        if(initial||change){
            ++revision;
            record(summary().heading+L" · "+clientStatus());
        }
        resultAt=0;last={};result=Test::NotRun;copied=None;
    }
    if(!initial&&change&&prior.condition!=health()){
        if(health()==Health::Waiting)notify(L"等待代理连接",true);
        else if(health()==Health::Stopped)notify(L"监测已停止",true);
        else if(health()==Health::Fault||health()==Health::Unknown)notify(L"请检查保护",true);
        else if(health()==Health::Ready&&prior.condition!=Health::Trial)notify(L"已恢复保护",false);
        else if(health()==Health::Off&&(prior.rules.mode==Mode::On||prior.rules.mode==Mode::Paused))
            notify(L"已关闭保护",true);
    }
    bool clearHint=hintUntil&&now>=hintUntil;
    if(clearHint)hintUntil=0;
    if(initial||change||expire||clearHint||state.mode==Mode::Paused)InvalidateRect(win,nullptr,FALSE);
    if(!initial)ensureHomeIP();
}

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
    expanded=false;hover=keyFocus=pressed=None;hintUntil=0;panelFlags&=~1U;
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
    if(fromMeter&&panelInFront()){hidePanel();return;}
    refresh();meterAnchor=fromMeter;
    localIPs=native6::addresses();native=native6::read(state.mode!=Mode::Off,localIPs);
    localPlaces=locateNetwork(localIPs);
    anchor=getAnchor();
    navigate(None);
    expanded=false;hover=keyFocus=0;
    insideTools=false;
    if(!smoke&&!busy)checkIP();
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

bool validIP(const wstring& s,int family){
    IN6_ADDR bytes={};return InetPtonW(family,s.c_str(),&bytes)==1;
}
Test classify(const Answer& a){
    bool v4=validIP(a.v4,AF_INET),v6=validIP(a.v6,AF_INET6);
    return v4&&v6?Test::Online:v4||v6?Test::Partial:Test::Failed;
}
void checkIP(){
    if(busy)return;
    busy=true;pending=3;copied=None;
    resultAt=0;result=Test::NotRun;last={};
    {std::lock_guard<std::mutex> lock(ipMutex);reply={};reply.revision=revision;}
    InvalidateRect(win,nullptr,FALSE);
    for(unsigned bit:{1u,2u}){
        try{
            std::thread([bit]{
                egress::Endpoint end;
                try{end=egress::get(bit==2);}catch(...){}
                {
                    std::lock_guard<std::mutex> lock(ipMutex);
                    (bit==1?reply.v4:reply.v6)=std::move(end.ip);
                    (bit==1?reply.country4:reply.country6)=std::move(end.region);
                    (bit==1?reply.code4:reply.code6)=std::move(end.code);
                }
                PostMessageW(win,IPDONE,bit,0);
            }).detach();
        }catch(...){PostMessageW(win,IPDONE,bit,0);}
    }
}
void finishTest(unsigned bit){
    if(!busy||(bit!=1&&bit!=2)||!(pending&bit))return;
    refresh();
    bool current=false;
    {
        std::lock_guard<std::mutex> lock(ipMutex);
        current=reply.revision==revision;
        if(current){
            if(bit==1){last.v4=std::move(reply.v4);last.country4=std::move(reply.country4);}
            else{last.v6=std::move(reply.v6);last.country6=std::move(reply.country6);}
            (bit==1?last.code4:last.code6)=std::move(bit==1?reply.code4:reply.code6);
        }
    }
    pending&=~bit;
    busy=pending!=0;
    if(!busy){
        if(current){
            last.revision=revision;result=classify(last);resultAt=GetTickCount64();
        }else ensureHomeIP();
    }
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
        else note(L"已是最新版本",L"FlClash Guard 1.7.0\n启动后及运行期间每 12 小时检查一次。只有确认安装才会下载新版程序。");
    }else if(state.mode!=Mode::Off)
        note(L"发现新版 "+releaseInfo.label(),L"保护开启或状态不明时暂不安装。稍后可从「更多」安装，新版不会主动关闭保护。");
    else ask(L"发现新版 "+releaseInfo.label(),L"从 GitHub 下载新版，验证文件后自动重启 Guard。当前版本会在程序目录保留备份。",Install,L"安装并重启");
}
void beginUpdate(bool install,bool manual){
    if(updatePending)return;
    if(install&&(elevated()||state.mode!=Mode::Off||!updates::newer(releaseInfo))){
        note(L"暂不能更新",L"只在保护关闭且以普通权限运行时安装。");return;
    }
    installing=install;updateManual=manual;
    if(manual){navigate(Versions);heading=install?L"正在下载新版":L"正在检查更新";body=install?L"正在下载并验证文件…":L"正在连接 GitHub…";}
    try{
        updatePending=true;
        updater=std::thread([release=releaseInfo,install,target=win]{
            try{
                if(install)checkedImage=updates::download(release);
                else checkedRelease=updates::latest();
            }catch(...){checkedImage.clear();checkedRelease={};}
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
        auto data=std::move(checkedImage);
        if(!busy&&!elevated()&&!data.empty()&&updates::replace(exe(),releaseInfo,data)){
            DestroyWindow(win);return;
        }
        if(page==Versions)note(L"未安装更新",L"请确认网络可用、程序目录可写且没有正在执行的操作。保护开启时会延后安装。");
        else notify(L"更新未完成",true);
    }else{
        releaseInfo=std::move(checkedRelease);
        if(updateManual&&page==Versions)offer();
        else if(updates::newer(releaseInfo))notify(L"发现新版本",false);
    }
    InvalidateRect(win,nullptr,FALSE);
}
void action(int id){
    if(installing)return;
    if(id==Versions){
        if(updates::newer(releaseInfo))offer();
        else if(updatePending){updateManual=true;navigate(Versions);heading=L"正在检查更新";body=L"正在连接 GitHub…";}
        else beginUpdate(false,true);
        return;
    }
    if(id==Back||(id==More&&page!=None)){
        if(page==Tools)insideTools=false;
        navigate(insideTools?Tools:None);ensureHomeIP();return;
    }
    if(id==More){expanded=!expanded;insideTools=false;navigate(None);ensureHomeIP();return;}
    if(id==Previous||id==Next){
        offset+=id==Previous?-perPage:perPage;
        InvalidateRect(win,nullptr,FALSE);return;
    }
    if(id==CheckIP){checkIP();return;}
    if(id==Copy4||id==Copy6||id==Local4||id==Local6){
        if(copyAddress(id==Local4?localIPs.v4:id==Local6?localIPs.v6:id==Copy4?last.v4:last.v6)){
            copied=id;copyUntil=GetTickCount64()+1500;InvalidateRect(win,nullptr,FALSE);
        }else note(L"复制失败",L"请稍后再试。");
        return;
    }
    if(id==Tools){insideTools=true;navigate(Tools);return;}
    if(id==Mask){masked=!masked;expanded=false;copied=None;navigate(None);ensureHomeIP();return;}
    if(id==Open||id==OpenVerge){
        auto client=id==Open?Client::Fl:Client::Verge;
        auto path=clientDir(client),app=clientFile(client);
        if(reinterpret_cast<INT_PTR>(ShellExecuteW(win,L"open",app.c_str(),nullptr,path.c_str(),SW_SHOWNORMAL))>32)hidePanel();
        else note(wstring(L"无法打开 ")+clientName(client),L"请检查客户端是否安装在系统 Program Files 目录下。");
        return;
    }
    if(id==History){
        navigate(History);
        rows.assign(events.rbegin(),events.rend());
        return;
    }
    if(id==Confirm){
        if(page!=Notice||!confirmAction)return;
        if(!(prompted==view())){navigate(None);expanded=false;showHint();return;}
        id=confirmAction;
    }else{
        switch(id){
        case Primary:
            switch(health()){
            case Health::Off:
                if(!net.ready())note(L"请检查代理连接",net.conflict?L"请只运行一个代理核心，确保 IPv4 和 IPv6 由同一张虚拟网卡接管。":!net.pid?L"请打开 FlClash 或 Clash Verge 并连接节点。":L"请开启虚拟网卡（TUN）和 IPv6，确认双栈路由均通过代理。");
                else ask(L"开启保护？",wstring(L"当前使用 ")+clientName(net.client)+L"。代理断开时，整台电脑的应用可能无法联网。\n\n先试用 60 秒。请打开常用网页，能上网再选「保留保护」。不确认会自动撤销。",Start,L"试用 60 秒");
                return;
            case Health::Waiting:note(L"等待代理连接",L"请只开启一个代理的虚拟网卡。若仍无法上网，可在「更多」中选择「紧急恢复网络」，这会关闭保护。");return;
            case Health::Unknown:note(L"无法确认保护状态",L"请在「更多 → 保护工具」查看错误信息。");return;
            case Health::Trial:note(L"正在试用保护",L"请打开常用网页。能正常上网就在倒计时窗口选择「保留保护」。不确认会自动撤销。");return;
            case Health::Ready:ask(L"关闭保护？",L"关闭后，即使代理断开，应用也可以直接上网。",Stop,L"关闭保护");return;
            case Health::Paused:id=Resume;break;
            case Health::Stopped:id=Refresh;break;
            case Health::Fault:id=Recover;break;
            }
            break;
        case Exit:
            if(busy){note(L"正在查询出口 IP",L"请稍后再退出。");return;}
            ask(L"退出 Guard？",state.mode==Mode::Off?L"左下角的网速显示会关闭。可从桌面重新打开，下次登录也会启动。":L"退出显示不会解除已保留的保护。可从桌面重新打开，或紧急恢复网络。",Quit,L"退出 Guard");return;
        case Validate:ask(L"检查能否开启保护",L"Windows 会请求管理员授权。检查完成后自动撤销测试规则，不会开启保护，也不会断网。",Validate,L"开始检查");return;
        case Pause:ask(L"暂停保护 10 分钟？",L"这段时间内应用可以直接上网。倒计时结束或关闭倒计时窗口时，保护自动恢复。",Pause,L"暂停 10 分钟");return;
        case Refresh:ask(L"重新识别网卡",L"重新检查当前代理和虚拟网卡，更新保护规则。需要 Windows 管理员授权。",Refresh,L"重新识别");return;
        case Drops:ask(L"拦截记录",L"读取 Windows 最近 15 分钟内与当前保护规则匹配的记录。需要管理员授权。",Drops,L"读取记录");return;
        default:break;
        }
        if(id==Recover){ask(L"紧急恢复网络？",L"移除 FlClash Guard 的保护规则，允许应用直接上网。其他防火墙规则保持不变。",Recover,L"解除保护");return;}
    }
    switch(id){
    case Quit:DestroyWindow(win);break;
    case Install:beginUpdate(true,true);break;
    case Start:case Pause:
        if(runAdmin(id==Start?L"--arm":L"--pause",true)&&page==Waiting)hidePanel();
        break;
    case Resume:runAdmin(L"--resume",true);break;
    case Stop:runAdmin(L"--off",true);break;
    case Recover:runAdmin(L"--recover",true);break;
    case Validate:runAdmin(L"--validate",true);break;
    case Drops:runAdmin(L"--drops",true);break;
    case Refresh:runAdmin(L"--refresh",true);break;
    }
}
// Only accept a bounded, display-only response to the current request.
bool receiveResult(const COPYDATASTRUCT* data){
    if(!requestId||!data||data->dwData!=requestId||!data->lpData||
        data->cbData<4||data->cbData>8192||data->cbData%sizeof(wchar_t))return false;
    wstring response(static_cast<const wchar_t*>(data->lpData),data->cbData/sizeof(wchar_t));
    auto split=response.find(L'\n');
    if(split==wstring::npos||!split||split>48)return false;
    auto title=response.substr(0,split);
    requestId=0;
    record(title);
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
    case SHOW:showPanel();return 0;
    case WM_COPYDATA:return receiveResult(reinterpret_cast<const COPYDATASTRUCT*>(lp));
    case REPORT:
        if(wp==5)return (!localIPs.v4.empty()?1:0)|(egress::canonical(localIPs.v6)?2:0)|(egress::canonical(last.v6)?4:0)|
            (!native.time.empty()?8:0)|(!releaseInfo.version.empty()?16:0)|(updates::newer(releaseInfo)?32:0)|
            (!localPlaces.v4.code.empty()?64:0)|(!localPlaces.v6.code.empty()?128:0)|(localPlaces.v4.shared?256:0);
        if(wp==4)return (busy?1:0)|(!last.v4.empty()?2:0)|(!last.v6.empty()?4:0)|
            (!last.country4.empty()?8:0)|(!last.country6.empty()?16:0);
        if(wp==3)return 1|(IsWindowVisible(widget)?2:0)|(speed.valid?4:0)|(meterAnchor?8:0);
        return wp==1?leftClicks:wp==2?rightClicks:panelFlags;
    case UPDATE_DONE:finishUpdate();return 0;
    case WM_TIMER:
        if(wp==4){
            SetTimer(win,4,43200000,nullptr);
            if(!smoke&&!updatePending)beginUpdate(false,false);
        }else if(wp==2)syncPanel();else if(wp==3)updateMeter();else refresh();
        return 0;
    case WM_MOUSEACTIVATE:return MA_NOACTIVATE;
    case WM_DPICHANGED:
        if(IsWindowVisible(h))PostMessageW(h,WM_APP+9,0,0);
        return 0;
    case WM_APP+9:
        if(IsWindowVisible(h)){updateMeter(true);anchor=getAnchor();place();}
        return 0;
    case WM_DISPLAYCHANGE:if(IsWindowVisible(h))hidePanel();return 0;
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
        if(id!=hover||keyFocus){hover=id;keyFocus=0;InvalidateRect(h,nullptr,FALSE);}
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
            navigate(None);expanded=false;showHint();return 0;
        }
        if(id==hit(GET_X_LPARAM(lp),GET_Y_LPARAM(lp)))action(id);
        return 0;
    }
    case WM_RBUTTONUP:action(More);return 0;
    case WM_KEYDOWN:if(wp==VK_ESCAPE)hidePanel();return 0;
    case IPDONE:finishTest(static_cast<unsigned>(wp));return 0;
    case WM_CLOSE:hidePanel();return 0;
    case WM_QUERYENDSESSION:return TRUE;
    case WM_DESTROY:{
        KillTimer(h,1);KillTimer(h,2);KillTimer(h,3);KillTimer(h,4);
        if(widget)DestroyWindow(widget);
        PostQuitMessage(0);return 0;}
    }
    return DefWindowProcW(h,msg,wp,lp);
}
int previewImage(bool online=false,const wchar_t* filename=nullptr){
    if(!filename){state=inspect();net=network();}
    float density=filename?scale:GetDpiForSystem()/96.f;
    int w=int(WIDTH*density+.5f),h=int(HEIGHT*density+.5f);
    panel_text::Surface frame(w,h);
    if(!frame.bits)return 1;
    paintPanel(frame.dc,w,h,density);
    GdiFlush();
    Bitmap img(w,h,4*w,PixelFormat32bppRGB,frame.bits);
    CLSID png={0x557cf406,0x1a04,0x11d3,{0x9a,0x73,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    return img.Save(filename?filename:online?L"build\\network.png":expanded?L"build\\more.png":L"build\\preview.png",&png,nullptr)==Ok?0:1;
}
int diagnostics(bool probe){
    auto s=inspect();auto n=network();int test=policyTests();
    char buf[600]={};
    sprintf_s(buf,"policy_errors=%d mode=%d wfp=0x%08lX tun=%lu core=%lu v4=%d v6=%d elevated=%d\n",
        test,int(s.mode),s.error,n.index,n.pid,n.v4,n.v6,elevated());
    DWORD bytes;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
    for(auto c:clients){
        FWP_BYTE_BLOB* app=nullptr;
        auto rc=FwpmGetAppIdFromFileName0(coreFile(c).c_str(),&app);
        sprintf_s(buf,"client=%s installed=%d appid=%d selected=%d ready=%d conflict=%d\n",
            c==Client::Fl?"FlClash":c==Client::Verge?"Verge":"VergeAlpha",installed(c),!rc&&app&&app->size,
            n.pid&&n.client==c,n.ready()&&n.client==c,n.conflict);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
        if(app)FwpmFreeMemory0(reinterpret_cast<void**>(&app));
    }
    if(probe){
        auto v4=egress::get(false).ip,v6=egress::get(true).ip;IN6_ADDR a={};
        bool ok4=InetPtonW(AF_INET,v4.c_str(),&a)==1,ok6=InetPtonW(AF_INET6,v6.c_str(),&a)==1;
        sprintf_s(buf,"ip_check_v4=%d ip_check_v6=%d\n",ok4,ok6);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
        if(!ok4||!ok6)return 3;
    }
    return (test||s.mode==Mode::Unknown||s.mode==Mode::Fault)?1:0;
}
}
int tray(bool show){
    Handle single(CreateMutexW(nullptr,FALSE,smoke?L"Local\\FlClashGuard.Test.6c13c9e7":L"Local\\FlClashGuard.Tray.6c13c9e7"));
    if(!single.h||GetLastError()==ERROR_ALREADY_EXISTS){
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
    win=CreateWindowExW(WINDOW_EX,CLASSNAME,smoke?L"Guard UI test":TITLE,WINDOW_STYLE,0,0,WIDTH,HEIGHT,nullptr,nullptr,instance,nullptr);
    if(!win)return 3;
    DWORD corner=2;DwmSetWindowAttribute(win,DWMWA_WINDOW_CORNER_PREFERENCE,&corner,sizeof(corner));
    scale=GetDpiForWindow(win)/96.f;
    refresh(true);SetTimer(win,1,2000,nullptr);
    if(smoke){
        auto style=GetWindowLongPtrW(win,GWL_STYLE),ex=GetWindowLongPtrW(win,GWL_EXSTYLE);
        bool ok=(style&WS_POPUP)&&(ex&WS_EX_NOACTIVATE)&&(ex&WS_EX_TOOLWINDOW)&&
            SendMessageW(win,WM_MOUSEACTIVATE,0,0)==MA_NOACTIVATE;
        auto foreground=GetForegroundWindow();
        auto shell=getAnchor();
        MONITORINFO mon={sizeof(mon)};
        GetMonitorInfoW(MonitorFromRect(&shell.icon,MONITOR_DEFAULTTONEAREST),&mon);
        float testScale;
        RECT preview=layout(mon.rcWork,shell,scale,testScale);
        char line[200];
        sprintf_s(line,"panel=%ld,%ld,%ld,%ld scale=%.2f\n",preview.left,preview.top,preview.right,preview.bottom,testScale);
        DWORD bytes;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
        for(float f:{1.f,1.25f,1.5f,2.f,2.5f,3.f})for(int origin:{0,-1920}){
            RECT work={origin,0,origin+1920,1032};
            for(auto box:{RECT{origin+1440,903,origin+1700,1024},RECT{origin+1880,1032,origin+1916,1080},
                    RECT{origin,10,origin+40,65},RECT{origin+1730,338,origin+1920,1010}}){
                Anchor a;a.host=box;a.icon=box;
                RECT r=layout(work,a,f,scale),overlap={};
                if(IntersectRect(&overlap,&box,&r)||r.left<work.left||r.right>work.right||r.top<work.top||r.bottom>work.bottom)ok=false;
                if(hit(int(120*scale),int(298*scale))!=Primary||hit(int(90*scale),int(342*scale))!=CheckIP||hit(int(203*scale),int(342*scale))!=More)ok=false;
                expanded=true;
                if(hit(int(24*scale),int(22*scale))!=More||hit(int(88*scale),int(70*scale))!=entries().front().id)ok=false;
                expanded=false;
            }
        }
        auto trace4=egress::parse("ip=192.0.2.1\r\ncolo=HKX\r\nloc=SG\r\n",false);
        auto trace6=egress::parse("loc=JP\nip=2001:db8::1\n",true);
        bool geo=trace4.ip==L"192.0.2.1"&&!trace4.region.empty()&&!trace6.region.empty()&&trace6.code=="JP"&&
            trace6.ip==L"2001:db8::1"&&
            egress::parse("2001:0DB8:0000:0000:0000:0000:0000:0001",true,true).ip==trace6.ip&&
            egress::parse("1:0:0:2:0:0:3:4",true,true).ip==L"1::2:0:0:3:4"&&
            egress::parse("1:0:0:2:3:0:0:0",true,true).ip==L"1:0:0:2:3::"&&
            egress::canonical(L"::")&&egress::canonical(L"::1")&&egress::canonical(L"2001:db8::")&&
            egress::canonical(L"1:2:3:0:4:5:6:7")&&!egress::canonical(L"1:2:3::4:5:6:7")&&
            egress::parse("ip=2001:db8::1\nloc=JP",false).ip.empty()&&
            egress::parse("ip=192.0.2.1\nloc=XX",false).region.empty()&&
            egress::parse("2001:db8::1\n",true,true).region.empty();
        sprintf_s(line,"regions=%d\n",geo);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
        auto currentNet=native6::addresses();
        auto place=locateNetwork(currentNet);
        BYTE testPrefix[16]={0x20,1,0xd,0xb8,0,1};
        ok=ok&&offline::corrected(testPrefix,"2001:db8:1::|中国|浙江省|宁波市|0|CN").code=="CN"&&
            offline::corrected(testPrefix,"2001:db8:2::|中国|浙江省|宁波市|0|CN").code.empty();
        sprintf_s(line,"local_geo4=%d local_geo6=%d shared=%d province_city=%d\n",
            !place.v4.code.empty(),!place.v6.code.empty(),place.v4.shared,std::count(place.v6.label.begin(),place.v6.label.end(),L'·')>=2);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
        ok=ok&&offline::locate(L"192.168.1.1",L"").v4.code.empty()&&offline::format("bad").code.empty();
        auto probeSample=native6::read(false,currentNet);
        sprintf_s(line,"local4=%d local6=%d sample=%d probe_up=%d\n",validIP(currentNet.v4,AF_INET),
            validIP(currentNet.v6,AF_INET6)&&egress::canonical(currentNet.v6),!probeSample.time.empty(),probeSample.state==native6::Online);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
        ok=ok&&geo&&updates::test(false)==0;
        auto saved=view();
        ok=ok&&classify({L"1.2.3.4",L"::1",1})==Test::Online&&
           classify({L"1.2.3.4",L"",1})==Test::Partial&&classify({})==Test::Failed;
        net={123,10,41,true,true};
        monitorMissing=false;
        state={Mode::Off};
        View off=view();
        state={Mode::On,123};View on=view();
        ok=ok&&!(off==on)&&health()==Health::Ready;
        monitorMissing=true;ok=ok&&health()==Health::Stopped&&!(on==view());
        monitorMissing=false;net.v6=false;ok=ok&&health()==Health::Waiting&&!(on==view());
        net.v6=true;
        for(auto mode:{Mode::Off,Mode::On,Mode::Paused,Mode::Trial,Mode::Fault,Mode::Unknown}){
            state={mode,123};
            expanded=true;
            auto items=entries();
            auto height=menuHeight(items.size());
            ok=ok&&48+int(items.size())*height<=HEIGHT;
            for(int row=0;row<int(items.size());row++)
                ok=ok&&hit(int(120*scale),int((48+height*row+height/2)*scale))==items[row].id;
            expanded=false;
            ok=ok&&!summary().action.empty();
        }
        state=saved.rules;net=saved.path;monitorMissing=saved.condition==Health::Stopped;expanded=false;
        ok=ok&&foreground==GetForegroundWindow();
        if(testNetwork){
            // Exercise the same asynchronous path as the network button without touching policy.
            action(CheckIP);
            ok=ok&&page==None&&busy;
            auto until=GetTickCount64()+30000;
            MSG incoming={};
            while(busy&&GetTickCount64()<until){
                if(PeekMessageW(&incoming,win,IPDONE,IPDONE,PM_REMOVE))DispatchMessageW(&incoming);
                else Sleep(30);
            }
            if(busy)ExitProcess(7);
            bool online=result==Test::Online;
            ok=ok&&online&&!last.country4.empty()&&!last.country6.empty();
            sprintf_s(line,"network_result=%d result_fresh=%d country4=%d country6=%d\n",int(result),!!resultAt,
                !last.country4.empty(),!last.country6.empty());
            WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
            resultAt=GetTickCount64()-60001;
            refresh();
            ok=ok&&result==Test::NotRun&&last.v4.empty()&&last.v6.empty();
        }
        showPanel(false);
        RECT live={};GetWindowRect(win,&live);
        bool front=panelInFront();
        bool topmost=!!(GetWindowLongPtrW(win,GWL_EXSTYLE)&WS_EX_TOPMOST);
        sprintf_s(line,"front=%d topmost=%d focus_kept=%d\n",front,topmost,foreground==GetForegroundWindow());
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
        ok=ok&&front&&topmost;
        ok=ok&&IsWindowVisible(win)&&GetForegroundWindow()==foreground&&EqualRect(&live,&preview);
        // Exercise on-panel navigation without invoking elevated commands or real network tests.
        auto target=[](int x,int y){return hit(int(x*scale),int(y*scale));};
        action(More);
        bool pages=expanded&&page==None&&previewImage(false,L"build\\menu.png")==0;
        auto savedRules=state;
        state.mode=Mode::On;
        pages=pages&&previewImage(false,L"build\\menu-on.png")==0;
        state=savedRules;
        for(int id:{Validate,Recover,Exit,Refresh,Pause,Drops}){
            action(id);
            pages=pages&&page==Notice&&target(28,20)==Back&&target(40,225)==Back&&target(221,225)==Confirm;
            if(id==Recover)pages=pages&&previewImage(false,L"build\\confirm.png")==0;
            action(Back);
            pages=pages&&page==None&&expanded;
        }
        localIPs={L"192.168.1.25",L"2001:db8:12:3456::25",L"Wi-Fi"};
        localPlaces.v6=offline::format("中国|浙江省|宁波市|0|CN");
        localPlaces.v4=localPlaces.v6;localPlaces.v4.shared=true;
        native={native6::Online,L"10:28:03",L"Ping"};
        action(Tools);
        pages=pages&&page==Tools&&target(24,20)==Back&&target(60,62)==entries().front().id&&previewImage(false,L"build\\tools.png")==0;
        action(Back);action(More);
        last={L"192.0.2.1",trace6.ip,1,trace4.region,trace6.region,"SG","JP"};
        resultAt=GetTickCount64();
        pages=pages&&!expanded&&target(180,82)==Copy4&&target(180,132)==Copy6&&target(180,195)==Local4&&target(180,246)==Local6&&previewImage(false,L"build\\home.png")==0&&flags;
        auto originalNet=net;auto originalState=state;
        net={456,45,4,true,true,Client::Verge};state={Mode::Off};
        pages=pages&&clientStatus()==L"Clash Verge 已就绪"&&entries().front().id==OpenVerge&&
              previewImage(false,L"build\\verge.png")==0;
        state={Mode::On,456};monitorMissing=false;
        pages=pages&&health()==Health::Waiting;
        state.client=Client::Verge;
        pages=pages&&health()==Health::Ready;
        net=originalNet;state=originalState;
        action(More);action(Mask);
        pages=pages&&masked&&target(180,82)==None&&target(180,132)==None&&target(180,195)==None&&target(180,246)==None&&previewImage(false,L"build\\masked.png")==0;
        action(More);action(Mask);
        last={};resultAt=0;action(More);
        for(int i=0;i<15;i++)record(L"出口 IP · 已查到两个地址");
        action(History);
        pages=pages&&page==History&&rows.size()==14&&target(242,225)==Next&&previewImage(false,L"build\\recent.png")==0;
        action(Next);action(Next);pages=pages&&offset==10&&target(242,225)==None&&target(40,225)==Previous;
        action(Previous);pages=pages&&offset==5;
        action(Back);navigate(Waiting);
        wstring sample=L"拦截记录\n13:10:05    IPv4    example.exe\n";
        COPYDATASTRUCT data={123,DWORD(sample.size()*sizeof(wchar_t)),sample.data()};
        requestId=456;
        pages=pages&&!receiveResult(&data);
        requestId=123;
        pages=pages&&SendMessageW(win,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&data))&&page==Drops&&rows.size()==1&&!receiveResult(&data);
        action(Back);navigate(Waiting);
        wstring notice=L"检查通过\n可以试用保护。";
        COPYDATASTRUCT report={789,DWORD(notice.size()*sizeof(wchar_t)),notice.data()};
        requestId=789;
        pages=pages&&SendMessageW(win,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&report))&&page==Notice&&heading==L"检查通过"&&!confirmAction;
        action(Back);action(More);
        RECT after={};GetWindowRect(win,&after);
        pages=pages&&!expanded&&page==None&&EqualRect(&after,&live)&&panelInFront()&&GetForegroundWindow()==foreground;
        sprintf_s(line,"inline_pages=%d directwrite=%d\n",pages,panel_text::usedDirectWrite);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
        ok=ok&&pages&&panel_text::usedDirectWrite;
        hidePanel();
        ok=ok&&!IsWindowVisible(win)&&GetForegroundWindow()==foreground;
        meterProc(nullptr,WM_LBUTTONUP,0,0);
        bool left=panelInFront()&&leftClicks==1;
        meterProc(nullptr,WM_LBUTTONUP,0,0);
        left=left&&!IsWindowVisible(win)&&leftClicks==2;
        meterProc(nullptr,WM_RBUTTONUP,0,0);
        bool right=panelInFront()&&rightClicks==1;
        meterProc(nullptr,WM_RBUTTONUP,0,0);
        right=right&&!IsWindowVisible(win)&&rightClicks==2;
        sprintf_s(line,"left=%d right=%d\n",left,right);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
        ok=ok&&left&&right&&GetForegroundWindow()==foreground;
        Bitmap example(336,120,PixelFormat32bppPARGB);
        {Graphics g(&example);drawMeter(g,3.f,{true,11534336,1051000},false,false);}
        CLSID png={0x557cf406,0x1a04,0x11d3,{0x9a,0x73,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
        ok=ok&&example.Save(L"build\\meter.png",&png,nullptr)==Ok;
        DestroyWindow(win);return ok?0:4;
    }
    wc.lpfnWndProc=meterProc;wc.lpszClassName=meter::CLASS;wc.hCursor=LoadCursorW(nullptr,IDC_HAND);
    if(RegisterClassW(&wc)){
        widget=CreateWindowExW(WINDOW_EX|WS_EX_LAYERED,meter::CLASS,L"FlClash Guard Speed",WS_POPUP,0,0,0,0,nullptr,nullptr,instance,nullptr);
        if(widget){updateMeter(true);SetTimer(win,3,1000,nullptr);}
    }
    SetTimer(win,4,15000,nullptr);
    if(show)showPanel();
    MSG msg;while(GetMessageW(&msg,nullptr,0,0)>0){TranslateMessage(&msg);DispatchMessageW(&msg);}
    if(updater.joinable())updater.join();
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
        else if(arg.rfind(L"--after-update ",0)==0){
            DWORD pid=wcstoul(arg.c_str()+15,nullptr,10);
            Handle old(OpenProcess(SYNCHRONIZE,FALSE,pid));
            if(old.h)WaitForSingleObject(old.h,10000);
            rc=tray(false);
        }
        else if(arg==L"--test-network"){smoke=testNetwork=true;rc=tray(false);}
        else if(arg==L"--preview"||arg==L"--preview-more"){expanded=arg==L"--preview-more";rc=previewImage();}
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
        else if(arg.empty()||arg==L"--show")rc=tray(!arg.empty());
        else if(arg==L"--arm"||arg==L"--off"||arg==L"--pause"||arg==L"--recover"||arg==L"--refresh"||arg==L"--resume"||arg==L"--validate"||arg==L"--drops")
            rc=elevated()?worker(arg,panelPid,panelRequest):(runAdmin(arg)?0:1);
        else rc=2;
    }catch(...){rc=5;}
    panel_text::renderer.reset();
    flags.reset();if(flagStream)flagStream->Release();
    GdiplusShutdown(token);WSACleanup();CoUninitialize();return rc;
}
