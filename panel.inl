// Panel rendering and pointer hit testing share the same menu definitions.
struct Entry {
    int id;
    const wchar_t* name;
    int top=0,height=0;
    const wchar_t* description=nullptr;
    bool contains(int y)const{return y>=top&&y<top+height;}
};
std::vector<Entry> entries(){
    std::vector<Entry> list;
    if(page==Settings){
        return {{LaunchAtLogin,L"登录时启动 Guard",50,51,
                    loginSetting==Setting::Other?L"同名启动项指向其他程序":
                    loginSetting==Setting::Unavailable?L"无法读取启动项":L"自动启动任务栏面板"},
                {AutoProtect,L"登录后自动保护",101,51,
                    protectionAtLogin==LoginStatus::Unknown?L"无法确认，请检查任务计划程序":
                    protectionAtLogin==LoginStatus::Missing?L"程序缺失，点击移除残留任务":
                    protectionAtLogin==LoginStatus::Disabled?L"任务已停用，点击重新开启":
                    protectionAtLogin==LoginStatus::On?L"代理双栈就绪后自动开启":L"首次需授权，之后自动开启"},
                {ShowSpeed,L"显示网速",156,51,showSpeed?L"在任务栏显示上传和下载速度":L"仅显示盾牌，继续统计流量"},
                {Background,L"后台检查出口",207,51,L"保护和双栈就绪时，每 5 分钟一次"},
                {TemplateCheck,L"FlClash 配置检查",258,51,L"仅适用 Ai / Proxies / Final 分组"},
                {Versions,updates::newer(releaseInfo)?L"安装新版本":L"检查更新",313,49,
                    differentLoginVersion()?L"登录组件版本不同 · 仅更新面板":L"正式版 · 更新前会先征求确认"}};
    }
    if(page==Tools){
        if(state.mode==Mode::Off)list.push_back({Validate,L"检查能否开启保护"});
        if(state.mode==Mode::On)list.push_back({Refresh,L"重新识别网卡"});
        list.push_back({History,L"最近状态"});
        if(state.mode==Mode::Trial||state.mode==Mode::On||state.mode==Mode::Paused)
            list.push_back({Drops,L"拦截记录"});
    }else{
        auto active=net.pid||state.mode==Mode::Off?net.client:state.client;
        if(active==Client::Fl||(!net.pid&&installed(Client::Fl)))list.push_back({Open,L"打开 FlClash"});
        if(active!=Client::Fl||(!net.pid&&installed(Client::Verge)))list.push_back({OpenVerge,L"打开 Clash Verge"});
        list.push_back({Traffic,L"流量统计"});
        list.push_back({Settings,L"设置"});
        list.push_back({Tools,L"网络诊断"});
        if(state.mode==Mode::On)list.push_back({Pause,L"暂停保护 10 分钟"});
        if(health()==Health::Ready)list.push_back({TurnOff,L"关闭保护"});
        if(state.mode!=Mode::Off)list.push_back({Recover,L"紧急恢复网络"});
        list.push_back({Exit,L"退出 Guard"});
    }
    int h=page==Tools?39:std::min(53,282/int(list.size()));
    int y=page==Tools?49:54;
    for(auto& item:list){
        if(item.id==Pause||item.id==Exit)y+=10;
        item.top=y;item.height=h;y+=h;
    }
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
    case LaunchAtLogin:return 0xe7e8;
    case ShowSpeed:return 0xe9d2;
    case AutoProtect:return 0xea18;
    case Alerts:return 0xe7ba;
    case TurnOff:return 0xe7e8;
    case Validate:return 0xea18;
    case Open:case OpenVerge:return 0xe8a7;
    case Mask:return masked?0xe7b3:0xed1a;
    case Traffic:return 0xe9d2;
    case Settings:return 0xe713;
    case Tools:return 0xe9d9;
    case TemplateCheck:return 0xe8a5;
    case Background:return 0xe774;
    case Versions:return 0xe895;
    case Refresh:return 0xe72c;
    case History:return 0xe81c;
    case Drops:return 0xe7e7;
    case Recover:return 0xe90f;
    case Exit:return 0xf3b1;
    default:return 0xe946;
    }
}
void toggle(Graphics& g,float cy,bool on){
    roundRect(g,274,cy-10,40,20,10,on?panelInk(blue):panelInk(muted));
    if(!on)roundRect(g,275,cy-9,38,18,9,card());
    roundRect(g,on?298.f:278.f,cy-6,12,12,6,on?(lightPanel?white:0xff132331):panelInk(muted));
}
#include "traffic_panel.inl"
void renderMore(Graphics& g){
    header(g,page==Tools?L"网络诊断":page==Settings?L"设置":L"更多");
    auto list=entries();
    for(auto& item:list){
        float y=float(item.top),h=float(item.height),cy=y+h/2;
        auto id=item.id;
        roundRect(g,14,y,316,h-1,7,hover==id?highlight():card());
        glyph(g,itemSymbol(id),34,cy,15,panelInk(id==Recover?amber:muted));
        text(g,item.name,55,item.description?cy-23:y,239,item.description?24:h,13.5f,panelInk(white),item.description!=nullptr);
        if(id==AutoProtect&&protectionAtLogin==LoginStatus::On&&differentLoginVersion())
            text(g,L"已安装登录组件 v"+installedLoginVersion,55,cy-1,216,22,11.5f,panelInk(muted));
        else if(item.description)text(g,item.description,55,cy-1,216,22,11.5f,panelInk(muted));
        if(id==Traffic||id==Tools||id==Settings)glyph(g,0xe76c,307,cy,11,panelInk(muted));
        if(id==LaunchAtLogin)toggle(g,cy,startup::active(loginSetting));
        if(id==ShowSpeed)toggle(g,cy,showSpeed);
        if(id==AutoProtect)toggle(g,cy,protectionAtLogin==LoginStatus::On);
        if(id==Settings&&updates::newer(releaseInfo))text(g,L"有更新",194,y,94,h,12,panelInk(blue),false,2);
        if(id==TemplateCheck)toggle(g,cy,templateCheck);
        if(id==Background)toggle(g,cy,lookup.backgroundEnabled);
        if(id==Versions)text(g,updates::newer(releaseInfo)?L"v"+releaseInfo.label():L"v" GUARD_VERSION_W,170,cy-23,144,24,12,panelInk(blue),false,2);
    }
}

constexpr int perPage=5;
void renderPage(Graphics& g){
    if(page==Alerts){
        header(g,L"保护详情");
        text(g,net.client==Client::Fl?L"FlClash 配置":L"Clash Verge 配置",17,44,135,28,12,panelInk(muted),true);
        text(g,net.client==Client::Fl?profile_check::label(profileWatch.status):L"未检查",141,44,185,28,12,
            panelInk(profileRisk()?red:profileWatch.status==profile_check::Status::Good?green:muted),true,2);
        roundRect(g,15,74,314,100,9,card());
        for(unsigned i=0;i<3;i++){
            unsigned bit=1u<<i;float y=75+float(i)*33;
            bool risk=!!(aiSample.risk()&bit);
            const wchar_t* status=risk?((aiSample.direct4&bit)?((aiSample.direct6&bit)?L"双栈疑似直连":L"IPv4 疑似直连"):L"IPv6 疑似直连"):
                !aiSample.complete?L"暂未核实":!(aiSample.running&bit)?L"未运行":L"未见疑似直连";
            text(g,alerts::appNames[i],27,y,104,32,13,panelInk(white),true);
            text(g,status,128,y,187,32,12,panelInk(risk?red:!aiSample.complete||!(aiSample.running&bit)?muted:green),false,2);
            if(i<2)roundRect(g,27,y+32,290,.5f,.25f,divider());
        }
        text(g,L"仅检查已建立的 TCP，不覆盖浏览器和 UDP。",17,177,320,24,11.5f,panelInk(muted));
        roundRect(g,15,206,314,47,8,card());
        text(g,L"出口检查",27,206,122,47,13,panelInk(white),true);
        const wchar_t* status=!lookup.backgroundEnabled?L"后台检查已关":
            profileRisk()||health()!=Health::Ready?L"已暂停":L"每 5 分钟";
        text(g,status,145,206,170,47,12,panelInk(muted),false,2);
        text(g,profileRisk()?L"请在 FlClash 恢复配置。":L"检测站点的出口可能与 AI 服务不同。",17,257,310,23,11.5f,panelInk(profileRisk()?red:muted));
        roundRect(g,15,289,314,64,9,hover==AlertHistory?highlight():card());
        text(g,L"最近提醒",27,292,208,26,12,panelInk(muted),true);
        text(g,lastAlert.empty()?L"本次运行暂无提醒":lastAlert,27,317,264,28,12.5f,panelInk(white));
        glyph(g,0xe76c,307,321,12,panelInk(muted));
        return;
    }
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
        roundRect(g,14,241,316,.5f,.25f,divider());
        text(g,L"本地 IPv6 地址",20,247,145,26,12,panelInk(muted));
        text(g,localIPs.name.empty()?L"网卡未连接":localIPs.v6.empty()?L"未分配公网地址":L"已分配公网地址",
             164,247,160,26,12,panelInk(white),false,2);
        text(g,L"最近一次直连探测",20,274,135,26,12,panelInk(muted));
        wstring outcome=native.method.empty()?native.label():native.method+L" "+native.label();
        text(g,outcome,149,274,175,26,12,panelInk(native.state==native6::Online?green:
            native.state==native6::Unreachable?amber:muted),false,2);
        if(!native.time.empty()){
            text(g,L"探测时间",20,300,145,24,12,panelInk(muted));
            text(g,native.time,164,300,160,24,12,panelInk(muted),false,2);
        }
        wchar_t error[80]={};
        if(state.error)swprintf_s(error,L"读取保护状态失败  0x%08lX",state.error);
        text(g,state.error?error:native.showCaution(state.mode)?L"保护可能影响直连探测，失败原因未确定。":
             L"直连探测与代理连接分开检查。",18,329,308,27,11.5f,panelInk(muted));
        return;
    }
    if(page==History||page==AlertHistory||page==Drops){
        header(g,page==AlertHistory?L"最近提醒":page==History?L"最近状态":L"拦截记录");
        text(g,page==AlertHistory?L"仅保留本次运行的最近 14 条提醒和恢复记录":
            page==History?L"仅保留本次运行的最近 14 条状态":L"近 15 分钟的 Windows 记录，可能不完整",18,47,308,24,11,panelInk(muted));
        if(page==History){
            for(int id:{PanelLog,MonitorLog}){
                float x=id==PanelLog?16.f:176.f;
                roundRect(g,x,270,152,42,7,hover==id?highlight():card());
                text(g,id==PanelLog?L"查看面板日志":L"查看监测日志",x,270,152,42,13,panelInk(blue),false,1);
            }
            text(g,L"日志仅保存在本机，不记录 IP 地址。",16,319,312,28,11.5f,panelInk(muted),false,1);
        }
        if(page==AlertHistory&&rows.empty())text(g,L"本次运行暂无提醒",18,110,308,38,13,panelInk(muted),false,1);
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
        button(Back,confirmAction==Install?L"稍后再说":L"取消",16,128);
        button(Confirm,confirmLabel,154,174,true);
        if(confirmAction==Install){
            roundRect(g,16,267,312,75,8,card());
            text(g,L"当前面板",28,274,110,27,12,panelInk(muted));
            text(g,L"v" GUARD_VERSION_W,138,274,178,27,12,panelInk(white),true,2);
            text(g,L"登录保护组件",28,306,112,27,12,panelInk(muted));
            text(g,installedLoginVersion.empty()?protectionAtLogin==LoginStatus::Off?wstring(L"未启用"):wstring(L"版本未知"):
                L"v"+installedLoginVersion+L" · 保留",140,306,176,27,12,panelInk(white),false,2);
        }
    }else button(Back,L"返回",16,312);
}
void render(Graphics& g,float factor){
    lightPanel=preference(L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",L"AppsUseLightTheme",1)!=0;
    g.Clear(Color(lightPanel?0xfff6f7f9:0xff252629));g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetPageUnit(UnitPixel);
    g.SetTextRenderingHint(TextRenderingHintAntiAliasGridFit);g.ScaleTransform(factor,factor);
    painted=view();
    if(page==Traffic){drawTraffic(g);return;}
    if(page==More||page==Settings){renderMore(g);return;}
    if(page!=None){renderPage(g);return;}
    auto s=summary();
    auto hot=[](int id){return hover==id;};
    glyph(g,alertBadge()?0xe7ba:s.color==green?0xe73e:0xea18,28,28,23,panelInk(alertBadge()?amber:s.color));
    text(g,s.heading,49,5,160,26,15.5f,panelInk(white),true);
    text(g,clientStatus(),174,5,153,26,12,panelInk(net.ready()&&!profileRisk()?green:amber),false,2);
    bool showAlert=alertBadge()&&(health()==Health::Ready||health()==Health::Off);
    wstring detail=profileRisk()?wstring(profile_check::label(profileWatch.status))+L"，请暂停使用 AI":aiSample.risk()?L"AI 应用疑似直连":watch4.local||watch6.local?L"出口与本机地址相同":lastAlert;
    text(g,GetTickCount64()<hintUntil?L"状态刚刚变化，请重新选择":showAlert?detail+L"  ›":s.desc,49,29,284,23,12,
         panelInk(showAlert?amber:muted));
    for(float y:{60.f,171.f}){
        roundRect(g,15,y,314,104,8,divider());
        roundRect(g,15.6f,y+.6f,312.8f,102.8f,7.5f,card());
    }
    auto row=[&](float y,bool v6,const wstring& ip,const wstring& country,bool local=false){
        int id=local?(v6?Local6:Local4):(v6?Copy6:Copy4);
        bool available=!ip.empty();
        bool refreshing=!local&&!!(lookup.refreshingMask()&(v6?2u:1u));
        bool loading=refreshing&&!available;
        bool success=copied==id;
        if(!masked&&available&&!refreshing&&hot(id))roundRect(g,18,y+1,308,49,5,highlight());
        const auto& place=v6?localPlaces.v6:localPlaces.v4;
        wstring title=wstring(local?L"本地 ":L"出口 ")+(v6?L"IPv6":L"IPv4");
        if(local&&place.shared&&!masked)title+=L"（同网）";
        if(refreshing&&available&&!masked)title+=L"（上次）";
        text(g,title,27,y+2,115,23,12,panelInk(muted),true);
        wstring placeLabel=local?(masked?L"":place.label.empty()?country:place.label):
            profileRisk()?L"已暂停查询":loading?L"":!available?L"未获取":country.empty()?L"地区未知":country;
        bool flag=!success&&available&&!loading&&!(local&&masked)&&drawFlag(g,local?place.code:(v6?lookup.last.code6:lookup.last.code4),299,y+7);
        text(g,success?L"已复制":placeLabel,141,y+2,flag?152.f:176.f,23,placeLabel.size()>13?11.f:13.f,
            panelInk(success?green:available?white:muted),false,2);
        wstring label=!local&&profileRisk()?L"—":loading?L"正在查询…":!available?(local&&v6?L"未分配公网 IPv6":L"暂时无法获取地址"):masked?L"地址已隐藏":ip;
        text(g,label,27,y+22,273,25,v6?11.6f:12.4f,panelInk(available&&!masked?white:muted),false,0,
             available&&!masked?L"Consolas":L"Microsoft YaHei UI");
        if(available&&!masked&&!refreshing)glyph(g,success?0xe73e:0xe8c8,310,y+35,12,panelInk(success?green:hot(id)?blue:muted));
    };
    row(61,false,lookup.last.v4,lookup.last.country4);
    roundRect(g,27,112,290,.5f,.25f,divider());
    row(112,true,lookup.last.v6,lookup.last.country6);
    row(172,false,localIPs.v4,localIPs.name,true);
    roundRect(g,27,223,290,.5f,.25f,divider());
    row(223,true,localIPs.v6,localIPs.name,true);
    if(updates::newer(releaseInfo)){
        bool details=health()==Health::Ready&&!profileRisk();
        roundRect(g,16,283,151,37,8,hot(Primary)?highlight():card());
        text(g,details?L"保护详情":s.action,16,283,151,37,13,panelInk(alertBadge()?amber:white),true,1);
        roundRect(g,176,283,152,37,8,hot(Versions)?(lightPanel?0xff1775bb:0xffa9ccff):panelInk(blue));
        text(g,installing?wstring(L"正在更新…"):L"更新到 "+releaseInfo.label(),176,283,152,37,13,
            lightPanel?white:0xff0d1a2a,true,1);
    }else if(health()==Health::Ready&&!profileRisk()){
        roundRect(g,16,283,312,37,8,hot(Primary)?highlight():card());
        glyph(g,0xea18,34,301,15,panelInk(alertBadge()?amber:green));
        text(g,L"保护详情",50,283,118,37,13,panelInk(white),true);
        text(g,alertActive()?L"请检查":unread?L"有新提醒":L"暂无新提醒",158,283,134,37,12,panelInk(alertBadge()?amber:muted),false,2);
        glyph(g,0xe76c,308,301,11,panelInk(muted));
    }else{
        DWORD accent=lightPanel?(hot(Primary)?0xff1775bb:0xff0067b8):(hot(Primary)?0xffa9ccff:blue);
        roundRect(g,16,283,312,37,8,accent);
        text(g,s.action,16,283,312,37,14,lightPanel?white:0xff0d1a2a,true,1);
    }
    auto tool=[&](float x,int id,wchar_t icon,const wchar_t* label,bool disabled=false){
        if(hot(id)&&!disabled)roundRect(g,x,325,104,37,6,highlight());
        DWORD tint=panelInk(disabled?muted:white);
        glyph(g,icon,x+21,343,13,tint);
        text(g,label,x+34,325,68,37,12.5f,tint);
    };
    tool(16,CheckIP,0xe72c,profileRisk()?L"查配置":lookup.busy()?L"刷新中":L"刷新 IP",lookup.busy());
    tool(120,Mask,itemSymbol(Mask),masked?L"显示 IP":L"隐藏 IP");
    tool(224,More,0xe712,L"更多");
    for(float x:{120.f,224.f})roundRect(g,x,336,.6f,15,.3f,divider());
    if(updates::newer(releaseInfo)){
        SolidBrush dot(Color(panelInk(blue)));g.FillEllipse(&dot,293.f,334.f,6.f,6.f);
    }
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
    if(page==Traffic)return trafficHit(x,y);
    if(page==Alerts){
        if(x>=8&&x<46&&y>=4&&y<41)return Back;
        if(x<15||x>=329)return None;

        if(y>=289&&y<353)return AlertHistory;
        return None;
    }
    if(page!=None&&!menuPage(page)){
        if(x>=8&&x<46&&y>=4&&y<41)return Back;
        if(page==History&&y>=270&&y<312){
            if(x>=16&&x<168)return PanelLog;
            if(x>=176&&x<328)return MonitorLog;
        }
        if(x<16||x>=328||y<210||y>=245)return None;
        if(page==History||page==AlertHistory||page==Drops){
            if(rows.size()<=perPage)return Back;
            if(x<116&&offset)return Previous;
            return x>=228&&offset+perPage<int(rows.size())?Next:None;
        }
        if(!confirmAction||x<144)return Back;
        return x>=154?Confirm:None;
    }
    if(menuPage(page)){
        if(x>=8&&x<46&&y>=4&&y<41)return Back;
        if(x>=14&&x<330)for(auto& it:entries())if(it.contains(y))return it.id;
        return None;
    }
    if(x>=12&&x<330&&y>=4&&y<56)return Alerts;
    if(x>=16&&x<328&&y>=61&&y<163&&!masked){
        if(y<112&&!(lookup.refreshingMask()&1)&&!lookup.last.v4.empty())return Copy4;
        if(y>=112&&!(lookup.refreshingMask()&2)&&!lookup.last.v6.empty())return Copy6;
    }
    if(!masked&&x>=16&&x<328&&y>=172&&y<274){
        if(y<223&&!localIPs.v4.empty())return Local4;
        if(y>=223&&!localIPs.v6.empty())return Local6;
    }
    if(x>=16&&x<328&&y>=283&&y<320){
        if(updates::newer(releaseInfo)&&x>=167)return x>=176?Versions:None;
        return Primary;
    }
    if(y>=325&&y<362&&x>=16&&x<328){
        if(x<120)return lookup.busy()?None:CheckIP;
        return x<224?Mask:More;
    }
    return None;
}
