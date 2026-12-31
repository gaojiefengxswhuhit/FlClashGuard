// Diagnostics, offline preview and integration tests. No production startup path.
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
    return img.Save(filename?filename:online?L"build\\network.png":page==More?L"build\\more.png":L"build\\preview.png",&png,nullptr)==Ok?0:1;
}
int diagnostics(bool probe){
    auto s=inspect();auto n=network();int test=policyTests();
    if(updates::test(false))++test;
    if(!traffic::tests())++test;
    if(!login_task::tests())++test;
    bool watchTests=alerts::tests();if(!watchTests)++test;
    bool profileTests=profile_check::tests();if(!profileTests)++test;
    bool cacheTests=ExitCache::tests();if(!cacheTests)++test;
    bool probeTests=native6::tests();if(!probeTests)++test;
    char buf[600]={};
    sprintf_s(buf,"policy_errors=%d mode=%d wfp=0x%08lX tun=%lu core=%lu v4=%d v6=%d elevated=%d\n",
        test,int(s.mode),s.error,n.index,n.pid,n.v4,n.v6,elevated());
    DWORD bytes;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
    auto recent=native6::read(native6::addresses());
    sprintf_s(buf,"probe_tests=%d probe_up=%d probe_down=%d probe_caution=%d\n",
        probeTests,recent.state==native6::Online,recent.state==native6::Unreachable,recent.showCaution(s.mode));
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
    profile_check::Watch profile;
    profile.update(preference(alertKey,L"CheckFlClashTemplate",0)==1&&isFl(n.client)&&n.pid&&!n.conflict);
    sprintf_s(buf,"cache_tests=%d profile_tests=%d config_checked=%d config_risk=%d config_status=%d\n",
        cacheTests,profileTests,profile.status!=profile_check::Status::Idle,profile_check::risk(profile.status),int(profile.status));
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
    auto snapshot=alerts::scan();
    sprintf_s(buf,"alert_tests=%d tcp_sample=%d apps_mask=%u possible_v4=%u possible_v6=%u\n",
        watchTests,snapshot.complete,snapshot.running,snapshot.direct4,snapshot.direct6);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
    bool embedded=!!FindResourceW(nullptr,MAKEINTRESOURCEW(103),RT_RCDATA);
    if(embedded)++test;
    sprintf_s(buf,"login_tests=1 embedded_worker=%d tun_permit_matches=%d\n",embedded,
        s.mode==Mode::On&&n.ready()&&s.client==n.client&&s.luid==n.luid);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)strlen(buf),&bytes,nullptr);
    for(auto c:clients){
        FWP_BYTE_BLOB* app=nullptr;
        auto rc=FwpmGetAppIdFromFileName0(coreFile(c).c_str(),&app);
        sprintf_s(buf,"client=%s installed=%d appid=%d selected=%d ready=%d conflict=%d\n",
            c==Client::Fl?"FlClash":c==Client::FlHelper?"FlClashHelper":c==Client::Verge?"Verge":"VergeAlpha",installed(c),!rc&&app&&app->size,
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
// Only synthetic samples are used in preview images.
bool testTrafficViews(){
    bool ok=traffic::tests();
    int now=traffic::today();
    int ym=moveMonth(now/100,-1);
    book.date=ym*100+24;
    for(int month=1;month<=12;month++)for(int d=1;d<=traffic::length(ym/100*100+month);d++){
        if(d%13==0)continue;
        UINT64 k=UINT64(month*d*17%31+1)*1024*1024;
        book.days.emplace(ym/100*10000+month*100+d,traffic::Day{k*71,k*519,3299000,78120000,false});
    }
    for(UINT64 i=0;i<=60;i++){
        double t=double(i);
        traffic::push(book.points,1000+i*1000,{true,(10+5*sin(t*.28)+2*cos(t*1.2)+sin(t*4.4))*1048576,
            (3+sin(t*.45)+cos(t*1.2))*1048576});
    }
    auto sample=[&](bool light){
        float f=scale;
        int w=int(tipW*f+.5f),h=int(tipH*f+.5f);
        panel_text::Surface frame(w,h);
        if(!frame.bits)return false;
        paintTip(frame.dc,w,h,f,book,book.points.back().rate,1,61000,{0,0,17,58},
                 {L"保护已开启",L"",L"",green},light);
        GdiFlush();
        Bitmap img(w,h,4*w,PixelFormat32bppRGB,frame.bits);
        CLSID png={0x557cf406,0x1a04,0x11d3,{0x9a,0x73,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
        return img.Save(light?L"build\\tip-light.png":L"build\\tip-dark.png",&png,nullptr)==Ok;
    };
    ok=ok&&sample(true)&&sample(false);
    action(Traffic);action(Older);action(ChooseDay+24);
    ok=ok&&page==Traffic&&selectedDate==book.date&&trafficHit(268,25)==ImportHistory&&
        trafficHit(298,61)==YearTab&&previewImage(false,L"build\\calendar.png")==0;
    action(DailyTab);ok=ok&&trafficHit(20,182)==ChooseDay+1&&previewImage(false,L"build\\bars.png")==0;
    action(YearTab);ok=ok&&previewImage(false,L"build\\year.png")==0;
    action(ChooseMonth+ym%100);ok=ok&&selectedDate/100==ym&&!trafficTab;
    action(GoToday);ok=ok&&selectedDate==now&&!shifted(1);
    action(Back);
    book={};
    return ok&&page==More;
}
int runPanelTests(){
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
            if(hit(int(120*scale),int(298*scale))!=Primary||hit(int(90*scale),int(342*scale))!=CheckIP||hit(int(170*scale),int(342*scale))!=Mask||hit(int(260*scale),int(342*scale))!=More)ok=false;
            navigate(More);
            if(hit(int(24*scale),int(22*scale))!=Back||hit(int(88*scale),int(70*scale))!=entries().front().id)ok=false;
            navigate(None);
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
    auto probeSample=native6::read(currentNet);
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
    retrying=true;ok=ok&&health()==Health::Retrying;
    monitorMissing=false;ok=ok&&health()==Health::Retrying;retrying=false;
    state.luid=0;ok=ok&&health()==Health::Waiting&&summary().heading==L"网卡尚未放行";
    state.luid=123;net.v6=false;ok=ok&&health()==Health::Waiting&&!(on==view());
    net.v6=true;
    for(auto mode:{Mode::Off,Mode::On,Mode::Paused,Mode::Trial,Mode::Fault,Mode::Unknown}){
        state={mode,123};
        navigate(More);
        for(int menu:{More,Tools,Settings}){
            if(menu!=More)action(menu);
            for(auto& item:entries()){
                const int y=item.top+item.height/2;
                ok=ok&&item.top+item.height<=(menu==Tools?171:HEIGHT)&&
                    hit(int(120*scale),int(y*scale))==item.id;
            }
            if(menu!=More)action(Back);
            ok=ok&&page==More;
        }
        action(Back);ok=ok&&page==None;
        ok=ok&&!summary().action.empty();
    }
    state=saved.rules;net=saved.path;monitorMissing=saved.condition==Health::Stopped;navigate(None);
    ok=ok&&foreground==GetForegroundWindow();
    if(testNetwork){
        // Exercise the same asynchronous path as the network button without touching policy.
        action(CheckIP);
        ok=ok&&page==None&&lookup.busy();
        auto until=GetTickCount64()+30000;
        MSG incoming={};
        while(lookup.busy()&&GetTickCount64()<until){
            if(PeekMessageW(&incoming,win,IPDONE,IPDONE,PM_REMOVE))DispatchMessageW(&incoming);
            else Sleep(30);
        }
        if(lookup.busy())ExitProcess(7);
        bool online=lookup.result==Test::Online;
        ok=ok&&online&&!lookup.last.country4.empty()&&!lookup.last.country6.empty();
        sprintf_s(line,"network_result=%d result_fresh=%d country4=%d country6=%d\n",int(lookup.result),!!lookup.resultAt,
            !lookup.last.country4.empty(),!lookup.last.country6.empty());
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
        bool cache=lookup.freshIP(lookup.resultAt)&&lookup.freshIP(lookup.resultAt+lookup.cacheLifetime-1)&&!lookup.freshIP(lookup.resultAt+lookup.cacheLifetime);
        auto savedResult=lookup.last;
        lookup.resultAt=GetTickCount64()-lookup.cacheLifetime-1;
        refresh();
        cache=cache&&!lookup.freshIP(GetTickCount64())&&lookup.last.v4==savedResult.v4&&lookup.last.v6==savedResult.v6&&!lookup.busy();
        lookup.resultAt=GetTickCount64();++lookup.revision;
        cache=cache&&!lookup.freshIP(lookup.resultAt);--lookup.revision;
        ok=ok&&cache;
        sprintf_s(line,"cache_ttl_and_invalidation=%d\n",cache);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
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
    aiSample={7,0,0,true};lookup.backgroundEnabled=true;
    profileWatch.status=profile_check::Status::Good;
    action(More);
    bool pages=page==More&&previewImage(false,L"build\\menu.png")==0;
    bool trafficOK=testTrafficViews();
    sprintf_s(line,"traffic_views=%d\n",trafficOK);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
    pages=pages&&trafficOK;
    action(Settings);
    templateCheck=false;
    pages=pages&&page==Settings&&target(298,232)==Background&&target(298,126)==AutoProtect;
    pages=pages&&target(298,283)==TemplateCheck&&target(298,337)==Versions&&target(298,75)==LaunchAtLogin;
    pages=pages&&target(298,181)==ShowSpeed&&showSpeed&&meterWidth()==112;
    action(TemplateCheck);pages=pages&&templateCheck;
    action(TemplateCheck);pages=pages&&!templateCheck;
    action(Background);pages=pages&&!lookup.backgroundEnabled;
    action(Background);pages=pages&&lookup.backgroundEnabled;
    action(Back);pages=pages&&page==More;
    action(Back);pages=pages&&page==None;
    action(Alerts);
    pages=pages&&page==Alerts&&target(290,310)==AlertHistory&&previewImage(false,L"build\\alerts.png")==0;
    profileWatch.status=profile_check::Status::AI;
    lastAlert=L"FlClash · AI 规则不完整";
    auto beforeQueries=lookup.queryBatches;checkIP(true);
    pages=pages&&alertActive()&&beforeQueries==lookup.queryBatches&&previewImage(false,L"build\\config-risk.png")==0;
    {
        auto savedState=state;auto savedNet=net;bool missing=monitorMissing;
        net.client=Client::Fl;net.pid=123;net.luid=4;net.v4=net.v6=true;net.conflict=false;
        state.mode=Mode::On;state.luid=net.luid;state.client=net.client;monitorMissing=false;
        auto oldLast=lookup.last;lookup.last={};navigate(None);
        const auto savedAddresses=localIPs;const auto savedPlaces=localPlaces;
        localIPs={L"192.168.1.25",L"2001:db8:12:3456::25",L"Wi-Fi"};
        localPlaces={};
        pages=pages&&summary().color==amber&&connection()==L"请检查"&&previewImage(false,L"build\\config-home.png")==0;
        localIPs=savedAddresses;localPlaces=savedPlaces;
        action(CheckIP);pages=pages&&page==Alerts&&lookup.queryBatches==beforeQueries;
        lookup.last=oldLast;state=savedState;net=savedNet;monitorMissing=missing;
    }
    profileWatch.status=profile_check::Status::Good;
    applySample({7,0,1,true});
    pages=pages&&unread&&alertActive()&&previewImage(false,L"build\\alert-risk.png")==0;
    auto count=events.size();applySample({7,0,1,true});pages=pages&&events.size()==count;
    action(AlertHistory);pages=pages&&page==AlertHistory&&target(23,19)==Back&&!unread&&rows.size()==1&&alertActive();
    applySample({7,0,0,true});pages=pages&&!alertActive()&&alertEvents.size()==2;
    action(Back);pages=pages&&page==Alerts;action(Back);
    pages=pages&&page==None;
    action(More);action(Settings);
    aiSample={};unread=false;lastAlert.clear();
    action(LaunchAtLogin);
    pages=pages&&loginSetting==Setting::Panel&&previewImage(false,L"build\\startup.png")==0;
    action(AutoProtect);
    pages=pages&&page==Notice&&confirmAction==AutoProtect&&previewImage(false,L"build\\login-info.png")==0;
    action(Back);pages=pages&&page==Settings;
    action(AutoProtect);action(Confirm);
    pages=pages&&page==Settings&&protectionAtLogin==LoginStatus::On&&loginSetting==Setting::Panel;
    pages=pages&&previewImage(false,L"build\\startup-on.png")==0;
    action(ShowSpeed);
    pages=pages&&page==Settings&&!showSpeed&&meterWidth()==40&&loginSetting==Setting::Panel&&
        protectionAtLogin==LoginStatus::On&&previewImage(false,L"build\\speed-off.png")==0;
    action(ShowSpeed);
    pages=pages&&showSpeed&&meterWidth()==112&&loginSetting==Setting::Panel&&protectionAtLogin==LoginStatus::On;
    action(LaunchAtLogin);pages=pages&&loginSetting==Setting::Off&&protectionAtLogin==LoginStatus::On;
    action(AutoProtect);action(Back);pages=pages&&protectionAtLogin==LoginStatus::On;
    action(AutoProtect);action(Confirm);
    pages=pages&&page==Settings&&loginSetting==Setting::Off&&protectionAtLogin==LoginStatus::Off;
    action(Back);pages=pages&&page==More;
    auto savedRules=state;
    state.mode=Mode::On;
    pages=pages&&previewImage(false,L"build\\menu-on.png")==0;
    state=savedRules;
    for(int id:{Validate,Recover,Exit,Refresh,Pause,Drops}){
        action(id);
        pages=pages&&page==Notice&&target(28,20)==Back&&target(40,225)==Back&&target(221,225)==Confirm;
        if(id==Recover)pages=pages&&previewImage(false,L"build\\confirm.png")==0;
        action(Back);
        pages=pages&&page==More;
    }
    localIPs={L"192.168.1.25",L"2001:db8:12:3456::25",L"Wi-Fi"};
    localPlaces.v6=offline::format("中国|浙江省|宁波市|0|CN");
    localPlaces.v4=localPlaces.v6;localPlaces.v4.shared=true;
    native={native6::Online,L"10:28:03",L"Ping"};
    action(Tools);
    pages=pages&&page==Tools&&target(24,20)==Back&&target(60,62)==entries().front().id&&previewImage(false,L"build\\tools.png")==0;
    state.mode=Mode::On;
    native={native6::Unreachable,L"17:20:08",L"Ping 和 HTTPS"};
    pages=pages&&previewImage(false,L"build\\tools-down.png")==0;
    state=savedRules;
    action(Back);action(More);
    lookup.last={L"192.0.2.1",trace6.ip,1,trace4.region,trace6.region,"SG","JP"};
    lookup.resultAt=GetTickCount64();
    pages=pages&&page==None&&target(180,82)==Copy4&&target(180,132)==Copy6&&target(180,195)==Local4&&target(180,246)==Local6&&previewImage(false,L"build\\home.png")==0&&flags;
    lookup.pending=2;lookup.queryRevision=lookup.revision;
    pages=pages&&target(180,82)==Copy4&&target(180,132)==None&&target(180,195)==Local4;
    ++lookup.revision;
    pages=pages&&target(180,82)==None&&previewImage(false,L"build\\cached.png")==0;
    --lookup.revision;lookup.pending=0;
    auto originalNet=net;auto originalState=state;
    state={Mode::On,123};net={123,10,41,true,true};monitorMissing=false;
    {
        auto oldVersion=installedLoginVersion;
        auto oldLogin=protectionAtLogin;
        protectionAtLogin=LoginStatus::On;
        installedLoginVersion=L"1.8.5";
        auto next=updates::parseVersion(updates::current);
        auto future=std::to_string(next[0])+"."+std::to_string(next[1])+"."+std::to_string(next[2]+1);
        releaseInfo={future,updates::Bytes(32),L"优化更新提示，改善任务栏显示。"};
        bool good=differentLoginVersion()&&updateAllowed(Health::Ready,false)&&updateAllowed(Health::Off,false)&&
            !updateAllowed(Health::Ready,true)&&!updateAllowed(Health::Off,true)&&
            target(90,301)==Primary&&target(170,301)==None&&target(275,301)==Versions&&
            previewImage(false,L"build\\update-home.png")==0;
        for(auto h:{Health::Waiting,Health::Trial,Health::Paused,Health::Retrying,Health::Stopped,Health::Unknown,Health::Fault})
            good=good&&!updateAllowed(h,false);
        if(updates::newer(releaseInfo))action(Versions);else good=false;
        good=good&&page==Notice&&confirmAction==Install&&target(240,226)==Confirm&&target(70,226)==Back&&
            body.find(releaseInfo.notes)!=wstring::npos&&previewImage(false,L"build\\update-offer.png")==0;
        action(Back);good=good&&page==None&&!installing&&!updatePending;
        action(More);action(Settings);
        good=good&&previewImage(false,L"build\\update-settings.png")==0;
        navigate(None);monitorMissing=true;if(updates::newer(releaseInfo))action(Versions);else good=false;
        good=good&&page==Notice&&confirmAction==None;
        action(Back);monitorMissing=false;
        installedLoginVersion=oldVersion;protectionAtLogin=oldLogin;releaseInfo={};offeredRelease={};
        sprintf_s(line,"update_offer=%d\n",good);
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&bytes,nullptr);
        ok=ok&&good;
    }
    action(Primary);pages=pages&&page==Alerts;
    action(Back);pages=pages&&page==None;
    action(More);action(TurnOff);
    pages=pages&&page==Notice&&confirmAction==Stop;
    action(Back);action(Tools);action(Drops);action(Back);
    pages=pages&&page==Tools;
    action(Back);action(Back);pages=pages&&page==None;
    net={456,45,4,true,true,Client::Verge};state={Mode::Off};
    pages=pages&&clientStatus()==L"Clash Verge 已就绪"&&entries().front().id==OpenVerge&&
          previewImage(false,L"build\\verge.png")==0;
    state={Mode::On,456};monitorMissing=false;
    pages=pages&&health()==Health::Waiting;
    state.client=Client::Verge;
    pages=pages&&health()==Health::Ready;
    net=originalNet;state=originalState;
    action(Mask);
    pages=pages&&masked&&target(180,82)==None&&target(180,132)==None&&target(180,195)==None&&target(180,246)==None&&previewImage(false,L"build\\masked.png")==0;
    action(Mask);
    lookup.last={};lookup.resultAt=0;action(More);
    for(int i=0;i<15;i++)record(L"出口 IP · 已查到两个地址");
    action(History);
    pages=pages&&page==History&&target(42,289)==PanelLog&&target(234,289)==MonitorLog&&rows.size()==14&&target(242,225)==Next&&previewImage(false,L"build\\recent.png")==0;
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
    pages=pages&&page==None&&EqualRect(&after,&live)&&panelInFront()&&GetForegroundWindow()==foreground;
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
