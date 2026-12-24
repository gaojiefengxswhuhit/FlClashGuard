// UI actions, confirmation boundaries and requests to the elevated worker.
void saveLogin(Setting to){
    if(!smoke&&(elevated()||!startup::change(startup::path(),exe(),loginSetting,to))){
        readLogin();
        note(L"未更改登录设置",L"请用普通权限运行。若已有同名快捷方式，请在 Windows 启动文件夹核对目标和参数。Guard 不会替换其他程序的启动项。");return;
    }
    loginSetting=to;
    if(!smoke)journal::write(false,to==Setting::Off?L"已关闭面板自启动":L"已设置面板自启动");
    if(page==Notice)goBack();
    InvalidateRect(win,nullptr,FALSE);
}
void action(int id){
    if(installing)return;
    if(id==Primary&&health()==Health::Ready)id=profileRisk()?Open:Alerts;
    if(id==TurnOff&&health()==Health::Ready){ask(L"关闭保护？",L"关闭后，即使代理断开，应用也可以直接上网。",Stop,L"关闭保护");return;}
    if(id==Alerts){unread=false;navigate(Alerts);return;}
    if(id==AlertHistory){
        unread=false;navigate(AlertHistory);rows.assign(alertEvents.rbegin(),alertEvents.rend());return;
    }
    if(id==Background||id==TemplateCheck||id==ShowSpeed){
        bool& flag=id==ShowSpeed?showSpeed:id==Background?lookup.backgroundEnabled:templateCheck;
        DWORD enabled=flag?0:1;
        const wchar_t* key=id==ShowSpeed?L"ShowSpeed":id==Background?L"MonitorExit":L"CheckFlClashTemplate";
        if(!smoke&&RegSetKeyValueW(HKEY_CURRENT_USER,alertKey,key,REG_DWORD,&enabled,sizeof(enabled))!=ERROR_SUCCESS){
            note(L"无法保存设置",L"请确认当前用户有写入设置的权限。");return;
        }
        flag=!!enabled;
        if(id==ShowSpeed){
            if(!smoke){hideSpeedTip();updateMeter(true);}
        }else if(id==Background)lookup.nextBackground=0;
        else if(!smoke)refresh();
        InvalidateRect(win,nullptr,FALSE);return;
    }
    if(id==Traffic){
        selectedDate=traffic::today();trafficTab=0;navigate(Traffic);return;
    }
    if(page==Traffic&&id!=Back&&id!=More){
        if(id==ImportHistory){
            if(smoke)return;
            if(book.blocked){note(L"无法导入",L"本机流量文件不可用，未覆盖原文件。");return;}
            auto records=traffic::discover(traffic::today());
            if(records.empty()){
                note(L"未找到旧记录",L"可将 TrafficMonitor 的 history_traffic.dat 复制到用户目录下的 TrafficMonitor 文件夹，再重试。只导入昨天及以前分开记录上下行的日期。");return;
            }
            pendingHistory.clear();
            for(auto& row:records)if(!book.days.count(row.first))pendingHistory.insert(row);
            if(pendingHistory.empty()){note(L"记录已是最新",L"已有日期不会重复累计。");return;}
            ask(L"导入 TrafficMonitor 记录？",L"找到 "+to_wstring(pendingHistory.size())+
                L" 天可补充的记录。只导入昨天及以前的空缺日期，保留原文件。\n\n旧版可能选择不同网卡，历史流量仅供参考。",MergeHistory,L"导入");return;
        }
        if(id==GoToday){selectedDate=traffic::today();trafficTab=0;}
        else if(id==Older||id==Later){
            auto next=shifted(id==Older?-1:1);if(next)selectedDate=next;
        }else if(id>=CalendarTab&&id<=YearTab)trafficTab=id-CalendarTab;
        else if(id>ChooseDay&&id<=ChooseDay+31)selectedDate=selectedDate/100*100+id-ChooseDay;
        else if(id>ChooseMonth&&id<=ChooseMonth+12){
            int ym=selectedDate/10000*100+id-ChooseMonth;
            selectedDate=std::min(traffic::today(),ym*100+traffic::length(ym));trafficTab=0;
        }
        InvalidateRect(win,nullptr,FALSE);return;
    }
    if(id==Versions){
        if(updates::newer(releaseInfo))offer();
        else if(updatePending){updateManual=true;navigate(Versions);heading=L"正在检查更新";body=L"正在连接 GitHub…";}
        else beginUpdate(false,true);
        return;
    }
    if(id==Back||(id==More&&page!=None)){
        goBack();ensureHomeIP();return;
    }
    if(menuPage(id)){
        navigate(id);return;
    }
    if(id==Previous||id==Next){
        offset+=id==Previous?-perPage:perPage;
        InvalidateRect(win,nullptr,FALSE);return;
    }
    if(id==CheckIP){
        if(profileRisk()){action(Alerts);return;}
        checkIP();return;
    }
    if(id==Copy4||id==Copy6||id==Local4||id==Local6){
        if((id==Copy4&&(lookup.refreshingMask()&1))||(id==Copy6&&(lookup.refreshingMask()&2)))return;
        if(copyAddress(id==Local4?localIPs.v4:id==Local6?localIPs.v6:id==Copy4?lookup.last.v4:lookup.last.v6)){
            copied=id;copyUntil=GetTickCount64()+1500;InvalidateRect(win,nullptr,FALSE);
        }else note(L"复制失败",L"请稍后再试。");
        return;
    }
    if(id==Mask){masked=!masked;copied=None;navigate(None);ensureHomeIP();return;}
    if(id==Open||id==OpenVerge){
        auto client=id==Open?Client::Fl:Client::Verge;
        auto path=clientDir(client),app=clientFile(client);
        if(reinterpret_cast<INT_PTR>(ShellExecuteW(win,L"open",app.c_str(),nullptr,path.c_str(),SW_SHOWNORMAL))>32)hidePanel();
        else note(wstring(L"无法打开 ")+clientName(client),L"请检查客户端是否安装在系统 Program Files 目录下。");
        return;
    }
    if(id==PanelLog||id==MonitorLog){
        if(smoke)return;
        auto path=journal::file(id==MonitorLog);
        if(path.empty()||GetFileAttributesW(path.c_str())==INVALID_FILE_ATTRIBUTES){
            note(L"暂无日志",L"该组件还未写入日志，或文件不可用。");return;
        }
        wchar_t dir[MAX_PATH]={};
        UINT len=GetSystemDirectoryW(dir,MAX_PATH);
        auto editor=wstring(dir)+L"\\notepad.exe",args=L"\""+path+L"\"";
        if(!len||len>=MAX_PATH||reinterpret_cast<INT_PTR>(ShellExecuteW(win,L"open",editor.c_str(),args.c_str(),nullptr,SW_SHOWNORMAL))<=32)
            note(L"无法打开日志",path);
        else hidePanel();
        return;
    }
    if(id==History){
        navigate(History);
        rows.assign(events.rbegin(),events.rend());
        return;
    }
    if(id==Confirm){
        if(page!=Notice||!confirmAction)return;
        if(!(prompted==view())){navigate(None);showHint();return;}
        id=confirmAction;
    }else{
        switch(id){
        case LaunchAtLogin:
            saveLogin(loginSetting==Setting::Panel?Setting::Off:Setting::Panel);return;
        case AutoProtect:
            if(protectionAtLogin==LoginStatus::Unknown){
                note(L"无法核对登录任务",L"请检查 Windows 任务计划程序。没有修改任何设置。");return;
            }
            if(protectionAtLogin==LoginStatus::On||protectionAtLogin==LoginStatus::Missing)
                ask(L"关闭登录自动保护？",L"确认 Windows 授权后，下次登录不再自动开启保护。当前保护和网速显示不变。",AutoProtect,L"关闭自动保护");
            else ask(L"登录后自动保护？",L"现在授权一次，安装到 Program Files 并创建 Windows 登录任务。以后代理接管 IPv4 和 IPv6 后自动开启，不再弹窗或试用。\n\n等待时仍可能直连。代理掉线时，应用可能无法联网。",AutoProtect,L"授权并开启");
            return;
        case Primary:
            switch(health()){
            case Health::Off:
                if(!net.ready())note(L"请检查代理连接",net.conflict?L"请只运行一个代理核心，确保 IPv4 和 IPv6 由同一张虚拟网卡接管。":!net.pid?L"请打开 FlClash 或 Clash Verge 并连接节点。":L"请开启虚拟网卡（TUN）和 IPv6，确认双栈路由均通过代理。");
                else ask(L"开启保护？",wstring(L"当前使用 ")+clientName(net.client)+L"。代理断开时，整台电脑的应用可能无法联网。\n\n先试用 60 秒。请打开常用网页，能上网再选「保留保护」。不确认会自动撤销。",Start,L"试用 60 秒");
                return;
            case Health::Waiting:
                if(net.ready()){action(Refresh);return;}
                note(L"等待代理连接",L"请只开启一个代理的虚拟网卡。若仍无法上网，可在「更多」中选择「紧急恢复网络」，这会关闭保护。");return;
            case Health::Unknown:note(L"无法确认保护状态",L"请在「更多 → 网络诊断」查看错误信息。");return;
            case Health::Trial:note(L"正在试用保护",L"请打开常用网页。能正常上网就在倒计时窗口选择「保留保护」。不确认会自动撤销。");return;
            case Health::Ready:return;
            case Health::Paused:id=Resume;break;
            case Health::Retrying:action(History);return;
            case Health::Stopped:id=Refresh;break;
            case Health::Fault:id=Recover;break;
            }
            break;
        case Exit:
            if(lookup.busy()){note(L"正在查询出口 IP",L"请稍后再退出。");return;}
            ask(L"退出 Guard？",state.mode==Mode::Off?L"左下角的网速显示会关闭。登录保护任务独立运行。":L"退出显示不会解除已保留的保护。可重新运行 Guard，或紧急恢复网络。",Quit,L"退出 Guard");return;
        case Validate:ask(L"检查能否开启保护",L"Windows 会请求管理员授权。检查完成后自动撤销测试规则，不会开启保护，也不会断网。",Validate,L"开始检查");return;
        case Pause:ask(L"暂停保护 10 分钟？",L"这段时间内应用可以直接上网。倒计时结束或关闭倒计时窗口时，保护自动恢复。",Pause,L"暂停 10 分钟");return;
        case Refresh:ask(L"重新识别网卡",L"重新检查当前代理和虚拟网卡，更新保护规则。需要 Windows 管理员授权。",Refresh,L"重新识别");return;
        case Drops:ask(L"拦截记录",L"读取 Windows 最近 15 分钟内与当前保护规则匹配的记录。需要管理员授权。",Drops,L"读取记录");return;
        default:break;
        }
        if(id==Recover){ask(L"紧急恢复网络？",L"移除 FlClash Guard 的保护规则，允许应用直接上网。其他防火墙规则保持不变。",Recover,L"解除保护");return;}
    }
    switch(id){
    case AutoProtect:{
        bool enable=protectionAtLogin==LoginStatus::Off||protectionAtLogin==LoginStatus::Disabled;
        if(smoke){protectionAtLogin=enable?LoginStatus::On:LoginStatus::Off;goBack();break;}
        runAdmin(enable?L"--enable-login":L"--disable-login",true);break;
    }
    case MergeHistory:{
        if(smoke||pendingHistory.empty())return;
        size_t previous=book.days.size();
        if(book.merge(pendingHistory)){
            note(L"导入完成",L"已补充 "+to_wstring(book.days.size()-previous)+L" 天的流量记录。点击日历可查看每天的来源。");
        }else note(L"保存失败",L"没有修改旧记录，请检查本机可用空间和写入权限。");
        pendingHistory.clear();return;
    }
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
