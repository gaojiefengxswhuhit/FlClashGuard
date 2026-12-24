// Refresh the local network snapshot, expire stale data and schedule exit checks.
void refresh(bool initial=false,bool opening=false){
    auto prior=view();
    state=inspect();net=network();
    const auto previousProfile=profileWatch.status;
    bool configChanged=!smoke&&profileWatch.update(templateCheck&&net.client==Client::Fl&&net.pid&&!net.conflict);
    if(configChanged){
        lookup.last={};
        if(profileRisk()&&previousProfile!=profileWatch.status){
            raiseAlert(wstring(L"FlClash · ")+profile_check::label(profileWatch.status),L"配置有风险");
        }else if(profile_check::risk(previousProfile)&&profileWatch.status==profile_check::Status::Good){
            lastAlert=L"关键规则已恢复";
            record(lastAlert,true);notify(L"配置已恢复",false);
        }
    }
    bool addressChanged=false;
    if(initial||opening||IsWindowVisible(win)||lookup.backgroundRequest||
       (lookup.backgroundEnabled&&lookup.nextBackground&&GetTickCount64()>=lookup.nextBackground)){
        auto ips=native6::addresses();
        addressChanged=!(localIPs==ips);
        if(addressChanged){InvalidateRect(win,nullptr,FALSE);localIPs=std::move(ips);copied=None;
            localPlaces=locateNetwork(localIPs);}
        auto sample=native6::read(localIPs);
        if(sample.time!=native.time||sample.state!=native.state||sample.method!=native.method)InvalidateRect(win,nullptr,FALSE);
        native=std::move(sample);
    }
    monitorMissing=state.mode==Mode::On&&monitorStopped();
    auto now=GetTickCount64();
    retrying=!smoke&&!monitorMissing&&state.mode==Mode::On&&monitorRetrying();
    if(page==Waiting&&replyDeadline&&now>=replyDeadline)
        note(L"尚未收到结果",L"请返回首页核对当前保护状态。操作可能仍在进行。");
    bool change=!(prior==view())||addressChanged||configChanged;
    if(initial||change){
        lookup.invalidate();
        watch4.local=watch6.local=false;
        watch4.failures=watch6.failures=0;
        auto line=summary().heading+L" · "+clientStatus();
        record(line);
        if(!smoke){
            wchar_t message[256];
            swprintf_s(message,L"%s  TUN=%d IPv4=%d IPv6=%d 放行匹配=%d",line.c_str(),!!net.luid,net.v4,net.v6,
                state.mode==Mode::On&&net.ready()&&state.luid==net.luid&&state.client==net.client);
            journal::write(false,message,state.error);
        }
        copied=None;
    }
    if(!smoke)watchRoutes(prior,initial);
    if(!smoke&&profileRisk()&&(configChanged||prior.condition!=health()))notify(L"配置有风险",true);
    if(!opening&&!smoke&&lookup.shouldCheck(now,health()==Health::Ready&&!profileRisk(),IsWindowVisible(win)))
        checkIP(true);
    bool clearHint=hintUntil&&now>=hintUntil;
    if(clearHint)hintUntil=0;
    if(initial||change||clearHint||state.mode==Mode::Paused)InvalidateRect(win,nullptr,FALSE);
    if(!initial&&!opening)ensureHomeIP();
}
