// UI-thread state. The sampler returns only app bitmasks, never endpoint addresses.
void raiseAlert(const wstring& message,const wchar_t* shortText){
    lastAlert=message;unread=true;
    record(message,true);
    notify(shortText,true);
    InvalidateRect(win,nullptr,FALSE);
}
void applySample(alerts::Sample current){
    unsigned before=aiSample.risk(),after=current.risk();
    bool changed=aiSample.running!=current.running||aiSample.complete!=current.complete||
        aiSample.direct4!=current.direct4||aiSample.direct6!=current.direct6;
    if(!current.complete){
        if(missedScans<3&&++missedScans==3)raiseAlert(L"AI 连接检查暂时不可用",L"检查未完成");
        if(missedScans<3)return;
    }else{
        if(missedScans>=3)record(L"AI 连接检查已恢复",true);
        missedScans=0;
    }
    for(unsigned i=0;i<3;i++){
        unsigned bit=1u<<i;
        if(((current.direct4&~aiSample.direct4)|(current.direct6&~aiSample.direct6))&bit){
            wstring family=(current.direct4&bit)?((current.direct6&bit)?L"双栈":L"IPv4"):L"IPv6";
            raiseAlert(wstring(alerts::appNames[i])+L" · "+family+L" 疑似直连",L"AI 疑似直连");
        }else if(current.complete&&(before&bit)&&!(after&bit)){
            record(wstring(alerts::appNames[i])+L" · 未再观察到直连",true);
        }
    }
    aiSample=current;
    if(changed)InvalidateRect(win,nullptr,FALSE);
}
std::future<alerts::Sample> scanning;
void sampleTick(){
    if(smoke)return;
    if(scanning.valid()){
        if(scanning.wait_for(std::chrono::milliseconds(0))!=std::future_status::ready)return;
        try{applySample(scanning.get());}catch(...){applySample({});}
    }
    try{scanning=std::async(std::launch::async,alerts::scan);}catch(...){applySample({});}
}
void compareExit(){
    auto compare=[](const wchar_t* family,alerts::ExitWatch& watch,const wstring& ip,
                    const std::string& region,const wstring& physical){
        auto change=watch.observe(ip,region,physical);
        wstring label=family;
        switch(change){
            case alerts::Change::Address: raiseAlert(label+L" 出口 IP 已变化",L"出口 IP 变化");break;
            case alerts::Change::Region: raiseAlert(label+L" 出口地区已变化",L"出口地区变化");break;
            case alerts::Change::Local: raiseAlert(label+L" 出口与本机地址相同",L"请核对出口");break;
            case alerts::Change::Missing: raiseAlert(label+L" 连续两次查询失败",L"出口查询失败");break;
            case alerts::Change::Recovered: record(label+L" 出口已重新核对",true);break;
            default:break;
        }
    };
    compare(L"IPv4",watch4,lookup.last.v4,lookup.last.code4,localIPs.v4);
    compare(L"IPv6",watch6,lookup.last.v6,lookup.last.code6,localIPs.v6);
}
void watchRoutes(const View& prior,bool initial){
    auto h=health();
    if(h==Health::Waiting){
        wstring reason=alerts::routeProblem(net);
        if(initial||prior.condition!=h||reason!=alerts::routeProblem(prior.path))
            raiseAlert(reason+L" · 保留拦截",reason.c_str());
    }else if(initial||prior.condition!=h){
        if(h==Health::Retrying)record(L"后台监测正在重试",true);
        else if(h==Health::Stopped)raiseAlert(L"保护监测已停止，请恢复监测",L"监测已停止");
        else if(h==Health::Fault||h==Health::Unknown)raiseAlert(L"保护状态异常，请检查规则",L"请检查保护");
        else if(!initial&&h==Health::Ready&&prior.condition!=Health::Trial){
            if(prior.condition==Health::Waiting||prior.condition==Health::Stopped||prior.condition==Health::Retrying||
               prior.condition==Health::Fault||prior.condition==Health::Unknown)record(L"保护与双栈路由已恢复",true);
            notify(L"保护已就绪",false);
        }
        else if(!initial&&h==Health::Off&&(prior.rules.mode==Mode::On||prior.rules.mode==Mode::Paused))
            raiseAlert(L"保护已关闭，应用可直连",L"保护已关闭");
    }
}
