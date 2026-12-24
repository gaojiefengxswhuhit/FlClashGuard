// A separate, non-activating window. Hover never enters showPanel or runs an IP lookup.
constexpr int tipW=300,tipH=244;
constexpr wchar_t tipClass[]=L"FlClashGuard.SpeedTip";
HWND speedTip=nullptr;
float tipScale=1;
struct LoadSample {
    UINT64 idle=0,total=0;
    int cpu=-1,ram=-1;
    void read(){
        FILETIME a,b,c;
        auto ticks=[](FILETIME t){return (UINT64(t.dwHighDateTime)<<32)|t.dwLowDateTime;};
        if(GetSystemTimes(&a,&b,&c)){
            auto i=ticks(a),t=ticks(b)+ticks(c);
            if(total&&t>total&&i>=idle&&t-total>=i-idle)
                cpu=int(100.-100.*(i-idle)/(t-total)+.5);
            total=t;idle=i;
        }
        MEMORYSTATUSEX mem={sizeof(mem)};
        if(GlobalMemoryStatusEx(&mem))ram=int(mem.dwMemoryLoad);
    }
};
LoadSample tipLoad;
void renderTip(Graphics& g,float factor,const traffic::Book& data,const meter::Rate& rate,
               unsigned kinds,UINT64 now,const LoadSample& load,const Summary& status,bool light){
    auto ink=light?0xff151e2au:white,sub=light?0xff586477u:muted;
    auto up=light?0xff1564c4u:0xff8cbdffu,down=light?0xff007b65u:0xff66dfb5u;
    auto rule=light?0xffe3e8efu:0xff373e48u;
    g.Clear(Color(light?0xfffafbfdu:0xff20252cu));g.SetPageUnit(UnitPixel);
    g.SetSmoothingMode(SmoothingModeAntiAlias);g.ScaleTransform(factor,factor);
    auto link=kinds==1?L"Wi-Fi":kinds==2?L"以太网":kinds==3?L"Wi-Fi + 以太网":L"未连接";
    text(g,link,15,6,146,27,13.5f,ink,true);
    DWORD tint=status.color==green?down:status.color==neutral?sub:
        status.color==red?(light?0xffba2222:red):(light?0xff985100:amber);
    text(g,status.heading,151,6,134,27,12,tint,false,2);
    for(int n=0;n<2;n++){
        float x=n?162.f:15.f;
        auto color=n?down:up;
        text(g,n?L"↓ 下载":L"↑ 上传",x,36,116,20,11.5f,color,true);
        text(g,rate.valid?meter::format(n?rate.down:rate.up):L"—",x,54,127,28,17,ink,true,0,L"Segoe UI");
    }
    double peak=1;
    for(auto& p:data.points)if(p.rate.valid&&now-p.at<=60000)peak=std::max({peak,p.rate.down,p.rate.up});
    for(float y:{90.f,114.f,138.f})roundRect(g,16,y,268,.65f,.3f,rule);
    for(int series:{1,0}){
        DWORD color=series?down:up;
        Pen pen(Color(color),1.6f);pen.SetLineJoin(LineJoinRound);
        pen.SetLineCap(LineCapRound,LineCapRound,DashCapRound);
        SolidBrush fill(Color((color&0xffffff)|0x16000000)),dot{Color(color)};
        PointF prev{};UINT64 before=0;
        for(auto& p:data.points){
            if(!p.rate.valid||now-p.at>60000){before=0;continue;}
            PointF pt(284.f-float(now-p.at)*268.f/60000,138.f-float((series?p.rate.down:p.rate.up)/peak*47));
            if(before&&p.at-before<2200){
                PointF region[]={prev,pt,{pt.X,138.f},{prev.X,138.f}};
                g.FillPolygon(&fill,region,4);g.DrawLine(&pen,prev,pt);
            }
            prev=pt;before=p.at;
        }
        if(before)g.FillEllipse(&dot,prev.X-2,prev.Y-2,4.f,4.f);
    }
    if(peak>1)text(g,L"峰值 "+meter::format(peak),80,140,140,19,10.5f,sub,false,1);
    text(g,L"60 秒前",15,140,64,19,10.5f,sub);
    text(g,L"现在",223,140,62,19,10.5f,sub,false,2);
    int date=data.date;
    auto day=data.get(date),month=data.sum(date/100);
    text(g,L"今日",15,161,46,24,12,sub);
    text(g,L"↑ "+traffic::amount(day.up),68,161,104,24,12,up,false,2);
    text(g,L"↓ "+traffic::amount(day.down),175,161,110,24,12,down,false,2);
    text(g,L"本月合计",15,185,93,24,12,sub);
    text(g,traffic::amount(month.total()),135,185,150,24,12.5f,ink,true,2);
    roundRect(g,15,213,270,.65f,.3f,rule);
    auto percent=[](int v){return v<0?wstring(L"—"):to_wstring(v)+L"%";};
    text(g,L"CPU  "+percent(load.cpu),15,215,122,27,11.5f,sub);
    text(g,L"内存  "+percent(load.ram),158,215,127,27,11.5f,sub,false,2);
}
void paintTip(HDC dc,int w,int h,float ratio,const traffic::Book& data,const meter::Rate& rate,
              unsigned kinds,UINT64 now,const LoadSample& load,const Summary& status,bool light){
    using namespace panel_text;
    if(!renderer)renderer=std::make_unique<Renderer>();
    auto paint=[&](){Graphics g(dc);renderTip(g,ratio,data,rate,kinds,now,load,status,light);};
    std::vector<Label> labels;
    collecting=&labels;paint();collecting=nullptr;
    if(!renderer->paint(dc,w,h,ratio,labels))paint();
}
LRESULT CALLBACK speedTipProc(HWND h,UINT msg,WPARAM wp,LPARAM lp){
    if(msg==WM_MOUSEACTIVATE)return MA_NOACTIVATE;
    if(msg==WM_NCHITTEST)return HTTRANSPARENT;
    if(msg==WM_PAINT){
        PAINTSTRUCT ps;HDC dc=BeginPaint(h,&ps);RECT r={};GetClientRect(h,&r);
        panel_text::Surface frame(r.right,r.bottom);
        if(frame.bits){
            auto status=summary();
            if(alertActive()&&health()==Health::Ready){status.heading=L"有风险提醒";status.color=amber;}
            paintTip(frame.dc,r.right,r.bottom,tipScale,book,speed,previousSpeed.kinds,GetTickCount64(),tipLoad,
                status,preference(L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",L"AppsUseLightTheme",1)!=0);
            BitBlt(dc,0,0,r.right,r.bottom,frame.dc,0,0,SRCCOPY);
        }
        EndPaint(h,&ps);return 0;
    }
    return DefWindowProcW(h,msg,wp,lp);
}
void hideSpeedTip(){
    if(widget)KillTimer(widget,12);
    if(speedTip&&IsWindowVisible(speedTip))ShowWindow(speedTip,SW_HIDE);
}
void updateSpeedTip(bool open=false){
    if(!open&&(!speedTip||!IsWindowVisible(speedTip)))return;
    POINT p={};RECT r={};
    if(smoke||!showSpeed||!meterHover||IsWindowVisible(win)||!widget||!IsWindowVisible(widget)||
       !GetCursorPos(&p)||!GetWindowRect(widget,&r)||!PtInRect(&r,p)||WindowFromPoint(p)!=widget||
       (GetAsyncKeyState(VK_ESCAPE)&0x8000)){hideSpeedTip();return;}
    MONITORINFO mon={sizeof(mon)};
    if(!GetMonitorInfoW(MonitorFromWindow(widget,MONITOR_DEFAULTTONEAREST),&mon))return;
    float dpi=GetDpiForWindow(widget)/96.f;
    int gap=int(6*dpi);
    tipScale=std::min({dpi,float(mon.rcWork.right-mon.rcWork.left-2*gap)/tipW,
        float(r.top-mon.rcWork.top-2*gap)/tipH});
    if(tipScale<.7f){hideSpeedTip();return;}
    if(!speedTip){
        WNDCLASSW wc={};wc.lpfnWndProc=speedTipProc;wc.hInstance=GetModuleHandleW(nullptr);wc.lpszClassName=tipClass;
        if(!RegisterClassW(&wc)&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS)return;
        speedTip=CreateWindowExW(WINDOW_EX,tipClass,L"网速概览",WS_POPUP,0,0,0,0,nullptr,nullptr,wc.hInstance,nullptr);
        if(!speedTip)return;
        DWORD corner=2;DwmSetWindowAttribute(speedTip,DWMWA_WINDOW_CORNER_PREFERENCE,&corner,sizeof(corner));
    }
    tipLoad.read();
    int w=int(tipW*tipScale+.5f),h=int(tipH*tipScale+.5f);
    LONG x=std::clamp(r.left,mon.rcWork.left+gap,mon.rcWork.right-gap-w);
    SetWindowPos(speedTip,HWND_TOPMOST,x,r.top-h-gap,w,h,SWP_NOACTIVATE|SWP_SHOWWINDOW|SWP_NOOWNERZORDER);
    InvalidateRect(speedTip,nullptr,FALSE);
}
