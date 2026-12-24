// Only the meter is a child of the taskbar. The control panel remains an
// independent no-activate window. No shell controls are moved or resized.
bool meterChild=false;
HWND meterBar=nullptr;
bool ensureMeter(HWND bar){
    if(widget&&(!IsWindow(widget)||meterBar!=bar||(meterChild&&GetParent(widget)!=bar))){
        if(GetWindowThreadProcessId(widget,nullptr)==GetCurrentThreadId())DestroyWindow(widget);
        widget=nullptr;
    }
    if(widget)return true;
    if(!bar||!IsWindow(bar))return false;
    auto instance=GetModuleHandleW(nullptr);
    constexpr auto childEx=WS_EX_LAYERED|WS_EX_NOACTIVATE|WS_EX_NOPARENTNOTIFY;
    widget=CreateWindowExW(childEx,meter::CLASS,L"FlClash Guard Speed",WS_CHILD,
        0,0,0,0,bar,nullptr,instance,nullptr);
    meterChild=widget!=nullptr;
    if(!meterChild){
        // Retain the original overlay on desktops that reject a child window.
        widget=CreateWindowExW(WINDOW_EX|WS_EX_LAYERED,meter::CLASS,L"FlClash Guard Speed",
            WS_POPUP,0,0,0,0,nullptr,nullptr,instance,nullptr);
    }
    meterBar=bar;
    return widget!=nullptr;
}
bool meterLight=false;
int meterWidth(){return showSpeed?112:40;}
void drawMeter(Graphics& g,float ratio,const meter::Rate& rate,bool light,bool hot){
    g.Clear(Color(1,0,0,0)); // Nonzero alpha keeps gaps between digits clickable.
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintAntiAliasGridFit);
    g.ScaleTransform(ratio,ratio);
    if(hot)roundRect(g,0,0,float(meterWidth()),40,6,light?0x13000000:0x19ffffff);
    auto s=summary();
    auto color=light&&s.color==neutral?0xff536376:s.color;
    if(light&&s.color==green)color=0xff008662;
    shield(g,showSpeed?4.f:9.f,showSpeed?11.f:9.f,showSpeed?17.f:22.f,color,s.color==green);
    if(alertBadge()||(!showSpeed&&GetTickCount64()<noticeUntil)){
        SolidBrush dot(Color(light?0xffac4502:0xffffbe59));
        g.FillEllipse(&dot,showSpeed?15.f:25.f,showSpeed?9.f:6.f,7.f,7.f);
    }
    if(!showSpeed)return;
    if(GetTickCount64()<noticeUntil){
        text(g,meterNotice,23,1,87,20,12,light?0xff17202b:white,true,1);
        text(g,L"点击查看",23,20,87,17,11,light?0xff294b69:meterWarning?amber:green,false,1);
        return;
    }
    for(int i=0;i<2;++i){
        float center=i?29.f:11.f,sign=i?1.f:-1.f;
        DWORD tint=i?(light?0xff007359:0xff66dfb5):(light?0xff1559a8:0xff8cbdff);
        Pen stroke(Color(tint),1.45f);
        stroke.SetLineCap(LineCapRound,LineCapRound,DashCapRound);
        g.DrawLine(&stroke,31.f,center-5*sign,31.f,center+5*sign);
        g.DrawLine(&stroke,27.5f,center+1.5f*sign,31.f,center+5*sign);
        g.DrawLine(&stroke,34.5f,center+1.5f*sign,31.f,center+5*sign);
        auto label=rate.valid?meter::format(i?rate.down:rate.up):L"—";
        text(g,label,37,center-9,72,18,12.5f,light?0xff131922:white,false,2,L"Segoe UI");
    }
}
bool drawLayer(RECT r,float ratio){
    int w=r.right-r.left,h=r.bottom-r.top;
    BITMAPINFO info={};
    info.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth=w;info.bmiHeader.biHeight=-h;
    info.bmiHeader.biPlanes=1;info.bmiHeader.biBitCount=32;
    info.bmiHeader.biCompression=BI_RGB;
    HDC dc=CreateCompatibleDC(nullptr);
    if(!dc)return false;
    void* bits=nullptr;
    HBITMAP bm=CreateDIBSection(dc,&info,DIB_RGB_COLORS,&bits,nullptr,0);
    if(!bm){DeleteDC(dc);return false;}
    auto before=SelectObject(dc,bm);
    {
        Bitmap surface(w,h,w*4,PixelFormat32bppPARGB,static_cast<BYTE*>(bits));
        Graphics g(&surface);drawMeter(g,ratio,speed,meterLight,meterHover);
    }
    POINT pos={r.left,r.top},src={};
    SIZE size={w,h};BLENDFUNCTION blend={AC_SRC_OVER,0,255,AC_SRC_ALPHA};
    bool ok=UpdateLayeredWindow(widget,nullptr,meterChild?nullptr:&pos,&size,dc,&src,0,&blend,ULW_ALPHA)!=FALSE;
    SelectObject(dc,before);DeleteObject(bm);DeleteDC(dc);
    return ok;
}
bool slot(const meter::Layout& m,RECT& r,float& ratio){
    if(!m.bar||!m.dpi||m.other||!IsWindowVisible(m.bar))return false;
    auto b=m.bounds;
    MONITORINFO info={sizeof(info)};
    if(!GetMonitorInfoW(MonitorFromWindow(m.bar,MONITOR_DEFAULTTONEAREST),&info))return false;
    auto screen=info.rcMonitor;
    RECT strip={};
    if(!IntersectRect(&strip,&b,&screen)||strip.bottom!=screen.bottom||
       strip.right-strip.left<strip.bottom-strip.top)return false;
    LONG height=strip.bottom-strip.top;
    if(height<24*int(m.dpi)/96||height>100*int(m.dpi)/96)return false;
    RECT fg={};
    auto active=GetForegroundWindow();
    if(!meterChild&&active&&active!=m.bar&&active!=GetShellWindow()&&GetWindowRect(active,&fg)&&
       fg.left<=screen.left&&fg.top<=screen.top&&fg.right>=screen.right&&fg.bottom>=screen.bottom){
        wchar_t cls[64]={};GetClassNameW(active,cls,64);
        if(wcscmp(cls,L"WorkerW")&&wcscmp(cls,L"Progman"))return false;
    }
    ratio=std::min(m.dpi/96.f,height/40.f);
    int w=int(meterWidth()*ratio+.5f),h=int(40*ratio+.5f);
    LONG x=strip.left+int(4*ratio),y=strip.top+(height-h)/2;
    r={x,y,x+w,y+h};
    return true;
}
void updateMeter(bool force=false){
    if(smoke)return;
    static DWORD other=0;
    static bool freeLeft=false;
    static UINT64 rescan=0;
    if(force||GetTickCount64()>=rescan){
        constexpr auto advanced=L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced";
        freeLeft=preference(advanced,L"TaskbarAl",1)==1&&!preference(advanced,L"TaskbarDa",0);
        other=meter::trafficPid();
        meterLight=preference(L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",L"SystemUsesLightTheme",0)!=0;
        rescan=GetTickCount64()+10000;
    }
    // Keep the sample across temporary shell changes. Relayout and hover
    // updates must not replace a valid rate with a zero-length interval.
    if(!previousSpeed.at||GetTickCount64()-previousSpeed.at>=750){
        auto current=meter::read();
        if(!current.ports.empty()||!previousSpeed.at||current.at-previousSpeed.at>2500){
            speed=meter::delta(previousSpeed,current);
            int day=traffic::today();
            if(page==Traffic&&selectedDate==book.date&&book.date!=day)selectedDate=day;
            book.sample(day,current.at,speed);
            if(page==Traffic&&IsWindowVisible(win))InvalidateRect(win,nullptr,FALSE);
            previousSpeed=std::move(current);
        }
    }
    auto layout=meter::layout(other);
    RECT r={};float ratio=1;
    if(!freeLeft||!layout.bar||!ensureMeter(layout.bar)||!slot(layout,r,ratio)){
        hideSpeedTip();meterHover=false;
        if(widget&&IsWindowVisible(widget))ShowWindow(widget,SW_HIDE);
        return;
    }
    if(!drawLayer(r,ratio))return;
    if(meterChild){
        RECT actual={};
        bool moved=!GetWindowRect(widget,&actual)||!EqualRect(&r,&actual);
        if(moved||!IsWindowVisible(widget)||GetWindow(widget,GW_HWNDPREV)){
            POINT origin={r.left,r.top};
            if(ScreenToClient(layout.bar,&origin))
                SetWindowPos(widget,HWND_TOP,origin.x,origin.y,0,0,
                    SWP_SHOWWINDOW|SWP_NOACTIVATE|SWP_NOSIZE|(moved?0:SWP_NOMOVE));
        }
    }else if(!IsWindowVisible(widget)||WindowFromPoint(middle(r))!=widget)
        SetWindowPos(widget,HWND_TOPMOST,0,0,0,0,SWP_SHOWWINDOW|SWP_NOACTIVATE|SWP_NOMOVE|SWP_NOSIZE);
}
LRESULT CALLBACK meterProc(HWND h,UINT msg,WPARAM wp,LPARAM lp){
    switch(msg){
    case WM_MOUSEACTIVATE:return MA_NOACTIVATE;
    case WM_TIMER:
        if(wp==12){KillTimer(h,12);updateSpeedTip(true);}
        return 0;
    case WM_MOUSEMOVE:case WM_MOUSELEAVE:{
        bool hot=msg==WM_MOUSEMOVE;
        if(hot!=meterHover){
            meterHover=hot;
            if(hot){
                TRACKMOUSEEVENT track={sizeof(track),TME_LEAVE,h,0};TrackMouseEvent(&track);
                if(showSpeed&&!smoke&&!IsWindowVisible(win)){tipLoad={};tipLoad.read();SetTimer(h,12,380,nullptr);}
            }else hideSpeedTip();
            RECT r={};if(GetWindowRect(h,&r)&&!IsRectEmpty(&r))drawLayer(r,(r.bottom-r.top)/40.f);
        }
        return 0;}
    case WM_LBUTTONUP:case WM_RBUTTONUP:
        if(msg==WM_LBUTTONUP)++leftClicks;else ++rightClicks;
        noticeUntil=0;showPanel(true);return 0;
    case WM_NCDESTROY:
        if(h==widget){hideSpeedTip();meterHover=false;widget=nullptr;meterBar=nullptr;meterHover=meterChild=false;}
        break;
    case WM_CLOSE:return 0;
    }
    return DefWindowProcW(h,msg,wp,lp);
}
