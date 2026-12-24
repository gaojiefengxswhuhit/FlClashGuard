#pragma once
#include "guard.h"

namespace meter {
struct Counters { UINT64 id,rx,tx; };
struct Sample {
    ULONGLONG at=0;
    std::vector<Counters> ports;
    unsigned kinds=0;
};
struct Rate {
    bool valid=false;
    double down=0,up=0;
    UINT64 rx=0,tx=0;
};
inline Sample read(){
    Sample result{GetTickCount64(),{}};
    PMIB_IF_TABLE2 table=nullptr;
    if(GetIfTable2(&table)!=NO_ERROR)return result;
    for(ULONG i=0;i<table->NumEntries;++i){
        auto &p=table->Table[i];
        if(!p.InterfaceAndOperStatusFlags.HardwareInterface||p.OperStatus!=IfOperStatusUp||
           (p.Type!=IF_TYPE_ETHERNET_CSMACD&&p.Type!=IF_TYPE_IEEE80211))continue;
        result.kinds|=p.Type==IF_TYPE_IEEE80211?1:2;
        result.ports.push_back({p.InterfaceLuid.Value,p.InOctets,p.OutOctets});
    }
    FreeMibTable(table);
    return result;
}
inline Rate delta(const Sample& old,const Sample& current){
    Rate r;
    auto ms=current.at-old.at;
    if(!ms||ms>5000)return r;
    for(auto& n:current.ports)for(auto& p:old.ports){
        if(p.id!=n.id||n.rx<p.rx||n.tx<p.tx)continue;
        r.valid=true;
        r.rx+=n.rx-p.rx;
        r.tx+=n.tx-p.tx;
    }
    r.down=r.rx*1000.0/ms;r.up=r.tx*1000.0/ms;
    return r;
}
inline wstring format(double bps){
    const wchar_t* units[]={L"B/s",L"KB/s",L"MB/s",L"GB/s",L"TB/s"};
    int u=0;
    while(bps>=1024&&u<4){bps/=1024;++u;}
    wchar_t buf[48]={};
    swprintf_s(buf,L"%.*f %s",u&&bps<100?1:0,bps,units[u]);
    return buf;
}
constexpr auto CLASS=L"FlClashGuard.Speed.6c13c9e7";
inline DWORD trafficPid(){
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    PROCESSENTRY32W row={sizeof(row)};
    DWORD session=0;ProcessIdToSessionId(GetCurrentProcessId(),&session);
    if(snapshot.h!=INVALID_HANDLE_VALUE&&Process32FirstW(snapshot.h,&row))do{
        DWORD other=0;
        if(!_wcsicmp(row.szExeFile,L"TrafficMonitor.exe")&&ProcessIdToSessionId(row.th32ProcessID,&other)&&other==session)
            return row.th32ProcessID;
    }while(Process32NextW(snapshot.h,&row));
    return 0;
}
struct Layout {
    HWND bar=nullptr,other=nullptr;
    RECT bounds={},occupied={};
    DWORD pid=0;
    UINT dpi=96;
};
inline BOOL CALLBACK findOther(HWND h,LPARAM arg){
    auto& m=*reinterpret_cast<Layout*>(arg);
    DWORD pid=0;GetWindowThreadProcessId(h,&pid);
    RECT r={},intersection={};
    if(pid==m.pid&&IsWindowVisible(h)&&GetWindowRect(h,&r)&&IntersectRect(&intersection,&m.bounds,&r)){
        m.other=h;m.occupied=intersection;return FALSE;
    }
    return TRUE;
}
inline Layout layout(DWORD pid){
    Layout m;
    m.bar=FindWindowW(L"Shell_TrayWnd",nullptr);
    if(!m.bar||!GetWindowRect(m.bar,&m.bounds))return {};
    m.dpi=GetDpiForWindow(m.bar);
    if((m.pid=pid)!=0){
        EnumChildWindows(m.bar,findOther,reinterpret_cast<LPARAM>(&m));
        if(!m.other)EnumWindows(findOther,reinterpret_cast<LPARAM>(&m));
    }
    return m;
}
inline int test(){
    auto a=read();
    auto m=layout(trafficPid());
    auto r=m.bounds,t=m.occupied;
    char line[600];
    DWORD length;
    Sleep(1020);
    auto b=read();
    auto speed=delta(a,b);
    auto moved=delta({10,{{11,100,500},{12,800,300}}},{510,{{11,200,600},{12,1100,400},{13,99999,99999}}});
    auto reset=delta({1000,{{1,100,100}}},{2000,{{1,90,40}}});
    bool ok=moved.valid&&moved.up==400&&moved.down==800&&!reset.valid&&format(1536)==L"1.5 KB/s";
    HWND widget=m.bar?FindWindowExW(m.bar,nullptr,CLASS,nullptr):nullptr;
    bool child=widget!=nullptr;
    if(!widget)widget=FindWindowW(CLASS,nullptr);
    RECT x={};if(widget)GetWindowRect(widget,&x);
    POINT center={(x.left+x.right)/2,(x.top+x.bottom)/2};
    sprintf_s(line,"bar=%ld,%ld,%ld,%ld dpi=%u traffic=%lu rect=%ld,%ld,%ld,%ld widget=%ld,%ld,%ld,%ld visible=%d front=%d child=%d\n"
        "ports=%zu rate_valid=%d up=%.0f down=%.0f math_ok=%d\n",
        r.left,r.top,r.right,r.bottom,m.dpi,m.pid,t.left,t.top,t.right,t.bottom,
        x.left,x.top,x.right,x.bottom,!!IsWindowVisible(widget),widget&&WindowFromPoint(center)==widget,child,
        b.ports.size(),speed.valid,speed.up,speed.down,ok);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&length,nullptr);
    DWORD_PTR flags=0;
    auto owner=FindWindowW(CLASSNAME,TITLE);
    if(widget&&owner&&SendMessageTimeoutW(owner,WM_APP+7,3,0,SMTO_ABORTIFHUNG,1000,&flags)){
        RECT overlap={};
        sprintf_s(line,"enabled=%d live=%d sampled=%d anchored_left=%d overlap=%d\n",
            !!(flags&1),!!(flags&2),!!(flags&4),!!(flags&8),!!IntersectRect(&overlap,&x,&t));
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),line,(DWORD)strlen(line),&length,nullptr);
    }
    return ok&&m.bar?0:1;
}
}
