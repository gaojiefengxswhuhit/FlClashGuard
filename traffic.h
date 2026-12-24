#pragma once
#include "meter.h"
#include <map>
#include <deque>
#include <charconv>
#include <string_view>

// All samples come from meter::read(). Totals are byte deltas, not rounded rates.
namespace traffic {
inline int today(){
    SYSTEMTIME t;GetLocalTime(&t);
    return t.wYear*10000+t.wMonth*100+t.wDay;
}
inline int length(int ym){
    constexpr int lengths[]={0,31,28,31,30,31,30,31,31,30,31,30,31};
    int m=ym%100,y=ym/100;
    if(m<1||m>12)return 0;
    return lengths[m]+(m==2&&y%4==0&&(y%100!=0||y%400==0));
}
inline bool valid(int date){
    return date>=19000101&&date<=99991231&&date%100>=1&&date%100<=length(date/100);
}
inline int mondayOffset(int ym){
    SYSTEMTIME t={};FILETIME f={};
    t.wYear=WORD(ym/100);t.wMonth=WORD(ym%100);t.wDay=1;
    SystemTimeToFileTime(&t,&f);FileTimeToSystemTime(&f,&t);
    return (t.wDayOfWeek+6)%7;
}
inline wstring amount(UINT64 bytes){
    double v=double(bytes);int n=0;
    constexpr auto unitList=L" KMGTPE";
    while(v>=1024&&n<6){v/=1024;++n;}
    if(!n)return to_wstring(bytes)+L" B";
    wchar_t buf[48];swprintf_s(buf,L"%.*f %cB",v>=100?0:v>=10?1:2,v,unitList[n]);
    return buf;
}
struct Day {
    UINT64 up=0,down=0,peakUp=0,peakDown=0;
    bool imported=false;
    UINT64 total()const{return up+down;}
    void add(const Day& d){
        up+=d.up;down+=d.down;
        peakUp=std::max(peakUp,d.peakUp);peakDown=std::max(peakDown,d.peakDown);
    }
};
using Days=std::map<int,Day>;
struct Point {UINT64 at;meter::Rate rate;};
using Graph=std::deque<Point>;
inline void push(Graph& points,UINT64 now,const meter::Rate& rate){
    while(!points.empty()&&(now-points.front().at>60000||points.size()>=82))points.pop_front();
    points.push_back({now,rate});
}
inline wstring folder(REFKNOWNFOLDERID id){
    PWSTR ptr=nullptr;
    if(FAILED(SHGetKnownFolderPath(id,KF_FLAG_DONT_VERIFY,nullptr,&ptr)))return {};
    wstring dir=ptr;CoTaskMemFree(ptr);
    if(dir.size()<3||dir[1]!=L':'||GetDriveTypeW(dir.substr(0,3).c_str())!=DRIVE_FIXED)return {};
    return dir;
}
inline wstring directory(){
    auto base=folder(FOLDERID_LocalAppData);
    if(base.empty())return {};
    auto dir=base+L"\\FlClashGuard";
    if(!CreateDirectoryW(dir.c_str(),nullptr)&&GetLastError()!=ERROR_ALREADY_EXISTS)return {};
    auto attr=GetFileAttributesW(dir.c_str());
    return attr!=INVALID_FILE_ATTRIBUTES&&!(attr&FILE_ATTRIBUTE_REPARSE_POINT)&&(attr&FILE_ATTRIBUTE_DIRECTORY)?dir:L"";
}
constexpr DWORD maxFile=2*1024*1024;
inline bool readFile(const wstring& path,std::string& data){
    Handle h(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(h.h==INVALID_HANDLE_VALUE)return false;
    BY_HANDLE_FILE_INFORMATION info={};
    if(!GetFileInformationByHandle(h.h,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))||
       info.nFileSizeHigh||!info.nFileSizeLow||info.nFileSizeLow>maxFile)return false;
    data.resize(info.nFileSizeLow);
    DWORD got=0;
    return ReadFile(h.h,data.data(),info.nFileSizeLow,&got,nullptr)&&got==info.nFileSizeLow;
}
inline bool writeFile(const wstring& path,const std::string& data){
    if(path.empty()||data.size()>maxFile)return false;
    wstring tmp=path+L"."+to_wstring(GetCurrentProcessId())+L"."+to_wstring(GetTickCount64())+L".tmp";
    bool ok=false;
    {
        Handle h(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
        if(h.h==INVALID_HANDLE_VALUE)return false;
        DWORD written=0;
        ok=WriteFile(h.h,data.data(),DWORD(data.size()),&written,nullptr)&&written==data.size()&&FlushFileBuffers(h.h);
    }
    if(ok&&MoveFileExW(tmp.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))return true;
    DeleteFileW(tmp.c_str());return false;
}
using Text=std::string_view;
inline Text take(Text& s,char sep){
    auto p=s.find(sep);auto part=s.substr(0,p);
    s.remove_prefix(p==Text::npos?s.size():p+1);return part;
}
template<class T> inline bool number(Text s,T& n){
    if(s.empty()||s[0]<'0'||s[0]>'9')return false;
    auto r=std::from_chars(s.data(),s.data()+s.size(),n);
    return r.ec==std::errc{}&&r.ptr==s.data()+s.size();
}
inline std::string encode(const Days& days){
    std::string s="GuardTraffic1\n";
    for(const auto& [date,d]:days){
        char b[128];
        sprintf_s(b,"%d %llu %llu %llu %llu %d\n",date,d.up,d.down,d.peakUp,d.peakDown,int(d.imported));
        s+=b;
    }
    return s;
}
constexpr UINT64 maxDaily=1ULL<<54;
inline bool decode(Text s,Days& out){
    if(take(s,'\n')!="GuardTraffic1"||s.empty()||s.back()!='\n')return false;
    Days parsed;
    while(!s.empty()){
        auto row=take(s,'\n');Day d;int date=0;
        if(!number(take(row,' '),date)||!valid(date)||!number(take(row,' '),d.up)||
           !number(take(row,' '),d.down)||!number(take(row,' '),d.peakUp)||!number(take(row,' '),d.peakDown)||
           (row!="0"&&row!="1")||d.up>maxDaily||d.down>maxDaily||d.peakUp>maxDaily||d.peakDown>maxDaily)return false;
        d.imported=row=="1";
        if(!parsed.emplace(date,d).second)return false;
    }
    out=std::move(parsed);return true;
}
// TrafficMonitor stores separate up/down KiB. Never invent a split for older total-only records.
inline Days legacy(Text s,int cutoff){
    Days parsed;
    if(s.substr(0,6)!="lines:")return {};
    take(s,'\n');
    while(!s.empty()&&parsed.size()<10000){
        Text row=take(s,'\n');
        if(!row.empty()&&row.back()=='\r')row.remove_suffix(1);
        int y=0,m=0,d=0;UINT64 up=0,down=0;
        if(row.size()<14||row[4]!='/'||row[7]!='/'||row[10]!=' '||
           !number(row.substr(0,4),y)||!number(row.substr(5,2),m)||!number(row.substr(8,2),d))continue;
        int date=y*10000+m*100+d;
        row.remove_prefix(11);
        if(!valid(date)||date>=cutoff||!number(take(row,'/'),up)||!number(row,down)||
           up>maxDaily/1024||down>maxDaily/1024)continue;
        parsed.emplace(date,Day{up*1024,down*1024,0,0,true});
    }
    return parsed;
}
inline Days discover(int cutoff){
    Days best;
    for(auto id:{&FOLDERID_Profile,&FOLDERID_RoamingAppData,&FOLDERID_LocalAppData}){
        auto base=folder(*id);if(base.empty())continue;
        auto dir=base+L"\\TrafficMonitor";
        if(GetFileAttributesW(dir.c_str())&FILE_ATTRIBUTE_REPARSE_POINT)continue;
        std::string data;
        if(readFile(dir+L"\\history_traffic.dat",data)){
            auto found=legacy(data,cutoff);
            if(found.size()>best.size())best=std::move(found);
        }
    }
    return best;
}
struct Book {
    Days days;
    Graph points;
    wstring path;
    bool dirty=false,blocked=false,failed=false;
    UINT64 lastWrite=0;
    int date=0;
    void open(){
        auto dir=directory();date=today();lastWrite=GetTickCount64();
        if(dir.empty()){blocked=true;return;}
        path=dir+L"\\traffic-v1.txt";
        if(GetFileAttributesW(path.c_str())==INVALID_FILE_ATTRIBUTES&&GetLastError()==ERROR_FILE_NOT_FOUND)return;
        std::string data;
        blocked=!readFile(path,data)||!decode(data,days);
    }
    bool save(){
        if(blocked)return false;
        if(!dirty)return true;
        lastWrite=GetTickCount64();
        failed=!writeFile(path,encode(days));
        if(!failed)dirty=false;
        return !failed;
    }
    void sample(int day,UINT64 now,const meter::Rate& rate){
        push(points,now,rate);
        bool rollover=date&&date!=day;
        date=day;
        if(rate.valid&&rate.tx<=maxDaily&&rate.rx<=maxDaily){
            auto& d=days[day];
            if(!d.imported&&d.up<=maxDaily-rate.tx&&d.down<=maxDaily-rate.rx){
                d.add({rate.tx,rate.rx,UINT64(rate.up+.5),UINT64(rate.down+.5)});
                dirty=true;
            }
        }
        if(!path.empty()&&dirty&&(rollover||now-lastWrite>=180000))save();
    }
    Day get(int key)const{
        auto it=days.find(key);return it==days.end()?Day{}:it->second;
    }
    Day sum(int period)const{
        Day result;int factor=period<10000?10000:100;
        for(auto it=days.lower_bound(period*factor);it!=days.end()&&it->first/factor==period;++it)
            result.add(it->second);
        return result;
    }
    bool merge(const Days& incoming){
        if(blocked)return false;
        auto next=days;
        int cutoff=today();
        for(auto& [key,d]:incoming)if(key<cutoff)next.emplace(key,d);
        if(next.size()==days.size())return true;
        if(!writeFile(path,encode(next)))return false;
        days.swap(next);dirty=failed=false;lastWrite=GetTickCount64();return true;
    }
};
inline bool tests(){
    Book b;Days parsed;
    b.sample(20240229,1000,{true,1024,512,2048,1024});
    b.sample(20240301,2000,{true,512,256,512,256});
    b.sample(20240301,3000,{});
    auto old=legacy("lines: \"6\"\r\n2024/02/28 3/4\r\n2024/02/28 3/4\n2024/02/30 1/2\n2024/03/02 9/9\n2024/01/01 5\n2024/01/02 -1/3\n",20240301);
    b.days.insert(old.begin(),old.end());b.days.insert(old.begin(),old.end());
    if(old.size()!=1||b.sum(202402).total()!=10240||b.sum(2024).total()!=11008||
       b.get(20240229).peakUp!=512||b.days.size()!=3||!decode(encode(b.days),parsed)||
       !parsed.at(20240228).imported||encode(parsed)!=encode(b.days)||decode("GuardTraffic1\nbad\n",parsed))return false;
    auto dual=meter::delta({1000,{{1,200,0},{2,100,100}}},{2500,{{1,500,100},{2,400,600}}});
    if(dual.rx!=600||dual.tx!=600||dual.down!=400||dual.up!=400||
       meter::delta({1,{{1,10,10}}},{9999,{{1,50,50}}}).valid)return false;
    push(b.points,62500,{});
    return b.points.size()==2&&length(202402)==29&&length(210002)==28&&mondayOffset(202401)==0;
}
}
