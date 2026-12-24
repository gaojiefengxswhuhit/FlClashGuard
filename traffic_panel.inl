// Traffic views share the main panel's rendering, DPI scale and hit testing.
int selectedDate=0,trafficTab=0;
int moveMonth(int ym,int change){
    int index=ym/100*12+ym%100-1+change;
    return index/12*100+index%12+1;
}
int shifted(int direction){
    int ym=selectedDate/100;
    if(trafficTab==2)ym=(ym/100+direction)*100+1;
    else ym=moveMonth(ym,direction);
    if(ym<190001||ym>traffic::today()/100)return 0;
    return std::min(traffic::today(),ym*100+std::min(selectedDate%100,traffic::length(ym)));
}
int trafficHit(int x,int y){
    if(y>=4&&y<42){
        if(x>=8&&x<46)return Back;
        if(x>=233&&x<330)return ImportHistory;
    }
    if(y>=49&&y<80){
        if(x>=14&&x<46&&shifted(-1))return Older;
        if(x>=126&&x<158&&shifted(1))return Later;
        if(x>=166&&x<328)return CalendarTab+(x-166)/54;
    }
    if(x>=260&&x<330&&y>=298&&y<332)return GoToday;
    if(x<18||x>=326||y<141||y>=290)return None;
    int ym=selectedDate/100;
    if(trafficTab==2){
        int m=(x-18)*12/308+1;
        return (ym/100*100+m<=traffic::today()/100)?ChooseMonth+m:None;
    }
    int days=traffic::length(ym);
    if(!trafficTab&&y<164)return None;
    int d=trafficTab?(x-18)*days/308+1:
        (y-164)/21*7+(x-18)/44+1-traffic::mondayOffset(ym);
    return d>=1&&d<=days&&ym*100+d<=traffic::today()?ChooseDay+d:None;
}
void drawTraffic(Graphics& g){
    const auto ink=panelInk(white),fade=panelInk(muted),up=panelInk(blue),down=panelInk(green);
    int now=traffic::today(),ym=selectedDate/100,yr=ym/100,m=ym%100,d=selectedDate%100;
    int days=traffic::length(ym),start=traffic::mondayOffset(ym);
    bool annual=trafficTab==2;
    header(g,L"流量统计");
    if(hover==ImportHistory)roundRect(g,235,6,94,32,6,highlight());
    text(g,L"导入旧记录",233,5,88,34,12,up,false,2);
    for(int i:{-1,1}){
        float x=i<0?30.f:142.f;
        if(hover==(i<0?Older:Later))roundRect(g,x-15,49,30,30,6,highlight());
        glyph(g,i<0?0xe76b:0xe76c,x,64,12,shifted(i)?ink:divider());
    }
    text(g,to_wstring(yr)+L"年"+(annual?L"":to_wstring(m)+L"月"),43,48,86,32,12,ink,true,1);
    roundRect(g,166,49,162,30,7,divider());
    const wchar_t* tabs[]={L"日历",L"按日",L"全年"};
    for(int i=0;i<3;i++){
        float x=166.f+i*54;
        if(i==trafficTab||hover==CalendarTab+i)roundRect(g,x+2,51,50,26,5,i==trafficTab?card():highlight());
        text(g,tabs[i],x,49,54,30,12,i==trafficTab?up:fade,i==trafficTab,1);
    }
    auto agg=book.sum(annual?yr:ym);
    roundRect(g,15,87,314,49,8,card());
    const wchar_t* legends[]={L"总流量",L"↑ 上传",L"↓ 下载"};
    UINT64 counts[]={agg.total(),agg.up,agg.down};
    auto first=book.days.lower_bound(annual?yr*10000:ym*100);
    bool any=first!=book.days.end()&&first->first/(annual?10000:100)==(annual?yr:ym);
    for(int i=0;i<3;i++){
        float x=18.f+i*103;
        if(i)roundRect(g,x,97,.6f,29,.3f,divider());
        text(g,legends[i],x,89,102,20,11,i==0?fade:i==1?up:down,false,1);
        text(g,any?traffic::amount(counts[i]):L"—",x,107,102,24,13,ink,true,1);
    }
    int n=annual?12:days;
    std::array<traffic::Day,31> values{};
    UINT64 high=1;
    for(int i=0;i<n;++i){
        values[i]=annual?book.sum(yr*100+i+1):book.get(ym*100+i+1);
        high=std::max(high,values[i].total());
    }
    if(!trafficTab){
        for(int i=0;i<7;i++)text(g,wstring(1,L"一二三四五六日"[i]),18.f+44*i,141,44,21,11,fade,false,1);
        for(int i=0;i<n;i++){
            int key=ym*100+i+1;
            float x=18.f+44*((start+i)%7),y=164.f+21*((start+i)/7);
            bool present=book.days.count(key)>0,selected=i+1==d,over=hover==ChooseDay+i+1;
            float intensity=float(std::sqrt(double(values[i].total())/high));
            if(selected||over||present){
                DWORD tint=(DWORD(18+intensity*85)<<24)|(up&0xffffff);
                roundRect(g,x+2,y+1,40,19,4,selected?up:over?highlight():tint);
            }
            text(g,to_wstring(i+1),x,y,44,21,11.5f,selected?(lightPanel?white:0xff11243b):
                key>now?(lightPanel?0xffb4bac3:0xff75777d):present?ink:fade,selected||key==now,1);
        }
    }else{
        float step=308.f/n;
        text(g,any?L"最大 "+traffic::amount(high):L"本期没有记录",18,136,308,17,10,fade,false,2);
        for(float y:{153.f,208.f,263.f})roundRect(g,18,y,308,.65f,.3f,divider());
        for(int i=0;i<n;i++){
            auto v=values[i];float x=18+i*step;
            int id=(annual?ChooseMonth:ChooseDay)+i+1;
            bool selected=annual?m==i+1:d==i+1;
            if(hover==id||selected)roundRect(g,x,153,step,136,3,lightPanel?0x180067b8:0x2087b4ff);
            if(v.total()){
                float h=std::max(1.5f,float(110.*v.total()/high)),a=float(h*v.up/v.total());
                SolidBrush upload{Color(up)},download{Color(down)};
                if(v.down)g.FillRectangle(&download,x+step*.17f,263-h+a,step*.66f,h-a);
                if(v.up)g.FillRectangle(&upload,x+step*.17f,263-h,step*.66f,a);
            }
            if(annual||i==0||(i+1)%5==0)
                text(g,to_wstring(i+1),x+step/2-12,266,24,22,10.5f,selected?up:fade,selected,1);
        }
    }
    roundRect(g,15,297,314,64,8,card());
    auto val=book.get(selectedDate);
    wstring label=to_wstring(m)+L"月"+to_wstring(d)+L"日";
    if(annual)label=L"全年网速";
    else if(val.imported)label+=L"  ·  TrafficMonitor";
    else if(selectedDate==now)label+=L"  ·  今天";
    text(g,label,26,299,225,22,12,ink,true);
    text(g,L"回到今天",249,299,68,22,11.5f,up,hover==GoToday,2);
    auto peak=[](const traffic::Day& r){return L"峰值   ↑ "+meter::format(double(r.peakUp))+L"     ↓ "+meter::format(double(r.peakDown));};
    if(book.blocked||book.failed)text(g,L"无法保存流量记录，请检查本地文件",26,322,293,32,12,panelInk(amber));
    else if(annual){
        text(g,agg.peakDown||agg.peakUp?peak(agg):L"没有峰值记录",26,321,294,19,11.5f,ink);
        text(g,L"仅统计 Guard 采样 · 点选月份查看每天用量",26,340,294,18,11,fade);
    }else if(!book.days.count(selectedDate)){
        text(g,L"这一天没有记录",26,322,293,30,12,fade);
    }else{
        text(g,L"↑ "+traffic::amount(val.up),26,321,95,20,11.5f,up);
        text(g,L"↓ "+traffic::amount(val.down),120,321,96,20,11.5f,down);
        text(g,L"共 "+traffic::amount(val.total()),213,321,104,20,11.5f,ink,false,2);
        text(g,val.imported?L"旧记录只包含流量，没有网速峰值":peak(val),26,340,294,18,11,fade);
    }
}
