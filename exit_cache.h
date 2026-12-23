#pragma once
// One owner on the panel thread. Workers return endpoints and never edit
// cached addresses. Network changes invalidate both families together.
enum class Test {NotRun,Online,Partial,Failed};
struct Answer {
    wstring v4,v6;
    UINT64 revision=0;
    wstring country4,country6;
    std::string code4,code6;
};
inline bool validIP(const wstring& s,int family){
    IN6_ADDR bytes={};return InetPtonW(family,s.c_str(),&bytes)==1;
}
inline Test classify(const Answer& a){
    bool v4=validIP(a.v4,AF_INET),v6=validIP(a.v6,AF_INET6);
    return v4&&v6?Test::Online:v4||v6?Test::Partial:Test::Failed;
}
struct ExitCache {
    static constexpr UINT64 cacheLifetime=60000,initialDelay=15000;
    enum Completion {Pending,Completed,Discarded};
    Answer last;
    Test result=Test::NotRun;
    UINT64 revision=0,queryRevision=0,resultAt=0,nextBackground=0;
    unsigned pending=0,queryBatches=0,backgroundBatches=0;
    bool backgroundEnabled=false,backgroundRequest=false;
    std::future<egress::Endpoint> jobs[2];

    bool busy()const{return pending!=0;}
    bool waiting(unsigned bit)const{return (bit==1||bit==2)&&(pending&bit);}
    unsigned refreshingMask()const{return busy()&&queryRevision!=revision?3u:pending;}
    bool freshIP(UINT64 now)const{
        return resultAt&&last.revision==revision&&now-resultAt<cacheLifetime;
    }
    void invalidate(){
        ++revision;
        resultAt=0;result=Test::NotRun;
    }
    bool start(bool background){
        if(busy())return false;
        pending=3;
        queryRevision=revision;
        ++queryBatches;
        backgroundRequest=background;
        if(background)++backgroundBatches;
        resultAt=0;result=Test::NotRun;
        return true;
    }
    Completion complete(unsigned bit,egress::Endpoint end,UINT64 now){
        if(!waiting(bit))return Pending;
        pending&=~bit;
        if(!busy())backgroundRequest=false;
        if(queryRevision!=revision)return busy()?Pending:Discarded;
        (bit==1?last.v4:last.v6)=std::move(end.ip);
        (bit==1?last.country4:last.country6)=std::move(end.region);
        (bit==1?last.code4:last.code6)=std::move(end.code);
        if(busy())return Pending;
        last.revision=revision;
        result=classify(last);
        resultAt=now;
        return Completed;
    }
    void reschedule(){nextBackground=backgroundEnabled?resultAt+alerts::period:0;}
    bool shouldCheck(UINT64 now,bool ready,bool visible){
        if(!backgroundEnabled||!ready){nextBackground=0;return false;}
        if(!nextBackground)nextBackground=now+(queryBatches?alerts::period:initialDelay);
        if(!alerts::due(backgroundEnabled,ready,visible,busy(),now,nextBackground))return false;
        nextBackground=now+alerts::period;
        return true;
    }
    static bool tests(){
        ExitCache q;q.backgroundEnabled=true;
        if(q.shouldCheck(1,true,false)||!q.shouldCheck(1+initialDelay,true,false))return false;
        if(!q.start(true)||q.start(false)||q.queryBatches!=1)return false;
        if(q.complete(2,{L"2001:db8::1"},16000)!=Pending||q.refreshingMask()!=1)return false;
        if(q.complete(2,{},16001)!=Pending||q.last.v6.empty())return false;
        if(q.complete(1,{L"192.0.2.1"},17000)!=Completed||q.result!=Test::Online)return false;
        q.reschedule();
        if(!q.freshIP(76999)||q.freshIP(77000)||q.shouldCheck(316999,true,false))return false;
        if(q.shouldCheck(317000,true,true)||!q.shouldCheck(317001,true,false))return false;
        q.start(true);q.invalidate();
        if(q.complete(1,{L"192.0.2.99"},318000)!=Pending||q.refreshingMask()!=3)return false;
        return q.complete(2,{},318001)==Discarded&&!q.busy()&&q.last.v4==L"192.0.2.1"&&
            !q.freshIP(318001)&&!q.shouldCheck(318001,false,false)&&!q.nextBackground;
    }
};
