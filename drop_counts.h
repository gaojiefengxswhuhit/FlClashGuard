#pragma once
// A bounded snapshot of the Windows event cache, not a traffic capture.
// Count only the two Guard block filter IDs. Never inspect application or address fields.
struct DropCounts {
    UINT64 since=0;
    static UINT64 now(){
        FILETIME f={};GetSystemTimeAsFileTime(&f);
        return (UINT64(f.dwHighDateTime)<<32)|f.dwLowDateTime;
    }
    void poll(HANDLE engine){
        UINT64 end=now();
        if(!since||end<since){since=end;return;}
        if(end-since<600000000ULL)return;
        UINT64 begin=std::max(since,end-900000000ULL);
        since=end;
        UINT64 ids[2]={};
        for(int i=0;i<2;i++){
            auto key=id(false,i?6:4,Block);
            WfpMem<FWPM_FILTER0> filter;
            DWORD rc=FwpmFilterGetByKey0(engine,&key,&filter.p);
            if(rc){journal::write(true,L"无法读取拦截计数规则",rc);return;}
            ids[i]=filter.p->filterId;
        }
        FWPM_NET_EVENT_ENUM_TEMPLATE0 q={};
        q.startTime={DWORD(begin),DWORD(begin>>32)};
        q.endTime={DWORD(end),DWORD(end>>32)};
        HANDLE cursor=nullptr;
        DWORD rc=FwpmNetEventCreateEnumHandle0(engine,&q,&cursor);
        if(rc){journal::write(true,L"无法读取拦截事件缓存",rc);return;}
        unsigned hits[2]={};
        bool capped=true;
        for(int page=0;page<16;page++){
            WfpMem<FWPM_NET_EVENT0*> data;UINT count=0;
            rc=FwpmNetEventEnum0(engine,cursor,256,&data.p,&count);
            if(rc)break;
            for(UINT i=0;i<count;i++){
                auto ev=data.p[i];
                if(ev->type!=FWPM_NET_EVENT_TYPE_CLASSIFY_DROP||!ev->classifyDrop)continue;
                for(int k=0;k<2;k++)if(ids[k]==ev->classifyDrop->filterId)++hits[k];
            }
            if(count<256){capped=false;break;}
        }
        FwpmNetEventDestroyEnumHandle0(engine,cursor);
        if(rc){journal::write(true,L"拦截事件枚举失败",rc);return;}
        wchar_t line[140];
        swprintf_s(line,L"近 %llu 秒拦截缓存  IPv4=%u IPv6=%u%s",(end-begin)/10000000ULL,hits[0],hits[1],capped?L"（已达读取上限）":L"");
        journal::write(true,line);
    }
};
