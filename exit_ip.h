#pragma once
#include "guard.h"

namespace egress {
struct Endpoint {wstring ip,region;std::string code;};
struct Http {
    HINTERNET h;
    ~Http(){if(h)WinHttpCloseHandle(h);}
};
inline std::string fetch(const wchar_t* host,const wchar_t* path){
    Http session{WinHttpOpen(L"FlClashGuard/1.6",WINHTTP_ACCESS_TYPE_NO_PROXY,nullptr,nullptr,0)};
    if(!session.h)return {};
    WinHttpSetTimeouts(session.h,2500,3000,3000,3500);
    DWORD attempts=1;
    WinHttpSetOption(session.h,WINHTTP_OPTION_CONNECT_RETRIES,&attempts,sizeof(attempts));
    Http conn{WinHttpConnect(session.h,host,443,0)};
    if(!conn.h)return {};
    Http req{WinHttpOpenRequest(conn.h,L"GET",path,nullptr,nullptr,nullptr,WINHTTP_FLAG_SECURE|WINHTTP_FLAG_REFRESH)};
    if(!req.h)return {};
    DWORD no=WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES;
    WinHttpSetOption(req.h,WINHTTP_OPTION_DISABLE_FEATURE,&no,sizeof(no));
    if(!WinHttpSendRequest(req.h,nullptr,0,nullptr,0,0,0)||!WinHttpReceiveResponse(req.h,nullptr))return {};
    DWORD code=0,sz=sizeof(code);
    if(!WinHttpQueryHeaders(req.h,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,nullptr,&code,&sz,nullptr)||code!=200)return {};
    std::string body;
    char chunk[1024];DWORD n=0;
    while(body.size()<4096){
        if(!WinHttpReadData(req.h,chunk,sizeof(chunk),&n))return {};
        if(!n)return body;
        body.append(chunk,n);
    }
    return {};
}
inline wstring region(const std::string& code){
    if(code.size()!=2||code.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ")!=std::string::npos||
       code=="XX"||code=="ZZ")return {};
    wstring key(code.begin(),code.end());
    wchar_t label[128]={};
    if(GetGeoInfoEx(key.data(),GEO_FRIENDLYNAME,label,128)>1)
        return label;
    return key;
}
inline wstring compact(const IN6_ADDR& bytes){
    // RFC 5952: compress the first longest run of at least two zero fields.
    int start=-1,count=1;
    for(int i=0;i<8;){
        if(bytes.u.Word[i]){++i;continue;}
        int first=i;
        while(i<8&&!bytes.u.Word[i])++i;
        if(i-first>count){start=first;count=i-first;}
    }
    wstring result;
    for(int i=0;i<8;){
        if(i==start){result+=L"::";i+=count;continue;}
        if(!result.empty()&&result.back()!=L':')result+=L':';
        wchar_t field[5]={};
        swprintf_s(field,L"%x",unsigned(ntohs(bytes.u.Word[i++])));
        result+=field;
    }
    return result;
}
inline bool canonical(const wstring& value){
    IN6_ADDR addr={};
    return InetPtonW(AF_INET6,value.c_str(),&addr)==1&&compact(addr)==value;
}
inline Endpoint parse(const std::string& body,bool v6,bool plain=false){
    if(body.empty()||body.find('\0')!=std::string::npos)return {};
    std::string ip,loc;
    for(size_t start=0;start<body.size();){
        size_t end=body.find('\n',start);
        auto line=body.substr(start,end-start);
        if(!line.empty()&&line.back()=='\r')line.pop_back();
        if(plain){ip=line;break;}
        if(line.compare(0,3,"ip=")==0)ip=line.substr(3);
        if(line.compare(0,4,"loc=")==0)loc=line.substr(4);
        if(end==std::string::npos)break;
        start=end+1;
    }
    IN6_ADDR bytes={};
    int family=v6?AF_INET6:AF_INET;
    if(InetPtonA(family,ip.c_str(),&bytes)!=1)return {};
    wchar_t normalized[INET6_ADDRSTRLEN]={};
    if(!v6&&!InetNtopW(family,&bytes,normalized,INET6_ADDRSTRLEN))return {};
    auto country=region(loc);
    return {v6?compact(bytes):wstring(normalized),country,country.empty()?"":loc};
}
inline Endpoint get(bool v6){
    // Use the address and country from the same connection. Never geolocate
    // a fallback address using a response from another service or family.
    auto e=parse(fetch(v6?L"ipv6.icanhazip.com":L"ipv4.icanhazip.com",L"/cdn-cgi/trace"),v6);
    if(!e.ip.empty())return e;
    return parse(fetch(v6?L"api6.ipify.org":L"api.ipify.org",L"/"),v6,true);
}
}
