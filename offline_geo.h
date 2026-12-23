#pragma once
#include "exit_ip.h"

namespace offline {
struct Place {wstring label;std::string code;bool shared=false;};
struct Pair {Place v4,v6;};
inline bool internal(const BYTE* a){
    return a[0]==10||(a[0]==172&&(a[1]&240)==16)||(a[0]==192&&a[1]==168)||
        (a[0]==100&&(a[1]&192)==64);
}
inline Place format(const std::string& raw){
    std::array<std::string,5> parts;
    size_t pos=0;
    for(size_t i=0;i<5;i++){
        auto end=raw.find('|',pos);
        if((end==std::string::npos)!=(i==4))return {};
        parts[i]=raw.substr(pos,end-pos);
        pos=end+1;
    }
    const auto& code=parts[4];
    auto label=egress::region(code);
    if(label.empty())return {};
    wstring prev;
    for(int i:{1,2}){
        if(parts[i].empty()||parts[i]=="0"||parts[i].size()>120)continue;
        wchar_t field[128]={};
        if(!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,parts[i].c_str(),-1,field,128))continue;
        wstring name=field;
        if(name.size()>2&&(name.back()==L'省'||name.back()==L'市'))name.pop_back();
        if(name==prev||name==label||label.size()+name.size()>16)continue;
        label+=L" · "+name;prev=name;
    }
    return {label,code};
}
// ip2region xdb v3, four-byte pointers. Read only the selected index records.
inline Place lookup(const BYTE* ip,bool v6){
    wchar_t base[MAX_PATH]={};
    auto n=GetEnvironmentVariableW(L"LOCALAPPDATA",base,MAX_PATH);
    if(!n||n>=MAX_PATH)return {};
    auto path=wstring(base)+L"\\FlClashGuard\\ip2region_v"+(v6?L"6":L"4")+L".xdb";
    Handle file(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,
        OPEN_EXISTING,FILE_FLAG_RANDOM_ACCESS,nullptr));
    LARGE_INTEGER length={};
    if(file.h==INVALID_HANDLE_VALUE||!GetFileSizeEx(file.h,&length)||length.QuadPart<524544)return {};
    auto read=[&](DWORD pos,void* data,DWORD size){
        LARGE_INTEGER off={};off.QuadPart=pos;DWORD got=0;
        return off.QuadPart+size<=length.QuadPart&&SetFilePointerEx(file.h,off,nullptr,FILE_BEGIN)&&
            ReadFile(file.h,data,size,&got,nullptr)&&got==size;
    };
    BYTE header[20]={};DWORD index[2]={};
    if(!read(0,header,20)||header[0]!=3||header[1]||header[16]!=(v6?6:4)||header[18]!=4||
       !read(256+8*(ip[0]*256+ip[1]),index,8))return {};
    DWORD width=v6?16:4,stride=2*width+6,first=index[0],last=index[1];
    if(first<524544||last<first||(last-first)%stride||LONGLONG(last)+stride>length.QuadPart)return {};
    DWORD lo=0,hi=(last-first)/stride+1;
    while(lo<hi){
        DWORD mid=lo+(hi-lo)/2;
        BYTE buf[38]={};
        if(!read(first+mid*stride,buf,stride))return {};
        if(!v6){std::reverse(buf,buf+4);std::reverse(buf+4,buf+8);}
        if(memcmp(ip,buf,width)<0)hi=mid;
        else if(memcmp(ip,buf+width,width)>0)lo=mid+1;
        else{
            WORD size=0;DWORD offset=0;
            memcpy(&size,buf+2*width,2);memcpy(&offset,buf+2*width+2,4);
            if(!size||size>512)return {};
            std::string raw(size,0);
            return read(offset,raw.data(),size)?format(raw):Place{};
        }
    }
    return {};
}
// Optional per-user correction for an exact IPv6 /48. Never use it on a different network.
inline Place corrected(const BYTE* addr,const std::string& line){
    auto sep=line.find('|');
    if(sep==std::string::npos||sep>45)return {};
    BYTE prefix[16]={};
    if(InetPtonA(AF_INET6,line.substr(0,sep).c_str(),prefix)!=1||memcmp(prefix,addr,6)!=0)return {};
    for(int i=6;i<16;++i)if(prefix[i])return {};
    return format(line.substr(sep+1));
}
inline Pair locate(const wstring& v4,const wstring& v6,const std::string& correction={}){
    Pair pair;BYTE addr[16]={};
    if(InetPtonW(AF_INET6,v6.c_str(),addr)==1&&(addr[0]&224)==32){
        pair.v6=corrected(addr,correction);
        if(pair.v6.code.empty())pair.v6=lookup(addr,true);
    }
    if(InetPtonW(AF_INET,v4.c_str(),addr)==1){
        if(!internal(addr))pair.v4=lookup(addr,false);
        else if(!pair.v6.code.empty()){pair.v4=pair.v6;pair.v4.shared=true;}
        else pair.v4.label=L"局域网";
    }
    return pair;
}
}
