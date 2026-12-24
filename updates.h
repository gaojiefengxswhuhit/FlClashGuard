#include "version.h"
#pragma once
#include "guard.h"
#include "release_key.h"
#include <bcrypt.h>
#pragma comment(lib,"bcrypt.lib")

namespace updates {
constexpr char current[]=GUARD_VERSION_TEXT;
constexpr wchar_t repo[]=L"/gaojiefengxswhuhit/FlClashGuard/releases/";
constexpr wchar_t feedHost[]=L"raw.githubusercontent.com";
constexpr wchar_t feedPath[]=L"/gaojiefengxswhuhit/FlClashGuard/beta/beta.txt";
constexpr DWORD limit=12*1024*1024;
using Bytes=std::vector<BYTE>;
using Version=std::array<unsigned,4>;
struct Release {
    std::string version;
    Bytes hash;
    wstring label()const{return wstring(version.begin(),version.end());}
};
inline Version parseVersion(const std::string& name){
    // Only accept a canonical, signed X.Y.Z-beta.N. Stable tags cannot enter this channel.
    const auto marker=name.find("-beta.");
    if(marker==std::string::npos||marker>17)return {};
    Version value={};size_t start=0;
    for(int i=0;i<4;i++){
        auto stop=i<2?name.find('.',start):i==2?marker:name.size();
        if(stop==std::string::npos||stop<start||stop-start>5)return {};
        auto part=name.substr(start,stop-start);
        if(part.empty()||part.size()>5||(part.size()>1&&part[0]=='0'))return {};
        for(auto c:part){
            if(c<'0'||c>'9')return {};
            value[i]=value[i]*10+(c-'0');
        }
        if(value[i]>65535)return {};
        start=stop+(i==2?6:1);
    }
    return value[3]?value:Version{};
}
inline wstring assetPath(const Release& r){
    if(parseVersion(r.version)==Version{})return {};
    return wstring(repo)+L"download/v"+r.label()+L"/FlClashGuard-beta.exe";
}
inline bool newer(const Release& r){
    return parseVersion(r.version)>parseVersion(current);
}
inline Bytes digest(const std::string& body){
    BCRYPT_ALG_HANDLE alg=nullptr;
    if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return {};
    Bytes result(32);
    NTSTATUS rc=BCryptHash(alg,nullptr,0,(PUCHAR)body.data(),ULONG(body.size()),result.data(),32);
    BCryptCloseAlgorithmProvider(alg,0);
    return rc<0?Bytes{}:result;
}
inline Bytes decode(const std::string& s){
    if(s.size()%2)return {};
    Bytes bytes(s.size()/2);
    for(size_t i=0;i<s.size();i++){
        char c=s[i];
        if(c>='0'&&c<='9')c-='0';
        else if(c>='a'&&c<='f')c=char(c-'a'+10);
        else return {};
        bytes[i/2]=BYTE(bytes[i/2]*16+c);
    }
    return bytes;
}
// Fixed format, only the version and SHA-256 are signed. No remote command or URL.
inline Release verify(const std::string& content){
    auto end=content.find('\n');
    if(end<12||end>28||content.size()!=end+194||content[end+65]!='\n')return {};
    auto tag=content.substr(0,end);
    if(parseVersion(tag)==Version{})return {};
    auto hash=decode(content.substr(end+1,64)),signature=decode(content.substr(end+66));
    if(hash.size()!=32||signature.size()!=64)return {};
    auto input=digest(content.substr(0,end+66));
    BCRYPT_ALG_HANDLE alg=nullptr;
    if(input.size()!=32||BCryptOpenAlgorithmProvider(&alg,BCRYPT_ECDSA_P256_ALGORITHM,nullptr,0)<0)return {};
    BCRYPT_KEY_HANDLE pub=nullptr;
    bool ok=false;
    if(BCryptImportKeyPair(alg,nullptr,BCRYPT_ECCPUBLIC_BLOB,&pub,(PUCHAR)releasePublicKey,sizeof(releasePublicKey),0)>=0){
        ok=BCryptVerifySignature(pub,nullptr,input.data(),32,signature.data(),64,0)>=0;
        BCryptDestroyKey(pub);
    }
    BCryptCloseAlgorithmProvider(alg,0);
    return ok?Release{tag,hash}:Release{};
}
struct Internet {
    HINTERNET h;
    ~Internet(){if(h)WinHttpCloseHandle(h);}
};
inline std::string fetch(const wchar_t* host,const wstring& path,DWORD bound){
    Internet session{WinHttpOpen(L"FlClashGuard-Update",WINHTTP_ACCESS_TYPE_NO_PROXY,nullptr,nullptr,0)};
    if(!session.h)return {};
    WinHttpSetTimeouts(session.h,4000,6000,8000,10000);
    Internet conn{WinHttpConnect(session.h,host,443,0)};
    if(!conn.h)return {};
    Internet req{WinHttpOpenRequest(conn.h,L"GET",path.c_str(),nullptr,nullptr,nullptr,WINHTTP_FLAG_SECURE|WINHTTP_FLAG_REFRESH)};
    if(!req.h)return {};
    DWORD policy=WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP,disable=WINHTTP_DISABLE_COOKIES;
    if(!WinHttpSetOption(req.h,WINHTTP_OPTION_REDIRECT_POLICY,&policy,sizeof(policy))||
       !WinHttpSetOption(req.h,WINHTTP_OPTION_DISABLE_FEATURE,&disable,sizeof(disable)))return {};
    if(!WinHttpSendRequest(req.h,nullptr,0,nullptr,0,0,0)||!WinHttpReceiveResponse(req.h,nullptr))return {};
    DWORD code=0,size=sizeof(code);
    if(!WinHttpQueryHeaders(req.h,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,nullptr,&code,&size,nullptr)||code!=200)return {};
    std::string out;
    BYTE part[16384];DWORD n=0;
    while(WinHttpReadData(req.h,part,sizeof(part),&n)){
        if(!n)return out;
        if(out.size()+n>bound)return {};
        out.append((const char*)part,n);
    }
    return {};
}
inline Release latest(){
    return verify(fetch(feedHost,feedPath,512));
}
inline std::string download(const Release& release){
    if(release.hash.size()!=32||parseVersion(release.version)==Version{})return {};
    auto image=fetch(L"github.com",assetPath(release),limit);
    if(image.size()<2||image[0]!='M'||image[1]!='Z'||digest(image)!=release.hash)return {};
    return image;
}
inline bool replace(const wstring& app,const Release& release,const std::string& bytes){
    if(!newer(release)||release.hash.size()!=32||digest(bytes)!=release.hash||bytes.size()>limit)return false;
    auto tail=L"."+to_wstring(GetCurrentProcessId())+L"."+to_wstring(GetTickCount64());
    auto tmp=app+tail+L".new",backup=app+tail+L".bak";
    if(app.size()+tail.size()+5>=MAX_PATH)return false;
    bool written=false;
    {
        Handle file(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
        if(file.h==INVALID_HANDLE_VALUE)return false;
        DWORD n=0;
        written=WriteFile(file.h,bytes.data(),DWORD(bytes.size()),&n,nullptr)&&n==bytes.size()&&FlushFileBuffers(file.h);
    }
    if(!written||inspect().mode!=Mode::Off||!MoveFileW(app.c_str(),backup.c_str())){
        DeleteFileW(tmp.c_str());return false;
    }
    if(!MoveFileW(tmp.c_str(),app.c_str())){
        MoveFileW(backup.c_str(),app.c_str());DeleteFileW(tmp.c_str());return false;
    }
    STARTUPINFOW info={sizeof(info)};PROCESS_INFORMATION pi={};
    auto cmd=L"\""+app+L"\" --after-update "+to_wstring(GetCurrentProcessId());
    if(!CreateProcessW(app.c_str(),cmd.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&info,&pi)){
        if(MoveFileW(app.c_str(),tmp.c_str())&&MoveFileW(backup.c_str(),app.c_str()))DeleteFileW(tmp.c_str());
        return false;
    }
    CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
    return true;
}
inline int test(bool online){
    bool ok=parseVersion(current)!=Version{}&&verify("invalid").version.empty()&&
        parseVersion("1.10.0-beta.1")>parseVersion("1.9.9-beta.90")&&
        parseVersion("1.8.5-beta.10")>parseVersion("1.8.5-beta.2")&&
        !newer({current,{}})&&assetPath({"1.8.5",{}}).empty()&&
        assetPath({"1.8.5-beta.2",{}})==wstring(repo)+L"download/v1.8.5-beta.2/FlClashGuard-beta.exe";
    for(auto bad:{"1.8.4","2.0.0","2.1.0.1","1.8.5-rc.1","1.8.5-beta.0","1.8.5-beta.01",
                  "1.2-beta.1","1.2.3-beta.","1.2.3-beta.65536","01.2.3-beta.1","1.2.3-beta.1/.."})
        if(parseVersion(bad)!=Version{})return 1;
    if(online){
        auto content=fetch(feedHost,feedPath,512);
        auto r=verify(content);
        if(r.version.empty())return 2;
        auto bytes=download(r);
        if(bytes.empty())return 3;
        bytes[0]^=1;content.back()=content.back()=='a'?'b':'a';
        ok=ok&&verify(content).version.empty()&&digest(bytes)!=r.hash;
    }
    return ok?0:1;
}
}
