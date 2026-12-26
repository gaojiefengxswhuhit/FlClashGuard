#include "version.h"
#pragma once
#include "guard.h"
#include "release_key.h"
#include <bcrypt.h>
#include <winver.h>
#pragma comment(lib,"version.lib")
#pragma comment(lib,"bcrypt.lib")

namespace updates {
constexpr char current[]=GUARD_VERSION_TEXT;
constexpr wchar_t repo[]=L"/gaojiefengxswhuhit/FlClashGuard/releases/";
constexpr DWORD limit=12*1024*1024;
using Bytes=std::vector<BYTE>;
using Version=std::array<unsigned,3>;
struct Release {
    std::string version;
    Bytes hash;
    wstring notes;
    wstring label()const{return wstring(version.begin(),version.end());}
};
inline Version parseVersion(const std::string& name){
    Version value={};size_t start=0;
    for(int i=0;i<3;i++){
        auto dot=name.find('.',start);
        if((i==2)!=(dot==std::string::npos))return {};
        auto part=name.substr(start,dot-start);
        if(part.empty()||part.size()>5||(part.size()>1&&part[0]=='0'))return {};
        for(auto c:part){
            if(c<'0'||c>'9')return {};
            value[i]=value[i]*10+(c-'0');
        }
        start=dot+1;
    }
    return value;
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
inline bool signedByPublisher(const std::string& payload,Bytes signature){
    if(signature.size()!=64)return false;
    auto input=digest(payload);
    BCRYPT_ALG_HANDLE alg=nullptr;
    if(input.size()!=32||BCryptOpenAlgorithmProvider(&alg,BCRYPT_ECDSA_P256_ALGORITHM,nullptr,0)<0)return {};
    BCRYPT_KEY_HANDLE pub=nullptr;
    bool ok=false;
    if(BCryptImportKeyPair(alg,nullptr,BCRYPT_ECCPUBLIC_BLOB,&pub,(PUCHAR)releasePublicKey,sizeof(releasePublicKey),0)>=0){
        ok=BCryptVerifySignature(pub,nullptr,input.data(),32,signature.data(),64,0)>=0;
        BCryptDestroyKey(pub);
    }
    BCryptCloseAlgorithmProvider(alg,0);
    return ok;
}
// Preserve the exact three-line manifest used by older stable releases.
inline Release verify(const std::string& content){
    auto end=content.find('\n');
    if(end<5||end>17||content.size()!=end+194||content[end+65]!='\n')return {};
    auto tag=content.substr(0,end);
    if(parseVersion(tag)==Version{})return {};
    auto hash=decode(content.substr(end+1,64));
    if(hash.size()!=32||!signedByPublisher(content.substr(0,end+66),decode(content.substr(end+66))))return {};
    return {tag,hash,{}};
}
inline wstring notesFor(const Release& release,const std::string& raw){
    auto prefix="Guard-notes-v1\n"+release.version+"\n";
    if(raw.size()<=prefix.size()+129||raw.size()>512||raw.compare(0,prefix.size(),prefix)!=0)return {};
    const auto end=raw.size()-128;
    if(raw[end-1]!='\n'||!signedByPublisher(raw.substr(0,end),decode(raw.substr(end))))return {};
    wchar_t text[42]={};
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,raw.data()+prefix.size(),int(end-1-prefix.size()),text,42);
    for(int i=0;i<n;i++)if(text[i]<32||text[i]==127)return {};
    return wstring(text,n);
}
inline wstring fileVersion(const wstring& file){
    DWORD unused=0,n=GetFileVersionInfoSizeW(file.c_str(),&unused);
    if(!n||n>1024*1024)return {};
    Bytes data(n);LPVOID raw=nullptr;UINT size=0;
    if(!GetFileVersionInfoW(file.c_str(),0,n,data.data())||
       !VerQueryValueW(data.data(),L"\\StringFileInfo\\040904B0\\FileVersion",&raw,&size)||!raw||size<2||size>40)return {};
    return static_cast<LPCWSTR>(raw);
}
struct Internet {
    HINTERNET h;
    ~Internet(){if(h)WinHttpCloseHandle(h);}
};
inline std::string fetch(const wstring& path,DWORD bound){
    Internet session{WinHttpOpen(L"FlClashGuard-Update",WINHTTP_ACCESS_TYPE_NO_PROXY,nullptr,nullptr,0)};
    if(!session.h)return {};
    WinHttpSetTimeouts(session.h,4000,6000,8000,10000);
    Internet conn{WinHttpConnect(session.h,L"github.com",443,0)};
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
    auto r=verify(fetch(wstring(repo)+L"latest/download/update.txt",512));
    if(newer(r))r.notes=notesFor(r,fetch(wstring(repo)+L"download/v"+r.label()+L"/notes.txt",512));
    return r;
}
inline std::string download(const Release& release){
    if(release.hash.size()!=32||parseVersion(release.version)==Version{})return {};
    auto image=fetch(wstring(repo)+L"download/v"+release.label()+L"/FlClashGuard.exe",limit);
    if(image.size()<2||image[0]!='M'||image[1]!='Z'||digest(image)!=release.hash)return {};
    return image;
}
// A candidate acknowledges a real panel startup. Neither process touches the
// monitor, firewall policy, startup task or privileged installation directory.
constexpr wchar_t handoffArg[]=L"--panel-handoff ";
struct Handoff {
    Handle ready,accept,cancel;
    wstring token;
    bool open(bool create){
        GUID guid={};
        if(create){
            wchar_t buf[40]={};
            if(FAILED(CoCreateGuid(&guid))||!StringFromGUID2(guid,buf,40))return false;
            token=buf;
        }else if(token.size()!=38||FAILED(CLSIDFromString(token.c_str(),&guid)))return false;
        auto event=[&](Handle& h,const wchar_t* suffix){
            auto name=L"Local\\FlClashGuard.Update."+token+suffix;
            if(!create){h.h=OpenEventW(SYNCHRONIZE|EVENT_MODIFY_STATE,FALSE,name.c_str());return h.h!=nullptr;}
            h.h=CreateEventW(nullptr,TRUE,FALSE,name.c_str());
            return h.h&&GetLastError()!=ERROR_ALREADY_EXISTS;
        };
        return event(ready,L".Ready")&&event(accept,L".Accept")&&event(cancel,L".Cancel");
    }
    bool acknowledge(){
        HANDLE signals[]={cancel.h,accept.h};
        return SetEvent(ready.h)&&WaitForMultipleObjects(2,signals,FALSE,30000)==WAIT_OBJECT_0+1;
    }
};
inline bool replace(const wstring& app,const Release& release,const std::string& bytes,
                    const std::function<bool()>& unchanged,bool& restoreFailed){
    restoreFailed=false;
    if(!newer(release)||release.hash.size()!=32||digest(bytes)!=release.hash||bytes.size()>limit)return false;
    auto tail=L"."+to_wstring(GetCurrentProcessId())+L"."+to_wstring(GetTickCount64());
    auto tmp=app+tail+L".new",backup=app+tail+L".bak";
    if(app.size()+tail.size()+5>=MAX_PATH)return false;
    Handoff gates;
    if(!gates.open(true))return false;
    auto cmd=L"\""+app+L"\" "+handoffArg+gates.token;
    bool written=false;
    {
        Handle file(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
        if(file.h==INVALID_HANDLE_VALUE)return false;
        DWORD n=0;
        written=WriteFile(file.h,bytes.data(),DWORD(bytes.size()),&n,nullptr)&&n==bytes.size()&&FlushFileBuffers(file.h);
    }
    if(!written||fileVersion(tmp)!=release.label()||!unchanged()||!MoveFileW(app.c_str(),backup.c_str())){
        DeleteFileW(tmp.c_str());return false;
    }
    if(!MoveFileW(tmp.c_str(),app.c_str())){
        restoreFailed=!MoveFileW(backup.c_str(),app.c_str());DeleteFileW(tmp.c_str());return false;
    }
    STARTUPINFOW info={sizeof(info)};PROCESS_INFORMATION pi={};
    if(CreateProcessW(app.c_str(),cmd.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&info,&pi)){
        CloseHandle(pi.hThread);
        Handle child(pi.hProcess);
        HANDLE signals[]={child.h,gates.ready.h};
        auto result=WaitForMultipleObjects(2,signals,FALSE,15000);
        bool ok=false;
        try{ok=result==WAIT_OBJECT_0+1&&unchanged()&&WaitForSingleObject(child.h,0)==WAIT_TIMEOUT;}catch(...){}
        if(ok&&SetEvent(gates.accept.h))return true;
        SetEvent(gates.cancel.h);
        WaitForSingleObject(child.h,2000);
    }
    restoreFailed=!MoveFileW(app.c_str(),tmp.c_str())||!MoveFileW(backup.c_str(),app.c_str());
    if(!restoreFailed)DeleteFileW(tmp.c_str());
    return false;
}
inline int test(bool online){
    bool ok=parseVersion("1.10.0")>parseVersion("1.9.9")&&parseVersion("1.1.4/..")==Version{}&&
        parseVersion("2.1.0.1")==Version{}&&verify("invalid").version.empty();
    if(online){
        auto content=fetch(wstring(repo)+L"latest/download/update.txt",512);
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
