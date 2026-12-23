#pragma once
#include "guard.h"
#include <map>
#include <set>
#include <string_view>
#define YAML_DECLARE_STATIC
#include "vendor/libyaml/include/yaml.h"

// Optional checks for one specific FlClash rule template. Never interpret
// the UI's saved selection as the actual path of a connection.
namespace profile_check {
enum class Status { Idle,Good,Unreadable,Malformed,Mode,Nodes,Group,DefaultPath,Rules,AI,Fallback,Reference };
inline bool risk(Status s){return s!=Status::Idle&&s!=Status::Good;}
inline const wchar_t* label(Status s){
    switch(s){
        case Status::Idle:return L"未检查 FlClash";
        case Status::Good:return L"关键规则齐全";
        case Status::Unreadable:return L"无法读取配置";
        case Status::Mode:return L"未使用规则模式";
        case Status::Nodes:return L"节点缺失或无效";
        case Status::Group:return L"分组缺失或无效";
        case Status::DefaultPath:return L"默认分流可能直连";
        case Status::Rules:return L"没有分流规则";
        case Status::AI:return L"AI 规则不完整";
        case Status::Fallback:return L"兜底规则异常";
        case Status::Reference:return L"分组引用无效";
        default:return L"配置格式错误";
    }
}
using Str=std::string_view;
using Node=yaml_node_t*;
inline Str scalar(Node n){
    if(!n||n->type!=YAML_SCALAR_NODE)return {};
    return {reinterpret_cast<const char*>(n->data.scalar.value),n->data.scalar.length};
}
struct Document{
    yaml_parser_t parser{};
    yaml_document_t doc{};
    bool initialized=false,loaded=false;
    Document()=default;
    Document(const Document&)=delete;
    ~Document(){
        if(loaded)yaml_document_delete(&doc);
        if(initialized)yaml_parser_delete(&parser);
    }
    Node node(int id){return yaml_document_get_node(&doc,id);}
    using Map=std::map<Str,Node>;
    Map fields(Node n){
        Map m;
        if(!n||n->type!=YAML_MAPPING_NODE)return m;
        for(auto p=n->data.mapping.pairs.start;p!=n->data.mapping.pairs.top;++p){
            Str key=scalar(node(p->key));
            if(key.empty()||!m.emplace(key,node(p->value)).second)return {};
        }
        return m;
    }
    std::vector<Node> list(Node n,size_t max){
        std::vector<Node> v;
        if(!n||n->type!=YAML_SEQUENCE_NODE)return v;
        auto items=n->data.sequence.items;
        if(size_t(items.top-items.start)>max)return v;
        for(auto p=items.start;p!=items.top;++p)v.push_back(node(*p));
        return v;
    }
    Status inspect(Str raw){
        if(raw.empty()||raw.size()>1024*1024)return Status::Malformed;
        initialized=yaml_parser_initialize(&parser)!=0;
        if(!initialized)return Status::Unreadable;
        yaml_parser_set_input_string(&parser,reinterpret_cast<const unsigned char*>(raw.data()),raw.size());
        loaded=yaml_parser_load(&parser,&doc)!=0;
        if(!loaded)return Status::Malformed;
        auto top=fields(yaml_document_get_root_node(&doc));
        if(top.empty())return Status::Malformed;
        yaml_document_t extra{};
        if(!yaml_parser_load(&parser,&extra))return Status::Malformed;
        bool multiple=yaml_document_get_root_node(&extra)!=nullptr;
        yaml_document_delete(&extra);
        if(multiple)return Status::Malformed;
        if(scalar(top["mode"])!="rule")return Status::Mode;
        std::set<Str> names;
        std::map<Str,Str> first;
        std::set<Str> refs;
        std::set<Node> seen;
        auto reserved=[](Str s){return s.empty()||s=="DIRECT"||s=="PASS"||s=="REJECT"||s=="GLOBAL"||s=="COMPATIBLE"||s=="REJECT-DROP";};
        for(Node n:list(top["proxies"],4096)){
            if(!seen.insert(n).second)return Status::Nodes;
            auto p=fields(n);
            auto name=scalar(p["name"]),type=scalar(p["type"]);
            if(reserved(name)||!names.insert(name).second||type.empty()||type=="direct"||type=="reject"||
               scalar(p["server"]).empty()||scalar(p["port"]).empty())return Status::Nodes;
        }
        if(names.empty())return Status::Nodes;
        for(Node n:list(top["proxy-groups"],512)){
            if(!seen.insert(n).second)return Status::Group;
            auto g=fields(n);
            auto name=scalar(g["name"]);
            if(reserved(name)||names.count(name)||first.count(name)||scalar(g["type"]).empty()||
               !seen.insert(g["proxies"]).second)return Status::Group;
            auto members=list(g["proxies"],4096);
            if(members.empty())return Status::Group;
            first[name]=scalar(members.front());
            for(auto m:members)refs.insert(scalar(m));
        }
        for(Str key:{"Ai","Proxies","Final"}){
            if(!first.count(key))return Status::Group;
            std::set<Str> path;
            while(first.count(key)){
                if(!path.insert(key).second)return Status::Reference;
                key=first.at(key);
            }
            if(!names.count(key))return reserved(key)?Status::DefaultPath:Status::Reference;
        }
        for(auto ref:refs)if(ref.empty()||(!reserved(ref)&&!names.count(ref)&&!first.count(ref)))return Status::Reference;
        auto rules=list(top["rules"],16384);
        if(rules.empty())return Status::Rules;
        bool ai=false;
        for(size_t i=0;i<rules.size();++i){
            Str r=scalar(rules[i]);
            if(r.empty()||r.size()>8192)return Status::Malformed;
            if(r=="RULE-SET,ai,Ai")ai=true;
            if(i+1==rules.size()){
                if(r!="MATCH,Final")return Status::Fallback;
            }else if(r.substr(0,6)=="MATCH,"||r.substr(0,6)=="FINAL,")return Status::Fallback;
            // Check the target in the ordinary rules issued by this subscription.
            // Logical rules can contain nested commas and are checked by Mihomo.
            if(r.find('(')==Str::npos){
                auto a=r.find(','),b=r.find(',',a==Str::npos?0:a+1);
                if(a==Str::npos)return Status::Malformed;
                if(b!=Str::npos){
                    auto dest=r.substr(b+1,r.find(',',b+1)-b-1);
                    if(dest.empty()||(!reserved(dest)&&!first.count(dest)&&!names.count(dest)))return Status::Reference;
                }
            }
        }
        auto providers=fields(top["rule-providers"]);
        auto provider=fields(providers["ai"]);
        if(!ai||scalar(provider["type"])!="http"||scalar(provider["url"]).empty())return Status::AI;
        return Status::Good;
    }
};
inline Status analyze(Str raw){
    try{return Document{}.inspect(raw);}catch(...){return Status::Unreadable;}
}
struct Watch {
    Status status=Status::Idle;
    BY_HANDLE_FILE_INFORMATION stamp{};
    bool valid=false;
    bool update(bool active){
        const auto old=status;
        if(!active){status=Status::Idle;valid=false;return old!=status;}
        wchar_t appdata[MAX_PATH]={};
        auto len=GetEnvironmentVariableW(L"APPDATA",appdata,MAX_PATH);
        if(!len||len>=MAX_PATH){status=Status::Unreadable;valid=false;return old!=status;}
        return read(wstring(appdata)+L"\\com.follow\\clash\\config.yaml");
    }
    bool read(const wstring& path){
        const auto old=status;
        Handle file(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                                nullptr,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
        BY_HANDLE_FILE_INFORMATION s{};
        if(file.h==INVALID_HANDLE_VALUE||GetFileType(file.h)!=FILE_TYPE_DISK||!GetFileInformationByHandle(file.h,&s)
           ||s.nFileSizeHigh||s.nFileSizeLow>1024*1024){
            valid=false;status=Status::Unreadable;return old!=status;
        }
        if(valid&&stamp.nFileIndexHigh==s.nFileIndexHigh&&stamp.nFileIndexLow==s.nFileIndexLow&&
           stamp.nFileSizeLow==s.nFileSizeLow&&!CompareFileTime(&stamp.ftLastWriteTime,&s.ftLastWriteTime))return false;
        DWORD got=0;
        std::string data(s.nFileSizeLow,'\0');
        valid=ReadFile(file.h,data.data(),s.nFileSizeLow,&got,nullptr)&&got==s.nFileSizeLow;
        stamp=s;
        status=valid?analyze(data):Status::Unreadable;
        if(!data.empty())SecureZeroMemory(data.data(),data.size());
        return true;
    }
};
inline bool fileTest(const std::string& good){
    wchar_t dir[MAX_PATH]={},file[MAX_PATH]={};
    DWORD length=GetTempPathW(MAX_PATH,dir);
    if(!length||length>=MAX_PATH-14||!GetTempFileNameW(dir,L"FCG",0,file))return false;
    Handle out(CreateFileW(file,GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_DELETE_ON_CLOSE,nullptr));
    if(out.h==INVALID_HANDLE_VALUE){DeleteFileW(file);return false;}
    Watch watch;
    auto swap=[&](Str text,Status expected){
        DWORD written=0;
        return SetFilePointer(out.h,0,nullptr,FILE_BEGIN)!=INVALID_SET_FILE_POINTER&&
            WriteFile(out.h,text.data(),DWORD(text.size()),&written,nullptr)&&written==text.size()&&
            SetEndOfFile(out.h)&&FlushFileBuffers(out.h)&&watch.read(file)&&watch.status==expected&&!watch.read(file);
    };
    return swap(good,Status::Good)&&swap("mode: rule\n",Status::Nodes)&&swap(good,Status::Good)
        &&watch.update(false)&&watch.status==Status::Idle;
}
inline bool tests(){
    const std::string good=R"(mode: rule
proxies: [{name: Lab, type: socks5, server: 127.0.0.1, port: 1}]
proxy-groups:
  - {name: Ai, type: select, proxies: [Proxies, DIRECT]}
  - {name: Proxies, type: select, proxies: [Lab]}
  - {name: Final, type: select, proxies: [Proxies]}
rule-providers: {ai: {type: http, url: 'https://example.invalid/ai'}}
rules: ['RULE-SET,ai,Ai', 'MATCH,Final']
)";
    auto check=[&](Str before,Str after,Status expected){
        auto text=good;text.replace(text.find(before),before.size(),after);
        return analyze(text)==expected;
    };
    return fileTest(good)&&analyze(good)==Status::Good&&risk(analyze(""))&&risk(analyze("proxies: ["))&&
        check("rules: [","rules: ['DOMAIN,example.invalid,Missing', ",Status::Reference)&&
        risk(analyze(good+"---\n{}\n"))&&check("mode: rule","mode: direct",Status::Mode)&&
        check("proxies: [","unused: [",Status::Nodes)&&check("name: Ai","name: Other",Status::Group)&&
        check("Proxies, DIRECT","DIRECT, Proxies",Status::DefaultPath)&&check("[Lab]","[Ai]",Status::Reference)&&
        check("[Lab]","[Missing]",Status::Reference)&&check("rules:","removed:",Status::Rules)&&
        check("RULE-SET,ai,Ai","RULE-SET,ai,DIRECT",Status::AI)&&check("MATCH,Final","MATCH,DIRECT",Status::Fallback)&&
        check("rules: [","rules: ['MATCH,DIRECT', ",Status::Fallback)&&check("{ai:","{other:",Status::AI);
}
}
