#pragma once
#include "uninstall-tool.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <sstream>
#include <set>
#include <map>
#include <cwctype>
#include <shlobj.h>
#include <objbase.h>
#include <thread>
#include <chrono>
#include <mutex>
#include <iomanip>
#include <utility>

namespace purge {
inline Str number(uint64_t n){return std::to_wstring(n);}
inline Str lower(Str s){ if(!s.empty()) CharLowerBuffW(s.data(),(DWORD)s.size());return s; }
inline std::string utf8(const Str& s) {
    if(s.empty()) return {};
    int n=WideCharToMultiByte(CP_UTF8,0,s.data(),(int)s.size(),nullptr,0,nullptr,nullptr);
    std::string result(n,'\0');if(n) WideCharToMultiByte(CP_UTF8,0,s.data(),(int)s.size(),result.data(),n,nullptr,nullptr);
    return result;
}
inline Str wide(const std::string& s) {
    if(s.empty()) return {};
    int n=MultiByteToWideChar(CP_UTF8,0,s.data(),(int)s.size(),nullptr,0);
    Str result(n,L'\0'); if(n) MultiByteToWideChar(CP_UTF8,0,s.data(),(int)s.size(),result.data(),n);
    return result;
}
inline fs::path exePath(){
    Str p(32768,0); auto n=GetModuleFileNameW(nullptr,p.data(),(DWORD)p.size());if(!n || n>=p.size())throw std::runtime_error("GetModuleFileName");p.resize(n);return fs::path(p);
}
inline bool portable(){return fs::exists(exePath().parent_path()/L"portable.ini");}
inline fs::path profileRoot(const fs::path& local){
    // Keep upgraded users on the same profile for settings, logs, sessions and backups.
    // No data is copied, moved or deleted during profile selection.
    auto legacy=local/L"Purge";
    auto attrs=GetFileAttributesW(legacy.c_str());
    if(attrs!=INVALID_FILE_ATTRIBUTES && (attrs&FILE_ATTRIBUTE_DIRECTORY) && !(attrs&FILE_ATTRIBUTE_REPARSE_POINT)){
        for(auto name:{L"settings.ini",L"queue.txt",L"Reports",L"RegistryBackups",L"Sessions",L"RemovedStartup",L"Components"}){
            auto entry=GetFileAttributesW((legacy/name).c_str());
            if(entry!=INVALID_FILE_ATTRIBUTES && !(entry&FILE_ATTRIBUTE_REPARSE_POINT)) return legacy;
        }
    }
    return local/L"uninstall-tool";
}
inline fs::path dataDir(){
    PWSTR path{}; if(FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,0,nullptr,&path)))throw std::runtime_error("Local AppData unavailable");
    fs::path p(path);CoTaskMemFree(path);return profileRoot(p);
}
inline fs::path settingsPath(){return (portable()?exePath().parent_path():dataDir())/L"settings.ini";}
inline Str stamp(){
    SYSTEMTIME t{};GetLocalTime(&t);wchar_t s[48];swprintf_s(s,L"%04u-%02u-%02u %02u-%02u-%02u-%03u",t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,t.wMilliseconds);return s;
}
inline Str join(const std::vector<Str>& a,const Str& sep=L"\r\n"){
    Str s;for(auto& v:a){if(!s.empty())s+=sep;s+=v;}return s;
}
inline bool save(const fs::path& path,const Str& s) {
    auto content=utf8(s);std::ofstream o(path,std::ios::binary);if(!o)return false;
    o.write(content.data(),content.size());o.close();return !!o;
}
inline fs::path report(const std::vector<Str>& lines){
    auto dir=dataDir()/L"Reports";fs::create_directories(dir);
    auto path=dir/(stamp()+L"-"+number(GetCurrentProcessId())+L".txt");
    if(!save(path,L"\ufeff"+join(lines)))throw std::runtime_error("Could not save operation log");
    return path;
}
inline Str jsonText(const Str& s){
    Str out=L"\""; for(auto c:s){
        if(c==L'"'||c==L'\\'){out+=L'\\';out+=c;}
        else if(c<32){wchar_t b[8];swprintf_s(b,L"\\u%04x",(unsigned)c);out+=b;}else out+=c;
    }return out+L"\"";
}
inline Str xml(const Str& s){
    Str out;for(auto c:s)switch(c){
        case L'&':out+=L"&amp;";break;case L'<':out+=L"&lt;";break;case L'>':out+=L"&gt;";break;case L'"':out+=L"&quot;";break;default:if(c>=32)out+=c;
    }return out;
}
inline Str targetName(const Trace& t){
    if(t.kind==Kind::Service||t.kind==Kind::Driver)return t.path+L"  ·  "+t.valueName;
    return t.path+(t.kind==Kind::Value||t.kind==Kind::RestoreValue?L"  ::  "+(t.valueName.empty()?Str(L"(Default)"):t.valueName):Str());
}
inline Str kindName(Kind k){
    constexpr const wchar_t* kinds[]={L"file",L"folder",L"key",L"value",L"service",L"driver",L"restore-file",L"restore-value"};
    return (unsigned)k<std::size(kinds)?kinds[(int)k]:L"unknown";
}
inline bool restoring(Kind k){return k==Kind::RestoreFile||k==Kind::RestoreValue;}
inline bool sensitive(const Item& i){
    return i.target.kind==Kind::Service||i.target.kind==Kind::Driver||i.reason==L"COM"||i.reason==L"Association";
}
inline bool componentTrace(const Trace& t){
    if(t.kind==Kind::Service||t.kind==Kind::Driver)return true;
    if(t.kind!=Kind::Key)return false;
    auto p=lower(t.path);
    return p.starts_with(L"hkcu\\software\\classes\\")||p.starts_with(L"hklm\\software\\classes\\");
}
inline uint64_t fileTicks(FILETIME t){return (uint64_t(t.dwHighDateTime)<<32)|t.dwLowDateTime;}
inline bool treeUnchanged(HKEY parent,const wchar_t* name,REGSAM view,uint64_t end,int depth,int& budget){
    if(depth>48||--budget<0)return false;
    HKEY key{};
    if(RegOpenKeyExW(parent,name,REG_OPTION_OPEN_LINK,KEY_READ|view,&key)!=ERROR_SUCCESS)return false;
    struct Close { HKEY k;~Close(){RegCloseKey(k);} } handle{key};
    FILETIME stamp{};DWORD type{};
    if(RegQueryInfoKeyW(key,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,&stamp)||
       fileTicks(stamp)>end)return false;
    if(!RegQueryValueExW(key,L"SymbolicLinkValue",nullptr,&type,nullptr,nullptr)&&type==REG_LINK)return false;
    for(DWORD i=0;;i++){
        wchar_t child[256]{};DWORD len=256;
        auto result=RegEnumKeyExW(key,i,child,&len,nullptr,nullptr,nullptr,nullptr);
        if(result==ERROR_NO_MORE_ITEMS)return true;
        if(result||!treeUnchanged(key,child,view,end,depth+1,budget))return false;
    }
}
inline bool unchangedSince(const Trace& t,uint64_t end){
    if(!end)return false;
    if(t.kind==Kind::File||t.kind==Kind::Folder){
        WIN32_FILE_ATTRIBUTE_DATA data{};
        return GetFileAttributesExW(t.path.c_str(),GetFileExInfoStandard,&data)&&
            !(data.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&fileTicks(data.ftCreationTime)<=end&&fileTicks(data.ftLastWriteTime)<=end;
    }
    int budget=8192;
    if(t.kind==Kind::Service||t.kind==Kind::Driver){
        if(t.path.empty()||t.path.find_first_of(L"\\/")!=Str::npos)return false;
        if(t.kind==Kind::Driver&&lower(t.path).ends_with(L".inf")){
            wchar_t win[MAX_PATH]{};auto n=GetWindowsDirectoryW(win,MAX_PATH);
            if(!n||n>=MAX_PATH)return false;
            return unchangedSince({Kind::File,(fs::path(win)/L"INF"/t.path).native(),{}},end);
        }
        return treeUnchanged(HKEY_LOCAL_MACHINE,(L"SYSTEM\\CurrentControlSet\\Services\\"+t.path).c_str(),KEY_WOW64_64KEY,end,0,budget);
    }
    auto key=lower(t.path);
    if(!key.starts_with(L"hkcu\\")&&!key.starts_with(L"hklm\\"))return false;
    return treeUnchanged(key[2]==L'c'?HKEY_CURRENT_USER:HKEY_LOCAL_MACHINE,t.path.c_str()+5,
                         t.reg32?KEY_WOW64_32KEY:KEY_WOW64_64KEY,end,0,budget);
}
namespace review {
std::vector<Item> recordedItems(const std::vector<App>& owners,const std::vector<App>& all,
                                const std::vector<Trace>& changes);
Result cleanSelected(const std::vector<Item>& items,const fs::path& dataDir,bool allowReboot,
                     std::vector<Str>& log,const Str& sid);
inline Str identity(const Trace& t) {
    return number((int)t.kind)+(t.reg32?L"32|":L"64|")+lower(t.path)+L"\n"+lower(t.valueName);
}
inline bool completed(const Session& s) {
    return s.trusted&&!s.running&&s.finishedAt&&!s.id.empty()&&s.id.size()<=100&&
           s.id.find_first_not_of(L"0123456789-")==Str::npos;
}
inline bool verified(const Trace& t,uint64_t finished) {
    return t.created&&t.snapshot.size()==64&&trackedSnapshot(t)==t.snapshot&&unchangedSince(t,finished);
}
inline std::vector<Item> prepare(const Session& session,std::vector<Item> previous,const std::vector<App>& inventoryNow) {
    if(!completed(session))return {};
    std::set<Str> keep,untouched;
    std::map<Str,Str> proofs;
    auto preserve=[&](Trace t){
        if(t.kind==Kind::RestoreFile)t.kind=Kind::File;
        if(t.kind==Kind::RestoreValue)t.kind=Kind::Value;
        untouched.insert(identity(t));
        auto path=lower(t.path);
        while(!path.empty()){
            keep.insert(path);
            auto pos=path.rfind(L'\\');if(pos==Str::npos)break;
            path.resize(pos);
        }
    };
    for(const auto& item:previous)preserve(item.target);
    for(const auto& t:session.changes)if(!t.created)preserve(t);
    std::vector<App> owners;
    for(const auto& a:inventoryNow)if(!a.protectedItem&&(a.group==Group::Apps||a.group==Group::Hidden)&&
        std::find(session.appIds.begin(),session.appIds.end(),a.id)!=session.appIds.end())owners.push_back(a);
    std::vector<Trace> fresh;
    bool components=false;
    for(const auto& t:session.changes)if(t.created&&!restoring(t.kind)){
        auto id=identity(t);
        if(untouched.contains(id)||((t.kind==Kind::Key||t.kind==Kind::Folder)&&keep.contains(lower(t.path))))continue;
        auto [it,inserted]=proofs.emplace(id,t.snapshot);
        if(!inserted){if(it->second!=t.snapshot)it->second.clear();continue;}
        if(componentTrace(t))components=true;
        else fresh.push_back(t);
    }
    auto created=recordedItems(owners,inventoryNow,fresh);
    if(components&&!owners.empty()){
        for(auto& item:registeredComponents(owners,inventoryNow)){
            if(proofs.contains(identity(item.target)))created.push_back(std::move(item));
        }
    }
    for(auto& item:created) {
        auto it=proofs.find(identity(item.target));
        if(it!=proofs.end())item.target.snapshot=it->second;
        if(item.allowed&&(it==proofs.end()||!verified(item.target,session.finishedAt))){
            item.allowed=false;item.confidence=0;item.validation.reset();
            item.reason=L"Changed since tracking, already restored or unavailable";
        }
    }
    previous.insert(previous.end(),std::make_move_iterator(created.begin()),std::make_move_iterator(created.end()));
    return previous;
}
inline bool reconcile(const std::vector<Item>& current,const std::vector<Item>& selected,
                      std::vector<Item>& undo,std::vector<Item>& remove) {
    std::map<Str,const Item*> choices;
    for(const auto& i:current)if(i.allowed)choices.emplace(identity(i.target),&i);
    for(const auto& i:selected){
        auto pos=choices.find(identity(i.target));
        if(pos==choices.end()||!i.allowed)return false;
        auto& fresh=*pos->second;
        if(fresh.target.snapshot!=i.target.snapshot||fresh.target.created!=i.target.created||
           fresh.owner!=i.owner||fresh.bytes!=i.bytes||fresh.target.path!=i.target.path||
           fresh.target.valueName!=i.target.valueName)return false;
        if(restoring(i.target.kind))undo.push_back(fresh);
        else{
            if(!i.validation||!fresh.validation||i.target.snapshot.empty())return false;
            remove.push_back(fresh);
        }
        choices.erase(pos);
    }
    return true;
}
} // namespace review
inline std::vector<Item> rollbackReview(Monitor& mon,const Str& sid,const std::vector<App>& inventoryNow){
    auto all=mon.sessions();
    auto session=std::find_if(all.begin(),all.end(),[&](const auto& s){return s.id==sid;});
    if(session==all.end()||!review::completed(*session))return {};
    return review::prepare(*session,mon.rollbackItems(sid),inventoryNow);
}
inline Result applyReview(Monitor& mon,const Str& sid,const std::vector<Item>& selected,
                         const fs::path& dir,bool reboot,std::vector<Str>& log){
    if(selected.empty())return {false,L"Nothing selected",ERROR_INVALID_PARAMETER};
    if(sid.empty())return clean(selected,dir,reboot,log);
    // Never trust selection metadata or an earlier list to authorize rollback.
    // Build new proofs from the protected session and the current app inventory.
    std::vector<Item> undo,remove;
    auto current=rollbackReview(mon,sid,inventory(false));
    if(!review::reconcile(current,selected,undo,remove)){
        log.push_back(L"SKIP  Session, ownership, selection, or contents changed.");
        return {false,L"Review the session again. No changes applied.",ERROR_INVALID_DATA};
    }
    Result r{true,L""};
    if(!undo.empty()){
        r=mon.rollback(sid,undo,log);
        if(!r.ok||remove.empty())return r;
    }
    auto removed=review::cleanSelected(remove,dir,false,log,sid);
    if(!undo.empty())removed.message=r.message+L"\r\n"+removed.message;
    return removed;
}
inline Str displayBytes(uint64_t bytes){
    if(!bytes)return L"—";double n=(double)bytes;int u=0;
    while(n>=1024&&u<4){n/=1024;u++;}
    wchar_t buf[64];swprintf_s(buf,L"%.*f %s",n<100&&u?1:0,n,std::array<const wchar_t*,5>{L"B",L"KB",L"MB",L"GB",L"TB"}[u]);return buf;
}
inline Str details(const Result& r){
    return r.message+(r.code?L" ["+number(r.code)+L"]":Str());
}
inline bool related(const Session& s,const App& a){
    return std::find(s.appIds.begin(),s.appIds.end(),a.id)!=s.appIds.end();
}
inline std::vector<Trace> linked(const std::vector<Session>& sessions,const std::vector<App>& apps){
    std::vector<Trace> out;
    for(const auto& s:sessions)if(s.trusted&&s.finishedAt&&!s.running&&std::any_of(apps.begin(),apps.end(),[&](const auto& a){return related(s,a);}))
        for(const auto& t:s.changes)if(!componentTrace(t)&&review::verified(t,s.finishedAt))out.push_back(t);
    return out;
}
inline Str appXml(const std::vector<App>& v){
    Str out=L"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<programs>\r\n";
    for(auto& a:v)out+=L"  <app id=\""+xml(a.id)+L"\" name=\""+xml(a.name)+L"\" publisher=\""+xml(a.publisher)+L"\" version=\""+xml(a.version)+L"\" date=\""+xml(a.date)+L"\" bytes=\""+number(a.bytes)+L"\" folder=\""+xml(a.folder)+L"\" />\r\n";
    return out+L"</programs>\r\n";
}
inline Str itemsXml(const std::vector<Item>& v){
    Str out=L"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<review>\r\n";
    for(auto& a:v)out+=L"  <item kind=\""+kindName(a.target.kind)+L"\" owner=\""+xml(a.owner)+L"\" path=\""+xml(targetName(a.target))+L"\" reason=\""+xml(a.reason)+L"\" confidence=\""+number(a.confidence)+L"\" allowed=\""+(a.allowed?L"true":L"false")+L"\" />\r\n";
    return out+L"</review>\r\n";
}
struct Apartment {
    HRESULT hr;
    Apartment(bool sta=false):hr(CoInitializeEx(nullptr,sta?COINIT_APARTMENTTHREADED:COINIT_MULTITHREADED)){}
    ~Apartment(){if(SUCCEEDED(hr))CoUninitialize();}
};
}

