#pragma once
#include "uninstall-tool.hpp"
#include "service_records.hpp"
#include <winevt.h>
#include <algorithm>
#include <future>
#include <mutex>
#include <chrono>
#pragma comment(lib,"wevtapi.lib")
#pragma comment(lib,"advapi32.lib")

namespace purge::service {
inline DWORD status(bool* absent=nullptr){
    if(absent)*absent=false;
    auto manager=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);
    if(!manager)return 0;
    auto monitor=OpenServiceW(manager,name,SERVICE_QUERY_STATUS);
    if(!monitor&&absent)*absent=GetLastError()==ERROR_SERVICE_DOES_NOT_EXIST;
    CloseServiceHandle(manager);
    if(!monitor)return 0;
    SERVICE_STATUS_PROCESS current{};
    DWORD size=0;
    bool ok=QueryServiceStatusEx(monitor,SC_STATUS_PROCESS_INFO,reinterpret_cast<BYTE*>(&current),
                                 sizeof(current),&size)!=FALSE;
    CloseServiceHandle(monitor);
    return ok?current.dwCurrentState:0;
}
namespace history {
struct Event {
    EVT_HANDLE handle{};
    explicit Event(EVT_HANDLE h):handle(h){}
    Event(const Event&)=delete;
    ~Event(){if(handle)EvtClose(handle);}
};
inline std::optional<Session> makeSession(std::wstring_view body,uint64_t timestamp,uint64_t sequence){
    auto c=parse(body);
    if(!c||!timestamp||!sequence)return {};
    FILETIME utc{DWORD(timestamp),DWORD(timestamp>>32)};
    SYSTEMTIME universal{},local{};
    if(!FileTimeToSystemTime(&utc,&universal)||
       !SystemTimeToTzSpecificLocalTime(nullptr,&universal,&local))return {};
    wchar_t date[32]{};
    swprintf_s(date,L"%04u-%02u-%02u %02u:%02u:%02u",local.wYear,local.wMonth,local.wDay,
               local.wHour,local.wMinute,local.wSecond);
    // The Application log is readable by other programs. Regardless of the
    // provider name it is display-only, never trusted for a destructive action.
    Session result{};
    result.id=L"service-"+std::to_wstring(sequence)+L"-"+std::to_wstring(timestamp);
    result.source=L"service";
    result.partial=true;result.trusted=false;
    result.finishedAt=timestamp;result.date=date;
    result.name=c->action==Action::Added?L"+ ":c->action==Action::Removed?L"\u2212 ":L"\u2194 ";
    result.name+=c->entry.title;
    if(!c->entry.version.empty())result.name+=L" "+c->entry.version;
    const bool app=c->entry.kind==Category::App64||c->entry.kind==Category::App32;
    auto path=Str(L"HKLM\\")+(app?applications:components)+L"\\"+c->key;
    result.changes.push_back({Kind::Key,std::move(path),{},c->entry.kind==Category::App32,
                              c->action==Action::Added,{}});
    return result;
}
using Buffer=std::array<EVT_VARIANT,256>;
inline std::optional<Session> decode(const Buffer& data,DWORD used,DWORD count){
    if(count!=3||used<3*sizeof(EVT_VARIANT)||used>sizeof(data)||
       data[0].Type!=EvtVarTypeUInt64||data[1].Type!=EvtVarTypeFileTime)return {};
    auto base=reinterpret_cast<uintptr_t>(data.data());
    LPCWSTR text{};
    if(data[2].Type==EvtVarTypeString)text=data[2].StringVal;
    else if(data[2].Type==(EvtVarTypeString|EVT_VARIANT_TYPE_ARRAY)&&data[2].Count==1){
        auto array=reinterpret_cast<uintptr_t>(data[2].StringArr);
        if(array<base+3*sizeof(EVT_VARIANT)||array>base+used-sizeof(LPCWSTR)||array%alignof(LPCWSTR))return {};
        text=data[2].StringArr[0];
    }else return {};
    auto address=reinterpret_cast<uintptr_t>(text);
    if(address<base+3*sizeof(EVT_VARIANT)||address>=base+used||address%alignof(wchar_t))return {};
    size_t limit=(base+used-address)/sizeof(wchar_t);
    size_t len=wcsnlen_s(text,limit);
    if(!len||len>=limit)return {};
    return makeSession({text,len},data[1].FileTimeVal,data[0].UInt64Val);
}
inline std::optional<Session> render(EVT_HANDLE context,EVT_HANDLE record){
    Buffer data{};
    DWORD count=0,used=0;
    if(!EvtRender(context,record,EvtRenderEventValues,sizeof(data),data.data(),&used,&count))return {};
    return decode(data,used,count);
}
inline std::vector<Session> read(){
    std::vector<Session> result;
    if(!status())return result;
    constexpr wchar_t filter[]=L"*[System[Provider[@Name='UninstallToolMonitor'] and (EventID=1000)]]";
    Event query(EvtQuery(nullptr,L"Application",filter,EvtQueryChannelPath|EvtQueryReverseDirection));
    if(!query.handle)return {};
    LPCWSTR paths[]={L"Event/System/EventRecordID",L"Event/System/TimeCreated/@SystemTime",L"Event/EventData/Data"};
    Event context(EvtCreateRenderContext(DWORD(std::size(paths)),paths,EvtRenderContextValues));
    if(!context.handle)return {};
    auto start=GetTickCount64();
    for(unsigned i=0;i<100&&GetTickCount64()-start<1500;++i){
        EVT_HANDLE handle{};
        DWORD count=0;
        if(!EvtNext(query.handle,1,&handle,150,0,&count)||!count)break;
        Event row(handle);
        if(auto s=render(context.handle,row.handle))result.push_back(std::move(*s));
    }
    return result;
}
inline void merge(std::vector<Session>& target,const std::vector<Session>& recent){
    if(recent.empty())return;
    for(auto& row:recent){
        if(std::none_of(target.begin(),target.end(),[&](const auto& s){return row.id==s.id;}))
            target.push_back(row);
    }
    std::stable_sort(target.begin(),target.end(),[](const auto& a,const auto& b){
        if(a.running!=b.running)return a.running;
        return a.finishedAt>b.finishedAt;
    });
}
} // namespace history
// GUI calls return cached observations immediately. CLI callers ask for a
// single fresh read. No event provider or SCM objects are created by clients.
inline void appendHistory(std::vector<Session>& out,bool synchronous=false){
    if(synchronous){history::merge(out,history::read());return;}
    static std::mutex guard;
    static std::vector<Session> recent;
    static std::future<std::vector<Session>> job;
    static ULONGLONG refreshAt{};
    std::lock_guard lock(guard);
    try{
        if(job.valid()&&job.wait_for(std::chrono::milliseconds(0))==std::future_status::ready)
            recent=job.get();
        if(!job.valid()&&GetTickCount64()>=refreshAt){
            refreshAt=GetTickCount64()+15000;
            job=std::async(std::launch::async,history::read);
        }
    }catch(...){return;}
    history::merge(out,recent);
}
} // namespace purge::service
