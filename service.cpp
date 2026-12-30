// Optional LocalService observer. No interactive desktop access, process
// creation, command channel or write access to the observed registry keys.
#include "service_records.hpp"
#include <algorithm>
#include <cstdio>
#pragma comment(lib,"advapi32.lib")

namespace purge::service {
namespace {
struct Handle {
    HANDLE h{};
    explicit Handle(HANDLE handle):h(handle){}
    Handle(const Handle&)=delete;
    ~Handle(){if(h)CloseHandle(h);}
};
struct Key {
    HKEY h{};
    Key()=default;
    Key(const Key&)=delete;
    ~Key(){reset();}
    void reset(){if(h)RegCloseKey(h);h=nullptr;}
};
struct Writer {
    HANDLE h=RegisterEventSourceW(nullptr,name);
    ~Writer(){if(h)DeregisterEventSource(h);}
    bool write(const Change& c)const{
        auto message=format(c);
        if(message.empty())return false;
        auto text=message.c_str();
        return ReportEventW(h,EVENTLOG_INFORMATION_TYPE,0,eventId,nullptr,1,0,&text,nullptr)!=FALSE;
    }
};
bool localAccount(){
    HANDLE token{};
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return false;
    Handle owner(token);
    alignas(TOKEN_USER) BYTE storage[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE]{};
    DWORD used=0;
    return GetTokenInformation(token,TokenUser,storage,sizeof(storage),&used)&&
        IsWellKnownSid(reinterpret_cast<const TOKEN_USER*>(storage)->User.Sid,WinLocalServiceSid);
}
std::wstring metadata(HKEY key,LPCWSTR field,size_t length){
    wchar_t data[257]{};
    auto size=DWORD((length+1)*sizeof(wchar_t));
    if(RegGetValueW(key,nullptr,field,RRF_RT_REG_SZ,nullptr,data,&size)!=ERROR_SUCCESS||
       size<sizeof(wchar_t)||size>sizeof(data)||size%sizeof(wchar_t))return {};
    std::wstring result(data,size/sizeof(wchar_t)-1);
    return safe(result,length)?result:std::wstring{};
}
Entry inspect(HKEY root,const wchar_t* child,Category category,REGSAM view){
    Key key;
    if(RegOpenKeyExW(root,child,0,KEY_QUERY_VALUE|view,&key.h)!=ERROR_SUCCESS)return {};
    if(category==Category::Service){
        DWORD type=0,size=sizeof(type);
        if(RegGetValueW(key.h,nullptr,L"Type",RRF_RT_REG_DWORD,nullptr,&type,&size)!=ERROR_SUCCESS)return {};
        if(type&SERVICE_DRIVER)category=Category::Device;
        else if(!(type&SERVICE_WIN32))return {};
        return {category,child,{}};
    }
    auto title=metadata(key.h,L"DisplayName",256);
    if(title.empty())return {};
    return {category,std::move(title),metadata(key.h,L"DisplayVersion",96)};
}
bool baseline(HKEY root,Category category,REGSAM view,Rows& rows,HANDLE stop){
    DWORD count=0,after=0;
    FILETIME first{},last{};
    auto info=[&](DWORD& total,FILETIME& stamp){
        return RegQueryInfoKeyW(root,nullptr,nullptr,nullptr,&total,nullptr,nullptr,nullptr,
                               nullptr,nullptr,nullptr,&stamp)==ERROR_SUCCESS;
    };
    if(!info(count,first)||count>16384)return false;
    for(DWORD i=0;i<count;++i){
        if((i%32)==0&&WaitForSingleObject(stop,0)!=WAIT_TIMEOUT)return false;
        wchar_t child[256]{}; DWORD n=DWORD(std::size(child));
        if(RegEnumKeyExW(root,i,child,&n,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS)return false;
        if(!validKey(std::wstring_view(child,n)))continue;
        if(!rows.emplace(child,inspect(root,child,category,view)).second)return false;
    }
    return info(after,last)&&after==count&&CompareFileTime(&first,&last)==0;
}
class Watch {
    Key root;
    Changes changes;
    bool armed=false;
    const Category kind;
    const REGSAM view;
public:
    Handle event{CreateEventW(nullptr,FALSE,FALSE,nullptr)};
    explicit Watch(Category type):kind(type),view(kind==Category::App32?KEY_WOW64_32KEY:KEY_WOW64_64KEY){}
    ~Watch(){root.reset();}
    void signaled(){armed=false;}
    DWORD refresh(const Writer& log,HANDLE stop){
        const bool services=kind==Category::Service;
        if(!root.h){
            auto result=RegOpenKeyExW(HKEY_LOCAL_MACHINE,services?components:applications,0,
                KEY_QUERY_VALUE|KEY_ENUMERATE_SUB_KEYS|KEY_NOTIFY|view,&root.h);
            if(result!=ERROR_SUCCESS)return result;
        }
        // Re-arm before enumerating. The periodic refresh below must not
        // enqueue a second outstanding registration on an unchanged key.
        if(!armed){
            auto flags=REG_NOTIFY_CHANGE_NAME|(services?0:REG_NOTIFY_CHANGE_LAST_SET);
            auto result=RegNotifyChangeKeyValue(root.h,!services,flags,event.h,TRUE);
            if(result!=ERROR_SUCCESS){root.reset();return result;}
            armed=true;
        }
        Rows next;
        if(!baseline(root.h,kind,view,next,stop))return ERROR_RETRY;
        if(!changes.update(std::move(next),[&](const Change& c){
            return WaitForSingleObject(stop,0)==WAIT_TIMEOUT&&log.write(c);
        }))return ERROR_WRITE_FAULT;
        return ERROR_SUCCESS;
    }
};
HANDLE stopping{};
SERVICE_STATUS_HANDLE registration{};
SRWLOCK serviceLock=SRWLOCK_INIT;
SERVICE_STATUS state{SERVICE_WIN32_OWN_PROCESS,SERVICE_START_PENDING,0,NO_ERROR,0,1,10000};
void publish(DWORD phase,DWORD error=NO_ERROR){
    AcquireSRWLockExclusive(&serviceLock);
    if(state.dwCurrentState!=SERVICE_STOPPED&&(state.dwCurrentState!=SERVICE_STOP_PENDING||phase==SERVICE_STOPPED)){
        state.dwCurrentState=phase;
        state.dwControlsAccepted=phase==SERVICE_RUNNING?SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN:0;
        state.dwWin32ExitCode=error;
        bool pending=phase==SERVICE_START_PENDING||phase==SERVICE_STOP_PENDING;
        state.dwWaitHint=pending?10000:0;
        state.dwCheckPoint=pending?1:0;
        SetServiceStatus(registration,&state);
    }
    ReleaseSRWLockExclusive(&serviceLock);
}
DWORD WINAPI control(DWORD code,DWORD,LPVOID,LPVOID){
    if(code==SERVICE_CONTROL_INTERROGATE)return NO_ERROR;
    if(code!=SERVICE_CONTROL_STOP&&code!=SERVICE_CONTROL_SHUTDOWN)return ERROR_CALL_NOT_IMPLEMENTED;
    publish(SERVICE_STOP_PENDING);
    SetEvent(stopping);
    return NO_ERROR;
}
DWORD run(){
    if(!localAccount())return ERROR_ACCESS_DENIED;
    Writer log;
    if(!log.h)return GetLastError();
    Watch apps64(Category::App64),apps32(Category::App32),services(Category::Service);
    std::array<Watch*,3> tracks{&apps64,&apps32,&services};
    HANDLE events[]={stopping,apps64.event.h,apps32.event.h,services.event.h};
    for(auto handle:events)if(!handle)return ERROR_NOT_ENOUGH_MEMORY;
    publish(SERVICE_RUNNING);
    // Wait up to a minute for the next consistency scan. A short fixed
    // coalescing window lets an installer finish writing its registration.
    std::array<ULONGLONG,3> due{};
    for(;;){
        for(size_t i=0;i<tracks.size();++i){
            if(WaitForSingleObject(stopping,0)!=WAIT_TIMEOUT)return NO_ERROR;
            if(due[i]>GetTickCount64())continue;
            auto rc=tracks[i]->refresh(log,stopping);
            if(WaitForSingleObject(stopping,0)!=WAIT_TIMEOUT)return NO_ERROR;
            if(rc==ERROR_WRITE_FAULT)return rc;
            if(rc!=ERROR_SUCCESS&&rc!=ERROR_RETRY&&rc!=ERROR_KEY_DELETED&&rc!=ERROR_FILE_NOT_FOUND)return rc;
            due[i]=GetTickCount64()+(rc==ERROR_SUCCESS?60000:3000);
        }
        const auto wake=*std::min_element(due.begin(),due.end()),now=GetTickCount64();
        const auto wait=WaitForMultipleObjects(DWORD(std::size(events)),events,FALSE,DWORD(wake>now?wake-now:0));
        if(wait==WAIT_TIMEOUT)continue;
        if(wait==WAIT_OBJECT_0)return NO_ERROR;
        if(wait==WAIT_FAILED)return GetLastError();
        const DWORD i=wait-WAIT_OBJECT_0-1;
        if(i>=tracks.size())return ERROR_INVALID_HANDLE;
        tracks[i]->signaled();
        due[i]=std::min(due[i],GetTickCount64()+750);
    }
}
void WINAPI start(DWORD,LPWSTR*){
    registration=RegisterServiceCtrlHandlerExW(name,control,nullptr);
    if(!registration)return;
    publish(SERVICE_START_PENDING);
    DWORD code{};
    try{code=run();}
    catch(...){code=ERROR_UNHANDLED_EXCEPTION;}
    publish(SERVICE_STOPPED,code);
}
int dispatch(){
    Handle stop(CreateEventW(nullptr,TRUE,FALSE,nullptr));
    if(!stop.h)return int(GetLastError());
    stopping=stop.h;
    wchar_t label[]=L"UninstallToolMonitor";
    SERVICE_TABLE_ENTRYW table[]={{label,start},{nullptr,nullptr}};
    if(StartServiceCtrlDispatcherW(table))return 0;
    auto code=GetLastError();
    if(code==ERROR_FAILED_SERVICE_CONTROLLER_CONNECT)
        std::fputs("Install the optional uninstall-tool service MSI. This executable runs under Windows Service Control Manager.\n",stderr);
    return int(code);
}
} // namespace
} // namespace purge::service

#ifndef UNINSTALL_TOOL_SERVICE_TEST
int wmain(){return purge::service::dispatch();}
#endif
