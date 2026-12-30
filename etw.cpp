#include "event_records.hpp"
#include <evntcons.h>
#include <tdh.h>
#include <objbase.h>
#include <shlobj.h>
#include <sddl.h>
#include <array>
#include <mutex>
#include <thread>
#pragma comment(lib,"tdh.lib")
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"shell32.lib")

namespace purge::watch {
namespace {
// MOF providers documented by Microsoft for Process, FileIo and Registry_TypeGroup1.
constexpr GUID FileEvents{0x90cbdc39,0x4a3e,0x11d1,{0x84,0xf4,0,0,0xf8,0x04,0x64,0xe3}};
constexpr GUID ProcessEvents{0x3d6fa8d0,0xfe05,0x11d0,{0x9d,0xda,0,0xc0,0x4f,0xd7,0xba,0x7c}};
constexpr GUID RegistryEvents{0xae53722e,0xc863,0x11d2,{0x86,0x59,0,0xc0,0x4f,0xa3,0x21,0xa1}};
constexpr TRACEHANDLE invalid=static_cast<TRACEHANDLE>(-1);

struct OwnedHandle {
    HANDLE h=INVALID_HANDLE_VALUE;
    OwnedHandle()=default;
    OwnedHandle(const OwnedHandle&)=delete;
    OwnedHandle& operator=(const OwnedHandle&)=delete;
    ~OwnedHandle(){if (h && h!=INVALID_HANDLE_VALUE) CloseHandle(h);}
};

records::Paths localPaths(){
    records::Paths paths;
    for (wchar_t l=L'A';l<=L'Z';l++) {
        Str d{l,L':'}; wchar_t dev[1024]{};
        if (GetDriveTypeW((d+L"\\").c_str())==DRIVE_FIXED && QueryDosDeviceW(d.c_str(),dev,1024) &&
            records::starts(dev,L"\\Device\\HarddiskVolume"))
            paths.drives.emplace_back(Str(dev)+L"\\",d+L"\\");
    }
    OwnedHandle token;
    if (OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h)) {
        alignas(TOKEN_USER) BYTE buf[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE]{};
        DWORD size=0;
        LPWSTR sid=nullptr;
        if (GetTokenInformation(token.h,TokenUser,buf,sizeof buf,&size) &&
            ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid,&sid)) {
            auto release=[](wchar_t* text){ LocalFree(text); };
            std::unique_ptr<wchar_t,decltype(release)> holder(sid,release);
            paths.userPrefix=Str(L"\\REGISTRY\\USER\\")+sid+L"\\SOFTWARE\\";
        }
    }
    return paths;
}
bool field(EVENT_RECORD* event,const wchar_t* key,void* out,ULONG maxBytes,ULONG* actual=nullptr) {
    PROPERTY_DATA_DESCRIPTOR prop{};
    prop.PropertyName=reinterpret_cast<ULONGLONG>(key);
    prop.ArrayIndex=ULONG_MAX;
    ULONG n=0;
    if (TdhGetPropertySize(event,0,nullptr,1,&prop,&n)!=ERROR_SUCCESS || !n || n>maxBytes) return false;
    if (!actual && n!=maxBytes && !(maxBytes==8 && n==4)) return false;
    if (TdhGetProperty(event,0,nullptr,1,&prop,n,reinterpret_cast<PBYTE>(out))!=ERROR_SUCCESS) return false;
    if (actual) *actual=n;
    return true;
}
bool text(EVENT_RECORD* event,const wchar_t* key,Str& value) {
    wchar_t buf[2049]{};
    ULONG length=0;
    if (!field(event,key,buf,sizeof buf,&length) || length%2) return false;
    auto n=length/sizeof(wchar_t);
    if (n && !buf[n-1]) --n;
    if (n>2048 || wmemchr(buf,0,n)) return false;
    value.assign(buf,n);
    return true;
}
}

struct InstallEvents::State {
    std::mutex lock;
    std::map<Str,records::Family> sessions;
    records::Paths paths=localPaths();
    struct Buffer { EVENT_TRACE_PROPERTIES props{}; wchar_t logger[128]{}; wchar_t logfile[1024]{}; } buf;
    TRACEHANDLE trace{},consumer=invalid;
    Str name;
    std::thread worker;
    uint64_t queried=0,lost=0,reported=0;
    std::atomic<bool> failed=false;

    static void WINAPI dispatch(EVENT_RECORD* e) noexcept {
        if (!e || !e->UserContext) return;
        auto state=static_cast<State*>(e->UserContext);
        try {state->onEvent(e);} catch (...) { state->failed=true; }
    }
    void process(EVENT_RECORD* e,uint64_t time) {
        DWORD pid=0,parent=0;
        bool launch=e->EventHeader.EventDescriptor.Opcode==EVENT_TRACE_TYPE_START;
        if (!field(e,L"ProcessId",&pid,sizeof pid) || !pid ||
            (launch && !field(e,L"ParentId",&parent,sizeof parent))) {
            for (auto& [_,s]:sessions) records::loss(s.dropped);
            return;
        }
        for (auto& [_,s]:sessions) {
            auto current=s.processes.find(pid);
            if (current!=s.processes.end() && current->second>time) continue;
            if (!launch) {
                s.retire(pid);
                continue;
            }
            if (!s.accepts(parent,time) || parent==pid || pid<=4) continue;
            if (s.processes.size()<256) s.processes.try_emplace(pid,time);
            else records::loss(s.dropped);
        }
    }
    void onEvent(EVENT_RECORD* e) {
        auto& h=e->EventHeader;
        const auto type=h.EventDescriptor.Opcode;
        const bool proc=IsEqualGUID(h.ProviderId,ProcessEvents);
        const bool reg=IsEqualGUID(h.ProviderId,RegistryEvents);
        if (proc) {
            if (type!=EVENT_TRACE_TYPE_START && type!=EVENT_TRACE_TYPE_END) return;
        } else if (reg) {
            if (type!=EVENT_TRACE_TYPE_REGCREATE && type!=EVENT_TRACE_TYPE_REGOPEN &&
                type!=EVENT_TRACE_TYPE_REGDELETE && type!=EVENT_TRACE_TYPE_REGSETVALUE &&
                type!=EVENT_TRACE_TYPE_REGDELETEVALUE && type!=EVENT_TRACE_TYPE_REGKCBCREATE &&
                type!=EVENT_TRACE_TYPE_REGKCBDELETE && type!=27) return;
        } else if (!IsEqualGUID(h.ProviderId,FileEvents) || (type!=records::OpenFileObject &&
            type!=records::CloseFileObject && type!=records::WriteFileObject &&
            type!=records::DeleteFileObject && type!=records::RenameFileObject)) return;
        if (h.TimeStamp.QuadPart<=0) return;
        const auto time=static_cast<uint64_t>(h.TimeStamp.QuadPart);
        std::lock_guard guard(lock);
        if (sessions.empty()) return;
        if (proc) {process(e,time);return;}
        for (auto& [_,s]:sessions) {
            if (!s.accepts(h.ProcessId,time)) continue;
            uint64_t object=0;
            Str path;
            if (reg) {
                // Classic registry records carry only names, handles and operation status.
                // Never request argument buffers, value bytes or an unrelated user's hive.
                if (!field(e,L"KeyHandle",&object,sizeof object)) {records::loss(s.dropped);continue;}
                if (type!=EVENT_TRACE_TYPE_REGKCBDELETE && type!=27) {
                    uint64_t status=0;
                    if (!field(e,L"Status",&status,sizeof status) || !text(e,L"KeyName",path)) {
                        records::loss(s.dropped);continue;
                    }
                    if (static_cast<LONG>(status)<0) continue;
                }
                s.registry(h.ProcessId,type,object,path,paths);
            } else {
                if (!field(e,L"FileObject",&object,sizeof object)) {records::loss(s.dropped);continue;}
                if (type==records::OpenFileObject && !text(e,L"OpenPath",path)) {
                    s.files.erase({h.ProcessId,object});records::loss(s.dropped);continue;
                }
                s.file(h.ProcessId,type,object,path,paths);
            }
        }
    }
    // Query ETW outside the callback lock. The provider exposes aggregate
    // losses for the session, not the PID, so all overlapping installs get
    // a conservative gap indication. This never implies full coverage.
    void poll(bool final) {
        auto tick=GetTickCount64();
        if (!final && queried && tick-queried<1000) return;
        queried=tick;
        Buffer state{};
        state.props.Wnode.BufferSize=sizeof state;
        state.props.LoggerNameOffset=offsetof(Buffer,logger);
        state.props.LogFileNameOffset=offsetof(Buffer,logfile);
        const auto code=ControlTraceW(trace,nullptr,&state.props,
            final ? EVENT_TRACE_CONTROL_FLUSH : EVENT_TRACE_CONTROL_QUERY);
        if (code==ERROR_SUCCESS) {
            uint64_t n=uint64_t(state.props.EventsLost)+state.props.RealTimeBuffersLost;
            if (n>reported) {records::loss(lost,n-reported);reported=n;}
        } else records::loss(lost);
        if (failed.exchange(false)) records::loss(lost);
    }
};

InstallEvents::InstallEvents():p(std::make_unique<State>()){}
InstallEvents::~InstallEvents(){stop();}
bool InstallEvents::start(){
    if (p->trace) return true;
    if (!IsUserAnAdmin()) return false;
    p->buf={};
    p->lost=p->reported=p->queried=0;
    p->failed=false;
    auto& b=p->buf.props;
    b.Wnode.BufferSize=sizeof(State::Buffer);b.Wnode.Flags=WNODE_FLAG_TRACED_GUID;
    if (FAILED(CoCreateGuid(&b.Wnode.Guid))) return false;
    b.Wnode.ClientContext=1;
    b.LogFileMode=EVENT_TRACE_REAL_TIME_MODE|EVENT_TRACE_SYSTEM_LOGGER_MODE;
    b.BufferSize=64;b.MinimumBuffers=8;b.MaximumBuffers=64;b.FlushTimer=1;
    b.LoggerNameOffset=offsetof(State::Buffer,logger);
    b.EnableFlags=EVENT_TRACE_FLAG_FILE_IO_INIT|EVENT_TRACE_FLAG_FILE_IO|
        EVENT_TRACE_FLAG_PROCESS|EVENT_TRACE_FLAG_REGISTRY;
    p->name=L"uninstall-tool.Install."+std::to_wstring(GetCurrentProcessId())+L"."+std::to_wstring(GetTickCount64());
    TRACEHANDLE started{};
    if (StartTraceW(&started,p->name.c_str(),&b)!=ERROR_SUCCESS) return false;
    p->trace=started;
    EVENT_TRACE_LOGFILEW file{};
    file.LoggerName=p->name.data();
    file.ProcessTraceMode=PROCESS_TRACE_MODE_REAL_TIME|PROCESS_TRACE_MODE_EVENT_RECORD;
    file.Context=p.get();file.EventRecordCallback=&State::dispatch;
    p->consumer=OpenTraceW(&file);
    if (p->consumer==invalid) {stop();return false;}
    try {
        p->worker=std::thread([state=p.get(),handle=p->consumer]() mutable {
            if (ProcessTrace(&handle,1,nullptr,nullptr)!=ERROR_SUCCESS) state->failed=true;
        });
    } catch (...) {stop();return false;}
    return true;
}
void InstallEvents::stop(){
    if (p->trace) {
        ControlTraceW(p->trace,nullptr,&p->buf.props,EVENT_TRACE_CONTROL_STOP);
        if (p->consumer!=invalid) CloseTrace(p->consumer);
        if (p->worker.joinable()) p->worker.join();
        p->consumer=invalid;p->trace=0;
    }
    std::lock_guard guard(p->lock);
    p->sessions.clear();
}
void InstallEvents::bind(const Str& id,DWORD pid,uint64_t birth) {
    if (pid<=4 || !birth || !p->trace) return;
    std::lock_guard guard(p->lock);
    auto& s=p->sessions[id];
    s.priorLoss=p->lost;
    s.processes[pid]=birth;
}
void InstallEvents::sync(const Str& id,const std::map<DWORD,uint64_t>& family) {
    if (!p->trace) return;
    std::lock_guard guard(p->lock);
    auto it=p->sessions.find(id);
    if (it==p->sessions.end()) return;
    auto& s=it->second;
    for (auto [pid,birth]:family) if (pid>4 && birth) {
        auto prior=s.processes.find(pid);
        if (prior!=s.processes.end() && prior->second<birth) s.retire(pid);
        if (s.processes.contains(pid) || s.processes.size()<256) s.processes[pid]=birth;
        else records::loss(s.dropped);
    }
}
void InstallEvents::forget(const Str& id) {
    std::lock_guard guard(p->lock);p->sessions.erase(id);
}
std::vector<InstallEvent> InstallEvents::read(const Str& id,uint64_t& dropped,bool stop) {
    if (!p->trace) return {};
    p->poll(stop);
    std::lock_guard guard(p->lock);
    auto it=p->sessions.find(id);
    if (it==p->sessions.end()) return {};
    auto& s=it->second;
    records::loss(dropped,s.dropped);
    if (p->lost>s.priorLoss) records::loss(dropped,p->lost-s.priorLoss);
    s.priorLoss=p->lost;s.dropped=0;
    std::vector<InstallEvent> result;
    result.swap(s.pending);
    return result;
}

struct ChangeJournal::State {
    struct Volume {
        OwnedHandle handle;
        DWORDLONG journalId=0;
        USN cursor=0;
        Str drive;
        bool query(USN_JOURNAL_DATA_V0& meta) const {
            DWORD bytes=0;
            return DeviceIoControl(handle.h,FSCTL_QUERY_USN_JOURNAL,nullptr,0,&meta,sizeof meta,&bytes,nullptr) &&
                bytes>=sizeof meta && meta.FirstUsn>=0 && meta.NextUsn>=meta.FirstUsn;
        }
        bool open(Str letter) {
            drive=std::move(letter);
            Str root=drive+L"\\";
            wchar_t type[32]{};
            if (GetDriveTypeW(root.c_str())!=DRIVE_FIXED ||
                !GetVolumeInformationW(root.c_str(),nullptr,0,nullptr,nullptr,nullptr,type,32) ||
                _wcsicmp(type,L"NTFS")) return false;
            // Only observe an already enabled journal. No write access,
            // privilege adjustment, journal creation or policy changes.
            handle.h=CreateFileW((L"\\\\.\\"+drive).c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|
                FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,0,nullptr);
            USN_JOURNAL_DATA_V0 meta{};
            if (handle.h==INVALID_HANDLE_VALUE || !query(meta)) return false;
            cursor=meta.NextUsn;
            journalId=meta.UsnJournalID;
            return true;
        }
        Str parent(DWORDLONG number) const {
            FILE_ID_DESCRIPTOR id{};
            id.dwSize=sizeof id;
            id.Type=FileIdType;
            id.FileId.QuadPart=static_cast<LONGLONG>(number);
            OwnedHandle folder;
            folder.h=OpenFileById(handle.h,&id,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_DELETE|FILE_SHARE_WRITE,
                nullptr,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT);
            BY_HANDLE_FILE_INFORMATION attributes{};
            if (folder.h==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(folder.h,&attributes) ||
                !(attributes.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) ||
                (attributes.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE)) ||
                (uint64_t(attributes.nFileIndexHigh)<<32 | attributes.nFileIndexLow)!=number) return {};
            wchar_t buf[2053]{};
            DWORD n=GetFinalPathNameByHandleW(folder.h,buf,static_cast<DWORD>(std::size(buf)),
                VOLUME_NAME_DOS|FILE_NAME_NORMALIZED);
            if (n<7 || n>=std::size(buf) || !records::starts(buf,L"\\\\?\\"+drive+L"\\")) return {};
            return Str(buf+4,n-4);
        }
    };
    records::AppScope scope;
    std::vector<std::unique_ptr<Volume>> volumes;
    uint64_t last=0;
    uint64_t unavailable=0;
    bool collect(Volume& volume,std::set<Str>& output,uint64_t& dropped,bool stop,uint64_t deadline) {
        USN_JOURNAL_DATA_V0 live{};
        if (!volume.query(live) || volume.journalId!=live.UsnJournalID ||
            live.NextUsn<volume.cursor || live.FirstUsn>volume.cursor) {
            records::loss(dropped);
            return false;
        }
        if (volume.cursor==live.NextUsn) return true;
        READ_USN_JOURNAL_DATA_V1 args{};
        args.ReasonMask=records::changed;
        args.UsnJournalID=volume.journalId;
        args.MinMajorVersion=args.MaxMajorVersion=2;
        alignas(8) std::array<BYTE,65536> block;
        // This per-poll path cache is discarded immediately. An unrelated
        // directory's name never enters the returned list or the session.
        std::map<DWORDLONG,Str> directories;
        const auto maxDirectories=stop?1024u:192u;
        for (int n=0;n<(stop?16:4) && volume.cursor<live.NextUsn && GetTickCount64()<deadline;++n) {
            args.StartUsn=volume.cursor;
            DWORD size=0;
            if (!DeviceIoControl(volume.handle.h,FSCTL_READ_USN_JOURNAL,&args,sizeof args,
                block.data(),static_cast<DWORD>(block.size()),&size,nullptr) || size>block.size()) {
                records::loss(dropped);
                return false;
            }
            auto emit=[&](DWORDLONG id,const Str& leaf){
                if (GetTickCount64()>=deadline || output.size()>=4096) { records::loss(dropped);return; }
                auto it=directories.find(id);
                if (it==directories.end()) {
                    if (directories.size()>=maxDirectories) { records::loss(dropped);return; }
                    auto folder=volume.parent(id);
                    if (folder.empty()) records::loss(dropped);
                    it=directories.emplace(id,std::move(folder)).first;
                }
                if (it->second.empty()) return;
                auto file=it->second+L"\\"+leaf;
                if (scope.allowed(file)) output.insert(std::move(file));
            };
            if (!records::parse(std::span<const BYTE>(block.data(),size),volume.cursor,emit) ||
                volume.cursor<=args.StartUsn) {
                records::loss(dropped);
                return false;
            }
        }
        if (stop && volume.cursor<live.NextUsn) records::loss(dropped);
        return true;
    }
};

ChangeJournal::ChangeJournal()=default;
ChangeJournal::~ChangeJournal()=default;
ChangeJournal::ChangeJournal(ChangeJournal&&) noexcept=default;
ChangeJournal& ChangeJournal::operator=(ChangeJournal&&) noexcept=default;

bool ChangeJournal::begin(const std::vector<Str>& roots) {
    p.reset();
    if (roots.empty() || !IsUserAnAdmin()) return false;
    auto state=std::make_unique<State>();
    std::set<Str> drives;
    for (auto& root:roots) if (records::absolute(root)) {
        state->scope.roots.push_back(root);
        drives.insert(Str{static_cast<wchar_t>(towupper(root.front())),L':'});
    }
    for (auto& drive:drives) {
        auto volume=std::make_unique<State::Volume>();
        if (volume->open(drive)) state->volumes.push_back(std::move(volume));
        else ++state->unavailable;
    }
    if (state->volumes.empty()) return false;
    p=std::move(state);
    return true;
}
void ChangeJournal::allow(const Str& folder) {
    if (!p || !records::absolute(folder)) return;
    auto& dirs=p->scope.folders;
    if (dirs.size()<128 && std::find(dirs.begin(),dirs.end(),folder)==dirs.end() &&
        std::any_of(p->scope.roots.begin(),p->scope.roots.end(),[&](auto& root){
            return records::below(folder,root);
        })) dirs.push_back(folder);
}
void ChangeJournal::product(const Str& compactName) {
    if (!p || compactName.size()<3 || compactName.size()>255 || p->scope.products.size()>=128) return;
    if (records::compact(compactName)==compactName) p->scope.products.insert(compactName);
}
std::vector<Str> ChangeJournal::read(uint64_t& dropped,bool stop) {
    if (!p) return {};
    const auto now=GetTickCount64();
    if (!stop && p->last && now-p->last<1000) return {};
    if (p->scope.folders.empty() && p->scope.products.empty()) {
        if (stop) {records::loss(dropped);p.reset();}
        return {};
    }
    records::loss(dropped,p->unavailable);
    p->unavailable=0;
    p->last=now;
    std::set<Str> hints;
    auto deadline=now+(stop?300:40);
    std::erase_if(p->volumes,[&](auto& v){return !p->collect(*v,hints,dropped,stop,deadline);});
    if (stop || p->volumes.empty()) p.reset();
    return {hints.begin(),hints.end()};
}
} // namespace purge::watch
