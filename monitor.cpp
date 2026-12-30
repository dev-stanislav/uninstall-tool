#include "uninstall-tool.hpp"
#include "etw.hpp"
#include "rollback_vss.hpp"
#include "trace_history.hpp"
#include <bcrypt.h>
#include <wincrypt.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <algorithm>
#include <array>
#include <condition_variable>
#include <cwctype>
#include <fstream>
#include <sstream>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <utility>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace purge {
namespace watch {
constexpr size_t maxEntries = 20000;
constexpr size_t maxHistoryBytes = 32 * 1024 * 1024;
constexpr size_t maxLive = 8;
constexpr auto arp = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

struct Handle {
    HANDLE h;
    explicit Handle(HANDLE raw = nullptr) : h(raw) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    explicit operator bool() const { return h && h != INVALID_HANDLE_VALUE; }
    ~Handle() { if (*this) CloseHandle(h); }
};
struct RegistryKey {
    HKEY h = nullptr;
    ~RegistryKey() { if (h) RegCloseKey(h); }
};
static Str lower(Str v) {
    std::transform(v.begin(), v.end(), v.begin(), [](wchar_t c){return (wchar_t)towlower(c);});
    return v;
}
static uint64_t ticks(FILETIME ft) {
    return (uint64_t(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}
static uint64_t now() {
    FILETIME ft{};
    GetSystemTimePreciseAsFileTime(&ft);
    return ticks(ft);
}
static Str localTime() {
    SYSTEMTIME v{};
    GetLocalTime(&v);
    wchar_t buf[32];
    swprintf_s(buf, L"%04u-%02u-%02u %02u:%02u:%02u", v.wYear, v.wMonth, v.wDay, v.wHour, v.wMinute, v.wSecond);
    return buf;
}
static bool below(const Str& path, const Str& prefix) {
    return !prefix.empty() && path.starts_with(prefix) &&
        (path.size() == prefix.size() || path[prefix.size()] == L'\\');
}

struct TraceBlob {
    DATA_BLOB value{};
    ~TraceBlob() { if (value.pbData) { SecureZeroMemory(value.pbData,value.cbData); LocalFree(value.pbData); } }
};
static DATA_BLOB traceEntropy(Str& label) {
    return {static_cast<DWORD>(label.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(label.data())};
}
// Length-prefixed UTF-16. Only the magic is outside the current-user DPAPI envelope.
static bool store(const fs::path& dir, const Session& s) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) return false;
    const auto dest = dir / (s.id + L".trace");
    const auto tmp = dir / (s.id + L".writing");
    std::vector<BYTE> data;
    auto put = [&](uint32_t v){
        auto ptr = reinterpret_cast<const BYTE*>(&v);
        data.insert(data.end(), ptr, ptr + sizeof(v));
    };
    auto str = [&](const Str& v){
        if (v.size() > 32768 || data.size() + v.size()*sizeof(wchar_t) > maxHistoryBytes) return false;
        put(static_cast<uint32_t>(v.size()));
        auto ptr = reinterpret_cast<const BYTE*>(v.data());
        data.insert(data.end(), ptr, ptr + v.size()*sizeof(wchar_t));
        return true;
    };
    constexpr DWORD magic=0x33525450;
    put(static_cast<DWORD>(s.finishedAt));
    put(static_cast<DWORD>(s.finishedAt>>32));
    put(static_cast<DWORD>(s.dropped));
    put(static_cast<DWORD>(s.dropped>>32));
    if (!str(s.source)) return false;
    if (!str(s.id) || !str(s.name) || !str(s.exe) || !str(s.date)) return false;
    put(static_cast<uint32_t>(s.appIds.size()));
    for (const auto& id : s.appIds) if (!str(id)) return false;
    put(static_cast<uint32_t>(s.changes.size()));
    for (const auto& t : s.changes) {
        if (t.kind>Kind::Driver) return false; // restoration commands are never recorded as events
        put(static_cast<uint32_t>(t.kind) | (t.reg32 ? 0x100u:0u) | (t.created ? 0x200u:0u));
        if (!str(t.path) || !str(t.valueName) || !str(t.snapshot)) return false;
    }
    // PTR3 extension is optional when reading logs from builds before 1.3.
    put(static_cast<DWORD>(s.skipped));
    put(static_cast<DWORD>(s.skipped>>32));
    if (data.size() > maxHistoryBytes) return false;
    Str label=L"Purge.PTR3."+s.id;
    DATA_BLOB plaintext{static_cast<DWORD>(data.size()),data.data()},salt=traceEntropy(label);
    TraceBlob sealed;
    if (!CryptProtectData(&plaintext,L"uninstall-tool session",&salt,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&sealed.value) ||
        sealed.value.cbData+sizeof(magic)>maxHistoryBytes) return false;
    bool ok = false;
    {
        Handle out(CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!out) return false;
        DWORD written = 0;
        ok = WriteFile(out.h,&magic,sizeof(magic),&written,nullptr) && written==sizeof(magic) &&
            WriteFile(out.h,sealed.value.pbData,sealed.value.cbData,&written,nullptr) && written==sealed.value.cbData;
    }
    if (ok && MoveFileExW(tmp.c_str(), dest.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        if (s.finishedAt && !s.running) {
            // A missing or locked archive must not invalidate a saved rollback log.
            try {
                historydb::Database db;
                if (db.open(dir,true)) db.save(s,sealed.value.pbData,static_cast<int>(sealed.value.cbData));
            } catch (...) {}
        }
        return true;
    }
    DeleteFileW(tmp.c_str());
    return false;
}
static bool decode(const fs::path& path,DWORD magic,std::string contents, Session& s) {
    bool legacy=magic==0x31525450;
    bool current=magic==0x33525450;
    if(!legacy && !current && magic!=0x32525450)return false;
    if (!legacy) {
        Str label=(current?L"Purge.PTR3.":L"Purge.PTR2.")+path.stem().wstring();
        DATA_BLOB input{static_cast<DWORD>(contents.size()),reinterpret_cast<BYTE*>(contents.data())},salt=traceEntropy(label);
        TraceBlob plaintext;
        if (!CryptUnprotectData(&input,nullptr,&salt,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&plaintext.value) ||
            !plaintext.value.cbData || plaintext.value.cbData>maxHistoryBytes) return false;
        contents.assign(reinterpret_cast<const char*>(plaintext.value.pbData),plaintext.value.cbData);
    }
    std::istringstream f(std::move(contents),std::ios::binary|std::ios::in);
    auto get = [&](){ uint32_t u{}; f.read(reinterpret_cast<char*>(&u), 4); return u; };
    auto str = [&](Str& out){
        auto n = get();
        if (!f || n > 32768) return false;
        out.resize(n);
        f.read(reinterpret_cast<char*>(out.data()), n*sizeof(wchar_t));
        return f.good() && out.find(L'\0') == Str::npos;
    };
    s.partial = true; // includes recovery of a session interrupted before its last checkpoint
    s.trusted=!legacy;
    if (!legacy) {
        s.finishedAt=get();
        s.finishedAt|=uint64_t(get())<<32;
    }
    if (current) {
        s.dropped=get();
        s.dropped|=uint64_t(get())<<32;
        if(!str(s.source))return false;
        if(s.source!=L"scoped+driver"&&s.source!=L"scoped+etw+driver"){
            Str expected=L"scoped";
            for(auto label:{L"+etw",L"+usn",L"+vss"})if(s.source.find(label)!=Str::npos)expected+=label;
            if(s.source!=expected)return false;
        }
    }
    if (!str(s.id) || path.stem() != s.id || !str(s.name) ||
        !str(s.exe) || !str(s.date)) return false;
    auto count = get();
    if (count > 128) return false;
    for (uint32_t i=0;i<count;i++) if (!str(s.appIds.emplace_back())) return false;
    count = get();
    if (count > maxEntries) return false;
    for (uint32_t i=0;i<count;i++) {
        auto flags = get();
        Trace t;
        if (flags > (legacy?15u:0x3ffu) || !str(t.path) || t.path.empty() || !str(t.valueName)) return false;
        t.kind = static_cast<Kind>(flags & (legacy?3u:0xffu));
        if (t.kind>Kind::Driver) return false;
        t.reg32 = !!(flags & (legacy?4u:0x100u));
        t.created = !!(flags & (legacy?8u:0x200u));
        if (current && (!str(t.snapshot) || (!t.snapshot.empty() && (!t.created || t.snapshot.size()!=64 ||
            t.snapshot.find_first_not_of(L"0123456789abcdefABCDEF")!=Str::npos)))) return false;
        s.changes.push_back(std::move(t));
    }
    if(!f.good())return false;
    if(f.peek()==EOF)return true;
    if(!current)return false;
    s.skipped=get();
    s.skipped|=uint64_t(get())<<32;
    return f.good()&&f.peek()==EOF;
}
static bool load(const fs::path& path, Session& s) {
    std::ifstream disk(path,std::ios::binary|std::ios::ate);
    auto fileSize=disk.tellg();
    if(!disk || fileSize<=4 || fileSize>static_cast<std::streamoff>(maxHistoryBytes))return false;
    disk.seekg(0);
    DWORD magic{};
    if(!disk.read(reinterpret_cast<char*>(&magic),4))return false;
    std::string contents(static_cast<size_t>(fileSize)-4,'\0');
    if(!disk.read(contents.data(),contents.size()))return false;
    return decode(path,magic,std::move(contents),s);
}
static std::vector<Session> history(const fs::path& dir) {
    std::error_code ec;
    std::vector<fs::path> files;
    for (fs::directory_iterator it(dir, ec); !ec && it!=fs::directory_iterator{}; it.increment(ec)) {
        auto path = it->path();
        if (path.extension() == L".trace" && path.stem().wstring().find_first_not_of(L"0123456789-") == Str::npos)
            files.push_back(path);
    }
    std::sort(files.rbegin(), files.rend());
    std::vector<Session> list;
    uint64_t total = 0;
    for (const auto& file : files) {
        const auto flags = GetFileAttributesW(file.c_str());
        if (flags & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) continue;
        auto bytes = fs::file_size(file, ec);
        if (ec || bytes > maxHistoryBytes) continue;
        if (list.size() >= 256 || total + bytes > 2*maxHistoryBytes) break;
        Session s;
        if (load(file,s)) { list.push_back(std::move(s)); total += bytes; }
    }
    return list;
}

struct Process {
    DWORD id, parent;
    Str name;
};
using Processes = std::map<DWORD, Process>;
static Processes processes() {
    Processes out;
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (snap && Process32FirstW(snap.h, &entry)) {
        do {
            out.emplace(entry.th32ProcessID, Process{entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile});
        } while (Process32NextW(snap.h, &entry));
    }
    return out;
}
static uint64_t born(HANDLE h) {
    FILETIME a{},b{},c{},d{};
    return h && GetProcessTimes(h,&a,&b,&c,&d) ? ticks(a) : 0;
}
static uint64_t started(DWORD pid) {
    Handle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    return born(proc.h);
}
static Str image(DWORD pid) {
    Handle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    Str path(32768,L'\0');
    DWORD len = static_cast<DWORD>(path.size());
    if (!proc || !QueryFullProcessImageNameW(proc.h,0,path.data(),&len)) return {};
    path.resize(len);
    return path;
}
static bool installer(const Str& name) {
    const auto n=lower(name);
    if (!n.ends_with(L".exe") || n.find(L"unins")!=Str::npos ||
        n.find(L"trustedinstaller")!=Str::npos) return false;
    return n==L"msiexec.exe" || n.find(L"setup")!=Str::npos || n.find(L"install")!=Str::npos;
}

// Names and last-write stamps only. A missed or unreadable branch must never count as an empty baseline.
using Stamps = std::map<Str,uint64_t>;
struct Branch {
    Str base;
    bool wow;
    bool complete = false;
    Stamps stamps;
};
static std::vector<Branch> registry() {
    std::vector<Branch> result;
    for (HKEY hive : {HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE}) {
        for (bool wow : {false,true}) {
            if (hive==HKEY_CURRENT_USER && wow) continue; // shared HKCU\Software
            for (const auto* root : {L"Software",arp}) {
                auto& b=result.emplace_back();
                b.base=(hive==HKEY_CURRENT_USER ? Str(L"HKCU\\") : Str(L"HKLM\\"))+root;
                b.wow=wow;
                RegistryKey key;
                auto status = RegOpenKeyExW(hive,root,0,KEY_ENUMERATE_SUB_KEYS |
                    (wow ? KEY_WOW64_32KEY : KEY_WOW64_64KEY),&key.h);
                if (status == ERROR_FILE_NOT_FOUND) b.complete = true;
                if (status != ERROR_SUCCESS) continue;
                for (DWORD index=0;index<32768;index++) {
                    wchar_t name[256];
                    DWORD len=static_cast<DWORD>(std::size(name));
                    FILETIME stamp{};
                    status=RegEnumKeyExW(key.h,index,name,&len,nullptr,nullptr,nullptr,&stamp);
                    if (status!=ERROR_SUCCESS) { b.complete = status==ERROR_NO_MORE_ITEMS; break; }
                    b.stamps.emplace(Str(name,len),ticks(stamp));
                }
            }
        }
    }
    return result;
}

// Before installation the app ID often does not exist yet. Retain only the names
// and last-write times at the four registration boundaries, never value data.
// The index stays in memory. Only live app-owned differences enter the trace.
struct Registrations {
    std::vector<Branch> branches;
    Str inf;
    static std::shared_ptr<const Registrations> capture() {
        auto result=std::make_shared<Registrations>();
        auto collect=[&](HKEY root,const Str& sub,bool wow) {
            auto& b=result->branches.emplace_back();
            b.base=lower((root==HKEY_CURRENT_USER?Str(L"HKCU\\"):Str(L"HKLM\\"))+sub);
            b.wow=wow;
            RegistryKey key;
            auto rc=RegOpenKeyExW(root,sub.c_str(),0,KEY_ENUMERATE_SUB_KEYS|
                (wow?KEY_WOW64_32KEY:KEY_WOW64_64KEY),&key.h);
            if (rc==ERROR_FILE_NOT_FOUND) b.complete=true;
            if (rc!=ERROR_SUCCESS) return;
            for (DWORD i=0;i<65536;i++) {
                wchar_t name[256]; DWORD n=256;
                FILETIME ft{};
                rc=RegEnumKeyExW(key.h,i,name,&n,nullptr,nullptr,nullptr,&ft);
                if (rc!=ERROR_SUCCESS) { b.complete=rc==ERROR_NO_MORE_ITEMS; break; }
                b.stamps.emplace(lower(Str(name,n)),ticks(ft));
            }
        };
        collect(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Services",false);
        for (HKEY root:{HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE}) {
            collect(root,L"Software\\Classes",false);
            for (bool wow:{false,true}) collect(root,L"Software\\Classes\\CLSID",wow);
        }
        wchar_t windows[MAX_PATH]{};
        UINT n=GetWindowsDirectoryW(windows,MAX_PATH);
        if (n && n<MAX_PATH) {
            result->inf=lower(Str(windows,n)+L"\\INF");
            auto& b=result->branches.emplace_back();
            b.base=result->inf;
            b.wow=false;
            WIN32_FIND_DATAW d{};
            HANDLE files=FindFirstFileW((result->inf+L"\\oem*.inf").c_str(),&d);
            if (files==INVALID_HANDLE_VALUE) b.complete=GetLastError()==ERROR_FILE_NOT_FOUND;
            else {
                do {
                    b.stamps.emplace(lower(d.cFileName),ticks(d.ftLastWriteTime));
                } while (b.stamps.size()<65536 && FindNextFileW(files,&d));
                b.complete=GetLastError()==ERROR_NO_MORE_FILES;
                FindClose(files);
            }
        }
        return result;
    }
    static uint64_t stamp(const Str& path,bool wow) {
        RegistryKey key;
        FILETIME ft{};
        if (RegOpenKeyExW(path.starts_with(L"hkcu\\")?HKEY_CURRENT_USER:HKEY_LOCAL_MACHINE,
            path.c_str()+5,REG_OPTION_OPEN_LINK,KEY_QUERY_VALUE|(wow?KEY_WOW64_32KEY:KEY_WOW64_64KEY),
            &key.h)!=ERROR_SUCCESS) return 0;
        if (RegQueryInfoKeyW(key.h,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,
            nullptr,nullptr,&ft)!=ERROR_SUCCESS) return 0;
        return ticks(ft);
    }
    void append(Session& session,const std::vector<App>& apps,uint64_t birth) const {
        std::vector<App> selected;
        for (const auto& a:apps)
            if (!a.protectedItem && std::find(session.appIds.begin(),session.appIds.end(),a.id)!=session.appIds.end())
                selected.push_back(a);
        if (selected.empty()) return;
        for (const auto& candidate:registeredComponents(selected,apps)) {
            if (session.changes.size()>=maxEntries) break;
            Trace t=candidate.target;
            auto path=lower(t.path);
            auto slash=path.rfind(L'\\');
            Str base,leaf;
            if (t.kind==Kind::Key && slash!=Str::npos) {
                base=path.substr(0,slash);
                leaf=path.substr(slash+1);
            } else if ((t.kind==Kind::Service || t.kind==Kind::Driver) && slash==Str::npos) {
                base=t.kind==Kind::Driver && path.starts_with(L"oem") && path.ends_with(L".inf")
                    ? inf : Str(L"hklm\\system\\currentcontrolset\\services");
                leaf=path;
            } else continue;
            if (base.empty() || leaf.empty() || leaf.find_first_of(L"/:*?\"<>|")!=Str::npos) continue;
            auto b=std::find_if(branches.begin(),branches.end(),[&](const auto& branch){
                return branch.complete && branch.base==base && branch.wow==t.reg32;
            });
            if (b==branches.end()) continue;
            auto previous=b->stamps.find(leaf);
            uint64_t changed=0;
            if (base==inf) {
                WIN32_FILE_ATTRIBUTE_DATA d{};
                if (!GetFileAttributesExW((inf+L"\\"+leaf).c_str(),GetFileExInfoStandard,&d)) continue;
                changed=std::max(ticks(d.ftCreationTime),ticks(d.ftLastWriteTime));
            } else {
                const auto key=base+L"\\"+leaf;
                changed=stamp(key,t.reg32);
                if (!changed) continue;
                // Default command/server changes may leave the registration's own stamp untouched.
                if (t.kind==Kind::Key && base.ends_with(L"\\clsid")) {
                    changed=std::max(changed,stamp(key+L"\\InprocServer32",t.reg32));
                    changed=std::max(changed,stamp(key+L"\\LocalServer32",t.reg32));
                } else if (t.kind==Kind::Key)
                    changed=std::max(changed,stamp(key+L"\\shell\\open\\command",t.reg32));
            }
            if (changed<birth || (previous!=b->stamps.end() && changed==previous->second)) continue;
            t.created=previous==b->stamps.end();
            session.changes.push_back(std::move(t));
        }
    }
};

struct FolderWatch {
    Str root;
    Handle file, event;
    OVERLAPPED io{};
    alignas(DWORD) std::array<BYTE, 65536> buffer{};
    bool pending=false;
    explicit FolderWatch(const Str& dir) : root(dir),
        file(CreateFileW(dir.c_str(),FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OVERLAPPED,nullptr)),
        event(CreateEventW(nullptr,TRUE,FALSE,nullptr)) { arm(); }
    ~FolderWatch() {
        if (pending) {
            CancelIoEx(file.h,&io);
            DWORD transferred=0;
            GetOverlappedResult(file.h,&io,&transferred,TRUE);
        }
    }
    void arm() {
        if (!file || !event || pending) return;
        ResetEvent(event.h);
        io = {};
        io.hEvent = event.h;
        pending=!!ReadDirectoryChangesW(file.h,buffer.data(),static_cast<DWORD>(buffer.size()),TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME|FILE_NOTIFY_CHANGE_DIR_NAME|FILE_NOTIFY_CHANGE_LAST_WRITE,
            nullptr,&io,nullptr);
    }
    template<class Fn> bool drain(Fn fn) {
        if (!pending || WaitForSingleObject(event.h,0)!=WAIT_OBJECT_0) return true;
        DWORD size=0;
        pending=false;
        constexpr size_t header=offsetof(FILE_NOTIFY_INFORMATION,FileName);
        // A zero-byte completion indicates a lost batch. Windows does not
        // supply its length, so count one known gap as a conservative minimum.
        bool complete=GetOverlappedResult(file.h,&io,&size,FALSE) && size>=header && size<=buffer.size();
        if (complete) {
            size_t offset=0;
            while (offset+header<=size) {
                auto* info=reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(buffer.data()+offset);
                if (info->FileNameLength%2 || info->FileNameLength>size-offset-header) { complete=false; break; }
                Str relative(info->FileName,info->FileNameLength/sizeof(wchar_t));
                if (!relative.empty() && relative.find(L':')==Str::npos && !relative.starts_with(L"\\"))
                    fn(root+L"\\"+relative,info->Action);
                if (!info->NextEntryOffset) break;
                if (info->NextEntryOffset<header+info->FileNameLength || info->NextEntryOffset%4 ||
                    info->NextEntryOffset>size-offset-header) { complete=false; break; }
                offset+=info->NextEntryOffset;
            }
        }
        arm();
        return complete && pending;
    }
};
static std::vector<Str> roots() {
    std::vector<Str> result;
    for (const auto* id : {&FOLDERID_ProgramFiles,&FOLDERID_ProgramFilesX86,&FOLDERID_LocalAppData,
                           &FOLDERID_RoamingAppData,&FOLDERID_ProgramData}) {
        PWSTR ptr=nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(*id,KF_FLAG_DONT_VERIFY,nullptr,&ptr))) {
            Str dir(ptr);
            CoTaskMemFree(ptr);
            if (dir.size()>3 && dir[1]==L':' && GetDriveTypeW(dir.substr(0,3).c_str())==DRIVE_FIXED)
                result.push_back(std::move(dir));
        }
    }
    return result;
}

static Str compact(const Str& s) {
    Str out;
    for (wchar_t c : s) if (iswalnum(c) || c>=128) out.push_back((wchar_t)towlower(c));
    return out;
}
static bool product(const Str& n) {
    static const std::set<Str> general{L"microsoft",L"windows",L"temp",L"packages",L"programs",
        L"programfiles",L"commonfiles",L"system",L"software",L"install",L"installer",L"setup",
        L"update",L"updater",L"msiexec",L"cache",L"logs",L"data",L"purge",L"download",L"downloads",
        L"uninstalltool",L"uninstalltoolportable",L"uninstalltoolmonitor",L"uninstalltoolcli"};
    return n.size()>=3 && !general.contains(n);
}
static Str productHint(const Str& exe) {
    Str stem=compact(fs::path(exe).stem().wstring());
    if (!product(stem)) return {};
    for (const auto* token : {L"installer",L"install",L"setup"}) {
        auto pos=stem.find(token);
        if (pos==0) stem.erase(0,wcslen(token));
        else if (pos!=Str::npos) stem.resize(pos);
    }
    return product(stem) ? stem : Str{};
}
struct ObservedFile {
    Str path;
    bool created;
};

// A follow-up run is deliberately narrower than an initial installation. The
// installer can live in Downloads, but attribution stays inside the previously
// registered directory and the exact existing uninstall registration.
struct Scope {
    Str id, folder, key;
    bool wow=false;
    BY_HANDLE_FILE_INFORMATION identity{};

    bool readIdentity(BY_HANDLE_FILE_INFORMATION& info) const {
        if (folder.size()<5 || folder.size()>32760 || folder[1]!=L':' || folder[2]!=L'\\' ||
            folder.find_first_of(L":/*?\"<>|",2)!=Str::npos) return false;
        for (size_t pos=3;;) {
            pos=folder.find(L'\\',pos);
            auto path=folder.substr(0,pos);
            if (path.back()==L'.' || path.back()==L' ') return false;
            auto attr=GetFileAttributesW(path.c_str());
            if (attr==INVALID_FILE_ATTRIBUTES || !(attr&FILE_ATTRIBUTE_DIRECTORY) ||
                (attr&FILE_ATTRIBUTE_REPARSE_POINT)) return false;
            if (pos==Str::npos) break;
            ++pos;
        }
        Handle h(CreateFileW(folder.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if (!h || !GetFileInformationByHandle(h.h,&info) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
        Str final(32768,0);
        DWORD len=GetFinalPathNameByHandleW(h.h,final.data(),static_cast<DWORD>(final.size()),FILE_NAME_NORMALIZED);
        if (!len || len>=final.size()) return false;
        final.resize(len);
        return final.starts_with(L"\\\\?\\") && lower(final.substr(4))==folder;
    }
    bool unchanged() const {
        BY_HANDLE_FILE_INFORMATION check{};
        return readIdentity(check) && check.dwVolumeSerialNumber==identity.dwVolumeSerialNumber &&
            check.nFileIndexLow==identity.nFileIndexLow && check.nFileIndexHigh==identity.nFileIndexHigh;
    }
    Result bind(const App& chosen,const std::vector<Str>& roots) {
        auto apps=inventory(false);
        auto live=std::find_if(apps.begin(),apps.end(),[&](const auto& a){
            return !a.id.empty() && a.id==chosen.id && a.name==chosen.name && a.publisher==chosen.publisher &&
                a.version==chosen.version && a.regKey==chosen.regKey && a.reg32==chosen.reg32 &&
                a.folder==chosen.folder && !a.protectedItem && a.group!=Group::System;
        });
        if (live==apps.end()) return {false,L"Registration changed or unavailable. Refresh the application list.",ERROR_NOT_FOUND};
        folder=lower(live->folder);
        bool allowed=false;
        for (auto& dir:roots) {
            if (folder.size()<=dir.size()+1 || !below(folder,lower(dir))) continue;
            auto relative=folder.substr(dir.size()+1);
            if (relative.starts_with(L"programs\\")) relative.erase(0,9);
            auto name=compact(relative.substr(0,relative.find(L'\\')));
            if (!product(name) || name==L"common" || name==L"shared" || name==L"packagecache" ||
                name==L"apps" || name==L"users" || name==L"system32" || name==L"appdata") continue;
            allowed=true;
            break;
        }
        if (!allowed || !readIdentity(identity)) return {false,L"An existing, local, app-specific installation folder is required.",ERROR_INVALID_NAME};
        for (const auto& a:apps) {
            if (a.id==chosen.id || a.folder.empty()) continue;
            if (below(lower(a.folder),folder))
                return {false,L"Another application uses the same installation directory.",ERROR_SHARING_VIOLATION};
        }
        id=live->id;
        key=live->regKey;
        wow=live->reg32;
        return {true,L"Registration verified."};
    }
};
#include "monitor_rollback.hpp"
struct Active {
    Session session;
    std::vector<Branch> baseline;
    uint64_t start=0, lastSeen=0, lastCheck=0;
    Str hint;
    std::map<DWORD,uint64_t> family;
    std::map<Str,ObservedFile> pending;
    Scope scope;
    undo::Snapshot images;
    std::shared_ptr<const Registrations> registrationsBefore;
    ChangeJournal journal;
    std::set<DWORD> validatedPids;
    std::map<Str,Trace> registryEvidence;
    uint64_t lastDropped=0;
    std::set<Str> children;
    bool overlap=false;
    Active(const Str& exe, DWORD pid, uint64_t birth, std::vector<Branch> before, Scope attached)
        : baseline(std::move(before)), start(birth),lastSeen(GetTickCount64()),hint(productHint(exe)),
          scope(std::move(attached)) {
        session.id=std::to_wstring(now())+L"-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(pid);
        session.name=fs::path(exe).filename().wstring();
        session.exe=exe;
        session.date=localTime();
        session.running=session.partial=true;
        session.trusted=true;
        if (!scope.id.empty()) session.appIds.push_back(scope.id);
        family[pid]=birth;
        validatedPids.insert(pid);
    }

    // Keep only living descendants of the initial process. A recycled PID is not a descendant.
    void advance(const Processes& list,const std::vector<Str>& watched) {
        for (auto it=family.begin();it!=family.end();) {
            if (list.contains(it->first)) {
                auto time=started(it->first);
                if (time && time!=it->second) { it=family.erase(it); continue; }
            }
            ++it;
        }
        for (size_t level=0;level<16 && family.size()<256;level++) {
            bool added=false;
            for (auto& [pid,proc] : list) {
                auto parent=family.find(proc.parent);
                if (parent==family.end() || family.contains(pid)) continue;
                const auto time=started(pid);
                if (time>=parent->second && time!=0 && family.size()<256) {
                    family.emplace(pid,time);
                    if (validatedPids.size()<4096) validatedPids.insert(pid);
                    if (scope.id.empty() && installer(proc.name) && children.size()<4) {
                        auto child=productHint(proc.name);
                        if (!child.empty() && child!=hint && children.insert(child).second)
                        {images.prepare(child,scope,watched,time);journal.product(child);}
                    }
                    added=true;
                }
            }
            if (!added) break;
        }
        if (!list.empty()) std::erase_if(family,[&](const auto& p){return !list.contains(p.first);});
        if (!family.empty()) lastSeen=GetTickCount64();
    }
    void dropped() {
        if (session.dropped!=UINT64_MAX) ++session.dropped;
    }
    void file(const Str& path, DWORD action) {
        auto lc=lower(path);
        if (!scope.id.empty() && !below(lc,scope.folder)) return;
        auto it=pending.find(lc);
        if (action==FILE_ACTION_REMOVED || action==FILE_ACTION_RENAMED_OLD_NAME) {
            images.removed(path);
            if (it!=pending.end()) pending.erase(it);
        } else if (it==pending.end() && pending.size()<maxEntries && lc.size()<2048) {
            pending.emplace(std::move(lc),ObservedFile{path,action==FILE_ACTION_ADDED});
        } else if (it==pending.end()) {
            dropped();
        }
    }
    void pollEvents(InstallEvents& events,const std::vector<Str>& watched,bool stop) {
        for(auto& path:journal.read(session.dropped,stop))
            if(undo::validFile(path,watched))file(path,FILE_ACTION_MODIFIED);
        for(auto& event:events.read(session.id,session.dropped,stop)) {
            // Corroborate process identity, application scope and current state.
            if (!validatedPids.contains(event.pid)) { dropped(); continue; }
            auto& t=event.target;
            if (t.kind==Kind::File || t.kind==Kind::Folder) {
                if (!undo::validFile(t.path,watched)) continue;
                file(t.path,event.removed?FILE_ACTION_REMOVED:t.created?FILE_ACTION_ADDED:FILE_ACTION_MODIFIED);
                continue;
            }
            if ((t.kind!=Kind::Key&&t.kind!=Kind::Value)||t.path.size()<5||!undo::canReadValue(t.valueName)) continue;
            auto lc=lower(t.path);
            // The ordinary registration/component scanner handles the OS-specific subtrees.
            if (!undo::validKey(L"HKCU"+t.path.substr(4))) continue;
            if (!scope.id.empty() && lc!=lower(scope.key) && !images.completeValues.contains(lc) &&
                !images.completeChildren.contains(lc.substr(0,lc.rfind(L'\\')))) continue;
            auto key=Str(t.reg32?L"32":L"64")+(t.kind==Kind::Key?L"K":L"V")+lc+L"\n"+lower(t.valueName);
            if (event.removed) registryEvidence.erase(key);
            else if (registryEvidence.size()<maxEntries) registryEvidence.insert_or_assign(key,std::move(t));
            else dropped();
        }
    }
    void registryChanges(std::vector<Trace>& changes,const std::set<Str>& products) {
        if (registryEvidence.empty()) return;
        std::set<Str> keys;
        for (const auto& t:changes) if (t.kind==Kind::Key && t.created) keys.insert(lower(t.path));
        for (const auto& [_,record]:registryEvidence) {
            if (changes.size()>=maxEntries) {dropped();break;}
            auto lc=lower(record.path);
            const bool currentUser=lc.starts_with(L"hkcu\\software\\");
            if (!currentUser && !lc.starts_with(L"hklm\\software\\")) continue;
            const auto leaf=lc.substr(14,lc.find(L'\\',14)-14);
            if (!images.completeValues.contains(lc) && lc!=lower(scope.key) &&
                (!undo::appName(leaf) || !products.contains(compact(leaf)))) continue;
            if (std::any_of(keys.begin(),keys.end(),[&](auto& root){return below(lc,root);})) continue;
            RegistryKey key;
            if (currentUser) {
                if (!undo::openUserKey(record.path,0,key)) continue;
            } else if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,record.path.c_str()+5,REG_OPTION_OPEN_LINK,
                KEY_QUERY_VALUE|(record.reg32?KEY_WOW64_32KEY:KEY_WOW64_64KEY),&key.h)!=ERROR_SUCCESS) continue;
            FILETIME stamp{};
            if (RegQueryInfoKeyW(key.h,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,
                 nullptr,nullptr,&stamp)!=ERROR_SUCCESS || ticks(stamp)<start) continue;
            if (record.kind==Kind::Value && RegQueryValueExW(key.h,record.valueName.c_str(),
                nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS) continue;
            if (std::any_of(changes.begin(),changes.end(),[&](const Trace& old){
                return old.kind==record.kind && old.reg32==record.reg32 && lower(old.path)==lc &&
                    lower(old.valueName)==lower(record.valueName);
            })) continue;
            Trace t=record;
            t.created=currentUser && images.newRegistration(t);
            if (t.created && t.kind==Kind::Key) keys.insert(lc);
            changes.push_back(std::move(t));
        }
    }
    bool finish(const fs::path& dir,const std::vector<App>& apps) {
        session.running=false;
        session.finishedAt=now();
        if (registrationsBefore) registrationsBefore->append(session,apps,start);
        images.addedValues(session,start);
        bool saved=images.finish(dir,session,&apps);
        const auto deadline=GetTickCount64()+4000;
        for (auto& t:session.changes) if (t.created) {
            if (GetTickCount64()>=deadline) {session.partial=true;++session.skipped;continue;}
            try {t.snapshot=trackedSnapshot(t);}
            catch (...) {t.snapshot.clear();}
            if (t.snapshot.size()!=64) {t.snapshot.clear();session.partial=true;++session.skipped;}
        }
        return saved;
    }
    // Only attribute scoped changes. A file name match anywhere on disk is insufficient.
    bool reconcile(const std::vector<Branch>& current, const std::vector<App>& apps,
                   const std::vector<Str>& watched) {
        std::vector<Trace> changes;
        std::set<Str> products, scopedFolders;
        const bool attached=!scope.id.empty();
        if (attached) {
            if (scope.unchanged()) scopedFolders.insert(scope.folder);
        } else if (!overlap) {
            if (!hint.empty()) products.insert(hint);
            products.insert(children.begin(),children.end());
        }
        std::vector<Trace> software;
        struct Registration { const App* app; Trace entry; bool matched; };
        std::vector<Registration> registrations;
        for (size_t i=0;i<current.size() && i<baseline.size();++i) {
            const auto& branch=current[i];
            const auto& old=baseline[i];
            if (!old.complete || !branch.complete || old.base!=branch.base || old.wow!=branch.wow) continue;
            for (const auto& [key,time] : branch.stamps) {
                auto it=old.stamps.find(key);
                if (time<start || (it!=old.stamps.end() && it->second==time)) continue;
                Trace entry{Kind::Key,branch.base+L"\\"+key,{},branch.wow,it==old.stamps.end()};
                if (attached) {
                    if (scope.wow==entry.reg32 && lower(entry.path)==lower(scope.key)) {
                        entry.created=false;
                        changes.push_back(std::move(entry));
                    }
                    continue;
                }
                if (!branch.base.ends_with(arp)) {
                    software.push_back(std::move(entry));
                    continue;
                }
                auto found=std::find_if(apps.begin(),apps.end(),[&](const App& a){
                    return !a.protectedItem && a.reg32==branch.wow &&
                        CompareStringOrdinal(a.regKey.c_str(),-1,entry.path.c_str(),-1,TRUE)==CSTR_EQUAL;
                });
                if (found==apps.end()) continue;
                auto name=compact(found->name);
                auto leaf=compact(fs::path(found->folder).filename().wstring());
                bool matched=!hint.empty() && (name==hint || leaf==hint ||
                    (hint.size()>=5 && (name.starts_with(hint) || (product(name) && hint.starts_with(name)))));
                matched=matched || children.contains(name) || children.contains(leaf);
                registrations.push_back({&*found,std::move(entry),matched});
            }
        }
        auto oldIds=std::move(session.appIds);
        session.appIds.clear();
        if (attached) session.appIds.push_back(scope.id);
        for (const auto& registration : registrations) {
            const auto& a=*registration.app;
            auto folder=lower(a.folder);
            auto leaf=compact(fs::path(folder).filename().wstring());
            bool safeFolder=product(leaf) && folder.find(L"..")==Str::npos &&
                std::any_of(watched.begin(),watched.end(),[&](const Str& root){
                    return folder.size()>root.size() && below(folder,lower(root));
                });
            auto fileInside=pending.lower_bound(folder+L"\\");
            bool files=safeFolder && fileInside!=pending.end() && below(fileInside->first,folder);
            // A generic setup.exe is only linked on corroborating evidence from its installation path.
            // Some installers omit InstallLocation. Require a new file in an exact product directory.
            auto name=compact(a.name);
            if (!registration.matched) {
                if (overlap || registrations.size()!=1 || !registration.entry.created) continue;
                if (!files && product(name)) {
                    for (const auto& [path,ev] : pending) {
                        if (!ev.created) continue;
                        for (const auto& root : watched) {
                            if (path.size()<=root.size()+1 || !below(path,lower(root))) continue;
                            auto first=root.size()+1;
                            if (path.compare(first,9,L"programs\\")==0) first+=9;
                            const auto end=path.find(L'\\',first);
                            if (end!=Str::npos && compact(path.substr(first,end-first))==name) { files=true; break; }
                        }
                        if (files) break;
                    }
                }
                if (!files) continue;
            }
            if (session.appIds.size()>=128) break;
            session.appIds.push_back(a.id);
            changes.push_back(registration.entry);
            if (safeFolder) { scopedFolders.insert(folder); products.insert(leaf); }
            if (product(name)) products.insert(name);
        }
        for (const auto& t : software) {
            if (products.contains(compact(fs::path(t.path).filename().wstring()))) changes.push_back(t);
        }
        for (auto& folder:scopedFolders) journal.allow(folder);
        registryChanges(changes,products);
        std::vector<Str> prefixes;
        for (const auto& root : watched) prefixes.push_back(lower(root)+L"\\");
        for (const auto& [lc,ev] : pending) {
            if (changes.size()>=maxEntries) break;
            bool match=std::any_of(scopedFolders.begin(),scopedFolders.end(),[&](const Str& dir){return below(lc,dir);});
            if (!match) for (const auto& prefix : prefixes) {
                if (!lc.starts_with(prefix)) continue;
                auto first=prefix.size();
                if (lc.compare(first,9,L"programs\\")==0) first+=9;
                auto slash=lc.find(L'\\',first);
                if (slash!=Str::npos && products.contains(compact(lc.substr(first,slash-first)))) match=true;
                break;
            }
            if (!match) continue;
            WIN32_FILE_ATTRIBUTE_DATA d{};
            if (!GetFileAttributesExW(ev.path.c_str(),GetFileExInfoStandard,&d) ||
                (d.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_SYSTEM))) continue;
            // A recently touched pre-existing file or a renamed item is never a rollback candidate.
            bool created=ev.created && ticks(d.ftCreationTime)>=start;
            changes.push_back({(d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? Kind::Folder : Kind::File,
                               ev.path,{},false,created});
        }
        lastCheck=GetTickCount64();
        bool sameLoss=lastDropped==session.dropped;
        lastDropped=session.dropped;
        if (sameLoss && oldIds==session.appIds && std::equal(changes.begin(),changes.end(),
            session.changes.begin(),session.changes.end(),[](const Trace& a,const Trace& b) {
                return a.path==b.path && a.kind==b.kind && a.reg32==b.reg32 &&
                       a.created==b.created && a.valueName==b.valueName;
            })) return false;
        session.changes=std::move(changes);
        return true;
    }
};
} // namespace watch

struct Monitor::Impl {
    fs::path dir;
    std::vector<Str> roots=watch::roots();
    std::vector<std::unique_ptr<watch::FolderWatch>> listeners;
    std::vector<watch::Active> active;
    std::mutex state, published;
    std::condition_variable wake;
    std::vector<Session> snapshots;
    bool enabled=false, closing=false;
    watch::Processes last;
    uint64_t lastBaseline=0;
    std::vector<watch::Branch> previous;
    std::shared_ptr<const watch::Registrations> autoBaseline;
    watch::InstallEvents events;
    std::thread worker;

    explicit Impl(const fs::path& dataDir)
        : dir(dataDir/L"Sessions"),snapshots(watch::history(dir)),worker(&Impl::run,this) {}
    ~Impl() {
        {
            std::lock_guard lock(state);
            closing=true;
            wake.notify_all();
        }
        worker.join();
    }
    void listen() {
        if (!listeners.empty()) return;
        for (const auto& root : roots) listeners.push_back(std::make_unique<watch::FolderWatch>(root));
    }
    void drain() {
        for (auto& w : listeners) {
            bool complete=w->drain([this](const Str& path,DWORD action) {
                for (auto& a : active) a.file(path,action);
            });
            if (!complete) for (auto& a:active) a.dropped();
        }
        for (auto& a:active) a.pollEvents(events,roots,false);
    }
    bool publish(const Session& session) {
        {
            std::lock_guard lock(published);
            auto it=std::find_if(snapshots.begin(),snapshots.end(),[&](auto& s){return s.id==session.id;});
            if (it==snapshots.end()) snapshots.insert(snapshots.begin(),session);
            else *it=session;
            if (snapshots.size()>256) {
                auto old=std::find_if(snapshots.rbegin(),snapshots.rend(),[](const Session& s){return !s.running;});
                if (old!=snapshots.rend()) snapshots.erase(std::prev(old.base()));
            }
        }
        return watch::store(dir,session);
    }
    Result launch(const Str& installer,const App* existing);
    bool begin(const Str& exe,DWORD pid,uint64_t birth,std::vector<watch::Branch> baseline,
               watch::Scope scope={},watch::undo::Snapshot* prepared=nullptr,
               std::shared_ptr<const watch::Registrations> components={},
               watch::ChangeJournal* journal=nullptr,bool journalReady=false) {
        listen();
        active.emplace_back(exe,pid,birth,std::move(baseline),std::move(scope));
        auto& tracked=active.back();
        tracked.registrationsBefore=components?std::move(components):autoBaseline;
        tracked.session.source=events.start()?L"scoped+etw":L"scoped";
        if(journal)tracked.journal=std::move(*journal);
        else journalReady=tracked.journal.begin(roots);
        if(journalReady){
            if(!tracked.scope.id.empty())tracked.journal.allow(tracked.scope.folder);
            else if(!tracked.hint.empty())tracked.journal.product(tracked.hint);
            tracked.session.source+=L"+usn";
        }
        events.bind(tracked.session.id,pid,birth);
        if (prepared) tracked.images=std::move(*prepared);
        else tracked.images.prepare(tracked.hint,tracked.scope,roots,birth);
        if(tracked.images.hasShadow())tracked.session.source+=L"+vss";
        if (active.size()>1) for (auto& a : active) a.overlap=true;
        wake.notify_all();
        return publish(active.back().session);
    }
    void detect(const watch::Processes& list) {
        DWORD current=0;
        if (!ProcessIdToSessionId(GetCurrentProcessId(),&current)) return;
        for (auto& [id,proc] : list) {
            if (active.size()>=watch::maxLive) break;
            if (last.contains(id) || !watch::installer(proc.name)) continue;
            if (proc.parent==GetCurrentProcessId() && watch::lower(proc.name)==L"msiexec.exe") continue;
            DWORD owner=0;
            if (!ProcessIdToSessionId(id,&owner) || owner!=current) continue;
            if (std::any_of(active.begin(),active.end(),[&](const auto& a){
                return a.family.contains(id) || a.family.contains(proc.parent);
            })) continue;
            // New nested setups belong to the outer setup's session.
            auto parent=list.find(proc.parent);
            if (parent!=list.end() && !last.contains(proc.parent) && watch::installer(parent->second.name)) continue;
            auto exe=watch::image(id);
            auto birth=watch::started(id);
            if (exe.empty() || !birth) continue;
            begin(exe,id,birth,previous);
        }
    }
    void update() {
        if (active.empty() && !enabled) return;
        auto list=watch::processes();
        for (auto& a:active) a.advance(list,roots);
        for (auto& a:active) events.sync(a.session.id,a.family);
        if (enabled && !closing && !list.empty()) { detect(list); last=std::move(list); }
        // While automatic detection is armed, keep the OS watches open across process polls.
        // Discard idle events immediately. Never persist a rolling system-wide event history.
        drain();
        if (active.empty()) {
            if (enabled && GetTickCount64()-lastBaseline>=5000) {
                previous=watch::registry();
                lastBaseline=GetTickCount64();
            }
            return;
        }
        auto time=GetTickCount64();
        auto done=[&](const watch::Active& a){return closing || (a.family.empty() && time>=a.lastSeen && time-a.lastSeen>=2000);};
        if (std::none_of(active.begin(),active.end(),[&](const auto& a){return done(a) || time-a.lastCheck>=1500;})) return;
        auto current=watch::registry();
        auto apps=inventory(false);
        drain();
        for (auto& a : active) {
            if (!done(a) && time-a.lastCheck<1500) continue;
            if (done(a)) a.pollEvents(events,roots,true);
            bool changed=a.reconcile(current,apps,roots);
            a.session.running=!done(a);
            if (!a.session.running) {
                events.forget(a.session.id);
                if (!a.finish(dir,apps)) a.session.partial=true;
            }
            if (changed || !a.session.running) publish(a.session);
        }
        if (enabled) previous=std::move(current);
        std::erase_if(active,[](auto& a){return !a.session.running;});
        if (active.empty()) {
            events.stop();
            if (enabled && !closing) autoBaseline=watch::Registrations::capture();
        }
        if (active.empty() && !enabled) listeners.clear();
    }
    void run() {
        std::unique_lock lock(state);
        for (;;) {
            if (!closing && !enabled && active.empty()) wake.wait(lock,[this]{return closing || enabled || !active.empty();});
            try { update(); }
            catch (const std::exception&) {
                // A malformed external record must not terminate the application or the installer.
                std::lock_guard guard(published);
                for (auto& s : snapshots) s.running=false;
                events.stop();
                active.clear();
                listeners.clear();
            }
            if (closing) break;
            // Watch for short-lived setup launchers while auto detection is idle.
            wake.wait_for(lock,std::chrono::milliseconds(enabled&&active.empty()?125:250));
        }
    }
};

Monitor::Monitor(const fs::path& dataDir) : p(std::make_unique<Impl>(dataDir)) {}
Monitor::~Monitor()=default;
std::vector<Session> Monitor::archive(const fs::path& dataDir,bool& readable) {
    readable=false;
    std::vector<Session> archive;
    auto folder=dataDir/L"Sessions";
    std::error_code ec;
    if(!fs::exists(historydb::Database::file(folder),ec)){readable=!ec;return archive;}
    historydb::Database db;
    if(!db.open(folder,false))return archive;
    readable=db.read([&](const Str& id,std::string bytes){
        Session item;
        if(!watch::decode(folder/(id+L".trace"),0x33525450,std::move(bytes),item)||!item.finishedAt)return false;
        item.trusted=false; // Archive records cannot authorize rollback.
        archive.push_back(std::move(item));return true;
    });
    if(!readable)archive.clear();
    return archive;
}
void Monitor::automatic(bool on) {
    std::lock_guard lock(p->state);
    if (on==p->enabled) return;
    p->enabled=on;
    if (on) {
        p->listen();
        p->autoBaseline=watch::Registrations::capture();
        p->last=watch::processes();
        p->previous=watch::registry();
        p->lastBaseline=GetTickCount64();
    } else {
        p->autoBaseline.reset();
        p->last.clear();
        p->previous.clear();
        if (p->active.empty()) p->listeners.clear();
    }
    p->wake.notify_all();
}
std::vector<Session> Monitor::sessions() {
    std::lock_guard lock(p->published);
    return p->snapshots;
}
Result Monitor::stop(const Str& id) {
    std::lock_guard lock(p->state);
    auto& active=p->active;
    auto it=std::find_if(active.begin(),active.end(),[&](auto& a){return a.session.id==id;});
    if (it==active.end()) return {false,L"No running session with that ID",ERROR_NOT_FOUND};
    auto current=watch::registry();
    auto apps=inventory(false);
    p->drain();
    it->pollEvents(p->events,p->roots,true);
    it->reconcile(current,apps,p->roots);
    p->events.forget(id);
    bool protectedCopy=it->finish(p->dir,apps);
    bool saved=p->publish(it->session);
    if (p->enabled) p->previous=std::move(current);
    active.erase(it);
    if (active.empty()) {
        p->events.stop();
        if (p->enabled) p->autoBaseline=watch::Registrations::capture();
    }
    if (active.empty() && !p->enabled) p->listeners.clear();
    if (!saved) return {false,L"Stopped. Session could not be saved to disk.",ERROR_WRITE_FAULT};
    if (!protectedCopy) return {false,L"Stopped. Rollback storage failed or reached its size limit.",ERROR_WRITE_FAULT};
    return {true,L"Tracking stopped. Installer left running."};
}
Result Monitor::launch(const Str& installer) {
    return p->launch(installer,nullptr);
}
Result Monitor::launch(const Str& installer,const App& existing) {
    return p->launch(installer,&existing);
}
Result Monitor::Impl::launch(const Str& installer,const App* existing) {
    std::error_code ec;
    if (installer.empty() || installer.find_first_of(L"\"\r\n")!=Str::npos || installer.find(L'\0')!=Str::npos)
        return {false,L"Invalid installer path",ERROR_INVALID_NAME};
    auto file=fs::absolute(installer,ec).lexically_normal();
    auto ext=watch::lower(file.extension().wstring());
    if (ec || (ext!=L".exe" && ext!=L".msi") || !fs::is_regular_file(file,ec))
        return {false,L"Select an existing EXE or MSI installer",ERROR_INVALID_PARAMETER};
    Str exe=file.wstring(), args;
    if (ext==L".msi") {
        wchar_t sys[MAX_PATH]{};
        UINT n=GetSystemDirectoryW(sys,MAX_PATH);
        if (!n || n>=MAX_PATH) return {false,L"Windows Installer unavailable",ERROR_PATH_NOT_FOUND};
        exe=Str(sys)+L"\\msiexec.exe";
        args=L"/i \""+file.wstring()+L"\"";
    }
    Str parent=file.parent_path().wstring();
    SHELLEXECUTEINFOW se{};
    se.cbSize=sizeof(se);
    se.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC|SEE_MASK_FLAG_NO_UI;
    se.lpVerb=L"open";
    se.lpFile=exe.c_str();
    se.lpParameters=args.empty()?nullptr:args.c_str();
    se.lpDirectory=parent.c_str();
    se.nShow=SW_SHOWNORMAL;
    std::lock_guard lock(state);
    if (active.size()>=watch::maxLive) return {false,L"Too many concurrent sessions",ERROR_BUSY};
    watch::Scope scope;
    if (existing) {
        auto verdict=scope.bind(*existing,roots);
        if (!verdict.ok) return verdict;
        if (std::any_of(active.begin(),active.end(),[&](auto& a){
                auto& ids=a.session.appIds;
                return std::find(ids.begin(),ids.end(),scope.id)!=ids.end();
            })) return {false,L"This application is already being tracked.",ERROR_BUSY};
    }
    watch::undo::Snapshot images;
    images.prepare(watch::productHint(file.wstring()),scope,roots,0);
    images.checkpoint(dir);
    watch::ChangeJournal journal;
    bool journalReady=journal.begin(roots);
    auto registrations=watch::Registrations::capture();
    listen();
    events.start();
    auto before=watch::registry();
    drain();
    auto time=watch::now();
    auto failed=[&](DWORD code,const Str& message)->Result {
        if (active.empty()) events.stop();
        if (active.empty() && !enabled) listeners.clear();
        return {false,message,code,false,code==ERROR_CANCELLED};
    };
    if (!ShellExecuteExW(&se)) {
        return failed(GetLastError(),L"Unable to launch installer");
    }
    watch::Handle proc(se.hProcess);
    auto pid=proc ? GetProcessId(proc.h) : 0;
    if (!pid) {
        if (active.empty()) events.stop();
        if (active.empty() && !enabled) listeners.clear();
        return {false,L"Installer opened without a process handle. Tracking unavailable.",ERROR_INVALID_HANDLE};
    }
    auto birth=watch::born(proc.h);
    auto saved=begin(file.wstring(),pid,birth?birth:time,std::move(before),std::move(scope),&images,
        std::move(registrations),&journal,journalReady);
    return {true,saved ? L"Installer started. Scoped monitoring active." : L"Installer started. Session storage unavailable."};
}
std::vector<Item> Monitor::rollbackItems(const Str& id) {
    std::lock_guard lock(p->state);
    if (std::any_of(p->active.begin(),p->active.end(),[&](auto& a){return a.session.id==id;})) return {};
    std::vector<Item> items;
    auto entries=watch::undo::load(p->dir,id,p->roots);
    bool ordinary=watch::undo::regularUser();
    for (auto& entry:entries) {
        auto t=watch::undo::restoreTarget(entry);
        bool ready=ordinary && watch::undo::current(entry);
        Str reason=!ordinary ? L"Review from a non-elevated account" :
            !ready ? L"Changed since tracking, already restored or unavailable" :
            entry.after.exists ? L"Restore previous contents" : L"Restore deleted item";
        items.push_back({std::move(t),id,reason,ready?95:0,entry.original.size(),ready,{}});
    }
    return items;
}
Result Monitor::rollback(const Str& id,const std::vector<Item>& items,std::vector<Str>& log) {
    std::lock_guard lock(p->state);
    if (items.empty()) return {false,L"No restore items selected.",ERROR_INVALID_PARAMETER};
    if (!watch::undo::regularUser()) return {false,L"Run without elevation to restore user snapshots.",ERROR_ACCESS_DENIED};
    if (std::any_of(p->active.begin(),p->active.end(),[&](auto& a){return a.session.id==id;}))
        return {false,L"Stop monitoring before restoring.",ERROR_BUSY};
    auto entries=watch::undo::load(p->dir,id,p->roots);
    if (entries.empty()) return {false,L"Missing or invalid rollback data.",ERROR_INVALID_DATA};
    size_t restored=0;
    for (const auto& choice:items) {
        auto entry=std::find_if(entries.begin(),entries.end(),[&](const auto& e){
            const auto target=watch::undo::restoreTarget(e);
            return choice.allowed && choice.owner==id && choice.target.kind==target.kind &&
                choice.target.path==target.path && choice.target.valueName==target.valueName &&
                !choice.target.created && !choice.target.reg32 && choice.bytes==e.original.size();
        });
        bool ok=entry!=entries.end() && watch::undo::apply(*entry);
        if (ok) ++restored;
        log.push_back(Str(ok?L"Restored: ":L"Skipped (changed or unavailable): ")+choice.target.path+
            (choice.target.kind==Kind::RestoreValue?L" ["+choice.target.valueName+L"]":Str{}));
    }
    bool complete=restored==items.size();
    return {complete,L"Restored "+std::to_wstring(restored)+L" of "+std::to_wstring(items.size()),
        complete?DWORD(ERROR_SUCCESS):DWORD(ERROR_PARTIAL_COPY)};
}
} // namespace purge
