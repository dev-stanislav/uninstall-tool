// Included inside purge::watch in monitor.cpp. The normal .trace file contains only metadata.
// A manual run checkpoints the selected originals in an encrypted temporary file
// before starting the installer. Only changes with a verified after-state survive.
namespace undo {
using Bytes = std::vector<BYTE>;
constexpr size_t mib=1024*1024, maxFile=32*mib, maxValue=mib, maxSnapshot=128*mib;
constexpr size_t maxSaved=160*mib, maxStore=1024*mib, maxObjects=8192;
using Digest=std::array<BYTE,32>;
static bool hash(const Bytes& input,Digest& out) {
    return BCryptHash(BCRYPT_SHA256_ALG_HANDLE,nullptr,0,const_cast<BYTE*>(input.data()),
        static_cast<ULONG>(input.size()),out.data(),static_cast<ULONG>(out.size()))>=0;
}
static bool regularUser() {
    HANDLE raw=nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw)) return false;
    Handle token(raw);
    TOKEN_ELEVATION elevation{};
    DWORD n=0;
    return GetTokenInformation(raw,TokenElevation,&elevation,sizeof(elevation),&n) && !elevation.TokenIsElevated;
}
static bool leafSafe(const Str& name) {
    if (name.empty() || name.size()>255 || name.back()==L'.' || name.back()==L' ' ||
        name.find_first_of(L"\\/:*?\"<>|\r\n")!=Str::npos || name.find(L'\0')!=Str::npos) return false;
    static const std::set<Str> denied{
        L"microsoft",L"windows",L"classes",L"policies",L"wow6432node",L"clients",L"run",L"runonce",
        L"services",L"startup",L"startmenu",L"commonfiles",L"programs",L"shared",L"common",
        L"packagecache",L"packages",L"purge",L"user data",L"userdata",L"profiles",L"profile",
        L"uninstalltool",L"uninstalltoolportable",L"uninstalltoolmonitor",L"uninstalltoolcli",
        L"credentials",L"vault",L"secrets",L"cookies",L"history",L"logindata",L"webdata",
        L"keychain",L"privatekeys",L"tokens",L"passwords",L"cache",L"gpucache",L"codecache",
        L"localstorage",L"sessionstorage",L"indexeddb",L"network",L"temp"};
    return !denied.contains(compact(name));
}
static bool appName(const Str& name) {
    auto s=compact(name);
    static const std::set<Str> generic{L"adobe",L"apple",L"google",L"mozilla",L"intel",L"nvidia",
        L"amd",L"apps",L"games",L"steamapps",L"common",L"users",L"public",L"roaming",L"local",
        L"appdata",L"desktop",L"documents",L"onedrive",L"system32",L"tools",L"software",L"system"};
    return product(s) && leafSafe(name) && !generic.contains(s);
}
static bool validFile(const Str& path,const std::vector<Str>& watched) {
    if (path.size()>2048 || path.size()<5 || path[1]!=L':' || path[2]!=L'\\') return false;
    auto lc=lower(path);
    for (const auto& root:watched) {
        if (!below(lc,lower(root)) || lc.size()<=root.size()+1) continue;
        auto rel=lc.substr(root.size()+1);
        if (rel.starts_with(L"programs\\")) rel.erase(0,9);
        auto slash=rel.find(L'\\');
        if (slash==Str::npos || !appName(rel.substr(0,slash))) return false;
        for (const auto& part:fs::path(rel)) if (!leafSafe(part.wstring())) return false;
        return true;
    }
    return false;
}
static bool validKey(const Str& path) {
    constexpr auto user=L"hkcu\\software\\";
    auto lc=lower(path);
    if (lc.size()>2048 || !lc.starts_with(user)) return false;
    auto uninstall=lower(Str(L"HKCU\\")+arp+L"\\");
    if (lc.starts_with(uninstall)) return leafSafe(lc.substr(uninstall.size()));
    auto rel=lc.substr(wcslen(user));
    if (!appName(rel.substr(0,rel.find(L'\\')))) return false;
    for (const auto& part:fs::path(rel)) if (!leafSafe(part.wstring())) return false;
    return true;
}
static bool canReadValue(const Str& name) {
    if (name.size()>512 || name.find(L'\0')!=Str::npos) return false;
    auto n=compact(name);
    for (auto word:{L"password",L"credential",L"secret",L"token",L"cookie",L"privatekey",L"apikey",L"authdata"})
        if (n.find(word)!=Str::npos) return false;
    return true;
}
static bool openUserKey(const Str& path,REGSAM access,RegistryKey& result) {
    if (!validKey(path)) return false;
    // Never follow registry symbolic links.
    for (size_t offset=5;;) {
        size_t end=path.find(L'\\',offset);
        RegistryKey part;
        auto& out=end==Str::npos ? result : part;
        auto key=path.substr(5,end==Str::npos ? Str::npos : end-5);
        auto rc=RegOpenKeyExW(HKEY_CURRENT_USER,key.c_str(),REG_OPTION_OPEN_LINK,
            KEY_QUERY_VALUE|(end==Str::npos?access:0),&out.h);
        if (rc!=ERROR_SUCCESS) return false;
        DWORD type=0;
        rc=RegQueryValueExW(out.h,L"SymbolicLinkValue",nullptr,&type,nullptr,nullptr);
        if ((rc!=ERROR_FILE_NOT_FOUND && rc!=ERROR_SUCCESS) || type==REG_LINK) return false;
        if (end==Str::npos) break;
        offset=end+1;
    }
    return true;
}
struct State {
    bool exists=false;
    DWORD type=0,volume=0;
    uint64_t parent=0,id=0,write=0,created=0;
    Digest digest{};
    bool operator==(const State&) const=default;
};
struct Entry {
    Trace target;
    State before,after;
    Bytes original;
};
static uint64_t fileId(const BY_HANDLE_FILE_INFORMATION& d) {
    return (uint64_t(d.nFileIndexHigh)<<32) | d.nFileIndexLow;
}
static bool readContents(HANDLE file,State& s,Bytes& bytes) {
    BY_HANDLE_FILE_INFORMATION d{};
    if (!GetFileInformationByHandle(file,&d) || d.nFileSizeHigh || d.nFileSizeLow>maxFile ||
        d.nNumberOfLinks!=1 || d.dwVolumeSerialNumber!=s.volume ||
        d.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|
          FILE_ATTRIBUTE_SYSTEM|FILE_ATTRIBUTE_ENCRYPTED|FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_SPARSE_FILE)) return false;
    s.exists=true;
    s.type=d.dwFileAttributes;
    s.id=fileId(d);
    s.write=ticks(d.ftLastWriteTime);
    s.created=ticks(d.ftCreationTime);
    bytes.resize(d.nFileSizeLow);
    DWORD n=0;
    if (!bytes.empty() && (!ReadFile(file,bytes.data(),d.nFileSizeLow,&n,nullptr) || n!=d.nFileSizeLow)) return false;
    return hash(bytes,s.digest);
}
static bool readFile(const Str& path,State& s,Bytes& bytes) {
    Scope parent;
    parent.folder=lower(fs::path(path).parent_path().wstring());
    BY_HANDLE_FILE_INFORMATION base{};
    if (!parent.readIdentity(base)) return false;
    s.volume=base.dwVolumeSerialNumber;
    s.parent=fileId(base);
    Handle file(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
    if (!file) return GetLastError()==ERROR_FILE_NOT_FOUND;
    wchar_t normalized[4096]{};
    DWORD len=GetFinalPathNameByHandleW(file.h,normalized,4096,FILE_NAME_NORMALIZED);
    if (!len || len>=4096 || lower(normalized)!=L"\\\\?\\"+lower(path)) return false;
    return readContents(file.h,s,bytes);
}
// A shadow volume has no DOS drive. Compare the final NT device path against
// the exact VSS member and reject junctions, renamed parents and hard links.
static bool readShadow(const Str& path,const Str& device,State& s,Bytes& bytes) {
    if (!ShadowSet::deviceName(device) || path.size()<4 || path[1]!=L':' || path[2]!=L'\\') return false;
    const Str full=device+path.substr(2);
    const auto slash=full.rfind(L'\\');
    const auto parent=full.substr(0,slash);
    for (auto pos=full.find(L'\\',device.size()+1);pos!=Str::npos;pos=full.find(L'\\',pos+1)) {
        auto attr=GetFileAttributesW(full.substr(0,pos).c_str());
        if (attr==INVALID_FILE_ATTRIBUTES) return GetLastError()==ERROR_PATH_NOT_FOUND || GetLastError()==ERROR_FILE_NOT_FOUND;
        if (!(attr&FILE_ATTRIBUTE_DIRECTORY) || (attr&FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    }
    auto matches=[](HANDLE h,const Str& expected) {
        wchar_t normalized[4096]{};
        DWORD n=GetFinalPathNameByHandleW(h,normalized,4096,FILE_NAME_NORMALIZED|VOLUME_NAME_NT);
        return n && n<4096 && lower(normalized)==lower(expected.substr(wcslen(L"\\\\?\\GLOBALROOT")));
    };
    Handle folder(CreateFileW(parent.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    BY_HANDLE_FILE_INFORMATION base{};
    if (!folder || !matches(folder.h,parent) || !GetFileInformationByHandle(folder.h,&base) ||
        (base.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    s.volume=base.dwVolumeSerialNumber;
    s.parent=fileId(base);
    Handle file(CreateFileW(full.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
    if (!file) return GetLastError()==ERROR_FILE_NOT_FOUND;
    return matches(file.h,full) && readContents(file.h,s,bytes);
}
static bool validType(DWORD type) {
    return type==REG_DWORD || type==REG_QWORD || type==REG_SZ || type==REG_BINARY ||
        type==REG_EXPAND_SZ || type==REG_MULTI_SZ || type==REG_NONE;
}
static bool readValue(HKEY key,const Str& name,State& s,Bytes& bytes) {
    DWORD size=0;
    auto rc=RegQueryValueExW(key,name.c_str(),nullptr,&s.type,nullptr,&size);
    if (rc==ERROR_FILE_NOT_FOUND) { s.type=0; return true; }
    if (rc!=ERROR_SUCCESS || size>maxValue || !validType(s.type)) return false;
    bytes.resize(size+1);
    DWORD got=size;
    if (RegQueryValueExW(key,name.c_str(),nullptr,&s.type,bytes.data(),&got)!=ERROR_SUCCESS ||
        got!=size || !validType(s.type)) return false;
    bytes.resize(size);
    s.exists=true;
    return hash(bytes,s.digest);
}
static bool readCurrent(const Trace& target,State& s,Bytes& bytes) {
    if (target.kind==Kind::File) return readFile(target.path,s,bytes);
    RegistryKey k;
    return openUserKey(target.path,0,k) && readValue(k.h,target.valueName,s,bytes);
}
static bool sameParent(const State& before,const State& after) {
    return before.volume==after.volume && before.parent==after.parent;
}

// Fixed-width, length-checked binary fields. DPAPI authenticates and binds the envelope
// to the Windows user. Session ID entropy prevents mixing snapshots from different runs.
struct Writer {
    Bytes data;
    template<class T> void put(const T& value) {
        auto first=reinterpret_cast<const BYTE*>(&value);
        data.insert(data.end(),first,first+sizeof(value));
    }
    void str(const Str& text) {
        put(static_cast<DWORD>(text.size()));
        auto first=reinterpret_cast<const BYTE*>(text.data());
        data.insert(data.end(),first,first+text.size()*sizeof(wchar_t));
    }
    void state(const State& s) {
        put(DWORD(s.exists)); put(s.type); put(s.volume); put(s.parent); put(s.id); put(s.write); put(s.created); put(s.digest);
    }
};
struct Reader {
    const BYTE* data;
    size_t remaining;
    const BYTE* take(size_t n) {
        if (n>remaining) throw DWORD(ERROR_INVALID_DATA);
        auto begin=data;
        data+=n;
        remaining-=n;
        return begin;
    }
    template<class T> T get() { T v{}; memcpy(&v,take(sizeof(T)),sizeof(T)); return v; }
    Str str() {
        auto n=get<DWORD>();
        if (n>2048) throw DWORD(ERROR_INVALID_DATA);
        Str result(n,0);
        memcpy(result.data(),take(size_t(n)*2),size_t(n)*2);
        if (result.find(L'\0')!=Str::npos) throw DWORD(ERROR_INVALID_DATA);
        return result;
    }
    State state() {
        State s;
        s.exists=get<DWORD>()!=0;
        s.type=get<DWORD>(); s.volume=get<DWORD>(); s.parent=get<uint64_t>();
        s.id=get<uint64_t>(); s.write=get<uint64_t>(); s.created=get<uint64_t>(); s.digest=get<Digest>();
        return s;
    }
};
struct LocalBlob {
    DATA_BLOB blob{};
    ~LocalBlob() { if (blob.pbData) { SecureZeroMemory(blob.pbData,blob.cbData); LocalFree(blob.pbData); } }
};
static DATA_BLOB entropy(const Str& id) {
    return {static_cast<DWORD>(id.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(const_cast<wchar_t*>(id.data()))};
}
static bool eligible(const fs::path& dir,const Str& id) {
    if (id.empty() || id.size()>100 || id.find_first_not_of(L"0123456789-")!=Str::npos) return false;
    Scope base;
    Str expanded(32768,0);
    DWORD n=GetLongPathNameW(dir.c_str(),expanded.data(),static_cast<DWORD>(expanded.size()));
    if (!n || n>=expanded.size()) return false;
    expanded.resize(n);
    base.folder=lower(expanded);
    BY_HANDLE_FILE_INFORMATION identity{};
    return base.readIdentity(identity);
}
struct Checkpoint {
    Str id;
    std::unique_ptr<Handle> file;
    size_t count=0;
};
static bool save(const fs::path& dir,const Str& id,const std::vector<Entry>& items,Checkpoint* stage=nullptr) {
    if (items.empty()) return true;
    if (!eligible(dir,id) || items.size()>maxObjects) return false;
    Writer w;
    size_t length=64+id.size()*2;
    for (const auto& it:items) {
        length+=256+(it.target.path.size()+it.target.valueName.size())*2+it.original.size();
        if (length>maxSaved) return false;
    }
    w.data.reserve(length);
    w.put(DWORD(stage?0x31474e50:0x314b4250)); w.str(id); w.put(static_cast<DWORD>(items.size()));
    for (const auto& it:items) {
        w.put(DWORD(it.target.kind));
        w.str(it.target.path); w.str(it.target.valueName);
        w.state(it.before); w.state(it.after);
        w.put(static_cast<DWORD>(it.original.size()));
        w.data.insert(w.data.end(),it.original.begin(),it.original.end());
        if (w.data.size()>maxSaved) return false;
    }
    LocalBlob encoded;
    DATA_BLOB src{static_cast<DWORD>(w.data.size()),w.data.data()}, salt=entropy(id);
    auto ok=CryptProtectData(&src,L"uninstall-tool installation rollback",&salt,nullptr,nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,&encoded.blob);
    SecureZeroMemory(w.data.data(),w.data.size());
    if (!ok || encoded.blob.cbData>maxSaved) return false;
    std::error_code ec;
    uint64_t size=encoded.blob.cbData;
    for (fs::directory_iterator it(dir,ec); !ec && it!=fs::directory_iterator{};it.increment(ec)) {
        if (it->path().extension()!=L".undo" && it->path().extension()!=L".before") continue;
        auto n=it->file_size(ec);
        if (ec || n>maxStore-size) return false;
        size+=n;
    }
    if (ec) return false;
    if (stage) {
        // The exclusive handle travels with Snapshot. A crash or failed launch
        // releases it automatically. Never apply an unverified baseline as undo.
        auto tmp=dir/(id+L".before");
        auto h=std::make_unique<Handle>(CreateFileW(tmp.c_str(),GENERIC_READ|GENERIC_WRITE|DELETE,
            0,nullptr,CREATE_NEW,FILE_FLAG_DELETE_ON_CLOSE|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
        if (!*h) return false;
        DWORD wrote=0;
        if (!WriteFile(h->h,encoded.blob.pbData,encoded.blob.cbData,&wrote,nullptr) ||
            wrote!=encoded.blob.cbData || !FlushFileBuffers(h->h) ||
            !SetFilePointerEx(h->h,LARGE_INTEGER{},nullptr,FILE_BEGIN)) return false;
        stage->count=items.size();
        stage->file=std::move(h);
        return true;
    }
    auto tmp=dir/(id+L".saving"),dest=dir/(id+L".undo");
    bool ready=false;
    {
        Handle file(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
        if (!file) return false;
        DWORD wrote=0;
        ready=WriteFile(file.h,encoded.blob.pbData,encoded.blob.cbData,&wrote,nullptr) &&
              wrote==encoded.blob.cbData && FlushFileBuffers(file.h);
    }
    if (ready && MoveFileExW(tmp.c_str(),dest.c_str(),MOVEFILE_WRITE_THROUGH)) return true;
    DeleteFileW(tmp.c_str());
    return false;
}
static std::vector<Entry> load(const fs::path& dir,const Str& id,const std::vector<Str>& watched,const Checkpoint* stage=nullptr) {
    if (!eligible(dir,id)) return {};
    auto path=dir/(id+L".undo");
    Handle file(stage?nullptr:CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    const auto source=stage?stage->file->h:file.h;
    BY_HANDLE_FILE_INFORMATION d{};
    if ((!stage && !file) || !GetFileInformationByHandle(source,&d) || d.nFileSizeHigh || !d.nFileSizeLow ||
        d.nFileSizeLow>maxSaved || d.nNumberOfLinks!=1 ||
        d.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) return {};
    Bytes raw(d.nFileSizeLow);
    DWORD got=0;
    if (!ReadFile(source,raw.data(),d.nFileSizeLow,&got,nullptr) || got!=d.nFileSizeLow) return {};
    DATA_BLOB src{got,raw.data()},salt=entropy(id);
    LocalBlob decoded;
    if (!CryptUnprotectData(&src,nullptr,&salt,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&decoded.blob)) return {};
    try {
        Reader r{decoded.blob.pbData,decoded.blob.cbData};
        if (r.get<DWORD>()!=(stage?0x31474e50u:0x314b4250u) || r.str()!=id) return {};
        auto count=r.get<DWORD>();
        if (count>maxObjects) return {};
        std::vector<Entry> out;
        for (DWORD i=0;i<count;i++) {
            auto kind=r.get<DWORD>();
            if (kind!=DWORD(Kind::File) && kind!=DWORD(Kind::Value)) return {};
            Entry item;
            item.target={static_cast<Kind>(kind),r.str(),r.str(),false,false};
            bool isFile=item.target.kind==Kind::File;
            if (isFile ? (!item.target.valueName.empty() || !validFile(item.target.path,watched) ||
                           below(lower(item.target.path),lower(dir.parent_path().wstring())))
                       : (!validKey(item.target.path) || !canReadValue(item.target.valueName))) return {};
            item.before=r.state(); item.after=r.state();
            auto bytes=r.get<DWORD>();
            if (!item.before.exists || (!stage && !sameParent(item.before,item.after)) ||
                bytes>(isFile?maxFile:maxValue) || (!isFile && !validType(item.before.type))) return {};
            auto begin=r.take(bytes);
            item.original.assign(begin,begin+bytes);
            Digest checksum{};
            if (!hash(item.original,checksum) || checksum!=item.before.digest) return {};
            out.push_back(std::move(item));
        }
        if (r.remaining) return {};
        return out;
    } catch (DWORD) {return {};}
}

struct Snapshot {
    std::vector<Entry> prior;
    std::set<Str> seen;
    std::unique_ptr<ShadowSet> shadows;
    Checkpoint stage;
    std::vector<Str> watchedRoots;
    std::map<Str,Str> deletions;
    std::set<Str> preexistingFiles;
    uint64_t skipped=0;
    bool capped=false;
    bool hasShadow() const {return shadows!=nullptr;}
    void removed(const Str& path) {
        if (!shadows || !validFile(path,watchedRoots)) return;
        if (deletions.size()>=maxEntries) {capped=true;return;}
        deletions.try_emplace(lower(path),path);
    }
    void checkpoint(const fs::path& dir) {
        if (prior.empty() || stage.file) return;
        std::error_code ec;
        fs::create_directories(dir,ec);
        stage.id=std::to_wstring(now())+L"-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetCurrentThreadId());
        if (ec || !save(dir,stage.id,prior,&stage)) { ++skipped;return; }
        for (auto& e:prior) if (!e.original.empty()) SecureZeroMemory(e.original.data(),e.original.size());
        prior.clear();
    }
    // A name absent from a complete enumeration is evidence of creation. A
    // partial or inaccessible listing never authorizes removal of a new value.
    std::set<Str> completeValues,completeChildren,knownChildren;
    bool newRegistration(const Trace& t) const {
        if (t.reg32) return false;
        const auto path=lower(t.path);
        if (t.kind==Kind::Value)
            return completeValues.contains(path) && !seen.contains(path+L"\n"+lower(t.valueName));
        if (t.kind==Kind::Key)
            return completeChildren.contains(path.substr(0,path.rfind(L'\\'))) && !knownChildren.contains(path);
        return false;
    }
    void addedValues(Session& session,uint64_t started) {
        const uint64_t until=GetTickCount64()+1200;
        for (const auto& path : completeValues) {
            if (GetTickCount64()>=until || session.changes.size()>=maxEntries) {capped=true;break;}
            RegistryKey k;
            if (!openUserKey(path,0,k)) continue;
            FILETIME stamp{};
            if (RegQueryInfoKeyW(k.h,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,
                nullptr,nullptr,&stamp)!=ERROR_SUCCESS || ticks(stamp)<started) continue;
            for (DWORD i=0;i<4096 && session.changes.size()<maxEntries;i++) {
                wchar_t buffer[513]; DWORD n=513;
                if (RegEnumValueW(k.h,i,buffer,&n,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS) break;
                Str name(buffer,n);
                if (!canReadValue(name)) continue;
                Trace t{Kind::Value,L"HKCU"+path.substr(4),name,false,true};
                if (!newRegistration(t)) continue;
                if (std::none_of(session.changes.begin(),session.changes.end(),[&](const Trace& priorEntry){
                    return priorEntry.kind==Kind::Value && lower(priorEntry.path)==path &&
                        lower(priorEntry.valueName)==lower(name);
                })) session.changes.push_back(std::move(t));
                if (GetTickCount64()>=until) {capped=true;break;}
            }
        }
    }
    size_t size=0, visits=0;
    uint64_t deadline=0, beforeTick=0;
    bool limit() {
        if (stage.count+prior.size()<maxObjects && size<maxSnapshot && visits<32768 && GetTickCount64()<deadline)
            return false;
        capped=true;
        return true;
    }
    void remember(Trace target) {
        if (limit()) return;
        Str identity=lower(target.path)+L"\n"+lower(target.valueName);
        if (!seen.insert(identity).second) return;
        Entry e;
        e.target=std::move(target);
        if (e.target.kind==Kind::File && beforeTick==UINT64_MAX) preexistingFiles.insert(lower(e.target.path));
        if (!readCurrent(e.target,e.before,e.original) || !e.before.exists ||
            e.before.write>=beforeTick || e.original.size()>maxSnapshot-size) {++skipped;return;}
        if (e.target.kind==Kind::File) preexistingFiles.insert(lower(e.target.path));
        size+=e.original.size();
        prior.push_back(std::move(e));
    }
    void files(const fs::path& path,const std::vector<Str>& watched,unsigned depth=0) {
        if (limit()) return;
        if (depth>20) { ++skipped;return; }
        Scope base;
        base.folder=lower(path.native());
        BY_HANDLE_FILE_INFORMATION d{};
        if (!base.readIdentity(d)) { ++skipped;return; }
        std::error_code ec;
        for (fs::directory_iterator it(path,ec);!ec && !limit() && it!=fs::directory_iterator{};it.increment(ec)) {
            ++visits;
            auto name=it->path().native();
            if (!validFile(name,watched)) { ++skipped;continue; }
            auto a=GetFileAttributesW(name.c_str());
            if (a&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_SYSTEM|FILE_ATTRIBUTE_OFFLINE)) { ++skipped;continue; }
            if (a&FILE_ATTRIBUTE_DIRECTORY) files(it->path(),watched,depth+1);
            else remember({Kind::File,name,{},false,false});
        }
        if (ec) ++skipped;
    }
    void keys(const Str& path,unsigned depth=0) {
        if (limit()) return;
        if (depth>12) {++skipped;return;}
        RegistryKey k;
        if (!openUserKey(path,KEY_ENUMERATE_SUB_KEYS,k)) {++skipped;return;}
        FILETIME stamp{};
        if (RegQueryInfoKeyW(k.h,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,
            nullptr,nullptr,&stamp)!=ERROR_SUCCESS || ticks(stamp)>=beforeTick) {++skipped;return;}
        const auto lc=lower(path);
        bool values=false,children=false;
        for (DWORD i=0;i<4096 && !limit();i++) {
            wchar_t buffer[513]; DWORD n=513;
            auto status=RegEnumValueW(k.h,i,buffer,&n,nullptr,nullptr,nullptr,nullptr);
            if (status==ERROR_NO_MORE_ITEMS) values=true;
            if (status!=ERROR_SUCCESS) break;
            ++visits;
            Str name(buffer,n);
            if (canReadValue(name)) remember({Kind::Value,path,name,false,false});
            else ++skipped;
        }
        for (DWORD i=0;i<2048 && !limit();i++) {
            wchar_t buffer[256]; DWORD n=256;
            auto status=RegEnumKeyExW(k.h,i,buffer,&n,nullptr,nullptr,nullptr,nullptr);
            if (status==ERROR_NO_MORE_ITEMS) children=true;
            if (status!=ERROR_SUCCESS) break;
            ++visits;
            const auto child=path+L"\\"+Str(buffer,n);
            knownChildren.insert(lower(child));
            keys(child,depth+1);
        }
        FILETIME end{};
        if (RegQueryInfoKeyW(k.h,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,
            nullptr,nullptr,&end)!=ERROR_SUCCESS || ticks(end)!=ticks(stamp)) {++skipped;return;}
        if (values) completeValues.insert(lc); else ++skipped;
        if (children) completeChildren.insert(lc); else ++skipped;
    }
    void prepare(const Str& hint,const Scope& selected,const std::vector<Str>& watched,uint64_t tick) {
        watchedRoots=watched;
        if (!tick && IsUserAnAdmin()) {
            shadows=ShadowSet::start(watched);
            if (!shadows) ++skipped;
        }
        deadline=GetTickCount64()+(tick?900:6000);
        beforeTick=tick?tick:UINT64_MAX;
        std::set<Str> names;
        if (!selected.id.empty()) {
            auto leaf=fs::path(selected.folder).filename().wstring();
            if (appName(leaf)) names.insert(compact(leaf));
            if (!selected.wow && validKey(selected.key)) keys(selected.key);
            else ++skipped;
        } else if (appName(hint)) names.insert(hint);
        if (!names.empty()) {
            RegistryKey software;
            if (RegOpenKeyExW(HKEY_CURRENT_USER,L"Software",0,KEY_ENUMERATE_SUB_KEYS,&software.h)==ERROR_SUCCESS) {
                for (DWORD i=0;i<8192 && !limit();i++) {
                    wchar_t name[256]; DWORD n=256;
                    auto status=RegEnumKeyExW(software.h,i,name,&n,nullptr,nullptr,nullptr,nullptr);
                    if (status!=ERROR_SUCCESS) {if (status!=ERROR_NO_MORE_ITEMS) ++skipped;break;}
                    if (names.contains(compact(Str(name,n)))) keys(Str(L"HKCU\\Software\\")+Str(name,n));
                }
            } else ++skipped;
        }
        if (!selected.id.empty()) {
            files(selected.folder,watched);
            return;
        }
        if (names.empty()) return;
        auto dirs=watched;
        for (auto& root:watched) dirs.push_back(root+L"\\Programs");
        for (auto& root:dirs) {
            std::error_code ec;
            for (fs::directory_iterator it(root,ec);!ec && !limit() && it!=fs::directory_iterator{};it.increment(ec)) {
                if (names.contains(compact(it->path().filename().wstring()))) files(it->path(),watched);
            }
        }
    }
    bool finish(const fs::path& dir,Session& session,const std::vector<App>* apps) {
        if (stage.file) {
            auto saved=load(dir,stage.id,watchedRoots,&stage);
            stage.file.reset();
            if (saved.size()!=stage.count) skipped+=stage.count;
            else for (auto& original:saved) prior.push_back(std::move(original));
        }
        std::vector<Entry> changes;
        std::map<Str,size_t> observed;
        auto key=[](const Trace& t){return lower(t.path)+L"\n"+lower(t.valueName);};
        for (size_t i=0;i<session.changes.size();++i) {
            auto& t=session.changes[i];
            if (t.kind!=Kind::File && t.kind!=Kind::Value) continue;
            if (t.kind==Kind::File && preexistingFiles.contains(lower(t.path))) t.created=false;
            observed[key(t)]=i;
        }
        size_t changedBytes=0;
        std::set<Str> compared;
        auto compare=[&](Entry& e) {
            auto id=key(e.target);
            if (!compared.insert(id).second) return;
            auto position=observed.find(id);
            if (position!=observed.end()) session.changes[position->second].created=false;
            Bytes bytes;
            if (!readCurrent(e.target,e.after,bytes) || !sameParent(e.before,e.after)) {++skipped;return;}
            if (e.after.exists && e.before.type==e.after.type && e.before.digest==e.after.digest) return;
            if (changes.size()>=maxObjects || e.original.size()>maxSnapshot-changedBytes) {++skipped;return;}
            if (position==observed.end()) {
                if (session.changes.size()>=maxEntries) {++skipped;return;}
                observed[id]=session.changes.size();
                session.changes.push_back(e.target);
            }
            changedBytes+=e.original.size();
            changes.push_back(std::move(e));
        };
        for (auto& e:prior) compare(e);
        prior.clear();

        // A generic setup may reveal its destination only after registration.
        // Look up those paths in this run's own shadow, never in arbitrary
        // previous restore points. A deletion notice alone proves no ownership.
        if (shadows && apps) {
            std::vector<Str> owned;
            for (const auto& app:*apps) {
                if (app.folder.empty() || app.protectedItem || app.group==Group::System || app.id.empty() ||
                    std::find(session.appIds.begin(),session.appIds.end(),app.id)==session.appIds.end()) continue;
                auto folder=lower(app.folder);
                if (!validFile(folder+L"\\probe.bin",watchedRoots)) continue;
                if (std::any_of(apps->begin(),apps->end(),[&](const App& other) {
                    if (other.id==app.id || other.folder.empty()) return false;
                    const auto path=lower(other.folder);
                    return below(path,folder) || below(folder,path);
                })) continue;
                owned.push_back(std::move(folder));
            }
            auto candidates=std::move(deletions);
            for (const auto& t:session.changes)
                if (t.kind==Kind::File) candidates.insert_or_assign(lower(t.path),t.path);
            for (const auto& [lc,path]:candidates) {
                const auto id=lc+L"\n";
                if (compared.contains(id) || !validFile(path,watchedRoots) ||
                    below(lc,lower(dir.parent_path().native())) ||
                    std::none_of(owned.begin(),owned.end(),[&](const Str& root){return below(lc,root);})) continue;
                auto device=shadows->device(path);
                auto it=observed.find(id);
                Entry e;
                e.target={Kind::File,path,{},false,false};
                if (device.empty() || !readShadow(path,device,e.before,e.original)) {
                    if (it!=observed.end()) session.changes[it->second].created=false;
                    ++skipped;
                    continue;
                }
                if (e.before.exists) compare(e);
            }
        }
        shadows.reset();
        for (const auto& t:session.changes) {
            if (!t.created && (t.kind==Kind::File || t.kind==Kind::Value) &&
                !compared.contains(key(t)) && !seen.contains(key(t))) ++skipped;
        }
        bool saved=save(dir,session.id,changes);
        if (!saved) skipped+=changes.size();
        if (capped) ++skipped;
        session.skipped+=skipped;
        if (skipped) session.partial=true;
        return saved;
    }
};

static bool current(const Entry& e) {
    State actual;
    Bytes data;
    return readCurrent(e.target,actual,data) && actual==e.after;
}
static bool restoreFile(const Entry& e) {
    const auto& path=e.target.path;
    auto tmp=fs::path(path).parent_path()/(L".uninstall-tool-"+std::to_wstring(now())+L".tmp");
    bool ready=false;
    {
        Handle h(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
        if (!h) return false;
        DWORD count=0;
        FILETIME modified{DWORD(e.before.write),DWORD(e.before.write>>32)};
        FILETIME created{DWORD(e.before.created),DWORD(e.before.created>>32)};
        ready=(e.original.empty() || (WriteFile(h.h,e.original.data(),DWORD(e.original.size()),&count,nullptr) &&
            count==e.original.size())) && SetFileTime(h.h,&created,nullptr,&modified) && FlushFileBuffers(h.h);
    }
    bool ok=false;
    if (ready && current(e)) {
        if (e.after.exists) ok=!!ReplaceFileW(path.c_str(),tmp.c_str(),nullptr,0,nullptr,nullptr);
        else ok=!!MoveFileExW(tmp.c_str(),path.c_str(),MOVEFILE_WRITE_THROUGH);
    }
    if (!ok) DeleteFileW(tmp.c_str());
    return ok;
}
static bool apply(const Entry& e) {
    if (!current(e)) return false;
    if (e.target.kind==Kind::File) {
        if (!restoreFile(e)) return false;
    } else {
        RegistryKey k;
        State actual; Bytes bytes;
        if (!openUserKey(e.target.path,KEY_SET_VALUE,k) || !readValue(k.h,e.target.valueName,actual,bytes) ||
            actual!=e.after || RegSetValueExW(k.h,e.target.valueName.c_str(),0,e.before.type,
                e.original.data(),static_cast<DWORD>(e.original.size()))!=ERROR_SUCCESS) return false;
    }
    State updated; Bytes bytes;
    return readCurrent(e.target,updated,bytes) && updated.exists && updated.digest==e.before.digest &&
           (e.target.kind==Kind::File || updated.type==e.before.type);
}
static Trace restoreTarget(const Entry& e) {
    Trace target=e.target;
    target.kind=target.kind==Kind::File?Kind::RestoreFile:Kind::RestoreValue;
    return target;
}
} // namespace undo
