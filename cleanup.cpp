#include "uninstall-tool.hpp"
#include <shlobj.h>
#include <shobjidl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#pragma comment(lib,"bcrypt.lib")
#include <sddl.h>
#include <algorithm>
#include <cwctype>
#include <unordered_map>
#include <set>
#include <limits>
#include <stdexcept>
#include <utility>
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "user32.lib")

namespace purge {
namespace {
using Bytes = std::vector<BYTE>;
using List = std::vector<Str>;
constexpr size_t maxObject = 16u * 1024 * 1024;
constexpr size_t maxItems = 150000;
const Str uninstallBase = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\";
const Str windowsBase = L"Software\\Microsoft\\Windows\\CurrentVersion\\";
const Str classBase = L"Software\\Classes\\";
const Str serviceBase = L"SYSTEM\\CurrentControlSet\\Services\\";

struct Key {
    HKEY h = nullptr;
    Key() = default;
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    ~Key() { if(h) RegCloseKey(h); }
};
struct File {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit File(HANDLE x = INVALID_HANDLE_VALUE) : h(x) {}
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    ~File() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    explicit operator bool() const { return h != INVALID_HANDLE_VALUE; }
};
Str fold(Str a) {
    if (!a.empty()) CharLowerBuffW(a.data(), static_cast<DWORD>(a.size()));
    return a;
}
bool eq(const Str& a, const Str& b) {
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}
bool prefix(const Str& a, const Str& s) {
    return !s.empty() && a.size() >= s.size() &&
        CompareStringOrdinal(a.c_str(), int(s.size()), s.c_str(), int(s.size()), TRUE) == CSTR_EQUAL;
}
bool below(const Str& a, const Str& b) { return a.size()>b.size() && a[b.size()]==L'\\' && prefix(a,b); }
bool under(const Str& a, const Str& b) { return !b.empty() && (eq(a,b)||below(a,b)); }
Str tidy(Str path) {
    std::replace(path.begin(),path.end(),L'/',L'\\');
    while (!path.empty() && (path.back()==L'\\'||path.back()==L' '||path.back()==L'"')) path.pop_back();
    if (!path.empty() && path.front()==L'"') path.erase(0,1);
    return path;
}
bool safeComponent(const Str& a) {
    if(a.empty()||a.size()>255||a.back()==L'.'||a.back()==L' '||a.find_first_of(L"<>:\"/\\|?*")!=Str::npos) return false;
    return std::none_of(a.begin(),a.end(),[](wchar_t x){return x<32;});
}
List parts(const Str& path) {
    List names;
    size_t at=0;
    while(at<path.size()) {
        size_t end=path.find(L'\\',at);
        Str n=path.substr(at,end-at);
        if (!safeComponent(n)||names.size()>=96) return {};
        names.push_back(n);
        if(end==Str::npos) break;
        at=end+1;
    }
    return names;
}
bool generic(const Str& name) {
    static const std::set<Str> reserved = {L"windows",L"windowsapps",L"common files",L"microsoft",L"microsoft shared",
        L"microsoft corporation",L"microsoft windows",L"common",L"packages",L"package cache",L"application data",
        L"programs",L"programdata",L"user data",L"users",L"default",L"public",L"documents",L"desktop",L"downloads",
        L"temp",L"tmp",L"shared",L"data",L"local",L"roaming",L"program files",L"program files (x86)",L"system",
        L"system32",L"syswow64",L"services",L"drivers",L"installer",L"policies",L"classes",L"wow6432node",L"appdata",
        L"windows nt",L"com",L"software",L"plugins",L"games",L"steamapps",L"steam",L"purge",L"purge portable",
        L"uninstall-tool",L"uninstalltool",L"uninstall-tool portable",L"uninstall-tool-portable",
        L"uninstall-tool-monitor",L"uninstall-tool-cli",L"uninstalltoolmonitor",L"uninstalltoolcli",
        L"package repositories",L"google",L"mozilla",L"adobe",L"apple",L"intel",L"nvidia",L"amd",L"uninstall",
        L"apps",L"microsoft.net",L"dotnet",L"openssh",L"python",L"start menu",L"startup",L"systemprofile",
        L"windowspowershell",L"windows mail",L"windows media player",L"windows nt",L"windows photo viewer",
        L"windows portable devices",L"windows sidebar",L"internet explorer",L"windows defender advanced threat protection",
        L"appmodel",L"windows defender",L"reference assemblies",L"windows kits",L"onedrive",L"app paths"};
    return !safeComponent(name)||name.size()<3||reserved.count(fold(name));
}
Str known(REFKNOWNFOLDERID id) {
    PWSTR p=nullptr;
    if (FAILED(SHGetKnownFolderPath(id,KF_FLAG_DONT_VERIFY,nullptr,&p))) return {};
    Str s=p; CoTaskMemFree(p); return tidy(s);
}
void unique(List& v,const Str& value) {
    if(!value.empty() && std::none_of(v.begin(),v.end(),[&](auto& a){return eq(a,value);})) v.push_back(value);
}
struct Places {
    List data, roots, links;
    Str local, exe;
    Places() {
        local=known(FOLDERID_LocalAppData);
        unique(data,local); unique(data,known(FOLDERID_RoamingAppData)); unique(data,known(FOLDERID_ProgramData));
        roots=data; unique(roots,known(FOLDERID_ProgramFiles)); unique(roots,known(FOLDERID_ProgramFilesX86));
        if(!local.empty()) unique(roots,local+L"\\Programs");
        unique(links,known(FOLDERID_Programs)); unique(links,known(FOLDERID_CommonPrograms));
        unique(links,known(FOLDERID_Desktop)); unique(links,known(FOLDERID_PublicDesktop));
        std::sort(roots.begin(),roots.end(),[](auto& a,auto& b){return a.size()>b.size();});
        wchar_t buf[32768]{};
        if(GetModuleFileNameW(nullptr,buf,32768)) exe=buf;
    }
    bool link(const Str& p) const {
        if(!eq(fs::path(p).extension(),L".lnk")) return false;
        for (auto& root:links) if(below(p,root)) return true;
        return false;
    }
    bool safe(const Str& p,bool isDir) const {
        if(p.size()<5 || p.size()>32760 || p[1]!=L':' || p[2]!=L'\\' || under(exe,p)) return false;
        auto names=parts(p.substr(3));
        if(names.empty() || eq(p,exe)) return false;
        for(auto& root:roots) if (below(p,root)) {
            auto names2=parts(p.substr(root.size()+1));
            if(names2.empty()||generic(names2.front())||(!isDir&&names2.size()<2)) continue;
            if(!local.empty()&&under(p,local+L"\\Programs")&&eq(root,local)) continue;
            return true;
        }
        return !isDir&&link(p);
    }
};
bool clearPath(const Str& p,bool allowMissing=false) {
    if(p.size()<4||p[1]!=L':'||p[2]!=L'\\'||parts(p.substr(3)).empty()) return false;
    const Str drive=p.substr(0,3);
    UINT type=GetDriveTypeW(drive.c_str());
    if(type!=DRIVE_FIXED&&type!=DRIVE_REMOVABLE) return false;
    size_t pos=3;
    do {
        pos=p.find(L'\\',pos+1);
        DWORD attr=GetFileAttributesW(p.substr(0,pos).c_str());
        if(attr==INVALID_FILE_ATTRIBUTES) {
            DWORD err=GetLastError();
            return allowMissing && (err==ERROR_FILE_NOT_FOUND||err==ERROR_PATH_NOT_FOUND);
        }
        if(attr&FILE_ATTRIBUTE_REPARSE_POINT) return false;
    } while (pos!=Str::npos);
    return true;
}
Str finalName(HANDLE h) {
    wchar_t buf[32768]{};
    DWORD count=GetFinalPathNameByHandleW(h,buf,32768,FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if(!count||count>=32768) return {};
    Str s=buf;
    if(s.starts_with(L"\\\\?\\")) s.erase(0,4);
    return s;
}
bool fileInfo(HANDLE h,const Str& path,bool dir,BY_HANDLE_FILE_INFORMATION& out) {
    if(!GetFileInformationByHandle(h,&out)||!!(out.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=dir ||
       (out.dwFileAttributes & (FILE_ATTRIBUTE_SYSTEM|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE)) ||
       (!dir && out.nNumberOfLinks!=1)) return false;
    return eq(finalName(h),path);
}
bool sameStamp(const BY_HANDLE_FILE_INFORMATION& a,const BY_HANDLE_FILE_INFORMATION& b,bool dir) {
    return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber &&
        a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow&&
        CompareFileTime(&a.ftCreationTime,&b.ftCreationTime)==0&&
        (dir || (CompareFileTime(&a.ftLastWriteTime,&b.ftLastWriteTime)==0 &&
            a.nFileSizeHigh==b.nFileSizeHigh&&a.nFileSizeLow==b.nFileSizeLow));
}

bool classId(const Str& text) {
    if(text.size()!=38||text.front()!=L'{'||text.back()!=L'}')return false;
    bool nonzero=false;
    for(size_t i=1;i<37;++i) {
        if(i==9||i==14||i==19||i==24) {
            if(text[i]!=L'-')return false;
        } else {
            if(!iswxdigit(text[i]))return false;
            nonzero|=text[i]!=L'0';
        }
    }
    return nonzero;
}
bool privateProgId(const Str& text) {
    // Do not edit extension keys, protocol handlers, common file types or Windows defaults.
    if(generic(text)||text.size()>128||!iswalpha(text.front())||text.find(L'.')==Str::npos||
       text.find(L"..")!=Str::npos||prefix(text,L"Microsoft.")||prefix(text,L"Windows.")||
       prefix(text,L"AppX")||prefix(text,L"System.")||prefix(text,L"MS-"))return false;
    return std::all_of(text.begin(),text.end(),[](auto c){return iswalnum(c)||c==L'.'||c==L'_'||c==L'-';});
}

// Windows mounts the per-user Classes hive as a registry link. Permit that
// exact OS mapping only, not user-defined redirects elsewhere in the tree.
bool currentClassesLink(HKEY h) {
    wchar_t buf[512]{};
    DWORD size=sizeof(buf),type{};
    if(RegQueryValueExW(h,L"SymbolicLinkValue",nullptr,&type,reinterpret_cast<BYTE*>(buf),&size)!=ERROR_SUCCESS||
        type!=REG_LINK||!size||size%2)return false;
    Str actual(buf,size/2);
    if(!actual.empty()&&!actual.back())actual.pop_back();
    if(actual.find(L'\0')!=Str::npos)return false;
    HANDLE token{};
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return false;
    File closeToken(token);
    DWORD bytes{};
    GetTokenInformation(token,TokenUser,nullptr,0,&bytes);
    if(!bytes||bytes>65536)return false;
    Bytes data(bytes);
    if(!GetTokenInformation(token,TokenUser,data.data(),bytes,&bytes))return false;
    wchar_t* sid=nullptr;
    if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,&sid))return false;
    Str expected=L"\\Registry\\User\\"+Str(sid)+L"_Classes";
    LocalFree(sid);
    return eq(actual,expected);
}

struct RKey {
    HKEY hive=nullptr;
    Str path;
    REGSAM view=0;
    explicit RKey(const Trace& t) {
        if(prefix(t.path,L"HKCU\\")) hive=HKEY_CURRENT_USER;
        if(prefix(t.path,L"HKLM\\")) hive=HKEY_LOCAL_MACHINE;
        if(hive) path=t.path.substr(5);
        view=t.reg32?KEY_WOW64_32KEY:KEY_WOW64_64KEY;
    }
    bool valid(const Trace& t) const {
        if(!hive||t.path.size()>16383||t.path.back()==L'\\'||!prefix(path,L"Software\\")||
           t.valueName.size()>16383||t.valueName.find(L'\0')!=Str::npos) return false;
        auto p=parts(path);
        if(p.size()<2||p.size()>32) return false;
        if(t.kind==Kind::Value) {
            return (!generic(p[1]) || ((eq(path,windowsBase+L"Run")||eq(path,windowsBase+L"RunOnce"))&&!t.valueName.empty()));
        }
        if(t.kind!=Kind::Key || !t.valueName.empty()) return false;
        if(prefix(path,uninstallBase)) return p.size()==6;
        if(prefix(path,windowsBase+L"App Paths\\")) return p.size()==6&&eq(fs::path(p.back()).extension(),L".exe");
        if(prefix(path,classBase)) return (p.size()==4&&eq(p[2],L"CLSID")&&classId(p[3]))||
            (p.size()==3&&!t.reg32&&privateProgId(p[2]));
        return !generic(p[1]) && (p.size()<3 || !generic(p[2]));
    }
    LSTATUS open(Key& k,REGSAM access) const {
        if(!hive) return ERROR_INVALID_NAME;
        return RegOpenKeyExW(hive,path.c_str(),hive==HKEY_CURRENT_USER&&eq(path,L"Software\\Classes")?0:REG_OPTION_OPEN_LINK,access|view,&k.h);
    }
    // A named key can itself be a registry symbolic link. Check every component
    // without following the final part, including for restores into missing keys.
    void checkChain(bool creating=false) const {
        for(size_t at=0;;) {
            auto next=path.find(L'\\',at);
            Key k;
            auto err=RegOpenKeyExW(hive,path.substr(0,next).c_str(),REG_OPTION_OPEN_LINK,KEY_QUERY_VALUE|view,&k.h);
            if(creating && (err==ERROR_FILE_NOT_FOUND||err==ERROR_PATH_NOT_FOUND))return;
            if(err!=ERROR_SUCCESS)throw static_cast<DWORD>(err);
            DWORD type{};
            err=RegQueryValueExW(k.h,L"SymbolicLinkValue",nullptr,&type,nullptr,nullptr);
            if(err!=ERROR_SUCCESS&&err!=ERROR_FILE_NOT_FOUND)throw DWORD(ERROR_ACCESS_DENIED);
            if(type==REG_LINK&&!(hive==HKEY_CURRENT_USER&&eq(path.substr(0,next),L"Software\\Classes")&&currentClassesLink(k.h)))
                throw DWORD(ERROR_ACCESS_DENIED);
            if(next==Str::npos)return;
            at=next+1;
        }
    }
};

struct Buffer {
    Bytes bytes;
    void put(const void* v, size_t n) {
        if (!n) return;
        if(n>maxObject||bytes.size()>maxObject-n) throw DWORD(ERROR_FILE_TOO_LARGE);
        auto p=static_cast<const BYTE*>(v);
        bytes.insert(bytes.end(),p,p+n);
    }
    void num(DWORD n) { put(&n,sizeof n); }
    void str(const Str& s) { num(static_cast<DWORD>(s.size())); put(s.data(),s.size()*sizeof(wchar_t)); }
};
struct Reader {
    const Bytes& b; size_t pos=0;
    const BYTE* take(size_t n) {
        if(n>b.size()-pos) throw DWORD(ERROR_INVALID_DATA);
        auto ptr=b.data()+pos; pos+=n; return ptr;
    }
    DWORD num() { DWORD n; memcpy(&n,take(sizeof n),sizeof n); return n; }
    Str str() {
        DWORD n=num(); if(n>32767) throw DWORD(ERROR_INVALID_DATA);
        Str s(n,L'\0'); if(n) memcpy(s.data(),take(n*sizeof(wchar_t)),n*sizeof(wchar_t));
        if(s.find(L'\0')!=Str::npos) throw DWORD(ERROR_INVALID_DATA);
        return s;
    }
};
void checked(LSTATUS e) { if(e!=ERROR_SUCCESS) throw static_cast<DWORD>(e); }
Str subkey(HKEY h,DWORD index) {
    wchar_t name[256]{}; DWORD n=256;
    checked(RegEnumKeyExW(h,index,name,&n,nullptr,nullptr,nullptr,nullptr));
    return Str(name,n);
}
void saveValue(HKEY h,const Str& name, Buffer& b) {
    DWORD type{},size{};
    checked(RegQueryValueExW(h,name.c_str(),nullptr,&type,nullptr,&size));
    if(size>maxObject) throw DWORD(ERROR_FILE_TOO_LARGE);
    Bytes data(size?size:1);
    checked(RegQueryValueExW(h,name.c_str(),nullptr,&type,data.data(),&size));
    if(type==REG_LINK) throw DWORD(ERROR_ACCESS_DENIED);
    b.str(name); b.num(type); b.num(size); b.put(data.data(),size);
}
void saveTree(HKEY h,Buffer& b,size_t depth,size_t& count,REGSAM view) {
    if(depth>32 || ++count>8192) throw DWORD(ERROR_FILE_TOO_LARGE);
    DWORD children{},values{},maxName{};
    checked(RegQueryInfoKeyW(h,nullptr,nullptr,nullptr,&children,nullptr,nullptr,&values,&maxName,nullptr,nullptr,nullptr));
    if(values>65536||children>8192||maxName>16383) throw DWORD(ERROR_FILE_TOO_LARGE);
    b.num(values); Str name(maxName+1,L'\0');
    for(DWORD i=0;i<values;++i){
        DWORD n=maxName+1;
        checked(RegEnumValueW(h,i,name.data(),&n,nullptr,nullptr,nullptr,nullptr));
        saveValue(h,name.substr(0,n),b);
    }
    b.num(children);
    for(DWORD i=0;i<children;++i) {
        Str child=subkey(h,i);
        if(!safeComponent(child)) throw DWORD(ERROR_INVALID_NAME);
        Key k; checked(RegOpenKeyExW(h,child.c_str(),REG_OPTION_OPEN_LINK,KEY_READ|view,&k.h));
        b.str(child); saveTree(k.h,b,depth+1,count,view);
    }
}
Bytes capture(const Trace& t) {
    RKey r(t); if(!r.valid(t)) throw DWORD(ERROR_ACCESS_DENIED);
    Key k; checked(r.open(k,KEY_READ));
    r.checkChain();
    Buffer b; b.num(0x31424750); b.num(t.kind==Kind::Key?1:2); b.num(t.reg32); b.str(t.path); b.str(t.valueName);
    if(t.kind==Kind::Key) {size_t n=0; saveTree(k.h,b,0,n,r.view);} else saveValue(k.h,t.valueName,b);
    return std::move(b.bytes);
}
Trace decode(Reader& r) {
    if(r.num()!=0x31424750) throw DWORD(ERROR_INVALID_DATA);
    auto what=r.num(); if(what!=1 && what!=2) throw DWORD(ERROR_INVALID_DATA);
    bool wow=r.num()!=0;
    Trace t{what==1?Kind::Key:Kind::Value,r.str(),r.str(),wow,true};
    if(!RKey(t).valid(t)) throw DWORD(ERROR_ACCESS_DENIED);
    return t;
}
void unpackValue(Reader& r,HKEY h,const Str* exact=nullptr) {
    Str name=r.str(); DWORD type=r.num(), size=r.num();
    if (type==REG_LINK || (exact&&name!=*exact)) throw DWORD(ERROR_INVALID_DATA);
    auto data=r.take(size);
    if(h) {
        if(RegQueryValueExW(h,name.c_str(),nullptr,nullptr,nullptr,nullptr)!=ERROR_FILE_NOT_FOUND)
            throw DWORD(ERROR_ALREADY_EXISTS);
        checked(RegSetValueExW(h,name.c_str(),0,type,data,size));
    }
}
void unpackTree(Reader& r,HKEY h,REGSAM view,int depth=0) {
    if(depth>32) throw DWORD(ERROR_INVALID_DATA);
    DWORD values=r.num(); if(values>65536) throw DWORD(ERROR_INVALID_DATA);
    for(DWORD i=0;i<values;++i) unpackValue(r,h);
    DWORD keys=r.num(); if(keys>8192) throw DWORD(ERROR_INVALID_DATA);
    for(DWORD i=0;i<keys;++i) {
        Str name=r.str(); if(!safeComponent(name)) throw DWORD(ERROR_INVALID_DATA);
        Key k; DWORD disp{};
        if(h){
            checked(RegCreateKeyExW(h,name.c_str(),0,nullptr,0,KEY_READ|KEY_WRITE|view,nullptr,&k.h,&disp));
            if(disp!=REG_CREATED_NEW_KEY) throw DWORD(ERROR_ALREADY_EXISTS);
        }
        unpackTree(r,k.h,view,depth+1);
    }
}
void applyBackup(const Bytes& bytes,bool write) {
    Reader r{bytes}; Trace t=decode(r);
    RKey target(t); Key k;
    if(write) {
        target.checkChain(true);
        DWORD disp{};
        checked(RegCreateKeyExW(target.hive,target.path.c_str(),0,nullptr,0,KEY_READ|KEY_WRITE|target.view,nullptr,&k.h,&disp));
        if(t.kind==Kind::Key && disp!=REG_CREATED_NEW_KEY) throw DWORD(ERROR_ALREADY_EXISTS);
    }
    if(t.kind==Kind::Key) unpackTree(r,k.h,target.view); else unpackValue(r,k.h,&t.valueName);
    if(r.pos!=bytes.size()) throw DWORD(ERROR_INVALID_DATA);
}
Str label(const Trace& t) {
    return t.path+(t.kind==Kind::Value?L" ["+t.valueName+L"]":L"")+(t.reg32?L" (32-bit)":L"");
}
struct LocalBlob {
    DATA_BLOB blob{};
    ~LocalBlob(){ if(blob.pbData) LocalFree(blob.pbData); }
};
fs::path archive(const fs::path& data){
    Str path(32768,L'\0');
    DWORD n=GetLongPathNameW(data.c_str(),path.data(),32768);
    if(n&&n<32768) {path.resize(n);return fs::path(path)/L"RegistryBackups";}
    return data/L"RegistryBackups";
}
bool validId(const Str& id){
    return id.size()==32&&std::all_of(id.begin(),id.end(),[](wchar_t c){return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f');});
}
Bytes readArchive(const fs::path& data,const Str& id) {
    if(!validId(id)) throw DWORD(ERROR_INVALID_NAME);
    auto p=archive(data)/(id+L".pgb");
    if(!clearPath(p)) throw DWORD(ERROR_ACCESS_DENIED);
    File f(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!f) throw GetLastError();
    BY_HANDLE_FILE_INFORMATION info{};
    if(!fileInfo(f.h,p.native(),false,info)||info.nFileSizeHigh||!info.nFileSizeLow||info.nFileSizeLow>maxObject+131072)
        throw DWORD(ERROR_INVALID_DATA);
    Bytes encrypted(info.nFileSizeLow);
    DWORD n{}; if(!ReadFile(f.h,encrypted.data(),info.nFileSizeLow,&n,nullptr)||n!=info.nFileSizeLow) throw DWORD(ERROR_READ_FAULT);
    DATA_BLOB input{n,encrypted.data()}; LocalBlob plain;
    if(!CryptUnprotectData(&input,nullptr,nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&plain.blob)) throw GetLastError();
    if(!plain.blob.cbData||plain.blob.cbData>maxObject+65536) throw DWORD(ERROR_INVALID_DATA);
    return Bytes(plain.blob.pbData,plain.blob.pbData+plain.blob.cbData);
}
Str writeArchive(const fs::path& data,const Bytes& bytes,bool registry=true) {
    auto dir=archive(data);
    if(!data.is_absolute()||!clearPath(dir,true)) throw DWORD(ERROR_ACCESS_DENIED);
    fs::create_directories(dir);
    if(!clearPath(dir)) throw DWORD(ERROR_ACCESS_DENIED);
    GUID g{}; if(FAILED(CoCreateGuid(&g))) throw DWORD(ERROR_GEN_FAILURE);
    wchar_t guid[64]{}; StringFromGUID2(g,guid,64);
    Str id; for(wchar_t c:guid) if(iswxdigit(c)) id+=towlower(c);
    if(!validId(id)) throw DWORD(ERROR_INVALID_NAME);
    auto p=dir/(id+L".pgb");
    DATA_BLOB input{static_cast<DWORD>(bytes.size()),const_cast<BYTE*>(bytes.data())}; LocalBlob out;
    if(!CryptProtectData(&input,registry?L"uninstall-tool registry backup":L"uninstall-tool rollback file",nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out.blob)) throw GetLastError();
    {
        File f(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,nullptr));
        if(!f) throw GetLastError();
        DWORD n{}; if(!WriteFile(f.h,out.blob.pbData,out.blob.cbData,&n,nullptr)||n!=out.blob.cbData||!FlushFileBuffers(f.h))
            throw DWORD(ERROR_WRITE_FAULT);
    }
    if(readArchive(data,id)!=bytes) throw DWORD(ERROR_INVALID_DATA);
    if(registry)applyBackup(bytes,false);
    return id;
}
Str regString(HKEY h,const Str& name) {
    DWORD n=0,type=0;
    if(RegQueryValueExW(h,name.c_str(),nullptr,&type,nullptr,&n)!=ERROR_SUCCESS||
       n==0||n>65536||n%2||(type!=REG_SZ&&type!=REG_EXPAND_SZ)) return {};
    Str x(n/2+1,L'\0');
    if(RegQueryValueExW(h,name.c_str(),nullptr,&type,reinterpret_cast<BYTE*>(x.data()),&n)!=ERROR_SUCCESS) return {};
    x.resize(wcslen(x.c_str()));
    if(type==REG_EXPAND_SZ) {
        DWORD count=ExpandEnvironmentStringsW(x.c_str(),nullptr,0);
        if(count&&count<32767){
            Str y(count,L'\0');
            if(ExpandEnvironmentStringsW(x.c_str(),y.data(),count)==count) {y.resize(count-1);return y;}
        }
    }
    return x;
}
Str idOf(const Trace& t) {
    bool split=prefix(t.path,L"HKLM\\")||prefix(t.path,L"HKCU\\"+classBase+L"CLSID\\");
    return Str(1,wchar_t(L'0'+(int)t.kind)) + (t.reg32 && split?L"32:":L"64:") +
        fold(t.path)+L"\n"+fold(t.valueName);
}
// Only accept simple, fully understood private registrations. Validate precisely
// the bytes that will be backed up; never resolve a ProgID, load a module or
// invoke a registration command from the registry.
struct Registration {
    Str root;
    Str server;
    bool com=false;
    bool checkedDefault=false;

    bool path(const Str& value,const Str& section,const Str& name) {
        if(value.empty())return false;
        bool inproc=section==L"inprocserver32";
        bool icon=section==L"defaulticon";
        Str binary;
        if(value.front()==L'"'){
            size_t end=value.find(L'"',1);
            if(end==Str::npos)return false;
            binary=value.substr(1,end-1);
            if(end+1<value.size()&&(inproc||(icon?value[end+1]!=L',':!iswspace(value[end+1]))))return false;
        } else if(inproc||!name.empty()) binary=value;
        else binary=value.substr(0,value.find_first_of(icon?L",":L" \t"));
        if(!below(binary,root)||!clearPath(binary,true))return false;
        auto ext=fold(fs::path(binary).extension().native());
        if(icon)return ext==L".ico"||ext==L".exe"||ext==L".dll";
        if(inproc?(ext!=L".dll"&&ext!=L".ocx"):ext!=L".exe")return false;
        if(!server.empty()&&!eq(server,binary))return false;
        server=binary;
        if(name.empty()) checkedDefault=true;
        return true;
    }
    bool tree(Reader& r,const Str& section) {
        DWORD values=r.num();
        if(values>16)return false;
        for(DWORD i=0;i<values;++i){
            Str name=fold(r.str()); DWORD type=r.num(), bytes=r.num();
            if(type!=REG_SZ||bytes<2||bytes>65536||bytes%2)return false;
            Str value(bytes/2,L'\0');memcpy(value.data(),r.take(bytes),bytes);
            if(value.find(L'\0')!=value.size()-1)return false;
            value.pop_back();
            if(section.empty()) {
                if(!name.empty())return false;
            } else if(section==L"inprocserver32"&&name==L"threadingmodel") {
                if(value.size()>64)return false;
            } else if(section==L"inprocserver32"||section==L"localserver32"||
                      section==L"shell\\open\\command"||section==L"defaulticon") {
                if(!name.empty()&&!(section==L"localserver32"&&name==L"serverexecutable"))return false;
                if(!path(value,section,name))return false;
            } else if(section==L"shell") {
                if(!name.empty()||(!value.empty()&&!eq(value,L"open")))return false;
            } else if(section==L"shell\\open") {
                if(!name.empty())return false;
            } else if(section==L"progid"||section==L"versionindependentprogid") {
                if(!name.empty()||!privateProgId(value))return false;
            } else return false;
        }
        DWORD children=r.num();
        if(children>8)return false;
        for(DWORD i=0;i<children;++i){
            Str n=fold(r.str());
            if(!safeComponent(n))return false;
            Str next=section.empty()?n:section+L"\\"+n;
            bool recognized=com?(next==L"inprocserver32"||next==L"localserver32"||
                            next==L"progid"||next==L"versionindependentprogid"):
                            (next==L"shell"||next==L"shell\\open"||next==L"shell\\open\\command");
            if(!recognized&&next!=L"defaulticon")return false;
            if(!tree(r,next))return false;
        }
        return true;
    }
    bool verify(const Bytes& snapshot) {
        Reader r{snapshot};
        RKey reg(decode(r));
        if(root.empty()||!prefix(reg.path,classBase)||!clearPath(root,true))return false;
        com=prefix(reg.path,classBase+L"CLSID\\");
        return tree(r,{})&&r.pos==snapshot.size()&&checkedDefault&&!server.empty();
    }
};
struct Evidence {
    Trace target;
    BY_HANDLE_FILE_INFORMATION stamp{};
    Bytes snapshot;
    Str registrationRoot;
};
struct DeleteEvidence {
    void operator()(Evidence* ev) const noexcept { delete ev; }
};
std::shared_ptr<Evidence> newEvidence(){return {new Evidence(),DeleteEvidence{}};}
bool component(Kind k){return k==Kind::Service||k==Kind::Driver;}

// Also protect referenced images when service metadata cannot be queried via
// SCM, or a service was registered after the user reviewed the scan.
struct ServiceFiles {
    std::set<Str> images;
    void remember(Str value) {
        if(value.empty())return;
        Str expanded(32768,L'\0');
        DWORD n=ExpandEnvironmentStringsW(value.c_str(),expanded.data(),32768);
        if(!n||n>=32768)return;
        expanded.resize(n-1);
        auto first=expanded.find_first_not_of(L" \t");
        if(first==Str::npos)return;
        value=expanded.substr(first);
        if(value.front()==L'"')value=value.substr(1,value.find(L'"',1)-1);
        else {
            auto lc=fold(value);
            size_t pos=std::min({lc.find(L".exe"),lc.find(L".sys"),lc.find(L".dll")});
            if(pos!=Str::npos)value.resize(pos+4);
        }
        if(prefix(value,L"\\??\\")||prefix(value,L"\\\\?\\"))value.erase(0,4);
        if(value.size()<4||value[1]!=L':')return;
        value=tidy(value);
        images.insert(fold(value));
        if(value.find(L'~')!=Str::npos){
            Str full(32768,L'\0');
            n=GetLongPathNameW(value.c_str(),full.data(),32768);
            if(n&&n<32768){full.resize(n);images.insert(fold(full));}
        }
    }
    void read() {
        Key services;
        checked(RegOpenKeyExW(HKEY_LOCAL_MACHINE,serviceBase.substr(0,serviceBase.size()-1).c_str(),0,
                              KEY_ENUMERATE_SUB_KEYS|KEY_WOW64_64KEY,&services.h));
        for(DWORD i=0;i<65536;++i){
            Str name;
            try {name=subkey(services.h,i);}
            catch(DWORD code){if(code==ERROR_NO_MORE_ITEMS)return;throw;}
            Key svc,params;
            if(RegOpenKeyExW(services.h,name.c_str(),0,KEY_QUERY_VALUE|KEY_WOW64_64KEY,&svc.h)==ERROR_SUCCESS)
                remember(regString(svc.h,L"ImagePath"));
            if(RegOpenKeyExW(services.h,(name+L"\\Parameters").c_str(),0,KEY_QUERY_VALUE|KEY_WOW64_64KEY,&params.h)==ERROR_SUCCESS)
                remember(regString(params.h,L"ServiceDll"));
        }
        throw DWORD(ERROR_MORE_DATA);
    }
    bool uses(const Str& path,bool dir) const {
        Str key=fold(path);
        if(!dir)return images.count(key)!=0;
        key+=L"\\";
        auto entry=images.lower_bound(key);
        return entry!=images.end()&&entry->starts_with(key);
    }
};
List namesFor(const App& a) {
    List matches;
    Str name=a.name;
    if(!generic(name))unique(matches,name);
    for(int pass=0;pass<4;++pass){
        size_t pos=name.find_last_of(L' ');
        if(pos==Str::npos) break;
        Str tail=fold(name.substr(pos+1));
        if(!(tail==L"(x86)"||tail==L"x86"||tail==L"(x64)"||tail==L"x64"||tail==L"(64-bit)"||tail==L"(32-bit)"||
                tail==L"version"||tail==L"64-bit"||tail==L"32-bit"||
                (!tail.empty()&&tail.find(L'.')!=Str::npos&&tail.find_first_not_of(L"0123456789.vV")==Str::npos))){
            auto arch=fold(name).rfind(L" (");
            if (arch!=Str::npos && name.back()==L')' && (fold(name.substr(arch)).find(L"64")!=Str::npos||
                fold(name.substr(arch)).find(L"32")!=Str::npos)) pos=arch;
            else break;
        }
        name.resize(pos);
        if(!generic(name)) unique(matches,name);
    }
    return matches;
}
Str productToken(const Str& text) {
    Str token;
    for(wchar_t c:text) if(c!=L' '&&c!=L'-'&&c!=L'_') token+=c;
    return fold(token);
}
bool sameProduct(const Str& name,const Str& leaf) {
    if(generic(leaf))return false;
    if(eq(name,leaf))return true;
    auto token=productToken(leaf);
    return token.size()>=4 && token==productToken(name);
}
struct Candidate {
    Str owner,path;
    bool shared=false;
};
struct Scanner {
    Places locations;
    const std::vector<App>& all;
    const std::vector<App>& selected;
    std::vector<Item> out;
    std::unordered_map<Str,size_t> seen;
    std::vector<Candidate> dirs;
    std::set<Str> selectedIds;
    std::set<Str> treeNames;
    std::set<Str> scanned;
    size_t totalRegistry=0;
    Scanner(const std::vector<App>& sel,const std::vector<App>& catalog):all(catalog),selected(sel){
        for(auto& a:sel) selectedIds.insert(a.id);
    }
    bool knownElsewhere(const Str& path, const Str& owner,bool checkParent=true) const {
        for(const auto& c:all) {
            if(c.id==owner||selectedIds.count(c.id)) continue;
            if(!c.icon.empty()&&under(c.icon,path)) return true;
            if(c.folder.size()>=4 && (under(c.folder,path)||(checkParent&&under(path,c.folder)))) return true;
        }
        return false;
    }
    bool duplicate(const Trace& t,const Str& owner,int score,const Str& reason,bool blocked) {
        auto it=seen.find(idOf(t));
        if(it==seen.end()) return false;
        auto& prev=out[it->second];
        if(blocked||(!owner.empty()&&!prev.owner.empty()&&prev.owner!=owner)){
            prev.allowed=false; prev.reason=L"Shared"; prev.confidence=0;
        } else if(score>prev.confidence && prev.allowed){
            prev.confidence=score; prev.reason=reason;
        }
        return true;
    }
    void put(Item&& item) {
        if(out.size()>=maxItems) throw std::runtime_error("Scan limit reached; select fewer applications");
        seen.emplace(idOf(item.target),out.size());
        out.push_back(std::move(item));
    }
    void addFile(const Trace& t,const Str& owner,const Str& reason,int score,bool blocked=false,bool checkedParent=false) {
        const bool dir=t.kind==Kind::Folder;
        if((!dir&&t.kind!=Kind::File)||!t.created||!t.valueName.empty()||!locations.safe(t.path,dir)||
           duplicate(t,owner,score,reason,blocked)||(!checkedParent&&!clearPath(t.path))) return;
        File f(CreateFileW(t.path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
            nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr));
        if(!f) return;
        auto ev=newEvidence(); ev->target=t;
        auto& info=ev->stamp;
        if(!fileInfo(f.h,t.path,dir,info)) return;
        uint64_t bytes=dir?0:((uint64_t(info.nFileSizeHigh)<<32)|info.nFileSizeLow);
        put({t,owner,blocked?L"Shared":reason,blocked?0:score,bytes,!blocked,ev});
    }
    void addKey(Trace t,const Str& owner,const Str& reason,int score,bool blocked=false,const Str& verifiedRoot={}) {
        RKey key(t);
        bool registration=prefix(key.path,classBase);
        // A recorded change alone is insufficient to establish ownership of
        // a class or file type. Such entries only come through inspect().
        if(registration && verifiedRoot.empty())return;
        if(registration && !key.valid(t))blocked=true;
        if(!t.created||(!blocked&&!key.valid(t))||duplicate(t,owner,score,reason,blocked)) return;
        if(blocked) {
            Key h;
            if(key.open(h,KEY_READ)==ERROR_SUCCESS) put({t,owner,reason,score,0,false,{}});
            return;
        }
        Str parent=t.path;
        while(!parent.empty()){
            if(treeNames.count(idOf({Kind::Key,parent,{},t.reg32,true}))) return;
            auto slash=parent.find_last_of(L'\\');
            if(slash==Str::npos) break;
            parent.resize(slash);
        }
        auto ev=newEvidence(); ev->target=t;
        try {
            ev->snapshot=capture(t);
            if(registration){
                Registration record{verifiedRoot,{}};
                if(!record.verify(ev->snapshot)) {
                    put({t,owner,reason,0,0,false,{}});
                    return;
                }
                ev->registrationRoot=verifiedRoot;
            }
        }
        catch(DWORD code){
            if(code!=ERROR_FILE_NOT_FOUND&&code!=ERROR_PATH_NOT_FOUND) put({t,owner,L"Protected",0,0,false,{}});
            return;
        }
        totalRegistry+=ev->snapshot.size();
        if(totalRegistry>128u*1024*1024) throw std::runtime_error("Registry scan limit reached");
        if(t.kind==Kind::Key) treeNames.insert(idOf(t));
        put({t,owner,reason,score,0,true,ev});
    }
    void walk(const Candidate& root,const Str& path,const Str& reason,int score,unsigned depth=0) {
        if(depth>64 || !locations.safe(path,true) || !clearPath(path) || !scanned.insert(fold(path)).second) return;
        if(root.shared){
            addFile({Kind::Folder,path,{}},root.owner,L"Shared",0,true);
            return;
        }
        WIN32_FIND_DATAW d{};
        HANDLE find=FindFirstFileExW((path+L"\\*").c_str(),FindExInfoBasic,&d,FindExSearchNameMatch,nullptr,FIND_FIRST_EX_LARGE_FETCH);
        if(find==INVALID_HANDLE_VALUE) return;
        struct Closer{HANDLE h; ~Closer(){FindClose(h);}} end{find};
        do{
            Str n=d.cFileName;
            if(!safeComponent(n)||(d.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_SYSTEM|FILE_ATTRIBUTE_OFFLINE))) continue;
            Str child=path+L"\\"+n;
            if(d.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) walk(root,child,reason,score,depth+1);
            else addFile({Kind::File,child,{}},root.owner,reason,score,false,true);
        }while(FindNextFileW(find,&d));
        addFile({Kind::Folder,path,{}},root.owner,reason,score,false,true);
    }
    bool sameNameElsewhere(const App& a,const Str& n) const {
        for(auto& b:all) if(b.id!=a.id&&!selectedIds.count(b.id)) {
            if(eq(n,b.name)||eq(n,b.publisher)||prefix(b.name,n+L" ")) return true;
        }
        return false;
    }
    void app(const App& a,bool entryOnly,bool registrationsOnly=false) {
        if(a.protectedItem||a.group==Group::Store||a.group==Group::System||a.name.empty()) return;
        if(!registrationsOnly&&!a.regKey.empty()) {
            Trace un{Kind::Key,a.regKey,{},a.reg32,true};
            RKey r(un); Key k;
            if(r.valid(un)&&prefix(r.path,uninstallBase)&&r.open(k,KEY_READ)==ERROR_SUCCESS&&eq(regString(k.h,L"DisplayName"),a.name))
                addKey(un,a.id,L"Uninstall entry",100);
        }
        if(entryOnly) return;
        auto folders=namesFor(a);
        Str install=tidy(a.folder);
        // Some uninstall records have only DisplayIcon or a local uninstaller.
        // Never descend into its parent solely because it contains an executable.
        if(install.empty() && !a.icon.empty()) {
            auto parent=fs::path(tidy(a.icon)).parent_path();
            if(std::any_of(folders.begin(),folders.end(),[&](auto& n){return sameProduct(n,parent.filename());}))
                install=parent.native();
        }
        if(!install.empty()&&locations.safe(install,true) && !generic(fs::path(install).filename()) &&
                std::any_of(locations.roots.begin(),locations.roots.end(),[&](auto& base){
                    if(!below(install,base)) return false;
                    Str leaf=fs::path(install).filename().native();
                    auto matches=[&](const Str& n){return sameProduct(n,leaf)||prefix(leaf,n+L" ");};
                    auto icon=tidy(a.icon);
                    return std::any_of(folders.begin(),folders.end(),matches) ||
                        (below(icon,install)&&eq(fs::path(icon).extension(),L".exe")&&
                        std::any_of(folders.begin(),folders.end(),[&](auto& n){return eq(fs::path(icon).stem(),n);}));
                })) {
            bool common=knownElsewhere(install,a.id);
            dirs.push_back({a.id,install,common});
            if(!registrationsOnly)walk(dirs.back(),install,L"Install path",95);
        }
        if(registrationsOnly)return;
        for(auto& n:folders) {
            bool shared=sameNameElsewhere(a,n)||eq(n,a.publisher);
            List relative={n};
            if(safeComponent(a.publisher)&&!eq(a.publisher,n))relative.push_back(a.publisher+L"\\"+n);
            for(auto& rel:relative) {
                bool vendor=!eq(rel,n);
                for(auto& folder:locations.data) {
                    auto p=folder+L"\\"+rel;
                    if(eq(p,install)||!locations.safe(p,true)||GetFileAttributesW(p.c_str())==INVALID_FILE_ATTRIBUTES) continue;
                    bool sharedData=shared||knownElsewhere(p,a.id);
                    Candidate c{a.id,p,sharedData};
                    walk(c,p,L"App data",vendor?85:70);
                }
                for(auto& hive : {L"HKCU\\",L"HKLM\\"}) for(bool wow:{false,true}) {
                    if(wow&&eq(hive,L"HKCU\\")) continue;
                    Trace t{Kind::Key,Str(hive)+L"Software\\"+rel,{},wow,true};
                    addKey(t,a.id,shared?L"Shared":L"App settings",shared?0:(vendor?85:70),shared);
                }
            }
        }
    }
    const Candidate* target(const Str& value) const {
        if(value.empty()) return nullptr;
        size_t start=value.front()==L'"'?1:0;
        for(const auto& c:dirs) {
            if(value.size()<=start+c.path.size()||value[start+c.path.size()]!=L'\\') continue;
            if(CompareStringOrdinal(value.c_str()+start,int(c.path.size()),c.path.c_str(),int(c.path.size()),TRUE)==CSTR_EQUAL) {
                auto remainder=value.substr(start+c.path.size());
                if(remainder.find(L"\\..\\")==Str::npos && remainder.find(L"/../")==Str::npos) return &c;
            }
        }
        return nullptr;
    }
    void inspect(const Str& folder,const Str& tail,const Str& name,const Str& reason,bool readOnly,bool wow,DWORD bound,
                 const Str& altTail={}) {
        Trace t{Kind::Key,folder,{},wow,true}; RKey r(t); Key k;
        if(r.open(k,KEY_ENUMERATE_SUB_KEYS)!=ERROR_SUCCESS) return;
        for(DWORD i=0;i<bound;++i) {
            Str n; try{ n=subkey(k.h,i); } catch(DWORD){break;}
            if(!safeComponent(n))continue;
            auto match=[&](const Str& child)->const Candidate* {
                Key x;
                if(RegOpenKeyExW(k.h,(n+child).c_str(),0,KEY_QUERY_VALUE|r.view,&x.h)!=ERROR_SUCCESS)return nullptr;
                return target(regString(x.h,name));
            };
            auto* c=match(tail);
            if(!c && !altTail.empty()) c=match(altTail);
            if(c) {
                Trace reg{Kind::Key,folder+L"\\"+n,{},wow,true};
                bool ambiguous=c->shared||std::any_of(dirs.begin(),dirs.end(),[&](const Candidate& other){
                    return c->owner!=other.owner&&(under(c->path,other.path)||under(other.path,c->path));
                });
                addKey(reg,c->owner,ambiguous?L"Shared":reason,ambiguous?0:85,readOnly||ambiguous,c->path);
            }
        }
    }
    void extras(bool registrationsOnly=false) {
        if(std::none_of(dirs.begin(),dirs.end(),[](const auto& c){return !c.shared;}))return;
        for(auto& hive:{L"HKCU\\",L"HKLM\\"}) for(bool wow:{false,true}) {
            Str software=Str(hive)+windowsBase;
            if(!registrationsOnly&&(!wow||eq(hive,L"HKLM\\"))) {
                for(auto run:{L"Run",L"RunOnce"}) {
                    Trace val{Kind::Value,software+run,{},wow,true};
                    Key k;
                    if(RKey(val).open(k,KEY_QUERY_VALUE)!=ERROR_SUCCESS)continue;
                    for(DWORD i=0;i<1024;++i) {
                        wchar_t name[1024]{}; DWORD n=1024;
                        if(RegEnumValueW(k.h,i,name,&n,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS)break;
                        if(auto c=target(regString(k.h,name))) {
                            val.valueName=name;
                            addKey(val,c->owner,c->shared?L"Shared":L"Startup",c->shared?0:92,c->shared);
                        }
                    }
                }
                inspect(software+L"App Paths",L"",L"",L"App Paths",false,wow,4096);
            }
            if(!wow)inspect(Str(hive)+L"Software\\Classes",L"\\shell\\open\\command",L"",L"Association",false,wow,16384);
            inspect(Str(hive)+classBase+L"CLSID",L"\\InprocServer32",L"",L"COM",false,wow,32768,L"\\LocalServer32");
        }
        if(registrationsOnly)return;
        HRESULT hr=CoInitializeEx(nullptr,COINIT_MULTITHREADED);
        struct EndCOM{HRESULT code;~EndCOM(){if(SUCCEEDED(code))CoUninitialize();}} end{hr};
        if(FAILED(hr)&&hr!=RPC_E_CHANGED_MODE)return;
        for(auto& root:locations.links) {
            if(!clearPath(root))continue;
            bool desktop=eq(root,known(FOLDERID_Desktop))||eq(root,known(FOLDERID_PublicDesktop));
            std::error_code ec;
            fs::recursive_directory_iterator it(root,fs::directory_options::skip_permission_denied,ec), last;
            for(size_t step=0;!ec&&it!=last&&step<6000;it.increment(ec),++step) {
                auto p=it->path();
                DWORD attr=GetFileAttributesW(p.c_str());
                if(desktop||it.depth()>=5||(attr&FILE_ATTRIBUTE_REPARSE_POINT))it.disable_recursion_pending();
                if((attr&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE))||!eq(p.extension(),L".lnk")) continue;
                IShellLinkW* link=nullptr;
                if(FAILED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&link))))continue;
                IPersistFile* persist=nullptr; wchar_t path[32768]{};
                if(SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&persist)))) {
                    if(SUCCEEDED(persist->Load(p.c_str(),STGM_READ))) link->GetPath(path,32768,nullptr,SLGP_RAWPATH);
                    persist->Release();
                }
                link->Release();
                if(auto c=target(path))addFile({Kind::File,p,{}},c->owner,L"Shortcut",95,c->shared);
            }
        }
    }
    Str recordedOwner(const Trace& t) const {
        Str owner;
        bool file=t.kind==Kind::File||t.kind==Kind::Folder;
        if(!file&&t.kind!=Kind::Key&&t.kind!=Kind::Value)return {};
        for(const auto& app:selected) {
            if(app.id.empty()||app.protectedItem||app.group==Group::Store||app.group==Group::System)continue;
            bool matched=false;
            if(file) {
                for(const auto& dir:dirs)if(dir.owner==app.id&&under(t.path,dir.path)){
                    if(dir.shared)return {};
                    matched=true;
                }
            }else if(!app.regKey.empty()&&eq(t.path,app.regKey)&&t.reg32==app.reg32){
                matched=true;
            }
            if(!matched)for(const auto& name:namesFor(app)){
                if(sameNameElsewhere(app,name)||eq(app.publisher,name))continue;
                List relative{name};
                if(safeComponent(app.publisher)&&!generic(app.publisher))relative.push_back(app.publisher+L"\\"+name);
                for(auto& n:relative) {
                    if(file){
                        for(const auto& root:locations.data)if(under(t.path,root+L"\\"+n))matched=true;
                    }else if(under(t.path,L"HKCU\\Software\\"+n)||under(t.path,L"HKLM\\Software\\"+n))matched=true;
                }
            }
            if(!matched)continue;
            if(!owner.empty()&&owner!=app.id)return {};
            owner=app.id;
        }
        if(owner.empty())return {};
        if(file){
            for(const auto& app:all)if(app.id!=owner&&
                ((!app.folder.empty()&&(under(t.path,app.folder)||under(app.folder,t.path)))||
                 (!app.icon.empty()&&under(app.icon,t.path))))return {};
        }
        return owner;
    }
    void traces(const std::vector<Trace>& changes) {
        std::vector<const Trace*> keys;
        for(const auto& t:changes) {
            if(!t.created||t.path.empty())continue;
            if(!selected.empty()&&!t.snapshot.empty()&&recordedOwner(t).empty())continue;
            if(t.kind==Kind::Key||t.kind==Kind::Value) {keys.push_back(&t); continue;}
            Str owner=selected.size()==1?selected.front().id:Str();
            if(auto c=target(t.path))owner=c->owner;
            bool shared=!selected.empty()&&knownElsewhere(t.path,owner);
            addFile(t,owner,L"Installation log",98,shared);
        }
        std::stable_sort(keys.begin(),keys.end(),[](auto x,auto y){
            if(x->kind!=y->kind)return x->kind==Kind::Key;
            return x->path.size()<y->path.size();
        });
        for(auto t:keys) {
            Str owner=selected.size()==1?selected.front().id:Str();
            for(auto& a:selected) if(eq(a.regKey,t->path)){owner=a.id;break;}
            addKey(*t,owner,L"Installation log",98);
        }
    }
    void components() {
        if(!selected.empty()){
            for(auto& c:componentItems(selected,all)){
                if(component(c.target.kind)&&!seen.count(idOf(c.target)))put(std::move(c));
            }
        }
        if(std::none_of(out.begin(),out.end(),[](auto& i){return i.target.kind==Kind::File||i.target.kind==Kind::Folder;}))
            return;
        ServiceFiles services;
        bool complete=true;
        try {services.read();} catch(DWORD){complete=false;}
        std::set<Str> guarded;
        for(const auto& i:out)if(component(i.target.kind)){
            services.remember(i.target.valueName);
            if(!i.owner.empty())guarded.insert(i.owner);
        }
        for(auto& c:dirs)if(services.uses(c.path,true))guarded.insert(c.owner);
        // A component can be unchecked, protected, or marked for deletion. Keep
        // its program files until a new scan establishes the binary is unused.
        for(auto& i:out){
            if(i.target.kind!=Kind::File&&i.target.kind!=Kind::Folder)continue;
            if(!complete||guarded.count(i.owner)||services.uses(i.target.path,i.target.kind==Kind::Folder)){
                i.allowed=false;i.confidence=0;i.reason=L"Protected";i.validation.reset();
            }
        }
    }
};
bool sameTarget(const Trace& a,const Trace& b) {
    return a.kind==b.kind && a.path==b.path && a.valueName==b.valueName && a.reg32==b.reg32 && a.created==b.created;
}
#include "tracked_cleanup.hpp"

bool removeFile(const Evidence& ev,const Places& places,const fs::path& data,bool allowReboot,
                const Str& sid,const Str& proof,std::vector<Str>& log) {
    auto& t=ev.target;
    const bool dir=t.kind==Kind::Folder;
    if(!data.is_absolute()||under(t.path,data.native())||under(data.native(),t.path)||
       !places.safe(t.path,dir)||!clearPath(t.path)) throw DWORD(ERROR_ACCESS_DENIED);
    auto attr=FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS;
    bool rollback=!sid.empty();
    if(rollback&&(!rollbackSessionId(sid)||!undoPath(places,t.path,dir)))throw DWORD(ERROR_ACCESS_DENIED);
    DWORD access=DELETE|FILE_READ_ATTRIBUTES;
    if(rollback&&!dir)access|=GENERIC_READ;
    File h(CreateFileW(t.path.c_str(),access,rollback?FILE_SHARE_READ:FILE_SHARE_READ|FILE_SHARE_DELETE,
                       nullptr,OPEN_EXISTING,attr,nullptr));
    if(!h) {
        DWORD reason=GetLastError();
        if(rollback||!allowReboot||dir||reason!=ERROR_SHARING_VIOLATION) throw reason;
        File lock(CreateFileW(t.path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
                              nullptr,OPEN_EXISTING,attr,nullptr));
        if(!lock) throw GetLastError();
        BY_HANDLE_FILE_INFORMATION now{};
        if(!fileInfo(lock.h,t.path,false,now)||!sameStamp(now,ev.stamp,false))throw DWORD(ERROR_FILE_INVALID);
        if(!MoveFileExW(t.path.c_str(),nullptr,MOVEFILE_DELAY_UNTIL_REBOOT))throw GetLastError();
        return true;
    }
    BY_HANDLE_FILE_INFORMATION now{};
    if(!fileInfo(h.h,t.path,dir,now)||!sameStamp(now,ev.stamp,dir)) throw DWORD(ERROR_FILE_INVALID);
    if(rollback){
        auto image=fileImage(h.h,t.path,dir,now);
        if(proof.empty()||sha256(image)!=proof)throw DWORD(ERROR_FILE_INVALID);
        Str id=storeImage(data,sid,std::move(image));
        log.push_back(L"FILE BACKUP "+id+L"  "+label(t));
    }
    // Deleting by handle avoids switching targets after the last identity check.
    // For folders Windows enforces emptiness, even if a new child arrived after review.
    FILE_DISPOSITION_INFO remove{TRUE};
    if(!SetFileInformationByHandle(h.h,FileDispositionInfo,&remove,sizeof remove))throw GetLastError();
    return false;
}
void removeRegistration(const Evidence& ev,const fs::path& data,std::vector<Str>& log) {
    auto& t=ev.target; RKey target(t);
    if(!target.valid(t)||capture(t)!=ev.snapshot) throw DWORD(ERROR_INVALID_DATA);
    if(prefix(target.path,classBase)){
        Registration record{ev.registrationRoot,{}};
        if(!record.verify(ev.snapshot))throw DWORD(ERROR_ACCESS_DENIED);
    }
    Str id=writeArchive(data,ev.snapshot);
    log.push_back(L"BACKUP "+id+L"  "+label(t));
    if(capture(t)!=ev.snapshot)throw DWORD(ERROR_INVALID_DATA);
    if(t.kind==Kind::Value) {
        Key k; checked(target.open(k,KEY_SET_VALUE|KEY_QUERY_VALUE));
        checked(RegDeleteValueW(k.h,t.valueName.c_str()));
    } else {
        size_t last=target.path.find_last_of(L'\\');
        if(last==Str::npos)throw DWORD(ERROR_INVALID_NAME);
        Key parent;
        checked(RegOpenKeyExW(target.hive,target.path.substr(0,last).c_str(),0,DELETE|KEY_ENUMERATE_SUB_KEYS|
            KEY_QUERY_VALUE|KEY_SET_VALUE|target.view,&parent.h));
        checked(RegDeleteTreeW(parent.h,target.path.substr(last+1).c_str()));
    }
    if(!ev.registrationRoot.empty())SHChangeNotify(SHCNE_ASSOCCHANGED,SHCNF_IDLIST|SHCNF_FLUSHNOWAIT,nullptr,nullptr);
}
Str errorLine(DWORD code) {
    wchar_t msg[1024]{};
    DWORD n=FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM|FORMAT_MESSAGE_IGNORE_INSERTS,nullptr,code,0,msg,1024,nullptr);
    while(n&&iswspace(msg[n-1]))msg[--n]=0;
    return L"["+std::to_wstring(code)+L"] "+msg;
}
DWORD exceptionCode() {
    try {throw;}
    catch(DWORD code){return code?code:ERROR_GEN_FAILURE;}
    catch(const std::system_error& e){return static_cast<DWORD>(e.code().value());}
    catch(const std::bad_alloc&){return ERROR_NOT_ENOUGH_MEMORY;}
    catch(...){return ERROR_GEN_FAILURE;}
}
}

Str trackedSnapshot(const Trace& t) {
    try {
        if(!t.created||t.path.empty()||t.path.size()>4096||t.path.find(L'\0')!=Str::npos)return {};
        if(t.kind==Kind::File||t.kind==Kind::Folder)return fileProof(t);
        if(t.kind==Kind::Key||t.kind==Kind::Value) {
            if(sensitiveLeaf(t.path.substr(5)))return {};
            return sha256(capture(t));
        }
        return componentProof(t);
    }catch(...){return {};}
}

std::vector<Item> registeredComponents(const std::vector<App>& selected,const std::vector<App>& all) {
    // Resolve against the live catalog. A saved session may refer to a previous
    // installation at another location, even if its product ID was reused.
    std::vector<App> owners;
    std::set<Str> seen;
    for(const auto& candidate:selected) {
        if(candidate.id.empty()||!seen.insert(candidate.id).second)continue;
        auto found=std::find_if(all.begin(),all.end(),[&](const App& a){return a.id==candidate.id;});
        if(found==all.end()||found->protectedItem||found->group==Group::Store||found->group==Group::System||
           found->name.empty()||candidate.name!=found->name||!eq(candidate.folder,found->folder)||
           !eq(candidate.icon,found->icon)||candidate.reg32!=found->reg32||!eq(candidate.regKey,found->regKey))continue;
        owners.push_back(*found);
    }
    if(owners.empty())return {};
    Scanner s(owners,all);
    for(const auto& a:owners)s.app(a,false,true);
    s.extras(true);
    s.components();
    return std::move(s.out);
}

std::vector<Item> scan(const std::vector<App>& selected,const std::vector<App>& all,
                       const std::vector<Trace>& traces,bool entryOnly) {
    Scanner s(selected,all);
    for(auto& a:selected) s.app(a,entryOnly);
    if(!entryOnly){
        s.extras();
        if(selected.empty()||std::any_of(selected.begin(),selected.end(),[](auto& a){
            return !a.protectedItem && a.group!=Group::Store && a.group!=Group::System;
        })) s.traces(traces);
        s.components();
    }
    return std::move(s.out);
}

namespace review {
std::vector<Item> recordedItems(const std::vector<App>& owners,const std::vector<App>& all,
                                const std::vector<Trace>& changes){
    Scanner scope(owners,all);
    for(const auto& a:owners)scope.app(a,false,true);
    auto items=scan({},all,changes);
    bool ordinary=ordinaryToken();
    for(auto& item:items){
        item.owner=scope.recordedOwner(item.target);
        if(item.owner.empty()){
            item.allowed=false;item.confidence=0;item.reason=L"Shared";item.validation.reset();
        }else if(!ordinary&&(item.target.kind==Kind::File||item.target.kind==Kind::Folder)){
            item.allowed=false;item.confidence=0;item.reason=L"Review from a non-elevated account";item.validation.reset();
        }
    }
    return items;
}
Result cleanSelected(const std::vector<Item>& items,const fs::path& dataDir,bool allowReboot,std::vector<Str>& log,
                     const Str& sid) {
    if(items.empty())return {false,L"Nothing selected",ERROR_INVALID_PARAMETER};
    Places places;
    std::vector<const Item*> order;
    uint64_t undoBytes=0;
    std::set<Str> seen;
    for(const auto& i:items){
        auto kind=i.target.kind;
        bool regular=kind==Kind::File||kind==Kind::Folder||kind==Kind::Key||kind==Kind::Value;
        bool ours=std::get_deleter<DeleteEvidence>(i.validation)!=nullptr;
        if(!i.allowed||!i.validation || (!regular&&!component(kind)) || regular!=ours ||
           (regular&&!sameTarget(i.target,static_cast<const Evidence*>(i.validation.get())->target))){
            log.push_back(L"BLOCKED  "+label(i.target));
            return {false,L"Invalid or protected selection",ERROR_ACCESS_DENIED};
        }
        if(!sid.empty()&&(!rollbackSessionId(sid)||i.target.snapshot.empty()||trackedSnapshot(i.target)!=i.target.snapshot)){
            log.push_back(L"STALE  "+label(i.target));
            return {false,L"Changed since tracking",ERROR_FILE_INVALID};
        }
        if(!seen.insert(idOf(i.target)).second)continue;
        if(!sid.empty()&&(kind==Kind::File||kind==Kind::Folder)){
            auto& info=static_cast<const Evidence*>(i.validation.get())->stamp;
            undoBytes+=uint64_t(info.nFileSizeLow)+16384;
            if(undoBytes>256ull*1024*1024)return {false,L"Choose a smaller rollback batch",ERROR_FILE_TOO_LARGE};
        }
        order.push_back(&i);
    }
    if(undoBytes&&!ordinaryToken())return {false,L"Review from a non-elevated account",ERROR_ACCESS_DENIED};
    std::stable_sort(order.begin(),order.end(),[](auto a,auto b){
        auto rank=[](auto kind){return component(kind)?0:kind==Kind::File?1:kind==Kind::Folder?2:3;};
        int x=rank(a->target.kind),y=rank(b->target.kind);
        if(x!=y)return x<y;
        return a->target.path.size()>b->target.path.size();
    });
    DWORD firstError=0;
    size_t removed=0,deferred=0,failed=0;
    ServiceFiles services;
    bool haveReferences=false;
    for(auto i:order){
        auto description=label(i->target);
        try {
            if(component(i->target.kind)){
                Result result=removeComponent(*i,dataDir,log);
                if(!result.ok||result.reboot) {
                    result.ok=false;
                    log.push_back(L"STOP  "+description+L"  "+result.message);
                    return result;
                }
                ++removed;
                continue;
            }
            const auto& ev=*static_cast<const Evidence*>(i->validation.get());
            bool later=false;
            if(i->target.kind==Kind::Key||i->target.kind==Kind::Value) {
                if(!sid.empty()&&sha256(ev.snapshot)!=i->target.snapshot)throw DWORD(ERROR_INVALID_DATA);
                removeRegistration(ev,dataDir,log);
            }
            else {
                if(!haveReferences){services.read();haveReferences=true;}
                if(services.uses(i->target.path,i->target.kind==Kind::Folder))throw DWORD(ERROR_SERVICE_EXISTS);
                later=removeFile(ev,places,dataDir,allowReboot,sid,i->target.snapshot,log);
            }
            log.push_back((later?L"REBOOT  ":L"OK  ")+description);
            if(later)++deferred;else ++removed;
        } catch(...) {
            DWORD code=exceptionCode();
            if(!firstError)firstError=code;
            ++failed;
            log.push_back(L"ERROR  "+errorLine(code)+L"  "+description);
            if(!sid.empty()||component(i->target.kind)||(!haveReferences&&(i->target.kind==Kind::File||i->target.kind==Kind::Folder)))
                return {false,errorLine(code),code};
        }
    }
    return {!firstError,L"Removed: "+std::to_wstring(removed)+L"   Reboot: "+std::to_wstring(deferred)+
            L"   Skipped: "+std::to_wstring(failed),firstError,deferred!=0};
}
} // namespace review
Result clean(const std::vector<Item>& items,const fs::path& dataDir,bool allowReboot,std::vector<Str>& log) {
    return review::cleanSelected(items,dataDir,allowReboot,log,{});
}
std::vector<Backup> backups(const fs::path& dataDir) {
    std::vector<Backup> records;
    auto root=archive(dataDir);
    if(!clearPath(root))return records;
    std::error_code ec;
    fs::directory_iterator it(root,fs::directory_options::skip_permission_denied,ec), last;
    for(;!ec&&it!=last;it.increment(ec)) {
        auto p=it->path();
        if(!eq(p.extension(),L".pgb"))continue;
        try {
            auto id=p.stem().native();
            auto bytes=readArchive(dataDir,id);
            Str description;
            if(isUndoImage(bytes))description=parseImage(bytes).path;
            else{Reader reader{bytes};description=label(decode(reader));}
            WIN32_FILE_ATTRIBUTE_DATA attrs{};
            if(!GetFileAttributesExW(p.c_str(),GetFileExInfoStandard,&attrs))continue;
            FILETIME local{}; SYSTEMTIME tm{};
            if(!FileTimeToLocalFileTime(&attrs.ftLastWriteTime,&local)||!FileTimeToSystemTime(&local,&tm))continue;
            wchar_t date[48]{};
            swprintf_s(date,L"%04u-%02u-%02u %02u:%02u:%02u",tm.wYear,tm.wMonth,tm.wDay,tm.wHour,tm.wMinute,tm.wSecond);
            records.push_back({id,date,std::move(description)});
        } catch(...) { continue; }
    }
    std::sort(records.begin(),records.end(),[](auto& a,auto& b){return a.date>b.date;});
    return records;
}
Result restore(const Str& id,const fs::path& dataDir,std::vector<Str>& log) {
    try {
        auto bytes=readArchive(dataDir,id);
        if(isUndoImage(bytes)){
            restoreImage(bytes,dataDir);
            auto path=parseImage(bytes).path;
            log.push_back(L"RESTORED "+id+L"  "+path);
            return {true,L"Restored: "+path};
        }
        applyBackup(bytes,false);
        Reader reader{bytes}; auto t=decode(reader);
        applyBackup(bytes,true);
        if(capture(t)!=bytes)throw DWORD(ERROR_INVALID_DATA);
        if(prefix(RKey(t).path,classBase))SHChangeNotify(SHCNE_ASSOCCHANGED,SHCNF_IDLIST|SHCNF_FLUSHNOWAIT,nullptr,nullptr);
        log.push_back(L"RESTORED "+id+L"  "+label(t));
        return {true,L"Restored: "+label(t)};
    }catch(...) {
        auto code=exceptionCode();
        auto msg=errorLine(code);
        log.push_back(L"ERROR "+id+L"  "+msg);
        return {false,msg,code};
    }
}
}
