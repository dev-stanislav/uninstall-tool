#include "shared.hpp"

#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <taskschd.h>
#include <winver.h>
#include <wbemidl.h>
#include <xmllite.h>
#include <shlwapi.h>
#include <winrt/base.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Management.Deployment.h>

#include <algorithm>
#include <cwchar>
#include <map>
#include <set>
#include <thread>
#include <utility>

#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"windowsapp.lib")
#pragma comment(lib,"shell32.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"oleaut32.lib")
#pragma comment(lib,"taskschd.lib")
#pragma comment(lib,"uuid.lib")
#pragma comment(lib,"version.lib")
#pragma comment(lib,"user32.lib")
#pragma comment(lib,"wbemuuid.lib")
#pragma comment(lib,"xmllite.lib")
#pragma comment(lib,"shlwapi.lib")

namespace purge {
#if defined(PURGE_CATALOG_TEST)
// Test builds never use either real Startup folder for shortcut operations.
fs::path catalogFixtureFolder;
#endif
namespace {
namespace model = winrt::Windows::ApplicationModel;
namespace deploy = winrt::Windows::Management::Deployment;
constexpr auto uninstallBase = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
constexpr auto runBase = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\";
constexpr auto legacyParkingBase = L"Software\\Purge\\DisabledStartup\\";
constexpr auto parkingBase = L"Software\\uninstall-tool\\DisabledStartup\\";
constexpr auto backupBase = L"Software\\uninstall-tool\\RemovedStartup\\";

struct ComScope {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    ~ComScope() { if (SUCCEEDED(hr)) CoUninitialize(); }
};
struct Handle {
    HANDLE h = nullptr;
    ~Handle(){ if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
};
struct Key {
    HKEY h = nullptr;
    Key() = default;
    Key(HKEY root, const Str& sub, REGSAM mask = KEY_READ) {
        RegOpenKeyExW(root,sub.c_str(),0,mask,&h);
    }
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    ~Key(){ if (h) RegCloseKey(h); }
};
struct CI {
    bool operator()(const Str& a, const Str& b) const {
        return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE) == CSTR_LESS_THAN;
    }
};
bool same(const Str& a, const Str& b) {
    return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE) == CSTR_EQUAL;
}
bool starts(const Str& s, const Str& prefix) {
    return s.size()>=prefix.size() && same(s.substr(0,prefix.size()),prefix);
}
Str strip(const Str& v){
    auto first = v.find_first_not_of(L" \r\n\t");
    return first==Str::npos ? Str() : v.substr(first,v.find_last_not_of(L" \r\n\t")-first+1);
}
Str unquoted(const Str& s) {
    auto value = strip(s);
    if(value.size()>=2 && value.front()==L'"' && value.back()==L'"') return value.substr(1,value.size()-2);
    return value;
}
Str expand(const Str& s){
    if (s.find(L'%')==Str::npos) return s;
    DWORD needed = ExpandEnvironmentStringsW(s.c_str(),nullptr,0);
    if (!needed || needed > 32768) return {};
    Str out(needed,0);
    DWORD written = ExpandEnvironmentStringsW(s.c_str(),out.data(),needed);
    if (!written || written > needed) return {};
    out.resize(written-1);
    return out;
}
bool localPath(const Str& v){
    if(v.size()<3 || !iswalpha(v[0]) || v[1]!=L':' || (v[2]!=L'\\'&&v[2]!=L'/')
        || v.find(L':',2)!=Str::npos || v.find_first_of(L"<>\r\n\"|*?")!=Str::npos) return false;
    return GetDriveTypeW(v.substr(0,3).c_str())!=DRIVE_REMOTE;
}
bool existsFile(const Str& v) {
    if(!localPath(v)) return false;
    DWORD attr = GetFileAttributesW(v.c_str());
    return attr!=INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}
Str knownFolder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    if (FAILED(SHGetKnownFolderPath(id,KF_FLAG_DONT_VERIFY,nullptr,&p))) return {};
    Str r(p); CoTaskMemFree(p); return r;
}
Str systemDir(){
    wchar_t buf[MAX_PATH+1]{};
    UINT len=GetSystemDirectoryW(buf,MAX_PATH+1);
    return (len && len<=MAX_PATH) ? Str(buf,len) : Str{};
}
Result failure(DWORD code, const Str& what) {
    wchar_t text[1024]{};
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM|FORMAT_MESSAGE_IGNORE_INSERTS,nullptr,code,0,
                   text,static_cast<DWORD>(std::size(text)),nullptr);
    return {false, what + L" (" + std::to_wstring(code) + L") " + strip(text),code,
            false,code==ERROR_CANCELLED || code==ERROR_INSTALL_USEREXIT};
}

struct TextValue {
    DWORD type = 0;
    Str text;
    bool present = false;
};
TextValue value(HKEY key, const wchar_t* name){
    if(!key) return {};
    DWORD type=0,bytes=0;
    if(RegQueryValueExW(key,name,nullptr,&type,nullptr,&bytes)!=ERROR_SUCCESS ||
       (type!=REG_SZ && type!=REG_EXPAND_SZ) || bytes > 65536 || bytes % 2) return {};
    Str out(bytes/sizeof(wchar_t)+1,0);
    if(RegQueryValueExW(key,name,nullptr,&type,reinterpret_cast<BYTE*>(out.data()),&bytes)!=ERROR_SUCCESS ||
       (type!=REG_SZ && type!=REG_EXPAND_SZ) || bytes % 2) return {};
    out.resize(bytes/sizeof(wchar_t));
    while(!out.empty() && !out.back()) out.pop_back();
    if(out.find(L'\0')!=Str::npos) return {};
    return {type,std::move(out),true};
}
Str text(HKEY h, const wchar_t* name) { return strip(value(h,name).text); }
DWORD number(HKEY key, const wchar_t* name) {
    DWORD v=0, n=sizeof(v);
    return RegGetValueW(key,nullptr,name,RRF_RT_REG_DWORD,nullptr,&v,&n)==ERROR_SUCCESS ? v : 0;
}
Str isoDate(const Str& s) {
    if (s.size()!=8 || s.find_first_not_of(L"0123456789")!=Str::npos) return {};
    SYSTEMTIME st{}; FILETIME ft{};
    st.wYear=static_cast<WORD>(_wtoi(s.substr(0,4).c_str()));
    st.wMonth=static_cast<WORD>(_wtoi(s.substr(4,2).c_str()));
    st.wDay=static_cast<WORD>(_wtoi(s.substr(6).c_str()));
    if(!SystemTimeToFileTime(&st,&ft)) return {};
    return s.substr(0,4)+L"-"+s.substr(4,2)+L"-"+s.substr(6);
}
Str localDate(int64_t ticks) {
    if(ticks<=0) return {};
    ULARGE_INTEGER t{}; t.QuadPart=static_cast<ULONGLONG>(ticks);
    FILETIME ft{t.LowPart,t.HighPart}, local{};
    SYSTEMTIME st{}; wchar_t buf[20]{};
    if(!FileTimeToLocalFileTime(&ft,&local)||!FileTimeToSystemTime(&local,&st)) return {};
    swprintf_s(buf,L"%04u-%02u-%02u",st.wYear,st.wMonth,st.wDay);
    return buf;
}
bool isGuid(const Str& s){
    if(s.size()!=38 || s.front()!=L'{' || s.back()!=L'}') return false;
    GUID id{};
    return SUCCEEDED(CLSIDFromString(s.c_str(),&id));
}
struct Command { Str target, args; };
Command splitCommand(const Str& raw){
    Str s=strip(raw);
    if (s.empty() || s.find_first_of(L"\r\n")!=Str::npos) return {};
    Str target,args;
    if(s.front()==L'"'){
        auto end=s.find(L'"',1);
        if(end==Str::npos || end==1) return {};
        target = s.substr(1,end-1);
        args=strip(s.substr(end+1));
    } else {
        size_t end=s.find_first_of(L" \t");
        if(s.size()>=3 && (s[1]==L':' || s[0]==L'%')){
            for(size_t i=s.find(L'.'); i!=Str::npos; i=s.find(L'.',i+1)){
                if(i+4<=s.size() && same(s.substr(i,4),L".exe") && (i+4==s.size() || iswspace(s[i+4]))){
                    end=i+4; break;
                }
            }
        }
        target=s.substr(0,end);
        if(end!=Str::npos) args=strip(s.substr(end));
    }
    target=expand(target);
    for(const auto* base:{L"msiexec",L"rundll32",L"regsvr32",L"control"}){
        Str file=Str(base)+L".exe";
        if(same(target,base)||same(target,file)){ target=systemDir()+L"\\"+file; break; }
    }
    return {std::move(target),std::move(args)};
}
void iconFields(App& a, Str s) {
    if(!s.empty() && s.front()==L'@') s.erase(s.begin());
    auto pos=s.rfind(L',');
    if(pos!=Str::npos && pos+1<s.size()){
        Str index=strip(s.substr(pos+1));
        wchar_t* end=nullptr;
        errno=0;
        long n=wcstol(index.c_str(),&end,10);
        if(!index.empty() && end && !*end && errno!=ERANGE && n!=LONG_MIN){
            s=s.substr(0,pos); a.iconIndex=static_cast<int>(n);
        }
    }
    Str path=expand(unquoted(s));
    if(localPath(path)) a.icon=std::move(path);
    if(a.icon.empty() && !a.msi){
        auto cmd=splitCommand(a.command);
        if(localPath(cmd.target) && !starts(cmd.target,systemDir()+L"\\")) {
            a.icon=std::move(cmd.target);
            a.iconIndex=0;
        }
    }
}
struct Hive {
    HKEY root;
    const wchar_t* alias;
    REGSAM view;
    Str label() const { return Str(alias)+(view==KEY_WOW64_32KEY?L"32":L"64"); }
    bool is32() const { return view==KEY_WOW64_32KEY; }
};
const Hive machine64{HKEY_LOCAL_MACHINE,L"HKLM",KEY_WOW64_64KEY};
const Hive machine32{HKEY_LOCAL_MACHINE,L"HKLM",KEY_WOW64_32KEY};
const Hive user64{HKEY_CURRENT_USER,L"HKCU",KEY_WOW64_64KEY};
const Hive hives[] = {user64,machine64,machine32};

bool desktopRecord(const Hive& hive,const Str& leaf, App& a){
    if(leaf.empty() || leaf.find(L'\\')!=Str::npos) return false;
    Str sub=Str(uninstallBase)+L"\\"+leaf;
    Key k(hive.root,sub,KEY_READ|hive.view);
    if(!k.h) return false;
    a.name=text(k.h,L"DisplayName");
    if(a.name.empty()) return false;
    a.id=hive.label()+L"\\"+sub;
    a.reg32=hive.is32();
    a.regKey=Str(hive.alias)+L"\\"+sub;
    a.command=text(k.h,L"UninstallString");
    if(a.command.empty()) a.command=text(k.h,L"QuietUninstallString");
    a.version=text(k.h,L"DisplayVersion");
    a.publisher=text(k.h,L"Publisher");
    a.bytes=uint64_t(number(k.h,L"EstimatedSize"))*1024;
    a.date=isoDate(text(k.h,L"InstallDate"));
    a.folder=expand(unquoted(text(k.h,L"InstallLocation")));
    if(!localPath(a.folder)) a.folder.clear();
    while(a.folder.size()>3 && (a.folder.back()==L'\\'||a.folder.back()==L'/')) a.folder.pop_back();
    a.msi=number(k.h,L"WindowsInstaller")==1 && isGuid(leaf);
    if(a.msi) a.command=L"\""+systemDir()+L"\\msiexec.exe\" /x "+leaf+L" /norestart";
    Str type=text(k.h,L"ReleaseType");
    if(!text(k.h,L"ParentKeyName").empty() || !text(k.h,L"ParentDisplayName").empty() ||
       same(type,L"Hotfix") || same(type,L"Service Pack") || same(type,L"Security Update") ||
       same(type,L"Update") || same(type,L"Update Rollup") || same(type,L"Critical Update"))
       a.group=Group::System;
    else if(number(k.h,L"SystemComponent") || a.command.empty() || number(k.h,L"NoRemove"))
       a.group=Group::Hidden;
    a.protectedItem=number(k.h,L"NoRemove")!=0 || a.group==Group::System;
    iconFields(a,text(k.h,L"DisplayIcon"));
    return true;
}
void classicApps(const Hive& hive,std::vector<App>& items) {
    Key base(hive.root,uninstallBase,KEY_READ|hive.view);
    if(!base.h) return;
    for(DWORD i=0; i<200000; ++i){
        wchar_t leaf[256]{}; DWORD n=static_cast<DWORD>(std::size(leaf));
        LONG e=RegEnumKeyExW(base.h,i,leaf,&n,nullptr,nullptr,nullptr,nullptr);
        if(e==ERROR_NO_MORE_ITEMS) break;
        if(e==ERROR_MORE_DATA) continue;
        if(e!=ERROR_SUCCESS) break;
        App a;
        if(desktopRecord(hive,Str(leaf,n),a)) items.push_back(std::move(a));
    }
}

bool storeProtected(const model::Package& pkg){
    try {
        return pkg.IsFramework() || pkg.IsResourcePackage() || pkg.IsBundle() ||
               pkg.SignatureKind()==model::PackageSignatureKind::System;
    } catch(const winrt::hresult_error&){ return true; }
}

// The package's block map reports uncompressed content bytes. No recursive scan,
// network access, or per-file reads are necessary. A missing map means unknown.
uint64_t contentSize(const Str& dir) {
    if(!localPath(dir)) return 0;
    Str map=dir+L"\\AppxBlockMap.xml";
    WIN32_FILE_ATTRIBUTE_DATA attr{};
    if(!GetFileAttributesExW(map.c_str(),GetFileExInfoStandard,&attr) || attr.nFileSizeHigh ||
       attr.nFileSizeLow>16*1024*1024 || (attr.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)) return 0;
    winrt::com_ptr<IStream> stream;
    winrt::com_ptr<IXmlReader> reader;
    if(FAILED(SHCreateStreamOnFileEx(map.c_str(),STGM_READ|STGM_SHARE_DENY_WRITE,
               FILE_ATTRIBUTE_NORMAL,FALSE,nullptr,stream.put())) ||
       FAILED(CreateXmlReader(IID_PPV_ARGS(reader.put()),nullptr)) ||
       FAILED(reader->SetProperty(XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit)) ||
       FAILED(reader->SetInput(stream.get()))) return 0;
    uint64_t total=0;
    XmlNodeType type;
    HRESULT hr;
    while((hr=reader->Read(&type))==S_OK){
        if(type!=XmlNodeType_Element) continue;
        const wchar_t* tag=nullptr;
        if(FAILED(reader->GetLocalName(&tag,nullptr)) || !tag || wcscmp(tag,L"File")) continue;
        if(reader->MoveToAttributeByName(L"Size",nullptr)!=S_OK) return 0;
        const wchar_t* value=nullptr; UINT n=0;
        if(FAILED(reader->GetValue(&value,&n)) || !n || n>20) return 0;
        uint64_t bytes=0;
        for(UINT i=0;i<n;++i){
            if(value[i]<L'0' || value[i]>L'9') return 0;
            unsigned digit=value[i]-L'0';
            if(bytes>(UINT64_MAX-digit)/10) return 0;
            bytes=bytes*10+digit;
        }
        if(UINT64_MAX-total<bytes) return 0;
        total+=bytes;
        if(FAILED(reader->MoveToElement())) return 0;
    }
    return hr==S_FALSE ? total : 0;
}

// Start the local hotfix query before Store discovery so they can overlap.
// Older, slow or restricted WMI providers must not block the program catalogue.
struct Hotfixes {
    winrt::com_ptr<IWbemServices> services;
    winrt::com_ptr<IEnumWbemClassObject> rows;
    ULONGLONG deadline=0;
    void begin(){
        deadline=GetTickCount64()+4400;
        winrt::com_ptr<IWbemLocator> loc;
        if(FAILED(CoCreateInstance(CLSID_WbemLocator,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(loc.put())))) return;
        BSTR space=SysAllocString(L"ROOT\\CIMV2");
        if(!space) return;
        HRESULT hr=loc->ConnectServer(space,nullptr,nullptr,nullptr,WBEM_FLAG_CONNECT_USE_MAX_WAIT,nullptr,nullptr,services.put());
        SysFreeString(space);
        if(FAILED(hr) || !services) return;
        hr=CoSetProxyBlanket(services.get(),RPC_C_AUTHN_WINNT,RPC_C_AUTHZ_NONE,nullptr,
                            RPC_C_AUTHN_LEVEL_CALL,RPC_C_IMP_LEVEL_IMPERSONATE,nullptr,EOAC_NONE);
        if(FAILED(hr)) return;
        BSTR language=SysAllocString(L"WQL");
        BSTR query=SysAllocString(L"SELECT HotFixID,Description,InstalledOn FROM Win32_QuickFixEngineering");
        if(language && query)
            services->ExecQuery(language,query,WBEM_FLAG_FORWARD_ONLY|WBEM_FLAG_RETURN_IMMEDIATELY,nullptr,rows.put());
        SysFreeString(query); SysFreeString(language);
    }
    static Str read(IWbemClassObject* row,const wchar_t* field){
        VARIANT value{};
        Str v;
        if(SUCCEEDED(row->Get(field,0,&value,nullptr,nullptr)) && value.vt==VT_BSTR && value.bstrVal)
            v=value.bstrVal;
        VariantClear(&value);
        return strip(v);
    }
    void append(std::vector<App>& items){
        if(!rows) return;
        for(unsigned i=0;i<4096;++i){
            auto now=GetTickCount64();
            winrt::com_ptr<IWbemClassObject> row; ULONG count=0;
            if(FAILED(rows->Next(now>=deadline?0:static_cast<long>(deadline-now),1,row.put(),&count)) || !count || !row) break;
            Str kb=read(row.get(),L"HotFixID");
            if(!starts(kb,L"KB") || kb.size()<4 || kb.find_first_not_of(L"0123456789",2)!=Str::npos) continue;
            App a;
            a.id=L"WindowsUpdate:"+kb; a.name=read(row.get(),L"Description");
            if(a.name.empty()) a.name=L"Windows Update";
            a.name+=L" ("+kb+L")";
            a.version=kb; a.publisher=L"Microsoft"; a.protectedItem=true; a.group=Group::System;
            Str date=read(row.get(),L"InstalledOn");
            unsigned month=0,day=0,year=0;
            if(swscanf_s(date.c_str(),L"%u/%u/%u",&month,&day,&year)==3 && month<=12 && day<=31 && year<=9999){
                wchar_t buf[16]; swprintf_s(buf,L"%04u%02u%02u",year,month,day); a.date=isoDate(buf);
            }
            items.push_back(std::move(a));
        }
    }
};
void storeApps(std::vector<App>& items){
    ComScope scope;
    try {
        deploy::PackageManager manager;
        for(auto const& pkg:manager.FindPackagesForUserWithPackageTypes(L"",deploy::PackageTypes::Main)){
            try {
                App a;
                auto id=pkg.Id();
                a.package=id.FullName().c_str();
                if(a.package.empty()) continue;
                a.id=L"Store:"+a.package;
                a.protectedItem=storeProtected(pkg);
                a.group=a.protectedItem?Group::System:Group::Store;
                auto v=id.Version();
                a.version=std::to_wstring(v.Major)+L"."+std::to_wstring(v.Minor)+L"."+
                          std::to_wstring(v.Build)+L"."+std::to_wstring(v.Revision);
                try { a.name=pkg.DisplayName().c_str(); } catch(const winrt::hresult_error&){}
                if(a.name.empty() || starts(a.name,L"ms-resource:")) a.name=id.Name().c_str();
                try { a.publisher=pkg.PublisherDisplayName().c_str(); } catch(const winrt::hresult_error&){}
                try { a.folder=pkg.InstalledLocation().Path().c_str(); } catch(const winrt::hresult_error&){}
                a.bytes=contentSize(a.folder);
                try { a.date=localDate(pkg.InstalledDate().time_since_epoch().count()); } catch(const winrt::hresult_error&){}
                try {
                    auto logo=pkg.Logo();
                    if(logo && same(logo.SchemeName().c_str(),L"file")){
                        auto path=winrt::Windows::Foundation::Uri::UnescapeComponent(logo.Path());
                        Str icon(path.c_str());
                        if(icon.size()>3 && icon[0]==L'/' && icon[2]==L':') icon.erase(0,1);
                        std::replace(icon.begin(),icon.end(),L'/',L'\\');
                        if(existsFile(icon)) a.icon=std::move(icon);
                    }
                } catch(const winrt::hresult_error&){}
                items.push_back(std::move(a));
            } catch(const winrt::hresult_error&){}
        }
    } catch(const winrt::hresult_error& e){
        OutputDebugStringW((Str(L"uninstall-tool: Store enumeration failed. ")+e.message().c_str()+L"\n").c_str());
    }
}
Result removeStore(const App& a) {
    ComScope scope;
    if(a.package.empty()||a.protectedItem||a.id!=L"Store:"+a.package)
        return failure(ERROR_ACCESS_DENIED,L"Protected or stale Store package");
    try {
        deploy::PackageManager manager;
        auto pkg=manager.FindPackageForUser(L"",a.package);
        if(!pkg || !same(pkg.Id().FullName().c_str(),a.package)) return failure(ERROR_NOT_FOUND,L"Package changed");
        if(storeProtected(pkg)) return failure(ERROR_ACCESS_DENIED,L"Protected package");
        auto result=manager.RemovePackageAsync(a.package).get();
        if(FAILED(result.ExtendedErrorCode())) return failure(result.ExtendedErrorCode(),result.ErrorText().c_str());
        if(manager.FindPackageForUser(L"",a.package)) return failure(ERROR_BUSY,L"Package still registered");
        return {true,L"Store package removed"};
    } catch(const winrt::hresult_error& ex){
        return failure(ex.code(),ex.message().c_str());
    }
}
} // namespace

std::vector<App> inventory(bool includeStore) {
    std::vector<App> apps;
    ComScope scope;
    Hotfixes updates;
    if(includeStore) updates.begin();
    for(auto& hive : hives) classicApps(hive,apps);
    if(includeStore){storeApps(apps);updates.append(apps);}
    std::sort(apps.begin(),apps.end(),[](const App& a,const App& b){
        return same(a.name,b.name)? CI{}(a.id,b.id):CI{}(a.name,b.name);
    });
    apps.erase(std::unique(apps.begin(),apps.end(),[](const App& a,const App& b){
        return same(a.id,b.id);
    }),apps.end());
    return apps;
}
} // namespace purge

namespace purge {
namespace {
bool refreshApp(const App& before, App& fresh, Hive& hive, Str& leaf){
    for(auto const& scope:hives){
        Str prefix=scope.label()+L"\\"+uninstallBase+L"\\";
        if(!starts(before.id,prefix)) continue;
        leaf=before.id.substr(prefix.size()); hive=scope;
        if(!desktopRecord(scope,leaf,fresh)) return false;
        return fresh.id==before.id && fresh.name==before.name && fresh.command==before.command &&
               fresh.folder==before.folder && fresh.version==before.version &&
               fresh.publisher==before.publisher && fresh.msi==before.msi && fresh.regKey==before.regKey;
    }
    return false;
}
bool unsafeCommandHost(const Str& path){
    const Str file=fs::path(path).filename().wstring();
    for(const auto* name:{L"cmd.exe",L"powershell.exe",L"pwsh.exe",L"wscript.exe",L"cscript.exe",
        L"mshta.exe",L"reg.exe",L"regsvr32.exe",L"rundll32.exe",L"control.exe",L"explorer.exe",
        L"runas.exe",L"schtasks.exe",L"wmic.exe",L"forfiles.exe",L"msbuild.exe",L"conhost.exe"})
        if(same(file,name)) return true;
    return false;
}
bool elevatedProcess(){
    Handle token;
    TOKEN_ELEVATION elevation{}; DWORD size=0;
    return !OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h) ||
           !GetTokenInformation(token.h,TokenElevation,&elevation,sizeof(elevation),&size) ||
           elevation.TokenIsElevated!=0;
}
Result uninstallClassic(const App& before){
    Hive hive=user64; Str leaf; App a;
    if(!refreshApp(before,a,hive,leaf)) return failure(ERROR_INVALID_DATA,L"Application changed; refresh inventory");
    if(a.protectedItem || a.command.empty()) return failure(ERROR_ACCESS_DENIED,L"Protected or missing uninstaller");
    if(hive.root==HKEY_CURRENT_USER && elevatedProcess())
        return failure(ERROR_ACCESS_DENIED,L"Run uninstall-tool without elevation to remove a per-user application");
    auto cmd=splitCommand(a.command);
    if(!same(fs::path(cmd.target).extension().wstring(),L".exe") || !existsFile(cmd.target))
        return failure(ERROR_FILE_NOT_FOUND,L"An absolute, local uninstaller EXE is required");
    if(unsafeCommandHost(cmd.target))
        return failure(ERROR_ACCESS_DENIED,L"Use Windows Apps settings for a shell-based uninstaller");
    if(same(fs::path(cmd.target).filename().wstring(),L"msiexec.exe")){
        if(!a.msi) {
            // Some vendors register MSI products without the WindowsInstaller value.
            Str args=strip(cmd.args);
            if(args.size()<3 || (!starts(args,L"/I") && !starts(args,L"/X")))
                return failure(ERROR_INVALID_PARAMETER,L"Unsupported MSI uninstall command");
            Str guid=strip(args.substr(2));
            if(guid.size()<38 || !isGuid(guid.substr(0,38)) || (guid.size()>38&&!iswspace(guid[38])))
                return failure(ERROR_INVALID_PARAMETER,L"Missing MSI product code");
            guid.resize(38);
            if(isGuid(leaf)&&!same(guid,leaf)) return failure(ERROR_INVALID_DATA,L"MSI product code mismatch");
            cmd.args=L"/x "+guid+L" /norestart";
            cmd.target=systemDir()+L"\\msiexec.exe";
            a.msi=true;
        }
    }
    auto parent=fs::path(cmd.target).parent_path().wstring();
    Str command=L"\""+cmd.target+L"\" "+cmd.args;
    STARTUPINFOW info{}; info.cb=sizeof(info); PROCESS_INFORMATION pi{};
    // Pin the executable instead of resolving an unquoted string through the shell.
    // Respect manifests of machine-wide uninstallers. The normal shell prompt
    // remains under Windows control. Never elevate uninstall-tool or a user registry entry.
    if(!CreateProcessW(cmd.target.c_str(),command.data(),nullptr,nullptr,FALSE,0,nullptr,parent.c_str(),&info,&pi)){
        const DWORD error=GetLastError();
        if(error!=ERROR_ELEVATION_REQUIRED||hive.root!=HKEY_LOCAL_MACHINE)
            return failure(error,L"Uninstaller launch failed");
        SHELLEXECUTEINFOW launch{};
        launch.cbSize=sizeof(launch);
        launch.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC|SEE_MASK_FLAG_NO_UI;
        launch.lpVerb=L"open";
        launch.lpFile=cmd.target.c_str();
        launch.lpParameters=cmd.args.empty()?nullptr:cmd.args.c_str();
        launch.lpDirectory=parent.c_str();
        launch.nShow=SW_SHOWNORMAL;
        if(!ShellExecuteExW(&launch))return failure(GetLastError(),L"Uninstaller launch failed");
        if(!launch.hProcess)return failure(ERROR_INVALID_HANDLE,L"No uninstaller process handle");
        pi.hProcess=launch.hProcess;
    }
    Handle process{pi.hProcess}, thread{pi.hThread};
    DWORD wait=WaitForSingleObject(process.h,INFINITE);
    if(wait!=WAIT_OBJECT_0) return failure(GetLastError(),L"Uninstaller wait failed");
    DWORD code=0;
    if(!GetExitCodeProcess(process.h,&code)) return failure(GetLastError(),L"No uninstaller exit code");
    if(a.msi && (code==ERROR_SUCCESS_REBOOT_INITIATED || code==ERROR_SUCCESS_REBOOT_REQUIRED))
        return {true,L"Reboot required",code,true};
    if(code!=ERROR_SUCCESS) return failure(code,L"Uninstaller exited");
    // A bootstrapper can exit before its helper. Do not authorize cleanup on that basis.
    Str sub=Str(uninstallBase)+L"\\"+leaf;
    for(int i=0;i<=12;++i) {
        Key probe;
        auto status=RegOpenKeyExW(hive.root,sub.c_str(),0,KEY_READ|hive.view,&probe.h);
        if(status==ERROR_FILE_NOT_FOUND || status==ERROR_PATH_NOT_FOUND) return {true,L"Uninstalled"};
        if(status!=ERROR_SUCCESS) return failure(status,L"Cannot verify uninstall");
        if(i<12) Sleep(250);
    }
    return failure(ERROR_BUSY,L"Removal unconfirmed; registration still present");
}

Str fullNameOf(const Str& path){
    if(!localPath(path)) return {};
    Handle f{CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                         nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr)};
    if(f.h==INVALID_HANDLE_VALUE) return {};
    Str buf(32768,0);
    DWORD n=GetFinalPathNameByHandleW(f.h,buf.data(),static_cast<DWORD>(buf.size()),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(!n || n>=buf.size()) return {};
    buf.resize(n);
    if(starts(buf,L"\\\\?\\")) buf.erase(0,4);
    return localPath(buf)?buf:Str();
}
bool within(const Str& path,const Str& root){
    return !root.empty() && (same(path,root)||starts(path,root+L"\\"));
}
bool processRootAllowed(const Str& folder){
    if(folder.size()<=3 || fs::path(folder).parent_path()==fs::path(folder).root_path()) return false;
    Str windows=knownFolder(FOLDERID_Windows);
    if(windows.empty() || within(folder,windows)) return false;
    for(auto& id: {FOLDERID_ProgramFiles,FOLDERID_ProgramFilesX86,FOLDERID_ProgramData,FOLDERID_Profile,
        FOLDERID_Desktop,FOLDERID_Downloads,FOLDERID_RoamingAppData,FOLDERID_LocalAppData,
        FOLDERID_ProgramFilesCommon,FOLDERID_ProgramFilesCommonX86}){
        Str root=knownFolder(id);
        if(!root.empty() && within(root,folder)) return false;
    }
    return !same(folder,knownFolder(FOLDERID_LocalAppData)+L"\\Programs");
}
bool matchesProcess(DWORD pid,const Str& folder,Str& name) {
    if(pid==GetCurrentProcessId() || pid<=4) return false;
    DWORD currentSession{},session{};
    if(!ProcessIdToSessionId(GetCurrentProcessId(),&currentSession) ||
       !ProcessIdToSessionId(pid,&session) || session!=currentSession) return false;
    Handle h{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid)};
    if(!h.h) return false;
    Str image(32768,0); DWORD n=static_cast<DWORD>(image.size());
    if(!QueryFullProcessImageNameW(h.h,0,image.data(),&n)) return false;
    image.resize(n);
    if(!within(image,folder) || !within(fullNameOf(image),folder)) return false;
    name=fs::path(image).filename().wstring();
    return true;
}
struct CloseRequest {
    Str folder;
    std::map<DWORD,Str> pids;
    unsigned count=0;
};
BOOL CALLBACK sendClose(HWND hwnd, LPARAM param){
    auto& req=*reinterpret_cast<CloseRequest*>(param);
    if(!IsWindowVisible(hwnd) || GetWindow(hwnd,GW_OWNER)) return TRUE;
    DWORD pid=0;
    GetWindowThreadProcessId(hwnd,&pid);
    auto it=req.pids.find(pid);
    if(it==req.pids.end()) return TRUE;
    Str name;
    if(matchesProcess(pid,req.folder,name) && same(name,it->second)){
        DWORD now=0; GetWindowThreadProcessId(hwnd,&now);
        if(pid==now && PostMessageW(hwnd,WM_CLOSE,0,0)) ++req.count;
    }
    return TRUE;
}
} // namespace

Result uninstall(const App& app){
    try{
        if(app.protectedItem || app.group==Group::System) return failure(ERROR_ACCESS_DENIED,L"Protected component");
        if(app.group!=Group::Store) return uninstallClassic(app);
        APTTYPE type{}; APTTYPEQUALIFIER qualifier{};
        if(SUCCEEDED(CoGetApartmentType(&type,&qualifier)) && (type==APTTYPE_STA || type==APTTYPE_MAINSTA)){
            Result result;
            std::thread worker([&]{
                try{ result=removeStore(app); }
                catch(...) { result=failure(ERROR_FUNCTION_FAILED,L"Store removal failed"); }
            });
            worker.join(); return result;
        }
        return removeStore(app);
    }catch(...){return failure(ERROR_FUNCTION_FAILED,L"Uninstall failed");}
}

std::vector<Running> activeProcesses(const App& a){
    std::vector<Running> processes;
    if(a.protectedItem || a.group==Group::System) return processes;
    Str folder=fullNameOf(a.folder);
    if(!processRootAllowed(folder)) return processes;
    Handle snapshot{CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0)};
    if(snapshot.h==INVALID_HANDLE_VALUE) return processes;
    PROCESSENTRY32W entry{}; entry.dwSize=sizeof(entry);
    if(!Process32FirstW(snapshot.h,&entry)) return processes;
    do{
        Str name;
        if(matchesProcess(entry.th32ProcessID,folder,name)) processes.push_back({entry.th32ProcessID,std::move(name)});
    } while(Process32NextW(snapshot.h,&entry));
    return processes;
}
Result closeApps(const App& a){
    auto processes=activeProcesses(a);
    if(processes.empty()) return {true,L"No matching processes"};
    CloseRequest req;
    req.folder=fullNameOf(a.folder);
    if(!processRootAllowed(req.folder)) return failure(ERROR_ACCESS_DENIED,L"Invalid application folder");
    for(auto& p:processes) req.pids.emplace(p.pid,p.name);
    if(!EnumWindows(sendClose,reinterpret_cast<LPARAM>(&req))) return failure(GetLastError(),L"Enumerate windows");
    if(!req.count) return failure(ERROR_NOT_FOUND,L"No matching application windows accepted a close request");
    return {true,L"Close requested: "+std::to_wstring(req.count)};
}
} // namespace purge

namespace purge {
namespace {
Str companyOf(const Str& path){
    if(!existsFile(path)) return {};
    DWORD dummy=0;
    DWORD bytes=GetFileVersionInfoSizeW(path.c_str(),&dummy);
    if(!bytes || bytes>8*1024*1024) return {};
    std::vector<BYTE> data(bytes);
    if(!GetFileVersionInfoW(path.c_str(),0,bytes,data.data())) return {};
    struct CodePage { WORD lang, code; };
    CodePage* locales=nullptr; UINT size=0;
    if(!VerQueryValueW(data.data(),L"\\VarFileInfo\\Translation",reinterpret_cast<void**>(&locales),&size)) return {};
    for(UINT i=0;i<size/sizeof(CodePage) && i<32;i++){
        wchar_t query[80]{};
        swprintf_s(query,L"\\StringFileInfo\\%04x%04x\\CompanyName",locales[i].lang,locales[i].code);
        wchar_t* company=nullptr; UINT n=0;
        if(VerQueryValueW(data.data(),query,reinterpret_cast<void**>(&company),&n) && company && n>1)
            return strip(Str(company,wcsnlen_s(company,n)));
    }
    return {};
}
void startupMetadata(Startup& item){
    if(item.path.empty()) item.path=splitCommand(item.command).target;
    item.valid=existsFile(item.path);
    if(item.valid && item.publisher.empty()) item.publisher=companyOf(item.path);
}
bool shellDisabled(HKEY root,const Str& group,const Str& name) {
    // Explorer owns this data. Recognize the common disabled layouts without writing them.
    Str path=Str(runBase)+L"Explorer\\StartupApproved\\"+group;
    Key key(root,path,KEY_READ | KEY_WOW64_64KEY);
    if(!key.h) return false;
    DWORD data[3]{},n=sizeof(data);
    if(RegGetValueW(key.h,nullptr,name.c_str(),RRF_RT_REG_BINARY,nullptr,data,&n)!=ERROR_SUCCESS || n!=sizeof(data))
        return false;
    return data[0]==3 || data[0]==7;
}
// Preserve old disabled IDs, even when both versions parked the same name.
// Active items live in standard Windows locations, independent of the version.
struct StartupLocation {
    bool enabled,legacy;
    const wchar_t* marker() const { return enabled?L":A:":legacy?L":D:":L":N:"; }
};
constexpr StartupLocation startupLocations[]={{true,false},{false,false},{false,true}};
struct RunSlot {
    Hive hive;
    Str slot;
    bool enabled;
    bool legacy=false;
    Str subkey() const {
        return enabled ? Str(runBase)+slot : Str(legacy?legacyParkingBase:parkingBase)+hive.label()+L"\\"+slot;
    }
    Str label() const { return hive.label()+L" "+slot; }
    Str id(const Str& name) const { return L"Run:"+label()+StartupLocation{enabled,legacy}.marker()+name; }
};
void runItems(const RunSlot& slot,std::vector<Startup>& out) {
    Key k(slot.hive.root,slot.subkey(),KEY_READ | slot.hive.view);
    if(!k.h) return;
    std::vector<wchar_t> name(16384);
    for(DWORD i=0;i<50000;++i){
        DWORD n=static_cast<DWORD>(name.size());
        auto status=RegEnumValueW(k.h,i,name.data(),&n,nullptr,nullptr,nullptr,nullptr);
        if(status==ERROR_MORE_DATA) continue;
        if(status!=ERROR_SUCCESS) break;
        if(!n) continue;
        TextValue val=value(k.h,name.data());
        if(!val.present) continue;
        Startup item;
        item.name=Str(name.data(),n);
        item.id=slot.id(item.name);
        item.command=val.text;
        item.source=slot.label();
        item.enabled=slot.enabled;
        if(slot.enabled && slot.slot==L"Run" &&
           shellDisabled(slot.hive.root,slot.hive.is32()?L"Run32":L"Run",item.name)){
            item.enabled=false; item.manageable=false;
            item.source+=L" (Windows)";
        }
        startupMetadata(item);
        out.push_back(std::move(item));
    }
}
Str makeGuid() {
    GUID g{};
    wchar_t b[40]{};
    if(FAILED(CoCreateGuid(&g)) || !StringFromGUID2(g,b,static_cast<int>(std::size(b)))) return {};
    return b;
}
Result moveRun(const RunSlot& slot,const Startup& item,bool remove) {
    auto& hive=slot.hive;
    if(item.id!=slot.id(item.name) || item.name.empty() || slot.enabled!=item.enabled || !item.manageable)
        return failure(ERROR_INVALID_DATA,L"Stale startup record");
    if(slot.slot==L"Run" && shellDisabled(hive.root,hive.is32()?L"Run32":L"Run",item.name))
        return failure(ERROR_ACCESS_DENIED,L"Use Windows Startup Apps settings for this entry");
    Key from(hive.root,slot.subkey(),KEY_QUERY_VALUE|KEY_SET_VALUE|hive.view);
    if(!from.h) return failure(ERROR_ACCESS_DENIED,L"Startup entry cannot be edited");
    auto src=value(from.h,item.name.c_str());
    if(!src.present || src.text!=item.command) return failure(ERROR_INVALID_DATA,L"Startup command changed");
    RunSlot other{hive,slot.slot,!slot.enabled};
    Str dst=other.subkey();
    if(remove){
        auto id=makeGuid();
        if(id.empty()) return failure(ERROR_FUNCTION_FAILED,L"Create startup backup ID");
        dst=Str(backupBase)+slot.label()+L"\\"+id;
    }
    Key to;
    LONG code=RegCreateKeyExW(hive.root,dst.c_str(),0,nullptr,0,KEY_QUERY_VALUE|KEY_SET_VALUE|hive.view,
                              nullptr,&to.h,nullptr);
    if(code!=ERROR_SUCCESS) return failure(code,L"Open startup destination");
    code=RegQueryValueExW(to.h,item.name.c_str(),nullptr,nullptr,nullptr,nullptr);
    if(code!=ERROR_FILE_NOT_FOUND) return failure(code==ERROR_SUCCESS?ERROR_ALREADY_EXISTS:code,L"Destination is not free");
    code=RegSetValueExW(to.h,item.name.c_str(),0,src.type,reinterpret_cast<const BYTE*>(src.text.c_str()),
                        static_cast<DWORD>((src.text.size()+1)*sizeof(wchar_t)));
    if(code!=ERROR_SUCCESS) return failure(code,L"Save startup value");
    auto copy=value(to.h,item.name.c_str()),now=value(from.h,item.name.c_str());
    if(!copy.present || copy.text!=src.text || copy.type!=src.type || !now.present || src.text!=now.text || src.type!=now.type)
        code=ERROR_INVALID_DATA;
    else code=RegDeleteValueW(from.h,item.name.c_str());
    if(code!=ERROR_SUCCESS){
        if(copy.present && copy.text==src.text && copy.type==src.type){
            LONG rollback=RegDeleteValueW(to.h,item.name.c_str());
            if(rollback!=ERROR_SUCCESS) return failure(rollback,L"Failed to roll back duplicate entry");
        }
        return failure(code,L"Move startup value");
    }
    return {true,remove?L"Backup: "+Str(hive.alias)+L"\\"+dst:L"Startup value moved"};
}
struct LinkSlot {
    bool common;
    bool enabled;
    bool legacy=false;
    Str source() const { return common?L"Startup (all users)":L"Startup"; }
    Str id(const Str& name) const { return L"Folder:"+source()+StartupLocation{enabled,legacy}.marker()+name; }
    fs::path folder() const {
#if defined(PURGE_CATALOG_TEST)
        if(common || catalogFixtureFolder.empty()) return {};
        auto p=catalogFixtureFolder;
#else
        auto p=fs::path(knownFolder(common?FOLDERID_CommonStartup:FOLDERID_Startup));
#endif
        if(p.empty()) return {};
        return enabled?p:p.parent_path()/(legacy?L"Purge.DisabledStartup":L"uninstall-tool.DisabledStartup");
    }
};
bool regularFolder(const fs::path& folder){
    if(folder.empty() || !localPath(folder.native())) return false;
    DWORD attr=GetFileAttributesW(folder.c_str());
    return attr!=INVALID_FILE_ATTRIBUTES && (attr&FILE_ATTRIBUTE_DIRECTORY) && !(attr&FILE_ATTRIBUTE_REPARSE_POINT);
}
Startup linkItem(const LinkSlot& slot,const fs::path& path){
    Startup item;
    item.name=path.filename().wstring();
    item.id=slot.id(item.name); item.source=slot.source();
    item.enabled=slot.enabled;
    if(same(path.extension().wstring(),L".lnk")){
        winrt::com_ptr<IShellLinkW> link;
        winrt::com_ptr<IPersistFile> file;
        if(SUCCEEDED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(link.put()))) &&
           SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(file.put()))) && SUCCEEDED(file->Load(path.c_str(),STGM_READ))){
            Str target(32768,0),args(32768,0);
            if(SUCCEEDED(link->GetPath(target.data(),static_cast<int>(target.size()),nullptr,SLGP_RAWPATH))){
                target.resize(wcsnlen_s(target.c_str(),target.size()));
                item.path=expand(target);
            }
            if(SUCCEEDED(link->GetArguments(args.data(),static_cast<int>(args.size()))))
                args.resize(wcsnlen_s(args.c_str(),args.size()));
            else args.clear();
            if(!item.path.empty()) item.command=L"\""+item.path+L"\""+(args.empty()?L"":L" "+args);
        }
    }else{
        item.path=path.wstring(); item.command=L"\""+item.path+L"\"";
    }
    if(slot.enabled && shellDisabled(slot.common?HKEY_LOCAL_MACHINE:HKEY_CURRENT_USER,L"StartupFolder",item.name)){
        item.enabled=false; item.manageable=false; item.source+=L" (Windows)";
    }
    startupMetadata(item);
    return item;
}
void linkItems(const LinkSlot& slot,std::vector<Startup>& out){
    auto dir=slot.folder();
    if(!regularFolder(dir)) return;
    std::error_code ec;
    for(fs::directory_iterator it(dir,ec),end; !ec && it!=end; it.increment(ec)){
        auto path=it->path();
        DWORD attr=GetFileAttributesW(path.c_str());
        if(attr==INVALID_FILE_ATTRIBUTES || (attr&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) ||
           same(path.filename().wstring(),L"desktop.ini")) continue;
        out.push_back(linkItem(slot,path));
    }
}
Result moveLink(const LinkSlot& slot,const Startup& item,bool remove){
    if(!item.manageable || item.name.empty() || item.name.find_first_of(L"/\\:")!=Str::npos ||
       item.name==L".." || item.name==L"." || same(item.name,L"desktop.ini"))
        return failure(ERROR_INVALID_DATA,L"Invalid startup file");
    auto from=slot.folder();
    if(!regularFolder(from)) return failure(ERROR_PATH_NOT_FOUND,L"Startup folder missing");
    auto src=from/item.name;
    DWORD attr=GetFileAttributesW(src.c_str());
    if(attr==INVALID_FILE_ATTRIBUTES || (attr&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))
        return failure(ERROR_FILE_NOT_FOUND,L"Invalid startup file");
    auto live=linkItem(slot,src);
    if(!live.manageable || live.id!=item.id || live.enabled!=item.enabled ||
       live.command!=item.command || live.path!=item.path)
        return failure(ERROR_INVALID_DATA,L"Startup item changed; refresh");
    auto to=LinkSlot{slot.common,!slot.enabled}.folder();
    Str filename=item.name;
    if(remove) {
        Str id=makeGuid();
        if(id.empty()) return failure(ERROR_FUNCTION_FAILED,L"Cannot create backup id");
        to=LinkSlot{slot.common,true}.folder().parent_path()/L"uninstall-tool.RemovedStartup";
        filename=id+L"-"+item.name+L".bak";
    }
    if(to.empty() || !localPath(to.native())) return failure(ERROR_PATH_NOT_FOUND,L"Missing destination");
    if(!CreateDirectoryW(to.c_str(),nullptr) && GetLastError()!=ERROR_ALREADY_EXISTS)
        return failure(GetLastError(),L"Cannot create startup folder");
    if(!regularFolder(to)) return failure(ERROR_INVALID_DATA,L"Invalid startup destination");
    auto destination=to/filename;
    if(!MoveFileExW(src.c_str(),destination.c_str(),MOVEFILE_WRITE_THROUGH)) return failure(GetLastError(),L"Move startup file");
    return {true,remove ? L"Backup: "+destination.wstring() : L"Startup file moved"};
}
struct Bs {
    BSTR b=nullptr;
    Bs() = default;
    explicit Bs(const Str& v):b(SysAllocStringLen(v.c_str(),static_cast<UINT>(v.size()))){}
    Bs(const Bs&) = delete;
    ~Bs(){SysFreeString(b);}
    Str str()const{return b?Str(b,SysStringLen(b)):Str();}
};
using Task=winrt::com_ptr<IRegisteredTask>;
using TaskDir=winrt::com_ptr<ITaskFolder>;
struct Tasks {
    winrt::com_ptr<ITaskService> service;
    HRESULT open(){
        HRESULT hr=CoCreateInstance(CLSID_TaskScheduler,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(service.put()));
        if(FAILED(hr)) return hr;
        VARIANT empty{};
        return service->Connect(empty,empty,empty,empty);
    }
    TaskDir folder(const Str& path)const{
        TaskDir dir;
        Bs name(path);
        if(name.b) service->GetFolder(name.b,dir.put());
        return dir;
    }
};
VARIANT oneBased(LONG i){
    VARIANT v{};v.vt=VT_I4;v.lVal=i;return v;
}
bool taskInfo(const Task& task,Startup& row){
    winrt::com_ptr<ITaskDefinition> def;
    winrt::com_ptr<ITriggerCollection> triggers;
    LONG triggerCount=0;
    if(FAILED(task->get_Definition(def.put())) || !def || FAILED(def->get_Triggers(triggers.put())) ||
       !triggers || FAILED(triggers->get_Count(&triggerCount))) return false;
    bool onLogon=false;
    for(LONG i=1;i<=triggerCount && i<=128;++i){
        winrt::com_ptr<ITrigger> trigger;
        TASK_TRIGGER_TYPE2 type{};
        if(SUCCEEDED(triggers->get_Item(i,trigger.put())) && trigger &&
           SUCCEEDED(trigger->get_Type(&type)) && type==TASK_TRIGGER_LOGON){
            onLogon=true; break;
        }
    }
    if(!onLogon) return false;
    Bs path,name; VARIANT_BOOL enabled=VARIANT_FALSE;
    if(FAILED(task->get_Path(&path.b)) || FAILED(task->get_Name(&name.b)) ||
       FAILED(task->get_Enabled(&enabled)) || !path.b || !name.b ||
       starts(path.str(),L"\\Microsoft\\")) return false;
    row.id=L"Task:"+path.str();
    row.name=name.str();
    row.source=L"Task Scheduler";
    row.enabled=enabled==VARIANT_TRUE;
    row.manageable=triggerCount==1;
    winrt::com_ptr<IActionCollection> actions;
    winrt::com_ptr<IAction> action;
    winrt::com_ptr<IExecAction> exec;
    LONG count=0;
    if(FAILED(def->get_Actions(actions.put())) || !actions || FAILED(actions->get_Count(&count)) ||
       !count || FAILED(actions->get_Item(1,action.put())) || !action ||
       FAILED(action->QueryInterface(IID_PPV_ARGS(exec.put())))) return false;
    if(count!=1) row.manageable=false;
    Bs exe,args;
    if(FAILED(exec->get_Path(&exe.b))) return false;
    exec->get_Arguments(&args.b);
    row.path=expand(unquoted(exe.str()));
    row.command=L"\""+row.path+L"\""+(args.b?L" "+args.str():L"");
    startupMetadata(row);
    return true;
}
void taskItems(const TaskDir& dir,unsigned depth,unsigned& budget,std::vector<Startup>& out){
    if(!dir || depth>8 || !budget) return;
    --budget;
    winrt::com_ptr<IRegisteredTaskCollection> tasks;
    LONG count=0;
    if(SUCCEEDED(dir->GetTasks(0,tasks.put())) && tasks && SUCCEEDED(tasks->get_Count(&count))){
        for(LONG i=1; i<=count && i<=4096; ++i){
            Task task;
            Startup item;
            if(SUCCEEDED(tasks->get_Item(oneBased(i),task.put())) && task && taskInfo(task,item))
                out.push_back(std::move(item));
        }
    }
    winrt::com_ptr<ITaskFolderCollection> children;
    if(FAILED(dir->GetFolders(0,children.put()))|| !children || FAILED(children->get_Count(&count))) return;
    for(LONG i=1;i<=count && budget && i<=1024;++i){
        TaskDir child;
        Bs path;
        if(FAILED(children->get_Item(oneBased(i),child.put())) || !child || FAILED(child->get_Path(&path.b))) continue;
        if(!same(path.str(),L"\\Microsoft")) taskItems(child,depth+1,budget,out);
    }
}
Result changeTask(const Startup& item,bool remove){
    Tasks tasks;
    HRESULT hr=tasks.open();
    if(FAILED(hr)) return failure(hr,L"Task Scheduler");
    Str path=item.id.substr(5);
    auto slash=path.rfind(L'\\');
    if(slash==Str::npos || item.name.empty() || item.name!=path.substr(slash+1) ||
       !starts(path,L"\\") || starts(path,L"\\Microsoft\\") || path.find(L"\\..\\")!=Str::npos)
        return failure(ERROR_INVALID_NAME,L"Invalid task path");
    auto dir=tasks.folder(path.substr(0,slash?slash:1));
    if(!dir) return failure(ERROR_NOT_FOUND,L"Task folder not found");
    Bs name(item.name);
    if(!name.b) return failure(ERROR_OUTOFMEMORY,L"Task name");
    Task task;
    Startup live;
    if(FAILED(dir->GetTask(name.b,task.put())) || !task || !taskInfo(task,live) || !live.manageable ||
       live.id!=item.id || live.command!=item.command || live.enabled!=item.enabled)
        return failure(ERROR_INVALID_DATA,L"Task changed; refresh");
    if(!remove){
        hr=task->put_Enabled(item.enabled?VARIANT_FALSE:VARIANT_TRUE);
        if(FAILED(hr)) return failure(hr,L"Change startup task");
        return {true,L"Task updated"};
    }
    Bs xml;
    if(FAILED(task->get_Xml(&xml.b)) || !xml.b) return failure(ERROR_INVALID_DATA,L"Cannot export task");
    Str local=knownFolder(FOLDERID_LocalAppData),id=makeGuid();
    if(!localPath(local) || id.empty()) return failure(ERROR_INVALID_NAME,L"Startup backup location");
    auto dest=profileRoot(local)/L"RemovedStartup";
    std::error_code ec; fs::create_directories(dest,ec);
    if(ec || !regularFolder(dest)) return failure(ERROR_ACCESS_DENIED,L"Startup backup location");
    dest/=id+L".xml";
    {
        Handle file{CreateFileW(dest.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr)};
        if(file.h==INVALID_HANDLE_VALUE) return failure(GetLastError(),L"Create task backup");
        Str bytes=L"\ufeff"+xml.str();
        DWORD count=static_cast<DWORD>(bytes.size()*sizeof(wchar_t)),written{};
        if(!WriteFile(file.h,bytes.c_str(),count,&written,nullptr) || written!=count || !FlushFileBuffers(file.h))
            return failure(ERROR_WRITE_FAULT,L"Save startup task backup");
    }
    hr=dir->DeleteTask(name.b,0);
    if(FAILED(hr)) return failure(hr,L"Remove startup task");
    return {true,L"Backup: "+dest.wstring()};
}
Result changeStartup(const Startup& item,bool remove){
    ComScope com;
    if(!item.manageable) return failure(ERROR_ACCESS_DENIED,L"Windows-managed startup entry");
    if(starts(item.id,L"Task:")) return changeTask(item,remove);
    for(auto location:startupLocations){
        if(location.enabled!=item.enabled) continue;
        for(const auto& hive:hives) for(const wchar_t* name:{L"Run",L"RunOnce"}){
            RunSlot slot{hive,name,item.enabled,location.legacy};
            if(item.id==slot.id(item.name)) return moveRun(slot,item,remove);
        }
        for(bool common:{false,true}){
            LinkSlot slot{common,item.enabled,location.legacy};
            if(item.id==slot.id(item.name)) return moveLink(slot,item,remove);
        }
    }
    return failure(ERROR_INVALID_DATA,L"Unknown startup entry");
}
} // namespace

std::vector<Startup> startups(){
    ComScope com;
    std::vector<Startup> rows;
    for(auto location:startupLocations){
        for(const auto& hive:hives) for(const wchar_t* name:{L"Run",L"RunOnce"})
            runItems({hive,name,location.enabled,location.legacy},rows);
        for(bool common:{false,true}) linkItems({common,location.enabled,location.legacy},rows);
    }
    Tasks tasks; unsigned budget=256;
    if(SUCCEEDED(tasks.open())) taskItems(tasks.folder(L"\\"),0,budget,rows);
    std::sort(rows.begin(),rows.end(),[](const Startup& a,const Startup& b){
        return same(a.name,b.name)?CI{}(a.id,b.id):CI{}(a.name,b.name);
    });
    return rows;
}
Result setStartup(const Startup& item,bool enabled){
    if(item.enabled==enabled) return {true,L"Already in the requested state"};
    return changeStartup(item,false);
}
Result removeStartup(const Startup& item){
    return changeStartup(item,true);
}
Result addStartup(const Str& exe){
    ComScope com;
    if(!existsFile(exe) || !same(fs::path(exe).extension().wstring(),L".exe"))
        return failure(ERROR_BAD_PATHNAME,L"Select a local EXE");
    auto folder=LinkSlot{false,true}.folder();
    if(!regularFolder(folder)) return failure(ERROR_PATH_NOT_FOUND,L"Startup folder missing");
    fs::path dest=folder/(fs::path(exe).stem().wstring()+L".lnk");
    if(GetFileAttributesW(dest.c_str())!=INVALID_FILE_ATTRIBUTES)
        return failure(ERROR_ALREADY_EXISTS,L"Shortcut already exists");
    if(shellDisabled(HKEY_CURRENT_USER,L"StartupFolder",dest.filename().wstring()))
        return failure(ERROR_ACCESS_DENIED,L"Shortcut disabled by Windows");
    winrt::com_ptr<IShellLinkW> link;
    winrt::com_ptr<IPersistFile> file;
    HRESULT hr=CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(link.put()));
    if(SUCCEEDED(hr)) hr=link->SetPath(exe.c_str());
    if(SUCCEEDED(hr)) hr=link->SetWorkingDirectory(fs::path(exe).parent_path().c_str());
    if(SUCCEEDED(hr)) hr=link->QueryInterface(IID_PPV_ARGS(file.put()));
    if(FAILED(hr)) return failure(hr,L"Create startup shortcut");
    Str unique=makeGuid();
    if(unique.empty()) return failure(ERROR_FUNCTION_FAILED,L"Cannot create shortcut name");
    fs::path temp=folder.parent_path()/(L"uninstall-tool-"+unique+L".lnk");
    hr=file->Save(temp.c_str(),TRUE);
    if(FAILED(hr)) return failure(hr,L"Save startup shortcut");
    if(!MoveFileExW(temp.c_str(),dest.c_str(),MOVEFILE_WRITE_THROUGH)){
        auto code=GetLastError(); DeleteFileW(temp.c_str()); return failure(code,L"Move startup shortcut");
    }
    return {true,L"Shortcut: "+dest.wstring()};
}
} // namespace purge
