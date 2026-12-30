#include "shared.hpp"
#include <winsvc.h>
#include <wintrust.h>
#include <softpub.h>
#include <setupapi.h>
#include <initguid.h>
#include <devguid.h>
#include <devpkey.h>
#include <winver.h>
#include <bcrypt.h>
#include <optional>
#include <cwctype>

#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"setupapi.lib")
#pragma comment(lib,"version.lib")
#pragma comment(lib,"wintrust.lib")
#pragma comment(lib,"crypt32.lib")
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"uuid.lib")
#pragma comment(lib,"shell32.lib")
#pragma comment(lib,"ole32.lib")

namespace purge {
namespace {
namespace components {
using Bytes=std::vector<BYTE>;
struct Handle {
    HANDLE h=INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE p=INVALID_HANDLE_VALUE):h(p){}
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
    ~Handle(){if(h && h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
    explicit operator bool() const{return h && h!=INVALID_HANDLE_VALUE;}
};
struct Service {
    SC_HANDLE h;
    explicit Service(SC_HANDLE p):h(p){}
    Service(const Service&)=delete;
    Service& operator=(const Service&)=delete;
    ~Service(){if(h)CloseServiceHandle(h);}
};
struct Key {
    HKEY h=nullptr;
    ~Key(){if(h)RegCloseKey(h);}
};
bool equal(const Str& a,const Str& b){
    return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_EQUAL;
}
bool inside(const Str& file,const Str& root) {
    return root.size()>3 && file.size()>root.size() && file[root.size()]==L'\\' &&
        CompareStringOrdinal(file.data(),static_cast<int>(root.size()),root.c_str(),-1,TRUE)==CSTR_EQUAL;
}
Str trim(const Str& s){
    size_t start=s.find_first_not_of(L" \r\n\t");
    return start==Str::npos ? Str() : s.substr(start,s.find_last_not_of(L" \r\n\t")-start+1);
}
Str normalized(const Str& s){
    Str out;
    for(auto c:lower(s)) if(iswalnum(c) || c>127) out+=c;
    return out;
}
bool restricted(const Str& s){
    auto n=normalized(s);
    for(auto word:{L"windows",L"microsoft",L"system32",L"security",L"antivirus",L"antimalware",L"anticheat",
                   L"defender",L"firewall",L"endpoint",L"protect",L"encryption",L"backup",L"recovery",
                   L"antiransom",L"sensor",L"guardian",L"monitor",L"malware",L"guard",L"threat",L"shield",
                   L"authenticat",L"credential",L"identity",L"vault",L"networkfilter",L"antispam",L"cyber",
                   L"secure",L"antiphish",L"adaptiveprotection",L"edrservice",L"antitamp",L"sentinel"})
        if(n.find(word)!=Str::npos)return true;
    return false;
}
Str known(REFKNOWNFOLDERID id) {
    PWSTR p=nullptr;
    if(FAILED(SHGetKnownFolderPath(id,KF_FLAG_DONT_VERIFY,nullptr,&p)))return {};
    Str result(p); CoTaskMemFree(p);return result;
}
bool regularPath(const Str& path,bool directory){
    if(path.size()<4 || path.size()>=MAX_PATH || path[1]!=L':' || path[2]!=L'\\' ||
       path.find_first_of(L":/\r\n\"*?<>|",2)!=Str::npos ||
       GetDriveTypeW(path.substr(0,3).c_str())!=DRIVE_FIXED)return false;
    size_t start=3;
    for(;;){
        auto next=path.find(L'\\',start);
        Str part=path.substr(start,next-start);
        if(part.empty() || part.back()==L'.' || part.back()==L' ')return false;
        DWORD attr=GetFileAttributesW(path.substr(0,next).c_str());
        if(attr==INVALID_FILE_ATTRIBUTES || (attr&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE)))return false;
        if(next==Str::npos)return directory==((attr&FILE_ATTRIBUTE_DIRECTORY)!=0);
        if(!(attr&FILE_ATTRIBUTE_DIRECTORY))return false;
        start=next+1;
    }
}
bool physical(HANDLE h,const Str& path,bool allowHardlink=false){
    BY_HANDLE_FILE_INFORMATION f{};
    wchar_t actual[1024]{};
    if(!GetFileInformationByHandle(h,&f) || (!allowHardlink && f.nNumberOfLinks!=1) ||
       f.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))return false;
    DWORD n=GetFinalPathNameByHandleW(h,actual,static_cast<DWORD>(std::size(actual)),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    return n>4 && n<std::size(actual) && equal(actual,L"\\\\?\\"+path);
}
Str digest(HANDLE h,ULONGLONG maxBytes) {
    LARGE_INTEGER len{};
    if(!GetFileSizeEx(h,&len) || len.QuadPart<=0 || static_cast<ULONGLONG>(len.QuadPart)>maxBytes ||
       !SetFilePointerEx(h,{},nullptr,FILE_BEGIN))return {};
    struct Hash {
        BCRYPT_ALG_HANDLE alg=nullptr;
        BCRYPT_HASH_HANDLE hash=nullptr;
        ~Hash(){if(hash)BCryptDestroyHash(hash);if(alg)BCryptCloseAlgorithmProvider(alg,0);}
    } hasher;
    if(BCryptOpenAlgorithmProvider(&hasher.alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0 ||
       BCryptCreateHash(hasher.alg,&hasher.hash,nullptr,0,nullptr,0,0)<0)return {};
    Bytes data(65536);
    LONGLONG read=0;
    while(read<len.QuadPart){
        DWORD got=0;
        if(!ReadFile(h,data.data(),static_cast<DWORD>(data.size()),&got,nullptr) || !got ||
           BCryptHashData(hasher.hash,data.data(),got,0)<0)return {};
        read+=got;
    }
    BYTE out[32]{};
    if(read!=len.QuadPart || BCryptFinishHash(hasher.hash,out,sizeof(out),0)<0)return {};
    Str r;
    for(auto c:out){r+=L"0123456789abcdef"[c>>4];r+=L"0123456789abcdef"[c&15];}
    return r;
}
constexpr ULONGLONG maxBinary=256ull*1024*1024;
constexpr ULONGLONG maxInf=4ull*1024*1024;
Str fileDigest(const Str& path,ULONGLONG limit,bool allowHardlink=false){
    if(!regularPath(path,false))return {};
    Handle h(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    return h && physical(h.h,path,allowHardlink)? digest(h.h,limit):Str{};
}
Str publisherOf(const Str& path) {
    WINTRUST_FILE_INFO f{};f.cbStruct=sizeof(f);f.pcwszFilePath=path.c_str();
    WINTRUST_DATA d{};
    d.cbStruct=sizeof(d);d.dwUIChoice=WTD_UI_NONE;d.fdwRevocationChecks=WTD_REVOKE_NONE;
    d.dwUnionChoice=WTD_CHOICE_FILE;d.pFile=&f;d.dwStateAction=WTD_STATEACTION_VERIFY;
    d.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL|WTD_REVOCATION_CHECK_NONE;
    GUID action=WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wchar_t buf[512]{};
    if(WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE),&action,&d)==ERROR_SUCCESS) {
        auto provider=WTHelperProvDataFromStateData(d.hWVTStateData);
        auto signer=provider?WTHelperGetProvSignerFromChain(provider,0,FALSE,0):nullptr;
        if(signer && signer->csCertChain && signer->pasCertChain && signer->pasCertChain[0].pCert)
            CertGetNameStringW(signer->pasCertChain[0].pCert,CERT_NAME_SIMPLE_DISPLAY_TYPE,0,nullptr,
                               buf,static_cast<DWORD>(std::size(buf)));
    }
    d.dwStateAction=WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE),&action,&d);
    return buf;
}
bool productIdentity(const Str& path,const App& app){
    auto vendor=normalized(app.publisher),product=normalized(app.name);
    if(vendor.size()<4 || product.size()<4 || normalized(publisherOf(path))!=vendor)return false;
    DWORD ignored=0,bytes=GetFileVersionInfoSizeW(path.c_str(),&ignored);
    if(!bytes || bytes>8*1024*1024)return false;
    Bytes data(bytes);
    if(!GetFileVersionInfoW(path.c_str(),0,bytes,data.data()))return false;
    struct Language{WORD lang,code;};
    Language* langs=nullptr; UINT n=0;
    if(!VerQueryValueW(data.data(),L"\\VarFileInfo\\Translation",reinterpret_cast<void**>(&langs),&n) || !langs || n<sizeof(Language))return false;
    auto property=[&](const wchar_t* name){
        wchar_t key[128]{};
        swprintf_s(key,L"\\StringFileInfo\\%04x%04x\\%s",langs->lang,langs->code,name);
        UINT len=0; wchar_t* value=nullptr;
        if(!VerQueryValueW(data.data(),key,reinterpret_cast<void**>(&value),&len)||!value||!len)return Str{};
        return Str(value,wcsnlen_s(value,len));
    };
    return normalized(property(L"CompanyName"))==vendor && normalized(property(L"ProductName"))==product &&
           !restricted(property(L"FileDescription"));
}
bool eligibleRoot(const App& a) {
    if(a.group!=Group::Apps || a.protectedItem || !a.package.empty() || a.command.empty() ||
       a.name.size()<4 || a.publisher.size()<4 || a.folder.empty())return false;
    if(!a.regKey.starts_with(L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\") ||
       a.id!=(a.reg32?L"HKLM32\\":L"HKLM64\\")+a.regKey.substr(5))return false;
    static auto x64=known(FOLDERID_ProgramFiles),x86=known(FOLDERID_ProgramFilesX86);
    static auto c64=known(FOLDERID_ProgramFilesCommon),c86=known(FOLDERID_ProgramFilesCommonX86);
    if(!inside(a.folder,x64) && !inside(a.folder,x86))return false;
    if(equal(a.folder,c64)||equal(a.folder,c86)||inside(a.folder,c64)||inside(a.folder,c86))return false;
    return regularPath(a.folder,true);
}
bool sameOwner(const App& left,const App& right){
    return left.id==right.id && left.regKey==right.regKey && left.folder==right.folder &&
           left.name==right.name && left.version==right.version && left.publisher==right.publisher &&
           left.icon==right.icon && left.command==right.command && left.reg32==right.reg32 &&
           left.protectedItem==right.protectedItem && left.group==right.group && left.msi==right.msi;
}
bool uniqueOwner(const App& a,const std::vector<App>& all){
    int owners=0;
    for(const auto& b:all){
        if(b.id==a.id){
            if(!sameOwner(a,b))return false;
            ++owners;continue;
        }
        if(!b.folder.empty() && (equal(b.folder,a.folder)||inside(a.folder,b.folder)||inside(b.folder,a.folder)))return false;
        if(!b.icon.empty() && inside(b.icon,a.folder))return false;
    }
    return owners==1;
}
Str parseImage(const Str& raw) {
    auto s=trim(raw);
    if(s.empty()||s.find_first_of(L"\r\n")!=Str::npos)return {};
    if(s.front()==L'"'){
        auto end=s.find(L'"',1);if(end==Str::npos)return {};
        s=s.substr(1,end-1);
    }else{
        for(size_t i=0;i+4<=s.size();++i)
            if((equal(s.substr(i,4),L".exe")||equal(s.substr(i,4),L".sys")) && (i+4==s.size()||iswspace(s[i+4]))){
                s.resize(i+4);break;
            }
    }
    if(s.starts_with(L"\\??\\") || s.starts_with(L"\\\\?\\"))s.erase(0,4);
    if(s.find(L'%')!=Str::npos) {
        wchar_t buf[1024]{}; DWORD n=ExpandEnvironmentStringsW(s.c_str(),buf,static_cast<DWORD>(std::size(buf)));
        if(!n || n>std::size(buf))return {};
        s=buf;
    }
    return s;
}
struct ServiceImage {Str name,image;bool driver=false;};
std::vector<ServiceImage> serviceImages(){
    std::vector<ServiceImage> out;
    Key services;
    if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Services",0,
       KEY_ENUMERATE_SUB_KEYS|KEY_QUERY_VALUE,&services.h)!=ERROR_SUCCESS)return {};
    for(DWORD i=0;i<16384;++i){
        wchar_t key[257]{};DWORD count=static_cast<DWORD>(std::size(key));
        LONG rc=RegEnumKeyExW(services.h,i,key,&count,nullptr,nullptr,nullptr,nullptr);
        if(rc==ERROR_NO_MORE_ITEMS)return out;
        if(rc!=ERROR_SUCCESS)return {};
        wchar_t raw[4096]{}; DWORD n=sizeof(raw);
        if(RegGetValueW(services.h,key,L"ImagePath",RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_NOEXPAND,
                       nullptr,raw,&n)!=ERROR_SUCCESS)continue;
        auto path=parseImage(raw);
        if(path.empty())continue;
        DWORD type=0;n=sizeof(type);
        RegGetValueW(services.h,key,L"Type",RRF_RT_REG_DWORD,nullptr,&type,&n);
        out.push_back({key,path,(type&SERVICE_DRIVER)!=0});
    }
    return {};
}
struct Facts {
    DWORD type=0,start=0,errors=0,state=0,protection=0;
    bool dependent=false,dependencies=false,grouped=false;
    Str display,command,account;
    bool operator==(const Facts&) const = default;
};
std::optional<Facts> serviceFacts(SC_HANDLE h) {
    if(!h)return {};
    SERVICE_STATUS_PROCESS state{};
    DWORD n{};
    if(!QueryServiceStatusEx(h,SC_STATUS_PROCESS_INFO,reinterpret_cast<BYTE*>(&state),sizeof(state),&n))return {};
    Bytes config(8192);
    auto q=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data());
    if(!QueryServiceConfigW(h,q,static_cast<DWORD>(config.size()),&n) || !q->lpBinaryPathName ||
       state.dwServiceType!=q->dwServiceType)return {};
    Facts f;f.type=q->dwServiceType;f.start=q->dwStartType;f.errors=q->dwErrorControl;f.state=state.dwCurrentState;
    f.command=q->lpBinaryPathName;f.account=q->lpServiceStartName?q->lpServiceStartName:L"";
    f.display=q->lpDisplayName?q->lpDisplayName:L"";
    f.dependencies=q->lpDependencies && q->lpDependencies[0];
    f.grouped=(q->lpLoadOrderGroup&&q->lpLoadOrderGroup[0]) || q->dwTagId!=0;
    SERVICE_LAUNCH_PROTECTED_INFO protection{};
    if(!QueryServiceConfig2W(h,SERVICE_CONFIG_LAUNCH_PROTECTED,reinterpret_cast<BYTE*>(&protection),
                             sizeof(protection),&n))return {};
    f.protection=protection.dwLaunchProtected;
    DWORD count=0;
    if(!EnumDependentServicesW(h,SERVICE_STATE_ALL,nullptr,0,&n,&count)) {
        if(GetLastError()!=ERROR_MORE_DATA)return {};
        f.dependent=true;
    }else f.dependent=count!=0;
    return f;
}
Str serviceBlock(const Facts& f,const ServiceImage& candidate){
    if(f.state!=SERVICE_STOPPED)return L"Active";
    if(f.type!=static_cast<DWORD>(candidate.driver?SERVICE_KERNEL_DRIVER:SERVICE_WIN32_OWN_PROCESS) ||
       f.start!=SERVICE_DEMAND_START || f.errors>SERVICE_ERROR_NORMAL ||
       f.protection!=SERVICE_LAUNCH_PROTECTED_NONE || f.grouped ||
       restricted(candidate.name)||restricted(f.display)||restricted(f.command))return L"Protected";
    if(f.dependent || f.dependencies)return L"Shared";
    if(!equal(parseImage(f.command),candidate.image) ||
       !equal(fs::path(candidate.image).extension().native(),candidate.driver?L".sys":L".exe"))
        return L"Not verified";
    if(!candidate.driver && f.command.front()!=L'"' && candidate.image.find(L' ')!=Str::npos)return L"Not verified";
    return {};
}

// Include non-present devices. A detached device can still own a service or INF.
struct Devices {
    HDEVINFO h=SetupDiGetClassDevsW(nullptr,nullptr,nullptr,DIGCF_ALLCLASSES);
    ~Devices(){if(h!=INVALID_HANDLE_VALUE)SetupDiDestroyDeviceInfoList(h);}
};
bool propertyMissing(DWORD e){
    return e==ERROR_INVALID_DATA || e==ERROR_NOT_FOUND || e==ERROR_FILE_NOT_FOUND;
}
bool readNames(const wchar_t* data,DWORD bytes,std::set<Str>& found) {
    if(!bytes || bytes%sizeof(wchar_t) || data[bytes/sizeof(wchar_t)-1])return false;
    for(size_t at=0;at<bytes/sizeof(wchar_t)&&data[at];){
        Str name=data+at; found.insert(lower(name)); at+=name.size()+1;
    }
    return true;
}
struct DeviceUse {
    std::set<Str> services,packages;
    bool complete=false;
    void inspect(){
        Devices devices;
        if(devices.h==INVALID_HANDLE_VALUE)return;
        std::set<Str> checked;
        std::vector<wchar_t> buf(4096);
        auto size=static_cast<DWORD>(buf.size()*sizeof(wchar_t)); auto raw=reinterpret_cast<BYTE*>(buf.data());
        for(DWORD i=0;i<65536;++i){
            SP_DEVINFO_DATA info{};info.cbSize=sizeof(info);
            if(!SetupDiEnumDeviceInfo(devices.h,i,&info)){
                complete=GetLastError()==ERROR_NO_MORE_ITEMS;
                break;
            }
            DWORD bytes=0,type=0;
            for(DWORD prop:{SPDRP_SERVICE,SPDRP_UPPERFILTERS,SPDRP_LOWERFILTERS}){
                if(SetupDiGetDeviceRegistryPropertyW(devices.h,&info,prop,&type,raw,size,&bytes)){
                    if(bytes>size || (type!=REG_SZ && type!=REG_MULTI_SZ) ||
                       !readNames(buf.data(),bytes,services))return;
                }else if(!propertyMissing(GetLastError()))return;
            }
            DEVPROPTYPE kind{};
            if(SetupDiGetDevicePropertyW(devices.h,&info,&DEVPKEY_Device_DriverInfPath,&kind,raw,size,&bytes,0)){
                if(bytes>size || kind!=DEVPROP_TYPE_STRING || !readNames(buf.data(),bytes,packages))return;
            }else if(!propertyMissing(GetLastError()))return;
            wchar_t cls[40]{};
            if(!StringFromGUID2(info.ClassGuid,cls,40))return;
            if(checked.insert(cls).second && !IsEqualGUID(info.ClassGuid,GUID_NULL)){
                for(DWORD prop:{SPCRP_UPPERFILTERS,SPCRP_LOWERFILTERS}){
                    if(SetupDiGetClassRegistryPropertyW(&info.ClassGuid,prop,&type,raw,size,&bytes,nullptr,nullptr)){
                        if(type!=REG_MULTI_SZ || bytes>size || !readNames(buf.data(),bytes,services))return;
                    }else if(!propertyMissing(GetLastError()))return;
                }
            }
        }
    }
    Str block(bool package,const Str& name)const{
        if(!complete)return L"Not verified";
        if((package?packages:services).contains(lower(name)))return L"Device in use";
        return {};
    }
};
bool hasDriverBindings(const Str& name) {
    // Legacy drivers with a PnP instance or a filter registration are never SCM candidates.
    const Str base=L"SYSTEM\\CurrentControlSet\\Services\\"+name;
    for(auto suffix:{L"\\Enum",L"\\Instances",L"\\Parameters\\Instances"}){
        Key key;
        auto rc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,(base+suffix).c_str(),0,KEY_READ,&key.h);
        if(rc!=ERROR_FILE_NOT_FOUND && rc!=ERROR_PATH_NOT_FOUND)return true;
    }
    return false;
}
bool oemName(const Str& filename) {
    auto name=lower(filename);
    return name.size()>=8 && name.size()<=14 && name.starts_with(L"oem") && name.ends_with(L".inf") &&
           name.find_first_not_of(L"0123456789",3)==name.size()-4;
}
Str infDirectory() {
    wchar_t buf[MAX_PATH]{};
    UINT n=GetWindowsDirectoryW(buf,MAX_PATH);
    if(!n || n>=MAX_PATH)return {};
    return Str(buf)+L"\\INF";
}
struct Inf {
    HINF h;
    ~Inf(){if(h!=INVALID_HANDLE_VALUE)SetupCloseInfFile(h);}
    Str version(const wchar_t* name)const{
        INFCONTEXT line{};wchar_t buf[1024]{};
        if(!SetupFindFirstLineW(h,L"Version",name,&line) ||
           !SetupGetStringFieldW(&line,1,buf,static_cast<DWORD>(std::size(buf)),nullptr))return {};
        return buf;
    }
    bool simpleSoftwareComponent(const App& owner) const {
        if(h==INVALID_HANDLE_VALUE || !equal(version(L"Class"),L"SoftwareComponent") ||
           normalized(version(L"Provider"))!=normalized(owner.publisher))return false;
        GUID cls{};
        if(FAILED(CLSIDFromString(version(L"ClassGUID").c_str(),&cls)) ||
           !IsEqualGUID(cls,GUID_DEVCLASS_SOFTWARECOMPONENT))return false;
        for(UINT index=0;index<1024;++index){
            wchar_t name[512]{};
            if(!SetupEnumInfSectionsW(h,index,name,static_cast<UINT>(std::size(name)),nullptr))
                return index>0 && GetLastError()==ERROR_NO_MORE_ITEMS;
            Str n=lower(name);
            if(n.find(L"services")!=Str::npos || n.find(L"coinstallers")!=Str::npos ||
               n.starts_with(L"defaultinstall") || n.starts_with(L"defaultuninstall") || restricted(n))return false;
            if(SetupGetLineCountW(h,name)<0)return false;
            for(auto key:{L"AddService",L"DelService",L"Include",L"Needs",L"AddFilter",L"CopyINF",L"AddComponent"}){
                INFCONTEXT context{}; if(SetupFindFirstLineW(h,name,key,&context))return false;
            }
        }
        return false;
    }
};
struct Oem {
    Str published, source, store, hash;
};
std::vector<Oem> oemMatches(const App& app) {
    std::vector<Oem> out;
    auto directory=infDirectory();
    if(!regularPath(directory,true))return out;
    std::map<Str,Str> sources;
    std::error_code ec;
    for(auto sub:{L"",L"\\Drivers",L"\\Driver",L"\\Drivers\\x64",L"\\Driver\\x64"}){
        Str dir=app.folder+sub;
        if(!regularPath(dir,true))continue;
        unsigned budget=4096;
        for(fs::directory_iterator it(dir,ec),end; !ec&&it!=end&&budget;it.increment(ec),--budget){
            auto file=it->path();
            if(!equal(file.extension(),L".inf") || !regularPath(file.native(),false))continue;
            Str stem=normalized(file.stem().wstring());
            if(stem.size()<4 || !stem.starts_with(normalized(app.name)) || restricted(stem))continue;
            auto hash=fileDigest(file.native(),maxInf);
            if(hash.empty())continue;
            if(!sources.emplace(hash,file.wstring()).second)sources[hash].clear();
        }
        if(ec || !budget)return {};
    }
    if(sources.empty())return out;
    unsigned budget=16384;
    for(fs::directory_iterator it(directory,ec),end;!ec && it!=end && budget;it.increment(ec),--budget){
        auto file=it->path();auto name=file.filename().native();
        if(!oemName(name))continue;
        wchar_t store[MAX_PATH]{};
        if(!SetupGetInfDriverStoreLocationW(file.c_str(),nullptr,nullptr,store,MAX_PATH,nullptr))continue;
        auto original=fs::path(store).filename().wstring();
        if(!std::any_of(sources.begin(),sources.end(),[&](const auto& src){
            return !src.second.empty() && equal(fs::path(src.second).filename(),original);
        }))continue;
        auto hash=fileDigest(file.native(),maxInf,true);
        if(hash.empty() || !sources.contains(hash) || sources[hash].empty() ||
           !equal(fs::path(sources[hash]).filename(),original) || fileDigest(store,maxInf,true)!=hash)continue;
        out.push_back({name,sources[hash],store,hash});
    }
    if(ec || !budget)return {};
    return out;
}
bool genuinePackage(const App& app,const Oem& o){
    if(!oemName(o.published) || !inside(app.icon,app.folder) || !equal(fs::path(app.icon).extension(),L".exe") ||
       fileDigest(app.icon,maxBinary).empty() || !productIdentity(app.icon,app))return false;
    Inf inf{SetupOpenInfFileW(o.store.c_str(),nullptr,INF_STYLE_WIN4,nullptr)};
    if(!inf.simpleSoftwareComponent(app))return false;
    SP_INF_SIGNER_INFO_W signer{}; signer.cbSize=sizeof(signer);
    return SetupVerifyInfFileW(o.store.c_str(),nullptr,&signer)!=FALSE;
}
struct Proof {
    App app;
    Trace target;
    Str hash,store;
    Facts facts;
    bool sameAs(const Proof& p) const {
        return sameOwner(app,p.app) && target.kind==p.target.kind && target.path==p.target.path &&
           target.valueName==p.target.valueName && hash==p.hash && store==p.store && facts==p.facts;
    }
};
struct FreeProof {
    const Proof* original;
    void operator()(const Proof* p)const{delete p;}
};
const Proof* proofFor(const Item& item){
    auto d=std::get_deleter<FreeProof>(item.validation);
    if(!d || d->original!=item.validation.get() || !d->original || !item.allowed || item.target.reg32 ||
       !item.target.created || item.owner!=d->original->app.id || item.target.kind!=d->original->target.kind ||
       item.target.path!=d->original->target.path || item.target.valueName!=d->original->target.valueName)return nullptr;
    return d->original;
}
Item makeItem(Proof p,const Str& block){
    Item item{};
    item.owner=p.app.id;item.target=p.target;item.reason=block;
    if(block.empty() && !p.hash.empty()){
        item.allowed=true; item.confidence=100;
        item.reason=!p.store.empty()?L"Unused package":p.target.kind==Kind::Driver?L"Demand driver":L"Stopped service";
        const Proof* entry=new Proof(std::move(p));
        item.validation=std::shared_ptr<const void>(entry,FreeProof{entry});
    }else if(block.empty())item.reason=L"Not verified";
    return item;
}
constexpr DWORD serviceRead=SERVICE_QUERY_CONFIG|SERVICE_QUERY_STATUS|SERVICE_ENUMERATE_DEPENDENTS;
std::vector<Item> inspect(const std::vector<App>& selected,const std::vector<App>& all) {
    std::vector<Item> items;
    if(selected.empty() || std::none_of(selected.begin(),selected.end(),eligibleRoot))return items;
    auto current=inventory(false);
    auto images=serviceImages();
    Service scm(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT));
    std::optional<DeviceUse> devices;
    auto usage=[&](bool package,const Str& name){
        if(!devices)devices.emplace().inspect();
        return devices->block(package,name);
    };
    std::set<Str> handled;
    for(auto& app:selected){
        if(!eligibleRoot(app) || !handled.insert(app.id).second)continue;
        Str denied;
        if(!uniqueOwner(app,all)||!uniqueOwner(app,current))denied=L"Ownership unknown";
        if(restricted(app.name)||restricted(app.publisher)||restricted(app.folder))denied=L"Protected";
        for(const auto& image:images){
            if(!inside(image.image,app.folder))continue;
            Proof p{};p.app=app;
            p.target={image.driver?Kind::Driver:Kind::Service,image.name,image.image};
            auto block=denied;
            if(block.empty() && std::count_if(images.begin(),images.end(),[&](const auto& other){
                return equal(other.image,image.image);
            })!=1)block=L"Shared";
            if(block.empty()){
                Service svc(scm.h?OpenServiceW(scm.h,image.name.c_str(),serviceRead):nullptr);
                auto facts=serviceFacts(svc.h);
                if(!facts)block=L"Not verified";
                else {p.facts=*facts;block=serviceBlock(*facts,image);}
            }
            if(block.empty() && image.driver && hasDriverBindings(image.name))block=L"Device in use";
            if(block.empty()){
                p.hash=fileDigest(image.image,maxBinary);
                if(p.hash.empty() || !productIdentity(image.image,app))block=L"Ownership unknown";
            }
            if(block.empty())block=usage(false,image.name);
            items.push_back(makeItem(std::move(p),block));
        }
        if(!denied.empty())continue;
        auto packages=oemMatches(app);
        for(auto& o:packages){
            Proof p{};p.app=app;p.target={Kind::Driver,o.published,o.source};p.hash=o.hash;p.store=o.store;
            Str block;
            if(std::count_if(packages.begin(),packages.end(),[&](auto& b){return b.hash==o.hash;})!=1)block=L"Shared";
            else if(!genuinePackage(app,o))block=L"Ownership unknown";
            else block=usage(true,o.published);
            items.push_back(makeItem(std::move(p),block));
        }
    }
    return items;
}

Str writeMetadata(const Proof& p,const fs::path& data) {
    if(!data.is_absolute() || data.native().size()>MAX_PATH-70)return {};
    auto dir=data/L"Components";
    if(!regularPath(data.parent_path().native(),true))return {};
    for(auto& at:{data,dir}){
        if(!CreateDirectoryW(at.c_str(),nullptr) && GetLastError()!=ERROR_ALREADY_EXISTS)return {};
        if(!regularPath(at.native(),true))return {};
    }
    GUID id{}; wchar_t buffer[40]{};
    if(FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id,buffer,40))return {};
    auto path=dir/(Str(buffer)+L".json");
    auto& f=p.facts;
    // Store enough metadata to identify the original vendor package. Do not
    // persist full service arguments, which may contain sensitive information.
    auto content=utf8(L"{\n  \"recorded\": "+jsonText(stamp())+
       L",\n  \"owner\": "+jsonText(p.app.id)+L",\n  \"product\": "+jsonText(p.app.name)+
       L",\n  \"publisher\": "+jsonText(p.app.publisher)+L",\n  \"version\": "+jsonText(p.app.version)+
       L",\n  \"kind\": "+jsonText(p.store.empty()?(p.target.kind==Kind::Driver?L"kernel":L"service"):L"oem")+
       L",\n  \"name\": "+jsonText(p.target.path)+L",\n  \"display\": "+jsonText(f.display)+
       L",\n  \"source\": "+jsonText(p.target.valueName)+L",\n  \"sha256\": "+jsonText(p.hash)+
       L",\n  \"store\": "+jsonText(p.store)+L",\n  \"account\": "+jsonText(f.account)+
       L",\n  \"serviceType\": "+number(f.type)+L",\n  \"startup\": "+number(f.start)+
       L",\n  \"errorControl\": "+number(f.errors)+L",\n  \"recovery\": \"Reinstall the original vendor package.\"\n}\n");
    if(content.empty() || content.size()>(1u<<20))return {};
    Handle file(CreateFileW(path.c_str(),GENERIC_WRITE|GENERIC_READ,0,nullptr,CREATE_NEW,FILE_FLAG_WRITE_THROUGH,nullptr));
    if(!file || !physical(file.h,path.native()))return {};
    DWORD count=0,size=static_cast<DWORD>(content.size());
    if(!WriteFile(file.h,content.data(),size,&count,nullptr)||count!=size || !FlushFileBuffers(file.h) ||
       !SetFilePointerEx(file.h,{},nullptr,FILE_BEGIN))return {};
    std::string check(content.size(),0);
    if(!ReadFile(file.h,check.data(),size,&count,nullptr) || count!=size || content!=check)return {};
    return path.wstring();
}
Result fail(DWORD code,const Str& why) {
    return {false,why,code?code:ERROR_INVALID_DATA};
}
Result deleteStopped(const Proof& p) {
    const auto& name=p.target.path;
    Service manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT));
    if(!manager.h)return fail(GetLastError(),L"Service manager unavailable");
    {
        Service service(OpenServiceW(manager.h,name.c_str(),serviceRead|DELETE));
        if(!service.h)return fail(GetLastError(),L"Cannot remove service registration");
        auto facts=serviceFacts(service.h);
        if(!facts || *facts!=p.facts || !serviceBlock(*facts,{name,p.target.valueName,p.target.kind==Kind::Driver}).empty())
            return fail(ERROR_RETRY,L"Service configuration changed. Scan again.");
        if(!DeleteService(service.h))return fail(GetLastError(),L"Windows refused service removal");
    }
    // DeleteService can mark the record pending until other open handles close.
    Service verify(OpenServiceW(manager.h,name.c_str(),SERVICE_QUERY_STATUS));
    DWORD code=verify.h?ERROR_SERVICE_MARKED_FOR_DELETE:GetLastError();
    if(!verify.h && code==ERROR_SERVICE_DOES_NOT_EXIST)return {true,L"Removed service registration"};
    return {false,L"Removal pending. Keep service files and scan again after restart.",code,true};
}
Result deleteUnused(const Proof& p) {
    if(!oemName(p.target.path) || p.store.empty())return fail(ERROR_INVALID_DATA,L"Invalid driver record");
    auto file=infDirectory()+L"\\"+p.target.path;
    if(fileDigest(file,maxInf,true)!=p.hash || fileDigest(p.store,maxInf,true)!=p.hash)
        return fail(ERROR_RETRY,L"Driver package changed. Scan again.");
    // With zero flags Windows checks even non-present devices and refuses an
    // in-use INF. Never detach a device or replace its active driver.
    if(!SetupUninstallOEMInfW(p.target.path.c_str(),0,nullptr))
        return fail(GetLastError(),L"Windows refused removal of the unused package");
    if(GetFileAttributesW(file.c_str())!=INVALID_FILE_ATTRIBUTES || GetLastError()!=ERROR_FILE_NOT_FOUND)
        return fail(ERROR_RETRY,L"Package removal is unconfirmed. Scan again.");
    return {true,L"Unused software component package removed"};
}
} // namespace components
} // namespace

#if !defined(PURGE_COMPONENT_POLICY_ONLY)
std::vector<Item> componentItems(const std::vector<App>& selected,const std::vector<App>& all) {
    return components::inspect(selected,all);
}
Result removeComponent(const Item& item,const fs::path& dir,std::vector<Str>& log) {
    using namespace components;
    auto done=[&](Result r){
        log.push_back((r.ok?Str(L"OK  "):L"SKIP  ")+item.target.path+L"  "+details(r));return r;
    };
    try{
        const auto* p=proofFor(item);
        if(!p)return done(fail(ERROR_INVALID_DATA,L"Choose a verified component from a fresh scan"));
        Handle source(CreateFileW(p->target.valueName.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(!source || !physical(source.h,p->target.valueName) || digest(source.h,maxBinary)!=p->hash)
            return done(fail(ERROR_RETRY,L"Component file changed. Scan again."));
        auto current=inventory(false);
        auto offers=inspect({p->app},current);
        if(std::none_of(offers.begin(),offers.end(),[&](const Item& fresh){
            const auto* proof=proofFor(fresh);return proof && p->sameAs(*proof);
        }))return done(fail(ERROR_RETRY,L"Ownership or component status changed. Scan again."));
        auto saved=writeMetadata(*p,dir);
        if(saved.empty())return done(fail(ERROR_WRITE_FAULT,L"Could not verify the component metadata backup"));
        log.push_back(L"METADATA  "+saved);
        return done(p->store.empty()? deleteStopped(*p):deleteUnused(*p));
    }catch(...){return done(fail(ERROR_FUNCTION_FAILED,L"Component verification or removal failed"));}
}
#endif
} // namespace purge
