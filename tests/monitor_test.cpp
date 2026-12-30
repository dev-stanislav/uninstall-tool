#include "shared.hpp"
#include "rollback_vss.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <shlobj.h>
#include <wincrypt.h>

using namespace purge;
// Build as a GUI-subsystem executable so the dummy installer never opens a window.
// Use test.cmd to link all production modules, including the shared rollback path.
namespace {
bool sealedFixture(const fs::path& dir,bool current) {
    Str id=current?L"333":L"222";
    std::vector<BYTE> bytes;
    auto put=[&](const void* p,size_t n){
        auto src=static_cast<const BYTE*>(p);
        bytes.insert(bytes.end(),src,src+n);
    };
    auto word=[&](DWORD v){put(&v,sizeof(v));};
    auto text=[&](const Str& v){word(DWORD(v.size()));put(v.data(),v.size()*sizeof(wchar_t));};
    word(123); word(1);
    if (current) {word(9);word(2);text(L"scoped+etw+driver");}
    text(id);text(L"Fixture");text(L"fixture.exe");text(L"2025-01-01");
    word(0); word(1); word(0x302); text(L"HKCU\\Software\\PurgeFixture"); text(L"");
    if (current) text(Str(64,L'b'));
    // Model the historical DPAPI description and entropy, including for PTR3.
    Str salt=(current?L"Purge.PTR3.":L"Purge.PTR2.")+id;
    DATA_BLOB input{DWORD(bytes.size()),bytes.data()},entropy{DWORD(salt.size()*2),reinterpret_cast<BYTE*>(salt.data())},out{};
    if (!CryptProtectData(&input,L"Purge session",&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out)) return false;
    std::ofstream f(dir/(id+L".trace"),std::ios::binary);
    f.write(current?"PTR3":"PTR2",4);
    f.write(reinterpret_cast<const char*>(out.pbData),out.cbData);
    LocalFree(out.pbData);
    return f.good();
}
bool vssNameChecks() {
    using watch::undo::ShadowSet;
    const Str prefix=L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy";
    return ShadowSet::deviceName(prefix+L"42") && !ShadowSet::deviceName(prefix) &&
        !ShadowSet::deviceName(prefix+L"3\\escape") && !ShadowSet::deviceName(prefix+L"02:stream") &&
        !ShadowSet::deviceName(L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1") && !ShadowSet::start({});
}
bool ordinarySource(const Str& source) {
    return source==L"scoped" || source==L"scoped+usn";
}
bool hasBaseline(const fs::path& work) {
    for (const auto& file:fs::directory_iterator(work/L"Sessions")) {
        if (file.path().extension()!=L".before") continue;
        HANDLE h=CreateFileW(file.path().c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr);
        if (h!=INVALID_HANDLE_VALUE) {CloseHandle(h);return false;}
        return GetLastError()==ERROR_SHARING_VIOLATION || GetLastError()==ERROR_ACCESS_DENIED;
    }
    return false;
}
constexpr size_t wideFileSize=9*1024*1024,wideValueSize=300*1024;
const Str uninstallPath=L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\";
Str associationPath(const Str& product){return L"Software\\Classes\\PurgeFixture.Document."+product;}
Str local() {
    PWSTR p=nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,0,nullptr,&p))) return {};
    Str result(p); CoTaskMemFree(p); return result;
}
Str exe() {
    wchar_t s[32768];
    auto n=GetModuleFileNameW(nullptr,s,32768);
    return n && n<32768 ? Str(s,n) : Str{};
}
Str eventName(const Str& product) { return L"Local\\"+product; }
bool writeKey(const Str& key,const Str& product,const fs::path& dir) {
    HKEY h{};
    DWORD status=0;
    if (RegCreateKeyExW(HKEY_CURRENT_USER,key.c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&h,&status)!=ERROR_SUCCESS)
        return false;
    bool ok=false;
    if (status==REG_CREATED_NEW_KEY) {
        auto set=[&](const wchar_t* name,const Str& text){
            return RegSetValueExW(h,name,0,REG_SZ,reinterpret_cast<const BYTE*>(text.c_str()),
                static_cast<DWORD>((text.size()+1)*sizeof(wchar_t)))==ERROR_SUCCESS;
        };
        ok=set(L"DisplayName",product) && set(L"InstallLocation",dir.native()) && set(L"DisplayVersion",L"1.0")
           && set(L"OldSetting",L"original") && set(L"Conflict",L"before");
    }
    RegCloseKey(h);
    return ok;
}
int dummy(const Str& product) {
    auto go=OpenEventW(SYNCHRONIZE,FALSE,eventName(product).c_str());
    if (!go) return 90;
    auto wait=WaitForSingleObject(go,15000);
    CloseHandle(go);
    if (wait!=WAIT_OBJECT_0) return 91;
    fs::path dir=fs::path(local())/product;
    if (!fs::is_regular_file(dir/L"existing.log")) return 92;
    if (fs::exists(dir/L"new.bin")) {
        std::ofstream(dir/L"update.bin")<<"update";
        std::ofstream(dir/L"existing.log")<<"replaced";
        std::ofstream(dir/L"conflict.log")<<"update";
        if (!fs::remove(dir/L"removed.txt")) return 95;
        std::ofstream(dir/L"wide.bin",std::ios::binary)<<"changed";
        if (RegDeleteKeyValueW(HKEY_CURRENT_USER,(uninstallPath+product).c_str(),L"WideSetting")!=ERROR_SUCCESS)
            return 98;
        std::ofstream(dir.parent_path()/(product+L"-neighbor")/L"other.log",std::ios::app)<<"exclude";
        constexpr wchar_t version[]=L"2.0";
        if (RegSetKeyValueW(HKEY_CURRENT_USER,(uninstallPath+product).c_str(),L"DisplayVersion",REG_SZ,
                            version,sizeof(version))!=ERROR_SUCCESS) return 94;
        if (RegDeleteKeyValueW(HKEY_CURRENT_USER,(uninstallPath+product).c_str(),L"OldSetting")!=ERROR_SUCCESS ||
            RegSetKeyValueW(HKEY_CURRENT_USER,(uninstallPath+product).c_str(),L"Conflict",REG_SZ,version,sizeof(version))!=ERROR_SUCCESS)
            return 96;
        Sleep(400);
        return 0;
    }
    std::ofstream(dir/L"new.bin")<<"new";
    std::ofstream(dir/L"existing.log",std::ios::app)<<"changed";
    std::ofstream(dir.parent_path()/(product+L"-neighbor")/L"other.log")<<"unrelated";
    if (!writeKey(L"Software\\"+product,product,dir) || !writeKey(uninstallPath+product,product,dir)) return 93;
    auto command=L"\""+(dir/L"uninstalled.exe").native()+L"\" \"%1\"";
    if(RegSetKeyValueW(HKEY_CURRENT_USER,(associationPath(product)+L"\\shell\\open\\command").c_str(),
        nullptr,REG_SZ,command.c_str(),static_cast<DWORD>((command.size()+1)*sizeof(wchar_t))))return 97;
    Sleep(1900);
    return 0;
}
bool noKey(const Str& key) {
    HKEY h{};
    auto e=RegOpenKeyExW(HKEY_CURRENT_USER,key.c_str(),0,KEY_READ,&h);
    if (!e) RegCloseKey(h);
    return e==ERROR_FILE_NOT_FOUND;
}
struct Fixture {
    Str product;
    fs::path dir,neighbor,installer;
    HANDLE go=nullptr, child=nullptr;
    bool owned=false;
    explicit Fixture(const Str& name):product(name),dir(fs::path(local())/name),neighbor(dir.parent_path()/(name+L"-neighbor")),
        installer(dir/(name+L"Setup.exe")) {}
    bool prepare() {
        if (!dir.is_absolute() || !noKey(uninstallPath+product) || !noKey(L"Software\\"+product) || !noKey(associationPath(product)) ||
            !fs::create_directory(dir) || !fs::create_directory(neighbor)) return false;
        owned=true;
        std::ofstream(dir/L"existing.log")<<"before";
        std::ofstream(dir/L"removed.txt")<<"recover";
        std::ofstream(dir/L"conflict.log")<<"original";
        go=CreateEventW(nullptr,TRUE,FALSE,eventName(product).c_str());
        return go && fs::copy_file(exe(),installer);
    }
    ~Fixture() {
        if (!owned) return;
        if (go) {SetEvent(go); CloseHandle(go);}
        if (child) {WaitForSingleObject(child,5000); CloseHandle(child);}
        std::error_code ec;
        for (int attempt=0;attempt<60 && fs::exists(installer,ec);++attempt) {
            if (fs::remove(installer,ec)) break;
            Sleep(100);
        }
        RegDeleteKeyW(HKEY_CURRENT_USER,(uninstallPath+product).c_str());
        RegDeleteKeyW(HKEY_CURRENT_USER,(L"Software\\"+product).c_str());
        if(product.starts_with(L"PurgeFixture"))
            for(auto suffix:{L"\\shell\\open\\command",L"\\shell\\open",L"\\shell",L""})
                RegDeleteKeyW(HKEY_CURRENT_USER,(associationPath(product)+suffix).c_str());
        for (const auto& file : {dir/L"existing.log",dir/L"new.bin",dir/L"removed.txt",dir/L"conflict.log",
                                 dir/L"wide.bin",dir/L"too-big.bin",dir/L"update.bin",neighbor/L"other.log",installer,dir,neighbor})
            fs::remove(file,ec);
    }
};
template<class F> bool waitFor(F fn) {
    for (int i=0;i<450;i++) { if (fn()) return true; Sleep(100); }
    return false;
}
int test(Monitor& mon, const Str& product, bool automatic,const fs::path& work) {
    Fixture f(product);
    if (!f.prepare()) return 1;
    if (automatic) {
        mon.automatic(true);
        // Exercise writes that arrive before the first automatic process poll.
        SetEvent(f.go);
        STARTUPINFOW si{}; si.cb=sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(f.installer.c_str(),nullptr,nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&pi))
            return 2;
        f.child=pi.hProcess;
        CloseHandle(pi.hThread);
    } else {
        auto first=mon.launch(f.installer.native());
        if (!first.ok || first.code!=0 || !hasBaseline(work)) return 3;
    }
    Session snapshot;
    auto refresh=[&](){
        for (const auto& s:mon.sessions()) if (s.exe==f.installer.native()) { snapshot=s; return true; }
        return false;
    };
    if (!waitFor([&](){return refresh() && snapshot.running;})) return 4;
    if (!automatic) SetEvent(f.go);
    if (!waitFor([&](){return refresh() && !snapshot.appIds.empty() && snapshot.changes.size()>=4;})) return 5;
    if (!snapshot.partial || !snapshot.running || !ordinarySource(snapshot.source)) return 6;
    if (!automatic && !mon.stop(snapshot.id).ok) return 7;
    if (!waitFor([&](){return refresh() && !snapshot.running;})) return 8;
    mon.automatic(false);
    if (!automatic) Sleep(2200); // let the separate manually stopped installer finish normally
    bool file=false, modified=false, key=false, registration=false;
    for (auto& t:snapshot.changes) {
        if (t.path.find(L"-neighbor")!=Str::npos) return 9;
        if (t.kind==Kind::File && t.path==(f.dir/L"new.bin").native() && t.created) file=true;
        if (t.kind==Kind::File && t.path==(f.dir/L"existing.log").native() && !t.created) modified=true;
        if (t.kind==Kind::Key && t.path==L"HKCU\\Software\\"+product && t.created) key=true;
        if (t.kind==Kind::Key && t.path==L"HKCU\\"+uninstallPath+product && t.created) registration=true;
    }
    if (!file) return 10;
    if (!modified) return 11;
    if (!key) return 12;
    if (!registration) return 13;
    if (snapshot.appIds.size()!=1 || mon.stop(snapshot.id).ok) return 14;
    auto association=L"HKCU\\"+associationPath(product);
    if(!std::any_of(snapshot.changes.begin(),snapshot.changes.end(),[&](auto& t){
        return t.kind==Kind::Key&&t.created&&lower(t.path)==lower(association);
    }))return 51;
    {
        Monitor history(work);
        auto review=rollbackReview(history,snapshot.id,inventory(false));
        auto hit=std::find_if(review.begin(),review.end(),[&](auto& i){return lower(i.target.path)==lower(association);});
        if(hit==review.end()||!hit->allowed||!sensitive(*hit)||!hit->validation)return 52;
        auto newFile=(f.dir/L"new.bin").native();
        auto findNew=[&](const auto& item){return item.target.path==newFile;};
        auto fileHit=std::find_if(review.begin(),review.end(),findNew);
        if(fileHit==review.end()||!fileHit->allowed)return 53;
        std::ofstream(f.dir/L"new.bin",std::ios::app)<<"later";
        auto conflict=rollbackReview(history,snapshot.id,inventory(false));
        auto changed=std::find_if(conflict.begin(),conflict.end(),findNew);
        if(changed==conflict.end()||changed->allowed||changed->validation)return 54;
    }
    if (!automatic) {
        if (hasBaseline(work)) return 61;
        {
            std::string wide(wideFileSize,'B');
            std::ofstream(f.dir/L"wide.bin",std::ios::binary).write(wide.data(),wide.size());
            std::ofstream(f.dir/L"too-big.bin",std::ios::binary).seekp(33*1024*1024).put('X');
            std::vector<BYTE> original(wideValueSize,0x5A);
            if (RegSetKeyValueW(HKEY_CURRENT_USER,(uninstallPath+product).c_str(),L"WideSetting",REG_BINARY,
                                original.data(),DWORD(original.size()))!=ERROR_SUCCESS) return 62;
        }
        auto apps=inventory(false);
        auto selected=std::find_if(apps.begin(),apps.end(),[&](auto& a){return a.id==snapshot.appIds[0];});
        if (selected==apps.end()) return 15;
        App stale=*selected;
        stale.folder=f.neighbor.native();
        if (mon.launch(f.installer.native(),stale).ok) return 16;
        auto previous=snapshot.id;
        auto bound=mon.launch(f.installer.native(),*selected);
        if (!bound.ok || bound.code!=0 || !refresh() || previous==snapshot.id ||
            snapshot.appIds!=std::vector<Str>{selected->id}) return 17;
        if (!waitFor([&](){return refresh() && !snapshot.running;})) return 18;
        if (!snapshot.skipped || !snapshot.partial || hasBaseline(work)) return 63;
        bool update=false, amended=false;
        for (const auto& event : snapshot.changes) {
            if (event.path.find(L"-neighbor")!=Str::npos || event.path.ends_with(L"new.bin")) return 19;
            if (event.path==(f.dir/L"update.bin").native() && event.created) update=true;
            if (event.path==L"HKCU\\"+uninstallPath+product && !event.created) amended=true;
        }
        if (!update || !amended || mon.sessions().size()!=2) return 20;
        Monitor reopened(work);
        auto options=rollbackReview(reopened,snapshot.id,inventory(false));
        auto added=std::find_if(options.begin(),options.end(),[&](const auto& item){
            return item.target.kind==Kind::File && item.target.path==(f.dir/L"update.bin").native();
        });
        if (added==options.end() || !added->allowed || added->target.snapshot.size()!=64) return 56;
        std::vector<Str> removeLog;
        if (!applyReview(reopened,snapshot.id,{*added},work,false,removeLog).ok || fs::exists(f.dir/L"update.bin"))
            return 57;
        auto archived=backups(work);
        if (archived.size()!=1) return 58;
        if (!restore(archived.front().id,work,removeLog).ok) return 59;
        std::string restored;
        std::ifstream(f.dir/L"update.bin")>>restored;
        if (restored!="update") return 60;
        std::erase_if(options,[](const Item& item){return !restoring(item.target.kind);});
        if (options.size()!=8) return 41;
        std::vector<Item> allow,reject;
        for (const auto& item:options) {
            if (!item.allowed || item.target.created) return 42;
            if (item.target.path.ends_with(L"conflict.log") || item.target.valueName==L"Conflict") reject.push_back(item);
            else allow.push_back(item);
        }
        if (allow.size()!=6 || reject.size()!=2) return 43;
        std::ofstream(f.dir/L"conflict.log")<<"later";
        constexpr wchar_t next[]=L"later";
        if (RegSetKeyValueW(HKEY_CURRENT_USER,(uninstallPath+product).c_str(),L"Conflict",REG_SZ,next,sizeof(next))) return 44;
        std::vector<Str> log;
        if (reopened.rollback(snapshot.id,reject,log).ok) return 45;
        if (!applyReview(reopened,snapshot.id,allow,work,false,log).ok) return 46;
        auto readText=[&](const Str& file){std::ifstream in(f.dir/file);std::string text;in>>text;return text;};
        auto value=[&](const Str& name){
            wchar_t data[64]{};DWORD n=sizeof(data);
            RegGetValueW(HKEY_CURRENT_USER,(uninstallPath+product).c_str(),name.c_str(),RRF_RT_REG_SZ,nullptr,data,&n);
            return Str(data);
        };
        if (readText(L"existing.log")!="beforechanged" || readText(L"removed.txt")!="recover" ||
            readText(L"conflict.log")!="later") return 47;
        if (value(L"DisplayVersion")!=L"1.0" || value(L"OldSetting")!=L"original" || value(L"Conflict")!=L"later")
            return 48;
        if (readText(L"wide.bin")!=std::string(wideFileSize,'B')) return 64;
        std::vector<BYTE> recovered(wideValueSize);
        DWORD count=DWORD(recovered.size());
        if (RegGetValueW(HKEY_CURRENT_USER,(uninstallPath+product).c_str(),L"WideSetting",RRF_RT_REG_BINARY,
            nullptr,recovered.data(),&count)!=ERROR_SUCCESS || count!=wideValueSize ||
            !std::all_of(recovered.begin(),recovered.end(),[](BYTE b){return b==0x5A;})) return 65;
        if (reopened.rollback(snapshot.id,allow,log).ok) return 49;
        std::ofstream(work/L"Sessions"/(snapshot.id+L".undo"),std::ios::binary)<<"invalid";
        if (!reopened.rollbackItems(snapshot.id).empty()) return 50;
    }
    return 0;
}
} // namespace
int wmain() {
    auto stem=fs::path(exe()).stem().wstring();
    if (stem.starts_with(L"PurgeFixture") && stem.ends_with(L"Setup")) return dummy(stem.substr(0,stem.size()-5));
    if (IsUserAnAdmin()) return 55; // never create live VSS sets in the non-admin fixture
    if (!vssNameChecks()) return 87;
    Str name=L"PurgeFixture"+std::to_wstring(GetCurrentProcessId())+std::to_wstring(GetTickCount64());
    auto work=fs::temp_directory_path()/name;
    if (!fs::create_directory(work)) return 80;
    int result=0;
    {
        Monitor mon(work);
        if (mon.launch((work/L"missing.exe").native()).ok || mon.launch(L"bad.cmd").ok ||
            mon.stop(L"unknown").ok || !mon.sessions().empty()) result=81;
        if (!result) result=test(mon,name+L"Manual",false,work);
        if (!result) { result=test(mon,name+L"Automatic",true,work); if (result) result+=20; }
    }
    if (!result) {
        std::ofstream(work/L"Sessions"/L"000.trace",std::ios::binary)<<"invalid";
        Monitor mon(work);
        auto sessions=mon.sessions();
        if (sessions.size()!=3 || sessions[0].running || sessions[1].running || sessions[2].running ||
            sessions[1].appIds!=sessions[2].appIds || sessions[1].id==sessions[2].id ||
            sessions[0].changes.size()<4 || !sessions[0].name.ends_with(L"AutomaticSetup.exe")) result=82;
        for (const auto& s:sessions) if (!s.trusted || !s.finishedAt || !ordinarySource(s.source)) result=84;
        bool readable=false;
        auto archived=Monitor::archive(work,readable);
        if (!readable || archived.size()!=3) result=66;
        for (const auto& item:archived) {
            auto original=std::find_if(sessions.begin(),sessions.end(),[&](const auto& entry){return entry.id==item.id;});
            if (item.trusted || item.running || original==sessions.end() || item.finishedAt!=original->finishedAt ||
                item.skipped!=original->skipped || item.changes.size()!=original->changes.size()) result=67;
        }
        if (!result) {
            auto dir=work/L"Sessions";
            {
                std::ofstream f(dir/L"111.trace",std::ios::binary);
                auto word=[&](DWORD v){f.write(reinterpret_cast<const char*>(&v),4);};
                auto text=[&](const Str& s){word(DWORD(s.size()));f.write(reinterpret_cast<const char*>(s.data()),2*s.size());};
                word(0x31525450);text(L"111");text(L"Legacy");text(L"legacy.exe");text(L"2025-01-01");
                word(0);word(1);word(14);text(L"HKCU\\Software\\PurgeFixture");text(L"");
            }
            {
                std::fstream f(dir/(sessions.front().id+L".trace"),std::ios::binary|std::ios::in|std::ios::out);
                DWORD magic{};
                f.read(reinterpret_cast<char*>(&magic),4);
                if (magic!=0x33525450) result=85;
                f.seekg(-1,std::ios::end);
                int last=f.get();
                f.seekp(-1,std::ios::end);
                f.put(char(last^1));
            }
            if (!sealedFixture(dir,false) || !sealedFixture(dir,true)) result=88;
            Monitor checked(work);
            auto persisted=checked.sessions();
            auto legacy=std::find_if(persisted.begin(),persisted.end(),[](auto& s){return s.id==L"111";});
            if (persisted.size()!=5 || legacy==persisted.end() || legacy->trusted || legacy->finishedAt ||
                legacy->changes.size()!=1 || legacy->changes[0].kind!=Kind::Key ||
                !legacy->changes[0].reg32 || !legacy->changes[0].created) result=86;
            for (auto& s:persisted) if (s.id==L"222" || s.id==L"333") {
                bool current=s.id==L"333";
                if (!s.trusted || s.finishedAt!=0x10000007bull || s.changes.size()!=1 ||
                    s.changes[0].kind!=Kind::Key || !s.changes[0].reg32 || !s.changes[0].created ||
                    s.source!=(current?L"scoped+etw+driver":L"legacy") ||
                    s.dropped!=(current?0x200000009ull:0ull) ||
                    s.changes[0].snapshot!=(current?Str(64,L'b'):Str{})) result=89;
            }
        }
    }
    std::error_code ec;
    auto folder=work/L"Sessions";
    for (fs::directory_iterator it(folder,ec); !ec && it!=fs::directory_iterator{};it.increment(ec))
        if (it->path().extension()==L".trace" || it->path().extension()==L".undo") fs::remove(it->path(),ec);
    for (auto file:{L"history.sqlite3",L"history.sqlite3-journal",L"history.sqlite3-shm",L"history.sqlite3-wal"})
        fs::remove(folder/file,ec);
    fs::remove(folder,ec);
    auto archive=work/L"RegistryBackups";
    for (fs::directory_iterator it(archive,ec); !ec && it!=fs::directory_iterator{};it.increment(ec))
        if (it->path().extension()==L".pgb") fs::remove(it->path(),ec);
    fs::remove(archive,ec);
    fs::remove(work,ec);
    for (auto suffix:{L"Manual",L"Automatic"}) {
        auto app=name+suffix;
        if (fs::exists(fs::path(local())/app) || fs::exists(fs::path(local())/(app+L"-neighbor")) ||
            !noKey(uninstallPath+app) || !noKey(L"Software\\"+app) || !noKey(associationPath(app))) return 83;
    }
    return result;
}
