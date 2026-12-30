#include "shared.hpp"
#include <shlobj.h>
#include <algorithm>
#include <stdexcept>
#include <iostream>
#include <fstream>
#include <chrono>
#include <cstring>
using namespace purge;
namespace {
int checks = 0;
void require(bool b,const char* why) {
    if(!b)throw std::runtime_error(why);
    ++checks;
}
struct TestArea {
    Str uid,key,registration;
    fs::path root,store;
    bool ownKey=false,ownRegistration=false,ownFolder=false,ownStore=false;
    void init() {
        GUID g{}; require(SUCCEEDED(CoCreateGuid(&g)),"GUID");
        wchar_t buf[64]{}; StringFromGUID2(g,buf,64);
        uid=L"PurgeFixture"+Str(buf);
        wchar_t base[32768]{};
        require(SUCCEEDED(SHGetFolderPathW(nullptr,CSIDL_LOCAL_APPDATA,nullptr,0,base)),"get local path");
        root=fs::path(base)/uid; store=fs::path(base)/(uid+L"Storage");
        ownFolder=fs::create_directory(root); require(ownFolder,"unique test folder");
        ownStore=fs::create_directory(store); require(ownStore,"unique data folder");
        key=L"Software\\"+uid;
        registration=L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"+uid;
        for(auto& branch : {key,registration}) {
            HKEY h=nullptr; DWORD created=0;
            require(RegCreateKeyExW(HKEY_CURRENT_USER,branch.c_str(),0,nullptr,0,KEY_ALL_ACCESS,nullptr,&h,&created)==ERROR_SUCCESS,"create fixture");
            RegCloseKey(h); require(created==REG_CREATED_NEW_KEY,"unexpected existing fixture");
            (branch==key?ownKey:ownRegistration)=true;
        }
    }
    ~TestArea(){
        if(!uid.starts_with(L"PurgeFixture{")||uid.size()<32)return;
        if(ownKey&&key.ends_with(uid))RegDeleteTreeW(HKEY_CURRENT_USER,key.c_str());
        if(ownRegistration&&registration.ends_with(uid))RegDeleteTreeW(HKEY_CURRENT_USER,registration.c_str());
        std::error_code ec;
        if(ownFolder&&root.is_absolute()&&root.filename()==uid)fs::remove_all(root,ec);
        if(ownStore&&store.is_absolute()&&store.filename()==uid+L"Storage")fs::remove_all(store,ec);
    }
};
Trace file(const fs::path& f){return {Kind::File,f.native(),{}};}
bool existsKey(const Str& key) {
    HKEY h=nullptr;
    if(RegOpenKeyExW(HKEY_CURRENT_USER,key.c_str(),0,KEY_READ,&h)!=ERROR_SUCCESS)return false;
    RegCloseKey(h);return true;
}
void setNumber(const Str& key,DWORD n){
    require(RegSetKeyValueW(HKEY_CURRENT_USER,key.c_str(),L"FixtureValue",REG_DWORD,&n,sizeof n)==ERROR_SUCCESS,"write fixture value");
}
void checkNumber(const Str& key,DWORD expected) {
    DWORD n=0,cb=4;
    require(RegGetValueW(HKEY_CURRENT_USER,key.c_str(),L"FixtureValue",RRF_RT_REG_DWORD,nullptr,&n,&cb)==ERROR_SUCCESS&&n==expected,"read fixture value");
}
// Random, unreferenced test names with no executable server. No file extension
// or existing class is bound to them. Never load modules or run a command.
struct PrivateRecord {
    Str path;
    REGSAM view=KEY_WOW64_64KEY;
    bool created=false;
    void create(const Str& key,REGSAM access=KEY_WOW64_64KEY) {
        path=key; view=access;
        HKEY h{}; DWORD state{};
        require(RegCreateKeyExW(HKEY_CURRENT_USER,path.c_str(),0,nullptr,0,KEY_ALL_ACCESS|view,nullptr,&h,&state)==ERROR_SUCCESS,"create test class");
        RegCloseKey(h);created=state==REG_CREATED_NEW_KEY;
        require(created,"test class must be unique");
    }
    bool present() const {
        HKEY h{};
        if(RegOpenKeyExW(HKEY_CURRENT_USER,path.c_str(),0,KEY_READ|view,&h)!=ERROR_SUCCESS)return false;
        RegCloseKey(h);return true;
    }
    void put(const Str& sub,const Str& value) const {
        HKEY h{};
        require(RegCreateKeyExW(HKEY_CURRENT_USER,(path+L"\\"+sub).c_str(),0,nullptr,0,KEY_ALL_ACCESS|view,nullptr,&h,nullptr)==ERROR_SUCCESS,"test class subkey");
        auto err=RegSetValueExW(h,nullptr,0,REG_SZ,reinterpret_cast<const BYTE*>(value.c_str()),DWORD((value.size()+1)*2));
        RegCloseKey(h);require(err==ERROR_SUCCESS,"test class value");
    }
    ~PrivateRecord() {
        if(!created||!path.starts_with(L"Software\\Classes\\"))return;
        auto cut=path.rfind(L'\\');
        HKEY parent{};
        if(RegOpenKeyExW(HKEY_CURRENT_USER,path.substr(0,cut).c_str(),0,
                        DELETE|KEY_ENUMERATE_SUB_KEYS|KEY_QUERY_VALUE|KEY_SET_VALUE|view,&parent)==ERROR_SUCCESS){
            RegDeleteTreeW(parent,path.substr(cut+1).c_str());
            RegCloseKey(parent);
        }
    }
};
void createdRollback(const TestArea& d,const App& app) {
    // Supply a synthetic, already completed and authenticated manifest, then run
    // the same ownership review, live selection reconciliation and removal stages
    // used by both the graphical and command line interfaces.
    auto folder=d.root/L"Recorded";
    require(fs::create_directory(folder),"new session folder");
    auto fresh=folder/L"fresh.bin",changed=d.root/L"changed.bin",unrelated=d.store/L"unrelated.bin";
    std::ofstream(fresh,std::ios::binary)<<"recorded";
    std::ofstream(changed,std::ios::binary)<<"initial";
    std::ofstream(unrelated,std::ios::binary)<<"untouched";
    auto branch=d.key+L"\\Recorded";
    auto conflict=d.key+L"\\Conflict";
    setNumber(branch,42);
    setNumber(conflict,1);
    Session session;
    session.id=L"1234-56-78";session.trusted=true;session.appIds={app.id};
    session.changes={file(fresh),{Kind::Folder,folder.native(),{}},file(changed),file(unrelated),
        {Kind::Key,L"HKCU\\"+branch,{}},{Kind::Key,L"HKCU\\"+conflict,{}}};
    for(auto& t:session.changes){
        t.snapshot=trackedSnapshot(t);require(t.snapshot.size()==64,"recorded object fingerprint");
    }
    FILETIME now{};GetSystemTimePreciseAsFileTime(&now);session.finishedAt=fileTicks(now);
    std::vector<Str> log;
    auto initial=review::prepare(session,{}, {app});
    require(initial.size()==6,"created object review");
    auto lookup=[](const auto& v,const Str& path)->Item{
        for(auto& i:v)if(i.target.path==path)return i;
        throw std::runtime_error("review item absent");
    };
    require(lookup(initial,fresh.native()).allowed&&!lookup(initial,unrelated.native()).allowed,"reject unrelated recorded path");
    require(lookup(initial,L"HKCU\\"+branch).allowed,"recorded settings available");
    auto legacy=session;
    legacy.trusted=false;
    require(review::prepare(legacy,{}, {app}).empty(),"untrusted manifest rejected");
    legacy.trusted=true;legacy.changes[0].snapshot.clear();
    require(!lookup(review::prepare(legacy,{}, {app}),fresh.native()).allowed,"no proof means no cleanup");
    App sibling=app; sibling.id+=L"-shared";
    auto shared=review::prepare(session,{}, {app,sibling});
    require(!lookup(shared,fresh.native()).allowed&&!lookup(shared,L"HKCU\\"+branch).allowed,"reject shared objects");
    auto before=fs::last_write_time(changed);
    std::ofstream(changed,std::ios::binary|std::ios::trunc)<<"changed";
    fs::last_write_time(changed,before); // identical length and write timestamp
    setNumber(conflict,2);
    auto current=review::prepare(session,{}, {app});
    auto stale=lookup(current,changed.native());
    require(!stale.allowed&&!stale.validation,"same-length edited file protected");
    require(!lookup(current,L"HKCU\\"+conflict).allowed,"later registry edit protected");
    std::vector<Item> previous,selected;
    require(!review::reconcile(current,{lookup(initial,changed.native())},previous,selected),"stale selected object rejected");
    require(!review::cleanSelected({lookup(initial,changed.native())},d.store,false,log,session.id).ok,"stale selection cannot bypass revalidation");
    std::vector<Item> requested{lookup(initial,fresh.native()),lookup(initial,folder.native()),lookup(initial,L"HKCU\\"+branch)};
    require(review::reconcile(current,requested,previous,selected)&&selected.size()==3,"revalidate approved objects");
    require(!review::cleanSelected(selected,unrelated,false,log,session.id).ok&&fs::exists(fresh),"failed archive blocks creation rollback");
    auto result=review::cleanSelected(selected,d.store,false,log,session.id);
    if(!result.ok)for(auto& line:log)std::wcerr<<line<<L"\n";
    require(result.ok&&!fs::exists(fresh)&&!fs::exists(folder)&&!existsKey(branch),"rollback created file, directory and key");
    auto text=[](const fs::path& p){std::ifstream in(p);std::string value;in>>value;return value;};
    require(text(changed)=="changed"&&text(unrelated)=="untouched","retain edited and unrelated files");
    checkNumber(conflict,2);
    auto list=backups(d.store);
    auto id=[&](const Str& path)->Str{
        for(const auto& b:list)if(b.description==path)return b.id;
        throw std::runtime_error("missing rollback backup");
    };
    require(restore(id(folder.native()),d.store,log).ok&&fs::is_directory(folder),"restore folder");
    require(restore(id(fresh.native()),d.store,log).ok&&text(fresh)=="recorded","restore protected file archive");
    require(!restore(id(fresh.native()),d.store,log).ok,"refuse restore collision");
    require(restore(id(L"HKCU\\"+branch),d.store,log).ok,"restore registry after rollback");
    checkNumber(branch,42);
    require(fs::remove(fresh)&&fs::remove(folder)&&fs::remove(changed)&&fs::remove(unrelated),"remove isolated file fixtures");
}
void privateRegistrations(const TestArea& d,const App& app) {
    std::vector<Str> log;
    Str id=d.uid.substr(d.uid.find(L'{'));
    Str cls=L"Software\\Classes\\CLSID\\"+id;
    Str prog=L"Software\\Classes\\PurgeFixture.Document."+id.substr(1,id.size()-2);
    PrivateRecord x64,x86,assoc,other;
    x64.create(cls); x86.create(cls,KEY_WOW64_32KEY);
    assoc.create(prog); other.create(prog+L".Shared");
    x64.put(L"InprocServer32",(d.root/L"uninstalled64.dll").native());
    x86.put(L"InprocServer32",(d.root/L"uninstalled32.dll").native());
    Str command=L"\""+(d.root/L"uninstalled.exe").native()+L"\" \"%1\"";
    assoc.put(L"shell\\open\\command",command);
    other.put(L"shell\\open\\command",command);
    other.put(L"shell\\edit\\command",L"\""+(d.store/L"unrelated.exe").native()+L"\" \"%1\"");
    auto items=scan({app},{app});
    auto sensitive=registeredComponents({app,app},{app});
    require(sensitive.size()==4,"component-only scan includes both views, private and blocked ProgIDs");
    for(const auto& result:sensitive) {
        require(result.owner==app.id&&result.target.kind==Kind::Key&&
                (result.reason==L"COM"||result.reason==L"Association"),"no ordinary files or settings in component scan");
        require(std::count_if(items.begin(),items.end(),[&](const Item& i){
            return i.target.path==result.target.path&&i.target.reg32==result.target.reg32&&i.reason==result.reason&&
                   i.allowed==result.allowed&&i.confidence==result.confidence&&i.owner==result.owner;
        })==1,"component scan agrees with full review");
    }
    App wrong=app; wrong.folder=d.store.native();
    require(registeredComponents({wrong},{app}).empty(),"reject mismatched ownership");
    require(registeredComponents({app},{}).empty(),"reject missing current owner");
    wrong=app; wrong.protectedItem=true;
    require(registeredComponents({app},{wrong}).empty(),"respect updated protection");
    auto item=[&](const PrivateRecord& rec)->Item{
        auto it=std::find_if(items.begin(),items.end(),[&](const Item& i){
            return i.target.path==L"HKCU\\"+rec.path&&i.target.reg32==(rec.view==KEY_WOW64_32KEY);
        });
        require(it!=items.end(),"missing registration in scan");
        return *it;
    };
    auto win64=item(x64),win32=item(x86),type=item(assoc),foreign=item(other);
    require(win64.allowed&&win32.allowed&&type.allowed&&!foreign.allowed,"ownership and registry view validation");
    auto traceOnly=scan({}, {}, {win64.target,type.target});
    require(traceOnly.empty(),"no class from unverified trace");
    require(!clean({foreign},d.store,false,log).ok&&other.present(),"skip ambiguous registrations");
    require(clean({win32},d.store,false,log).ok&&x64.present()&&!x86.present(),"remove only WOW64 class");
    require(clean({type},d.store,false,log).ok&&!assoc.present()&&other.present(),"remove only app ProgID");
    x64.put(L"InprocServer32",(d.store/L"changed.dll").native());
    require(!clean({win64},d.store,false,log).ok&&x64.present(),"stale COM server rejected");
    auto restoreKey=[&](const PrivateRecord& rec){
        Str title=L"HKCU\\"+rec.path+(rec.view==KEY_WOW64_32KEY?L" (32-bit)":L"");
        auto list=backups(d.store);
        auto b=std::find_if(list.begin(),list.end(),[&](auto& entry){return entry.description==title;});
        require(b!=list.end()&&restore(b->id,d.store,log).ok&&rec.present(),"restore class to original registry view");
    };
    restoreKey(x86);restoreKey(assoc);
}
}
int wmain() {
    TestArea d;
    try {
        d.init();
        std::vector<Str> log;
        Str hk=L"HKCU\\"+d.key;
        auto appDir=d.root;
        auto f=appDir/L"файл.bin";
        auto g=appDir/L"guard.bin";
        std::ofstream(f)<<"test";
        std::ofstream(g)<<"guard";
        for (auto leaf:{L"Purge",L"uninstall-tool",L"UninstallTool"}) {
            auto reserved=appDir/leaf;
            require(fs::create_directory(reserved),"reserved profile fixture");
            auto data=reserved/L"settings.ini";
            std::ofstream(data)<<"fixture";
            require(trackedSnapshot(file(data)).empty(),"skip profile files when preparing rollback");
            require(fs::remove(data)&&fs::remove(reserved),"remove profile fixture");
        }
        Trace key{Kind::Key,hk,{}};
        Trace num{Kind::Value,hk,L"FixtureValue"};
        Trace dir{Kind::Folder,appDir.native(),{}};
        setNumber(d.key,7);
        setNumber(d.key+L"\\SubKey",21);
        const wchar_t data[]=L"alpha\0beta\0";
        require(RegSetKeyValueW(HKEY_CURRENT_USER,(d.key+L"\\SubKey").c_str(),L"Multi",REG_MULTI_SZ,data,sizeof data)==ERROR_SUCCESS,"write MULTI_SZ");
        require(RegSetKeyValueW(HKEY_CURRENT_USER,d.registration.c_str(),L"DisplayName",REG_SZ,d.uid.c_str(),DWORD((d.uid.size()+1)*2))==ERROR_SUCCESS,"display name");
        App app; app.id=d.uid; app.name=d.uid; app.folder=appDir.native(); app.regKey=L"HKCU\\"+d.registration;
        auto begin=std::chrono::steady_clock::now();
        auto items=scan({app},{app},{file(f),num});
        auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-begin).count();
        std::cout<<"scan(ms): "<<elapsed<<" records: "<<items.size()<<"\n";
        require(std::count_if(items.begin(),items.end(),[&](const auto& i){return i.allowed&&i.target.kind==Kind::File&&i.target.path==f.native();})==1,"file dedup");
        require(std::count_if(items.begin(),items.end(),[&](const auto& i){return i.allowed&&i.target.path==hk;})==1,"registry key dedup");
        App protectedApp=app; protectedApp.protectedItem=true;
        require(scan({protectedApp},{protectedApp},{file(g),num}).empty(),"protected application");
        auto indirect=app; indirect.folder.clear(); indirect.icon=(appDir/L"app.exe").native();
        App sibling=app; sibling.id+=L"_x86"; sibling.folder=(d.store/L"Programs"/d.uid).native(); sibling.reg32=true;
        auto matching=scan({indirect},{indirect,sibling});
        require(std::any_of(matching.begin(),matching.end(),[&](const Item& i){
            return i.allowed&&i.target.path==f.native()&&i.reason==L"Install path";
        }),"separate x86 and x64 folders, icon fallback");
        require(std::none_of(matching.begin(),matching.end(),[&](const Item& i){return i.allowed&&i.target.path==hk;}),"shared registry blocked");
        App shared=app; shared.id+=L"_other";
        auto common=scan({app},{app,shared});
        require(std::none_of(common.begin(),common.end(),[&](const Item& i){return i.allowed&&i.target.path.starts_with(appDir.native());}),"shared path blocked");
        auto entries=scan({app},{app},{},true);
        require(entries.size()==1&&entries[0].target.path==app.regKey,"only entry");
        auto forget=clean(entries,d.store,false,log);
        require(forget.ok&&!existsKey(d.registration)&&fs::exists(f)&&existsKey(d.key),"only test registration removed");
        auto regs=backups(d.store);
        require(regs.size()==1&&restore(regs.front().id,d.store,log).ok&&existsKey(d.registration),"restore registration");
        require(!restore(regs.front().id,d.store,log).ok,"no overwrite");
        privateRegistrations(d,app);
        createdRollback(d,app);
        auto stale=scan({}, {}, {file(f)});
        require(stale.size()==1&&stale[0].allowed,"file scan");
        auto forged=stale; forged.front().target.path=g.native();
        require(!clean(forged,d.store,false,log).ok&&fs::exists(g),"reject changed target");
        for(auto kind:{Kind::Service,Kind::Driver,Kind::RestoreValue,Kind::RestoreFile}){
            auto unsupported=stale; unsupported.front().target.kind=kind;
            require(!clean(unsupported,d.store,false,log).ok&&fs::exists(f),"reject wrong validation kind");
        }
        std::ofstream(f)<<"changed";
        require(!clean(stale,d.store,false,log).ok&&fs::exists(f),"reject stale file");
        auto hard=appDir/L"hard.bin";
        fs::create_hard_link(f,hard);
        require(scan({}, {}, {file(f),file(hard)}).empty(),"skip hardlinks");
        fs::remove(hard);
        auto bad=file(g); bad.created=false;
        require(scan({}, {}, {bad,file(appDir/L".." /d.uid/L"guard.bin"),{Kind::Key,L"HKCU\\Software",{}},
            {Kind::Key,L"HKCU\\Software\\Microsoft",{}},{Kind::Folder,appDir.parent_path().native(),{}}}).empty(),"scope guard");
        auto eraseOne=scan({}, {}, {file(f),file(f)});
        require(eraseOne.size()==1&&clean(eraseOne,d.store,false,log).ok&&!fs::exists(f)&&fs::exists(g),"delete one file");
        require(!clean(scan({}, {}, {dir}),d.store,false,log).ok&&fs::exists(g),"no recursive deletion");
        auto protectedFile=d.store/L"keep.bin"; std::ofstream(protectedFile)<<"test";
        require(!clean(scan({}, {}, {file(protectedFile)}),d.store,false,log).ok&&fs::exists(protectedFile),"backup area protection");
        auto prev=scan({}, {}, {num});
        require(prev.size()==1,"registry value scan");
        auto staleTree=scan({}, {}, {key});
        setNumber(d.key,9);
        require(!clean(prev,d.store,false,log).ok,"stale value");
        require(!clean(staleTree,d.store,false,log).ok&&existsKey(d.key),"stale registry tree");
        checkNumber(d.key,9);
        auto val=scan({}, {}, {num});
        require(!clean(val,g,false,log).ok,"cannot clean without backup");
        checkNumber(d.key,9);
        require(clean(val,d.store,false,log).ok,"remove value");
        checkNumber(d.key+L"\\SubKey",21);
        regs=backups(d.store);
        auto findVal=std::find_if(regs.begin(),regs.end(),[](auto& b){return b.description.find(L"FixtureValue")!=Str::npos;});
        require(findVal!=regs.end()&&restore(findVal->id,d.store,log).ok,"restore value");
        checkNumber(d.key,9);
        auto tree=scan({}, {}, {num,key});
        require(tree.size()==1&&clean(tree,d.store,false,log).ok&&!existsKey(d.key),"remove fixture key tree");
        regs=backups(d.store);
        auto findKey=std::find_if(regs.begin(),regs.end(),[&](auto& b){return b.description==hk;});
        require(findKey!=regs.end()&&restore(findKey->id,d.store,log).ok,"restore fixture tree");
        checkNumber(d.key+L"\\SubKey",21); checkNumber(d.key,9);
        wchar_t read[128]{}; DWORD cb=sizeof read;
        require(RegGetValueW(HKEY_CURRENT_USER,(d.key+L"\\SubKey").c_str(),L"Multi",RRF_RT_REG_MULTI_SZ,nullptr,read,&cb)==ERROR_SUCCESS&&cb==sizeof data&&memcmp(read,data,cb)==0,"MULTI_SZ round trip");
        auto p=d.store/L"RegistryBackups"/(findKey->id+L".pgb");
        std::ofstream(p,std::ios::binary|std::ios::trunc)<<"corrupt";
        require(!restore(findKey->id,d.store,log).ok,"corrupt backup");
        require(!restore(L"../bad",d.store,log).ok,"invalid id");
        auto locked=CreateFileW(g.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
        require(locked!=INVALID_HANDLE_VALUE,"fixture lock");
        auto lockResult=clean(scan({}, {}, {file(g)}),d.store,false,log);
        CloseHandle(locked);
        require(!lockResult.ok&&!lockResult.reboot&&fs::exists(g),"locked file never scheduled without consent");
        require(clean(scan({}, {}, {dir,file(g)}),d.store,false,log).ok&&!fs::exists(g)&&!fs::exists(d.root),"file then empty directory");
        std::cout<<"PASS "<<checks<<" cleanup checks\n";
        return 0;
    } catch(const std::exception& e){
        std::cerr<<"FAIL: "<<e.what()<<" (checks="<<checks<<")\n";
        return 1;
    }
}
