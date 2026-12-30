#include "shared.hpp"
#include <iostream>
#include <set>
#include <array>
#include <chrono>
#include <objbase.h>
using namespace purge;
#if defined(PURGE_CATALOG_TEST)
namespace purge { extern fs::path catalogFixtureFolder; }
namespace {
// Only this private, newly-created folder is used by the shortcut backend.
int shortcutTest(){
    GUID unique{}; wchar_t id[40]{};
    if(FAILED(CoCreateGuid(&unique)) || !StringFromGUID2(unique,id,40)) return 11;
    auto base=fs::temp_directory_path()/(Str(L"PurgeFixture-")+id);
    auto current=base/L"Startup", archive=base/L"uninstall-tool.RemovedStartup", parked=base/L"uninstall-tool.DisabledStartup";
    auto oldSlots=base/L"Purge.DisabledStartup",legacy=base/L"Purge";
    if(!CreateDirectoryW(base.c_str(),nullptr) || !CreateDirectoryW(current.c_str(),nullptr)) return 12;
    if(profileRoot(base)!=base/L"uninstall-tool" || !CreateDirectoryW(legacy.c_str(),nullptr) ||
        profileRoot(base)!=base/L"uninstall-tool" || !CreateDirectoryW((legacy/L"Sessions").c_str(),nullptr) ||
        profileRoot(base)!=legacy || !RemoveDirectoryW((legacy/L"Sessions").c_str()) ||
        !save(legacy/L"queue.txt",L"test") || profileRoot(base)!=legacy || !DeleteFileW((legacy/L"queue.txt").c_str()) ||
        !CreateDirectoryW((legacy/L"Components").c_str(),nullptr) || profileRoot(base)!=legacy ||
        !RemoveDirectoryW((legacy/L"Components").c_str()) || profileRoot(base)!=base/L"uninstall-tool" ||
        !RemoveDirectoryW(legacy.c_str())) return 24;
    catalogFixtureFolder=current;
    auto fake=base/(Str(L"Test application ")+id+L".exe");
    auto link=current/(fake.stem().wstring()+L".lnk");
    HANDLE h=CreateFileW(fake.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(h==INVALID_HANDLE_VALUE) return 13;
    CloseHandle(h);
    auto find=[&] {
        for(const auto& item:startups())
            if(item.source==L"Startup" && item.name==link.filename().wstring()) return item;
        return Startup{};
    };
    if(!addStartup(fake.wstring()).ok || !fs::exists(link) || addStartup(fake.wstring()).ok) return 14;
    auto orig=find();
    if(orig.id.empty() || !orig.enabled || !orig.valid || orig.path.empty() || !fs::equivalent(orig.path,fake)) return 15;
    auto modified=orig; modified.command+=L" /changed";
    if(setStartup(modified,false).ok || !fs::exists(link)) return 16;
    if(!setStartup(orig,false).ok || fs::exists(link) || !fs::exists(parked/link.filename())) return 17;
    auto disabled=find();
    if(disabled.enabled || !CreateDirectoryW(oldSlots.c_str(),nullptr) ||
       !CopyFileW((parked/link.filename()).c_str(),(oldSlots/link.filename()).c_str(),TRUE)) return 25;
    Startup old;
    for(const auto& item:startups())
        if(item.id==L"Folder:Startup:D:"+link.filename().wstring()) old=item;
    if(old.enabled || old.id==disabled.id || !setStartup(old,true).ok ||
       !fs::exists(link) || !fs::exists(parked/link.filename()) || setStartup(disabled,true).ok ||
       !RemoveDirectoryW(oldSlots.c_str()) || !DeleteFileW(link.c_str())) return 26;
    if(!setStartup(disabled,true).ok || !fs::exists(link)) return 18;
    auto active=find();
    if(!active.enabled || active.command!=orig.command || !removeStartup(active).ok || fs::exists(link)) return 19;
    fs::path backup;
    for(const auto& b:fs::directory_iterator(archive)){
        if(!backup.empty() || b.path().extension()!=L".bak" || b.path().filename().wstring().find(id)==Str::npos)
            return 20;
        backup=b.path();
    }
    if(backup.empty() || !MoveFileW(backup.c_str(),link.c_str())) return 21;
    auto restored=find();
    if(restored.id!=orig.id || restored.path!=orig.path || restored.command!=orig.command) return 22;
    catalogFixtureFolder.clear();
    if(!DeleteFileW(link.c_str()) || !DeleteFileW(fake.c_str()) || !RemoveDirectoryW(current.c_str()) ||
       !RemoveDirectoryW(parked.c_str()) || !RemoveDirectoryW(archive.c_str()) ||
       !RemoveDirectoryW(base.c_str())) return 23;
    std::cout<<"profile fallback, new and legacy startup shortcuts, duplicate rejection, stale command, disable, enable, remove, backup recovery: PASS\n";
    return 0;
}
}
#endif
int wmain() {
    auto start=std::chrono::steady_clock::now();
    auto classic=inventory(false);
    auto t0=std::chrono::steady_clock::now();
    auto apps=inventory(true);
    auto t1=std::chrono::steady_clock::now();
    std::set<Str> seen;
    std::array<int,4> totals{};
    int x86=0,msi=0,protectedStore=0,storeIcon=0,storeSize=0,regularIcon=0;
    for(auto& app:apps){
        if(app.id.empty()||!seen.insert(app.id).second||app.name.empty()) return 1;
        ++totals[static_cast<int>(app.group)];
        if(!app.package.empty()){
            if(!app.regKey.empty()||app.package.empty()) return 2;
            if(app.protectedItem) ++protectedStore;
            if((app.group==Group::System)!=app.protectedItem) return 8;
            if(!app.icon.empty()) ++storeIcon;
            if(app.bytes) ++storeSize;
        }else if(app.id.starts_with(L"WindowsUpdate:")){
            if(app.group!=Group::System || !app.protectedItem || !app.regKey.empty()) return 9;
        }else{
            if(app.regKey.empty() || !app.package.empty()) return 3;
            if(app.reg32) ++x86;
            if(!app.icon.empty()) ++regularIcon;
            if(app.msi) ++msi;
        }
    }
    for(auto& item:classic) if(!seen.contains(item.id)) return 10;
    auto boot=startups();
    auto t2=std::chrono::steady_clock::now();
    seen.clear();
    int tasks=0,readOnly=0;
    for(auto& item:boot) {
        if(item.id.empty() || !seen.insert(item.id).second || item.name.empty()) return 4;
        if(item.source==L"Task Scheduler") ++tasks;
        if(!item.manageable) ++readOnly;
    }
    App invalid;
    invalid.id=L":invalid:";
    if(uninstall(invalid).ok || !activeProcesses(invalid).empty()) return 5;
    invalid.group=Group::Store; invalid.protectedItem=true;
    if(uninstall(invalid).ok) return 6;
    Startup unknown;
    unknown.id=L":invalid:";
    if(removeStartup(unknown).ok || setStartup(unknown,false).ok || addStartup(L"").ok) return 7;
    std::cout<<"desktop="<<totals[0]<<" system="<<totals[1]<<" hidden="<<totals[2]
             <<" x86="<<x86<<" msi="<<msi<<" classicIcons="<<regularIcon<<" store="<<totals[3]
             <<" storeProtected="<<protectedStore<<" storeIcons="<<storeIcon<<" storeSizes="<<storeSize
             <<" startup="<<boot.size()<<" tasks="<<tasks<<" managedByOS="<<readOnly
             <<" classicMs="<<std::chrono::duration_cast<std::chrono::milliseconds>(t0-start).count()
             <<" inventoryMs="<<std::chrono::duration_cast<std::chrono::milliseconds>(t1-t0).count()
             <<" startupMs="<<std::chrono::duration_cast<std::chrono::milliseconds>(t2-t1).count()<<"\n";
#if defined(PURGE_CATALOG_TEST)
    if(int code=shortcutTest()) {std::wcerr<<L"Fixture failure "<<code<<L" in "<<catalogFixtureFolder.wstring()<<L"\n";return code;}
#endif
    return 0;
}
