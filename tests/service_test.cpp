#define UNINSTALL_TOOL_SERVICE_TEST
#include "../service.cpp"
#include "service_history.hpp"
#include <iostream>

namespace {
using namespace purge;
using namespace purge::service;
int passed=0;
#define REQUIRE(condition) do {if(!(condition)){std::cerr<<"Service check failed on line "<<__LINE__<<": "<<#condition<<"\n";return 1;}++passed;} while(false)
int checks(int argc,wchar_t** argv){
    Changes watcher;
    std::vector<Change> journal;
    auto emit=[&](const Change& c){journal.push_back(c);return true;};
    Rows initial{{L"Fixture",{Category::App32,L"Приклад",L"1.0"}}};
    REQUIRE(watcher.update(initial,emit)&&journal.empty());
    REQUIRE(watcher.update({{L"fixture",{}}},emit)&&journal.empty());
    REQUIRE(watcher.update(initial,emit)&&journal.empty());
    auto current=initial;
    current.at(L"Fixture").version=L"2.0";
    current.emplace(L"service",Entry{Category::Service,L"service",{}});
    current.emplace(L"device",Entry{Category::Device,L"device",{}});
    REQUIRE(watcher.update(current,emit)&&journal.size()==3);
    REQUIRE(watcher.update(current,emit)&&journal.size()==3);
    REQUIRE(watcher.update({},emit)&&journal.size()==6);
    REQUIRE(!watcher.update(initial,[](const Change&){return false;}));
    REQUIRE(watcher.update(initial,emit)&&journal.size()==7);
    REQUIRE(journal.back().action==Action::Added);
    uint64_t sequence=0;
    std::vector<Session> serviceRows;
    for(auto& observation:journal){
        auto body=format(observation);
        REQUIRE(!body.empty());
        auto event=parse(body);
        REQUIRE(event&&event->action==observation.action&&event->entry==observation.entry&&event->key==observation.key);
        auto entry=history::makeSession(body,133877664000000000ULL,++sequence);
        REQUIRE(entry&&entry->partial&&!entry->trusted&&!entry->running&&entry->exe.empty()&&entry->appIds.empty());
        REQUIRE(entry->source==L"service"&&entry->id.starts_with(L"service-")&&entry->changes.size()==1);
        REQUIRE(entry->changes.front().reg32==(observation.entry.kind==Category::App32));
        REQUIRE(entry->changes.front().created==(observation.action==Action::Added));
        REQUIRE(entry->changes.front().path.ends_with(L"\\"+observation.key));
        serviceRows.push_back(*entry);
    }
    Session active;
    active.running=true;active.id=L"in-progress";
    std::vector<Session> combined{active};
    history::merge(combined,serviceRows);
    history::merge(combined,serviceRows);
    REQUIRE(combined.size()==serviceRows.size()+1&&combined.front().id==active.id);
    REQUIRE(!parse(L"Added | Application x64 | Test | 1 | Bad\\Key"));
    REQUIRE(!parse(L"Removed | Service | Test |  | Test | Fake"));
    REQUIRE(!parse(L"Added | not a type | T | 1 | Key"));
    REQUIRE(!parse(L"Rollback | Application x64 | T | 1 | Key"));
    REQUIRE(!parse(L"Added | Application x64 | T | 1 | \x202ERegistry"));
    REQUIRE(!parse(L"Added | Driver | T | 1 | Key\nFault"));
    REQUIRE(!safe(std::wstring(1,wchar_t(0xdc00)),1));
    REQUIRE(!history::makeSession(format(journal[0]),0,3));
    REQUIRE(!history::makeSession(format(journal[0]),133877664000000000ULL,0));
    REQUIRE(!parse(std::wstring(721,L'Q')));
    REQUIRE(!format({Action::Added,L"Fixture",{Category::App64,L"Test",L"3"}}).empty());
    REQUIRE(format({Action::Updated,L"Fixture",{Category::Unknown,L"Test",L"3"}}).empty());
    history::Buffer buffer{};
    buffer[0].Type=EvtVarTypeUInt64; buffer[0].UInt64Val=42;
    buffer[1].Type=EvtVarTypeFileTime; buffer[1].FileTimeVal=133877664000000000ULL;
    buffer[2].Type=EvtVarTypeString;
    auto message=format(journal.front());
    auto payload=reinterpret_cast<wchar_t*>(&buffer[4]);
    const DWORD bytes=DWORD((message.size()+1)*sizeof(*payload)),used=4*sizeof(EVT_VARIANT)+bytes;
    REQUIRE(used<=sizeof(buffer));
    memcpy(payload,message.c_str(),bytes);
    buffer[2].StringVal=payload;
    REQUIRE(history::decode(buffer,used,3));
    REQUIRE(!history::decode(buffer,used-2,3));
    REQUIRE(!history::decode(buffer,used,4));
    buffer[2].Type=EvtVarTypeString|EVT_VARIANT_TYPE_ARRAY; buffer[2].Count=1;
    memcpy(&buffer[3],&payload,sizeof(payload)); buffer[2].StringArr=reinterpret_cast<LPWSTR*>(&buffer[3]);
    REQUIRE(history::decode(buffer,used,3));
    buffer[2].Count=2;
    REQUIRE(!history::decode(buffer,used,3));
    buffer[2].Count=1; buffer[2].StringArr=nullptr;
    REQUIRE(!history::decode(buffer,used,3));
    // Validate the actual Windows reader setup without writing events or creating a service.
    LPCWSTR paths[]={L"Event/System/EventRecordID",L"Event/System/TimeCreated/@SystemTime",L"Event/EventData/Data"};
    history::Event context(EvtCreateRenderContext(DWORD(std::size(paths)),paths,EvtRenderContextValues));
    REQUIRE(context.handle);
    history::Event query(EvtQuery(nullptr,L"Application",L"*[System[Provider[@Name='UninstallToolMonitor'] and (EventID=1000)]]",
                                  EvtQueryChannelPath|EvtQueryReverseDirection));
    REQUIRE(query.handle);
    auto stateNow=status();
    REQUIRE(stateNow<=SERVICE_PAUSED);
    std::vector<Session> logs;
    appendHistory(logs,true);
    REQUIRE(logs.size()<=100);
    if(argc==2){
        auto file=fs::absolute(argv[1]).native();
        auto module=LoadLibraryExW(file.c_str(),nullptr,LOAD_LIBRARY_AS_DATAFILE|LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        REQUIRE(module);
        wchar_t text[512]{};
        DWORD_PTR args[]={reinterpret_cast<DWORD_PTR>(L"Application test")};
        auto size=FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE|FORMAT_MESSAGE_ARGUMENT_ARRAY,module,
                                 eventId,0,text,DWORD(std::size(text)),reinterpret_cast<va_list*>(args));
        REQUIRE(size&&std::wstring_view(text).starts_with(L"Application test"));
        REQUIRE(FindResourceW(module,MAKEINTRESOURCEW(1),RT_VERSION));
        FreeLibrary(module);
    }
    std::cout<<"PASS "<<passed<<" background service registration, read-only history and message checks\n";
    return 0;
}
} // namespace
int wmain(int argc,wchar_t** argv){return checks(argc,argv);}
