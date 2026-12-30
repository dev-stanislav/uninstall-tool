#include "event_records.hpp"
#include <iostream>
using namespace purge;
using namespace purge::watch;
namespace {
using namespace records;
unsigned checks=0;
#define CHECK(condition) do { ++checks; if (!(condition)) {std::cerr<<"FAIL "<<__LINE__<<": " #condition "\n";return false;} } while(0)

bool kernelRecords() {
    Paths paths;
    paths.drives.emplace_back(L"\\Device\\HarddiskVolume11\\",L"C:\\");
    paths.userPrefix=L"\\REGISTRY\\USER\\S-1-5-21-11\\SOFTWARE\\";
    const Str app=L"\\Device\\HarddiskVolume11\\Program Files\\Sample\\";
    const Str group=paths.userPrefix+L"Sample\\Options";
    Family f;
    f.processes[225]=120;
    CHECK(!f.accepts(225,119));
    CHECK(f.accepts(225,120));
    CHECK(!f.accepts(226,121));
    CHECK(paths.file(app+L"..\\file").empty());
    CHECK(paths.file(app+L"file:x").empty());
    CHECK(paths.file(L"\\Device\\HarddiskVolume110\\Program Files\\Sample\\old").empty());
    CHECK(paths.file(app+L"abc ").empty());
    CHECK(paths.file(L"\\Device\\Mup\\Share\\file.txt").empty());
    f.file(225,OpenFileObject,5,app+L"file.bin",paths);
    CHECK(f.pending.empty());
    f.file(225,WriteFileObject,5,{},paths);
    CHECK(f.pending.size()==1 && f.pending[0].target.path==L"C:\\Program Files\\Sample\\file.bin");
    CHECK(f.pending[0].pid==225 && !f.pending[0].removed && !f.pending[0].target.created);
    f.file(225,WriteFileObject,5,{},paths);
    CHECK(f.pending.size()==1);
    f.file(225,RenameFileObject,5,{},paths);
    CHECK(f.pending.size()==2 && f.pending.back().removed && f.files.empty());
    f.file(225,WriteFileObject,5,{},paths);
    CHECK(f.pending.size()==2 && f.dropped==1);
    f.file(225,OpenFileObject,5,app+L"final.bin",paths);
    f.file(225,DeleteFileObject,5,{},paths);
    CHECK(f.pending.back().removed && f.pending.back().target.path.ends_with(L"final.bin"));
    f.file(225,OpenFileObject,5,app+L"a",paths);
    f.file(225,CloseFileObject,5,{},paths);
    CHECK(f.files.empty());
    f.pending.clear();
    f.registry(225,EVENT_TRACE_TYPE_REGOPEN,2,group,paths);
    CHECK(f.pending.empty() && f.keys.size()==1);
    f.registry(225,EVENT_TRACE_TYPE_REGSETVALUE,2,L"Colour",paths);
    CHECK(f.pending.size()==1 && f.pending[0].target.kind==Kind::Value && !f.pending[0].target.created);
    CHECK(f.pending[0].target.path==L"HKCU\\Software\\Sample\\Options" && f.pending[0].target.valueName==L"Colour");
    f.registry(225,EVENT_TRACE_TYPE_REGDELETEVALUE,2,L"",paths);
    CHECK(f.pending.size()==2 && f.pending.back().removed && f.pending.back().target.valueName.empty());
    f.registry(225,EVENT_TRACE_TYPE_REGCREATE,3,L"\\REGISTRY\\MACHINE\\SOFTWARE\\Wow6432Node\\Sample",paths);
    CHECK(f.pending.size()==3 && f.pending.back().target.reg32 && f.pending.back().target.path==L"HKLM\\Software\\Sample");
    f.registry(225,EVENT_TRACE_TYPE_REGKCBDELETE,2,L"",paths);
    f.registry(225,EVENT_TRACE_TYPE_REGSETVALUE,2,L"Unresolved",paths);
    CHECK(f.pending.size()==3 && f.dropped==2);
    f.registry(225,EVENT_TRACE_TYPE_REGDELETE,3,L"",paths);
    CHECK(f.pending.back().target.kind==Kind::Key && f.pending.back().removed && f.keys.empty());
    f.pending.clear();
    f.registry(225,EVENT_TRACE_TYPE_REGCREATE,1,L"\\REGISTRY\\USER\\S-1-5-21-110\\SOFTWARE\\Sample",paths);
    f.registry(225,EVENT_TRACE_TYPE_REGCREATE,2,L"\\REGISTRY\\MACHINE\\SYSTEM\\Example",paths);
    f.registry(225,EVENT_TRACE_TYPE_REGCREATE,3,group+L"\\..\\Fake",paths);
    CHECK(f.pending.empty() && f.keys.empty());
    f.registry(225,EVENT_TRACE_TYPE_REGKCBCREATE,9,group,paths);
    f.registry(225,EVENT_TRACE_TYPE_REGSETVALUE,9,L"bad\nname",paths);
    CHECK(f.pending.empty() && f.dropped==3);
    f.registry(225,EVENT_TRACE_TYPE_REGSETVALUE,9,Str(513,L'x'),paths);
    CHECK(f.pending.empty() && f.dropped==4);
    f.pending.resize(Family::maxObjects);
    f.registry(225,EVENT_TRACE_TYPE_REGSETVALUE,9,L"C",paths);
    CHECK(f.pending.size()==Family::maxObjects && f.dropped==5);
    f.pending.clear();
    f.file(225,OpenFileObject,4,app+L"first.exe",paths);
    f.file(226,WriteFileObject,4,{},paths);
    f.registry(226,EVENT_TRACE_TYPE_REGSETVALUE,9,L"C",paths);
    CHECK(f.pending.empty() && f.dropped==7);
    f.retire(225);
    CHECK(f.keys.empty() && f.files.empty() && !f.accepts(225,200));
    f.processes[225]=250;
    f.file(225,WriteFileObject,4,{},paths);
    f.registry(225,EVENT_TRACE_TYPE_REGSETVALUE,9,L"C",paths);
    CHECK(f.pending.empty() && f.dropped==9);
    uint64_t count=UINT64_MAX-1;
    loss(count,8);loss(count);
    CHECK(count==UINT64_MAX);
    return true;
}

std::vector<BYTE> block(USN next) {
    std::vector<BYTE> data(sizeof next);
    std::memcpy(data.data(),&next,sizeof next);
    return data;
}
void append(std::vector<BYTE>& data,USN value,DWORD reason,const Str& name,DWORD attributes=0) {
    USN_RECORD_V2 rec{};
    rec.FileNameOffset=static_cast<WORD>(offsetof(USN_RECORD_V2,FileName));
    rec.FileNameLength=static_cast<WORD>(name.size()*sizeof(wchar_t));
    rec.RecordLength=(rec.FileNameOffset+rec.FileNameLength+7u)&~7u;
    rec.MajorVersion=2;
    rec.ParentFileReferenceNumber=42;
    rec.Usn=value;
    rec.Reason=reason;
    rec.FileAttributes=attributes;
    const auto prior=data.size();
    data.resize(prior+rec.RecordLength);
    std::memcpy(data.data()+prior,&rec,rec.FileNameOffset);
    std::memcpy(data.data()+prior+rec.FileNameOffset,name.data(),rec.FileNameLength);
}
bool journalRecords() {
    AppScope scope;
    scope.roots={L"C:\\Program Files",L"C:\\Users\\A\\AppData\\Local"};
    CHECK(!scope.allowed(L"C:\\Program Files\\Demo\\a"));
    scope.products.insert(L"demo");
    CHECK(scope.allowed(L"c:\\Program Files\\De-mo\\a"));
    CHECK(scope.allowed(L"C:\\Users\\A\\AppData\\Local\\Programs\\Demo\\a"));
    CHECK(!scope.allowed(L"C:\\Program Files\\Demo2\\a"));
    CHECK(!scope.allowed(L"C:\\Program Files OLD\\Demo\\a"));
    CHECK(!scope.allowed(L"D:\\Program Files\\Demo\\a"));
    CHECK(!scope.allowed(L"C:\\Program Files\\Demo\\..\\Other\\a"));
    scope.folders.emplace_back(L"C:\\Program Files\\Vendor\\Unrelated");
    CHECK(scope.allowed(L"C:\\Program Files\\Vendor\\Unrelated\\setup\\logo"));
    CHECK(!scope.allowed(L"C:\\Program Files\\Vendor\\Unrelated2\\setup\\logo"));
    USN cursor=100;
    auto data=block(900);
    append(data,101,USN_REASON_DATA_OVERWRITE,L"demo.log");
    append(data,200,USN_REASON_FILE_CREATE,L"output");
    append(data,300,USN_REASON_RENAME_NEW_NAME,L"новий.exe");
    append(data,400,USN_REASON_DATA_EXTEND|USN_REASON_FILE_DELETE,L"gone.exe");
    append(data,500,USN_REASON_FILE_CREATE,L"..");
    append(data,600,USN_REASON_DATA_EXTEND,L"name:stream");
    append(data,700,USN_REASON_FILE_CREATE,L"link",FILE_ATTRIBUTE_REPARSE_POINT);
    append(data,800,USN_REASON_FILE_CREATE,L"trailing.");
    std::vector<Str> hints;
    auto emit=[&](DWORDLONG parent,const Str& leaf){if(parent==42)hints.push_back(leaf);};
    CHECK(parse(data,cursor,emit));
    CHECK(cursor==900 && hints.size()==3 && hints[0]==L"demo.log" && hints[1]==L"output" && hints[2]==L"новий.exe");
    hints.clear();
    CHECK(!parse(data,cursor,emit) && cursor==900);
    CHECK(!parse(block(700),cursor,emit));
    CHECK(parse(block(901),cursor,emit) && cursor==901);
    cursor=100;
    auto broken=data;
    broken.pop_back();
    CHECK(!parse(broken,cursor,emit) && cursor==100 && hints.empty());
    for (auto off:{offsetof(USN_RECORD_V2,RecordLength),offsetof(USN_RECORD_V2,MajorVersion),
                   offsetof(USN_RECORD_V2,FileNameOffset),offsetof(USN_RECORD_V2,FileNameLength)}) {
        broken=data;broken[sizeof(USN)+off]=1;
        CHECK(!parse(broken,cursor,emit) && cursor==100 && hints.empty());
    }
    broken=block(1000);
    append(broken,900,USN_REASON_FILE_CREATE,L"new");
    append(broken,850,USN_REASON_FILE_CREATE,L"old");
    CHECK(!parse(broken,cursor,emit) && hints.empty());
    CHECK(!parse({},cursor,emit));
    for (size_t n=1;n<sizeof(USN);++n)
        CHECK(!parse(std::span<const BYTE>(data.data(),n),cursor,emit));
    return true;
}
bool unavailable() {
    uint64_t dropped=0;
    ChangeJournal journal;
    CHECK(!journal.begin({}));
    journal.allow(L"C:\\Program Files\\Sample");
    journal.product(L"sample");
    auto moved=std::move(journal);
    CHECK(moved.read(dropped,true).empty() && journal.read(dropped,false).empty() && dropped==0);
    InstallEvents events;
    events.bind(L"test",123,111);
    CHECK(events.read(L"test",dropped,true).empty() && !dropped);
    events.forget(L"test");
    events.stop();
    return true;
}
}
int main() {
    if (!kernelRecords() || !journalRecords() || !unavailable()) return 1;
    std::cout<<"PASS "<<checks<<" offline ETW and NTFS journal checks\n";
    return 0;
}
