#include "trace_history.hpp"
#include <iostream>
#include <array>
#include <fstream>
using namespace purge;

namespace {
struct Fixture {
    fs::path root;
    bool created=false;
    ~Fixture(){
        if(!created)return;
        std::error_code ec;
        auto db=historydb::Database::file(root);
        for(auto suffix:{L"",L"-journal",L"-wal",L"-shm",L".link"})fs::remove(db.native()+suffix,ec);
        fs::remove(root,ec);fs::remove(root.parent_path(),ec);
    }
};
#define CHECK(cond) do{if(!(cond)){std::cerr<<"History check failed on line "<<__LINE__<<"\n";return 1;}}while(false)
}
int main(){
    Fixture f;
    f.root=fs::absolute(L"build")/(L"history-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()))/L"Sessions";
    CHECK(fs::create_directory(f.root.parent_path()));f.created=true;
    CHECK(fs::create_directory(f.root));
    auto file=historydb::Database::file(f.root);
    bool ready=false;
    CHECK(Monitor::archive(f.root.parent_path(),ready).empty()&&ready&&!fs::exists(file));
    Session s{};s.id=L"1-20";s.finishedAt=10;
    std::array<BYTE,4> payload{7,42,8,1};
    {
        historydb::Database db;
        CHECK(db.open(f.root,true));
        auto add=[&](){return db.save(s,payload.data(),static_cast<int>(payload.size()));};
        CHECK(!add());
        s.trusted=true;s.running=true;CHECK(!add());
        s.running=false;s.id=L"../../";CHECK(!add());
        s.id=L"1-20";CHECK(add());payload[0]=9;CHECK(add());
        s.id=L"1-21";s.finishedAt=11;CHECK(add());
        historydb::Database concurrent;
        CHECK(concurrent.open(f.root,false));
        int rows=0;
        CHECK(concurrent.read([&](const Str& id,const std::string& value){
            return id==(++rows==1?L"1-21":L"1-20")&&value.size()==4&&value[0]==9;
        }));
        CHECK(rows==2);
    }
    // A valid database with invalid DPAPI data must never supply a trusted session.
    CHECK(Monitor::archive(f.root.parent_path(),ready).empty()&&!ready);
    auto link=file.native()+L".link";
    if(CreateHardLinkW(link.c_str(),file.c_str(),nullptr)){
        historydb::Database guard;
        CHECK(!guard.open(f.root,true));
        CHECK(DeleteFileW(link.c_str()));
    }
    std::ofstream(file,std::ios::binary|std::ios::trunc)<<"not a database";
    CHECK(Monitor::archive(f.root.parent_path(),ready).empty()&&!ready);
    std::cout<<"PASS: SQLite read-only history, validation, replacement, order, concurrent reads and damage handling\n";
}
