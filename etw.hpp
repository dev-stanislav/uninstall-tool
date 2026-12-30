#pragma once
#include "uninstall-tool.hpp"
#include <map>

namespace purge::watch {
struct InstallEvent {
    Trace target;
    DWORD pid=0;
    bool removed=false;
};

class InstallEvents {
    struct State;
    std::unique_ptr<State> p;
public:
    InstallEvents();
    ~InstallEvents();
    bool start();
    void stop();
    void bind(const Str& id,DWORD pid,uint64_t birth);
    void sync(const Str& id,const std::map<DWORD,uint64_t>& family);
    void forget(const Str& id);
    std::vector<InstallEvent> read(const Str& id,uint64_t& dropped,bool stop=false);
};

// A USN record only identifies an object and a reason. It never supplies
// process ownership or permission to remove that object on rollback.
class ChangeJournal {
    struct State;
    std::unique_ptr<State> p;
public:
    ChangeJournal();
    ~ChangeJournal();
    ChangeJournal(ChangeJournal&&) noexcept;
    ChangeJournal& operator=(ChangeJournal&&) noexcept;
    bool begin(const std::vector<Str>& roots);
    void allow(const Str& folder);
    void product(const Str& compactName);
    std::vector<Str> read(uint64_t& dropped,bool stop=false);
};
}
