#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>
#include <filesystem>
#include <functional>
#include <memory>
#include <atomic>

namespace purge {
using Str = std::wstring;
namespace fs = std::filesystem;
enum class Group { Apps, System, Hidden, Store };
struct App {
    Str id, name, publisher, version, date; // stable id, ISO local date
    Str folder, icon, command, regKey; // regKey full HKLM\... or HKCU\...
    Str package; // full package name for Store
    Group group = Group::Apps;
    uint64_t bytes = 0;
    bool reg32 = false, protectedItem = false, msi = false;
    int iconIndex = 0;
};
struct Result {
    bool ok = false;
    Str message;
    DWORD code = 0;
    bool reboot = false, cancelled = false;
};
struct Running { DWORD pid; Str name; };
struct Startup {
    Str id, name, command, source, publisher, path;
    bool enabled = true, valid = true, manageable = true;
};
std::vector<App> inventory(bool includeStore = true);
Result uninstall(const App& app);
std::vector<Running> activeProcesses(const App& app);
Result closeApps(const App& app); // request graceful close only
std::vector<Startup> startups();
Result setStartup(const Startup&, bool enabled);
Result removeStartup(const Startup&);
Result addStartup(const Str& exe);

enum class Kind { File, Folder, Key, Value, Service, Driver, RestoreFile, RestoreValue };
struct Trace {
    Kind kind = Kind::File;
    Str path, valueName; // full file path OR HKCU\... / HKLM\...
    bool reg32 = false, created = true;
    Str snapshot; // Optional manifest hash captured on completion.
};
struct Session {
    Str id, name, exe, date;
    bool running = false, partial = false;
    std::vector<Trace> changes;
    std::vector<Str> appIds;
    bool trusted = false; // DPAPI-protected session or current in-memory recording.
    uint64_t finishedAt = 0; // Windows FILETIME in 100 ns units, populated on completion.
    Str source = L"legacy"; // Active data sources, without making a completeness claim.
    uint64_t skipped = 0; // Snapshot limits, unreadable prior versions and validation gaps.
    uint64_t dropped = 0; // Known event losses, not an assurance of full coverage.
};
struct Item;
class Monitor {
    struct Impl;
    std::unique_ptr<Impl> p;
public:
    explicit Monitor(const fs::path& dataDir);
    ~Monitor();
    void automatic(bool on);
    static std::vector<Session> archive(const fs::path& dataDir, bool& readable);
    Result launch(const Str& installer);
    Result launch(const Str& installer, const App& existing);
    std::vector<Session> sessions(); // newest first, incl live
    Result stop(const Str& id);
    std::vector<Item> rollbackItems(const Str& sessionId);
    Result rollback(const Str& sessionId, const std::vector<Item>& items, std::vector<Str>& log);
};
struct Item {
    Trace target;
    Str owner, reason; // App.id, description or short reason label
    int confidence = 0; // 0..100
    uint64_t bytes = 0;
    bool allowed = false;
    std::shared_ptr<const void> validation;
};
struct Backup {
    Str id, date, description;
};
std::vector<Item> componentItems(const std::vector<App>& selected, const std::vector<App>& all);
std::vector<Item> registeredComponents(const std::vector<App>& selected, const std::vector<App>& all);
Str trackedSnapshot(const Trace& target);
Result removeComponent(const Item&, const fs::path&, std::vector<Str>&);
std::vector<Item> scan(const std::vector<App>& selected, const std::vector<App>& all,
                       const std::vector<Trace>& traces = {}, bool entryOnly = false);
Result clean(const std::vector<Item>& items, const fs::path& dataDir, bool allowReboot, std::vector<Str>& log);
std::vector<Backup> backups(const fs::path& dataDir);
Result restore(const Str& id, const fs::path& dataDir, std::vector<Str>& log);
}
