#pragma once
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <vss.h>
#include <vswriter.h>
#include <vsbackup.h>
#include <vsserror.h>
#include <wrl/client.h>
#include <algorithm>
#include <condition_variable>
#include <cwctype>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib,"vssapi.lib")

namespace purge::watch::undo {
// A short-lived, disk-consistent reference for ordinary app files. No writers,
// exposed shares, persistent snapshots, volume restores or deletion of other sets.
// COM and VSS stay on one MTA thread even when launch and finish run on different
// threads. Only verified, immutable device paths are published to the monitor.
class ShadowSet final {
    using Volumes=std::map<wchar_t,std::wstring>;
    Volumes views;
    std::mutex lock;
    std::condition_variable signal;
    bool ready=false,release=false;
    std::thread owner;
    ShadowSet()=default;

    static Volumes volumes(const std::vector<std::wstring>& roots) {
        Volumes result;
        for (const auto& root:roots) {
            if (root.size()<3 || root[1]!=L':' || root[2]!=L'\\') continue;
            auto letter=static_cast<wchar_t>(towupper(root[0]));
            if (letter<L'A' || letter>L'Z' || result.contains(letter)) continue;
            wchar_t mount[MAX_PATH]{},name[MAX_PATH]{};
            if (!GetVolumePathNameW(root.c_str(),mount,MAX_PATH) || wcslen(mount)!=3 ||
                _wcsnicmp(mount,root.c_str(),3)!=0 || GetDriveTypeW(mount)!=DRIVE_FIXED ||
                !GetVolumeNameForVolumeMountPointW(mount,name,MAX_PATH)) continue;
            result.emplace(letter,name);
        }
        return result;
    }
    static bool create(IVssBackupComponents* backup,const Volumes& source,Volumes& result) {
        if (FAILED(backup->InitializeForBackup()) || FAILED(backup->SetContext(VSS_CTX_FILE_SHARE_BACKUP)))
            return false;
        VSS_ID set{};
        if (FAILED(backup->StartSnapshotSet(&set))) return false;
        std::map<std::wstring,VSS_ID> members;
        for (auto [letter,name]:source) {
            if (members.contains(name)) continue;
            VSS_ID member{};
            BOOL supported=FALSE;
            if (SUCCEEDED(backup->IsVolumeSupported(GUID_NULL,name.data(),&supported)) && supported &&
                SUCCEEDED(backup->AddToSnapshotSet(name.data(),GUID_NULL,&member))) members.emplace(name,member);
        }
        Microsoft::WRL::ComPtr<IVssAsync> pending;
        if (members.empty() || FAILED(backup->DoSnapshotSet(pending.GetAddressOf())) || !pending) return false;
        HRESULT state=VSS_S_ASYNC_PENDING;
        if (FAILED(pending->Wait(30000)) || FAILED(pending->QueryStatus(&state,nullptr)) ||
            state!=VSS_S_ASYNC_FINISHED) {
            if (state==VSS_S_ASYNC_PENDING) pending->Cancel();
            return false;
        }
        for (const auto& [letter,name]:source) {
            auto found=members.find(name);
            if (found==members.end()) continue;
            VSS_SNAPSHOT_PROP prop{};
            if (FAILED(backup->GetSnapshotProperties(found->second,&prop))) continue;
            struct FreeProp {
                VSS_SNAPSHOT_PROP* value;
                ~FreeProp(){VssFreeSnapshotProperties(value);}
            } freeProp{&prop};
            if (!IsEqualGUID(set,prop.m_SnapshotSetId) || !IsEqualGUID(found->second,prop.m_SnapshotId) ||
                prop.m_eStatus!=VSS_SS_CREATED || !prop.m_pwszSnapshotDeviceObject ||
                !prop.m_pwszOriginalVolumeName || _wcsicmp(prop.m_pwszOriginalVolumeName,name.c_str())!=0) continue;
            std::wstring device=prop.m_pwszSnapshotDeviceObject;
            if (device.ends_with(L'\\')) device.pop_back();
            if (deviceName(device)) result.emplace(letter,std::move(device));
        }
        return !result.empty();
    }
    void publish(Volumes paths) {
        std::unique_lock guard(lock);
        views=std::move(paths);
        ready=true;
        signal.notify_all();
        if (!views.empty()) signal.wait(guard,[this]{return release;});
    }
    void run(const Volumes& source) {
        if (FAILED(CoInitializeEx(nullptr,COINIT_MULTITHREADED))) {publish({});return;}
        struct Apartment { ~Apartment(){CoUninitialize();} } apartment;
        Microsoft::WRL::ComPtr<IVssBackupComponents> backup;
        Volumes paths;
        try {
            if (SUCCEEDED(CreateVssBackupComponents(backup.GetAddressOf())) && backup &&
                !create(backup.Get(),source,paths)) paths.clear();
        } catch (...) {paths.clear();}
        publish(std::move(paths));
        // VSS_CTX_FILE_SHARE_BACKUP releases this session's own snapshots with
        // the requester. This also covers shutdown and failed installer launches.
    }
public:
    ShadowSet(const ShadowSet&)=delete;
    ShadowSet& operator=(const ShadowSet&)=delete;
    ~ShadowSet() {
        if (!owner.joinable()) return;
        {
            std::lock_guard guard(lock);
            release=true;
            signal.notify_all();
        }
        owner.join();
    }
    static bool deviceName(const std::wstring& device) {
        constexpr auto prefix=L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy";
        const auto n=wcslen(prefix);
        return device.starts_with(prefix) && device.size()>n && device.size()<=n+10 &&
            device.find_first_not_of(L"0123456789",n)==std::wstring::npos;
    }
    static std::unique_ptr<ShadowSet> start(const std::vector<std::wstring>& roots) {
        if (!IsUserAnAdmin()) return {};
        auto source=volumes(roots);
        if (source.empty()) return {};
        std::unique_ptr<ShadowSet> set(new ShadowSet);
        try {
            set->owner=std::thread([ptr=set.get(),source=std::move(source)]{ptr->run(source);});
        } catch (...) {return {};}
        std::unique_lock guard(set->lock);
        set->signal.wait(guard,[&]{return set->ready;});
        if (set->views.empty()) return {};
        return set;
    }
    std::wstring device(const std::wstring& path) const {
        if (path.size()<4 || path[1]!=L':' || path[2]!=L'\\') return {};
        auto it=views.find(static_cast<wchar_t>(towupper(path[0])));
        return it==views.end()?std::wstring{}:it->second;
    }
};
} // namespace purge::watch::undo
