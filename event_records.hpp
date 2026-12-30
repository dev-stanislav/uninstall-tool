#pragma once
#include "etw.hpp"
#include <evntrace.h>
#include <winioctl.h>
#include <algorithm>
#include <cstring>
#include <cwctype>
#include <set>
#include <span>
#include <string_view>

// Decoders are separate from ETW and device handles so truncated records,
// out-of-scope objects and loss handling can be tested without elevation.
namespace purge::watch::records {
using View=std::wstring_view;
inline void loss(uint64_t& n,uint64_t amount=1) {
    n+=std::min(amount,UINT64_MAX-n);
}
inline bool starts(View path,View prefix) {
    return !prefix.empty() && path.size()>=prefix.size() && prefix.size()<=INT_MAX &&
        CompareStringOrdinal(path.data(),static_cast<int>(prefix.size()),prefix.data(),
            static_cast<int>(prefix.size()),TRUE)==CSTR_EQUAL;
}
inline bool below(View path,View folder) {
    return path.size()>folder.size()+1 && starts(path,folder) && path[folder.size()]==L'\\';
}
inline bool validPart(View name) {
    return !name.empty() && name.size()<=255 && name.back()!=L'.' && name.back()!=L' ' &&
        name.find_first_of(L"\\/:*?\"<>|")==View::npos &&
        std::none_of(name.begin(),name.end(),[](wchar_t c){return c<32;});
}
inline bool safePath(View parts) {
    if (parts.empty() || parts.size()>2048) return false;
    for (;;) {
        auto slash=parts.find(L'\\');
        if (!validPart(parts.substr(0,slash))) return false;
        if (slash==View::npos) return true;
        parts.remove_prefix(slash+1);
    }
}
inline bool absolute(View path) {
    return path.size()>3 && path.size()<=2048 && path[1]==L':' && path[2]==L'\\' &&
        towupper(path.front())>=L'A' && towupper(path.front())<=L'Z' && safePath(path.substr(3));
}
inline Str compact(View s) {
    Str out;
    for (wchar_t c:s) if (c>=128 || iswalnum(c)) out+=static_cast<wchar_t>(towlower(c));
    return out;
}

struct Paths {
    std::vector<std::pair<Str,Str>> drives;
    Str userPrefix;
    Str file(View nt) const {
        for (const auto& [device,root]:drives) if (starts(nt,device)) {
            auto tail=nt.substr(device.size());
            if (safePath(tail) && root.size()+tail.size()<=2048) return root+Str(tail);
            break;
        }
        return {};
    }
    // Only the user's actual SID hive and HKLM\Software are eligible.
    // HKCU aliases from other profiles and the Classes hive are not imported.
    bool key(View nt,Trace& t) const {
        constexpr View machine=L"\\REGISTRY\\MACHINE\\SOFTWARE\\",wow=L"WOW6432Node\\";
        t={Kind::Key,{},{},false,false};
        if (starts(nt,machine)) {
            nt.remove_prefix(machine.size());
            if (starts(nt,wow)) {
                nt.remove_prefix(wow.size());
                t.reg32=true;
            }
            t.path=L"HKLM\\Software\\";
        } else if (starts(nt,userPrefix)) {
            nt.remove_prefix(userPrefix.size());
            t.path=L"HKCU\\Software\\";
        } else return false;
        if (t.path.size()+nt.size()>2048 || !safePath(nt)) return false;
        t.path+=nt;
        return true;
    }
};

// Windows kernel MOF FileIo and Registry_TypeGroup1 event opcodes.
enum FileOperation : BYTE { OpenFileObject=64,CloseFileObject=66,WriteFileObject=68,
                            DeleteFileObject=70,RenameFileObject=71 };
struct Family {
    static constexpr size_t maxObjects=8192;
    using Object=std::pair<DWORD,uint64_t>;
    std::map<DWORD,uint64_t> processes;
    std::map<Object,Str> files;
    std::map<Object,Trace> keys;
    std::vector<InstallEvent> pending;
    uint64_t dropped=0,priorLoss=0;
    bool accepts(DWORD pid,uint64_t tick) const {
        auto it=processes.find(pid);
        return pid>4 && it!=processes.end() && tick>=it->second;
    }
    void retire(DWORD pid) {
        if (!processes.erase(pid)) return;
        // Pointer-shaped kernel IDs may be shared or reused. A new process
        // must never inherit any name from a previous lifetime of its PID.
        auto clear=[pid](auto& objects){
            objects.erase(objects.lower_bound({pid,0}),objects.upper_bound({pid,UINT64_MAX}));
        };
        clear(files);clear(keys);
    }
    void submit(Trace t,DWORD pid,bool removed) {
        if (!pending.empty()) {
            auto& prior=pending.back();
            if (prior.pid==pid && prior.removed==removed && prior.target.kind==t.kind &&
                prior.target.reg32==t.reg32 && prior.target.path==t.path && prior.target.valueName==t.valueName)
                return;
        }
        if (pending.size()>=maxObjects) {loss(dropped);return;}
        pending.push_back({std::move(t),pid,removed});
    }
    void file(DWORD pid,BYTE type,uint64_t id,View name,const Paths& paths) {
        if (!id) {loss(dropped);return;}
        Object object{pid,id};
        if (type==CloseFileObject || type==OpenFileObject) {
            files.erase(object);
            if (type==CloseFileObject) return;
            auto path=paths.file(name);
            if (path.empty()) return;
            if (files.size()>=maxObjects) {loss(dropped);return;}
            files.emplace(object,std::move(path));
            return;
        }
        auto it=files.find(object);
        if (it==files.end()) {loss(dropped);return;}
        // Delete/rename indicate intent on the old name. Withdraw earlier
        // creation evidence conservatively. Directory notifications and USN
        // supply destination hints. An open event is never proof of creation.
        bool remove=type==DeleteFileObject || type==RenameFileObject;
        if (!remove && type!=WriteFileObject) return;
        submit({Kind::File,it->second,{},false,false},pid,remove);
        if (remove) files.erase(it);
    }
    void registry(DWORD pid,BYTE type,uint64_t id,View name,const Paths& paths) {
        Object handle{pid,id};
        if (type==EVENT_TRACE_TYPE_REGKCBDELETE || type==27) {
            keys.erase(handle);
            return;
        }
        if (type==EVENT_TRACE_TYPE_REGSETVALUE || type==EVENT_TRACE_TYPE_REGDELETEVALUE) {
            // In classic kernel Registry events, SetValue and DeleteValue
            // carry the VALUE name in KeyName. Resolve its key only from a
            // matching open/create in this session. No value data is read.
            auto it=keys.find(handle);
            if (!id || it==keys.end() || name.size()>512 ||
                std::any_of(name.begin(),name.end(),[](wchar_t c){return c<32;})) {loss(dropped);return;}
            auto t=it->second;
            t.kind=Kind::Value;
            t.valueName=name;
            submit(std::move(t),pid,type==EVENT_TRACE_TYPE_REGDELETEVALUE);
            return;
        }
        if (type==EVENT_TRACE_TYPE_REGDELETE) {
            Trace t;
            if (!paths.key(name,t)) {
                auto it=keys.find(handle);
                if (!name.empty() || it==keys.end()) {keys.erase(handle);return;}
                t=it->second;
            }
            keys.erase(handle);
            submit(std::move(t),pid,true);
            return;
        }
        if (type!=EVENT_TRACE_TYPE_REGCREATE && type!=EVENT_TRACE_TYPE_REGOPEN &&
            type!=EVENT_TRACE_TYPE_REGKCBCREATE) return;
        keys.erase(handle);
        Trace t;
        if (!paths.key(name,t)) return;
        if (id) {
            if (keys.size()<maxObjects) keys.emplace(handle,t);
            else loss(dropped);
        }
        if (type==EVENT_TRACE_TYPE_REGCREATE) submit(std::move(t),pid,false);
    }
};

struct AppScope {
    std::vector<Str> roots,folders;
    std::set<Str> products;
    bool allowed(View path) const {
        if (!absolute(path)) return false;
        for (auto& root:roots) {
            if (!below(path,root)) continue;
            for (auto& folder:folders) if (below(path,folder)) return true;
            auto part=path.substr(root.size()+1);
            if (starts(part,L"Programs\\")) part.remove_prefix(9);
            auto slash=part.find(L'\\');
            if (slash!=View::npos && products.contains(compact(part.substr(0,slash)))) return true;
        }
        return false;
    }
};

constexpr DWORD changed=USN_REASON_DATA_OVERWRITE|USN_REASON_DATA_EXTEND|USN_REASON_DATA_TRUNCATION|
    USN_REASON_FILE_CREATE|USN_REASON_RENAME_NEW_NAME|USN_REASON_BASIC_INFO_CHANGE;
// FSCTL_READ_USN_JOURNAL returns the next cursor, followed by non-NUL-terminated
// USN_RECORD_V2 entries. V2 is explicitly requested on fixed NTFS drives only.
// Validate the entire block first. Never emit a prefix of a damaged record set.
template<class Fn>
bool parse(std::span<const BYTE> input,USN& cursor,Fn emit) {
    if (input.size()<sizeof(USN) || input.size()>65536) return false;
    USN next;
    std::memcpy(&next,input.data(),sizeof next);
    if (next<cursor) return false;
    input=input.subspan(sizeof next);
    constexpr size_t header=offsetof(USN_RECORD_V2,FileName);
    for (int pass=0;pass<2;++pass) {
        USN prior=cursor;
        for (auto remaining=input;!remaining.empty();) {
            if (remaining.size()<header) return false;
            USN_RECORD_V2 h{};
            std::memcpy(&h,remaining.data(),header);
            if (h.MajorVersion!=2 || h.RecordLength>remaining.size() || h.RecordLength<header ||
                h.RecordLength%8 || h.FileNameOffset<header || h.FileNameOffset%2 ||
                h.FileNameOffset>h.RecordLength || !h.FileNameLength || h.FileNameLength%2 ||
                h.FileNameLength>h.RecordLength-h.FileNameOffset || h.FileNameLength>255*sizeof(wchar_t) ||
                h.Usn<prior || h.Usn>=next || !h.ParentFileReferenceNumber) return false;
            prior=h.Usn+1;
            if (pass && (h.Reason&changed) &&
                !(h.Reason&(USN_REASON_FILE_DELETE|USN_REASON_RENAME_OLD_NAME)) &&
                !(h.FileAttributes&(FILE_ATTRIBUTE_SYSTEM|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE))) {
                Str name(h.FileNameLength/sizeof(wchar_t),0);
                std::memcpy(name.data(),remaining.data()+h.FileNameOffset,h.FileNameLength);
                if (validPart(name)) emit(h.ParentFileReferenceNumber,name);
            }
            remaining=remaining.subspan(h.RecordLength);
        }
    }
    cursor=next;
    return true;
}
} // namespace purge::watch::records
