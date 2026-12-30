#pragma once
#include <windows.h>
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>

// Machine observations are deliberately limited to public registration
// metadata. They never supply an executable, an installer ID or undo authority.
namespace purge::service {
inline constexpr wchar_t name[]=L"UninstallToolMonitor";
inline constexpr DWORD eventId=1000;
inline constexpr wchar_t applications[]=L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
inline constexpr wchar_t components[]=L"SYSTEM\\CurrentControlSet\\Services";
enum class Category { App64, App32, Service, Device, Unknown };
enum class Action { Added, Updated, Removed };
inline constexpr std::array labels{L"Application x64",L"Application x86",L"Service",L"Driver"};
inline constexpr std::array actions{L"Added",L"Updated",L"Removed"};
struct Entry {
    Category kind=Category::Unknown;
    std::wstring title,version;
    bool operator==(const Entry&)const =default;
};
struct Change {
    Action action{};
    std::wstring key;
    Entry entry;
};
struct ByName {
    bool operator()(const std::wstring& l,const std::wstring& r)const{
        return CompareStringOrdinal(l.c_str(),-1,r.c_str(),-1,TRUE)==CSTR_LESS_THAN;
    }
};
using Rows=std::map<std::wstring,Entry,ByName>;

// Only reconcile a completely enumerated hive. Inaccessible metadata on a
// still-present key is neither removal nor an update.
class Changes {
    std::optional<Rows> previous;
public:
    template<typename Emit>
    bool update(Rows now,Emit emit){
        if(previous){
            for(auto& [key,value]:now){
                auto old=previous->find(key);
                if(value.kind==Category::Unknown){
                    if(old!=previous->end())value=old->second;
                    continue;
                }
                if(old==previous->end()||old->second.kind==Category::Unknown){
                    if(!emit(Change{Action::Added,key,value}))return false;
                }else if(value!=old->second){
                    if(!emit(Change{Action::Updated,key,value}))return false;
                }
            }
            for(auto& [key,value]:*previous)
                if(value.kind!=Category::Unknown&&!now.contains(key)&&
                   !emit(Change{Action::Removed,key,value}))return false;
        }
        previous=std::move(now);
        return true;
    }
};
inline bool safe(std::wstring_view s,size_t limit){
    if(s.size()>limit)return false;
    for(size_t i=0;i<s.size();++i){
        const auto c=s[i];
        if(c<32 || (c>=127&&c<=159) || c==L'|' || (c>=0x2028&&c<=0x202e) ||
           (c>=0x2066&&c<=0x2069) || c==0xfffe || c==0xffff)return false;
        if(c>=0xd800&&c<0xdc00){
            if(++i>=s.size() || s[i]<0xdc00 || s[i]>0xdfff)return false;
        }else if(c>=0xdc00&&c<=0xdfff)return false;
    }
    return true;
}
inline bool validKey(std::wstring_view key){
    return !key.empty()&&key!=L"."&&key!=L".."&&key.find(L'\\')==key.npos&&safe(key,255);
}
inline bool valid(const Change& c){
    return size_t(c.action)<actions.size()&&size_t(c.entry.kind)<labels.size()&&validKey(c.key)&&
        !c.entry.title.empty()&&safe(c.entry.title,256)&&safe(c.entry.version,96);
}
// One insertion string lets Event Viewer display the same information even
// when the GUI is absent. No registry values other than names and versions.
inline std::wstring format(const Change& c){
    if(!valid(c))return {};
    return std::wstring(actions[size_t(c.action)])+L" | "+labels[size_t(c.entry.kind)]+
        L" | "+c.entry.title+L" | "+c.entry.version+L" | "+c.key;
}
inline std::optional<Change> parse(std::wstring_view text){
    if(text.size()>720)return {};
    std::array<std::wstring_view,5> pieces{};
    for(size_t i=0;i<4;++i){
        auto pos=text.find(L" | ");
        if(pos==text.npos)return {};
        pieces[i]=text.substr(0,pos);text.remove_prefix(pos+3);
    }
    pieces[4]=text;
    size_t action=0,kind=0;
    while(action<actions.size()&&pieces[0]!=actions[action])++action;
    while(kind<labels.size()&&pieces[1]!=labels[kind])++kind;
    if(action==actions.size()||kind==labels.size())return {};
    Change c{Action(action),std::wstring(pieces[4]),{Category(kind),std::wstring(pieces[2]),std::wstring(pieces[3])}};
    if(!valid(c))return {};
    return c;
}
} // namespace purge::service
