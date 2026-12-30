#pragma once
#include "shared.hpp"
#include <objidl.h>
#include <gdiplus.h>
#include <string_view>

namespace ui {
inline std::string_view resourceBytes(int id){
    auto module=GetModuleHandleW(nullptr);
    auto entry=FindResourceW(module,MAKEINTRESOURCEW(id),RT_RCDATA);
    if(!entry)return {};
    auto handle=LoadResource(module,entry);
    if(!handle)return {};
    auto bytes=static_cast<const char*>(LockResource(handle));
    return bytes?std::string_view(bytes,SizeofResource(module,entry)):std::string_view{};
}

// Register private fonts only for this process. The same physical HFONT is
// selected for measuring and drawing, so text never passes through a scaled
// bitmap or fractional GDI+ layout.
class Typography {
    std::array<HANDLE,3> resources{};
    std::map<std::pair<int,int>,HFONT> cache;
    bool initialized=false;
public:
    Typography()=default;
    Typography(const Typography&)=delete;
    Typography& operator=(const Typography&)=delete;
    ~Typography(){
        clear();
        for(auto h:resources)if(h)RemoveFontMemResourceEx(h);
    }
    void prepare(){
        if(initialized)return;
        for(int i=0;i<3;++i){
            auto data=resourceBytes(300+i);
            DWORD count=0;
            if(!data.empty())resources[i]=AddFontMemResourceEx(const_cast<char*>(data.data()),(DWORD)data.size(),nullptr,&count);
        }
        initialized=true;
    }
    bool ready()const{
        return std::all_of(resources.begin(),resources.end(),[](HANDLE h){return h!=nullptr;});
    }
    void clear(){
        for(auto& entry:cache)if(entry.second)DeleteObject(entry.second);
        cache.clear();
    }
    static constexpr BYTE quality=ANTIALIASED_QUALITY;
    LPCWSTR family(int index)const{
        constexpr LPCWSTR names[]={L"Inter",L"Inter Medium",L"Inter SemiBold"};
        if(resources[index])return names[index];
        return index==2?L"Segoe UI Semibold":L"Segoe UI";
    }
    HFONT at(int pixels,int weight){
        int i=weight>=600?2:weight>=500?1:0;
        auto& slot=cache[{pixels,i}];
        if(!slot){
            slot=CreateFontW(-std::max(1,pixels),0,0,0,400+100*i,FALSE,FALSE,FALSE,DEFAULT_CHARSET,
                             OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,quality,DEFAULT_PITCH,family(i));
        }
        return slot?slot:(HFONT)GetStockObject(DEFAULT_GUI_FONT);
    }
};
} // namespace ui
