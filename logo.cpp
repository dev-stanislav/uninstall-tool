#include "paint.hpp"
#include <iostream>
int main(){
    ULONG_PTR token;Gdiplus::GdiplusStartupInput input;
    if(Gdiplus::GdiplusStartup(&token,&input,nullptr))return 1;
    int result=[](){
        CLSID png={0x557cf406,0x1a04,0x11d3,{0x9a,0x73,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
        std::ofstream out("uninstall-tool.ico",std::ios::binary);
        unsigned short header[]={0,1,1,0,0,1,32};
        out.write((char*)header,sizeof header);
        Gdiplus::Bitmap b(256,256,PixelFormat32bppARGB);
        {Gdiplus::Graphics g(&b);g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);ui::mark(g,0,0,256);}
        IStream* s=nullptr;if(FAILED(CreateStreamOnHGlobal(nullptr,TRUE,&s)))return 1;
        if(b.Save(s,&png)==Gdiplus::Ok){
            STATSTG stat{};s->Stat(&stat,STATFLAG_NONAME);HGLOBAL h{};GetHGlobalFromStream(s,&h);
            DWORD ptr[]={stat.cbSize.LowPart,22};out.write((char*)ptr,8);
            out.write((char*)GlobalLock(h),ptr[0]);GlobalUnlock(h);s->Release();return out?0:1;
        }
        s->Release();return 1;
    }();Gdiplus::GdiplusShutdown(token);return result;
}
