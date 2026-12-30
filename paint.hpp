#pragma once
#include "shared.hpp"
#include "vector_icons.hpp"
#include <objidl.h>
#include <gdiplus.h>
#include <shellapi.h>
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <dwmapi.h>
#include <unordered_map>
#include <cmath>
#pragma comment(lib,"gdiplus")
#pragma comment(lib,"dwmapi")
#pragma comment(lib,"comdlg32")
#pragma comment(lib,"comctl32")
namespace ui {
using namespace purge;
using Color=unsigned;
constexpr Color white=0xffffff, paper=0xf7f8fc, ink=0x182035, sub=0x647088, border=0xe6e9f1,
    primary=0x5657df, brand=0x4648cc, faint=0xececff, green=0x0c8166, warn=0xba581b, danger=0xc93a50;
inline COLORREF rgb(Color c){return RGB((c>>16)&255,(c>>8)&255,c&255);}
inline Gdiplus::Color color(Color c){return Gdiplus::Color(0xff000000|c);}
struct Box {
    int x,y,w,h;
    bool has(int a,int b)const{return a>=x&&b>=y&&a<x+w&&b<y+h;}
    Box inset(int n)const{return {x+n,y+n,w-2*n,h-2*n};}
};
inline void rounded(Gdiplus::GraphicsPath& p,float x,float y,float w,float h,float r){
    float d=(std::min)({2*r,h,w});
    p.AddArc(x,y,d,d,180,90);p.AddArc(x+w-d,y,d,d,270,90);
    p.AddArc(x+w-d,y+h-d,d,d,0,90);p.AddArc(x,y+h-d,d,d,90,90);p.CloseFigure();
}
inline void mark(Gdiplus::Graphics& g,float x,float y,float n){
    auto save=g.Save();g.TranslateTransform(x,y);g.ScaleTransform(n/64.f,n/64.f);
    Gdiplus::GraphicsPath tile;rounded(tile,0,0,64,64,17);
    Gdiplus::LinearGradientBrush gradient(Gdiplus::Point(3,0),Gdiplus::Point(56,61),color(0x8888ff),color(0x4040d2));
    g.FillPath(&gradient,&tile);
    for(int j=2;j>=0;j--){
        float mid=21.f+j*10.5f;
        Gdiplus::PointF a[]={{11,mid-1},{30,mid-11},{34,mid-11},{53,mid-1},{53,mid+1},{33,mid+12},{31,mid+12},{11,mid+1}};
        Gdiplus::SolidBrush b(color(j==2?0x76ecd9:j==1?0xadafff:0xffffff));
        Gdiplus::Pen pen(color(0x5855d9),2.4f);pen.SetLineJoin(Gdiplus::LineJoinRound);
        g.DrawPolygon(&pen,a,8);g.FillPolygon(&b,a,8);
    }
    g.Restore(save);
}
struct Paint {
    HDC dc;
    float z;
    Typography& fonts;
    VectorIcons& icons;
    int px(int a)const{return (int)std::lround(a*z);}
    RECT rect(Box a)const{return {px(a.x),px(a.y),px(a.x+a.w),px(a.y+a.h)};}
    void fill(Box a,Color c)const{
        auto r=rect(a);SetDCBrushColor(dc,rgb(c));FillRect(dc,&r,(HBRUSH)GetStockObject(DC_BRUSH));
    }
    void round(Box a,int radius,Color c,Color edge=0)const{
        if(a.w<=0||a.h<=0)return;
        Gdiplus::Graphics g(dc);g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        Gdiplus::GraphicsPath p;rounded(p,a.x*z+.5f,a.y*z+.5f,a.w*z-1,a.h*z-1,radius*z);
        Gdiplus::SolidBrush b(color(c));g.FillPath(&b,&p);
        if(edge){Gdiplus::Pen pen(color(edge),z);g.DrawPath(&pen,&p);}
    }
    void logo(Box a)const{
        Gdiplus::Graphics g(dc);g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);mark(g,a.x*z,a.y*z,a.w*z);
    }
    int width(const Str& s,int size=14,int weight=400)const{
        if(s.empty())return 0;
        auto previous=SelectObject(dc,fonts.at(px(size),weight));
        SIZE span{};
        GetTextExtentPoint32W(dc,s.data(),(int)s.size(),&span);
        SelectObject(dc,previous);
        return (int)std::ceil(span.cx/z);
    }
    void text(Box a,const Str& s,int size=14,Color col=ink,int weight=400,UINT align=DT_LEFT)const{
        if(a.w<1||a.h<1||s.empty())return;
        auto bounds=rect(a);
        auto previous=SelectObject(dc,fonts.at(px(size),weight));
        auto bg=SetBkMode(dc,TRANSPARENT);
        auto fg=SetTextColor(dc,rgb(col));
        DrawTextW(dc,s.data(),(int)s.size(),&bounds,DT_SINGLELINE|DT_VCENTER|DT_NOPREFIX|DT_END_ELLIPSIS|align);
        SetTextColor(dc,fg);SetBkMode(dc,bg);SelectObject(dc,previous);
    }
    void icon(Box a,Icon id,int size,Color tint)const{
        const int n=px(size);
        auto image=icons.image(id,n,tint);if(!image)return;
        auto b=rect(a);
        Gdiplus::Graphics g(dc);
        g.DrawImage(image,(b.left+b.right-n+1)/2,(b.top+b.bottom-n+1)/2,n,n);
    }
    void tile(Box a,Color top,Color bottom)const{
        Gdiplus::Graphics g(dc);g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        Gdiplus::GraphicsPath path;
        rounded(path,a.x*z+.5f,a.y*z+.5f,a.w*z-1,a.h*z-1,7.f*z);
        Gdiplus::LinearGradientBrush paint(Gdiplus::PointF(a.x*z,a.y*z-1.f),Gdiplus::PointF(a.x*z,(a.y+a.h)*z+1.f),color(top),color(bottom));
        paint.SetWrapMode(Gdiplus::WrapModeTileFlipY);
        Gdiplus::Pen edge(Gdiplus::Color(45,255,255,255),z);
        g.FillPath(&paint,&path);g.DrawPath(&edge,&path);
    }
};
using IconPtr=std::shared_ptr<Gdiplus::Bitmap>;
inline IconPtr getIcon(const Str& f,int index){
    if(f.size()<3||f[1]!=L':'||f[2]!=L'\\')return {};
    if(lower(f).ends_with(L".png")){
        Gdiplus::Bitmap bitmap(f.c_str());if(bitmap.GetLastStatus()==Gdiplus::Ok)
            return IconPtr(bitmap.Clone(0,0,(INT)bitmap.GetWidth(),(INT)bitmap.GetHeight(),PixelFormat32bppARGB));
        return {};
    }
    HICON h{};if(!ExtractIconExW(f.c_str(),index,&h,nullptr,1)||!h)return {};
    IconPtr ret(Gdiplus::Bitmap::FromHICON(h));DestroyIcon(h);return ret;
}
inline void drawIcon(const Paint& p,Box a,const IconPtr& image,const Str& name){
    if(image&&image->GetWidth()){
        Gdiplus::Graphics g(p.dc);g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        g.DrawImage(image.get(),p.px(a.x),p.px(a.y),p.px(a.w),p.px(a.h));return;
    }
    constexpr Color bg[]={0xe3e8ff,0xd7f4ed,0xffe6d9,0xffe5ed,0xeae6ff},fg[]={0x405ec1,0x108266,0xb15c2c,0xb5456b,0x744fbf};
    auto i=std::hash<Str>{}(name)%5;p.round(a,8,bg[i]);p.text(a,name.substr(0,1),16,fg[i],600,DT_CENTER);
}
inline bool saveFrame(HBITMAP bm,const fs::path& out){
    Gdiplus::Bitmap b(bm,nullptr);
    CLSID png={0x557cf406,0x1a04,0x11d3,{0x9a,0x73,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
    return b.Save(out.c_str(),&png)==Gdiplus::Ok;
}
}
