#pragma once
#include "typography.hpp"
#include <charconv>
#include <cmath>
#include <tuple>

namespace ui {
enum class Icon : int {
    Apps=310,
    Rocket=311,
    Pulse=312,
    Shield=313,
    History=314,
    Gear=315,
    Info=316,
    Prev=317,
    Next=318,
    Down=319,
    More=320,
    Search=321,
    Refresh=322,
    Check=323,
    Lock=324,
    Minus=325,
    Close=326,
    Zoom=327,
    Moon=328,
    Globe=329,
    Radio=330,
    Chip=331,
    Folder=332,
    Document=333
};

// Fixed 24-unit artwork, embedded as SVG. Only our single-stroke absolute
// M/L/C/Z path syntax is accepted. No external files, fonts or network I/O.
class VectorIcons {
    using Bitmap=Gdiplus::Bitmap;
    std::map<std::tuple<Icon,int,unsigned>,std::unique_ptr<Bitmap>> cache;
    static bool number(std::string_view& text,float& value){
        while(!text.empty()&&text.front()==' ')text.remove_prefix(1);
        auto last=text.data()+text.size();
        auto result=std::from_chars(text.data(),last,value);
        if(result.ec!=std::errc()||!std::isfinite(value)||value<0||value>24)return false;
        text.remove_prefix(result.ptr-text.data());return true;
    }
    static bool decode(Icon id,Gdiplus::GraphicsPath& path,float& thickness){
        const auto svg=resourceBytes(static_cast<int>(id));
        auto attr=[&](std::string_view key)->std::string_view{
            auto i=svg.find(key);
            if(i==svg.npos)return {};
            auto a=i+key.size(),b=svg.find('"',a);
            return b==svg.npos?std::string_view{}:svg.substr(a,b-a);
        };
        auto weight=attr("stroke-width=\""),d=attr(" d=\"");
        if(d.empty()||d.front()!='M'||weight.empty()||!number(weight,thickness)||!weight.empty()||thickness<=0)return false;
        using namespace Gdiplus;
        PointF last{},first{};
        auto point=[&](PointF& p){return number(d,p.X)&&number(d,p.Y);};
        while(!d.empty()){
            char op=d.front();d.remove_prefix(1);
            PointF a,b,c;
            switch(op){
            case ' ':continue;
            case 'M':if(!point(first))return false;path.StartFigure();last=first;break;
            case 'L':if(!point(a))return false;path.AddLine(last,a);last=a;break;
            case 'C':if(!point(a)||!point(b)||!point(c))return false;path.AddBezier(last,a,b,c);last=c;break;
            case 'Z':path.CloseFigure();last=first;break;
            default:return false;
            }
        }
        return path.GetPointCount()>1&&path.GetLastStatus()==Ok;
    }
    static std::unique_ptr<Bitmap> raster(Icon id,int pixels,unsigned tint){
        using namespace Gdiplus;
        GraphicsPath path;
        float stroke=0;
        if(!decode(id,path,stroke)||pixels<1||pixels>256)return {};
        // A fourfold sampling grid preserves fine strokes at 100% and fractional DPI.
        int n=4*pixels;
        Bitmap hi(n,n,PixelFormat32bppPARGB);
        {
            Graphics g(&hi);
            g.Clear(Color(0u));
            g.SetSmoothingMode(SmoothingModeAntiAlias);
            g.SetPixelOffsetMode(PixelOffsetModeHalf);
            g.ScaleTransform(n/24.f,n/24.f);
            Pen pen(Color(0xff000000u|tint),stroke);
            pen.SetLineCap(LineCapRound,LineCapRound,DashCapRound);
            pen.SetLineJoin(LineJoinRound);
            if(g.DrawPath(&pen,&path)!=Ok)return {};
        }
        auto target=std::make_unique<Bitmap>(pixels,pixels,PixelFormat32bppPARGB);
        Graphics out(target.get());
        out.SetCompositingMode(CompositingModeSourceCopy);
        out.SetInterpolationMode(InterpolationModeHighQualityBicubic);
        out.SetPixelOffsetMode(PixelOffsetModeHalf);
        if(out.DrawImage(&hi,Rect(0,0,pixels,pixels),0,0,n,n,UnitPixel)!=Ok)return {};
        return target;
    }
public:
    void clear(){cache.clear();}
    Bitmap* image(Icon id,int pixels,unsigned tint){
        auto& entry=cache[{id,pixels,tint}];
        if(!entry)entry=raster(id,pixels,tint);
        return entry.get();
    }
};
} // namespace ui
