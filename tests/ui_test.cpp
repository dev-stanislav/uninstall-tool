#include "../app.cpp"
#include <iostream>
#pragma comment(linker,"/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL " #x <<" line "<<__LINE__<<"\n";return 2;}}while(false)

bool capture(HWND window,const Str& name){
    RECT r{}; GetWindowRect(window,&r);
    int width=r.right-r.left,height=r.bottom-r.top;
    auto screen=GetDC(window);auto dc=CreateCompatibleDC(screen);
    auto bitmap=CreateCompatibleBitmap(screen,width,height);
    auto old=SelectObject(dc,bitmap);
    RedrawWindow(window,nullptr,nullptr,RDW_UPDATENOW|RDW_INVALIDATE|RDW_ALLCHILDREN|RDW_ERASE);
    // Let native common controls finish their transition before asking DWM for a frame.
    const auto until=GetTickCount64()+230;
    while(GetTickCount64()<until){
        MSG msg{};
        while(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageW(&msg);}
        Sleep(10);
    }
    RedrawWindow(window,nullptr,nullptr,RDW_UPDATENOW|RDW_INVALIDATE|RDW_ALLCHILDREN|RDW_ERASE);
    GdiFlush();
    auto printed=PrintWindow(window,dc,PW_RENDERFULLCONTENT);
    SelectObject(dc,old);
    bool saved=false;
    if(printed){
        Gdiplus::Bitmap img(bitmap,nullptr);
        CLSID png{0x557cf406,0x1a04,0x11d3,{0x9a,0x73,0x00,0x00,0xf8,0x1e,0xf3,0x2e}};
        fs::path dir=L"build\\smoke130";fs::create_directories(dir);
        saved=img.Save((dir/(name+L".png")).c_str(),&png,nullptr)==Gdiplus::Ok;
    }
    DeleteObject(bitmap);DeleteDC(dc);ReleaseDC(window,screen);
    return saved;
}
static int beginCount=0,endCount=0;
static BOOL WINAPI fakeRestore(PRESTOREPOINTINFOW info,PSTATEMGRSTATUS state){
    if(info->dwRestorePtType!=APPLICATION_UNINSTALL)return FALSE;
    if(info->dwEventType==BEGIN_SYSTEM_CHANGE){
        ++beginCount;
        if(Str(info->szDescription)==L"Denied"){state->nStatus=ERROR_ACCESS_DENIED;return FALSE;}
        state->llSequenceNumber=123;return TRUE;
    }
    if(info->dwEventType!=END_SYSTEM_CHANGE||info->llSequenceNumber!=123)return FALSE;
    ++endCount;return TRUE;
}
int smoke(){
    {
        RestoreBoundary point(fakeRestore);std::vector<Str> lines;
        CHECK(!point.begin(false,L"Disabled",lines)&&beginCount==0);
        CHECK(point.begin(true,L"Denied",lines)==ERROR_ACCESS_DENIED&&lines.empty());
        CHECK(!point.begin(true,L"Fixture",lines)&&lines.size()==1);
        CHECK(point.begin(true,L"Duplicate",lines)==ERROR_BUSY);
        CHECK(!point.finish()&&!point.finish()&&endCount==1);
        CHECK(!point.begin(true,L"Exception path",lines));
    }
    CHECK(beginCount==3&&endCount==2);
    Window a;auto w=createMain(a,GetModuleHandleW(nullptr));CHECK(w);
    a.settings=fs::absolute(L"build\\smoke130")/(L"test-appearance-"+number(GetCurrentProcessId())+L"-"+number(GetTickCount64())+L".ini");
    CHECK(!fs::exists(a.settings));
    auto verifyPreference=[&](const Str& expected){
        a.test=false;a.savePrefs();a.test=true;
        wchar_t name[32]{};
        GetPrivateProfileStringW(L"uninstall-tool",L"appearance",L"",name,32,a.settings.c_str());
        return expected==name;
    };
    a.init(true);CHECK(a.ready);
    SetWindowPos(w,HWND_BOTTOM,-24000,-24000,0,0,SWP_NOACTIVATE|SWP_NOSIZE|SWP_SHOWWINDOW);
    auto pump=[&]{
        auto end=GetTickCount64()+60000;
        do{
            MSG m{};while(PeekMessageW(&m,nullptr,0,0,PM_REMOVE)){TranslateMessage(&m);DispatchMessageW(&m);}
            if(!a.busy)return true; Sleep(10);
        }while(GetTickCount64()<end);
        return false;
    };
    auto group=[&](int g){
        SendMessageW(a.combo,CB_SETCURSEL,g,0);
        SendMessageW(w,WM_COMMAND,MAKEWPARAM(GroupBox,CBN_SELCHANGE),(LPARAM)a.combo);
        return a.group==g;
    };
    auto tab=[&](Page p){
        TabCtrl_SetCurSel(a.tabs,p);NMHDR header{a.tabs,Pages,TCN_SELCHANGE};
        SendMessageW(w,WM_NOTIFY,Pages,(LPARAM)&header);
        return pump()&&a.page==p;
    };
    a.command(LanguageFirst+1);
    CHECK(GetMenuItemCount(GetMenu(w))==4&&TabCtrl_GetItemCount(a.tabs)==6);
    CHECK(!a.autoPoint);a.command(AutoPoint);CHECK(a.autoPoint);a.command(AutoPoint);CHECK(!a.autoPoint);
    a.refresh();CHECK(pump());CHECK(!a.apps.empty()&&!a.visible.empty());
    CHECK(a.group==1);CHECK(group(4));CHECK(group(1));
    SetWindowTextW(a.edit,L"UninstallToolNoSuchEntry_3198392");CHECK(a.visible.empty());
    SetWindowTextW(a.edit,L"");CHECK(!a.visible.empty());CHECK(pump());
    CHECK(ListView_GetItemCount(a.list)==(int)a.visible.size());
    wchar_t name[1024]{};ListView_GetItemText(a.list,0,0,name,1024);
    CHECK(name==a.apps[a.visible.front()].name);
    ListView_SetItemState(a.list,0,LVIS_FOCUSED|LVIS_SELECTED,LVIS_FOCUSED|LVIS_SELECTED);
    CHECK(pump());CHECK(a.one()==a.visible.front());
    CHECK(IsWindowEnabled(a.buttons[2]));
    CHECK(IsWindowEnabled(a.buttons[0])==!a.apps[a.one()].protectedItem);
    Sleep(320);CHECK(pump());CHECK(capture(w,L"library"));
    NMLISTVIEW sort{};sort.hdr={a.list,Records,LVN_COLUMNCLICK};sort.iSubItem=2;
    SendMessageW(w,WM_NOTIFY,Records,(LPARAM)&sort);CHECK(a.desc&&a.sort==2);
    ListView_SetItemState(a.list,-1,LVIS_SELECTED,LVIS_SELECTED);CHECK(pump());CHECK(a.chosen.size()==a.visible.size());
    ListView_SetItemState(a.list,-1,0,LVIS_SELECTED);CHECK(pump());CHECK(a.chosen.empty());
    auto it=std::find_if(a.visible.begin(),a.visible.end(),[&](int i){auto& app=a.apps[i];return !app.protectedItem&&!app.regKey.empty();});
    if(it!=a.visible.end()){
        ListView_SetItemState(a.list,(int)(it-a.visible.begin()),LVIS_SELECTED,LVIS_SELECTED);CHECK(pump());
        a.startReview(Forget);CHECK(pump());CHECK(a.page==Preview);CHECK(capture(w,L"entry"));
        a.command(Back);CHECK(pump());CHECK(a.page==Library);
    }
    Item normal,system,blocked;
    normal.allowed=true;normal.confidence=97;normal.target.kind=Kind::RestoreFile;normal.target.path=L"local.ini";
    system=normal;system.target.kind=Kind::Service;system.target.path=L"Fixture Service";
    blocked=normal;blocked.allowed=false;blocked.target.path=L"unavailable.ini";
    a.showPreview(Rollback,{normal,system,blocked});CHECK(a.chosen.empty());
    a.command(MarkAll);CHECK(a.chosen.size()==1&&a.items[a.one()].target.kind==Kind::RestoreFile);
    a.tick(0);CHECK(a.chosen.size()==2);a.tick(2);CHECK(a.chosen.size()==2);a.command(Unmark);CHECK(a.chosen.empty());
    a.command(Back);CHECK(a.page==MonitorPage);
    CHECK(tab(StartupPage));CHECK(capture(w,L"startup"));CHECK(tab(MonitorPage));CHECK(capture(w,L"monitor"));
    CHECK(tab(Copies));CHECK(tab(Reports));
    a.command(Archive);CHECK(pump());CHECK(a.page==MonitorPage&&a.archived);
    CHECK(a.actions[0]==LiveSessions);
    a.command(LiveSessions);CHECK(pump());CHECK(!a.archived&&a.actions[0]==Watch);
    CHECK(tab(Library));
    CHECK(tab(Settings));CHECK(IsWindowVisible(a.skin.prefs[1]));CHECK(!IsWindowVisible(a.list));
    CHECK(GetDlgItem(w,NativePref+5)&&windowText(a.skin.prefs[5]).starts_with(serviceLabel()));
    CHECK(capture(w,L"classic-settings"));
    wchar_t windowTitle[128]{};
    CHECK(GetWindowTextW(w,windowTitle,128)>0&&Str(windowTitle).starts_with(L"uninstall-tool "));
    CHECK(!GetDlgItem(w,NativePref+10));
    auto hasInter=[](HFONT font,LPCWSTR family){
        LOGFONTW f{};
        return GetObjectW(font,sizeof(f),&f)==sizeof(f)&&f.lfQuality==ANTIALIASED_QUALITY&&Str(f.lfFaceName)==family;
    };
    CHECK(hasInter(a.font,L"Inter"));
    CHECK(hasInter((HFONT)SendMessageW(a.edit,WM_GETFONT,0,0),L"Inter"));
    auto setAppearanceCombo=[&](int choice){
        auto input=a.skin.prefs[1];
        SendMessageW(input,CB_SETCURSEL,choice,0);
        SendMessageW(w,WM_COMMAND,MAKEWPARAM(NativePref+1,CBN_SELCHANGE),(LPARAM)input);
    };
    auto click=[&](int command){
        UpdateWindow(w);
        for(auto z:a.skin.zones)if(z.command==command&&z.active){
            LPARAM pt=MAKELPARAM(a.px(z.b.x+z.b.w/2),a.px(z.b.y+z.b.h/2));
            SendMessageW(w,WM_LBUTTONDOWN,MK_LBUTTON,pt);SendMessageW(w,WM_LBUTTONUP,0,pt);
            return pump();
        }
        return false;
    };
    setAppearanceCombo(1);CHECK(pump());CHECK(a.skin.dark);CHECK(!GetMenu(w));
    CHECK(verifyPreference(L"dark"));
    CHECK(a.skin.fonts.ready());
    CHECK(!ui::resourceBytes(303).empty());
    for(int i=(int)ui::Icon::Apps;i<=(int)ui::Icon::Document;i++){
        auto id=(ui::Icon)i;
        for(int pixels:{16,20,24,32}){
            auto bmp=a.skin.symbols.image(id,pixels,0xffffff);
            CHECK(bmp&&bmp->GetWidth()==(unsigned)pixels);
            int ink=0;
            for(int y=0;y<pixels;y++)for(int x=0;x<pixels;x++){
                Gdiplus::Color sample;
                CHECK(bmp->GetPixel(x,y,&sample)==Gdiplus::Ok);
                if(sample.GetAlpha()>60)++ink;
            }
            CHECK(ink>=5&&ink<pixels*pixels*3/4);
        }
    }
    CHECK(click(AutoPoint));CHECK(a.autoPoint);
    CHECK(capture(w,L"dark-settings"));
    CHECK(verifyPreference(L"dark"));
    CHECK(GetPrivateProfileIntW(L"uninstall-tool",L"textMode",99,a.settings.c_str())==99);
    CHECK(hasInter(a.skin.fonts.at(a.px(16),400),L"Inter"));
    CHECK(hasInter(a.skin.fonts.at(a.px(16),500),L"Inter Medium"));
    CHECK(hasInter(a.skin.fonts.at(a.px(16),600),L"Inter SemiBold"));
    CHECK(hasInter((HFONT)SendMessageW(a.edit,WM_GETFONT,0,0),L"Inter"));
    CHECK(click(AutoPoint));CHECK(!a.autoPoint);
    CHECK(click(NavBase+int(Library)));CHECK(a.page==Library);CHECK(IsWindowVisible(a.list));
    SetWindowTextW(a.edit,L"UninstallToolTestNonexistent9876");CHECK(a.visible.empty());CHECK(!IsWindowVisible(a.list));
    SetWindowTextW(a.edit,L"");CHECK(pump());CHECK(!a.visible.empty()&&IsWindowVisible(a.list));
    ListView_SetItemState(a.list,0,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);CHECK(pump());
    CHECK(a.chosen.size()==1);CHECK(capture(w,L"dark-library"));
    POINT editPoint{3,3};ClientToScreen(a.edit,&editPoint);
    CHECK(SendMessageW(w,WM_NCHITTEST,0,MAKELPARAM(editPoint.x,editPoint.y))==HTCLIENT);
    CHECK(click(ColumnBase+2));CHECK(a.sort==2&&a.desc);
    CHECK(click(NavBase+int(StartupPage)));CHECK(capture(w,L"dark-startup"));
    CHECK(click(NavPrevious));CHECK(a.page==Library);CHECK(click(NavNext));CHECK(a.page==StartupPage);
    CHECK(click(NavBase+int(MonitorPage)));CHECK(capture(w,L"dark-monitor"));
    CHECK(click(NavBase+int(Reports)));CHECK(click(NavBase+int(Copies)));
    CHECK(click(NavBase+int(Settings)));
    for(int l=1;l<=2;l++){
        a.command(LanguageFirst+l+1);
        a.dpi=l==1?1.5f:1.25f;a.setFonts();
        SetWindowPos(w,nullptr,0,0,a.px(l==2?730:918),a.px(l==2?500:638),SWP_NOACTIVATE|SWP_NOMOVE|SWP_NOZORDER);
        a.layout();a.repopulate(true);CHECK(pump());CHECK(capture(w,L"dark-locale-"+number(l)));
        for(auto& z:a.skin.zones)CHECK(z.b.y>=0&&z.b.y+z.b.h<=a.H&&z.b.x>=0&&z.b.x+z.b.w<=a.W);
    }
    a.dpi=1.f;a.command(LanguageFirst+1);a.command(LookClassic);CHECK(!a.skin.dark);
    CHECK(verifyPreference(L"classic"));CHECK(fs::remove(a.settings));
    CHECK(pump());CHECK(GetMenu(w)&&IsWindowVisible(a.skin.prefs[1]));
    CHECK(tab(Library));CHECK(IsWindowVisible(a.list));
    for(int l=0;l<3;++l){
        a.command(LanguageFirst+1+l);CHECK(lang==l);
        a.dpi=l==1?1.5f:l==2?1.25f:1.f;a.setFonts();
        SetWindowPos(w,nullptr,0,0,a.px(l==2?614:780),a.px(l==2?364:510),SWP_NOACTIVATE|SWP_NOMOVE|SWP_NOZORDER);
        a.layout();a.repopulate(true);CHECK(pump());
        RECT box{},list{};GetWindowRect(w,&box);GetWindowRect(a.list,&list);
        CHECK(list.bottom>list.top&&list.bottom<box.bottom&&list.left>box.left);
        for(auto button:a.buttons)if(IsWindowVisible(button)){RECT b{};GetWindowRect(button,&b);CHECK(b.right<=box.right&&b.bottom<=list.top);}
        CHECK(capture(w,L"language-"+number(l)));
    }
    DestroyWindow(w);
    std::cout<<"PASS: native window, menu, 6 tabs, filtering, sorting, multiselect, preview, rollback selection, 3 locales, resizing, both themes, three private Inter faces, fixed contrast, 24 SVG icons at four sizes, saved preferences and dark navigation\n";
    return 0;
}
int main(){
    enableDpi();
    Apartment com(true);INITCOMMONCONTROLSEX ic{sizeof(ic),ICC_STANDARD_CLASSES|ICC_WIN95_CLASSES|ICC_PROGRESS_CLASS};
    CHECK(InitCommonControlsEx(&ic));
    Gdiplus::GdiplusStartupInput cfg;ULONG_PTR token=0;
    CHECK(Gdiplus::GdiplusStartup(&token,&cfg,nullptr)==Gdiplus::Ok);
    int result=smoke();Gdiplus::GdiplusShutdown(token);return result;
}
