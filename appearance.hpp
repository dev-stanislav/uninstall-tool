// Desktop appearance, controls and layout. This file shares Window's namespace.
void Window::initPrefs(){
    auto add=[&](int k,LPCWSTR cls,DWORD flags){
        auto h=CreateWindowExW(0,cls,L"",WS_CHILD|flags,0,0,1,1,w,(HMENU)(INT_PTR)(NativePref+k),GetModuleHandleW(nullptr),nullptr);
        if(!h)throw std::runtime_error("Could not create preference controls");
        skin.prefs[k]=h;
    };
    for(int j=0;j<2;j++){
        add(2*j,WC_STATICW,SS_CENTERIMAGE|SS_NOPREFIX);
        add(2*j+1,WC_COMBOBOXW,WS_TABSTOP|CBS_DROPDOWNLIST);
    }
    for(int i=4;i<9;i++)add(i,WC_BUTTONW,WS_TABSTOP|((i==4||i==6)?BS_CHECKBOX:BS_PUSHBUTTON));
}
void Window::syncPrefs(){
    auto& p=skin.prefs;
    SetWindowTextW(p[0],appearanceLabel().c_str());SetWindowTextW(p[2],languageLabel().c_str());
    SendMessageW(p[1],CB_RESETCONTENT,0,0);SendMessageW(p[3],CB_RESETCONTENT,0,0);
    for(int i=0;i<=1;i++)SendMessageW(p[1],CB_ADDSTRING,0,(LPARAM)themeName(i!=0).c_str());
    for(int i=-1;i<3;i++)SendMessageW(p[3],CB_ADDSTRING,0,(LPARAM)languageName(i).c_str());
    SendMessageW(p[1],CB_SETCURSEL,skin.dark,0);SendMessageW(p[3],CB_SETCURSEL,langPref+1,0);
    SetWindowTextW(p[4],autoText().c_str());
    SetWindowTextW(p[5],(serviceLabel()+L"  ·  "+serviceStateLabel(skin.serviceState)).c_str());
    SetWindowTextW(p[6],pointLabel().c_str());SetWindowTextW(p[7],directoryLabel().c_str());
    SetWindowTextW(p[8],T("Відновлення Windows…","System Restore…","Восстановление Windows…").c_str());
    syncChecks();
}
void Window::syncChecks(){
    Button_SetCheck(skin.prefs[4],autoOn?BST_CHECKED:BST_UNCHECKED);
    Button_SetCheck(skin.prefs[6],autoPoint?BST_CHECKED:BST_UNCHECKED);
}
void Window::windowRegion(){
    if(!skin.dark||IsZoomed(w)){SetWindowRgn(w,nullptr,TRUE);return;}
    RECT r{};GetWindowRect(w,&r);
    auto region=CreateRoundRectRgn(0,0,r.right-r.left+1,r.bottom-r.top+1,px(44),px(44));
    if(region&&!SetWindowRgn(w,region,TRUE))DeleteObject(region);
}
void Window::setAppearance(bool dark,bool remember){
    if(dark&&highContrast()){
        dark=false;
        if(remember)notify(T("У режимі високого контрасту використовується тема Windows.","High contrast uses Windows controls.","В режиме высокой контрастности используется тема Windows."));
    }
    if(skin.initTheme&&dark==skin.dark){syncPrefs();return;}
    RECT r{};GetWindowRect(w,&r);
    bool maximized=IsZoomed(w)!=FALSE;
    if(!maximized&&skin.initTheme){
        (skin.dark?skin.darkW:skin.nativeW)=dp(r.right-r.left);
        (skin.dark?skin.darkH:skin.nativeH)=dp(r.bottom-r.top);
    }
    skin.initTheme=true;skin.dark=dark;skin.hover=skin.press=skin.key=0;skin.zones.clear();
    moving=true;updating=true;
    LONG_PTR style=GetWindowLongPtrW(w,GWL_STYLE);
    if(dark)style=(style&~LONG_PTR(WS_CAPTION))|WS_POPUP|WS_THICKFRAME;
    else style=(style&~LONG_PTR(WS_POPUP))|WS_OVERLAPPEDWINDOW;
    SetWindowLongPtrW(w,GWL_STYLE,style);
    for(HWND control:{edit,list}){
        auto ex=GetWindowLongPtrW(control,GWL_EXSTYLE);
        SetWindowLongPtrW(control,GWL_EXSTYLE,dark?ex&~LONG_PTR(WS_EX_CLIENTEDGE):ex|WS_EX_CLIENTEDGE);
        SetWindowPos(control,nullptr,0,0,0,0,SWP_NOZORDER|SWP_NOACTIVATE|SWP_NOSIZE|SWP_NOMOVE|SWP_FRAMECHANGED);
    }
    auto ls=GetWindowLongPtrW(list,GWL_STYLE);
    SetWindowLongPtrW(list,GWL_STYLE,dark?ls|LVS_NOCOLUMNHEADER:ls&~LONG_PTR(LVS_NOCOLUMNHEADER));
    SetWindowTheme(list,dark?L"DarkMode_Explorer":L"Explorer",nullptr);
    ListView_SetBkColor(list,dark?ui::rgb(sheet):GetSysColor(COLOR_WINDOW));
    ListView_SetTextBkColor(list,dark?ui::rgb(sheet):CLR_NONE);
    ListView_SetTextColor(list,dark?ui::rgb(chalk):GetSysColor(COLOR_WINDOWTEXT));
    if(!dark)SetWindowRgn(w,nullptr,TRUE);
    setFonts();applyLang();
    MONITORINFO area{sizeof(area)};
    GetMonitorInfoW(MonitorFromWindow(w,MONITOR_DEFAULTTONEAREST),&area);
    RECT workArea=area.rcWork;
    int width=std::min(px(dark?skin.darkW:skin.nativeW),int(workArea.right-workArea.left));
    int height=std::min(px(dark?skin.darkH:skin.nativeH),int(workArea.bottom-workArea.top));
    int x=(r.left+r.right-width)/2,y=(r.top+r.bottom-height)/2;
    if(!test){
        x=std::clamp(x,int(workArea.left),int(workArea.right-width));
        y=std::clamp(y,int(workArea.top),int(workArea.bottom-height));
    }
    SetWindowPos(w,nullptr,x,y,width,height,SWP_NOACTIVATE|SWP_NOZORDER|SWP_FRAMECHANGED|(maximized?(SWP_NOMOVE|SWP_NOSIZE):0));
    windowRegion();
    moving=false;updating=false;
    layout();repopulate(true);
    if(remember)savePrefs();
    if(page==Settings)SetFocus(dark?w:skin.prefs[1]);else SetFocus(list);
    RedrawWindow(w,nullptr,nullptr,RDW_INVALIDATE|RDW_ALLCHILDREN|RDW_FRAME|RDW_ERASE);
}
void Window::appearanceLayout(){
    bool dark=skin.dark;
    bool prefs=page==Settings;
    for(auto control:skin.prefs)if(!prefs||dark)ShowWindow(control,SW_HIDE);
    if(!dark&&!prefs){ShowWindow(bar,SW_SHOWNA);return;}
    for(auto control:buttons)ShowWindow(control,SW_HIDE);
    for(auto control:{tip,progress,combo})ShowWindow(control,SW_HIDE);
    auto place=[&](HWND ctrl,int x,int y,int width,int height){
        SetWindowPos(ctrl,nullptr,px(x),px(y),px(width),px(height),SWP_SHOWWINDOW|SWP_NOACTIVATE|SWP_NOZORDER);
    };
    if(prefs){ShowWindow(edit,SW_HIDE);ShowWindow(list,SW_HIDE);}
    if(!dark){
        ShowWindow(bar,SW_SHOWNA);ShowWindow(tabs,SW_SHOWNA);
        place(tabs,7,6,W-14,26);SendMessageW(bar,WM_SIZE,0,0);
        const int step=std::clamp((H-80)/6,29,42),left=std::max(24,(W-530)/2);
        auto& p=skin.prefs;
        for(int i=0;i<2;i++){
            place(p[i*2],left,46+i*step,210,23);
            place(p[i*2+1],left+216,46+i*step,273,160);
        }
        for(int i=4;i<7;i++)place(p[i],left,46+(i-2)*step,W-2*left,23);
        place(p[7],left,46+step*5,210,27);place(p[8],left+216,46+step*5,273,27);
        return;
    }
    ShowWindow(bar,SW_HIDE);ShowWindow(tabs,SW_HIDE);
    skin.side=std::clamp(W*27/100,207,275);skin.content=skin.side+29;
    skin.searchWidth=std::clamp((W-skin.content)/3,150,242);
    skin.body=(page==Changes||page==Preview)?162:131;
    if(!prefs){
        if(!busy)place(edit,W-skin.searchWidth-33,23,skin.searchWidth-37,21);
        else ShowWindow(edit,SW_HIDE);
        place(list,skin.content+1,skin.body,W-skin.content-21,std::max(32,H-skin.body-51));
        EnableWindow(list,!busy);
        fitDarkList();
    }
    InvalidateRect(w,nullptr,FALSE);
}
void Window::fitDarkList(){
    if(!skin.dark||!ListView_GetHeader(list))return;
    auto n=Header_GetItemCount(ListView_GetHeader(list));
    for(int j=1;j<n;j++)if(ListView_GetColumnWidth(list,j))ListView_SetColumnWidth(list,j,0);
    RECT r{};GetClientRect(list,&r);
    if(n&&r.right>px(48))ListView_SetColumnWidth(list,0,r.right-px(22));
}
void Window::jump(Page dest){
    if(dest==page||busy)return;
    navigate(dest);
}
void Window::historyStep(bool next){
    if(busy)return;
    if(page>Settings){if(!next)command(Back);return;}
    auto& from=next?skin.forward:skin.back;
    auto& to=next?skin.back:skin.forward;
    if(from.empty())return;
    to.push_back(page);auto dest=from.back();from.pop_back();skin.travelling=true;
    navigate(dest);skin.travelling=false;
}
void Window::serviceDetails(){
    skin.serviceState=backgroundState();
    syncPrefs();redraw();
    Str text=serviceLabel()+L"  ·  "+serviceStateLabel(skin.serviceState)+L"\n\n";
    text+=T("Служба реєструє системні інсталяції та зміни служб навіть після виходу з програми. Її записи доступні для перегляду. Для відкату запустіть інсталятор через «Моніторинг».",
            "The service logs machine-wide installation and service changes even after you exit. These records are view-only. For rollback, start the installer from Install tracker.",
            "Служба регистрирует системные установки и изменения служб даже после выхода из программы. Эти записи доступны для просмотра. Для отката запустите установщик через «Мониторинг».");
    if(skin.serviceState==ERROR_SERVICE_DOES_NOT_EXIST)text+=T("\n\nОкремий інсталятор служби","\n\nOptional service installer","\n\nОтдельный установщик службы")+Str(L"\nuninstall-tool-Service-x64.msi");
    notify(text);
}
void Window::chooseLook(int code){
    auto options=CreatePopupMenu();
    int startIndex=code==LookSelect?LookClassic:code==LocaleSelect?LanguageFirst:620;
    int n=code==LookSelect?2:code==LocaleSelect?4:5;
    int choice=code==LookSelect?int(skin.dark):code==LocaleSelect?langPref+1:group;
    for(int i=0;i<n;i++){
        auto name=code==LookSelect?themeName(i!=0):code==LocaleSelect?languageName(i-1):groupName(i);
        AppendMenuW(options,MF_STRING|(choice==i?MF_CHECKED:0),startIndex+i,name.c_str());
    }
    POINT pt{};GetCursorPos(&pt);
    for(auto& z:skin.zones)if(z.command==code){pt={px(z.b.x+z.b.w),px(z.b.y+z.b.h)};ClientToScreen(w,&pt);break;}
    int pick=TrackPopupMenu(options,TPM_RETURNCMD|TPM_RIGHTALIGN|TPM_RIGHTBUTTON,pt.x,pt.y,0,w,nullptr);DestroyMenu(options);
    if(pick>=620&&pick<625){group=pick-620;SendMessageW(combo,CB_SETCURSEL,group,0);filter();}
    else if(pick)command(pick);
}


void Window::paintSurface(HDC target){
    if(W<=0||H<=0||!skin.dark)return;
    using ui::Box;
    using ui::Icon;
    RECT bounds{};GetClientRect(w,&bounds);
    auto dc=CreateCompatibleDC(target);auto bitmap=CreateCompatibleBitmap(target,bounds.right,bounds.bottom);
    if(!dc||!bitmap){if(dc)DeleteDC(dc);if(bitmap)DeleteObject(bitmap);return;}
    auto old=SelectObject(dc,bitmap);ui::Paint p{dc,dpi,skin.fonts,skin.symbols};
    const int side=skin.side,x=skin.content,r=W-20,cw=r-x;
    skin.zones.clear();
    auto zone=[&](Box rect,int cmd,bool enabled=true){
        bool active=enabled&&(!busy||cmd==WindowClose||cmd==WindowMin||cmd==WindowZoom||cmd==StopQueue);
        skin.zones.push_back({rect,cmd,active});
        return active&&(skin.hover==cmd||skin.key==cmd);
    };
    p.fill({0,0,W+1,H+1},canvas);
    if(!IsZoomed(w))p.round({0,0,W,H},22,canvas,0x636363);
    Box sidebar{10,10,side-10,H-20};
    {
        Gdiplus::Graphics g(dc);g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        Gdiplus::GraphicsPath path;
        ui::rounded(path,px(10)+.5f,px(10)+.5f,(float)px(sidebar.w)-1,(float)px(sidebar.h)-1,20.f*dpi);
        Gdiplus::LinearGradientBrush brush(Gdiplus::Point(0,0),Gdiplus::Point(px(side),px(H)),ui::color(0x2c2c2c),ui::color(0x191919));
        Gdiplus::Pen edge(ui::color(0x474747),1.f*dpi);g.FillPath(&brush,&path);g.DrawPath(&edge,&path);
    }
    int k=0;
    for(auto cmd:{WindowClose,WindowMin,WindowZoom}){
        Box b{19+26*k,18,24,25};ui::Color fill[]={0xff6058,0xffc32d,0x2fca49};
        bool hot=zone(b,cmd);
        p.round({b.x+4,b.y+5,16,16},8,fill[k]);
        if(hot)p.icon(b,k==0?Icon::Close:k==1?Icon::Minus:Icon::Zoom,11,0x262326);
        ++k;
    }
    const bool compact=H<565;
    int iconY=compact?60:78;
    p.logo({27,iconY-1,42,42});
    int brandSize=19;
    while(brandSize>14&&p.width(L"uninstall-tool",brandSize,600)>side-90)--brandSize;
    p.text({81,iconY-3,side-90,24},L"uninstall-tool",brandSize,chalk,600);
    p.text({81,iconY+21,side-90,21},portable()?L"1.3.0  ·  Portable":L"1.3.0  ·  Windows",13,mist);
    struct Badge {Icon symbol;ui::Color top,bottom;};
    constexpr Badge badges[]={
        {Icon::Apps,0x679fff,0x306ce4},{Icon::Rocket,0xff985f,0xe85636},
        {Icon::Pulse,0x44c7ab,0x148d79},{Icon::Shield,0xa38afa,0x7453d6},
        {Icon::History,0xf6bd59,0xd18726},{Icon::Gear,0x94a1b4,0x5b667b},
        {Icon::Info,0x607083,0x374351}
    };
    auto section=[&](int y,int id,Badge badge,const Str& title,bool current){
        Box b{19,y,side-28,37};
        bool hot=zone(b,id);
        if(current||hot)p.round(b,10,skin.press==id?0x484848:current?selectedSurface:0x303030);
        Box mark{b.x+8,y+5,27,27};
        p.tile(mark,badge.top,badge.bottom);
        p.icon(mark,badge.symbol,19,ui::white);
        int titleSize=15;
        while(id==About&&titleSize>13&&p.width(title,titleSize,500)>b.w-51)--titleSize;
        p.text({b.x+46,y,b.w-51,b.h},title,titleSize,current?ui::white:0xededed,current?600:500);
    };
    int navY=compact?116:148;
    Page mainPage=page<=Settings?page:page==Changes||mode==Rollback?MonitorPage:Library;
    int step=std::clamp((H-navY-122)/5,37,42);
    for(int i=0;i<5;i++){
        auto title=pageName(i);
        if(i==Copies&&p.width(title,15,600)>side-80)title=T("Копії","Backups","Копии");
        section(navY+i*step,NavBase+i,badges[i],title,mainPage==i);
    }
    p.fill({27,navY+5*step+6,side-44,1},0x3b3b3b);
    section(navY+5*step+18,NavBase+int(Settings),badges[Settings],pageName(Settings),page==Settings);
    section(H-62,About,badges[6],T("Про uninstall-tool","About uninstall-tool","О uninstall-tool"),false);
    p.round({x-5,13,73,39},20,0x1a1a1a,0x393939);
    p.fill({x+31,22,1,20},0x3c3c3c);
    for(int n=0;n<2;++n){
        Box b{x-4+36*n,15,35,35};
        bool enabled=n==0?page>Settings||!skin.back.empty():page<=Settings&&!skin.forward.empty();
        if(zone(b,n?NavNext:NavPrevious,enabled))p.round(b.inset(3),15,0x353535);
        p.icon(b,n?Icon::Next:Icon::Prev,22,enabled?chalk:0x696969);
    }
    Box opt{r-34,15,35,35};bool optHover=zone(opt,OpenOptions);
    if(optHover)p.round(opt,9,0x292929);
    p.icon(opt,Icon::More,21,optHover?ui::white:mist);
    int maxEnd=page!=Settings&&!busy?W-skin.searchWidth-66:r-42;
    p.text({x+84,11,maxEnd-x-88,42},pageName(page),18,chalk,600);
    if(page==Settings){
        int y=65;
        int available=std::min(H-88,585);
        int height=std::clamp((available-90)/7,42,70);
        int sectionHeight=std::clamp((available-7*height)/2,32,53);
        const int labelSize=cw>=520?16:15;
        auto header=[&](const Str& title){p.text({x+13,y+2,cw-20,sectionHeight-2},title,16,0xf2f2f2,600);y+=sectionHeight;};
        auto groupSurface=[&](int rows){p.round({x,y,cw,height*rows},13,sheet);};
        auto row=[&](int cmd,Icon symbol,const Str& labelText,const Str& detail,const Str& value,int toggle,bool divider){
            Box b{x,y,cw,height};bool hot=zone(b,cmd);
            if(hot)p.round(b.inset(2),10,skin.press==cmd?0x303030:0x242424);
            if(divider)p.fill({x+49,y,cw-66,1},rule);
            p.icon({x+14,y,23,height},symbol,20,hot?chalk:0xb9bec8);
            bool help=!detail.empty()&&height>=48;
            int right=toggle>=0?70:value.empty()?49:std::min(202,p.width(value,15,500)+52);
            p.text({x+49,y+(help?-10:0),cw-right-55,height},labelText,labelSize,chalk,500);
            if(help)p.text({x+49,y+12,cw-right-55,height},detail,14,0xc1c1c4);
            if(toggle>=0){
                Box sw{r-57,y+(height-22)/2,41,22};
                p.round(sw,11,toggle?sky:0x515151);
                p.round({sw.x+(toggle?21:2),sw.y+2,18,18},9,ui::white);
            }else{
                p.text({r-right,y,right-41,height},value,15,0xd2d3d8,500,DT_RIGHT);
                p.icon({r-33,y,20,height},value.empty()?Icon::Next:Icon::Down,16,mist);
            }
            y+=height;
        };
        groupSurface(2);
        row(LookSelect,Icon::Moon,appearanceLabel(),T("Стиль вікна та списків","Window and list style","Стиль окна и списков"),themeName(true),-1,false);
        row(LocaleSelect,Icon::Globe,languageLabel(),L"",languageName(langPref),-1,true);
        header(pageName(MonitorPage));groupSurface(2);
        row(Automatic,Icon::Radio,autoText(),T("Виявляти інсталятори, поки uninstall-tool працює","Detect installers while uninstall-tool is running","Находить установщики, пока uninstall-tool работает"),L"",autoOn,false);
        row(ServiceDetails,Icon::Chip,serviceLabel(),
            T("Журнал системних інсталяцій","Machine installation log","Журнал системных установок"),serviceStateLabel(skin.serviceState),-1,true);
        header(T("Відновлення та дані","Recovery and data","Восстановление и данные"));groupSurface(3);
        row(AutoPoint,Icon::Shield,pointLabel(),T("Зупинити операцію, якщо Windows відмовить","Stop the operation if Windows declines","Остановить операцию при отказе Windows"),L"",autoPoint,false);
        row(Recovery,Icon::History,T("Відновлення системи","System Restore","Восстановление системы"),L"",L"",-1,true);
        row(Data,Icon::Folder,directoryLabel(),L"",L"",-1,true);
    }else{
        if(!busy){
            Box search{W-skin.searchWidth-60,15,skin.searchWidth,35};
            
            p.round(search,10,0x212121,GetFocus()==edit?sky:0x383838);
            p.icon({search.x+4,search.y,23,35},Icon::Search,17,mist);
        }
        int bx=x,by=64;
        if(page==Library&&!busy){
            Box b{bx,by,142,32};bool hot=zone(b,SelectGroup);
            p.round(b,9,hot?0x363636:0x242424,0x3b3b3b);
            p.text({bx+10,by,111,32},groupName(group),14,chalk);
            p.icon({bx+115,by,22,32},Icon::Down,15,mist);bx+=150;
        }
        int countButtons=0,total=0;
        for(int j=0;j<(int)buttons.size();j++)if(actions[j]){
            int cmd=actions[j];total+=cmd==Refresh||cmd==More?40:p.width(windowText(buttons[j]),14)+31;
            countButtons++;
        }
        int overflow=countButtons?std::max(0,(total-(r-bx)+countButtons-1)/countButtons):0;
        for(int j=0;j<(int)actions.size();j++){
            int cmd=actions[j];if(!cmd)continue;
            bool glyph=cmd==Refresh||cmd==More;
            auto s=windowText(buttons[j]);
            int width=std::min(r-bx,glyph?34:std::max(40,p.width(s,14)+24-overflow));
            Box b{bx,by,width,32};
            bool enabled=IsWindowEnabled(buttons[j])!=FALSE;
            bool hot=zone(b,cmd,enabled);
            if(width>0){
                bool primary=enabled&&(cmd==Smart||cmd==Watch||cmd==Confirm||cmd==Apply||cmd==Restore);
                p.round(b,9,!enabled?0x191919:skin.press==cmd?0x414141:primary?0x254564:hot?0x353535:0x262626,
                    primary?0x3a668d:enabled?0x3d3d3d:0x282828);
                auto color=enabled?chalk:0x858585;
                if(glyph)p.icon(b,cmd==Refresh?Icon::Refresh:Icon::More,18,color);
                else p.text(b.inset(2),s,14,primary?0xcbe6ff:color,400,DT_CENTER);
            }
            bx+=width+6;
        }
        if(busy)p.text({bx,by,r-bx,32},work,14,mist);
        if(page==Changes||page==Preview)p.text({x,98,cw,28},windowText(tip),13,mist);
        int top=skin.body;
        p.round({x,top-26,cw,H-top-14},13,sheet);
        auto cols=darkColumns(cw-22);
        for(auto& column:cols){
            auto [index,offset,width,title,align]=column;
            Box b{x+offset,top-29,width,29};bool hot=zone(b,ColumnBase+index);
            auto sortHint=sort==index?(desc?L"  ↓":L"  ↑"):L"";
            p.text(b,title+sortHint,13,hot?chalk:mist,500,align);
        }
        if(visible.empty()&&!busy)p.text({x+8,top,cw-16,H-top-54},nothing(),15,mist,400,DT_CENTER);
        p.text({x+7,H-40,cw-112,36},skin.hint,13,mist);
        p.text({r-105,H-40,99,36},skin.size,13,mist,400,DT_RIGHT);
    }
    if(skin.key)for(auto& z:skin.zones)if(z.command==skin.key&&z.active){
        auto rect=p.rect(z.b.inset(2));auto brush=CreateSolidBrush(ui::rgb(sky));FrameRect(dc,&rect,brush);DeleteObject(brush);break;
    }
    BitBlt(target,0,0,bounds.right,bounds.bottom,dc,0,0,SRCCOPY);
    SelectObject(dc,old);DeleteObject(bitmap);DeleteDC(dc);
}


std::vector<Window::Column> Window::darkColumns(int width)const{
    int first=review()?77:47;
    Str date=T("Дата","Date","Дата"),name=T("Назва","Name","Название"),state=T("Стан","Status","Состояние");
    std::vector<Column> out;
    int right=width-5;
    auto last=[&](int index,int size,const Str& text){
        if(right-size-first<112)return;
        right-=size;out.push_back({index,right,size,text,DT_RIGHT});right-=12;
    };
    if(page==Library){
        last(2,72,T("Розмір","Size","Размер"));last(1,110,T("Версія","Version","Версия"));
        if(width>650)last(3,94,date);
    }else if(page==StartupPage){last(1,108,state);last(2,140,T("Джерело","Source","Источник"));}
    else if(page==MonitorPage){last(3,56,T("Зміни","Changes","Изменения"));last(2,108,state);if(width>560)last(1,137,date);}
    else if(page==Changes){name=T("Шлях","Path","Путь");last(2,156,T("Зміна","Change","Изменение"));last(1,97,T("Тип","Type","Тип"));}
    else if(page==Preview){name=T("Об’єкт","Object","Объект");last(3,75,T("Оцінка","Score","Оценка"));last(2,98,T("Дія","Action","Действие"));if(width>600)last(1,84,T("Тип","Type","Тип"));}
    else last(1,157,date);
    out.push_back({0,first,right-first,name,DT_LEFT});
    return out;
}
LRESULT Window::drawDarkItem(NMLVCUSTOMDRAW& d){
    auto& draw=d.nmcd;
    if(draw.dwDrawStage==CDDS_PREPAINT)return CDRF_NOTIFYITEMDRAW;
    if(draw.dwDrawStage!=CDDS_ITEMPREPAINT||draw.dwItemSpec>=visible.size())return CDRF_DODEFAULT;
    int index=(int)draw.dwItemSpec,id=visible[index];
    if(id<0||id>=count())return CDRF_SKIPDEFAULT;
    RECT row{},client{};GetClientRect(list,&client);ListView_GetItemRect(list,index,&row,LVIR_BOUNDS);
    int y=dp(row.top),h=dp(row.bottom-row.top),width=dp(client.right);
    ui::Paint p{draw.hdc,dpi,skin.fonts,skin.symbols};
    bool isSelected=ListView_GetItemState(list,index,LVIS_SELECTED)!=0;
    bool locked=(page==Preview&&!items[id].allowed)||(page==Library&&apps[id].protectedItem);
    auto bg=isSelected?0x323d48:sheet;
    p.fill({0,y,width+1,h},bg);p.fill({11,y,width-22,1},rule);
    int left=12;
    if(review()){
        ui::Box tickBox{12,y+(h-17)/2,17,17};
        bool mark=chosen.contains(id);
        p.round(tickBox,5,mark?sky:0x242424,mark?sky:locked?0x383838:0x737373);
        if(mark)p.icon(tickBox,ui::Icon::Check,14,ui::white);
        else if(locked)p.icon(tickBox,ui::Icon::Lock,13,mist);
        left+=30;
    }
    int icon=image(id);
    if(icon>=0&&icon<7){
        constexpr ui::Icon defaults[]={ui::Icon::Apps,ui::Icon::Folder,ui::Icon::Document,ui::Icon::Gear,
                                      ui::Icon::Chip,ui::Icon::Shield,ui::Icon::Apps};
        p.icon({left,y,23,h},defaults[icon],21,isSelected?0xe4edff:0xa4b6cd);
    }else ImageList_Draw(images,icon,draw.hdc,px(left),px(y+(h-23)/2),ILD_TRANSPARENT);
    Str note;
    if(page==Library)note=apps[id].publisher;
    if(page==MonitorPage)note=captureSummary(traces[id]);
    if(page==StartupPage)note=startup[id].publisher;
    if(page==Preview)note=reason(items[id].reason);
    if(page==Changes)note=changes[id].path;
    auto cols=darkColumns(dp(client.right)-std::max(0,dp(client.right)-(W-skin.content-42)));
    for(auto& c:cols){
        Str title=cell(id,c.index);
        bool main=c.index==0;
        if(main&&(page==Preview||page==Changes)){
            auto& t=page==Changes?changes[id]:items[id].target;
            title=rowName(t);if(title.empty())title=targetName(t);
        }
        bool two=main&&!note.empty();
        auto color=locked?0x939393:main?chalk:0xcacaca;
        p.text({c.offset,y-(two?9:0),c.width,h},title,main?14:13,color,main?500:400,c.align);
        if(two)p.text({c.offset,y+9,c.width,h},note,12,mist);
    }
    if(GetFocus()==list&&ListView_GetItemState(list,index,LVIS_FOCUSED))p.fill({0,y+5,2,h-10},sky);
    return CDRF_SKIPDEFAULT;
}

void Window::activateZone(int id){
    skin.press=0;skin.hover=0;skin.key=0;InvalidateRect(w,nullptr,FALSE);
    if(!id)return;
    if(id==WindowClose){SendMessageW(w,WM_CLOSE,0,0);return;}
    if(id==WindowZoom){ShowWindow(w,IsZoomed(w)?SW_RESTORE:SW_MAXIMIZE);return;}
    if(id==WindowMin){ShowWindow(w,SW_MINIMIZE);return;}
    if(id==StopQueue){command(StopQueue);return;}
    if(busy)return;
    if(id>=NavBase&&id<=NavBase+int(Settings)){jump((Page)(id-NavBase));return;}
    if(id>=ColumnBase&&id<ColumnBase+10){
        NMLISTVIEW header{};header.hdr={list,Records,LVN_COLUMNCLICK};header.iSubItem=id-ColumnBase;onNotify(&header.hdr);return;
    }
    if(id==NavPrevious||id==NavNext){historyStep(id==NavNext);return;}
    if(id==OpenOptions){
        POINT pt{px(W-21),px(54)};ClientToScreen(w,&pt);
        auto cmd=TrackPopupMenu(skin.options,TPM_RETURNCMD|TPM_RIGHTALIGN|TPM_RIGHTBUTTON,pt.x,pt.y,0,w,nullptr);
        if(cmd)command(cmd);
        return;
    }
    if(id==SelectGroup||id==LocaleSelect||id==LookSelect){chooseLook(id);return;}
    for(int j=0;j<(int)actions.size();++j)if(id==actions[j]&&!IsWindowEnabled(buttons[j]))return;
    command(id);
}
bool Window::darkKey(MSG& m){
    if(!skin.dark||m.message!=WM_KEYDOWN)return false;
    auto key=m.wParam;
    if(key==VK_TAB){
        std::vector<int> order;
        if(page!=Settings){order.push_back(-1);order.push_back(-2);}
        for(auto& z:skin.zones)if(z.active&&z.command!=WindowMin&&z.command!=WindowZoom&&z.command!=WindowClose)order.push_back(z.command);
        if(order.empty())return true;
        auto target=GetFocus()==edit?-1:GetFocus()==list?-2:skin.key;
        auto it=std::find(order.begin(),order.end(),target);
        int n=(int)order.size(),dir=(GetKeyState(VK_SHIFT)<0?-1:1);
        int newKey=order[it==order.end()?0:((int)(it-order.begin())+n+dir)%n];
        skin.key=std::max(0,newKey);SetFocus(newKey==-1?edit:newKey==-2?list:w);
        InvalidateRect(w,nullptr,FALSE);return true;
    }
    if(m.hwnd==w&&skin.key&&(key==VK_SPACE||key==VK_RETURN)){
        int cmd=skin.key;
        if(std::any_of(skin.zones.begin(),skin.zones.end(),[cmd](auto& a){return a.active&&a.command==cmd;}))activateZone(cmd);
        return true;
    }
    return false;
}
bool Window::darkMessage(UINT msg,WPARAM wp,LPARAM lp,LRESULT& out){
    if(!skin.dark)return false;
    out=0;
    switch(msg){
    case WM_NCCALCSIZE:
        if(IsZoomed(w)&&wp){
            auto ncInfo=reinterpret_cast<NCCALCSIZE_PARAMS*>(lp);
            MONITORINFO m{sizeof(m)};if(GetMonitorInfoW(MonitorFromRect(ncInfo->rgrc,MONITOR_DEFAULTTONEAREST),&m))ncInfo->rgrc[0]=m.rcWork;
        }
        return true;
    case WM_NCHITTEST:{
        POINT pt{GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};ScreenToClient(w,&pt);
        int x=dp(pt.x),y=dp(pt.y);
        out=HTCLIENT;
        if(!IsZoomed(w)&&(x<6||x>=W-6||y<6||y>=H-6)){
            out=y<6?(x<15?HTTOPLEFT:x>=W-15?HTTOPRIGHT:HTTOP):y>=H-6?(x<15?HTBOTTOMLEFT:x>=W-15?HTBOTTOMRIGHT:HTBOTTOM):x<6?HTLEFT:HTRIGHT;
        }else if(y<55&&!skin.hit(x,y)){
            bool inSearch=page!=Settings&&!busy&&x>=W-skin.searchWidth-60&&x<W-60&&y>=15&&y<50;
            if(!inSearch)out=HTCAPTION;
        }
        return true;
    }
    case WM_ERASEBKGND:out=1;return true;
    case WM_PRINTCLIENT:paintSurface((HDC)wp);return true;
    case WM_PAINT:{PAINTSTRUCT ps{};auto dc=BeginPaint(w,&ps);paintSurface(dc);EndPaint(w,&ps);return true;}
    case WM_CTLCOLOREDIT:
        if((HWND)lp==edit){SetTextColor((HDC)wp,ui::rgb(chalk));SetBkColor((HDC)wp,RGB(33,33,33));out=(LRESULT)skin.field;return true;}
        break;
    case WM_MOUSEMOVE:{
        int id=skin.hit(dp(GET_X_LPARAM(lp)),dp(GET_Y_LPARAM(lp)));
        if(id!=skin.hover){skin.hover=id;InvalidateRect(w,nullptr,FALSE);}
        TRACKMOUSEEVENT t{sizeof(t),TME_LEAVE,w,0};TrackMouseEvent(&t);return true;
    }
    case WM_MOUSELEAVE:skin.hover=0;InvalidateRect(w,nullptr,FALSE);return true;
    case WM_LBUTTONDOWN:
        skin.key=0;skin.press=skin.hit(dp(GET_X_LPARAM(lp)),dp(GET_Y_LPARAM(lp)));
        if(!skin.press&&page!=Settings&&!busy&&ui::Box{W-skin.searchWidth-60,15,skin.searchWidth,35}.has(dp(GET_X_LPARAM(lp)),dp(GET_Y_LPARAM(lp))))SetFocus(edit);
        if(skin.press)SetCapture(w);InvalidateRect(w,nullptr,FALSE);return true;
    case WM_CAPTURECHANGED:skin.press=0;InvalidateRect(w,nullptr,FALSE);return true;
    case WM_LBUTTONUP:{
        int id=skin.press;skin.press=0;
        if(GetCapture()==w)ReleaseCapture();
        if(id&&id==skin.hit(dp(GET_X_LPARAM(lp)),dp(GET_Y_LPARAM(lp))))activateZone(id);
        return true;
    }
    }
    return false;
}
