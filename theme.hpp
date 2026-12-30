// Included inside the desktop shell's unnamed namespace.
enum AppearanceCommand {
    LookClassic=500, LookDark, LookSelect, LocaleSelect, ServiceDetails, ShowSettings, OpenOptions,
    NavPrevious,NavNext,WindowClose,WindowMin,WindowZoom,SelectGroup,NavBase=530,ColumnBase=550,
    NativePref=600
};
Str themeName(bool dark){return dark?T("Темний","Dark","Тёмный"):T("Класичний Windows","Windows Classic","Классический Windows");}
Str languageName(int choice){
    if(choice==0)return L"Українська";
    if(choice==1)return L"English";
    if(choice==2)return L"Русский";
    return T("Як у Windows","System default","Как в Windows");
}
Str appearanceLabel(){return T("Оформлення","Appearance","Оформление");}
Str languageLabel(){return T("Мова інтерфейсу","Language","Язык интерфейса");}
Str pointLabel(){return T("Точка відновлення перед видаленням","Restore point before removal","Точка восстановления перед удалением");}
Str serviceLabel(){return T("Фонова служба","Background service","Фоновая служба");}
Str serviceStateLabel(DWORD state){
    if(state==ERROR_SERVICE_DOES_NOT_EXIST)return T("Не встановлено","Not installed","Не установлена");
    if(state==SERVICE_RUNNING)return T("Працює","Running","Работает");
    if(state==SERVICE_STOPPED)return T("Зупинено","Stopped","Остановлена");
    if(!state)return T("Недоступна","Unavailable","Недоступна");
    return T("Очікування","Pending","Ожидание");
}
DWORD backgroundState(){
    bool missing=false;
    auto state=service::status(&missing);
    return missing?ERROR_SERVICE_DOES_NOT_EXIST:state;
}
Str directoryLabel(){return T("Відкрити папку даних","Open data folder","Открыть папку данных");}
Str captureSummary(const Session& session){
    auto s=session.source;
    if(s==L"legacy")s=T("Старий формат","Legacy","Старый формат");
    else if(s==L"service")s=T("Служба Windows","Windows service","Служба Windows");
    else {
        s=T("Стандартний","Standard","Стандартный");
        if(session.source.find(L"+etw")!=Str::npos)s+=L" + ETW";
        if(session.source.find(L"+usn")!=Str::npos)s+=L" + USN";
        if(session.source.find(L"+vss")!=Str::npos)s+=L" + VSS";
        if(session.source.find(L"+driver")!=Str::npos)s+=T(" · архів"," · archive"," · архив");
    }
    if(session.dropped)s+=T("  ·  Втрачено подій: ","  ·  Events lost: ","  ·  Пропущено событий: ")+number(session.dropped);
    if(session.skipped)s+=T("  ·  Пропущено копій ","  ·  Copies skipped ","  ·  Пропущено копий ")+number(session.skipped);
    return s;
}
struct Surface {
    struct Area{ui::Box b;int command;bool active;};
    std::vector<Area> zones;
    std::array<HWND,9> prefs{};
    ui::Typography fonts;
    ui::VectorIcons symbols;
    HIMAGELIST rowHeight{};
    HMENU options{};
    HBRUSH field=CreateSolidBrush(RGB(33,33,33));
    DWORD serviceState=0;
    bool dark=false,travelling=false,initTheme=false;
    int hover=0,press=0,key=0,side=0,content=0,body=0,searchWidth=0;
    int nativeW=780,nativeH=510,darkW=918,darkH=638;
    std::vector<Page> back,forward;
    Str hint,size;
    int hit(int x,int y)const{
        for(auto& zone:zones)if(zone.active&&zone.b.has(x,y))return zone.command;
        return 0;
    }
    void clearFonts(){
        fonts.clear();symbols.clear();
    }
    ~Surface(){
        clearFonts();
        if(rowHeight)ImageList_Destroy(rowHeight);
        if(options)DestroyMenu(options);
        if(field)DeleteObject(field);
    }
};
bool highContrast(){
    HIGHCONTRASTW h{sizeof(h)};
    return SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof(h),&h,0)&&(h.dwFlags&HCF_HIGHCONTRASTON);
}
Str windowText(HWND handle){
    auto n=GetWindowTextLengthW(handle);
    Str s(n+1,L'\0');s.resize(GetWindowTextW(handle,s.data(),n+1));return s;
}
constexpr ui::Color canvas=0x111111,sheet=0x1a1a1a,rail=0x252525,selectedSurface=0x393939,
    rule=0x303030,chalk=0xf2f2f2,mist=0xadadad,sky=0x53a7f8;
