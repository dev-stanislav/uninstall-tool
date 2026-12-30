#include "shared.hpp"
#include "paint.hpp"
#include "service_history.hpp"
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <uxtheme.h>
#include <gdiplus.h>
#include <cmath>
#include <shellapi.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <srrestoreptapi.h>
#include <bit>
#include <unordered_map>
#include <numeric>
#pragma comment(lib,"gdiplus")
#pragma comment(lib,"uxtheme")
#pragma comment(lib,"comctl32")
#pragma comment(lib,"comdlg32")
#pragma comment(lib,"shlwapi")
using namespace purge;

namespace {
int lang=0;
// These functions were added after the first Windows 10 release.
template<class F>F userApi(const char* name){
    return std::bit_cast<F>(GetProcAddress(GetModuleHandleW(L"user32.dll"),name));
}
void enableDpi(){
    auto set=userApi<decltype(&SetProcessDpiAwarenessContext)>("SetProcessDpiAwarenessContext");
    if(!set||!set(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))SetProcessDPIAware();
}
float scaleFor(HWND window=nullptr){
    if(window){
        auto dpi=userApi<decltype(&GetDpiForWindow)>("GetDpiForWindow");
        if(dpi)if(auto value=dpi(window))return value/96.f;
    }
    auto dpi=userApi<decltype(&GetDpiForSystem)>("GetDpiForSystem");
    if(dpi)if(auto value=dpi())return value/96.f;
    auto screen=GetDC(nullptr);if(!screen)return 1.f;
    auto value=GetDeviceCaps(screen,LOGPIXELSX);ReleaseDC(nullptr,screen);
    return value>0?value/96.f:1.f;
}
#define T(uk,en,ru) Str(lang==0 ? L##uk : lang==1 ? L##en : L##ru)
constexpr UINT WM_FINISHED=WM_APP+1, WM_ICONMSG=WM_APP+2;
enum Page { Library, StartupPage, MonitorPage, Copies, Reports, Settings, Preview, Changes };
enum Command { Refresh=200, Export, Smart, Force, Forget, OpenFolder, Registry, Details, Apply, Back, Add, Enable, Disable, Remove, Watch, Automatic, View, Stop, Rollback, Restore, More, Restart, Data, OpenLog, Confirm, ShowWindowCmd, Quit, Copy, StartupSystem, StopQueue, Resume, AppendTrace, About, Checkpoint, Recovery, MarkAll, Unmark, ShowComponents, Archive, LiveSessions, LanguageFirst=400, Section=410 };
struct Memo {fs::path file; Str date, summary;};
constexpr int AutoPoint=390;
// Scope one System Restore transaction to a confirmed batch. Windows may
// return an existing point number. Never change global restore settings.
class RestoreBoundary {
    using Request=decltype(&SRSetRestorePointW);
    HMODULE library{};
    Request call{};
    RESTOREPOINTINFOW info{};
    bool active=false;
public:
    explicit RestoreBoundary(Request api=nullptr):call(api){}
    RestoreBoundary(const RestoreBoundary&)=delete;
    RestoreBoundary& operator=(const RestoreBoundary&)=delete;
    ~RestoreBoundary(){finish();if(library)FreeLibrary(library);}
    DWORD begin(bool enabled,const Str& labelText,std::vector<Str>& log){
        if(!enabled)return ERROR_SUCCESS;
        if(active)return ERROR_BUSY;
        if(!call){
            library=LoadLibraryExW(L"srclient.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
            if(!library)return GetLastError();
            call=std::bit_cast<Request>(GetProcAddress(library,"SRSetRestorePointW"));
            if(!call)return ERROR_PROC_NOT_FOUND;
        }
        info={};info.dwEventType=BEGIN_SYSTEM_CHANGE;info.dwRestorePtType=APPLICATION_UNINSTALL;
        StringCchCopyNW(info.szDescription,std::size(info.szDescription),labelText.c_str(),std::size(info.szDescription)-1);
        STATEMGRSTATUS state{};
        if(!call(&info,&state)||state.nStatus)return state.nStatus?state.nStatus:ERROR_GEN_FAILURE;
        active=true;info.llSequenceNumber=state.llSequenceNumber;
        log.push_back(L"Windows System Restore #"+std::to_wstring(info.llSequenceNumber)+L" (new or existing)");
        return ERROR_SUCCESS;
    }
    DWORD finish() noexcept{
        if(!active)return ERROR_SUCCESS;
        active=false;info.dwEventType=END_SYSTEM_CHANGE;STATEMGRSTATUS state{};
        if(!call(&info,&state)||state.nStatus)return state.nStatus?state.nStatus:ERROR_GEN_FAILURE;
        return ERROR_SUCCESS;
    }
};
Str pointError(DWORD code){
    return T("Windows не підтвердила точку відновлення. Операцію не розпочато. Перевірте захист системи й права доступу.",
             "Windows did not confirm a restore point. No changes started. Check System Protection and permissions.",
             "Windows не подтвердила точку восстановления. Операция не начата. Проверьте защиту системы и права доступа.")+L"  ["+number(code)+L"]";
}
Str nothing(){return T("Нічого не знайдено","No results","Ничего не найдено");}
Str appTitle(){return T("Програми","Applications","Программы");}
Str pageName(int p){
    switch(p){
    case Library:return appTitle();
    case StartupPage:return T("Автозапуск","Startup","Автозагрузка");
    case MonitorPage:return T("Моніторинг","Install tracker","Мониторинг");
    case Copies:return T("Резервні копії","Backups","Резервные копии");
    case Reports:return T("Історія","History","История");
    case Settings:return T("Налаштування","Settings","Настройки");
    case Changes:return T("Зміни","Changes","Изменения");
    default:return T("Перевірка","Review","Проверка");
    }
}
Str autoText(){return T("Автомоніторинг","Auto detection","Автомониторинг");}
Str reason(const Str& r){
    static const std::map<Str,std::pair<Str,Str>> dict={
        {L"Stopped service",{L"Зупинена служба",L"Остановленная служба"}},
        {L"Demand driver",{L"Драйвер на вимогу",L"Драйвер по запросу"}},
        {L"Unused package",{L"Вільний пакет",L"Свободный пакет"}},
        {L"Active",{L"Працює",L"Работает"}},
        {L"Device in use",{L"Пристрій зайнятий",L"Устройство занято"}},
        {L"Ownership unknown",{L"Власник невідомий",L"Владелец неизвестен"}},
        {L"Not verified",{L"Не перевірено",L"Не проверено"}},
        {L"Restore previous contents",{L"Відновити попередній вміст",L"Вернуть прежнее содержимое"}},
        {L"Restore deleted item",{L"Відновити видалений об’єкт",L"Восстановить удалённый объект"}},
        {L"Changed since tracking, already restored or unavailable",{L"Змінено, уже відновлено або недоступно",L"Изменено, уже восстановлено или недоступно"}},
        {L"Review from a non-elevated account",{L"Відкрийте без прав адміністратора",L"Запустите без повышения прав"}},
        {L"Install path",{L"Папка програми",L"Папка программы"}},{L"App data",{L"Дані програми",L"Данные программы"}},
        {L"App settings",{L"Налаштування",L"Настройки"}},{L"Uninstall entry",{L"Запис видалення",L"Запись удаления"}},
        {L"Startup",{L"Автозапуск",L"Автозагрузка"}},{L"Shortcut",{L"Ярлик",L"Ярлык"}},
        {L"Installation log",{L"Журнал",L"Журнал"}},{L"Shared",{L"Спільний об’єкт",L"Общий объект"}},
        {L"Protected",{L"Захищено",L"Защищено"}},{L"Association",{L"Асоціація",L"Ассоциация"}},
        {L"Service",{L"Служба",L"Служба"}},{L"App Paths",{L"Шляхи програм",L"Пути программ"}}};
    auto it=dict.find(r);return it==dict.end()||lang==1?r:(lang==0?it->second.first:it->second.second);
}
Str label(int cmd){
    switch(cmd){
    case ShowComponents:return T("Служби, драйвери та COM…","Services, drivers and COM…","Службы, драйверы и COM…");
    case MarkAll:return T("Вибрати ≥85%","Check ≥85%","Выбрать ≥85%");
    case Unmark:return T("Зняти вибір","Clear checks","Снять выбор");
    case Smart:return T("Видалити","Uninstall","Удалить");
    case Force:return T("Примусове видалення","Force removal","Принудительное удаление");
    case Forget:return T("Прибрати запис зі списку","Remove entry only","Убрать запись из списка");
    case OpenFolder:return T("Відкрити папку","Open folder","Открыть папку");
    case Registry:return T("Копіювати шлях у реєстрі","Copy registry path","Копировать путь в реестре");
    case AppendTrace:return T("Відстежити запуск або оновлення…","Track launch or update…","Отследить запуск или обновление…");
    case Details:return T("Відомості","Details","Сведения");
    case Apply:return T("Очистити","Clean up","Очистить");
    case Back:return T("Назад","Back","Назад");
    case Add:return T("Додати","Add app","Добавить");
    case Enable:return T("Увімкнути","Enable","Включить");
    case Disable:return T("Вимкнути","Disable","Выключить");
    case Remove:return T("Прибрати","Remove","Убрать");
    case Watch:return T("Відстежити інсталяцію","Track installer","Отследить установку");
    case Archive:return T("Архів інсталяцій","Installation archive","Архив установок");
    case LiveSessions:return T("До моніторингу","Live sessions","К мониторингу");
    case View:return T("Переглянути","View changes","Просмотреть");
    case Stop:return T("Зупинити запис","Stop recording","Остановить запись");
    case Rollback:return T("Перевірити відкат","Review rollback","Проверить откат");
    case Restore:return T("Відновити","Restore","Восстановить");
    case Export:return T("Експорт","Export","Экспорт");
    case Refresh:return T("Оновити","Refresh","Обновить");
    case OpenLog:return T("Звіт","Report","Отчёт");
    case Copy:return T("Копіювати","Copy","Копировать");
    case Confirm:return T("Запустити видалення","Start uninstall","Начать удаление");
    case More:return T("Додатково","More actions","Другие действия");
    case StopQueue:return T("Зупинити чергу","Stop queue","Остановить очередь");
    case StartupSystem:return T("Автозапуск Windows","Windows startup settings","Автозагрузка Windows");
    case Resume:return T("Продовжити чергу","Resume queue","Продолжить очередь");
    default:return L"uninstall-tool";
    }
}
Str groupName(int g){
    if(!g)return T("Усі","All","Все");
    if(g==1)return T("Класичні","Desktop","Классические");
    if(g==2)return T("Системні","System","Системные");
    if(g==3)return T("Приховані","Hidden","Скрытые");
    return L"Microsoft Store";
}
int sysLang(){auto id=PRIMARYLANGID(GetUserDefaultUILanguage());return id==LANG_UKRAINIAN?0:id==LANG_RUSSIAN?2:1;}
Str emptyDash(const Str& s){return s.empty()?L"—":s;}
Str searchHint(){return T("Пошук","Search","Поиск");}
Str busyText(){return T("Сканування…","Scanning…","Сканирование…");}
Str protectedText(){return T("Захищено","Protected","Защищено");}
Str shortName(const Str& p){auto pos=p.find_last_of(L"\\/");return pos==Str::npos?p:p.substr(pos+1);}
Str rowName(const Trace& t){return (t.kind==Kind::Value||t.kind==Kind::RestoreValue)&&!t.valueName.empty()?t.valueName:shortName(t.path);}
void clipboard(HWND w,const Str& s){
    size_t bytes=(s.size()+1)*sizeof(wchar_t);if(!OpenClipboard(w))return;
    if(auto mem=GlobalAlloc(GMEM_MOVEABLE,bytes)){
        auto p=GlobalLock(mem);if(p){memcpy(p,s.c_str(),bytes);GlobalUnlock(mem);EmptyClipboard();if(!SetClipboardData(CF_UNICODETEXT,mem))GlobalFree(mem);}else GlobalFree(mem);
    }CloseClipboard();
}

#include "theme.hpp"
constexpr int GroupBox=100, SearchBox=101, Pages=102, Records=103, FirstButton=110;
struct Window {
    Surface skin;
    struct Column{int index,offset,width;Str title;UINT align;};
    std::vector<Column> darkColumns(int width)const;
    void initPrefs();
    void syncPrefs();
    void syncChecks();
    void setAppearance(bool dark,bool remember=true);
    void windowRegion();
    void appearanceLayout();
    void fitDarkList();
    void jump(Page dest);
    void historyStep(bool next);
    void serviceDetails();
    void chooseLook(int code);
    void paintSurface(HDC target);
    LRESULT drawDarkItem(NMLVCUSTOMDRAW& d);
    void activateZone(int id);
    bool darkKey(MSG& m);
    bool darkMessage(UINT msg,WPARAM wp,LPARAM lp,LRESULT& out);
    void runTracked(const Str& file,const App* existing=nullptr);
    HWND w{},edit{},tabs{},list{},combo{},bar{},tip{},progress{};
    std::array<HWND,6> buttons{};
    std::array<int,6> actions{};
    HIMAGELIST images{},checks{};
    HFONT font{};
    int langPref=-1,group=1,sort=0,iconSize=16;
    int W=780,H=510;
    float dpi=1;
    bool desc=false,busy=false,autoOn=false,permitReboot=false,inTray=false,test=false,closing=false,queue=false;
    bool moving=false,ready=false,updating=false,autoPoint=false;
    std::unordered_map<Str,int> icons;
    Str deferred;
    std::atomic_bool stopping{false};
    std::thread worker;
    using Callback=std::function<void()>;
    Callback completed;
    Page page=Library;
    int mode=0; // Smart: first review, Apply: post-uninstall
    Str query,status,work,sessionId,caption;
    fs::path data=dataDir(),settings=settingsPath(),latest;
    std::unique_ptr<Monitor> monitor;
    std::vector<App> apps,targets;
    std::vector<Item> items;
    std::vector<Startup> startup;
    bool archived=false;
    std::vector<Session> traces;
    void readArchive(){
        start(label(Archive),[this]()->Callback{
            bool ok=false;
            auto saved=Monitor::archive(data,ok);
            return [this,ok,saved=std::move(saved)]()mutable{
                if(!ok){notify(T("Не вдалося перевірити архів SQLite.","Could not verify the SQLite archive.","Не удалось проверить архив SQLite."),true);return;}
                traces=std::move(saved);
                archived=true;
                navigate(MonitorPage,false);
            };
        });
    }
    std::vector<Trace> changes;
    std::vector<Memo> history;
    std::vector<Backup> copies;
    std::vector<int> visible;
    std::set<int> chosen;
    std::unordered_map<Str,Str> owners;
    NOTIFYICONDATAW ni{};
    int px(int a)const{return (int)std::lround(a*dpi);}
    int dp(int a)const{return (int)std::lround(a/dpi);}
    ~Window(){
        if(worker.joinable())worker.join();
        monitor.reset();if(font)DeleteObject(font);
        if(images)ImageList_Destroy(images);
        if(checks)ImageList_Destroy(checks);
    }
    void notify(const Str& text,bool bad=false){
        if(test){status=text;return;}
        MessageBoxW(w,text.c_str(),L"uninstall-tool",MB_OK|(bad?MB_ICONWARNING:MB_ICONINFORMATION));
    }
    bool ask(const Str& text, const Str& title=L"uninstall-tool"){
        return !test&&MessageBoxW(w,text.c_str(),title.c_str(),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)==IDYES;
    }
    void savePrefs(){
        if(test)return;
        std::error_code ec;fs::create_directories(settings.parent_path(),ec);
        if(ec||!WritePrivateProfileStringW(L"uninstall-tool",L"language",std::to_wstring(langPref).c_str(),settings.c_str())||
           !WritePrivateProfileStringW(L"uninstall-tool",L"monitor",autoOn?L"1":L"0",settings.c_str())||
           (!highContrast()&&!WritePrivateProfileStringW(L"uninstall-tool",L"appearance",skin.dark?L"dark":L"classic",settings.c_str()))||
           !WritePrivateProfileStringW(L"uninstall-tool",L"restorePoint",autoPoint?L"1":L"0",settings.c_str()))
            notify(T("Не вдалося зберегти налаштування.","Could not save settings.","Не удалось сохранить настройки."),true);
    }
    void tray(bool on){
        if(test||inTray==on)return;
        ni.cbSize=sizeof(ni);ni.hWnd=w;ni.uID=1;ni.uFlags=NIF_MESSAGE|NIF_ICON|NIF_TIP;
        ni.uCallbackMessage=WM_ICONMSG;ni.hIcon=LoadIconW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(101));StringCchCopyW(ni.szTip,128,L"uninstall-tool");
        if(!on){Shell_NotifyIconW(NIM_DELETE,&ni);inTray=false;}else inTray=!!Shell_NotifyIconW(NIM_ADD,&ni);
    }
    void start(const Str& text,std::function<Callback()> job){
        if(busy)return;busy=true;status.clear();work=text;layout();
        worker=std::thread([this,job=std::move(job)]{
            Apartment mta;
            try{completed=job();}catch(const std::exception& e){completed=[this,msg=wide(e.what())]{notify(msg,true);};}
            catch(...){completed=[this]{notify(T("Помилка операції","Operation failed","Ошибка операции"),true);};}
            PostMessageW(w,WM_FINISHED,0,0);
        });
    }
    void finish(){
        if(worker.joinable())worker.join();busy=false;queue=false;
        auto then=std::move(completed);if(then)then();
        layout();
        if(!deferred.empty()&&!busy){auto exe=std::exchange(deferred,Str{});launchSetup(exe);}
    }
    void resetSelection(){chosen.clear();}
    int count()const{
        switch(page){case Library:return (int)apps.size();case StartupPage:return (int)startup.size();
        case MonitorPage:return (int)traces.size();case Copies:return (int)copies.size();
        case Reports:return (int)history.size();case Preview:return (int)items.size();
        case Changes:return (int)changes.size();default:return 0;}
    }
    Str searchable(int i)const{
        switch(page){
        case Library:{auto& a=apps[i];return a.name+L" "+a.publisher+L" "+a.version;}
        case StartupPage:return startup[i].name+L" "+startup[i].command;
        case MonitorPage:return traces[i].name+L" "+traces[i].exe;
        case Copies:return copies[i].description;
        case Reports:return history[i].summary+L" "+history[i].date;
        case Preview:return targetName(items[i].target)+L" "+reason(items[i].reason);
        case Changes:return targetName(changes[i]);default:return L"";
        }
    }
    void filter(bool clear=true){
        if(clear) resetSelection();
        visible.clear();
        for(int i=0;i<count();++i){
            if(page==Library&&group&&group!=(int)apps[i].group+1)continue;
            if(!query.empty()&&lower(searchable(i)).find(query)==Str::npos)continue;
            visible.push_back(i);
        }
        if(sort>=0)std::stable_sort(visible.begin(),visible.end(),[this](int a,int b){
            int i=desc?b:a,j=desc?a:b;
            if(page==Library&&sort==2)return apps[i].bytes<apps[j].bytes;
            if(page==Preview&&sort==3)return items[i].confidence<items[j].confidence;
            return StrCmpLogicalW(cell(i,sort).c_str(),cell(j,sort).c_str())<0;
        });
        repopulate(clear);
    }
    void loadHistory(){
        history.clear();std::error_code ec;
        for(auto& d:fs::directory_iterator(data/L"Reports",ec)){
            if(d.path().extension()!=L".txt"||!d.is_regular_file(ec))continue;
            std::ifstream f(d.path(),std::ios::binary);std::string line;std::getline(f,line);
            if(line.starts_with("\xef\xbb\xbf"))line.erase(0,3);
            auto date=d.path().stem().wstring().substr(0,19);if(date.size()>=19)date[13]=date[16]=L':';
            history.push_back({d.path(),date,wide(line)});
        }
        std::sort(history.begin(),history.end(),[](auto& a,auto& b){return a.file>b.file;});
    }
    void refresh(){
        if(busy)return;resetSelection();
        if(page==MonitorPage&&archived){readArchive();return;}
        if(page==Library){
            start(busyText(),[this]()->Callback{
                auto list=inventory();
                auto ss=monitor->sessions();
                return [this,list=std::move(list),ss=std::move(ss)]()mutable{
                    apps=std::move(list);traces=std::move(ss);resetIcons();filter();
                };
            });
        }else if(page==StartupPage){
            start(busyText(),[this]()->Callback{
                auto rows=startups();return [this,rows=std::move(rows)]()mutable{startup=std::move(rows);filter();};
            });
        }else{
            if(page==MonitorPage){traces=monitor->sessions();if(!test)service::appendHistory(traces);}
            if(page==Settings){skin.serviceState=test?ERROR_SERVICE_DOES_NOT_EXIST:backgroundState();syncPrefs();redraw();}
            if(page==Copies)copies=backups(data);
            if(page==Reports)loadHistory();filter();
        }
    }

    int one()const{return chosen.empty()?-1:*chosen.begin();}
    bool review()const{return page==Preview&&mode!=Smart;}
    std::vector<App> selectedApps()const{std::vector<App> v;for(int i:visible)if(chosen.contains(i))v.push_back(apps[i]);return v;}
    void navigate(Page p,bool reload=true){
        if(busy)return;
        if(p!=Changes&&(p!=MonitorPage||reload))archived=false;
        if(!skin.travelling&&p<=Settings&&page<=Settings&&p!=page){
            skin.back.push_back(page);if(skin.back.size()>64)skin.back.erase(skin.back.begin());
            skin.forward.clear();
        }
        skin.hover=skin.press=skin.key=0;skin.zones.clear();
        updating=true;page=p;status.clear();query.clear();SetWindowTextW(edit,L"");
        sort=page==Library?0:-1;desc=false;
        TabCtrl_SetCurSel(tabs,page<=Settings?(int)page:(page==Changes||mode==Rollback?2:0));
        updating=false;resetSelection();layout();filter();if(reload)refresh();SetFocus(p==Settings?(skin.dark?w:skin.prefs[1]):list);
    }
    void init(bool capture);
    void setFonts();
    void applyLang();
    void resetIcons();
    void layout();
    void redraw();
    void repopulate(bool reset);
    Str cell(int i,int col)const;
    int image(int i);
    void columns();
    void fitLibrary(){
        if(skin.dark){fitDarkList();return;}
        if(page!=Library||Header_GetItemCount(ListView_GetHeader(list))!=7)return;
        RECT area{};GetClientRect(list,&area);
        if(area.right<=0)return;
        int left=area.right-1;
        for(int col:{0,1,2,3,5})left-=ListView_GetColumnWidth(list,col);
        // Keep the path in Details in compact mode. At larger widths use
        // remaining space for it instead of leaving part of a column visible.
        int publisher=left>=px(310)?px(160):std::max(px(120),left);
        int path=left>=px(310)?left-publisher:0;
        if(ListView_GetColumnWidth(list,6)!=path)ListView_SetColumnWidth(list,6,path);
        if(ListView_GetColumnWidth(list,4)!=publisher)ListView_SetColumnWidth(list,4,publisher);
    }
    void selectRows();
    void tick(int pos);
    void updateCommands();
    void launchSetup(const Str& file);
    LRESULT onNotify(NMHDR* h);
    void menu(int id);
    void command(int c,int id=-1);
    void startReview(int how);
    void doQueue();
    void doClean();
    void showPreview(int how,std::vector<Item> v);
    void reviewSession(int i);
    void result(Result r,std::vector<Str> log={});
    fs::path browse(bool output,bool exeOnly=false);
    void toggleAuto();
    void openPath(const fs::path& path);
    void trayMenu();
    void onTimer();
};

#include "appearance.hpp"

void Window::init(bool capture){
    test=capture;dpi=scaleFor(w);
    auto child=[&](const wchar_t* cls,int id,DWORD style,DWORD ex=0)->HWND{
        auto h=CreateWindowExW(ex,cls,L"",WS_CHILD|style,0,0,1,1,w,(HMENU)(INT_PTR)id,GetModuleHandleW(nullptr),nullptr);
        if(!h)throw std::runtime_error("Failed to initialise Windows controls");
        return h;
    };
    tabs=child(WC_TABCONTROLW,Pages,WS_VISIBLE|WS_TABSTOP|TCS_SINGLELINE|WS_CLIPSIBLINGS);
    combo=child(WC_COMBOBOXW,GroupBox,CBS_DROPDOWNLIST|WS_TABSTOP|WS_VSCROLL);
    for(int i=0;i<(int)buttons.size();i++)buttons[i]=child(WC_BUTTONW,FirstButton+i,BS_PUSHBUTTON|WS_TABSTOP);
    edit=child(WC_EDITW,SearchBox,WS_TABSTOP|ES_AUTOHSCROLL|WS_VISIBLE,WS_EX_CLIENTEDGE);
    tip=child(WC_STATICW,120,SS_ENDELLIPSIS|SS_CENTERIMAGE|SS_NOPREFIX);
    progress=child(PROGRESS_CLASSW,121,PBS_MARQUEE);
    list=child(WC_LISTVIEWW,Records,WS_VISIBLE|LVS_REPORT|LVS_OWNERDATA|LVS_SHOWSELALWAYS|LVS_SHAREIMAGELISTS|WS_TABSTOP,WS_EX_CLIENTEDGE);
    bar=child(STATUSCLASSNAMEW,123,WS_VISIBLE|SBARS_SIZEGRIP);
    initPrefs();
    SetWindowTheme(list,L"Explorer",nullptr);
    ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_LABELTIP|LVS_EX_INFOTIP);
    ListView_SetCallbackMask(list,LVIS_STATEIMAGEMASK);
    SendMessageW(edit,EM_SETLIMITTEXT,256,0);
    auto preference=[&](LPCWSTR key,int fallback){
        auto legacy=GetPrivateProfileIntW(L"Purge",key,fallback,settings.c_str());
        return GetPrivateProfileIntW(L"uninstall-tool",key,(int)legacy,settings.c_str());
    };
    langPref=(int)preference(L"language",-1);
    if(langPref>2||langPref< -1)langPref=-1;
    autoOn=!test&&preference(L"monitor",0)==1;
    autoPoint=!test&&preference(L"restorePoint",0)==1;
    monitor=std::make_unique<Monitor>(data);
    if(autoOn){monitor->automatic(true);tray(true);}
    wchar_t appearance[32]{},legacyAppearance[32]{};
    GetPrivateProfileStringW(L"Purge",L"appearance",L"classic",legacyAppearance,32,settings.c_str());
    GetPrivateProfileStringW(L"uninstall-tool",L"appearance",legacyAppearance,appearance,32,settings.c_str());
    ready=true;setAppearance(Str(appearance)==L"dark",false);filter();SetFocus(list);
    if(!test){SetTimer(w,1,1400,nullptr);refresh();}
}
void Window::setFonts(){
    skin.clearFonts();
    HFONT old=font;
    NONCLIENTMETRICSW ncm{sizeof(ncm)};
    auto metrics=userApi<decltype(&SystemParametersInfoForDpi)>("SystemParametersInfoForDpi");
    if(!metrics||!metrics(SPI_GETNONCLIENTMETRICS,sizeof ncm,&ncm,0,(UINT)px(96)))
        SystemParametersInfoW(SPI_GETNONCLIENTMETRICS,sizeof ncm,&ncm,0);
    if(!highContrast()){
        skin.fonts.prepare();
        auto& f=ncm.lfMessageFont;
        f.lfQuality=ui::Typography::quality;
        f.lfHeight=-px(skin.dark?14:13);f.lfWidth=0;f.lfWeight=FW_NORMAL;
        StringCchCopyW(f.lfFaceName,LF_FACESIZE,skin.fonts.family(0));
    }
    font=CreateFontIndirectW(&ncm.lfMessageFont);
    for(HWND control=GetWindow(w,GW_CHILD);control;control=GetWindow(control,GW_HWNDNEXT))
        SendMessageW(control,WM_SETFONT,(WPARAM)font,TRUE);
    if(old)DeleteObject(old);
    iconSize=px(skin.dark?23:16);
    auto prior=images;
    images=ImageList_Create(iconSize,iconSize,ILC_COLOR32|ILC_MASK,12,24);
    auto priorSpacing=skin.rowHeight;
    skin.rowHeight=skin.dark?ImageList_Create(1,px(47),ILC_COLOR32,1,1):nullptr;
    ListView_SetImageList(list,skin.dark?skin.rowHeight:images,LVSIL_SMALL);resetIcons();
    if(priorSpacing)ImageList_Destroy(priorSpacing);
    if(prior)ImageList_Destroy(prior);
    auto oldChecks=checks;
    int m=px(16);checks=ImageList_Create(m,m,ILC_COLOR24|ILC_MASK,3,0);
    auto dc=GetDC(w);auto memory=CreateCompatibleDC(dc);
    auto bitmap=CreateCompatibleBitmap(dc,m,m);auto was=SelectObject(memory,bitmap);
    for(int i=0;i<3;++i){
        RECT r{0,0,m,m};FillRect(memory,&r,GetSysColorBrush(COLOR_WINDOW));InflateRect(&r,-1,-1);
        DrawFrameControl(memory,&r,DFC_BUTTON,DFCS_BUTTONCHECK|(i==1?DFCS_CHECKED:i==2?DFCS_INACTIVE:0));
        ImageList_AddMasked(checks,bitmap,GetSysColor(COLOR_WINDOW));
    }
    SelectObject(memory,was);DeleteObject(bitmap);DeleteDC(memory);ReleaseDC(w,dc);
    ListView_SetImageList(list,review()?checks:nullptr,LVSIL_STATE);
    if(oldChecks)ImageList_Destroy(oldChecks);
}
void Window::resetIcons(){
    icons.clear();ImageList_RemoveAll(images);
    for(auto id:{SIID_APPLICATION,SIID_FOLDER,SIID_DOCNOASSOC,SIID_SETTINGS,SIID_DRIVEFIXED,SIID_SHIELD,SIID_APPLICATION}){
        SHSTOCKICONINFO info{sizeof(info)};
        if(SUCCEEDED(SHGetStockIconInfo(id,SHGSI_ICON|SHGSI_SMALLICON,&info))){
            ImageList_AddIcon(images,info.hIcon);DestroyIcon(info.hIcon);
        }else ImageList_AddIcon(images,LoadIconW(nullptr,IDI_APPLICATION));
    }
}
int Window::image(int i){
    if(page==Copies)return 5;
    if(page==Reports)return 2;
    if(page==Preview||page==Changes){
        auto kind=(page==Preview?items[i].target:changes[i]).kind;
        return kind==Kind::Folder?1:kind==Kind::File||kind==Kind::RestoreFile?2:kind==Kind::Driver?4:3;
    }
    const Str& path=page==Library?apps[i].icon:page==StartupPage?startup[i].path:traces[i].exe;
    if(path.size()<4||path[1]!=L':'||path[2]!=L'\\')return 0;
    int index=page==Library?apps[i].iconIndex:0;
    Str key=path+L"|"+std::to_wstring(index);
    if(icons.contains(key))return icons[key];
    if(icons.size()>2048||GetDriveTypeW(path.substr(0,3).c_str())!=DRIVE_FIXED)return 0;
    HICON h=nullptr;
    if(lower(path).ends_with(L".png")){
        Gdiplus::Bitmap bmp(path.c_str());if(bmp.GetLastStatus()==Gdiplus::Ok)bmp.GetHICON(&h);
    }else ExtractIconExW(path.c_str(),index,nullptr,&h,1);
    int result=0;if(h){result=std::max(0,ImageList_AddIcon(images,h));DestroyIcon(h);}
    return icons[key]=result;
}
void Window::applyLang(){
    lang=langPref<0?sysLang():langPref;
    auto title=L"uninstall-tool 1.3.0"+(portable()?Str(L"  ·  Portable"):Str{});
    SetWindowTextW(w,title.c_str());
    SendMessageW(edit,EM_SETCUEBANNER,TRUE,(LPARAM)(skin.dark?searchHint():searchHint()+L"   (Ctrl+F)").c_str());
    SendMessageW(combo,CB_RESETCONTENT,0,0);
    for(int i=0;i<5;i++)SendMessageW(combo,CB_ADDSTRING,0,(LPARAM)groupName(i).c_str());
    SendMessageW(combo,CB_SETCURSEL,group,0);
    TabCtrl_DeleteAllItems(tabs);
    for(int j=0;j<=Settings;j++){TCITEMW item{};item.mask=TCIF_TEXT;auto tabTitle=pageName(j);item.pszText=tabTitle.data();TabCtrl_InsertItem(tabs,j,&item);}
    TabCtrl_SetCurSel(tabs,page<=Settings?(int)page:(page==Changes||mode==Rollback?2:0));
    syncPrefs();
    auto main=skin.dark?CreatePopupMenu():CreateMenu();
    auto header=[&](const Str& title){auto h=CreatePopupMenu();AppendMenuW(main,MF_POPUP,(UINT_PTR)h,title.c_str());return h;};
    auto item=[&](HMENU h,int command,const Str& txt,DWORD flags=0){AppendMenuW(h,MF_STRING|flags,command,txt.c_str());};
    auto sep=[&](HMENU h){AppendMenuW(h,MF_SEPARATOR,0,nullptr);};
    auto file=header(T("&Файл","&File","&Файл"));
    item(file,Refresh,label(Refresh)+L"\tF5");item(file,Export,label(Export)+L" XML…\tCtrl+S");
    item(file,Resume,label(Resume));sep(file);item(file,Quit,T("Вийти","Exit","Выход"));
    auto tools=header(T("&Інструменти","&Tools","&Инструменты"));
    item(tools,Watch,label(Watch)+L"…");item(tools,Automatic,autoText(),autoOn?MF_CHECKED:0);
    item(tools,ServiceDetails,serviceLabel()+L"…");
    item(tools,ShowSettings,pageName(Settings)+L"…\tCtrl+,");
    item(tools,StartupSystem,label(StartupSystem));sep(tools);
    item(tools,AutoPoint,T("Точка відновлення перед видаленням","Require a restore point before removal","Точка восстановления перед удалением"),autoPoint?MF_CHECKED:0);
    item(tools,Checkpoint,T("Створити точку відновлення…","Create restore point…","Создать точку восстановления…"));
    item(tools,Recovery,T("Відновлення системи…","System Restore…","Восстановление системы…"));
    item(tools,Data,T("Відкрити папку даних","Open data folder","Открыть папку данных"));
    auto locales=header(T("&Мова","&Language","&Язык"));
    item(locales,LanguageFirst,T("Як у Windows","Windows default","Как в Windows"));
    item(locales,LanguageFirst+1,L"Українська");item(locales,LanguageFirst+2,L"English");item(locales,LanguageFirst+3,L"Русский");
    CheckMenuRadioItem(locales,LanguageFirst,LanguageFirst+3,LanguageFirst+1+langPref,MF_BYCOMMAND);
    auto help=header(T("&Довідка","&Help","&Справка"));item(help,About,T("Про uninstall-tool","About uninstall-tool","О uninstall-tool")+L"\tF1");
    auto prev=GetMenu(w);SetMenu(w,skin.dark?nullptr:main);if(prev)DestroyMenu(prev);
    if(skin.options)DestroyMenu(skin.options);skin.options=skin.dark?main:nullptr;DrawMenuBar(w);
}
Str typeLabel(const Trace& t){
    switch(t.kind){
    case Kind::File:return T("Файл","File","Файл");
    case Kind::Folder:return T("Папка","Folder","Папка");
    case Kind::Value:return T("Значення","Value","Значение");
    case Kind::Key:return T("Ключ","Registry key","Ключ");
    case Kind::Service:return T("Служба","Service","Служба");
    case Kind::Driver:return T("Драйвер","Driver","Драйвер");
    case Kind::RestoreFile:return T("Файл із копії","Saved file","Файл из копии");
    case Kind::RestoreValue:return T("Запис із копії","Saved value","Запись из копии");
    }return {};
}
Str Window::cell(int i,int col)const{
    auto at=[col](std::initializer_list<Str> data){return (unsigned)col<data.size()?*(data.begin()+col):Str{};};
    switch(page){
    case Library:{
        auto& a=apps[i];
        switch(col){case 0:return a.name;case 1:return emptyDash(a.version);case 2:return displayBytes(a.bytes);
        case 3:return emptyDash(a.date);case 4:return emptyDash(a.publisher);
        case 5:return std::any_of(traces.begin(),traces.end(),[&](auto& s){return related(s,a);})?T("Так","Yes","Да"):L"";
        default:return a.folder;}
    }
    case StartupPage:{auto& a=startup[i];
        return at({a.name,a.enabled?T("Увімкнено","Enabled","Включено"):T("Вимкнено","Disabled","Выключено"),a.source,
                  a.valid?emptyDash(a.publisher):T("Файл відсутній","Missing file","Файл отсутствует"),a.command});}
    case MonitorPage:{auto& s=traces[i];
        return at({s.name,s.date,(archived||s.source==L"service")?T("Перегляд","View only","Просмотр"):s.running?T("Запис…","Recording…","Запись…"):s.partial?T("Частковий","Partial","Частичный"):T("Завершено","Finished","Завершено"),number(s.changes.size()),captureSummary(s),s.exe});}
    case Reports:return at({history[i].summary,history[i].date,history[i].file.filename().wstring()});
    case Copies:return at({copies[i].description,copies[i].date});
    case Changes:{auto& t=changes[i];return at({targetName(t),typeLabel(t),t.created?T("Створено","Created","Создано"):T("Зміна / видалення","Changed / removed","Изменение / удаление")});}
    case Preview:{
        auto& a=items[i];auto owner=owners.find(a.owner);
        return at({targetName(a.target),typeLabel(a.target),!a.allowed?protectedText():restoring(a.target.kind)?label(Restore):mode==Smart?label(Details):label(Smart),
            a.allowed?number(a.confidence)+L"%":L"—",reason(a.reason),owner==owners.end()?L"":owner->second,displayBytes(a.bytes)});
    }
    default:return {};
    }
}
void Window::columns(){
    auto name=T("Назва","Name","Название"),date=T("Дата","Date","Дата"),size=T("Розмір","Size","Размер"),
        path=T("Шлях","Path","Путь"),pub=T("Видавець","Publisher","Издатель"),state=T("Стан","State","Состояние");
    std::vector<std::pair<Str,int>> cols;
    switch(page){
    case Library:cols={{name,218},{T("Версія","Version","Версия"),100},{size,78},{T("Встановлено","Installed","Установлено"),108},{pub,139},{T("Журнал","Tracked","Журнал"),74},{path,310}};break;
    case MonitorPage:cols={{T("Інсталятор","Installer","Установщик"),210},{date,154},{state,113},{T("Зміни","Changes","Изменения"),90},{T("Джерело","Source","Источник"),204},{path,260}};break;
    case StartupPage:cols={{name,171},{state,90},{T("Джерело","Source","Источник"),129},{pub,131},{T("Команда","Command","Команда"),300}};break;
    case Preview:cols={{T("Об’єкт","Object","Объект"),281},{T("Тип","Type","Тип"),87},{T("Дія","Action","Действие"),98},{T("Оцінка","Confidence","Оценка"),84},{T("Підстава","Reason","Основание"),126},{appTitle(),155},{size,90}};break;
    case Changes:cols={{path,421},{T("Тип","Type","Тип"),111},{T("Зміна","Change","Изменение"),178}};break;
    case Copies:cols={{T("Резервна копія","Backup","Резервная копия"),526},{date,170}};break;
    default:cols={{T("Операція","Operation","Операция"),350},{date,151},{T("Звіт","Report","Отчёт"),205}};
    }
    int i=0;
    if(skin.dark)cols={{L"",W-skin.content-40}};
    while(ListView_DeleteColumn(list,0)){}
    for(auto& [heading,width]:cols){
        LVCOLUMNW col{};col.mask=LVCF_WIDTH|LVCF_FMT|LVCF_TEXT|LVCF_SUBITEM;col.iSubItem=i;
        col.cx=px(width+(i==0&&page!=Library?std::max(0,W-780):0));col.pszText=heading.data();
        col.fmt=LVCFMT_LEFT;
        ListView_InsertColumn(list,i,&col);
        if(i==sort){
            HWND header=ListView_GetHeader(list);
            HDITEMW item{};item.mask=HDI_FORMAT;
            Header_GetItem(header,i,&item);
            item.fmt|=desc?HDF_SORTDOWN:HDF_SORTUP;
            Header_SetItem(header,i,&item);
        }
        i++;
    }
}


void Window::layout(){
    if(!ready||moving)return;
    moving=true;
    RECT r{};GetClientRect(w,&r);W=dp(r.right);H=dp(r.bottom);
    auto place=[&](HWND ctrl,int x,int y,int width,int height,bool visible=true){
        SetWindowPos(ctrl,nullptr,px(x),px(y),px(std::max(1,width)),px(std::max(1,height)),
                     SWP_NOACTIVATE|SWP_NOZORDER|(visible?SWP_SHOWWINDOW:SWP_HIDEWINDOW));
    };
    if(page==Settings){actions.fill(0);appearanceLayout();moving=false;redraw();return;}
    if(!skin.dark)appearanceLayout();
    SendMessageW(bar,WM_SIZE,0,0);RECT sr{};GetWindowRect(bar,&sr);
    int edges[]={px(W-245),px(W-115),-1};SendMessageW(bar,SB_SETPARTS,3,(LPARAM)edges);
    int y=6;
    bool subPage=page==Preview||page==Changes;
    place(tabs,7,y,W-14,26,!subPage);
    if(subPage){
        Str s=caption;
        if(page==Preview){
            if(mode==Smart)s=T("Відомі об’єкти. Штатний деінсталятор може змінити й інші файли.","Known items only. The uninstaller may change other files.","Известные объекты. Деинсталлятор может изменить и другие файлы.");
            else if(mode==Forget)s=T("Буде видалено лише запис у списку. Файли залишаться.","Remove registration only. Files will be kept.","Будет удалена только запись в списке. Файлы останутся.");
            else if(mode==Rollback)s=T("Відкат сеансу. Перевір дії та доступні копії для кожного об’єкта.","Review the recorded changes and available backups.","Откат сеанса. Проверь действия и доступные копии каждого объекта.");
            else s=T("Познач об’єкти для очищення. Подвійне натискання відкриває деталі.","Check items to clean. Double-click for details.","Отметь объекты для очистки. Двойной щелчок открывает сведения.");
        }
        SetWindowTextW(tip,s.c_str());
    }
    place(tip,9,y,W-18,25,subPage);y+=31;
    actions.fill(0);int n=0;
    auto act=[&](int cmd){actions[n++]=cmd;};
    if(busy){if(queue)act(StopQueue);}
    else switch(page){
    case Library:act(Smart);act(Force);act(More);act(Refresh);break;
    case StartupPage:act(Add);act(Enable);act(Disable);act(Remove);act(Refresh);break;
    case MonitorPage:act(archived?LiveSessions:Watch);act(View);act(archived?Refresh:Stop);break;
    case Copies:act(Restore);act(Refresh);break;
    case Reports:act(OpenLog);act(Archive);act(Refresh);break;
    case Preview:
        act(Back);act(mode==Smart?Confirm:Apply);
        if(review()){act(MarkAll);act(More);}
        if(mode==Apply&&!latest.empty())act(OpenLog);break;
    case Changes:act(Back);if(!archived)act(Rollback);act(Export);break;
    default:break;
    }
    int x=8;
    bool showCombo=page==Library&&!busy;
    place(combo,x,y+2,124,180,showCombo);
    if(showCombo)x+=131;
    int search=std::clamp(W/4,128,210);
    int space=W-x-search-15;
    int used=0;
    std::array<int,6> widths{};
    HDC dc=GetDC(w);auto old=SelectObject(dc,font);
    for(int i=0;i<n;i++){
        Str title=label(actions[i]);
        if(actions[i]==More)title=T("Дії ▾","More ▾","Ещё ▾");
        if(actions[i]==Force)title=T("Примусово…","Force…","Принудительно…");
        if(actions[i]==Apply&&mode==Rollback)title=T("Виконати відкат","Roll back","Откатить");
        if(actions[i]==Smart)title+=L"…";
        SetWindowTextW(buttons[i],title.c_str());
        SIZE sz{};GetTextExtentPoint32W(dc,title.data(),(int)title.size(),&sz);
        widths[i]=std::max(58,dp(sz.cx)+20);
        used+=widths[i]+4;
    }
    SelectObject(dc,old);ReleaseDC(w,dc);
    if(skin.dark){appearanceLayout();moving=false;redraw();return;}
    if(used>space)search=std::max(104,search-(used-space));
    bool wrap=!busy&&x+used+search>W-10;
    for(int i=0;i<(int)buttons.size();++i){
        place(buttons[i],x,y,widths[i],26,i<n);x+=widths[i]+4;
    }
    EnableWindow(tabs,!busy);
    place(progress,x,y+6,W-x-12,14,busy);
    SendMessageW(progress,PBM_SETMARQUEE,busy,40);
    if(wrap)y+=29;
    place(edit,wrap?8:W-8-search,y+1,wrap?W-16:search,24,!busy);
    y+=32;
    place(list,8,y,W-16,H-y-dp(sr.bottom-sr.top)-6);
    fitLibrary();
    EnableWindow(list,!busy);
    moving=false;redraw();
}
void Window::updateCommands(){
    int i=one();
    bool has=i>=0&&i<count(),can=has;
    if(page==Library&&has)for(int id:chosen)if(id>=count()||apps[id].protectedItem||apps[id].group==Group::System)can=false;
    for(int j=0;j<(int)actions.size();j++){
        int c=actions[j];if(!c)continue;
        bool ok=true;
        switch(c){
        case Smart:case Force:ok=can;break;
        case More:ok=has||review();break;
        case View:case Enable:case Disable:case Remove:case Restore:case Apply:ok=has;break;
        case OpenLog:ok=page==Preview?!latest.empty():has;break;
        case Stop:ok=has&&page==MonitorPage&&traces[i].running;break;
        case Rollback:ok=!changes.empty()&&std::any_of(traces.begin(),traces.end(),[&](auto& s){return s.trusted&&s.finishedAt&&!s.running&&s.id==sessionId;});break;
        case StopQueue:ok=!stopping;break;
        case MarkAll:ok=!visible.empty();break;
        }
        EnableWindow(buttons[j],ok);
    }
    syncChecks();auto menu=skin.dark?skin.options:GetMenu(w);if(!menu)return;
    EnableMenuItem(menu,Resume,MF_BYCOMMAND|((!busy&&page==Library&&GetFileAttributesW((data/L"queue.txt").c_str())!=INVALID_FILE_ATTRIBUTES)?MF_ENABLED:MF_GRAYED));
    EnableMenuItem(menu,Export,MF_BYCOMMAND|(!busy&&(page==Library||page==Changes||page==Preview)?MF_ENABLED:MF_GRAYED));
    EnableMenuItem(menu,Refresh,MF_BYCOMMAND|(!busy&&page!=Changes&&page!=Preview?MF_ENABLED:MF_GRAYED));
    CheckMenuItem(menu,Automatic,MF_BYCOMMAND|(autoOn?MF_CHECKED:MF_UNCHECKED));
    CheckMenuItem(menu,AutoPoint,MF_BYCOMMAND|(autoPoint?MF_CHECKED:MF_UNCHECKED));
}
void Window::redraw(){
    if(!ready)return;
    updateCommands();
    uint64_t bytes=0;
    if(page==Preview||page==Library){
        for(int id:visible)if(id>=0&&id<count()&&(chosen.empty()||chosen.contains(id)))
            bytes+=page==Library?apps[id].bytes:items[id].bytes;
    }
    auto hint=busy?work:status;
    if(hint.empty()){
        if(page==Preview&&mode==Smart)hint=appTitle()+L": "+number(targets.size());
        else if(visible.empty())hint=nothing();
        else hint=T("У списку: ","Items: ","В списке: ")+number(visible.size());
        if(!chosen.empty())hint+=T("    Вибрано: ","    Selected: ","    Выбрано: ")+number(chosen.size());
        if(permitReboot&&page==Preview)hint+=T("   Після перезапуску","   Reboot allowed","   После перезагрузки");
    }
    if(page==Settings)hint=L"uninstall-tool 1.3.0  ·  Windows x64";
    if(archived&&page==MonitorPage&&!busy)hint=label(Archive)+L"  ·  SQLite  ·  "+hint;
    skin.hint=hint;skin.size=bytes?displayBytes(bytes):Str{};
    if(skin.dark){InvalidateRect(w,nullptr,FALSE);ShowWindow(list,page==Settings||visible.empty()?SW_HIDE:SW_SHOWNA);}
    Str state=autoOn?T("Авто: увімк.","Auto: on","Авто: вкл."):T("Авто: вимк.","Auto: off","Авто: выкл.");
    SendMessageW(bar,SB_SETTEXTW,0,(LPARAM)hint.c_str());
    SendMessageW(bar,SB_SETTEXTW,1,(LPARAM)(bytes?displayBytes(bytes):Str{}).c_str());
    SendMessageW(bar,SB_SETTEXTW,2,(LPARAM)state.c_str());
}
void Window::repopulate(bool reset){
    if(!ready)return;
    updating=true;SendMessageW(list,WM_SETREDRAW,FALSE,0);
    if(reset){columns();ListView_SetImageList(list,review()&&!skin.dark?checks:nullptr,LVSIL_STATE);}
    ListView_SetItemState(list,-1,0,LVIS_SELECTED|LVIS_FOCUSED);
    ListView_SetItemCountEx(list,(int)visible.size(),LVSICF_NOSCROLL);
    fitLibrary();
    if(!review())for(int j=0;j<(int)visible.size();j++)if(chosen.contains(visible[j]))ListView_SetItemState(list,j,LVIS_SELECTED,LVIS_SELECTED);
    if(reset&&!visible.empty())ListView_EnsureVisible(list,0,FALSE);
    SendMessageW(list,WM_SETREDRAW,TRUE,0);InvalidateRect(list,nullptr,TRUE);
    if(page==Settings)ShowWindow(list,SW_HIDE);
    updating=false;redraw();
}
void Window::selectRows(){
    if(updating||busy||review())return;
    chosen.clear();
    for(int k=ListView_GetNextItem(list,-1,LVNI_SELECTED);k>=0&&k<(int)visible.size();k=ListView_GetNextItem(list,k,LVNI_SELECTED)){
        chosen.insert(visible[k]);
    }
    status.clear();redraw();
}
void Window::tick(int pos){
    if(!review()||pos<0||pos>=(int)visible.size())return;
    int i=visible[pos];if(!items[i].allowed){status=protectedText()+L" · "+reason(items[i].reason);redraw();return;}
    if(!chosen.erase(i))chosen.insert(i);
    ListView_RedrawItems(list,pos,pos);status.clear();redraw();
}
LRESULT Window::onNotify(NMHDR* h){
    if(h->hwndFrom==tabs&&h->code==TCN_SELCHANGE&&!updating){auto i=TabCtrl_GetCurSel(tabs);if(i>=0&&i<=Settings)navigate((Page)i);return 0;}
    if(h->hwndFrom!=list)return 0;
    if(skin.dark&&h->code==NM_CUSTOMDRAW)return drawDarkItem(*(NMLVCUSTOMDRAW*)h);
    if(h->code==LVN_GETDISPINFOW){
        auto& it=((NMLVDISPINFOW*)h)->item;
        if(it.iItem<0||it.iItem>=(int)visible.size())return 0;
        int i=visible[it.iItem];if(i<0||i>=count())return 0;
        if((it.mask&LVIF_TEXT)&&it.pszText&&it.cchTextMax>0)StringCchCopyW(it.pszText,it.cchTextMax,cell(i,it.iSubItem).c_str());
        if((it.mask&LVIF_IMAGE)&&it.iSubItem==0)it.iImage=image(i);
        if((it.mask&LVIF_STATE)&&review()){
            int state=!items[i].allowed?3:chosen.contains(i)?2:1;
            it.stateMask=LVIS_STATEIMAGEMASK;it.state=INDEXTOSTATEIMAGEMASK(state);
        }
        return 0;
    }
    if(updating||busy)return 0;
    if(h->code==LVN_GETINFOTIPW){
        auto& infoTip=*(NMLVGETINFOTIPW*)h;
        if(infoTip.iItem>=0&&infoTip.iItem<(int)visible.size()&&infoTip.pszText&&infoTip.cchTextMax>0)
            StringCchCopyW(infoTip.pszText,infoTip.cchTextMax,searchable(visible[infoTip.iItem]).c_str());
    }else if(h->code==LVN_ITEMCHANGED||h->code==LVN_ODSTATECHANGED){
        if(!review())PostMessageW(w,WM_APP+3,0,0);
    }else if(h->code==LVN_COLUMNCLICK){
        auto col=((NMLISTVIEW*)h)->iSubItem;
        if(col==sort)desc=!desc;else{sort=col;desc=page==Library&&(col==2||col==3);}
        filter(false);
        if(skin.dark)return 0;
        auto hdr=ListView_GetHeader(list);
        for(int i=0;i<Header_GetItemCount(hdr);i++){
            HDITEMW item{};item.mask=HDI_FORMAT;Header_GetItem(hdr,i,&item);
            item.fmt&=~(HDF_SORTUP|HDF_SORTDOWN);
            if(i==sort)item.fmt|=desc?HDF_SORTDOWN:HDF_SORTUP;
            Header_SetItem(hdr,i,&item);
        }
    }else if(h->code==NM_CLICK||h->code==NM_DBLCLK||h->code==NM_RCLICK){
        auto& m=*(NMITEMACTIVATE*)h;
        if(m.iItem<0||m.iItem>=(int)visible.size())return 0;
        int i=visible[m.iItem];
        if(!review())selectRows();
        LVHITTESTINFO hit{};hit.pt=m.ptAction;ListView_HitTest(list,&hit);
        if(h->code==NM_RCLICK){
            if(!review()&&!chosen.contains(i)){
                ListView_SetItemState(list,-1,0,LVIS_SELECTED);
                ListView_SetItemState(list,m.iItem,LVIS_SELECTED,LVIS_SELECTED);selectRows();
            }
            menu(i);
        }else if(review()&&(skin.dark?dp(m.ptAction.x)<40:(hit.flags&LVHT_ONITEMSTATEICON)!=0)){
            if(h->code==NM_CLICK)tick(m.iItem);
        }else if(h->code==NM_DBLCLK)command(page==MonitorPage?View:page==Reports?OpenLog:Details,i);
    }else if(h->code==NM_CUSTOMDRAW){
        auto* draw=(NMLVCUSTOMDRAW*)h;
        if(draw->nmcd.dwDrawStage==CDDS_PREPAINT)return CDRF_NOTIFYITEMDRAW;
        if(draw->nmcd.dwDrawStage==CDDS_ITEMPREPAINT&&draw->nmcd.dwItemSpec<visible.size()){
            int id=visible[draw->nmcd.dwItemSpec];
            if(id<count()&&((page==Preview&&!items[id].allowed)||(page==Library&&apps[id].protectedItem)))
                draw->clrText=GetSysColor(COLOR_GRAYTEXT);
        }
        return CDRF_DODEFAULT;
    }
    return 0;
}

void Window::menu(int i){
    HMENU h=CreatePopupMenu();
    auto item=[&](int cmd,bool enabled=true){AppendMenuW(h,MF_STRING|(enabled?0:MF_GRAYED),cmd,label(cmd).c_str());};
    if(page==Library&&i>=0){
        bool safe=std::all_of(chosen.begin(),chosen.end(),[this](int j){return !apps[j].protectedItem&&apps[j].group!=Group::System;});
        item(Smart,safe);item(Force,safe);item(ShowComponents,safe);item(Forget,safe&&std::all_of(chosen.begin(),chosen.end(),[this](int j){return !apps[j].regKey.empty();}));
        AppendMenuW(h,MF_SEPARATOR,0,nullptr);item(AppendTrace,safe&&chosen.size()==1&&apps[i].group==Group::Apps&&!apps[i].folder.empty());
        item(OpenFolder,!apps[i].folder.empty());item(Registry,!apps[i].regKey.empty());item(Details);item(Copy);
    }else if(page==StartupPage&&i>=0){item(Enable);item(Disable);item(Remove);item(Details);item(StartupSystem);}
    else{
        if(review())item(Unmark);
        if(page==Preview&&mode!=Smart&&mode!=Forget&&mode!=Rollback){
            auto s=T("Дозволити видалення зайнятих файлів після перезапуску","Allow locked file removal on reboot","Разрешить удаление занятых файлов после перезапуска");
            AppendMenuW(h,MF_STRING|(permitReboot?MF_CHECKED:0),Restart,s.c_str());
        }
        if(i>=0){item(Details);item(Copy);}
    }
    POINT p;GetCursorPos(&p);int cmd=TrackPopupMenu(h,TPM_RETURNCMD|TPM_RIGHTBUTTON,p.x,p.y,0,w,nullptr);DestroyMenu(h);
    if(cmd)command(cmd,i);
}
fs::path Window::browse(bool output,bool exeOnly){
    Str buf(32768,0);if(output)StringCchCopyW(buf.data(),buf.size(),L"uninstall-tool.xml");
    OPENFILENAMEW d{};d.lStructSize=sizeof(d);d.hwndOwner=w;d.lpstrFile=buf.data();d.nMaxFile=(DWORD)buf.size();
    d.lpstrFilter=output?L"XML\0*.xml\0\0":(exeOnly?L"EXE\0*.exe\0\0":L"EXE / MSI\0*.exe;*.msi\0\0");
    d.lpstrDefExt=output?L"xml":L"exe";d.Flags=OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR|(output?OFN_OVERWRITEPROMPT:OFN_FILEMUSTEXIST);
    if(output?GetSaveFileNameW(&d):GetOpenFileNameW(&d))return fs::path(buf.c_str());return {};
}
void Window::openPath(const fs::path& path){
    if(path.empty()||!fs::exists(path))return notify(T("Шлях недоступний","Path unavailable","Путь недоступен"),true);
    if(fs::is_directory(path)){
        if((INT_PTR)ShellExecuteW(w,L"open",path.c_str(),nullptr,nullptr,SW_SHOWNORMAL)<=32)notify(path.wstring(),true);
    }else if(lower(path.extension().wstring())==L".txt"){
        wchar_t sys[MAX_PATH]{};GetSystemDirectoryW(sys,MAX_PATH);auto exe=fs::path(sys)/L"notepad.exe";
        if((INT_PTR)ShellExecuteW(w,L"open",exe.c_str(),(L"\""+path.wstring()+L"\"").c_str(),nullptr,SW_SHOWNORMAL)<=32)notify(path.wstring(),true);
    }
}
void Window::toggleAuto(){
    autoOn=!autoOn;monitor->automatic(autoOn);tray(autoOn);savePrefs();redraw();
}
void Window::onTimer(){
    if(busy||test||!monitor)return;
    if(page==Settings){
        auto state=backgroundState();
        if(state!=skin.serviceState){skin.serviceState=state;syncPrefs();redraw();}
        return;
    }
    if(archived||(page!=MonitorPage&&page!=Changes))return;
    auto ss=monitor->sessions();
    service::appendHistory(ss);
    Str selected=page==MonitorPage&&one()>=0?traces[one()].id:sessionId;
    if(ss.size()==traces.size()&&std::equal(ss.begin(),ss.end(),traces.begin(),[](auto& a,auto& b){
        return a.id==b.id&&a.running==b.running&&!a.running&&a.dropped==b.dropped&&a.changes.size()==b.changes.size();
    }))return;
    traces=std::move(ss);
    if(page==MonitorPage){
        chosen.clear();
        for(int i=0;i<(int)traces.size();i++)if(traces[i].id==selected)chosen.insert(i);
    }else for(auto& s:traces)if(s.id==sessionId)changes=s.changes;
    filter(false);
}
void Window::trayMenu(){
    auto h=CreatePopupMenu();AppendMenuW(h,MF_STRING,ShowWindowCmd,L"uninstall-tool");
    AppendMenuW(h,MF_STRING|(busy?MF_GRAYED:0),Watch,label(Watch).c_str());
    AppendMenuW(h,MF_STRING,Quit,T("Вийти","Exit","Выход").c_str());
    POINT pt{};GetCursorPos(&pt);SetForegroundWindow(w);
    int cmd=TrackPopupMenu(h,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,w,nullptr);DestroyMenu(h);
    if(cmd)command(cmd);PostMessageW(w,WM_NULL,0,0);
}



void Window::showPreview(int how,std::vector<Item> v){
    mode=how;permitReboot=false;items=std::move(v);
    owners.clear();for(auto& a:targets)owners[a.id]=a.name;
    std::stable_sort(items.begin(),items.end(),[](const auto& a,const auto& b){
        if(sensitive(a)!=sensitive(b))return sensitive(a);
        if(a.owner!=b.owner)return a.owner<b.owner;
        if(a.allowed!=b.allowed)return a.allowed;
        return a.confidence>b.confidence;
    });
    navigate(Preview,false);
}
void Window::startReview(int how){
    if(page!=Library||chosen.empty())return;
    targets=selectedApps();
    for(auto& a:targets){
        if(a.protectedItem||a.group==Group::System)return notify(a.name+L" · "+protectedText(),true);
        if(how==Smart&&a.group!=Group::Store&&a.command.empty())return notify(a.name+T("\nНемає деінсталятора. Доступне примусове очищення.","\nNo uninstaller. Review force removal instead.","\nНет деинсталлятора. Доступна принудительная очистка."),true);
    }
    start(busyText(),[this,how]()->Callback{
        auto v=how==ShowComponents?registeredComponents(targets,apps):
            scan(targets,apps,linked(monitor->sessions(),targets),how==Forget);
        return [this,how,v=std::move(v)]()mutable{showPreview(how,std::move(v));};
    });
}
void Window::reviewSession(int i){
    if(i<0||i>=(int)traces.size())return;
    auto& s=traces[i];sessionId=s.id;changes=s.changes;
    caption=s.name+L"  ·  "+captureSummary(s)+(!s.running&&(!s.trusted||!s.finishedAt)?T("  ·  Лише перегляд","  ·  View only","  ·  Только просмотр"):
        s.partial?T("  ·  Частковий журнал","  ·  Partial log","  ·  Частичный журнал"):L"");
    navigate(Changes,false);
}
void Window::doQueue(){
    if(page!=Preview||mode!=Smart||targets.empty())return;
    std::vector<Str> names,running;
    for(auto& a:targets){
        if(names.size()<12)names.push_back(a.name);
        for(auto& pr:activeProcesses(a))if(running.size()<10)running.push_back(pr.name);
    }
    if(names.size()<targets.size())names.push_back(L"… +"+number(targets.size()-names.size()));
    Str message=T("Запустити штатне видалення?","Start the registered uninstallers?","Запустить штатное удаление?")+L"\n\n"+join(names)+L"\n\n"+
        T("Дії деінсталяторів можуть бути незворотними. Очищення залишків підтверджується окремо.","Uninstaller changes may be permanent. Leftover cleanup needs separate confirmation.","Действия деинсталляторов могут быть необратимыми. Очистка остатков подтверждается отдельно.");
    if(!ask(message))return;
    bool close=!running.empty()&&ask(T("Запросити закриття цих програм? Збережи роботу перед закриттям.","Request these programs to close? Save your work first.","Попросить эти программы закрыться? Сначала сохрани изменения.")+L"\n\n"+join(running));
    stopping=false;queue=true;
    start(T("Видалення програм…","Uninstalling applications…","Удаление программ…"),[this,close]()->Callback{
        std::vector<App> success;std::vector<Str> log{label(Smart)+L" · "+number(targets.size())};
        RestoreBoundary point;
        if(auto error=point.begin(autoPoint,L"uninstall-tool - "+targets.front().name,log))
            return [this,error]{notify(pointError(error),true);};
        auto progress=data/L"queue.txt";fs::create_directories(data);
        auto checkpoint=[&](size_t first){
            if(first==targets.size()){std::error_code ec;fs::remove(progress,ec);return;}
            Str text;for(size_t k=first;k<targets.size();++k)text+=targets[k].id+L"\n";
            auto tmp=data/L"queue.new";
            if(!save(tmp,text)||!MoveFileExW(tmp.c_str(),progress.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))throw std::runtime_error("Could not persist queue");
        };
        bool paused=false;
        for(size_t k=0;k<targets.size();++k){
            checkpoint(k);if(stopping.load()){paused=true;break;}
            auto& a=targets[k];
            if(close)log.push_back(a.name+L" · "+details(closeApps(a)));
            auto r=uninstall(a);
            log.push_back((r.reboot?L"RESTART  ":r.ok?L"OK  ":r.cancelled?L"CANCEL  ":L"ERROR  ")+a.name+L"   "+details(r));
            if(r.ok&&!r.reboot)success.push_back(a);
            if(!r.ok||r.cancelled||r.reboot){paused=true;break;}
            checkpoint(k+1);
        }
        auto pointStatus=point.finish();
        if(pointStatus)log.push_back(L"System Restore end failed: "+number(pointStatus));
        auto saved=report(log);
        std::vector<Item> v;
        if(!success.empty())v=scan(success,apps,linked(monitor->sessions(),success));
        return [this,success=std::move(success),paused,log=std::move(log),saved,v=std::move(v),pointStatus]()mutable{
            latest=saved;
            if(pointStatus)notify(log.back(),true);
            if(paused)notify(T("Чергу призупинено. Перед продовженням перевір стан програм.","Queue paused. Check application status before resuming.","Очередь приостановлена. Перед продолжением проверь состояние программ.")+L"\n\n"+join(log).substr(0,1400),true);
            if(success.empty())navigate(Library);
            else{targets=std::move(success);showPreview(Apply,std::move(v));status=T("Видалено  ","Uninstalled  ","Удалено  ")+number(targets.size());}
        };
    });
}
void Window::result(Result r,std::vector<Str> log){
    log.insert(log.begin(),details(r));latest=report(log);notify(details(r),!r.ok);
}
void Window::doClean(){
    if(page!=Preview||mode==Smart||chosen.empty())return;
    std::vector<Item> picked;uint64_t bytes=0;std::vector<Str> sample;
    for(auto i:chosen)if(items[i].allowed){picked.push_back(items[i]);bytes+=items[i].bytes;if(sample.size()<5)sample.push_back(targetName(items[i].target));}
    if(picked.empty())return;
    Str msg=T("Видалити вибрані об’єкти?","Delete selected items?","Удалить выбранные объекты?")+L"\n\n"+number(picked.size())+L"   ·   "+displayBytes(bytes)+L"\n"+join(sample)+L"\n\n";
    if(mode==Rollback){
        size_t restored=std::count_if(picked.begin(),picked.end(),[](auto& i){return restoring(i.target.kind);});
        msg=T("Застосувати відкат?","Apply rollback?","Выполнить откат?")+L"\n\n"+label(Restore)+L": "+number(restored)+L"\n"+label(Smart)+L": "+number(picked.size()-restored)+
            T("\nВідновляться лише об’єкти з доступною копією. Перед видаленням нових файлів буде створено копію.","\nOnly recorded backups can be restored. Created files are backed up before removal.","\nВосстановятся только объекты с копиями. Новые файлы будут скопированы перед удалением.");
    }
    else if(mode==Forget)msg+=T("Програма залишиться на диску.","Program files will be kept.","Программа останется на диске.");
    else msg+=T("Видалення файлів незворотне. Буде створено копії записів реєстру.","File deletion is permanent. Registry entries will be backed up.","Файлы удаляются безвозвратно. Будут созданы копии записей реестра.");
    if(permitReboot)msg+=T("\nЗайняті файли можуть бути видалені після перезапуску.","\nLocked files may be deleted on reboot.","\nЗанятые файлы могут быть удалены после перезагрузки.");
    for(auto& i:picked)if(sensitive(i)){
        msg+=T("\n\nСистемні компоненти: ","\n\nSystem components: ","\n\nСистемные компоненты: ")+L"\n";
        for(auto& s:picked)if(sensitive(s))msg+=typeLabel(s.target)+L"   "+s.target.path+L"\n";
        msg+=T("Для повернення служби чи драйвера потрібен інсталятор виробника.","Reinstall services and drivers with the vendor installer.","Для возврата службы или драйвера нужен установщик производителя.");
        break;
    }
    if(!ask(msg))return;
    start(T("Очищення…","Cleaning up…","Очистка…"),[this,v=std::move(picked)]()->Callback{
        std::vector<Str> lines;RestoreBoundary point;
        if(auto error=point.begin(autoPoint,L"uninstall-tool - "+label(mode==Rollback?Rollback:Apply),lines))
            return [this,error]{notify(pointError(error),true);};
        auto r=applyReview(*monitor,mode==Rollback?sessionId:Str{},v,data,permitReboot,lines);
        if(auto error=point.finish()){r.ok=false;r.message+=L"\nSystem Restore end failed: "+number(error);}
        return [this,r,lines=std::move(lines)]{result(r,lines);navigate(mode==Rollback?MonitorPage:Library);};
    });
}
void Window::command(int c,int id){
    if(c==ShowWindowCmd){ShowWindow(w,IsIconic(w)?SW_RESTORE:SW_SHOW);SetForegroundWindow(w);return;}
    if(c==StopQueue){stopping=true;redraw();return;}
    if(busy)return;
    if(c>=LanguageFirst&&c<=LanguageFirst+3){
        langPref=c-LanguageFirst-1;applyLang();savePrefs();layout();repopulate(true);return;
    }
    if(c==Quit){closing=true;SendMessageW(w,WM_CLOSE,0,0);return;}
    if(id<0)id=one();
    switch(c){
    case LookClassic:case LookDark:setAppearance(c==LookDark);break;
    case ShowSettings:jump(Settings);break;
    case ServiceDetails:serviceDetails();break;
    case Refresh:if(page!=Changes&&page!=Preview)refresh();break;
    case About:notify(Str(L"uninstall-tool 1.3.0  ·  Windows x64\n\n")+T("Ctrl+F — пошук\nCtrl+A — вибрати всі рядки\nCtrl+S — експорт XML\nF5 — оновити\nEsc — назад\n\nЖурнал встановлення може бути неповним.","Ctrl+F   Search\nCtrl+A   Select rows\nCtrl+S   Export XML\nF5   Refresh\nEsc   Back\n\nInstallation logs may be incomplete.","Ctrl+F — поиск\nCtrl+A — выбрать все строки\nCtrl+S — экспорт XML\nF5 — обновить\nEsc — назад\n\nЖурнал установки может быть неполным."));break;
    case AutoPoint:autoPoint=!autoPoint;savePrefs();redraw();break;
    case Checkpoint:case Recovery:{
        if(test)return;
        wchar_t sys[MAX_PATH]{};if(!GetSystemDirectoryW(sys,MAX_PATH))return;
        auto exe=fs::path(sys)/(c==Checkpoint?L"SystemPropertiesProtection.exe":L"rstrui.exe");
        if((INT_PTR)ShellExecuteW(w,L"open",exe.c_str(),nullptr,nullptr,SW_SHOWNORMAL)<=32)
            notify(T("Відновлення Windows недоступне.","Windows System Restore is unavailable.","Восстановление Windows недоступно."),true);
        return;
    }
    case MarkAll:case Unmark:{
        if(!review())return;
        chosen.clear();
        if(c==MarkAll)for(int i:visible)if(items[i].allowed&&!sensitive(items[i])&&items[i].confidence>=85)chosen.insert(i);
        status.clear();redraw();InvalidateRect(list,nullptr,TRUE);break;
    }
    case Back:
        if(page==Changes&&archived)navigate(MonitorPage,false);
        else if(page==Changes||page==Preview)navigate(page==Changes||mode==Rollback?MonitorPage:Library);
        break;
    case More:menu(id);break;
    case Restart:permitReboot=!permitReboot;redraw();break;
    case Data:fs::create_directories(data);openPath(data);break;
    case Export:{
        if(page!=Preview&&page!=Changes&&page!=Library)return;
        auto path=browse(true);if(path.empty())return;
        Str content;
        if(page==Library){std::vector<App> v;for(int i:visible)v.push_back(apps[i]);content=appXml(v);}
        else if(page==Preview)content=itemsXml(items);
        else{content=L"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<changes>\n";
            for(auto& t:changes)content+=L"<change type=\""+kindName(t.kind)+L"\" created=\""+(t.created?L"1":L"0")+L"\" path=\""+xml(targetName(t))+L"\"/>\n";
            content+=L"</changes>\n";}
        if(!save(path,content))notify(T("Не вдалося зберегти","Save failed","Не удалось сохранить"),true);
        else{status=path.filename().wstring();redraw();}
        break;
    }
    case OpenFolder:if(id>=0&&page==Library)openPath(apps[id].folder);break;
    case Registry:if(id>=0&&page==Library){clipboard(w,apps[id].regKey);notify(T("Шлях скопійовано","Registry path copied","Путь скопирован")+L"\n\n"+apps[id].regKey);}break;
    case Details:case Copy:{
        if(id<0||id>=count())return;
        Str msg;
        if(page==Library){auto& a=apps[id];msg=join({a.name,a.publisher,a.version+L"   ·   "+displayBytes(a.bytes)+L"   ·   "+a.date,L" ",a.folder,a.regKey,a.package,a.command,L" ",a.id});}
        else if(page==Preview){auto& a=items[id];msg=targetName(a.target)+L"\n\n"+reason(a.reason)+L"  ·  "+number(a.confidence)+L"%   ·   "+displayBytes(a.bytes)+L"\n"+a.owner;}
        else if(page==Changes)msg=targetName(changes[id]);
        else if(page==StartupPage){auto& a=startup[id];msg=join({a.name,a.publisher,a.command,a.source,a.id});}
        else if(page==MonitorPage)msg=traces[id].name+L"\n"+captureSummary(traces[id])+L"\n"+traces[id].exe;
        else msg=searchable(id);
        if(c==Copy)clipboard(w,msg);else notify(msg);break;
    }
    case Resume:{
        std::ifstream f(data/L"queue.txt",std::ios::binary);
        std::string raw;std::set<Str> ids;
        while(std::getline(f,raw))ids.insert(wide(raw));
        if(page!=Library)return;group=0;SendMessageW(combo,CB_SETCURSEL,0,0);SetWindowTextW(edit,L"");query.clear();filter();
        for(int i:visible)if(ids.contains(apps[i].id))chosen.insert(i);
        if(!chosen.empty())startReview(Smart);
        else if(ask(T("Записи черги відсутні у списку. Очистити чергу?","Queued entries no longer appear in the list. Clear queue?","Записи очереди отсутствуют в списке. Очистить очередь?"))){fs::remove(data/L"queue.txt");redraw();}
        break;
    }
    case Smart:case Force:case Forget:case ShowComponents:startReview(c);break;
    case Confirm:doQueue();break;
    case Apply:doClean();break;
    case Automatic:toggleAuto();break;
    case Add:{auto exe=browse(false,true);if(!exe.empty()&&ask(label(Add)+L" · "+pageName(StartupPage)+L"\n\n"+exe.wstring())){result(addStartup(exe.wstring()));refresh();}break;}
    case Enable:case Disable:case Remove:{
        if(page!=StartupPage||chosen.empty())return;
        std::vector<Str> names,lines;
        for(int i:chosen)names.push_back(startup[i].name);
        if(!ask(label(c)+L" · "+pageName(StartupPage)+L"\n\n"+join(names)))return;
        bool ok=true;
        for(int i:chosen){
            auto& a=startup[i];if(c!=Remove&&a.enabled==(c==Enable))continue;
            auto r=c==Remove?removeStartup(a):setStartup(a,c==Enable);
            lines.push_back(a.name+L"  "+details(r));if(!r.ok)ok=false;
        }
        if(!lines.empty())result({ok,label(c)+L" · "+number(lines.size())+(!ok?L"\n"+join(lines).substr(0,720):L"")},lines);
        refresh();break;
    }
    case StartupSystem:ShellExecuteW(w,L"open",L"ms-settings:startupapps",nullptr,nullptr,SW_SHOWNORMAL);break;
    case AppendTrace:{
        if(page!=Library||id<0||id>=count()||chosen.size()!=1)return;
        auto file=browse(false);if(file.empty())return;
        if(!ask(label(AppendTrace)+L"\n\n"+apps[id].name+L"\n"+file.wstring()))return;
        runTracked(file.wstring(),&apps[id]);break;
    }
    case Watch:{
        command(ShowWindowCmd);auto file=browse(false);if(file.empty())return;
        launchSetup(file.wstring());break;
    }
    case Archive:if(page==Reports)readArchive();break;
    case LiveSessions:navigate(MonitorPage);break;
    case View:if(page==MonitorPage)reviewSession(id);break;
    case Stop:{
        if(id<0||page!=MonitorPage)return;auto r=monitor->stop(traces[id].id);if(!r.ok)notify(details(r),true);refresh();break;
    }
    case Rollback:{
        if(page!=Changes||archived||std::none_of(traces.begin(),traces.end(),[&](const Session& s){
            return s.id==sessionId&&s.trusted&&!s.running&&s.finishedAt;
        }))return;
        targets.clear();
        start(busyText(),[this]()->Callback{
            auto current=inventory(false);
            auto v=rollbackReview(*monitor,sessionId,current);
            return [this,v=std::move(v)]()mutable{
                if(v.empty()){notify(T("Немає доступних змін для відкату.","No recorded changes are available for rollback.","Нет доступных изменений для отката."));return;}
                showPreview(Rollback,std::move(v));
            };
        });break;
    }
    case Restore:{
        if(id<0||page!=Copies||!ask(label(Restore)+L"?\n\n"+copies[id].description))return;
        std::vector<Str> lines;auto r=restore(copies[id].id,data,lines);result(r,lines);refresh();break;
    }
    case OpenLog:if(page==Reports&&id>=0)openPath(history[id].file);else if(!latest.empty())openPath(latest);break;
    }
}




void Window::launchSetup(const Str& file){
    if(!ask(label(Watch)+L"?\n\n"+file))return;
    runTracked(file);
}
void Window::runTracked(const Str& file,const App* existing){
    App selected=existing?*existing:App{};
    start(T("Підготовка знімка…","Preparing snapshot…","Подготовка снимка…"),
        [this,file,bound=existing!=nullptr,selected=std::move(selected)]()->Callback{
            auto r=bound?monitor->launch(file,selected):monitor->launch(file);
            return [this,r]{
                if(!r.ok||r.code==ERROR_NOT_READY)notify(details(r),true);
                if(r.ok)navigate(MonitorPage);else redraw();
            };
        });
}


LRESULT CALLBACK proc(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    Window* a=(Window*)GetWindowLongPtrW(w,GWLP_USERDATA);
    if(msg==WM_NCCREATE){
        a=(Window*)((CREATESTRUCTW*)lp)->lpCreateParams;a->w=w;
        SetWindowLongPtrW(w,GWLP_USERDATA,(LONG_PTR)a);
    }

    if(!a||!a->ready)return DefWindowProcW(w,msg,wp,lp);
    try{
        LRESULT value{};if(a->darkMessage(msg,wp,lp,value))return value;
        switch(msg){
        case WM_SETTINGCHANGE:
            if(a->skin.dark&&highContrast())a->setAppearance(false,false);
            break;
        case WM_GETMINMAXINFO:{
            auto info=(MINMAXINFO*)lp;info->ptMinTrackSize={a->px(a->skin.dark?730:610),a->px(a->skin.dark?500:350)};return 0;
        }
        case WM_DPICHANGED:{
            a->dpi=HIWORD(wp)/96.f;a->setFonts();
            auto p=(RECT*)lp;SetWindowPos(w,nullptr,p->left,p->top,p->right-p->left,p->bottom-p->top,SWP_NOZORDER|SWP_NOACTIVATE);
            a->layout();a->repopulate(true);return 0;
        }
        case WM_SIZE:if(wp!=SIZE_MINIMIZED){if(a->skin.dark&&!a->moving)a->windowRegion();a->layout();}return 0;
        case WM_NOTIFY:return a->onNotify((NMHDR*)lp);
        case WM_COMMAND:{
            int id=LOWORD(wp);
            if(a->updating)return 0;
            if(id>=NativePref&&id<NativePref+(int)a->skin.prefs.size()&&lp){
                int i=id-NativePref;
                if(HIWORD(wp)==CBN_SELCHANGE&&i==1)a->command(SendMessageW((HWND)lp,CB_GETCURSEL,0,0)==1?LookDark:LookClassic);
                if(HIWORD(wp)==CBN_SELCHANGE&&i==3)a->command(LanguageFirst+(int)SendMessageW((HWND)lp,CB_GETCURSEL,0,0));
                if(HIWORD(wp)==BN_CLICKED&&i>=4&&i<=8){constexpr int cmds[]={Automatic,ServiceDetails,AutoPoint,Data,Recovery};a->command(cmds[i-4]);}
                return 0;
            }
            if((HWND)lp==a->edit){
                if(HIWORD(wp)==EN_CHANGE&&!a->busy){
                    wchar_t text[257]{};GetWindowTextW(a->edit,text,257);
                    a->query=lower(text);a->status.clear();a->filter();
                }
            }else if((HWND)lp==a->combo){
                if(HIWORD(wp)==CBN_SELCHANGE&&!a->busy){a->group=(int)SendMessageW(a->combo,CB_GETCURSEL,0,0);a->status.clear();a->filter();}
            }else if(id>=FirstButton&&id<FirstButton+(int)a->buttons.size()){
                if(HIWORD(wp)==BN_CLICKED){a->selectRows();a->command(a->actions[id-FirstButton]);}
            }else if(!lp)a->command(id);
            return 0;
        }
        case WM_FINISHED:a->finish();return 0;
        case WM_APP+3:a->selectRows();return 0;
        case WM_TIMER:a->onTimer();return 0;
        case WM_ICONMSG:if(lp==WM_LBUTTONUP)a->command(ShowWindowCmd);else if(lp==WM_RBUTTONUP)a->trayMenu();return 0;
        case WM_CLOSE:
            if(a->busy){MessageBeep(MB_ICONINFORMATION);return 0;}
            if(!a->closing&&a->autoOn&&a->inTray){ShowWindow(w,SW_HIDE);return 0;}
            for(auto& s:a->monitor->sessions())if(s.running){
                if(!a->ask(T("Зупинити запис і вийти?","Stop tracking and exit?","Остановить запись и выйти?")))return 0;
                break;
            }
            for(auto& s:a->monitor->sessions())if(s.running)a->monitor->stop(s.id);
            DestroyWindow(w);return 0;
        case WM_DESTROY:KillTimer(w,1);a->tray(false);a->ready=false;PostQuitMessage(0);return 0;
        }
    }catch(const std::exception& e){a->notify(wide(e.what()),true);return 0;}
    catch(...){a->notify(L"Operation failed.",true);return 0;}
    return DefWindowProcW(w,msg,wp,lp);
}
bool shortcut(Window& a,MSG& m){
    if(m.message!=WM_KEYDOWN||a.busy)return false;
    int k=(int)m.wParam;bool ctrl=GetKeyState(VK_CONTROL)<0;
    if(a.darkKey(m))return true;
    if(ctrl&&k==VK_OEM_COMMA){a.command(ShowSettings);return true;}
    if(a.page==Settings&&k==VK_ESCAPE){if(a.skin.back.empty())a.jump(Library);else a.historyStep(false);return true;}
    if(a.page==Settings&&k!=VK_F1)return false;
    if(k==VK_F1)a.command(About);
    else if(k==VK_F5)a.command(Refresh);
    else if(ctrl&&k=='F'){SetFocus(a.edit);SendMessageW(a.edit,EM_SETSEL,0,-1);}
    else if(ctrl&&k=='S')a.command(Export);
    else if(k==VK_ESCAPE){
        if(!a.query.empty()){SetWindowTextW(a.edit,L"");SetFocus(a.list);}
        else if(a.page==Preview||a.page==Changes)a.command(Back);
        else SetFocus(a.list);
    }else if(m.hwnd==a.edit&&(k==VK_RETURN||k==VK_DOWN)){SetFocus(a.list);if(!a.visible.empty())ListView_SetItemState(a.list,0,LVIS_FOCUSED|LVIS_SELECTED,LVIS_FOCUSED|LVIS_SELECTED);}
    else if(m.hwnd==a.list){
        int j=ListView_GetNextItem(a.list,-1,LVNI_FOCUSED);
        if(ctrl&&k=='A'){
            if(a.review())a.command(MarkAll);
            else if(a.page==Library||a.page==StartupPage){ListView_SetItemState(a.list,-1,LVIS_SELECTED,LVIS_SELECTED);a.selectRows();}
        }else if(j>=0&&j<(int)a.visible.size()){
            int i=a.visible[j];
            if(k==VK_SPACE&&a.review())a.tick(j);
            else if(k==VK_RETURN)a.command(a.page==MonitorPage?View:a.page==Reports?OpenLog:Details,i);
            else if(k==VK_APPS)a.menu(i);
            else if(ctrl&&k=='C')a.command(Copy,i);
            else return false;
        }else return false;
    }else return false;
    return true;
}
HWND createMain(Window& a,HINSTANCE h){
    WNDCLASSEXW c{};c.cbSize=sizeof(c);c.lpfnWndProc=proc;c.lpszClassName=L"uninstall-tool.Native.12";c.hInstance=h;
    c.hbrBackground=GetSysColorBrush(COLOR_BTNFACE);c.hIcon=LoadIconW(h,MAKEINTRESOURCEW(101));c.hCursor=LoadCursorW(nullptr,IDC_ARROW);
    if(!RegisterClassExW(&c)&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS)return nullptr;
    RECT desk{};SystemParametersInfoW(SPI_GETWORKAREA,0,&desk,0);
    float z=scaleFor();
    int width=std::min((int)(780*z),(int)(desk.right-desk.left)-16);
    int height=std::min((int)(510*z),(int)(desk.bottom-desk.top)-16);
    return CreateWindowExW(0,c.lpszClassName,L"uninstall-tool",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
        (desk.left+desk.right-width)/2,(desk.top+desk.bottom-height)/2,width,height,nullptr,nullptr,h,&a);
}
int appMain(HINSTANCE instance,int argc,wchar_t** argv,int show){
    Window a;
    HWND w=createMain(a,instance);if(!w)return 2;
    if(argc==3&&Str(argv[1])==L"--track")a.deferred=argv[2];
    a.init(false);ShowWindow(w,show);UpdateWindow(w);
    MSG m{};
    while(GetMessageW(&m,nullptr,0,0)>0){
        if(shortcut(a,m)||IsDialogMessageW(w,&m))continue;
        TranslateMessage(&m);DispatchMessageW(&m);
    }
    return (int)m.wParam;
}
}
int WINAPI wWinMain(HINSTANCE h,HINSTANCE,PWSTR,int show){
    enableDpi();
    Apartment sta(true);
    INITCOMMONCONTROLSEX ic{sizeof(ic),ICC_STANDARD_CLASSES|ICC_WIN95_CLASSES|ICC_PROGRESS_CLASS};InitCommonControlsEx(&ic);
    ULONG_PTR token{};Gdiplus::GdiplusStartupInput cfg;
    if(Gdiplus::GdiplusStartup(&token,&cfg,nullptr)!=Gdiplus::Ok)return 1;
    int count{};auto args=CommandLineToArgvW(GetCommandLineW(),&count);
    int result=1;
    try{result=appMain(h,count,args,show);}catch(const std::exception& e){MessageBoxW(nullptr,wide(e.what()).c_str(),L"uninstall-tool",MB_ICONERROR);}
    if(args)LocalFree(args);Gdiplus::GdiplusShutdown(token);return result;
}
