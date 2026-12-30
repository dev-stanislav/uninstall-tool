#include "shared.hpp"
#include "service_history.hpp"
#include "trace_history.hpp"
#include <iostream>
using namespace purge;

namespace {
void print(const Str& line) {
    DWORD mode;auto h=GetStdHandle(STD_OUTPUT_HANDLE);
    if(GetConsoleMode(h,&mode)){DWORD n;auto s=line+L"\r\n";WriteConsoleW(h,s.data(),(DWORD)s.size(),&n,nullptr);}
    else {std::cout<<utf8(line)<<'\n';std::cout.flush();}
}
Str flag(bool b){return b?L"true":L"false";}
void emit(const Str& id,const Result& r){
    print(L"{\"id\":"+jsonText(id)+L",\"ok\":"+flag(r.ok)+L",\"code\":"+number(r.code)+L",\"reboot\":"+flag(r.reboot)+L",\"cancelled\":"+flag(r.cancelled)+L",\"message\":"+jsonText(r.message)+L"}");
}
int fail(const Str& why,int code=2){emit(L"error",{false,why,(DWORD)code});return code;}
void show(const App& a){
    print(L"{\"id\":"+jsonText(a.id)+L",\"name\":"+jsonText(a.name)+L",\"version\":"+jsonText(a.version)+L",\"publisher\":"+jsonText(a.publisher)+L",\"date\":"+jsonText(a.date)+L",\"bytes\":"+number(a.bytes)+L",\"folder\":"+jsonText(a.folder)+L",\"group\":"+jsonText(std::array<Str,4>{L"apps",L"system",L"hidden",L"store"}[(int)a.group])+L",\"protected\":"+flag(a.protectedItem)+L"}");
}
Str ref(const Item& i){
    auto& t=i.target;
    return kindName(t.kind)+(t.reg32?L":32:":L":")+t.path+((t.kind==Kind::Value||t.kind==Kind::RestoreValue)?L"|"+t.valueName:L"");
}
void showItem(const Item& i){
    print(L"{\"pick\":"+jsonText(ref(i))+L",\"owner\":"+jsonText(i.owner)+L",\"reason\":"+jsonText(i.reason)+L",\"confidence\":"+number(i.confidence)+L",\"bytes\":"+number(i.bytes)+L",\"allowed\":"+flag(i.allowed)+L"}");
}
int run(int argc,wchar_t** argv) {
    Str cmd=argc>1?lower(argv[1]):L"help";
    if(cmd==L"help"||cmd==L"--help"||cmd==L"/?"){
        print(LR"(uninstall-tool CLI 1.3.0  |  UTF-8 JSON Lines
Usage: uninstall-tool-cli.exe COMMAND [OPTIONS]
  list [--search TEXT] [--classic] [--xml FILE]
  scan ID... [--entries] [--xml FILE]
  uninstall ID... [--yes]           run sequentially, report leftovers
  clean ID... --pick REF [--pick REF ...] [--yes] [--reboot]
  forget ID... [--yes]              registry entries only
  startup | enable ID | disable ID | remove-startup ID | add-startup EXE
  backups | restore BACKUP_ID
  sessions | changes SESSION_ID | trace INSTALLER [--app ID] [--yes]
  history [SESSION_ID] [--search TEXT]   view encrypted SQLite archive
  monitor-status                   check background service and archive availability
  rollback SESSION_ID [--pick REF ...] [--yes]
  components ID...                  preview services, drivers, COM and ProgID
All changes require --yes. Use exact IDs and --pick strings from the preview.
--reboot permits scheduling locked files for removal, never restarts Windows.
Exit 0 success, 1 failed, 2 arguments, 3 missing object, 4 restart needed.
Use the GUI to review shared items and manually stop monitoring.)");return 0;
    }
    std::vector<Str> args;std::set<Str> picks;bool yes=false,classic=false,reboot=false,entries=false;
    Str query,traceApp;fs::path xmlPath;
    for(int i=2;i<argc;i++){
        Str a=argv[i];if(a==L"--yes")yes=true;else if(a==L"--classic")classic=true;
        else if(a==L"--reboot")reboot=true;else if(a==L"--entries")entries=true;
        else if(a==L"--app"&&i+1<argc&&cmd==L"trace"&&traceApp.empty()){
            traceApp=argv[++i];if(traceApp.empty()||traceApp.starts_with(L"--"))return fail(L"Expected exact application ID");
        }
        else if(a==L"--pick"&&i+1<argc)picks.insert(argv[++i]);
        else if(a==L"--search"&&i+1<argc)query=lower(argv[++i]);
        else if(a==L"--xml"&&i+1<argc)xmlPath=argv[++i];
        else if(a.starts_with(L"--"))return fail(L"Invalid option: "+a);
        else args.push_back(a);
    }
    if(!xmlPath.empty()&&(fs::exists(xmlPath)||lower(xmlPath.extension())!=L".xml"))return fail(L"Use a new .xml path");
    if(cmd==L"monitor-status"){
        if(!args.empty())return fail(L"Unexpected monitor-status arguments");
        auto state=service::status();
        std::error_code ec;
        bool exists=fs::is_regular_file(historydb::Database::file(dataDir()/L"Sessions"),ec);
        print(L"{\"serviceState\":"+number(state)+L",\"serviceRunning\":"+flag(state==SERVICE_RUNNING)+
              L",\"engine\":\"windows\",\"archive\":\"sqlite\",\"archiveExists\":"+flag(exists)+L"}");
        return 0;
    }
    auto dir=dataDir();
    auto done=[&](const Str& id,Result r,std::vector<Str> log=std::vector<Str>{}){
        emit(id,r);log.insert(log.begin(),cmd+L": "+id+L"  "+details(r));report(log);
        return r.reboot?4:(r.ok?0:1);
    };
    if(cmd==L"rollback"){
        if(args.size()!=1)return fail(L"One session ID required");
        Monitor monitor(dir);auto sessions=monitor.sessions();
        if(std::none_of(sessions.begin(),sessions.end(),[&](auto& s){return args[0]==s.id&&!s.running;}))
            return fail(L"Completed session not found",3);
        if(std::any_of(sessions.begin(),sessions.end(),[&](auto& s){return args[0]==s.id&&(!s.trusted||!s.finishedAt);}))
            return fail(L"This session is available for viewing only",1);
        auto v=rollbackReview(monitor,args[0],inventory(false));
        std::vector<Item> marked;
        for(auto& i:v){
            showItem(i);
            if(i.allowed&&picks.contains(ref(i)))marked.push_back(i);
        }
        if(!xmlPath.empty()&&!save(xmlPath,itemsXml(v)))return fail(L"Export failed",1);
        if(!yes)return 0;
        if(marked.empty()||marked.size()!=picks.size())return fail(L"Provide exact --pick references from rollback preview");
        std::vector<Str> log;
        auto r=applyReview(monitor,args[0],marked,dir,false,log);return done(args[0],r,log);
    }
    if(cmd==L"startup"||cmd==L"disable"||cmd==L"enable"||cmd==L"remove-startup"||cmd==L"add-startup"){
        if(cmd==L"add-startup"){if(args.size()!=1)return fail(L"One EXE required");if(!yes){emit(args[0],{true,L"Preview only"});return 0;}return done(args[0],addStartup(args[0]));}
        bool list=cmd==L"startup";
        if(!list&&args.size()!=1)return fail(L"One startup ID required");
        for(auto& a:startups()){
            if(!list&&a.id!=args[0])continue;
            print(L"{\"id\":"+jsonText(a.id)+L",\"name\":"+jsonText(a.name)+L",\"source\":"+jsonText(a.source)+L",\"command\":"+jsonText(a.command)+L",\"enabled\":"+flag(a.enabled)+L",\"valid\":"+flag(a.valid)+L",\"manageable\":"+flag(a.manageable)+L"}");
            if(!list)return yes?done(a.id,cmd==L"remove-startup"?removeStartup(a):setStartup(a,cmd==L"enable")):0;
        }
        return list?0:fail(L"Unknown entry",3);
    }
    if(cmd==L"backups"||cmd==L"restore"){
        bool list=cmd==L"backups";if(!list&&args.size()!=1)return fail(L"One backup ID required");
        for(auto& b:backups(dir)){
            if(!list&&b.id!=args[0])continue;
            print(L"{\"id\":"+jsonText(b.id)+L",\"date\":"+jsonText(b.date)+L",\"description\":"+jsonText(b.description)+L"}");
            if(!list){if(!yes)return 0;std::vector<Str> log;auto r=restore(b.id,dir,log);return done(b.id,r,log);}
        }
        return list?0:fail(L"Unknown backup",3);
    }
    if(cmd==L"sessions"||cmd==L"changes"||cmd==L"trace"||cmd==L"history"){
        Monitor monitor(dir);
        if(cmd==L"trace"){
            if(args.size()!=1)return fail(L"One installer required");
            App existing;
            if(!traceApp.empty()){
                auto apps=inventory(false);
                auto it=std::find_if(apps.begin(),apps.end(),[&](auto& a){return a.id==traceApp;});
                if(it==apps.end())return fail(L"Unknown application",3);
                if(it->protectedItem||it->group!=Group::Apps||it->folder.empty())return fail(L"Application requires a dedicated folder");
                existing=*it;
            }
            if(!yes){emit(args[0],{true,L"Preview only"});return 0;}
            auto r=traceApp.empty()?monitor.launch(args[0]):monitor.launch(args[0],existing);
            emit(args[0],r);if(!r.ok)return 1;
            for(;;){Sleep(800);auto ss=monitor.sessions();if(std::none_of(ss.begin(),ss.end(),[](auto& t){return t.running;}))break;}
        }
        if(cmd==L"changes"&&args.size()!=1)return fail(L"One session ID required");
        if(cmd==L"history"&&args.size()>1)return fail(L"At most one archived session ID expected");
        bool ready=true;
        auto rows=cmd==L"history"?Monitor::archive(dir,ready):monitor.sessions();
        if(!ready)return fail(L"Cannot read or verify the local SQLite archive",1);
        if(cmd==L"sessions"||cmd==L"changes")service::appendHistory(rows,true);
        bool single=cmd==L"changes"||(cmd==L"history"&&!args.empty());
        for(auto& s:rows){
            if(!query.empty()&&lower(s.name+L" "+s.exe).find(query)==Str::npos)continue;
            if(single){
                if(s.id!=args[0])continue;
                for(auto& t:s.changes)print(L"{\"kind\":"+jsonText(kindName(t.kind))+L",\"path\":"+jsonText(targetName(t))+L",\"created\":"+flag(t.created)+L"}");
                return 0;
            }
            print(L"{\"id\":"+jsonText(s.id)+L",\"name\":"+jsonText(s.name)+L",\"date\":"+jsonText(s.date)+L",\"partial\":"+flag(s.partial)+L",\"source\":"+jsonText(s.source)+L",\"dropped\":"+number(s.dropped)+L",\"skipped\":"+number(s.skipped)+L",\"reviewable\":"+flag(s.trusted&&s.finishedAt&&!s.running)+L",\"changes\":"+number(s.changes.size())+L"}");
        }
        return single?fail(L"Unknown session",3):0;
    }
    if(cmd!=L"list"&&cmd!=L"scan"&&cmd!=L"clean"&&cmd!=L"uninstall"&&cmd!=L"forget"&&cmd!=L"components")return fail(L"Unknown command. Run --help");
    auto all=inventory(!classic);std::vector<App> selected;
    if(cmd==L"list"){
        for(auto& a:all)if(query.empty()||lower(a.name+L" "+a.publisher).find(query)!=Str::npos){show(a);selected.push_back(a);}
        if(!xmlPath.empty()&&!save(xmlPath,appXml(selected)))return fail(L"Export failed",1);
        return 0;
    }
    if(args.empty())return fail(L"Exact application IDs required");
    std::set<Str> seen;
    for(auto& id:args){
        if(!seen.insert(id).second)continue;
        auto it=std::find_if(all.begin(),all.end(),[&](auto& a){return a.id==id;});
        if(it==all.end())return fail(L"Unknown ID: "+id,3);
        selected.push_back(*it);
    }
    if(entries&&cmd!=L"scan")return fail(L"--entries is for scan");
    if(cmd==L"components"){
        auto findings=registeredComponents(selected,all);
        for(auto& i:findings)showItem(i);
        if(!xmlPath.empty()&&!save(xmlPath,itemsXml(findings)))return fail(L"Export failed",1);
        return 0;
    }
    int rc=0;
    if(cmd==L"uninstall"){
        for(auto& a:selected)show(a);
        if(yes){
            std::vector<App> removed;std::vector<Str> log;
            for(auto& a:selected){
                auto r=uninstall(a);emit(a.id,r);log.push_back(a.name+L": "+details(r));
                if(r.ok&&!r.reboot)removed.push_back(a);
                if(!r.ok||r.cancelled||r.reboot){rc=r.reboot?4:1;break;}
            }
            report(log);selected=removed;if(removed.empty())return rc;
        }
    }
    Monitor m(dir);auto items=scan(selected,all,linked(m.sessions(),selected),entries||cmd==L"forget");
    if(!xmlPath.empty()&&!save(xmlPath,itemsXml(items)))return fail(L"Export failed",1);
    std::vector<Item> chosen;
    for(auto& i:items){
        if(cmd==L"clean"&&!picks.empty()&&!picks.contains(ref(i)))continue;
        showItem(i);if(i.allowed)chosen.push_back(i);
    }
    if(yes&&(cmd==L"clean"||cmd==L"forget")){
        if(chosen.empty()||(cmd==L"clean"&&(picks.empty()||picks.size()!=chosen.size())))return fail(L"Select exact allowed --pick values from scan");
        std::vector<Str> log;auto r=clean(chosen,dir,reboot,log);return done(join(args,L", "),r,log);
    }
    return rc;
}
}
int wmain(int argc,wchar_t** argv){
    Apartment com;try{return run(argc,argv);}catch(const std::exception& e){return fail(wide(e.what()),1);}catch(...){return fail(L"Unexpected error",1);}
}
