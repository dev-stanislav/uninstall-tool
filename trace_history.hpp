#pragma once
#include "uninstall-tool.hpp"
#include <winsqlite/winsqlite3.h>
#pragma comment(lib,"winsqlite3.lib")

// This archive is for browsing only. Restore decisions always require the
// original .trace and rollback manifest, even if the database still has a row.
namespace purge::historydb {
class Database {
    sqlite3* db=nullptr;
    struct Statement {
        sqlite3_stmt* q=nullptr;
        ~Statement(){if(q)sqlite3_finalize(q);}
    };
    bool exec(const char* sql) const {
        return sqlite3_exec(db,sql,nullptr,nullptr,nullptr)==SQLITE_OK;
    }
    static bool safe(const fs::path& path){
        WIN32_FILE_ATTRIBUTE_DATA data{};
        if(!GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&data))
            return GetLastError()==ERROR_FILE_NOT_FOUND;
        if(data.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))return false;
        HANDLE handle=CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                                nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(handle==INVALID_HANDLE_VALUE)return false;
        BY_HANDLE_FILE_INFORMATION info{};
        bool ok=GetFileInformationByHandle(handle,&info)&&info.nNumberOfLinks==1&&!(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT);
        CloseHandle(handle);
        return ok;
    }
public:
    Database()=default;
    Database(const Database&)=delete;
    Database& operator=(const Database&)=delete;
    ~Database(){if(db)sqlite3_close(db);}
    static fs::path file(const fs::path& dir){return dir/L"history.sqlite3";}
    bool open(const fs::path& dir,bool write){
        if(db || !dir.is_absolute()) return false;
        for(auto at=dir;at!=at.root_path();at=at.parent_path())
            if(GetFileAttributesW(at.c_str())&FILE_ATTRIBUTE_REPARSE_POINT)return false;
        auto target=file(dir);
        for(auto suffix:{L"",L"-journal",L"-wal",L"-shm"})
            if(!safe(target.native()+suffix))return false;
        const auto utf=target.u8string();
        int flags=write?SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE:SQLITE_OPEN_READONLY;
        if(sqlite3_open_v2(reinterpret_cast<const char*>(utf.c_str()),&db,flags,nullptr)!=SQLITE_OK)return false;
        sqlite3_busy_timeout(db,750);
        sqlite3_limit(db,SQLITE_LIMIT_LENGTH,34*1024*1024);
        sqlite3_limit(db,SQLITE_LIMIT_ATTACHED,0);
        if(!exec("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;"))return false;
        if(!write)return exec("PRAGMA query_only=ON;");
        return exec("PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS sessions("
                    "id TEXT PRIMARY KEY NOT NULL, finished INTEGER NOT NULL, payload BLOB NOT NULL);");
    }
    bool save(const Session& s,const BYTE* bytes,int count)const{
        if(!s.trusted||!s.finishedAt||s.running||s.id.empty()||s.id.size()>80||
           s.id.find_first_not_of(L"0123456789-")!=Str::npos||!bytes||count<1||count>32*1024*1024)return false;
        if(!exec("BEGIN IMMEDIATE"))return false;
        Statement insert;
        bool ok=sqlite3_prepare_v2(db,"INSERT OR REPLACE INTO sessions(id,finished,payload) VALUES(?,?,?)",-1,&insert.q,nullptr)==SQLITE_OK&&
            sqlite3_bind_text16(insert.q,1,s.id.c_str(),-1,SQLITE_STATIC)==SQLITE_OK&&
            sqlite3_bind_int64(insert.q,2,static_cast<sqlite3_int64>(s.finishedAt))==SQLITE_OK&&
            sqlite3_bind_blob(insert.q,3,bytes,count,SQLITE_STATIC)==SQLITE_OK&&sqlite3_step(insert.q)==SQLITE_DONE;
        // Bound both row count and the total size of encrypted event data.
        if(ok)ok=exec("DELETE FROM sessions WHERE rowid IN "
                      "(SELECT rowid FROM sessions ORDER BY finished DESC,rowid DESC LIMIT -1 OFFSET 256);");
        if(ok){
            Statement q;
            ok=sqlite3_prepare_v2(db,"SELECT length(payload) FROM sessions ORDER BY finished DESC,rowid DESC",-1,&q.q,nullptr)==SQLITE_OK;
            int keep=0;
            int64_t bytesKept=0;
            while(ok){
                int rc=sqlite3_step(q.q);
                if(rc==SQLITE_DONE)break;
                if(rc!=SQLITE_ROW){ok=false;break;}
                bytesKept+=sqlite3_column_int64(q.q,0);
                if(bytesKept>64*1024*1024)break;
                ++keep;
            }
            if(ok&&keep>0){
                Statement trim;
                ok=sqlite3_prepare_v2(db,"DELETE FROM sessions WHERE rowid IN "
                      "(SELECT rowid FROM sessions ORDER BY finished DESC,rowid DESC LIMIT -1 OFFSET ?)",-1,&trim.q,nullptr)==SQLITE_OK&&
                    sqlite3_bind_int(trim.q,1,keep)==SQLITE_OK&&sqlite3_step(trim.q)==SQLITE_DONE;
            }
        }
        if(ok&&exec("COMMIT"))return true;
        exec("ROLLBACK");return false;
    }
    template<class Visitor>
    bool read(Visitor visit) const{
        Statement query;
        if(sqlite3_prepare_v2(db,"SELECT id,payload FROM sessions ORDER BY finished DESC,rowid DESC LIMIT 256",-1,&query.q,nullptr)!=SQLITE_OK)return false;
        int64_t total=0;
        for(;;){
            int rc=sqlite3_step(query.q);
            if(rc==SQLITE_DONE)return true;
            if(rc!=SQLITE_ROW)return false;
            auto id=static_cast<const wchar_t*>(sqlite3_column_text16(query.q,0));
            auto data=static_cast<const char*>(sqlite3_column_blob(query.q,1));
            int bytes=sqlite3_column_bytes(query.q,1);
            if(!id||!data||bytes<1||bytes>32*1024*1024||(total+=bytes)>64*1024*1024)return false;
            int length=sqlite3_column_bytes16(query.q,0);
            if(length<=0||length>160||length%2)return false;
            Str key(id,length/2);
            if(key.find_first_not_of(L"0123456789-")!=Str::npos||!visit(key,std::string(data,bytes)))return false;
        }
    }
};
}
