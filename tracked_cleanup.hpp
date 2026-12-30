// Implementation private to cleanup.cpp. Completion proofs and pre-delete backup
// read from the same verified object shape. An old trace without a proof can
// still be inspected, but is never authority for deleting an object.
constexpr DWORD undoMarker=0x31464750;
bool ordinaryToken(){
    HANDLE raw{};
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw))return false;
    File token(raw);
    TOKEN_ELEVATION elevation{}; DWORD resultSize=0;
    return GetTokenInformation(raw,TokenElevation,&elevation,sizeof elevation,&resultSize)&&!elevation.TokenIsElevated;
}
bool rollbackSessionId(const Str& id){
    return !id.empty()&&id.size()<=100&&id.find_first_not_of(L"0123456789-")==Str::npos;
}
Str sha256(const Bytes& bytes){
    BYTE digest[32]{};
    if(BCryptHash(BCRYPT_SHA256_ALG_HANDLE,nullptr,0,const_cast<BYTE*>(bytes.data()),
                  static_cast<ULONG>(bytes.size()),digest,sizeof(digest))<0)throw DWORD(ERROR_GEN_FAILURE);
    Str text; text.reserve(64);
    constexpr wchar_t digits[]=L"0123456789abcdef";
    for(auto c:digest){text+=digits[c>>4];text+=digits[c&15];}
    return text;
}
bool sensitiveLeaf(const Str& path){
    static const std::set<Str> names = {L"credentials",L"vault",L"private keys",L"secrets",L"passwords",
        L"purge",L"uninstall-tool",L"uninstalltool",L"uninstall-tool-monitor",L"uninstalltoolmonitor",
        L"login data",L"web data",L"cookies",L"tokens",L"history",L"keychain",L"session storage",L"indexeddb",
        L"local storage",L"network",L"profiles",L"startup",L"start menu",L"systemprofile",L"temp",L"tmp",
        L"authdata",L"secrets.json",L"credentials.json",L"privatekeys",L"apikey",L"login data for account",L"password",
        L"logins.json",L"key4.db",L"cookies.sqlite",L"privatekey",L"local state",L".ssh",L".gnupg"};
    for(auto& leaf:parts(path))if(names.contains(fold(leaf)))return true;
    return false;
}
bool undoPath(const Places& places,const Str& path,bool dir) {
    if(path.size()>4096||!places.safe(path,dir)||places.link(path))return false;
    for(auto& root:places.roots)if(below(path,root)) {
        auto relative=path.substr(root.size()+1);
        return !sensitiveLeaf(relative);
    }
    return false;
}
bool plainFile(const Str& path) {
    WIN32_FIND_STREAM_DATA first{};
    HANDLE h=FindFirstStreamW(path.c_str(),FindStreamInfoStandard,&first,0);
    if(h==INVALID_HANDLE_VALUE)return false;
    bool only=eq(first.cStreamName,L"::$DATA")&&!FindNextStreamW(h,&first)&&GetLastError()==ERROR_HANDLE_EOF;
    FindClose(h);return only;
}
Bytes fileImage(HANDLE file,const Str& path,bool dir,const BY_HANDLE_FILE_INFORMATION& info) {
    if(info.dwFileAttributes&(FILE_ATTRIBUTE_ENCRYPTED|FILE_ATTRIBUTE_SPARSE_FILE|FILE_ATTRIBUTE_OFFLINE|
                              FILE_ATTRIBUTE_SYSTEM|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_READONLY))
        throw DWORD(ERROR_NOT_SUPPORTED);
    Buffer head;
    head.num(undoMarker);head.num(dir?1:0);head.str(path);
    head.num(info.dwVolumeSerialNumber);head.num(info.nFileIndexHigh);head.num(info.nFileIndexLow);
    head.put(&info.ftCreationTime,sizeof(FILETIME));
    // Directory writes change during removal of approved children. Its identity
    // is fixed, and the kernel still rejects deletion of any nonempty directory.
    FILETIME stamp=dir?FILETIME{}:info.ftLastWriteTime;
    head.put(&stamp,sizeof stamp);
    head.num(info.dwFileAttributes);
    if(!dir){
        if(info.nFileSizeHigh||info.nFileSizeLow>maxObject||!plainFile(path))throw DWORD(ERROR_NOT_SUPPORTED);
        auto start=head.bytes.size();
        head.bytes.resize(start+info.nFileSizeLow);
        DWORD n{};
        if(info.nFileSizeLow&&(!ReadFile(file,head.bytes.data()+start,info.nFileSizeLow,&n,nullptr)||n!=info.nFileSizeLow))
            throw DWORD(ERROR_READ_FAULT);
    }
    return std::move(head.bytes);
}
Str fileProof(const Trace& t){
    bool dir=t.kind==Kind::Folder;
    static thread_local const Places places;
    if(!undoPath(places,t.path,dir)||!clearPath(t.path)||t.reg32||!t.valueName.empty())return {};
    File file(CreateFileW(t.path.c_str(),dir?FILE_READ_ATTRIBUTES:GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if(!file||!fileInfo(file.h,t.path,dir,info))return {};
    return sha256(fileImage(file.h,t.path,dir,info));
}
Str componentProof(const Trace& t) {
    if(!component(t.kind)||!safeComponent(t.path)||t.valueName.empty()||t.reg32||!clearPath(t.valueName))return {};
    BY_HANDLE_FILE_INFORMATION stamp{};
    File h(CreateFileW(t.valueName.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,
        OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!h||!fileInfo(h.h,t.valueName,false,stamp))return {};
    Buffer b;b.num(static_cast<DWORD>(t.kind));b.str(t.path);b.str(t.valueName);
    b.num(stamp.dwVolumeSerialNumber);b.num(stamp.nFileIndexHigh);b.num(stamp.nFileIndexLow);
    b.put(&stamp.ftCreationTime,sizeof(FILETIME));b.put(&stamp.ftLastWriteTime,sizeof(FILETIME));
    if(t.kind==Kind::Driver&&eq(fs::path(t.path).extension(),L".inf")){
        auto leaf=fold(t.path);
        if(!leaf.starts_with(L"oem")||leaf.size()<=7||leaf.substr(3,leaf.size()-7).find_first_not_of(L"0123456789")!=Str::npos)return {};
        wchar_t win[MAX_PATH]{};DWORD n=GetWindowsDirectoryW(win,MAX_PATH);
        if(!n||n>=MAX_PATH)return {};
        WIN32_FILE_ATTRIBUTE_DATA inf{};
        if(!GetFileAttributesExW((fs::path(win)/L"INF"/t.path).c_str(),GetFileExInfoStandard,&inf)||
           (inf.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))return {};
        b.put(&inf.ftLastWriteTime,sizeof(FILETIME));b.num(inf.nFileSizeLow);
    }else{
        Key svc;
        checked(RegOpenKeyExW(HKEY_LOCAL_MACHINE,(serviceBase+t.path).c_str(),REG_OPTION_OPEN_LINK,KEY_READ|KEY_WOW64_64KEY,&svc.h));
        FILETIME modified{};
        checked(RegQueryInfoKeyW(svc.h,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,&modified));
        b.put(&modified,sizeof modified);
    }
    return sha256(b.bytes);
}

struct UndoImage {
    Str path,sid;
    bool dir{};
    FILETIME creation{},modified{};
    DWORD attrs{};
    size_t offset{};
};
bool isUndoImage(const Bytes& bytes){
    if(bytes.size()<4)return false;
    Reader r{bytes};
    return r.num()==undoMarker;
}
UndoImage parseImage(const Bytes& bytes) {
    Reader r{bytes};
    if(r.num()!=undoMarker)throw DWORD(ERROR_INVALID_DATA);
    auto type=r.num();
    if(type>1)throw DWORD(ERROR_INVALID_DATA);
    UndoImage result;
    result.dir=type!=0;
    result.path=r.str();
    r.take(3*sizeof(DWORD));
    memcpy(&result.creation,r.take(sizeof(FILETIME)),sizeof(FILETIME));
    memcpy(&result.modified,r.take(sizeof(FILETIME)),sizeof(FILETIME));
    result.attrs=r.num();
    result.offset=r.pos;
    if(result.dir!=(bool)(result.attrs&FILE_ATTRIBUTE_DIRECTORY))throw DWORD(ERROR_INVALID_DATA);
    // The session identity is appended after the original content.
    if(bytes.size()-r.pos<sizeof(DWORD))throw DWORD(ERROR_INVALID_DATA);
    Reader tail{bytes,bytes.size()-sizeof(DWORD)};
    DWORD n=tail.num();
    if(n>100||bytes.size()-sizeof(DWORD)-r.pos<n*2)throw DWORD(ERROR_INVALID_DATA);
    result.sid.resize(n);
    memcpy(result.sid.data(),bytes.data()+bytes.size()-sizeof(DWORD)-n*2,n*2);
    size_t contentSize=bytes.size()-sizeof(DWORD)-n*2-r.pos;
    if(!rollbackSessionId(result.sid)||contentSize>maxObject||(result.dir&&contentSize))throw DWORD(ERROR_INVALID_DATA);
    return result;
}
Str storeImage(const fs::path& dir,const Str& sid,Bytes image) {
    if(!rollbackSessionId(sid))throw DWORD(ERROR_INVALID_DATA);
    const auto* p=reinterpret_cast<const BYTE*>(sid.data());
    image.insert(image.end(),p,p+sid.size()*sizeof(wchar_t));
    DWORD n=static_cast<DWORD>(sid.size());
    auto size=reinterpret_cast<const BYTE*>(&n);
    image.insert(image.end(),size,size+sizeof(DWORD));
    parseImage(image);
    return writeArchive(dir,image,false);
}
void restoreImage(const Bytes& bytes,const fs::path& dir) {
    const auto image=parseImage(bytes);
    const auto& path=image.path;
    Places places;
    if(!dir.is_absolute()||!undoPath(places,path,image.dir)||under(path,dir.native())||under(dir.native(),path)||
       !clearPath(path,true))throw DWORD(ERROR_ACCESS_DENIED);
    // The protected storage belongs to the signed-in user, never use the
    // contents as authorization for writes with an elevated process token.
    if(!ordinaryToken())throw DWORD(ERROR_ACCESS_DENIED);
    if(GetFileAttributesW(path.c_str())!=INVALID_FILE_ATTRIBUTES)throw DWORD(ERROR_ALREADY_EXISTS);
    const auto parent=fs::path(path).parent_path();
    fs::create_directories(parent);
    if(!clearPath(parent.native()))throw DWORD(ERROR_ACCESS_DENIED);
    if(image.dir){
        if(!CreateDirectoryW(path.c_str(),nullptr))throw GetLastError();
        return;
    }
    File h(CreateFileW(path.c_str(),GENERIC_WRITE|GENERIC_READ|DELETE,0,nullptr,CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!h)throw GetLastError();
    try{
        BY_HANDLE_FILE_INFORMATION info{};
        if(!fileInfo(h.h,path,false,info))throw DWORD(ERROR_FILE_INVALID);
        DWORD n=0;
        auto content=bytes.data()+image.offset;
        auto len=static_cast<DWORD>(bytes.size()-image.offset-sizeof(DWORD)-image.sid.size()*sizeof(wchar_t));
        if(!WriteFile(h.h,content,len,&n,nullptr)||n!=len||!FlushFileBuffers(h.h))throw DWORD(ERROR_WRITE_FAULT);
        if(!SetFilePointerEx(h.h,{},nullptr,FILE_BEGIN))throw GetLastError();
        Bytes actual(len);
        if(len&&(!ReadFile(h.h,actual.data(),len,&n,nullptr)||n!=len||memcmp(content,actual.data(),len)!=0))
            throw DWORD(ERROR_READ_FAULT);
        if(!SetFileTime(h.h,&image.creation,nullptr,&image.modified))throw GetLastError();
        FILE_BASIC_INFO basic{};
        basic.FileAttributes=image.attrs&(FILE_ATTRIBUTE_ARCHIVE|FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
        if(basic.FileAttributes&&!SetFileInformationByHandle(h.h,FileBasicInfo,&basic,sizeof basic))throw GetLastError();
    }catch(...){
        FILE_DISPOSITION_INFO remove{TRUE};
        SetFileInformationByHandle(h.h,FileDispositionInfo,&remove,sizeof remove);
        throw;
    }
}
