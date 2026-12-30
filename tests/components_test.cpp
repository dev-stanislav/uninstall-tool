// Include the private, read-only classifiers to test synthetic SCM and INF input.
// Real mutations are never invoked. Link the production object for the public API.
#define PURGE_COMPONENT_POLICY_ONLY
#include "../components.cpp"
#include <iostream>
#include <stdexcept>

using namespace purge;
int wmain(){
    using namespace purge::components;
    int count=0;
    auto check=[&](bool ok,const char* message){
        if(!ok) throw std::runtime_error(message);
        ++count;
    };
    fs::path root;
    bool created=false;
    auto cleanup=[&]{
        if(!created)return;
        std::error_code ec;
        for(const auto& f:fs::directory_iterator(root/L"Components",ec))
            if(f.path().extension()==L".json")fs::remove(f.path(),ec);
        fs::remove(root/L"Components",ec);
        fs::remove(root/L"Fixture.inf",ec);
        fs::remove(root,ec);
    };
    try{
        GUID id{};wchar_t uid[64]{};
        check(SUCCEEDED(CoCreateGuid(&id)) && StringFromGUID2(id,uid,64),"guid");
        root=fs::canonical(fs::temp_directory_path())/(Str(L"PurgeComponent-")+uid);
        created=fs::create_directory(root);
        check(created,"test directory");
        App a; a.name=L"Fixture"; a.publisher=L"Example Tools";a.folder=L"C:\\Program Files\\Fixture";
        a.id=L"fake-app";
        ServiceImage svc{L"FixtureService",a.folder+L"\\Helper.exe",false};
        Facts f;f.type=SERVICE_WIN32_OWN_PROCESS;f.start=SERVICE_DEMAND_START;f.state=SERVICE_STOPPED;
        f.command=L"\""+svc.image+L"\" /worker";f.display=L"Fixture Helper";
        check(serviceBlock(f,svc).empty(),"own-process demand service");
        auto other=f;other.state=SERVICE_RUNNING;
        check(serviceBlock(other,svc)==L"Active","active service");
        other=f;other.type=SERVICE_WIN32_SHARE_PROCESS;
        check(serviceBlock(other,svc)==L"Protected","shared process");
        other=f;other.protection=SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT;
        check(serviceBlock(other,svc)==L"Protected","launch protected");
        other=f;other.display=L"Endpoint security";
        check(serviceBlock(other,svc)==L"Protected","security");
        other=f;other.dependent=true;
        check(serviceBlock(other,svc)==L"Shared","dependent");
        other=f;other.command=L"\"C:\\Windows\\System32\\test.exe\"";
        check(!serviceBlock(other,svc).empty(),"image disagreement");
        ServiceImage drv{L"FixtureKernel",a.folder+L"\\Fixture.sys",true};
        Facts kernel=f;kernel.type=SERVICE_KERNEL_DRIVER;kernel.command=drv.image;
        check(serviceBlock(kernel,drv).empty(),"demand driver eligibility");
        for(DWORD mode:{SERVICE_BOOT_START,SERVICE_SYSTEM_START,SERVICE_AUTO_START,SERVICE_DISABLED}){
            other=kernel;other.start=mode;
            check(serviceBlock(other,drv)==L"Protected","driver start guard");
        }
        other=kernel;other.grouped=true;
        check(serviceBlock(other,drv)==L"Protected","driver group");
        check(uniqueOwner(a,{a}),"unique owner");
        App b=a;b.id=L"unrelated";
        check(!uniqueOwner(a,{a,b}),"shared folder");
        check(componentItems({a},{a}).empty(),"unregistered owner");
        DeviceUse usage;
        check(!usage.block(true,L"oem3.inf").empty(),"incomplete device inventory");
        usage.complete=true;usage.packages.insert(L"oem3.inf");usage.services.insert(L"fixturekernel");
        check(usage.block(true,L"OEM3.inf")==L"Device in use","device INF binding");
        check(usage.block(false,drv.name)==L"Device in use","driver instance");
        check(oemName(L"oem12.inf")&&!oemName(L"oem.inf")&&!oemName(L"../oem0.inf"),"OEM name");
        auto infPath=root/L"Fixture.inf";
        const Str header=L"[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=SoftwareComponent\r\nClassGUID={5c4c3332-344d-483c-8739-259e934c9cc8}\r\nProvider=\"Example Tools\"\r\n";
        check(save(infPath,header),"INF fixture");
        auto valid=[&]{
            Inf inf{SetupOpenInfFileW(infPath.c_str(),nullptr,INF_STYLE_WIN4,nullptr)};
            return inf.simpleSoftwareComponent(a);
        };
        check(valid(),"software component INF");
        auto first=fileDigest(infPath.native(),maxInf);
        check(first.size()==64,"file fingerprint");
        check(save(infPath,header+L"[Install.Services]\r\nAddService=Example,0,Example\r\n") && !valid(),"bound INF guard");
        check(fileDigest(infPath.native(),maxInf)!=first,"content changed");
        Proof record{};record.app=a;record.target={Kind::Service,svc.name,svc.image};record.facts=f;record.hash=first;
        auto preview=makeItem(record,L"");
        check(proofFor(preview)!=nullptr,"genuine proof");
        preview.target.path=L"changed";
        check(!proofFor(preview),"changed review");
        std::vector<Str> log;
        check(!removeComponent(preview,root,log).ok,"forgery rejected");
        auto path=writeMetadata(record,root);
        check(!path.empty() && fs::file_size(path)>100,"metadata backup");
        check(writeMetadata(record,infPath).empty(),"unwritable backup");
        DeviceUse local; local.inspect();
        std::cout<<"Read-only device check: "<<(local.complete?"complete":"unavailable (removal blocked)")<<"\n";
        cleanup();
        check(!fs::exists(root),"test cleanup");
        std::cout<<"PASS "<<count<<" components checks\n";
        return 0;
    }catch(const std::exception& e){
        std::cerr<<"FAIL "<<count<<" "<<e.what()<<" ("<<GetLastError()<<")\n";cleanup();return 1;
    }
}
