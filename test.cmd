@echo off
setlocal
cd /d "%~dp0"
if not defined VSCMD_VER call "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist build\fixture mkdir build\fixture
set "libs=build\catalog.obj build\cleanup.obj build\components.obj build\monitor.obj build\etw.obj shell32.lib ole32.lib oleaut32.lib user32.lib gdi32.lib advapi32.lib uuid.lib windowsapp.lib"
call cc.cmd /MP4 /c tests\ui_test.cpp tests\components_test.cpp tests\monitor_test.cpp tests\cleanup_test.cpp tests\catalog_test.cpp tests\events_test.cpp tests\service_test.cpp tests\history_test.cpp /Fobuild\
if errorlevel 1 exit /b 1
for %%T in (ui cleanup catalog components events history) do (
  link /nologo /subsystem:console /out:build\%%T_test.exe build\%%T_test.obj build\uninstall-tool.res %libs%
  if errorlevel 1 exit /b 1
)
link /nologo /subsystem:windows /entry:wmainCRTStartup /out:build\monitor_test.exe build\monitor_test.obj %libs%
if errorlevel 1 exit /b 1
build\ui_test.exe
if errorlevel 1 exit /b 1
build\components_test.exe
if errorlevel 1 exit /b 1
build\cleanup_test.exe
if errorlevel 1 exit /b 1
build\catalog_test.exe
if errorlevel 1 exit /b 1
powershell.exe -NoProfile -NonInteractive -Command "$p=Start-Process -FilePath '.\build\monitor_test.exe' -WindowStyle Hidden -PassThru -Wait; exit $p.ExitCode"
if errorlevel 1 exit /b 1
echo PASS: install monitor
call cc.cmd /MP2 /DPURGE_CATALOG_TEST catalog.cpp tests\catalog_test.cpp /Fobuild\fixture\ /Febuild\fixture\catalog_test.exe
if errorlevel 1 exit /b 1
build\fixture\catalog_test.exe
if errorlevel 1 exit /b 1
pwsh -NoLogo -NoProfile -File tests\cli_test.ps1
if errorlevel 1 exit /b 1
link /nologo /subsystem:console /out:build\service_test.exe build\service_test.obj
if errorlevel 1 exit /b 1
build\events_test.exe
if errorlevel 1 exit /b 1
build\history_test.exe
if errorlevel 1 exit /b 1
build\service_test.exe dist\uninstall-tool-service.exe
if errorlevel 1 exit /b 1
echo PASS: uninstall-tool tests completed
exit /b 0
