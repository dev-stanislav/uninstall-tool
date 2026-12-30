@echo off
setlocal
cd /d "%~dp0"
if not defined VSCMD_VER call "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist build mkdir build
if not exist dist mkdir dist
if not exist uninstall-tool.ico (
  call cc.cmd logo.cpp /Fobuild\logo.obj /Febuild\logo.exe /link user32.lib gdi32.lib ole32.lib
  if errorlevel 1 exit /b 1
  build\logo.exe
  if errorlevel 1 exit /b 1
)
rc /nologo /fobuild\uninstall-tool.res uninstall-tool.rc
if errorlevel 1 exit /b 1
rc /nologo /dPURGE_CLI /fobuild\uninstall-tool-cli.res uninstall-tool.rc
if errorlevel 1 exit /b 1
if /I "%1"=="ui" (
  call cc.cmd /c app.cpp /Fobuild\app.obj
) else (
  call cc.cmd /MP4 /c app.cpp catalog.cpp cleanup.cpp components.cpp monitor.cpp etw.cpp cli.cpp /Fobuild\
)
if errorlevel 1 exit /b 1
set "backend=build\catalog.obj build\cleanup.obj build\components.obj build\monitor.obj build\etw.obj shell32.lib ole32.lib oleaut32.lib user32.lib gdi32.lib advapi32.lib uuid.lib windowsapp.lib"
link /nologo /opt:ref /opt:icf /dynamicbase /nxcompat /subsystem:windows /out:dist\uninstall-tool.exe build\app.obj build\uninstall-tool.res %backend% /manifest:embed /manifestdependency:"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
if errorlevel 1 exit /b 1
link /nologo /opt:ref /opt:icf /dynamicbase /nxcompat /subsystem:console /out:dist\uninstall-tool-cli.exe build\cli.obj build\uninstall-tool-cli.res %backend% /manifest:embed
if errorlevel 1 exit /b 1
mc.exe -h build -r build service_messages.mc
if errorlevel 1 exit /b 1
rc /nologo /fobuild\service.res service.rc
if errorlevel 1 exit /b 1
call cc.cmd service.cpp build\service.res /Fobuild\service.obj /Fedist\uninstall-tool-service.exe /link /subsystem:console /dynamicbase /nxcompat /manifest:embed
if errorlevel 1 exit /b 1
echo [uninstall-tool]>dist\portable.ini
echo uninstall-tool x64 built.
exit /b 0
