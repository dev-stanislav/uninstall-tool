@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
for %%f in ("dist\uninstall-tool.exe" "dist\uninstall-tool-cli.exe" "uninstall-tool.ico" "assets\fonts\OFL.txt" "setup.wxs" "service.wxs" "dist\uninstall-tool-service.exe") do (
    if not exist "%%~f" (
        echo Missing %%~f. Build the desktop and CLI binaries first. 1>&2
        exit /b 1
    )
)
if not exist "build\" mkdir build
if not exist "build\" exit /b 1

rem Verify the cached NuGet package before each extraction. Only the compiler needs this download.
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command ^
 "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';" ^
 "$zip=Join-Path (Get-Location) 'build\wix.zip';" ^
 "$sha='15D50463C73DCE31FBEA5440AC33AF47E92D54D4188166D207E9E39577B8FE0F';" ^
 "if(-not (Test-Path -LiteralPath $zip -PathType Leaf)){" ^
 "  $tmp=$zip+'.'+[guid]::NewGuid().ToString()+'.tmp';" ^
 "  try { [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12;" ^
 "    Invoke-WebRequest -UseBasicParsing -Uri 'https://api.nuget.org/v3-flatcontainer/wix/3.14.1/wix.3.14.1.nupkg' -OutFile $tmp;" ^
 "    if((Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash -ne $sha){throw 'WiX download checksum mismatch'};" ^
 "    Move-Item -LiteralPath $tmp -Destination $zip" ^
 "  } finally {if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp}}" ^
 "}; if((Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash -ne $sha){throw 'Invalid checksum for build\wix.zip'};" ^
 "Expand-Archive -LiteralPath $zip -DestinationPath 'build\wix' -Force"
if errorlevel 1 exit /b 1
"build\wix\tools\candle.exe" -nologo -arch x64 -dSourceDir=dist -out build\setup.wixobj setup.wxs
if errorlevel 1 exit /b 1
rem ICE91 describes non-roaming per-user paths. This package is intentionally per-user only.
"build\wix\tools\light.exe" -nologo -ext WixUIExtension -cultures:en-us -sice:ICE91 -pdbout build\setup.wixpdb -out dist\uninstall-tool-Setup-x64.msi build\setup.wixobj
if errorlevel 1 exit /b 1
echo Created dist\uninstall-tool-Setup-x64.msi
"build\wix\tools\candle.exe" -nologo -arch x64 -dSourceDir=dist -out build\service.wixobj service.wxs
if errorlevel 1 exit /b 1
"build\wix\tools\light.exe" -nologo -pdbout build\service.wixpdb -out dist\uninstall-tool-Service-x64.msi build\service.wixobj
if errorlevel 1 exit /b 1
echo Created optional dist\uninstall-tool-Service-x64.msi
exit /b 0
