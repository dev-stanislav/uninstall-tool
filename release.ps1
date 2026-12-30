#Requires -Version 7.0
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Push-Location $PSScriptRoot
try {
    $license = (Resolve-Path -LiteralPath 'assets\fonts\OFL.txt').ProviderPath
    $portable = @('dist\uninstall-tool.exe','dist\uninstall-tool-cli.exe','dist\portable.ini','README.md')
    $portableZip = Join-Path $PSScriptRoot 'dist\uninstall-tool-Portable-x64.zip'
    Compress-Archive -LiteralPath $portable -DestinationPath $portableZip -Force
    $archive = [System.IO.Compression.ZipFile]::Open($portableZip, [System.IO.Compression.ZipArchiveMode]::Update)
    try {
        [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $license, 'Inter-OFL.txt')
    } finally {
        $archive.Dispose()
    }
    $source = @('app.cpp','catalog.cpp','cleanup.cpp','components.cpp','etw.cpp','cli.cpp','logo.cpp','monitor.cpp','build.cmd','cc.cmd','package.cmd','test.cmd','release.ps1','README.md','DESIGN.md','uninstall-tool.rc','uninstall-tool.ico','setup.wxs','tests','service.cpp','service.rc','service.wxs','service_messages.mc','assets','.gitignore')
    $source += @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.hpp' -File | Sort-Object Name | ForEach-Object Name)
    Compress-Archive -LiteralPath $source -DestinationPath 'dist\uninstall-tool-Source.zip' -Force
    $icons = @(Get-ChildItem -LiteralPath 'assets\icons' -Filter '*.svg' -File | Sort-Object Name | ForEach-Object FullName)
    Compress-Archive -LiteralPath $icons -DestinationPath 'dist\uninstall-tool-Icons.zip' -Force
    python tests\verify_package.py
    if ($LASTEXITCODE -ne 0) { throw 'Package verification failed.' }
    $names='uninstall-tool.exe','uninstall-tool-cli.exe','uninstall-tool-Setup-x64.msi','uninstall-tool-Portable-x64.zip','uninstall-tool-Icons.zip','uninstall-tool-Source.zip','uninstall-tool-service.exe','uninstall-tool-Service-x64.msi'
    $output=foreach($name in $names){
        $hash=Get-FileHash -LiteralPath (Join-Path dist $name) -Algorithm SHA256
        '{0}  {1}' -f $hash.Hash.ToLowerInvariant(),$name
    }
    $output | Set-Content -LiteralPath 'dist\SHA256SUMS.txt' -Encoding ascii
    $output
} finally {
    Pop-Location
}
