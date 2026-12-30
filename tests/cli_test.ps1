#Requires -Version 7.0
param([string]$Cli = (Join-Path $PSScriptRoot '..\dist\uninstall-tool-cli.exe'))
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# The fixture registers two throwaway EXEs with a per-run marker. All process
# launches and registry writes below address those exact fixture IDs only.
$cliPath = (Get-Item -LiteralPath $Cli).FullName
$local = [Environment]::GetFolderPath('LocalApplicationData')
$name = 'PurgeCliFixture' + [Guid]::NewGuid().ToString('N')
$root = Join-Path $local $name
$data = Join-Path $local 'uninstall-tool'
$legacy = Join-Path $local 'Purge'
if ([IO.Directory]::Exists($legacy) -and -not ([IO.File]::GetAttributes($legacy) -band [IO.FileAttributes]::ReparsePoint)) {
    foreach ($leaf in 'settings.ini','queue.txt','Reports','RegistryBackups','Sessions','RemovedStartup','Components') {
        $marker = Join-Path $legacy $leaf
        if ((Test-Path -LiteralPath $marker) -and -not ([IO.File]::GetAttributes($marker) -band [IO.FileAttributes]::ReparsePoint)) {
            $data = $legacy
            break
        }
    }
}
$reports = Join-Path $data 'Reports'
$archives = Join-Path $data 'RegistryBackups'
$createdFolders = @($reports, $archives, $data) | Where-Object { -not [IO.Directory]::Exists($_) }
$initialReports = @()
if ([IO.Directory]::Exists($reports)) { $initialReports = [IO.Directory]::GetFiles($reports) }
$testPids = [Collections.Generic.List[int]]::new()
$testKeys = [Collections.Generic.List[string]]::new()
$testId = ''
$reg = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\'
$hkcu = [Microsoft.Win32.Registry]::CurrentUser
$tests = 0
function Assert-PurgeResult([bool]$IsOk, [string]$Message) {
    if (-not $IsOk) { throw $Message }
    $script:tests++
}
function Invoke-PurgeCli([string[]]$Argv, [int]$ExitCode = 0) {
    $info = [Diagnostics.ProcessStartInfo]::new($cliPath)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.StandardOutputEncoding = [Text.UTF8Encoding]::new($false, $true)
    foreach ($arg in $Argv) { $info.ArgumentList.Add($arg) }
    $proc = [Diagnostics.Process]::Start($info)
    try {
        $testPids.Add($proc.Id)
        $result = $proc.StandardOutput.ReadToEnd()
        $proc.WaitForExit()
        if ($proc.ExitCode -ne $ExitCode) {
            throw "Command $($Argv[0]) returned $($proc.ExitCode), expected $ExitCode. $result"
        }
        foreach ($line in $result.Split([char]10)) {
            if ($line.Trim()) { ConvertFrom-Json -InputObject $line -AsHashtable }
        }
    } finally { $proc.Dispose() }
}
function Get-FixtureValue([string]$Key, [string]$Field) {
    $k = $hkcu.OpenSubKey($Key)
    if ($null -eq $k) { return $null }
    try { return $k.GetValue($Field) } finally { $k.Dispose() }
}
if ([IO.Directory]::Exists($root)) { throw 'Unexpected fixture collision' }
[void][IO.Directory]::CreateDirectory($root)
try {
    foreach ($folder in @($root, $data, $archives, $reports)) {
        if ([IO.Directory]::Exists($folder) -and ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Fixture or local data directory is a reparse point'
        }
    }
    $testSource = @'
using Microsoft.Win32;
using System;
using System.IO;
using System.Threading;
class Fixture {
    static int Main(string[] argv) {
        if (argv.Length != 1 || (argv[0] != "A" && argv[0] != "B")) return 70;
        const string marker = "__MARKER__";
        string home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), marker);
        string self = Path.Combine(home, "Test removal.exe");
        if (!String.Equals(typeof(Fixture).Assembly.Location, self, StringComparison.OrdinalIgnoreCase)) return 71;
        string key = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + marker + argv[0];
        using (RegistryKey k = Registry.CurrentUser.OpenSubKey(key)) {
            if (k == null || (string)k.GetValue("Fixture") != marker ||
                (string)k.GetValue("DisplayName") != marker + argv[0] ||
                (string)k.GetValue("UninstallString") != "\"" + self + "\" " + argv[0]) return 72;
        }
        string log = Path.Combine(home, "order.txt");
        using (var guard = File.Open(Path.Combine(home, "queue.lock"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.None)) {
            File.AppendAllText(log, argv[0] + ":start;");
            Thread.Sleep(100);
            Registry.CurrentUser.DeleteSubKey(key);
            File.AppendAllText(log, argv[0] + ":end;");
        }
        return 0;
    }
}
'@
    $testExe = Join-Path $root 'Test removal.exe'
    $cs = Join-Path $root 'fixture.cs'
    [IO.File]::WriteAllText($cs, $testSource.Replace('__MARKER__', $name))
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $compiler '/nologo' '/target:winexe' "/out:$testExe" $cs
    if ($LASTEXITCODE) { throw 'Fixture compilation failed' }
    $publisher = 'Тест & Test "CLI"'
    $files = @{}
    foreach ($suffix in 'A', 'B') {
        $app = $name + $suffix
        $folder = Join-Path $root $app
        [void][IO.Directory]::CreateDirectory($folder)
        $files[$suffix] = Join-Path $folder 'залишок.txt'
        [IO.File]::WriteAllText($files[$suffix], $app)
        $path = $reg + $app
        if ($null -ne $hkcu.OpenSubKey($path)) { throw 'Registry fixture collision' }
        $key = $hkcu.CreateSubKey($path)
        try {
            $testKeys.Add($path)
            $key.SetValue('Fixture', $name)
            $key.SetValue('DisplayName', $app)
            $key.SetValue('DisplayVersion', '1.0.1')
            $key.SetValue('Publisher', $publisher)
            $key.SetValue('EstimatedSize', 37, [Microsoft.Win32.RegistryValueKind]::DWord)
            $key.SetValue('InstallLocation', $folder)
            $key.SetValue('UninstallString', ('"' + $testExe + '" ' + $suffix))
        } finally { $key.Dispose() }
    }
    $a = 'HKCU64\' + $testKeys[0]
    $b = 'HKCU64\' + $testKeys[1]
    $xml = Join-Path $root 'inventory.xml'
    $list = @(Invoke-PurgeCli @('list','--classic','--search',$name,'--xml',$xml))
    Assert-PurgeResult ($list.Count -eq 2 -and $list[0].id -ceq $a -and $list[1].id -ceq $b) 'ID or inventory mismatch'
    Assert-PurgeResult ($list[0].publisher -ceq $publisher -and $list[1].bytes -eq 37888) 'JSONL metadata'
    $doc = [xml][IO.File]::ReadAllText($xml)
    Assert-PurgeResult ($doc.programs.app[0].publisher -ceq $publisher) 'XML escaping'
    $null = Invoke-PurgeCli @('list','--classic','--search',$name,'--xml',$xml) 2
    $null = Invoke-PurgeCli @('scan','--classic',($a+'-missing')) 3
    $components = @(Invoke-PurgeCli @('components','--classic',$a))
    Assert-PurgeResult ($components.Count -eq 0) 'Unrelated system components in fixture'
    $missing = @(Invoke-PurgeCli @('rollback',$name) 3)
    Assert-PurgeResult ($missing.Count -eq 1 -and $missing[0].code -eq 3) 'Missing session check'
    $trace = @(Invoke-PurgeCli @('trace',$testExe,'--app',$a))
    Assert-PurgeResult ($trace.Count -eq 1 -and $trace[0].ok -and $trace[0].message -eq 'Preview only') 'Track an existing application preview'
    $status = @(Invoke-PurgeCli @('monitor-status'))
    Assert-PurgeResult ($status.Count -eq 1 -and $status[0].engine -ceq 'windows' -and $status[0].serviceRunning -is [bool]) 'Monitor status'
    Assert-PurgeResult ($status[0].archive -ceq 'sqlite' -and $status[0].archiveExists -is [bool]) 'History backend'
    $disabled = @(Invoke-PurgeCli @('trace',$testExe,'--app',$a,'--driver','--yes') 2)
    Assert-PurgeResult ($disabled.Count -eq 1 -and $disabled[0].message.Contains('Invalid option')) 'Obsolete switch rejected before launch'
    $scan = @(Invoke-PurgeCli @('scan','--classic',$a))
    $pick = 'file:' + $files.A
    $fileMatch = @($scan | Where-Object { $_.pick -eq $pick -and $_.allowed })
    Assert-PurgeResult ($fileMatch.Count -eq 1 -and $fileMatch[0].owner -ceq $a) 'Exact file scan'
    $entries = @(Invoke-PurgeCli @('scan','--classic',$a,'--entries'))
    Assert-PurgeResult ($entries.Count -eq 1 -and $entries[0].pick -eq ('key:HKCU\'+$testKeys[0]) -and $entries[0].allowed) 'Entry-only scan'
    $null = Invoke-PurgeCli @('forget','--classic',$a)
    Assert-PurgeResult ((Get-FixtureValue $testKeys[0] 'Fixture') -ceq $name) 'Dry-run forget'
    $null = Invoke-PurgeCli @('forget','--classic',$a,'--yes')
    Assert-PurgeResult ($null -eq (Get-FixtureValue $testKeys[0] 'Fixture') -and [IO.File]::Exists($files.A)) 'Forget removed more than the registration'
    $backups = @(Invoke-PurgeCli @('backups') | Where-Object { $_.description -eq ('HKCU\'+$testKeys[0]) })
    Assert-PurgeResult ($backups.Count -eq 1 -and $backups[0].id -cmatch '^[0-9a-f]{32}$') 'Backup identity'
    $testId = $backups[0].id
    $null = Invoke-PurgeCli @('restore',$testId)
    Assert-PurgeResult ($null -eq (Get-FixtureValue $testKeys[0] 'Fixture')) 'Dry-run restore'
    $null = Invoke-PurgeCli @('restore',$testId,'--yes')
    Assert-PurgeResult ((Get-FixtureValue $testKeys[0] 'Fixture') -ceq $name -and (Get-FixtureValue $testKeys[0] 'EstimatedSize') -eq 37) 'Restore marker and DWORD'
    $null = Invoke-PurgeCli @('restore',$testId,'--yes') 1
    $null = Invoke-PurgeCli @('clean','--classic',$a,'--pick',$pick)
    Assert-PurgeResult ([IO.File]::Exists($files.A)) 'Dry-run file removal'
    $null = Invoke-PurgeCli @('clean','--classic',$a,'--pick',$pick,'--yes')
    Assert-PurgeResult (-not [IO.File]::Exists($files.A) -and [IO.File]::Exists($files.B)) 'Selected file only'
    [IO.File]::WriteAllText($files.A, $name+'A')
    $null = Invoke-PurgeCli @('uninstall','--classic',$a,$b)
    $order = Join-Path $root 'order.txt'
    Assert-PurgeResult (-not [IO.File]::Exists($order)) 'Dry-run executed a command'
    $elevated = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($elevated) {
        Write-Output 'Queue skipped. The per-user fixture must be launched unelevated.'
    } else {
        foreach ($suffix in 'A','B') {
            $branch = $reg + $name + $suffix
            Assert-PurgeResult ((Get-FixtureValue $branch 'Fixture') -ceq $name -and (Get-FixtureValue $branch 'UninstallString') -ceq ('"'+$testExe+'" '+$suffix)) 'Unexpected uninstall target'
        }
        $queue = @(Invoke-PurgeCli @('uninstall','--classic',$a,$b,'--yes'))
        $success = @($queue | Where-Object { $_.ContainsKey('ok') -and $_.ok })
        Assert-PurgeResult ($success.Count -eq 2 -and [IO.File]::ReadAllText($order) -ceq 'A:start;A:end;B:start;B:end;') 'Sequential uninstall'
        foreach ($suffix in 'A','B') {
            $found = @($queue | Where-Object { $_.ContainsKey('pick') -and $_.pick -eq ('file:'+$files[$suffix]) })
            Assert-PurgeResult ($found.Count -eq 1 -and [IO.File]::Exists($files[$suffix])) 'Expected combined preview without cleanup'
        }
    }
    Write-Output "PASS $tests CLI checks. JSONL, XML, scan, components, rollback, forget, backup, restore, selective cleanup, queue."
} finally {
    foreach ($key in $testKeys) {
        if ($key.StartsWith($reg+$name) -and (Get-FixtureValue $key 'Fixture') -ceq $name) { $hkcu.DeleteSubKey($key) }
    }
    if ($testId -cmatch '^[0-9a-f]{32}$') { [IO.File]::Delete((Join-Path $archives ($testId+'.pgb'))) }
    if ([IO.Directory]::Exists($reports)) {
        foreach ($file in [IO.Directory]::GetFiles($reports,'*.txt')) {
            if ($initialReports -contains $file -or $file -notmatch '-(\d+)\.txt$' -or -not $testPids.Contains([int]$Matches[1])) { continue }
            $content = [IO.File]::ReadAllText($file)
            if ($content.Contains($name) -or ($testId.Length -eq 32 -and $content.Contains($testId))) { [IO.File]::Delete($file) }
        }
    }
    foreach ($folder in $createdFolders) {
        if ([IO.Directory]::Exists($folder) -and [IO.Directory]::GetFileSystemEntries($folder).Count -eq 0) {
            [IO.Directory]::Delete($folder)
        }
    }
    if ((Split-Path -Leaf $root) -ceq $name -and (Split-Path -Parent $root) -eq $local -and $name -cmatch '^PurgeCliFixture[a-f0-9]{32}$') {
        foreach ($suffix in 'A','B') {
            $folder = Join-Path $root ($name+$suffix)
            if ([IO.Directory]::Exists($folder)) {
                [IO.File]::Delete((Join-Path $folder 'залишок.txt'))
                [IO.Directory]::Delete($folder)
            }
        }
        foreach ($leaf in 'fixture.cs','Test removal.exe','order.txt','queue.lock','inventory.xml') { [IO.File]::Delete((Join-Path $root $leaf)) }
        [IO.Directory]::Delete($root)
    }
}
