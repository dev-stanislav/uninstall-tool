$ErrorActionPreference='Stop'
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class DesktopWindowCheck {
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr parent,IntPtr after,string name,string title);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out int id);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr h,uint msg, IntPtr wp, IntPtr lp, uint flags, uint time, out IntPtr value);
    [DllImport("user32.dll")] public static extern IntPtr GetMenu(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr hwnd,int control);
    public static void Command(IntPtr h,int cmd){
        IntPtr val;
        if(SendMessageTimeout(h,0x111,(IntPtr)cmd,IntPtr.Zero,2,5000,out val)==IntPtr.Zero)throw new Exception("Command timeout");
    }
    public static IntPtr Find(int pid){
        IntPtr hwnd=IntPtr.Zero;
        while((hwnd=FindWindowEx(IntPtr.Zero,hwnd,"uninstall-tool.Native.12",null))!=IntPtr.Zero){
            int processId;
            GetWindowThreadProcessId(hwnd,out processId);
            if(processId==pid)return hwnd;
        }
        return IntPtr.Zero;
    }
    public static long call(IntPtr h,uint msg){
        IntPtr value;
        return SendMessageTimeout(h,msg,IntPtr.Zero,IntPtr.Zero,2,2500,out value)==IntPtr.Zero?-1:value.ToInt64();
    }
}
'@
$root=Split-Path $PSScriptRoot
$folder=Join-Path $root ('build\desktop-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $folder)
$image=Join-Path $folder 'uninstall-tool.exe'
$settings=Join-Path $folder 'settings.ini'
$marker=Join-Path $folder 'portable.ini'
try{
    Copy-Item -LiteralPath (Join-Path $root 'dist\uninstall-tool.exe') -Destination $image
    Copy-Item -LiteralPath (Join-Path $root 'dist\portable.ini') -Destination $marker
    [IO.File]::WriteAllLines($settings,@('[Purge]','appearance=dark','textMode=2'),[Text.Encoding]::ASCII)
    foreach($theme in 'dark','classic','dark'){
$p=Start-Process -FilePath $image -PassThru -WindowStyle Hidden
$h=[intPtr]::Zero
$rows=0
try {
  for($i=0;$i -lt 160 -and -not $p.HasExited;$i++){
    Start-Sleep -Milliseconds 200
    $h=[DesktopWindowCheck]::Find($p.Id)
    if($h -eq [IntPtr]::Zero){continue}
    $lv=[DesktopWindowCheck]::FindWindowEx($h,[IntPtr]::Zero,'SysListView32',$null)
    $tabs=[DesktopWindowCheck]::FindWindowEx($h,[IntPtr]::Zero,'SysTabControl32',$null)
    if($lv -ne [IntPtr]::Zero -and $tabs -ne [IntPtr]::Zero){
        $rows=[DesktopWindowCheck]::call($lv,0x1004)
        $count=[DesktopWindowCheck]::call($tabs,0x1304)
        if($rows -gt 0 -and $count -eq 6){break}
    }
  }
  if($rows -lt 1 -or $count -ne 6){throw "Invalid native desktop state: $rows / $count"}
  $actual=if([DesktopWindowCheck]::GetMenu($h) -eq [IntPtr]::Zero){'dark'}else{'classic'}
  if($actual -ne $theme){throw "Expected $theme but reopened $actual"}
  "uninstall-tool.exe PID $($p.Id), $rows apps, $count tabs, $actual"
  [DesktopWindowCheck]::Command($h,505)
  if([DesktopWindowCheck]::call($tabs,0x130B) -ne 5){throw "Settings tab did not open"}
  if([DesktopWindowCheck]::GetDlgItem($h,610) -ne [IntPtr]::Zero){throw "Unexpected font selector"}
  $next=if($theme -eq 'classic'){501}else{500}
  [DesktopWindowCheck]::Command($h,$next)
  $expected=if($next -eq 501){'dark'}else{'classic'}
  $ini=Get-Content -LiteralPath $settings -Raw
  if($ini -notmatch '(?m)^\[uninstall-tool\]\r?\n(?<body>[^\[]*)'){throw 'Missing new settings section'}
  $body=$Matches['body']
  if($body -notmatch "(?m)^appearance=$expected\r?$"){throw 'Theme not saved'}
  if($body -match '(?m)^textMode='){throw 'Unexpected font preference'}
} finally {
  if(!$p.HasExited -and ($h -ne [IntPtr]::Zero) -and ([DesktopWindowCheck]::Find($p.Id) -eq $h)){
      [void][DesktopWindowCheck]::call($h,0x10)
  }
}
if(-not $p.WaitForExit(10000)){throw "Window did not exit"}
"WM_CLOSE: exit $($p.ExitCode)"
if($p.ExitCode){throw "Desktop process failed $($p.ExitCode)"}
    }
    'PASS: production desktop, settings navigation, legacy profile, fixed font, saved dark + classic, three clean exits'
}finally{
    foreach($pfile in $settings,$marker,$image){if(Test-Path -LiteralPath $pfile){Remove-Item -LiteralPath $pfile}}
    if([IO.Directory]::Exists($folder)){[IO.Directory]::Delete($folder,$false)}
}
