<#
  ismypchacked scanner  v1.1.0
  https://github.com/saintdannyyy/ismypchacked

  WHAT THIS SCRIPT DOES
    Reads your Windows PC's settings, running programs, startup entries and a few
    folders, looking for signs of hidden crypto miners, info-stealers and loaders.
    It writes three report files to your Desktop and opens the HTML one:
      ismypchacked-report.html   your results, readable in any browser, offline
      ismypchacked-report.txt    plain text, to paste into an AI chat you trust
      ismypchacked-report.json   the same data for tools and AI agents

  WHAT IT NEVER DOES
    - It never deletes, stops, moves, changes or installs anything.
    - It never connects to the internet or uploads anything (even signature
      checks run offline, with certificate revocation lookups turned off).
    - It never runs or opens the suspicious files it finds.
    - It masks your username, PC name and email addresses in the report.

  HOW TO RUN
    powershell -ExecutionPolicy Bypass -File .\scan.ps1
  Optional: run it from an Administrator PowerShell to also check Windows
  Defender exclusions and WMI hooks (normal users can't read those).

  Options:
    -OutDir <folder>   where to save the reports (default: your Desktop)
    -NoMask            keep real usernames/paths in the report (don't share it then)
    -NoOpen            don't open the HTML report when the scan finishes

  MIT License. Read every line before you run it - that's the point.
#>
[CmdletBinding()]
param(
  [string]$OutDir = [Environment]::GetFolderPath('Desktop'),
  [switch]$NoMask,
  [switch]$NoOpen
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$Version  = '1.1.0'
$started  = Get-Date
$isAdmin  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ---------------------------------------------------------------------------
# Known indicators of compromise (from the ismypchacked case, Dec 2026)
# ---------------------------------------------------------------------------
$IOC = @{
  Tasks   = @('Windows Service Task', 'DTSWizard')
  Paths   = @(
    (Join-Path $env:LOCALAPPDATA 'Updates\WindowsService.exe'),
    (Join-Path $env:LOCALAPPDATA 'Updates\Resource.bin'),
    (Join-Path $env:ProgramData  'stermc'),
    (Join-Path $env:LOCALAPPDATA 'Programs\VoidTools\WindowsCodecs.dll'),
    (Join-Path $env:LOCALAPPDATA 'Programs\VoidTools\data.dat')
  )
  Hashes  = @{
    '5af9e89a7bfcfcae1c75de6acb7194b667d13776b61e79ea8aeab95f0af76bc7' = 'WindowsService.exe - injects an XMRig miner into cmd.exe'
    'c1f88d099af72cae6f6baaf7473da78279dc50b112f7fb68f93b5c3f29051c45' = 'MSIMG32.dll - fake DLL used for sideloading (HijackLoader-style)'
    '574a48166ab46ee5c65fe265dfeeb110a5534b1a4d2c3c443565ba56a858553b' = 'ISUIServices.dll - padded loader DLL (HijackLoader-style)'
    '5f99ffa5936e0cb30fd9d1c3a47b8ee49f870201f790e81997024380f3427abb' = 'Resource.bin - encrypted miner payload'
    'ce56cdc32c7bb0433a0993b8bf7dc4bd6155a0c8ebd352842adc1f8537b4d72c' = 'WindowsCodecs.dll - fake DLL sideloaded by a genuine Everything.exe (downloader/loader)'
    '9f7356e6aff96b90afe2310ce5ef7f7f28136b2bc5b321dcce24763fdb7b1d6a' = 'data.dat - encrypted payload read by the fake WindowsCodecs.dll'
  }
  Domains = @('backend-beta.com')
  IPs     = @('31.7.60.154')
}

# Windows programs malware likes to hide inside
$HighRiskHosts = @('cmd','more','msbuild','regasm','regsvcs','applaunch','installutil','aspnet_compiler','vbc','wscript','cscript','mshta','rundll32','regsvr32','notepad','dllhost','werfault','colorcpl','charmap','nslookup','attrib')
$BusyHosts     = @('svchost','conhost','explorer','dllhost','msiexec','taskhostw','wmiprvse')
$MinerNames    = @('xmrig','xmr-stak','nicehash','phoenixminer','t-rex','trex','lolminer','nbminer','gminer','teamredminer','ethminer','cpuminer','minerd','srbminer','nanominer')
$Masquerade    = @('svchost.exe','csrss.exe','lsass.exe','winlogon.exe','services.exe','smss.exe','spoolsv.exe','taskhostw.exe','dwm.exe','conhost.exe','explorer.exe','rundll32.exe','wininit.exe','lsm.exe','sihost.exe','ctfmon.exe')
$ScriptHosts   = @('powershell.exe','pwsh.exe','cmd.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe','conhost.exe','forfiles.exe','msiexec.exe')
$MinerPorts    = @(85, 1111, 2222, 3333, 3334, 4444, 5555, 6666, 7777, 8888, 9999, 10128, 14433, 14444, 20580, 45560, 45700)
$NormalPorts   = @(53, 80, 123, 443, 853, 993, 995, 465, 587, 5228, 5222, 5223, 3478, 3479, 3480, 3481, 4070, 8443, 9339, 19305)
$DocMagic      = @{
  '.xlsx'='504B'; '.docx'='504B'; '.pptx'='504B'; '.zip'='504B';
  '.pdf'='25504446'; '.png'='89504E47'; '.jpg'='FFD8'; '.jpeg'='FFD8';
  '.gif'='474946'; '.bmp'='424D'; '.tif'='49492A00|4D4D002A'; '.tiff'='49492A00|4D4D002A';
  '.doc'='D0CF11E0'; '.xls'='D0CF11E0'; '.ppt'='D0CF11E0'
}
$SideloadAllow = '^(vcruntime|msvcp|ucrtbase|api-ms-win|concrt|vccorlib|mfc|d3dcompiler|libcrypto|libssl|ffmpeg|libegl|libglesv2|vulkan-1|opengl32sw|dxcompiler|dxil)'
$SkipDirNames  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
@('workspaceStorage','globalStorage','History','logs','CachedData','CachedExtensionVSIXs','CachedProfilesData','Service Worker','IndexedDB','Local Storage','Session Storage','blob_storage','Crashpad','CrashDumps','.dartServer','WER','Explorer','Caches','Notifications','ActionCenterCache','locales','extensions','.vscode','Code','Cursor','Antigravity','Windsurf','node_modules','.git','User Data','Cache','Code Cache','GPUCache','npm-cache','pip','Package Cache','WinGet','Packages','assembly','INetCache','WebCache','Windows Defender','Microsoft\Windows Defender','Edge','Chrome','BraveSoftware','Mozilla','Docker','wsl','cache2','.cache','Yarn','pnpm','pnpm-cache') | ForEach-Object { [void]$SkipDirNames.Add($_) }

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
$findings = New-Object System.Collections.Generic.List[object]
$skipped  = New-Object System.Collections.Generic.List[string]
$sigCache = @{}
$script:sigClock = New-Object Diagnostics.Stopwatch; $script:sigCount = 0
$hashCandidates = New-Object System.Collections.Generic.HashSet[string]
$n = 0

function Hide-Personal([string]$s) {
  if (-not $s -or $NoMask) { return $s }
  if ($env:USERPROFILE) { $s = $s -ireplace [regex]::Escape($env:USERPROFILE), '%USERPROFILE%' }
  $s = $s -ireplace '([a-z]:\\Users\\)(?!Public\\|Default\\|All Users\\)[^\\"\s]+', '$1<user>'
  if ($env:COMPUTERNAME) {
    $s = $s -ireplace ('\b' + [regex]::Escape($env:COMPUTERNAME) + '\\' + [regex]::Escape($env:USERNAME) + '\b'), '<PC>\<user>'
    $s = $s -ireplace ('\b' + [regex]::Escape($env:COMPUTERNAME) + '\b'), '<PC>'
  }
  $s = $s -replace '[\w.+-]+@[\w-]+\.[\w.-]+', '<email>'
  return $s
}

function Add-Finding {
  param([string]$Category, [ValidateSet('red','yellow','green')][string]$Severity, [string]$Title,
        [string[]]$Evidence, [string]$Advice, [switch]$Ioc)
  $script:n++
  $ev = @($Evidence | Where-Object { $_ } | ForEach-Object { Hide-Personal ([string]$_) })
  $findings.Add([pscustomobject]@{
    id = ('F{0:000}' -f $script:n); category = $Category; severity = $Severity
    title = (Hide-Personal $Title); evidence = $ev; advice = $Advice; ioc = [bool]$Ioc
  })
}

$stepTimes = [ordered]@{}; $script:lastStep = $null; $script:stepClock = [Diagnostics.Stopwatch]::StartNew()
function Step([int]$i, [int]$of, [string]$msg) {
  if ($script:lastStep) { $stepTimes[$script:lastStep] = [math]::Round($script:stepClock.Elapsed.TotalSeconds, 1) }
  $script:lastStep = $msg; $script:stepClock.Restart()
  Write-Host ("  [{0,2}/{1}] {2}" -f $i, $of, $msg) -ForegroundColor DarkGray
}

# Offline signature check. Windows' usual check (Get-AuthenticodeSignature) can go online to
# download certificate revocation lists, which is slow and breaks our "no network" promise.
# This helper asks Windows to verify the file's own signature with revocation checks OFF and
# URL retrieval limited to the local cache. (PowerShell compiles it in memory; Windows may
# create and delete a temporary compiler file while doing so.)
$script:offlineSig = $false
try {
  Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class IsMyPcSig {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct FileInfo { public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }
  [StructLayout(LayoutKind.Sequential)]
  struct TrustData {
    public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice;
    public uint fdwRevocationChecks; public uint dwUnionChoice; public IntPtr pFile; public uint dwStateAction;
    public IntPtr hWVTStateData; public IntPtr pwszURLReference; public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
  }
  [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
  static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref TrustData data);
  public static int Check(string path) {
    var fi = new FileInfo { cbStruct = (uint)Marshal.SizeOf(typeof(FileInfo)), pcwszFilePath = path };
    IntPtr pFi = Marshal.AllocHGlobal(Marshal.SizeOf(fi));
    Marshal.StructureToPtr(fi, pFi, false);
    // UI none, no revocation, file subject, verify+close, flags: no network (cache only), no revocation, safer
    var td = new TrustData { cbStruct = (uint)Marshal.SizeOf(typeof(TrustData)), dwUIChoice = 2, fdwRevocationChecks = 0,
      dwUnionChoice = 1, pFile = pFi, dwStateAction = 1, dwProvFlags = 0x10 | 0x80 | 0x1000 };
    Guid g = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    int r = WinVerifyTrust(new IntPtr(-1), ref g, ref td);
    td.dwStateAction = 2; WinVerifyTrust(new IntPtr(-1), ref g, ref td);
    Marshal.FreeHGlobal(pFi);
    return r;
  }
}
'@
  $script:offlineSig = $true
} catch { }

function Get-Sig([string]$p) {
  if (-not $p) { return $null }
  if ($sigCache.ContainsKey($p)) { return $sigCache[$p] }
  $o = $null
  if (Test-Path -LiteralPath $p -PathType Leaf) {
    $script:sigClock.Start(); $script:sigCount++
    $status = $null; $signer = ''
    if ($script:offlineSig) {
      $r = [IsMyPcSig]::Check($p)
      switch ($r) {
        0                 { $status = 'Valid' }
        -2146869232       { $status = 'HashMismatch' }   # 0x80096010 TRUST_E_BAD_DIGEST
        -2146762496       { $status = $null }            # 0x800B0100 no embedded signature -> check catalogs below
        default           { $status = 'NotTrusted' }
      }
      if ($status -eq 'Valid' -or $status -eq 'NotTrusted') {
        try { $signer = ([Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($p).Subject -replace '^CN="?([^,"]+).*$', '$1') } catch { }
      }
    }
    if (-not $status) {
      # no embedded signature: Windows catalog check (fast for unsigned files)
      $s = Get-AuthenticodeSignature -LiteralPath $p
      $status = [string]$s.Status
      if ($s.SignerCertificate) { $signer = ($s.SignerCertificate.Subject -replace '^CN="?([^,"]+).*$', '$1') }
    }
    $script:sigClock.Stop()
    $o = [pscustomobject]@{ Status = $status; Signer = $signer }
  }
  $sigCache[$p] = $o
  return $o
}

function Get-TargetPath([string]$cmd) {
  if (-not $cmd) { return $null }
  $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
  if ($c.StartsWith('"')) { $c = ($c -split '"')[1] }
  elseif ($c -match '^(.+?\.(exe|dll|com|scr|bat|cmd|ps1|vbs|js|jse|hta|bin))(\s|,|$)') { $c = $Matches[1] }
  else { $c = ($c -split '\s')[0] }
  $c = $c -replace '^\\\?\?\\', ''
  if ($c -match '^\\SystemRoot\\') { $c = $c -replace '^\\SystemRoot', $env:windir }
  if ($c -match '^(?i)system32\\') { $c = Join-Path $env:windir $c }
  if ($c -notmatch '\\' -and $c) {
    $w = Get-Command $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($w) { $c = $w.Source }
  }
  return $c
}

function Test-UserWritable([string]$p) {
  if (-not $p) { return $false }
  return ($p -match '(?i)\\(AppData|ProgramData|Temp|Tmp|Users\\Public|Downloads|Desktop|Documents|Music|Videos|Pictures|Recycle)\\' -or
          ($env:TEMP -and $p.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase)))
}

function Test-ImitatesWindows([string]$name) {
  return ($name -match '(?i)(windows|microsoft|system|service|update|defender|security|host|svc|driver|wizard|runtime|helper|telemetry|svchost|msedge|onedrive)')
}

function Get-ScriptVerdict([string]$exe, [string]$argText) {
  # returns 'red', 'yellow' or $null for commands run through script hosts
  $leaf = [IO.Path]::GetFileName([string]$exe).ToLower()
  if ($ScriptHosts -notcontains $leaf) { return $null }
  $a = [string]$argText
  if ($a -match '(?i)(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|\biex\b|invoke-expression|https?://|bitsadmin|certutil.*-urlcache|javascript:|vbscript:)') { return 'red' }
  if ($a -match '(?i)(-w(indowstyle)?\s+h(idden)?|\\AppData\\|\\ProgramData\\|\\Temp\\|\\Users\\Public\\|\.vbs|\.js\b|\.jse|\.hta|\.ps1|\.bat)') { return 'yellow' }
  return $null
}

function Short([string]$s, [int]$max = 220) { if ($s -and $s.Length -gt $max) { return $s.Substring(0, $max) + '...' } return $s }

# ---------------------------------------------------------------------------
Write-Host ''
Write-Host "  ismypchacked scanner v$Version" -ForegroundColor Cyan
Write-Host '  Read-only: nothing is changed, deleted, stopped or uploaded.' -ForegroundColor Cyan
if (-not $isAdmin) { Write-Host '  Tip: run as Administrator to also check Defender exclusions.' -ForegroundColor DarkYellow }
Write-Host ''
$TOTAL = 11

# ---------------------------------------------------------------------------
# 1. System snapshot
# ---------------------------------------------------------------------------
Step 1 $TOTAL 'System snapshot'
$os   = Get-CimInstance Win32_OperatingSystem
$mem  = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory
$cs   = Get-CimInstance Win32_ComputerSystem
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"
$fast = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power').HiberbootEnabled
$ramTotal = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
$ramUsedPct = 0
if ($os.TotalVisibleMemorySize) { $ramUsedPct = [math]::Round(100 * (1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize)) }
$commitGB = [math]::Round($mem.CommittedBytes / 1GB, 1)
$limitGB  = [math]::Round($mem.CommitLimit / 1GB, 1)
$freeGB   = [math]::Round($disk.FreeSpace / 1GB, 1)
$sizeGB   = [math]::Round($disk.Size / 1GB, 1)
$uptimeH  = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)

$system = [ordered]@{
  os = "$($os.Caption) (build $($os.BuildNumber))"; arch = $os.OSArchitecture
  cpuCores = [int]$cs.NumberOfLogicalProcessors
  uptimeHours = $uptimeH; fastStartup = ($fast -eq 1)
  ramTotalGB = $ramTotal; ramUsedPct = $ramUsedPct
  commitGB = $commitGB; commitLimitGB = $limitGB
  diskFreeGB = $freeGB; diskTotalGB = $sizeGB
}

$c = 'System health'
if ($sizeGB -gt 0 -and ($freeGB / $sizeGB) -lt 0.10) {
  Add-Finding $c yellow "Low disk space: $freeGB GB free of $sizeGB GB" @("Drive $($env:SystemDrive)") 'Clear package caches, old app versions and the Windows Update download cache. Malware sometimes hides huge padded files - see Suspicious files below.'
}
if ($ramUsedPct -ge 85) {
  Add-Finding $c yellow "RAM is $ramUsedPct% used" @("$ramTotal GB installed") 'Check Top processes in this report. A Windows program (cmd.exe, svchost.exe) near the top is a red flag.'
}
if ($limitGB -gt 0 -and ($commitGB / $limitGB) -ge 0.85) {
  Add-Finding $c yellow "Committed memory is high: $commitGB of $limitGB GB" @() 'Something has reserved a lot of memory. Miners injected into Windows programs often do this.'
}

# ---------------------------------------------------------------------------
# 2. Processes (CPU sampled over 5 seconds)
# ---------------------------------------------------------------------------
Step 2 $TOTAL 'Running programs (5 second CPU sample)'
$c = 'Processes'
$cores = [math]::Max(1, [int]$cs.NumberOfLogicalProcessors)
$raw1 = Get-CimInstance Win32_PerfRawData_PerfProc_Process | Where-Object { $_.Name -notin '_Total','Idle' }
Start-Sleep -Seconds 5
$raw2 = Get-CimInstance Win32_PerfRawData_PerfProc_Process | Where-Object { $_.Name -notin '_Total','Idle' }
$before = @{}; foreach ($r in $raw1) { $before[[int]$r.IDProcess] = $r }
$wproc = @{}; foreach ($p in (Get-CimInstance Win32_Process)) { $wproc[[int]$p.ProcessId] = $p }

$procs = foreach ($r in $raw2) {
  $id = [int]$r.IDProcess
  $cpu = 0
  if ($before.ContainsKey($id)) {
    $b = $before[$id]
    $dt = [double]($r.Timestamp_Sys100NS - $b.Timestamp_Sys100NS)
    if ($dt -gt 0) { $cpu = [math]::Round(100 * ([double]($r.PercentProcessorTime - $b.PercentProcessorTime)) / $dt / $cores, 1) }
  }
  $w = $wproc[$id]
  [pscustomobject]@{
    pid = $id; name = ($r.Name -replace '#\d+$', ''); cpu = [math]::Max(0, $cpu)
    privateMB = [math]::Round($r.PrivateBytes / 1MB); threads = [int]$r.ThreadCount
    path = $w.ExecutablePath; cmd = $w.CommandLine; ppid = [int]$w.ParentProcessId
  }
}
$top = $procs | Sort-Object privateMB -Descending | Select-Object -First 8
$system.topProcesses = @($top | ForEach-Object { [ordered]@{ name = $_.name; privateMB = $_.privateMB; cpuPct = $_.cpu; threads = $_.threads } })
$system.topCpu = @($procs | Sort-Object cpu -Descending | Select-Object -First 5 | ForEach-Object { [ordered]@{ name = $_.name; cpuPct = $_.cpu } })

$procHits = 0
foreach ($p in $procs) {
  $nm = $p.name.ToLower()
  $pathText = $p.path
  if (-not $pathText) { $pathText = '(path hidden - usually means it runs as Administrator)' }
  $ev = @("PID $($p.pid), $($p.privateMB) MB private memory, $($p.threads) threads, $($p.cpu)% CPU", "Path: $pathText", ("Command line: " + (Short $p.cmd)))
  $parentAlive = $wproc.ContainsKey($p.ppid)

  if ($MinerNames | Where-Object { $nm -like "*$_*" }) {
    Add-Finding $c red "Crypto-miner program running: $($p.name)" $ev 'This is mining software. If you did not install it on purpose, treat the PC as infected.'; $procHits++; continue
  }
  if ($HighRiskHosts -contains $nm) {
    $heavy = ($p.privateMB -gt 150 -or $p.cpu -gt 15 -or ($nm -eq 'cmd' -and ($p.privateMB -gt 60 -or $p.threads -gt 6)))
    if ($heavy) {
      if (-not $parentAlive) { $ev += 'Its parent process no longer exists' }
      Add-Finding $c red "Windows program '$($p.name).exe' is using unusual resources" $ev "A normal $($p.name).exe uses a few MB and almost no CPU. This pattern matches malware injected into a trusted Windows program (process hollowing) - the XMRig miner in the ismypchacked case hid in cmd.exe using 2.4 GB." ; $procHits++; continue
    }
  }
  if ($BusyHosts -contains $nm -and $p.cpu -gt 30) {
    Add-Finding $c yellow "System process '$($p.name).exe' is using $($p.cpu)% CPU" $ev 'Can be a Windows update or indexing. If it stays high for hours while idle, investigate.'; $procHits++
  }
  if ($p.path -and (Test-UserWritable $p.path) -and ($Masquerade -contains ([IO.Path]::GetFileName($p.path).ToLower()))) {
    Add-Finding $c red "Fake Windows process running from a user folder: $([IO.Path]::GetFileName($p.path))" $ev 'Real Windows processes never run from AppData, ProgramData or Temp.'; $procHits++
  }
}
# Unsigned programs running from user folders
$seen = @{}
foreach ($p in $procs) {
  if (-not $p.path -or $seen.ContainsKey($p.path) -or -not (Test-UserWritable $p.path)) { continue }
  $seen[$p.path] = 1
  if ((New-Object IO.FileInfo $p.path).Length -gt 80MB) { continue }   # big apps: signature hashing is slow; droppers are small
  $s = Get-Sig $p.path
  if ($s -and $s.Status -eq 'HashMismatch') {
    Add-Finding $c red "Tampered signed program running: $([IO.Path]::GetFileName($p.path))" @("Path: $($p.path)", 'Signature: HashMismatch (file was modified after signing)') 'A broken signature means the file was altered. Common in cracked software.'; $procHits++
  } elseif ($s -and $s.Status -ne 'Valid') {
    Add-Finding $c yellow "Unsigned program running from a user folder: $([IO.Path]::GetFileName($p.path))" @("Path: $($p.path)", "Signature: $($s.Status)", "CPU $($p.cpu)%, $($p.privateMB) MB") 'Many small tools are unsigned and harmless. Check you recognise it.'; $procHits++
    [void]$hashCandidates.Add($p.path)
  }
}
if ($procHits -eq 0) { Add-Finding $c green 'No suspicious running programs' @("Checked $(@($procs).Count) processes") '' }

# ---------------------------------------------------------------------------
# 3. Scheduled tasks
# ---------------------------------------------------------------------------
Step 3 $TOTAL 'Scheduled tasks'
$c = 'Scheduled tasks'
$taskHits = 0
$tasks = Get-ScheduledTask
foreach ($t in $tasks) {
  $isIocTask = $IOC.Tasks -contains $t.TaskName
  foreach ($a in @($t.Actions)) {
    if (-not $a.Execute) { continue }
    $exe = Get-TargetPath $a.Execute
    $full = "$($a.Execute) $($a.Arguments)".Trim()
    $hidden = [bool]$t.Settings.Hidden
    $highest = ($t.Principal.RunLevel -eq 'Highest')
    $ev = @("Task: $($t.TaskPath)$($t.TaskName)", "Runs: $(Short $full)", "Hidden: $hidden, Highest privileges: $highest, State: $($t.State)")
    if ($t.Author) { $ev += "Author: $($t.Author)" }
    if ($isIocTask) {
      Add-Finding $c red "Known malware task: '$($t.TaskName)'" $ev 'This exact task name was used by the miner/loader in the ismypchacked case. Disable it, then remove the files it runs.' -Ioc; $taskHits++; break
    }
    $sv = Get-ScriptVerdict $exe $a.Arguments
    if ($sv) {
      $title = "Scheduled task runs a script: '$($t.TaskName)'"
      if ($sv -eq 'red') { $title = "Scheduled task runs a hidden/downloading script: '$($t.TaskName)'" }
      Add-Finding $c $sv $title $ev 'Malware often uses PowerShell/cmd/mshta tasks to download or decode payloads. Check the script it runs.'; $taskHits++
      continue
    }
    if (Test-UserWritable $exe) {
      $s = Get-Sig $exe
      if ($s -and $s.Status -eq 'Valid') { continue }
      $ev += "Signature: $(if ($s) { $s.Status } else { 'file missing' })"
      if (-not $s) { continue }
      [void]$hashCandidates.Add($exe)
      if ($hidden -or $highest -or (Test-ImitatesWindows $t.TaskName)) {
        Add-Finding $c red "Suspicious task: '$($t.TaskName)' runs an unsigned program from a user folder" $ev 'Hidden or high-privilege tasks with Windows-sounding names that run unsigned programs from AppData/ProgramData are the classic miner/loader setup.'; $taskHits++
      } else {
        Add-Finding $c yellow "Task '$($t.TaskName)' runs an unsigned program from a user folder" $ev 'Could be a small legit updater. Check you recognise it.'; $taskHits++
      }
    }
  }
}
if ($taskHits -eq 0) { Add-Finding $c green 'No suspicious scheduled tasks' @("Checked $(@($tasks).Count) tasks") '' }

# ---------------------------------------------------------------------------
# 4. Startup entries (Run keys + Startup folders)
# ---------------------------------------------------------------------------
Step 4 $TOTAL 'Startup entries'
$c = 'Startup entries'
$runHits = 0; $runCount = 0
$runKeys = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
)
$entries = @()
foreach ($k in $runKeys) {
  $props = Get-ItemProperty $k
  if (-not $props) { continue }
  $approvedKey = if ($k -like 'HKCU*') { 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' } else { 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' }
  $approved = Get-ItemProperty $approvedKey
  foreach ($pp in $props.PSObject.Properties) {
    if ($pp.Name -like 'PS*') { continue }
    $enabled = $true
    $flag = $approved.($pp.Name)
    if ($flag -is [byte[]] -and $flag.Length -gt 0 -and ($flag[0] % 2) -eq 1) { $enabled = $false }
    $entries += [pscustomobject]@{ Where = ($k -replace ':', ''); Name = $pp.Name; Cmd = [string]$pp.Value; Enabled = $enabled }
  }
}
foreach ($sf in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
  foreach ($f in (Get-ChildItem -LiteralPath $sf -File -Force)) {
    if ($f.Name -eq 'desktop.ini') { continue }
    $target = $f.FullName
    if ($f.Extension -eq '.lnk') {
      $sh = New-Object -ComObject WScript.Shell
      $lnk = $sh.CreateShortcut($f.FullName)
      $target = "`"$($lnk.TargetPath)`" $($lnk.Arguments)"
    }
    $entries += [pscustomobject]@{ Where = 'Startup folder'; Name = $f.Name; Cmd = $target; Enabled = $true }
  }
}
foreach ($e in $entries) {
  $runCount++
  $exe = Get-TargetPath $e.Cmd
  $argStr = ''
  if ($exe -and $e.Cmd.Length -gt $exe.Length) { $argStr = $e.Cmd }
  $ev = @("$($e.Where) -> $($e.Name)", "Runs: $(Short $e.Cmd)", "Enabled: $($e.Enabled)")
  $sv = Get-ScriptVerdict $exe $argStr
  if ($sv) {
    if (-not $e.Enabled -and $sv -eq 'red') { $sv = 'yellow' }
    Add-Finding $c $sv "Startup entry runs a script: '$($e.Name)'" $ev 'Startup scripts that download, decode or hide windows are a common malware trick.'; $runHits++; continue
  }
  if (Test-UserWritable $exe) {
    $s = Get-Sig $exe
    if (-not $s -or $s.Status -eq 'Valid') { continue }
    [void]$hashCandidates.Add($exe)
    $ev += "Signature: $($s.Status)"
    $sev = 'yellow'
    if ($e.Enabled -and ((Test-ImitatesWindows $e.Name) -or $s.Status -eq 'HashMismatch')) { $sev = 'red' }
    Add-Finding $c $sev "Startup entry '$($e.Name)' runs an unsigned program from a user folder" $ev 'Check you recognise it. Unsigned programs with Windows-sounding names that start with Windows are suspicious.'; $runHits++
  }
}
if ($runHits -eq 0) { Add-Finding $c green 'No suspicious startup entries' @("Checked $runCount entries") '' }

# ---------------------------------------------------------------------------
# 5. Services and drivers
# ---------------------------------------------------------------------------
Step 5 $TOTAL 'Services and drivers'
$c = 'Services & drivers'
$svcHits = 0
$services = Get-CimInstance Win32_Service
foreach ($s in $services) {
  $exe = Get-TargetPath $s.PathName
  if (-not $exe) { continue }
  $ev = @("Service: $($s.Name) ($($s.DisplayName))", "Runs: $(Short $s.PathName)", "Start: $($s.StartMode), State: $($s.State)")
  $sv = Get-ScriptVerdict $exe $s.PathName
  if ($sv) { Add-Finding $c $sv "Service runs a script: $($s.Name)" $ev 'Services should run real programs, not scripts.'; $svcHits++; continue }
  if (Test-UserWritable $exe) {
    $sig = Get-Sig $exe
    if ($sig -and $sig.Status -eq 'Valid') { continue }
    if (-not $sig) { continue }
    [void]$hashCandidates.Add($exe)
    $ev += "Signature: $($sig.Status)"
    Add-Finding $c red "Service runs an unsigned program from a user folder: $($s.Name)" $ev 'Services run with full system rights. Unsigned ones in AppData/ProgramData/Temp are a strong malware sign.'; $svcHits++
  }
}
$drivers = Get-CimInstance Win32_SystemDriver
foreach ($d in $drivers) {
  $p = Get-TargetPath $d.PathName
  if (-not $p) { continue }
  $ev = @("Driver: $($d.Name) ($($d.DisplayName))", "File: $p", "State: $($d.State)")
  if ($d.Name -match '(?i)winring0' -or $p -match '(?i)winring0') {
    Add-Finding $c yellow "WinRing0 driver found: $($d.Name)" $ev 'Miners load WinRing0 to tune your CPU. Some hardware-monitor and fan tools use it too - check you have one installed.'; $svcHits++; continue
  }
  if (Test-UserWritable $p) {
    $sig = Get-Sig $p
    $ev += "Signature: $(if ($sig) { $sig.Status } else { 'file missing' })"
    Add-Finding $c red "Kernel driver loaded from a user folder: $($d.Name)" $ev 'Legit drivers live in C:\Windows\System32\drivers. A driver in AppData/ProgramData/Temp is a serious red flag.'; $svcHits++
  }
}
if ($svcHits -eq 0) { Add-Finding $c green 'No suspicious services or drivers' @("Checked $(@($services).Count) services and $(@($drivers).Count) drivers") '' }

# ---------------------------------------------------------------------------
# 6. Hijacks: IFEO, WMI subscriptions, piracy activators
# ---------------------------------------------------------------------------
Step 6 $TOTAL 'Program hijacks (IFEO, WMI) and activators'
$c = 'Hijacks'
$hjHits = 0
foreach ($k in (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
  $v = Get-ItemProperty $k.PSPath
  $name = $k.PSChildName
  if ($v.Debugger -or $v.VerifierDlls) {
    $ev = @("Program: $name")
    if ($v.Debugger)     { $ev += "Debugger: $($v.Debugger)" }
    if ($v.VerifierDlls) { $ev += "VerifierDlls: $($v.VerifierDlls)" }
    if ($name -ieq 'SppExtComObj.exe') {
      Add-Finding $c red 'Pirated Windows/Office activator (KMS) hook found' $ev 'KMS activators hijack the Windows licensing process. They often arrive with, or are, malware. Remove the activator and use a genuine licence.'
    } else {
      Add-Finding $c red "Program launch hijack (IFEO) on $name" $ev 'Image File Execution Options can make Windows run something else whenever this program starts. Malware uses it to hide or to block security tools.'
    }
    $hjHits++
  }
}
if ($isAdmin) {
  $cons = Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer
  foreach ($w in $cons) {
    $cls = $w.CimClass.CimClassName
    if ($cls -in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
      $what = $w.CommandLineTemplate
      if (-not $what) { $what = Short $w.ScriptText }
      Add-Finding $c red "WMI persistence: $($w.Name)" @("Type: $cls", "Runs: $(Short $what)") 'WMI event consumers are a stealthy way to run code at boot. Few legit apps use them.'; $hjHits++
    }
  }
} else { $skipped.Add('WMI event subscriptions (needs Administrator)') }
$kms = @("$env:windir\KMSAutoS", "$env:ProgramData\KMSAutoS", "$env:windir\System32\SECOH-QAD.exe", "$env:windir\System32\SECOH-QAD.dll", "$env:windir\AAct_Tools", "$env:ProgramData\KMSAuto")
foreach ($p in $kms) { if (Test-Path -LiteralPath $p) { Add-Finding $c yellow "Pirated activation tool files: $([IO.Path]::GetFileName($p))" @($p) 'KMS/activator tools are piracy tools and a common malware carrier.'; $hjHits++ } }
foreach ($t in ($tasks | Where-Object { $_.TaskName -match '(?i)(autokms|kmsauto|kms_vl|aact|kmspico)' })) {
  Add-Finding $c yellow "Activator task: $($t.TaskName)" @("$($t.TaskPath)$($t.TaskName)") 'Pirated activation renews itself through this task.'; $hjHits++
}
if ($hjHits -eq 0) { Add-Finding $c green 'No program hijacks or activators found' @('Image File Execution Options, activator files' + $(if ($isAdmin) { ', WMI subscriptions' } else { '' })) '' }

# ---------------------------------------------------------------------------
# 7. Microsoft Defender
# ---------------------------------------------------------------------------
Step 7 $TOTAL 'Microsoft Defender'
$c = 'Defender'
$defHits = 0
$av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { $_.displayName })
$st = Get-MpComputerStatus
$def = [ordered]@{ products = $av; realtime = $null; tamper = $null; signatureAgeDays = $null; mode = $null; exclusions = $null; threatsInHistory = $null }
$thirdParty = @($av | Where-Object { $_ -notmatch 'Defender' }).Count -gt 0
if ($st) {
  $def.realtime = [bool]$st.RealTimeProtectionEnabled
  $def.tamper   = [bool]$st.IsTamperProtected
  $def.signatureAgeDays = [int]$st.AntivirusSignatureAge
  $def.mode     = [string]$st.AMRunningMode
  if (-not $st.RealTimeProtectionEnabled -and -not $thirdParty) {
    Add-Finding $c red 'Defender real-time protection is OFF' @("Antivirus products: $($av -join ', ')") 'Malware often switches it off. Turn it back on in Windows Security > Virus & threat protection.'; $defHits++
  }
  if (-not $st.IsTamperProtected -and -not $thirdParty) {
    Add-Finding $c yellow 'Defender Tamper Protection is off' @() 'Tamper Protection stops malware from changing Defender settings. Turn it on in Windows Security > Virus & threat protection settings.'; $defHits++
  }
  if ($st.AntivirusSignatureAge -gt 3 -and -not $thirdParty) {
    Add-Finding $c yellow "Defender definitions are $($st.AntivirusSignatureAge) days old" @() 'Run Windows Update or click Check for updates in Windows Security.'; $defHits++
  }
  $threats = @(Get-MpThreat)
  $def.threatsInHistory = $threats.Count
  if ($threats.Count -gt 0) {
    Add-Finding $c yellow "Defender has detected $($threats.Count) threat(s) on this PC before" @($threats | Select-Object -First 8 | ForEach-Object { "$($_.ThreatName) (resources: $(Short (($_.Resources) -join '; ') 140))" }) 'Check Windows Security > Protection history that each was removed. Repeat detections of the same threat mean something keeps reinstalling it.'; $defHits++
  }
} else { $skipped.Add('Defender status (Defender not available - another antivirus may be in charge)') }

$pref = Get-MpPreference
$exPaths = @($pref.ExclusionPath | Where-Object { $_ }); $exProcs = @($pref.ExclusionProcess | Where-Object { $_ }); $exExts = @($pref.ExclusionExtension | Where-Object { $_ })
$exAll = @($exPaths + $exProcs + $exExts)
if (-not $pref -or ($exAll | Where-Object { $_ -match 'N/A|administrator' })) {
  $skipped.Add('Defender exclusions (run as Administrator - the #1 trick miners use to stay hidden)')
} else {
  $def.exclusions = $exAll.Count
  $riskPath = '(?i)(^[a-z]:\\?$|\\Windows(\\|$)|System32|SysWOW64|\\AppData|\\ProgramData|\\Temp(\\|$)|\\Users\\Public|\\Downloads|cmd\.exe|powershell|\.exe$)'
  $riskProc = '(?i)^(.*\\)?(cmd|powershell|pwsh|rundll32|regsvr32|mshta|wscript|cscript|svchost|explorer|conhost|msbuild|dllhost|notepad)(\.exe)?$'
  $riskExt  = '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|js|scr|com|bin|tmp)$'
  foreach ($x in $exPaths) {
    $iocHit = $false; foreach ($ip in $IOC.Paths) { if ($ip -like "$x*" -or $x -like "$ip*") { $iocHit = $true } }
    if ($iocHit) { Add-Finding $c red "Defender exclusion for a known malware folder: $x" @("Exclusion path: $x") 'Remove it in Windows Security > Virus & threat protection > Manage settings > Exclusions.' -Ioc }
    elseif ($x -match $riskPath) { Add-Finding $c red "Risky Defender exclusion: $x" @("Exclusion path: $x") 'Malware adds exclusions so Defender never scans it. If you did not add this, remove it.' }
    else { Add-Finding $c yellow "Defender exclusion: $x" @("Exclusion path: $x") 'Make sure you added this yourself (dev folders are common). Anything you do not recognise, remove.' }
    $defHits++
  }
  foreach ($x in $exProcs) {
    if ($x -match $riskProc) { Add-Finding $c red "Defender ignores the Windows program: $x" @("Exclusion process: $x") 'No normal setup excludes a Windows program. The miner in the ismypchacked case excluded cmd.exe this way. Remove it.' }
    else { Add-Finding $c yellow "Defender process exclusion: $x" @("Exclusion process: $x") 'Make sure you added this yourself.' }
    $defHits++
  }
  foreach ($x in $exExts) {
    if ($x -match $riskExt) { Add-Finding $c red "Defender ignores every '$x' file" @("Exclusion extension: $x") 'Excluding a program file type blinds Defender completely. Remove it.' }
    else { Add-Finding $c yellow "Defender extension exclusion: $x" @("Exclusion extension: $x") 'Make sure you added this yourself.' }
    $defHits++
  }
}
if ($defHits -eq 0) { Add-Finding $c green 'Defender is on and up to date' @("Real-time: $($def.realtime), Tamper protection: $($def.tamper), Definitions: $($def.signatureAgeDays) day(s) old" + $(if ($def.exclusions -ne $null) { ", Exclusions: $($def.exclusions)" } else { '' })) '' }
$system.defender = $def

# ---------------------------------------------------------------------------
# 8. Network
# ---------------------------------------------------------------------------
Step 8 $TOTAL 'Network connections, hosts file, DNS cache'
$c = 'Network'
$netHits = 0
$procById = @{}; foreach ($p in $procs) { $procById[$p.pid] = $p }
$conns = @(Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0|::$)' })
$groups = $conns | Group-Object { "$($_.OwningProcess)|$($_.RemotePort)" }
foreach ($g in $groups) {
  $x = $g.Group[0]
  $pn = '(unknown)'; if ($procById.ContainsKey([int]$x.OwningProcess)) { $pn = $procById[[int]$x.OwningProcess].name }
  $ev = @("Process: $pn (PID $($x.OwningProcess))", "Remote: $($x.RemoteAddress):$($x.RemotePort) ($($g.Count) connection(s))")
  if ($IOC.IPs -contains $x.RemoteAddress) {
    Add-Finding $c red "Connected to a known mining server: $($x.RemoteAddress)" $ev 'This IP hosted the miner pool in the ismypchacked case. Block it in Windows Firewall and remove the malware.' -Ioc; $netHits++; continue
  }
  if ($HighRiskHosts -contains $pn.ToLower()) {
    Add-Finding $c red "Windows program '$pn.exe' has an internet connection" $ev "$pn.exe rarely needs the internet. Combined with high CPU/RAM this is a miner or stealer talking to its server."; $netHits++; continue
  }
  if ($MinerPorts -contains [int]$x.RemotePort) {
    Add-Finding $c yellow "Connection on a port often used by mining pools: $($x.RemotePort)" $ev 'Check which program this is. Mining pools commonly listen on ports like 3333, 4444, 5555, 14444 - the ismypchacked miner used port 85.'; $netHits++
  }
}
$hostsFile = Join-Path $env:windir 'System32\drivers\etc\hosts'
$hostLines = @(Get-Content -LiteralPath $hostsFile | Where-Object { $_ -and $_ -notmatch '^\s*#' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' })
$secSites = '(?i)(microsoft|windowsupdate|update\.microsoft|defender|smartscreen|virustotal|malwarebytes|kaspersky|eset|avast|avg|bitdefender|norton|mcafee|sophos|trendmicro|hybrid-analysis)'
$blocked = @($hostLines | Where-Object { $_ -match $secSites })
if ($blocked.Count) { Add-Finding $c red 'Hosts file blocks security or update websites' @($blocked | Select-Object -First 10) 'Malware blocks antivirus and Windows Update sites this way. Remove those lines from C:\Windows\System32\drivers\etc\hosts (needs admin).'; $netHits++ }
$iocHostsAll = @($hostLines | Where-Object { $l = $_; $IOC.Domains | Where-Object { $l -match [regex]::Escape($_) } })
$sinkholed = @($iocHostsAll | Where-Object { $_ -match '^\s*(0\.0\.0\.0|127\.\d+\.\d+\.\d+|::1?)\s' })
$iocHosts  = @($iocHostsAll | Where-Object { $sinkholed -notcontains $_ })
if ($sinkholed.Count) { Add-Finding $c green 'Known malware domain is blocked in your hosts file' @($sinkholed) 'Good - this line stops the PC reaching the mining server. Keep it.' }
if ($iocHosts.Count) { Add-Finding $c red 'Hosts file mentions a known malware domain' @($iocHosts) 'Remove the line and the malware that added it.' -Ioc; $netHits++ }
$other = @($hostLines | Where-Object { $_ -notmatch $secSites -and $sinkholed -notcontains $_ })
if ($other.Count -gt 0 -and $other.Count -le 30) { Add-Finding $c yellow "Hosts file has $($other.Count) custom line(s)" @($other | Select-Object -First 10) 'Often added by dev tools, ad-blockers or pirated software (to block licence checks). Check you recognise them.'; $netHits++ }
elseif ($other.Count -gt 30) { Add-Finding $c yellow "Hosts file has $($other.Count) custom lines (looks like an ad-block list)" @($other | Select-Object -First 5) 'Big lists are usually ad-blockers. Fine if you installed one.'; $netHits++ }
$dns = @(Get-DnsClientCache | Where-Object { $e = $_.Entry; $_.Data -and $_.Data -notmatch '^(0\.0\.0\.0|127\.|::1?$)' -and ($IOC.Domains | Where-Object { $e -like "*$_" }) })
if ($dns.Count) { Add-Finding $c red 'This PC recently looked up a known malware domain' @($dns | Select-Object -ExpandProperty Entry -Unique) 'Something on this PC contacted the mining infrastructure from the ismypchacked case.' -Ioc; $netHits++ }
if ($netHits -eq 0) { Add-Finding $c green 'No suspicious network activity' @("Checked $($conns.Count) live connections, hosts file and DNS cache") '' }

# ---------------------------------------------------------------------------
# 9. Suspicious files in user-writable folders
# ---------------------------------------------------------------------------
Step 9 $TOTAL 'Hidden files in AppData, ProgramData, Temp (this takes the longest)'
$c = 'Suspicious files'
$fileHits = 0; $filesSeen = 0; $maxFiles = 200000; $maxDepth = 3
$roots = @($env:LOCALAPPDATA, $env:APPDATA, $env:ProgramData, $env:TEMP, $env:PUBLIC) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
$sys32 = Join-Path $env:windir 'System32'
$queue = New-Object System.Collections.Generic.Queue[object]
foreach ($r in $roots) { $queue.Enqueue(@($r, 0)) }
while ($queue.Count -gt 0 -and $filesSeen -lt $maxFiles) {
  $item = $queue.Dequeue(); $dir = $item[0]; $depth = $item[1]
  $files = @(); $subs = @()
  try { $files = [IO.Directory]::GetFiles($dir) } catch { }
  try { $subs = [IO.Directory]::GetDirectories($dir) } catch { }
  $filesSeen += $files.Count
  if ($depth -lt $maxDepth) {
    foreach ($s in $subs) {
      $leaf = [IO.Path]::GetFileName($s)
      if ($SkipDirNames.Contains($leaf)) { continue }
      try { if (([IO.File]::GetAttributes($s) -band [IO.FileAttributes]::ReparsePoint)) { continue } } catch { continue }
      $queue.Enqueue(@($s, $depth + 1))
    }
  }
  $pe = New-Object System.Collections.Generic.List[string]
  foreach ($x in $files) { if ($x.EndsWith('.exe', [StringComparison]::OrdinalIgnoreCase) -or $x.EndsWith('.dll', [StringComparison]::OrdinalIgnoreCase)) { $pe.Add($x) } }
  if ($pe.Count -eq 0) { continue }
  foreach ($f in $files) {
    $ext = [IO.Path]::GetExtension($f).ToLower()
    $leaf = [IO.Path]::GetFileName($f)
    $fi = New-Object IO.FileInfo $f
    # Fake documents/images sitting next to programs
    if ($DocMagic.ContainsKey($ext) -and $fi.Length -gt 0) {
      $hex = ''
      try { $fs = [IO.File]::OpenRead($f); $buf = New-Object byte[] 4; $null = $fs.Read($buf, 0, 4); $fs.Close(); $hex = ($buf | ForEach-Object { $_.ToString('X2') }) -join '' } catch { }
      if ($hex -and $hex -notmatch ('^(' + $DocMagic[$ext] + ')')) {
        Add-Finding $c red "Fake $ext file next to programs: $leaf" @("File: $f", "Size: $([math]::Round($fi.Length/1KB)) KB", "First bytes: $hex (a real $ext starts with $($DocMagic[$ext]))", "Folder holds: $(($pe | ForEach-Object { [IO.Path]::GetFileName($_) } | Select-Object -First 6) -join ', ')") 'A document or image that is not really one, beside .exe/.dll files, is how loaders hide encrypted payloads (the ismypchacked loader used foretoken.xlsx and keystone.tif).'
        $fileHits++
        foreach ($p in $pe) { [void]$hashCandidates.Add($p) }
      }
    }
    if ($ext -ne '.exe' -and $ext -ne '.dll') { continue }
    # Windows process names outside Windows
    if ($Masquerade -contains $leaf.ToLower()) {
      $sig = Get-Sig $f
      if (-not $sig -or $sig.Status -ne 'Valid' -or $sig.Signer -notmatch 'Microsoft') {
        Add-Finding $c red "Fake Windows file: $leaf in a user folder" @("File: $f", "Signature: $(if ($sig) { $sig.Status } else { '?' }) $(if ($sig) { $sig.Signer })") 'Real copies of this Windows file only live in C:\Windows. This is almost always malware.'; $fileHits++; [void]$hashCandidates.Add($f)
      }
    }
    # Huge padded executables (to dodge antivirus upload/scan limits)
    if ($fi.Length -gt 300MB) {
      $sig = Get-Sig $f
      if (-not $sig -or $sig.Status -ne 'Valid') {
        Add-Finding $c red "Huge unsigned program file: $leaf ($([math]::Round($fi.Length/1MB)) MB)" @("File: $f", "Signature: $(if ($sig) { $sig.Status } else { '?' })") 'Malware pads files to hundreds of MB so antivirus skips them (the ismypchacked loader DLL was 706 MB).'; $fileHits++
      }
    }
    # DLL sideloading: system-named DLL that isn't signed, beside a signed program
    if ($ext -eq '.dll' -and $leaf -notmatch $SideloadAllow -and (Test-Path -LiteralPath (Join-Path $sys32 $leaf))) {
      $sig = Get-Sig $f
      if ($sig -and $sig.Status -ne 'Valid') {
        $signedExe = $null
        foreach ($cand in ($pe | Where-Object { $_ -match '(?i)\.exe$' } | Sort-Object { (New-Object IO.FileInfo $_).Length })) {
          if ((New-Object IO.FileInfo $cand).Length -gt 120MB) { break }
          $s2 = Get-Sig $cand
          if ($s2 -and $s2.Status -eq 'Valid') { $signedExe = $cand; break }
        }
        if ($signedExe) {
          $sev = 'yellow'; if ($fi.Length -lt 100KB) { $sev = 'red' }
          Add-Finding $c $sev "Possible DLL sideloading: unsigned $leaf beside a signed program" @("DLL: $f ($([math]::Round($fi.Length/1KB)) KB, $($sig.Status))", "Signed program: $([IO.Path]::GetFileName($signedExe)) ($((Get-Sig $signedExe).Signer))") 'Attackers drop a fake copy of a Windows DLL next to a genuine signed program so the program loads their code (the ismypchacked loader used a 3 KB MSIMG32.dll beside ISDbg.exe).'; $fileHits++
          [void]$hashCandidates.Add($f)
        }
      }
    }
  }
}
if ($filesSeen -ge $maxFiles) { $skipped.Add("File scan stopped after $maxFiles files") }
if ($fileHits -eq 0) { Add-Finding $c green 'No hidden payloads or fake files found' @("Scanned $filesSeen files in AppData, ProgramData, Temp and Public (3 folders deep)") '' }

# ---------------------------------------------------------------------------
# 10. Piracy traces
# ---------------------------------------------------------------------------
Step 10 $TOTAL 'Cracked software traces'
$c = 'Piracy traces'
$crackRx = '(?i)(crack|keygen|patcher|activator|kmspico|kms[_ ]?auto|kms_vl|repack|getintopc|fitgirl|dodi|skidrow|codex|igg-?games|steamunlocked|serial[_ -]?key|setup_install|pre-?activated|\bpatch(ed)?\b|\bportable\b.*(adobe|office|photoshop|premiere)|(adobe|photoshop|premiere|illustrator|lightroom|office|idm|filmora|capcut).*(full|cracked|free)\b)'
$hits = @()
foreach ($r in @([Environment]::GetFolderPath('UserProfile') + '\Downloads', [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments'))) {
  $hits += Get-ChildItem -LiteralPath $r -Recurse -Depth 2 -Force | Where-Object { $_.Name -match $crackRx } | Select-Object -First 25
}
if ($hits.Count) {
  Add-Finding $c yellow "Found $($hits.Count) file(s) or folder(s) that look like cracked software" @($hits | Select-Object -First 12 | ForEach-Object { $_.FullName }) 'Cracked installers are the #1 way miners and stealers get in (the ismypchacked infection came from a cracked Adobe installer). Delete them and uninstall the cracked apps.'
}
$hist = (Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt')
if (Test-Path -LiteralPath $hist) {
  $remote = @(Get-Content -LiteralPath $hist | Where-Object { $_ -match '(?i)(\biex\b|invoke-expression)' -and $_ -match '(?i)(\birm\b|\biwr\b|invoke-restmethod|invoke-webrequest|downloadstring|curl|wget)' })
  if ($remote.Count) {
    $hostsSeen = @($remote | ForEach-Object { [regex]::Matches($_, '(?i)(https?://)?([a-z0-9-]+\.)+[a-z]{2,}(/[^\s''"|)]*)?') | ForEach-Object { $_.Value } } | Where-Object { $_ -notmatch '(?i)\.(ps1|exe)$' -or $_ -match '/' } | Select-Object -Unique -First 8)
    Add-Finding $c yellow "You have run $($remote.Count) download-and-run PowerShell command(s)" @("Sources: $($hostsSeen -join ', ')") "Commands like 'irm <site> | iex' run whatever that site sends, with your permissions. Fine for tools you trust (e.g. official installers). Pirated activators are often installed this way."
  }
}
if (-not $hits.Count -and -not $remote.Count) { Add-Finding $c green 'No cracked software traces found' @('Checked Downloads, Desktop, Documents and PowerShell history') '' }

# ---------------------------------------------------------------------------
# 11. Known indicators (hashes + paths)
# ---------------------------------------------------------------------------
Step 11 $TOTAL 'Known malware fingerprints'
$c = 'Known indicators'
$iocHits = 0
foreach ($p in $IOC.Paths) {
  if (Test-Path -LiteralPath $p) { Add-Finding $c red "Known malware location exists: $p" @($p) 'This exact location was used by the miner/loader in the ismypchacked case.' -Ioc; $iocHits++ }
  if ((Test-Path -LiteralPath $p -PathType Container)) { Get-ChildItem -LiteralPath $p -File -Force | Where-Object { $_.Length -lt 50MB } | ForEach-Object { [void]$hashCandidates.Add($_.FullName) } }
  elseif (Test-Path -LiteralPath $p -PathType Leaf) { [void]$hashCandidates.Add($p) }
}
$hashed = 0
foreach ($f in $hashCandidates) {
  $fi = New-Object IO.FileInfo $f
  if (-not $fi.Exists -or $fi.Length -gt 50MB) { continue }
  $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
  $hashed++
  if ($h -and $IOC.Hashes.ContainsKey($h.ToLower())) {
    Add-Finding $c red "Known malware file: $($fi.Name)" @("File: $f", "SHA-256: $($h.ToLower())", "Matches: $($IOC.Hashes[$h.ToLower()])") 'This file is byte-for-byte identical to confirmed malware.' -Ioc; $iocHits++
  }
}
if ($iocHits -eq 0) { Add-Finding $c green 'No known malware fingerprints found' @("Checked $($IOC.Paths.Count) known locations and hashed $hashed suspicious file(s)") '' }

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
if ($script:lastStep) { $stepTimes[$script:lastStep] = [math]::Round($script:stepClock.Elapsed.TotalSeconds, 1) }
$red    = @($findings | Where-Object severity -eq 'red').Count
$yellow = @($findings | Where-Object severity -eq 'yellow').Count
$green  = @($findings | Where-Object severity -eq 'green').Count
$verdict = 'green'; if ($yellow) { $verdict = 'yellow' }; if ($red) { $verdict = 'red' }
$verdictText = @{ green = 'CLEAN - no signs of malware found'; yellow = 'NEEDS A LOOK - nothing confirmed, but check the yellow items'; red = 'LIKELY INFECTED - see the red items' }[$verdict]
$duration = [math]::Round(((Get-Date) - $started).TotalSeconds)

$report = [ordered]@{
  tool = 'ismypchacked'; version = $Version
  generated = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
  admin = $isAdmin; masked = (-not $NoMask); durationSec = $duration
  verdict = $verdict; summary = [ordered]@{ red = $red; yellow = $yellow; green = $green }
  system = $system
  findings = @($findings | Sort-Object @{ e = { @{ red = 0; yellow = 1; green = 2 }[$_.severity] } }, id)
  skipped = @($skipped)
  stepSeconds = $stepTimes
  signatureChecks = [ordered]@{ count = $script:sigCount; seconds = [math]::Round($script:sigClock.Elapsed.TotalSeconds, 1) }
}

if (-not (Test-Path -LiteralPath $OutDir)) { $OutDir = $env:TEMP }
$jsonPath = Join-Path $OutDir 'ismypchacked-report.json'
$txtPath  = Join-Path $OutDir 'ismypchacked-report.txt'
$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 8), $utf8)

$sb = New-Object Text.StringBuilder
[void]$sb.AppendLine("ismypchacked report  v$Version  -  $($report.generated)")
[void]$sb.AppendLine("Ran as administrator: $isAdmin    Personal details masked: $(-not $NoMask)    Took: ${duration}s")
[void]$sb.AppendLine('')
[void]$sb.AppendLine("VERDICT: $($verdict.ToUpper()) - $verdictText")
[void]$sb.AppendLine("Red: $red   Yellow: $yellow   Passed checks: $green")
[void]$sb.AppendLine('')
[void]$sb.AppendLine('SYSTEM')
[void]$sb.AppendLine("  $($system.os), $($system.cpuCores) logical CPUs, up $uptimeH h, Fast Startup: $($system.fastStartup)")
[void]$sb.AppendLine("  RAM: $ramTotal GB, $ramUsedPct% used. Committed: $commitGB of $limitGB GB. Disk $($env:SystemDrive) free: $freeGB of $sizeGB GB")
[void]$sb.AppendLine("  Defender: real-time $($def.realtime), tamper $($def.tamper), definitions $($def.signatureAgeDays) day(s) old, exclusions: $(if ($def.exclusions -ne $null) { $def.exclusions } else { 'not checked (needs admin)' })")
[void]$sb.AppendLine("  Antivirus: $($av -join ', ')")
[void]$sb.AppendLine('  Top memory: ' + (($system.topProcesses | ForEach-Object { "$($_.name) $($_.privateMB)MB" }) -join ', '))
[void]$sb.AppendLine('  Top CPU:    ' + (($system.topCpu | ForEach-Object { "$($_.name) $($_.cpuPct)%" }) -join ', '))
foreach ($sev in 'red', 'yellow', 'green') {
  $list = @($report.findings | Where-Object severity -eq $sev)
  if (-not $list.Count) { continue }
  [void]$sb.AppendLine('')
  [void]$sb.AppendLine(@{ red = 'RED - likely malicious'; yellow = 'YELLOW - check these'; green = 'GREEN - passed checks' }[$sev])
  foreach ($f in $list) {
    $tag = ''; if ($f.ioc) { $tag = ' [KNOWN MALWARE MATCH]' }
    [void]$sb.AppendLine("  [$($f.id)] [$($f.category)] $($f.title)$tag")
    foreach ($e in $f.evidence) { [void]$sb.AppendLine("      - $e") }
    if ($f.advice) { [void]$sb.AppendLine("      > $($f.advice)") }
  }
}
if ($skipped.Count) { [void]$sb.AppendLine(''); [void]$sb.AppendLine('NOT CHECKED'); foreach ($s in $skipped) { [void]$sb.AppendLine("  - $s") } }
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Next: open ismypchacked-report.html for the full results, or paste this text into an AI chat you trust with the "Explain my report" prompt.')
[IO.File]::WriteAllText($txtPath, $sb.ToString(), $utf8)

# ---------------------------------------------------------------------------
# HTML report: one self-contained file. No scripts, no web fonts, no images,
# nothing loaded from the internet. Every value is HTML-encoded.
# ---------------------------------------------------------------------------
function ConvertTo-HtmlText([object]$s) { return [Net.WebUtility]::HtmlEncode([string]$s) }
$htmlPath = Join-Path $OutDir 'ismypchacked-report.html'
$explain = @'
Below is a read-only security report from the ismypchacked scanner for my Windows PC. Explain it in plain language:
1. The overall verdict (clean / needs a look / likely infected) and how confident you are.
2. Go through each RED and YELLOW finding: what it is, whether it's likely malicious or normal (many HP, Dell, Intel, NVIDIA and Microsoft items are normal; developer tools add hosts-file lines), and why.
3. If anything looks malicious, give me a safe step-by-step cleanup in this order: disable its startup task or entry, end its process, quarantine or delete its files, remove malicious Defender exclusions, run a Defender full scan and a Microsoft Defender Offline scan, then change passwords from a different device.
Don't tell me to run unknown scripts or to disable Microsoft Defender. Ask me for more detail if a finding is ambiguous.

REPORT:
'@
$vTitle = @{ green = 'No signs of malware found'; yellow = 'Needs a look'; red = 'Likely infected' }[$verdict]
$vText  = @{
  green  = 'None of the checks found anything that looks like a miner, stealer or loader. Keep Defender on and avoid cracked software.'
  yellow = 'Nothing is confirmed malicious, but some items are worth checking. Many yellow items turn out to be normal.'
  red    = 'Something on this PC matches how miners, stealers or loaders behave. Do not delete things at random: follow the advice on each red item, then change your passwords from another device.'
}[$verdict]
$vIcon = @{ green = '&#10003;'; yellow = '!'; red = '&#215;' }[$verdict]
$defEx = if ($def.exclusions -ne $null) { [string]$def.exclusions } else { 'Admin only' }
function ConvertTo-YesNo($b, [string]$y = 'Yes', [string]$n = 'No') { if ($b -eq $null -or [string]$b -eq '') { return 'Unknown' } if ($b) { return $y } return $n }
$maxMB = [math]::Max(1, (@($system.topProcesses | ForEach-Object { $_.privateMB }) | Measure-Object -Maximum).Maximum)

$h = New-Object Text.StringBuilder
function Add-Html([string]$s) { [void]$h.Append($s) }
Add-Html '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
Add-Html '<meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''">'
Add-Html '<title>ismypchacked report</title><style>'
Add-Html @'
:root{color-scheme:light dark;--bg:#fcf8ff;--card:#fff;--line:#e3dfea;--text:#1c1a22;--muted:#5d5a66;--primary:#4a35e0;--red:#c2332a;--yellow:#8a6400;--green:#006c4a}
@media (prefers-color-scheme:dark){:root{--bg:#131218;--card:#1b1a21;--line:#2f2d36;--text:#e6e0ea;--muted:#a9a4b3;--primary:#c6bfff;--red:#ffb4a9;--yellow:#f5bf48;--green:#6ddbaa}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:32px 20px 64px}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:24px}
.brand{font-weight:600;font-size:18px;letter-spacing:-.01em}.brand b{color:var(--primary);font-weight:600}
.meta{color:var(--muted);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:20px}
.verdict{display:flex;gap:18px;align-items:center;padding:24px;border-radius:22px;border:1px solid color-mix(in srgb,var(--v) 35%,transparent);background:color-mix(in srgb,var(--v) 10%,var(--card))}
.verdict .ic{flex:none;width:56px;height:56px;border-radius:16px;display:grid;place-items:center;background:var(--v);color:var(--bg);font-size:30px;font-weight:700}
.verdict h1{margin:0 0 4px;font-size:28px;font-weight:600;letter-spacing:-.02em;color:var(--v)}.verdict p{margin:0;color:var(--text)}
.v-red{--v:var(--red)}.v-yellow{--v:var(--yellow)}.v-green{--v:var(--green)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:14px 0 28px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 14px}.stat span{display:block;color:var(--muted);font-size:13px}.stat b{font-size:24px;font-weight:600;letter-spacing:-.02em}
h2{font-size:19px;font-weight:600;margin:32px 0 12px;letter-spacing:-.01em}
details.f{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--v);border-radius:14px;margin-bottom:8px}
details.f>summary{cursor:pointer;padding:14px 16px;list-style:none;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
details.f>summary::-webkit-details-marker{display:none}
.sev{font-size:12px;font-weight:600;padding:2px 9px;border-radius:99px;color:var(--v);background:color-mix(in srgb,var(--v) 14%,transparent)}
.cat{color:var(--muted);font-size:13px;margin-left:auto}.ioc{font-size:12px;font-weight:600;padding:2px 9px;border-radius:99px;background:var(--text);color:var(--bg)}
.body{padding:0 16px 16px}.body ul{margin:0 0 10px;padding-left:18px}.body li{font:13px/1.5 Consolas,"Cascadia Mono",monospace;word-break:break-all;color:var(--muted)}
.advice{margin:0;padding:10px 12px;border-radius:10px;background:color-mix(in srgb,var(--primary) 8%,transparent)}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:10px}
.bar{display:grid;grid-template-columns:120px 1fr 70px;gap:10px;align-items:center;font-size:13.5px;margin:6px 0}.bar i{display:block;height:8px;border-radius:9px;background:var(--primary)}.bar .hot{background:var(--red)}.bar span:last-child{text-align:right;color:var(--muted)}
dl{margin:0;display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:14px}dt{color:var(--muted)}dd{margin:0}
textarea{width:100%;height:220px;border:1px solid var(--line);border-radius:12px;background:var(--bg);color:var(--text);font:12.5px/1.5 Consolas,monospace;padding:12px;resize:vertical}
.steps{margin:0;padding-left:20px}.steps li{margin:4px 0}
footer{margin-top:40px;color:var(--muted);font-size:13px}
'@
Add-Html '</style></head><body><div class="wrap">'
Add-Html ('<header><div class="brand">ismypc<b>hacked</b> report</div><div class="meta">{0} &middot; scanner v{1} &middot; {2}s &middot; admin: {3} &middot; personal details masked: {4}</div></header>' -f (ConvertTo-HtmlText $report.generated), (ConvertTo-HtmlText $Version), $duration, (ConvertTo-YesNo $isAdmin), (ConvertTo-YesNo (-not $NoMask)))
Add-Html ('<section class="verdict v-{0}"><div class="ic">{1}</div><div><h1>{2}</h1><p>{3}</p></div></section>' -f $verdict, $vIcon, (ConvertTo-HtmlText $vTitle), (ConvertTo-HtmlText $vText))
Add-Html '<div class="stats">'
foreach ($s in @(@('Red findings', $red), @('Yellow findings', $yellow), @('Checks passed', $green), @('RAM used', "$ramUsedPct%"), @("Disk $($env:SystemDrive) free", "$freeGB GB"), @('Defender real-time', (ConvertTo-YesNo $def.realtime 'On' 'Off')), @('Defender exclusions', $defEx))) {
  Add-Html ('<div class="stat"><span>{0}</span><b>{1}</b></div>' -f (ConvertTo-HtmlText $s[0]), (ConvertTo-HtmlText $s[1]))
}
Add-Html '</div>'

foreach ($sev in 'red', 'yellow') {
  $list = @($report.findings | Where-Object severity -eq $sev)
  if (-not $list.Count) { continue }
  Add-Html ('<h2>{0}</h2>' -f @{ red = 'Red: likely malicious'; yellow = 'Yellow: worth a look' }[$sev])
  foreach ($f in $list) {
    $open = ''; if ($sev -eq 'red') { $open = ' open' }
    $tag = ''; if ($f.ioc) { $tag = '<span class="ioc">Known malware match</span>' }
    Add-Html ('<details class="f v-{0}"{1}><summary><span class="sev">{0}</span><b>{2}</b>{3}<span class="cat">{4}</span></summary><div class="body">' -f $sev, $open, (ConvertTo-HtmlText $f.title), $tag, (ConvertTo-HtmlText $f.category))
    if ($f.evidence.Count) { Add-Html '<ul>'; foreach ($e in $f.evidence) { Add-Html ('<li>{0}</li>' -f (ConvertTo-HtmlText $e)) }; Add-Html '</ul>' }
    if ($f.advice) { Add-Html ('<p class="advice">{0}</p>' -f (ConvertTo-HtmlText $f.advice)) }
    Add-Html '</div></details>'
  }
}
$passed = @($report.findings | Where-Object severity -eq 'green')
if ($passed.Count) {
  Add-Html ('<h2>Passed checks ({0})</h2><details class="f v-green"><summary><span class="sev">green</span><b>Show what came back clean</b></summary><div class="body"><ul>' -f $passed.Count)
  foreach ($f in $passed) { Add-Html ('<li>{0}</li>' -f (ConvertTo-HtmlText $f.title)) }
  Add-Html '</ul></div></details>'
}

Add-Html '<h2>This PC</h2><div class="grid2"><div class="card"><b>Top memory users</b>'
foreach ($p in $system.topProcesses) {
  $w = [math]::Max(2, [math]::Round(100 * $p.privateMB / $maxMB)); $cls = ''
  if ($HighRiskHosts -contains ([string]$p.name).ToLower() -and $p.privateMB -gt 150) { $cls = ' class="hot"' }
  Add-Html ('<div class="bar"><span>{0}</span><i{1} style="width:{2}%"></i><span>{3} MB</span></div>' -f (ConvertTo-HtmlText $p.name), $cls, $w, (ConvertTo-HtmlText $p.privateMB))
}
Add-Html '</div><div class="card"><dl>'
foreach ($r in @(@('Windows', $system.os), @('RAM', "$ramTotal GB, $ramUsedPct% used"), @('Committed', "$commitGB of $limitGB GB"), @('Uptime', "$uptimeH h (Fast Startup: $(ConvertTo-YesNo $system.fastStartup on off))"), @('Antivirus', ($av -join ', ')), @('Definitions', "$($def.signatureAgeDays) day(s) old"))) {
  Add-Html ('<dt>{0}</dt><dd>{1}</dd>' -f (ConvertTo-HtmlText $r[0]), (ConvertTo-HtmlText $r[1]))
}
Add-Html '</dl></div></div>'
if ($skipped.Count) { Add-Html '<h2>Not checked</h2><ul>'; foreach ($s in $skipped) { Add-Html ('<li>{0}</li>' -f (ConvertTo-HtmlText $s)) }; Add-Html '</ul>' }

Add-Html '<h2>What to do next</h2><div class="card"><ol class="steps">'
if ($verdict -eq 'green') {
  Add-Html '<li>Nothing to clean. Run this again if the PC starts acting strange.</li><li>Keep Microsoft Defender on and skip cracked software.</li>'
} else {
  Add-Html '<li>Read the advice under each red and yellow item above. Many yellow items are normal.</li>'
  Add-Html '<li>Want a second opinion? Copy the box below into Claude, ChatGPT or Gemini. It already has the question and your (masked) report.</li>'
  Add-Html '<li>Clean up in this order: disable the startup task or entry, end the process, quarantine the files, remove odd Defender exclusions, then run a Defender Offline scan.</li>'
  if ($verdict -eq 'red') { Add-Html '<li>Change important passwords from a different device, starting with your email.</li>' }
}
Add-Html '</ol></div>'
Add-Html '<h2>Ask an AI to explain this report</h2><p class="meta">Click inside, press Ctrl+A then Ctrl+C, and paste it into the AI chat you trust. Nothing here was sent anywhere.</p>'
Add-Html ('<textarea readonly>{0}</textarea>' -f (ConvertTo-HtmlText ($explain + $sb.ToString())))
Add-Html '<footer>Made by the read-only ismypchacked scanner. This file was created on your PC and contains no scripts. It is a guide, not a replacement for antivirus.</footer>'
Add-Html '</div></body></html>'
[IO.File]::WriteAllText($htmlPath, $h.ToString(), $utf8)

$color = @{ green = 'Green'; yellow = 'Yellow'; red = 'Red' }[$verdict]
Write-Host ''
Write-Host "  VERDICT: $($verdict.ToUpper()) - $verdictText" -ForegroundColor $color
Write-Host "  Red: $red   Yellow: $yellow   Passed: $green   (${duration}s)"
foreach ($f in ($report.findings | Where-Object { $_.severity -ne 'green' } | Select-Object -First 12)) {
  $fc = 'Yellow'; if ($f.severity -eq 'red') { $fc = 'Red' }
  Write-Host ("   - {0}" -f $f.title) -ForegroundColor $fc
}
if ($skipped.Count) { Write-Host "  Not checked: $($skipped -join '; ')" -ForegroundColor DarkGray }
Write-Host ''
Write-Host "  Reports saved:" -ForegroundColor Cyan
Write-Host "    $htmlPath   <- open this one"
Write-Host "    $txtPath"
Write-Host "    $jsonPath"
Write-Host ''
# Opens the local HTML file in your default browser. The page loads nothing from the internet.
if (-not $NoOpen) { Invoke-Item -LiteralPath $htmlPath }
