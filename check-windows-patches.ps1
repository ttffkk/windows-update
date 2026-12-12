# Read-only check for CVE-2026-105519 (IIS) and CVE-2026-142748 (.NET Framework).
# Changes nothing: no installs, no settings, no restart. ClickUp 123nx3kx0qr.
#
# Run in PowerShell as administrator:
#   powershell -ExecutionPolicy Bypass -File .\check-windows-patches.ps1
#
# Fixed builds and KBs: support.microsoft.com/help/5143579, pureinfotech.com (KB5143583),
# learn.microsoft.com .NET Framework release notes 2026-12-08.
# Fixed .NET file versions: wiz.io write-up. That System.Web.dll is the file carrying
# them is an assumption, so either the KB or the file version counts as patched.

$ErrorActionPreference = 'Stop'

$fixes = @{
    19045 = @{ Ubr = 7943;  Kb = 'KB5143583'; NetKbs = 'KB5137288', 'KB5137285', 'KB5139773' }
    26100 = @{ Ubr = 10251; Kb = 'KB5143579'; NetKbs = @('KB5137282') }
    26200 = @{ Ubr = 10251; Kb = 'KB5143579'; NetKbs = @('KB5137282') }
    26300 = @{ Ubr = 10251; Kb = 'KB5143579'; NetKbs = @('KB5137299') }
    28000 = @{ Ubr = 3782;  Kb = 'KB5143578'; NetKbs = @('KB5137297') }
}
$lastFreeWin10Ubr = 6456   # 2025-10-14, the last Windows 10 update without ESU

function Write-Section($text) { Write-Host "`n== $text ==" -ForegroundColor Cyan }
function Write-Result($state, $text) {
    $color = @{ OK = 'Green'; BAD = 'Red'; WARN = 'Yellow'; INFO = 'Gray' }[$state]
    Write-Host ("[{0,-4}] {1}" -f $state, $text) -ForegroundColor $color
}

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# --- Windows build -----------------------------------------------------------
Write-Section 'Windows'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [int]$cv.CurrentBuild
$ubr = [int]$cv.UBR
$os = Get-CimInstance Win32_OperatingSystem
$fix = $fixes[$build]
Write-Result INFO "${env:COMPUTERNAME}: $($os.Caption) $($cv.DisplayVersion), build $build.$ubr"
Write-Result INFO "Last boot: $($os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm'))"
$freeGb = [math]::Round((Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'").FreeSpace / 1GB, 1)
$diskState = if ($freeGb -lt 20) { 'WARN' } else { 'INFO' }
Write-Result $diskState "Free on $env:SystemDrive $freeGb GB"

$osPatched = $false
if (-not $fix) {
    Write-Result BAD "No fix known for build $build. Install the feature update to a supported version first."
} elseif ($ubr -ge $fix.Ubr) {
    $osPatched = $true
    Write-Result OK "CVE-2026-105519 fixed: build is at or above $build.$($fix.Ubr) ($($fix.Kb))"
} else {
    Write-Result BAD "CVE-2026-105519 NOT fixed: needs $build.$($fix.Ubr) ($($fix.Kb))"
}

# Home/Pro 24H2 got its last update on 2026-10-13; Enterprise/Education run until 2027-10-12.
if ($build -eq 26100 -and $cv.EditionID -notmatch 'Enterprise|Education|Server' -or $cv.EditionID -eq 'ProfessionalEducation' -and $build -eq 26100) {
    Write-Result BAD '24H2 Home/Pro is out of support: no fix will be offered. Install 25H2 or 26H2 first.'
}
$wuPolicy = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
if ($wuPolicy.TargetReleaseVersion -or $wuPolicy.TargetReleaseVersionInfo) {
    Write-Result WARN "A policy pins the Windows version: $($wuPolicy.ProductVersion) $($wuPolicy.TargetReleaseVersion) $($wuPolicy.TargetReleaseVersionInfo)"
}

# --- Update history and pending restart --------------------------------------
$history = @()
$historyRead = $false
$searcher = $null
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $count = $searcher.GetTotalHistoryCount()
    if ($count -gt 0) { $history = @($searcher.QueryHistory(0, $count) | Where-Object { $_.Title }) }
    $historyRead = $true
} catch { Write-Result WARN "Cannot read the update history: $($_.Exception.Message)" }

$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($pending) { Write-Result WARN 'Restart pending: restart, then run this script again' }
else { Write-Result OK 'No restart pending' }

# --- .NET Framework ----------------------------------------------------------
Write-Section '.NET Framework'
$fileOk = $true
foreach ($dir in 'v4.0.30319', 'v2.0.50727') {
    $dll = "$env:windir\Microsoft.NET\Framework64\$dir\System.Web.dll"
    if (-not (Test-Path $dll)) { $dll = "$env:windir\Microsoft.NET\Framework\$dir\System.Web.dll" }
    if (-not (Test-Path $dll)) {
        Write-Result INFO "$dir is not installed"
        if ($dir -like 'v4*') { $fileOk = $false }
        continue
    }
    $v = (Get-Item $dll).VersionInfo
    $have = [version]"$($v.FileMajorPart).$($v.FileMinorPart).$($v.FileBuildPart).$($v.FilePrivatePart)"
    $need = if ($dir -like 'v2*') { [version]'2.0.50727.9192' }
            elseif ($build -eq 26300) { [version]'4.8.10011.0' }
            elseif ($have.Build -ge 9000) { [version]'4.8.9366.0' }   # 4.8.1
            else { [version]'4.8.4813.0' }                            # 4.8
    if ($have -lt $need) { $fileOk = $false }
    Write-Result INFO "$dir System.Web.dll $have (fixed: $need)"
}

$netKb = $null
if ($fix) {
    $installed = @(Get-HotFix | ForEach-Object { $_.HotFixID })
    foreach ($kb in $fix.NetKbs) {
        $inHistory = $history | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -eq 2 -and $_.Title -match $kb }
        if ($installed -contains $kb -or $inHistory) { $netKb = $kb; break }
    }
}
$netPatched = $fileOk -or [bool]$netKb
if ($netKb) { Write-Result OK "CVE-2026-142748 fixed: $netKb is installed" }
elseif ($fileOk) { Write-Result OK 'CVE-2026-142748 fixed, going by the file version (KB not listed)' }
elseif ($fix) { Write-Result BAD "CVE-2026-142748 NOT fixed: none of $($fix.NetKbs -join ', ') found" }
else { Write-Result BAD 'CVE-2026-142748 NOT fixed, going by the file version' }

# --- IIS ---------------------------------------------------------------------
Write-Section 'IIS'
$iis = 'Unknown'
if ($isAdmin) {
    try {
        $features = 'IIS-WebServerRole', 'IIS-WebServer', 'IIS-HostableWebCore' | ForEach-Object {
            Get-WindowsOptionalFeature -Online -FeatureName $_
        }
        $features | Where-Object { $_ } | ForEach-Object { Write-Result INFO "$($_.FeatureName): $($_.State)" }
        $role = $features | Where-Object { $_.FeatureName -eq 'IIS-WebServerRole' }
        if ($features | Where-Object { $_.State -notlike 'Disabled*' }) { $iis = 'On' }
        elseif ($role) { $iis = 'Off' }
    } catch { Write-Result WARN "Feature check failed: $($_.Exception.Message)" }
} else {
    Write-Result WARN 'Not running as administrator: IIS features cannot be read'
}
$w3svc = Get-Service W3SVC -ErrorAction SilentlyContinue
if ($w3svc) { $iis = 'On'; Write-Result INFO "Web service W3SVC: $($w3svc.Status)" }
else { Write-Result INFO 'Web service W3SVC: not installed' }
switch ($iis) {
    'Off'     { Write-Result OK 'IIS is off: not exposed through IIS' }
    'On'      { Write-Result WARN 'IIS is ON (or partly on): both patches are needed' }
    'Unknown' { Write-Result WARN 'IIS state unknown: run as administrator' }
}

# --- ESU (Windows 10 only) ---------------------------------------------------
if ($build -eq 19045) {
    Write-Section 'Windows 10 ESU'
    if ($ubr -gt $lastFreeWin10Ubr) {
        Write-Result OK "Build is newer than 19045.$lastFreeWin10Ubr, so this PC has received post-support updates"
    } else {
        Write-Result WARN "No update since support ended (19045.$lastFreeWin10Ubr). Look for 'Enroll now' in Settings > Windows Update"
    }
}

# --- What happened, what is still open ---------------------------------------
Write-Section 'Last 15 updates (Defender definitions and Store apps hidden)'
$codes = @{ 0 = 'not started'; 1 = 'in progress'; 2 = 'ok'; 3 = 'ok, with errors'; 4 = 'FAILED'; 5 = 'aborted' }
$shown = @($history | Where-Object { $_.Title -notmatch 'KB2267602|KB4052623|^9[0-9A-Z]{11}-' } | Select-Object -First 15)
foreach ($h in $shown) {
    $line = "{0:yyyy-MM-dd}  {1}" -f $h.Date, $h.Title
    if ($h.ResultCode -eq 2) { Write-Result OK $line }
    else { Write-Result WARN ("{0}  [{1}, 0x{2:X8}]" -f $line, $codes[[int]$h.ResultCode], $h.HResult) }
}
if ($historyRead -and -not $shown) { Write-Result INFO 'History is empty' }

Write-Section 'Updates Windows offers right now (search only, can take minutes)'
try {
    if (-not $searcher) { throw 'Windows Update is not reachable' }
    $offered = @($searcher.Search('IsInstalled=0 and IsHidden=0').Updates)
    if (-not $offered) { Write-Result INFO 'Nothing offered' }
    foreach ($u in $offered) {
        $state = if ($u.IsDownloaded) { 'downloaded' } else { 'not downloaded' }
        Write-Result INFO "$($u.Title) [$state]"
    }
} catch { Write-Result WARN "Update search failed: $($_.Exception.Message)" }

# --- Verdict -----------------------------------------------------------------
Write-Section 'Result (paste this into the ticket)'
$patched = $osPatched -and $netPatched -and -not $pending
$safe = if ($iis -eq 'Off' -or $patched) { 'Yes' } elseif ($iis -eq 'On') { 'No' } else { 'Unknown' }
$osText = if ($osPatched) { 'yes' } else { 'no' }
$netText = if ($netPatched) { 'yes' } else { 'no' }
$pendingText = if ($pending) { 'yes' } else { 'no' }
Write-Host "$env:COMPUTERNAME | $build.$ubr | IIS: $iis | Windows fix: $osText | .NET fix: $netText | restart pending: $pendingText | Safe: $safe"
