<#
.SYNOPSIS
    Muninn on one Windows server: the health and patch facts a cloud engineer checks first.

.DESCRIPTION
    Read-only. Collects OS build, last installed update, pending reboot, disk space, key services,
    uptime and Defender status, and prints them as a table or as JSON in the same shape
    as the "telemetry" section of estate/asgard-estate.json.

    On a fleet you would run this through Azure Run Command or Arc instead of by hand:
      az vm run-command invoke -g rg-asgard-pacs-cc -n vm-pacs-01 --command-id RunPowerShellScript --scripts @scripts/Invoke-MuninnLocal.ps1

.EXAMPLE
    .\scripts\Invoke-MuninnLocal.ps1
.EXAMPLE
    .\scripts\Invoke-MuninnLocal.ps1 -Json
#>
[CmdletBinding()]
param(
    [switch]$Json,
    [int]$DiskWarnPct = 15,
    [int]$PatchMaxAgeDays = 35,
    [string[]]$Services = @('W32Time', 'EventLog', 'WinDefend', 'MSSQLSERVER')
)

$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem

# Last installed update (Get-HotFix only knows about some of them, so take the newest date it has)
$lastHotfix = Get-HotFix -ErrorAction SilentlyContinue |
    Where-Object { $_.InstalledOn } |
    Sort-Object InstalledOn -Descending |
    Select-Object -First 1
$patchAge = if ($lastHotfix) { [int]((Get-Date) - $lastHotfix.InstalledOn).TotalDays } else { $null }

# A server that needs a reboot is not really patched yet
$pendingReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

$disks = [ordered]@{}
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    if ($_.Size -gt 0) { $disks[$_.DeviceID] = [int](100 * $_.FreeSpace / $_.Size) }
}

$svc = foreach ($name in $Services) {
    $s = Get-Service -Name $name -ErrorAction SilentlyContinue
    [pscustomobject]@{ name = $name; status = if ($s) { "$($s.Status)" } else { 'NotInstalled' } }
}

$defender = $null
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $defender = [ordered]@{
        realTimeProtection = $mp.RealTimeProtectionEnabled
        signatureAgeDays   = $mp.AntivirusSignatureAge
    }
} catch { }

$report = [ordered]@{
    computer       = $env:COMPUTERNAME
    os             = $os.Caption
    build          = "$($os.Version).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"
    lastPatched    = if ($lastHotfix) { $lastHotfix.InstalledOn.ToString('yyyy-MM-dd') } else { $null }
    patchAgeDays   = $patchAge
    pendingReboot  = $pendingReboot
    uptimeDays     = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
    disks          = $disks
    services       = $svc
    defender       = $defender
}

if ($Json) {
    $report | ConvertTo-Json -Depth 4
    return
}

function Write-Check($status, $check, $detail) {
    $colour = @{ OK = 'Green'; WARNING = 'Yellow'; CRITICAL = 'Red'; INFO = 'Gray' }[$status]
    Write-Host ('  {0,-9}' -f $status) -ForegroundColor $colour -NoNewline
    Write-Host ('{0,-24}{1}' -f $check, $detail)
}

Write-Host "`n  MUNINN  $($report.computer)  $($report.os)  build $($report.build)`n" -ForegroundColor Magenta
if ($null -eq $patchAge) { Write-Check 'WARNING' 'Last update' 'no update history found' }
elseif ($patchAge -gt $PatchMaxAgeDays) { Write-Check 'WARNING' 'Last update' "$($report.lastPatched) ($patchAge days ago)" }
else { Write-Check 'OK' 'Last update' "$($report.lastPatched) ($patchAge days ago)" }
Write-Check ($(if ($pendingReboot) { 'WARNING' } else { 'OK' })) 'Pending reboot' "$pendingReboot"
Write-Check 'INFO' 'Uptime' "$($report.uptimeDays) days"
foreach ($d in $disks.Keys) {
    $pct = $disks[$d]
    $st = if ($pct -lt 10) { 'CRITICAL' } elseif ($pct -lt $DiskWarnPct) { 'WARNING' } else { 'OK' }
    Write-Check $st "Disk $d" "$pct% free"
}
foreach ($s in $svc) {
    $st = switch ($s.status) { 'Running' { 'OK' } 'NotInstalled' { 'INFO' } default { 'CRITICAL' } }
    Write-Check $st "Service $($s.name)" $s.status
}
if ($defender) {
    $st = if ($defender.realTimeProtection -and $defender.signatureAgeDays -le 2) { 'OK' } else { 'WARNING' }
    Write-Check $st 'Defender' "real-time $($defender.realTimeProtection), signatures $($defender.signatureAgeDays) day(s) old"
}
Write-Host ''
