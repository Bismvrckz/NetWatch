# Install (or update) NetWatch in Program Files, or remove it with -Uninstall.
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
# Program Files matters: NetWatch runs as administrator, so its exe must not be replaceable by
# normal programs. Settings and logs in C:\ProgramData\NetWatch are kept, also on uninstall.
param(
    [string]$Exe,
    [switch]$Uninstall,
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argLine = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($Exe) { $argLine += " -Exe `"$((Resolve-Path $Exe).Path)`"" }
    if ($Uninstall) { $argLine += ' -Uninstall' }
    if ($NoStart) { $argLine += ' -NoStart' }
    $p = Start-Process powershell -Verb RunAs -ArgumentList $argLine -PassThru
    # Not -Wait: that also waits for the NetWatch it starts.
    $p.WaitForExit()
    exit $p.ExitCode
}

$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'NetWatch'
$dst = Join-Path $dir 'netwatch.exe'
$link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'NetWatch.lnk'

if (-not $Uninstall) {
    if (-not $Exe) {
        # Next to this script (downloaded zip), else the local release build.
        $Exe = @(
            (Join-Path $PSScriptRoot 'netwatch.exe'),
            (Join-Path (Split-Path $PSScriptRoot -Parent) 'netwatch.exe'),
            (Join-Path (Split-Path $PSScriptRoot -Parent) 'target\release\netwatch.exe')
        ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if (-not $Exe -or -not (Test-Path $Exe)) { throw 'netwatch.exe not found, pass its path with -Exe' }
}

$running = Get-Process netwatch -ErrorAction SilentlyContinue
if ($running) {
    # Graceful first (WM_CLOSE): the core then restores the WFP audit policy it changed.
    & "$env:SystemRoot\System32\taskkill.exe" /IM netwatch.exe 2>&1 | Out-Null
    $running | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
    Get-Process netwatch -ErrorAction SilentlyContinue | Stop-Process -Force
}

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName NetWatch -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetFirewallRule -DisplayName 'NetWatch quarantine*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Remove-Item $link, $dst -Force -ErrorAction SilentlyContinue
    Remove-Item $dir -ErrorAction SilentlyContinue
    Write-Host 'NetWatch removed. Settings and logs are still in C:\ProgramData\NetWatch.'
    exit 0
}

New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item $Exe $dst -Force
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
$s.TargetPath = $dst
$s.WorkingDirectory = $dir
$s.Description = 'NetWatch network monitor'
$s.Save()
Write-Host "NetWatch installed: $dst"
if (-not $NoStart) { Start-Process $dst }
