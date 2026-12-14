# Dev helper: replace the running NetWatch with a freshly built one.
# Usage (non-admin shell): cargo build --release --target-dir target/stage
#   then: powershell -c "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File <repo>\scripts\dev-restart.ps1'"
# Builds go to target/stage so the build never fights the running exe's file lock.
$repo = Split-Path $PSScriptRoot -Parent
$src = Join-Path $repo 'target\stage\release\netwatch.exe'
$dst = Join-Path $repo 'target\release\netwatch.exe'
if (-not (Test-Path $src)) { Write-Error "missing $src"; exit 1 }

$running = Get-Process netwatch -ErrorAction SilentlyContinue
if ($running) {
    # Graceful first (WM_CLOSE): the core then reverts the WFP audit policy it changed.
    taskkill /IM netwatch.exe | Out-Null
    $running | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
    Get-Process netwatch -ErrorAction SilentlyContinue | Stop-Process -Force
}
New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
Copy-Item $src $dst -Force
Start-Process $dst
