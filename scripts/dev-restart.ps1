# Dev helper: replace the running NetWatch with a freshly built one.
# Usage: cargo build --release --target-dir target/stage
#   then: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\dev-restart.ps1   (asks for admin)
# Builds go to target/stage; the running copy is the one in Program Files (see install.ps1).
$exe = Join-Path (Split-Path $PSScriptRoot -Parent) 'target\stage\release\netwatch.exe'
if (-not (Test-Path $exe)) { Write-Error "missing $exe"; exit 1 }
& (Join-Path $PSScriptRoot 'install.ps1') -Exe $exe
