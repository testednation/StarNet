#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\StarNet",
    [string]$BinDir = ".\build\Release"
)

$ErrorActionPreference = "Stop"

Write-Host "[StarNet] Installing StarNet Networking & Automatic Device Sharing Stack to $InstallDir..." -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path "$env:PUBLIC\StarNetShare" | Out-Null

foreach ($file in @("starnetd.exe", "starnet.exe", "starnet_tray.exe", "starnet_ws2_shim.dll")) {
    $src = Join-Path $BinDir $file
    if (-not (Test-Path $src)) {
        $src = Join-Path "." $file
    }
    if (Test-Path $src) {
        Copy-Item -Force $src (Join-Path $InstallDir $file)
    } else {
        Write-Warning "Binary not found: $file (checked $BinDir and current folder)"
    }
}

$cfgPath = Join-Path $InstallDir "starnet.ini"
if (-not (Test-Path $cfgPath)) {
    & (Join-Path $InstallDir "starnetd.exe") --write-default-config $cfgPath
}

# Stop legacy Windows ICS service so StarNet can take over cleanly without DHCP/NAT port conflicts
$ics = Get-Service -Name "SharedAccess" -ErrorAction SilentlyContinue
if ($ics -and $ics.Status -eq "Running") {
    Write-Host "[StarNet] Stopping legacy Windows ICS (SharedAccess)..." -ForegroundColor Yellow
    Stop-Service -Name "SharedAccess" -Force -ErrorAction SilentlyContinue
}

Write-Host "[StarNet] Registering and starting StarNetService..." -ForegroundColor Cyan
& (Join-Path $InstallDir "starnetd.exe") --config $cfgPath --install
& (Join-Path $InstallDir "starnetd.exe") --start

# Add InstallDir to system PATH if missing
$curPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($curPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$curPath;$InstallDir", "Machine")
}

Write-Host "[StarNet] Installed and running! Try: starnet status" -ForegroundColor Green
