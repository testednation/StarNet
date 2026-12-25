#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\StarNet"
)

$ErrorActionPreference = "SilentlyContinue"

$shellDll = Join-Path $InstallDir "starnet_shell_ext.dll"
if (Test-Path $shellDll) {
    Write-Host "[StarNet] Unregistering Windows Explorer Shell Namespace Extension..." -ForegroundColor Yellow
    & regsvr32.exe /u /s $shellDll
}

Write-Host "[StarNet] Restoring any renamed/replaced Windows networking DLLs..." -ForegroundColor Yellow
$cli = Join-Path $InstallDir "starnet.exe"
if (Test-Path $cli) {
    & $cli swap restore --all
}

Write-Host "[StarNet] Uninstalling StarNetService..." -ForegroundColor Yellow

$daemon = Join-Path $InstallDir "starnetd.exe"
if (Test-Path $daemon) {
    & $daemon --stop
    & $daemon --uninstall
}

Remove-NetNat -Name "StarNet-AutoICS" -Confirm:$false -ErrorAction SilentlyContinue
netsh advfirewall firewall delete rule name="StarNet-TCP-In" | Out-Null
netsh advfirewall firewall delete rule name="StarNet-UDP-In" | Out-Null

Write-Host "[StarNet] Replaced DLLs restored; service, NAT, and firewall rules removed cleanly." -ForegroundColor Green
