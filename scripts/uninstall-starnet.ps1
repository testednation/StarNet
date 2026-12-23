#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\StarNet"
)

$ErrorActionPreference = "SilentlyContinue"

Write-Host "[StarNet] Uninstalling StarNetService..." -ForegroundColor Yellow

$daemon = Join-Path $InstallDir "starnetd.exe"
if (Test-Path $daemon) {
    & $daemon --stop
    & $daemon --uninstall
}

Remove-NetNat -Name "StarNet-AutoICS" -Confirm:$false -ErrorAction SilentlyContinue
netsh advfirewall firewall delete rule name="StarNet-TCP-In" | Out-Null
netsh advfirewall firewall delete rule name="StarNet-UDP-In" | Out-Null

Write-Host "[StarNet] Service, NAT, and firewall rules removed cleanly." -ForegroundColor Green
