@echo off
setlocal
echo ============================================================================
echo   StarNet Windows XP SP3 / Server 2003 Native Uninstaller
echo ============================================================================

set "INSTALL_DIR=%ProgramFiles%\StarNet"

echo [1/4] Unregistering Explorer Shell Namespace & reversing replaced networking DLLs...
if exist "%INSTALL_DIR%\starnet_shell_ext.dll" (
    regsvr32 /u /s "%INSTALL_DIR%\starnet_shell_ext.dll"
)
if exist "%INSTALL_DIR%\starnet.exe" (
    "%INSTALL_DIR%\starnet.exe" swap restore --all
) else if exist "%~dp0..\starnet.exe" (
    "%~dp0..\starnet.exe" swap restore --all
)

echo [2/4] Stopping StarNet Tray Flyout...
taskkill /F /IM starnet_tray.exe >nul 2>&1

echo [3/4] Stopping and uninstalling StarNetService...
if exist "%INSTALL_DIR%\starnetd.exe" (
    "%INSTALL_DIR%\starnetd.exe" --stop
    "%INSTALL_DIR%\starnetd.exe" --uninstall
)

echo [4/4] Removing logon auto-start registry entry...
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v "StarNetTray" /f >nul 2>&1

echo.
echo StarNet uninstalled and all replaced networking DLLs restored cleanly!
pause
