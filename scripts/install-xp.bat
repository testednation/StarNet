@echo off
setlocal
echo ============================================================================
echo   StarNet Windows XP SP3 / Server 2003 Native Installer
echo ============================================================================

set "INSTALL_DIR=%ProgramFiles%\StarNet"
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"

echo [1/5] Copying StarNet XP SP3 binaries to "%INSTALL_DIR%"...
copy /Y "%~dp0..\starnetd.exe" "%INSTALL_DIR%\" >nul
copy /Y "%~dp0..\starnet.exe" "%INSTALL_DIR%\" >nul
copy /Y "%~dp0..\starnet_tray.exe" "%INSTALL_DIR%\" >nul
copy /Y "%~dp0..\starnet_ws2_shim.dll" "%INSTALL_DIR%\" >nul
if exist "%~dp0..\starnet_wlanapi_proxy.dll" copy /Y "%~dp0..\starnet_wlanapi_proxy.dll" "%INSTALL_DIR%\" >nul
if exist "%~dp0..\starnet_dnsapi_proxy.dll" copy /Y "%~dp0..\starnet_dnsapi_proxy.dll" "%INSTALL_DIR%\" >nul
if exist "%~dp0..\starnet_iphlpapi_proxy.dll" copy /Y "%~dp0..\starnet_iphlpapi_proxy.dll" "%INSTALL_DIR%\" >nul
if exist "%~dp0..\starnet_ws2_32_proxy.dll" copy /Y "%~dp0..\starnet_ws2_32_proxy.dll" "%INSTALL_DIR%\" >nul
if exist "%~dp0..\starnet_shell_ext.dll" (
    copy /Y "%~dp0..\starnet_shell_ext.dll" "%INSTALL_DIR%\" >nul
    regsvr32 /s "%INSTALL_DIR%\starnet_shell_ext.dll"
)

echo [2/5] Writing default StarNet configuration...
if not exist "%INSTALL_DIR%\starnet.ini" (
    "%INSTALL_DIR%\starnetd.exe" --write-default-config "%INSTALL_DIR%\starnet.ini"
)

echo [3/5] Stopping legacy Windows ICS (SharedAccess) if running...
sc stop SharedAccess >nul 2>&1

echo [4/5] Installing and starting StarNetService...
"%INSTALL_DIR%\starnetd.exe" --config "%INSTALL_DIR%\starnet.ini" --install
"%INSTALL_DIR%\starnetd.exe" --start

echo [5/5] Registering Drag-and-Drop Device Flyout on Windows logon...
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v "StarNetTray" /t REG_SZ /d "\"%INSTALL_DIR%\starnet_tray.exe\" --minimized" /f >nul
start "" "%INSTALL_DIR%\starnet_tray.exe"

echo.
echo StarNet installed and running on Windows XP SP3!
echo StarNet Network is also registered in My Network Places / Explorer.
echo Run "%INSTALL_DIR%\starnet.exe" status to inspect live connections.
pause
