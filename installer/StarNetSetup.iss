; ============================================================================
; StarNet Unified Inno Setup Installer (Windows XP SP3, 32-bit x86, 64-bit x64)
; ============================================================================
; Bundles x64, x86 (Vista/7/10/11), and x86-XP (Windows XP SP3 / Server 2003)
; builds into one unified installer executable. Automatically detects the host
; Windows version & CPU architecture at install time.
;
; Build with Inno Setup 6 (or Inno Setup 5.6.1 Unicode for XP execution):
;   iscc /DDistDir=..\dist installer\StarNetSetup.iss
; ============================================================================

#ifndef AppVersion
  #define AppVersion "1.6.0"
#endif

#ifndef DistDir
  #define DistDir "..\dist"
#endif

[Setup]
AppId={{8D4F6A2E-7A9B-4E15-9C61-5E2B7F9A4C10}
AppName=StarNet
AppVersion={#AppVersion}
AppVerName=StarNet {#AppVersion}
AppPublisher=StarNet Contributors
AppPublisherURL=https://github.com/testednation/StarNet
AppSupportURL=https://github.com/testednation/StarNet/issues
#if VER >= 0x06000000
DefaultDirName={autopf}\StarNet
ArchitecturesAllowed=x86compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=6.1sp1
WizardStyle=modern
#else
DefaultDirName={pf}\StarNet
ArchitecturesAllowed=x86 x64
ArchitecturesInstallIn64BitMode=x64
MinVersion=5.1sp3
#endif
DefaultGroupName=StarNet
AllowNoIcons=yes
LicenseFile=..\LICENSE
SetupIconFile=..\assets\starnet.ico
WizardSmallImageFile=..\assets\wizard_small.bmp
OutputDir=..\Output
OutputBaseFilename=StarNet-Setup-{#AppVersion}-Unified
Compression=lzma2/ultra64
SolidCompression=yes
PrivilegesRequired=admin
ChangesEnvironment=yes
DisableWelcomePage=no
UninstallDisplayIcon={app}\starnet_tray.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "installservice"; Description: "Install and start StarNet automatic networking & sharing service"; GroupDescription: "Core Stack:"; Flags: checkedonce
Name: "stoplegacyics"; Description: "Stop conflicting legacy Windows ICS (SharedAccess) service"; GroupDescription: "Core Stack:"; Flags: checkedonce
Name: "autostarttray"; Description: "Start StarNet Drag-and-Drop Device & Wi-Fi Flyout automatically on Windows logon"; GroupDescription: "User Interface:"; Flags: checkedonce
Name: "shellext"; Description: "Show StarNet Network in Windows Explorer Navigation & Network Panes (Shell Namespace Extension)"; GroupDescription: "User Interface:"; Flags: checkedonce
Name: "desktopicon"; Description: "Create a desktop shortcut for the StarNet Wi-Fi & Device Flyout"; GroupDescription: "Shortcuts:"; Flags: unchecked
Name: "addtopath"; Description: "Add StarNet CLI to system PATH"; GroupDescription: "System Integration:"; Flags: checkedonce
Name: "replacewlanapi"; Description: "Rename & replace Windows wlanapi.dll with StarNet drop-in proxy (auto-reversed on uninstall)"; GroupDescription: "Optional System DLL Replacement (SHA-256 Verified Rollback):"; Flags: unchecked
Name: "replacednsapi"; Description: "Rename & replace Windows dnsapi.dll with StarNet drop-in proxy (auto-reversed on uninstall)"; GroupDescription: "Optional System DLL Replacement (SHA-256 Verified Rollback):"; Flags: unchecked

[Files]
; --- 64-bit Windows (Windows 7 / 8 / 8.1 / 10 / 11 x64) ---
Source: "{#DistDir}\win64\starnetd.exe";               DestDir: "{app}"; Flags: ignoreversion; Check: IsWin64Modern
Source: "{#DistDir}\win64\starnet.exe";                DestDir: "{app}"; Flags: ignoreversion; Check: IsWin64Modern
Source: "{#DistDir}\win64\starnet_tray.exe";           DestDir: "{app}"; Flags: ignoreversion; Check: IsWin64Modern
Source: "{#DistDir}\win64\starnet_ws2_shim.dll";       DestDir: "{app}"; Flags: ignoreversion; Check: IsWin64Modern
Source: "{#DistDir}\win64\starnet_wlanapi_proxy.dll";  DestDir: "{app}"; Flags: ignoreversion; Check: IsWin64Modern
Source: "{#DistDir}\win64\starnet_dnsapi_proxy.dll";   DestDir: "{app}"; Flags: ignoreversion; Check: IsWin64Modern
Source: "{#DistDir}\win64\starnet_iphlpapi_proxy.dll"; DestDir: "{app}"; Flags: ignoreversion; Check: IsWin64Modern
Source: "{#DistDir}\win64\starnet_ws2_32_proxy.dll";   DestDir: "{app}"; Flags: ignoreversion; Check: IsWin64Modern
Source: "{#DistDir}\win64\starnet_shell_ext.dll";      DestDir: "{app}"; Flags: ignoreversion; Check: IsWin64Modern

; --- 32-bit Windows (Windows 7 / 8 / 8.1 / 10 / 11 x86) ---
Source: "{#DistDir}\win32\starnetd.exe";               DestDir: "{app}"; Flags: ignoreversion; Check: IsWin32Modern
Source: "{#DistDir}\win32\starnet.exe";                DestDir: "{app}"; Flags: ignoreversion; Check: IsWin32Modern
Source: "{#DistDir}\win32\starnet_tray.exe";           DestDir: "{app}"; Flags: ignoreversion; Check: IsWin32Modern
Source: "{#DistDir}\win32\starnet_ws2_shim.dll";       DestDir: "{app}"; Flags: ignoreversion; Check: IsWin32Modern
Source: "{#DistDir}\win32\starnet_wlanapi_proxy.dll";  DestDir: "{app}"; Flags: ignoreversion; Check: IsWin32Modern
Source: "{#DistDir}\win32\starnet_dnsapi_proxy.dll";   DestDir: "{app}"; Flags: ignoreversion; Check: IsWin32Modern
Source: "{#DistDir}\win32\starnet_iphlpapi_proxy.dll"; DestDir: "{app}"; Flags: ignoreversion; Check: IsWin32Modern
Source: "{#DistDir}\win32\starnet_ws2_32_proxy.dll";   DestDir: "{app}"; Flags: ignoreversion; Check: IsWin32Modern
Source: "{#DistDir}\win32\starnet_shell_ext.dll";      DestDir: "{app}"; Flags: ignoreversion; Check: IsWin32Modern

; --- Windows XP SP3 / Server 2003 (32-bit XP-compatible PE 5.01) ---
Source: "{#DistDir}\winxp\starnetd.exe";               DestDir: "{app}"; Flags: ignoreversion; Check: IsWinXP
Source: "{#DistDir}\winxp\starnet.exe";                DestDir: "{app}"; Flags: ignoreversion; Check: IsWinXP
Source: "{#DistDir}\winxp\starnet_tray.exe";           DestDir: "{app}"; Flags: ignoreversion; Check: IsWinXP
Source: "{#DistDir}\winxp\starnet_ws2_shim.dll";       DestDir: "{app}"; Flags: ignoreversion; Check: IsWinXP
Source: "{#DistDir}\winxp\starnet_wlanapi_proxy.dll";  DestDir: "{app}"; Flags: ignoreversion; Check: IsWinXP
Source: "{#DistDir}\winxp\starnet_dnsapi_proxy.dll";   DestDir: "{app}"; Flags: ignoreversion; Check: IsWinXP
Source: "{#DistDir}\winxp\starnet_iphlpapi_proxy.dll"; DestDir: "{app}"; Flags: ignoreversion; Check: IsWinXP
Source: "{#DistDir}\winxp\starnet_ws2_32_proxy.dll";   DestDir: "{app}"; Flags: ignoreversion; Check: IsWinXP
Source: "{#DistDir}\winxp\starnet_shell_ext.dll";      DestDir: "{app}"; Flags: ignoreversion; Check: IsWinXP

; --- Documentation & PowerShell / XP helpers ---
Source: "..\README.md";                   DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE";                     DestDir: "{app}"; Flags: ignoreversion
Source: "..\scripts\install-starnet.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\scripts\uninstall-starnet.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\scripts\install-xp.bat";      DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\scripts\uninstall-xp.bat";    DestDir: "{app}\scripts"; Flags: ignoreversion

[Icons]
Name: "{group}\StarNet Wi-Fi Flyout"; Filename: "{app}\starnet_tray.exe"; Parameters: "--wifi"
Name: "{group}\StarNet Device Flyout"; Filename: "{app}\starnet_tray.exe"
Name: "{group}\StarNet Network (Explorer)"; Filename: "{win}\explorer.exe"; Parameters: "shell:::{{7E4A91B2-5C3D-4F88-9A12-3D6E8F0B4C51}"
Name: "{group}\StarNet Status Console"; Filename: "{cmd}"; Parameters: "/k """"{app}\starnet.exe"" status && ""{app}\starnet.exe"" doctor"""
Name: "{group}\Uninstall StarNet"; Filename: "{uninstallexe}"
Name: "{commondesktop}\StarNet Wi-Fi & Device Flyout"; Filename: "{app}\starnet_tray.exe"; Parameters: "--wifi"; Tasks: desktopicon

[Registry]
; Auto-launch drag-and-drop tray flyout on logon
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "StarNetTray"; ValueData: """{app}\starnet_tray.exe"" --minimized"; Flags: uninsdeletevalue; Tasks: autostarttray

[Run]
; Write default configuration if not already present
Filename: "{app}\starnetd.exe"; Parameters: "--write-default-config ""{app}\starnet.ini"""; Flags: runhidden waituntilterminated; Check: ConfigNotExists
; Stop legacy Windows SharedAccess (ICS) cleanly
Filename: "{sys}\sc.exe"; Parameters: "stop SharedAccess"; Flags: runhidden waituntilterminated; Tasks: stoplegacyics
; Register and start StarNetService
Filename: "{app}\starnetd.exe"; Parameters: "--config ""{app}\starnet.ini"" --install"; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{app}\starnetd.exe"; Parameters: "--start"; Flags: runhidden waituntilterminated; Tasks: installservice
; Register Windows Explorer Shell Namespace Extension (Network & Navigation Panes)
Filename: "{sys}\regsvr32.exe"; Parameters: "/s ""{app}\starnet_shell_ext.dll"""; Flags: runhidden waituntilterminated; Tasks: shellext
; Optional transactional system DLL replacements (automatically reversed on uninstall)
Filename: "{app}\starnet.exe"; Parameters: "swap apply wlanapi.dll"; Flags: runhidden waituntilterminated; Tasks: replacewlanapi
Filename: "{app}\starnet.exe"; Parameters: "swap apply dnsapi.dll"; Flags: runhidden waituntilterminated; Tasks: replacednsapi
; Launch Drag-and-Drop Device Flyout right after installation
Filename: "{app}\starnet_tray.exe"; Description: "Launch StarNet Drag-and-Drop Device Flyout"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Unconditionally unregister Explorer Shell Namespace Extension & reverse ALL replaced networking DLLs FIRST
Filename: "{sys}\regsvr32.exe"; Parameters: "/u /s ""{app}\starnet_shell_ext.dll"""; Flags: runhidden waituntilterminated; RunOnceId: "UnregStarNetShellExt"
Filename: "{app}\starnet.exe"; Parameters: "swap restore --all"; Flags: runhidden waituntilterminated; RunOnceId: "RestoreStarNetDllSwaps"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM starnet_tray.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillStarNetTray"
Filename: "{app}\starnetd.exe"; Parameters: "--stop"; Flags: runhidden waituntilterminated; RunOnceId: "StopStarNetSvc"
Filename: "{app}\starnetd.exe"; Parameters: "--uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallStarNetSvc"

[Code]
function IsWinXP(): Boolean;
var
  Ver: TWindowsVersion;
begin
  GetWindowsVersionEx(Ver);
  Result := (Ver.Major < 6);
end;

function IsWin64Modern(): Boolean;
begin
  Result := (not IsWinXP()) and IsWin64();
end;

function IsWin32Modern(): Boolean;
begin
  Result := (not IsWinXP()) and (not IsWin64());
end;

function ConfigNotExists(): Boolean;
begin
  Result := not FileExists(ExpandConstant('{app}\starnet.ini'));
end;

procedure AddAppToSystemPath();
var
  OrigPath: string;
  AppDir: string;
begin
  AppDir := ExpandConstant('{app}');
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE,
     'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', OrigPath) then
    OrigPath := '';
  if Pos(';' + Uppercase(AppDir) + ';', ';' + Uppercase(OrigPath) + ';') = 0 then
  begin
    if (OrigPath <> '') and (OrigPath[Length(OrigPath)] <> ';') then
      OrigPath := OrigPath + ';';
    OrigPath := OrigPath + AppDir;
    RegWriteExpandStringValue(HKEY_LOCAL_MACHINE,
      'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', OrigPath);
  end;
end;

procedure RemoveAppFromSystemPath();
var
  OrigPath, AppDir, NewPath: string;
  P: Integer;
begin
  AppDir := ExpandConstant('{app}');
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE,
     'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', OrigPath) then
    Exit;
  NewPath := OrigPath;
  P := Pos(';' + Uppercase(AppDir), Uppercase(NewPath));
  if P > 0 then
    Delete(NewPath, P, Length(AppDir) + 1)
  else
  begin
    P := Pos(Uppercase(AppDir) + ';', Uppercase(NewPath));
    if P > 0 then
      Delete(NewPath, P, Length(AppDir) + 1);
  end;
  if NewPath <> OrigPath then
    RegWriteExpandStringValue(HKEY_LOCAL_MACHINE,
      'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', NewPath);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and IsTaskSelected('addtopath') then
    AddAppToSystemPath();
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveAppFromSystemPath();
end;
