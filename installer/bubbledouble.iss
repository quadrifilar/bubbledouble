; BubbleDouble Windows Installer (Inno Setup 6)
; Requires prebuilt binaries in ..\dist\:
;   bubbled-svc.exe, bubbled-ctl.exe, bubbled-ui.exe, core\sing-box.exe, core\wintun.dll

[Setup]
AppName=BubbleDouble
AppVersion=0.2.0
DefaultDirName={autopf}\BubbleDouble
DefaultGroupName=BubbleDouble
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist\installer
OutputBaseFilename=BubbleDouble-Setup-0.2.0-x64
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\bubbled-ui.exe

[Tasks]
Name: "autostart_ui"; Description: "Запускать интерфейс BubbleDouble в системный трей при входе в Windows"; GroupDescription: "Автозапуск:"

[Files]
Source: "..\dist\bubbled-svc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\bubbled-ctl.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\bubbled-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\core\sing-box.exe"; DestDir: "{app}\core"; Flags: ignoreversion
Source: "..\dist\core\wintun.dll"; DestDir: "{app}\core"; Flags: ignoreversion

[Icons]
Name: "{group}\BubbleDouble"; Filename: "{app}\bubbled-ui.exe"
Name: "{group}\Emergency Network Reset"; Filename: "{app}\bubbled-ctl.exe"; Parameters: "emergency-reset"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "BubbleDoubleUI"; ValueData: """{app}\bubbled-ui.exe"" --minimized"; Tasks: autostart_ui; Flags: uninsdeletevalue

[Run]
Filename: "{app}\bubbled-svc.exe"; Parameters: "install"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "start BubbleDoubleSvc"; Flags: runhidden waituntilterminated
Filename: "{app}\bubbled-ui.exe"; Description: "Запустить BubbleDouble"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "sc.exe"; Parameters: "stop BubbleDoubleSvc"; Flags: runhidden waituntilterminated; RunOnceId: "StopSvc"
Filename: "{app}\bubbled-ctl.exe"; Parameters: "emergency-reset"; Flags: runhidden waituntilterminated; RunOnceId: "ResetWFP"
Filename: "{app}\bubbled-svc.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallSvc"
