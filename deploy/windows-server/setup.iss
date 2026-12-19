#define ProductName "lan2wlan Server"
#define Manager "p2wlan-server-manager.exe"
#define Tray "p2wlan-server-tray.exe"

[Setup]
AppId={{E7109AF1-D7F8-4ABC-B6BF-867FCA3CCB27}
AppName={#ProductName}
AppVersion={#BuildVersion}
AppPublisher=lan2wlan
DefaultDirName={autopf64}\lan2wlan Server
DefaultGroupName=lan2wlan Server
DisableDirPage=yes
DisableProgramGroupPage=yes
UsePreviousAppDir=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.19045
OutputDir={#OutputPath}
OutputBaseFilename=lan2wlan-server-windows-x64-setup
SetupIconFile=..\..\apps\flutter_client\windows\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\{#Tray}
VersionInfoVersion=1.0.0.0
VersionInfoDescription=lan2wlan Server Windows x64 Setup
VersionInfoProductTextVersion={#BuildVersion}
Compression=lzma2
SolidCompression=yes
SetupLogging=yes
CloseApplications=yes
RestartApplications=no
LicenseFile=..\..\LICENSE

[Files]
Source: "{#PayloadPath}\p2wlan-control.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadPath}\p2wlan-relay.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadPath}\p2wlan-db.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadPath}\{#Manager}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadPath}\{#Tray}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadPath}\BUILD-METADATA.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\docs\guides\windows-server.md"; DestName: "README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\lan2wlan Server\lan2wlan Server Tray"; Filename: "{app}\{#Tray}"
Name: "{commonprograms}\lan2wlan Server\lan2wlan Server Settings"; Filename: "{app}\{#Tray}"; Parameters: "--settings"
Name: "{commonstartup}\lan2wlan Server Tray"; Filename: "{app}\{#Tray}"

[Run]
Filename: "{app}\{#Tray}"; Description: "Start lan2wlan Server Tray"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
function RunManager(Action: String): Boolean;
var
  Code: Integer;
begin
  Code := -1;
  Result := ExecAndLogOutput(ExpandConstant('{app}\{#Manager}'), Action,
    ExpandConstant('{app}'), SW_SHOWNORMAL, ewWaitUntilTerminated, Code, nil) and (Code = 0);
  if not Result then
    Log('Server manager command ' + Action + ' failed, code ' + IntToStr(Code));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf64}\lan2wlan Server')) <> 0 then
  begin
    Result := 'Install lan2wlan Server in its default Program Files folder.';
    Exit;
  end;
  if FileExists(ExpandConstant('{app}\{#Manager}')) and not RunManager('remove') then
    Result := 'Close Windows Services and stop the existing lan2wlan services before retrying.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and not RunManager('install') then
    RaiseException('lan2wlan services could not start. Check TCP ports 18080-18082, UDP port 18081, Windows Application events, and the setup log. Installation can be retried.');
end;

function InitializeUninstall(): Boolean;
begin
  Result := RunManager('remove');
  if not Result then
    SuppressibleMsgBox('lan2wlan services could not be removed. Stop them in Windows Services before retrying.', mbError, MB_OK, IDOK);
end;
