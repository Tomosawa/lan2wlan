[Setup]
AppId={{BA8484C3-C62A-4DF2-8B30-E0DFBF44040D}
AppName=lan2wlan
AppVersion={#AppVersion}
AppPublisher=lan2wlan
DefaultDirName={autopf}\lan2wlan
DefaultGroupName=lan2wlan
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename={#OutputName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
UsePreviousPrivileges=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\lan2wlan.exe

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\lan2wlan"; Filename: "{app}\lan2wlan.exe"
Name: "{autodesktop}\lan2wlan"; Filename: "{app}\lan2wlan.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Run]
Filename: "{app}\lan2wlan.exe"; Description: "Launch lan2wlan"; Flags: nowait postinstall skipifsilent

[Code]
function IsProductMachineInstall: Boolean;
begin
  Result := IsAdminInstallMode and
    (CompareText(ExpandConstant('{app}'), ExpandConstant('{commonpf}\lan2wlan')) = 0);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Status: Integer;
begin
  if (CurStep = ssPostInstall) and IsProductMachineInstall then
  begin
    if not Exec(ExpandConstant('{sys}\icacls.exe'),
                '"' + ExpandConstant('{app}') + '" /setowner *S-1-5-32-544 /T /L /Q',
                ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, Status) or
       (Status <> 0) then
      RaiseException('Could not set Administrators ownership on the machine-wide lan2wlan package.');
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Status: Integer;
begin
  if (CurUninstallStep = usUninstall) and IsProductMachineInstall then
  begin
    if not Exec(ExpandConstant('{app}\p2wlan.exe'), 'service uninstall',
                ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Status) or
       (Status <> 0) then
    begin
      SuppressibleMsgBox('Remove the lan2wlan boot-time service from an administrator terminal, then retry uninstall.',
                         mbError, MB_OK, IDOK);
      Abort;
    end;
  end;
end;
