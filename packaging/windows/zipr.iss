#ifndef AppVersion
  #define AppVersion "0.2.1"
#endif
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif
#ifndef IconFile
  #define IconFile "..\..\dist\icons\zipr.ico"
#endif
#ifndef OutDir
  #define OutDir "..\..\dist"
#endif

[Setup]
AppId={{8F6C6D50-4B1C-4E88-9A41-29D9E4A0B021}
AppName=zipR
AppVersion={#AppVersion}
AppVerName=zipR {#AppVersion}
AppPublisher=ARYAN007H
AppPublisherURL=https://github.com/ARYAN007H/zipR
AppSupportURL=https://github.com/ARYAN007H/zipR/issues
AppUpdatesURL=https://github.com/ARYAN007H/zipR/releases
DefaultDirName={autopf}\zipR
DefaultGroupName=zipR
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutDir}
OutputBaseFilename=zipR-{#AppVersion}-x64-setup
SetupIconFile={#IconFile}
UninstallDisplayIcon={app}\zipr-gui.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
ChangesAssociations=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut (zipR)"; GroupDescription: "Additional options:"; Flags: unchecked
Name: "shellintegration"; Description: "Enable right-click context menu & file associations"; GroupDescription: "Integration:"
Name: "addtopath"; Description: "Add zipr CLI to PATH"; GroupDescription: "Integration:"

[Files]
Source: "{#BinDir}\zipr.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\zipr-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#IconFile}"; DestDir: "{app}"; DestName: "zipr.ico"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\zipR"; Filename: "{app}\zipr-gui.exe"; IconFilename: "{app}\zipr.ico"; WorkingDir: "{app}"
Name: "{autodesktop}\zipR"; Filename: "{app}\zipr-gui.exe"; IconFilename: "{app}\zipr.ico"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\zipr.exe"; Parameters: "setup"; Flags: runhidden waituntilterminated; Tasks: shellintegration and addtopath
Filename: "{app}\zipr.exe"; Parameters: "setup --no-path"; Flags: runhidden waituntilterminated; Tasks: shellintegration and not addtopath
Filename: "{app}\zipr-gui.exe"; Description: "{cm:LaunchProgram,zipR}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\zipr.exe"; Parameters: "setup --uninstall"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "ZiprSetupUninstall"

[Code]
function EnvRootKey: Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

function EnvSubKey: string;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

procedure AddDirToPath(const Dir: string);
var
  CurrentPath: string;
  CheckCurrent: string;
  CheckDir: string;
begin
  if not RegQueryStringValue(EnvRootKey, EnvSubKey, 'Path', CurrentPath) then
    CurrentPath := '';

  CheckCurrent := ';' + Uppercase(CurrentPath) + ';';
  CheckDir := ';' + Uppercase(Dir) + ';';
  if Pos(CheckDir, CheckCurrent) > 0 then
    Exit;

  if (CurrentPath <> '') and (Copy(CurrentPath, Length(CurrentPath), 1) <> ';') then
    CurrentPath := CurrentPath + ';';

  RegWriteExpandStringValue(EnvRootKey, EnvSubKey, 'Path', CurrentPath + Dir);
end;

procedure RemoveDirFromPath(const Dir: string);
var
  CurrentPath: string;
  Target: string;
  P: Integer;
begin
  if not RegQueryStringValue(EnvRootKey, EnvSubKey, 'Path', CurrentPath) then
    Exit;

  Target := Uppercase(Dir);
  CurrentPath := ';' + CurrentPath + ';';
  P := Pos(';' + Target + ';', Uppercase(CurrentPath));
  while P > 0 do
  begin
    Delete(CurrentPath, P, Length(Target) + 1);
    P := Pos(';' + Target + ';', Uppercase(CurrentPath));
  end;

  if (Length(CurrentPath) > 0) and (CurrentPath[1] = ';') then
    Delete(CurrentPath, 1, 1);
  if (Length(CurrentPath) > 0) and (CurrentPath[Length(CurrentPath)] = ';') then
    Delete(CurrentPath, Length(CurrentPath), 1);

  RegWriteExpandStringValue(EnvRootKey, EnvSubKey, 'Path', CurrentPath);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') and (not WizardIsTaskSelected('shellintegration')) then
    AddDirToPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromPath(ExpandConstant('{app}'));
end;
