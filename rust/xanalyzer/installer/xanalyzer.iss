; Inno Setup script for the Rust xanalyzer.
;
; Build (from the repo root, after `cargo build --release --target <target>`):
;   ISCC.exe /DMyAppVersion=<version> /O<dist> rust\xanalyzer\installer\xanalyzer.iss
;
; The version comes from xanalyzer/VERSION; this script never defines it.

#ifndef MyBinDir
  #define MyBinDir "..\target\release"
#endif

#ifndef MyVersionNumeric
  #define MyVersionNumeric "0.0.0"
#endif

#ifndef MyAppVersion
  #define MyAppVersion "0.0.0"
#endif

#define MyAppName "xanalyzer"
#define MyAppExeName "xanalyzer.exe"

[Setup]
AppId={{6E1B0D5A-2C7E-4E1B-9F0A-3D5C8B7A1E42}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
VersionInfoVersion={#MyVersionNumeric}
AppPublisher=qux-bbb
AppPublisherURL=https://github.com/qux-bbb/xanalyzer
DefaultDirName={autopf}\xanalyzer
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
; Always offer the language choice; the detected UI language is preselected.
ShowLanguageDialog=yes
OutputBaseFilename=xanalyzer-setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
UninstallDisplayIcon={app}\{#MyAppExeName}
; No code signing certificate: SmartScreen will warn on first run.

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"

[CustomMessages]
english.RunApp=Show the installed version
chinesesimplified.RunApp=显示已安装的版本
english.AdditionalTasks=Additional tasks
chinesesimplified.AdditionalTasks=附加任务
english.AddToPath=Add xanalyzer to PATH
chinesesimplified.AddToPath=将 xanalyzer 加入 PATH

[Files]
Source: "{#MyBinDir}\xanalyzer.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"

[Tasks]
Name: "addtopath"; Description: "{cm:AddToPath}"; GroupDescription: "{cm:AdditionalTasks}"; Flags: checkedonce

[Registry]
; Per-user install writes the user PATH; "all users" writes the system PATH.
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
  ValueData: "{olddata};{app}"; \
  Check: NeedsAddPath('{app}') and WizardIsTaskSelected('addtopath') and \
    not IsAdminInstallMode
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; \
  ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; \
  Check: NeedsAddPath('{app}') and WizardIsTaskSelected('addtopath') and \
    IsAdminInstallMode

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--version"; \
  Description: "{cm:RunApp}"; Flags: postinstall nowait skipifsilent

[Code]
function CreateHardLinkW(lpFileName, lpExistingFileName: String;
  lpSecurityAttributes: Cardinal): Boolean;
  external 'CreateHardLinkW@kernel32.dll stdcall';

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then
    Exit;
  { xa is the same program: a hard link costs no extra disk space. }
  if not CreateHardLinkW(ExpandConstant('{app}\xa.exe'),
    ExpandConstant('{app}\xanalyzer.exe'), 0) then
    FileCopy(ExpandConstant('{app}\xanalyzer.exe'),
      ExpandConstant('{app}\xa.exe'), False);
end;

function PathRootKey: Integer;
begin
  if IsAdminInstallMode then
    Result := HKLM
  else
    Result := HKCU;
end;

function PathSubKey: String;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NeedsAddPath(Param: string): Boolean;
var
  Paths: string;
begin
  if not RegQueryStringValue(PathRootKey, PathSubKey, 'Path', Paths) then
  begin
    Result := True;
    Exit;
  end;
  Result := Pos(';' + Lowercase(Param) + ';', ';' + Lowercase(Paths) + ';') = 0;
end;

procedure RemoveFromPath(RootKey: Integer; const SubKey: String);
var
  Paths: string;
  Needle: string;
  Position: Integer;
begin
  if not RegQueryStringValue(RootKey, SubKey, 'Path', Paths) then
    Exit;

  Needle := Lowercase(';' + ExpandConstant('{app}'));
  Position := Pos(Needle, Lowercase(Paths));
  if Position > 0 then
  begin
    Delete(Paths, Position, Length(Needle));
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', Paths);
  end
  else if Lowercase(Paths) = Lowercase(ExpandConstant('{app}')) then
  begin
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', '');
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    DeleteFile(ExpandConstant('{app}\xa.exe'));

  if CurUninstallStep <> usPostUninstall then
    Exit;

  { The entry lives in HKCU for a per-user install and in HKLM for all users. }
  RemoveFromPath(HKCU, 'Environment');
  if IsAdmin then
    RemoveFromPath(HKLM,
      'SYSTEM\CurrentControlSet\Control\Session Manager\Environment');
end;
