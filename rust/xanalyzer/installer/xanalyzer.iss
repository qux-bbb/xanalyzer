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
; Explicit: Inno's default AppVerName uses the localized "NameAndVersion"
; message ("xanalyzer 版本 %2" in Chinese) for the ARP entry and window titles.
AppVerName={#MyAppName} {#MyAppVersion}
VersionInfoVersion={#MyVersionNumeric}
AppPublisher=qux-bbb
AppPublisherURL=https://github.com/qux-bbb/xanalyzer
DefaultDirName={autopf}\xanalyzer
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
; Setup always installs for all users, so it requests administrator rights
; before the wizard appears. There is no per-user mode: no install mode page,
; no /ALLUSERS or /CURRENTUSER override and no custom elevation code.
PrivilegesRequired=admin
; The wizard starts with the language dialog, then goes to the destination
; page; the welcome page and the startup prompt are disabled.
DisableStartupPrompt=yes
DisableWelcomePage=yes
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
english.AdditionalTasks=Additional tasks
chinesesimplified.AdditionalTasks=附加任务
english.AddToPath=Add xanalyzer to PATH
chinesesimplified.AddToPath=将 xanalyzer 加入 PATH
english.LegacyPerUserInstall=An older per-user installation of xanalyzer was found. The old files and its "Apps & features" entry remain; please uninstall the old version after this setup finishes.
chinesesimplified.LegacyPerUserInstall=检测到旧版本按用户安装的 xanalyzer。旧文件及其在“应用和功能”中的条目仍会保留，请在本次安装完成后卸载旧版本。

[Files]
Source: "{#MyBinDir}\xanalyzer.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"

[Tasks]
Name: "addtopath"; Description: "{cm:AddToPath}"; GroupDescription: "{cm:AdditionalTasks}"; Flags: checkedonce

[Registry]
; A machine-wide install adds xanalyzer to the system PATH.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; \
  ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; \
  Check: NeedsAddPath('{app}') and WizardIsTaskSelected('addtopath')

[Code]
const
  EnvironmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  { Uninstall key written by a per-user install of an older release. }
  LegacyUninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6E1B0D5A-2C7E-4E1B-9F0A-3D5C8B7A1E42}_is1';

function CreateHardLinkW(lpFileName, lpExistingFileName: String;
  lpSecurityAttributes: Cardinal): Boolean;
  external 'CreateHardLinkW@kernel32.dll stdcall';

{ Directory of an xanalyzer installed for the current user only by an older
  release, or an empty string when there is none. }
function LegacyPerUserDir: String;
begin
  if not RegQueryStringValue(HKCU, LegacyUninstallKey, 'InstallLocation',
    Result) then
  begin
    Result := ExpandConstant('{localappdata}\Programs\xanalyzer');
    if not DirExists(Result) then
      Result := '';
  end;

  { Inno writes InstallLocation with a trailing backslash; PATH entries do not
    have one. }
  while (Result <> '') and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

function NeedsAddPath(Param: string): Boolean;
var
  Paths: string;
begin
  if not RegQueryStringValue(HKLM, EnvironmentKey, 'Path', Paths) then
  begin
    Result := True;
    Exit;
  end;
  Result := Pos(';' + Lowercase(Param) + ';', ';' + Lowercase(Paths) + ';') = 0;
end;

procedure RemoveFromPath(RootKey: Integer; const SubKey, Dir: String);
var
  Paths: string;
  Needle: string;
  Position: Integer;
begin
  if not RegQueryStringValue(RootKey, SubKey, 'Path', Paths) then
    Exit;

  { Prefix the list so an entry at the very start is found as well, then drop
    the artificial leading separator again. }
  Paths := ';' + Paths;
  Needle := Lowercase(';' + Dir);
  Position := Pos(Needle, Lowercase(Paths));
  if Position > 0 then
  begin
    Delete(Paths, Position, Length(Needle));
    if (Paths <> '') and (Paths[1] = ';') then
      Delete(Paths, 1, 1);
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', Paths);
  end;
end;

{ Previous releases could be installed per user. Say so before the wizard
  starts, because the old files and their "Apps & features" entry survive a
  machine-wide install. }
function InitializeSetup: Boolean;
var
  LegacyDir: String;
begin
  Result := True;
  LegacyDir := LegacyPerUserDir;
  if (LegacyDir <> '') and not WizardSilent then
    MsgBox(ExpandConstant('{cm:LegacyPerUserInstall}') + #13#10#13#10 +
      LegacyDir, mbInformation, MB_OK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  LegacyDir: String;
begin
  if CurStep <> ssPostInstall then
    Exit;

  { xa is the same program: a hard link costs no extra disk space. }
  if not CreateHardLinkW(ExpandConstant('{app}\xa.exe'),
    ExpandConstant('{app}\xanalyzer.exe'), 0) then
    FileCopy(ExpandConstant('{app}\xanalyzer.exe'),
      ExpandConstant('{app}\xa.exe'), False);

  { A per-user PATH entry comes before the system PATH, so an old per-user
    install would keep shadowing this one. Drop its entry. }
  LegacyDir := LegacyPerUserDir;
  if LegacyDir <> '' then
    RemoveFromPath(HKCU, 'Environment', LegacyDir);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    DeleteFile(ExpandConstant('{app}\xa.exe'));

  if CurUninstallStep <> usPostUninstall then
    Exit;

  RemoveFromPath(HKLM, EnvironmentKey, ExpandConstant('{app}'));
end;
