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
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[CustomMessages]
english.RunApp=Show the installed version
chinesesimplified.RunApp=显示已安装的版本
english.AdditionalTasks=Additional tasks
chinesesimplified.AdditionalTasks=附加任务
english.AddToPath=Add xanalyzer to the user PATH
chinesesimplified.AddToPath=将 xanalyzer 加入用户 PATH

[Files]
Source: "{#MyBinDir}\xanalyzer.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"

[Tasks]
Name: "addtopath"; Description: "{cm:AddToPath}"; GroupDescription: "{cm:AdditionalTasks}"; Flags: checkedonce

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
  ValueData: "{olddata};{app}"; \
  Check: NeedsAddPath('{app}') and WizardIsTaskSelected('addtopath')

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

function NeedsAddPath(Param: string): Boolean;
var
  Paths: string;
begin
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Paths) then
  begin
    Result := True;
    Exit;
  end;
  Result := Pos(';' + Lowercase(Param) + ';', ';' + Lowercase(Paths) + ';') = 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Paths: string;
  Needle: string;
  Position: Integer;
begin
  if CurUninstallStep = usUninstall then
    DeleteFile(ExpandConstant('{app}\xa.exe'));

  if CurUninstallStep <> usPostUninstall then
    Exit;
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Paths) then
    Exit;

  Needle := Lowercase(';' + ExpandConstant('{app}'));
  Position := Pos(Needle, Lowercase(Paths));
  if Position > 0 then
  begin
    Delete(Paths, Position, Length(Needle));
    RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Paths);
  end
  else if Lowercase(Paths) = Lowercase(ExpandConstant('{app}')) then
  begin
    RegWriteExpandStringValue(HKCU, 'Environment', 'Path', '');
  end;
end;
