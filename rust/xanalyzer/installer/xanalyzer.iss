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
; The wizard starts with the destination page; the install mode is asked in
; [Code] after the language dialog, not by Setup's own startup dialog. The
; language dialog is the first thing the user sees.
DisableStartupPrompt=yes
DisableWelcomePage=yes
PrivilegesRequired=lowest
; /ALLUSERS and /CURRENTUSER remain supported, but Setup no longer shows its
; install mode dialog before the language dialog: InitializeSetup asks instead.
PrivilegesRequiredOverridesAllowed=commandline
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
english.InstallModeInstruction=Choose an installation mode
chinesesimplified.InstallModeInstruction=选择安装模式
english.InstallModeText=You can install xanalyzer for yourself only, or for all users of this computer.
chinesesimplified.InstallModeText=您可以将 xanalyzer 仅安装给当前用户，或安装给此计算机的所有用户。
english.InstallModeCurrentUser=Only for &me
chinesesimplified.InstallModeCurrentUser=仅为我安装
english.InstallModeCurrentUserNote=Installs to your user folder; no administrator rights needed.
chinesesimplified.InstallModeCurrentUserNote=安装到当前用户目录，不需要管理员权限。
english.InstallModeAllUsers=For &all users
chinesesimplified.InstallModeAllUsers=为所有用户安装
english.InstallModeAllUsersNote=Installs to Program Files; requires administrator rights.
chinesesimplified.InstallModeAllUsersNote=安装到 Program Files，需要管理员权限。
english.InstallModeRestartError=Setup could not be restarted with administrator rights.
chinesesimplified.InstallModeRestartError=无法以管理员权限重新启动安装程序。
english.InstallModeRestartHint=Choose "Only for me", or run this installer as an administrator.
chinesesimplified.InstallModeRestartHint=您可以改选“仅为我安装”，或以管理员身份重新运行此安装程序。
english.InstallModeRestartCancelled=The administrator prompt was cancelled or closed.
chinesesimplified.InstallModeRestartCancelled=管理员权限请求被取消或关闭了。
english.InstallModeRestartDenied=Windows refused the request without asking. The current account is probably not an administrator, UAC is turned off, or the "Application Information" service is not running. Choose "Only for me", or sign in with an administrator account and run this installer again.
chinesesimplified.InstallModeRestartDenied=Windows 没有弹出提示，直接拒绝了该请求。通常是因为当前账户不是管理员、UAC 已被关闭，或“Application Information”服务未运行。您可以改选“仅为我安装”，或改用管理员账户重新运行此安装程序。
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

[Code]
var
  { Temp copy created for the elevated restart, empty when Setup has to run the
    original file instead. Removed once the elevated instance has finished. }
  ElevationCopy: String;

function CreateHardLinkW(lpFileName, lpExistingFileName: String;
  lpSecurityAttributes: Cardinal): Boolean;
  external 'CreateHardLinkW@kernel32.dll stdcall';

function CopyFileW(lpExistingFileName, lpNewFileName: String;
  bFailIfExists: Boolean): Boolean;
  external 'CopyFileW@kernel32.dll stdcall';

{ The install mode cannot be changed inside a running Setup, and enabling
  administrative install mode requires elevation. So when the user picks
  "all users" we start a second, elevated Setup with /ALLUSERS and quit this
  one. This runs after the language dialog, so the language chosen there is
  passed along. If the restart fails, the question is asked again instead of
  ending Setup, so the user can still choose a per-user install. }
function HasCurrentUserParam: Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/CURRENTUSER') = 0 then
    begin
      Result := True;
      Exit;
    end;
end;

{ Setup refuses to run, copy or rename its own source file before the
  installation step starts (Exec, ShellExec, FileCopy and RenameFile all
  return ERROR_ACCESS_DENIED), so the elevated instance is started from a copy
  in the user's temp folder. Starting the copy also sidesteps Setup's own
  location being a network share, a substituted drive or a read-only folder. }
function SetupForElevation: String;
var
  Source, Target: String;
begin
  Source := ExpandConstant('{srcexe}');
  Target := AddBackslash(GetTempDir) + 'xanalyzer-setup-allusers.exe';
  ElevationCopy := '';
  DeleteFile(Target); { stale copy from an earlier attempt, if any }
  if CopyFileW(Source, Target, False) then
  begin
    ElevationCopy := Target;
    Result := Target;
  end
  else
    Result := Source;
end;

{ Returns 0 when the elevated Setup ran, otherwise the Windows error code
  reported by ShellExec. Waits for the elevated instance, so the copy can be
  deleted once it finishes and this instance does not report "done" while the
  real installation is still running. ErrorCode holds the exit code of the
  elevated Setup on success, so it is only used when ShellExec itself fails. }
function RestartAsAllUsers: Integer;
var
  ErrorCode: Integer;
  Exe: String;
begin
  Exe := SetupForElevation;
  { /Lang keeps the language chosen before this point, so the elevated copy
    does not ask for it again. }
  if ShellExec('runas', Exe, '/ALLUSERS /Lang=' + ExpandConstant('{language}'),
    ExtractFileDir(Exe), SW_SHOWNORMAL, ewWaitUntilTerminated, ErrorCode) then
    Result := 0
  else
    Result := ErrorCode;

  if ElevationCopy <> '' then
  begin
    DeleteFile(ElevationCopy);
    ElevationCopy := '';
  end;
end;

{ Why the restart failed matters: a dismissed UAC prompt is the user's choice,
  while error 5 without any prompt means Windows refused to elevate at all
  (no administrator account, UAC turned off, or the Application Information
  service not running), so no retry will help until that changes. }
function RestartErrorHint(ErrorCode: Integer): String;
begin
  if ErrorCode = 1223 then { ERROR_CANCELLED }
    Result := ExpandConstant('{cm:InstallModeRestartCancelled}')
  else if ErrorCode = 5 then { ERROR_ACCESS_DENIED }
    Result := ExpandConstant('{cm:InstallModeRestartDenied}')
  else
    Result := ExpandConstant('{cm:InstallModeRestartHint}');
end;

function InitializeSetup: Boolean;
var
  Answer, ErrorCode: Integer;
  ButtonLabels: TArrayOfString;
begin
  Result := True;

  { Nothing to ask when silent, when /ALLUSERS already selected the mode, or
    when /CURRENTUSER was given explicitly. }
  if WizardSilent or IsAdminInstallMode or HasCurrentUserParam then
    Exit;

  ButtonLabels := [ExpandConstant('{cm:InstallModeCurrentUser}') + #13#10 +
    ExpandConstant('{cm:InstallModeCurrentUserNote}'),
    ExpandConstant('{cm:InstallModeAllUsers}') + #13#10 +
    ExpandConstant('{cm:InstallModeAllUsersNote}')];

  while True do
  begin
    Answer := TaskDialogMsgBox(ExpandConstant('{cm:InstallModeInstruction}'),
      ExpandConstant('{cm:InstallModeText}'), mbInformation, MB_YESNOCANCEL,
      ButtonLabels, IDNO);

    if Answer = IDYES then
      Exit; { keep the default per-user mode and continue in this instance }

    if Answer <> IDNO then
    begin
      Result := False; { cancelled, or the dialog was closed }
      Exit;
    end;

    ErrorCode := RestartAsAllUsers;
    if ErrorCode = 0 then
    begin
      Result := False; { the elevated instance continues from here }
      Exit;
    end;

    MsgBox(ExpandConstant('{cm:InstallModeRestartError}') + #13#10#13#10 +
      IntToStr(ErrorCode) + ': ' + SysErrorMessage(ErrorCode) + #13#10#13#10 +
      RestartErrorHint(ErrorCode), mbError, MB_OK);
  end;
end;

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
