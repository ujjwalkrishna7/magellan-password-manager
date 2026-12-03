; Magellan installer (Inno Setup 6). Build with scripts\build-installer.ps1, which supplies
; AppVersion / AppVersionNumeric / SourceDir from the single source of truth (Cargo.toml).

#ifndef AppVersion
  #error AppVersion is not defined - build with scripts\build-installer.ps1
#endif
#ifndef AppVersionNumeric
  #define AppVersionNumeric "0.0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\target\release"
#endif

#define AppName "Magellan"
#define AppExe "magellan.exe"
#define AppGuid "5879769E-A089-4F78-B116-2986F2A009E0"

[Setup]
; The AppId never changes: it is how a newer installer recognises (and upgrades) an existing install.
AppId={{{#AppGuid}}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Ujjwal Krishna
AppPublisherURL=https://github.com/ujjwalkrishna7/magellan-password-manager
AppSupportURL=https://github.com/ujjwalkrishna7/magellan-password-manager/issues
AppUpdatesURL=https://github.com/ujjwalkrishna7/magellan-password-manager/releases
AppCopyright=Copyright (c) 2026 Ujjwal Krishna and Magellan contributors (MIT OR Apache-2.0)
VersionInfoVersion={#AppVersionNumeric}
VersionInfoProductVersion={#AppVersionNumeric}
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} Setup
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
; Installs for the current user (no admin prompt). The native-messaging registration for browsers
; is per-user anyway. "Install for all users" is offered in a dialog if the user wants it.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=Magellan-Setup-{#AppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
; We close the running app ourselves in PrepareToInstall (it hides to the tray instead of exiting).
CloseApplications=no
#ifexist "..\crates\app\assets\magellan.ico"
SetupIconFile=..\crates\app\assets\magellan.ico
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; Flags: unchecked
Name: "autostart"; Description: "Start Magellan in the system tray when I sign in to Windows"; Flags: unchecked

[Files]
Source: "{#SourceDir}\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\magellan-host.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#AppName}"; ValueData: """{app}\{#AppExe}"" --minimized"; Tasks: autostart; Flags: uninsdeletevalue

[Run]
; Re-point the browser integration at this install and refresh the extension files (no-op if the user
; never set up the browser integration). Runs as the user who is installing, not as an elevated admin.
Filename: "{app}\{#AppExe}"; Parameters: "--refresh-integration"; Flags: runhidden runasoriginaluser; StatusMsg: "Updating browser integration..."
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{app}\{#AppExe}"; Parameters: "--uninstall-integration"; Flags: runhidden; RunOnceId: "UnregisterBrowserHost"

[Messages]
FinishedLabel=Setup has installed [name] on your computer.%n%nYour vault is stored separately from the program, so updating or reinstalling never touches it. Keep your Secret Key / Emergency Kit somewhere safe: without it a vault cannot be opened on a new device.

[Code]
// ---- downgrade guard -------------------------------------------------------------------------
// A newer Magellan may have written a newer vault format; older versions must not be installed over it.
function InstalledVersion(var Version: String): Boolean;
var
  Key: String;
begin
  Key := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{{#AppGuid}}_is1';
  Result := RegQueryStringValue(HKCU, Key, 'DisplayVersion', Version) or
            RegQueryStringValue(HKLM, Key, 'DisplayVersion', Version);
end;

function InitializeSetup(): Boolean;
var
  Old: String;
  VOld, VNew: Int64;
begin
  Result := True;
  if InstalledVersion(Old) then
    if StrToVersion(Old, VOld) and StrToVersion('{#AppVersion}', VNew) then
      if ComparePackedVersion(VOld, VNew) > 0 then
      begin
        MsgBox('Magellan ' + Old + ' is already installed, which is newer than this installer ({#AppVersion}).' + #13#10 +
               'Installing an older version over it could make your vault unreadable, so setup will stop.' + #13#10 + #13#10 +
               'Uninstall the newer version first if you really want to go back.', mbError, MB_OK);
        Result := False;
      end;
end;

// ---- close the running app (it lives in the tray) and the browser bridge ---------------------
procedure StopMagellan();
var
  RC: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#AppExe} /T', '', SW_HIDE, ewWaitUntilTerminated, RC);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM magellan-host.exe /T', '', SW_HIDE, ewWaitUntilTerminated, RC);
  Sleep(600);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopMagellan();
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  StopMagellan();
  Result := True;
end;

// ---- uninstall: never delete the vault without asking -------------------------------------------
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent()) then
    if MsgBox('Do you also want to delete your Magellan data (local vault, settings and sync settings) from this PC?' + #13#10 + #13#10 +
              'This cannot be undone. Choose No to keep it - you can then reinstall Magellan and carry on. ' +
              'Your sync file / other devices are never touched.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{userappdata}\Magellan'), True, True, True);
end;
