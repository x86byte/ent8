#define MyAppName "ent8"
#define MyAppDisplayName "ent8 Software Protection"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "x86byte"
#define MyAppURL "https://github.com/x86byte/ent8"
#define MyAppExeName "ent8_gui.exe"

#ifndef StageDir
  #define StageDir "C:\Users\panji\AppData\Local\Temp\opencode\ent8_dist\app"
#endif

[Setup]
AppId={{8E74A2C1-4D88-4E6B-9E3A-6A0E8B8C1F42}
AppName={#MyAppDisplayName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppDisplayName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
AppCopyright=Copyright (c) 2026 x86byte
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppDisplayName}
AllowNoIcons=yes
LicenseFile=LICENSE_EULA.txt
SetupIconFile=..\gui\resources\ent8.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
OutputBaseFilename=ent8-{#MyAppVersion}-windows-x86_64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesAssociations=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppDisplayName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\ent8.ico"
Name: "{group}\Uninstall {#MyAppDisplayName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppDisplayName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\ent8.ico"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Software\Classes\.ent8proj"; ValueType: string; ValueName: ""; ValueData: "ent8.Project"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\ent8.Project"; ValueType: string; ValueName: ""; ValueData: "ent8 Protection Project"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\ent8.Project\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\ent8.ico"
Root: HKA; Subkey: "Software\Classes\ent8.Project\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppDisplayName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
