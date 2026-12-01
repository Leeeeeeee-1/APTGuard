; Inno Setup script for APTGuard. Build the EXE first (build.bat), then compile this.
[Setup]
AppName=APTGuard
AppVersion=1.0.0
DefaultDirName={autopf}\APTGuard
DefaultGroupName=APTGuard
OutputBaseFilename=APTGuard-Setup
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64

[Files]
Source: "dist\APTGuard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "config.example.json"; DestDir: "{app}"; Flags: onlyifdoesntexist
Source: "iocs.example.json"; DestDir: "{app}"; Flags: onlyifdoesntexist
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\APTGuard"; Filename: "{app}\APTGuard.exe"
Name: "{group}\APTGuard 应急模式"; Filename: "{app}\APTGuard.exe"; Parameters: "--incident --duration 120"

[Run]
Filename: "{app}\APTGuard.exe"; Description: "启动 APTGuard"; Flags: postinstall nowait skipifsilent
