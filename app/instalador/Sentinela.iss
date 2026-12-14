; Instalador do Sentinela (Inno Setup 6). Instala só para o usuário atual: não pede administrador.
; Compilado pelo workflow do GitHub:  ISCC /DVersao=1.2.3 /DPasta=..\publicar instalador\Sentinela.iss

#ifndef Versao
  #define Versao "1.0.0"
#endif
#ifndef Pasta
  #define Pasta "..\publicar"
#endif

[Setup]
AppId={{6E7C2D4A-9B1F-4C3E-8A55-5E1D0B7F9A21}
AppName=Sentinela
AppVersion={#Versao}
AppVerName=Sentinela {#Versao}
AppPublisher=Sentinela
DefaultDirName={localappdata}\Programs\Sentinela
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\saida
OutputBaseFilename=Sentinela-Setup
SetupIconFile=..\src\Sentinela.App\Assets\sentinela.ico
UninstallDisplayIcon={app}\Sentinela.exe
UninstallDisplayName=Sentinela
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=force
RestartApplications=no
VersionInfoVersion={#Versao}

[Languages]
Name: "pt"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "atalho"; Description: "Criar atalho na Área de Trabalho"
Name: "iniciar"; Description: "Abrir o Sentinela junto com o Windows (recomendado)"

[Files]
Source: "{#Pasta}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\Sentinela"; Filename: "{app}\Sentinela.exe"
Name: "{userdesktop}\Sentinela"; Filename: "{app}\Sentinela.exe"; Tasks: atalho

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Sentinela"; ValueData: """{app}\Sentinela.exe"" --bandeja"; Tasks: iniciar; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "Sentinela"; Flags: uninsdeletevalue dontcreatekey

[Run]
; instalação normal: oferece abrir no fim
Filename: "{app}\Sentinela.exe"; Description: "Abrir o Sentinela agora"; Flags: nowait postinstall skipifsilent
; atualização automática (silenciosa): abre de novo na bandeja
Filename: "{app}\Sentinela.exe"; Parameters: "--bandeja"; Flags: nowait; Check: EhAtualizacao

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM Sentinela.exe /F"; Flags: runhidden; RunOnceId: "FecharSentinela"

[Code]
function EhAtualizacao: Boolean;
begin
  Result := ExpandConstant('{param:ATUALIZACAO|0}') = '1';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Codigo: Integer;
begin
  { fecha o Sentinela que estiver aberto, para poder trocar os arquivos }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM Sentinela.exe /F', '', SW_HIDE, ewWaitUntilTerminated, Codigo);
  Sleep(800);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    if MsgBox('Apagar também o histórico, as configurações e a QUARENTENA do Sentinela?' + #13#10 +
              '(pasta ' + ExpandConstant('{localappdata}\Sentinela') + ')', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{localappdata}\Sentinela'), True, True, True);
end;
