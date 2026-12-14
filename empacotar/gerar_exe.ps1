# Gera dist\Sentinela-Setup.exe (um único arquivo, com Python e bibliotecas dentro).
# Requer: pip install pyinstaller yara-python pefile
# Uso: powershell -ExecutionPolicy Bypass -File empacotar\gerar_exe.ps1

$ErrorActionPreference = 'Stop'
$Raiz = Split-Path $PSScriptRoot
$Trab = Join-Path $Raiz 'build'
Remove-Item $Trab -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $Trab, (Join-Path $Raiz 'dist') | Out-Null

$comum = @('--noconfirm', '--clean', '--onefile', '--log-level', 'WARN',
           '--workpath', "$Trab\work", '--specpath', $Trab,
           '--paths', $Raiz, '--add-data', "$Raiz\regras;regras",
           '--hidden-import', 'yara', '--hidden-import', 'pefile',
           '--version-file', "$PSScriptRoot\versao.txt")

Write-Host '==> 1/2 SentinelaMonitor.exe (sem janela)'
python -m PyInstaller @comum --noconsole --name SentinelaMonitor --distpath "$Trab\monitor" "$PSScriptRoot\entrada_monitor.py"
if ($LASTEXITCODE -ne 0) { throw 'falhou ao gerar o monitor' }

Write-Host '==> 2/2 Sentinela-Setup.exe (com o monitor dentro)'
python -m PyInstaller @comum --console --name Sentinela-Setup --distpath (Join-Path $Raiz 'dist') `
    --add-binary "$Trab\monitor\SentinelaMonitor.exe;." "$PSScriptRoot\entrada_cli.py"
if ($LASTEXITCODE -ne 0) { throw 'falhou ao gerar o instalador' }

$exe = Get-Item (Join-Path $Raiz 'dist\Sentinela-Setup.exe')
Write-Host ("`nPronto: {0} ({1:N1} MB)" -f $exe.FullName, ($exe.Length / 1MB))
Write-Host ("SHA-256: {0}" -f (Get-FileHash $exe -Algorithm SHA256).Hash)
