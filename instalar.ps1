# Instalador do Sentinela (por usuário, não precisa de administrador).
#
#   INSTALAR.bat                      instala em %USERPROFILE%\Sentinela
#   instalar.ps1 -Destino D:\Sent     instala em outra pasta
#   instalar.ps1 -SemTarefa           não cria a tarefa em segundo plano nem o atalho (modo de teste)
#   instalar.ps1 -SemAtualizar        não baixa assinaturas agora (PC sem internet)
#   instalar.ps1 -Remover             remove a tarefa e o atalho; os dados ficam
#   instalar.ps1 -ChaveAbuse XXXX     grava a Auth-Key gratuita do abuse.ch (hashes do MalwareBazaar)

param(
    [string]$Destino = (Join-Path $HOME 'Sentinela'),
    [string]$ChaveAbuse,
    [switch]$SemTarefa,
    [switch]$SemAtualizar,
    [switch]$Remover
)
$ErrorActionPreference = 'Stop'
$NomeTarefa = 'Sentinela Monitor'
$Origem = $PSScriptRoot
$Atalho = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Sentinela - Painel.lnk'

function Write-Passo($texto) { Write-Host "`n==> $texto" -ForegroundColor Cyan }

function Stop-Monitor {
    # Pelo comando, não pelo nome: o Python da Microsoft Store roda como python3.13.exe.
    Get-CimInstance Win32_Process -Filter "CommandLine LIKE '%-m sentinela monitorar%'" |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

if ($Remover) {
    Unregister-ScheduledTask -TaskName $NomeTarefa -Confirm:$false -ErrorAction SilentlyContinue
    Stop-Monitor
    Remove-Item $Atalho -ErrorAction SilentlyContinue
    Write-Host "Sentinela removido (tarefa, processo e atalho)."
    Write-Host "Os arquivos e a quarentena continuam em $Destino. Apague a pasta se não precisar mais deles."
    return
}

# ---------- 1. Python ----------
function Find-Python {
    $candidatos = @('python', 'py')
    $candidatos += Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe", "$env:ProgramFiles\Python3*\python.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | ForEach-Object FullName
    foreach ($c in $candidatos) {
        try {
            $argPy = if ($c -eq 'py') { @('-3', '-c') } else { @('-c') }
            $saida = & $c @argPy 'import sys; print(sys.executable); sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>$null
            if ($LASTEXITCODE -eq 0 -and $saida -and (Test-Path $saida.Trim())) { return $saida.Trim() }
        } catch { }
    }
    return $null
}

Write-Passo 'Procurando Python 3.10+'
$py = Find-Python
if (-not $py) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw 'Python 3.10+ não encontrado e o winget não está disponível. Instale o Python em https://www.python.org/downloads/ (marque "Add python.exe to PATH") e rode de novo.'
    }
    Write-Host 'Python não encontrado. Instalando o Python 3.12 pelo winget (só para este usuário)...'
    winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements
    $py = Find-Python
    if (-not $py) { throw 'A instalação do Python não funcionou. Instale manualmente e rode de novo.' }
}
Write-Host "Python: $py"
$pyw = Join-Path (Split-Path $py) 'pythonw.exe'
if (-not (Test-Path $pyw)) { $pyw = $py }

# ---------- 2. Arquivos ----------
Write-Passo "Copiando para $Destino"
Stop-Monitor
New-Item -ItemType Directory -Force $Destino | Out-Null
$mesmaPasta = (Resolve-Path $Origem).Path.TrimEnd('\') -eq (Resolve-Path $Destino).Path.TrimEnd('\')
if (-not $mesmaPasta) {
    Remove-Item (Join-Path $Destino 'sentinela') -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($item in 'sentinela', 'regras', 'requirements.txt', 'README.md', 'instalar.ps1', 'testar.ps1',
                      'TESTAR.bat', 'DESINSTALAR.bat', 'PAINEL.bat') {
        $p = Join-Path $Origem $item
        if (Test-Path $p) { Copy-Item $p $Destino -Recurse -Force }
    }
}
Get-ChildItem $Destino -Recurse -Directory -Filter __pycache__ | Remove-Item -Recurse -Force
Set-Content (Join-Path $Destino 'python.txt') $py -Encoding UTF8
Set-Content (Join-Path $Destino 'sentinela.cmd') "@echo off`r`ncd /d `"%~dp0`"`r`n`"$py`" -m sentinela %*`r`n" -Encoding ASCII

# ---------- 3. Dependências ----------
Write-Passo 'Instalando yara-python e pefile'
& $py -m pip install --user --disable-pip-version-check -q -r (Join-Path $Destino 'requirements.txt')
if ($LASTEXITCODE -ne 0) { Write-Warning 'pip falhou. O Sentinela funciona sem YARA/pefile, mas detecta menos.' }

Push-Location $Destino
try {
    if ($ChaveAbuse) {
        # Grava pelo próprio Python para manter o config.json válido.
        $env:SENTINELA_CHAVE = $ChaveAbuse
        & $py -c 'import os; from sentinela.config import Config; c = Config.carregar(); c.abusech_auth_key = os.environ[''SENTINELA_CHAVE'']; c.salvar()'
        Remove-Item Env:SENTINELA_CHAVE
    }

    # ---------- 4. Assinaturas ----------
    if (-not $SemAtualizar) {
        Write-Passo 'Baixando assinaturas (MalwareBazaar e YARA-Forge)'
        & $py -m sentinela atualizar
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Parte da atualização falhou. O monitor tenta de novo uma vez por dia.' }
    }

    # ---------- 5. Primeira foto ----------
    Write-Passo 'Coletando a postura de segurança (leva ~30 s)'
    & $py -m sentinela postura
} finally { Pop-Location }

# ---------- 6. Tarefa e atalho ----------
if (-not $SemTarefa) {
    Write-Passo 'Criando a tarefa em segundo plano'
    $acao = New-ScheduledTaskAction -Execute $pyw -Argument '-m sentinela monitorar' -WorkingDirectory $Destino
    $gatilho = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $ajustes = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $NomeTarefa -Action $acao -Trigger $gatilho -Settings $ajustes `
        -Description 'Sentinela: vigia pastas de risco e a postura de segurança do Windows' -Force | Out-Null
    Start-ScheduledTask -TaskName $NomeTarefa

    $ws = New-Object -ComObject WScript.Shell
    $lnk = $ws.CreateShortcut($Atalho)
    $lnk.TargetPath = Join-Path $Destino 'PAINEL.bat'
    $lnk.WorkingDirectory = $Destino
    $lnk.IconLocation = "$env:SystemRoot\System32\shell32.dll,77"
    $lnk.WindowStyle = 7
    $lnk.Save()
}

Write-Host "`nPronto." -ForegroundColor Green
Write-Host "  Pasta:   $Destino"
Write-Host "  Painel:  $Destino\PAINEL.bat"
if (-not $SemTarefa) {
    Write-Host "  Atalho:  'Sentinela - Painel' na Área de Trabalho"
    Write-Host "  Monitor: rodando agora e a cada logon (tarefa '$NomeTarefa')"
}
Write-Host "  Teste:   $Destino\TESTAR.bat"
