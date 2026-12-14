"""Instalação a partir do Sentinela-Setup.exe (versão empacotada).

Instala por usuário, sem administrador, em %LOCALAPPDATA%\\Programs\\Sentinela:
  Sentinela.exe          linha de comando (painel, escanear, testar, desinstalar...)
  SentinelaMonitor.exe   monitor sem janela, iniciado pela tarefa agendada a cada logon
  dados\\                config, banco, quarentena, painel e assinaturas baixadas
Também cria atalhos e a entrada em "Aplicativos instalados" do Windows.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import __version__
from .config import EMPACOTADO, PASTA_PROGRAMA, RAIZ_PROJETO

NOME_TAREFA = "Sentinela Monitor"
CHAVE_DESINSTALAR = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Sentinela"
SEM_JANELA = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def destino_padrao() -> Path:
    return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "Programs" / "Sentinela"


def esta_instalado_aqui() -> bool:
    return EMPACOTADO and (PASTA_PROGRAMA / "SentinelaMonitor.exe").exists()


def _ps(script: str, **variaveis: str) -> subprocess.CompletedProcess:
    """Roda PowerShell passando valores por variável de ambiente (sem problemas de aspas)."""
    env = os.environ.copy()
    env.update({f"SENT_{k.upper()}": str(v) for k, v in variaveis.items()})
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, creationflags=SEM_JANELA,
    )


def parar_monitor() -> None:
    _ps(
        f"Stop-ScheduledTask -TaskName '{NOME_TAREFA}' -ErrorAction SilentlyContinue;"
        "Get-CimInstance Win32_Process -Filter \"Name='SentinelaMonitor.exe' OR CommandLine LIKE '%-m sentinela monitorar%'\" |"
        " Where-Object { $_.ProcessId -ne $PID } |"  # este PowerShell tem o mesmo texto na linha de comando
        " ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
    )
    time.sleep(1)


SCRIPT_TAREFA = r"""
$d = $env:SENT_DESTINO
$acao = New-ScheduledTaskAction -Execute (Join-Path $d 'SentinelaMonitor.exe') -WorkingDirectory $d
$gatilho = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$ajustes = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5)
Register-ScheduledTask -TaskName $env:SENT_TAREFA -Action $acao -Trigger $gatilho -Settings $ajustes `
    -Description 'Sentinela: vigia pastas de risco e a postura de segurança do Windows' -Force | Out-Null
Start-ScheduledTask -TaskName $env:SENT_TAREFA
"""

SCRIPT_ATALHOS = r"""
$d = $env:SENT_DESTINO
$exe = Join-Path $d 'Sentinela.exe'
$ws = New-Object -ComObject WScript.Shell
function New-Atalho($arquivo, $argumentos, $descricao, $icone) {
    $l = $ws.CreateShortcut($arquivo)
    $l.TargetPath = $exe; $l.Arguments = $argumentos; $l.WorkingDirectory = $d
    $l.Description = $descricao; $l.IconLocation = "$env:SystemRoot\System32\shell32.dll,$icone"
    $l.Save()
}
$menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'Sentinela'
New-Item -ItemType Directory -Force $menu | Out-Null
New-Atalho (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Sentinela - Painel.lnk') 'painel' 'Abrir o painel do Sentinela' 77
New-Atalho (Join-Path $menu 'Sentinela - Painel.lnk') 'painel' 'Abrir o painel do Sentinela' 77
New-Atalho (Join-Path $menu 'Sentinela - Testar.lnk') 'testar' 'Testar se o Sentinela está detectando' 23
New-Atalho (Join-Path $menu 'Sentinela - Escanear Downloads.lnk') 'escanear-downloads' 'Varredura da pasta Downloads' 22
New-Atalho (Join-Path $menu 'Desinstalar Sentinela.lnk') 'desinstalar' 'Remover o Sentinela' 31
"""

SCRIPT_REMOVER_ATALHOS = r"""
Remove-Item (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Sentinela - Painel.lnk') -ErrorAction SilentlyContinue
Remove-Item (Join-Path ([Environment]::GetFolderPath('Programs')) 'Sentinela') -Recurse -Force -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $env:SENT_TAREFA -Confirm:$false -ErrorAction SilentlyContinue
"""


def _registrar_desinstalacao(destino: Path) -> None:
    import winreg

    exe = destino / "Sentinela.exe"
    tamanho_kb = sum(f.stat().st_size for f in destino.glob("*.exe")) // 1024
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CHAVE_DESINSTALAR) as k:
        for nome, valor in {
            "DisplayName": "Sentinela",
            "DisplayVersion": __version__,
            "Publisher": "Sentinela",
            "DisplayIcon": f"{exe},0",
            "InstallLocation": str(destino),
            "UninstallString": f'"{exe}" desinstalar',
            "QuietUninstallString": f'"{exe}" desinstalar --sim',
        }.items():
            winreg.SetValueEx(k, nome, 0, winreg.REG_SZ, valor)
        winreg.SetValueEx(k, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(k, "NoRepair", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(k, "EstimatedSize", 0, winreg.REG_DWORD, tamanho_kb)


def _rodar_instalado(destino: Path, *args: str) -> int:
    """Roda o Sentinela.exe já instalado, para que use a pasta de dados de lá."""
    env = {k: v for k, v in os.environ.items() if k != "SENTINELA_HOME"}
    return subprocess.run([str(destino / "Sentinela.exe"), *args], cwd=destino, env=env).returncode


def instalar(destino: Path | None = None, sem_tarefa: bool = False, sem_atualizar: bool = False,
             chave_abuse: str | None = None) -> Path:
    if not EMPACOTADO:
        raise SystemExit("Pelo Python, instale com INSTALAR.bat. Este comando é para o Sentinela-Setup.exe.")
    destino = (destino or destino_padrao()).resolve()
    monitor_embutido = RAIZ_PROJETO / "SentinelaMonitor.exe"

    print(f"\n==> Instalando em {destino}")
    parar_monitor()
    destino.mkdir(parents=True, exist_ok=True)
    origem = Path(sys.executable).resolve()
    if origem != (destino / "Sentinela.exe").resolve():
        shutil.copy2(origem, destino / "Sentinela.exe")
    shutil.copy2(monitor_embutido, destino / "SentinelaMonitor.exe")

    if chave_abuse:
        # grava a chave no config.json da pasta instalada
        from .config import Config
        antigo = os.environ.get("SENTINELA_HOME")
        os.environ["SENTINELA_HOME"] = str(destino / "dados")
        try:
            c = Config.carregar()
            c.abusech_auth_key = chave_abuse.strip()
            c.salvar()
        finally:
            if antigo is None:
                os.environ.pop("SENTINELA_HOME", None)
            else:
                os.environ["SENTINELA_HOME"] = antigo

    if not sem_atualizar:
        print("\n==> Baixando assinaturas (YARA-Forge e, com chave, MalwareBazaar)")
        if _rodar_instalado(destino, "atualizar") != 0:
            print("    Aviso: parte da atualização falhou. O monitor tenta de novo uma vez por dia.")

    print("\n==> Coletando a postura de segurança (leva uns 30 s)")
    _rodar_instalado(destino, "postura")

    if not sem_tarefa:
        print("\n==> Criando a tarefa em segundo plano, atalhos e a entrada em Aplicativos instalados")
        r = _ps(SCRIPT_TAREFA, destino=destino, tarefa=NOME_TAREFA)
        if r.returncode != 0:
            print("    Aviso: não consegui criar a tarefa agendada:", r.stderr.strip()[:300])
        r = _ps(SCRIPT_ATALHOS, destino=destino)
        if r.returncode != 0:
            print("    Aviso: não consegui criar os atalhos:", r.stderr.strip()[:300])
        _registrar_desinstalacao(destino)

    print("\nPronto.")
    print(f"  Pasta:   {destino}")
    if not sem_tarefa:
        print("  Monitor: rodando agora e a cada logon")
        print("  Painel:  atalho 'Sentinela - Painel' na Área de Trabalho")
        print("  Menu Iniciar > Sentinela: Painel, Testar, Escanear Downloads, Desinstalar")
    return destino


def desinstalar(apagar_dados: bool | None = None) -> None:
    destino = PASTA_PROGRAMA
    print("Removendo o Sentinela...")
    parar_monitor()
    _ps(SCRIPT_REMOVER_ATALHOS, tarefa=NOME_TAREFA)
    try:
        import winreg
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, CHAVE_DESINSTALAR)
    except OSError:
        pass

    if apagar_dados is None:
        resp = input("Apagar também o histórico e a quarentena? [s/N] ").strip().lower()
        apagar_dados = resp in ("s", "sim", "y")

    if EMPACOTADO and destino.exists():
        (destino / "SentinelaMonitor.exe").unlink(missing_ok=True)
        # O próprio Sentinela.exe está em uso: um cmd separado apaga depois que este processo sair.
        comando = (f'ping -n 3 127.0.0.1 >nul & del /f /q "{destino / "Sentinela.exe"}"'
                   + (f' & rmdir /s /q "{destino}"' if apagar_dados else ""))
        subprocess.Popen(["cmd", "/c", comando], creationflags=SEM_JANELA | subprocess.DETACHED_PROCESS,
                         close_fds=True)
    print("Sentinela removido." + ("" if apagar_dados else f" Os dados continuam em {destino / 'dados'}."))
