"""Postura de segurança do Windows e acompanhamento de mudanças.

Lê o estado do antivírus, firewall, UAC, atualizações, RDP etc. e guarda uma
foto de itens que o malware costuma mexer (inicialização, tarefas agendadas,
administradores locais, portas abertas). A cada nova coleta, o que apareceu de
novo vira evento.
"""

from __future__ import annotations

import json
import subprocess

from .db import Banco

SCRIPT_COLETA = r"""
$ErrorActionPreference = 'SilentlyContinue'
$r = [ordered]@{}
$r.antivirus = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
    ForEach-Object { @{ nome = $_.displayName; estado = [int]$_.productState } })
$mp = Get-MpComputerStatus
if ($mp) { $r.defender = @{
    tempo_real = $mp.RealTimeProtectionEnabled; idade_assinaturas_dias = $mp.AntivirusSignatureAge
    dias_ultima_varredura = $mp.QuickScanAge; modo = "$($mp.AMRunningMode)"; tamper = $mp.IsTamperProtected } }
$r.firewall = @(Get-NetFirewallProfile | ForEach-Object { @{ perfil = "$($_.Name)"; ativo = [bool]($_.Enabled -eq 1 -or $_.Enabled -eq $true) } })
$r.uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
$r.rdp_bloqueado = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
$smb = Get-SmbServerConfiguration
if ($smb) { $r.smb1 = $smb.EnableSMB1Protocol }
$hf = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hf) { $r.ultima_atualizacao = $hf.InstalledOn.ToString('yyyy-MM-dd'); $r.dias_sem_atualizar = [int]((Get-Date) - $hf.InstalledOn).TotalDays }
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
if ($bl) { $r.bitlocker = "$($bl.ProtectionStatus)" }
$os = Get-CimInstance Win32_OperatingSystem
$r.sistema = "$($os.Caption) $($os.Version)"
$r.maquina = $env:COMPUTERNAME
$r.inicializacao = @(Get-CimInstance Win32_StartupCommand | ForEach-Object { "$($_.Name) | $($_.Command) | $($_.Location)" })
$r.tarefas = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } |
    ForEach-Object { "$($_.TaskPath)$($_.TaskName) | " + (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ') })
$r.administradores = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { "$($_.Name)" })
$procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
$r.portas_abertas = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notin @('127.0.0.1','::1') } |
    ForEach-Object { "$($_.LocalPort)/tcp $($procs[[int]$_.OwningProcess])" } | Sort-Object -Unique)
$r | ConvertTo-Json -Depth 5 -Compress
"""

ITENS_ACOMPANHADOS = {
    "inicializacao": ("Novo programa na inicialização", "alto"),
    "tarefas": ("Nova tarefa agendada", "alto"),
    "administradores": ("Novo administrador local", "critico"),
    "portas_abertas": ("Nova porta aberta para a rede", "aviso"),
}


def coletar() -> dict:
    p = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", SCRIPT_COLETA],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    saida = p.stdout.strip().splitlines()
    if not saida:
        raise RuntimeError(f"coleta falhou: {p.stderr.strip()[:500]}")
    return json.loads(saida[-1])


def _estado_av(estado: int) -> tuple[bool, bool]:
    """productState do SecurityCenter2 → (ativo, atualizado)."""
    ativo = ((estado >> 12) & 0xF) in (1, 3)
    atualizado = ((estado >> 4) & 0xF) == 0
    return ativo, atualizado


def avaliar(d: dict) -> list[dict]:
    """Transforma a coleta em checagens com status ok / aviso / alto."""
    c: list[dict] = []

    def add(nome, status, detalhe):
        c.append({"nome": nome, "status": status, "detalhe": detalhe})

    avs = d.get("antivirus") or []
    ativos = [a["nome"] for a in avs if _estado_av(a["estado"])[0]]
    desatualizados = [a["nome"] for a in avs if _estado_av(a["estado"])[0] and not _estado_av(a["estado"])[1]]
    if not ativos:
        add("Antivírus", "alto", "nenhum antivírus ativo registrado no Windows")
    elif desatualizados:
        add("Antivírus", "aviso", "ativo, mas com assinaturas desatualizadas: " + ", ".join(desatualizados))
    else:
        add("Antivírus", "ok", "ativo e atualizado: " + ", ".join(ativos))

    df = d.get("defender")
    if df and df.get("modo", "").lower() in ("normal", ""):
        if not df.get("tempo_real"):
            add("Defender tempo real", "alto", "proteção em tempo real desligada")
        if (df.get("idade_assinaturas_dias") or 0) > 3:
            add("Defender assinaturas", "aviso", f"assinaturas com {df['idade_assinaturas_dias']} dias")

    fw = d.get("firewall") or []
    desligados = [f["perfil"] for f in fw if not f["ativo"]]
    if not fw:
        add("Firewall", "aviso", "não consegui ler o estado do firewall")
    elif desligados:
        add("Firewall", "alto", "desligado nos perfis: " + ", ".join(desligados))
    else:
        add("Firewall", "ok", "ligado em todos os perfis")

    add("UAC", "ok" if d.get("uac") == 1 else "alto",
        "controle de conta de usuário ligado" if d.get("uac") == 1 else "UAC desligado")

    dias = d.get("dias_sem_atualizar")
    if dias is None:
        add("Atualizações", "aviso", "não consegui ler a data da última atualização")
    elif dias > 45:
        add("Atualizações", "alto", f"última atualização há {dias} dias ({d.get('ultima_atualizacao')})")
    elif dias > 30:
        add("Atualizações", "aviso", f"última atualização há {dias} dias")
    else:
        add("Atualizações", "ok", f"última atualização em {d.get('ultima_atualizacao')}")

    if d.get("rdp_bloqueado") == 0:
        add("Área de trabalho remota", "aviso", "RDP liberado; deixe ligado só se for usado")
    else:
        add("Área de trabalho remota", "ok", "RDP desligado")

    if d.get("smb1") is True:
        add("SMBv1", "alto", "protocolo SMBv1 ligado (vetor do WannaCry)")

    if "bitlocker" in d:
        add("BitLocker", "ok" if d["bitlocker"] == "On" else "aviso",
            "disco do sistema criptografado" if d["bitlocker"] == "On" else "disco do sistema sem BitLocker")

    return c


def pontuacao(checagens: list[dict]) -> int:
    peso = {"ok": 0, "aviso": 8, "alto": 20}
    return max(0, 100 - sum(peso[x["status"]] for x in checagens))


def executar(banco: Banco) -> dict:
    """Coleta, avalia, compara com a foto anterior e registra tudo."""
    d = coletar()
    d["checagens"] = avaliar(d)
    d["pontuacao"] = pontuacao(d["checagens"])

    anterior = banco.get_estado("foto_postura")
    novidades: dict[str, list[str]] = {}
    if anterior is not None:
        for chave, (titulo, sev) in ITENS_ACOMPANHADOS.items():
            novos = sorted(set(d.get(chave) or []) - set(anterior.get(chave) or []))
            removidos = sorted(set(anterior.get(chave) or []) - set(d.get(chave) or []))
            for item in novos:
                banco.evento("mudanca", sev, f"{titulo}: {item.split(' | ')[0]}", item)
            for item in removidos:
                banco.evento("mudanca", "info", f"Removido de {chave}: {item.split(' | ')[0]}", item)
            if novos:
                novidades[chave] = novos

        status_antes = {x["nome"]: x["status"] for x in anterior.get("checagens", [])}
        for x in d["checagens"]:
            antes = status_antes.get(x["nome"])
            if antes and antes != x["status"]:
                sev = "alto" if x["status"] == "alto" else ("info" if x["status"] == "ok" else "aviso")
                banco.evento("postura", sev, f"{x['nome']}: {antes} → {x['status']}", x["detalhe"])
    else:
        banco.evento("postura", "info", "Primeira foto do sistema registrada",
                     {k: len(d.get(k) or []) for k in ITENS_ACOMPANHADOS})

    d["novidades"] = novidades
    banco.set_estado("foto_postura", {k: d.get(k) for k in list(ITENS_ACOMPANHADOS) + ["checagens"]})
    banco.salvar_postura(d)
    return d
