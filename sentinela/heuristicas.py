"""Heurísticas simples e baratas. Cada sinal soma pontos; nenhum sozinho condena."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

try:
    import pefile  # opcional
except ImportError:  # pragma: no cover
    pefile = None

EXT_EXECUTAVEIS = {".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".msi", ".msp"}
EXT_SCRIPTS = {".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".ps1", ".bat", ".cmd", ".lnk"}
EXT_CONTAINERS = {".iso", ".img", ".vhd", ".vhdx"}
EXT_MACRO = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}
EXT_DOCUMENTOS = r"pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp3|mp4|zip|rar|csv"
PASTAS_RISCO = ("downloads", "\\temp\\", "appdata\\local\\temp", "\\startup")

IMPORTS_INJECAO = {
    b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread",
    b"NtUnmapViewOfSection", b"QueueUserAPC", b"SetThreadContext",
}
IMPORTS_ESPIONAGEM = {b"SetWindowsHookExA", b"SetWindowsHookExW", b"GetAsyncKeyState"}

PADROES_SCRIPT = [
    (re.compile(rb"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}", re.I), 30, "PowerShell com comando codificado"),
    (re.compile(rb"FromBase64String", re.I), 10, "decodifica Base64"),
    (re.compile(rb"(IEX|Invoke-Expression)\b", re.I), 15, "executa texto como código (IEX)"),
    (re.compile(rb"DownloadString|DownloadFile|Invoke-WebRequest|Net\.WebClient|bitsadmin", re.I), 15,
     "baixa conteúdo da internet"),
    (re.compile(rb"WScript\.Shell|Shell\.Application", re.I), 10, "usa WScript.Shell"),
    (re.compile(rb"-w(indowstyle)?\s+hidden", re.I), 15, "janela oculta"),
    (re.compile(rb"Set-MpPreference|DisableRealtimeMonitoring|Add-MpPreference\s+-ExclusionPath", re.I), 40,
     "tenta desligar ou excluir o antivírus"),
    (re.compile(rb"vssadmin\s+delete\s+shadows|wbadmin\s+delete|bcdedit.+recoveryenabled\s+no", re.I), 50,
     "apaga cópias de sombra (padrão de ransomware)"),
    (re.compile(rb"schtasks\s+/create|CurrentVersion\\Run", re.I), 15, "cria persistência na inicialização"),
]


def entropia(dados: bytes) -> float:
    if not dados:
        return 0.0
    n = len(dados)
    return -sum(c / n * math.log2(c / n) for c in Counter(dados).values())


def analisar(caminho: Path, cabecalho: bytes, conteudo_curto: bytes | None) -> list[tuple[int, str]]:
    """Retorna lista de (pontos, motivo)."""
    sinais: list[tuple[int, str]] = []
    nome = caminho.name
    ext = caminho.suffix.lower()
    caminho_low = str(caminho).lower()
    eh_pe = cabecalho[:2] == b"MZ"
    em_pasta_risco = any(p in caminho_low for p in PASTAS_RISCO)

    if "‮" in nome:
        sinais.append((60, "nome com caractere de inversão RTLO (disfarça a extensão)"))

    if re.search(rf"\.({EXT_DOCUMENTOS})\s*\.(exe|scr|com|pif|bat|cmd|js|vbs|hta|lnk)$", nome, re.I):
        sinais.append((50, "extensão dupla (ex.: fatura.pdf.exe)"))

    if eh_pe and ext not in EXT_EXECUTAVEIS | {".bin", ".dat", ".tmp", ".mui", ".ocx", ".drv", ".efi", ".node", ".pyd"}:
        sinais.append((40, f"é um executável disfarçado de '{ext or 'sem extensão'}'"))

    if em_pasta_risco:
        if ext in EXT_EXECUTAVEIS or eh_pe:
            sinais.append((10, "executável em pasta de risco"))
        elif ext in EXT_SCRIPTS:
            sinais.append((15, "script em pasta de risco"))
        elif ext in EXT_CONTAINERS:
            sinais.append((10, "imagem de disco baixada (técnica comum para driblar avisos)"))
        if "\\startup" in caminho_low:
            sinais.append((20, "arquivo na pasta de inicialização do Windows"))

    if ext in EXT_MACRO:
        sinais.append((10, "documento Office com macros"))

    if conteudo_curto is not None and (ext in EXT_SCRIPTS or ext in {".txt", ".xml", ".html", ".htm", ".svg"}):
        for padrao, pontos, motivo in PADROES_SCRIPT:
            if padrao.search(conteudo_curto):
                sinais.append((pontos, f"script: {motivo}"))

    if eh_pe:
        sinais.extend(_analisar_pe(caminho, conteudo_curto))

    return sinais


def _analisar_pe(caminho: Path, conteudo_curto: bytes | None) -> list[tuple[int, str]]:
    sinais: list[tuple[int, str]] = []
    if pefile is None:
        if conteudo_curto and entropia(conteudo_curto) > 7.4:
            sinais.append((15, "executável com entropia muito alta (compactado ou cifrado)"))
        return sinais
    try:
        pe = pefile.PE(str(caminho), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception:
        return [(10, "executável com cabeçalho PE inválido ou corrompido")]
    try:
        altas = [s for s in pe.sections if s.get_entropy() > 7.2 and s.SizeOfRawData > 4096]
        if altas:
            sinais.append((15, "seções com entropia alta (provável packer)"))
        nomes = {s.Name.rstrip(b"\x00") for s in pe.sections}
        if nomes & {b"UPX0", b"UPX1", b".aspack", b".petite", b"MPRESS1", b".themida", b".vmp0"}:
            sinais.append((15, "compactado com packer conhecido"))
        for s in pe.sections:
            if s.Characteristics & 0x20000000 and s.Characteristics & 0x80000000:
                sinais.append((15, "seção gravável e executável ao mesmo tempo"))
                break
        imports = set()
        for entrada in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in entrada.imports:
                if imp.name:
                    imports.add(imp.name)
        if not imports:
            sinais.append((10, "executável sem tabela de imports (típico de código ofuscado)"))
        inj = imports & IMPORTS_INJECAO
        if len(inj) >= 2:
            sinais.append((25, "usa APIs de injeção em outro processo: " + ", ".join(sorted(i.decode() for i in inj))))
        if imports & IMPORTS_ESPIONAGEM:
            sinais.append((15, "usa APIs de captura de teclado"))
    finally:
        pe.close()
    return sinais
