# Kit de teste do Sentinela. Cria arquivos INOFENSIVOS que imitam padrões de
# ameaça, espera o monitor reagir e mostra o resultado de cada um.
#
#   TESTAR.bat                       testa na pasta Downloads
#   testar.ps1 -Pasta C:\outra       testa em outra pasta monitorada
#   testar.ps1 -Manter               não apaga os arquivos de teste no fim

param(
    [string]$Pasta = (Join-Path $HOME 'Downloads'),
    [int]$Espera = 60,
    [switch]$Manter
)
$ErrorActionPreference = 'Stop'
$Raiz = $PSScriptRoot
$pyTxt = Join-Path $Raiz 'python.txt'
$py = if (Test-Path $pyTxt) { (Get-Content $pyTxt -Raw).Trim() } else { 'python' }

function Invoke-Sentinela { Push-Location $Raiz; try { & $py -m sentinela @args } finally { Pop-Location } }

# 1. O monitor está rodando?
$rodando = Get-CimInstance Win32_Process -Filter "CommandLine LIKE '%-m sentinela monitorar%'"
if (-not $rodando) {
    Write-Warning 'O monitor não está rodando.'
    if (Get-ScheduledTask -TaskName 'Sentinela Monitor' -ErrorAction SilentlyContinue) {
        Write-Host 'Iniciando a tarefa "Sentinela Monitor"...'
        Start-ScheduledTask -TaskName 'Sentinela Monitor'
        Start-Sleep 5
    } else {
        throw 'Instale primeiro com INSTALAR.bat (ou rode "sentinela.cmd monitorar" em outra janela).'
    }
}
Write-Host "Monitor ativo. Criando arquivos de teste em $Pasta ..."

# 2. Arquivos de teste. Os textos são montados em partes para que este próprio
#    script não seja detectado se estiver numa pasta monitorada.
$dir = Join-Path $Pasta ('sentinela-teste-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $dir | Out-Null
$inicio = (Get-Date).AddSeconds(-2).ToString('yyyy-MM-ddTHH:mm:ss')

$casos = @(
    @{ Nome = 'marcador_teste.txt'; Esperado = 'quarentena'
       Texto = 'SENTINELA-ARQUIVO-' + 'DE-TESTE-INOFENSIVO-7f3a9c'
       Explica = 'regra YARA de teste (nota 100)' },
    @{ Nome = 'fatura.pdf.exe'; Esperado = 'alertado'
       Texto = 'apenas texto, não é programa'
       Explica = 'extensão dupla' },
    @{ Nome = 'foto_ferias.jpg'; Esperado = 'alertado'
       Texto = 'M' + 'Z este arquivo finge ser executável'
       Explica = 'executável disfarçado de imagem' },
    @{ Nome = 'LEIA_PARA_RECUPERAR.txt'; Esperado = 'alertado'
       Texto = ('Your files have ' + 'been encrypted. Pay in bit' + 'coin to decrypt. Use Tor Browser: abc.oni' + 'on')
       Explica = 'texto de nota de resgate' },
    @{ Nome = 'relatorio_limpo.txt'; Esperado = 'nada'
       Texto = 'Relatório comum, nada de suspeito aqui.'
       Explica = 'controle: não deve ser detectado' }
)
foreach ($c in $casos) {
    [IO.File]::WriteAllText((Join-Path $dir $c.Nome), $c.Texto)
}

# 3. Espera o monitor analisar (ele espera o arquivo ficar estável por um ciclo).
#    O código Python abaixo usa só aspas simples: o PowerShell 5.1 estraga aspas
#    duplas em argumentos de programas externos.
$consulta = @"
import sqlite3, sys
con = sqlite3.connect(r'$Raiz\dados\sentinela.db')
for caminho, acao, veredito, pontos in con.execute(
        'SELECT caminho, acao, veredito, pontuacao FROM deteccoes WHERE ts >= ? AND caminho LIKE ?',
        ('$inicio', r'$dir%')):
    print(f'{caminho}|{acao}|{veredito}|{pontos}')
"@
$esperados = ($casos | Where-Object { $_.Esperado -ne 'nada' }).Count
$achados = @{}
$limite = (Get-Date).AddSeconds($Espera)
Write-Host -NoNewline 'Aguardando o monitor'
while ((Get-Date) -lt $limite) {
    Start-Sleep 3
    Write-Host -NoNewline '.'
    foreach ($linha in (& $py -c $consulta)) {
        $partes = $linha -split '\|'
        $achados[(Split-Path $partes[0] -Leaf)] = $partes
    }
    if ($achados.Count -ge $esperados) { break }
}
Write-Host ''

# 4. Resultado
$ok = 0
Write-Host "`nResultado:" -ForegroundColor Cyan
foreach ($c in $casos) {
    $r = $achados[$c.Nome]
    $obtido = if ($r) { "$($r[1]) ($($r[2]) $($r[3]))" } else { 'nada' }
    $passou = if ($c.Esperado -eq 'nada') { -not $r } else { $r -and $r[1] -eq $c.Esperado }
    if ($passou) { $ok++ }
    $cor = if ($passou) { 'Green' } else { 'Red' }
    Write-Host ('  [{0}] {1,-26} esperado: {2,-10} obtido: {3}   ({4})' -f ($(if ($passou) { 'OK ' } else { 'ERRO' })), $c.Nome, $c.Esperado, $obtido, $c.Explica) -ForegroundColor $cor
}
Write-Host "`n$ok de $($casos.Count) casos corretos." -ForegroundColor $(if ($ok -eq $casos.Count) { 'Green' } else { 'Yellow' })

# 5. Limpeza: apaga a pasta de teste e os itens de teste da quarentena.
if (-not $Manter) {
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
    $limpar = @"
import sqlite3, os
con = sqlite3.connect(r'$Raiz\dados\sentinela.db')
for i, arq in con.execute('SELECT id, arquivo_quarentena FROM quarentena WHERE restaurado=0 AND caminho_original LIKE ?', (r'$dir%',)).fetchall():
    if os.path.exists(arq): os.remove(arq)
    con.execute('UPDATE quarentena SET restaurado=2 WHERE id=?', (i,))
con.commit()
"@
    & $py -c $limpar
    Write-Host 'Arquivos de teste apagados (as detecções continuam no histórico do painel).'
}

Invoke-Sentinela painel | Out-Null
