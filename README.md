# Sentinela

Companheiro de segurança para um PC Windows. Ele **não substitui** o antivírus
instalado (Defender, Kaspersky etc.): trabalha ao lado dele, com outra camada de
detecção e um registro do que acontece na máquina.

## O que ele faz

| Função | Como |
|---|---|
| Escanear arquivos | Hashes de malware conhecido (MalwareBazaar e lista própria), regras YARA, ClamAV se estiver instalado, heurísticas (extensão dupla, executável disfarçado, packer, APIs de injeção, scripts suspeitos) |
| Monitorar pastas de risco | Downloads, Área de Trabalho, Temp e Inicializar, checadas a cada 5 s. O arquivo é analisado quando termina de ser gravado |
| Quarentena | O arquivo malicioso é codificado e removido do lugar, e pode ser restaurado |
| Postura do Windows | Antivírus ativo e atualizado, firewall, UAC, atualizações, RDP, SMBv1, BitLocker, com nota de 0 a 100 |
| Acompanhar mudanças | Avisa quando surge um programa na inicialização, uma tarefa agendada, um administrador local ou uma porta aberta |
| Painel | `dados/painel.html`, com nota, detecções, quarentena, itens acompanhados e linha do tempo |
| Alertas | Notificação na bandeja do Windows |

## Instalar e testar num PC

1. Copie `Sentinela.zip` para o PC e extraia em qualquer pasta.
2. Dê dois cliques em **`INSTALAR.bat`**. Não precisa ser administrador. Ele:
   - procura o Python 3.10+ e, se não achar, instala o Python 3.12 pelo `winget`, só para o usuário;
   - copia o Sentinela para `%USERPROFILE%\Sentinela`;
   - instala `yara-python` e `pefile`;
   - baixa as assinaturas (hashes do MalwareBazaar e regras do YARA-Forge);
   - tira a primeira foto da postura do Windows;
   - cria a tarefa **Sentinela Monitor**, que roda agora e a cada logon;
   - cria o atalho **Sentinela - Painel** na Área de Trabalho.
3. Dê dois cliques em **`%USERPROFILE%\Sentinela\TESTAR.bat`**. Ele cria em Downloads 5 arquivos
   inofensivos que imitam ameaças, espera o monitor reagir, mostra o resultado de cada um
   (o esperado é "5 de 5 casos corretos"), apaga os arquivos de teste e abre o painel.
4. Para remover: **`DESINSTALAR.bat`** na pasta instalada. A pasta com o histórico fica até você apagá-la.

Sem internet, o passo das assinaturas falha com um aviso e o resto funciona. O monitor
tenta atualizar de novo uma vez por dia.

## Instalar com o .exe (sem Python no PC)

O `Sentinela-Setup.exe` é um único arquivo com o Python e as bibliotecas dentro.

1. Dois cliques no **`Sentinela-Setup.exe`**. Ele pergunta onde instalar
   (padrão `%LOCALAPPDATA%\Programs\Sentinela`) e, se você quiser, a Auth-Key do abuse.ch.
2. Ele instala `Sentinela.exe` e `SentinelaMonitor.exe`, baixa as assinaturas, tira a foto
   da postura e cria a tarefa **Sentinela Monitor**.
3. Ele cria os atalhos: **Sentinela - Painel** na Área de Trabalho e, no **Menu Iniciar > Sentinela**,
   Painel, Testar, Escanear Downloads e Desinstalar.
4. No fim, ele oferece rodar o teste dos 5 arquivos.
5. Para remover, vá em **Configurações > Aplicativos instalados > Sentinela** ou use o atalho Desinstalar.

Para gerar o .exe (num PC com Python, `pyinstaller`, `yara-python` e `pefile`):

```powershell
powershell -ExecutionPolicy Bypass -File empacotar\gerar_exe.ps1
```

O resultado sai em `dist\Sentinela-Setup.exe`.

> **Atenção: antivírus e SmartScreen.** Executáveis do PyInstaller sem assinatura digital
> costumam ser bloqueados ou apagados por antivírus. No PC de desenvolvimento, com Kaspersky
> Endpoint Security, o `SentinelaMonitor.exe` foi apagado logo depois de gerado. O SmartScreen
> também mostra "o Windows protegeu o computador". A solução real é assinar os dois .exe com um
> **certificado de assinatura de código**. Numa empresa, combine com o TI: gerar o .exe numa
> máquina liberada, assinar e, se preciso, cadastrar o hash no console do antivírus.
> Não desligue o antivírus para contornar isso. Enquanto não houver assinatura, o instalador
> pelo zip (`INSTALAR.bat`) é o caminho que funciona.

## Comandos

Na pasta instalada, `sentinela.cmd` chama o Python certo:

```powershell
.\sentinela.cmd escanear C:\Users\fulano\Downloads   # varredura manual
.\sentinela.cmd escanear D:\ --so-alertar            # sem mover para a quarentena
.\sentinela.cmd postura                              # nota e checagens do Windows
.\sentinela.cmd painel                               # gera e abre o painel
.\sentinela.cmd deteccoes                            # últimas detecções
.\sentinela.cmd atualizar                            # MalwareBazaar + YARA-Forge
.\sentinela.cmd motores                              # quais motores estão ativos
.\sentinela.cmd quarentena listar
.\sentinela.cmd quarentena restaurar 3
.\sentinela.cmd monitorar                            # monitor em primeiro plano
```

O monitor só analisa arquivos que **aparecem ou mudam** depois que ele começou. Para
checar o que já estava no PC, rode uma varredura manual com `--so-alertar` primeiro.

## Aumentar a detecção

- **Regras YARA da comunidade:** baixe o pacote *core* do [YARA-Forge](https://yarahq.github.io/) e extraia os `.yar` em `dados/regras/`.
- **ClamAV:** instale pelo site oficial e rode `freshclam`. O Sentinela encontra o `clamdscan`/`clamscan` sozinho. Com o serviço `clamd` rodando, a análise fica bem mais rápida.
- **Regras YARA-Forge:** já vêm na instalação (cerca de 5 mil regras) e o monitor atualiza uma vez por dia.
- **Hashes do MalwareBazaar:** exigem uma Auth-Key gratuita. Crie a sua em https://auth.abuse.ch/
  e instale com `INSTALAR.bat -ChaveAbuse SUA-CHAVE`, ou coloque-a em `"abusech_auth_key"`
  no `dados\config.json` e rode `sentinela.cmd atualizar`. Sem a chave, esse passo é pulado.
- **Hashes próprios:** cole SHA-256 em `regras/hashes_proprios.txt`.

## Ajustes

`dados/config.json` é criado na primeira execução:

- `pastas_monitoradas`: lista de pastas.
- `acao_malicioso`: `"quarentena"` (padrão) ou `"alertar"`.
- `pontuacao_suspeito` / `pontuacao_malicioso`: limites (40 / 80).
- `intervalo_postura_min`: de quanto em quanto tempo refaz a checagem do Windows (60).

## Testar sem malware

Use o `TESTAR.bat`. Para um teste manual, crie em Downloads um `.txt` com o texto
`SENTINELA-ARQUIVO-DE-TESTE-` seguido de `INOFENSIVO-7f3a9c`, tudo junto numa linha:
em alguns segundos ele vai para a quarentena. (O texto vai em duas partes aqui para
este README não ser detectado.) Não use o EICAR: ele dispara o antivírus da máquina e, num PC de empresa,
gera alerta para o time de TI.

## Limites

- Ele **detecta e reage**, mas não bloqueia um arquivo antes de ser aberto. Para isso
  seria preciso um driver de kernel (minifilter) assinado pela Microsoft.
- As heurísticas podem gerar falso positivo, por isso só a nota ≥ 80 vai para a quarentena.
- A postura lê informações do sistema. Algumas (BitLocker, SMB) só aparecem rodando como administrador.
