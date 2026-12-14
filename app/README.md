# Sentinela (app para Windows)

Programa de segurança com janela própria e ícone perto do relógio. Ele roda **ao lado** do antivírus do PC
(Kaspersky, Defender...) e não o substitui.

| Página | O que faz |
|---|---|
| Início | Nota de segurança, situação do antivírus, firewall, UAC, atualizações e últimos acontecimentos |
| Escanear arquivos | Analisa Downloads, uma pasta ou um arquivo (regras próprias, vírus conhecidos e o antivírus do PC via AMSI) |
| Verificar o PC | Acesso remoto (AnyDesk, TeamViewer...), o que abre sozinho, instaladores baixados, programas novos, extensões. Só lê |
| Limpar | Monta um plano com caixas de marcar; o que for removido vai para a Quarentena |
| Quarentena | Restaurar ou excluir de vez (arquivos, pastas, inicialização, tarefas, blindagem) |
| Histórico | Detecções e mudanças no sistema (programa novo na inicialização, novo administrador, porta aberta) |
| Configurações | Vigilância, pastas, ação, tema, atualizações |

Em segundo plano ele vigia Downloads, Área de Trabalho, Temp e Inicializar, reavalia o Windows a cada hora
e avisa por notificação. Fechar a janela não para a proteção; para sair, use o menu do ícone perto do relógio.

## Instalar

Baixe `Sentinela-Setup.exe` na página **Releases** do repositório e execute. Ele instala só para o seu usuário,
em `%LOCALAPPDATA%\Programs\Sentinela`, e não pede administrador. A limpeza e a restauração de itens do sistema
pedem permissão (aviso do Windows) só na hora.

Dados, histórico e quarentena ficam em `%LOCALAPPDATA%\Sentinela`. Para desinstalar, use
Configurações do Windows > Aplicativos.

## Atualização automática (GitHub)

O workflow `.github/workflows/sentinela.yml` compila e testa a cada envio para `main`.
Para lançar uma versão:

```powershell
git tag v1.0.1
git push origin v1.0.1
```

O GitHub compila, monta o instalador, calcula o SHA-256 e cria o Release. Os Sentinelas instalados procuram
versões novas 2 minutos depois de abrir e a cada 6 horas. Quando acham uma, baixam, conferem o hash e instalam
em silêncio. Isso pode ser desligado em Configurações.

- O repositório precisa ser **público** para o app baixar os Releases sem senha.
- **Assinatura digital (recomendado):** crie os segredos `CERT_PFX_BASE64` (o .pfx em base64) e `CERT_SENHA`
  no repositório. O workflow assina o exe e o instalador. A partir daí, o app só aceita atualização com o mesmo
  assinante, e antivírus como o Kaspersky confiam mais no programa.

## Desenvolver

```powershell
dotnet build Sentinela.sln
dotnet run --project tests/Sentinela.Testes      # testes do núcleo (não altera o sistema)
dotnet run --project src/Sentinela.App            # abre o app (use SENTINELA_HOME para dados de teste)
```

Para gerar o instalador localmente é preciso o [Inno Setup 6](https://jrsoftware.org/isinfo.php):
`ISCC /DVersao=1.0.0 instalador\Sentinela.iss` depois do `dotnet publish ... -o publicar`.
