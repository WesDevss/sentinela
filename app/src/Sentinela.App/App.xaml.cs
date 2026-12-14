using System.Diagnostics;
using System.Windows;
using Sentinela.Core;
using Wpf.Ui.Appearance;
using Forms = System.Windows.Forms;

namespace Sentinela.App;

public partial class App : Application
{
    public static Config Config { get; set; } = new();
    public static Core.Monitor Monitor { get; private set; } = null!;
    public static new App Current => (App)Application.Current;

    Forms.NotifyIcon? _bandeja;
    JanelaPrincipal? _janela;
    Mutex? _unica;
    EventWaitHandle? _mostrar;
    bool _saindo, _avisouBandeja;
    System.Threading.Timer? _timerAtualizacao;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var args = e.Args;
        string? Arg(string nome) { int i = Array.IndexOf(args, nome); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }

        // Modo ajudante: aberto com "Executar como administrador" para limpar/restaurar.
        if (Arg("--elevado") is { } pedido)
        {
            if (Arg("--dados") is { } d) Caminhos.Definir(d);
            Shutdown(Elevado.Atender(pedido, Arg("--hash")));
            return;
        }

        // Uma cópia só: a segunda pede para a primeira aparecer e sai.
        _unica = new Mutex(true, @"Local\Sentinela.App", out bool primeira);
        _mostrar = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\Sentinela.Mostrar");
        if (!primeira) { _mostrar.Set(); Shutdown(); return; }
        new Thread(() => { while (_mostrar.WaitOne()) Dispatcher.Invoke(MostrarJanela); }) { IsBackground = true }.Start();

        DispatcherUnhandledException += (_, ex) =>
        {
            Historico.Registrar("app", Severidade.Aviso, "Erro na interface", ex.Exception.Message);
            System.Windows.MessageBox.Show(ex.Exception.Message, "Sentinela", MessageBoxButton.OK, MessageBoxImage.Warning);
            ex.Handled = true;
        };

        Config = Core.Config.Carregar();
        AplicarTema();
        if (Instalado && Config.IniciarComWindows != InicioWindows.Ativo) InicioWindows.Definir(Config.IniciarComWindows);

        Monitor = new Core.Monitor(Config);
        Monitor.Detectou += (a, acao) => Dispatcher.Invoke(() => AoDetectar(a, acao));
        Monitor.Iniciar();
        CriarBandeja();

        if (!args.Contains("--bandeja")) { MostrarJanela(); if (Arg("--pagina") is { } pg) _janela?.Ir(pg);
#if DEBUG
            if (Arg("--clicar") is { } bt) _janela?.ClicarTeste(bt);
#endif
        }
        else Notificar("Sentinela ativo", "Vigiando Downloads, Área de Trabalho e Temp.", Forms.ToolTipIcon.Info);

        _timerAtualizacao = new System.Threading.Timer(_ => _ = Dispatcher.InvokeAsync(() => VerificarAtualizacao(false)),
                                                       null, TimeSpan.FromMinutes(2), TimeSpan.FromHours(6));
    }

    /// <summary>Rodando da pasta de instalação (e não da pasta de desenvolvimento)?</summary>
    public static bool Instalado => Environment.ProcessPath?.StartsWith(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Sentinela"),
        StringComparison.OrdinalIgnoreCase) == true;

    public static void AplicarTema()
    {
        switch (Config.Tema)
        {
            case "escuro": ApplicationThemeManager.Apply(ApplicationTheme.Dark); break;
            case "claro": ApplicationThemeManager.Apply(ApplicationTheme.Light); break;
            default: ApplicationThemeManager.ApplySystemTheme(); break;
        }
    }

    void CriarBandeja()
    {
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Abrir o Sentinela", null, (_, _) => MostrarJanela());
        menu.Items.Add("Verificar o PC", null, (_, _) => { MostrarJanela(); _janela?.Ir("verificar"); });
        menu.Items.Add(new Forms.ToolStripSeparator());
        var pausar = new Forms.ToolStripMenuItem("Pausar a vigilância") { CheckOnClick = true };
        pausar.CheckedChanged += (_, _) => DefinirMonitor(!pausar.Checked);
        menu.Items.Add(pausar);
        menu.Opening += (_, _) => pausar.Checked = !Config.MonitorAtivo;
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Sair", null, (_, _) => Sair());

        using var ico = GetResourceStream(new Uri("pack://application:,,,/Assets/sentinela.ico")).Stream;
        _bandeja = new Forms.NotifyIcon
        {
            Icon = new System.Drawing.Icon(ico),
            Text = "Sentinela - protegendo",
            Visible = true,
            ContextMenuStrip = menu,
        };
        _bandeja.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) MostrarJanela(); };
        _bandeja.BalloonTipClicked += (_, _) => MostrarJanela();
    }

    public void DefinirMonitor(bool ligado)
    {
        Config.MonitorAtivo = ligado;
        Config.Salvar();
        Monitor.Reconfigurar(Config);
        Historico.Registrar("monitor", ligado ? Severidade.Info : Severidade.Aviso, ligado ? "Vigilância ligada" : "Vigilância pausada");
        if (_bandeja is not null) _bandeja.Text = ligado ? "Sentinela - protegendo" : "Sentinela - vigilância pausada";
        _janela?.Atualizar();
    }

    public void Notificar(string titulo, string texto, Forms.ToolTipIcon icone)
    {
        if (!Config.Notificacoes || _bandeja is null) return;
        _bandeja.ShowBalloonTip(6000, titulo, texto, icone);
    }

    void AoDetectar(Analise a, string acao)
    {
        var nome = Path.GetFileName(a.Caminho);
        var texto = acao == "quarentena" ? $"{nome} foi colocado em quarentena." : $"{nome} parece suspeito. Abra o Sentinela para ver.";
        Notificar(a.Veredito(Config) == "malicioso" ? "Ameaça bloqueada" : "Arquivo suspeito", texto, Forms.ToolTipIcon.Warning);
        _janela?.Atualizar();
    }

    public void MostrarJanela()
    {
        if (_janela is null)
        {
            _janela = new JanelaPrincipal();
            _janela.Closing += (_, e) =>
            {
                if (_saindo) return;
                e.Cancel = true;          // fechar a janela só esconde: a vigilância continua
                _janela.Hide();
                if (!_avisouBandeja) { _avisouBandeja = true; Notificar("O Sentinela continua ativo", "Ele fica perto do relógio. Clique com o botão direito para sair.", Forms.ToolTipIcon.Info); }
            };
        }
        _janela.Show();
        if (_janela.WindowState == WindowState.Minimized) _janela.WindowState = WindowState.Normal;
        _janela.Activate();
        _janela.Atualizar();
    }

    public void Sair()
    {
        _saindo = true;
        Monitor?.Dispose();
        if (_bandeja is not null) { _bandeja.Visible = false; _bandeja.Dispose(); }
        _janela?.Close();
        Shutdown();
    }

    // ---------------- atualização do próprio app ----------------
    public NovaVersao? VersaoDisponivel { get; set; }
    bool _atualizando;

    /// <summary>Procura versão nova no GitHub. Com "atualizar automaticamente", baixa e instala sozinho.</summary>
    public async Task<string> VerificarAtualizacao(bool manual)
    {
        if (Config.Repositorio is not { } repo) return "Atualização automática não configurada (falta o repositório do GitHub).";
        if (_atualizando) return "Já estou atualizando.";
        try
        {
            VersaoDisponivel = await AtualizacaoApp.Verificar(repo);
            _janela?.Atualizar();
            if (VersaoDisponivel is null) return $"Você já está na versão mais nova ({AtualizacaoApp.VersaoAtual.ToString(3)}).";
            if (!manual && !(Config.AtualizarAppAuto && Instalado))
            {
                Notificar("Nova versão do Sentinela", $"A versão {VersaoDisponivel.Tag} está disponível. Abra as Configurações para instalar.", Forms.ToolTipIcon.Info);
                return "";
            }
            if (!Instalado) return $"Versão {VersaoDisponivel.Tag} disponível. Instale pelo instalador (este Sentinela não está na pasta de instalação).";
            await InstalarAtualizacao();
            return "Instalando a atualização...";
        }
        catch (Exception ex)
        {
            if (manual) return "Não consegui verificar: " + ex.Message;
            Historico.Registrar("app", Severidade.Info, "Checagem de atualização falhou", ex.Message);
            return "";
        }
    }

    public async Task InstalarAtualizacao()
    {
        if (VersaoDisponivel is null) return;
        _atualizando = true;
        try
        {
            Notificar("Atualizando o Sentinela", $"Baixando a versão {VersaoDisponivel.Tag}...", Forms.ToolTipIcon.Info);
            var arq = await AtualizacaoApp.Baixar(VersaoDisponivel);
            AtualizacaoApp.Instalar(arq);
            Sair();     // o instalador troca os arquivos e abre o Sentinela de novo
        }
        catch (Exception ex)
        {
            Historico.Registrar("app", Severidade.Aviso, "Atualização cancelada", ex.Message);
            Notificar("Atualização cancelada", ex.Message, Forms.ToolTipIcon.Warning);
            _atualizando = false;
        }
    }

    public static void AbrirNoExplorer(string caminho)
    {
        try
        {
            if (File.Exists(caminho)) Process.Start("explorer.exe", $"/select,\"{caminho}\"");
            else if (Directory.Exists(caminho)) Process.Start("explorer.exe", $"\"{caminho}\"");
        }
        catch { }
    }
}
