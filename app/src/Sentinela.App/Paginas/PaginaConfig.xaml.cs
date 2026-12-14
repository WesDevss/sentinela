using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using Sentinela.Core;

namespace Sentinela.App.Paginas;

public partial class PaginaConfig : UserControl, IPagina
{
    bool _carregando;

    public PaginaConfig() => InitializeComponent();

    static void Selecionar(ComboBox cb, string tag) =>
        cb.SelectedItem = cb.Items.Cast<ComboBoxItem>().FirstOrDefault(i => (string)i.Tag == tag) ?? cb.Items[0];
    static string TagDe(ComboBox cb) => (cb.SelectedItem as ComboBoxItem)?.Tag as string ?? "";

    public void Atualizar()
    {
        _carregando = true;
        var c = App.Config;
        TgMonitor.IsChecked = c.MonitorAtivo;
        Selecionar(CbAcao, c.AcaoMalicioso);
        TgAmsi.IsChecked = c.UsarAmsi;
        TxtAmsi.Text = Motor.AmsiDisponivel ? "Disponível: o antivírus do PC também analisa cada arquivo" : "O antivírus do PC não oferece AMSI";
        LbPastas.ItemsSource = c.PastasMonitoradas.ToList();
        TxtPastas.Text = $"{c.PastasMonitoradas.Count} pasta(s)";
        TgInicio.IsChecked = c.IniciarComWindows;
        TxtInicio.Text = App.Instalado ? "Fica perto do relógio, vigiando" : "Vale depois de instalado";
        TgNotif.IsChecked = c.Notificacoes;
        Selecionar(CbTema, c.Tema);
        TgAuto.IsChecked = c.AtualizarAppAuto;
        TbRepo.Text = c.RepositorioGitHub;
        TxtRepo.Text = c.Repositorio ?? "não configurado: sem atualização automática";
        PbChave.Password = c.AbuseChKey;
        var ult = Estado.Ler<DateTime?>("ultima_atualizacao");
        TxtAssinaturas.Text = string.IsNullOrEmpty(c.AbuseChKey) ? "Sem chave: usando só as regras próprias e o antivírus do PC"
                             : ult is null ? "Ainda não atualizada" : "Atualizada " + Visual.Tempo(ult.Value);
        TxtVersao.Text = $"Sentinela {AtualizacaoApp.VersaoAtual.ToString(3)}";
        var nova = App.Current.VersaoDisponivel;
        BtnInstalar.Visibility = nova is not null && App.Instalado ? Visibility.Visible : Visibility.Collapsed;
        var chec = Estado.Ler<DateTime?>("ultima_checagem_app");
        TxtAtualizacao.Text = nova is not null ? $"Versão {nova.Tag} disponível"
                            : chec is null ? "Ainda não procurou" : "Última procura " + Visual.Tempo(chec.Value);
        _carregando = false;
    }

    void Salvar_Click(object s, RoutedEventArgs e)
    {
        if (_carregando || !IsLoaded) return;
        var c = App.Config;
        bool temaMudou = c.Tema != TagDe(CbTema);
        c.AcaoMalicioso = TagDe(CbAcao);
        c.UsarAmsi = TgAmsi.IsChecked == true;
        c.IniciarComWindows = TgInicio.IsChecked == true;
        c.Notificacoes = TgNotif.IsChecked == true;
        c.Tema = TagDe(CbTema);
        c.AtualizarAppAuto = TgAuto.IsChecked == true;
        c.RepositorioGitHub = TbRepo.Text.Trim();
        c.AbuseChKey = PbChave.Password.Trim();
        c.Salvar();
        if (App.Instalado) InicioWindows.Definir(c.IniciarComWindows);
        if (temaMudou) App.AplicarTema();
        if (TgMonitor.IsChecked == true != c.MonitorAtivo) App.Current.DefinirMonitor(TgMonitor.IsChecked == true);
        else App.Monitor.Reconfigurar(c);
        Atualizar();
    }

    void AddPasta_Click(object s, RoutedEventArgs e)
    {
        var d = new OpenFolderDialog { Title = "Pasta para vigiar" };
        if (d.ShowDialog() != true || App.Config.PastasMonitoradas.Contains(d.FolderName, StringComparer.OrdinalIgnoreCase)) return;
        App.Config.PastasMonitoradas.Add(d.FolderName);
        App.Config.Salvar(); App.Monitor.Reconfigurar(App.Config); Atualizar();
    }

    void RemPasta_Click(object s, RoutedEventArgs e)
    {
        if (LbPastas.SelectedItem is not string p) return;
        App.Config.PastasMonitoradas.Remove(p);
        App.Config.Salvar(); App.Monitor.Reconfigurar(App.Config); Atualizar();
    }

    void PadraoPastas_Click(object s, RoutedEventArgs e)
    {
        App.Config.PastasMonitoradas = Config.PastasPadrao();
        App.Config.Salvar(); App.Monitor.Reconfigurar(App.Config); Atualizar();
    }

    async void VerificarApp_Click(object s, RoutedEventArgs e)
    {
        BtnVerificar.IsEnabled = false;
        TxtAtualizacao.Text = "Procurando...";
        try
        {
            // Manual: só procura; instalar é no botão "Instalar agora".
            if (App.Config.Repositorio is not { } repo) { TxtAtualizacao.Text = "Configure o repositório do GitHub abaixo."; return; }
            var nova = await AtualizacaoApp.Verificar(repo);
            App.Current.VersaoDisponivel = nova;
            Atualizar();
            if (nova is null) TxtAtualizacao.Text = $"Você já está na versão mais nova ({AtualizacaoApp.VersaoAtual.ToString(3)}).";
            else if (!App.Instalado) TxtAtualizacao.Text = $"Versão {nova.Tag} disponível. Baixe o instalador em {nova.Pagina}";
        }
        catch (Exception ex) { TxtAtualizacao.Text = "Não consegui verificar: " + ex.Message; }
        finally { BtnVerificar.IsEnabled = true; }
    }

    async void Instalar_Click(object s, RoutedEventArgs e)
    {
        BtnInstalar.IsEnabled = false;
        TxtAtualizacao.Text = "Baixando e conferindo...";
        await App.Current.InstalarAtualizacao();
        BtnInstalar.IsEnabled = true;
        Atualizar();
    }

    async void Assinaturas_Click(object s, RoutedEventArgs e)
    {
        Salvar_Click(s, e);
        BtnAssinaturas.IsEnabled = false;
        TxtAssinaturas.Text = "Baixando...";
        var r = await Atualizador.AtualizarTudo(App.Config);
        App.Monitor.Motor.Recarregar();
        TxtAssinaturas.Text = string.Join(" · ", r);
        BtnAssinaturas.IsEnabled = true;
    }
}
