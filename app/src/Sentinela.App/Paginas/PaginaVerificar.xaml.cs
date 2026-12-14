using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using Sentinela.Core;
using Wpf.Ui.Controls;

namespace Sentinela.App.Paginas;

public partial class PaginaVerificar : UserControl, IPagina
{
    Relatorio? _relatorio;

    public PaginaVerificar() => InitializeComponent();
    public void Atualizar() { }

    async void Verificar_Click(object s, RoutedEventArgs e)
    {
        BtnVerificar.IsEnabled = false;
        Progresso.Visibility = Visibility.Visible;
        Secoes.Children.Clear();
        Aviso.IsOpen = false;
        var prog = new Progress<string>(t => TxtEtapa.Text = t);
        try { _relatorio = await Task.Run(() => Verificacao.Executar(prog)); }
        catch (Exception ex) { Aviso.Severity = InfoBarSeverity.Error; Aviso.Title = "Falhou"; Aviso.Message = ex.Message; Aviso.IsOpen = true; return; }
        finally { BtnVerificar.IsEnabled = true; Progresso.Visibility = Visibility.Collapsed; }

        var r = _relatorio;
        Historico.Registrar("verificacao", r.Alertas > 0 ? Severidade.Aviso : Severidade.Info, $"Verificação do PC: {r.Alertas} ponto(s) de atenção");
        Aviso.Severity = r.Alertas == 0 ? InfoBarSeverity.Success : InfoBarSeverity.Warning;
        Aviso.Title = r.Alertas == 0 ? "Nada preocupante encontrado" : $"{r.Alertas} ponto(s) de atenção";
        Aviso.Message = r.Empresa is { Empresa: true }
            ? $"Este é um PC de empresa ({r.Empresa.Descricao}). Programas de acesso remoto podem ser da TI: confirme antes de remover."
            : r.Alertas == 0 ? "Continue mantendo o Windows e o antivírus atualizados." : "Abra as seções marcadas. Para remover acesso remoto e itens suspeitos, use a Limpeza.";
        Aviso.IsOpen = true;
        BtnSalvar.IsEnabled = true;
        BtnLimpar.Visibility = r.Alertas > 0 ? Visibility.Visible : Visibility.Collapsed;

        foreach (var sec in r.Secoes)
        {
            var (icone, cor) = Visual.De(sec.Pior);
            var cab = new StackPanel { Orientation = Orientation.Horizontal };
            cab.Children.Add(new SymbolIcon { Symbol = Visual.Simbolo(sec.Icone), FontSize = 20, Margin = new Thickness(0, 0, 12, 0) });
            cab.Children.Add(new System.Windows.Controls.TextBlock { Text = sec.Titulo, FontSize = 15, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
            var selo = new SymbolIcon { Symbol = icone, Foreground = cor, Filled = true, Margin = new Thickness(12, 0, 6, 0), VerticalAlignment = VerticalAlignment.Center };
            cab.Children.Add(selo);
            cab.Children.Add(new System.Windows.Controls.TextBlock
            {
                Text = sec.Alertas > 0 ? $"{sec.Alertas} alerta(s)" : $"{sec.Itens.Count} item(ns)",
                Foreground = Visual.Cinza, VerticalAlignment = VerticalAlignment.Center,
            });
            var lista = new ItemsControl
            {
                ItemTemplate = (DataTemplate)FindResource("ModeloLinha"),
                ItemsSource = sec.Itens.Select(i => Visual.Linha(i.Nivel, i.Texto, i.Detalhe)).ToList(),
            };
            Secoes.Children.Add(new CardExpander { Header = cab, Content = lista, IsExpanded = sec.Alertas > 0, Margin = new Thickness(0, 0, 0, 8) });
        }
    }

    void Salvar_Click(object s, RoutedEventArgs e)
    {
        if (_relatorio is null) return;
        var d = new SaveFileDialog
        {
            Title = "Salvar relatório",
            FileName = $"verificacao_{Environment.MachineName}_{DateTime.Now:yyyyMMdd-HHmm}.txt",
            Filter = "Texto (*.txt)|*.txt",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
        };
        if (d.ShowDialog() != true) return;
        File.WriteAllText(d.FileName, _relatorio.ComoTexto(), new System.Text.UTF8Encoding(true));
        App.AbrirNoExplorer(d.FileName);
    }

    void Limpar_Click(object s, RoutedEventArgs e) => (Window.GetWindow(this) as JanelaPrincipal)?.Ir("limpar");
}
