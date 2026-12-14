using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using Sentinela.Core;

namespace Sentinela.App.Paginas;

public partial class PaginaEscanear : UserControl, IPagina
{
    CancellationTokenSource? _cts;

    public PaginaEscanear() => InitializeComponent();
    public void Atualizar() { }

    void Downloads_Click(object s, RoutedEventArgs e) =>
        _ = Escanear(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"));

    void Pasta_Click(object s, RoutedEventArgs e)
    {
        var d = new OpenFolderDialog { Title = "Escolha a pasta para escanear" };
        if (d.ShowDialog() == true) _ = Escanear(d.FolderName);
    }

    void Arquivo_Click(object s, RoutedEventArgs e)
    {
        var d = new OpenFileDialog { Title = "Escolha o arquivo para escanear" };
        if (d.ShowDialog() == true) _ = Escanear(d.FileName);
    }

    void Cancelar_Click(object s, RoutedEventArgs e) => _cts?.Cancel();

    async Task Escanear(string alvo)
    {
        if (_cts is not null) return;
        _cts = new CancellationTokenSource();
        BtnDownloads.IsEnabled = BtnPasta.IsEnabled = BtnArquivo.IsEnabled = false;
        BtnCancelar.Visibility = Progresso.Visibility = Visibility.Visible;
        TxtResultado.Visibility = Visibility.Collapsed;
        ListaResultados.ItemsSource = null;
        TxtProgresso.Text = "Escaneando " + alvo;
        var sw = Stopwatch.StartNew();
        int total = 0;
        var prog = new Progress<(int n, string arquivo)>(p => { total = p.n; TxtArquivo.Text = $"{p.n} arquivo(s) · {p.arquivo}"; });
        List<Analise> achados;
        try
        {
            var ct = _cts.Token;
            achados = await Task.Run(() => App.Monitor.Varrer(alvo, prog, ct));
        }
        finally
        {
            _cts = null;
            BtnDownloads.IsEnabled = BtnPasta.IsEnabled = BtnArquivo.IsEnabled = true;
            BtnCancelar.Visibility = Progresso.Visibility = Visibility.Collapsed;
        }

        TxtResultado.Visibility = Visibility.Visible;
        TxtResultado.Text = achados.Count == 0
            ? $"Nada encontrado em {total} arquivo(s) ({sw.Elapsed.TotalSeconds:0.0} s)."
            : $"{achados.Count} arquivo(s) suspeito(s) ou malicioso(s) em {total} (clique duas vezes para abrir o local)";
        ListaResultados.ItemsSource = achados.Count == 0
            ? new List<Linha> { Visual.Linha(Nivel.Ok, "Tudo limpo", alvo) }
            : achados.Select(a =>
            {
                var mal = a.Veredito(App.Config) == "malicioso";
                return Visual.Linha(mal ? Nivel.Alto : Nivel.Aviso,
                    $"{(mal ? "MALICIOSO" : "Suspeito")} ({a.Pontuacao})  {Path.GetFileName(a.Caminho)}" + (mal && App.Config.AcaoMalicioso == "quarentena" ? "  → quarentena" : ""),
                    a.Caminho + "\n" + string.Join("\n", a.Motivos.Select(m => "• " + m)), a);
            }).ToList();
    }

    void Resultado_DoubleClick(object s, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (ListaResultados.SelectedItem is Linha { Dado: Analise a }) App.AbrirNoExplorer(a.Caminho);
    }
}
