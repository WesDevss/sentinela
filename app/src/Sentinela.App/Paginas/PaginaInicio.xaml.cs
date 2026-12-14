using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Sentinela.Core;
using Wpf.Ui.Controls;

namespace Sentinela.App.Paginas;

public partial class PaginaInicio : UserControl, IPagina
{
    bool _coletando;

    public PaginaInicio()
    {
        InitializeComponent();
        App.Monitor.PosturaAtualizada += _ => Dispatcher.InvokeAsync(Atualizar);
    }

    static LinearGradientBrush Gradiente(string a, string b) =>
        new((Color)ColorConverter.ConvertFromString(a), (Color)ColorConverter.ConvertFromString(b), 0);

    public void Atualizar()
    {
        var foto = App.Monitor.UltimaPostura;
        var recentes = Historico.Deteccoes(50).Where(d => d.Ts > DateTime.Now.AddDays(-1)).ToList();
        int nota = foto?.Nota ?? 0;
        var altos = foto?.Checagens.Where(c => c.Nivel == Nivel.Alto).ToList() ?? [];

        string titulo, detalhe;
        if (!App.Config.MonitorAtivo)
        {
            Destaque.Background = Gradiente("#B7791F", "#D69E2E");
            IconeStatus.Symbol = SymbolRegular.ShieldDismiss24;
            titulo = "Vigilância pausada";
            detalhe = "Os arquivos novos não estão sendo analisados. Ligue de novo em Configurações ou no ícone perto do relógio.";
        }
        else if (altos.Count > 0 || recentes.Any(d => d.Veredito == "malicioso" && d.Acao != "quarentena"))
        {
            Destaque.Background = Gradiente("#9B2C2C", "#E53E3E");
            IconeStatus.Symbol = SymbolRegular.ShieldError24;
            titulo = "Precisa de atenção";
            detalhe = altos.Count > 0 ? string.Join(" · ", altos.Select(c => $"{c.Nome}: {c.Detalhe}")) : "Há uma ameaça que não foi isolada. Veja o Histórico.";
        }
        else if (foto is null)
        {
            Destaque.Background = Gradiente("#2B6CB0", "#3182CE");
            IconeStatus.Symbol = SymbolRegular.ShieldTask24;
            titulo = "Analisando o computador...";
            detalhe = "A primeira avaliação leva alguns segundos.";
        }
        else
        {
            Destaque.Background = Gradiente("#1F6FEB", "#12B886");
            IconeStatus.Symbol = SymbolRegular.ShieldCheckmark24;
            titulo = "Seu PC está protegido";
            detalhe = recentes.Count > 0 ? $"{recentes.Count} arquivo(s) tratado(s) nas últimas 24 h. A vigilância continua ligada."
                                         : "Nenhuma ameaça nas últimas 24 horas. Downloads, Área de Trabalho e Temp estão sendo vigiados.";
        }
        TxtStatus.Text = titulo;
        TxtStatusDet.Text = detalhe;
        TxtNota.Text = foto is null ? "--" : nota.ToString();
        TxtQuando.Text = foto is null ? "Windows e antivírus" : "última: " + Visual.Tempo(foto.Data);
        int q = Quarentena.Listar().Count(i => i.Estado == EstadoItem.Ativo);
        TxtQuarentena.Text = q == 1 ? "1 item guardado" : $"{q} itens guardados";

        ListaChecagens.ItemsSource = foto?.Checagens.Select(c => Visual.Linha(c.Nivel, c.Nome, c.Detalhe)).ToList()
                                     ?? [Visual.Linha(Nivel.Info, "Coletando...")];
        var ev = Historico.Eventos(8).AsEnumerable().Reverse().Select(Visual.Linha).ToList();
        ListaEventos.ItemsSource = ev.Count > 0 ? ev : [Visual.Linha(Nivel.Info, "Nada por enquanto")];
    }

    void Escanear_Click(object s, RoutedEventArgs e) => (Window.GetWindow(this) as JanelaPrincipal)?.Ir("escanear");
    void Verificar_Click(object s, RoutedEventArgs e) => (Window.GetWindow(this) as JanelaPrincipal)?.Ir("verificar");
    void Quarentena_Click(object s, RoutedEventArgs e) => (Window.GetWindow(this) as JanelaPrincipal)?.Ir("quarentena");

    async void Postura_Click(object s, RoutedEventArgs e)
    {
        if (_coletando) return;
        _coletando = true;
        TxtQuando.Text = "avaliando...";
        try { await Task.Run(App.Monitor.ColetarPosturaAgora); }
        finally { _coletando = false; Atualizar(); }
    }
}
