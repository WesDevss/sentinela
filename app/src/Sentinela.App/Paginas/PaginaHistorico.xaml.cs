using System.Windows;
using System.Windows.Controls;
using Sentinela.Core;

namespace Sentinela.App.Paginas;

public partial class PaginaHistorico : UserControl, IPagina
{
    public PaginaHistorico() => InitializeComponent();

    public void Atualizar()
    {
        if (Lista is null) return;
        IEnumerable<Linha> linhas;
        switch (Filtro.SelectedIndex)
        {
            case 2:
                linhas = Historico.Deteccoes(500).AsEnumerable().Reverse().Select(d =>
                {
                    var n = d.Veredito == "malicioso" ? Nivel.Alto : Nivel.Aviso;
                    return Visual.Linha(n, $"{d.Veredito.ToUpperInvariant()} ({d.Pontuacao}) {Path.GetFileName(d.Caminho)} → {d.Acao}",
                                        $"{d.Ts:dd/MM/yyyy HH:mm}  ·  {d.Caminho}\n" + string.Join("\n", d.Motivos.Select(m => "• " + m)));
                });
                break;
            default:
                var ev = Historico.Eventos(1000).AsEnumerable().Reverse();
                if (Filtro.SelectedIndex == 1) ev = ev.Where(e => e.Severidade >= Severidade.Aviso);
                if (Filtro.SelectedIndex == 3) ev = ev.Where(e => e.Tipo is "mudanca" or "postura");
                linhas = ev.Select(Visual.Linha);
                break;
        }
        var lista = linhas.ToList();
        Lista.ItemsSource = lista.Count > 0 ? lista : [Visual.Linha(Nivel.Info, "Nada registrado ainda")];
    }

    void Filtro_SelectionChanged(object s, SelectionChangedEventArgs e) => Atualizar();
    void Pasta_Click(object s, RoutedEventArgs e) => App.AbrirNoExplorer(Caminhos.Dados);
}
