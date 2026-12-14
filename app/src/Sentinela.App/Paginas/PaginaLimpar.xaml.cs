using System.Windows;
using System.Windows.Controls;
using Sentinela.Core;
using Wpf.Ui.Controls;

namespace Sentinela.App.Paginas;

public class FamiliaEscolha
{
    public string Nome { get; init; } = "";
    public string Dica { get; init; } = "";
    public bool Manter { get; set; }
}

public partial class PaginaLimpar : UserControl, IPagina
{
    PlanoLimpeza? _plano;
    List<FamiliaEscolha> _familias = [];
    InfoEmpresa? _empresa;
    bool _ocupado;

    public PaginaLimpar() => InitializeComponent();
    public void Atualizar() { }

    async void Analisar_Click(object s, RoutedEventArgs e)
    {
        if (_ocupado) return;
        _ocupado = true;
        BtnAnalisar.IsEnabled = false;
        Progresso.Visibility = Visibility.Visible;
        PainelLog.Visibility = Visibility.Collapsed;
        TxtEtapa.Text = "Conferindo o computador...";
        try
        {
            _empresa ??= await Task.Run(Postura.Empresa);
            var prog = new Progress<string>(t => TxtEtapa.Text = t);
            var primeiro = await Task.Run(() => Limpeza.Planejar([], prog));
            // Em PC de empresa, começa mantendo tudo que costuma ser da TI.
            _familias = primeiro.FamiliasEncontradas.Select(f => new FamiliaEscolha
            {
                Nome = f,
                Dica = AcessoRemoto.FamiliasTi.Contains(f) ? "costuma ser usado pela TI" : "costuma ser usado em golpes por telefone",
                Manter = _empresa.Empresa && AcessoRemoto.FamiliasTi.Contains(f),
            }).ToList();
            _plano = _familias.Any(f => f.Manter) ? await Task.Run(() => Limpeza.Planejar(Mantidas(), null)) : primeiro;
            Mostrar();
        }
        finally { _ocupado = false; BtnAnalisar.IsEnabled = true; Progresso.Visibility = Visibility.Collapsed; }
    }

    List<string> Mantidas() => _familias.Where(f => f.Manter).Select(f => f.Nome).ToList();

    async void Familia_Click(object s, RoutedEventArgs e)
    {
        if (_ocupado) return;
        _ocupado = true;
        Progresso.Visibility = Visibility.Visible;
        TxtEtapa.Text = "Refazendo o plano...";
        var manter = Mantidas();
        try { _plano = await Task.Run(() => Limpeza.Planejar(manter, null)); Mostrar(); }
        finally { _ocupado = false; Progresso.Visibility = Visibility.Collapsed; }
    }

    void Mostrar()
    {
        if (_plano is null) return;
        AvisoEmpresa.IsOpen = _empresa is { Empresa: true };
        AvisoEmpresa.Message = $"Este computador é gerenciado ({_empresa?.Descricao}). Antes de remover acesso remoto, confirme com a TI se ele não é usado por ela.";
        PainelFamilias.Visibility = _familias.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ListaFamilias.ItemsSource = null;
        ListaFamilias.ItemsSource = _familias;

        Plano.Children.Clear();
        foreach (var g in _plano.Acoes.GroupBy(a => a.Grupo))
        {
            Plano.Children.Add(new System.Windows.Controls.TextBlock { Text = g.Key, Style = (Style)FindResource("Secao") });
            var painel = new StackPanel();
            foreach (var a in g)
            {
                var cb = new System.Windows.Controls.CheckBox { IsChecked = a.Marcado, Margin = new Thickness(0, 4, 0, 4) };
                var txt = new StackPanel();
                txt.Children.Add(new System.Windows.Controls.TextBlock { Text = a.Descricao, TextWrapping = TextWrapping.Wrap });
                txt.Children.Add(new System.Windows.Controls.TextBlock { Text = a.Motivo, Style = (Style)FindResource("Fraco") });
                cb.Content = txt;
                cb.Checked += (_, _) => { a.Marcado = true; Contar(); };
                cb.Unchecked += (_, _) => { a.Marcado = false; Contar(); };
                painel.Children.Add(cb);
            }
            Plano.Children.Add(new Card { Content = painel });
        }
        if (_plano.Acoes.Count(a => a.Tipo != TipoAcao.Blindar) == 0)
            Plano.Children.Insert(0, new InfoBar { Title = "Nada suspeito para limpar", Message = "Só o reforço de proteção está disponível.", Severity = InfoBarSeverity.Success, IsOpen = true, IsClosable = false, Margin = new Thickness(0, 12, 0, 0) });
        BtnExecutar.Visibility = Visibility.Visible;
        Contar();
    }

    void Contar()
    {
        int n = _plano?.Acoes.Count(a => a.Marcado) ?? 0;
        BtnExecutar.Content = n == 0 ? "Nada marcado" : $"Limpar {n} item(ns) marcado(s)";
        BtnExecutar.IsEnabled = n > 0;
    }

    async void Executar_Click(object s, RoutedEventArgs e)
    {
        if (_plano is null || _ocupado) return;
        int n = _plano.Acoes.Count(a => a.Marcado);
        var texto = $"Vou executar {n} ação(ões). Os arquivos vão para a Quarentena e podem ser restaurados depois.\n\n" +
                    "O Windows vai pedir permissão de administrador.";
        if (_empresa is { Empresa: true })
            texto += "\n\nATENÇÃO: este PC é da empresa. Só continue se a TI concordou.";
        var caixa = new Wpf.Ui.Controls.MessageBox
        {
            Title = "Confirmar limpeza", Content = texto,
            PrimaryButtonText = "Limpar", CloseButtonText = "Cancelar",
        };
        if (await caixa.ShowDialogAsync() != Wpf.Ui.Controls.MessageBoxResult.Primary) return;

        _ocupado = true;
        BtnExecutar.IsEnabled = BtnAnalisar.IsEnabled = false;
        Progresso.Visibility = Visibility.Visible;
        TxtEtapa.Text = "Limpando... (aceite o aviso do Windows)";
        RespostaElevado? r;
        try
        {
            var pedido = new PedidoElevado { Acao = "limpar", Plano = _plano };
            r = Nativo.EhAdmin() ? await Task.Run(() => Elevado.ExecutarAqui(pedido)) : await Elevado.Executar(pedido);
        }
        finally { _ocupado = false; BtnAnalisar.IsEnabled = true; Progresso.Visibility = Visibility.Collapsed; }

        PainelLog.Visibility = Visibility.Visible;
        if (r is null) { ListaLog.ItemsSource = new[] { Visual.Linha(Nivel.Aviso, "Cancelado: a permissão de administrador não foi dada.") }; Contar(); return; }
        ListaLog.ItemsSource = r.Log.Select(l => Visual.Linha(l.StartsWith("[x]") ? Nivel.Alto : l.StartsWith("[feito]") ? Nivel.Ok : Nivel.Info,
                                                               l.Replace("[feito] ", "").Replace("[x] ", ""))).ToList();
        Plano.Children.Clear();
        PainelFamilias.Visibility = Visibility.Collapsed;
        BtnExecutar.Visibility = Visibility.Collapsed;
        _plano = null;
    }
}
