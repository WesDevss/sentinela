using System.Windows;
using System.Windows.Controls;
using Sentinela.Core;
using Wpf.Ui.Controls;

namespace Sentinela.App.Paginas;

public class LinhaQuarentena(ItemQuarentena i)
{
    public ItemQuarentena Item { get; } = i;
    public SymbolRegular Icone => Item.Tipo switch
    {
        TipoItem.Pasta => SymbolRegular.Folder24,
        TipoItem.Inicializacao => SymbolRegular.Rocket24,
        TipoItem.Tarefa => SymbolRegular.CalendarClock24,
        TipoItem.Blindagem => SymbolRegular.ShieldKeyhole24,
        _ => SymbolRegular.Document24,
    };
    public string Titulo => Item.Descricao;
    public string Linha2 => $"{Item.Data:dd/MM/yyyy HH:mm}  ·  {Item.Motivo}" + (Item.PrecisaAdmin ? "  ·  precisa de administrador" : "");
    public string Estado => Item.Estado switch { EstadoItem.Ativo => "guardado", EstadoItem.Restaurado => "restaurado", _ => "excluído" };
}

public partial class PaginaQuarentena : UserControl, IPagina
{
    public PaginaQuarentena() => InitializeComponent();

    public void Atualizar()
    {
        var itens = Quarentena.Listar().Where(i => ChkTodos.IsChecked == true || i.Estado == EstadoItem.Ativo)
                                       .OrderByDescending(i => i.Data).Select(i => new LinhaQuarentena(i)).ToList();
        Lista.ItemsSource = itens;
        if (itens.Count == 0) { Aviso.Severity = InfoBarSeverity.Success; Aviso.Title = "A quarentena está vazia"; Aviso.Message = ""; Aviso.IsOpen = true; }
        else if (Aviso.Severity == InfoBarSeverity.Success) Aviso.IsOpen = false;
    }

    void Filtro_Click(object s, RoutedEventArgs e) => Atualizar();

    List<ItemQuarentena> Selecionados() =>
        Lista.SelectedItems.Cast<LinhaQuarentena>().Select(l => l.Item).Where(i => i.Estado == EstadoItem.Ativo).ToList();

    void Lista_SelectionChanged(object s, SelectionChangedEventArgs e) =>
        BtnRestaurar.IsEnabled = BtnExcluir.IsEnabled = Selecionados().Count > 0;

    async void Restaurar_Click(object s, RoutedEventArgs e) => await Agir("restaurar");
    async void Excluir_Click(object s, RoutedEventArgs e)
    {
        var caixa = new Wpf.Ui.Controls.MessageBox
        {
            Title = "Excluir de vez?",
            Content = $"{Selecionados().Count} item(ns) serão apagados para sempre. Não dá para desfazer.",
            PrimaryButtonText = "Excluir", CloseButtonText = "Cancelar",
        };
        if (await caixa.ShowDialogAsync() == Wpf.Ui.Controls.MessageBoxResult.Primary) await Agir("excluir");
    }

    async Task Agir(string acao)
    {
        var itens = Selecionados();
        if (itens.Count == 0) return;
        BtnRestaurar.IsEnabled = BtnExcluir.IsEnabled = false;
        var log = new List<string>();
        // O que não precisa de administrador é feito aqui mesmo; o resto vai para o ajudante (UAC).
        foreach (var it in itens.Where(i => !i.PrecisaAdmin || Nativo.EhAdmin()))
        {
            try
            {
                await Task.Run(() => { if (acao == "restaurar") Quarentena.Restaurar(it); else Quarentena.Excluir(it); });
                log.Add("[feito] " + it.Descricao);
            }
            catch (Exception ex) { log.Add($"[x] {it.Descricao}: {ex.Message}"); }
        }
        var admin = itens.Where(i => i.PrecisaAdmin && !Nativo.EhAdmin()).ToList();
        if (admin.Count > 0)
        {
            var r = await Elevado.Executar(new PedidoElevado { Acao = acao, Ids = admin.Select(i => i.Id).ToList() });
            if (r is null) log.Add("[x] permissão de administrador negada para " + admin.Count + " item(ns)");
            else log.AddRange(r.Log);
        }
        int erros = log.Count(l => l.StartsWith("[x]"));
        Aviso.Severity = erros == 0 ? InfoBarSeverity.Success : InfoBarSeverity.Warning;
        Aviso.Title = erros == 0 ? (acao == "restaurar" ? "Restaurado" : "Excluído") : $"{erros} item(ns) com problema";
        Aviso.Message = string.Join("\n", log.Select(l => l.Replace("[feito] ", "✓ ").Replace("[x] ", "✗ ")));
        Aviso.IsOpen = true;
        Atualizar();
    }
}
