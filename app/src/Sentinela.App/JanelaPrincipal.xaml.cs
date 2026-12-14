using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Sentinela.Core;
using Sentinela.App.Paginas;
using Wpf.Ui.Controls;

namespace Sentinela.App;

public interface IPagina { void Atualizar(); }

public record ItemMenu(string Chave, string Titulo, SymbolRegular Icone, Func<UserControl> Criar);

public partial class JanelaPrincipal : FluentWindow
{
    readonly Dictionary<string, UserControl> _paginas = [];
    readonly List<ItemMenu> _itens =
    [
        new("inicio", "Início", SymbolRegular.Home24, () => new PaginaInicio()),
        new("escanear", "Escanear arquivos", SymbolRegular.DocumentSearch24, () => new PaginaEscanear()),
        new("verificar", "Verificar o PC", SymbolRegular.ShieldTask24, () => new PaginaVerificar()),
        new("limpar", "Limpar", SymbolRegular.Broom24, () => new PaginaLimpar()),
        new("quarentena", "Quarentena", SymbolRegular.LockClosed24, () => new PaginaQuarentena()),
        new("historico", "Histórico", SymbolRegular.History24, () => new PaginaHistorico()),
        new("config", "Configurações", SymbolRegular.Settings24, () => new PaginaConfig()),
    ];

    public JanelaPrincipal()
    {
        InitializeComponent();
        TxtVersao.Text = "versão " + AtualizacaoApp.VersaoAtual.ToString(3);
        Menu.ItemsSource = _itens;
        Menu.SelectedIndex = 0;
        Historico.NovoEvento += _ => Dispatcher.InvokeAsync(AtualizarRodape);
    }

    void Menu_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Menu.SelectedItem is not ItemMenu item) return;
        if (!_paginas.TryGetValue(item.Chave, out var p)) _paginas[item.Chave] = p = item.Criar();
        Conteudo.Content = p;
        (p as IPagina)?.Atualizar();
    }

    public void Ir(string chave) => Menu.SelectedItem = _itens.First(i => i.Chave == chave);

#if DEBUG
    /// <summary>Só para testes: aperta um botão da página atual pelo nome (--clicar BtnX).</summary>
    public void ClicarTeste(string nome) => Dispatcher.InvokeAsync(() =>
    {
        if ((Conteudo.Content as FrameworkElement)?.FindName(nome) is System.Windows.Controls.Primitives.ButtonBase b)
            b.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
    }, System.Windows.Threading.DispatcherPriority.ApplicationIdle);
#endif

    public void Atualizar()
    {
        AtualizarRodape();
        (Conteudo.Content as IPagina)?.Atualizar();
    }

    void AtualizarRodape()
    {
        bool ligado = App.Config.MonitorAtivo;
        LuzMonitor.Fill = ligado ? Visual.Verde : Visual.Amarelo;
        TxtMonitor.Text = ligado ? "Vigilância ligada" : "Vigilância pausada";
    }
}
