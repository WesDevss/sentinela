using System.Windows;
using System.Windows.Media;
using Sentinela.Core;
using Wpf.Ui.Controls;

namespace Sentinela.App;

/// <summary>Uma linha de lista: ícone colorido + texto + detalhe opcional.</summary>
public class Linha
{
    public SymbolRegular Icone { get; init; } = SymbolRegular.Info24;
    public Brush Cor { get; init; } = Brushes.Gray;
    public string Texto { get; init; } = "";
    public string? Detalhe { get; init; }
    public Visibility DetalheVisivel => string.IsNullOrWhiteSpace(Detalhe) ? Visibility.Collapsed : Visibility.Visible;
    public object? Dado { get; init; }
}

public static class Visual
{
    static Brush Recurso(string chave, Color reserva) =>
        Application.Current.TryFindResource(chave) as Brush ?? new SolidColorBrush(reserva);

    public static Brush Verde => Recurso("SystemFillColorSuccessBrush", Color.FromRgb(0x6C, 0xCB, 0x5F));
    public static Brush Amarelo => Recurso("SystemFillColorCautionBrush", Color.FromRgb(0xFC, 0xE1, 0x00));
    public static Brush Vermelho => Recurso("SystemFillColorCriticalBrush", Color.FromRgb(0xFF, 0x99, 0xA4));
    public static Brush Azul => Recurso("AccentTextFillColorPrimaryBrush", Color.FromRgb(0x60, 0xCD, 0xFF));
    public static Brush Cinza => Recurso("TextFillColorTertiaryBrush", Colors.Gray);

    public static (SymbolRegular, Brush) De(Nivel n) => n switch
    {
        Nivel.Ok => (SymbolRegular.CheckmarkCircle24, Verde),
        Nivel.Info => (SymbolRegular.Info24, Cinza),
        Nivel.Aviso => (SymbolRegular.Warning24, Amarelo),
        _ => (SymbolRegular.ErrorCircle24, Vermelho),
    };

    public static (SymbolRegular, Brush) De(Severidade s) => s switch
    {
        Severidade.Info => (SymbolRegular.Info24, Azul),
        Severidade.Aviso => (SymbolRegular.Warning24, Amarelo),
        Severidade.Alto => (SymbolRegular.ErrorCircle24, Vermelho),
        _ => (SymbolRegular.ShieldError24, Vermelho),
    };

    public static Linha Linha(Nivel n, string texto, string? detalhe = null, object? dado = null)
    {
        var (i, c) = De(n);
        return new Linha { Icone = i, Cor = c, Texto = texto, Detalhe = detalhe, Dado = dado };
    }

    public static Linha Linha(Evento e)
    {
        var (i, c) = De(e.Severidade);
        return new Linha { Icone = i, Cor = c, Texto = e.Titulo, Detalhe = $"{e.Ts:dd/MM/yyyy HH:mm}  ·  {e.Tipo}" + (e.Detalhe is null ? "" : "  ·  " + e.Detalhe), Dado = e };
    }

    public static SymbolRegular Simbolo(string nome) => Enum.TryParse<SymbolRegular>(nome, out var s) ? s : SymbolRegular.Info24;

    public static string Tempo(DateTime d)
    {
        var t = DateTime.Now - d;
        if (t.TotalMinutes < 1) return "agora há pouco";
        if (t.TotalMinutes < 60) return $"há {(int)t.TotalMinutes} min";
        if (t.TotalHours < 24) return $"há {(int)t.TotalHours} h";
        return d.ToString("dd/MM/yyyy HH:mm");
    }
}
