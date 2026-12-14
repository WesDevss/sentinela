namespace Sentinela.Core;

public class Config
{
    public List<string> PastasMonitoradas { get; set; } = PastasPadrao();
    /// <summary>"quarentena" move o arquivo malicioso; "alertar" só avisa.</summary>
    public string AcaoMalicioso { get; set; } = "quarentena";
    public int PontuacaoSuspeito { get; set; } = 40;
    public int PontuacaoMalicioso { get; set; } = 80;
    public int TamanhoMaxMb { get; set; } = 100;
    /// <summary>Pergunta também ao antivírus instalado (Kaspersky, Defender...) pelo AMSI.</summary>
    public bool UsarAmsi { get; set; } = true;
    public bool MonitorAtivo { get; set; } = true;
    public bool IniciarComWindows { get; set; } = true;
    public bool Notificacoes { get; set; } = true;
    public int IntervaloPosturaMin { get; set; } = 60;
    /// <summary>Chave gratuita de https://auth.abuse.ch/ para hashes do MalwareBazaar.</summary>
    public string AbuseChKey { get; set; } = "";
    /// <summary>"sistema", "escuro" ou "claro".</summary>
    public string Tema { get; set; } = "sistema";
    /// <summary>Baixa e instala sozinho as versões novas publicadas no GitHub.</summary>
    public bool AtualizarAppAuto { get; set; } = true;
    /// <summary>"dono/repositorio"; vazio usa o que veio gravado na compilação.</summary>
    public string RepositorioGitHub { get; set; } = "";
    public string? Repositorio => RepositorioGitHub.Contains('/') ? RepositorioGitHub.Trim() : AtualizacaoApp.RepositorioPadrao;
    public List<string> ExtensoesIgnoradas { get; set; } = [".crdownload", ".part", ".tmp", ".partial", ".log", ".download"];

    public static List<string> PastasPadrao()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var lista = new[]
        {
            Path.Combine(home, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Path.GetTempPath().TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
        };
        return lista.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    static string Arq => Caminhos.Arquivo("config.json");
    public static Config Carregar()
    {
        var c = Json.Ler<Config>(Arq);
        if (c is null) { c = new Config(); c.Salvar(); }
        return c;
    }
    public void Salvar() => Trava.Com("config", () => Json.Gravar(Arq, this));
}
