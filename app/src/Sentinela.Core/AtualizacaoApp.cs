using System.Diagnostics;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace Sentinela.Core;

public record NovaVersao(Version Versao, string Tag, string Notas, string UrlInstalador, string? UrlHashes, string Pagina);

/// <summary>
/// Atualização do próprio programa pelos Releases do GitHub.
/// O workflow publica "Sentinela-Setup.exe" e "SHA256SUMS.txt" em cada versão (tag vX.Y.Z).
/// O app confere o hash e, se o Sentinela instalado tiver assinatura digital, exige o mesmo assinante no instalador.
/// </summary>
public static class AtualizacaoApp
{
    public const string NomeInstalador = "Sentinela-Setup.exe";
    static readonly HttpClient Http = CriarHttp();

    static HttpClient CriarHttp()
    {
        var h = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
        h.DefaultRequestHeaders.UserAgent.ParseAdd("Sentinela-Atualizador");
        h.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return h;
    }

    public static Version VersaoAtual
    {
        get
        {
            var info = Assembly.GetEntryAssembly()?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                       ?? typeof(AtualizacaoApp).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
            return Version.TryParse(info.Split('+', '-')[0], out var v) ? v : new Version(0, 0, 0);
        }
    }

    /// <summary>Repositório "dono/nome" gravado na compilação (Directory.Build.props).</summary>
    public static string? RepositorioPadrao =>
        typeof(AtualizacaoApp).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "RepositorioGitHub")?.Value is { Length: > 0 } r && r.Contains('/') ? r : null;

    record Release([property: JsonPropertyName("tag_name")] string Tag, [property: JsonPropertyName("body")] string? Corpo,
                   [property: JsonPropertyName("html_url")] string Pagina, [property: JsonPropertyName("draft")] bool Rascunho,
                   [property: JsonPropertyName("prerelease")] bool PreVersao, [property: JsonPropertyName("assets")] List<Asset> Arquivos);
    record Asset([property: JsonPropertyName("name")] string Nome, [property: JsonPropertyName("browser_download_url")] string Url);

    public static async Task<NovaVersao?> Verificar(string repositorio, CancellationToken ct = default)
    {
        var rel = await Http.GetFromJsonAsync<Release>($"https://api.github.com/repos/{repositorio}/releases/latest", ct)
                  ?? throw new InvalidOperationException("resposta vazia do GitHub");
        Estado.Gravar("ultima_checagem_app", DateTime.Now);
        if (rel.Rascunho || rel.PreVersao) return null;
        if (!Version.TryParse(rel.Tag.TrimStart('v', 'V'), out var v)) return null;
        if (Normalizar(v) <= Normalizar(VersaoAtual)) return null;
        var inst = rel.Arquivos.FirstOrDefault(a => a.Nome.Equals(NomeInstalador, StringComparison.OrdinalIgnoreCase));
        if (inst is null) return null;
        var hashes = rel.Arquivos.FirstOrDefault(a => a.Nome.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase));
        return new NovaVersao(v, rel.Tag, rel.Corpo ?? "", inst.Url, hashes?.Url, rel.Pagina);
    }

    static Version Normalizar(Version v) => new(v.Major, v.Minor, Math.Max(0, v.Build));

    /// <summary>Baixa e confere o instalador. Devolve o caminho do arquivo pronto para rodar.</summary>
    public static async Task<string> Baixar(NovaVersao nova, IProgress<double>? progresso = null, CancellationToken ct = default)
    {
        if (nova.UrlHashes is null) throw new InvalidOperationException("a versão não tem SHA256SUMS.txt; atualização recusada");
        var esperado = (await Http.GetStringAsync(nova.UrlHashes, ct)).Split('\n')
            .Select(l => l.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .FirstOrDefault(p => p.Length >= 2 && p[^1].TrimStart('*').Equals(NomeInstalador, StringComparison.OrdinalIgnoreCase))?[0].ToLowerInvariant()
            ?? throw new InvalidOperationException("hash do instalador não encontrado em SHA256SUMS.txt");

        var dir = Path.Combine(Caminhos.Dados, "atualizacao");
        Directory.CreateDirectory(dir);
        var destino = Path.Combine(dir, $"Sentinela-Setup-{nova.Versao}.exe");
        using (var resp = await Http.GetAsync(nova.UrlInstalador, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            resp.EnsureSuccessStatusCode();
            long total = resp.Content.Headers.ContentLength ?? -1, lidos = 0;
            await using var entrada = await resp.Content.ReadAsStreamAsync(ct);
            await using var saida = File.Create(destino);
            var buf = new byte[81920];
            int n;
            while ((n = await entrada.ReadAsync(buf, ct)) > 0)
            {
                await saida.WriteAsync(buf.AsMemory(0, n), ct);
                lidos += n;
                if (total > 0) progresso?.Report((double)lidos / total);
            }
        }
        var hash = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(destino)));
        if (hash != esperado) { File.Delete(destino); throw new InvalidOperationException("o arquivo baixado não confere com o hash publicado; atualização cancelada"); }

        // Se o programa instalado é assinado, o instalador novo tem que ser do mesmo assinante.
        var exeAtual = Environment.ProcessPath;
        if (exeAtual is not null && Nativo.AssinaturaValida(exeAtual))
        {
            var quem = Nativo.Assinante(exeAtual);
            if (!Nativo.AssinaturaValida(destino) || Nativo.Assinante(destino) != quem)
            {
                File.Delete(destino);
                throw new InvalidOperationException("o instalador novo não tem a mesma assinatura digital do Sentinela instalado; atualização cancelada");
            }
        }
        Historico.Registrar("app", Severidade.Info, $"Atualização {nova.Tag} baixada e conferida");
        return destino;
    }

    /// <summary>Roda o instalador em modo silencioso; ele fecha o Sentinela, troca os arquivos e abre de novo.</summary>
    public static void Instalar(string instalador)
    {
        Historico.Registrar("app", Severidade.Info, "Instalando atualização", instalador);
        Process.Start(new ProcessStartInfo(instalador, "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /ATUALIZACAO=1") { UseShellExecute = true });
    }
}

/// <summary>Abrir com o Windows (HKCU\...\Run, só para o usuário atual).</summary>
public static class InicioWindows
{
    const string Chave = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string Nome = "Sentinela";

    public static bool Ativo
    {
        get { using var k = Registry.CurrentUser.OpenSubKey(Chave); return k?.GetValue(Nome) is string; }
    }

    public static void Definir(bool ligar)
    {
        using var k = Registry.CurrentUser.CreateSubKey(Chave, true);
        if (ligar && Environment.ProcessPath is { } exe) k.SetValue(Nome, $"\"{exe}\" --bandeja");
        else k.DeleteValue(Nome, false);
    }
}
