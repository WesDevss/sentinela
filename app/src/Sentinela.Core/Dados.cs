using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Sentinela.Core;

/// <summary>Onde ficam os dados: %LOCALAPPDATA%\Sentinela (ou SENTINELA_HOME, ou --dados).</summary>
public static class Caminhos
{
    public static string Dados { get; private set; } = Padrao();

    static string Padrao() =>
        Environment.GetEnvironmentVariable("SENTINELA_HOME") is { Length: > 0 } p
            ? p
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Sentinela");

    /// <summary>O ajudante elevado recebe a pasta por argumento (pode rodar com outra conta de administrador).</summary>
    public static void Definir(string pasta) => Dados = pasta;

    static string Sub(string nome) { var p = Path.Combine(Dados, nome); Directory.CreateDirectory(p); return p; }
    public static string Quarentena => Sub("quarentena");
    public static string Registro => Sub("registro");
    public static string Hashes => Sub("hashes");
    public static string Relatorios => Sub("relatorios");
    public static string Tarefas => Sub("tarefas");
    public static string Arquivo(string nome) { Directory.CreateDirectory(Dados); return Path.Combine(Dados, nome); }
}

public static class Json
{
    public static readonly JsonSerializerOptions Opcoes = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };
    public static readonly JsonSerializerOptions Linha = new(Opcoes) { WriteIndented = false };

    public static T? Ler<T>(string caminho)
    {
        try { return File.Exists(caminho) ? JsonSerializer.Deserialize<T>(File.ReadAllText(caminho), Opcoes) : default; }
        catch { return default; }
    }

    /// <summary>Grava num arquivo temporário e troca: nunca deixa um JSON pela metade.</summary>
    public static void Gravar<T>(string caminho, T valor)
    {
        var tmp = caminho + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(valor, Opcoes));
        File.Move(tmp, caminho, true);
    }
}

/// <summary>Trava entre processos (o app e o ajudante elevado escrevem nos mesmos arquivos).</summary>
public static class Trava
{
    public static T Com<T>(string nome, Func<T> acao)
    {
        Mutex? m = null;
        try { m = new Mutex(false, @"Local\Sentinela." + nome); }
        catch (UnauthorizedAccessException) { /* criada por outra conta: segue sem trava */ }
        bool pegou = false;
        try
        {
            if (m is not null)
            {
                try { pegou = m.WaitOne(TimeSpan.FromSeconds(15)); } catch (AbandonedMutexException) { pegou = true; }
            }
            return acao();
        }
        finally
        {
            if (pegou) m!.ReleaseMutex();
            m?.Dispose();
        }
    }
    public static void Com(string nome, Action acao) => Com(nome, () => { acao(); return 0; });
}

public enum Severidade { Info, Aviso, Alto, Critico }

public record Evento(DateTime Ts, string Tipo, Severidade Severidade, string Titulo, string? Detalhe = null);

public record Deteccao(DateTime Ts, string Caminho, string? Sha256, string Veredito, int Pontuacao,
                       List<string> Motivos, string Acao, string Origem);

/// <summary>Histórico em arquivos JSON Lines (um registro por linha).</summary>
public static class Historico
{
    public static event Action<Evento>? NovoEvento;
    public static event Action<Deteccao>? NovaDeteccao;

    static void Acrescentar<T>(string arquivo, T item)
    {
        var caminho = Caminhos.Arquivo(arquivo);
        Trava.Com(arquivo, () =>
        {
            if (File.Exists(caminho) && new FileInfo(caminho).Length > 5_000_000)
                File.Move(caminho, caminho + ".antigo", true);
            File.AppendAllText(caminho, JsonSerializer.Serialize(item, Json.Linha) + Environment.NewLine);
        });
    }

    public static void Registrar(string tipo, Severidade sev, string titulo, string? detalhe = null)
    {
        var e = new Evento(DateTime.Now, tipo, sev, titulo, detalhe);
        try { Acrescentar("eventos.jsonl", e); } catch { /* histórico nunca derruba o programa */ }
        NovoEvento?.Invoke(e);
    }

    public static void Registrar(Deteccao d)
    {
        try { Acrescentar("deteccoes.jsonl", d); } catch { }
        NovaDeteccao?.Invoke(d);
    }

    static List<T> Ultimos<T>(string arquivo, int n)
    {
        var caminho = Caminhos.Arquivo(arquivo);
        if (!File.Exists(caminho)) return [];
        string[] linhas;
        try { linhas = Trava.Com(arquivo, () => File.ReadAllLines(caminho)); } catch { return []; }
        var r = new List<T>();
        for (int i = linhas.Length - 1; i >= 0 && r.Count < n; i--)
        {
            try { if (JsonSerializer.Deserialize<T>(linhas[i], Json.Opcoes) is { } x) r.Add(x); } catch { }
        }
        return r;
    }
    public static List<Evento> Eventos(int n = 300) => Ultimos<Evento>("eventos.jsonl", n);
    public static List<Deteccao> Deteccoes(int n = 300) => Ultimos<Deteccao>("deteccoes.jsonl", n);
}

/// <summary>Pequeno armazenamento chave → valor (fotos do sistema, último horário etc.).</summary>
public static class Estado
{
    static string Arq => Caminhos.Arquivo("estado.json");

    public static T? Ler<T>(string chave)
    {
        var obj = Trava.Com("estado", () => Json.Ler<JsonObject>(Arq));
        if (obj is null || !obj.TryGetPropertyValue(chave, out var no) || no is null) return default;
        try { return no.Deserialize<T>(Json.Opcoes); } catch { return default; }
    }

    public static void Gravar<T>(string chave, T valor) => Trava.Com("estado", () =>
    {
        var obj = Json.Ler<JsonObject>(Arq) ?? new JsonObject();
        obj[chave] = JsonSerializer.SerializeToNode(valor, Json.Opcoes);
        Json.Gravar(Arq, obj);
    });
}
