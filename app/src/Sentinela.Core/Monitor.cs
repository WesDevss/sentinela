using System.Collections.Concurrent;

namespace Sentinela.Core;

/// <summary>
/// Vigia as pastas configuradas (aviso imediato do Windows), refaz a postura de tempos
/// em tempos e atualiza as assinaturas uma vez por dia. Detecta e reage logo depois que
/// o arquivo é gravado; não bloqueia antes de abrir (isso exigiria um driver de kernel).
/// </summary>
public sealed class Monitor : IDisposable
{
    readonly List<FileSystemWatcher> _vigias = [];
    readonly ConcurrentDictionary<string, DateTime> _pendentes = new(StringComparer.OrdinalIgnoreCase);
    readonly CancellationTokenSource _parar = new();
    Config _cfg;
    Motor _motor;

    public event Action<Analise, string>? Detectou;       // análise, ação tomada
    public event Action<FotoPostura>? PosturaAtualizada;
    public bool Ativo { get; private set; }
    public FotoPostura? UltimaPostura { get; private set; }
    public Motor Motor => _motor;

    public Monitor(Config cfg) { _cfg = cfg; _motor = new Motor(cfg); UltimaPostura = Estado.Ler<FotoPostura>("foto"); }

    public void Iniciar()
    {
        Ativo = true;
        Reconfigurar(_cfg);
        _ = Task.Run(() => LacoArquivos(_parar.Token));
        _ = Task.Run(() => LacoPeriodico(_parar.Token));
        Historico.Registrar("monitor", Severidade.Info, "Monitor iniciado", string.Join("; ", _cfg.PastasMonitoradas));
    }

    public void Reconfigurar(Config cfg)
    {
        _cfg = cfg;
        _motor = new Motor(cfg);
        foreach (var v in _vigias) v.Dispose();
        _vigias.Clear();
        if (!cfg.MonitorAtivo) return;
        foreach (var pasta in cfg.PastasMonitoradas.Where(Directory.Exists))
        {
            try
            {
                var v = new FileSystemWatcher(pasta)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024,
                };
                v.Created += (_, e) => Marcar(e.FullPath);
                v.Changed += (_, e) => Marcar(e.FullPath);
                v.Renamed += (_, e) => Marcar(e.FullPath);
                v.EnableRaisingEvents = true;
                _vigias.Add(v);
            }
            catch (Exception ex) { Historico.Registrar("monitor", Severidade.Aviso, "Não consegui vigiar " + pasta, ex.Message); }
        }
    }

    void Marcar(string caminho)
    {
        if (!_cfg.MonitorAtivo) return;
        if (caminho.StartsWith(Caminhos.Dados, StringComparison.OrdinalIgnoreCase)) return;
        _pendentes[caminho] = DateTime.UtcNow;
    }

    /// <summary>Analisa o arquivo quando ele fica 2 s sem mudar (download terminou).</summary>
    async Task LacoArquivos(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(1000, ct).ConfigureAwait(false);
            foreach (var (caminho, quando) in _pendentes.ToArray())
            {
                if (DateTime.UtcNow - quando < TimeSpan.FromSeconds(2)) continue;
                _pendentes.TryRemove(caminho, out _);
                try { if (File.Exists(caminho)) Tratar(caminho, "monitor"); }
                catch (Exception ex) { Historico.Registrar("monitor", Severidade.Aviso, "Erro ao analisar " + caminho, ex.Message); }
            }
        }
    }

    /// <summary>Analisa e aplica a ação configurada.</summary>
    public Analise? Tratar(string caminho, string origem, bool avisar = true)
    {
        if (_motor.DeveIgnorar(caminho)) return null;
        var a = _motor.Analisar(caminho);
        if (a.Erro is not null) return a;
        var veredito = a.Veredito(_cfg);
        if (veredito == "limpo") return a;

        var acao = "alertado";
        if (veredito == "malicioso" && _cfg.AcaoMalicioso == "quarentena")
        {
            try { Quarentena.IsolarArquivo(caminho, string.Join("; ", a.Motivos), a.Sha256); acao = "quarentena"; }
            catch (Exception ex) { acao = "falha na quarentena"; Historico.Registrar("quarentena", Severidade.Alto, "Não consegui isolar " + caminho, ex.Message); }
        }
        Historico.Registrar(new Deteccao(DateTime.Now, caminho, a.Sha256, veredito, a.Pontuacao, a.Motivos, acao, origem));
        Historico.Registrar("deteccao", veredito == "malicioso" ? Severidade.Critico : Severidade.Aviso,
                            $"{veredito.ToUpperInvariant()} ({a.Pontuacao}) em {Path.GetFileName(caminho)} → {acao}", caminho);
        if (avisar) Detectou?.Invoke(a, acao);
        return a;
    }

    /// <summary>Varredura manual de um arquivo ou pasta.</summary>
    public List<Analise> Varrer(string alvo, IProgress<(int n, string arquivo)>? progresso, CancellationToken ct)
    {
        var achados = new List<Analise>();
        IEnumerable<string> arquivos = File.Exists(alvo) ? [alvo] : Enumerar(alvo);
        int n = 0;
        foreach (var f in arquivos)
        {
            if (ct.IsCancellationRequested) break;
            progresso?.Report((++n, f));
            var a = Tratar(f, "varredura", avisar: false);
            if (a is { Erro: null } && a.Veredito(_cfg) != "limpo") achados.Add(a);
        }
        return achados;
    }

    static IEnumerable<string> Enumerar(string pasta)
    {
        var pilha = new Stack<string>([pasta]);
        while (pilha.Count > 0)
        {
            var d = pilha.Pop();
            string[] arqs = [], subs = [];
            try { arqs = Directory.GetFiles(d); subs = Directory.GetDirectories(d); } catch { }
            foreach (var a in arqs) yield return a;
            foreach (var s in subs)
                if ((File.GetAttributes(s) & FileAttributes.ReparsePoint) == 0) pilha.Push(s);
        }
    }

    async Task LacoPeriodico(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        var proximaPostura = DateTime.MinValue;
        while (!ct.IsCancellationRequested)
        {
            Estado.Gravar("monitor_vivo", DateTime.Now);
            if (DateTime.Now >= proximaPostura)
            {
                try { UltimaPostura = Postura.Coletar(); PosturaAtualizada?.Invoke(UltimaPostura); }
                catch (Exception ex) { Historico.Registrar("postura", Severidade.Aviso, "Falha ao coletar a postura", ex.Message); }
                proximaPostura = DateTime.Now.AddMinutes(Math.Max(5, _cfg.IntervaloPosturaMin));
            }
            var ultima = Estado.Ler<DateTime?>("ultima_atualizacao");
            if (ultima is null || DateTime.Now - ultima > TimeSpan.FromHours(20))
            {
                await Atualizador.AtualizarTudo(_cfg).ConfigureAwait(false);
                _motor.Recarregar();
            }
            await Task.Delay(TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
        }
    }

    public void ColetarPosturaAgora()
    {
        UltimaPostura = Postura.Coletar();
        PosturaAtualizada?.Invoke(UltimaPostura);
    }

    public void Dispose()
    {
        _parar.Cancel();
        foreach (var v in _vigias) v.Dispose();
    }
}

public static class Atualizador
{
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(90), DefaultRequestHeaders = { { "User-Agent", "Sentinela/1.0" } } };

    /// <summary>Hashes recentes do MalwareBazaar (exige Auth-Key gratuita do abuse.ch).</summary>
    public static async Task<string> AtualizarHashes(Config cfg)
    {
        if (string.IsNullOrWhiteSpace(cfg.AbuseChKey)) return "MalwareBazaar: pulado (sem Auth-Key; crie uma grátis em auth.abuse.ch)";
        var url = $"https://mb-api.abuse.ch/v2/files/exports/{Uri.EscapeDataString(cfg.AbuseChKey.Trim())}/recent.csv";
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Add("Auth-Key", cfg.AbuseChKey.Trim());
        using var resp = await Http.SendAsync(req);
        if ((int)resp.StatusCode is 401 or 403) throw new InvalidOperationException("Auth-Key recusada pelo abuse.ch");
        resp.EnsureSuccessStatusCode();
        var texto = await resp.Content.ReadAsStringAsync();
        var novos = System.Text.RegularExpressions.Regex.Matches(texto, @"\b[0-9a-fA-F]{64}\b").Select(m => m.Value.ToLowerInvariant()).ToHashSet();
        var arq = Path.Combine(Caminhos.Hashes, "malwarebazaar.txt");
        var todos = File.Exists(arq) ? File.ReadAllLines(arq).ToHashSet() : [];
        int antes = todos.Count;
        todos.UnionWith(novos);
        File.WriteAllLines(arq, todos.Order());
        return $"MalwareBazaar: {todos.Count - antes} hashes novos ({todos.Count} no total)";
    }

    public static async Task<List<string>> AtualizarTudo(Config cfg)
    {
        var r = new List<string>();
        try { r.Add(await AtualizarHashes(cfg)); }
        catch (Exception ex) { r.Add("MalwareBazaar: falhou (" + ex.Message + ")"); }
        Estado.Gravar("ultima_atualizacao", DateTime.Now);
        foreach (var l in r) Historico.Registrar("assinaturas", l.Contains("falhou") ? Severidade.Aviso : Severidade.Info, l);
        return r;
    }
}
