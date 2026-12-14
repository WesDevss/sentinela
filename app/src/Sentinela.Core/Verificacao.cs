using System.Text;
using System.Text.Json;

namespace Sentinela.Core;

public record ItemRelatorio(Nivel Nivel, string Texto, string? Detalhe = null);

public class SecaoRelatorio
{
    public required string Titulo { get; init; }
    public required string Icone { get; init; }
    public List<ItemRelatorio> Itens { get; } = [];
    public int Alertas => Itens.Count(i => i.Nivel is Nivel.Aviso or Nivel.Alto);
    public Nivel Pior => Itens.Count == 0 ? Nivel.Ok : Itens.Max(i => i.Nivel);
    public void Add(Nivel n, string t, string? d = null) => Itens.Add(new(n, t, d));
}

public class Relatorio
{
    public DateTime Data { get; } = DateTime.Now;
    public string Maquina { get; } = Environment.MachineName;
    public string Usuario { get; } = Environment.UserName;
    public InfoEmpresa? Empresa { get; set; }
    public List<SecaoRelatorio> Secoes { get; } = [];
    public int Alertas => Secoes.Sum(s => s.Alertas);

    public string ComoTexto()
    {
        var sb = new StringBuilder();
        sb.AppendLine("VERIFICAÇÃO DE SEGURANÇA DO PC - Sentinela");
        sb.AppendLine($"Computador: {Maquina}   Usuário: {Usuario}   Data: {Data:dd/MM/yyyy HH:mm}");
        if (Empresa is { Empresa: true }) sb.AppendLine($"PC de empresa ({Empresa.Descricao})");
        foreach (var s in Secoes)
        {
            sb.AppendLine().AppendLine(new string('=', 70)).AppendLine("  " + s.Titulo.ToUpperInvariant()).AppendLine(new string('=', 70));
            foreach (var i in s.Itens)
            {
                var marca = i.Nivel switch { Nivel.Ok => "[ok]", Nivel.Info => "    ", Nivel.Aviso => "[!] ", _ => "[!!]" };
                sb.AppendLine($"  {marca} {i.Texto}");
                if (i.Detalhe is not null) sb.AppendLine($"        {i.Detalhe}");
            }
        }
        sb.AppendLine().AppendLine($"RESUMO: {Alertas} ponto(s) de atenção.");
        return sb.ToString();
    }
}

public static class Verificacao
{
    public static readonly string[] ExtInstaladores = [".msi", ".exe", ".scr", ".hta", ".vbs", ".bat", ".cmd", ".js"];

    public static Relatorio Executar(IProgress<string>? progresso = null)
    {
        var r = new Relatorio();
        void Etapa(string t) => progresso?.Report(t);

        Etapa("Lendo o antivírus...");
        r.Empresa = Postura.Empresa();
        var avs = Postura.Antivirus();
        var df = Postura.Defender();
        var av = new SecaoRelatorio { Titulo = "Antivírus", Icone = "ShieldCheckmark24" };
        r.Secoes.Add(av);
        if (avs.Count > 0) av.Add(Nivel.Info, "Registrados no Windows: " + string.Join(", ", avs.Select(a => a.Nome)));
        foreach (var a in avs.Where(a => a.Ligado && !a.EhDefender))
            av.Add(a.Atualizado ? Nivel.Ok : Nivel.Aviso, $"{a.Nome}: ligado" + (a.Atualizado ? " e atualizado" : ", mas DESATUALIZADO"));
        if (df is { Ativo: true })
        {
            av.Add(df.TempoReal ? Nivel.Ok : Nivel.Alto, "Microsoft Defender: proteção em tempo real " + (df.TempoReal ? "ligada" : "DESLIGADA"));
            av.Add(df.IdadeAssinaturas <= 2 ? Nivel.Ok : Nivel.Aviso, $"Base de vírus atualizada há {df.IdadeAssinaturas} dia(s)");
            av.Add(df.Pua ? Nivel.Ok : Nivel.Aviso, "Bloqueio de programas indesejados (PUA) " + (df.Pua ? "ligado" : "desligado"));
        }
        else if (avs.Any(a => a.Ligado && !a.EhDefender))
            av.Add(Nivel.Info, "O Microsoft Defender está em modo passivo porque outro antivírus protege o PC (normal).");
        else av.Add(Nivel.Alto, "Nenhum antivírus ligado");

        Etapa("Conferindo as proteções do Windows...");
        var win = new SecaoRelatorio { Titulo = "Proteções do Windows", Icone = "Window24" };
        r.Secoes.Add(win);
        foreach (var c in Postura.Checagens(avs, df).Where(c => c.Nome != "Antivírus"))
            win.Add(c.Nivel, $"{c.Nome}: {c.Detalhe}");

        Etapa("Procurando programas de acesso remoto...");
        var rem = new SecaoRelatorio { Titulo = "Acesso remoto", Icone = "Desktop24" };
        r.Secoes.Add(rem);
        if (r.Empresa.Empresa) rem.Add(Nivel.Info, $"PC de empresa ({r.Empresa.Descricao}): estes programas podem ser da TI. Confirme com ela antes de remover.");
        var achados = AcessoRemoto.Detectar();
        foreach (var a in achados.Where(a => a.Tipo == "Instalado")) rem.Add(Nivel.Aviso, $"Instalado: {a.Nome} ({a.Detalhe})");
        foreach (var a in achados.Where(a => a.Tipo == "Processo")) rem.Add(Nivel.Aviso, $"Rodando agora: {a.Nome} (PID {a.Pid})", a.Caminho);
        foreach (var a in achados.Where(a => a.Tipo == "Serviço")) rem.Add(Nivel.Aviso, $"Serviço: {a.Nome} ({a.Detalhe})", a.Caminho);
        var conexoes = AcessoRemoto.Conexoes(achados.Where(a => a.Pid is not null).Select(a => a.Pid!.Value));
        foreach (var (proc, remoto) in conexoes)
            rem.Add(Nivel.Aviso, $"Conexão de internet aberta: {proc} → {remoto}", "Pode ser só o programa ligado ao servidor dele, ou alguém conectado. Na dúvida, feche.");
        if (achados.Count == 0) rem.Add(Nivel.Ok, "Nenhum programa de acesso remoto encontrado");
        foreach (var (arquivo, linhas, ids) in AcessoRemoto.HistoricoAnyDesk())
        {
            rem.Add(Nivel.Info, "Histórico do AnyDesk (Incoming = alguém entrou NESTE PC)", arquivo);
            foreach (var l in linhas.Where(l => l.Contains("Incoming")).TakeLast(15)) rem.Add(Nivel.Info, "   " + l);
            if (ids.Count > 0) rem.Add(Nivel.Aviso, "IDs que já entraram aqui: " + string.Join(", ", ids), "Confira se todos são de quem você conhece.");
        }

        Etapa("Olhando o que abre sozinho com o Windows...");
        var ini = new SecaoRelatorio { Titulo = "O que abre sozinho com o Windows", Icone = "Rocket24" };
        r.Secoes.Add(ini);
        foreach (var e in Inicializacao.ListarRegistro())
        {
            bool susp = Limpeza.EhSuspeito(e.Valor) || AcessoRemoto.Familia(e.Valor) is not null;
            ini.Add(susp ? Nivel.Aviso : Nivel.Info, $"{e.Nome}: {e.Valor}");
        }
        foreach (var t in Tarefas.Listar().Where(t => t.Ativa))
        {
            bool susp = Limpeza.EhSuspeito(t.Acao) || AcessoRemoto.Familia(t.Acao) is not null;
            ini.Add(susp ? Nivel.Aviso : Nivel.Info, $"Tarefa {t.Caminho}", t.Acao);
        }

        Etapa("Conferindo instaladores baixados...");
        var baix = new SecaoRelatorio { Titulo = "Instaladores e scripts baixados (60 dias)", Icone = "ArrowDownload24" };
        r.Secoes.Add(baix);
        foreach (var arq in Limpeza.ArquivosBaixados(60).OrderByDescending(f => f.LastWriteTime).Take(40))
        {
            bool ok = Nativo.AssinaturaValida(arq.FullName);
            var quem = ok ? "assinado por " + (Nativo.Assinante(arq.FullName) ?? "?") : "SEM assinatura válida";
            baix.Add(!ok && arq.Extension.ToLowerInvariant() is ".msi" or ".exe" or ".scr" or ".hta" or ".vbs" ? Nivel.Aviso : Nivel.Info,
                     $"{arq.LastWriteTime:dd/MM/yyyy}  {arq.Name}  ({quem})", arq.FullName);
        }
        if (baix.Itens.Count == 0) baix.Add(Nivel.Ok, "Nenhum instalador ou script baixado nos últimos 60 dias");

        Etapa("Listando programas instalados recentemente...");
        var prog = new SecaoRelatorio { Titulo = "Programas instalados nos últimos 30 dias", Icone = "Apps24" };
        r.Secoes.Add(prog);
        foreach (var p in AcessoRemoto.ProgramasInstalados().Where(p => p.Data > DateTime.Now.AddDays(-30)).OrderByDescending(p => p.Data))
            prog.Add(Nivel.Info, $"{p.Data:dd/MM/yyyy}  {p.Nome}", p.Editor);
        if (prog.Itens.Count == 0) prog.Add(Nivel.Ok, "Nenhum programa novo");

        Etapa("Listando extensões dos navegadores...");
        var ext = new SecaoRelatorio { Titulo = "Extensões do Chrome e do Edge", Icone = "PuzzlePiece24" };
        r.Secoes.Add(ext);
        foreach (var (nav, nome) in Extensoes()) ext.Add(Nivel.Info, $"{nav}: {nome}");
        if (ext.Itens.Count == 0) ext.Add(Nivel.Ok, "Nenhuma extensão encontrada");
        return r;
    }

    static List<(string, string)> Extensoes()
    {
        var r = new List<(string, string)>();
        foreach (var u in Inicializacao.PerfisUsuarios())
            foreach (var (nav, sub) in new[] { ("Chrome", @"AppData\Local\Google\Chrome\User Data"), ("Edge", @"AppData\Local\Microsoft\Edge\User Data") })
            {
                var baseDir = Path.Combine(u, sub);
                if (!Directory.Exists(baseDir)) continue;
                foreach (var perfil in Directory.GetDirectories(baseDir).Where(d => Path.GetFileName(d) is "Default" || Path.GetFileName(d).StartsWith("Profile ")))
                {
                    var extDir = Path.Combine(perfil, "Extensions");
                    if (!Directory.Exists(extDir)) continue;
                    foreach (var id in Directory.GetDirectories(extDir))
                    {
                        var manifesto = Directory.GetDirectories(id).Select(v => Path.Combine(v, "manifest.json")).FirstOrDefault(File.Exists);
                        if (manifesto is null) continue;
                        try
                        {
                            using var doc = JsonDocument.Parse(File.ReadAllText(manifesto));
                            string? nome = doc.RootElement.TryGetProperty("name", out var n) ? n.GetString() : null;
                            if (nome is null || nome.StartsWith("__MSG_"))
                                nome = doc.RootElement.TryGetProperty("short_name", out var sn) && sn.GetString() is { } s && !s.StartsWith("__MSG_") ? s : "(id " + Path.GetFileName(id) + ")";
                            r.Add((nav, nome));
                        }
                        catch { }
                    }
                }
            }
        return r.Distinct().ToList();
    }
}
