using System.Diagnostics;
using System.Text.RegularExpressions;

namespace Sentinela.Core;

public enum TipoAcao { FecharProcesso, DesativarServico, Desinstalar, QuarentenaPasta, QuarentenaArquivo, RemoverInicializacao, RemoverTarefa, Blindar }

public class AcaoLimpeza
{
    public TipoAcao Tipo { get; set; }
    public string Grupo { get; set; } = "";
    public string Descricao { get; set; } = "";
    public string Alvo { get; set; } = "";
    public string Motivo { get; set; } = "";
    public string? Extra { get; set; }      // valor da inicialização, argumentos de desinstalação...
    public string? Extra2 { get; set; }     // nome do valor da inicialização
    public bool Marcado { get; set; } = true;
}

public class PlanoLimpeza
{
    public List<AcaoLimpeza> Acoes { get; set; } = [];
    public List<string> FamiliasEncontradas { get; set; } = [];
    public bool DefenderAtivo { get; set; }
}

public static class Limpeza
{
    static readonly Regex Suspeito = new(
        @"\\Temp\\|\\Users\\Public\\|\.vbs\b|\.hta\b|\.js\b|mshta|wscript|cscript|powershell.*(-enc|-e |-w hidden|-windowstyle hidden|downloadstring|iex|invoke-webrequest|frombase64)|rundll32.*\\(appdata|programdata|temp)\\",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    public static bool EhSuspeito(string? texto) => texto is not null && Suspeito.IsMatch(texto);

    static readonly string[] Perigosos = [".msi", ".exe", ".scr", ".hta", ".vbs", ".js", ".jse", ".wsf", ".bat", ".cmd", ".pif", ".com"];
    static readonly string[] Escondidos = [".exe", ".dll", ".scr", ".vbs", ".js", ".hta", ".bat", ".ps1"];

    static IEnumerable<FileInfo> Arquivos(string dir) { try { return new DirectoryInfo(dir).EnumerateFiles().ToList(); } catch { return []; } }
    static IEnumerable<DirectoryInfo> Pastas(string dir) { try { return new DirectoryInfo(dir).EnumerateDirectories().ToList(); } catch { return []; } }

    /// <summary>Pasta com README, .git ou código é projeto de alguém, não golpe.</summary>
    static bool EhPastaDeProjeto(DirectoryInfo d)
    {
        try
        {
            return d.EnumerateFileSystemInfos().Any(f => f.Name.StartsWith("README", StringComparison.OrdinalIgnoreCase) || f.Name == ".git" ||
                                                         f.Extension is ".py" or ".ps1" or ".psm1" or ".sln" or ".csproj");
        }
        catch { return false; }
    }

    /// <summary>Executáveis e scripts em Downloads e Área de Trabalho (1 nível de subpasta), mais novos que N dias.</summary>
    public static List<FileInfo> ArquivosBaixados(int dias)
    {
        var r = new List<FileInfo>();
        var limite = DateTime.Now.AddDays(-dias);
        foreach (var u in Inicializacao.PerfisUsuarios())
            foreach (var d in new[] { "Downloads", "Desktop" })
            {
                var raiz = Path.Combine(u, d);
                var lista = Arquivos(raiz).Concat(Pastas(raiz).Where(p => !EhPastaDeProjeto(p)).SelectMany(p => Arquivos(p.FullName)));
                r.AddRange(lista.Where(f => Perigosos.Contains(f.Extension.ToLowerInvariant()) && f.LastWriteTime > limite));
            }
        return r;
    }

    /// <summary>Monta o plano sem mudar nada. As famílias em "manter" ficam de fora.</summary>
    public static PlanoLimpeza Planejar(ICollection<string> manter, IProgress<string>? progresso = null)
    {
        var p = new PlanoLimpeza { DefenderAtivo = Postura.Defender()?.Ativo ?? false };
        bool Remover(string? texto) => AcessoRemoto.Familia(texto) is { } f && !manter.Contains(f);
        void Add(TipoAcao t, string grupo, string desc, string alvo, string motivo, string? extra = null, string? extra2 = null)
        {
            if (p.Acoes.Any(a => a.Tipo == t && a.Alvo.Equals(alvo, StringComparison.OrdinalIgnoreCase))) return;
            p.Acoes.Add(new() { Tipo = t, Grupo = grupo, Descricao = desc, Alvo = alvo, Motivo = motivo, Extra = extra, Extra2 = extra2 });
        }

        progresso?.Report("Procurando programas de acesso remoto...");
        var achados = AcessoRemoto.Detectar();
        p.FamiliasEncontradas = achados.Select(a => a.Familia).Distinct().OrderBy(x => x).ToList();
        const string G1 = "Programas de acesso remoto";
        foreach (var a in achados.Where(a => !manter.Contains(a.Familia)))
        {
            switch (a.Tipo)
            {
                case "Processo": Add(TipoAcao.FecharProcesso, G1, $"Fechar {a.Nome} (PID {a.Pid})", a.Pid!.Value.ToString(), a.Familia); break;
                case "Serviço": Add(TipoAcao.DesativarServico, G1, $"Parar, desativar e apagar o serviço {a.Nome}", a.Servico!, a.Familia); break;
                case "Instalado" when a.Desinstalar is not null:
                    Add(TipoAcao.Desinstalar, G1, $"Desinstalar {a.Nome}", a.Desinstalar, a.Familia, a.DesinstalarSilencioso ? "silencioso" : null);
                    if (a.Caminho is { Length: > 0 } loc && Directory.Exists(loc)) Add(TipoAcao.QuarentenaPasta, G1, $"Quarentena da pasta {loc}", loc, "sobra de " + a.Familia);
                    break;
            }
        }
        var bases = new List<string> { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) };
        foreach (var u in Inicializacao.PerfisUsuarios()) { bases.Add(Path.Combine(u, @"AppData\Roaming")); bases.Add(Path.Combine(u, @"AppData\Local")); }
        foreach (var b in bases.Distinct())
            foreach (var d in Pastas(b).Where(d => Remover(d.Name)))
                Add(TipoAcao.QuarentenaPasta, G1, $"Quarentena da pasta {d.FullName}", d.FullName, "sobra de " + AcessoRemoto.Familia(d.Name));
        foreach (var u in Inicializacao.PerfisUsuarios().Append(@"C:\Users\Public"))
            foreach (var d in new[] { "Downloads", "Desktop" })
                foreach (var f in Arquivos(Path.Combine(u, d)).Where(f => Remover(f.Name)))
                    Add(TipoAcao.QuarentenaArquivo, G1, $"Quarentena de {f.FullName}", f.FullName, "instalador ou atalho de " + AcessoRemoto.Familia(f.Name));

        progresso?.Report("Olhando o que abre sozinho...");
        const string G2 = "O que abre sozinho com o Windows";
        foreach (var e in Inicializacao.ListarRegistro())
        {
            if (!(Remover(e.Valor) || Remover(e.Nome) || EhSuspeito(e.Valor))) continue;
            Add(TipoAcao.RemoverInicializacao, G2, $"Remover da inicialização: {e.Nome} → {e.Valor}", e.Chave + "|" + e.Nome, EhSuspeito(e.Valor) ? "comando suspeito" : "acesso remoto", e.Valor, e.Nome);
            var m = Regex.Match(e.Valor, @"^""?([A-Za-z]:\\[^""]+?\.exe)");
            if (AcessoRemoto.Familia(e.Valor) is null && m.Success && File.Exists(m.Groups[1].Value))
                Add(TipoAcao.QuarentenaArquivo, G2, $"Quarentena de {m.Groups[1].Value}", m.Groups[1].Value, "programa que abria sozinho de lugar suspeito");
        }
        foreach (var pasta in Inicializacao.PastasInicio())
            foreach (var f in Arquivos(pasta))
            {
                if (Remover(f.Name)) { Add(TipoAcao.QuarentenaArquivo, G2, $"Quarentena de {f.FullName}", f.FullName, "atalho de acesso remoto na pasta Inicializar"); continue; }
                if (f.Extension.ToLowerInvariant() is ".vbs" or ".js" or ".bat" or ".cmd" or ".hta" or ".ps1") { Add(TipoAcao.QuarentenaArquivo, G2, $"Quarentena de {f.FullName}", f.FullName, "script na pasta Inicializar"); continue; }
                if (f.Extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    var (alvo, args) = Inicializacao.AlvoAtalho(f.FullName);
                    var destino = $"{alvo} {args}";
                    bool exeUsuario = alvo.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase) && alvo.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(alvo) && !Nativo.AssinaturaValida(alvo);
                    if (Remover(destino) || EhSuspeito(destino) || exeUsuario)
                    {
                        if (File.Exists(alvo)) Add(TipoAcao.QuarentenaArquivo, G2, $"Quarentena de {alvo}", alvo, "programa aberto por atalho suspeito na Inicializar");
                        Add(TipoAcao.QuarentenaArquivo, G2, $"Quarentena de {f.FullName}", f.FullName, "atalho suspeito na pasta Inicializar → " + destino);
                    }
                }
            }
        foreach (var t in Tarefas.Listar())
            if (Remover(t.Acao) || Remover(t.Nome) || EhSuspeito(t.Acao))
                Add(TipoAcao.RemoverTarefa, G2, $"Remover tarefa agendada {t.Caminho} → {t.Acao}", t.Caminho, "tarefa suspeita ou de acesso remoto");

        progresso?.Report("Procurando executáveis estranhos...");
        const string G3 = "Executáveis estranhos";
        foreach (var f in ArquivosBaixados(60))
            if (!f.FullName.StartsWith(AppContext.BaseDirectory, StringComparison.OrdinalIgnoreCase) && !Nativo.AssinaturaValida(f.FullName))
                Add(TipoAcao.QuarentenaArquivo, G3, $"Quarentena de {f.FullName}", f.FullName, "baixado recentemente e sem assinatura");
        var limite30 = DateTime.Now.AddDays(-30);
        var escondidos = new List<(string dir, string desc)>();
        foreach (var u in Inicializacao.PerfisUsuarios())
            foreach (var d in new[] { @"AppData\Roaming", @"AppData\Local", @"AppData\Local\Temp" })
                escondidos.Add((Path.Combine(u, d), d));
        escondidos.Add((Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ProgramData"));
        escondidos.Add((@"C:\Users\Public", "Public"));
        foreach (var (dir, desc) in escondidos)
        {
            var lista = Arquivos(dir).Concat(Pastas(dir).Where(p => p.Name is not ("Microsoft" or "Packages" or "Programs" or "Temp" or "Package Cache" or "Sentinela")).SelectMany(p => Arquivos(p.FullName)));
            foreach (var f in lista.Where(f => Escondidos.Contains(f.Extension.ToLowerInvariant()) && f.CreationTime > limite30))
            {
                if (f.Name.StartsWith("ps-script-") || f.Name.StartsWith("__PSScriptPolicyTest_")) continue; // temporários do próprio PowerShell
                if (!Nativo.AssinaturaValida(f.FullName))
                    Add(TipoAcao.QuarentenaArquivo, G3, $"Quarentena de {f.FullName}", f.FullName, $"executável novo e sem assinatura escondido em {desc}");
            }
        }

        Add(TipoAcao.Blindar, "Proteção", p.DefenderAtivo
                ? "Blindar o Microsoft Defender (regras contra golpes e ransomware) e ligar o SmartScreen"
                : "Ligar o SmartScreen (o Defender não é o antivírus ativo, então não é alterado)",
            "blindagem", "reforço de proteção (pode ser desfeito na Quarentena)");
        return p;
    }

    /// <summary>Executa as ações marcadas. Precisa de administrador.</summary>
    public static void Executar(PlanoLimpeza plano, Action<string> log)
    {
        var acoes = plano.Acoes.Where(a => a.Marcado).ToList();
        Historico.Registrar("limpeza", Severidade.Aviso, $"Limpeza iniciada ({acoes.Count} ações)");
        // ordem segura: fecha, para serviços, desinstala, depois mexe em arquivos
        foreach (var a in acoes.OrderBy(a => a.Tipo))
        {
            try
            {
                switch (a.Tipo)
                {
                    case TipoAcao.FecharProcesso:
                        try { Process.GetProcessById(int.Parse(a.Alvo)).Kill(true); } catch (ArgumentException) { }
                        break;
                    case TipoAcao.DesativarServico:
                        Nativo.Rodar("sc.exe", $"stop \"{a.Alvo}\"", 30_000);
                        Nativo.Rodar("sc.exe", $"config \"{a.Alvo}\" start= disabled", 30_000);
                        break;
                    case TipoAcao.Desinstalar:
                        Desinstalar(a.Alvo, a.Extra == "silencioso");
                        break;
                    case TipoAcao.QuarentenaPasta:
                        if (Directory.Exists(a.Alvo)) { MatarDentro(a.Alvo); Quarentena.IsolarPasta(a.Alvo, a.Motivo); }
                        break;
                    case TipoAcao.QuarentenaArquivo:
                        if (File.Exists(a.Alvo)) { MatarDentro(a.Alvo); Quarentena.IsolarArquivo(a.Alvo, a.Motivo); }
                        break;
                    case TipoAcao.RemoverInicializacao:
                        var chave = a.Alvo[..a.Alvo.LastIndexOf('|')];
                        // registra ANTES de apagar, para poder devolver
                        Quarentena.Registrar(new ItemQuarentena { Tipo = TipoItem.Inicializacao, Original = chave, Nome = a.Extra2, Valor = a.Extra, Motivo = a.Motivo });
                        Inicializacao.RemoverValor(chave, a.Extra2!);
                        break;
                    case TipoAcao.RemoverTarefa:
                        var xml = Path.Combine(Caminhos.Tarefas, $"{DateTime.Now:yyyyMMdd-HHmmss}_{Guid.NewGuid():N}.xml");
                        File.WriteAllText(xml, Tarefas.Xml(a.Alvo));
                        Quarentena.Registrar(new ItemQuarentena { Tipo = TipoItem.Tarefa, Original = a.Alvo, Armazenado = xml, Motivo = a.Motivo });
                        Tarefas.Remover(a.Alvo);
                        break;
                    case TipoAcao.Blindar:
                        Blindagem.Aplicar(plano.DefenderAtivo, log);
                        continue;
                }
                if (a.Tipo == TipoAcao.DesativarServico) Nativo.Rodar("sc.exe", $"delete \"{a.Alvo}\"", 30_000);
                log("[feito] " + a.Descricao);
            }
            catch (Exception ex) { log($"[x] {a.Descricao}: {ex.Message}"); }
        }
        Historico.Registrar("limpeza", Severidade.Aviso, "Limpeza concluída");
    }

    static void MatarDentro(string alvo)
    {
        foreach (var p in Process.GetProcesses())
        {
            var c = Nativo.CaminhoProcesso(p);
            if (c is not null && (c.Equals(alvo, StringComparison.OrdinalIgnoreCase) || c.StartsWith(alvo.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)))
                try { p.Kill(true); p.WaitForExit(2000); } catch { }
        }
    }

    static void Desinstalar(string comando, bool silencioso)
    {
        var msi = Regex.Match(comando, @"msiexec.*?(\{[0-9A-Fa-f\-]+\})", RegexOptions.IgnoreCase);
        if (msi.Success) { Nativo.Rodar("msiexec.exe", $"/x {msi.Groups[1].Value} /qn /norestart", 300_000); return; }
        var m = Regex.Match(comando, @"^""?(.+?\.exe)""?\s*(.*)$", RegexOptions.IgnoreCase);
        if (!m.Success) throw new InvalidOperationException("comando de desinstalação não reconhecido");
        var exe = m.Groups[1].Value;
        var args = m.Groups[2].Value;
        if (exe.Contains("anydesk", StringComparison.OrdinalIgnoreCase)) args = "--remove --silent";
        else if (!silencioso) args += " /S /SILENT /VERYSILENT /quiet /norestart";
        Nativo.Rodar(exe, args.Trim(), 120_000);
    }
}
