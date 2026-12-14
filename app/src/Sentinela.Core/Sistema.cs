using System.Diagnostics;
using System.Management;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Sentinela.Core;

// ======================= Inicialização (registro e pastas) =======================
public record EntradaInicio(string Chave, string Nome, string Valor);

public static class Inicializacao
{
    const string Run = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string RunOnce = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";

    /// <summary>SIDs dos usuários com perfil carregado (inclui quem está logado mesmo se o processo foi elevado com outra conta).</summary>
    public static IEnumerable<string> SidsUsuarios() =>
        Registry.Users.GetSubKeyNames().Where(s => Regex.IsMatch(s, @"^S-1-5-21-[\d-]+$"));

    static IEnumerable<(RegistryKey raiz, string prefixo, string sub)> ChavesRun()
    {
        yield return (Registry.LocalMachine, "HKEY_LOCAL_MACHINE", Run);
        yield return (Registry.LocalMachine, "HKEY_LOCAL_MACHINE", RunOnce);
        yield return (Registry.LocalMachine, "HKEY_LOCAL_MACHINE", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run");
        foreach (var sid in SidsUsuarios())
        {
            yield return (Registry.Users, "HKEY_USERS", sid + "\\" + Run);
            yield return (Registry.Users, "HKEY_USERS", sid + "\\" + RunOnce);
        }
    }

    public static List<EntradaInicio> ListarRegistro()
    {
        var r = new List<EntradaInicio>();
        foreach (var (raiz, prefixo, sub) in ChavesRun())
        {
            try
            {
                using var k = raiz.OpenSubKey(sub);
                if (k is null) continue;
                foreach (var nome in k.GetValueNames())
                    if (k.GetValue(nome) is string v) r.Add(new(prefixo + "\\" + sub, nome, v));
            }
            catch { }
        }
        return r;
    }

    static (RegistryKey raiz, string sub) Abrir(string chave)
    {
        var i = chave.IndexOf('\\');
        var hive = chave[..i];
        var sub = chave[(i + 1)..];
        RegistryKey raiz = hive switch
        {
            "HKEY_LOCAL_MACHINE" => Registry.LocalMachine,
            "HKEY_USERS" => Registry.Users,
            "HKEY_CURRENT_USER" => Registry.CurrentUser,
            _ => throw new ArgumentException("chave desconhecida: " + chave),
        };
        return (raiz, sub);
    }

    public static void RemoverValor(string chave, string nome)
    {
        var (raiz, sub) = Abrir(chave);
        using var k = raiz.OpenSubKey(sub, true) ?? throw new IOException("chave não encontrada: " + chave);
        k.DeleteValue(nome, false);
    }

    public static void RestaurarValor(string chave, string nome, string valor)
    {
        var (raiz, sub) = Abrir(chave);
        using var k = raiz.CreateSubKey(sub, true);
        k.SetValue(nome, valor, RegistryValueKind.String);
    }

    public static List<string> PastasInicio()
    {
        var l = new List<string> { Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) };
        foreach (var u in PerfisUsuarios())
            l.Add(Path.Combine(u, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
        return l.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static IEnumerable<string> PerfisUsuarios()
    {
        var raiz = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))!;
        string[] ignorar = ["Public", "Default", "Default User", "All Users"];
        try { return Directory.GetDirectories(raiz).Where(d => !ignorar.Contains(Path.GetFileName(d), StringComparer.OrdinalIgnoreCase)).ToList(); }
        catch { return [Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)]; }
    }

    /// <summary>Destino de um atalho .lnk (alvo + argumentos).</summary>
    public static (string alvo, string args) AlvoAtalho(string lnk)
    {
        try
        {
            var tipo = Type.GetTypeFromProgID("WScript.Shell")!;
            dynamic sh = Activator.CreateInstance(tipo)!;
            dynamic at = sh.CreateShortcut(lnk);
            return ((string)at.TargetPath ?? "", (string)at.Arguments ?? "");
        }
        catch { return ("", ""); }
    }
}

// ======================= Tarefas agendadas (COM do Agendador) =======================
public record TarefaInfo(string Caminho, string Nome, string Acao, bool Ativa);

public static class Tarefas
{
    static dynamic Servico()
    {
        dynamic s = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;
        s.Connect();
        return s;
    }

    /// <summary>Tarefas fora da pasta \Microsoft (as do Windows).</summary>
    public static List<TarefaInfo> Listar()
    {
        var r = new List<TarefaInfo>();
        try { Percorrer(Servico().GetFolder("\\"), r); } catch { }
        return r;
    }

    static void Percorrer(dynamic pasta, List<TarefaInfo> r)
    {
        string caminhoPasta = pasta.Path;
        if (caminhoPasta.StartsWith(@"\Microsoft", StringComparison.OrdinalIgnoreCase)) return;
        try
        {
            foreach (dynamic t in pasta.GetTasks(1))
            {
                var acoes = new List<string>();
                try
                {
                    foreach (dynamic a in t.Definition.Actions)
                        if ((int)a.Type == 0) acoes.Add($"{a.Path} {a.Arguments}".Trim());
                }
                catch { }
                r.Add(new((string)t.Path, (string)t.Name, string.Join(" ; ", acoes), (bool)t.Enabled));
            }
            foreach (dynamic sub in pasta.GetFolders(0)) Percorrer(sub, r);
        }
        catch { }
    }

    static (dynamic pasta, string nome) Separar(string caminho, bool criar = false)
    {
        var s = Servico();
        int i = caminho.LastIndexOf('\\');
        var dir = i <= 0 ? "\\" : caminho[..i];
        var nome = caminho[(i + 1)..];
        dynamic pasta;
        try { pasta = s.GetFolder(dir); }
        catch when (criar) { pasta = s.GetFolder("\\").CreateFolder(dir); }
        return (pasta, nome);
    }

    public static string Xml(string caminho)
    {
        var (pasta, nome) = Separar(caminho);
        return (string)pasta.GetTask(nome).Xml;
    }

    public static void Remover(string caminho)
    {
        var (pasta, nome) = Separar(caminho);
        pasta.DeleteTask(nome, 0);
    }

    public static void Registrar(string caminho, string xml)
    {
        var (pasta, nome) = Separar(caminho, criar: true);
        try { pasta.RegisterTask(nome, xml, 6, null, null, 0, null); }        // TASK_CREATE_OR_UPDATE, logon do XML
        catch { pasta.RegisterTask(nome, xml, 6, null, null, 3, null); }      // TASK_LOGON_INTERACTIVE_TOKEN
    }
}

// ======================= Acesso remoto =======================
public record AchadoRemoto(string Familia, string Tipo, string Nome, string? Caminho, string? Detalhe = null,
                           int? Pid = null, string? Servico = null, string? Desinstalar = null, bool DesinstalarSilencioso = false);

public record ProgramaInstalado(string Nome, string? Editor, DateTime? Data, string? Local, string? Desinstalar, string? DesinstalarSilencioso);

public static class AcessoRemoto
{
    public static readonly Dictionary<string, string[]> Familias = new()
    {
        ["AnyDesk"] = ["anydesk"], ["TeamViewer"] = ["teamviewer"], ["ScreenConnect"] = ["screenconnect", "connectwise"],
        ["RustDesk"] = ["rustdesk"], ["Atera"] = ["atera"], ["Splashtop"] = ["splashtop"], ["NetSupport"] = ["netsupport", "client32"],
        ["Remote Utilities"] = ["remote utilities", "rutserv", "rfusclient"], ["UltraViewer"] = ["ultraviewer"], ["Supremo"] = ["supremo"],
        ["AeroAdmin"] = ["aeroadmin"], ["Ammyy"] = ["ammyy"], ["LogMeIn / GoTo"] = ["logmein", "gotoassist"],
        ["BeyondTrust"] = ["bomgar", "beyondtrust"], ["DWService"] = ["dwservice", "dwagent"],
        ["VNC"] = ["tightvnc", "ultravnc", "realvnc", "winvnc", "tvnserver", "uvnc"], ["Level"] = ["level.io"],
        ["Zoho Assist"] = ["zoho assist", "zohoassist"], ["Action1"] = ["action1"], ["SimpleHelp"] = ["simplehelp"],
        ["MeshCentral"] = ["mesh agent", "meshagent"], ["FleetDeck"] = ["fleetdeck"], ["RemotePC"] = ["remotepc"],
        ["HopToDesk"] = ["hoptodesk"], ["Parsec"] = ["parsec"], ["Hamachi"] = ["hamachi"],
    };
    /// <summary>Costumam ser ferramentas da TI (gerenciamento remoto).</summary>
    public static readonly HashSet<string> FamiliasTi = ["TeamViewer", "ScreenConnect", "Atera", "NetSupport", "BeyondTrust", "LogMeIn / GoTo", "Level", "Action1", "MeshCentral", "Splashtop", "Zoho Assist"];

    // O nome só conta se não vier grudado em outra palavra ("Caterpillar" não é "atera").
    static readonly (string familia, Regex re)[] Regexes = Familias
        .Select(f => (f.Key, new Regex(@"(?<![a-z0-9])(" + string.Join("|", f.Value.Select(Regex.Escape)) + ")", RegexOptions.IgnoreCase | RegexOptions.Compiled)))
        .ToArray();

    public static string? Familia(string? texto)
    {
        if (string.IsNullOrEmpty(texto)) return null;
        foreach (var (f, re) in Regexes) if (re.IsMatch(texto)) return f;
        return null;
    }

    public static List<ProgramaInstalado> ProgramasInstalados()
    {
        var r = new List<ProgramaInstalado>();
        void Ler(RegistryKey raiz, string sub)
        {
            try
            {
                using var k = raiz.OpenSubKey(sub);
                if (k is null) return;
                foreach (var n in k.GetSubKeyNames())
                {
                    using var p = k.OpenSubKey(n);
                    if (p?.GetValue("DisplayName") is not string nome) continue;
                    DateTime? data = null;
                    if (p.GetValue("InstallDate") is string d && DateTime.TryParseExact(d, "yyyyMMdd", null, System.Globalization.DateTimeStyles.None, out var dt)) data = dt;
                    r.Add(new(nome, p.GetValue("Publisher") as string, data, (p.GetValue("InstallLocation") as string)?.Trim('"'),
                              p.GetValue("UninstallString") as string, p.GetValue("QuietUninstallString") as string));
                }
            }
            catch { }
        }
        Ler(Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Uninstall");
        Ler(Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall");
        foreach (var sid in Inicializacao.SidsUsuarios()) Ler(Registry.Users, sid + @"\Software\Microsoft\Windows\CurrentVersion\Uninstall");
        return r.GroupBy(p => p.Nome).Select(g => g.First()).OrderBy(p => p.Nome).ToList();
    }

    public static List<AchadoRemoto> Detectar()
    {
        var r = new List<AchadoRemoto>();
        foreach (var p in Process.GetProcesses())
        {
            string? caminho = Nativo.CaminhoProcesso(p);
            string? desc = null;
            try { desc = p.MainModule?.FileVersionInfo.FileDescription; } catch { }
            var f = Familia($"{p.ProcessName} {caminho} {desc}");
            if (f is not null) r.Add(new(f, "Processo", p.ProcessName, caminho, Pid: p.Id));
        }
        try
        {
            using var s = new ManagementObjectSearcher("SELECT Name, DisplayName, PathName, State, StartMode FROM Win32_Service");
            foreach (ManagementObject o in s.Get())
            {
                var f = Familia($"{o["Name"]} {o["DisplayName"]} {o["PathName"]}");
                if (f is not null) r.Add(new(f, "Serviço", (string)o["Name"], o["PathName"] as string, $"estado: {o["State"]}, inicia: {o["StartMode"]}", Servico: (string)o["Name"]));
            }
        }
        catch { }
        foreach (var p in ProgramasInstalados())
        {
            var f = Familia($"{p.Nome} {p.Editor}");
            if (f is not null)
                r.Add(new(f, "Instalado", p.Nome, p.Local, p.Data is { } d ? $"instalado em {d:dd/MM/yyyy}" : "data desconhecida",
                          Desinstalar: p.DesinstalarSilencioso ?? p.Desinstalar, DesinstalarSilencioso: p.DesinstalarSilencioso is not null));
        }
        return r;
    }

    /// <summary>Conexões abertas pelos programas de acesso remoto.</summary>
    public static List<(string processo, string remoto)> Conexoes(IEnumerable<int> pids)
    {
        var set = pids.ToHashSet();
        return Nativo.ConexoesTcp()
            .Where(c => c.Estado == 5 && set.Contains(c.Pid) && !System.Net.IPAddress.IsLoopback(c.Remoto))
            .Select(c => (Nativo.NomeProcesso(c.Pid), $"{c.Remoto}:{c.PortaRemota}"))
            .Distinct().ToList();
    }

    /// <summary>Histórico do AnyDesk: quem já entrou neste PC (linhas "Incoming").</summary>
    public static List<(string arquivo, List<string> linhas, List<string> ids)> HistoricoAnyDesk()
    {
        var arquivos = new List<string> { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"AnyDesk\connection_trace.txt") };
        arquivos.AddRange(Inicializacao.PerfisUsuarios().Select(u => Path.Combine(u, @"AppData\Roaming\AnyDesk\connection_trace.txt")));
        var r = new List<(string, List<string>, List<string>)>();
        foreach (var a in arquivos.Where(File.Exists))
        {
            try
            {
                var bytes = File.ReadAllBytes(a);
                bool utf16 = bytes.Take(200).Count(b => b == 0) > 20;
                var texto = (utf16 ? System.Text.Encoding.Unicode : System.Text.Encoding.UTF8).GetString(bytes).Replace("\0", "");
                var linhas = texto.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
                var ids = linhas.Where(l => l.Contains("Incoming"))
                                .Select(l => Regex.Match(l, @"\b\d{9,10}\b").Value).Where(v => v.Length > 0).Distinct().ToList();
                r.Add((a, linhas.TakeLast(40).ToList(), ids));
            }
            catch { }
        }
        return r;
    }
}

// ======================= Blindagem do Microsoft Defender =======================
public static class Blindagem
{
    public static readonly (string id, string descricao, int modo)[] RegrasAsr =
    [
        ("01443614-cd74-433a-b99e-2ecdc07bfc25", "bloquear executável desconhecido/novo (pouco usado no mundo)", 6),
        ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "bloquear scripts disfarçados (ofuscados)", 1),
        ("d3e037e1-3eb8-44c8-a917-57927947596d", "bloquear JavaScript/VBScript que baixa e roda programas", 1),
        ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "bloquear executável vindo de e-mail/webmail", 1),
        ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "bloquear Office criando processos", 6),
        ("3b576869-a4ec-4529-8536-b80a7769e899", "bloquear Office criando executáveis", 6),
        ("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "bloquear programa sem assinatura vindo de pendrive", 6),
        ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "bloquear roubo de senhas do Windows (LSASS)", 1),
        ("c1db55ab-c21a-4637-bb3f-a12568109d35", "proteção avançada contra ransomware", 1),
        ("e6db77e5-3df2-4cf1-b95a-636979351e5b", "bloquear persistência via WMI", 1),
    ];
    // modo 6 = só avisa (a pessoa pode liberar); 1 = bloqueia

    const string ChaveSmartScreen = @"SOFTWARE\Policies\Microsoft\Windows\System";

    /// <summary>Aplica a blindagem e devolve o item de quarentena que permite desfazer.</summary>
    public static ItemQuarentena Aplicar(bool defenderAtivo, Action<string> log)
    {
        // 1) guarda como estava
        var antes = Nativo.PowerShell(@"
$p = Get-MpPreference
[pscustomobject]@{ Ids=@($p.AttackSurfaceReductionRules_Ids); Acoes=@($p.AttackSurfaceReductionRules_Actions);
  Rede=$p.EnableNetworkProtection; Nuvem=$p.CloudBlockLevel; Tempo=$p.CloudExtendedTimeout } | ConvertTo-Json -Compress");
        using var ss = Registry.LocalMachine.OpenSubKey(ChaveSmartScreen);
        var estado = new Dictionary<string, object?>
        {
            ["defender"] = antes.Texto.Trim(),
            ["EnableSmartScreen"] = ss?.GetValue("EnableSmartScreen"),
            ["ShellSmartScreenLevel"] = ss?.GetValue("ShellSmartScreenLevel"),
            ["DefenderAlterado"] = defenderAtivo,
        };
        var arq = Path.Combine(Caminhos.Registro, $"antes-blindagem_{DateTime.Now:yyyyMMdd-HHmmss}.json");
        File.WriteAllText(arq, JsonSerializer.Serialize(estado, Json.Opcoes));
        var item = Quarentena.Registrar(new ItemQuarentena { Tipo = TipoItem.Blindagem, Original = "Proteções do Windows", Armazenado = arq, Motivo = "blindagem feita pela limpeza" });

        // 2) Defender (só se for ele o antivírus ativo)
        if (defenderAtivo)
        {
            var r = Nativo.PowerShell(@"
$ErrorActionPreference='Stop'
Set-MpPreference -DisableRealtimeMonitoring $false -PUAProtection Enabled -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -CloudBlockLevel High -CloudExtendedTimeout 50 -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -EnableNetworkProtection Enabled
'ok'");
            log(r.Texto.Contains("ok") ? "[feito] proteção em tempo real, nuvem no máximo, bloqueio de programas indesejados e proteção de rede"
                                       : "[x] não consegui ajustar o Defender: " + r.Erro.Trim());
            foreach (var (id, desc, modo) in RegrasAsr)
            {
                var a = Nativo.PowerShell("$ErrorActionPreference='Stop'; Add-MpPreference -AttackSurfaceReductionRules_Ids $env:SENT_ID -AttackSurfaceReductionRules_Actions ([int]$env:SENT_MODO); 'ok'",
                                          new Dictionary<string, string> { ["id"] = id, ["modo"] = modo.ToString() });
                log(a.Texto.Contains("ok") ? $"[feito] regra: {desc}{(modo == 6 ? " (modo avisar)" : "")}" : $"[x] regra {desc}: {a.Erro.Trim()}");
            }
        }
        else log("O Microsoft Defender não é o antivírus ativo: a blindagem dele não se aplica.");

        // 3) SmartScreen avisando antes de abrir programa sem reputação (a pessoa ainda pode liberar)
        using (var k = Registry.LocalMachine.CreateSubKey(ChaveSmartScreen, true))
        {
            k.SetValue("EnableSmartScreen", 1, RegistryValueKind.DWord);
            k.SetValue("ShellSmartScreenLevel", "Warn", RegistryValueKind.String);
        }
        log("[feito] SmartScreen avisando antes de abrir programas sem reputação");
        return item;
    }

    public static void Desfazer(string arquivoAntes)
    {
        var e = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(File.ReadAllText(arquivoAntes))!;
        if (e.TryGetValue("DefenderAlterado", out var alt) && alt.ValueKind == JsonValueKind.True &&
            e.TryGetValue("defender", out var d) && d.GetString() is { Length: > 0 } json)
        {
            var r = Nativo.PowerShell(@"
$a = $env:SENT_ANTES | ConvertFrom-Json
$agora = @((Get-MpPreference).AttackSurfaceReductionRules_Ids | Where-Object { $_ })
$antes = @($a.Ids | Where-Object { $_ })
$novas = @($agora | Where-Object { $antes -notcontains $_ })
if ($novas) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $novas }
for ($i = 0; $i -lt $antes.Count; $i++) { Add-MpPreference -AttackSurfaceReductionRules_Ids $antes[$i] -AttackSurfaceReductionRules_Actions @($a.Acoes)[$i] }
if ($null -ne $a.Rede) { Set-MpPreference -EnableNetworkProtection ([int]$a.Rede) }
if ($null -ne $a.Nuvem) { Set-MpPreference -CloudBlockLevel ([int]$a.Nuvem) }
if ($null -ne $a.Tempo) { Set-MpPreference -CloudExtendedTimeout ([int]$a.Tempo) }
'ok'", new Dictionary<string, string> { ["antes"] = json });
            if (!r.Texto.Contains("ok")) throw new InvalidOperationException("não consegui desfazer no Defender: " + r.Erro.Trim());
        }
        using var k = Registry.LocalMachine.CreateSubKey(ChaveSmartScreen, true);
        foreach (var nome in new[] { "EnableSmartScreen", "ShellSmartScreenLevel" })
        {
            if (!e.TryGetValue(nome, out var v) || v.ValueKind == JsonValueKind.Null) k.DeleteValue(nome, false);
            else if (v.ValueKind == JsonValueKind.Number) k.SetValue(nome, v.GetInt32(), RegistryValueKind.DWord);
            else k.SetValue(nome, v.GetString()!, RegistryValueKind.String);
        }
    }
}
