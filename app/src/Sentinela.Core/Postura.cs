using System.Management;
using Microsoft.Win32;

namespace Sentinela.Core;

public enum Nivel { Ok, Info, Aviso, Alto }

public record Checagem(string Nome, Nivel Nivel, string Detalhe);

public record Antivirus(string Nome, bool Ligado, bool Atualizado, bool EhDefender);

public record InfoDefender(bool Ativo, string Modo, bool TempoReal, int IdadeAssinaturas, int DiasUltimaVarredura, bool Pua);

public record InfoEmpresa(bool Dominio, string? NomeDominio, bool Azure)
{
    public bool Empresa => Dominio || Azure;
    public string Descricao => Dominio ? $"domínio {NomeDominio}" : "Azure AD / Entra ID";
}

public class FotoPostura
{
    public DateTime Data { get; set; } = DateTime.Now;
    public string Maquina { get; set; } = Environment.MachineName;
    public string Sistema { get; set; } = "";
    public int Nota { get; set; }
    public List<Checagem> Checagens { get; set; } = [];
    public List<string> Inicializacao { get; set; } = [];
    public List<string> Tarefas { get; set; } = [];
    public List<string> Administradores { get; set; } = [];
    public List<string> PortasAbertas { get; set; } = [];
    public Dictionary<string, List<string>> Novidades { get; set; } = [];
}

public static class Postura
{
    static IEnumerable<ManagementObject> Wmi(string escopo, string consulta)
    {
        try
        {
            using var s = new ManagementObjectSearcher(new ManagementScope(escopo), new ObjectQuery(consulta));
            return s.Get().Cast<ManagementObject>().ToList();
        }
        catch { return []; }
    }

    public static List<Antivirus> Antivirus() =>
        Wmi(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct").Select(o =>
        {
            int st = Convert.ToInt32(o["productState"]);
            string nome = (string)o["displayName"];
            return new Antivirus(nome, ((st >> 12) & 0xF) == 1, ((st >> 4) & 0xF) == 0,
                                 nome.Contains("Defender", StringComparison.OrdinalIgnoreCase) || nome.Contains("Windows Security", StringComparison.OrdinalIgnoreCase));
        }).ToList();

    public static InfoDefender? Defender()
    {
        var o = Wmi(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpComputerStatus").FirstOrDefault();
        if (o is null) return null;
        string modo = o["AMRunningMode"]?.ToString() ?? "";
        bool habilitado = o["AntivirusEnabled"] is true;
        bool ativo = modo.Length > 0 ? modo.Equals("Normal", StringComparison.OrdinalIgnoreCase) : habilitado;
        var pref = Wmi(@"root\Microsoft\Windows\Defender", "SELECT PUAProtection FROM MSFT_MpPreference").FirstOrDefault();
        // Em modo passivo o Defender informa idades como 4294967295 ("nunca"): limita para caber em int.
        static int Idade(object? v) => (int)Math.Min(Convert.ToInt64(v ?? 0L), 99_999);
        return new InfoDefender(ativo, modo, o["RealTimeProtectionEnabled"] is true,
                                Idade(o["AntivirusSignatureAge"]), Idade(o["QuickScanAge"]),
                                Convert.ToInt64(pref?["PUAProtection"] ?? 0L) == 1);
    }

    public static InfoEmpresa Empresa()
    {
        var cs = Wmi(@"root\cimv2", "SELECT PartOfDomain, Domain FROM Win32_ComputerSystem").FirstOrDefault();
        bool azure = Nativo.Rodar("dsregcmd.exe", "/status", 15_000).Texto
                     .Split('\n').Any(l => l.Contains("AzureAdJoined") && l.Contains("YES"));
        return new(cs?["PartOfDomain"] is true, cs?["Domain"] as string, azure);
    }

    static int? Dword(RegistryKey raiz, string sub, string nome)
    {
        try { using var k = raiz.OpenSubKey(sub); return k?.GetValue(nome) is int v ? v : null; } catch { return null; }
    }

    public static List<Checagem> Checagens(List<Antivirus>? avs = null, InfoDefender? df = null)
    {
        var c = new List<Checagem>();
        avs ??= Antivirus();
        df ??= Defender();

        var ligados = avs.Where(a => a.Ligado).ToList();
        if (ligados.Count == 0) c.Add(new("Antivírus", Nivel.Alto, "nenhum antivírus ligado"));
        else if (ligados.Any(a => !a.Atualizado)) c.Add(new("Antivírus", Nivel.Aviso, "ligado, mas desatualizado: " + string.Join(", ", ligados.Where(a => !a.Atualizado).Select(a => a.Nome))));
        else c.Add(new("Antivírus", Nivel.Ok, "ligado e atualizado: " + string.Join(", ", ligados.Select(a => a.Nome))));

        if (df is { Ativo: true })
        {
            if (!df.TempoReal) c.Add(new("Proteção em tempo real", Nivel.Alto, "desligada no Microsoft Defender"));
            if (df.IdadeAssinaturas > 3) c.Add(new("Base de vírus do Defender", Nivel.Aviso, $"atualizada há {df.IdadeAssinaturas} dias"));
            if (!df.Pua) c.Add(new("Programas indesejados (PUA)", Nivel.Aviso, "bloqueio desligado no Defender"));
        }

        var perfis = Wmi(@"root\StandardCimv2", "SELECT Name, Enabled FROM MSFT_NetFirewallProfile").ToList();
        var desligados = perfis.Where(p => Convert.ToInt32(p["Enabled"]) != 1).Select(p => (string)p["Name"]).ToList();
        if (perfis.Count == 0) c.Add(new("Firewall", Nivel.Aviso, "não consegui ler o estado do firewall"));
        else if (desligados.Count > 0) c.Add(new("Firewall", Nivel.Alto, "desligado nos perfis: " + string.Join(", ", desligados)));
        else c.Add(new("Firewall", Nivel.Ok, "ligado em todos os perfis"));

        int? uac = Dword(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
        c.Add(uac == 0 ? new("Controle de conta (UAC)", Nivel.Alto, "UAC desligado") : new("Controle de conta (UAC)", Nivel.Ok, "ligado"));

        var hotfix = Wmi(@"root\cimv2", "SELECT InstalledOn FROM Win32_QuickFixEngineering")
            .Select(o => DateTime.TryParse(o["InstalledOn"]?.ToString(), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var d) ? d : (DateTime?)null)
            .Where(d => d is not null).Max();
        if (hotfix is null) c.Add(new("Atualizações do Windows", Nivel.Aviso, "não consegui ler a data da última atualização"));
        else
        {
            int dias = (int)(DateTime.Now - hotfix.Value).TotalDays;
            c.Add(new("Atualizações do Windows", dias > 45 ? Nivel.Alto : dias > 30 ? Nivel.Aviso : Nivel.Ok,
                      dias > 30 ? $"última atualização há {dias} dias ({hotfix:dd/MM/yyyy})" : $"última atualização em {hotfix:dd/MM/yyyy}"));
        }

        int? rdp = Dword(Registry.LocalMachine, @"System\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
        c.Add(rdp == 0 ? new("Área de trabalho remota", Nivel.Aviso, "RDP liberado; deixe ligado só se for usado")
                       : new("Área de trabalho remota", Nivel.Ok, "RDP desligado"));

        if (Dword(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1") == 1)
            c.Add(new("SMBv1", Nivel.Alto, "protocolo SMBv1 ligado (usado pelo WannaCry)"));
        return c;
    }

    public static int Nota(IEnumerable<Checagem> c) =>
        Math.Max(0, 100 - c.Sum(x => x.Nivel switch { Nivel.Alto => 20, Nivel.Aviso => 8, _ => 0 }));

    static List<string> Administradores()
    {
        var r = Nativo.PowerShell("Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.Name }", timeoutMs: 60_000);
        return r.Texto.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).OrderBy(x => x).ToList();
    }

    static List<string> Portas() => Nativo.ConexoesTcp()
        .Where(c => c.Estado == 2 && !System.Net.IPAddress.IsLoopback(c.Local))
        .Select(c => $"{c.PortaLocal}/tcp {Nativo.NomeProcesso(c.Pid)}").Distinct().OrderBy(x => x).ToList();

    static readonly Dictionary<string, (string titulo, Severidade sev)> Acompanhados = new()
    {
        ["Inicializacao"] = ("Novo programa na inicialização", Severidade.Alto),
        ["Tarefas"] = ("Nova tarefa agendada", Severidade.Alto),
        ["Administradores"] = ("Novo administrador local", Severidade.Critico),
        ["PortasAbertas"] = ("Nova porta aberta para a rede", Severidade.Aviso),
    };

    /// <summary>Coleta tudo, compara com a foto anterior e registra o que mudou.</summary>
    public static FotoPostura Coletar()
    {
        var f = new FotoPostura();
        try
        {
            var so = Wmi(@"root\cimv2", "SELECT Caption, Version FROM Win32_OperatingSystem").FirstOrDefault();
            f.Sistema = $"{so?["Caption"]} {so?["Version"]}".Trim();
        }
        catch { }
        f.Checagens = Checagens();
        f.Nota = Nota(f.Checagens);
        f.Inicializacao = Inicializacao.ListarRegistro().Select(e => $"{e.Nome} | {e.Valor}").Distinct().OrderBy(x => x).ToList();
        f.Tarefas = Tarefas.Listar().Where(t => t.Ativa).Select(t => $"{t.Caminho} | {t.Acao}").OrderBy(x => x).ToList();
        f.Administradores = Administradores();
        f.PortasAbertas = Portas();

        var anterior = Estado.Ler<FotoPostura>("foto");
        if (anterior is null)
            Historico.Registrar("postura", Severidade.Info, "Primeira foto do sistema registrada");
        else
        {
            foreach (var (chave, (titulo, sev)) in Acompanhados)
            {
                var antes = (List<string>)typeof(FotoPostura).GetProperty(chave)!.GetValue(anterior)!;
                var agora = (List<string>)typeof(FotoPostura).GetProperty(chave)!.GetValue(f)!;
                var novos = agora.Except(antes).ToList();
                foreach (var n in novos) Historico.Registrar("mudanca", sev, $"{titulo}: {n.Split(" | ")[0]}", n);
                foreach (var n in antes.Except(agora)) Historico.Registrar("mudanca", Severidade.Info, $"Removido: {n.Split(" | ")[0]}", n);
                if (novos.Count > 0) f.Novidades[chave] = novos;
            }
            var antesChec = anterior.Checagens.ToDictionary(x => x.Nome, x => x.Nivel);
            foreach (var x in f.Checagens)
                if (antesChec.TryGetValue(x.Nome, out var n) && n != x.Nivel)
                    Historico.Registrar("postura", x.Nivel == Nivel.Alto ? Severidade.Alto : x.Nivel == Nivel.Ok ? Severidade.Info : Severidade.Aviso,
                                        $"{x.Nome}: {n} → {x.Nivel}", x.Detalhe);
        }
        Estado.Gravar("foto", f);
        return f;
    }
}
