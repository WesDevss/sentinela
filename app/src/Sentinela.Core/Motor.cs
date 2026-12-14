using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sentinela.Core;

public record Sinal(int Pontos, string Motivo);

public class Analise
{
    public required string Caminho { get; init; }
    public string? Sha256 { get; set; }
    public List<Sinal> Sinais { get; } = [];
    public string? Erro { get; set; }
    public int Pontuacao => Math.Min(100, Sinais.Sum(s => s.Pontos));
    public List<string> Motivos => Sinais.OrderByDescending(s => s.Pontos).Select(s => s.Motivo).ToList();
    public string Veredito(Config c) =>
        Pontuacao >= c.PontuacaoMalicioso ? "malicioso" : Pontuacao >= c.PontuacaoSuspeito ? "suspeito" : "limpo";
}

/// <summary>Regra de conteúdo (equivalente simples a uma regra YARA).</summary>
public record Regra(string Nome, string Descricao, int Pontos, long TamanhoMax,
                    string[] GrupoA, int MinA, string[] GrupoB, int MinB, bool Largo = false)
{
    public bool Bate(string textoMinusculo, string? textoLargoMinusculo)
    {
        int Conta(string[] g) => g.Count(s => textoMinusculo.Contains(s) || (textoLargoMinusculo?.Contains(s) ?? false));
        return Conta(GrupoA) >= MinA && (GrupoB.Length == 0 || Conta(GrupoB) >= MinB);
    }
}

/// <summary>Motor de detecção: hashes + regras + antivírus instalado (AMSI) + heurísticas.</summary>
public class Motor
{
    // O texto de teste vai em partes para o próprio programa não ser detectado.
    public const string MarcadorTeste = "SENTINELA-ARQUIVO-" + "DE-TESTE-INOFENSIVO-7f3a9c";
    /// <summary>Aparece só dentro do próprio Sentinela, para ele não se autodetectar.</summary>
    const string MarcadorProprio = "sentinela-regras-proprias-9b1c";

    static readonly Regra[] Regras =
    [
        new("Teste_Inofensivo", "arquivo de teste do Sentinela (inofensivo)", 100, 1_000_000,
            [MarcadorTeste.ToLowerInvariant()], 1, [], 0),
        new("Nota_Resgate", "texto típico de nota de resgate de ransomware", 70, 200_000,
            ["your files have been encrypted", "seus arquivos foram criptografados"], 1,
            ["bitcoin", "decrypt", ".onion", "tor browser"], 2),
        new("Desliga_Defesas", "script que tenta desligar o antivírus ou apagar backups do Windows", 70, 5_000_000,
            ["disablerealtimemonitoring", "add-mppreference -exclusionpath", "vssadmin delete shadows",
             "wmic shadowcopy delete", "bcdedit /set {default} recoveryenabled no"], 2, [], 0),
        new("Ladrao_Navegador", "acessa senhas e cookies de navegadores e envia para fora", 50, 20_000_000,
            [@"\google\chrome\user data\default\login data", @"\microsoft\edge\user data\default\login data",
             @"\mozilla\firefox\profiles", "local state"], 2,
            ["api.telegram.org/bot", "discord.com/api/webhooks"], 1, Largo: true),
    ];

    readonly Config _cfg;
    HashSet<string> _hashes = new(StringComparer.OrdinalIgnoreCase);
    public Motor(Config cfg) { _cfg = cfg; Recarregar(); }

    public void Recarregar()
    {
        var h = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var arq in Directory.EnumerateFiles(Caminhos.Hashes, "*.txt"))
            foreach (var linha in File.ReadLines(arq))
            {
                var t = linha.Trim();
                if (t.Length >= 64 && !t.StartsWith('#')) h.Add(t[..64]);
            }
        _hashes = h;
    }

    public int TotalHashes => _hashes.Count;
    public int TotalRegras => Regras.Length;
    public static bool AmsiDisponivel => Nativo.AmsiMalicioso("teste"u8.ToArray(), "sentinela-teste") is not null;

    public bool DeveIgnorar(string caminho)
    {
        try
        {
            if (_cfg.ExtensoesIgnoradas.Contains(Path.GetExtension(caminho), StringComparer.OrdinalIgnoreCase)) return true;
            if (caminho.StartsWith(Caminhos.Dados, StringComparison.OrdinalIgnoreCase)) return true; // quarentena e histórico
            var fi = new FileInfo(caminho);
            return !fi.Exists || fi.Length == 0 || fi.Length > _cfg.TamanhoMaxMb * 1024L * 1024L;
        }
        catch { return true; }
    }

    public Analise Analisar(string caminho)
    {
        var a = new Analise { Caminho = caminho };
        byte[] dados;
        try
        {
            using var fs = new FileStream(caminho, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            a.Sha256 = Convert.ToHexStringLower(SHA256.HashData(fs));
            fs.Position = 0;
            int ler = (int)Math.Min(fs.Length, 20L * 1024 * 1024);
            dados = new byte[ler];
            fs.ReadExactly(dados, 0, ler);
        }
        catch (Exception ex) { a.Erro = "não foi possível ler: " + ex.Message; return a; }

        if (_hashes.Contains(a.Sha256!)) a.Sinais.Add(new(100, "hash de malware conhecido (MalwareBazaar)"));

        // Regras de conteúdo
        var texto = Encoding.Latin1.GetString(dados, 0, Math.Min(dados.Length, 5_000_000)).ToLowerInvariant();
        string? largo = null;
        // Texto UTF-16 pode começar em posição par ou ímpar do arquivo: decodifica nas duas.
        string Largo() => largo ??= string.Concat(
            Encoding.Unicode.GetString(dados, 0, Math.Min(dados.Length, 5_000_000) & ~1), "\n",
            dados.Length > 1 ? Encoding.Unicode.GetString(dados, 1, (Math.Min(dados.Length, 5_000_001) - 1) & ~1) : "").ToLowerInvariant();
        foreach (var r in Regras)
        {
            if (dados.Length > r.TamanhoMax) continue;
            if (!r.Bate(texto, r.Largo ? Largo() : null)) continue;
            // O próprio programa contém os textos das regras (em UTF-16): não conta.
            if (Largo().Contains(MarcadorProprio) || texto.Contains(MarcadorProprio)) continue;
            a.Sinais.Add(new(r.Pontos, $"regra {r.Nome}: {r.Descricao}"));
        }

        // Antivírus instalado (Kaspersky, Defender...) via AMSI
        if (_cfg.UsarAmsi && Nativo.AmsiMalicioso(dados, caminho) == true)
            a.Sinais.Add(new(100, "o antivírus do Windows (AMSI) classificou como malicioso"));

        a.Sinais.AddRange(Heuristicas.Analisar(caminho, dados, texto));
        return a;
    }
}

public static class Heuristicas
{
    static readonly HashSet<string> Executaveis = new(StringComparer.OrdinalIgnoreCase) { ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".msi", ".msp" };
    static readonly HashSet<string> Scripts = new(StringComparer.OrdinalIgnoreCase) { ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".ps1", ".bat", ".cmd", ".lnk" };
    static readonly HashSet<string> Containers = new(StringComparer.OrdinalIgnoreCase) { ".iso", ".img", ".vhd", ".vhdx" };
    static readonly HashSet<string> Macro = new(StringComparer.OrdinalIgnoreCase) { ".docm", ".xlsm", ".pptm", ".xlam", ".dotm" };
    static readonly HashSet<string> PeLegitimoSemExe = new(StringComparer.OrdinalIgnoreCase) { ".bin", ".dat", ".tmp", ".mui", ".ocx", ".drv", ".efi", ".node", ".pyd", ".winmd", ".ax", ".tlb" };
    static readonly string[] PastasRisco = ["downloads", @"\temp\", @"appdata\local\temp", @"\startup"];
    static readonly Regex DuplaExtensao = new(@"\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp3|mp4|zip|rar|csv)\s*\.(exe|scr|com|pif|bat|cmd|js|vbs|hta|lnk)$", RegexOptions.IgnoreCase);

    static readonly (Regex re, int pts, string motivo)[] PadroesScript =
    [
        (new(@"-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{40,}"), 30, "PowerShell com comando codificado"),
        (new(@"frombase64string"), 10, "decodifica Base64"),
        (new(@"\b(iex|invoke-expression)\b"), 15, "executa texto como código (IEX)"),
        (new(@"downloadstring|downloadfile|invoke-webrequest|net\.webclient|bitsadmin"), 15, "baixa conteúdo da internet"),
        (new(@"wscript\.shell|shell\.application"), 10, "usa WScript.Shell"),
        (new(@"-w(indowstyle)?\s+hidden"), 15, "janela oculta"),
        (new(@"set-mppreference|disablerealtimemonitoring|add-mppreference\s+-exclusionpath"), 40, "tenta desligar ou excluir o antivírus"),
        (new(@"vssadmin\s+delete\s+shadows|wbadmin\s+delete|bcdedit.+recoveryenabled\s+no"), 50, "apaga cópias de sombra (padrão de ransomware)"),
        (new(@"schtasks\s+/create|currentversion\\run"), 15, "cria persistência na inicialização"),
    ];

    static readonly string[] ImportsInjecao = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext"];
    static readonly string[] ImportsTeclado = ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState"];

    public static double Entropia(ReadOnlySpan<byte> d)
    {
        if (d.IsEmpty) return 0;
        Span<int> cont = stackalloc int[256];
        foreach (var b in d) cont[b]++;
        double h = 0;
        foreach (var c in cont) if (c > 0) { double p = (double)c / d.Length; h -= p * Math.Log2(p); }
        return h;
    }

    public static List<Sinal> Analisar(string caminho, byte[] dados, string textoMinusculo)
    {
        var s = new List<Sinal>();
        var nome = Path.GetFileName(caminho);
        var ext = Path.GetExtension(caminho);
        var low = caminho.ToLowerInvariant();
        bool ehPe = dados.Length > 2 && dados[0] == 'M' && dados[1] == 'Z';
        bool emRisco = PastasRisco.Any(low.Contains);

        if (nome.Contains('‮')) s.Add(new(60, "nome com caractere de inversão (RTLO) que disfarça a extensão"));
        if (DuplaExtensao.IsMatch(nome)) s.Add(new(50, "extensão dupla (ex.: fatura.pdf.exe)"));
        if (ehPe && !Executaveis.Contains(ext) && !PeLegitimoSemExe.Contains(ext))
            s.Add(new(40, $"é um executável disfarçado de '{(ext == "" ? "sem extensão" : ext)}'"));

        if (emRisco)
        {
            if (Executaveis.Contains(ext) || ehPe) s.Add(new(10, "executável em pasta de risco"));
            else if (Scripts.Contains(ext)) s.Add(new(15, "script em pasta de risco"));
            else if (Containers.Contains(ext)) s.Add(new(10, "imagem de disco baixada (técnica comum para driblar avisos)"));
            if (low.Contains(@"\startup")) s.Add(new(20, "arquivo na pasta de inicialização do Windows"));
        }
        if (Macro.Contains(ext)) s.Add(new(10, "documento Office com macros"));

        if (Scripts.Contains(ext) || ext is ".txt" or ".xml" or ".html" or ".htm" or ".svg")
            foreach (var (re, pts, motivo) in PadroesScript)
                if (re.IsMatch(textoMinusculo)) s.Add(new(pts, "script: " + motivo));

        if (ehPe) s.AddRange(AnalisarPe(dados));
        return s;
    }

    /// <summary>Leitura mínima do cabeçalho PE: seções, entropia, packers e APIs suspeitas.</summary>
    static List<Sinal> AnalisarPe(byte[] d)
    {
        var s = new List<Sinal>();
        try
        {
            int pe = BitConverter.ToInt32(d, 0x3C);
            if (pe <= 0 || pe + 24 > d.Length || d[pe] != 'P' || d[pe + 1] != 'E') return [new(10, "executável com cabeçalho PE inválido ou corrompido")];
            int nSecoes = BitConverter.ToUInt16(d, pe + 6);
            int tamOpcional = BitConverter.ToUInt16(d, pe + 20);
            int sec = pe + 24 + tamOpcional;
            bool altaEntropia = false, gravavelExecutavel = false, packer = false;
            for (int i = 0; i < nSecoes && sec + 40 <= d.Length; i++, sec += 40)
            {
                var nomeSec = Encoding.ASCII.GetString(d, sec, 8).TrimEnd('\0');
                int tamBruto = BitConverter.ToInt32(d, sec + 16);
                int ptrBruto = BitConverter.ToInt32(d, sec + 20);
                uint carac = BitConverter.ToUInt32(d, sec + 36);
                if (nomeSec is "UPX0" or "UPX1" or ".aspack" or ".petite" or "MPRESS1" or ".themida" or ".vmp0") packer = true;
                if ((carac & 0x20000000) != 0 && (carac & 0x80000000) != 0) gravavelExecutavel = true;
                if (tamBruto > 4096 && ptrBruto > 0 && ptrBruto + tamBruto <= d.Length &&
                    Entropia(d.AsSpan(ptrBruto, tamBruto)) > 7.2) altaEntropia = true;
            }
            if (altaEntropia) s.Add(new(15, "seções com entropia alta (provável compactação ou cifra)"));
            if (packer) s.Add(new(15, "compactado com packer conhecido"));
            if (gravavelExecutavel) s.Add(new(15, "seção gravável e executável ao mesmo tempo"));

            var ascii = Encoding.ASCII.GetString(d);
            var inj = ImportsInjecao.Where(ascii.Contains).ToList();
            if (inj.Count >= 2) s.Add(new(25, "usa APIs de injeção em outro processo: " + string.Join(", ", inj)));
            if (ImportsTeclado.Any(ascii.Contains)) s.Add(new(15, "usa APIs de captura de teclado"));
        }
        catch { s.Add(new(10, "executável com cabeçalho PE inválido ou corrompido")); }
        return s;
    }
}
