using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Sentinela.Core;

/// <summary>Chamadas ao Windows: assinatura digital, AMSI, conexões TCP e utilidades.</summary>
public static class Nativo
{
    // ---------------- Assinatura digital (WinVerifyTrust) ----------------
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WINTRUST_FILE_INFO
    {
        public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_DATA
    {
        public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData;
        public uint dwUIChoice; public uint fdwRevocationChecks; public uint dwUnionChoice; public IntPtr pFile;
        public uint dwStateAction; public IntPtr hWVTStateData; public IntPtr pwszURLReference;
        public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
    }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
    static Guid AcaoVerificar = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    /// <summary>true se o arquivo tem assinatura digital válida (embutida).</summary>
    public static bool AssinaturaValida(string caminho)
    {
        var info = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = caminho };
        var pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(info, pInfo, false);
            var d = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2,            // WTD_UI_NONE
                fdwRevocationChecks = 0,   // WTD_REVOKE_NONE
                dwUnionChoice = 1,         // WTD_CHOICE_FILE
                pFile = pInfo,
                dwStateAction = 1,         // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x80,        // WTD_CACHE_ONLY_URL_RETRIEVAL (sem internet)
            };
            int r = WinVerifyTrust(IntPtr.Zero, ref AcaoVerificar, ref d);
            d.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            WinVerifyTrust(IntPtr.Zero, ref AcaoVerificar, ref d);
            return r == 0;
        }
        catch { return false; }
        finally { Marshal.FreeHGlobal(pInfo); }
    }

    public static string? Assinante(string caminho)
    {
        try
        {
#pragma warning disable SYSLIB0057
            var c = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(caminho);
#pragma warning restore SYSLIB0057
            var cn = c.Subject.Split(',').Select(p => p.Trim()).FirstOrDefault(p => p.StartsWith("CN="));
            return cn?[3..].Trim('"');
        }
        catch { return null; }
    }

    // ---------------- AMSI: pede ao antivírus instalado para analisar ----------------
    [DllImport("amsi.dll", CharSet = CharSet.Unicode)] static extern int AmsiInitialize(string appName, out IntPtr ctx);
    [DllImport("amsi.dll")] static extern void AmsiUninitialize(IntPtr ctx);
    [DllImport("amsi.dll")] static extern int AmsiOpenSession(IntPtr ctx, out IntPtr session);
    [DllImport("amsi.dll")] static extern void AmsiCloseSession(IntPtr ctx, IntPtr session);
    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    static extern int AmsiScanBuffer(IntPtr ctx, byte[] buffer, uint length, string contentName, IntPtr session, out int result);

    static IntPtr _amsi = IntPtr.Zero;
    static readonly object _trava = new();

    /// <summary>
    /// Retorna true se o antivírus instalado considera o conteúdo malicioso,
    /// false se não, null se o AMSI não estiver disponível.
    /// </summary>
    public static bool? AmsiMalicioso(byte[] conteudo, string nome)
    {
        lock (_trava)
        {
            try
            {
                if (_amsi == IntPtr.Zero && AmsiInitialize("Sentinela", out _amsi) != 0) { _amsi = IntPtr.Zero; return null; }
                if (AmsiOpenSession(_amsi, out var s) != 0) return null;
                try
                {
                    if (AmsiScanBuffer(_amsi, conteudo, (uint)conteudo.Length, nome, s, out int res) != 0) return null;
                    return res >= 32768; // AMSI_RESULT_DETECTED
                }
                finally { AmsiCloseSession(_amsi, s); }
            }
            catch (DllNotFoundException) { return null; }
            catch (EntryPointNotFoundException) { return null; }
        }
    }

    // ---------------- Conexões TCP com o processo dono ----------------
    [DllImport("iphlpapi.dll", SetLastError = true)]
    static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    public record ConexaoTcp(IPAddress Local, int PortaLocal, IPAddress Remoto, int PortaRemota, int Estado, int Pid);

    /// <summary>Conexões IPv4 (estado 2 = LISTEN, 5 = ESTABLISHED).</summary>
    public static List<ConexaoTcp> ConexoesTcp()
    {
        var r = new List<ConexaoTcp>();
        int tam = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref tam, false, 2, 5, 0); // AF_INET, TCP_TABLE_OWNER_PID_ALL
        var buf = Marshal.AllocHGlobal(tam);
        try
        {
            if (GetExtendedTcpTable(buf, ref tam, false, 2, 5, 0) != 0) return r;
            int n = Marshal.ReadInt32(buf);
            var p = buf + 4;
            for (int i = 0; i < n; i++, p += 24)
            {
                int estado = Marshal.ReadInt32(p);
                var local = new IPAddress((uint)Marshal.ReadInt32(p + 4));
                int pl = (ushort)IPAddress.NetworkToHostOrder((short)Marshal.ReadInt32(p + 8));
                var remoto = new IPAddress((uint)Marshal.ReadInt32(p + 12));
                int pr = (ushort)IPAddress.NetworkToHostOrder((short)Marshal.ReadInt32(p + 16));
                int pid = Marshal.ReadInt32(p + 20);
                r.Add(new ConexaoTcp(local, pl, remoto, pr, estado, pid));
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return r;
    }

    // ---------------- Utilidades ----------------
    public static bool EhAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public record Saida(int Codigo, string Texto, string Erro);

    /// <summary>Roda um programa sem janela e devolve a saída.</summary>
    public static Saida Rodar(string exe, string args, int timeoutMs = 120_000, IDictionary<string, string>? env = null,
                              string? entrada = null)
    {
        var psi = new ProcessStartInfo(exe, args)
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = entrada is not null,
            StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8,
        };
        if (env is not null) foreach (var (k, v) in env) psi.Environment[k] = v;
        try
        {
            using var p = Process.Start(psi)!;
            if (entrada is not null) { p.StandardInput.Write(entrada); p.StandardInput.Close(); }
            var o = p.StandardOutput.ReadToEndAsync();
            var e = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch { } return new(-1, o.IsCompleted ? o.Result : "", "tempo esgotado"); }
            return new(p.ExitCode, o.Result, e.Result);
        }
        catch (Exception ex) { return new(-1, "", ex.Message); }
    }

    /// <summary>
    /// PowerShell com o script pela entrada padrão e os valores por variável de ambiente
    /// (sem problemas de aspas). Não usa -EncodedCommand, que antivírus tratam como suspeito.
    /// </summary>
    public static Saida PowerShell(string script, IDictionary<string, string>? valores = null, int timeoutMs = 180_000)
    {
        var env = valores?.ToDictionary(kv => "SENT_" + kv.Key.ToUpperInvariant(), kv => kv.Value);
        // Com "-Command -" o PowerShell lê linha a linha: junta tudo num bloco só.
        var bloco = "& {\n[Console]::OutputEncoding=[Text.Encoding]::UTF8\n$ProgressPreference='SilentlyContinue'\n" + script + "\n}\n\n";
        return Rodar("powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -", timeoutMs, env, bloco);
    }

    public static string NomeProcesso(int pid)
    {
        try { return Process.GetProcessById(pid).ProcessName; } catch { return pid.ToString(); }
    }

    public static string? CaminhoProcesso(Process p)
    {
        try { return p.MainModule?.FileName; } catch { return null; }
    }
}
