using System.ComponentModel;
using System.Diagnostics;

namespace Sentinela.Core;

/// <summary>Pedido para o ajudante com permissão de administrador.</summary>
public class PedidoElevado
{
    public string Acao { get; set; } = "";              // limpar | restaurar | excluir
    public PlanoLimpeza? Plano { get; set; }
    public List<string> Ids { get; set; } = [];
}

public class RespostaElevado
{
    public bool Concluido { get; set; }
    public List<string> Log { get; set; } = [];
}

/// <summary>
/// O app roda como usuário comum. O que precisa de administrador vai para uma segunda
/// cópia do Sentinela.exe aberta com "Executar como administrador" (aparece o aviso do UAC).
/// </summary>
public static class Elevado
{
    /// <summary>No app: abre o ajudante elevado e espera. Retorna null se o UAC foi negado.</summary>
    public static async Task<RespostaElevado?> Executar(PedidoElevado pedido)
    {
        var dir = Path.Combine(Caminhos.Dados, "pedidos");
        Directory.CreateDirectory(dir);
        var arq = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".json");
        Json.Gravar(arq, pedido);
        // O hash vai junto: se outro programa trocar o arquivo antes do aceite do UAC, o ajudante recusa.
        var hash = Hash(arq);
        var exe = Environment.ProcessPath!;
        var psi = new ProcessStartInfo(exe, $"--elevado \"{arq}\" --hash {hash} --dados \"{Caminhos.Dados}\"") { UseShellExecute = true, Verb = "runas" };
        try
        {
            using var p = Process.Start(psi)!;
            await p.WaitForExitAsync();
        }
        catch (Win32Exception) { File.Delete(arq); return null; } // UAC negado
        var resp = Json.Ler<RespostaElevado>(arq + ".resposta");
        try { File.Delete(arq); File.Delete(arq + ".resposta"); } catch { }
        return resp ?? new RespostaElevado { Log = ["O ajudante terminou sem responder."] };
    }

    /// <summary>Executa sem elevar (quando o app já é administrador).</summary>
    public static RespostaElevado ExecutarAqui(PedidoElevado pedido)
    {
        var resp = new RespostaElevado();
        void Log(string l) => resp.Log.Add(l);
        try
        {
            switch (pedido.Acao)
            {
                case "limpar":
                    Limpeza.Executar(pedido.Plano!, Log);
                    break;
                case "restaurar":
                case "excluir":
                    var itens = Quarentena.Listar().Where(i => pedido.Ids.Contains(i.Id)).ToList();
                    foreach (var it in itens)
                    {
                        try
                        {
                            if (pedido.Acao == "restaurar") { Quarentena.Restaurar(it); Log("[feito] restaurado: " + it.Descricao); }
                            else { Quarentena.Excluir(it); Log("[feito] excluído: " + it.Descricao); }
                        }
                        catch (Exception ex) { Log($"[x] {it.Descricao}: {ex.Message}"); }
                    }
                    break;
            }
            resp.Concluido = true;
        }
        catch (Exception ex) { Log("[x] erro: " + ex.Message); }
        return resp;
    }

    /// <summary>No ajudante (processo elevado): lê o pedido, executa e grava a resposta.</summary>
    static string Hash(string arquivo) => Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(arquivo)));

    public static int Atender(string arquivoPedido, string? hashEsperado)
    {
        if (hashEsperado is null || !File.Exists(arquivoPedido) || Hash(arquivoPedido) != hashEsperado)
        {
            Json.Gravar(arquivoPedido + ".resposta", new RespostaElevado { Log = ["[x] pedido alterado ou ausente: recusado por segurança"] });
            return 1;
        }
        var pedido = Json.Ler<PedidoElevado>(arquivoPedido);
        var resp = pedido is null ? new RespostaElevado { Log = ["pedido ilegível"] } : ExecutarAqui(pedido);
        Json.Gravar(arquivoPedido + ".resposta", resp);
        return resp.Concluido ? 0 : 1;
    }
}
