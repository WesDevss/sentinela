namespace Sentinela.Core;

public enum TipoItem { Arquivo, Pasta, Inicializacao, Tarefa, Blindagem }
public enum EstadoItem { Ativo, Restaurado, Excluido }

public class ItemQuarentena
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public DateTime Data { get; set; } = DateTime.Now;
    public TipoItem Tipo { get; set; }
    /// <summary>Caminho original, ou chave do registro, ou caminho da tarefa.</summary>
    public string Original { get; set; } = "";
    /// <summary>Onde ficou guardado (arquivo .sqt, pasta, XML da tarefa, JSON da blindagem).</summary>
    public string Armazenado { get; set; } = "";
    public string Motivo { get; set; } = "";
    public string? Sha256 { get; set; }
    /// <summary>Inicialização: nome do valor. </summary>
    public string? Nome { get; set; }
    /// <summary>Inicialização: comando que estava no valor.</summary>
    public string? Valor { get; set; }
    public EstadoItem Estado { get; set; } = EstadoItem.Ativo;

    public string Descricao => Tipo switch
    {
        TipoItem.Inicializacao => $"{Nome} → {Valor}",
        TipoItem.Tarefa => $"Tarefa agendada {Original}",
        TipoItem.Blindagem => "Configurações de proteção alteradas pela limpeza",
        _ => Original,
    };

    /// <summary>Restaurar exige administrador? (fora da pasta do usuário, registro da máquina, tarefas...)</summary>
    public bool PrecisaAdmin
    {
        get
        {
            var perfil = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return Tipo switch
            {
                TipoItem.Tarefa or TipoItem.Blindagem => true,
                TipoItem.Inicializacao => !Original.StartsWith("HKEY_CURRENT_USER", StringComparison.OrdinalIgnoreCase),
                _ => !Original.StartsWith(perfil + "\\", StringComparison.OrdinalIgnoreCase) ||
                     !Armazenado.StartsWith(Caminhos.Dados, StringComparison.OrdinalIgnoreCase),
            };
        }
    }
}

/// <summary>Quarentena: nada é apagado de vez sem pedido explícito.</summary>
public static class Quarentena
{
    static readonly byte[] Chave = [0x5A, 0xC3, 0x91, 0x17, 0xE4, 0x2B, 0x7D, 0x88];
    public static readonly HashSet<string> ExtBloquear = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".scr", ".msi", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".com", ".pif", ".lnk", ".sys" };

    static string Indice => Path.Combine(Caminhos.Quarentena, "indice.json");

    public static List<ItemQuarentena> Listar() =>
        Trava.Com("quarentena", () => Json.Ler<List<ItemQuarentena>>(Indice) ?? []);

    static void Alterar(Action<List<ItemQuarentena>> mudar) => Trava.Com("quarentena", () =>
    {
        var l = Json.Ler<List<ItemQuarentena>>(Indice) ?? [];
        mudar(l);
        Json.Gravar(Indice, l);
    });

    /// <summary>Registra NA HORA: se o processo cair no meio, o item continua restaurável.</summary>
    public static ItemQuarentena Registrar(ItemQuarentena item) { Alterar(l => l.Add(item)); return item; }

    static void Atualizar(ItemQuarentena item) => Alterar(l =>
    {
        int i = l.FindIndex(x => x.Id == item.Id);
        if (i >= 0) l[i] = item;
    });

    static void Xor(string origem, string destino)
    {
        using var i = File.OpenRead(origem);
        using var o = File.Create(destino);
        var buf = new byte[1 << 16];
        long pos = 0;
        int n;
        while ((n = i.Read(buf, 0, buf.Length)) > 0)
        {
            for (int k = 0; k < n; k++) buf[k] ^= Chave[(pos + k) % Chave.Length];
            o.Write(buf, 0, n);
            pos += n;
        }
    }

    /// <summary>Isola um arquivo: guarda codificado (não executa) e apaga o original.</summary>
    public static ItemQuarentena IsolarArquivo(string caminho, string motivo, string? sha256 = null)
    {
        var item = new ItemQuarentena { Tipo = TipoItem.Arquivo, Original = Path.GetFullPath(caminho), Motivo = motivo, Sha256 = sha256 };
        item.Armazenado = Path.Combine(Caminhos.Quarentena, item.Id + ".sqt");
        Xor(caminho, item.Armazenado);
        try
        {
            File.SetAttributes(caminho, FileAttributes.Normal);
            File.Delete(caminho);
        }
        catch
        {
            File.Delete(item.Armazenado);
            throw;
        }
        return Registrar(item);
    }

    /// <summary>Isola uma pasta inteira (ex.: sobra de programa de acesso remoto).</summary>
    public static ItemQuarentena IsolarPasta(string caminho, string motivo)
    {
        var item = new ItemQuarentena { Tipo = TipoItem.Pasta, Original = Path.GetFullPath(caminho).TrimEnd('\\'), Motivo = motivo };
        item.Armazenado = Path.Combine(Caminhos.Quarentena, item.Id);
        MoverPasta(item.Original, item.Armazenado);
        // nada dentro dela consegue rodar
        foreach (var f in Directory.EnumerateFiles(item.Armazenado, "*", SearchOption.AllDirectories))
            if (ExtBloquear.Contains(Path.GetExtension(f)))
                try { File.Move(f, f + ".bloqueado"); } catch { }
        return Registrar(item);
    }

    static void MoverPasta(string origem, string destino)
    {
        if (Path.GetPathRoot(origem)!.Equals(Path.GetPathRoot(destino), StringComparison.OrdinalIgnoreCase))
        {
            Directory.Move(origem, destino);
            return;
        }
        CopiarPasta(origem, destino); // outro disco: copia e apaga
        Directory.Delete(origem, true);
    }

    static void CopiarPasta(string origem, string destino)
    {
        Directory.CreateDirectory(destino);
        foreach (var f in Directory.GetFiles(origem)) File.Copy(f, Path.Combine(destino, Path.GetFileName(f)), true);
        foreach (var d in Directory.GetDirectories(origem)) CopiarPasta(d, Path.Combine(destino, Path.GetFileName(d)));
    }

    /// <summary>Devolve o item. Lança exceção com mensagem clara se não der.</summary>
    public static void Restaurar(ItemQuarentena item)
    {
        if (item.Estado != EstadoItem.Ativo) throw new InvalidOperationException("este item já foi restaurado ou excluído");
        switch (item.Tipo)
        {
            case TipoItem.Arquivo:
                if (File.Exists(item.Original)) throw new IOException($"já existe um arquivo em {item.Original}. Renomeie ou apague e tente de novo.");
                Directory.CreateDirectory(Path.GetDirectoryName(item.Original)!);
                Xor(item.Armazenado, item.Original);
                File.Delete(item.Armazenado);
                break;
            case TipoItem.Pasta:
                if (Directory.Exists(item.Original)) throw new IOException($"já existe uma pasta em {item.Original}. Renomeie ou apague e tente de novo.");
                Directory.CreateDirectory(Path.GetDirectoryName(item.Original)!);
                MoverPasta(item.Armazenado, item.Original);
                foreach (var f in Directory.EnumerateFiles(item.Original, "*.bloqueado", SearchOption.AllDirectories))
                    try { File.Move(f, f[..^".bloqueado".Length]); } catch { }
                break;
            case TipoItem.Inicializacao:
                Inicializacao.RestaurarValor(item.Original, item.Nome!, item.Valor!);
                break;
            case TipoItem.Tarefa:
                Tarefas.Registrar(item.Original, File.ReadAllText(item.Armazenado));
                break;
            case TipoItem.Blindagem:
                Blindagem.Desfazer(item.Armazenado);
                break;
        }
        item.Estado = EstadoItem.Restaurado;
        Atualizar(item);
        Historico.Registrar("quarentena", Severidade.Aviso, "Restaurado: " + item.Descricao);
    }

    /// <summary>Apaga de vez o que está guardado (só arquivos e pastas).</summary>
    public static void Excluir(ItemQuarentena item)
    {
        if (item.Tipo == TipoItem.Arquivo && File.Exists(item.Armazenado)) File.Delete(item.Armazenado);
        if (item.Tipo == TipoItem.Pasta && Directory.Exists(item.Armazenado)) Directory.Delete(item.Armazenado, true);
        item.Estado = EstadoItem.Excluido;
        Atualizar(item);
        Historico.Registrar("quarentena", Severidade.Info, "Excluído definitivamente: " + item.Descricao);
    }
}
