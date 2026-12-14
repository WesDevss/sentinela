// Testes do núcleo do Sentinela. Não altera o sistema: a limpeza só é PLANEJADA,
// e a quarentena usa arquivos criados numa pasta temporária.
using System.Diagnostics;
using Sentinela.Core;

var baseTeste = Path.Combine(Path.GetTempPath(), "sentinela-testes-" + Guid.NewGuid().ToString("N")[..6]);
Caminhos.Definir(Path.Combine(baseTeste, "dados"));
int falhas = 0;
void Confere(string nome, bool ok, string? info = null)
{
    Console.WriteLine($"{(ok ? "OK  " : "ERRO")} {nome}{(info is null ? "" : "  -> " + info)}");
    if (!ok) falhas++;
}
T Medir<T>(string nome, Func<T> f)
{
    var sw = Stopwatch.StartNew(); var r = f(); Console.WriteLine($"     ({nome}: {sw.ElapsedMilliseconds} ms)"); return r;
}

// ---------- PowerShell pela entrada padrão ----------
var ps = Nativo.PowerShell("$x = 2\n$y = 3\n\"soma=$($x+$y) valor=$env:SENT_TESTE\"", new Dictionary<string, string> { ["teste"] = "çã'\"" });
Confere("PowerShell multilinha via stdin + variável", ps.Texto.Contains("soma=5") && ps.Texto.Contains("valor=çã'\""), ps.Texto.Trim() + ps.Erro.Trim());

// ---------- Detecção por nome ----------
Confere("AnyDesk com --control", AcessoRemoto.Familia(@"C:\PROGRA~2\AnyDesk\AnyDesk.exe --control") == "AnyDesk");
Confere("Caterpillar não é Atera", AcessoRemoto.Familia(@"C:\Caterpillar\cat.exe") is null);
Confere("uvnc_service é VNC", AcessoRemoto.Familia("uvnc_service") == "VNC");

// ---------- Motor ----------
var cfg = new Config { UsarAmsi = true };
var motor = new Motor(cfg);
var dirArq = Path.Combine(baseTeste, "Downloads");
Directory.CreateDirectory(dirArq);
string Criar(string nome, string texto) { var p = Path.Combine(dirArq, nome); File.WriteAllText(p, texto); return p; }
var marcador = Criar("marcador.txt", Motor.MarcadorTeste);
var dupla = Criar("fatura.pdf.exe", "texto");
var disfarce = Criar("foto.jpg", "MZ falso executavel");
var resgate = Criar("LEIA.txt", "Your files have " + "been encrypted. pay bit" + "coin to decrypt via abc.oni" + "on");
var limpo = Criar("limpo.txt", "nada aqui");
foreach (var (arq, esperado) in new[] { (marcador, "malicioso"), (dupla, "suspeito"), (disfarce, "suspeito"), (resgate, "suspeito"), (limpo, "limpo") })
{
    var a = motor.Analisar(arq);
    Confere($"motor: {Path.GetFileName(arq)} = {esperado}", a.Veredito(cfg) == esperado, $"{a.Veredito(cfg)} {a.Pontuacao}: {string.Join(" | ", a.Motivos)}");
}
var amsi = Nativo.AmsiMalicioso("texto comum"u8.ToArray(), "teste");
Console.WriteLine($"     AMSI disponível: {amsi is not null} (resultado p/ texto comum: {amsi})");
Confere("AMSI não acusa texto comum", amsi != true);

// O próprio Sentinela não pode se autodetectar
var dllCore = typeof(Motor).Assembly.Location;
var auto = motor.Analisar(dllCore);
Confere("motor não detecta o próprio Sentinela.Core.dll", auto.Veredito(cfg) == "limpo", $"{auto.Pontuacao}: {string.Join(" | ", auto.Motivos)}");

// Falso positivo em arquivos legítimos do Windows
var legit = Directory.GetFiles(@"C:\Windows\System32", "*.exe").Take(150).ToList();
var sw = Stopwatch.StartNew();
var fps = legit.Select(motor.Analisar).Where(a => a.Erro is null && a.Veredito(cfg) != "limpo").ToList();
Confere($"sem falso positivo em {legit.Count} exe do System32 ({sw.ElapsedMilliseconds / Math.Max(1, legit.Count)} ms/arquivo)", fps.Count == 0,
        string.Join("; ", fps.Take(5).Select(a => Path.GetFileName(a.Caminho) + " " + a.Pontuacao + " " + string.Join("/", a.Motivos))));

// ---------- Quarentena (arquivos e pasta temporários) ----------
var item = Quarentena.IsolarArquivo(marcador, "teste");
Confere("arquivo isolado sai do lugar", !File.Exists(marcador) && File.Exists(item.Armazenado));
Confere("índice gravado na hora", Quarentena.Listar().Any(i => i.Id == item.Id));
Quarentena.Restaurar(Quarentena.Listar().First(i => i.Id == item.Id));
Confere("arquivo restaurado igual", File.ReadAllText(marcador) == Motor.MarcadorTeste);
var pasta = Path.Combine(baseTeste, "Programa"); Directory.CreateDirectory(Path.Combine(pasta, "sub"));
File.WriteAllText(Path.Combine(pasta, "app.exe"), "x"); File.WriteAllText(Path.Combine(pasta, "sub", "lib.dll"), "x"); File.WriteAllText(Path.Combine(pasta, "leia.txt"), "x");
var ip = Quarentena.IsolarPasta(pasta, "teste pasta");
Confere("pasta isolada com executáveis bloqueados", File.Exists(Path.Combine(ip.Armazenado, "app.exe.bloqueado")) && File.Exists(Path.Combine(ip.Armazenado, "sub", "lib.dll.bloqueado")) && File.Exists(Path.Combine(ip.Armazenado, "leia.txt")));
Quarentena.Restaurar(Quarentena.Listar().First(i => i.Id == ip.Id));
Confere("pasta restaurada com nomes originais", File.Exists(Path.Combine(pasta, "app.exe")) && File.Exists(Path.Combine(pasta, "sub", "lib.dll")));
try { Quarentena.Restaurar(Quarentena.Listar().First(i => i.Id == ip.Id)); Confere("não restaura duas vezes", false); }
catch (InvalidOperationException) { Confere("não restaura duas vezes", true); }

// ---------- Leitura do sistema (só leitura) ----------
var foto = Medir("postura", Postura.Coletar);
Confere("postura: checagens lidas", foto.Checagens.Count >= 4, $"nota {foto.Nota}; " + string.Join(" | ", foto.Checagens.Select(c => $"{c.Nome}={c.Nivel}")));
Console.WriteLine($"     inicialização {foto.Inicializacao.Count}, tarefas {foto.Tarefas.Count}, admins {foto.Administradores.Count}, portas {foto.PortasAbertas.Count}");
var avs = Postura.Antivirus();
Console.WriteLine("     antivírus: " + string.Join(", ", avs.Select(a => $"{a.Nome} ligado={a.Ligado} atualizado={a.Atualizado}")));
var df = Postura.Defender();
Console.WriteLine($"     Defender: ativo={df?.Ativo} modo={df?.Modo}");
Console.WriteLine("     empresa: " + Postura.Empresa());

var rel = Medir("verificação completa", () => Verificacao.Executar());
Confere("verificação gerou seções", rel.Secoes.Count >= 6, $"{rel.Alertas} alertas");
File.WriteAllText(Path.Combine(baseTeste, "relatorio.txt"), rel.ComoTexto());

var plano = Medir("plano de limpeza", () => Limpeza.Planejar([]));
Console.WriteLine("     famílias: " + string.Join(", ", plano.FamiliasEncontradas));
foreach (var g in plano.Acoes.GroupBy(a => a.Grupo))
{
    Console.WriteLine($"     [{g.Key}]");
    foreach (var a in g) Console.WriteLine($"        - {a.Descricao}  ({a.Motivo})");
}
var planoMantendo = Limpeza.Planejar(plano.FamiliasEncontradas);
Confere("mantendo todas as famílias, nada de acesso remoto no plano", planoMantendo.Acoes.All(a => a.Grupo != "Programas de acesso remoto"));

Console.WriteLine($"\nRelatório: {Path.Combine(baseTeste, "relatorio.txt")}");
Console.WriteLine($"{falhas} falha(s)");
return falhas;
