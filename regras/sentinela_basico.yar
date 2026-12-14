/*
  Regras próprias do Sentinela. Para mais cobertura, baixe o pacote
  "core" do YARA-Forge (https://yarahq.github.io/) e extraia os .yar em
  dados/regras/ (ou nesta pasta). Os metadados aceitos são:
    pontuacao (0-100, padrão 60) e description/descricao.
*/

rule Sentinela_Teste_Inofensivo
{
    meta:
        description = "arquivo de teste do Sentinela (inofensivo)"
        pontuacao = 100
    strings:
        // o texto de teste (veja testar.ps1) em hex, para esta regra não detectar a si mesma
        $a = { 53 45 4E 54 49 4E 45 4C 41 2D 41 52 51 55 49 56 4F 2D 44 45 2D 54 45 53 54 45 2D 49 4E 4F 46 45 4E 53 49 56 4F 2D 37 66 33 61 39 63 }
    condition:
        $a
}

rule Sentinela_Nota_Resgate
{
    meta:
        description = "texto típico de nota de resgate de ransomware"
        pontuacao = 70
    strings:
        $a1 = "your files have been encrypted" nocase
        $a2 = "seus arquivos foram criptografados" nocase
        $b1 = "bitcoin" nocase
        $b2 = "decrypt" nocase
        $b3 = ".onion" nocase
        $b4 = "tor browser" nocase
        $proprio = "rule Sentinela_"
    condition:
        filesize < 200KB and 1 of ($a*) and 2 of ($b*) and not $proprio
}

rule Sentinela_Script_Desliga_Defesas
{
    meta:
        description = "script que tenta desligar o Defender ou apagar backups do Windows"
        pontuacao = 70
    strings:
        $d1 = "DisableRealtimeMonitoring" nocase
        $d2 = "Add-MpPreference -ExclusionPath" nocase
        $v1 = "vssadmin delete shadows" nocase
        $v2 = "wmic shadowcopy delete" nocase
        $v3 = "bcdedit /set {default} recoveryenabled no" nocase
        $proprio = "rule Sentinela_"
    condition:
        filesize < 5MB and 2 of ($d*, $v*) and not $proprio
}

rule Sentinela_Ladrao_Navegador
{
    meta:
        description = "acessa bancos de senhas e cookies de navegadores e envia para fora"
        pontuacao = 50
    strings:
        $p1 = "\\Google\\Chrome\\User Data\\Default\\Login Data" nocase wide ascii
        $p2 = "\\Microsoft\\Edge\\User Data\\Default\\Login Data" nocase wide ascii
        $p3 = "\\Mozilla\\Firefox\\Profiles" nocase wide ascii
        $p4 = "Local State" wide ascii
        $e1 = "api.telegram.org/bot" nocase wide ascii
        $e2 = "discord.com/api/webhooks" nocase wide ascii
        $proprio = "rule Sentinela_"
    condition:
        filesize < 20MB and 2 of ($p*) and 1 of ($e*) and not $proprio
}
