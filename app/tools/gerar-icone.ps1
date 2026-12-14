# Gera src\Sentinela.App\Assets\sentinela.ico (escudo azul com marca de confirmação),
# com tamanhos 16 a 256 em PNG dentro do .ico.
param([string]$Saida = (Join-Path $PSScriptRoot '..\src\Sentinela.App\Assets\sentinela.ico'))
Add-Type -AssemblyName System.Drawing
$tamanhos = 16, 24, 32, 48, 64, 128, 256
$pngs = foreach ($t in $tamanhos) {
    $bmp = New-Object System.Drawing.Bitmap $t, $t
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'; $g.Clear([System.Drawing.Color]::Transparent)
    $s = $t / 256.0
    # contorno do escudo
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $p.AddBezier(128*$s, 14*$s, 170*$s, 40*$s, 205*$s, 44*$s, 228*$s, 46*$s)
    $p.AddBezier(228*$s, 46*$s, 232*$s, 150*$s, 200*$s, 205*$s, 128*$s, 244*$s)
    $p.AddBezier(128*$s, 244*$s, 56*$s, 205*$s, 24*$s, 150*$s, 28*$s, 46*$s)
    $p.AddBezier(28*$s, 46*$s, 51*$s, 44*$s, 86*$s, 40*$s, 128*$s, 14*$s)
    $p.CloseFigure()
    $grad = New-Object System.Drawing.Drawing2D.LinearGradientBrush ([System.Drawing.PointF]::new(0, 0)), ([System.Drawing.PointF]::new($t, $t)), ([System.Drawing.Color]::FromArgb(255, 46, 134, 255)), ([System.Drawing.Color]::FromArgb(255, 18, 196, 160))
    $g.FillPath($grad, $p)
    # brilho na metade esquerda
    $clip = New-Object System.Drawing.Region $p
    $g.SetClip($clip, 'Replace')
    $brilho = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(40, 255, 255, 255))
    $g.FillRectangle($brilho, 0, 0, 128*$s, $t)
    $g.ResetClip()
    # marca de confirmação
    $largura = [Math]::Max(1.6, 26*$s)
    $caneta = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), $largura
    $caneta.StartCap = 'Round'; $caneta.EndCap = 'Round'; $caneta.LineJoin = 'Round'
    $g.DrawLines($caneta, [System.Drawing.PointF[]]@([System.Drawing.PointF]::new(80*$s, 132*$s), [System.Drawing.PointF]::new(114*$s, 166*$s), [System.Drawing.PointF]::new(178*$s, 98*$s)))
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    , $ms.ToArray()
}
New-Item -ItemType Directory -Force (Split-Path $Saida) | Out-Null
$fs = [System.IO.File]::Create($Saida); $w = New-Object System.IO.BinaryWriter $fs
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$tamanhos.Count)
$offset = 6 + 16 * $tamanhos.Count
for ($i = 0; $i -lt $tamanhos.Count; $i++) {
    $t = $tamanhos[$i]; $b = if ($t -ge 256) { 0 } else { $t }
    $w.Write([byte]$b); $w.Write([byte]$b); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$pngs[$i].Length); $w.Write([uint32]$offset)
    $offset += $pngs[$i].Length
}
foreach ($png in $pngs) { $w.Write($png) }
$w.Close()
# PNG grande para a interface
$png256 = Join-Path (Split-Path $Saida) 'sentinela.png'
[System.IO.File]::WriteAllBytes($png256, $pngs[-1])
"ok: $Saida"
