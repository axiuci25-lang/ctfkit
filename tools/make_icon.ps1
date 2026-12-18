# make_icon.ps1 — 重新生成 CTFkit 应用图标（透明底 + 多尺寸 ICO）
# 用法：pwsh tools\make_icon.ps1 [-OutDir src\main\resources] [-Preview out_preview.png]
# 生成：ctfkit_256.png（256x256 透明底）与 ctfkit.ico（16/24/32/48/64/128/256 七个 PNG 帧）
param(
  [string]$OutDir = "",
  [string]$Preview = ""
)
Add-Type -AssemblyName System.Drawing
if (-not $OutDir) { $OutDir = Join-Path (Split-Path -Parent $PSScriptRoot) "src\main\resources" }
$ErrorActionPreference = "Stop"

function New-RoundedPath([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
  $p = [System.Drawing.Drawing2D.GraphicsPath]::new()
  $d = $r * 2
  $p.AddArc($x, $y, $d, $d, 180, 90)
  $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
  $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
  $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
  $p.CloseFigure()
  return $p
}

function Color-FromHex([string]$hex, [int]$alpha = 255) {
  $c = [System.Drawing.ColorTranslator]::FromHtml($hex)
  return [System.Drawing.Color]::FromArgb($alpha, $c.R, $c.G, $c.B)
}

function Draw-Master([int]$S = 1024) {
  $bmp = [System.Drawing.Bitmap]::new($S, $S, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.Clear([System.Drawing.Color]::Transparent)

  # 1) 圆角方形底座（铺满画布，只留很窄的透明边），先整块填深绿渐变
  $tile = New-RoundedPath 24 24 976 976 216
  $g.SetClip($tile)
  $rFull = [System.Drawing.RectangleF]::new(0, 0, $S, $S)
  $gGreen = [System.Drawing.Drawing2D.LinearGradientBrush]::new($rFull, (Color-FromHex "#1F6B4E"), (Color-FromHex "#143C2F"), [single]45)
  $g.FillRectangle($gGreen, $rFull)
  $gGreen.Dispose()

  # 2) 左上三角 = 近黑（对角线从 左下(0,1024) 到 右上(1024,0)）
  $tri = [System.Drawing.PointF[]]@(([System.Drawing.PointF]::new(0, 0)), ([System.Drawing.PointF]::new($S, 0)), ([System.Drawing.PointF]::new(0, $S)))
  $gBlack = [System.Drawing.Drawing2D.LinearGradientBrush]::new($rFull, (Color-FromHex "#1C2027"), (Color-FromHex "#0D0F12"), [single]90)
  $g.FillPolygon($gBlack, $tri)
  $gBlack.Dispose()
  # 对角线高光细线
  $penDiag = [System.Drawing.Pen]::new((Color-FromHex "#2E7A5F" 150), 10)
  $g.DrawLine($penDiag, [single]6, [single]1018, [single]1018, [single]6)
  $penDiag.Dispose()
  $g.ResetClip()

  # 3) 圆角底座描边（白 40 alpha，细）
  $penTile = [System.Drawing.Pen]::new((Color-FromHex "#FFFFFF" 36), 8)
  $g.DrawPath($penTile, $tile)
  $penTile.Dispose()
  $tile.Dispose()

  # 4) 旗杆：圆角竖条 + 顶部圆球
  $pole = New-RoundedPath 240 170 54 720 27
  $rPole = [System.Drawing.RectangleF]::new(240, 170, 54, 720)
  $gPole = [System.Drawing.Drawing2D.LinearGradientBrush]::new($rPole, (Color-FromHex "#F1F4F9"), (Color-FromHex "#9AA5B4"), [single]0)
  $g.FillPath($gPole, $pole)
  $gPole.Dispose()
  $pole.Dispose()
  $ball = [System.Drawing.SolidBrush]::new((Color-FromHex "#E9EEF5"))
  $g.FillEllipse($ball, 222, 128, 90, 90)
  $ball.Dispose()
  $penBall = [System.Drawing.Pen]::new((Color-FromHex "#A9B3C1"), 8)
  $g.DrawEllipse($penBall, 222, 128, 90, 90)
  $penBall.Dispose()

  # 5) 旗面：波浪四边形（贝塞尔）
  $flag = [System.Drawing.Drawing2D.GraphicsPath]::new()
  $flag.StartFigure()
  $flag.AddBezier(292, 244, 470, 150, 640, 336, 838, 236)   # 上边（波浪）
  $flag.AddLine(838, 236, 812, 604)                          # 右边
  $flag.AddBezier(812, 604, 640, 700, 470, 540, 292, 648)   # 下边（波浪）
  $flag.CloseFigure()
  $rFlag = [System.Drawing.RectangleF]::new(292, 170, 560, 520)
  $gFlag = [System.Drawing.Drawing2D.LinearGradientBrush]::new($rFlag, (Color-FromHex "#D8ECFA"), (Color-FromHex "#8FB9D6"), [single]90)
  $g.FillPath($gFlag, $flag)
  $gFlag.Dispose()

  # 5b) 旗面右下翻折的灰蓝阴影（叠加半透明渐变）
  $clipFlag = $flag.Clone()
  $g.SetClip($clipFlag)
  $rFold = [System.Drawing.RectangleF]::new(520, 250, 340, 380)
  $gFold = [System.Drawing.Drawing2D.LinearGradientBrush]::new($rFold, (Color-FromHex "#C9D0DB" 0), (Color-FromHex "#C9D0DB" 205), [single]45)
  $g.FillRectangle($gFold, $rFold)
  $gFold.Dispose()
  $g.ResetClip()
  $clipFlag.Dispose()

  # 5c) 白色 “V” 记号（粗圆头折线）
  $penV = [System.Drawing.Pen]::new((Color-FromHex "#FFFFFF" 238), 58)
  $penV.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
  $penV.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
  $penV.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
  $pts = [System.Drawing.PointF[]]@(([System.Drawing.PointF]::new(592, 392)), ([System.Drawing.PointF]::new(676, 486)), ([System.Drawing.PointF]::new(788, 360)))
  $g.DrawLines($penV, $pts)
  $penV.Dispose()

  # 5d) 旗面白色描边
  $penFlag = [System.Drawing.Pen]::new((Color-FromHex "#FFFFFF" 215), 12)
  $penFlag.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
  $g.DrawPath($penFlag, $flag)
  $penFlag.Dispose()
  $flag.Dispose()

  $g.Dispose()
  return $bmp
}

function Resize-Bitmap($src, [int]$size) {
  $dst = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [System.Drawing.Graphics]::FromImage($dst)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
  $g.Clear([System.Drawing.Color]::Transparent)
  $attr = [System.Drawing.Imaging.ImageAttributes]::new()
  $attr.SetWrapMode([System.Drawing.Drawing2D.WrapMode]::TileFlipXY)
  $destRect = [System.Drawing.Rectangle]::new(0, 0, $size, $size)
  $g.DrawImage($src, $destRect, 0, 0, $src.Width, $src.Height, [System.Drawing.GraphicsUnit]::Pixel, $attr)
  $attr.Dispose()
  $g.Dispose()
  return $dst
}

function Bitmap-ToPngBytes($bmp) {
  $ms = [System.IO.MemoryStream]::new()
  $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
  $bytes = $ms.ToArray()
  $ms.Dispose()
  return ,$bytes
}

$master = Draw-Master 1024
$sizes = @(256, 128, 64, 48, 32, 24, 16)
$frames = @{}
foreach ($s in $sizes) {
  $b = Resize-Bitmap $master $s
  $frames[$s] = Bitmap-ToPngBytes $b
  if ($s -eq 256) {
    $pngPath = Join-Path $OutDir "ctfkit_256.png"
    [System.IO.File]::WriteAllBytes($pngPath, $frames[256])
    Write-Output "wrote $pngPath ($($frames[256].Length) bytes)"
  }
  $b.Dispose()
}
$master.Dispose()

# 组 ICO：ICONDIR + N*(ICONDIRENTRY) + PNG blobs
$icoSizes = @(16, 24, 32, 48, 64, 128, 256)
$ms = [System.IO.MemoryStream]::new()
$bw = [System.IO.BinaryWriter]::new($ms)
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$icoSizes.Count)
$offset = 6 + 16 * $icoSizes.Count
foreach ($s in $icoSizes) {
  $data = $frames[$s]
  $bw.Write([byte]($(if ($s -ge 256) { 0 } else { $s })))
  $bw.Write([byte]($(if ($s -ge 256) { 0 } else { $s })))
  $bw.Write([byte]0); $bw.Write([byte]0)
  $bw.Write([uint16]1); $bw.Write([uint16]32)
  $bw.Write([uint32]$data.Length); $bw.Write([uint32]$offset)
  $offset += $data.Length
}
foreach ($s in $icoSizes) { $bw.Write($frames[$s]) }
$bw.Flush()
$icoPath = Join-Path $OutDir "ctfkit.ico"
[System.IO.File]::WriteAllBytes($icoPath, $ms.ToArray())
$bw.Dispose(); $ms.Dispose()
Write-Output "wrote $icoPath ($((Get-Item $icoPath).Length) bytes, frames: $($icoSizes -join '/'))"

# 可选：预览图（深色底上摆 16/24/32/48/64 + 256，方便肉眼检查透明度与可读性）
if ($Preview) {
  Add-Type -AssemblyName System.Drawing
  $pw = 760; $ph = 300
  $pv = [System.Drawing.Bitmap]::new($pw, $ph, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [System.Drawing.Graphics]::FromImage($pv)
  $g.Clear([System.Drawing.Color]::FromArgb(255, 32, 36, 44))
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::NearestNeighbor
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::Half
  $x = 16
  foreach ($s in @(16, 24, 32, 48, 64)) {
    $ms2 = [System.IO.MemoryStream]::new($frames[$s])
    $b = [System.Drawing.Image]::FromStream($ms2)
    $scale = $(if ($s -le 32) { 4 } else { 2 })
    $g.DrawImage($b, $x, 16, $s * $scale, $s * $scale)
    $x += $s * $scale + 12
    $b.Dispose(); $ms2.Dispose()
  }
  $ms3 = [System.IO.MemoryStream]::new($frames[256])
  $b256 = [System.Drawing.Image]::FromStream($ms3)
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.DrawImage($b256, 500, 22, 256, 256)
  $b256.Dispose(); $ms3.Dispose()
  $g.Dispose()
  $pv.Save($Preview, [System.Drawing.Imaging.ImageFormat]::Png)
  $pv.Dispose()
  Write-Output "preview: $Preview"
}