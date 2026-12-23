$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$icons = foreach($n in 16,24,32,48,64,128,256){
    $b = [Drawing.Bitmap]::new($n,$n)
    $g = [Drawing.Graphics]::FromImage($b)
    $g.SmoothingMode = 'AntiAlias'
    $g.ScaleTransform($n/64.0,$n/64.0)
    $shape = [Drawing.Drawing2D.GraphicsPath]::new()
    $shape.AddLines([Drawing.Point[]]@([Drawing.Point]::new(32,2),[Drawing.Point]::new(58,12),[Drawing.Point]::new(58,26)))
    $shape.AddBezier(58,26,58,45,47,55,32,62)
    $shape.AddBezier(32,62,17,55,6,45,6,26)
    $shape.AddLine(6,26,6,12)
    $shape.CloseFigure()
    $fill = [Drawing.Drawing2D.LinearGradientBrush]::new([Drawing.Point]::new(12,5),[Drawing.Point]::new(48,60),[Drawing.Color]::FromArgb(49,204,186),[Drawing.Color]::FromArgb(26,104,205))
    $g.FillPath($fill,$shape)
    $pen=[Drawing.Pen]::new([Drawing.Color]::White,6)
    $pen.StartCap='Round';$pen.EndCap='Round';$pen.LineJoin='Round'
    $g.DrawLines($pen,[Drawing.Point[]]@([Drawing.Point]::new(19,31),[Drawing.Point]::new(28,40),[Drawing.Point]::new(45,22)))
    $stream=[IO.MemoryStream]::new()
    $b.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
    [pscustomobject]@{size=($n%256);data=$stream.ToArray()}
    foreach($item in $stream,$pen,$fill,$shape,$g,$b){ $item.Dispose() }
}
$writer=[IO.BinaryWriter]::new([IO.File]::Create((Join-Path $PSScriptRoot 'guard.ico')))
try{
    $writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$icons.Count)
    $offset=6+16*$icons.Count
    foreach($icon in $icons){
        $writer.Write([byte]$icon.size);$writer.Write([byte]$icon.size);$writer.Write([uint16]0)
        $writer.Write([uint16]1);$writer.Write([uint16]32);$writer.Write([int]$icon.data.Length)
        $writer.Write([int]$offset); $offset+=$icon.data.Length
    }
    foreach($icon in $icons){$writer.Write([byte[]]$icon.data)}
}finally{$writer.Dispose()}
