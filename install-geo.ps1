# Optional offline ip2region databases. Run as the current user.
$ErrorActionPreference='Stop'
$root=Join-Path $env:LOCALAPPDATA 'FlClashGuard'
New-Item -ItemType Directory -Path $root -Force | Out-Null
$source='https://raw.githubusercontent.com/lionsoul2014/ip2region/6a53f6acfca7c3a5bdaa953cd1745fc7dc6b920f/data/'
$hashes=@{
    'ip2region_v4.xdb'='6521281FF8F6A9C03559CF8B140FC7D7E884E1D56FB439CC3E32DC533C8AEA4E'
    'ip2region_v6.xdb'='FF19D609AED160428DC1070AF2A9BCD1DDEFBB2E74704086F6DA701E4EF586F4'
}
foreach($name in $hashes.Keys){
    $dest=Join-Path $root $name
    if((Test-Path -LiteralPath $dest) -and (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -eq $hashes[$name]){continue}
    $temp=Join-Path $root ([IO.Path]::GetRandomFileName())
    try {
        Invoke-WebRequest -Uri ($source+$name) -UseBasicParsing -OutFile $temp
        if((Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash -ne $hashes[$name]){throw "Invalid SHA-256 for $name"}
        Move-Item -LiteralPath $temp -Destination $dest -Force
    } finally {
        if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp}
    }
}
Write-Output 'Ready. Reopen the panel.'
