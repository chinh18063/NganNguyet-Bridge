$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$baseData = if ($env:NN_DATA_DIR) { $env:NN_DATA_DIR } else { Join-Path (Split-Path $PSScriptRoot -Parent) 'data' }
$dir = Join-Path $baseData 'output'
$name = 'demo-' + [guid]::NewGuid().ToString('N') + '.txt'
$path = Join-Path $dir $name
$stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew)
try {
  $bytes = [Text.Encoding]::UTF8.GetBytes("NganNguyet Bridge demo: " + [DateTime]::UtcNow.ToString('o'))
  $stream.Write($bytes, 0, $bytes.Length)
} finally { $stream.Dispose() }
@{file=$name; folder='data/output'} | ConvertTo-Json -Compress
