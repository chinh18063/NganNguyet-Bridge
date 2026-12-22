param([Parameter(Mandatory=$true)][string]$Folder)
$ErrorActionPreference = 'Stop'
$rsa = [System.Security.Cryptography.RSACryptoServiceProvider]::new()
try {
    $rsa.PersistKeyInCsp = $false
    $rsa.FromXmlString([IO.File]::ReadAllText((Join-Path $Folder 'key.xml')))
    if ($rsa.KeySize -lt 2048) { throw 'Short RSA key' }
    $msg = [IO.File]::ReadAllBytes((Join-Path $Folder 'manifest.json'))
    $sig = [IO.File]::ReadAllBytes((Join-Path $Folder 'manifest.sig'))
    $oid = [System.Security.Cryptography.CryptoConfig]::MapNameToOID('SHA256')
    if (-not $rsa.VerifyData($msg, $oid, $sig)) { throw 'Invalid signature' }
    Write-Output 'VERIFIED'
} finally { $rsa.Dispose() }
