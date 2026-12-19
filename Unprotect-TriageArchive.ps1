#requires -Version 5.1
<#
.SYNOPSIS
    Decrypt a .zip.enc file written by Collect-WindowsTriage.ps1 -EncryptToCertificate.
.DESCRIPTION
    Run on the analysis machine that holds the certificate's private key. The
    file's integrity tag is checked before anything is decrypted, and nothing
    is written if it does not match.
.EXAMPLE
    .\Unprotect-TriageArchive.ps1 -Path .\WS-0142-20261219T184500Z.zip.enc -Thumbprint 3B1F...
.EXAMPLE
    .\Unprotect-TriageArchive.ps1 -Path .\WS-0142-20261219T184500Z.zip.enc -PfxPath .\triage.pfx
#>
[CmdletBinding()]
param(
    [string]$Path,
    [string]$Destination,
    [string]$Thumbprint,
    [string]$PfxPath
)

$ErrorActionPreference = 'Stop'

function Read-Exactly([IO.Stream]$Stream, [int]$Count) {
    $buffer = [byte[]]::new($Count)
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.Read($buffer, $offset, $Count - $offset)
        if ($read -le 0) { throw 'The encrypted file is truncated.' }
        $offset += $read
    }
    , $buffer
}

function Read-Length([IO.Stream]$Stream, [int]$Limit) {
    $value = [BitConverter]::ToInt32((Read-Exactly $Stream 4), 0)
    if ($value -lt 0 -or $value -gt $Limit) { throw 'The encrypted file header is not valid.' }
    $value
}

function Unprotect-TriageFile([string]$Path, [string]$Destination, $Certificate) {
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    if (-not $rsa) { throw 'The certificate has no usable RSA private key.' }
    $source = [IO.File]::OpenRead($Path)
    $keys = $null
    $written = $false
    try {
        $magic = [Text.Encoding]::ASCII.GetString((Read-Exactly $source 8))
        if ($magic -ne 'TRIAGE01') { throw 'This is not a triage archive encrypted by the collector.' }
        $thumbprint = [Text.Encoding]::ASCII.GetString((Read-Exactly $source (Read-Length $source 128)))
        if ($thumbprint -ne $Certificate.Thumbprint) {
            throw "The file was encrypted to certificate $thumbprint, not $($Certificate.Thumbprint)."
        }
        $wrapped = Read-Exactly $source (Read-Length $source 4096)
        $iv = Read-Exactly $source 16
        $start = $source.Position
        $end = $source.Length - 32
        if ($end -lt $start + 16) { throw 'The encrypted file is truncated.' }
        $keys = $rsa.Decrypt($wrapped, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)

        # Check the tag over the header and ciphertext before decrypting.
        $hmac = [Security.Cryptography.HMACSHA256]::new([byte[]]$keys[32..63])
        try {
            $source.Position = 0
            $buffer = [byte[]]::new(1MB)
            $remaining = $end
            while ($remaining -gt 0) {
                $read = $source.Read($buffer, 0, [int][Math]::Min($buffer.Length, $remaining))
                if ($read -le 0) { throw 'The encrypted file is truncated.' }
                $null = $hmac.TransformBlock($buffer, 0, $read, $null, 0)
                $remaining -= $read
            }
            $null = $hmac.TransformFinalBlock([byte[]]::new(0), 0, 0)
            $expected = Read-Exactly $source 32
            $difference = 0
            for ($i = 0; $i -lt 32; $i++) { $difference = $difference -bor ($expected[$i] -bxor $hmac.Hash[$i]) }
            if ($difference) { throw 'Integrity check failed. The file was changed or damaged.' }
        } finally { $hmac.Dispose() }

        $aes = [Security.Cryptography.Aes]::Create()
        $output = $null
        try {
            $aes.Mode = [Security.Cryptography.CipherMode]::CBC
            $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
            $aes.Key = [byte[]]$keys[0..31]
            $aes.IV = $iv
            $output = [IO.FileStream]::new($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            $written = $true
            $plain = [Security.Cryptography.CryptoStream]::new($output, $aes.CreateDecryptor(), [Security.Cryptography.CryptoStreamMode]::Write)
            $source.Position = $start
            $remaining = $end - $start
            while ($remaining -gt 0) {
                $read = $source.Read($buffer, 0, [int][Math]::Min($buffer.Length, $remaining))
                if ($read -le 0) { throw 'The encrypted file is truncated.' }
                $plain.Write($buffer, 0, $read)
                $remaining -= $read
            }
            $plain.FlushFinalBlock()
            $plain.Dispose()
        } finally {
            if ($output) { $output.Dispose() }
            $aes.Dispose()
        }
        $written = $false
    } finally {
        if ($keys) { [Array]::Clear($keys, 0, $keys.Length) }
        $source.Dispose()
        if ($written -and (Test-Path -LiteralPath $Destination)) { Remove-Item -LiteralPath $Destination -Force }
    }
}

function Get-DecryptionCertificate {
    if ($Thumbprint -and $PfxPath) { throw 'Choose either -Thumbprint or -PfxPath.' }
    if ($PfxPath) {
        $password = Read-Host -AsSecureString 'PFX password'
        $resolved = (Resolve-Path -LiteralPath $PfxPath).ProviderPath
        return [Security.Cryptography.X509Certificates.X509Certificate2]::new($resolved, $password)
    }
    if (-not $Thumbprint) { throw 'Specify -Thumbprint or -PfxPath.' }
    $clean = $Thumbprint -replace '\s', ''
    foreach ($store in 'Cert:\CurrentUser\My', 'Cert:\LocalMachine\My') {
        $match = Get-ChildItem -LiteralPath $store | Where-Object { $_.Thumbprint -eq $clean -and $_.HasPrivateKey }
        if ($match) { return @($match)[0] }
    }
    throw "No certificate with a private key and thumbprint $clean was found in the personal stores."
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if (-not $Path) { throw 'Specify -Path to a .zip.enc file.' }
        $full = (Resolve-Path -LiteralPath $Path).ProviderPath
        if (-not $Destination) {
            if ($full -notlike '*.enc') { throw 'Specify -Destination for a file not ending in .enc.' }
            $Destination = $full.Substring(0, $full.Length - 4)
        }
        Unprotect-TriageFile $full $Destination (Get-DecryptionCertificate)
        Write-Host "Decrypted: $Destination"
        Write-Host "ZIP SHA-256: $((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash)"
        exit 0
    } catch {
        [Console]::Error.WriteLine("Decryption failed: $($_.Exception.Message)")
        exit 1
    }
}
