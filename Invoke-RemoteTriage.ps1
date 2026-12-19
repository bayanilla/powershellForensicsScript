#requires -Version 5.1
<#
.SYNOPSIS
    Run Collect-WindowsTriage.ps1 on remote hosts over PowerShell remoting and
    bring the ZIP back.
.DESCRIPTION
    For each computer this opens a session, copies the collector to a working
    folder on that host, runs it there, copies the ZIP (or encrypted ZIP) back
    and compares SHA-256 values computed on both ends. After a verified copy the
    remote evidence and the collector copy are removed, unless -KeepRemoteCopy
    is given. Needs WinRM and an account that is a local administrator on the
    target. Keep Collect-WindowsTriage.ps1 in the same folder as this script.
.EXAMPLE
    .\Invoke-RemoteTriage.ps1 -ComputerName WS-0142,WS-0143 -Destination E:\Evidence
.EXAMPLE
    .\Invoke-RemoteTriage.ps1 -ComputerName WS-0142 -Destination E:\Evidence -CollectorArguments @{ Profile = 'EventLogs'; CaseId = 'IR-001' }
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$Destination,
    [pscredential]$Credential,
    [string]$RemoteDirectory = 'C:\Windows\Temp\WindowsTriage',
    [hashtable]$CollectorArguments = @{},
    [string]$EncryptToCertificate,
    [switch]$UseSSL,
    [switch]$KeepRemoteCopy
)

$ErrorActionPreference = 'Stop'
$collector = Join-Path $PSScriptRoot 'Collect-WindowsTriage.ps1'

function Test-RemoteArguments($Arguments) {
    # The runner sets these itself. A ZIP is needed to bring the evidence back.
    foreach ($name in 'OutputPath','NoCompress','EncryptToCertificate') {
        if ($Arguments.ContainsKey($name)) { throw "-CollectorArguments cannot set $name. Use the matching option of this script." }
    }
}

function Invoke-RemoteCollection([string]$Computer, [string]$LocalRoot) {
    $result = [ordered]@{
        ComputerName = $Computer; ExitCode = $null; RemoteFile = $null; LocalFile = $null
        SHA256 = $null; Verified = $false; RemoteRemoved = $false; Error = $null
    }
    $session = $null
    try {
        $options = @{ ComputerName = $Computer }
        if ($Credential) { $options.Credential = $Credential }
        if ($UseSSL) { $options.UseSSL = $true }
        $session = New-PSSession @options
        $remoteScript = Invoke-Command -Session $session -ArgumentList $RemoteDirectory -ScriptBlock {
            param($Directory)
            $null = New-Item -ItemType Directory -Path $Directory -Force
            Join-Path $Directory 'Collect-WindowsTriage.ps1'
        }
        Copy-Item -LiteralPath $collector -Destination $remoteScript -ToSession $session -Force
        $remoteCertificate = $null
        if ($EncryptToCertificate) {
            # Only the public certificate is sent. The private key never leaves the analyst.
            $remoteCertificate = $remoteScript -replace '[^\\]+$', 'Encrypt-To.cer'
            Copy-Item -LiteralPath $EncryptToCertificate -Destination $remoteCertificate -ToSession $session -Force
        }

        $run = Invoke-Command -Session $session -ArgumentList $remoteScript, $RemoteDirectory, $CollectorArguments, $remoteCertificate -ScriptBlock {
            param($Script, $Directory, $Arguments, $Certificate)
            Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
            $before = @(Get-ChildItem -LiteralPath $Directory -File | ForEach-Object { $_.FullName })
            $splat = @{}
            foreach ($key in $Arguments.Keys) { $splat[$key] = $Arguments[$key] }
            $splat.OutputPath = $Directory
            if ($Certificate) { $splat.EncryptToCertificate = $Certificate }
            & $Script @splat
            $code = $LASTEXITCODE
            $new = @(Get-ChildItem -LiteralPath $Directory -File | Where-Object {
                ($_.Name -like '*.zip' -or $_.Name -like '*.zip.enc') -and $before -notcontains $_.FullName
            })
            [pscustomobject]@{
                ExitCode = $code
                Files = @($new | ForEach-Object { [pscustomobject]@{ Path = $_.FullName; Name = $_.Name; SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } })
            }
        }
        $result.ExitCode = $run.ExitCode
        $files = @($run.Files)
        if ($files.Count -ne 1) { throw "Expected one new ZIP on $Computer, found $($files.Count). Exit code $($run.ExitCode)." }
        $remote = $files[0]
        $result.RemoteFile = $remote.Path
        $local = Join-Path $LocalRoot $remote.Name
        if (Test-Path -LiteralPath $local) { throw "$local already exists." }
        Copy-Item -LiteralPath $remote.Path -Destination $local -FromSession $session
        $result.LocalFile = $local
        $result.SHA256 = (Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash
        $result.Verified = $result.SHA256 -eq $remote.SHA256
        if (-not $result.Verified) { throw 'The copied ZIP does not match the SHA-256 computed on the remote host.' }

        if (-not $KeepRemoteCopy) {
            # Do not leave hives and logs on the host after a verified transfer.
            Invoke-Command -Session $session -ArgumentList $remote.Path, $remoteScript, $remoteCertificate -ScriptBlock {
                param($Zip, $Script, $Certificate)
                $folder = $Zip -replace '\.zip(\.enc)?$', ''
                if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
                Remove-Item -LiteralPath $Zip, $Script -Force
                if ($Certificate) { Remove-Item -LiteralPath $Certificate -Force }
            }
            $result.RemoteRemoved = $true
        }
    } catch {
        $result.Error = $_.Exception.Message
    } finally {
        if ($session) { Remove-PSSession $session }
    }
    [pscustomobject]$result
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if (-not $ComputerName) { throw 'Specify -ComputerName.' }
        if (-not $Destination) { throw 'Specify -Destination pointing to an existing local evidence directory.' }
        if (-not (Test-Path -LiteralPath $collector -PathType Leaf)) { throw "Collector not found at $collector." }
        $localRoot = (Get-Item -LiteralPath $Destination -Force)
        if ($localRoot -isnot [IO.DirectoryInfo]) { throw 'Destination must be a directory.' }
        Test-RemoteArguments $CollectorArguments
        if ($EncryptToCertificate) { $EncryptToCertificate = (Resolve-Path -LiteralPath $EncryptToCertificate).ProviderPath }
        $results = foreach ($computer in $ComputerName) {
            Write-Host "Collecting from $computer"
            Invoke-RemoteCollection $computer $localRoot.FullName
        }
        $results | Format-Table ComputerName, ExitCode, Verified, RemoteRemoved, LocalFile, Error -AutoSize | Out-Host
        $results
        if (@($results | Where-Object { $_.Error -or $_.ExitCode -eq 1 }).Count) { exit 1 }
        if (@($results | Where-Object { $_.ExitCode -eq 2 }).Count) { exit 2 }
        exit 0
    } catch {
        [Console]::Error.WriteLine("Remote collection failed: $($_.Exception.Message)")
        exit 1
    }
}
