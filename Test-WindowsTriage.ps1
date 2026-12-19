#requires -Version 5.1
# No Pester or administrator access needed for the synthetic cases.
[CmdletBinding()]
param([switch]$WindowsSmoke)
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'Collect-WindowsTriage.ps1'
. $scriptPath
. (Join-Path $PSScriptRoot 'Unprotect-TriageArchive.ps1')
function Assert-True($Condition, [string]$Reason) {
    if (-not $Condition) { throw "FAILED: $Reason" }
}
function Assert-Hashes($Directory, $Report) {
    $files = @($Report.Summary) + @($Report.Results | ForEach-Object { $_.Files })
    foreach ($file in $files) {
        $path = Join-Path $Directory $file.Path
        Assert-True ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -eq $file.SHA256) "hash of $path"
        Assert-True ((Get-Item -LiteralPath $path).Length -eq $file.Bytes) "size of $path"
    }
}

function Test-ArchiveDiscovery {
    $directory = (New-Item -ItemType Directory -Path (Join-Path $testDirectory 'archives')).FullName
    $folders = @{}
    $folders[$directory] = 'Archive-*.evtx'
    $active = @{}
    $active[(Join-Path $directory 'System.evtx')] = $true
    foreach ($filename in 'System.evtx','Archive-1.evtx','custom.evtx','notes.txt') {
        [IO.File]::WriteAllText((Join-Path $directory $filename), 'fixture')
    }
    $files = @(Find-EventArchives $folders $active)
    Assert-True ($files.Count -eq 1 -and $files[0].Source.EndsWith('Archive-1.evtx')) 'automatic archives'
    $ArchiveDirectory = @($directory, (Join-Path $directory 'missing'))
    $files = @(Find-EventArchives $folders $active)
    Assert-True (@($files | Where-Object Kind -eq 'Archive').Count -eq 2) 'extra files excluding live logs'
    Assert-True (@($files | Where-Object Kind -eq 'ArchiveScan').Count -eq 1) 'missing directory'
}

function Test-SyntheticCollection {
    $OutputPath = (New-Item -ItemType Directory -Path (Join-Path $testDirectory 'runs')).FullName
    $Profile = 'Full'
    $Format = 'Both'
    $NoCompress = $false
    $testMessage = "First `"line`"`r`nsecond $([char]0x03A9)"
    $sampleXml = '<Event xmlns="urn:sample"><EventData><Data Name="x">one</Data><Data Name="x">two</Data><Data>3 &amp; 4</Data></EventData></Event>'
    function Get-CollectorIdentity { 'Test operator' }
    $fixtures = (New-Item -ItemType Directory -Path (Join-Path $testDirectory 'fixtures')).FullName
    $null = New-Item -ItemType Directory -Path (Join-Path $fixtures 'sub')
    foreach ($name in 'A.pf','B.pf','sub\C.pf','skip.txt') {
        [IO.File]::WriteAllText((Join-Path $fixtures $name), "fixture $name")
    }
    [IO.File]::SetLastWriteTimeUtc((Join-Path $fixtures 'A.pf'), [DateTime]::new(2020, 1, 2, 3, 4, 5, [DateTimeKind]::Utc))
    function Get-ArtifactPlan {
        [ordered]@{
            Copies = {
                param($Root, $Base)
                Copy-ArtifactDirectory $fixtures '*.pf' $Root $Base -Recurse
                Write-Error 'Locked file'
            }
            NoFolder = { param($Root, $Base) Copy-ArtifactDirectory (Join-Path $fixtures 'missing') '*' $Root $Base }
            Crashed = { param($Root, $Base) throw 'Artifact step failed' }
        }
    }
    function Save-NativeEventLog($Source, $IsLive, $Destination) {
        if ($Source -eq 'Broken') { [IO.File]::WriteAllText($Destination, 'partial'); throw 'Export refused' }
        Assert-True ($IsLive -eq ($Source -ne 'Archive-01.evtx')) 'native export source type'
        [IO.File]::WriteAllText($Destination, "EVTX $Source")
    }
    function Get-SnapshotPlan {
        [ordered]@{
            Processes = { [pscustomobject]@{Name='one'} }
            Empty = {}
            Absent = { throw 'Unsupported' }
            Mixed = { [pscustomobject]@{Name='a'}; Write-Error 'One bad item'; [pscustomobject]@{Name='b'} }
            OnlyErrors = { Write-Error 'No access' }
        }
    }
    function Get-EventSources {
        foreach ($name in 'Denied','Empty','Broken','Short','Busy','Unknown','<script>') {
            [ordered]@{ Kind='Channel'; Source=$name; Enabled=$true }
        }
        [ordered]@{ Kind='Archive'; Source='Archive-01.evtx' }
        [ordered]@{ Kind='ArchiveScan'; Source='missing'; Error='No directory' }
    }
    function Get-EventCount($Source, $PathType) {
        switch ($Source) {
            'Empty' { return 0 }
            'Short' { return 3 }
            'Unknown' { throw 'Count unavailable' }
            'Archive-01.evtx' { Assert-True ($PathType -eq 'FilePath') 'archive source type' }
        }
        return 2
    }
    function Open-EventReader($Source, $PathType) {
        if ($Source -eq 'Denied') { throw [UnauthorizedAccessException]::new('denied') }
        $reader = [pscustomobject]@{ Source=$Source; Position=0; Closed=$false }
        $reader | Add-Member ScriptMethod Dispose { $this.Closed=$true }
        $reader | Add-Member ScriptMethod ReadEvent {
            $this.Position++
            if ($this.Source -eq 'Broken' -and $this.Position -gt 1) { throw 'Log rolled over' }
            if ($this.Position -gt 2 -and $this.Source -ne 'Busy') { return $null }
            if ($this.Position -gt 3) { throw 'Read past bound' }
            $record = [pscustomobject]@{
                TimeCreated=[DateTime]::UtcNow; MachineName='Host'; LogName='Test'; Id=42
                RecordId=$this.Position; ProviderName='Example'; Level=4; ProcessId=6; ThreadId=1
            }
            $record | Add-Member ScriptMethod ToXml { $sampleXml }
            $record | Add-Member ScriptMethod FormatDescription {
                if ($this.RecordId -eq 2) { throw 'Provider unavailable' }
                $testMessage
            }
            $record | Add-Member ScriptMethod Dispose {}
            return $record
        }
        return $reader
    }

    $code = Invoke-Collection
    Assert-True ($code -is [int] -and $code -eq 2) 'partial exit code'
    $root = (Get-ChildItem -LiteralPath $OutputPath -Directory | Select-Object -First 1).FullName
    $report = Get-Content -Raw -LiteralPath (Join-Path $root Manifest.json) -Encoding UTF8 | ConvertFrom-Json
    Assert-True ($report.Status -eq 'Partial') 'partial report'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $root INCOMPLETE))) 'finalized directory'
    Assert-True (Test-Path -LiteralPath "$root.zip") 'ZIP created'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead("$root.zip")
    try {
        $names = @($archive.Entries | ForEach-Object { $_.FullName })
        Assert-True (-not ($names -match '\\')) 'ZIP entry names use forward slashes'
        Assert-True ($names -contains 'Manifest.json' -and $names -contains 'Artifacts/Copies/sub/C.pf') 'ZIP holds nested files'
        $listed = @($report.Summary.Path) + @($report.Results | ForEach-Object { $_.Files } | ForEach-Object { $_.Path }) + 'Manifest.json'
        Assert-True ($names.Count -eq $listed.Count) 'ZIP holds exactly the evidence files'
    } finally { $archive.Dispose() }
    Assert-Hashes $root $report
    $byName = @{}
    foreach ($item in $report.Results) { $byName[$item.Source] = $item }
    Assert-True ($byName.Absent.Status -eq 'Failed') 'unsupported snapshot'
    Assert-True ($byName.Processes.Records -eq 1) 'single snapshot'
    Assert-True ($byName.Mixed.Status -eq 'Partial' -and $byName.Mixed.Records -eq 2 -and $byName.Mixed.ErrorCount -eq 1) 'snapshot keeps rows after an item error'
    Assert-True ($byName.Mixed.Error -match 'One bad item') 'snapshot item error recorded'
    Assert-True ($byName.OnlyErrors.Status -eq 'Failed' -and -not $byName.OnlyErrors.Files) 'snapshot with only errors'
    Assert-True ($byName.Copies.Status -eq 'Partial' -and $byName.Copies.Records -eq 3 -and $byName.Copies.ErrorCount -eq 1) 'artifact copies and item error'
    $copied = @($byName.Copies.Files | Where-Object { $_.Path -eq 'Artifacts/Copies/A.pf' })
    Assert-True ($copied.Count -eq 1 -and $copied[0].SourcePath -eq (Join-Path $fixtures 'A.pf')) 'artifact source path'
    $rawManifest = [IO.File]::ReadAllText((Join-Path $root Manifest.json))
    Assert-True ($rawManifest -match '"SourceModifiedUTC":\s*"2020-01-02T03:04:05') 'artifact source time'
    Assert-True ((Get-Item -LiteralPath (Join-Path $root 'Artifacts/Copies/A.pf')).LastWriteTimeUtc.Year -eq 2020) 'artifact copy keeps time'
    Assert-True (@($byName.Copies.Files | Where-Object { $_.Path -eq 'Artifacts/Copies/sub/C.pf' }).Count -eq 1) 'artifact subfolder'
    Assert-True ($byName.NoFolder.Status -eq 'Empty') 'missing artifact folder'
    Assert-True ($byName.Crashed.Status -eq 'Failed' -and $byName.Crashed.Error -match 'Artifact step failed') 'failed artifact step'
    Assert-True ($byName.Empty.Status -eq 'Empty' -and $byName.Empty.FinishedUTC) 'empty channel'
    Assert-True ($byName.Denied.Status -eq 'Denied') 'access denied'
    Assert-True ($byName.Broken.Status -eq 'Partial' -and $byName.Broken.Records -eq 1) 'interrupted source'
    Assert-True ($byName.Short.Status -eq 'Partial') 'record count mismatch'
    Assert-True ($byName.Busy.Status -eq 'Collected' -and $byName.Busy.Records -eq 2) 'busy channel bound'
    Assert-True ($byName.Unknown.CountError -and $byName.Unknown.Records -eq 2) 'unknown count'
    Assert-True ($byName.'Archive-01.evtx'.Records -eq 2) 'archive'
    Assert-True ($byName.missing.Status -eq 'Failed') 'archive discovery failure'
    Assert-True ($byName.Busy.MissingMessages -eq 1) 'unrenderable message'
    Assert-True ($byName.Busy.Files[2].Path -like '*-Busy.evtx' -and -not $byName.Busy.EvtxError) 'native EVTX copy'
    Assert-True ($byName.'Archive-01.evtx'.Files[-1].Path -like '*.evtx') 'native archive copy'
    Assert-True ($byName.Broken.EvtxError -match 'Export refused' -and -not ($byName.Broken.Files.Path -like '*.evtx')) 'native export failure'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $root 'EventLogs/00003-Broken.evtx'))) 'partial native export removed'
    Assert-True (-not ($byName.Empty.Files.Path -like '*.evtx')) 'no native copy of empty channel'
    $lines = @(Get-Content -Encoding UTF8 -LiteralPath (Join-Path $root $byName.Busy.Files[0].Path))
    Assert-True ($lines.Count -eq 2) 'one record per line'
    $first = $lines[0] | ConvertFrom-Json
    $second = $lines[1] | ConvertFrom-Json
    Assert-True ($first.Message -ceq $testMessage) 'message encoding and line breaks'
    Assert-True ($second.Xml -ceq $sampleXml -and $null -eq $second.Message) 'missing message keeps XML'
    Assert-True ($first.EventData.Count -eq 3 -and $first.EventData[2].Value -eq '3 & 4') 'repeated and unnamed data'
    $txt = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $root $byName.Busy.Files[1].Path)
    Assert-True ($txt.Contains($testMessage) -and $txt.Contains($sampleXml)) 'plain text'
    $html = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $root Summary.html)
    Assert-True (-not $html.Contains('<script>')) 'HTML escaping'

    $Format = 'JSON'
    $NoMessage = $true
    $spec = @{Kind='Channel';Source='Busy'}
    $one = Export-EventSource $root $spec 30
    $array = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root $one.Files[0].Path) | ConvertFrom-Json
    Assert-True ($array.Count -eq 2 -and $null -eq $array[0].Message) 'JSON array without messages'
    $Format = 'TXT'
    $one = Export-EventSource $root $spec 31
    $rendered = @($one.Files | Where-Object { -not $_.Path.EndsWith('.evtx') })
    Assert-True ($rendered.Count -eq 1 -and $rendered[0].Path.EndsWith('.txt')) 'TXT only'
    $NoEvtx = $true
    $one = Export-EventSource $root $spec 34
    Assert-True (-not ($one.Files.Path -like '*.evtx') -and $null -eq $one.EvtxError) 'NoEvtx skips the native copy'
    $NoEvtx = $false
    $sampleXml = '<unclosed>'
    $one = Export-EventSource $root $spec 33
    Assert-True ($one.Records -eq 2 -and $one.FieldErrors -eq 2) 'malformed XML retained'
    $sampleXml = '<Event/>'
    $failed = $false
    try { $null = Export-EventSource (Join-Path $root 'missing') $spec 32 }
    catch { $failed = $true }
    Assert-True $failed 'output error must be fatal'
    $Format = 'JSONL'
    $Profile = 'EventLogs'
    $NoCompress = $true
    function Get-EventSources { $spec }
    $code = Invoke-Collection
    Assert-True ($code -is [int] -and $code -eq 0) 'complete exit code'
    $runs = @(Get-ChildItem -LiteralPath $OutputPath -Directory | Sort-Object Name)
    Assert-True ($runs.Count -eq 2) 'unique output'
    $pattern = '^{0}-\d{{8}}T\d{{6}}Z(-\d+)?$' -f [regex]::Escape([Environment]::MachineName)
    Assert-True (@($runs | Where-Object { $_.Name -match $pattern }).Count -eq 2) 'host and UTC time name'
    Assert-True (-not (Test-Path -LiteralPath "$($runs[-1].FullName).zip")) 'NoCompress skips ZIP'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $runs[-1].FullName 'Artifacts'))) 'EventLogs profile skips artifacts'

    # Encrypted ZIP round trip.
    $rsa = [Security.Cryptography.RSA]::Create(2048)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Triage test', $rsa,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
    $publicPath = Join-Path $testDirectory 'triage.cer'
    [IO.File]::WriteAllBytes($publicPath, $certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    $EncryptToCertificate = $publicPath
    $failed = $false
    try { $null = Invoke-Collection } catch { $failed = $_.Exception.Message -match 'NoCompress' }
    Assert-True $failed 'encryption needs the ZIP'
    $NoCompress = $false
    $code = Invoke-Collection
    Assert-True ($code -eq 0) 'encrypted run'
    $last = @(Get-ChildItem -LiteralPath $OutputPath -Directory | Sort-Object Name)[-1].FullName
    Assert-True ((Test-Path -LiteralPath "$last.zip.enc") -and -not (Test-Path -LiteralPath "$last.zip")) 'only the encrypted ZIP remains'
    $encReport = Get-Content -Raw -LiteralPath (Join-Path $last Manifest.json) -Encoding UTF8 | ConvertFrom-Json
    Assert-True ($encReport.EncryptedTo -eq $certificate.Thumbprint) 'manifest names the certificate'
    $plainZip = Join-Path $testDirectory 'decrypted.zip'
    Unprotect-TriageFile "$last.zip.enc" $plainZip $certificate
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($plainZip)
    try {
        $entry = $archive.Entries | Where-Object { $_.FullName -eq 'Manifest.json' }
        $reader = [IO.StreamReader]::new($entry.Open())
        $inside = $reader.ReadToEnd(); $reader.Dispose()
    } finally { $archive.Dispose() }
    Assert-True ($inside -ceq [IO.File]::ReadAllText((Join-Path $last Manifest.json))) 'decrypted ZIP matches the evidence'
    $bytes = [IO.File]::ReadAllBytes("$last.zip.enc")
    $bytes[$bytes.Length - 100] = $bytes[$bytes.Length - 100] -bxor 1
    $tampered = Join-Path $testDirectory 'tampered.zip.enc'
    [IO.File]::WriteAllBytes($tampered, $bytes)
    $failed = $false
    try { Unprotect-TriageFile $tampered (Join-Path $testDirectory 'tampered.zip') $certificate }
    catch { $failed = $_.Exception.Message -match 'Integrity' }
    Assert-True ($failed -and -not (Test-Path -LiteralPath (Join-Path $testDirectory 'tampered.zip'))) 'tampering detected before writing'
    $other = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Other', [Security.Cryptography.RSA]::Create(2048),
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1).CreateSelfSigned(
        [DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
    $failed = $false
    try { Unprotect-TriageFile "$last.zip.enc" (Join-Path $testDirectory 'other.zip') $other }
    catch { $failed = $_.Exception.Message -match 'encrypted to certificate' }
    Assert-True $failed 'wrong certificate refused'
}

function Test-Scripts {
    foreach ($name in 'Collect-WindowsTriage.ps1','Invoke-RemoteTriage.ps1','Unprotect-TriageArchive.ps1') {
        $tokens = $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $name), [ref]$tokens, [ref]$errors)
        Assert-True (-not $errors) "$name parses"
    }
    . (Join-Path $PSScriptRoot 'Invoke-RemoteTriage.ps1')
    $failed = $false
    try { Test-RemoteArguments @{ OutputPath = 'C:\x' } } catch { $failed = $true }
    Assert-True $failed 'remote runner owns OutputPath'
    Test-RemoteArguments @{ Profile = 'EventLogs' }
}

function Test-ArtifactHelpers {
    $source = (New-Item -ItemType Directory -Path (Join-Path $testDirectory 'helper-src')).FullName
    $root = (New-Item -ItemType Directory -Path (Join-Path $testDirectory 'helper-out')).FullName
    [IO.File]::WriteAllText((Join-Path $source 'one.txt'), 'one')
    $item = Copy-ArtifactFile (Join-Path $source 'one.txt') $root 'Artifacts/X/one.txt'
    Assert-True ([IO.File]::ReadAllText((Join-Path $root 'Artifacts/X/one.txt')) -eq 'one') 'artifact file copied'
    $failed = $false
    try { $null = Copy-ArtifactFile (Join-Path $source 'one.txt') $root 'Artifacts/X/one.txt' } catch { $failed = $true }
    Assert-True $failed 'artifact copy never overwrites'
    $ErrorActionPreference = 'Continue'
    $errors = @(Copy-ArtifactDirectory (Join-Path $source 'absent') '*' $root 'Artifacts/Y' 2>&1)
    $ErrorActionPreference = 'Stop'
    Assert-True ($errors.Count -eq 0) 'missing folder is not an error'
}

function Test-WindowsChannel {
    # This runs the real collector without modifying channel settings.
    $destination = (New-Item -ItemType Directory -Path (Join-Path $testDirectory 'live')).FullName
    & powershell.exe -NoProfile -NonInteractive -File $scriptPath -OutputPath $destination -Profile EventLogs -Channel System -SkipArchives
    Assert-True ($LASTEXITCODE -eq 0) 'real System channel collection'
    $root = (Get-ChildItem -LiteralPath $destination -Directory | Select-Object -First 1).FullName
    $report = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root Manifest.json) | ConvertFrom-Json
    Assert-True ($report.Results.Count -eq 1 -and $report.Results[0].Source -eq 'System') 'only System'
    $source = $report.Results[0]
    Assert-True ($source.Records -gt 0 -and $source.Records -eq $source.StartCount) 'System event count'
    $count = 0
    Get-Content -LiteralPath (Join-Path $root $source.Files[0].Path) -Encoding UTF8 | ForEach-Object {
        $entry = $_ | ConvertFrom-Json
        $xml = [xml]$entry.Xml
        Assert-True ($entry.EventID -eq $xml.GetElementsByTagName('EventID')[0].InnerText) 'event ID matches XML'
        $count++
    }
    Assert-True ($count -eq $source.Records) 'JSONL line count'
    $native = @($source.Files | Where-Object { $_.Path -like '*.evtx' })
    Assert-True ($native.Count -eq 1 -and -not $source.EvtxError) 'native EVTX copy'
    $nativeCount = @(Get-WinEvent -Path (Join-Path $root $native[0].Path) -Oldest).Count
    Assert-True ($nativeCount -ge $source.Records) 'native EVTX holds at least the rendered events'
    Assert-Hashes $root $report
}

$testDirectory = Join-Path ([IO.Path]::GetTempPath()) ('triage-' + [Guid]::NewGuid().ToString('N').Substring(0,16))
$null = [IO.Directory]::CreateDirectory($testDirectory)
try {
    Test-SyntheticCollection
    Test-ArchiveDiscovery
    Test-ArtifactHelpers
    Test-Scripts
    Write-Host 'Synthetic checks passed.'
    if ($WindowsSmoke) {
        Test-WindowsChannel
        Write-Host 'Windows System channel smoke check passed.'
    }
} finally {
    [IO.Directory]::Delete($testDirectory, $true)
}
