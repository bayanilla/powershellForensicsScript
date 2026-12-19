#requires -Version 5.1
# No Pester or administrator access needed for the synthetic cases.
[CmdletBinding()]
param([switch]$WindowsSmoke)
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'Collect-WindowsTriage.ps1'
. $scriptPath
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
    $OutputPath = $testDirectory
    $Profile = 'Full'
    $Format = 'Both'
    $NoCompress = $false
    $testMessage = "First `"line`"`r`nsecond $([char]0x03A9)"
    $sampleXml = '<Event xmlns="urn:sample"><EventData><Data Name="x">one</Data><Data Name="x">two</Data><Data>3 &amp; 4</Data></EventData></Event>'
    function Get-CollectorIdentity { 'Test operator' }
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
    Assert-Hashes $root $report
    $byName = @{}
    foreach ($item in $report.Results) { $byName[$item.Source] = $item }
    Assert-True ($byName.Absent.Status -eq 'Failed') 'unsupported snapshot'
    Assert-True ($byName.Processes.Records -eq 1) 'single snapshot'
    Assert-True ($byName.Mixed.Status -eq 'Partial' -and $byName.Mixed.Records -eq 2 -and $byName.Mixed.ErrorCount -eq 1) 'snapshot keeps rows after an item error'
    Assert-True ($byName.Mixed.Error -match 'One bad item') 'snapshot item error recorded'
    Assert-True ($byName.OnlyErrors.Status -eq 'Failed' -and -not $byName.OnlyErrors.Files) 'snapshot with only errors'
    Assert-True ($byName.Empty.Status -eq 'Empty' -and $byName.Empty.FinishedUTC) 'empty channel'
    Assert-True ($byName.Denied.Status -eq 'Denied') 'access denied'
    Assert-True ($byName.Broken.Status -eq 'Partial' -and $byName.Broken.Records -eq 1) 'interrupted source'
    Assert-True ($byName.Short.Status -eq 'Partial') 'record count mismatch'
    Assert-True ($byName.Busy.Status -eq 'Collected' -and $byName.Busy.Records -eq 2) 'busy channel bound'
    Assert-True ($byName.Unknown.CountError -and $byName.Unknown.Records -eq 2) 'unknown count'
    Assert-True ($byName.'Archive-01.evtx'.Records -eq 2) 'archive'
    Assert-True ($byName.missing.Status -eq 'Failed') 'archive discovery failure'
    Assert-True ($byName.Busy.MissingMessages -eq 1) 'unrenderable message'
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
    Assert-True ($one.Files.Count -eq 1 -and $one.Files[0].Path.EndsWith('.txt')) 'TXT only'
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
    Assert-Hashes $root $report
}

$testDirectory = Join-Path ([IO.Path]::GetTempPath()) ('triage-' + [Guid]::NewGuid().ToString('N').Substring(0,16))
$null = [IO.Directory]::CreateDirectory($testDirectory)
try {
    Test-SyntheticCollection
    Test-ArchiveDiscovery
    Write-Host 'Synthetic checks passed.'
    if ($WindowsSmoke) {
        Test-WindowsChannel
        Write-Host 'Windows System channel smoke check passed.'
    }
} finally {
    [IO.Directory]::Delete($testDirectory, $true)
}
