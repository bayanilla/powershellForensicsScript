#requires -Version 5.1
<#
.SYNOPSIS
    Collect local Windows incident-response evidence using built-in Windows tools.
.DESCRIPTION
    Run from an elevated, native Windows PowerShell console. Supply an existing,
    trusted evidence directory. Each run creates a folder named after the host and
    UTC time, then a ZIP of it unless -NoCompress is given. Protect the results
    as sensitive data. See README.md for coverage, limitations and validation.
.EXAMPLE
    .\Collect-WindowsTriage.ps1 -OutputPath E:\Evidence -CaseId IR-001
.EXAMPLE
    .\Collect-WindowsTriage.ps1 -OutputPath E:\Evidence -Profile EventLogs -Format TXT
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [ValidateSet('Full','EventLogs')][string]$Profile = 'Full',
    [ValidateSet('JSONL','JSON','TXT','Both')][string]$Format = 'JSONL',
    [string]$CaseId,
    [string]$Examiner,
    [string[]]$Channel,
    [string[]]$ArchiveDirectory,
    [switch]$SkipArchives,
    [switch]$NoMessage,
    [switch]$NoCompress,
    # Zipping is now the default. -Compress is still accepted for older commands.
    [switch]$Compress
)

$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false)
$collectorFile = $PSCommandPath

function Get-UtcTimestamp {
    [DateTime]::UtcNow.ToString('o')
}

function Get-EvidenceFile([string]$Root, [string]$RelativePath) {
    $path = Join-Path $Root $RelativePath
    $hash = Get-FileHash -LiteralPath $path -Algorithm SHA256
    if (-not $hash.Hash) { throw "Could not hash $path" }
    [ordered]@{ Path = $RelativePath; Bytes = ([IO.FileInfo]$path).Length; SHA256 = $hash.Hash }
}

function New-SourceResult([string]$Kind, [string]$Source) {
    [ordered]@{
        Kind = $Kind; Source = $Source; StartedUTC = Get-UtcTimestamp; FinishedUTC = $null
        Status = 'Pending'; Records = 0L; Error = $null; Files = @()
    }
}

function Get-EventSources {
    $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $names = @($session.GetLogNames() | Sort-Object)
    if (-not $names.Count) { throw 'No registered event channels returned by Windows.' }
    if ($Channel) {
        foreach ($name in $Channel) {
            if ($names -notcontains $name) { throw "Unknown channel: $name" }
        }
    }
    $folders = @{}
    $active = @{}
    $folders[(Join-Path $env:SystemRoot 'System32\winevt\Logs')] = 'Archive-*.evtx'
    foreach ($name in $names) {
        if ($SkipArchives -and $Channel -and $Channel -notcontains $name) { continue }
        $source = [ordered]@{ Kind = 'Channel'; Source = $name; Enabled = $null; LogPath = $null; ConfigError = $null }
        $config = $null
        try {
            $config = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($name)
            $source.Enabled = $config.IsEnabled
            if ($config.LogFilePath) {
                $path = [Environment]::ExpandEnvironmentVariables($config.LogFilePath)
                $source.LogPath = $path
                if ($path -match '^[A-Za-z]:[\\/]') {
                    $active[$path] = $true
                    if ($path -like '*.evtx') { $folders[[IO.Path]::GetDirectoryName($path)] = 'Archive-*.evtx' }
                }
            }
        } catch { $source.ConfigError = $_.Exception.Message }
        finally { if ($config) { $config.Dispose() } }
        if (-not $Channel -or $Channel -contains $name) { $source }
    }
    if ($SkipArchives) { return }
    Find-EventArchives $folders $active
}

function Find-EventArchives($Folders, $Active) {
    foreach ($directory in $ArchiveDirectory) {
        $folders[$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($directory)] = '*.evtx'
    }
    $seen = @{}
    foreach ($directory in ($folders.Keys | Sort-Object)) {
        try {
            foreach ($item in (Get-ChildItem -LiteralPath $directory -File -Force -Filter $folders[$directory])) {
                if ($active.ContainsKey($item.FullName) -or $seen.ContainsKey($item.FullName)) { continue }
                $seen[$item.FullName] = $true
                [ordered]@{ Kind = 'Archive'; Source = $item.FullName }
            }
        } catch {
            [ordered]@{ Kind = 'ArchiveScan'; Source = $directory; Error = $_.Exception.Message }
        }
    }
}

function Get-EventCount($Source, $PathType) {
    $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $session.GetLogInformation($Source, $PathType).RecordCount
}

function Open-EventReader($Source, $PathType) {
    $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($Source, $PathType, '*')
    $query.ReverseDirection = $false
    $query.TolerateQueryErrors = $false
    [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
}

function Convert-EventRecord($Record) {
    $message = $null
    if (-not $NoMessage) {
        # Provider resources may be missing, especially for forwarded events.
        try { $message = $Record.FormatDescription() } catch { $message = $null }
    }
    $time = $Record.TimeCreated
    $xml = $Record.ToXml()
    # Preserve order, duplicate names and unnamed fields. Custom UserData and
    # other provider payloads remain available in the full XML.
    $fields = [Collections.Generic.List[object]]::new()
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    $fieldError = $null
    try {
        $document.LoadXml($xml)
        foreach ($node in $document.SelectNodes("/*/*[local-name()='EventData']/*[local-name()='Data']")) {
            $fields.Add([ordered]@{ Name = $node.GetAttribute('Name'); Value = $node.InnerText })
        }
    } catch {
        # Even if provider text is invalid XML, keep the original payload.
        $fieldError = $_.Exception.Message
    }
    [ordered]@{
        TimeCreatedUTC = if ($null -ne $time) { $time.ToUniversalTime().ToString('o') }
        Computer = $Record.MachineName; Channel = $Record.LogName
        Provider = $Record.ProviderName; EventID = $Record.Id; RecordID = $Record.RecordId
        Level = $Record.Level; ProcessID = $Record.ProcessId; ThreadID = $Record.ThreadId
        Message = $message; EventData = $fields.ToArray(); FieldError = $fieldError; Xml = $xml
    }
}

function Export-EventSource($Root, $Spec, [int]$Index) {
    $result = New-SourceResult $Spec.Kind $Spec.Source
    if ($Spec.Kind -eq 'ArchiveScan') {
        $result.Status = 'Failed'
        $result.Error = $Spec.Error
        $result.FinishedUTC = Get-UtcTimestamp
        return $result
    }
    $isLive = $Spec.Kind -eq 'Channel'
    $pathType = if ($isLive) { 'LogName' } else { 'FilePath' }
    if ($isLive) {
        $result.Enabled = $Spec.Enabled
        $result.LogPath = $Spec.LogPath
        $result.ConfigError = $Spec.ConfigError
    }
    $result.StartCount = $null
    $result.CountError = $null
    $result.MissingMessages = 0L
    $result.FieldErrors = 0L
    $result.SkippedRecords = 0L
    $result.FirstRecordID = $null
    $result.LastRecordID = $null
    $stem = if ($isLive) { $Spec.Source } else { [IO.Path]::GetFileNameWithoutExtension($Spec.Source) }
    $stem = $stem -replace '[^A-Za-z0-9_.-]', '_'
    $base = 'EventLogs/{0:D5}-{1}' -f $Index, $stem.Substring(0, [Math]::Min(95, $stem.Length))
    $paths = @()
    $reader = $json = $txt = $null
    $read = 0L
    try {
        try { $result.StartCount = Get-EventCount $Spec.Source $pathType }
        catch { $result.CountError = $_.Exception.Message }
        try {
            if ($isLive -and $result.StartCount -eq 0) {
                $result.Status = 'Empty'
                return $result
            }
            $reader = Open-EventReader $Spec.Source $pathType
        } catch {
            $failure = $_.Exception.GetBaseException()
            $result.Error = $failure.Message
            $result.Status = if ($failure -is [UnauthorizedAccessException]) { 'Denied' } else { 'Failed' }
            return $result
        }
        if ($Format -ne 'TXT') {
            $path = if ($Format -eq 'JSON') { "$base.json" } else { "$base.jsonl" }
            $paths += $path
            $json = [IO.StreamWriter]::new((Join-Path $Root $path), $false, $utf8)
            if ($Format -eq 'JSON') { $json.Write('[') }
        }
        if ($Format -in 'TXT','Both') {
            $paths += "$base.txt"
            $txt = [IO.StreamWriter]::new((Join-Path $Root "$base.txt"), $false, $utf8)
        }
        # Forward queries can include new events. Stop at the observed live count.
        # If Windows cannot supply a count, allow at most 15 minutes for this channel.
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (-not $isLive -or $null -eq $result.StartCount -or $read -lt $result.StartCount) {
            if ($isLive -and $null -eq $result.StartCount -and $timer.Elapsed.TotalMinutes -ge 15) {
                $result.Error = 'Time limit reached on a channel with unknown size.'
                break
            }
            try { $record = $reader.ReadEvent() }
            catch { $result.Error = $_.Exception.GetBaseException().Message; break }
            if ($null -eq $record) { break }
            $read++
            if ($read % 1000 -eq 0) {
                Write-Progress 'Exporting Windows events' -Status "$($Spec.Source) - $read records read"
            }
            try {
                $eventData = Convert-EventRecord $record
                if ($json) { $line = ConvertTo-Json -InputObject $eventData -Compress -Depth 5 }
            } catch {
                $result.SkippedRecords++
                if (-not $result.Error) { $result.Error = $_.Exception.Message }
                continue
            } finally { $record.Dispose() }

            # Output failures must stop the run, not look like a bad input channel.
            if ($json) {
                if ($Format -eq 'JSON' -and $result.Records) { $json.WriteLine(',') }
                $json.WriteLine($line)
            }
            if ($txt) {
                $txt.WriteLine('============================================================')
                foreach ($key in $eventData.Keys) {
                    if ($key -eq 'EventData') {
                        foreach ($field in $eventData.EventData) { $txt.WriteLine(('Data[{0}]: {1}' -f $field.Name, $field.Value)) }
                    } else { $txt.WriteLine(('{0}: {1}' -f $key, $eventData[$key])) }
                }
            }
            if (-not $NoMessage -and -not $eventData.Message) { $result.MissingMessages++ }
            if ($eventData.FieldError) { $result.FieldErrors++ }
            if (-not $result.Records) { $result.FirstRecordID = $eventData.RecordID }
            $result.LastRecordID = $eventData.RecordID
            $result.Records++
        }
        if ($Format -eq 'JSON') { $json.WriteLine(']') }
        if ($null -ne $result.StartCount -and $read -ne $result.StartCount -and -not $result.Error) {
            $result.Error = "Read $read of $($result.StartCount) expected records."
        }
        $result.Status = if ($result.Error) {
            if ($result.Records) { 'Partial' } else { 'Failed' }
        } elseif ($result.Records) { 'Collected' } else { 'Empty' }
    } finally {
        try { if ($reader) { $reader.Dispose() } }
        finally {
            try { if ($json) { $json.Dispose() } }
            finally { if ($txt) { $txt.Dispose() } }
        }
        $result.FinishedUTC = Get-UtcTimestamp
    }
    foreach ($path in $paths) { $result.Files += Get-EvidenceFile $Root $path }
    return $result
}

function Get-SnapshotPlan {
    # Capture volatile state first. Project native objects to avoid serializing
    # entire CIM graphs, translated display strings, or unrelated properties.
    [ordered]@{
        Processes = {
            Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, SessionId,
                ExecutablePath, CommandLine, @{n='StartedUTC';e={ if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } }}
        }
        TCP = {
            Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort,
                OwningProcess, @{n='State';e={[string]$_.State}}
        }
        UDP = { Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess }
        DNS = { Get-DnsClientCache | Select-Object Entry, Name, Type, Data, TimeToLive, Status }
        Neighbors = { Get-NetNeighbor | Select-Object InterfaceIndex, IPAddress, LinkLayerAddress, @{n='State';e={[string]$_.State}} }
        Routes = { Get-NetRoute | Select-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric }
        Addresses = { Get-NetIPAddress | Select-Object InterfaceIndex, InterfaceAlias, IPAddress, PrefixLength }
        Sessions = {
            # Win32_LogonSession has no account name. Join it to Win32_LoggedOnUser.
            $accounts = @{}
            foreach ($link in @(Get-CimInstance Win32_LoggedOnUser)) {
                $id = [string]$link.Dependent.LogonId
                if (-not $accounts.ContainsKey($id)) { $accounts[$id] = [Collections.Generic.List[string]]::new() }
                $accounts[$id].Add(('{0}\{1}' -f $link.Antecedent.Domain, $link.Antecedent.Name))
            }
            Get-CimInstance Win32_LogonSession | Select-Object LogonId, LogonType, AuthenticationPackage,
                @{n='Accounts';e={ $id = [string]$_.LogonId; if ($accounts.ContainsKey($id)) { $accounts[$id] -join '; ' } }},
                @{n='StartedUTC';e={ if ($_.StartTime) { $_.StartTime.ToUniversalTime().ToString('o') } }}
        }
        OperatingSystem = {
            Get-CimInstance Win32_OperatingSystem | Select-Object CSName, Caption, Version, BuildNumber, OSArchitecture,
                @{n='BootUTC';e={$_.LastBootUpTime.ToUniversalTime().ToString('o')}}
        }
        Services = { Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName }
        ScheduledTasks = {
            Get-ScheduledTask | ForEach-Object {
                [ordered]@{
                    Name = $_.TaskName; Path = $_.TaskPath; State = [string]$_.State; User = $_.Principal.UserId
                    Actions = @($_.Actions | Select-Object Execute, Arguments, WorkingDirectory, ClassId)
                }
            }
        }
        Startup = { Get-CimInstance Win32_StartupCommand | Select-Object Name, Location, Command, User }
        LocalUsers = { Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Select-Object Name, SID, Disabled, Lockout }
        LocalGroups = { Get-CimInstance Win32_Group -Filter 'LocalAccount=True' | Select-Object Name, SID }
        UserProfiles = { Get-CimInstance Win32_UserProfile | Select-Object LocalPath, SID, Loaded, Special }
        Defender = {
            Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, AntivirusSignatureVersion,
                RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected
        }
        DefenderDetections = {
            Get-MpThreatDetection | Select-Object ThreatID, Resources, ActionSuccess, ProcessName,
                @{n='DetectedUTC';e={ if ($_.InitialDetectionTime) { $_.InitialDetectionTime.ToUniversalTime().ToString('o') } }}
        }
        FirewallProfiles = {
            # Windows PowerShell 5.1 writes enums as numbers. Keep their names.
            Get-NetFirewallProfile | Select-Object Name, @{n='Enabled';e={[string]$_.Enabled}},
                @{n='DefaultInboundAction';e={[string]$_.DefaultInboundAction}},
                @{n='DefaultOutboundAction';e={[string]$_.DefaultOutboundAction}}, LogFileName
        }
        # Get-Content adds PSPath, PSDrive and other properties that 5.1 would serialize.
        Hosts = { [IO.File]::ReadAllLines((Join-Path $env:SystemRoot 'System32\drivers\etc\hosts')) }
    }
}

function Export-Snapshot($Root, $Name, [scriptblock]$Collect) {
    $result = New-SourceResult 'Snapshot' $Name
    $result.ErrorCount = 0
    try {
        # Keep the rows that were read when individual items fail, and record
        # the errors. A terminating error still fails the whole snapshot.
        $ErrorActionPreference = 'Continue'
        $output = @(& $Collect 2>&1)
        $ErrorActionPreference = 'Stop'
        $errors = @($output | Where-Object { $_ -is [Management.Automation.ErrorRecord] })
        $values = @($output | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] })
        if ($errors.Count) {
            $result.ErrorCount = $errors.Count
            $result.Error = (@($errors | ForEach-Object { $_.Exception.Message } | Select-Object -Unique -First 5)) -join ' / '
        }
        if ($errors.Count -and -not $values.Count) {
            $result.Status = 'Failed'
            $result.FinishedUTC = Get-UtcTimestamp
            return $result
        }
        $content = ConvertTo-Json -InputObject $values -Depth 6
    } catch {
        $ErrorActionPreference = 'Stop'
        $result.Status = 'Failed'
        $result.Error = $_.Exception.Message
        $result.FinishedUTC = Get-UtcTimestamp
        return $result
    }
    $path = "Snapshots/$Name.json"
    [IO.File]::WriteAllText((Join-Path $Root $path), $content, $utf8)
    $result.Files = @(Get-EvidenceFile $Root $path)
    $result.Records = $values.Count
    $result.Status = if ($errors.Count) { 'Partial' } elseif ($values.Count) { 'Collected' } else { 'Empty' }
    $result.FinishedUTC = Get-UtcTimestamp
    return $result
}

function Save-CollectionReport($Root, $Manifest) {
    $rows = foreach ($item in $Manifest.Results) {
        [pscustomobject]@{
            Type = $item.Kind; Source = $item.Source; Status = $item.Status
            Expected = $item.StartCount; Saved = $item.Records; Skipped = $item.SkippedRecords
            MissingMessages = $item.MissingMessages; FieldErrors = $item.FieldErrors; Files = ($item.Files.Path -join ', ')
            Notes = (@($item.Error, $item.CountError, $item.ConfigError) | Where-Object { $_ }) -join ' / '
        }
    }
    $style = @'
<meta charset="utf-8"><style>
body{font:15px Segoe UI,sans-serif;color:#182e42;margin:2rem}table{border-collapse:collapse;width:100%}
td,th{padding:.5rem;text-align:left;border-bottom:1px solid #cdd6de;overflow-wrap:anywhere}
th{background:#153957;color:white;position:sticky;top:0}tr:nth-child(even){background:#eef4f7}
</style>
'@
    $hostLabel = [Net.WebUtility]::HtmlEncode($Manifest.Computer)
    $header = "<h1>Windows triage &mdash; $hostLabel</h1><p>$($Manifest.Status) | $($Manifest.StartedUTC) to $($Manifest.FinishedUTC)</p>"
    $header += "<p>$($Manifest.EventRecords) events saved | $($Manifest.Problems) sources with errors | $($Manifest.Format)</p>"
    $html = $rows | ConvertTo-Html -Title 'Windows triage' -Head $style -PreContent $header
    [IO.File]::WriteAllLines((Join-Path $Root 'Summary.html'), [string[]]$html, $utf8)
    $Manifest.Summary = Get-EvidenceFile $Root 'Summary.html'
    $pending = Join-Path $Root 'INCOMPLETE'
    [IO.File]::WriteAllText($pending, (ConvertTo-Json -InputObject $Manifest -Depth 8), $utf8)
    $file = Join-Path $Root 'Manifest.json'
    [IO.File]::Move($pending, $file)
    Write-Host "Manifest SHA-256: $((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash)"
}

function Get-CollectorIdentity {
    if ($env:OS -ne 'Windows_NT') { throw 'This collector requires Windows.' }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Use 64-bit Windows PowerShell on a 64-bit OS.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run from an elevated Windows PowerShell console.'
    }
    $identity.Name
}

function Invoke-Collection {
    $operator = Get-CollectorIdentity
    if (-not $OutputPath) { throw 'Specify -OutputPath pointing to an existing evidence directory.' }
    if ($SkipArchives -and $ArchiveDirectory) { throw 'Choose either -SkipArchives or -ArchiveDirectory.' }
    $destination = Get-Item -LiteralPath $OutputPath -Force
    if ($destination -isnot [IO.DirectoryInfo]) { throw 'OutputPath must be a file system directory.' }
    if ($destination.PSDrive -and $null -ne $destination.PSDrive.Free) {
        Write-Host ('Destination free space: {0:N2} GiB' -f ($destination.PSDrive.Free / 1GB))
        if ($destination.PSDrive.Free -eq 0) { throw 'No free space on destination drive.' }
    }
    if ($NoCompress -and $Compress) { throw 'Choose either -Compress or -NoCompress.' }
    # Name the run after the host and UTC start time. Add a counter only if a
    # run from the same second already exists.
    $folder = '{0}-{1}' -f [Environment]::MachineName, [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $root = Join-Path $destination.FullName $folder
    $suffix = 1
    while ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath "$root.zip") -or (Test-Path -LiteralPath "$root.zip.partial")) {
        $suffix++
        $root = Join-Path $destination.FullName "$folder-$suffix"
    }
    if ($root.Length -gt 135) { throw 'Use a shorter evidence path for Windows PowerShell compatibility.' }
    $null = New-Item -ItemType Directory -Path $root
    [IO.File]::WriteAllText((Join-Path $root 'INCOMPLETE'), 'Collection did not finalize.', $utf8)
    Write-Host "Evidence directory: $root"
    $null = [IO.Directory]::CreateDirectory((Join-Path $root 'EventLogs'))
    $manifest = [ordered]@{
        Version = '1.0'; ScriptSHA256 = (Get-FileHash -LiteralPath $collectorFile -Algorithm SHA256).Hash
        Computer = [Environment]::MachineName; Operator = $operator; Examiner = $Examiner; CaseId = $CaseId
        PowerShell = $PSVersionTable.PSVersion.ToString(); TimeZone = [TimeZoneInfo]::Local.Id
        StartedUTC = Get-UtcTimestamp; FinishedUTC = $null
        Profile = $Profile; Format = $Format; IncludeMessages = -not $NoMessage
        RequestedChannels = $Channel; ScanArchives = -not $SkipArchives; ExtraArchiveDirectories = $ArchiveDirectory
        Results = [Collections.Generic.List[object]]::new()
    }
    if ($Profile -eq 'Full') {
        $null = [IO.Directory]::CreateDirectory((Join-Path $root 'Snapshots'))
        $plan = Get-SnapshotPlan
        foreach ($name in $plan.Keys) {
            Write-Progress 'Capturing system state' -Status $name
            $manifest.Results.Add((Export-Snapshot $root $name $plan[$name]))
        }
        Write-Progress 'Capturing system state' -Completed
    }
    $sources = @(Get-EventSources)
    $index = 0
    foreach ($spec in $sources) {
        $index++
        Write-Progress 'Exporting Windows events' -Status "$index / $($sources.Count) $($spec.Source)" -PercentComplete (100 * ($index-1) / $sources.Count)
        $manifest.Results.Add((Export-EventSource $root $spec $index))
    }
    Write-Progress 'Exporting Windows events' -Completed
    $manifest.FinishedUTC = Get-UtcTimestamp
    $problems = @($manifest.Results | Where-Object {
        $_.Status -notin 'Collected','Empty' -or $_.ConfigError -or $_.CountError -or $_.FieldErrors
    })
    $manifest.Status = if ($problems.Count) { 'Partial' } else { 'Complete' }
    $manifest.Problems = $problems.Count
    $manifest.EventRecords = 0L
    foreach ($result in $manifest.Results) {
        if ($result.Kind -in 'Channel','Archive') { $manifest.EventRecords += $result.Records }
    }
    Save-CollectionReport $root $manifest
    if (-not $NoCompress) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = "$root.zip"
        [IO.Compression.ZipFile]::CreateFromDirectory($root, "$zip.partial")
        [IO.File]::Move("$zip.partial", $zip)
        Write-Host "ZIP SHA-256: $((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash)"
    }
    Write-Host "$($manifest.Status) - $($manifest.EventRecords) events saved, $($problems.Count) sources with errors. See Summary.html."
    if ($problems.Count) { return 2 }
    return 0
}

if ($MyInvocation.InvocationName -ne '.') {
    try { exit (Invoke-Collection) }
    catch {
        [Console]::Error.WriteLine("Collection failed: $($_.Exception.Message)")
        exit 1
    }
}
