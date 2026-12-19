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
.EXAMPLE
    .\Collect-WindowsTriage.ps1 -OutputPath E:\Evidence -ShadowCopy -EncryptToCertificate .\triage.cer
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
    [switch]$NoEvtx,
    [switch]$ShadowCopy,
    [string]$EncryptToCertificate,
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

function Save-NativeEventLog([string]$Source, [bool]$IsLive, [string]$Destination) {
    # Archives are closed files and are copied byte for byte. Live channels are
    # exported by the event log service, which can include events newer than
    # the rendered export.
    if (-not $IsLive) {
        [IO.File]::Copy($Source, $Destination, $false)
        return
    }
    $ErrorActionPreference = 'Continue'
    $output = & wevtutil.exe epl $Source $Destination 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw ('wevtutil exited with {0}: {1}' -f $LASTEXITCODE, ($output | Out-String).Trim())
    }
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
        TimeCreatedUTC = $(if ($null -ne $time) { $time.ToUniversalTime().ToString('o') })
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
    $result.EvtxError = $null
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
    # Keep a native copy for EVTX tools. A failure here leaves the rendered
    # export in place and is reported separately.
    if (-not $NoEvtx -and $result.Status -ne 'Empty') {
        $native = "$base.evtx"
        $nativePath = Join-Path $Root $native
        try {
            Save-NativeEventLog $Spec.Source $isLive $nativePath
            $paths += $native
        } catch {
            $result.EvtxError = $_.Exception.Message
            if (Test-Path -LiteralPath $nativePath) { Remove-Item -LiteralPath $nativePath -Force }
        }
    }
    foreach ($path in $paths) { $result.Files += Get-EvidenceFile $Root $path }
    return $result
}

function ConvertTo-UtcText($Value) {
    if ($Value -is [DateTime]) { $Value.ToUniversalTime().ToString('o') }
}

function Get-TriageUserProfiles {
    # Ordinary user profiles. Names are made safe and unique for use in paths.
    $seen = @{}
    foreach ($entry in @(Get-CimInstance Win32_UserProfile)) {
        if ($entry.Special -or -not $entry.LocalPath) { continue }
        $name = ([IO.Path]::GetFileName($entry.LocalPath.TrimEnd('\'))) -replace '[^A-Za-z0-9_.-]', '_'
        if (-not $name -or $seen.ContainsKey($name)) { $name = "$name-$($entry.SID)" }
        $seen[$name] = $true
        [ordered]@{ SID = $entry.SID; Path = $entry.LocalPath; Loaded = [bool]$entry.Loaded; Name = $name }
    }
}

function Get-RegistryHiveRoots {
    # HKLM and every user hive loaded now. Hives of signed-out users are not
    # loaded, so their keys appear only in the saved NTUSER.DAT files.
    'HKEY_LOCAL_MACHINE'
    foreach ($key in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS')) {
        if ($key.PSChildName -notlike '*_Classes') { "HKEY_USERS\$($key.PSChildName)" }
    }
}

function Get-RegistryValueRows([string]$Path) {
    $key = Get-Item -LiteralPath "Registry::$Path" -ErrorAction SilentlyContinue
    if (-not $key) { return }
    foreach ($name in $key.GetValueNames()) {
        $value = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
        [ordered]@{ Key = $Path; Name = $name; Value = (@($value) -join '; ') }
    }
}

function Get-FileRow([IO.FileInfo]$File) {
    $hash = $null
    try { $hash = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash }
    catch { Write-Error -ErrorRecord $_ }
    [ordered]@{
        Path = $File.FullName; Bytes = $File.Length; SHA256 = $hash
        CreatedUTC = ConvertTo-UtcText $File.CreationTimeUtc; ModifiedUTC = ConvertTo-UtcText $File.LastWriteTimeUtc
    }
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
        ProcessImages = {
            # Hash and check the signature of each running executable once.
            $byPath = [ordered]@{}
            foreach ($process in @(Get-CimInstance Win32_Process)) {
                if (-not $process.ExecutablePath) { continue }
                if (-not $byPath.Contains($process.ExecutablePath)) { $byPath[$process.ExecutablePath] = [Collections.Generic.List[int]]::new() }
                $byPath[$process.ExecutablePath].Add([int]$process.ProcessId)
            }
            foreach ($path in $byPath.Keys) {
                try {
                    $row = Get-FileRow ([IO.FileInfo]$path)
                    $signature = Get-AuthenticodeSignature -LiteralPath $path
                    $row.ProcessIds = $byPath[$path].ToArray()
                    $row.SignatureStatus = [string]$signature.Status
                    $row.Signer = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject }
                    $row.IsOSBinary = $signature.IsOSBinary
                    $row
                } catch { Write-Error -ErrorRecord $_ }
            }
        }
        SmbSessions = { Get-SmbSession | Select-Object ClientComputerName, ClientUserName, Dialect, NumOpens, SecondsExists, SecondsIdle }
        SmbOpenFiles = { Get-SmbOpenFile | Select-Object ClientComputerName, ClientUserName, Path, ShareRelativePath }
        SmbConnections = { Get-SmbConnection | Select-Object ServerName, ShareName, UserName, Dialect, NumOpens }
        SmbShares = {
            Get-SmbShare | Select-Object Name, Path, Description, ScopeName, CurrentUsers,
                @{n='ShareType';e={[string]$_.ShareType}}, @{n='Special';e={[bool]$_.Special}}
        }
        Services = { Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName }
        Drivers = { Get-CimInstance Win32_SystemDriver | Select-Object Name, DisplayName, State, StartMode, ServiceType, PathName }
        ScheduledTasks = {
            Get-ScheduledTask | ForEach-Object {
                [ordered]@{
                    Name = $_.TaskName; Path = $_.TaskPath; State = [string]$_.State; User = $_.Principal.UserId
                    Actions = @($_.Actions | Select-Object Execute, Arguments, WorkingDirectory, ClassId)
                }
            }
        }
        Startup = { Get-CimInstance Win32_StartupCommand | Select-Object Name, Location, Command, User }
        RunKeys = {
            # Read the keys directly. Win32_StartupCommand skips some of them.
            $keys = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
                'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
            foreach ($root in @(Get-RegistryHiveRoots)) {
                foreach ($key in $keys) { Get-RegistryValueRows "$root\$key" }
            }
            Get-RegistryValueRows 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' |
                Where-Object { $_.Name -in 'Shell','Userinit','Taskman','AppSetup' }
        }
        StartupFolders = {
            $folders = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
            foreach ($user in @(Get-TriageUserProfiles)) {
                $folders += Join-Path $user.Path 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
            }
            foreach ($folder in $folders) {
                if (-not [IO.Directory]::Exists($folder)) { continue }
                foreach ($file in @(Get-ChildItem -LiteralPath $folder -File -Force)) { Get-FileRow $file }
            }
        }
        WmiPersistence = {
            foreach ($class in '__EventFilter','__EventConsumer','__FilterToConsumerBinding') {
                foreach ($item in @(Get-CimInstance -Namespace root/subscription -ClassName $class)) {
                    $row = [ordered]@{ Class = $item.CimClass.CimClassName }
                    foreach ($name in 'Name','Query','QueryLanguage','EventNamespace','CommandLineTemplate','ExecutablePath',
                        'WorkingDirectory','ScriptingEngine','ScriptFileName','ScriptText','Filter','Consumer','CreatorSID') {
                        $property = $item.CimInstanceProperties[$name]
                        if ($property -and $null -ne $property.Value) {
                            $value = $property.Value
                            if ($value -is [byte[]]) {
                                try { $value = [Security.Principal.SecurityIdentifier]::new($value, 0).Value } catch { $value = [Convert]::ToBase64String($value) }
                            }
                            $row[$name] = [string]$value
                        }
                    }
                    $row
                }
            }
        }
        BitsJobs = {
            Get-BitsTransfer -AllUsers | ForEach-Object {
                [ordered]@{
                    DisplayName = $_.DisplayName; Description = $_.Description; JobState = [string]$_.JobState
                    TransferType = [string]$_.TransferType; Owner = $_.OwnerAccount; CreatedUTC = ConvertTo-UtcText $_.CreationTime
                    Files = @($_.FileList | Select-Object RemoteName, LocalName)
                }
            }
        }
        InstalledSoftware = {
            $keys = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
            foreach ($root in @(Get-RegistryHiveRoots)) {
                foreach ($key in $keys) {
                    foreach ($entry in @(Get-ChildItem -LiteralPath "Registry::$root\$key" -ErrorAction SilentlyContinue)) {
                        $row = [ordered]@{ Key = "$root\$key\$($entry.PSChildName)" }
                        foreach ($name in 'DisplayName','DisplayVersion','Publisher','InstallDate','InstallLocation','UninstallString') {
                            $row[$name] = $entry.GetValue($name)
                        }
                        $row
                    }
                }
            }
        }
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

function Copy-ArtifactFile([string]$Source, [string]$Root, [string]$RelativePath) {
    # Copy without overwriting and keep the source times on the copy so that
    # the ZIP carries them. The manifest records them as well.
    $target = Join-Path $Root $RelativePath
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
    $info = [IO.FileInfo]::new($Source)
    $created = $info.CreationTimeUtc
    $modified = $info.LastWriteTimeUtc
    [IO.File]::Copy($Source, $target, $false)
    try { [IO.File]::SetLastWriteTimeUtc($target, $modified) } catch { }
    [ordered]@{
        Path = $RelativePath; SourcePath = $Source
        SourceCreatedUTC = ConvertTo-UtcText $created; SourceModifiedUTC = ConvertTo-UtcText $modified
    }
}

function Copy-ArtifactDirectory([string]$Source, [string]$Filter, [string]$Root, [string]$RelativePath, [switch]$Recurse) {
    # A missing folder is normal, for example a user who never ran PowerShell.
    if (-not [IO.Directory]::Exists($Source)) { return }
    $prefix = $Source.TrimEnd('\', '/')
    foreach ($file in @(Get-ChildItem -LiteralPath $Source -File -Force -Filter $Filter -Recurse:$Recurse)) {
        $relative = $file.FullName.Substring($prefix.Length).TrimStart('\', '/') -replace '\\', '/'
        try { Copy-ArtifactFile $file.FullName $Root "$RelativePath/$relative" }
        catch { Write-Error -ErrorRecord $_ }
    }
}

function Save-RegistryHive([string]$Key, [string]$Root, [string]$RelativePath) {
    # reg save reads hives that Windows keeps open, including loaded user hives.
    $target = Join-Path $Root $RelativePath
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
    $ErrorActionPreference = 'Continue'
    $output = & reg.exe save $Key $target /y 2>&1
    if ($LASTEXITCODE -ne 0) {
        if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
        throw ('reg save {0} exited with {1}: {2}' -f $Key, $LASTEXITCODE, ($output | Out-String).Trim())
    }
    [ordered]@{ Path = $RelativePath; SourcePath = $Key; SourceCreatedUTC = $null; SourceModifiedUTC = $null }
}

function New-TriageShadowCopy {
    $volume = "$env:SystemDrive\"
    $created = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $volume; Context = 'ClientAccessible' }
    if ($created.ReturnValue -ne 0) { throw "Shadow copy of $volume failed with code $($created.ReturnValue)." }
    $instance = Get-CimInstance Win32_ShadowCopy -Filter "ID='$($created.ShadowID)'"
    if (-not $instance) { throw "Shadow copy $($created.ShadowID) was created but could not be found." }
    [ordered]@{ Id = $created.ShadowID; Device = $instance.DeviceObject.TrimEnd('\'); Instance = $instance }
}

function Remove-TriageShadowCopy($Shadow) {
    Remove-CimInstance -InputObject $Shadow.Instance
}

function Get-ArtifactPlan {
    # Each step receives the evidence root and its own folder, returns one
    # entry per saved file, and reports item failures without stopping.
    $plan = [ordered]@{
        Registry = {
            param($Root, $Base)
            foreach ($hive in 'SYSTEM','SOFTWARE','SAM','SECURITY') {
                try { Save-RegistryHive "HKLM\$hive" $Root "$Base/$hive" } catch { Write-Error -ErrorRecord $_ }
            }
            $users = @()
            try { $users = @(Get-TriageUserProfiles) } catch { Write-Error -ErrorRecord $_ }
            foreach ($user in $users) {
                $folder = "$Base/Users/$($user.Name)"
                if ($user.Loaded) {
                    # Hives of signed-in users are locked, so save them from the registry.
                    try { Save-RegistryHive "HKU\$($user.SID)" $Root "$folder/NTUSER.DAT" } catch { Write-Error -ErrorRecord $_ }
                    if (Test-Path -LiteralPath "Registry::HKEY_USERS\$($user.SID)_Classes") {
                        try { Save-RegistryHive "HKU\$($user.SID)_Classes" $Root "$folder/UsrClass.dat" } catch { Write-Error -ErrorRecord $_ }
                    }
                    continue
                }
                # Hives of signed-out users are closed files. Keep their transaction logs.
                foreach ($pair in @(
                    @('', 'NTUSER.DAT*'),
                    @('AppData\Local\Microsoft\Windows', 'UsrClass.dat*')
                )) {
                    $source = if ($pair[0]) { Join-Path $user.Path $pair[0] } else { $user.Path }
                    if (-not [IO.Directory]::Exists($source)) { continue }
                    foreach ($file in @(Get-ChildItem -LiteralPath $source -File -Force -Filter $pair[1])) {
                        try { Copy-ArtifactFile $file.FullName $Root "$folder/$($file.Name)" } catch { Write-Error -ErrorRecord $_ }
                    }
                }
            }
        }
        Prefetch = {
            param($Root, $Base)
            Copy-ArtifactDirectory (Join-Path $env:SystemRoot 'Prefetch') '*.pf' $Root $Base
        }
        PowerShellHistory = {
            param($Root, $Base)
            foreach ($user in @(Get-TriageUserProfiles)) {
                $source = Join-Path $user.Path 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'
                Copy-ArtifactDirectory $source '*.txt' $Root "$Base/$($user.Name)"
            }
        }
        RecentFiles = {
            # LNK files and jump lists, including AutomaticDestinations and CustomDestinations.
            param($Root, $Base)
            foreach ($user in @(Get-TriageUserProfiles)) {
                $source = Join-Path $user.Path 'AppData\Roaming\Microsoft\Windows\Recent'
                Copy-ArtifactDirectory $source '*' $Root "$Base/$($user.Name)" -Recurse
            }
        }
    }
    if ($ShadowCopy) {
        $plan.ShadowCopy = {
            # Files that Windows keeps locked. The shadow copy is removed afterwards.
            param($Root, $Base)
            $shadow = New-TriageShadowCopy
            try {
                foreach ($relative in 'Windows\AppCompat\Programs\Amcache.hve', 'Windows\AppCompat\Programs\Amcache.hve.LOG1',
                    'Windows\AppCompat\Programs\Amcache.hve.LOG2', 'Windows\System32\sru\SRUDB.dat') {
                    $source = "$($shadow.Device)\$relative"
                    if (-not [IO.File]::Exists($source)) { continue }
                    try { Copy-ArtifactFile $source $Root "$Base/$([IO.Path]::GetFileName($relative))" } catch { Write-Error -ErrorRecord $_ }
                }
            } finally { Remove-TriageShadowCopy $shadow }
        }
    }
    $plan
}

function Export-Artifact($Root, $Name, [scriptblock]$Collect) {
    $result = New-SourceResult 'Artifact' $Name
    $result.ErrorCount = 0
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $Collect $Root "Artifacts/$Name" 2>&1)
        $ErrorActionPreference = 'Stop'
    } catch {
        $ErrorActionPreference = 'Stop'
        $result.Status = 'Failed'
        $result.Error = $_.Exception.Message
        $result.ErrorCount = 1
        $result.FinishedUTC = Get-UtcTimestamp
        return $result
    }
    $errors = @($output | Where-Object { $_ -is [Management.Automation.ErrorRecord] })
    $items = @($output | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] })
    if ($errors.Count) {
        $result.ErrorCount = $errors.Count
        $result.Error = (@($errors | ForEach-Object { $_.Exception.Message } | Select-Object -Unique -First 5)) -join ' / '
    }
    foreach ($item in $items) {
        $file = Get-EvidenceFile $Root $item.Path
        foreach ($key in 'SourcePath','SourceCreatedUTC','SourceModifiedUTC') { $file[$key] = $item[$key] }
        $result.Files += $file
    }
    $result.Records = $items.Count
    $result.Status = if ($items.Count -and $errors.Count) { 'Partial' } elseif ($errors.Count) { 'Failed' } elseif ($items.Count) { 'Collected' } else { 'Empty' }
    $result.FinishedUTC = Get-UtcTimestamp
    return $result
}

function Get-EncryptionCertificate([string]$Path) {
    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($resolved)
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
    if (-not $rsa) { throw 'The encryption certificate must hold an RSA public key.' }
    if ($rsa.ExportParameters($false).Modulus.Length * 8 -lt 2048) { throw 'The encryption certificate key must be at least 2048 bits.' }
    $certificate
}

function Protect-TriageFile([string]$Path, [string]$Destination, $Certificate) {
    # Format: "TRIAGE01", thumbprint, RSA-OAEP-SHA256 wrapped keys, IV,
    # AES-256-CBC ciphertext, then HMAC-SHA256 over everything before it.
    # Unprotect-TriageArchive.ps1 reverses it.
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
    $keys = [byte[]]::new(64)
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $aes = [Security.Cryptography.Aes]::Create()
    $hmac = $output = $plain = $null
    try {
        $random.GetBytes($keys)
        $wrapped = $rsa.Encrypt($keys, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
        $aes.KeySize = 256
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = [byte[]]$keys[0..31]
        $aes.GenerateIV()
        $hmac = [Security.Cryptography.HMACSHA256]::new([byte[]]$keys[32..63])
        $thumbprint = [Text.Encoding]::ASCII.GetBytes($Certificate.Thumbprint)
        $header = [IO.MemoryStream]::new()
        $writer = [IO.BinaryWriter]::new($header)
        $writer.Write([Text.Encoding]::ASCII.GetBytes('TRIAGE01'))
        $writer.Write([int]$thumbprint.Length); $writer.Write($thumbprint)
        $writer.Write([int]$wrapped.Length); $writer.Write($wrapped)
        $writer.Write($aes.IV)
        $writer.Flush()
        $output = [IO.FileStream]::new($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        # The MAC stream passes bytes through unchanged while hashing them.
        $mac = [Security.Cryptography.CryptoStream]::new($output, $hmac, [Security.Cryptography.CryptoStreamMode]::Write)
        $bytes = $header.ToArray()
        $mac.Write($bytes, 0, $bytes.Length)
        $cipher = [Security.Cryptography.CryptoStream]::new($mac, $aes.CreateEncryptor(), [Security.Cryptography.CryptoStreamMode]::Write)
        $plain = [IO.File]::OpenRead($Path)
        $plain.CopyTo($cipher)
        # Flushing the outer stream also finalizes the MAC stream beneath it.
        $cipher.FlushFinalBlock()
        $tag = $hmac.Hash
        $output.Write($tag, 0, $tag.Length)
        $output.Flush()
        $cipher.Dispose()
    } finally {
        [Array]::Clear($keys, 0, $keys.Length)
        if ($plain) { $plain.Dispose() }
        if ($output) { $output.Dispose() }
        if ($hmac) { $hmac.Dispose() }
        $aes.Dispose()
        $random.Dispose()
    }
}

function New-EvidenceZip([string]$Source, [string]$Destination) {
    # ZipFile.CreateFromDirectory in Windows PowerShell 5.1 stores names with
    # backslashes, which other unzip tools treat as part of the file name.
    # Write each entry with forward slashes, as the ZIP format requires.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $prefix = $Source.TrimEnd('\', '/').Length + 1
    $stream = [IO.FileStream]::new($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite)
    try {
        $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($file in @(Get-ChildItem -LiteralPath $Source -File -Recurse -Force | Sort-Object FullName)) {
                $name = $file.FullName.Substring($prefix) -replace '\\', '/'
                $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $name, [IO.Compression.CompressionLevel]::Optimal)
            }
        } finally { $archive.Dispose() }
    } finally { $stream.Dispose() }
}

function Save-CollectionReport($Root, $Manifest) {
    $rows = foreach ($item in $Manifest.Results) {
        [pscustomobject]@{
            Type = $item.Kind; Source = $item.Source; Status = $item.Status
            Expected = $item.StartCount; Saved = $item.Records; Skipped = $item.SkippedRecords
            MissingMessages = $item.MissingMessages; FieldErrors = $item.FieldErrors; Files = ($item.Files.Path -join ', ')
            Notes = (@($item.Error, $item.CountError, $item.ConfigError, $(if ($item.EvtxError) { "EVTX: $($item.EvtxError)" })) | Where-Object { $_ }) -join ' / '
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
    if ($ShadowCopy -and $Profile -ne 'Full') { throw '-ShadowCopy needs the Full profile.' }
    $certificate = $null
    if ($EncryptToCertificate) {
        if ($NoCompress) { throw 'Encryption applies to the ZIP. Remove -NoCompress.' }
        $certificate = Get-EncryptionCertificate $EncryptToCertificate
    }
    # Name the run after the host and UTC start time. Add a counter only if a
    # run from the same second already exists.
    $folder = '{0}-{1}' -f [Environment]::MachineName, [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $root = Join-Path $destination.FullName $folder
    $suffix = 1
    while (@($root, "$root.zip", "$root.zip.partial", "$root.zip.enc", "$root.zip.enc.partial" | Where-Object { Test-Path -LiteralPath $_ }).Count) {
        $suffix++
        $root = Join-Path $destination.FullName "$folder-$suffix"
    }
    if ($root.Length -gt 135) { throw 'Use a shorter evidence path for Windows PowerShell compatibility.' }
    $null = New-Item -ItemType Directory -Path $root
    [IO.File]::WriteAllText((Join-Path $root 'INCOMPLETE'), 'Collection did not finalize.', $utf8)
    Write-Host "Evidence directory: $root"
    $null = [IO.Directory]::CreateDirectory((Join-Path $root 'EventLogs'))
    $manifest = [ordered]@{
        Version = '1.1'; ScriptSHA256 = (Get-FileHash -LiteralPath $collectorFile -Algorithm SHA256).Hash
        Computer = [Environment]::MachineName; Operator = $operator; Examiner = $Examiner; CaseId = $CaseId
        PowerShell = $PSVersionTable.PSVersion.ToString(); TimeZone = [TimeZoneInfo]::Local.Id
        StartedUTC = Get-UtcTimestamp; FinishedUTC = $null
        Profile = $Profile; Format = $Format; IncludeMessages = -not $NoMessage
        RequestedChannels = $Channel; ScanArchives = -not $SkipArchives; ExtraArchiveDirectories = $ArchiveDirectory
        NativeEvtx = -not $NoEvtx; ShadowCopy = [bool]$ShadowCopy
        EncryptedTo = $(if ($certificate) { $certificate.Thumbprint })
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
        # Copy file artifacts before the event log export starts many processes.
        $null = [IO.Directory]::CreateDirectory((Join-Path $root 'Artifacts'))
        $artifacts = Get-ArtifactPlan
        foreach ($name in $artifacts.Keys) {
            Write-Progress 'Copying artifacts' -Status $name
            $manifest.Results.Add((Export-Artifact $root $name $artifacts[$name]))
        }
        Write-Progress 'Copying artifacts' -Completed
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
        $_.Status -notin 'Collected','Empty' -or $_.ConfigError -or $_.CountError -or $_.FieldErrors -or $_.EvtxError
    })
    $manifest.Status = if ($problems.Count) { 'Partial' } else { 'Complete' }
    $manifest.Problems = $problems.Count
    $manifest.EventRecords = 0L
    foreach ($result in $manifest.Results) {
        if ($result.Kind -in 'Channel','Archive') { $manifest.EventRecords += $result.Records }
    }
    Save-CollectionReport $root $manifest
    if (-not $NoCompress) {
        $zip = "$root.zip"
        New-EvidenceZip $root "$zip.partial"
        [IO.File]::Move("$zip.partial", $zip)
        Write-Host "ZIP SHA-256: $((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash)"
        if ($certificate) {
            # The evidence folder stays in place. Only the transportable ZIP is replaced.
            $encrypted = "$zip.enc"
            Protect-TriageFile $zip "$encrypted.partial" $certificate
            [IO.File]::Move("$encrypted.partial", $encrypted)
            [IO.File]::Delete($zip)
            Write-Host "Encrypted ZIP SHA-256: $((Get-FileHash -LiteralPath $encrypted -Algorithm SHA256).Hash)"
        }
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
