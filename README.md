# Windows triage collector

Copy **Collect-WindowsTriage.ps1** to an authorized Windows host. The script targets
Windows PowerShell 5.1 and built-in Windows components. It needs no third-party
modules, internet access, or companion files. It performs live triage. Running it
creates processes and can generate new events on the host.

The repository also holds two optional helpers:

| Script | Use |
| --- | --- |
| **Invoke-RemoteTriage.ps1** | Runs the collector on remote hosts over PowerShell remoting and brings the ZIP back. See [Remote runs](#remote-runs). |
| **Unprotect-TriageArchive.ps1** | Decrypts a `.zip.enc` file on the analysis machine. See [Encrypted output](#encrypted-output). |

## First run

Use an elevated 64-bit Windows PowerShell console on a 64-bit machine. Choose a
short, existing directory on a trusted, access-controlled evidence volume. Replace
`E:\Evidence` with that directory. Check capacity first. JSON and text can take
considerably more space than the source logs, and the Full profile also keeps
native EVTX copies, registry hives and other files. Commands, task arguments,
events and the SAM and SECURITY hives can contain passwords, password hashes,
tokens and personal information.

Run a small check on a test machine first.

```powershell
.\Collect-WindowsTriage.ps1 -OutputPath E:\Evidence -Profile EventLogs -Channel System -SkipArchives
$LASTEXITCODE
```

For **all registered channels and automatic archives**, run one of these.

One JSON object per line, one file per source:

```powershell
.\Collect-WindowsTriage.ps1 -OutputPath E:\Evidence -Profile EventLogs
```

Human-readable text:

```powershell
.\Collect-WindowsTriage.ps1 -OutputPath E:\Evidence -Profile EventLogs -Format TXT
```

For **system snapshots, file artifacts and all event logs**, use the default Full profile.

```powershell
.\Collect-WindowsTriage.ps1 -OutputPath E:\Evidence -CaseId IR-001 -Examiner 'Analyst 1'

# Also copy locked files (Amcache, SRUM) through a temporary shadow copy,
# and encrypt the ZIP to an analyst certificate
.\Collect-WindowsTriage.ps1 -OutputPath E:\Evidence -ShadowCopy -EncryptToCertificate E:\triage.cer
```

Each run creates a folder named after the host and UTC start time, such as
`WS-0142-20261219T184500Z`, and then a ZIP of it with the same name, such as
`WS-0142-20261219T184500Z.zip`. If a run from the same second already exists, a
counter such as `-2` is added. The case ID is stored in the manifest, not the name.
Record the printed manifest and ZIP SHA-256 values separately in the case
notes. Check the exit code immediately and review **Summary.html** offline. The script does not upload results.

| Exit code | Meaning |
| --- | --- |
| 0 | Requested sources completed without detected collection errors. Check missing messages and scope. |
| 2 | Partial collection. Review failed reads, missing metadata, field errors and unavailable snapshots. Usable files were retained. |
| 1 | Fatal error, such as invalid input, a write failure or failed ZIP creation. Check the console and any output directory. |

An **INCOMPLETE** file or missing **Manifest.json** means collection did not
finalize. A ZIP failure after finalization leaves the original collection intact.
A file ending in `.zip.partial` is unfinished.

## Expected output

A Full run prints lines like these. The hashes, counts and names will differ.

```text
Destination free space: 412.37 GiB
Evidence directory: E:\Evidence\WS-0142-20261219T184500Z
Manifest SHA-256: 9F489CEA67621DC17C7BAE5CBC8296B7B8BA26F905922FD27389562667F1351E
ZIP SHA-256: 39C4DACD5E35D19FEEE175533E2944AB92F122937C56F2274142F23A0007E926
Partial - 1843207 events saved, 4 sources with errors. See Summary.html.
```

The first line appears only when Windows reports free space for the drive. The
ZIP line is absent with `-NoCompress`. With `-EncryptToCertificate` an
`Encrypted ZIP SHA-256` line follows the ZIP line. The last line starts with `Complete` when
nothing failed, and the exit code is 0 for Complete and 2 for Partial.

The evidence directory then holds:

```text
E:\Evidence\
├── WS-0142-20261219T184500Z\
│   ├── Manifest.json                 Run details, per-source results and file hashes
│   ├── Summary.html                  One table row per source, for review offline
│   ├── Snapshots\                    Full profile only, one JSON array per snapshot
│   │   ├── Processes.json
│   │   ├── TCP.json
│   │   ├── UDP.json
│   │   ├── DNS.json
│   │   ├── Neighbors.json
│   │   ├── Routes.json
│   │   ├── Addresses.json
│   │   ├── Sessions.json
│   │   ├── OperatingSystem.json
│   │   ├── ProcessImages.json        SHA-256 and signature of each running executable
│   │   ├── SmbSessions.json
│   │   ├── SmbOpenFiles.json
│   │   ├── SmbConnections.json
│   │   ├── SmbShares.json
│   │   ├── Services.json
│   │   ├── Drivers.json
│   │   ├── ScheduledTasks.json
│   │   ├── Startup.json
│   │   ├── RunKeys.json
│   │   ├── StartupFolders.json
│   │   ├── WmiPersistence.json
│   │   ├── BitsJobs.json
│   │   ├── InstalledSoftware.json
│   │   ├── LocalUsers.json
│   │   ├── LocalGroups.json
│   │   ├── UserProfiles.json
│   │   ├── Defender.json
│   │   ├── DefenderDetections.json
│   │   ├── FirewallProfiles.json
│   │   └── Hosts.json
│   ├── Artifacts\                    Full profile only, copied files
│   │   ├── Registry\
│   │   │   ├── SYSTEM, SOFTWARE, SAM, SECURITY
│   │   │   └── Users\<profile>\NTUSER.DAT, UsrClass.dat
│   │   ├── Prefetch\*.pf
│   │   ├── PowerShellHistory\<profile>\ConsoleHost_history.txt
│   │   ├── RecentFiles\<profile>\   LNK files, AutomaticDestinations, CustomDestinations
│   │   └── ShadowCopy\               With -ShadowCopy: Amcache.hve (+ logs), SRUDB.dat
│   └── EventLogs\                    Numbered in the order read, rendered and native files
│       ├── 00001-Application.jsonl
│       ├── 00001-Application.evtx
│       ├── 00007-HardwareEvents.jsonl
│       ├── 00007-HardwareEvents.evtx
│       ├── ...
│       ├── 00412-Microsoft-Windows-PowerShell_Operational.jsonl
│       ├── 00412-Microsoft-Windows-PowerShell_Operational.evtx
│       ├── ...
│       ├── 01104-System.jsonl
│       ├── 01104-System.evtx
│       ├── ...
│       ├── 01187-Archive-Security-2026-12-01-08-15-22-123.jsonl
│       └── 01187-Archive-Security-2026-12-01-08-15-22-123.evtx
└── WS-0142-20261219T184500Z.zip      The same folder, zipped after collection
                                      (.zip.enc instead with -EncryptToCertificate)
```

Live channels come first in alphabetical order, then archives. Characters other
than letters, digits, `_`, `.` and `-` become `_`, so the channel
`Microsoft-Windows-PowerShell/Operational` is saved as
`Microsoft-Windows-PowerShell_Operational`. Numbers have gaps because empty
channels and channels that could not be read have no file. A snapshot that
failed outright, such as Defender on a host without it, has no file either.
`-Format TXT` writes `.txt` files, `-Format JSON` writes `.json` files, and
`-Format Both` writes a `.jsonl` and a `.txt` file per source. Each source that
had events also gets a native `.evtx` copy unless `-NoEvtx` is given. The
EventLogs profile has no Snapshots or Artifacts folder.

Each line of a `.jsonl` file is one event, shown wrapped here:

```json
{"TimeCreatedUTC":"2026-12-19T18:32:05.1234567Z","Computer":"WS-0142.corp.example",
 "Channel":"System","Provider":"Service Control Manager","EventID":7045,"RecordID":48213,
 "Level":4,"ProcessID":812,"ThreadID":9020,
 "Message":"A service was installed in the system. ...",
 "EventData":[{"Name":"ServiceName","Value":"ExampleSvc"},{"Name":"ImagePath","Value":"C:\\Temp\\svc.exe"}],
 "FieldError":null,"Xml":"<Event xmlns=...>...</Event>"}
```

Each source has an entry under `Results` in **Manifest.json**:

```json
{
  "Kind": "Channel", "Source": "System",
  "StartedUTC": "2026-12-19T18:46:10.0000000Z", "FinishedUTC": "2026-12-19T18:46:52.0000000Z",
  "Status": "Collected", "Records": 48213, "Error": null,
  "Files": [{ "Path": "EventLogs/01104-System.jsonl", "Bytes": 98123456, "SHA256": "..." }],
  "Enabled": true, "LogPath": "C:\\Windows\\System32\\Winevt\\Logs\\System.evtx", "ConfigError": null,
  "StartCount": 48213, "CountError": null, "MissingMessages": 0, "FieldErrors": 0,
  "SkippedRecords": 0, "FirstRecordID": 1, "LastRecordID": 48213, "EvtxError": null
}
```

`Status` is one of Collected, Empty, Partial, Denied or Failed. Snapshot entries
have `Kind` set to `Snapshot` and also carry `ErrorCount`. Artifact entries have
`Kind` set to `Artifact`, carry `ErrorCount`, count copied files in `Records`,
and give each file its `SourcePath` (a file path or a registry key) and the
source's `SourceCreatedUTC` and `SourceModifiedUTC` where available.

## Options

| Option | Behavior |
| --- | --- |
| `-Format JSONL` | Default. UTF-8, one event per line. Good for streaming large logs. |
| `-Format JSON` | One JSON array per source. An interruption can leave an unclosed array. |
| `-Format TXT` | Labeled text with the message, event data and XML. Messages can span lines. |
| `-Format Both` | JSONL and TXT together. |
| `-NoMessage` | Skip message rendering to reduce work. Preserve event fields and XML. |
| `-Channel System,Security` | Select exact live channel names. Archive discovery remains independent. |
| `-SkipArchives` | Omit archive discovery. |
| `-NoEvtx` | Skip the native `.evtx` copies. Only the rendered files are written. |
| `-ShadowCopy` | Full profile only. Create a temporary Volume Shadow Copy of the system drive, copy Amcache and SRUM from it, then delete it. This writes to the host's shadow storage. |
| `-EncryptToCertificate E:\triage.cer` | Encrypt the ZIP to the RSA public key in a certificate file (2048 bits or more). The plaintext ZIP is replaced by a `.zip.enc`. The evidence folder stays unencrypted. |
| `-ArchiveDirectory D:\SavedLogs` | Also read top-level `*.evtx` files from one or more supplied directories. Omit `-SkipArchives`. |
| `-NoCompress` | Skip the ZIP. By default a ZIP is created next to the folder after collection finishes. Allow space for both. The ZIP is unencrypted. `-Compress` is still accepted and does nothing extra. |
| `-CaseId`, `-Examiner` | Optional labels stored in the manifest. The executing account is recorded separately. |

## What to check

**EventLogs/** holds rendered exports from [registered channels](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.eventlogsession.getlognames?view=netframework-4.8.1)
including disabled channels with readable retained events. The collector also
looks for [automatic archives](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1105)
matching `Archive-*.evtx` in the default Windows log directory and discovered
drive-letter EVTX directories. It excludes known active backing files. It does
not search the entire disk, enable, disable or clear channels, recover deleted
events. Some [analytic and debug channels](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-when-enabling-analytic-debug-event-log)
can be inaccessible while running.

Each event carries the provider, computer, channel, event and record IDs, UTC
time, level, process and thread IDs, message when available, and [event XML](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.eventlogrecord.toxml?view=netframework-4.8.1).
The ordered EventData array retains unnamed and repeated Data fields. Look in
Xml for provider-specific UserData. A missing message can reflect absent provider
resources. FieldError means XML extraction failed and the original XML string
was retained. Rendered exports cannot preserve EVTX file structure, so each source
with events also gets a native `.evtx` file for tools such as EvtxECmd, Hayabusa
and Chainsaw. Live channels are exported with `wevtutil epl` after the rendered
export finishes, so the native file can hold events newer than the last rendered
record. Archives are copied byte for byte. A failed native copy is reported in
`EvtxError`, marks the run Partial and leaves the rendered file in place.

**Manifest.json** maps numbered filenames to exact source channels or archive
paths, status, timing, counts, first and last saved record IDs, errors, sizes
and SHA-256 hashes. Empty live channels with a reported count of zero have no
output file. Treat record IDs as source-specific. Forwarded events can identify
a different machine or channel. Totals include archives and may contain duplicates.

Windows [live queries can include new events](https://learn.microsoft.com/en-us/windows/win32/wes/consuming-events).
The collector reads oldest first up to the count reported just before opening
each live channel. If the count is unavailable it checks a 15-minute limit
between reads. Archives are read to the end. A short read is reported. Rollover
can change the underlying records even when counts match. Collection times are
per source and depend on the host clock.

**Snapshots/** contains JSON arrays for processes, TCP and UDP endpoints,
DNS cache, neighbors, routes, IP addresses, logon sessions, OS and boot data,
services, scheduled tasks, startup entries, local users and groups, profiles,
Defender state and detections, firewall profiles and hosts file lines. Snapshots
are taken sequentially. Check process start times before correlating reused
process IDs. Missing providers such as Defender are reported individually.
If some items in a snapshot fail, the rows that were read are kept and the
snapshot is marked Partial with an error count. Logon sessions list their accounts.
The EventLogs profile skips these snapshots.

The persistence and lateral-movement snapshots are:

- **ProcessImages** hashes each running executable once and records its
  Authenticode status, signer and process IDs.
- **RunKeys** reads Run, RunOnce, RunOnceEx and policy Run keys under HKLM,
  WOW6432Node and every loaded user hive, plus Winlogon Shell and Userinit.
  Signed-out users' keys are only in their saved NTUSER.DAT.
- **StartupFolders** lists files in the common and per-user Startup folders with hashes.
- **WmiPersistence** lists event filters, consumers and bindings in
  `root\subscription`. A default SCM event log filter binding is normal.
- **SmbSessions**, **SmbOpenFiles**, **SmbConnections** and **SmbShares** show
  inbound sessions and files, outbound connections and shares.
- **BitsJobs**, **Drivers** and **InstalledSoftware** cover BITS transfers for
  all users, kernel drivers and uninstall entries from HKLM and loaded user hives.

**Artifacts/** holds copied files, taken after the snapshots and before the
event log export so the collector's own processes add as little as possible to
Prefetch:

- **Registry** saves SYSTEM, SOFTWARE, SAM and SECURITY with `reg save`. Signed-in
  users' NTUSER.DAT and UsrClass.dat are saved the same way, because Windows
  keeps them open. Signed-out users' hives are copied with their `.LOG1` and
  `.LOG2` transaction logs. Saved hives are clean copies without transaction logs.
- **Prefetch** copies `C:\Windows\Prefetch\*.pf`. **PowerShellHistory**
  (PSReadLine) and **RecentFiles** (LNK files and jump lists) are copied for
  each user profile.
- **ShadowCopy**, with `-ShadowCopy`, holds Amcache.hve with its logs and SRUDB.dat.

Copies never overwrite and keep the source modification time. The collector
does not copy `$MFT`, the USN journal, browser history or pagefiles, which need
raw disk access or a closed browser.

## Remote runs

`Invoke-RemoteTriage.ps1` runs the collector on one or more hosts over WinRM.
Keep it in the same folder as `Collect-WindowsTriage.ps1`. The account must be
a local administrator on each target.

```powershell
.\Invoke-RemoteTriage.ps1 -ComputerName WS-0142,WS-0143 -Destination E:\Evidence
.\Invoke-RemoteTriage.ps1 -ComputerName WS-0142 -Destination E:\Evidence `
    -EncryptToCertificate E:\triage.cer -CollectorArguments @{ CaseId = 'IR-001'; ShadowCopy = $true }
```

For each host it copies the collector to `-RemoteDirectory` (default
`C:\Windows\Temp\WindowsTriage`), runs it there, copies the ZIP back and compares
SHA-256 values computed on both ends. After a verified copy it deletes the
remote folder, ZIP, collector and certificate copy so hives and logs are not
left on the host. Use `-KeepRemoteCopy` to keep them. `-CollectorArguments`
passes any collector option except `OutputPath`, `NoCompress` and
`EncryptToCertificate`, which the runner sets itself. Only the public certificate
is sent to the host. Use `-Credential` and `-UseSSL` as needed. The script
returns one result per host and exits with 1 if any host failed, 2 if any
collection was partial, and 0 otherwise. Remote runs add WinRM logon and
PowerShell events on the target.

## Encrypted output

Create a key pair on the analysis machine, keep the private key there and give
the collector only the public certificate:

```powershell
$cert = New-SelfSignedCertificate -Subject 'CN=Triage evidence' -KeyAlgorithm RSA -KeyLength 3072 `
    -KeyUsage KeyEncipherment, DataEncipherment -CertStoreLocation Cert:\CurrentUser\My
Export-Certificate -Cert $cert -FilePath E:\triage.cer
$cert.Thumbprint
```

The `.zip.enc` file holds the certificate thumbprint, a random AES-256 key
wrapped with RSA-OAEP-SHA256, the AES-256-CBC ciphertext of the ZIP and an
HMAC-SHA256 tag over the whole file. Record the printed encrypted ZIP digest
with the manifest digest. To decrypt:

```powershell
.\Unprotect-TriageArchive.ps1 -Path .\WS-0142-20261219T184500Z.zip.enc -Thumbprint <thumbprint>
# or with an exported key: -PfxPath E:\triage.pfx (prompts for the password)
```

The tag is checked before anything is written, and the decrypted ZIP's SHA-256
is printed so it can be compared with the `ZIP SHA-256` line from the collection.
The evidence folder on the source host is not encrypted. Remove it once the
encrypted ZIP has been transferred and verified.

## Verify a transferred folder

Use an independent, trusted copy of the printed manifest digest. Replace the
folder and hash below. The check covers listed files. It does not detect extra
files or establish the trustworthiness of the source host.

```powershell
$root = 'E:\Evidence\HOST-20261219T120000Z'
$expected = 'paste the separately recorded manifest SHA-256 here'
$path = Join-Path $root 'Manifest.json'
if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected) {
    throw 'Manifest digest mismatch'
}
$report = Get-Content -Raw -Encoding UTF8 -LiteralPath $path | ConvertFrom-Json
$files = @($report.Summary) + @($report.Results | ForEach-Object { $_.Files })
foreach ($file in $files) {
    $path = Join-Path $root $file.Path
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash -ne $file.SHA256) {
        throw "Digest mismatch for $path"
    }
}
"Verified $($files.Count) files. Collection status was $($report.Status)."
```

## Validation before field use

Run `.\Test-WindowsTriage.ps1` for synthetic checks. The test intentionally
produces a partial run and a complete run. Use `.\Test-WindowsTriage.ps1 -WindowsSmoke`
on an elevated Windows test machine with a nonempty System log to also read the
real channel, parse the JSONL, compare counts and XML event IDs, check the native
EVTX copy and verify hashes.
This writes a temporary copy of the System events under the current user's temp
directory and removes the test directory on exit. Use test data.

The synthetic checks also cover artifact copying, native-copy failures, the
encrypted ZIP round trip and tamper detection. The real snapshot, `reg save`,
shadow copy and remote steps need Windows and are not covered by them.

Before operational deployment, exercise the Full profile on the target workstation
and server builds, including `-ShadowCopy` and a remote run, check the restricted channels and confirm results against a
known static archive. For a saved file, compare the exported record IDs with
`Get-WinEvent -Path D:\SavedLogs\sample.evtx -Oldest | Select-Object -ExpandProperty RecordId`.
