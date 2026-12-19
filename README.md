# NemesIIS Triage

PowerShell scanner for Windows servers and three IIS flaws from December 2026: **CVE-2026-142748 (NemesIIS, .NET
Framework / ASP.NET)**, **CVE-2026-105519 (IIS access bypass, Forms authentication)** and **CVE-2026-145705 (iis2bleed,
HTTP.sys)**. It reports exposure, patch status, pending restarts and, optionally, signs of compromise. What it cannot
determine is reported as UNKNOWN / CHECK MANUALLY, never guessed.

> [!NOTE]
> **Successor: [IceTriage NemesIIS](https://github.com/GitJump/IceTriage/tree/main/NemesIIS).** It covers the same three
> flaws, with fix tables reviewed against Microsoft's security update guide (MSRC; a few rows are still unverified), and
> adds an optional hunt for the EtherSnake backdoor. NemesIIS Triage 1.1.1 stays available here as it is.

> [!WARNING]
> **Disclaimer: read this before you use the script.**
>
> - This is a community tool, provided **"as is", without warranty of any kind** (MIT license). It is not a Microsoft
>   product and is not endorsed by Microsoft. You use it at your own risk.
> - The result is an **indication, not a guarantee**. The fix tables in the script (which build or KB fixes each CVE) are
>   provisional and have not been validated against Microsoft (MSRC). Before you rely on a result, check it against
>   Microsoft's security update guide and the server itself.
> - The threat hunt (`-ThreatHunt`, `-DeepHunt`) gives **leads for triage, not proof**. A finding does not prove a
>   compromise, and a clean result does not prove a clean server.
> - The script only reads, but it runs PowerShell remotely (WinRM) with administrator rights. **Scan only servers you are
>   authorised to scan**, and test on 2-3 servers before a wide rollout.
> - The output (HTML, CSV, JSON) contains server names, configuration, findings, command lines and IP addresses. Treat it as
>   sensitive and do not publish it.
> - NemesIIS Triage is maintained here. Report problems with it in this repository, not to Peter Schmidt.

## Credits and thanks

NemesIIS Triage is based on **[Invoke-NemesIISScan](https://github.com/peterschmidtdk/NemesIIS-Scan) 3.4 by
[Peter Schmidt](https://github.com/peterschmidtdk)** (MIT license). The checks, the fix logic, the report and the threat hunt
all start from Peter's work, and all credit for the original scanner goes to him.

**Thank you, Peter**, for writing and publishing the original scanner so quickly when these flaws were disclosed, and for
agreeing to this project.

- Developed by **Thomas Friis Poulsen ([GitJump](https://github.com/GitJump))**.
- Current version: **1.1.1** (`Invoke-NemesIISTriage.ps1`).
- Requires Windows PowerShell **5.1**. Remote targets need WinRM (5985/5986) and local administrator rights.

## Two tracks: NemesIIS Triage and Peter's Extended edition

Peter Schmidt continues his own scanner in [his repository](https://github.com/peterschmidtdk/NemesIIS-Scan): the original
Invoke-NemesIISScan 3.4 and an extended edition (NemesIIS Scan Extended 8.x), with more configuration checks, WinRM
options and a GUI launcher. NemesIIS Triage focuses on triage: evidence for each strong signal, servers sorted by evidence
strength, Defender for Endpoint queries per server and the blind spots of each hunt.

The two tracks exchange ideas and fixes, and both are actively developed. **Look at both and choose the one that
fits your needs.** The version numbers are independent: NemesIIS Triage 1.0.0 is not related to Extended 8.x.

## Screenshots

The HTML report of a run with `-ThreatHunt`. **All servers, findings, KB numbers and dates in these pictures are fictional
demo data.**

Overview: status, action tiles and the server table, with links to the evidence and to the Defender for Endpoint queries.

![Report overview](docs/report-overview.png)

Server details: fix status, patch install against last boot, threat hunt and the evidence table (also in `Evidence.csv`).

![Server details with hunt evidence](docs/report-evidence.png)

Follow-up queries for Microsoft Defender for Endpoint, each shown once with a copy button.

![Defender for Endpoint queries](docs/report-queries.png)

## How it works

Without switches the script runs the same checks as Peter's Invoke-NemesIISScan **3.4** and gives the same actions. Everything
this edition adds is opt-in via parameters. For background on the three vulnerabilities (affected versions, fixes and
workarounds), see [Peter's NemesIIS-Scan repository](https://github.com/peterschmidtdk/NemesIIS-Scan). Full help:

```powershell
Get-Help .\Invoke-NemesIISTriage.ps1 -Full
```

## Quick start

```powershell
# Default run
.\Invoke-NemesIISTriage.ps1 -ComputerName web01,web02

# Name patterns resolved in AD, fast scan, live report and a list of missing updates
.\Invoke-NemesIISTriage.ps1 -ComputerName 'web*' -Fast -PreCheck -LiveReport -ExportMissing -CsvDelimiter ';' -OpenReport

# All Windows servers in AD, threat hunt with deep hunt, live report and a list of missing updates
.\Invoke-NemesIISTriage.ps1 -DiscoverADServers -ThreatHunt -DeepHunt -LiveReport -ExportMissing
```

## Main options

| Parameter | Purpose |
|---|---|
| `-ComputerName` | Names and/or patterns (`*`, `?`) resolved in Active Directory (needs the ActiveDirectory module) |
| `-DiscoverADServers` | All enabled Windows Server computer objects in AD (optionally below `-SearchBase`) |
| `-Fast`, `-PreCheck`, `-SkipStale` | Shorter run time |
| `-ThreatHunt` | Signs of compromise. Strong signals give `INVESTIGATE`; see "Hunt evidence" below |
| `-DeepHunt` | Every `-ThreatHunt` check plus a bounded deeper hunt (logs, web files in all virtual directories, coverage table) |
| `-HuntIgnoreClient` | With a hunt: log hits from these client addresses (for example your own vulnerability scanner) are counted, not shown as leads |
| `-KeyRotationCheck` | Indication (not proof) of whether a static machine key was rotated after the fixes |
| `-LiveReport` | HTML report that is refreshed while the scan runs |
| `-FullExport` | `Full-Results.csv` and `Full\*.csv` with all details |
| `-ExportMissing` | `Missing-Updates.csv` and `Missing-Servers.txt` (patch list) |
| `-Conservative`, `-TrustEmbeddedBaselines` | Stricter / more lenient verdict |
| `-RMM` | Exit code: 2 = action required, 1 = check, 0 = ok (with `-Conservative`: 1 until `-TrustEmbeddedBaselines`) |

## Hunt evidence (`-ThreatHunt` / `-DeepHunt`)

When a server is `INVESTIGATE`, start here:

1. **Report / `Summary.csv`:** `INVESTIGATE` servers are sorted by evidence strength (independent signal types first, then the
   number of signals). Under the badge, a short reason such as `w3wp child 3 (cmd.exe, whoami.exe; first 2026-12-09 14:02) -> Evidence.csv E001-E003`
   links to the server's evidence table. The columns `HuntEvidenceTypes`, `HuntEvidenceCount` and `HuntEvidence` hold the same.
2. **`Evidence.csv`:** one row per strong signal with `WhereToLook`: the event log, event id, RecordId and process ids of a w3wp
   child process; the Defender DetectionID; the `applicationHost.config` entry, file hash and signature of an IIS module.
   `Detail` holds the command line (truncated; it can contain secrets, treat the file as sensitive).
   `EvidenceId` is numbered per server: the key is `ComputerName` + `EvidenceId`. For an IIS module, `Time` is the file's
   last-modified time.
3. Leads (log patterns, changed web files, ASP.NET event 1309, known Microsoft IIS modules) are in the manual checks and the
   report and, with `-DeepHunt`, in `Findings.csv`. A log lead names the time span of the hits, the number of client
   addresses and up to five of them (`ClientAddresses` in Details.json), so traffic from an internal vulnerability scanner
   is easy to recognise: compare the addresses with your scanner's. Once confirmed, run with `-HuntIgnoreClient <address>`:
   its hits are then counted (`HuntLogIgnored`) instead of shown as leads.
4. **Blind spots:** `HuntGaps` (Summary.csv and the report) names what could not be checked on a server, for example
   "no process events (w3wp children not checked)". Enable process creation auditing with command line (Security 4688) or
   Sysmon, or check w3wp.exe child processes in your EDR.

Two things that look suspicious are only leads, not `INVESTIGATE`: a native module under `%ProgramFiles%\IIS\` with a
valid Microsoft signature (for example `AspNetCoreModuleV2` from the ASP.NET Core Hosting Bundle), and ASP.NET dynamic
compilation (w3wp.exe running `csc.exe` from the .NET Framework folder with only a `Temporary ASP.NET Files\...\*.cmdline`
response file). Any other compiler run stays a strong signal.

### Follow-up in Microsoft Defender for Endpoint

The report has a section with Advanced hunting queries, each shown once with a copy button and also saved as
`Hunt-Queries.kql`. Each server links to the queries that fit it (column `HuntQueries` in Summary.csv):

| Id | Query | A server refers to it when |
|---|---|---|
| Q1 | All servers: processes started by w3wp.exe | no server link: run it once for all servers |
| Q2 | One server: processes started by w3wp.exe, with app pool and account | no process events or command lines; strong signal |
| Q3 | Files written by w3wp.exe that a web server can run | changed web files; strong signal |
| Q4 | Defender alerts on one server | strong signal |
| Q5 | Outbound internet connections of w3wp.exe | strong signal |
| Q6 | Which servers report to Defender for Endpoint | the scan could not reach the server |

The script reads process creation from Security 4688 or Sysmon. Without them, Q1/Q2 fill the gap. Q1 (compiler noise
filtered):

```kql
DeviceProcessEvents
| where Timestamp > ago(30d) and InitiatingProcessFileName =~ "w3wp.exe"
| where FileName !in~ ("csc.exe", "vbc.exe", "cvtres.exe", "conhost.exe")
| summarize Count = count(), First = min(Timestamp), Last = max(Timestamp), Commands = make_set(ProcessCommandLine, 10) by DeviceName, FileName
| order by Count desc
```

`whoami.exe`, `cmd.exe`, `powershell.exe`, `net.exe` or `nltest.exe` started by w3wp.exe is typical web shell activity: find
the IIS request at that time (IIS logs are in UTC) and the files w3wp.exe wrote in the web root (Q3).
`"where.exe" dotnet.exe` started by w3wp.exe is normal for ASP.NET Core apps: the ASP.NET Core Module looks up dotnet.exe.
Advanced hunting runs only the selected text: run a query with nothing selected.

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Peter Schmidt (original work) and Thomas Friis Poulsen (extensions).
