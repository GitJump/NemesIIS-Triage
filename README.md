# NemesIIS Scan Extended

PowerShell scanner for Windows servers and three IIS flaws from December 2026: **CVE-2026-142748 (NemesIIS, .NET
Framework / ASP.NET)**, **CVE-2026-105519 (IIS access bypass, Forms authentication)** and **CVE-2026-145705 (iis2bleed,
HTTP.sys)**. It reports exposure, patch status, pending restarts and, optionally, signs of compromise. What it cannot
determine is reported as UNKNOWN / CHECK MANUALLY, never guessed.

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
> - This extended edition is maintained here. Report problems with it in this repository, not to the original author.

## Credits and thanks

This project is an **extended version of [Invoke-NemesIISScan](https://github.com/peterschmidtdk/NemesIIS-Scan) by
[Peter Schmidt](https://github.com/peterschmidtdk)** (MIT license). The checks, the fix logic, the report and the threat hunt
all start from Peter's work, and all credit for the original scanner goes to him.

**Thank you, Peter**, for writing and publishing the original scanner so quickly when these flaws were disclosed, and for
agreeing to this extended version. If you only need the original behaviour, use
[Peter's repository](https://github.com/peterschmidtdk/NemesIIS-Scan).

- Extended by **Thomas Friis Poulsen ([GitJump](https://github.com/GitJump))**.
- Current version: **8.5.1**, based on upstream **3.4** (`Invoke-NemesIISScanExtended.ps1`).
- Requires Windows PowerShell **5.1**. Remote targets need WinRM (5985/5986) and local administrator rights.

## Screenshots

The HTML report of a run with `-ThreatHunt`. **All servers, findings, KB numbers and dates in these pictures are fictional
demo data.**

Overview: status, action tiles and the server table, with links to the evidence and to the Defender for Endpoint queries.

![Report overview](docs/report-overview.png)

Server details: fix status, patch install against last boot, threat hunt and the evidence table (also in `Evidence.csv`).

![Server details with hunt evidence](docs/report-evidence.png)

Follow-up queries for Microsoft Defender for Endpoint, each shown once with a copy button.

![Defender for Endpoint queries](docs/report-queries.png)

## Principle

**Running the script without switches behaves like upstream 3.4** (same checks, files, columns, actions and `-RMM` exit
codes), with a few corrections where 3.4 guesses (see [Differences from 3.4](#differences-from-34)). Everything new is
opt-in via parameters. Full help:

```powershell
Get-Help .\Invoke-NemesIISScanExtended.ps1 -Full
```

## Quick start

```powershell
# Original behaviour
.\Invoke-NemesIISScanExtended.ps1 -ComputerName web01,web02

# Name patterns resolved in AD, fast scan, live report and a list of missing updates
.\Invoke-NemesIISScanExtended.ps1 -ComputerName 'web*' -Fast -PreCheck -LiveReport -ExportMissing -CsvDelimiter ';' -OpenReport

# All Windows servers in AD, threat hunt with deep hunt, live report and a list of missing updates
.\Invoke-NemesIISScanExtended.ps1 -DiscoverADServers -ThreatHunt -DeepHunt -LiveReport -ExportMissing
```

## Main options

| Parameter | Purpose |
|---|---|
| `-ComputerName` | Names and/or patterns (`*`, `?`) resolved in Active Directory (needs the ActiveDirectory module) |
| `-DiscoverADServers` | All enabled Windows Server computer objects in AD (optionally below `-SearchBase`) |
| `-Fast`, `-PreCheck`, `-SkipStale` | Shorter run time |
| `-ThreatHunt` | Signs of compromise (upstream 3.4 hunt). Strong signals give `INVESTIGATE`; see "Hunt evidence" below |
| `-DeepHunt` | Every `-ThreatHunt` check plus a bounded deeper hunt (logs, web files in all virtual directories, coverage table) |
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
   is easy to recognise: compare the addresses with your scanner's.
4. **Blind spots:** `HuntGaps` (Summary.csv and the report) names what could not be checked on a server, for example
   "no process events (w3wp children not checked)". Enable process creation auditing with command line (Security 4688) or
   Sysmon, or check w3wp.exe child processes in your EDR.

Two things the 3.4 hunt flags are leads, not `INVESTIGATE`, since 8.5.0: a native module under `%ProgramFiles%\IIS\` with a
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

## Differences from 3.4

A run without switches uses the 3.4 checks, fix tables, verdict functions and report files and columns. Where 3.4
**guesses**, this edition reports the uncertainty instead:

| Area | Upstream 3.4 | Extended default run | Effect on the action |
|---|---|---|---|
| OS build revision (UBR) cannot be read | Read as 0: CVE-2026-105519 and iis2bleed VULNERABLE | Both UNKNOWN, manual check "check the build with winver" | PATCH REQUIRED becomes CHECK MANUALLY |
| `web.config` cannot be read | Skipped silently: FormsAuth / StaticMachineKey `NOT FOUND` | `UNKNOWN` and a manual check naming the files | None (risk markers only) |
| `web.config` scan | Line by line, double quotes, site root only | Whole file, either quote style, every virtual directory | None (more Forms / static keys found) |
| `MachineKeyFiles` | Can list a file twice | Each file once | None |
| Log hunt (`-ThreatHunt`) | One locked log file stops the folder | Counted, the rest is scanned, manual check per folder | None |
| `ScanTool` column, report layout | 3.4 | Extended name and version; full-width layout, status bar with "Not assessed" | None |

With `-ThreatHunt` / `-DeepHunt` the two hunt verdicts above (Microsoft-signed IIS modules under `%ProgramFiles%\IIS\`,
ASP.NET dynamic compilation) are leads instead of `INVESTIGATE`. Everything else the hunt adds (evidence, Defender for
Endpoint queries, blind spots, log context) changes only the output. `-DeepHunt` runs every `-ThreatHunt` check as well, so
it never checks less than 3.4.

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Peter Schmidt (original work) and Thomas Friis Poulsen (extensions).
