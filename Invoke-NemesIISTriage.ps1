<#
.SYNOPSIS
    NemesIIS Triage - exposure, patch & reboot check for three IIS flaws from December 2026:
    NemesIIS (CVE-2026-142748), IIS access bypass (CVE-2026-105519) and iis2bleed (CVE-2026-145705).

    DEFAULT RUN (no switches) = upstream 3.4 (Peter Schmidt): same checks, same report files and columns, same actions and the same
    -RMM exit codes, with a few deliberate corrections where 3.4 guessed: an unreadable
    OS build revision (UBR) gives UNKNOWN / CHECK MANUALLY instead of VULNERABLE / PATCH REQUIRED, and web.config files are read
    whole, in all virtual directories, with either quote style, and an unreadable one gives UNKNOWN instead of NOT FOUND.
    Everything below is an OPT-IN switch.

    TARGETS
      -ComputerName web01,web02          Names, and/or patterns resolved in Active Directory: -ComputerName '*-web*','WEB-??'
      -DiscoverADServers [-SearchBase]   All enabled Windows Servers in AD (or in the OU given by -SearchBase)

    SPEED
      -Fast             Same verdicts for every server with IIS, much shorter scan time:
                          * servers WITHOUT IIS get a "lite" scan: only System.Web.dll versions + OS build
                            (install-time, restart, w3wp, Forms, machine-key and restart-history evidence are skipped - they
                            only change the verdict of servers with IIS, which are all exposed to iis2bleed; a lite server in
                            the report is marked in its details)
                          * Get-WindowsFeature is not called (W3SVC service + InetStp registry decide), except on an IIS server
                            that shows no ASP.NET signal at all, so 'no ASP.NET' is never a guess
                          * Windows Update history and event logs are read only back to 45 days before the fix shipped
                          * Get-HotFix (WMI) and the CBS package registry are read only if no exact install time was found
                          * remote jobs start before the local scan; sessions use -NoMachineProfile; adds ScanSeconds
                            to Summary.csv so slow servers can be found
      -PreCheck         Tests TCP 5985/5986 on all targets at once BEFORE scanning (-PreCheckTimeoutSec, default 3).
                        Dead/unreachable servers are reported as CHECK MANUALLY immediately and do not block a throttle
                        slot for 30+ seconds. Assumes default WinRM ports.
      -SkipStale        With -DiscoverADServers: do not scan AD accounts without logon for -StaleDays (default 60).
      -ThrottleLimit n  Parallel servers (default 16; about 32 for a normal scan, 8-12 with -DeepHunt).

    DEPTH (threat hunting: leads for triage, never proof of compromise or of a clean server)
      -ThreatHunt       The upstream 3.4 hunt: Defender detections, w3wp.exe child processes, IIS native modules outside the
                        IIS folder (strong signals = INVESTIGATE), iis2bleed-style short-name requests, recently changed web
                        files, ASP.NET event 1309 and an optional -HuntPattern (leads). A locked log file no longer stops it.
                        EVIDENCE (also with -DeepHunt): every strong signal gets a row in Evidence.csv with WHERE TO LOOK on the
                        server (event log + RecordId + process ids, Defender DetectionID, applicationHost.config entry + file
                        hash/signature). The report and Summary.csv show a short reason per INVESTIGATE server (HuntEvidence,
                        names only, never command lines) linked to the evidence list, strongest servers first (independent
                        signal types, then number of signals: HuntEvidenceTypes, HuntEvidenceCount).
                        Since 8.5.0: a module under Program Files\IIS with a valid Microsoft signature (ASP.NET Core Module)
                        is a lead, not INVESTIGATE; so is ASP.NET dynamic compilation (csc.exe from the .NET Framework folder
                        with a Temporary ASP.NET Files response file); log leads show time span and client count; an MDE
                        query is given when process events are missing; the report has a section of Defender for Endpoint
                        follow-up queries (also Hunt-Queries.kql) and each server links to the ones that fit (HuntQueries);
                        HuntGaps names what could
                        not be checked (for example no process events); ASP.NET event 1309 gives a manual check.
      -HuntIgnoreClient a,b   With a hunt: log hits from these client addresses (c-ip), for example your own
                        vulnerability scanner, are counted apart (HuntLogIgnored) and are not leads.
      -DeepHunt         Everything -ThreatHunt checks (same Defender filter, same 20000 process events, a wider w3wp.exe child
                        tool list: + schtasks, wmic) plus a bounded v4-style hunt: block-wise fast log scan, SHA256 of recent
                        web files in ALL virtual directories, other Defender detections as leads, time correlation, coverage
                        table, Findings.csv + Coverage.csv. Where a limit is reached (-MaxLogFiles -MaxLogMB -MaxWebFiles
                        -MaxEvents) the coverage says LIMITED and the hunt status INCOMPLETE: no silent gaps.

      -KeyRotationCheck Indication only: compares the last-write time of config files with a STATIC machineKey to the latest
                        install time of the three fixes (.NET, out-of-band, HTTP.sys). Limits: file timestamps are not proof of rotation (any edit changes them); keys that are
                        auto-generated, registry-backed or set in IIS Manager are NOT assessed ('NOT ASSESSABLE') unless the
                        IIS2heal rotation marker (HKLM\SOFTWARE\Axon\IISKeyRotate) exists; it cannot show that a rotation
                        happened after a compromise. Never changes the verdict or the action.

    REPORTING
      -FullExport       At the end, dump EVERY result as CSV: Full-Results.csv (one row per server, all properties) plus
                        Full\*.csv with one row per item (System.Web.dll files, KB evidence, sites, app pools, w3wp, restarts,
                        hunt hits/files/findings/coverage, manual checks, notes).
      -ExportMissing    At the end, write Missing-Updates.csv: one row per server and MISSING update (the .NET update for
                        CVE-2026-142748, the Windows out-of-band update for CVE-2026-105519 and/or the Windows cumulative update for iis2bleed, CVE-2026-145705) with KB, current and
                        required version/build, exposure and priority (1 = IIS + ASP.NET, 2 = IIS only, 3 = no IIS), plus
                        Missing-Servers.txt (one server per line with a known missing update: a patch list).
                        -MissingScope Exposed limits it to updates the server is exposed to (IIS + ASP.NET for the .NET and out-of-band update, IIS for iis2bleed). -IncludeRestartNeeded also lists
                        exposed servers where the update is installed but a restart is still needed. Servers or updates that
                        could not be assessed are listed as NOT ASSESSED / UNKNOWN - CHECK MANUALLY (not in Missing-Servers.txt).
      -CsvDelimiter ;   Delimiter of ALL CSV files (default ','; use ';' so Excel with Danish regional settings splits columns).
      -LiveReport       Reports while the scan runs: Live\<server>.json + Live-Summary.csv per finished server and a
                        Report.html that refreshes itself (-LiveInterval seconds).
      -ReportView / -OpenReport / -NoPrompt   Report view, open the report, or never ask.

    VERDICT STRICTNESS
      -Conservative     Never claims PATCHED on the provisional embedded thresholds: shows 'PATCHED - VERIFY BASELINE'
                        until you validated them with MSRC and add -TrustEmbeddedBaselines.
      -RMM              Exit code 2 = INVESTIGATE / PATCH REQUIRED / ESCALATE, 1 = anything else not PATCHED / NOT EXPOSED,
                        0 = all clear. With -Conservative a patched server is 'PATCHED - VERIFY BASELINE' and gives 1 until you
                        add -TrustEmbeddedBaselines: an unverified result is never reported as all clear.

    TYPICAL COMBINATIONS
      Daily fleet scan, fast:       -DiscoverADServers -SkipStale -PreCheck -Fast -ThrottleLimit 32
      Incident triage of web tier:  -ComputerName web01,web02 -DeepHunt -LiveReport -ThrottleLimit 10
      Scheduled RMM check:          -DiscoverADServers -Fast -PreCheck -Conservative -TrustEmbeddedBaselines -RMM
                                    (only after you validated the fix tables with MSRC; without -TrustEmbeddedBaselines
                                    the best possible exit code is 1)

.DESCRIPTION
    For each target the scan answers five questions and writes an HTML, CSV and JSON report:

      1. Exposed?        NemesIIS and CVE-2026-105519: IIS with classic ASP.NET (.NET Framework).
                         iis2bleed: IIS (HTTP.sys).
      2. Which fix?      CVE-2026-142748: OS build + .NET family -> KB and fixed System.Web.dll build.
                         CVE-2026-105519: OS build -> out-of-band KB (2026-12-10) and fixed OS build.
                         CVE-2026-145705: OS build -> cumulative update KB (2026-12-08) and fixed OS build.
      3. Fix on disk?    System.Web.dll file versions and the OS build revision (UBR). These are the
                         authoritative checks and also recognise later updates that supersede the KBs.
                         Per flaw the report names the KB that brought the fix, or the KB still needed.
      4. Fix in memory?  Last boot vs. patch install time, pending-reboot signals, w3wp start times.
      5. Gaps?           Anything that could not be determined goes into a per-server
                         "manual checks" list instead of being guessed.

    A server is PATCHED only when every fix it is exposed to is installed and active. Forms
    authentication (condition for CVE-2026-105519) and static ASP.NET machine keys (stay valid after
    a leak) are detected in web.config / machine.config as extra risk markers.

.PARAMETER ComputerName
    Targets. Defaults to the local computer. Plain names are used as given. A name with * or ? is a PATTERN, e.g. '*-web*' or
    'WEB-??', and is resolved against Active Directory (needs the ActiveDirectory module): enabled computer accounts with
    OperatingSystem 'Windows Server*' whose Name or DNSHostName matches. -SearchBase limits the search and -SkipStale/-StaleDays
    apply. Plain names and patterns can be mixed. A pattern that matches nothing is reported; if nothing matches at all the
    script stops instead of scanning the local server.
.PARAMETER DiscoverADServers
    Adds all enabled computer accounts with OperatingSystem "Windows Server*" (needs RSAT AD module).
.PARAMETER SearchBase
    Optional OU distinguished name to limit AD discovery.
.PARAMETER ThrottleLimit
    Parallel WinRM sessions (default 16).
.PARAMETER ThreatHunt
    Optional triage for signs of compromise in the last -HuntDays days.
    Strong signals (any hit = INVESTIGATE): Microsoft Defender detections related to IIS/webshells,
    w3wp.exe starting shells or recon tools (needs Security 4688 with command line, or Sysmon), and
    IIS native modules loaded from outside the IIS folder. Exception (8.5.0, deviates from 3.4): a module under
    %ProgramFiles%\IIS\ whose file has a valid Authenticode signature with subject and issuer O=Microsoft Corporation
    (for example AspNetCoreModuleV2 from the ASP.NET Core Hosting Bundle) is a lead (HuntModulesKnown, manual check),
    not a strong signal. Unsigned, invalid or other signatures, other folders and missing files stay strong.
    Likewise (8.5.0) ASP.NET dynamic compilation is a lead (HuntW3wpCompile): csc.exe/vbc.exe from
    %windir%\Microsoft.NET\Framework(64)\v...\ started by w3wp.exe with only '/noconfig /fullpaths @"...\Temporary ASP.NET
    Files\...\x.cmdline"'. Any other compiler run, or one without a logged command line, stays strong. whoami.exe, cmd.exe,
    powershell.exe and the other tools are always strong.
    Without process creation events the manual checks give a ready Microsoft Defender for Endpoint (Advanced hunting)
    query for the server's w3wp.exe child processes (compiler noise filtered).
    Follow-up queries: the report has one section with Defender for Endpoint Advanced hunting queries (Q1 all servers:
    w3wp.exe child processes; Q2 one server: the same as a timeline; Q3 files written by w3wp.exe; Q4 Defender alerts;
    Q5 outbound internet connections of w3wp.exe; Q6 which servers report to Defender), each shown once with a copy
    button and also saved as Hunt-Queries.kql. Each server links to the queries that fit it (HuntQueries in Summary.csv).
    Leads (manual checks): iis2bleed-style requests for 8.3 short names (~1) with 404/206 in the IIS
    logs, web files created/changed in the period, ASP.NET event 1309, and -HuntPattern hits. The log lead names the
    time span of the hits, the number of distinct client addresses (up to 5 listed, to compare with an internal
    vulnerability scanner) and, on a server without IIS, that only HTTP.sys answered; per file in Details.json
    (HuntLogHits: FirstHit, LastHit, TimeBase, Clients, ClientAddresses). Raw requests are not exported.
    Blind spots: Summary.csv column HuntGaps and the report name what could not be checked (no process creation events on a
    server with IIS, Defender or IIS modules not readable, unreadable logs, incomplete deep-hunt coverage). An empty HuntGaps is not proof
    of a clean server.
    Evidence: Evidence.csv lists every strong signal (max 200 per server; a MORE row says when more exist) with where to
    look on the server (event log, event id, RecordId and process ids; Defender DetectionID / ThreatID; the
    applicationHost.config entry with file hash, signature and times) and a detail column (command lines truncated to
    1000 characters: they can contain secrets). Summary.csv gets HuntEvidenceTypes, HuntEvidenceCount and HuntEvidence (a short
    reason without command lines, with the evidence ids); the report shows that reason under INVESTIGATE, linked to the
    server's evidence table, and sorts INVESTIGATE servers by evidence strength (independent signal types, then number of
    signals). The 'THREAT HUNT:' manual checks name their evidence ids. EvidenceId is numbered per server (E001 on
    each server): the key is ComputerName + EvidenceId. For IIS modules, Time is the file's last-modified time.
.PARAMETER HuntPattern
    Optional extra regex for the IIS/HTTPERR log search, for IoCs you have from your own sources.
.PARAMETER HuntIgnoreClient
    One or more IPv4/IPv6 addresses, for example of your own vulnerability scanner. With -ThreatHunt or -DeepHunt, IIS and
    HTTPERR log hits whose client address (c-ip) is one of them are not leads: they are counted in HuntLogIgnored (Details.json
    and a Summary.csv column) and named in a manual check. Exact addresses only (no ranges). A log file without a c-ip field
    cannot be filtered: its hits are kept and a manual check says so. Risk: traffic from a listed address is not reviewed, so
    list only addresses you control, and keep the scanner itself under watch.
.PARAMETER HttpSysMinUBR
    Optional override: hashtable of OS build -> minimum UBR for the iis2bleed fix, for builds where
    the script's table has no fixed build, for example @{ 19045 = 7900 }.
.PARAMETER ReportView
    Which servers the HTML report shows when opened: IIS (default: IIS confirmed installed), Exposed
    (IIS + classic ASP.NET confirmed), Unknown (IIS or exposure could not be determined) or All.
    The reader can switch views in the report;
    the CSV and JSON exports always contain every server.
.PARAMETER DeepHunt
    OPT-IN (implies -ThreatHunt). Runs every -ThreatHunt check (Defender detections with the same IIS/webshell filter,
    w3wp.exe child processes from up to 20000 Sysmon 1 / Security 4688 events with a wider tool list, IIS native modules
    outside the IIS folder), plus a bounded, read-only hunt taken from the v4 assessment: fast streaming log scan with
    limits, iis2bleed-style short-name requests, ASP.NET 1309, SHA256 of recently changed web files in ALL virtual
    directories, other Defender detections as leads, time correlation, a coverage table and Findings.csv / Coverage.csv.
    A reached limit shows as LIMITED in the coverage table and as INCOMPLETE in the hunt status. Raw request lines are
    never exported (hash only). A clean result is not proof of no compromise. Without -DeepHunt, -ThreatHunt behaves
    as in upstream 3.4.
.PARAMETER MaxLogFiles
    -DeepHunt only. Maximum number of log files scanned per server (default 500).
.PARAMETER MaxLogMB
    -DeepHunt only. Maximum MB read per log file (default 100). Larger files are scanned up to the limit and marked LIMITED.
.PARAMETER MaxWebFiles
    -DeepHunt only. Maximum recently changed web files listed/hashed per server (default 1000).
.PARAMETER MaxEvents
    -DeepHunt only. Maximum ASP.NET 1309 events read (default 2000). Process creation events are always read up to 20000,
    as in -ThreatHunt.
.PARAMETER Conservative
    OPT-IN. Never claims PATCHED on the embedded (provisional) baselines alone: a fully patched and restarted
    server is reported as 'PATCHED - VERIFY BASELINE' until you validate the thresholds with MSRC and add
    -TrustEmbeddedBaselines. With -RMM that means exit code 1 until -TrustEmbeddedBaselines is added, and an incomplete
    -DeepHunt also gives exit code 1.
.PARAMETER TrustEmbeddedBaselines
    Only meaningful together with -Conservative: you confirm the embedded KB/build thresholds were validated.
.PARAMETER LiveReport
    OPT-IN. Reports while the scan runs: every finished server is written at once to Live\<server>.json and
    Live-Summary.csv, and Report.html is refreshed during the scan (auto-refresh every few seconds).
.PARAMETER LiveInterval
    Minimum seconds between Report.html refreshes with -LiveReport (default 15).
.PARAMETER FullExport
    OPT-IN. Writes Full-Results.csv (every property of every server, one row each) and Full\<Table>.csv for every list in the
    result (Files, KBEvidence, OobEvidence, Sites, AppPools, Workers, RebootHistory, HuntLogHits, HuntWebFiles, HuntFindings,
    HuntCoverage, ManualChecks, Notes). The normal reports are written as before.
.PARAMETER ExportMissing
    OPT-IN. Writes Missing-Updates.csv (Priority, ComputerName, Exposure, Action, Update, CVE, KB, Status, CurrentVersion,
    RequiredVersion, OS, Build, LastBoot, RebootPending, FormsAuth, Exchange, SharePoint, Detail) and Missing-Servers.txt.
    Status is MISSING (installed version below the fix), NO FIX MAPPED (no fix known for this OS/.NET version, escalate),
    UNKNOWN - CHECK MANUALLY (state could not be determined), NOT ASSESSED - CHECK MANUALLY (scan failed; one row per server) or,
    with -IncludeRestartNeeded, INSTALLED - RESTART NEEDED. Missing-Servers.txt lists only servers with a known missing update.
.PARAMETER MissingScope
    With -ExportMissing: All (default) lists every missing update, Exposed only the updates the server is exposed to (IIS + ASP.NET: .NET and out-of-band update; IIS: iis2bleed).
    As for the action, an UNKNOWN exposure counts as exposed.
.PARAMETER IncludeRestartNeeded
    With -ExportMissing: also list EXPOSED servers where the fix is installed but not yet active (restart needed).
.PARAMETER CsvDelimiter
    Delimiter for all CSV files: ',' (default, as upstream) or ';' (Excel with Danish/European regional settings).
.PARAMETER Fast
    OPT-IN. Speed mode, see SYNOPSIS for exactly what is skipped or bounded. The verdict of servers with IIS is meant to be
    unchanged (compare the Summary.csv of a run with and without -Fast); servers without IIS get a lite scan.
.PARAMETER KeyRotationCheck
    OPT-IN. Indication of whether the static ASP.NET machine key may have been rotated after the update (Microsoft guidance, step 3).
    Two kinds of evidence, both compared with the LATEST install time found for the three fixes (.NET update, out-of-band
    update, HTTP.sys update), because a key that may have leaked must be rotated after the last fix (fallback: release date 2026-12-08):
    (a) the last-write time of every config file that holds a static machineKey (found by the normal scan), and
    (b) the marker HKLM\SOFTWARE\Axon\IISKeyRotate (RotatedAt, KeyMode), which the IIS2heal script Rotate-IISMachineKey.ps1
        (axoncs/IIS2heal) writes after a successful rotation. It exists only on servers rotated with that script, and the
        script's default mode (Remove) leaves no static key in any file, so (a) alone shows NOT ASSESSABLE there.
    Results: ROTATION MARKER AFTER/BEFORE PATCH, CONFIG CHANGED AFTER PATCH, CONFIG NOT CHANGED SINCE PATCH, MIXED, NOT ASSESSABLE,
    UNKNOWN (for example: the marker could not be read and there is no static key).
    Adds KeyRotation, KeyRotationRef, KeyRotationMarker and MachineKeyModified to Summary.csv and the report.
    LIMITS: (0) the marker is a registry value that anyone with admin rights can set, delete or leave stale, and its format is
    that of one third-party script as read on 2026-12-11; (1) a newer timestamp only shows that the file was edited, not that the key changed; (2) auto-generated keys,
    registry-backed keys and keys applied through IIS Manager without a file entry cannot be assessed; (3) it cannot show that a
    rotation happened after a compromise, or that every node of a web farm uses the same new key; (4) a server with no static key
    in files is NOT ASSESSABLE, which is not the same as safe. It never changes the verdict or the action. Verify rotation on the
    server or in your change log.
.PARAMETER PreCheck
    OPT-IN. Fast parallel TCP test of WinRM ports 5985/5986 before scanning. Unreachable servers are reported at once as
    CHECK MANUALLY. A server with WinRM on a non-default port is reported as unreachable by mistake: do not use -PreCheck there.
.PARAMETER PreCheckTimeoutSec
    Seconds -PreCheck waits for the connection tests (default 3).
.PARAMETER SkipStale
    OPT-IN, only with -DiscoverADServers. Skips AD accounts whose LastLogonDate is older than -StaleDays.
.PARAMETER StaleDays
    Days without logon that make an AD account stale (default 60). Also used for the stale count shown by -DiscoverADServers.
.PARAMETER OpenReport
    Opens Report.html when the scan finishes, without asking. With -LiveReport it opens at the first refresh.
.PARAMETER NoPrompt
    Never asks to open the report (for scheduled tasks). Implied by -RMM and non-interactive sessions.
.PARAMETER RMM
    Exit codes: 2 = at least one INVESTIGATE / PATCH REQUIRED / ESCALATE, 1 = anything else that is not
    PATCHED or NOT EXPOSED (including PATCHED - VERIFY BASELINE with -Conservative), 0 = all clear.

.EXAMPLE
    .\Invoke-NemesIISTriage.ps1
.EXAMPLE
    .\Invoke-NemesIISTriage.ps1 -DiscoverADServers -ThrottleLimit 32 -ThreatHunt
.EXAMPLE
    .\Invoke-NemesIISTriage.ps1 -ComputerName web01,web02 -Credential (Get-Credential) -OutputPath D:\Reports
.EXAMPLE
    # Same as upstream 3.4 plus the bounded v4-style hunt, live progress files and a report that refreshes during the scan
    .\Invoke-NemesIISTriage.ps1 -DiscoverADServers -DeepHunt -LiveReport -OpenReport
.EXAMPLE
    # Hunt without the noise from your own vulnerability scanner (its log hits are counted, not shown as leads)
    .\Invoke-NemesIISTriage.ps1 -DiscoverADServers -ThreatHunt -DeepHunt -HuntIgnoreClient 192.0.2.10
.EXAMPLE
    # Never claim PATCHED on provisional thresholds; exit code for an RMM tool
    .\Invoke-NemesIISTriage.ps1 -ComputerName web01,web02 -Conservative -RMM
.EXAMPLE
    # Fast fleet scan: skip stale AD accounts, test connectivity first, lite scan of servers without IIS
    .\Invoke-NemesIISTriage.ps1 -DiscoverADServers -SkipStale -PreCheck -Fast -ThrottleLimit 32

.NOTES
    Based on       : Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT license) - https://github.com/peterschmidtdk/NemesIIS-Scan
    Author         : Thomas Friis Poulsen (GitJump) - https://github.com/GitJump/NemesIIS-Triage
    Version: 1.1.1 (2026-12-13)  - upstream 3.4 plus documented corrections and opt-in extensions
    Related        : Peter Schmidt also develops an extended edition (NemesIIS Scan Extended 8.x) in his repository.
                     The two tracks exchange ideas and fixes; version numbers are independent.
    Changes: 1.1.1 - Hunt-Queries.kql names the script version in its first line.
             1.1.0 - New opt-in -HuntIgnoreClient: log hits from listed client addresses (for example your own vulnerability
                   scanner) are counted apart (HuntLogIgnored) and are not leads.
             1.0.1 - Hunt on a server without IIS: missing process events are no longer a blind spot (no HuntGaps entry,
                   no Defender query, no Q2 link, -DeepHunt not INCOMPLETE for that reason); there is no w3wp.exe to check.
             1.0.0 - First release as NemesIIS Triage (renamed from the private "NemesIIS Scan Extended" line, whose
                   history follows; its 7.2 is also the base of Peter Schmidt's Extended 8.x). Same function as 8.5.1.
    History of the private line:
             8.5.1 - Log leads list up to 5 client addresses (ClientAddresses); -DeepHunt "Web file changes" is
                   NOT APPLICABLE without IIS (no longer a gap); Missing-Servers.txt without BOM.
             8.5.0 - Hunt triage: Microsoft-signed modules under Program Files\IIS and ASP.NET
                   dynamic compilation by w3wp.exe are leads, MDE query when process events are missing, Defender for
                   Endpoint follow-up queries in the report and Hunt-Queries.kql with links per server (HuntQueries),
                   log leads with time span and client count, HuntGaps (blind spots), event 1309 manual check,
                   module evidence time = file modified. Default run unchanged.
             8.4.0 - Hunt evidence: Evidence.csv with where to look per strong signal, short reason in the report and Summary.csv,
                   INVESTIGATE servers sorted by evidence strength, evidence ids in the manual checks. More locator data is
                   captured (RecordId, process ids, user, app pool, DetectionID, module hash/signature/times).
             8.3.0 - Correctness: empty UBR gives UNKNOWN for iis2bleed too; unreadable web.config gives UNKNOWN + manual check;
                   web.config read whole in every mode; -DeepHunt runs every -ThreatHunt check (no longer weaker); -Fast asks
                   for features before concluding 'no ASP.NET'; -ExportMissing lists UNKNOWN / NOT ASSESSED; -KeyRotationCheck uses
                   the latest fix as reference and reports an unreadable marker; Live-Summary.csv has iis2bleed.
             8.2.1 - Report: new 'Key rotation' column in the server table with -KeyRotationCheck (short label, details on hover).
             8.2.0 - -KeyRotationCheck also reads the IISKeyRotate rotation marker written by IIS2heal's Rotate-IISMachineKey.ps1.
             8.1.0 - New opt-in -KeyRotationCheck (indication from config file timestamps; not proof, see its LIMITS).
             8.0.0 - Rebased on upstream 3.4 (Peter Schmidt): third CVE iis2bleed (CVE-2026-145705) with its own fix table, per-CVE
                   'fixed by' reporting, static machine key detection, rebuilt threat hunt. -DeepHunt also checks IIS native modules and
                   iis2bleed-style short-name requests. -ExportMissing/-FullExport cover all three CVEs.
             7.2.1 - Renamed to NemesIIS Scan Extended (now NemesIIS Triage); attribution to the original author added. No functional change.
             7.2 - -ExportMissing: Missing-Updates.csv (one row per server and missing update) + Missing-Servers.txt.
             7.1 - -ComputerName accepts wildcard patterns such as '*-web*' (resolved against Active Directory).
             7.0 - Status bar fixed (bar widths were written with a decimal comma in Danish/European locales and ignored by the
                   browser); bar and legend now include servers that could not be assessed; new -FullExport (every result as CSV)
                   and -CsvDelimiter (use ';' for Excel in Danish locale).
             5.0 - Default run = v3.3. New opt-in switches: -Fast, -PreCheck, -SkipStale, -DeepHunt, -Conservative/-TrustEmbeddedBaselines, -LiveReport.
                   Fixes: Forms detection also matches single quotes and checks ALL virtual directories; unreadable UBR
                   gives UNKNOWN instead of VULNERABLE; log hunt no longer aborts a whole folder on one locked file.
             3.4 - (upstream; the fix tables are still provisional, see below) All three CVEs validated: iis2bleed (CVE-2026-145705) by OS build; per CVE the report names
                   the KB/update that fixed it (or the one that is needed); static machine key detection;
                   threat hunt rebuilt (Defender detections, w3wp child processes, IIS native modules,
                   iis2bleed-style log entries); custom log pattern now optional
             3.3 - Report: clearer fix columns (name, update type and CVE), column legend, exploitation
                   status in header; NemesIIS marked as used in ransomware campaigns (CISA, 2026-12-11)
             3.2 - Adds CVE-2026-105519 (IIS out-of-band, 2026-12-10): OS build check, KB evidence, Forms auth
                   detection, combined verdict; NemesIIS status updated to exploited / CISA KEV
             3.1 - Report redesign (status headline, combined restart column, author/version in report);
                   PATCHED - VERIFY removed: unproven restart = REBOOT REQUIRED, other gaps listed but not blocking;
                   exact install time from WU history, System event 19, Setup event 2 and CBS registry; restart history (event 1074);
                   report view filter: IIS installed (default) / IIS + ASP.NET / IIS unknown / all servers
             3.0 - Rewrite: file-version patch check, exposure logic, parallel WinRM, manual-check list
    Fix matrix: Microsoft .NET Framework release of 2026-12-08 as tabulated by Cycode
      https://cycode.com/blog/nemesiis-cve-2026-142748/
      https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
    iis2bleed matrix (CVE-2026-145705): KBs and fixed builds from the 2026-12-08 release notes (via Kudelski, Cybaverse)
    Out-of-band matrix (CVE-2026-105519): fixed builds from the CVE record, KBs from Microsoft release notes
      https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519
    Cross-check the matrix against MSRC before using results as compliance evidence.
    Remote targets need WinRM (5985/5986) and local administrator rights.
#>
# After the help block: in Windows PowerShell 5.1 a #Requires line before it hides the help from Get-Help.
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [switch]$DiscoverADServers,
    [string]$SearchBase,
    [pscredential]$Credential,
    [string]$OutputPath = (Join-Path (Get-Location) ('NemesIIS-Triage-{0:yyyyMMdd-HHmm}' -f (Get-Date))),
    [ValidateRange(1, 64)][int]$ThrottleLimit = 16,
    [ValidateSet('IIS', 'Exposed', 'Unknown', 'All')][string]$ReportView = 'IIS',
    [switch]$ThreatHunt,
    [ValidateRange(1, 90)][int]$HuntDays = 14,
    [string]$HuntPattern = '',
    [ValidateScript({ $ip = $null; if (($_ -match '^\d{1,3}(\.\d{1,3}){3}$' -or $_ -match ':') -and [System.Net.IPAddress]::TryParse($_, [ref]$ip)) { $true } else { throw "'$_' is not an IPv4 or IPv6 address" } })]
    [string[]]$HuntIgnoreClient = @(),
    [hashtable]$HttpSysMinUBR = @{},
    [switch]$DeepHunt,
    [ValidateRange(10, 10000)][int]$MaxLogFiles = 500,
    [ValidateRange(1, 1000)][int]$MaxLogMB = 100,
    [ValidateRange(10, 20000)][int]$MaxWebFiles = 1000,
    [ValidateRange(50, 10000)][int]$MaxEvents = 2000,
    [switch]$Conservative,
    [switch]$TrustEmbeddedBaselines,
    [switch]$LiveReport,
    [switch]$FullExport,
    [switch]$ExportMissing,
    [ValidateSet('All', 'Exposed')][string]$MissingScope = 'All',
    [switch]$IncludeRestartNeeded,
    [ValidateSet(',', ';')][string]$CsvDelimiter = ',',
    [switch]$Fast,
    [switch]$KeyRotationCheck,
    [switch]$PreCheck,
    [ValidateRange(1, 30)][int]$PreCheckTimeoutSec = 3,
    [switch]$SkipStale,
    [ValidateRange(1, 3650)][int]$StaleDays = 60,
    [ValidateRange(5, 600)][int]$LiveInterval = 15,
    [switch]$OpenReport,
    [switch]$NoPrompt,
    [switch]$RMM
)

#region Reference data ------------------------------------------------------------------------------
$Meta = [ordered]@{
    Tool          = 'NemesIIS Triage'
    Subtitle      = 'NemesIIS, IIS access bypass and iis2bleed: exposure, patch & reboot check'
    ScriptVersion = '1.1.1'
    VersionDate   = '2026-12-13'
    Author        = 'Thomas Friis Poulsen (GitJump); based on Invoke-NemesIISScan by Peter Schmidt'
    CVE           = 'CVE-2026-142748'
    Name          = 'NemesIIS'
    CVSS          = '9.8 (CVSS 3.1). Exploited in the wild; CISA KEV since 2026-12-09, flagged by CISA as used in ransomware campaigns'
    Released      = '2026-12-08'
    Summary       = 'Unauthenticated code injection in the ASP.NET runtime compilation pipeline of .NET Framework 3.5 and 4.6.2-4.8.1. One crafted HTTP request to an ASP.NET application hosted on IIS runs code with the application pool identity. Reproduced against a default IIS + ASP.NET install with the unchanged Default Web Site. ASP.NET Core and .NET 5+ are not affected.'
    Remediation   = 'No workaround published. Install the 2026-12-08 .NET Framework update for the OS and .NET version, then reboot (or at minimum recycle every ASP.NET application pool) so w3wp.exe loads the fixed System.Web.dll.'
    Secondary     = 'Checked together with CVE-2026-105519 (IIS access bypass) and CVE-2026-145705 (iis2bleed, HTTP.sys); see below.'
    MatrixSource  = 'Cycode NemesIIS write-up (retrieved 2026-12-09), reflecting the MSRC 2026-12-08 release. Verify against MSRC.'
    Cve2          = 'CVE-2026-105519'
    Cve2Name      = 'IIS path equivalence (out-of-band)'
    Cve2CVSS      = '8.1 (CVSS 3.1), Microsoft severity Critical. Exploited in the wild; CISA KEV since 2026-12-10'
    Cve2Released  = '2026-12-10'
    Cve2Summary   = 'Improper resolution of path equivalence in IIS. An unauthenticated attacker can bypass application access restrictions with crafted requests; depending on the app this exposes data or protected functions, causes denial of service or leads to remote code execution. Exploitable where an ASP.NET application uses Forms authentication with configuration-based access restrictions.'
    Cve2Remediation = 'Install the 2026-12-10 out-of-band Windows cumulative update (or any later cumulative update) and restart. Separate from the 2026-12-08 .NET Framework update: both are needed.'
    Cve2Source    = 'KB numbers from Microsoft customer guidance for the out-of-band IIS update (2026-12-10); fixed builds from the CVE record. Verify builds against MSRC.'
    Cve3          = 'CVE-2026-145705'
    Cve3Name      = 'iis2bleed (HTTP.sys out-of-bounds read)'
    Cve3CVSS      = '7.5 (CVSS 3.1), Microsoft severity Important. Researchers chained it to remote code execution by leaking the ASP.NET machine key.'
    Cve3Released  = '2026-12-08'
    Cve3Summary   = 'Out-of-bounds read in the Windows HTTP.sys kernel driver (HTTP/2 and HTTP/3 range responses). An unauthenticated attacker can read server memory; on IIS with ASP.NET this can expose the machine key and lead to code execution. Microsoft lists Server 2019, 2022, 2025 and supported Windows 10/11; Server 2016 is not listed.'
    Cve3Remediation = 'Install the 2026-12-08 Windows cumulative update (or the 2026-12-10 out-of-band update, which includes it) and restart.'
    Cve3Source    = 'Fixed builds and KBs from Microsoft release notes as listed by Kudelski Security, Cybaverse and others (retrieved 2026-12-11). Verify against MSRC.'
    PostExploit   = 'Both flaws were exploited before many servers were patched. If you suspect activity on an exposed server: investigate whether ASP.NET machine keys or other secrets were exposed, and rotate compromised keys using Microsoft-supported guidance. Attackers can use stolen keys to keep access after patching. Rotation can break authentication and protected app data, so plan it, and it does not remove an attacker on its own: investigate and remediate the server. Defender: Exploit:Win32/IISMemLeak.BT (AV) and MDE alerts such as Possible IIS web shell and Suspicious IIS worker process behavior.'
}
$PatchDate = [datetime]'2026-12-08'

# CVE-2026-105519: fixed by the 2026-12-10 out-of-band Windows cumulative update. MinUBR = first fixed OS build revision.
# Sku: Server / Client / Any (build 26100 is both Server 2025 and Windows 11 24H2 with different fixed builds).
$OobMatrix = @(
    [ordered]@{ Build = 14393; Sku = 'Any';    OS = 'Server 2016 / Win10 1607'; KB = 'KB5143581'; AltKB = '';          MinUBR = 9784 }
    [ordered]@{ Build = 17763; Sku = 'Any';    OS = 'Server 2019 / Win10 1809'; KB = 'KB5143582'; AltKB = '';          MinUBR = 9625 }
    [ordered]@{ Build = 19044; Sku = 'Client'; OS = 'Win10 21H2';               KB = 'KB5143583'; AltKB = '';          MinUBR = 7943 }
    [ordered]@{ Build = 19045; Sku = 'Client'; OS = 'Win10 22H2';               KB = 'KB5143583'; AltKB = '';          MinUBR = 7943 }
    [ordered]@{ Build = 20348; Sku = 'Server'; OS = 'Server 2022';              KB = 'KB5143584'; AltKB = '';          MinUBR = 6019 }
    [ordered]@{ Build = 26100; Sku = 'Server'; OS = 'Server 2025';              KB = 'KB5143580'; AltKB = 'KB5143588'; MinUBR = 34034 }
    [ordered]@{ Build = 26100; Sku = 'Client'; OS = 'Win11 24H2';               KB = 'KB5143579'; AltKB = 'KB5143587'; MinUBR = 10251 }
    [ordered]@{ Build = 26200; Sku = 'Client'; OS = 'Win11 25H2';               KB = 'KB5143579'; AltKB = 'KB5143587'; MinUBR = 10251 }
    [ordered]@{ Build = 26300; Sku = 'Client'; OS = 'Win11 26H2';               KB = 'KB5143579'; AltKB = 'KB5143587'; MinUBR = 10251 }
    [ordered]@{ Build = 28000; Sku = 'Client'; OS = 'Win11 26H1';               KB = 'KB5143578'; AltKB = '';          MinUBR = 3782 }
)

# CVE-2026-145705 (iis2bleed): fixed by the 2026-12-08 Windows cumulative update. MinUBR 0 = fixed build not published
# for that OS; the script then relies on the KB record or on the CVE-2026-105519 build (cumulative, includes it).
$HttpMatrix = @(
    [ordered]@{ Build = 14393; Sku = 'Any';    OS = 'Server 2016 / Win10 1607'; KB = '';          AltKB = '';          MinUBR = 0;     NotAffected = $true }
    [ordered]@{ Build = 17763; Sku = 'Any';    OS = 'Server 2019 / Win10 1809'; KB = 'KB5134640'; AltKB = '';          MinUBR = 9623;  NotAffected = $false }
    [ordered]@{ Build = 19044; Sku = 'Client'; OS = 'Win10 21H2';               KB = '';          AltKB = '';          MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 19045; Sku = 'Client'; OS = 'Win10 22H2';               KB = '';          AltKB = '';          MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 20348; Sku = 'Server'; OS = 'Server 2022';              KB = 'KB5133464'; AltKB = '';          MinUBR = 6016;  NotAffected = $false }
    [ordered]@{ Build = 26100; Sku = 'Server'; OS = 'Server 2025';              KB = 'KB5134635'; AltKB = 'KB5134633'; MinUBR = 34029; NotAffected = $false }
    [ordered]@{ Build = 26100; Sku = 'Client'; OS = 'Win11 24H2';               KB = 'KB5135566'; AltKB = 'KB5135659'; MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 26200; Sku = 'Client'; OS = 'Win11 25H2';               KB = 'KB5135566'; AltKB = 'KB5135659'; MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 26300; Sku = 'Client'; OS = 'Win11 26H2';               KB = 'KB5135566'; AltKB = 'KB5135659'; MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 28000; Sku = 'Client'; OS = 'Win11 26H1';               KB = '';          AltKB = '';          MinUBR = 0;     NotAffected = $false }
)

# One row per OS build and .NET family. Family: 2.0 = .NET 3.5 (CLR 2), 4.7 = 4.6.2-4.7.2, 4.8, 4.8.1.
# KB '=4x' means .NET 3.5 is fixed by the same KB as the installed 4.x row.
$Matrix = @(
    [ordered]@{ Build = 14393; OS = 'Server 2016 / Win10 1607';        Family = '4.8';   KB = 'KB5137295'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 14393; OS = 'Server 2016 / Win10 1607';        Family = '4.7';   KB = 'KB5134786'; Fixed = '4.7.4152.0' }
    [ordered]@{ Build = 14393; OS = 'Server 2016 / Win10 1607';        Family = '2.0';   KB = 'KB5134786'; Fixed = '2.0.50727.8990' }
    [ordered]@{ Build = 17763; OS = 'Server 2019 / Win10 1809';        Family = '4.8';   KB = 'KB5137289'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 17763; OS = 'Server 2019 / Win10 1809';        Family = '4.7';   KB = 'KB5137290'; Fixed = '4.7.4152.0' }
    [ordered]@{ Build = 17763; OS = 'Server 2019 / Win10 1809';        Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9077' }
    [ordered]@{ Build = 19044; OS = 'Win10 21H2';                      Family = '4.8.1'; KB = 'KB5137285'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 19044; OS = 'Win10 21H2';                      Family = '4.8';   KB = 'KB5137288'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 19044; OS = 'Win10 21H2';                      Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 19045; OS = 'Win10 22H2';                      Family = '4.8.1'; KB = 'KB5137285'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 19045; OS = 'Win10 22H2';                      Family = '4.8';   KB = 'KB5137288'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 19045; OS = 'Win10 22H2';                      Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 20348; OS = 'Server 2022';                     Family = '4.8.1'; KB = 'KB5137284'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 20348; OS = 'Server 2022';                     Family = '4.8';   KB = 'KB5137287'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 20348; OS = 'Server 2022';                     Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 22631; OS = 'Win11 23H2';                      Family = '4.8.1'; KB = 'KB5137286'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 22631; OS = 'Win11 23H2';                      Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 26100; OS = 'Server 2025 / Win11 24H2';        Family = '4.8.1'; KB = 'KB5137282'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 26100; OS = 'Server 2025 / Win11 24H2';        Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 26200; OS = 'Win11 25H2';                      Family = '4.8.1'; KB = 'KB5137282'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 26200; OS = 'Win11 25H2';                      Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    # Build numbers for 26H1/26H2 carried over from v2.4 of this script - verify before relying on them.
    [ordered]@{ Build = 28000; OS = 'Win11 26H1 (build unverified)';   Family = '4.8.1'; KB = 'KB5137297'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 28000; OS = 'Win11 26H1 (build unverified)';   Family = '2.0';   KB = 'KB5138063'; Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 26300; OS = 'Win11 26H2 (build unverified)';   Family = '4.8.1'; KB = 'KB5137299'; Fixed = '4.8.10011.0' }
    [ordered]@{ Build = 26300; OS = 'Win11 26H2 (build unverified)';   Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
)

# Report order = priority order.
$ActionOrder = [string[]]@('INVESTIGATE', 'PATCH REQUIRED', 'ESCALATE', 'REBOOT REQUIRED', 'CHECK MANUALLY',
    'NOT EXPOSED - PATCH IN CYCLE', 'PATCHED - VERIFY BASELINE', 'PATCHED', 'NOT EXPOSED')
$ActionHelp = [ordered]@{
    'INVESTIGATE'                 = 'Threat hunt found a strong signal: Defender detection, w3wp.exe starting a shell, or a non-Microsoft IIS module. Triage before anything else.'
    'PATCH REQUIRED'              = 'A fix the server is exposed to is missing: NemesIIS (.NET update), CVE-2026-105519 (Windows out-of-band) or iis2bleed (Windows cumulative update).'
    'ESCALATE'                    = 'IIS + ASP.NET present but no fix is mapped for this OS or .NET version (e.g. 2012 R2, .NET below 4.6.2).'
    'REBOOT REQUIRED'             = 'Fix installed, but not proven active: reboot pending, no reboot since the patch, w3wp older than the patch, or the restart time cannot be proven.'
    'CHECK MANUALLY'              = 'Not reachable or not enough data to decide.'
    'NOT EXPOSED - PATCH IN CYCLE'= 'A fix is missing, but the server is not exposed to that flaw (no IIS, or IIS without classic ASP.NET). Patch in the normal cycle.'
    'PATCHED - VERIFY BASELINE'   = '-Conservative: every fix the server is exposed to is installed and active against the EMBEDDED thresholds, which are provisional. Validate them with MSRC, then add -TrustEmbeddedBaselines.'
    'PATCHED'                     = 'IIS present and every fix it is exposed to is installed and active (restart proven).'
    'NOT EXPOSED'                 = 'No IIS, and all fixes are installed anyway.'
}
#endregion

#region Remote scan (runs on each target) -----------------------------------------------------------
$Scan = {
    param([string]$MatrixJson, [string]$HttpSysJson, [bool]$Hunt, [int]$HuntDays, [string]$HuntPattern, [string]$PatchDateText, [string]$OobJson, [string]$HttpJson,
          [bool]$Deep = $false, [int]$MaxLogFiles = 500, [int]$MaxLogMB = 100, [int]$MaxWebFiles = 1000, [int]$MaxEvents = 2000, [bool]$Fast = $false, [bool]$KeyCheck = $false,
          [string]$IgnoreClients = '')

    $ErrorActionPreference = 'Stop'
    $swScan = [Diagnostics.Stopwatch]::StartNew()
    $dFindings = New-Object System.Collections.Generic.List[object]   # -DeepHunt only
    $dCoverage = New-Object System.Collections.Generic.List[object]   # -DeepHunt only
    $dFindingCap = 2500
    $manual = New-Object System.Collections.Generic.List[string]
    $notes  = New-Object System.Collections.Generic.List[string]
    # Windows PowerShell 5.1 emits a JSON array as one object; enumerate explicitly.
    $matrixRaw = ConvertFrom-Json -InputObject $MatrixJson
    $matrix = @(foreach ($m in $matrixRaw) { $m })
    $oobRaw = ConvertFrom-Json -InputObject $OobJson
    $oobMatrix = @(foreach ($m in $oobRaw) { $m })
    $httpRaw = ConvertFrom-Json -InputObject $HttpJson
    $httpMatrix = @(foreach ($m in $httpRaw) { $m })
    $httpMin = $HttpSysJson | ConvertFrom-Json
    $patchDate = [datetime]::ParseExact($PatchDateText, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)

    function Get-Family([version]$v) {
        if ($v.Major -eq 2) { return '2.0' }
        if ($v.Major -eq 4 -and $v.Minor -in 6, 7) { return '4.7' }
        # 4.8 file builds below 9000 are .NET 4.8, 9000+ are 4.8.1 (10000+ is the 26H2 servicing line of 4.8.1).
        if ($v.Major -eq 4 -and $v.Minor -eq 8) { if ($v.Build -ge 9000) { return '4.8.1' } else { return '4.8' } }
        return 'other'
    }

    # ---- Operating system -------------------------------------------------------------------------
    $os    = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    $ubr   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR -ErrorAction SilentlyContinue).UBR
    $isServer = $os.ProductType -ne 1
    $boot  = $os.LastBootUpTime
    $rows  = @($matrix | Where-Object { [int]$_.Build -eq $build })
    if (-not $rows.Count) {
        $manual.Add("OS build $build is not in the CVE-2026-142748 fix matrix (out of support such as 2012 R2, or newer than the matrix). Confirm fix/ESU availability on MSRC.")
    }

    # ---- Windows features -------------------------------------------------------------------------
    # Returns the installed features as an array (the leading comma keeps an EMPTY array from turning into $null),
    # or $null when the query failed.
    $featureQuery = { try {
        if ($isServer -and (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
            , @(Get-WindowsFeature -Name Web-Server, Web-Asp-Net, Web-Asp-Net45, NET-Framework-Core |
                Where-Object Installed | ForEach-Object Name)
        }
        else {
            $map = @{ 'IIS-WebServer' = 'Web-Server'; 'IIS-ASPNET' = 'Web-Asp-Net'; 'IIS-ASPNET45' = 'Web-Asp-Net45'; 'NetFx3' = 'NET-Framework-Core' }
            , @(foreach ($k in $map.Keys) {
                $f = Get-WindowsOptionalFeature -Online -FeatureName $k -ErrorAction SilentlyContinue
                if ($f -and $f.State -eq 'Enabled') { $map[$k] }
            })
        }
    }
    catch { $notes.Add("Feature inventory failed: $($_.Exception.Message)"); $null } }
    $features = if ($Fast) {
        # -Fast: Get-WindowsFeature / Get-WindowsOptionalFeature are slow. The W3SVC service, the InetStp key and
        # InetStp\Components decide instead (an empty, non-null list means "feature query intentionally skipped").
        # If IIS shows no ASP.NET signal at all, the query still runs below, so 'no ASP.NET' is never a guess.
        , @()
    }
    else { & $featureQuery }

    # ---- IIS --------------------------------------------------------------------------------------
    $svc     = Get-Service W3SVC -ErrorAction SilentlyContinue
    $inetStp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
    $iisInstalled = if ($svc -or $inetStp -or ($features -contains 'Web-Server')) { 'YES' } elseif ($null -ne $features) { 'NO' } else { 'UNKNOWN' }
    $iisRunning   = if ($svc) { if ($svc.Status -eq 'Running') { 'YES' } else { 'NO' } } elseif ($iisInstalled -eq 'NO') { 'NO' } else { 'UNKNOWN' }
    $iisVersion   = if ($inetStp) { '{0}.{1}' -f $inetStp.MajorVersion, $inetStp.MinorVersion } else { '' }

    # ---- Classic ASP.NET --------------------------------------------------------------------------
    $aspSignals = New-Object System.Collections.Generic.List[string]
    foreach ($f in 'Web-Asp-Net45', 'Web-Asp-Net') { if ($features -contains $f) { $aspSignals.Add("feature $f") } }
    $comp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
    foreach ($c in 'ASPNET45', 'ASPNET') { if ($comp -and $comp.$c -eq 1) { $aspSignals.Add("InetStp $c") } }

    $sites = @(); $pools = @(); $mwaOK = $false
    if ($iisInstalled -eq 'YES') {
        try {
            [void][Reflection.Assembly]::LoadFrom((Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'))
            $sm = New-Object Microsoft.Web.Administration.ServerManager
            try {
                $handlers = $sm.GetApplicationHostConfiguration().GetSection('system.webServer/handlers').GetCollection()
                $handlerCount = @($handlers | Where-Object {
                    "$($_['type'])" -like 'System.Web.UI.PageHandlerFactory*' -or "$($_['scriptProcessor'])" -like '*aspnet_isapi.dll' }).Count
                if ($handlerCount) { $aspSignals.Add("$handlerCount ASP.NET page handler(s)") }

                $pools = @(foreach ($p in $sm.ApplicationPools) {
                    $st = try { "$($p.State)" } catch { 'Unknown' }
                    [pscustomobject]@{
                        Name     = $p.Name
                        Runtime  = if ($p.ManagedRuntimeVersion) { $p.ManagedRuntimeVersion } else { 'No Managed Code' }
                        Pipeline = "$($p.ManagedPipelineMode)"
                        Identity = "$($p.ProcessModel.IdentityType)"
                        State    = $st
                    }
                })
                $sites = @(foreach ($s in $sm.Sites) {
                    $st   = try { "$($s.State)" } catch { 'Unknown' }
                    $root = $s.Applications['/']
                    $path = if ($root -and $root.VirtualDirectories['/']) { [Environment]::ExpandEnvironmentVariables($root.VirtualDirectories['/'].PhysicalPath) } else { '' }
                    # Every virtual directory of every application, not only the '/' root (apps can live elsewhere).
                    $allPaths = @(foreach ($a in $s.Applications) { foreach ($vd in $a.VirtualDirectories) {
                        $vp = [Environment]::ExpandEnvironmentVariables("$($vd.PhysicalPath)"); if ($vp) { $vp } } }) | Sort-Object -Unique
                    [pscustomobject]@{
                        Name         = $s.Name
                        State        = $st
                        Bindings     = (@($s.Bindings | ForEach-Object { '{0} {1}' -f $_.Protocol, $_.BindingInformation }) -join '; ')
                        AllPaths     = [string[]]@($allPaths)
                        PhysicalPath = $path
                        AppPools     = (@($s.Applications | ForEach-Object { $_.ApplicationPoolName } | Sort-Object -Unique) -join ', ')
                        LogDirectory = [Environment]::ExpandEnvironmentVariables("$($s.LogFile.Directory)")
                    }
                })
            }
            finally { $sm.Dispose() }
            $mwaOK = $true
        }
        catch {
            $manual.Add("IIS configuration could not be read ($($_.Exception.Message)). Check handler mappings, app pools and sites in IIS Manager.")
        }
    }

    if ($Fast -and $iisInstalled -eq 'YES' -and -not $aspSignals.Count) {
        # -Fast skipped the feature query, and neither InetStp\Components nor the IIS handlers show ASP.NET. Ask now: a failed
        # query leaves $features $null, so AspNet becomes UNKNOWN exactly as without -Fast.
        $features = & $featureQuery
        foreach ($f in 'Web-Asp-Net45', 'Web-Asp-Net') { if ($features -contains $f) { $aspSignals.Add("feature $f") } }
    }
    $aspNet = if ($aspSignals.Count) { 'YES' }
              elseif ($iisInstalled -eq 'NO') { 'NO' }
              elseif ($mwaOK -and $null -ne $features) { 'NO' }
              else { 'UNKNOWN' }

    $exposure = if ($iisInstalled -eq 'NO') { 'NOT EXPOSED - no IIS' }
                elseif ($iisInstalled -eq 'YES' -and $aspNet -eq 'YES' -and $iisRunning -eq 'YES') { 'EXPOSED - IIS running + ASP.NET' }
                elseif ($iisInstalled -eq 'YES' -and $aspNet -eq 'YES') { 'EXPOSED - IIS + ASP.NET (W3SVC not running)' }
                elseif ($iisInstalled -eq 'YES' -and $aspNet -eq 'NO') { 'NOT EXPOSED - IIS without classic ASP.NET' }
                else { 'UNKNOWN' }
    if ($exposure -eq 'UNKNOWN') {
        $manual.Add('Could not determine whether IIS and classic ASP.NET are installed. Check roles Web-Server, Web-Asp-Net45 and Web-Asp-Net.')
    }

    # -Fast: a server WITHOUT IIS only needs the cheap checks (file versions + OS build). Every server with IIS is exposed to
    # iis2bleed (HTTP.sys), so it keeps the full install-time / restart / worker evidence.
    $lite = $Fast -and ("$exposure" -eq 'NOT EXPOSED - no IIS')

    # ---- .NET Framework ---------------------------------------------------------------------------
    $rel = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    $net4 = if ($rel -ge 533320) { '4.8.1' } elseif ($rel -ge 528040) { '4.8' } elseif ($rel -ge 461808) { '4.7.2' }
            elseif ($rel -ge 394802) { '4.6.2-4.7.1' } elseif ($rel) { "older ($rel)" } else { 'not installed' }
    $net35 = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue).Install -eq 1

    # ---- System.Web.dll file versions (authoritative) ---------------------------------------------
    $paths = New-Object System.Collections.Generic.List[string]
    foreach ($arch in 'Framework', 'Framework64') {
        foreach ($rt in 'v2.0.50727', 'v4.0.30319') {
            $p = Join-Path $env:windir "Microsoft.NET\$arch\$rt\System.Web.dll"
            if (Test-Path -LiteralPath $p) { $paths.Add($p) }
        }
    }
    foreach ($g in 'assembly\GAC_32\System.Web', 'assembly\GAC_64\System.Web', 'Microsoft.NET\assembly\GAC_32\System.Web', 'Microsoft.NET\assembly\GAC_64\System.Web') {
        $p = Join-Path $env:windir $g
        if (Test-Path -LiteralPath $p) {
            try { Get-ChildItem -LiteralPath $p -Filter System.Web.dll -Recurse -File | ForEach-Object { $paths.Add($_.FullName) } }
            catch { $manual.Add("Could not enumerate $p") }
        }
    }
    $files = @(foreach ($p in ($paths | Sort-Object -Unique)) {
        try {
            $vi  = (Get-Item -LiteralPath $p).VersionInfo
            $v   = [version]('{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
            $fam = Get-Family $v
            $row = $rows | Where-Object Family -eq $fam | Select-Object -First 1
            [pscustomobject]@{
                Path         = $p
                Family       = $fam
                Version      = "$v"
                FixedVersion = if ($row) { $row.Fixed } else { '' }
                Status       = if (-not $row) { 'NO FIX MAPPED' } elseif ($v -ge [version]$row.Fixed) { 'FIXED' } else { 'VULNERABLE' }
            }
        }
        catch { $manual.Add("Could not read the file version of $p") }
    })
    $fileStatus = if (-not $files.Count) { 'UNKNOWN' }
                  elseif ($files.Status -contains 'VULNERABLE') { 'VULNERABLE' }
                  elseif ($files.Status -contains 'NO FIX MAPPED') { 'NO FIX MAPPED' }
                  else { 'FIXED' }
    if (-not $files.Count) { $manual.Add('No readable System.Web.dll found. Verify the .NET Framework installation manually.') }

    # ---- Required KBs for the families actually present -------------------------------------------
    $fams = @($files | ForEach-Object Family | Sort-Object -Unique)
    $fourRow = $rows | Where-Object { $_.Family -in $fams -and $_.Family -ne '2.0' } | Select-Object -First 1
    $requiredKB = @(foreach ($f in $fams) {
        $r0 = $rows | Where-Object Family -eq $f | Select-Object -First 1
        if ($r0) { if ($r0.KB -eq '=4x') { if ($fourRow) { $fourRow.KB } } else { $r0.KB } }
    }) | Sort-Object -Unique

    # ---- Update evidence: when was the fix installed? -----------------------------------------------
    # Exact-time sources: WU agent history, System event 19 (WindowsUpdateClient), Setup event 2 (CBS
    # servicing) and the CBS package InstallTime in the registry. Get-HotFix only records a date.
    # The earliest exact time per KB is used: it marks when the update was staged, which is what a later
    # reboot has to follow. (CBS may log "Installed" during the reboot itself.)
    $cache = @{ Hotfix = $null; Cbs = $null }   # loaded once, only when needed (a hashtable, so functions can fill it)
    function Get-HotFixList {
        # Get-HotFix (WMI) is slow, so it is loaded lazily.
        if ($null -eq $cache.Hotfix) {
            try { $cache.Hotfix = @(Get-HotFix | Select-Object HotFixID, Description, InstalledOn) }
            catch { $cache.Hotfix = @(); $notes.Add('Get-HotFix failed') }
        }
        return $cache.Hotfix
    }
    # -Fast reads only recent history/events (everything since 45 days before the fix shipped).
    $evCutoff = $patchDate.AddDays(-45)

    $wuHistory = @()
    if (-not $lite) {
        try {
            $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
            $n = $searcher.GetTotalHistoryCount()
            if ($n -gt 0) {
                if ($Fast) {
                    # Newest first: read in blocks of 100 and stop once a whole block is older than the cutoff.
                    $acc = New-Object System.Collections.Generic.List[object]; $idx = 0
                    while ($idx -lt $n) {
                        $take = [Math]::Min(100, $n - $idx)
                        $batch = @($searcher.QueryHistory($idx, $take))
                        if (-not $batch.Count) { break }
                        $newest = [datetime]::MinValue
                        foreach ($h in $batch) {
                            $hd = $h.Date.ToLocalTime(); if ($hd -gt $newest) { $newest = $hd }
                            if ($h.Operation -eq 1 -and $h.ResultCode -in 2, 3) { $acc.Add([pscustomobject]@{ Title = $h.Title; Date = $hd }) }
                        }
                        if ($newest -lt $evCutoff) { break }
                        $idx += $take
                    }
                    $wuHistory = $acc.ToArray()
                }
                else {
                    $wuHistory = @($searcher.QueryHistory(0, $n) | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -in 2, 3 } |
                        ForEach-Object { [pscustomobject]@{ Title = $_.Title; Date = $_.Date.ToLocalTime() } })
                }
            }
        }
        catch { $notes.Add("Windows Update history unavailable: $($_.Exception.Message)") }
    }

    $wuEvents = @(); $setupEvents = @()
    if (-not $lite) {
        $f19 = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19 }
        $fSetup = @{ LogName = 'Setup'; Id = 2 }
        if ($Fast) { $f19.StartTime = $evCutoff; $fSetup.StartTime = $evCutoff }
        try {
            $wuEvents = @(Get-WinEvent -FilterHashtable $f19 -MaxEvents 3000 -ErrorAction Stop |
                ForEach-Object { [pscustomobject]@{ Title = $_.Message; Date = $_.TimeCreated } })
        }
        catch { }   # none logged, or log rolled over
        try {
            $setupEvents = @(Get-WinEvent -FilterHashtable $fSetup -MaxEvents 3000 -ErrorAction Stop |
                ForEach-Object { [pscustomobject]@{ Title = $_.Message; Date = $_.TimeCreated } })
        }
        catch { }
    }

    function ConvertTo-UInt32($v) { [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$v), 0) }
    function Get-CbsPackages {
        # Thousands of registry keys: loaded once, and only when a KB has to be looked up there.
        if ($null -eq $cache.Cbs) {
            try {
                $cbsRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
                $cache.Cbs = @(Get-ChildItem -LiteralPath $cbsRoot | ForEach-Object {
                    # RegistryKey.GetValue is much faster than Get-ItemProperty across thousands of packages.
                    $text = '{0} {1} {2}' -f $_.PSChildName, $_.GetValue('InstallName'), $_.GetValue('InstallLocation')
                    if ($text -match 'KB\d{6,7}') {
                        $hi = $_.GetValue('InstallTimeHigh'); $lo = $_.GetValue('InstallTimeLow'); $t = $null
                        if ($null -ne $hi -and $null -ne $lo) {
                            $t = [datetime]::FromFileTime(([int64](ConvertTo-UInt32 $hi) -shl 32) -bor [int64](ConvertTo-UInt32 $lo))
                        }
                        [pscustomobject]@{ Title = $text; State = $_.GetValue('CurrentState'); Date = $t }
                    }
                })
            }
            catch { $cache.Cbs = @(); $notes.Add('CBS package inventory incomplete') }
        }
        return $cache.Cbs
    }

    # Install-time evidence for one KB from every source. Used for the .NET KBs and the out-of-band Windows KB.
    $getEvidence = {
        param($kb)
        $rx = "(?<![0-9])$kb(?![0-9])"
        $times = New-Object System.Collections.Generic.List[object]
        $srcList = @(
            @{ Name = 'WU history';     Items = $wuHistory }
            @{ Name = 'System event 19'; Items = $wuEvents }
            @{ Name = 'Setup event 2';   Items = $setupEvents }
            @{ Name = 'CBS package';     Items = { @(Get-CbsPackages | Where-Object { $_.State -in 112, 96 }) } }   # 112 Installed, 96 Install pending; loaded lazily
        )
        $found = @{}
        foreach ($src in $srcList) {
            $items = $src.Items
            if ($items -is [scriptblock]) { $items = if ($Fast -and $times.Count) { @() } else { @(& $items) } }   # -Fast: skip CBS when an exact time is known
            $hit = @($items | Where-Object { $_.Title -match $rx -and $_.Date } | Sort-Object Date -Descending | Select-Object -First 1)
            if ($hit.Count) { $times.Add([pscustomobject]@{ Source = $src.Name; Date = [datetime]$hit[0].Date }); $found[$src.Name] = $true }
        }
        $hf = if ($Fast -and $times.Count) { @() } else { @(Get-HotFixList | Where-Object HotFixID -eq $kb) }   # -Fast: skip slow WMI when an exact time is known
        $exact = @($times | Sort-Object Date)
        $at = $null; $srcText = ''
        if ($exact.Count) {
            $at = $exact[0].Date
            $srcText = 'exact time: ' + (($exact | ForEach-Object { '{0} {1}' -f $_.Source, $_.Date.ToString('yyyy-MM-dd HH:mm') }) -join '; ')
        }
        elseif ($hf.Count -and $hf[0].InstalledOn) { $at = [datetime]$hf[0].InstalledOn; $srcText = 'Get-HotFix (date only)' }
        [pscustomobject]@{
            KB          = $kb
            Found       = [bool]($hf.Count -or $times.Count)
            InGetHotFix = [bool]$hf.Count
            InWUHistory = [bool]$found['WU history']
            InEventLog  = [bool]($found['System event 19'] -or $found['Setup event 2'])
            InCBS       = [bool]$found['CBS package']
            InstalledAt = $at
            Source      = $srcText
        }
    }
    $kbEvidence = @(if (-not $lite) { foreach ($kb in $requiredKB) { & $getEvidence $kb } })

    $patchAt = $null; $patchSrc = ''
    $dated = @($kbEvidence | Where-Object InstalledAt | Sort-Object InstalledAt -Descending)
    if ($dated.Count) { $patchAt = $dated[0].InstalledAt; $patchSrc = "$($dated[0].KB) - $($dated[0].Source)" }
    else {
        # KB not visible: a later .NET cumulative update may have superseded it. Use the first one dated 2026-12 or later.
        $netCU = @(@($wuHistory) + @($wuEvents) | Where-Object {
            $_.Title -match '(\d{4})-(\d{2}) Cumulative Update[^\r\n]*\.NET Framework' -and
            ([int]$Matches[1] * 100 + [int]$Matches[2]) -ge ($patchDate.Year * 100 + $patchDate.Month) } | Sort-Object Date)
        if ($netCU.Count) { $patchAt = [datetime]$netCU[0].Date; $patchSrc = "exact time: superseding .NET update - $(($netCU[0].Title -split "`n")[0].Trim())" }
    }

    # ---- CVE-2026-105519: out-of-band Windows cumulative update, checked by OS build --------------
    # UBR (the revision after the build number) is the authoritative check: any later cumulative update also raises it.
    $sku = if ($isServer) { 'Server' } else { 'Client' }
    $oobRow = @($oobMatrix | Where-Object { [int]$_.Build -eq $build -and $_.Sku -in $sku, 'Any' }) | Select-Object -First 1
    $oobStatus = 'NO FIX MAPPED'; $oobDetail = ''; $oobEvidence = @(); $oobAt = $null; $oobSrc = ''; $oobKb = ''
    if ($oobRow) {
        $oobKb = $oobRow.KB
        $oobEvidence = @(if (-not $lite) { foreach ($k in @($oobRow.KB, $oobRow.AltKB) | Where-Object { $_ }) { & $getEvidence $k } })
        $hotpatch = @($oobEvidence | Where-Object { $oobRow.AltKB -and $_.KB -eq $oobRow.AltKB -and $_.Found })
        if ($null -eq $ubr) { $oobStatus = 'UNKNOWN'; $oobDetail = 'OS build revision (UBR) could not be read'; $manual.Add('OS build revision (UBR) could not be read from the registry; CVE-2026-105519 status unknown. Check the build with winver / Get-ComputerInfo.') }
        elseif ([int]$ubr -ge [int]$oobRow.MinUBR) { $oobStatus = 'FIXED'; $oobDetail = "OS build $build.$ubr is at or above $build.$($oobRow.MinUBR)" }
        elseif ($hotpatch.Count) { $oobStatus = 'FIXED'; $oobDetail = "Hotpatch $($oobRow.AltKB) installed (build $build.$ubr)" }   # Server 2025 KB5143588, Win11 KB5143587
        else { $oobStatus = 'VULNERABLE'; $oobDetail = "OS build $build.$ubr is below $build.$($oobRow.MinUBR)" }
        $d = @($oobEvidence | Where-Object InstalledAt | Sort-Object InstalledAt -Descending)
        if ($d.Count) { $oobAt = $d[0].InstalledAt; $oobSrc = "$($d[0].KB) - $($d[0].Source)" }
    }
    else { $manual.Add("OS build $build ($sku) is not in the CVE-2026-105519 fix table (out of support, or newer than the table). Check MSRC for an update for this OS.") }

    # Recent restarts with who/what initiated them (System event 1074).
    $rebootHistory = @()
    if (-not $lite) { try {
        $rebootHistory = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'User32'; Id = 1074 } -MaxEvents 5 -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Time = $_.TimeCreated; Process = "$($_.Properties[0].Value)"; Reason = "$($_.Properties[2].Value)"; Type = "$($_.Properties[4].Value)"; User = "$($_.Properties[6].Value)" }
        })
    }
    catch { } }

    # ---- Reboot state -----------------------------------------------------------------------------
    $signals = New-Object System.Collections.Generic.List[string]
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $signals.Add('CBS') }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $signals.Add('WindowsUpdate') }
    try {
        $ccm = Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName CCM_ClientUtilities -MethodName DetermineIfRebootPending -ErrorAction Stop
        if ($ccm.RebootPending -or $ccm.IsHardRebootPending) { $signals.Add('ConfigMgr') }
    }
    catch { }  # No ConfigMgr client
    $rebootPending = $signals.Count -gt 0
    # The OS build only moves to the fixed revision when the update completes at restart.
    if ($oobStatus -eq 'VULNERABLE' -and $rebootPending -and @($oobEvidence | Where-Object Found).Count) {
        $oobStatus = 'REBOOT PENDING'; $oobDetail += "; $oobKb installed, waiting for restart"
    }
    # PendingFileRenameOperations is set by many installers; reported, but not treated as a pending reboot on its own.
    if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations) {
        $signals.Add('PendingFileRename (info only)')
    }

    $rebootAfter = 'UNKNOWN'
    if ($patchAt) {
        if ($patchSrc -like '*date only*') {
            # Date-only evidence: decide on the calendar day; same day cannot be ordered.
            $rebootAfter = if ($boot.Date -gt $patchAt.Date) { 'YES' } elseif ($boot.Date -lt $patchAt.Date) { 'NO' } else { 'UNKNOWN' }
            if ($rebootAfter -eq 'UNKNOWN') { $manual.Add("Patch and last boot fall on the same day ($($boot.ToString('yyyy-MM-dd'))) and no exact install time was found (WU history, event logs, CBS). Reboot or recycle the app pools to be certain.") }
        }
        else { $rebootAfter = if ($boot -gt $patchAt) { 'YES' } else { 'NO' } }
    }
    elseif ($fileStatus -eq 'FIXED') {
        # The fix shipped 2026-12-08; fixed files on a server booted before that date were updated without a reboot since.
        if ($boot -lt $patchDate) { $rebootAfter = 'NO'; $patchSrc = 'inferred: fixed files, last boot before 2026-12-08' }
        elseif (-not $lite) { $manual.Add("Patch install time not found (no KB in Get-HotFix, WU history, event logs or CBS). Confirm the last reboot ($($boot.ToString('yyyy-MM-dd HH:mm'))) came after the .NET update, or recycle all ASP.NET app pools.") }
    }

    # ---- IIS worker processes ---------------------------------------------------------------------
    $staleBefore = if ($patchAt) { $patchAt } elseif ($fileStatus -eq 'FIXED') { $patchDate } else { $null }
    $workers = @()
    if (-not $lite) { try {
        $workers = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" | ForEach-Object {
            $pool = if ($_.CommandLine -match '-ap\s+"([^"]+)"') { $Matches[1] } else { '' }
            [pscustomobject]@{
                PID                = $_.ProcessId
                AppPool            = $pool
                Started            = $_.CreationDate
                StartedBeforePatch = if ($staleBefore) { $_.CreationDate -lt $staleBefore } else { $null }
            }
        })
    }
    catch { $notes.Add('w3wp inventory failed') } }
    $staleW3wp = @($workers | Where-Object StartedBeforePatch -eq $true).Count

    # ---- Which update actually fixed it: latest December-or-later updates seen on the server ------------
    $monthOf = { param($t) if ($t -match '(\d{4})-(\d{2}) (Cumulative|Security)') { [int]$Matches[1] * 100 + [int]$Matches[2] } else { 0 } }
    $patchMonth = $patchDate.Year * 100 + $patchDate.Month
    $updSeen = @(@($wuHistory) + @($wuEvents) | Where-Object { $_.Title -match 'KB\d{6,7}' } | ForEach-Object {
        $kb = [regex]::Match($_.Title, 'KB\d{6,7}').Value
        [pscustomobject]@{ KB = $kb; Title = (($_.Title -split "`n")[0] -replace '^Installation Successful: Windows successfully installed the following update: ', '').Trim(); Date = $_.Date; Month = & $monthOf $_.Title; IsNet = $_.Title -match '\.NET Framework' }
    } | Sort-Object Date -Descending)
    $latestOsCu  = $updSeen | Where-Object { -not $_.IsNet -and $_.Month -ge $patchMonth -and $_.Title -match 'Cumulative Update' } | Select-Object -First 1
    $latestNetCu = $updSeen | Where-Object { $_.IsNet -and $_.Month -ge $patchMonth } | Select-Object -First 1
    $kbWhen = { param($e) if ($e.InstalledAt) { ' (installed ' + ([datetime]$e.InstalledAt).ToString('yyyy-MM-dd HH:mm') + ')' } else { '' } }

    # NemesIIS (.NET): name the KB that put the fixed System.Web.dll in place.
    $netFound = @($kbEvidence | Where-Object Found)
    $netFixedBy = switch ($fileStatus) {
        'FIXED' {
            if ($netFound.Count) { (@($netFound | ForEach-Object { "$($_.KB)$(& $kbWhen $_)" }) -join ', ') + ' - .NET update 2026-12-08' }
            elseif ($latestNetCu) { "$($latestNetCu.KB) - later .NET update ($($latestNetCu.Title))" }
            else { 'a later .NET update (fixed System.Web.dll found, KB not visible)' }
        }
        'VULNERABLE' { "Needs $(@($requiredKB) -join ' + ') or a later .NET update" }
        'NO FIX MAPPED' { 'No fix published for this OS / .NET version' }
        default { 'Unknown' }
    }

    # CVE-2026-105519 (Windows out-of-band).
    $oobFound = @($oobEvidence | Where-Object Found)
    $oobFixedBy = switch ($oobStatus) {
        'FIXED' {
            if ($oobFound.Count) { (@($oobFound | ForEach-Object { "$($_.KB)$(& $kbWhen $_)" }) -join ', ') + ' - out-of-band update 2026-12-10' }
            elseif ($latestOsCu) { "$($latestOsCu.KB) - later cumulative update (build $build.$ubr)" }
            else { "a later cumulative update (build $build.$ubr)" }
        }
        'REBOOT PENDING' { "$oobKb installed, restart pending" }
        'VULNERABLE' { "Needs $oobKb or a later cumulative update (build $($oobRow.Build).$($oobRow.MinUBR)+)" }
        'NO FIX MAPPED' { 'No fix published for this OS' }
        default { 'Unknown' }
    }

    # ---- CVE-2026-145705 (iis2bleed): HTTP.sys, fixed by the 2026-12-08 Windows cumulative update --------
    # Any build at or above the CVE-2026-105519 fixed build also has it, because that update is cumulative.
    $httpRow = @($httpMatrix | Where-Object { [int]$_.Build -eq $build -and $_.Sku -in $sku, 'Any' }) | Select-Object -First 1
    $httpStatus = 'NO FIX MAPPED'; $httpDetail = ''; $httpEvidence = @(); $httpKb = ''; $httpMinBuild = ''; $httpFixedBy = ''
    if ($httpRow -and $httpRow.NotAffected) {
        $httpStatus = 'NOT AFFECTED'; $httpDetail = "Microsoft does not list build $build for CVE-2026-145705"; $httpFixedBy = 'Not affected'
    }
    elseif ($httpRow) {
        $httpKb = $httpRow.KB
        $httpEvidence = @(foreach ($k in @($httpRow.KB, $httpRow.AltKB) | Where-Object { $_ }) { & $getEvidence $k })
        $min = if ($httpMin."$build") { [int]$httpMin."$build" } elseif ($httpRow.MinUBR) { [int]$httpRow.MinUBR } else { 0 }
        if ($min) { $httpMinBuild = "$build.$min" }
        $httpFound = @($httpEvidence | Where-Object Found)
        $httpHot = @($httpFound | Where-Object { $httpRow.AltKB -and $_.KB -eq $httpRow.AltKB })
        if ($null -eq $ubr -and $min) {
            # Without the UBR the build cannot be compared ([int]$null would be 0 and look VULNERABLE). Same as CVE-2026-105519.
            if ($httpHot.Count) { $httpStatus = 'FIXED'; $httpDetail = "Hotpatch $($httpRow.AltKB) installed (UBR could not be read)" }
            else { $httpStatus = 'UNKNOWN'; $httpDetail = 'OS build revision (UBR) could not be read, so the build cannot be compared with the fixed build' }
        }
        elseif ($min -and [int]$ubr -ge $min) { $httpStatus = 'FIXED'; $httpDetail = "OS build $build.$ubr is at or above $build.$min" }
        elseif ($oobRow -and [int]$ubr -ge [int]$oobRow.MinUBR) { $httpStatus = 'FIXED'; $httpDetail = "OS build $build.$ubr includes the 2026-12-10 cumulative out-of-band update" }
        elseif ($httpHot.Count) { $httpStatus = 'FIXED'; $httpDetail = "Hotpatch $($httpRow.AltKB) installed (build $build.$ubr)" }
        elseif (-not $min) {
            # Fixed build not published for this OS: fall back to the KB record.
            if ($httpFound.Count) { $httpStatus = if ($rebootPending) { 'REBOOT PENDING' } else { 'FIXED' }; $httpDetail = "$httpKb installed; fixed build for $build not in the table" }
            else { $httpStatus = 'UNKNOWN'; $httpDetail = "Fixed build for $build not in the table and $httpKb not found" }
        }
        else {
            # Also pending when only the out-of-band update is waiting: it is cumulative and contains this fix.
            $httpStatus = if (($httpFound.Count -and $rebootPending) -or $oobStatus -eq 'REBOOT PENDING') { 'REBOOT PENDING' } else { 'VULNERABLE' }
            $httpDetail = "OS build $build.$ubr is below $build.$min"
        }
        $httpFixedBy = switch ($httpStatus) {
            'FIXED' {
                if ($httpFound.Count) { (@($httpFound | ForEach-Object { "$($_.KB)$(& $kbWhen $_)" }) -join ', ') + ' - cumulative update 2026-12-08' }
                elseif ($oobFound.Count -and $oobRow -and [int]$ubr -ge [int]$oobRow.MinUBR) { (@($oobFound | ForEach-Object { $_.KB }) -join ', ') + ' - out-of-band update 2026-12-10 (cumulative)' }
                elseif ($latestOsCu) { "$($latestOsCu.KB) - later cumulative update (build $build.$ubr)" }
                else { "a later cumulative update (build $build.$ubr)" }
            }
            'REBOOT PENDING' { if ($httpFound.Count) { "$httpKb installed, restart pending" } else { "$oobKb installed (includes this fix), restart pending" } }
            'VULNERABLE' { "Needs $httpKb$(if ($oobKb) { " or $oobKb" }) or a later cumulative update" }
            default { 'Unknown' }
        }
    }
    else { $httpDetail = "OS build $build is not in the CVE-2026-145705 table"; $httpFixedBy = 'Not listed by Microsoft (unsupported OS?)' }
    if ($httpStatus -in 'UNKNOWN', 'NO FIX MAPPED' -and $iisInstalled -ne 'NO') {
        $manual.Add($(if ($null -eq $ubr -and $httpStatus -eq 'UNKNOWN') { "CVE-2026-145705 (iis2bleed): $httpDetail. Check the build with winver / Get-ComputerInfo." }
                      else { "CVE-2026-145705 (iis2bleed): $httpDetail. Check MSRC for the fix for this OS and compare the OS build." }))
    }

    # ---- Forms authentication (condition for CVE-2026-105519) -------------------------------------
    # Heuristic: web.config files in every virtual directory of the site (the root and each application) and up to 3 levels
    # below each. Inherited, location-based or encrypted configuration can be missed: NOT FOUND is not proof.
    # The same pass looks for static ASP.NET machine keys: a leaked static key (NemesIIS, iis2bleed) stays valid after patching.
    $formsSites = New-Object System.Collections.Generic.List[string]
    $mkFiles = New-Object System.Collections.Generic.List[string]
    $mkRx = '<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*["'']((?!AutoGenerate)[0-9A-Fa-f]{16,})'
    $formsRx = '<authentication[^>]*mode\s*=\s*["'']Forms["'']'
    # Each file is read whole (with and without -Fast), so attributes split over several lines are found too.
    # Files or folders that cannot be read are counted: then NOT FOUND would be a guess, so it becomes UNKNOWN.
    $cfgUnreadable = 0; $cfgUnreadableSample = New-Object System.Collections.Generic.List[string]
    foreach ($s in @($sites | Where-Object { -not $lite })) {
        $cfgRoots = @(@($s.AllPaths) + @($s.PhysicalPath) | Where-Object { $_ } | Sort-Object -Unique)
        $hit = $false
        foreach ($cfgRoot in $cfgRoots) {
            if (-not (Test-Path -LiteralPath $cfgRoot)) { continue }
            $gciErr = $null
            $cfgFiles = @(Get-ChildItem -LiteralPath $cfgRoot -Filter web.config -Recurse -Depth 3 -File -ErrorAction SilentlyContinue -ErrorVariable gciErr)
            foreach ($ge in @($gciErr)) {
                $cfgUnreadable++
                if ($cfgUnreadableSample.Count -lt 3) { $cfgUnreadableSample.Add("$($ge.TargetObject)") }
            }
            foreach ($c in $cfgFiles) {
                $txt = $null
                try { $txt = [IO.File]::ReadAllText($c.FullName) }
                catch {
                    $cfgUnreadable++
                    if ($cfgUnreadableSample.Count -lt 3) { $cfgUnreadableSample.Add($c.FullName) }
                    continue
                }
                # Double or single quotes around the value.
                if (-not $hit -and [regex]::IsMatch($txt, $formsRx, 'IgnoreCase')) { $formsSites.Add($s.Name); $hit = $true }
                if ([regex]::IsMatch($txt, $mkRx, 'IgnoreCase') -and -not $mkFiles.Contains($c.FullName)) { $mkFiles.Add($c.FullName) }
            }
        }
    }
    if ($cfgUnreadable) {
        $manual.Add("$cfgUnreadable web.config file(s) or folder(s) could not be read (for example $($cfgUnreadableSample -join ', ')). Forms authentication and static machine keys in them are not known.")
    }
    if (-not $lite) {
        foreach ($fw in 'Framework', 'Framework64') {
            foreach ($cf in 'machine.config', 'web.config') {
                $p = Join-Path $env:windir "Microsoft.NET\$fw\v4.0.30319\Config\$cf"
                if (-not (Test-Path -LiteralPath $p)) { continue }
                try { $txt = [IO.File]::ReadAllText($p) }
                catch { $cfgUnreadable++; $manual.Add("$p could not be read: a static machine key in it is not known."); continue }
                if ([regex]::IsMatch($txt, $mkRx, 'IgnoreCase') -and -not $mkFiles.Contains($p)) { $mkFiles.Add($p) }
            }
        }
    }
    $staticKey = if ($lite) { 'SKIPPED (no IIS, -Fast)' } elseif ($mkFiles.Count) { 'YES' } elseif ($iisInstalled -eq 'NO') { 'NO' } elseif ($mwaOK -and -not $cfgUnreadable) { 'NOT FOUND' } else { 'UNKNOWN' }
    # ---- -KeyRotationCheck: an INDICATION from timestamps and a rotation marker, never proof of rotation ------------------
    # Evidence 1: last-write time of the config files that contain a static machineKey versus the latest install time of the
    #             three fixes (.NET, out-of-band, HTTP.sys; fallback: the release date).
    # Evidence 2: the marker HKLM\SOFTWARE\Axon\IISKeyRotate (RotatedAt, KeyMode) that the IIS2heal script Rotate-IISMachineKey.ps1
    #             (axoncs/IIS2heal) writes after a successful rotation. It only exists on servers rotated with that script.
    # It cannot see auto-generated, registry-backed or IIS-managed keys otherwise, cannot tell a key change from any other edit
    # of a file, and cannot show that a rotation happened AFTER a compromise. It never changes the verdict or the action.
    $keyRotation = ''; $keyModified = ''; $keyRef = ''; $keyMarker = ''
    if ($KeyCheck) {
        if ($lite) { $keyRotation = 'SKIPPED (no IIS, -Fast)' }
        elseif ($iisInstalled -eq 'NO') { $keyRotation = 'NOT APPLICABLE (no IIS)' }
        else {
            # Reference: the LATEST install time found for the three fixes (.NET, out-of-band, HTTP.sys), because a key that may
            # have leaked must be rotated after the server stopped leaking it. Fallback: the release date.
            $refTime = $null; $refSrc = ''
            $refCands = @()
            if ($patchAt) { $refCands += [pscustomobject]@{ At = [datetime]$patchAt; Src = '.NET update install time' } }
            if ($oobAt)   { $refCands += [pscustomobject]@{ At = [datetime]$oobAt; Src = 'out-of-band update install time' } }
            $httpAtEv = @($httpEvidence | Where-Object InstalledAt | Sort-Object InstalledAt -Descending)
            if ($httpAtEv.Count) { $refCands += [pscustomobject]@{ At = [datetime]$httpAtEv[0].InstalledAt; Src = 'HTTP.sys update install time' } }
            if ($refCands.Count) {
                $latestFix = @($refCands | Sort-Object At -Descending)[0]
                $refTime = $latestFix.At; $refSrc = "latest fix: $($latestFix.Src)"
            }
            else { $refTime = [datetime]::ParseExact($PatchDateText, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture); $refSrc = 'release date (install time not found)' }
            $keyRef = '{0} ({1})' -f $refTime.ToString('yyyy-MM-dd HH:mm'), $refSrc
            $fallback = if ($refSrc -like 'release*') { ' [compared with release date]' } else { '' }

            # Evidence 2: rotation marker
            $markerAt = $null; $markerErr = ''
            try {
                $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
                $mk = $hk.OpenSubKey('SOFTWARE\Axon\IISKeyRotate')
                if ($mk) {
                    $rawAt = "$($mk.GetValue('RotatedAt'))"; $mode = "$($mk.GetValue('KeyMode'))"
                    $mk.Close()
                    $parsed = [datetime]::MinValue
                    if ([datetime]::TryParseExact($rawAt, 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $markerAt = $parsed }
                    $keyMarker = 'IISKeyRotate marker: RotatedAt {0}, KeyMode {1}' -f $rawAt, $mode
                }
                $hk.Close()
            }
            catch { $markerErr = $_.Exception.Message; $keyMarker = "IISKeyRotate marker could not be read: $markerErr" }

            # Evidence 1: static key files
            $after = 0; $before = 0; $mods = New-Object System.Collections.Generic.List[string]
            foreach ($f in $mkFiles) {
                try {
                    $w = (Get-Item -LiteralPath $f -ErrorAction Stop).LastWriteTime
                    $mods.Add(('{0} = {1}' -f $f, $w.ToString('yyyy-MM-dd HH:mm')))
                    if ($w -gt $refTime) { $after++ } else { $before++ }
                }
                catch { $mods.Add("$f = unreadable") }
            }
            $keyModified = $mods -join '; '

            if ($markerAt) {
                $keyRotation = $(if ($markerAt -gt $refTime) { 'ROTATION MARKER AFTER PATCH (IISKeyRotate; not proof)' } else { 'ROTATION MARKER BEFORE PATCH (IISKeyRotate; not proof)' }) + $fallback
            }
            elseif ($keyMarker -and -not $markerErr) { $keyRotation = 'ROTATION MARKER PRESENT BUT UNREADABLE (IISKeyRotate)' }
            elseif (-not $mkFiles.Count) {
                $keyRotation = if ($markerErr) { 'UNKNOWN (the rotation marker could not be read)' } elseif ($mwaOK) { 'NOT ASSESSABLE (no static key in config files and no rotation marker: auto-generated, registry-backed or IIS-managed keys cannot be checked)' } else { 'UNKNOWN' }
            }
            else {
                $keyRotation = if ($after -and -not $before) { 'CONFIG CHANGED AFTER PATCH (not proof of rotation)' }
                               elseif ($before -and -not $after) { 'CONFIG NOT CHANGED SINCE PATCH (static key unchanged in these files)' }
                               elseif ($after -and $before) { 'MIXED (some files changed after the patch, some not)' }
                               else { 'UNKNOWN' }
                $keyRotation += $fallback
            }
            $notes.Add("Key rotation indication ($keyRotation): reference $keyRef. $keyMarker File timestamps and an optional marker only; this is not proof of rotation and not proof that rotation happened after a compromise. Auto-generated or registry-backed keys are not covered.")
        }
    }
    if ($mkFiles.Count) { $notes.Add("Static ASP.NET machine key in: $($mkFiles -join ', '). If this server may have been compromised, rotate it: a leaked static key stays valid after patching.") }
    $formsAuth = if ($lite) { 'SKIPPED (no IIS, -Fast)' } elseif ($formsSites.Count) { 'YES' } elseif ($iisInstalled -eq 'NO') { 'NO' } elseif ($mwaOK -and -not $cfgUnreadable) { 'NOT FOUND' } else { 'UNKNOWN' }
    if ($formsSites.Count) { $notes.Add("Forms authentication found in: $($formsSites -join ', '). These sites match the exploitation condition for CVE-2026-105519.") }

    # ---- Context ----------------------------------------------------------------------------------
    $exchange   = Test-Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup'
    $sharepoint = Test-Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0'
    if ($exchange -or $sharepoint) { $notes.Add('Exchange/SharePoint server: ASP.NET on .NET Framework, treat as high priority.') }
    if ($exposure -like 'EXPOSED*') {
        $notes.Add('Both CVEs were exploited in the wild. If this server was reachable from untrusted networks before patching, check for compromise and rotate ASP.NET machine keys after patching.')
    }
    $containerHost = [bool](Get-Service docker, containerd -ErrorAction SilentlyContinue)
    if ($containerHost) {
        $manual.Add('Container runtime present: host patching does not update .NET Framework inside Windows container images. Rebuild ASP.NET images from aspnet 4.8/4.8.1 tags dated 20261208 or later; .NET 3.5 images need the update installed in the Dockerfile.')
    }

    # ---- Optional threat hunt (triage, not forensics) -----------------------------------------------
    # Strong signals (any hit = INVESTIGATE): Defender detections, w3wp.exe starting shells, non-Microsoft
    # IIS native modules. Weak signals (manual review): iis2bleed-style requests in IIS logs, changed web
    # files, an optional custom log pattern, ASP.NET event 1309.
    # Kept as top-level properties: WinRM serialises nested objects only one level deep.
    # Default (-ThreatHunt) = upstream 3.4 hunt (Defender, w3wp children, IIS native modules, iis2bleed-style log lines, changed web files).
    # -DeepHunt = the same Defender, w3wp child process and native-module checks (wider tool list), plus a bounded v4-style
    #             log and web-file scan over all virtual directories with coverage reporting. It never checks less than -ThreatHunt;
    #             where a -DeepHunt limit is reached the coverage says LIMITED and the hunt status says INCOMPLETE.
    $huntSince = $null; $huntLogHits = @(); $huntWebFiles = @(); $hunt1309 = $null; $huntStatus = 'NOT RUN'
    $huntDefender = @(); $huntW3wpChildren = @(); $huntModules = @(); $huntStrong = 0; $huntNotes = @()
    $huntModulesKnown = @(); $huntGaps = ''; $huntW3wpCompile = @()
    $dState = @{ Capped = $false }
    if ($Hunt) {
        $since = (Get-Date).AddDays(-$HuntDays)
        $hn = New-Object System.Collections.Generic.List[string]

        # 1-2 run for -ThreatHunt and -DeepHunt alike, so -DeepHunt never checks less than the upstream 3.4 hunt.
        # -DeepHunt widens the tool list in 2 and reports the coverage of both below.
        # 1. Microsoft Defender detections on this server (IIS exploit, webshells, backdoors).
        $defAll = @(); $defErr = ''
        try {
            $defAll = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since } | ForEach-Object {
                $t = Get-MpThreat -ThreatID $_.ThreatID -ErrorAction SilentlyContinue
                # The 3.4 fields, plus where the detection can be found again (DetectionID / ThreatID) and what triggered it.
                [pscustomobject]@{ Time = $_.InitialDetectionTime; Threat = "$($t.ThreatName)"; Resources = (@($_.Resources) -join '; '); Action = "$($_.ActionSuccess)"
                                   DetectionID = "$($_.DetectionID)"; ThreatID = "$($_.ThreatID)"; ProcessName = "$($_.ProcessName)"; User = "$($_.DomainUser)" }
            })
            $huntDefender = @($defAll | Where-Object { $_.Threat -match 'IIS|WebShell|Webshell|Backdoor:(ASP|MSIL|Win)|HackTool|Exploit:' })
        }
        catch { $defErr = $_.Exception.Message; $hn.Add('Defender detections not available (Defender not running or another AV in use).') }

        # 2. w3wp.exe starting shells or recon tools. Needs process creation auditing (4688 with command line)
        #    or Sysmon; without either this check cannot see anything.
        $shellRx = '\\(cmd|powershell|pwsh|whoami|net1?|nltest|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript|csc|curl|bash)\.exe$'
        # -DeepHunt: the upstream list plus schtasks and wmic (from the v4 hunt).
        if ($Deep) { $shellRx = '\\(cmd|powershell|pwsh|whoami|net1?|nltest|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript|csc|curl|bash|schtasks|wmic)\.exe$' }
        $sawProcLog = $false; $procCov = New-Object System.Collections.Generic.List[object]
        foreach ($spec in @(
                @{ Area = 'Security 4688 process creation'; Log = 'Security'; Id = 4688; Parent = 'ParentProcessName'; Image = 'NewProcessName'; Src = 'Security 4688'; Pid = 'NewProcessId'; PPid = 'ProcessId' },
                @{ Area = 'Sysmon process creation'; Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Parent = 'ParentImage'; Image = 'Image'; Src = 'Sysmon 1'; Pid = 'ProcessId'; PPid = 'ParentProcessId' })) {
            try {
                $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $spec.Log; Id = $spec.Id; StartTime = $since } -MaxEvents 20000 -ErrorAction Stop)
                $sawProcLog = $true
                $huntW3wpChildren += @($ev | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                    if ($d[$spec.Parent] -match '\\w3wp\.exe$' -and $d[$spec.Image] -match $shellRx) {
                        # The 3.4 fields, plus where the event can be found again (log, event id, record id) and the process ids.
                        $evUser = if ($spec.Id -eq 4688) { '{0}\{1}' -f $d['SubjectDomainName'], $d['SubjectUserName'] } else { "$($d['User'])" }
                        $evPool = if ("$($d['ParentCommandLine'])" -match '-ap\s+"([^"]+)"') { $Matches[1] } else { '' }
                        [pscustomobject]@{ Time = $_.TimeCreated; Source = $spec.Src; Process = $d[$spec.Image]; CommandLine = "$($d['CommandLine'])"
                                           LogName = $spec.Log; EventId = $spec.Id; RecordId = $_.RecordId; ProcessId = "$($d[$spec.Pid])"
                                           ParentProcessId = "$($d[$spec.PPid])"; User = $evUser; AppPool = $evPool } } })
                $procCov.Add([pscustomobject]@{ Area = $spec.Area; State = $(if ($ev.Count -ge 20000) { 'LIMITED' } else { 'OK' }); Count = $ev.Count
                                                Detail = $(if ($ev.Count -ge 20000) { 'newest 20000 events only' } else { 'events in the window' }) })
            }
            catch { $procCov.Add([pscustomobject]@{ Area = $spec.Area; State = 'UNAVAILABLE'; Count = 0; Detail = 'no events in the window (not installed, audit policy off, or log rolled over), or the log could not be read' }) }
        }
        if (-not $sawProcLog) { $hn.Add('No process creation events (Security 4688 or Sysmon) in the period: w3wp.exe child processes could not be checked. Check in Defender for Endpoint or your EDR.') }
        # ASP.NET dynamic compilation (8.5.0): w3wp.exe runs the .NET Framework C#/VB compiler with a response file in
        # "Temporary ASP.NET Files" when a page is compiled the first time. That exact pattern is a lead (HuntW3wpCompile),
        # not a strong signal. The compiler must be the one in %windir%\Microsoft.NET\Framework(64)\v...\ and the command
        # line must be nothing but "/noconfig /fullpaths @"...\Temporary ASP.NET Files\...\x.cmdline"". Without a logged
        # command line the run cannot be told apart and stays a strong signal.
        $compileRule = {
            param([string]$Image, [string]$CommandLine)
            if ($Image -notmatch '^[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[0-9.]+\\(csc|vbc)\.exe$') { return $false }
            $CommandLine -match '^\s*"?(?:[A-Za-z]:\\[^"]*\\)?(csc|vbc)\.exe"?\s+/noconfig\s+/fullpaths\s+@"[A-Za-z]:\\[^"]*\\Temporary ASP\.NET Files\\[^"]*\.cmdline"\s*$'
        }
        $huntW3wpCompile = @($huntW3wpChildren | Where-Object { & $compileRule "$($_.Process)" "$($_.CommandLine)" })
        $huntW3wpChildren = @($huntW3wpChildren | Where-Object { -not (& $compileRule "$($_.Process)" "$($_.CommandLine)") })

        # 3. IIS native modules loaded from outside the IIS folder (a known IIS backdoor persistence method).
        # Known Microsoft modules (8.5.0): a module in %ProgramFiles%\IIS\ (where Microsoft installs IIS add-ons such as the
        # ASP.NET Core Module) whose file has a VALID Authenticode signature with subject AND issuer O=Microsoft Corporation
        # is listed as a lead (HuntModulesKnown), not as a strong signal. Anything else stays strong: unsigned, invalid or
        # other signature, other folder, missing file. The path is normalised first, so '..' cannot escape the folder.
        $knownModuleRule = {
            param([string]$Image, $FileFound, [string]$Signature, [string]$Signer, [string]$Issuer, [string[]]$Roots)
            if (-not $FileFound -or $Signature -ne 'Valid' -or -not $Image) { return $false }
            $msRx = '(^|,\s*)O="?Microsoft Corporation"?\s*(,|$)'
            if ($Signer -notmatch $msRx -or $Issuer -notmatch $msRx) { return $false }
            try { $full = [IO.Path]::GetFullPath($Image) } catch { return $false }
            foreach ($root in @($Roots | Where-Object { $_ })) {
                if ($full.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
            }
            $false
        }
        $iisAddOnRoots = @(@($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { $_ } | ForEach-Object { Join-Path $_ 'IIS' } | Sort-Object -Unique)
        $modulesReadable = $true
        try {
            $ahc = [xml](Get-Content -LiteralPath (Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config') -Raw -ErrorAction Stop)
            $modAll = @($ahc.configuration.'system.webServer'.globalModules.add | Where-Object {
                $img = [Environment]::ExpandEnvironmentVariables("$($_.image)")
                $img -and $img -notmatch '^[A-Za-z]:\\Windows\\(System32|SysWOW64)\\inetsrv\\' -and $img -notmatch '\\Microsoft\.NET\\Framework(64)?\\'
            } | ForEach-Object {
                # The 3.4 fields, plus what the hunter needs to judge the file: hash, signature and file times.
                $img = [Environment]::ExpandEnvironmentVariables("$($_.image)")
                $fi = Get-Item -LiteralPath $img -ErrorAction SilentlyContinue
                $sha = ''; $sigStatus = ''; $signer = ''; $issuer = ''
                if ($fi) {
                    try { $sha = (Get-FileHash -LiteralPath $img -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $sha = 'unreadable' }
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $img -ErrorAction Stop; $sigStatus = "$($sig.Status)"
                        if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject; $issuer = $sig.SignerCertificate.Issuer }
                    }
                    catch { $sigStatus = 'unreadable' }
                }
                [pscustomobject]@{ Name = $_.name; Image = $img; FileFound = [bool]$fi; SHA256 = $sha; Signature = $sigStatus; Signer = $signer; Issuer = $issuer
                                   Created = $(if ($fi) { $fi.CreationTime } else { $null }); Modified = $(if ($fi) { $fi.LastWriteTime } else { $null }) }
            })
            $huntModulesKnown = @($modAll | Where-Object { & $knownModuleRule $_.Image $_.FileFound $_.Signature $_.Signer $_.Issuer $iisAddOnRoots })
            $huntModules = @($modAll | Where-Object { -not (& $knownModuleRule $_.Image $_.FileFound $_.Signature $_.Signer $_.Issuer $iisAddOnRoots) })
        }
        catch { if ($iisInstalled -eq 'YES') { $modulesReadable = $false; $hn.Add('IIS global modules could not be read.') } }

        # 4. IIS logs: requests for 8.3 short file names (~1) answered with 404 or 206, as used by iis2bleed,
        #    plus an optional custom pattern. Leads only: scanners produce the same requests.
        $logHits = New-Object System.Collections.Generic.List[object]
        $shortRx = '~[0-9][^ ]* .* (404|206) '
        $roots = @("$env:SystemDrive\inetpub\logs\LogFiles", "$env:windir\System32\LogFiles\HTTPERR") + @($sites | ForEach-Object LogDirectory) |
            Where-Object { $_ } | Sort-Object -Unique
        $webFiles = New-Object System.Collections.Generic.List[object]
        $webExt = '.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.svc', '.config', '.cs', '.vb', '.dll'
        $evt1309 = 0
        # Context for a log hit (8.5.0), so scanner traffic can be told apart without exporting raw requests: time of the
        # first and last hit (log time: UTC in IIS site logs, local time in HTTPERR) and the number of distinct client
        # addresses (c-ip from the #Fields header) with up to 5 of them (8.5.1: compare with the address of an internal
        # vulnerability scanner). $AllIps collects the addresses of all files of this server.
        $getLogContext = {
            param($Lines, [string]$FieldsLine, [hashtable]$AllIps)
            $names = @(); if ($FieldsLine) { $names = @(($FieldsLine -replace '^#Fields:\s*', '').Trim() -split '\s+') }
            $iDate = [array]::IndexOf($names, 'date'); $iTime = [array]::IndexOf($names, 'time'); $iIp = [array]::IndexOf($names, 'c-ip')
            if ($iDate -lt 0 -or $iTime -lt 0) { $iDate = 0; $iTime = 1 }
            $first = ''; $last = ''; $ips = @{}
            foreach ($ln in @($Lines)) {
                $p = "$ln".Trim() -split '\s+'
                if ($p.Count -gt [math]::Max($iDate, $iTime) -and $p[$iDate] -match '^\d{4}-\d\d-\d\d$' -and $p[$iTime] -match '^\d\d:\d\d:\d\d') {
                    $t = '{0} {1}' -f $p[$iDate], $p[$iTime].Substring(0, 8)
                    if (-not $first -or [string]::CompareOrdinal($t, $first) -lt 0) { $first = $t }
                    if (-not $last -or [string]::CompareOrdinal($t, $last) -gt 0) { $last = $t }
                }
                if ($iIp -ge 0 -and $p.Count -gt $iIp -and $p[$iIp] -and $p[$iIp] -ne '-') { $ips[$p[$iIp]] = $true; if ($null -ne $AllIps) { $AllIps[$p[$iIp]] = $true } }
            }
            [pscustomobject]@{ FirstHit = $first; LastHit = $last; Clients = $(if ($iIp -ge 0) { $ips.Count } else { $null }); ClientAddresses = @($ips.Keys | Sort-Object | Select-Object -First 5) }
        }
        $logIps = @{}; $logIpsKnown = $true; $logUnreadable = 0
        # -HuntIgnoreClient (1.1.0): log hits whose client address (c-ip) is listed, for example an internal vulnerability scanner,
        # are counted apart and are not leads. Without a c-ip field in a log file the hits are kept (and counted in NoField).
        $ignoreIp = @{}; foreach ($a in @("$IgnoreClients" -split ',' | Where-Object { $_ })) { $ignoreIp[$a.Trim()] = $true }
        $logIgnored = @{ Lines = 0; NoField = 0 }
        $getIpIndex = { param([string]$FieldsLine) if (-not $FieldsLine) { return -1 }; [array]::IndexOf(@(($FieldsLine -replace '^#Fields:\s*', '').Trim() -split '\s+'), 'c-ip') }
        $isIgnoredLine = { param([string]$Line, [int]$Index) $q = $Line.Trim() -split '\s+'; $q.Count -gt $Index -and $ignoreIp.ContainsKey($q[$Index]) }

        if (-not $Deep) {
            # Locked or unreadable files are counted and no longer abort the whole folder (3.3/3.4 stopped at the first error).
            foreach ($root in $roots) {
                if (-not (Test-Path -LiteralPath $root)) { continue }
                $unreadable = 0
                try {
                    foreach ($lf in @(Get-ChildItem -LiteralPath $root -Filter *.log -Recurse -File -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $since)) {
                        try {
                            $m1 = @(Select-String -LiteralPath $lf.FullName -Pattern $shortRx -ErrorAction Stop)
                            $m2 = if ($HuntPattern) { @(Select-String -LiteralPath $lf.FullName -Pattern $HuntPattern -ErrorAction Stop) } else { @() }
                            if ($m1.Count -or $m2.Count) {
                                $fields = @(Select-String -LiteralPath $lf.FullName -Pattern '^#Fields: ' -List -ErrorAction SilentlyContinue)
                                $fieldsLine = if ($fields.Count) { $fields[0].Line } else { '' }
                                $timeBase = if ($lf.FullName -match '\\HTTPERR\\') { 'local' } else { 'UTC' }
                                if ($ignoreIp.Count) {
                                    $iIgn = & $getIpIndex $fieldsLine
                                    if ($iIgn -lt 0) { $logIgnored.NoField++ }
                                    else {
                                        $k1 = @($m1 | Where-Object { -not (& $isIgnoredLine $_.Line $iIgn) }); $k2 = @($m2 | Where-Object { -not (& $isIgnoredLine $_.Line $iIgn) })
                                        $logIgnored.Lines += ($m1.Count - $k1.Count) + ($m2.Count - $k2.Count); $m1 = $k1; $m2 = $k2
                                    }
                                }
                                foreach ($pair in @(@{ M = $m1; C = 'short name ~1 with 404/206 (iis2bleed-style)' }, @{ M = $m2; C = 'custom -HuntPattern' })) {
                                    if (-not @($pair.M).Count) { continue }
                                    $ctx = & $getLogContext @($pair.M | ForEach-Object Line) $fieldsLine $logIps
                                    if ($null -eq $ctx.Clients) { $logIpsKnown = $false }
                                    $logHits.Add([pscustomobject]@{ File = $lf.FullName; Check = $pair.C; Matches = @($pair.M).Count; FirstLine = @($pair.M)[0].LineNumber
                                                                    FirstHit = $ctx.FirstHit; LastHit = $ctx.LastHit; TimeBase = $timeBase; Clients = $ctx.Clients; ClientAddresses = $ctx.ClientAddresses })
                                }
                            }
                        }
                        catch { $unreadable++ }
                    }
                }
                catch { $logUnreadable++; $manual.Add("Log hunt incomplete for $root") }
                $logUnreadable += $unreadable
                if ($unreadable) { $manual.Add("Log hunt: $unreadable file(s) in $root could not be read (locked or access denied).") }
            }
            # 5. Web files created or changed in the period (webshell drop).
            foreach ($s in $sites) {
                if (-not $s.PhysicalPath -or -not (Test-Path -LiteralPath $s.PhysicalPath)) { continue }
                try {
                    Get-ChildItem -LiteralPath $s.PhysicalPath -Recurse -File -ErrorAction SilentlyContinue |
                        Where-Object { $_.Extension -in $webExt -and ($_.LastWriteTime -ge $since -or $_.CreationTime -ge $since) } | Select-Object -First 200 |
                        ForEach-Object { $webFiles.Add([pscustomobject]@{ Site = $s.Name; File = $_.FullName; Created = $_.CreationTime; Modified = $_.LastWriteTime }) }
                }
                catch { $manual.Add("Web root scan incomplete for site $($s.Name)") }
            }
            $evt1309 = try { @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1309; StartTime = $since } -ErrorAction Stop).Count } catch { 0 }
        }
        else {
            # ---- -DeepHunt: bounded, read-only, every area reports its coverage -------------------
            function Add-DCov([string]$Area, [string]$State, [int]$Count, [string]$Detail) {
                $dCoverage.Add([pscustomobject]@{ Area = $Area; State = $State; Examined = $Count; Detail = $Detail })
                if ($State -in 'INCOMPLETE', 'LIMITED') { $manual.Add("Deep hunt - ${Area}: $State. $Detail") }
            }
            function Add-DFinding([string]$Type, [string]$Level, $When, [string]$Source, [string]$Detail, [string]$Rule, [string]$Sha) {
                if ($dFindings.Count -ge $dFindingCap) { $dState.Capped = $true; return }
                $t = ''
                if ($When) { try { $t = ([datetime]$When).ToString('o') } catch { } }
                $dFindings.Add([pscustomobject]@{ Type = $Type; Level = $Level; Time = $t; Source = $Source; Detail = $Detail; Rule = $Rule; SHA256 = $Sha })
            }
            function ConvertTo-LogTime([string]$Line, [bool]$IsUtc) {
                # W3C logs: yyyy-MM-dd HH:mm:ss. IIS site logs are UTC; HTTPERR logs are written in local time.
                if ($Line -match '^(\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d)\s') {
                    try {
                        $style = if ($IsUtc) { [Globalization.DateTimeStyles]::AssumeUniversal } else { [Globalization.DateTimeStyles]::AssumeLocal }
                        return ([datetime]::ParseExact("$($Matches[1]) $($Matches[2])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, $style)).ToLocalTime()
                    }
                    catch { }
                }
                return $null
            }
            function Get-EventsSafe([hashtable]$Filter, [int]$Max) {
                # Get-WinEvent THROWS when nothing matches. That is a normal clean result, not an error.
                try { Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop }
                catch {
                    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -like 'No events were found*') { return }
                    throw
                }
            }

            # 1. IIS / HTTPERR logs: streaming scan, bounded by MaxLogFiles / MaxLogMB, raw lines are never exported.
            $rxOpt = ([System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Compiled)
            # Block test uses the custom pattern (if any) OR the iis2bleed-style short-name rule; findings are labelled per line.
            $rxUser = if ($HuntPattern) { New-Object System.Text.RegularExpressions.Regex($HuntPattern, $rxOpt) } else { $null }
            $rx = New-Object System.Text.RegularExpressions.Regex($(if ($HuntPattern) { "($HuntPattern)|($shortRx)" } else { $shortRx }), $rxOpt)
            $buf = New-Object char[] 1048576
            $sha = [Security.Cryptography.SHA256]::Create()
            $logFiles = 0; $logScanned = 0; $logFail = 0; $logLimited = $false; $byteCap = [int64]$MaxLogMB * 1MB
            :allLogs foreach ($root in $roots) {
                if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
                $isUtc = $root -notmatch 'HTTPERR'
                try { $cands = @(Get-ChildItem -LiteralPath $root -Filter *.log -Recurse -File -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $since | Sort-Object LastWriteTime -Descending) }
                catch { $logFail++; continue }
                foreach ($lf in $cands) {
                    if ($logFiles -ge $MaxLogFiles) { $logLimited = $true; break allLogs }
                    $logFiles++
                    $fs = $null; $sr = $null
                    try {
                        $fs = [IO.File]::Open($lf.FullName, 'Open', 'Read', 'ReadWrite')   # IIS keeps the current log open for writing
                        $sr = New-Object System.IO.StreamReader -ArgumentList $fs
                        # Block-wise scan: one regex test per 1 MB block; lines are only split and numbered when the block matches.
                        $cnt = 0; $first = 0; $perFile = 0; $lineBase = 0; $carry = ''
                        $fields = @(Select-String -LiteralPath $lf.FullName -Pattern '^#Fields: ' -List -ErrorAction SilentlyContinue)
                        $fieldsLine = if ($fields.Count) { $fields[0].Line } else { '' }
                        $fileIps = @{}; $fFirst = ''; $fLast = ''; $fState = @{ ClientsKnown = $true }
                        $iIgn = if ($ignoreIp.Count) { & $getIpIndex $fieldsLine } else { -1 }
                        if ($ignoreIp.Count -and $iIgn -lt 0) { $logIgnored.NoField++ }
                        $onHit = {
                            param($hitLine, $hitNo)
                            if ($iIgn -ge 0 -and (& $isIgnoredLine $hitLine $iIgn)) { $logIgnored.Lines++; return }
                            $cnt++; if (-not $first) { $first = $hitNo }
                            $c1 = & $getLogContext @($hitLine) $fieldsLine $fileIps
                            if ($null -eq $c1.Clients) { $fState.ClientsKnown = $false }
                            if ($c1.FirstHit -and (-not $fFirst -or [string]::CompareOrdinal($c1.FirstHit, $fFirst) -lt 0)) { $fFirst = $c1.FirstHit }
                            if ($c1.LastHit -and (-not $fLast -or [string]::CompareOrdinal($c1.LastHit, $fLast) -gt 0)) { $fLast = $c1.LastHit }
                            if ($perFile -lt 20) {
                                $perFile++
                                $digest = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($hitLine)))).Replace('-', '').ToLowerInvariant()
                                $isUserHit = $rxUser -and $rxUser.IsMatch($hitLine)
                                Add-DFinding $(if ($isUserHit) { 'HTTP_PATTERN' } else { 'HTTP_SHORTNAME' }) 'LEAD' (ConvertTo-LogTime $hitLine $isUtc) $lf.FullName "line=$hitNo; matched regex; raw request not exported" $(if ($isUserHit) { $HuntPattern } else { 'short name ~1 with 404/206 (iis2bleed-style)' }) $digest
                            }
                        }
                        while (($read = $sr.Read($buf, 0, $buf.Length)) -gt 0) {
                            $text = $carry + [string]::new($buf, 0, $read)
                            $cut = $text.LastIndexOf([char]10)
                            if ($cut -lt 0) { $carry = $text; if ($carry.Length -gt 200000) { $carry = ''; $logLimited = $true }; continue }
                            $block = $text.Substring(0, $cut + 1); $carry = $text.Substring($cut + 1)
                            if ($rx.IsMatch($block)) {
                                $i = 0
                                foreach ($ln in $block.Split([char]10)) {
                                    $i++
                                    if ($ln.Length -gt 50000) { $logLimited = $true; continue }
                                    if ($rx.IsMatch($ln)) { . $onHit $ln ($lineBase + $i) }
                                }
                            }
                            $lineBase += $block.Length - $block.Replace("`n", '').Length
                            if ($fs.Position -gt $byteCap) { $logLimited = $true; break }
                        }
                        if ($carry.Length -and $rx.IsMatch($carry)) { . $onHit $carry ($lineBase + 1) }
                        if ($cnt) {
                            foreach ($k in $fileIps.Keys) { $logIps[$k] = $true }
                            if (-not $fState.ClientsKnown) { $logIpsKnown = $false }
                            $logHits.Add([pscustomobject]@{ File = $lf.FullName; Check = 'deep log scan (see Findings.csv)'; Matches = $cnt; FirstLine = $first
                                                            FirstHit = $fFirst; LastHit = $fLast; TimeBase = $(if ($isUtc) { 'UTC' } else { 'local' }); Clients = $(if ($fState.ClientsKnown) { $fileIps.Count } else { $null }); ClientAddresses = @($fileIps.Keys | Sort-Object | Select-Object -First 5) })
                        }
                        $logScanned++
                    }
                    catch { $logFail++ }
                    finally { if ($sr) { $sr.Dispose() }; if ($fs) { $fs.Dispose() } }
                }
            }
            $sha.Dispose()
            $logState = if ($logLimited) { 'LIMITED' } elseif ($logFail) { 'INCOMPLETE' } elseif (-not $logScanned) { 'UNAVAILABLE' } else { 'OK' }
            Add-DCov 'IIS/HTTPERR logs' $logState $logScanned "candidate files=$logFiles; unreadable=$logFail; limits: $MaxLogFiles files, $MaxLogMB MB per file; retention before the window unknown"

            # 2. Recently changed application files in ALL virtual directories (leads: deployments look the same).
            $webCount = 0; $webFail = 0; $webLimited = $false; $seenFiles = @{}
            :allWeb foreach ($s in $sites) {
                foreach ($p in @(@($s.AllPaths) + @($s.PhysicalPath) | Where-Object { $_ } | Sort-Object -Unique)) {
                    if (-not (Test-Path -LiteralPath $p -PathType Container)) { $webFail++; continue }
                    # Manual walk: skips reparse points, node_modules and .git; one unreadable folder does not stop the rest.
                    $stack = New-Object System.Collections.Generic.Stack[string]
                    $stack.Push($p)
                    while ($stack.Count) {
                        $dir = $stack.Pop()
                        try {
                            $di = New-Object System.IO.DirectoryInfo -ArgumentList $dir
                            foreach ($sub in $di.EnumerateDirectories()) {
                                if ($sub.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                                if ($sub.Name -in 'node_modules', '.git') { continue }
                                $stack.Push($sub.FullName)
                            }
                            foreach ($f in $di.EnumerateFiles()) {
                                if ($webExt -notcontains $f.Extension.ToLowerInvariant()) { continue }
                                if (-not ($f.LastWriteTime -ge $since -or $f.CreationTime -ge $since)) { continue }
                                if ($seenFiles.ContainsKey($f.FullName)) { continue }
                                $seenFiles[$f.FullName] = $true
                                if ($webCount -ge $MaxWebFiles) { $webLimited = $true; break allWeb }
                                $webCount++
                                $digest = ''
                                if ($f.Length -le 20MB) { try { $digest = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $webFail++ } }
                                $webFiles.Add([pscustomobject]@{ Site = $s.Name; File = $f.FullName; Created = $f.CreationTime; Modified = $f.LastWriteTime; SHA256 = $digest })
                                Add-DFinding 'RECENT_WEB_FILE' 'LEAD' $f.LastWriteTime $f.FullName "site=$($s.Name); created=$($f.CreationTime.ToString('o')); size=$($f.Length); may be a normal deployment" 'recent application file' $digest
                            }
                        }
                        catch { $webFail++ }
                    }
                }
            }
            # 8.5.1: without IIS there are no web files to check; NOT APPLICABLE is not a gap (only INCOMPLETE/UNAVAILABLE/LIMITED are).
            $webState = if ($webLimited) { 'LIMITED' } elseif ($webFail) { 'INCOMPLETE' } elseif (-not $sites.Count -and $iisInstalled -eq 'NO') { 'NOT APPLICABLE' } elseif (-not $sites.Count) { 'UNAVAILABLE' } else { 'OK' }
            $webDetail = if ($webState -eq 'NOT APPLICABLE') { 'no IIS on this server' } else { "failures=$webFail; limit $MaxWebFiles files; node_modules/.git/reparse points skipped; changes are deployment candidates, not proof of a web shell" }
            Add-DCov 'Web file changes' $webState $webCount $webDetail

            # 3. Process creation by the IIS worker: read in check 2 above (same events as -ThreatHunt, up to 20000 per log,
            #    wider tool list). Needs Sysmon or Security 4688 auditing and enough retention; no event does NOT mean no
            #    process was started. The children are counted once (HuntW3wpChildren); the findings below are for Findings.csv.
            $procOk = 0
            foreach ($pc in $procCov) {
                Add-DCov $pc.Area $pc.State $pc.Count $pc.Detail
                if ($pc.State -ne 'UNAVAILABLE') { $procOk++ }
            }
            foreach ($w in $huntW3wpChildren) {
                Add-DFinding 'IIS_CHILD_PROCESS' 'HIGH' $w.Time $w.Source "parent=w3wp.exe; child=$(Split-Path -Leaf $w.Process)" 'web worker started a command interpreter or LOLBin' ''
            }

            # 4. ASP.NET event 1309 (context only; also fires for harmless application errors).
            try {
                $ev1309 = @(Get-EventsSafe @{ LogName = 'Application'; Id = 1309; StartTime = $since } $MaxEvents)
                $evt1309 = $ev1309.Count
                Add-DCov 'ASP.NET 1309' $(if ($ev1309.Count -ge $MaxEvents) { 'LIMITED' } else { 'OK' }) $ev1309.Count 'Context only; includes benign application exceptions'
            }
            catch { Add-DCov 'ASP.NET 1309' 'UNAVAILABLE' 0 $_.Exception.Message }

            # 5. Local Defender telemetry, read in check 1 above. IIS/webshell-related detections are strong signals (same filter
            #    as -ThreatHunt, counted once in HuntDefender); any other detection in the window is listed as a lead.
            #    This is NOT a Microsoft Defender for Endpoint (cloud) query.
            if ($defErr) { Add-DCov 'Defender AV (local)' 'UNAVAILABLE' 0 $defErr }
            else {
                foreach ($t in $defAll) {
                    if (@($huntDefender) -contains $t) {
                        Add-DFinding 'DEFENDER_DETECTION' 'HIGH' $t.Time 'Microsoft Defender Antivirus' "Threat=$($t.Threat); ActionSuccess=$($t.Action)" 'IIS/webshell-related detection; correlate in the Defender portal' ''
                    }
                    else {
                        Add-DFinding 'DEFENDER_OTHER' 'LEAD' $t.Time 'Microsoft Defender Antivirus' "Threat=$($t.Threat); ActionSuccess=$($t.Action)" 'other local detection in the window; check whether it touched the web server' ''
                    }
                }
                Add-DCov 'Defender AV (local)' 'OK' $defAll.Count "IIS/webshell-related: $($huntDefender.Count). Local telemetry only, not MDE alerts; no detection is not proof of a clean server"
            }

            # 6. Time association between a HIGH finding and a log pattern hit (association, not proof).
            $highs = @($dFindings | Where-Object { $_.Level -eq 'HIGH' -and $_.Time })
            $lhits = @($dFindings | Where-Object { $_.Type -in 'HTTP_PATTERN', 'HTTP_SHORTNAME' -and $_.Time })
            $corr = 0
            foreach ($h in $highs) {
                if ($corr -ge 100) { break }
                foreach ($l in $lhits) {
                    if ([math]::Abs(([datetime]$h.Time - [datetime]$l.Time).TotalMinutes) -le 5) {
                        Add-DFinding 'TIME_CORRELATION' 'HIGH' $h.Time $h.Source "within 5 min of an HTTP log pattern hit (hash $($l.SHA256)); temporal association only" 'two independent telemetry sources' ''
                        $corr++; break
                    }
                }
            }
            if ($dState.Capped) { $manual.Add("Deep hunt: finding limit ($dFindingCap) reached; the list is truncated.") }
        }

        # Defender and w3wp-child findings are already counted in HuntDefender / HuntW3wpChildren: count them once.
        $nHigh = @($dFindings | Where-Object { $_.Level -eq 'HIGH' -and $_.Type -notin 'DEFENDER_DETECTION', 'IIS_CHILD_PROCESS' }).Count
        $nLead = @($dFindings | Where-Object Level -eq 'LEAD').Count
        $huntStrong = $huntDefender.Count + $huntW3wpChildren.Count + $huntModules.Count + $nHigh
        if ($huntDefender.Count)     { $manual.Add("THREAT HUNT: $($huntDefender.Count) Defender detection(s) related to IIS/webshells since $($since.ToString('yyyy-MM-dd')). Investigate before patching further; keep evidence.") }
        if ($huntW3wpChildren.Count) { $manual.Add("THREAT HUNT: w3wp.exe started $($huntW3wpChildren.Count) shell/recon process(es). Typical webshell activity; investigate.") }
        if ($huntModules.Count)      { $manual.Add("THREAT HUNT: IIS native module(s) loaded from outside the IIS folder: $(@($huntModules | ForEach-Object Name) -join ', '). Verify each is legitimate.") }
        if ($nHigh)                  { $manual.Add("THREAT HUNT: $nHigh high-confidence deep-hunt finding(s) (see Findings.csv). Investigate; keep evidence.") }
        if ($huntW3wpCompile.Count)  { $manual.Add("Threat hunt: w3wp.exe ran the .NET C#/VB compiler $($huntW3wpCompile.Count) time(s) for ASP.NET dynamic compilation (Temporary ASP.NET Files). Lead only: normal after a deployment or an app pool restart.") }
        # 1.0.1: process events only matter for w3wp.exe child processes; without IIS there is no w3wp.exe, so missing
        # process events are not a blind spot (no gap, no Defender query, not INCOMPLETE). IIS status UNKNOWN keeps the check.
        $procRelevant = $iisInstalled -ne 'NO'
        if ($procRelevant -and -not $sawProcLog) {
            $mdeName = "$env:COMPUTERNAME".ToLowerInvariant()
            $manual.Add("Threat hunt: no process creation events (Security 4688 or Sysmon), so w3wp.exe child processes were not checked. Check them in Microsoft Defender for Endpoint (Advanced hunting): DeviceProcessEvents | where Timestamp > ago(30d) and (DeviceName =~ `"$mdeName`" or DeviceName startswith `"$mdeName.`") and InitiatingProcessFileName =~ `"w3wp.exe`" and FileName !in~ (`"csc.exe`", `"vbc.exe`", `"cvtres.exe`", `"conhost.exe`") | summarize Count = count(), First = min(Timestamp), Last = max(Timestamp), Commands = make_set(ProcessCommandLine, 10) by FileName")
        }
        if ($huntModulesKnown.Count) { $manual.Add("Threat hunt: known Microsoft IIS module(s) outside inetsrv (valid Microsoft signature, under Program Files\IIS): $(@($huntModulesKnown | ForEach-Object Name | Select-Object -Unique) -join ', '). Lead only: check that the installed version is expected and patched.") }
        if ($logHits.Count) {
            # The 3.4 text, then the context (8.5.0): time span of the hits, distinct client addresses (8.5.1: up to 5 listed), and
            # whether IIS is installed.
            $ctxFirst = @($logHits | ForEach-Object FirstHit | Where-Object { $_ } | Sort-Object)
            $ctxLast = @($logHits | ForEach-Object LastHit | Where-Object { $_ } | Sort-Object)
            $ctxBase = @($logHits | ForEach-Object TimeBase | Where-Object { $_ } | Sort-Object -Unique)
            $ctxParts = @()
            if ($ctxFirst.Count) { $ctxParts += 'hits {0} to {1} ({2} log time)' -f $ctxFirst[0], $ctxLast[-1], $(if ($ctxBase.Count -eq 1) { $ctxBase[0] } else { 'UTC in IIS logs, local in HTTPERR' }) }
            $ipList = @($logIps.Keys | Sort-Object)
            $ipText = if ($ipList.Count) { ': ' + (@($ipList | Select-Object -First 5) -join ', ') + $(if ($ipList.Count -gt 5) { ' and {0} more' -f ($ipList.Count - 5) } else { '' }) } else { '' }
            $ctxParts += if ($logIpsKnown) { '{0} client address(es){1}' -f $logIps.Count, $ipText } else { 'client addresses not counted (no c-ip field)' }
            if ($iisInstalled -ne 'YES') { $ctxParts += 'no IIS on this server: HTTP.sys only (for example WinRM)' }
            $manual.Add("Threat hunt: $(($logHits | Measure-Object Matches -Sum).Sum) suspicious log line(s) in $($logHits.Count) file(s). Review; scanners cause similar entries. Context: $($ctxParts -join '; '). Files and line numbers: HuntLogHits in Details.json.")
        }
        if ($logIgnored.Lines)       { $manual.Add("Threat hunt: $($logIgnored.Lines) suspicious log line(s) from ignored client address(es) (-HuntIgnoreClient) were not counted as leads.") }
        if ($logIgnored.NoField)     { $manual.Add("Threat hunt: -HuntIgnoreClient could not be applied to $($logIgnored.NoField) log file(s) without a c-ip field; their hits are counted.") }
        if ($webFiles.Count)         { $manual.Add("Threat hunt: $($webFiles.Count) web file(s) created/changed in the last $HuntDays days. Confirm they are legitimate deployments (webshell check).") }
        if ($evt1309 -gt 0)          { $manual.Add("Threat hunt: $evt1309 ASP.NET event(s) 1309 since $($since.ToString('yyyy-MM-dd')). Context only (normal application errors cause them too); check the Application log, source ASP.NET, for view state or deserialization errors.") }

        # Blind spots of this hunt (8.5.0): what could not be checked, shown in the overview (HuntGaps).
        $gaps = New-Object System.Collections.Generic.List[string]
        if ($procRelevant -and -not $sawProcLog) { $gaps.Add('no process events (w3wp children not checked)') }
        elseif ($procRelevant -and @($procCov | Where-Object State -eq 'LIMITED').Count) { $gaps.Add('process events limited to the newest 20000') }
        $noCmd = @($huntW3wpChildren | Where-Object { -not "$($_.CommandLine)" }).Count
        if ($noCmd) { $gaps.Add("command line not logged for $noCmd w3wp child process(es)") }
        if ($defErr) { $gaps.Add('Defender not readable') }
        if (-not $modulesReadable) { $gaps.Add('IIS modules not readable') }
        if ($logUnreadable) { $gaps.Add("$logUnreadable log file(s) or folder(s) unreadable") }
        if ($Deep -and @($dCoverage | Where-Object { $_.State -in 'INCOMPLETE', 'UNAVAILABLE', 'LIMITED' -and $_.Area -notmatch 'process creation' }).Count) { $gaps.Add('deep hunt coverage incomplete (see Coverage.csv)') }
        $huntGaps = $gaps -join '; '
        $huntSince = $since; $huntLogHits = $logHits.ToArray(); $huntWebFiles = $webFiles.ToArray(); $hunt1309 = $evt1309; $huntNotes = $hn.ToArray()

        $covBad = @($dCoverage | Where-Object { $_.State -in 'INCOMPLETE', 'UNAVAILABLE', 'LIMITED' -and $_.Area -notmatch 'process creation' }).Count
        if ($Deep -and $procRelevant -and -not $procOk) { $covBad++ }
        $huntStatus = if ($huntStrong) { 'INVESTIGATE' }
                      elseif ($logHits.Count -or $webFiles.Count -or $nLead) { 'TRIAGE LEADS' }
                      elseif (-not $Deep) { 'NO STRONG SIGNALS' }
                      elseif ($covBad) { 'INCOMPLETE / NO INDICATORS OBSERVED' }
                      else { 'NO INDICATORS OBSERVED (BOUNDED)' }

    }

    [pscustomobject]@{
        ComputerName     = $env:COMPUTERNAME
        ScanTime         = Get-Date
        OS               = $os.Caption
        Build            = "$build.$ubr"
        MatrixOS         = if ($rows.Count) { $rows[0].OS } else { 'Not in fix matrix' }
        IISInstalled     = $iisInstalled
        IISRunning       = $iisRunning
        IISVersion       = $iisVersion
        AspNet           = $aspNet
        AspNetSignals    = ($aspSignals -join '; ')
        Exposure         = $exposure
        NetFramework4    = $net4
        NetFx35          = $net35
        Exchange         = $exchange
        SharePoint       = $sharepoint
        ContainerHost    = $containerHost
        RequiredKB       = ($requiredKB -join ', ')
        KBEvidence       = $kbEvidence
        FileStatus       = $fileStatus
        Files            = $files
        PatchInstalledAt = $patchAt
        PatchTimeSource  = $patchSrc
        LastBoot         = $boot
        UptimeDays       = [math]::Round(((Get-Date) - $boot).TotalDays, 1)
        RebootPending    = $rebootPending
        RebootSignals    = ($signals -join ', ')
        RebootAfterPatch = $rebootAfter
        RebootHistory    = $rebootHistory
        W3wpCount        = $workers.Count
        StaleW3wp        = $staleW3wp
        Workers          = $workers
        OobKB            = $oobKb
        OobMinBuild      = if ($oobRow) { "$build.$($oobRow.MinUBR)" } else { '' }
        OobStatus        = $oobStatus
        OobDetail        = $oobDetail
        OobEvidence      = $oobEvidence
        OobInstalledAt   = $oobAt
        OobTimeSource    = $oobSrc
        FormsAuth        = $formsAuth
        FormsAuthSites   = ($formsSites -join ', ')
        HttpSys          = $httpStatus
        HttpSysDetail    = $httpDetail
        HttpKB           = $httpKb
        HttpMinBuild     = $httpMinBuild
        HttpEvidence     = $httpEvidence
        NetFixedBy       = $netFixedBy
        OobFixedBy       = $oobFixedBy
        HttpFixedBy      = $httpFixedBy
        StaticMachineKey = $staticKey
        MachineKeyFiles  = ($mkFiles -join '; ')
        KeyRotation      = $keyRotation
        KeyRotationRef   = $keyRef
        KeyRotationMarker = $keyMarker
        MachineKeyModified = $keyModified
        HuntDefender     = $huntDefender
        HuntW3wpChildren = $huntW3wpChildren
        HuntW3wpCompile  = $huntW3wpCompile
        HuntModules      = $huntModules
        HuntModulesKnown = $huntModulesKnown
        HuntStrong       = $huntStrong
        HuntNotes        = $huntNotes
        Sites            = $sites
        AppPools         = $pools
        HuntEnabled      = $Hunt
        HuntSince        = $huntSince
        HuntLogHits      = $huntLogHits
        HuntLogIgnored   = $logIgnored.Lines
        HuntWebFiles     = $huntWebFiles
        HuntEvent1309    = $hunt1309
        ScanSeconds      = [math]::Round($swScan.Elapsed.TotalSeconds, 1)
        FastLite         = $lite
        HuntDeep         = $Deep
        HuntStatus       = $huntStatus
        HuntGaps         = $huntGaps
        HuntFindings     = $dFindings.ToArray()
        HuntCoverage     = $dCoverage.ToArray()
        ManualChecks     = $manual.ToArray()
        Notes            = $notes.ToArray()
        ScanError        = $null
    }
}
#endregion

#region Evaluation and reporting --------------------------------------------------------------------
function New-ErrorResult {
    param([string]$Target, [string]$Message)
    [pscustomobject]@{
        ComputerName = $Target; ScanTime = Get-Date; OS = ''; Build = ''; MatrixOS = ''
        IISInstalled = 'UNKNOWN'; IISRunning = 'UNKNOWN'; IISVersion = ''; AspNet = 'UNKNOWN'; AspNetSignals = ''; Exposure = 'UNKNOWN'
        NetFramework4 = ''; NetFx35 = $null; Exchange = $null; SharePoint = $null; ContainerHost = $null
        RequiredKB = ''; KBEvidence = @(); FileStatus = 'UNKNOWN'; Files = @(); PatchInstalledAt = $null; PatchTimeSource = ''
        LastBoot = $null; UptimeDays = $null; RebootPending = $null; RebootSignals = ''; RebootAfterPatch = 'UNKNOWN'; RebootHistory = @()
        W3wpCount = $null; StaleW3wp = $null; Workers = @(); HttpSys = 'UNKNOWN'; HttpSysDetail = ''
        OobKB = ''; OobMinBuild = ''; OobStatus = 'UNKNOWN'; OobDetail = ''; OobEvidence = @(); OobInstalledAt = $null; OobTimeSource = ''; FormsAuth = 'UNKNOWN'; FormsAuthSites = ''
        HttpKB = ''; HttpMinBuild = ''; HttpEvidence = @(); NetFixedBy = ''; OobFixedBy = ''; HttpFixedBy = ''; StaticMachineKey = 'UNKNOWN'; MachineKeyFiles = ''; KeyRotation = ''; KeyRotationRef = ''; KeyRotationMarker = ''; MachineKeyModified = ''
        HuntDefender = @(); HuntW3wpChildren = @(); HuntW3wpCompile = @(); HuntModules = @(); HuntModulesKnown = @(); HuntStrong = 0; HuntNotes = @()
        Sites = @(); AppPools = @(); HuntEnabled = $false; HuntSince = $null; HuntLogHits = @(); HuntLogIgnored = 0; HuntWebFiles = @(); HuntEvent1309 = $null
        ScanSeconds = $null; FastLite = $false; HuntDeep = $false; HuntStatus = 'NOT RUN'; HuntGaps = ''; HuntFindings = @(); HuntCoverage = @()
        ManualChecks = @("Not assessed: $Message. Check DNS, WinRM (5985/5986), firewall and credentials, or run the script locally on the server.")
        Notes = @(); ScanError = $Message
    }
}

function Get-CveStates {
    # Per-CVE state for one server: VULN, NOFIX, REBOOT, OK, NA (not affected) or UNKNOWN.
    param($r)
    $kbSeen = @($r.KBEvidence | Where-Object { $_.Found }).Count -gt 0
    $net = switch ($r.FileStatus) {
        'VULNERABLE'    { if ($r.RebootPending -and $kbSeen) { 'REBOOT' } else { 'VULN' } }
        'NO FIX MAPPED' { 'NOFIX' }
        # Only a proven restart after the .NET patch counts: w3wp.exe must have loaded the new System.Web.dll.
        'FIXED'         { if ($r.RebootPending -or $r.RebootAfterPatch -ne 'YES' -or $r.StaleW3wp -gt 0) { 'REBOOT' } else { 'OK' } }
        default         { 'UNKNOWN' }
    }
    $os = { param($v) switch ($v) {
        'VULNERABLE'     { 'VULN' }
        'REBOOT PENDING' { 'REBOOT' }
        'NO FIX MAPPED'  { 'NOFIX' }
        'NOT AFFECTED'   { 'NA' }
        # The OS build only reaches the fixed revision after the update completes at restart.
        'FIXED'          { if ($r.RebootPending) { 'REBOOT' } else { 'OK' } }
        default          { 'UNKNOWN' }
    } }
    @{ Net = $net; Oob = (& $os $r.OobStatus); Http = (& $os $r.HttpSys) }
}

function Get-NemesAction {
    param($r)
    if ($r.ScanError) { return 'CHECK MANUALLY' }
    if ($r.HuntStrong -gt 0) { return 'INVESTIGATE' }   # Defender, w3wp child process, non-Microsoft IIS module, or a -DeepHunt HIGH finding
    $st = Get-CveStates $r
    # Exposure differs per flaw: NemesIIS and CVE-2026-105519 need IIS + classic ASP.NET; iis2bleed needs IIS (HTTP.sys).
    $aspExposed = "$($r.Exposure)" -like 'EXPOSED*' -or $r.Exposure -eq 'UNKNOWN'
    $iisExposed = $r.IISInstalled -ne 'NO'
    $relevant = @(); if ($aspExposed) { $relevant += $st.Net, $st.Oob }; if ($iisExposed) { $relevant += $st.Http }
    $other = @(); if (-not $aspExposed) { $other += $st.Net, $st.Oob }; if (-not $iisExposed) { $other += $st.Http }
    if ($relevant -contains 'VULN')    { return 'PATCH REQUIRED' }
    if ($relevant -contains 'NOFIX')   { return 'ESCALATE' }
    if ($relevant -contains 'UNKNOWN') { return 'CHECK MANUALLY' }
    if ($relevant -contains 'REBOOT')  { return 'REBOOT REQUIRED' }
    if ($other -contains 'VULN' -or $other -contains 'NOFIX' -or $other -contains 'UNKNOWN') { return 'NOT EXPOSED - PATCH IN CYCLE' }
    if ($iisExposed) {
        # -Conservative: the embedded thresholds are provisional, so do not claim PATCHED until the operator validated them.
        if ($Conservative -and -not $TrustEmbeddedBaselines) { return 'PATCHED - VERIFY BASELINE' }
        return 'PATCHED'
    }
    return 'NOT EXPOSED'
}

function ConvertTo-HtmlText($v) { [System.Net.WebUtility]::HtmlEncode([string]$v) }
function Format-When($d) {
    if (-not $d) { return '' }
    $d = [datetime]$d
    if ($d.TimeOfDay.Ticks -eq 0) { $d.ToString('yyyy-MM-dd') } else { $d.ToString('yyyy-MM-dd HH:mm') }
}
function Get-Badge([string]$Text, [string]$Level) { '<span class="b {0}">{1}</span>' -f $Level, (ConvertTo-HtmlText $Text) }

function Get-ActionLevel([string]$a) {
    if ($a -in 'INVESTIGATE', 'PATCH REQUIRED', 'ESCALATE') { 'bad' }
    elseif ($a -in 'REBOOT REQUIRED', 'CHECK MANUALLY') { 'warn' }
    elseif ($a -in 'NOT EXPOSED - PATCH IN CYCLE', 'PATCHED - VERIFY BASELINE') { 'info' }
    else { 'good' }
}

# ---- Hunt evidence: where to start looking when a server is INVESTIGATE --------------------------------
# One row per STRONG hunt signal (the signals that make a server INVESTIGATE: HuntStrong), with where the evidence can be
# found again on the server. Leads (log patterns, changed web files, other Defender detections) are not listed here; they
# stay in Findings.csv and the report. Command lines can hold secrets: they appear only in Detail (truncated), never in
# the short summary.
function Format-EvidenceTime($v) {
    if (-not $v) { return '' }
    try { ([datetime]$v).ToString('yyyy-MM-dd HH:mm:ss') } catch { "$v" }
}
function Limit-EvidenceText([string]$Text, [int]$Max = 1000) {
    if ($Text.Length -le $Max) { return $Text }
    $Text.Substring(0, $Max) + ' ...[truncated]'
}
function Join-EvidenceName($Names, [int]$Max) {
    $u = @($Names | Where-Object { $_ } | Select-Object -Unique)
    if (-not $u.Count) { return '' }
    $txt = (@($u | Select-Object -First $Max) -join ', ')
    if ($u.Count -gt $Max) { $txt += ", +$($u.Count - $Max)" }
    $txt
}
function Get-HuntEvidence {
    param($r, [int]$Cap = 200)
    $raw = New-Object System.Collections.Generic.List[object]
    foreach ($h in @(@($r.HuntDefender) | Where-Object { $_ } | Sort-Object Time)) {
        $where = if ("$($h.DetectionID)") { "Defender on the server: Get-MpThreatDetection | Where-Object DetectionID -eq '$($h.DetectionID)' (ThreatID $($h.ThreatID)); also the Microsoft Defender portal" }
                 else { "Defender on the server: Get-MpThreatDetection, detection at $(Format-EvidenceTime $h.Time)$(if ("$($h.ThreatID)") { ", ThreatID $($h.ThreatID)" })" }
        $raw.Add([pscustomobject]@{ Signal = 'DEFENDER'; Time = (Format-EvidenceTime $h.Time); WhereToLook = $where; What = "Defender detection: $($h.Threat)"
            Detail = (Limit-EvidenceText ("Resources=$($h.Resources); Process=$($h.ProcessName); User=$($h.User); ActionSuccess=$($h.Action)")) })
    }
    foreach ($h in @(@($r.HuntW3wpChildren) | Where-Object { $_ } | Sort-Object Time)) {
        $leaf = if ("$($h.Process)") { Split-Path -Leaf "$($h.Process)" } else { 'unknown process' }
        $where = if ("$($h.RecordId)") {
                     '{0} log, event {1}, RecordId {2}; process id {3}, parent w3wp.exe process id {4}{5}' -f $h.LogName, $h.EventId, $h.RecordId, $h.ProcessId, $h.ParentProcessId,
                         $(if ("$($h.AppPool)") { ", app pool '$($h.AppPool)'" } else { '' })
                 }
                 else { "$($h.Source) event at $(Format-EvidenceTime $h.Time) (record id not captured)" }
        $cmd = if ("$($h.CommandLine)") { "$($h.CommandLine)" } else { "$($h.Process)" }
        $raw.Add([pscustomobject]@{ Signal = 'W3WP_CHILD'; Time = (Format-EvidenceTime $h.Time); WhereToLook = $where; What = "w3wp.exe started $leaf"
            Detail = (Limit-EvidenceText ("User=$($h.User); CommandLine=$cmd")) })
    }
    foreach ($h in @(@($r.HuntModules) | Where-Object { $_ })) {
        $file = if ($null -eq $h.FileFound) { '' }
                elseif ($h.FileFound) { "SHA256=$($h.SHA256); Signature=$($h.Signature); Signer=$($h.Signer); Created=$(Format-EvidenceTime $h.Created); Modified=$(Format-EvidenceTime $h.Modified)" }
                else { 'file not found on disk' }
        # Time: the file's last-modified time (a module has no event time); empty when the file was not found.
        $raw.Add([pscustomobject]@{ Signal = 'IIS_MODULE'; Time = (Format-EvidenceTime $h.Modified)
            WhereToLook = "applicationHost.config (%windir%\System32\inetsrv\config) > system.webServer/globalModules, name '$($h.Name)'; file $($h.Image)$(if ($h.Modified) { ' (Time = file last modified)' })"
            What = "IIS native module '$($h.Name)' loaded from outside the IIS folder"; Detail = (Limit-EvidenceText $file) })
    }
    # -DeepHunt HIGH findings that are not already counted above (same rule as HuntStrong).
    foreach ($h in @(@($r.HuntFindings) | Where-Object { $_ -and $_.Level -eq 'HIGH' -and $_.Type -notin 'DEFENDER_DETECTION', 'IIS_CHILD_PROCESS' } | Sort-Object Time)) {
        $raw.Add([pscustomobject]@{ Signal = 'DEEP_HIGH'; Time = (Format-EvidenceTime $h.Time)
            WhereToLook = "Findings.csv: Type $($h.Type), Time $($h.Time), Source $($h.Source)"; What = "-DeepHunt $($h.Type): $($h.Rule)"
            Detail = (Limit-EvidenceText "$($h.Detail)") })
    }
    $i = 0
    foreach ($e in $raw) {
        $i++
        if ($i -gt $Cap) { break }
        [pscustomobject]@{ ComputerName = $r.ComputerName; EvidenceId = ('E{0:D3}' -f $i); Signal = $e.Signal; Time = $e.Time; WhereToLook = $e.WhereToLook; What = $e.What; Detail = $e.Detail }
    }
    if ($raw.Count -gt $Cap) {
        [pscustomobject]@{ ComputerName = $r.ComputerName; EvidenceId = 'MORE'; Signal = 'LIMIT'; Time = ''
            WhereToLook = 'Details.json (HuntDefender, HuntW3wpChildren, HuntModules, HuntFindings) and the server details in Report.html'
            What = "$($raw.Count - $Cap) more strong signal(s) not listed (limit $Cap per server)"; Detail = '' }
    }
}
function Get-HuntEvidenceSummary {
    # Short reason for INVESTIGATE (overview and Summary.csv): counts, threat/process/module names and the evidence ids.
    # Never command lines or file contents.
    param($r, $Items, [int]$MaxLength = 200)
    $parts = New-Object System.Collections.Generic.List[string]
    $def = @(@($r.HuntDefender) | Where-Object { $_ } | Sort-Object Time)
    if ($def.Count) { $parts.Add(('Defender {0} ({1}; first {2})' -f $def.Count, (Join-EvidenceName @($def | ForEach-Object { "$($_.Threat)" }) 2), ([datetime]$def[0].Time).ToString('yyyy-MM-dd HH:mm'))) }
    $kid = @(@($r.HuntW3wpChildren) | Where-Object { $_ } | Sort-Object Time)
    if ($kid.Count) { $parts.Add(('w3wp child {0} ({1}; first {2})' -f $kid.Count, (Join-EvidenceName @($kid | ForEach-Object { if ("$($_.Process)") { Split-Path -Leaf "$($_.Process)" } }) 3), ([datetime]$kid[0].Time).ToString('yyyy-MM-dd HH:mm'))) }
    $mod = @(@($r.HuntModules) | Where-Object { $_ })
    if ($mod.Count) { $parts.Add(('IIS module {0} ({1})' -f $mod.Count, (Join-EvidenceName @($mod | ForEach-Object { "$($_.Name)" }) 2))) }
    $deep = @(@($r.HuntFindings) | Where-Object { $_ -and $_.Level -eq 'HIGH' -and $_.Type -notin 'DEFENDER_DETECTION', 'IIS_CHILD_PROCESS' })
    if ($deep.Count) { $parts.Add(('deep-hunt HIGH {0} ({1})' -f $deep.Count, (Join-EvidenceName @($deep | ForEach-Object { "$($_.Type)" }) 2))) }
    if (-not $parts.Count) { return '' }
    $ids = @(@($Items) | Where-Object { $_.EvidenceId -like 'E*' } | ForEach-Object EvidenceId)
    $more = @(@($Items) | Where-Object { $_.Signal -eq 'LIMIT' })
    $suffix = if ($ids.Count -eq 1) { " -> Evidence.csv $($ids[0])" } elseif ($ids.Count) { " -> Evidence.csv $($ids[0])-$($ids[-1])" } else { ' -> Details.json' }
    if ($more.Count) { $suffix += ' (+more, list capped)' }
    $body = $parts -join '; '
    if ($body.Length + $suffix.Length -gt $MaxLength) { $body = $body.Substring(0, [Math]::Max(0, $MaxLength - $suffix.Length - 3)) + '...' }
    $body + $suffix
}
function Add-EvidenceReference {
    # Appends the evidence ids to the 'THREAT HUNT:' lines of ManualChecks, so each line says where its evidence is.
    param([string[]]$Checks, $Items)
    $map = [ordered]@{ 'THREAT HUNT: * Defender detection*' = 'DEFENDER'; 'THREAT HUNT: w3wp.exe started*' = 'W3WP_CHILD'
                       'THREAT HUNT: IIS native module*' = 'IIS_MODULE'; 'THREAT HUNT: * deep-hunt finding*' = 'DEEP_HIGH' }
    $capped = @(@($Items) | Where-Object { $_.Signal -eq 'LIMIT' }).Count -gt 0
    foreach ($c in @($Checks)) {
        $sig = $null
        foreach ($k in $map.Keys) { if ($c -like $k) { $sig = $map[$k]; break } }
        if (-not $sig) { $c; continue }
        $ids = @(@($Items) | Where-Object { $_.Signal -eq $sig } | ForEach-Object EvidenceId)
        if (-not $ids.Count) { "$c Evidence: beyond the per-server limit, see Details.json."; continue }
        $ref = if ($ids.Count -eq 1) { $ids[0] } else { "$($ids[0])-$($ids[-1])" }
        "$c Evidence: $ref in Evidence.csv$(if ($capped) { ' (list capped, see row MORE)' })."
    }
}
function Get-HuntEvidenceStrength($r) {
    # Strength of the strong hunt signals of one server, for sorting: first the number of independent signal types
    # (Defender, w3wp child process, IIS module, -DeepHunt HIGH; evidence from several independent sources weighs most),
    # then the number of signals. Both are 0 without a hunt, so the order of a run without a hunt does not change.
    $n = @(@(@($r.HuntDefender) | Where-Object { $_ }).Count, @(@($r.HuntW3wpChildren) | Where-Object { $_ }).Count, @(@($r.HuntModules) | Where-Object { $_ }).Count,
           @(@($r.HuntFindings) | Where-Object { $_ -and $_.Level -eq 'HIGH' -and $_.Type -notin 'DEFENDER_DETECTION', 'IIS_CHILD_PROCESS' }).Count)
    [pscustomobject]@{ Types = @($n | Where-Object { $_ -gt 0 }).Count; Count = ($n | Measure-Object -Sum).Sum }
}
function Get-ServerAnchor($r) { 'srv-' + ("$($r.ComputerName)" -replace '[^A-Za-z0-9_-]', '_') }

function Get-HuntQueryLibrary {
    # Microsoft Defender for Endpoint (Defender XDR) Advanced hunting queries for the follow-up of a hunt (8.5.0).
    # Shown once in the report and written to Hunt-Queries.kql; each server refers to the ones that fit (HuntQueries).
    # Queries for one server start with "let server = ...": only that line has to be changed. Advanced hunting keeps 30 days.
    $noise = '"csc.exe", "vbc.exe", "cvtres.exe", "conhost.exe"'
    $one = 'let server = "<server name>";   // short name or FQDN as in Defender'
    $match = '(DeviceName =~ server or DeviceName startswith strcat(server, "."))'
    @(
        [pscustomobject]@{ Id = 'Q1'; Title = 'All servers: processes started by the IIS worker (w3wp.exe)'
            Use = 'Fills the gap when the servers have no process creation events (HuntGaps). Compiler runs of ASP.NET are filtered out.'
            Notes = 'Normal: "where.exe" dotnet.exe from an ASP.NET Core app pool (the ASP.NET Core Module looks up dotnet.exe). Investigate whoami, cmd, powershell, net, nltest, certutil, rundll32 and similar: typical web shell activity.'
            Query = (@(
                'DeviceProcessEvents'
                '| where Timestamp > ago(30d) and InitiatingProcessFileName =~ "w3wp.exe"'
                "| where FileName !in~ ($noise)"
                '| summarize Count = count(), First = min(Timestamp), Last = max(Timestamp), Commands = make_set(ProcessCommandLine, 10) by DeviceName, FileName'
                '| order by Count desc') -join "`r`n") }
        [pscustomobject]@{ Id = 'Q2'; Title = 'One server: every process started by w3wp.exe, with app pool and account'
            Use = 'Timeline for one server: when, which command, which app pool.'
            Notes = 'A fixed rhythm (for example every start of the app pool) points to an application; irregular times and arguments such as /priv, /all or /groups point to a person. Look up the IIS request at the same time (IIS logs are in UTC).'
            Query = (@(
                $one
                'DeviceProcessEvents'
                "| where Timestamp > ago(30d) and $match"
                "| where InitiatingProcessFileName =~ ""w3wp.exe"" and FileName !in~ ($noise)"
                '| project Timestamp, FileName, ProcessCommandLine, AccountName, AppPool = extract(@''-ap "([^"]+)"'', 1, InitiatingProcessCommandLine)'
                '| order by Timestamp asc') -join "`r`n") }
        [pscustomobject]@{ Id = 'Q3'; Title = 'Files the IIS worker wrote that a web server can run (web shell drop)'
            Use = 'For changed web files, strong signals and as a routine check of all servers (remove the server line).'
            Notes = 'Deployments are usually written by another process (msdeploy, robocopy, an agent), not by w3wp.exe. A .aspx/.ashx written by w3wp.exe is a strong lead.'
            Query = (@(
                $one
                'DeviceFileEvents'
                "| where Timestamp > ago(30d) and $match"
                '| where InitiatingProcessFileName =~ "w3wp.exe"'
                '| where FileName endswith ".aspx" or FileName endswith ".ashx" or FileName endswith ".asmx" or FileName endswith ".asax" or FileName endswith ".ascx" or FileName endswith ".config" or FileName endswith ".dll"'
                '| where FolderPath !contains @"\Temporary ASP.NET Files\"'
                '| project Timestamp, DeviceName, ActionType, FolderPath, FileName, SHA256, InitiatingProcessAccountName'
                '| order by Timestamp desc') -join "`r`n") }
        [pscustomobject]@{ Id = 'Q4'; Title = 'One server: Defender alerts in the last 30 days'
            Use = 'For every INVESTIGATE server: did Defender itself raise an alert (web shell, IIS worker behaviour, exploit)?'
            Notes = 'Alerts such as "Possible IIS web shell" or "Suspicious IIS worker process behavior" need an incident, not only a patch. No rows can also mean that your role cannot see alerts: run it once without the server line to check.'
            Query = (@(
                $one
                'AlertEvidence'
                "| where Timestamp > ago(30d) and $match"
                '| distinct AlertId'
                '| join kind=inner (AlertInfo) on AlertId'
                '| project Timestamp, Title, Severity, Category, DetectionSource, AlertId'
                '| order by Timestamp desc') -join "`r`n") }
        [pscustomobject]@{ Id = 'Q5'; Title = 'Outbound connections from the IIS worker to the internet'
            Use = 'For INVESTIGATE servers: does w3wp.exe talk to addresses a web application should not (command and control, data theft)?'
            Notes = 'Applications call APIs, licence and update servers too: compare with what the application is known to use. login.microsoftonline.com (Entra ID sign-in) and *.vault.azure.net (Azure Key Vault) are normal for applications that use them.'
            Query = (@(
                $one
                'DeviceNetworkEvents'
                "| where Timestamp > ago(30d) and $match"
                '| where InitiatingProcessFileName =~ "w3wp.exe" and RemoteIPType == "Public"'
                '| summarize Count = count(), First = min(Timestamp), Last = max(Timestamp) by RemoteIP, RemoteUrl, RemotePort'
                '| order by Count desc') -join "`r`n") }
        [pscustomobject]@{ Id = 'Q6'; Title = 'Coverage: which Windows servers report to Defender for Endpoint'
            Use = 'Servers in the scan that are missing here are not seen by Defender for Endpoint either. Also for servers the scan could not reach: are they alive?'
            Notes = 'Run the query with nothing selected: Advanced hunting runs only the selected text. "Can be onboarded" means Defender discovered the device but it is not onboarded: no Defender for Endpoint coverage on it.'
            Query = (@(
                'DeviceInfo'
                '| where Timestamp > ago(1d) and OSPlatform startswith "WindowsServer"'
                '| summarize LastSeen = max(Timestamp), Health = take_any(SensorHealthState), Onboarding = take_any(OnboardingStatus) by DeviceName'
                '| order by DeviceName asc') -join "`r`n") }
    )
}

function Get-HuntQueryRefs($r) {
    # Which queries of Get-HuntQueryLibrary fit one result. Empty when nothing needs a follow-up in Defender for Endpoint.
    if ($r.ScanError) { return @('Q6') }
    $ids = New-Object System.Collections.Generic.List[string]
    $types = @(@($r.HuntEvidence) | Where-Object { $_ } | ForEach-Object Signal)
    $noProc = "$($r.HuntGaps)" -match 'no process events|command line not logged'
    if ($noProc -or $types -contains 'W3WP_CHILD') { $ids.Add('Q2') }
    if (@($types | Where-Object { $_ -ne 'LIMIT' }).Count -or @(@($r.HuntWebFiles) | Where-Object { $_ }).Count) { $ids.Add('Q3') }
    if (@($types | Where-Object { $_ -ne 'LIMIT' }).Count) { $ids.Add('Q4'); $ids.Add('Q5') }
    @($ids | Select-Object -Unique)
}

function Get-HuntQueryLinks($r, [switch]$Inline) {
    # HTML links from a server to its queries in the report's query section (empty when there are none).
    # Default: a line of its own under the badge in the server table; -Inline: links only, for running text.
    $ids = @("$($r.HuntQueries)" -split ',\s*' | Where-Object { $_ })
    if (-not $ids.Count) { return '' }
    $links = (@($ids | ForEach-Object { '<a href="#kql-{0}">{0}</a>' -f (ConvertTo-HtmlText $_) })) -join ' '
    if ($Inline) { return '<span class="kql">' + $links + '</span>' }
    '<span class="sub kql">Defender KQL: ' + $links + '</span>'
}

function Format-HuntQueryFile($Library, [string]$Version = '') {
    # Hunt-Queries.kql: the same queries as in the report, as plain text with comments.
    $lines = New-Object System.Collections.Generic.List[string]
    # 1.1.1: the header names the version, so a saved file can be traced to the script that wrote it.
    $lines.Add('// NemesIIS Triage' + $(if ($Version) { ' v' + $Version } else { '' }) + ': Microsoft Defender for Endpoint (Advanced hunting) queries for the follow-up of a threat hunt.')
    $lines.Add('// Run one query at a time (select it, or paste it alone). Queries with "let server" need the server name on that line.')
    foreach ($q in $Library) {
        $lines.Add(''); $lines.Add("// ---- $($q.Id): $($q.Title)"); $lines.Add("// When: $($q.Use)"); $lines.Add("// Read: $($q.Notes)")
        $lines.Add($q.Query)
    }
    $lines -join "`r`n"
}
function Complete-NemesResult($r) {
    # The action of one result and, with -ThreatHunt / -DeepHunt, the evidence list for its strong hunt signals.
    # Without a hunt switch no property is added, so a default run keeps the upstream 3.4 Details.json.
    $r | Add-Member -NotePropertyName Action -NotePropertyValue (Get-NemesAction $r) -Force
    if (-not ($ThreatHunt -or $DeepHunt)) { return }
    $ev = @(Get-HuntEvidence $r)
    $r | Add-Member -NotePropertyName HuntEvidence -NotePropertyValue $ev -Force
    $r | Add-Member -NotePropertyName HuntEvidenceSummary -NotePropertyValue (Get-HuntEvidenceSummary $r $ev) -Force
    $st = Get-HuntEvidenceStrength $r
    $r | Add-Member -NotePropertyName HuntEvidenceTypes -NotePropertyValue $st.Types -Force
    $r | Add-Member -NotePropertyName HuntEvidenceCount -NotePropertyValue $st.Count -Force
    if ($ev.Count) { $r | Add-Member -NotePropertyName ManualChecks -NotePropertyValue @(Add-EvidenceReference @($r.ManualChecks) $ev) -Force }
    # Defender for Endpoint queries that fit this server (ids of Get-HuntQueryLibrary; the queries are in the report and Hunt-Queries.kql).
    $r | Add-Member -NotePropertyName HuntQueries -NotePropertyValue (@(Get-HuntQueryRefs $r) -join ', ') -Force
}

function Get-RestartState($r) {
    # One combined restart verdict per server: label, level.
    if ($r.ScanError) { return @('Unknown', 'warn') }
    if ($r.RebootPending) { return @('Reboot pending', 'warn') }
    if ($r.FileStatus -eq 'FIXED') {
        $exposed = "$($r.Exposure)" -like 'EXPOSED*'
        if ($r.RebootAfterPatch -eq 'NO') { return @('Not restarted since patch', $(if ($exposed) { 'bad' } else { 'warn' })) }
        if ($r.StaleW3wp -gt 0) { return @("$($r.StaleW3wp) w3wp older than patch", 'warn') }
        if ($r.RebootAfterPatch -eq 'YES') { return @('Restarted after patch', 'good') }
        return @('Restart not proven', 'warn')
    }
    return @('n/a - .NET fix missing', 'mute')
}

function Get-FixCell {
    # Table cell for one CVE: a status badge, and under it the KB that fixed it ("by ...") or is needed ("needs ...").
    param([string]$Status, [string]$FixedBy, [string]$Tip)
    $badge = switch ($Status) {
        'FIXED'          { @('Patched', 'good') }
        'VULNERABLE'     { @('Not patched', 'bad') }
        'REBOOT PENDING' { @('Reboot pending', 'warn') }
        'NO FIX MAPPED'  { @('No fix available', 'bad') }
        'NOT AFFECTED'   { @('Not affected', 'mute') }
        default          { @('Unknown', 'warn') }
    }
    $kb = [regex]::Match("$FixedBy", 'KB\d{6,7}').Value
    $sub = switch ($Status) {
        'FIXED'          { if ($kb) { "by $kb" } else { 'by a later update' } }
        'VULNERABLE'     { if ($kb) { "needs $kb" } else { 'needs update' } }
        'REBOOT PENDING' { if ($kb) { "$kb installed" } else { 'installed' } }
        'NOT AFFECTED'   { 'not listed by Microsoft' }
        default          { '' }
    }
    '<td class="nw" title="{0}">{1}<span class="sub">{2}</span></td>' -f (ConvertTo-HtmlText ("$FixedBy`n$Tip".Trim())), (Get-Badge $badge[0] $badge[1]), (ConvertTo-HtmlText $sub)
}

function New-NemesHtml {
    param($Results, $Meta, $Matrix, $ActionOrder, $ActionHelp, [switch]$LocalOnly, [string]$View = 'IIS', $OobMatrix = @(), $HttpMatrix = @(), [switch]$Live, [int]$Expected = 0, [int]$RefreshSeconds = 10)
    $sb = New-Object System.Text.StringBuilder
    $css = @'
<style>
:root{--ink:#1b2a3a;--mute:#5b6b7c;--line:#dfe4ea;--bg:#f4f6f9;--good:#2e9d57;--warn:#e0a019;--bad:#d64545;--unk:#9aa5b1}
*{box-sizing:border-box}body{font:14px/1.45 "Segoe UI",Arial,sans-serif;margin:0;color:var(--ink);background:var(--bg)}
header{background:#14263a;color:#fff;padding:20px 20px}header h1{margin:0;font-size:24px}header p{margin:4px 0 0;color:#c4d0dc}
header .cve{display:inline-block;margin-top:10px;background:#c0392b;color:#fff;border-radius:4px;padding:3px 10px;font-weight:600;font-size:13px}
main{padding:20px 20px 40px;max-width:none;width:100%}section{background:#fff;border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin:0 0 18px}
h2{font-size:17px;margin:0 0 12px}h3{font-size:14px;margin:14px 0 6px}
.headline{font-size:20px;margin:0 0 10px}.headline b{font-size:26px}
.bar{display:flex;height:26px;border-radius:6px;overflow:hidden;background:#eceff3}.bar span{display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700;font-size:13px;min-width:28px}
.legend{display:flex;flex-wrap:wrap;gap:18px;margin:8px 0 0;color:var(--mute);font-size:13px}.legend i{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.tiles{display:flex;flex-wrap:wrap;gap:10px;margin-top:18px}.tile{flex:0 1 190px;border-radius:8px;padding:10px 14px;cursor:pointer;border:2px solid transparent;user-select:none}
.tile strong{font-size:24px;margin-right:8px}.tile span{font-weight:600}.tile small{display:block;opacity:.85;font-size:12px;margin-top:2px}.tile.active{border-color:var(--ink)}
.facts{display:flex;flex-wrap:wrap;gap:22px;margin-top:14px;color:var(--mute);font-size:13px}.facts b{color:var(--ink);font-size:16px;margin-right:4px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{background:#eef2f6;position:sticky;top:0;cursor:pointer;vertical-align:bottom}th small{display:block;font-weight:400;color:var(--mute);font-size:11px}tbody tr:hover td{background:#f8fafc}
.scroll{overflow-x:auto}.b{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.bad{background:#fde2e1;color:#9b1c1c}.warn{background:#fef1c7;color:#8a4b08}.good{background:#dcf5e3;color:#14632f}.info{background:#dde9fd;color:#1d4ab0}.mute{background:#eceff3;color:#5b6b7c}
.iis-yes{background:#1d4ab0;color:#fff}.sub{display:block;font-size:12px;color:var(--mute);margin-top:3px}.nw{white-space:normal}td:first-child{white-space:nowrap}
tr.row-bad td:first-child{box-shadow:inset 4px 0 var(--bad)}tr.row-warn td:first-child{box-shadow:inset 4px 0 var(--warn)}tr.row-good td:first-child{box-shadow:inset 4px 0 var(--good)}tr.row-info td:first-child{box-shadow:inset 4px 0 #5b8def}
.toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:10px}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden}.seg button{border:0;background:#fff;padding:7px 12px;font:inherit;font-size:13px;color:var(--ink);cursor:pointer;border-right:1px solid var(--line)}.seg button:last-child{border-right:0}.seg button.on{background:#14263a;color:#fff}.seg button span{opacity:.7;margin-left:4px}
.hidden-note{font-size:12px;color:var(--mute);margin:6px 0 0}.hidden-note.warn-note{color:#8a4b08;font-weight:600}input[type=search]{padding:7px 10px;width:320px;border:1px solid var(--line);border-radius:6px}
details{border-top:1px solid var(--line);padding:8px 0}summary{cursor:pointer;font-weight:600}summary span{font-weight:400;color:var(--mute)}
ul{margin:4px 0 4px 18px;padding:0}li{margin:2px 0}.muted{color:var(--mute)}code{font-size:12px}
.kv{display:grid;grid-template-columns:110px 1fr;gap:4px 12px;max-width:1000px}.kv b{color:var(--mute);font-weight:600}
.notice{background:#eef4ff;border-color:#b9cdf5;border-left:5px solid #1d4ab0}.notice code{background:#fff;padding:1px 6px;border-radius:4px}
footer{padding:0 20px 28px;color:var(--mute);font-size:12px}
a.ev{color:#b3261e;white-space:normal;max-width:32em}
.gap{color:#8a5a00;white-space:normal;max-width:24em}
.kql a{margin-right:4px}.q pre{background:#f4f5f7;border:1px solid #d9dce1;border-radius:6px;padding:10px;white-space:pre-wrap;font-size:12px}.q .cp{font-size:12px;margin-left:8px;cursor:pointer}
@media print{body{background:#fff}th{position:static}.tile{cursor:default}.toolbar{display:none}section{break-inside:avoid}}
</style>
'@
    $js = @'
<script>
(function(){var q=document.getElementById('q'),act=null,rows=[].slice.call(document.querySelectorAll('#main tbody tr'));
var seg=document.getElementById('view'),view=seg.getAttribute('data-default'),note=document.getElementById('hiddenNote');
function unk(r){return r.getAttribute('data-iis')==='unknown'||r.getAttribute('data-exposed')==='unknown'}
function inView(r){return view==='All'||(view==='IIS'&&r.getAttribute('data-iis')==='yes')||(view==='Exposed'&&r.getAttribute('data-exposed')==='yes')||(view==='Unknown'&&unk(r))}
function apply(){var t=q.value.toLowerCase(),out=0,outUnk=0;rows.forEach(function(r){var v=inView(r);if(!v){out++;if(unk(r))outUnk++}var ok=v&&(!act||r.getAttribute('data-action')===act)&&r.textContent.toLowerCase().indexOf(t)>-1;r.style.display=ok?'':'none'});
var msg=out?out+' server(s) hidden by this view.':'';if(outUnk)msg+=' '+outUnk+' of them have unknown IIS status and may be affected: see "IIS unknown".';note.textContent=msg;note.classList.toggle('warn-note',outUnk>0);
[].forEach.call(seg.querySelectorAll('button'),function(b){b.classList.toggle('on',b.getAttribute('data-view')===view)})}
[].forEach.call(seg.querySelectorAll('button'),function(b){b.addEventListener('click',function(){view=b.getAttribute('data-view');apply()})});
q.addEventListener('input',apply);
[].forEach.call(document.querySelectorAll('.tile[data-action]'),function(el){el.addEventListener('click',function(){var a=el.getAttribute('data-action');act=(act===a)?null:a;
[].forEach.call(document.querySelectorAll('.tile'),function(x){x.classList.toggle('active',x.getAttribute('data-action')===act)});apply()})});
[].forEach.call(document.querySelectorAll('#main th'),function(th,i){th.addEventListener('click',function(){var tb=th.closest('table').tBodies[0],asc=th.getAttribute('data-asc')!=='1';th.setAttribute('data-asc',asc?'1':'0');
var rs=[].slice.call(tb.rows);rs.sort(function(a,b){var x=a.cells[i].getAttribute('data-sort')||a.cells[i].textContent,y=b.cells[i].getAttribute('data-sort')||b.cells[i].textContent;return (asc?1:-1)*x.localeCompare(y,undefined,{numeric:true})});rs.forEach(function(r){tb.appendChild(r)})})});
apply();
// Evidence links in the server table open the server's details.
function openHash(){var h=decodeURIComponent(location.hash.slice(1)),d=h?document.getElementById(h):null;if(d&&d.tagName==='DETAILS'){d.open=true;d.scrollIntoView()}}
[].forEach.call(document.querySelectorAll('button.cp'),function(b){b.addEventListener('click',function(){var t=document.getElementById(b.getAttribute('data-for')),s=t?t.textContent:'';function sel(){var r=document.createRange();r.selectNodeContents(t);var w=window.getSelection();w.removeAllRanges();w.addRange(r)}if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(s).then(function(){b.textContent='Copied'},sel)}else{sel();try{document.execCommand('copy');b.textContent='Copied'}catch(e){}}})});
window.addEventListener('hashchange',openHash);[].forEach.call(document.querySelectorAll('a.ev'),function(a){a.addEventListener('click',function(){setTimeout(openHash,0)})});openHash();
})();
</script>
'@
    $sorted = @($Results | Sort-Object @{ Expression = { [array]::IndexOf($ActionOrder, $_.Action) } }, @{ Expression = { [int]$_.HuntEvidenceTypes }; Descending = $true }, @{ Expression = { [int]$_.HuntEvidenceCount }; Descending = $true }, ComputerName)
    $total  = $sorted.Count
    $count  = { param($f) @($sorted | Where-Object $f).Count }

    [void]$sb.Append('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendFormat('<meta name="author" content="{0}"><meta name="generator" content="{1} v{2}">', (ConvertTo-HtmlText $Meta.Author), $Meta.Tool, $Meta.ScriptVersion)
    if ($Live) { [void]$sb.AppendFormat('<meta http-equiv="refresh" content="{0}">', $RefreshSeconds) }
    [void]$sb.AppendFormat('<title>{0} - {1}</title>{2}</head><body>', $Meta.Tool, (Get-Date -Format 'yyyy-MM-dd'), $css)
    [void]$sb.AppendFormat('<header><h1>{0}</h1><p>{1} &middot; generated {2} &middot; {3} server(s) &middot; v{4} by {8}</p><span class="cve">{6} ({5}) &middot; CVSS 9.8 &middot; exploited, ransomware &middot; .NET update {7}</span> <span class="cve">IIS access bypass ({9}) &middot; CVSS 8.1 &middot; exploited &middot; Windows update {10}</span> <span class="cve">iis2bleed ({11}) &middot; CVSS 7.5 &middot; RCE chain shown &middot; Windows update {12}</span></header><main>',
        $Meta.Tool, (ConvertTo-HtmlText $Meta.Subtitle), (Get-Date -Format 'yyyy-MM-dd HH:mm'), $total, $Meta.ScriptVersion, $Meta.CVE, $Meta.Name, $Meta.Released, (ConvertTo-HtmlText $Meta.Author), $Meta.Cve2, $Meta.Cve2Released, $Meta.Cve3, $Meta.Cve3Released)

    if ($Live) {
        [void]$sb.AppendFormat('<section class="notice"><b>Scan in progress.</b> {0} of {1} server(s) reported so far. This page refreshes itself every {2} seconds (filters reset on refresh) and is replaced by the final report when the scan ends.</section>',
            $total, $(if ($Expected) { $Expected } else { '?' }), $RefreshSeconds)
    }

    # ---- Scope notice for a single local scan ----
    if ($LocalOnly) {
        [void]$sb.AppendFormat('<section class="notice"><b>Local server scan only.</b> This report covers <b>{0}</b>, the server the script ran on. To assess more servers, run it with a server list or AD discovery:<br><code>.\Invoke-NemesIISTriage.ps1 -ComputerName web01,web02</code> &nbsp;or&nbsp; <code>.\Invoke-NemesIISTriage.ps1 -DiscoverADServers [-SearchBase "OU=Servers,DC=contoso,DC=local"]</code></section>',
            (ConvertTo-HtmlText $env:COMPUTERNAME))
    }

    # ---- Headline: how many exposed servers are actually protected ----
    # Denominator: servers with IIS confirmed. Each is exposed to iis2bleed, and to the other two when classic ASP.NET is on.
    $exposed = @($sorted | Where-Object { $_.IISInstalled -eq 'YES' })
    $unassessed = & $count { $_.IISInstalled -ne 'YES' -and ($_.ScanError -or $_.Exposure -eq 'UNKNOWN') }
    $segments = @(
        @{ Label = 'Protected (every relevant fix active)'; Color = 'var(--good)'; N = @($exposed | Where-Object { $_.Action -in 'PATCHED', 'NOT EXPOSED - PATCH IN CYCLE' }).Count }
        @{ Label = 'Patched, baseline not validated (-Conservative)'; Color = '#5b8def'; N = @($exposed | Where-Object { $_.Action -eq 'PATCHED - VERIFY BASELINE' }).Count }
        @{ Label = 'Fixes installed, restart needed';         Color = 'var(--warn)'; N = @($exposed | Where-Object { $_.Action -eq 'REBOOT REQUIRED' }).Count }
        @{ Label = 'Not patched / no fix / investigate'; Color = 'var(--bad)'; N = @($exposed | Where-Object { $_.Action -in 'PATCH REQUIRED', 'ESCALATE', 'INVESTIGATE' }).Count }
        @{ Label = 'IIS + ASP.NET, verdict undetermined';                    Color = 'var(--unk)';  N = @($exposed | Where-Object { $_.Action -eq 'CHECK MANUALLY' }).Count }
        @{ Label = 'Not assessed (unreachable / IIS status unknown)'; Color = 'repeating-linear-gradient(45deg,#aab4c0,#aab4c0 5px,#dfe4ea 5px,#dfe4ea 10px)'; N = $unassessed }
    )
    # The bar covers every server that has IIS + ASP.NET plus every server that could not be assessed (it may be exposed too).
    $barTotal = $exposed.Count + $unassessed
    $inv = [Globalization.CultureInfo]::InvariantCulture   # CSS needs a decimal point, whatever the locale
    [void]$sb.Append('<section><h2>Status</h2>')
    if ($exposed.Count) {
        [void]$sb.AppendFormat('<p class="headline"><b>{0} of {1}</b> server(s) with IIS protected against all three IIS flaws</p>', $segments[0].N, $exposed.Count)
    }
    else { [void]$sb.Append('<p class="headline">No server with IIS confirmed.</p>') }
    if ($unassessed) { [void]$sb.AppendFormat('<p class="muted">{0} more server(s) could not be assessed (unreachable, or IIS status unknown) and may also be exposed: hatched grey below, see Manual checks.</p>', $unassessed) }
    if ($barTotal) {
        [void]$sb.Append('<div class="bar">')
        foreach ($s in $segments) { if ($s.N) { [void]$sb.AppendFormat('<span style="width:{0}%;background:{1}" title="{2}">{3}</span>', ([math]::Round(100 * $s.N / $barTotal, 2)).ToString($inv), $s.Color, $s.Label, $s.N) } }
        [void]$sb.Append('</div><div class="legend">')
        foreach ($s in $segments) { if ($s.N -or $s.Label -like 'Protected*') { [void]$sb.AppendFormat('<span><i style="background:{0}"></i>{1}: <b>{2}</b></span>', $s.Color, $s.Label, $s.N) } }
        [void]$sb.Append('</div>')
    }

    [void]$sb.Append('<div class="tiles">')
    foreach ($a in $ActionOrder) {
        $n = & $count { $_.Action -eq $a }
        if (-not $n) { continue }
        [void]$sb.AppendFormat('<div class="tile {0}" data-action="{1}" title="Click to filter"><strong>{2}</strong><span>{1}</span><small>{3}</small></div>',
            (Get-ActionLevel $a), (ConvertTo-HtmlText $a), $n, (ConvertTo-HtmlText $ActionHelp[$a]))
    }
    [void]$sb.Append('</div><div class="facts">')
    $facts = [ordered]@{
        'servers scanned'          = $total
        'with IIS'                 = & $count { $_.IISInstalled -eq 'YES' }
        'missing NemesIIS fix (.NET)'        = & $count { $_.FileStatus -eq 'VULNERABLE' }
        'missing IIS bypass fix (Windows)'   = & $count { $_.OobStatus -eq 'VULNERABLE' }
        'missing iis2bleed fix (Windows)'    = & $count { $_.HttpSys -eq 'VULNERABLE' }
        'static machine key'                 = & $count { $_.StaticMachineKey -eq 'YES' }
        'reboot pending'           = & $count { $_.RebootPending -eq $true }
        'unreachable'              = & $count { $_.ScanError }
        'open manual checks'       = (@($sorted | ForEach-Object { @($_.ManualChecks).Count }) | Measure-Object -Sum).Sum
    }
    foreach ($k in $facts.Keys) { [void]$sb.AppendFormat('<span><b>{0}</b>{1}</span>', $facts[$k], $k) }
    [void]$sb.Append('</div></section>')

    # ---- Server table ----
    $nIIS = & $count { $_.IISInstalled -eq 'YES' }
    $nExp = & $count { "$($_.Exposure)" -like 'EXPOSED*' }
    $nUnk = & $count { $_.IISInstalled -eq 'UNKNOWN' -or $_.Exposure -eq 'UNKNOWN' }
    [void]$sb.AppendFormat('<section><h2>Servers</h2><div class="toolbar"><div class="seg" id="view" data-default="{0}" title="Only servers with IIS can be attacked through NemesIIS"><button data-view="IIS">IIS installed<span>{1}</span></button><button data-view="Exposed">IIS + ASP.NET (affected)<span>{2}</span></button><button data-view="Unknown">IIS unknown<span>{4}</span></button><button data-view="All">All servers<span>{3}</span></button></div><input type="search" id="q" placeholder="Filter by server, OS, KB, status..."><span class="muted">Click a tile to filter by action, a header to sort.</span></div><p class="hidden-note" id="hiddenNote"></p><div class="scroll"><table id="main"><thead><tr>',
        $View, $nIIS, $nExp, $total, $nUnk)
    $heads = @('Server', 'Action', 'IIS', 'ASP.NET', 'OS', '.NET<small>version</small>',
        'NemesIIS fix<small>.NET update &middot; CVE-2026-142748</small>', 'IIS bypass fix<small>Windows update &middot; CVE-2026-105519</small>',
        'iis2bleed fix<small>Windows update &middot; CVE-2026-145705</small>', 'Restart<small>after .NET patch &middot; last boot</small>', 'Open<small>checks</small>')
    $showHunt = @($sorted | Where-Object { $_.HuntEnabled }).Count -gt 0
    if ($showHunt) { $heads += 'Threat hunt<small>leads, not proof</small>' }
    $showKey = @($sorted | Where-Object { $_.KeyRotation }).Count -gt 0
    if ($showKey) { $heads += 'Key rotation<small>indication, not proof</small>' }
    foreach ($h in $heads) { [void]$sb.AppendFormat('<th>{0}</th>', $h) }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $sorted) {
        $lvl = Get-ActionLevel $r.Action
        $expShort = if ("$($r.Exposure)" -like 'EXPOSED*') { 'exposed' } elseif ("$($r.Exposure)" -like 'NOT EXPOSED*') { 'not exposed' } else { 'exposure unknown' }
        $iis = if ($r.IISInstalled -eq 'YES') { if ($r.IISRunning -eq 'YES') { Get-Badge 'Running' 'iis-yes' } else { Get-Badge 'Stopped' 'info' } }
               elseif ($r.IISInstalled -eq 'NO') { Get-Badge 'None' 'mute' } else { Get-Badge 'Unknown' 'warn' }
        $asp = switch ($r.AspNet) { 'YES' { Get-Badge 'Yes' 'info' } 'NO' { Get-Badge 'No' 'mute' } default { Get-Badge 'Unknown' 'warn' } }
        $osShort = ("$($r.OS)" -replace '^Microsoft Windows\s*', '' -replace '\s+(Datacenter|Standard|Essentials|Enterprise|Pro)\b.*$', '')
        $verTip = ConvertTo-HtmlText ((@($r.Files) | ForEach-Object { '{0}  {1}  (fixed {2})' -f $_.Version, $_.Family, $_.FixedVersion } | Sort-Object -Unique) -join "`n")
        $rs = Get-RestartState $r
        $mc = @($r.ManualChecks).Count

        # Views show confirmed states only; undetermined servers have their own view (and a warning when hidden).
        $rowIIS = switch ($r.IISInstalled) { 'YES' { 'yes' } 'NO' { 'no' } default { 'unknown' } }
        $rowExp = if ("$($r.Exposure)" -like 'EXPOSED*') { 'yes' } elseif ($r.Exposure -eq 'UNKNOWN') { 'unknown' } else { 'no' }
        [void]$sb.AppendFormat('<tr class="row-{0}" data-action="{1}" data-iis="{2}" data-exposed="{3}">', $lvl, (ConvertTo-HtmlText $r.Action), $rowIIS, $rowExp)
        [void]$sb.AppendFormat('<td class="nw"><b>{0}</b><span class="sub">{1}</span></td>', (ConvertTo-HtmlText $r.ComputerName), $expShort)
        # Sort key: action, then the strongest hunt evidence first (independent signal types, then number of signals).
        $actKey = '{0:D2}.{1:D2}.{2:D6}' -f [array]::IndexOf($ActionOrder, $r.Action), (99 - [Math]::Min(99, [int]$r.HuntEvidenceTypes)), (999999 - [Math]::Min(999999, [int]$r.HuntEvidenceCount))
        $evLink = if ("$($r.HuntEvidenceSummary)") { '<a class="sub ev" href="#{0}" title="Strong hunt signals: open the server details (evidence list) or see Evidence.csv">{1}</a>' -f (Get-ServerAnchor $r), (ConvertTo-HtmlText $r.HuntEvidenceSummary) } else { '' }
        [void]$sb.AppendFormat('<td data-sort="{0}">{1}{2}</td>', $actKey, (Get-Badge $r.Action $lvl), $evLink)
        [void]$sb.AppendFormat('<td>{0}</td><td class="nw">{1}{2}</td>', $iis, $asp, $(if ($r.FormsAuth -eq 'YES') { '<span class="sub">Forms auth</span>' } else { '' }))
        [void]$sb.AppendFormat('<td class="nw">{0}<span class="sub">{1}</span></td>', (ConvertTo-HtmlText $osShort), (ConvertTo-HtmlText $r.Build))
        [void]$sb.AppendFormat('<td class="nw">{0}{1}</td>', (ConvertTo-HtmlText $r.NetFramework4), $(if ($r.NetFx35) { '<span class="sub">+ 3.5</span>' } else { '' }))
        # One cell per CVE: status plus the KB that fixed it (or the one that is needed). Full text on hover.
        $netDisp = if ($r.FileStatus -eq 'VULNERABLE' -and $r.RebootPending -and @($r.KBEvidence | Where-Object Found).Count) { 'REBOOT PENDING' } else { "$($r.FileStatus)" }
        [void]$sb.Append((Get-FixCell $netDisp $r.NetFixedBy $verTip))
        [void]$sb.Append((Get-FixCell "$($r.OobStatus)" $r.OobFixedBy $r.OobDetail))
        [void]$sb.Append((Get-FixCell "$($r.HttpSys)" $r.HttpFixedBy $r.HttpSysDetail))
        # Restart column also carries the last boot and uptime (no separate Last boot column, keeps the table narrow).
        $bootLine = if ($r.LastBoot) { 'boot {0} &middot; up {1} d' -f (Format-When $r.LastBoot), $r.UptimeDays } else { '' }
        $patchLine = if ($r.PatchInstalledAt) { 'patch {0}{1}<br>' -f (Format-When $r.PatchInstalledAt), $(if ("$($r.PatchTimeSource)" -like '*date only*') { ' (date only)' } else { '' }) } else { '' }
        [void]$sb.AppendFormat('<td class="nw" data-sort="{0}">{1}<span class="sub">{2}{3}</span></td>', $(if ($r.LastBoot) { ([datetime]$r.LastBoot).ToString('s') } else { '' }), (Get-Badge $rs[0] $rs[1]), $patchLine, $bootLine)
        [void]$sb.AppendFormat('<td>{0}</td>', $(if ($mc) { Get-Badge $mc 'warn' } else { '' }))
        if ($showHunt) {
            $hl = if (-not $r.HuntEnabled) { 'mute' } elseif ($r.HuntStatus -eq 'INVESTIGATE') { 'bad' } elseif ($r.HuntStatus -like 'NO *') { 'good' } else { 'warn' }
            [void]$sb.AppendFormat('<td class="nw">{0}{1}</td>', $(if ($r.HuntEnabled) { (Get-Badge "$($r.HuntStatus)" $hl) + $(if ("$($r.HuntGaps)") { '<span class="sub gap" title="Not checked by the hunt on this server">Not checked: {0}</span>' -f (ConvertTo-HtmlText $r.HuntGaps) } else { '' }) } else { '' }), (Get-HuntQueryLinks $r))
        }
        if ($showKey) {
            # Short label for the table; the full status, reference time and limits are in the tooltip and the server details.
            $kr = "$($r.KeyRotation)"
            $krText = ''; $krCls = 'mute'
            if     ($kr -like 'ROTATION MARKER AFTER*')  { $krText = 'Marker: after patch';   $krCls = 'good' }
            elseif ($kr -like 'ROTATION MARKER BEFORE*') { $krText = 'Marker: before patch';  $krCls = 'warn' }
            elseif ($kr -like 'ROTATION MARKER*')        { $krText = 'Marker unreadable';     $krCls = 'warn' }
            elseif ($kr -like 'CONFIG CHANGED AFTER*')   { $krText = 'Config changed after';  $krCls = 'info' }
            elseif ($kr -like 'CONFIG NOT CHANGED*')     { $krText = 'Config unchanged';      $krCls = 'warn' }
            elseif ($kr -like 'MIXED*')                  { $krText = 'Mixed';                 $krCls = 'warn' }
            elseif ($kr -like 'NOT ASSESSABLE*')         { $krText = 'Not assessable';        $krCls = 'mute' }
            elseif ($kr -like 'UNKNOWN*')                { $krText = 'Unknown';               $krCls = 'warn' }
            elseif ($kr -like 'NOT APPLICABLE*')         { $krText = 'No IIS';                $krCls = 'mute' }
            elseif ($kr -like 'SKIPPED*')                { $krText = 'Skipped (-Fast)';       $krCls = 'mute' }
            $krWhen = if ("$($r.KeyRotationMarker)" -match 'RotatedAt (\d{4}-\d{2}-\d{2} \d{2}:\d{2})') { $Matches[1] } else { '' }
            $krTip = ConvertTo-HtmlText ((@($kr, "$($r.KeyRotationRef)", "$($r.KeyRotationMarker)") | Where-Object { $_ }) -join "`n")
            [void]$sb.AppendFormat('<td class="nw" title="{0}">{1}{2}</td>', $krTip, $(if ($krText) { Get-Badge $krText $krCls } else { '' }), $(if ($krWhen) { '<span class="sub">' + $krWhen + '</span>' } else { '' }))
        }
        [void]$sb.Append('</tr>')
    }
    $keyLegend = if ($showKey) { '<p class="muted"><b>Key rotation</b> (-KeyRotationCheck): an indication only. <i>Marker</i> = the IISKeyRotate registry value written by IIS2heal after a rotation, compared with the latest install time of the three fixes (.NET, out-of-band, HTTP.sys). <i>Config changed/unchanged</i> = last-write time of config files with a static machineKey. Timestamps and markers are not proof of rotation, cannot show that it happened after a compromise, and keys that are auto-generated, registry-backed or set in IIS Manager cannot be assessed. Hover a cell for details.</p>' } else { '' }
    [void]$sb.Append('</tbody></table></div><p class="muted"><b>NemesIIS fix</b>: the 2026-12-08 .NET Framework update, checked by the System.Web.dll file version. <b>IIS bypass fix</b>: the 2026-12-10 out-of-band Windows update, checked by the OS build. <b>iis2bleed fix</b>: the 2026-12-08 Windows cumulative update, checked by the OS build (the 2026-12-10 update includes it). &quot;by KB&quot; = the update that installed the fix; &quot;needs KB&quot; = the update to install. Hover a cell for details; full evidence per server is under Server details.</p></section>')
    if ($keyLegend) { [void]$sb.Append($keyLegend) }

    # ---- Manual checks ----
    $withManual = @($sorted | Where-Object { @($_.ManualChecks).Count })
    [void]$sb.Append('<section><h2>Manual checks</h2>')
    if ($withManual.Count) {
        [void]$sb.Append('<p class="muted">Items the scan could not determine. The NemesIIS verdict already accounts for them: an unproven restart gives REBOOT REQUIRED, an unreadable server gives CHECK MANUALLY. The rest (HTTP.sys, containers, hunt findings) are follow-ups. Also exported to ManualChecks.csv.</p>')
        foreach ($r in $withManual) {
            [void]$sb.AppendFormat('<h3>{0} {1}</h3><ul>', (ConvertTo-HtmlText $r.ComputerName), (Get-Badge $r.Action (Get-ActionLevel $r.Action)))
            foreach ($m in $r.ManualChecks) { [void]$sb.AppendFormat('<li>{0}</li>', (ConvertTo-HtmlText $m)) }
            [void]$sb.Append('</ul>')
        }
    }
    else { [void]$sb.Append('<p>None.</p>') }
    [void]$sb.Append('</section>')

    # ---- Server details ----
    [void]$sb.Append('<section><h2>Server details</h2>')
    foreach ($r in $sorted) {
        [void]$sb.AppendFormat('<details id="{3}"><summary>{0} <span>&middot; {1} &middot; {2}</span></summary>', (ConvertTo-HtmlText $r.ComputerName), (ConvertTo-HtmlText $r.Action), (ConvertTo-HtmlText $r.Exposure), (Get-ServerAnchor $r))
        if ($r.ScanError) { [void]$sb.AppendFormat('<p>{0}</p>{1}</details>', (Get-Badge ("Scan error: " + $r.ScanError) 'bad'), $(if ("$($r.HuntQueries)") { '<p>Follow up in Defender for Endpoint: query ' + (Get-HuntQueryLinks $r -Inline) + ' (is the server in Defender for Endpoint and alive?)</p>' } else { '' })); continue }
        [void]$sb.AppendFormat('<p>Fix matrix row: <b>{0}</b> &middot; ASP.NET signals: {1} &middot; IIS {2} &middot; Exchange: {3} &middot; SharePoint: {4} &middot; Container host: {5}</p>',
            (ConvertTo-HtmlText $r.MatrixOS), (ConvertTo-HtmlText $(if ($r.AspNetSignals) { $r.AspNetSignals } else { 'none' })), (ConvertTo-HtmlText $r.IISVersion), $r.Exchange, $r.SharePoint, $r.ContainerHost)
        if ($null -ne $r.ScanSeconds) { [void]$sb.AppendFormat('<p>Scan time: {0} s{1}</p>', $r.ScanSeconds, $(if ($r.FastLite) { ' &middot; -Fast lite scan: this server has no IIS, so install-time, restart, worker, Forms and machine-key checks were skipped' } else { '' })) }
        [void]$sb.AppendFormat('<p>Patch time source: {0} &middot; Reboot signals: {1} &middot; Forms authentication: {2}{3} &middot; Static machine key: {4}</p>',
            (ConvertTo-HtmlText $(if ($r.PatchTimeSource) { $r.PatchTimeSource } else { 'not found' })), (ConvertTo-HtmlText $(if ($r.RebootSignals) { $r.RebootSignals } else { 'none' })),
            (ConvertTo-HtmlText $r.FormsAuth), $(if ($r.FormsAuthSites) { ' (' + (ConvertTo-HtmlText $r.FormsAuthSites) + ')' } else { '' }), (ConvertTo-HtmlText $(if ($r.MachineKeyFiles) { "YES ($($r.MachineKeyFiles))" } else { $r.StaticMachineKey })))
        if ($r.KeyRotation) { [void]$sb.AppendFormat('<p>Key rotation indication (-KeyRotationCheck): {0}{1}{2}{3}<br><small>File timestamps and an optional IISKeyRotate marker only. Not proof of rotation, and no proof that a rotation happened after a compromise. Auto-generated, registry-backed and IIS-managed keys cannot be assessed.</small></p>', (ConvertTo-HtmlText $r.KeyRotation), $(if ($r.KeyRotationRef) { ' &middot; reference: ' + (ConvertTo-HtmlText $r.KeyRotationRef) } else { '' }), $(if ($r.KeyRotationMarker) { '<br>' + (ConvertTo-HtmlText $r.KeyRotationMarker) } else { '' }), $(if ($r.MachineKeyModified) { '<br>' + (ConvertTo-HtmlText $r.MachineKeyModified) } else { '' })) }
        # Which update fixed which flaw, in one table.
        [void]$sb.Append('<h3>Fixed by</h3><table><tr><th>Flaw</th><th>Status</th><th>Fixed by / needed</th><th>How it was checked</th></tr>')
        $netDetail = (@($r.Files) | ForEach-Object { '{0} ({1}, fixed {2})' -f $_.Version, $_.Family, $_.FixedVersion } | Sort-Object -Unique) -join '; '
        foreach ($row in @(@('NemesIIS &middot; CVE-2026-142748', "$($r.FileStatus)", $r.NetFixedBy, "System.Web.dll: $netDetail"),
                           @('IIS access bypass &middot; CVE-2026-105519', "$($r.OobStatus)", $r.OobFixedBy, $r.OobDetail),
                           @('iis2bleed &middot; CVE-2026-145705', "$($r.HttpSys)", $r.HttpFixedBy, $r.HttpSysDetail))) {
            $lvl2 = switch ($row[1]) { 'FIXED' { 'good' } 'NOT AFFECTED' { 'mute' } 'VULNERABLE' { 'bad' } 'NO FIX MAPPED' { 'bad' } default { 'warn' } }
            [void]$sb.AppendFormat('<tr><td class="nw">{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', $row[0], (Get-Badge $row[1] $lvl2), (ConvertTo-HtmlText $row[2]), (ConvertTo-HtmlText $row[3]))
        }
        [void]$sb.Append('</table>')
        [void]$sb.Append('<h3>System.Web.dll</h3><table><tr><th>Path</th><th>Family</th><th>Version</th><th>Fixed build</th><th>Status</th></tr>')
        foreach ($f in @($r.Files)) {
            [void]$sb.AppendFormat('<tr><td><code>{0}</code></td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>', (ConvertTo-HtmlText $f.Path), $f.Family, $f.Version, $f.FixedVersion,
                (Get-Badge $f.Status $(if ($f.Status -eq 'FIXED') { 'good' } else { 'bad' })))
        }
        [void]$sb.Append('</table>')
        if (@($r.KBEvidence).Count -or @($r.OobEvidence).Count -or @($r.HttpEvidence).Count) {
            [void]$sb.Append('<h3>Patch install vs. last boot</h3><table><tr><th>KB</th><th>Get-HotFix</th><th>WU history</th><th>Event log</th><th>CBS</th><th>Installed</th><th>Last boot</th><th>Rebooted after</th><th>Evidence</th></tr>')
            $yn = { param($v) if ($v) { '&#10003;' } else { '&ndash;' } }
            foreach ($e in @($r.KBEvidence) + @($r.OobEvidence) + @($r.HttpEvidence)) {
                $after = if (-not $e.InstalledAt) { Get-Badge 'Unknown' 'warn' }
                         elseif ("$($e.Source)" -like '*date only*') { if (([datetime]$r.LastBoot).Date -gt ([datetime]$e.InstalledAt).Date) { Get-Badge 'Yes' 'good' } elseif (([datetime]$r.LastBoot).Date -lt ([datetime]$e.InstalledAt).Date) { Get-Badge 'No' 'bad' } else { Get-Badge 'Same day' 'warn' } }
                         elseif ([datetime]$r.LastBoot -gt [datetime]$e.InstalledAt) { Get-Badge 'Yes' 'good' } else { Get-Badge 'No' 'bad' }
                [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td class="nw">{5}</td><td class="nw">{6}</td><td>{7}</td><td>{8}</td></tr>', $e.KB,
                    (& $yn $e.InGetHotFix), (& $yn $e.InWUHistory), (& $yn $e.InEventLog), (& $yn $e.InCBS), (Format-When $e.InstalledAt), (Format-When $r.LastBoot), $after, (ConvertTo-HtmlText $e.Source))
            }
            [void]$sb.Append('</table>')
        }
        if (@($r.Sites).Count) {
            [void]$sb.Append('<h3>Sites (confirm which bindings are internet-facing)</h3><table><tr><th>Site</th><th>State</th><th>Bindings</th><th>App pools</th><th>Path</th></tr>')
            foreach ($s in @($r.Sites)) { [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td><code>{4}</code></td></tr>', (ConvertTo-HtmlText $s.Name), $s.State, (ConvertTo-HtmlText $s.Bindings), (ConvertTo-HtmlText $s.AppPools), (ConvertTo-HtmlText $s.PhysicalPath)) }
            [void]$sb.Append('</table>')
        }
        if (@($r.RebootHistory).Count) {
            [void]$sb.Append('<h3>Recent restarts (System event 1074)</h3><table><tr><th>Time</th><th>Initiated by</th><th>User</th><th>Type</th><th>Reason</th></tr>')
            foreach ($h in @($r.RebootHistory)) { [void]$sb.AppendFormat('<tr><td class="nw">{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>', (Format-When $h.Time), (ConvertTo-HtmlText $h.Process), (ConvertTo-HtmlText $h.User), (ConvertTo-HtmlText $h.Type), (ConvertTo-HtmlText $h.Reason)) }
            [void]$sb.Append('</table>')
        }
        if (@($r.Workers).Count) {
            [void]$sb.Append('<h3>w3wp.exe</h3><table><tr><th>PID</th><th>App pool</th><th>Started</th><th>Started before patch</th></tr>')
            foreach ($w in @($r.Workers)) { [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', $w.PID, (ConvertTo-HtmlText $w.AppPool), (Format-When $w.Started), $w.StartedBeforePatch) }
            [void]$sb.Append('</table>')
        }
        if ($r.HuntEnabled) {
            [void]$sb.AppendFormat('<h3>Threat hunt (since {0})</h3><p><b>Strong signals:</b> Defender detections: {1} &middot; w3wp.exe shell/recon processes: {2} &middot; non-Microsoft IIS modules: {3}<br><b>Leads:</b> suspicious log lines: {4} &middot; changed web files: {5} &middot; ASP.NET event 1309: {6} &middot; known Microsoft IIS modules: {7} &middot; ASP.NET compiler runs by w3wp.exe: {9}{8}</p>',
                (Format-When $r.HuntSince), @($r.HuntDefender).Count, @($r.HuntW3wpChildren).Count, @($r.HuntModules).Count, (@($r.HuntLogHits) | Measure-Object Matches -Sum).Sum, @($r.HuntWebFiles).Count, "$($r.HuntEvent1309)", @($r.HuntModulesKnown | Where-Object { $_ }).Count,
                $(if ("$($r.HuntGaps)") { '<br><b>Not checked:</b> ' + (ConvertTo-HtmlText $r.HuntGaps) } else { '' }), @($r.HuntW3wpCompile | Where-Object { $_ }).Count)
            if (@($r.HuntDefender).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntDefender)) { [void]$sb.AppendFormat('<li>{0}: <b>{1}</b> ({2}) <code>{3}</code></li>', (Format-When $h.Time), (ConvertTo-HtmlText $h.Threat), (ConvertTo-HtmlText $h.Action), (ConvertTo-HtmlText $h.Resources)) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntW3wpChildren).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntW3wpChildren) | Select-Object -First 25) { [void]$sb.AppendFormat('<li>{0} ({1}): <code>{2}</code></li>', (Format-When $h.Time), $h.Source, (ConvertTo-HtmlText $(if ($h.CommandLine) { $h.CommandLine } else { $h.Process }))) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntModules).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntModules)) { [void]$sb.AppendFormat('<li>Module <b>{0}</b>: <code>{1}</code></li>', (ConvertTo-HtmlText $h.Name), (ConvertTo-HtmlText $h.Image)) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntModulesKnown | Where-Object { $_ }).Count) {
                [void]$sb.Append('<p class="muted">Known Microsoft IIS modules outside inetsrv (valid Microsoft signature, under Program Files\IIS; lead only, check the version):</p><ul>')
                foreach ($h in @($r.HuntModulesKnown | Where-Object { $_ })) { [void]$sb.AppendFormat('<li>Module <b>{0}</b>: <code>{1}</code> ({2})</li>', (ConvertTo-HtmlText $h.Name), (ConvertTo-HtmlText $h.Image), (ConvertTo-HtmlText $h.Signer)) }
                [void]$sb.Append('</ul>')
            }

            if (@($r.HuntEvidence).Count) {
                # Where to start: one row per strong signal, the same rows as in Evidence.csv.
                [void]$sb.Append('<p><b>Evidence (strong signals; also in Evidence.csv):</b></p><div class="scroll"><table><tr><th>ID</th><th>Signal</th><th>Time</th><th>Where to look</th><th>What</th><th>Detail</th></tr>')
                foreach ($e in @($r.HuntEvidence)) {
                    [void]$sb.AppendFormat('<tr><td class="nw">{0}</td><td class="nw">{1}</td><td class="nw">{2}</td><td><code>{3}</code></td><td>{4}</td><td><code>{5}</code></td></tr>',
                        (ConvertTo-HtmlText $e.EvidenceId), (ConvertTo-HtmlText $e.Signal), (ConvertTo-HtmlText $e.Time), (ConvertTo-HtmlText $e.WhereToLook), (ConvertTo-HtmlText $e.What), (ConvertTo-HtmlText $e.Detail))
                }
                [void]$sb.Append('</table></div>')
            }
            if (@($r.HuntLogHits).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntLogHits)) { [void]$sb.AppendFormat('<li><code>{0}</code>: {1} line(s), {2}, first line {3}{4}</li>', (ConvertTo-HtmlText $h.File), $h.Matches, (ConvertTo-HtmlText $h.Check), $h.FirstLine, $(if ("$($h.FirstHit)") { ', hits {0} to {1} ({2}){3}' -f $h.FirstHit, $h.LastHit, $h.TimeBase, $(if ($null -ne $h.Clients -and "$($h.Clients)" -ne '') { ', {0} client address(es)' -f $h.Clients } else { '' }) } else { '' })) }; [void]$sb.Append('</ul>')
            }
            if ("$($r.HuntQueries)") {
                [void]$sb.AppendFormat('<p><b>Follow up in Defender for Endpoint:</b> queries {0}; in queries with <code>let server</code> use <code>let server = "{1}";</code></p>',
                    (Get-HuntQueryLinks $r -Inline), (ConvertTo-HtmlText ("$($r.ComputerName)".ToLowerInvariant())))
            }
            if (@($r.HuntNotes).Count) { [void]$sb.Append('<p class="muted">'); foreach ($n in @($r.HuntNotes)) { [void]$sb.AppendFormat('{0}<br>', (ConvertTo-HtmlText $n)) }; [void]$sb.Append('</p>') }
            if (@($r.HuntWebFiles).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntWebFiles) | Select-Object -First 25) { [void]$sb.AppendFormat('<li><code>{0}</code> (modified {1})</li>', (ConvertTo-HtmlText $h.File), (Format-When $h.Modified)) }; [void]$sb.Append('</ul>')
            }
            if ($r.HuntDeep) {
                [void]$sb.AppendFormat('<p>Deep hunt status: <b>{0}</b>. Hits and file changes are leads, not proof. A clean result is not proof of no compromise. Raw requests and machine keys are never exported.</p>', (ConvertTo-HtmlText $r.HuntStatus))
                if (@($r.HuntCoverage).Count) {
                    [void]$sb.Append('<h3>Hunt coverage</h3><table><tr><th>Area</th><th>State</th><th>Examined</th><th>Detail</th></tr>')
                    foreach ($c in @($r.HuntCoverage)) {
                        $cl = if ($c.State -eq 'OK') { 'good' } elseif ($c.State -eq 'NOT APPLICABLE') { 'mute' } else { 'warn' }
                        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', (ConvertTo-HtmlText $c.Area), (Get-Badge $c.State $cl), $c.Examined, (ConvertTo-HtmlText $c.Detail))
                    }
                    [void]$sb.Append('</table>')
                }
            }
        }
        if (@($r.Notes).Count) { [void]$sb.Append('<h3>Notes</h3><ul>'); foreach ($n in $r.Notes) { [void]$sb.AppendFormat('<li>{0}</li>', (ConvertTo-HtmlText $n)) }; [void]$sb.Append('</ul>') }
        [void]$sb.Append('</details>')
    }
    [void]$sb.Append('</section>')

    # ---- Deep hunt findings (all servers) ----
    $allFind = @(foreach ($r in $sorted) { foreach ($f in @($r.HuntFindings)) {
        [pscustomobject]@{ Server = $r.ComputerName; Level = $f.Level; Time = $f.Time; Type = $f.Type; Source = $f.Source; Detail = $f.Detail } } })
    if ($allFind.Count) {
        $showMax = 300
        $rank = @{ HIGH = 0; LEAD = 1; CONTEXT = 2 }
        [void]$sb.AppendFormat('<section><h2>Threat-hunt findings</h2><p class="muted">{0} finding(s) from -DeepHunt, HIGH first{1}. Regex matches and recently changed files are leads, not confirmed attacks; a clean result is not proof of no compromise. Raw HTTP requests are not exported (hash only). The full list is in Findings.csv.</p><div class="scroll"><table><tr><th>Server</th><th>Severity</th><th>Time</th><th>Type</th><th>Source</th><th>Detail</th></tr>',
            $allFind.Count, $(if ($allFind.Count -gt $showMax) { ", first $showMax shown" } else { '' }))
        foreach ($f in @($allFind | Sort-Object @{ Expression = { $rank["$($_.Level)"] } }, Server, Time | Select-Object -First $showMax)) {
            $fl = if ($f.Level -eq 'HIGH') { 'bad' } else { 'info' }
            [void]$sb.AppendFormat('<tr><td class="nw">{0}</td><td>{1}</td><td class="nw">{2}</td><td>{3}</td><td><code>{4}</code></td><td>{5}</td></tr>',
                (ConvertTo-HtmlText $f.Server), (Get-Badge $f.Level $fl), (ConvertTo-HtmlText $f.Time), (ConvertTo-HtmlText $f.Type), (ConvertTo-HtmlText $f.Source), (ConvertTo-HtmlText $f.Detail))
        }
        [void]$sb.Append('</table></div></section>')
    }

    # ---- Defender for Endpoint queries (once; servers link to them) ----
    if (@($sorted | Where-Object { $_.HuntEnabled -or "$($_.HuntQueries)" }).Count) {
        $lib = @(Get-HuntQueryLibrary)
        [void]$sb.Append('<section id="kql"><h2>Follow-up queries for Microsoft Defender for Endpoint</h2><p class="muted">Advanced hunting (Microsoft Defender XDR, 30 days of data). Each server links to the queries that fit it (column Threat hunt, server details, HuntQueries in Summary.csv). Run one query at a time; in queries that start with <code>let server</code> only that line has to be changed. Also saved as Hunt-Queries.kql. Results are leads for triage, not proof.</p>')
        foreach ($q in $lib) {
            $users = @($sorted | Where-Object { @("$($_.HuntQueries)" -split ',\s*') -contains $q.Id }).Count
            $usersText = if ($q.Id -eq 'Q1') { 'run once for all servers' } else { '{0} server(s) refer to it' -f $users }
            [void]$sb.AppendFormat('<div class="q" id="kql-{0}"><h3>{0}: {1} <span class="muted">({2})</span> <button type="button" class="cp" data-for="kqlt-{0}">Copy</button></h3><p>{3}</p><pre id="kqlt-{0}">{4}</pre><p class="muted">{5}</p></div>',
                $q.Id, (ConvertTo-HtmlText $q.Title), $usersText, (ConvertTo-HtmlText $q.Use), (ConvertTo-HtmlText $q.Query), (ConvertTo-HtmlText $q.Notes))
        }
        [void]$sb.Append('</section>')
    }

    # ---- About: CVE, logic, matrix, limits ----
    [void]$sb.Append('<section><h2>About this check</h2><div class="kv">')
    foreach ($k in 'CVE', 'Name', 'CVSS', 'Released') { [void]$sb.AppendFormat('<b>{0}</b><span>{1}</span>', $k, (ConvertTo-HtmlText $Meta[$k])) }
    [void]$sb.AppendFormat('<b>Issue</b><span>{0}</span><b>Fix</b><span>{1}</span><b>Also</b><span>{2}</span></div>',
        (ConvertTo-HtmlText $Meta.Summary), (ConvertTo-HtmlText $Meta.Remediation), (ConvertTo-HtmlText $Meta.Secondary))
    [void]$sb.Append('<h3 style="margin-top:18px">Second CVE</h3><div class="kv">')
    [void]$sb.AppendFormat('<b>CVE</b><span>{0}</span><b>Name</b><span>{1}</span><b>CVSS</b><span>{2}</span><b>Released</b><span>{3}</span><b>Issue</b><span>{4}</span><b>Fix</b><span>{5}</span></div>',
        $Meta.Cve2, (ConvertTo-HtmlText $Meta.Cve2Name), (ConvertTo-HtmlText $Meta.Cve2CVSS), $Meta.Cve2Released, (ConvertTo-HtmlText $Meta.Cve2Summary), (ConvertTo-HtmlText $Meta.Cve2Remediation))
    [void]$sb.Append('<h3 style="margin-top:18px">Third CVE</h3><div class="kv">')
    [void]$sb.AppendFormat('<b>CVE</b><span>{0}</span><b>Name</b><span>{1}</span><b>CVSS</b><span>{2}</span><b>Released</b><span>{3}</span><b>Issue</b><span>{4}</span><b>Fix</b><span>{5}</span></div>',
        $Meta.Cve3, (ConvertTo-HtmlText $Meta.Cve3Name), (ConvertTo-HtmlText $Meta.Cve3CVSS), $Meta.Cve3Released, (ConvertTo-HtmlText $Meta.Cve3Summary), (ConvertTo-HtmlText $Meta.Cve3Remediation))
    [void]$sb.AppendFormat('<h3>After patching</h3><p>{0}</p>', (ConvertTo-HtmlText $Meta.PostExploit))
    [void]$sb.Append('<h3>How the verdict is made</h3><ul><li><b>Exposure per flaw</b>: NemesIIS and CVE-2026-105519 need IIS with classic ASP.NET (feature, InetStp component or PageHandlerFactory handler); iis2bleed needs IIS (HTTP.sys). Forms authentication is an extra risk marker for CVE-2026-105519.</li><li><b>.NET fix (CVE-2026-142748)</b> = every System.Web.dll at or above the fixed build for its .NET family. KB presence is supporting evidence only; later updates supersede it.</li><li><b>IIS bypass fix (CVE-2026-105519)</b> = OS build revision (UBR) at or above the fixed build, or the hotpatch installed. Any later cumulative update also passes.</li><li><b>iis2bleed fix (CVE-2026-145705)</b> = OS build at or above the 2026-12-08 fixed build, or at or above the CVE-2026-105519 build (cumulative), or the hotpatch. Server 2016 is not listed by Microsoft.</li><li><b>Fixed by</b> = the KB found in Windows Update history, the event logs, the CBS registry or Get-HotFix that brought the fix; if none is visible, the latest December-or-later update seen, else &quot;a later update&quot;.</li><li><b>Restarted</b> = no pending reboot, last boot after the .NET patch install, and no w3wp.exe older than it. The OS build only changes once the out-of-band update completes at restart.</li><li><b>PATCHED</b> requires every fix the server is exposed to installed and active. Anything undeterminable is listed under Manual checks, never assumed.</li></ul>')
    [void]$sb.Append('<h3>Actions</h3><ul>')
    foreach ($a in $ActionOrder) { [void]$sb.AppendFormat('<li>{0} {1}</li>', (Get-Badge $a (Get-ActionLevel $a)), (ConvertTo-HtmlText $ActionHelp[$a])) }
    [void]$sb.Append('</ul><h3>Fix matrix used</h3><table><tr><th>OS</th><th>Build</th><th>.NET family</th><th>KB</th><th>Fixed System.Web.dll</th></tr>')
    $famName = @{ '2.0' = '3.5 (CLR 2.0)'; '4.7' = '4.6.2 - 4.7.2'; '4.8' = '4.8'; '4.8.1' = '4.8.1' }
    foreach ($m in $Matrix) {
        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>', (ConvertTo-HtmlText $m.OS), $m.Build, $famName[$m.Family],
            $(if ($m.KB -eq '=4x') { 'same KB as the 4.x row' } else { $m.KB }), $m.Fixed)
    }
    [void]$sb.AppendFormat('</table><p class="muted">Source: {0} Builds not in the matrix (for example Server 2012 R2) = no fix mapped; confirm on MSRC.</p>', (ConvertTo-HtmlText $Meta.MatrixSource))
    [void]$sb.Append('<p class="muted">Limits: patch and restart state only, not a compromise assessment. Internet exposure of bindings is not determined. A missing KB does not prove a missing fix; file versions decide.</p>')
    [void]$sb.Append('<h3>Fix matrix used: CVE-2026-105519 (out-of-band Windows update, 2026-12-10)</h3><table><tr><th>OS</th><th>Build</th><th>KB</th><th>Fixed OS build</th></tr>')
    foreach ($m in $OobMatrix) {
        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{1}.{3}</td></tr>', (ConvertTo-HtmlText $m.OS), $m.Build, $(if ($m.AltKB) { "$($m.KB) (hotpatch $($m.AltKB))" } else { $m.KB }), $m.MinUBR)
    }
    [void]$sb.AppendFormat('</table><p class="muted">Source: {0}</p>', (ConvertTo-HtmlText $Meta.Cve2Source))
    [void]$sb.Append('<h3>Fix matrix used: CVE-2026-145705 iis2bleed (Windows cumulative update, 2026-12-08)</h3><table><tr><th>OS</th><th>Build</th><th>KB</th><th>Fixed OS build</th></tr>')
    foreach ($m in $HttpMatrix) {
        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', (ConvertTo-HtmlText $m.OS), $m.Build,
            $(if ($m.NotAffected) { 'not listed (not affected)' } elseif ($m.KB) { if ($m.AltKB) { "$($m.KB) (hotpatch $($m.AltKB))" } else { $m.KB } } else { 'see MSRC' }),
            $(if ($m.MinUBR) { "$($m.Build).$($m.MinUBR)" } elseif ($m.NotAffected) { '' } else { 'not published; KB record or CVE-2026-105519 build used' }))
    }
    [void]$sb.AppendFormat('</table><p class="muted">Source: {0}</p>', (ConvertTo-HtmlText $Meta.Cve3Source))
    [void]$sb.Append('<p class="muted">References: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 &middot; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519 &middot; https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519 &middot; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705 &middot; https://cycode.com/blog/nemesiis-cve-2026-142748/</p></section>')
    [void]$sb.AppendFormat('</main><footer>{0} v{1} ({2}) &middot; Author: {3} &middot; generated on {4} by {5}</footer>',
        $Meta.Tool, $Meta.ScriptVersion, $Meta.VersionDate, (ConvertTo-HtmlText $Meta.Author), (ConvertTo-HtmlText $env:COMPUTERNAME), (ConvertTo-HtmlText "$env:USERDOMAIN\$env:USERNAME"))
    [void]$sb.Append($js + '</body></html>')
    $sb.ToString()
}
#endregion

# Stop here when dot-sourced (lets you reuse the functions, e.g. to rebuild a report from Details.json).
if ($MyInvocation.InvocationName -eq '.') { return }

#region Main -----------------------------------------------------------------------------------------
$timer = [Diagnostics.Stopwatch]::StartNew()
Write-Host "$($Meta.Tool) v$($Meta.ScriptVersion) ($($Meta.VersionDate)) - $($Meta.Subtitle)" -ForegroundColor Cyan
Write-Host "Author: $($Meta.Author)" -ForegroundColor DarkCyan

if ($DiscoverADServers) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $adp = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows Server*"'; Properties = 'DNSHostName', 'LastLogonDate'; ErrorAction = 'Stop' }
    if ($SearchBase) { $adp.SearchBase = $SearchBase }
    $ad = @(Get-ADComputer @adp)
    $staleAd = @($ad | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt (Get-Date).AddDays(-$StaleDays) })
    Write-Host ("AD discovery: {0} enabled server accounts ({1} without logon in {2} days, likely stale)." -f $ad.Count, $staleAd.Count, $StaleDays) -ForegroundColor Cyan
    if ($SkipStale -and $staleAd.Count) {
        $staleDn = @($staleAd | ForEach-Object DistinguishedName)
        $ad = @($ad | Where-Object { $_.DistinguishedName -notin $staleDn })
        Write-Host ("  -SkipStale: {0} stale account(s) are NOT scanned ({1} remain)." -f $staleDn.Count, $ad.Count) -ForegroundColor Yellow
    }
    $ComputerName += @($ad | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } })
}

# Wildcard patterns in -ComputerName ('*-web*', 'WEB-??') are resolved against Active Directory.
$patterns = @($ComputerName | Where-Object { $_ -and $_ -match '[\*\?]' } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
if ($patterns.Count) {
    $ComputerName = @($ComputerName | Where-Object { $_ -and $_ -notmatch '[\*\?]' })
    try { Import-Module ActiveDirectory -ErrorAction Stop }
    catch { throw "-ComputerName patterns ($($patterns -join ', ')) are resolved in Active Directory, but the ActiveDirectory module could not be loaded: $($_.Exception.Message)" }
    foreach ($pat in $patterns) {
        if ($pat -notmatch '^[A-Za-z0-9._*?-]+$') { throw "Invalid -ComputerName pattern '$pat'. Allowed: letters, digits, . _ - and the wildcards * and ?" }
        $pp = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows Server*" -and (Name -like "' + $pat + '" -or DNSHostName -like "' + $pat + '")'
                 Properties = 'DNSHostName', 'LastLogonDate'; ErrorAction = 'Stop' }
        if ($SearchBase) { $pp.SearchBase = $SearchBase }
        $hits = @(Get-ADComputer @pp)
        if ($SkipStale) {
            $hitStale = @($hits | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt (Get-Date).AddDays(-$StaleDays) })
            if ($hitStale.Count) { $hits = @($hits | Where-Object { $_.DistinguishedName -notin @($hitStale | ForEach-Object DistinguishedName) }) }
        }
        if ($hits.Count) { Write-Host ("Pattern '{0}': {1} server(s) matched in AD." -f $pat, $hits.Count) -ForegroundColor Cyan }
        else { Write-Warning "Pattern '$pat' matched no enabled Windows Server account in Active Directory." }
        $ComputerName += @($hits | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } })
    }
    if (-not $ComputerName) { throw "No server matched the -ComputerName pattern(s): $($patterns -join ', ')" }
}
$localOnly = $false
if (-not $ComputerName) {
    if ($DiscoverADServers) { throw 'No servers discovered.' }
    $ComputerName = @($env:COMPUTERNAME)
    $localOnly = $true
}

$targets    = @($ComputerName | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
$localNames = @('.', 'localhost', $env:COMPUTERNAME)
if ($env:USERDNSDOMAIN) { $localNames += "$env:COMPUTERNAME.$env:USERDNSDOMAIN" }
$localTargets  = @($targets | Where-Object { $_ -in $localNames })
$remoteTargets = @($targets | Where-Object { $_ -notin $localNames })
if ($localOnly) {
    Write-Host "`nLOCAL SERVER SCAN: only $env:COMPUTERNAME is assessed." -ForegroundColor Yellow
    Write-Host '  To scan more servers, run with:' -ForegroundColor Yellow
    Write-Host '    -ComputerName web01,web02          (specific servers)' -ForegroundColor Yellow
    Write-Host '    -DiscoverADServers [-SearchBase]   (all enabled Windows Servers in AD)' -ForegroundColor Yellow
    Write-Host ''
}
else { Write-Host "Targets: $($targets.Count) ($($remoteTargets.Count) remote, throttle $ThrottleLimit)" -ForegroundColor Cyan }

# Hashtables must have string keys for ConvertTo-Json in Windows PowerShell 5.1.
$httpTable = @{}; foreach ($k in $HttpSysMinUBR.Keys) { $httpTable["$k"] = $HttpSysMinUBR[$k] }
# -DeepHunt uses a wider default pattern (double-encoded dots / backslashes) unless -HuntPattern was given explicitly.
# The pattern is a lead generator only; it is not a published NemesIIS indicator.
$effectivePattern = if ($DeepHunt -and -not $PSBoundParameters.ContainsKey('HuntPattern')) { '%E2%80%A8|%E2%80%A9|WEB~[0-9]+\.CON|%252e%252e|%255c' } else { $HuntPattern }
try { $null = New-Object System.Text.RegularExpressions.Regex($effectivePattern) } catch { throw "Invalid -HuntPattern regex: $($_.Exception.Message)" }
$huntOn = $ThreatHunt.IsPresent -or $DeepHunt.IsPresent
# -HuntIgnoreClient: normalised addresses as one comma-separated string for the remote scan block.
$ignoreText = (@($HuntIgnoreClient | Where-Object { $_ } | ForEach-Object { ([System.Net.IPAddress]::Parse($_.Trim())).ToString() } | Sort-Object -Unique)) -join ','
if ($ignoreText -and -not $huntOn) { Write-Warning '-HuntIgnoreClient has no effect without -ThreatHunt or -DeepHunt.' }
$scanArgs = @(($Matrix | ConvertTo-Json -Compress), ($httpTable | ConvertTo-Json -Compress), $huntOn, $HuntDays, $effectivePattern, $PatchDate.ToString('yyyy-MM-dd'), ($OobMatrix | ConvertTo-Json -Compress), ($HttpMatrix | ConvertTo-Json -Compress),
    $DeepHunt.IsPresent, $MaxLogFiles, $MaxLogMB, $MaxWebFiles, $MaxEvents, $Fast.IsPresent, $KeyRotationCheck.IsPresent, $ignoreText)

$results = New-Object System.Collections.Generic.List[object]

# ---- -LiveReport: write every finished server at once and refresh Report.html while the scan runs ------
$script:lastLive = [datetime]::MinValue
$script:liveOpened = $false
$liveExpected = $targets.Count
$liveReportFile = Join-Path $OutputPath 'Report.html'
if ($LiveReport) {
    New-Item -ItemType Directory -Path (Join-Path $OutputPath 'Live') -Force -ErrorAction Stop | Out-Null
    Write-Host "Live output: $OutputPath (Live-Summary.csv, Live\<server>.json, Report.html refreshes every $LiveInterval s)" -ForegroundColor Cyan
}
function Update-LiveReport {
    try {
        $snap = @($results | Sort-Object @{ Expression = { [array]::IndexOf($ActionOrder, $_.Action) } }, @{ Expression = { [int]$_.HuntEvidenceTypes }; Descending = $true }, @{ Expression = { [int]$_.HuntEvidenceCount }; Descending = $true }, ComputerName)
        $tmp = "$liveReportFile.tmp"
        New-NemesHtml -Results $snap -Meta $Meta -Matrix $Matrix -ActionOrder $ActionOrder -ActionHelp $ActionHelp -LocalOnly:$localOnly -View $ReportView -OobMatrix $OobMatrix -HttpMatrix $HttpMatrix -Live -Expected $liveExpected -RefreshSeconds $LiveInterval |
            Set-Content -LiteralPath $tmp -Encoding UTF8
        Move-Item -LiteralPath $tmp -Destination $liveReportFile -Force
        $script:lastLive = Get-Date
        if ($OpenReport -and -not $script:liveOpened) {
            $script:liveOpened = $true
            try { Invoke-Item -LiteralPath $liveReportFile -ErrorAction Stop } catch { Write-Warning "Could not open the live report: $liveReportFile" }
        }
    }
    catch { Write-Warning "Live report refresh failed: $($_.Exception.Message)" }
}
function Save-LiveResult($r) {
    if (-not $LiveReport) { return }
    try {
        $safe = "$($r.ComputerName)" -replace '[^A-Za-z0-9._-]', '_'
        ConvertTo-Json -InputObject $r -Depth 6 | Set-Content -LiteralPath (Join-Path $OutputPath "Live\$safe.json") -Encoding UTF8
        [pscustomobject]@{ Time = (Get-Date).ToString('s'); ComputerName = $r.ComputerName; Action = $r.Action; Exposure = $r.Exposure; IISInstalled = $r.IISInstalled
            AspNet = $r.AspNet; DotNetFiles = $r.FileStatus; OsFix = $r.OobStatus; iis2bleed = $r.HttpSys; RebootPending = $r.RebootPending; HuntStatus = $r.HuntStatus; HuntEvidence = $r.HuntEvidenceSummary; HuntGaps = $r.HuntGaps; ScanSeconds = $r.ScanSeconds; ScanError = $r.ScanError } |
            Export-Csv -LiteralPath (Join-Path $OutputPath 'Live-Summary.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter -Append
    }
    catch { Write-Warning "Live output failed for $($r.ComputerName): $($_.Exception.Message)" }
    if (((Get-Date) - $script:lastLive).TotalSeconds -ge $LiveInterval) { Update-LiveReport }
}
function Write-ServerLine($r) {
    $lvl = Get-ActionLevel $r.Action
    $col = @{ bad = 'Red'; warn = 'Yellow'; info = 'Cyan'; good = 'Green' }[$lvl]
    Write-Host ('  {0,-28} {1,-30} IIS:{2,-8} ASP.NET:{3,-8} .NET:{4,-14} OOB:{5,-15} iis2bleed:{6,-14} RebootPending:{7}' -f $r.ComputerName, $r.Action, $r.IISInstalled, $r.AspNet, $r.FileStatus, $r.OobStatus, $r.HttpSys, $r.RebootPending) -ForegroundColor $col
}

function Test-WinRMReachable([string[]]$Names, [int]$TimeoutSec) {
    # Tests TCP 5985/5986 for all names at once. Returns @{ name = $true/$false }. Assumes the default WinRM ports.
    $probes = @{}
    foreach ($n in $Names) {
        $probes[$n] = @(foreach ($port in 5985, 5986) {
            $c = New-Object System.Net.Sockets.TcpClient
            try { [pscustomobject]@{ Client = $c; Task = $c.ConnectAsync($n, $port) } } catch { [pscustomobject]@{ Client = $c; Task = $null } }
        })
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $undecided = @($Names | Where-Object {
            $pl = @($probes[$_])
            -not @($pl | Where-Object { $_.Task -and $_.Task.Status -eq 'RanToCompletion' }).Count -and @($pl | Where-Object { $_.Task -and -not $_.Task.IsCompleted }).Count
        }).Count
        if (-not $undecided) { break }
        Start-Sleep -Milliseconds 100
    }
    $res = @{}
    foreach ($n in $Names) {
        $res[$n] = [bool](@($probes[$n] | Where-Object { $_.Task -and $_.Task.Status -eq 'RanToCompletion' -and $_.Client.Connected }).Count)
        foreach ($pr in $probes[$n]) { try { $pr.Client.Close() } catch { } }
    }
    return $res
}

if ($PreCheck -and $remoteTargets.Count) {
    Write-Host "Pre-check: testing WinRM ports 5985/5986 on $($remoteTargets.Count) server(s), timeout $PreCheckTimeoutSec s ..." -ForegroundColor Cyan
    $reach = Test-WinRMReachable $remoteTargets $PreCheckTimeoutSec
    $dead = @($remoteTargets | Where-Object { -not $reach[$_] })
    foreach ($d in $dead) {
        $r = New-ErrorResult $d "no answer on TCP 5985/5986 within $PreCheckTimeoutSec s (-PreCheck: server off, DNS or firewall problem)"
        Complete-NemesResult $r
        $results.Add($r); Write-ServerLine $r; Save-LiveResult $r
    }
    $remoteTargets = @($remoteTargets | Where-Object { $reach[$_] })
    Write-Host ("Pre-check: {0} reachable, {1} not reachable (reported as CHECK MANUALLY)." -f $remoteTargets.Count, $dead.Count) -ForegroundColor Cyan
}

# -Fast: start the remote jobs first and scan the local server while they run.
$startRemoteFirst = $Fast -and $remoteTargets.Count
$runLocal = {
if ($localTargets.Count) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Warning 'Local scan is not elevated; results will be incomplete. Run as administrator.' }
    try { $r = & $Scan @scanArgs } catch { $r = New-ErrorResult $env:COMPUTERNAME $_.Exception.Message }
    Complete-NemesResult $r
    $results.Add($r); Write-ServerLine $r; Save-LiveResult $r
}
}
if (-not $startRemoteFirst) { & $runLocal }

if ($remoteTargets.Count) {
    $icm = @{
        ComputerName  = $remoteTargets; ScriptBlock = $Scan; ArgumentList = $scanArgs; ThrottleLimit = $ThrottleLimit; AsJob = $true
        SessionOption = $(if ($Fast) { New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 900000 -NoMachineProfile } else { New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 900000 })
    }
    if ($Credential) { $icm.Credential = $Credential }
    $job  = Invoke-Command @icm
    if ($startRemoteFirst) { & $runLocal }
    $seen = @{}
    do {
        foreach ($cj in @($job.ChildJobs | Where-Object { $_.State -notin 'NotStarted', 'Running' -and -not $seen.ContainsKey($_.Id) })) {
            $seen[$cj.Id] = $true
            $jobErr = $null
            $out = @(Receive-Job -Job $cj -ErrorAction SilentlyContinue -ErrorVariable jobErr)
            $r = $out | Where-Object { $_.PSObject.Properties['Exposure'] } | Select-Object -Last 1
            if (-not $r) {
                $msg = if ($cj.JobStateInfo.Reason) { $cj.JobStateInfo.Reason.Message } elseif ($jobErr) { "$($jobErr[0])" } else { 'No result returned' }
                $r = New-ErrorResult $cj.Location $msg
            }
            Complete-NemesResult $r
            $results.Add($r); Write-ServerLine $r; Save-LiveResult $r
        }
        $done = $seen.Count
        $eta = if ($done) { [TimeSpan]::FromSeconds($timer.Elapsed.TotalSeconds / $done * ($remoteTargets.Count - $done)).ToString('hh\:mm\:ss') } else { 'calculating' }
        Write-Progress -Activity $Meta.Tool -Status "$done / $($remoteTargets.Count) remote servers | ETA $eta" -PercentComplete ([int](100 * $done / $remoteTargets.Count))
        if ($done -lt $remoteTargets.Count) { Start-Sleep -Seconds 2 }
    } while ($done -lt $remoteTargets.Count)
    Write-Progress -Activity $Meta.Tool -Completed
    Remove-Job $job -Force
}

# ---- -FullExport: every result as CSV ---------------------------------------------------------------
function ConvertTo-FlatValue($v, [string]$name, [bool]$top) {
    if ($null -eq $v) { return '' }
    if ($v -is [datetime]) { return $v.ToString('yyyy-MM-dd HH:mm:ss') }
    if ($v -is [string] -or $v -is [ValueType]) { return "$v" }
    if ($v -is [System.Collections.IEnumerable]) {
        $items = @($v)
        if (-not $items.Count) { return '' }
        $complex = @($items | Where-Object { $null -ne $_ -and $_ -isnot [string] -and $_ -isnot [ValueType] })
        if (-not $complex.Count) { return (@($items | ForEach-Object { ConvertTo-FlatValue $_ $name $false }) -join '; ') }
        if ($top) { return ('{0} row(s) - see Full\{1}.csv' -f $items.Count, $name) }
    }
    try { return (ConvertTo-Json -InputObject $v -Compress -Depth 4) } catch { return "$v" }
}
function ConvertTo-FlatRow($o, [string]$computer) {
    $row = [ordered]@{}
    if ($computer) { $row['ComputerName'] = $computer }
    foreach ($pr in $o.PSObject.Properties) {
        if ($pr.Name -in 'PSComputerName', 'RunspaceId', 'PSShowComputerName') { continue }
        if ($computer -and $pr.Name -eq 'ComputerName') { continue }
        $row[$pr.Name] = ConvertTo-FlatValue $pr.Value $pr.Name (-not $computer)
    }
    [pscustomobject]$row
}
function Write-FlatTable($Rows, [string]$Path) {
    $list = @($Rows)
    if (-not $list.Count) { return }
    $cols = New-Object System.Collections.Generic.List[string]
    foreach ($row in $list) { foreach ($pr in $row.PSObject.Properties) { if (-not $cols.Contains($pr.Name)) { $cols.Add($pr.Name) } } }
    $list | Select-Object -Property $cols.ToArray() | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter
}
function Export-FullDump($Results, [string]$Dir) {
    $sub = Join-Path $Dir 'Full'
    New-Item -ItemType Directory -Path $sub -Force | Out-Null
    # One row per server with every property; lists of objects are only counted here and written in full below.
    Write-FlatTable @($Results | ForEach-Object { ConvertTo-FlatRow $_ '' }) (Join-Path $Dir 'Full-Results.csv')
    foreach ($name in 'Files', 'KBEvidence', 'OobEvidence', 'Sites', 'AppPools', 'Workers', 'RebootHistory', 'HttpEvidence', 'HuntDefender', 'HuntW3wpChildren', 'HuntW3wpCompile', 'HuntModules', 'HuntModulesKnown', 'HuntEvidence', 'HuntLogHits', 'HuntWebFiles', 'HuntFindings', 'HuntCoverage', 'ManualChecks', 'Notes') {
        $rows = @(foreach ($r in $Results) {
            foreach ($item in @($r.$name)) {
                if ($null -eq $item) { continue }
                if ($item -is [string]) { [pscustomobject]@{ ComputerName = $r.ComputerName; Value = $item } }
                else { ConvertTo-FlatRow $item $r.ComputerName }
            }
        })
        Write-FlatTable $rows (Join-Path $sub "$name.csv")
    }
}

function Export-MissingUpdates($Results, [string]$Dir) {
    $out = New-Object System.Collections.Generic.List[object]
    $uncertainStatus = 'UNKNOWN - CHECK MANUALLY', 'NOT ASSESSED - CHECK MANUALLY'
    foreach ($r in $Results) {
        $tail = [ordered]@{ OS = $r.OS; Build = $r.Build; LastBoot = $(if ($r.LastBoot) { ([datetime]$r.LastBoot).ToString('yyyy-MM-dd HH:mm') } else { '' })
                            RebootPending = $r.RebootPending; FormsAuth = $r.FormsAuth; Exchange = $r.Exchange; SharePoint = $r.SharePoint }
        if ($r.ScanError) {
            # Nothing is known about this server: one row, so the gap is visible in the CSV itself.
            $row = [ordered]@{ Priority = 1; ComputerName = $r.ComputerName; Exposure = $r.Exposure; Action = $r.Action
                               Update = 'all three updates'; CVE = 'CVE-2026-142748, CVE-2026-105519, CVE-2026-145705'; KB = ''
                               Status = 'NOT ASSESSED - CHECK MANUALLY'; CurrentVersion = ''; RequiredVersion = '' }
            foreach ($key in $tail.Keys) { $row[$key] = $tail[$key] }
            $row['Detail'] = "Scan failed: $($r.ScanError)"
            $out.Add([pscustomobject]$row)
            continue
        }
        $st = Get-CveStates $r
        # Exposure differs per flaw: NemesIIS and CVE-2026-105519 need IIS + classic ASP.NET, iis2bleed needs IIS.
        # Same rule as Get-NemesAction: UNKNOWN exposure counts as exposed until it is known.
        $expAsp = "$($r.Exposure)" -like 'EXPOSED*' -or $r.Exposure -eq 'UNKNOWN'
        $expIis = $r.IISInstalled -ne 'NO'
        $kinds = @(
            @{ State = $st.Net; Update = '.NET Framework update 2026-12-08'; CVE = 'CVE-2026-142748'; Kind = 'Net'; Exp = $expAsp }
            @{ State = $st.Oob; Update = 'Windows out-of-band update 2026-12-10'; CVE = 'CVE-2026-105519'; Kind = 'Oob'; Exp = $expAsp }
            @{ State = $st.Http; Update = 'Windows cumulative update 2026-12-08 (iis2bleed)'; CVE = 'CVE-2026-145705'; Kind = 'Http'; Exp = $expIis }
        )
        foreach ($k in $kinds) {
            $exp = [bool]$k.Exp
            if ($MissingScope -eq 'Exposed' -and -not $exp) { continue }
            $prio = if ($exp) { 1 } elseif ($expIis) { 2 } else { 3 }
            $common = [ordered]@{ Priority = $prio; ComputerName = $r.ComputerName; Exposure = $r.Exposure; Action = $r.Action }
            $status = switch ($k.State) {
                'VULN'   { 'MISSING' }
                'NOFIX'  { 'NO FIX MAPPED' }
                'UNKNOWN' { 'UNKNOWN - CHECK MANUALLY' }
                'REBOOT' { if ($IncludeRestartNeeded -and $exp) { 'INSTALLED - RESTART NEEDED' } else { '' } }
                default  { '' }
            }
            if (-not $status) { continue }
            if ($k.Kind -eq 'Net') {
                $files = @($r.Files)
                $shown = @($files | Where-Object { $status -eq 'INSTALLED - RESTART NEEDED' -or $_.Status -ne 'FIXED' })
                $cur = (@($shown | ForEach-Object { '{0} ({1})' -f $_.Version, $_.Family } | Sort-Object -Unique) -join '; ')
                $req = (@($shown | ForEach-Object { $_.FixedVersion } | Where-Object { $_ } | Sort-Object -Unique) -join '; ')
                $kb = "$($r.RequiredKB)"; $detail = "System.Web.dll copies checked: $($files.Count); not fixed: $(@($files | Where-Object { $_.Status -ne 'FIXED' }).Count)"
            }
            elseif ($k.Kind -eq 'Http') {
                $cur = "$($r.Build)"; $req = "$($r.HttpMinBuild)"; $kb = "$($r.HttpKB)"; $detail = "$($r.HttpSysDetail)"
            }
            else {
                $cur = "$($r.Build)"; $req = "$($r.OobMinBuild)"; $kb = "$($r.OobKB)"; $detail = "$($r.OobDetail)"
            }
            $row = [ordered]@{}
            foreach ($key in $common.Keys) { $row[$key] = $common[$key] }
            $row['Update'] = $k.Update; $row['CVE'] = $k.CVE; $row['KB'] = $kb; $row['Status'] = $status
            $row['CurrentVersion'] = $cur; $row['RequiredVersion'] = $req
            foreach ($key in $tail.Keys) { $row[$key] = $tail[$key] }
            $row['Detail'] = $detail
            $out.Add([pscustomobject]$row)
        }
    }
    $cols = 'Priority', 'ComputerName', 'Exposure', 'Action', 'Update', 'CVE', 'KB', 'Status', 'CurrentVersion', 'RequiredVersion', 'OS', 'Build', 'LastBoot', 'RebootPending', 'FormsAuth', 'Exchange', 'SharePoint', 'Detail'
    $sortedOut = @($out | Sort-Object Priority, ComputerName, Update)
    if ($sortedOut.Count) { $sortedOut | Select-Object $cols | Export-Csv -LiteralPath (Join-Path $Dir 'Missing-Updates.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter }
    else { ('"' + ($cols -join ('"' + $CsvDelimiter + '"')) + '"') | Set-Content -LiteralPath (Join-Path $Dir 'Missing-Updates.csv') -Encoding UTF8 }
    # Missing-Servers.txt is a patch list: only servers with a known missing (or not yet active) update.
    $patchList = @($sortedOut | Where-Object { $_.Status -notin $uncertainStatus } | ForEach-Object ComputerName | Sort-Object -Unique)
    $uncertain = @($sortedOut | Where-Object { $_.Status -in $uncertainStatus } | ForEach-Object ComputerName | Sort-Object -Unique)
    # UTF-8 without BOM (8.5.1), so the first line can be used as a server name as is.
    $msPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath((Join-Path $Dir 'Missing-Servers.txt'))
    [IO.File]::WriteAllLines($msPath, [string[]]@($patchList), (New-Object System.Text.UTF8Encoding -ArgumentList $false))
    Write-Host ("Missing updates: {0} server(s), {1} row(s) -> Missing-Updates.csv + Missing-Servers.txt" -f $patchList.Count, @($sortedOut | Where-Object { $_.Status -notin $uncertainStatus }).Count) -ForegroundColor $(if ($patchList.Count) { 'Yellow' } else { 'Green' })
    if ($uncertain.Count) { Write-Host ("  {0} server(s) could not be fully assessed: rows with status UNKNOWN / NOT ASSESSED in Missing-Updates.csv, not in Missing-Servers.txt. See ManualChecks.csv." -f $uncertain.Count) -ForegroundColor Yellow }
}

# ---- Output ----------------------------------------------------------------------------------------
New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop | Out-Null
$sorted = @($results | Sort-Object @{ Expression = { [array]::IndexOf($ActionOrder, $_.Action) } }, @{ Expression = { [int]$_.HuntEvidenceTypes }; Descending = $true }, @{ Expression = { [int]$_.HuntEvidenceCount }; Descending = $true }, ComputerName)

$summaryProps = @('ComputerName', 'Action', 'IISInstalled', 'IISRunning', 'AspNet', 'Exposure', 'OS', 'Build', 'NetFramework4', 'NetFx35', 'RequiredKB',
    @{ n = 'KBFound'; e = { (@($_.KBEvidence | ForEach-Object { '{0}={1}' -f $_.KB, ($_.Found) }) -join '; ') } },
    'FileStatus', @{ n = 'SystemWebVersions'; e = { (@($_.Files | ForEach-Object { '{0} ({1})' -f $_.Version, $_.Family } | Sort-Object -Unique) -join '; ') } },
    'PatchInstalledAt', 'PatchTimeSource', 'OobKB', 'OobMinBuild', 'OobStatus', 'OobDetail', 'OobInstalledAt', 'FormsAuth', 'FormsAuthSites', 'LastBoot', 'UptimeDays', 'RebootPending', 'RebootSignals', 'RebootAfterPatch', 'W3wpCount', 'StaleW3wp',
    @{ n = 'NemesIIS_FixedBy'; e = { $_.NetFixedBy } }, @{ n = 'IISBypass_FixedBy'; e = { $_.OobFixedBy } },
    @{ n = 'iis2bleed_Status'; e = { $_.HttpSys } }, @{ n = 'iis2bleed_KB'; e = { $_.HttpKB } }, @{ n = 'iis2bleed_MinBuild'; e = { $_.HttpMinBuild } }, @{ n = 'iis2bleed_FixedBy'; e = { $_.HttpFixedBy } }, @{ n = 'iis2bleed_Detail'; e = { $_.HttpSysDetail } },
    'StaticMachineKey', 'MachineKeyFiles', 'HuntStrong', 'Exchange', 'SharePoint', 'ContainerHost',
    @{ n = 'ManualChecks'; e = { @($_.ManualChecks) -join ' | ' } }, 'ScanError',
    @{ n = 'ScanTool'; e = { '{0} v{1} ({2})' -f $Meta.Tool, $Meta.ScriptVersion, $Meta.Author } })
if ($KeyRotationCheck) { $summaryProps += 'KeyRotation', 'KeyRotationRef', 'KeyRotationMarker', 'MachineKeyModified' }   # extra columns only with -KeyRotationCheck
if ($Fast) { $summaryProps += 'ScanSeconds', 'FastLite' }   # extra columns only with -Fast
if ($DeepHunt) {
    # Extra columns only with -DeepHunt, so the default Summary.csv stays identical to upstream 3.4.
    $summaryProps += 'HuntStatus', @{ n = 'HuntHigh'; e = { @($_.HuntFindings | Where-Object Level -eq 'HIGH').Count } }, @{ n = 'HuntLeads'; e = { @($_.HuntFindings | Where-Object Level -eq 'LEAD').Count } }, @{ n = 'HuntLogHitFiles'; e = { @($_.HuntLogHits).Count } }
}
if ($ThreatHunt -or $DeepHunt) {
    # Why a server is INVESTIGATE and how strong the evidence is (sort key: types, then count); details in Evidence.csv.
    $summaryProps += 'HuntEvidenceTypes', 'HuntEvidenceCount', @{ n = 'HuntEvidence'; e = { $_.HuntEvidenceSummary } }, 'HuntGaps', 'HuntQueries'
    if ($HuntIgnoreClient) { $summaryProps += 'HuntLogIgnored' }
}
$sorted | Select-Object $summaryProps | Export-Csv (Join-Path $OutputPath 'Summary.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter

@(foreach ($r in $sorted) { foreach ($m in @($r.ManualChecks)) { [pscustomobject]@{ ComputerName = $r.ComputerName; Action = $r.Action; Check = $m; Owner = ''; Resolved = '' } } }) |
    Export-Csv (Join-Path $OutputPath 'ManualChecks.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter

if ($ThreatHunt -or $DeepHunt) {
    # One row per strong hunt signal, strongest servers first (same order as Summary.csv). Stable header even when empty.
    $evCols = 'ComputerName', 'EvidenceId', 'Signal', 'Time', 'WhereToLook', 'What', 'Detail'
    $allEv = @(foreach ($r in $sorted) { @($r.HuntEvidence) | Where-Object { $_ } })
    if ($allEv.Count) { $allEv | Select-Object $evCols | Export-Csv (Join-Path $OutputPath 'Evidence.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter }
    else { ('"' + ($evCols -join ('"' + $CsvDelimiter + '"')) + '"') | Set-Content (Join-Path $OutputPath 'Evidence.csv') -Encoding UTF8 }
    $evServers = @($sorted | Where-Object { [int]$_.HuntEvidenceCount -gt 0 }).Count
    # Follow-up queries for Defender for Endpoint, the same as in the report (servers refer to them in HuntQueries).
    Format-HuntQueryFile @(Get-HuntQueryLibrary) $Meta.ScriptVersion | Set-Content (Join-Path $OutputPath 'Hunt-Queries.kql') -Encoding UTF8
    $kqlServers = @($sorted | Where-Object { "$($_.HuntQueries)" }).Count
    if ($kqlServers) { Write-Host ("Follow-up: {0} server(s) refer to Defender for Endpoint queries -> Hunt-Queries.kql and the report (HuntQueries)" -f $kqlServers) -ForegroundColor Yellow }
    if ($evServers) { Write-Host ("Hunt evidence: {0} strong signal(s) on {1} server(s), strongest first -> Evidence.csv (where to look per signal)" -f @($allEv | Where-Object { $_.Signal -ne 'LIMIT' }).Count, $evServers) -ForegroundColor Red }
}
if ($DeepHunt) {
    # Stable headers even when empty.
    $findCols = 'ComputerName', 'Type', 'Level', 'Time', 'Source', 'Detail', 'Rule', 'SHA256'
    $covCols  = 'ComputerName', 'Area', 'State', 'Examined', 'Detail'
    $allFind = @(foreach ($r in $sorted) { foreach ($f in @($r.HuntFindings)) { [pscustomobject]@{ ComputerName = $r.ComputerName; Type = $f.Type; Level = $f.Level; Time = $f.Time; Source = $f.Source; Detail = $f.Detail; Rule = $f.Rule; SHA256 = $f.SHA256 } } })
    $allCov  = @(foreach ($r in $sorted) { foreach ($c in @($r.HuntCoverage)) { [pscustomobject]@{ ComputerName = $r.ComputerName; Area = $c.Area; State = $c.State; Examined = $c.Examined; Detail = $c.Detail } } })
    if ($allFind.Count) { $allFind | Select-Object $findCols | Export-Csv (Join-Path $OutputPath 'Findings.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter }
    else { ('"' + ($findCols -join ('"' + $CsvDelimiter + '"')) + '"') | Set-Content (Join-Path $OutputPath 'Findings.csv') -Encoding UTF8 }
    if ($allCov.Count) { $allCov | Select-Object $covCols | Export-Csv (Join-Path $OutputPath 'Coverage.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter }
    else { ('"' + ($covCols -join ('"' + $CsvDelimiter + '"')) + '"') | Set-Content (Join-Path $OutputPath 'Coverage.csv') -Encoding UTF8 }
}

ConvertTo-Json -InputObject @($sorted) -Depth 6 | Set-Content (Join-Path $OutputPath 'Details.json') -Encoding UTF8
if ($ExportMissing) {
    try { Export-MissingUpdates $sorted $OutputPath }
    catch { Write-Warning "Missing-updates export failed: $($_.Exception.Message)" }
}
if ($FullExport) {
    try { Export-FullDump $sorted $OutputPath; Write-Host "Full export: $(Join-Path $OutputPath 'Full-Results.csv') + $(Join-Path $OutputPath 'Full\*.csv')" -ForegroundColor Cyan }
    catch { Write-Warning "Full export failed: $($_.Exception.Message)" }
}
New-NemesHtml -Results $sorted -Meta $Meta -Matrix $Matrix -ActionOrder $ActionOrder -ActionHelp $ActionHelp -LocalOnly:$localOnly -View $ReportView -OobMatrix $OobMatrix -HttpMatrix $HttpMatrix |
    Set-Content (Join-Path $OutputPath 'Report.html') -Encoding UTF8

Write-Host "`nSummary ($($sorted.Count) servers, $($timer.Elapsed.ToString('hh\:mm\:ss'))):" -ForegroundColor Cyan
foreach ($a in $ActionOrder) {
    $n = @($sorted | Where-Object Action -eq $a).Count
    if ($n) { Write-Host ('  {0,-30} {1}' -f $a, $n) -ForegroundColor (@{ bad = 'Red'; warn = 'Yellow'; info = 'Cyan'; good = 'Green' }[(Get-ActionLevel $a)]) }
}
Write-Host "Reports: $((Resolve-Path $OutputPath).Path)" -ForegroundColor Cyan
if ($localOnly) { Write-Host 'Note: local server scan only. Use -ComputerName or -DiscoverADServers to assess more servers.' -ForegroundColor Yellow }

# ---- Offer to open the HTML report ------------------------------------------------------------------
$reportFile = Join-Path (Resolve-Path $OutputPath).Path 'Report.html'
$interactive = [Environment]::UserInteractive -and $Host.Name -ne 'ServerRemoteHost' -and
    -not ([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^-NonI' })
$open = $OpenReport.IsPresent
if (-not $open -and -not $NoPrompt -and -not $RMM -and $interactive) {
    $answer = Read-Host "`nOpen the HTML report now? [Y/n]"
    $open = $answer -eq '' -or $answer -match '^(y|yes|j|ja)$'
}
if ($open -and -not $script:liveOpened) {
    try { Invoke-Item -LiteralPath $reportFile -ErrorAction Stop }
    catch { Write-Warning "Could not open the report on this server (no browser or Server Core?). Copy it from: $reportFile" }
}

if ($RMM) {
    if (@($sorted | Where-Object Action -in 'INVESTIGATE', 'PATCH REQUIRED', 'ESCALATE').Count) { exit 2 }
    if (@($sorted | Where-Object Action -notin 'PATCHED', 'NOT EXPOSED').Count) { exit 1 }
    if ($Conservative -and $DeepHunt -and @($sorted | Where-Object { $_.HuntStatus -like 'INCOMPLETE*' }).Count) { exit 1 }
    exit 0
}
#endregion
