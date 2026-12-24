# winsec-audit

[![ci](https://github.com/Blackwellcode/winsec-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Blackwellcode/winsec-audit/actions/workflows/ci.yml)

Lightweight, **read-only** security audit for Windows 10/11 workstations. A single PowerShell script with no dependencies. It runs 49 checks and writes a Markdown and a JSON report, optionally also a standalone HTML report.

It never changes your system: no registry writes, no service or firewall changes, no scans, no repairs, no installs. That is enforced on every commit by a static AST guard plus a runtime test that fingerprints system state before and after the run.

## Quick start

Download `winsec-audit-<version>.zip` from the [latest release](https://github.com/Blackwellcode/winsec-audit/releases/latest), extract it and run in that folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\winsec-audit.ps1
```

To check the download first, compare the output of this command with `SHA256SUMS.txt` from the same release:

```powershell
Get-FileHash .\winsec-audit-*.zip -Algorithm SHA256
```

Or clone the repository:

```powershell
git clone https://github.com/Blackwellcode/winsec-audit.git
cd winsec-audit
powershell -ExecutionPolicy Bypass -File .\winsec-audit.ps1
```

Run it from an **elevated** PowerShell for the full audit. Without elevation, admin-only checks are reported as `Skipped`, and some others fall back to weaker evidence (Secure Boot from the registry, BitLocker from a shell property).

| Option | Effect |
| :--- | :--- |
| `-Deep` | adds `DISM /ScanHealth` and `sfc /verifyonly` (elevated, a few minutes; both only verify) |
| `-SkipWinget` | no `winget upgrade` listing, the only network request the script makes |
| `-Redact` | removes names of users, computer, domain and file servers, profile paths and SIDs; lists of accounts, hosts entries, exclusions and network adapters shrink to a number |
| `-FailOn High` | exit code 3 if a check of that severity or higher failed (for scheduled runs/CI) |
| `-OutputPath <dir>` | report location (default `.\reports\<host>-<timestamp>\`) |
| `-Html <path>` | also write a standalone HTML report: a value ending in `.html`/`.htm` is the file path, otherwise it is a folder and `report.html` is written into it |
| `-Compare <report.json>` | compare with an earlier JSON report (see below); exit code 1 if the file is missing, broken or not a winsec-audit report |
| `-Quiet` | no console output |

Windows marks a downloaded ZIP as coming from the internet; run the script with `-ExecutionPolicy Bypass` as shown above, or `Unblock-File .\winsec-audit.ps1` once.

## What it checks

| Area | Checks |
| :--- | :--- |
| Patching | age of the latest installed Windows update, pending reboot |
| Microsoft Defender | real-time/tamper protection, signature age, scan age, cloud/PUA/network protection, ASR rules, exclusions, active threats, Smart App Control, email and removable drive scanning, extended cloud check |
| Firewall | profiles and default inbound action, script interpreters reachable inbound on Public networks, network categories |
| Network | SMBv1 (server; client feature when elevated), SMB signing and guest logons, RDP/NLA, WinRM/RemoteRegistry/sshd/Telnet/Remote Assistance, LLMNR/NetBIOS, listening ports, hosts file, Point and Print driver installation (PrintNightmare), legacy Telnet/TFTP clients |
| Accounts | UAC, built-in Administrator/Guest, local administrators, auto-logon password, enabled local accounts |
| Platform | Secure Boot, TPM 2.0, BitLocker, HVCI/Credential Guard, LSA protection/WDigest, vulnerable driver blocklist |
| Logging | script block logging and 4688 command lines, execution policy, PowerShell 2.0, event log sizes, process creation auditing (event 4688 recorded) |
| Persistence | unsigned autostarts, orphaned/unsigned scheduled tasks, unsigned services and unquoted service paths, Winlogon/AppInit/IFEO hijacks, WMI subscriptions, local root CAs with private keys |
| Software | outdated packages via `winget upgrade` |
| Integrity | unsigned kernel drivers in `System32\drivers`; with `-Deep`: DISM and SFC |

Each check reports `Pass`, `Warn`, `Fail`, `Info`, `Skipped` or `Error`, with evidence and a suggested fix. The **score** is the weighted share of passed checks (Warn counts half; Info/Skipped/Error are not scored). It is a heuristic, not a certification.

## Comparing two reports

```powershell
powershell -ExecutionPolicy Bypass -File .\winsec-audit.ps1 -Html .\report.html -Compare .\previous-report.json
```

`-Compare` takes an earlier `report.json` from this tool. The new Markdown, JSON and HTML reports then contain a comparison section:

- **New findings**: was `Pass`/`Info` before, is `Warn`/`Fail` now.
- **Fixed findings**: was `Warn`/`Fail` before, is `Pass`/`Info` now.
- **Status changed**: the status differs, but the check was a finding in both runs or a non-finding in both (for example `Fail` to `Warn`).
- **Unchanged**: the count of comparable checks with the same status.
- **Not comparable**: the check was `Skipped` (for example because the run was not elevated), `Error`, or missing in one of the two runs. Such checks are never counted as new or fixed; each one is listed with the reason.

The section also notes, as hints, if the earlier report used a different tool version, a different elevation state, or a different computer. In JSON the section is the `compare` property (`Notes`, `Summary`, `New`, `Fixed`, `Changed`, `UnchangedCount`, `NotComparable`); without `-Compare` the JSON and Markdown output are unchanged.

The compare file is validated before any check runs and is only ever read as data. A missing, unreadable, broken or foreign file (not a plausible report from this tool) ends the run with exit code 1 and no report. Values taken from it are escaped in Markdown (pipes, line breaks, HTML tags and links) and in HTML, and check IDs, severities and the tool version must have the expected form. With `-Redact` the earlier evidence is left out and replaced by a placeholder, unless the earlier report was itself written with `-Redact`.

## HTML report

`-Html <path>` writes one self-contained HTML file: no JavaScript, no external resources, light/dark colours follow the system setting (`prefers-color-scheme`), and on narrow windows the tables scroll sideways instead of squeezing the text. An impossible target (invalid path, missing drive, read-only file) ends the run with exit code 1 before any check runs; if writing fails only at the end (missing permissions, a locked file), the Markdown and JSON reports stay and the exit code is 1 (3 if `-FailOn` matched). All checks are listed sorted by severity (Critical first), and every value is HTML-escaped, including values that come from a `-Compare` file.

## How it works

```mermaid
flowchart LR
    subgraph Script["winsec-audit.ps1"]
        C["49 × Invoke-Check<br/>-RequiresAdmin, -DeepOnly"] --> F["Findings<br/>Pass · Warn · Fail · Info · Skipped · Error"]
        F --> W["Write-Report"]
    end
    N["Native allowlist<br/>tpmtool · winget · dism · sfc"] -->|fixed arguments| C
    W --> MD["report.md"]
    W --> JS["report.json"]
    W --> HT["report.html (-Html)"]
    subgraph CI["GitHub Actions: Windows PowerShell 5.1 and PowerShell 7"]
        G1["PSScriptAnalyzer"]
        G2["AST read-only guard"]
        G3["Guard self-test"]
        G4["State fingerprint smoke test"]
    end
    CI -.->|every commit| Script
```

Each check runs on its own: an exception becomes an `Error` finding for that check, and the run continues.

## Why you can trust "read-only"

1. **Static guard** (`tests/Test-ReadOnly.ps1`) parses the script's AST and fails if it finds:
   - a command outside a read-only allowlist (`Get-`, `Test-`, `Select-` …);
   - file writes outside the report writer;
   - `&` invocations outside the native-command wrapper;
   - direct `*.exe` calls;
   - .NET/COM methods that write, delete, start or kill;
   - non-allowlisted COM objects;
   - repair/install arguments such as `/scannow` or `/RestoreHealth`.
2. **Native allowlist**: the only external programs are `tpmtool getdeviceinformation`, `winget upgrade --include-unknown --disable-interactivity` (lists, never installs), `dism /Online /Cleanup-Image /ScanHealth` and `sfc /verifyonly`. All four are hard-coded in one table with fixed arguments.
3. **Guard self-test** (`tests/Test-GuardSelf.ps1`) feeds 30 forbidden samples (`Set-ItemProperty`, `Remove-Item`, `Set-MpPreference`, `Invoke-CimMethod`, `sfc /scannow`, …) to the guard and requires each to be rejected, plus 2 clean samples that must pass.
4. **Runtime proof** (`tests/Test-Smoke.ps1`) snapshots firewall rules, services, scheduled tasks, Defender preferences and key registry values, runs the audit, and compares. Windows changes some of this on its own: BITS toggles its start type, and maintenance jobs update tasks. So every changed object is attributed through the event log (System 7040, TaskScheduler 140–142). A change that an event assigns to another actor, such as SYSTEM or the machine account, is reported as background activity. Any change without such attribution fails the test.

Side effects that remain: Windows itself writes to its own logs (`CBS.log`, `dism.log`) during `-Deep`, and `winget` refreshes its package cache.

## Privacy

Reports contain host name, user name, account names, installed software and listening ports. They are written only to disk. The only network request the script makes is the `winget` source query, and `-SkipWinget` turns that off. Autostarts, services and tasks on network paths are reported but not opened. `reports/` is git-ignored.

Use `-Redact` before sharing a report, and read it once yourself: names of software, services, scheduled tasks, firewall rules and certificates stay in it. Evidence from an unredacted `-Compare` file is not copied into a redacted report.

## Development

```powershell
.\tests\Test-ReadOnly.ps1     # static read-only guard
.\tests\Test-GuardSelf.ps1    # guard negative tests
.\tests\Test-Smoke.ps1        # run + state fingerprint + report schema
.\tests\Test-DefenderUnavailable.ps1  # missing Defender data must end as Error, never Pass
.\tests\Test-Evaluation.ps1    # fixed inputs: open updates, damaged store, policies, -Redact
.\tests\Test-Compare.ps1       # -Compare classification, not-comparable cases, invalid compare files
.\tests\Test-Html.ps1          # -Html file/folder output, escaping, severity order, no script/external resources
```

CI (`.github/workflows/ci.yml`) runs PSScriptAnalyzer and all seven tests on `windows-latest` under Windows PowerShell 5.1 and PowerShell 7.

Adding a check: call `Invoke-Check` with an `Id`, `Category`, `Title`, `Severity`, `Weight` and a body that returns `New-Finding Pass|Warn|Fail|Info "<evidence>" "<fix>"`. Use `-RequiresAdmin`/`-DeepOnly` where needed. The guard tells you if the body is not read-only.

## License

MIT
