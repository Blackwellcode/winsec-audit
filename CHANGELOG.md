# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.0] - 2026-12-24

### Added
- `-Compare <report.json>`: compares the run with an earlier JSON report and adds a section (Markdown, JSON `compare` property, and HTML) with new findings, fixed findings, changed status, the count of unchanged checks, and the checks that are not comparable. A check that is Skipped (for example not elevated), Error, or missing in either run is never counted as new or fixed; it is listed as not comparable with the reason. Different tool versions, elevation states and computers are noted as hints. The compare file is validated before the checks run; a missing, broken or foreign file ends the run with exit code 1 and no report. It is only read as data; its values are escaped in Markdown/HTML, and with `-Redact` the evidence of an unredacted earlier report is left out.
- `-Html <path>`: also writes a standalone HTML report. A value ending in `.html`/`.htm` is the file path; otherwise it is a folder and `report.html` is written into it. The file has no JavaScript and no external resources, follows light/dark via `prefers-color-scheme`, scrolls wide tables sideways on narrow windows, lists findings sorted by severity, and HTML-escapes every value.

### Changed
- Tool version `1.1.0`. The JSON schema stays backward compatible; without `-Compare`/`-Html` the output is unchanged apart from the version in `meta.Tool`.

### Tests
- New `Test-Compare.ps1`: synthetic classification cases (including Skipped/Error/missing on either side), compare-file validation (broken, foreign, empty, duplicate IDs, invalid status, missing), and a full run with a crafted earlier report checked against an independently computed classification.
- New `Test-Html.ps1`: escaping helper, file and folder HTML output, no script/external resources, compare values escaped, severity order.

## [1.0.0] - 2026-12-24

First tagged release.

### Added
- Five read-only checks carried over from the original manual audit (now 49):
  - DEF-09 email and removable drive scanning, extended cloud check (`CloudExtendedTimeout` 50 s);
  - NET-08 Point and Print driver installation restricted to administrators (PrintNightmare);
  - NET-09 legacy Telnet/TFTP clients (elevated; `EnablePending` counts as on);
  - LOG-04 maximum size of the Security, PowerShell and Defender event logs (a log that cannot be read or does not exist is reported as Info, not scored);
  - LOG-05 process creation auditing, proven by a recorded event 4688 (elevated; Retain log mode warns; a switch-off within the last 24 h is not detectable and the finding says so).

### Security
- `dism`, `sfc` and `tpmtool` are started from `%SystemRoot%\System32` (Sysnative under 32-bit PowerShell) instead of being resolved through `PATH`.
- `winget.exe` is taken from the installed App Installer package and must carry a valid Microsoft signature; the per-user execution alias on `PATH` is no longer used.

### Fixed
- SW-01 (*winget*) reports packages whose name or version fills its column. Such a row ended the list, so open upgrades could show as **Pass**. A failed source or an unreadable table is **Warn**.
- INT-02 (*DISM*) passes only on the known "healthy" text. A damaged component store passed on German Windows, and "cannot be repaired" passed in both languages.
- OS-01 uses installed Windows packages only. The previous date also moved with Defender signatures and Store apps.
- FW-01 and FW-02 read the effective firewall settings (group policy and MDM included); FW-02 also finds versioned interpreters such as `python3.12.exe`.
- NET-03 follows the Remote Desktop policy values, which override the local setting.
- LOG-03 treats PowerShell 2.0 with a pending activation as on, and a failed query ends as **Error**.
- `-Redact` also removes domain and file server names, other profile folders and SIDs, and replaces lists of accounts, hosts entries, exclusions and network adapters with their number.
- Files on network paths are reported and no longer opened.
- `powershell -File .\winsec-audit.ps1` (the README quick start) and `powershell -File .\tests\Test-ReadOnly.ps1` failed under Windows PowerShell 5.1 with a `Join-Path` error: with `[CmdletBinding()]`, `$PSScriptRoot` is empty while param defaults are evaluated. Both defaults are now resolved in the script body.
- DEF-07 (*No active threats*) reports **Error** when the Defender threat query fails instead of reporting **Pass**.
- Unreadable Defender data no longer yields a false **Pass**: `Get-MpPreference` is queried separately from `Get-MpComputerStatus`, DEF-04/05/06/09 require readable preferences, and DEF-02/03/04/09 end as **Error** when a value is not reported (a `$null` cast to 0/False used to pass).

### Tests
- New `Test-Evaluation.ps1`: runs single check bodies with fixed inputs and covers the fixes above.
- Read-only guard: `Write-*` is limited to Host/Output/Verbose/Warning/Error/Information (`Write-EventLog` and `Write-Progress` fail); `New-Object` and `::new()` of file and stream types are rejected; the method deny list adds `Create`, `Copy`, `Move`, `Replace`, `OpenWrite`, `CreateDirectory`, `Stop`, `Terminate`, `ChangeStartMode` and `Remove`.
- Guard self-test: one negative sample per new rule (32 samples), runs the guard under the same PowerShell edition, `-WorkDir` for the sample files.
- Smoke test: every `Invoke-Check` declared in the script must appear exactly once in `report.json`; parse errors of the script fail the test.
- New `Test-DefenderUnavailable.ps1`: shadows `Get-MpPreference` (throws) and `Get-MpComputerStatus` (ages `$null`) and requires **Error** for DEF-02/03/04/05/09 (DEF-06 when elevated).

### CI
- GitHub Actions pinned to commit SHAs; PSScriptAnalyzer pinned with `-RequiredVersion`.

### Changed
- License holder: Blackwell Code.
- NET-01 *SMBv1 disabled* also reads the `SMB1Protocol` optional feature (SMBv1 client) when elevated. SMBv1 is scored only in NET-01.

## [0.1.0] - 2026-11-10

### Added
- Initial release: 44 read-only checks (patching, Microsoft Defender, firewall, network exposure, accounts, boot integrity, logging, persistence, software updates, system integrity), `report.md` and `report.json`, `-Deep`, `-SkipWinget`, `-Redact`, `-FailOn`.
- Static read-only guard, guard self-test and runtime smoke test (state fingerprint before/after) in CI under Windows PowerShell 5.1 and PowerShell 7.
