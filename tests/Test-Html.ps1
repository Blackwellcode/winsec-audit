<#
.SYNOPSIS
    The HTML report is standalone, has no JavaScript or external resources, escapes every
    value (including values from the compare file) and lists findings sorted by severity.

.DESCRIPTION
    Part 1 checks ConvertTo-HtmlText with fixed inputs. Part 2 runs the full audit with
    -Html <file> and -Compare <crafted report> (the crafted previous report carries script
    markup in its computer name and in a check title that only exists there). Part 3 runs
    the audit with -Html <folder> and expects report.html inside it. Temporary files are
    deleted afterwards.
#>
[CmdletBinding()]
param(
    # Folder for temporary files (default: the user's temp folder)
    [string]$WorkDir = [IO.Path]::GetTempPath()
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$audit = Join-Path $PSScriptRoot '..\winsec-audit.ps1'
$hostExe = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
$tmp = Join-Path $WorkDir ("winsec-html-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null

$problems = New-Object System.Collections.Generic.List[string]
$script:count = 0
function Assert-That([string]$Name, [bool]$Ok, [string]$Detail) {
    $script:count++
    Write-Host ('[{0}] {1}{2}' -f $(if ($Ok) { 'ok  ' } else { 'FAIL' }), $Name, $(if ($Ok) { '' } else { " -> $Detail" }))
    if (-not $Ok) { $problems.Add("$Name -> $Detail") }
}

function Invoke-AuditSub([string[]]$ExtraArgs) {
    $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $audit) + $ExtraArgs
    $text = & $hostExe @argsList 2>&1 | Out-String
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text }
}

try {
    # --- part 1: the escaping helper with fixed inputs ---
    $tokens = $null; $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $audit).Path, [ref]$tokens, [ref]$parseErrors)
    if (@($parseErrors).Count) { throw "winsec-audit.ps1 has parse errors: $($parseErrors[0].Message)" }
    foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        if ($f.Name -eq 'ConvertTo-HtmlText') { . ([scriptblock]::Create($f.Extent.Text)) }
    }
    $escaped = ConvertTo-HtmlText "<a & 'b'>`"x`"`nline2"
    Assert-That 'markup, ampersand and quotes are escaped' ($escaped -ceq '&lt;a &amp; &#39;b&#39;&gt;&quot;x&quot;<br>line2') $escaped
    Assert-That 'empty text stays empty' ((ConvertTo-HtmlText '') -eq '') 'not empty'
    Assert-That 'existing entities are escaped again' ((ConvertTo-HtmlText '&lt;') -eq '&amp;lt;') (ConvertTo-HtmlText '&lt;')

    # --- part 2: -Html <file> together with a crafted compare report ---
    $fixture = [pscustomobject]@{
        meta    = [pscustomobject]@{
            Tool = 'winsec-audit 1.0.0'; Timestamp = '2000-01-01T00:00:00'
            Computer = '<script>alert(9)</script>'; User = 'fixture-user'; Elevated = $false
            OS = 'fixture'; PowerShell = 'fixture'; Deep = $false; Score = 0
        }
        summary = [pscustomobject]@{ Pass = 0; Warn = 0; Fail = 0; Info = 0; Skipped = 0; Error = 0 }
        results = @(
            [pscustomobject]@{ Id = 'ZZ-99'; Category = 'Fixture'; Title = '<script>alert(1)</script>'; Severity = 'Critical'; Weight = 1; Status = 'Pass'; Evidence = '<svg onload=alert(3)>'; Fix = 'fix & <b>now</b>' },
            [pscustomobject]@{ Id = 'ZZ-98'; Category = 'Fixture'; Title = 'A & B <C>'; Severity = 'Low'; Weight = 1; Status = 'Pass'; Evidence = 'evidence'; Fix = 'fix' }
        )
    }
    $fixtureFile = Join-Path $tmp 'previous-report.json'
    $fixture | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $fixtureFile -Encoding UTF8

    $outDir = Join-Path $tmp 'out-html'
    $htmlFile = Join-Path $tmp 'nested\report.html'
    $run = Invoke-AuditSub @('-OutputPath', $outDir, '-SkipWinget', '-Quiet', '-Html', $htmlFile, '-Compare', $fixtureFile)
    Assert-That 'html run exits 0' ($run.Code -eq 0) "exit $($run.Code): $($run.Text)"
    Assert-That 'html file is written to the given path' (Test-Path -LiteralPath $htmlFile -PathType Leaf) $htmlFile
    if (-not (Test-Path -LiteralPath $htmlFile -PathType Leaf)) { throw 'HTML file missing; remaining assertions cannot run.' }
    $html = Get-Content -LiteralPath $htmlFile -Raw

    $reportDir = @(Get-ChildItem -LiteralPath $outDir -Directory) | Select-Object -First 1
    if (-not $reportDir) { throw 'No report folder written by the HTML run.' }
    $json = Get-Content -LiteralPath (Join-Path $reportDir.FullName 'report.json') -Raw | ConvertFrom-Json
    $results = @($json.results)
    Assert-That 'markdown and json are still written' (
        (Test-Path -LiteralPath (Join-Path $reportDir.FullName 'report.md')) -and (Test-Path -LiteralPath (Join-Path $reportDir.FullName 'report.json'))
    ) $reportDir.FullName

    Assert-That 'html has a doctype and a viewport' ($html -like '*<!DOCTYPE html>*' -and $html -like '*name="viewport"*') 'doctype/viewport missing'
    Assert-That 'html switches colours with the system setting' ($html -like '*prefers-color-scheme: dark*') 'media query missing'
    Assert-That 'html has no script element' ($html -notmatch '(?i)<\s*script') 'script element found'
    Assert-That 'html loads no external resource' ($html -notmatch '(?i)<\s*(link|img|iframe|source|video|audio)\b' -and $html -notmatch '(?i)\s(src|href)\s*=') 'external resource reference found'
    Assert-That 'compare-note computer markup is escaped' ($html.Contains('&lt;script&gt;alert(9)') -and $html -notlike '*<script>alert(9)*') 'compare computer name not escaped'
    Assert-That 'compare-only check title is escaped' ($html.Contains('&lt;script&gt;alert(1)') -and $html -notlike '*<script>alert(1)*') 'compare title not escaped'
    Assert-That 'compare values are shown at all' ($html.Contains('ZZ-99') -and $html.Contains('Not comparable') -and $html.Contains('Comparison with previous report')) 'compare section missing in html'

    $missingIds = @($results | Where-Object { -not $html.Contains([string]$_.Id) } | ForEach-Object { [string]$_.Id })
    Assert-That 'every check id appears in the html' ($missingIds.Count -eq 0) "missing: $($missingIds -join ',')"

    # findings after the "All checks" heading must be sorted by severity, Critical first
    $rank = @{ Info = 0; Low = 1; Medium = 2; High = 3; Critical = 4 }
    $cut = $html.IndexOf('All checks')
    $tail = if ($cut -ge 0) { $html.Substring($cut) } else { '' }
    $rows = @([regex]::Matches($tail, '<tr><td>([^<]+)</td><td>([^<]+)</td><td>') | ForEach-Object {
            [pscustomobject]@{ Id = $_.Groups[1].Value; Severity = $_.Groups[2].Value }
        })
    Assert-That 'html lists every check once in the sorted table' ($rows.Count -eq $results.Count) "rows=$($rows.Count) results=$($results.Count)"
    $severityById = @{}; foreach ($r in $results) { $severityById[[string]$r.Id] = [string]$r.Severity }
    $orderOk = $true
    for ($i = 0; $i -lt $rows.Count; $i++) {
        if ($severityById[$rows[$i].Id] -ne $rows[$i].Severity) { $orderOk = $false }
        if ($i -gt 0 -and $rank[$rows[$i].Severity] -gt $rank[$rows[$i - 1].Severity]) { $orderOk = $false }
    }
    Assert-That 'findings are sorted by severity (Critical first)' $orderOk (($rows | ForEach-Object { "$($_.Id):$($_.Severity)" }) -join ' ')

    # --- part 3: -Html <folder> writes report.html into the folder ---
    $htmlDir = Join-Path $tmp 'html-folder'
    $outDir2 = Join-Path $tmp 'out-html-folder'
    $run2 = Invoke-AuditSub @('-OutputPath', $outDir2, '-SkipWinget', '-Quiet', '-Html', $htmlDir)
    Assert-That 'html folder run exits 0' ($run2.Code -eq 0) "exit $($run2.Code): $($run2.Text)"
    $folderHtml = Join-Path $htmlDir 'report.html'
    Assert-That 'html folder run writes report.html' (Test-Path -LiteralPath $folderHtml -PathType Leaf) $folderHtml
    if (Test-Path -LiteralPath $folderHtml -PathType Leaf) {
        $folderContent = Get-Content -LiteralPath $folderHtml -Raw
        Assert-That 'folder report.html is a standalone document' ($folderContent -like '*<!DOCTYPE html>*' -and $folderContent -notmatch '(?i)<\s*script') 'not a standalone document'
        Assert-That 'folder run has no compare section' ($folderContent -notlike '*Comparison with previous report*') 'compare section present without -Compare'
    }

    # --- part 4: a target that cannot be written ends the run before any check ---
    $outBad = Join-Path $tmp 'out-html-bad'
    $blocker = Join-Path $tmp 'blocker'
    Set-Content -LiteralPath $blocker -Value 'a file, not a folder' -Encoding UTF8
    $run3 = Invoke-AuditSub @('-OutputPath', $outBad, '-SkipWinget', '-Quiet', '-Html', (Join-Path $blocker 'report.html'))
    Assert-That 'unusable html target exits 1' ($run3.Code -eq 1) "exit $($run3.Code): $($run3.Text)"
    Assert-That 'unusable html target is named clearly' ($run3.Text -like '*HTML target*') $run3.Text
    Assert-That 'unusable html target leaves no report' (-not (Test-Path -LiteralPath $outBad)) $outBad

    $run5 = Invoke-AuditSub @('-OutputPath', $outBad, '-SkipWinget', '-Quiet', '-Html', 'a|b.html')
    Assert-That 'invalid html path exits 1 with a clear message' (($run5.Code -eq 1) -and ($run5.Text -match 'ERROR: HTML target')) "exit $($run5.Code): $($run5.Text)"

    # --- part 5: the file cannot be written at the end: other reports stay, exit code 1 ---
    $locked = Join-Path $tmp 'locked.html'
    Set-Content -LiteralPath $locked -Value 'in use' -Encoding UTF8
    $handle = [System.IO.File]::Open($locked, 'Open', 'Read', 'None')
    $outLocked = Join-Path $tmp 'out-html-locked'
    try { $run4 = Invoke-AuditSub @('-OutputPath', $outLocked, '-SkipWinget', '-Quiet', '-Html', $locked) }
    finally { $handle.Dispose() }
    Assert-That 'locked html target exits 1' ($run4.Code -eq 1) "exit $($run4.Code): $($run4.Text)"
    Assert-That 'locked html target is reported' ($run4.Text -like '*HTML report not written*') $run4.Text
    Assert-That 'locked html target keeps report.json' (@(Get-ChildItem -LiteralPath $outLocked -Recurse -Filter 'report.json' -ErrorAction SilentlyContinue).Count -eq 1) $outLocked
}
finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
}

if ($problems.Count) {
    Write-Host 'HTML TEST FAILED:' -ForegroundColor Red
    $problems | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    exit 1
}
Write-Host "HTML test passed: $script:count assertion(s)." -ForegroundColor Green
exit 0
