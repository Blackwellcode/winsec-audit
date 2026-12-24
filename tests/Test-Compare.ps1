<#
.SYNOPSIS
    -Compare must classify every check as new, fixed, changed, unchanged or not comparable.

.DESCRIPTION
    Part 1 feeds synthetic previous/current results to Get-Comparison and synthetic files to
    Read-CompareReport. Part 2 runs the full audit once with a crafted earlier report and
    checks the comparison in report.json and report.md against an independently computed
    classification. Checks that are Skipped, Error or missing in either run must never count
    as new or fixed. Temporary files are deleted afterwards.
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
$tmp = Join-Path $WorkDir ("winsec-compare-" + [guid]::NewGuid().ToString('N'))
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
    # --- extract the functions under test from the audit script ---
    $Redact = $false
    $tokens = $null; $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $audit).Path, [ref]$tokens, [ref]$parseErrors)
    if (@($parseErrors).Count) { throw "winsec-audit.ps1 has parse errors: $($parseErrors[0].Message)" }
    $wanted = 'Get-PropValue', 'Protect-ReportText', 'Read-CompareReport', 'Get-Comparison', 'ConvertTo-MdCell'
    foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        if ($f.Name -in $wanted) { . ([scriptblock]::Create($f.Extent.Text)) }
    }

    function New-Result([string]$Id, [string]$Status, [string]$Evidence = 'evidence', [string]$Title = 'check') {
        [pscustomobject]@{ Id = $Id; Category = 'Fixture'; Title = $Title; Severity = 'Medium'; Weight = 1; Status = $Status; Evidence = $Evidence; Fix = 'fix' }
    }

    # --- part 1: classification with synthetic results ---
    $previous = [pscustomobject]@{
        meta    = [pscustomobject]@{ Tool = 'winsec-audit 1.0.0'; Elevated = $false; Computer = 'OTHER-PC-FIXTURE' }
        results = @(
            (New-Result 'NEW-01' 'Pass'),
            (New-Result 'FIX-01' 'Fail' "was broken on $env:COMPUTERNAME <b>here</b>"),
            (New-Result 'FIX-02' 'Warn'),
            (New-Result 'CHG-01' 'Fail'),
            (New-Result 'CHG-02' 'Pass'),
            (New-Result 'UNC-01' 'Warn'),
            (New-Result 'UNC-02' 'Info'),
            (New-Result 'NCP-01' 'Skipped'),
            (New-Result 'NCP-02' 'Pass'),
            (New-Result 'NCP-03' 'Error'),
            (New-Result 'NCP-04' 'Pass'),
            (New-Result 'NCP-05' 'Warn')
        )
    }
    # NCP-04 is missing in the current run below; NCP-06 is missing in the previous one.
    $current = @(
        (New-Result 'NEW-01' 'Fail'),
        (New-Result 'FIX-01' 'Pass' 'now ok'),
        (New-Result 'FIX-02' 'Info'),
        (New-Result 'CHG-01' 'Warn'),
        (New-Result 'CHG-02' 'Info'),
        (New-Result 'UNC-01' 'Warn'),
        (New-Result 'UNC-02' 'Info'),
        (New-Result 'NCP-01' 'Pass'),
        (New-Result 'NCP-02' 'Error'),
        (New-Result 'NCP-03' 'Fail'),
        (New-Result 'NCP-05' 'Skipped'),
        (New-Result 'NCP-06' 'Pass')
    )
    $cmp = Get-Comparison -Previous $previous -CurrentResults $current `
        -CurrentTool 'winsec-audit 1.1.0' -CurrentComputer 'CURRENT-PC-FIXTURE' -CurrentElevated $true -RedactText $false
    $idsOf = { param($List) (@($List) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_.Id }) -join ',' }
    Assert-That 'new findings' ((& $idsOf $cmp.New) -eq 'NEW-01') (& $idsOf $cmp.New)
    Assert-That 'fixed findings' ((& $idsOf $cmp.Fixed) -eq 'FIX-01,FIX-02') (& $idsOf $cmp.Fixed)
    Assert-That 'changed status' ((& $idsOf $cmp.Changed) -eq 'CHG-01,CHG-02') (& $idsOf $cmp.Changed)
    Assert-That 'unchanged count' ($cmp.UnchangedCount -eq 2) "unchanged=$($cmp.UnchangedCount)"
    Assert-That 'not comparable set' ((& $idsOf $cmp.NotComparable) -eq 'NCP-01,NCP-02,NCP-03,NCP-04,NCP-05,NCP-06') (& $idsOf $cmp.NotComparable)
    Assert-That 'not comparable is never fixed or new' (
        @($cmp.Fixed.Id) -notcontains 'NCP-01' -and @($cmp.New.Id) -notcontains 'NCP-02' -and @($cmp.New.Id) -notcontains 'NCP-03'
    ) 'a not-comparable check was counted as new or fixed'
    $reasons = @{}; foreach ($r in @($cmp.NotComparable)) { $reasons[$r.Id] = $r.Reason }
    Assert-That 'reason: skipped previously' ($reasons['NCP-01'] -like '*previous status Skipped*') $reasons['NCP-01']
    Assert-That 'reason: error currently' ($reasons['NCP-02'] -like '*current status Error*') $reasons['NCP-02']
    Assert-That 'reason: missing currently' ($reasons['NCP-04'] -like '*missing in current report*') $reasons['NCP-04']
    Assert-That 'reason: missing previously' ($reasons['NCP-06'] -like '*missing in previous report*') $reasons['NCP-06']
    $notesText = (@($cmp.Notes) -join "`n")
    Assert-That 'note: tool version differs' ($notesText -like '*Tool version differs*winsec-audit 1.0.0*winsec-audit 1.1.0*') $notesText
    Assert-That 'note: elevation differs' ($notesText -like '*Elevation differs*') $notesText
    Assert-That 'note: other computer' ($notesText -like '*different computer*OTHER-PC-FIXTURE*CURRENT-PC-FIXTURE*') $notesText
    Assert-That 'summary counts' ($cmp.Summary.New -eq 1 -and $cmp.Summary.Fixed -eq 2 -and $cmp.Summary.Changed -eq 2 -and $cmp.Summary.Unchanged -eq 2 -and $cmp.Summary.NotComparable -eq 6) ($cmp.Summary | ConvertTo-Json -Compress)

    # redacted: previous evidence and computer names must not leak through the comparison
    $Redact = $true
    $cmpRedacted = Get-Comparison -Previous $previous -CurrentResults $current `
        -CurrentTool 'winsec-audit 1.1.0' -CurrentComputer 'CURRENT-PC-FIXTURE' -CurrentElevated $true -RedactText $true
    $Redact = $false
    $fixedText = (@($cmpRedacted.Fixed) | ForEach-Object { "$($_.PreviousEvidence)" }) -join "`n"
    $notesRedacted = (@($cmpRedacted.Notes) -join "`n")
    Assert-That 'redacted note names no computer' ($notesRedacted -notlike '*OTHER-PC-FIXTURE*' -and $notesRedacted -notlike '*CURRENT-PC-FIXTURE*' -and $notesRedacted -like '*different computer*') 'note still names a computer'
    Assert-That 'redacted previous evidence names no computer' ($fixedText -notlike "*$env:COMPUTERNAME*" -and $fixedText -like '*<redacted, see the previous report>*') 'previous evidence was not redacted'

    # Names this run cannot know (other accounts, an old computer name) must not survive -Redact either
    $leaky = [pscustomobject]@{
        meta    = [pscustomobject]@{ Tool = 'winsec-audit 1.0.0'; Elevated = $true; Computer = 'OLD-NAME-FIXTURE' }
        results = @((New-Result 'ACC-01' 'Warn' 'Enabled accounts: anna.fixture on OLD-NAME-FIXTURE'), (New-Result 'ZZ-01' 'Pass' 'anna.fixture' 'Title anna.fixture'))
    }
    $leakyCmp = Get-Comparison -Previous $leaky -CurrentResults @((New-Result 'ACC-01' 'Pass')) `
        -CurrentTool 'winsec-audit 1.1.0' -CurrentComputer 'CURRENT-PC-FIXTURE' -CurrentElevated $true -RedactText $true
    $leakyText = $leakyCmp | ConvertTo-Json -Depth 6
    Assert-That 'redact drops unknown names from the previous report' ($leakyText -notlike '*anna.fixture*' -and $leakyText -notlike '*OLD-NAME-FIXTURE*') $leakyText

    # A redacted earlier report says nothing about the computer: no "different computer" note
    $leaky.meta.Computer = '<HOST>'
    $unknownCmp = Get-Comparison -Previous $leaky -CurrentResults @((New-Result 'ACC-01' 'Pass')) `
        -CurrentTool 'winsec-audit 1.0.0' -CurrentComputer 'CURRENT-PC-FIXTURE' -CurrentElevated $true -RedactText $false
    $unknownNotes = @($unknownCmp.Notes) -join "`n"
    Assert-That 'redacted earlier report is not called a different computer' ($unknownNotes -notlike '*different computer*' -and $unknownNotes -like '*cannot be checked*') $unknownNotes

    # --- part 1b: Read-CompareReport accepts a valid file and rejects the rest ---
    function Assert-ReadFails([string]$Name, [string]$File, [string]$Like) {
        $msg = ''
        try { $null = Read-CompareReport $File } catch { $msg = $_.Exception.Message }
        Assert-That $Name ($msg -like $Like) $msg
    }
    $validDoc = [pscustomobject]@{
        meta    = [pscustomobject]@{ Tool = 'winsec-audit 1.0.0'; Elevated = $false; Computer = 'OTHER-PC-FIXTURE' }
        results = @((New-Result 'OS-01' 'Pass'), (New-Result 'OS-02' 'Warn'))
    }
    $validFile = Join-Path $tmp 'valid.json'
    $validDoc | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $validFile -Encoding UTF8
    $readBack = Read-CompareReport $validFile
    Assert-That 'valid compare file is accepted' ([string]$readBack.meta.Tool -eq 'winsec-audit 1.0.0') ([string]$readBack.meta.Tool)

    $brokenFile = Join-Path $tmp 'broken.json'
    Set-Content -LiteralPath $brokenFile -Value '{ not json' -Encoding UTF8
    Assert-ReadFails 'broken JSON is rejected' $brokenFile '*not valid JSON*'

    $foreignFile = Join-Path $tmp 'foreign.json'
    Set-Content -LiteralPath $foreignFile -Value '{"hello": 1}' -Encoding UTF8
    Assert-ReadFails 'foreign JSON is rejected' $foreignFile '*not a winsec-audit report*'

    $emptyFile = Join-Path $tmp 'empty.json'
    Set-Content -LiteralPath $emptyFile -Value '' -Encoding UTF8
    Assert-ReadFails 'empty file is rejected' $emptyFile '*empty*'

    $foreignTool = [pscustomobject]@{ meta = [pscustomobject]@{ Tool = 'another-tool 2.0' }; results = @((New-Result 'OS-01' 'Pass'), (New-Result 'OS-02' 'Warn')) }
    $foreignToolFile = Join-Path $tmp 'foreign-tool.json'
    $foreignTool | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $foreignToolFile -Encoding UTF8
    Assert-ReadFails 'foreign tool is rejected' $foreignToolFile '*not a winsec-audit report*'

    $dupDoc = [pscustomobject]@{ meta = [pscustomobject]@{ Tool = 'winsec-audit 1.0.0' }; results = @((New-Result 'OS-01' 'Pass'), (New-Result 'OS-01' 'Warn')) }
    $dupFile = Join-Path $tmp 'duplicate.json'
    $dupDoc | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $dupFile -Encoding UTF8
    Assert-ReadFails 'duplicate check ids are rejected' $dupFile '*more than once*'

    $badStatusDoc = [pscustomobject]@{ meta = [pscustomobject]@{ Tool = 'winsec-audit 1.0.0' }; results = @((New-Result 'OS-01' 'Pass'), (New-Result 'OS-02' 'Great')) }
    $badStatusFile = Join-Path $tmp 'bad-status.json'
    $badStatusDoc | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $badStatusFile -Encoding UTF8
    Assert-ReadFails 'invalid status is rejected' $badStatusFile '*invalid status*'

    foreach ($bad in @(
            @{ Name = 'invalid Id is rejected'; Id = 'OS-02 | x'; Severity = 'Medium'; Tool = 'winsec-audit 1.0.0'; Like = '*invalid Id*' },
            @{ Name = 'Id with a line break is rejected'; Id = "OS-02`n"; Severity = 'Medium'; Tool = 'winsec-audit 1.0.0'; Like = '*invalid Id*' },
            @{ Name = 'invalid severity is rejected'; Id = 'OS-02'; Severity = 'High | [x](http://example.invalid)'; Tool = 'winsec-audit 1.0.0'; Like = '*invalid severity*' },
            @{ Name = 'text after the tool version is rejected'; Id = 'OS-02'; Severity = 'Medium'; Tool = 'winsec-audit 1.0.0 on OLD-NAME-FIXTURE'; Like = '*unexpected tool version*' })) {
        $badResult = New-Result $bad.Id 'Pass'
        $badResult.Severity = $bad.Severity
        $badFile = Join-Path $tmp 'bad-field.json'
        [pscustomobject]@{ meta = [pscustomobject]@{ Tool = $bad.Tool }; results = @((New-Result 'OS-01' 'Pass'), $badResult) } |
            ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $badFile -Encoding UTF8
        Assert-ReadFails $bad.Name $badFile $bad.Like
    }

    # UTF-8 without BOM (PowerShell 7, other editors) keeps its characters
    $umlaut = 'Ger' + [char]0xE4 + 't'
    $utf8Doc = [pscustomobject]@{ meta = [pscustomobject]@{ Tool = 'winsec-audit 1.0.0' }; results = @((New-Result 'OS-01' 'Pass' $umlaut)) }
    $utf8File = Join-Path $tmp 'utf8-no-bom.json'
    [System.IO.File]::WriteAllText($utf8File, ($utf8Doc | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
    $utf8Back = Read-CompareReport $utf8File
    Assert-That 'UTF-8 without BOM is read correctly' ([string]@($utf8Back.results)[0].Evidence -ceq $umlaut) ([string]@($utf8Back.results)[0].Evidence)

    Assert-ReadFails 'missing file is rejected' (Join-Path $tmp 'does-not-exist.json') '*not found*'

    # --- part 2: full run with a crafted earlier report ---
    $declared = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-Check' }, $true) | ForEach-Object {
            $els = $_.CommandElements
            for ($i = 1; $i -lt $els.Count - 1; $i++) {
                if ($els[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $els[$i].ParameterName -eq 'Id') { $els[$i + 1].Extent.Text.Trim("'", '"') }
            }
        })
    $isAdminTest = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    $skipId = $declared[0]; $errorId = $declared[1]; $omitId = $declared[2]
    $fixtureResults = New-Object System.Collections.Generic.List[object]
    foreach ($id in $declared) {
        if ($id -eq $omitId) { continue }
        $status = 'Pass'
        if ($id -eq $skipId) { $status = 'Skipped' }
        elseif ($id -eq $errorId) { $status = 'Error' }
        $fixtureResults.Add([pscustomobject]@{
                Id = $id; Category = 'Fixture'; Title = "Fixture $id"; Severity = 'Medium'; Weight = 1
                Status = $status; Evidence = 'previous evidence | with pipe <img src=https://example.invalid/c.png> [x](https://example.invalid)'; Fix = 'previous fix'
            })
    }
    $fixture = [pscustomobject]@{
        meta    = [pscustomobject]@{ Tool = 'winsec-audit 1.0.0'; Timestamp = '2000-01-01T00:00:00'; Computer = 'OTHER-PC-FIXTURE<img src=https://example.invalid/h.png>'; User = 'fixture-user'; Elevated = (-not $isAdminTest); OS = 'fixture'; PowerShell = 'fixture'; Deep = $false; Score = 0 }
        summary = [pscustomobject]@{ Pass = 0; Warn = 0; Fail = 0; Info = 0; Skipped = 0; Error = 0 }
        results = $fixtureResults.ToArray()
    }
    $fixtureFile = Join-Path $tmp 'previous-report.json'
    $fixture | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $fixtureFile -Encoding UTF8

    $outDir = Join-Path $tmp 'out-compare'
    $run = Invoke-AuditSub @('-OutputPath', $outDir, '-SkipWinget', '-Quiet', '-Compare', $fixtureFile)
    Assert-That 'compare run exits 0' ($run.Code -eq 0) "exit $($run.Code): $($run.Text)"
    $reportDir = @(Get-ChildItem -LiteralPath $outDir -Directory) | Select-Object -First 1
    if (-not $reportDir) { throw 'No report folder written by the compare run.' }
    $json = Get-Content -LiteralPath (Join-Path $reportDir.FullName 'report.json') -Raw | ConvertFrom-Json
    $md = Get-Content -LiteralPath (Join-Path $reportDir.FullName 'report.md') -Raw
    Assert-That 'tool version is 1.1.0' ([string]$json.meta.Tool -eq 'winsec-audit 1.1.0') ([string]$json.meta.Tool)
    Assert-That 'json has a compare section' ($null -ne $json.PSObject.Properties['compare']) 'compare property missing'
    Assert-That 'markdown has a comparison section' ($md -like '*## Comparison with previous report*') 'heading missing'
    Assert-That 'markdown names the not-comparable checks' ($md -like '*Not comparable*') 'heading missing'

    Assert-That 'markdown shows the earlier computer name' ($md -like '*OTHER-PC-FIXTURE&lt;img*') 'escaped name missing'
    Assert-That 'markdown carries no HTML or link from the earlier report' (($md -notlike '*<img*') -and ($md -notlike '*`[x`](https*')) 'raw markup found'

    # independently compute the expected classification from fixture + current results
    $prevById = @{}; foreach ($r in @($fixture.results)) { $prevById[[string]$r.Id] = $r }
    $currById = @{}; foreach ($r in @($json.results)) { $currById[[string]$r.Id] = $r }
    $evaluable = 'Pass', 'Warn', 'Fail', 'Info'
    $expNew = @(); $expFixed = @(); $expChanged = @(); $expNotComparable = @(); $expUnchanged = 0
    $union = @(@($prevById.Keys) + @($currById.Keys) | Sort-Object -Unique)
    foreach ($id in $union) {
        $p = $(if ($prevById.ContainsKey($id)) { $prevById[$id] } else { $null })
        $c = $(if ($currById.ContainsKey($id)) { $currById[$id] } else { $null })
        if ($null -eq $p -or $null -eq $c -or [string]$p.Status -notin $evaluable -or [string]$c.Status -notin $evaluable) { $expNotComparable += $id; continue }
        if ($p.Status -eq $c.Status) { $expUnchanged++; continue }
        if ($p.Status -in 'Warn', 'Fail' -and $c.Status -in 'Pass', 'Info') { $expFixed += $id }
        elseif ($p.Status -in 'Pass', 'Info' -and $c.Status -in 'Warn', 'Fail') { $expNew += $id }
        else { $expChanged += $id }
    }
    $sortedJoin = { param($List) (@($List) | Sort-Object) -join ',' }
    Assert-That 'json new findings match' ((& $idsOf $json.compare.new) -eq (& $sortedJoin $expNew)) "json=$(& $idsOf $json.compare.new) expected=$($expNew -join ',')"
    Assert-That 'json fixed findings match' ((& $idsOf $json.compare.fixed) -eq (& $sortedJoin $expFixed)) "json=$(& $idsOf $json.compare.fixed) expected=$($expFixed -join ',')"
    Assert-That 'json changed findings match' ((& $idsOf $json.compare.changed) -eq (& $sortedJoin $expChanged)) "json=$(& $idsOf $json.compare.changed) expected=$($expChanged -join ',')"
    Assert-That 'json not-comparable set matches' ((& $idsOf $json.compare.notComparable) -eq (& $sortedJoin $expNotComparable)) "json=$(& $idsOf $json.compare.notComparable) expected=$($expNotComparable -join ',')"
    Assert-That 'json unchanged count matches' ($json.compare.unchangedCount -eq $expUnchanged) "json=$($json.compare.unchangedCount) expected=$expUnchanged"
    Assert-That 'categories cover every check exactly once' (
        $json.compare.summary.new + $json.compare.summary.fixed + $json.compare.summary.changed + $json.compare.summary.unchanged + $json.compare.summary.notComparable -eq $union.Count
    ) "union=$($union.Count)"
    Assert-That 'crafted not-comparable checks are listed' (
        @($json.compare.notComparable.Id) -contains $skipId -and @($json.compare.notComparable.Id) -contains $errorId -and @($json.compare.notComparable.Id) -contains $omitId
    ) "skip=$skipId error=$errorId omit=$omitId"
    $expectedLine = "New findings: $($json.compare.summary.new). Fixed findings: $($json.compare.summary.fixed). Status changed: $($json.compare.summary.changed). Unchanged: $($json.compare.unchangedCount). Not comparable: $($json.compare.summary.notComparable)."
    Assert-That 'markdown counts match the json counts' ($md.Contains($expectedLine)) $expectedLine
    $jsonNotes = (@($json.compare.notes) -join "`n")
    Assert-That 'note: earlier tool version' ($jsonNotes -like '*winsec-audit 1.0.0*' -and $jsonNotes -like '*winsec-audit 1.1.0*') $jsonNotes
    Assert-That 'note: other computer' ($jsonNotes -like '*different computer*OTHER-PC-FIXTURE*') $jsonNotes
    Assert-That 'note: elevation differs' ($jsonNotes -like '*Elevation differs*') $jsonNotes

    # a missing compare file must fail before the run, with exit code 1 and no report
    $outBad = Join-Path $tmp 'out-bad-compare'
    $badRun = Invoke-AuditSub @('-OutputPath', $outBad, '-SkipWinget', '-Quiet', '-Compare', (Join-Path $tmp 'missing.json'))
    Assert-That 'missing compare file exits 1' ($badRun.Code -eq 1) "exit $($badRun.Code): $($badRun.Text)"
    Assert-That 'missing compare file is named clearly' ($badRun.Text -like '*Compare report not found*') $badRun.Text
    Assert-That 'no report is written for a missing compare file' (-not (Test-Path -LiteralPath $outBad)) "output folder exists: $outBad"
}
finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
}

if ($problems.Count) {
    Write-Host 'COMPARE TEST FAILED:' -ForegroundColor Red
    $problems | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    exit 1
}
Write-Host "Compare test passed: $script:count assertion(s)." -ForegroundColor Green
exit 0
