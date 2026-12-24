<#
.SYNOPSIS
    Feeds fixed inputs to single checks and requires the right status.

.DESCRIPTION
    Takes the functions and the check bodies unchanged from the AST of winsec-audit.ps1, replaces the functions and
    cmdlets that read the system with samples, and runs one body at a time. Covers cases that must never end as
    Pass (open updates, damaged component store, policy overrides, pending features) and what -Redact removes.
    Nothing on the system is changed.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$file = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\winsec-audit.ps1')).Path
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$parseErrors)
if (@($parseErrors).Count) { throw "winsec-audit.ps1 has parse errors: $($parseErrors[0].Message)" }

$functionNames = @()
foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    . ([scriptblock]::Create($f.Extent.Text))
    $functionNames += $f.Name
}
$bodies = @{}
foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-Check' }, $true)) {
    $id = $null; $body = $null
    for ($i = 1; $i -lt $c.CommandElements.Count - 1; $i++) {
        $el = $c.CommandElements[$i]
        if ($el -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
        if ($el.ParameterName -eq 'Id') { $id = $c.CommandElements[$i + 1].Value }
        if ($el.ParameterName -eq 'Body') { $body = $c.CommandElements[$i + 1].ScriptBlock.EndBlock.Extent.Text }
    }
    $bodies[$id] = [scriptblock]::Create($body)
}

# --- script state the bodies expect ---
$SkipWinget = $false; $Redact = $false
$script:IsAdmin = $true
$script:SigCache = @{}
$script:FeatureStates = @{}
$script:ActiveFeatureStates = 'Enabled', 'EnablePending'
$script:Meta = @{ OS = 'simulated' }

# --- samples instead of the system ---
$script:native = $null; $script:reg = @{}; $script:hotfix = @(); $script:rules = @(); $script:profiles = @(); $script:stores = @()
$script:pathReads = New-Object System.Collections.Generic.List[string]
function Invoke-ReadOnlyNative { param([string]$Key) $script:native }
function Get-RegValue([string]$Path, [string]$Name) { $script:reg["$Path|$Name"] }
function Get-HotFix { $script:hotfix }
function Get-WindowsOptionalFeature { param([switch]$Online, [string]$FeatureName) }
function Get-NetFirewallProfile { param([string]$PolicyStore) $script:stores += $PolicyStore; $script:profiles }
function Get-NetFirewallRule { param([string]$PolicyStore, $Direction, $Action, $Enabled) $script:stores += $PolicyStore; $script:rules }
function Get-NetFirewallApplicationFilter { param([Parameter(ValueFromPipeline)]$Rule) process { [pscustomobject]@{ Program = $Rule.Program } } }
function Get-NetFirewallAddressFilter { param([Parameter(ValueFromPipeline)]$Rule) process { [pscustomobject]@{ RemoteAddress = 'Any' } } }
function Get-AuthenticodeSignature { param([string]$LiteralPath) $script:pathReads.Add($LiteralPath); [pscustomobject]@{ Status = 'Valid' } }

$problems = New-Object System.Collections.Generic.List[string]
$script:count = 0
function Assert-That([string]$Name, [bool]$Ok, [string]$Detail) {
    $script:count++
    Write-Host ('[{0}] {1}{2}' -f $(if ($Ok) { 'ok  ' } else { 'FAIL' }), $Name, $(if ($Ok) { '' } else { " -> $Detail" }))
    if (-not $Ok) { $problems.Add("$Name -> $Detail") }
}
function Assert-Check([string]$Name, [string]$Id, [string]$Expected, [string]$EvidenceLike = '*') {
    try { $r = @(& $bodies[$Id]) | Select-Object -Last 1 }
    catch { $r = [pscustomobject]@{ Status = 'Error'; Evidence = $_.Exception.Message } }
    Assert-That "$Id $Name" ($r.Status -eq $Expected -and $r.Evidence -like $EvidenceLike) "$($r.Status) (expected $Expected): $($r.Evidence)"
}
function New-Native([string[]]$Lines, [int]$ExitCode = 0) { [pscustomobject]@{ ExitCode = $ExitCode; Text = $Lines -join "`n" } }

# --- SW-01: winget separates columns with one space when a value fills its column ---
$head = 'Name          Id            Version       Available     Source'
$sep = '-' * 60
$chrome = 'Google Chrome Google.Chrome 131.0.6778.86 132.0.6834.83 winget'
$git = 'Git           Git.Git       2.47.0        2.48.0        winget'
$monkeys = '3 Monkeys     Three.Apes    1.0           1.1           winget'
$script:native = New-Native $head, $sep, $chrome, '1 upgrades available.'
Assert-Check 'row with single-space columns counts' 'SW-01' 'Warn' '1 upgrade*'
$script:native = New-Native $head, $sep, $chrome, $git, '2 upgrades available.'
Assert-Check 'rows after a single-space row count too' 'SW-01' 'Warn' '2 upgrade*'
$script:native = New-Native $head, $sep, $monkeys, $git, '2 upgrades available.'
Assert-Check 'package name starting with a number is no footer' 'SW-01' 'Warn' '2 upgrade*'
# a German header read with the wrong code page is one character longer and shifts the last column
$script:native = New-Native 'Name          ID            Version       Verf++gbar    Quelle', $sep, ($git -replace ' winget$', 'winget'), '1 Aktualisierungen'
Assert-Check 'shifted source column is not cut' 'SW-01' 'Warn' '*| winget'
$script:native = New-Native $head, $sep, '1 upgrades available.'
Assert-Check 'table without readable rows is no Pass' 'SW-01' 'Warn'
$script:native = New-Native 'Failed when searching source: winget'
Assert-Check 'failed source is no Pass' 'SW-01' 'Warn'
$script:native = New-Native 'No installed package found matching input criteria.'
Assert-Check 'no upgrades' 'SW-01' 'Pass'

# --- INT-02: texts from CbsProvider.dll.mui (en-US, de-DE) ---
$script:native = New-Native 'No component store corruption detected.', 'The operation completed successfully.'
Assert-Check 'healthy (en)' 'INT-02' 'Pass'
$script:native = New-Native "Es wurde keine Komponentenspeicherbesch$([char]0xE4)digung erkannt.", 'Der Vorgang wurde erfolgreich beendet.'
Assert-Check 'healthy (de)' 'INT-02' 'Pass'
$script:native = New-Native 'The component store is repairable.', 'The operation completed successfully.'
Assert-Check 'repairable (en)' 'INT-02' 'Fail'
$script:native = New-Native 'The component store cannot be repaired.', 'The operation completed successfully.'
Assert-Check 'not repairable (en)' 'INT-02' 'Fail'
$script:native = New-Native 'Der Komponentenspeicher kann repariert werden.', 'Der Vorgang wurde erfolgreich beendet.'
Assert-Check 'repairable (de)' 'INT-02' 'Fail'
$script:native = New-Native 'Der Komponentenspeicher kann nicht repariert werden.', 'Der Vorgang wurde erfolgreich beendet.'
Assert-Check 'not repairable (de)' 'INT-02' 'Fail'
$script:native = New-Native 'Texte dans une autre langue.'
Assert-Check 'unknown text is no Pass' 'INT-02' 'Warn'

# --- OS-01: only Windows update packages count, not Defender signatures or Store apps ---
$script:hotfix = @([pscustomobject]@{ HotFixID = 'KB1'; InstalledOn = (Get-Date).AddDays(-200) })
Assert-Check 'old hotfix is no Pass' 'OS-01' 'Fail'
$script:hotfix = @([pscustomobject]@{ HotFixID = 'KB1'; InstalledOn = (Get-Date).AddDays(-10) })
Assert-Check 'recent hotfix' 'OS-01' 'Pass'
$script:hotfix = @()
Assert-Check 'no hotfix date is no Pass' 'OS-01' 'Warn'

# --- FW-01/FW-02: effective settings (ActiveStore), versioned interpreters ---
$script:profiles = @([pscustomobject]@{ Name = 'Public'; Enabled = 'True'; DefaultInboundAction = 'Block' })
Assert-Check 'blocking profile' 'FW-01' 'Pass'
Assert-That 'FW-01 reads the ActiveStore' (($script:stores -join ',') -eq 'ActiveStore') "store '$($script:stores -join ',')'"
$script:profiles = @([pscustomobject]@{ Name = 'Public'; Enabled = 'False'; DefaultInboundAction = 'Block' })
Assert-Check 'profile off' 'FW-01' 'Fail'
$script:profiles = @()
Assert-Check 'no profile readable is no Pass' 'FW-01' 'Error'
$script:stores = @()
foreach ($exe in 'python.exe', 'python3.12.exe', 'pythonw3.12.exe', 'node.exe') {
    $script:rules = @([pscustomobject]@{ DisplayName = 'x'; Profile = 'Public'; Program = "C:\Tools\$exe" })
    Assert-Check $exe 'FW-02' 'Fail'
}
$script:rules = @([pscustomobject]@{ DisplayName = 'x'; Profile = 'Public'; Program = 'C:\Tools\game.exe' })
Assert-Check 'other program' 'FW-02' 'Pass'
Assert-That 'FW-02 reads the ActiveStore' (@($script:stores | Where-Object { $_ -ne 'ActiveStore' }).Count -eq 0) "store '$($script:stores -join ',')'"

# --- NET-03: the policy wins over the local setting ---
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$script:reg = @{ "$ts|fDenyTSConnections" = 1; "$ts\WinStations\RDP-Tcp|UserAuthentication" = 1 }
Assert-Check 'off' 'NET-03' 'Pass'
$script:reg["$pol|fDenyTSConnections"] = 0
Assert-Check 'policy turns RDP on' 'NET-03' 'Warn'
$script:reg["$pol|UserAuthentication"] = 0
Assert-Check 'policy turns NLA off' 'NET-03' 'Fail'
$script:reg = @{ "$ts|fDenyTSConnections" = 0; "$pol|fDenyTSConnections" = 1 }
Assert-Check 'policy turns RDP off' 'NET-03' 'Pass'
$script:reg = @{}

# --- LOG-03: pending counts as on ---
$script:FeatureStates = @{ MicrosoftWindowsPowerShellV2Root = 'EnablePending' }
Assert-Check 'enable pending' 'LOG-03' 'Fail'
$script:FeatureStates = @{ MicrosoftWindowsPowerShellV2Root = 'Disabled' }
Assert-Check 'disabled' 'LOG-03' 'Pass'
$script:FeatureStates = @{ SMB1Protocol = 'Disabled' }
Assert-Check 'not present' 'LOG-03' 'Pass'

# --- network paths are reported, never opened ---
if ('Test-NetworkPath' -in $functionNames) {
    foreach ($p in '\\server\share\tool.exe', '//server/share/tool.exe', '\\?\UNC\server\share\tool.exe') {
        Assert-That "$p is a network path" (Test-NetworkPath $p) 'not recognised'
        $state = Get-SignatureState $p
        Assert-That "$p is not opened" ($state -like 'network path*' -and $script:pathReads.Count -eq 0) $state
    }
    Assert-That 'local path is no network path' (-not (Test-NetworkPath $file)) 'recognised as network path'
    Assert-That 'device path is no network path' (-not (Test-NetworkPath '\\?\C:\x.exe')) 'recognised as network path'
}
else { Assert-That 'Test-NetworkPath exists' $false 'function missing' }
$state = Get-SignatureState $file
Assert-That 'signature of a local file is read' ($state -eq 'Valid') $state

# --- PER-02: a script on a network path is reported, also when it only appears in the arguments ---
function Resolve-Executable([string]$Command) { 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' }
$script:taskArguments = ''
function Get-ScheduledTask {
    [pscustomobject]@{ TaskPath = '\'; TaskName = 'x'; State = 'Ready'; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = $script:taskArguments }) }
}
foreach ($a in '-File \\server\share\x.ps1', '-File "\\server\my share\x.ps1"', '-File //server/share/x.ps1') {
    $script:taskArguments = $a
    Assert-Check $a 'PER-02' 'Warn' '*network path, not opened*'
}
$script:taskArguments = "-File `"$file`""
Assert-Check 'existing local script' 'PER-02' 'Pass'
$script:taskArguments = '-File C:\does-not-exist\x.ps1'
Assert-Check 'missing local script' 'PER-02' 'Warn' '*script missing*'

# --- -Redact ---
if ('Protect-ReportText' -in $functionNames) {
    $saved = @($env:USERNAME, $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERPROFILE)
    try {
        $env:USERNAME = 'Admin'; $env:COMPUTERNAME = 'PC-07'; $env:USERDOMAIN = 'CORP'; $env:USERPROFILE = 'C:\Users\Admin'
        $t = Protect-ReportText 'C:\Users\Admin\a.exe; C:\Users\Erika\b.exe; C:\Users\Public\c.exe; CORP\Admin on PC-07; Disable the built-in Administrator; \\nas01\x\d.exe; S-1-5-21-1-2-3-1001'
        $want = '<PROFILE>\a.exe; C:\Users\<USER>\b.exe; C:\Users\Public\c.exe; <DOMAIN>\<USER> on <HOST>; Disable the built-in Administrator; \\<SERVER>\x\d.exe; <SID>'
        Assert-That 'redacted text' ($t -ceq $want) $t
        $t = Protect-ReportText '\\?\UNC\nas01\x\d.exe; //nas01/x; https://example.org/x; C:/Users/erika/x; C:\Users\Admin Two\x; S-1-12-1-11-22-33-44'
        $want = '\\?\UNC\<SERVER>\x\d.exe; //<SERVER>/x; https://example.org/x; C:/Users/<USER>/x; C:\Users\<USER>\x; <SID>'
        Assert-That 'redacted path and SID variants' ($t -ceq $want) $t
        foreach ($name in 'user', 'pro', 'profile', 'Max') {
            $env:USERNAME = $name; $env:USERPROFILE = "C:\Users\$name"
            $t = Protect-ReportText "C:\Users\Public\c.exe; C:\Users\$name\a.exe; process maximum; task_$name"
            Assert-That "user name '$name' leaves other words intact" ($t -ceq 'C:\Users\Public\c.exe; <PROFILE>\a.exe; process maximum; task_<USER>') $t
        }
    }
    finally { $env:USERNAME, $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERPROFILE = $saved }
    Assert-That 'list without -Redact' ((Join-Private @('erika', 'max')) -eq 'erika; max') (Join-Private @('erika', 'max'))
    $Redact = $true
    Assert-That 'list with -Redact shows the count only' ((Join-Private @('erika', 'max')) -eq '<2 redacted>') (Join-Private @('erika', 'max'))
    $Redact = $false
}
else { Assert-That 'Protect-ReportText exists' $false 'function missing' }

if ($problems.Count) {
    Write-Host "EVALUATION TEST FAILED ($($problems.Count) of $script:count)." -ForegroundColor Red
    exit 1
}
Write-Host "Evaluation test passed: $script:count case(s)." -ForegroundColor Green
exit 0
