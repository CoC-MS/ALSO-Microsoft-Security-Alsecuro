# Team folder: several technicians, each with ALSecuro on an own PC, see each other's status in one view - without a server.
# Every PC writes ONE file into a shared folder the team chooses (for example a network share): baseline status, backup status, the fix queue as numbers,
# and its change log with the hash chain. Nothing that gives access is ever written there: no sign-ins or tokens, no backups or policy contents, no passwords, no webhook addresses.
# A file from another PC is untrusted input: it is size-limited, every value is cut to a plain text or number, and it is only shown - it never starts anything on this PC.
# Honest limits: whoever can write to the folder can replace a file. The hash chain of each PC is checked on its own and shows edits inside a log;
# what a technician may do in a customer is decided by GDAP roles in Partner Center, not by this folder.

function Get-AsoTeamId {
    $t = ("{0}-{1}" -f [Environment]::MachineName, [Environment]::UserName) -replace '[^A-Za-z0-9_\-]', ''
    if (-not $t -or $t -eq '-') { $t = 'pc' }; if ($t.Length -gt 60) { $t = $t.Substring(0, 60) }; $t
}
function Get-AsoTeamFolder { [string](Get-AsoLocalSetting 'teamFolder' '') }
function Test-AsoTeamFolder([string]$Path) {
    <# '' when the folder can be used, else the reason. Never a folder inside ALSecuro's own data folder (or the other way round): that folder holds the sign-ins. #>
    if (-not $Path) { return 'Enter a folder.' }
    if ($Path.Length -gt 400 -or $Path -match '[\x00-\x1f"<>|*?]') { return 'This is not a valid folder path.' }
    if (-not [IO.Path]::IsPathRooted($Path)) { return 'Enter the full path of the folder (for example \\server\share\ALSecuro-team).' }
    $full = ''; try { $full = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/') } catch { return 'This is not a valid folder path.' }
    if (-not (Test-Path -LiteralPath $full -PathType Container)) { return 'This folder does not exist or cannot be reached. Create it first; ALSecuro does not create shared folders.' }
    $data = [IO.Path]::GetFullPath((Get-AsoDataDir)).TrimEnd('\', '/'); $cmp = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }; $sep = [IO.Path]::DirectorySeparatorChar
    if ($full.Equals($data, $cmp) -or ($full + $sep).StartsWith($data + $sep, $cmp) -or ($data + $sep).StartsWith($full + $sep, $cmp)) { return 'Choose a folder outside ALSecuro''s own data folder: the data folder holds the sign-ins and must never be shared.' }
    ''
}
function ConvertTo-AsoTeamText($Value, [int]$Max = 200) {
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $t = ([string]$Value -replace '[\x00-\x1f\x7f]', ' ').Trim(); if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }; $t
}
function ConvertTo-AsoTeamInt($Value) { $n = 0; if ([int]::TryParse([string]$Value, [ref]$n)) { if ($n -lt 0) { 0 } elseif ($n -gt 10000000) { 10000000 } else { $n } } else { 0 } }

function New-AsoTeamDoc {
    <# What this PC publishes. Built only from the named fields below - whatever else the inputs hold is dropped. Pure function. #>
    param([string]$Version, $Baseline, $Backups, $Queue, [string[]]$ChangeLines, $ChangeHead, [string[]]$Protected)
    $lines = @($ChangeLines | Where-Object { $_ -and $_.Length -lt 4000 }); $partial = $false; if ($lines.Count -gt 3000) { $lines = @($lines | Select-Object -Last 3000); $partial = $true }
    [ordered]@{
        schema = 'alsecuro.team/1'; pc = (ConvertTo-AsoTeamText ([Environment]::MachineName) 60); user = (ConvertTo-AsoTeamText ([Environment]::UserName) 60); version = (ConvertTo-AsoTeamText $Version 20); publishedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        baseline = @($Baseline | Where-Object { $_ } | Select-Object -First 2000 | ForEach-Object { [ordered]@{ tenantId = (ConvertTo-AsoTeamText $_.tenantId 40); name = (ConvertTo-AsoTeamText $_.name); checkedUtc = (ConvertTo-AsoTeamText $_.checkedUtc 30); open = (ConvertTo-AsoTeamInt $_.open); new = (ConvertTo-AsoTeamInt $_.new); accepted = (ConvertTo-AsoTeamInt $_.accepted); notRead = [bool]$_.notRead } })
        backups = @($Backups | Where-Object { $_ } | Select-Object -First 2000 | ForEach-Object { [ordered]@{ tenantId = (ConvertTo-AsoTeamText $_.tenantId 40); name = (ConvertTo-AsoTeamText $_.name); last = (ConvertTo-AsoTeamText $_.last 30); kind = (ConvertTo-AsoTeamText $_.kind 20); failed = [bool]$_.failed; outside = (ConvertTo-AsoTeamInt $_.outside) } })
        queue = @($Queue | Where-Object { $_ } | Select-Object -First 2000 | ForEach-Object { [ordered]@{ tenantId = (ConvertTo-AsoTeamText $_.tenantId 40); name = (ConvertTo-AsoTeamText $_.name); policies = (ConvertTo-AsoTeamInt $_.policies); settings = (ConvertTo-AsoTeamInt $_.settings); azure = (ConvertTo-AsoTeamInt $_.azure); purview = (ConvertTo-AsoTeamInt $_.purview) } })
        protected = @($Protected | Where-Object { $_ } | Select-Object -First 500 | ForEach-Object { ConvertTo-AsoTeamText $_ })
        changeLog = [ordered]@{ partial = $partial; head = [ordered]@{ count = $(if ($ChangeHead) { ConvertTo-AsoTeamInt $ChangeHead.count } else { 0 }); hash = $(if ($ChangeHead -and [string]$ChangeHead.hash -match '^[0-9a-f]{64}$') { [string]$ChangeHead.hash } else { '' }) }; lines = $lines }
    }
}
function Write-AsoTeamFile {
    <# Writes this PC's file (aside first, then replaced, so a reader never sees half a file). Only "<id>.alsecuro-team.json" in the folder is ever written or replaced. #>
    param([string]$Folder, [string]$Id, $Doc)
    $why = Test-AsoTeamFolder $Folder; if ($why) { throw $why }
    if ($Id -notmatch '^[A-Za-z0-9_\-]{1,60}$') { throw 'The name of this PC cannot be used as a file name.' }
    $f = Join-Path $Folder "$Id.alsecuro-team.json"; $tmp = "$f.$([guid]::NewGuid().ToString('N')).tmp"
    try { [IO.File]::WriteAllText($tmp, ($Doc | ConvertTo-Json -Depth 6 -Compress), (New-Object Text.UTF8Encoding($false))); Move-Item -LiteralPath $tmp -Destination $f -Force }
    finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } }
    $f
}
function Read-AsoTeamFolder {
    <# One object per PC file in the folder (at most 50 files of at most 8 MB). Every value is re-read as plain text or a number; the change log of each PC is verified on its own. #>
    param([string]$Folder, [int]$MaxChanges = 300)
    $why = Test-AsoTeamFolder $Folder; if ($why) { throw $why }
    $me = Get-AsoTeamId
    foreach ($f in @(Get-ChildItem -LiteralPath $Folder -Filter '*.alsecuro-team.json' -File -ErrorAction Stop | Sort-Object Name | Select-Object -First 50)) {
        $id = $f.Name -replace '\.alsecuro-team\.json$', ''
        $row = [ordered]@{ id = (ConvertTo-AsoTeamText $id 60); mine = ($id -eq $me); pc = ''; user = ''; version = ''; publishedUtc = ''; error = ''; deviations = 0; openItems = 0; queueItems = 0; backupProblems = 0; outside = 0; entries = 0; chainOk = $false; chainNote = ''; baseline = @(); backups = @(); queue = @(); protected = @(); changes = @() }
        try {
            if ($f.Length -gt 8MB) { throw 'The file is larger than 8 MB and was not read.' }
            $d = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8) | ConvertFrom-Json -Depth 8
            if (-not $d -or [string]$d.schema -ne 'alsecuro.team/1') { throw 'This is not an ALSecuro team file of a version this PC understands.' }
            $row.pc = ConvertTo-AsoTeamText $d.pc 60; $row.user = ConvertTo-AsoTeamText $d.user 60; $row.version = ConvertTo-AsoTeamText $d.version 20; $row.publishedUtc = ConvertTo-AsoTeamText $d.publishedUtc 30
            $row.baseline = @(@($d.baseline) | Where-Object { $_ } | Select-Object -First 2000 | ForEach-Object { [pscustomobject]@{ tenantId = (ConvertTo-AsoTeamText $_.tenantId 40); name = (ConvertTo-AsoTeamText $_.name); checkedUtc = (ConvertTo-AsoTeamText $_.checkedUtc 30); open = (ConvertTo-AsoTeamInt $_.open); new = (ConvertTo-AsoTeamInt $_.new); accepted = (ConvertTo-AsoTeamInt $_.accepted); notRead = ($_.notRead -eq $true) } })
            $row.backups = @(@($d.backups) | Where-Object { $_ } | Select-Object -First 2000 | ForEach-Object { [pscustomobject]@{ tenantId = (ConvertTo-AsoTeamText $_.tenantId 40); name = (ConvertTo-AsoTeamText $_.name); last = (ConvertTo-AsoTeamText $_.last 30); kind = (ConvertTo-AsoTeamText $_.kind 20); failed = ($_.failed -eq $true); outside = (ConvertTo-AsoTeamInt $_.outside) } })
            $row.queue = @(@($d.queue) | Where-Object { $_ } | Select-Object -First 2000 | ForEach-Object { [pscustomobject]@{ tenantId = (ConvertTo-AsoTeamText $_.tenantId 40); name = (ConvertTo-AsoTeamText $_.name); policies = (ConvertTo-AsoTeamInt $_.policies); settings = (ConvertTo-AsoTeamInt $_.settings); azure = (ConvertTo-AsoTeamInt $_.azure); purview = (ConvertTo-AsoTeamInt $_.purview) } })
            $row.protected = @(@($d.protected) | Where-Object { $_ } | Select-Object -First 500 | ForEach-Object { ConvertTo-AsoTeamText $_ })
            $row.deviations = @($row.baseline | Where-Object { $_.open -gt 0 }).Count; $row.openItems = [int](($row.baseline | Measure-Object open -Sum).Sum)
            $row.queueItems = [int](($row.queue | ForEach-Object { $_.policies + $_.settings + $_.azure + $_.purview } | Measure-Object -Sum).Sum)
            $row.backupProblems = @($row.backups | Where-Object { $_.failed }).Count; $row.outside = @($row.backups | Where-Object { $_.outside -gt 0 }).Count
            $lines = @(@($d.changeLog.lines) | Where-Object { $_ -is [string] -and $_.Length -lt 4000 } | Select-Object -First 3000); $partial = ($d.changeLog.partial -eq $true)
            $v = Test-AsoChangeLogLines -Lines $lines -Head $d.changeLog.head -Partial:$partial
            $row.entries = $lines.Count; $row.chainOk = [bool]$v.ok; $row.chainNote = if ($v.ok) { if ($partial) { 'The newest 3000 entries match their chain.' } else { '' } } else { "Entry $($v.firstBad): $(ConvertTo-AsoTeamText $v.reason 200)" }
            $ch = New-Object System.Collections.Generic.List[object]
            for ($i = $lines.Count - 1; $i -ge 0 -and $ch.Count -lt $MaxChanges; $i--) {
                $e = ConvertFrom-AsoChangeLogLine ([string]$lines[$i]); if (-not $e) { continue }
                $c = [ordered]@{}; foreach ($p in @($e.counts.PSObject.Properties | Select-Object -First 12)) { if ($p.Name -match '^[A-Za-z]{1,30}$') { $c[$p.Name] = ConvertTo-AsoTeamInt $p.Value } }
                $ch.Add([pscustomobject]@{ seq = (ConvertTo-AsoTeamInt $e.seq); utc = (ConvertTo-AsoTeamText $e.utc 30); kind = (ConvertTo-AsoTeamText $e.kind 60); customer = (ConvertTo-AsoTeamText $e.customer); account = (ConvertTo-AsoTeamText $e.account); route = (ConvertTo-AsoTeamText $e.route 60); counts = [pscustomobject]$c })
            }
            $row.changes = $ch.ToArray()
        } catch { $row.error = ConvertTo-AsoTeamText $_.Exception.Message 200 }
        [pscustomobject]$row
    }
}
