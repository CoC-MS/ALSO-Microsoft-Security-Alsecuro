# Change log: who changed what in which customer, on this PC only.
# One line per customer and run, append-only. Every line carries the SHA-256 of the line before it (hash chain), so an edited, removed or
# re-ordered line is found by Test-AsoChangeLog. The log never holds tokens, passwords or the contents of policies - only names of people, customers and counts.
# Honest limit: someone with full control of this PC can replace the whole file and the head file together. The chain shows edits inside the file;
# the CSV export is the copy to keep somewhere else.

function Get-AsoChangeLogFile { Join-Path (Get-AsoSubDir 'changelog') 'changes.log' }
function Get-AsoChangeLogHeadFile { Join-Path (Get-AsoSubDir 'changelog') 'head.json' }
function Get-AsoChangeLogHash([string]$Prev, [string]$Payload) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$Prev`n$Payload")) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
}
function ConvertTo-AsoChangeLogText([string]$Text, [int]$Max = 200) {
    # one line, no control characters, bounded length: names come from tenants and sign-ins and must not be able to break the line format
    $t = ($Text -replace '[\x00-\x1f\x7f  ]', ' ').Trim(); if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }; $t
}
function Read-AsoChangeLogLines {
    $f = Get-AsoChangeLogFile; if (-not (Test-Path -LiteralPath $f)) { return , @() }
    , @([IO.File]::ReadAllLines($f, [Text.Encoding]::UTF8) | Where-Object { $_ -ne '' })
}

function Add-AsoChangeLogEntry {
    <# Appends one entry. $Counts: outcome name -> number. Returns the entry's sequence number. #>
    param([string]$Kind, [string]$TenantId, [string]$Customer, [string]$Account, [string]$Route, [hashtable]$Counts = @{}, [string[]]$RestorePoints = @(), [string]$StartedUtc = '', [string]$Job = '', [string]$RunId = '', [string]$Initiator = '', [object[]]$Items = @())
    $clKind = ConvertTo-AsoChangeLogText $Kind 60; $clTid = ConvertTo-AsoChangeLogText $TenantId 60; $clCust = ConvertTo-AsoChangeLogText $Customer; $clAcc = ConvertTo-AsoChangeLogText $Account; $clRoute = ConvertTo-AsoChangeLogText $Route 60
    $clCounts = [ordered]@{}; foreach ($k in @($Counts.Keys | Sort-Object)) { if ("$k" -match '^[A-Za-z]{1,30}$' -and [int]$Counts[$k] -gt 0) { $clCounts["$k"] = [int]$Counts[$k] } }
    $clRps = @($RestorePoints | Where-Object { $_ } | ForEach-Object { ConvertTo-AsoChangeLogText (([string]$_ -split '[\\/]')[-1]) 120 } | Select-Object -First 20)
    $clStart = ConvertTo-AsoChangeLogText $StartedUtc 40; $clJob = ConvertTo-AsoChangeLogText $Job 80
    $clRun = if ($RunId -match '^[0-9a-f]{32}$') { $RunId } else { '' }
    $clInitiator = if ($Initiator -eq 'system') { 'system' } else { '' }
    # Only outcome and a bounded type identifier are retained; names, details and arbitrary row fields may contain secrets.
    $clItems = @($Items | Select-Object -First 10 | ForEach-Object {
        $type = [string]$_.Type; $outcome = [string]$_.Outcome
        if ($type -notin @('ConditionalAccess', 'NamedLocation', 'Group', 'User', 'MdeIndicator', 'MdeIndicators', 'PimRoleSetting', 'Deployment', 'Fix', 'Undo', 'Tenant-wide setting', 'GDAP read app', 'GDAP write app')) { $type = 'Item' }
        if ($outcome -in @('Created', 'Updated', 'Deleted', 'Failed', 'Skipped', 'Partial', 'Unknown', 'Reverted', 'Restored', 'Unchanged', 'AlreadyPresent', 'Exists', 'AlreadyGone', 'NotStarted', 'Deleting')) { [ordered]@{ type = $type; outcome = $outcome } }
    })
    $clRes = @{ seq = 0 }
    Invoke-AsoNamedLock 'changelog' {
        $f = Get-AsoChangeLogFile; $lines = Read-AsoChangeLogLines
        $prev = ''; $seq = 1
        if ($lines.Count) { $last = [string]$lines[$lines.Count - 1]; $prev = ($last -split ' ', 2)[0]; $seq = $lines.Count + 1 }
        $payload = [ordered]@{ seq = $seq; utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); startedUtc = $clStart; kind = $clKind; tenantId = $clTid; customer = $clCust; account = $clAcc; route = $clRoute; counts = $clCounts; restorePoints = $clRps; job = $clJob; runId = $clRun; initiator = $clInitiator; items = $clItems; prev = $prev } | ConvertTo-Json -Compress -Depth 5
        $hash = Get-AsoChangeLogHash $prev $payload
        [IO.File]::AppendAllText($f, "$hash $payload`n", (New-Object Text.UTF8Encoding($false)))
        Save-AsoJson -Object ([ordered]@{ count = $seq; hash = $hash }) -Path (Get-AsoChangeLogHeadFile) -Depth 2
        $clRes.seq = $seq
    }
    $clRes.seq
}

function ConvertFrom-AsoChangeLogLine([string]$Line) {
    $p = $Line -split ' ', 2; if ($p.Count -ne 2) { return $null }
    $o = $null; try { $o = $p[1] | ConvertFrom-Json } catch { return $null }
    $iso = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { [string]$v } }
    $c = [ordered]@{}; if ($o.counts) { foreach ($x in $o.counts.PSObject.Properties) { $c[$x.Name] = [int]$x.Value } }
    [pscustomobject]@{ seq = [int]$o.seq; utc = (& $iso $o.utc); startedUtc = (& $iso $o.startedUtc); kind = [string]$o.kind; tenantId = [string]$o.tenantId; customer = [string]$o.customer; account = [string]$o.account; route = [string]$o.route
        counts = [pscustomobject]$c; restorePoints = @($o.restorePoints | Where-Object { $_ } | ForEach-Object { [string]$_ }); job = [string]$o.job; runId = [string]$o.runId; initiator = [string]$o.initiator; items = @($o.items | Where-Object { $_ }); hash = [string]$p[0] }
}
function Get-AsoChangeLog {
    <# Newest first. -TenantId narrows to one customer, -Max limits the number of entries returned. Lines that cannot be read are left out here; Test-AsoChangeLog reports them. #>
    param([string]$TenantId = '', [int]$Max = 0)
    $out = New-Object System.Collections.Generic.List[object]
    $lines = Read-AsoChangeLogLines
    for ($i = $lines.Count - 1; $i -ge 0; $i--) {
        $e = ConvertFrom-AsoChangeLogLine ([string]$lines[$i]); if (-not $e) { continue }
        if ($TenantId -and $e.tenantId -ne $TenantId) { continue }
        $out.Add($e); if ($Max -gt 0 -and $out.Count -ge $Max) { break }
    }
    , $out.ToArray()
}

function Test-AsoChangeLogLines {
    <# Re-computes the chain from raw lines. Returns ok, the number of entries and, when not ok, the first entry that does not fit and why.
       -Partial: the lines are the newest part of a longer log; the chain is then checked from the first line given (its number and the hash before it are taken from that line). #>
    param([string[]]$Lines, $Head, [switch]$Partial)
    $lines = @($Lines | Where-Object { $_ }); $prev = ''; $n = 0; $first = $true
    $bad = { param($at, $why) [pscustomobject]@{ ok = $false; count = $lines.Count; firstBad = $at; reason = $why; checkedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } }
    foreach ($l in $lines) {
        $n++; $p = ([string]$l) -split ' ', 2
        if ($p.Count -ne 2 -or $p[0] -notmatch '^[0-9a-f]{64}$') { return (& $bad $n 'This line is not a change-log entry.') }
        if ($first -and $Partial) { $o = $null; try { $o = $p[1] | ConvertFrom-Json } catch { }; if (-not $o -or [int]$o.seq -lt 1) { return (& $bad $n 'This line is not a change-log entry.') }; $n = [int]$o.seq; $prev = [string]$o.prev }
        $first = $false
        if ((Get-AsoChangeLogHash $prev $p[1]) -ne $p[0]) {
            $o = $null; try { $o = $p[1] | ConvertFrom-Json } catch { }
            if ($o -and [string]$o.prev -ne $prev) { return (& $bad $n 'The entry before this one was removed, or entries were re-ordered.') }
            return (& $bad $n 'This entry was edited after it was written.')
        }
        $o = $null; try { $o = $p[1] | ConvertFrom-Json } catch { }
        if (-not $o -or [int]$o.seq -ne $n -or [string]$o.prev -ne $prev) { return (& $bad $n 'The entry before this one was removed, or entries were re-ordered.') }
        $prev = $p[0]
    }
    if ($Head -and ([int]$Head.count -ne $n -or ($lines.Count -and [string]$Head.hash -ne $prev))) { return (& $bad ($n + 1) "The newest entries were removed: $([int]$Head.count) entries were written, $n are in the file.") }
    if (-not $Head -and $lines.Count) { return (& $bad ($n + 1) 'The record of the newest entry (head.json) is missing, so removed entries at the end cannot be ruled out.') }
    [pscustomobject]@{ ok = $true; count = $lines.Count; firstBad = 0; reason = ''; checkedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
}
function Test-AsoChangeLog { Test-AsoChangeLogLines -Lines (Read-AsoChangeLogLines) -Head (Read-AsoJson (Get-AsoChangeLogHeadFile)) }

function Find-AsoChangeLogActor {
    <# The entry that covers a restore point: same customer and the restore point file listed, else created inside the run's time window. $Log: entries from Get-AsoChangeLog. #>
    param($Log, [string]$TenantId, [string]$RestorePointFile, $CreatedUtc)
    $name = if ($RestorePointFile) { ($RestorePointFile -split '[\\/]')[-1] } else { '' }
    $mine = @($Log | Where-Object { $_.tenantId -ieq $TenantId })
    # the run that CREATED the restore point (its time window) comes first: an Undo of the same restore point lists the file too
    $c = $null; try { $c = ([datetime]$CreatedUtc).ToUniversalTime() } catch { }
    if ($c) { foreach ($e in $mine) { try { $a = ([datetime]$e.startedUtc).ToUniversalTime().AddSeconds(-5); $b = ([datetime]$e.utc).ToUniversalTime().AddSeconds(5); if ($c -ge $a -and $c -le $b) { return $e } } catch { } } }
    if ($name) { $hit = @($mine | Where-Object { @($_.restorePoints) -contains $name }) | Select-Object -Last 1; if ($hit) { return $hit } }
    $null
}
