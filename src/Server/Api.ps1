# JSON API used by the web UI. Every state-changing action that could alter a customer tenant requires { confirmed: true } (the UI asks the operator first).

$script:ActiveJobs = New-Object System.Collections.ArrayList
$script:JobHistory = New-Object System.Collections.Generic.List[object]
$script:JobSeq = 0
$script:JobQueue = $null
$script:Progress = @{ value = 0; text = '' }
$script:ConsoleQueue = New-Object System.Collections.Queue
$script:ConsoleProc = $null; $script:ConsoleOnExit = $null; $script:QueueText = 'No console running.'
$script:SyncText = 'Policies: not checked yet'; $script:PolicyUpdates = @(); $script:LastApply = @(); $script:ApplyById = [ordered]@{}; $script:ImportDocs = @{}; $script:HistIndex = @{}; $script:SyncTick = [datetime]::MinValue
$script:RowIndex = @{}; $script:PkgSets = @{}; $script:CloneSets = @{}; $script:PendingSbd = @()
$script:LastResultSummary = @{ pkg = ''; clone = '' }; $script:LastFix = New-Object System.Collections.Generic.List[object]

function Initialize-AsoApp {
    $script:AppStart = Get-Date
    Initialize-AsoDataSecurity
    $script:JobQueue = New-AsoJobQueue
    [void](Restore-AsoTokenCache)
    try { Complete-AsoPendingDeletes } catch { }
    try { Sync-AsoAppConfig } catch { }
    $script:SessionCheckTick = (Get-Date).AddMinutes(-9999); $script:KeepAliveTick = (Get-Date).AddMinutes(-9999); $script:KeepAliveStart = Get-Date; $script:GdapSyncTick = Get-Date; try { $gl = @(Get-AsoCustomers | Where-Object { $_.Via -and $_.GdapCheckedUtc } | ForEach-Object { [datetime]::Parse([string]$_.GdapCheckedUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal).ToLocalTime() } | Sort-Object -Descending | Select-Object -First 1); if ($gl.Count -and $gl[0] -lt $script:GdapSyncTick) { $script:GdapSyncTick = $gl[0] } } catch { }   # the daily GDAP refresh counts from the LAST refresh (also across restarts), not from this start
    $script:AlertsTick = (Get-Date).AddMinutes(-9999); $script:AssessTick = (Get-Date).AddMinutes(-9999)
    $script:BaselineTick = Get-Date; $script:BaselineNotice = @{ seq = 0; text = '' }; $script:BackupTick = (Get-Date).AddMinutes(10); $script:BackupNotice = @{ seq = 0; text = '' }   # the first scheduled baseline check comes 15 minutes after the start, never during it
    $script:SyncTick = (Get-Date).AddMinutes(-9999)
    $script:FixRuleTick = Get-Date; $script:LastChangeRequest = $null; $script:TeamTick = (Get-Date).AddMinutes(-13); $script:TeamLast = $null; $script:ProtectUnlock = @{}   # the team file is first written 2 minutes after the start
    $script:ChangeLogWatchTick = (Get-Date).AddHours(-24).AddMinutes(5); $script:NotifyReauthSeen = 0   # the change log is checked 5 minutes after the start, then once a day
    if ((Get-AsoConfig).autoSync.checkOnStart -ne $false) { [void](Start-AsoSyncJob $false) }
}

$script:AsoPilot = @{}
# ---------- jobs ----------
function Get-AsoJobCap { $n = 6; try { $x = [int](Get-AsoConfig).jobs.maxParallel; if ($x -ge 1) { $n = $x } } catch { }; $n }
function Add-AsoWebJob {
    # Jobs never flood the PC: at most Get-AsoJobCap (default 6) run at the same time, the rest wait in order ("queued") and start as slots free up (Invoke-AsoTick).
    # -Immediate is for tiny UI look-ups (Start-AsoAsync) that must not wait behind long runs.
    param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate)
    $script:JobSeq++
    $info = [pscustomobject]@{ id = $script:JobSeq; name = $Name; state = 'queued'; outcome = ''; summary = ''; error = ''; started = (Get-Date).ToUniversalTime().ToString('o'); finished = ''; quiet = [bool]$Quiet }
    $job = [pscustomobject]@{ Name = $Name; Pending = $true; Script = $Script; Arguments = $Arguments; Immediate = [bool]$Immediate; PowerShell = $null; Handle = $null; Runspace = $null; Started = $null; Reported = $false; OnDone = $OnDone; Info = $info }
    [void]$script:ActiveJobs.Add($job)
    if (-not $Quiet -and -not $Immediate) { Write-AsoLog "Job started: $Name" }   # every operation the operator starts is in the activity log, not only its failures
    if ($Immediate -or @($script:ActiveJobs | Where-Object { -not $_.Pending -and -not $_.Immediate }).Count -lt (Get-AsoJobCap)) { Start-AsoPendingJob $job }
    else { $info.summary = 'Waiting - ' + @($script:ActiveJobs | Where-Object { $_.Pending }).Count + ' job(s) in the queue, they start automatically' }
    $info.id
}
function Start-AsoPendingJob($Job) {
    $r = Start-AsoJob -Name $Job.Name -Script $Job.Script -Arguments $Job.Arguments -Queue $script:JobQueue
    $Job.PowerShell = $r.PowerShell; $Job.Handle = $r.Handle; $Job.Runspace = $r.Runspace; $Job.Started = $r.Started; $Job.Pending = $false; $Job.Script = $null
    $Job.Info.state = 'running'; $Job.Info.summary = ''; $Job.Info.started = (Get-Date).ToUniversalTime().ToString('o')
    if (-not $Job.Info.quiet) { $script:Progress.text = 'Starting...' }
}
function Start-AsoQueuedJobs {
    $cap = Get-AsoJobCap; $run = @($script:ActiveJobs | Where-Object { -not $_.Pending -and -not $_.Immediate }).Count
    $wait = @($script:ActiveJobs | Where-Object { $_.Pending })
    $i = 0
    foreach ($j in $wait) {
        if ($run -lt $cap) { try { Start-AsoPendingJob $j } catch { [void]$script:ActiveJobs.Remove($j); $j.Info.state = 'failed'; $j.Info.error = $_.Exception.Message; $j.Info.finished = (Get-Date).ToUniversalTime().ToString('o') }; $run++; continue }
        $i++; $j.Info.summary = "Waiting - $i in line, starts automatically"
    }
}

function Get-AsoJobHistoryFile { Join-Path (Get-AsoDataDir) 'job-history.json' }
function Get-AsoJobHistoryPersisted { $o = Read-AsoJson (Get-AsoJobHistoryFile); if ($o) { @($o) } else { @() } }
function Add-AsoJobHistoryPersisted($Info) {
    # Message center history that survives restarts: job name, outcome, summary and error text only (no tokens), newest first, last 200.
    try {
        $scrub = { param($t) $x = [string]$t; $x = [regex]::Replace($x, 'eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,}', '[token removed]'); $x = [regex]::Replace($x, '(?i)(refresh_token|access_token|password|secret)["''\s:=]+[^\s",;]{6,}', '$1=[removed]'); if ($x.Length -gt 4000) { $x.Substring(0, 4000) + '...' } else { $x } }
        $e = [pscustomobject]@{ id = [int]$Info.id; name = [string]$Info.name; state = [string]$Info.state; outcome = [string]$Info.outcome; summary = (& $scrub $Info.summary); error = (& $scrub $Info.error); started = [string]$Info.started; finished = [string]$Info.finished }
        $all = @(@($e) + @(Get-AsoJobHistoryPersisted | Where-Object { -not ([string]$_.started -eq $e.started -and [string]$_.name -eq $e.name) }) | Select-Object -First 200)
        Save-AsoJson -Object $all -Path (Get-AsoJobHistoryFile) -Depth 4
    } catch { }
}

function Get-AsoJobOutcome($St) {
    <# success | partial | failed for a finished job, from what it returned - so a run where customers failed never reads as plain success.
       Per-customer markers (AsoTenantOutcome), per-customer results with an Error, and result rows with an Outcome are counted. #>
    if ($St.Failed) { return @{ outcome = 'failed'; note = '' } }
    $out = @($St.Output | Where-Object { $_ -and $_ -isnot [string] })
    $tm = @($out | Where-Object { $_.PSObject.Properties['AsoTenantOutcome'] })
    if ($tm.Count) {
        $bad = @($tm | Where-Object State -eq 'failed'); $part = @($tm | Where-Object State -eq 'partial')
        $o = if ($bad.Count -eq $tm.Count) { 'failed' } elseif ($bad.Count -or $part.Count) { 'partial' } else { 'success' }
        $note = ''
        if ($bad.Count) { $note += "$($bad.Count) of $($tm.Count) customer(s) failed: " + (($bad | Select-Object -First 5 | ForEach-Object { "$($_.AsoTenantOutcome) ($($_.Error))" }) -join '; ') + $(if ($bad.Count -gt 5) { '; ...' } else { '' }) }
        if ($part.Count) { $note += $(if ($note) { '. ' } else { '' }) + "$($part.Count) customer(s) only partly: " + (($part | Select-Object -First 5 | ForEach-Object { "$($_.AsoTenantOutcome) ($($_.Error))" }) -join '; ') }
        return @{ outcome = $o; note = $note }
    }
    $te = @($out | Where-Object { $_.PSObject.Properties['Tenant'] -and $_.PSObject.Properties['Error'] -and -not $_.PSObject.Properties['Outcome'] })
    if ($te.Count) { $bad = @($te | Where-Object { $_.Error }).Count; return @{ outcome = $(if (-not $bad) { 'success' } elseif ($bad -eq $te.Count) { 'failed' } else { 'partial' }); note = '' } }
    $rows = @($out | Where-Object { $_.PSObject.Properties['Outcome'] -and $_.Outcome })
    if ($rows.Count) {
        $f = @($rows | Where-Object { $_.Outcome -eq 'Failed' }).Count; $p = @($rows | Where-Object { $_.Outcome -eq 'Partial' }).Count; $okN = @($rows | Where-Object { $_.Outcome -notin 'Failed', 'Partial', 'Skipped' }).Count
        return @{ outcome = $(if (-not $f -and -not $p) { 'success' } elseif ($f -and -not $okN -and -not $p) { 'failed' } else { 'partial' }); note = '' }
    }
    $df = @($out | Where-Object { $_.PSObject.Properties['DocFailed'] }).Count
    if ($df) { return @{ outcome = $(if (@($out | Where-Object { $_.PSObject.Properties['Docx'] }).Count) { 'partial' } else { 'failed' }); note = '' } }
    @{ outcome = 'success'; note = '' }
}
function Format-AsoOutcomeSummary($Rows, [string]$Prefix) {
    <# The one-line result of a run in plain words ("Result: 12 created, 3 already there, 1 failed. Why it failed: ..."). A preview always says that nothing was changed. #>
    $o = @($Rows | Where-Object { $_.PSObject.Properties['Outcome'] -and $_.Outcome }); $f = @($o | Where-Object Outcome -eq 'Failed')
    $words = [ordered]@{ Created = 'created'; Updated = 'changed'; Deleted = 'deleted'; Reverted = 'put back'; WhatIf = 'would be created or changed'; Deleting = 'being deleted'; Partial = 'partly done'; AlreadyPresent = 'already there'; AlreadyGone = 'already gone'; Unchanged = 'unchanged'; Skipped = 'skipped'; Failed = 'failed' }
    # a preview of an undo or a delete does not create anything - say what it would really do
    if ($Prefix -match '^(Undo|Drift revert)') { $words.WhatIf = 'would be taken back' } elseif ($Prefix -match '^Delete') { $words.WhatIf = 'would be deleted or changed' }
    $n = @{}; foreach ($x in $o) { $n[[string]$x.Outcome] = 1 + [int]$n[[string]$x.Outcome] }
    $parts = @(); foreach ($k in $words.Keys) { if ($n[$k]) { $parts += "$($n[$k]) $($words[$k])" } }
    foreach ($k in @($n.Keys | Where-Object { -not $words.Contains($_) } | Sort-Object)) { $parts += "$($n[$k]) $(([string]$k).ToLowerInvariant())" }
    if (-not $parts.Count) { $parts = @('nothing to do') }
    $preview = $n['WhatIf'] -and -not ($n['Created'] -or $n['Updated'] -or $n['Deleted'] -or $n['Reverted'])
    # the window shows the name of the run in front of this line, so the old prefix ("Result:", "Undo:") is no longer repeated
    $line = ($parts -join ', '); $line = $line.Substring(0, 1).ToUpperInvariant() + $line.Substring(1)
    $line + '.' + $(if ($preview) { ' This was a preview - nothing was changed.' } else { '' }) + $(if ($f.Count) { ' Why it failed: ' + ((@($f | Group-Object { [string]$_.Detail }) | Select-Object -First 4 | ForEach-Object { "$($_.Group[0].Name): $($_.Name)$(if ($_.Count -gt 1) { " (same reason for $($_.Count - 1) more)" })" }) -join '; ') } else { '' })
}

function Invoke-AsoTick {
    $m = $null
    if ($script:ChangeLogPending.Count -and ((Get-Date) - $script:ChangeLogPendingTick).TotalSeconds -ge 5) { $script:ChangeLogPendingTick = Get-Date; Complete-AsoChangeLogPending }
    while ($script:JobQueue.Messages.TryDequeue([ref]$m)) {
        if ($m -like 'PROGRESS|*') { $p = $m.Split('|'); $script:Progress.value = [double]$p[1]; $script:Progress.text = $p[2] } else { $script:Progress.text = $m }
    }
    foreach ($j in @($script:ActiveJobs)) {
        if ($j.Pending -or -not $j.Handle -or -not $j.Handle.IsCompleted) { continue }
        [void]$script:ActiveJobs.Remove($j)
        $st = Get-AsoJobState $j; $j.Info.finished = (Get-Date).ToUniversalTime().ToString('o')
        if ($st.Failed) { $j.Info.state = 'failed'; $j.Info.error = [string]$st.Error; Write-AsoLog "$($j.Name) failed: $($st.Error)" 'ERROR' } else { $j.Info.state = 'done' }
        $before = $script:LastApply
        if ($j.OnDone) { try { $sum = & $j.OnDone $st $j; if ($sum) { $j.Info.summary = [string]($sum | Select-Object -Last 1) } } catch { Write-AsoLog "OnDone error ($($j.Name)): $($_.Exception.Message)" 'ERROR' } }
        try { $oc = Get-AsoJobOutcome $st; $j.Info.outcome = $oc.outcome; if ($oc.note) { $j.Info.summary = ((([string]$j.Info.summary).TrimEnd('.', ' ')) + $(if ($j.Info.summary) { ' - ' } else { '' }) + $oc.note).Trim() } } catch { $j.Info.outcome = '' }
        # results are kept per job: two runs finishing close together never show each other's rows
        if (-not [object]::ReferenceEquals($before, $script:LastApply)) { $script:ApplyById[[string]$j.Info.id] = $script:LastApply; while ($script:ApplyById.Count -gt 30) { $script:ApplyById.RemoveAt(0) } }
        if (-not $j.Info.quiet -and -not $j.Immediate -and -not $st.Failed) {
            $ls = [regex]::Replace([string]$j.Info.summary, 'eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,}', '[token removed]'); if ($ls.Length -gt 1500) { $ls = $ls.Substring(0, 1500) + '...' }
            Write-AsoLog "Job finished: $($j.Name) - $(if ($j.Info.outcome) { $j.Info.outcome } else { 'done' })$(if ($ls) { ': ' + $ls })" $(if ($j.Info.outcome -in 'partial', 'failed') { 'WARN' } else { 'INFO' })
        }
        if (-not $j.Info.quiet -or $st.Failed) { Add-AsoJobHistoryPersisted $j.Info; $script:JobHistory.Insert(0, $j.Info); if ($script:JobHistory.Count -gt 25) { $script:JobHistory.RemoveAt(25) } }
        if (@($script:ActiveJobs | Where-Object { -not $_.Info.quiet }).Count -eq 0) { $script:Progress.value = 0 }
    }
    Start-AsoQueuedJobs
    if ($script:ConsoleProc -and -not $script:ConsoleProc.HasExited -and $script:ConsoleStartedAt -and ((Get-Date) - $script:ConsoleStartedAt).TotalHours -ge 3) {
        # one hung background run (Azure baseline) must not hold up every other customer's queued run for ever
        Write-AsoLog "$($script:ConsoleCurTitle) did not finish within 3 hours - stopped, the next queued run starts" 'ERROR'
        try { $script:ConsoleProc.Kill($true) } catch { }
    }
    if ($script:ConsoleProc -and $script:ConsoleProc.HasExited) { $script:ConsoleLastStart = $script:ConsoleStartedAt; $script:ConsoleProc = $null; $script:ConsoleCurTitle = $null; if ($script:ConsoleOnExit) { $cb = $script:ConsoleOnExit; $script:ConsoleOnExit = $null; try { & $cb } catch { Write-AsoLog "Console exit hook: $($_.Exception.Message)" 'WARN' } } }
    if (-not $script:ConsoleProc -and $script:ConsoleQueue.Count -gt 0) {
        $task = $script:ConsoleQueue.Dequeue()
        try { $script:ConsoleCurTitle = $task.Title; $script:ConsoleStartedAt = Get-Date; $script:ConsoleProc = & $task.Action; $script:ConsoleOnExit = $task.OnExit; $script:QueueText = "Running: $($task.Title) ($($script:ConsoleQueue.Count) more queued)" }
        catch { $script:QueueText = "Failed to start $($task.Title): $($_.Exception.Message)"; Write-AsoLog "$($task.Title): $($_.Exception.Message)" 'ERROR' }
    } elseif (-not $script:ConsoleProc -and $script:QueueText -like 'Running*') { $script:QueueText = 'Console queue finished. Import the latest reports to see results on the dashboard.' }
    Invoke-AsoScheduler
    if (((Get-Date) - $script:TokCleanTick).TotalSeconds -ge 60) { $script:TokCleanTick = Get-Date
        # Azure runs that outlive their access token: while a run is alive its renewal file gets a newly issued token every 25 minutes; with no run alive the files are removed
        try {
            $rf = @(Get-ChildItem (Get-AsoSubDir 'tokens') -Filter 'azrenew-*.tok' -ErrorAction SilentlyContinue)
            if ($rf.Count) {
                $live = ($script:ConsoleProc -and -not $script:ConsoleProc.HasExited) -or @($script:ActiveJobs | Where-Object { $_.Name -like 'Azure remediation*' -or $_.Name -like 'Azure rollback*' }).Count
                foreach ($x in $rf) { if ((-not $live -and $x.CreationTime -lt (Get-Date).AddMinutes(-2)) -or $x.CreationTime -lt (Get-Date).AddHours(-4)) { Remove-Item -LiteralPath $x.FullName -Force -ErrorAction SilentlyContinue } }
                $due = @($rf | Where-Object { (Test-Path -LiteralPath $_.FullName) -and $_.LastWriteTime -lt (Get-Date).AddMinutes(-25) } | ForEach-Object { $_.FullName })
                if ($live -and $due.Count -and -not (Test-AsoJobRunning 'Azure run sign-in renewal')) { [void](Add-AsoWebJob -Quiet -Immediate -Name 'Azure run sign-in renewal' -Arguments @{ F = $due } -Script { Update-AsoAzRenewFiles @($AsoArgs.F) }) }
            }
        } catch { }
        try { @(Get-ChildItem (Get-AsoSubDir 'tokens') -Filter 'azrun-*.json' -ErrorAction SilentlyContinue) + @(Get-ChildItem (Get-AsoSubDir 'tokens') -Filter 'ipps-*.json' -ErrorAction SilentlyContinue) | Where-Object { $_.LastWriteTime -lt (Get-Date).AddMinutes(-10) } | Remove-Item -Force -ErrorAction SilentlyContinue } catch { } }
    $cfg = Get-AsoConfig; $iv = [int]$cfg.autoSync.intervalMinutes; if ($iv -lt 5) { $iv = 60 }
    if ($cfg.autoSync.enabled -ne $false -and ((Get-Date) - $script:SyncTick).TotalMinutes -ge $iv -and $script:ActiveJobs.Count -eq 0) { [void](Start-AsoSyncJob $false) }
}


# ---------- scheduler: keeps data fresh without the operator asking ----------
$script:TokCleanTick = [datetime]::MinValue; $script:AutoAssessed = @{}; $script:NewCustTick = [datetime]::MinValue; $script:NewAlerts = New-Object System.Collections.Generic.List[object]; $script:AlertSeq = 0; $script:AlertsText = ''
# background polls skip customers that refused the partner sign-in a moment ago (MFA / Conditional Access of that customer): no retry storm every 90 s
# ---- baseline check (read-only): compare customers with the ALSO baseline for their licence; scheduled and on demand ----
function Get-AsoBaselineHours { $h = 24; try { $b = (Get-AsoConfig).baselineCheck; if ($b -and $null -ne $b.hours) { $h = [double]$b.hours } } catch { }; $h }
function Start-AsoBaselineJob {
    param($Tenants, [switch]$Quiet)
    Add-AsoWebJob -Name 'Baseline check' -Quiet:$Quiet -Arguments @{ Tenants = @($Tenants) } -Script {
        $n = 0; $all = @($AsoArgs.Tenants)
        foreach ($t in $all) {
            $n++; Send-AsoMessage ("PROGRESS|{0}|Baseline check {1} of {2}: {3}" -f [int](100 * ($n - 1) / [math]::Max(1, $all.Count)), $n, $all.Count, $t.DisplayName)
            if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            try { $d = Save-AsoBaselineCheck -Tenant $t -Items @(Get-AsoBaselineItems -Tenant $t); [pscustomobject]@{ Tenant = $t.DisplayName; TenantId = $t.TenantId; New = [int]$d.counts.new; Open = ([int]$d.counts.missing + [int]$d.counts.different); Error = '' } }
            catch { $e = Get-AsoErrText $_; [void](Save-AsoBaselineCheck -Tenant $t -ErrorText $e); [pscustomobject]@{ Tenant = $t.DisplayName; TenantId = $t.TenantId; New = 0; Open = 0; Error = $e } }   # one customer failing never stops the others
        }
        Stop-AsoDemo
    } -OnDone { param($s) $script:FixQueueSummary = $null;
        $rows = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['TenantId'] }); $new = @($rows | Where-Object { $_.New -gt 0 }); $bad = @($rows | Where-Object { $_.Error })
        foreach ($b in $bad) { Write-AsoLog "Baseline check: $($b.Tenant) could not be read - $($b.Error)" 'WARN' }
        if ($new.Count) { $script:BaselineNotice = @{ seq = [int]$script:BaselineNotice.seq + 1; text = "$($new.Count) customer(s) have new deviations from the baseline: $((@($new | Select-Object -First 5 | ForEach-Object { $_.Tenant }) -join ', '))$(if ($new.Count -gt 5) { " and $($new.Count - 5) more" }). Open Remediation / Deployment > Baseline status and press Review and fix." }; [void](Send-AsoAlert -Kind 'baseline' -Customers @($new | ForEach-Object { [string]$_.Tenant }) -Count $new.Count) }
        "Baseline check: $($rows.Count) customer(s) checked, $(@($rows | Where-Object { $_.Open -gt 0 }).Count) with deviations, $($new.Count) with new ones$(if ($bad.Count) { ", $($bad.Count) could not be read" }). Nothing was changed."
    }
}
function Api-Baseline {
    $rows = foreach ($c in @(Get-AsoCustomers)) {
        $d = Get-AsoBaselineCheck $c; $cn = if ($d) { $d.counts } else { $null }
        [pscustomobject]@{ tenantId = [string]$c.TenantId; name = [string]$c.DisplayName; checkedUtc = $(if ($d) { ConvertTo-AsoIsoUtc $d.checkedUtc } else { '' }); error = $(if ($d) { [string]$d.error } else { '' })
            inPlace = $(if ($cn) { [int]$cn.inPlace } else { $null }); missing = $(if ($cn) { [int]$cn.missing } else { $null }); different = $(if ($cn) { [int]$cn.different } else { $null }); unreadable = $(if ($cn) { [int]$cn.unreadable } else { $null }); accepted = $(if ($cn) { [int]$cn.accepted } else { $null }); new = $(if ($cn) { [int]$cn.new } else { $null })
            items = $(if ($d) { @($d.items) } else { @() }); trend = $(try { $tr = Get-AsoBaselineTrend $c; if ($tr) { [string]$tr.text } else { '' } } catch { '' }) }
    }
    @{ ok = $true; rows = @($rows); hours = (Get-AsoBaselineHours); running = (Test-AsoJobRunning 'Baseline check') }
}
function Get-AsoQueueAzure($Tenant) {
    # failing controls of the last Azure baseline audit that the Azure remediation can fix by itself (stored result only - nothing is read from Azure here)
    try { @(Get-AsoAzurePlanRows @([string]$Tenant.TenantId) | Where-Object { $_.auto -and [int]$_.resources -gt 0 }) } catch { @() }
}
function Get-AsoQueuePurview($Tenant) {
    # Purview baseline areas (labels, DLP, retention) in which the last Purview assessment found no ALSO object, for customers whose licence covers the area. No result or not signed in = not in the queue (never a guess).
    try {
        $r = Get-AsoResult ([string]$Tenant.TenantId) 'Purview'; if (-not $r -or [string]$r.Status -eq 'Unavailable' -or -not @($r.Tables).Count) { return @() }
        $lic = Get-AsoPurviewLicence $Tenant; if (-not $lic -or -not $lic.eligible) { return @() }
        $has = { param($id, $col) $tb = @($r.Tables | Where-Object { $_.Id -eq $id })[0]; if (-not $tb) { return $null }; [bool]@($tb.Rows | Where-Object { [string]$_.$col -match '^(BP|E5-PS)-ALSO' }).Count }
        $out = @(); $l = & $has 'labels' 'Label'; $dl = & $has 'dlp' 'Policy'; $rt = & $has 'retention' 'Policy'
        if ($l -eq $false) { $out += 'Sensitivity labels' }
        if (-not $lic.labelsOnly) { if ($dl -eq $false) { $out += 'DLP policies' }; if ($rt -eq $false) { $out += 'Retention policies' } }
        $out
    } catch { @() }
}
function Api-BaselineQueue {
    $last = @{}; try { foreach ($e in ([object[]](Get-AsoChangeLog))) { $k = ([string]$e.tenantId).ToLowerInvariant(); if (-not $last.ContainsKey($k)) { $last[$k] = $e.utc } } } catch { }   # newest first: the first hit per customer is its newest change
    $docs = foreach ($c in @(Get-AsoCustomers)) { [pscustomobject]@{ Tenant = $c; Check = (Get-AsoBaselineCheck $c); LastChangeUtc = $last[([string]$c.TenantId).ToLowerInvariant()]; Azure = @(Get-AsoQueueAzure $c); Purview = @(Get-AsoQueuePurview $c) } }
    $q = Get-AsoBaselineQueue @($docs)
    $script:FixQueueSummary = @{ customers = [int]$q.customers; items = [int]$q.items }
    @{ ok = $true; rows = @($q.rows); customers = $q.customers; items = $q.items; policies = $q.policies; settings = $q.settings; azure = $q.azure; purview = $q.purview; notRead = $q.notRead; notChecked = $q.notChecked }
}
function Api-BaselineCheck($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    if (Test-AsoJobRunning 'Baseline check') { return New-AsoErr 'A baseline check is already running.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    $ns = New-AsoNeedScopes $t @('PolicyRead'); if ($ns) { return $ns }
    [void](Start-AsoBaselineJob $t); @{ ok = $true }
}
function Api-BaselineAccept($Body) {
    $c = Get-AsoCustomer ([string]$Body.tenantId); if (-not $c) { return New-AsoErr 'Unknown customer.' }
    $n = Set-AsoBaselineAccepted -Tenant $c -Keys @(@($Body.keys) | ForEach-Object { [string]$_ }) -On ([bool]$Body.on) -Note ([string]$Body.note)
    if ($n) { $script:FixQueueSummary = $null }
    if ($n) { Add-AsoLocalChange $(if ($Body.on) { 'Baseline deviations accepted' } else { 'Baseline deviations reopened' }) $c $n; Write-AsoLog "Baseline check: $n deviation(s) $(if ([bool]$Body.on) { 'accepted' } else { 'reported again' }) for $($c.DisplayName)." }
    @{ ok = $true; changed = $n; message = "$n item(s) $(if ([bool]$Body.on) { 'accepted - not reported again' } else { 'will be reported again' })." }
}
# ---------- start with Windows, in the background ----------
# A shortcut in the Startup folder of THIS Windows user (no administrator rights, nothing machine-wide) starts ALSecuro without a window at logon.
# It runs as the same user, so it reads the same DPAPI-protected read sign-ins; it never has a sign-in for changes (those live in memory only and need a person).
# While the shortcut exists, ALSecuro does not stop itself after the idle time, so the read-only schedules keep running. Quit in Settings still stops it.
function Get-AsoStartupLinkPath { if (-not $IsWindows) { return '' }; Join-Path ([Environment]::GetFolderPath('Startup')) 'ALSecuro (background).lnk' }
function Get-AsoStartupLinkSpec {
    $root = Get-AsoRoot; $ps = ''; try { $ps = [string](Get-Process -Id $PID).Path } catch { }
    @{ Target = $ps; Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $root 'Start-ALSecuro.ps1')`" -NoBrowser"; WorkDir = [string]$root
        Description = 'Starts ALSecuro without a window so its read-only checks and backups run. Remove it in ALSecuro > Settings.' }
}
function Test-AsoBackgroundOn { $p = Get-AsoStartupLinkPath; [bool]($p -and (Test-Path -LiteralPath $p)) }
function Get-AsoBackgroundView {
    $on = Test-AsoBackgroundOn; $current = $true
    if ($on) { try { $l = (New-Object -ComObject WScript.Shell).CreateShortcut((Get-AsoStartupLinkPath)); $sp = Get-AsoStartupLinkSpec; $current = ([string]$l.Arguments -eq $sp.Arguments -and [string]$l.TargetPath -ieq $sp.Target) } catch { $current = $false } }
    [pscustomobject]@{ available = [bool]$IsWindows; enabled = $on; current = $current; remember = [bool](Get-AsoLocalSetting 'rememberSignIns' $true); idleMinutes = (Get-AsoIdleMinutes) }
}
function Set-AsoBackground([bool]$On) {
    if (-not $IsWindows) { throw 'Starting with Windows needs Windows. On this operating system ALSecuro runs while you keep it open.' }
    $p = Get-AsoStartupLinkPath
    if (-not $On) { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }; Write-AsoLog 'Start with Windows: switched off (the shortcut in your Startup folder was removed)'; return }
    $sp = Get-AsoStartupLinkSpec; if (-not $sp.Target -or -not (Test-Path -LiteralPath $sp.Target)) { throw 'The PowerShell program that runs ALSecuro could not be found, so the shortcut was not created.' }
    $l = (New-Object -ComObject WScript.Shell).CreateShortcut($p)
    $l.TargetPath = $sp.Target; $l.Arguments = $sp.Arguments; $l.WorkingDirectory = $sp.WorkDir; $l.Description = $sp.Description; $l.WindowStyle = 7; $l.Save()
    if (-not (Test-Path -LiteralPath $p)) { throw 'Windows did not create the shortcut in your Startup folder.' }
    Write-AsoLog 'Start with Windows: switched on (a shortcut in your Startup folder starts ALSecuro without a window at logon)'
}

# ---------- alerts ----------
function Save-AsoNotifyLast($Kind, $Windows, $Teams, $Webhook) {
    $ch = { param($r) if ($null -eq $r) { $null } else { [ordered]@{ ok = [bool]$r.ok; status = [int]$r.status; error = [string]$r.error } } }
    try { Save-AsoJson -Object ([ordered]@{ utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); kind = [string]$Kind; title = [string](Get-AsoNotifyKinds)[[string]$Kind]; windows = $Windows; teams = (& $ch $Teams); webhook = (& $ch $Webhook) }) -Path (Get-AsoNotifyLastFile) -Depth 3 } catch { }
    $parts = @(); if ($null -ne $Windows) { $parts += "Windows notification $(if ($Windows) { 'shown' } else { 'not shown' })" }
    foreach ($x in @(@('Teams', $Teams), @('webhook', $Webhook))) { if ($null -ne $x[1]) { $parts += "$($x[0]) $(if ($x[1].ok) { 'delivered' } else { 'failed - ' + [string]$x[1].error })" } }
    Write-AsoLog "Alert ($Kind): $($parts -join '; ')" $(if (@($Teams, $Webhook | Where-Object { $_ -and -not $_.ok }).Count) { 'WARN' } else { 'INFO' })
}
function Send-AsoAlert {
    <# Sends one alert to the channels switched on in Settings. Customer names and a count only. Returns $false when no channel is on. Never throws. #>
    param([string]$Kind, [string[]]$Customers = @(), [int]$Count = 0)
    try {
        $cfg = Get-AsoNotifyConfig; if (-not ($cfg.Windows -or $cfg.Teams -or $cfg.Webhook)) { return $false }
        $msg = New-AsoNotifyMessage -Kind $Kind -Customers $Customers -Count $Count -Version (Get-AsoLocalVersion)
        $win = $null; if ($cfg.Windows) { $win = [bool](Send-AsoWindowsNotification $msg.Title $msg.Text) }
        if (-not ($cfg.Teams -or $cfg.Webhook)) { Save-AsoNotifyLast $Kind $win $null $null; return $true }
        # the two web requests run in a job, so a slow server never holds up the window. The addresses stay in memory.
        [void](Add-AsoWebJob -Quiet -Immediate -Name 'Alert' -Arguments @{ Kind = $Kind; Win = $win; Teams = $cfg.Teams; Webhook = $cfg.Webhook; TeamsBody = $msg.Teams; WebhookBody = $msg.Webhook } -Script {
                if ($AsoArgs.Teams) { $r = Send-AsoNotifyHttp -Url $AsoArgs.Teams -Json $AsoArgs.TeamsBody; [pscustomobject]@{ AlertChannel = 'teams'; ok = $r.ok; status = $r.status; error = $r.error } }
                if ($AsoArgs.Webhook) { $r = Send-AsoNotifyHttp -Url $AsoArgs.Webhook -Json $AsoArgs.WebhookBody; [pscustomobject]@{ AlertChannel = 'webhook'; ok = $r.ok; status = $r.status; error = $r.error } }
            } -OnDone { param($s, $j)
                $o = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['AlertChannel'] })
                Save-AsoNotifyLast $j.Arguments.Kind $j.Arguments.Win (@($o | Where-Object { $_.AlertChannel -eq 'teams' })[0]) (@($o | Where-Object { $_.AlertChannel -eq 'webhook' })[0]); '' })
        $true
    } catch { Write-AsoLog "Alert ($Kind) could not be sent: $($_.Exception.Message)" 'WARN'; $false }
}
function Invoke-AsoChangeLogWatch($Now) {
    # once a day the hash chain of the change log is re-computed; a break is logged and alerted once (again only when it changes)
    if (($Now - $script:ChangeLogWatchTick).TotalHours -lt 24) { return }; $script:ChangeLogWatchTick = $Now
    $r = Test-AsoChangeLog; $sig = if ($r.ok) { '' } else { "$($r.firstBad)|$($r.reason)" }; $seen = [string](Get-AsoLocalSetting 'changeLogAlerted' '')
    if ($sig -eq $seen) { return }
    if ($sig) { Write-AsoLog "Change log: the daily check failed at entry $($r.firstBad) - $($r.reason)" 'WARN'; [void](Send-AsoAlert -Kind 'changelog' -Count 1) }
    Set-AsoLocalSetting 'changeLogAlerted' $sig
}
function Add-AsoLocalChange([string]$Kind, $Customer = $null, [int]$Count = 1, [string]$Initiator = '') {
    try { [void](Add-AsoChangeLogEntry -Kind $Kind -TenantId ([string]$Customer.TenantId) -Customer $(if ($Customer) { [string]$Customer.DisplayName } else { 'ALSecuro settings' }) -Counts @{ Updated = $Count } -Initiator $Initiator) }
    catch { Write-AsoLog "Change log: local setting change could not be recorded: $($_.Exception.Message)" 'ERROR' }
}
function Api-NotifySet($Body) {
    $a = @{}; $what = @()
    if ($Body -and $null -ne $Body.windows) { $a.Windows = [bool]$Body.windows; $what += "Windows notification $(if ($a.Windows) { 'on' } else { 'off' })" }
    foreach ($k in 'teams', 'webhook') { if ($Body -and $null -ne $Body.$k) { $v = ([string]$Body.$k).Trim(); $a[$(if ($k -eq 'teams') { 'Teams' } else { 'Webhook' })] = $v; $what += "$k address $(if ($v) { 'set' } else { 'removed' })" } }
    if (-not $a.Count) { return @{ ok = $false; error = 'Nothing to change.' } }
    $before = Get-AsoNotifyConfig
    try { Set-AsoNotifyConfig @a } catch { return @{ ok = $false; error = [string]$_.Exception.Message } }
    $after = Get-AsoNotifyConfig
    if (@('Windows', 'Teams', 'Webhook' | Where-Object { $before[$_] -cne $after[$_] }).Count) { Add-AsoLocalChange 'Alert settings updated' }
    Write-AsoLog "Alert settings changed: $($what -join ', ')"   # never the address itself
    $msg = "Saved: $($what -join ', ')."; if (-not $IsWindows -and ($a.ContainsKey('Teams') -or $a.ContainsKey('Webhook'))) { $msg += ' On this operating system the address is kept until ALSecuro closes (it cannot be stored encrypted here).' }
    @{ ok = $true; message = $msg; notify = (Get-AsoNotifyView) }
}
function Api-NotifyTest {
    if (-not (Send-AsoAlert -Kind 'test')) { return @{ ok = $false; error = 'No alert channel is switched on. Switch on the Windows notification or set an address first.' } }
    @{ ok = $true; message = 'Test alert sent. The result is shown under "Last alert" in a few seconds.' }
}
function Api-BackgroundSet($Body) {
    $before = Get-AsoBackgroundView
    try { Set-AsoBackground ([bool]$Body.enabled) } catch { return @{ ok = $false; error = [string]$_.Exception.Message } }
    if ($before.enabled -ne [bool]$Body.enabled -or ($Body.enabled -and -not $before.current)) { Add-AsoLocalChange $(if ($Body.enabled) { 'Background startup enabled' } else { 'Background startup disabled' }) }
    @{ ok = $true; message = $(if ($Body.enabled) { 'ALSecuro now starts with Windows, without a window, and keeps running. Open it any time with Start.cmd.' } else { 'ALSecuro no longer starts with Windows.' }); background = (Get-AsoBackgroundView) }
}

# ---------- protected customers (a soft guard on this PC) ----------
# A protected customer cannot be changed until its name has been typed; that opens it for 15 minutes on this PC. It guards against the wrong tick in a long list.
# It is not an access control: what a technician may do is decided by the GDAP roles in Partner Center.
function Get-AsoProtectedIds { @(@(Get-AsoLocalSetting 'protectedCustomers' @()) | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $_ -match '^[0-9a-f\-]{36}$' } | Select-Object -Unique) }
function Test-AsoProtected($Tenant) { [bool]($Tenant -and ([string]$Tenant.TenantId).ToLowerInvariant() -in (Get-AsoProtectedIds)) }
# ---- read-only mode: a switch on this computer that refuses every request that would change a customer. Reading, previews, backups and reports keep working. ----
# It is a safety switch (for new colleagues, demos, a PC used only for reviews), not access control: whoever can open Settings can switch it off.
function Test-AsoReadOnlyMode { [bool](Get-AsoLocalSetting 'readOnlyMode' $false) }
$script:ReadOnlyAlways = @('writesignin', 'azurewritesignin', 'gdap/consentwrite')   # sign-ins and approvals that only exist for changes
$script:ReadOnlyUnlessPreview = @('tsettings/apply', 'drift/revert', 'mde/import', 'history/undo', 'pim/authcontext', 'purview/run', 'purview/remove', 'tenant/delete', 'breakglass/setup', 'breakglass/groups', 'clone/apply', 'undo', 'pkg/apply', 'fix/apply')
function Test-AsoReadOnlyGuard([string]$Method, [string]$Path, $Body) {
    <# $null when the request may run, else the refusal. A preview (dry / whatIf) of a change route is allowed - it only reads. #>
    if ($Method -ne 'POST' -or -not (Test-AsoReadOnlyMode)) { return $null }
    $preview = $false; try { $preview = ([bool]$Body.dry -or [bool]$Body.whatIf) } catch { }
    $block = ($Path -in $script:ReadOnlyAlways) -or ($Path -in $script:ReadOnlyUnlessPreview -and -not $preview)
    if (-not $block) {
        try {
            if ($Path -eq 'azure' -and [string]$Body.what -in 'Remediate', 'Rollback' -and -not $preview) { $block = $true }
            elseif ($Path -eq 'partner/azure' -and [bool]$Body.write) { $block = $true }
            elseif ($Path -eq 'fixrule/set' -and [bool]$Body.enabled) { $block = $true }
        } catch { }
    }
    if (-not $block) { return $null }
    @{ ok = $false; readOnly = $true; error = 'ALSecuro is in read-only mode on this computer: reading, previews, backups and reports work, changes to customers are switched off. To change customers, switch it off under Settings > Read-only mode. Nothing was changed.' }
}
function Api-ReadOnlySet($Body) {
    $on = [bool]$Body.on
    if ($on -eq (Test-AsoReadOnlyMode)) { return @{ ok = $true; readOnly = $on; message = $(if ($on) { 'Read-only mode is already on.' } else { 'Read-only mode is already off.' }) } }
    if (-not $on -and -not $Body.confirmed) { return New-AsoNeedConfirm 'Switch read-only mode off? After that, changes to customers are possible again on this computer (each still needs its own sign-in for changes and confirmation).' }
    Set-AsoLocalSetting 'readOnlyMode' $on
    Add-AsoLocalChange $(if ($on) { 'Read-only mode enabled' } else { 'Read-only mode disabled' })
    if ($on) {
        $n = 0; try { $n = [int](Disconnect-AsoWrite) } catch { }   # sign-ins for changes are ended at once
        Write-AsoLog "Read-only mode switched ON on this computer ($n sign-in(s) for changes ended)"
        return @{ ok = $true; readOnly = $true; message = "Read-only mode is on. Changes to customers are refused$(if ($n) { "; $n sign-in(s) for changes were ended" })." }
    }
    Write-AsoLog 'Read-only mode switched OFF on this computer' 'WARN'
    @{ ok = $true; readOnly = $false; message = 'Read-only mode is off.' }
}

function Test-AsoProtectedGuard($Tenants) {
    <# $null when every customer may be changed now, else the refusal that names the first protected customer that is not unlocked. #>
    $ids = @(Get-AsoProtectedIds); if (-not $ids.Count) { return $null }
    foreach ($t in @($Tenants | Where-Object { $_ })) {
        $tid = ([string]$t.TenantId).ToLowerInvariant(); if ($tid -notin $ids) { continue }
        $u = $script:ProtectUnlock[$tid]; if ($u -and ((Get-Date) - [datetime]$u).TotalMinutes -lt 15) { continue }
        return @{ ok = $false; needsUnlock = $true; tenantId = [string]$t.TenantId; name = [string]$t.DisplayName; error = "'$($t.DisplayName)' is a protected customer. Type its name to allow changes for 15 minutes (Security info > Team and protected customers > Unlock). Nothing was changed." }
    }
    $null
}
function Api-ProtectSet($Body) {
    $c = Get-AsoCustomer ([string]$Body.tenantId); if (-not $c) { return New-AsoErr 'Unknown customer.' }
    $tid = ([string]$c.TenantId).ToLowerInvariant(); $ids = @(Get-AsoProtectedIds)
    if ([bool]$Body.on) { if ($tid -notin $ids) { Set-AsoLocalSetting 'protectedCustomers' @($ids + $tid); Add-AsoLocalChange 'Customer protection enabled' $c; Write-AsoLog "Protected customer: '$($c.DisplayName)' is now protected (its name must be typed before a change)" }; return @{ ok = $true; message = "'$($c.DisplayName)' is protected: its name must be typed before a change." } }
    if ($tid -notin $ids) { return @{ ok = $true; message = 'This customer was not protected.' } }
    if (([string]$Body.typed).Trim() -cne ([string]$c.DisplayName).Trim()) { return New-AsoErr 'The name does not match exactly. The customer stays protected.' }
    Set-AsoLocalSetting 'protectedCustomers' @($ids | Where-Object { $_ -ne $tid }); $script:ProtectUnlock.Remove($tid); Add-AsoLocalChange 'Customer protection removed' $c; Write-AsoLog "Protected customer: protection removed from '$($c.DisplayName)'"
    @{ ok = $true; message = "'$($c.DisplayName)' is no longer protected." }
}
function Api-ProtectUnlock($Body) {
    $c = Get-AsoCustomer ([string]$Body.tenantId); if (-not $c -or -not (Test-AsoProtected $c)) { return New-AsoErr 'This customer is not protected.' }
    if (([string]$Body.typed).Trim() -cne ([string]$c.DisplayName).Trim()) { return New-AsoErr 'The name does not match exactly. Nothing was unlocked.' }
    $script:ProtectUnlock[([string]$c.TenantId).ToLowerInvariant()] = Get-Date; Write-AsoLog "Protected customer: '$($c.DisplayName)' unlocked for changes for 15 minutes"
    @{ ok = $true; message = "'$($c.DisplayName)' can be changed for 15 minutes." }
}

# ---------- team folder ----------
function Get-AsoTeamPublishDoc {
    <# What this PC shares: status numbers and its change log. Read from local files only. #>
    $base = foreach ($c in @(Get-AsoCustomers)) { $d = Get-AsoBaselineCheck $c; if (-not $d) { continue }
        [pscustomobject]@{ tenantId = [string]$c.TenantId; name = [string]$c.DisplayName; checkedUtc = (ConvertTo-AsoIsoUtc $d.checkedUtc); open = $(if ($d.counts) { [int]$d.counts.missing + [int]$d.counts.different } else { 0 }); new = $(if ($d.counts) { [int]$d.counts.new } else { 0 }); accepted = $(if ($d.counts) { [int]$d.counts.accepted } else { 0 }); notRead = [bool][string]$d.error } }
    $bk = @((Api-BackupStatus).rows | Where-Object { $_.last -or $_.error } | ForEach-Object { [pscustomobject]@{ tenantId = $_.tenantId; name = $_.name; last = $_.last; kind = $_.kind; failed = [bool]$_.error; outside = $_.outside } })
    $q = @((Api-BaselineQueue).rows | ForEach-Object { [pscustomobject]@{ tenantId = $_.tenantId; name = $_.name; policies = $_.policies; settings = $_.settings; azure = $_.azure; purview = $_.purview } })
    $prot = @(Get-AsoProtectedIds | ForEach-Object { $c = Get-AsoCustomer $_; if ($c) { [string]$c.DisplayName } })
    New-AsoTeamDoc -Version (Get-AsoLocalVersion) -Baseline @($base) -Backups $bk -Queue $q -ChangeLines ([string[]](Read-AsoChangeLogLines)) -ChangeHead (Read-AsoJson (Get-AsoChangeLogHeadFile)) -Protected $prot
}
function Start-AsoTeamPublish {
    <# Writes this PC's file into the team folder (in a quiet job: a slow share never holds up the window). $false when no folder is set. #>
    $folder = Get-AsoTeamFolder; if (-not $folder) { return $false }
    if (Test-AsoJobRunning 'Team folder') { return $true }
    $doc = Get-AsoTeamPublishDoc
    [void](Add-AsoWebJob -Quiet -Immediate -Name 'Team folder' -Arguments @{ Folder = $folder; Id = (Get-AsoTeamId); Doc = $doc } -Script {
            try { [void](Write-AsoTeamFile -Folder $AsoArgs.Folder -Id $AsoArgs.Id -Doc $AsoArgs.Doc); [pscustomobject]@{ TeamPublish = $true; ok = $true; error = '' } }
            catch { [pscustomobject]@{ TeamPublish = $true; ok = $false; error = [string]$_.Exception.Message } }
        } -OnDone { param($s) $x = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['TeamPublish'] })[0]; $ok = [bool]($x -and $x.ok); $err = if ($x) { [string]$x.error } else { [string]$s.Error }
            if (-not $ok -and (-not $script:TeamLast -or $script:TeamLast.ok)) { Write-AsoLog "Team folder: this PC's status could not be written - $err" 'WARN' }   # once, not every 15 minutes
            $script:TeamLast = @{ utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); ok = $ok; error = $err }; '' })
    $true
}
function Get-AsoTeamView {
    $prot = @(Get-AsoProtectedIds | ForEach-Object { $c = Get-AsoCustomer $_; if ($c) { $u = $script:ProtectUnlock[$_]; [pscustomobject]@{ tenantId = [string]$c.TenantId; name = [string]$c.DisplayName; unlocked = [bool]($u -and ((Get-Date) - [datetime]$u).TotalMinutes -lt 15) } } })
    [pscustomobject]@{ folder = (Get-AsoTeamFolder); id = (Get-AsoTeamId); last = $script:TeamLast; protected = $prot }
}
function Api-TeamSet($Body) {
    $f = ([string]$Body.folder).Trim()
    $old = Get-AsoTeamFolder
    if (-not $f) { Set-AsoLocalSetting 'teamFolder' ''; if ($old) { Add-AsoLocalChange 'Team folder disabled' }; $script:TeamLast = $null; Write-AsoLog 'Team folder: switched off (the file this PC wrote stays in the folder until you delete it)'; return @{ ok = $true; message = 'The team folder is off. This PC no longer writes its status there.'; team = (Get-AsoTeamView) } }
    $why = Test-AsoTeamFolder $f; if ($why) { return New-AsoErr $why }
    Set-AsoLocalSetting 'teamFolder' ([IO.Path]::GetFullPath($f).TrimEnd('\', '/')); $script:TeamLast = $null; $script:TeamTick = Get-Date
    if ($old -ine (Get-AsoTeamFolder)) { Add-AsoLocalChange 'Team folder changed' }
    Write-AsoLog 'Team folder: set (this PC writes its status and change log there every 15 minutes)'; [void](Start-AsoTeamPublish)
    @{ ok = $true; message = 'Team folder set. This PC writes its status there now and then every 15 minutes.'; team = (Get-AsoTeamView) }
}
function Api-TeamPublish { if (-not (Start-AsoTeamPublish)) { return New-AsoErr 'Set a team folder first.' }; $script:TeamTick = Get-Date; @{ ok = $true; message = 'This PC''s status is being written to the team folder.' } }
function Api-TeamRead {
    $folder = Get-AsoTeamFolder; if (-not $folder) { return New-AsoErr 'Set a team folder first.' }
    Start-AsoAsync 'Team view' { foreach ($x in @(Read-AsoTeamFolder -Folder $AsoArgs.Folder)) { $x } } @{ Folder = $folder }
}

# ---------- approved fix rule ----------
function Get-AsoFixRuleView {
    $r = Get-AsoFixRule; $g = @(Get-AsoManualGroups | ForEach-Object { [pscustomobject]@{ id = [string]$_.id; name = [string]$_.name; members = @($_.members).Count } })
    $status = if (-not $r.enabled) { 'Off.' } elseif ($r.stopped) { "Stopped: $($r.stopReason)" } elseif (-not @($r.families).Count) { 'No kind of policy is approved.' }
    elseif ([string]$r.scope -ne 'all' -and -not @($g | Where-Object { $_.id -eq [string]$r.scope }).Count) { 'The group of this rule no longer exists - the rule does nothing until you choose the customers again.' }
    elseif (-not $r.pilotUtc) { 'Approved. The first run is for one customer (the pilot); the others follow when it had no failure. It runs while a sign-in for changes is active.' }
    else { 'Approved. Runs while a sign-in for changes is active.' }
    [pscustomobject]@{ enabled = $r.enabled; families = @($r.families); scope = $r.scope; approvedUtc = $r.approvedUtc; approvedBy = $r.approvedBy; pilotUtc = $r.pilotUtc; stopped = $r.stopped; stopReason = $r.stopReason; last = $r.last; status = $status
        allFamilies = @(Get-AsoFixRuleFamilies); groups = $g; types = @(Get-AsoFixRuleTypes) }
}
function Api-FixRuleSet($Body) {
    $r = Get-AsoFixRule
    if (-not [bool]$Body.enabled) {
        if ($r.enabled) { $r.enabled = $false; Save-AsoFixRule $r; Add-AsoLocalChange 'Automatic fix rule disabled'; Write-AsoLog 'Approved fix rule: switched off' }
        return @{ ok = $true; message = 'The approved fix rule is off. Nothing runs by itself.'; rule = (Get-AsoFixRuleView) }
    }
    $ok = @(Get-AsoFixRuleFamilies | ForEach-Object { $_.id }); $fam = @(@($Body.families) | ForEach-Object { [string]$_ } | Where-Object { $_ -in $ok } | Select-Object -Unique)
    if (-not $fam.Count) { return New-AsoErr 'Tick at least one kind of policy.' }
    $scope = [string]$Body.scope; if (-not $scope) { $scope = 'all' }
    $grp = $null; if ($scope -ne 'all') { $grp = @(Get-AsoManualGroups | Where-Object { [string]$_.id -eq $scope })[0]; if (-not $grp) { return New-AsoErr 'This group no longer exists - choose the customers again.' } }
    $who = if ($grp) { "the $(@($grp.members).Count) customer(s) of the group '$($grp.name)'" } else { 'ALL customers' }
    if (-not (Test-AsoConfirmed $Body 'APPROVE')) {
        return New-AsoNeedConfirm -Typed 'APPROVE' "Approve this rule? Missing baseline policies of these kinds are then CREATED without asking you again, for ${who}: $($fam -join ', '). They are created unassigned (nothing reaches a device until you assign them). The rule runs only while a sign-in for changes is active, starts with one customer (the pilot), stops at the first failure, writes a restore point (Undo) and a change-log entry. It never deletes, never changes an existing policy and never touches Conditional Access or tenant-wide settings."
    }
    $r.enabled = $true; $r.families = $fam; $r.scope = $scope; $r.approvedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); $r.approvedBy = [string][Environment]::UserName
    $r.pilotTenantId = ''; $r.pilotUtc = ''; $r.stopped = $false; $r.stopReason = ''; $r.attempted = @{}   # a new approval starts with a new pilot
    Save-AsoFixRule $r; $script:FixRuleTick = Get-Date
    Add-AsoLocalChange 'Automatic fix rule approved'
    Write-AsoLog "Approved fix rule: approved by $($r.approvedBy) for $who - $($fam -join ', ')"
    @{ ok = $true; message = 'Rule approved. It runs while a sign-in for changes is active, starting with one customer.'; rule = (Get-AsoFixRuleView) }
}
function Api-FixRuleResume {
    $r = Get-AsoFixRule; if (-not $r.stopped) { return @{ ok = $true; message = 'The rule is not stopped.'; rule = (Get-AsoFixRuleView) } }
    $r.stopped = $false; $r.stopReason = ''; $r.pilotTenantId = ''; $r.pilotUtc = ''; Save-AsoFixRule $r   # after a stop the next run is a pilot again; customers already tried wait for their next baseline check
    Add-AsoLocalChange 'Automatic fix rule resumed'
    Write-AsoLog 'Approved fix rule: resumed (the next run is a pilot for one customer)'
    @{ ok = $true; message = 'Resumed. The next run is for one customer again.'; rule = (Get-AsoFixRuleView) }
}
function Invoke-AsoFixRuleSchedule($Now) {
    # every 5 minutes: only with an approved rule, with nothing else running, with nobody working in a change window, and only for customers with a live sign-in for changes
    if (($Now - $script:FixRuleTick).TotalMinutes -lt 5) { return }; $script:FixRuleTick = $Now
    if (Test-AsoReadOnlyMode) { return }   # read-only mode: nothing is fixed by itself
    $rule = Get-AsoFixRule; if (-not $rule.enabled -or $rule.stopped -or -not @($rule.families).Count) { return }
    if (@($script:ActiveJobs | Where-Object { -not ($_.Info -and $_.Info.quiet) }).Count -or (Test-AsoJobRunning 'Approved fix rule')) { return }
    if ($script:LastChangeRequest -and ($Now - $script:LastChangeRequest).TotalMinutes -lt 10) { return }
    $live = @{}; foreach ($c in @(Get-AsoCustomers)) { if ($c.Source -eq 'Demo' -or (Test-AsoSignedIn -Tenant $c -Client GraphWrite)) { $live[([string]$c.TenantId).ToLowerInvariant()] = $c } }
    if (-not $live.Count) { return }
    $sel = Select-AsoFixRuleWork -Rule $rule -QueueRows @((Api-BaselineQueue).rows) -Groups @(Get-AsoManualGroups)   # returns one array: filter it in a second step, not in the same pipeline
    $work = @(@($sel) | Where-Object { $_ -and $live.ContainsKey(([string]$_.tenantId).ToLowerInvariant()) })
    if (-not $work.Count) { return }
    $pilot = -not $rule.pilotUtc; $go = @(); $dirty = $false
    foreach ($w in @($work | Select-Object -First $(if ($pilot) { 1 } else { 10 }))) {
        $t = $live[([string]$w.tenantId).ToLowerInvariant()]; if ((Test-AsoTenantBlocked $t) -or (Test-AsoProtected $t)) { continue }   # a protected customer is never changed by the rule, unlocked or not
        # the same check a manual deployment makes. Not ready (the sign-in does not carry the permission): left alone until the next baseline check - never a prompt, never a retry loop
        if ($t.Source -ne 'Demo' -and (New-AsoNeedWrite @($t) @($w.types) -SessionOnly)) { $rule.attempted[([string]$w.tenantId).ToLowerInvariant()] = [string]$w.checkedUtc; $dirty = $true; continue }
        $go += @{ Tenant = $t; Work = $w }
    }
    if ($dirty) { Save-AsoFixRule $rule }
    if (-not $go.Count) { return }
    Write-AsoLog "Approved fix rule: $(if ($pilot) { 'pilot run' } else { 'run' }) for $($go.Count) customer(s) - $((@($go | ForEach-Object { $_.Tenant.DisplayName }) -join ', '))"
    [void](Add-AsoWebJob -Name 'Approved fix rule' -Arguments @{ Work = $go; Pilot = $pilot; Stop = [hashtable]::Synchronized(@{ stop = $false }) } -Script {
            $halt = New-AsoRunHalt
            foreach ($w in @($AsoArgs.Work)) {
                $t = $w.Tenant
                if ($halt.Halt) { [pscustomobject]@{ Type = 'Deployment'; Name = "Approved items for $($t.DisplayName)"; Action = ''; Outcome = 'Skipped'; Detail = 'Not started: the run was stopped because 3 customers in a row failed completely.'; TenantId = $t.TenantId; Tenant = $t.DisplayName; Id = '' }; continue }
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                Send-AsoMessage "Approved fix rule: $($t.DisplayName)"
                try { $r = @(Invoke-AsoFixRuleTenant -Tenant $t -Keys @($w.Work.keys) -Families @($w.Work.families) -StopFlag $AsoArgs.Stop -OnProgress { param($m) Send-AsoMessage $m }) }
                catch { $r = @([pscustomobject]@{ Type = 'Deployment'; Name = "Approved items for $($t.DisplayName)"; Action = ''; Outcome = 'Failed'; Detail = "Stopped for this customer: $(Get-AsoErrText $_)"; TenantId = $t.TenantId; Tenant = $t.DisplayName; Id = '' }) }
                if (-not $r.Count) { $r = @([pscustomobject]@{ Type = 'Deployment'; Name = "Approved items for $($t.DisplayName)"; Action = ''; Outcome = 'Skipped'; Detail = 'Nothing to do: the approved items are no longer missing.'; TenantId = $t.TenantId; Tenant = $t.DisplayName; Id = '' }) }
                foreach ($x in $r) { Write-AsoLog "Approved fix rule $($t.DisplayName): $($x.Type)/$($x.Name) -> $($x.Outcome) $($x.Detail)" }
                Step-AsoRunHalt $halt ([string]$t.TenantId) $r
                $r
            }
            Stop-AsoDemo } -OnDone { param($s, $j) Complete-AsoFixRuleRun @($s.Output) $j $s })
}
function Complete-AsoFixRuleRun($Output, $Job, $State = $null) {
    <# The run has finished: change log, what was tried, pilot / stop, alerts. Returns the summary line. #>
    $rows = @($Output | Where-Object { $_ -and $_.PSObject.Properties['Outcome'] }); $script:FixQueueSummary = $null
    Add-AsoChangeLogRun 'Deploy (automatic rule)' $rows $Job $null $State
    $rule = Get-AsoFixRule; $done = @(); $failed = @(); $created = 0
    foreach ($w in @($Job.Arguments.Work)) {
        $tid = ([string]$w.Tenant.TenantId).ToLowerInvariant(); $rule.attempted[$tid] = [string]$w.Work.checkedUtc
        $mine = @($rows | Where-Object { ([string]$_.TenantId).ToLowerInvariant() -eq $tid })
        $nOk = @($mine | Where-Object { $_.Outcome -notin 'Failed', 'Skipped' }).Count; $created += $nOk
        if (@($mine | Where-Object { $_.Outcome -eq 'Failed' }).Count) { $failed += [string]$w.Tenant.DisplayName } elseif ($nOk) { $done += [string]$w.Tenant.DisplayName }
    }
    if ($Job.Arguments.Pilot -and $done.Count -and -not $failed.Count) { $rule.pilotUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); $rule.pilotTenantId = [string]$Job.Arguments.Work[0].Tenant.TenantId }
    $wasStopped = [bool]$rule.stopped
    if ($failed.Count) { $rule.stopped = $true; $rule.stopReason = "items failed for $($failed.Count) customer(s) ($((@($failed | Select-Object -First 5)) -join ', ')). Look at the activity log and at Undo, then press Resume." }
    $rule.last = [ordered]@{ utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); customers = @($Job.Arguments.Work).Count; created = $created; failedCustomers = $failed.Count; pilot = [bool]$Job.Arguments.Pilot }
    Save-AsoFixRule $rule
    if (-not $wasStopped -and $rule.stopped) { Add-AsoLocalChange 'Automatic fix rule stopped' $null 1 'system' }
    if ($done.Count) { [void](Send-AsoAlert -Kind 'rule' -Customers $done -Count $done.Count); $script:BaselineNotice = @{ seq = [int]$script:BaselineNotice.seq + 1; text = "Approved fix rule: $created missing policy item(s) were created (unassigned) for $($done.Count) customer(s): $((@($done | Select-Object -First 5)) -join ', '). Restore points are under Undo." } }
    if ($failed.Count) { Write-AsoLog "Approved fix rule stopped: $($rule.stopReason)" 'WARN'; [void](Send-AsoAlert -Kind 'ruleStopped' -Customers $failed -Count $failed.Count) }
    "Approved fix rule$(if ($Job.Arguments.Pilot) { ' (pilot)' }): $created item(s) created for $($done.Count) customer(s)$(if ($failed.Count) { ", failed for $($failed.Count) - the rule is stopped" })."
}

function Invoke-AsoBaselineSchedule($Now) {
    # every N hours (config baselineCheck.hours, 0 = off), only while nothing else runs, oldest check first, at most 10 customers per round
    $h = Get-AsoBaselineHours; if ($h -le 0 -or ($Now - $script:BaselineTick).TotalMinutes -lt 15) { return }
    if (@($script:ActiveJobs | Where-Object { $_.Name -like 'Assessment*' -or -not ($_.Info -and $_.Info.quiet) }).Count -or (Test-AsoJobRunning 'Baseline check')) { return }
    $script:BaselineTick = $Now
    $due = @(Get-AsoLiveTenants | ForEach-Object { $d = Get-AsoBaselineCheck $_; $at = [datetime]::MinValue; try { if ($d -and $d.triedUtc) { $at = ([datetime]$d.triedUtc).ToUniversalTime() } } catch { }; [pscustomobject]@{ T = $_; At = $at } } | Where-Object { ($Now.ToUniversalTime() - $_.At).TotalHours -ge $h } | Sort-Object At | Select-Object -First 10 | ForEach-Object { $_.T })
    $due = @($due | Where-Object { -not (New-AsoNeedScopes @($_) @('PolicyRead')) })   # never asks for a sign-in or an approval by itself
    if ($due.Count) { Write-AsoLog "Baseline check (scheduled, read-only): $($due.Count) customer(s)"; [void](Start-AsoBaselineJob $due -Quiet) }
}
function Get-AsoBackupSchedule {
    # config backupSchedule: days between scheduled backups per customer (0 = off) and how many scheduled backups are kept
    $d = 7; $k = 12; try { $b = (Get-AsoConfig).backupSchedule; if ($b) { if ($null -ne $b.days) { $d = [double]$b.days }; if ($null -ne $b.keep) { $k = [int]$b.keep } } } catch { }
    if ($k -lt 1) { $k = 1 }; @{ Days = $d; Keep = $k }
}
function Get-AsoBackupDue($Tenant, [datetime]$Now, [double]$Days) {
    <# When the next scheduled backup of a customer is due: N days after its newest backup (made by hand or scheduled). A failed try waits 6 hours. Returns Due (bool) and NextUtc. #>
    $f = $null; try { $f = @(Get-AsoBackupFileList $Tenant | Sort-Object LastWriteTime -Descending)[0] } catch { }
    $next = if ($f) { ([datetime]$f.LastWriteTime).ToUniversalTime().AddDays($Days) } else { [datetime]::MinValue }
    $st = Get-AsoBackupScheduleState $Tenant
    if ($st -and [string]$st.error -and $st.lastTriedUtc) { try { $retry = ([datetime]$st.lastTriedUtc).ToUniversalTime().AddHours(6); if ($retry -gt $next) { $next = $retry } } catch { } }
    @{ Due = ($Now.ToUniversalTime() -ge $next); NextUtc = $next; Last = $f; State = $st }
}
# ---- Health check: break-glass accounts and GDAP end dates (read-only, src/Packages/Health.ps1) ----
$script:HealthTick = [datetime]::MinValue
function Start-AsoHealthJob {
    param($Tenants, [switch]$Quiet)
    Add-AsoWebJob -Name 'Health check' -Quiet:$Quiet -Arguments @{ Tenants = @($Tenants) } -Script {
        Stop-AsoDemo; $n = 0; $all = @($AsoArgs.Tenants)
        foreach ($t in $all) {
            $n++; Send-AsoMessage ("PROGRESS|{0}|{1}: checking the emergency accounts - customer {2} of {3}" -f [int](100 * ($n - 1) / [math]::Max(1, $all.Count)), [string]$t.DisplayName, $n, $all.Count)
            Invoke-AsoHealthCheck -Tenant $t   # one customer failing never stops the others (handled inside)
        }
    } -OnDone { param($s)
        $rows = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['NewProblems'] }); $new = @($rows | Where-Object { $_.NewProblems -gt 0 }); $bad = @($rows | Where-Object { $_.Error })
        foreach ($b in $bad) { Write-AsoLog "Health check: $($b.Tenant) could not be read completely - $($b.Error)" 'WARN' }
        if ($new.Count) { [void](Send-AsoAlert -Kind 'health' -Customers @($new | ForEach-Object { [string]$_.Tenant }) -Count $new.Count) }
        "$($rows.Count) customer(s) checked, $(@($rows | Where-Object { $_.Problems -gt 0 }).Count) with problems$(if ($new.Count) { " ($($new.Count) new)" })$(if ($bad.Count) { ", $($bad.Count) could not be read completely" }). Nothing was changed."
    }
}
function Start-AsoStatusJob($Body) {
    $running = @($script:ActiveJobs | Where-Object Name -eq 'Workspace Status') | Select-Object -First 1
    if ($running) { return @{ ok = $true; jobId = $running.Info.id; running = $true } }
    if ($null -ne $Body.force -and $Body.force -isnot [bool]) { return New-AsoErr 'force must be true or false.' }
    $tenants = @(Get-AsoCustomers)
    if ($Body.tenantIds) {
        $ids = @($Body.tenantIds)
        if (@($ids | Where-Object { -not (Get-AsoStatusGuid $_) -or -not (Get-AsoCustomer $_) }).Count) { return New-AsoErr 'Unknown Status customer.' }
        $tenants = @($tenants | Where-Object { $_.TenantId -in $ids })
    }
    $force = $Body.force -eq $true; $today = (Get-Date).ToString('yyyy-MM-dd')
    if (-not $force) { $tenants = @($tenants | Where-Object { (Get-AsoStatusSnapshot $_.TenantId).attemptDay -ne $today }) }
    if (-not $tenants.Count) { return @{ ok = $true; running = $false; message = 'Status is already attempted today for these customers.' } }
    $script:StatusStop = [hashtable]::Synchronized(@{ Value = $false })
    $jobId = Add-AsoWebJob -Name 'Workspace Status' -Arguments @{ Tenants = $tenants; Force = $force; Stop = $script:StatusStop } -Script {
        Stop-AsoDemo
        $n = 0
        foreach ($t in @($AsoArgs.Tenants)) {
            if ($AsoArgs.Stop.Value) { break }
            $n++; Send-AsoMessage "Status: reading $($t.DisplayName) ($n of $(@($AsoArgs.Tenants).Count)). Nothing is changed."
            try { Invoke-AsoStatusRefresh -Tenant $t -Force:([bool]$AsoArgs.Force) -StopFlag $AsoArgs.Stop }
            catch { Write-AsoLog "Status cache/refresh failed for $($t.TenantId): $(Get-AsoErrText $_)" 'ERROR'; [pscustomobject]@{ AsoTenantOutcome = $t.DisplayName; TenantId = $t.TenantId; State = 'failed'; Error = (Get-AsoErrText $_) } }
        }
    } -OnDone { param($s) "$(@($s.Output | Where-Object { $_.AsoTenantOutcome }).Count) customer(s) attempted. Status uses read access only." }
    @{ ok = $true; jobId = $jobId; running = $true }
}
function Get-AsoStatusView {
    $settings = Get-AsoStatusSettings
    $running = Test-AsoJobRunning 'Workspace Status'
    $rows = @(foreach ($t in Get-AsoCustomers) {
        $d = Get-AsoStatusSnapshot $t.TenantId
        $checks = @(Get-AsoStatusChecks $d.sources $settings $t)
        $interrupted = $d.state -eq 'running' -and -not $running
        [pscustomobject]@{ tenantId = $t.TenantId; name = $t.DisplayName; demo = $t.Source -eq 'Demo'; state = $(if ($interrupted) { 'interrupted' } elseif ($d) { $d.state } else { 'notCollected' }); error = $(if ($interrupted) { 'The last attempt was interrupted or could not save its result. Check Activity log, then use Refresh now.' } else { [string]$d.error }); triedUtc = [string]$d.triedUtc; checkedUtc = [string]$d.checkedUtc; attemptDay = [string]$d.attemptDay
            historicalUtc = [string]$d.historical.checkedUtc; checks = @($checks | Select-Object id, availability, reason, level, count, unknown, observedUtc, version) }
    })
    @{ ok = $true; registry = @(Get-AsoStatusRegistry); rows = $rows; settings = $settings; running = $running }
}
function Get-AsoStatusDetails($Query) {
    try {
        $t = Get-AsoCustomer ([string]$Query['tenant'])
        if (-not $t -or -not (Get-AsoStatusGuid $t.TenantId)) { throw 'Unknown Status customer.' }
        $id = [string]$Query['check']
        if ($id -notin @(Get-AsoStatusRegistry | ForEach-Object id)) { throw 'Unknown Status check.' }
        $page = 1
        if ($Query['page'] -and (-not [int]::TryParse([string]$Query['page'], [ref]$page) -or $page -lt 1 -or $page -gt 10000000)) { throw 'Invalid Status detail page.' }
        $mode = [string]$Query['view']; if ($mode -and $mode -notin 'findings', 'unknown', 'historical') { throw 'Unknown evidence view.' }
        $sort = [string]$Query['sort']; if (-not $sort) { $sort = 'name' }
        $order = [string]$Query['order']; if (-not $order) { $order = 'asc' }
        if ($sort -notin 'name', 'principal', 'level' -or $order -notin 'asc', 'desc') { throw 'Invalid Status evidence sort.' }
        $d = Get-AsoStatusSnapshot $t.TenantId
        $c = @(Get-AsoStatusChecks $d.sources (Get-AsoStatusSettings) $t | Where-Object id -eq $id)[0]
        if ($mode -eq 'historical') { $c = @($d.historical.checks | Where-Object id -eq $id) | Select-Object -First 1 }
        $items = if ($mode -eq 'unknown') { @($c.unknownRows) } else { @($c.rows) }
        $q = [string]$Query['q']
        if ($q.Length -gt 200) { throw 'Search is limited to 200 characters.' }
        if ($q) { $items = @($items | Where-Object { ([string]$_.name).IndexOf($q, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or ([string]$_.principal).IndexOf($q, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or ([string]$_.id).IndexOf($q, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) }
        $sortProperty = @{ Expression = $(if ($sort -eq 'level') { { @{ unknown = 0; green = 1; amber = 2; red = 3 }[[string]$_.level] } } else { { [string]$_.$sort } }); Descending = $order -eq 'desc' }
        $items = @($items | Sort-Object $sortProperty, id)
        $apps = if ($id -in 'expiring-app-credentials', 'expiring-enterprise-certificates') { @($items | ForEach-Object { $_.evidence.objectId } | Where-Object { $_ } | Select-Object -Unique).Count } else { $null }
        @{ ok = $true; tenant = $t.DisplayName; check = $id; availability = $c.availability; reason = $c.reason; observedUtc = $c.observedUtc; total = $items.Count; affectedApplications = $apps; page = $page; pageSize = 100; rows = @($items | Select-Object -Skip (($page - 1) * 100) -First 100) }
    } catch { New-AsoErr (Get-AsoErrText $_) }
}
function Get-AsoMspBrief($Query) {
    try {
        $t = Get-AsoCustomer ([string]$Query['tenant'])
        if (-not $t -or -not (Get-AsoStatusGuid $t.TenantId)) { throw 'Unknown Status customer.' }
        $d = Get-AsoStatusSnapshot $t.TenantId
        $allowed = @('stale-users', 'disabled-licensed-users', 'inactive-guests', 'users-without-mfa', 'risky-users', 'pending-guest-invites',
            'stale-entra-devices', 'entra-not-in-intune', 'stale-intune-devices', 'noncompliant-devices', 'devices-in-grace', 'devices-no-compliance-policy', 'unencrypted-devices', 'jailbroken-devices', 'outdated-os',
            'expiring-app-credentials', 'expiring-apns', 'expiring-dep', 'expiring-vpp', 'expiring-enterprise-certificates', 'threat-connectors', 'autopilot-sync',
            'directory-sync', 'unassigned-licences', 'overassigned-licences', 'unverified-domains')
        $registry = @(Get-AsoStatusRegistry | Where-Object { $_.id -in $allowed })
        $checks = @(Get-AsoStatusChecks $d.sources (Get-AsoStatusSettings) $t)
        $safe = @(foreach ($r in $registry) {
            $c = @($checks | Where-Object id -eq $r.id) | Select-Object -First 1
            [pscustomobject]@{
                id = [string]$r.id; title = [string]$r.title; group = [string]$r.group; unit = [string]$r.unit
                availability = [string]$c.availability
                count = $(if ($c.availability -in 'available', 'partial' -and $null -ne $c.count) { [int]$c.count } else { $null })
                unknown = [int]$c.unknown
                observedUtc = $(if ($c.availability -in 'available', 'partial') { [string]$c.observedUtc } else { '' })
            }
        })
        $brand = Get-AsoDocBranding
        @{ ok = $true; customer = [string]$t.DisplayName; demo = ([string]$t.Source -eq 'Demo')
            state = $(if ($d) { [string]$d.state } else { 'notCollected' }); collectionError = [bool]$d.error
            triedUtc = [string]$d.triedUtc; checkedUtc = [string]$d.checkedUtc
            checks = $safe; branding = @{ name = $brand.name; accent = $brand.accent; footer = $brand.footer; logo = (Get-AsoDocLogoUri) } }
    } catch { New-AsoErr (Get-AsoErrText $_) }
}
function Get-AsoHealthView {
    $cfg = Get-AsoHealthSettings; $now = Get-Date
    $rows = @(Get-AsoCustomers | ForEach-Object {
            $c = $_; $isDemo = ([string]$c.Source -eq 'Demo'); $d = $(if ($isDemo) { $null } else { Get-AsoHealth $c })
            # the GDAP end date comes from the customer list, so it is always current - also before the first check
            $g = $(if ($isDemo) { $null } else { Get-AsoGdapHealthFinding -Tenant $c -Now $now -WarnDays $cfg.GdapWarnDays }); $gEnd = $(if ($isDemo) { $null } else { Get-AsoGdapEndDate $c })
            $f = @(); if ($d) { $f = @($d.findings | Where-Object { $_ -and [string]$_.key -notlike 'gdap-*' } | ForEach-Object { [pscustomobject]@{ level = [string]$_.level; text = [string]$_.text } }) }
            if ($g) { $f += [pscustomobject]@{ level = [string]$g.level; text = [string]$g.text } }
            [pscustomobject]@{ tenantId = [string]$c.TenantId; name = [string]$c.DisplayName; demo = $isDemo; route = $(if ($c.Via -and [string]$c.Source -eq 'GDAP') { 'GDAP' } elseif ($isDemo) { 'Demo' } else { 'Direct' })
                checkedUtc = $(if ($d) { [string]$d.checkedUtc } else { '' }); error = $(if ($d) { [string]$d.error } else { '' }); accounts = $(if ($d) { [int]$d.accounts } else { 0 }); group = [bool]($d -and $d.group)
                gdapEnds = $(if ($gEnd) { $gEnd.UtcDateTime.ToString('yyyy-MM-dd') } else { '' }); problems = @($f | Where-Object level -eq 'problem').Count; warnings = @($f | Where-Object level -eq 'warning').Count; findings = @($f) }
        })
    @{ ok = $true; rows = $rows; days = $cfg.Days; gdapWarnDays = $cfg.GdapWarnDays; running = (Test-AsoJobRunning 'Health check') }
}
function Api-HealthCheck($Body) {
    $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Source -ne 'Demo' }); if (-not $t.Count) { return New-AsoErr 'Select customers first (demo customers are not checked).' }
    if (Test-AsoJobRunning 'Health check') { return New-AsoErr 'A health check is already running.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    $ns = New-AsoNeedScopes $t @('ConditionalAccess', 'InactiveUsers'); if ($ns) { return $ns }
    [void](Start-AsoHealthJob $t); @{ ok = $true }
}
function Invoke-AsoHealthSchedule($Now) {
    # every N days per customer (config healthCheck.days, 0 = off), only while nothing else runs, oldest check first, at most 5 customers per round. Read sign-in only; never asks for a sign-in or an approval.
    $cfg = Get-AsoHealthSettings; if ($cfg.Days -le 0 -or ($Now - $script:HealthTick).TotalMinutes -lt 15) { return }
    if (@($script:ActiveJobs | Where-Object { $_.Name -like 'Assessment*' -or -not ($_.Info -and $_.Info.quiet) }).Count -or (Test-AsoJobRunning 'Health check') -or (Test-AsoJobRunning 'Baseline check') -or (Test-AsoJobRunning 'Scheduled backup')) { return }
    $script:HealthTick = $Now
    $due = @(Get-AsoLiveTenants | ForEach-Object { $d = Get-AsoHealth $_; $at = [datetime]::MinValue; try { if ($d -and $d.triedUtc) { $at = ([datetime]$d.triedUtc).ToUniversalTime() } } catch { }; [pscustomobject]@{ T = $_; At = $at } } | Where-Object { ($Now.ToUniversalTime() - $_.At).TotalDays -ge $cfg.Days } | Sort-Object At | Select-Object -First 5 | ForEach-Object { $_.T })
    $due = @($due | Where-Object { -not (New-AsoNeedScopes @($_) @('ConditionalAccess', 'InactiveUsers')) })
    if ($due.Count) { Write-AsoLog "Health check (scheduled, read-only): $($due.Count) customer(s)"; [void](Start-AsoHealthJob $due -Quiet) }
}

function Invoke-AsoBackupSchedule($Now) {
    # every N days per customer (config backupSchedule.days, 0 = off), only while nothing else runs, longest without a backup first, at most 3 customers per round. Read sign-in only; never asks for a sign-in or an approval.
    $cfg = Get-AsoBackupSchedule; if ($cfg.Days -le 0 -or ($Now - $script:BackupTick).TotalMinutes -lt 15) { return }
    if (@($script:ActiveJobs | Where-Object { $_.Name -like 'Assessment*' -or -not ($_.Info -and $_.Info.quiet) }).Count -or (Test-AsoJobRunning 'Scheduled backup') -or (Test-AsoJobRunning 'Baseline check')) { return }
    $script:BackupTick = $Now
    if (Get-AsoBackupBase) { $chk = Test-AsoBackupLocation (Get-AsoBackupBase); if (-not $chk.ok) { if (-not $script:BackupLocWarned) { $script:BackupLocWarned = $true; Write-AsoLog "Scheduled backups wait: the backup location is not available ($($chk.error))." 'WARN' }; return } }
    $script:BackupLocWarned = $false
    $due = @(Get-AsoLiveTenants | ForEach-Object { $x = Get-AsoBackupDue $_ $Now $cfg.Days; if ($x.Due) { [pscustomobject]@{ T = $_; At = $x.NextUtc } } } | Sort-Object At | Select-Object -First 3 | ForEach-Object { $_.T })
    $due = @($due | Where-Object { -not (New-AsoNeedScopes @($_) @('BackupRead')) })
    if (-not $due.Count) { return }
    Write-AsoLog "Scheduled backup (read-only): $($due.Count) customer(s)"
    [void](Add-AsoWebJob -Quiet -Name 'Scheduled backup' -Arguments @{ Tenants = @($due); Keep = $cfg.Keep } -Script {
            Stop-AsoDemo
            foreach ($t in @($AsoArgs.Tenants)) { Invoke-AsoScheduledBackup -Tenant $t -Keep ([int]$AsoArgs.Keep) }   # one customer failing never stops the others (handled inside)
        } -OnDone { param($s)
            $o = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['Ok'] }); $ch = @($o | Where-Object { $_.Ok -and $_.Outside -gt 0 }); $bad = @($o | Where-Object { -not $_.Ok })
            if ($ch.Count) { $script:BackupNotice = @{ seq = [int]$script:BackupNotice.seq + 1; text = "Scheduled backup: $($ch.Count) customer(s) were changed outside ALSecuro since their previous backup: $((@($ch | Select-Object -First 5 | ForEach-Object { $_.Tenant }) -join ', '))$(if ($ch.Count -gt 5) { " and $($ch.Count - 5) more" }). See Clone and backup > Backup status." }; [void](Send-AsoAlert -Kind 'outside' -Customers @($ch | ForEach-Object { [string]$_.Tenant }) -Count $ch.Count) }
            if ($bad.Count) { [void](Send-AsoAlert -Kind 'backupFailed' -Customers @($bad | ForEach-Object { [string]$_.Tenant }) -Count $bad.Count) }
            "Scheduled backup: $(@($o | Where-Object { $_.Ok }).Count) saved$(if ($bad.Count) { ", $($bad.Count) failed" })." })
}
function ConvertTo-AsoSavedSelections($List) {
    <# Saved deployment selections come from the browser: keep only well-formed entries (name, solution ids, tier ids), at most 20. Nothing else is stored. #>
    $out = New-Object System.Collections.Generic.List[object]; $seen = @{}
    foreach ($x in @($List)) {
        if (-not $x -or $out.Count -ge 20) { continue }
        $name = ''; $sol = $null
        if ($x -is [System.Collections.IDictionary]) { $name = [string]$x['name']; $sol = $x['sol'] } else { $name = [string]$x.name; $sol = $x.sol }
        $name = $name.Trim(); if (-not (Test-AsoGroupName $name) -or $seen.ContainsKey($name.ToLowerInvariant())) { continue }
        $keys = if ($sol -is [System.Collections.IDictionary]) { @($sol.Keys) } elseif ($sol) { @($sol.PSObject.Properties.Name) } else { @() }
        $clean = [ordered]@{}
        foreach ($k in $keys) { if ("$k" -notmatch '^[A-Za-z0-9_-]{1,40}$' -or $clean.Count -ge 60) { continue }; $v = if ($sol -is [System.Collections.IDictionary]) { $sol[$k] } else { $sol.$k }; $tier = if ($v -is [System.Collections.IDictionary]) { [string]$v['tier'] } else { [string]$v.tier }; if ($tier -notmatch '^[A-Za-z0-9]{1,12}$') { $tier = 'auto' }; $clean["$k"] = [ordered]@{ on = $true; tier = $tier } }
        if (-not $clean.Count) { continue }
        $seen[$name.ToLowerInvariant()] = $true; $out.Add([ordered]@{ name = $name; sol = $clean })
    }
    $out.ToArray()
}
function Api-CustomerReport($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Tick the customers for the report first.' }
    if (Test-AsoJobRunning 'Customer report') { return New-AsoErr 'Customer reports are already being created.' }
    $days = 90; try { if ($Body.days) { $days = [int]$Body.days } } catch { }; if ($days -notin 30, 90, 180, 365) { $days = 90 }
    [void](Add-AsoWebJob -Name 'Customer report' -Arguments @{ Tenants = @($t); Days = $days } -Script {
            Stop-AsoDemo; Send-AsoMessage "Creating the customer report for $(@($AsoArgs.Tenants).Count) customer(s) from the data on this computer"
            New-AsoCustomerReport -Tenants @($AsoArgs.Tenants) -Days ([int]$AsoArgs.Days)
        } -OnDone { param($s) $r = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['Files'] }) | Select-Object -Last 1
            if ($r) { Write-AsoLog "Customer report created for $($r.Customers) customer(s)."; "Customer report created for $($r.Customers) customer(s) - open it on the Documentation page." } else { 'The customer report could not be created - see the activity log.' } })
    @{ ok = $true; message = "The report for $($t.Count) customer(s) is being created - one page per customer. It appears in the list when it is ready." }
}
function Api-EvidencePack($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Tick the customers for the evidence pack first.' }
    if (Test-AsoJobRunning 'Evidence pack') { return New-AsoErr 'An evidence pack is already being created.' }
    $days = 90; try { if ($Body.days) { $days = [int]$Body.days } } catch { }; if ($days -notin 30, 90, 180, 365) { $days = 90 }
    [void](Add-AsoWebJob -Name 'Evidence pack' -Arguments @{ Tenants = @($t); Days = $days } -Script {
            Stop-AsoDemo; Send-AsoMessage "Creating the evidence pack for $(@($AsoArgs.Tenants).Count) customer(s) from the data on this computer"
            New-AsoEvidencePack -Tenants @($AsoArgs.Tenants) -Days ([int]$AsoArgs.Days)
        } -OnDone { param($s) $r = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['Html'] }) | Select-Object -Last 1
            if ($r) { Write-AsoLog "Evidence pack created: $($r.Html) ($($r.Customers) customer(s))."; "Evidence pack created for $($r.Customers) customer(s) - open it on the Documentation page." } else { 'The evidence pack could not be created - see the activity log.' } })
    @{ ok = $true; message = "The evidence pack for $($t.Count) customer(s) is being created. It appears in the list when it is ready." }
}
function Api-BackupStatus {
    $now = Get-Date; $cfg = Get-AsoBackupSchedule
    $rows = foreach ($c in @(Get-AsoCustomers)) {
        $x = Get-AsoBackupDue $c $now $(if ($cfg.Days -gt 0) { $cfg.Days } else { 0 }); $f = $x.Last; $st = $x.State
        $live = ($c.Source -ne 'Demo') -and ((Get-AsoSessionState $c) -eq 'signed-in')
        [pscustomobject]@{ tenantId = [string]$c.TenantId; name = [string]$c.DisplayName; last = $(if ($f) { $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { '' }); days = $(if ($f) { [int][math]::Floor(($now - $f.LastWriteTime).TotalDays) } else { -1 })
            kind = $(if (-not $f) { '' } elseif (Test-AsoScheduledBackupName $f.Name) { 'Scheduled' } else { 'By hand' })
            next = $(if ($cfg.Days -le 0) { '' } elseif ($c.Source -eq 'Demo') { 'Demo data - not scheduled' } elseif (-not $live) { 'Waits for a sign-in' } elseif ($x.Due) { 'Due - runs when ALSecuro is idle' } else { $x.NextUtc.ToLocalTime().ToString('yyyy-MM-dd') })
            error = $(if ($st) { [string]$st.error } else { '' }); changes = $(if ($st -and $null -ne $st.changes) { [int]$st.changes } else { $null }); outside = $(if ($st -and $null -ne $st.outside) { [int]$st.outside } else { $null })
            changesFrom = $(if ($st -and $st.changesFromUtc) { ConvertTo-AsoIsoUtc $st.changesFromUtc } else { '' }); removed = $(if ($st) { @($st.removed | Where-Object { $_ }).Count } else { 0 }); keptDamaged = $(if ($st) { @($st.keptDamaged | Where-Object { $_ }) } else { @() }) }
    }
    @{ ok = $true; rows = @($rows); days = $cfg.Days; keep = $cfg.Keep }
}
function Api-BackupChanges($Query) {
    $c = Get-AsoCustomer ([string]$Query['tenant']); if (-not $c) { return New-AsoErr 'Unknown customer.' }
    try { $r = Get-AsoBackupChanges -Tenant $c } catch { return New-AsoErr "The backups could not be compared: $($_.Exception.Message)" }
    @{ ok = $true; name = [string]$c.DisplayName; ready = [bool]$r.Ready; reason = [string]$r.Reason; from = [string]$r.From; to = [string]$r.To; typesNotCompared = @($r.TypesNotCompared)
        rows = @($r.Rows | ForEach-Object { [pscustomobject]@{ type = $_.Type; name = $_.Name; change = $_.Change; props = (@($_.Props) -join ', '); by = $(if ($_.ByAlsecuro) { 'ALSecuro' } else { 'Someone else' }) } }) }
}
function Get-AsoLiveTenants { @(Get-AsoCustomers | Where-Object { $_.Source -ne 'Demo' -and (Get-AsoSessionState $_) -eq 'signed-in' -and -not (Test-AsoTenantBlocked $_) }) }
function Test-AsoJobRunning([string]$Name) { @($script:ActiveJobs | Where-Object { $_.Name -eq $Name }).Count -gt 0 }

function Test-AsoAutoAssessWait {
    # a new customer's first assessment waits for running assessments AND for a sign-in still in progress (Azure, Exchange and Purview connect after the customer is saved)
    [bool]@($script:ActiveJobs | Where-Object { $_.Name -like 'Assessment*' -or $_.Name -match '^(Customer sign-in|Re-authenticate|Partner sign-in)' }).Count
}
function Test-AsoKeepAliveDue([datetime]$Now, [double]$Hours = 6) {
    # only with 'Remember sign-ins' on and at least one remembered read sign-in; never while the previous round still runs
    if (-not (Get-AsoLocalSetting 'rememberSignIns' $true)) { return $false }
    if (($Now - $script:KeepAliveStart).TotalSeconds -lt 60) { return $false }
    if (($Now - $script:KeepAliveTick).TotalHours -lt $Hours) { return $false }
    if (Test-AsoJobRunning 'Sign-in keep-alive') { return $false }
    @((Get-AsoTokenCacheSessions).Keys).Count -gt 0
}
function Invoke-AsoScheduler {
    $cfg = Get-AsoConfig; $now = Get-Date; $r = $cfg.refresh
    # 1) Defender alerts: incremental pull every N seconds (default 90). Only changed alerts are fetched, so this is cheap.
    $as = if ($r.alertsSeconds) { [int]$r.alertsSeconds } else { 90 }; if ($as -lt 30) { $as = 30 }
    if (($now - $script:AlertsTick).TotalSeconds -ge $as -and -not (Test-AsoJobRunning 'Alerts (auto)')) {
        $script:AlertsTick = $now; $t = @(Get-AsoLiveTenants)   # the permission check (may renew a token = network call) runs inside the job, never on the console thread
        if ($t.Count) {
            [void](Add-AsoWebJob -Quiet -Name 'Alerts (auto)' -Arguments @{ Tenants = @($t) } -Script {
                    $cfg = Get-AsoConfig
                    foreach ($t in @($AsoArgs.Tenants)) { if ($t.Source -ne 'Demo') { try { if (@(Get-AsoMissingScopes -Tenant $t -Needed (Get-AsoReadScopesFor @('SecurityAlerts'))).Count) { continue } } catch { continue } }; try { $x = Update-AsoAlertsIncremental -Tenant $t -Config $cfg; foreach ($n in @($x.New)) { $n } } catch { $em = $_.Exception.Message; Write-AsoLog "Alerts poll $($t.DisplayName): $em" $(if ($em -match '^NeedsReauth') { 'DEBUG' } else { 'WARN' }) } }
                } -OnDone { param($s)
                    foreach ($n in @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['Severity'] })) { $script:NewAlerts.Add($n); $script:AlertSeq++ }
                    while ($script:NewAlerts.Count -gt 50) { $script:NewAlerts.RemoveAt(0) }
                    $script:AlertsText = 'Alerts checked ' + (Get-Date).ToString('HH:mm:ss'); '' })
        }
    }
    # 2) Sign-in health: silently refresh tokens so tenants that need a new sign-in are flagged (Re-authenticate button) before the MSP needs them.
    $sm = if ($r.signInCheckMinutes) { [int]$r.signInCheckMinutes } else { 60 }
    if (($now - $script:SessionCheckTick).TotalMinutes -ge $sm -and -not (Test-AsoJobRunning 'Sign-in check')) {
        $script:SessionCheckTick = $now; $t = @(Get-AsoCustomers | Where-Object { $_.Source -ne 'Demo' -and (Get-AsoSessionState $_) -in 'signed-in', 'reauth', 'partner-reauth' -and -not (Test-AsoTenantBlocked $_) })
        if ($t.Count) {
            [void](Add-AsoWebJob -Quiet -Name 'Sign-in check' -Arguments @{ Tenants = @($t) } -Script {
                    $all = @(Get-AsoAllReadScopes)
                    foreach ($t in @($AsoArgs.Tenants)) {
                        try { [void](Get-AsoToken -Tenant $t -Resource graph) } catch { continue }
                        # permissions added in a newer ALSecuro version (or never approved) are found here, so no report silently stays old
                        $m = @(); try { $m = @(Get-AsoMissingScopes -Tenant $t -Needed $all) } catch { }
                        [pscustomobject]@{ PermCheck = $true; TenantId = [string]$t.TenantId; Missing = @($m) }
                    }
                } -OnDone { param($s) Save-AsoTokenCache; foreach ($x in @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['PermCheck'] })) { Set-AsoMissingPerms $x.TenantId @($x.Missing) }; '' })
        }
    }
    # 2a) Keep the REMEMBERED READ sign-ins alive (Microsoft 365, Azure, Exchange / Purview - direct and GDAP partner), like other MSP tools:
    # each one is renewed about once a day, so a sign-in in use never runs into Microsoft's inactivity limit and a revoked one shows up early.
    # Write sign-ins are never renewed in the background. Starts a minute after launch (the restored sign-ins are checked at once), then every N hours.
    $kh = if ($r.keepAliveHours) { [double]$r.keepAliveHours } else { 6 }; if ($kh -lt 1) { $kh = 1 }
    if (Test-AsoKeepAliveDue -Now $now -Hours $kh) {
        $script:KeepAliveTick = $now
        [void](Add-AsoWebJob -Quiet -Name 'Sign-in keep-alive' -Arguments @{ Force = $false } -Script { Invoke-AsoSessionKeepAlive -Force:([bool]$AsoArgs.Force) } -OnDone { param($s) $x = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['Renewed'] }) | Select-Object -Last 1; if ($x -and ($x.Renewed -or $x.NeedsReauth)) { Write-AsoLog "Sign-in keep-alive: $($x.Renewed) renewed, $($x.NeedsReauth) need a new sign-in, $($x.Errors) not reached" }; if ($x) { if ([int]$x.NeedsReauth -gt [int]$script:NotifyReauthSeen) { [void](Send-AsoAlert -Kind 'signin' -Count ([int]$x.NeedsReauth)) }; $script:NotifyReauthSeen = [int]$x.NeedsReauth }; '' })
    }
    # 2c) GDAP like CIPP: refresh the GDAP customer list from the remembered partner sign-in (new customers, ended relationships, roles) and approve the
    # ALSecuro app in new GDAP customers. Read only apart from that approval (switch 'gdapAutoConsent' off to approve by hand). Never removes a customer.
    $gh = if ($r.gdapSyncHours) { [double]$r.gdapSyncHours } else { 24 }; if ($gh -lt 1) { $gh = 1 }
    if (($now - $script:GdapSyncTick).TotalHours -ge $gh -and -not (Test-AsoJobRunning 'GDAP customer sync')) { $script:GdapSyncTick = $now; [void](Start-AsoGdapSyncJob -Quiet) }
    # a relationship whose stored end date has passed is read again now (at most once an hour) - it either extended itself or really ended
    elseif (($now - $script:GdapSyncTick).TotalHours -ge 1 -and -not (Test-AsoJobRunning 'GDAP customer sync') -and @(Get-AsoCustomers | Where-Object { $_.Via -and (Test-AsoGdapStale $_) }).Count) { $script:GdapSyncTick = $now; [void](Start-AsoGdapSyncJob -Quiet) }
    # 2b) New customers: assess them as soon as they are signed in (read-only, no deep scan). Once per customer per run; a few at a time.
    # ...but only once the sign-in has finished: the customer is saved at step 1 of 3, and assessing then ran Azure, Exchange and Purview before their sign-ins existed
    if (($now - $script:NewCustTick).TotalSeconds -ge 8 -and -not (Test-AsoAutoAssessWait)) {
        $script:NewCustTick = $now
        $cand = @(Get-AsoCustomers | Where-Object { -not $script:AutoAssessed.ContainsKey($_.TenantId) } | Where-Object { if (Test-Path -LiteralPath (Join-Path (Join-Path (Get-AsoSubDir 'tenants') ([string]$_.TenantId).ToLowerInvariant()) 'TenantSettings.json')) { $script:AutoAssessed[$_.TenantId] = $true; $false } else { $_.Source -eq 'Demo' -or (Get-AsoSessionState $_) -eq 'signed-in' } } | Select-Object -First 5)
        if ($cand.Count) {
            foreach ($c in $cand) { $script:AutoAssessed[$c.TenantId] = $true }
            Write-AsoLog "New customer(s) - assessing automatically: $(($cand | ForEach-Object { $_.DisplayName }) -join ', ')"
            [void](Api-Assess @{ tenantIds = @($cand | ForEach-Object { $_.TenantId }); ids = @(Get-AsoAssessmentCatalog | ForEach-Object { $_.Id }); skipSignedOut = $true; limitToGranted = $true })
        }
    }
    try { Invoke-AsoBaselineSchedule $now } catch { Write-AsoLog "Baseline check schedule: $($_.Exception.Message)" 'WARN' }
    try { Invoke-AsoBackupSchedule $now } catch { Write-AsoLog "Backup schedule: $($_.Exception.Message)" 'WARN' }
    try { Invoke-AsoHealthSchedule $now } catch { Write-AsoLog "Health check schedule: $($_.Exception.Message)" 'WARN' }
    try { if (($now - $script:TeamTick).TotalMinutes -ge 15) { $script:TeamTick = $now; [void](Start-AsoTeamPublish) } } catch { Write-AsoLog "Team folder: $($_.Exception.Message)" 'WARN' }
    try { Invoke-AsoFixRuleSchedule $now } catch { Write-AsoLog "Approved fix rule: $($_.Exception.Message)" 'WARN' }
    try { Invoke-AsoChangeLogWatch $now; Clear-AsoWindowsNotifications } catch { Write-AsoLog "Change log check: $($_.Exception.Message)" 'WARN' }
    # 3) Assessments: refresh tenants whose last assessment is older than N hours (default 6), one tenant batch at a time, never while you are working.
    $ah = if ($r.assessmentHours) { [double]$r.assessmentHours } else { 6 }
    # Scales to hundreds of customers: background (quiet) jobs such as the alert poll do not block it, the oldest customers go first, at most 30 per round in 3 parallel batches of 10.
    $busy = @($script:ActiveJobs | Where-Object { $_.Name -like 'Assessment*' -or -not ($_.Info -and $_.Info.quiet) }).Count
    if ($ah -gt 0 -and ($now - $script:AssessTick).TotalMinutes -ge 15 -and $busy -eq 0 -and -not $script:ConsoleProc -and $script:ConsoleQueue.Count -eq 0) {
        $script:AssessTick = $now
        $age = @{}
        $rowAge = @{}; foreach ($cr in @(Get-AsoCustomerRows)) { $rowAge[$cr.tenantId] = $cr.ageMinutes }
        $due = @(Get-AsoLiveTenants | ForEach-Object { $am = $rowAge[$_.TenantId]; $h = if ($null -ne $am) { [double]$am / 60 } else { 1e6 }; $age[$_.TenantId] = $h; $_ } | Where-Object { $age[$_.TenantId] -ge $ah } | Sort-Object { - $age[$_.TenantId] } | Select-Object -First 30)
        if ($due.Count) {
            $ids = @(Get-AsoAssessmentCatalog | Where-Object { $_.Id -ne 'SecurityAlerts' } | ForEach-Object { $_.Id }) + 'SecurityAlerts'
            Write-AsoLog "Auto-refresh: assessing $($due.Count) customer(s) older than $ah h (oldest first)"
            for ($i = 0; $i -lt $due.Count; $i += 10) { $chunk = @($due[$i..([math]::Min($i + 9, $due.Count - 1))]); [void](Api-Assess @{ tenantIds = @($chunk | ForEach-Object { $_.TenantId }); ids = $ids; auto = $true }) }
        }
    }
}

function Add-AsoConsoleTask([string]$Title, [scriptblock]$Action, [scriptblock]$OnExit = $null) { $script:ConsoleQueue.Enqueue(@{ Title = $Title; Action = $Action; OnExit = $OnExit }); $script:QueueText = "Queued: $Title ($($script:ConsoleQueue.Count) waiting)" }

function Start-AsoSyncJob([bool]$Force) {
    $script:SyncTick = Get-Date; $script:SyncText = 'Policies: checking GitHub for updates...'
    Add-AsoWebJob -Name 'Check for policy updates' -Arguments @{ Force = $Force } -Script { Invoke-AsoAutoSync -Force:([bool]$AsoArgs.Force) -OnProgress { param($m) Send-AsoMessage $m } } -OnDone { param($s)
        $sum = @($s.Output | Where-Object { $_.PSObject.Properties['Checked'] }) | Select-Object -First 1; $when = (Get-Date).ToString('HH:mm')
        if ($sum) { $script:PolicyUpdates = @($sum.Available | Where-Object { $_ }); if ($sum.Updated -gt 0) { $script:AsoPkgDocCache = @{} } }   # nothing available = no banner; new policies = package previews are built again
        if ($s.Failed -or -not $sum) { $script:SyncText = "Policies: could not check ($when) - $(if (Test-AsoAnyPolicyCached) { 'using cached copy' } else { 'nothing downloaded yet' })"; return $(if (Test-AsoAnyPolicyCached) { 'Could not reach GitHub - cached policies in use.' } else { 'Could not reach GitHub - no policies downloaded yet; deployment is possible after a successful sync.' }) }
        elseif (@($sum.Available).Count) { $script:SyncText = "Policies: update available for $(@($sum.Available).Count) repo(s) ($when)"; return 'Policy updates are available on GitHub.' }
        elseif ($sum.Updated) { $script:SyncText = "Policies: $($sum.Updated) repo(s) updated at $when ($($sum.Added) new, $($sum.Changed) changed files)"; return ($sum.Messages -join ' | ') }
        elseif ($sum.Failed -gt 0 -and $sum.Checked -eq 0) { $script:SyncText = "Policies: GitHub not reachable ($when) - $(if (Test-AsoAnyPolicyCached) { 'using cached copy' } else { 'nothing downloaded yet' })"; return $(if (Test-AsoAnyPolicyCached) { 'Could not reach GitHub - cached policies in use.' } else { 'Could not reach GitHub - no policies downloaded yet; deployment is possible after a successful sync.' }) }
        else { $script:SyncText = "Policies: up to date ($when)" + $(if ($sum.Failed) { ", $($sum.Failed) repo(s) unreachable" } else { '' }); return '' } }
}

# ---------- helpers ----------
$script:AsoRowCache = @{}
function Clear-AsoDashboardCaches {
    <# Invalidates in-memory row/fragment/dashboard caches for the given tenant(s) (or all tenants when omitted). #>
    param([string[]]$TenantIds = @())
    $script:AsoDashCache = $null
    if ($TenantIds -and $TenantIds.Count) {
        foreach ($tid in $TenantIds) {
            if ($script:AsoRowCache) { $script:AsoRowCache.Remove($tid) }
            if ($script:AsoDashFrag) { $script:AsoDashFrag.Remove($tid) }
        }
    } else {
        $script:AsoRowCache = @{}
        if ($script:AsoDashFrag) { $script:AsoDashFrag = @{} }
    }
}
function Get-AsoTenantSig([string]$TenantId) {
    # Includes the tenant folder, newest result file write time, and azure/ subfolder (where AzureSecurityAudit_*.json is written)
    # so file replacements and subfolder writes always invalidate cached rows and dashboards immediately.
    $d = Join-Path (Get-AsoSubDir 'tenants') $TenantId.ToLowerInvariant()
    try {
        $i = [IO.DirectoryInfo]::new($d); if (-not $i.Exists) { return '0' }
        $maxTick = $i.LastWriteTimeUtc.Ticks
        $cnt = 0
        foreach ($f in $i.EnumerateFiles('*.json')) {
            $cnt++
            if ($f.LastWriteTimeUtc.Ticks -gt $maxTick) { $maxTick = $f.LastWriteTimeUtc.Ticks }
        }
        $azDir = [IO.DirectoryInfo]::new((Join-Path $d 'azure'))
        $azTick = 0L; $azCnt = 0
        if ($azDir.Exists) {
            $azTick = $azDir.LastWriteTimeUtc.Ticks
            foreach ($af in $azDir.EnumerateFiles('AzureSecurityAudit_*.json')) {
                $azCnt++
                if ($af.LastWriteTimeUtc.Ticks -gt $azTick) { $azTick = $af.LastWriteTimeUtc.Ticks }
            }
        }
        "$maxTick|$cnt|$azTick|$azCnt"
    } catch { '0' }
}
$script:MissingPerms = @{}
function Set-AsoMissingPerms([string]$TenantId, [string[]]$Missing) {
    $k = $TenantId.ToLowerInvariant(); $Missing = @($Missing | Where-Object { $_ })
    if (-not $Missing.Count) { $script:MissingPerms.Remove($k); return }
    $low = @($Missing | ForEach-Object { $_.ToLowerInvariant() })
    $secs = @($script:AsoSectionScopes.Keys | Where-Object { @($script:AsoSectionScopes[$_] | Where-Object { $_.ToLowerInvariant() -in $low }).Count } | ForEach-Object { Get-AsoSectionTitle $_ } | Select-Object -Unique)
    $script:MissingPerms[$k] = [pscustomobject]@{ scopes = $Missing; sections = $secs }
    Write-AsoLog "Customer $TenantId is missing $($Missing.Count) permission(s): $($Missing -join ', ') - affected: $($secs -join ', ')" 'WARN'
}
function Get-AsoCustomerRows {
    # Polled every few seconds by the app: the expensive part (reading every result file) is cached per customer and only rebuilt when that customer's results changed.
    foreach ($c in Get-AsoCustomers) {
        $sig = "$(Get-AsoTenantSig $c.TenantId)|$($c.AzureSubCount)|$($c.AzureCheckedUtc)|$($c.AzureStatus)"; $h = $script:AsoRowCache[$c.TenantId]
        if (-not $h -or $h.sig -ne $sig) {
            $results = @(Get-AsoAllResultIds | ForEach-Object { Get-AsoResult $c.TenantId $_ } | Where-Object { $_ })
            $validRes = @($results | Where-Object { [string]$_.Status -notin 'Failed', 'Unavailable' })
            $f = @($validRes | ForEach-Object { $_.Findings } | Where-Object { $_ })
            $ageR = @($validRes | Where-Object { $_.Id -notin 'SecurityAlerts', 'SecurityAssessment', 'AzureBaseline' }); if (-not $ageR.Count) { $ageR = $validRes }   # the 90-second alert poll must not make the other reports look fresh (it would block their scheduled refresh)
            $last = ($ageR | ForEach-Object { [datetime]$_.GeneratedUtc } | Sort-Object -Descending | Select-Object -First 1)
            $lic = $results | Where-Object { $_.Id -eq 'Licensing' } | Select-Object -First 1
            $ssR = $results | Where-Object { $_.Id -eq 'SecureScore' } | Select-Object -First 1
            $azR = $results | Where-Object { $_.Id -eq 'AzureBaseline' } | Select-Object -First 1
            $saR = $results | Where-Object { $_.Id -eq 'SecurityAlerts' } | Select-Object -First 1
            # Single source of truth for ALSecuro Score M365, ALSecuro Score Cloud, and Microsoft Secure Score
            $m365Info = Get-AsoM365ScoreFromResults -Results $results
            $azInfo = Get-AsoAzureScoreFromResult -AzureResult $azR -Customer $c
            $ssVal = $null; $ssUtc = ''; $ssReason = 'Microsoft Secure Score is not available yet.'
            if ($ssR -and [string]$ssR.Status -notin 'Failed', 'Unavailable') {
                $ssk = Get-AsoKpiMap $ssR
                $ssVal = ConvertTo-AsoPercentScale -Value $ssk['percent'] -Current $ssk['current'] -Max $ssk['max']
                if ($ssR.PSObject.Properties['GeneratedUtc'] -and $ssR.GeneratedUtc) { try { $ssUtc = ([datetime]$ssR.GeneratedUtc).ToUniversalTime().ToString('o') } catch { $ssUtc = [string]$ssR.GeneratedUtc } }
                if ($null -ne $ssVal) { $ssReason = '' }
            } elseif ($ssR -and [string]$ssR.Status -eq 'Failed') {
                $ssReason = 'Last Microsoft Secure Score fetch failed.'
            } elseif ($ssR -and [string]$ssR.Status -eq 'Unavailable') {
                $ssReason = 'Microsoft Secure Score not returned (missing licence or SecurityEvents.Read.All).'
            }
            $alertsUtc = if ($saR -and [string]$saR.Status -notin 'Failed', 'Unavailable' -and $saR.GeneratedUtc) { try { ([datetime]$saR.GeneratedUtc).ToUniversalTime().ToString('o') } catch { [string]$saR.GeneratedUtc } } else { '' }
            # Collect per-source fetch errors cleanly (no tokens or secrets)
            $srcErrs = New-Object System.Collections.Generic.List[object]
            $errs = New-Object System.Collections.Generic.List[string]
            foreach ($xr in $results) {
                if ($xr.PSObject.Properties['LastRefreshError'] -and $xr.LastRefreshError) {
                    $msg = [string]$xr.LastRefreshError.Message
                    $errs.Add("$($xr.Title): $msg")
                    $srcErrs.Add([pscustomobject]@{ source = [string]$xr.Title; id = [string]$xr.Id; message = $msg; utc = [string]$xr.LastRefreshError.Utc; keptPrevious = $true })
                } elseif ([string]$xr.Status -eq 'Failed') {
                    $msg = (@($xr.Notes | Where-Object { $_ }) -join ' '); if (-not $msg) { $msg = 'Assessment failed to load.' }
                    if ($msg.Length -gt 240) { $msg = $msg.Substring(0, 240) }
                    $errs.Add("$($xr.Title): $msg")
                    $srcErrs.Add([pscustomobject]@{ source = [string]$xr.Title; id = [string]$xr.Id; message = $msg; utc = [string]$xr.GeneratedUtc; keptPrevious = $false })
                }
            }
            if ($c.Source -ne 'Demo' -and [string]$c.AzureStatus -in 'NoAccess', 'Error' -and [string]$c.AzureMessage) {
                $srcErrs.Add([pscustomobject]@{ source = 'Azure'; id = 'Azure'; message = [string]$c.AzureMessage; utc = [string]$c.AzureCheckedUtc; keptPrevious = ($null -ne $azInfo.HealthScore) })
            }
            $overallScore = if ($m365Info.HasData) { $m365Info.Score } elseif ($null -ne $azInfo.HealthScore) { $azInfo.HealthScore } else { $null }
            $hasAnyValid = ($validRes.Count -gt 0)
            $h = @{
                sig = $sig; last = $last; refreshError = ($errs -join ' | '); sourceErrors = $srcErrs.ToArray()
                score = $overallScore
                critical = $(if ($hasAnyValid) { @($f | Where-Object Severity -eq 'Critical').Count } else { $null })
                high = $(if ($hasAnyValid) { @($f | Where-Object Severity -eq 'High').Count } else { $null })
                m365Score = $m365Info.Score; m365HasData = $m365Info.HasData; m365Reason = $m365Info.Reason
                m365Critical = $m365Info.Critical; m365High = $m365Info.High
                secureScore = $ssVal; secureScoreReason = $ssReason
                azureScore = $azInfo.HealthScore; azureRawScore = $azInfo.RawScore; mdcSecureScore = $azInfo.MdcSecureScore
                azureReason = $azInfo.Reason; mdcReason = $azInfo.MdcReason
                freshness = [pscustomobject]@{ m365Utc = $m365Info.LatestUtc; secureScoreUtc = $ssUtc; azureUtc = $azInfo.LatestUtc; mdcUtc = $azInfo.MdcUtc; alertsUtc = $alertsUtc }
                plan = $(if ($lic -and $lic.Profile) { [string]$lic.Profile.BaseLabel + $(if (@($lic.Profile.Addons).Count) { ' + ' + (@($lic.Profile.Addons) -join ' + ') } else { '' }) } else { '' })
            }
            $script:AsoRowCache[$c.TenantId] = $h
        }
        $last = $h.last
        $demo = ($c.Source -eq 'Demo'); $ss = if ($demo) { 'demo' } else { Get-AsoSessionState $c }
        $label = switch ($ss) { 'demo' { 'Demo' } 'signed-in' { 'Signed in' } 'reauth' { 'Re-auth needed' } 'none' { 'Sign-in needed' } 'partner-reauth' { 'Partner re-auth needed' } 'consent' { 'Needs approval' } 'gdap-inactive' { 'GDAP not active' } default { 'Partner sign-in needed' } }
        $action = if ($ss -in 'reauth', 'none' -and $c.Source -eq 'Direct') { 'reauth' } elseif ($ss -eq 'consent') { 'consent' } elseif ($ss -like 'partner-*') { 'partner' } elseif ($ss -eq 'gdap-inactive') { 'gdap' } else { '' }
        [pscustomobject]@{
            tenantId = $c.TenantId; name = $c.DisplayName; domain = $c.DefaultDomain; source = $c.Source
            session = $label; action = $action; write = ($demo -or (Test-AsoSignedIn -Tenant $c -Client GraphWrite)); azureWrite = ($demo -or (Test-AsoSignedIn -Tenant $c -Client ArmWrite))
            lastAssessed = $(if ($last) { $last.ToUniversalTime().ToString('o') } else { '' }); ageMinutes = $(if ($last) { [int]((Get-Date) - $last.ToLocalTime()).TotalMinutes } else { $null }); score = $h.score
            critical = $h.critical; high = $h.high
            m365Score = $h.m365Score; m365HasData = $h.m365HasData; m365Reason = $h.m365Reason; m365Critical = $h.m365Critical; m365High = $h.m365High
            secureScore = $h.secureScore; secureScoreReason = $h.secureScoreReason
            azureScore = $h.azureScore; azureRawScore = $h.azureRawScore; mdcSecureScore = $h.mdcSecureScore; azureReason = $h.azureReason; mdcReason = $h.mdcReason
            freshness = $h.freshness; sourceErrors = @($h.sourceErrors)
            azureStatus = $(if ($demo) { $(if ($null -eq $c.AzureSubCount) { '' } elseif ([int]$c.AzureSubCount -gt 0) { 'Connected' } else { 'NoSubscriptions' }) } else { [string]$c.AzureStatus }); azureMessage = $(if ($demo) { $(if ($null -eq $c.AzureSubCount) { '' } else { (Get-AsoAzureOutcome -Count ([int]$c.AzureSubCount)).Message }) } else { [string]$c.AzureMessage }); readScopes = $(if ($demo) { 0 } else { @((Get-AsoAuthState).Sessions["Graph|$(([string]$c.TenantId).ToLowerInvariant())"].Scopes).Count })
            plan = $h.plan; refreshError = $h.refreshError
            missingPerms = $(if ($script:MissingPerms[([string]$c.TenantId).ToLowerInvariant()]) { $script:MissingPerms[([string]$c.TenantId).ToLowerInvariant()] } else { $null })
            gdapStatus = [string]$c.GdapStatus; gdapText = $(if ($c.PSObject.Properties['GdapStatus']) { Get-AsoGdapText $c } else { '' })
            gdapDaysLeft = $(if ([string]$c.GdapStatus -eq 'active' -and (Get-AsoGdapEndDate $c)) { [int][math]::Floor(((Get-AsoGdapEndDate $c) - [datetimeoffset]::UtcNow).TotalDays) } else { $null })
            gdapRoles = $(if ($gri = Get-AsoGdapRoleInfo $c) { @($gri.Granted) } else { $null }); gdapMissingRoles = $(if ($gri -and @($gri.Missing).Count) { @($gri.Missing) } else { $null }); gdapRolesChecked = [bool]($gri -and $gri.Checked)
            writeApp = $(if ($c.Via -and [string]$c.Source -eq 'GDAP' -and (Test-AsoGdapWriteApp)) { if (Test-AsoGdapWriteApproved $c) { 'approved' } else { 'no' } } else { '' })   # GDAP + ALSecuro write app: approved in this customer?
            blocked = $(if (-not $demo -and (Test-AsoTenantBlocked $c)) { [string](Get-AsoBlocked)[([string]$c.TenantId).ToLowerInvariant()].Reason } else { '' })
            reauthReason = $(if ($ss -eq 'reauth') { [string](Get-AsoAuthState).NeedsReauth["Graph|$(([string]$c.TenantId).ToLowerInvariant())"] } elseif ($ss -eq 'partner-reauth' -and $c.Via) { [string](Get-AsoAuthState).NeedsReauth["Graph|$(([string]$c.Via).ToLowerInvariant())"] } else { '' })
        }
    }
}

function Get-AsoTenantsFromBody($Body, [switch]$AllIfEmpty) {
    $ids = @($Body.tenantIds | Where-Object { $_ })
    if (-not $ids.Count -and ($Body.all -or $AllIfEmpty)) { return @(Get-AsoCustomers) }
    @($ids | ForEach-Object { Get-AsoCustomer ([string]$_) } | Where-Object { $_ })
}
function Test-AsoNeedSignIn($Tenants) { @($Tenants | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_) } | ForEach-Object { $_.DisplayName }) }
function New-AsoNeedWrite($Tenants, [string[]]$Types = @(), [switch]$SessionOnly) {
    $pg = Test-AsoProtectedGuard $Tenants; if ($pg) { return $pg }
    $sc = @(Get-AsoWriteScopesFor $Types)
    $n = @($Tenants | Where-Object { $_.Source -ne 'Demo' -and ((-not (Test-AsoSignedIn -Tenant $_ -Client GraphWrite)) -or (-not $SessionOnly -and @(Get-AsoMissingScopes -Tenant $_ -Needed $sc -Resource graphwrite).Count)) })
    if ($n.Count) { $miss = @($n | ForEach-Object { Get-AsoMissingScopes -Tenant $_ -Needed $sc -Resource graphwrite } | Select-Object -Unique); @{ ok = $false; needsWrite = $true; tenantIds = @($n | ForEach-Object { $_.TenantId }); names = @($n | ForEach-Object { $_.DisplayName }); scopes = $sc; missing = $miss; error = "Sign in again to allow changes for: $(($n | ForEach-Object { $_.DisplayName }) -join ', ')" } }
    else {
        # signed in and approved - but does the token that will be used really carry it? (read from the token itself)
        $gapT = @(); $gap = @()
        foreach ($x in @($Tenants | Where-Object { $_.Source -ne 'Demo' })) { $g = @(Get-AsoWriteTokenGap -Tenant $x -Types $Types); if ($g.Count) { $gapT += $x; $gap += $g } }
        if ($gapT.Count) {
            $gap = @($gap | Select-Object -Unique); $nm = @($gapT | ForEach-Object { $_.DisplayName })
            Write-AsoLog "Changes not started for $($nm -join ', '): the sign-in in use does not carry $($gap -join ', ') although it was approved. Nothing was changed." 'WARN'
            # first time: one more sign-in (its token carries the permission). Directly after a sign-in: say so instead of asking again and again.
            return @{ ok = $false; needsWrite = (-not $SessionOnly); tenantIds = @($gapT | ForEach-Object { $_.TenantId }); names = $nm; scopes = $sc; missing = $gap; error = "Nothing was changed for $($nm -join ', '): Microsoft approved $($gap -join ', ') but has not put $(if ($gap.Count -gt 1) { 'them' } else { 'it' }) in the sign-in yet. Wait a minute and start again (ALSecuro then asks for the sign-in once more)." }
        }
        foreach ($x in @($Tenants | Where-Object { $_.Source -ne 'Demo' })) { Write-AsoWriteStart -Tenant $x -Types $Types }
        $null
    }
}
# ---------- changes for many customers: readiness, ready-only runs, pilot first ----------
function Get-AsoChangeReadiness {
    <# One line per customer: can a change of these kinds start now, and if not, what is needed. Nothing is changed and nothing is asked from Microsoft
       beyond what is already known (sign-ins in memory, recorded approvals, GDAP roles read at Partner sign-in).
       state: ready | partly (some kinds are not covered by the GDAP roles: skipTypes) | partner (needs the ONE partner sign-in for changes) |
              approve (ALSecuro write app not approved in the customer) | signin (needs a sign-in for this customer) #>
    param($Tenants, [string[]]$Types = @())
    $gTypes = @($Types | Where-Object { $_ -and $_ -notmatch '^(Exo|Mde|Pv)' } | Select-Object -Unique)
    $needGraph = (-not @($Types | Where-Object { $_ }).Count) -or [bool]$gTypes.Count
    $sc = @(Get-AsoWriteScopesFor $Types); $st = Get-AsoAuthState; $appOn = $false; try { $appOn = [bool](Test-AsoGdapWriteApp) } catch { }
    $needIpps = [bool]@($Types | Where-Object { $_ -match '^(Exo|Pv)' }).Count; $needMde = [bool]@($Types | Where-Object { $_ -match '^Mde' }).Count
    $rdRows = foreach ($t in @($Tenants | Where-Object { $_ })) {
        $tid = ([string]$t.TenantId).ToLowerInvariant(); $isGdap = [bool]($t.Via -and [string]$t.Source -eq 'GDAP')
        $o = [ordered]@{ tenantId = [string]$t.TenantId; name = [string]$t.DisplayName; route = $(if ([string]$t.Source -eq 'Demo') { 'Demo' } elseif ($isGdap) { 'GDAP' } else { 'Direct' }); state = 'ready'; reason = ''; skipTypes = @(); partner = $(if ($isGdap) { [string]$t.Via } else { '' }) }
        if ([string]$t.Source -eq 'Demo') { $o.reason = 'Demo data'; [pscustomobject]$o; continue }
        if (-not $needGraph) { $o.reason = $(if ($isGdap) { 'Uses your partner sign-in for Exchange / Purview / Defender' } else { 'Uses the Exchange / Purview / Defender sign-in of the customer' }); [pscustomobject]$o; continue }
        $own = $st.Sessions.ContainsKey("GraphWrite|$tid"); $miss = @()
        if ($own) { $miss = @(@(Get-AsoMissingScopes -Tenant $t -Needed $sc -Resource graphwrite) + @(Get-AsoWriteTokenGap -Tenant $t -Types $Types) | Where-Object { $_ } | Select-Object -Unique) }
        if ($own -and -not $miss.Count) { $o.reason = 'Signed in for changes (this customer)'; [pscustomobject]$o; continue }
        if ($own) { $o.state = 'signin'; $o.reason = "The sign-in for this customer lacks: $($miss -join ', '). Sign in again."; [pscustomobject]$o; continue }
        if (-not $isGdap) { $o.state = 'signin'; $o.reason = 'Sign in with an admin of the customer.'; [pscustomobject]$o; continue }
        if (-not (Test-AsoGdapUsable $t)) { $o.state = 'signin'; $o.reason = "GDAP cannot be used: $(Get-AsoGdapText $t) This customer is left out until the relationship is active again."; [pscustomobject]$o; continue }
        if (-not $appOn) { $o.state = 'signin'; $o.reason = 'Sign in for this customer with your partner account. With the ALSecuro write app (Settings) one sign-in covers all GDAP customers.'; [pscustomobject]$o; continue }
        if (-not (Test-AsoGdapWriteApproved $t)) { $o.state = 'approve'; $o.reason = 'The ALSecuro write app is not approved in this customer yet.'; [pscustomobject]$o; continue }
        $gap = Get-AsoGdapWriteRoleGap -Tenant $t -Types $gTypes; $gt = @($gap.Gaps | ForEach-Object { [string]$_.Type })
        $gapTxt = $(if ($gt.Count) { 'Not covered by ' + $(if ($gap.Checked) { 'your GDAP roles' } else { 'the roles of the GDAP relationship' }) + ': ' + (@($gap.Gaps | ForEach-Object { "$($_.Type) (needs $($_.Needs -join ' or '))" }) -join '; ') + '.' } else { '' })
        if ($gt.Count -and $gTypes.Count -and -not @($gTypes | Where-Object { $_ -notin $gt }).Count) { $o.state = 'signin'; $o.reason = "$gapTxt This customer is left out: add the missing role to the GDAP relationship in Partner Center, then check again."; [pscustomobject]$o; continue }
        $o.skipTypes = @($gt)
        if (-not (Get-AsoPartnerWriteSession ([string]$t.Via))) { $o.state = 'partner'; $o.reason = ("Covered by the one sign-in for your GDAP customers. $gapTxt").Trim() }
        elseif ($gt.Count) { $o.state = 'partly'; $o.reason = "$gapTxt These kinds are skipped for this customer." }
        else { $o.reason = $(if ($gap.Known) { 'Ready through GDAP (write app approved, roles cover the change)' } else { 'Ready through GDAP (write app approved; your roles in this customer are not known - Microsoft decides)' }) }
        [pscustomobject]$o
    }
    # Exchange / Purview and Defender for Endpoint use their own sign-ins. They do not decide whether a customer can start (the run asks for a missing one at its start),
    # but the table says so in advance - on both routes - instead of a plain "Ready".
    $byId = @{}; foreach ($t in @($Tenants | Where-Object { $_ })) { $byId[[string]$t.TenantId] = $t }
    foreach ($r in @($rdRows)) {
        $t = $byId[[string]$r.tenantId]; $ask = @()
        if ($t -and $r.route -ne 'Demo' -and $r.state -in 'ready', 'partly', 'partner') {
            if ($needIpps -and -not (Get-AsoIppsSessionKey $t)) { $ask += $(if ($r.route -eq 'GDAP') { 'Exchange / Purview: you are asked for your partner sign-in when the run starts.' } else { 'Exchange / Purview: you are asked to sign in with an admin of the customer when the run starts.' }) }
            if ($needMde -and -not (Test-AsoSignedIn -Tenant $t -Client GraphWrite)) { $ask += 'Defender for Endpoint indicators: they use the sign-in for changes, which you are asked for when the run starts.' }
        }
        if ($ask.Count) { $r.reason = (([string]$r.reason).TrimEnd('.', ' ') + '. ' + ($ask -join ' ')).TrimStart('.', ' ') }
        $r | Add-Member -NotePropertyName asks -NotePropertyValue @($ask) -Force
        $r
    }
}
function Get-AsoReadySplit($Tenants, [string[]]$Types = @()) {
    # for a run that takes the ready customers only: who runs, who is left out (with the reason) and which kinds are skipped per customer
    $run = @(); $skip = @(); $skipTypes = @{}
    foreach ($r in @(Get-AsoChangeReadiness $Tenants $Types)) {
        if ($r.state -in 'ready', 'partly') { $run += [string]$r.tenantId; if (@($r.skipTypes).Count) { $skipTypes[[string]$r.tenantId] = @{ Types = @($r.skipTypes); Reason = [string]$r.reason } } }
        else { $skip += [pscustomobject]@{ TenantId = [string]$r.tenantId; Name = [string]$r.name; Reason = [string]$r.reason } }
    }
    @{ Run = @($run); Skip = @($skip); SkipTypes = $skipTypes }
}
function New-AsoNotStartedRow($Row, [string]$Why) {
    [pscustomobject]@{ Type = [string]$Row.Type; Name = [string]$Row.Name; Action = ''; Outcome = 'Skipped'; Detail = "Not started: $Why"; TenantId = [string]$Row.TenantId; Tenant = $(try { [string](Get-AsoCustomer ([string]$Row.TenantId)).DisplayName } catch { '' }); Id = '' }
}
function Test-AsoPilotGuard($Body, $Tenants, [string]$Kind) {
    <# A change for more than one real customer first runs on ONE of them (the pilot). The run for the others is accepted for 60 minutes after a
       single-customer run of the same kind has finished. Demo customers do not count. Returns the refusal, or $null. #>
    $real = @($Tenants | Where-Object { $_ -and [string]$_.Source -ne 'Demo' }); if ($real.Count -le 1) { return $null }
    $p = $script:AsoPilot[$Kind]
    if ($p -and ((Get-Date) - [datetime]$p.At).TotalMinutes -le 60 -and [string]$p.TenantId -notin @($real | ForEach-Object { [string]$_.TenantId })) { return $null }
    @{ ok = $false; needsPilot = $true; error = "This change is for $($real.Count) customers. Run it for ONE customer first (the pilot), check the result, then continue with the others. Nothing was changed." }
}
function Add-AsoChangeLogRun([string]$Kind, $Rows, $Job, $Tenant = $null, $State = $null) {
    <# Called when a change job has finished: one change-log entry per customer that the run tried to change. Previews and runs that found nothing to do are not logged.
       Never throws - a log problem must not hide the result of the run (it is written to the activity log instead). #>
    try {
        if ($Job -and $Job.Arguments -and $Job.Arguments.Dry) { return }
        $o = @($Rows | Where-Object { $_ -and $_.PSObject.Properties['Outcome'] -and $_.Outcome -and [string]$_.Outcome -ne 'WhatIf' })
        if ($Tenant) { foreach ($x in $o) { if (-not $x.PSObject.Properties['TenantId'] -or -not $x.TenantId) { $x | Add-Member -NotePropertyName TenantId -NotePropertyValue ([string]$Tenant.TenantId) -Force } } }
        $o = @($o | Where-Object { $_.PSObject.Properties['TenantId'] -and $_.TenantId })
        if ($State -and $State.Failed) {
            $targets = @($Tenant) + @($Job.Arguments.T) + @($Job.Arguments.Tenants) + @($Job.Arguments.Groups | ForEach-Object { $_.Tenant }) + @($Job.Arguments.Work | ForEach-Object { $_.Tenant })
            foreach ($target in @($targets | Where-Object { $_ -and $_.TenantId } | Sort-Object TenantId -Unique)) {
                if (-not @($o | Where-Object { [string]$_.TenantId -ieq [string]$target.TenantId }).Count) {
                    $o += [pscustomobject]@{ TenantId = [string]$target.TenantId; Tenant = [string]$target.DisplayName; Type = 'Item'; Outcome = 'Unknown' }
                }
            }
        }
        $started = ''; try { $started = ([datetime]$Job.Info.started).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { }
        $runId = [guid]::NewGuid().ToString('N'); $initiator = if ($Kind -eq 'Deploy (automatic rule)') { 'system' } else { '' }
        foreach ($g in @($o | Group-Object { ([string]$_.TenantId).ToLowerInvariant() })) {
            if (-not @($g.Group | Where-Object { [string]$_.Outcome -notin 'Skipped', 'AlreadyPresent', 'Unchanged', 'Exists', 'AlreadyGone', 'NotStarted' }).Count) { continue }
            $counts = @{}; $items = @()
            foreach ($x in $g.Group) {
                $outcome = [string]$x.Outcome
                if ($outcome -eq 'Failed' -and [string]$x.Detail -match '(^Only partly (created|updated):|could not be put back)') { $outcome = 'Partial' }
                elseif ($outcome -eq 'Failed' -and [string]$x.Detail -match '^Stopped for this customer:') { $outcome = 'Unknown' }
                $k = $outcome -replace '[^A-Za-z]', ''; if ($k) { $counts[$k] = 1 + [int]$counts[$k] }
                $items += [pscustomobject]@{ Type = [string]$x.Type; Outcome = $outcome }
            }
            $c = Get-AsoCustomer $g.Name; if (-not $c -and $Tenant -and ([string]$Tenant.TenantId) -ieq $g.Name) { $c = $Tenant }
            $who = Get-AsoWriteActor $c
            $rps = @(); if ($c -and $started) { try { $from = ([datetime]$started).ToUniversalTime().AddSeconds(-2); $rps = @(Get-ChildItem -LiteralPath (Get-AsoBackupDir $c) -Filter 'restorepoint-*.json' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $from } | Sort-Object LastWriteTimeUtc | ForEach-Object { $_.Name }) } catch { } }
            $name = if ($c) { [string]$c.DisplayName } else { [string](@($g.Group | Where-Object { $_.PSObject.Properties['Tenant'] -and $_.Tenant } | Select-Object -First 1).Tenant) }
            [void](Add-AsoChangeLogEntry -Kind $Kind -TenantId $g.Name -Customer $name -Account ([string]$who.Account) -Route ([string]$who.Route) -Counts $counts -RestorePoints $rps -StartedUtc $started -Job ([string]$Job.Name) -RunId $runId -Initiator $initiator -Items $items)
        }
    } catch { Write-AsoLog "Change log: the entry for '$Kind' could not be written: $($_.Exception.Message)" 'ERROR' }
}
# ---- change log for runs that finish outside a job's OnDone (Purview runs write their result to files; the browser may be closed by then) ----
$script:ChangeLogPending = New-Object System.Collections.ArrayList; $script:ChangeLogPendingTick = Get-Date
function Get-AsoChangeLogPendingFile { Join-Path (Get-AsoSubDir 'changelog') 'pending.json' }
function Save-AsoChangeLogPending { Save-AsoJson -Object @($script:ChangeLogPending.ToArray()) -Path (Get-AsoChangeLogPendingFile) -Depth 5 }
function Restore-AsoChangeLogPending {
    $f = Get-AsoChangeLogPendingFile; if (-not (Test-Path -LiteralPath $f)) { return }
    try {
        $finished = @{}; foreach ($e in [object[]](Get-AsoChangeLog)) { if ($e.runId) { $finished[$e.runId] = $true } }
        foreach ($p in @(Read-AsoJson $f)) { if ($p -and $p.RunId -and -not $finished[[string]$p.RunId]) { [void]$script:ChangeLogPending.Add($p) } }
    } catch { Write-AsoLog "Change log: pending Purview runs could not be restored: $($_.Exception.Message)" 'ERROR' }
}
Restore-AsoChangeLogPending
function Add-AsoChangeLogPending([string]$Type, $Tenant, [string]$Kind, [hashtable]$Extra = @{}) {
    <# Remembers a started Purview change run. Who is signed in is read NOW (the sign-in can be gone when the run ends). One pending run per type and customer. #>
    try {
        if (-not $Tenant -or [string]$Tenant.Source -eq 'Demo') { return }
        $tid = ([string]$Tenant.TenantId).ToLowerInvariant(); $who = Get-AsoWriteActor $Tenant 'Purview'
        foreach ($x in @($script:ChangeLogPending | Where-Object { $_.Type -eq $Type -and $_.TenantId -eq $tid })) {
            [void](Add-AsoChangeLogEntry -Kind $x.Kind -TenantId $x.TenantId -Customer $x.Customer -Account $x.Account -Route $x.Route -Counts @{ Unknown = 1 } -StartedUtc ([datetime]$x.Started).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') -Job $x.Kind -RunId $x.RunId)
            $script:ChangeLogPending.Remove($x)
        }
        [void]$script:ChangeLogPending.Add([pscustomobject]@{ Type = $Type; TenantId = $tid; Customer = [string]$Tenant.DisplayName; Kind = $Kind; Started = (Get-Date); Account = [string]$who.Account; Route = [string]$who.Route; Extra = $Extra; RunId = [guid]::NewGuid().ToString('N') })
        Save-AsoChangeLogPending
    } catch { Write-AsoLog "Change log: the start of '$Kind' could not be noted: $($_.Exception.Message)" 'WARN' }
}
function Get-AsoOutcomeCounts($Outcomes) { $c = @{}; foreach ($o in @($Outcomes)) { $k = ([string]$o) -replace '[^A-Za-z]', ''; if ($k -and $k -ne 'WhatIf') { $c[$k] = 1 + [int]$c[$k] } }; $c }
function Get-AsoPendingPurviewLog($Pending, [string]$Kind) {
    if ($Pending.Extra.LogFile) {
        $f = [string]$Pending.Extra.LogFile
        if (-not (Test-Path -LiteralPath $f)) { return @{ exists = $false; done = $false; failed = $false; raw = '' } }
        $raw = Read-AsoSharedText $f; $done = $raw -match '##DONE##'
        return @{ exists = $true; done = $done; failed = ($done -and $raw -match '(?im)^ERROR:|auto-install failed|mismatch and auto-install|is required to continue|could not be loaded|not recognized as'); raw = $raw }
    }
    $li = Get-AsoPurviewLogInfo $Kind $Pending.TenantId
    @{ exists = $li.exists; done = $li.done; failed = $li.failed; raw = $(if ($li.exists) { [string](Read-AsoSharedText (Get-AsoPurviewLogFile $Kind $Pending.TenantId)) } else { '' }) }
}
function Complete-AsoChangeLogPending {
    <# Called from the tick: writes results for pending Purview runs, or an unknown outcome after six hours. #>
    if (-not $script:ChangeLogPending.Count) { return }
    foreach ($p in @($script:ChangeLogPending)) {
        try {
            $counts = $null
            if ($p.Type -eq 'pvrun') {
                $li = Get-AsoPendingPurviewLog $p 'run'
                if ($li.exists -and ($li.done -or ((Get-Date) - [datetime]$p.Started).TotalHours -gt 6)) {
                    $oc = @(); foreach ($ln in @($li.raw -split "`r?`n")) { if ($ln -like '##ROW##*') { try { $oc += [string](($ln.Substring(7) | ConvertFrom-Json).Outcome) } catch { } } }
                    $counts = Get-AsoOutcomeCounts $oc; if ($li.failed -or -not $li.done) { $counts['Unknown'] = 1 }
                    if (-not $counts.Count) { $counts = @{ NothingChanged = 1 } }
                }
            } elseif ($p.Type -eq 'pvremove') {
                $r = $null; if ($p.Extra.ResultFile) { $r = Read-AsoPurviewJson ([string]$p.Extra.ResultFile) $p.Started }
                if ($null -ne $r) { $counts = Get-AsoOutcomeCounts @($r | Where-Object { $_ } | ForEach-Object { $_.Outcome }); if (-not $counts.Count) { $counts = @{ NothingChanged = 1 } } }
                else { $li = Get-AsoPendingPurviewLog $p 'remove'; if ($li.exists -and $li.done -and ((Get-Date) - [datetime]$p.Started).TotalSeconds -gt 20) { $counts = @{ Unknown = 1 } } }
            }
            if (-not $counts -and ((Get-Date) - [datetime]$p.Started).TotalHours -gt 6) { $counts = @{ Unknown = 1 } }
            if ($counts) {
                if (@($counts.Keys | Where-Object { $_ -notin 'NothingChanged', 'Skipped', 'AlreadyPresent', 'Unchanged', 'Exists', 'AlreadyGone', 'NotStarted' }).Count) {
                    [void](Add-AsoChangeLogEntry -Kind $p.Kind -TenantId $p.TenantId -Customer $p.Customer -Account $p.Account -Route $p.Route -Counts $counts -StartedUtc ([datetime]$p.Started).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') -Job $p.Kind -RunId $p.RunId)
                }
                $script:ChangeLogPending.Remove($p)
                Save-AsoChangeLogPending
            }
        } catch { Write-AsoLog "Change log: the entry for '$($p.Kind)' ($($p.Customer)) could not be written: $($_.Exception.Message)" 'ERROR' }
    }
}
function Add-AsoAzureChangeLog([string]$TenantId, [string]$Kind, [bool]$WhatIf, $State, [hashtable]$Actor) {
    <# Called when an Azure remediation ('rem') or rollback ('rb') job has ended: one entry with the number of resources per result, read from the run's own result file. Never throws. #>
    try {
        if ($WhatIf) { return }
        $c = Get-AsoCustomer $TenantId; if (-not $c -or $c.Source -eq 'Demo') { return }
        $since = if ($Kind -eq 'rem') { $script:AzureRemStart[$TenantId] } else { $script:AzureRemStart["$TenantId|rb"] }; if (-not $since) { $since = (Get-Date).AddHours(-3) }
        $dir = Join-Path (Get-AsoTenantDir $TenantId) 'azure'; $oc = @()
        $f = Get-ChildItem $dir -Filter $(if ($Kind -eq 'rem') { 'AzureSecurityReview*.json' } else { 'AzureSecurityRollback*.json' }) -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since.AddSeconds(-2) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($f) { $doc = Read-AsoJson $f.FullName
            if ($Kind -eq 'rem') { $plan = $script:AzureRemPlan[$TenantId]; $oc = @(@($doc.Results) | Where-Object { $_ -and [string]$_.Category -ne 'Unreviewed' -and (-not $plan -or [string]$_.ControlId -in @($plan.controls)) } | ForEach-Object { [string]$_.NewStatus }) }
            else { $oc = @(@($doc.Results) | Where-Object { $_ } | ForEach-Object { [string]$_.Outcome }) } }
        $counts = Get-AsoOutcomeCounts $oc; if (-not $counts.Count) { $counts = @{ Unknown = 1 } }
        if (-not $Actor) { $Actor = Get-AsoWriteActor $c 'Azure' }
        $kindText = if ($Kind -eq 'rem') { 'Azure remediation' } else { 'Azure rollback' }
        [void](Add-AsoChangeLogEntry -Kind $kindText -TenantId $TenantId -Customer ([string]$c.DisplayName) -Account ([string]$Actor.Account) -Route ([string]$Actor.Route) -Counts $counts -StartedUtc $since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') -Job $kindText)
    } catch { Write-AsoLog "Change log: the Azure entry could not be written: $($_.Exception.Message)" 'ERROR' }
}
function Set-AsoPilotDone([string]$Kind, $Rows) {
    # called when a change job has finished: a run that touched exactly one real customer and did not fail completely counts as the pilot
    try {
        $o = @($Rows | Where-Object { $_ -and $_.PSObject.Properties['Outcome'] -and $_.PSObject.Properties['TenantId'] -and $_.TenantId }); $ids = @($o | ForEach-Object { [string]$_.TenantId } | Select-Object -Unique)
        if ($ids.Count -ne 1) { return }
        if (-not @($o | Where-Object { $_.Outcome -notin 'Failed', 'Skipped' }).Count) { return }
        $script:AsoPilot[$Kind] = @{ At = (Get-Date); TenantId = $ids[0] }
    } catch { }
}
function New-AsoNeedWriteFor($Tenants, [string[]]$Types = @(), [switch]$SessionOnly) {
    # Graph types need the write sign-in; Exchange / Defender for Office 365 and Purview types the Exchange (Purview) sign-in; Defender for Endpoint types the Defender API - never Graph write scopes for those
    $pg = Test-AsoProtectedGuard $Tenants; if ($pg) { return $pg }
    $all = @($Types | Where-Object { $_ }); $g = @($all | Where-Object { $_ -notmatch '^(Exo|Mde|Pv)' })
    if ($g.Count -or -not $all.Count) { $nw = New-AsoNeedWrite $Tenants $g -SessionOnly:$SessionOnly; if ($nw) { return $nw } }
    if (@($all | Where-Object { $_ -match '^(Exo|Pv)' }).Count) { $np = New-AsoNeedPurviewSignIn $Tenants; if ($np) { $np.error = "Sign in to Exchange Online / Purview for: $(($np.tenantIds | ForEach-Object { (Get-AsoCustomer $_).DisplayName }) -join ', ')"; return $np } }
    if (@($all | Where-Object { $_ -like 'Mde*' }).Count -and (Get-Command New-AsoNeedMde -ErrorAction SilentlyContinue)) { $nm = New-AsoNeedMde $Tenants -Write; if ($nm) { return $nm }; $nc = New-AsoNeedMdeConsent $Tenants -Write; if ($nc) { return $nc } }
    $null
}
function Test-AsoNeedWrite($Tenants) { @($Tenants | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_ -Client GraphWrite) } | ForEach-Object { $_.DisplayName }) }
function Get-AsoSectionTitle([string]$Id) { $c = Get-AsoAssessmentCatalog | Where-Object Id -eq $Id; if ($c) { [string]$c.Title } elseif ($Id -eq 'PolicyRead') { 'Policy compare' } elseif ($Id -eq 'PimPolicy') { 'PIM role settings' } elseif ($Id -eq 'BackupRead') { 'Configuration backup and golden snapshots' } elseif ($Id -like 'Inv*') { "Reading $($Id.Substring(3) -creplace '([a-z])([A-Z])', '$1 $2') for the Delete window" } else { $Id } }
function New-AsoNeedScopes($Tenants, [string[]]$Sections) {
    # Read permissions are asked per section, only when that section is used. Returns $null when everything needed is already granted.
    $need = @(); $scopes = @{}; $secs = @{}
    foreach ($t in @($Tenants | Where-Object { $_.Source -ne 'Demo' })) {
        $m = @(); foreach ($sid in $Sections) { $x = @(Get-AsoMissingScopes -Tenant $t -Needed (Get-AsoReadScopesFor @($sid))); if ($x.Count) { $m += $x; $secs[$sid] = $true } }
        if ($m.Count) { $need += $t; foreach ($x in @(Get-AsoMissingScopes -Tenant $t -Needed (Get-AsoAllReadScopes))) { $scopes[$x] = $true }; foreach ($x in $m) { $scopes[$x] = $true } }   # one prompt for ALL missing read scopes, not one per section
    }
    if (-not $need.Count) { return $null }
    @{ ok = $false; needsScopes = $true; tenantIds = @($need | ForEach-Object { $_.TenantId }); names = @($need | ForEach-Object { $_.DisplayName }); scopes = @($scopes.Keys | Sort-Object); sections = @($secs.Keys | ForEach-Object { Get-AsoSectionTitle $_ }); error = "More permissions are needed for: $(($secs.Keys | ForEach-Object { Get-AsoSectionTitle $_ }) -join ', ')" }
}
function New-AsoNeedApps { if (-not (Test-AsoOwnAppsEnabled)) { return $null }; if ((Get-AsoConfig).auth.allowGenericSignIn -eq $true) { return $null }; $st0 = Get-AsoAppStatus; if ($st0.Registered -and -not $st0.NeedsUpdate) { return $null }; @{ ok = $false; needsApps = $true; error = 'ALSecuro has to register its own Microsoft Entra apps first (one time).' } }
function Start-AsoGdapSyncJob([switch]$Quiet) {
    # every remembered partner sign-in: refresh the GDAP customer list, then approve the ALSecuro app in new customers (no browser - a missing approval is only reported)
    $pt = @((Get-AsoAuthState).Sessions.Keys | Where-Object { [string]$_ -like 'Graph|*' } | ForEach-Object { ([string]$_).Split('|')[1] } | Where-Object { $p = $_; @(Get-AsoCustomers | Where-Object { [string]$_.Via -ieq $p }).Count })
    if (-not $pt.Count) { return $false }
    [void](Add-AsoWebJob -Quiet:$Quiet -Name 'GDAP customer sync' -Arguments @{ P = @($pt); C = [bool](Get-AsoLocalSetting 'gdapAutoConsent' $true); Automatic = [bool]$Quiet } -Script {
            foreach ($p in @($AsoArgs.P)) {
                try { $c = @(Sync-AsoGdapCustomers -PartnerTenantId $p); $c | ForEach-Object { [pscustomobject]@{ TenantId = [string]$_.TenantId } }; "GDAP customers refreshed: $($c.Count) listed." } catch { "GDAP customer sync: $(([string]$_.Exception.Message) -replace '^\w+:\s*', '')" ; continue }
                if ($AsoArgs.C -and (Test-AsoGdapAppReady)) { try { Format-AsoGdapConsentSummary (Grant-AsoGdapAppConsent -PartnerTenantId $p -Automatic:([bool]$AsoArgs.Automatic)) } catch { "ALSecuro app approval: $($_.Exception.Message)" } }
            }
        } -OnDone { param($s) $m = @($s.Output | Where-Object { $_ -is [string] -and $_ }); if ($m.Count) { Write-AsoLog ($m -join ' ') }; $m -join ' ' })
    $true
}
function New-AsoErr([string]$Msg) { @{ ok = $false; error = $Msg } }
function New-AsoNeedConfirm([string]$Msg, [string]$Typed = '') { @{ ok = $false; needsConfirm = $true; message = $Msg; typed = $Typed } }
function Test-AsoConfirmed($Body, [string]$Word = '') { [bool]$Body.confirmed -and (-not $Word -or [string]$Body.typed -ceq $Word) }   # delete / undo operations also need the word typed ('DELETE' / 'UNDO')

function Register-AsoRow($Row, [string]$Kind) {
    # inventory rows: two objects with the same name (stale devices, copied policies) never share an id
    $sha = [Security.Cryptography.SHA1]::Create(); $id = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$($Row.TenantId)|$($Row.Family)|$($Row.Type)|$($Row.Name)|$Kind$(if (-not $Row.Family -and $Row.PSObject.Properties['CurrentId'] -and $Row.CurrentId) { '|' + [string]$Row.CurrentId } elseif (-not $Row.Family -and $Row.PSObject.Properties['Resource'] -and $Row.Resource -and $Row.Resource.PSObject.Properties['sourceId'] -and $Row.Resource.sourceId) { '|src:' + [string]$Row.Resource.sourceId })")) | ForEach-Object { $_.ToString('x2') }); $script:RowIndex[$id] = $Row
    [pscustomobject]@{ id = $id; tenant = $Row.Tenant; tenantId = $Row.TenantId; state = $Row.State; type = $Row.Type; name = $Row.Name; risk = $Row.Risk; detail = $Row.Detail; family = [string]$Row.Family; familyTitle = $(if ($Row.Family -eq 'Import') { 'Imported folder' } elseif ($Row.Family) { [string](Get-AsoPackageFamily ([string]$Row.Family)).title } else { '' }); tier = [string]$Row.Tier; licenceNote = $(if ($Row.PSObject.Properties['LicenceNote']) { [string]$Row.LicenceNote } else { '' }); support = $(if ($Row.PSObject.Properties['Support'] -and $Row.Support) { Format-AsoSupport ([string]$Row.Support) } else { '' }); onboarding = [bool]($Row.PSObject.Properties['Resource'] -and $Row.Resource -and $Row.Resource.PSObject.Properties['onboarding'] -and $Row.Resource.onboarding); portal = (Get-AsoPortalUrl $Row.TenantId $Row.Type $Row.CurrentId) }
}
function Get-AsoRowsByIds($Ids) { @($Ids | ForEach-Object { $script:RowIndex[[string]$_] } | Where-Object { $_ }) }

function Test-AsoGuid([string]$s) { (-not $s) -or ($s -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') }   # empty = optional, otherwise a real GUID

# ---------- API router ----------
function Invoke-AsoApi {
    param([string]$Method, [string]$Path, $Body, $Query, $Ctx)
    $key = "$Method $Path"
    # someone is working in a window that changes customers: the approved fix rule keeps out of the way for 10 minutes
    if ($Method -eq 'POST' -and $Path -match '^(azure|azurewritesignin|backup|breakglass|clone|drift|fix|golden|history|import|mde|pim|pkg|purview|remove|tenant|tsettings|undo|writesignin)(/|$)') { $script:LastChangeRequest = Get-Date }
    $ro = Test-AsoReadOnlyGuard $Method $Path $Body; if ($ro) { return $ro }   # read-only mode: one guard in front of every change route
    switch ($key) {
        'GET ping' { return @{ ok = $true } }   # heartbeat of an open browser window (keeps the idle shutdown away)
        'GET state' { return Get-AsoApiState }
        'GET status' { return Get-AsoStatusView }
        'GET msp/brief' { return Get-AsoMspBrief $Query }
        'POST status/refresh' { return Start-AsoStatusJob $Body }
        'POST status/cancel' { if ($script:StatusStop) { $script:StatusStop.Value = $true }; return @{ ok = $true; message = 'Status will stop between source reads.' } }
        'GET status/details' { return Get-AsoStatusDetails $Query }
        'POST status/settings' { try { $s = Set-AsoStatusSettings $Body; return @{ ok = $true; settings = $s; message = 'Status settings saved on this PC. Cached evidence is reevaluated without Graph.' } } catch { return New-AsoErr (Get-AsoErrText $_) } }
        'GET ping' { return @{ ok = $true } }
        'POST quit' { $script:Web.Running = $false; return @{ ok = $true } }
        'GET purview/log' { return Api-PurviewLog $Query }
        'GET azure/plan' { $ids = @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' }); return @{ ok = $true; rows = @(Get-AsoAzurePlanRows $ids); tenants = @(Get-AsoAzurePlanTenants $ids); inputs = $(try { (Read-AsoJson (Join-Path (Get-AsoRoot) 'config\azure-remediation-controls.json')).inputs } catch { $null }); staleHours = $(try { [double](Get-AsoConfig).refresh.azureAuditHours } catch { 24 }) } }
        'GET azure/targets' { return Api-AzureTargets $Query }
        'GET async' { $x = $script:AsyncResults[[string]$Query['key']]; if (-not $x) { return New-AsoErr 'Unknown or expired request.' }; return @{ ok = $true; done = [bool]$x.done; failed = [bool]$x.failed; error = [string]$x.error; rows = @($x.rows) } }
        'GET azure/rollback' { return Api-AzureRollback $Query }
        'GET azure/snapshots' { return Api-AzureSnapshots }
        'GET purview/deployments' { return Api-PurviewDeployments }
        'GET azure/remediation' { return Api-AzureRemediation $Query }
        'GET messages' { return @{ ok = $true; jobs = @(Get-AsoJobHistoryPersisted) } }
        'GET log' {
            $f = Join-Path (Get-AsoSubDir 'logs') ('aso-{0}.log' -f (Get-Date).ToString('yyyyMMdd')); $pos = [long]($Query['pos']); if (-not $pos) { $pos = 0 }
            if (-not (Test-Path $f)) { return @{ ok = $true; pos = 0; text = '' } }
            $len = (Get-Item $f).Length; if ($pos -gt $len -or $pos -le 0) { $pos = [math]::Max(0, $len - 20000) }
            $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite'); [void]$fs.Seek($pos, 'Begin'); $txt = (New-Object IO.StreamReader($fs)).ReadToEnd(); $np = $fs.Position; $fs.Close()
            return @{ ok = $true; pos = $np; text = $txt }
        }
        'GET uistate' { return @{ ok = $true; state = (Get-AsoUiState) } }
        'POST groups/save' {
            $old = @(Get-AsoManualGroups | Where-Object { $_.id -eq [string]$Body.id } | Select-Object -First 1)
            try { $g = Set-AsoCustomerGroup -Id ([string]$Body.id) -Name ([string]$Body.name) -Members @(@($Body.members) | ForEach-Object { [string]$_ }) } catch { return @{ ok = $false; error = [string]$_.Exception.Message } }
            if (-not $old.Count -or [string]$old[0].name -cne [string]$g.name -or ((@($old[0].members | Sort-Object) -join '|') -cne (@($g.members | Sort-Object) -join '|'))) { Add-AsoLocalChange 'Customer group saved' }
            Write-AsoLog "Customer group saved: '$($g.name)' with $(@($g.members).Count) customer(s)."
            return @{ ok = $true; id = $g.id; message = "Group '$($g.name)' saved ($(@($g.members).Count) customer(s))." }
        }
        'POST groups/delete' {
            $gn = [string](@(Get-AsoManualGroups | Where-Object { $_.id -eq [string]$Body.id })[0]).name
            if (-not (Remove-AsoCustomerGroup ([string]$Body.id))) { return @{ ok = $false; error = 'The group no longer exists.' } }
            Add-AsoLocalChange 'Customer group deleted'
            Write-AsoLog "Customer group deleted: '$gn' (the customers are unchanged)."
            return @{ ok = $true; message = "Group '$gn' deleted. The customers are unchanged." }
        }
        'POST uistate' {
            $allowed = 'theme', 'page', 'selected', 'fields', 'assess', 'alertsFilter', 'dashFilter', 'dashLayout', 'alertFilters', 'scope', 'repFilter', 'sol', 'navTree', 'dashView', 'dashGroups', 'tableCols', 'azFilter', 'custFilter', 'lastRun_deploy', 'lastRun_delete', 'solSaved'; $patch = @{}
            foreach ($k in $allowed) { if ($Body.ContainsKey($k)) { $patch[$k] = $Body[$k] } }
            if ($patch.ContainsKey('solSaved')) { $patch.solSaved = [object[]](ConvertTo-AsoSavedSelections $patch.solSaved) }
            if (($patch | ConvertTo-Json -Depth 8 -Compress).Length -gt 120000) { return New-AsoErr 'State too large.' }
            if ($patch.ContainsKey('theme') -and $patch.theme -notin 'light', 'dark') { $patch.Remove('theme') }
            Set-AsoUiState $patch; return @{ ok = $true }
        }
        'GET security' { return Api-Security }
        'GET permissions' {
            # everything ALSecuro may ask for: read permissions per section, write permissions per kind of change, and the GDAP roles a partner admin needs
            $read = @($script:AsoSectionScopes.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{ section = (Get-AsoSectionTitle $_); scopes = (@($script:AsoSectionScopes[$_]) -join ', ') } })
            $write = @($script:AsoWriteScopeByType.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{ type = $_; scopes = (@($script:AsoWriteScopeByType[$_]) -join ', ') } })
            $g = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/gdap-roles.json')
            return @{ ok = $true; base = (@($script:AsoBaseScopes) -join ', '); onboarding = @(Get-AsoAllReadScopes).Count; read = $read; write = $write; gdap = @($g.rows); gdapNote = [string]$g._comment } }
        'POST security/remember' { $old = [bool](Get-AsoLocalSetting 'rememberSignIns' $true); Set-AsoLocalSetting 'rememberSignIns' ([bool]$Body.enabled); if ($Body.enabled) { Save-AsoTokenCache } else { Clear-AsoTokenCache }; if ($old -ne [bool]$Body.enabled) { Add-AsoLocalChange 'Remember sign-ins setting changed' }; return @{ ok = $true; message = $(if ($Body.enabled) { 'Sign-ins are remembered (encrypted for your Windows account).' } else { 'Sign-ins are no longer remembered; the stored file was deleted.' }) } }
        'GET security/sessions' { return @{ ok = $true; sessions = @(Get-AsoRememberedSessions) } }
        'POST security/keepalive' {
            # no input is taken from the page: renews the remembered READ sign-ins now (the same work as the daily keep-alive)
            if (Test-AsoJobRunning 'Sign-in keep-alive') { return @{ ok = $true; message = 'The sign-in check is already running.' } }
            $script:KeepAliveTick = Get-Date
            [void](Add-AsoWebJob -Quiet -Immediate -Name 'Sign-in keep-alive' -Arguments @{ Force = $true } -Script { Invoke-AsoSessionKeepAlive -Force:([bool]$AsoArgs.Force) } -OnDone { param($s) $x = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['Renewed'] }) | Select-Object -Last 1; if ($x) { Write-AsoLog "Sign-in check: $($x.Renewed) renewed, $($x.NeedsReauth) need a new sign-in, $($x.Errors) not reached" }; '' })
            return @{ ok = $true; message = 'Checking the remembered sign-ins - the table updates in a few seconds.' } }
        'POST gdap/sync' { if (Test-AsoJobRunning 'GDAP customer sync') { return @{ ok = $true; message = 'The GDAP customer sync is already running.' } }; $script:GdapSyncTick = Get-Date; if (-not (Start-AsoGdapSyncJob)) { return New-AsoErr 'No partner sign-in yet - use Partner sign-in first.' }; return @{ ok = $true; message = 'Refreshing the GDAP customer list...' } }
        'POST gdap/consent' {
            # explicit operator action: approves the ALSecuro app (read permissions) in the selected GDAP customers - or all - through Partner Center
            if (-not (Test-AsoGdapAppReady)) { return New-AsoErr 'GDAP customers are read with your partner sign-in (Microsoft Graph Command Line Tools) - there is no ALSecuro app to approve. This is only used when "ALSecuro apps for GDAP customers" is switched on in Settings.' }
            $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Source -eq 'GDAP' -and $_.Via }); if (-not $t.Count) { $t = @(Get-AsoCustomers | Where-Object { $_.Source -eq 'GDAP' -and $_.Via }) }
            if (-not $t.Count) { return New-AsoErr 'No GDAP customers - use Partner sign-in first.' }
            if (-not $Body.confirmed) { return New-AsoNeedConfirm "Approve the ALSecuro app (read permissions) in $($t.Count) GDAP customer(s) through Partner Center? It is added as an enterprise app in each customer, as an admin consent would. A customer approved with an older permission list is re-approved (approval removed and granted again with the full list). Your partner user needs the AdminAgents group and Cloud Application Administrator through GDAP." }
            [void](Add-AsoWebJob -Name 'Approve ALSecuro app (GDAP)' -Arguments @{ T = @($t) } -Script {
                    $o = @(); foreach ($g in @($AsoArgs.T | Group-Object { ([string]$_.Via).ToLowerInvariant() })) { $o += Format-AsoGdapConsentSummary (Grant-AsoGdapAppConsent -PartnerTenantId $g.Name -Tenants @($g.Group) -Interactive -Force) }
                    $o -join ' ' } -OnDone { param($s) $m = @($s.Output | Where-Object { $_ -is [string] }) | Select-Object -Last 1; if ($m) { $m } else { 'Done.' } })
            return @{ ok = $true } }
        'POST gdap/consentwrite' {
            # explicit operator action only: approves the ALSecuro WRITE app in the selected GDAP customers (never done by the automatic refresh)
            if (-not (Test-AsoGdapWriteApp)) { return New-AsoErr 'The ALSecuro write app is used only when "ALSecuro apps for GDAP customers" is switched on in Settings and both apps are registered and up to date.' }
            $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Source -eq 'GDAP' -and $_.Via }); if (-not $t.Count) { return New-AsoErr 'Select the GDAP customers on the Customers page first - the write app is approved only where you choose.' }
            if (-not $Body.confirmed) { return New-AsoNeedConfirm "Approve the ALSecuro WRITE app in $($t.Count) selected GDAP customer(s) through Partner Center ($(@($t | Select-Object -First 5 | ForEach-Object { [string]$_.DisplayName }) -join ', ')$(if ($t.Count -gt 5) { ', ...' }))? It is added as an enterprise app with the write permissions ALSecuro needs for deployments, restores and deletes. Nothing is changed in the customer by this; changes still need 'Enable changes' each session. Your partner user needs the AdminAgents group and Cloud Application Administrator through GDAP." }
            [void](Add-AsoWebJob -Name 'Approve ALSecuro write app (GDAP)' -Arguments @{ T = @($t) } -Script {
                    $o = @(); foreach ($g in @($AsoArgs.T | Group-Object { ([string]$_.Via).ToLowerInvariant() })) { $o += Format-AsoGdapConsentSummary (Grant-AsoGdapAppConsent -PartnerTenantId $g.Name -Tenants @($g.Group) -Interactive -Force -WriteOnly) }
                    $o -join ' ' } -OnDone { param($s) $m = @($s.Output | Where-Object { $_ -is [string] }) | Select-Object -Last 1; if ($m) { $m } else { 'Done.' } })
            return @{ ok = $true } }
        'POST gdap/ownapps' {
            # Settings switch: ALSecuro apps for GDAP customers only (direct customers always keep Microsoft Graph Command Line Tools). Changes nothing at Microsoft by itself.
            $on = [bool]$Body.enabled
            if ($on -and -not $Body.confirmed) { return New-AsoNeedConfirm 'Use the ALSecuro apps for GDAP customers? What happens next: (1) the two apps are registered in YOUR partner tenant (button below, once); (2) you use Partner sign-in again - it then signs in with the ALSecuro read app; (3) the read app is approved in your GDAP customers through Partner Center; (4) the write app is approved only in the customers you choose. Direct customers are not affected. This route could not be tested against real tenants by the developer - switch it off again to return to the Microsoft sign-in.' }
            $old = [bool](Get-AsoLocalSetting 'gdapOwnApps' $false); Set-AsoLocalSetting 'gdapOwnApps' $on; if ($old -ne $on) { Add-AsoLocalChange 'GDAP app setting changed' }; $v = Get-AsoGdapAppsView
            return @{ ok = $true; message = $(if (-not $on) { 'ALSecuro apps for GDAP are off. Use Partner sign-in again to go back to the Microsoft sign-in; nothing was removed from customers.' } elseif (-not $v.registered) { 'Switched on. Next: register the ALSecuro apps (button below).' } elseif ($v.needsUpdate) { 'Switched on. Next: update the ALSecuro apps (button below), then use Partner sign-in again.' } else { 'Switched on. Next: use Partner sign-in again (Customers page).' }) } }
        'POST gdap/check' {
            $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Via }); if (-not $t.Count) { $t = @(Get-AsoCustomers | Where-Object { $_.Source -eq 'GDAP' -and $_.Via }) }
            if (-not $t.Count) { return New-AsoErr 'No GDAP customers - use Partner sign-in first.' }
            [void](Add-AsoWebJob -Name 'GDAP access check' -Arguments @{ T = @($t) } -Script { $r = @(Test-AsoGdapAccess -Tenants @($AsoArgs.T)); $bad = @($r | Where-Object { $_.Access.graph -ne 'OK' -or @($_.Access.missing).Count }).Count; "GDAP access checked for $($r.Count) customer(s)$(if ($bad) { " - $bad need attention" } else { ' - all OK' })." } -OnDone { param($s) $m = @($s.Output | Where-Object { $_ -is [string] }) | Select-Object -Last 1; if ($m) { $m } else { 'Done.' } })
            return @{ ok = $true } }
        'GET gdap/access' { return (Get-AsoGdapAccessView) }
        'POST gdap/autoconsent' { $old = [bool](Get-AsoLocalSetting 'gdapAutoConsent' $true); Set-AsoLocalSetting 'gdapAutoConsent' ([bool]$Body.enabled); if ($old -ne [bool]$Body.enabled) { Add-AsoLocalChange 'GDAP automatic approval setting changed' }; return @{ ok = $true; message = $(if ($Body.enabled) { 'The ALSecuro app is approved automatically in new GDAP customers.' } else { 'Automatic approval is off - use Approve ALSecuro app in GDAP customers when needed.' }) } }
        'POST security/forget' { if (-not (Test-AsoConfirmed $Body 'DELETE')) { return New-AsoNeedConfirm -Typed 'DELETE' 'Sign out of every customer and delete the remembered sign-ins? You will need to sign in again.' }; Disconnect-AsoAll; return @{ ok = $true; message = 'All sign-ins removed.' } }
        'POST perms/update' {
            # ONE action for every customer that misses permissions (new ALSecuro version, older consent): asks exactly for what is missing, per customer
            $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Source -ne 'Demo' -and $script:MissingPerms[([string]$_.TenantId).ToLowerInvariant()] })
            if (-not $t.Count) { $t = @(Get-AsoCustomers | Where-Object { $_.Source -ne 'Demo' -and $script:MissingPerms[([string]$_.TenantId).ToLowerInvariant()] }) }
            if (-not $t.Count) { return @{ ok = $true; message = 'Every customer already has all permissions.' } }
            if (-not $Body.confirmed) { return New-AsoNeedConfirm "Update the permissions of $($t.Count) customer(s): $(($t | ForEach-Object { $_.DisplayName }) -join ', ')? A Microsoft approval page opens for each customer, one after another (GDAP: approve as partner admin; direct: sign in as an admin of the customer). Only read permissions are added." }
            foreach ($c in $t) {
                [void](Add-AsoWebJob -Name "Update permissions $($c.DisplayName)" -Arguments @{ T = $c; S = @(Get-AsoAllReadScopes) } -Script {
                        if ($AsoArgs.T.Via) { Grant-AsoConsent -Tenant $AsoArgs.T -Kind Graph -Scopes $AsoArgs.S } else { Grant-AsoConsent -Tenant $AsoArgs.T -Kind Graph }
                        $m = @(); try { $m = @(Get-AsoMissingScopes -Tenant $AsoArgs.T -Needed $AsoArgs.S) } catch { }
                        [pscustomobject]@{ PermCheck = $true; TenantId = [string]$AsoArgs.T.TenantId; Missing = @($m) }
                    } -OnDone { param($s) $x = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['PermCheck'] }) | Select-Object -Last 1; if ($x) { Set-AsoMissingPerms $x.TenantId @($x.Missing); if (-not @($x.Missing).Count) { $c0 = Get-AsoCustomer $x.TenantId; if ($c0) { try { [void](Api-Assess @{ tenantIds = @($x.TenantId); skipSignedOut = $true; limitToGranted = $true }) } catch { } }; return 'All permissions approved - the reports are read again.' } else { return "Still missing: $(@($x.Missing) -join ', ')" } }; '' })
            }
            return @{ ok = $true; message = "Updating the permissions of $($t.Count) customer(s) - approve each Microsoft page that opens." }
        }
        'POST extend' {
            $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Source -ne 'Demo' }); if (-not $t.Count) { return @{ ok = $true } }
            $sc = @($Body.scopes | Where-Object { $_ -match '^[A-Za-z0-9\.\-]+$' -and $_ -notlike '*ReadWrite*' }); if (-not $sc.Count) { return New-AsoErr 'No permissions given.' }
            foreach ($c in $t) {
                $all = @($sc | Where-Object { $_ } | Select-Object -Unique)   # only what is needed now (earlier permissions stay consented)
                [void](Add-AsoWebJob -Name "More permissions $($c.DisplayName)" -Arguments @{ T = $c; S = $all } -Script { if ($AsoArgs.T.Source -eq 'GDAP') { Grant-AsoConsent -Tenant $AsoArgs.T -Kind Graph -Scopes $AsoArgs.S } else { Connect-AsoTenant -TenantHint $AsoArgs.T.TenantId -LoginHint ([string]$AsoArgs.T.SignedInAs) -Scopes $AsoArgs.S | Out-Null } } -OnDone { param($s) 'Permissions added.' })
            }
            return @{ ok = $true; message = 'A browser window opens: approve the additional permissions.' }
        }
        'GET consent/check' {
            # After a consent window closed: what is still missing? (read = 'graph' session, write = 'graphwrite' session)
            $kind = if ([string]$Query['kind'] -eq 'write') { 'graphwrite' } else { 'graph' }; $out = @()
            $need = @(([string]$Query['scopes']) -split ',' | Where-Object { $_ -match '^[A-Za-z0-9\.\-]+$' })
            foreach ($id in @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })) { $c = Get-AsoCustomer $id; if (-not $c -or $c.Source -eq 'Demo') { continue }; $m = @(Get-AsoMissingScopes -Tenant $c -Needed $need -Resource $kind); $out += [pscustomobject]@{ tenantId = $id; name = $c.DisplayName; missing = $m } }
            return @{ ok = $true; tenants = $out } }
        'POST reauth' { $na = New-AsoNeedApps; if ($na) { return $na };
            $c = Get-AsoCustomer ([string]$Body.tenantId); if (-not $c) { return New-AsoErr 'Unknown customer.' }
            if ($c.Source -eq 'GDAP') { return New-AsoErr 'GDAP customers use the partner sign-in - use Partner sign-in.' }
            $keep = @(); $ss = (Get-AsoAuthState).Sessions["Graph|$($c.TenantId.ToLowerInvariant())"]; if ($ss -and $ss.Scopes) { $keep = @($ss.Scopes) }
            [void](Add-AsoWebJob -Name "Re-authenticate $($c.DisplayName)" -Arguments @{ T = $c.TenantId; U = [string]$c.SignedInAs; S = $keep } -Script {
                    try { Connect-AsoTenant -TenantHint $AsoArgs.T -LoginHint $AsoArgs.U -Scopes $AsoArgs.S -AzureFollows | Out-Null
                        $miss = Connect-AsoFollowUps -TenantId $AsoArgs.T -LoginHint $AsoArgs.U } finally { Close-AsoBrowserTab }
                    if ($miss) { "Microsoft 365 is signed in again. $miss" } else { 'Signed in again (Microsoft 365, Azure, Exchange and Purview).' }
                } -OnDone ([scriptblock]::Create("param(`$s) Invoke-AsoAfterSignIn @('$($c.TenantId)'); `$m = @(`$s.Output | Where-Object { `$_ -is [string] }) | Select-Object -Last 1; if (`$m) { `$m } else { 'Signed in again.' }")))
            return @{ ok = $true; message = 'A browser window opens for the sign-in.' }
        }
        'GET diagnostics/api' { return @{ ok = $true; metrics = (Get-AsoApiMetrics) } }   # read-only: counters kept in memory since the app started
        'GET settings' { $brand = Get-AsoDocBranding; $templateWarning = ''; if ($brand.template) { try { Test-AsoDocTemplate ([Convert]::FromBase64String($brand.template)) } catch { $templateWarning = 'The saved template is unusable; the ALSO default will be used. Choose a valid template or reset it.' } }; return @{ ok = $true; statusSettings = (Get-AsoStatusSettings); apps = (Get-AsoAppStatus); gdapApps = (Get-AsoGdapAppsView); dataDir = (Get-AsoDataDir); version = (Get-AsoLocalVersion); pwsh = $PSVersionTable.PSVersion.ToString(); config = (Get-AsoConfig).thresholds; notify = (Get-AsoNotifyView); background = (Get-AsoBackgroundView); fixRule = (Get-AsoFixRuleView); readOnly = (Test-AsoReadOnlyMode); branding = @{ name = $brand.name; accent = $brand.accent; footer = $brand.footer; hasLogo = [bool]$brand.logo; hasTemplate = [bool]$brand.template; templateWarning = $templateWarning } } }
        'POST branding/set' { try { $old = Get-AsoDocBranding | ConvertTo-Json -Compress; Set-AsoDocBranding $Body; if ($old -cne (Get-AsoDocBranding | ConvertTo-Json -Compress)) { Add-AsoLocalChange 'Documentation branding changed' }; return @{ ok = $true; message = 'Documentation branding saved.' } } catch { return New-AsoErr "Branding was not saved: $($_.Exception.Message)" } }
        'POST readonly/set' { return Api-ReadOnlySet $Body }
        'POST notify/set' { return Api-NotifySet $Body }
        'GET team' { return @{ ok = $true; team = (Get-AsoTeamView) } }
        'POST team/set' { return Api-TeamSet $Body }
        'POST team/publish' { return Api-TeamPublish }
        'POST team/view' { return Api-TeamRead }
        'POST protect/set' { return Api-ProtectSet $Body }
        'POST protect/unlock' { return Api-ProtectUnlock $Body }
        'GET fixrule' { return @{ ok = $true; rule = (Get-AsoFixRuleView) } }
        'POST fixrule/set' { return Api-FixRuleSet $Body }
        'POST fixrule/resume' { return Api-FixRuleResume }
        'POST notify/test' { return Api-NotifyTest }
        'POST background/set' { return Api-BackgroundSet $Body }
        'POST openfolder' {
            $p = switch ([string]$Body.what) { 'data' { Get-AsoDataDir } 'reports' { Get-AsoSubDir 'reports' } 'golden' { Get-AsoGoldenDir } default { $null } }
            if (-not $p) { return New-AsoErr 'Unknown folder.' }; Start-Process $p; return @{ ok = $true }
        }
        'POST openconfig' { Start-Process (Join-Path (Get-AsoRoot) 'config/app.json'); return @{ ok = $true } }
        # --- customers & sign-in ---
        'POST signin' { $na = New-AsoNeedApps; if ($na) { return $na }; [void](Add-AsoWebJob -Name 'Customer sign-in (browser)' -Script { $c = $null; $miss = ''; try { $c = Connect-AsoTenant -AzureFollows; if ($c -and $c.Source -ne 'GDAP') { $miss = Connect-AsoFollowUps -TenantId $c.TenantId -LoginHint ([string]$c.SignedInAs) } } finally { Close-AsoBrowserTab }; if ($c -and $c.Source -ne 'GDAP') { try { [void](Invoke-AsoAzurePrecheck -Tenant $c -Force -NoPrompt) } catch { Write-AsoLog "Azure check after sign-in: $(Get-AsoAadstsShort $_.Exception.Message)" 'WARN' } }; [pscustomobject]@{ TenantId = [string]$c.TenantId }; if ($miss) { "Signed in. $miss" } else { 'Signed in.' } } -OnDone { param($s) Invoke-AsoAfterSignIn @($s.Output | Where-Object { $_ -isnot [string] -and $_.TenantId } | ForEach-Object { $_.TenantId }); $m = @($s.Output | Where-Object { $_ -is [string] }) | Select-Object -Last 1; if ($m) { $m } else { 'Signed in.' } }); return @{ ok = $true } }
        'POST partner' { $na = New-AsoNeedApps; if ($na) { return $na }; [void](Add-AsoWebJob -Name 'Partner sign-in (GDAP import)' -Script {
                $c = @(Connect-AsoPartner); $sum = Get-AsoPartnerImportSummary $c; Send-AsoMessage "Imported $($c.Count) GDAP customer(s)$sum"
                $ptid = [string]@($c | Where-Object { $_.Via } | Select-Object -First 1).Via; $miss = ''
                if ($ptid) { $pa = (Get-AsoAuthState).Sessions["Graph|$($ptid.ToLowerInvariant())"]; $miss = Connect-AsoFollowUps -TenantId $ptid -LoginHint $(if ($pa) { [string]$pa.Account } else { '' }) -Partner }   # ONE partner Exchange / Purview sign-in covers every GDAP customer
                # like CIPP: the ALSecuro app is approved in every GDAP customer through Partner Center (read permissions; the first time your tenant approves Partner Center access once)
                $cs = ''; if ($ptid -and (Test-AsoGdapAppReady) -and (Get-AsoLocalSetting 'gdapAutoConsent' $true)) { try { Send-AsoMessage 'Approving the ALSecuro app in your GDAP customers (Partner Center)...'; $cr = Grant-AsoGdapAppConsent -PartnerTenantId $ptid -Interactive; $cs = Format-AsoGdapConsentSummary $cr } catch { $cs = "ALSecuro app approval: $($_.Exception.Message)" } }
                $c | ForEach-Object { [pscustomobject]@{ TenantId = [string]$_.TenantId } }
                "Imported $($c.Count) GDAP customer(s)$sum.$(if ($cs) { ' ' + $cs })$(if ($miss) { ' ' + $miss })"
            } -OnDone { param($s) Invoke-AsoAfterSignIn @($s.Output | Where-Object { $_ -isnot [string] -and $_.TenantId } | ForEach-Object { $_.TenantId }); $m = @($s.Output | Where-Object { $_ -is [string] }) | Select-Object -Last 1; if ($m) { $m } else { 'GDAP customers imported.' } }); return @{ ok = $true } }
        'POST demo' { Initialize-AsoDemo -RegisterCustomers; Stop-AsoDemo; Clear-AsoDashboardCaches; return @{ ok = $true; message = 'Demo customers loaded (fake data).' } }
        'POST remove' {
            $t = Get-AsoTenantsFromBody $Body; if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
            if (-not (Test-AsoConfirmed $Body 'DELETE')) { return New-AsoNeedConfirm -Typed 'DELETE' "Remove $($t.Count) customer(s) from ALSecuro and delete their stored data on this computer? Nothing changes in the tenants." }
            $bad = @(Remove-AsoCustomers -TenantIds @($t | ForEach-Object { $_.TenantId }) -DeleteData)
            # a Defender for Endpoint approval still waiting in the browser belongs to a customer that is gone: stop it (no late consent tab)
            $acs = Get-AsoAuthState; if ($acs.SignInWait -and [string]$acs.SignInWait.step -match 'Defender for Endpoint') { $acs.CancelSignIn = $true; Write-AsoLog 'Customers removed - the waiting Defender for Endpoint approval was stopped' }
            foreach ($c in $t) { if ($script:AsoDashFrag) { $script:AsoDashFrag.Remove([string]$c.TenantId) }; if ($script:AsoRowCache) { $script:AsoRowCache.Remove($c.TenantId) }; if ($script:AutoAssessed) { $script:AutoAssessed.Remove($c.TenantId) }; try { Set-AsoMissingPerms ([string]$c.TenantId) @() } catch { } }
            $left = @(Get-AsoCustomers | Where-Object { $_.TenantId -in @($t | ForEach-Object { $_.TenantId }) })
            $runId = [guid]::NewGuid().ToString('N')
            foreach ($c in @($t | Where-Object { $_.TenantId -notin @($left | ForEach-Object { $_.TenantId }) })) {
                $outcome = if ([string]$c.TenantId -in $bad) { 'Partial' } else { 'Deleted' }
                try { [void](Add-AsoChangeLogEntry -Kind 'Customer removed from ALSecuro' -TenantId ([string]$c.TenantId) -Customer ([string]$c.DisplayName) -Counts @{ $outcome = 1 } -RunId $runId) }
                catch { Write-AsoLog "Change log: customer removal could not be recorded: $($_.Exception.Message)" 'ERROR' }
            }
            if ($left.Count) { return New-AsoErr "$($left.Count) customer(s) could not be removed (the customer list was busy). Try again." }
            return @{ ok = $true; message = "Removed $($t.Count) customer(s)." + $(if ($bad.Count) { " The stored data of $($bad.Count) could not be fully deleted because a running job still uses it - it is cleaned up automatically next time ALSecuro starts." } else { '' }) }
        }
        'POST signout' { if (-not (Test-AsoConfirmed $Body 'DELETE')) { return New-AsoNeedConfirm -Typed 'DELETE' 'Sign out of every customer and delete the remembered sign-ins on this PC? You will need to sign in again.' }; Disconnect-AsoAll; return @{ ok = $true; message = 'Signed out of all customers.' } }
        'POST partner/azure' { $na = New-AsoNeedApps; if ($na) { return $na }; return (Start-AsoPartnerAzure -Write:([bool]$Body.write)) }
        'POST azuresignin' { $na = New-AsoNeedApps; if ($na) { return $na }
            $sel = @(Get-AsoTenantsFromBody $Body); if (@($sel | Where-Object { $_.Via -and -not (Test-AsoOwnRoute $_ 'Arm') }).Count) { [void](Start-AsoPartnerAzure) }   # GDAP customers: one partner sign-in reaches all of them
            foreach ($c in @($sel | Where-Object { -not $_.Via -or (Test-AsoOwnRoute $_ 'Arm') })) { [void](Add-AsoWebJob -Name "Azure sign-in $($c.DisplayName)" -Arguments @{ T = $c.TenantId } -Script { $tt = Get-AsoCustomer $AsoArgs.T; try { Connect-AsoAzure -TenantId $AsoArgs.T -LoginHint ([string]$tt.SignedInAs) | Out-Null } catch { $o = Get-AsoAzureOutcome -Text $_.Exception.Message; [void](Set-AsoCustomer -TenantId $AsoArgs.T -AzureStatus $o.Status -AzureMessage $o.Message); Send-AsoMessage $o.Message; return }; $r = Invoke-AsoAzurePrecheck -Tenant $tt -Force; Send-AsoMessage $r.Message } -OnDone { param($s) 'Azure sign-in finished - see the Azure status of the customer.' }) }; return @{ ok = $true } }
        'POST writesignin' { $na = New-AsoNeedApps; if ($na) { return $na };
            $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Source -ne 'Demo' }); if (-not $t.Count) { return @{ ok = $true; message = 'Demo customers need no write sign-in.' } }
            # GDAP customers: no sign-in window for a relationship that has ended, or (with the ALSecuro apps for GDAP) before the write app is approved in the customer
            $wg = @($t | Where-Object { $_.Via -and [string]$_.Source -eq 'GDAP' })
            $wEnd = @($wg | Where-Object { -not (Test-AsoGdapUsable $_) }); if ($wEnd.Count) { return New-AsoErr ("Changes cannot be enabled: the GDAP relationship is not active for $(@($wEnd | ForEach-Object { [string]$_.DisplayName }) -join ', '). " + (Get-AsoGdapText $wEnd[0])) }
            if ($wg.Count -and (Test-AsoGdapWriteApp)) { $wNo = @($wg | Where-Object { -not (Test-AsoGdapWriteApproved $_) }); if ($wNo.Count) { return New-AsoErr "Changes cannot be enabled yet: the ALSecuro write app is not approved in $(@($wNo | ForEach-Object { [string]$_.DisplayName }) -join ', '). Use Settings > ALSecuro apps for GDAP customers > Approve the write app, then try again. Nothing was changed." } }
            if (-not $Body.confirmed) { return New-AsoNeedConfirm ('This asks for the WRITE permission needed for this change only, for the selected customers. Sign in with an admin of each customer. ' + $(if ($wg.Count -and (Test-AsoGdapWriteApp)) { 'GDAP customers: you sign in to the ALSecuro write app, which is separate from the remembered read sign-in. ' } else { 'The write sign-in is not stored. Note: it uses the same Microsoft client as the read sign-in, so permissions approved for it in a customer stay approved for that client. ' }) + 'Continue?') }
            $wsc = @($Body.scopes | Where-Object { $_ -match '^[A-Za-z0-9\.\-]+$' }); if (@($Body.scopes | Where-Object { $_ }).Count -and -not $wsc.Count) { return New-AsoErr 'The permission names sent with this request are not valid - nothing was asked for.' }
            # GDAP customers with the approved ALSecuro write app: ONE partner sign-in covers them all (kept in memory, ends by itself)
            $pg = @($wg | Where-Object { Test-AsoPartnerWriteRoute $_ }); $rest = @($t | Where-Object { [string]$_.TenantId -notin @($pg | ForEach-Object { [string]$_.TenantId }) })
            foreach ($via in @($pg | ForEach-Object { ([string]$_.Via).ToLowerInvariant() } | Select-Object -Unique)) {
                if (Get-AsoPartnerWriteSession $via) { continue }
                $pu = ''; try { $pu = [string](Get-AsoAuthState).Sessions["Graph|$via"].Account } catch { }
                [void](Add-AsoWebJob -Name 'Enable changes for GDAP customers' -Arguments @{ P = $via; U = $pu } -Script { Connect-AsoPartnerWrite -PartnerTenantId $AsoArgs.P -LoginHint $AsoArgs.U | Out-Null } -OnDone { param($s) 'Changes enabled for your GDAP customers (this session).' })
            }
            if ($rest.Count -eq 1) { $c = $rest[0]; [void](Add-AsoWebJob -Name "Enable changes $($c.DisplayName)" -Arguments @{ T = $c.TenantId; S = $wsc; U = [string]$c.SignedInAs } -Script { Connect-AsoTenantWrite -TenantId $AsoArgs.T -Scopes $AsoArgs.S -LoginHint $AsoArgs.U | Out-Null } -OnDone { param($s) 'Changes enabled for this session.' }) }
            elseif ($rest.Count -gt 1) {
                # several customers: ONE sign-in tab at a time, in order; a failed or refused one does not stop the others, Cancel stops the queue
                [void](Add-AsoWebJob -Name "Enable changes: $($rest.Count) customers" -Arguments @{ L = @($rest | ForEach-Object { @{ T = [string]$_.TenantId; N = [string]$_.DisplayName; U = [string]$_.SignedInAs } }); S = $wsc } -Script {
                        $bad = @(); $i = 0; $n = @($AsoArgs.L).Count; $stopped = $false
                        foreach ($c in @($AsoArgs.L)) {
                            $i++; if ($stopped) { $bad += "$($c.N): not asked (cancelled before)"; continue }
                            Send-AsoMessage "Sign-in $i of ${n}: $($c.N)"
                            try { Connect-AsoTenantWrite -TenantId $c.T -Scopes $AsoArgs.S -LoginHint $c.U | Out-Null }
                            catch { $m = ([string]$_.Exception.Message -replace '\s+', ' '); if ($m.Length -gt 200) { $m = $m.Substring(0, 200) + '...' }; $bad += "$($c.N): $m"; Write-AsoLog "Sign-in for changes $i of $n ($($c.N)) was not completed: $m" 'WARN'; if ($m -match 'cancelled') { $stopped = $true } }
                        }
                        if ($bad.Count) { throw "Not signed in for $($bad.Count) of $n customer(s) - $($bad -join ' | ')" }
                    } -OnDone { param($s) 'Changes enabled for this session.' })
            }
            return @{ ok = $true }
        }
        'POST writesignout' { $n = Disconnect-AsoWrite; return @{ ok = $true; message = $(if ($n) { "Ended $n sign-in(s) for changes. Read sign-ins are kept." } else { 'No sign-in for changes was active.' }) } }
        'POST changes/readiness' {
            $tn = @(Get-AsoTenantsFromBody $Body); $ty = @($Body.types | Where-Object { [string]$_ -match '^[A-Za-z0-9]+$' } | ForEach-Object { [string]$_ })
            # Undo: the kinds come from the chosen restore points ('history:<id>,<id>')
            foreach ($h in @($Body.types | Where-Object { [string]$_ -match '^history:[0-9a-f,]+$' })) { foreach ($hid in (([string]$h).Substring(8) -split ',')) { $hx = $script:HistIndex[$hid]; if ($hx) { $ty += @($hx.Rp.Types | Where-Object { [string]$_ -match '^[A-Za-z0-9]+$' }) } } }
            $ty = @($ty | Select-Object -Unique)
            $rows = @(Get-AsoChangeReadiness $tn $ty); $cnt = @{}; foreach ($r in $rows) { $cnt[[string]$r.state] = 1 + [int]$cnt[[string]$r.state] }
            return @{ ok = $true; rows = $rows; counts = $cnt; writeApp = [bool](Test-AsoGdapWriteApp); partnerMinutes = (Get-AsoPartnerWriteMinutes) }
        }
        # --- assessments / dashboard ---
        'POST assess' { return Api-Assess $Body }
        'POST dashboard' { $r = Start-AsoAsync 'Printable report' { [void](Export-AsoDashboard -SkipTenantPages); [pscustomobject]@{ url = '/reports/dashboard.html' } } @{}; $r.url = '/reports/dashboard.html'; return $r }   # printable HTML report, built in the background
        'POST report' { $c = Get-AsoCustomer ([string]$Body.tenantId); if (-not $c) { return New-AsoErr 'Unknown customer.' }; [void](Export-AsoTenantReports -Customer $c);   # only THIS customer's pages (fast)
            $f = Join-Path (Get-AsoSubDir 'reports') "tenants/$($c.TenantId)/index.html"; if (-not (Test-Path $f)) { return New-AsoErr 'No assessment results for this customer yet - run an assessment first.' }; $pg = [string]$Body.page; if ($pg -match '^[A-Za-z0-9]+$' -and (Test-Path (Join-Path (Get-AsoSubDir 'reports') "tenants/$($c.TenantId)/$pg.html"))) { return @{ ok = $true; url = "/reports/tenants/$($c.TenantId)/$pg.html" } }; return @{ ok = $true; url = "/reports/tenants/$($c.TenantId)/index.html" } }
        'POST pim/authcontext' { return Api-PimAuthContext $Body }
        'POST boxreport' { return Api-BoxReport $Body }
        'GET tsettings' { return Api-TSettings $Query }
        'POST tsettings/apply' { return Api-TSettingsApply $Body }
        'GET drift' { return Api-Drift }
        'POST drift/revert' { return Api-DriftRevert $Body }
        'POST drift/approve' { return Api-DriftApprove $Body }
        'POST mde/parse' { return Api-MdeParse $Body }
        'POST mde/import' { return Api-MdeImport $Body }
        'POST mde/consent' { return Api-MdeConsent $Body }
        'POST pkg/import' { return Api-PkgImport $Body }
        'GET history' { return Api-History }
        'POST history/undo' { return Api-HistoryUndo $Body }
        'GET applylog' { $src = $script:LastApply; $jid = [string]$Query['job']; if ($jid -and $script:ApplyById.Contains($jid)) { $src = $script:ApplyById[$jid] }; $tt = @{}; foreach ($x in @(Get-AsoAllCloneTypes)) { $tt[[string]$x.Id] = [string]$x.Title }; return @{ ok = $true; rows = @($src | ForEach-Object { [pscustomobject]@{ tenant = $_.Tenant; type = $_.Type; typeTitle = $(if ($tt[[string]$_.Type]) { $tt[[string]$_.Type] } else { [string]$_.Type }); name = $_.Name; outcome = $_.Outcome; detail = $_.Detail; n = $(if ($_.PSObject.Properties['N']) { $_.N } else { $null }); portal = $(if ($_.Outcome -in 'Created', 'Updated') { Get-AsoPortalUrl $_.TenantId $_.Type $_.Id } else { '' }) } }) } }
        'POST docs/build' { return Api-DocsBuild $Body }
        'GET docs' { return Api-DocsList }
        'POST changereport' {
            $ids = @(@($Body.ids) | ForEach-Object { [string]$_ } | Where-Object { $_ -match '^[0-9a-f]{40}$' }); if (-not $ids.Count) { return New-AsoErr 'Tick at least one run.' }
            if (@($ids | Where-Object { -not $script:HistIndex.ContainsKey($_) }).Count) { [void](Api-History) }   # ids come from the history list; refresh the index when the app was restarted since
            $en = @($ids | Where-Object { $script:HistIndex.ContainsKey($_) } | ForEach-Object { $h = $script:HistIndex[$_]; [pscustomobject]@{ Tenant = $h.Tenant; File = $h.File } }); if (-not $en.Count) { return New-AsoErr 'These runs are no longer in the history.' }
            try { $r = New-AsoChangeReport -Entries $en } catch { return New-AsoErr ([string]$_.Exception.Message) }
            Write-AsoLog "Change report created: $($r.Html) ($($r.Customers) customer(s), $($r.Items) item(s))."
            return @{ ok = $true; url = "/reports/changes/$($r.Html)"; csv = "/reports/changes/$($r.Csv)"; message = "Change report created: $($r.Customers) customer(s), $($r.Items) item(s)." }
        }
        'GET changelog' {
            $tid = [string]$Query['tenant']; if ($tid -and $tid -notmatch '^[0-9a-fA-F\-]{36}$') { return New-AsoErr 'Unknown customer.' }
            $all = [object[]](Get-AsoChangeLog -TenantId $tid); $rows = @($all)
            return @{ ok = $true; total = $all.Count; rows = $rows }
        }
        'POST changelog/verify' { $v = Test-AsoChangeLog; Write-AsoLog "Change log verified: $(if ($v.ok) { "intact, $($v.count) entries" } else { "NOT intact at entry $($v.firstBad): $($v.reason)" })" $(if ($v.ok) { 'INFO' } else { 'WARN' }); return @{ ok = $true; result = $v } }
        'POST changelog/export' {
            $all = [object[]](Get-AsoChangeLog); if (-not $all.Count) { return New-AsoErr 'The change log is empty.' }
            $dir = Join-Path (Get-AsoSubDir 'reports') 'changes'; if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            $name = "change-log-$((Get-Date).ToString('yyyyMMdd-HHmmss')).csv"
            $csv = @($all | Sort-Object seq | ForEach-Object { $x = $_; $o = [ordered]@{ Number = $x.seq; 'Time (UTC)' = $x.utc; Kind = $x.kind; Customer = $x.customer; 'Tenant ID' = $x.tenantId; Initiator = $(if ($x.initiator -eq 'system' -or $x.kind -eq 'Deploy (automatic rule)') { 'Automatic / system' } else { 'Unknown' }); 'Execution account' = $x.account; Route = $x.route; 'Run ID' = $x.runId; Result = ((@($x.counts.PSObject.Properties) | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', '); 'Restore points' = (@($x.restorePoints) -join ' '); Hash = $x.hash }
                    foreach ($k in @($o.Keys)) { $v = [string]$o[$k]; if ($v -match '^[=+\-@\t\r]') { $o[$k] = "'" + $v } }; [pscustomobject]$o } | ConvertTo-Csv -NoTypeInformation)
            [IO.File]::WriteAllLines((Join-Path $dir $name), $csv, (New-Object Text.UTF8Encoding($true)))
            return @{ ok = $true; url = "/reports/changes/$name"; message = "Change log exported: $($all.Count) entries." }
        }
        'POST evidencepack' { return Api-EvidencePack $Body }
        'POST customerreport' { return Api-CustomerReport $Body }
        'GET customerreports' {
            $dir = Join-Path (Get-AsoSubDir 'reports') 'customer'
            return @{ ok = $true; running = (Test-AsoJobRunning 'Customer report'); rows = @(Get-ChildItem $dir -File -Filter 'customer-report-*.html' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 200 | ForEach-Object { [pscustomobject]@{ name = $_.Name; created = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); sizeKB = [int][math]::Ceiling($_.Length / 1KB); url = "/reports/customer/$($_.Name)" } }) }
        }
        'GET evidencepacks' {
            $dir = Join-Path (Get-AsoSubDir 'reports') 'evidence'
            return @{ ok = $true; running = (Test-AsoJobRunning 'Evidence pack'); rows = @(Get-ChildItem $dir -File -Filter 'evidence-pack-*.html' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 100 | ForEach-Object { [pscustomobject]@{ name = $_.Name; created = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); sizeKB = [int][math]::Ceiling($_.Length / 1KB); url = "/reports/evidence/$($_.Name)" } }) }
        }
        'GET changereports' {
            $dir = Join-Path (Get-AsoSubDir 'reports') 'changes'
            return @{ ok = $true; rows = @(Get-ChildItem $dir -File -Filter 'change-report-*.html' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 200 | ForEach-Object { [pscustomobject]@{ name = $_.Name; created = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); sizeKB = [int][math]::Ceiling($_.Length / 1KB); url = "/reports/changes/$($_.Name)"; csv = "/reports/changes/$($_.BaseName).csv" } }) }
        }
        'GET apps' { return @{ ok = $true; status = (Get-AsoAppStatus) } }
        'POST apps/register' {
            if (-not $Body.confirmed) { return New-AsoNeedConfirm 'Register the two ALSecuro apps in YOUR Microsoft Entra tenant? A browser window asks you to sign in with an Application Administrator or Global Administrator of your own tenant. Only sign-ins of earlier ALSecuro apps are cleared; GDAP customers then approve the ALSecuro app automatically through Partner Center (read permissions).' }
            [void](Add-AsoWebJob -Name 'Register ALSecuro apps' -Script { try { $r = Register-AsoApps; foreach ($n in $r.Notes) { Send-AsoMessage $n } } catch { throw (Get-AsoErrText $_) } } -OnDone { param($s) if (Test-AsoOwnAppsEnabled) { 'ALSecuro apps registered. Their IDs are saved in config\app.json - commit that file so every installation uses these apps (nobody sees the generic Microsoft Graph Command Line Tools app again).' } else { 'ALSecuro apps registered in your tenant. They are used for GDAP customers only when the switch in Settings is on. Next: use Partner sign-in again.' } }); return @{ ok = $true } }
        'GET apps/manifest' { return @{ ok = $true; assessment = (Get-AsoAppManifest 'Assessment'); enforce = (Get-AsoAppManifest 'Enforce') } }
        'POST apps/ids' { try { $old = @('assessmentAppId', 'enforceAppId', 'appsVersion', 'appsScopeSig', 'appsMdeScopeA', 'appsMdeScopeE' | ForEach-Object { [string](Get-AsoLocalSetting $_ '') }) -join '|'; Set-AsoAppIds -AssessmentAppId ([string]$Body.assessmentAppId).Trim() -EnforceAppId ([string]$Body.enforceAppId).Trim(); $new = @('assessmentAppId', 'enforceAppId', 'appsVersion', 'appsScopeSig', 'appsMdeScopeA', 'appsMdeScopeE' | ForEach-Object { [string](Get-AsoLocalSetting $_ '') }) -join '|'; if ($old -cne $new) { Add-AsoLocalChange 'ALSecuro app IDs changed' }; return @{ ok = $true; message = 'ALSecuro apps saved.' } } catch { return New-AsoErr $_.Exception.Message } }
        'POST apps/reset' { if (-not $Body.confirmed) { return New-AsoNeedConfirm 'Go back to the generic Microsoft Graph Command Line Tools sign-in? Customer sign-ins are cleared.' }; $old = @('assessmentAppId', 'enforceAppId', 'appsScopeSig', 'appsMdeScopeA', 'appsMdeScopeE' | Where-Object { Get-AsoLocalSetting $_ '' }).Count; $on = [bool](Get-AsoLocalSetting 'gdapOwnApps' $false); Reset-AsoApps; if ($old -or $on) { Add-AsoLocalChange 'ALSecuro app settings reset' }; return @{ ok = $true; message = 'Using the generic sign-in again.' } }
        'GET apps/consent' { $out = foreach ($id in @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })) { $c = Get-AsoCustomer $id; [pscustomobject]@{ tenant = $(if ($c) { $c.DisplayName } else { $id }); links = @(Get-AsoConsentLinks $id) } }; return @{ ok = $true; rows = @($out); registered = (Get-AsoAppStatus).Registered } }
        'POST azurewritesignin' { $na = New-AsoNeedApps; if ($na) { return $na }; $sel = @(Get-AsoTenantsFromBody $Body); if (@($sel | Where-Object { $_.Via -and -not (Test-AsoOwnRoute $_ 'Arm') }).Count) { [void](Start-AsoPartnerAzure -Write) }; foreach ($c in @($sel | Where-Object { -not $_.Via -or (Test-AsoOwnRoute $_ 'Arm') })) { [void](Add-AsoWebJob -Name "Azure changes sign-in $($c.DisplayName)" -Arguments @{ T = $c.TenantId; U = [string]$c.SignedInAs } -Script { Connect-AsoAzureWrite -TenantId $AsoArgs.T -LoginHint $AsoArgs.U | Out-Null } -OnDone { param($s) 'Azure changes sign-in complete.' }) }; return @{ ok = $true } }
        'POST consent' { $na = New-AsoNeedApps; if ($na) { return $na }; $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Source -ne 'Demo' }); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
            foreach ($c in $t) { [void](Add-AsoWebJob -Name "Grant access $($c.DisplayName)" -Arguments @{ T = $c } -Script { Grant-AsoConsent -Tenant $AsoArgs.T -Kind Graph } -OnDone { param($s) 'Access granted.' }) }; return @{ ok = $true; message = 'A browser window opens: sign in with your partner account and approve the app for the customer.' } }
        'GET vulns' { return Api-Vulns }
        'GET dashboard' {
            # the dashboard is polled every few seconds: rebuild it only when a customer's results (or the customer list / config) changed
            $cfgTick = try { ([IO.FileInfo]::new((Join-Path (Get-AsoRoot) 'config/dashboard-cards.json'))).LastWriteTimeUtc.Ticks } catch { 0 }
            $mapTick = try { ([IO.FileInfo]::new((Join-Path (Get-AsoRoot) 'config/azure-mappings.json'))).LastWriteTimeUtc.Ticks } catch { 0 }
            $sig = "$cfgTick|$mapTick|" + (@(Get-AsoCustomers | ForEach-Object { "$($_.TenantId)=$(Get-AsoTenantSig $_.TenantId)=$($_.AzureSubCount)=$($_.AzureCheckedUtc)=$($_.AzureStatus)=$($_.DisplayName)=$(Get-AsoSessionState $_)" }) -join ';')
            if ($script:AsoDashCache -and $script:AsoDashCache.sig -eq $sig -and ((Get-Date) - $script:AsoDashCache.at).TotalMinutes -lt 60) { return $script:AsoDashCache.data }
            $d = Api-Dashboard; $script:AsoDashCache = @{ sig = $sig; at = Get-Date; data = $d }; return $d }
        'GET owners' { return Api-Owners }
        'GET drill' { return Api-Drill $Query }
        'GET finding' { return Api-FindingDetail $Query }
        'POST findings/export' { return Api-FindingsExport $Body $Ctx }
        'GET reports/history' { return Api-ReportsHistory $Query }
        'GET library' { return Api-Library }
        'POST azure/check' { return Api-AzureCheck $Body }
        'GET alerts' { return Api-Alerts $Query }
        'POST alerts/refresh' { return Api-AlertsRefresh $Body }
        # --- stage 1 / sources ---
        'GET sources' { return @{ ok = $true; sources = @(Get-AsoPolicySourceStatus); text = $script:SyncText } }
        'POST sync' { [void](Start-AsoSyncJob ([bool]$Body.force)); return @{ ok = $true } }
        'POST import' { return Api-Import $Body }
        # --- azure / zero trust ---
        'GET azure/ready' { $r = Get-AsoAzureRemediationReadiness; return @{ ok = $true; ready = $r.Ready; missing = @($r.Missing) } }
        'POST azure' { return Api-Azure $Body }
        'POST signin/cancel' { (Get-AsoAuthState).CancelSignIn = $true; return @{ ok = $true } }
        'GET writeneed' {
            $ids = @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' }); $ty = @(([string]$Query['types']) -split ',' | Where-Object { $_ -match '^[A-Za-z0-9]+$' })
            $tn = @($ids | ForEach-Object { Get-AsoCustomer $_ } | Where-Object { $_ }); $nw = New-AsoNeedWrite $tn $ty; if ($nw) { return $nw }; return @{ ok = $true } }
        'POST purview/run' { return Api-PurviewRun $Body }
        'POST purview/signin' {
            $sel = @(Get-AsoPurviewTenants $Body | Where-Object { $_.Source -ne 'Demo' })
            # GDAP customers: ONE Purview sign-in with the partner account (in the partner tenant) reaches all of them
            foreach ($v in @($sel | Where-Object { $_.Via -and -not (Test-AsoOwnRoute $_ 'Ipps') } | ForEach-Object { ([string]$_.Via).ToLowerInvariant() } | Select-Object -Unique)) {
                $script:IppsTried["via|$v"] = $true; $pa = (Get-AsoAuthState).Sessions["Graph|$v"]
                [void](Add-AsoWebJob -Name 'Purview sign-in (partner, all GDAP customers)' -Arguments @{ T = $v; U = $(if ($pa) { [string]$pa.Account } else { '' }) } -Script { [void](Connect-AsoIpps -TenantId $AsoArgs.T -LoginHint $AsoArgs.U) } -OnDone ([scriptblock]::Create("param(`$s) if (`$s.Failed) { 'The partner Purview sign-in did not work. GDAP customers are reached only through it - press Partner sign-in and try again.' } else { Invoke-AsoAfterSignIn @(Get-AsoCustomers | Where-Object { ([string]`$_.Via).ToLowerInvariant() -eq '$v' } | ForEach-Object { `$_.TenantId }); 'Signed in to Exchange / Purview for your GDAP customers.' }")))
            }
            # also: a customer added with its own sign-in whose partner route Microsoft refused - it signs in with an admin of the customer
            foreach ($c in @($sel | Where-Object { -not $_.Via -or (Test-AsoOwnRoute $_ 'Ipps') })) { $script:IppsTried[[string]$c.TenantId] = $true; [void](Add-AsoWebJob -Name "Purview sign-in $($c.DisplayName)" -Arguments @{ T = $c.TenantId; U = [string]$c.SignedInAs } -Script { [void](Connect-AsoIpps -TenantId $AsoArgs.T -LoginHint $AsoArgs.U) } -OnDone ([scriptblock]::Create("param(`$s) if (`$s.Failed) { 'The ALSecuro Purview sign-in did not work - the Microsoft sign-in is used instead.' } else { Invoke-AsoAfterSignIn @('$($c.TenantId)'); 'Signed in to Exchange / Purview.' }"))) }
            return @{ ok = $true } }
        'POST purview/warm' { return @{ ok = $true } }   # nothing to pre-start: Purview runs over Microsoft's admin API (the module worker only starts when that is not possible)   # only pre-starts when no sign-in window would appear by surprise
        'POST purview/list' { return Api-PurviewList $Body }
        'GET purview/rows' { return Api-PurviewRows $Query }
        'GET purview/licences' { return @{ ok = $true; rows = @(@(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' }) | ForEach-Object { Get-AsoCustomer $_ } | Where-Object { $_ } | ForEach-Object { Get-AsoPurviewLicence $_ }) } }
        'POST purview/remove' { return Api-PurviewRemove $Body }
        'POST purview/undone' { return Api-PurviewUndone $Body }
        'GET purview/result' { return Api-PurviewResult $Query }
        'POST tenant/inventory' { return Api-TenantInventory $Body }
        'GET tenant/policies' { $sec = [string]$Query['section']; return @{ ok = $true; rows = @($script:InvUi | Where-Object { -not $sec -or $_.section -eq $sec }); errors = @($script:InvErr[$sec]); info = @($script:InvInfo[$sec]); kinds = @(Get-AsoInventoryTypes | Where-Object { $_.section -eq $sec } | ForEach-Object { [string]$_.title }) } }
        'POST tenant/delete' { return Api-TenantDelete $Body }
        'GET categories' { return @{ ok = $true; categories = @((Get-AsoCategoryConfig).categories) } }
        'GET breakglass' { return Api-BreakGlassState $Query }
        'POST breakglass/setup' { return Api-BreakGlassSetup $Body }
        'POST breakglass/groups' { return Api-BreakGlassGroups $Body }
        'GET breakglass/credentials' { $c = @($script:BgCreds); $script:BgCreds = @(); return @{ ok = $true; rows = $c } }
        'POST pkg/stop' {
            # the Stop of ONE run (its job id); without an id every running apply stops - a Stop is never lost because another apply started
            $jid = [string]$Body.jobId
            if ($jid -and $script:ApplyStops.ContainsKey($jid)) { $script:ApplyStops[$jid].stop = $true } else { foreach ($k in @($script:ApplyStops.Keys)) { $script:ApplyStops[$k].stop = $true } }
            return @{ ok = $true; message = 'Stopping after the current policy...' } }
        'GET secassess' { return Api-SecAssess }
        'GET licinfo' { return Api-LicInfo $Query }
        'GET lic/plan' { return Api-LicPlan $Query }
        'GET fix/export' { $md = ConvertTo-AsoFixMarkdown @($script:LastFix); Send-AsoBytes $Ctx ([Text.Encoding]::UTF8.GetBytes($md)) 'text/markdown; charset=utf-8' 200 $script:CspApp 'ALSecuro-remediation-plan.md'; return [pscustomobject]@{ __sent = $true } }
        # --- clone / backup ---
        'GET golden' { return @{ ok = $true; items = @(Get-AsoGoldenSnapshots | ForEach-Object { [pscustomobject]@{ id = [IO.Path]::GetFileName($_.File); name = $_.Name; source = $_.Source; created = $_.Created; resources = $_.Resources } }); types = @(Get-AsoSnapshotTypes 'Portable' | ForEach-Object { [pscustomobject]@{ id = $_.Id; title = $_.Title; group = $(if ($_.Id -like 'Pv*') { 'Purview (compliance)' } elseif ($_.Id -like 'Exo*') { Get-AsoExoArea $_.Id } elseif ($_.Id -like 'Mde*') { 'Defender for Endpoint' } elseif ($_.Id -ne 'IntuneTenantSettings' -and $_.Id -match '^(Intune|AppProtection|AppConfig|Autopilot|Enrollment|NotificationTemplate|PlatformScript|HealthScript|MacScript|DriverUpdate|FeatureUpdate|QualityUpdate|AssignmentFilter|RoleScopeTag|DeviceCategory|TermsAndConditions|AdmxUpload)') { 'Intune policies' } elseif ($_.Id -in 'ConditionalAccessPolicy', 'NamedLocation', 'AuthStrength', 'AuthenticationContext') { 'Conditional Access' } else { 'Tenant-wide settings' }) } }) } }
        'POST golden/create' { return Api-GoldenCreate $Body }
        'POST golden/import' {
            $tmp = Join-Path ([IO.Path]::GetTempPath()) ('aso-import-' + [guid]::NewGuid().ToString('N') + '.json'); [IO.File]::WriteAllText($tmp, [string]$Body.content)
            try { [void](Import-AsoSnapshotFile $tmp); return @{ ok = $true } } catch { return New-AsoErr $_.Exception.Message } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
        }
        'GET golden/export' {
            $n = [string]$Query['id']; $f = Resolve-AsoGoldenPath $n; if (-not $f) { return New-AsoErr 'Not found.' }
            Send-AsoFile $Ctx $f $script:CspApp $n; return [pscustomobject]@{ __sent = $true }
        }
        'POST golden/delete' { $f = Resolve-AsoGoldenPath ([string]$Body.id); if ($f) { if (-not (Test-AsoConfirmed $Body 'DELETE')) { return New-AsoNeedConfirm -Typed 'DELETE' 'Delete this golden configuration file?' }; Remove-Item $f -Force }; return @{ ok = $true } }
        'POST clone/compare' { return Api-CloneCompare $Body }
        'GET clone' { return Api-ResultSet 'clone' }
        'POST clone/apply' { return Api-ApplyRows $Body 'clone' }
        'POST undo' { return Api-Undo $Body }
        'POST backup' { return Api-Backup $Body }
        'POST backup/compare' { return Api-BackupCompare $Body }
        'GET backup/location' { $b = Get-AsoBackupBase; return @{ ok = $true; dir = $b; trusted = [bool](Get-AsoLocalSetting 'backupTrusted' $false); default = (Join-Path (Get-AsoDataDir) 'tenants/<customer>/backups'); effective = $(if ($b) { $b } else { (Join-Path (Get-AsoDataDir) 'tenants') }) } }
        'POST backup/location' {
            $d = [string]$Body.dir
            $old = Get-AsoBackupBase; $trusted = [bool](Get-AsoLocalSetting 'backupTrusted' $false)
            Add-AsoBackupBaseSeen (Get-AsoBackupBase)   # the location used until now stays readable (its backups and golden snapshots remain in the lists)
            if (-not $d) { Set-AsoLocalSetting 'backupDir' ''; Set-AsoLocalSetting 'backupTrusted' $false; if ($old -or $trusted) { Add-AsoLocalChange 'Backup location reset' }; return @{ ok = $true; dir = '' } }
            if (-not $Body.trusted) { return New-AsoErr 'Confirm that this is a trusted, access-controlled (preferably encrypted) location first.' }
            $r = Test-AsoBackupLocation $d; if (-not $r.ok) { return New-AsoErr $r.error }
            Set-AsoLocalSetting 'backupDir' $r.path; Set-AsoLocalSetting 'backupTrusted' $true; if ($old -ine $r.path -or -not $trusted) { Add-AsoLocalChange 'Backup location changed' }; Add-AsoBackupBaseSeen $r.path; Write-AsoLog "Backup location set to $($r.path)"; return @{ ok = $true; dir = $r.path } }
        'GET fs/dirs' {
            # Folder picker for the backup location. Directory names only; the page is served to this PC only (token cookie).
            $p = [string]$Query['path']; $out = @()
            if (-not $p) {
                if ($IsWindows -or $env:OS -eq 'Windows_NT') { $out = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady } | ForEach-Object { [pscustomobject]@{ name = $_.Name; path = $_.Name } }); return @{ ok = $true; path = ''; parent = ''; dirs = $out } }
                $p = [Environment]::GetFolderPath('UserProfile'); if (-not $p) { $p = '/' }
            }
            try { $full = [IO.Path]::GetFullPath($p) } catch { return New-AsoErr 'Invalid path.' }
            if (-not (Test-Path -LiteralPath $full -PathType Container)) { return New-AsoErr 'Folder not found.' }
            $out = @(Get-ChildItem -LiteralPath $full -Directory -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.StartsWith('.') } | Sort-Object Name | Select-Object -First 400 | ForEach-Object { [pscustomobject]@{ name = $_.Name; path = $_.FullName } })
            $par = [IO.Path]::GetDirectoryName($full); return @{ ok = $true; path = $full; parent = [string]$par; dirs = $out } }
        'GET baseline' { return (Api-Baseline) }
        'GET health' { return (Get-AsoHealthView) }
        'POST health/check' { return Api-HealthCheck $Body }
        'GET baseline/queue' { return Api-BaselineQueue }
        'POST baseline/check' { return (Api-BaselineCheck $Body) }
        'POST baseline/accept' { return (Api-BaselineAccept $Body) }
        'GET backups/status' { return Api-BackupStatus }
        'GET backups/changes' { return Api-BackupChanges $Query }
        'GET backups' { $t = Get-AsoCustomer ([string]$Query['tenant']); if (-not $t) { return @{ ok = $true; backups = @(); restorePoints = @() } }; return @{ ok = $true; backups = @(Get-AsoBackups -Tenant $t | ForEach-Object { [pscustomobject]@{ id = [IO.Path]::GetFileName($_.File); where = [IO.Path]::GetDirectoryName($_.File); created = $_.Created; resources = $_.Resources; sizeKB = $_.SizeKB; types = $_.Types; integrity = [string]$_.Integrity } }); restorePoints = @(Get-AsoRestorePoints $t | ForEach-Object { [pscustomobject]@{ created = $_.Created; snapshot = $_.Snapshot; createdN = $_.Created_n; updatedN = $_.Updated_n } }) } }
        # --- packages / fixes ---
        'POST lic/detect' { return Api-LicDetect $Body }
        'GET recs' { return Api-Recs $Query }
        'POST pkg/compare' { return Api-PkgCompare $Body }
        'GET pkg' { return Api-ResultSet 'pkg' }
        'POST pkg/apply' { return Api-ApplyRows $Body 'pkg' }
        'POST fix/build' { return Api-FixBuild $Body }
        'POST fix/apply' { return Api-FixApply $Body }
    }
    New-AsoErr "Unknown API call: $key"
}

function Get-AsoFolderSize([string]$Path) { try { if (-not (Test-Path $Path)) { return 0 }; [long](Get-ChildItem $Path -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum } catch { 0 } }

function Api-Security {
    $d = Get-AsoDataDir; $remember = [bool](Get-AsoLocalSetting 'rememberSignIns' $true)
    $mb = { param($b) if ($b -ge 1MB) { '{0:N1} MB' -f ($b / 1MB) } elseif ($b -ge 1KB) { '{0:N0} KB' -f ($b / 1KB) } else { "$b B" } }
    $locs = @(
        @{ what = 'Program'; path = (Get-AsoRoot); note = 'The ALSecuro files themselves (scripts and UI). No customer data is stored here.' }
        @{ what = 'Customer list'; path = (Join-Path $d 'store'); note = 'Customer names, tenant IDs, domains, notes.'; size = & $mb (Get-AsoFolderSize (Join-Path $d 'store')) }
        @{ what = 'Assessment results, backups, restore points'; path = (Join-Path $d 'tenants'); note = 'JSON per customer: findings, settings, backups of tenant configuration, restore points. Sensitive - treat like customer data.'; size = & $mb (Get-AsoFolderSize (Join-Path $d 'tenants')) }
        @{ what = 'Reports'; path = (Join-Path $d 'reports'); note = 'Generated HTML reports.'; size = & $mb (Get-AsoFolderSize (Join-Path $d 'reports')) }
        @{ what = 'Golden configurations'; path = (Get-AsoGoldenDir); note = 'Tenant configuration snapshots you created. New ones are saved in the trusted backup location when one is set; earlier ones stay where they were saved.'; size = & $mb ([long](@(Get-AsoGoldenDirs | ForEach-Object { Get-AsoFolderSize $_ }) | Measure-Object -Sum).Sum) }
        @{ what = 'Policy library cache'; path = (Join-Path $d 'sources'); note = 'ALSO policies and licensing guides downloaded one-way from GitHub.'; size = & $mb (Get-AsoFolderSize (Join-Path $d 'sources')) }
        @{ what = 'Remembered sign-ins'; path = (Get-AsoTokenCachePath); note = $(if (-not $IsWindows) { 'Not available on this operating system - sign-ins are kept in memory only.' } elseif ($remember) { 'Encrypted with Windows DPAPI: only your Windows account on this PC can decrypt it. Contains refresh tokens for the read-only Microsoft Graph sign-ins and for the Exchange Online / Purview sign-ins (the Exchange / Purview sign-in can also change settings when you deploy Exchange or Purview policies). It also holds the Azure sign-ins (direct and GDAP partner) so Azure reports keep working after a restart - Azure has no read-only sign-in, so that token can do what the signed-in account''s Azure roles allow. Write-access sign-ins (Enable changes) are never stored.' } else { 'Switched off - nothing is stored.' }); size = $(if (Test-Path (Get-AsoTokenCachePath)) { & $mb (Get-Item (Get-AsoTokenCachePath)).Length } else { 'none' }) }
        @{ what = 'Activity log'; path = (Join-Path $d 'logs'); note = 'What the tool did. Never contains tokens or passwords.'; size = & $mb (Get-AsoFolderSize (Join-Path $d 'logs')) }
    )
    @{
        ok = $true; dataDir = $d; remember = $remember; canRemember = [bool]$IsWindows; locations = $locs
        appUse = ('Which app signs in: ALSecuro signs in with Microsoft''s own apps, for direct AND GDAP customers - Microsoft Graph Command Line Tools for Microsoft 365 (read, and write only when you press Enable changes), Azure PowerShell for Azure and Exchange Online PowerShell for Exchange / Purview. ALSecuro registers no app of its own in customer tenants; GDAP customers are read through your partner sign-in and your GDAP roles (a customer that shows ''Needs approval'' gets the Microsoft enterprise application added once, when you press Grant access). Exchange / Purview: ALSecuro first uses the web endpoint the Exchange Online PowerShell module itself talks to; if that endpoint does not answer at all and nothing was changed yet, the same job runs through the ExchangeOnlineManagement module (with the same sign-in; for GDAP customers never with a new sign-in window). Long Azure runs: while a run is going, a newly issued access token (no refresh token) is kept in a protected file in the tokens folder and removed when the run has ended. The own ALSecuro apps are used only if you switch them on (entraApps.enabled in config\app.json).' + $(if ((Get-AsoGdapAppsView).ready) { ' GDAP customers: the switch "ALSecuro apps for GDAP customers" is ON - they are read with the ALSecuro read app (read permissions only) and changed with the separate ALSecuro write app, so the remembered partner sign-in cannot make changes.' } else { ' Read and write: both use the same Microsoft client. The write sign-in (Enable changes) is never stored, but the remembered read sign-in belongs to a client that keeps every permission a customer has approved for it, including write permissions approved earlier. To separate them for GDAP customers, switch on "ALSecuro apps for GDAP customers" in Settings.' }))
        keepAlive = $(if (-not $IsWindows) { 'Remembering sign-ins needs Windows (DPAPI) - on this system sign-ins last until ALSecuro closes.' } else { 'Like other MSP tools, ALSecuro keeps each remembered READ sign-in alive while it runs: about once a day it is renewed silently with the app that issued it and the same read permission (Microsoft 365, Azure, Exchange / Purview - direct and GDAP partner). You only sign in again when Microsoft says so: the password changed, sessions were revoked, your Conditional Access sign-in frequency or MFA policy asks for it, the account is disabled, the customer removed the ALSecuro app, or the GDAP relationship / roles were removed - the table shows which. A sign-in not used for 90 days expires. Best practice (as CIPP and Microsoft recommend for partners): use Partner sign-in (GDAP) with a dedicated partner admin account protected by phishing-resistant MFA - one sign-in then reaches every customer. ALSecuro never works around Conditional Access or MFA, and write sign-ins (Enable changes) are never remembered or renewed in the background.' })
        memoryOnly = @('Access tokens (about 1 hour, never written to disk)', 'Azure READ access is derived from the remembered read-only customer sign-in when Azure and Microsoft 365 use the same ALSecuro app (Azure grants access by the signed-in user''s Azure roles - there is no separate read-only Azure permission)', 'Write-access sign-ins used to deploy policies or change Azure (never stored, ask again each session)', 'Azure audit window: its short-lived tokens are handed over in a file in the locked data folder\tokens that the window deletes within seconds')
        leaves = @('login.microsoftonline.com - Microsoft sign-in', 'graph.microsoft.com - reading (and, only when you deploy, changing) customer tenant settings', 'management.azure.com - Azure subscriptions and the Azure baseline (only if you run it)', 'github.com / codeload.github.com - one-way download of ALSO policies and licensing guides (nothing is uploaded)', 'raw.githubusercontent.com / api.github.com / codeload.github.com - ALSecuro update check (every 6 hours) and update download (nothing is uploaded)', 'outlook.office365.com / ps.compliance.protection.outlook.com - Exchange Online and Purview settings (reading; changing only when you deploy)', 'api.security.microsoft.com / api.securitycenter.microsoft.com - Defender for Endpoint indicators (only when you import or delete them)', 'DNS queries for the verified domains of your customers - email authentication (SPF / DMARC / DKIM) checks', 'github.com (PowerShell releases) - only if you let the tool install PowerShell 7 for your user (Start.cmd only)')
        network = 'The console listens on 127.0.0.1 only (this computer), on a random port, protected by a one-time secret; it stops when no browser window has used it for 8 hours (config\app.json: server.idleShutdownMinutes).'
        scopes = @($script:AsoBaseScopes); sectionScopes = @($script:AsoSectionScopes.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{ section = (Get-AsoSectionTitle $_); scopes = @($script:AsoSectionScopes[$_]) } }); writeScopes = @($script:AsoWriteScopeByType.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{ type = $_; scopes = @($script:AsoWriteScopeByType[$_]) } }); apps = (Get-AsoAppStatus)
    }
}

function Format-AsoGdapAppCell($Cs) {
    if (-not $Cs) { return 'Not approved yet' }
    switch ([string]$Cs.state) { 'approved' { $(if (@($Cs.left | Where-Object { $_ }).Count) { 'Approved without: ' + (@($Cs.left) -join ', ') } else { 'Approved' }) } 'exists' { $(if ($Cs.unverified) { 'Approved earlier - permission list not verified (use Approve to grant the current list)' } else { 'Approved (earlier)' }) } 'removed' { 'Removed - re-approval failed: ' + [string]$Cs.why } default { 'Failed: ' + [string]$Cs.why } }
}
function Get-AsoGdapAccessView {
    # the GDAP page: one row per GDAP customer with the last access check and the ALSecuro app approval (never a token)
    $consent = Get-AsoGdapConsentMap
    $rows = @(Get-AsoCustomers | Where-Object { $_.Via -and $_.Source -eq 'GDAP' } | Sort-Object DisplayName | ForEach-Object {
            $a = $_.GdapAccess; $tl = ([string]$_.TenantId).ToLowerInvariant(); $cs = $consent[$tl]
            [pscustomobject]@{ tenantId = [string]$_.TenantId; customer = [string]$_.DisplayName
                relationship = $(if (Test-AsoGdapUsable $_) { 'Active' + $(if ($_.GdapEnds) { ' until ' + ([string]$_.GdapEnds).Substring(0, [Math]::Min(10, ([string]$_.GdapEnds).Length)) } else { '' }) } else { "Inactive ($([string]$_.GdapStatus))" })
                app = (Format-AsoGdapAppCell $cs)
                roles = $(if ($a) { (@($a.roles) -join ', ') + $(if (-not $a.membershipChecked) { ' (group membership not checked)' } else { '' }) } else { '' })
                missing = $(if ($a) { @($a.missing) -join ', ' } else { '' })
                m365 = $(if ($a) { [string]$a.graph } else { '' }); exchange = $(if ($a) { [string]$a.exchange } else { '' }); azure = $(if ($a) { [string]$a.azure } else { '' })
                note = $(if ($a) { [string]$a.note } else { '' }); checked = [string]$_.GdapAccessCheckedUtc }
        })
    @{ ok = $true; rows = $rows; autoConsent = [bool](Get-AsoLocalSetting 'gdapAutoConsent' $true); appReady = (Test-AsoGdapAppReady); appId = (Get-AsoGdapAppId) }
}

function Get-AsoGroupRows($Rows) {
    # Groups for the customer choosers: the manual ones, then automatic ones by licence (from the last assessment - no Microsoft call) and by route. Demo customers are in no automatic group.
    $out = New-Object System.Collections.Generic.List[object]; foreach ($g in @(Get-AsoManualGroups)) { $out.Add($g) }
    $real = @(@($Rows) | Where-Object { [string]$_.source -ne 'Demo' }); $by = [ordered]@{}
    foreach ($r in $real) { $base = (([string]$r.plan) -split ' \+ ')[0].Trim(); if (-not $base) { $base = 'Licence not read yet' }; if (-not $by.Contains($base)) { $by[$base] = New-Object System.Collections.Generic.List[string] }; $by[$base].Add([string]$r.tenantId) }
    foreach ($k in @($by.Keys | Sort-Object { if ($_ -eq 'Licence not read yet') { 'zzz' } else { $_ } })) { $out.Add([pscustomobject]@{ id = "lic:$k"; name = $k; kind = 'licence'; members = @($by[$k]) }) }
    $demo = @(@($Rows) | Where-Object { [string]$_.source -eq 'Demo' } | ForEach-Object { [string]$_.tenantId }); if ($demo.Count) { $out.Add([pscustomobject]@{ id = 'route:Demo'; name = 'Demo customers'; kind = 'route'; members = $demo }) }
    foreach ($src in 'GDAP', 'Direct') { $m = @($real | Where-Object { [string]$_.source -eq $src } | ForEach-Object { [string]$_.tenantId }); if ($m.Count) { $out.Add([pscustomobject]@{ id = "route:$src"; name = $(if ($src -eq 'GDAP') { 'GDAP customers' } else { 'Direct customers' }); kind = 'route'; members = $m }) } }
    $out.ToArray()
}
function Get-AsoApiState {
    $stateRows = @(Get-AsoCustomerRows)
    @{
        ok = $true; readOnly = (Test-AsoReadOnlyMode); customers = $stateRows; groups = [object[]](Get-AsoGroupRows $stateRows); refreshHours = $(try { $rc = (Get-AsoConfig).refresh; if ($rc -and $rc.assessmentHours) { [double]$rc.assessmentHours } else { 6 } } catch { 6 })
        jobs = (@($script:ActiveJobs | Where-Object { -not $_.Info.quiet } | ForEach-Object { $_.Info }) + $script:JobHistory.ToArray())
        progress = $script:Progress; queue = $script:QueueText; sync = $script:SyncText
        signin = (Get-AsoSignInWait)   # a sign-in waiting in the browser: the job tray offers to open its page again
        assessments = @(Get-AsoAssessmentCatalog | ForEach-Object { [pscustomobject]@{ id = $_.Id; title = $_.Title } })
        navConfig = (Get-AsoDashboardConfig).nav
        busy = (@($script:ActiveJobs | Where-Object { -not ($_.Info -and $_.Info.quiet) }).Count -gt 0)
        version = (Get-AsoLocalVersion)
        baselineNotice = $script:BaselineNotice; backupNotice = $script:BackupNotice; fixQueue = $(if (-not $script:FixQueueSummary) { try { [void](Api-BaselineQueue) } catch { $script:FixQueueSummary = @{ customers = 0; items = 0 } } }; $script:FixQueueSummary); policyUpdates = @($script:PolicyUpdates); alertSeq = $script:AlertSeq; newAlerts = @($script:NewAlerts.ToArray() | Select-Object -Last 5); alertsText = $script:AlertsText
    }
}

# ---------- operations ----------
function Complete-AsoAzureAudit($Tenant) {
    # Runs when the hidden Azure baseline audit has ended: import the report, record the outcome for the Message center (job history).
    $log = ''; try { $log = (Get-AsoPurviewLogInfoFile (Get-AsoAzureAuditLog $Tenant)).text } catch { }
    $res = $null; $err = ''; $st = $null
    $began = $script:ConsoleLastStart; $script:ConsoleLastStart = $null
    try { $st = Publish-AsoAzureAuditRun -Tenant $Tenant -Started $began -LogTail $(if ($log) { $log.Substring([math]::Max(0, $log.Length - 300)) } else { '' }) } catch { $err = $_.Exception.Message }
    if ($st -and $st.status -eq 'failed') { $err = [string]$st.error } elseif (-not $err) { try { $res = Import-AsoAzureReport -Tenant $Tenant } catch { $err = $_.Exception.Message } }
    $mins = $(if ($began) { [int][math]::Round(((Get-Date) - $began).TotalMinutes) } else { $null })
    $ok = [bool]$res -and -not $err
    $took = $(if ($null -ne $mins) { " after $mins min" } else { '' })
    if ($ok) { Write-AsoLog "Background run finished: Azure baseline - $($Tenant.DisplayName)$took, report imported" }
    else { Write-AsoLog "Background run failed: Azure baseline - $($Tenant.DisplayName)$took - no report. $err $(if ($log) { 'Last output: ' + (($log.Substring([math]::Max(0, $log.Length - 300))) -replace '\s+', ' ') })".Trim() 'WARN' }
    $info = [pscustomobject]@{ id = ++$script:JobSeq; name = "Azure baseline - $($Tenant.DisplayName)"; state = $(if ($ok) { 'done' } else { 'failed' }); summary = $(if ($ok) { 'Azure security baseline (47 controls) finished and imported.' } else { '' }); error = $(if ($ok) { '' } else { "The Azure baseline audit produced no report. $err $(if ($log) { $log.Substring([math]::Max(0, $log.Length - 800)) })".Trim() }); started = (Get-Date).ToUniversalTime().ToString('o'); finished = (Get-Date).ToUniversalTime().ToString('o'); quiet = $false }
    $script:JobHistory.Insert(0, $info); if ($script:JobHistory.Count -gt 25) { $script:JobHistory.RemoveAt(25) }; Add-AsoJobHistoryPersisted $info
    Clear-AsoDashboardCaches -TenantIds @([string]$Tenant.TenantId)
}
function Add-AsoAzureAuditTask($Tenant, [string[]]$Subs) {
    $title = "Azure baseline - $($Tenant.DisplayName)"
    if ($script:ConsoleCurTitle -eq $title -or @($script:ConsoleQueue | Where-Object { $_.Title -eq $title }).Count) { return }   # already running or waiting: one Azure baseline per customer at a time
    $tt = $Tenant; $s = $Subs
    $sb = { Start-AsoAzureAudit -Tenant $tt -SubscriptionIds $s }.GetNewClosure(); $ex = { Complete-AsoAzureAudit $tt }.GetNewClosure()
    Add-AsoConsoleTask "Azure baseline - $($tt.DisplayName)" $sb $ex
}
function Read-AsoSharedText([string]$File) {
    # read a log another process is still appending to (FileShare.ReadWrite: no 'file in use' on either side)
    if (-not (Test-Path -LiteralPath $File)) { return '' }
    try { $fs = [IO.File]::Open($File, 'Open', 'Read', 'ReadWrite'); try { (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Close() } } catch { '' }
}
function Get-AsoPurviewLogInfoFile([string]$File) {
    $raw = Read-AsoSharedText $File
    [pscustomobject]@{ done = ($raw -match '##DONE##'); text = (($raw -replace '##DONE##', '').Trim()) }
}

function Get-AsoAssessInFlight {
    # tenant id -> sections that a queued or running assessment job will read (from the job list itself, so nothing can stay 'busy' after a crash)
    $m = @{}
    foreach ($j in @($script:ActiveJobs | Where-Object { $_.Name -like 'Assessment*' -and $_.Arguments })) {
        foreach ($t in @($j.Arguments.Tenants)) {
            $k = ([string]$t.TenantId).ToLowerInvariant(); if (-not $m[$k]) { $m[$k] = @{} }
            $s = if ($j.Arguments.IdsBy -and $j.Arguments.IdsBy.ContainsKey($t.TenantId)) { @($j.Arguments.IdsBy[$t.TenantId]) } else { @($j.Arguments.Ids) }
            foreach ($x in $s) { $m[$k][[string]$x] = $true }
        }
    }
    $m
}
function Api-Assess($Body) {
    $targets = @(Get-AsoTenantsFromBody $Body); if (-not $targets.Count) { return New-AsoErr $(if ($Body.all) { 'No customers yet - add customers on the Customers page first.' } else { 'Select customers (or choose all).' }) }
    $ids = @($Body.ids | Where-Object { $_ }); if (-not $ids.Count) { $ids = @(Get-AsoAssessmentCatalog | ForEach-Object { $_.Id }) }
    $auto = [bool]$Body.auto; $skip = $auto -or [bool]$Body.skipSignedOut
    # customers without an active GDAP relationship cannot be read: leave them out with the reason instead of asking for a sign-in that cannot help
    $gdapOff = @($targets | Where-Object { $_.Source -ne 'Demo' -and (Get-AsoSessionState $_) -eq 'gdap-inactive' })
    if ($gdapOff.Count) {
        $targets = @($targets | Where-Object { $_ -notin $gdapOff })
        Write-AsoLog "Assessment: left out $($gdapOff.Count) customer(s) without an active GDAP relationship: $(($gdapOff | ForEach-Object { $_.DisplayName }) -join ', ')" 'WARN'
        if (-not $targets.Count) { return New-AsoErr "No active GDAP relationship for: $(($gdapOff | ForEach-Object { $_.DisplayName }) -join ', '). $(Get-AsoGdapText $gdapOff[0])" }
    }
    $need = Test-AsoNeedSignIn $targets
    if ($need.Count) { if ($skip) { $needIds = @($targets | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_) } | ForEach-Object { $_.TenantId }); $targets = @($targets | Where-Object { $_.TenantId -notin $needIds }); if (-not $targets.Count) { return @{ ok = $true } } } else { return New-AsoErr ("These customers need a sign-in first: " + ($need -join ', ')) } }
    # Permissions on demand: manual runs ask for the missing permissions; automatic runs only use what is already granted.
    $idsBy = @{}
    if (-not ($auto -or [bool]$Body.limitToGranted)) { $ns = New-AsoNeedScopes $targets $ids; if ($ns) { return $ns } }
    else {
        $keepT = @()
        foreach ($t in $targets) {
            if ($t.Source -eq 'Demo') { $idsBy[$t.TenantId] = @($ids); $keepT += $t; continue }
            $ok = @($ids | Where-Object { @(Get-AsoMissingScopes -Tenant $t -Needed (Get-AsoReadScopesFor @($_))).Count -eq 0 })
            if ($ok.Count -lt $ids.Count) { try { Set-AsoMissingPerms ([string]$t.TenantId) @(Get-AsoMissingScopes -Tenant $t -Needed (Get-AsoReadScopesFor @($ids | Where-Object { $_ -notin $ok }))) } catch { } }   # shown on the Customers page with "Update permissions"
            if ($ok.Count) { $idsBy[$t.TenantId] = $ok; $keepT += $t }
        }
        $targets = @($keepT); if (-not $targets.Count) { return @{ ok = $true; message = 'Nothing to assess: every chosen customer needs a sign-in or permissions first - see the Customers page.' } }
    }
    # never assess the same customer + section twice at the same time (sign-in follow-up, new-customer run, auto-refresh and Refresh now used to overlap and ran everything again)
    $busy = Get-AsoAssessInFlight; $skipped = @()
    $keep2 = @(); foreach ($t in $targets) {
        $want = if ($idsBy.ContainsKey($t.TenantId)) { @($idsBy[$t.TenantId]) } else { @($ids) }
        $run = $busy[([string]$t.TenantId).ToLowerInvariant()]; if ($run) { $want = @($want | Where-Object { -not $run.ContainsKey($_) }) }
        if ($want.Count) { $idsBy[$t.TenantId] = $want; $keep2 += $t } else { $skipped += $t.DisplayName }
    }
    $targets = @($keep2)
    if (-not $targets.Count) { return @{ ok = $true; message = "Already being assessed: $($skipped -join ', '). The results appear when that run finishes." } }
    if (-not $auto) { $script:Progress.value = 0 }
    [void](Add-AsoWebJob -Quiet:$auto -Name $(if ($auto) { 'Assessment (auto-refresh)' } else { 'Assessment' }) -Arguments @{ Tenants = @($targets); Ids = @($ids); IdsBy = $idsBy; Auto = $auto } -Script {
            $cfg = Get-AsoConfig; $n = @($AsoArgs.Tenants).Count; $i = 0
            foreach ($t in @($AsoArgs.Tenants)) {
                $i++
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                if (-not $AsoArgs.Auto) { Send-AsoMessage ("PROGRESS|{0}|Assessing {1} ({2}/{3})" -f [int](100 * ($i - 1) / $n), $t.DisplayName, $i, $n) }
                # Azure first: the sign-in / subscription check must exist BEFORE the roles assessment so Azure roles can be read in the same run.
                $pre = $null
                if ($t.Source -ne 'Demo' -and (-not $AsoArgs.Auto -or (Test-AsoSignedIn -Tenant $t -Client Arm))) { $pre = Invoke-AsoAzurePrecheck -Tenant $t -NoPrompt;   # never opens a sign-in window during an assessment (Connect Azure on the Customers page does that)
                    $t = Get-AsoCustomer $t.TenantId }
                try { $tids = if ($AsoArgs.IdsBy -and $AsoArgs.IdsBy.ContainsKey($t.TenantId)) { @($AsoArgs.IdsBy[$t.TenantId]) } else { @($AsoArgs.Ids) }; New-AsoTenantOutcome $t @(Invoke-AsoTenantAssessment -Tenant $t -Assessments $tids -Config $cfg) } catch { New-AsoTenantOutcome $t @() ([string]$_.Exception.Message); Write-AsoLog "Assessment failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR' }
                # Azure: pre-check for subscriptions. None -> skipped silently (re-checked weekly). Some -> baseline queued.
                if ($t.Source -eq 'Demo') {
                    [void](Set-AsoCustomer -TenantId $t.TenantId -AzureCheckedUtc (Get-Date).ToUniversalTime().ToString('o') -AzureSubCount $(if ((Get-AsoDemoConfig).HasAzure) { 2 } else { 0 }))
                    if ((Get-AsoDemoConfig $t).HasAzure) { try { New-AsoDemoSecurityReports -Tenant $t -Azure } catch { Write-AsoLog "Demo reports: $($_.Exception.Message)" 'WARN' } }
                } else {
                    if ($pre) {
                        $hasAudit = @(Get-ChildItem (Join-Path (Get-AsoTenantDir $t.TenantId) 'azure') -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue).Count -gt 0
                        if ($pre.Count -gt 0 -and -not $hasAudit) { try { $nr = Invoke-AsoAzureNativeAssessment -Tenant (Get-AsoCustomer $t.TenantId); if ($nr) { Save-AsoResult $nr } } catch { Write-AsoLog "Azure checks failed for $($t.DisplayName): $($_.Exception.Message)" 'WARN' } }
                        [pscustomobject]@{ AzureCheck = $t.TenantId; Count = $pre.Count; Error = $pre.Error }
                    }
                }
            }
            if (-not $AsoArgs.Auto) { Send-AsoMessage 'PROGRESS|100|Assessment finished.' }; Stop-AsoDemo; foreach ($t in @($AsoArgs.Tenants)) { try { [void](Export-AsoTenantReports -Customer (Get-AsoCustomer $t.TenantId)) } catch { } }; [pscustomobject]@{ AsoPending = $true; Tenants = @($AsoArgs.Tenants | Where-Object { $_.Source -ne 'Demo' } | ForEach-Object { [string]$_.TenantId }); Auto = [bool]$AsoArgs.Auto };   # this job's own list (parallel batches never mix them up)   # only the assessed customers' pages
        } -OnDone { param($s)
            Clear-AsoDashboardCaches
            $pco = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['AsoPending'] })[0]; $pc = if ($pco) { @{ tenants = @(@($pco.Tenants) | ForEach-Object { Get-AsoCustomer $_ } | Where-Object { $_ }); auto = [bool]$pco.Auto } } else { $null }; $notes = @(); $n = 0
            if ($pc -and -not $s.Failed -and @($pc.tenants).Count) {
                $azure = @{}; foreach ($o in @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['AzureCheck'] })) { $azure[[string]$o.AzureCheck] = $o }
                $hrs = 24; try { if ((Get-AsoConfig).refresh.azureAuditHours) { $hrs = [double](Get-AsoConfig).refresh.azureAuditHours } } catch { }
                foreach ($c in @($pc.tenants)) {
                    $t = Get-AsoCustomer $c.TenantId
                    # The full 47-control Azure baseline runs hidden in the background for customers with subscriptions and an Azure sign-in (auto runs only when the last report is older than azureAuditHours).
                    if ($t -and [int]$t.AzureSubCount -gt 0 -and (Test-AsoSignedIn -Tenant $t -Client Arm) -and (Test-Path (Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityAudit.ps1'))) {
                        $last = Get-ChildItem (Join-Path (Get-AsoTenantDir $t.TenantId) 'azure') -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
                        $minH = if ($pc.auto) { $hrs } else { 0.5 }   # a manual run after a fresh baseline (e.g. right after the sign-in) does not start the same 47 checks again
                        if (-not $last -or ((Get-Date) - $last.LastWriteTime).TotalHours -ge $minH) { Add-AsoAzureAuditTask $t @(); $n++ }
                    }
                }
            }
            if ($s.Failed -or $pc.auto) { '' } else { (@('Assessment finished.') + $(if ($n) { "$n Azure baseline audit(s) started in the background; results import automatically." }) + $notes) -join ' ' } })
    @{ ok = $true }
}


function Get-AsoKpiMap($Result) { $m = @{}; if ($Result) { foreach ($k in @($Result.Kpis)) { $m[[string]$k.Key] = $k.Value } }; $m }
function Get-AsoSevRank([string]$s) { switch ($s) { 'Critical' { 0 } 'High' { 1 } 'Medium' { 2 } 'Low' { 3 } default { 4 } } }

function Get-AsoRolePeople($RolesResult) {
    # People counts for the role boxes, computed from the SAME table rows the box opens (so a box never shows 0 while its report lists people; works for older results too)
    $o = @{ entraActivePriv = $null; entraEligiblePriv = $null; azureActivePriv = $null; azureEligiblePriv = $null; gaAll = $null; azureOwnerUaa = $null }
    if (-not $RolesResult) { return $o }
    $tab = { param($id) @(@($RolesResult.Tables | Where-Object { $_.Id -eq $id })[0].Rows) }
    $key = { param($x) if ($x.PrincipalId) { [string]$x.PrincipalId } elseif ($x.Upn) { [string]$x.Upn } else { [string]$x.Principal } }
    $cnt = { param($rows) @($rows | Where-Object { $_ -and $_.Type -in 'User', 'Guest' } | ForEach-Object { & $key $_ } | Where-Object { $_ } | Select-Object -Unique).Count }
    $azPriv = 'Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator'
    $en = & $tab 'entra'; $az = & $tab 'azure'; $ga = & $tab 'globaladmins'
    $o.entraActivePriv = & $cnt @($en | Where-Object { $_.Privileged -and [string]$_.State -like 'Active*' })
    $o.entraEligiblePriv = & $cnt @($en | Where-Object { $_.Privileged -and [string]$_.State -like 'Eligible*' })
    $o.azureActivePriv = & $cnt @($az | Where-Object { ($_.Privileged -or $_.Role -in $azPriv) -and [string]$_.State -like 'Active*' })
    $o.azureEligiblePriv = & $cnt @($az | Where-Object { ($_.Privileged -or $_.Role -in $azPriv) -and [string]$_.State -like 'Eligible*' })
    $o.gaAll = @($ga | Where-Object { $_.Type -in 'User', 'Guest' } | ForEach-Object { if ($_.Upn) { [string]$_.Upn } else { [string]$_.Principal } } | Select-Object -Unique).Count
    $o.azureOwnerUaa = & $cnt @($az | Where-Object { $_.Role -in 'Owner', 'User Access Administrator' })
    $o
}
function Get-AsoDashboardTiles {
    # every box gets the report it stands for: the result + table of its drill definition, else the first result of its category / sub-category (so future boxes work without extra setup)
    $cfg = Get-AsoCategoryConfig; $defs = Get-AsoDrillDefs
    foreach ($t in @($cfg.tiles)) {
        $o = $t.PSObject.Copy(); $rep = $null; $dd = if ($t.drill) { $defs[[string]$t.drill] } else { $null }
        if (($t.PSObject.Properties['noReport'] -and $t.noReport) -or ([string]$t.drill -match '^(f:|cat:|alerts$|customers$)')) { $rep = $null }   # these boxes open their own list on the page
        elseif ($dd) { $rep = [pscustomobject]@{ result = [string]$dd.R; table = [string]$dd.T } }
        else {
            foreach ($p in $cfg.resultDefaults.PSObject.Properties) { if ([string]$p.Value.cat -eq [string]$t.cat -and ([string]$p.Value.sub -eq [string]$t.sub -or [string]$t.sub -in '*', 'Pinned')) { $rep = [pscustomobject]@{ result = [string]$p.Name; table = '' }; break } }
        }
        $o | Add-Member -NotePropertyName report -NotePropertyValue $rep -Force; $o
    }
}

function Get-AsoM365FindingGroup {
    <# Maps an M365 assessment finding to its pillar and numbered sub-category group id from config/dashboard-cards.json. #>
    param([string]$ResultId, [string]$Sub = '', [string]$Title = '', [string]$Key = '')
    $t = "$Key $Title"
    switch ($ResultId) {
        'Roles'             { return @{ Pillar = 'Identity'; Group = 'priv-access' } }
        'AuthMethods'       { return @{ Pillar = 'Identity'; Group = 'authentication' } }
        'ConditionalAccess' { return @{ Pillar = 'Identity'; Group = 'conditional-access' } }
        'DriftWatch'        { return @{ Pillar = 'Identity'; Group = 'conditional-access' } }
        'Guests'            { return @{ Pillar = 'Identity'; Group = 'identity-governance' } }
        'InactiveUsers'     { return @{ Pillar = 'Identity'; Group = 'identity-governance' } }
        'UsersInventory'    {
            if ($t -match 'usersNoMfa|adminNoPhr|MFA|phishing') { return @{ Pillar = 'Identity'; Group = 'authentication' } }
            return @{ Pillar = 'Identity'; Group = 'identity-governance' }
        }
        'Devices'           { return @{ Pillar = 'Devices'; Group = 'device-compliance' } }
        'IntuneConfig'      {
            if ($t -match 'appFailures|fail|install|update') { return @{ Pillar = 'Devices'; Group = 'encryption-updates' } }
            return @{ Pillar = 'Devices'; Group = 'device-compliance' }
        }
        'Defender'          { return @{ Pillar = 'Devices'; Group = 'encryption-updates' } }
        'Vulnerabilities'   { return @{ Pillar = 'Devices'; Group = 'vulnerabilities' } }
        'SitesGroups'       { return @{ Pillar = 'Data'; Group = 'sharing-sites' } }
        'Exchange'          { return @{ Pillar = 'Data'; Group = 'email-collab' } }
        'Purview'           { return @{ Pillar = 'Data'; Group = 'data-protection' } }
        'EnterpriseApps'    {
            if ($t -match 'owner') { return @{ Pillar = 'Apps'; Group = 'app-ownership' } }
            if ($t -match 'credential|secret|cert|expir|long-lived') { return @{ Pillar = 'Apps'; Group = 'app-credentials' } }
            return @{ Pillar = 'Apps'; Group = 'app-permissions' }
        }
        'TenantSettings'    {
            switch ($Sub) {
                'Devices' { return @{ Pillar = 'Devices'; Group = 'device-baseline' } }
                'Data'    { return @{ Pillar = 'Data'; Group = 'email-collab' } }
                'Apps'    { return @{ Pillar = 'Apps'; Group = 'app-baseline' } }
                default   { return @{ Pillar = 'Identity'; Group = 'conditional-access' } }
            }
        }
    }
    $cfg = Get-AsoDashboardConfig
    if ($cfg -and $cfg.m365Pillars) {
        foreach ($p in @($cfg.m365Pillars)) {
            foreach ($g in @($p.groups)) {
                if (@($g.results) -contains $ResultId) { return @{ Pillar = [string]$p.id; Group = [string]$g.id } }
            }
        }
    }
    $pillarId = if ($Sub -in 'Identity', 'Devices', 'Data', 'Apps') { $Sub } else { 'Identity' }
    $groupId = switch ($pillarId) { 'Devices' { 'device-compliance' } 'Data' { 'sharing-sites' } 'Apps' { 'app-permissions' } default { 'identity-governance' } }
    @{ Pillar = $pillarId; Group = $groupId }
}

function Api-Dashboard {
    $cfg = Get-AsoConfig; $ah = if ($cfg.refresh.assessmentHours) { [double]$cfg.refresh.assessmentHours } else { 6 }
    $staleHrs = [math]::Round($ah * 1.5, 1)
    $cfgTick = try { ([IO.FileInfo]::new((Join-Path (Get-AsoRoot) 'config/dashboard-cards.json'))).LastWriteTimeUtc.Ticks } catch { 0 }
    $mapTick = try { ([IO.FileInfo]::new((Join-Path (Get-AsoRoot) 'config/azure-mappings.json'))).LastWriteTimeUtc.Ticks } catch { 0 }
    $rows = @(Get-AsoCustomerRows); $matrix = New-Object System.Collections.Generic.List[object]
    $defsAll = Get-AsoDrillDefs; $cntTiles = @((Get-AsoCategoryConfig).tiles | Where-Object { $_.drill -and $defsAll[[string]$_.drill] -and -not $defsAll[[string]$_.drill].NoCount -and $_.field -and ([string]$_.field) -notlike '@*' -and [string]$_.agg -ne 'avg' })
    $needIds = @(@('EnterpriseApps', 'SecurityAlerts', 'TenantSettings', 'AuthMethods', 'SecurityAssessment', 'Roles', 'ConditionalAccess', 'Devices', 'AzureBaseline', 'SecureScore', 'Vulnerabilities', 'SitesGroups', 'UsersInventory', 'Guests', 'IntuneConfig', 'Exchange', 'Purview', 'Defender', 'DriftWatch', 'InactiveUsers') + @($cntTiles | ForEach-Object { [string]$defsAll[[string]$_.drill].R }) | Select-Object -Unique)
    $att = New-Object System.Collections.Generic.List[object]; $alerts = New-Object System.Collections.Generic.List[object]
    $azBaseHigh = New-Object System.Collections.Generic.List[object]; $azMdcRecHigh = New-Object System.Collections.Generic.List[object]; $azMdcAlertHigh = New-Object System.Collections.Generic.List[object]
    $azFindingsAll = New-Object System.Collections.Generic.List[object]; $mdcRecsAll = New-Object System.Collections.Generic.List[object]; $m365All = New-Object System.Collections.Generic.List[object]
    if (-not $script:AsoDashFrag) { $script:AsoDashFrag = @{} }
    foreach ($r in $rows) {
        # per-customer fragment cache: at 500 customers only the customers whose results changed are re-read
        $c0 = Get-AsoCustomer $r.tenantId
        $azAudit = Get-ChildItem (Join-Path (Get-AsoTenantDir $r.tenantId) 'azure') -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        $azSig = if ($azAudit) { "$($azAudit.Name)|$($azAudit.LastWriteTimeUtc.Ticks)" } else { '' }
        $fsig = "v7|$cfgTick|$mapTick|$azSig|$(Get-AsoTenantSig $r.tenantId)|$($c0.AzureSubCount)|$($c0.AzureCheckedUtc)|$($c0.AzureStatus)|$($r.name)|$($r.domain)|$($r.plan)"
        $fr = $script:AsoDashFrag[$r.tenantId]
        if ($fr -and $fr.sig -eq $fsig) {
            $mo = $fr.mo
            foreach ($k in 'session', 'action', 'score', 'critical', 'high', 'm365Score', 'm365HasData', 'm365Reason', 'm365Critical', 'm365High', 'secureScore', 'secureScoreReason', 'azureScore', 'azureRawScore', 'mdcSecureScore', 'azureReason', 'mdcReason', 'lastAssessed', 'ageMinutes', 'refreshError', 'sourceErrors', 'freshness') { $mo.$k = $r.$k }
            $mo.stale = ($null -ne $r.ageMinutes -and $r.ageMinutes -gt ($ah * 90))
            $matrix.Add($mo); foreach ($x in $fr.att) { $att.Add($x) }; foreach ($x in $fr.alerts) { $alerts.Add($x) }
            foreach ($x in $fr.azBaseHigh) { $azBaseHigh.Add($x) }; foreach ($x in $fr.azMdcRecHigh) { $azMdcRecHigh.Add($x) }; foreach ($x in $fr.azMdcAlertHigh) { $azMdcAlertHigh.Add($x) }
            foreach ($x in $fr.azFindingsAll) { $azFindingsAll.Add($x) }; foreach ($x in $fr.mdcRecsAll) { $mdcRecsAll.Add($x) }; foreach ($x in $fr.m365All) { $m365All.Add($x) }
            continue
        }
        $attStart = $att.Count; $alStart = $alerts.Count; $azBStart = $azBaseHigh.Count; $azRStart = $azMdcRecHigh.Count; $azAStart = $azMdcAlertHigh.Count
        $azFStart = $azFindingsAll.Count; $mdcRStart = $mdcRecsAll.Count; $m365Start = $m365All.Count
        $res = @{}; foreach ($id in $needIds) { $res[$id] = Get-AsoResult $r.tenantId $id }
        # Upgrade / sync AzureBaseline from on-disk ALSO Azure audit JSON when saved result predates ImportVersion 6 or is stale
        if ($azAudit) {
            $curAz = $res.AzureBaseline
            $curVer = if ($curAz -and $curAz.PSObject.Properties['ImportVersion']) { [int]$curAz.ImportVersion } else { 0 }
            $curSrc = if ($curAz -and $curAz.PSObject.Properties['SourceAuditFile']) { [string]$curAz.SourceAuditFile } else { '' }
            if (-not $curAz -or $curVer -lt 6 -or $curSrc -ne $azAudit.Name) {
                try {
                    if (Import-AsoAzureReport -Tenant $c0) {
                        $res['AzureBaseline'] = Get-AsoResult $r.tenantId 'AzureBaseline'
                        $res['SecurityAssessment'] = Get-AsoResult $r.tenantId 'SecurityAssessment'
                        $script:AsoRowCache.Remove($r.tenantId)
                        $refreshed = @(Get-AsoCustomerRows | Where-Object { $_.tenantId -eq $r.tenantId })[0]
                        if ($refreshed) { $r = $refreshed }
                        $fsig = "v7|$cfgTick|$mapTick|$azSig|$(Get-AsoTenantSig $r.tenantId)|$($c0.AzureSubCount)|$($c0.AzureCheckedUtc)|$($c0.AzureStatus)|$($r.name)|$($r.domain)|$($r.plan)"
                    }
                } catch { }
            }
        }
        $azValid = ($res.AzureBaseline -and [string]$res.AzureBaseline.Status -notin 'Failed', 'Unavailable')
        $az = if ($azValid) { Get-AsoKpiMap $res.AzureBaseline } else { @{} }
        $azHigh = $null; $azCrit = $null
        if ($azValid) {
            $azt = @($res.AzureBaseline.Tables | Where-Object { $_.Id -eq 'findings' })[0]
            if ($azt) {
                $azCrit = @($azt.Rows | Where-Object { $_.Status -eq 'NonCompliant' -and $_.Severity -eq 'Critical' }).Count
                $azHigh = @($azt.Rows | Where-Object { $_.Status -eq 'NonCompliant' -and $_.Severity -in 'High', 'Critical' }).Count
            }
        }
        # Single source of truth for Azure scores (Get-AsoAzureScoreFromResult in src/Core/Posture.ps1)
        $azScoreObj = Get-AsoAzureScoreFromResult -AzureResult $res.AzureBaseline -Customer $c0
        $azIsScript = $azScoreObj.HasBaseline
        $azureRawScoreVal = $azScoreObj.RawScore
        $azureHealthScoreVal = $azScoreObj.HealthScore
        $mdcScoreVal = $azScoreObj.MdcSecureScore
        $azHasMdc = $azScoreObj.HasMdc
        $vk = Get-AsoKpiMap $res.Vulnerabilities; $ro = Get-AsoKpiMap $res.Roles; $rp = Get-AsoRolePeople $res.Roles; $ca = Get-AsoKpiMap $res.ConditionalAccess; $dv = Get-AsoKpiMap $res.Devices
        $ea = Get-AsoKpiMap $res.EnterpriseApps; $sa = Get-AsoKpiMap $res.SecurityAlerts; $ts = Get-AsoKpiMap $res.TenantSettings; $am = Get-AsoKpiMap $res.AuthMethods
        $saValid = ($res.SecurityAlerts -and [string]$res.SecurityAlerts.Status -notin 'Failed', 'Unavailable')
        $tsValid = ($res.TenantSettings -and [string]$res.TenantSettings.Status -notin 'Failed', 'Unavailable')
        $m365ScoreVal = $r.m365Score
        $m365Posture = Get-AsoPostureScore -Domain 'm365' -AlsecuroScore $m365ScoreVal -ExternalScore $r.secureScore `
            -AlsecuroMissingReason $(if ($r.m365Reason) { [string]$r.m365Reason } else { 'Microsoft 365 assessments have not run yet.' }) `
            -ExternalMissingReason $(if ($r.secureScoreReason) { [string]$r.secureScoreReason } else { 'Microsoft Secure Score is not available yet.' })
        $azurePosture = Get-AsoPostureScore -Domain 'azure' -AlsecuroScore $azureHealthScoreVal -ExternalScore $mdcScoreVal `
            -AlsecuroMissingReason $(if ($azScoreObj.Reason) { [string]$azScoreObj.Reason } else { 'ALSO Azure baseline audit has not run yet.' }) `
            -ExternalMissingReason $(if ($azScoreObj.MdcReason) { [string]$azScoreObj.MdcReason } else { 'Microsoft Defender for Cloud is not enabled or not applicable.' })
        $total = $null; $with = $null; if ($null -ne $ea['appsWithOwner']) { $with = [int]$ea['appsWithOwner']; $total = $with + [int]$ea['noOwner'] }
        $c = Get-AsoCustomer $r.tenantId; $azure = if ($azValid) { "$([int]$az['nonCompliant']) finding(s)" } elseif ($null -eq $c.AzureSubCount -or $c.AzureCheckedUtc -eq $null) { 'not checked' } elseif ([int]$c.AzureSubCount -eq 0) { 'no subscriptions' } else { "$([int]$c.AzureSubCount) subscription(s)" }
        $tst = if ($tsValid) { @($res.TenantSettings.Tables | Where-Object { $_.Id -eq 'settings' })[0] } else { $null }
        $dsub = if ($tsValid -and $tst) { @{ Identity = 0; Devices = 0; Apps = 0; Data = 0 } } else { @{ Identity = $null; Devices = $null; Apps = $null; Data = $null } }
        if ($tsValid -and $tst) {
            foreach ($sr in @($tst.Rows | Where-Object { $_.Status -eq 'Drift' })) { $cx0 = Get-AsoCategory 'TenantSettings' ([string]$sr.Area); if ($dsub.ContainsKey($cx0.Sub)) { $dsub[$cx0.Sub]++ } }
        }
        $azsubs = @{}; $azSubStats = @{}; $azMdcSubCollected = $false; $azMdcUnknownHints = @()
        if ($res.AzureBaseline) {
            $azt2 = @($res.AzureBaseline.Tables | Where-Object { $_.Id -eq 'findings' })[0]
            $fIdx = 0
            foreach ($ar in @($(if ($azt2) { $azt2.Rows }))) {
                $fIdx++
                if ($ar.Status -ne 'NonCompliant') { continue }
                $cx0 = Get-AsoCategory 'AzureBaseline' -Area ([string]$ar.Area) -Control ([string]$ar.ControlId)
                $catName = if ($cx0 -and $cx0.Sub) { [string]$cx0.Sub } else { 'Governance & Compliance' }
                $azsubs[$catName] = 1 + [int]$azsubs[$catName]
                $rId = if ($ar.PSObject.Properties['ResourceId']) { [string]$ar.ResourceId } else { '' }
                $rTypeRaw = if ($ar.PSObject.Properties['ResourceType']) { [string]$ar.ResourceType } else { '' }
                $rTypeLbl = Get-AsoResourceTypeLabel -ResourceType $rTypeRaw -ResourceId $rId
                $rg = if ($ar.PSObject.Properties['ResourceGroup']) { [string]$ar.ResourceGroup } else { '' }
                $subId = if ($ar.PSObject.Properties['SubscriptionId']) { [string]$ar.SubscriptionId } else { '' }
                $driftSt = if ($ar.PSObject.Properties['DriftState']) { [string]$ar.DriftState } else { '' }
                $waivSt = if ($ar.PSObject.Properties['WaiverStatus']) { [string]$ar.WaiverStatus } else { '' }
                $stLabel = if ($waivSt -and $waivSt -notin 'None', '') { "Waived ($waivSt)" } elseif ($driftSt -in 'NewNonCompliant', 'Regressed') { 'New' } else { 'Existing' }
                $azFindingsAll.Add([pscustomobject]@{
                    id = "azb:$($r.tenantId):$($ar.ControlId):$fIdx"; source = 'baseline'; tenantId = $r.tenantId; tenant = $r.name
                    severity = [string]$ar.Severity; title = [string]$ar.ControlName; controlId = [string]$ar.ControlId
                    category = $catName; area = [string]$ar.Area
                    subscriptionId = $subId; subscription = [string]$ar.SubscriptionName
                    resource = [string]$ar.ResourceName; resourceGroup = $rg; resourceType = $rTypeLbl; rawResourceType = $rTypeRaw; resourceId = $rId
                    current = [string]$ar.CurrentValue; expected = [string]$ar.ExpectedValue
                    status = $stLabel; rawStatus = [string]$ar.Status; driftState = $driftSt; waiverStatus = $waivSt
                    autoRemediable = [bool]($ar.PSObject.Properties['AutoRemediable'] -and ($ar.AutoRemediable -eq $true -or [string]$ar.AutoRemediable -eq 'True'))
                    impactLevel = $(if ($ar.PSObject.Properties['ImpactLevel']) { [string]$ar.ImpactLevel } else { '' })
                    hint = $(if ($ar.PSObject.Properties['RemediationHint']) { [string]$ar.RemediationHint } else { '' })
                })
                if ($ar.Severity -in 'High', 'Critical') {
                    $azBaseHigh.Add([pscustomobject]@{ tenantId = $r.tenantId; tenant = $r.name; sub = $catName; severity = [string]$ar.Severity; controlId = [string]$ar.ControlId; controlName = [string]$ar.ControlName; area = [string]$ar.Area; subscription = [string]$ar.SubscriptionName; resource = [string]$ar.ResourceName; current = [string]$ar.CurrentValue; expected = [string]$ar.ExpectedValue; hint = $(if ($ar.PSObject.Properties['RemediationHint']) { [string]$ar.RemediationHint } else { '' }) })
                }
            }
            $sst = @($res.AzureBaseline.Tables | Where-Object { $_.Id -eq 'substats' })[0]
            if ($sst) {
                foreach ($sr2 in @($sst.Rows)) {
                    $azSubStats[[string]$sr2.Sub] = @{ evaluated = [int]$sr2.Evaluated; compliant = [int]$sr2.Compliant; nonCompliant = [int]$sr2.NonCompliant; high = [int]$sr2.HighNonCompliant; notApplicable = [int]$sr2.NotApplicable; total = [int]$sr2.Total }
                }
            }
            $mrt = @($res.AzureBaseline.Tables | Where-Object { $_.Id -eq 'mdcrecs' })[0]
            $azMdcSubCollected = [bool]($res.AzureBaseline.PSObject.Properties['MdcSubAssessmentsCollected'] -and $res.AzureBaseline.MdcSubAssessmentsCollected)
            $azMdcUnknownHints = if ($res.AzureBaseline.PSObject.Properties['MdcUnknownHints']) { @($res.AzureBaseline.MdcUnknownHints | Where-Object { $_ }) } else { @() }
            if ($mrt) {
                $mIdx = 0
                foreach ($mr in @($mrt.Rows)) {
                    $mIdx++
                    $aff = if ($mr.PSObject.Properties['AffectedResources']) { @($mr.AffectedResources | Where-Object { $_ } | ForEach-Object { [string]$_ }) } else { @() }
                    $firstRid = if ($aff.Count) { $aff[0] } else { '' }
                    $recId = if ($mr.PSObject.Properties['RecommendationId'] -and $mr.RecommendationId) { [string]$mr.RecommendationId } else { '' }
                    $mRt = Get-AsoResourceTypeLabel -ResourceId $firstRid
                    $mCls = if ($mr.PSObject.Properties['MdcClass'] -and $mr.MdcClass) { [string]$mr.MdcClass } else { (Get-AsoMdcClassification -Recommendation ([string]$mr.Recommendation) -RecommendationId $recId -AssessmentType $(if ($mr.PSObject.Properties['AssessmentType']) { [string]$mr.AssessmentType } else { '' })).Kind }
                    $mType = if ($mr.PSObject.Properties['MdcType'] -and $mr.MdcType) { [string]$mr.MdcType } else { Get-AsoMdcTypeLabel $mCls }
                    $mStatusRaw = if ($mr.PSObject.Properties['Status'] -and $mr.Status) { [string]$mr.Status } elseif ([int]$mr.Unhealthy -gt 0) { 'Unhealthy' } elseif ([int]$mr.Healthy -gt 0) { 'Healthy' } else { 'NotApplicable' }
                    $mStatusDisp = if ($mStatusRaw -eq 'NotApplicable') { 'Not applicable' } else { $mStatusRaw }
                    $firstResName = if ($firstRid -match '/([^/]+)$') { $Matches[1] } else { '' }
                    $resSummary = if ($aff.Count -gt 1) { "$firstResName (+$($aff.Count - 1) more)" } elseif ($firstResName) { $firstResName } elseif ([int]$mr.Unhealthy -gt 0) { "$([int]$mr.Unhealthy) unhealthy resource(s)" } elseif ([int]$mr.Healthy -gt 0) { "$([int]$mr.Healthy) healthy resource(s)" } else { [string]$mr.Subscription }
                    $rgM = if ($firstRid -match '/resourceGroups/([^/]+)/') { $Matches[1] } else { '' }
                    $mRem = if ($mr.PSObject.Properties['Remediation'] -and $mr.Remediation) { [string]$mr.Remediation } else { '' }
                    # Pure MDC data only (no ALSecuro category, controlId, waiver, drift, or custom-script hints)
                    $mdcRecsAll.Add([pscustomobject]@{
                        id = "mdc:$($r.tenantId):$(if ($recId) { $recId } else { $mIdx }):$mIdx"; source = 'mdcrec'; itemKind = 'recommendation'; tenantId = $r.tenantId; tenant = $r.name
                        severity = [string]$mr.Severity; title = [string]$mr.Recommendation; recommendationId = $recId
                        mdcClass = $mCls; mdcType = $mType
                        subscriptionId = $(if ($mr.PSObject.Properties['SubscriptionId']) { [string]$mr.SubscriptionId } else { '' })
                        subscription = [string]$mr.Subscription
                        resource = $resSummary; resourceGroup = $rgM; resourceType = $mRt; resourceId = $firstRid; affectedResources = [string[]]@($aff)
                        unhealthy = [int]$mr.Unhealthy; healthy = [int]$mr.Healthy
                        notApplicable = $(if ($mr.PSObject.Properties['NotApplicable']) { [int]$mr.NotApplicable } else { 0 })
                        status = $mStatusDisp; rawStatus = $mStatusRaw; assessmentType = $(if ($mr.PSObject.Properties['AssessmentType']) { [string]$mr.AssessmentType } else { '' })
                        description = $(if ($mr.PSObject.Properties['Description']) { [string]$mr.Description } else { '' })
                        remediation = $mRem; product = ''; installedVersion = ''; fixedVersion = ''; cveIds = [string[]]@(); cvss = $null; secretType = ''; secretLocation = ''
                    })
                    if ($mStatusRaw -eq 'Unhealthy' -and $mr.Severity -in 'High', 'Critical') {
                        $azMdcRecHigh.Add([pscustomobject]@{ tenantId = $r.tenantId; tenant = $r.name; severity = [string]$mr.Severity; subscription = [string]$mr.Subscription; recommendation = [string]$mr.Recommendation; unhealthy = [int]$mr.Unhealthy; healthy = [int]$mr.Healthy; mdcClass = $mCls; mdcType = $mType; recommendationId = $recId })
                    }
                }
            }
            $mst = @($res.AzureBaseline.Tables | Where-Object { $_.Id -eq 'mdcsubassessments' })[0]
            if ($mst) {
                $azMdcSubCollected = $true
                $sIdx = 0
                foreach ($ms in @($mst.Rows)) {
                    $sIdx++
                    $sRid = if ($ms.PSObject.Properties['ResourceId']) { [string]$ms.ResourceId } else { '' }
                    $sId = if ($ms.PSObject.Properties['SubAssessmentId']) { [string]$ms.SubAssessmentId } else { "$sIdx" }
                    $sParent = if ($ms.PSObject.Properties['ParentRecommendationId']) { [string]$ms.ParentRecommendationId } else { '' }
                    $sTitle = if ($ms.PSObject.Properties['Title']) { [string]$ms.Title } else { $sId }
                    $sCls = if ($ms.PSObject.Properties['MdcClass'] -and $ms.MdcClass) { [string]$ms.MdcClass } else { (Get-AsoMdcClassification -Recommendation $sTitle -RecommendationId $sParent -SubAssessmentCategory $(if ($ms.PSObject.Properties['SubAssessmentCategory']) { [string]$ms.SubAssessmentCategory } else { '' }) -AssessedResourceType $(if ($ms.PSObject.Properties['AssessedResourceType']) { [string]$ms.AssessedResourceType } else { '' })).Kind }
                    $sType = if ($ms.PSObject.Properties['MdcType'] -and $ms.MdcType) { [string]$ms.MdcType } else { Get-AsoMdcTypeLabel $sCls }
                    $sRt = Get-AsoResourceTypeLabel -ResourceId $sRid
                    $sStatusRaw = if ($ms.PSObject.Properties['Status'] -and $ms.Status) { [string]$ms.Status } else { 'Unhealthy' }
                    $sStatusDisp = if ($sStatusRaw -eq 'NotApplicable') { 'Not applicable' } else { $sStatusRaw }
                    $sCves = [string[]]@(if ($ms.PSObject.Properties['CveIds']) { @($ms.CveIds | Where-Object { $_ } | ForEach-Object { [string]$_ }) })
                    $sAffArr = [string[]]@(if ($sRid) { $sRid })
                    $sProd = if ($ms.PSObject.Properties['Product']) { [string]$ms.Product } else { '' }
                    $sInst = if ($ms.PSObject.Properties['InstalledVersion']) { [string]$ms.InstalledVersion } else { '' }
                    $sFix = if ($ms.PSObject.Properties['FixedVersion']) { [string]$ms.FixedVersion } else { '' }
                    $sSecType = if ($ms.PSObject.Properties['SecretType']) { [string]$ms.SecretType } else { '' }
                    $sSecLoc = if ($ms.PSObject.Properties['SecretLocation']) { [string]$ms.SecretLocation } else { '' }
                    $mdcRecsAll.Add([pscustomobject]@{
                        id = "mdcsub:$($r.tenantId):$($sId):$sIdx"; source = 'mdcsub'; itemKind = 'subassessment'; tenantId = $r.tenantId; tenant = $r.name
                        severity = [string]$ms.Severity; title = $sTitle; recommendationId = $sId; parentId = $sParent
                        mdcClass = $sCls; mdcType = $sType
                        subscriptionId = $(if ($ms.PSObject.Properties['SubscriptionId']) { [string]$ms.SubscriptionId } else { '' })
                        subscription = [string]$ms.Subscription
                        resource = $(if ($ms.PSObject.Properties['ResourceName'] -and $ms.ResourceName) { [string]$ms.ResourceName } else { [string]$ms.Subscription })
                        resourceGroup = $(if ($ms.PSObject.Properties['ResourceGroup']) { [string]$ms.ResourceGroup } else { '' })
                        resourceType = $sRt; resourceId = $sRid; affectedResources = $sAffArr
                        unhealthy = $(if ($sStatusRaw -eq 'Unhealthy') { 1 } else { 0 }); healthy = $(if ($sStatusRaw -eq 'Healthy') { 1 } else { 0 }); notApplicable = $(if ($sStatusRaw -eq 'NotApplicable') { 1 } else { 0 })
                        status = $sStatusDisp; rawStatus = $sStatusRaw; assessmentType = 'SubAssessment'
                        description = $(if ($ms.PSObject.Properties['Description']) { [string]$ms.Description } else { '' })
                        remediation = $(if ($ms.PSObject.Properties['Remediation']) { [string]$ms.Remediation } else { '' })
                        product = $sProd; installedVersion = $sInst; fixedVersion = $sFix; cveIds = $sCves
                        cvss = $(if ($ms.PSObject.Properties['CvssScore'] -and $null -ne $ms.CvssScore) { [double]$ms.CvssScore } else { $null })
                        secretType = $sSecType; secretLocation = $sSecLoc
                    })
                    if ($sStatusRaw -eq 'Unhealthy' -and $ms.Severity -in 'High', 'Critical') {
                        $azMdcRecHigh.Add([pscustomobject]@{ tenantId = $r.tenantId; tenant = $r.name; severity = [string]$ms.Severity; subscription = [string]$ms.Subscription; recommendation = $sTitle; unhealthy = 1; healthy = 0; mdcClass = $sCls; mdcType = $sType; recommendationId = $sId })
                    }
                }
            }
            $mat = @($res.AzureBaseline.Tables | Where-Object { $_.Id -eq 'mdcalerts' })[0]
            if ($mat) {
                foreach ($ma in @($mat.Rows | Where-Object { $_.Severity -in 'High', 'Critical' -and $_.Status -notin 'Dismissed', 'Resolved' })) {
                    $azMdcAlertHigh.Add([pscustomobject]@{ tenantId = $r.tenantId; tenant = $r.name; severity = [string]$ma.Severity; subscription = [string]$ma.Subscription; alert = [string]$ma.Alert; status = [string]$ma.Status; time = [string]$ma.Time; entity = [string]$ma.Entity; alertId = $(if ($ma.PSObject.Properties['AlertId']) { [string]$ma.AlertId } else { '' }) })
                }
            }
        }
        $sg = Get-AsoKpiMap $res.SitesGroups
        # Per-pillar & per-group M365 finding stats + hasData flags + full M365 findings list
        $m365Pillars = @{
            Identity = @{ total = 0; critical = 0; high = 0; medium = 0; low = 0; hasData = $false }
            Devices  = @{ total = 0; critical = 0; high = 0; medium = 0; low = 0; hasData = $false }
            Data     = @{ total = 0; critical = 0; high = 0; medium = 0; low = 0; hasData = $false }
            Apps     = @{ total = 0; critical = 0; high = 0; medium = 0; low = 0; hasData = $false }
        }
        $m365Groups = @{}
        $fSeq = 0
        $dashCfgLocal = Get-AsoDashboardConfig
        foreach ($id in (Get-AsoAllResultIds)) {
            $x = Get-AsoResult $r.tenantId $id; if (-not $x -or $id -eq 'SecurityAssessment' -or [string]$x.Status -in 'Failed', 'Unavailable') { continue }
            if ($id -eq 'AzureBaseline') {
                $bc = @($x.Tables | Where-Object { $_.Id -eq 'bycontrol' })[0]
                if ($bc) { foreach ($b in @($bc.Rows | Where-Object { $_.Severity -in 'Critical', 'High' })) { $cx2 = Get-AsoCategory 'AzureBaseline' -Area ([string]$b.Area) -Control ([string]$b.ControlId); $att.Add([pscustomobject]@{ tenantId = $r.tenantId; tenant = $r.name; resultId = $id; cat = $cx2.Cat; sub = $cx2.Sub; severity = [string]$b.Severity; area = [string]$x.Title; title = "$($b.ControlId) $($b.ControlName)"; detail = [string]$b.Area; count = [int]$b.Resources; rec = [string]$b.Hint; controlId = [string]$b.ControlId }) }; continue }
                foreach ($f in @($x.Findings)) { if ($f.Severity -in 'Critical', 'High') { $cx1 = Get-AsoCategory $id (([string]$f.Title) -replace '^Azure: ', ''); $att.Add([pscustomobject]@{ tenantId = $r.tenantId; tenant = $r.name; resultId = $id; cat = $cx1.Cat; sub = $cx1.Sub; severity = $f.Severity; area = [string]$x.Title; title = $f.Title; detail = [string]$f.Detail; count = [int]$f.Count; rec = [string]$f.Recommendation }) } }
                continue
            }
            $baseCx = Get-AsoCategory $id
            if ($baseCx.Cat -eq 'M365') {
                if ($id -eq 'TenantSettings') {
                    foreach ($pk0 in 'Identity', 'Devices', 'Data', 'Apps') { $m365Pillars[$pk0].hasData = $true }
                } elseif ($m365Pillars.ContainsKey([string]$baseCx.Sub)) {
                    $m365Pillars[[string]$baseCx.Sub].hasData = $true
                }
                if ($dashCfgLocal -and $dashCfgLocal.m365Pillars) {
                    foreach ($pDef in @($dashCfgLocal.m365Pillars)) {
                        foreach ($gDef in @($pDef.groups)) {
                            if (@($gDef.results) -contains $id) {
                                $gid0 = [string]$gDef.id
                                if (-not $m365Groups.ContainsKey($gid0)) { $m365Groups[$gid0] = @{ total = 0; critical = 0; high = 0; medium = 0; low = 0; hasData = $true } }
                                else { $m365Groups[$gid0].hasData = $true }
                            }
                        }
                    }
                }
            }
            foreach ($f in @($x.Findings)) {
                $fSeq++
                $fArea = ''
                if ($id -eq 'TenantSettings' -and $f.PSObject.Properties['Key'] -and $f.Key -and $tst) {
                    $mRow = @($tst.Rows | Where-Object { $_.Key -eq $f.Key })[0]
                    if ($mRow) { $fArea = [string]$mRow.Area }
                }
                $cx1 = Get-AsoCategory $id $fArea
                $fKey = if ($f.PSObject.Properties['Key']) { [string]$f.Key } else { '' }
                $mg = if ($cx1.Cat -eq 'M365') { Get-AsoM365FindingGroup -ResultId $id -Sub $cx1.Sub -Title ([string]$f.Title) -Key $fKey } else { $null }
                if ($f.Severity -in 'Critical', 'High') {
                    $att.Add([pscustomobject]@{ id = "m365:$($r.tenantId):$($id):$fSeq"; tenantId = $r.tenantId; tenant = $r.name; resultId = $id; cat = $cx1.Cat; sub = $(if ($mg) { $mg.Pillar } else { $cx1.Sub }); groupId = $(if ($mg) { $mg.Group } else { '' }); severity = [string]$f.Severity; area = [string]$x.Title; title = [string]$f.Title; detail = [string]$f.Detail; count = [int]$f.Count; rec = [string]$f.Recommendation; key = $fKey })
                }
                if ($cx1.Cat -eq 'M365' -and $f.Severity -in 'Critical', 'High', 'Medium', 'Low') {
                    $pKey = $mg.Pillar; $gKey = $mg.Group; $sv = ([string]$f.Severity).ToLowerInvariant()
                    if ($m365Pillars.ContainsKey($pKey)) { $m365Pillars[$pKey].hasData = $true; $m365Pillars[$pKey].total++; if ($m365Pillars[$pKey].ContainsKey($sv)) { $m365Pillars[$pKey][$sv]++ } }
                    if (-not $m365Groups.ContainsKey($gKey)) { $m365Groups[$gKey] = @{ total = 0; critical = 0; high = 0; medium = 0; low = 0; hasData = $true } }
                    $m365Groups[$gKey].hasData = $true; $m365Groups[$gKey].total++; if ($m365Groups[$gKey].ContainsKey($sv)) { $m365Groups[$gKey][$sv]++ }
                    $m365All.Add([pscustomobject]@{ id = "m365:$($r.tenantId):$($id):$fSeq"; source = 'm365'; tenantId = $r.tenantId; tenant = $r.name; resultId = $id; cat = 'M365'; sub = $pKey; groupId = $gKey; severity = [string]$f.Severity; area = [string]$x.Title; title = [string]$f.Title; detail = [string]$f.Detail; count = [int]$f.Count; rec = [string]$f.Recommendation; key = $fKey })
                }
            }
        }
        $matrix.Add([pscustomobject]@{ tenantId = $r.tenantId; name = $r.name; domain = $r.domain; session = $r.session; action = $r.action; score = $r.score; critical = $r.critical; high = $r.high; m365Score = $m365ScoreVal; m365HasData = $r.m365HasData; m365Reason = $r.m365Reason; m365Critical = $r.m365Critical; m365High = $r.m365High; secureScoreReason = $r.secureScoreReason; azureScore = $azureHealthScoreVal; azureRawScore = $azureRawScoreVal; mdcSecureScore = $mdcScoreVal; azureReason = $azScoreObj.Reason; mdcReason = $azScoreObj.MdcReason; m365Posture = $m365Posture; azurePosture = $azurePosture; m365PostureScore = $m365Posture.Score; azurePostureScore = $azurePosture.Score; azHasBaseline = $azIsScript; azHasMdc = $azHasMdc; azMdcSubCollected = [bool]$azMdcSubCollected; azMdcUnknownHints = @($azMdcUnknownHints); azSubStats = $azSubStats; azEvaluated = $az['evaluated']; azCritical = $azCrit; m365Pillars = $m365Pillars; m365Groups = $m365Groups; freshness = $r.freshness; refreshError = $r.refreshError; sourceErrors = @($r.sourceErrors)
                alertsHigh = $(if ($saValid -and $null -ne $sa['openHighCritical']) { [int]$sa['openHighCritical'] } else { $null }); alertsOpen = $(if ($saValid) { $sa['open'] } else { $null }); appsOwners = $(if ($null -ne $total) { "$with / $total" } else { '' }); appsNoOwner = $ea['noOwner']
                secureScore = $r.secureScore; vulnCritical = $vk['critical']; vulnHigh = $vk['high']; vulnExploit = $vk['exploitable']; drift = $ts['drift']; tsHigh = $ts['highDrift']; azureNc = $az['nonCompliant']; azureHigh = $azHigh; mdcRecs = $az['mdcRecommendations']; mdcHighRecs = $az['mdcHighRecs']; mdcAlerts = $az['mdcAlerts']; mdcHighAlerts = $az['mdcHighAlerts']; azureDriftNew = $az['driftNew']; mfaPct = $am['mfaPct']; globalAdmins = $ro['gaActive']; gaEligible = $ro['gaEligible']; permPriv = $ro['permanentPriv']; guestPriv = $ro['guestPriv']; adminNoMfa = $am['adminNoMfa']; adminNoPhish = $am['adminNoPhishRes']; criticalApps = $ea['riskCritical']; dangerousApps = $ea['dangerousAppPerms']; expiredCreds = $ea['expiredCreds']; caGaps = $ca['gaps']; nonCompliant = $dv['nonCompliant']; inactiveDevices = $dv['inactiveIntune']; unencWindows = $dv['unencryptedWindows']; unencMacOS = $dv['unencryptedmacOS']; unencAndroid = $dv['unencryptedAndroid']; unencIos = $dv['unencryptediOS']; unencTotal = $dv['unencryptedAll']; notUpdated = $dv['notUpdated']
                inactiveSites = $sg['inactiveSites']; m365NoOwner = $sg['m365NoOwner']; azureStandingOwner = $ro['azureStandingOwner']; azureEligible = $ro['azureEligible']; entraActivePriv = $rp['entraActivePriv']; entraEligiblePriv = $rp['entraEligiblePriv']; azureActivePriv = $rp['azureActivePriv']; azureEligiblePriv = $rp['azureEligiblePriv']; gaAll = $rp['gaAll']; azureOwnerUaa = $rp['azureOwnerUaa']; driftIdentity = $dsub.Identity; driftDevices = $dsub.Devices; driftApps = $dsub.Apps; driftData = $dsub.Data; azSubs = $azsubs; azure = $azure; plan = $r.plan; lastAssessed = $r.lastAssessed; ageMinutes = $r.ageMinutes; stale = ($null -ne $r.ageMinutes -and $r.ageMinutes -gt ($ah * 90)) })
        $mo = $matrix[$matrix.Count - 1]
        foreach ($ct in $cntTiles) {
            $dd = $defsAll[[string]$ct.drill]; $rr = $res[[string]$dd.R]
            if ($rr) {
                $hasT = [string]$rr.Status -notin 'Unavailable', 'Failed' -and (@($rr.Tables | Where-Object { $_.Id -eq $dd.T -or ($dd.T -eq 'allchecks' -and $_.Id -eq 'findings') }).Count -gt 0)
                $mo | Add-Member -NotePropertyName ([string]$ct.field) -NotePropertyValue $(if ($hasT) { @(Select-AsoDrillRows $dd $rr).Count } else { $null }) -Force
            } elseif (-not $mo.PSObject.Properties[[string]$ct.field]) {
                $mo | Add-Member -NotePropertyName ([string]$ct.field) -NotePropertyValue $null -Force
            }
        }   # no table (not licensed / not readable) = n/a, never a reassuring 0   # every box shows exactly the number of rows its report lists
        $tbl = if ($saValid) { @($res.SecurityAlerts.Tables | Where-Object { $_.Id -eq 'alerts' })[0] } else { $null }
        foreach ($a in @($(if ($tbl) { $tbl.Rows }))) { if ($a.Open -and $a.Severity -in 'high', 'critical') { $alerts.Add([pscustomobject]@{ tenant = $r.name; tenantId = $r.tenantId; severity = [string]$a.Severity; title = $a.Title; source = $a.Source; ageHours = $a.AgeHours; created = $a.Created; status = $a.Status; link = $a.Link }) } }
        $script:AsoDashFrag[$r.tenantId] = @{ sig = $fsig; mo = $mo; att = @(if ($att.Count -gt $attStart) { $att.GetRange($attStart, $att.Count - $attStart).ToArray() }); alerts = @(if ($alerts.Count -gt $alStart) { $alerts.GetRange($alStart, $alerts.Count - $alStart).ToArray() }); azBaseHigh = @(if ($azBaseHigh.Count -gt $azBStart) { $azBaseHigh.GetRange($azBStart, $azBaseHigh.Count - $azBStart).ToArray() }); azMdcRecHigh = @(if ($azMdcRecHigh.Count -gt $azRStart) { $azMdcRecHigh.GetRange($azRStart, $azMdcRecHigh.Count - $azRStart).ToArray() }); azMdcAlertHigh = @(if ($azMdcAlertHigh.Count -gt $azAStart) { $azMdcAlertHigh.GetRange($azAStart, $azMdcAlertHigh.Count - $azAStart).ToArray() }); azFindingsAll = @(if ($azFindingsAll.Count -gt $azFStart) { $azFindingsAll.GetRange($azFStart, $azFindingsAll.Count - $azFStart).ToArray() }); mdcRecsAll = @(if ($mdcRecsAll.Count -gt $mdcRStart) { $mdcRecsAll.GetRange($mdcRStart, $mdcRecsAll.Count - $mdcRStart).ToArray() }); m365All = @(if ($m365All.Count -gt $m365Start) { $m365All.GetRange($m365Start, $m365All.Count - $m365Start).ToArray() }) }
    }
    $live = @{}; foreach ($r in $rows) { $live[[string]$r.tenantId] = 1 }; foreach ($k in @($script:AsoDashFrag.Keys)) { if (-not $live.ContainsKey([string]$k)) { $script:AsoDashFrag.Remove($k) } }
    $attSorted = @($att | Sort-Object @{e = { Get-AsoSevRank $_.severity } }, @{e = { -$_.count } } | Select-Object -First 5000)   # the page filters by customer / category: a global top-N would leave a customer's list empty
    $alertSorted = @($alerts | Sort-Object @{e = { Get-AsoSevRank $_.severity } }, @{e = { [int]$_.ageHours } } | Select-Object -First 2000)
    $azBaseHighSorted = @($azBaseHigh | Sort-Object @{e = { Get-AsoSevRank $_.severity } }, tenant, controlId | Select-Object -First 400)
    $azMdcRecHighSorted = @($azMdcRecHigh | Sort-Object @{e = { Get-AsoSevRank $_.severity } }, @{e = { -$_.unhealthy } }, tenant | Select-Object -First 400)
    $azMdcAlertHighSorted = @($azMdcAlertHigh | Sort-Object @{e = { Get-AsoSevRank $_.severity } }, @{e = { $_.time }; Descending = $true }, tenant | Select-Object -First 200)
    $azFindingsSorted = @($azFindingsAll | Sort-Object @{e = { Get-AsoSevRank $_.severity } }, tenant, controlId | Select-Object -First 3000)
    $mdcRecsSorted = @($mdcRecsAll | Sort-Object @{e = { Get-AsoSevRank $_.severity } }, @{e = { -$_.unhealthy } }, tenant | Select-Object -First 2000)
    $m365Sorted = @($m365All | Sort-Object @{e = { Get-AsoSevRank $_.severity } }, @{e = { -$_.count } }, tenant | Select-Object -First 5000)
    $assessed = @($rows | Where-Object { $null -ne $_.score })
    $withAlerts = @($matrix | Where-Object { $null -ne $_.alertsHigh })
    $withMdcAlerts = @($matrix | Where-Object { $null -ne $_.mdcAlerts })
    $sumOrNull = { param($list, $prop) $has = @($list | Where-Object { $null -ne $_.$prop }); if ($has.Count) { [int](($has | Measure-Object $prop -Sum).Sum) } else { $null } }
    $latestOf = { param($prop) $ts = @($matrix | ForEach-Object { if ($_.freshness -and $_.freshness.$prop) { [string]$_.freshness.$prop } } | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1); if ($ts.Count) { $ts[0] } else { '' } }
    $m365PostSum = Get-AsoMultiCustomerPostureSummary -CustomerRows $matrix.ToArray() -Domain 'm365'
    $azPostSum   = Get-AsoMultiCustomerPostureSummary -CustomerRows $matrix.ToArray() -Domain 'azure'
    @{ ok = $true; generated = (Get-Date).ToString('HH:mm:ss'); generatedUtc = (Get-Date).ToUniversalTime().ToString('o'); refreshHours = $ah; staleHours = $staleHrs
        totals = @{ avgSecureScore = $(if (@($matrix | Where-Object { $null -ne $_.secureScore }).Count) { [math]::Round((@($matrix | Where-Object { $null -ne $_.secureScore }) | Measure-Object secureScore -Average).Average, 1) } else { $null }); customers = $rows.Count; assessed = $assessed.Count; avgScore = $(if ($assessed.Count) { [int][math]::Round(($assessed | Measure-Object score -Average).Average) } else { $null }); critical = (& $sumOrNull $rows 'critical'); high = (& $sumOrNull $rows 'high')
            m365Posture = $m365PostSum; azurePosture = $azPostSum
            alertsHigh = $(if ($withAlerts.Count) { $alerts.Count } else { $null }); mdcAlertsActive = $(if ($withMdcAlerts.Count) { [int](($withMdcAlerts | Measure-Object mdcAlerts -Sum).Sum) } else { $null })
            freshness = [pscustomobject]@{ m365Utc = (& $latestOf 'm365Utc'); secureScoreUtc = (& $latestOf 'secureScoreUtc'); azureUtc = (& $latestOf 'azureUtc'); mdcUtc = (& $latestOf 'mdcUtc'); alertsUtc = (& $latestOf 'alertsUtc') }
            errorCount = @($matrix | Where-Object { @($_.sourceErrors).Count -gt 0 }).Count
            keyRisks = @{ vulnCritical = (& $sumOrNull $matrix 'vulnCritical'); vulnHigh = (& $sumOrNull $matrix 'vulnHigh'); vulnExploit = (& $sumOrNull $matrix 'vulnExploit'); gaEligible = (& $sumOrNull $matrix 'gaEligible'); globalAdmins = (& $sumOrNull $matrix 'globalAdmins'); permPriv = (& $sumOrNull $matrix 'permPriv'); adminNoPhish = (& $sumOrNull $matrix 'adminNoPhish'); adminNoMfa = (& $sumOrNull $matrix 'adminNoMfa'); criticalApps = (& $sumOrNull $matrix 'criticalApps'); dangerousApps = (& $sumOrNull $matrix 'dangerousApps'); expiredCreds = (& $sumOrNull $matrix 'expiredCreds'); caGaps = (& $sumOrNull $matrix 'caGaps'); tsDrift = (& $sumOrNull $matrix 'drift'); tsHigh = (& $sumOrNull $matrix 'tsHigh'); azureFindings = (& $sumOrNull $matrix 'azureNc'); azureHigh = (& $sumOrNull $matrix 'azureHigh') }; reauth = @($rows | Where-Object { $_.action }).Count; stale = @($matrix | Where-Object stale).Count }
        customers = @($matrix | Sort-Object @{e = { if ($null -eq $_.score) { -1 } else { $_.score } } }); attention = $attSorted; alerts = $alertSorted; azureAttention = @{ baselineHigh = $azBaseHighSorted; mdcHighRecs = $azMdcRecHighSorted; mdcHighAlerts = $azMdcAlertHighSorted }; azureFindings = $azFindingsSorted; mdcRecs = $mdcRecsSorted; allM365Findings = $m365Sorted; dashboardConfig = (Get-AsoDashboardConfig); azureMappings = (Get-AsoAzureMappingsConfig); categories = @((Get-AsoCategoryConfig).categories); tiles = @(Get-AsoDashboardTiles); columns = @((Get-AsoCategoryConfig).columns) }
}


function Get-AsoDrillDefs {
    @{
        globalAdmins  = @{ Title = 'Global administrators (active and eligible via PIM, direct and via groups)'; R = 'Roles'; T = 'globaladmins'; F = { $true }; C = 'Principal', 'Upn', 'Type', 'Access', 'Via', 'Duration' }
        gaEligible    = @{ Title = 'Global administrators that are eligible via PIM (direct and via PIM groups)'; R = 'Roles'; T = 'globaladmins'; F = { $_.Access -like 'Eligible*' -and $_.Type -in 'User', 'Guest' }; C = 'Principal', 'Upn', 'Type', 'Access', 'Via', 'Duration'; People = $true }
        gaActiveOnly  = @{ Title = 'Global administrators that are active (direct and via groups)'; R = 'Roles'; T = 'globaladmins'; F = { $_.Access -like 'Active*' -and $_.Type -in 'User', 'Guest' }; C = 'Principal', 'Upn', 'Type', 'Access', 'Via', 'Duration'; People = $true }
        gaAll         = @{ Title = 'Global administrators (active and eligible, direct and via groups) - one row per person'; R = 'Roles'; T = 'globaladmins'; F = { $_.Type -in 'User', 'Guest' }; C = 'Principal', 'Upn', 'Type', 'Access', 'Via', 'Duration'; People = $true }
        permPriv      = @{ Title = 'Permanent privileged roles (no PIM) - direct and through permanent group membership'; R = 'Roles'; T = 'entra'; F = { if ($_.PSObject.Properties['Permanent']) { $_.Permanent -eq 'Yes' } else { $_.Privileged -and $_.State -in 'Active (permanent)', 'Active' -and $_.Via -eq 'Direct' -and $_.Type -in 'User', 'Guest' } }; C = 'Role', 'Principal', 'Upn', 'State', 'Via' }
        adminNoPhish  = @{ Title = 'Admins (active or eligible, direct or via groups) without a phishing-resistant method'; R = 'AuthMethods'; T = 'users'; F = { $_.Admin -and $_.Strength -notin 'Phishing-resistant', 'Unknown' }; C = 'User', 'Upn', 'Roles', 'Strength', 'Methods' }
        adminNoMfa    = @{ Title = 'Admins (active or eligible, direct or via groups) without any MFA method'; R = 'AuthMethods'; T = 'users'; F = { $_.Admin -and $_.MfaRegistered -eq $false }; C = 'User', 'Upn', 'Roles', 'Strength', 'Methods' }
        criticalApps  = @{ Title = 'Apps with critical permissions'; R = 'EnterpriseApps'; T = 'apps'; F = { $_.Risk -eq 'Critical' }; C = 'Name', 'Risk', 'DangerousPerms', 'Owners', 'Publisher' }
        dangerousApps = @{ Title = 'Apps with dangerous application permissions'; R = 'EnterpriseApps'; T = 'apps'; F = { [int]$_.DangerousPerms -gt 0 }; C = 'Name', 'Risk', 'DangerousPerms', 'Owners', 'Publisher' }
        expiredCreds  = @{ Title = 'Apps with expired credentials'; R = 'EnterpriseApps'; T = 'apps'; F = { [int]$_.ExpiredCreds -gt 0 }; C = 'Name', 'ExpiredCreds', 'Owners', 'Publisher' }
        appsNoOwner   = @{ Title = 'Enterprise applications without an owner'; R = 'EnterpriseApps'; T = 'apps'; F = { [int]$_.OwnerCount -eq 0 }; C = 'Name', 'Risk', 'AppPerms', 'DelegatedPerms', 'Publisher' }
        tsDrift       = @{ Title = 'Tenant-wide settings that differ from the baseline'; R = 'TenantSettings'; T = 'settings'; F = { $_.Status -eq 'Drift' }; C = 'Area', 'Setting', 'Severity', 'Current', 'Expected' }
        tsHigh        = @{ Title = 'High-risk tenant-wide settings that differ from the baseline'; R = 'TenantSettings'; T = 'settings'; F = { $_.Status -eq 'Drift' -and $_.Severity -in 'High', 'Critical' }; C = 'Area', 'Setting', 'Severity', 'Current', 'Expected' }
        azureFindings = @{ Title = 'ALSO Azure baseline findings'; R = 'AzureBaseline'; T = 'findings'; F = { $_.Status -eq 'NonCompliant' }; C = 'ControlId', 'Area', 'ControlName', 'Severity', 'SubscriptionName', 'ResourceName', 'CurrentValue', 'ExpectedValue', 'RemediationHint' }
        azureChecks   = @{ Title = 'ALSO Azure baseline checks'; R = 'AzureBaseline'; T = 'allchecks'; F = { $true }; C = 'ControlId', 'Status', 'Severity', 'Area', 'ControlName', 'SubscriptionName', 'ResourceName', 'CurrentValue', 'ExpectedValue', 'RemediationHint'; NoCount = $true }
        mdcRecs       = @{ Title = 'Microsoft Defender for Cloud recommendations'; R = 'AzureBaseline'; T = 'mdcrecs'; F = { [int]$_.Unhealthy -gt 0 }; C = 'Subscription', 'Recommendation', 'MdcType', 'Severity', 'Status', 'Unhealthy', 'Healthy', 'RecommendationId' }
        mdcHighRecs   = @{ Title = 'High-severity Defender for Cloud recommendations'; R = 'AzureBaseline'; T = 'mdcrecs'; F = { $_.Severity -in 'High', 'Critical' -and [int]$_.Unhealthy -gt 0 }; C = 'Subscription', 'Recommendation', 'MdcType', 'Severity', 'Status', 'Unhealthy', 'Healthy', 'RecommendationId' }
        mdcAlerts     = @{ Title = 'Microsoft Defender for Cloud alerts (active)'; R = 'AzureBaseline'; T = 'mdcalerts'; F = { $_.Status -notin 'Dismissed', 'Resolved' }; C = 'Subscription', 'Alert', 'Severity', 'Status', 'Time', 'Entity' }
        azureDriftNew = @{ Title = 'Azure findings that are new since the last audit'; R = 'AzureBaseline'; T = 'drift'; F = { $_.DriftState -in 'NewNonCompliant', 'Regressed' }; C = 'DriftState', 'ControlId', 'Area', 'ResourceName' }
        azureHigh     = @{ Title = 'High-severity ALSO Azure baseline findings'; R = 'AzureBaseline'; T = 'findings'; F = { $_.Status -eq 'NonCompliant' -and $_.Severity -in 'High', 'Critical' }; C = 'ControlId', 'Area', 'ControlName', 'Severity', 'SubscriptionName', 'ResourceName', 'CurrentValue', 'ExpectedValue', 'RemediationHint' }
        vulnCritical  = @{ Title = 'Critical vulnerabilities on devices'; R = 'Vulnerabilities'; T = 'cves'; F = { $_.Severity -eq 'Critical' }; C = 'CveId', 'CvssScore', 'IsExploitAvailable', 'ExposedDevices', 'Software'; NoCount = $true }
        vulnHigh      = @{ Title = 'High vulnerabilities on devices'; R = 'Vulnerabilities'; T = 'cves'; F = { $_.Severity -eq 'High' }; C = 'CveId', 'CvssScore', 'IsExploitAvailable', 'ExposedDevices', 'Software'; NoCount = $true }
        vulnExploit   = @{ Title = 'Critical / high vulnerabilities with a known exploit'; R = 'Vulnerabilities'; T = 'cves'; F = { $_.IsExploitAvailable -eq 'Yes' }; C = 'CveId', 'Severity', 'CvssScore', 'ExposedDevices', 'Software'; NoCount = $true }
        devNonCompliant = @{ Title = 'Non-compliant devices'; R = 'Devices'; T = 'intune'; F = { $_.Flags -like '*Non-compliant*' }; C = 'Device', 'User', 'OS', 'OSVersion', 'Compliance' }
        devInactive   = @{ Title = 'Inactive managed devices'; R = 'Devices'; T = 'intune'; F = { $_.Flags -like '*Inactive*' }; C = 'Device', 'User', 'OS', 'LastSync', 'DaysInactive' }
        inactiveSites = @{ Title = 'Inactive SharePoint sites'; R = 'SitesGroups'; T = 'sites'; F = { $_.Status -like 'Inactive*' }; C = 'Site', 'Status', 'Owner', 'DaysInactive', 'StorageGB' }
        m365NoOwner   = @{ Title = 'Microsoft 365 groups / Teams without owner'; R = 'SitesGroups'; T = 'groups'; F = { [int]$_.OwnerCount -eq 0 }; C = 'Name', 'Type', 'Flags', 'Members' }
        azureOwners   = @{ Title = 'Azure standing Owner / User Access Administrator (users)'; R = 'Roles'; T = 'azure'; F = { $_.Role -in 'Owner', 'User Access Administrator' -and $_.State -like 'Active (permanent)*' -and $_.Type -in 'User', 'Guest' }; C = 'Subscription', 'Role', 'Principal', 'Upn', 'State', 'Via' }
        azureOwnerUaa = @{ Title = 'Azure Owner and User Access Administrator (people, active and eligible, direct and via groups)'; R = 'Roles'; T = 'azure'; F = { $_.Role -in 'Owner', 'User Access Administrator' -and $_.Type -in 'User', 'Guest' }; C = 'Subscription', 'Role', 'Principal', 'Type', 'Upn', 'State', 'Via', 'ScopeLevel'; People = $true }
        entraActivePriv = @{ Title = 'Active privileged Entra roles (people, direct and via groups)'; R = 'Roles'; T = 'entra'; F = { $_.Privileged -and $_.Type -in 'User', 'Guest' -and $_.State -like 'Active*' }; C = 'Role', 'Principal', 'Type', 'Upn', 'State', 'Via'; People = $true }
        entraEligiblePriv = @{ Title = 'Eligible privileged Entra roles - PIM (people, direct and via groups)'; R = 'Roles'; T = 'entra'; F = { $_.Privileged -and $_.Type -in 'User', 'Guest' -and $_.State -like 'Eligible*' }; C = 'Role', 'Principal', 'Type', 'Upn', 'State', 'Via'; People = $true }
        azureActivePriv = @{ Title = 'Active privileged Azure roles (people, direct and via groups)'; R = 'Roles'; T = 'azure'; F = { ($_.Privileged -or $_.Role -in 'Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator') -and $_.Type -in 'User', 'Guest' -and $_.State -like 'Active*' }; C = 'Subscription', 'Role', 'Principal', 'Type', 'Upn', 'State', 'Via', 'ScopeLevel'; People = $true }
        azureEligiblePriv = @{ Title = 'Eligible privileged Azure roles - PIM (people, direct and via groups)'; R = 'Roles'; T = 'azure'; F = { ($_.Privileged -or $_.Role -in 'Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator') -and $_.Type -in 'User', 'Guest' -and $_.State -like 'Eligible*' }; C = 'Subscription', 'Role', 'Principal', 'Type', 'Upn', 'State', 'Via', 'ScopeLevel'; People = $true }
        azureEligible = @{ Title = 'Azure eligible role assignments (PIM)'; R = 'Roles'; T = 'azure'; F = { $_.State -like 'Eligible*' }; C = 'Subscription', 'Role', 'Principal', 'Type', 'State', 'Via' }
        tsDriftIdentity = @{ Title = 'Identity settings that differ from the baseline'; R = 'TenantSettings'; T = 'settings'; F = { $_.Status -eq 'Drift' -and (Get-AsoCategory 'TenantSettings' ([string]$_.Area)).Sub -eq 'Identity' }; C = 'Area', 'Setting', 'Severity', 'Current', 'Expected' }
        tsDriftDevices = @{ Title = 'Device settings that differ from the baseline'; R = 'TenantSettings'; T = 'settings'; F = { $_.Status -eq 'Drift' -and (Get-AsoCategory 'TenantSettings' ([string]$_.Area)).Sub -eq 'Devices' }; C = 'Area', 'Setting', 'Severity', 'Current', 'Expected' }
        tsDriftApps   = @{ Title = 'App settings that differ from the baseline'; R = 'TenantSettings'; T = 'settings'; F = { $_.Status -eq 'Drift' -and (Get-AsoCategory 'TenantSettings' ([string]$_.Area)).Sub -eq 'Apps' }; C = 'Area', 'Setting', 'Severity', 'Current', 'Expected' }
        tsDriftData   = @{ Title = 'SharePoint / email settings that differ from the baseline'; R = 'TenantSettings'; T = 'settings'; F = { $_.Status -eq 'Drift' -and (Get-AsoCategory 'TenantSettings' ([string]$_.Area)).Sub -eq 'Data' }; C = 'Area', 'Setting', 'Severity', 'Current', 'Expected' }
        configDrift   = @{ Title = 'Configuration changes since the approved baseline (drift watch)'; R = 'DriftWatch'; T = 'drift'; F = { $true }; C = 'Change', 'Area', 'Name', 'Detail', 'FirstSeenUtc' }
        caGaps        = @{ Title = 'Conditional Access gaps'; R = 'ConditionalAccess'; T = 'gaps'; F = { $_.Status -eq 'Gap' -and $_.Severity -ne 'Info' }; C = 'Check', 'Severity', 'Status', 'Detail' }
        usersNoMfa    = @{ Title = 'Licensed users without MFA'; R = 'UsersInventory'; T = 'users'; F = { $_.Type -eq 'Member' -and $_.Enabled -and $_.Mfa -eq 'No' -and [int]$_.LicenceCount -gt 0 }; C = 'Name', 'Upn', 'Licences', 'DefaultMethod', 'LastSignIn' }
        riskyUsers    = @{ Title = 'Risky users (Entra ID Protection)'; R = 'UsersInventory'; T = 'riskyusers'; F = { $true }; C = 'User', 'Name', 'RiskLevel', 'RiskState', 'Updated' }
        disabledLicensed = @{ Title = 'Disabled users that still hold licences'; R = 'UsersInventory'; T = 'users'; F = { -not $_.Enabled -and [int]$_.LicenceCount -gt 0 }; C = 'Name', 'Upn', 'Licences', 'LastSignIn' }
        pimGaps       = @{ Title = 'Privileged roles with weak PIM activation settings'; R = 'Roles'; T = 'pimsettings'; F = { $_.Status -eq 'Gap' }; C = 'Role', 'MaxActivation', 'OnActivation', 'Approval', 'Gaps' }
        guestsInactive = @{ Title = 'Inactive guest users'; R = 'Guests'; T = 'guests'; F = { $_.Inactive }; C = 'Name', 'Mail', 'Domain', 'LastSignIn', 'Groups', 'Teams' }
        guestsPrivileged = @{ Title = 'Guests with admin roles or in role-assignable groups'; R = 'Guests'; T = 'guests'; F = { $_.Privileged }; C = 'Name', 'Mail', 'Roles', 'GroupNames' }
        unassignedPolicies = @{ Title = 'Intune policies that are not assigned'; R = 'IntuneConfig'; T = 'policies'; F = { $_.Assigned -eq 'No' }; C = 'Name', 'Type', 'Platform', 'LastModified' }
        appFailures   = @{ Title = 'Intune apps failing to install'; R = 'IntuneConfig'; T = 'apps'; F = { [int]$_.Failed -gt 0 }; C = 'App', 'Type', 'Version', 'Failed', 'Installed' }
        notOnboarded  = @{ Title = 'Devices not onboarded to Defender for Endpoint'; R = 'Defender'; T = 'onboarding'; F = { $_.Onboarding -and $_.Onboarding -ne 'Onboarded' }; C = 'Device', 'Platform', 'Onboarding', 'LastSeen' }
        mdeIndicators = @{ Title = 'Defender for Endpoint custom indicators'; R = 'Defender'; T = 'indicators'; F = { $true }; C = 'Type', 'Value', 'Action', 'Title', 'Expires' }
        externalForwarding = @{ Title = 'E-mail forwarded to external addresses (mailboxes and inbox rules)'; R = 'Exchange'; T = 'forwarding'; F = { $_.External -eq 'External' -and $_.Enabled -eq 'Yes' }; C = 'Mailbox', 'Source', 'Rule', 'ForwardsTo', 'KeepCopy' }
        mdoGaps       = @{ Title = 'E-mail protection settings below the ALSO recommendation'; R = 'Exchange'; T = 'mdo'; F = { $_.Status -eq 'Gap' }; C = 'Area', 'Setting', 'Current', 'Recommended' }
        sharedSignIn  = @{ Title = 'Shared mailboxes whose account can sign in'; R = 'Exchange'; T = 'mailboxes'; F = { $_.SignInEnabled -eq 'Yes' }; C = 'Mailbox', 'Address', 'Type' }
        dlpNotEnforced = @{ Title = 'DLP policies that are not enforced'; R = 'Purview'; T = 'dlp'; F = { $_.Mode -ne 'Enforced' }; C = 'Policy', 'Mode', 'Exchange', 'SharePoint', 'OneDrive', 'Teams' }
        teamsInactive = @{ Title = 'Inactive Microsoft Teams'; R = 'SitesGroups'; T = 'teams'; F = { $_.Flags -match 'Inactive' }; C = 'Team', 'Owners', 'ActiveUsers', 'LastActivity', 'DaysInactive' }
    }
}
function Select-AsoDrillRows($Def, $Result, [string]$Sub = '') {
    # the rows a box stands for in ONE customer's result - used both for the box number and for the report it opens, so they always agree
    if (-not $Result) { return @() }
    $t = @($Result.Tables | Where-Object { $_.Id -eq $Def.T })[0]
    if (-not $t -and $Def.T -eq 'allchecks') { $t = @($Result.Tables | Where-Object { $_.Id -eq 'findings' })[0] }
    if (-not $t) { return @() }
    $rows = @($t.Rows | Where-Object $Def.F)
    if ($Sub -and $Def.T -in 'findings', 'drift', 'allchecks') { $rows = @($rows | Where-Object { (Get-AsoCategory $Def.R -Area ([string]$_.Area) -Control ([string]$_.ControlId)).Sub -eq $Sub }) }
    if ($Def.People) {
        # one row per person: roles, states and the way they are assigned are listed together
        $rows = @($rows | Group-Object { if ($_.PrincipalId) { [string]$_.PrincipalId } elseif ($_.Upn) { ([string]$_.Upn).ToLowerInvariant() } else { [string]$_.Principal } } | ForEach-Object {
                $g = @($_.Group); $o = [ordered]@{}
                foreach ($k in @($g[0].PSObject.Properties.Name)) { $vals = @($g | ForEach-Object { $_.$k } | Where-Object { $null -ne $_ -and [string]$_ -ne '' } | ForEach-Object { [string]$_ } | Select-Object -Unique); $o[$k] = $(if ($vals.Count -le 1) { $g[0].$k } else { $vals -join '; ' }) }
                [pscustomobject]$o })
    }
    $rows
}
function Get-AsoDrillData([string]$Metric, [string]$Sub = '', [string[]]$TenantIds = @()) {
    $defs = Get-AsoDrillDefs
    $d = $defs[$Metric]; if (-not $d) { return $null }
    $rows = New-Object System.Collections.Generic.List[object]; $cols = $null
    foreach ($c in Get-AsoCustomers) {
        if ($TenantIds.Count -and $c.TenantId -notin $TenantIds) { continue }
        $r = Get-AsoResult $c.TenantId $d.R; if (-not $r) { continue }
        $t = @($r.Tables | Where-Object { $_.Id -eq $d.T })[0]
        if (-not $t -and $d.T -eq 'allchecks') { $t = @($r.Tables | Where-Object { $_.Id -eq 'findings' })[0] }
        if (-not $t) { continue }
        if (-not $cols) { $cols = @($d.C | ForEach-Object { $k = $_; $lab = @($t.Columns | Where-Object { $_.key -eq $k })[0]; @{ k = $k; l = $(if ($lab) { [string]$lab.label } else { $k }); t = $(if ($lab) { [string]$lab.type } else { 'text' }) } }) }
        foreach ($row in @(Select-AsoDrillRows $d $r $Sub)) {
            $o = [ordered]@{ tenant = $c.DisplayName; tenantId = $c.TenantId }; foreach ($k in $d.C) { $v = $row.$k; $o[$k] = $(if ($v -is [array]) { $v -join ', ' } else { $v }) }; $rows.Add([pscustomobject]$o) }
    }
    @{ title = $d.Title; columns = @($cols); rows = $rows.ToArray() }
}
function Api-Drill($Query) {
    $x = Get-AsoDrillData ([string]$Query['metric']) ([string]$Query['sub']); if (-not $x) { return New-AsoErr 'Unknown metric.' }
    @{ ok = $true; title = $x.title; columns = @($x.columns); rows = $x.rows }
}

function Get-AsoFilteredAzureFindings {
    <# Shared filter engine for Azure baseline findings and Microsoft Defender for Cloud recommendations (used by API export and unit tests).
       Treats empty arrays and arrays containing '*' as unfiltered ('all selected = no filter').
       Enforces tab separation: ALSecuro Categories never filter MDC rows; MDC Type / Status never filter baseline rows. #>
    param(
        [object[]]$Rows = @(),
        [ValidateSet('', 'baseline', 'mdcrec')][string]$Source = '',
        [string[]]$TenantIds = @(),
        [string[]]$Categories = @(),
        [string[]]$Severities = @(),
        [string[]]$Subscriptions = @(),
        [string[]]$ResourceTypes = @(),
        [string[]]$MdcClasses = @(),
        [string[]]$Statuses = @(),
        [string]$RecId = '',
        [string]$Query = ''
    )
    $cleanSet = { param($arr) $xs = @($arr | Where-Object { $_ }); if ($xs -contains '*') { @() } else { $xs } }
    $tSet = & $cleanSet $TenantIds
    $cSet = if ($Source -eq 'mdcrec') { @() } else { & $cleanSet $Categories }
    $sSet = @((& $cleanSet $Severities) | ForEach-Object { $_.ToLowerInvariant() })
    $subSet = & $cleanSet $Subscriptions
    $rtSet = & $cleanSet $ResourceTypes
    $mcSet = if ($Source -eq 'baseline') { @() } else { @((& $cleanSet $MdcClasses) | Where-Object { $_ -ne 'All' } | ForEach-Object { $_.ToLowerInvariant() }) }
    $stSet = if ($Source -eq 'baseline') { @() } else { @((& $cleanSet $Statuses) | ForEach-Object { $_.ToLowerInvariant() }) }
    $recQ = ([string]$RecId).Trim().ToLowerInvariant()
    $txtQ = ([string]$Query).Trim().ToLowerInvariant()
    @(foreach ($r in @($Rows | Where-Object { $_ })) {
        $isMdcRow = ($Source -eq 'mdcrec') -or ($r.PSObject.Properties['source'] -and [string]$r.source -in 'mdcrec', 'mdcsub')
        if ($tSet.Count -and ([string]$r.tenantId -notin $tSet)) { continue }
        if (-not $isMdcRow -and $cSet.Count -and ([string]$r.category -notin $cSet)) { continue }
        if ($sSet.Count -and (([string]$r.severity).ToLowerInvariant() -notin $sSet)) { continue }
        if ($subSet.Count -and ([string]$r.subscription -notin $subSet)) { continue }
        if ($rtSet.Count -and ([string]$r.resourceType -notin $rtSet)) { continue }
        if ($isMdcRow -and $mcSet.Count -and (([string]$r.mdcClass).ToLowerInvariant() -notin $mcSet)) { continue }
        if ($isMdcRow -and $stSet.Count) {
            $stVal = ([string]$r.status).ToLowerInvariant()
            $rawSt = if ($r.PSObject.Properties['rawStatus']) { ([string]$r.rawStatus).ToLowerInvariant() } else { $stVal }
            if ($stVal -notin $stSet -and $rawSt -notin $stSet) { continue }
        }
        if ($recQ) {
            $idVal = if ($r.PSObject.Properties['recommendationId'] -and $r.recommendationId) { [string]$r.recommendationId } elseif ($r.PSObject.Properties['controlId']) { [string]$r.controlId } else { '' }
            $cveTxt = if ($r.PSObject.Properties['cveIds']) { (@($r.cveIds) -join ' ') } else { '' }
            $idHay = ("$idVal $($r.title) $cveTxt").ToLowerInvariant()
            if ($idHay.IndexOf($recQ) -lt 0) { continue }
        }
        if ($txtQ) {
            $idVal2 = if ($r.PSObject.Properties['recommendationId'] -and $r.recommendationId) { [string]$r.recommendationId } elseif ($r.PSObject.Properties['controlId']) { [string]$r.controlId } else { '' }
            $cveTxt2 = if ($r.PSObject.Properties['cveIds']) { (@($r.cveIds) -join ' ') } else { '' }
            $prodTxt = if ($r.PSObject.Properties['product']) { [string]$r.product } else { '' }
            $secTxt = if ($r.PSObject.Properties['secretType']) { "$($r.secretType) $($r.secretLocation)" } else { '' }
            $catTxt = if (-not $isMdcRow -and $r.PSObject.Properties['category']) { [string]$r.category } else { '' }
            $typeTxt = if ($isMdcRow -and $r.PSObject.Properties['mdcType']) { [string]$r.mdcType } else { '' }
            $remTxt = if ($r.PSObject.Properties['remediation']) { [string]$r.remediation } elseif ($r.PSObject.Properties['hint']) { [string]$r.hint } else { '' }
            $hay = ("$($r.tenant) $($r.severity) $($r.title) $idVal2 $catTxt $typeTxt $($r.mdcClass) $($r.status) $($r.subscription) $($r.resource) $($r.resourceType) $($r.resourceId) $($r.current) $($r.expected) $remTxt $cveTxt2 $prodTxt $secTxt").ToLowerInvariant()
            if ($hay.IndexOf($txtQ) -lt 0) { continue }
        }
        $r
    })
}

function Get-AsoSafeMicrosoftDocs([object[]]$Docs) {
    # Only allow verified Microsoft HTTPS documentation URLs
    @(foreach ($d in @($Docs | Where-Object { $_ })) {
        $u = [string]$d.url
        if ($u -match '^https://(learn|docs)\.microsoft\.com/') {
            [pscustomobject]@{ label = [string]$d.label; url = $u }
        }
    })
}

function Api-FindingDetail($Query) {
    <# Generic 7-section detail payload for Azure (baseline / native / MDC recommendation / MDC alert) and Microsoft 365 findings. #>
    $src = [string]$Query['source']
    $tid = [string]$Query['tenantId']
    $cid = [string]$Query['recommendationId']
    if (-not $cid) { $cid = [string]$Query['controlId'] }
    $resId = [string]$Query['resultId']
    $titleQ = [string]$Query['title']
    $armIdQ = [string]$Query['resourceId']
    $resNameQ = [string]$Query['resource']
    $subQ = [string]$Query['subscription']
    $c = if ($tid) { Get-AsoCustomer $tid } else { $null }
    if (-not $c) { return New-AsoErr 'Unknown customer.' }

    $docsCfg = Get-AsoFindingDocsConfig
    $manFixes = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/manual-fixes.json')
    $azRemCfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/azure-remediation-controls.json')
    $azAutoMap = if ($azRemCfg -and $azRemCfg.controls) { $azRemCfg.controls } else { $null }

    if ($src -in 'baseline', 'azbaseline', 'azure') {
        $az = Get-AsoResult $c.TenantId 'AzureBaseline'
        if (-not $az) { return New-AsoErr 'No Azure baseline data for this customer.' }
        $t = @($az.Tables | Where-Object { $_.Id -eq 'allchecks' })[0]
        if (-not $t) { $t = @($az.Tables | Where-Object { $_.Id -eq 'findings' })[0] }
        $rows = @($(if ($t) { $t.Rows }))
        $row = @($rows | Where-Object {
            (-not $cid -or [string]$_.ControlId -eq $cid) -and
            (-not $armIdQ -or ($_.PSObject.Properties['ResourceId'] -and [string]$_.ResourceId -eq $armIdQ)) -and
            (-not $resNameQ -or [string]$_.ResourceName -eq $resNameQ) -and
            (-not $subQ -or [string]$_.SubscriptionName -eq $subQ)
        } | Select-Object -First 1)[0]
        if (-not $row -and $cid) { $row = @($rows | Where-Object { [string]$_.ControlId -eq $cid } | Select-Object -First 1)[0] }
        if (-not $row) { return New-AsoErr 'Finding not found.' }
        $ctrl = [string]$row.ControlId
        $docEntry = if ($docsCfg -and $docsCfg.controls -and $docsCfg.controls.PSObject.Properties[$ctrl]) { $docsCfg.controls.$ctrl } else { $null }
        $autoInfo = if ($azAutoMap -and $azAutoMap.PSObject.Properties[$ctrl]) { $azAutoMap.$ctrl } else { $null }
        $rId = if ($row.PSObject.Properties['ResourceId']) { [string]$row.ResourceId } else { '' }
        $rg = if ($row.PSObject.Properties['ResourceGroup']) { [string]$row.ResourceGroup } else { '' }
        $rt = if ($row.PSObject.Properties['ResourceType']) { [string]$row.ResourceType } else { '' }
        $rtLbl = Get-AsoResourceTypeLabel -ResourceType $rt -ResourceId $rId
        $waiv = if ($row.PSObject.Properties['WaiverStatus']) { [string]$row.WaiverStatus } else { '' }
        $drift = if ($row.PSObject.Properties['DriftState']) { [string]$row.DriftState } else { '' }
        $st = if ($waiv -and $waiv -notin 'None', '') { "Waived ($waiv)" } elseif ($drift -in 'NewNonCompliant', 'Regressed') { 'New' } elseif ([string]$row.Status -eq 'NotApplicable') { 'Not applicable' } else { [string]$row.Status }
        $isAuto = [bool]($autoInfo -or ($row.PSObject.Properties['AutoRemediable'] -and ($row.AutoRemediable -eq $true -or [string]$row.AutoRemediable -eq 'True')))
        $steps = New-Object System.Collections.Generic.List[string]
        if ($row.PSObject.Properties['RemediationHint'] -and $row.RemediationHint) { $steps.Add([string]$row.RemediationHint) }
        if ($autoInfo -and $autoInfo.change) { $steps.Add("ALSecuro automatic change (approval-based, preview first): $($autoInfo.change)") }
        return @{
            ok = $true
            finding = [pscustomobject]@{
                source = 'baseline'; title = [string]$row.ControlName; severity = [string]$row.Severity; controlId = $ctrl
                customer = $c.DisplayName; tenantId = $c.TenantId; subscription = [string]$row.SubscriptionName; status = $st
                description = $(if ($row.Area) { "ALSO Azure baseline control $ctrl ($($row.Area))." } else { '' })
                resource = [pscustomobject]@{
                    name = [string]$row.ResourceName; resourceId = $rId; resourceType = $rtLbl; rawResourceType = $rt; resourceGroup = $rg; affected = @()
                }
                config = [pscustomobject]@{ current = [string]$row.CurrentValue; expected = [string]$row.ExpectedValue }
                why = $(if ($docEntry -and $docEntry.why) { [string]$docEntry.why } else { '' })
                remediation = [pscustomobject]@{
                    instructions = $(if ($row.PSObject.Properties['RemediationHint']) { [string]$row.RemediationHint } else { '' })
                    steps = $steps.ToArray()
                    autoRemediable = $isAuto
                    impactLevel = $(if ($row.PSObject.Properties['ImpactLevel']) { [string]$row.ImpactLevel } else { '' })
                    alsecuroFixHash = $(if ($isAuto) { "#packages?fix=azure&t=$($c.TenantId)" } else { '' })
                    alsecuroFixLabel = $(if ($isAuto) { 'Open Azure remediation (approval-based preview)' } else { '' })
                    portalLinks = @([pscustomobject]@{ label = 'Azure portal'; url = "https://portal.azure.com/$($c.TenantId)" })
                }
                docs = @(if ($docEntry -and $docEntry.docs) { Get-AsoSafeMicrosoftDocs $docEntry.docs })
            }
        }
    }

    if ($src -eq 'mdcrec') {
        $az = Get-AsoResult $c.TenantId 'AzureBaseline'
        if (-not $az) { return New-AsoErr 'No Azure Defender for Cloud data for this customer.' }
        $t = @($az.Tables | Where-Object { $_.Id -eq 'mdcrecs' })[0]
        $rows = @($(if ($t) { $t.Rows }))
        $row = @($rows | Where-Object {
            ($cid -and $_.PSObject.Properties['RecommendationId'] -and [string]$_.RecommendationId -eq $cid -and (-not $subQ -or [string]$_.Subscription -eq $subQ)) -or
            ($titleQ -and [string]$_.Recommendation -eq $titleQ -and (-not $subQ -or [string]$_.Subscription -eq $subQ))
        } | Select-Object -First 1)[0]
        if (-not $row) { return New-AsoErr 'Defender for Cloud recommendation not found.' }
        $aff = [string[]]@(if ($row.PSObject.Properties['AffectedResources']) { @($row.AffectedResources | Where-Object { $_ } | ForEach-Object { [string]$_ }) })
        $firstRid = if ($aff.Count) { $aff[0] } else { '' }
        $rg = if ($firstRid -match '/resourceGroups/([^/]+)/') { $Matches[1] } else { '' }
        $rtLbl = Get-AsoResourceTypeLabel -ResourceId $firstRid
        $mCls = if ($row.PSObject.Properties['MdcClass'] -and $row.MdcClass) { [string]$row.MdcClass } else { 'Misconfigurations' }
        $mType = if ($row.PSObject.Properties['MdcType'] -and $row.MdcType) { [string]$row.MdcType } else { Get-AsoMdcTypeLabel $mCls }
        $docKey = if ($mCls -eq 'Vulnerabilities') { 'MdcVuln' } elseif ($mCls -eq 'Secrets') { 'MdcSecret' } else { 'MdcRec' }
        $docEntry = if ($docsCfg -and $docsCfg.results -and $docsCfg.results.PSObject.Properties[$docKey]) { $docsCfg.results.$docKey } else { $null }
        $stRaw = if ($row.PSObject.Properties['Status'] -and $row.Status) { [string]$row.Status } else { 'Unhealthy' }
        $stDisp = if ($stRaw -eq 'NotApplicable') { 'Not applicable' } else { $stRaw }
        $recIdVal = if ($row.PSObject.Properties['RecommendationId']) { [string]$row.RecommendationId } else { '' }
        $descTxt = if ($row.PSObject.Properties['Description'] -and $row.Description) { [string]$row.Description } else { '' }
        $remTxt = if ($row.PSObject.Properties['Remediation'] -and $row.Remediation) { [string]$row.Remediation } else { '' }
        $naVal = if ($row.PSObject.Properties['NotApplicable']) { [int]$row.NotApplicable } else { 0 }
        return @{
            ok = $true
            finding = [pscustomobject]@{
                source = 'mdcrec'; mdcClass = $mCls; mdcType = $mType; title = [string]$row.Recommendation; severity = [string]$row.Severity
                recommendationId = $recIdVal; controlId = $recIdVal
                customer = $c.DisplayName; tenantId = $c.TenantId; subscription = [string]$row.Subscription; status = $stDisp
                description = $descTxt
                resource = [pscustomobject]@{
                    name = $(if ($firstRid -match '/([^/]+)$') { $Matches[1] } else { "$([int]$row.Unhealthy) unhealthy resource(s)" })
                    resourceId = $firstRid; resourceType = $rtLbl; resourceGroup = $rg; affected = $aff
                }
                mdcCompliance = [pscustomobject]@{ unhealthy = [int]$row.Unhealthy; healthy = [int]$row.Healthy; notApplicable = $naVal }
                config = $null
                why = $(if ($docEntry -and $docEntry.why) { [string]$docEntry.why } else { '' })
                remediation = [pscustomobject]@{
                    instructions = $remTxt
                    steps = $(if ($remTxt) { @($remTxt) } else { @() })
                    autoRemediable = $false; impactLevel = ''; alsecuroFixHash = ''; alsecuroFixLabel = ''
                    portalLinks = @([pscustomobject]@{ label = 'Defender for Cloud (Azure portal)'; url = "https://portal.azure.com/$($c.TenantId)/#view/Microsoft_Azure_Security/SecurityMenuBlade/~/5" })
                }
                docs = @(if ($docEntry -and $docEntry.docs) { Get-AsoSafeMicrosoftDocs $docEntry.docs })
            }
        }
    }

    if ($src -eq 'mdcsub') {
        $az = Get-AsoResult $c.TenantId 'AzureBaseline'
        if (-not $az) { return New-AsoErr 'No Azure Defender for Cloud data for this customer.' }
        $t = @($az.Tables | Where-Object { $_.Id -eq 'mdcsubassessments' })[0]
        $rows = @($(if ($t) { $t.Rows }))
        $row = @($rows | Where-Object {
            ($cid -and $_.PSObject.Properties['SubAssessmentId'] -and [string]$_.SubAssessmentId -eq $cid -and (-not $armIdQ -or [string]$_.ResourceId -eq $armIdQ)) -or
            ($titleQ -and [string]$_.Title -eq $titleQ -and (-not $resNameQ -or [string]$_.ResourceName -eq $resNameQ))
        } | Select-Object -First 1)[0]
        if (-not $row) { return New-AsoErr 'Defender for Cloud sub-assessment not found.' }
        $sCls = if ($row.PSObject.Properties['MdcClass'] -and $row.MdcClass) { [string]$row.MdcClass } else { 'Vulnerabilities' }
        $sType = if ($row.PSObject.Properties['MdcType'] -and $row.MdcType) { [string]$row.MdcType } else { Get-AsoMdcTypeLabel $sCls }
        $docKey = if ($sCls -eq 'Secrets') { 'MdcSecret' } elseif ($sCls -eq 'Vulnerabilities') { 'MdcVuln' } else { 'MdcRec' }
        $docEntry = if ($docsCfg -and $docsCfg.results -and $docsCfg.results.PSObject.Properties[$docKey]) { $docsCfg.results.$docKey } else { $null }
        $sRid = if ($row.PSObject.Properties['ResourceId']) { [string]$row.ResourceId } else { '' }
        $sRt = Get-AsoResourceTypeLabel -ResourceId $sRid
        $stRaw = if ($row.PSObject.Properties['Status'] -and $row.Status) { [string]$row.Status } else { 'Unhealthy' }
        $stDisp = if ($stRaw -eq 'NotApplicable') { 'Not applicable' } else { $stRaw }
        $sCves = [string[]]@(if ($row.PSObject.Properties['CveIds']) { @($row.CveIds | Where-Object { $_ } | ForEach-Object { [string]$_ }) })
        $sAff = [string[]]@(if ($sRid) { $sRid })
        $sProd = if ($row.PSObject.Properties['Product']) { [string]$row.Product } else { '' }
        $sInst = if ($row.PSObject.Properties['InstalledVersion']) { [string]$row.InstalledVersion } else { '' }
        $sFix = if ($row.PSObject.Properties['FixedVersion']) { [string]$row.FixedVersion } else { '' }
        $sCvss = if ($row.PSObject.Properties['CvssScore'] -and $null -ne $row.CvssScore) { [double]$row.CvssScore } else { $null }
        $sSecType = if ($row.PSObject.Properties['SecretType']) { [string]$row.SecretType } else { '' }
        $sSecLoc = if ($row.PSObject.Properties['SecretLocation']) { [string]$row.SecretLocation } else { '' }
        $remTxt = if ($row.PSObject.Properties['Remediation'] -and $row.Remediation) { [string]$row.Remediation } else { '' }
        $whyTxt = if ($row.PSObject.Properties['Impact'] -and $row.Impact) { [string]$row.Impact } elseif ($docEntry -and $docEntry.why) { [string]$docEntry.why } else { '' }
        return @{
            ok = $true
            finding = [pscustomobject]@{
                source = 'mdcsub'; mdcClass = $sCls; mdcType = $sType; title = [string]$row.Title; severity = [string]$row.Severity
                recommendationId = [string]$row.SubAssessmentId; controlId = [string]$row.SubAssessmentId
                parentRecommendationId = $(if ($row.PSObject.Properties['ParentRecommendationId']) { [string]$row.ParentRecommendationId } else { '' })
                customer = $c.DisplayName; tenantId = $c.TenantId; subscription = [string]$row.Subscription; status = $stDisp
                description = $(if ($row.PSObject.Properties['Description'] -and $row.Description) { [string]$row.Description } else { '' })
                resource = [pscustomobject]@{
                    name = $(if ($row.PSObject.Properties['ResourceName']) { [string]$row.ResourceName } else { '' })
                    resourceId = $sRid; resourceType = $sRt
                    resourceGroup = $(if ($row.PSObject.Properties['ResourceGroup']) { [string]$row.ResourceGroup } else { '' })
                    affected = $sAff
                }
                vulnMeta = $(if ($sCls -eq 'Vulnerabilities') { [pscustomobject]@{ cveIds = $sCves; product = $sProd; installedVersion = $sInst; fixedVersion = $sFix; cvss = $sCvss } } else { $null })
                secretMeta = $(if ($sCls -eq 'Secrets') { [pscustomobject]@{ secretType = $sSecType; location = $sSecLoc; valueNeverStored = $true } } else { $null })
                config = $null
                why = $whyTxt
                remediation = [pscustomobject]@{
                    instructions = $remTxt; steps = $(if ($remTxt) { @($remTxt) } else { @() }); autoRemediable = $false; impactLevel = ''; alsecuroFixHash = ''; alsecuroFixLabel = ''
                    portalLinks = @([pscustomobject]@{ label = 'Defender for Cloud (Azure portal)'; url = "https://portal.azure.com/$($c.TenantId)/#view/Microsoft_Azure_Security/SecurityMenuBlade/~/5" })
                }
                docs = @(if ($docEntry -and $docEntry.docs) { Get-AsoSafeMicrosoftDocs $docEntry.docs })
            }
        }
    }

    if ($src -eq 'mdcalert') {
        $az = Get-AsoResult $c.TenantId 'AzureBaseline'
        $t = if ($az) { @($az.Tables | Where-Object { $_.Id -eq 'mdcalerts' })[0] } else { $null }
        $row = @($(if ($t) { $t.Rows }) | Where-Object { ($cid -and $_.PSObject.Properties['AlertId'] -and [string]$_.AlertId -eq $cid) -or ($titleQ -and [string]$_.Alert -eq $titleQ) } | Select-Object -First 1)[0]
        if (-not $row) { return New-AsoErr 'Defender for Cloud alert not found.' }
        $docEntry = if ($docsCfg -and $docsCfg.results -and $docsCfg.results.PSObject.Properties['MdcAlert']) { $docsCfg.results.MdcAlert } else { $null }
        return @{
            ok = $true
            finding = [pscustomobject]@{
                source = 'mdcalert'; title = [string]$row.Alert; severity = [string]$row.Severity
                controlId = $(if ($row.PSObject.Properties['AlertId']) { [string]$row.AlertId } else { '' })
                customer = $c.DisplayName; tenantId = $c.TenantId; subscription = [string]$row.Subscription; status = [string]$row.Status
                description = $(if ($row.PSObject.Properties['Description'] -and $row.Description) { [string]$row.Description } else { '' })
                resource = [pscustomobject]@{ name = [string]$row.Entity; resourceId = ''; resourceType = $(if ($row.PSObject.Properties['Product']) { [string]$row.Product } else { 'Microsoft Defender for Cloud' }); resourceGroup = ''; affected = @() }
                config = [pscustomobject]@{ current = ''; expected = '' }
                why = $(if ($docEntry -and $docEntry.why) { [string]$docEntry.why } else { '' })
                remediation = [pscustomobject]@{
                    instructions = 'Investigate and triage this security alert in Microsoft Defender for Cloud.'
                    steps = @(); autoRemediable = $false; impactLevel = ''; alsecuroFixHash = ''; alsecuroFixLabel = ''
                    portalLinks = @([pscustomobject]@{ label = 'Defender for Cloud Alerts'; url = "https://portal.azure.com/$($c.TenantId)/#view/Microsoft_Azure_Security/SecurityMenuBlade/~/7" })
                }
                docs = @(if ($docEntry -and $docEntry.docs) { Get-AsoSafeMicrosoftDocs $docEntry.docs })
            }
        }
    }

    # Microsoft 365 finding detail
    if (-not $resId) { return New-AsoErr 'Missing resultId for Microsoft 365 finding.' }
    $r = Get-AsoResult $c.TenantId $resId
    if (-not $r) { return New-AsoErr 'Assessment result not found.' }
    $f = @($r.Findings | Where-Object { ($cid -and $_.PSObject.Properties['Key'] -and [string]$_.Key -eq $cid) -or ($titleQ -and [string]$_.Title -eq $titleQ) } | Select-Object -First 1)[0]
    if (-not $f -and @($r.Findings).Count) { $f = $r.Findings[0] }
    if (-not $f) { return New-AsoErr 'Finding not found.' }
    $fKey = if ($f.PSObject.Properties['Key']) { [string]$f.Key } else { '' }
    $docEntry = if ($docsCfg -and $docsCfg.results -and $docsCfg.results.PSObject.Properties[$resId]) { $docsCfg.results.$resId } else { $null }
    $man = if ($fKey -and $manFixes -and $manFixes.keys -and $manFixes.keys.PSObject.Properties[$fKey]) { $manFixes.keys.$fKey } else { $null }
    $curVal = ''; $expVal = ''; $whyVal = if ($docEntry -and $docEntry.why) { [string]$docEntry.why } else { '' }
    if ($resId -eq 'TenantSettings' -and $fKey) {
        $tst = @($r.Tables | Where-Object { $_.Id -eq 'settings' })[0]
        $sr = @($(if ($tst) { $tst.Rows }) | Where-Object { $_.Key -eq $fKey } | Select-Object -First 1)[0]
        if ($sr) { $curVal = [string]$sr.Current; $expVal = [string]$sr.Expected; if ($sr.Why) { $whyVal = [string]$sr.Why } }
    }
    $steps = New-Object System.Collections.Generic.List[string]
    if ($f.Recommendation) { $steps.Add([string]$f.Recommendation) }
    if ($man -and $man.steps) { foreach ($st2 in @($man.steps)) { if ($st2 -and -not $steps.Contains([string]$st2)) { $steps.Add([string]$st2) } } }
    $fixHash = ''; $fixLabel = ''
    if ($man -and $man.auto) {
        switch ([string]$man.auto) {
            'settings'   { $fixHash = "#packages?fix=settings&t=$($c.TenantId)"; $fixLabel = 'Fix in Tenant-wide settings (approval-based preview)' }
            'breakglass' { $fixHash = "#packages?fix=breakglass&t=$($c.TenantId)"; $fixLabel = 'Create break-glass accounts (approval-based preview)' }
            'guided'     { $fixHash = "#packages?fix=guided&t=$($c.TenantId)"; $fixLabel = 'Open Guided deployment / remediation' }
        }
    } elseif ($resId -in 'ConditionalAccess', 'TenantSettings') {
        $fixHash = if ($resId -eq 'TenantSettings') { "#packages?fix=settings&t=$($c.TenantId)" } else { "#packages?fix=guided&t=$($c.TenantId)" }
        $fixLabel = if ($resId -eq 'TenantSettings') { 'Open Tenant-wide settings remediation (preview first)' } else { 'Open Guided deployment / remediation' }
    }
    $docsList = New-Object System.Collections.Generic.List[object]
    if ($docEntry -and $docEntry.docs) { foreach ($d in @(Get-AsoSafeMicrosoftDocs $docEntry.docs)) { $docsList.Add($d) } }
    if ($man -and $man.links) {
        foreach ($lk in @($man.links)) {
            $u = [string]$lk[1]
            if ($u -match '^https://(learn|docs)\.microsoft\.com/') { $docsList.Add([pscustomobject]@{ label = [string]$lk[0]; url = $u }) }
        }
    }
    $affItems = @()
    if ($f.Detail -and [int]$f.Count -gt 0 -and ($f.Detail -match ';|,')) {
        $affItems = @(([string]$f.Detail) -split '\s*;\s*' | Where-Object { $_ } | Select-Object -First 40)
    }
    @{
        ok = $true
        finding = [pscustomobject]@{
            source = 'm365'; title = [string]$f.Title; severity = [string]$f.Severity
            controlId = $(if ($fKey) { $fKey } else { $resId })
            customer = $c.DisplayName; tenantId = $c.TenantId; subscription = [string]$c.DefaultDomain; status = 'Active'
            description = [string]$f.Detail
            resource = [pscustomobject]@{
                name = $(if ([int]$f.Count -gt 0) { "$([int]$f.Count) affected item(s) in $($r.Title)" } else { [string]$r.Title })
                resourceId = ''; resourceType = [string]$r.Title; resourceGroup = ''; affected = $affItems
            }
            config = [pscustomobject]@{ current = $curVal; expected = $expVal }
            why = $whyVal
            remediation = [pscustomobject]@{
                instructions = [string]$f.Recommendation
                steps = $steps.ToArray()
                autoRemediable = [bool]$fixHash
                impactLevel = ''
                alsecuroFixHash = $fixHash
                alsecuroFixLabel = $fixLabel
                portalLinks = @(Get-AsoReportPortalLinks -TenantId $c.TenantId -ResultId $resId | ForEach-Object { [pscustomobject]@{ label = [string]$_.Label; url = [string]$_.Url } })
            }
            docs = $docsList.ToArray()
        }
    }
}

function Get-AsoFindingsExportColumns {
    <# Reads per-tab export columns from config/azure-mappings.json so MDC exports never contain ALSecuro-only columns. #>
    param([ValidateSet('baseline', 'mdcrec')][string]$Source = 'baseline')
    $tabKey = if ($Source -eq 'mdcrec') { 'mdcrecs' } else { 'baseline' }
    $tabCfg = Get-AsoAzureTabConfig -Tab $tabKey
    if ($tabCfg -and $tabCfg.exportColumns) {
        return @($tabCfg.exportColumns | ForEach-Object { @{ key = [string]$_.key; label = [string]$_.label } })
    }
    if ($Source -eq 'mdcrec') {
        return @(
            @{ key = 'tenant'; label = 'Customer' }, @{ key = 'severity'; label = 'Risk level' }, @{ key = 'title'; label = 'Title' },
            @{ key = 'mdcType'; label = 'Type' }, @{ key = 'resource'; label = 'Resource' }, @{ key = 'resourceType'; label = 'Resource type' },
            @{ key = 'resourceGroup'; label = 'Resource group' }, @{ key = 'resourceId'; label = 'Resource ID' }, @{ key = 'subscription'; label = 'Subscription' },
            @{ key = 'status'; label = 'Status' }, @{ key = 'recommendationId'; label = 'Recommendation ID' }, @{ key = 'product'; label = 'Product' }, @{ key = 'fixedVersion'; label = 'Fixed version' }
        )
    }
    @(
        @{ key = 'tenant'; label = 'Customer' }, @{ key = 'severity'; label = 'Severity' }, @{ key = 'title'; label = 'Finding' },
        @{ key = 'category'; label = 'Category' }, @{ key = 'subscription'; label = 'Subscription' }, @{ key = 'resource'; label = 'Resource' },
        @{ key = 'resourceType'; label = 'Resource type' }, @{ key = 'resourceGroup'; label = 'Resource group' }, @{ key = 'resourceId'; label = 'Resource ID' },
        @{ key = 'controlId'; label = 'Control ID' }, @{ key = 'current'; label = 'Current state' }, @{ key = 'expected'; label = 'Recommendation' },
        @{ key = 'status'; label = 'Status' }, @{ key = 'hint'; label = 'Remediation hint' }
    )
}

function Api-FindingsExport($Body, $Ctx) {
    $fmt = ([string]$Body.format).ToLowerInvariant(); if ($fmt -notin 'csv', 'xlsx') { $fmt = 'csv' }
    $src = ([string]$Body.source).ToLowerInvariant(); if ($src -ne 'mdcrec') { $src = 'baseline' }
    $d = Api-Dashboard
    $raw = if ($src -eq 'mdcrec') { @($d.mdcRecs) } else { @($d.azureFindings) }
    $f = if ($Body.filters) { $Body.filters } else { @{} }
    $filtered = @(Get-AsoFilteredAzureFindings -Rows $raw -Source $src `
        -TenantIds @($f['tenants']) -Categories @($f['categories']) -Severities @($f['severities']) `
        -Subscriptions @($f['subscriptions']) -ResourceTypes @($f['resourceTypes']) `
        -MdcClasses @($f['mdcClasses']) -Statuses @($f['statuses']) `
        -RecId ([string]$f['recId']) -Query ([string]$f['q']))
    $cols = @(Get-AsoFindingsExportColumns -Source $src)
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmm')
    $base = if ($src -eq 'mdcrec') { "ALSecuro-MDC-Recommendations-$stamp" } else { "ALSecuro-Azure-Baseline-Findings-$stamp" }
    if ($fmt -eq 'xlsx') {
        $bytes = ConvertTo-AsoFindingsXlsxBytes -Columns $cols -Rows $filtered -SheetName $(if ($src -eq 'mdcrec') { 'MDC Recommendations' } else { 'Azure Baseline' })
        Send-AsoBytes $Ctx $bytes 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' 200 $script:CspApp "$base.xlsx"
    } else {
        $bytes = ConvertTo-AsoFindingsCsvBytes -Columns $cols -Rows $filtered
        Send-AsoBytes $Ctx $bytes 'text/csv; charset=utf-8' 200 $script:CspApp "$base.csv"
    }
    [pscustomobject]@{ __sent = $true }
}

function Api-ReportsHistory($Query) {
    <# Reads existing per-assessment .history.json trend entries and existing restore points (no new storage). #>
    $tidFilter = [string]$Query['tenantId']
    $trends = New-Object System.Collections.Generic.List[object]
    $remediations = New-Object System.Collections.Generic.List[object]
    foreach ($c in Get-AsoCustomers) {
        if ($tidFilter -and $c.TenantId -ne $tidFilter) { continue }
        foreach ($aid in 'SecurityAssessment', 'SecureScore', 'AzureBaseline', 'TenantSettings') {
            $hist = @(Get-AsoResultHistory $c.TenantId $aid | Select-Object -Last 10)
            foreach ($h in $hist) {
                $km = @{}; foreach ($k in @($h.Kpis)) { $km[[string]$k.Key] = $k.Value }
                $metric = switch ($aid) {
                    'SecurityAssessment' { if ($null -ne $km['overallPct']) { "$($km['overallPct'])%" } else { '' } }
                    'SecureScore'        { if ($null -ne $km['percent']) { "$($km['percent'])%" } else { '' } }
                    'AzureBaseline'      { if ($null -ne $km['healthScore']) { "ALSecuro $($km['healthScore'])% (Raw $($km['score'])%)" } elseif ($null -ne $km['score']) { "$($km['score'])%" } else { '' } }
                    'TenantSettings'     { if ($null -ne $km['compliancePct']) { "$($km['compliancePct'])% ($($km['drift']) drift)" } else { '' } }
                }
                if ($metric) {
                    $trends.Add([pscustomobject]@{ tenant = $c.DisplayName; tenantId = $c.TenantId; assessment = $aid; utc = [string]$h.Utc; score = $metric })
                }
            }
        }
        foreach ($rp in @(Get-AsoRestorePoints $c)) {
            $remediations.Add([pscustomobject]@{
                tenant = $c.DisplayName; tenantId = $c.TenantId; when = [string]$rp.CreatedUtc
                what = $(if ($rp.Snapshot) { [string]$rp.Snapshot } else { 'Remediation / Deployment' })
                created = [int]$rp.Created_n; updated = [int]$rp.Updated_n; deleted = [int]$rp.Deleted_n
                status = $(if ($rp.Undone) { 'Undone' } else { 'Applied' })
            })
        }
    }
    @{
        ok = $true
        trends = @($trends | Sort-Object utc -Descending | Select-Object -First 200)
        remediations = @($remediations | Sort-Object when -Descending | Select-Object -First 200)
    }
}
function Api-BoxReport($Body) {
    # A dashboard box as a report page across the chosen customers (new window): the box's own drill table, else the table of the report the box belongs to.
    $tids = @(@($Body.tenantIds) | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' }); $label = [string]$Body.label; if (-not $label) { $label = 'Dashboard box' }
    $drill = [string]$Body.drill; $x = $null
    if ($drill -and $drill -notlike 'cat:*') { $x = Get-AsoDrillData $drill ([string]$Body.sub) $tids }
    if (-not $x -and $Body.result) {
        $res = [string]$Body.result; $tab = [string]$Body.table; $rows = New-Object System.Collections.Generic.List[object]; $cols = $null
        foreach ($c in Get-AsoCustomers) {
            if ($tids.Count -and $c.TenantId -notin $tids) { continue }
            $r = Get-AsoResult $c.TenantId $res; if (-not $r) { continue }
            $t = if ($tab) { @($r.Tables | Where-Object { $_.Id -eq $tab })[0] } else { @($r.Tables)[0] }; if (-not $t) { continue }
            if (-not $cols) { $cols = @($t.Columns | ForEach-Object { @{ k = [string]$_.key; l = [string]$_.label; t = [string]$_.type } }) }
            foreach ($row in @($t.Rows)) {
                if ($Body.sub -and $t.Id -in 'findings', 'drift') { if ((Get-AsoCategory $res -Area ([string]$row.Area) -Control ([string]$row.ControlId)).Sub -ne [string]$Body.sub) { continue } }
                $o = [ordered]@{ tenant = $c.DisplayName; tenantId = $c.TenantId }; foreach ($k in $cols) { $v = $row.($k.k); $o[$k.k] = $(if ($v -is [array]) { $v -join ', ' } else { $v }) }; $rows.Add([pscustomobject]$o) }
        }
        $x = @{ title = $label; columns = @($cols); rows = $rows.ToArray() }
    }
    if (-not $x -or -not @($x.columns).Count) { return New-AsoErr 'No data for this box yet - run an assessment first.' }
    $dir = Join-Path (Get-AsoSubDir 'reports') 'boxes'; $null = New-Item -ItemType Directory -Path $dir -Force
    foreach ($old in @(Get-ChildItem $dir -Filter 'box-*.html' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddHours(-12) })) { Remove-Item $old.FullName -Force -ErrorAction SilentlyContinue }
    $cols2 = @(@{ key = 'tenant'; label = 'Customer'; type = 'text' }) + @($x.columns | ForEach-Object { @{ key = [string]$_.k; label = [string]$_.l; type = $(if ([string]$_.t -in 'number', 'badge', 'date', 'list') { [string]$_.t } else { 'text' }) } })
    $f = Join-Path $dir ('box-' + [guid]::NewGuid().ToString('N') + '.html')
    Export-AsoBoxReport -Title $(if ($x.title) { [string]$x.title } else { $label }) -Columns $cols2 -Rows @($x.rows) -Path $f -SubTitle "$(@($x.rows | Select-Object -ExpandProperty tenantId -Unique).Count) customer(s) | $label"
    @{ ok = $true; url = '/reports/boxes/' + (Split-Path $f -Leaf) }
}

function Api-DocsBuild($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    [void](Add-AsoWebJob -Name 'Document configuration' -Arguments @{ Tenants = @($t) } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                Send-AsoMessage "Documenting $($t.DisplayName)..."
                try { Export-AsoConfigDocument -Tenant $t -OnProgress { param($m) Send-AsoMessage $m } }
                catch { Send-AsoMessage "$($t.DisplayName): not documented - $($_.Exception.Message)"; [pscustomobject]@{ DocFailed = [string]$t.DisplayName } }   # one customer's error does not stop the others
            }
            Stop-AsoDemo } -OnDone { param($s) $n = @($s.Output | Where-Object { $_.PSObject.Properties['Docx'] }).Count; $bad = @($s.Output | Where-Object { $_.PSObject.Properties['DocFailed'] } | ForEach-Object { $_.DocFailed }); "$n document(s) created - see the Documentation page.$(if ($bad.Count) { " Not documented: $($bad -join ', ') (see the job log)." })" })
    @{ ok = $true }
}

function Api-DocsList {
    $dir = Join-Path (Get-AsoSubDir 'reports') 'docs'
    $rows = @(Get-ChildItem $dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.docx', '.html' } | Sort-Object LastWriteTime -Descending | Select-Object -First 5000 | ForEach-Object {
            [pscustomobject]@{ name = $_.Name; customer = (($_.BaseName -replace '-(?:[0-9a-f]{8}-)?configuration-\d{8}-\d{4,6}$', '') -replace '[-_]+', ' ').Trim(); kind = $(if ($_.Extension -eq '.docx') { 'Word' } else { 'PDF (print view)' }); sizeKB = [int]($_.Length / 1KB); modifiedUtc = $_.LastWriteTimeUtc.ToString('o'); url = "/reports/docs/$($_.Name)" }
        })
    @{ ok = $true; rows = $rows }
}


function Api-PkgImport($Body) {
    # IntuneManagement-style import: the browser sends the JSON files of a downloaded / exported folder; they are written to a temp folder, converted to a deployable document and the temp folder is removed.
    $files = @($Body.files); if (-not $files.Count) { return New-AsoErr 'No files received.' }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('aso-imp-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $n = 0
        foreach ($f in $files) {
            $parts = @(([string]$f.path -replace '\\', '/') -split '/' | Where-Object { $_ -and $_ -ne '.' -and $_ -ne '..' } | ForEach-Object { $_ -replace '[<>:"|?*\x00-\x1f]', '_' })
            if ($parts.Count -lt 1 -or $parts[-1] -notlike '*.json') { continue }
            $dest = Join-Path $tmp ($parts -join [IO.Path]::DirectorySeparatorChar); New-Item -ItemType Directory -Path (Split-Path $dest) -Force | Out-Null
            [IO.File]::WriteAllText($dest, [string]$f.content, (New-Object Text.UTF8Encoding($false))); $n++
        }
        if (-not $n) { return New-AsoErr 'The folder has no JSON files.' }
        $name = [string]$Body.name; if (-not $name) { $name = 'Imported folder' }; $name = ($name -replace '[^\w \-\.\(\)]', '_')
        $doc = New-AsoPackageSnapshot -Root $tmp -Name "Import: $name" -CompareContent
        if (-not @($doc.resources).Count) { return New-AsoErr 'No policies found. The folder must contain the usual export sub-folders (ConditionalAccess, SettingsCatalog, CompliancePolicies, Groups, NamedLocations, ...) with JSON files.' }
        $id = [guid]::NewGuid().ToString('N'); $script:ImportDocs = @{ $id = $doc }
        $sum = (@($doc.resources | Group-Object { ([string]$_.type).Split('/')[-1] } | Sort-Object Name | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', ')
        @{ ok = $true; importId = $id; count = @($doc.resources).Count; summary = "$(@($doc.resources).Count) policies / objects from $n file(s): $sum" + $(if (@($doc.errors).Count) { ". Skipped: $(@($doc.errors).Count) file(s)" } else { '' }) }
    } catch { New-AsoErr $_.Exception.Message } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}



function Api-TSettings($Query) {
    $ids = @(([string]$Query['tenants']) -split ',' | Where-Object { $_ })
    $res = @{}; foreach ($id in $ids) { $r = Get-AsoResult $id 'TenantSettings'; if ($r) { $t = @($r.Tables | Where-Object { $_.Id -eq 'settings' })[0]; foreach ($row in @($t.Rows)) { if (-not $row.Key) { continue }; if (-not $res.ContainsKey([string]$row.Key)) { $res[$row.Key] = @() }; $res[$row.Key] += [pscustomobject]@{ tenantId = $id; status = [string]$row.Status; current = [string]$row.Current } } }
        # Exchange Online / Purview organisation settings come from the Exchange report (OK / Gap rows with a Key)
        $rx = Get-AsoResult $id 'Exchange'; if ($rx) { $t = @($rx.Tables | Where-Object { $_.Id -eq 'mdo' })[0]; foreach ($row in @($t.Rows)) { if (-not $row.Key) { continue }; if (-not $res.ContainsKey([string]$row.Key)) { $res[$row.Key] = @() }; $res[$row.Key] += [pscustomobject]@{ tenantId = $id; status = $(switch ([string]$row.Status) { 'OK' { 'Compliant' } 'Gap' { 'Drift' } default { [string]$row.Status } }); current = [string]$row.Current } } } }
    $rows = foreach ($s in Get-AsoTSettingRegistry) {
        $st = @($res[[string]$s.key]); $ok = @($st | Where-Object status -eq 'Compliant').Count; $drift = @($st | Where-Object status -eq 'Drift').Count
        $cur = @($st | ForEach-Object { $_.current } | Where-Object { $_ } | Select-Object -Unique) -join ' / '
        [pscustomobject]@{ id = [string]$s.id; area = [string]$s.area; title = $(if ($s.portal) { [string]$s.portal } else { [string]$s.title }); recommended = [string]$s.options.recommended.label; alternative = [string]$s.options.alternative.label; current = $cur; note = [string]$s.note; highImpact = [bool]$s.highImpact
            state = $(if (-not $st.Count -or ($ok -eq 0 -and $drift -eq 0)) { 'Not assessed' } elseif ($ids.Count -eq 1) { "$cur - $(if ($drift) { 'differs from the recommendation' } else { 'follows the recommendation' })" } elseif ($drift) { "$drift of $($st.Count) differ from the recommendation ($cur)" } else { "All $ok follow the recommendation ($cur)" }) }
    }
    @{ ok = $true; rows = @($rows); manual = @((Read-AsoJson (Join-Path (Get-AsoRoot) 'config/tenant-settings-apply.json')).manual | ForEach-Object { [pscustomobject]@{ area = [string]$_.area; title = [string]$_.title; how = [string]$_.how } }) }
}

$script:AsyncResults = @{}
function Start-AsoPartnerAzure([switch]$Write) {
    # ONE partner Azure sign-in, then every GDAP customer is checked for Azure subscriptions (CSP / Admin Agents, or an Azure role for the partner's group) and flagged on the Customers page and the dashboard.
    $gs = (Get-AsoAuthState).Sessions; $hint = ''; $ptid = 'organizations'
    $via = @(Get-AsoCustomers | Where-Object { $_.Via } | ForEach-Object { ([string]$_.Via).ToLowerInvariant() } | Select-Object -Unique)
    if ($via.Count -eq 1) { $ptid = $via[0]; $p = $gs["Graph|$ptid"]; if ($p) { $hint = [string]$p.Account } }
    $jn = if ($Write) { 'Azure changes for GDAP customers' } else { 'Azure for GDAP customers' }
    if (Test-AsoJobRunning $jn) { return @{ ok = $true; message = 'Already running.' } }
    [void](Add-AsoWebJob -Name $jn -Arguments @{ H = $hint; P = $ptid; W = [bool]$Write } -Script {
            $ptid = Connect-AsoPartnerAzure -LoginHint $AsoArgs.H -PartnerTenantId $AsoArgs.P -Write:$AsoArgs.W
            if ($AsoArgs.W) { return }
            $cs = @(Get-AsoCustomers | Where-Object { ([string]$_.Via).ToLowerInvariant() -eq $ptid }); $i = 0; $with = 0
            foreach ($c in $cs) {
                $i++; Send-AsoMessage ("PROGRESS|{0}|Checking Azure for {1} ({2}/{3})" -f [int](100 * $i / [math]::Max(1, $cs.Count)), $c.DisplayName, $i, $cs.Count)
                $r = Invoke-AsoAzurePrecheck -Tenant (Get-AsoCustomer $c.TenantId) -Force -NoPrompt; if ($r.Count -gt 0) { $with++ }
            }
            [pscustomobject]@{ AzureGdap = $true; Checked = $cs.Count; With = $with }
        } -OnDone { param($s) $o = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['AzureGdap'] })[0]; if ($s.Failed) { '' } elseif ($o) { "Azure connected: $($o.With) of $($o.Checked) GDAP customer(s) have Azure subscriptions your partner account can reach (see the Azure column)." } else { 'Azure changes enabled for your GDAP customers (this session).' } })
    @{ ok = $true }
}
function Start-AsoAsync([string]$Name, [scriptblock]$Script, [hashtable]$Arguments) {
    # slow network reads (many Graph / ARM calls) run as a quiet background job, never on the server thread; the app polls GET async?key=
    $key = [guid]::NewGuid().ToString('N'); $script:AsyncResults[$key] = @{ done = $false; at = Get-Date }
    $done = [scriptblock]::Create("param(`$s) `$script:AsyncResults['$key'] = @{ done = `$true; at = Get-Date; failed = [bool]`$s.Failed; error = [string]`$s.Error; rows = @(`$s.Output | Where-Object { `$_ -and -not (`$_ -is [string]) }) }; ''")
    [void](Add-AsoWebJob -Quiet -Immediate -Name $Name -Arguments $Arguments -Script $Script -OnDone $done)
    foreach ($old in @($script:AsyncResults.Keys | Where-Object { ((Get-Date) - $script:AsyncResults[$_].at).TotalMinutes -gt 30 })) { $script:AsyncResults.Remove($old) }
    @{ ok = $true; pending = $true; key = $key }
}
function Api-PimAuthContext($Body) {
    # Precheck for the PIM authentication-context setting: Entra ID P2, the contexts that exist and the Conditional Access policies that require them
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $ns = New-AsoNeedScopes $t @('PimPolicy', 'ConditionalAccess'); if ($ns) { return $ns }
    $r = Start-AsoAsync 'PIM precheck' {
        foreach ($c in @($AsoArgs.Tenants)) {
            if ($c.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId } else { Stop-AsoDemo }
            Get-AsoPimAuthContextInfo -Tenant $c
        }
        Stop-AsoDemo } @{ Tenants = @($t) }
    $r.roles = @(Get-AsoPimRoles | ForEach-Object { $_.name }); $r
}

function Api-TSettingsApply($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $choices = @{}; foreach ($c in @($Body.settings)) { if ($c.id -and $c.option -in 'recommended', 'alternative') { $choices[[string]$c.id] = [string]$c.option } }
    $pim = $null; if ($Body.pim -and $Body.pim.choices) { $pc = @{}; $chs = $Body.pim.choices; $keys = if ($chs -is [System.Collections.IDictionary]) { @($chs.Keys) } else { @($chs.PSObject.Properties.Name) }; foreach ($kk in $keys) { $vv = [string]$chs.$kk; if ($kk -match '^[0-9a-fA-F\-]{36}$' -and $vv -match '^c\d{1,2}$') { $pc[[string]$kk] = $vv } }; $known = @(Get-AsoPimRoles | ForEach-Object { $_.name }); $pr = @(@($Body.pim.roles) | Where-Object { $_ -in $known }); if ($pc.Count -and $pr.Count) { $pim = @{ choices = $pc; roles = $pr } } }
    if (-not $choices.Count -and -not $pim) { return New-AsoErr 'Tick at least one setting.' }
    $dry = [bool]$Body.dry
    if (-not $dry) { $wt = @(Get-AsoTSettingRegistry | Where-Object { $choices.ContainsKey([string]$_.id) } | ForEach-Object { if ($_.exoCreate) { [string]$_.exoCreate } elseif ($_.exo) { [string]$_.exo } else { Get-AsoWriteTypeForPath ([string]$_.path) } }); if ($pim) { $wt += 'PimPolicy' }; $nw = New-AsoNeedWriteFor $t $wt; if ($nw) { return $nw }
        if (-not $Body.confirmed) { return New-AsoNeedConfirm "Change $($choices.Count) tenant-wide setting(s)$(if ($pim) { " and the PIM activation rule of $(@($pim.roles).Count) role(s)" }) in $($t.Count) customer(s)? The previous values are saved so you can undo." } }
    [void](Add-AsoWebJob -Name $(if ($dry) { 'Tenant settings preview' } else { 'Apply tenant settings' }) -Arguments @{ Tenants = @($t); Choices = $choices; Dry = $dry; Pim = $pim } -Script {
            $reg = Get-AsoTSettingRegistry
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                $rp = [ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = $t.TenantId; tenantName = $t.DisplayName; createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); snapshot = 'Tenant-wide settings'; whatIf = [bool]$AsoArgs.Dry; created = @(); updated = @() }
                $cache = @{}
                try {   # the restore point is saved even when a setting throws half-way: what was changed up to then can still be undone
                foreach ($s in $reg) {
                    if (-not $AsoArgs.Choices.ContainsKey([string]$s.id)) { continue }
                    $o = [ordered]@{ Type = 'TenantSetting'; Name = "$(if ($s.portal) { $s.portal } else { $s.title }): $($s.options.($AsoArgs.Choices[[string]$s.id]).label)"; Action = $(if ($s.exoCreate) { '' } elseif ($s.exo) { "Set-$((Get-AsoCloneType ([string]$s.exo)).Noun) $(@($s.options.($AsoArgs.Choices[[string]$s.id]).body.PSObject.Properties | ForEach-Object { "-$($_.Name) `$$($_.Value)" }) -join ' ')" } else { "$(if ($s.method -eq 'PUT') { 'PUT' } else { 'PATCH' }) $(([string]$s.path).Replace('{tenantId}', [string]$t.TenantId))" }); Outcome = ''; Detail = ''; Tenant = $t.DisplayName; TenantId = $t.TenantId; Id = '' }
                    try {
                        $body = $s.options.($AsoArgs.Choices[[string]$s.id]).body | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable
                        if ([string]$s.id -eq 'TS-SECDEF' -and $body['isEnabled'] -eq $false) {
                            # security defaults are only turned off when Conditional Access really takes over - never leave a tenant without MFA
                            $onCa = @(Invoke-AsoGraph -Tenant $t -Uri 'identity/conditionalAccess/policies?$select=id,state' | Where-Object { [string]$_.state -eq 'enabled' })
                            if (-not $onCa.Count) { $o.Outcome = 'Skipped'; $o.Detail = 'No Conditional Access policy is switched on in this tenant - security defaults stay on until the ALSO Conditional Access policies are enabled.'; [pscustomobject]$o; continue }
                        }
                        if ($s.exoCreate) {
                            # Defender for Office 365 policy that ALSecuro creates (Safe Links / Safe Attachments for all recipients) - left alone when it already exists; Undo deletes it again
                            $o.Action = "New-$((Get-AsoCloneType ([string]$s.exoCreate)).Noun) '$($s.exoName)' + rule for all accepted domains"
                            if ($AsoArgs.Choices[[string]$s.id] -ne 'recommended') { $o.Outcome = 'Skipped'; $o.Detail = 'Not created (your choice)'; [pscustomobject]$o; continue }
                            $def = Get-AsoCloneType ([string]$s.exoCreate)
                            $have = $null; try { $have = @(Get-AsoExoObjects $t $def) } catch { if (Get-AsoExoNotAvailable ([string]$_.Exception.Message)) { $o.Outcome = 'Skipped'; $o.Detail = 'Needs Defender for Office 365 Plan 1 (Business Premium, E5, or the add-on) - not licensed in this tenant.'; [pscustomobject]$o; continue }; throw }
                            $on = @($have | Where-Object { @(@($_._rule) | Where-Object { $_ -and [string]$_.State -eq 'Enabled' }).Count })
                            if (@($have | Where-Object { [string]$_.Name -eq [string]$s.exoName }).Count) { $o.Outcome = 'AlreadyPresent'; $o.Detail = 'Already exists'; [pscustomobject]$o; continue }
                            if ($on.Count) { $o.Outcome = 'AlreadyPresent'; $o.Detail = "An enabled policy already covers recipients: $(@($on | ForEach-Object { $_.Name }) -join ', ') - nothing created."; [pscustomobject]$o; continue }
                            if ($AsoArgs.Dry) { $o.Outcome = 'WhatIf'; $o.Detail = 'Would create'; [pscustomobject]$o; continue }
                            $body['rule'] = @{ Name = [string]$s.exoName; State = 'Enabled' }
                            $sk = @(Set-AsoExoObject -Tenant $t -Def $def -Name ([string]$s.exoName) -Props $body -Create)
                            $rp.created += [ordered]@{ transport = 'exo'; type = $def.Id; name = [string]$s.exoName; id = ''; path = "exo:$($def.Noun)" }
                            $o.Outcome = 'Created'; $o.Detail = $(if ($sk.Count) { "Created (not offered for this tenant: $($sk -join ', '))" } else { 'Created for all recipients (all accepted domains)' }); [pscustomobject]$o; continue
                        }
                        if ($true) {   # the current value is read in the preview too: settings that are already right show AlreadyPresent, not "Would change"
                            if ($s.exo) {
                                # Exchange Online / Purview organisation setting (Exchange admin API, Exchange / Purview sign-in); undo goes through the same Exchange restore-point entry as Clone & Backup
                                $def = Get-AsoCloneType ([string]$s.exo); if (-not $def) { throw "Unknown Exchange setting type $($s.exo)." }
                                $ck = "exo:$($def.Id)"; if (-not $cache.ContainsKey($ck)) { try { $cache[$ck] = @(Get-AsoExoObjects $t $def)[0] } catch { if ($def.Mdo -and (Get-AsoExoNotAvailable ([string]$_.Exception.Message))) { $o.Outcome = 'Skipped'; $o.Detail = 'Needs Defender for Office 365 Plan 1 (Business Premium, E5, or the add-on) - not licensed in this tenant.'; [pscustomobject]$o; continue }; throw } }
                                $cur = $cache[$ck]; if (-not $cur) { throw 'This setting is not available in this tenant (no Exchange Online organisation, or the licence does not include it).' }
                                $prior = [ordered]@{}; $diff = $false
                                foreach ($k in $body.Keys) { $prior[$k] = $cur.$k; if ([string]$cur.$k -ne [string]$body[$k]) { $diff = $true } }
                                if (-not $diff) { $o.Outcome = 'AlreadyPresent'; $o.Detail = 'Already set'; [pscustomobject]$o; continue }
                                if ($AsoArgs.Dry) { $o.Outcome = 'WhatIf'; $o.Detail = "Would change (now: $(@($body.Keys | ForEach-Object { "$_=$($cur.$_)" }) -join ', '))"; [pscustomobject]$o; continue }
                                $rp.updated += [ordered]@{ transport = 'exo'; type = $def.Id; name = $o.Name; id = ''; method = 'SET'; path = "exo:$($def.Noun)"; prior = $prior }
                                $sk = @(Set-AsoExoObject -Tenant $t -Def $def -Name $def.Id -Props $body); $cache.Remove($ck)
                                $o.Outcome = $(if ($sk.Count -and $sk.Count -ge $body.Count) { 'Skipped' } else { 'Updated' }); $o.Detail = $(if ($sk.Count) { "Not offered for this tenant: $($sk -join ', ')" } else { 'Changed' }); [pscustomobject]$o; continue
                            }
                            $spath = ([string]$s.path).Replace('{tenantId}', [string]$t.TenantId)
                            if ($s.beta -and $spath -eq '/policies/authorizationPolicy') { $spath = '/policies/authorizationPolicy/authorizationPolicy' }   # the beta address of the one policy (the short address is a list there and refuses PATCH with 405)
                            if ($s.itemMatch) { $it = @(Invoke-AsoGraph -Tenant $t -Uri $s.path -Beta:([bool]$s.beta) -Write:(-not $AsoArgs.Dry)) | Where-Object { [string]$_.displayName -like [string]$s.itemMatch } | Select-Object -First 1; if (-not $it) { throw 'This policy does not exist in the tenant (agent lifecycle policies are not available for this customer yet).' }; $spath = "$($s.path)/$($it.id)" }
                            if (-not $cache.ContainsKey($spath)) { $cache[$spath] = Invoke-AsoGraph -Tenant $t -Uri $spath -Beta:([bool]$s.beta) }
                            $cur = $cache[$spath]
                            if ($s.dirSetting) {
                                # directory setting (for example Group.Unified): the values list is written as a whole, the previous list is kept for undo
                                $ds = @(@($cur.value) + @($cur | Where-Object { -not $_.PSObject.Properties['value'] -and $_.PSObject.Properties['displayName'] }) | Where-Object { $_ -and [string]$_.displayName -eq [string]$s.dirSetting.displayName }) | Select-Object -First 1
                                $want = [string]($body[[string]$s.dirSetting.name]).ToString().ToLowerInvariant()
                                if (-not $ds) { $o.Outcome = 'AlreadyPresent'; $o.Detail = "No $($s.dirSetting.displayName) directory setting in this tenant - the Microsoft default applies (guests cannot own groups)."; [pscustomobject]$o; continue }
                                $vals = @($ds.values | ForEach-Object { [ordered]@{ name = [string]$_.name; value = [string]$_.value } })
                                $old = @($vals | Where-Object { $_.name -eq [string]$s.dirSetting.name })[0]
                                if ($old -and ([string]$old.value).ToLowerInvariant() -eq $want) { $o.Outcome = 'AlreadyPresent'; $o.Detail = 'Already set'; [pscustomobject]$o; continue }
                                if ($AsoArgs.Dry) { $o.Outcome = 'WhatIf'; $o.Detail = "Would change (now: $(if ($old) { $old.value } else { 'not set' }))"; [pscustomobject]$o; continue }
                                $prior = @{ values = @($vals | ForEach-Object { [ordered]@{ name = $_.name; value = $_.value } }) }
                                if ($old) { $old.value = $want } else { $vals += [ordered]@{ name = [string]$s.dirSetting.name; value = $want } }
                                $dpath = "/groupSettings/$($ds.id)"
                                $rp.updated += [ordered]@{ type = 'TenantSetting'; name = $o.Name; id = [string]$ds.id; method = 'PATCH'; path = $dpath; prior = $prior; beta = $false }
                                [void](Invoke-AsoGraph -Tenant $t -Method PATCH -Uri $dpath -Body @{ values = $vals } -Write); $cache.Remove($spath)
                                $o.Action = "PATCH $dpath"; $o.Outcome = 'Updated'; $o.Detail = 'Changed'; [pscustomobject]$o; continue
                            }
                            if ($s.appPolicy) {
                                $pt = New-AsoAppPolicyPatch -Current $cur -Spec $s.appPolicy -On ($AsoArgs.Choices[[string]$s.id] -eq 'recommended')
                                if ($AsoArgs.Dry) { $o.Outcome = 'WhatIf'; $o.Detail = 'Would change'; [pscustomobject]$o; continue }
                                $rp.updated += [ordered]@{ type = 'TenantSetting'; name = $o.Name; id = ''; method = 'PATCH'; path = $spath; prior = $pt.Prior; beta = [bool]$s.beta }
                                [void](Invoke-AsoGraph -Tenant $t -Method PATCH -Uri $spath -Body $pt.Body -Write -Beta:([bool]$s.beta)); $cache[$spath] = $pt.Next
                                $o.Outcome = 'Updated'; $o.Detail = 'Changed'; [pscustomobject]$o; continue
                            }
                            if ($s.whole) { $body = Get-AsoPutWholeBody -Current $cur -Props @($s.whole) -Overlay $body }   # PUT-only APIs: every required property is sent, the target's other values unchanged
                            if ($s.merge) { foreach ($mk in @($body.Keys | Where-Object { $body[$_] -is [hashtable] })) { $base = if ($cur.$mk) { $cur.$mk | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable } else { @{} }; foreach ($k2 in $body[$mk].Keys) { $base[$k2] = $body[$mk][$k2] }; $body[$mk] = $base } }
                            if ([string]$s.id -eq 'TS-CONSENT' -and $body.ContainsKey('permissionGrantPolicyIdsAssignedToDefaultUserRole')) {
                                # only the user-consent entries change: Teams / chat resource-specific consent (ManagePermissionGrantsForOwnedResource.*) stays as it is
                                $body['permissionGrantPolicyIdsAssignedToDefaultUserRole'] = @(@($body['permissionGrantPolicyIdsAssignedToDefaultUserRole']) + @($cur.permissionGrantPolicyIdsAssignedToDefaultUserRole | Where-Object { [string]$_ -match '^ManagePermissionGrantsForOwnedResource\.' }) | Where-Object { $_ })
                            }
                            $prior = [ordered]@{}; foreach ($k in $body.Keys) { if ($k -eq '@odata.type') { $prior[$k] = $body[$k] } elseif ($body[$k] -is [hashtable]) { $sub = [ordered]@{}; foreach ($k2 in $body[$k].Keys) { $sub[$k2] = $cur.$k.$k2 }; $prior[$k] = $sub } else { $prior[$k] = $cur.$k } }
                            $same = $true; foreach ($k in $body.Keys) { if ($k -eq '@odata.type') { continue }; if ((ConvertTo-Json -InputObject $prior[$k] -Depth 10 -Compress) -ne (ConvertTo-Json -InputObject $body[$k] -Depth 10 -Compress)) { $same = $false; break } }
                            if ($same) { $o.Outcome = 'AlreadyPresent'; $o.Detail = 'Already set'; [pscustomobject]$o; continue }
                            if ($AsoArgs.Dry) { $o.Outcome = 'WhatIf'; $o.Detail = 'Would change'; [pscustomobject]$o; continue }
                            $mth = if ($s.method -eq 'PUT') { 'PUT' } else { 'PATCH' }   # adminConsentRequestPolicy only takes PUT (the whole object; prior holds every field written)
                            $rp.updated += [ordered]@{ type = 'TenantSetting'; name = $o.Name; id = ''; method = $mth; path = $spath; prior = $prior; beta = [bool]$s.beta }
                            [void](Invoke-AsoGraph -Tenant $t -Method $mth -Uri $spath -Body $body -Write -Beta:([bool]$s.beta)); $cache.Remove($spath)
                            $o.Outcome = 'Updated'; $o.Detail = 'Changed'
                        }
                    } catch { if ($AsoArgs.Dry) { $o.Outcome = 'WhatIf'; $o.Detail = "Would change - the current value could not be read: $(Get-AsoErrText $_)" } else { $o.Outcome = 'Failed'; $o.Detail = Get-AsoErrText $_ } }
                    [pscustomobject]$o
                }
                if ($AsoArgs.Pim -and $AsoArgs.Pim.choices.ContainsKey([string]$t.TenantId)) {
                    $cid = [string]$AsoArgs.Pim.choices[[string]$t.TenantId]; $info = Get-AsoPimAuthContextInfo -Tenant $t; $cx = @($info.contexts | Where-Object { [string]$_.id -eq $cid })[0]
                    $skip = if (-not $info.p2) { 'Needs Entra ID P2 (PIM) - not changed.' } elseif (-not $cx) { "The authentication context $cid does not exist in this tenant." } elseif (-not $cx.ready -and $cx.hasPolicy) { "The Conditional Access policy that requires the authentication context '$($cx.name)' is not switched On ($(@($cx.policies | Where-Object ok | ForEach-Object { "$($_.name): $($_.state)" }) -join '; ')). Not changed: PIM would drop its own MFA requirement while nothing enforces the context. Switch the policy On first, then run this again." } elseif (-not $cx.ready) { "No Conditional Access policy requires the authentication context '$($cx.name)' yet - deploy the ALSO Conditional Access package (E5 tier, policy E5-ALSO-CA106-Tier0Admins-AllApps-AnyPlatform-Grant-RequirePhishingResistantMFAOnRoleActivation) first." } else { '' }
                    foreach ($role in @(Get-AsoPimRoles | Where-Object { $_.name -in @($AsoArgs.Pim.roles) })) {
                        if ($skip) { [pscustomobject]@{ Type = 'PimRoleSetting'; Name = "PIM activation of $($role.name): authentication context $cid"; Action = ''; Outcome = 'Skipped'; Detail = $skip; Tenant = $t.DisplayName; TenantId = $t.TenantId; Id = '' }; continue }
                        Set-AsoPimAuthContext -Tenant $t -RoleName $role.name -RoleId $role.id -ContextId $cid -ContextName ([string]$cx.name) -Dry:([bool]$AsoArgs.Dry) -Rp $rp
                    }
                }
                } finally { if (-not $AsoArgs.Dry -and ($rp.updated.Count -or $rp.created.Count)) { $f = New-AsoRestorePointPath $t; Save-AsoJson -Object $rp -Path $f -Depth 20 } }   # Safe Links / Safe Attachments that were only created need a restore point too
            }
            Stop-AsoDemo } -OnDone { param($s, $j) $script:LastApply = @($s.Output | Where-Object { $_.PSObject.Properties['Outcome'] }); Add-AsoChangeLogRun 'Tenant-wide settings' @($s.Output) $j $null $s; Format-AsoOutcomeSummary @($s.Output) 'Settings:' })
    @{ ok = $true }
}


# ---------- Drift watch: revert to / approve into the approved baseline ----------
function Get-AsoDriftIdsFromBody($Body) { @(@($Body.ids) | ForEach-Object { [string]$_ } | Where-Object { $_ -match '^[A-Za-z0-9]+\|.+' } | Select-Object -Unique) }
function Api-Drift {
    # every customer's open drift items (latest Drift watch run) + the property-level differences
    $rows = New-Object System.Collections.Generic.List[object]; $diffs = New-Object System.Collections.Generic.List[object]; $cust = New-Object System.Collections.Generic.List[object]
    foreach ($c in Get-AsoCustomers) {
        $r = Get-AsoResult $c.TenantId 'DriftWatch'; $base = Test-Path -LiteralPath (Get-AsoDriftBaselineFile $c.TenantId)
        $n = 0
        if ($r) {
            foreach ($x in @(@($r.Tables | Where-Object { $_.Id -eq 'drift' })[0].Rows | Where-Object { $_ })) { $n++; $rows.Add([pscustomobject]@{ k = "$($c.TenantId)|$($x.Id)"; id = [string]$x.Id; tenant = $c.DisplayName; tenantId = $c.TenantId; change = [string]$x.Change; area = [string]$x.Area; name = [string]$x.Name; detail = [string]$x.Detail; risk = [string]$x.Risk; firstSeen = [string]$x.FirstSeenUtc; canRevert = [bool]$x.CanRevert }) }
            foreach ($x in @(@($r.Tables | Where-Object { $_.Id -eq 'diff' })[0].Rows | Where-Object { $_ })) { $diffs.Add([pscustomobject]@{ tenantId = $c.TenantId; area = [string]$x.Area; name = [string]$x.Object; property = [string]$x.Property; baseline = [string]$x.Baseline; now = [string]$x.Now }) }
        }
        $cust.Add([pscustomobject]@{ tenantId = $c.TenantId; tenant = $c.DisplayName; baseline = $base; baselineUtc = $(if ($r -and $r.PSObject.Properties['BaselineUtc']) { [string]$r.BaselineUtc } else { '' }); checkedUtc = $(if ($r) { [string]$r.GeneratedUtc } else { '' }); items = $n; notes = @($(if ($r) { @($r.Notes) } else { @() })) })
    }
    @{ ok = $true; rows = $rows.ToArray(); diffs = $diffs.ToArray(); customers = $cust.ToArray() }
}
function Api-DriftRevert($Body) {
    $t = Get-AsoCustomer ([string]$Body.tenantId); if (-not $t) { return New-AsoErr 'Unknown customer.' }
    $ids = Get-AsoDriftIdsFromBody $Body; if (-not $ids.Count) { return New-AsoErr 'Tick at least one change to revert.' }
    if (-not (Get-AsoDriftBaseline $t.TenantId)) { return New-AsoErr 'This customer has no approved baseline yet - run an assessment first.' }
    $dry = [bool]$Body.dry
    $ns = New-AsoNeedScopes @($t) @('DriftWatch'); if ($ns) { return $ns }
    if (-not $dry) {
        $nw = New-AsoNeedWriteFor @($t) @($ids | ForEach-Object { ($_ -split '\|')[0] } | Select-Object -Unique); if ($nw) { return $nw }
        if (-not $Body.confirmed) { return New-AsoNeedConfirm "Put $($ids.Count) change(s) in $($t.DisplayName) back to the approved baseline? Conditional Access policies get their approved state (on / off / report-only) back. The current values are saved first, so you can undo this in Clone & Backup > Restore points." }
    }
    [void](Add-AsoWebJob -Name $(if ($dry) { "Drift revert preview $($t.DisplayName)" } else { "Revert drift $($t.DisplayName)" }) -Arguments @{ T = $t; Ids = $ids; Dry = $dry } -Script {
            $t = $AsoArgs.T; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            $rows = @(Invoke-AsoDriftRevert -Tenant $t -Ids $AsoArgs.Ids -WhatIf:([bool]$AsoArgs.Dry) -OnProgress { param($m) Send-AsoMessage $m })
            foreach ($r in $rows) { if (-not $r.PSObject.Properties['Tenant']) { $r | Add-Member -NotePropertyName Tenant -NotePropertyValue $t.DisplayName -Force }; $r }
            if (-not $AsoArgs.Dry) { try { Save-AsoResult (Invoke-AsoDriftWatchAssessment -Tenant $t) } catch { } }   # the drift list shows the result right away
            Stop-AsoDemo } -OnDone { param($s, $j) $script:LastApply = @($s.Output | Where-Object { $_.PSObject.Properties['Outcome'] }); Add-AsoChangeLogRun 'Drift revert' @($s.Output) $j $j.Arguments.T $s; Format-AsoOutcomeSummary @($s.Output) 'Drift revert:' })
    @{ ok = $true }
}
function Api-DriftApprove($Body) {
    $t = Get-AsoCustomer ([string]$Body.tenantId); if (-not $t) { return New-AsoErr 'Unknown customer.' }
    $all = [bool]$Body.all; $ids = Get-AsoDriftIdsFromBody $Body
    if (-not $all -and -not $ids.Count) { return New-AsoErr 'Tick at least one change to approve.' }
    $ns = New-AsoNeedScopes @($t) @('DriftWatch'); if ($ns) { return $ns }
    if (-not $Body.confirmed) { return New-AsoNeedConfirm $(if ($all) { "Approve the CURRENT configuration of $($t.DisplayName) as the new baseline? Every open drift item is accepted; later changes are measured against this." } else { "Accept $($ids.Count) change(s) in $($t.DisplayName) into the approved baseline? They are no longer reported as drift." }) }
    [void](Add-AsoWebJob -Name "Approve baseline $($t.DisplayName)" -Arguments @{ T = $t; Ids = $ids; All = $all } -Script {
            $t = $AsoArgs.T; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            $m = Approve-AsoDriftItems -Tenant $t -Ids $AsoArgs.Ids -All:([bool]$AsoArgs.All) -OnProgress { param($x) Send-AsoMessage $x }
            try { Save-AsoResult (Invoke-AsoDriftWatchAssessment -Tenant $t) } catch { }
            Stop-AsoDemo; $m } -OnDone { param($s) [string](@($s.Output) | Where-Object { $_ -is [string] } | Select-Object -Last 1) })
    @{ ok = $true }
}

# ---------- Defender for Endpoint custom indicators (deployment wizard) ----------
$script:MdeImports = @{}
function Api-MdeConsent($Body) {
    # Microsoft's consent screen for Defender for Endpoint custom indicators, one customer after the other (each opens its own browser tab); never approves anything by itself
    $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Source -ne 'Demo' }); if (-not $t.Count) { return New-AsoErr 'Select customers first (demo customers need no approval).' }
    # GDAP customers: a partner account cannot approve an app on the customer's consent screen - Defender for Endpoint comes with the ALSecuro app approval (Partner Center)
    # ... but only when the ALSecuro apps for GDAP are in use. Without them there is no such approval, so an administrator of the customer approves on Microsoft's consent screen, as for any other customer.
    $mdeApps = $false; try { $mdeApps = [bool](Test-AsoGdapAppReady) } catch { }
    $gd = @($t | Where-Object { $_.Source -eq 'GDAP' -and $mdeApps }); $gdOwn = @($t | Where-Object { $_.Source -eq 'GDAP' -and -not $mdeApps }); $t = @($t | Where-Object { $_.Source -ne 'GDAP' -or -not $mdeApps })
    if (-not $t.Count) { return New-AsoErr (Get-AsoMdeGdapText) }
    # ONE job, customers one after the other: two consent tabs at the same time would confuse which customer is being approved
    $mode = switch ([string]$Body.mode) { 'read' { 'Read' } 'write' { 'Write' } default { 'Both' } }
    [void](Add-AsoWebJob -Name 'Defender for Endpoint approval' -Arguments @{ T = @($t); Mode = $mode } -Script {
            $failed = @(); foreach ($c in @($AsoArgs.T)) {
                if (-not (Get-AsoCustomer ([string]$c.TenantId))) { continue }   # removed meanwhile
                try { [void](Get-AsoToken -Tenant $c -Resource $(if ($AsoArgs.Mode -eq 'Write') { 'mdewrite' } else { 'mde' })); if ($AsoArgs.Mode -ne 'Both') { Write-AsoLog "Defender for Endpoint is already approved for $($c.DisplayName) - no consent screen needed"; continue } } catch { }   # approved meanwhile (onboarding sign-in): no second screen
                Send-AsoMessage "Waiting for the Defender for Endpoint approval ($($AsoArgs.Mode.ToLower())) of $($c.DisplayName) in the browser"; try { [void](Grant-AsoMdeConsent -Tenant $c -Mode $AsoArgs.Mode) } catch { $failed += "$($c.DisplayName): $($_.Exception.Message)"; Write-AsoLog "Defender for Endpoint approval for $($c.DisplayName) not completed: $($_.Exception.Message)" 'WARN' } }
            if ($failed.Count) { throw ('Not approved - ' + ($failed -join ' | ')) }
        } -OnDone { param($s) if ($s.Failed) { 'Defender for Endpoint was not approved for every customer. Earlier completed approvals may still apply; see the Activity log.' } else { 'Defender for Endpoint approved - go Back and press Next again to read it.' } })
    @{ ok = $true; message = $(if ($gd.Count) { "$(Get-AsoMdeGdapText) " } else { '' }) + $(if ($gdOwn.Count) { 'GDAP customers: sign in on the consent screen with an administrator account of the customer itself - Microsoft may refuse your partner account there. ' } else { '' }) + "A Microsoft consent tab opens for $(($t | ForEach-Object { $_.DisplayName }) -join ', ') - an administrator of the customer approves Defender for Endpoint $(switch ($mode) { 'Read' { 'for reading' } 'Write' { 'for changes' } default { 'there (two short steps per customer)' } })." }
}
$script:MdeAsked = @{}
function New-AsoNeedMdeConsent($Tenants, [switch]$Write) {
    # Defender for Endpoint custom indicators need Microsoft's consent for ALSecuro's read app (asked when they are first read) and for its change app
    # (asked right before indicators are created or deleted). Only a refusal that says 'not approved' asks; once per customer and step per 10 minutes.
    $res = if ($Write) { 'mdewrite' } else { 'mde' }; $mdeApps = $false; try { $mdeApps = [bool](Test-AsoGdapAppReady) } catch { }
    $n = @($Tenants | Where-Object {
            $x = $_; if ($x.Source -eq 'Demo' -or ($x.Source -eq 'GDAP' -and $mdeApps)) { return $false }   # GDAP with the ALSecuro apps: approved with the app (Partner Center) - the read reports it instead
            $k = "$($x.TenantId)|$res"; if ($script:MdeAsked[$k] -and ((Get-Date) - $script:MdeAsked[$k]).TotalMinutes -lt 10) { return $false }
            try { [void](Get-AsoToken -Tenant $x -Resource $res); $false } catch { [string]$_.Exception.Message -match 'not been approved' } })
    if (-not $n.Count) { return $null }
    foreach ($x in $n) { $script:MdeAsked["$($x.TenantId)|$res"] = Get-Date }
    @{ ok = $false; needsMdeConsent = $true; mode = $(if ($Write) { 'write' } else { 'read' }); tenantIds = @($n | ForEach-Object { $_.TenantId }); error = "Defender for Endpoint is not approved $(if ($Write) { 'for changes' } else { 'for reading' }) for: $(($n | ForEach-Object { $_.DisplayName }) -join ', ')" }
}
function New-AsoNeedMde($Tenants, [switch]$Write) {
    # indicators are written with the 'Enable changes' sign-in of the customer (Defender for Endpoint resource of the same app)
    if (-not $Write) { return $null }
    $n = @($Tenants | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_ -Client GraphWrite) })
    if (-not $n.Count) { return $null }
    @{ ok = $false; needsWrite = $true; tenantIds = @($n | ForEach-Object { $_.TenantId }); names = @($n | ForEach-Object { $_.DisplayName }); scopes = @('Directory.Read.All'); missing = @(); error = "Sign in again to allow changes (Defender for Endpoint) for: $(($n | ForEach-Object { $_.DisplayName }) -join ', ')" }
}
function Api-MdeParse($Body) {
    $txt = [string]$Body.text; if (-not $txt.Trim()) { return New-AsoErr 'The file is empty.' }
    if ($txt.Length -gt 20MB) { return New-AsoErr 'The file is too large (more than 20 MB).' }
    $def = @{}; if ($Body.defaults) { foreach ($k in 'action', 'fileAction', 'severity', 'expirationDays', 'title', 'description') { $v = $Body.defaults.$k; if ($null -ne $v -and [string]$v -ne '') { $def[$k] = $v } }; if ($null -ne $Body.defaults.generateAlert) { $def['generateAlert'] = [bool]$Body.defaults.generateAlert } }
    try { $r = ConvertFrom-AsoIndicatorFile -Text $txt -Defaults $def } catch { return New-AsoErr "The file could not be read: $($_.Exception.Message)" }
    $id = [guid]::NewGuid().ToString('n'); $script:MdeImports[$id] = @{ At = Get-Date; Indicators = @($r.Valid); Name = [string]$Body.fileName }
    foreach ($k in @($script:MdeImports.Keys)) { if (((Get-Date) - $script:MdeImports[$k].At).TotalHours -gt 12) { $script:MdeImports.Remove($k) } }
    $byType = @{}; foreach ($i in $r.Valid) { $byType[[string]$i.indicatorType] = 1 + [int]$byType[[string]$i.indicatorType] }
    @{ ok = $true; id = $id; valid = @($r.Valid).Count; duplicates = $r.Duplicates; invalid = @($r.Invalid | Select-Object -First 300); invalidCount = @($r.Invalid).Count; byType = $byType
        sample = @($r.Valid | Select-Object -First 200 | ForEach-Object { [pscustomobject]@{ type = $_.indicatorType; value = $_.indicatorValue; action = $_.action; severity = $_.severity; title = $_.title; expires = [string]$_.expirationTime; alert = [bool]$_.generateAlert } }) }
}
function Api-MdeImport($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $imp = $script:MdeImports[[string]$Body.id]; if (-not $imp) { return New-AsoErr 'Pick the indicator file again (the upload expired).' }
    $dry = [bool]$Body.dry
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    $nr = New-AsoNeedMdeConsent $t; if ($nr) { return $nr }
    if (-not $dry) {
        $nw = New-AsoNeedMde $t -Write; if ($nw) { return $nw }
        $nc = New-AsoNeedMdeConsent $t -Write; if ($nc) { return $nc }
        if (-not $Body.confirmed) { return New-AsoNeedConfirm "Import $(@($imp.Indicators).Count) Defender for Endpoint indicator(s) into $($t.Count) customer(s)? Existing indicators with the same value are updated; the previous values are saved so you can undo (Undo also deletes the new ones)." }
    }
    [void](Add-AsoWebJob -Name $(if ($dry) { 'Defender indicators preview' } else { 'Import Defender indicators' }) -Arguments @{ Tenants = @($t); Ind = @($imp.Indicators); Dry = $dry; Label = "Defender for Endpoint indicators$(if ($imp.Name) { ': ' + $imp.Name })" } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                Send-AsoMessage "Reading the indicators of $($t.DisplayName)..."
                try {
                    $r = Import-AsoMdeIndicators -Tenant $t -Indicators $AsoArgs.Ind -WhatIf:([bool]$AsoArgs.Dry) -Label $AsoArgs.Label -OnProgress { param($m) Send-AsoMessage $m }
                    $res = @($r.Results); $cnt = @{}; foreach ($x in $res) { $cnt[[string]$x.Outcome] = 1 + [int]$cnt[[string]$x.Outcome] }
                    $sum = @(foreach ($k in 'Created', 'Updated', 'WhatIf', 'Unchanged', 'Failed') { if ($cnt[$k]) { "$($cnt[$k]) $(@{ Created = 'created'; Updated = 'updated'; WhatIf = 'to create / update'; Unchanged = 'already there'; Failed = 'failed' }[$k])" } }) -join ', '
                    $wouldNew = @($res | Where-Object { $_.Outcome -eq 'WhatIf' -and $_.Detail -eq 'Would create' }).Count; $wouldUpd = @($res | Where-Object { $_.Outcome -eq 'WhatIf' -and $_.Detail -ne 'Would create' }).Count
                    $oc = if ($cnt['Failed'] -and -not ($cnt['Created'] -or $cnt['Updated'])) { 'Failed' } elseif ($AsoArgs.Dry) { $(if ($wouldNew + $wouldUpd) { 'WhatIf' } else { 'Unchanged' }) } elseif ($cnt['Created']) { 'Created' } elseif ($cnt['Updated']) { 'Updated' } else { 'Unchanged' }
                    # N = the real numbers of this customer: the app counts these, not the summary row itself (failed indicators have their own rows below)
                    $nums = @{ would = ($wouldNew + $wouldUpd); done = ([int]$cnt['Created'] + [int]$cnt['Updated']); same = [int]$cnt['Unchanged'] }
                    [pscustomobject]@{ Type = 'MdeIndicators'; Name = "$(@($AsoArgs.Ind).Count) indicator(s)"; Action = 'POST /api/indicators/import'; Outcome = $oc; Detail = $(if ($AsoArgs.Dry) { "Would create $wouldNew, update $wouldUpd; $($cnt['Unchanged'] + 0) already there with the same settings" } else { $sum }); Tenant = $t.DisplayName; TenantId = $t.TenantId; Id = ''; N = $nums }
                    foreach ($x in @($res | Where-Object { $_.Outcome -eq 'Failed' } | Select-Object -First 50)) { $x }
                    foreach ($x in @($res | Where-Object { $_.Outcome -eq 'WhatIf' -and $_.Detail -ne 'Would create' } | Select-Object -First 50)) { $x }
                } catch {
                    $em = [string]$_.Exception.Message
                    [pscustomobject]@{ Type = 'MdeIndicators'; Name = "$(@($AsoArgs.Ind).Count) indicator(s)"; Action = ''; Outcome = $(if ($em -match '^MdeNotAvailable') { 'Skipped' } else { 'Failed' }); Detail = $(if ($em -match '^MdeNotAvailable') { $em -replace '^MdeNotAvailable:\s*', '' } else { Get-AsoErrText $_ }); Tenant = $t.DisplayName; TenantId = $t.TenantId; Id = '' }
                }
            }
            Stop-AsoDemo } -OnDone { param($s, $j) $script:LastApply = @($s.Output | Where-Object { $_.PSObject.Properties['Outcome'] }); Add-AsoChangeLogRun 'Defender indicators' @($s.Output) $j $null $s; Format-AsoOutcomeSummary @($s.Output) 'Indicators:' })
    @{ ok = $true }
}

function Api-History {
    $rows = foreach ($c in Get-AsoCustomers) { foreach ($rp in @(Get-AsoRestorePoints $c)) {
            $sha = [Security.Cryptography.SHA1]::Create(); $id = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$($c.TenantId)|$($rp.Name)")) | ForEach-Object { $_.ToString('x2') }); $script:HistIndex[$id] = @{ Tenant = $c; File = $rp.File; Rp = $rp }
            [pscustomobject]@{ id = $id; tenant = $c.DisplayName; tenantId = $c.TenantId; when = $rp.Created; whenUtc = $rp.CreatedUtc; what = $(if ($rp.Snapshot) { [string]$rp.Snapshot } else { 'Deployment' }); createdN = $rp.Created_n; changedN = $rp.Updated_n; deletedN = $rp.Deleted_n; status = $(if ($rp.Undone) { 'Undone' } else { 'Active' })
                items = (@($rp.Items | Select-Object -First 8) -join '; ') + $(if (@($rp.Items).Count -gt 8) { "; ... +$(@($rp.Items).Count - 8) more" } else { '' }) } } }
    @{ ok = $true; rows = @($rows | Sort-Object whenUtc -Descending) }   # 'when' is local time for reading, sorted by the UTC time
}

function Api-HistoryUndo($Body) {
    # newest first: a later deployment is undone before an earlier one that changed the same objects, so the oldest saved state is the one that stays
    $sel = @($Body.ids | ForEach-Object { $script:HistIndex[[string]$_] } | Where-Object { $_ -and -not $_.Rp.Undone } | Sort-Object { [string]$_.Rp.CreatedUtc } -Descending); if (-not $sel.Count) { return New-AsoErr 'Select deployments that are still active.' }
    $dry = [bool]$Body.dry; $tenants = @($sel | ForEach-Object { $_.Tenant } | Group-Object TenantId | ForEach-Object { $_.Group[0] })
    # a customer that was removed since the list was loaded is never touched; one undo at a time (a second window cannot undo the same restore point twice)
    $known = @{}; foreach ($c in @(Get-AsoCustomers)) { $known[[string]$c.TenantId] = $true }
    if (@($tenants | Where-Object { -not $known.ContainsKey([string]$_.TenantId) }).Count) { return New-AsoErr 'A selected customer is no longer in ALSecuro - reload the list and select again. Nothing was changed.' }
    if (-not $dry -and (Test-AsoJobRunning 'Undo deployments')) { return New-AsoErr 'An undo is already running - wait until it has finished, then reload the list. Nothing was changed.' }
    $notRun = @()
    if (-not $dry -and $Body.readyOnly) {
        $sp = Get-AsoReadySplit $tenants @($sel | ForEach-Object { $_.Rp.Types } | Select-Object -Unique)
        $why = @{}; foreach ($x in $sp.Skip) { $why[[string]$x.TenantId] = [string]$x.Reason }
        $notRun = @($sel | Where-Object { $why.ContainsKey([string]$_.Tenant.TenantId) } | ForEach-Object { [pscustomobject]@{ Type = 'Undo'; Name = [IO.Path]::GetFileName([string]$_.File); Outcome = 'Skipped'; Detail = "Not started: customer not ready - $($why[[string]$_.Tenant.TenantId])"; Tenant = [string]$_.Tenant.DisplayName; TenantId = [string]$_.Tenant.TenantId } })
        # a run that contains kinds the GDAP roles do not cover is left out as a whole (an undo cannot be done half), with the reason
        $part = @($sel | Where-Object { $k = [string]$_.Tenant.TenantId; $sp.SkipTypes.ContainsKey($k) -and @($_.Rp.Types | Where-Object { [string]$_ -in $sp.SkipTypes[$k].Types }).Count })
        $notRun += @($part | ForEach-Object { [pscustomobject]@{ Type = 'Undo'; Name = [IO.Path]::GetFileName([string]$_.File); Outcome = 'Skipped'; Detail = "Not started: $($sp.SkipTypes[[string]$_.Tenant.TenantId].Reason)"; Tenant = [string]$_.Tenant.DisplayName; TenantId = [string]$_.Tenant.TenantId } })
        $sel = @($sel | Where-Object { $_ -notin $part })
        $sel = @($sel | Where-Object { [string]$_.Tenant.TenantId -in $sp.Run }); if (-not $sel.Count) { return New-AsoErr "None of the selected customers is ready for this change. $(@($sp.Skip | Select-Object -First 3 | ForEach-Object { "$($_.Name): $($_.Reason)" }) -join ' | ') Nothing was changed." }
        $tenants = @($sel | ForEach-Object { $_.Tenant } | Group-Object TenantId | ForEach-Object { $_.Group[0] })
    }
    if (-not $dry) {
        $pg0 = Test-AsoPilotGuard $Body $tenants 'undo'; if ($pg0) { return $pg0 }
        $nw = New-AsoNeedWriteFor $tenants @($sel | ForEach-Object { $_.Rp.Types } | Select-Object -Unique); if ($nw) { return $nw }
        $cr = ($sel | ForEach-Object { $_.Rp.Created_n } | Measure-Object -Sum).Sum; $up = ($sel | ForEach-Object { $_.Rp.Updated_n } | Measure-Object -Sum).Sum; $dn = [int](($sel | ForEach-Object { $_.Rp.Deleted_n } | Measure-Object -Sum).Sum)
        if (-not (Test-AsoConfirmed $Body 'UNDO')) { return New-AsoNeedConfirm -Typed 'UNDO' "Undo $($sel.Count) deployment(s) for $($tenants.Count) customer(s)? $cr created policy / object(s) will be DELETED from the customer tenant and $up changed one(s) reverted to their previous values.$(if ($dn) { " $dn deleted item(s) are restored where Microsoft allows it (users and Microsoft 365 groups from the recycle bin, policies recreated without assignments)." }) Anything changed or assigned in the meantime on those objects is lost." }
    }
    [void](Add-AsoWebJob -Name $(if ($dry) { 'Undo preview' } else { 'Undo deployments' }) -Arguments @{ Sel = @($sel | ForEach-Object { @{ T = $_.Tenant; F = $_.File } }); Dry = $dry; NotRun = $notRun } -Script {
            foreach ($x in @($AsoArgs.NotRun)) { $x }
            $halt = New-AsoRunHalt; $uI = 0; $uN = @($AsoArgs.Sel).Count
            foreach ($x in @($AsoArgs.Sel)) {
                $t = $x.T; $uI++
                Send-AsoMessage ("PROGRESS|{0}|{1}: {2} run {3} of {4}" -f [int](100 * ($uI - 1) / [math]::Max(1, $uN)), [string]$t.DisplayName, $(if ($AsoArgs.Dry) { 'checking what an undo would do -' } else { 'taking back' }), $uI, $uN)
                if ($halt.Halt) { [pscustomobject]@{ Type = 'Undo'; Name = [IO.Path]::GetFileName($x.F); Outcome = 'Skipped'; Detail = 'Not started: the run was stopped because 3 customers in a row failed completely.'; Tenant = $t.DisplayName; TenantId = $t.TenantId }; continue }
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                $ur = @()
                try { $ur = @(foreach ($r in @(Undo-AsoCloneApply -Tenant $t -RestorePointFile $x.F -WhatIf:([bool]$AsoArgs.Dry))) { $r | Add-Member -NotePropertyName Tenant -NotePropertyValue $t.DisplayName -Force; $r | Add-Member -NotePropertyName TenantId -NotePropertyValue $t.TenantId -Force; $r }) }
                catch { $ur = @([pscustomobject]@{ Type = 'Undo'; Name = [IO.Path]::GetFileName($x.F); Outcome = 'Failed'; Detail = (Get-AsoErrText $_); Tenant = $t.DisplayName; TenantId = $t.TenantId }) }
                if (-not $AsoArgs.Dry) { Step-AsoRunHalt $halt ([string]$t.TenantId) $ur }
                $ur
            }
            Stop-AsoDemo } -OnDone { param($s, $j) $script:LastApply = @($s.Output | Where-Object { $_.PSObject.Properties['Outcome'] }); if (-not $j.Arguments.Dry) { Set-AsoPilotDone 'undo' @($s.Output) }; Add-AsoChangeLogRun 'Undo' @($s.Output) $j $null $s; Format-AsoOutcomeSummary @($s.Output) 'Undo:' })
    @{ ok = $true }
}


function Api-Vulns {
    $cust = New-Object System.Collections.Generic.List[object]; $cves = @{}; $soft = @{}; $dev = New-Object System.Collections.Generic.List[object]
    foreach ($c in Get-AsoCustomers) {
        $r = Get-AsoResult $c.TenantId 'Vulnerabilities'
        if (-not $r) { $cust.Add([pscustomobject]@{ tenantId = $c.TenantId; name = $c.DisplayName; state = 'Not assessed yet'; critical = $null; high = $null; medium = $null; exploitable = $null; exposedDevices = $null; devicesCritical = $null; updated = '' }); continue }
        $k = Get-AsoKpiMap $r
        if ($r.Status -eq 'Unavailable') { $cust.Add([pscustomobject]@{ tenantId = $c.TenantId; name = $c.DisplayName; state = $(if (@($r.Notes).Count) { [string]@($r.Notes)[0] } else { 'No Defender vulnerability data (skipped)' }); critical = $null; high = $null; medium = $null; exploitable = $null; exposedDevices = $null; devicesCritical = $null; updated = $r.GeneratedUtc }); continue }
        $cust.Add([pscustomobject]@{ tenantId = $c.TenantId; name = $c.DisplayName; state = 'OK'; critical = $k['critical']; high = $k['high']; medium = $k['medium']; exploitable = $k['exploitable']; exposedDevices = $k['exposedDevices']; devicesCritical = $k['devicesCritical']; updated = $r.GeneratedUtc })
        foreach ($t in @($r.Tables)) {
            foreach ($row in @($t.Rows)) {
                switch ($t.Id) {
                    'cves' { $key = [string]$row.CveId; if (-not $cves.ContainsKey($key)) { $cves[$key] = [pscustomobject]@{ cve = $key; severity = $row.Severity; cvss = $row.CvssScore; exploit = $row.IsExploitAvailable; customers = 0; devices = 0; software = $row.Software; description = $row.VulnerabilityDescription } }; $cves[$key].customers++; $cves[$key].devices += [int]$row.ExposedDevices }
                    'software' { $key = "$($row.SoftwareVendor)|$($row.SoftwareName)"; if (-not $soft.ContainsKey($key)) { $soft[$key] = [pscustomobject]@{ software = $row.SoftwareName; vendor = $row.SoftwareVendor; critical = 0; high = 0; devices = 0; customers = 0 } }; $soft[$key].critical += [int]$row.CriticalCves; $soft[$key].high += [int]$row.HighCves; $soft[$key].devices += [int]$row.Devices; $soft[$key].customers++ }
                    'devices' { $dev.Add([pscustomobject]@{ tenant = $c.DisplayName; tenantId = $c.TenantId; device = $row.DeviceName; os = $row.OSPlatform; critical = [int]$row.CriticalCves; high = [int]$row.HighCves }) }
                }
            }
        }
    }
    $okc = @($cust | Where-Object { $_.state -eq 'OK' })
    @{ ok = $true; totals = @{ customers = $cust.Count; withData = $okc.Count; critical = [int](($okc | Measure-Object critical -Sum).Sum); high = [int](($okc | Measure-Object high -Sum).Sum); exploitable = [int](($okc | Measure-Object exploitable -Sum).Sum); exposedDevices = [int](($okc | Measure-Object exposedDevices -Sum).Sum); devicesCritical = [int](($okc | Measure-Object devicesCritical -Sum).Sum) }
        customers = @($cust | Sort-Object @{e = { -[int]$_.critical } }, @{e = { -[int]$_.high } }); cves = @($cves.Values | Sort-Object @{e = { if ($_.exploit -eq 'Yes') { 0 } else { 1 } } }, @{e = { -[double]$_.cvss } } | Select-Object -First 300)
        software = @($soft.Values | Sort-Object @{e = { -$_.critical } }, @{e = { -$_.high } } | Select-Object -First 60); devices = @($dev | Sort-Object @{e = { -$_.critical } }, @{e = { -$_.high } } | Select-Object -First 100) }
}

function Api-Owners {
    # Who owns which enterprise app, across customers (apps WITH owners first-class: this is what an MSP needs to know).
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($c in Get-AsoCustomers) {
        $r = Get-AsoResult $c.TenantId 'EnterpriseApps'; if (-not $r) { continue }
        $t = @($r.Tables | Where-Object { $_.Id -eq 'ownersummary' })[0]
        foreach ($row in @($t.Rows)) { $o = [ordered]@{ tenant = $c.DisplayName }; foreach ($p in $row.PSObject.Properties) { $o[[string]$p.Name] = $p.Value }; $out.Add([pscustomobject]$o) }
    }
    @{ ok = $true; rows = $out.ToArray() }
}

function Api-Library {
    $rows = New-Object System.Collections.Generic.List[object]; $stat = @{}; foreach ($s in Get-AsoPolicySourceStatus) { $stat[$s.Id] = $s }
    foreach ($f in Get-AsoPackageFamilies) {
        $src = Get-AsoPolicySources | Where-Object { $_.id -eq $f.source } | Select-Object -First 1; $content = if ($src) { Get-AsoSourceContent $src } else { $null }
        foreach ($t in $f.tiers.PSObject.Properties) {
            $n = $null; $dep = $null
            if ($content) {
                # same rule as the package builder: only JSON files in recognised policy folders, without migration tables / manifests / *_Settings.json
                $p = Join-Path $content ([string]$t.Value)
                if (Test-Path $p) {
                    $pt = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/package-types.json'); $files = New-Object System.Collections.Generic.List[object]
                    foreach ($dir in @(Get-ChildItem $p -Recurse -Directory | Where-Object { $pt.types.PSObject.Properties.Name -contains $_.Name })) {
                        $cfgT = $pt.types.($dir.Name)
                        foreach ($jf in Get-ChildItem $dir.FullName -Filter *.json -File) { if ($jf.Name -in 'MigrationTable.json', 'build-manifest.json' -or $jf.Name -like '*_Settings.json') { continue }; $files.Add([pscustomobject]@{ Unsupported = [bool]$cfgT.unsupported }) }
                    }
                    $n = $files.Count; $dep = @($files | Where-Object { -not $_.Unsupported }).Count
                }
            }
            $st = $stat[[string]$f.source]
            $rows.Add([pscustomobject]@{ k = "$($f.id)|$($t.Name)"; family = $f.id; title = [string]$f.title; tier = $t.Name; policies = $n; deployable = $dep; repo = $(if ($src) { [string]$src.repo } else { '' }); version = $(if ($st) { $st.Commit } else { '' }); synced = $(if ($st) { $st.Cached } else { '' }) })
        }
    }
    @{ ok = $true; rows = $rows.ToArray(); text = $script:SyncText }
}

function Api-AzureCheck($Body) {
    $t = @(Get-AsoTenantsFromBody $Body -AllIfEmpty | Where-Object { $_.Source -ne 'Demo' }); if (-not $t.Count) { return New-AsoErr 'No customers to check.' }
    [void](Add-AsoWebJob -Name 'Azure subscriptions check' -Arguments @{ Tenants = @($t); All = -not @($Body.tenantIds | Where-Object { $_ }).Count } -Script { foreach ($t in @($AsoArgs.Tenants)) { $r = Invoke-AsoAzurePrecheck -Tenant $t -Force -NoPrompt:([bool]$AsoArgs.All); Send-AsoMessage "$($t.DisplayName): $(if ($r.Count -ge 0) { "$($r.Count) subscription(s)" } else { $r.Error })" } } -OnDone { param($s) 'Azure check finished - customers without subscriptions are skipped automatically.' })
    @{ ok = $true }
}

function Api-Alerts($Query) {
    # All alerts of the last 30 days (Defender XDR + Microsoft Defender for Cloud); the page filters them like the Defender portal.
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($c in Get-AsoCustomers) {
        $r = Get-AsoResult $c.TenantId 'SecurityAlerts'
        $tbl = if ($r) { @($r.Tables | Where-Object { $_.Id -eq 'alerts' })[0] } else { $null }
        if ($tbl) {
            foreach ($a in @($tbl.Rows)) {
                $rows.Add([pscustomobject]@{ tenant = $c.DisplayName; tenantId = $c.TenantId; severity = [string]$a.Severity; status = [string]$a.Status; title = [string]$a.Title; source = [string]$a.Source; detectionSource = [string]$a.DetectionSource; category = [string]$a.Category
                        created = [string]$a.Created; ageHours = $a.AgeHours; assignedTo = [string]$a.AssignedTo; classification = [string]$a.Classification; determination = [string]$a.Determination; threat = [string]$a.ThreatName; mitre = [string]$a.Mitre
                        tags = [string]$a.Tags; assets = [string]$a.Assets; incidentId = [string]$a.IncidentId; link = [string]$a.Link; open = [bool]$a.Open })
            }
        }
        $az = Get-AsoResult $c.TenantId 'AzureBaseline'
        $at = if ($az) { @($az.Tables | Where-Object { $_.Id -eq 'mdcalerts' })[0] } else { $null }
        if ($at) {
            foreach ($m in @($at.Rows)) {
                $st = [string]$m.Status; $isOpen = $st -notin 'Dismissed', 'Resolved'
                $sevLow = ([string]$m.Severity).ToLowerInvariant()
                $ageH = 0; try { if ($m.Time) { $ageH = [math]::Max(0, [int][math]::Round(((Get-Date).ToUniversalTime() - ([datetime]$m.Time).ToUniversalTime()).TotalHours)) } } catch { $ageH = 0 }
                $rows.Add([pscustomobject]@{ tenant = $c.DisplayName; tenantId = $c.TenantId; severity = $sevLow; status = $(if ($isOpen) { 'new' } else { 'resolved' }); title = [string]$m.Alert; source = 'microsoftDefenderForCloud'; detectionSource = $(if ($m.PSObject.Properties['Product'] -and $m.Product) { [string]$m.Product } else { 'Microsoft Defender for Cloud' }); category = $(if ($m.PSObject.Properties['Intent'] -and $m.Intent) { [string]$m.Intent } else { 'CloudSecurity' })
                        created = [string]$m.Time; ageHours = $ageH; assignedTo = ''; classification = ''; determination = ''; threat = $(if ($m.PSObject.Properties['AlertType']) { [string]$m.AlertType } else { '' }); mitre = ''
                        tags = 'Azure'; assets = (@($m.Subscription, $m.Entity | Where-Object { $_ }) -join ' / '); incidentId = $(if ($m.PSObject.Properties['AlertId']) { [string]$m.AlertId } else { '' }); link = "https://portal.azure.com/$($c.TenantId)/#view/Microsoft_Azure_Security/SecurityMenuBlade/~/7"; open = $isOpen })
            }
        }
    }
    $mode = [string]$Query['filter']
    $all = @($rows | Sort-Object @{e = { switch ([string]$_.severity) { 'critical' { 0 } 'high' { 1 } 'medium' { 2 } 'low' { 3 } 'informational' { 4 } default { 5 } } } }, @{e = { [int]$_.ageHours } })
    $f = if ($mode -eq 'open') { @($all | Where-Object { $_.open }) } elseif ($mode -eq 'high') { @($all | Where-Object { $_.open -and $_.severity -in 'high', 'critical' }) } else { $all }
    $hi = @($rows | Where-Object { $_.open -and $_.severity -in 'high', 'critical' }).Count
    @{ ok = $true; rows = @($f | Select-Object -First 5000); open = @($rows | Where-Object open).Count; high = $hi; total = $rows.Count; customers = @($rows | Select-Object -ExpandProperty tenant -Unique).Count }
}
function Api-AlertsRefresh($Body) {
    $t = @(Get-AsoTenantsFromBody $Body -AllIfEmpty | Where-Object { $_.Source -eq 'Demo' -or (Test-AsoSignedIn -Tenant $_) } | Where-Object { $_.Source -eq 'Demo' -or -not @(Get-AsoMissingScopes -Tenant $_ -Needed (Get-AsoReadScopesFor @('SecurityAlerts'))).Count }); if (-not $t.Count) { return New-AsoErr 'No signed-in customers with the Defender alerts permission (run an assessment and approve the permissions first).' }
    [void](Add-AsoWebJob -Name 'Refresh Defender alerts' -Arguments @{ Tenants = @($t) } -Script {
            $cfg = Get-AsoConfig
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                Send-AsoMessage "Alerts: $($t.DisplayName)"
                try { New-AsoTenantOutcome $t @(Invoke-AsoTenantAssessment -Tenant $t -Assessments @('SecurityAlerts') -Config $cfg) } catch { New-AsoTenantOutcome $t @() ([string]$_.Exception.Message); Write-AsoLog "Alerts failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR' }
            }
            Stop-AsoDemo } -OnDone { param($s) 'Alerts refreshed.' })
    @{ ok = $true }
}

function Api-Import($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $n = 0
    foreach ($c in $t) { $r = switch ([string]$Body.kind) { 'azure' { Import-AsoAzureReport -Tenant $c } }; if ($r) { $n++ } }
    @{ ok = $true; message = "Imported $n of $($t.Count) report(s). Open the Dashboard to see them." }
}

function Get-AsoAzureFindingItems([string]$TenantId, [string]$ControlId, $Meta) {
    # the NonCompliant resources of one control from the latest imported audit (what the resource selector shows and what the API accepts as a selection)
    $r = Get-AsoResult $TenantId 'AzureBaseline'; if (-not $r) { return }
    $tb = @($r.Tables | Where-Object { $_.Id -eq 'findings' })[0]; if (-not $tb) { return }
    foreach ($f in @($tb.Rows | Where-Object { [string]$_.ControlId -eq $ControlId -and [string]$_.Status -eq 'NonCompliant' -and [string]$_.ResourceId } | Select-Object -First 500)) {
        $rid = [string]$f.ResourceId; $sub = ''; $subLabel = ''
        if ($Meta.subItems -and $rid -match '/pricings/([A-Za-z0-9]+)$') { $sub = $Matches[1]; $sl = $Meta.subItems.$sub; $subLabel = $(if ($sl) { [string]$sl.label } else { "Defender plan $sub" }) }
        [pscustomobject]@{ resourceId = $rid; name = [string]$f.ResourceName; resourceGroup = [string]$f.ResourceGroup; subscriptionId = [string]$f.SubscriptionId; subscription = [string]$f.SubscriptionName; current = [string]$f.CurrentValue; expected = [string]$f.ExpectedValue; sub = $sub; subLabel = $subLabel }
    }
}
function Resolve-AsoAzureSelection([string]$TenantId, [string[]]$Controls, $Selection, [hashtable]$Inputs, [bool]$WhatIf) {
    # Validates the resources the operator chose per control against the customer's own NonCompliant findings (anything else is rejected) and drops fixes
    # that have nothing selected or lack a required value. Returns controls to run, 'CONTROL|resourceId' entries for the toolkit, and plain-language skip messages.
    $meta = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/azure-remediation-controls.json')
    $run = @(); $selected = @(); $skipped = @()
    foreach ($ctl in @($Controls)) {
        $cm = $meta.controls.$ctl
        if (-not $cm -or -not $cm.items) { $run += $ctl; continue }
        $allowed = @{}; foreach ($it in @(Get-AsoAzureFindingItems $TenantId $ctl $cm)) { $allowed[$it.resourceId.ToLowerInvariant()] = $it }
        $want = @(); if ($Selection -and $Selection.$ctl) { $want = @(@($Selection.$ctl) | ForEach-Object { [string]$_ } | Where-Object { $_ }) }
        $bad = @($want | Where-Object { -not $allowed.ContainsKey($_.ToLowerInvariant()) })
        if ($bad.Count) { return @{ error = "$ctl`: $($bad.Count) selected resource(s) are not failing resources of this customer - nothing was started." } }
        $ok = @(); foreach ($rid in ($want | Select-Object -Unique)) {
            $it = $allowed[$rid.ToLowerInvariant()]
            $need = @($cm.needs); if ($it.sub -and $cm.subItems -and $cm.subItems.($it.sub)) { $need += @($cm.subItems.($it.sub).needs) }
            if (-not $WhatIf -and $need -contains 'vmPlan' -and -not $Inputs['vmPlan']) { $skipped += "$ctl $($it.subLabel): no plan chosen - skipped."; continue }
            if ($need -contains 'retentionDays') {
                $d = 0; if ($Inputs['retentionDays'] -and -not [int]::TryParse([string]$Inputs['retentionDays'], [ref]$d)) { return @{ error = "$ctl`: retention must be a whole number of days." } }
                if ($Inputs['retentionDays'] -and ($d -lt [int]$meta.inputs.retentionDays.min -or $d -gt [int]$meta.inputs.retentionDays.max)) { return @{ error = "$ctl`: retention must be between $($meta.inputs.retentionDays.min) and $($meta.inputs.retentionDays.max) days." } }
            }
            $ok += $rid
        }
        if (-not $ok.Count) { $skipped += "$ctl`: no resource selected - skipped."; continue }
        $run += $ctl; $selected += @($ok | ForEach-Object { "$ctl|$_" })
    }
    @{ controls = $run; selected = $selected; skipped = $skipped; error = '' }
}
function Get-AsoAzurePlanRows([string[]]$Ids) {
    # Failing controls of the latest Azure baseline audit of the chosen customers (what Azure remediation can work on)
    $meta = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/azure-remediation-controls.json')
                $rows = @(); foreach ($id in @($Ids | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })) {
                $c = Get-AsoCustomer $id; if (-not $c) { continue }; $r = Get-AsoResult $id 'AzureBaseline'; if (-not $r) { continue }
                $tb = @($r.Tables | Where-Object { $_.Id -eq 'bycontrol' })[0]; if (-not $tb) { continue }
                foreach ($x in @($tb.Rows)) {
                    $cm = $meta.controls.([string]$x.ControlId)
                    # the failing resources (and, for aggregated controls, their sub-items) come from the finding itself - never from a fixed fix per control id
                    $items = @(); if ($cm -and $cm.items) { $items = @(Get-AsoAzureFindingItems $id ([string]$x.ControlId) $cm) }
                    $check = [string]$x.ControlName
                    if ($cm -and $cm.subItems -and $items.Count) { $check = 'Defender for Cloud coverage: ' + ((@($items | ForEach-Object { $_.subLabel } | Select-Object -Unique)) -join ', ') }
                    $rows += [pscustomobject]@{ id = "$id|$($x.ControlId)"; tenantId = $id; tenant = $c.DisplayName; controlId = [string]$x.ControlId; check = $check; area = [string]$x.Area; severity = [string]$x.Severity; resources = [int]$x.Resources; auto = ([string]$x.AutoRemediable -in 'True', 'Yes', 'true'); impact = [string]$x.Impact; hint = [string]$x.Hint; change = [string]$cm.change; needs = @($cm.needs | Where-Object { $_ }); hasItems = [bool]($cm -and $cm.items); items = $items; subItems = $(if ($cm -and $cm.subItems) { $cm.subItems } else { $null }) }
                }
            }
    $rows
}

function Get-AsoAzurePlanTenants([string[]]$Ids) {
    # one line per chosen customer: is there an audit, how old, and why nothing can be fixed automatically
    foreach ($id in $Ids) {
        $c = Get-AsoCustomer $id; if (-not $c) { continue }; $r = Get-AsoResult $id 'AzureBaseline'
        $tb = if ($r) { @($r.Tables | Where-Object { $_.Id -eq 'bycontrol' })[0] } else { $null }
        $all = @(if ($tb) { $tb.Rows }); $auto = @($all | Where-Object { [string]$_.AutoRemediable -in 'True', 'Yes', 'true' })
        $why = if (-not $r) { $(if ($c.AzureMessage) { [string]$c.AzureMessage } elseif ($c.AzureCheckedUtc -and [int]$c.AzureSubCount -eq 0) { 'No Azure subscriptions.' } else { 'No Azure baseline audit yet - it runs with the next assessment once Azure is connected.' }) }
               elseif (-not $all.Count) { 'All Azure baseline controls pass - nothing to fix.' }
               elseif (-not $auto.Count) { "$($all.Count) failing control(s), none can be fixed automatically - see the Azure report for how to fix them by hand." } else { '' }
        $pp = $null; try { $pp = Get-AsoTenantProfileFromResult $c } catch { }
        [pscustomobject]@{ tenantId = $id; name = $c.DisplayName; plans = $(if ($pp) { Format-AsoCloudPlans $pp.CloudPlans } else { Format-AsoCloudPlans $null }); audited = $(if ($r) { [string]$r.GeneratedUtc } else { '' }); failing = $all.Count; auto = $auto.Count; manual = $all.Count - $auto.Count; why = $why; access = [string]$c.AzureAccess; audit = (Get-AsoAzureAuditStatus $c); running = [bool]($script:ConsoleCurTitle -eq "Azure baseline - $($c.DisplayName)") }
    }
}
$script:AzureRemStart = @{}; $script:AzureRemPlan = @{}; $script:AzureRbErr = @{}; $script:AzureRbWhatIf = @{}
function Test-AsoAzureRunReady($Tenant, [string]$Kind, [bool]$WhatIf) {
    # the checks that must fail at once (not after waiting in the job queue): files, audit / snapshot present
    $ready = Get-AsoAzureRemediationReadiness; if (-not $ready.Ready) { return "Azure remediation needs these files in vendor/azure: $($ready.Missing -join ', ')" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    if ($Kind -eq 'rem' -and -not (Get-ChildItem $out -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue)) { return 'There is no Azure baseline audit for this customer yet - run an assessment first.' }
    if ($Kind -eq 'rb' -and -not (Get-ChildItem $out -Filter 'RemediationSnapshot_*.json' -ErrorAction SilentlyContinue)) { return 'There is nothing to roll back: no Azure remediation snapshot was found for this customer.' }
    ''
}
function Test-AsoAzureRunBusy([string]$TenantId) {
    $n = [string]$script:AzureRunJob[$TenantId]; [bool]($n -and (Test-AsoJobRunning $n))
}
$script:AzureRunJob = @{}
function Start-AsoAzureRunJob($Tenant, [string]$Kind, [hashtable]$RunArgs) {
    # Azure remediation / rollback per customer as a normal background job: at most a few run at the same time (job queue), the token is taken when the run really starts,
    # and after a real change the Azure baseline is audited again so the findings, the dashboard and this list show the new state.
    $lf = if ($Kind -eq 'rem') { Get-AsoAzureRemediationLog $Tenant } else { Get-AsoAzureRollbackLog $Tenant }
    if (Test-Path -LiteralPath $lf) { Remove-Item -LiteralPath $lf -Force -ErrorAction SilentlyContinue }   # never show the previous run while this one waits in line
    $w = [bool]$RunArgs.WhatIf; $tid = [string]$Tenant.TenantId
    $name = "Azure $(if ($Kind -eq 'rem') { 'remediation' } else { 'rollback' })$(if ($w) { ' preview' }) - $($Tenant.DisplayName)"
    $script:AzureRunJob[$tid] = $name
    $done = [scriptblock]::Create(@"
param(`$s)
`$k = '$Kind'; `$tid = '$tid'; `$w = `$$w
Add-AsoAzureChangeLog `$tid `$k `$w `$s `$null
if (`$s.Failed) { `$m = [string]`$s.Error; if (`$k -eq 'rem') { if (`$script:AzureRemPlan[`$tid]) { `$script:AzureRemPlan[`$tid].error = `$m } } else { `$script:AzureRbErr[`$tid] = `$m }; return '' }
if (`$k -eq 'rb' -and -not `$w) { `$rr = @(`$s.Output | Where-Object { `$_ -and `$_.PSObject.Properties['RolledBack'] }) | Select-Object -Last 1; if (`$rr -and -not `$rr.Ok) { `$script:AzureRbErr[`$tid] = 'DONE:' + `$(if (`$rr.Text) { `$rr.Text } else { "`$(`$rr.Failed) item(s) could not be rolled back (`$(`$rr.RolledBack) were). The snapshot is kept, so you can try again." }) } }
if (-not `$w) { `$c = Get-AsoCustomer `$tid; if (`$c) { Add-AsoAzureAuditTask `$c @() } }
if (`$w) { 'Preview finished - nothing was changed.' } else { 'Finished - the Azure baseline is audited again so the findings show the new state.' }
"@)
    [void](Add-AsoWebJob -Name $name -Arguments @{ T = $Tenant; K = $Kind; A = $RunArgs } -Script {
            $a = $AsoArgs.A
            $t0 = Get-Date
            $p = if ($AsoArgs.K -eq 'rem') { Start-AsoAzureRemediation -Tenant $AsoArgs.T @a } else { Start-AsoAzureRollback -Tenant $AsoArgs.T @a }
            # a hung Azure process never blocks this customer for ever: after 3 hours it is stopped and the run reported as failed
            if ($p -and -not $p.WaitForExit(3 * 3600 * 1000)) { try { $p.Kill($true) } catch { }; throw 'The Azure process did not finish within 3 hours and was stopped. Check the output, then run it again.' }
            if ($AsoArgs.K -eq 'rb' -and -not $a.WhatIf) { Complete-AsoAzureRollback -Tenant $AsoArgs.T -Snapshot ([string]$p.AsoSnapshot) -Since $t0 }
        } -OnDone $done)
}
function Api-Azure($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $what = [string]$Body.what; $whatIf = [bool]$Body.whatIf
    $subs = @(([string]$Body.subs -split '[,;\s]+') | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })
    if ($what -in 'Remediate', 'Rollback' -and -not $whatIf) { $pg = Test-AsoProtectedGuard $t; if ($pg) { return $pg } }
    if ($what -eq 'Rollback' -and -not $whatIf -and -not (Test-AsoConfirmed $Body 'UNDO')) { return New-AsoNeedConfirm -Typed 'UNDO' "Roll back the last Azure remediation of: $(($t | ForEach-Object { $_.DisplayName }) -join ', ')? The resources are put back to their saved values (changes since then are overwritten)." }
    $ctlSel = @($Body.controls | Where-Object { $_ -match '^[A-Z]{2,4}-\d{2}$' }); $risky = @()
    if ($what -eq 'Remediate') {
        if (-not $ctlSel.Count) { return New-AsoErr 'Tick at least one control to remediate.' }
        $risky = @(Get-AsoAzurePlanRows @($t | ForEach-Object { $_.TenantId }) | Where-Object { $_.controlId -in $ctlSel -and [string]$_.impact -in 'HighImpact', 'Irreversible', 'Paid' } | ForEach-Object { "$($_.controlId) ($($_.impact))" } | Select-Object -Unique)
        if (-not $whatIf -and $risky.Count -and -not (Test-AsoConfirmed $Body 'YES')) { return New-AsoNeedConfirm -Typed 'YES' "These changes are high-impact, irreversible or paid: $($risky -join ', '). They change Azure resources of $(($t | ForEach-Object { $_.DisplayName }) -join ', '). The previous values are saved in a rollback snapshot where the change can be reversed." }
        if (-not $whatIf -and -not $risky.Count -and -not $Body.confirmed) { return New-AsoNeedConfirm "Apply $($ctlSel.Count) Azure control(s) to: $(($t | ForEach-Object { $_.DisplayName }) -join ', ')? The previous values are saved in a rollback snapshot, so Undo / Delete > Undo > Azure remediation can put them back (controls marked irreversible cannot be rolled back)." }
    }
    if ($what -in 'Remediate', 'Rollback' -and -not $whatIf) { $nw = @($t | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_ -Client ArmWrite) }); if ($nw.Count) { return @{ ok = $false; needsAzureWrite = $true; tenantIds = @($nw | ForEach-Object { $_.TenantId }); error = "Sign in for Azure changes: $(($nw | ForEach-Object { $_.DisplayName }) -join ', ')" } } }
    if ($what -in 'Remediate', 'Rollback') {
        # one Azure remediation / rollback (preview or real) per customer at a time: the run log, the review file and the rollback snapshot are per customer
        $busy = @($t | Where-Object { Test-AsoAzureRunBusy ([string]$_.TenantId) })
        if ($busy.Count) { return New-AsoErr "An Azure remediation or rollback is still running for: $(($busy | ForEach-Object { $_.DisplayName }) -join ', '). Wait until it has finished (Jobs), then start the next one." }
    }
    if ($what -eq 'Remediate') { foreach ($c0 in $t) { $script:AzureRemStart.Remove([string]$c0.TenantId); $script:AzureRemPlan.Remove([string]$c0.TenantId) } }   # a customer without ticked fixes in THIS run never shows the previous run
    $azErrs = @()
    foreach ($c in $t) {
        $tt = $c; $s = $subs; $w = $whatIf
        switch ($what) {
            'Audit' { Add-AsoAzureAuditTask $tt $s }
            'Remediate' {
                $ctlT = $ctlSel; if ($Body.controlsByTenant -and $Body.controlsByTenant.([string]$tt.TenantId)) { $ctlT = @(@($Body.controlsByTenant.([string]$tt.TenantId)) | Where-Object { $_ -match '^[A-Z]{2,4}-\d{2}$' }) }
                $inp = @{}; $per = $null; if ($Body.inputsByTenant) { $per = $Body.inputsByTenant.([string]$tt.TenantId) }
                if (-not $ctlT.Count) { continue }
                foreach ($k in 'logDest', 'la', 'flow', 'email', 'vmPlan', 'retentionDays') { if ($per -and $per.$k) { $inp[$k] = [string]$per.$k } elseif ($Body.inputs -and $Body.inputs.$k) { $inp[$k] = [string]$Body.inputs.$k } }
                $selRes = Resolve-AsoAzureSelection ([string]$tt.TenantId) $ctlT $(if ($Body.resourcesByTenant) { $Body.resourcesByTenant.([string]$tt.TenantId) } else { $null }) $inp $w
                if ($selRes.error) { $azErrs += "$($tt.DisplayName): $($selRes.error)"; continue }
                $ctlT = @($selRes.controls)
                if (-not $ctlT.Count) { $azErrs += "$($tt.DisplayName): $($selRes.skipped -join ' ')".Trim(); continue }
                $script:AzureRemStart[$tt.TenantId] = Get-Date; $script:AzureRemPlan[$tt.TenantId] = @{ controls = $ctlT; whatIf = $w; skipped = @($selRes.skipped) }
                if ($tt.Source -eq 'Demo') { continue }
                $pre = Test-AsoAzureRunReady $tt 'rem' $w; if ($pre) { $script:AzureRemPlan[$tt.TenantId].error = $pre; $azErrs += "$($tt.DisplayName): $pre"; continue }
                Start-AsoAzureRunJob $tt 'rem' @{ WhatIf = $w; ControlIds = @($ctlT); SelectedResources = @($selRes.selected); Inputs = $inp; ConfirmHighImpact = ($risky.Count -gt 0 -and -not $w) } }
            'Rollback' { $script:AzureRemStart["$($tt.TenantId)|rb"] = Get-Date; $script:AzureRbErr.Remove([string]$tt.TenantId); $script:AzureRbWhatIf[[string]$tt.TenantId] = $w; if ($tt.Source -eq 'Demo') { continue }
                $pre = Test-AsoAzureRunReady $tt 'rb' $w; if ($pre) { $script:AzureRbErr[[string]$tt.TenantId] = $pre; $azErrs += "$($tt.DisplayName): $pre"; continue }
                Start-AsoAzureRunJob $tt 'rb' @{ WhatIf = $w } }
            default { return New-AsoErr 'Unknown Azure action.' }
        }
        if ($subs.Count) { [void](Set-AsoCustomer -TenantId $c.TenantId -AzureSubscriptionIds $subs) }
    }
    if ($azErrs.Count -and $azErrs.Count -ge $t.Count) { return New-AsoErr ($azErrs -join ' | ') }
    @{ ok = $true; errors = $azErrs; tenantIds = @($t | ForEach-Object { [string]$_.TenantId } | Where-Object { $(if ($what -eq 'Rollback') { $script:AzureRemStart.ContainsKey("$_|rb") } else { $script:AzureRemStart.ContainsKey($_) }) }); message = $(if ($azErrs.Count) { 'Not started for: ' + ($azErrs -join ' | ') + '. ' } else { '' }) + $(if ($what -eq 'Remediate') { "Azure remediation $(if ($whatIf) { 'preview' } else { 'run' }) started in the background for $($t.Count) customer(s)." } elseif ($what -eq 'Rollback') { "Azure rollback $(if ($whatIf) { 'preview' } else { 'run' }) started in the background." } else { "$($t.Count) console(s) queued." }) }
}

function Invoke-AsoAfterSignIn([string[]]$TenantIds) {
    # Exchange / Purview reports that said "not signed in" are read again as soon as the Exchange / Purview sign-in exists (server thread, queued like any assessment)
    $t = @($TenantIds | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { Get-AsoCustomer $_ } | Where-Object { $_ -and $_.Source -ne 'Demo' -and (Get-AsoIppsSessionKey $_) } | Where-Object {
            # a customer never assessed gets Exchange and Purview in its first full (automatic) assessment - reading them here too was double work
            Test-Path -LiteralPath (Join-Path (Join-Path (Get-AsoSubDir 'tenants') ([string]$_.TenantId).ToLowerInvariant()) 'TenantSettings.json') } | Where-Object {
            $c = $_; @('Exchange', 'Purview' | Where-Object { $r = Get-AsoResult $c.TenantId $_; -not $r -or $r.Status -eq 'Unavailable' }).Count })
    if (-not $t.Count) { return }
    Write-AsoLog "Exchange / Purview connected - reading the Exchange and Purview reports again for: $(($t | ForEach-Object { $_.DisplayName }) -join ', ')"
    try { [void](Api-Assess @{ tenantIds = @($t | ForEach-Object { $_.TenantId }); ids = @('Exchange', 'Purview'); skipSignedOut = $true; limitToGranted = $true }) } catch { Write-AsoLog "Exchange / Purview refresh after sign-in: $($_.Exception.Message)" 'WARN' }
}
function Api-AzureTargets($Query) {
    # the customer's Log Analytics workspaces and storage accounts (picked instead of typing ARM ids) - read in the background
    $t = @(@(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' }) | ForEach-Object { Get-AsoCustomer $_ } | Where-Object { $_ })
    Start-AsoAsync 'Azure targets' { foreach ($c in @($AsoArgs.Tenants)) { Get-AsoAzureTargetsFor $c } } @{ Tenants = @($t) }
}
function Get-AsoPurviewObjectName([string]$Area, [string]$Name) {
    # display name of a step in the Purview baseline run -> the object name it creates (fixed names, see Purview.ps1)
    $map = @{ 'Public' = 'BP-ALSO-Public'; 'General' = 'BP-ALSO-General'; 'Confidential' = 'BP-ALSO-Confidential'; 'Highly Confidential' = 'BP-ALSO-Highly-Confidential'; 'ALSO label policy' = 'BP-ALSO-Label-Policy'
        'Financial and national ID data' = 'BP-ALSO-DLP-Rule-Financial-and-ID'; 'Mail 7 years' = 'BP-ALSO-Retention-Mail-7y'; 'Mail 7 years - keep' = 'BP-ALSO-Retention-Mail-7y-Rule' }
    if ($map.ContainsKey($Name)) { return $map[$Name] }; $Name
}
function Add-AsoPurviewUndoRecord([string]$TenantId, [string[]]$Removed = @(), [string[]]$Failed = @()) {
    # Undo of a Purview baseline: remembered next to the deployments (purview-deploys.json), so the Undo page shows the row as undone and a later deployment as active again
    $rec = Join-Path (Get-AsoTenantDir $TenantId) 'purview-deploys.json'; if (-not (Test-Path -LiteralPath $rec)) { return }
    try {
        $known = @(Get-Content -LiteralPath $rec -Raw | ConvertFrom-Json)
        $known = @($known) + [pscustomobject]@{ log = "undo-$((Get-Date).Ticks)"; whenUtc = (Get-Date).ToUniversalTime().ToString('o'); undo = $true; created = @(); objects = @(); removed = @($Removed); failed = @($Failed) }
        Save-AsoJson -Object $known -Path $rec -Depth 4
    } catch { Write-AsoLog "Purview undo record for $TenantId could not be saved: $($_.Exception.Message)" 'WARN' }
}
function Api-PurviewUndone($Body) {
    # the Undo window found nothing left of what ALSecuro created: the deployment is marked as undone (nothing is changed in the tenant)
    $c = Get-AsoCustomer ([string]$Body.tenantId); if (-not $c) { return New-AsoErr 'Unknown customer.' }
    Add-AsoPurviewUndoRecord ([string]$c.TenantId); @{ ok = $true }
}
function Api-PurviewDeployments {
    # Undo: every customer the ALSO Purview baseline was deployed to (a real run that created something). Taken from the run logs and kept in the
    # customer's folder (purview-deploys.json), so the record survives the log clean-up. Undo removes only the objects a run really created (their names are recorded) - never other objects that carry the ALSO tag.
    $rows = @(foreach ($c in @(Get-AsoCustomers)) {
            $rec = Join-Path (Get-AsoTenantDir $c.TenantId) 'purview-deploys.json'
            $known = @(); if (Test-Path -LiteralPath $rec) { try { $known = @(Get-Content -LiteralPath $rec -Raw | ConvertFrom-Json) } catch { $known = @() } }
            $have = @{}; foreach ($k in $known) { $have[[string]$k.log] = $true }; $new = @()
            foreach ($f in @(Get-ChildItem -LiteralPath (Get-AsoPurviewDir) -Filter "log-run-$($c.TenantId)*.txt" -ErrorAction SilentlyContinue)) {
                if ($have.ContainsKey($f.Name)) { continue }
                $names = @(); $objs = @(); foreach ($ln in @(Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue)) { if ($ln -like '##ROW##*') { try { $o = $ln.Substring(7) | ConvertFrom-Json; if ([string]$o.Outcome -eq 'Created') { $names += [string]$o.Name; $objs += $(if ([string]$o.Object) { [string]$o.Object } else { Get-AsoPurviewObjectName ([string]$o.Area) ([string]$o.Name) }) } } catch { } } }
                if ($names.Count) { $new += [pscustomobject]@{ log = $f.Name; whenUtc = $f.LastWriteTimeUtc.ToString('o'); created = $names; objects = $objs } }
            }
            if ($new.Count) { $known = @($known) + $new; try { Save-AsoJson -Object $known -Path $rec -Depth 4 } catch { } }
            # undo records sit in the same file: a deployment counts as undone when the newest undo is newer than the newest deployment
            $undos = @($known | Where-Object { $_.PSObject.Properties['undo'] -and $_.undo } | Sort-Object { [string]$_.whenUtc } -Descending); $known = @($known | Where-Object { -not ($_.PSObject.Properties['undo'] -and $_.undo) })
            if (-not $known.Count) { continue }
            $last = @($known | Sort-Object { [string]$_.whenUtc } -Descending)[0]
            $status = 'Active'; if ($undos.Count -and [datetime]$undos[0].whenUtc -gt [datetime]$last.whenUtc) { $status = $(if (@($undos[0].failed | Where-Object { $_ }).Count) { 'Partly undone' } else { 'Undone' }) }
            $all = @($known | ForEach-Object { @($_.created) } | Select-Object -Unique)
            # the real object names ALSecuro created (records written before 1.1.29 only have the display names - mapped to the fixed ALSO object names)
            $objs = @($known | ForEach-Object { $k = $_; if ($k.objects) { @($k.objects) } else { @($k.created) | ForEach-Object { Get-AsoPurviewObjectName '' ([string]$_) } } } | Where-Object { $_ } | Select-Object -Unique)
            [pscustomobject]@{ id = [string]$c.TenantId; tenantId = [string]$c.TenantId; tenant = $c.DisplayName; whenUtc = [string]$last.whenUtc; when = ([datetime]$last.whenUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm'); createdN = $all.Count; status = $status
                objects = $objs; what = 'Purview baseline - removes only what ALSecuro created'; items = (@($all | Select-Object -First 8) -join '; ') + $(if ($all.Count -gt 8) { "; ... +$($all.Count - 8) more" } else { '' }) }
        })
    @{ ok = $true; rows = $rows }
}
function Api-AzureSnapshots {
    # Undo > Azure: every customer whose last Azure remediation can still be rolled back (a saved snapshot that was not rolled back yet)
    $rows = @(foreach ($c in @(Get-AsoCustomers)) {
            $d = Join-Path (Get-AsoTenantDir $c.TenantId) 'azure'; if (-not (Test-Path -LiteralPath $d)) { continue }
            $f = Get-ChildItem -LiteralPath $d -Filter 'RemediationSnapshot_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if (-not $f) { continue }
            # rolled back already = a real (not preview) rollback result newer than the snapshot
            $rb = Get-ChildItem -LiteralPath $d -Filter 'AzureSecurityRollback_*.json' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*WhatIf*' -and $_.LastWriteTime -gt $f.LastWriteTime } | Select-Object -First 1
            [pscustomobject]@{ id = [string]$c.TenantId; tenantId = [string]$c.TenantId; tenant = $c.DisplayName; when = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); whenUtc = $f.LastWriteTimeUtc.ToString('o'); status = $(if ($rb) { 'Undone' } else { 'Active' }); what = 'Azure remediation (resources put back to the saved values)' }
        })
    @{ ok = $true; rows = $rows }
}
function Api-AzureRollback($Query) {
    $out = @(); foreach ($id in @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })) {
        $c = Get-AsoCustomer $id; if (-not $c -or -not $script:AzureRemStart.ContainsKey("$id|rb")) { continue }
        if ($c.Source -eq 'Demo') { $out += [pscustomobject]@{ tenantId = $id; name = $c.DisplayName; done = $true; whatIf = [bool]$script:AzureRbWhatIf[$id]; log = 'Demo customer - nothing was changed in Azure.' }; continue }
        $rbf = Get-AsoAzureRollbackLog $c; $li = Get-AsoPurviewLogInfoFile $rbf; $lg = $li.text; if ($lg.Length -gt 6000) { $lg = '...' + $lg.Substring($lg.Length - 6000) }; $lg = Add-AsoAzureTokenHint $lg
        # per-resource result of this run (the rollback's own result file), so the window says exactly what was put back and what failed
        $rows = @(); $cnt = @{}; $since = $script:AzureRemStart["$id|rb"]
        $rf = Get-ChildItem (Join-Path (Get-AsoTenantDir $id) 'azure') -Filter 'AzureSecurityRollback*.json' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since.AddSeconds(-2) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($rf) { $rows = @(@((Read-AsoJson $rf.FullName).Results) | ForEach-Object { [pscustomobject]@{ control = [string]$_.ControlId; resource = [string]$_.ResourceName; status = [string]$_.Outcome; details = [string]$_.Details } }); foreach ($x in $rows) { $cnt[$x.status] = 1 + [int]$cnt[$x.status] } }
        $er = [string]$script:AzureRbErr[$id]
        if ($er -like 'DONE:*') { $out += [pscustomobject]@{ tenantId = $id; name = $c.DisplayName; done = $true; failed = $true; message = $er.Substring(5); log = $lg; rows = $rows; counts = $cnt }; continue }
        if ($er) { $out += [pscustomobject]@{ tenantId = $id; name = $c.DisplayName; done = $true; failed = $true; message = "Not started: $(($er -replace '^NeedsAzureWrite: ', ''))"; log = $lg; rows = @(); counts = @{} }; continue }
        $fin = $li.done -and -not @($script:ActiveJobs | Where-Object { $_.Name -like "Azure rollback*- $($c.DisplayName)" }).Count
        $out += [pscustomobject]@{ tenantId = $id; name = $c.DisplayName; done = $fin; whatIf = [bool]$script:AzureRbWhatIf[$id]; failed = ($fin -and -not $rf); message = $(if ($fin -and -not $rf) { 'The rollback ended without a result - see the output.' } else { '' }); waiting = (-not (Test-Path -LiteralPath $rbf)); rows = $rows; counts = $cnt; log = $(if ($lg) { $lg } elseif (-not (Test-Path -LiteralPath $rbf)) { 'Waiting for a free slot - starts automatically.' } else { '' }) }
    }
    @{ ok = $true; tenants = $out }
}
function Add-AsoAzureTokenHint([string]$Log) {
    # the Azure toolkit gets one access token it cannot renew: when Microsoft refused it as expired during a long run, say so plainly at the top
    if ($Log -match '(?i)ExpiredAuthenticationToken|InvalidAuthenticationToken|token (has |is )?expired|lifetime validation failed') { "NOTE: the Azure sign-in token expired during this run (runs longer than about an hour). Items after that point were not changed - start the run again.`n$Log" } else { $Log }
}
function Api-AzureRemediation($Query) {
    # Progress + per-finding result of the unattended Azure remediation / preview (log of the hidden run + the toolkit's review JSON)
    $out = @()
    foreach ($id in @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })) {
        $c = Get-AsoCustomer $id; if (-not $c -or -not $script:AzureRemStart.ContainsKey($id)) { continue }
        $plan = $script:AzureRemPlan[$id]; $rows = @(); $done = $false; $log = ''
        if ($c.Source -eq 'Demo') {
            $done = $true; $log = 'Demo customer - nothing was changed in Azure.'
            $rows = @(Get-AsoAzurePlanRows @($id) | Where-Object { $_.controlId -in $plan.controls } | ForEach-Object { [pscustomobject]@{ control = $_.controlId; resource = "$($_.resources) resource(s)"; status = $(if ($plan.whatIf) { 'WhatIf' } else { 'Remediated' }); action = $_.change; details = 'Demo' } })
        } else {
            $lfp = Get-AsoAzureRemediationLog $c; $waiting = -not (Test-Path -LiteralPath $lfp)
            $li = Get-AsoPurviewLogInfoFile $lfp; $done = $li.done; $log = $li.text; if ($log.Length -gt 6000) { $log = '...' + $log.Substring($log.Length - 6000) }
            # the hidden process ended without its end marker (crash, killed, timed out): finished - never "still running" for an hour
            if (-not $done -and -not (Test-AsoAzureRunBusy $id) -and ((Get-Date) - $script:AzureRemStart[$id]).TotalSeconds -gt 10) { $done = $true; $log = "The Azure process ended without completing - see the output below.$(if ($log) { "`n$log" })" }
            $log = Add-AsoAzureTokenHint $log
            $dir = Join-Path (Get-AsoTenantDir $id) 'azure'
            $f = Get-ChildItem $dir -Filter 'AzureSecurityReview*.json' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $script:AzureRemStart[$id].AddSeconds(-2) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($f) { $doc = Read-AsoJson $f.FullName; $rows = @(@($doc.Results) | Where-Object { [string]$_.ControlId -in $plan.controls -and [string]$_.Category -ne 'Unreviewed' } | ForEach-Object { [pscustomobject]@{ control = [string]$_.ControlId; resource = [string]$_.ResourceName; status = [string]$_.NewStatus; action = [string]$_.ActionTaken; details = [string]$_.Details } }) }
        }
        if ($c.Source -eq 'Demo') { $waiting = $false }
        if ($plan.error) { $done = $true; $waiting = $false; $log = "Not started: $(($plan.error -replace '^NeedsAzureWrite: ', ''))$(if ($log) { "`n$log" })" }
        $cnt = @{}; foreach ($x in $rows) { $k0 = [string]$x.status; $cnt[$k0] = 1 + [int]$cnt[$k0] }
        $out += [pscustomobject]@{ tenantId = $id; name = $c.DisplayName; done = $done; waiting = ($waiting -and -not $done); whatIf = [bool]$plan.whatIf; log = $log; rows = $rows; counts = $cnt; error = [string]$plan.error; failed = ($done -and -not $rows.Count -and $c.Source -ne 'Demo') }
    }
    @{ ok = $true; tenants = $out }
}


function Api-SecAssess {
    # Single source of truth: reuses Get-AsoCustomerRows so ALSecuro Score M365 and Microsoft Secure Score match Overview, Microsoft 365 page and reports.
    $custRows = @{}; foreach ($cr in @(Get-AsoCustomerRows)) { $custRows[[string]$cr.tenantId] = $cr }
    $cfg = Get-AsoConfig; $ah = if ($cfg.refresh.assessmentHours) { [double]$cfg.refresh.assessmentHours } else { 6 }
    $rows = foreach ($c in Get-AsoCustomers) {
        $cr = $custRows[[string]$c.TenantId]
        $r = Get-AsoResult $c.TenantId 'SecurityAssessment'
        $ts = Get-AsoResult $c.TenantId 'TenantSettings'
        $az = Get-AsoResult $c.TenantId 'AzureBaseline'
        if (-not $r -and -not ($cr -and ($cr.m365HasData -or $null -ne $cr.azureScore -or $null -ne $cr.secureScore))) { continue }
        $k = Get-AsoKpiMap $r; $tsk = Get-AsoKpiMap $ts; $azk = Get-AsoKpiMap $az
        $azNc = if ($az -and [string]$az.Status -notin 'Failed', 'Unavailable') { $azk['nonCompliant'] } else { $k['azureFindings'] }
        $tsDrift = if ($ts -and [string]$ts.Status -notin 'Failed', 'Unavailable') { $tsk['drift'] } else { $k['settingsDrift'] }
        $m365ScoreVal = if ($cr) { $cr.m365Score } else { $null }
        $ssVal = if ($cr) { $cr.secureScore } else { $null }
        $whenUtc = if ($cr -and $cr.lastAssessed) { $cr.lastAssessed } elseif ($r -and $r.GeneratedUtc) { $r.GeneratedUtc } else { '' }
        $whenTxt = if ($whenUtc) { try { ([datetime]$whenUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { [string]$whenUtc } } else { 'n/a' }
        [pscustomobject]@{
            tenantId = $c.TenantId; name = $c.DisplayName
            secureScore = $ssVal; secureScoreReason = $(if ($cr) { [string]$cr.secureScoreReason } else { '' })
            m365Score = $m365ScoreVal; overallPct = $m365ScoreVal; m365Reason = $(if ($cr) { [string]$cr.m365Reason } else { '' })
            azureScore = $(if ($cr) { $cr.azureScore } else { $null })
            settings = $tsDrift
            hasAzure = $(if ($c.AzureCheckedUtc -or $null -ne $azNc) { if ($null -ne $azNc -or [int]$c.AzureSubCount -gt 0) { 'Yes' } else { 'No' } } else { 'Not checked' })
            covers = $(if ($null -ne $azNc) { 'Microsoft 365 and Azure' } elseif ($cr -and $cr.m365HasData) { 'Microsoft 365' } else { 'Partial' })
            azure = $(if ($null -ne $azNc) { $azNc } elseif ($c.AzureCheckedUtc -and [int]$c.AzureSubCount -eq 0) { 'no subscriptions' } else { 'not checked' })
            also = $k['alsoDrift']; sources = $k['sources']; when = $whenTxt; lastAssessedUtc = $whenUtc
            stale = [bool]($cr -and $null -ne $cr.ageMinutes -and $cr.ageMinutes -gt ($ah * 90))
            refreshError = $(if ($cr) { [string]$cr.refreshError } else { '' })
            sourceErrors = $(if ($cr) { @($cr.sourceErrors) } else { @() })
            freshness = $(if ($cr) { $cr.freshness } else { $null })
        }
    }
    @{ ok = $true; rows = @($rows); staleHours = [math]::Round($ah * 1.5, 1) }
}

function Api-GoldenCreate($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if ($t.Count -ne 1) { return New-AsoErr 'Select exactly ONE (properly configured) customer.' }
    $types = @($Body.types | Where-Object { $_ }); if (-not $types.Count) { return New-AsoErr 'Tick at least one configuration area.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in to $($need -join ', ') first." }
    $ns = New-AsoNeedScopes $t @('BackupRead'); if ($ns) { return $ns }
    $name = [string]$Body.name; if (-not $name) { $name = "Golden - $($t[0].DisplayName)" }
    [void](Add-AsoWebJob -Name 'Snapshot golden tenant' -Arguments @{ T = $t[0]; Name = $name; Types = @($types) } -Script {
            $t = $AsoArgs.T; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId }
            $doc = Export-AsoTenantSnapshot -Tenant $t -Types @($AsoArgs.Types) -Mode Portable -Name $AsoArgs.Name -OnProgress { param($m) Send-AsoMessage $m }
            [void](Save-AsoGoldenSnapshot $doc); Stop-AsoDemo; Send-AsoMessage "Golden snapshot saved: $($doc.resources.Count) resources"
            [pscustomobject]@{ Tenant = [string]$t.DisplayName; Type = 'Golden snapshot'; Name = [string]$doc.name; Outcome = $(if (@($doc.errors).Count) { 'Partial' } else { 'Created' }); Detail = "$(@($doc.resources).Count) resources saved$(if (@($doc.errors).Count) { '. Not readable: ' + (@($doc.errors) -join ' | ') })$(if (@($doc.notIncluded).Count) { '. Not included: ' + (@($doc.notIncluded) -join ' | ') })" }
        } -OnDone { param($s) $script:LastApply = @($s.Output | Where-Object { $_.PSObject.Properties['Outcome'] }); $x = @($script:LastApply)[0]; if ($x -and $x.Outcome -eq 'Partial') { 'Golden snapshot saved, but some areas could not be read (see the result).' } else { 'Golden snapshot saved.' } })
    @{ ok = $true }
}

function Set-AsoCloneSets($Sets) {
    # every comparison gets its own run id, stamped on its sets and rows: an apply can only use rows of the comparison that is current (another window comparing meanwhile never changes what is applied)
    $run = [guid]::NewGuid().ToString('N'); $script:CloneRun = $run
    foreach ($set in @($Sets)) { if (-not $set -or -not $set.Tenant) { continue }; $set | Add-Member -NotePropertyName RunId -NotePropertyValue $run -Force; foreach ($r in @($set.Rows)) { if ($r) { $r | Add-Member -NotePropertyName CloneRun -NotePropertyValue $run -Force } }; $script:CloneSets[$set.Tenant.TenantId] = $set }
}
function Api-ResultSet([string]$Kind) {
    $sets = if ($Kind -eq 'pkg') { $script:PkgSets } else { $script:CloneSets }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($s in $sets.Values) { foreach ($r in $s.Rows) { $rows.Add((Register-AsoRow $r $Kind)) } }
    $sorted = @($rows | Sort-Object tenant, family, @{e = { switch ($_.state) { 'Drifted' { 0 } 'Missing' { 1 } 'NeedsMapping' { 2 } 'Unsupported' { 3 } 'Skipped' { 5 } default { 4 } } } }, type, name)
    $errs = @($sets.Values | Where-Object { $_.PSObject.Properties['Error'] -and $_.Error } | ForEach-Object { [pscustomobject]@{ tenantId = [string]$_.Tenant.TenantId; tenant = [string]$_.Tenant.DisplayName; error = [string]$_.Error } })
    @{ ok = $true; rows = $sorted; errors = $errs; run = $(if ($Kind -eq 'pkg') { '' } else { [string]$script:CloneRun }) }
}

function Api-CloneCompare($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $gf = Resolve-AsoGoldenPath ([string]$Body.golden); if (-not $gf) { return New-AsoErr 'Select a golden configuration.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    $ns = New-AsoNeedScopes $t @('BackupRead'); if ($ns) { return $ns }   # the same read permissions as the golden snapshot itself (every area it can contain)
    $golden = Read-AsoJson $gf; $script:CloneSets = @{}
    [void](Add-AsoWebJob -Name 'Compare with golden' -Arguments @{ Tenants = @($t); Golden = $golden } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                # one customer failing (sign-in expired, throttled) never stops the comparison of the others: its error is shown in the result
                try {
                    $rows = Test-AsoTenantAgainstSnapshot -Tenant $t -Snapshot $AsoArgs.Golden -OnProgress { param($m) Send-AsoMessage $m }
                    [void](Save-AsoCloneStateResult -Tenant $t -Rows $rows -Kind Golden -Name $AsoArgs.Golden.name)
                    [pscustomobject]@{ Tenant = $t; Snapshot = $AsoArgs.Golden; Rows = @($rows); Error = '' }
                } catch { Write-AsoLog "Golden compare failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR'; [pscustomobject]@{ Tenant = $t; Snapshot = $AsoArgs.Golden; Rows = @(); Error = (Get-AsoErrText $_) } }
            }
            Stop-AsoDemo } -OnDone { param($s) Set-AsoCloneSets @($s.Output); 'Comparison finished.' })
    @{ ok = $true }
}

function Api-BackupCompare($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    $ns = New-AsoNeedScopes $t @('BackupRead'); if ($ns) { return $ns }
    $script:CloneSets = @{}
    $bf = ''; if ($Body.file) { if ($t.Count -ne 1) { return New-AsoErr 'Choose exactly one customer to restore.' }; $m = @(Get-AsoBackups -Tenant $t[0] | Where-Object { [IO.Path]::GetFileName($_.File) -eq [string]$Body.file } | Select-Object -First 1); if (-not $m.Count) { return New-AsoErr 'That backup file was not found.' }; $bf = [string]$m[0].File }
    [void](Add-AsoWebJob -Name 'Compare backup with live' -Arguments @{ Tenants = @($t); File = $bf } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                $f = if ($AsoArgs.File) { $AsoArgs.File } else { (Get-AsoBackups -Tenant $t | Select-Object -First 1).File }
                if (-not $f) { [pscustomobject]@{ Tenant = $t; Snapshot = $null; Rows = @(); Error = 'No backup exists for this customer yet. Run "Back up now" first.' }; continue }
                try {
                    $snap = Read-AsoJson $f; if (-not $snap -or -not $snap.resources) { throw "The backup file $([IO.Path]::GetFileName($f)) is empty or damaged." }
                    # a backup holds this tenant's own ids: it is only compared with and restored into the customer it was taken from
                    if ($snap.source -and $snap.source.tenantId -and [string]$snap.source.tenantId -ne [string]$t.TenantId) { throw "The backup file $([IO.Path]::GetFileName($f)) was taken from another customer ($($snap.source.tenantName)) - nothing was compared or restored." }
                    $rows = Compare-AsoBackupWithLive -Tenant $t -BackupFile $f -OnProgress { param($m) Send-AsoMessage $m }
                    [pscustomobject]@{ Tenant = $t; Snapshot = $snap; Rows = @($rows); Error = '' }
                } catch { Write-AsoLog "Backup compare failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR'; [pscustomobject]@{ Tenant = $t; Snapshot = $null; Rows = @(); Error = (Get-AsoErrText $_) } }
            }
            Stop-AsoDemo } -OnDone { param($s) Set-AsoCloneSets @($s.Output); 'Backup comparison finished.' })
    @{ ok = $true }
}

function Api-Backup($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers (or choose all).' }
    $notSigned = @($t | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_) } | ForEach-Object { [string]$_.DisplayName })   # shown in the result, never silently dropped
    $t = @($t | Where-Object { $_.Source -eq 'Demo' -or (Test-AsoSignedIn -Tenant $_) }); if (-not $t.Count) { return New-AsoErr "No signed-in customers to back up. Sign in first: $($notSigned -join ', ')" }
    $ns = New-AsoNeedScopes $t @('BackupRead'); if ($ns) { return $ns }
    if (Get-AsoBackupBase) { $chk = Test-AsoBackupLocation (Get-AsoBackupBase); if (-not $chk.ok) { return New-AsoErr "The backup location is not available: $($chk.error)" } }
    [void](Add-AsoWebJob -Name 'Configuration backup' -Arguments @{ Tenants = @($t); NotSigned = @($notSigned) } -Script {
            foreach ($n in @($AsoArgs.NotSigned | Where-Object { $_ })) { [pscustomobject]@{ Tenant = [string]$n; Type = 'Backup'; Name = ''; Outcome = 'Skipped'; Detail = 'Not backed up: not signed in to this customer. Sign in, then back up again.' } }
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                Send-AsoMessage "Backing up $($t.DisplayName)"
                try { $b = New-AsoTenantBackup -Tenant $t -OnProgress { param($m) Send-AsoMessage $m }; [void](Save-AsoCloneStateResult -Tenant $t -Rows @() -Kind Backup -Name 'backup')
                    [pscustomobject]@{ Tenant = [string]$t.DisplayName; Type = 'Backup'; Name = [IO.Path]::GetFileName($b.File); Outcome = $(if (@($b.Errors).Count) { 'Partial' } else { 'Created' }); Detail = "$($b.Resources) items saved in $([IO.Path]::GetDirectoryName($b.File))$(if (@($b.Errors).Count) { '. Not readable (not in this backup): ' + (@($b.Errors) -join ' | ') })" }
                    # areas left out on purpose (not licensed, Defender for Endpoint not set up, preview API not in this tenant): one row each, so nobody assumes they were saved
                    foreach ($ni in @($b.NotIncluded | Where-Object { $_ })) { $pr = ([string]$ni) -split ':\s*', 2; [pscustomobject]@{ Tenant = [string]$t.DisplayName; Type = 'Backup'; Name = $pr[0]; Outcome = 'Skipped'; Detail = "Not in this backup: $(if ($pr.Count -gt 1) { $pr[1] } else { [string]$ni })" } }
                } catch { Write-AsoLog "Backup failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR'; [pscustomobject]@{ Tenant = [string]$t.DisplayName; Type = 'Backup'; Name = ''; Outcome = 'Failed'; Detail = $_.Exception.Message } }
            }
            Stop-AsoDemo } -OnDone { param($s) $script:LastApply = @($s.Output | Where-Object { $_.PSObject.Properties['Outcome'] }); $bkN = @($script:LastApply | Where-Object { $_.Type -eq 'Backup' -and $_.Outcome -in 'Created', 'Partial' }).Count; $bkF = @($script:LastApply | Where-Object Outcome -eq 'Failed').Count; "$bkN backup(s) saved$(if ($bkF) { ", $bkF failed" })." })
    @{ ok = $true }
}

$script:BgCreds = @()
function Resolve-AsoGoldenPath([string]$Id) {
    # a golden snapshot by its file name, in the current location or one used earlier (each one path-guarded)
    if (-not $Id) { return $null }
    foreach ($d in @(Get-AsoGoldenDirs)) { $f = Resolve-AsoSafePath $d $Id; if ($f) { return $f } }
    $null
}
function Api-BreakGlassGroups($Body) {
    # the customer's own break-glass group: security groups whose name contains the text, per customer (read only, in the background)
    $cs = @(Get-AsoTenantsFromBody $Body); if (-not $cs.Count) { return New-AsoErr 'Select customers first.' }
    $q = ([string]$Body.q).Trim(); if ($q.Length -lt 2) { return New-AsoErr 'Type at least 2 characters of the group name.' }
    if ($q.Length -gt 120 -or $q -match '[\x00-\x1f]') { return New-AsoErr 'The group name is not valid.' }
    $signed = @{}; foreach ($c in $cs) { $signed[[string]$c.TenantId] = ($c.Source -eq 'Demo' -or (Test-AsoSignedIn -Tenant $c)) }
    Start-AsoAsync 'Group search' {
        foreach ($c in @($AsoArgs.Tenants)) {
            if (-not $AsoArgs.Signed[[string]$c.TenantId]) { [pscustomobject]@{ tenantId = $c.TenantId; tenant = $c.DisplayName; groups = @(); error = 'not signed in' }; continue }
            if ($c.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId } else { Stop-AsoDemo }
            try { [pscustomobject]@{ tenantId = $c.TenantId; tenant = $c.DisplayName; groups = @(Find-AsoSecurityGroups -Tenant $c -Text ([string]$AsoArgs.Q)); error = '' } }
            catch { [pscustomobject]@{ tenantId = $c.TenantId; tenant = $c.DisplayName; groups = @(); error = (Get-AsoErrText $_) } }
        }
        Stop-AsoDemo
    } @{ Tenants = $cs; Signed = $signed; Q = $q }
}
function Api-BreakGlassState($Query) {
    # one Graph read per customer: runs in the background (never on the server thread), the app polls GET async
    $ids = @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })
    $cs = @($ids | ForEach-Object { Get-AsoCustomer $_ } | Where-Object { $_ })
    $signed = @{}; foreach ($c in $cs) { $signed[[string]$c.TenantId] = ($c.Source -eq 'Demo' -or (Test-AsoSignedIn -Tenant $c)) }
    Start-AsoAsync 'Break-glass check' {
        foreach ($c in @($AsoArgs.Tenants)) {
            if ($c.Source -eq 'Demo') { [pscustomobject]@{ tenantId = $c.TenantId; tenant = $c.DisplayName; groupId = ''; groupName = (Get-AsoBgGroupName); accounts = @(); prefix = (Get-AsoBgPrefix) }; continue }
            if (-not $AsoArgs.Signed[[string]$c.TenantId]) { [pscustomobject]@{ tenantId = $c.TenantId; tenant = $c.DisplayName; groupId = ''; groupName = (Get-AsoBgGroupName); accounts = @(); prefix = (Get-AsoBgPrefix); unknown = $true; error = '' }; continue }
            $s = Get-AsoBreakGlassState -Tenant $c
            [pscustomobject]@{ tenantId = $s.TenantId; tenant = $s.Tenant; groupId = $s.GroupId; groupName = $s.GroupName; accounts = @($s.Accounts); prefix = $s.Prefix; unknown = [bool]$s.ReadError; error = [string]$s.ReadError }
        }
    } @{ Tenants = $cs; Signed = $signed }
}
function Api-BreakGlassSetup($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $dry = [bool]$Body.dry; $accounts = [math]::Min(4, [math]::Max(1, [int]$(if ($Body.accounts) { $Body.accounts } else { 2 }))); $create = if ($null -eq $Body.createAccounts) { $true } else { [bool]$Body.createAccounts }
    if (-not $dry) {
        $nw = New-AsoNeedWrite $t @('BreakGlassUser', 'BreakGlassGroup') -SessionOnly:([bool]$Body.writeChecked); if ($nw) { return $nw }
        if (-not $Body.confirmed) { return New-AsoNeedConfirm "Create the break-glass group$(if ($create) { " and $accounts emergency Global Administrator account(s)" }) in $($t.Count) customer(s)? Passwords are shown once - store them offline." }
    }
    [void](Add-AsoWebJob -Name $(if ($dry) { 'Break-glass preview' } else { 'Break-glass setup' }) -Arguments @{ Tenants = @($t); Dry = $dry; N = $accounts; Create = $create } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                Invoke-AsoBreakGlassSetup -Tenant $t -Accounts $AsoArgs.N -CreateAccounts $AsoArgs.Create -WhatIf:([bool]$AsoArgs.Dry) -OnProgress { param($m) Send-AsoMessage $m }
            }
            Stop-AsoDemo } -OnDone { param($s, $j)
            $all = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['Outcome'] })
            foreach ($x in @($all | Where-Object { $_.PSObject.Properties['Secret'] })) { $script:BgCreds += [pscustomobject]@{ tenant = $x.Tenant; upn = $x.Upn; password = $x.Secret } }
            $script:LastApply = @($all | ForEach-Object { $_ | Select-Object * -ExcludeProperty Secret })
            Add-AsoChangeLogRun 'Break-glass accounts' $script:LastApply $j $null $s
            Format-AsoOutcomeSummary $script:LastApply 'Break-glass:' })
    @{ ok = $true }
}

$script:InvUi = @(); $script:InvRun = @{}; $script:InvErr = @{}; $script:InvInfo = @{}
function Api-TenantInventory($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $section = [string]$Body.section; if ($section -notmatch '^[A-Za-z ]+$') { return New-AsoErr 'Unknown section.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    $skey = 'Inv' + ($section -replace ' ', ''); if ($script:AsoSectionScopes.ContainsKey($skey)) { $ns = New-AsoNeedScopes $t @($skey); if ($ns) { return $ns } }
    if (@(Get-AsoInventoryTypes | Where-Object { $_.section -eq $section -and [string]$_.transport -eq 'exo' }).Count) { $nx = New-AsoNeedExoSignIn $t; if ($nx) { return $nx } }
    if (@(Get-AsoInventoryTypes | Where-Object { $_.section -eq $section -and [string]$_.transport -eq 'mde' }).Count) { $nm = New-AsoNeedMdeConsent $t; if ($nm) { return $nm } }
    $script:InvUi = @($script:InvUi | Where-Object { $_.section -ne $section })
    $script:InvErr[$section] = @(); $script:InvInfo[$section] = @()
    $run = [guid]::NewGuid().ToString('n'); $script:InvRun[$section] = $run   # only the newest read of a section fills the list (an older, slower read for other customers is dropped)
    [void](Add-AsoWebJob -Name "Read tenant: $section" -Arguments @{ Tenants = @($t); Section = $section; Run = $run } -Script {
            $types = @(Get-AsoInventoryTypes | Where-Object { $_.section -eq $AsoArgs.Section })
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                foreach ($d in $types) {
                    Send-AsoMessage "Reading $($d.title) in $($t.DisplayName)"
                    if ([string]$d.transport -eq 'exo') {
                        # Exchange Online / Defender for Office 365 custom policies and mail flow rules (Exchange admin API, Exchange / Purview sign-in); Microsoft's built-in and preset policies are never listed
                        $xd = Get-AsoCloneType ([string]$d.id)
                        try { $items = @(Get-AsoExoObjects $t $xd) } catch { $m = [string]$_.Exception.Message; if (-not (Get-AsoExoNotAvailable $m) -or $xd.Id -notin 'ExoSafeLinksPolicy', 'ExoSafeAttachmentPolicy') { [pscustomobject]@{ ReadError = "$($d.title) in $($t.DisplayName): $(Get-AsoErrText $_)" } }; continue }
                        $nb = @($items | Where-Object { $_.IsDefault }).Count; $nl = @($items | Where-Object { -not $_.IsDefault }).Count
                        [pscustomobject]@{ ReadInfo = "$($t.DisplayName): $($d.title) - $nl found$(if ($nb) { " ($nb built-in, not listed)" })" }   # shows what was read, so an empty tab can be checked against the admin center
                        foreach ($i in @($items | Where-Object { -not $_.IsDefault })) {
                            $rs = if ($xd.IsRule) { [string]$i.State } elseif ($i._rule) { "rule $([string]$i._rule.State)" } else { 'no rule' }
                            [pscustomobject]@{ Tenant = $t.DisplayName; TenantId = $t.TenantId; State = 'Present'; Type = $d.id; TypeTitle = [string]$d.title; Section = $AsoArgs.Section; Name = [string]$i.Name; CurrentId = [string]$i.Name; Detail = [string]$(if ($i.WhenChangedUTC) { ([datetime]$i.WhenChangedUTC).ToString('yyyy-MM-dd') } else { '' }); Info = $rs; Restore = 'recreate'; Risk = ''; Family = ''; Tier = '' }
                        }
                        continue
                    }
                    if ([string]$d.transport -eq 'mde') {
                        # Defender for Endpoint custom indicators (own API)
                        try { $items = @(Get-AsoMdeIndicators -Tenant $t) } catch { [pscustomobject]@{ ReadError = "$($d.title) in $($t.DisplayName): $(([string]$_.Exception.Message) -replace '^MdeNotAvailable:\s*', '')" }; continue }
                        foreach ($i in $items) { [pscustomobject]@{ Tenant = $t.DisplayName; TenantId = $t.TenantId; State = 'Present'; Type = $d.id; TypeTitle = [string]$d.title; Section = $AsoArgs.Section; Name = "$($i.indicatorType): $($i.indicatorValue)"; CurrentId = [string]$i.id; Detail = [string]$i.creationTimeDateTimeUtc; Info = "$($i.action), $($i.severity) - $($i.title)$(if ($i.createdBy) { ' (by ' + $i.createdBy + ')' })"; Restore = 'recreate' } }
                        continue
                    }
                    try { $items = @(if ([string]$d.id -eq 'ConditionalAccessPolicy') { Get-AsoCaPolicyList -Tenant $t -MaxItems 1500 } else { Invoke-AsoGraph -Tenant $t -Uri $d.list -Beta:([bool]$d.beta) -MaxItems 1500 }) } catch { if ($t.Source -ne 'Demo') { [pscustomobject]@{ ReadError = "$($d.title) in $($t.DisplayName): $(Get-AsoErrText $_)" } }; continue }
                    if ([string]$d.id -eq 'ConditionalAccessPolicy' -and $script:AsoCaBetaError -and $t.Source -ne 'Demo') { [pscustomobject]@{ ReadInfo = "$($t.DisplayName): $($d.title) - policies that use a preview feature could not be read ($($script:AsoCaBetaError)), so the list may be incomplete" } }
                    $nAll = @($items).Count
                    if ($items.Count -ge 1500) { [pscustomobject]@{ ReadError = "$($d.title) in $($t.DisplayName): 1500 or more exist - only the first 1500 are listed here. Delete in smaller steps or use the Microsoft portal for the rest." } }
                    if ($d.filter) { $flt = [scriptblock]::Create([string]$d.filter); $items = @($items | Where-Object $flt) }
                    if ($t.Source -ne 'Demo') { [pscustomobject]@{ ReadInfo = "$($t.DisplayName): $($d.title) - $(@($items).Count) listed$(if ($nAll -gt @($items).Count) { " ($($nAll - @($items).Count) built-in or protected, not listed)" })" } }   # what was read, to compare with the portal
                    foreach ($i in $items) {
                        $nm = [string]$i.($d.key); if (-not $nm) { $nm = [string]$i.displayName }; if (-not $nm) { $nm = [string]$i.name }; if (-not $nm) { $nm = [string]$i.id }
                        $mod = [string]$(if ($i.lastModifiedDateTime) { $i.lastModifiedDateTime } elseif ($i.modifiedDateTime) { $i.modifiedDateTime } elseif ($i.lastSyncDateTime) { $i.lastSyncDateTime } elseif ($i.approximateLastSignInDateTime) { $i.approximateLastSignInDateTime } else { $i.createdDateTime })
                        $info = switch ([string]$d.id) {
                            'User' { "$(if ($i.accountEnabled) { 'enabled' } else { 'disabled' }), $($i.userType)" }
                            'AdministrativeUnit' { "$(if ($i.isMemberManagementRestricted) { 'Restricted management' } else { 'Not restricted' })$(if ($i.membershipRule) { ', dynamic' })" }
                            'Group' { $(if (@($i.groupTypes) -contains 'Unified') { 'Microsoft 365 group' } elseif ($i.securityEnabled) { 'Security group' + $(if ($i.membershipRule) { ' (dynamic)' } else { '' }) } else { 'Distribution / other' }) + $(if ($i.isAssignableToRole) { ', role-assignable' } else { '' }) }
                            'ConditionalAccessPolicy' { "$(switch ([string]$i.state) { 'enabled' { 'On' } 'disabled' { 'Off' } 'enabledForReportingButNotEnforced' { 'Report-only' } default { [string]$i.state } })$(if ($i._betaOnly) { ', uses a preview feature' })" }
                            'AuthenticationContext' { if ($i.isAvailable) { 'Published to apps' } else { 'Not published' } }
                            'NamedLocation' { if ($i.isTrusted) { 'Trusted location' } else { '' } }
                            'Device' { [string]$i.operatingSystem } 'ManagedDevice' { "$($i.operatingSystem) - $($i.userPrincipalName)" }
                            default { '' } }
                        $rest = [string]$d.restore; if ($d.id -eq 'Group' -and @($i.groupTypes) -notcontains 'Unified') { $rest = 'group' } elseif ($d.id -eq 'Group') { $rest = 'bin' }
                        $flag = $(if ($d.id -eq 'ConditionalAccessPolicy' -and $i._betaOnly) { 'beta' } elseif ($d.id -eq 'Group' -and $i.isAssignableToRole) { 'roleAssignable' } elseif ($d.id -eq 'AuthenticationContext' -and $i.isAvailable) { 'published' } elseif ($d.id -eq 'NamedLocation' -and $i.isTrusted) { 'trusted' } else { '' })
                        [pscustomobject]@{ Tenant = $t.DisplayName; TenantId = $t.TenantId; State = 'Present'; Type = $d.id; TypeTitle = [string]$d.title; Section = $AsoArgs.Section; Name = $nm; CurrentId = [string]$i.id; Detail = $mod; Info = $info; Restore = $rest; Risk = ''; Family = ''; Tier = ''; Flag = $flag }
                    }
                }
            }
            Stop-AsoDemo } -OnDone { param($s, $job)
            if ($job -and $script:InvRun[[string]$job.Arguments.Section] -ne [string]$job.Arguments.Run) { return 'Replaced by a newer read.' }
            $script:InvErr[[string]$job.Arguments.Section] = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['ReadError'] } | ForEach-Object { [string]$_.ReadError })
            $script:InvInfo[[string]$job.Arguments.Section] = @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['ReadInfo'] } | ForEach-Object { [string]$_.ReadInfo })
            $ui = New-Object System.Collections.Generic.List[object]
            foreach ($r in @($s.Output | Where-Object { $_ -and $_.PSObject.Properties['CurrentId'] })) {
                $u = Register-AsoRow $r 'inv'
                $u | Add-Member -NotePropertyName typeTitle -NotePropertyValue $r.TypeTitle -Force; $u | Add-Member -NotePropertyName section -NotePropertyValue $r.Section -Force
                $u | Add-Member -NotePropertyName info -NotePropertyValue $r.Info -Force
                $u | Add-Member -NotePropertyName source -NotePropertyValue (Get-AsoInventorySource ([string]$r.Type) ([string]$r.Name)) -Force
                $u | Add-Member -NotePropertyName modified -NotePropertyValue $(if ($r.Detail -match '^\d{4}-\d\d-\d\d') { $r.Detail.Substring(0, 10) } else { '' }) -Force; $ui.Add($u)
            }
            $script:InvUi = @(@($script:InvUi) + @($ui.ToArray() | Sort-Object tenant, typeTitle, name))
            "$($ui.Count) item(s) found." })
    @{ ok = $true }
}
function Api-TenantDelete($Body) {
    $rows = @(Get-AsoRowsByIds $Body.rowIds | Where-Object { $_.State -eq 'Present' }); if (-not $rows.Count) { return New-AsoErr 'Select items to delete first.' }
    $dry = [bool]$Body.dry; $tenants = @($rows | Group-Object TenantId | ForEach-Object { Get-AsoCustomer $_.Name })
    if (-not $dry) { $pg = Test-AsoProtectedGuard $tenants; if ($pg) { return $pg } }
    $nUsers = @($rows | Where-Object { $_.Type -in 'User', 'Group' }).Count; $bgRx = '^(ALSO-CA-BreakGlass|' + [regex]::Escape((Get-AsoBgPrefix)) + ')'; $nBg = @($rows | Where-Object { [string]$_.Name -match $bgRx }).Count
    $notRun = @()
    if (-not $dry -and $Body.readyOnly) {
        $kindOf = { param($r) if ([string]$r.Type -eq 'Group' -and [string]$r.Flag -eq 'roleAssignable') { 'RoleAssignableGroup' } else { [string]$r.Type } }
        $sp = Get-AsoReadySplit $tenants @($rows | ForEach-Object { & $kindOf $_ } | Select-Object -Unique)
        $why = @{}; foreach ($x in $sp.Skip) { $why[[string]$x.TenantId] = [string]$x.Reason }
        $notRun = @($rows | Where-Object { $why.ContainsKey([string]$_.TenantId) } | ForEach-Object { New-AsoNotStartedRow $_ "customer not ready - $($why[[string]$_.TenantId])" })
        $notRun += @($rows | Where-Object { $sp.SkipTypes.ContainsKey([string]$_.TenantId) -and (& $kindOf $_) -in $sp.SkipTypes[[string]$_.TenantId].Types } | ForEach-Object { New-AsoNotStartedRow $_ $sp.SkipTypes[[string]$_.TenantId].Reason })
        $rows = @($rows | Where-Object { [string]$_.TenantId -in $sp.Run -and -not ($sp.SkipTypes.ContainsKey([string]$_.TenantId) -and (& $kindOf $_) -in $sp.SkipTypes[[string]$_.TenantId].Types) })
        if (-not $rows.Count) { return New-AsoErr "None of the selected customers is ready for this change. $(@($sp.Skip | Select-Object -First 3 | ForEach-Object { "$($_.Name): $($_.Reason)" }) -join ' | ') Nothing was changed." }
        $tenants = @($rows | Group-Object TenantId | ForEach-Object { Get-AsoCustomer $_.Name })
        $nUsers = @($rows | Where-Object { $_.Type -in 'User', 'Group' }).Count; $nBg = @($rows | Where-Object { [string]$_.Name -match $bgRx }).Count
    }
    if (-not $dry) {
        $pg0 = Test-AsoPilotGuard $Body $tenants 'delete'; if ($pg0) { return $pg0 }
        $wTypes = @($rows | ForEach-Object { [string]$_.Type } | Select-Object -Unique); if (@($rows | Where-Object { [string]$_.Type -eq 'Group' -and [string]$_.Flag -eq 'roleAssignable' }).Count) { $wTypes += 'RoleAssignableGroup' }   # Microsoft asks one more permission to delete a role-assignable group
        $nw = New-AsoNeedWriteFor $tenants $wTypes -SessionOnly:([bool]$Body.writeChecked); if ($nw) { return $nw }
        if (-not (Test-AsoConfirmed $Body 'DELETE')) { return New-AsoNeedConfirm -Typed 'DELETE' ("DELETE $($rows.Count) item(s) from $($tenants.Count) customer tenant(s)? A copy is saved so Undo can restore them where Microsoft allows it (users and Microsoft 365 groups come back from the recycle bin; policies are recreated without assignments, Conditional Access policies switched OFF; devices and apps cannot be restored)." + $(if ($nUsers) { " This includes users / groups: members and access are lost for security groups." }) + $(if (@($rows | Where-Object { $_.Type -eq 'AdministrativeUnit' }).Count) { " Administrative units are deleted first; a restricted unit no longer protects its members, and role assignments scoped to it are lost." }) + $(if ($nBg) { " WARNING: this includes break-glass (emergency access) accounts or their group." })) }
    }
    # Conditional Access policies go first, then what they use (strengths, locations, contexts, groups): Microsoft refuses to delete an object a policy still references
    # restricted administrative units go before the accounts and groups in them (Entra refuses to delete those while they are in a restricted unit)
    $delRank = { param($r) switch ([string]$r.Type) { 'ConditionalAccessPolicy' { 0 } 'AdministrativeUnit' { 1 } 'AuthenticationStrength' { 3 } 'NamedLocation' { 3 } 'AuthenticationContext' { 3 } 'Group' { 4 } default { 2 } } }
    $payload = @($rows | Group-Object TenantId | ForEach-Object { $n0 = 0; @{ Tenant = (Get-AsoCustomer $_.Name); Rows = @($_.Group | ForEach-Object { [pscustomobject]@{ R = $_; K = (& $delRank $_); I = ($n0++) } } | Sort-Object K, I | ForEach-Object { $_.R }) } })
    [void](Add-AsoWebJob -Name $(if ($dry) { 'Delete preview' } else { 'Delete policies' }) -Arguments @{ Groups = $payload; Dry = $dry; NotRun = $notRun } -Script {
            Reset-AsoDeleteGuard   # signed-in account and Global Administrators are read fresh for every run
            foreach ($x in @($AsoArgs.NotRun)) { Write-AsoLog "Delete $($x.Tenant): $($x.Type) '$($x.Name)' - Skipped: $($x.Detail)"; $x }
            $halt = New-AsoRunHalt
            foreach ($g in @($AsoArgs.Groups)) {
                $t = $g.Tenant
                if ($halt.Halt) { [pscustomobject]@{ Type = 'Delete'; Name = "All selected items for $($t.DisplayName)"; Action = ''; Outcome = 'Skipped'; Detail = 'Not started: the run was stopped because 3 customers in a row failed completely.'; TenantId = $t.TenantId; Tenant = $t.DisplayName; Id = '' }; continue }
                $tOut = New-Object System.Collections.Generic.List[object]
                $gTypes = @($g.Rows | ForEach-Object { if ([string]$_.Type -eq 'Group' -and [string]$_.Flag -eq 'roleAssignable') { 'RoleAssignableGroup' } else { [string]$_.Type } } | Select-Object -Unique)
                $gap = Get-AsoGdapWriteRoleGap -Tenant $t -Types $gTypes
                Write-AsoLog "$(if ($AsoArgs.Dry) { 'Delete preview' } else { 'Delete' }) for $($t.DisplayName): $(@($g.Rows).Count) item(s), $(Get-AsoRouteText $t)$(if ($gap.Known) { "; GDAP roles $(if ($gap.Checked) { 'of your account' } else { 'of the relationship' }): $(if (@($gap.Has).Count) { @($gap.Has) -join ', ' } else { 'none' })" })$(if (@($gap.Gaps).Count) { "; NOT covered: $(@($gap.Gaps | ForEach-Object { "$($_.Type) (needs $($_.Needs -join ' or '))" }) -join '; ')" })" $(if (@($gap.Gaps).Count) { 'WARN' } else { 'INFO' })
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                $rp = [ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = $t.TenantId; tenantName = $t.DisplayName; createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); snapshot = 'Deleted items'; whatIf = [bool]$AsoArgs.Dry; created = @(); updated = @(); deleted = @() }
                $i = 0; $rpFile = ''; $mdeNow = $null
                try {
                    foreach ($r in @($g.Rows)) {
                        $i++; $d = Get-AsoInventoryType $r.Type; $base = Get-AsoInventoryBase $d
                        $o = [ordered]@{ Type = $r.Type; Name = $r.Name; Action = "DELETE $base/$($r.CurrentId)"; Outcome = ''; Detail = ''; Tenant = $t.DisplayName; TenantId = $t.TenantId; Id = $r.CurrentId }
                        Send-AsoMessage ("PROGRESS|{0}|{1}: {2} item {3} of {4} - {5}" -f [int](100 * ($i - 1) / [math]::Max(1, @($g.Rows).Count)), [string]$t.DisplayName, $(if ($AsoArgs.Dry) { 'checking' } else { 'deleting' }), $i, @($g.Rows).Count, $r.Name)
                        $blk = Get-AsoInventoryDeleteBlock -Tenant $t -T $d -Row $r; if ($blk) { $o.Outcome = 'Skipped'; $o.Detail = $blk; [pscustomobject]$o; continue }   # built-in defaults / ALSecuro's own apps: refused here too, whatever the list showed
                        if ([string]$d.transport -eq 'exo') {
                            $xd = Get-AsoCloneType ([string]$d.id); $o.Action = "Remove-$($xd.Noun) '$($r.Name)'$(if ($xd.RuleNoun) { ' (and its rule)' })"
                            try {
                                if ($AsoArgs.Dry) { $o.Outcome = 'WhatIf'; $o.Detail = 'Would delete' }
                                else {
                                    $cur = @(Get-AsoExoObjects $t $xd | Where-Object { [string]$_.Name -eq [string]$r.CurrentId })[0]; if (-not $cur) { throw 'The policy no longer exists (nothing was deleted).' }
                                    if ($cur.IsDefault) { $o.Outcome = 'Skipped'; $o.Detail = 'Built-in default object: it cannot be deleted.'; [pscustomobject]$o; continue }
                                    $item = [ordered]@{ type = $xd.Id; transport = 'exo'; name = [string]$r.Name; id = [string]$r.CurrentId; create = "exo:$($xd.Noun)"; beta = $false; restore = 'recreate'; body = (ConvertTo-AsoExoProps -Def $xd -Item $cur -Mode 'Backup').Props; units = @() }
                                    $rp.deleted += $item; if (-not $rpFile) { $rpFile = New-AsoRestorePointPath $t }; Save-AsoJson -Object $rp -Path $rpFile -Depth 40
                                    $ruleNm = if ($xd.RuleNoun -and $xd.Rules -ne 'many' -and $cur.PSObject.Properties['_rule'] -and $cur._rule) { [string]$cur._rule.Name } else { '' }   # the rule's own name (portal rules are often named differently)
                                    try { [void](Undo-AsoExtEntry -Tenant $t -Entry ([pscustomobject]@{ transport = 'exo'; type = $xd.Id; name = [string]$r.CurrentId; rule = $ruleNm }) -Kind created) }
                                    catch {
                                        # the rule is gone but the policy is not: the saved copy is the only way to get the rule back, so it stays (marked partial: Undo recreates the rule, updates the policy)
                                        if ([string]$_.Exception.Message -match '^PartialRemove:') { $item['partial'] = $true; Save-AsoJson -Object $rp -Path $rpFile -Depth 40; $o.Outcome = 'Partial'; $o.Detail = "$(([string]$_.Exception.Message) -replace '^PartialRemove:\s*', '') (a copy is saved for Undo)"; [pscustomobject]$o; continue }
                                        $rp.deleted = @($rp.deleted | Where-Object { -not [object]::ReferenceEquals($_, $item) }); if ($rp.deleted.Count) { Save-AsoJson -Object $rp -Path $rpFile -Depth 40 } else { Remove-Item -LiteralPath $rpFile -Force -ErrorAction SilentlyContinue; $rpFile = '' }; throw
                                    }
                                    $o.Outcome = 'Deleted'; $o.Detail = 'Deleted (a copy is saved for Undo)'
                                }
                            } catch { $o.Outcome = 'Failed'; $o.Detail = Get-AsoErrText $_ }
                            [void]$tOut.Add([pscustomobject]@{ Outcome = [string]$o.Outcome }); Write-AsoChangeLog -Tenant $t -Verb 'Delete' -Row $o -Dry:([bool]$AsoArgs.Dry)
                            [pscustomobject]$o; continue
                        }
                        if ([string]$d.transport -eq 'mde') {
                            $o.Action = "DELETE /api/indicators/$($r.CurrentId)"
                            try {
                                if ($AsoArgs.Dry) { $o.Outcome = 'WhatIf'; $o.Detail = 'Would delete' }
                                else {
                                    if (-not $mdeNow) { $mdeNow = @{}; foreach ($x in @(Get-AsoMdeIndicators -Tenant $t)) { $mdeNow[[string]$x.id] = $x } }
                                    $cur = $mdeNow[[string]$r.CurrentId]; if (-not $cur) { throw 'The indicator no longer exists (nothing was deleted).' }
                                    $item = [ordered]@{ type = $d.id; transport = 'mde'; name = $r.Name; id = $r.CurrentId; create = 'mde:/api/indicators'; beta = $false; restore = 'recreate'; body = (ConvertTo-AsoMdeProps -Item $cur -Mode 'Backup').Props; units = @() }
                                    $rp.deleted += $item; if (-not $rpFile) { $rpFile = New-AsoRestorePointPath $t }; Save-AsoJson -Object $rp -Path $rpFile -Depth 40
                                    try { [void](Invoke-AsoMde -Tenant $t -Method DELETE -Path "/api/indicators/$($r.CurrentId)" -Write) }
                                    catch { $rp.deleted = @($rp.deleted | Where-Object { -not [object]::ReferenceEquals($_, $item) }); if ($rp.deleted.Count) { Save-AsoJson -Object $rp -Path $rpFile -Depth 40 } else { Remove-Item -LiteralPath $rpFile -Force -ErrorAction SilentlyContinue; $rpFile = '' }; throw }
                                    $o.Outcome = 'Deleted'; $o.Detail = 'Deleted (a copy is saved for Undo)'
                                }
                            } catch { $o.Outcome = 'Failed'; $o.Detail = Get-AsoErrText $_ }
                            [void]$tOut.Add([pscustomobject]@{ Outcome = [string]$o.Outcome }); Write-AsoChangeLog -Tenant $t -Verb 'Delete' -Row $o -Dry:([bool]$AsoArgs.Dry)
                            [pscustomobject]$o; continue
                        }
                        try {
                            $useBeta = [bool]$d.beta -or ([string]$r.Flag -eq 'beta')
                            if ($AsoArgs.Dry) {
                                $o.Outcome = 'WhatIf'; $o.Detail = 'Would delete'; $rk = Get-AsoRmauKind $base; if ($rk) { $rm = Remove-AsoFromRestrictedUnits -Tenant $t -Id ([string]$r.CurrentId) -Kind $rk -WhatIf; if ($rm) { $o.Detail = "Would delete. $rm" } }
                                if ([string]$r.Flag -and $o.Detail -eq 'Would delete') { $o.Detail = 'Would delete.' }
                                $gt = Format-AsoGdapWriteGap $gap $(if ([string]$r.Type -eq 'Group' -and [string]$r.Flag -eq 'roleAssignable') { 'RoleAssignableGroup' } else { [string]$r.Type }); if ($gt) { if ($o.Detail -eq 'Would delete') { $o.Detail = 'Would delete.' }; $o.Detail += $gt + ' Microsoft will most likely refuse it.' }
                                switch ([string]$r.Flag) { 'published' { $o.Detail += ' It is published to apps: it is unpublished first, then deleted.' } 'trusted' { $o.Detail += ' It is marked as trusted: the mark is removed first, then it is deleted.' } 'roleAssignable' { $o.Detail += ' Role-assignable group: Microsoft asks one more permission (RoleManagement.ReadWrite.Directory) when you enable changes.' } 'beta' { $o.Detail += ' The policy uses a preview feature and is handled through the beta address of Microsoft Graph.' } }
                            }
                            else {
                                $rest = [string]$r.Restore; if (-not $rest) { $rest = [string]$d.restore }; $body = $null; $cur = $null
                                if ($rest -in 'recreate', 'group') {
                                    # compliance policies need their actions (block / notify) in the saved copy, or Microsoft refuses to recreate them
                                    $cur = Invoke-AsoGraph -Tenant $t -Uri ("$base/$($r.CurrentId)" + $(if ($d.expand) { '?$expand=' + [string]$d.expand } else { '' })) -Beta:$useBeta
                                    if ($cur -is [array]) { $cur = @($cur | Where-Object { [string]$_.id -eq [string]$r.CurrentId })[0] }
                                    if (-not $cur) { throw 'The object could not be read before deleting (nothing was deleted).' }
                                    $body = ConvertTo-AsoCleanBody $cur
                                    if ($d.settings) { $body['settings'] = ConvertTo-AsoCleanBody @(Invoke-AsoGraph -Tenant $t -Uri "$base/$($r.CurrentId)/settings") $false }
                                    if ($rest -eq 'group') { $keep = 'displayName', 'description', 'mailEnabled', 'mailNickname', 'securityEnabled', 'groupTypes', 'membershipRule', 'membershipRuleProcessingState'; $b2 = [ordered]@{}; foreach ($k in $keep) { if ($body.Contains($k)) { $b2[$k] = $body[$k] } }; if (-not $b2.Contains('mailNickname')) { $b2['mailNickname'] = 'restored-' + [guid]::NewGuid().ToString('N').Substring(0, 10) }; $body = $b2 }
                                }
                                $item = [ordered]@{ type = $d.id; name = $r.Name; id = $r.CurrentId; create = [string]$d.create; beta = $useBeta; restore = $rest; body = $body; units = @() }
                                # Microsoft refuses to delete a published authentication context / a trusted named location: the mark is taken off first (the saved copy keeps it, so Undo brings it back as it was)
                                $unmark = $null; if ($cur -and [string]$d.id -eq 'AuthenticationContext' -and $cur.isAvailable) { $unmark = @{ off = @{ isAvailable = $false }; on = @{ isAvailable = $true }; what = 'unpublished' } } elseif ($cur -and [string]$d.id -eq 'NamedLocation' -and $cur.isTrusted) { $unmark = @{ off = @{ '@odata.type' = '#microsoft.graph.ipNamedLocation'; isTrusted = $false }; on = @{ '@odata.type' = '#microsoft.graph.ipNamedLocation'; isTrusted = $true }; what = 'no longer marked as trusted' } }
                                if ([string]$d.id -eq 'AdministrativeUnit') { $item.members = @(Invoke-AsoGraph -Tenant $t -Uri "$base/$($r.CurrentId)/members?`$select=id" | Where-Object { $_ -and $_.id } | ForEach-Object { [string]$_.id }) }   # a failed read stops here: the unit is not deleted without a copy of its member list
                                $pre = ''; $rk = Get-AsoRmauKind $base; if ($rk) { $pre = Remove-AsoFromRestrictedUnits -Tenant $t -Id ([string]$r.CurrentId) -Kind $rk; $item.units = @($script:AsoRmauRemoved) }
                                # the restore point is on disk BEFORE the object is deleted (a crash cannot lose the saved copy); a failed delete is taken out again
                                $rp.deleted += $item; if (-not $rpFile) { $rpFile = New-AsoRestorePointPath $t }; Save-AsoJson -Object $rp -Path $rpFile -Depth 40
                                $unmarked = $false
                                try {
                                    if ($unmark) { [void](Invoke-AsoGraph -Tenant $t -Method PATCH -Uri "$base/$($r.CurrentId)" -Body $unmark.off -Write -Beta:$useBeta); $unmarked = $true }
                                    [void](Invoke-AsoGraph -Tenant $t -Method DELETE -Uri "$base/$($r.CurrentId)" -Write -Beta:$useBeta)
                                }
                                catch {
                                    $err = Get-AsoErrText $_
                                    if ($err -match 'HTTP 403') { Write-AsoWriteDenied -Tenant $t -What "$($d.title) '$($r.Name)'"; if ([string]$d.id -eq 'ServicePrincipal') { $err += Get-AsoSpKindText -Tenant $t -Id ([string]$r.CurrentId) }; $err += Format-AsoGdapWriteGap $gap $(if ([string]$r.Flag -eq 'roleAssignable') { 'RoleAssignableGroup' } else { [string]$r.Type }) }
                                    if ($unmarked) { try { [void](Invoke-AsoGraph -Tenant $t -Method PATCH -Uri "$base/$($r.CurrentId)" -Body $unmark.on -Write -Beta:$useBeta); $err += ' The mark was put back, nothing is changed.' } catch { $err += " IMPORTANT: it is now $($unmark.what) and that could not be put back ($(Get-AsoErrText $_)) - set it again in the Entra admin center." } }
                                    foreach ($au in @($item.units)) { try { [void](Invoke-AsoGraph -Tenant $t -Method POST -Uri "/directory/administrativeUnits/$($au.id)/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($r.CurrentId)" } -Write -Beta) } catch { $err += " It was taken out of the restricted administrative unit '$($au.name)' and could not be put back: add it again in Entra." } }
                                    $rp.deleted = @($rp.deleted | Where-Object { -not [object]::ReferenceEquals($_, $item) })
                                    if ($rp.deleted.Count) { Save-AsoJson -Object $rp -Path $rpFile -Depth 40 } else { Remove-Item -LiteralPath $rpFile -Force -ErrorAction SilentlyContinue; $rpFile = '' }
                                    throw $err
                                }
                                $o.Outcome = 'Deleted'; $o.Detail = $(if ($pre) { "$pre " } else { '' }) + $(if ($unmarked) { "First $($unmark.what). " } else { '' }) + $(switch ($rest) { 'bin' { 'Deleted (restorable from the recycle bin for 30 days)' } 'none' { 'Deleted (cannot be restored by Undo)' } default { 'Deleted (a copy is saved for Undo)' } })
                            }
                        } catch { $o.Outcome = 'Failed'; $o.Detail = Get-AsoErrText $_ }
                        [void]$tOut.Add([pscustomobject]@{ Outcome = [string]$o.Outcome }); Write-AsoChangeLog -Tenant $t -Verb 'Delete' -Row $o -Dry:([bool]$AsoArgs.Dry)
                        [pscustomobject]$o
                    }
                } finally {
                    if (-not $AsoArgs.Dry -and $rpFile -and $rp.deleted.Count) { Save-AsoJson -Object $rp -Path $rpFile -Depth 40 }
                }
                if (-not $AsoArgs.Dry) { Step-AsoRunHalt $halt ([string]$t.TenantId) @($tOut.ToArray()) }
            }
            Stop-AsoDemo } -OnDone { param($s, $j) $script:LastApply = @($s.Output | Where-Object { $_.PSObject.Properties['Outcome'] }); if (-not $j.Arguments.Dry) { Set-AsoPilotDone 'delete' @($s.Output) }; Add-AsoChangeLogRun 'Delete' @($s.Output) $j $null $s; Format-AsoOutcomeSummary @($s.Output) 'Delete:' })
    @{ ok = $true }
}

$script:PurviewAllMode = @{}; $script:PurviewIndex = @{}; $script:PurviewStart = @{}; $script:PurviewDemoDone = @{}
function Get-AsoPurviewTenants($Body) { @(Get-AsoTenantsFromBody $Body) }
$script:PurviewWorkers = @{}
function Test-AsoPurviewWorkerAlive([string]$TenantId) {
    # the worker this app started is alive as long as its process runs - also while it still waits for the Microsoft sign-in (so a second click never starts a second sign-in)
    $p = $script:PurviewWorkers[$TenantId]; if ($p -and -not $p.HasExited) { return $true }
    if ($p) { return $false }
    $f = Join-Path (Get-AsoPurviewJobDir $TenantId) 'worker.alive'; (Test-Path -LiteralPath $f) -and (((Get-Date) - (Get-Item -LiteralPath $f).LastWriteTime).TotalSeconds -lt 45)
}
function Start-AsoPurviewWorker($Tenant) {
    $tid = [string]$Tenant.TenantId; $dir = Get-AsoPurviewJobDir $tid
    if (-not (Test-AsoPurviewWorkerAlive $tid)) {
        $wlog = Get-AsoPurviewLogFile 'worker' $tid; if (Test-Path -LiteralPath $wlog) { Remove-Item -LiteralPath $wlog -Force -ErrorAction SilentlyContinue }
        foreach ($old in @(Get-ChildItem -LiteralPath $dir -ErrorAction SilentlyContinue | Where-Object { -not ($_.Name -like 'job-*-list.ps1' -and $_.LastWriteTime -gt (Get-Date).AddMinutes(-10)) })) { Remove-Item -LiteralPath $old.FullName -Force -ErrorAction SilentlyContinue }   # only recent list jobs survive a worker restart; a removal / deployment that waited for a sign-in never runs later by surprise
        # ALSecuro's own sign-in token when there is one (silent renewal); otherwise the module's Microsoft sign-in
        $tf = ''; try { $it = Get-AsoIppsToken $Tenant; if ($it) { $tf = Join-Path (Get-AsoSubDir 'tokens') ('ipps-' + [guid]::NewGuid().ToString('N') + '.json'); [IO.File]::WriteAllText($tf, (@{ t = $it.AccessToken; exp = $it.Expires.ToString('o'); org = $(if ($Tenant.DefaultDomain) { [string]$Tenant.DefaultDomain } else { [string]$Tenant.TenantId }) } | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false))) } } catch { $tf = '' }
        try { $w = New-AsoPurviewWorkerCommand -Tenant $Tenant -TokenFile $tf } catch { if ($tf) { Remove-Item -LiteralPath $tf -Force -ErrorAction SilentlyContinue }; throw }
        $script:PurviewWorkers[$tid] = Start-AsoHiddenRun -Title $w.Title -Command $w.Command -WorkingDirectory $w.WorkingDirectory -LogFile $w.Log
    }
}
$script:IppsTried = @{}
$script:ExoAsked = @{}
function New-AsoNeedExoSignIn($Tenants) {
    # Exchange Online / Defender for Office 365 lists need the Exchange / Purview sign-in: it is asked for BEFORE reading (once per customer per 10 minutes),
    # instead of every policy type failing with 'NotSignedIn' afterwards. When the sign-in did not help, the read runs and shows Microsoft's error.
    $n = @($Tenants | Where-Object {
            $x = $_; if ($x.Source -eq 'Demo') { return $false }
            $k = [string]$x.TenantId; if ($script:ExoAsked[$k] -and ((Get-Date) - $script:ExoAsked[$k]).TotalMinutes -lt 10) { return $false }
            $tok = $null; try { $tok = Get-AsoIppsToken $x 'exo' } catch { }
            -not $tok })
    if (-not $n.Count) { return $null }
    foreach ($x in $n) { $script:ExoAsked[[string]$x.TenantId] = Get-Date }
    @{ ok = $false; needsPurviewSignIn = $true; tenantIds = @($n | ForEach-Object { $_.TenantId }); error = "Sign in to Exchange / Purview for: $(($n | ForEach-Object { $_.DisplayName }) -join ', ')" }
}
function New-AsoNeedPurviewSignIn($Tenants) {
    # ALSecuro's own Purview sign-in first (once per customer per app run); when it was tried and did not work, the module's sign-in is used instead.
    $n = @($Tenants | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoPurviewWorkerAlive ([string]$_.TenantId)) -and -not (Get-AsoIppsSessionKey $_) -and -not $script:IppsTried[$(if ($_.Via -and -not (Test-AsoOwnRoute $_ 'Ipps')) { 'via|' + ([string]$_.Via).ToLowerInvariant() } else { [string]$_.TenantId })] })
    if (-not $n.Count) { return $null }
    @{ ok = $false; needsPurviewSignIn = $true; tenantIds = @($n | ForEach-Object { $_.TenantId }); error = "Sign in to Purview for: $(($n | ForEach-Object { $_.DisplayName }) -join ', ')" }
}
function Complete-AsoPurviewRestJob([string]$Log, $State) {
    # the admin API answered nothing for this job (Invoke-AsoPurviewRestBody said so): run it ONCE through the ExchangeOnlineManagement module
    $cmd = if ($script:PurviewRestCmds) { $script:PurviewRestCmds[$Log] } else { $null }; if ($script:PurviewRestCmds) { $script:PurviewRestCmds.Remove($Log) }
    $fb = @($State.Output | Where-Object { $_ -and $_.PSObject.Properties['AsoPurviewFallback'] }) | Select-Object -First 1
    if (-not $fb) { return }
    $end = { param($t) try { [IO.File]::AppendAllText($Log, ("ERROR: $t" + [Environment]::NewLine + '##DONE##' + [Environment]::NewLine)) } catch { } }
    if (-not $cmd) { & $end 'The job could not be handed to the ExchangeOnlineManagement module. Nothing was changed - try again.'; return }
    try {
        if (-not (Get-AsoPurviewPrelude).Bundled -and -not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) { & $end 'The ExchangeOnlineManagement module is not installed on this PC, so the job cannot run another way. Install it once in PowerShell 7 (Install-Module ExchangeOnlineManagement -Scope CurrentUser) and try again. Nothing was changed.'; return }
        Write-AsoLog "Purview job '$($cmd.Title)': the admin API answered nothing ($([string]$fb.AsoPurviewFallback)) - running it through the ExchangeOnlineManagement module" 'WARN'
        Send-AsoPurviewJob $cmd -ForceModule
    } catch { & $end ("The ExchangeOnlineManagement module could not be started: " + $_.Exception.Message + ' Nothing was changed.') }
}
function Send-AsoPurviewJob($Cmd, [switch]$ForceModule) {
    # list / remove jobs go to ONE hidden worker per customer that stays signed in to Security & Compliance (no new sign-in per step)
    $tid = [string]$Cmd.Tenant.TenantId; $dir = Get-AsoPurviewJobDir $tid
    if (-not $ForceModule -and (Test-AsoPurviewRest $Cmd.Tenant)) {
        # the CIPP way: Microsoft's admin API with ALSecuro's own (or the partner's GDAP) sign-in - no module, no PowerShell window, starts in seconds
        $base = Join-Path (Get-AsoPurviewDir) ((([IO.Path]::GetFileNameWithoutExtension([string]$Cmd.Log)) -replace '-\d{15,}$', '') + '.txt')
        $Cmd.Log = New-AsoPurviewJobLog $base
        [IO.File]::WriteAllText($Cmd.Log, "Connecting to Security & Compliance...`r`n", (New-Object Text.UTF8Encoding($false))); if (-not $script:PurviewRestLogs) { $script:PurviewRestLogs = @{} }; $script:PurviewRestLogs[$Cmd.Log] = $true
        if (-not $script:PurviewRestCmds) { $script:PurviewRestCmds = @{} }; $script:PurviewRestCmds[$Cmd.Log] = $Cmd
        [void](Add-AsoWebJob -Name ($Cmd.Title -replace '^ALSecuro - ', '') -Arguments @{ T = $Cmd.Tenant; B = [string]$Cmd.Body; L = $Cmd.Log; P = @($(if ($Cmd.PSObject.Properties['Prefetch']) { $Cmd.Prefetch })) } -Script { Invoke-AsoPurviewRestBody -Tenant $AsoArgs.T -Body $AsoArgs.B -Log $AsoArgs.L -Prefetch @($AsoArgs.P) -AllowFallback } -OnDone ([scriptblock]::Create("param(`$s) if (`$s.Failed) { try { [IO.File]::AppendAllText($(ConvertTo-AsoPsLiteral $Cmd.Log), ('ERROR: ' + `$s.Error + [Environment]::NewLine + '##DONE##' + [Environment]::NewLine)) } catch { } } else { Complete-AsoPurviewRestJob $(ConvertTo-AsoPsLiteral $Cmd.Log) `$s }; ''")))
        Write-AsoLog "Purview job started (admin API): $($Cmd.Title)"
        return
    }
    if ($Cmd.Tenant.Via -and -not $ForceModule) {
        # GDAP: the PowerShell module path is only the FALLBACK of a job whose admin API calls got no answer, and then only with the token of the customer's own tenant (never an interactive sign-in, which could land in the PARTNER tenant)
        $base = Join-Path (Get-AsoPurviewDir) ((([IO.Path]::GetFileNameWithoutExtension([string]$Cmd.Log)) -replace '-\d{15,}$', '') + '.txt'); $Cmd.Log = New-AsoPurviewJobLog $base
        $why = if ($script:AsoIppsLastError) { [string]$script:AsoIppsLastError } else { 'there is no partner Exchange / Purview sign-in.' }
        [IO.File]::WriteAllText($Cmd.Log, "ERROR: Purview cannot be reached for this GDAP customer through the partner sign-in: $why`r`nCheck that the GDAP relationship includes Compliance Administrator (and Exchange Administrator for the audit log), then use Partner sign-in again.$(if (Test-AsoOwnSignInTenant $Cmd.Tenant) { ' This customer was also added with its own sign-in: start again and ALSecuro asks for a sign-in with an admin of the customer instead.' }) Nothing was changed.`r`n##DONE##`r`n", (New-Object Text.UTF8Encoding($false)))
        if (-not $script:PurviewRestLogs) { $script:PurviewRestLogs = @{} }; $script:PurviewRestLogs[$Cmd.Log] = $true
        Write-AsoLog "Purview job for GDAP customer '$($Cmd.Tenant.DisplayName)' not started: no partner admin API access ($why)" 'WARN'
        return
    }
    Start-AsoPurviewWorker $Cmd.Tenant
    if ($ForceModule) { if ($script:PurviewRestLogs) { $script:PurviewRestLogs.Remove([string]$Cmd.Log) }; [IO.File]::AppendAllText($Cmd.Log, "Waiting for the Purview session of the ExchangeOnlineManagement module...`r`n", (New-Object Text.UTF8Encoding($false))) }
    else {
    $base = Join-Path (Get-AsoPurviewDir) ((([IO.Path]::GetFileNameWithoutExtension([string]$Cmd.Log)) -replace '-\d{15,}$', '') + '.txt')
    $Cmd.Log = New-AsoPurviewJobLog $base
    [IO.File]::WriteAllText($Cmd.Log, "Waiting for the Purview session (a Microsoft sign-in tab may open in the browser - sign in there)...`r`n", (New-Object Text.UTF8Encoding($false)))
    }
    $f = Join-Path $dir ('job-{0}-{1}.ps1' -f (Get-Date).Ticks, $Cmd.Kind)
    [IO.File]::WriteAllText($f, ("#LOG=$($Cmd.Log)`n" + $Cmd.Body), (New-Object Text.UTF8Encoding($false)))
    Write-AsoLog "Purview job queued: $($Cmd.Title)"
}
function Add-AsoPurviewConsole($Cmd) {
    # Runs hidden (no console window): the output goes to a log file the app shows; Microsoft sign-in windows still open where a service needs them.
    $c = $Cmd
    if ($c.Kind -in 'list', 'remove', 'deploy') { Send-AsoPurviewJob $c; return }
    if ($c.Log -and (Test-Path -LiteralPath $c.Log)) { Remove-Item -LiteralPath $c.Log -Force -ErrorAction SilentlyContinue }
    $sb = { Start-AsoHiddenRun -Title $c.Title -Command $c.Command -WorkingDirectory $c.WorkingDirectory -LogFile $c.Log }.GetNewClosure(); Add-AsoConsoleTask $c.Title $sb
}
function Get-AsoPurviewLogInfo([string]$Kind, [string]$TenantId) {
    $f = Get-AsoPurviewLogFile $Kind $TenantId; if (-not (Test-Path -LiteralPath $f)) { return [pscustomobject]@{ exists = $false; done = $false; failed = $false; text = '' } }
    $raw = Read-AsoSharedText $f
    $done = $raw -match '##DONE##'; $txt = ($raw -replace '##DONE##', '').Trim(); if ($txt.Length -gt 12000) { $txt = '...' + $txt.Substring($txt.Length - 12000) }
    if (-not $done -and $Kind -in 'list', 'remove', 'run' -and -not ($script:PurviewRestLogs -and $script:PurviewRestLogs.ContainsKey($f))) {
        # the hidden Purview session ended (sign-in failed / cancelled) before it picked the job up: show why instead of waiting forever
        $wf = Get-AsoPurviewLogFile 'worker' $TenantId
        if (Test-Path -LiteralPath $wf) { $wr = Read-AsoSharedText $wf; if ($wr -match '##DONE##') { $wt = ($wr -replace '##DONE##', '').Trim(); return [pscustomobject]@{ exists = $true; done = $true; failed = $true; text = ("ERROR: The Purview sign-in did not complete.`n" + $(if ($wt) { $wt } else { 'Press Try again and finish the Microsoft sign-in in the browser window.' })) } } }
    }
    $failed = $done -and ($txt -match '(?im)^ERROR:|auto-install failed|mismatch and auto-install|is required to continue|could not be loaded|not recognized as')
    [pscustomobject]@{ exists = $true; done = $done; failed = $failed; text = $txt }
}
function Get-AsoPurviewLicence($Tenant) {
    <# Which Purview package fits the customer's licences - from the licensing table of the ALSO Purview repo README ("E5 tag" = full baseline,
       "BP tag" = the subset without Teams DLP; Microsoft 365 F1 alone = manual sensitivity labels only), like every other ALSO solution.
       Licences come from the latest Licensing assessment; unknown licences get the BP subset, which works everywhere. #>
    $p = $null; try { $p = Get-AsoTenantProfileFromResult $Tenant } catch { }
    $full = $false; $why = ''; $tier = 'BP'; $support = ''; $row = ''; $note = ''; $labelsOnly = $false; $eligible = $true; $from = ''
    if ($p) {
        $why = "$([string]$p.BaseLabel)$(if (@($p.Addons).Count) { ' + ' + ((@($p.Addons) | ForEach-Object { switch ($_) { 'PurviewSuite' { 'Purview Suite' } 'DefenderSuite' { 'Defender Suite' } default { $_ } } }) -join ' + ') })"
        $fam = Get-AsoPurviewFamily
        $guide = @(); try { $guide = @(Get-AsoLicenseGuide -Family $fam) } catch { }
        if ($guide.Count) {
            $r = Resolve-AsoPackageTier -Family $fam -Profile $p
            if (-not $r.Eligible) { $eligible = $false; $row = [string]$r.Reason }
            else {
                $tier = [string]$r.Tier; $support = [string]$r.Support; $row = [string]$r.Evidence; $note = [string]$r.LicenceNote; $full = ($tier -eq 'E5')
                $labelsOnly = ([string]$r.Reason -match '(?i)only manual sensitivity labels')
            }
            $src = @(Get-AsoGuideSources | Where-Object { $_.id -eq 'purview' })[0]; $gr = if ($src) { Get-AsoGuideReadme $src } else { $null }
            $from = if ($gr) { "Purview repo licensing guide ($($gr.From), $($gr.When.ToLocalTime().ToString('yyyy-MM-dd')))" } else { 'Purview repo licensing guide' }
        } else {
            # the guide is not downloaded yet (first start offline): the same rule as the guide's E5 tag, until the table is here
            $full = ([string]$p.Base -in 'E5', 'E7') -or (@($p.Addons) -contains 'PurviewSuite'); $tier = $(if ($full) { 'E5' } else { 'BP' })
            $from = 'Purview licensing guide not downloaded yet (Policy sources > Update) - E5 / E7 / Purview Suite get the full baseline'
        }
    } else { $why = 'Licences not read yet (run an assessment) - the BP subset, which works with every licence, is used'; $from = '' }
    # what the customer already has, from the latest Purview assessment (no extra read here - the preview checks it live)
    $have = 'Not assessed yet - the preview checks it'
    $lt = { param($v) try { ([datetime]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { [string]$v } }
    try {
        $pr = Get-AsoResult $Tenant.TenantId 'Purview'
        if ($pr -and $pr.Status -ne 'Unavailable') {
            $sum = @(@($pr.Tables) | Where-Object { $_.Id -eq 'purviewsummary' } | Select-Object -First 1); $st = @{}; foreach ($r in @($sum.Rows)) { $st[[string]$r.Area] = [string]$r.State }
            $bits = @(); if ($st['Unified audit log']) { $bits += "Audit log: $($st['Unified audit log'])" }; foreach ($k in 'Sensitivity labels', 'Data loss prevention', 'Retention') { if ($st[$k]) { $bits += "$($k): $($st[$k])" } }
            $dep = ''; try { $df = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'purview-deploys.json'; if (Test-Path -LiteralPath $df) { $dj = Get-Content -LiteralPath $df -Raw | ConvertFrom-Json; if (@($dj.created).Count) { $dep = 'ALSO baseline deployed ' + (& $lt $dj.whenUtc) } } } catch { }
            if ($bits.Count) { $have = (@($bits) + @($dep | Where-Object { $_ })) -join ' | ' }
            if ($bits.Count -and $pr.PSObject.Properties['GeneratedUtc'] -and $pr.GeneratedUtc) { $have += " (assessed $(& $lt $pr.GeneratedUtc))" }
        }
    } catch { }
    $pkg = if (-not $eligible) { 'Not covered by the Purview licensing guide - skipped' } elseif ($labelsOnly) { 'BP tag - manual sensitivity labels only (no DLP / retention)' } elseif ($full) { 'E5 tag - full baseline (DLP includes Teams)' } else { 'BP tag - subset without Teams DLP' }
    $guideTxt = (@($(if ($support) { Format-AsoSupport $support }), $(if ($row) { "Row: $row" }), $note, $from) | Where-Object { $_ }) -join ' | '
    [pscustomobject]@{ tenantId = [string]$Tenant.TenantId; tenant = $Tenant.DisplayName; licence = $why; known = [bool]$p; bp = (-not $full); tier = $tier; support = $support; guideRow = $row; licenceNote = $note; labelsOnly = $labelsOnly; eligible = $eligible; package = $pkg; guide = $guideTxt; inTenant = $have; baseline = $(if ($full) { 'Full (E5 / E5 Compliance): DLP includes Teams' } else { 'Business Premium / E3 subset: no Teams location in DLP' }) }
}
function Api-PurviewRun($Body) {
    $t = @(Get-AsoPurviewTenants $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $np = New-AsoNeedPurviewSignIn $t; if ($np) { return $np }
    if (-not [bool]$Body.whatIf) { $pg = Test-AsoProtectedGuard $t; if ($pg) { return $pg } }
    if (-not [bool]$Body.whatIf -and -not $Body.confirmed) { return New-AsoNeedConfirm "Deploy the Purview baseline to $(($t | ForEach-Object { $_.DisplayName }) -join ', ')? Objects that already exist are left alone. Start with the preview if you have not run it yet." }
    $opt = @{}; $ob = $Body.options; if ($ob -is [System.Collections.IDictionary]) { foreach ($k in @($ob.Keys)) { if ($ob[$k] -eq $true) { $opt[[string]$k] = $true } } } elseif ($ob) { foreach ($p in $ob.PSObject.Properties) { if ($p.Value -eq $true) { $opt[$p.Name] = $true } } }
    $what = [bool]$Body.whatIf; $reports = @(); $queued = 0; $notes = @()
    foreach ($c in $t) {
        if ($c.Source -eq 'Demo') { $notes += "$($c.DisplayName): demo customer - nothing to run."; continue }
        $o1 = $opt.Clone()
        if ($opt['licAuto']) {   # per customer, from the licensing table of the Purview repo
            $lic = Get-AsoPurviewLicence $c
            if (-not $lic.eligible) { $notes += "$($c.DisplayName): skipped - $($lic.guideRow)"; continue }
            if ($lic.bp) { $o1['bpOnly'] = $true } else { $o1.Remove('bpOnly') }
            if ($lic.labelsOnly) {
                $o1['skipDlp'] = $true; $o1.Remove('applyRetention')
                $notes += "$($c.DisplayName): only manual sensitivity labels are covered by its licence ($($lic.guideRow)) - DLP and retention are left out."
            }
        }
        try { $cmd = New-AsoPurviewNativeDeployCommand -Tenant $c -Options $o1 -WhatIf $what; Add-AsoPurviewConsole $cmd; $queued++; if (-not $what) { Add-AsoChangeLogPending 'pvrun' $c 'Purview deploy' @{ LogFile = [string]$cmd.Log } }; $u = ('/reports/tenants/' + $c.TenantId + '/' + (Split-Path $cmd.Report -Leaf)); if (-not $script:PurviewReports) { $script:PurviewReports = @{} }; $script:PurviewReports[[string]$c.TenantId] = @{ url = $u; path = $cmd.Report; whatIf = $what }; $reports += [pscustomobject]@{ tenantId = $c.TenantId; tenant = $c.DisplayName; url = $u } }
        catch { $notes += "$($c.DisplayName): not started - $($_.Exception.Message)" }   # one customer failing never hides that the others already started
    }
    if (-not $queued -and $notes.Count -and -not @($t | Where-Object { $_.Source -eq 'Demo' }).Count) { return New-AsoErr ($notes -join ' ') }
    @{ ok = $true; queued = $queued; reports = $reports; message = (@("$queued Purview $(if ($what) { 'preview' } else { 'deployment' }) run(s) started in the background. The progress is shown here.") + $notes) -join ' ' }
}
function Api-PurviewLog($Query) {
    $kind = [string]$Query['kind']; if ($kind -notin 'run', 'list', 'remove') { return New-AsoErr 'Unknown log.' }
    $out = @(); foreach ($id in @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })) { $c = Get-AsoCustomer $id; if (-not $c) { continue }; $i = Get-AsoPurviewLogInfo $kind $id
        # result rows (##ROW## lines written by the run) are returned as data for the table; the text keeps the readable lines only
        $rows = @(); $lines = @(); foreach ($ln in @(([string]$i.text) -split "`r?`n")) { if ($ln -like '##ROW##*') { try { $rows += ($ln.Substring(7) | ConvertFrom-Json) } catch { } } else { $lines += $ln } }
        $rep = $(if ($kind -eq 'run' -and $script:PurviewReports -and $script:PurviewReports.ContainsKey($id) -and $i.done -and (Test-Path -LiteralPath $script:PurviewReports[$id].path)) { $script:PurviewReports[$id].url } else { '' })
        $out += [pscustomobject]@{ tenantId = $id; name = $c.DisplayName; exists = $i.exists; done = $i.done; failed = $i.failed; text = (($lines -join "`n").Trim()); rows = @($rows | ForEach-Object { [pscustomobject]@{ area = [string]$_.Area; name = [string]$_.Name; outcome = [string]$_.Outcome; detail = [string]$_.Detail } }); report = $rep } }
    @{ ok = $true; logs = $out }
}
function Get-AsoPurviewGraphItems($Tenant) {
    # Sensitivity labels and retention labels straight from Microsoft Graph (no module, no extra sign-in): shown at once while the Purview session is still connecting.
    # Only used when the read scopes are already granted; the Purview session stays authoritative and replaces these rows when it has read the same kind.
    $out = New-Object System.Collections.Generic.List[object]; $tag = $script:AsoPurviewTag
    $miss = @(Get-AsoMissingScopes -Tenant $Tenant -Needed @('InformationProtectionPolicy.Read', 'RecordsManagement.Read.All'))
    $mk = { param($kind, $name, $id, $state, $info) [pscustomobject]@{ kind = $kind; name = [string]$name; identity = [string]$id; guid = [string]$id; info = [string]$info; managed = [bool](([string]$info).Contains($tag) -or ([string]$name -match '^(BP|E5-PS)-ALSO')); state = [string]$state; readonly = $true; preview = $true } }   # read-only until the Security & Compliance list (authoritative identities) has replaced it
    if ('InformationProtectionPolicy.Read' -notin $miss) { try { foreach ($l in @(Invoke-AsoGraph -Tenant $Tenant -Uri 'security/informationProtection/sensitivityLabels' -Beta)) { $out.Add((& $mk 'Sensitivity label' $l.name $l.id $(if ($l.isActive -eq $false) { 'Disabled' } else { 'Active' }) $l.description)) } } catch { } }
    if ('RecordsManagement.Read.All' -notin $miss) { try { foreach ($l in @(Invoke-AsoGraph -Tenant $Tenant -Uri 'security/labels/retentionLabels' -Beta)) { $out.Add((& $mk 'Retention label' $l.displayName $l.displayName ([string]$l.actionAfterRetentionPeriod) $l.descriptionForAdmins)) } } catch { } }
    $out.ToArray()
}
function Api-PurviewList($Body) {
    $t = @(Get-AsoPurviewTenants $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    # areas: only keys from the fixed list (never free text from the browser); none given = every area of the mode
    $areas = @(@($Body.areas) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $bad = @($areas | Where-Object { -not $script:AsoPurviewListAreas.Contains($_) }); if ($bad.Count) { return New-AsoErr "Unknown Purview area: $($bad -join ', ')." }
    $hasAreas = if ($Body -is [System.Collections.IDictionary]) { $Body.Contains('areas') } else { [bool]$Body.PSObject.Properties['areas'] }
    if ($hasAreas -and $null -ne $Body.areas -and -not $areas.Count) { return New-AsoErr 'Tick at least one Purview area to read.' }
    $np = New-AsoNeedPurviewSignIn $t; if ($np) { return $np }
    $queued = 0; $lerr = @()
    $graphPreview = [bool]$Body.all -and (-not $areas.Count -or @($areas | Where-Object { $_ -in 'label', 'retentionlabel' }).Count)
    foreach ($c in $t) {
        if ($c.Source -eq 'Demo') { $script:PurviewStart[$c.TenantId] = Get-Date; $script:PurviewAllMode[$c.TenantId] = [bool]$Body.all; continue }
        try { $gf = Join-Path (Get-AsoPurviewDir) "inventory-graph-$($c.TenantId).json"; if (Test-Path $gf) { Remove-Item $gf -Force }; $script:PurviewAllMode[$c.TenantId] = [bool]$Body.all; $f = Join-Path (Get-AsoPurviewDir) "inventory-$($c.TenantId).json"; foreach ($x in $f, "$f.errors") { if (Test-Path -LiteralPath $x) { Remove-Item -LiteralPath $x -Force } }; $script:PurviewStart[$c.TenantId] = Get-Date; Add-AsoPurviewConsole (New-AsoPurviewListCommand -Tenant $c -OutFile $f -All:([bool]$Body.all) -Areas $areas); $queued++
            if ($graphPreview) { try { $gi = @(Get-AsoPurviewGraphItems $c | Where-Object { -not $areas.Count -or ($_.kind -eq 'Sensitivity label' -and $areas -contains 'label') -or ($_.kind -eq 'Retention label' -and $areas -contains 'retentionlabel') }); if ($gi.Count) { Save-AsoJson -Object $gi -Path $gf -Depth 4 } } catch { } } }   # quick Graph preview after the job is queued, so it never delays the start
        catch { $lerr += "$($c.DisplayName): $($_.Exception.Message)" }
    }
    if (-not $queued -and $lerr.Count -and -not @($t | Where-Object { $_.Source -eq 'Demo' }).Count) { return New-AsoErr ($lerr -join ' | ') }
    @{ ok = $true; queued = $queued; message = $(if ($queued) { "ALSecuro reads what ALSO deployed in Purview in the background. This list fills in by itself." } else { '' }) + $(if ($lerr.Count) { " Not started: $($lerr -join ' | ')" } else { '' }) }
}
function Api-PurviewRows($Query) {
    $ids = @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' }); $rows = New-Object System.Collections.Generic.List[object]; $pending = @(); $progress = @(); $errors = @()
    foreach ($id in $ids) {
        $c = Get-AsoCustomer $id; if (-not $c) { continue }
        $src = $null
        if ($c.Source -eq 'Demo') { if ($script:PurviewStart.ContainsKey($id)) { $m = { param($k, $n, $i, $st, $mg, $ro) [pscustomobject]@{ kind = $k; name = $n; identity = $i; info = $(if ($mg) { '[Managed by SMBTool Purview Toolkit]' } else { '' }); managed = $mg; msdefault = (-not $mg -and $n -match '^(Default |DSPM for AI)'); changed = (Get-Date).Date.AddDays(-([math]::Abs($n.GetHashCode()) % 90)).ToUniversalTime().ToString('o'); state = $st; readonly = $ro } }
            $src = @((& $m 'DLP policy' 'BP-ALSO - DLP - Credit Card Numbers (EXO)' 'demo-dlp-1' 'TestWithoutNotifications' $true $false), (& $m 'DLP policy' 'Finance - IBAN protection' 'demo-dlp-2' 'Enable' $false $false), (& $m 'DLP policy' 'Default policy for devices' 'demo-dlp-3' 'TestWithNotifications' $false $false), (& $m 'DSPM for AI policy' 'DSPM for AI - Block sensitive info in Copilot' 'demo-ai-1' 'Enable' $false $false), (& $m 'Auto-labeling policy' 'Auto label - Customer data' 'demo-auto-1' 'TestWithoutNotifications' $false $false),
                (& $m 'Label policy' 'BP-ALSO - Default label policy' 'demo-lp-1' 'Published' $true $false), (& $m 'Sensitivity label' 'Confidential' 'demo-lbl-1' 'Active' $true $false), (& $m 'Sensitivity label' 'Internal' 'demo-lbl-2' 'Active' $false $false),
                (& $m 'Retention policy' 'Mail 7 years' 'demo-ret-1' 'Enabled' $false $false), (& $m 'Retention label' 'Contracts 10 years' 'demo-tag-1' 'KeepAndDelete' $false $false), (& $m 'Insider Risk policy' 'Data theft by departing users' 'demo-ir-1' 'Enabled' $false $false),
                (& $m 'DSPM for AI status' 'DSPM for AI / Copilot DLP policies' 'dspm' 'Present' $false $true)); if (-not $script:PurviewAllMode[$id]) { $src = @($src | Where-Object { $_.managed }) } } }
        elseif ($script:PurviewStart.ContainsKey($id)) { $src = Read-AsoPurviewJson (Join-Path (Get-AsoPurviewDir) "inventory-$id.json") $script:PurviewStart[$id] }
        $stillReading = $false
        if ($c.Source -ne 'Demo' -and $script:PurviewStart.ContainsKey($id)) {
            $li = Get-AsoPurviewLogInfo 'list' $id; $stillReading = -not $li.done
            if ($stillReading) { $pf = (Join-Path (Get-AsoPurviewDir) "inventory-$id.json.progress"); $ptxt = if (Test-Path -LiteralPath $pf) { (Get-Content -LiteralPath $pf -Raw).Trim() } else { 'Connecting to Security & Compliance...' }; $progress += "$($c.DisplayName): $ptxt" }
        }
        if ($c.Source -ne 'Demo' -and $stillReading -and $script:PurviewAllMode[$id]) {
            $g = Read-AsoPurviewJson (Join-Path (Get-AsoPurviewDir) "inventory-graph-$id.json") $script:PurviewStart[$id]
            if ($g) { $have = @(@($src) | Where-Object { $_ } | ForEach-Object { [string]$_.kind } | Select-Object -Unique); $extra = @($g | Where-Object { $_ -and [string]$_.kind -notin $have }); if ($extra.Count) { $src = @(@($src) | Where-Object { $_ }) + $extra } }
        }
        if ($c.Source -ne 'Demo' -and $script:PurviewStart.ContainsKey($id)) { $ef = Read-AsoPurviewJson (Join-Path (Get-AsoPurviewDir) "inventory-$id.json.errors") $script:PurviewStart[$id]; foreach ($e in @($ef | Where-Object { $_ })) { $errors += "$($c.DisplayName): $e" } }
        if ($null -eq $src) { if ($script:PurviewStart.ContainsKey($id)) { $pending += $c.DisplayName }; continue }
        if ($stillReading) { $pending += $c.DisplayName }
        foreach ($x in @($src | Where-Object { $_ -and $_.name })) {
            $r = [pscustomobject]@{ Tenant = $c.DisplayName; TenantId = $c.TenantId; State = 'Present'; Type = 'Purview'; Name = [string]$x.name; CurrentId = [string]$x.identity; Detail = ''; Family = "$([string]$x.kind)|$([string]$x.identity)"; Tier = ''; Risk = '' }
            $u = Register-AsoRow $r 'purview'
            $script:PurviewIndex[$u.id] = @{ kind = [string]$x.kind; identity = [string]$x.identity; guid = [string]$x.guid; parent = [string]$x.parent; name = [string]$x.name; tenantId = $c.TenantId; readonly = [bool]$x.readonly }
            $u | Add-Member -NotePropertyName typeTitle -NotePropertyValue ([string]$x.kind) -Force; $u | Add-Member -NotePropertyName section -NotePropertyValue 'Purview' -Force; $u | Add-Member -NotePropertyName info -NotePropertyValue ([string]$x.info) -Force
            $u | Add-Member -NotePropertyName source -NotePropertyValue $(if ($x.managed) { 'ALSO template' } elseif ($x.msdefault) { 'Microsoft default' } else { 'Existing' }) -Force; $u | Add-Member -NotePropertyName state -NotePropertyValue ([string]$x.state) -Force; $u | Add-Member -NotePropertyName oname -NotePropertyValue ([string]$x.oname) -Force; $u | Add-Member -NotePropertyName preview -NotePropertyValue ([bool]$x.preview) -Force; $u | Add-Member -NotePropertyName modified -NotePropertyValue $(if ($x.changed -is [datetime]) { $x.changed.ToUniversalTime().ToString('o') } else { [string]$x.changed }) -Force; $u | Add-Member -NotePropertyName readonly -NotePropertyValue ([bool]$x.readonly) -Force; $rows.Add($u)
        }
    }
    @{ ok = $true; rows = $rows.ToArray(); pending = $pending; progress = $progress; errors = $errors }
}
function Api-PurviewRemove($Body) {
    $sel = @($Body.rowIds | ForEach-Object { $script:PurviewIndex[[string]$_] } | Where-Object { $_ -and -not $_.readonly }); if (-not $sel.Count) { return New-AsoErr 'Select Purview items first.' }
    $what = [bool]$Body.whatIf
    if (-not $what) { $pg = Test-AsoProtectedGuard @($sel | ForEach-Object { [string]$_.tenantId } | Select-Object -Unique | ForEach-Object { Get-AsoCustomer $_ }); if ($pg) { return $pg } }
    $word = if ($Body.undo) { 'UNDO' } else { 'DELETE' }
    if (-not $what -and -not (Test-AsoConfirmed $Body $word)) { return New-AsoNeedConfirm -Typed $word "Remove $($sel.Count) Purview object(s) (DLP policies, label policies, labels, retention policies) from the customer tenant? A JSON copy is saved, but Undo cannot recreate Purview objects. Labels that are still in use cannot be removed." }
    $groups = @($sel | Group-Object { $_.tenantId })
    if ($groups.Count -gt 1) { return New-AsoErr 'Purview objects are removed for ONE customer at a time (removal cannot be undone). Select the items of one customer.' }
    $rc = Get-AsoCustomer $groups[0].Name
    if ($rc -and $rc.Source -ne 'Demo') { $np = New-AsoNeedPurviewSignIn @($rc); if ($np) { return $np } }   # same sign-in check as a Purview deployment, for both routes
    if ($rc -and $rc.Source -ne 'Demo') { $li = Get-AsoPurviewLogInfo 'remove' $rc.TenantId; $st0 = $script:PurviewStart[$rc.TenantId + '|res']; if ($li.exists -and -not $li.done -and $st0 -and ((Get-Date) - $st0).TotalMinutes -lt 30) { return New-AsoErr "A Purview removal for $($rc.DisplayName) is still running - wait until it has finished." } }
    $queued = 0; $names = @(); $copies = @()
    foreach ($g in $groups) {
        $c = Get-AsoCustomer $g.Name; $script:PurviewStart[$c.TenantId + '|res'] = Get-Date
        if (-not $script:PurviewResUndo) { $script:PurviewResUndo = @{} }; $script:PurviewResUndo[[string]$c.TenantId] = ([bool]$Body.undo -and -not $what -and $c.Source -ne 'Demo')
        if ($c.Source -eq 'Demo') { if (-not $script:PurviewResSel) { $script:PurviewResSel = @{} }; $script:PurviewResSel[[string]$c.TenantId] = @($g.Group | ForEach-Object { @{ kind = $_.kind; name = $_.name } }); $script:PurviewResWhat = $what; continue }
        try {
            $dir = Get-AsoPurviewDir; $tick = (Get-Date).Ticks; $in = Join-Path $dir "delete-$($c.TenantId)-$tick.json"; $res = Join-Path $dir "result-$($c.TenantId)-$tick.json"   # own files per run: a later preview can never change what a queued removal deletes
            if (-not $script:PurviewResFile) { $script:PurviewResFile = @{} }; $script:PurviewResFile[[string]$c.TenantId] = $res
            Save-AsoJson -Object @($g.Group | ForEach-Object { @{ kind = $_.kind; name = $_.name; identity = $_.identity; guid = $_.guid; parent = $_.parent } }) -Path $in -Depth 4
            $bk = Join-Path (Get-AsoBackupDir $c) ("purview-deleted-{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
            $cmd = New-AsoPurviewRemoveCommand -Tenant $c -InFile $in -ResultFile $res -BackupFile $bk -WhatIf $what; Add-AsoPurviewConsole $cmd; $queued++; if (-not $what) { Add-AsoChangeLogPending 'pvremove' $c $(if ($Body.undo) { 'Purview undo' } else { 'Purview removal' }) @{ ResultFile = $res; LogFile = [string]$cmd.Log } }; $names += $c.DisplayName; if (-not $what) { $copies += $bk }
        } catch { return New-AsoErr $_.Exception.Message }
    }
    # the JSON copy is the only way back (Undo cannot recreate Purview objects): say where it is
    @{ ok = $true; queued = $queued; backupFiles = @($copies); message = $(if ($queued) { "The Purview removal$(if ($what) { ' preview' }) for $($names -join ', ') runs in the background. The result appears here by itself.$(if ($copies.Count) { " A JSON copy of the removed objects is saved to: $($copies -join ', ')" })" } else { '' }) }
}
function Api-PurviewResult($Query) {
    $ids = @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' }); $rows = New-Object System.Collections.Generic.List[object]; $pending = @(); $progress = @()
    foreach ($id in $ids) {
        $c = Get-AsoCustomer $id; if (-not $c) { continue }; $k = $id + '|res'; if (-not $script:PurviewStart.ContainsKey($k)) { continue }
        if ($c.Source -eq 'Demo') { foreach ($x in @($(if ($script:PurviewResSel) { $script:PurviewResSel[$id] }) | Where-Object { $_ })) { $rows.Add([pscustomobject]@{ tenant = $c.DisplayName; type = [string]$x.kind; name = $x.name; outcome = $(if ($script:PurviewResWhat) { 'WhatIf' } else { 'Deleted' }); detail = 'Demo' }) }; continue }   # only what was selected in this run
        $rf = $(if ($script:PurviewResFile -and $script:PurviewResFile[$id]) { $script:PurviewResFile[$id] } else { Join-Path (Get-AsoPurviewDir) "result-$id.json" })
        $r = Read-AsoPurviewJson $rf $script:PurviewStart[$k]
        if ($null -eq $r) {
            $li = Get-AsoPurviewLogInfo 'remove' $id
            if ($li.done) { $rows.Add([pscustomobject]@{ tenant = $c.DisplayName; type = 'Purview'; name = 'Purview removal'; outcome = 'Failed'; detail = $(if ($li.text) { $li.text.Substring([math]::Max(0, $li.text.Length - 1500)) } else { 'The run ended without a result.' }) }) }
            else {
                $pending += $c.DisplayName
                # what the run is working on right now ("Removing DLP policy: X (2 of 5)"), written by the run before each item
                $pf = "$rf.progress"; if (Test-Path -LiteralPath $pf) { try { $pt = ([string](Get-Content -LiteralPath $pf -Raw -ErrorAction Stop)).Trim(); if ($pt -and (Get-Item -LiteralPath $pf).LastWriteTime -ge $script:PurviewStart[$k]) { $progress += "$($c.DisplayName): $pt" } } catch { } }
            }
            continue
        }
        foreach ($x in @($r | Where-Object { $_ })) { $rows.Add([pscustomobject]@{ tenant = $c.DisplayName; type = [string]$x.Type; name = [string]$x.Name; outcome = [string]$x.Outcome; detail = [string]$x.Detail }) }
        # a real Undo run that has finished: recorded once, so the Undo page shows the Purview deployment as undone
        if ($script:PurviewResUndo -and $script:PurviewResUndo[$id]) { $script:PurviewResUndo[$id] = $false; Add-AsoPurviewUndoRecord $id @($r | Where-Object { $_ -and [string]$_.Outcome -in 'Deleted', 'AlreadyGone', 'Removed' } | ForEach-Object { [string]$_.Name }) @($r | Where-Object { $_ -and [string]$_.Outcome -in 'Failed', 'Partial' } | ForEach-Object { [string]$_.Name }) }
    }
    @{ ok = $true; rows = $rows.ToArray(); pending = $pending; progress = @($progress) }
}

$script:ApplyStops = [hashtable]::Synchronized(@{})   # job id -> its own stop flag
function Api-ApplyRows($Body, [string]$Kind) {
    $incDrift = [bool]$Body.includeDrifted
    $rows = @(Get-AsoRowsByIds $Body.rowIds | Where-Object { $_.State -in 'Missing', 'Drifted' -and ($Kind -ne 'pkg' -or $_.State -eq 'Missing' -or ($incDrift -and $_.Type -ne 'ConditionalAccessPolicy')) })
    if (-not $rows.Count) { return New-AsoErr 'Select Missing / Drifted rows first.' }
    $dry = [bool]$Body.dry; $bg = [string]$Body.bg; if (-not (Test-AsoGuid $bg)) { return New-AsoErr 'Break-glass group id must be a GUID.' }
    $caState = if ($Body.caState -eq 'report') { 'enabledForReportingButNotEnforced' } else { 'disabled' }
    # per customer: the group(s) excluded from new Conditional Access policies (the ALSO break-glass group, or the customer's own - several are allowed)
    $bgMap = @{}; foreach ($m in @($Body.bgMap)) { if (-not $m -or -not $m.tenantId) { continue }; $gids = @(@($m.groupId) + @($m.groupIds) | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique); if (@($gids | Where-Object { $_ -notmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' }).Count -or $gids.Count -gt 10) { return New-AsoErr 'The chosen exclusion groups are not valid.' }; if ($gids.Count) { $bgMap[[string]$m.tenantId] = $gids } }
    # one more group to exclude, given by NAME: looked up in each customer (a group id belongs to one tenant, a name works for many customers)
    $xName = ([string]$Body.excludeGroupName).Trim(); if ($xName.Length -gt 256 -or $xName -match '[\x00-\x1f]') { return New-AsoErr 'The group name is not valid.' }
    $sets = if ($Kind -eq 'pkg') { $script:PkgSets } else { $script:CloneSets }
    $rows = @($rows | Where-Object { $sets.ContainsKey([string]$_.TenantId) })   # only rows of the LAST comparison: a customer that was unticked since then is never touched
    if ($Kind -ne 'pkg') {
        # rows of an older comparison (another window compared since, or this one was compared again) are refused as a whole - never applied against a different source
        $old = @($rows | Where-Object { -not $_.PSObject.Properties['CloneRun'] -or [string]$_.CloneRun -ne [string]$sets[[string]$_.TenantId].RunId }).Count
        if ($old -or ($Body.run -and [string]$Body.run -ne [string]$script:CloneRun)) { return New-AsoErr 'The comparison is out of date (a newer comparison has run since) - compare again, then tick what to apply. Nothing was changed.' }
    }
    if (-not $rows.Count) { return New-AsoErr 'The comparison is out of date - compare again, then tick what to apply.' }
    $notRun = @()
    if (-not $dry -and $Body.readyOnly) {
        # run the customers that are ready; the others (and kinds the GDAP roles do not cover) are listed as not started
        $sp = Get-AsoReadySplit @($rows | Group-Object TenantId | ForEach-Object { Get-AsoCustomer $_.Name }) @($rows | ForEach-Object { [string]$_.Type } | Select-Object -Unique)
        $why = @{}; foreach ($x in $sp.Skip) { $why[[string]$x.TenantId] = [string]$x.Reason }
        $notRun = @($rows | Where-Object { $why.ContainsKey([string]$_.TenantId) } | ForEach-Object { New-AsoNotStartedRow $_ "customer not ready - $($why[[string]$_.TenantId])" })
        $notRun += @($rows | Where-Object { $sp.SkipTypes.ContainsKey([string]$_.TenantId) -and [string]$_.Type -in $sp.SkipTypes[[string]$_.TenantId].Types } | ForEach-Object { New-AsoNotStartedRow $_ $sp.SkipTypes[[string]$_.TenantId].Reason })
        $rows = @($rows | Where-Object { [string]$_.TenantId -in $sp.Run -and -not ($sp.SkipTypes.ContainsKey([string]$_.TenantId) -and [string]$_.Type -in $sp.SkipTypes[[string]$_.TenantId].Types) })
        if (-not $rows.Count) { return New-AsoErr "None of the selected customers is ready for this change. $(@($sp.Skip | Select-Object -First 3 | ForEach-Object { "$($_.Name): $($_.Reason)" }) -join ' | ') Nothing was changed." }
    }
    $groups = @($rows | Group-Object TenantId, Family)
    $tenants = @($rows | Group-Object TenantId | ForEach-Object { Get-AsoCustomer $_.Name })
    if (-not $dry) {
        $pg0 = Test-AsoPilotGuard $Body $tenants "apply-$Kind"; if ($pg0) { return $pg0 }
        $nw = New-AsoNeedWriteFor $tenants @($rows | ForEach-Object { [string]$_.Type } | Select-Object -Unique) -SessionOnly:([bool]$Body.writeChecked); if ($nw) { return $nw }
        if (-not $Body.confirmed) {
            # the confirmation only talks about what is really being applied (tenant settings are not CA / Intune policies)
            $ty = @($rows | ForEach-Object { [string]$_.Type } | Select-Object -Unique)
            $caT = @($ty | Where-Object { $_ -in 'ConditionalAccessPolicy', 'NamedLocation', 'AuthStrength', 'AuthenticationContext' }); $setT = @($ty | Where-Object { $_ -in 'AuthorizationPolicy', 'AuthMethodConfig', 'AdminConsentRequestPolicy', 'DeviceRegistration', 'SecurityDefaults', 'SharePointSettings', 'AgentLifecycle', 'TenantSetting', 'AuthorizationPolicyBeta', 'AuthMethodsPolicyRoot', 'AuthFlowsPolicy', 'AppManagementPolicy', 'DirectorySetting', 'CrossTenantDefault', 'CollaborationRestrictions',
                    'IntuneTenantSettings', 'EnrollmentRestrictions', 'EnrollmentDeviceLimit', 'EnrollmentWhfb', 'EnrollmentEspDefault' })   # the Intune DEFAULT enrollment settings exist in every tenant: changed, never created
            $intT = @($ty | Where-Object { $_ -notin $caT -and $_ -notin $setT -and $_ -match 'Intune|AppProtection|AppConfig|Autopilot|Enrollment|Script|Update|Driver|Filter|Notification|Intent|GroupPolicy|RoleScopeTag|DeviceCategory|TermsAndConditions|AdmxUpload' })
            $exoSet = @($ty | Where-Object { $_ -like 'Exo*' -and [string](Get-AsoCloneType $_).Kind -eq 'singleton' }); $exoPol = @($ty | Where-Object { $_ -like 'Exo*' -and $_ -notin $exoSet })
            $parts = @(); if ($setT.Count) { $parts += 'Tenant-wide settings are changed to the values of the source (the previous values are saved).' }
            if ($ty -contains 'CrossTenantPartner') { $parts += 'Cross-tenant access settings for partner organisations are added or changed to the source values.' }
            if ($ty -contains 'PimRoleSettings') { $parts += 'PIM: the authentication context required to activate privileged roles is set where the source requires one (a backup restore also turns it off again where the backup had none - MFA on activation is then required).' }
            if ($caT.Count) { $isBackup = $Kind -ne 'pkg' -and @($rows | ForEach-Object { $sets[[string]$_.TenantId] } | Where-Object { $_ -and $_.Snapshot -and [string]$_.Snapshot.mode -eq 'Backup' }).Count
                $parts += $(if ($isBackup) { 'Conditional Access policies are restored in the state they had in the backup (on, off or report-only).' } else { "Conditional Access policies are created $(if ($Kind -eq 'pkg' -and $caState -eq 'disabled') { 'OFF' } else { 'REPORT-ONLY' })." }) }
            if ($intT.Count) { $parts += 'Intune policies, profiles and security baselines are created unassigned; existing ones are changed to the source values.' }
            if ($exoSet.Count) { $parts += 'Exchange Online organisation-wide settings (and the built-in default policies) are changed to the source values.' }
            if (@($ty | Where-Object { $_ -like 'Pv*' }).Count) { $parts += 'Purview labels, label policies, retention and DLP policies are created or changed to the source values (DLP policies keep the source mode, for example test mode); Microsoft''s own default policies are only compared, never created.' }
            if ($exoPol.Count) { $parts += 'Exchange Online / Defender for Office 365 policies are created with their recipient rules (all accepted domains where the source rule only named users or groups) or changed to the source values; default policies are only changed, never created.' }
            if (@($ty | Where-Object { $_ -like 'Mde*' }).Count) { $parts += 'Defender for Endpoint indicators are added or changed.' }
            return New-AsoNeedConfirm ("APPLY $($rows.Count) change(s) to $($tenants.Count) customer(s)? " + ($parts -join ' ') + ' Nothing is deleted, and a restore point is written (you can undo).') }
    }
    $payload = @($groups | ForEach-Object { $first = $_.Group[0]; $doc = if ($Kind -eq 'pkg') { $sets[$first.TenantId].Docs[$first.Family] } else { $sets[$first.TenantId].Snapshot }; @{ Tenant = (Get-AsoCustomer $first.TenantId); Rows = @($_.Group); Doc = $doc } })
    $stopFlag = [hashtable]::Synchronized(@{ stop = $false })   # this run's own flag: starting another apply never clears a Stop that was asked for
    $jobId = (Add-AsoWebJob -Name $(if ($dry) { 'Dry run' } else { 'Apply configuration' }) -Arguments @{ Groups = $payload; Dry = $dry; Bg = $bg; BgMap = $bgMap; XName = $xName; Asg = ([bool]$Body.assign -and $Kind -ne 'pkg'); SkipGrp = [bool]$Body.skipGroups; Ca = $caState; Drift = $incDrift; Stop = $stopFlag; NotRun = $notRun; PilotKind = "apply-$Kind" } -Script {
            foreach ($x in @($AsoArgs.NotRun)) { Write-AsoLog "Apply $($x.Tenant): $($x.Type)/$($x.Name) -> Skipped $($x.Detail)"; $x }
            $halt = New-AsoRunHalt
            foreach ($g in @($AsoArgs.Groups)) {
                if ($halt.Halt) { [pscustomobject]@{ Type = 'Deployment'; Name = "All selected items for $($g.Tenant.DisplayName)"; Action = ''; Outcome = 'Skipped'; Detail = 'Not started: the run was stopped because 3 customers in a row failed completely.'; TenantId = $g.Tenant.TenantId; Tenant = $g.Tenant.DisplayName; Id = '' }; continue }
                $t = $g.Tenant; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                # every exclusion counts: the break-glass group of this customer, a group id (single customer) and the group found by name
                $ex = @(); if ($AsoArgs.Bg) { $ex += [string]$AsoArgs.Bg }
                $xr = @()
                $hasCa = @($g.Rows | Where-Object { [string]$_.Type -eq 'ConditionalAccessPolicy' }).Count
                # a chosen group is read back in THIS customer first: no policy is created with an id that is not a security group here
                if ($hasCa -and $AsoArgs.BgMap -and $AsoArgs.BgMap.ContainsKey([string]$t.TenantId)) {
                    $badG = @(); $okNames = @()
                    foreach ($gid in @($AsoArgs.BgMap[[string]$t.TenantId])) { if ($t.Source -eq 'Demo') { $ex += $gid; continue }; $chk = Test-AsoExcludeGroupId -Tenant $t -Id $gid; if ($chk.Error) { $badG += $chk.Error } else { $ex += $gid; $okNames += $chk.Name } }
                    if ($badG.Count) {
                        $caRows = @($g.Rows | Where-Object { [string]$_.Type -eq 'ConditionalAccessPolicy' }); $g.Rows = @($g.Rows | Where-Object { [string]$_.Type -ne 'ConditionalAccessPolicy' })
                        $xr += @($caRows | ForEach-Object { [pscustomobject]@{ Type = 'ConditionalAccessPolicy'; Name = [string]$_.Name; Action = ''; Outcome = 'Failed'; Detail = "Not created: the group chosen to exclude cannot be used - $($badG -join '; '). Choose the group again."; TenantId = $t.TenantId; Id = '' } })
                    } elseif ($okNames.Count) { $xr += [pscustomobject]@{ Type = 'Group'; Name = ($okNames -join ', '); Action = ''; Outcome = 'Skipped'; Detail = "Not changed. $(if ($AsoArgs.Dry) { 'Would be excluded' } else { 'Excluded' }) from the new Conditional Access policies of this customer."; TenantId = $t.TenantId; Id = '' } }
                }
                if ($AsoArgs.XName -and $hasCa) { $xg = Resolve-AsoExcludeGroup -Tenant $t -Name ([string]$AsoArgs.XName); if ($xg.Id) { $ex += $xg.Id } else { $xr += $xg.Row } }
                $ex = @($ex | Where-Object { $_ } | Select-Object -Unique)
                try { $r = $(if (-not @($g.Rows).Count) { @() } else { Invoke-AsoCloneApply -Tenant $t -Rows $g.Rows -Snapshot $g.Doc -ExcludeGroupIds $ex -PackageCaState $AsoArgs.Ca -IncludeDrifted:([bool]$AsoArgs.Drift) -WhatIf:([bool]$AsoArgs.Dry) -SkipExclusionGroups:([bool]$AsoArgs.SkipGrp) -RestoreAssignments:([bool]$AsoArgs.Asg) -StopFlag $AsoArgs.Stop -OnProgress { param($m) Send-AsoMessage $m } }) }
                catch { $r = @([pscustomobject]@{ Type = 'Deployment'; Name = "All selected items for $($t.DisplayName)"; Action = ''; Outcome = 'Failed'; Detail = "Stopped for this customer: $(Get-AsoErrText $_)"; TenantId = $t.TenantId; Id = '' }) }
                $r = @($xr) + @($r)
                foreach ($x in $r) { $x | Add-Member -NotePropertyName Tenant -NotePropertyValue $t.DisplayName -Force; Write-AsoLog "Apply $($t.DisplayName): $($x.Type)/$($x.Name) -> $($x.Outcome) $($x.Detail)" }
                if (-not $AsoArgs.Dry) { Step-AsoRunHalt $halt ([string]$t.TenantId) $r }
                $r
            }
            Stop-AsoDemo } -OnDone { param($s, $j) $script:ApplyStops.Remove([string]$j.Info.id); $script:LastApply = @($s.Output | Where-Object { $_.PSObject.Properties['Outcome'] }); if (-not $j.Arguments.Dry) { Set-AsoPilotDone ([string]$j.Arguments.PilotKind) @($s.Output) }; Add-AsoChangeLogRun $(if ([string]$j.Arguments.PilotKind -eq 'apply-pkg') { 'Deploy' } else { 'Clone or restore' }) @($s.Output) $j $null $s; Format-AsoOutcomeSummary @($s.Output) 'Result:' })
    $script:ApplyStops[[string]$jobId] = $stopFlag
    @{ ok = $true; jobId = $jobId }
}

function Api-Undo($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if ($t.Count -ne 1) { return New-AsoErr 'Select exactly one customer.' }
    $rp = @(Get-AsoRestorePoints $t[0] | Where-Object { -not $_.Undone }) | Select-Object -First 1; if (-not $rp) { return New-AsoErr 'No deployment to undo for this customer.' }
    $dry = [bool]$Body.dry
    if (-not $dry) {
        $nw = New-AsoNeedWriteFor $t @($rp.Types); if ($nw) { return $nw }
        if (-not (Test-AsoConfirmed $Body 'UNDO')) { return New-AsoNeedConfirm -Typed 'UNDO' "Undo the apply from $($rp.Created)? $($rp.Created_n) created object(s) are DELETED, $($rp.Updated_n) updated one(s) are reverted." }
    }
    [void](Add-AsoWebJob -Name 'Undo apply' -Arguments @{ T = $t[0]; F = $rp.File; Dry = $dry } -Script {
            $t = $AsoArgs.T; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId }
            $r = Undo-AsoCloneApply -Tenant $t -RestorePointFile $AsoArgs.F -WhatIf:([bool]$AsoArgs.Dry); Stop-AsoDemo; $r } -OnDone { param($s, $j) Add-AsoChangeLogRun 'Undo' @($s.Output) $j $j.Arguments.T $s; Format-AsoOutcomeSummary @($s.Output) 'Undo:' })
    @{ ok = $true }
}

function Api-LicDetect($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $ov = [string]$Body.override
    if ($ov) { foreach ($c in $t) { [void](Set-AsoCustomer -TenantId $c.TenantId -LicenseOverride $ov); if ([string]$c.LicenseOverride -cne $ov) { Add-AsoLocalChange 'Customer licence override changed' $c } } }
    $t = @(Get-AsoTenantsFromBody $Body); $licTenants = $t
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    [void](Add-AsoWebJob -Name 'Detect licences' -Arguments @{ Tenants = @($t) } -Script {
            $cfg = Get-AsoConfig
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                [void](Invoke-AsoTenantAssessment -Tenant $t -Assessments @('Devices', 'Licensing') -Config $cfg)
            }
            Stop-AsoDemo } -OnDone ({ param($s) $m = @(); foreach ($c in $licTenants) { $r = Get-AsoResult $c.TenantId 'Licensing'; $m += "$($c.DisplayName): $(if ($r -and $r.Profile -and $r.Profile.Base) { $r.Profile.BaseLabel + $(if ($r.Profile.Inferred) { ' (inferred)' }) } else { 'could not determine - ' + (@($r.Notes) -join ' ') })" }; ($m -join ' || ') }.GetNewClosure()))
    @{ ok = $true }
}

function Api-LicInfo($Query) {
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($id in @(([string]$Query['tenants']) -split ',' | Where-Object { $_ })) {
        $c = Get-AsoCustomer $id; if (-not $c) { continue }; $r = Get-AsoResult $c.TenantId 'Licensing'
        if (-not $r) { $out.Add([pscustomobject]@{ tenant = $c.DisplayName; plan = ''; addons = ''; caps = ''; skus = ''; notes = 'Not detected yet - run an assessment for this customer.'; ok = $false }); continue }
        $p = $r.Profile
        $out.Add([pscustomobject]@{ tenant = $c.DisplayName; plan = $(if ($p) { [string]$p.BaseLabel + $(if ($p.Inferred) { ' (inferred from service plans)' }) + $(if ($p.Overridden) { ' (manual override)' }) } else { 'not detected' }); addons = $(if ($p) { @($p.Addons) -join ', ' } else { '' }); caps = $(if ($p) { @($p.Capabilities) -join ', ' } else { '' })
                skus = $(if ($p) { @($p.ActiveSkus) -join ', ' } else { '' }); notes = (@($r.Notes) -join ' | ') + $(if ($p -and [int]$p.Version -lt [int](Get-AsoLicMap).version) { ' | Detected with older rules - run an assessment to refresh.' } else { '' }); evidence = $(if ($p) { @($p.Evidence) -join '; ' } else { '' }); ok = [bool]($p -and $p.Base -and [int]$p.Version -ge [int](Get-AsoLicMap).version) })
    }
    @{ ok = $true; rows = $out.ToArray() }
}

function Format-AsoCloudPlans($Mdc) {
    # one line for the Defender for Cloud plans (never a token): which paid plans are on, in how many subscriptions
    if (-not $Mdc) { return 'Not read yet - run an assessment with Azure connected' }
    switch ([string]$Mdc.State) {
        'NotConnected' { return 'Azure not connected (no subscription) - connect Azure to detect Defender for Cloud plans' }
        'Unknown' { return '❔ Plans could not be read (needs Reader / Security Reader on the subscriptions)' }
    }
    $on = @(@($Mdc.Rows) | Where-Object { $_.On }); $n = [int]$Mdc.Subscriptions
    if (-not $on.Count) { return "⚠️ No paid Defender for Cloud plan on ($n subscription(s), free Foundational CSPM only)" }
    $names = @($on | Group-Object PlanName | Sort-Object Name | ForEach-Object { $sp = @($_.Group | ForEach-Object { [string]$_.SubPlan } | Where-Object { $_ } | Select-Object -Unique); "$($_.Name)$(if ($sp.Count) { ' ' + ($sp -join '/') })$(if ($_.Count -lt $n) { " ($($_.Count) of $n)" })" })
    "✅ $($names -join ', ')$(if ($n) { " - $n subscription(s)" })$(if ([string]$Mdc.State -eq 'Partial') { ' - some subscriptions could not be read' })"
}

function Api-LicPlan($Query) {
    <# Automatic deployment - by licence: per customer, which ALSO package fits each platform (Windows, Windows Server, Linux, macOS, iOS / iPadOS,
       Android, Conditional Access, Purview) - matched LIVE against the licensing guides synced from the ALSO GitHub repos (same engine the deployment
       uses). Read only: nothing to choose here. #>
    $fams = @(@(Get-AsoPackageFamilies) + @(Get-AsoPurviewFamily))
    $order = @('Windows', 'AIWindows11', 'WindowsServer', 'LinuxServer', 'LinuxDesktop', 'MacOS', 'iOS', 'Android', 'ConditionalAccess', 'Purview')
    $cols = @($order | ForEach-Object { $id = $_; $f = @($fams | Where-Object { $_.id -eq $id })[0]; if ($f) { [pscustomobject]@{ k = "f_$id"; l = $(switch ($id) { 'Windows' { 'Windows' } 'AIWindows11' { 'AI security (Windows 11)' } 'WindowsServer' { 'Windows Server' } 'LinuxServer' { 'Linux Server' } 'LinuxDesktop' { 'Linux Desktop' } 'MacOS' { 'macOS' } 'iOS' { 'iOS / iPadOS' } 'Android' { 'Android' } 'ConditionalAccess' { 'Conditional Access' } 'Purview' { 'Purview' } }) } } })
    $cols += [pscustomobject]@{ k = 'azure'; l = 'Azure (Defender for Cloud plans)' }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($id in @(([string]$Query['tenants']) -split ',' | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })) {
        $c = Get-AsoCustomer $id; if (-not $c) { continue }
        $row = [ordered]@{ tenantId = [string]$c.TenantId; tenant = [string]$c.DisplayName; licence = ''; notes = ''; azure = '' }
        $p = $null; try { $p = Get-AsoTenantProfileFromResult $c } catch { }
        if (-not $p) { $row.licence = 'Licences not read yet - run an assessment'; foreach ($col in $cols) { $row[$col.k] = '-' }; $rows.Add([pscustomobject]$row); continue }
        $row.licence = "$([string]$p.BaseLabel)$(if (@($p.Addons).Count) { ' + ' + ((@($p.Addons) | ForEach-Object { switch ($_) { 'PurviewSuite' { 'Purview Suite' } 'DefenderSuite' { 'Defender Suite' } default { $_ } } }) -join ' + ') })"
        $notes = @()
        $recs = @(); try { $recs = @(Get-AsoPackageRecommendations -Tenant $c -Profile $p) } catch { $notes += "Licensing guides could not be read: $($_.Exception.Message)" }
        foreach ($col in $cols) {
            if ($col.k -eq 'azure') { continue }
            $fid = $col.k.Substring(2); $r = @($recs | Where-Object { $_.Family -eq $fid })[0]
            if (-not $r) { $row[$col.k] = '-'; continue }
            $mark = Format-AsoSupport ([string]$r.Support)
            $tierTxt = if ($r.Family -in 'WindowsServer', 'LinuxServer' -and $r.Eligible) { ([string]$r.Evidence -split ':')[0] } else { [string]$r.Tier }
            $row[$col.k] = if (-not $r.Eligible) { "❌ Not covered" } else { (@($tierTxt, $mark) | Where-Object { $_ }) -join ' - ' }
            if ($r.Applies -and [string]$r.Applies -match 'device') { $row[$col.k] += " ($([string]$r.Applies))" }
            if (-not $r.Eligible -and $r.Reason) { $notes += "$($col.l): $([string]$r.Reason)" }
            elseif ($r.LicenceNote) { $notes += "$($col.l): $([string]$r.LicenceNote)" }
        }
        # Azure: the Microsoft Defender for Cloud plans of the customer's connected subscriptions (read at the Licensing assessment)
        $row.azure = Format-AsoCloudPlans $p.CloudPlans
        $row.notes = ($notes | Select-Object -Unique) -join ' | '
        $rows.Add([pscustomobject]$row)
    }
    @{ ok = $true; columns = $cols; rows = $rows.ToArray(); guides = @(Get-AsoLicenseGuideInfo | ForEach-Object { "$($_.Source): $($_.Text)" }) }
}

function Api-Recs($Query) {
    $ids = @(([string]$Query['tenants']) -split ',' | Where-Object { $_ }); $rows = New-Object System.Collections.Generic.List[object]
    foreach ($id in $ids) {
        $c = Get-AsoCustomer $id; if (-not $c) { continue }; $r = Get-AsoResult $c.TenantId 'Licensing'; if (-not $r) { continue }
        $t = @($r.Tables | Where-Object { $_.Id -eq 'recommendations' })[0]
        foreach ($x in @($t.Rows)) { $rows.Add([pscustomobject]@{ tenant = $c.DisplayName; family = $x.Title; tier = $x.Tier; support = (Format-AsoSupport ([string]$x.Support)); applicable = [bool]$x.Eligible; devices = $x.Applies; evidence = $(if ($x.Eligible) { $x.Evidence } else { $x.Reason }) }) }
    }
    @{ ok = $true; rows = $rows.ToArray() }
}

function ConvertFrom-AsoTierOverride([string]$Text) { $h = @{}; foreach ($p in ($Text -split '[,;]')) { $kv = $p.Split(':'); if ($kv.Count -eq 2 -and $kv[0].Trim() -and $kv[1].Trim()) { $h[$kv[0].Trim()] = $kv[1].Trim() } }; $h }

function Api-PkgCompare($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    $ns = New-AsoNeedScopes $t @('PolicyRead'); if ($ns) { return $ns }
    $ov = ConvertFrom-AsoTierOverride ([string]$Body.tierOverride); $only = -not [bool]$Body.all; $script:PkgSets = @{}
    $fam = @($Body.families | Where-Object { $_ -match '^[A-Za-z0-9]+$' })
    if ($Body.importId) {
        $doc = $script:ImportDocs[[string]$Body.importId]; if (-not $doc) { return New-AsoErr 'The imported folder is no longer loaded - import it again.' }
        $doc.compareContent = [bool]$Body.contentCompare
        [void](Add-AsoWebJob -Name 'Compare imported policies' -Arguments @{ Tenants = @($t); Doc = $doc } -Script {
                foreach ($t in @($AsoArgs.Tenants)) {
                    if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                    try {
                        $rows = @(Test-AsoTenantAgainstSnapshot -Tenant $t -Snapshot $AsoArgs.Doc -OnProgress { param($m) Send-AsoMessage $m })
                        foreach ($r in $rows) { $r | Add-Member -NotePropertyName Family -NotePropertyValue 'Import' -Force; $r | Add-Member -NotePropertyName Tier -NotePropertyValue 'JSON' -Force }
                        [pscustomobject]@{ Tenant = $t; Rows = $rows; Docs = @{ Import = $AsoArgs.Doc } }
                    } catch { [pscustomobject]@{ Tenant = $t; Rows = @(); Docs = @{}; Error = (Get-AsoErrText $_) } }   # one customer failing never stops the others
                }
                Stop-AsoDemo } -OnDone { param($s) foreach ($set in @($s.Output)) { if ($set.Tenant) { $script:PkgSets[$set.Tenant.TenantId] = $set } }; Format-AsoCompareSummary @($s.Output) 'Comparison with the imported JSON finished.' })
        return @{ ok = $true }
    }
    [void](Add-AsoWebJob -Name 'Compare packages' -Arguments @{ Tenants = @($t); Ov = $ov; Only = $only; Fam = $fam; Cc = [bool]$Body.contentCompare } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                try {
                    $profile = Get-AsoTenantProfileFromResult $t; if (-not $profile) { $profile = Get-AsoLicenseProfile -Tenant $t }
                    $plan = Get-AsoPackagePlan -Tenant $t -Profile $profile -Families @($AsoArgs.Fam) -TierOverride $AsoArgs.Ov -OnlyApplicable ([bool]$AsoArgs.Only) -CompareContent ([bool]$AsoArgs.Cc) -OnProgress { param($m) Send-AsoMessage $m }
                    [pscustomobject]@{ Tenant = $t; Rows = @($plan.Rows); Docs = $plan.Docs }
                } catch { [pscustomobject]@{ Tenant = $t; Rows = @(); Docs = @{}; Error = (Get-AsoErrText $_) } }   # one customer failing never stops the others
            }
            Stop-AsoDemo } -OnDone { param($s) foreach ($set in @($s.Output)) { if ($set.Tenant) { $script:PkgSets[$set.Tenant.TenantId] = $set } }; Format-AsoCompareSummary @($s.Output) 'Package comparison finished.' })
    @{ ok = $true }
}

function Format-AsoCompareSummary($Sets, [string]$Ok) {
    $bad = @($Sets | Where-Object { $_ -and $_.PSObject.Properties['Error'] -and $_.Error })
    foreach ($b in $bad) { Write-AsoLog "Compare failed for $($b.Tenant.DisplayName): $($b.Error)" 'WARN' }
    if ($bad.Count) { "$Ok Not compared: " + (($bad | ForEach-Object { "$($_.Tenant.DisplayName) ($($_.Error))" }) -join '; ') } else { $Ok }
}

function Api-FixBuild($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $rows = New-Object System.Collections.Generic.List[object]; $script:LastFix = New-Object System.Collections.Generic.List[object]
    foreach ($c in $t) { foreach ($r in (Get-AsoRemediationPlan -Tenant $c)) { $id = [guid]::NewGuid().ToString('N'); $script:RowIndex[$id] = $r; $script:LastFix.Add($r)
            $rows.Add([pscustomobject]@{ id = $id; tenant = $r.Tenant; severity = $r.Severity; finding = $r.Finding; kind = $r.Kind; action = $r.Action; policies = $r.Policies; howto = $r.Howto; available = $r.Available }) } }
    @{ ok = $true; rows = $rows.ToArray() }
}

function Api-FixApply($Body) {
    $rows = @(Get-AsoRowsByIds $Body.rowIds); if (-not $rows.Count) { return New-AsoErr 'Select fixes first.' }
    $dry = [bool]$Body.dry; $bg = [string]$Body.bg; if (-not (Test-AsoGuid $bg)) { return New-AsoErr 'Break-glass group id must be a GUID.' }
    $manual = @($rows | Where-Object Kind -eq 'manual'); $pkg = @($rows | Where-Object Kind -eq 'package')
    if (-not $dry -and $pkg.Count) {
        $nw = New-AsoNeedWrite @($pkg | Group-Object TenantId | ForEach-Object { Get-AsoCustomer $_.Name }) @($pkg | ForEach-Object { [string]$_.Type } | Select-Object -Unique); if ($nw) { return $nw }
    }
    if (-not $dry -and $pkg.Count -and -not $Body.confirmed) { return New-AsoNeedConfirm ("APPLY $($pkg.Count) package fix(es)? " + $(if (@($pkg | Where-Object { [string]$_.Type -in 'ConditionalAccessPolicy', 'NamedLocation', 'AuthStrength', 'AuthenticationContext' }).Count) { 'Conditional Access policies are created OFF. ' } else { '' }) + $(if (@($pkg | Where-Object { [string]$_.Type -match 'Intune|AppProtection|Autopilot|Enrollment|Script|Update' }).Count) { 'Intune policies are created unassigned. ' } else { '' }) + 'Nothing is deleted, and a restore point is written (you can undo). Manual items are not changed.') }
    if ($pkg.Count) {
        $payload = @($pkg | Group-Object TenantId | ForEach-Object { @{ Tenant = (Get-AsoCustomer $_.Name); Rows = @($_.Group) } })
        [void](Add-AsoWebJob -Name $(if ($dry) { 'Fix preview' } else { 'Apply fixes' }) -Arguments @{ Groups = $payload; Dry = $dry; Bg = $bg } -Script {
                foreach ($g in @($AsoArgs.Groups)) {
                    $t = $g.Tenant; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                    $ex = if ($AsoArgs.Bg) { @($AsoArgs.Bg) } else { @() }
                    try { $rr = @(Invoke-AsoRemediationPackages -Tenant $t -PlanRows $g.Rows -ExcludeGroupIds $ex -WhatIf:([bool]$AsoArgs.Dry) -OnProgress { param($m) Send-AsoMessage $m }) }
                    catch { $rr = @([pscustomobject]@{ Type = 'Fix'; Name = "All selected fixes for $($t.DisplayName)"; Action = ''; Outcome = 'Failed'; Detail = "Stopped for this customer: $(Get-AsoErrText $_)"; TenantId = $t.TenantId; Id = '' }) }
                    foreach ($x in $rr) { if ($x.PSObject.Properties['Outcome']) { $x | Add-Member -NotePropertyName Tenant -NotePropertyValue $t.DisplayName -Force }; $x }
                }
                Stop-AsoDemo } -OnDone { param($s, $j) $script:LastApply = @($s.Output | Where-Object { $_.PSObject.Properties['Outcome'] }); Add-AsoChangeLogRun 'Deploy' @($s.Output) $j $null $s; Format-AsoOutcomeSummary @($s.Output) 'Package fixes:' })
    }
    @{ ok = $true; message = $(if ($pkg.Count) { "$($pkg.Count) package fix(es) $(if ($dry) { 'previewed' } else { 'started' })." } else { '' }) + $(if ($manual.Count) { " $($manual.Count) manual item(s): follow the steps in the table (or export the plan)." } else { '' }) }
}
