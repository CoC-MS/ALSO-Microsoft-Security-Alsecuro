# JSON API used by the web UI. Every state-changing action that could alter a customer tenant requires { confirmed: true } (the UI asks the operator first).

$script:ActiveJobs = New-Object System.Collections.ArrayList
$script:JobHistory = New-Object System.Collections.Generic.List[object]
$script:JobSeq = 0
$script:JobQueue = $null
$script:Progress = @{ value = 0; text = '' }
$script:ConsoleQueue = New-Object System.Collections.Queue
$script:ConsoleProc = $null; $script:ConsoleOnExit = $null; $script:QueueText = 'No console running.'
$script:SyncText = 'Policies: not checked yet'; $script:SyncTick = [datetime]::MinValue
$script:RowIndex = @{}; $script:PkgSets = @{}; $script:CloneSets = @{}; $script:PendingSbd = @()
$script:LastResultSummary = @{ pkg = ''; clone = '' }

function Initialize-AsoApp {
    $script:JobQueue = New-AsoJobQueue
    $script:SyncTick = (Get-Date).AddMinutes(-9999)
    if ((Get-AsoConfig).autoSync.checkOnStart -ne $false) { [void](Start-AsoSyncJob $false) }
}

# ---------- jobs ----------
function Add-AsoWebJob {
    param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone)
    $job = Start-AsoJob -Name $Name -Script $Script -Arguments $Arguments -Queue $script:JobQueue
    $script:JobSeq++
    $info = [pscustomobject]@{ id = $script:JobSeq; name = $Name; state = 'running'; summary = ''; error = ''; started = (Get-Date).ToUniversalTime().ToString('o'); finished = '' }
    $job | Add-Member -NotePropertyName OnDone -NotePropertyValue $OnDone -Force
    $job | Add-Member -NotePropertyName Info -NotePropertyValue $info -Force
    [void]$script:ActiveJobs.Add($job)
    $info.id
}

function Format-AsoOutcomeSummary($Rows, [string]$Prefix) {
    $o = @($Rows | Where-Object { $_.PSObject.Properties['Outcome'] -and $_.Outcome }); $f = @($o | Where-Object Outcome -eq 'Failed')
    "$Prefix " + ((($o | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')) + $(if ($f.Count) { ' | Failures: ' + (($f | Select-Object -First 4 | ForEach-Object { "$($_.Name): $($_.Detail)" }) -join ' || ') } else { '' })
}

function Invoke-AsoTick {
    $m = $null
    while ($script:JobQueue.Messages.TryDequeue([ref]$m)) {
        if ($m -like 'PROGRESS|*') { $p = $m.Split('|'); $script:Progress.value = [double]$p[1]; $script:Progress.text = $p[2] } else { $script:Progress.text = $m }
    }
    foreach ($j in @($script:ActiveJobs)) {
        if (-not $j.Handle.IsCompleted) { continue }
        [void]$script:ActiveJobs.Remove($j)
        $st = Get-AsoJobState $j; $j.Info.finished = (Get-Date).ToUniversalTime().ToString('o')
        if ($st.Failed) { $j.Info.state = 'failed'; $j.Info.error = [string]$st.Error; Write-AsoLog "$($j.Name) failed: $($st.Error)" 'ERROR' } else { $j.Info.state = 'done' }
        if ($j.OnDone) { try { $sum = & $j.OnDone $st; if ($sum) { $j.Info.summary = [string]($sum | Select-Object -Last 1) } } catch { Write-AsoLog "OnDone error ($($j.Name)): $($_.Exception.Message)" 'ERROR' } }
        $script:JobHistory.Insert(0, $j.Info); if ($script:JobHistory.Count -gt 25) { $script:JobHistory.RemoveAt(25) }
        if ($script:ActiveJobs.Count -eq 0) { $script:Progress.value = 0 }
    }
    if ($script:ConsoleProc -and $script:ConsoleProc.HasExited) { $script:ConsoleProc = $null; if ($script:ConsoleOnExit) { $cb = $script:ConsoleOnExit; $script:ConsoleOnExit = $null; try { & $cb } catch { Write-AsoLog "Console exit hook: $($_.Exception.Message)" 'WARN' } } }
    if (-not $script:ConsoleProc -and $script:ConsoleQueue.Count -gt 0) {
        $task = $script:ConsoleQueue.Dequeue()
        try { $script:ConsoleProc = & $task.Action; $script:ConsoleOnExit = $task.OnExit; $script:QueueText = "Running: $($task.Title) ($($script:ConsoleQueue.Count) more queued)" }
        catch { $script:QueueText = "Failed to start $($task.Title): $($_.Exception.Message)"; Write-AsoLog "$($task.Title): $($_.Exception.Message)" 'ERROR' }
    } elseif (-not $script:ConsoleProc -and $script:QueueText -like 'Running*') { $script:QueueText = 'Console queue finished. Import the latest reports to see results on the dashboard.' }
    $cfg = Get-AsoConfig; $iv = [int]$cfg.autoSync.intervalMinutes; if ($iv -lt 5) { $iv = 60 }
    if ($cfg.autoSync.enabled -ne $false -and ((Get-Date) - $script:SyncTick).TotalMinutes -ge $iv -and $script:ActiveJobs.Count -eq 0) { [void](Start-AsoSyncJob $false) }
}

function Add-AsoConsoleTask([string]$Title, [scriptblock]$Action, [scriptblock]$OnExit = $null) { $script:ConsoleQueue.Enqueue(@{ Title = $Title; Action = $Action; OnExit = $OnExit }); $script:QueueText = "Queued: $Title ($($script:ConsoleQueue.Count) waiting)" }

function Start-AsoSyncJob([bool]$Force) {
    $script:SyncTick = Get-Date; $script:SyncText = 'Policies: checking GitHub for updates...'
    $f = $Force
    Add-AsoWebJob -Name 'Check for policy updates' -Arguments @{ Force = $f } -Script { Invoke-AsoAutoSync -Force:([bool]$AsoArgs.Force) -OnProgress { param($m) Send-AsoMessage $m } } -OnDone { param($s)
        $sum = @($s.Output | Where-Object { $_.PSObject.Properties['Checked'] }) | Select-Object -First 1; $when = (Get-Date).ToString('HH:mm')
        if ($s.Failed -or -not $sum) { $script:SyncText = "Policies: could not check ($when) - using cached copy"; return 'Could not reach GitHub - cached policies in use.' }
        elseif ($sum.Updated) { $script:SyncText = "Policies: $($sum.Updated) repo(s) updated at $when ($($sum.Added) new, $($sum.Changed) changed files)"; return ($sum.Messages -join ' | ') }
        elseif ($sum.Failed -gt 0 -and $sum.Checked -eq 0) { $script:SyncText = "Policies: GitHub not reachable ($when) - using cached copy"; return 'Could not reach GitHub - cached policies in use.' }
        else { $script:SyncText = "Policies: up to date ($when)" + $(if ($sum.Failed) { ", $($sum.Failed) repo(s) unreachable" } else { '' }); return '' } }
}

# ---------- helpers ----------
function Get-AsoCustomerRows {
    foreach ($c in Get-AsoCustomers) {
        $results = @(Get-AsoAllResultIds | ForEach-Object { Get-AsoResult $c.TenantId $_ } | Where-Object { $_ })
        $f = @($results | ForEach-Object { $_.Findings } | Where-Object { $_ })
        $last = ($results | ForEach-Object { [datetime]$_.GeneratedUtc } | Sort-Object -Descending | Select-Object -First 1)
        $demo = ($c.Source -eq 'Demo'); $signed = $demo -or (Test-AsoSignedIn -Tenant $c)
        $lic = $results | Where-Object { $_.Id -eq 'Licensing' } | Select-Object -First 1
        [pscustomobject]@{
            tenantId = $c.TenantId; name = $c.DisplayName; domain = $c.DefaultDomain; source = $c.Source
            session = $(if ($demo) { 'Demo' } elseif ($signed) { 'Signed in' } else { 'Sign-in needed' }); write = ($demo -or (Test-AsoSignedIn -Tenant $c -Client GraphWrite))
            lastAssessed = $(if ($last) { $last.ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { '' }); score = $(if ($results.Count) { Get-AsoHealthScore $f } else { $null })
            critical = @($f | Where-Object Severity -eq 'Critical').Count; high = @($f | Where-Object Severity -eq 'High').Count
            plan = $(if ($lic -and $lic.Profile) { [string]$lic.Profile.BaseLabel + $(if (@($lic.Profile.Addons).Count) { ' + ' + (@($lic.Profile.Addons) -join ' + ') } else { '' }) } else { '' })
        }
    }
}

function Get-AsoTenantsFromBody($Body, [switch]$AllIfEmpty) {
    $ids = @($Body.tenantIds | Where-Object { $_ })
    if (-not $ids.Count -and ($Body.all -or $AllIfEmpty)) { return @(Get-AsoCustomers) }
    @($ids | ForEach-Object { Get-AsoCustomer ([string]$_) } | Where-Object { $_ })
}
function Test-AsoNeedSignIn($Tenants) { @($Tenants | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_) } | ForEach-Object { $_.DisplayName }) }
function Test-AsoNeedWrite($Tenants) { @($Tenants | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_ -Client GraphWrite) } | ForEach-Object { $_.DisplayName }) }
function New-AsoErr([string]$Msg) { @{ ok = $false; error = $Msg } }
function New-AsoNeedConfirm([string]$Msg) { @{ ok = $false; needsConfirm = $true; message = $Msg } }

function Register-AsoRow($Row, [string]$Kind) {
    $id = [guid]::NewGuid().ToString('N'); $script:RowIndex[$id] = $Row
    [pscustomobject]@{ id = $id; tenant = $Row.Tenant; tenantId = $Row.TenantId; state = $Row.State; type = $Row.Type; name = $Row.Name; risk = $Row.Risk; detail = $Row.Detail; family = [string]$Row.Family; tier = [string]$Row.Tier }
}
function Get-AsoRowsByIds($Ids) { @($Ids | ForEach-Object { $script:RowIndex[[string]$_] } | Where-Object { $_ }) }

function Test-AsoGuid([string]$s) { (-not $s) -or ($s -match '^[0-9a-fA-F\-]{36}$') }

# ---------- API router ----------
function Invoke-AsoApi {
    param([string]$Method, [string]$Path, $Body, $Query, $Ctx)
    $key = "$Method $Path"
    switch ($key) {
        'GET state' { return Get-AsoApiState }
        'GET ping' { return @{ ok = $true } }
        'POST quit' { $script:Web.Running = $false; return @{ ok = $true } }
        'GET log' {
            $f = Join-Path (Get-AsoSubDir 'logs') ('aso-{0}.log' -f (Get-Date).ToString('yyyyMMdd')); $pos = [long]($Query['pos']); if (-not $pos) { $pos = 0 }
            if (-not (Test-Path $f)) { return @{ ok = $true; pos = 0; text = '' } }
            $len = (Get-Item $f).Length; if ($pos -gt $len -or $pos -le 0) { $pos = [math]::Max(0, $len - 20000) }
            $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite'); [void]$fs.Seek($pos, 'Begin'); $txt = (New-Object IO.StreamReader($fs)).ReadToEnd(); $np = $fs.Position; $fs.Close()
            return @{ ok = $true; pos = $np; text = $txt }
        }
        'GET settings' { return @{ ok = $true; dataDir = (Get-AsoDataDir); version = '1.0'; pwsh = $PSVersionTable.PSVersion.ToString(); config = (Get-AsoConfig).thresholds } }
        'POST openfolder' {
            $p = switch ([string]$Body.what) { 'data' { Get-AsoDataDir } 'reports' { Get-AsoSubDir 'reports' } 'golden' { Get-AsoGoldenDir } default { $null } }
            if (-not $p) { return New-AsoErr 'Unknown folder.' }; Start-Process $p; return @{ ok = $true }
        }
        'POST openconfig' { Start-Process (Join-Path (Get-AsoRoot) 'config/app.json'); return @{ ok = $true } }
        # --- customers & sign-in ---
        'POST signin' { [void](Add-AsoWebJob -Name 'Customer sign-in (browser)' -Script { Connect-AsoTenant | Out-Null } -OnDone { param($s) 'Signed in.' }); return @{ ok = $true } }
        'POST partner' { [void](Add-AsoWebJob -Name 'Partner sign-in (GDAP import)' -Script { $c = Connect-AsoPartner; Send-AsoMessage "Imported $(@($c).Count) GDAP customer(s)" } -OnDone { param($s) 'GDAP customers imported.' }); return @{ ok = $true } }
        'POST demo' { Initialize-AsoDemo -RegisterCustomers; Stop-AsoDemo; return @{ ok = $true; message = 'Demo customers loaded (fake data).' } }
        'POST remove' {
            $t = Get-AsoTenantsFromBody $Body; if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
            if (-not $Body.confirmed) { return New-AsoNeedConfirm "Remove $($t.Count) customer(s) from ALSecuro and delete their stored data on this computer? Nothing changes in the tenants." }
            foreach ($c in $t) { Remove-AsoCustomer -TenantId $c.TenantId -DeleteData }; return @{ ok = $true }
        }
        'POST signout' { Disconnect-AsoAll; return @{ ok = $true } }
        'POST azuresignin' { foreach ($c in (Get-AsoTenantsFromBody $Body)) { [void](Add-AsoWebJob -Name "Azure sign-in $($c.DisplayName)" -Arguments @{ T = $c.TenantId } -Script { Connect-AsoAzure -TenantId $AsoArgs.T | Out-Null } -OnDone { param($s) 'Azure sign-in complete.' }) }; return @{ ok = $true } }
        'POST writesignin' {
            $t = @(Get-AsoTenantsFromBody $Body | Where-Object { $_.Source -ne 'Demo' }); if (-not $t.Count) { return @{ ok = $true; message = 'Demo customers need no write sign-in.' } }
            if (-not $Body.confirmed) { return New-AsoNeedConfirm 'This asks for WRITE permissions (Conditional Access, authentication methods, Intune policies, groups) for the selected customers. Sign in with an admin of each customer. Continue?' }
            foreach ($c in $t) { [void](Add-AsoWebJob -Name "Enable changes $($c.DisplayName)" -Arguments @{ T = $c.TenantId } -Script { Connect-AsoTenantWrite -TenantId $AsoArgs.T | Out-Null } -OnDone { param($s) 'Changes enabled for this session.' }) }; return @{ ok = $true }
        }
        # --- assessments / dashboard ---
        'POST assess' { return Api-Assess $Body }
        'POST dashboard' { $p = Export-AsoDashboard; return @{ ok = $true; url = '/reports/dashboard.html' } }
        'GET alerts' { return Api-Alerts $Query }
        'POST alerts/refresh' { return Api-AlertsRefresh $Body }
        # --- stage 1 / sources ---
        'GET sources' { return @{ ok = $true; sources = @(Get-AsoPolicySourceStatus); text = $script:SyncText } }
        'POST sync' { [void](Start-AsoSyncJob ([bool]$Body.force)); return @{ ok = $true } }
        'POST sbd' { return Api-Sbd $Body }
        'POST sbd/drift' { return Api-SbdDrift $Body }
        'POST import' { return Api-Import $Body }
        # --- azure / zero trust ---
        'GET azure/ready' { $r = Get-AsoAzureRemediationReadiness; return @{ ok = $true; ready = $r.Ready; missing = @($r.Missing) } }
        'POST azure' { return Api-Azure $Body }
        'GET zt/status' { return @{ ok = $true; status = (Get-AsoZtBundleStatus) } }
        'POST zt/run' { return Api-ZeroTrust $Body }
        'GET secassess' { return Api-SecAssess }
        'POST zt/build' { Start-AsoZtBundleBuild | Out-Null; return @{ ok = $true; message = 'Engine bundle build started in a console window (needs internet once).' } }
        # --- clone / backup ---
        'GET golden' { return @{ ok = $true; items = @(Get-AsoGoldenSnapshots | ForEach-Object { [pscustomobject]@{ id = [IO.Path]::GetFileName($_.File); name = $_.Name; source = $_.Source; created = $_.Created; resources = $_.Resources } }); types = @(Get-AsoCloneTypes | ForEach-Object { [pscustomobject]@{ id = $_.Id; title = $_.Title } }) } }
        'POST golden/create' { return Api-GoldenCreate $Body }
        'POST golden/import' {
            $tmp = Join-Path ([IO.Path]::GetTempPath()) ('aso-import-' + [guid]::NewGuid().ToString('N') + '.json'); [IO.File]::WriteAllText($tmp, [string]$Body.content)
            try { [void](Import-AsoSnapshotFile $tmp); return @{ ok = $true } } catch { return New-AsoErr $_.Exception.Message } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
        }
        'GET golden/export' {
            $n = [string]$Query['id']; $f = Resolve-AsoSafePath (Get-AsoGoldenDir) $n; if (-not $f) { return New-AsoErr 'Not found.' }
            Send-AsoFile $Ctx $f $script:CspApp $n; return [pscustomobject]@{ __sent = $true }
        }
        'POST golden/delete' { $f = Resolve-AsoSafePath (Get-AsoGoldenDir) ([string]$Body.id); if ($f) { if (-not $Body.confirmed) { return New-AsoNeedConfirm 'Delete this golden configuration file?' }; Remove-Item $f -Force }; return @{ ok = $true } }
        'POST clone/compare' { return Api-CloneCompare $Body }
        'GET clone' { return Api-ResultSet 'clone' }
        'POST clone/apply' { return Api-ApplyRows $Body 'clone' }
        'POST undo' { return Api-Undo $Body }
        'POST backup' { return Api-Backup $Body }
        'POST backup/compare' { return Api-BackupCompare $Body }
        'GET backups' { $t = Get-AsoCustomer ([string]$Query['tenant']); if (-not $t) { return @{ ok = $true; backups = @(); restorePoints = @() } }; return @{ ok = $true; backups = @(Get-AsoBackups -Tenant $t | ForEach-Object { [pscustomobject]@{ created = $_.Created; resources = $_.Resources; sizeKB = $_.SizeKB; types = $_.Types } }); restorePoints = @(Get-AsoRestorePoints $t | ForEach-Object { [pscustomobject]@{ created = $_.Created; snapshot = $_.Snapshot; createdN = $_.Created_n; updatedN = $_.Updated_n } }) } }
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

function Get-AsoApiState {
    @{
        ok = $true; customers = @(Get-AsoCustomerRows)
        jobs = (@($script:ActiveJobs | ForEach-Object { $_.Info }) + $script:JobHistory.ToArray())
        progress = $script:Progress; queue = $script:QueueText; sync = $script:SyncText
        assessments = @(Get-AsoAssessmentCatalog | ForEach-Object { [pscustomobject]@{ id = $_.Id; title = $_.Title } })
        busy = ($script:ActiveJobs.Count -gt 0)
    }
}

# ---------- operations ----------
function Api-Assess($Body) {
    $targets = @(Get-AsoTenantsFromBody $Body); if (-not $targets.Count) { return New-AsoErr 'Select customers (or choose all).' }
    $ids = @($Body.ids | Where-Object { $_ }); if (-not $ids.Count) { return New-AsoErr 'Tick at least one assessment.' }
    $need = Test-AsoNeedSignIn $targets; if ($need.Count) { return New-AsoErr ("These customers need a sign-in first: " + ($need -join ', ')) }
    $script:Progress.value = 0
    $script:PendingConsole = @{ sbd = [bool]$Body.sbd; zt = [bool]$Body.zt; tenants = @($targets | Where-Object { $_.Source -ne 'Demo' }) }
    [void](Add-AsoWebJob -Name 'Assessment' -Arguments @{ Tenants = @($targets); Ids = @($ids); Extra = [bool]($Body.sbd -or $Body.zt) } -Script {
            $cfg = Get-AsoConfig; $n = @($AsoArgs.Tenants).Count; $i = 0
            foreach ($t in @($AsoArgs.Tenants)) {
                $i++
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                Send-AsoMessage ("PROGRESS|{0}|Assessing {1} ({2}/{3})" -f [int](100 * ($i - 1) / $n), $t.DisplayName, $i, $n)
                try { [void](Invoke-AsoTenantAssessment -Tenant $t -Assessments @($AsoArgs.Ids) -Config $cfg) } catch { Write-AsoLog "Assessment failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR' }
                if ($t.Source -eq 'Demo' -and $AsoArgs.Extra) { try { New-AsoDemoSecurityReports -Tenant $t } catch { Write-AsoLog "Demo reports: $($_.Exception.Message)" 'WARN' } }
            }
            Stop-AsoDemo; Send-AsoMessage 'PROGRESS|100|Assessment finished.'; [void](Export-AsoDashboard)
        } -OnDone { param($s)
            $pc = $script:PendingConsole; $script:PendingConsole = $null; $notes = @(); $n = 0
            if ($pc -and -not $s.Failed) {
                $ztReady = $true; if ($pc.zt -and @($pc.tenants).Count) { $ztReady = (Get-AsoZtBundleStatus).Ready; if (-not $ztReady) { $notes += 'Assessment engine bundle not built yet - engine checks skipped (see Security Assessment page).' } }
                foreach ($c in @($pc.tenants)) {
                    $t = $c
                    if ($pc.zt -and $ztReady) { $sb = { Start-AsoZeroTrustRun -Tenant $t }.GetNewClosure(); $ex = { [void](Import-AsoZeroTrustReport -Tenant $t) }.GetNewClosure(); Add-AsoConsoleTask "Security assessment engine - $($t.DisplayName)" $sb $ex; $n++ }
                    if ($pc.sbd) { $sb2 = { Start-AsoSbdRun -Tenant $t -Mode Discover }.GetNewClosure(); $ex2 = { [void](Import-AsoSbdReport -Tenant $t) }.GetNewClosure(); Add-AsoConsoleTask "ALSO Secure by Default checks - $($t.DisplayName)" $sb2 $ex2; $n++ }
                }
            }
            if ($s.Failed) { '' } else { (@('Assessment finished.') + $(if ($n) { "$n console check(s) queued (sign in there; results import automatically)." }) + $notes) -join ' ' } })
    @{ ok = $true }
}

function Api-Alerts($Query) {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($c in Get-AsoCustomers) {
        $r = Get-AsoResult $c.TenantId 'SecurityAlerts'; if (-not $r) { continue }
        $tbl = @($r.Tables | Where-Object { $_.Id -eq 'alerts' })[0]
        foreach ($a in @($tbl.Rows)) { $rows.Add([pscustomobject]@{ tenant = $c.DisplayName; severity = $a.Severity; status = $a.Status; title = $a.Title; source = $a.Source; created = $a.Created; ageHours = $a.AgeHours; assignedTo = $a.AssignedTo; link = $a.Link; open = [bool]$a.Open }) }
    }
    $mode = [string]$Query['filter']
    $f = @($rows | Where-Object { switch ($mode) { 'all' { $true } 'high' { $_.open -and $_.severity -in 'high', 'critical' } default { $_.open } } } | Sort-Object @{e = { switch ($_.severity) { 'high' { 0 } 'medium' { 1 } 'low' { 2 } default { 3 } } } }, @{e = { [int]$_.ageHours } })
    $hi = @($rows | Where-Object { $_.open -and $_.severity -in 'high', 'critical' }).Count
    @{ ok = $true; rows = $f; open = @($rows | Where-Object open).Count; high = $hi; customers = @($rows | Select-Object -ExpandProperty tenant -Unique).Count }
}

function Api-AlertsRefresh($Body) {
    $t = @(Get-AsoTenantsFromBody $Body -AllIfEmpty | Where-Object { $_.Source -eq 'Demo' -or (Test-AsoSignedIn -Tenant $_) }); if (-not $t.Count) { return New-AsoErr 'No signed-in customers.' }
    [void](Add-AsoWebJob -Name 'Refresh Defender alerts' -Arguments @{ Tenants = @($t) } -Script {
            $cfg = Get-AsoConfig
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                Send-AsoMessage "Alerts: $($t.DisplayName)"
                try { [void](Invoke-AsoTenantAssessment -Tenant $t -Assessments @('SecurityAlerts') -Config $cfg) } catch { Write-AsoLog "Alerts failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR' }
            }
            Stop-AsoDemo } -OnDone { param($s) 'Alerts refreshed.' })
    @{ ok = $true }
}

function Api-Sbd($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $mode = [string]$Body.mode; if ($mode -notin 'Discover', 'Enforce', 'Wipe') { return New-AsoErr 'Bad mode.' }
    if ($mode -ne 'Discover' -and -not $Body.confirmed) {
        $what = if ($mode -eq 'Enforce') { 'APPLY the ALSO baseline (guided: you approve every change in the console)' } else { 'REMOVE what Stage 1 deployed' }
        return New-AsoNeedConfirm "You are about to $what for: $(($t | ForEach-Object { $_.DisplayName }) -join ', '). A console opens per customer, one after the other. Sign in there with an admin of that customer."
    }
    foreach ($c in $t) { $tt = $c; $m = $mode; $sb = { Start-AsoSbdRun -Tenant $tt -Mode $m }.GetNewClosure(); Add-AsoConsoleTask "Stage 1 $m - $($tt.DisplayName)" $sb }
    @{ ok = $true; message = "$($t.Count) console(s) queued." }
}

function Api-SbdDrift($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $plan = @()
    foreach ($c in $t) {
        $f = Get-ChildItem (Join-Path (Get-AsoTenantDir $c.TenantId) 'sbd') -Filter 'sbd-*.json' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike 'sbd-Wipe*' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $f) { continue }
        $steps = @((Read-AsoJson $f.FullName) | Where-Object { $_.Status -eq 'Drift' } | Select-Object -ExpandProperty Step -Unique)
        if ($steps.Count) { $plan += [pscustomobject]@{ C = $c; Steps = $steps } }
    }
    if (-not $plan.Count) { return New-AsoErr 'No drift in the latest Stage 1 reports of the selected customers. Run the baseline check first.' }
    $txt = ($plan | ForEach-Object { "$($_.C.DisplayName): $($_.Steps -join ', ')" }) -join ' | '
    if (-not $Body.confirmed) { return New-AsoNeedConfirm "Re-apply the baseline for the drifted steps only (guided, you approve each change): $txt" }
    foreach ($p in $plan) { $tt = $p.C; $st = $p.Steps; $sb = { Start-AsoSbdRun -Tenant $tt -Mode Enforce -Steps $st }.GetNewClosure(); Add-AsoConsoleTask "Stage 1 drift fix - $($tt.DisplayName)" $sb }
    @{ ok = $true; message = "$($plan.Count) console(s) queued." }
}

function Api-Import($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $n = 0
    foreach ($c in $t) { $r = switch ([string]$Body.kind) { 'sbd' { Import-AsoSbdReport -Tenant $c } 'azure' { Import-AsoAzureReport -Tenant $c } 'zt' { Import-AsoZeroTrustReport -Tenant $c } }; if ($r) { $n++ } }
    @{ ok = $true; message = "Imported $n of $($t.Count) report(s). Open the Dashboard to see them." }
}

function Api-Azure($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $what = [string]$Body.what; $whatIf = [bool]$Body.whatIf
    $subs = @(([string]$Body.subs -split '[,;\s]+') | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })
    if ($what -in 'Remediate', 'Rollback' -and -not $whatIf -and -not $Body.confirmed) { return New-AsoNeedConfirm "$what will CHANGE Azure resources (interactive per finding, with rollback snapshot) for: $(($t | ForEach-Object { $_.DisplayName }) -join ', '). Continue?" }
    foreach ($c in $t) {
        $tt = $c; $s = $subs; $w = $whatIf
        switch ($what) {
            'Audit' { $sb = { Start-AsoAzureAudit -Tenant $tt -SubscriptionIds $s }.GetNewClosure(); Add-AsoConsoleTask "Azure audit - $($tt.DisplayName)" $sb }
            'Remediate' { $sb = { Start-AsoAzureRemediation -Tenant $tt -WhatIf:$w }.GetNewClosure(); Add-AsoConsoleTask "Azure remediation - $($tt.DisplayName)" $sb }
            'Rollback' { $sb = { Start-AsoAzureRollback -Tenant $tt -WhatIf:$w }.GetNewClosure(); Add-AsoConsoleTask "Azure rollback - $($tt.DisplayName)" $sb }
            default { return New-AsoErr 'Unknown Azure action.' }
        }
        if ($subs.Count) { [void](Set-AsoCustomer -TenantId $c.TenantId -AzureSubscriptionIds $subs) }
    }
    @{ ok = $true; message = "$($t.Count) console(s) queued." }
}

function Api-ZeroTrust($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $demo = @($t | Where-Object { $_.Source -eq 'Demo' }); $real = @($t | Where-Object { $_.Source -ne 'Demo' })
    foreach ($d in $demo) { Set-AsoDemoTenant $d; try { New-AsoDemoSecurityReports -Tenant $d } catch { Write-AsoLog "Demo reports: $($_.Exception.Message)" 'WARN' } }
    $notes = @(); $n = 0
    if ($real.Count) {
        $st = Get-AsoZtBundleStatus
        foreach ($c in $real) {
            $tt = $c
            if ($st.Ready) { $sb = { Start-AsoZeroTrustRun -Tenant $tt }.GetNewClosure(); $ex = { [void](Import-AsoZeroTrustReport -Tenant $tt) }.GetNewClosure(); Add-AsoConsoleTask "Security assessment engine - $($tt.DisplayName)" $sb $ex; $n++ }
            $sb2 = { Start-AsoSbdRun -Tenant $tt -Mode Discover }.GetNewClosure(); $ex2 = { [void](Import-AsoSbdReport -Tenant $tt) }.GetNewClosure(); Add-AsoConsoleTask "ALSO Secure by Default checks - $($tt.DisplayName)" $sb2 $ex2; $n++
        }
        if (-not $st.Ready) { $notes += "Engine skipped: $($st.Message)" }
    }
    @{ ok = $true; message = ((@("$n console check(s) queued; results import automatically when each ends.") + $(if ($demo.Count) { "Demo customers updated." }) + $notes) -join ' ') }
}

function Api-SecAssess {
    $rows = foreach ($c in Get-AsoCustomers) {
        $r = Get-AsoResult $c.TenantId 'SecurityAssessment'; if (-not $r) { continue }
        $k = @{}; foreach ($x in @($r.Kpis)) { $k[$x.Key] = $x.Value }
        [pscustomobject]@{ tenantId = $c.TenantId; name = $c.DisplayName; overallPct = $k['overallPct']; engine = $k['engineHigh']; also = $k['alsoDrift']; settings = $k['settingsDrift']; when = ([datetime]$r.GeneratedUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm') }
    }
    @{ ok = $true; rows = @($rows) }
}

function Api-GoldenCreate($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if ($t.Count -ne 1) { return New-AsoErr 'Select exactly ONE (properly configured) customer.' }
    $types = @($Body.types | Where-Object { $_ }); if (-not $types.Count) { return New-AsoErr 'Tick at least one configuration area.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in to $($need -join ', ') first." }
    $name = [string]$Body.name; if (-not $name) { $name = "Golden - $($t[0].DisplayName)" }
    [void](Add-AsoWebJob -Name 'Snapshot golden tenant' -Arguments @{ T = $t[0]; Name = $name; Types = @($types) } -Script {
            $t = $AsoArgs.T; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId }
            $doc = Export-AsoTenantSnapshot -Tenant $t -Types @($AsoArgs.Types) -Mode Portable -Name $AsoArgs.Name -OnProgress { param($m) Send-AsoMessage $m }
            [void](Save-AsoGoldenSnapshot $doc); Stop-AsoDemo; Send-AsoMessage "Golden snapshot saved: $($doc.resources.Count) resources"
        } -OnDone { param($s) 'Golden snapshot saved.' })
    @{ ok = $true }
}

function Api-ResultSet([string]$Kind) {
    $sets = if ($Kind -eq 'pkg') { $script:PkgSets } else { $script:CloneSets }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($s in $sets.Values) { foreach ($r in $s.Rows) { $rows.Add((Register-AsoRow $r $Kind)) } }
    $sorted = @($rows | Sort-Object tenant, family, @{e = { switch ($_.state) { 'Drifted' { 0 } 'Missing' { 1 } 'NeedsMapping' { 2 } 'Unsupported' { 3 } default { 4 } } } }, type, name)
    @{ ok = $true; rows = $sorted }
}

function Api-CloneCompare($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $gf = Resolve-AsoSafePath (Get-AsoGoldenDir) ([string]$Body.golden); if (-not $gf) { return New-AsoErr 'Select a golden configuration.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    $golden = Read-AsoJson $gf; $script:CloneSets = @{}
    [void](Add-AsoWebJob -Name 'Compare with golden' -Arguments @{ Tenants = @($t); Golden = $golden } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                $rows = Test-AsoTenantAgainstSnapshot -Tenant $t -Snapshot $AsoArgs.Golden -OnProgress { param($m) Send-AsoMessage $m }
                [void](Save-AsoCloneStateResult -Tenant $t -Rows $rows -Kind Golden -Name $AsoArgs.Golden.name)
                [pscustomobject]@{ Tenant = $t; Snapshot = $AsoArgs.Golden; Rows = @($rows) }
            }
            Stop-AsoDemo } -OnDone { param($s) foreach ($set in @($s.Output)) { if ($set.Tenant) { $script:CloneSets[$set.Tenant.TenantId] = $set } }; 'Comparison finished.' })
    @{ ok = $true }
}

function Api-BackupCompare($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $script:CloneSets = @{}
    [void](Add-AsoWebJob -Name 'Compare backup with live' -Arguments @{ Tenants = @($t) } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                $f = (Get-AsoBackups -Tenant $t | Select-Object -First 1).File; if (-not $f) { continue }
                $snap = Read-AsoJson $f; $rows = Compare-AsoBackupWithLive -Tenant $t -BackupFile $f -OnProgress { param($m) Send-AsoMessage $m }
                [pscustomobject]@{ Tenant = $t; Snapshot = $snap; Rows = @($rows) }
            }
            Stop-AsoDemo } -OnDone { param($s) foreach ($set in @($s.Output)) { if ($set.Tenant) { $script:CloneSets[$set.Tenant.TenantId] = $set } }; 'Backup comparison finished.' })
    @{ ok = $true }
}

function Api-Backup($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers (or choose all).' }
    $t = @($t | Where-Object { $_.Source -eq 'Demo' -or (Test-AsoSignedIn -Tenant $_) }); if (-not $t.Count) { return New-AsoErr 'No signed-in customers to back up.' }
    [void](Add-AsoWebJob -Name 'Configuration backup' -Arguments @{ Tenants = @($t) } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                Send-AsoMessage "Backing up $($t.DisplayName)"
                try { [void](New-AsoTenantBackup -Tenant $t -OnProgress { param($m) Send-AsoMessage $m }); [void](Save-AsoCloneStateResult -Tenant $t -Rows @() -Kind Backup -Name 'backup') } catch { Write-AsoLog "Backup failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR' }
            }
            Stop-AsoDemo } -OnDone { param($s) 'Backup finished.' })
    @{ ok = $true }
}

function Api-ApplyRows($Body, [string]$Kind) {
    $rows = @(Get-AsoRowsByIds $Body.rowIds | Where-Object { $_.State -in 'Missing', 'Drifted' -and ($Kind -ne 'pkg' -or $_.State -eq 'Missing') })
    if (-not $rows.Count) { return New-AsoErr 'Select Missing / Drifted rows first.' }
    $dry = [bool]$Body.dry; $bg = [string]$Body.bg; if (-not (Test-AsoGuid $bg)) { return New-AsoErr 'Break-glass group id must be a GUID.' }
    $caState = if ($Body.caState -eq 'report') { 'enabledForReportingButNotEnforced' } else { 'disabled' }
    $sets = if ($Kind -eq 'pkg') { $script:PkgSets } else { $script:CloneSets }
    $groups = @($rows | Group-Object TenantId, Family)
    $tenants = @($rows | Group-Object TenantId | ForEach-Object { Get-AsoCustomer $_.Name })
    if (-not $dry) {
        $need = Test-AsoNeedWrite $tenants; if ($need.Count) { return New-AsoErr "Changes are not enabled for: $($need -join ', '). Use 'Enable changes (write sign-in)' first." }
        if (-not $Body.confirmed) { return New-AsoNeedConfirm "APPLY $($rows.Count) change(s) to $($tenants.Count) customer(s)? Conditional Access policies are created $(if ($Kind -eq 'pkg') { if ($caState -eq 'disabled') { 'OFF' } else { 'REPORT-ONLY' } } else { 'REPORT-ONLY' }), Intune policies unassigned, nothing is deleted, and a restore point is written (you can undo)." }
    }
    $payload = @($groups | ForEach-Object { $first = $_.Group[0]; $doc = if ($Kind -eq 'pkg') { $sets[$first.TenantId].Docs[$first.Family] } else { $sets[$first.TenantId].Snapshot }; @{ Tenant = (Get-AsoCustomer $first.TenantId); Rows = @($_.Group); Doc = $doc } })
    [void](Add-AsoWebJob -Name $(if ($dry) { 'Dry run' } else { 'Apply configuration' }) -Arguments @{ Groups = $payload; Dry = $dry; Bg = $bg; Ca = $caState } -Script {
            foreach ($g in @($AsoArgs.Groups)) {
                $t = $g.Tenant; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                $ex = if ($AsoArgs.Bg) { @($AsoArgs.Bg) } else { @() }
                $r = Invoke-AsoCloneApply -Tenant $t -Rows $g.Rows -Snapshot $g.Doc -ExcludeGroupIds $ex -PackageCaState $AsoArgs.Ca -WhatIf:([bool]$AsoArgs.Dry) -OnProgress { param($m) Send-AsoMessage $m }
                foreach ($x in $r) { Write-AsoLog "Apply $($t.DisplayName): $($x.Type)/$($x.Name) -> $($x.Outcome) $($x.Detail)" }
                $r
            }
            Stop-AsoDemo } -OnDone { param($s) Format-AsoOutcomeSummary @($s.Output) 'Result:' })
    @{ ok = $true }
}

function Api-Undo($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if ($t.Count -ne 1) { return New-AsoErr 'Select exactly one customer.' }
    $rp = @(Get-AsoRestorePoints $t[0]) | Select-Object -First 1; if (-not $rp) { return New-AsoErr 'No restore point for this customer.' }
    $dry = [bool]$Body.dry
    if (-not $dry) {
        $need = Test-AsoNeedWrite $t; if ($need.Count) { return New-AsoErr "Enable changes (write sign-in) for $($need -join ', ') first." }
        if (-not $Body.confirmed) { return New-AsoNeedConfirm "Undo the apply from $($rp.Created)? $($rp.Created_n) created object(s) are DELETED, $($rp.Updated_n) updated one(s) are reverted." }
    }
    [void](Add-AsoWebJob -Name 'Undo apply' -Arguments @{ T = $t[0]; F = $rp.File; Dry = $dry } -Script {
            $t = $AsoArgs.T; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId }
            $r = Undo-AsoCloneApply -Tenant $t -RestorePointFile $AsoArgs.F -WhatIf:([bool]$AsoArgs.Dry); Stop-AsoDemo; $r } -OnDone { param($s) Format-AsoOutcomeSummary @($s.Output) 'Undo:' })
    @{ ok = $true }
}

function Api-LicDetect($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $ov = [string]$Body.override
    if ($ov) { foreach ($c in $t) { [void](Set-AsoCustomer -TenantId $c.TenantId -LicenseOverride $ov) } }
    $t = @(Get-AsoTenantsFromBody $Body)
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    [void](Add-AsoWebJob -Name 'Detect licences' -Arguments @{ Tenants = @($t) } -Script {
            $cfg = Get-AsoConfig
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                [void](Invoke-AsoTenantAssessment -Tenant $t -Assessments @('Devices', 'Licensing') -Config $cfg)
            }
            Stop-AsoDemo } -OnDone { param($s) 'Licences detected.' })
    @{ ok = $true }
}

function Api-Recs($Query) {
    $ids = @(([string]$Query['tenants']) -split ',' | Where-Object { $_ }); $rows = New-Object System.Collections.Generic.List[object]
    foreach ($id in $ids) {
        $c = Get-AsoCustomer $id; if (-not $c) { continue }; $r = Get-AsoResult $c.TenantId 'Licensing'; if (-not $r) { continue }
        $t = @($r.Tables | Where-Object { $_.Id -eq 'recommendations' })[0]
        foreach ($x in @($t.Rows)) { $rows.Add([pscustomobject]@{ tenant = $c.DisplayName; family = $x.Title; tier = $x.Tier; support = $x.Support; applicable = [bool]$x.Eligible; devices = $x.Applies; evidence = $(if ($x.Eligible) { $x.Evidence } else { $x.Reason }) }) }
    }
    @{ ok = $true; rows = $rows.ToArray() }
}

function ConvertFrom-AsoTierOverride([string]$Text) { $h = @{}; foreach ($p in ($Text -split '[,;]')) { $kv = $p.Split(':'); if ($kv.Count -eq 2 -and $kv[0].Trim() -and $kv[1].Trim()) { $h[$kv[0].Trim()] = $kv[1].Trim() } }; $h }

function Api-PkgCompare($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $need = Test-AsoNeedSignIn $t; if ($need.Count) { return New-AsoErr "Sign in first: $($need -join ', ')" }
    $ov = ConvertFrom-AsoTierOverride ([string]$Body.tierOverride); $only = -not [bool]$Body.all; $script:PkgSets = @{}
    [void](Add-AsoWebJob -Name 'Compare packages' -Arguments @{ Tenants = @($t); Ov = $ov; Only = $only } -Script {
            foreach ($t in @($AsoArgs.Tenants)) {
                if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                $profile = Get-AsoTenantProfileFromResult $t; if (-not $profile) { $profile = Get-AsoLicenseProfile -Tenant $t }
                $plan = Get-AsoPackagePlan -Tenant $t -Profile $profile -TierOverride $AsoArgs.Ov -OnlyApplicable ([bool]$AsoArgs.Only) -OnProgress { param($m) Send-AsoMessage $m }
                [pscustomobject]@{ Tenant = $t; Rows = @($plan.Rows); Docs = $plan.Docs }
            }
            Stop-AsoDemo } -OnDone { param($s) foreach ($set in @($s.Output)) { if ($set.Tenant) { $script:PkgSets[$set.Tenant.TenantId] = $set } }; 'Package comparison finished.' })
    @{ ok = $true }
}

function Api-FixBuild($Body) {
    $t = @(Get-AsoTenantsFromBody $Body); if (-not $t.Count) { return New-AsoErr 'Select customers first.' }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($c in $t) { foreach ($r in (Get-AsoRemediationPlan -Tenant $c)) { $id = [guid]::NewGuid().ToString('N'); $script:RowIndex[$id] = $r; $rows.Add([pscustomobject]@{ id = $id; tenant = $r.Tenant; severity = $r.Severity; finding = $r.Finding; kind = $r.Kind; action = $r.Action }) } }
    @{ ok = $true; rows = $rows.ToArray() }
}

function Api-FixApply($Body) {
    $rows = @(Get-AsoRowsByIds $Body.rowIds); if (-not $rows.Count) { return New-AsoErr 'Select fixes first.' }
    $dry = [bool]$Body.dry; $bg = [string]$Body.bg; if (-not (Test-AsoGuid $bg)) { return New-AsoErr 'Break-glass group id must be a GUID.' }
    $manual = @($rows | Where-Object Kind -eq 'manual'); $sbd = @($rows | Where-Object Kind -eq 'sbd'); $pkg = @($rows | Where-Object Kind -eq 'package')
    if (-not $dry -and $pkg.Count) {
        $need = Test-AsoNeedWrite @($pkg | Group-Object TenantId | ForEach-Object { Get-AsoCustomer $_.Name }); if ($need.Count) { return New-AsoErr "Changes are not enabled for: $($need -join ', '). Use 'Enable changes (write sign-in)' first." }
    }
    if (-not $dry -and ($pkg.Count -or $sbd.Count) -and -not $Body.confirmed) { return New-AsoNeedConfirm "APPLY $($pkg.Count) package fix(es) and queue $($sbd.Count) Stage 1 step(s)? Conditional Access policies are created OFF, Intune policies unassigned, nothing is deleted, a restore point is written; Stage 1 steps are guided in a console." }
    if ($sbd.Count -and -not $dry) { foreach ($g in ($sbd | Group-Object TenantId)) { $tt = Get-AsoCustomer $g.Name; $st = @($g.Group | ForEach-Object { $_.Steps } | Select-Object -Unique); $sb = { Start-AsoSbdRun -Tenant $tt -Mode Enforce -Steps $st }.GetNewClosure(); Add-AsoConsoleTask "Stage 1 fix ($($st -join ',')) - $($tt.DisplayName)" $sb } }
    if ($pkg.Count) {
        $payload = @($pkg | Group-Object TenantId | ForEach-Object { @{ Tenant = (Get-AsoCustomer $_.Name); Rows = @($_.Group) } })
        [void](Add-AsoWebJob -Name $(if ($dry) { 'Fix preview' } else { 'Apply fixes' }) -Arguments @{ Groups = $payload; Dry = $dry; Bg = $bg } -Script {
                foreach ($g in @($AsoArgs.Groups)) {
                    $t = $g.Tenant; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                    $ex = if ($AsoArgs.Bg) { @($AsoArgs.Bg) } else { @() }
                    Invoke-AsoRemediationPackages -Tenant $t -PlanRows $g.Rows -ExcludeGroupIds $ex -WhatIf:([bool]$AsoArgs.Dry) -OnProgress { param($m) Send-AsoMessage $m }
                }
                Stop-AsoDemo } -OnDone { param($s) Format-AsoOutcomeSummary @($s.Output) 'Package fixes:' })
    }
    @{ ok = $true; message = "$($pkg.Count) package, $($sbd.Count) Stage 1, $($manual.Count) manual (see guidance in the table)." }
}
