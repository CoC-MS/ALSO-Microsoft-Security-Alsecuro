# ALSecuro by ALSO Group - WPF front end (local desktop app; no web server).
# Dot-sourced by Start-ALSecuro.ps1 after all modules are loaded.

$script:Themes = @{
    light = @{ Bg = '#F5F7FA'; Panel = '#FFFFFF'; Panel2 = '#EEF2F7'; Line = '#DBE1E8'; Text = '#172033'; Muted = '#5B6678'; Accent = '#00677F'; AccentInk = '#FFFFFF'; AccentSoft = '#E3F4F8'; Ok = '#12805C'; Warn = '#9A6700'; Bad = '#B42318' }
    dark  = @{ Bg = '#0F172A'; Panel = '#162033'; Panel2 = '#1E2B44'; Line = '#2A3757'; Text = '#E8EDF7'; Muted = '#9AA9C6'; Accent = '#3CC3DF'; AccentInk = '#06142E'; AccentSoft = '#12303D'; Ok = '#4ADE9F'; Warn = '#FBC34A'; Bad = '#FF8A80' }
}
$script:Ui = @{}
$script:Theme = 'light'                       # light is the default
$script:JobQueue = $null
$script:ActiveJobs = New-Object System.Collections.ArrayList
$script:ConsoleQueue = New-Object System.Collections.Queue
$script:ConsoleProc = $null
$script:LogPos = 0

function Get-AsoSettingsFile { Join-Path (Get-AsoDataDir) 'ui-settings.json' }

function Set-AsoUiTheme([string]$Name) {
    $script:Theme = $Name
    $t = $script:Themes[$Name]
    foreach ($k in $t.Keys) {
        $c = [Windows.Media.ColorConverter]::ConvertFromString($t[$k])
        # IMPORTANT: hand WPF a real .NET brush (not a PowerShell-wrapped PSObject), otherwise DynamicResource yields the string '#FFxxxxxx'.
        $brush = [Windows.Media.SolidColorBrush]::new([Windows.Media.Color]$c)
        $brush.Freeze()
        $res = $script:Window.Resources
        if ($res.Contains($k)) { $res.Remove($k) }
        $res.Add($k, [object]$brush.psobject.BaseObject)
    }
    $script:Ui.ThemeToggle.Content = if ($Name -eq 'dark') { 'Light mode' } else { 'Dark mode' }
    $script:Ui.ThemeToggle.IsChecked = ($Name -eq 'dark')
    try { Save-AsoJson -Object @{ theme = $Name } -Path (Get-AsoSettingsFile) } catch { }
    if ($script:Ui.PageDashboard.Visibility -eq 'Visible') { Show-AsoDashboardPage }
}

function Set-AsoStatus([string]$Text) { $script:Ui.StatusText.Text = $Text }

function Show-AsoMessage([string]$Text, [string]$Icon = 'Information') { [void][Windows.MessageBox]::Show($Text, 'ALSecuro by ALSO Group', 'OK', $Icon) }
function Confirm-Aso([string]$Text, [string]$Icon = 'Warning') { ([Windows.MessageBox]::Show($Text, 'ALSecuro by ALSO Group', 'YesNo', $Icon) -eq 'Yes') }

# ---------------- navigation ----------------
function Set-AsoStep([int]$N) {
    foreach ($i in 1..3) {
        $dot = $script:Ui["Step${i}Dot"]; $num = $script:Ui["Step${i}Num"]
        if ($i -le $N) { $dot.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Accent'); $num.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'AccentInk') }
        else { $dot.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Panel'); $num.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'Text') }
    }
}

function Show-AsoPage([string]$Page) {
    foreach ($p in 'Home', 'Customers', 'Dashboard', 'Packages', 'Alerts', 'Stage1', 'Clone', 'Azure', 'Zt', 'Settings') { $script:Ui["Page$p"].Visibility = if ($p -eq $Page) { 'Visible' } else { 'Collapsed' } }
    switch ($Page) {
        'Home' { Set-AsoStep 1; Update-AsoHome }
        'Customers' { Set-AsoStep 1; Update-AsoCustomerGrid }
        'Dashboard' { Set-AsoStep 2; Show-AsoDashboardPage }
        'Packages' { Set-AsoStep 3; Show-AsoRecs }
        'Alerts' { Set-AsoStep 2; Update-AsoAlertsGrid }
        'Stage1' { Set-AsoStep 3; Update-AsoSourceGrid }
        'Clone' { Set-AsoStep 3; Update-AsoCloneUi }
        'Azure' { Set-AsoStep 3; Update-AsoAzureReady }
        'Zt' { Set-AsoStep 3 }
        'Settings' { Set-AsoStep 1; $script:Ui.DataDirText.Text = "Data folder: $(Get-AsoDataDir)" }
    }
}

# ---------------- data -> UI ----------------
function Get-AsoCustomerRows {
    foreach ($c in Get-AsoCustomers) {
        $results = @(Get-AsoAllResultIds | ForEach-Object { Get-AsoResult $c.TenantId $_ } | Where-Object { $_ })
        $f = @($results | ForEach-Object { $_.Findings } | Where-Object { $_ })
        $last = ($results | ForEach-Object { [datetime]$_.GeneratedUtc } | Sort-Object -Descending | Select-Object -First 1)
        $signed = ($c.Source -eq 'Demo') -or (Test-AsoSignedIn -Tenant $c)
        [pscustomobject]@{
            TenantId = $c.TenantId; DisplayName = $c.DisplayName; DefaultDomain = $c.DefaultDomain; Source = $c.Source
            Session = $(if ($c.Source -eq 'Demo') { 'Demo' } elseif ($signed) { 'Signed in' } else { 'Sign-in needed' })
            LastAssessed = $(if ($last) { $last.ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { 'never' })
            Score = $(if ($results.Count) { Get-AsoHealthScore $f } else { '' })
            Critical = @($f | Where-Object Severity -eq 'Critical').Count; High = @($f | Where-Object Severity -eq 'High').Count
        }
    }
}

function Update-AsoCustomerGrid {
    $sel = @($script:Ui.GridCustomers.SelectedItems | ForEach-Object { $_.TenantId })
    $rows = @(Get-AsoCustomerRows)
    $script:Ui.GridCustomers.ItemsSource = [System.Collections.ObjectModel.ObservableCollection[object]]::new([object[]]$rows)
    foreach ($r in $script:Ui.GridCustomers.Items) { if ($sel -contains $r.TenantId) { [void]$script:Ui.GridCustomers.SelectedItems.Add($r) } }
}

function New-AsoStatTile([string]$Label, $Value, [bool]$First = $false) {
    $b = New-Object Windows.Controls.Border; $b.Style = $script:Window.FindResource('StatTile')
    if ($First) { $b.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Accent'); $b.SetResourceReference([Windows.Controls.Border]::BorderBrushProperty, 'Accent') }
    $sp = New-Object Windows.Controls.StackPanel
    $l = New-Object Windows.Controls.TextBlock; $l.Text = $Label; $l.FontWeight = 'SemiBold'
    $v = New-Object Windows.Controls.TextBlock; $v.Text = [string]$Value; $v.FontSize = 34; $v.FontWeight = 'Bold'; $v.Margin = '0,10,0,0'
    foreach ($x in $l, $v) { $x.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, $(if ($First) { 'AccentInk' } else { 'Text' })) }
    if (-not $First) { $v.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'Accent') }
    [void]$sp.Children.Add($l); [void]$sp.Children.Add($v); $b.Child = $sp; $b
}

function Update-AsoHome {
    $rows = @(Get-AsoCustomerRows)
    $assessed = @($rows | Where-Object { $_.Score -ne '' })
    $avg = if ($assessed.Count) { [int](($assessed | Measure-Object Score -Average).Average) } else { 'n/a' }
    $script:Ui.HomeTiles.Children.Clear()
    [void]$script:Ui.HomeTiles.Children.Add((New-AsoStatTile 'Customers' $rows.Count $true))
    [void]$script:Ui.HomeTiles.Children.Add((New-AsoStatTile 'Assessed' $assessed.Count))
    [void]$script:Ui.HomeTiles.Children.Add((New-AsoStatTile 'Average health score' $avg))
    [void]$script:Ui.HomeTiles.Children.Add((New-AsoStatTile 'Critical findings' (($rows | Measure-Object Critical -Sum).Sum)))
}

function Update-AsoSourceGrid { $script:Ui.GridSources.ItemsSource = @(Get-AsoPolicySourceStatus) }

function Update-AsoAzureReady {
    $r = Get-AsoAzureRemediationReadiness
    $script:Ui.AzureReady.Text = if ($r.Ready) { 'Remediation and rollback scripts are ready.' } else { "Audit is ready. Remediation/rollback also need these files in vendor\azure (they are part of your original script package, not included in the upload): $($r.Missing -join ', ')" }
}

function Get-AsoSelectedCustomers {
    @($script:Ui.GridCustomers.SelectedItems | ForEach-Object { Get-AsoCustomer $_.TenantId } | Where-Object { $_ })
}
function Require-AsoSelection {
    $s = @(Get-AsoSelectedCustomers)
    if (-not $s.Count) { Show-AsoMessage 'Select one or more customers on the Customers page first.'; return $null }
    $s
}

# ---------------- dashboard ----------------
function Show-AsoDashboardPage {
    try {
        $script:Window.Cursor = 'Wait'
        $p = Export-AsoDashboard
        $script:DashPath = $p
        $uri = New-Object Uri ("file:///" + ($p -replace '\\', '/') + "#theme=$($script:Theme)")
        $script:Ui.Browser.Navigate($uri); try { $script:Ui.Browser.Refresh() } catch { }
        $script:Ui.DashInfo.Text = "  $p"
    } catch { Show-AsoMessage "Could not build the dashboard: $($_.Exception.Message)" 'Error' }
    finally { $script:Window.Cursor = $null }
}

# ---------------- background jobs ----------------
function Add-AsoGuiJob {
    param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone)
    $job = Start-AsoJob -Name $Name -Script $Script -Arguments $Arguments -Queue $script:JobQueue
    $job | Add-Member -NotePropertyName OnDone -NotePropertyValue $OnDone -Force
    [void]$script:ActiveJobs.Add($job)
    Set-AsoStatus "$Name..."
}

function Invoke-AsoTick {
    # messages from workers
    $m = $null
    while ($script:JobQueue.Messages.TryDequeue([ref]$m)) {
        if ($m -like 'PROGRESS|*') { $p = $m.Split('|'); $script:Ui.Progress.Value = [double]$p[1]; $script:Ui.ProgressText.Text = $p[2]; Set-AsoStatus $p[2] }
        else { Set-AsoStatus $m }
    }
    foreach ($j in @($script:ActiveJobs)) {
        if ($j.Handle.IsCompleted) {
            [void]$script:ActiveJobs.Remove($j)
            $st = Get-AsoJobState $j
            if ($st.Failed) { Write-AsoLog "$($j.Name) failed: $($st.Error)" 'ERROR'; Set-AsoStatus "$($j.Name) failed."; Show-AsoMessage "$($j.Name) failed:`n$($st.Error)" 'Error' }
            else { Set-AsoStatus "$($j.Name) finished." }
            if ($j.OnDone) { try { & $j.OnDone $st } catch { Write-AsoLog "OnDone error: $($_.Exception.Message)" 'ERROR' } }
        }
    }
    $script:AlertTick++; $script:SyncTick++
    $iv = [int](Get-AsoConfig).autoSync.intervalMinutes; if ($iv -lt 5) { $iv = 60 }
    if ((Get-AsoConfig).autoSync.enabled -ne $false -and $script:SyncTick -ge ($iv * 120) -and $script:ActiveJobs.Count -eq 0) { $script:SyncTick = 0; Invoke-AsoSync $false }
    if ($script:Ui.ChkAutoAlerts.IsChecked -and $script:AlertTick -ge 1800 -and $script:ActiveJobs.Count -eq 0) { $script:AlertTick = 0; Invoke-AsoAlertsRefresh }
    # console queue (one guided console at a time)
    if ($script:ConsoleProc -and $script:ConsoleProc.HasExited) { $script:ConsoleProc = $null; if ($script:ConsoleOnExit) { $cb = $script:ConsoleOnExit; $script:ConsoleOnExit = $null; try { & $cb } catch { Write-AsoLog "Console exit hook: $($_.Exception.Message)" 'WARN' } } }
    if (-not $script:ConsoleProc -and $script:ConsoleQueue.Count -gt 0) {
        $task = $script:ConsoleQueue.Dequeue()
        try { $script:ConsoleProc = & $task.Action; $script:ConsoleOnExit = $task.OnExit; $script:Ui.QueueText.Text = "Running: $($task.Title) ($($script:ConsoleQueue.Count) more queued)" }
        catch { Show-AsoMessage "$($task.Title): $($_.Exception.Message)" 'Error'; Write-AsoLog "$($task.Title): $($_.Exception.Message)" 'ERROR' }
    } elseif (-not $script:ConsoleProc) { if ($script:Ui.QueueText.Text -like 'Running*') { $script:Ui.QueueText.Text = 'Queue finished. Use "Import latest reports to dashboard".' } }
    # log tail
    try {
        $f = Join-Path (Get-AsoSubDir 'logs') ('aso-{0}.log' -f (Get-Date).ToString('yyyyMMdd'))
        if (Test-Path $f) {
            $len = (Get-Item $f).Length
            if ($len -lt $script:LogPos) { $script:LogPos = 0 }
            if ($len -gt $script:LogPos -and $script:Ui.PageSettings.Visibility -eq 'Visible') {
                $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite'); $fs.Seek($script:LogPos, 'Begin') | Out-Null
                $txt = (New-Object IO.StreamReader($fs)).ReadToEnd(); $script:LogPos = $fs.Position; $fs.Close()
                $script:Ui.LogBox.AppendText($txt); $script:Ui.LogBox.ScrollToEnd()
            }
        }
    } catch { }
}

function Add-AsoConsoleTask([string]$Title, [scriptblock]$Action, [scriptblock]$OnExit = $null) { $script:ConsoleQueue.Enqueue(@{ Title = $Title; Action = $Action; OnExit = $OnExit }); $script:Ui.QueueText.Text = "Queued: $Title ($($script:ConsoleQueue.Count) waiting)" }

# ---------------- actions ----------------
function Invoke-AsoSignIn {
    Set-AsoStatus 'Opening your browser for sign-in...'
    Add-AsoGuiJob -Name 'Customer sign-in' -Script { Connect-AsoTenant | Out-Null } -OnDone { param($s) Update-AsoCustomerGrid; Update-AsoHome }
}
function Invoke-AsoPartnerSignIn {
    Add-AsoGuiJob -Name 'Partner sign-in (GDAP import)' -Script { $c = Connect-AsoPartner; Send-AsoMessage "Imported $(@($c).Count) GDAP customer(s)" } -OnDone { param($s) Update-AsoCustomerGrid; Update-AsoHome; if (-not $s.Failed) { Show-AsoPage 'Customers' } }
}
function Invoke-AsoDemoLoad {
    Initialize-AsoDemo -RegisterCustomers; Stop-AsoDemo
    Show-AsoPage 'Customers'
    $script:Ui.GridCustomers.SelectAll()
    Set-AsoStatus 'Demo customers loaded (fake data). Click "Assess all customers".'
}

function Get-AsoCheckedAssessments { @($script:Ui.AssessChecks.Children | Where-Object { $_.IsChecked } | ForEach-Object { $_.Tag }) }

function Invoke-AsoAssess([bool]$All) {
    $targets = if ($All) { @(Get-AsoCustomers) } else { Require-AsoSelection }
    if (-not $targets) { return }
    $ids = Get-AsoCheckedAssessments
    if (-not $ids.Count) { Show-AsoMessage 'Tick at least one assessment.'; return }
    $need = @($targets | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_) })
    if ($need.Count) { Show-AsoMessage ("These customers need a sign-in first (sign in on the Customers page):`n`n" + (($need | ForEach-Object { $_.DisplayName }) -join "`n")); return }
    $script:Ui.Progress.Value = 0
    $script:PendingSbd = if ($script:Ui.ChkIncludeSbd.IsChecked) { @($targets | Where-Object { $_.Source -ne 'Demo' }) } else { @() }
    Add-AsoGuiJob -Name 'Assessment' -Arguments @{ Tenants = @($targets); Ids = @($ids) } -Script {
        $cfg = Get-AsoConfig; $n = @($AsoArgs.Tenants).Count; $i = 0
        foreach ($t in @($AsoArgs.Tenants)) {
            $i++
            if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            Send-AsoMessage ("PROGRESS|{0}|Assessing {1} ({2}/{3})" -f [int](100 * ($i - 1) / $n), $t.DisplayName, $i, $n)
            try { [void](Invoke-AsoTenantAssessment -Tenant $t -Assessments @($AsoArgs.Ids) -Config $cfg) } catch { Write-AsoLog "Assessment failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR' }
        }
        Stop-AsoDemo
        Send-AsoMessage 'PROGRESS|100|Assessment finished.'
        [void](Export-AsoDashboard)
    } -OnDone { param($s)
        foreach ($c in @($script:PendingSbd)) { $t = $c; $sb = { Start-AsoSbdRun -Tenant $t -Mode Discover }.GetNewClosure(); $ex = { [void](Import-AsoSbdReport -Tenant $t); Update-AsoCustomerGrid }.GetNewClosure(); Add-AsoConsoleTask "Stage 1 baseline check - $($t.DisplayName)" $sb $ex }
        $script:PendingSbd = @()
        Update-AsoCustomerGrid; Update-AsoHome; if (-not $s.Failed) { Show-AsoPage 'Dashboard'; $script:Ui.NavDashboard.IsChecked = $true } }
}

function Invoke-AsoSync([bool]$Force = $true) {
    $script:Ui.SyncInfo.Text = '  Checking GitHub...'; $script:Ui.SyncStatusText.Text = 'Policies: checking for updates...'
    $f = $Force
    Add-AsoGuiJob -Name 'Check for policy updates' -Arguments @{ Force = $f } -Script { Invoke-AsoAutoSync -Force:([bool]$AsoArgs.Force) -OnProgress { param($m) Send-AsoMessage $m } } -OnDone { param($s)
        $sum = @($s.Output | Where-Object { $_.PSObject.Properties['Checked'] }) | Select-Object -First 1
        $when = (Get-Date).ToString('HH:mm')
        if ($s.Failed -or -not $sum) { $script:Ui.SyncStatusText.Text = "Policies: could not check ($when) - using cached copy"; $script:Ui.SyncInfo.Text = '  Offline or GitHub unreachable - cached copy in use.' }
        elseif ($sum.Updated) { $script:Ui.SyncStatusText.Text = "Policies: $($sum.Updated) repo(s) updated at $when ($($sum.Added) new, $($sum.Changed) changed files)"; $script:Ui.SyncInfo.Text = '  ' + (($sum.Messages) -join ' | ') }
        else { $script:Ui.SyncStatusText.Text = "Policies: up to date ($when)"; $script:Ui.SyncInfo.Text = '  Everything is up to date.' }
        Update-AsoSourceGrid; Show-AsoRecs }
}

function Invoke-AsoSbd([string]$Mode) {
    $sel = Require-AsoSelection; if (-not $sel) { return }
    if ($Mode -ne 'Discover') {
        $names = ($sel | ForEach-Object { $_.DisplayName }) -join "`n"
        $what = if ($Mode -eq 'Enforce') { 'APPLY the ALSO baseline (guided: you approve every change in the console)' } else { 'REMOVE what Stage 1 deployed' }
        if (-not (Confirm-Aso "You are about to $what for:`n`n$names`n`nA console opens per customer, one after the other. Sign in there with an admin of that customer. Continue?")) { return }
    }
    foreach ($c in $sel) { $t = $c; $m = $Mode; $sb = { Start-AsoSbdRun -Tenant $t -Mode $m }.GetNewClosure(); Add-AsoConsoleTask "Stage 1 $m - $($t.DisplayName)" $sb }
}

function Invoke-AsoSbdDrift {
    $sel = Require-AsoSelection; if (-not $sel) { return }
    $plan = @()
    foreach ($c in $sel) {
        $dir = Join-Path (Get-AsoTenantDir $c.TenantId) 'sbd'
        $f = Get-ChildItem $dir -Filter 'sbd-*.json' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike 'sbd-Wipe*' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $f) { continue }
        $steps = @((Read-AsoJson $f.FullName) | Where-Object { $_.Status -eq 'Drift' } | Select-Object -ExpandProperty Step -Unique)
        if ($steps.Count) { $plan += [pscustomobject]@{ C = $c; Steps = $steps } }
    }
    if (-not $plan.Count) { Show-AsoMessage 'No drift found in the latest Stage 1 reports of the selected customers. Run Discover first.'; return }
    $txt = ($plan | ForEach-Object { "$($_.C.DisplayName): $($_.Steps -join ', ')" }) -join "`n"
    if (-not (Confirm-Aso "Re-apply the baseline for the drifted steps only (guided, you approve each change):`n`n$txt")) { return }
    foreach ($p in $plan) { $t = $p.C; $st = $p.Steps; $sb = { Start-AsoSbdRun -Tenant $t -Mode Enforce -Steps $st }.GetNewClosure(); Add-AsoConsoleTask "Stage 1 drift fix - $($t.DisplayName)" $sb }
}

function Invoke-AsoImport([string]$Kind) {
    $sel = Require-AsoSelection; if (-not $sel) { return }
    $n = 0
    foreach ($c in $sel) {
        $r = switch ($Kind) { 'sbd' { Import-AsoSbdReport -Tenant $c } 'azure' { Import-AsoAzureReport -Tenant $c } 'zt' { Import-AsoZeroTrustReport -Tenant $c } }
        if ($r) { $n++ }
    }
    Show-AsoMessage "Imported $n of $(@($sel).Count) report(s). Open the Dashboard to see them."
    Update-AsoCustomerGrid
}

function Invoke-AsoAzure([string]$What) {
    $sel = Require-AsoSelection; if (-not $sel) { return }
    $subs = @(($script:Ui.TxtSubs.Text -split '[,;\s]+') | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' })
    $whatIf = [bool]$script:Ui.ChkWhatIf.IsChecked
    if ($What -in 'Remediate', 'Rollback' -and -not $whatIf) {
        if (-not (Confirm-Aso "$What will CHANGE Azure resources (interactive per finding, with rollback snapshot) for:`n`n$((($sel | ForEach-Object { $_.DisplayName }) -join "`n"))`n`nContinue?")) { return }
    }
    foreach ($c in $sel) {
        $t = $c; $s = $subs; $w = $whatIf
        switch ($What) {
            'Audit' { $sb = { Start-AsoAzureAudit -Tenant $t -SubscriptionIds $s }.GetNewClosure(); Add-AsoConsoleTask "Azure audit - $($t.DisplayName)" $sb }
            'Remediate' { $sb = { Start-AsoAzureRemediation -Tenant $t -WhatIf:$w }.GetNewClosure(); Add-AsoConsoleTask "Azure remediation - $($t.DisplayName)" $sb }
            'Rollback' { $sb = { Start-AsoAzureRollback -Tenant $t -WhatIf:$w }.GetNewClosure(); Add-AsoConsoleTask "Azure rollback - $($t.DisplayName)" $sb }
        }
        if ($subs.Count) { [void](Set-AsoCustomer -TenantId $c.TenantId -AzureSubscriptionIds $subs) }
    }
}

function Invoke-AsoZt {
    $sel = Require-AsoSelection; if (-not $sel) { return }
    foreach ($c in $sel) { $t = $c; $sb = { Start-AsoZeroTrustRun -Tenant $t }.GetNewClosure(); Add-AsoConsoleTask "Zero Trust - $($t.DisplayName)" $sb }
}


# ---------------- alerts ----------------
function Update-AsoAlertsGrid {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($c in Get-AsoCustomers) {
        $r = Get-AsoResult $c.TenantId 'SecurityAlerts'; if (-not $r) { continue }
        $tbl = @($r.Tables | Where-Object { $_.Id -eq 'alerts' })[0]
        foreach ($a in @($tbl.Rows)) { $rows.Add([pscustomobject]@{ Tenant = $c.DisplayName; Severity = $a.Severity; Status = $a.Status; Title = $a.Title; Source = $a.Source; Created = $a.Created; AgeHours = $a.AgeHours; AssignedTo = $a.AssignedTo; Link = $a.Link; Open = $a.Open }) }
    }
    $mode = $script:Ui.CmbAlertSev.SelectedIndex
    $f = @($rows | Where-Object { switch ($mode) { 1 { $_.Open } 2 { $_.Open -and $_.Severity -in 'high', 'critical' } default { $true } } } | Sort-Object @{e = { switch ($_.Severity) { 'high' { 0 } 'medium' { 1 } 'low' { 2 } default { 3 } } } }, @{e = { [int]$_.AgeHours } })
    $script:Ui.GridAlerts.ItemsSource = [System.Collections.ObjectModel.ObservableCollection[object]]::new([object[]]$f)
    $hi = @($rows | Where-Object { $_.Open -and $_.Severity -in 'high', 'critical' }).Count; $op = @($rows | Where-Object Open).Count
    $script:Ui.AlertsSummary.Text = if ($rows.Count) { "$op open alert(s), $hi high severity, across $(@($rows | Select-Object -ExpandProperty Tenant -Unique).Count) customer(s)." } else { 'No alert data yet. Refresh to pull alerts from your customers'' Defender portals.' }
    $script:Ui.NavAlerts.Content = if ($hi) { "Alerts ($hi)" } else { 'Alerts' }
}

function Invoke-AsoAlertsRefresh {
    $targets = @(Get-AsoSelectedCustomers); if (-not $targets.Count) { $targets = @(Get-AsoCustomers) }
    $targets = @($targets | Where-Object { $_.Source -eq 'Demo' -or (Test-AsoSignedIn -Tenant $_) })
    if (-not $targets.Count) { Show-AsoMessage 'No signed-in customers. Sign in on the Customers page first.'; return }
    Add-AsoGuiJob -Name 'Refresh Defender alerts' -Arguments @{ Tenants = @($targets) } -Script {
        $cfg = Get-AsoConfig
        foreach ($t in @($AsoArgs.Tenants)) {
            if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            Send-AsoMessage "Alerts: $($t.DisplayName)"
            try { [void](Invoke-AsoTenantAssessment -Tenant $t -Assessments @('SecurityAlerts') -Config $cfg) } catch { Write-AsoLog "Alerts failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR' }
        }
        Stop-AsoDemo
    } -OnDone { param($s) Update-AsoAlertsGrid }
}

# ---------------- clone & backup ----------------
function Read-AsoInput([string]$Prompt, [string]$Default = '') {
    $w = New-Object Windows.Window; $w.Title = 'ALSecuro by ALSO Group'; $w.SizeToContent = 'WidthAndHeight'; $w.WindowStartupLocation = 'CenterOwner'; $w.Owner = $script:Window; $w.ResizeMode = 'NoResize'
    $w.SetResourceReference([Windows.Window]::BackgroundProperty, 'Bg')
    $sp = New-Object Windows.Controls.StackPanel; $sp.Margin = '20'
    $l = New-Object Windows.Controls.TextBlock; $l.Text = $Prompt; $l.Margin = '0,0,0,8'; $l.MaxWidth = 460; $l.TextWrapping = 'Wrap'
    $t = New-Object Windows.Controls.TextBox; $t.Text = $Default; $t.MinWidth = 440; $t.Margin = '0,0,0,12'
    $b = New-Object Windows.Controls.Button; $b.Content = 'OK'; $b.IsDefault = $true; $b.HorizontalAlignment = 'Right'; $b.Padding = '24,6'
    $b.Add_Click({ $w.DialogResult = $true }.GetNewClosure())
    foreach ($x in $l, $t, $b) { [void]$sp.Children.Add($x) }; $w.Content = $sp
    if ($w.ShowDialog()) { $t.Text.Trim() } else { $null }
}

function Update-AsoCloneUi {
    $script:Ui.GridGolden.ItemsSource = @(Get-AsoGoldenSnapshots)
    $sel = @(Get-AsoSelectedCustomers) | Select-Object -First 1
    $script:Ui.GridBackups.ItemsSource = if ($sel) { @(Get-AsoBackups -Tenant $sel) } else { @() }
}

function Get-AsoCheckedCloneTypes { @($script:Ui.CloneTypes.Children | Where-Object { $_.IsChecked } | ForEach-Object { $_.Tag }) }

function Invoke-AsoGoldenCreate {
    $sel = @(Get-AsoSelectedCustomers); if ($sel.Count -ne 1) { Show-AsoMessage 'Select exactly ONE (properly configured) customer on the Customers page.'; return }
    $name = Read-AsoInput 'Name for this golden configuration:' "Golden - $($sel[0].DisplayName)"; if (-not $name) { return }
    $types = Get-AsoCheckedCloneTypes; if (-not $types.Count) { Show-AsoMessage 'Tick at least one configuration area.'; return }
    Add-AsoGuiJob -Name 'Snapshot golden tenant' -Arguments @{ T = $sel[0]; Name = $name; Types = @($types) } -Script {
        $t = $AsoArgs.T
        if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId }
        $doc = Export-AsoTenantSnapshot -Tenant $t -Types @($AsoArgs.Types) -Mode Portable -Name $AsoArgs.Name -OnProgress { param($m) Send-AsoMessage $m }
        [void](Save-AsoGoldenSnapshot $doc); Stop-AsoDemo
        Send-AsoMessage "Golden snapshot saved: $($doc.resources.Count) resources, $(@($doc.errors).Count) area(s) not readable"
    } -OnDone { param($s) Update-AsoCloneUi }
}

function Get-AsoSelectedGolden {
    $g = $script:Ui.GridGolden.SelectedItem; if (-not $g) { Show-AsoMessage 'Select a golden configuration in the list first.'; return $null }
    Read-AsoJson $g.File
}

function Invoke-AsoCloneCompare {
    $sel = Require-AsoSelection; if (-not $sel) { return }; $golden = Get-AsoSelectedGolden; if (-not $golden) { return }
    $need = @($sel | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_) }); if ($need.Count) { Show-AsoMessage "Sign in first: $(($need | ForEach-Object { $_.DisplayName }) -join ', ')"; return }
    Add-AsoGuiJob -Name 'Compare with golden' -Arguments @{ Tenants = @($sel); Golden = $golden } -Script {
        foreach ($t in @($AsoArgs.Tenants)) {
            if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            $rows = Test-AsoTenantAgainstSnapshot -Tenant $t -Snapshot $AsoArgs.Golden -OnProgress { param($m) Send-AsoMessage $m }
            [void](Save-AsoCloneStateResult -Tenant $t -Rows $rows -Kind Golden -Name $AsoArgs.Golden.name)
            [pscustomobject]@{ Tenant = $t; Snapshot = $AsoArgs.Golden; Rows = @($rows) }
        }
        Stop-AsoDemo
    } -OnDone { param($s) Set-AsoCloneResults @($s.Output) }
}

function Set-AsoCloneResults($Sets) {
    $script:CloneSets = @{}; $all = New-Object System.Collections.Generic.List[object]
    foreach ($set in $Sets) { if (-not $set.Tenant) { continue }; $script:CloneSets[$set.Tenant.TenantId] = $set; foreach ($r in $set.Rows) { $all.Add($r) } }
    $script:Ui.GridClone.ItemsSource = [System.Collections.ObjectModel.ObservableCollection[object]]::new([object[]]@($all | Sort-Object @{e = { switch ($_.State) { 'Drifted' { 0 } 'Missing' { 1 } 'NeedsMapping' { 2 } default { 3 } } } }, Tenant, Type, Name))
    $g = { param($s) @($all | Where-Object State -eq $s).Count }
    $script:Ui.CloneSummary.Text = "In desired state: $(& $g 'InDesiredState')  |  Missing: $(& $g 'Missing')  |  Drifted: $(& $g 'Drifted')  |  Need manual mapping: $(& $g 'NeedsMapping')  -  select rows (Ctrl/Shift) and Apply."
}

function Invoke-AsoCloneApplyGui {
    $rows = @($script:Ui.GridClone.SelectedItems | Where-Object { $_.State -in 'Missing', 'Drifted' })
    if (-not $rows.Count) { Show-AsoMessage 'Select Missing / Drifted rows in the results table first.'; return }
    $dry = [bool]$script:Ui.ChkCloneDry.IsChecked
    $bg = $script:Ui.TxtBreakGlass.Text.Trim(); if ($bg -and $bg -notmatch '^[0-9a-fA-F\-]{36}$') { Show-AsoMessage 'Break-glass group id must be a GUID.'; return }
    $byTenant = $rows | Group-Object TenantId
    if (-not $dry) {
        $need = @($byTenant | ForEach-Object { Get-AsoCustomer $_.Name } | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_ -Client GraphWrite) })
        if ($need.Count) { Show-AsoMessage "Changes are not enabled for: $(($need | ForEach-Object { $_.DisplayName }) -join ', ').`nUse 'Enable changes (write sign-in)' first (sign in as an admin of that customer)."; return }
        if (-not (Confirm-Aso "APPLY $($rows.Count) change(s) to $(@($byTenant).Count) customer(s)?`n`nNew Conditional Access policies are created REPORT-ONLY, Intune policies unassigned, nothing is deleted, and a restore point is written (Undo last apply).")) { return }
    }
    Add-AsoGuiJob -Name $(if ($dry) { 'Dry run' } else { 'Apply configuration' }) -Arguments @{ Groups = @($byTenant | ForEach-Object { @{ Tenant = (Get-AsoCustomer $_.Name); Rows = @($_.Group); Snapshot = $script:CloneSets[$_.Name].Snapshot } }); Dry = $dry; Bg = $bg } -Script {
        foreach ($g in @($AsoArgs.Groups)) {
            $t = $g.Tenant
            if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            $ex = if ($AsoArgs.Bg) { @($AsoArgs.Bg) } else { @() }
            $isBackup = $g.Snapshot.mode -eq 'Backup'
            $r = Invoke-AsoCloneApply -Tenant $t -Rows $g.Rows -Snapshot $g.Snapshot -ExcludeGroupIds $ex -WhatIf:([bool]$AsoArgs.Dry) -OnProgress { param($m) Send-AsoMessage $m }
            foreach ($x in $r) { Write-AsoLog "Clone $($t.DisplayName): $($x.Action) $($x.Type)/$($x.Name) -> $($x.Outcome) $($x.Detail)" }
            $r
        }
        Stop-AsoDemo
    } -OnDone { param($s)
        $o = @($s.Output | Where-Object { $_.Outcome }); $f = @($o | Where-Object Outcome -eq 'Failed')
        Show-AsoMessage ("Done: " + ((($o | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')) + $(if ($f.Count) { "`n`nFailures:`n" + (($f | Select-Object -First 5 | ForEach-Object { "$($_.Name): $($_.Detail)" }) -join "`n") } else { '' }) + "`n`nRe-run Compare to verify.")
    }
}

function Invoke-AsoCloneUndo {
    $sel = @(Get-AsoSelectedCustomers); if ($sel.Count -ne 1) { Show-AsoMessage 'Select exactly one customer.'; return }
    $rp = @(Get-AsoRestorePoints $sel[0]) | Select-Object -First 1; if (-not $rp) { Show-AsoMessage 'No restore point for this customer.'; return }
    $dry = [bool]$script:Ui.ChkCloneDry.IsChecked
    if (-not $dry) {
        if ($sel[0].Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $sel[0] -Client GraphWrite)) { Show-AsoMessage "Enable changes (write sign-in) for $($sel[0].DisplayName) first."; return }
        if (-not (Confirm-Aso "Undo the apply from $($rp.Created)? ($($rp.Created_n) created policies/settings are DELETED, $($rp.Updated_n) updated ones are reverted.)")) { return }
    }
    Add-AsoGuiJob -Name 'Undo apply' -Arguments @{ T = $sel[0]; F = $rp.File; Dry = $dry } -Script {
        $t = $AsoArgs.T; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId }
        $r = Undo-AsoCloneApply -Tenant $t -RestorePointFile $AsoArgs.F -WhatIf:([bool]$AsoArgs.Dry); Stop-AsoDemo; $r
    } -OnDone { param($s) Show-AsoMessage ("Undo: " + ((@($s.Output) | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')) }
}

function Invoke-AsoBackup([bool]$All) {
    $targets = if ($All) { @(Get-AsoCustomers) } else { Require-AsoSelection }; if (-not $targets) { return }
    $targets = @($targets | Where-Object { $_.Source -eq 'Demo' -or (Test-AsoSignedIn -Tenant $_) }); if (-not $targets.Count) { Show-AsoMessage 'No signed-in customers to back up.'; return }
    Add-AsoGuiJob -Name 'Configuration backup' -Arguments @{ Tenants = @($targets) } -Script {
        foreach ($t in @($AsoArgs.Tenants)) {
            if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            Send-AsoMessage "Backing up $($t.DisplayName)"
            try { $b = New-AsoTenantBackup -Tenant $t -OnProgress { param($m) Send-AsoMessage $m }; [void](Save-AsoCloneStateResult -Tenant $t -Rows @() -Kind Backup -Name 'backup') } catch { Write-AsoLog "Backup failed for $($t.DisplayName): $($_.Exception.Message)" 'ERROR' }
        }
        Stop-AsoDemo
    } -OnDone { param($s) Update-AsoCloneUi }
}

function Invoke-AsoBackupCompare {
    $sel = Require-AsoSelection; if (-not $sel) { return }
    Add-AsoGuiJob -Name 'Compare backup with live' -Arguments @{ Tenants = @($sel) } -Script {
        foreach ($t in @($AsoArgs.Tenants)) {
            if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            $f = (Get-AsoBackups -Tenant $t | Select-Object -First 1).File; if (-not $f) { continue }
            $snap = Read-AsoJson $f
            $rows = Compare-AsoBackupWithLive -Tenant $t -BackupFile $f -OnProgress { param($m) Send-AsoMessage $m }
            [pscustomobject]@{ Tenant = $t; Snapshot = $snap; Rows = @($rows) }
        }
        Stop-AsoDemo
    } -OnDone { param($s) Set-AsoCloneResults @($s.Output) }
}

# ---------------- packages & fixes ----------------
function ConvertFrom-AsoTierOverride([string]$Text) {
    $h = @{}; foreach ($p in ($Text -split '[,;]')) { $kv = $p.Split(':'); if ($kv.Count -eq 2 -and $kv[0].Trim() -and $kv[1].Trim()) { $h[$kv[0].Trim()] = $kv[1].Trim() } }; $h
}

function Show-AsoRecs {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($c in @(Get-AsoSelectedCustomers)) {
        $r = Get-AsoResult $c.TenantId 'Licensing'; if (-not $r) { continue }
        $t = @($r.Tables | Where-Object { $_.Id -eq 'recommendations' })[0]
        foreach ($x in @($t.Rows)) { $rows.Add([pscustomobject]@{ Tenant = $c.DisplayName; Title = $x.Title; Tier = $x.Tier; Support = $x.Support; Eligible = $(if ($x.Eligible) { 'Yes' } else { 'No' }); Applies = $x.Applies; Evidence = $(if ($x.Eligible) { $x.Evidence } else { $x.Reason }) }) }
    }
    $script:Ui.GridRecs.ItemsSource = $rows.ToArray()
}

function Invoke-AsoLicenseDetect {
    $sel = Require-AsoSelection; if (-not $sel) { return }
    $ov = $script:Ui.TxtLicOverride.Text.Trim()
    if ($ov) { foreach ($c in @($sel)) { [void](Set-AsoCustomer -TenantId $c.TenantId -LicenseOverride $ov) } }
    $sel = @(Get-AsoSelectedCustomers)
    $need = @($sel | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_) }); if ($need.Count) { Show-AsoMessage "Sign in first: $(($need | ForEach-Object { $_.DisplayName }) -join ', ')"; return }
    Add-AsoGuiJob -Name 'Detect licences' -Arguments @{ Tenants = @($sel) } -Script {
        $cfg = Get-AsoConfig
        foreach ($t in @($AsoArgs.Tenants)) {
            if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            [void](Invoke-AsoTenantAssessment -Tenant $t -Assessments @('Devices', 'Licensing') -Config $cfg)
        }
        Stop-AsoDemo
    } -OnDone { param($s) Show-AsoRecs }
}

function Invoke-AsoPackageCompare {
    $sel = Require-AsoSelection; if (-not $sel) { return }
    $need = @($sel | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_) }); if ($need.Count) { Show-AsoMessage "Sign in first: $(($need | ForEach-Object { $_.DisplayName }) -join ', ')"; return }
    $ov = ConvertFrom-AsoTierOverride $script:Ui.TxtTierOverride.Text; $only = -not [bool]$script:Ui.ChkPkgAll.IsChecked
    Add-AsoGuiJob -Name 'Compare packages' -Arguments @{ Tenants = @($sel); Ov = $ov; Only = $only } -Script {
        foreach ($t in @($AsoArgs.Tenants)) {
            if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            $profile = Get-AsoTenantProfileFromResult $t; if (-not $profile) { $profile = Get-AsoLicenseProfile -Tenant $t }
            $plan = Get-AsoPackagePlan -Tenant $t -Profile $profile -TierOverride $AsoArgs.Ov -OnlyApplicable ([bool]$AsoArgs.Only) -OnProgress { param($m) Send-AsoMessage $m }
            [pscustomobject]@{ Tenant = $t; Rows = @($plan.Rows); Docs = $plan.Docs }
        }
        Stop-AsoDemo
    } -OnDone { param($s)
        $script:PkgSets = @{}; $all = New-Object System.Collections.Generic.List[object]
        foreach ($set in @($s.Output)) { if (-not $set.Tenant) { continue }; $script:PkgSets[$set.Tenant.TenantId] = $set; foreach ($r in $set.Rows) { $all.Add($r) } }
        $script:Ui.GridPkg.ItemsSource = [System.Collections.ObjectModel.ObservableCollection[object]]::new([object[]]@($all | Sort-Object Tenant, Family, @{e = { switch ($_.State) { 'Missing' { 0 } 'Unsupported' { 2 } default { 1 } } } }, Type, Name))
        $g = { param($st) @($all | Where-Object State -eq $st).Count }
        $script:Ui.PkgSummary.Text = "To deploy (missing): $(& $g 'Missing')  |  Already present: $(& $g 'InDesiredState')  |  Not auto-deployable (manual): $(& $g 'Unsupported')  |  Unreadable: $(& $g 'Unreadable')  -  select rows (Ctrl/Shift) and Deploy."
    }
}

function Invoke-AsoPackageApplyGui {
    $rows = @($script:Ui.GridPkg.SelectedItems | Where-Object { $_.State -eq 'Missing' })
    if (-not $rows.Count) { Show-AsoMessage 'Select Missing rows in the results table first (Ctrl+A selects all).'; return }
    $dry = [bool]$script:Ui.ChkPkgDry.IsChecked
    $bg = $script:Ui.TxtPkgBreakGlass.Text.Trim(); if ($bg -and $bg -notmatch '^[0-9a-fA-F\-]{36}$') { Show-AsoMessage 'Break-glass group id must be a GUID.'; return }
    $caState = if ($script:Ui.CmbCaState.SelectedIndex -eq 1) { 'enabledForReportingButNotEnforced' } else { 'disabled' }
    $groups = $rows | Group-Object TenantId, Family
    if (-not $dry) {
        $need = @($rows | Group-Object TenantId | ForEach-Object { Get-AsoCustomer $_.Name } | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_ -Client GraphWrite) })
        if ($need.Count) { Show-AsoMessage "Changes are not enabled for: $(($need | ForEach-Object { $_.DisplayName }) -join ', ').`nUse 'Enable changes (write sign-in)' first."; return }
        if (-not (Confirm-Aso "DEPLOY $($rows.Count) policy object(s) to $(@($rows | Group-Object TenantId).Count) customer(s)?`n`nConditional Access policies are created $(if ($caState -eq 'disabled') { 'OFF' } else { 'REPORT-ONLY' }), Intune policies are created unassigned, nothing is deleted, and a restore point is written (Undo).")) { return }
    }
    $payload = @($groups | ForEach-Object { $first = $_.Group[0]; @{ Tenant = (Get-AsoCustomer $first.TenantId); Rows = @($_.Group); Doc = $script:PkgSets[$first.TenantId].Docs[$first.Family] } })
    Add-AsoGuiJob -Name $(if ($dry) { 'Package dry run' } else { 'Deploy packages' }) -Arguments @{ Groups = $payload; Dry = $dry; Bg = $bg; Ca = $caState } -Script {
        foreach ($g in @($AsoArgs.Groups)) {
            $t = $g.Tenant; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
            $ex = if ($AsoArgs.Bg) { @($AsoArgs.Bg) } else { @() }
            $r = Invoke-AsoCloneApply -Tenant $t -Rows $g.Rows -Snapshot $g.Doc -ExcludeGroupIds $ex -PackageCaState $AsoArgs.Ca -WhatIf:([bool]$AsoArgs.Dry) -OnProgress { param($m) Send-AsoMessage $m }
            foreach ($x in $r) { Write-AsoLog "Package $($t.DisplayName): $($x.Type)/$($x.Name) -> $($x.Outcome) $($x.Detail)" }
            $r
        }
        Stop-AsoDemo
    } -OnDone { param($s)
        $o = @($s.Output | Where-Object { $_.Outcome }); $f = @($o | Where-Object Outcome -eq 'Failed')
        Show-AsoMessage ("Done: " + ((($o | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')) + $(if ($f.Count) { "`n`nFailures (first 5):`n" + (($f | Select-Object -First 5 | ForEach-Object { "$($_.Name): $($_.Detail)" }) -join "`n") } else { '' }) + "`n`nRe-run Compare to verify.")
    }
}

function Invoke-AsoPackageUndo {
    $sel = @(Get-AsoSelectedCustomers); if ($sel.Count -ne 1) { Show-AsoMessage 'Select exactly one customer.'; return }
    $rp = @(Get-AsoRestorePoints $sel[0]) | Select-Object -First 1; if (-not $rp) { Show-AsoMessage 'No restore point for this customer.'; return }
    $dry = [bool]$script:Ui.ChkPkgDry.IsChecked
    if (-not $dry) {
        if ($sel[0].Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $sel[0] -Client GraphWrite)) { Show-AsoMessage "Enable changes (write sign-in) for $($sel[0].DisplayName) first."; return }
        if (-not (Confirm-Aso "Undo the deployment from $($rp.Created)? ($($rp.Created_n) created objects are DELETED, $($rp.Updated_n) updated ones are reverted.)")) { return }
    }
    Add-AsoGuiJob -Name 'Undo deployment' -Arguments @{ T = $sel[0]; F = $rp.File; Dry = $dry } -Script {
        $t = $AsoArgs.T; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId }
        $r = Undo-AsoCloneApply -Tenant $t -RestorePointFile $AsoArgs.F -WhatIf:([bool]$AsoArgs.Dry); Stop-AsoDemo; $r
    } -OnDone { param($s) Show-AsoMessage ("Undo: " + ((@($s.Output) | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')) }
}

function Invoke-AsoFixBuild {
    $sel = Require-AsoSelection; if (-not $sel) { return }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($c in @($sel)) { foreach ($r in (Get-AsoRemediationPlan -Tenant $c)) { $rows.Add($r) } }
    $script:Ui.GridFix.ItemsSource = [System.Collections.ObjectModel.ObservableCollection[object]]::new([object[]]$rows.ToArray())
    Set-AsoStatus "$($rows.Count) proposed fix(es) from the latest assessment results. Run Assess first if this is empty."
}

function Invoke-AsoFixApply([bool]$Dry) {
    $rows = @($script:Ui.GridFix.SelectedItems); if (-not $rows.Count) { Show-AsoMessage 'Select fixes in the table first (Ctrl+A selects all).'; return }
    $manual = @($rows | Where-Object Kind -eq 'manual'); $sbd = @($rows | Where-Object Kind -eq 'sbd'); $pkg = @($rows | Where-Object Kind -eq 'package')
    $bg = $script:Ui.TxtPkgBreakGlass.Text.Trim(); if ($bg -and $bg -notmatch '^[0-9a-fA-F\-]{36}$') { Show-AsoMessage 'Break-glass group id must be a GUID (field on this page).'; return }
    if (-not $Dry -and $pkg.Count) {
        $need = @($pkg | Group-Object TenantId | ForEach-Object { Get-AsoCustomer $_.Name } | Where-Object { $_.Source -ne 'Demo' -and -not (Test-AsoSignedIn -Tenant $_ -Client GraphWrite) })
        if ($need.Count) { Show-AsoMessage "Changes are not enabled for: $(($need | ForEach-Object { $_.DisplayName }) -join ', ').`nUse 'Enable changes (write sign-in)' first."; return }
        if (-not (Confirm-Aso "APPLY $($pkg.Count) package fix(es)? Conditional Access policies are created OFF, Intune policies unassigned, nothing is deleted, restore point written.")) { return }
    }
    if (-not $Dry -and $sbd.Count -and -not (Confirm-Aso "Queue $($sbd.Count) Stage 1 step(s) as guided consoles (you approve each change there)?")) { return }
    if ($sbd.Count -and -not $Dry) {
        foreach ($g in ($sbd | Group-Object TenantId)) { $t = Get-AsoCustomer $g.Name; $steps = @($g.Group | ForEach-Object { $_.Steps } | Select-Object -Unique); $tt = $t; $st = $steps; $sb = { Start-AsoSbdRun -Tenant $tt -Mode Enforce -Steps $st }.GetNewClosure(); Add-AsoConsoleTask "Stage 1 fix ($($st -join ',')) - $($t.DisplayName)" $sb }
    }
    if ($pkg.Count) {
        $caState = if ($script:Ui.CmbCaState.SelectedIndex -eq 1) { 'enabledForReportingButNotEnforced' } else { 'disabled' }
        $payload = @($pkg | Group-Object TenantId | ForEach-Object { @{ Tenant = (Get-AsoCustomer $_.Name); Rows = @($_.Group) } })
        Add-AsoGuiJob -Name $(if ($Dry) { 'Fix preview' } else { 'Apply fixes' }) -Arguments @{ Groups = $payload; Dry = $Dry; Bg = $bg } -Script {
            foreach ($g in @($AsoArgs.Groups)) {
                $t = $g.Tenant; if ($t.Source -eq 'Demo') { Initialize-AsoDemo; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId } else { Stop-AsoDemo }
                $ex = if ($AsoArgs.Bg) { @($AsoArgs.Bg) } else { @() }
                Invoke-AsoRemediationPackages -Tenant $t -PlanRows $g.Rows -ExcludeGroupIds $ex -WhatIf:([bool]$AsoArgs.Dry) -OnProgress { param($m) Send-AsoMessage $m }
            }
            Stop-AsoDemo
        } -OnDone { param($s)
            $o = @($s.Output | Where-Object { $_.Outcome }); $f = @($o | Where-Object Outcome -eq 'Failed')
            Show-AsoMessage ("Package fixes: " + ((($o | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')) + $(if ($f.Count) { "`n`nFailures (first 5):`n" + (($f | Select-Object -First 5 | ForEach-Object { "$($_.Name): $($_.Detail)" }) -join "`n") } else { '' }))
        }
    }
    if ($manual.Count) { Set-AsoStatus "$($manual.Count) selected fix(es) are manual - see the 'Proposed action' column for guidance." }
}

# ---------------- main ----------------
function Show-AsoMainWindow {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    try {   # let the embedded browser run modern JS (IE11 mode)
        $k = 'HKCU:\Software\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BROWSER_EMULATION'
        if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }
        Set-ItemProperty $k -Name ([IO.Path]::GetFileName([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)) -Value 11001 -Type DWord
    } catch { }
    $xamlPath = Join-Path (Get-AsoRoot) 'src/Gui/MainWindow.xaml'
    $xamlText = Get-Content $xamlPath -Raw
    $script:Window = [Windows.Markup.XamlReader]::Load((New-Object Xml.XmlNodeReader ([xml]$xamlText)))
    foreach ($m in [regex]::Matches($xamlText, 'x:Name="(\w+)"')) { $script:Ui[$m.Groups[1].Value] = $script:Window.FindName($m.Groups[1].Value) }
    $script:JobQueue = New-AsoJobQueue
    try {
        $bi = New-Object Windows.Media.Imaging.BitmapImage; $bi.BeginInit(); $bi.UriSource = New-Object Uri (Join-Path (Get-AsoRoot) 'assets/also-logo.png'); $bi.CacheOption = 'OnLoad'; $bi.EndInit()
        $script:Ui.LogoImg.Source = $bi
    } catch { Write-AsoLog "Logo not loaded: $($_.Exception.Message)" 'WARN' }
    $script:LogPos = 0

    foreach ($ty in Get-AsoCloneTypes) { $cb = New-Object Windows.Controls.CheckBox; $cb.Content = $ty.Title; $cb.Tag = $ty.Id; $cb.IsChecked = $true; [void]$script:Ui.CloneTypes.Children.Add($cb) }
    foreach ($a in Get-AsoAssessmentCatalog) { $cb = New-Object Windows.Controls.CheckBox; $cb.Content = $a.Title; $cb.Tag = $a.Id; $cb.IsChecked = $true; [void]$script:Ui.AssessChecks.Children.Add($cb) }

    $saved = Read-AsoJson (Get-AsoSettingsFile)
    $start = if ($saved -and $saved.theme -in 'light', 'dark') { [string]$saved.theme } else { 'light' }
    Set-AsoUiTheme $start

    $nav = @{ NavHome = 'Home'; NavCustomers = 'Customers'; NavDashboard = 'Dashboard'; NavPackages = 'Packages'; NavAlerts = 'Alerts'; NavClone = 'Clone'; NavStage1 = 'Stage1'; NavAzure = 'Azure'; NavZt = 'Zt'; NavSettings = 'Settings' }
    foreach ($k in $nav.Keys) { $page = $nav[$k]; $script:Ui[$k].Add_Checked({ param($s, $e) Show-AsoPage $script:NavMap[$s.Name] }) }
    $script:NavMap = @{}; foreach ($k in $nav.Keys) { $script:NavMap[$k] = $nav[$k] }

    $script:Ui.ThemeToggle.Add_Click({ Set-AsoUiTheme $(if ($script:Theme -eq 'dark') { 'light' } else { 'dark' }) })
    $script:Ui.BtnHomeSignIn.Add_Click({ Invoke-AsoSignIn });   $script:Ui.BtnSignIn.Add_Click({ Invoke-AsoSignIn })
    $script:Ui.BtnHomePartner.Add_Click({ Invoke-AsoPartnerSignIn }); $script:Ui.BtnPartner.Add_Click({ Invoke-AsoPartnerSignIn })
    $script:Ui.BtnHomeDemo.Add_Click({ Invoke-AsoDemoLoad });   $script:Ui.BtnDemo.Add_Click({ Invoke-AsoDemoLoad })
    $script:Ui.BtnAzureSignIn.Add_Click({
            $sel = Require-AsoSelection; if (-not $sel) { return }
            foreach ($c in @($sel)) { Add-AsoGuiJob -Name "Azure sign-in $($c.DisplayName)" -Arguments @{ T = $c.TenantId } -Script { Connect-AsoAzure -TenantId $AsoArgs.T | Out-Null } -OnDone { param($s) Update-AsoCustomerGrid } }
        })
    $script:Ui.BtnRemove.Add_Click({
            $sel = Require-AsoSelection; if (-not $sel) { return }
            if (Confirm-Aso "Remove $(@($sel).Count) customer(s) from ALSecuro and delete their stored assessment data on this computer? (Nothing changes in the tenants.)") { foreach ($c in $sel) { Remove-AsoCustomer -TenantId $c.TenantId -DeleteData }; Update-AsoCustomerGrid; Update-AsoHome }
        })
    $script:Ui.BtnSignOut.Add_Click({ Disconnect-AsoAll; Update-AsoCustomerGrid; Set-AsoStatus 'All sign-in sessions cleared.' })
    $script:Ui.BtnAssessSel.Add_Click({ Invoke-AsoAssess $false }); $script:Ui.BtnAssessAll.Add_Click({ Invoke-AsoAssess $true })
    $script:Ui.BtnGoDash.Add_Click({ $script:Ui.NavDashboard.IsChecked = $true })
    $script:Ui.BtnDashRefresh.Add_Click({ Show-AsoDashboardPage })
    $script:Ui.BtnDashBrowser.Add_Click({ if ($script:DashPath) { Start-Process $script:DashPath } })
    $script:Ui.BtnDashFolder.Add_Click({ Start-Process (Get-AsoSubDir 'reports') })
    $script:Ui.BtnSync.Add_Click({ Invoke-AsoSync $true })
    $script:Ui.BtnSbdDiscover.Add_Click({ Invoke-AsoSbd 'Discover' }); $script:Ui.BtnSbdEnforce.Add_Click({ Invoke-AsoSbd 'Enforce' }); $script:Ui.BtnSbdWipe.Add_Click({ Invoke-AsoSbd 'Wipe' })
    $script:Ui.BtnSbdDrift.Add_Click({ Invoke-AsoSbdDrift }); $script:Ui.BtnSbdImport.Add_Click({ Invoke-AsoImport 'sbd' })
    $script:Ui.BtnAzAudit.Add_Click({ Invoke-AsoAzure 'Audit' }); $script:Ui.BtnAzRemediate.Add_Click({ Invoke-AsoAzure 'Remediate' }); $script:Ui.BtnAzRollback.Add_Click({ Invoke-AsoAzure 'Rollback' }); $script:Ui.BtnAzImport.Add_Click({ Invoke-AsoImport 'azure' })
    $script:Ui.BtnZtRun.Add_Click({ Invoke-AsoZt }); $script:Ui.BtnZtImport.Add_Click({ Invoke-AsoImport 'zt' })
    $script:Ui.BtnZtOpen.Add_Click({ $sel = Require-AsoSelection; if ($sel) { $p = Get-AsoZeroTrustReportHtml ($sel | Select-Object -First 1); if ($p) { Start-Process $p } else { Show-AsoMessage 'No Zero Trust report for this customer yet.' } } })
    $script:Ui.BtnAlertsRefresh.Add_Click({ Invoke-AsoAlertsRefresh }); $script:Ui.CmbAlertSev.Add_SelectionChanged({ if ($script:Ui.GridAlerts) { Update-AsoAlertsGrid } })
    $script:Ui.BtnAlertsOpen.Add_Click({ $a = $script:Ui.GridAlerts.SelectedItem; if ($a -and $a.Link -match '^https://') { Start-Process $a.Link } else { Show-AsoMessage 'Select an alert that has a Defender portal link.' } })
    $script:Ui.BtnGoldenCreate.Add_Click({ Invoke-AsoGoldenCreate }); $script:Ui.BtnGoldenFolder.Add_Click({ Start-Process (Get-AsoGoldenDir) })
    $script:Ui.BtnGoldenImport.Add_Click({ $d = New-Object Microsoft.Win32.OpenFileDialog; $d.Filter = 'ALSecuro snapshot (*.json)|*.json'; if ($d.ShowDialog()) { try { [void](Import-AsoSnapshotFile $d.FileName); Update-AsoCloneUi } catch { Show-AsoMessage $_.Exception.Message 'Error' } } })
    $script:Ui.BtnGoldenExport.Add_Click({ $g = $script:Ui.GridGolden.SelectedItem; if (-not $g) { Show-AsoMessage 'Select a golden configuration first.'; return }; $d = New-Object Microsoft.Win32.SaveFileDialog; $d.Filter = 'ALSecuro snapshot (*.json)|*.json'; $d.FileName = [IO.Path]::GetFileName($g.File); if ($d.ShowDialog()) { Copy-Item $g.File $d.FileName -Force } })
    $script:Ui.BtnCloneWrite.Add_Click({ $sel = Require-AsoSelection; if (-not $sel) { return }; if (-not (Confirm-Aso 'This asks for WRITE permissions (Conditional Access, authentication methods, Intune policies) for the selected customers. Sign in with an admin of each customer. Continue?')) { return }; foreach ($c in @($sel)) { if ($c.Source -ne 'Demo') { Add-AsoGuiJob -Name "Enable changes $($c.DisplayName)" -Arguments @{ T = $c.TenantId } -Script { Connect-AsoTenantWrite -TenantId $AsoArgs.T | Out-Null } } } })
    $script:Ui.BtnCloneCompare.Add_Click({ Invoke-AsoCloneCompare }); $script:Ui.BtnCloneApply.Add_Click({ Invoke-AsoCloneApplyGui }); $script:Ui.BtnCloneUndo.Add_Click({ Invoke-AsoCloneUndo })
    $script:Ui.BtnBackupSel.Add_Click({ Invoke-AsoBackup $false }); $script:Ui.BtnBackupAll.Add_Click({ Invoke-AsoBackup $true }); $script:Ui.BtnBackupCompare.Add_Click({ Invoke-AsoBackupCompare })
    $script:Ui.BtnBackupOpen.Add_Click({ $s = @(Get-AsoSelectedCustomers) | Select-Object -First 1; if ($s) { Start-Process (Get-AsoBackupDir $s) } else { Start-Process (Get-AsoSubDir 'tenants') } })
    $script:Ui.GridCustomers.Add_SelectionChanged({ if ($script:Ui.PageClone.Visibility -eq 'Visible') { Update-AsoCloneUi } })
    $script:AlertTick = 0; $script:SyncTick = 0
    $script:Ui.BtnLicDetect.Add_Click({ Invoke-AsoLicenseDetect }); $script:Ui.BtnPkgCompare.Add_Click({ Invoke-AsoPackageCompare })
    $script:Ui.BtnPkgApply.Add_Click({ Invoke-AsoPackageApplyGui }); $script:Ui.BtnPkgUndo.Add_Click({ Invoke-AsoPackageUndo })
    $script:Ui.BtnPkgWrite.Add_Click({ $sel = Require-AsoSelection; if (-not $sel) { return }; if (-not (Confirm-Aso 'This asks for WRITE permissions (Conditional Access, authentication methods, Intune policies, groups) for the selected customers. Sign in with an admin of each customer. Continue?')) { return }; foreach ($c in @($sel)) { if ($c.Source -ne 'Demo') { Add-AsoGuiJob -Name "Enable changes $($c.DisplayName)" -Arguments @{ T = $c.TenantId } -Script { Connect-AsoTenantWrite -TenantId $AsoArgs.T | Out-Null } } } })
    $script:Ui.BtnFixBuild.Add_Click({ Invoke-AsoFixBuild }); $script:Ui.BtnFixPreview.Add_Click({ Invoke-AsoFixApply $true }); $script:Ui.BtnFixApply.Add_Click({ Invoke-AsoFixApply $false })
    $script:Ui.GridCustomers.Add_SelectionChanged({ if ($script:Ui.PagePackages.Visibility -eq 'Visible') { Show-AsoRecs } })
    $script:Ui.BtnOpenData.Add_Click({ Start-Process (Get-AsoDataDir) })
    $script:Ui.BtnOpenConfig.Add_Click({ Start-Process notepad.exe (Join-Path (Get-AsoRoot) 'config\app.json') })

    $timer = New-Object Windows.Threading.DispatcherTimer; $timer.Interval = [TimeSpan]::FromMilliseconds(500)
    $timer.Add_Tick({ try { Invoke-AsoTick } catch { Write-AsoLog "Tick error: $($_.Exception.Message)" 'ERROR' } }); $timer.Start()

    $script:Window.Add_Closing({ param($sender, $e)
            if ($script:ActiveJobs.Count -gt 0 -and -not (Confirm-Aso 'Background work is still running. Close anyway?')) { $e.Cancel = $true }
        })
    Show-AsoPage 'Home'
    Write-AsoLog 'ALSecuro started'
    if ((Get-AsoConfig).autoSync.checkOnStart -ne $false) { Invoke-AsoSync $false }
    [void]$script:Window.ShowDialog()
}
