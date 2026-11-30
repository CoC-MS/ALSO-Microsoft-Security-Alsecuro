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
        $script:Window.Resources[$k] = New-Object Windows.Media.SolidColorBrush $c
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
    foreach ($p in 'Home', 'Customers', 'Dashboard', 'Stage1', 'Azure', 'Zt', 'Settings') { $script:Ui["Page$p"].Visibility = if ($p -eq $Page) { 'Visible' } else { 'Collapsed' } }
    switch ($Page) {
        'Home' { Set-AsoStep 1; Update-AsoHome }
        'Customers' { Set-AsoStep 1; Update-AsoCustomerGrid }
        'Dashboard' { Set-AsoStep 2; Show-AsoDashboardPage }
        'Stage1' { Set-AsoStep 3; Update-AsoSourceGrid }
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
    # console queue (one guided console at a time)
    if ($script:ConsoleProc -and $script:ConsoleProc.HasExited) { $script:ConsoleProc = $null }
    if (-not $script:ConsoleProc -and $script:ConsoleQueue.Count -gt 0) {
        $task = $script:ConsoleQueue.Dequeue()
        try { $script:ConsoleProc = & $task.Action; $script:Ui.QueueText.Text = "Running: $($task.Title) ($($script:ConsoleQueue.Count) more queued)" }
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

function Add-AsoConsoleTask([string]$Title, [scriptblock]$Action) { $script:ConsoleQueue.Enqueue(@{ Title = $Title; Action = $Action }); $script:Ui.QueueText.Text = "Queued: $Title ($($script:ConsoleQueue.Count) waiting)" }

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
    } -OnDone { param($s) Update-AsoCustomerGrid; Update-AsoHome; if (-not $s.Failed) { Show-AsoPage 'Dashboard'; $script:Ui.NavDashboard.IsChecked = $true } }
}

function Invoke-AsoSync {
    $script:Ui.SyncInfo.Text = '  Downloading...'
    Add-AsoGuiJob -Name 'Sync policies from GitHub' -Script {
        foreach ($s in Get-AsoPolicySources) { Send-AsoMessage "Syncing $($s.name)"; try { [void](Update-AsoPolicySource -Source $s) } catch { Write-AsoLog "Sync $($s.name): $($_.Exception.Message)" 'ERROR'; throw } }
    } -OnDone { param($s) $script:Ui.SyncInfo.Text = if ($s.Failed) { '  Sync failed - see Settings > Activity log.' } else { '  Up to date.' }; Update-AsoSourceGrid }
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

    foreach ($a in Get-AsoAssessmentCatalog) { $cb = New-Object Windows.Controls.CheckBox; $cb.Content = $a.Title; $cb.Tag = $a.Id; $cb.IsChecked = $true; [void]$script:Ui.AssessChecks.Children.Add($cb) }

    $saved = Read-AsoJson (Get-AsoSettingsFile)
    $start = if ($saved -and $saved.theme -in 'light', 'dark') { [string]$saved.theme } else { 'light' }
    Set-AsoUiTheme $start

    $nav = @{ NavHome = 'Home'; NavCustomers = 'Customers'; NavDashboard = 'Dashboard'; NavStage1 = 'Stage1'; NavAzure = 'Azure'; NavZt = 'Zt'; NavSettings = 'Settings' }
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
    $script:Ui.BtnSync.Add_Click({ Invoke-AsoSync })
    $script:Ui.BtnSbdDiscover.Add_Click({ Invoke-AsoSbd 'Discover' }); $script:Ui.BtnSbdEnforce.Add_Click({ Invoke-AsoSbd 'Enforce' }); $script:Ui.BtnSbdWipe.Add_Click({ Invoke-AsoSbd 'Wipe' })
    $script:Ui.BtnSbdDrift.Add_Click({ Invoke-AsoSbdDrift }); $script:Ui.BtnSbdImport.Add_Click({ Invoke-AsoImport 'sbd' })
    $script:Ui.BtnAzAudit.Add_Click({ Invoke-AsoAzure 'Audit' }); $script:Ui.BtnAzRemediate.Add_Click({ Invoke-AsoAzure 'Remediate' }); $script:Ui.BtnAzRollback.Add_Click({ Invoke-AsoAzure 'Rollback' }); $script:Ui.BtnAzImport.Add_Click({ Invoke-AsoImport 'azure' })
    $script:Ui.BtnZtRun.Add_Click({ Invoke-AsoZt }); $script:Ui.BtnZtImport.Add_Click({ Invoke-AsoImport 'zt' })
    $script:Ui.BtnZtOpen.Add_Click({ $sel = Require-AsoSelection; if ($sel) { $p = Get-AsoZeroTrustReportHtml ($sel | Select-Object -First 1); if ($p) { Start-Process $p } else { Show-AsoMessage 'No Zero Trust report for this customer yet.' } } })
    $script:Ui.BtnOpenData.Add_Click({ Start-Process (Get-AsoDataDir) })
    $script:Ui.BtnOpenConfig.Add_Click({ Start-Process notepad.exe (Join-Path (Get-AsoRoot) 'config\app.json') })

    $timer = New-Object Windows.Threading.DispatcherTimer; $timer.Interval = [TimeSpan]::FromMilliseconds(500)
    $timer.Add_Tick({ try { Invoke-AsoTick } catch { Write-AsoLog "Tick error: $($_.Exception.Message)" 'ERROR' } }); $timer.Start()

    $script:Window.Add_Closing({ param($sender, $e)
            if ($script:ActiveJobs.Count -gt 0 -and -not (Confirm-Aso 'Background work is still running. Close anyway?')) { $e.Cancel = $true }
        })
    Show-AsoPage 'Home'
    Write-AsoLog 'ALSecuro started'
    [void]$script:Window.ShowDialog()
}
