# Azure baseline: ALSO's custom 47-control audit + interactive remediation/rollback (vendor/azure). Results imported to the dashboard.

function Get-AsoAzureDir { Join-Path (Get-AsoRoot) 'vendor/azure' }

function Get-AsoAzureRemediationReadiness {
    # The remediation + rollback scripts dot-source lib\*.ps1 and handlers\RemediationHandlers.ps1 next to them.
    $d = Get-AsoAzureDir
    $need = 'lib/CoreApi.ps1', 'lib/SchemaAndState.ps1', 'lib/HtmlReporter.ps1', 'handlers/RemediationHandlers.ps1', 'config/remediation.json'
    $missing = @($need | Where-Object { -not (Test-Path (Join-Path $d $_)) })
    [pscustomobject]@{ Ready = ($missing.Count -eq 0); Missing = $missing }
}

function Get-AsoAzureOutcome {
    <# Turns an Azure sign-in / subscription-listing problem into a status and a plain-language message (never a raw error). #>
    param([string]$Text, [int]$Count = -1, [switch]$Gdap, [string]$Access = '')
    $t = [string]$Text
    if ($Count -eq 0 -and $Gdap) { return @{ Status = 'NoSubscriptions'; Message = 'No Azure subscription is visible to your partner account for this customer. Azure plan (CSP) subscriptions appear automatically through GDAP (Admin Agents); subscriptions bought elsewhere need Azure Lighthouse or an Azure role for your partner users. Checked again after 7 days, or press Re-check Azure.' } }
    if ($Count -gt 0 -and $Access -in 'CSP', 'Lighthouse') { return @{ Status = 'Connected'; Message = "$Count Azure subscription(s) found through $(if ($Access -eq 'CSP') { 'the CSP partner access (GDAP / Admin Agents)' } else { 'Azure Lighthouse' })." } }
    if ($Count -eq 0) { return @{ Status = 'NoSubscriptions'; Message = 'No Azure subscriptions were found for this customer, so the Azure checks are skipped. This is normal for customers that only use Microsoft 365. It is checked again automatically after 7 days, or press Re-check Azure.' } }
    if ($Count -gt 0) { return @{ Status = 'Connected'; Message = "$Count Azure subscription(s) found and checked." } }
    if ($t -match 'NoAccess|AuthorizationFailed|\b403\b|Forbidden|does not have authorization|not authorized|AADSTS(65001|90094|50105|53003)|InvalidAuthenticationToken|no access') { return @{ Status = 'NoAccess'; Message = 'The account you signed in with has no access to this customer''s Azure subscriptions (it needs at least Reader on the subscription, or the customer has not approved Azure access). Microsoft 365 / Entra checks are not affected. Sign in with an account that has Azure access and press Re-check Azure.' } }
    if ($t -match 'InteractionRequired|NotSignedIn|NeedsReauth|Timed out|cancel') { return @{ Status = 'NotConnected'; Message = 'Azure is not connected for this customer yet (it needs one extra Microsoft sign-in). Press Connect Azure when you want the Azure checks. Microsoft 365 / Entra checks are not affected.' } }
    $help = Get-AsoAuthErrorHelp $t
    @{ Status = 'Error'; Message = $(if ($help) { $help } else { 'Azure could not be checked right now: ' + (($t -replace '\s+', ' ').Substring(0, [math]::Min(200, ($t -replace '\s+', ' ').Length))) + ' Microsoft 365 / Entra checks are not affected.' }) }
}

function Invoke-AsoAzurePrecheck {
    <#
      Does this customer have Azure subscriptions? Signs in to Azure Resource Manager (silent when a Microsoft session exists), lists subscriptions and remembers the answer AND a plain-language status:
      NoSubscriptions -> baseline skipped (re-checked after 7 days); Connected -> baseline queued; NoAccess / NotConnected / Error -> message shown to the operator, never a failure of the sign-in.
    #>
    param([Parameter(Mandatory)]$Tenant, [switch]$Force, [switch]$NoPrompt)
    $c = Get-AsoCustomer $Tenant.TenantId
    if (-not $Force -and $c.AzureCheckedUtc -and [int]$c.AzureSubCount -eq 0 -and ((Get-Date).ToUniversalTime() - ([datetime]$c.AzureCheckedUtc).ToUniversalTime()).TotalDays -lt 7) { $o = Get-AsoAzureOutcome -Count 0; return [pscustomobject]@{ Count = 0; Skipped = $true; Error = ''; Status = $o.Status; Message = $o.Message; Ids = @() } }
    $save = { param($o) [void](Set-AsoCustomer -TenantId $Tenant.TenantId -AzureStatus $o.Status -AzureMessage $o.Message) }
    try {
        if (-not (Test-AsoSignedIn -Tenant $Tenant -Client Arm)) {
            if ($NoPrompt -or $Tenant.Via) { $o = if ($Tenant.Via) { @{ Status = 'NotConnected'; Message = 'Azure is not connected for your GDAP customers yet. Press "Connect Azure for GDAP customers" on the Customers page (one partner sign-in for all of them).' } } else { Get-AsoAzureOutcome -Text 'InteractionRequired' }; if (-not $c.AzureStatus) { & $save $o }; return [pscustomobject]@{ Count = -2; Skipped = $true; Error = ''; Status = $o.Status; Message = $o.Message; Ids = @() } }
            [void](Connect-AsoAzure -TenantId $Tenant.TenantId -LoginHint ([string]$c.SignedInAs))
        }
        $tid = ([string]$Tenant.TenantId).ToLowerInvariant(); $access = 'Direct'; $subs = @(); $aoboErr = $null
        $t0 = $Tenant; if ([string]$t0.AzureAccess -eq 'Lighthouse') { $t0 = $Tenant.PSObject.Copy(); $t0 | Add-Member -NotePropertyName AzureAccess -NotePropertyValue '' -Force }
        try { $subs = @(Invoke-AsoArm -Tenant $t0 -Path '/subscriptions' -ApiVersion '2022-12-01' | Where-Object { $_.state -eq 'Enabled' -and (-not $_.tenantId -or ([string]$_.tenantId).ToLowerInvariant() -eq $tid) }) } catch { $aoboErr = $_ }
        if ($Tenant.Via) {
            if ($subs.Count) { $access = 'CSP' }
            # Azure Lighthouse: delegated subscriptions are listed in the PARTNER tenant with the customer's tenantId
            $ls = @(); if ((Get-AsoAuthState).Sessions.ContainsKey("Arm|$(([string]$Tenant.Via).ToLowerInvariant())")) { $ls = @(Get-AsoPartnerAzureSubscriptions ([string]$Tenant.Via) | Where-Object { ([string]$_.tenantId).ToLowerInvariant() -eq $tid }) }
            if (-not $subs.Count -and $ls.Count) { $subs = $ls; $access = 'Lighthouse'; $aoboErr = $null }
        }
        if ($aoboErr -and -not $subs.Count) { throw $aoboErr }
        $o = Get-AsoAzureOutcome -Count $subs.Count -Gdap:([bool]$Tenant.Via) -Access $access
        [void](Set-AsoCustomer -TenantId $Tenant.TenantId -AzureCheckedUtc (Get-Date).ToUniversalTime().ToString('o') -AzureSubCount $subs.Count -AzureSubscriptionIds @($subs | ForEach-Object { [string]$_.subscriptionId }) -AzureStatus $o.Status -AzureMessage $o.Message -AzureAccess $(if ($subs.Count) { $access } else { '' }))
        [pscustomobject]@{ Count = $subs.Count; Skipped = $false; Error = ''; Status = $o.Status; Message = $o.Message; Ids = @($subs | ForEach-Object { [string]$_.subscriptionId }) }
    } catch { $o = Get-AsoAzureOutcome -Text $_.Exception.Message; & $save $o; Write-AsoLog "Azure check for $($Tenant.DisplayName): $($o.Status) - $($_.Exception.Message)" 'INFO'; [pscustomobject]@{ Count = -1; Skipped = $false; Error = ''; Status = $o.Status; Message = $o.Message; Ids = @() } }
}

function Get-AsoAzureTokens {
    # Short-lived Azure + Graph access tokens for the Azure audit console (so it needs no second sign-in). -Write uses the Enforce/Delete app.
    param($Tenant, [switch]$Write)
    $arm = Get-AsoToken -Tenant $Tenant -Resource $(if ($Write) { 'armwrite' } else { 'arm' })     # throws a clear error when there is no Azure sign-in
    $graph = ''; try { $graph = Get-AsoToken -Tenant $Tenant -Resource graph } catch { }
    $acct = ''
    try { $c = ConvertFrom-AsoJwt $arm; foreach ($k in 'upn', 'unique_name', 'preferred_username', 'email') { if (-not $acct -and $c.$k) { $acct = [string]$c.$k } } } catch { }
    if (-not $acct) { $acct = [string](Get-AsoCustomer $Tenant.TenantId).SignedInAs }
    if (-not $acct) { $acct = 'alsecuro' }
    @{ arm = $arm; graph = $graph; account = $acct }
}

function New-AsoAzAuthSnippet {
    # PowerShell text for the toolkit run: reads the one-time token file (and deletes it), builds the module-free sign-in parameters ($auth) for the Azure security baseline toolkit.
    param($Tenant, [switch]$Write)
    $tok = Get-AsoAzureTokens -Tenant $Tenant -Write:$Write
    $tokFile = Join-Path (Get-AsoSubDir 'tokens') ('azrun-' + [guid]::NewGuid().ToString('N') + '.json')
    [IO.File]::WriteAllText($tokFile, ($tok | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
    "`$aso = Get-Content -Raw -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) | ConvertFrom-Json; Remove-Item -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) -Force -ErrorAction SilentlyContinue; if (-not `$aso.arm) { throw 'No Azure access token was handed over - start again.' }; `$auth = @{ AuthMethod = 'AccessToken'; TenantId = $(ConvertTo-AsoPsLiteral ([string]$Tenant.TenantId)); AccessToken = (ConvertTo-SecureString `$aso.arm -AsPlainText -Force) }; if (`$aso.graph) { `$auth.GraphAccessToken = (ConvertTo-SecureString `$aso.graph -AsPlainText -Force) }"
}
function Get-AsoAzureAuditLog($Tenant) { Join-Path (Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure') 'audit-log.txt' }

function Start-AsoAzureAudit {
    # Full 47-control audit of the Azure security baseline toolkit (module-free REST). Runs HIDDEN: output goes to audit-log.txt, the report is imported when it ends.
    param([Parameter(Mandatory)]$Tenant, [string[]]$SubscriptionIds)
    $script = Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityAudit.ps1'
    if (-not (Test-Path $script)) { throw "Missing $script" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'; New-Item -ItemType Directory -Path $out -Force | Out-Null
    $subs = if ($SubscriptionIds) { $SubscriptionIds } elseif ($Tenant.AzureSubscriptionIds) { @($Tenant.AzureSubscriptionIds) } else { @() }
    $scope = if ($subs.Count) { '-SubscriptionId ' + (($subs | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' } | ForEach-Object { "'$_'" }) -join ',') } else { '-AllSubscriptions' }
    $prev = Get-ChildItem $out -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $waiver = Join-Path $out 'waivers.json'
    $cmd = "$(New-AsoAzAuthSnippet -Tenant $Tenant); & $(ConvertTo-AsoPsLiteral $script) @auth $scope -OutputPath $(ConvertTo-AsoPsLiteral $out)"
    if (Test-Path $waiver) { $cmd += " -WaiverPath $(ConvertTo-AsoPsLiteral $waiver)" }
    if ($prev) { $cmd += " -PreviousReportPath $(ConvertTo-AsoPsLiteral $prev.FullName)" }
    Start-AsoHiddenRun -Title "ALSecuro - Azure baseline - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir) -LogFile (Get-AsoAzureAuditLog $Tenant)
}

function Get-AsoAzureRemediationLog($Tenant) { Join-Path (Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure') 'remediation-log.txt' }
function Start-AsoAzureRemediation {
    # Unattended remediation of the findings the GUI selected (nothing is asked in a window): HIDDEN run, output in remediation-log.txt, rollback snapshot + review JSON written by the toolkit.
    # -Inputs carries the values some controls need (workspace / storage ids, contact email); -ConfirmHighImpact is passed only when the operator typed YES in the app.
    param([Parameter(Mandatory)]$Tenant, [switch]$WhatIf, [string[]]$ControlIds, [hashtable]$Inputs = @{}, [switch]$ConfirmHighImpact)
    $ready = Get-AsoAzureRemediationReadiness
    if (-not $ready.Ready) { throw "Azure remediation needs these files in vendor/azure: $($ready.Missing -join ', ')" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $audit = Get-ChildItem $out -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $audit) { throw 'Run the Azure audit first.' }
    $script = Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityRemediation.ps1'
    if (-not $WhatIf -and -not (Test-AsoSignedIn -Tenant $Tenant -Client ArmWrite)) { throw 'NeedsAzureWrite: sign in for Azure changes first.' }
    $cmd = "$(New-AsoAzAuthSnippet -Tenant $Tenant -Write:(-not $WhatIf)); & $(ConvertTo-AsoPsLiteral $script) @auth -NonInteractive -AuditReportPath $(ConvertTo-AsoPsLiteral $audit.FullName) -OutputPath $(ConvertTo-AsoPsLiteral $out) -WaiverPath $(ConvertTo-AsoPsLiteral (Join-Path $out 'waivers.json'))"
    $ids = @($ControlIds | Where-Object { $_ -match '^[A-Z]{2,4}-\d{2}$' }); if ($ids.Count) { $cmd += ' -ControlId ' + (($ids | ForEach-Object { "'$_'" }) -join ',') }
    $arm = '^/subscriptions/[0-9a-fA-F\-]{36}/resourceGroups/[A-Za-z0-9_.()\-]+/providers/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.()\-]+$'
    if ([string]$Inputs.logDest -match $arm) { if ([string]$Inputs.logDest -match '/Microsoft\.Storage/storageAccounts/') { $cmd += " -DiagnosticStorageAccountId $(ConvertTo-AsoPsLiteral ([string]$Inputs.logDest))" } else { $cmd += " -LogAnalyticsWorkspaceId $(ConvertTo-AsoPsLiteral ([string]$Inputs.logDest))" } }
    if ([string]$Inputs.la -match $arm) { $cmd += " -LogAnalyticsWorkspaceId $(ConvertTo-AsoPsLiteral ([string]$Inputs.la))" }
    if ([string]$Inputs.flow -match $arm) { $cmd += " -FlowLogStorageAccountId $(ConvertTo-AsoPsLiteral ([string]$Inputs.flow))" }
    if ([string]$Inputs.email -match '^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$') { $cmd += " -SecurityContactEmail $(ConvertTo-AsoPsLiteral ([string]$Inputs.email))" }
    if ($ConfirmHighImpact) { $cmd += ' -ConfirmHighImpact' }
    if ($WhatIf) { $cmd += ' -WhatIf' }
    $lf = Get-AsoAzureRemediationLog $Tenant; if (Test-Path -LiteralPath $lf) { Remove-Item -LiteralPath $lf -Force -ErrorAction SilentlyContinue }   # never show the previous run's log as this run's result
    Start-AsoHiddenRun -Title "ALSecuro - Azure remediation - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir) -LogFile (Get-AsoAzureRemediationLog $Tenant)
}

function Get-AsoAzureRollbackLog($Tenant) { Join-Path (Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure') 'rollback-log.txt' }
function Start-AsoAzureRollback {
    param([Parameter(Mandatory)]$Tenant, [switch]$WhatIf)
    $ready = Get-AsoAzureRemediationReadiness
    if (-not $ready.Ready) { throw "Azure rollback needs: $($ready.Missing -join ', ')" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $snap = Get-ChildItem $out -Filter 'RemediationSnapshot_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $snap) { throw 'No remediation snapshot found for this customer.' }
    if (-not $WhatIf -and -not (Test-AsoSignedIn -Tenant $Tenant -Client ArmWrite)) { throw 'NeedsAzureWrite: sign in for Azure changes first.' }
    $cmd = "$(New-AsoAzAuthSnippet -Tenant $Tenant -Write:(-not $WhatIf)); & $(ConvertTo-AsoPsLiteral (Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityRollback.ps1')) @auth -SnapshotPath $(ConvertTo-AsoPsLiteral $snap.FullName) -OutputPath $(ConvertTo-AsoPsLiteral $out)"
    if ($WhatIf) { $cmd += ' -WhatIf' } else { $cmd += ' -Force' }   # the app already asked for the typed UNDO: no prompt in a window
    $lf = Get-AsoAzureRollbackLog $Tenant; if (Test-Path -LiteralPath $lf) { Remove-Item -LiteralPath $lf -Force -ErrorAction SilentlyContinue }
    $proc = Start-AsoHiddenRun -Title "ALSecuro - Azure rollback - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir) -LogFile (Get-AsoAzureRollbackLog $Tenant)
    if ($proc) { $proc | Add-Member -NotePropertyName AsoSnapshot -NotePropertyValue $snap.FullName -Force }
    $proc
}
function Complete-AsoAzureRollback {
    <# After a REAL rollback: reads the rollback result file; when nothing failed, the snapshot is renamed RolledBack_* so it is never applied a second time
       (a later rollback would otherwise overwrite newer changes with these old values). Returns the summary. #>
    param([Parameter(Mandatory)]$Tenant, [string]$Snapshot, [datetime]$Since)
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $f = Get-ChildItem $dir -Filter 'AzureSecurityRollback_*.json' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*WhatIf*' -and $_.LastWriteTime -ge $Since.AddSeconds(-2) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $f) { return [pscustomobject]@{ Ok = $false; Failed = 0; RolledBack = 0; Text = 'The rollback did not write a result - see the output.' } }
    $sum = (Read-AsoJson $f.FullName).Summary
    $ok = ([int]$sum.Failed -eq 0)
    if ($ok -and $Snapshot -and (Test-Path -LiteralPath $Snapshot)) { Rename-Item -LiteralPath $Snapshot -NewName ('RolledBack_' + [IO.Path]::GetFileName($Snapshot)) -Force -ErrorAction SilentlyContinue }
    [pscustomobject]@{ Ok = $ok; Failed = [int]$sum.Failed; RolledBack = [int]$sum.RolledBack; Text = '' }
}

function Get-AsoAzSevRank([string]$s) { switch ($s) { 'Critical' { 0 } 'High' { 1 } 'Medium' { 2 } 'Low' { 3 } default { 4 } } }
function Import-AsoAzureReport {
    param([Parameter(Mandatory)]$Tenant)
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $review = Get-ChildItem $dir -Filter 'AzureSecurityReview_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $audit = Get-ChildItem $dir -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $file = $audit   # always the AUDIT: a remediation review (possibly only a preview) never replaces the measured state - a real remediation is followed by a new audit
    if (-not $file) { return $null }
    $doc = Read-AsoJson $file.FullName; $sum = $doc.Summary
    $res = New-AsoResult -Id 'AzureBaseline' -Title 'Azure security baseline (47 controls)' -Tenant $Tenant
    $res.GeneratedUtc = $file.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $raw = $sum.RawComplianceScore
    $res.Kpis.Add((New-AsoKpi 'score' 'Raw compliance score' $raw $(if ($raw -ge 80) { 'ok' } elseif ($raw -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'compliantCount' 'Compliant checks' $sum.Compliant 'info'))
    $res.Kpis.Add((New-AsoKpi 'nonCompliant' 'Non-compliant findings' $sum.NonCompliant $(if ($sum.NonCompliant) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'riskAccepted' 'Risk accepted / false positive' ([int]$sum.RiskAccepted + [int]$sum.FalsePositive) 'info'))
    $res.Kpis.Add((New-AsoKpi 'expiredWaivers' 'Expired waivers' $sum.ExpiredWaivers $(if ($sum.ExpiredWaivers) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'errors' 'Check errors' $sum.Errors $(if ($sum.Errors) { 'warn' } else { 'ok' })))
    $nc = @($doc.Results | Where-Object { $_.Status -eq 'NonCompliant' })
    foreach ($grp in ($nc | Group-Object Area)) {
        $hi = @($grp.Group | Where-Object Severity -eq 'High').Count
        $res.Findings.Add((New-AsoFinding -Severity $(if ($hi) { 'High' } else { 'Medium' }) -Title "Azure: $($grp.Name)" -Detail ((@($grp.Group | Select-Object -ExpandProperty ControlId -Unique | Select-Object -First 8)) -join ', ') -Count $grp.Count -Recommendation 'Use Remediate (interactive) in the Azure tab.'))
    }
    # ---- Defender for Cloud insights (secure score, recommendations, alerts) ----
    $mdc = @($doc.DefenderForCloud | Where-Object { $_ -and [string]$_.Status -eq 'Active' })
    if ($mdc.Count) {
        $pcts = @($mdc | Where-Object { $_.SecureScore -and $_.SecureScore.Available } | ForEach-Object { [double]$_.SecureScore.Percentage })
        $avg = if ($pcts.Count) { [int][math]::Round(($pcts | Measure-Object -Average).Average, 0) } else { $null }
        $recU = 0; $recH = 0; $alA = 0; $alH = 0; foreach ($m in $mdc) { $recU += [int]$m.RecommendationSummary.Unhealthy; $recH += [int]$m.RecommendationSummary.High; $alA += [int]$m.AlertSummary.Active; $alH += [int]$m.AlertSummary.High }
        $res.Kpis.Add((New-AsoKpi 'mdcSecureScore' 'Defender for Cloud secure score' $avg $(if ($null -eq $avg) { 'info' } elseif ($avg -ge 70) { 'ok' } elseif ($avg -ge 50) { 'warn' } else { 'bad' }) '%'))
        $res.Kpis.Add((New-AsoKpi 'mdcRecommendations' 'Open Defender recommendations' $recU $(if ($recU) { 'warn' } else { 'ok' })))
        $res.Kpis.Add((New-AsoKpi 'mdcHighRecs' 'High-severity recommendations' $recH $(if ($recH) { 'bad' } else { 'ok' })))
        $res.Kpis.Add((New-AsoKpi 'mdcAlerts' 'Active Defender for Cloud alerts' $alA $(if ($alA) { 'bad' } else { 'ok' })))
        $rrows = New-Object System.Collections.Generic.List[object]
        foreach ($m in $mdc) { foreach ($r in @($m.Recommendations)) { $rrows.Add([pscustomobject]@{ Subscription = [string]$m.SubscriptionName; Recommendation = [string]$r.Recommendation; Severity = [string]$r.Severity; Unhealthy = [int]$r.UnhealthyResources; Healthy = [int]$r.HealthyResources }) } }
        $res.Tables.Add((New-AsoTable 'mdcrecs' 'Defender for Cloud recommendations' @((New-AsoCol Subscription 'Subscription'), (New-AsoCol Recommendation 'Recommendation'), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Unhealthy 'Unhealthy resources'), (New-AsoCol Healthy 'Healthy resources')) @($rrows | Sort-Object @{e = { Get-AsoAzSevRank $_.Severity } }, @{e = { -$_.Unhealthy } } | Select-Object -First 300)))
        $arows = New-Object System.Collections.Generic.List[object]
        foreach ($m in $mdc) { foreach ($x in @($m.Alerts | Where-Object { $_ })) { $arows.Add([pscustomobject]@{ Subscription = [string]$m.SubscriptionName; Alert = [string]$x.Alert; Severity = [string]$x.Severity; Status = [string]$x.Status; Time = [string]$x.TimeGeneratedUtc; Entity = [string]$x.CompromisedEntity }) } }
        if ($arows.Count) { $res.Tables.Add((New-AsoTable 'mdcalerts' 'Defender for Cloud alerts' @((New-AsoCol Subscription 'Subscription'), (New-AsoCol Alert 'Alert'), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Status 'Status' badge), (New-AsoCol Time 'Time'), (New-AsoCol Entity 'Entity')) @($arows | Select-Object -First 200))) }
    }
    # ---- drift since the previous audit ----
    $dr = $doc.Drift
    if ($dr -and $dr.SummaryCounts) {
        $res.Kpis.Add((New-AsoKpi 'driftNew' 'New findings since the last audit' ([int]$dr.SummaryCounts.NewNonCompliant + [int]$dr.SummaryCounts.Regressed) $(if ([int]$dr.SummaryCounts.NewNonCompliant + [int]$dr.SummaryCounts.Regressed) { 'warn' } else { 'ok' })))
        $res.Kpis.Add((New-AsoKpi 'driftFixed' 'Fixed since the last audit' ([int]$dr.SummaryCounts.Fixed) 'info'))
        $dl = @($dr.Deltas | Where-Object { $_ -and [string]$_.DriftState -notin 'Unchanged', 'Baseline' })
        if ($dl.Count) { $res.Tables.Add((New-AsoTable 'drift' 'Changes since the last audit' @((New-AsoCol DriftState 'Change' badge), (New-AsoCol ControlId 'Control'), (New-AsoCol Area 'Area'), (New-AsoCol ResourceName 'Resource'), (New-AsoCol PreviousStatus 'Before'), (New-AsoCol CurrentStatus 'Now')) @($dl | Select-Object DriftState, ControlId, Area, ResourceName, PreviousStatus, CurrentStatus | Select-Object -First 300))) }
    }
    # ---- one row per failing control (what remediation works on) ----
    $byc = New-Object System.Collections.Generic.List[object]
    foreach ($g in ($nc | Group-Object ControlId)) { $f0 = $g.Group[0]; $byc.Add([pscustomobject]@{ ControlId = [string]$g.Name; ControlName = [string]$f0.ControlName; Area = [string]$f0.Area; Severity = [string]$f0.Severity; Resources = $g.Count; AutoRemediable = [string]$f0.AutoRemediable; Impact = [string]$f0.ImpactLevel; Hint = [string]$f0.RemediationHint }) }
    $res.Tables.Add((New-AsoTable 'bycontrol' 'Failing controls (remediation plan)' @((New-AsoCol ControlId 'Control'), (New-AsoCol ControlName 'Check'), (New-AsoCol Area 'Area'), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Resources 'Resources'), (New-AsoCol AutoRemediable 'Auto-remediable'), (New-AsoCol Impact 'Impact'), (New-AsoCol Hint 'How to fix')) @($byc | Sort-Object @{e = { Get-AsoAzSevRank $_.Severity } }, ControlId)))
    $wa = @($doc.Results | Where-Object { $_.WaiverStatus -and $_.WaiverStatus -notin 'None', '' })
    if ($wa.Count) { $res.Tables.Add((New-AsoTable 'waivers' 'Waivers (risk accepted / false positive / expired)' @((New-AsoCol ControlId 'Control'), (New-AsoCol WaiverStatus 'Waiver' badge), (New-AsoCol ResourceName 'Resource'), (New-AsoCol WaiverExpiresUtc 'Expires'), (New-AsoCol WaiverJustification 'Justification')) @($wa | Select-Object ControlId, WaiverStatus, ResourceName, WaiverExpiresUtc, WaiverJustification | Select-Object -First 200))) }
    $res.Notes.Add("Source: $($file.Name)")
    $res.Tables.Add((New-AsoTable 'findings' 'Azure findings' @((New-AsoCol ControlId 'Control'), (New-AsoCol Status 'Status' badge), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Area 'Area'), (New-AsoCol ControlName 'Check'), (New-AsoCol SubscriptionName 'Subscription'), (New-AsoCol ResourceName 'Resource'),
                (New-AsoCol CurrentValue 'Current'), (New-AsoCol ExpectedValue 'Expected'), (New-AsoCol AutoRemediable 'Auto-remediable'), (New-AsoCol WaiverStatus 'Waiver'), (New-AsoCol RemediationHint 'Hint')) `
            @($doc.Results | Where-Object { $_.Status -notin 'Compliant', 'NotApplicable' } | Select-Object ControlId, Status, Severity, Area, ControlName, SubscriptionName, ResourceName, CurrentValue, ExpectedValue, AutoRemediable, WaiverStatus, RemediationHint)))
    Save-AsoResult $res
    [void](Update-AsoSecurityAssessment -Tenant $Tenant)
    $res
}
