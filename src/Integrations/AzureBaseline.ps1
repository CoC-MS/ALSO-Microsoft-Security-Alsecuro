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
    param([string]$Text, [int]$Count = -1)
    $t = [string]$Text
    if ($Count -eq 0) { return @{ Status = 'NoSubscriptions'; Message = 'No Azure subscriptions were found for this customer, so the Azure checks are skipped. This is normal for customers that only use Microsoft 365. It is checked again automatically after 7 days, or press Re-check Azure.' } }
    if ($Count -gt 0) { return @{ Status = 'Connected'; Message = "$Count Azure subscription(s) found and checked." } }
    if ($t -match 'AuthorizationFailed|\b403\b|Forbidden|does not have authorization|not authorized|AADSTS(65001|90094|50105|53003)|InvalidAuthenticationToken|no access') { return @{ Status = 'NoAccess'; Message = 'The account you signed in with has no access to this customer''s Azure subscriptions (it needs at least Reader on the subscription, or the customer has not approved Azure access). Microsoft 365 / Entra checks are not affected. Sign in with an account that has Azure access and press Re-check Azure.' } }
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
            if ($NoPrompt) { $o = Get-AsoAzureOutcome -Text 'InteractionRequired'; if (-not $c.AzureStatus) { & $save $o }; return [pscustomobject]@{ Count = -2; Skipped = $true; Error = ''; Status = $o.Status; Message = $o.Message; Ids = @() } }
            [void](Connect-AsoAzure -TenantId $Tenant.TenantId -LoginHint ([string]$c.SignedInAs))
        }
        $subs = @(Invoke-AsoArm -Tenant $Tenant -Path '/subscriptions' -ApiVersion '2022-12-01' | Where-Object { $_.state -eq 'Enabled' })
        $o = Get-AsoAzureOutcome -Count $subs.Count
        [void](Set-AsoCustomer -TenantId $Tenant.TenantId -AzureCheckedUtc (Get-Date).ToUniversalTime().ToString('o') -AzureSubCount $subs.Count -AzureSubscriptionIds @($subs | ForEach-Object { [string]$_.subscriptionId }) -AzureStatus $o.Status -AzureMessage $o.Message)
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

function New-AsoAzConnectSnippet {
    # PowerShell text for a console: reads the token file (and deletes it), then Connect-AzAccount -AccessToken. No generic Microsoft app, no second sign-in.
    param($Tenant, [switch]$Write)
    $tok = Get-AsoAzureTokens -Tenant $Tenant -Write:$Write
    $tokFile = Join-Path (Get-AsoSubDir 'tokens') ('azrun-' + [guid]::NewGuid().ToString('N') + '.json')
    [IO.File]::WriteAllText($tokFile, ($tok | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
    "`$aso = Get-Content -Raw -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) | ConvertFrom-Json; Remove-Item -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) -Force -ErrorAction SilentlyContinue; if (-not `$aso.arm) { throw 'No Azure access token was handed over - start again.' }; Connect-AzAccount -AccessToken `$aso.arm $(if ($tok.graph) { '-GraphAccessToken $aso.graph ' })-AccountId `$aso.account -Tenant $(ConvertTo-AsoPsLiteral $Tenant.TenantId) -ErrorAction Stop | Out-Null"
}

function Start-AsoAzureAudit {
    param([Parameter(Mandatory)]$Tenant, [string[]]$SubscriptionIds)
    $script = Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityAudit.Standalone.ps1'
    if (-not (Test-Path $script)) { throw "Missing $script" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'; New-Item -ItemType Directory -Path $out -Force | Out-Null
    $subs = if ($SubscriptionIds) { $SubscriptionIds } elseif ($Tenant.AzureSubscriptionIds) { @($Tenant.AzureSubscriptionIds) } else { @() }
    $scope = if ($subs.Count) { '-SubscriptionId ' + (($subs | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' } | ForEach-Object { "'$_'" }) -join ',') } else { '-AllSubscriptions' }
    $prev = Get-ChildItem $out -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $waiver = Join-Path $out 'waivers.json'
    $zt = Get-AsoZtRoot; $modPath = Join-Path $zt 'appdata/ZeroTrustAssessment/Modules'
    $tok = Get-AsoAzureTokens -Tenant $Tenant
    # The tokens go to the console in a file inside the private ALSecuro data folder; the console deletes it as its first action (the server removes leftovers after 3 minutes).
    $tokFile = Join-Path (Get-AsoSubDir 'tokens') ('azrun-' + [guid]::NewGuid().ToString('N') + '.json')
    [IO.File]::WriteAllText($tokFile, ($tok | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
    $useBundle = (Test-Path $modPath)
    $connect = "`$aso = Get-Content -Raw -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) | ConvertFrom-Json; Remove-Item -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) -Force -ErrorAction SilentlyContinue; if (-not `$aso.arm) { throw 'No Azure access token was handed over - start the assessment again.' }; Connect-AzAccount -AccessToken `$aso.arm $(if ($tok.graph) { '-GraphAccessToken $aso.graph ' })-AccountId `$aso.account -Tenant $(ConvertTo-AsoPsLiteral $Tenant.TenantId) -ErrorAction Stop | Out-Null"
    $pre = if ($useBundle) { "`$env:PSModulePath = $(ConvertTo-AsoPsLiteral $modPath) + [IO.Path]::PathSeparator + `$env:PSModulePath; " } else { '' }
    $cmd = "${pre}Import-Module Az.Accounts; $connect; & $(ConvertTo-AsoPsLiteral $script) $scope -OutputPath $(ConvertTo-AsoPsLiteral $out)"
    if (Test-Path $waiver) { $cmd += " -WaiverPath $(ConvertTo-AsoPsLiteral $waiver)" }
    if ($prev) { $cmd += " -PreviousReportPath $(ConvertTo-AsoPsLiteral $prev.FullName)" }
    Start-AsoConsole -Title "ALSecuro - Azure baseline - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir)
}

function Start-AsoAzureRemediation {
    # Interactive, per-finding remediation (never unattended). Uses the newest audit JSON of the tenant.
    param([Parameter(Mandatory)]$Tenant, [switch]$WhatIf)
    $ready = Get-AsoAzureRemediationReadiness
    if (-not $ready.Ready) { throw "Azure remediation needs these files next to the scripts in vendor/azure: $($ready.Missing -join ', ')" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $audit = Get-ChildItem $out -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $audit) { throw 'Run the Azure audit first.' }
    $script = Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityRemediation.ps1'
    $modPath0 = Join-Path (Get-AsoZtRoot) 'appdata/ZeroTrustAssessment/Modules'; $pre0 = if (Test-Path $modPath0) { "`$env:PSModulePath = $(ConvertTo-AsoPsLiteral $modPath0) + [IO.Path]::PathSeparator + `$env:PSModulePath; " } else { '' }
    if (-not $WhatIf -and -not (Test-AsoSignedIn -Tenant $Tenant -Client ArmWrite)) { throw 'NeedsAzureWrite: sign in for Azure changes first.' }
    $cmd = "${pre0}Import-Module Az.Accounts; $(New-AsoAzConnectSnippet -Tenant $Tenant -Write:(-not $WhatIf)); & $(ConvertTo-AsoPsLiteral $script) -AuditReportPath $(ConvertTo-AsoPsLiteral $audit.FullName) -OutputPath $(ConvertTo-AsoPsLiteral $out) -WaiverPath $(ConvertTo-AsoPsLiteral (Join-Path $out 'waivers.json'))"
    if ($WhatIf) { $cmd += ' -WhatIf' }
    Start-AsoConsole -Title "ALSecuro - Azure remediation - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir)
}

function Start-AsoAzureRollback {
    param([Parameter(Mandatory)]$Tenant, [switch]$WhatIf)
    $ready = Get-AsoAzureRemediationReadiness
    if (-not $ready.Ready) { throw "Azure rollback needs: $($ready.Missing -join ', ')" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $snap = Get-ChildItem $out -Filter 'RemediationSnapshot_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $snap) { throw 'No remediation snapshot found for this customer.' }
    $modPath1 = Join-Path (Get-AsoZtRoot) 'appdata/ZeroTrustAssessment/Modules'; $pre1 = if (Test-Path $modPath1) { "`$env:PSModulePath = $(ConvertTo-AsoPsLiteral $modPath1) + [IO.Path]::PathSeparator + `$env:PSModulePath; " } else { '' }
    if (-not $WhatIf -and -not (Test-AsoSignedIn -Tenant $Tenant -Client ArmWrite)) { throw 'NeedsAzureWrite: sign in for Azure changes first.' }
    $cmd = "${pre1}Import-Module Az.Accounts; $(New-AsoAzConnectSnippet -Tenant $Tenant -Write:(-not $WhatIf)); & $(ConvertTo-AsoPsLiteral (Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityRollback.ps1')) -SnapshotPath $(ConvertTo-AsoPsLiteral $snap.FullName) -OutputPath $(ConvertTo-AsoPsLiteral $out)"
    if ($WhatIf) { $cmd += ' -WhatIf' }
    Start-AsoConsole -Title "ALSecuro - Azure rollback - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir)
}

function Import-AsoAzureReport {
    param([Parameter(Mandatory)]$Tenant)
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $review = Get-ChildItem $dir -Filter 'AzureSecurityReview_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $audit = Get-ChildItem $dir -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $file = @($review, $audit | Where-Object { $_ } | Sort-Object LastWriteTime -Descending) | Select-Object -First 1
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
    $res.Notes.Add("Source: $($file.Name)")
    $res.Tables.Add((New-AsoTable 'findings' 'Azure findings' @((New-AsoCol ControlId 'Control'), (New-AsoCol Status 'Status' badge), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Area 'Area'), (New-AsoCol ControlName 'Check'), (New-AsoCol SubscriptionName 'Subscription'), (New-AsoCol ResourceName 'Resource'),
                (New-AsoCol CurrentValue 'Current'), (New-AsoCol ExpectedValue 'Expected'), (New-AsoCol AutoRemediable 'Auto-remediable'), (New-AsoCol WaiverStatus 'Waiver'), (New-AsoCol RemediationHint 'Hint')) `
            @($doc.Results | Where-Object { $_.Status -notin 'Compliant', 'NotApplicable' } | Select-Object ControlId, Status, Severity, Area, ControlName, SubscriptionName, ResourceName, CurrentValue, ExpectedValue, AutoRemediable, WaiverStatus, RemediationHint)))
    Save-AsoResult $res
    [void](Update-AsoSecurityAssessment -Tenant $Tenant)
    $res
}
