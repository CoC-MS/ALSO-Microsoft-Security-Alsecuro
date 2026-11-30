# Azure baseline: ALSO's custom 47-control audit + interactive remediation/rollback (vendor/azure). Results imported to the dashboard.

function Get-AsoAzureDir { Join-Path (Get-AsoRoot) 'vendor/azure' }

function Get-AsoAzureRemediationReadiness {
    # The remediation + rollback scripts dot-source lib\*.ps1 and handlers\RemediationHandlers.ps1 next to them.
    $d = Get-AsoAzureDir
    $need = 'lib/CoreApi.ps1', 'lib/SchemaAndState.ps1', 'lib/HtmlReporter.ps1', 'handlers/RemediationHandlers.ps1', 'config/remediation.json'
    $missing = @($need | Where-Object { -not (Test-Path (Join-Path $d $_)) })
    [pscustomobject]@{ Ready = ($missing.Count -eq 0); Missing = $missing }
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
    $cmd = "Import-Module Az.Accounts; Connect-AzAccount -Tenant $(ConvertTo-AsoPsLiteral $Tenant.TenantId) | Out-Null; & $(ConvertTo-AsoPsLiteral $script) $scope -OutputPath $(ConvertTo-AsoPsLiteral $out)"
    if (Test-Path $waiver) { $cmd += " -WaiverPath $(ConvertTo-AsoPsLiteral $waiver)" }
    if ($prev) { $cmd += " -PreviousReportPath $(ConvertTo-AsoPsLiteral $prev.FullName)" }
    Start-AsoConsole -Title "ALSecuro - Azure audit - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir)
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
    $cmd = "Connect-AzAccount -Tenant $(ConvertTo-AsoPsLiteral $Tenant.TenantId) | Out-Null; & $(ConvertTo-AsoPsLiteral $script) -AuditReportPath $(ConvertTo-AsoPsLiteral $audit.FullName) -OutputPath $(ConvertTo-AsoPsLiteral $out) -WaiverPath $(ConvertTo-AsoPsLiteral (Join-Path $out 'waivers.json'))"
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
    $cmd = "Connect-AzAccount -Tenant $(ConvertTo-AsoPsLiteral $Tenant.TenantId) | Out-Null; & $(ConvertTo-AsoPsLiteral (Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityRollback.ps1')) -SnapshotPath $(ConvertTo-AsoPsLiteral $snap.FullName) -OutputPath $(ConvertTo-AsoPsLiteral $out)"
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
