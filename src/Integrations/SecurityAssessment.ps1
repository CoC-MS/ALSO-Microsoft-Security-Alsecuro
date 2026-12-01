# Combined "Security assessment": one score and one table from every available source:
#   native tenant-wide settings + Azure security baseline (when the customer has Azure subscriptions) + deep scan results.

function Update-AsoSecurityAssessment {
    param([Parameter(Mandatory)]$Tenant)
    $eng = Get-AsoResult $Tenant.TenantId 'ZeroTrust'
    $ts = Get-AsoResult $Tenant.TenantId 'TenantSettings'; $az = Get-AsoResult $Tenant.TenantId 'AzureBaseline'
    if (-not $eng -and -not $ts -and -not $az) { return $null }
    $kv = { param($r, $k) $x = @($r.Kpis | Where-Object { $_.Key -eq $k })[0]; if ($x) { $x.Value } else { $null } }
    $rows = New-Object System.Collections.Generic.List[object]
    $ok = 0; $bad = 0

    if ($ts) {
        $tbl = @($ts.Tables | Where-Object { $_.Id -eq 'settings' })[0]
        foreach ($t in @($tbl.Rows)) { if ($t.Status -in 'Drift', 'Unavailable') { $rows.Add([pscustomobject]@{ Source = 'Tenant settings'; Area = [string]$t.Area; Check = [string]$t.Setting; Status = [string]$t.Status; Risk = [string]$t.Severity; Current = [string]$t.Current; Expected = [string]$t.Expected; Coverage = ''; Guidance = [string]$t.Why }) } }
        $sc = [int](& $kv $ts 'scored'); $okc = [int](& $kv $ts 'compliantCount'); $ok += $okc; $bad += ($sc - $okc)
    }
    if ($az) {
        $tbl = @($az.Tables | Where-Object { $_.Id -eq 'findings' })[0]
        foreach ($t in @($tbl.Rows)) { $rows.Add([pscustomobject]@{ Source = 'Azure baseline'; Area = [string]$t.Area; Check = "$($t.ControlId) $($t.ControlName)"; Status = [string]$t.Status; Risk = [string]$t.Severity; Current = [string]$t.CurrentValue; Expected = [string]$t.ExpectedValue; Coverage = [string]$t.ResourceName; Guidance = [string]$t.RemediationHint }) }
        $ok += [int](& $kv $az 'compliantCount'); $bad += [int](& $kv $az 'nonCompliant')
    }
    $msHigh = $null
    if ($eng) {
        $ok += [int](& $kv $eng 'passed'); $bad += [int](& $kv $eng 'failed'); $msHigh = [int](& $kv $eng 'highRiskFailed')
        $tbl = @($eng.Tables | Where-Object { $_.Id -eq 'tests' })[0]
        foreach ($t in @($tbl.Rows)) { $rows.Add([pscustomobject]@{ Source = 'Assessment engine'; Area = [string]$t.Pillar; Check = [string]$t.Title; Status = [string]$t.Status; Risk = [string]$t.Risk; Current = ''; Expected = ''; Coverage = ''; Guidance = [string]$t.Impact }) }
    }
    $den = $ok + $bad; $pct = if ($den) { [math]::Round(100.0 * $ok / $den, 0) } else { $null }
    $res = New-AsoResult -Id 'SecurityAssessment' -Title 'Security assessment' -Tenant $Tenant
    $dates = @($eng, $ts, $az | Where-Object { $_ } | ForEach-Object { [datetime]$_.GeneratedUtc })
    $res.GeneratedUtc = ($dates | Sort-Object -Descending | Select-Object -First 1).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $res.Kpis.Add((New-AsoKpi 'overallPct' 'Security score' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 80) { 'ok' } elseif ($pct -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'settingsDrift' 'Tenant settings with drift' $(if ($ts) { & $kv $ts 'drift' } else { $null }) $(if ($ts -and (& $kv $ts 'drift')) { 'warn' } else { 'info' })))
    $res.Kpis.Add((New-AsoKpi 'azureFindings' 'Azure baseline findings' $(if ($az) { & $kv $az 'nonCompliant' } else { $null }) $(if ($az -and (& $kv $az 'nonCompliant')) { 'warn' } else { 'info' })))
    $res.Kpis.Add((New-AsoKpi 'engineHigh' 'High-risk engine tests failed' $msHigh 'info'))
    $res.Kpis.Add((New-AsoKpi 'sources' 'Sources' $(@(if ($ts) { 'tenant settings' }; if ($az) { 'Azure baseline' }; if ($eng) { 'engine' }) -join ' + ') 'info'))
    if (-not $ts) { $res.Notes.Add('Tenant-wide settings have not been assessed yet.') }
    if (-not $az) { $res.Notes.Add('The Azure security baseline has not been audited for this customer yet (it runs in a console with the Azure sign-in).') }
    $res.Notes.Add("Findings stay in their source reports.")
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; '' = 4 }
    $res.Tables.Add((New-AsoTable 'checks' 'Checks needing attention' @((New-AsoCol Source 'Source'), (New-AsoCol Area 'Area'), (New-AsoCol Check 'Check'), (New-AsoCol Status 'Status' badge), (New-AsoCol Risk 'Risk' badge), (New-AsoCol Current 'Current'), (New-AsoCol Expected 'Expected'), (New-AsoCol Coverage 'Coverage / resource'), (New-AsoCol Guidance 'Why / how to fix')) `
            @($rows | Sort-Object @{e = { $rank[[string]$_.Risk] } }, Source, Area)))
    Save-AsoResult $res; $res
}

function New-AsoDemoSecurityReports {
    <# Demo customers: synthesise Azure baseline (always) and engine / ALSO baseline results (when those features are on) from bundled samples. #>
    param([Parameter(Mandatory)]$Tenant, [switch]$Engine, [switch]$Azure)
    $q = 0.5; foreach ($d in Get-AsoDemoTenants) { if ($d.Id -eq $Tenant.TenantId) { $q = $d.Quality } }
    $dir = Get-AsoTenantDir $Tenant.TenantId; $rng = New-Object System.Random([math]::Abs($Tenant.TenantId.GetHashCode()))
    if ($Engine) {
        $sample = Read-AsoJson (Join-Path (Get-AsoRoot) 'assets/demo/engine-sample.json')
        $tests = @($sample.Tests | ForEach-Object { $t = $_.PSObject.Copy(); if ($t.TestStatus -eq 'Failed' -and $rng.NextDouble() -lt $q * 0.7) { $t.TestStatus = 'Passed' }; $t })
        $zd = Join-Path $dir 'zerotrust/zt-export'; New-Item -ItemType Directory -Path $zd -Force | Out-Null
        Save-AsoJson -Object @{ Tests = $tests } -Path (Join-Path $zd 'ZeroTrustAssessmentReport.json') -Depth 6
        [void](Import-AsoZeroTrustReport -Tenant $Tenant)
    }
    if ($Azure) {
        $ad = Join-Path $dir 'azure'; New-Item -ItemType Directory -Path $ad -Force | Out-Null
        $areas = 'Access & Identity', 'Compute', 'Infrastructure & Networking', 'Logging & Auditing', 'Resilience & Recovery', 'Clusters (AKS)', 'Databases', 'Defender for Cloud'
        $results = New-Object System.Collections.Generic.List[object]; $n = 0
        foreach ($a in $areas) { foreach ($i in 1..6) { $n++; $bad = $rng.NextDouble() -gt $q; $results.Add([pscustomobject]@{ ControlId = ('{0}-{1:00}' -f $a.Substring(0, 3).ToUpper(), $i); Status = $(if ($bad) { 'NonCompliant' } else { 'Compliant' }); Severity = @('High', 'Medium', 'Low')[$i % 3]; Area = $a; ControlName = "$a control $i"; SubscriptionName = 'Prod'; ResourceName = "res-$n"; CurrentValue = $(if ($bad) { 'not configured' } else { 'configured' }); ExpectedValue = 'configured'; AutoRemediable = ($i % 2 -eq 0); WaiverStatus = 'None'; RemediationHint = 'See Azure page: Remediate.' }) } }
        $nc = @($results | Where-Object Status -eq 'NonCompliant').Count; $cc = $results.Count - $nc
        Save-AsoJson -Object ([pscustomobject]@{ Summary = [pscustomobject]@{ RawComplianceScore = [math]::Round(100.0 * $cc / $results.Count, 0); Compliant = $cc; NonCompliant = $nc; RiskAccepted = 0; FalsePositive = 0; ExpiredWaivers = 0; Errors = 0 }; Results = $results.ToArray() }) -Path (Join-Path $ad 'AzureSecurityAudit_Demo_20260101-000000.json') -Depth 6
        [void](Import-AsoAzureReport -Tenant $Tenant)
    }
}
