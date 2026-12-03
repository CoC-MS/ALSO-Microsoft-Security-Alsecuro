# Combined "Security assessment": one score and one table from every available source:
#   native tenant-wide settings + Azure security baseline (when the customer has Azure subscriptions).

function Update-AsoSecurityAssessment {
    param([Parameter(Mandatory)]$Tenant)
    $ts = Get-AsoResult $Tenant.TenantId 'TenantSettings'; $az = Get-AsoResult $Tenant.TenantId 'AzureBaseline'
    if (-not $ts -and -not $az) { return $null }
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
    $den = $ok + $bad; $pct = if ($den) { [math]::Round(100.0 * $ok / $den, 0) } else { $null }
    $res = New-AsoResult -Id 'SecurityAssessment' -Title 'Security assessment' -Tenant $Tenant
    $dates = @($ts, $az | Where-Object { $_ } | ForEach-Object { [datetime]$_.GeneratedUtc })
    $res.GeneratedUtc = ($dates | Sort-Object -Descending | Select-Object -First 1).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $res.Kpis.Add((New-AsoKpi 'overallPct' 'Security score' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 80) { 'ok' } elseif ($pct -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'settingsDrift' 'Tenant settings with drift' $(if ($ts) { & $kv $ts 'drift' } else { $null }) $(if ($ts -and (& $kv $ts 'drift')) { 'warn' } else { 'info' })))
    $res.Kpis.Add((New-AsoKpi 'azureFindings' 'Azure baseline findings' $(if ($az) { & $kv $az 'nonCompliant' } else { $null }) $(if ($az -and (& $kv $az 'nonCompliant')) { 'warn' } else { 'info' })))
    $res.Kpis.Add((New-AsoKpi 'sources' 'Sources' $(@(if ($ts) { 'tenant settings' }; if ($az) { 'Azure baseline' }) -join ' + ') 'info'))
    if (-not $ts) { $res.Notes.Add('Tenant-wide settings have not been assessed yet.') }
    if (-not $az) { $res.Notes.Add('The Azure security baseline has not been audited for this customer yet (it runs in a console with the Azure sign-in).') }
    $res.Notes.Add("Findings stay in their source reports.")
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; '' = 4 }
    $res.Tables.Add((New-AsoTable 'checks' 'Checks needing attention' @((New-AsoCol Source 'Source'), (New-AsoCol Area 'Area'), (New-AsoCol Check 'Check'), (New-AsoCol Status 'Status' badge), (New-AsoCol Risk 'Risk' badge), (New-AsoCol Current 'Current'), (New-AsoCol Expected 'Expected'), (New-AsoCol Coverage 'Coverage / resource'), (New-AsoCol Guidance 'Why / how to fix')) `
            @($rows | Sort-Object @{e = { $rank[[string]$_.Risk] } }, Source, Area)))
    Save-AsoResult $res; $res
}

function New-AsoDemoSecurityReports {
    <# Demo customers: synthesise the Azure baseline result from bundled samples. #>
    param([Parameter(Mandatory)]$Tenant, [switch]$Azure)
    $q = 0.5; foreach ($d in Get-AsoDemoTenants) { if ($d.Id -eq $Tenant.TenantId) { $q = $d.Quality } }
    $dir = Get-AsoTenantDir $Tenant.TenantId; $rng = New-Object System.Random([math]::Abs($Tenant.TenantId.GetHashCode()))
    if ($Azure) {
        $ad = Join-Path $dir 'azure'; New-Item -ItemType Directory -Path $ad -Force | Out-Null
        $areas = 'Access & Identity', 'Compute', 'Infrastructure & Networking', 'Logging & Auditing', 'Resilience & Recovery', 'Clusters (AKS)', 'Databases', 'Defender for Cloud'
        $results = New-Object System.Collections.Generic.List[object]; $n = 0
        foreach ($a in $areas) {
            foreach ($i in 1..6) {
                $n++; $bad = $rng.NextDouble() -gt $q
                $cid = switch ($a) {
                    'Access & Identity' { "IAM-0$i" }
                    'Compute' { "CMP-0$i" }
                    'Infrastructure & Networking' { "NET-0$i" }
                    'Logging & Auditing' { "LOG-0$i" }
                    'Resilience & Recovery' { "RES-0$i" }
                    'Clusters (AKS)' { "AKS-0$i" }
                    'Databases' { "DB-0$i" }
                    default { "MDC-0$i" }
                }
                # Give Key Vault controls N/A on lower-quality demo customer so "No resources to evaluate - N/A" is verifiable offline
                $isKvNa = ($q -lt 0.45 -and $cid -in 'IAM-04', 'LOG-02', 'RES-01', 'RES-06')
                $st = if ($isKvNa) { 'NotApplicable' } elseif ($bad) { 'NonCompliant' } else { 'Compliant' }
                $results.Add([pscustomobject]@{ ControlId = $cid; Status = $st; Severity = @('High', 'Medium', 'Low')[$i % 3]; Area = $a; ControlName = "$a control $i"; SubscriptionName = 'Prod'; ResourceName = $(if ($isKvNa) { '(none)' } else { "res-$n" }); CurrentValue = $(if ($isKvNa) { '0 resources found in scope' } elseif ($bad) { 'not configured' } else { 'configured' }); ExpectedValue = 'configured'; AutoRemediable = ($i % 2 -eq 0); ImpactLevel = @('Safe', 'Moderate', 'HighImpact')[$i % 3]; WaiverStatus = 'None'; RemediationHint = $(if ($isKvNa) { 'No resources to evaluate.' } else { 'Open Remediation / Deployment > Azure remediation.' }) })
            }
        }
        $nc = @($results | Where-Object Status -eq 'NonCompliant').Count; $cc = @($results | Where-Object Status -eq 'Compliant').Count; $na = @($results | Where-Object Status -eq 'NotApplicable').Count; $ev = $cc + $nc
        $mdcCur = [math]::Round(40 * (0.25 + $q * 0.6), 1); $mdcPct = [math]::Round(100.0 * $mdcCur / 40.0, 1)
        $mdc = @([pscustomobject]@{ SubscriptionId = '00000000-0000-0000-0000-000000000000'; SubscriptionName = 'Prod'; Status = 'Active'; Tier = 'Defender plans enabled (3)'; SecureScore = [pscustomobject]@{ Available = $true; Current = $mdcCur; Max = 40; Percentage = $mdcPct }
            RecommendationSummary = [pscustomobject]@{ Definitions = 30; Unhealthy = [int](6 + 10 * (1 - $q)); Healthy = 20; NotApplicable = 4; UnhealthyResources = 25; High = [int](2 + 4 * (1 - $q)); Medium = 4; Low = 2 }
            Recommendations = @([pscustomobject]@{ Recommendation = 'Machines should have a vulnerability assessment solution'; Severity = 'High'; UnhealthyResources = 6; HealthyResources = 2 }, [pscustomobject]@{ Recommendation = 'Storage accounts should restrict network access'; Severity = 'Medium'; UnhealthyResources = 4; HealthyResources = 9 })
            AlertSummary = [pscustomobject]@{ Total = 3; Active = [int](1 + 2 * (1 - $q)); High = 1; Medium = 1; Low = 1; Informational = 0 }
            Alerts = @([pscustomobject]@{ Alert = 'Suspicious Azure resource management activity'; Severity = 'High'; Status = 'Active'; TimeGeneratedUtc = (Get-Date).AddDays(-2).ToString('s'); CompromisedEntity = 'sub/Prod' }) })
        $drift = [pscustomobject]@{ SummaryCounts = [pscustomobject]@{ NewNonCompliant = [int](3 * (1 - $q)); Fixed = [int](2 + 3 * $q); Regressed = 0; ExpiredWaiver = 0; NewlyDiscoveredResource = 1; RemovedResource = 0; Unchanged = 20 }; Deltas = @([pscustomobject]@{ DriftState = 'NewNonCompliant'; ControlId = 'NET-04'; Area = 'Infrastructure & Networking'; ResourceName = 'res-7'; PreviousStatus = 'Compliant'; CurrentStatus = 'NonCompliant' }, [pscustomobject]@{ DriftState = 'Fixed'; ControlId = 'LOG-01'; Area = 'Logging & Auditing'; ResourceName = 'res-12'; PreviousStatus = 'NonCompliant'; CurrentStatus = 'Compliant' }) }
        Save-AsoJson -Object ([pscustomobject]@{ Summary = [pscustomobject]@{ RawComplianceScore = $(if ($ev) { [math]::Round(100.0 * $cc / $ev, 1) } else { 100.0 }); Evaluated = $ev; Compliant = $cc; NonCompliant = $nc; NotApplicable = $na; RiskAccepted = 0; FalsePositive = 0; ExpiredWaivers = 0; Errors = 0 }; DefenderForCloud = $mdc; Drift = $drift; Results = $results.ToArray() }) -Path (Join-Path $ad 'AzureSecurityAudit_Demo_20260101-000000.json') -Depth 6
        [void](Import-AsoAzureReport -Tenant $Tenant)
    }
}
