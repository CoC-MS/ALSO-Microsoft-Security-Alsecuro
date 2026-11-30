# Combined "Security assessment": assessment-engine tests + ALSO Secure by Default checks (only where the engine has no equivalent)
# + native tenant-wide settings. One score, one table. Overlaps are detected via config/assessment-map.json and counted once.

function Update-AsoSecurityAssessment {
    param([Parameter(Mandatory)]$Tenant)
    $eng = Get-AsoResult $Tenant.TenantId 'ZeroTrust'; $sbd = Get-AsoResult $Tenant.TenantId 'SecureByDefault'; $ts = Get-AsoResult $Tenant.TenantId 'TenantSettings'
    if (-not $eng -and -not $sbd) { return $null }
    $map = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/assessment-map.json')
    $titles = if ($eng -and $eng.PSObject.Properties['AllTitles']) { @($eng.AllTitles) } else { @() }
    $kv = { param($r, $k) $x = @($r.Kpis | Where-Object { $_.Key -eq $k })[0]; if ($x) { $x.Value } else { $null } }
    $rows = New-Object System.Collections.Generic.List[object]

    $msPassed = 0; $msFailed = 0; $msHigh = 0
    if ($eng) {
        $msPassed = [int](& $kv $eng 'passed'); $msFailed = [int](& $kv $eng 'failed'); $msHigh = [int](& $kv $eng 'highRiskFailed')
        $tbl = @($eng.Tables | Where-Object { $_.Id -eq 'tests' })[0]
        foreach ($t in @($tbl.Rows)) { $rows.Add([pscustomobject]@{ Source = 'Assessment engine'; Area = [string]$t.Pillar; Check = [string]$t.Title; Status = [string]$t.Status; Risk = [string]$t.Risk; Current = ''; Expected = ''; Coverage = ''; Guidance = [string]$t.Impact }) }
    }
    $addScored = 0; $addOk = 0; $addDrift = 0
    if ($sbd) {
        $tbl = @($sbd.Tables | Where-Object { $_.Id -eq 'all' })[0]
        foreach ($i in @($tbl.Rows)) {
            if ($i.Status -in 'Info', 'Skipped') { continue }
            $m = $map.sbdSteps.$($i.Step); $cov = 'ALSO addition'
            if ($m -and $m.native) { $cov = "Also in $($m.native) report" }
            elseif ($m -and $m.microsoft -and $titles.Count -and @($titles | Where-Object { $_ -match $m.microsoft }).Count) { $cov = 'Also covered by the assessment engine' }
            if ($cov -eq 'ALSO addition' -and $i.Status -in 'Compliant', 'Drift', 'Fixed', 'Error') { $addScored++; if ($i.Status -in 'Compliant', 'Fixed') { $addOk++ } elseif ($i.Status -eq 'Drift') { $addDrift++ } }
            if ($i.Status -ne 'Compliant') { $rows.Add([pscustomobject]@{ Source = 'ALSO baseline'; Area = [string]$i.Step; Check = [string]$i.Setting; Status = [string]$i.Status; Risk = $(if ($i.Status -eq 'Drift') { 'Medium' } else { '' }); Current = [string]$i.Current; Expected = [string]$i.Expected; Coverage = $cov; Guidance = [string]$i.Link }) }
        }
    }
    $den = $msPassed + $msFailed + $addScored
    $pct = if ($den) { [math]::Round(100.0 * ($msPassed + $addOk) / $den, 0) } else { $null }
    $res = New-AsoResult -Id 'SecurityAssessment' -Title 'Security assessment' -Tenant $Tenant
    $res.GeneratedUtc = ((@($eng, $sbd | Where-Object { $_ } | ForEach-Object { [datetime]$_.GeneratedUtc }) | Sort-Object -Descending | Select-Object -First 1)).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $res.Kpis.Add((New-AsoKpi 'overallPct' 'Security score' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 80) { 'ok' } elseif ($pct -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'engineHigh' 'High-risk engine tests failed' $msHigh $(if ($msHigh) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'alsoDrift' 'ALSO additions with drift' $addDrift $(if ($addDrift) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'settingsDrift' 'Tenant settings with drift' $(if ($ts) { & $kv $ts 'drift' } else { $null }) 'info'))
    $res.Kpis.Add((New-AsoKpi 'sources' 'Sources' $(@(if ($eng) { 'engine' }; if ($sbd) { 'ALSO baseline' }; if ($ts) { 'tenant settings' }) -join ' + ') 'info'))
    if (-not $eng) { $res.Notes.Add('The assessment engine has not run for this customer yet; the score covers the ALSO baseline only.') }
    if (-not $sbd) { $res.Notes.Add('The ALSO Secure by Default checks have not run for this customer yet; the score covers the assessment engine only.') }
    $res.Notes.Add("ALSO baseline checks that the engine already covers are listed but counted once ('Coverage' column). Findings stay in their source reports.")
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; '' = 4 }
    $res.Tables.Add((New-AsoTable 'checks' 'All checks' @((New-AsoCol Source 'Source'), (New-AsoCol Area 'Area'), (New-AsoCol Check 'Check'), (New-AsoCol Status 'Status' badge), (New-AsoCol Risk 'Risk' badge), (New-AsoCol Current 'Current'), (New-AsoCol Expected 'Expected'), (New-AsoCol Coverage 'Coverage'), (New-AsoCol Guidance 'Impact / link')) `
            @($rows | Sort-Object @{e = { $rank[[string]$_.Risk] } }, Source, Area)))
    Save-AsoResult $res; $res
}

function New-AsoDemoSecurityReports {
    <# Demo customers: synthesise engine + Secure by Default results from bundled samples so the combined view can be shown without consoles. #>
    param([Parameter(Mandatory)]$Tenant)
    $q = 0.5; foreach ($d in Get-AsoDemoTenants) { if ($d.Id -eq $Tenant.TenantId) { $q = $d.Quality } }
    $dir = Get-AsoTenantDir $Tenant.TenantId; $rng = New-Object System.Random([math]::Abs($Tenant.TenantId.GetHashCode()))
    $sample = Read-AsoJson (Join-Path (Get-AsoRoot) 'assets/demo/engine-sample.json')
    $tests = @($sample.Tests | ForEach-Object { $t = $_.PSObject.Copy(); if ($t.TestStatus -eq 'Failed' -and $rng.NextDouble() -lt $q * 0.7) { $t.TestStatus = 'Passed' }; $t })
    $zd = Join-Path $dir 'zerotrust/zt-export'; New-Item -ItemType Directory -Path $zd -Force | Out-Null
    Save-AsoJson -Object @{ Tests = $tests } -Path (Join-Path $zd 'ZeroTrustAssessmentReport.json') -Depth 6
    $sd = Join-Path $dir 'sbd'; New-Item -ItemType Directory -Path $sd -Force | Out-Null
    $steps = 'SecurityDefaults', 'UserSettings', 'Consent', 'BreakGlass', 'ConditionalAccess', 'PrivilegedAccess', 'Fido2', 'AuthMethods', 'SharePoint', 'IntuneEnrollment', 'Laps', 'IntunePolicies', 'MdoPresets', 'EmailAuth', 'AuditLog', 'Purview', 'Copilot', 'TeamsApps', 'DefenderEndpoint'
    $items = foreach ($s in $steps) { $bad = $rng.NextDouble() -gt $q; [pscustomobject]@{ Step = $s; Setting = "$s baseline"; Current = $(if ($bad) { 'not configured' } else { 'configured' }); Expected = 'configured'; Status = $(if ($bad) { 'Drift' } else { 'Compliant' }); Link = ''; Group = ''; Tenant = $Tenant.DefaultDomain } }
    Save-AsoJson -Object @($items) -Path (Join-Path $sd 'sbd-Discover-demo.json') -Depth 4
    [void](Import-AsoZeroTrustReport -Tenant $Tenant); [void](Import-AsoSbdReport -Tenant $Tenant)
}
