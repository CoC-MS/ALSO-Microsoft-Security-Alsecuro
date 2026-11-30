# Microsoft Zero Trust Assessment (microsoft/zerotrustassessment) - orchestrated per customer, results imported to the dashboard.
# We run the official module (always current, MIT licensed) instead of copying its ~380 tests.

function Start-AsoZeroTrustRun {
    param([Parameter(Mandatory)]$Tenant)
    $cfg = Get-AsoConfig
    $mod = if ($cfg.zeroTrust.module) { [string]$cfg.zeroTrust.module } else { 'ZeroTrustAssessment' }
    $days = if ($cfg.zeroTrust.days) { [int]$cfg.zeroTrust.days } else { 30 }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'zerotrust'; New-Item -ItemType Directory -Path $out -Force | Out-Null
    $cmd = @"
if (-not (Get-Module -ListAvailable -Name $mod)) { Write-Host 'Installing $mod (current user)...'; Install-Module $mod -Scope CurrentUser -Force -AllowClobber }
Import-Module $mod
Connect-ZtAssessment -TenantId $(ConvertTo-AsoPsLiteral $Tenant.TenantId)
Invoke-ZtAssessment -Path $(ConvertTo-AsoPsLiteral $out) -Days $days
"@
    Start-AsoConsole -Title "ALSecuro - Zero Trust Assessment - $($Tenant.DisplayName)" -Command ($cmd -replace "`r?`n", '; ') -WorkingDirectory $out
}

function Get-AsoZeroTrustReportHtml($Tenant) {
    $p = Join-Path (Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'zerotrust') 'ZeroTrustAssessmentReport.html'
    if (Test-Path $p) { $p } else { $null }
}

function Import-AsoZeroTrustReport {
    param([Parameter(Mandatory)]$Tenant)
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'zerotrust'
    $file = Get-ChildItem $dir -Recurse -Filter 'ZeroTrustAssessmentReport.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $file) { return $null }
    $doc = Read-AsoJson $file.FullName
    $tests = @($doc.Tests)
    $res = New-AsoResult -Id 'ZeroTrust' -Title 'Microsoft Zero Trust Assessment' -Tenant $Tenant
    $res.GeneratedUtc = $file.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $passed = @($tests | Where-Object TestStatus -eq 'Passed'); $failed = @($tests | Where-Object TestStatus -eq 'Failed')
    $evaluated = $passed.Count + $failed.Count
    $pct = if ($evaluated) { [math]::Round(100.0 * $passed.Count / $evaluated, 0) } else { $null }
    $riskOf = { param($t) [string]$t.TestRisk }
    $hiFail = @($failed | Where-Object { (& $riskOf $_) -in 'High', 'Critical' })
    $res.Kpis.Add((New-AsoKpi 'passPct' 'Zero Trust pass rate' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 80) { 'ok' } elseif ($pct -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'failed' 'Failed tests' $failed.Count $(if ($failed.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'highRiskFailed' 'High-risk failed' $hiFail.Count $(if ($hiFail.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'investigate' 'To investigate' @($tests | Where-Object TestStatus -eq 'Investigate').Count 'info'))
    foreach ($grp in ($failed | Group-Object { [string]$_.TestPillar })) {
        $h = @($grp.Group | Where-Object { (& $riskOf $_) -in 'High', 'Critical' }).Count
        $res.Findings.Add((New-AsoFinding -Severity $(if ($h) { 'High' } else { 'Medium' }) -Title "Zero Trust - $($grp.Name): failed tests" -Count $grp.Count -Detail "$h high risk" -Recommendation 'Open the Zero Trust report for remediation guidance per test.'))
    }
    $html = Get-AsoZeroTrustReportHtml $Tenant
    if ($html) { $res | Add-Member -NotePropertyName ExternalReport -NotePropertyValue $html -Force; $res.Notes.Add("Full Microsoft report: $html") }
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    $res.Tables.Add((New-AsoTable 'tests' 'Zero Trust tests' @((New-AsoCol TestId 'Id'), (New-AsoCol Status 'Status' badge), (New-AsoCol Risk 'Risk' badge), (New-AsoCol Pillar 'Pillar'), (New-AsoCol Title 'Test'), (New-AsoCol Impact 'Impact'), (New-AsoCol Cost 'Implementation cost'), (New-AsoCol License 'Minimum licence')) `
            @($tests | Where-Object { $_.TestStatus -ne 'Passed' } | ForEach-Object { [pscustomobject]@{ TestId = [string]$_.TestId; Status = [string]$_.TestStatus; Risk = (& $riskOf $_); Pillar = [string]$_.TestPillar; Title = [string]$_.TestTitle; Impact = [string]$_.TestImpact; Cost = [string]$_.TestImplementationCost; License = (@($_.TestMinimumLicense) -join ', ') } } | Sort-Object @{e = { $rank[$_.Risk] } }, Pillar)))
    Save-AsoResult $res
    $res
}
