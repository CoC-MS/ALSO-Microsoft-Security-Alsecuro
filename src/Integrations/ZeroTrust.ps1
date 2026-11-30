# Microsoft Zero Trust Assessment (microsoft/zerotrustassessment) - orchestrated per customer, results imported to the dashboard.
# We run the official module (always current, MIT licensed) instead of copying its ~380 tests.

function Get-AsoZtRoot { Join-Path (Get-AsoRoot) 'vendor/zerotrust' }

function Get-AsoZtBundleStatus {
    <#
      The assessment engine runs ONLY from the bundled folder vendor/zerotrust (module + all dependencies, hash-verified). Nothing is installed from the internet at run time.
      Ready = bundle present, integrity intact, PowerShell version sufficient.
    #>
    $root = Get-AsoZtRoot
    $manifestPath = Join-Path $root 'bundle.json'; $psd1 = Join-Path $root 'ZeroTrustAssessment/ZeroTrustAssessment.psd1'
    $res = [ordered]@{ Ready = $false; Message = ''; Version = ''; BuiltUtc = ''; RequiredPwsh = ''; Files = 0 }
    if (-not (Test-Path $manifestPath) -or -not (Test-Path $psd1)) {
        $res.Message = 'The assessment engine bundle is not in vendor/zerotrust yet. It is created once by the "Build the engine bundle" button (needs internet once) or by the included GitHub Action, then it works fully offline from the folder.'
        return [pscustomobject]$res
    }
    $m = Read-AsoJson $manifestPath; $res.Version = [string]$m.moduleVersion; $res.BuiltUtc = [string]$m.builtUtc; $res.Files = @($m.files.PSObject.Properties).Count
    try { $req = (Import-PowerShellDataFile $psd1).PowerShellVersion; $res.RequiredPwsh = [string]$req } catch { }
    if ($res.RequiredPwsh -and $PSVersionTable.PSVersion -lt [version]$res.RequiredPwsh) {
        $res.Message = "The assessment engine needs PowerShell $($res.RequiredPwsh) or newer (this is $($PSVersionTable.PSVersion)). Install it with: winget install --id Microsoft.PowerShell"; return [pscustomobject]$res
    }
    if ($script:ZtVerifiedStamp -ne $m.builtUtc) {
        $bad = @()
        foreach ($f in $m.files.PSObject.Properties) {
            $p = Join-Path $root ([string]$f.Name)
            if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $bad += "$($f.Name) (missing)"; continue }
            if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne [string]$f.Value) { $bad += $f.Name }
            if ($bad.Count -ge 3) { break }
        }
        if ($bad.Count) { $res.Message = "Integrity check failed - the assessment engine bundle was modified: $($bad -join ', '). Rebuild it."; return [pscustomobject]$res }
        $script:ZtVerifiedStamp = $m.builtUtc
    }
    $res.Ready = $true; $res.Message = "Bundled assessment engine $($res.Version), integrity verified ($($res.Files) files)."
    [pscustomobject]$res
}

function Start-AsoZeroTrustRun {
    param([Parameter(Mandatory)]$Tenant)
    $st = Get-AsoZtBundleStatus; if (-not $st.Ready) { throw $st.Message }
    $cfg = Get-AsoConfig
    $days = if ($cfg.zeroTrust.days) { [int]$cfg.zeroTrust.days } else { 30 }
    $root = Get-AsoZtRoot
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'zerotrust'; New-Item -ItemType Directory -Path $out -Force | Out-Null
    $appdata = Join-Path $root 'appdata'
    # APPDATA is redirected (for this console only) so the module finds its dependencies in the bundle and never downloads anything.
    $cmd = @"
`$env:APPDATA = $(ConvertTo-AsoPsLiteral $appdata)
`$env:PSModulePath = (Join-Path `$env:APPDATA 'ZeroTrustAssessment\Modules') + [IO.Path]::PathSeparator + `$env:PSModulePath
Import-Module $(ConvertTo-AsoPsLiteral (Join-Path $root 'ZeroTrustAssessment/ZeroTrustAssessment.psd1')) -Force
Connect-ZtAssessment -TenantId $(ConvertTo-AsoPsLiteral $Tenant.TenantId)
Invoke-ZtAssessment -Path $(ConvertTo-AsoPsLiteral $out) -Days $days -DisableTelemetry
"@
    Start-AsoConsole -Title "ALSecuro - security assessment engine - $($Tenant.DisplayName)" -Command ($cmd -replace "`r?`n", '; ') -WorkingDirectory $out
}

function Start-AsoZtBundleBuild {
    $script = Join-Path (Get-AsoRoot) 'tools/Build-ZeroTrustBundle.ps1'
    if (-not (Test-Path $script)) { throw 'tools/Build-ZeroTrustBundle.ps1 is missing.' }
    Start-AsoConsole -Title 'ALSecuro - build assessment engine bundle' -Command "& $(ConvertTo-AsoPsLiteral $script)" -WorkingDirectory (Get-AsoRoot)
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
    $res = New-AsoResult -Id 'ZeroTrust' -Title 'Security assessment engine' -Tenant $Tenant
    $res.GeneratedUtc = $file.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $passed = @($tests | Where-Object TestStatus -eq 'Passed'); $failed = @($tests | Where-Object TestStatus -eq 'Failed')
    $evaluated = $passed.Count + $failed.Count
    $pct = if ($evaluated) { [math]::Round(100.0 * $passed.Count / $evaluated, 0) } else { $null }
    $riskOf = { param($t) [string]$t.TestRisk }
    $hiFail = @($failed | Where-Object { (& $riskOf $_) -in 'High', 'Critical' })
    $res.Kpis.Add((New-AsoKpi 'passPct' 'Engine pass rate' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 80) { 'ok' } elseif ($pct -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'passed' 'Passed tests' $passed.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'failed' 'Failed tests' $failed.Count $(if ($failed.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'highRiskFailed' 'High-risk failed' $hiFail.Count $(if ($hiFail.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'investigate' 'To investigate' @($tests | Where-Object TestStatus -eq 'Investigate').Count 'info'))
    foreach ($grp in ($failed | Group-Object { [string]$_.TestPillar })) {
        $h = @($grp.Group | Where-Object { (& $riskOf $_) -in 'High', 'Critical' }).Count
        $res.Findings.Add((New-AsoFinding -Severity $(if ($h) { 'High' } else { 'Medium' }) -Title "Security assessment - $($grp.Name): failed tests" -Count $grp.Count -Detail "$h high risk" -Recommendation 'Open the full engine report for remediation guidance per test.'))
    }
    $html = Get-AsoZeroTrustReportHtml $Tenant
    if ($html) { $res | Add-Member -NotePropertyName ExternalReport -NotePropertyValue $html -Force; $res.Notes.Add("Full Microsoft report: $html") }
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    $res.Tables.Add((New-AsoTable 'tests' 'Zero Trust tests' @((New-AsoCol TestId 'Id'), (New-AsoCol Status 'Status' badge), (New-AsoCol Risk 'Risk' badge), (New-AsoCol Pillar 'Pillar'), (New-AsoCol Title 'Test'), (New-AsoCol Impact 'Impact'), (New-AsoCol Cost 'Implementation cost'), (New-AsoCol License 'Minimum licence')) `
            @($tests | Where-Object { $_.TestStatus -ne 'Passed' } | ForEach-Object { [pscustomobject]@{ TestId = [string]$_.TestId; Status = [string]$_.TestStatus; Risk = (& $riskOf $_); Pillar = [string]$_.TestPillar; Title = [string]$_.TestTitle; Impact = [string]$_.TestImpact; Cost = [string]$_.TestImplementationCost; License = (@($_.TestMinimumLicense) -join ', ') } } | Sort-Object @{e = { $rank[$_.Risk] } }, Pillar)))
    $res | Add-Member -NotePropertyName AllTitles -NotePropertyValue @($tests | ForEach-Object { [string]$_.TestTitle }) -Force
    Save-AsoResult $res
    [void](Update-AsoSecurityAssessment -Tenant $Tenant)
    $res
}
