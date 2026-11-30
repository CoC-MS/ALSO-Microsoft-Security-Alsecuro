<# Offline test of licence-guide parsing + package conversion + deploy/undo against the REAL policy repo content (needs local copies).
   Usage: pwsh tests/Test-Packages.ps1 -RepoRoot <folder containing the cloned CoC-MS repos> #>
param([string]$RepoRoot = '/home/user/pol', [string]$DataDir = (Join-Path ([IO.Path]::GetTempPath()) 'alsecuro-pkgtest'))
$ErrorActionPreference = 'Stop'
$env:ASO_DATA_DIR = $DataDir; if (Test-Path $DataDir) { Remove-Item $DataDir -Recurse -Force }
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/Core/Common.ps1'); . (Join-Path $root 'src/Core/Runner.ps1'); foreach ($f in (Get-AsoModuleFiles -Root $root)) { . $f }
$map = @{ ca = 'ALSO-Microsoft-Security-Conditional-Access'; windows = 'ALSO-Microsoft-Security-Windows'; aiwin11 = 'ALSO-Microsoft-Security-AI-Security-Windows11'; macos = 'ALSO-Microsoft-Security-MacOS'; ios = 'ALSO-Microsoft-Security-iOSandiPadOS'; android = 'ALSO-Microsoft-Security-Android'; windowsserver = 'ALSO-Microsoft-Security-WindowsServer'; linux = 'ALSO-Microsoft-Security-Linux' }
foreach ($k in $map.Keys) { $d = Join-Path $DataDir "sources/$k"; New-Item -ItemType Directory -Path $d -Force | Out-Null; Copy-Item (Join-Path $RepoRoot $map[$k]) (Join-Path $d 'content') -Recurse }
$fail = 0
Initialize-AsoDemo -RegisterCustomers
$t = Get-AsoCustomers | Where-Object DisplayName -like 'Contoso*'; Set-AsoDemoTenant $t; $script:AsoCurrentTenantId = $t.TenantId
$bp = Get-AsoLicMap; $b = $bp.bases | Where-Object id -eq 'BP'
$profile = [pscustomobject]@{ Base = 'BP'; BaseLabel = $b.label; BaseRank = $b.rank; Addons = @('DefenderSuite'); Capabilities = @('Intune', 'EntraP1') }
foreach ($f in Get-AsoPackageFamilies) {
    $r = Resolve-AsoPackageTier -Family $f -Profile $profile
    if (-not $r.Eligible) { Write-Host ("{0,-18} not eligible: {1}" -f $f.id, $r.Reason); continue }
    $tag = if ($f.serverTag) { $r.Reason } else { '' }
    $doc = New-AsoPackageSnapshot -Family $f -Tier $r.Tier -ServerTag $tag
    $types = ($doc.resources | Group-Object { $_.type.Split('/')[-1] } | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
    Write-Host ("{0,-18} tier={1,-4} resources={2,-3} errors={3} | {4}" -f $f.id, $r.Tier, $doc.resources.Count, $doc.errors.Count, $types)
    if ($doc.resources.Count -eq 0) { Write-Host '   !! empty package' -ForegroundColor Red; $fail++ }
}
$plan = Get-AsoPackagePlan -Tenant $t -Profile $profile -Families @('ConditionalAccess', 'Windows') -OnlyApplicable $false
Write-Host ('Plan: ' + (($plan.Rows | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
$ca = $plan.Docs['ConditionalAccess']; $rowsCa = @($plan.Rows | Where-Object { $_.Family -eq 'ConditionalAccess' })
$dry = Invoke-AsoCloneApply -Tenant $t -Rows $rowsCa -Snapshot $ca -WhatIf
Write-Host ('Dry run: ' + (($dry | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ') + "  writes=$(@($script:AsoDemoWrites).Count)")
$fails = @($dry | Where-Object Outcome -eq 'Failed'); if ($fails) { Write-Host ('  dry-run failures: ' + (($fails | Select-Object -First 3 | ForEach-Object { $_.Name + ': ' + $_.Detail }) -join ' | ')) -ForegroundColor Red; $fail++ }
$app = Invoke-AsoCloneApply -Tenant $t -Rows $rowsCa -Snapshot $ca
Write-Host ('Applied CA package: ' + (($app | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
$f2 = @($app | Where-Object Outcome -eq 'Failed'); if ($f2) { Write-Host ('  failures: ' + (($f2 | Select-Object -First 3 | ForEach-Object { $_.Name + ': ' + $_.Detail }) -join ' | ')) -ForegroundColor Red; $fail++ }
$again = Test-AsoTenantAgainstSnapshot -Tenant $t -Snapshot $ca
Write-Host ('After deploy: ' + (($again | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
$st = Invoke-AsoGraph -Tenant $t -Uri '/identity/conditionalAccess/policies'
Write-Host ('CA states in tenant: ' + ((@($st) | Group-Object state | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
$rp = Get-AsoRestorePoints $t | Select-Object -First 1; $undo = Undo-AsoCloneApply -Tenant $t -RestorePointFile $rp.File
Write-Host ('Undo: ' + (($undo | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
# ---- licensing assessment + remediation plan ----
foreach ($c in (Get-AsoCustomers)) {
    Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId
    [void](Invoke-AsoTenantAssessment -Tenant $c -Assessments @('Licensing', 'ConditionalAccess', 'AuthMethods', 'Devices', 'Roles') -Config (Get-AsoConfig))
    $lic = Get-AsoResult $c.TenantId 'Licensing'
    Write-Host ("{0,-26} plan={1}; addons={2}; recommended: {3}" -f $c.DisplayName, $lic.Profile.BaseLabel, (@($lic.Profile.Addons) -join ','), ((@($lic.Tables[0].Rows) | Where-Object Eligible | ForEach-Object { "$($_.Title)=$($_.Tier)" } | Select-Object -First 4) -join '; '))
}
$c = Get-AsoCustomers | Where-Object DisplayName -like 'Contoso*'; Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId
$rp = Get-AsoRemediationPlan -Tenant $c
Write-Host ("Remediation plan for {0}: {1} rows ({2} package, {3} sbd, {4} manual)" -f $c.DisplayName, $rp.Count, @($rp | Where-Object Kind -eq 'package').Count, @($rp | Where-Object Kind -eq 'sbd').Count, @($rp | Where-Object Kind -eq 'manual').Count)
$rp | Select-Object -First 6 | ForEach-Object { Write-Host ("   [{0}] {1} -> {2}: {3}" -f $_.Severity, $_.Finding, $_.Kind, $_.Action) }
$pk = @($rp | Where-Object { $_.Kind -eq 'package' -and $_.Family -eq 'ConditionalAccess' })
if (-not $pk.Count) { Write-Host 'No CA package actions in plan' -ForegroundColor Red; $fail++ }
$dry = Invoke-AsoRemediationPackages -Tenant $c -PlanRows $pk -WhatIf
Write-Host ('Remediation dry-run: ' + (($dry | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
$live = Invoke-AsoRemediationPackages -Tenant $c -PlanRows $pk
Write-Host ('Remediation apply:   ' + (($live | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ') + ' ; policies: ' + ((@($live | Where-Object Type -eq 'ConditionalAccessPolicy') | Select-Object -First 3 | ForEach-Object { $_.Name.Split('/')[-1].Substring(0, 12) }) -join ', '))
if (@($live | Where-Object Outcome -eq 'Failed').Count) { Write-Host ('  failures: ' + ((@($live | Where-Object Outcome -eq 'Failed') | Select-Object -First 2 | ForEach-Object { $_.Detail }) -join ' | ')) -ForegroundColor Red; $fail++ }
if ($fail) { Write-Host "FAILED: $fail" -ForegroundColor Red; exit 1 } else { Write-Host 'PACKAGES OK' -ForegroundColor Green }
