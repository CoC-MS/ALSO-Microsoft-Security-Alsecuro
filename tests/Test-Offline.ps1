<# Offline end-to-end test: fake Graph transport -> all 7 assessments -> stored results -> HTML dashboard. No tenant required. #>
param([string]$DataDir = (Join-Path ([IO.Path]::GetTempPath()) 'alsecuro-test'))
$ErrorActionPreference = 'Stop'
$env:ASO_DATA_DIR = $DataDir
if (Test-Path $DataDir) { Remove-Item $DataDir -Recurse -Force }
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/Core/Common.ps1'); . (Join-Path $root 'src/Core/Runner.ps1')
foreach ($f in (Get-AsoModuleFiles -Root $root)) { . $f }
Initialize-AsoDemo -RegisterCustomers
$fail = 0
foreach ($c in Get-AsoCustomers) {
    Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId
    $r = Invoke-AsoTenantAssessment -Tenant $c -Config (Get-AsoConfig)
    foreach ($x in $r) {
        $bad = ($x.Status -eq 'Failed') -or (@($x.Notes | Where-Object { $_ -like "Section*" }).Count -gt 0)
        if ($bad) { $fail++ }
        $rc = (@($x.Tables | ForEach-Object { $_.Rows.Count }) -join '/')
        $note = if ($bad) { ' <-- ' + ($x.Notes -join ' | ') } else { '' }
        if ($x.Id -eq 'Roles') { $az = @(($x.Tables | Where-Object Id -eq 'azure').Rows); if ($az.Count) { $viaG = @($az | Where-Object { $_.Via -like 'Group:*' -or $_.Via -like 'PIM group:*' }).Count; Write-Host ("  Azure roles: {0} rows, {1} via groups, {2} eligible" -f $az.Count, $viaG, @($az | Where-Object { $_.State -like 'Eligible*' }).Count); if (-not $viaG) { Write-Host '  Azure group members missing' -ForegroundColor Red; $fail++ } } }
        Write-Host ('{0,-26} {1,-18} {2,-9} KPIs={3} Findings={4} Rows={5}{6}' -f $c.DisplayName, $x.Id, $x.Status, $x.Kpis.Count, $x.Findings.Count, $rc, $note)
    }
}
# ---- combined security assessment (engine + ALSO baseline + tenant settings), demo samples ----
foreach ($c in Get-AsoCustomers) { Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId; New-AsoDemoSecurityReports -Tenant $c -Azure
    $sa = Get-AsoResult $c.TenantId 'SecurityAssessment'; $ts = Get-AsoResult $c.TenantId 'TenantSettings'
    $k = @{}; foreach ($x in $sa.Kpis) { $k[$x.Key] = $x.Value }; $tk = @{}; foreach ($x in $ts.Kpis) { $tk[$x.Key] = $x.Value }
    Write-Host ("{0,-26} security score={1}% azureFindings={2} settingsDrift={3} | tenant settings: {4}% compliant, {5} drift, status {6}" -f $c.DisplayName, $k.overallPct, $k.azureFindings, $k.settingsDrift, $tk.compliancePct, $tk.drift, $ts.Status)
    if ($null -eq $k.overallPct -or $null -eq $tk.compliancePct) { Write-Host '  combined/tenant-settings result incomplete' -ForegroundColor Red; $fail++ } }
# ---- clone / backup engine ----
$tenants = @(Get-AsoCustomers); $golden = $tenants | Where-Object DisplayName -like 'Northwind*'; $target = $tenants | Where-Object DisplayName -like 'Contoso*'
Set-AsoDemoTenant $golden; $script:AsoCurrentTenantId = $golden.TenantId
$doc = Export-AsoTenantSnapshot -Tenant $golden -Mode Portable -Name 'Golden test'
Write-Host ("Golden snapshot: {0} resources, errors={1}, needsMapping={2}" -f $doc.resources.Count, $doc.errors.Count, @($doc.resources | Where-Object needsMapping).Count)
Set-AsoDemoTenant $target; $script:AsoCurrentTenantId = $target.TenantId
$rows = Test-AsoTenantAgainstSnapshot -Tenant $target -Snapshot $doc
Write-Host ('Before apply: ' + ((($rows | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
if (-not ($rows | Where-Object State -in 'Missing', 'Drifted')) { Write-Host 'No drift found - test data problem' -ForegroundColor Red; $fail++ }
$plan = Invoke-AsoCloneApply -Tenant $target -Rows $rows -Snapshot $doc -WhatIf
Write-Host ("WhatIf plan items: {0} (writes so far: {1})" -f $plan.Count, @($script:AsoDemoWrites).Count)
$applied = Invoke-AsoCloneApply -Tenant $target -Rows $rows -Snapshot $doc -ExcludeGroupIds @('00000000-0000-0000-0000-00000000b6b6')
Write-Host ('Applied: ' + ((($applied | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
$rows2 = Test-AsoTenantAgainstSnapshot -Tenant $target -Snapshot $doc
Write-Host ('After apply:  ' + ((($rows2 | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
$rp = Get-AsoRestorePoints $target | Select-Object -First 1
if (-not $rp) { Write-Host 'No restore point written' -ForegroundColor Red; $fail++ }
$undo = Undo-AsoCloneApply -Tenant $target -RestorePointFile $rp.File
Write-Host ('Undo: ' + ((($undo | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
$rows3 = Test-AsoTenantAgainstSnapshot -Tenant $target -Snapshot $doc
Write-Host ('After undo:   ' + ((($rows3 | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
[void](Save-AsoCloneStateResult -Tenant $target -Rows $rows -Kind Golden -Name $doc.name)
foreach ($c in $tenants) { Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId; $b = New-AsoTenantBackup -Tenant $c -Keep 3; $cmp = Compare-AsoBackupWithLive -Tenant $c; Write-Host ("Backup {0}: {1} resources; vs live: {2}" -f $c.DisplayName, $b.Resources, ((($cmp | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')) ) }
$dash = Export-AsoDashboard
Write-Host "Dashboard: $dash ($([int]((Get-Item $dash).Length/1KB)) KB)"
# ---- break-glass package ----
$bgT = @(Get-AsoCustomers)[0]; Set-AsoDemoTenant $bgT; $script:AsoCurrentTenantId = $bgT.TenantId
$bgDry = @(Invoke-AsoBreakGlassSetup -Tenant $bgT -WhatIf); $bgRun = @(Invoke-AsoBreakGlassSetup -Tenant $bgT)
$bgPw = @($bgRun | Where-Object { $_.PSObject.Properties['Secret'] })
Write-Host ("Break-glass: dry={0} rows, created={1}, accounts with password={2}" -f $bgDry.Count, @($bgRun | Where-Object Outcome -eq 'Created').Count, $bgPw.Count)
if ($bgPw.Count -ne 2 -or @($bgPw | Where-Object { $_.Secret.Length -ne 32 }).Count -or @($bgRun | Where-Object Outcome -eq 'Failed').Count) { Write-Host '  break-glass setup incomplete' -ForegroundColor Red; $fail++ }
if ($fail) { Write-Host "FAILED sections: $fail" -ForegroundColor Red; exit 1 } else { Write-Host 'ALL OK' -ForegroundColor Green }
