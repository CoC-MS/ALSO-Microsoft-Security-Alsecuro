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
        Write-Host ('{0,-26} {1,-18} {2,-9} KPIs={3} Findings={4} Rows={5}{6}' -f $c.DisplayName, $x.Id, $x.Status, $x.Kpis.Count, $x.Findings.Count, $rc, $note)
    }
}
$dash = Export-AsoDashboard
Write-Host "Dashboard: $dash ($([int]((Get-Item $dash).Length/1KB)) KB)"
if ($fail) { Write-Host "FAILED sections: $fail" -ForegroundColor Red; exit 1 } else { Write-Host 'ALL OK' -ForegroundColor Green }
