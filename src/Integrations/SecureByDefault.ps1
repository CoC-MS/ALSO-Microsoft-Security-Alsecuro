# Stage 1: ALSO Secure by Default (CoC-MS/ALSO-Microsoft-Security-SecureByDefault) - run per customer, import its report to the dashboard.

function Get-AsoSbdSource { Get-AsoPolicySources | Where-Object { $_.id -eq 'sbd' } | Select-Object -First 1 }

function Get-AsoSbdScriptPath {
    # Latest published version (auto-synced) if present, otherwise the copy bundled with the app.
    $src = Get-AsoSbdSource; if (-not $src) { throw 'Source "sbd" is not configured in config/app.json.' }
    $p = Join-Path (Join-Path (Get-AsoSourceDir $src) 'content') ([string]$src.entry)
    if (Test-Path $p) { return $p }
    $fb = Join-Path (Get-AsoRoot) ('vendor/sbd/' + [string]$src.entry)
    if (Test-Path $fb) { return $fb }
    throw 'The Stage 1 script is not available (no synced copy and no bundled copy).'
}

function Start-AsoSbdRun {
    <#
      Opens a console that runs the Secure by Default script for ONE customer.
      The script performs its own browser sign-in: sign in with a Global Administrator of THAT customer (or GDAP identity).
      Discover = read-only. Enforce = guided, asks before every change (unless -Force, which needs explicit UI confirmation).
    #>
    param([Parameter(Mandatory)]$Tenant, [ValidateSet('Discover', 'Enforce', 'Wipe')][string]$Mode = 'Discover', [string[]]$Steps, [switch]$Force)
    $script = Get-AsoSbdScriptPath
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'sbd'
    New-Item -ItemType Directory -Path $out -Force | Out-Null
    $cmd = "& $(ConvertTo-AsoPsLiteral $script) -Mode $Mode -OutputPath $(ConvertTo-AsoPsLiteral $out)"
    if ($Steps -and $Steps.Count) { $cmd += ' -Steps ' + (($Steps | Where-Object { $_ -match '^[A-Za-z0-9]+$' }) -join ',') }
    if ($Force) { $cmd += ' -Force' }
    Write-AsoLog "Stage 1 $Mode for $($Tenant.DisplayName) steps=$($Steps -join ',') force=$([bool]$Force)"
    Start-AsoConsole -Title "ALSecuro - Stage 1 $Mode - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Split-Path -Parent (Split-Path -Parent $script))
}

function Import-AsoSbdReport {
    <# Converts the newest sbd-<Mode>-*.json of a tenant into a dashboard result (assessment id 'SecureByDefault'). #>
    param([Parameter(Mandatory)]$Tenant)
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'sbd'
    $file = Get-ChildItem $dir -Filter 'sbd-*.json' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike 'sbd-Wipe*' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $file) { return $null }
    $items = @(Read-AsoJson $file.FullName) | Where-Object { $_ -and $_.Step -ne 'Licensing' }
    $res = New-AsoResult -Id 'SecureByDefault' -Title 'Stage 1: Secure by Default baseline' -Tenant $Tenant
    $res.GeneratedUtc = $file.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $by = @{}; foreach ($i in $items) { $s = [string]$i.Status; if (-not $by.ContainsKey($s)) { $by[$s] = 0 }; $by[$s]++ }
    $g = { param($k) if ($by.ContainsKey($k)) { $by[$k] } else { 0 } }
    $scored = (& $g 'Compliant') + (& $g 'Drift') + (& $g 'Fixed') + (& $g 'Error')
    $pct = if ($scored) { [math]::Round(100.0 * ((& $g 'Compliant') + (& $g 'Fixed')) / $scored, 0) } else { $null }
    $res.Kpis.Add((New-AsoKpi 'compliancePct' 'Baseline compliance' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 90) { 'ok' } elseif ($pct -ge 60) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'drift' 'Settings with drift' (& $g 'Drift') $(if (& $g 'Drift') { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'manual' 'Manual actions' (& $g 'Manual') 'info'))
    $res.Kpis.Add((New-AsoKpi 'errors' 'Errors' (& $g 'Error') $(if (& $g 'Error') { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'fixed' 'Fixed by Enforce' (& $g 'Fixed') 'ok'))
    foreach ($grp in ($items | Where-Object Status -eq 'Drift' | Group-Object Step)) { $res.Findings.Add((New-AsoFinding -Severity High -Title "Baseline drift: $($grp.Name)" -Detail ((@($grp.Group | Select-Object -First 4 -ExpandProperty Setting)) -join '; ') -Count $grp.Count -Recommendation 'Re-run Stage 1 Enforce for this step (guided).')) }
    $res.Notes.Add("Source: $($file.Name) (Tenant $($items | Select-Object -First 1 -ExpandProperty Tenant))")
    $cols = @((New-AsoCol Step 'Step'), (New-AsoCol Status 'Status' badge), (New-AsoCol Setting 'Setting'), (New-AsoCol Current 'Current'), (New-AsoCol Expected 'Expected'), (New-AsoCol Group 'Group'), (New-AsoCol Link 'Portal link'))
    $order = @{ Drift = 0; Error = 1; Manual = 2; Fixed = 3; Skipped = 4; Info = 5; Compliant = 6 }
    $res.Tables.Add((New-AsoTable 'all' 'All Stage 1 checks' $cols @($items | Sort-Object @{e = { $order[[string]$_.Status] } }, Step | Select-Object Step, Status, Setting, Current, Expected, Group, Link)))
    Save-AsoResult $res
    [void](Update-AsoSecurityAssessment -Tenant $Tenant)
    $res
}
