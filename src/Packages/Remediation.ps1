# Findings -> proposed remediation actions (config/remediation-map.json) -> executable plan.
# Nothing is silent: package deployments go through the same compare / dry-run / restore-point / undo pipeline, Stage 1 steps run in the guided console.

function Get-AsoRemediationRules { @((Read-AsoJson (Join-Path (Get-AsoRoot) 'config/remediation-map.json')).rules) }

function Get-AsoRemediationPlan {
    <# One row per (finding x action) for a tenant, from its stored assessment results. #>
    param([Parameter(Mandatory)]$Tenant)
    $rules = Get-AsoRemediationRules; $out = New-Object System.Collections.Generic.List[object]
    foreach ($id in Get-AsoAllResultIds) {
        if ($id -eq 'SecurityAssessment') { continue }   # copies of findings that already live in their source results
        $r = Get-AsoResult $Tenant.TenantId $id; if (-not $r) { continue }
        foreach ($f in @($r.Findings)) {
            if ($f.Severity -eq 'Info' -and $id -notin 'SecureByDefault') { continue }
            foreach ($rule in ($rules | Where-Object { $_.area -eq $id })) {
                $hit = $false; $m = $null
                if ($rule.key) { $hit = ([string]$f.Key -eq [string]$rule.key) }
                elseif ($rule.keys) { $hit = (@($rule.keys) -contains [string]$f.Key) }
                elseif ($rule.title) { $m = [regex]::Match([string]$f.Title, [string]$rule.title); $hit = $m.Success }
                if (-not $hit) { continue }
                foreach ($a in @($rule.actions)) {
                    $steps = @($a.steps | Where-Object { $_ }); if ($a.stepsFromTitle -and $m -and $m.Groups['step'].Success) { $steps = @($m.Groups['step'].Value) }
                    $out.Add([pscustomobject]@{
                            Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Area = $r.Title; Severity = [string]$f.Severity; Finding = [string]$f.Title; Count = [int]$f.Count
                            Kind = [string]$a.kind; Action = [string]$a.label; Family = [string]$a.family; Filter = [string]$a.filter; Types = @($a.types | Where-Object { $_ }); Steps = $steps
                            Auto = ($a.kind -in 'package', 'sbd')
                        })
                }
            }
        }
    }
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
    @($out | Sort-Object @{e = { $rank[$_.Severity] } }, Finding)
}

function Select-AsoPackageRows {
    <# From a package plan, pick the Missing rows matched by the actions, plus the groups / locations / auth contexts they depend on. #>
    param($Rows, $Doc, [object[]]$Actions)
    $picked = New-Object System.Collections.Generic.HashSet[string]
    $byName = @{}; foreach ($r in $Rows) { $byName["$($r.Type)|$($r.Name -replace '^.*?/', '')"] = $r }
    foreach ($a in $Actions) {
        foreach ($r in $Rows) {
            if ($r.State -ne 'Missing') { continue }
            if ($a.Types.Count -and ($a.Types -notcontains $r.Type)) { continue }
            if (-not $a.Types.Count -and $r.Type -in 'Group', 'NamedLocation', 'AuthenticationContext') { continue }
            if ($a.Filter -and ("$($r.Name)" -notmatch $a.Filter)) { continue }
            if (-not $a.Filter -and -not $a.Types.Count -and $r.Type -ne 'ConditionalAccessPolicy') { continue }
            [void]$picked.Add("$($r.Type)|$($r.Name)")
        }
    }
    # dependency closure for CA policies (groups etc. referenced by id via the migration table)
    foreach ($r in $Rows) {
        if ($r.Type -ne 'ConditionalAccessPolicy' -or -not $picked.Contains("$($r.Type)|$($r.Name)")) { continue }
        $json = $r.Resource.properties | ConvertTo-Json -Depth 30
        foreach ($o in @($Doc.migration)) { if ($o.Id -and $json -like "*$($o.Id)*") { $dep = $Rows | Where-Object { $_.Type -eq [string]$o.Type -and $_.State -eq 'Missing' -and ($_.Name -replace '^.*?/', '') -eq [string]$o.DisplayName } | Select-Object -First 1; if ($dep) { [void]$picked.Add("$($dep.Type)|$($dep.Name)") } } }
    }
    @($Rows | Where-Object { $picked.Contains("$($_.Type)|$($_.Name)") })
}

function Get-AsoTenantProfileFromResult($Tenant) {
    $l = Get-AsoResult $Tenant.TenantId 'Licensing'
    if ($l -and $l.Profile) { return $l.Profile }
    $null
}

function Invoke-AsoRemediationPackages {
    <# Executes (or dry-runs) all package actions of the selected plan rows for ONE tenant. Returns apply results. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][object[]]$PlanRows, [string[]]$ExcludeGroupIds, [switch]$WhatIf, [scriptblock]$OnProgress)
    $profile = Get-AsoTenantProfileFromResult $Tenant
    if (-not $profile) { $profile = Get-AsoLicenseProfile -Tenant $Tenant }
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($grp in ($PlanRows | Where-Object Kind -eq 'package' | Group-Object Family)) {
        $plan = Get-AsoPackagePlan -Tenant $Tenant -Profile $profile -Families @($grp.Name) -OnlyApplicable $false -OnProgress $OnProgress
        $doc = $plan.Docs[$grp.Name]; if (-not $doc) { $results.Add([pscustomobject]@{ Type = $grp.Name; Name = '(package)'; Action = ''; Outcome = 'Failed'; Detail = 'Package not available for this tenant (licence not eligible or repo not synced).' }); continue }
        $rows = Select-AsoPackageRows -Rows $plan.Rows -Doc $doc -Actions @($grp.Group)
        if (-not $rows.Count) { $results.Add([pscustomobject]@{ Type = $grp.Name; Name = '(nothing to deploy)'; Action = ''; Outcome = 'AlreadyPresent'; Detail = 'All matching policies already exist in the tenant.' }); continue }
        foreach ($r in (Invoke-AsoCloneApply -Tenant $Tenant -Rows $rows -Snapshot $doc -ExcludeGroupIds $ExcludeGroupIds -WhatIf:$WhatIf -OnProgress $OnProgress)) { $results.Add($r) }
    }
    $results.ToArray()
}
