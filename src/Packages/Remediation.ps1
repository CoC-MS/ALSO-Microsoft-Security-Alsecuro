# Findings -> proposed remediation actions (config/remediation-map.json) -> executable plan.
# Nothing is silent: package deployments go through the same compare / dry-run / restore-point / undo pipeline, manual steps are written out per finding.

function Get-AsoRemediationRules { @((Read-AsoJson (Join-Path (Get-AsoRoot) 'config/remediation-map.json')).rules) }

$script:AsoGuides = $null
function Get-AsoRemediationGuide([string]$Id) {
    if (-not $script:AsoGuides) { $script:AsoGuides = (Read-AsoJson (Join-Path (Get-AsoRoot) 'config/remediation-guides.json')).guides }
    if ($Id) { $script:AsoGuides.$Id }
}

function Get-AsoFeature([string]$Name) { $f = (Get-AsoConfig).features; if ($null -eq $f -or $null -eq $f.$Name) { $false } else { [bool]$f.$Name } }

$script:AsoPkgDocCache = @{}
function Get-AsoPackagePolicyPreview {
    <# Names of the policies in the licence-appropriate ALSO package that an action would deploy (no tenant calls). #>
    param($Tenant, $Action)
    $profile = Get-AsoTenantProfileFromResult $Tenant
    if (-not $profile) { return [pscustomobject]@{ Available = $false; Tier = ''; Names = @(); Note = 'Run an assessment for this customer to see which package fits.' } }
    $f = Get-AsoPackageFamily ([string]$Action.family); if (-not $f) { return [pscustomobject]@{ Available = $false; Tier = ''; Names = @(); Note = 'Unknown package family.' } }
    $rec = Resolve-AsoPackageTier -Family $f -Profile $profile
    if (-not $rec.Eligible -or -not $rec.Tier) { return [pscustomobject]@{ Available = $false; Tier = ''; Names = @(); Note = "Not covered by this tenant's licence ($($rec.Reason))." } }
    $key = "$($f.id)|$($rec.Tier)|$($rec.Reason)"
    if (-not $script:AsoPkgDocCache.ContainsKey($key)) { try { $script:AsoPkgDocCache[$key] = New-AsoPackageSnapshot -Family $f -Tier $rec.Tier -ServerTag $(if ($f.serverTag -and $rec.Reason -in 'MDBS', 'MDES', 'DFS') { $rec.Reason } else { '' }) } catch { $err = $_.Exception.Message } }   # a failure is not remembered: the next look (after the policy sync) tries again
    $doc = $script:AsoPkgDocCache[$key]
    if (-not $doc) { if (-not $err) { $err = 'the policy repository is not downloaded yet' } return [pscustomobject]@{ Available = $false; Tier = $rec.Tier; Names = @(); Note = "Package not available: $err" } }
    $types = @($Action.types | Where-Object { $_ })
    $names = @($doc.resources | Where-Object {
            $t = ([string]$_.type).Split('/')[-1]
            if ($types.Count -and $types -notcontains $t) { return $false }
            if (-not $types.Count -and $t -ne 'ConditionalAccessPolicy') { return $false }
            if ($Action.filter -and $_.key -notmatch $Action.filter) { return $false }
            $true } | ForEach-Object { [string]$_.key })
    [pscustomobject]@{ Available = ($names.Count -gt 0); Tier = [string]$rec.Tier; Names = $names; Note = $(if (-not $names.Count) { 'No matching policy in this package tier.' } else { '' }) }
}

function Format-AsoGuide($Guide) {
    if (-not $Guide) { return '' }
    $i = 0; $lines = @($Guide.steps | ForEach-Object { $i++; "$i. $_" })
    if ($Guide.links -and @($Guide.links).Count) { $lines += (@($Guide.links) | ForEach-Object { "Link: $($_.text) - $($_.url)" }) }
    $lines -join "`n"
}

function Get-AsoRemediationPlan {
    <# One row per (finding x action) for a tenant, from its stored assessment results. package = deploy recommended policies from the ALSO repos; manual = step-by-step guide. #>
    param([Parameter(Mandatory)]$Tenant)
    $rules = Get-AsoRemediationRules; $out = New-Object System.Collections.Generic.List[object]
    foreach ($id in Get-AsoAllResultIds) {
        if ($id -in 'SecurityAssessment') { continue }   # copies of findings that already live in their source results
        $r = Get-AsoResult $Tenant.TenantId $id; if (-not $r) { continue }
        foreach ($f in @($r.Findings)) {
            if ($f.Severity -eq 'Info') { continue }
            foreach ($rule in ($rules | Where-Object { $_.area -eq $id })) {
                $hit = $false
                if ($rule.key) { $hit = ([string]$f.Key -eq [string]$rule.key) }
                elseif ($rule.keys) { $hit = (@($rule.keys) -contains [string]$f.Key) }
                elseif ($rule.title) { $hit = [regex]::IsMatch([string]$f.Title, [string]$rule.title) }
                if (-not $hit) { continue }
                foreach ($a in @($rule.actions)) {
                    if ($a.kind -notin 'package', 'manual') { continue }
                    $row = [ordered]@{
                        Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Area = $r.Title; Severity = [string]$f.Severity; Finding = [string]$f.Title; Count = [int]$f.Count
                        Kind = [string]$a.kind; Action = [string]$a.label; Family = [string]$a.family; Filter = [string]$a.filter; Types = @($a.types | Where-Object { $_ }); Steps = @()
                        Policies = ''; Howto = ''; Available = $true; Auto = ($a.kind -eq 'package')
                    }
                    if ($a.kind -eq 'package') {
                        $pv = Get-AsoPackagePolicyPreview -Tenant $Tenant -Action $a
                        $row.Available = $pv.Available; $row.Auto = $pv.Available
                        $row.Policies = if ($pv.Names.Count) { "ALSO $($a.family) $($pv.Tier): " + ((@($pv.Names | Select-Object -First 5) | ForEach-Object { $_ -replace '^BP-ALSO-', '' }) -join "`n") + $(if ($pv.Names.Count -gt 5) { "`n+ $($pv.Names.Count - 5) more" }) } else { $pv.Note }
                    } elseif ($a.guide) { $row.Howto = Format-AsoGuide (Get-AsoRemediationGuide ([string]$a.guide)) }
                    $out.Add([pscustomobject]$row)
                }
            }
        }
    }
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
    $seen = @{}; $dedup = New-Object System.Collections.Generic.List[object]
    foreach ($r in ($out | Sort-Object @{e = { $rank[$_.Severity] } }, Finding)) { $k = "$($r.Finding)|$($r.Kind)|$($r.Action)"; if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $dedup.Add($r) } }
    $dedup.ToArray()
}

function ConvertTo-AsoFixMarkdown($Rows) {
    $md = New-Object System.Text.StringBuilder; [void]$md.AppendLine("# ALSecuro remediation plan`n`nGenerated $((Get-Date).ToString('yyyy-MM-dd HH:mm'))`n")
    foreach ($g in ($Rows | Group-Object Tenant)) {
        [void]$md.AppendLine("## $($g.Name)`n")
        foreach ($r in $g.Group) {
            [void]$md.AppendLine("### [$($r.Severity)] $($r.Finding)")
            [void]$md.AppendLine("**Action:** $($r.Action)  ")
            if ($r.Kind -eq 'package') { [void]$md.AppendLine("**Recommended ALSO policies (automatic deployment):**`n" + (($r.Policies -split "`n" | ForEach-Object { "- $_" }) -join "`n")) }
            if ($r.Howto) { [void]$md.AppendLine("**Manual steps:**`n" + ($r.Howto -split "`n" | ForEach-Object { if ($_ -match '^\d+\. ') { $_ } elseif ($_ -match '^Link: ') { "- $_" } else { $_ } }) -join "`n") }
            [void]$md.AppendLine('')
        }
    }
    $md.ToString()
}

function Select-AsoPackageRows {
    <# From a package plan, pick the Missing rows matched by the actions, plus the groups / locations / auth contexts they depend on. #>
    param($Rows, $Doc, [object[]]$Actions)
    $picked = New-Object System.Collections.Generic.HashSet[string]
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
        foreach ($o in @($Doc.migration)) { if ($o.Id -and $json -like "*$($o.Id)*") { $dep = $Rows | Where-Object { $_.Type -eq [string]$o.Type -and $_.State -eq 'Missing' -and [string]$_.Name -eq [string]$o.DisplayName } | Select-Object -First 1; if ($dep) { [void]$picked.Add("$($dep.Type)|$($dep.Name)") } } }
    }
    @($Rows | Where-Object { $picked.Contains("$($_.Type)|$($_.Name)") })
}

function Get-AsoTenantProfileFromResult($Tenant) {
    $l = Get-AsoResult $Tenant.TenantId 'Licensing'
    # Results detected with older detection rules are ignored so every screen uses the same, current profile.
    if ($l -and $l.Profile -and [int]$l.Profile.Version -ge [int](Get-AsoLicMap).version) { return $l.Profile }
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
        $bad = @($plan.Rows | Where-Object { $_.State -in 'Unreadable', 'Error' })
        if ($bad.Count -and -not $rows.Count) { $results.Add([pscustomobject]@{ Type = $grp.Name; Name = '(package)'; Action = ''; Outcome = 'Failed'; Detail = 'The customer could not be compared: ' + [string]($bad | Select-Object -First 1).Detail }); continue }   # a read error is never "already there"
        if (-not $rows.Count) { $results.Add([pscustomobject]@{ Type = $grp.Name; Name = '(nothing to deploy)'; Action = ''; Outcome = 'AlreadyPresent'; Detail = 'No missing policy matched (existing or differing ones are not changed here).' }); continue }
        foreach ($r in (Invoke-AsoCloneApply -Tenant $Tenant -Rows $rows -Snapshot $doc -ExcludeGroupIds $ExcludeGroupIds -WhatIf:$WhatIf -OnProgress $OnProgress)) { $results.Add($r) }
    }
    $results.ToArray()
}

function Get-AsoTSettingRegistry { @((Read-AsoJson (Join-Path (Get-AsoRoot) 'config/tenant-settings-apply.json')).settings) }

function Get-AsoLeafValues($o) {
    # every leaf value of a (nested) body as lower-case text: true / false / a guid / a word
    if ($null -eq $o) { return @('') }
    if ($o -is [System.Collections.IDictionary]) { return @($o.Keys | Where-Object { $_ -ne '@odata.type' } | ForEach-Object { Get-AsoLeafValues $o[$_] }) }
    if ($o -is [pscustomobject]) { return @($o.PSObject.Properties | Where-Object { $_.Name -ne '@odata.type' } | ForEach-Object { Get-AsoLeafValues $_.Value }) }
    if ($o -is [System.Collections.IEnumerable] -and $o -isnot [string]) { return @(@($o) | ForEach-Object { Get-AsoLeafValues $_ }) }
    @(([string]$o).ToLowerInvariant())
}
function Get-AsoTSettingLabel {
    # Microsoft's own portal wording for a raw value (true / a role id / 'everyone' ...): the option label whose body holds that value, else the 'other' map, else the raw text.
    param([Parameter(Mandatory)][string]$Key, $Current, $Registry)
    if ($null -eq $Current) { return $null }
    if (-not $Registry) { $Registry = Get-AsoTSettingRegistry }
    $s = @($Registry | Where-Object { [string]$_.key -eq $Key }) | Select-Object -First 1; if (-not $s) { return [string]$Current }
    $cur = ([string]$Current).ToLowerInvariant()
    foreach ($n in 'recommended', 'alternative') { $o = $s.options.$n; if ($o -and $o.body -and (@(Get-AsoLeafValues $o.body) -join ',') -eq $cur) { return [string]$o.label } }
    if ($s.other) { foreach ($p in $s.other.PSObject.Properties) { if ($p.Name.ToLowerInvariant() -eq $cur) { return [string]$p.Value } } }
    [string]$Current
}

# ---- Enterprise applications > Application policies (/policies/defaultAppManagementPolicy): one portal row = one entry of the policy ----
function Get-AsoAppPolicyEntryState($Policy, $Spec) {
    $sec = $Policy.($Spec.section); if (-not $sec) { return 'Not configured' }
    $kind, $name = ([string]$Spec.kind).Split(':')
    if ($kind -eq 'list') { $e = @(@($sec.$name) | Where-Object { $_ -and [string]$_.restrictionType -eq [string]$Spec.name }) | Select-Object -First 1; if ($e -and [string]$e.state -eq 'enabled') { return 'On' } else { return 'Not configured' } }
    $e = $sec.$name.($Spec.name); if ($e -and [string]$e.state -eq 'enabled') { 'On' } else { 'Not configured' }
}
function New-AsoAppPolicyPatch {
    # Returns @{ Body; Prior; Next }: Body = the PATCH document, Prior = what the policy looked like before (restore point), Next = the policy after (for the next setting in the same run).
    param($Current, $Spec, [bool]$On)
    $h = $Current | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
    $keep = 'applicationRestrictions', 'servicePrincipalRestrictions'
    $hp = $Current | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable   # separate copy: $h is changed below, the restore point must keep the untouched values
    $prior = [ordered]@{ isEnabled = $hp['isEnabled'] }; foreach ($k in $keep) { $prior[$k] = $hp[$k] }
    foreach ($k in $keep) { if (-not $h[$k]) { $h[$k] = @{} } }
    $sec = $h[[string]$Spec.section]; $kind, $name = ([string]$Spec.kind).Split(':')
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    if ($kind -eq 'list') {
        $list = @(@($sec[$name]) | Where-Object { $_ -and [string]$_.restrictionType -ne [string]$Spec.name })
        if ($On) { $e = @{ restrictionType = [string]$Spec.name; maxLifetime = $(if ($Spec.maxLifetime) { [string]$Spec.maxLifetime } else { $null }); restrictForAppsCreatedAfterDateTime = $stamp; state = 'enabled' }; $list += $e }
        $sec[$name] = @($list)
    } else {
        if (-not $sec[$name]) { $sec[$name] = @{} }
        $sec[$name][[string]$Spec.name] = @{ restrictForAppsCreatedAfterDateTime = $(if ($On) { $stamp } else { $null }); state = $(if ($On) { 'enabled' } else { 'disabled' }) }
    }
    $body = [ordered]@{ isEnabled = $true }; foreach ($k in $keep) { $body[$k] = $h[$k] }
    $next = @{ isEnabled = $true }; foreach ($k in $keep) { $next[$k] = $h[$k] }
    @{ Body = $body; Prior = $prior; Next = ([pscustomobject]$next) }
}


# ---- PIM: require a Conditional Access authentication context when a privileged role is activated (per tenant, Entra ID P2) ----
$script:AsoPimRoles = @(
    @{ name = 'Global Administrator'; id = '62e90394-69f5-4237-9190-012177145e10' }, @{ name = 'Privileged Role Administrator'; id = 'e8611ab8-c189-46e8-94e1-60213ab1f814' },
    @{ name = 'Privileged Authentication Administrator'; id = '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' }, @{ name = 'Conditional Access Administrator'; id = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' },
    @{ name = 'Security Administrator'; id = '194ae4cb-b126-40b2-bd5b-6091b380977d' })
function Get-AsoPimRoles { @($script:AsoPimRoles | ForEach-Object { [pscustomobject]$_ }) }
function Get-AsoPimPolicyId($Tenant, [string]$RoleId) {
    $a = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/policies/roleManagementPolicyAssignments?`$filter=scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$RoleId'") | Select-Object -First 1
    if ($a) { [string]$a.policyId } else { $null }
}
function Get-AsoPimAuthContextInfo {
    # Precheck for one tenant: Entra ID P2, the authentication contexts that exist, and the Conditional Access policies that require them (a context only protects anything when a policy with a grant control uses it).
    param([Parameter(Mandatory)]$Tenant)
    $o = [ordered]@{ tenantId = [string]$Tenant.TenantId; name = [string]$Tenant.DisplayName; p2 = $false; contexts = @(); current = ''; error = '' }
    try { $o.p2 = (@((Get-AsoLicenseProfile -Tenant $Tenant).Capabilities) -contains 'EntraP2') } catch { $o.error = "Licences could not be read: $($_.Exception.Message)"; return [pscustomobject]$o }
    if (-not $o.p2) { return [pscustomobject]$o }
    try {
        $ctx = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/authenticationContextClassReferences' | Where-Object { $_.isAvailable -ne $false })
        $ca = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/policies')
        $o.contexts = @($ctx | ForEach-Object {
                $cid = [string]$_.id
                $pols = @($ca | Where-Object { @($_.conditions.applications.includeAuthenticationContextClassReferences) -contains $cid } | ForEach-Object {
                        $g = $_.grantControls; $hasGrant = [bool]($g -and (@($g.builtInControls).Count -or $g.authenticationStrength -or @($g.customAuthenticationFactors).Count))
                        [pscustomobject]@{ name = [string]$_.displayName; state = [string]$_.state; hasGrant = $hasGrant; ok = $hasGrant; enforced = ($hasGrant -and [string]$_.state -eq 'enabled') } })
                [pscustomobject]@{ id = $cid; name = [string]$_.displayName; policies = @($pols); hasPolicy = [bool](@($pols | Where-Object ok).Count); ready = [bool](@($pols | Where-Object enforced).Count) } })   # ready = a policy that is switched ON requires it: with an OFF / report-only policy nothing enforces the context, and PIM drops its own MFA requirement
        $pid0 = Get-AsoPimPolicyId $Tenant '62e90394-69f5-4237-9190-012177145e10'
        if ($pid0) { $r = Invoke-AsoGraph -Tenant $Tenant -Uri "/policies/roleManagementPolicies/$pid0/rules/AuthenticationContext_EndUser_Assignment"; if ($r.isEnabled -and $r.claimValue) { $nm = @($ctx | Where-Object { [string]$_.id -eq [string]$r.claimValue })[0].displayName; $o.current = $(if ($nm) { "$($r.claimValue) - $nm" } else { [string]$r.claimValue }) } }
    } catch { $o.error = "Authentication contexts could not be read: $($_.Exception.Message)" }
    [pscustomobject]$o
}
function Set-AsoPimAuthContext {
    # Requires the authentication context on activation of ONE role (and removes the plain Azure MFA requirement, which PIM does not allow together with a context). Saves the prior rules in the restore point.
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$RoleName, [Parameter(Mandatory)][string]$RoleId, [Parameter(Mandatory)][string]$ContextId, [Parameter(Mandatory)][string]$ContextName, [bool]$Dry, $Rp)
    $o = [ordered]@{ Type = 'PimRoleSetting'; Name = "PIM activation of $($RoleName): require authentication context $ContextId - $ContextName"; Action = "PATCH roleManagementPolicies rules"; Outcome = ''; Detail = ''; Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Id = '' }
    try {
        if ($Dry) { $o.Outcome = 'WhatIf'; $o.Detail = 'Would change'; return [pscustomobject]$o }
        $pid1 = Get-AsoPimPolicyId $Tenant $RoleId; if (-not $pid1) { throw "The PIM policy of '$RoleName' was not found." }
        $base = "/policies/roleManagementPolicies/$pid1/rules"
        $ctxRule = Invoke-AsoGraph -Tenant $Tenant -Uri "$base/AuthenticationContext_EndUser_Assignment"; $enRule = Invoke-AsoGraph -Tenant $Tenant -Uri "$base/Enablement_EndUser_Assignment"
        $clean = { param($r) $h = $r | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable; foreach ($k in @($h.Keys | Where-Object { $_ -like '*@odata.context' })) { $h.Remove($k) }; $h }
        $priorCtx = & $clean $ctxRule; $priorEn = & $clean $enRule
        $Rp.updated += [ordered]@{ type = 'PimRoleSetting'; name = "$($o.Name) (authentication context)"; id = ''; method = 'PATCH'; path = "$base/AuthenticationContext_EndUser_Assignment"; prior = $priorCtx; beta = $false }
        $Rp.updated += [ordered]@{ type = 'PimRoleSetting'; name = "$($o.Name) (activation requirements)"; id = ''; method = 'PATCH'; path = "$base/Enablement_EndUser_Assignment"; prior = $priorEn; beta = $false }
        $newCtx = @{ '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyAuthenticationContextRule'; id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $true; claimValue = $ContextId; target = $priorCtx['target'] }
        # the plain MFA requirement and an authentication context cannot be combined: drop MFA, keep justification / ticketing
        $newEn = @{ '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyEnablementRule'; id = 'Enablement_EndUser_Assignment'; enabledRules = @(@($priorEn['enabledRules']) | Where-Object { $_ -and $_ -ne 'MultiFactorAuthentication' }); target = $priorEn['target'] }
        [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$base/Enablement_EndUser_Assignment" -Body $newEn -Write)
        try { [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$base/AuthenticationContext_EndUser_Assignment" -Body $newCtx -Write) }
        catch {
            # the MFA requirement was already removed: put it back at once, so a role is never left without MFA AND without the authentication context
            $err = Get-AsoErrText $_
            try { [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$base/Enablement_EndUser_Assignment" -Body $priorEn -Write); $err += ' The previous activation requirements (MFA) were put back, nothing is changed.' }
            catch { $err += " IMPORTANT: the previous activation requirements could not be put back ($(Get-AsoErrText $_)) - check the PIM settings of '$RoleName' or use Undo." ; throw $err }
            $Rp.updated = @($Rp.updated | Select-Object -SkipLast 2)
            throw $err
        }
        $o.Outcome = 'Updated'; $o.Detail = 'Changed'
    } catch { $o.Outcome = 'Failed'; $o.Detail = Get-AsoErrText $_ }
    [pscustomobject]$o
}
