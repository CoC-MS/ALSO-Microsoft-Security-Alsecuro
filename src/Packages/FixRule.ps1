# Approved fix rule: one standing approval for the smallest, safest kind of fix - creating baseline policies that are MISSING.
# What the rule can do is fixed in code, not in the stored rule:
#   - only device-platform packages (never Conditional Access) and only the policy types listed in Get-AsoFixRuleTypes;
#     these are created UNASSIGNED, so nothing reaches a user or device until a person assigns them
#   - never deletes, never changes an existing object, never touches tenant-wide settings, break-glass, Purview, Exchange, Defender or Azure
#   - only items that are in the fix queue (so an accepted deviation is never created) AND still missing when the customer is read again
# It runs only while a sign-in for changes is alive in memory (a person signed in a short while ago); nothing that can change a customer is stored.
# First run: one customer (the pilot). Any failure stops the rule until a person resumes it. A customer is tried once per baseline check, never again and again.

function Get-AsoFixRuleFile { Join-Path (Get-AsoSubDir 'rules') 'fixrule.json' }
function Get-AsoFixRuleTypes { @('IntuneCompliancePolicy', 'IntuneSettingsCatalog', 'IntuneDeviceConfiguration', 'IntuneGroupPolicy', 'FeatureUpdateProfile', 'QualityUpdateProfile', 'AppProtectionIos', 'AppProtectionAndroid', 'AppProtectionWindows', 'AppConfigMam', 'AppConfigManaged', 'AssignmentFilter') }
function Get-AsoFixRuleFamilies {
    <# The package families a rule may name: every device platform, never Conditional Access. #>
    @(Get-AsoPackageFamilies | Where-Object { [string]$_.id -ne 'ConditionalAccess' } | ForEach-Object { [pscustomobject]@{ id = [string]$_.id; name = $(if ($_.PSObject.Properties['name'] -and $_.name) { [string]$_.name } else { [string]$_.id }) } })
}

function Get-AsoFixRule {
    $d = Read-AsoJson (Get-AsoFixRuleFile); $ok = @(Get-AsoFixRuleFamilies | ForEach-Object { $_.id })
    $att = @{}; if ($d -and $d.attempted) { foreach ($p in $d.attempted.PSObject.Properties) { $att[[string]$p.Name] = [string](ConvertTo-AsoIsoUtc $p.Value) } }
    [pscustomobject]@{
        enabled = [bool]($d -and $d.enabled); families = @(@($(if ($d) { $d.families })) | ForEach-Object { [string]$_ } | Where-Object { $_ -in $ok } | Select-Object -Unique)
        scope = $(if ($d -and [string]$d.scope -match '^[A-Za-z0-9\-]{1,60}$') { [string]$d.scope } else { 'all' })
        approvedUtc = $(if ($d -and $d.approvedUtc) { [string](ConvertTo-AsoIsoUtc $d.approvedUtc) } else { '' }); approvedBy = $(if ($d) { [string]$d.approvedBy } else { '' })
        pilotTenantId = $(if ($d) { [string]$d.pilotTenantId } else { '' }); pilotUtc = $(if ($d -and $d.pilotUtc) { [string](ConvertTo-AsoIsoUtc $d.pilotUtc) } else { '' })
        stopped = [bool]($d -and $d.stopped); stopReason = $(if ($d) { [string]$d.stopReason } else { '' }); attempted = $att; last = $(if ($d) { $d.last } else { $null })
    }
}
function Save-AsoFixRule($Rule) {
    Invoke-AsoNamedLock 'fixrule' {
        Save-AsoJson -Object ([ordered]@{ schema = 'alsecuro.fix-rule/1'; enabled = [bool]$Rule.enabled; families = @($Rule.families); scope = [string]$Rule.scope; approvedUtc = [string]$Rule.approvedUtc; approvedBy = [string]$Rule.approvedBy
                pilotTenantId = [string]$Rule.pilotTenantId; pilotUtc = [string]$Rule.pilotUtc; stopped = [bool]$Rule.stopped; stopReason = [string]$Rule.stopReason; attempted = $Rule.attempted; last = $Rule.last }) -Path (Get-AsoFixRuleFile) -Depth 5
    }
}

function Select-AsoFixRuleWork {
    <# Which customers of the fix queue the rule may work on, and which items. Pure function.
       $QueueRows: rows of Get-AsoBaselineQueue. $Groups: customer groups (id, members). Left out: customers outside the scope, customers whose check is older than their last
       change (stale), customers already tried for this check, and every item that is not a missing policy of an allowed type in an approved family. #>
    param($Rule, $QueueRows, $Groups)
    if (-not $Rule -or -not $Rule.enabled -or $Rule.stopped -or -not @($Rule.families).Count) { return }
    $types = @(Get-AsoFixRuleTypes); $members = $null
    if ([string]$Rule.scope -ne 'all') { $g = @($Groups | Where-Object { $_ -and [string]$_.id -eq [string]$Rule.scope })[0]; if (-not $g) { return }; $members = @(@($g.members) | ForEach-Object { ([string]$_).ToLowerInvariant() }) }   # a deleted group never widens the rule to everyone
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($QueueRows)) {
        if (-not $r -or -not $r.tenantId -or $r.stale -or -not $r.checkedUtc) { continue }
        $tid = ([string]$r.tenantId).ToLowerInvariant()
        if ($null -ne $members -and $tid -notin $members) { continue }
        if ($Rule.attempted -and [string]$Rule.attempted[$tid] -eq [string]$r.checkedUtc) { continue }
        $it = @($r.items | Where-Object { $_ -and [string]$_.state -eq 'Missing' -and [string]$_.type -in $types -and [string]$_.family -in @($Rule.families) })
        if (-not $it.Count) { continue }
        $out.Add([pscustomobject]@{ tenantId = [string]$r.tenantId; name = [string]$r.name; checkedUtc = [string]$r.checkedUtc; keys = @($it | ForEach-Object { [string]$_.key }); types = @($it | ForEach-Object { [string]$_.type } | Select-Object -Unique); families = @($it | ForEach-Object { [string]$_.family } | Select-Object -Unique) })
    }
    $out.ToArray()   # items one by one: callers collect them with @()
}

function Invoke-AsoFixRuleTenant {
    <# Runs in a job. Reads the customer again and creates the approved items that are still missing - through the same apply as a manual deployment (restore point, no deletes).
       Conditional Access is never part of it; new Intune policies are created unassigned. Returns outcome rows. #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Keys, [string[]]$Families, [hashtable]$StopFlag, [scriptblock]$OnProgress)
    $types = @(Get-AsoFixRuleTypes); $want = @{}; foreach ($k in @($Keys)) { $want[([string]$k).ToLowerInvariant()] = $true }
    $profile = Get-AsoTenantProfileFromResult $Tenant; if (-not $profile) { $profile = Get-AsoLicenseProfile -Tenant $Tenant }
    $plan = Get-AsoPackagePlan -Tenant $Tenant -Profile $profile -Families @($Families | Where-Object { $_ -ne 'ConditionalAccess' }) -OnlyApplicable $true -CompareContent $false -OnProgress $OnProgress
    $rows = @($plan.Rows | Where-Object { $_ -and [string]$_.State -eq 'Missing' -and [string]$_.Type -in $types -and [string]$_.Family -ne 'ConditionalAccess' -and $want.ContainsKey(("{0}|{1}" -f [string]$_.Type, [string]$_.Name).ToLowerInvariant()) })
    $out = @()
    foreach ($g in @($rows | Group-Object Family)) {
        $out += @(Invoke-AsoCloneApply -Tenant $Tenant -Rows @($g.Group) -Snapshot $plan.Docs[$g.Name] -ExcludeGroupIds @() -PackageCaState 'disabled' -SkipExclusionGroups -StopFlag $StopFlag -OnProgress $OnProgress)
    }
    foreach ($x in $out) { $x | Add-Member -NotePropertyName Tenant -NotePropertyValue ([string]$Tenant.DisplayName) -Force; if (-not $x.PSObject.Properties['TenantId'] -or -not $x.TenantId) { $x | Add-Member -NotePropertyName TenantId -NotePropertyValue ([string]$Tenant.TenantId) -Force } }
    $out
}
