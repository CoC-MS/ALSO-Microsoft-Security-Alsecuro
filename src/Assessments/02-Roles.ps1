# Entra directory roles (active + eligible, direct and via groups / PIM for Groups) and Azure RBAC roles (active + eligible).

function Get-AsoPrincipalKind($Principal) {
    $t = ([string]$Principal.'@odata.type') -replace '#microsoft.graph.', ''
    switch -Wildcard ($t) {
        'user' { if ($Principal.userType -eq 'Guest') { 'Guest' } else { 'User' } }
        'group' { 'Group' }
        'servicePrincipal' { 'ServicePrincipal' }
        default { if ($t) { $t } else { 'Unknown' } }
    }
}

function Get-AsoEntraRoleRows {
    <# Every Entra directory role holder: active and eligible (PIM), direct, via role-assignable groups and via PIM for Groups.
       One row per person (or principal) and role path. Used by the Roles report and by every report that needs to know who is an admin
       (authentication methods, user inventory) - Microsoft's isAdmin flag of the registration report misses eligible and group-based admins. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Res)
    $caBase = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/ca-baseline.json')
    $privTemplates = @($caBase.privilegedRoleTemplateIds)
    $rows = New-Object System.Collections.Generic.List[object]
    $ctx = @{ defs = @(); active = @(); eligible = @(); instances = @(); pimOk = $true }

    Add-AsoSafe $Res 'Role definitions' {
        try { $ctx.defs = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId,isPrivileged') }
        catch { $ctx.defs = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId') }
    }
    $defById = @{}; foreach ($d in $ctx.defs) { $defById[[string]$d.id] = $d }
    $ctx.activeOk = $false
    Add-AsoSafe $Res 'Active role assignments' { $ctx.active = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleAssignments?$expand=principal'); $ctx.activeOk = $true }
    try { $ctx.eligible = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal') }
    catch {
        $firstErr = $_.Exception.Message
        try { $ctx.eligible = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleEligibilitySchedules?$expand=principal') }
        catch { $ctx.pimOk = $false; $Res.Notes.Add("Eligible (PIM) role assignments could not be read - the tenant may lack Entra ID P2 / Governance, or the PIM read permission was not consented. Microsoft said: $(($firstErr -replace '\s+', ' ').Substring(0, [math]::Min(220, $firstErr.Length)))") }
    }
    # Also read the eligibility SCHEDULES (instances only list what is effective right now; schedules also include assignments that start later) and merge.
    if ($ctx.pimOk) {
        try {
            $have = @{}; foreach ($e in $ctx.eligible) { $have["$($e.principalId)|$($e.roleDefinitionId)|$($e.directoryScopeId)"] = $true }
            foreach ($e in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleEligibilitySchedules?$expand=principal')) { $k = "$($e.principalId)|$($e.roleDefinitionId)|$($e.directoryScopeId)"; if (-not $have.ContainsKey($k)) { $have[$k] = $true; $ctx.eligible += $e } }
        } catch { }
    }
    try { $ctx.instances = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleAssignmentScheduleInstances') } catch { }

    $instKey = @{}
    foreach ($i in $ctx.instances) { $instKey["$($i.principalId)|$($i.roleDefinitionId)|$($i.directoryScopeId)"] = $i }

    $groupPrincipals = @{}   # groupId -> list of role names
    $tempMember = @{}; $eligMember = @{}   # groupId|userId of PIM for Groups activations / time-bound memberships
    $addEntra = {
        param($Assignment, [string]$State, $Instance)
        $def = $defById[[string]$Assignment.roleDefinitionId]
        $roleName = if ($def) { $def.displayName } else { [string]$Assignment.roleDefinitionId }
        $isPriv = [bool]($def -and ($def.isPrivileged -or ($privTemplates -contains [string]$def.templateId)))
        $p = $Assignment.principal; $kind = Get-AsoPrincipalKind $p
        $dur = 'Permanent'; $state2 = $State
        if ($State -eq 'Active') {
            $inst = if ($Instance) { $Instance } else { $instKey["$($Assignment.principalId)|$($Assignment.roleDefinitionId)|$($Assignment.directoryScopeId)"] }
            if ($inst) {
                if ($inst.assignmentType -eq 'Activated') { $state2 = 'Active (PIM-activated)'; $dur = if ($inst.endDateTime) { "Until $(([datetime]$inst.endDateTime).ToString('yyyy-MM-dd HH:mm'))" } else { 'Activated' } }
                elseif ($inst.endDateTime) { $dur = "Until $(([datetime]$inst.endDateTime).ToString('yyyy-MM-dd'))"; $state2 = 'Active (time-bound)' }
                else { $state2 = 'Active (permanent)' }
            } else { $state2 = 'Active' }
        } else {
            $dur = if ($Assignment.endDateTime) { "Until $(([datetime]$Assignment.endDateTime).ToString('yyyy-MM-dd'))" } else { 'Permanent eligibility' }
        }
        if ($kind -eq 'Group') { if (-not $groupPrincipals.ContainsKey([string]$Assignment.principalId)) { $groupPrincipals[[string]$Assignment.principalId] = New-Object System.Collections.Generic.List[object] }; $groupPrincipals[[string]$Assignment.principalId].Add(@{ Role = $roleName; State = $State; State2 = $state2; Priv = $isPriv; Scope = [string]$Assignment.directoryScopeId }) }
        $rows.Add([pscustomobject]@{
                Platform = 'Entra ID'; Role = $roleName; Privileged = $isPriv; Principal = [string]$p.displayName; Type = $kind; Upn = [string]$p.userPrincipalName
                State = $state2; Duration = $dur; Via = 'Direct'; Scope = $(if ($Assignment.directoryScopeId -eq '/') { 'Tenant' } else { [string]$Assignment.directoryScopeId })
                Enabled = $(if ($null -ne $p.accountEnabled) { [bool]$p.accountEnabled } else { $null }); PrincipalId = [string]$Assignment.principalId
            })
    }
    foreach ($a in $ctx.active) { & $addEntra $a 'Active' $null }
    foreach ($e in $ctx.eligible) { & $addEntra $e 'Eligible' $null }

    # --- roles assigned to groups: expand members + PIM for Groups ---
    Add-AsoSafe $Res 'Group-assigned roles' {
        $gids = @($groupPrincipals.Keys)
        $nameMap = @{}; foreach ($r in $rows) { if ($r.Type -eq 'Group') { $nameMap[$r.PrincipalId] = $r.Principal } }
        # GDAP: roles held by the PARTNER's security groups ("<group> @( <partner> , <partner>.onmicrosoft.com )"). Their members live in the partner
        # tenant, so the customer tenant cannot list them and PIM for Groups does not apply - shown as partner access, not as a read error.
        $gdapRx = '@\(\s*(?<p>[^,()]+?)\s*,\s*(?<d>[A-Za-z0-9.-]+\.onmicrosoft\.com)\s*\)\s*$'
        $gdap = @($gids | Where-Object { [string]$nameMap[$_] -match $gdapRx })
        if ($gdap.Count) {
            $partners = @($gdap | ForEach-Object { if ([string]$nameMap[$_] -match $gdapRx) { $Matches['p'].Trim() } } | Select-Object -Unique)
            foreach ($r in $rows) { if ($r.Type -eq 'Group' -and $gdap -contains $r.PrincipalId) { $r.Type = 'Partner (GDAP)'; $r.Via = 'Partner: ' + $(if ([string]$r.Principal -match $gdapRx) { $Matches['p'].Trim() } else { 'GDAP' }) } }
            $Res.Notes.Add("$($gdap.Count) role assignment group(s) belong to your partner's GDAP access ($($partners -join ', ')): their members are managed in the partner tenant and cannot be listed from the customer tenant. They are shown as partner access.")
            $gids = @($gids | Where-Object { $gdap -notcontains $_ })
        }
        if ($gids.Count -gt 0) {
            $mem = Invoke-AsoGraphBatch -Tenant $Tenant -Requests @($gids | ForEach-Object { @{ id = "m$_"; url = "/groups/$_/transitiveMembers/microsoft.graph.user?`$select=id,displayName,userPrincipalName,userType,accountEnabled&`$top=100" } })
            foreach ($gid in $gids) {
                $body = $mem["m$gid"]
                if ($null -eq $body) { $Res.Notes.Add("The members of the role-assigned group '$($nameMap[$gid])' could not be read - its admins are missing from this report (needs GroupMember.Read.All)."); continue }
                $memAll = @($body.value); if ($body.'@odata.nextLink') { try { $memAll += @(Invoke-AsoGraph -Tenant $Tenant -Uri ([string]$body.'@odata.nextLink')) } catch { $Res.Notes.Add("Only the first 100 members of '$($nameMap[$gid])' could be read.") } }
                foreach ($u in $memAll) {
                    foreach ($ga in $groupPrincipals[$gid]) {
                        $rows.Add([pscustomobject]@{ Platform = 'Entra ID'; Role = $ga.Role; Privileged = $ga.Priv; Principal = [string]$u.displayName; Type = $(if ($u.userType -eq 'Guest') { 'Guest' } else { 'User' }); Upn = [string]$u.userPrincipalName
                                State = "$(if ($ga.State -eq 'Active' -and $ga.State2 -notin 'Active', 'Active (permanent)') { $ga.State2 } else { $ga.State }) (via group)"; Duration = 'Group membership'; Via = "Group: $($nameMap[$gid])"; Scope = $(if ($ga.Scope -eq '/') { 'Tenant' } else { $ga.Scope }); Enabled = [bool]$u.accountEnabled; PrincipalId = [string]$u.id; GroupId = [string]$gid })
                    }
                }
            }
            # PIM for Groups: eligible / active members & owners of those role-assignable groups
            foreach ($kind in @(@{ P = 'eligibilityScheduleInstances'; S = 'Eligible' }, @{ P = 'assignmentScheduleInstances'; S = 'Active' })) {
                $reqs = @($gids | ForEach-Object { @{ id = "p$_"; url = "/identityGovernance/privilegedAccess/group/$($kind.P)?`$filter=groupId%20eq%20'$_'&`$expand=principal" } })
                try { $pb = Invoke-AsoGraphBatch -Tenant $Tenant -Requests $reqs } catch { $pb = @{}; $Res.Notes.Add('PIM for Groups could not be read (needs Entra ID P2 / Governance and the PIM group read permissions).'); continue }
                if (@($gids | Where-Object { $null -ne $pb["p$_"] }).Count -eq 0) { $Res.Notes.Add("PIM for Groups ($($kind.S.ToLower()) memberships) could not be read for the role-assigned groups - check Entra ID P2 and consent to the PIM group read permissions.") }
                foreach ($gid in $gids) {
                    foreach ($i in @($pb["p$gid"].value)) {
                        if ($kind.S -eq 'Active' -and ([string]$i.assignmentType -eq 'activated' -or $i.endDateTime)) { $tempMember["$gid|$($i.principalId)"] = $true }   # a PIM activation / time-bound membership: not standing access
                        if ($kind.S -eq 'Eligible') { $eligMember["$gid|$($i.principalId)"] = $true }
                        foreach ($ga in $groupPrincipals[$gid]) {
                            $pk = Get-AsoPrincipalKind $i.principal
                            $eff = if ($ga.State -eq 'Active' -and $kind.S -eq 'Active') { 'Active' } else { 'Eligible' }   # an active member of a group whose ROLE is only eligible is still only eligible for the role
                            $rows.Add([pscustomobject]@{ Platform = 'Entra ID'; Role = $ga.Role; Privileged = $ga.Priv; Principal = [string]$i.principal.displayName; Type = $pk; Upn = [string]$i.principal.userPrincipalName
                                    State = "$eff in PIM group ($($i.accessId)$(if ($kind.S -ne $eff) { ", $($kind.S.ToLower()) member" }))"; Duration = $(if ($i.endDateTime) { "Until $(([datetime]$i.endDateTime).ToString('yyyy-MM-dd'))" } else { 'Permanent' }); Via = "PIM group: $($nameMap[$gid])"
                                    Scope = $(if ($ga.Scope -eq '/') { 'Tenant' } else { $ga.Scope }); Enabled = $(if ($null -ne $i.principal.accountEnabled) { [bool]$i.principal.accountEnabled } else { $null }); PrincipalId = [string]$i.principalId; GroupId = [string]$gid })
                        }
                    }
                }
            }
        }
    }
    foreach ($r in $rows) {
        $perm = $r.Privileged -and $r.Type -in 'User', 'Guest' -and (
            ($r.Via -eq 'Direct' -and $r.State -in 'Active (permanent)', 'Active') -or
            ($r.Via -like 'Group:*' -and $r.State -eq 'Active (via group)' -and -not $tempMember["$($r.GroupId)|$($r.PrincipalId)"] -and -not $eligMember["$($r.GroupId)|$($r.PrincipalId)"]))
        $r | Add-Member -NotePropertyName Permanent -NotePropertyValue $(if ($perm) { 'Yes' } else { '' }) -Force
    }
    @{ Rows = $rows; PimOk = $ctx.pimOk; ActiveOk = [bool]$ctx.activeOk; Active = @($ctx.active); Eligible = @($ctx.eligible) }
}

function Invoke-AsoRolesAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $t = $Config.thresholds
    $res = New-AsoResult -Id 'Roles' -Title 'Administrator roles (Entra ID, PIM groups and Azure)' -Tenant $Tenant
    $er = Get-AsoEntraRoleRows -Tenant $Tenant -Res $res; $rows = $er.Rows
    $ctx = @{ pimOk = $er.PimOk; active = @($er.Active); eligible = @($er.Eligible) }

    # --- Azure RBAC ---
    $azRows = New-Object System.Collections.Generic.List[object]
    $czA = Get-AsoCustomer $Tenant.TenantId
    if ($czA -and $czA.AzureCheckedUtc -and [int]$czA.AzureSubCount -eq 0 -and $Tenant.Source -ne 'Demo') { }   # no Azure subscriptions: nothing to read, no note
    elseif (-not (Test-AsoSignedIn -Tenant $Tenant -Client Arm)) {
        $cz = Get-AsoCustomer $Tenant.TenantId
        if (-not ($cz.AzureCheckedUtc -and [int]$cz.AzureSubCount -eq 0)) {
            $res.Notes.Add($(if ([string]$cz.AzureStatus -eq 'Connected' -or [int]$cz.AzureSubCount -gt 0) { "Azure roles were not collected: the customer has $([int]$cz.AzureSubCount) Azure subscription(s), but there is no Azure sign-in for it in ALSecuro (it was not connected yet on this PC, it was forgotten, or Remember sign-ins is off). Press Connect Azure on the Customers page once - it is then remembered - and run this report again." } elseif ([string]$cz.AzureMessage) { 'Azure roles were not collected. ' + [string]$cz.AzureMessage } else { 'Azure roles were not collected: Azure is not connected for this customer yet. Press Connect Azure on the Customers page (one extra Microsoft sign-in) or run the assessment again.' }))
            if ($res.Status -eq 'Completed') { $res.Status = 'Partial' }
        }
    } else {
        Add-AsoSafe $res 'Azure roles' {
            $subs = @(Invoke-AsoArm -Tenant $Tenant -Path '/subscriptions' -ApiVersion '2022-12-01' | Where-Object { $_.state -eq 'Enabled' })
            if ($Tenant.AzureSubscriptionIds -and @($Tenant.AzureSubscriptionIds).Count) { $subs = @($subs | Where-Object { @($Tenant.AzureSubscriptionIds) -contains $_.subscriptionId }) }
            $defNames = @{}
            $raw = New-Object System.Collections.Generic.List[object]
            foreach ($s in $subs) {
                $base = "/subscriptions/$($s.subscriptionId)/providers/Microsoft.Authorization"
                if ($defNames.Count -eq 0) { foreach ($d in @(Invoke-AsoArm -Tenant $Tenant -Path "$base/roleDefinitions" -ApiVersion '2022-04-01')) { $defNames[[string]$d.id.Split('/')[-1]] = $d.properties.roleName } }
                foreach ($kind in @(@{ P = 'roleAssignments'; V = '2022-04-01'; S = 'Active' }, @{ P = 'roleEligibilityScheduleInstances'; V = '2020-10-01'; S = 'Eligible' }, @{ P = 'roleAssignmentScheduleInstances'; V = '2020-10-01'; S = 'ActiveSchedule' })) {
                    try { foreach ($a in @(Invoke-AsoArm -Tenant $Tenant -Path "$base/$($kind.P)" -ApiVersion $kind.V)) { $raw.Add(@{ Sub = $s; A = $a; S = $kind.S }) } }
                    catch {
                        $why = (([string]$_.Exception.Message) -replace '\s+', ' '); if ($why.Length -gt 140) { $why = $why.Substring(0, 140) }
                        switch ($kind.S) {
                            'Eligible' { $res.Notes.Add("Azure PIM eligible roles could not be read for '$($s.displayName)' (needs Reader on the subscription and Azure PIM / Entra ID P2): $why") }
                            'Active' { $res.Notes.Add("Azure role assignments could not be read for '$($s.displayName)' (the signed-in account needs at least Reader on the subscription): $why") }
                            default { $res.Notes.Add("Azure PIM-activated roles could not be read for '$($s.displayName)': $why") }
                        }
                    }
                }
            }
            $res.Notes.Add("Azure roles: read from $($subs.Count) subscription(s) - $(@($raw | Where-Object { $_.S -eq 'Active' }).Count) active and $(@($raw | Where-Object { $_.S -eq 'Eligible' }).Count) eligible (PIM) assignment(s) at subscription level and below.")
            $ids = @($raw | ForEach-Object { [string]$_.A.properties.principalId })
            $names = Get-AsoDirectoryObjectNames -Tenant $Tenant -Ids $ids
            $pimActivated = @{}
            foreach ($r in $raw) { if ($r.S -eq 'ActiveSchedule' -and $r.A.properties.assignmentType -eq 'Activated') { $pimActivated["$($r.A.properties.principalId)|$($r.A.properties.roleDefinitionId)|$($r.A.properties.scope)"] = $true } }
            $seen = @{}
            foreach ($r in $raw) {
                if ($r.S -eq 'ActiveSchedule') { continue }
                $p = $r.A.properties; $rid = [string]$p.roleDefinitionId.Split('/')[-1]
                $roleName = if ($defNames[$rid]) { $defNames[$rid] } else { $rid }
                $pn = $names[[string]$p.principalId]
                $scope = [string]$p.scope
                $level = if ($scope -match '/providers/Microsoft.Management/managementGroups') { 'Management group' } elseif ($scope -match '/providers/') { 'Resource' } elseif ($scope -match '/resourceGroups/') { 'Resource group' } else { 'Subscription' }
                $state = $r.S
                if ($state -eq 'Active' -and $pimActivated["$($p.principalId)|$($p.roleDefinitionId)|$scope"]) { $state = 'Active (PIM-activated)' }
                elseif ($state -eq 'Active') { $state = 'Active (permanent)' }
                $key = "$($r.Sub.subscriptionId)|$state|$($p.principalId)|$rid|$scope"; if ($seen[$key]) { continue }; $seen[$key] = $true
                $azRows.Add([pscustomobject]@{
                        Platform = 'Azure'; Subscription = [string]$r.Sub.displayName; Role = $roleName; Via = 'Direct'; Principal = $(if ($pn) { $pn.Name } else { [string]$p.principalId }); Type = $(if ($pn) { switch ($pn.Type) { 'user' { if ($pn.UserType -eq 'Guest') { 'Guest' } else { 'User' } } 'group' { 'Group' } 'servicePrincipal' { 'ServicePrincipal' } default { [string]$pn.Type } } } else { [string]$p.principalType })
                        Upn = $(if ($pn) { [string]$pn.Upn } else { '' }); State = $state; ScopeLevel = $level; Scope = $scope; Privileged = [bool]($roleName -in 'Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator')
                        PrincipalId = [string]$p.principalId
                    })
            }
            # Groups holding Azure roles: show who is behind them (transitive members + PIM-for-Groups eligible / active members)
            $azGroups = @($azRows | Where-Object { $_.Type -eq 'Group' } | Group-Object PrincipalId)
            if ($azGroups.Count) {
                $gids = @($azGroups | ForEach-Object { $_.Name })
                $mem = @{}; try { $mem = Invoke-AsoGraphBatch -Tenant $Tenant -Requests @($gids | ForEach-Object { @{ id = "m$_"; url = "/groups/$_/transitiveMembers/microsoft.graph.user?`$select=id,displayName,userPrincipalName,userType,accountEnabled&`$top=100" } }) } catch { $res.Notes.Add('Members of groups that hold Azure roles could not be read (Group.Read.All / GroupMember.Read.All).') }
                $pim = @{}
                foreach ($kind in @(@{ P = 'eligibilityScheduleInstances'; S = 'Eligible' }, @{ P = 'assignmentScheduleInstances'; S = 'Active' })) {
                    try { $pim[$kind.S] = Invoke-AsoGraphBatch -Tenant $Tenant -Requests @($gids | ForEach-Object { @{ id = "p$_"; url = "/identityGovernance/privilegedAccess/group/$($kind.P)?`$filter=groupId%20eq%20'$_'&`$expand=principal" } }) }
                    catch { $pim[$kind.S] = @{}; $res.Notes.Add("PIM for Groups ($($kind.S.ToLower()) members of groups that hold Azure roles) could not be read (needs Entra ID P2 and the PIM group read permissions).") }
                }
                $extra = New-Object System.Collections.Generic.List[object]
                $azTemp = @{}; foreach ($gid in $gids) { foreach ($i in @($pim['Active']["p$gid"].value)) { if ([string]$i.assignmentType -eq 'activated' -or $i.endDateTime) { $azTemp["$gid|$($i.principalId)"] = $true } } }   # PIM-activated / time-bound group membership: not standing access
                foreach ($g in $azGroups) {
                    $gid = $g.Name
                    $body = $mem["m$gid"]; $memAll = @($body.value)
                    if ($body -and $body.'@odata.nextLink') { try { $memAll += @(Invoke-AsoGraph -Tenant $Tenant -Uri ([string]$body.'@odata.nextLink')) } catch { $res.Notes.Add("Only the first 100 members of the group '$($g.Group[0].Principal)' (Azure roles) could be read.") } }
                    foreach ($ar in @($g.Group)) {
                        foreach ($u in $memAll) {
                            $st0 = if ($ar.State -like 'Active*' -and $azTemp["$gid|$($u.id)"]) { 'Active (PIM-activated membership)' } else { $ar.State }
                            $extra.Add([pscustomobject]@{ Platform = 'Azure'; Subscription = $ar.Subscription; Role = $ar.Role; Via = "Group: $($ar.Principal)"; Principal = [string]$u.displayName; Type = $(if ($u.userType -eq 'Guest') { 'Guest' } else { 'User' }); Upn = [string]$u.userPrincipalName; State = "$st0 (via group)"; ScopeLevel = $ar.ScopeLevel; Scope = $ar.Scope; Privileged = $ar.Privileged; PrincipalId = [string]$u.id })
                        }
                        foreach ($st in 'Eligible', 'Active') {
                            foreach ($i in @($pim[$st]["p$gid"].value)) {
                                $extra.Add([pscustomobject]@{ Platform = 'Azure'; Subscription = $ar.Subscription; Role = $ar.Role; Via = "PIM group: $($ar.Principal)"; Principal = [string]$i.principal.displayName; Type = (Get-AsoPrincipalKind $i.principal); Upn = [string]$i.principal.userPrincipalName; State = $(if ($ar.State -like 'Active*' -and $st -eq 'Active') { "Active in PIM group ($($i.accessId))" } else { "Eligible in PIM group ($($i.accessId)$(if ($st -eq 'Active') { ', active member' }))" }); ScopeLevel = $ar.ScopeLevel; Scope = $ar.Scope; Privileged = $ar.Privileged; PrincipalId = [string]$i.principalId })
                            }
                        }
                    }
                }
                foreach ($x in $extra) { $azRows.Add($x) }
            }
        }
    }

    # --- KPIs ---
    $entraActive = @($rows | Where-Object { $_.State -like 'Active*' -and $_.Via -eq 'Direct' })
    $ga = @($rows | Where-Object { $_.Role -eq 'Global Administrator' -and $_.Type -in 'User', 'Guest' } | Select-Object -ExpandProperty PrincipalId -Unique)
    $gaActive = @($rows | Where-Object { $_.Role -eq 'Global Administrator' -and $_.State -like 'Active*' -and $_.Type -in 'User', 'Guest' } | Select-Object -ExpandProperty PrincipalId -Unique)
    $permPriv = @($rows | Where-Object { $_.Permanent -eq 'Yes' })   # direct permanent assignments AND permanent membership of a group that holds the role
    $guestRoles = @($rows | Where-Object { $_.Type -eq 'Guest' -and $_.Privileged })
    $spRoles = @($rows | Where-Object { $_.Type -eq 'ServicePrincipal' -and $_.Privileged })
    $disabled = @($rows | Where-Object { $_.Enabled -eq $false -and $_.Privileged })
    $viaGroups = @($rows | Where-Object { $_.Via -ne 'Direct' -and $_.Via -notlike 'Partner:*' })
    $eligible = @($rows | Where-Object { $_.State -like 'Eligible*' })
    $azOwnerPerm = @($azRows | Where-Object { $_.Role -in 'Owner', 'User Access Administrator' -and $_.State -like 'Active (permanent)*' -and $_.Type -in 'User', 'Guest' })

    $res.Kpis.Add((New-AsoKpi 'gaActive' 'Global Administrators (active)' $gaActive.Count $(if ($gaActive.Count -gt [int]$t.maxGlobalAdmins -or $gaActive.Count -lt [int]$t.minGlobalAdmins) { 'bad' } else { 'ok' })))
    $gaEligRows = @($rows | Where-Object { $_.Role -eq 'Global Administrator' -and $_.State -like 'Eligible*' -and $_.Type -in 'User', 'Guest' })
    $gaElig = @($gaEligRows | Select-Object -ExpandProperty PrincipalId -Unique)
    $gaEligGroup = @($gaEligRows | Where-Object { $_.Via -ne 'Direct' } | Select-Object -ExpandProperty PrincipalId -Unique)
    $gaEligDirect = @($gaEligRows | Where-Object { $_.Via -eq 'Direct' } | Select-Object -ExpandProperty PrincipalId -Unique)
    $gaAll = @(@($gaActive) + @($gaElig) | Select-Object -Unique)
    $res.Kpis.Add((New-AsoKpi 'gaEligible' 'Global Administrators (eligible via PIM)' $gaElig.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'gaEligibleDirect' 'Eligible directly' $gaEligDirect.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'gaEligibleViaGroup' 'Eligible via PIM groups' $gaEligGroup.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'gaTotal' 'Global Administrators (active + eligible)' $gaAll.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'entraActive' 'Entra active assignments' $entraActive.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'entraEligible' 'Entra eligible assignments' $eligible.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'permanentPriv' 'Permanent privileged (no PIM)' $permPriv.Count $(if ($permPriv.Count -gt 2) { 'bad' } elseif ($permPriv.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'guestPriv' 'Guests in privileged roles' $guestRoles.Count $(if ($guestRoles.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'spPriv' 'Service principals in privileged roles' $spRoles.Count $(if ($spRoles.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'viaGroups' 'Role assignments via groups / PIM groups' $viaGroups.Count 'info'))
    $gdapRows = @($rows | Where-Object { $_.Via -like 'Partner:*' }); if ($gdapRows.Count) { $res.Kpis.Add((New-AsoKpi 'partnerGdap' 'Roles held by the partner (GDAP)' $gdapRows.Count 'info')) }
    $res.Notes.Add("Read $($eligible.Count) eligible (PIM) role assignment(s), including $($gaElig.Count) Global Administrator(s) ($($gaEligDirect.Count) direct, $($gaEligGroup.Count) via PIM groups).")
    $res.Kpis.Add((New-AsoKpi 'azureActive' 'Azure active role assignments' @($azRows | Where-Object { $_.State -like 'Active*' }).Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'azureEligible' 'Azure eligible role assignments' @($azRows | Where-Object { $_.State -like 'Eligible*' }).Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'azureViaGroup' 'Azure roles held via groups / PIM groups' @($azRows | Where-Object { $_.Via -ne 'Direct' }).Count 'info'))
    # people (unique users / guests, directly or through a group / PIM group) in PRIVILEGED roles - the four dashboard boxes
    $pkey = { param($x) if ($x.PrincipalId) { [string]$x.PrincipalId } elseif ($x.Upn) { [string]$x.Upn } else { [string]$x.Principal } }
    $azPrivRoles = 'Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator'
    $ppl = { param($set, $st) @($set | Where-Object { $_.Type -in 'User', 'Guest' -and $_.State -like "$st*" } | ForEach-Object { & $pkey $_ } | Where-Object { $_ } | Select-Object -Unique).Count }
    $entraPriv = @($rows | Where-Object { $_.Privileged }); $azPriv = @($azRows | Where-Object { $_.Privileged -or $_.Role -in $azPrivRoles })
    $res.Kpis.Add((New-AsoKpi 'entraActivePrivPeople' 'People with active privileged Entra roles' (& $ppl $entraPriv 'Active') 'info'))
    $res.Kpis.Add((New-AsoKpi 'entraEligiblePrivPeople' 'People with eligible privileged Entra roles (PIM)' (& $ppl $entraPriv 'Eligible') 'info'))
    $res.Kpis.Add((New-AsoKpi 'azureActivePrivPeople' 'People with active privileged Azure roles' (& $ppl $azPriv 'Active') 'info'))
    $res.Kpis.Add((New-AsoKpi 'azureEligiblePrivPeople' 'People with eligible privileged Azure roles (PIM)' (& $ppl $azPriv 'Eligible') 'info'))
    $res.Kpis.Add((New-AsoKpi 'azureStandingOwner' 'Azure standing Owner / UAA (users)' $azOwnerPerm.Count $(if ($azOwnerPerm.Count -gt 2) { 'bad' } elseif ($azOwnerPerm.Count) { 'warn' } else { 'ok' })))

    if ($gaActive.Count -gt [int]$t.maxGlobalAdmins) { $res.Findings.Add((New-AsoFinding -Severity High -Title "Too many Global Administrators ($($gaActive.Count))" -Count $gaActive.Count -Recommendation "Reduce to at most $($t.maxGlobalAdmins); use least-privileged roles and PIM.")) }
    if ($gaActive.Count -lt [int]$t.minGlobalAdmins) { $res.Findings.Add((New-AsoFinding -Severity High -Title "Fewer than $($t.minGlobalAdmins) Global Administrators" -Count $gaActive.Count -Recommendation 'Ensure redundancy and emergency access accounts.')) }
    if ($ctx.pimOk) { $res.Findings.Add((New-AsoFinding -Severity Info -Title "Global Administrators: $($gaActive.Count) active, $($gaElig.Count) eligible via PIM ($($gaEligDirect.Count) direct, $($gaEligGroup.Count) via PIM groups)" -Detail ((@($gaEligRows | Select-Object -ExpandProperty Upn -Unique | Select-Object -First 10)) -join ', ') -Count $gaAll.Count -Recommendation 'Eligible admins can elevate themselves: review them like active admins and require MFA, justification and approval on activation.')) }
    if ($permPriv.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Privileged roles assigned permanently (not eligible via PIM)' -Count $permPriv.Count -Recommendation 'Convert to eligible assignments with approval / MFA on activation.')) }
    if ($guestRoles.Count) { $res.Findings.Add((New-AsoFinding -Severity Critical -Title 'Guest accounts hold privileged roles' -Count $guestRoles.Count -Recommendation 'Remove guest admins or replace with managed internal admin accounts.')) }
    if ($disabled.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Disabled accounts still hold privileged roles' -Count $disabled.Count -Recommendation 'Remove role assignments from disabled accounts.')) }
    if ($spRoles.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Service principals hold privileged Entra roles' -Count $spRoles.Count -Recommendation 'Validate each workload identity needs the role; prefer scoped Graph application permissions.')) }
    if ($azOwnerPerm.Count -gt 2) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Standing Owner / User Access Administrator on Azure' -Count $azOwnerPerm.Count -Recommendation 'Use PIM eligible assignments for Azure roles.')) }

    $gaRows = @($rows | Where-Object { $_.Role -eq 'Global Administrator' -and $_.Type -in 'User', 'Guest' } | Sort-Object @{e = { if ($_.State -like 'Eligible*') { 1 } else { 0 } } }, Principal | ForEach-Object { [pscustomobject]@{ Principal = $_.Principal; Upn = $_.Upn; Type = $_.Type; Access = $_.State; Via = $_.Via; Duration = $_.Duration; Enabled = $_.Enabled } })
    $res.Tables.Add((New-AsoTable 'globaladmins' 'Global Administrators (active and eligible, direct and via PIM groups)' @((New-AsoCol Principal 'Administrator'), (New-AsoCol Upn 'UPN'), (New-AsoCol Type 'Type' badge), (New-AsoCol Access 'Access'), (New-AsoCol Via 'Assigned via'), (New-AsoCol Duration 'Duration'), (New-AsoCol Enabled 'Account enabled')) $gaRows))
    $res.Tables.Add((New-AsoTable 'entra' 'Entra ID roles (active, eligible, via groups)' @(
                (New-AsoCol Role 'Role'), (New-AsoCol Privileged 'Privileged'), (New-AsoCol Principal 'Principal'), (New-AsoCol Type 'Type' badge), (New-AsoCol Upn 'UPN'), (New-AsoCol State 'State'), (New-AsoCol Duration 'Duration'),
                (New-AsoCol Via 'Assigned via'), (New-AsoCol Permanent 'Standing (no PIM)'), (New-AsoCol Scope 'Scope'), (New-AsoCol Enabled 'Account enabled')
            ) @($rows | Sort-Object @{e = { -not $_.Privileged } }, Role, Principal)))
    $res.Tables.Add((New-AsoTable 'azure' 'Azure roles (active and eligible)' @(
                (New-AsoCol Subscription 'Subscription'), (New-AsoCol Role 'Role'), (New-AsoCol Privileged 'Privileged'), (New-AsoCol Principal 'Principal'), (New-AsoCol Type 'Type' badge), (New-AsoCol Upn 'UPN'),
                (New-AsoCol State 'State'), (New-AsoCol Via 'Via'), (New-AsoCol ScopeLevel 'Scope level'), (New-AsoCol Scope 'Scope')
            ) @($azRows | Sort-Object Subscription, @{e = { -not $_.Privileged } }, Role)))

    # PIM role settings of the most privileged roles (activation duration, MFA / authentication context, approval, justification, alerts)
    if ($ctx.pimOk) {
        if (@(Get-AsoMissingScopes -Tenant $Tenant -Needed @('RoleManagementPolicy.Read.Directory')).Count) { $res.Notes.Add('PIM role settings are shown once the permission "RoleManagementPolicy.Read.Directory" is approved (it is requested by Policy compare or the PIM settings in Tenant-wide settings).') }
        else {
            $pimRows = New-Object System.Collections.Generic.List[object]
            Add-AsoSafe $res 'PIM role settings' {
                foreach ($pr in @(Get-AsoPimRoles)) {
                    $pid1 = Get-AsoPimPolicyId $Tenant ([string]$pr.id); if (-not $pid1) { continue }
                    $pol = Invoke-AsoGraph -Tenant $Tenant -Uri "/policies/roleManagementPolicies/$($pid1)?`$expand=rules"
                    $r = @{}; foreach ($x in @($pol.rules)) { if ($x.id) { $r[[string]$x.id] = $x } }
                    $en = @($r['Enablement_EndUser_Assignment'].enabledRules); $ac = $r['AuthenticationContext_EndUser_Assignment']; $ap = $r['Approval_EndUser_Assignment']; $ex = $r['Expiration_EndUser_Assignment']; $el = $r['Expiration_Admin_Eligibility']; $nt = $r['Notification_Admin_EndUser_Assignment']
                    $dur = [string]$ex.maximumDuration; $h = $null; if ($dur -match '^P(?:(\d+)D)?T?(?:(\d+)H)?(?:(\d+)M)?$') { $h = [int]$Matches[1] * 24 + [int]$Matches[2] + [math]::Round([int]$Matches[3] / 60, 1) }
                    $mfa = if ($ac -and $ac.isEnabled) { "Authentication context $($ac.claimValue)" } elseif ($en -contains 'MultiFactorAuthentication') { 'MFA' } else { 'None' }
                    $appr = [bool]($ap -and $ap.setting -and $ap.setting.isApprovalRequired)
                    $gaps = @(); if ($mfa -eq 'None') { $gaps += 'no MFA on activation' }; if ($null -ne $h -and $h -gt 8) { $gaps += 'activation longer than 8 h' }; if (-not ($en -contains 'Justification')) { $gaps += 'no justification' }
                    if ($pr.name -eq 'Global Administrator' -and -not $appr) { $gaps += 'no approval' }
                    $pimRows.Add([pscustomobject]@{ Role = [string]$pr.name; MaxActivation = $(if ($null -ne $h) { "$h h" } else { $dur }); OnActivation = $mfa; Justification = $(if ($en -contains 'Justification') { 'Yes' } else { 'No' }); Ticket = $(if ($en -contains 'Ticketing') { 'Yes' } else { 'No' })
                            Approval = $(if ($appr) { 'Yes' } else { 'No' }); EligibleExpires = $(if ($el -and $el.isExpirationRequired) { [string]$el.maximumDuration } else { 'Never' }); AlertTo = $(if ($nt) { (@(@($(if ($nt.isDefaultRecipientsEnabled) { 'Default admins' })) + @($nt.notificationRecipients)) | Where-Object { $_ }) -join ', ' } else { '' })
                            Status = $(if ($gaps.Count) { 'Gap' } else { 'OK' }); Gaps = ($gaps -join ', ') })
                }
            }
            $pimGaps = @($pimRows | Where-Object { $_.Status -eq 'Gap' })
            if ($pimRows.Count) {
                $res.Kpis.Add((New-AsoKpi 'pimSettingGaps' 'Privileged roles with weak PIM settings' $pimGaps.Count $(if ($pimGaps.Count) { 'warn' } else { 'ok' })))
                if ($pimGaps.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'PIM activation settings below the recommendation for privileged roles' -Detail ((@($pimGaps | ForEach-Object { "$($_.Role): $($_.Gaps)" })) -join '; ') -Count $pimGaps.Count -Recommendation 'Require MFA (or an authentication context), justification and at most 8 hours for activation; require approval for Global Administrator.' -Key 'pimSettings')) }
                $res.Tables.Add((New-AsoTable 'pimsettings' 'PIM settings of privileged roles' @((New-AsoCol Role 'Role'), (New-AsoCol Status 'Status' badge), (New-AsoCol MaxActivation 'Max activation'), (New-AsoCol OnActivation 'On activation requires'), (New-AsoCol Justification 'Justification'), (New-AsoCol Ticket 'Ticket'), (New-AsoCol Approval 'Approval'), (New-AsoCol EligibleExpires 'Eligible assignment expires'), (New-AsoCol AlertTo 'Activation alert to'), (New-AsoCol Gaps 'Gaps')) $pimRows.ToArray()))
            }
        }
    }
    # custom Entra roles and who has them
    Add-AsoSafe $res 'Custom roles' {
        $cr = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleDefinitions?$filter=isBuiltIn eq false&$select=id,displayName,description,isEnabled,isBuiltIn,rolePermissions' | Where-Object { $_ -and $_.isBuiltIn -eq $false })
        if ($cr.Count) {
            $res.Tables.Add((New-AsoTable 'customroles' 'Custom Entra ID roles' @((New-AsoCol Role 'Role'), (New-AsoCol Enabled 'Enabled'), (New-AsoCol Assigned 'Assignments' number), (New-AsoCol Permissions 'Permissions'), (New-AsoCol Description 'Description')) @(
                        $cr | ForEach-Object { $id = [string]$_.id; [pscustomobject]@{ Role = [string]$_.displayName; Enabled = $(if ($_.isEnabled -eq $false) { 'No' } else { 'Yes' }); Assigned = @(@($ctx.active) + @($ctx.eligible) | Where-Object { [string]$_.roleDefinitionId -eq $id }).Count; Permissions = (@(@($_.rolePermissions) | ForEach-Object { @($_.allowedResourceActions) } | Select-Object -First 25) -join ', '); Description = [string]$_.description } } | Sort-Object Role)))
        }
        $res.Kpis.Add((New-AsoKpi 'customRoles' 'Custom Entra ID roles' $cr.Count 'info'))
    }
    $res
}
