#Requires -Version 5.1

function Invoke-AccessIdentityCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Access & Identity'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $ownerRoleGuid = '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
    $contributorRoleGuid = 'b24988ac-6180-42a0-ab88-20f7382dd24c'
    $uaaRoleGuid = '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
    $rbacAdminRoleGuid = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'
    $roleNameLookup = @{
        $ownerRoleGuid       = 'Owner'
        $contributorRoleGuid = 'Contributor'
        $uaaRoleGuid         = 'User Access Administrator'
        $rbacAdminRoleGuid   = 'RBAC Administrator'
    }
    $subScope = "/subscriptions/$subId"

    $breakGlassSet = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    if ($cfg.thresholds.breakGlassPrincipalIds) {
        foreach ($bg in @($cfg.thresholds.breakGlassPrincipalIds)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$bg)) {
                [void]$breakGlassSet.Add(([string]$bg).Trim())
            }
        }
    }

    $needIam01 = Test-ControlSelected -ControlId 'IAM-01' -Area $area -Context $Context
    $needIam02 = Test-ControlSelected -ControlId 'IAM-02' -Area $area -Context $Context
    $needIam03 = Test-ControlSelected -ControlId 'IAM-03' -Area $area -Context $Context
    $needIam04 = Test-ControlSelected -ControlId 'IAM-04' -Area $area -Context $Context
    $needIam05 = Test-ControlSelected -ControlId 'IAM-05' -Area $area -Context $Context
    $needIam06 = Test-ControlSelected -ControlId 'IAM-06' -Area $area -Context $Context
    $needIam07 = Test-ControlSelected -ControlId 'IAM-07' -Area $area -Context $Context

    $roleAssignments = $null
    $roleAssignmentsErr = $null
    if ($needIam01 -or $needIam03 -or $needIam06) {
        try {
            $raPath = "/subscriptions/$subId/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()"
            $roleAssignments = Invoke-ArmRestGet -Path $raPath -Paginate
        } catch {
            $roleAssignmentsErr = $_.Exception.Message
        }
    }

    # IAM-01: Subscription Owner count with principal-type breakdown & break-glass exclusion
    if ($needIam01) {
        $minOwners = [int]$cfg.thresholds.minSubscriptionOwners
        $maxOwners = [int]$cfg.thresholds.maxSubscriptionOwners

        if ($roleAssignmentsErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-01' -Area $area -ControlName 'Subscription Owner count within baseline threshold' `
                -Severity 'High' -Status 'Error' `
                -CurrentValue "Failed to read role assignments: $roleAssignmentsErr" `
                -ExpectedValue "$minOwners-$maxOwners Owners (excluding break-glass)" `
                -RemediationHint 'Ensure the auditing identity has Reader permissions on subscription RBAC assignments.'))
        } else {
            $allOwners = @($roleAssignments | Where-Object {
                $_.properties.roleDefinitionId -and ($_.properties.roleDefinitionId -imatch "$ownerRoleGuid$")
            })

            $excludedBreakGlass = @($allOwners | Where-Object {
                $_.properties.principalId -and $breakGlassSet.Contains([string]$_.properties.principalId)
            })
            $countedOwners = @($allOwners | Where-Object {
                -not ($_.properties.principalId -and $breakGlassSet.Contains([string]$_.properties.principalId))
            })

            $userOwners  = @($countedOwners | Where-Object { $_.properties.principalType -ieq 'User' }).Count
            $groupOwners = @($countedOwners | Where-Object { $_.properties.principalType -ieq 'Group' }).Count
            $spOwners    = @($countedOwners | Where-Object { $_.properties.principalType -ieq 'ServicePrincipal' }).Count
            $otherOwners = $countedOwners.Count - ($userOwners + $groupOwners + $spOwners)
            $directCount = @($countedOwners | Where-Object { $_.properties.scope -ieq $subScope }).Count
            $inheritedCount = $countedOwners.Count - $directCount

            $totalCounted = $countedOwners.Count
            $isCompliant = ($totalCounted -ge $minOwners -and $totalCounted -le $maxOwners)

            $breakdown = "Users: $userOwners, Groups: $groupOwners, ServicePrincipals: $spOwners"
            if ($otherOwners -gt 0) { $breakdown += ", Other: $otherOwners" }
            $bgNote = if ($excludedBreakGlass.Count -gt 0) { "; excluded break-glass: $($excludedBreakGlass.Count)" } else { '' }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-01' -Area $area -ControlName 'Subscription Owner count within baseline threshold' `
                -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -CurrentValue "$totalCounted Owner(s) [$breakdown] ($directCount direct, $inheritedCount inherited$bgNote)" `
                -ExpectedValue "Between $minOwners and $maxOwners Owners (excluding break-glass)" `
                -RemediationHint 'Maintain 2-3 Owners for continuity; move excess Owners to least-privilege roles or PIM Eligible. Configure breakGlassPrincipalIds in baseline.json for emergency accounts.'))
        }
    }

    # IAM-02: No custom RBAC roles with exact or near-wildcard permissions
    if ($needIam02) {
        $disallowedPatterns = if ($cfg.thresholds.disallowedWildcardActions) {
            @($cfg.thresholds.disallowedWildcardActions | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() })
        } else {
            @('*', '*/*', '*/write', '*/delete', 'microsoft.authorization/*', 'microsoft.authorization/*/write', 'microsoft.authorization/*/delete')
        }

        try {
            $rdPath = "/subscriptions/$subId/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01&`$filter=type eq 'CustomRole'"
            $customRoles = Invoke-ArmRestGet -Path $rdPath -Paginate
            $scopedCustomRoles = @($customRoles | Where-Object {
                $scopes = @($_.properties.assignableScopes)
                $match = $false
                foreach ($s in $scopes) {
                    if ($s -eq '/' -or $s -ieq $subScope -or ($s -like "$subScope/*") -or ($s -like '/providers/Microsoft.Management/managementGroups/*')) {
                        $match = $true
                        break
                    }
                }
                $match
            })

            if ($scopedCustomRoles.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-02' -Area $area -ControlName 'No custom RBAC roles with wildcard permissions' `
                    -Severity 'High' -Status 'NotApplicable' `
                    -ResourceType 'Microsoft.Authorization/roleDefinitions' `
                    -CurrentValue '0 custom roles found' `
                    -ExpectedValue 'No custom roles granting wildcard or broad write/auth actions' `
                    -RemediationHint 'No custom roles defined at this subscription scope.'))
            } else {
                $flaggedRoles = New-Object System.Collections.Generic.List[object]
                foreach ($role in $scopedCustomRoles) {
                    $matchedActions = New-Object System.Collections.Generic.List[string]
                    foreach ($perm in @($role.properties.permissions)) {
                        $allActs = @($perm.actions) + @($perm.dataActions)
                        foreach ($act in $allActs) {
                            if ([string]::IsNullOrWhiteSpace([string]$act)) { continue }
                            $norm = ([string]$act).Trim().ToLowerInvariant()
                            if ($disallowedPatterns -contains $norm) {
                                $matchedActions.Add([string]$act)
                            }
                        }
                    }
                    if ($matchedActions.Count -gt 0) {
                        $flaggedRoles.Add([PSCustomObject]@{
                            Role    = $role
                            Matches = @($matchedActions | Select-Object -Unique)
                        })
                    }
                }

                if ($flaggedRoles.Count -eq 0) {
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'IAM-02' -Area $area -ControlName 'No custom RBAC roles with wildcard permissions' `
                        -Severity 'High' -Status 'Compliant' `
                        -ResourceType 'Microsoft.Authorization/roleDefinitions' `
                        -CurrentValue "$($scopedCustomRoles.Count) custom role(s) checked; none grant disallowed wildcard actions" `
                        -ExpectedValue 'Explicit least-privilege actions only' `
                        -RemediationHint 'Continue following least-privilege permissions for custom roles.'))
                } else {
                    foreach ($item in $flaggedRoles) {
                        $wRole = $item.Role
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'IAM-02' -Area $area -ControlName 'No custom RBAC roles with wildcard permissions' `
                            -Severity 'High' -Status 'NonCompliant' `
                            -ResourceName $wRole.properties.roleName `
                            -ResourceType 'Microsoft.Authorization/roleDefinitions' `
                            -ResourceId $wRole.id `
                            -CurrentValue "Custom role '$($wRole.properties.roleName)' grants broad wildcard action(s): $($item.Matches -join ', ')" `
                            -ExpectedValue 'Explicit least-privilege actions only (no *, */*, */write, Microsoft.Authorization/*)' `
                            -RemediationHint 'Replace wildcard actions in the custom role definition with explicit resource provider operations.'))
                    }
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-02' -Area $area -ControlName 'No custom RBAC roles with wildcard permissions' `
                -Severity 'High' -Status 'Error' `
                -CurrentValue "Failed to query custom role definitions: $($_.Exception.Message)" `
                -ExpectedValue 'No custom roles granting wildcard actions' `
                -RemediationHint 'Verify Reader permissions on Microsoft.Authorization/roleDefinitions.'))
        }
    }

    # IAM-03: No Guest accounts assigned Owner or Contributor (direct User, transitive Group members, and PIM Eligible)
    if ($needIam03) {
        if ($roleAssignmentsErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                -Severity 'High' -Status 'Error' `
                -CurrentValue "Failed to read role assignments: $roleAssignmentsErr" `
                -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                -RemediationHint 'Verify Reader permissions on subscription RBAC assignments.'))
        } else {
            $userSources  = @{}
            $groupSources = @{}

            $addPrincipal = {
                param([hashtable]$TargetMap, [string]$Id, [string]$SourceLabel)
                if ([string]::IsNullOrWhiteSpace($Id)) { return }
                if (-not $TargetMap.ContainsKey($Id)) {
                    $TargetMap[$Id] = New-Object System.Collections.Generic.List[string]
                }
                if (-not $TargetMap[$Id].Contains($SourceLabel)) {
                    $TargetMap[$Id].Add($SourceLabel)
                }
            }

            foreach ($ra in @($roleAssignments)) {
                $rp = $ra.properties
                if (-not $rp -or -not $rp.roleDefinitionId) { continue }
                $rGuid = (($rp.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                if ($rGuid -ne $ownerRoleGuid -and $rGuid -ne $contributorRoleGuid) { continue }
                $rLabel = $roleNameLookup[$rGuid]
                if ($rp.principalType -ieq 'User') {
                    & $addPrincipal $userSources ([string]$rp.principalId) "Direct $rLabel"
                } elseif ($rp.principalType -ieq 'Group') {
                    & $addPrincipal $groupSources ([string]$rp.principalId) "Group $rLabel"
                }
            }

            # Best-effort inspection of PIM Eligible Owner/Contributor assignments
            $pimNote = ''
            try {
                $eligPath = "/subscriptions/$subId/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01&`$filter=atScope()"
                $eligList = Invoke-ArmRestGet -Path $eligPath -Paginate
                foreach ($el in @($eligList)) {
                    $ep = $el.properties
                    if (-not $ep -or -not $ep.roleDefinitionId) { continue }
                    $rGuid = (($ep.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                    if ($rGuid -ne $ownerRoleGuid -and $rGuid -ne $contributorRoleGuid) { continue }
                    $rLabel = $roleNameLookup[$rGuid]
                    if ($ep.principalType -ieq 'User') {
                        & $addPrincipal $userSources ([string]$ep.principalId) "PIM-Eligible $rLabel"
                    } elseif ($ep.principalType -ieq 'Group') {
                        & $addPrincipal $groupSources ([string]$ep.principalId) "PIM-Eligible Group $rLabel"
                    }
                }
            } catch {
                $pimNote = '; PIM eligibility schedules unreadable'
            }

            if ($userSources.Count -eq 0 -and $groupSources.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                    -Severity 'High' -Status 'Compliant' `
                    -CurrentValue "0 User or Group assignments to Owner/Contributor at subscription scope$pimNote" `
                    -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                    -RemediationHint 'No action needed.'))
            } else {
                $graphToken = $null
                $graphError = $null
                try {
                    $graphToken = Get-CachedGraphToken
                } catch {
                    $graphError = $_.Exception.Message
                }

                if (-not $graphToken) {
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                        -Severity 'High' -Status 'Manual' `
                        -CurrentValue "Found $($userSources.Count) User(s) and $($groupSources.Count) Group(s) with Owner/Contributor; Graph token unavailable ($graphError)$pimNote" `
                        -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                        -RemediationHint 'Grant Entra Directory.Read.All (or manually inspect Users and Group members with Owner/Contributor in Entra ID).'))
                } else {
                    $guestsFound      = New-Object System.Collections.Generic.List[string]
                    $unresolvedUsers  = New-Object System.Collections.Generic.List[string]
                    $unresolvedGroups = New-Object System.Collections.Generic.List[string]
                    $checkedUsers     = 0
                    $checkedGroups    = 0

                    foreach ($principalId in $userSources.Keys) {
                        try {
                            $u = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/users/${principalId}?`$select=id,userPrincipalName,userType" -AccessToken $graphToken
                            $checkedUsers++
                            if ($u.userType -ieq 'Guest' -or ($u.userPrincipalName -like '*#EXT#*')) {
                                $via = ($userSources[$principalId] -join ', ')
                                $guestsFound.Add("$($u.userPrincipalName) [$via]")
                            }
                        } catch {
                            $unresolvedUsers.Add($principalId)
                        }
                    }

                    foreach ($grpId in $groupSources.Keys) {
                        try {
                            $members = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/groups/${grpId}/transitiveMembers/microsoft.graph.user?`$select=id,userPrincipalName,userType" -AccessToken $graphToken -Paginate -MaxPages 5
                            $checkedGroups++
                            foreach ($m in @($members)) {
                                if ($m.userType -ieq 'Guest' -or ($m.userPrincipalName -like '*#EXT#*')) {
                                    $via = ($groupSources[$grpId] -join ', ')
                                    $guestsFound.Add("$($m.userPrincipalName) [$via via group $grpId]")
                                }
                            }
                        } catch {
                            $unresolvedGroups.Add($grpId)
                        }
                    }

                    $uniqueGuests = @($guestsFound | Select-Object -Unique)
                    if ($uniqueGuests.Count -gt 0) {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                            -Severity 'High' -Status 'NonCompliant' `
                            -CurrentValue "Guest user(s) with Owner/Contributor: $($uniqueGuests -join '; ')$pimNote" `
                            -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                            -RemediationHint 'Remove external Guest accounts from Owner/Contributor roles and privileged Entra groups; use Azure Lighthouse or least-privilege RG scopes instead.'))
                    } elseif ($unresolvedUsers.Count -gt 0 -or $unresolvedGroups.Count -gt 0) {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                            -Severity 'High' -Status 'Manual' `
                            -CurrentValue "Resolved $checkedUsers user(s) & $checkedGroups group(s), but $($unresolvedUsers.Count) user(s) and $($unresolvedGroups.Count) group(s) could not be queried in Graph$pimNote" `
                            -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                            -RemediationHint 'Verify Entra Directory.Read.All permissions or manually verify remaining principals in Entra ID.'))
                    } else {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                            -Severity 'High' -Status 'Compliant' `
                            -CurrentValue "Checked $checkedUsers direct/PIM user(s) and $checkedGroups privileged group(s); 0 Guest accounts found$pimNote" `
                            -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                            -RemediationHint 'No action needed.'))
                    }
                }
            }
        }
    }

    # IAM-04: Key Vaults use Azure RBAC authorization
    if ($needIam04) {
        try {
            $kvQuery = @"
Resources
| where type =~ 'microsoft.keyvault/vaults'
| project id, name, resourceGroup, type, tags, enableRbac = properties.enableRbacAuthorization
"@
            $vaults = Invoke-ArgQuery -Query $kvQuery -SubscriptionId $subId
            $vaults = @($vaults | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($vaults.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-04' -Area $area -ControlName 'Key Vault uses Azure RBAC permission model' `
                    -Severity 'Medium' -Status 'NotApplicable' `
                    -ResourceType 'microsoft.keyvault/vaults' `
                    -CurrentValue '0 Key Vaults found in scope' `
                    -ExpectedValue 'enableRbacAuthorization = true' `
                    -RemediationHint 'No Key Vaults to evaluate.'))
            } else {
                foreach ($kv in $vaults) {
                    $rbacEnabled = ($kv.enableRbac -eq $true)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'IAM-04' -Area $area -ControlName 'Key Vault uses Azure RBAC permission model' `
                        -Severity 'Medium' -Status $(if ($rbacEnabled) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                        -CurrentValue $(if ($rbacEnabled) { 'Azure RBAC enabled' } else { 'Vault Access Policies (legacy)' }) `
                        -ExpectedValue 'Azure RBAC enabled (enableRbacAuthorization = true)' `
                        -RemediationHint 'Migrate existing Access Policies to equivalent Key Vault RBAC roles before enabling RBAC authorization.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-04' -Area $area -ControlName 'Key Vault uses Azure RBAC permission model' `
                -Severity 'Medium' -Status 'Error' `
                -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'enableRbacAuthorization = true' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # IAM-05: Privileged RBAC roles activated via PIM (no standing permanent human access; excludes configured break-glass)
    if ($needIam05) {
        $monitoredGuids = if ($cfg.thresholds.pimMonitoredRoleDefinitionIds) {
            @($cfg.thresholds.pimMonitoredRoleDefinitionIds | ForEach-Object { ([string]$_).ToLowerInvariant() })
        } else {
            @($ownerRoleGuid, $contributorRoleGuid, $uaaRoleGuid, $rbacAdminRoleGuid)
        }
        $maxStanding = if ($null -ne $cfg.thresholds.maxStandingPrivilegedAssignments) {
            [int]$cfg.thresholds.maxStandingPrivilegedAssignments
        } else { 0 }

        try {
            $activeSchedPath   = "/subscriptions/$subId/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01&`$filter=atScope()"
            $eligibleSchedPath = "/subscriptions/$subId/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01&`$filter=atScope()"

            $activeSchedules   = Invoke-ArmRestGet -Path $activeSchedPath -Paginate
            $eligibleSchedules = Invoke-ArmRestGet -Path $eligibleSchedPath -Paginate

            $pimEligibleCount  = 0
            $pimActivatedCount = 0
            $standingPermanent = New-Object System.Collections.Generic.List[string]
            $spPermanentCount  = 0
            $bgExcludedCount   = 0

            foreach ($elig in @($eligibleSchedules)) {
                $ep = $elig.properties
                if (-not $ep -or -not $ep.roleDefinitionId) { continue }
                $rGuid = (($ep.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                if ($monitoredGuids -contains $rGuid) {
                    $pimEligibleCount++
                }
            }

            foreach ($act in @($activeSchedules)) {
                $ap = $act.properties
                if (-not $ap -or -not $ap.roleDefinitionId) { continue }
                $rGuid = (($ap.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                if (-not ($monitoredGuids -contains $rGuid)) { continue }

                if ($ap.principalId -and $breakGlassSet.Contains([string]$ap.principalId)) {
                    $bgExcludedCount++
                    continue
                }

                $rLabel = if ($roleNameLookup.ContainsKey($rGuid)) { $roleNameLookup[$rGuid] } else { $rGuid }
                $pType  = [string]$ap.principalType

                $isPimOrTimeBound = ($ap.assignmentType -ieq 'Activated') -or
                                    (-not [string]::IsNullOrWhiteSpace([string]$ap.linkedRoleEligibilityScheduleInstanceId)) -or
                                    (-not [string]::IsNullOrWhiteSpace([string]$ap.endDateTime))

                if ($isPimOrTimeBound) {
                    $pimActivatedCount++
                } elseif ($pType -ieq 'ServicePrincipal') {
                    $spPermanentCount++
                } else {
                    $standingPermanent.Add("$rLabel ($pType)")
                }
            }

            $standingCount = $standingPermanent.Count
            $roleBreakdown = ''
            if ($standingCount -gt 0) {
                $grouped = $standingPermanent | Group-Object | ForEach-Object { "$($_.Count)x $($_.Name)" }
                $roleBreakdown = " [$($grouped -join ', ')]"
            }

            $isCompliant = ($standingCount -le $maxStanding)
            $currVal = "Standing permanent human assignments: $standingCount$roleBreakdown; PIM-eligible: $pimEligibleCount; PIM-activated/time-bound: $pimActivatedCount"
            if ($bgExcludedCount -gt 0) { $currVal += "; break-glass excluded: $bgExcludedCount" }
            if ($spPermanentCount -gt 0) { $currVal += "; ServicePrincipal standing (info): $spPermanentCount" }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-05' -Area $area -ControlName 'Privileged RBAC roles activated via PIM (no standing permanent access)' `
                -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -ResourceType 'Microsoft.Authorization/roleAssignmentScheduleInstances' `
                -CurrentValue $currVal `
                -ExpectedValue "<= $maxStanding standing permanent privileged User/Group assignments; use PIM Eligible + JIT activation" `
                -RemediationHint 'Convert permanent Owner/Contributor/User Access Administrator assignments to PIM Eligible roles requiring MFA and time-bound activation (requires Entra ID P2).'))
        } catch {
            $errMsg = $_.Exception.Message
            $isPermIssue = ($errMsg -match 'HTTP 403|AuthorizationFailed|Forbidden')
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-05' -Area $area -ControlName 'Privileged RBAC roles activated via PIM (no standing permanent access)' `
                -Severity 'High' -Status $(if ($isPermIssue) { 'Manual' } else { 'Error' }) `
                -ResourceType 'Microsoft.Authorization/roleAssignmentScheduleInstances' `
                -CurrentValue "Could not query PIM schedule instances: $errMsg" `
                -ExpectedValue 'Privileged RBAC roles managed via PIM Eligible assignments' `
                -RemediationHint 'Verify Reader permissions on roleAssignmentScheduleInstances / roleEligibilityScheduleInstances, or inspect PIM for Azure Resources manually.'))
        }
    }

    # IAM-06: MFA registered for privileged users & MFA enforcement enabled (respects breakGlassPrincipalIds)
    if ($needIam06) {
        $graphToken = $null
        $graphTokenErr = $null
        try {
            $graphToken = Get-CachedGraphToken
        } catch {
            $graphTokenErr = $_.Exception.Message
        }

        if (-not $graphToken) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-06' -Area $area -ControlName 'MFA registered for privileged users and MFA enforcement enabled' `
                -Severity 'High' -Status 'Manual' `
                -ResourceType 'Microsoft.Entra/MFA' `
                -CurrentValue "Microsoft Graph token unavailable ($graphTokenErr)" `
                -ExpectedValue 'MFA enforced via Conditional Access or Security Defaults, and MFA registered for all non-break-glass privileged users' `
                -RemediationHint 'Sign in with an Entra account having Reports Reader & Security Reader to automate MFA verification.'))
        } else {
            $secDefaultsEnabled = $null
            $secDefaultsErr = $null
            try {
                $sd = Invoke-GraphRestGet -Uri 'https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy' -AccessToken $graphToken
                $secDefaultsEnabled = ($sd.isEnabled -eq $true)
            } catch {
                $secDefaultsErr = $_.Exception.Message
            }

            $mfaCaPolicies = New-Object System.Collections.Generic.List[string]
            $caReadable = $false
            $caErr = $null
            try {
                $caList = Invoke-GraphRestGet -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' -AccessToken $graphToken -Paginate
                $caReadable = $true
                foreach ($pol in @($caList)) {
                    if ($pol.state -ine 'enabled') { continue }
                    $gc = $pol.grantControls
                    if (-not $gc) { continue }
                    $hasMfaControl = (@($gc.builtInControls) -contains 'mfa') -or ($null -ne $gc.authenticationStrength)
                    if (-not $hasMfaControl) { continue }

                    $incUsers = @($pol.conditions.users.includeUsers)
                    $incRoles = @($pol.conditions.users.includeRoles)
                    $incApps  = @($pol.conditions.applications.includeApplications)
                    $coversScope = ($incUsers -contains 'All') -or ($incRoles.Count -gt 0) -or ($incApps -contains 'All') -or ($incApps -contains '797f4846-ba00-4fd7-ba43-daf1f8f2050c')
                    if ($coversScope) {
                        $mfaCaPolicies.Add($pol.displayName)
                    }
                }
            } catch {
                $caErr = $_.Exception.Message
            }

            $enforcementStatus = 'Unknown'
            $enforcementSummary = ''
            if ($secDefaultsEnabled -eq $true) {
                $enforcementStatus = 'Enabled'
                $enforcementSummary = 'Security Defaults=Enabled'
            } elseif ($caReadable -and $mfaCaPolicies.Count -gt 0) {
                $enforcementStatus = 'Enabled'
                $enforcementSummary = "Conditional Access MFA policies enabled ($($mfaCaPolicies.Count)): $(($mfaCaPolicies | Select-Object -First 3) -join ', ')"
            } elseif ($secDefaultsEnabled -eq $false -and $caReadable -and $mfaCaPolicies.Count -eq 0) {
                $enforcementStatus = 'Disabled'
                $enforcementSummary = 'Security Defaults=Disabled and 0 enabled MFA Conditional Access policies'
            } else {
                $reasons = @()
                if ($secDefaultsErr) { $reasons += 'SecurityDefaults unreadable' }
                if ($caErr) { $reasons += 'CA policies unreadable' }
                $enforcementSummary = "Enforcement unreadable ($($reasons -join ', '))"
            }

            $monitoredGuids = if ($cfg.thresholds.pimMonitoredRoleDefinitionIds) {
                @($cfg.thresholds.pimMonitoredRoleDefinitionIds | ForEach-Object { ([string]$_).ToLowerInvariant() })
            } else {
                @($ownerRoleGuid, $contributorRoleGuid, $uaaRoleGuid, $rbacAdminRoleGuid)
            }

            $privUserIds = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
            $privGroupIds = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
            if ($null -ne $roleAssignments) {
                foreach ($ra in @($roleAssignments)) {
                    $rp = $ra.properties
                    if (-not $rp -or -not $rp.roleDefinitionId) { continue }
                    $rGuid = (($rp.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                    if (-not ($monitoredGuids -contains $rGuid)) { continue }
                    if ($rp.principalType -ieq 'User' -and $rp.principalId) {
                        [void]$privUserIds.Add([string]$rp.principalId)
                    } elseif ($rp.principalType -ieq 'Group' -and $rp.principalId) {
                        [void]$privGroupIds.Add([string]$rp.principalId)
                    }
                }
            }

            $groupResolveNote = ''
            foreach ($grpId in $privGroupIds) {
                try {
                    $members = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/groups/${grpId}/transitiveMembers/microsoft.graph.user?`$select=id" -AccessToken $graphToken -Paginate -MaxPages 3
                    foreach ($m in @($members)) {
                        if ($m.id) { [void]$privUserIds.Add([string]$m.id) }
                    }
                } catch {
                    $groupResolveNote = '; some privileged group members could not be expanded'
                }
            }

            $excludedBreakGlassUsers = 0
            $evalUserIds = New-Object System.Collections.Generic.List[string]
            foreach ($uId in $privUserIds) {
                if ($breakGlassSet.Contains($uId)) {
                    $excludedBreakGlassUsers++
                } else {
                    $evalUserIds.Add($uId)
                }
            }
            $bgMfaNote = if ($excludedBreakGlassUsers -gt 0) { "; $excludedBreakGlassUsers break-glass account(s) excluded by config" } else { '' }

            $regStatus = 'Unknown'
            $regSummary = ''
            if ($evalUserIds.Count -gt 0) {
                $mfaRegistered = 0
                $mfaNotRegistered = New-Object System.Collections.Generic.List[string]
                $mfaUnreadable = 0
                $permDenied = $false

                foreach ($uId in $evalUserIds) {
                    try {
                        $reg = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails/${uId}" -AccessToken $graphToken
                        if ($reg.isMfaRegistered -eq $true -or $reg.isMfaCapable -eq $true) {
                            $mfaRegistered++
                        } else {
                            $label = if ($reg.userPrincipalName) { $reg.userPrincipalName } else { $uId }
                            $mfaNotRegistered.Add($label)
                        }
                    } catch {
                        $mfaUnreadable++
                        if ($_.Exception.Message -match '403|Forbidden|Authorization_RequestDenied') {
                            $permDenied = $true
                            break
                        }
                    }
                }

                if ($mfaNotRegistered.Count -gt 0) {
                    $regStatus = 'NonCompliant'
                    $regSummary = "$($mfaNotRegistered.Count) privileged user(s) WITHOUT MFA registered: $(($mfaNotRegistered | Select-Object -First 5) -join ', ') ($mfaRegistered registered$bgMfaNote$groupResolveNote)"
                } elseif ($permDenied -or $mfaUnreadable -gt 0) {
                    $regStatus = 'Unknown'
                    $regSummary = "MFA registration unreadable ($mfaRegistered verified, $mfaUnreadable unreadable; requires AuditLog.Read.All / Reports Reader$bgMfaNote$groupResolveNote)"
                } else {
                    $regStatus = 'Compliant'
                    $regSummary = "All $mfaRegistered privileged user(s) have MFA registered$bgMfaNote$groupResolveNote"
                }
            } elseif ($excludedBreakGlassUsers -gt 0) {
                $regStatus = 'Compliant'
                $regSummary = "Only $excludedBreakGlassUsers excluded break-glass user(s) found in privileged scope$groupResolveNote"
            } else {
                try {
                    $sample = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?`$top=100" -AccessToken $graphToken
                    $entries = @($sample.value | Where-Object { -not $breakGlassSet.Contains([string]$_.id) })
                    if ($entries.Count -eq 0) {
                        $regStatus = 'Compliant'
                        $regSummary = "0 non-break-glass privileged User accounts at subscription scope$groupResolveNote"
                    } else {
                        $regYes = @($entries | Where-Object { $_.isMfaRegistered -eq $true -or $_.isMfaCapable -eq $true }).Count
                        $regNo  = $entries.Count - $regYes
                        if ($regNo -gt 0) {
                            $regStatus = 'NonCompliant'
                            $regSummary = "Tenant sample ($($entries.Count) users): $regYes MFA registered, $regNo NOT registered$groupResolveNote"
                        } else {
                            $regStatus = 'Compliant'
                            $regSummary = "Tenant sample ($($entries.Count) users): 100% MFA registered$groupResolveNote"
                        }
                    }
                } catch {
                    $regStatus = 'Unknown'
                    $regSummary = "MFA registration report unreadable (requires AuditLog.Read.All / Reports Reader$groupResolveNote)"
                }
            }

            $finalStatus = if ($enforcementStatus -eq 'Disabled' -or $regStatus -eq 'NonCompliant') {
                'NonCompliant'
            } elseif ($enforcementStatus -eq 'Enabled' -and $regStatus -eq 'Compliant') {
                'Compliant'
            } else {
                'Manual'
            }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-06' -Area $area -ControlName 'MFA registered for privileged users and MFA enforcement enabled' `
                -Severity 'High' -Status $finalStatus `
                -ResourceType 'Microsoft.Entra/MFA' `
                -CurrentValue "$enforcementSummary | $regSummary" `
                -ExpectedValue 'MFA enforced (Conditional Access or Security Defaults) and 100% of non-break-glass privileged users registered for MFA' `
                -RemediationHint 'Enable Conditional Access requiring MFA (or Security Defaults) and ensure every privileged account registers MFA. Configure breakGlassPrincipalIds in baseline.json for emergency accounts.'))
        }
    }

    # IAM-07 (NEW): No Classic Administrators (ServiceAdministrator / CoAdministrator) present
    if ($needIam07) {
        try {
            $classicPath = "/subscriptions/$subId/providers/Microsoft.Authorization/classicAdministrators?api-version=2015-07-01"
            $classicAdmins = Invoke-ArmRestGet -Path $classicPath -Paginate
            $legacyRoleEntries = New-Object System.Collections.Generic.List[string]

            foreach ($ca in @($classicAdmins)) {
                $roleStr = if ($ca.properties -and $ca.properties.role) { [string]$ca.properties.role } else { '' }
                $email   = if ($ca.properties -and $ca.properties.emailAddress) { [string]$ca.properties.emailAddress } else { [string]$ca.name }
                if ($roleStr -imatch 'CoAdministrator|ServiceAdministrator') {
                    $legacyRoleEntries.Add("$email ($roleStr)")
                }
            }

            $isCompliant = ($legacyRoleEntries.Count -eq 0)
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-07' -Area $area -ControlName 'No Classic Administrators (Service/Co-Administrators) present' `
                -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -ResourceType 'Microsoft.Authorization/classicAdministrators' `
                -CurrentValue $(if ($isCompliant) { '0 Classic Service/Co-Administrators found' } else { "Found $($legacyRoleEntries.Count): $($legacyRoleEntries -join '; ')" }) `
                -ExpectedValue '0 Classic ServiceAdministrator or CoAdministrator assignments' `
                -RemediationHint 'Remove remaining Classic Service/Co-Administrators and migrate permissions to Azure RBAC roles with PIM.'))
        } catch {
            $errMsg = $_.Exception.Message
            if ($errMsg -match 'HTTP 404|NotFound|Deprecated|Retired') {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-07' -Area $area -ControlName 'No Classic Administrators (Service/Co-Administrators) present' `
                    -Severity 'High' -Status 'Compliant' `
                    -ResourceType 'Microsoft.Authorization/classicAdministrators' `
                    -CurrentValue 'Classic Administrators API not active on this subscription (0 classic admins)' `
                    -ExpectedValue '0 Classic ServiceAdministrator or CoAdministrator assignments' `
                    -RemediationHint 'No action needed.'))
            } else {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-07' -Area $area -ControlName 'No Classic Administrators (Service/Co-Administrators) present' `
                    -Severity 'High' -Status 'Error' `
                    -ResourceType 'Microsoft.Authorization/classicAdministrators' `
                    -CurrentValue "Failed to query classicAdministrators: $errMsg" `
                    -ExpectedValue '0 Classic ServiceAdministrator or CoAdministrator assignments' `
                    -RemediationHint 'Verify Reader permissions on Microsoft.Authorization/classicAdministrators/read.'))
            }
        }
    }

    return ,$results.ToArray()
}
