#Requires -Version 5.1

function Get-ActivityLogAlertOperationName {
    [CmdletBinding()]
    param(
        $ConditionObject
    )

    $ops = New-Object System.Collections.Generic.List[string]
    if ($null -eq $ConditionObject -or $null -eq $ConditionObject.allOf) {
        return ,$ops.ToArray()
    }

    $inspectLeaf = {
        param($leaf)
        if ($null -eq $leaf) { return }
        if ($leaf.PSObject.Properties['field'] -and ([string]$leaf.field -ieq 'operationName')) {
            if ($leaf.PSObject.Properties['equals'] -and -not [string]::IsNullOrWhiteSpace([string]$leaf.equals)) {
                $ops.Add(([string]$leaf.equals).Trim())
            }
            if ($leaf.PSObject.Properties['containsAny'] -and $null -ne $leaf.containsAny) {
                foreach ($v in @($leaf.containsAny)) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$v)) {
                        $ops.Add(([string]$v).Trim())
                    }
                }
            }
        }
    }

    foreach ($clause in @($ConditionObject.allOf)) {
        if ($clause.PSObject.Properties['anyOf'] -and $null -ne $clause.anyOf) {
            foreach ($sub in @($clause.anyOf)) {
                & $inspectLeaf $sub
            }
        } else {
            & $inspectLeaf $clause
        }
    }

    return ,($ops | Select-Object -Unique)
}

function Invoke-LoggingAuditingCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Logging & Auditing'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $needLog01 = Test-ControlSelected -ControlId 'LOG-01' -Area $area -Context $Context
    $needLog02 = Test-ControlSelected -ControlId 'LOG-02' -Area $area -Context $Context
    $needLog03 = Test-ControlSelected -ControlId 'LOG-03' -Area $area -Context $Context
    $needLog04 = Test-ControlSelected -ControlId 'LOG-04' -Area $area -Context $Context
    $needLog05 = Test-ControlSelected -ControlId 'LOG-05' -Area $area -Context $Context

    # LOG-01: Subscription Activity Log Diagnostic Setting configured
    if ($needLog01) {
        $reqCategories = @($cfg.thresholds.requiredActivityLogCategories)
        try {
            $diagPath = "/subscriptions/$subId/providers/microsoft.insights/diagnosticSettings?api-version=2021-05-01-preview"
            $settings = Invoke-ArmRestGet -Path $diagPath -Paginate

            $enabledCategories = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
            $validSettingNames = New-Object System.Collections.Generic.List[string]

            foreach ($ds in $settings) {
                $p = $ds.properties
                if (-not $p) { continue }
                $hasDest = (-not [string]::IsNullOrWhiteSpace($p.workspaceId)) -or
                           (-not [string]::IsNullOrWhiteSpace($p.storageAccountId)) -or
                           (-not [string]::IsNullOrWhiteSpace($p.eventHubAuthorizationRuleId))
                if (-not $hasDest) { continue }

                $validSettingNames.Add($ds.name)
                foreach ($logEntry in @($p.logs)) {
                    if ($logEntry.enabled -eq $true -and $logEntry.category) {
                        [void]$enabledCategories.Add([string]$logEntry.category)
                    }
                }
            }

            $missing = @($reqCategories | Where-Object { -not $enabledCategories.Contains($_) })
            $isCompliant = ($validSettingNames.Count -gt 0 -and $missing.Count -eq 0)

            $currText = if ($validSettingNames.Count -eq 0) {
                'No Activity Log diagnostic settings configured'
            } elseif ($missing.Count -eq 0) {
                "Configured ($($validSettingNames -join ', ')) covering: $($reqCategories -join ', ')"
            } else {
                "Settings ($($validSettingNames -join ', ')) missing categories: $($missing -join ', ')"
            }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-01' -Area $area -ControlName 'Subscription Activity Log exported via Diagnostic Setting' `
                -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -ResourceType 'Microsoft.Insights/diagnosticSettings' `
                -CurrentValue $currText `
                -ExpectedValue "Diagnostic setting exporting: $($reqCategories -join ', ')" `
                -RemediationHint 'Create a subscription Activity Log diagnostic setting targeting a Log Analytics workspace or Storage Account.'))
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-01' -Area $area -ControlName 'Subscription Activity Log exported via Diagnostic Setting' `
                -Severity 'High' -Status 'Error' -ResourceType 'Microsoft.Insights/diagnosticSettings' `
                -CurrentValue "Failed to read subscription diagnostic settings: $($_.Exception.Message)" `
                -ExpectedValue "Diagnostic setting exporting: $($reqCategories -join ', ')" `
                -RemediationHint 'Ensure Reader access to Microsoft.Insights/diagnosticSettings.'))
        }
    }

    # LOG-02: Key Vault AuditEvent diagnostic logging enabled
    if ($needLog02) {
        try {
            $kvQuery = @"
Resources
| where type =~ 'microsoft.keyvault/vaults'
| project id, name, resourceGroup, type, tags
"@
            $vaults = Invoke-ArgQuery -Query $kvQuery -SubscriptionId $subId
            $vaults = @($vaults | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($vaults.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'LOG-02' -Area $area -ControlName 'Key Vault AuditEvent diagnostic logging enabled' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.keyvault/vaults' `
                    -CurrentValue '0 Key Vaults found in scope' `
                    -ExpectedValue 'Diagnostic setting with AuditEvent (or audit/allLogs) enabled' `
                    -RemediationHint 'No Key Vaults to evaluate.'))
            } else {
                foreach ($kv in $vaults) {
                    try {
                        $kvDiag = Invoke-ArmRestGet -Path "$($kv.id)/providers/microsoft.insights/diagnosticSettings?api-version=2021-05-01-preview" -Paginate
                        $auditEnabled = $false
                        $settingNames = New-Object System.Collections.Generic.List[string]

                        foreach ($ds in $kvDiag) {
                            $p = $ds.properties
                            if (-not $p) { continue }
                            $hasDest = (-not [string]::IsNullOrWhiteSpace($p.workspaceId)) -or
                                       (-not [string]::IsNullOrWhiteSpace($p.storageAccountId)) -or
                                       (-not [string]::IsNullOrWhiteSpace($p.eventHubAuthorizationRuleId))
                            if (-not $hasDest) { continue }

                            foreach ($l in @($p.logs)) {
                                if ($l.enabled -eq $true -and (
                                    ($l.category -ieq 'AuditEvent') -or
                                    ($l.categoryGroup -ieq 'audit') -or
                                    ($l.categoryGroup -ieq 'allLogs')
                                )) {
                                    $auditEnabled = $true
                                    $settingNames.Add($ds.name)
                                    break
                                }
                            }
                        }

                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'LOG-02' -Area $area -ControlName 'Key Vault AuditEvent diagnostic logging enabled' `
                            -Severity 'High' -Status $(if ($auditEnabled) { 'Compliant' } else { 'NonCompliant' }) `
                            -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                            -CurrentValue $(if ($auditEnabled) { "Enabled via: $($settingNames -join ', ')" } else { 'No AuditEvent diagnostic setting found' }) `
                            -ExpectedValue 'Diagnostic setting with AuditEvent (or audit/allLogs) enabled' `
                            -RemediationHint 'Configure a Key Vault diagnostic setting sending AuditEvent logs to Log Analytics or Storage.'))
                    } catch {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'LOG-02' -Area $area -ControlName 'Key Vault AuditEvent diagnostic logging enabled' `
                            -Severity 'High' -Status 'Error' `
                            -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                            -CurrentValue "Failed to read diagnostic settings: $($_.Exception.Message)" `
                            -ExpectedValue 'Diagnostic setting with AuditEvent enabled' `
                            -RemediationHint 'Verify Reader permissions on Key Vault diagnostic settings.'))
                    }
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-02' -Area $area -ControlName 'Key Vault AuditEvent diagnostic logging enabled' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'Diagnostic setting with AuditEvent enabled' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # LOG-03: Virtual Networks have VNet Flow Logs enabled
    if ($needLog03) {
        try {
            $vnetQuery = @"
Resources
| where type =~ 'microsoft.network/virtualnetworks'
| project id, name, resourceGroup, type, tags
"@
            $vnets = Invoke-ArgQuery -Query $vnetQuery -SubscriptionId $subId
            $vnets = @($vnets | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($vnets.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'LOG-03' -Area $area -ControlName 'Virtual Networks have VNet Flow Logs enabled' `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.network/virtualnetworks' `
                    -CurrentValue '0 Virtual Networks found in scope' `
                    -ExpectedValue 'Active VNet Flow Log targeting the Virtual Network' `
                    -RemediationHint 'No Virtual Networks to evaluate.'))
            } else {
                $flQuery = @"
Resources
| where type =~ 'microsoft.network/networkwatchers/flowlogs'
| project id, name, enabled = properties.enabled, targetResourceId = tolower(tostring(properties.targetResourceId))
"@
                $flowLogs = Invoke-ArgQuery -Query $flQuery -SubscriptionId $subId
                $activeVnetTargets = @{}
                foreach ($fl in $flowLogs) {
                    if ($fl.enabled -eq $true -and $fl.targetResourceId) {
                        $activeVnetTargets[$fl.targetResourceId] = $fl.name
                    }
                }

                foreach ($vnet in $vnets) {
                    $key = $vnet.id.ToLowerInvariant()
                    $hasFl = $activeVnetTargets.ContainsKey($key)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'LOG-03' -Area $area -ControlName 'Virtual Networks have VNet Flow Logs enabled' `
                        -Severity 'Medium' -Status $(if ($hasFl) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $vnet.name -ResourceGroup $vnet.resourceGroup -ResourceType $vnet.type -ResourceId $vnet.id `
                        -CurrentValue $(if ($hasFl) { "Enabled (Flow Log: $($activeVnetTargets[$key]))" } else { 'No active VNet Flow Log found' }) `
                        -ExpectedValue 'Active VNet Flow Log targeting the Virtual Network' `
                        -RemediationHint 'Enable Network Watcher VNet Flow Logs targeting a same-region Storage Account.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-03' -Area $area -ControlName 'Virtual Networks have VNet Flow Logs enabled' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.network/virtualnetworks' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'Active VNet Flow Log targeting the Virtual Network' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # LOG-04: Log Analytics Workspace retention meets minimum days
    if ($needLog04) {
        $minDays = [int]$cfg.thresholds.minLogAnalyticsRetentionDays
        try {
            $laQuery = @"
Resources
| where type =~ 'microsoft.operationalinsights/workspaces'
| project id, name, resourceGroup, type, tags, retentionInDays = toint(properties.retentionInDays)
"@
            $workspaces = Invoke-ArgQuery -Query $laQuery -SubscriptionId $subId
            $workspaces = @($workspaces | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($workspaces.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'LOG-04' -Area $area -ControlName "Log Analytics Workspace retention >= $minDays days" `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.operationalinsights/workspaces' `
                    -CurrentValue '0 Log Analytics Workspaces found in scope' `
                    -ExpectedValue ">= $minDays days" `
                    -RemediationHint 'No Log Analytics Workspaces to evaluate.'))
            } else {
                foreach ($ws in $workspaces) {
                    $ret = [int]$ws.retentionInDays
                    $ok = ($ret -ge $minDays)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'LOG-04' -Area $area -ControlName "Log Analytics Workspace retention >= $minDays days" `
                        -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $ws.name -ResourceGroup $ws.resourceGroup -ResourceType $ws.type -ResourceId $ws.id `
                        -CurrentValue "$ret days" `
                        -ExpectedValue ">= $minDays days" `
                        -RemediationHint "Increase workspace interactive data retention to at least $minDays days."))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-04' -Area $area -ControlName "Log Analytics Workspace retention >= $minDays days" `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.operationalinsights/workspaces' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue ">= $minDays days" `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # LOG-05 (NEW): Activity Log Alert Rules configured for critical administrative/security operations
    if ($needLog05) {
        $reqOps = if ($cfg.thresholds.requiredActivityLogAlertOperations) {
            @($cfg.thresholds.requiredActivityLogAlertOperations | ForEach-Object { [string]$_ })
        } else {
            @(
                'Microsoft.Authorization/policyAssignments/write',
                'Microsoft.Authorization/policyAssignments/delete',
                'Microsoft.Network/networkSecurityGroups/write',
                'Microsoft.Network/networkSecurityGroups/delete',
                'Microsoft.KeyVault/vaults/delete',
                'Microsoft.Authorization/roleAssignments/write'
            )
        }
        $minCoverage = if ($null -ne $cfg.thresholds.minActivityLogAlertCoverageCount) {
            [int]$cfg.thresholds.minActivityLogAlertCoverageCount
        } else { 3 }

        try {
            $alerts = Invoke-ArmRestGet -Path "/subscriptions/$subId/providers/Microsoft.Insights/activityLogAlerts?api-version=2020-10-01" -Paginate
            $coveredOps = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
            $activeRuleCount = 0

            foreach ($al in @($alerts)) {
                $p = $al.properties
                if (-not $p -or $p.enabled -ne $true) { continue }
                $hasActions = ($null -ne $p.actions -and $null -ne $p.actions.actionGroups -and @($p.actions.actionGroups).Count -gt 0)
                if (-not $hasActions) { continue }

                $activeRuleCount++
                $opsInRule = Get-ActivityLogAlertOperationName -ConditionObject $p.condition
                foreach ($op in @($opsInRule)) {
                    [void]$coveredOps.Add($op)
                }
            }

            $matchedReq = @($reqOps | Where-Object { $coveredOps.Contains($_) })
            $missingReq = @($reqOps | Where-Object { -not $coveredOps.Contains($_) })
            $isCompliant = ($matchedReq.Count -ge $minCoverage)

            $currText = if ($activeRuleCount -eq 0) {
                '0 enabled Activity Log Alert rules with Action Groups found'
            } elseif ($isCompliant) {
                "$activeRuleCount active alert rule(s) covering $($matchedReq.Count)/$($reqOps.Count) tracked critical operations"
            } else {
                "$activeRuleCount active alert rule(s) covering $($matchedReq.Count)/$($reqOps.Count) critical operations (min $minCoverage). Missing sample: $(($missingReq | Select-Object -First 4) -join ', ')"
            }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-05' -Area $area -ControlName 'Activity Log Alert Rules configured for critical operations' `
                -Severity 'Medium' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -ResourceType 'Microsoft.Insights/activityLogAlerts' `
                -CurrentValue $currText `
                -ExpectedValue "Enabled Activity Log Alert rules with Action Groups covering >= $minCoverage critical operations" `
                -RemediationHint 'Create Azure Monitor Activity Log Alerts targeting an Action Group for critical operations (Policy, NSG, Key Vault delete, RBAC role assignments).'))
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-05' -Area $area -ControlName 'Activity Log Alert Rules configured for critical operations' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'Microsoft.Insights/activityLogAlerts' `
                -CurrentValue "Failed to read activityLogAlerts: $($_.Exception.Message)" `
                -ExpectedValue "Enabled Activity Log Alert rules covering >= $minCoverage critical operations" `
                -RemediationHint 'Verify Reader access to Microsoft.Insights/activityLogAlerts/read.'))
        }
    }

    return ,$results.ToArray()
}
