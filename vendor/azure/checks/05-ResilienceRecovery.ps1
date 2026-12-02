#Requires -Version 5.1

function Invoke-ResilienceRecoveryCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Resilience & Recovery'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $needRes01 = Test-ControlSelected -ControlId 'RES-01' -Area $area -Context $Context
    $needRes02 = Test-ControlSelected -ControlId 'RES-02' -Area $area -Context $Context
    $needRes03 = Test-ControlSelected -ControlId 'RES-03' -Area $area -Context $Context
    $needRes04 = Test-ControlSelected -ControlId 'RES-04' -Area $area -Context $Context
    $needRes05 = Test-ControlSelected -ControlId 'RES-05' -Area $area -Context $Context
    $needRes06 = Test-ControlSelected -ControlId 'RES-06' -Area $area -Context $Context
    $needRes07 = Test-ControlSelected -ControlId 'RES-07' -Area $area -Context $Context

    # Query Key Vaults once for RES-01 and RES-06
    $vaults = @()
    $kvErr = $null
    if ($needRes01 -or $needRes06) {
        try {
            $kvQuery = @"
Resources
| where type =~ 'microsoft.keyvault/vaults'
| project id, name, resourceGroup, type, tags,
          purgeProtection = properties.enablePurgeProtection,
          softDelete = properties.enableSoftDelete,
          publicNetworkAccess = tostring(properties.publicNetworkAccess),
          defaultAction = tostring(properties.networkAcls.defaultAction)
"@
            $rawVaults = Invoke-ArgQuery -Query $kvQuery -SubscriptionId $subId
            $vaults = @($rawVaults | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
        } catch {
            $kvErr = $_.Exception.Message
        }
    }

    # RES-01: Key Vault Purge Protection enabled
    if ($needRes01) {
        if ($kvErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-01' -Area $area -ControlName 'Key Vault Purge Protection enabled' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue "ARG query failed: $kvErr" `
                -ExpectedValue 'enablePurgeProtection = true' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($vaults.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-01' -Area $area -ControlName 'Key Vault Purge Protection enabled' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue '0 Key Vaults found in scope' `
                -ExpectedValue 'enablePurgeProtection = true' `
                -RemediationHint 'No Key Vaults to evaluate.'))
        } else {
            foreach ($kv in $vaults) {
                $ok = ($kv.purgeProtection -eq $true)
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-01' -Area $area -ControlName 'Key Vault Purge Protection enabled' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                    -CurrentValue $(if ($ok) { 'Enabled' } else { 'Disabled' }) `
                    -ExpectedValue 'enablePurgeProtection = true' `
                    -RemediationHint 'Enable Purge Protection on the Key Vault (note: irreversible once enabled).'))
            }
        }
    }

    # Query Storage Accounts once for RES-02 and RES-03
    $storageAccounts = @()
    $saErr = $null
    if ($needRes02 -or $needRes03) {
        try {
            $saQuery = @"
Resources
| where type =~ 'microsoft.storage/storageaccounts'
| project id, name, resourceGroup, type, kind, tags, skuName = tostring(sku.name)
"@
            $rawSas = Invoke-ArgQuery -Query $saQuery -SubscriptionId $subId
            $storageAccounts = @($rawSas | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
        } catch {
            $saErr = $_.Exception.Message
        }
    }

    # RES-02: Storage Account Blob Soft Delete enabled
    if ($needRes02) {
        $minSoftDays = [int]$cfg.thresholds.minBlobSoftDeleteDays
        if ($saErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-02' -Area $area -ControlName "Storage Account Blob Soft Delete enabled (>= $minSoftDays days)" `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue "ARG query failed: $saErr" -ExpectedValue "enabled = true, days >= $minSoftDays" `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } else {
            $blobCapable = @($storageAccounts | Where-Object { $_.kind -ine 'FileStorage' })
            if ($blobCapable.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-02' -Area $area -ControlName "Storage Account Blob Soft Delete enabled (>= $minSoftDays days)" `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.storage/storageaccounts' `
                    -CurrentValue '0 Blob-capable Storage Accounts found in scope' `
                    -ExpectedValue "enabled = true, days >= $minSoftDays" `
                    -RemediationHint 'No Blob-capable Storage Accounts to evaluate.'))
            } else {
                foreach ($sa in $blobCapable) {
                    try {
                        $blobSvc = Invoke-ArmRestGet -Path "$($sa.id)/blobServices/default?api-version=2023-05-01"
                        $policy = $blobSvc.properties.deleteRetentionPolicy
                        $enabled = ($null -ne $policy -and $policy.enabled -eq $true)
                        $days = if ($enabled -and $null -ne $policy.days) { [int]$policy.days } else { 0 }
                        $ok = ($enabled -and $days -ge $minSoftDays)

                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'RES-02' -Area $area -ControlName "Storage Account Blob Soft Delete enabled (>= $minSoftDays days)" `
                            -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                            -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                            -CurrentValue $(if ($enabled) { "Enabled ($days days)" } else { 'Disabled' }) `
                            -ExpectedValue "Enabled (>= $minSoftDays days)" `
                            -RemediationHint "Enable Blob Soft Delete with retention of at least $minSoftDays days."))
                    } catch {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'RES-02' -Area $area -ControlName "Storage Account Blob Soft Delete enabled (>= $minSoftDays days)" `
                            -Severity 'Medium' -Status 'Error' `
                            -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                            -CurrentValue "Failed to read blobServices properties: $($_.Exception.Message)" `
                            -ExpectedValue "Enabled (>= $minSoftDays days)" `
                            -RemediationHint 'Verify Reader access to Microsoft.Storage/storageAccounts/blobServices/read.'))
                    }
                }
            }
        }
    }

    # RES-03: Storage Account uses resilient redundancy (ZRS/GRS/GZRS)
    if ($needRes03) {
        $allowedSkus = @($cfg.thresholds.allowedStorageRedundancySkus)
        if ($saErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-03' -Area $area -ControlName 'Storage Account uses zone or geo-redundant replication' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue "ARG query failed: $saErr" -ExpectedValue "SKU in: $($allowedSkus -join ', ')" `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($storageAccounts.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-03' -Area $area -ControlName 'Storage Account uses zone or geo-redundant replication' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue '0 Storage Accounts found in scope' -ExpectedValue "SKU in: $($allowedSkus -join ', ')" `
                -RemediationHint 'No Storage Accounts to evaluate.'))
        } else {
            foreach ($sa in $storageAccounts) {
                $ok = ($allowedSkus -contains $sa.skuName)
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-03' -Area $area -ControlName 'Storage Account uses zone or geo-redundant replication' `
                    -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                    -CurrentValue $sa.skuName `
                    -ExpectedValue "One of: $($allowedSkus -join ', ')" `
                    -RemediationHint 'Upgrade production Storage Account redundancy from LRS to ZRS, GRS, or GZRS (or exempt non-prod via tag/waiver).'))
            }
        }
    }

    # RES-04: Virtual Machines protected by Azure Backup
    if ($needRes04) {
        try {
            $vmQuery = @"
Resources
| where type =~ 'microsoft.compute/virtualmachines'
| project id, name, resourceGroup, type, tags
"@
            $vms = Invoke-ArgQuery -Query $vmQuery -SubscriptionId $subId
            $vms = @($vms | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($vms.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-04' -Area $area -ControlName 'Virtual Machines protected by Azure Backup' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.compute/virtualmachines' `
                    -CurrentValue '0 Virtual Machines found in scope' `
                    -ExpectedValue 'VM protected in a Recovery Services Vault' `
                    -RemediationHint 'No Virtual Machines to evaluate.'))
            } else {
                $bkpQuery = @"
RecoveryServicesResources
| where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems'
| where tostring(properties.backupManagementType) =~ 'AzureIaasVM'
| project id,
          vmId = tolower(tostring(properties.sourceResourceId)),
          protectionState = tostring(properties.protectionState),
          vaultId = tostring(split(id, '/backupFabrics/')[0])
"@
                $protectedItems = Invoke-ArgQuery -Query $bkpQuery -SubscriptionId $subId
                $protectedMap = @{}
                foreach ($item in $protectedItems) {
                    if ($item.vmId) {
                        $vaultName = ($item.vaultId -split '/')[-1]
                        $protectedMap[$item.vmId] = "$($item.protectionState) (Vault: $vaultName)"
                    }
                }

                foreach ($vm in $vms) {
                    $key = $vm.id.ToLowerInvariant()
                    $isProtected = $protectedMap.ContainsKey($key)
                    $stateInfo = if ($isProtected) { $protectedMap[$key] } else { 'Not backed up in any Recovery Services Vault' }
                    $isHealthy = $isProtected -and ($stateInfo -notmatch '^ProtectionStopped')

                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'RES-04' -Area $area -ControlName 'Virtual Machines protected by Azure Backup' `
                        -Severity 'High' -Status $(if ($isHealthy) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $vm.name -ResourceGroup $vm.resourceGroup -ResourceType $vm.type -ResourceId $vm.id `
                        -CurrentValue $stateInfo `
                        -ExpectedValue 'Active Azure Backup protection in a Recovery Services Vault' `
                        -RemediationHint 'Enable Azure Backup for the VM in a Recovery Services Vault with an appropriate retention policy.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-04' -Area $area -ControlName 'Virtual Machines protected by Azure Backup' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.compute/virtualmachines' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'VM protected in a Recovery Services Vault' `
                -RemediationHint 'Verify Az.ResourceGraph permissions on RecoveryServicesResources.'))
        }
    }

    # RES-05: CanNotDelete Resource Lock on critical resources (supports Sub/RG/resource inheritance)
    if ($needRes05) {
        $criticalTypes = @($cfg.thresholds.criticalLockResourceTypes | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        if ($criticalTypes.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-05' -Area $area -ControlName 'CanNotDelete lock applied to critical resources' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'Critical Resources' `
                -CurrentValue 'No criticalLockResourceTypes configured in baseline.json' `
                -ExpectedValue 'CanNotDelete lock on resource, Resource Group, or Subscription' `
                -RemediationHint 'Configure criticalLockResourceTypes in config\baseline.json.'))
        } else {
            try {
                $locks = Invoke-ArmRestGet -Path "/subscriptions/$subId/providers/Microsoft.Authorization/locks?api-version=2020-05-01" -Paginate
                $deleteLockScopes = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)

                foreach ($lock in $locks) {
                    if ($lock.properties -and ($lock.properties.level -ieq 'CanNotDelete')) {
                        $scope = ($lock.id -replace '/providers/Microsoft\.Authorization/locks/[^/]+$', '')
                        if ($scope) { [void]$deleteLockScopes.Add($scope) }
                    }
                }

                $typeFilter = ($criticalTypes | ForEach-Object { "'$_'" }) -join ', '
                $critQuery = @"
Resources
| where tolower(type) in ($typeFilter)
| project id, name, resourceGroup, type, tags
"@
                $critResources = Invoke-ArgQuery -Query $critQuery -SubscriptionId $subId
                $critResources = @($critResources | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

                if ($critResources.Count -eq 0) {
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'RES-05' -Area $area -ControlName 'CanNotDelete lock applied to critical resources' `
                        -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'Critical Resources' `
                        -CurrentValue '0 critical resources found in scope' `
                        -ExpectedValue 'CanNotDelete lock on resource, Resource Group, or Subscription' `
                        -RemediationHint 'No critical resources to evaluate.'))
                } else {
                    $subScope = "/subscriptions/$subId"
                    foreach ($res in $critResources) {
                        $rgScope = "/subscriptions/$subId/resourceGroups/$($res.resourceGroup)"
                        $lockOrigin = $null
                        if ($deleteLockScopes.Contains($res.id)) {
                            $lockOrigin = 'Resource level'
                        } elseif ($deleteLockScopes.Contains($rgScope)) {
                            $lockOrigin = 'Resource Group level (inherited)'
                        } elseif ($deleteLockScopes.Contains($subScope)) {
                            $lockOrigin = 'Subscription level (inherited)'
                        }

                        $ok = ($null -ne $lockOrigin)
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'RES-05' -Area $area -ControlName 'CanNotDelete lock applied to critical resources' `
                            -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                            -ResourceName $res.name -ResourceGroup $res.resourceGroup -ResourceType $res.type -ResourceId $res.id `
                            -CurrentValue $(if ($ok) { "CanNotDelete lock ($lockOrigin)" } else { 'No CanNotDelete lock' }) `
                            -ExpectedValue 'CanNotDelete lock on resource, Resource Group, or Subscription' `
                            -RemediationHint 'Apply a CanNotDelete management lock on this resource or its Resource Group.'))
                    }
                }
            } catch {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-05' -Area $area -ControlName 'CanNotDelete lock applied to critical resources' `
                    -Severity 'Medium' -Status 'Error' -ResourceType 'Microsoft.Authorization/locks' `
                    -CurrentValue "Failed to evaluate locks: $($_.Exception.Message)" `
                    -ExpectedValue 'CanNotDelete lock on critical resources' `
                    -RemediationHint 'Verify Reader access to Microsoft.Authorization/locks.'))
            }
        }
    }

    # RES-06 (NEW): Key Vault Soft Delete enabled and Network ACLs restrict public access
    if ($needRes06) {
        if ($kvErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-06' -Area $area -ControlName 'Key Vault Soft Delete enabled and network access restricted' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue "ARG query failed: $kvErr" `
                -ExpectedValue 'enableSoftDelete = true and (publicNetworkAccess = Disabled or networkAcls.defaultAction = Deny)' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($vaults.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-06' -Area $area -ControlName 'Key Vault Soft Delete enabled and network access restricted' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue '0 Key Vaults found in scope' `
                -ExpectedValue 'enableSoftDelete = true and (publicNetworkAccess = Disabled or networkAcls.defaultAction = Deny)' `
                -RemediationHint 'No Key Vaults to evaluate.'))
        } else {
            foreach ($kv in $vaults) {
                $softDelOk = ($kv.softDelete -ne $false)
                $netOk = ($kv.publicNetworkAccess -ieq 'Disabled') -or ($kv.defaultAction -ieq 'Deny')
                $ok = ($softDelOk -and $netOk)
                $pna = if ($kv.publicNetworkAccess) { $kv.publicNetworkAccess } else { 'Enabled (default)' }
                $da  = if ($kv.defaultAction) { $kv.defaultAction } else { 'Allow (default)' }

                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-06' -Area $area -ControlName 'Key Vault Soft Delete enabled and network access restricted' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                    -CurrentValue "enableSoftDelete=$softDelOk, publicNetworkAccess=$pna, networkAcls.defaultAction=$da" `
                    -ExpectedValue 'enableSoftDelete = true and (publicNetworkAccess = Disabled or networkAcls.defaultAction = Deny)' `
                    -RemediationHint 'Ensure Soft Delete is enabled and restrict Key Vault network access via Private Endpoint or networkAcls defaultAction=Deny.'))
            }
        }
    }

    # RES-07 (NEW): Recovery Services Vault redundancy, Soft Delete, and Immutability
    if ($needRes07) {
        $allowedRedundancy = if ($cfg.thresholds.allowedRecoveryVaultRedundancy) {
            @($cfg.thresholds.allowedRecoveryVaultRedundancy | ForEach-Object { [string]$_ })
        } else {
            @('GeoRedundant', 'ZoneRedundant')
        }
        $requireImmutable = ($cfg.thresholds.requireRecoveryVaultImmutability -eq $true)

        try {
            $rsvQuery = @"
Resources
| where type =~ 'microsoft.recoveryservices/vaults'
| project id, name, resourceGroup, type, tags,
          redundancy = tostring(properties.redundancySettings.standardTierStorageRedundancy),
          softDeleteState = tostring(properties.securitySettings.softDeleteSettings.softDeleteState),
          immutabilityState = tostring(properties.securitySettings.immutabilitySettings.state)
"@
            $rsvs = Invoke-ArgQuery -Query $rsvQuery -SubscriptionId $subId
            $rsvs = @($rsvs | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($rsvs.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-07' -Area $area -ControlName 'Recovery Services Vault redundancy, Soft Delete, and Immutability configured' `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.recoveryservices/vaults' `
                    -CurrentValue '0 Recovery Services Vaults found in scope' `
                    -ExpectedValue "Redundancy in ($($allowedRedundancy -join ', ')), SoftDelete=Enabled/AlwaysOn" `
                    -RemediationHint 'No Recovery Services Vaults to evaluate.'))
            } else {
                foreach ($rsv in $rsvs) {
                    $redVal  = [string]$rsv.redundancy
                    $sdVal   = [string]$rsv.softDeleteState
                    $immVal  = if ([string]::IsNullOrWhiteSpace([string]$rsv.immutabilityState)) { 'Disabled' } else { [string]$rsv.immutabilityState }

                    if ([string]::IsNullOrWhiteSpace($redVal)) {
                        try {
                            $stCfg = Invoke-ArmRestGet -Path "$($rsv.id)/backupstorageconfig/vaultstorageconfig?api-version=2023-01-15"
                            if ($stCfg -and $stCfg.properties) {
                                $redVal = if ($stCfg.properties.storageModelType) { [string]$stCfg.properties.storageModelType } else { [string]$stCfg.properties.storageType }
                            }
                        } catch {
                            Write-Verbose "Could not read backupstorageconfig for $($rsv.name): $($_.Exception.Message)"
                        }
                    }

                    if ([string]::IsNullOrWhiteSpace($sdVal)) {
                        try {
                            $vCfg = Invoke-ArmRestGet -Path "$($rsv.id)/backupconfig/vaultconfig?api-version=2023-01-15"
                            if ($vCfg -and $vCfg.properties -and $vCfg.properties.softDeleteFeatureState) {
                                $sdVal = [string]$vCfg.properties.softDeleteFeatureState
                            }
                        } catch {
                            Write-Verbose "Could not read backupconfig for $($rsv.name): $($_.Exception.Message)"
                        }
                    }

                    if ([string]::IsNullOrWhiteSpace($redVal)) { $redVal = 'Unknown' }
                    if ([string]::IsNullOrWhiteSpace($sdVal))  { $sdVal  = 'Unknown' }

                    $issues = New-Object System.Collections.Generic.List[string]
                    if (-not ($allowedRedundancy -contains $redVal)) {
                        $issues.Add("redundancy=$redVal")
                    }
                    if ($sdVal -notin @('Enabled', 'AlwaysOn')) {
                        $issues.Add("softDelete=$sdVal")
                    }
                    if ($requireImmutable -and ($immVal -notin @('Locked', 'Unlocked'))) {
                        $issues.Add("immutability=$immVal")
                    }

                    $ok = ($issues.Count -eq 0)
                    $currSummary = "redundancy=$redVal, softDelete=$sdVal, immutability=$immVal"
                    $expSummary  = "Redundancy in ($($allowedRedundancy -join ', ')), SoftDelete=Enabled/AlwaysOn" + $(if ($requireImmutable) { ', Immutability=Locked/Unlocked' } else { ' (Immutability informational)' })

                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'RES-07' -Area $area -ControlName 'Recovery Services Vault redundancy, Soft Delete, and Immutability configured' `
                        -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $rsv.name -ResourceGroup $rsv.resourceGroup -ResourceType $rsv.type -ResourceId $rsv.id `
                        -CurrentValue $(if ($ok) { $currSummary } else { "$currSummary | Gaps: $($issues -join '; ')" }) `
                        -ExpectedValue $expSummary `
                        -RemediationHint 'Configure GeoRedundant/ZoneRedundant backup storage (before registering workloads), keep Soft Delete AlwaysOn/Enabled, and enable Immutable Vault for ransomware resilience.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-07' -Area $area -ControlName 'Recovery Services Vault redundancy, Soft Delete, and Immutability configured' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.recoveryservices/vaults' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue "Redundancy in ($($allowedRedundancy -join ', ')), SoftDelete=Enabled/AlwaysOn" `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    return ,$results.ToArray()
}
