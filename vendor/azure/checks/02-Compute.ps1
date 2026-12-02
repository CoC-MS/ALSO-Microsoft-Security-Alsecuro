#Requires -Version 5.1

function Invoke-ComputeCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Compute'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $needCmp01 = Test-ControlSelected -ControlId 'CMP-01' -Area $area -Context $Context
    $needCmp02 = Test-ControlSelected -ControlId 'CMP-02' -Area $area -Context $Context
    $needCmp03 = Test-ControlSelected -ControlId 'CMP-03' -Area $area -Context $Context
    $needCmp04 = Test-ControlSelected -ControlId 'CMP-04' -Area $area -Context $Context
    $needCmp05 = Test-ControlSelected -ControlId 'CMP-05' -Area $area -Context $Context
    $needCmp06 = Test-ControlSelected -ControlId 'CMP-06' -Area $area -Context $Context
    $needCmp07 = Test-ControlSelected -ControlId 'CMP-07' -Area $area -Context $Context
    $needCmp08 = Test-ControlSelected -ControlId 'CMP-08' -Area $area -Context $Context

    # Query VMs once for CMP-01, CMP-03, and CMP-07
    $vms = @()
    $vmQueryErr = $null
    if ($needCmp01 -or $needCmp03 -or $needCmp07) {
        try {
            $vmQuery = @"
Resources
| where type =~ 'microsoft.compute/virtualmachines'
| project id, name, resourceGroup, type, tags,
          identityType = tostring(identity.type),
          nicRefs = properties.networkProfile.networkInterfaces,
          encryptionAtHost = properties.securityProfile.encryptionAtHost
"@
            $rawVms = Invoke-ArgQuery -Query $vmQuery -SubscriptionId $subId
            $vms = @($rawVms | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
        } catch {
            $vmQueryErr = $_.Exception.Message
        }
    }

    # Query Managed Disks once for CMP-02 and CMP-06
    $disks = @()
    $diskQueryErr = $null
    if ($needCmp02 -or $needCmp06) {
        try {
            $diskQuery = @"
Resources
| where type =~ 'microsoft.compute/disks'
| project id, name, resourceGroup, type, tags,
          networkAccessPolicy = tostring(properties.networkAccessPolicy),
          publicNetworkAccess = tostring(properties.publicNetworkAccess),
          encryptionType = tostring(properties.encryption.type),
          adeEnabled = properties.encryptionSettingsCollection.enabled
"@
            $rawDisks = Invoke-ArgQuery -Query $diskQuery -SubscriptionId $subId
            $disks = @($rawDisks | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
        } catch {
            $diskQueryErr = $_.Exception.Message
        }
    }

    # CMP-01: VMs have no directly attached Public IP
    if ($needCmp01) {
        if ($vmQueryErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-01' -Area $area -ControlName 'Virtual Machines have no directly attached Public IP' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.compute/virtualmachines' `
                -CurrentValue "ARG query failed: $vmQueryErr" `
                -ExpectedValue 'No Public IP attached to VM NICs' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($vms.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-01' -Area $area -ControlName 'Virtual Machines have no directly attached Public IP' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.compute/virtualmachines' `
                -CurrentValue '0 Virtual Machines found in scope' `
                -ExpectedValue 'No Public IP attached to VM NICs' `
                -RemediationHint 'No Virtual Machines to evaluate.'))
        } else {
            try {
                $nicQuery = @"
Resources
| where type =~ 'microsoft.network/networkinterfaces'
| project id, ipConfigs = properties.ipConfigurations
"@
                $nics = Invoke-ArgQuery -Query $nicQuery -SubscriptionId $subId
                $nicPipMap = @{}
                foreach ($nic in $nics) {
                    $pips = New-Object System.Collections.Generic.List[string]
                    foreach ($ipc in @($nic.ipConfigs)) {
                        if ($ipc.properties -and $ipc.properties.publicIPAddress -and $ipc.properties.publicIPAddress.id) {
                            $pipName = ($ipc.properties.publicIPAddress.id -split '/')[-1]
                            $pips.Add($pipName)
                        }
                    }
                    $nicPipMap[$nic.id.ToLowerInvariant()] = $pips.ToArray()
                }

                foreach ($vm in $vms) {
                    $attachedPips = New-Object System.Collections.Generic.List[string]
                    foreach ($nicRef in @($vm.nicRefs)) {
                        if ($nicRef.id) {
                            $key = $nicRef.id.ToLowerInvariant()
                            if ($nicPipMap.ContainsKey($key)) {
                                foreach ($p in $nicPipMap[$key]) { $attachedPips.Add($p) }
                            }
                        }
                    }
                    $hasPip = ($attachedPips.Count -gt 0)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'CMP-01' -Area $area -ControlName 'Virtual Machines have no directly attached Public IP' `
                        -Severity 'High' -Status $(if (-not $hasPip) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $vm.name -ResourceGroup $vm.resourceGroup -ResourceType $vm.type -ResourceId $vm.id `
                        -CurrentValue $(if ($hasPip) { "Attached Public IP(s): $($attachedPips -join ', ')" } else { 'No Public IP attached' }) `
                        -ExpectedValue 'No Public IP directly attached to VM NIC' `
                        -RemediationHint 'Dissociate the Public IP from the VM NIC and use Azure Bastion, VPN, or Load Balancer/App Gateway instead.'))
                }
            } catch {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'CMP-01' -Area $area -ControlName 'Virtual Machines have no directly attached Public IP' `
                    -Severity 'High' -Status 'Error' -ResourceType 'microsoft.compute/virtualmachines' `
                    -CurrentValue "NIC query failed: $($_.Exception.Message)" `
                    -ExpectedValue 'No Public IP attached to VM NICs' `
                    -RemediationHint 'Verify Az.ResourceGraph permissions.'))
            }
        }
    }

    # CMP-02: Managed Disks disable public network access
    if ($needCmp02) {
        if ($diskQueryErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-02' -Area $area -ControlName 'Managed Disks disable public network access' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.compute/disks' `
                -CurrentValue "ARG query failed: $diskQueryErr" `
                -ExpectedValue 'networkAccessPolicy = DenyAll or AllowPrivate' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($disks.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-02' -Area $area -ControlName 'Managed Disks disable public network access' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.compute/disks' `
                -CurrentValue '0 Managed Disks found in scope' `
                -ExpectedValue 'networkAccessPolicy = DenyAll or AllowPrivate' `
                -RemediationHint 'No Managed Disks to evaluate.'))
        } else {
            foreach ($d in $disks) {
                $policy = if ($d.networkAccessPolicy) { $d.networkAccessPolicy } else { 'AllowAll (default)' }
                $isCompliant = ($d.networkAccessPolicy -ieq 'DenyAll') -or ($d.networkAccessPolicy -ieq 'AllowPrivate') -or ($d.publicNetworkAccess -ieq 'Disabled')
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'CMP-02' -Area $area -ControlName 'Managed Disks disable public network access' `
                    -Severity 'Medium' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $d.name -ResourceGroup $d.resourceGroup -ResourceType $d.type -ResourceId $d.id `
                    -CurrentValue "networkAccessPolicy=$policy, publicNetworkAccess=$($d.publicNetworkAccess)" `
                    -ExpectedValue 'networkAccessPolicy = DenyAll or AllowPrivate (publicNetworkAccess = Disabled)' `
                    -RemediationHint 'Set Managed Disk networkAccessPolicy to DenyAll (or AllowPrivate with Disk Access) and disable publicNetworkAccess.'))
            }
        }
    }

    # CMP-03: Virtual Machines use Managed Identity
    if ($needCmp03) {
        if ($vmQueryErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-03' -Area $area -ControlName 'Virtual Machines have Managed Identity enabled' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.compute/virtualmachines' `
                -CurrentValue "ARG query failed: $vmQueryErr" `
                -ExpectedValue 'SystemAssigned or UserAssigned Managed Identity' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($vms.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-03' -Area $area -ControlName 'Virtual Machines have Managed Identity enabled' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.compute/virtualmachines' `
                -CurrentValue '0 Virtual Machines found in scope' `
                -ExpectedValue 'SystemAssigned or UserAssigned Managed Identity' `
                -RemediationHint 'No Virtual Machines to evaluate.'))
        } else {
            foreach ($vm in $vms) {
                $hasIdentity = -not [string]::IsNullOrWhiteSpace($vm.identityType) -and ($vm.identityType -ine 'None')
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'CMP-03' -Area $area -ControlName 'Virtual Machines have Managed Identity enabled' `
                    -Severity 'Medium' -Status $(if ($hasIdentity) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $vm.name -ResourceGroup $vm.resourceGroup -ResourceType $vm.type -ResourceId $vm.id `
                    -CurrentValue $(if ($hasIdentity) { $vm.identityType } else { 'None' }) `
                    -ExpectedValue 'SystemAssigned or UserAssigned' `
                    -RemediationHint 'Enable a System-Assigned or User-Assigned Managed Identity on the VM to avoid hardcoded credentials.'))
            }
        }
    }

    # Query App Services / Function Apps once for CMP-04 and CMP-05
    $webApps = @()
    $webAppErr = $null
    if ($needCmp04 -or $needCmp05) {
        try {
            $appQuery = @"
Resources
| where type =~ 'microsoft.web/sites'
| project id, name, resourceGroup, type, kind, tags, httpsOnly = properties.httpsOnly
"@
            $rawApps = Invoke-ArgQuery -Query $appQuery -SubscriptionId $subId
            $webApps = @($rawApps | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
        } catch {
            $webAppErr = $_.Exception.Message
        }
    }

    # CMP-04: App Services / Function Apps enforce HTTPS Only
    if ($needCmp04) {
        if ($webAppErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-04' -Area $area -ControlName 'App Services and Function Apps enforce HTTPS Only' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.web/sites' `
                -CurrentValue "ARG query failed: $webAppErr" `
                -ExpectedValue 'httpsOnly = true' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($webApps.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-04' -Area $area -ControlName 'App Services and Function Apps enforce HTTPS Only' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.web/sites' `
                -CurrentValue '0 App Services / Function Apps found in scope' `
                -ExpectedValue 'httpsOnly = true' `
                -RemediationHint 'No App Services to evaluate.'))
        } else {
            foreach ($app in $webApps) {
                $ok = ($app.httpsOnly -eq $true)
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'CMP-04' -Area $area -ControlName 'App Services and Function Apps enforce HTTPS Only' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $app.name -ResourceGroup $app.resourceGroup -ResourceType $app.type -ResourceId $app.id `
                    -CurrentValue "httpsOnly=$($app.httpsOnly)" `
                    -ExpectedValue 'httpsOnly = true' `
                    -RemediationHint 'Enable HTTPS Only in App Service Configuration -> General settings.'))
            }
        }
    }

    # CMP-05: App Services / Function Apps enforce Min TLS 1.2 & Secure FTP
    if ($needCmp05) {
        if ($webAppErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-05' -Area $area -ControlName 'App Services enforce Min TLS 1.2 and FTPS-only/Disabled' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.web/sites' `
                -CurrentValue "ARG query failed: $webAppErr" `
                -ExpectedValue 'minTlsVersion >= 1.2 and ftpsState in (Disabled, FtpsOnly)' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($webApps.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-05' -Area $area -ControlName 'App Services enforce Min TLS 1.2 and FTPS-only/Disabled' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.web/sites' `
                -CurrentValue '0 App Services / Function Apps found in scope' `
                -ExpectedValue 'minTlsVersion >= 1.2 and ftpsState in (Disabled, FtpsOnly)' `
                -RemediationHint 'No App Services to evaluate.'))
        } else {
            foreach ($app in $webApps) {
                try {
                    $siteCfg = Invoke-ArmRestGet -Path "$($app.id)/config/web?api-version=2023-12-01"
                    $tls = [string]$siteCfg.properties.minTlsVersion
                    $ftps = [string]$siteCfg.properties.ftpsState

                    $tlsOk = $false
                    if ($tls -match '^\d+\.\d+$') {
                        $tlsOk = ([version]$tls -ge [version]'1.2')
                    }
                    $ftpsOk = ($ftps -ieq 'Disabled' -or $ftps -ieq 'FtpsOnly')
                    $allOk = ($tlsOk -and $ftpsOk)

                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'CMP-05' -Area $area -ControlName 'App Services enforce Min TLS 1.2 and FTPS-only/Disabled' `
                        -Severity 'High' -Status $(if ($allOk) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $app.name -ResourceGroup $app.resourceGroup -ResourceType $app.type -ResourceId $app.id `
                        -CurrentValue "minTlsVersion=$tls, ftpsState=$ftps" `
                        -ExpectedValue 'minTlsVersion >= 1.2 and ftpsState in (Disabled, FtpsOnly)' `
                        -RemediationHint 'Set Minimum TLS Version to 1.2 (or 1.3) and FTP state to Disabled or FTPS only.'))
                } catch {
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'CMP-05' -Area $area -ControlName 'App Services enforce Min TLS 1.2 and FTPS-only/Disabled' `
                        -Severity 'High' -Status 'Error' `
                        -ResourceName $app.name -ResourceGroup $app.resourceGroup -ResourceType $app.type -ResourceId $app.id `
                        -CurrentValue "Failed to read site config: $($_.Exception.Message)" `
                        -ExpectedValue 'minTlsVersion >= 1.2 and ftpsState in (Disabled, FtpsOnly)' `
                        -RemediationHint 'Ensure Reader access to Microsoft.Web/sites/config/read.'))
                }
            }
        }
    }

    # CMP-06: Managed Disks encrypted at rest
    if ($needCmp06) {
        $encMode = if ($cfg.thresholds.diskEncryptionMode) { [string]$cfg.thresholds.diskEncryptionMode } else { 'Any' }
        $expectedEnc = if ($encMode -ieq 'CMKOrADE') {
            'Customer-Managed Key (CMK), Double Encryption, or Azure Disk Encryption (ADE)'
        } else {
            'Encrypted at rest (SSE with PMK/CMK/Double Encryption or ADE)'
        }

        if ($diskQueryErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-06' -Area $area -ControlName 'Managed Disks encrypted at rest' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.compute/disks' `
                -CurrentValue "ARG query failed: $diskQueryErr" `
                -ExpectedValue $expectedEnc `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($disks.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-06' -Area $area -ControlName 'Managed Disks encrypted at rest' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.compute/disks' `
                -CurrentValue '0 Managed Disks found in scope' `
                -ExpectedValue $expectedEnc `
                -RemediationHint 'No Managed Disks to evaluate.'))
        } else {
            foreach ($d in $disks) {
                $encType = if ($d.encryptionType) { $d.encryptionType } else { 'None/Unknown' }
                $isAde   = ($d.adeEnabled -eq $true)
                $isCmk   = ($encType -ieq 'EncryptionAtRestWithCustomerKey') -or ($encType -ieq 'EncryptionAtRestWithPlatformAndCustomerKeys')
                $isPmk   = ($encType -ieq 'EncryptionAtRestWithPlatformKey')

                $isCompliant = if ($encMode -ieq 'CMKOrADE') {
                    ($isCmk -or $isAde)
                } else {
                    ($isPmk -or $isCmk -or $isAde)
                }

                $currDesc = "encryptionType=$encType" + $(if ($isAde) { ', ADE=Enabled' } else { ', ADE=Disabled' })
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'CMP-06' -Area $area -ControlName 'Managed Disks encrypted at rest' `
                    -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $d.name -ResourceGroup $d.resourceGroup -ResourceType $d.type -ResourceId $d.id `
                    -CurrentValue $currDesc `
                    -ExpectedValue $expectedEnc `
                    -RemediationHint 'Enable Customer-Managed Key (Disk Encryption Set) or Encryption at Host for enhanced disk encryption compliance.'))
            }
        }
    }

    # CMP-07: Virtual Machines have Encryption at Host enabled
    if ($needCmp07) {
        if ($vmQueryErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-07' -Area $area -ControlName 'Virtual Machines have Encryption at Host enabled' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.compute/virtualmachines' `
                -CurrentValue "ARG query failed: $vmQueryErr" `
                -ExpectedValue 'securityProfile.encryptionAtHost = true' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($vms.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-07' -Area $area -ControlName 'Virtual Machines have Encryption at Host enabled' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.compute/virtualmachines' `
                -CurrentValue '0 Virtual Machines found in scope' `
                -ExpectedValue 'securityProfile.encryptionAtHost = true' `
                -RemediationHint 'No Virtual Machines to evaluate.'))
        } else {
            foreach ($vm in $vms) {
                $encHost = ($vm.encryptionAtHost -eq $true)
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'CMP-07' -Area $area -ControlName 'Virtual Machines have Encryption at Host enabled' `
                    -Severity 'Medium' -Status $(if ($encHost) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $vm.name -ResourceGroup $vm.resourceGroup -ResourceType $vm.type -ResourceId $vm.id `
                    -CurrentValue $(if ($encHost) { 'EncryptionAtHost=Enabled' } else { 'EncryptionAtHost=Disabled' }) `
                    -ExpectedValue 'securityProfile.encryptionAtHost = true' `
                    -RemediationHint 'Enable Encryption at Host on the VM (requires deallocation and Microsoft.Compute/EncryptionAtHost feature registration).'))
            }
        }
    }

    # CMP-08 (NEW): Azure Container Registries disable admin user and restrict public network access
    if ($needCmp08) {
        try {
            $acrQuery = @"
Resources
| where type =~ 'microsoft.containerregistry/registries'
| project id, name, resourceGroup, type, tags,
          skuName = tostring(sku.name),
          adminUserEnabled = properties.adminUserEnabled,
          publicNetworkAccess = tostring(properties.publicNetworkAccess),
          defaultAction = tostring(properties.networkRuleSet.defaultAction)
"@
            $acrs = Invoke-ArgQuery -Query $acrQuery -SubscriptionId $subId
            $acrs = @($acrs | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($acrs.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'CMP-08' -Area $area -ControlName 'Container Registries disable admin user and restrict public network access' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.containerregistry/registries' `
                    -CurrentValue '0 Container Registries found in scope' `
                    -ExpectedValue 'adminUserEnabled = false and publicNetworkAccess = Disabled (or networkRuleSet.defaultAction = Deny)' `
                    -RemediationHint 'No Container Registries to evaluate.'))
            } else {
                foreach ($acr in $acrs) {
                    $adminOff = ($acr.adminUserEnabled -ne $true)
                    $netRestricted = ($acr.publicNetworkAccess -ieq 'Disabled') -or ($acr.defaultAction -ieq 'Deny')
                    $ok = ($adminOff -and $netRestricted)
                    $pna = if ($acr.publicNetworkAccess) { $acr.publicNetworkAccess } else { 'Enabled' }
                    $da  = if ($acr.defaultAction) { $acr.defaultAction } else { 'Allow' }

                    $canAutoFixAdmin = (-not $adminOff)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'CMP-08' -Area $area -ControlName 'Container Registries disable admin user and restrict public network access' `
                        -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $acr.name -ResourceGroup $acr.resourceGroup -ResourceType $acr.type -ResourceId $acr.id `
                        -CurrentValue "sku=$($acr.skuName), adminUserEnabled=$($acr.adminUserEnabled), publicNetworkAccess=$pna, defaultAction=$da" `
                        -ExpectedValue 'adminUserEnabled = false and publicNetworkAccess = Disabled (or networkRuleSet.defaultAction = Deny)' `
                        -AutoRemediable $canAutoFixAdmin `
                        -RemediationHint 'Disable ACR local admin user (auto-remediable) and restrict public network access via Private Endpoint / IP rules (Premium SKU).'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'CMP-08' -Area $area -ControlName 'Container Registries disable admin user and restrict public network access' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.containerregistry/registries' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'adminUserEnabled = false and restricted public network access' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    return ,$results.ToArray()
}
