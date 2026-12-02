#Requires -Version 5.1

function Invoke-InfraNetworkingCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Infrastructure & Networking'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $needNet01 = Test-ControlSelected -ControlId 'NET-01' -Area $area -Context $Context
    $needNet02 = Test-ControlSelected -ControlId 'NET-02' -Area $area -Context $Context
    $needNet03 = Test-ControlSelected -ControlId 'NET-03' -Area $area -Context $Context
    $needNet04 = Test-ControlSelected -ControlId 'NET-04' -Area $area -Context $Context
    $needNet05 = Test-ControlSelected -ControlId 'NET-05' -Area $area -Context $Context
    $needNet06 = Test-ControlSelected -ControlId 'NET-06' -Area $area -Context $Context
    $needNet07 = Test-ControlSelected -ControlId 'NET-07' -Area $area -Context $Context
    $needNet08 = Test-ControlSelected -ControlId 'NET-08' -Area $area -Context $Context

    # NET-01: NSGs block inbound Internet access to restricted management/DB ports
    if ($needNet01) {
        $restrictedPorts = @($cfg.thresholds.restrictedInboundPorts | ForEach-Object { [int]$_ })
        $anySources = @('*', 'Internet', '0.0.0.0/0', 'Any', '<nw>/0', '::/0')

        try {
            $nsgQuery = @"
Resources
| where type =~ 'microsoft.network/networksecuritygroups'
| project id, name, resourceGroup, type, tags, securityRules = properties.securityRules
"@
            $nsgs = Invoke-ArgQuery -Query $nsgQuery -SubscriptionId $subId
            $nsgs = @($nsgs | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($nsgs.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'NET-01' -Area $area -ControlName 'NSGs block inbound Internet access to management & DB ports' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.network/networksecuritygroups' `
                    -CurrentValue '0 NSGs found in scope' `
                    -ExpectedValue "No inbound Allow from Internet/* to ports: $($restrictedPorts -join ', ')" `
                    -RemediationHint 'No NSGs to evaluate.'))
            } else {
                foreach ($nsg in $nsgs) {
                    $violations = New-Object System.Collections.Generic.List[string]
                    foreach ($rule in @($nsg.securityRules)) {
                        $rp = $rule.properties
                        if (-not $rp) { continue }
                        if ($rp.direction -ine 'Inbound' -or $rp.access -ine 'Allow') { continue }

                        $srcPrefixes = New-Object System.Collections.Generic.List[string]
                        if ($rp.sourceAddressPrefix) { $srcPrefixes.Add([string]$rp.sourceAddressPrefix) }
                        foreach ($sp in @($rp.sourceAddressPrefixes)) {
                            if ($sp) { $srcPrefixes.Add([string]$sp) }
                        }

                        $isOpenSource = $false
                        foreach ($s in $srcPrefixes) {
                            if ($anySources -contains $s) {
                                $isOpenSource = $true
                                break
                            }
                        }
                        if (-not $isOpenSource) { continue }

                        $destPorts = New-Object System.Collections.Generic.List[string]
                        if ($rp.destinationPortRange) { $destPorts.Add([string]$rp.destinationPortRange) }
                        foreach ($dp in @($rp.destinationPortRanges)) {
                            if ($dp) { $destPorts.Add([string]$dp) }
                        }

                        $matchedPorts = Test-NsgPortMatch -RulePortSpecs $destPorts.ToArray() -RestrictedPorts $restrictedPorts
                        if ($matchedPorts.Count -gt 0) {
                            $violations.Add("$($rule.name) [ports: $($matchedPorts -join ', ')]")
                        }
                    }

                    $isCompliant = ($violations.Count -eq 0)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'NET-01' -Area $area -ControlName 'NSGs block inbound Internet access to management & DB ports' `
                        -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $nsg.name -ResourceGroup $nsg.resourceGroup -ResourceType $nsg.type -ResourceId $nsg.id `
                        -CurrentValue $(if ($isCompliant) { 'No overly permissive inbound rules found' } else { "Exposed rules: $($violations -join '; ')" }) `
                        -ExpectedValue "No inbound Allow from Internet/* to ports: $($restrictedPorts -join ', ')" `
                        -RemediationHint 'Restrict source IP prefixes to trusted corporate IPs/VNets or use Azure Bastion/JIT instead of open Internet rules.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-01' -Area $area -ControlName 'NSGs block inbound Internet access to management & DB ports' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.network/networksecuritygroups' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'No inbound Allow from Internet/* to restricted ports' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # NET-02: Subnets have an NSG attached
    if ($needNet02) {
        $exemptSubnets = @($cfg.thresholds.exemptSubnetNames | ForEach-Object { ([string]$_).ToLowerInvariant() })
        try {
            $vnetQuery = @"
Resources
| where type =~ 'microsoft.network/virtualnetworks'
| project id, name, resourceGroup, type, tags, subnets = properties.subnets
"@
            $vnets = Invoke-ArgQuery -Query $vnetQuery -SubscriptionId $subId
            $vnets = @($vnets | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            $evaluatedSubnets = 0
            foreach ($vnet in $vnets) {
                foreach ($subnet in @($vnet.subnets)) {
                    $sName = [string]$subnet.name
                    if ($exemptSubnets -contains $sName.ToLowerInvariant()) { continue }
                    $evaluatedSubnets++
                    $hasNsg = ($null -ne $subnet.properties -and $null -ne $subnet.properties.networkSecurityGroup -and -not [string]::IsNullOrWhiteSpace($subnet.properties.networkSecurityGroup.id))
                    $nsgName = if ($hasNsg) { ($subnet.properties.networkSecurityGroup.id -split '/')[-1] } else { 'None' }

                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'NET-02' -Area $area -ControlName 'Subnets have a Network Security Group attached' `
                        -Severity 'Medium' -Status $(if ($hasNsg) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName "$($vnet.name)/$sName" -ResourceGroup $vnet.resourceGroup `
                        -ResourceType 'microsoft.network/virtualnetworks/subnets' -ResourceId $subnet.id `
                        -CurrentValue "NSG: $nsgName" `
                        -ExpectedValue 'NSG attached to subnet' `
                        -RemediationHint 'Associate an NSG with the subnet after validating required traffic flows.'))
                }
            }

            if ($evaluatedSubnets -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'NET-02' -Area $area -ControlName 'Subnets have a Network Security Group attached' `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.network/virtualnetworks/subnets' `
                    -CurrentValue '0 non-exempt subnets found in scope' `
                    -ExpectedValue 'NSG attached to subnet' `
                    -RemediationHint 'No subnets to evaluate.'))
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-02' -Area $area -ControlName 'Subnets have a Network Security Group attached' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.network/virtualnetworks/subnets' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'NSG attached to subnet' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # Query Storage Accounts once for NET-03, NET-04, NET-05, and NET-07
    $storageAccounts = @()
    $saErr = $null
    if ($needNet03 -or $needNet04 -or $needNet05 -or $needNet07) {
        try {
            $saQuery = @"
Resources
| where type =~ 'microsoft.storage/storageaccounts'
| project id, name, resourceGroup, type, tags,
          httpsOnly = properties.supportsHttpsTrafficOnly,
          minTls = tostring(properties.minimumTlsVersion),
          allowBlobPublic = properties.allowBlobPublicAccess,
          allowSharedKey = properties.allowSharedKeyAccess,
          publicNetworkAccess = tostring(properties.publicNetworkAccess),
          defaultAction = tostring(properties.networkAcls.defaultAction)
"@
            $rawSas = Invoke-ArgQuery -Query $saQuery -SubscriptionId $subId
            $storageAccounts = @($rawSas | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
        } catch {
            $saErr = $_.Exception.Message
        }
    }

    # NET-03: Storage Accounts enforce HTTPS Only & Min TLS 1.2
    if ($needNet03) {
        if ($saErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-03' -Area $area -ControlName 'Storage Accounts enforce HTTPS Only and Min TLS 1.2' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue "ARG query failed: $saErr" -ExpectedValue 'supportsHttpsTrafficOnly = true and minimumTlsVersion = TLS1_2' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($storageAccounts.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-03' -Area $area -ControlName 'Storage Accounts enforce HTTPS Only and Min TLS 1.2' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue '0 Storage Accounts found in scope' -ExpectedValue 'supportsHttpsTrafficOnly = true and minimumTlsVersion = TLS1_2' `
                -RemediationHint 'No Storage Accounts to evaluate.'))
        } else {
            foreach ($sa in $storageAccounts) {
                $httpsOk = ($sa.httpsOnly -eq $true)
                $tlsOk   = ($sa.minTls -ieq 'TLS1_2' -or $sa.minTls -ieq 'TLS1_3')
                $ok = ($httpsOk -and $tlsOk)
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'NET-03' -Area $area -ControlName 'Storage Accounts enforce HTTPS Only and Min TLS 1.2' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                    -CurrentValue "httpsOnly=$($sa.httpsOnly), minimumTlsVersion=$($sa.minTls)" `
                    -ExpectedValue 'supportsHttpsTrafficOnly = true and minimumTlsVersion >= TLS1_2' `
                    -RemediationHint 'Enable Secure transfer required and set Minimum TLS version to Version 1.2.'))
            }
        }
    }

    # NET-04: Storage Accounts disable public blob access
    if ($needNet04) {
        if ($saErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-04' -Area $area -ControlName 'Storage Accounts disable anonymous public blob access' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue "ARG query failed: $saErr" -ExpectedValue 'allowBlobPublicAccess = false' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($storageAccounts.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-04' -Area $area -ControlName 'Storage Accounts disable anonymous public blob access' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue '0 Storage Accounts found in scope' -ExpectedValue 'allowBlobPublicAccess = false' `
                -RemediationHint 'No Storage Accounts to evaluate.'))
        } else {
            foreach ($sa in $storageAccounts) {
                $ok = ($sa.allowBlobPublic -eq $false)
                $valDisplay = if ($null -eq $sa.allowBlobPublic) { 'null (defaults to allowed)' } else { [string]$sa.allowBlobPublic }
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'NET-04' -Area $area -ControlName 'Storage Accounts disable anonymous public blob access' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                    -CurrentValue "allowBlobPublicAccess=$valDisplay" `
                    -ExpectedValue 'allowBlobPublicAccess = false' `
                    -RemediationHint 'Set Allow Blob anonymous access to Disabled.'))
            }
        }
    }

    # NET-05: Storage Accounts restrict public network access
    if ($needNet05) {
        if ($saErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-05' -Area $area -ControlName 'Storage Accounts restrict public network access' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue "ARG query failed: $saErr" -ExpectedValue 'publicNetworkAccess = Disabled or networkAcls.defaultAction = Deny' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($storageAccounts.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-05' -Area $area -ControlName 'Storage Accounts restrict public network access' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue '0 Storage Accounts found in scope' -ExpectedValue 'publicNetworkAccess = Disabled or networkAcls.defaultAction = Deny' `
                -RemediationHint 'No Storage Accounts to evaluate.'))
        } else {
            foreach ($sa in $storageAccounts) {
                $ok = ($sa.publicNetworkAccess -ieq 'Disabled') -or ($sa.defaultAction -ieq 'Deny')
                $pna = if ($sa.publicNetworkAccess) { $sa.publicNetworkAccess } else { 'Enabled (default)' }
                $da  = if ($sa.defaultAction) { $sa.defaultAction } else { 'Allow (default)' }
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'NET-05' -Area $area -ControlName 'Storage Accounts restrict public network access' `
                    -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                    -CurrentValue "publicNetworkAccess=$pna, defaultAction=$da" `
                    -ExpectedValue 'publicNetworkAccess = Disabled or networkAcls.defaultAction = Deny' `
                    -RemediationHint 'Configure Storage firewall defaultAction=Deny with selected VNets/IPs or Private Endpoints.'))
            }
        }
    }

    # NET-06: Azure SQL Servers enforce Min TLS 1.2 and block open firewall rules
    if ($needNet06) {
        $flagAllowAzure = [bool]$cfg.thresholds.sqlFlagAllowAzureServicesRule
        try {
            $sqlQuery = @"
Resources
| where type =~ 'microsoft.sql/servers'
| project id, name, resourceGroup, type, tags,
          minTls = tostring(properties.minimalTlsVersion),
          publicNetworkAccess = tostring(properties.publicNetworkAccess)
"@
            $sqlServers = Invoke-ArgQuery -Query $sqlQuery -SubscriptionId $subId
            $sqlServers = @($sqlServers | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($sqlServers.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'NET-06' -Area $area -ControlName 'Azure SQL Servers enforce Min TLS 1.2 and block open firewall rules' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.sql/servers' `
                    -CurrentValue '0 Azure SQL Servers found in scope' `
                    -ExpectedValue 'minimalTlsVersion >= 1.2 and no wide-open firewall rules' `
                    -RemediationHint 'No Azure SQL Servers to evaluate.'))
            } else {
                foreach ($sql in $sqlServers) {
                    $issues = New-Object System.Collections.Generic.List[string]
                    $tlsOk = $false
                    if ($sql.minTls -match '^\d+\.\d+$') {
                        $tlsOk = ([version]$sql.minTls -ge [version]'1.2')
                    }
                    if (-not $tlsOk) {
                        $issues.Add("minimalTlsVersion=$($sql.minTls)")
                    }

                    $fwSummary = 'PublicNetworkAccess=Disabled'
                    if ($sql.publicNetworkAccess -ine 'Disabled') {
                        try {
                            $fwRules = Invoke-ArmRestGet -Path "$($sql.id)/firewallRules?api-version=2023-08-01-preview" -Paginate
                            $openRules = New-Object System.Collections.Generic.List[string]
                            foreach ($fw in $fwRules) {
                                $sIp = [string]$fw.properties.startIpAddress
                                $eIp = [string]$fw.properties.endIpAddress
                                if ($sIp -eq '0.0.0.0' -and $eIp -eq '255.255.255.255') {
                                    $openRules.Add("$($fw.name) (0.0.0.0-255.255.255.255)")
                                } elseif ($flagAllowAzure -and $sIp -eq '0.0.0.0' -and $eIp -eq '0.0.0.0') {
                                    $openRules.Add("$($fw.name) (AllowAzureServices 0.0.0.0)")
                                }
                            }
                            if ($openRules.Count -gt 0) {
                                $issues.Add("Open firewall rules: $($openRules -join ', ')")
                                $fwSummary = "Open rules: $($openRules -join ', ')"
                            } else {
                                $fwSummary = "$($fwRules.Count) firewall rule(s), none wide-open"
                            }
                        } catch {
                            $issues.Add("Firewall query error: $($_.Exception.Message)")
                            $fwSummary = 'Firewall query failed'
                        }
                    }

                    $ok = ($issues.Count -eq 0)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'NET-06' -Area $area -ControlName 'Azure SQL Servers enforce Min TLS 1.2 and block open firewall rules' `
                        -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $sql.name -ResourceGroup $sql.resourceGroup -ResourceType $sql.type -ResourceId $sql.id `
                        -CurrentValue "minTls=$($sql.minTls); $fwSummary" `
                        -ExpectedValue 'minimalTlsVersion >= 1.2 and no 0.0.0.0-255.255.255.255 (or AllowAzureServices) rules' `
                        -RemediationHint 'Set Minimal TLS Version to 1.2 and remove overly broad firewall rules; prefer Private Endpoints.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-06' -Area $area -ControlName 'Azure SQL Servers enforce Min TLS 1.2 and block open firewall rules' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.sql/servers' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'minimalTlsVersion >= 1.2 and no open firewall rules' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # NET-07 (NEW): Storage Accounts disable Shared Key authorization
    if ($needNet07) {
        if ($saErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-07' -Area $area -ControlName 'Storage Accounts disable Shared Key authorization' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue "ARG query failed: $saErr" -ExpectedValue 'allowSharedKeyAccess = false' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($storageAccounts.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-07' -Area $area -ControlName 'Storage Accounts disable Shared Key authorization' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue '0 Storage Accounts found in scope' -ExpectedValue 'allowSharedKeyAccess = false' `
                -RemediationHint 'No Storage Accounts to evaluate.'))
        } else {
            foreach ($sa in $storageAccounts) {
                $ok = ($sa.allowSharedKey -eq $false)
                $valDisplay = if ($null -eq $sa.allowSharedKey) { 'null (defaults to true/allowed)' } else { [string]$sa.allowSharedKey }
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'NET-07' -Area $area -ControlName 'Storage Accounts disable Shared Key authorization' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                    -CurrentValue "allowSharedKeyAccess=$valDisplay" `
                    -ExpectedValue 'allowSharedKeyAccess = false' `
                    -RemediationHint 'Migrate clients/SAS workflows to Microsoft Entra RBAC authorization before setting allowSharedKeyAccess = false.'))
            }
        }
    }

    # NET-08 (NEW): Public IP exposure beyond VM NICs (orphaned, Basic SKU, or unapproved attachment types)
    if ($needNet08) {
        $allowedAttachTypes = if ($cfg.thresholds.allowedPublicIpAttachmentTypes) {
            @($cfg.thresholds.allowedPublicIpAttachmentTypes | ForEach-Object { ([string]$_).ToLowerInvariant() })
        } else {
            @(
                'microsoft.network/applicationgateways',
                'microsoft.network/azurefirewalls',
                'microsoft.network/bastionhosts',
                'microsoft.network/virtualnetworkgateways',
                'microsoft.network/natgateways'
            )
        }

        try {
            $pipQuery = @"
Resources
| where type =~ 'microsoft.network/publicipaddresses'
| project id, name, resourceGroup, type, tags,
          skuName = tostring(sku.name),
          ipAddress = tostring(properties.ipAddress),
          ipConfigId = tostring(properties.ipConfiguration.id),
          natGatewayId = tostring(properties.natGateway.id)
"@
            $pips = Invoke-ArgQuery -Query $pipQuery -SubscriptionId $subId
            $pips = @($pips | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            # Filter out Public IPs attached directly to VM NICs (already evaluated by CMP-01)
            $nonNicPips = @($pips | Where-Object {
                -not ($_.ipConfigId -and ($_.ipConfigId -imatch '/providers/microsoft\.network/networkinterfaces/'))
            })

            if ($nonNicPips.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'NET-08' -Area $area -ControlName 'Public IP exposure beyond VM NICs restricted (no Basic SKU, orphaned, or unapproved PIPs)' `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.network/publicipaddresses' `
                    -CurrentValue '0 non-VM-NIC Public IPs found in scope' `
                    -ExpectedValue 'Standard SKU Public IPs attached only to approved ingress/egress types' `
                    -RemediationHint 'No non-NIC Public IPs to evaluate.'))
            } else {
                foreach ($pip in $nonNicPips) {
                    $sku = if ($pip.skuName) { $pip.skuName } else { 'Basic' }
                    $targetId = if (-not [string]::IsNullOrWhiteSpace($pip.natGatewayId)) { $pip.natGatewayId } else { $pip.ipConfigId }
                    $attachType = 'Orphaned (Unattached)'
                    $attachResName = 'None'

                    if (-not [string]::IsNullOrWhiteSpace($targetId) -and ($targetId -imatch '/providers/([^/]+/[^/]+)/([^/]+)')) {
                        $attachType = $Matches[1].ToLowerInvariant()
                        $attachResName = $Matches[2]
                    }

                    $issues = New-Object System.Collections.Generic.List[string]
                    if ($sku -ine 'Standard') {
                        $issues.Add("SKU=$sku (Basic SKU deprecated/insecure)")
                    }
                    if ($attachType -eq 'Orphaned (Unattached)') {
                        $issues.Add('Orphaned/unattached Public IP')
                    } elseif (-not ($allowedAttachTypes -contains $attachType)) {
                        $issues.Add("Attached to unapproved type '$attachType' ($attachResName)")
                    }

                    $ok = ($issues.Count -eq 0)
                    $ipLabel = if ($pip.ipAddress) { $pip.ipAddress } else { 'Dynamic/Unallocated' }
                    $currVal = if ($ok) {
                        "SKU=$sku, IP=$ipLabel, Attached=$attachType/$attachResName"
                    } else {
                        "SKU=$sku, IP=$ipLabel | Gaps: $($issues -join '; ')"
                    }

                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'NET-08' -Area $area -ControlName 'Public IP exposure beyond VM NICs restricted (no Basic SKU, orphaned, or unapproved PIPs)' `
                        -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $pip.name -ResourceGroup $pip.resourceGroup -ResourceType $pip.type -ResourceId $pip.id `
                        -CurrentValue $currVal `
                        -ExpectedValue "Standard SKU attached to approved type ($($allowedAttachTypes -join ', '))" `
                        -RemediationHint 'Delete orphaned Public IPs, upgrade Basic SKU to Standard, and restrict public endpoints to approved ingress/egress gateways.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'NET-08' -Area $area -ControlName 'Public IP exposure beyond VM NICs restricted (no Basic SKU, orphaned, or unapproved PIPs)' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.network/publicipaddresses' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'Standard SKU Public IPs attached only to approved types' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    return ,$results.ToArray()
}
