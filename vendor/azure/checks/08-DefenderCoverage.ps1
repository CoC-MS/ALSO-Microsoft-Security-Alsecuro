#Requires -Version 5.1

function Invoke-DefenderCoverageCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Defender for Cloud'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $needMdc01 = Test-ControlSelected -ControlId 'MDC-01' -Area $area -Context $Context
    $needMdc02 = Test-ControlSelected -ControlId 'MDC-02' -Area $area -Context $Context

    # MDC-01: Microsoft Defender for Cloud (MDC) plan coverage status (strictly pricings visibility, no MDC recommendations/MCSB)
    if ($needMdc01) {
        $expectedPlans = if ($cfg.thresholds.expectedDefenderPlans) {
            @($cfg.thresholds.expectedDefenderPlans)
        } else {
            @('CloudPosture', 'VirtualMachines', 'StorageAccounts', 'SqlServers', 'KeyVaults', 'Containers', 'AppServices', 'Arm', 'OpenSourceRelationalDatabases', 'CosmosDbs')
        }

        $planResourceTypes = @{
            'VirtualMachines'               = @('microsoft.compute/virtualmachines', 'microsoft.compute/virtualmachinescalesets')
            'StorageAccounts'               = @('microsoft.storage/storageaccounts')
            'SqlServers'                    = @('microsoft.sql/servers')
            'KeyVaults'                     = @('microsoft.keyvault/vaults')
            'Containers'                    = @('microsoft.containerservice/managedclusters', 'microsoft.containerregistry/registries')
            'AppServices'                   = @('microsoft.web/sites')
            'OpenSourceRelationalDatabases' = @('microsoft.dbforpostgresql/flexibleservers', 'microsoft.dbforpostgresql/servers', 'microsoft.dbformysql/flexibleservers', 'microsoft.dbformysql/servers', 'microsoft.dbformariadb/servers')
            'CosmosDbs'                     = @('microsoft.documentdb/databaseaccounts')
        }

        try {
            $pricings = $null
            try {
                $pricings = Invoke-ArmRestGet -Path "/subscriptions/$subId/providers/Microsoft.Security/pricings?api-version=2024-01-01" -Paginate
            } catch {
                $pricings = Invoke-ArmRestGet -Path "/subscriptions/$subId/providers/Microsoft.Security/pricings?api-version=2023-01-01" -Paginate
            }

            $pricingMap = @{}
            foreach ($p in @($pricings)) {
                if ($p.name) {
                    $pricingMap[$p.name.ToLowerInvariant()] = $p
                }
            }

            $typeCounts = @{}
            $typeCountsLoaded = $false
            try {
                $countQuery = @"
Resources
| summarize cnt = count() by rtype = tolower(type)
"@
                $countRows = Invoke-ArgQuery -Query $countQuery -SubscriptionId $subId
                $typeCountsLoaded = $true
                foreach ($row in @($countRows)) {
                    if ($row.rtype) {
                        $typeCounts[$row.rtype.ToLowerInvariant()] = [int]$row.cnt
                    }
                }
            } catch {
                Write-Verbose "ARG resource type summary unavailable for MDC-01: $($_.Exception.Message)"
            }

            foreach ($planName in $expectedPlans) {
                $planKey = $planName.ToLowerInvariant()
                $planObj = if ($pricingMap.ContainsKey($planKey)) { $pricingMap[$planKey] } else { $null }

                if ($null -ne $planObj -and $planObj.properties -and $planObj.properties.deprecated -eq $true) {
                    continue
                }

                $tier = if ($planObj -and $planObj.properties -and $planObj.properties.pricingTier) {
                    [string]$planObj.properties.pricingTier
                } else {
                    'Free'
                }

                $subPlan = if ($planObj -and $planObj.properties -and $planObj.properties.subPlan) {
                    " ($($planObj.properties.subPlan))"
                } else { '' }

                $enabledExts = @()
                if ($planObj -and $planObj.properties -and $planObj.properties.extensions) {
                    $enabledExts = @($planObj.properties.extensions | Where-Object { $_.isEnabled -ieq 'True' } | Select-Object -ExpandProperty name)
                }
                $extNote = if ($enabledExts.Count -gt 0) { " | Extensions: $($enabledExts -join ', ')" } else { '' }

                $isSubWidePlan = -not $planResourceTypes.ContainsKey($planName)
                $resourceCount = 0
                if (-not $isSubWidePlan) {
                    foreach ($rt in $planResourceTypes[$planName]) {
                        if ($typeCounts.ContainsKey($rt)) {
                            $resourceCount += $typeCounts[$rt]
                        }
                    }
                }

                if ($tier -ieq 'Standard') {
                    $status = 'Compliant'
                    $currVal = if ($isSubWidePlan) {
                        "Standard$subPlan$extNote"
                    } else {
                        "Standard$subPlan ($resourceCount matching resource(s))$extNote"
                    }
                    $hint = 'Defender plan active.'
                } elseif (-not $isSubWidePlan -and $resourceCount -eq 0 -and $typeCountsLoaded) {
                    $status = 'NotApplicable'
                    $currVal = 'Free (0 matching workload resources in subscription)'
                    $hint = "No deployed resources for Defender for $planName in this subscription."
                } else {
                    $status = 'NonCompliant'
                    $currVal = if ($isSubWidePlan) {
                        'Free (Plan not enabled)'
                    } else {
                        "Free (Not covered - $resourceCount matching resource(s) deployed)"
                    }
                    $hint = "Enable Microsoft Defender for $planName (Standard tier) or record a waiver if compensating controls are used."
                }

                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'MDC-01' -Area $area -ControlName "Defender for Cloud coverage: $planName" `
                    -Severity 'Medium' -Status $status `
                    -ResourceName "Defender/$planName" -ResourceType 'Microsoft.Security/pricings' `
                    -ResourceId $(if ($planObj -and $planObj.id) { $planObj.id } else { "/subscriptions/$subId/providers/Microsoft.Security/pricings/$planName" }) `
                    -CurrentValue $currVal `
                    -ExpectedValue "Standard tier enabled for active workloads ($planName)" `
                    -RemediationHint $hint))
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'MDC-01' -Area $area -ControlName 'Defender for Cloud plan coverage status' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'Microsoft.Security/pricings' `
                -CurrentValue "Failed to query Microsoft.Security/pricings: $($_.Exception.Message)" `
                -ExpectedValue 'Defender for Cloud pricing tier visibility' `
                -RemediationHint 'Ensure Reader or Security Reader permissions on Microsoft.Security/pricings.'))
        }
    }

    # MDC-02: Security Contact email & alert notifications configured (supports 2023-12-01-preview & 2020-01-01-preview schemas)
    if ($needMdc02) {
        try {
            $contacts = $null
            try {
                $contacts = Invoke-ArmRestGet -Path "/subscriptions/$subId/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview" -Paginate
            } catch {
                $contacts = Invoke-ArmRestGet -Path "/subscriptions/$subId/providers/Microsoft.Security/securityContacts?api-version=2020-01-01-preview" -Paginate
            }

            $validContact = $false
            $contactEmails = New-Object System.Collections.Generic.List[string]
            $alertsConfigured = $false

            foreach ($c in @($contacts)) {
                $cp = $c.properties
                if (-not $cp) { continue }
                if ($cp.PSObject.Properties['isEnabled'] -and $cp.isEnabled -eq $false) {
                    continue
                }
                if (-not [string]::IsNullOrWhiteSpace([string]$cp.emails)) {
                    $validContact = $true
                    $contactEmails.Add([string]$cp.emails)
                }
                if ($cp.PSObject.Properties['notificationsSources'] -and $null -ne $cp.notificationsSources) {
                    foreach ($src in @($cp.notificationsSources)) {
                        if ($src.sourceType -ieq 'Alert') {
                            $alertsConfigured = $true
                            break
                        }
                    }
                } elseif ($cp.PSObject.Properties['alertNotifications'] -and $cp.alertNotifications -and ($cp.alertNotifications.state -ieq 'On')) {
                    $alertsConfigured = $true
                }
            }

            $ok = ($validContact -and $alertsConfigured)
            $currVal = if ($ok) {
                "Emails: $($contactEmails -join '; ') (Alert notifications: On)"
            } elseif ($validContact) {
                "Emails: $($contactEmails -join '; ') (Alert notifications: Off)"
            } else {
                'No security contact email configured'
            }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'MDC-02' -Area $area -ControlName 'Security contact email and alert notifications configured' `
                -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                -ResourceType 'Microsoft.Security/securityContacts' `
                -CurrentValue $currVal `
                -ExpectedValue 'Security contact email set with alert notifications enabled' `
                -RemediationHint 'Configure a security contact email and enable alert notifications (available on Free tier).'))
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'MDC-02' -Area $area -ControlName 'Security contact email and alert notifications configured' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'Microsoft.Security/securityContacts' `
                -CurrentValue "Failed to read securityContacts: $($_.Exception.Message)" `
                -ExpectedValue 'Security contact email set with alert notifications enabled' `
                -RemediationHint 'Ensure Reader or Security Reader permissions on Microsoft.Security/securityContacts.'))
        }
    }

    return ,$results.ToArray()
}
