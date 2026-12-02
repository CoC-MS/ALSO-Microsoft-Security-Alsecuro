#Requires -Version 5.1

function Invoke-ClusterCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Clusters (AKS)'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $needAks01 = Test-ControlSelected -ControlId 'AKS-01' -Area $area -Context $Context
    $needAks02 = Test-ControlSelected -ControlId 'AKS-02' -Area $area -Context $Context
    $needAks03 = Test-ControlSelected -ControlId 'AKS-03' -Area $area -Context $Context
    $needAks04 = Test-ControlSelected -ControlId 'AKS-04' -Area $area -Context $Context
    $needAks05 = Test-ControlSelected -ControlId 'AKS-05' -Area $area -Context $Context

    if (-not ($needAks01 -or $needAks02 -or $needAks03 -or $needAks04 -or $needAks05)) {
        return ,$results.ToArray()
    }

    $clusters = @()
    $aksErr = $null
    try {
        $aksQuery = @"
Resources
| where type =~ 'microsoft.containerservice/managedclusters'
| project id, name, resourceGroup, type, tags,
          identityType = tostring(identity.type),
          enableRBAC = properties.enableRBAC,
          aadManaged = properties.aadProfile.managed,
          aadAzureRbac = properties.aadProfile.enableAzureRBAC,
          disableLocalAccounts = properties.disableLocalAccounts,
          enablePrivateCluster = properties.apiServerAccessProfile.enablePrivateCluster,
          authorizedIPRanges = properties.apiServerAccessProfile.authorizedIPRanges,
          networkPolicy = tostring(properties.networkProfile.networkPolicy),
          omsEnabled = properties.addonProfiles.omsagent.enabled,
          metricsEnabled = properties.azureMonitorProfile.metrics.enabled,
          k8sVersion = tostring(properties.currentKubernetesVersion)
"@
        $rawClusters = Invoke-ArgQuery -Query $aksQuery -SubscriptionId $subId
        $clusters = @($rawClusters | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
    } catch {
        $aksErr = $_.Exception.Message
    }

    # AKS-01: Kubernetes RBAC, Managed Entra ID integration & local accounts disabled
    if ($needAks01) {
        if ($aksErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-01' -Area $area -ControlName 'AKS enforces RBAC, Entra ID integration, and disables local accounts' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue "ARG query failed: $aksErr" `
                -ExpectedValue 'enableRBAC=true, aadProfile.managed=true, disableLocalAccounts=true' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($clusters.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-01' -Area $area -ControlName 'AKS enforces RBAC, Entra ID integration, and disables local accounts' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue '0 AKS clusters found in scope' `
                -ExpectedValue 'enableRBAC=true, aadProfile.managed=true, disableLocalAccounts=true' `
                -RemediationHint 'No AKS clusters to evaluate.'))
        } else {
            foreach ($c in $clusters) {
                $rbacOk   = ($c.enableRBAC -eq $true)
                $aadOk    = ($c.aadManaged -eq $true)
                $localOff = ($c.disableLocalAccounts -eq $true)
                $ok = ($rbacOk -and $aadOk -and $localOff)

                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'AKS-01' -Area $area -ControlName 'AKS enforces RBAC, Entra ID integration, and disables local accounts' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $c.name -ResourceGroup $c.resourceGroup -ResourceType $c.type -ResourceId $c.id `
                    -CurrentValue "enableRBAC=$($c.enableRBAC), aadManaged=$($c.aadManaged), azureRBAC=$($c.aadAzureRbac), disableLocalAccounts=$($c.disableLocalAccounts)" `
                    -ExpectedValue 'enableRBAC=true, aadProfile.managed=true, disableLocalAccounts=true' `
                    -RemediationHint 'Enable AKS-managed Microsoft Entra ID integration with Azure RBAC and disable local cluster accounts.'))
            }
        }
    }

    # AKS-02: AKS API server access restricted
    if ($needAks02) {
        if ($aksErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-02' -Area $area -ControlName 'AKS API server access restricted (Private Cluster or Authorized IP Ranges)' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue "ARG query failed: $aksErr" `
                -ExpectedValue 'Private Cluster enabled OR Authorized IP Ranges configured (no 0.0.0.0/0)' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($clusters.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-02' -Area $area -ControlName 'AKS API server access restricted (Private Cluster or Authorized IP Ranges)' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue '0 AKS clusters found in scope' `
                -ExpectedValue 'Private Cluster enabled OR Authorized IP Ranges configured (no 0.0.0.0/0)' `
                -RemediationHint 'No AKS clusters to evaluate.'))
        } else {
            foreach ($c in $clusters) {
                $isPrivate = ($c.enablePrivateCluster -eq $true)
                $ranges = @($c.authorizedIPRanges | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $hasOpenRange = ($ranges -contains '0.0.0.0/0') -or ($ranges -contains '::/0')
                $hasRestrictedRanges = ($ranges.Count -gt 0 -and -not $hasOpenRange)
                $ok = ($isPrivate -or $hasRestrictedRanges)

                $currVal = if ($isPrivate) {
                    'Private Cluster enabled'
                } elseif ($hasRestrictedRanges) {
                    "Public API restricted to $($ranges.Count) Authorized IP Range(s)"
                } elseif ($hasOpenRange) {
                    'Public API with open 0.0.0.0/0 authorized IP range'
                } else {
                    'Public API server unrestricted (0 authorized IP ranges)'
                }

                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'AKS-02' -Area $area -ControlName 'AKS API server access restricted (Private Cluster or Authorized IP Ranges)' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $c.name -ResourceGroup $c.resourceGroup -ResourceType $c.type -ResourceId $c.id `
                    -CurrentValue $currVal `
                    -ExpectedValue 'Private Cluster enabled OR Authorized IP Ranges configured (no 0.0.0.0/0)' `
                    -RemediationHint 'Enable AKS Private Cluster or configure API Server Authorized IP Ranges limited to trusted corporate/CI-CD egress IPs.'))
            }
        }
    }

    # AKS-03: AKS Network Policy configured
    if ($needAks03) {
        if ($aksErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-03' -Area $area -ControlName 'AKS clusters have a Network Policy configured' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue "ARG query failed: $aksErr" `
                -ExpectedValue 'networkProfile.networkPolicy set (azure, calico, or cilium)' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($clusters.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-03' -Area $area -ControlName 'AKS clusters have a Network Policy configured' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue '0 AKS clusters found in scope' `
                -ExpectedValue 'networkProfile.networkPolicy set (azure, calico, or cilium)' `
                -RemediationHint 'No AKS clusters to evaluate.'))
        } else {
            foreach ($c in $clusters) {
                $hasNetPol = -not [string]::IsNullOrWhiteSpace($c.networkPolicy) -and ($c.networkPolicy -ine 'none')
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'AKS-03' -Area $area -ControlName 'AKS clusters have a Network Policy configured' `
                    -Severity 'Medium' -Status $(if ($hasNetPol) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $c.name -ResourceGroup $c.resourceGroup -ResourceType $c.type -ResourceId $c.id `
                    -CurrentValue $(if ($hasNetPol) { "networkPolicy=$($c.networkPolicy)" } else { 'None' }) `
                    -ExpectedValue 'networkProfile.networkPolicy set (azure, calico, or cilium)' `
                    -RemediationHint 'Configure Azure Network Policy, Calico, or Cilium to restrict pod-to-pod traffic.'))
            }
        }
    }

    # AKS-04: AKS Managed Identity
    if ($needAks04) {
        if ($aksErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-04' -Area $area -ControlName 'AKS clusters use Managed Identity' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue "ARG query failed: $aksErr" `
                -ExpectedValue 'SystemAssigned or UserAssigned Managed Identity' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($clusters.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-04' -Area $area -ControlName 'AKS clusters use Managed Identity' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue '0 AKS clusters found in scope' `
                -ExpectedValue 'SystemAssigned or UserAssigned Managed Identity' `
                -RemediationHint 'No AKS clusters to evaluate.'))
        } else {
            foreach ($c in $clusters) {
                $hasMi = -not [string]::IsNullOrWhiteSpace($c.identityType) -and ($c.identityType -ine 'None')
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'AKS-04' -Area $area -ControlName 'AKS clusters use Managed Identity' `
                    -Severity 'Medium' -Status $(if ($hasMi) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $c.name -ResourceGroup $c.resourceGroup -ResourceType $c.type -ResourceId $c.id `
                    -CurrentValue $(if ($hasMi) { $c.identityType } else { 'Service Principal / None' }) `
                    -ExpectedValue 'SystemAssigned or UserAssigned Managed Identity' `
                    -RemediationHint 'Migrate the AKS cluster from legacy Service Principal to a SystemAssigned or UserAssigned Managed Identity.'))
            }
        }
    }

    # AKS-05: AKS Container Monitoring
    if ($needAks05) {
        if ($aksErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-05' -Area $area -ControlName 'AKS clusters have Container Monitoring enabled' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue "ARG query failed: $aksErr" `
                -ExpectedValue 'Container Insights (omsagent) or Azure Monitor Prometheus metrics enabled' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($clusters.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'AKS-05' -Area $area -ControlName 'AKS clusters have Container Monitoring enabled' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.containerservice/managedclusters' `
                -CurrentValue '0 AKS clusters found in scope' `
                -ExpectedValue 'Container Insights (omsagent) or Azure Monitor Prometheus metrics enabled' `
                -RemediationHint 'No AKS clusters to evaluate.'))
        } else {
            foreach ($c in $clusters) {
                $omsOk     = ($c.omsEnabled -eq $true)
                $metricsOk = ($c.metricsEnabled -eq $true)
                $ok = ($omsOk -or $metricsOk)

                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'AKS-05' -Area $area -ControlName 'AKS clusters have Container Monitoring enabled' `
                    -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $c.name -ResourceGroup $c.resourceGroup -ResourceType $c.type -ResourceId $c.id `
                    -CurrentValue "ContainerInsights(omsagent)=$omsOk, AzureMonitorMetrics=$metricsOk (K8s $($c.k8sVersion))" `
                    -ExpectedValue 'Container Insights (omsagent) or Azure Monitor Prometheus metrics enabled' `
                    -RemediationHint 'Enable Container Insights (Log Analytics monitoring add-on) and diagnostic logs for the AKS control plane.'))
            }
        }
    }

    return ,$results.ToArray()
}
