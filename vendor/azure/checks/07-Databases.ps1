#Requires -Version 5.1

function Invoke-DatabaseCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Databases'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $needDb01 = Test-ControlSelected -ControlId 'DB-01' -Area $area -Context $Context
    $needDb02 = Test-ControlSelected -ControlId 'DB-02' -Area $area -Context $Context
    $needDb03 = Test-ControlSelected -ControlId 'DB-03' -Area $area -Context $Context
    $needDb04 = Test-ControlSelected -ControlId 'DB-04' -Area $area -Context $Context
    $needDb05 = Test-ControlSelected -ControlId 'DB-05' -Area $area -Context $Context

    # DB-01: Azure SQL Databases have Transparent Data Encryption (TDE) enabled
    if ($needDb01) {
        try {
            $sqlDbQuery = @"
Resources
| where type =~ 'microsoft.sql/servers/databases'
| where name !~ 'master'
| project id, name, resourceGroup, type, tags
"@
            $sqlDbs = Invoke-ArgQuery -Query $sqlDbQuery -SubscriptionId $subId
            $sqlDbs = @($sqlDbs | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($sqlDbs.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'DB-01' -Area $area -ControlName 'Azure SQL Databases have Transparent Data Encryption (TDE) enabled' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.sql/servers/databases' `
                    -CurrentValue '0 Azure SQL Databases (non-master) found in scope' `
                    -ExpectedValue 'TDE state = Enabled' `
                    -RemediationHint 'No Azure SQL Databases to evaluate.'))
            } else {
                foreach ($db in $sqlDbs) {
                    try {
                        $tde = Invoke-ArmRestGet -Path "$($db.id)/transparentDataEncryption/current?api-version=2021-11-01"
                        $tdeState = [string]$tde.properties.state
                        $ok = ($tdeState -ieq 'Enabled')
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'DB-01' -Area $area -ControlName 'Azure SQL Databases have Transparent Data Encryption (TDE) enabled' `
                            -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                            -ResourceName $db.name -ResourceGroup $db.resourceGroup -ResourceType $db.type -ResourceId $db.id `
                            -CurrentValue "TDE=$tdeState" `
                            -ExpectedValue 'TDE state = Enabled' `
                            -RemediationHint 'Enable Transparent Data Encryption (TDE) on the Azure SQL Database.'))
                    } catch {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'DB-01' -Area $area -ControlName 'Azure SQL Databases have Transparent Data Encryption (TDE) enabled' `
                            -Severity 'High' -Status 'Error' `
                            -ResourceName $db.name -ResourceGroup $db.resourceGroup -ResourceType $db.type -ResourceId $db.id `
                            -CurrentValue "Failed to read TDE status: $($_.Exception.Message)" `
                            -ExpectedValue 'TDE state = Enabled' `
                            -RemediationHint 'Ensure Reader access to Microsoft.Sql/servers/databases/transparentDataEncryption/read.'))
                    }
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'DB-01' -Area $area -ControlName 'Azure SQL Databases have Transparent Data Encryption (TDE) enabled' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.sql/servers/databases' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'TDE state = Enabled' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # Query Azure SQL Servers once for DB-02 and DB-03
    $sqlServers = @()
    $sqlSrvErr = $null
    if ($needDb02 -or $needDb03) {
        try {
            $sqlSrvQuery = @"
Resources
| where type =~ 'microsoft.sql/servers'
| project id, name, resourceGroup, type, tags,
          aadOnly = properties.administrators.azureADOnlyAuthentication,
          aadAdmin = tostring(properties.administrators.login)
"@
            $rawSql = Invoke-ArgQuery -Query $sqlSrvQuery -SubscriptionId $subId
            $sqlServers = @($rawSql | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
        } catch {
            $sqlSrvErr = $_.Exception.Message
        }
    }

    # DB-02: Azure SQL Servers have Auditing enabled
    if ($needDb02) {
        if ($sqlSrvErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'DB-02' -Area $area -ControlName 'Azure SQL Servers have Auditing enabled' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.sql/servers' `
                -CurrentValue "ARG query failed: $sqlSrvErr" `
                -ExpectedValue 'Server auditingSettings state = Enabled' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($sqlServers.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'DB-02' -Area $area -ControlName 'Azure SQL Servers have Auditing enabled' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.sql/servers' `
                -CurrentValue '0 Azure SQL Servers found in scope' `
                -ExpectedValue 'Server auditingSettings state = Enabled' `
                -RemediationHint 'No Azure SQL Servers to evaluate.'))
        } else {
            foreach ($srv in $sqlServers) {
                try {
                    $audit = Invoke-ArmRestGet -Path "$($srv.id)/auditingSettings/default?api-version=2021-11-01"
                    $auditState = [string]$audit.properties.state
                    $ok = ($auditState -ieq 'Enabled')
                    $dest = if ($ok) {
                        $targets = @()
                        if ($audit.properties.isAzureMonitorTargetEnabled -eq $true) { $targets += 'LogAnalytics/Monitor' }
                        if (-not [string]::IsNullOrWhiteSpace($audit.properties.storageEndpoint)) { $targets += 'Storage' }
                        if ($targets.Count -gt 0) { "Enabled ($($targets -join ', '))" } else { 'Enabled' }
                    } else {
                        "State=$auditState"
                    }

                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'DB-02' -Area $area -ControlName 'Azure SQL Servers have Auditing enabled' `
                        -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $srv.name -ResourceGroup $srv.resourceGroup -ResourceType $srv.type -ResourceId $srv.id `
                        -CurrentValue $dest `
                        -ExpectedValue 'Server auditingSettings state = Enabled' `
                        -RemediationHint 'Enable Azure SQL Server Auditing to Log Analytics, Event Hub, or a Storage Account.'))
                } catch {
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'DB-02' -Area $area -ControlName 'Azure SQL Servers have Auditing enabled' `
                        -Severity 'High' -Status 'Error' `
                        -ResourceName $srv.name -ResourceGroup $srv.resourceGroup -ResourceType $srv.type -ResourceId $srv.id `
                        -CurrentValue "Failed to read auditingSettings: $($_.Exception.Message)" `
                        -ExpectedValue 'Server auditingSettings state = Enabled' `
                        -RemediationHint 'Verify Reader permissions on Microsoft.Sql/servers/auditingSettings/read.'))
                }
            }
        }
    }

    # DB-03: Azure SQL Servers enforce Microsoft Entra-only authentication
    if ($needDb03) {
        if ($sqlSrvErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'DB-03' -Area $area -ControlName 'Azure SQL Servers enforce Microsoft Entra-only authentication' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.sql/servers' `
                -CurrentValue "ARG query failed: $sqlSrvErr" `
                -ExpectedValue 'azureADOnlyAuthentication = true' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($sqlServers.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'DB-03' -Area $area -ControlName 'Azure SQL Servers enforce Microsoft Entra-only authentication' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.sql/servers' `
                -CurrentValue '0 Azure SQL Servers found in scope' `
                -ExpectedValue 'azureADOnlyAuthentication = true' `
                -RemediationHint 'No Azure SQL Servers to evaluate.'))
        } else {
            foreach ($srv in $sqlServers) {
                $ok = ($srv.aadOnly -eq $true)
                $adminNote = if ($srv.aadAdmin) { "EntraAdmin=$($srv.aadAdmin)" } else { 'No Entra Admin set' }
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'DB-03' -Area $area -ControlName 'Azure SQL Servers enforce Microsoft Entra-only authentication' `
                    -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $srv.name -ResourceGroup $srv.resourceGroup -ResourceType $srv.type -ResourceId $srv.id `
                    -CurrentValue "azureADOnlyAuthentication=$($srv.aadOnly) ($adminNote)" `
                    -ExpectedValue 'azureADOnlyAuthentication = true' `
                    -RemediationHint 'Configure a Microsoft Entra administrator and enable Microsoft Entra-only authentication once SQL auth dependencies are migrated.'))
            }
        }
    }

    # DB-04: PostgreSQL & MySQL Flexible Servers enforce SSL/TLS, restricted public access & Entra auth
    if ($needDb04) {
        try {
            $ossQuery = @"
Resources
| where type in~ ('microsoft.dbforpostgresql/flexibleservers', 'microsoft.dbformysql/flexibleservers')
| project id, name, resourceGroup, type, tags,
          publicNetworkAccess = tostring(properties.network.publicNetworkAccess),
          delegatedSubnet = tostring(properties.network.delegatedSubnetResourceId),
          pgEntraAuth = tostring(properties.authConfig.activeDirectoryAuth),
          geoBackup = tostring(properties.backup.geoRedundantBackup)
"@
            $ossServers = Invoke-ArgQuery -Query $ossQuery -SubscriptionId $subId
            $ossServers = @($ossServers | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($ossServers.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'DB-04' -Area $area -ControlName 'PostgreSQL & MySQL Flexible Servers enforce TLS, private/restricted access & Entra auth' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'OSS Flexible Servers' `
                    -CurrentValue '0 PostgreSQL or MySQL Flexible Servers found in scope' `
                    -ExpectedValue 'require_secure_transport=ON, publicNetworkAccess=Disabled (or VNet), Entra auth enabled' `
                    -RemediationHint 'No PostgreSQL/MySQL Flexible Servers to evaluate.'))
            } else {
                foreach ($oss in $ossServers) {
                    $isPg = ($oss.type -imatch 'postgresql')
                    $issues = New-Object System.Collections.Generic.List[string]

                    $isPrivateNet = (-not [string]::IsNullOrWhiteSpace($oss.delegatedSubnet)) -or ($oss.publicNetworkAccess -ieq 'Disabled')
                    if (-not $isPrivateNet) {
                        $issues.Add("publicNetworkAccess=$($oss.publicNetworkAccess)")
                    }

                    $tlsState = 'Unknown'
                    $cfgApi = if ($isPg) { '2024-08-01' } else { '2023-12-30' }
                    try {
                        $tlsCfg = Invoke-ArmRestGet -Path "$($oss.id)/configurations/require_secure_transport?api-version=$cfgApi"
                        $tlsState = [string]$tlsCfg.properties.value
                        if ($tlsState -ine 'ON') {
                            $issues.Add("require_secure_transport=$tlsState")
                        }
                    } catch {
                        $tlsState = 'Unreadable'
                        $issues.Add('require_secure_transport unreadable')
                    }

                    $entraState = 'Unknown'
                    if ($isPg) {
                        $entraState = if ($oss.pgEntraAuth) { $oss.pgEntraAuth } else { 'Disabled' }
                        if ($entraState -ine 'Enabled') {
                            $issues.Add("EntraAuth=$entraState")
                        }
                    } else {
                        try {
                            $mysqlAdmins = Invoke-ArmRestGet -Path "$($oss.id)/administrators?api-version=2023-12-30" -Paginate
                            if (@($mysqlAdmins).Count -gt 0) {
                                $entraState = 'Enabled'
                            } else {
                                $entraState = 'Disabled'
                                $issues.Add('No Entra Admin configured')
                            }
                        } catch {
                            $entraState = 'Unreadable'
                        }
                    }

                    $ok = ($issues.Count -eq 0)
                    $summaryVal = "TLS=$tlsState, PublicNet=$($oss.publicNetworkAccess), VNet=$([bool](-not [string]::IsNullOrWhiteSpace($oss.delegatedSubnet))), EntraAuth=$entraState"
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'DB-04' -Area $area -ControlName 'PostgreSQL & MySQL Flexible Servers enforce TLS, private/restricted access & Entra auth' `
                        -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $oss.name -ResourceGroup $oss.resourceGroup -ResourceType $oss.type -ResourceId $oss.id `
                        -CurrentValue $(if ($ok) { $summaryVal } else { "$summaryVal | Gaps: $($issues -join '; ')" }) `
                        -ExpectedValue 'require_secure_transport=ON, private VNet / publicNetworkAccess=Disabled, Entra auth enabled' `
                        -RemediationHint 'Set require_secure_transport=ON, disable public network access (use VNet/Private Endpoint), and enable Microsoft Entra authentication.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'DB-04' -Area $area -ControlName 'PostgreSQL & MySQL Flexible Servers enforce TLS, private/restricted access & Entra auth' `
                -Severity 'High' -Status 'Error' -ResourceType 'OSS Flexible Servers' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'require_secure_transport=ON, private/restricted access & Entra auth enabled' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # DB-05: Azure Cosmos DB disables local auth, enforces Min TLS 1.2 & restricts public network access
    if ($needDb05) {
        try {
            $cosmosQuery = @"
Resources
| where type =~ 'microsoft.documentdb/databaseaccounts'
| project id, name, resourceGroup, type, tags,
          disableLocalAuth = properties.disableLocalAuth,
          publicNetworkAccess = tostring(properties.publicNetworkAccess),
          minTls = tostring(properties.minimalTlsVersion),
          ipRules = properties.ipRules,
          vnetRules = properties.virtualNetworkRules
"@
            $cosmosAccts = Invoke-ArgQuery -Query $cosmosQuery -SubscriptionId $subId
            $cosmosAccts = @($cosmosAccts | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($cosmosAccts.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'DB-05' -Area $area -ControlName 'Cosmos DB disables local auth, enforces Min TLS 1.2 & restricts public access' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.documentdb/databaseaccounts' `
                    -CurrentValue '0 Cosmos DB accounts found in scope' `
                    -ExpectedValue 'disableLocalAuth=true, minimalTlsVersion=Tls12, publicNetworkAccess=Disabled or IP/VNet firewall configured' `
                    -RemediationHint 'No Cosmos DB accounts to evaluate.'))
            } else {
                foreach ($db in $cosmosAccts) {
                    $issues = New-Object System.Collections.Generic.List[string]
                    if ($db.disableLocalAuth -ne $true) {
                        $issues.Add("disableLocalAuth=$($db.disableLocalAuth)")
                    }
                    $tlsOk = ($db.minTls -ieq 'Tls12') -or ($db.minTls -ieq 'Tls13')
                    if (-not $tlsOk) {
                        $issues.Add("minimalTlsVersion=$($db.minTls)")
                    }
                    $hasRules = (@($db.ipRules).Count -gt 0) -or (@($db.vnetRules).Count -gt 0)
                    $netOk = ($db.publicNetworkAccess -ieq 'Disabled') -or $hasRules
                    if (-not $netOk) {
                        $issues.Add("publicNetworkAccess=$($db.publicNetworkAccess) (0 IP/VNet rules)")
                    }

                    $ok = ($issues.Count -eq 0)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'DB-05' -Area $area -ControlName 'Cosmos DB disables local auth, enforces Min TLS 1.2 & restricts public access' `
                        -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $db.name -ResourceGroup $db.resourceGroup -ResourceType $db.type -ResourceId $db.id `
                        -CurrentValue $(if ($ok) { "disableLocalAuth=True, minTls=$($db.minTls), publicNet=$($db.publicNetworkAccess)" } else { "Gaps: $($issues -join '; ')" }) `
                        -ExpectedValue 'disableLocalAuth=true, minimalTlsVersion=Tls12, publicNetworkAccess=Disabled or IP/VNet firewall configured' `
                        -RemediationHint 'Disable key-based local auth (use Entra RBAC), set Minimal TLS to Tls12, and restrict network access via Private Endpoints or IP/VNet rules.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'DB-05' -Area $area -ControlName 'Cosmos DB disables local auth, enforces Min TLS 1.2 & restricts public access' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.documentdb/databaseaccounts' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'disableLocalAuth=true, minimalTlsVersion=Tls12, restricted public access' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    return ,$results.ToArray()
}
