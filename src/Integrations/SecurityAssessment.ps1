# Combined "Security assessment": one score and one table from every available source:
#   native tenant-wide settings + Azure security baseline (when the customer has Azure subscriptions).

function Update-AsoSecurityAssessment {
    param([Parameter(Mandatory)]$Tenant)
    $ts = Get-AsoResult $Tenant.TenantId 'TenantSettings'; $az = Get-AsoResult $Tenant.TenantId 'AzureBaseline'
    if (-not $ts -and -not $az) { return $null }
    $kv = { param($r, $k) $x = @($r.Kpis | Where-Object { $_.Key -eq $k })[0]; if ($x) { $x.Value } else { $null } }
    $rows = New-Object System.Collections.Generic.List[object]
    $ok = 0; $bad = 0

    if ($ts) {
        $tbl = @($ts.Tables | Where-Object { $_.Id -eq 'settings' })[0]
        foreach ($t in @($tbl.Rows)) { if ($t.Status -in 'Drift', 'Unavailable') { $rows.Add([pscustomobject]@{ Source = 'Tenant settings'; Area = [string]$t.Area; Check = [string]$t.Setting; Status = [string]$t.Status; Risk = [string]$t.Severity; Current = [string]$t.Current; Expected = [string]$t.Expected; Coverage = ''; Guidance = [string]$t.Why }) } }
        $sc = [int](& $kv $ts 'scored'); $okc = [int](& $kv $ts 'compliantCount'); $ok += $okc; $bad += ($sc - $okc)
    }
    if ($az) {
        $tbl = @($az.Tables | Where-Object { $_.Id -eq 'findings' })[0]
        foreach ($t in @($tbl.Rows)) { $rows.Add([pscustomobject]@{ Source = 'Azure baseline'; Area = [string]$t.Area; Check = "$($t.ControlId) $($t.ControlName)"; Status = [string]$t.Status; Risk = [string]$t.Severity; Current = [string]$t.CurrentValue; Expected = [string]$t.ExpectedValue; Coverage = [string]$t.ResourceName; Guidance = [string]$t.RemediationHint }) }
        $ok += [int](& $kv $az 'compliantCount'); $bad += [int](& $kv $az 'nonCompliant')
    }
    $den = $ok + $bad; $compliancePct = if ($den) { [math]::Round(100.0 * $ok / $den, 0) } else { $null }
    # Single source of truth: ALSecuro Score M365 from all stored M365 assessments via src/Core/Posture.ps1
    $allStored = @(Get-AsoAllResultIds | Where-Object { $_ -ne 'SecurityAssessment' } | ForEach-Object { Get-AsoResult $Tenant.TenantId $_ } | Where-Object { $_ })
    $m365Info = Get-AsoM365ScoreFromResults -Results $allStored
    $azInfo = Get-AsoAzureScoreFromResult -AzureResult $az -Customer $Tenant
    $pct = if ($m365Info.HasData) { $m365Info.Score } elseif ($null -ne $azInfo.HealthScore) { $azInfo.HealthScore } else { $compliancePct }
    $res = New-AsoResult -Id 'SecurityAssessment' -Title 'Security assessment' -Tenant $Tenant
    $dates = @($ts, $az | Where-Object { $_ } | ForEach-Object { [datetime]$_.GeneratedUtc })
    $res.GeneratedUtc = ($dates | Sort-Object -Descending | Select-Object -First 1).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $res.Kpis.Add((New-AsoKpi 'overallPct' 'ALSecuro Score M365' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 70) { 'ok' } elseif ($pct -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'm365Score' 'ALSecuro Score M365' $m365Info.Score $(if ($null -eq $m365Info.Score) { 'info' } elseif ($m365Info.Score -ge 70) { 'ok' } elseif ($m365Info.Score -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'settingsCompliancePct' 'Baseline compliance' $compliancePct $(if ($null -eq $compliancePct) { 'info' } elseif ($compliancePct -ge 80) { 'ok' } elseif ($compliancePct -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'settingsDrift' 'Tenant settings with drift' $(if ($ts) { & $kv $ts 'drift' } else { $null }) $(if ($ts -and (& $kv $ts 'drift')) { 'warn' } else { 'info' })))
    $res.Kpis.Add((New-AsoKpi 'azureFindings' 'Azure baseline findings' $(if ($az) { & $kv $az 'nonCompliant' } else { $null }) $(if ($az -and (& $kv $az 'nonCompliant')) { 'warn' } else { 'info' })))
    $res.Kpis.Add((New-AsoKpi 'sources' 'Sources' $(@(if ($ts) { 'tenant settings' }; if ($az) { 'Azure baseline' }) -join ' + ') 'info'))
    if (-not $ts) { $res.Notes.Add('Tenant-wide settings have not been assessed yet.') }
    if (-not $az) { $res.Notes.Add('The Azure security baseline has not been audited for this customer yet (it runs in a console with the Azure sign-in).') }
    $res.Notes.Add("Findings stay in their source reports.")
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; '' = 4 }
    $res.Tables.Add((New-AsoTable 'checks' 'Checks needing attention' @((New-AsoCol Source 'Source'), (New-AsoCol Area 'Area'), (New-AsoCol Check 'Check'), (New-AsoCol Status 'Status' badge), (New-AsoCol Risk 'Risk' badge), (New-AsoCol Current 'Current'), (New-AsoCol Expected 'Expected'), (New-AsoCol Coverage 'Coverage / resource'), (New-AsoCol Guidance 'Why / how to fix')) `
            @($rows | Sort-Object @{e = { $rank[[string]$_.Risk] } }, Source, Area)))
    Save-AsoResult $res; $res
}

function New-AsoDemoSecurityReports {
    <# Demo customers: synthesise the Azure baseline result from bundled samples. #>
    param([Parameter(Mandatory)]$Tenant, [switch]$Azure)
    $q = 0.5; foreach ($d in Get-AsoDemoTenants) { if ($d.Id -eq $Tenant.TenantId) { $q = $d.Quality } }
    $dir = Get-AsoTenantDir $Tenant.TenantId; $rng = New-Object System.Random([math]::Abs($Tenant.TenantId.GetHashCode()))
    if ($Azure) {
        $ad = Join-Path $dir 'azure'; New-Item -ItemType Directory -Path $ad -Force | Out-Null
        $demoControls = @(
            @{ Id = 'IAM-01'; Area = 'Access & Identity'; Name = 'Subscription Owner count within baseline threshold'; Sev = 'High'; Rt = 'Subscription' }
            @{ Id = 'IAM-02'; Area = 'Access & Identity'; Name = 'No custom RBAC roles with wildcard permissions'; Sev = 'High'; Rt = 'Microsoft.Authorization/roleDefinitions' }
            @{ Id = 'IAM-03'; Area = 'Access & Identity'; Name = 'No Guest accounts assigned Owner or Contributor'; Sev = 'High'; Rt = 'Microsoft.Authorization/roleAssignments' }
            @{ Id = 'IAM-04'; Area = 'Access & Identity'; Name = 'Key Vault uses Azure RBAC permission model'; Sev = 'Medium'; Rt = 'Microsoft.KeyVault/vaults' }
            @{ Id = 'IAM-05'; Area = 'Access & Identity'; Name = 'Privileged RBAC roles activated via PIM'; Sev = 'High'; Rt = 'Microsoft.Authorization/roleAssignments' }
            @{ Id = 'IAM-06'; Area = 'Access & Identity'; Name = 'MFA registered for privileged users'; Sev = 'High'; Rt = 'Subscription' }
            @{ Id = 'CMP-01'; Area = 'Compute'; Name = 'Virtual Machines have no directly attached Public IP'; Sev = 'High'; Rt = 'Microsoft.Compute/virtualMachines' }
            @{ Id = 'CMP-02'; Area = 'Compute'; Name = 'Managed Disks disable public network access'; Sev = 'Medium'; Rt = 'Microsoft.Compute/disks' }
            @{ Id = 'CMP-04'; Area = 'Compute'; Name = 'App Services and Function Apps enforce HTTPS Only'; Sev = 'High'; Rt = 'Microsoft.Web/sites' }
            @{ Id = 'CMP-05'; Area = 'Compute'; Name = 'App Services enforce Min TLS 1.2 and FTPS-only/Disabled'; Sev = 'High'; Rt = 'Microsoft.Web/sites' }
            @{ Id = 'CMP-08'; Area = 'Compute'; Name = 'Container Registries disable admin user and restrict public access'; Sev = 'High'; Rt = 'Microsoft.ContainerRegistry/registries' }
            @{ Id = 'NET-01'; Area = 'Infrastructure & Networking'; Name = 'NSGs block inbound Internet access to management & DB ports'; Sev = 'High'; Rt = 'Microsoft.Network/networkSecurityGroups' }
            @{ Id = 'NET-02'; Area = 'Infrastructure & Networking'; Name = 'Subnets have a Network Security Group attached'; Sev = 'Medium'; Rt = 'Microsoft.Network/virtualNetworks' }
            @{ Id = 'NET-03'; Area = 'Infrastructure & Networking'; Name = 'Storage Accounts enforce HTTPS Only and Min TLS 1.2'; Sev = 'High'; Rt = 'Microsoft.Storage/storageAccounts' }
            @{ Id = 'NET-04'; Area = 'Infrastructure & Networking'; Name = 'Storage Accounts disable anonymous public blob access'; Sev = 'High'; Rt = 'Microsoft.Storage/storageAccounts' }
            @{ Id = 'NET-05'; Area = 'Infrastructure & Networking'; Name = 'Storage Accounts restrict public network access'; Sev = 'Medium'; Rt = 'Microsoft.Storage/storageAccounts' }
            @{ Id = 'NET-06'; Area = 'Infrastructure & Networking'; Name = 'Azure SQL Servers enforce Min TLS 1.2 and block open firewall rules'; Sev = 'High'; Rt = 'Microsoft.Sql/servers' }
            @{ Id = 'NET-08'; Area = 'Infrastructure & Networking'; Name = 'Public IP exposure beyond VM NICs restricted'; Sev = 'Medium'; Rt = 'Microsoft.Network/publicIPAddresses' }
            @{ Id = 'LOG-01'; Area = 'Logging & Auditing'; Name = 'Subscription Activity Log exported via Diagnostic Setting'; Sev = 'High'; Rt = 'Subscription' }
            @{ Id = 'LOG-02'; Area = 'Logging & Auditing'; Name = 'Key Vault AuditEvent diagnostic logging enabled'; Sev = 'High'; Rt = 'Microsoft.KeyVault/vaults' }
            @{ Id = 'LOG-03'; Area = 'Logging & Auditing'; Name = 'Virtual Networks have VNet Flow Logs enabled'; Sev = 'Medium'; Rt = 'Microsoft.Network/virtualNetworks' }
            @{ Id = 'LOG-04'; Area = 'Logging & Auditing'; Name = 'Log Analytics Workspace retention >= 90 days'; Sev = 'Medium'; Rt = 'Microsoft.OperationalInsights/workspaces' }
            @{ Id = 'LOG-05'; Area = 'Logging & Auditing'; Name = 'Activity Log Alert Rules configured for critical operations'; Sev = 'Medium'; Rt = 'Microsoft.Insights/activityLogAlerts' }
            @{ Id = 'RES-01'; Area = 'Resilience & Recovery'; Name = 'Key Vault Purge Protection enabled'; Sev = 'High'; Rt = 'Microsoft.KeyVault/vaults' }
            @{ Id = 'RES-02'; Area = 'Resilience & Recovery'; Name = 'Storage Account Blob Soft Delete enabled'; Sev = 'Medium'; Rt = 'Microsoft.Storage/storageAccounts' }
            @{ Id = 'RES-04'; Area = 'Resilience & Recovery'; Name = 'Virtual Machines protected by Azure Backup'; Sev = 'High'; Rt = 'Microsoft.Compute/virtualMachines' }
            @{ Id = 'RES-05'; Area = 'Resilience & Recovery'; Name = 'CanNotDelete lock applied to critical resources'; Sev = 'Medium'; Rt = 'Subscription' }
            @{ Id = 'RES-06'; Area = 'Resilience & Recovery'; Name = 'Key Vault Soft Delete enabled and network access restricted'; Sev = 'High'; Rt = 'Microsoft.KeyVault/vaults' }
            @{ Id = 'RES-07'; Area = 'Resilience & Recovery'; Name = 'Recovery Services Vault redundancy and Soft Delete configured'; Sev = 'Medium'; Rt = 'Microsoft.RecoveryServices/vaults' }
            @{ Id = 'AKS-01'; Area = 'Clusters (AKS)'; Name = 'AKS enforces RBAC, Entra ID integration, and disables local accounts'; Sev = 'High'; Rt = 'Microsoft.ContainerService/managedClusters' }
            @{ Id = 'AKS-02'; Area = 'Clusters (AKS)'; Name = 'AKS API server access restricted'; Sev = 'High'; Rt = 'Microsoft.ContainerService/managedClusters' }
            @{ Id = 'AKS-05'; Area = 'Clusters (AKS)'; Name = 'AKS clusters have Container Monitoring enabled'; Sev = 'Medium'; Rt = 'Microsoft.ContainerService/managedClusters' }
            @{ Id = 'DB-01'; Area = 'Databases'; Name = 'Azure SQL Databases have Transparent Data Encryption (TDE) enabled'; Sev = 'High'; Rt = 'Microsoft.Sql/servers' }
            @{ Id = 'DB-02'; Area = 'Databases'; Name = 'Azure SQL Servers have Auditing enabled'; Sev = 'High'; Rt = 'Microsoft.Sql/servers' }
            @{ Id = 'DB-03'; Area = 'Databases'; Name = 'Azure SQL Servers enforce Microsoft Entra-only authentication'; Sev = 'Medium'; Rt = 'Microsoft.Sql/servers' }
            @{ Id = 'DB-04'; Area = 'Databases'; Name = 'PostgreSQL & MySQL Flexible Servers enforce TLS and restricted access'; Sev = 'High'; Rt = 'Microsoft.DBforPostgreSQL/flexibleServers' }
            @{ Id = 'DB-05'; Area = 'Databases'; Name = 'Cosmos DB disables local auth and enforces Min TLS 1.2'; Sev = 'High'; Rt = 'Microsoft.DocumentDB/databaseAccounts' }
            @{ Id = 'MDC-01'; Area = 'Defender for Cloud'; Name = 'Defender for Cloud plan coverage status'; Sev = 'Medium'; Rt = 'Microsoft.Security/pricings' }
            @{ Id = 'MDC-02'; Area = 'Defender for Cloud'; Name = 'Security contact email and alert notifications configured'; Sev = 'Medium'; Rt = 'Microsoft.Security/securityContacts' }
        )
        $subList = @(
            @{ Id = '00000000-0000-0000-0000-000000000001'; Name = 'Prod' },
            @{ Id = '00000000-0000-0000-0000-000000000002'; Name = 'Staging' }
        )
        $results = New-Object System.Collections.Generic.List[object]; $n = 0
        foreach ($dc in $demoControls) {
            $n++; $bad = $rng.NextDouble() -gt $q
            $cid = $dc.Id; $a = $dc.Area; $rt = $dc.Rt
            $subObj = $subList[$n % 2]
            $rg = "rg-$($subObj.Name.ToLowerInvariant())-$($cid.Split('-')[0].ToLowerInvariant())"
            $isKvNa = ($q -lt 0.45 -and $cid -in 'IAM-04', 'LOG-02', 'RES-01', 'RES-06')
            $st = if ($isKvNa) { 'NotApplicable' } elseif ($bad) { 'NonCompliant' } else { 'Compliant' }
            $rname = if ($isKvNa) { '(none)' } else { "res-$($cid.ToLowerInvariant())-$n" }
            $rid = if ($isKvNa -or $rt -eq 'Subscription') { "/subscriptions/$($subObj.Id)" } else { "/subscriptions/$($subObj.Id)/resourceGroups/$rg/providers/$rt/$rname" }
            $results.Add([pscustomobject]@{ SubscriptionId = $subObj.Id; SubscriptionName = $subObj.Name; ControlId = $cid; Status = $st; Severity = $dc.Sev; Area = $a; ControlName = $dc.Name; ResourceName = $rname; ResourceGroup = $(if ($rt -eq 'Subscription' -or $isKvNa) { '' } else { $rg }); ResourceType = $rt; ResourceId = $rid; CurrentValue = $(if ($isKvNa) { '0 resources found in scope' } elseif ($bad) { 'not configured' } else { 'configured' }); ExpectedValue = 'configured'; AutoRemediable = ($n % 2 -eq 0); ImpactLevel = @('Safe', 'Moderate', 'HighImpact')[$n % 3]; WaiverStatus = 'None'; DriftState = $(if ($bad -and $cid -eq 'NET-04') { 'NewNonCompliant' } else { 'Baseline' }); RemediationHint = $(if ($isKvNa) { 'No resources to evaluate.' } else { 'Open Remediation / Deployment > Azure remediation.' }) })
        }
        $nc = @($results | Where-Object Status -eq 'NonCompliant').Count; $cc = @($results | Where-Object Status -eq 'Compliant').Count; $na = @($results | Where-Object Status -eq 'NotApplicable').Count; $ev = $cc + $nc
        $mdcCur = [math]::Round(40 * (0.25 + $q * 0.6), 1); $mdcPct = [math]::Round(100.0 * $mdcCur / 40.0, 1)
        if ($q -ge 0.75) {
            # One demo customer (Northwind Legal) has no Defender for Cloud enabled so empty/n/a states are always exercised
            $mdc = @([pscustomobject]@{
                SubscriptionId = '00000000-0000-0000-0000-000000000001'; SubscriptionName = 'Prod'; Status = 'NotApplicable'; Tier = 'Not enabled'
                StatusDetail = 'Microsoft Defender for Cloud is not enabled for this subscription.'
                SecureScore = [pscustomobject]@{ Available = $false; Current = $null; Max = $null; Percentage = $null }
                RecommendationSummary = [pscustomobject]@{ Definitions = 0; Unhealthy = 0; Healthy = 0; NotApplicable = 0; UnhealthyResources = 0; High = 0; Medium = 0; Low = 0 }
                Recommendations = @(); SubAssessmentsCollected = $true; SubAssessments = @()
                AlertSummary = [pscustomobject]@{ Total = 0; Active = 0; High = 0; Medium = 0; Low = 0; Informational = 0 }; Alerts = @()
            })
        } else {
            $demoMdcRecs = @(
                [pscustomobject]@{ RecommendationId = '1f655fb7-63ca-4980-91a3-56dbc2b715c6'; Recommendation = 'Machines should have a vulnerability assessment solution'; Severity = 'High'; Status = 'Unhealthy'; AssessmentType = 'BuiltIn'; MetadataCategories = @('Compute'); Description = 'Install a vulnerability assessment solution on virtual machines to detect missing patches and CVEs.'; Remediation = 'Enable Microsoft Defender Vulnerability Management on machines in Defender for Cloud.'; UnhealthyResources = 6; HealthyResources = 2; NotApplicableResources = 0; AffectedResources = @('/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-cmp/providers/Microsoft.Compute/virtualMachines/vm-app-01', '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-cmp/providers/Microsoft.Compute/virtualMachines/vm-app-02') },
                [pscustomobject]@{ RecommendationId = 'c34e6f2a-4c3b-4c5c-96bb-0a1d8d4a3a72'; Recommendation = 'Storage accounts should restrict network access'; Severity = 'Medium'; Status = 'Unhealthy'; AssessmentType = 'BuiltIn'; MetadataCategories = @('Data'); Description = 'Network access rules restrict which virtual networks and IP ranges can reach Azure Storage accounts.'; Remediation = 'Set Storage account public network access to Selected networks or Disabled.'; UnhealthyResources = 4; HealthyResources = 9; NotApplicableResources = 0; AffectedResources = @('/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-net/providers/Microsoft.Storage/storageAccounts/stproddata01') },
                [pscustomobject]@{ RecommendationId = 'aa633080-8b72-40c4-a2d7-d00c03e80bed'; Recommendation = 'MFA should be enabled on accounts with owner permissions on your subscription'; Severity = 'High'; Status = 'Unhealthy'; AssessmentType = 'BuiltIn'; MetadataCategories = @('IdentityAndAccess'); Description = 'Subscription owners can modify any resource and must be protected by multi-factor authentication.'; Remediation = 'Enforce MFA for all subscription Owner accounts via Conditional Access.'; UnhealthyResources = 1; HealthyResources = 0; NotApplicableResources = 0; AffectedResources = @('/subscriptions/00000000-0000-0000-0000-000000000001') },
                [pscustomobject]@{ RecommendationId = '29e044f7-b310-4b4e-81cb-d47a0b3e7f5a'; Recommendation = 'Management ports should be closed on your virtual machines'; Severity = 'High'; Status = 'Unhealthy'; AssessmentType = 'BuiltIn'; MetadataCategories = @('Networking'); Description = 'Open RDP or SSH ports allow internet-wide brute-force attempts against virtual machines.'; Remediation = 'Restrict inbound rules on the Network Security Group or enable Just-In-Time VM access.'; UnhealthyResources = 2; HealthyResources = 5; NotApplicableResources = 0; AffectedResources = @('/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-net/providers/Microsoft.Network/networkSecurityGroups/nsg-prod-web') },
                [pscustomobject]@{ RecommendationId = '4f4f78cc-4e4e-4b3b-a4d5-c4c1e8b1c4a2'; Recommendation = 'Email notification for high severity alerts should be enabled'; Severity = 'Low'; Status = 'Healthy'; AssessmentType = 'BuiltIn'; MetadataCategories = @('Security'); Description = 'Configure security contact email notifications for high-severity alerts.'; Remediation = 'Verify security contact settings in Defender for Cloud.'; UnhealthyResources = 0; HealthyResources = 1; NotApplicableResources = 0; AffectedResources = @('/subscriptions/00000000-0000-0000-0000-000000000001/providers/Microsoft.Security/securityContacts/default') }
            )
            if ($q -lt 0.4) {
                $demoMdcRecs += [pscustomobject]@{ RecommendationId = '7a1b2c3d-1111-4222-8333-444455556666'; Recommendation = 'Logic Apps workflows should use managed identities'; Severity = 'Medium'; Status = 'Unhealthy'; AssessmentType = 'BuiltIn'; MetadataCategories = @('Compute'); Description = 'Use managed identities instead of stored credentials in Azure Logic Apps workflows.'; Remediation = 'Enable system-assigned or user-assigned managed identity on the Logic App.'; UnhealthyResources = 1; HealthyResources = 2; NotApplicableResources = 0; AffectedResources = @('/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-cmp/providers/Microsoft.Logic/workflows/la-billing-sync') }
                $demoMdcRecs += [pscustomobject]@{ RecommendationId = 'b954148f-4c11-4c38-8221-be76711e194a'; Recommendation = 'Diagnostic logs in Key Vault should be enabled'; Severity = 'Medium'; Status = 'NotApplicable'; AssessmentType = 'BuiltIn'; MetadataCategories = @('Governance'); Description = 'Enable audit logging on Key Vaults.'; Remediation = 'Configure diagnostic settings for Key Vault AuditEvent logs.'; UnhealthyResources = 0; HealthyResources = 0; NotApplicableResources = 1; AffectedResources = @('/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-sec/providers/Microsoft.KeyVault/vaults/kv-prod-01') }
            }
            $demoSubAssessments = @(
                [pscustomobject]@{ SubAssessmentId = 'CVE-2024-38081'; ParentRecommendationId = 'ffff0522-1e88-47fc-8382-2a80ba848f5d'; Title = 'Update .net_framework'; SubAssessmentCategory = 'Vulnerability'; AssessedResourceType = 'ServerVulnerabilityAssessment'; Status = 'Unhealthy'; Severity = 'Critical'; ResourceId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-cmp/providers/Microsoft.Compute/virtualMachines/vm-app-01'; Description = 'Outdated .NET Framework runtime has a critical elevation of privilege vulnerability.'; Remediation = 'Install the latest cumulative .NET Framework security update (4.8.1 or newer).'; Impact = 'Local attacker could elevate privileges on the host VM.'; Product = '.NET Framework'; InstalledVersion = '4.8.0'; FixedVersion = '4.8.1'; CvssScore = 9.8; CveIds = @('CVE-2024-38081'); SecretType = ''; SecretLocation = '' },
                [pscustomobject]@{ SubAssessmentId = 'CVE-2024-5535'; ParentRecommendationId = 'ffff0522-1e88-47fc-8382-2a80ba848f5d'; Title = 'Update openssl package on Linux VM'; SubAssessmentCategory = 'Vulnerability'; AssessedResourceType = 'ServerVulnerabilityAssessment'; Status = 'Unhealthy'; Severity = 'High'; ResourceId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-cmp/providers/Microsoft.Compute/virtualMachines/vm-app-02'; Description = 'OpenSSL library contains a high-severity memory safety issue.'; Remediation = 'Upgrade openssl to 3.0.14 or later via package manager.'; Impact = 'Potential denial of service or information disclosure.'; Product = 'OpenSSL'; InstalledVersion = '3.0.11'; FixedVersion = '3.0.14'; CvssScore = 7.8; CveIds = @('CVE-2024-5535'); SecretType = ''; SecretLocation = '' }
            )
            if ($q -lt 0.4) {
                $demoSubAssessments += [pscustomobject]@{ SubAssessmentId = 'CVE-2024-21626'; ParentRecommendationId = 'dbd0cb49-b563-45e7-9724-889e799fa648'; Title = 'Container image runc vulnerability in prod-api:1.4'; SubAssessmentCategory = 'ContainerRegistry'; AssessedResourceType = 'ContainerRegistryVulnerability'; Status = 'Unhealthy'; Severity = 'Medium'; ResourceId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-cmp/providers/Microsoft.ContainerRegistry/registries/acrprod01'; Description = 'Base container image includes a vulnerable runc binary.'; Remediation = 'Rebuild container image from the patched base image (runc 1.1.12+).'; Impact = 'Container escape risk if untrusted workloads run.'; Product = 'runc'; InstalledVersion = '1.1.9'; FixedVersion = '1.1.12'; CvssScore = 6.5; CveIds = @('CVE-2024-21626'); SecretType = ''; SecretLocation = '' }
                # Secrets sub-assessments (ONLY Contoso has Secrets; Fabrikam has 0 Secrets to exercise per-tab empty state; NEVER any secret values)
                $demoSubAssessments += [pscustomobject]@{ SubAssessmentId = 'sec-storage-key-01'; ParentRecommendationId = 'a8a3e133-3484-4577-8c05-5276d21b6067'; Title = 'Machines should have secrets findings resolved (Azure Storage Account Key)'; SubAssessmentCategory = 'Secrets'; AssessedResourceType = 'SecretScanning'; Status = 'Unhealthy'; Severity = 'High'; ResourceId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-cmp/providers/Microsoft.Compute/virtualMachines/vm-app-01'; Description = 'Agentless secret scanning detected an exposed Azure Storage Account key in an application configuration file.'; Remediation = 'Rotate the storage account key immediately and migrate the workload to Managed Identity + Key Vault.'; Impact = 'Exposed key allows full read/write access to the storage account.'; Product = ''; InstalledVersion = ''; FixedVersion = ''; CvssScore = $null; CveIds = @(); SecretType = 'Azure Storage Account Key'; SecretLocation = 'C:\inetpub\wwwroot\app\appsettings.json' }
                $demoSubAssessments += [pscustomobject]@{ SubAssessmentId = 'sec-sas-token-02'; ParentRecommendationId = 'a8a3e133-3484-4577-8c05-5276d21b6067'; Title = 'Container image contains exposed Azure SAS token'; SubAssessmentCategory = 'Secrets'; AssessedResourceType = 'ContainerSecretScanning'; Status = 'Unhealthy'; Severity = 'Medium'; ResourceId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod-cmp/providers/Microsoft.ContainerRegistry/registries/acrprod01'; Description = 'Secret scanning detected a plaintext Shared Access Signature (SAS) token baked into a container image layer.'; Remediation = 'Revoke the SAS token, remove the secret from the image build and inject credentials via Key Vault at runtime.'; Impact = 'Anyone able to pull the image can reuse the SAS token.'; Product = ''; InstalledVersion = ''; FixedVersion = ''; CvssScore = $null; CveIds = @(); SecretType = 'Azure SAS Token'; SecretLocation = '/app/config/deploy.env' }
            }
            $unhRecs = @($demoMdcRecs | Where-Object { $_.Status -eq 'Unhealthy' })
            $mdc = @([pscustomobject]@{ SubscriptionId = '00000000-0000-0000-0000-000000000001'; SubscriptionName = 'Prod'; Status = 'Active'; Tier = 'Defender plans enabled (3)'; SecureScore = [pscustomobject]@{ Available = $true; Current = $mdcCur; Max = 40; Percentage = $mdcPct }
                RecommendationSummary = [pscustomobject]@{ Definitions = $demoMdcRecs.Count; Unhealthy = $unhRecs.Count; Healthy = @($demoMdcRecs | Where-Object { $_.Status -eq 'Healthy' }).Count; NotApplicable = @($demoMdcRecs | Where-Object { $_.Status -eq 'NotApplicable' }).Count; UnhealthyResources = 14; High = @($unhRecs | Where-Object { $_.Severity -eq 'High' }).Count; Medium = @($unhRecs | Where-Object { $_.Severity -eq 'Medium' }).Count; Low = @($unhRecs | Where-Object { $_.Severity -eq 'Low' }).Count }
                Recommendations = $demoMdcRecs
                SubAssessmentsCollected = $true
                SubAssessments = $demoSubAssessments
                AlertSummary = [pscustomobject]@{ Total = 3; Active = [int](1 + 2 * (1 - $q)); High = 1; Medium = 1; Low = 1; Informational = 0 }
                Alerts = @([pscustomobject]@{ AlertId = 'mdc-alert-001'; Alert = 'Suspicious Azure resource management activity'; Severity = 'High'; Status = 'Active'; TimeGeneratedUtc = (Get-Date).AddDays(-2).ToString('s'); CompromisedEntity = 'sub/Prod'; Product = 'Microsoft Defender for Cloud'; Intent = 'PrivilegeEscalation'; AlertType = 'ARM_SuspiciousActivity'; Description = 'Anomalous Azure Resource Manager operation observed against subscription Prod.' }) })
        }
        $drift = [pscustomobject]@{ SummaryCounts = [pscustomobject]@{ NewNonCompliant = [int](3 * (1 - $q)); Fixed = [int](2 + 3 * $q); Regressed = 0; ExpiredWaiver = 0; NewlyDiscoveredResource = 1; RemovedResource = 0; Unchanged = 20 }; Deltas = @([pscustomobject]@{ DriftState = 'NewNonCompliant'; ControlId = 'NET-04'; Area = 'Infrastructure & Networking'; ResourceName = 'res-7'; PreviousStatus = 'Compliant'; CurrentStatus = 'NonCompliant' }, [pscustomobject]@{ DriftState = 'Fixed'; ControlId = 'LOG-01'; Area = 'Logging & Auditing'; ResourceName = 'res-12'; PreviousStatus = 'NonCompliant'; CurrentStatus = 'Compliant' }) }
        Save-AsoJson -Object ([pscustomobject]@{ Summary = [pscustomobject]@{ RawComplianceScore = $(if ($ev) { [math]::Round(100.0 * $cc / $ev, 1) } else { 100.0 }); Evaluated = $ev; Compliant = $cc; NonCompliant = $nc; NotApplicable = $na; RiskAccepted = 0; FalsePositive = 0; ExpiredWaivers = 0; Errors = 0 }; DefenderForCloud = $mdc; Drift = $drift; Results = $results.ToArray() }) -Path (Join-Path $ad 'AzureSecurityAudit_Demo_20260101-000000.json') -Depth 6
        [void](Import-AsoAzureReport -Tenant $Tenant)
    }
}
