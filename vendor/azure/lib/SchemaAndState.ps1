#Requires -Version 5.1

function Get-BaselineControlCatalog {
    [CmdletBinding()]
    param()

    if ($null -ne $script:BaselineControlCatalog) {
        return $script:BaselineControlCatalog
    }

    $raw = @(
        # Access & Identity (IAM-01..IAM-07)
        @{ ControlId='IAM-01'; Area='Access & Identity'; ControlName='Subscription Owner count within baseline threshold'; Severity='High'; ApiSurface='ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Owner / User Access Administrator (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='IAM-02'; Area='Access & Identity'; ControlName='No custom RBAC roles with wildcard permissions'; Severity='High'; ApiSurface='ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Owner / User Access Administrator (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='IAM-03'; Area='Access & Identity'; ControlName='No Guest accounts assigned Owner or Contributor (direct, group, or PIM)'; Severity='High'; ApiSurface='ARM+Graph'; RequiredAuditPermissions='Subscription Reader + Entra Directory.Read.All (optional)'; RequiredRemediationPermissions='Owner / User Access Administrator (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='IAM-04'; Area='Access & Identity'; ControlName='Key Vault uses Azure RBAC permission model'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Key Vault Contributor + User Access Administrator (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='IAM-05'; Area='Access & Identity'; ControlName='Privileged RBAC roles activated via PIM (no standing permanent access)'; Severity='High'; ApiSurface='ARM'; RequiredAuditPermissions='Subscription Reader (PIM schedule read)'; RequiredRemediationPermissions='Owner / User Access Administrator + Entra ID P2 (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='IAM-06'; Area='Access & Identity'; ControlName='MFA registered for privileged users and MFA enforcement enabled'; Severity='High'; ApiSurface='ARM+Graph'; RequiredAuditPermissions='Subscription Reader + Entra Reports Reader & Security Reader'; RequiredRemediationPermissions='Conditional Access Admin / Auth Admin (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='IAM-07'; Area='Access & Identity'; ControlName='No Classic Administrators (Service/Co-Administrators) present'; Severity='High'; ApiSurface='ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Service Administrator / Owner (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },

        # Compute (CMP-01..CMP-08)
        @{ ControlId='CMP-01'; Area='Compute'; ControlName='Virtual Machines have no directly attached Public IP'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Network Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='CMP-02'; Area='Compute'; ControlName='Managed Disks disable public network access'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Microsoft.Compute/disks/write)'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='CMP-03'; Area='Compute'; ControlName='Virtual Machines have Managed Identity enabled'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Microsoft.Compute/virtualMachines/write)'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='CMP-04'; Area='Compute'; ControlName='App Services and Function Apps enforce HTTPS Only'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Microsoft.Web/sites/write)'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='CMP-05'; Area='Compute'; ControlName='App Services enforce Min TLS 1.2 and FTPS-only/Disabled'; Severity='High'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Microsoft.Web/sites/config/write)'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='CMP-06'; Area='Compute'; ControlName='Managed Disks encrypted at rest'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor + Key Vault Crypto Officer (Manual)'; AutoRemediable=$false; ImpactLevel='Moderate' },
        @{ ControlId='CMP-07'; Area='Compute'; ControlName='Virtual Machines have Encryption at Host enabled'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Virtual Machine Contributor (Manual - requires VM stop)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='CMP-08'; Area='Compute'; ControlName='Container Registries disable admin user and restrict public network access'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Microsoft.ContainerRegistry/registries/write)'; AutoRemediable=$true; ImpactLevel='Moderate' },

        # Infrastructure & Networking (NET-01..NET-08)
        @{ ControlId='NET-01'; Area='Infrastructure & Networking'; ControlName='NSGs block inbound Internet access to management & DB ports'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Network Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='NET-02'; Area='Infrastructure & Networking'; ControlName='Subnets have a Network Security Group attached'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Network Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='NET-03'; Area='Infrastructure & Networking'; ControlName='Storage Accounts enforce HTTPS Only and Min TLS 1.2'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Microsoft.Storage/storageAccounts/write)'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='NET-04'; Area='Infrastructure & Networking'; ControlName='Storage Accounts disable anonymous public blob access'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Microsoft.Storage/storageAccounts/write)'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='NET-05'; Area='Infrastructure & Networking'; ControlName='Storage Accounts restrict public network access'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Storage Account Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='NET-06'; Area='Infrastructure & Networking'; ControlName='Azure SQL Servers enforce Min TLS 1.2 and block open firewall rules'; Severity='High'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='SQL Security Manager / Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='NET-07'; Area='Infrastructure & Networking'; ControlName='Storage Accounts disable Shared Key authorization'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Microsoft.Storage/storageAccounts/write)'; AutoRemediable=$true; ImpactLevel='HighImpact' },
        @{ ControlId='NET-08'; Area='Infrastructure & Networking'; ControlName='Public IP exposure beyond VM NICs restricted (no Basic SKU, orphaned, or unapproved PIPs)'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Network Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='Moderate' },

        # Logging & Auditing (LOG-01..LOG-05)
        @{ ControlId='LOG-01'; Area='Logging & Auditing'; ControlName='Subscription Activity Log exported via Diagnostic Setting'; Severity='High'; ApiSurface='ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Monitoring Contributor / Contributor'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='LOG-02'; Area='Logging & Auditing'; ControlName='Key Vault AuditEvent diagnostic logging enabled'; Severity='High'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Monitoring Contributor / Contributor'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='LOG-03'; Area='Logging & Auditing'; ControlName='Virtual Networks have VNet Flow Logs enabled'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Network Contributor + Storage Contributor'; AutoRemediable=$true; ImpactLevel='Moderate' },
        @{ ControlId='LOG-04'; Area='Logging & Auditing'; ControlName='Log Analytics Workspace retention meets baseline minimum'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Log Analytics Contributor / Contributor'; AutoRemediable=$true; ImpactLevel='Moderate' },
        @{ ControlId='LOG-05'; Area='Logging & Auditing'; ControlName='Activity Log Alert Rules configured for critical operations'; Severity='Medium'; ApiSurface='ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Monitoring Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='Safe' },

        # Resilience & Recovery (RES-01..RES-07)
        @{ ControlId='RES-01'; Area='Resilience & Recovery'; ControlName='Key Vault Purge Protection enabled'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Key Vault Contributor / Contributor'; AutoRemediable=$true; ImpactLevel='Irreversible' },
        @{ ControlId='RES-02'; Area='Resilience & Recovery'; ControlName='Storage Account Blob Soft Delete enabled'; Severity='Medium'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Storage Account Contributor / Contributor'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='RES-03'; Area='Resilience & Recovery'; ControlName='Storage Account uses zone or geo-redundant replication'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Storage Account Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='Moderate' },
        @{ ControlId='RES-04'; Area='Resilience & Recovery'; ControlName='Virtual Machines protected by Azure Backup'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Backup Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='Moderate' },
        @{ ControlId='RES-05'; Area='Resilience & Recovery'; ControlName='CanNotDelete lock applied to critical resources'; Severity='Medium'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Owner or User Access Administrator'; AutoRemediable=$true; ImpactLevel='Moderate' },
        @{ ControlId='RES-06'; Area='Resilience & Recovery'; ControlName='Key Vault Soft Delete enabled and network access restricted'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Key Vault Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='RES-07'; Area='Resilience & Recovery'; ControlName='Recovery Services Vault redundancy, Soft Delete, and Immutability configured'; Severity='Medium'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Backup Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='Moderate' },

        # Clusters (AKS-01..AKS-05)
        @{ ControlId='AKS-01'; Area='Clusters (AKS)'; ControlName='AKS enforces RBAC, Entra ID integration, and disables local accounts'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='AKS Cluster Admin / Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='AKS-02'; Area='Clusters (AKS)'; ControlName='AKS API server access restricted (Private Cluster or Authorized IP Ranges)'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='AKS-03'; Area='Clusters (AKS)'; ControlName='AKS clusters have a Network Policy configured'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Manual - cluster recreate)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='AKS-04'; Area='Clusters (AKS)'; ControlName='AKS clusters use Managed Identity'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='AKS-05'; Area='Clusters (AKS)'; ControlName='AKS clusters have Container Monitoring enabled'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor + Monitoring Contributor'; AutoRemediable=$true; ImpactLevel='Moderate' },

        # Databases (DB-01..DB-05)
        @{ ControlId='DB-01'; Area='Databases'; ControlName='Azure SQL Databases have Transparent Data Encryption (TDE) enabled'; Severity='High'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='SQL DB Contributor / Contributor'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='DB-02'; Area='Databases'; ControlName='Azure SQL Servers have Auditing enabled'; Severity='High'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='SQL Security Manager / Contributor'; AutoRemediable=$true; ImpactLevel='Safe' },
        @{ ControlId='DB-03'; Area='Databases'; ControlName='Azure SQL Servers enforce Microsoft Entra-only authentication'; Severity='Medium'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='SQL Security Manager (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='DB-04'; Area='Databases'; ControlName='PostgreSQL & MySQL Flexible Servers enforce TLS, private/restricted access & Entra auth'; Severity='High'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },
        @{ ControlId='DB-05'; Area='Databases'; ControlName='Cosmos DB disables local auth, enforces Min TLS 1.2 & restricts public access'; Severity='High'; ApiSurface='ARG'; RequiredAuditPermissions='Subscription Reader'; RequiredRemediationPermissions='Cosmos DB Operator / Contributor (Manual)'; AutoRemediable=$false; ImpactLevel='HighImpact' },

        # Defender for Cloud (MDC-01..MDC-02)
        @{ ControlId='MDC-01'; Area='Defender for Cloud'; ControlName='Defender for Cloud plan coverage status'; Severity='Medium'; ApiSurface='ARG+ARM'; RequiredAuditPermissions='Subscription Reader / Security Reader'; RequiredRemediationPermissions='Security Admin / Owner'; AutoRemediable=$true; ImpactLevel='Paid' },
        @{ ControlId='MDC-02'; Area='Defender for Cloud'; ControlName='Security contact email and alert notifications configured'; Severity='Medium'; ApiSurface='ARM'; RequiredAuditPermissions='Subscription Reader / Security Reader'; RequiredRemediationPermissions='Security Admin / Owner'; AutoRemediable=$true; ImpactLevel='Safe' }
    )

    $map = [ordered]@{}
    foreach ($entry in $raw) {
        $map[$entry.ControlId] = [PSCustomObject]$entry
    }
    $script:BaselineControlCatalog = $map
    return $map
}

function Get-ControlMetadata {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ControlId
    )

    $catalog = Get-BaselineControlCatalog
    $key = $ControlId.ToUpperInvariant()
    if ($catalog.Contains($key)) {
        return $catalog[$key]
    }
    return [PSCustomObject]@{
        ControlId                      = $key
        Area                           = 'Unknown'
        ControlName                    = $key
        Severity                       = 'Medium'
        ApiSurface                     = 'ARM'
        RequiredAuditPermissions       = 'Subscription Reader'
        RequiredRemediationPermissions = 'Contributor'
        AutoRemediable                 = $false
        ImpactLevel                    = 'Moderate'
    }
}

function New-CheckResult {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure in-memory finding object factory; performs no state mutation.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$SubscriptionName,
        [Parameter(Mandatory)][string]$ControlId,
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)][string]$ControlName,
        [Parameter(Mandatory)][ValidateSet('High', 'Medium', 'Low')][string]$Severity,
        [Parameter(Mandatory)][ValidateSet(
            'Compliant',
            'NonCompliant',
            'NotApplicable',
            'Manual',
            'Error',
            'RiskAccepted',
            'FalsePositive',
            'RemediatedVerified',
            'RemediatedPendingVerification',
            'RemediationVerificationFailed',
            'ManualActionRequired',
            'WhatIf',
            'Failed',
            'Unreviewed'
        )][string]$Status,
        [string]$ResourceName = '',
        [string]$ResourceGroup = '',
        [string]$ResourceType = 'Subscription',
        [string]$ResourceId = '',
        [string]$CurrentValue = '',
        [string]$ExpectedValue = '',
        [Nullable[bool]]$AutoRemediable = $null,
        [string]$RemediationHint = ''
    )

    if (-not $ResourceId) {
        $ResourceId = "/subscriptions/$SubscriptionId"
    }
    if (-not $ResourceName) {
        $ResourceName = $SubscriptionName
    }

    $meta = Get-ControlMetadata -ControlId $ControlId
    $autoFlag = if ($null -ne $AutoRemediable) { [bool]$AutoRemediable } else { [bool]$meta.AutoRemediable }
    # This build talks to Azure Resource Graph over REST; no Az.* module is involved.
    $RemediationHint = $RemediationHint -replace 'Az\.ResourceGraph', 'Azure Resource Graph'

    return [PSCustomObject]@{
        SubscriptionId                 = $SubscriptionId
        SubscriptionName               = $SubscriptionName
        ControlId                      = $ControlId
        Area                           = $Area
        ControlName                    = $ControlName
        Severity                       = $Severity
        Status                         = $Status
        OriginalStatus                 = $Status
        ResourceName                   = $ResourceName
        ResourceGroup                  = $ResourceGroup
        ResourceType                   = $ResourceType
        ResourceId                     = $ResourceId
        CurrentValue                   = $CurrentValue
        ExpectedValue                  = $ExpectedValue
        AutoRemediable                 = $autoFlag
        ImpactLevel                    = $meta.ImpactLevel
        ApiSurface                     = $meta.ApiSurface
        RequiredAuditPermissions       = $meta.RequiredAuditPermissions
        RequiredRemediationPermissions = $meta.RequiredRemediationPermissions
        RemediationHint                = $RemediationHint
        WaiverStatus                   = 'None'
        WaiverExpiresUtc               = ''
        WaiverJustification            = ''
        WaiverApprovedBy               = ''
        WaiverTicketRef                = ''
        DriftState                     = 'Baseline'
        CheckedUtc                     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
}

function Test-ControlSelected {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ControlId,
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)]$Context
    )

    if ($Context.Config.disabledControls -and ($Context.Config.disabledControls -contains $ControlId)) {
        return $false
    }
    if ($Context.FilterControlIds -and $Context.FilterControlIds.Count -gt 0) {
        return ($Context.FilterControlIds -contains $ControlId.ToUpperInvariant())
    }
    if ($Context.FilterAreas -and $Context.FilterAreas.Count -gt 0) {
        return ($Context.FilterAreas -contains $Area)
    }
    return $true
}

function Test-ResourceExcluded {
    [CmdletBinding()]
    param(
        [string]$ResourceGroup,
        $Tags,
        [Parameter(Mandatory)]$Config
    )

    if ($ResourceGroup -and $Config.exclusions -and $Config.exclusions.resourceGroups) {
        foreach ($pattern in $Config.exclusions.resourceGroups) {
            if ($ResourceGroup -like $pattern) {
                return $true
            }
        }
    }

    if ($null -ne $Tags -and $Config.exclusions -and $Config.exclusions.tags) {
        $tagMap = @{}
        if ($Tags -is [System.Collections.IDictionary]) {
            foreach ($k in $Tags.Keys) {
                $tagMap[$k.ToLowerInvariant()] = [string]$Tags[$k]
            }
        } elseif ($Tags -is [PSCustomObject]) {
            foreach ($prop in $Tags.PSObject.Properties) {
                $tagMap[$prop.Name.ToLowerInvariant()] = [string]$prop.Value
            }
        }

        foreach ($exProp in $Config.exclusions.tags.PSObject.Properties) {
            $key = $exProp.Name.ToLowerInvariant()
            $val = [string]$exProp.Value
            if ($tagMap.ContainsKey($key) -and ($tagMap[$key] -ieq $val)) {
                return $true
            }
        }
    }

    return $false
}

function Test-NsgPortMatch {
    [CmdletBinding()]
    param(
        [string[]]$RulePortSpecs,
        [int[]]$RestrictedPorts
    )

    $matched = New-Object System.Collections.Generic.List[string]
    if (-not $RulePortSpecs -or $RulePortSpecs.Count -eq 0) {
        return ,$matched.ToArray()
    }

    foreach ($spec in $RulePortSpecs) {
        if ([string]::IsNullOrWhiteSpace($spec)) { continue }
        $trimmed = $spec.Trim()
        if ($trimmed -eq '*') {
            $matched.Add('* (all ports)')
            continue
        }
        if ($trimmed -match '^(\d+)-(\d+)$') {
            $startPort = [int]$Matches[1]
            $endPort   = [int]$Matches[2]
            foreach ($rp in $RestrictedPorts) {
                if ($rp -ge $startPort -and $rp -le $endPort) {
                    $matched.Add("$rp (in $trimmed)")
                }
            }
        } elseif ($trimmed -match '^\d+$') {
            $singlePort = [int]$trimmed
            if ($RestrictedPorts -contains $singlePort) {
                $matched.Add([string]$singlePort)
            }
        }
    }

    return ,($matched | Select-Object -Unique)
}

function Get-FindingKey {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ControlId,
        [Parameter(Mandatory)][string]$ResourceId
    )

    return ("{0}|{1}|{2}" -f $SubscriptionId.Trim().ToLowerInvariant(), $ControlId.Trim().ToUpperInvariant(), $ResourceId.Trim().ToLowerInvariant())
}

function Import-WaiverRegister {
    [CmdletBinding()]
    param(
        [string]$Path
    )

    $list = New-Object System.Collections.Generic.List[object]
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -Path $Path)) {
        return ,$list.ToArray()
    }

    $doc = Get-Content -Path $Path -Raw | ConvertFrom-Json
    $entries = if ($doc.PSObject.Properties['Waivers']) { @($doc.Waivers) } else { @($doc) }
    foreach ($w in $entries) {
        if ($null -eq $w -or [string]::IsNullOrWhiteSpace([string]$w.ControlId)) { continue }
        $list.Add([PSCustomObject]@{
            SubscriptionId = [string]$w.SubscriptionId
            ControlId      = ([string]$w.ControlId).ToUpperInvariant()
            ResourceId     = [string]$w.ResourceId
            ResourceName   = [string]$w.ResourceName
            Decision       = [string]$w.Decision
            Justification  = [string]$w.Justification
            ApprovedBy     = [string]$w.ApprovedBy
            ApprovedUtc    = [string]$w.ApprovedUtc
            ExpiresUtc     = [string]$w.ExpiresUtc
            TicketRef      = [string]$w.TicketRef
        })
    }
    return ,$list.ToArray()
}

function Export-WaiverRegister {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Waivers,
        [Parameter(Mandatory)][string]$Path
    )

    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -Path $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }

    $dedup = [ordered]@{}
    foreach ($w in @($Waivers)) {
        if ($null -eq $w) { continue }
        $key = Get-FindingKey -SubscriptionId $w.SubscriptionId -ControlId $w.ControlId -ResourceId $w.ResourceId
        $dedup[$key] = [ordered]@{
            SubscriptionId = [string]$w.SubscriptionId
            ControlId      = ([string]$w.ControlId).ToUpperInvariant()
            ResourceId     = [string]$w.ResourceId
            ResourceName   = [string]$w.ResourceName
            Decision       = [string]$w.Decision
            Justification  = [string]$w.Justification
            ApprovedBy     = [string]$w.ApprovedBy
            ApprovedUtc    = [string]$w.ApprovedUtc
            ExpiresUtc     = [string]$w.ExpiresUtc
            TicketRef      = [string]$w.TicketRef
        }
    }

    $payload = [ordered]@{
        SchemaVersion = '2.0'
        UpdatedUtc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Waivers       = @($dedup.Values)
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, ($payload | ConvertTo-Json -Depth 10), $utf8NoBom)
}

function Merge-WaiverEntry {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$ExistingWaivers = @(),
        [Parameter(Mandatory)]$NewWaiver
    )

    $map = [ordered]@{}
    foreach ($w in @($ExistingWaivers)) {
        if ($null -eq $w) { continue }
        $k = Get-FindingKey -SubscriptionId $w.SubscriptionId -ControlId $w.ControlId -ResourceId $w.ResourceId
        $map[$k] = $w
    }

    $nk = Get-FindingKey -SubscriptionId $NewWaiver.SubscriptionId -ControlId $NewWaiver.ControlId -ResourceId $NewWaiver.ResourceId
    $map[$nk] = $NewWaiver
    return ,@($map.Values)
}

function Resolve-AuditWaiver {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Results,
        [AllowEmptyCollection()][object[]]$Waivers = @(),
        [datetime]$ReferenceUtc = (Get-Date).ToUniversalTime()
    )

    $waiverMap = @{}
    foreach ($w in @($Waivers)) {
        if ($null -eq $w) { continue }
        $k = Get-FindingKey -SubscriptionId $w.SubscriptionId -ControlId $w.ControlId -ResourceId $w.ResourceId
        $waiverMap[$k] = $w
    }

    $activeCount = 0
    $expiredCount = 0

    foreach ($r in @($Results)) {
        if ($r.Status -ine 'NonCompliant') { continue }
        $key = Get-FindingKey -SubscriptionId $r.SubscriptionId -ControlId $r.ControlId -ResourceId $r.ResourceId
        if (-not $waiverMap.ContainsKey($key)) { continue }

        $w = $waiverMap[$key]
        $expDt = [datetime]::MinValue
        $hasValidExpiry = (-not [string]::IsNullOrWhiteSpace($w.ExpiresUtc)) -and
                          ([datetime]::TryParse($w.ExpiresUtc, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$expDt))

        $r.WaiverExpiresUtc    = [string]$w.ExpiresUtc
        $r.WaiverJustification = [string]$w.Justification
        $r.WaiverApprovedBy    = [string]$w.ApprovedBy
        $r.WaiverTicketRef     = [string]$w.TicketRef

        if ($hasValidExpiry -and $expDt -gt $ReferenceUtc) {
            $decision = if ($w.Decision -ieq 'FalsePositive') { 'FalsePositive' } else { 'RiskAccepted' }
            $r.Status       = $decision
            $r.WaiverStatus = 'Active'
            $activeCount++
        } else {
            $r.WaiverStatus = 'Expired'
            $expLabel = if ($hasValidExpiry) { $expDt.ToString('yyyy-MM-dd') } else { 'invalid/missing expiry' }
            if ($r.CurrentValue -notmatch '^\[EXPIRED WAIVER') {
                $r.CurrentValue = "[EXPIRED WAIVER (expired $expLabel)] $($r.CurrentValue)"
            }
            $expiredCount++
        }
    }

    return [PSCustomObject]@{
        ActiveApplied = $activeCount
        ExpiredFound  = $expiredCount
    }
}

function Compare-AuditDrift {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$CurrentResults,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$PreviousResults
    )

    $prevMap = @{}
    foreach ($p in @($PreviousResults)) {
        if ($null -eq $p) { continue }
        $pStatus = if ($p.PSObject.Properties['NewStatus'] -and $p.NewStatus) { [string]$p.NewStatus } else { [string]$p.Status }
        $k = Get-FindingKey -SubscriptionId $p.SubscriptionId -ControlId $p.ControlId -ResourceId $p.ResourceId
        $prevMap[$k] = [PSCustomObject]@{
            Finding = $p
            Status  = $pStatus
        }
    }

    $currKeys = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    $deltas = New-Object System.Collections.Generic.List[object]

    $counts = [ordered]@{
        NewNonCompliant         = 0
        Fixed                   = 0
        Regressed               = 0
        ExpiredWaiver           = 0
        NewlyDiscoveredResource = 0
        RemovedResource         = 0
        Unchanged               = 0
    }

    $passStates = @('Compliant', 'RemediatedVerified', 'RemediatedPendingVerification')
    $waivedStates = @('RiskAccepted', 'FalsePositive')
    $failStates = @('NonCompliant', 'ManualActionRequired', 'RemediationVerificationFailed', 'Failed')

    foreach ($c in @($CurrentResults)) {
        $k = Get-FindingKey -SubscriptionId $c.SubscriptionId -ControlId $c.ControlId -ResourceId $c.ResourceId
        [void]$currKeys.Add($k)
        $cStatus = [string]$c.Status

        if (-not $prevMap.ContainsKey($k)) {
            if ($failStates -contains $cStatus) {
                $c.DriftState = 'NewNonCompliant'
                $counts.NewNonCompliant++
            } else {
                $c.DriftState = 'NewlyDiscoveredResource'
                $counts.NewlyDiscoveredResource++
            }
            $deltas.Add([PSCustomObject]@{
                DriftState     = $c.DriftState
                SubscriptionId = $c.SubscriptionId
                ControlId      = $c.ControlId
                Area           = $c.Area
                ResourceName   = $c.ResourceName
                ResourceId     = $c.ResourceId
                PreviousStatus = 'None'
                CurrentStatus  = $cStatus
                Details        = $c.CurrentValue
            })
            continue
        }

        $pStatus = $prevMap[$k].Status
        $state = 'Unchanged'

        if ($c.WaiverStatus -eq 'Expired' -and ($waivedStates -contains $pStatus) -and ($failStates -contains $cStatus)) {
            $state = 'ExpiredWaiver'
            $counts.ExpiredWaiver++
        } elseif (($passStates -contains $pStatus) -and ($failStates -contains $cStatus)) {
            $state = 'Regressed'
            $counts.Regressed++
        } elseif (($failStates -contains $pStatus) -and ($passStates -contains $cStatus)) {
            $state = 'Fixed'
            $counts.Fixed++
        } elseif (($failStates -notcontains $pStatus) -and ($failStates -contains $cStatus)) {
            $state = 'NewNonCompliant'
            $counts.NewNonCompliant++
        } else {
            $counts.Unchanged++
        }

        $c.DriftState = $state
        if ($state -ne 'Unchanged') {
            $deltas.Add([PSCustomObject]@{
                DriftState     = $state
                SubscriptionId = $c.SubscriptionId
                ControlId      = $c.ControlId
                Area           = $c.Area
                ResourceName   = $c.ResourceName
                ResourceId     = $c.ResourceId
                PreviousStatus = $pStatus
                CurrentStatus  = $cStatus
                Details        = $c.CurrentValue
            })
        }
    }

    foreach ($pk in $prevMap.Keys) {
        if (-not $currKeys.Contains($pk)) {
            $pf = $prevMap[$pk].Finding
            $counts.RemovedResource++
            $deltas.Add([PSCustomObject]@{
                DriftState     = 'RemovedResource'
                SubscriptionId = $pf.SubscriptionId
                ControlId      = $pf.ControlId
                Area           = $pf.Area
                ResourceName   = $pf.ResourceName
                ResourceId     = $pf.ResourceId
                PreviousStatus = $prevMap[$pk].Status
                CurrentStatus  = 'Removed'
                Details        = 'Resource or finding no longer present in current scan.'
            })
        }
    }

    return [PSCustomObject]@{
        SummaryCounts = [PSCustomObject]$counts
        TotalDeltas   = $deltas.Count
        Deltas        = $deltas.ToArray()
    }
}

function Get-ScoreBreakdown {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Items = @()
    )

    $arr = @($Items)
    $getStatus = {
        param($x)
        if ($x.PSObject.Properties['NewStatus'] -and -not [string]::IsNullOrWhiteSpace([string]$x.NewStatus)) {
            return [string]$x.NewStatus
        }
        return [string]$x.Status
    }

    $compliant       = 0
    $remVerified     = 0
    $remPending      = 0
    $whatIfCount     = 0
    $riskAccepted    = 0
    $falsePositive   = 0
    $nonCompliant    = 0
    $manualRequired  = 0
    $remVerifyFailed = 0
    $failed          = 0
    $notApplicable   = 0
    $manualReview    = 0
    $errors          = 0
    $unreviewed      = 0
    $expiredWaivers  = 0

    foreach ($item in $arr) {
        $st = & $getStatus $item
        if ($item.PSObject.Properties['WaiverStatus'] -and $item.WaiverStatus -eq 'Expired') {
            $expiredWaivers++
        }
        switch ($st) {
            'Compliant'                     { $compliant++ }
            'RemediatedVerified'            { $remVerified++ }
            'Remediated'                    { $remVerified++ }
            'RemediatedPendingVerification' { $remPending++ }
            'WhatIf'                        { $whatIfCount++ }
            'RiskAccepted'                  { $riskAccepted++ }
            'FalsePositive'                 { $falsePositive++ }
            'NonCompliant'                  { $nonCompliant++ }
            'ManualActionRequired'          { $manualRequired++ }
            'RemediationVerificationFailed' { $remVerifyFailed++ }
            'Failed'                        { $failed++ }
            'NotApplicable'                 { $notApplicable++ }
            'Manual'                        { $manualReview++ }
            'Error'                         { $errors++ }
            'Unreviewed'                    { $unreviewed++ }
            default                         { $unreviewed++ }
        }
    }

    $rawPass       = $compliant + $remVerified + $remPending + $whatIfCount
    $waivedTotal   = $riskAccepted + $falsePositive
    $failingTotal  = $nonCompliant + $manualRequired + $remVerifyFailed + $failed
    $evaluated     = $rawPass + $waivedTotal + $failingTotal

    $rawScore       = if ($evaluated -gt 0) { [math]::Round(($rawPass / $evaluated) * 100.0, 1) } else { 100.0 }
    $effectiveScore = if ($evaluated -gt 0) { [math]::Round((($rawPass + $waivedTotal) / $evaluated) * 100.0, 1) } else { 100.0 }

    return [PSCustomObject]@{
        TotalFindings                 = $arr.Count
        Evaluated                     = $evaluated
        Compliant                     = $compliant
        RemediatedVerified            = $remVerified
        RemediatedPendingVerification = $remPending
        WhatIfPlanned                 = $whatIfCount
        RiskAccepted                  = $riskAccepted
        FalsePositive                 = $falsePositive
        NonCompliant                  = $nonCompliant
        ManualActionRequired          = $manualRequired
        RemediationVerificationFailed = $remVerifyFailed
        Failed                        = $failed
        NotApplicable                 = $notApplicable
        Manual                        = $manualReview
        Errors                        = $errors
        Unreviewed                    = $unreviewed
        ExpiredWaivers                = $expiredWaivers
        RawComplianceScore            = $rawScore
        EffectiveComplianceScore      = $effectiveScore
    }
}

function Get-ComplianceSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Results
    )

    $arr = @($Results)
    $overall = Get-ScoreBreakdown -Items $arr

    # Compute BeforeScore using OriginalStatus when available (for post-review / remediation comparison)
    $origComp = @($arr | Where-Object { $_.PSObject.Properties['OriginalStatus'] -and $_.OriginalStatus -eq 'Compliant' }).Count
    $origNon  = @($arr | Where-Object { $_.PSObject.Properties['OriginalStatus'] -and $_.OriginalStatus -eq 'NonCompliant' }).Count
    $origEval = $origComp + $origNon
    $beforeScore = if ($origEval -gt 0) { [math]::Round(($origComp / $origEval) * 100.0, 1) } else { $overall.RawComplianceScore }

    $areas = @($arr | Select-Object -ExpandProperty Area -Unique)
    $byArea = foreach ($a in $areas) {
        $b = Get-ScoreBreakdown -Items @($arr | Where-Object { $_.Area -eq $a })
        [PSCustomObject]@{
            Area                     = $a
            Evaluated                = $b.Evaluated
            Compliant                = $b.Compliant
            Remediated               = ($b.RemediatedVerified + $b.RemediatedPendingVerification + $b.WhatIfPlanned)
            RiskAccepted             = $b.RiskAccepted
            FalsePositive            = $b.FalsePositive
            NonCompliant             = ($b.NonCompliant + $b.ManualActionRequired + $b.RemediationVerificationFailed + $b.Failed)
            NotApplicable            = $b.NotApplicable
            Manual                   = $b.Manual
            Errors                   = $b.Errors
            Unreviewed               = $b.Unreviewed
            RawComplianceScore       = $b.RawComplianceScore
            EffectiveComplianceScore = $b.EffectiveComplianceScore
        }
    }

    $subIds = @($arr | Select-Object -ExpandProperty SubscriptionId -Unique)
    $bySub = foreach ($sid in $subIds) {
        $subRows = @($arr | Where-Object { $_.SubscriptionId -eq $sid })
        $b = Get-ScoreBreakdown -Items $subRows
        $sName = if ($subRows.Count -gt 0) { $subRows[0].SubscriptionName } else { $sid }
        [PSCustomObject]@{
            SubscriptionId           = $sid
            SubscriptionName         = $sName
            Evaluated                = $b.Evaluated
            Compliant                = $b.Compliant
            Remediated               = ($b.RemediatedVerified + $b.RemediatedPendingVerification + $b.WhatIfPlanned)
            RiskAccepted             = $b.RiskAccepted
            FalsePositive            = $b.FalsePositive
            NonCompliant             = ($b.NonCompliant + $b.ManualActionRequired + $b.RemediationVerificationFailed + $b.Failed)
            NotApplicable            = $b.NotApplicable
            Manual                   = $b.Manual
            Errors                   = $b.Errors
            Unreviewed               = $b.Unreviewed
            RawComplianceScore       = $b.RawComplianceScore
            EffectiveComplianceScore = $b.EffectiveComplianceScore
        }
    }

    $sevBreakdown = foreach ($sev in @('High', 'Medium', 'Low')) {
        $sevRows = @($arr | Where-Object { $_.Severity -eq $sev })
        $sb = Get-ScoreBreakdown -Items $sevRows
        [PSCustomObject]@{
            Severity     = $sev
            Total        = $sb.TotalFindings
            NonCompliant = ($sb.NonCompliant + $sb.ManualActionRequired + $sb.RemediationVerificationFailed + $sb.Failed)
            Waived       = ($sb.RiskAccepted + $sb.FalsePositive)
            Compliant    = ($sb.Compliant + $sb.RemediatedVerified + $sb.RemediatedPendingVerification + $sb.WhatIfPlanned)
        }
    }

    return [PSCustomObject]@{
        TotalFindings                 = $overall.TotalFindings
        Evaluated                     = $overall.Evaluated
        Compliant                     = $overall.Compliant
        RemediatedVerified            = $overall.RemediatedVerified
        RemediatedPendingVerification = $overall.RemediatedPendingVerification
        WhatIfPlanned                 = $overall.WhatIfPlanned
        RiskAccepted                  = $overall.RiskAccepted
        FalsePositive                 = $overall.FalsePositive
        NonCompliant                  = $overall.NonCompliant
        ManualActionRequired          = $overall.ManualActionRequired
        RemediationVerificationFailed = $overall.RemediationVerificationFailed
        Failed                        = $overall.Failed
        NotApplicable                 = $overall.NotApplicable
        Manual                        = $overall.Manual
        Errors                        = $overall.Errors
        Unreviewed                    = $overall.Unreviewed
        ExpiredWaivers                = $overall.ExpiredWaivers
        BeforeComplianceScore         = $beforeScore
        RawComplianceScore            = $overall.RawComplianceScore
        EffectiveComplianceScore      = $overall.EffectiveComplianceScore
        ScoreFormulas                 = [PSCustomObject]@{
            Raw       = '(Compliant + Remediated) / (Compliant + Remediated + Waived + OpenNonCompliant/ManualAction/Failed) * 100'
            Effective = '(Compliant + Remediated + RiskAccepted + FalsePositive) / Evaluated * 100 (excludes NotApplicable, Manual, Error, Unreviewed)'
        }
        BySeverity                    = @($sevBreakdown)
        BySubscription                = @($bySub)
        ByArea                        = @($byArea)
    }
}

function New-PreChangeSnapshotEntry {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure in-memory snapshot entry factory; performs no state mutation.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ControlId,
        [Parameter(Mandatory)][string]$ResourceId,
        [Parameter(Mandatory)][string]$ResourceName,
        [Parameter(Mandatory)][bool]$Reversible,
        [Parameter(Mandatory)][ValidateSet('PATCH', 'PUT', 'DELETE', 'NONE')][string]$RestoreMethod,
        [string]$RestorePath = '',
        [string]$ApiVersion = '',
        $PriorPayload = $null,
        [string]$Notes = ''
    )

    return [ordered]@{
        CapturedUtc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        SubscriptionId = $SubscriptionId
        ControlId      = $ControlId
        ResourceId     = $ResourceId
        ResourceName   = $ResourceName
        Reversible     = $Reversible
        RestoreMethod  = $RestoreMethod
        RestorePath    = $RestorePath
        ApiVersion     = $ApiVersion
        PriorPayload   = $PriorPayload
        Notes          = $Notes
    }
}

function Export-ReviewCheckpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$AuditReportPath,
        [Parameter(Mandatory)][string]$Reviewer,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$CompletedKeys,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$ReviewedResults,
        [Parameter(Mandatory)]$Snapshots,
        [Parameter(Mandatory)]$SessionOptions
    )

    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -Path $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }

    $payload = [ordered]@{
        SchemaVersion   = '2.0'
        SavedUtc        = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        AuditReportPath = $AuditReportPath
        Reviewer        = $Reviewer
        CompletedKeys   = @($CompletedKeys)
        ReviewedResults = @($ReviewedResults)
        Snapshots       = $Snapshots
        SessionOptions  = $SessionOptions
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, ($payload | ConvertTo-Json -Depth 12), $utf8NoBom)
}

function Import-ReviewCheckpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path
    )

    if (-not (Test-Path -Path $Path)) {
        throw "Checkpoint file not found at: $Path"
    }
    return (Get-Content -Path $Path -Raw | ConvertFrom-Json)
}

function Export-Utf8NoBomFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Content
    )

    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -Path $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}
