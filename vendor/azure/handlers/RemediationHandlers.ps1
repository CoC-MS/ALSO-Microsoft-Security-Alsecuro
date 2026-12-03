#Requires -Version 5.1

function Get-SupportedAutoRemediationControl {
    [CmdletBinding()]
    param()

    return @(
        'CMP-02', 'CMP-03', 'CMP-04', 'CMP-05', 'CMP-08',
        'NET-03', 'NET-04', 'NET-07',
        'LOG-01', 'LOG-02', 'LOG-03', 'LOG-04',
        'RES-01', 'RES-02', 'RES-05',
        'AKS-05',
        'DB-01', 'DB-02',
        'MDC-01', 'MDC-02'
    )
}

function Get-RemediationPreviewInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding,
        [Parameter(Mandatory)]$Context
    )

    $ctrl = ([string]$Finding.ControlId).ToUpperInvariant()
    $opts = $Context.Options
    $meta = Get-ControlMetadata -ControlId $ctrl
    $planName = ($Finding.ResourceId -split '/')[-1]

    $info = switch ($ctrl) {
        'CMP-02' { @{ Action = "Set Managed Disk networkAccessPolicy='$($opts.DiskNetworkAccessPolicy)' and publicNetworkAccess='Disabled'"; Warning = ''; NeedsInput = @() } }
        'CMP-03' { @{ Action = "Enable SystemAssigned Managed Identity on VM '$($Finding.ResourceName)'"; Warning = ''; NeedsInput = @() } }
        'CMP-04' { @{ Action = "Enable HTTPS Only (httpsOnly=true) on App Service '$($Finding.ResourceName)'"; Warning = ''; NeedsInput = @() } }
        'CMP-05' { @{ Action = "Set App Service minTlsVersion='$($opts.WebAppMinTlsVersion)' and ftpsState='$($opts.WebAppFtpsState)'"; Warning = ''; NeedsInput = @() } }
        'CMP-08' { @{ Action = "Disable ACR local admin user (adminUserEnabled=false) on '$($Finding.ResourceName)'"; Warning = 'OPERATIONAL IMPACT: Any CI/CD or pull client authenticating with ACR admin credentials will fail until migrated to Entra / Managed Identity. Public network restriction remains manual.'; NeedsInput = @() } }
        'NET-03' { @{ Action = "Enable HTTPS Only and set minimumTlsVersion='$($opts.StorageMinTlsVersion)' on Storage Account"; Warning = ''; NeedsInput = @() } }
        'NET-04' { @{ Action = 'Disable anonymous public blob access (allowBlobPublicAccess=false)'; Warning = ''; NeedsInput = @() } }
        'NET-07' { @{ Action = 'Disable Storage Shared Key authorization (allowSharedKeyAccess=false)'; Warning = 'HIGH IMPACT: Disabling Shared Key immediately breaks workloads/SAS tokens using account keys instead of Entra RBAC.'; NeedsInput = @() } }
        'LOG-01' { @{ Action = "Create/update Subscription Activity Log Diagnostic Setting '$($opts.DiagnosticSettingName)' ($($opts.RequiredActivityLogCategories -join ', '))"; Warning = ''; NeedsInput = @('DiagnosticDestination') } }
        'LOG-02' { @{ Action = "Create/update Key Vault AuditEvent Diagnostic Setting '$($opts.DiagnosticSettingName)'"; Warning = ''; NeedsInput = @('DiagnosticDestination') } }
        'LOG-03' { @{ Action = "Enable VNet Flow Log (retention=$($opts.FlowLogRetentionDays) days) via regional Network Watcher"; Warning = ''; NeedsInput = @('FlowLogStorage') } }
        'LOG-04' { @{ Action = "Increase Log Analytics Workspace retention to $($opts.LogAnalyticsRetentionDays) days"; Warning = ''; NeedsInput = @() } }
        'RES-01' { @{ Action = 'Enable Key Vault Purge Protection (enablePurgeProtection=true)'; Warning = 'IRREVERSIBLE: Key Vault Purge Protection cannot be disabled once enabled.'; NeedsInput = @() } }
        'RES-02' { @{ Action = "Enable Storage Blob Soft Delete (retention=$($opts.BlobSoftDeleteDays) days)"; Warning = ''; NeedsInput = @() } }
        'RES-05' { @{ Action = "Apply CanNotDelete management lock '$($opts.LockName)'"; Warning = ''; NeedsInput = @() } }
        'AKS-05' { @{ Action = 'Enable AKS Container Insights (monitoring add-on)'; Warning = ''; NeedsInput = @('LogAnalyticsWorkspaceId') } }
        'DB-01'  { @{ Action = 'Enable Azure SQL Database Transparent Data Encryption (TDE)'; Warning = ''; NeedsInput = @() } }
        'DB-02'  { @{ Action = "Enable Azure SQL Server Auditing + master Diagnostic Setting '$($opts.DiagnosticSettingName)'"; Warning = ''; NeedsInput = @('DiagnosticDestination') } }
        'MDC-01' { @{ Action = "Enable Microsoft Defender for Cloud '$planName' (Standard tier)"; Warning = 'PAID PLAN: Enabling Defender Standard tier incurs Azure billing charges.'; NeedsInput = @() } }
        'MDC-02' { @{ Action = "Configure Security Contact email and $($opts.AlertMinSeverity)+ alert notifications (Free tier)"; Warning = ''; NeedsInput = @('SecurityContactEmail') } }
        default  { @{ Action = 'Manual remediation required (cannot be auto-remediated)'; Warning = ''; NeedsInput = @() } }
    }

    $canAuto = ((Get-SupportedAutoRemediationControl) -contains $ctrl)
    # Batch [A] is explicitly disabled for Irreversible, Paid, and HighImpact controls
    $allowBatch = $canAuto -and ($meta.ImpactLevel -notin @('Irreversible', 'Paid', 'HighImpact'))
    $requireTypeYes = ($meta.ImpactLevel -in @('Irreversible', 'Paid', 'HighImpact'))

    return [PSCustomObject]@{
        CanAutoRemediate = $canAuto
        ImpactLevel      = $meta.ImpactLevel
        AllowBatchAll    = $allowBatch
        RequireTypeYes   = $requireTypeYes
        Action           = $info.Action
        Warning          = $info.Warning
        NeedsInput       = $info.NeedsInput
    }
}

function New-RemediationResult {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure in-memory result object factory; does not mutate system state.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding,
        [Parameter(Mandatory)][ValidateSet(
            'RemediatedVerified',
            'RemediatedPendingVerification',
            'RemediationVerificationFailed',
            'WhatIf',
            'RiskAccepted',
            'FalsePositive',
            'ManualActionRequired',
            'NonCompliant',
            'Failed',
            'Compliant',
            'NotApplicable',
            'Manual',
            'Error',
            'Unreviewed'
        )][string]$NewStatus,
        [Parameter(Mandatory)][ValidateSet(
            'Remediated',
            'ManualActionRequired',
            'RiskAccepted',
            'FalsePositive',
            'OpenNonCompliant',
            'Failed',
            'AlreadyCompliant',
            'NotApplicable',
            'AuditManual',
            'AuditError',
            'Unreviewed'
        )][string]$Category,
        [string]$ActionTaken = '',
        [string]$Details = '',
        [string]$Justification = '',
        [string]$WaiverExpiresUtc = '',
        [string]$WaiverTicketRef = '',
        [string]$ReviewedBy = '',
        [string]$SnapshotKey = ''
    )

    $meta = Get-ControlMetadata -ControlId $Finding.ControlId
    $origStatus = if ($Finding.PSObject.Properties['OriginalStatus'] -and $Finding.OriginalStatus) { [string]$Finding.OriginalStatus } else { [string]$Finding.Status }

    return [PSCustomObject]@{
        SubscriptionId                 = $Finding.SubscriptionId
        SubscriptionName               = $Finding.SubscriptionName
        ControlId                      = $Finding.ControlId
        Area                           = $Finding.Area
        ControlName                    = $Finding.ControlName
        Severity                       = $Finding.Severity
        ResourceName                   = $Finding.ResourceName
        ResourceGroup                  = $Finding.ResourceGroup
        ResourceType                   = $Finding.ResourceType
        ResourceId                     = $Finding.ResourceId
        OriginalStatus                 = $origStatus
        NewStatus                      = $NewStatus
        Status                         = $NewStatus
        Category                       = $Category
        AutoRemediable                 = ([string]$Finding.AutoRemediable -ieq 'True' -or $Finding.AutoRemediable -eq $true)
        ImpactLevel                    = $meta.ImpactLevel
        ApiSurface                     = $meta.ApiSurface
        RequiredAuditPermissions       = $meta.RequiredAuditPermissions
        RequiredRemediationPermissions = $meta.RequiredRemediationPermissions
        PreviousValue                  = $Finding.CurrentValue
        CurrentValue                   = $Finding.CurrentValue
        ExpectedValue                  = $Finding.ExpectedValue
        ActionTaken                    = $ActionTaken
        Details                        = $Details
        Justification                  = $Justification
        WaiverStatus                   = if ($NewStatus -in @('RiskAccepted', 'FalsePositive')) { 'Active' } else { 'None' }
        WaiverExpiresUtc               = $WaiverExpiresUtc
        WaiverJustification            = $Justification
        WaiverApprovedBy               = if ($NewStatus -in @('RiskAccepted', 'FalsePositive')) { $ReviewedBy } else { '' }
        WaiverTicketRef                = $WaiverTicketRef
        RemediationHint                = $Finding.RemediationHint
        ReviewedBy                     = $ReviewedBy
        SnapshotKey                    = $SnapshotKey
        ReviewedUtc                    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
}

function Save-SnapshotEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)]$Entry
    )

    if (-not $Context.Snapshots.Contains($Key)) {
        $Context.Snapshots[$Key] = $Entry
    }
}

function Resolve-FlowLogStorageForLocation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Location,
        [Parameter(Mandatory)]$Options
    )

    $locKey = ($Location -replace '\s', '').ToLowerInvariant()
    if ($Options.FlowLogStorageByRegion -and $Options.FlowLogStorageByRegion.Count -gt 0) {
        foreach ($k in $Options.FlowLogStorageByRegion.Keys) {
            if ((($k -replace '\s', '').ToLowerInvariant()) -eq $locKey) {
                return [string]$Options.FlowLogStorageByRegion[$k]
            }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($Options.FlowLogStorageAccountId)) {
        return [string]$Options.FlowLogStorageAccountId
    }
    return $null
}

function Get-NetworkWatcherCache {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)]$Context
    )

    $key = "NetworkWatchers::$($SubscriptionId.ToLowerInvariant())"
    if (-not $Context.Cache.ContainsKey($key)) {
        $map = @{}
        $watchers = Invoke-ArmRestGet -Path "/subscriptions/$SubscriptionId/providers/Microsoft.Network/networkWatchers?api-version=2023-11-01" -Paginate
        foreach ($nw in @($watchers)) {
            if ($nw.location -and $nw.id) {
                $locKey = ($nw.location -replace '\s', '').ToLowerInvariant()
                $map[$locKey] = $nw
            }
        }
        $Context.Cache[$key] = $map
    }
    return $Context.Cache[$key]
}

function Get-StorageLocationCached {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$StorageAccountId,
        [Parameter(Mandatory)]$Context
    )

    $cacheKey = "SaLoc::$($StorageAccountId.ToLowerInvariant())"
    if (-not $Context.Cache.ContainsKey($cacheKey)) {
        $sa = Invoke-ArmRestGet -Path "${StorageAccountId}?api-version=2023-05-01"
        $Context.Cache[$cacheKey] = ($sa.location -replace '\s', '').ToLowerInvariant()
    }
    return $Context.Cache[$cacheKey]
}

function Test-RemediationConvergence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$VerifyPath,
        [Parameter(Mandatory)][scriptblock]$Condition,
        [int]$MaxAttempts = 4,
        [int]$IntervalSeconds = 5
    )

    $pendingStates = @('Updating', 'Creating', 'Accepted', 'Running', 'InProgress')
    $lastState = ''
    $lastErr = ''

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            $obj = Invoke-ArmRestGet -Path $VerifyPath
            $provState = ''
            if ($obj -and $obj.PSObject.Properties['properties'] -and $obj.properties -and $obj.properties.PSObject.Properties['provisioningState']) {
                $provState = [string]$obj.properties.provisioningState
                $lastState = $provState
            }

            if (& $Condition $obj) {
                if ([string]::IsNullOrWhiteSpace($provState) -or ($pendingStates -notcontains $provState)) {
                    return [PSCustomObject]@{
                        Status  = 'RemediatedVerified'
                        Details = "Verified via ARM GET (attempt $attempt/$MaxAttempts)."
                    }
                }
            }

            if ($attempt -lt $MaxAttempts) {
                Invoke-RetrySleep -Seconds $IntervalSeconds
            }
        } catch {
            $lastErr = $_.Exception.Message
            if ($attempt -lt $MaxAttempts) {
                Invoke-RetrySleep -Seconds $IntervalSeconds
            }
        }
    }

    if ($pendingStates -contains $lastState) {
        return [PSCustomObject]@{
            Status  = 'RemediatedPendingVerification'
            Details = "ARM write accepted; resource still provisioning ('$lastState') after $MaxAttempts poll(s)."
        }
    }

    $reason = if ($lastErr) { "Verification GET failed: $lastErr" } else { "Target property did not converge after $MaxAttempts ARM poll(s)." }
    return [PSCustomObject]@{
        Status  = 'RemediationVerificationFailed'
        Details = $reason
    }
}

function Invoke-ControlRemediation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding,
        [Parameter(Mandatory)]$Context
    )

    $ctrl     = ([string]$Finding.ControlId).ToUpperInvariant()
    $resId    = [string]$Finding.ResourceId
    $subId    = if ($Finding.SubscriptionId) { [string]$Finding.SubscriptionId } else { [string]$Context.SubscriptionId }
    $opts     = $Context.Options
    $isWhatIf = [bool]$Context.IsWhatIf
    $reviewer = [string]$Context.Reviewer
    $maxPoll  = if ($opts.VerifyMaxPollAttempts -gt 0) { [int]$opts.VerifyMaxPollAttempts } else { 4 }
    $pollInt  = if ($opts.VerifyPollIntervalSeconds -ge 0) { [int]$opts.VerifyPollIntervalSeconds } else { 5 }

    if (-not ((Get-SupportedAutoRemediationControl) -contains $ctrl)) {
        return New-RemediationResult -Finding $Finding -NewStatus 'ManualActionRequired' -Category 'ManualActionRequired' `
            -ActionTaken 'None (cannot be remediated automatically)' `
            -Details "Requires manual action. $($Finding.RemediationHint)" -ReviewedBy $reviewer
    }

    $wrapVerified = {
        param([string]$ActionDesc, [string]$SuccessMsg, [string]$SnapKey, $VerifyOutcome)
        $cat = if ($VerifyOutcome.Status -eq 'RemediationVerificationFailed') { 'Failed' } else { 'Remediated' }
        return New-RemediationResult -Finding $Finding -NewStatus $VerifyOutcome.Status -Category $cat `
            -ActionTaken $ActionDesc -Details "$SuccessMsg $($VerifyOutcome.Details)" `
            -ReviewedBy $reviewer -SnapshotKey $SnapKey
    }

    try {
        switch ($ctrl) {

            'CMP-02' {
                $policy = $opts.DiskNetworkAccessPolicy
                $action = "PATCH Managed Disk networkAccessPolicy='$policy', publicNetworkAccess='Disabled'"
                $api = '2023-10-02'
                $path = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                $snapKey = "${ctrl}::$resId"
                $priorPayload = @{
                    properties = @{
                        networkAccessPolicy = $(if ($prior.properties.networkAccessPolicy) { $prior.properties.networkAccessPolicy } else { 'AllowAll' })
                        publicNetworkAccess = $(if ($prior.properties.publicNetworkAccess) { $prior.properties.publicNetworkAccess } else { 'Enabled' })
                    }
                }
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PATCH' -RestorePath $resId -ApiVersion $api -PriorPayload $priorPayload)

                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ properties = @{ networkAccessPolicy = $policy; publicNetworkAccess = 'Disabled' } })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.networkAccessPolicy -ieq $policy -or $o.properties.publicNetworkAccess -ieq 'Disabled')
                }
                return (& $wrapVerified $action "Updated disk networkAccessPolicy=$policy." $snapKey $v)
            }

            'CMP-03' {
                $action = "PATCH VM identity.type='SystemAssigned'"
                $api = '2024-03-01'
                $path = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                $snapKey = "${ctrl}::$resId"
                $priorIdent = if ($prior.identity) { $prior.identity } else { @{ type = 'None' } }
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PATCH' -RestorePath $resId -ApiVersion $api -PriorPayload @{ identity = $priorIdent })

                $newIdentity = @{ type = 'SystemAssigned' }
                if ($prior.identity -and $prior.identity.type -imatch 'UserAssigned') {
                    $newIdentity = @{ type = 'SystemAssigned, UserAssigned'; userAssignedIdentities = $prior.identity.userAssignedIdentities }
                }
                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ identity = $newIdentity })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.identity -and ($o.identity.type -imatch 'SystemAssigned')
                }
                return (& $wrapVerified $action "Enabled SystemAssigned Managed Identity on '$($Finding.ResourceName)'." $snapKey $v)
            }

            'CMP-04' {
                $action = 'PATCH Web App properties.httpsOnly=true'
                $api = '2023-12-01'
                $path = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                $snapKey = "${ctrl}::$resId"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PATCH' -RestorePath $resId -ApiVersion $api -PriorPayload @{ properties = @{ httpsOnly = [bool]$prior.properties.httpsOnly } })

                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ properties = @{ httpsOnly = $true } })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.httpsOnly -eq $true)
                }
                return (& $wrapVerified $action 'Enabled HTTPS Only.' $snapKey $v)
            }

            'CMP-05' {
                $minTls = $opts.WebAppMinTlsVersion
                $ftps   = $opts.WebAppFtpsState
                $action = "PATCH Web App config minTlsVersion='$minTls', ftpsState='$ftps'"
                $api = '2023-12-01'
                $restoreRes = "${resId}/config/web"
                $path = "${restoreRes}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                $snapKey = "${ctrl}::$resId"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PATCH' -RestorePath $restoreRes -ApiVersion $api -PriorPayload @{ properties = @{ minTlsVersion = $prior.properties.minTlsVersion; ftpsState = $prior.properties.ftpsState } })

                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ properties = @{ minTlsVersion = $minTls; ftpsState = $ftps } })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.minTlsVersion -eq $minTls) -and ($o.properties.ftpsState -ieq $ftps)
                }
                return (& $wrapVerified $action "Updated minTlsVersion=$minTls and ftpsState=$ftps." $snapKey $v)
            }

            'CMP-08' {
                $action = 'PATCH ACR properties.adminUserEnabled=false'
                $api = '2023-07-01'
                $path = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                $snapKey = "${ctrl}::$resId"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PATCH' -RestorePath $resId -ApiVersion $api -PriorPayload @{ properties = @{ adminUserEnabled = [bool]$prior.properties.adminUserEnabled } })

                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ properties = @{ adminUserEnabled = $false } })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.adminUserEnabled -eq $false)
                }
                return (& $wrapVerified $action 'Disabled ACR local admin user (restrict publicNetworkAccess manually if still Enabled).' $snapKey $v)
            }

            'NET-03' {
                $minTls = $opts.StorageMinTlsVersion
                $action = "PATCH Storage Account supportsHttpsTrafficOnly=true, minimumTlsVersion='$minTls'"
                $api = '2023-05-01'
                $path = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                $snapKey = "${ctrl}::$resId"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PATCH' -RestorePath $resId -ApiVersion $api -PriorPayload @{ properties = @{ supportsHttpsTrafficOnly = [bool]$prior.properties.supportsHttpsTrafficOnly; minimumTlsVersion = $prior.properties.minimumTlsVersion } })

                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ properties = @{ supportsHttpsTrafficOnly = $true; minimumTlsVersion = $minTls } })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.supportsHttpsTrafficOnly -eq $true) -and ($o.properties.minimumTlsVersion -ieq $minTls)
                }
                return (& $wrapVerified $action "Enabled HTTPS Only and set minimumTlsVersion=$minTls." $snapKey $v)
            }

            'NET-04' {
                $action = 'PATCH Storage Account allowBlobPublicAccess=false'
                $api = '2023-05-01'
                $path = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                $snapKey = "${ctrl}::$resId"
                $priorPub = if ($null -eq $prior.properties.allowBlobPublicAccess) { $true } else { [bool]$prior.properties.allowBlobPublicAccess }
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PATCH' -RestorePath $resId -ApiVersion $api -PriorPayload @{ properties = @{ allowBlobPublicAccess = $priorPub } })

                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ properties = @{ allowBlobPublicAccess = $false } })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.allowBlobPublicAccess -eq $false)
                }
                return (& $wrapVerified $action 'Disabled anonymous public blob access.' $snapKey $v)
            }

            'NET-07' {
                $action = 'PATCH Storage Account allowSharedKeyAccess=false'
                $api = '2023-05-01'
                $path = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                $snapKey = "${ctrl}::$resId"
                $priorSk = if ($null -eq $prior.properties.allowSharedKeyAccess) { $true } else { [bool]$prior.properties.allowSharedKeyAccess }
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PATCH' -RestorePath $resId -ApiVersion $api -PriorPayload @{ properties = @{ allowSharedKeyAccess = $priorSk } })

                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ properties = @{ allowSharedKeyAccess = $false } })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.allowSharedKeyAccess -eq $false)
                }
                return (& $wrapVerified $action 'Disabled Storage Shared Key authorization.' $snapKey $v)
            }

            'LOG-01' {
                $hasLa = -not [string]::IsNullOrWhiteSpace($opts.LogAnalyticsWorkspaceId)
                $hasSa = -not [string]::IsNullOrWhiteSpace($opts.DiagnosticStorageAccountId)
                if (-not ($hasLa -or $hasSa)) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' `
                        -ActionTaken 'Not applied (missing destination)' -Details 'No Log Analytics Workspace ID or Storage Account ID supplied.' -ReviewedBy $reviewer
                }

                $settingName = $opts.DiagnosticSettingName
                $cats = @($opts.RequiredActivityLogCategories)
                $action = "PUT Subscription Diagnostic Setting '$settingName' [$($cats -join ', ')]"
                $api = '2021-05-01-preview'
                $restoreRes = "/subscriptions/$subId/providers/microsoft.insights/diagnosticSettings/$settingName"
                $diagPath = "${restoreRes}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = $null
                try { $prior = Invoke-ArmRestGet -Path $diagPath } catch { Write-Verbose "No prior diagnostic setting '$settingName'." }
                $snapKey = "${ctrl}::$subId/$settingName"
                if ($null -ne $prior) {
                    Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName $settingName -Reversible $true -RestoreMethod 'PUT' -RestorePath $restoreRes -ApiVersion $api -PriorPayload @{ properties = $prior.properties })
                } else {
                    Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName $settingName -Reversible $true -RestoreMethod 'DELETE' -RestorePath $restoreRes -ApiVersion $api -Notes 'Did not exist prior to remediation; rollback deletes created diagnostic setting.')
                }

                $logsPayload = @($cats | ForEach-Object { @{ category = [string]$_; enabled = $true } })
                $props = @{ logs = $logsPayload }
                if ($hasLa) { $props['workspaceId'] = $opts.LogAnalyticsWorkspaceId }
                if ($hasSa) { $props['storageAccountId'] = $opts.DiagnosticStorageAccountId }

                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $diagPath -Body @{ properties = $props })
                $v = Test-RemediationConvergence -VerifyPath $diagPath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and (@($o.properties.logs | Where-Object { $_.enabled -eq $true }).Count -ge $cats.Count)
                }
                return (& $wrapVerified $action "Configured Activity Log diagnostic setting '$settingName'." $snapKey $v)
            }

            'LOG-02' {
                $hasLa = -not [string]::IsNullOrWhiteSpace($opts.LogAnalyticsWorkspaceId)
                $hasSa = -not [string]::IsNullOrWhiteSpace($opts.DiagnosticStorageAccountId)
                if (-not ($hasLa -or $hasSa)) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' `
                        -ActionTaken 'Not applied (missing destination)' -Details 'No Log Analytics Workspace ID or Storage Account ID supplied.' -ReviewedBy $reviewer
                }

                $settingName = $opts.DiagnosticSettingName
                $action = "PUT Key Vault Diagnostic Setting '$settingName' (AuditEvent)"
                $api = '2021-05-01-preview'
                $restoreRes = "${resId}/providers/microsoft.insights/diagnosticSettings/$settingName"
                $diagPath = "${restoreRes}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = $null
                try { $prior = Invoke-ArmRestGet -Path $diagPath } catch { Write-Verbose "No prior KV diagnostic setting '$settingName'." }
                $snapKey = "${ctrl}::$resId/$settingName"
                if ($null -ne $prior) {
                    Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PUT' -RestorePath $restoreRes -ApiVersion $api -PriorPayload @{ properties = $prior.properties })
                } else {
                    Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'DELETE' -RestorePath $restoreRes -ApiVersion $api -Notes 'Rollback deletes created Key Vault diagnostic setting.')
                }

                $props = @{ logs = @( @{ category = 'AuditEvent'; enabled = $true } ) }
                if ($hasLa) { $props['workspaceId'] = $opts.LogAnalyticsWorkspaceId }
                if ($hasSa) { $props['storageAccountId'] = $opts.DiagnosticStorageAccountId }

                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $diagPath -Body @{ properties = $props })
                $v = Test-RemediationConvergence -VerifyPath $diagPath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and (@($o.properties.logs | Where-Object { $_.enabled -eq $true -and $_.category -ieq 'AuditEvent' }).Count -gt 0)
                }
                return (& $wrapVerified $action "Enabled Key Vault AuditEvent logging via '$settingName'." $snapKey $v)
            }

            'LOG-03' {
                $hasDefaultSa = -not [string]::IsNullOrWhiteSpace($opts.FlowLogStorageAccountId)
                $hasMapSa     = ($opts.FlowLogStorageByRegion -and $opts.FlowLogStorageByRegion.Count -gt 0)
                if (-not ($hasDefaultSa -or $hasMapSa)) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' `
                        -ActionTaken 'Not applied (missing Flow Log storage)' -Details 'No Flow Log Storage Account ID supplied.' -ReviewedBy $reviewer
                }

                $vnetObj = Invoke-ArmRestGet -Path "${resId}?api-version=2023-11-01"
                $vnetLoc = [string]$vnetObj.location
                $vnetLocKey = ($vnetLoc -replace '\s', '').ToLowerInvariant()

                $targetSaId = Resolve-FlowLogStorageForLocation -Location $vnetLoc -Options $opts
                if (-not $targetSaId) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'Failed' -Category 'Failed' `
                        -ActionTaken "Enable VNet Flow Log in '$vnetLoc'" -Details "No storage account mapped for VNet region '$vnetLoc'." -ReviewedBy $reviewer
                }

                $saLocKey = Get-StorageLocationCached -StorageAccountId $targetSaId -Context $Context
                if ($saLocKey -ne $vnetLocKey) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'Failed' -Category 'Failed' `
                        -ActionTaken "Enable VNet Flow Log in '$vnetLoc'" -Details "Region mismatch: VNet is in '$vnetLoc' but Storage Account is in '$saLocKey'." -ReviewedBy $reviewer
                }

                $nwMap = Get-NetworkWatcherCache -SubscriptionId $subId -Context $Context
                if (-not $nwMap.ContainsKey($vnetLocKey)) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'Failed' -Category 'Failed' `
                        -ActionTaken "Enable VNet Flow Log in '$vnetLoc'" -Details "No Network Watcher found in region '$vnetLoc'." -ReviewedBy $reviewer
                }

                $nw = $nwMap[$vnetLocKey]
                $safeVnetName = ($Finding.ResourceName -replace '[^a-zA-Z0-9\-_]', '-')
                $flName = "fl-$safeVnetName"
                $retDays = [int]$opts.FlowLogRetentionDays
                $api = '2023-11-01'
                $restoreRes = "$($nw.id)/flowLogs/$flName"
                $flPath = "${restoreRes}?api-version=$api"
                $action = "PUT VNet Flow Log '$flName' in '$vnetLoc' (retention=$retDays days)"

                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details "Dry-run (-WhatIf): Network Watcher '$($nw.name)', Storage '$targetSaId'." -ReviewedBy $reviewer
                }

                $prior = $null
                try { $prior = Invoke-ArmRestGet -Path $flPath } catch { Write-Verbose "No prior VNet flow log '$flName'." }
                $snapKey = "${ctrl}::$restoreRes"
                if ($null -ne $prior) {
                    Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName $flName -Reversible $true -RestoreMethod 'PUT' -RestorePath $restoreRes -ApiVersion $api -PriorPayload @{ location = $vnetLoc; properties = $prior.properties })
                } else {
                    Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName $flName -Reversible $true -RestoreMethod 'DELETE' -RestorePath $restoreRes -ApiVersion $api -Notes 'Rollback deletes created VNet Flow Log.')
                }

                $flBody = @{
                    location   = $vnetLoc
                    properties = @{
                        targetResourceId = $resId
                        storageId        = $targetSaId
                        enabled          = $true
                        retentionPolicy  = @{ days = $retDays; enabled = ($retDays -gt 0) }
                        format           = @{ type = 'JSON'; version = 2 }
                    }
                }
                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $flPath -Body $flBody)
                $v = Test-RemediationConvergence -VerifyPath $flPath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.enabled -eq $true)
                }
                return (& $wrapVerified $action "Enabled VNet Flow Log '$flName'." $snapKey $v)
            }

            'LOG-04' {
                $targetDays = [int]$opts.LogAnalyticsRetentionDays
                $action = "PATCH Log Analytics Workspace retentionInDays=$targetDays"
                $api = '2023-09-01'
                $path = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                if ($prior.properties.sku -and ($prior.properties.sku.name -ieq 'Free')) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'ManualActionRequired' -Category 'ManualActionRequired' `
                        -ActionTaken 'Cannot change retention on Free tier SKU' -Details 'Workspace uses Free tier (fixed 7-day retention). Upgrade SKU to PerGB2018 manually.' -ReviewedBy $reviewer
                }

                $snapKey = "${ctrl}::$resId"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PATCH' -RestorePath $resId -ApiVersion $api -PriorPayload @{ properties = @{ retentionInDays = [int]$prior.properties.retentionInDays } })

                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ properties = @{ retentionInDays = $targetDays } })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ([int]$o.properties.retentionInDays -ge $targetDays)
                }
                return (& $wrapVerified $action "Updated retention from $($prior.properties.retentionInDays) to $targetDays days." $snapKey $v)
            }

            'RES-01' {
                $action = 'PATCH Key Vault enableSoftDelete=true, enablePurgeProtection=true (IRREVERSIBLE)'
                $api = '2024-11-01'
                $path = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $path
                $snapKey = "${ctrl}::$resId"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $false -RestoreMethod 'NONE' -RestorePath $resId -ApiVersion $api -PriorPayload @{ properties = @{ enableSoftDelete = $prior.properties.enableSoftDelete; enablePurgeProtection = $prior.properties.enablePurgeProtection } } -Notes 'Key Vault Purge Protection is irreversible in Azure and cannot be rolled back.')

                [void](Invoke-ArmRestWrite -Method 'PATCH' -Path $path -Body @{ properties = @{ enableSoftDelete = $true; enablePurgeProtection = $true } })
                $v = Test-RemediationConvergence -VerifyPath $path -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.enablePurgeProtection -eq $true)
                }
                return (& $wrapVerified $action 'Enabled Key Vault Purge Protection.' $snapKey $v)
            }

            'RES-02' {
                $days = [int]$opts.BlobSoftDeleteDays
                $action = "PUT Storage Blob Service deleteRetentionPolicy enabled=true, days=$days"
                $api = '2023-05-01'
                $restoreRes = "${resId}/blobServices/default"
                $blobPath = "${restoreRes}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $blobPath
                $snapKey = "${ctrl}::$resId"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PUT' -RestorePath $restoreRes -ApiVersion $api -PriorPayload @{ properties = $prior.properties })

                $newProps = @{}
                if ($prior -and $prior.properties) {
                    foreach ($p in $prior.properties.PSObject.Properties) {
                        $newProps[$p.Name] = $p.Value
                    }
                }
                $newProps['deleteRetentionPolicy'] = @{ enabled = $true; days = $days }

                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $blobPath -Body @{ properties = $newProps })
                $v = Test-RemediationConvergence -VerifyPath $blobPath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and $o.properties.deleteRetentionPolicy -and ($o.properties.deleteRetentionPolicy.enabled -eq $true) -and ([int]$o.properties.deleteRetentionPolicy.days -ge $days)
                }
                return (& $wrapVerified $action "Enabled Blob Soft Delete ($days days)." $snapKey $v)
            }

            'RES-05' {
                $lockName = $opts.LockName
                $action = "PUT CanNotDelete management lock '$lockName'"
                $api = '2020-05-01'
                $restoreRes = "${resId}/providers/Microsoft.Authorization/locks/$lockName"
                $lockPath = "${restoreRes}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $snapKey = "${ctrl}::$restoreRes"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'DELETE' -RestorePath $restoreRes -ApiVersion $api -Notes 'Rollback deletes the CanNotDelete lock created by baseline remediation.')

                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $lockPath -Body @{ properties = @{ level = 'CanNotDelete'; notes = 'Applied by Azure Security Baseline v2.0 interactive remediation' } })
                $v = Test-RemediationConvergence -VerifyPath $lockPath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.level -ieq 'CanNotDelete')
                }
                return (& $wrapVerified $action "Applied CanNotDelete lock '$lockName'." $snapKey $v)
            }

            'AKS-05' {
                if ([string]::IsNullOrWhiteSpace($opts.LogAnalyticsWorkspaceId)) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' `
                        -ActionTaken 'Not applied (missing workspace ID)' -Details 'No Log Analytics Workspace ID supplied.' -ReviewedBy $reviewer
                }

                $action = "Enable AKS Container Insights (monitoring add-on) -> $($opts.LogAnalyticsWorkspaceId)"
                $api = '2024-02-01'
                $verifyPath = "${resId}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $snapKey = "${ctrl}::$resId"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $false -RestoreMethod 'NONE' -RestorePath $resId -ApiVersion $api -Notes 'Disable the AKS monitoring add-on manually (Azure portal > Cluster > Insights, or az aks disable-addons -a monitoring).')

                # AKS only accepts add-on changes through a full managed-cluster PUT (same approach the az CLI uses).
                $cluster = Invoke-ArmRestGet -Path $verifyPath
                if ($null -eq $cluster -or $null -eq $cluster.properties) {
                    throw "Could not read AKS cluster '$resId' before enabling Container Insights."
                }
                $omsProfile = [PSCustomObject]@{
                    enabled = $true
                    config  = [PSCustomObject]@{ logAnalyticsWorkspaceResourceID = [string]$opts.LogAnalyticsWorkspaceId }
                }
                if ($null -eq $cluster.properties.PSObject.Properties['addonProfiles'] -or $null -eq $cluster.properties.addonProfiles) {
                    $cluster.properties | Add-Member -NotePropertyName 'addonProfiles' -NotePropertyValue ([PSCustomObject]@{}) -Force
                }
                $cluster.properties.addonProfiles | Add-Member -NotePropertyName 'omsagent' -NotePropertyValue $omsProfile -Force
                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $verifyPath -Body $cluster)

                $v = Test-RemediationConvergence -VerifyPath $verifyPath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and $o.properties.addonProfiles -and $o.properties.addonProfiles.omsagent -and ($o.properties.addonProfiles.omsagent.enabled -eq $true)
                }
                return (& $wrapVerified $action 'Enabled AKS Container Insights.' $snapKey $v)
            }

            'DB-01' {
                $action = 'PUT Azure SQL Database Transparent Data Encryption state=Enabled'
                $api = '2021-11-01'
                $restoreRes = "${resId}/transparentDataEncryption/current"
                $tdePath = "${restoreRes}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = Invoke-ArmRestGet -Path $tdePath
                $snapKey = "${ctrl}::$resId"
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PUT' -RestorePath $restoreRes -ApiVersion $api -PriorPayload @{ properties = @{ state = $prior.properties.state } })

                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $tdePath -Body @{ properties = @{ state = 'Enabled' } })
                $v = Test-RemediationConvergence -VerifyPath $tdePath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.state -ieq 'Enabled')
                }
                return (& $wrapVerified $action 'Enabled Transparent Data Encryption (TDE).' $snapKey $v)
            }

            'DB-02' {
                $hasLa = -not [string]::IsNullOrWhiteSpace($opts.LogAnalyticsWorkspaceId)
                $hasSa = -not [string]::IsNullOrWhiteSpace($opts.DiagnosticStorageAccountId)
                if (-not ($hasLa -or $hasSa)) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' `
                        -ActionTaken 'Not applied (missing destination)' -Details 'No Log Analytics Workspace ID or Storage Account ID supplied.' -ReviewedBy $reviewer
                }

                $settingName = $opts.DiagnosticSettingName
                $action = "PUT SQL Server Auditing + master Diagnostic Setting '$settingName' (SQLSecurityAuditEvents)"
                $auditApi = '2021-11-01'
                $diagApi  = '2021-05-01-preview'
                $auditRes = "${resId}/auditingSettings/default"
                $diagRes  = "${resId}/databases/master/providers/microsoft.insights/diagnosticSettings/$settingName"
                $auditPath = "${auditRes}?api-version=$auditApi"
                $diagPath  = "${diagRes}?api-version=$diagApi"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $priorAudit = $null
                try { $priorAudit = Invoke-ArmRestGet -Path $auditPath } catch { Write-Verbose 'Could not read prior SQL auditing setting.' }
                $snapKey = "${ctrl}::$resId"
                $priorState = if ($priorAudit -and $priorAudit.properties) { $priorAudit.properties } else { @{ state = 'Disabled' } }
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $resId -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PUT' -RestorePath $auditRes -ApiVersion $auditApi -PriorPayload @{ properties = $priorState })

                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $auditPath -Body @{ properties = @{ state = 'Enabled'; isAzureMonitorTargetEnabled = $true } })
                $diagProps = @{ logs = @( @{ category = 'SQLSecurityAuditEvents'; enabled = $true } ) }
                if ($hasLa) { $diagProps['workspaceId'] = $opts.LogAnalyticsWorkspaceId }
                if ($hasSa) { $diagProps['storageAccountId'] = $opts.DiagnosticStorageAccountId }
                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $diagPath -Body @{ properties = $diagProps })

                $v = Test-RemediationConvergence -VerifyPath $auditPath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.state -ieq 'Enabled')
                }
                return (& $wrapVerified $action "Enabled SQL Server Auditing and master diagnostic setting '$settingName'." $snapKey $v)
            }

            'MDC-01' {
                $planName = ($resId -split '/')[-1]
                $action = "PUT Defender for Cloud plan '$planName' pricingTier='Standard' (PAID PLAN)"
                $api = '2024-01-01'
                $restoreRes = "/subscriptions/$subId/providers/Microsoft.Security/pricings/$planName"
                $pricingPath = "${restoreRes}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = $null
                try { $prior = Invoke-ArmRestGet -Path $pricingPath } catch { Write-Verbose "Could not read prior pricing for $planName." }
                $snapKey = "${ctrl}::$subId/$planName"
                $priorTier = if ($prior -and $prior.properties -and $prior.properties.pricingTier) { $prior.properties.pricingTier } else { 'Free' }
                $priorSub = if ($prior -and $prior.properties -and $prior.properties.subPlan) { [string]$prior.properties.subPlan } else { '' }
                $priorProps = @{ pricingTier = $priorTier }; if ($priorSub -and $priorTier -ieq 'Standard') { $priorProps['subPlan'] = $priorSub }   # Undo puts back exactly the plan that was there
                Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName "Defender/$planName" -Reversible $true -RestoreMethod 'PUT' -RestorePath $restoreRes -ApiVersion $api -PriorPayload @{ properties = $priorProps })

                $props = @{ pricingTier = 'Standard' }
                if ($priorSub) {
                    # the subscription already has a sub-plan for this plan (also a classic one it may keep): never switch it
                    $props['subPlan'] = $priorSub
                } elseif ($planName -ieq 'VirtualMachines' -and $opts.DefenderVmSubPlan) {
                    $props['subPlan'] = $opts.DefenderVmSubPlan
                } elseif ($planName -ieq 'StorageAccounts' -and $opts.DefenderStorageSubPlan) {
                    $props['subPlan'] = $opts.DefenderStorageSubPlan
                }

                try { [void](Invoke-ArmRestWrite -Method 'PUT' -Path $pricingPath -Body @{ properties = $props }) }
                catch {
                    # Microsoft retired the classic Defender for Storage sub-plans (PerStorageAccount / PerTransaction) for new and re-enabled subscriptions: use the current plan once
                    if ($planName -ieq 'StorageAccounts' -and [string]$props['subPlan'] -ine 'DefenderForStorageV2' -and [string]$_.Exception.Message -match 'deprecated|no longer available') {
                        Write-Verbose "Sub-plan '$($props['subPlan'])' is no longer available - enabling Defender for Storage with 'DefenderForStorageV2'."
                        $props['subPlan'] = 'DefenderForStorageV2'
                        [void](Invoke-ArmRestWrite -Method 'PUT' -Path $pricingPath -Body @{ properties = $props })
                    } else { throw }
                }
                $v = Test-RemediationConvergence -VerifyPath $pricingPath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.pricingTier -ieq 'Standard')
                }
                return (& $wrapVerified $action "Enabled Defender for Cloud '$planName' (Standard$(if ($props['subPlan']) { ', ' + $props['subPlan'] }))." $snapKey $v)
            }

            'MDC-02' {
                if ([string]::IsNullOrWhiteSpace($opts.SecurityContactEmail)) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' `
                        -ActionTaken 'Not applied (missing email)' -Details 'No Security Contact email supplied.' -ReviewedBy $reviewer
                }

                $emails = $opts.SecurityContactEmail
                $minSev = $opts.AlertMinSeverity
                $roles  = @($opts.NotifySubscriptionRoles)
                $action = "PUT Security Contact '$emails' (Alert minimalSeverity='$minSev', roles=$($roles -join ','))"
                $api = '2023-12-01-preview'
                $restoreRes = "/subscriptions/$subId/providers/Microsoft.Security/securityContacts/default"
                $contactPath = "${restoreRes}?api-version=$api"
                if ($isWhatIf) {
                    return New-RemediationResult -Finding $Finding -NewStatus 'WhatIf' -Category 'Remediated' -ActionTaken $action -Details 'Dry-run (-WhatIf): no Azure write performed.' -ReviewedBy $reviewer
                }

                $prior = $null
                try { $prior = Invoke-ArmRestGet -Path $contactPath } catch { Write-Verbose 'No prior security contact default found.' }
                $snapKey = "${ctrl}::$restoreRes"
                if ($null -ne $prior -and $prior.properties) {
                    Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'PUT' -RestorePath $restoreRes -ApiVersion $api -PriorPayload @{ properties = $prior.properties })
                } else {
                    Save-SnapshotEntry -Context $Context -Key $snapKey -Entry (New-PreChangeSnapshotEntry -SubscriptionId $subId -ControlId $ctrl -ResourceId $restoreRes -ResourceName $Finding.ResourceName -Reversible $true -RestoreMethod 'DELETE' -RestorePath $restoreRes -ApiVersion $api -Notes 'Rollback removes newly created default Security Contact.')
                }

                $props = @{
                    emails               = $emails
                    isEnabled            = $true
                    notificationsByRole  = @{
                        state = if ($roles.Count -gt 0) { 'On' } else { 'Off' }
                        roles = $roles
                    }
                    notificationsSources = @(
                        @{ sourceType = 'Alert'; minimalSeverity = $minSev }
                    )
                }
                if (-not [string]::IsNullOrWhiteSpace($opts.SecurityContactPhone)) {
                    $props['phone'] = $opts.SecurityContactPhone
                }

                [void](Invoke-ArmRestWrite -Method 'PUT' -Path $contactPath -Body @{ properties = $props })
                $v = Test-RemediationConvergence -VerifyPath $contactPath -MaxAttempts $maxPoll -IntervalSeconds $pollInt -Condition {
                    param($o)
                    $o -and $o.properties -and ($o.properties.isEnabled -eq $true) -and (-not [string]::IsNullOrWhiteSpace([string]$o.properties.emails))
                }
                return (& $wrapVerified $action "Configured Security Contact '$emails'." $snapKey $v)
            }
        }
    } catch {
        return New-RemediationResult -Finding $Finding -NewStatus 'Failed' -Category 'Failed' `
            -ActionTaken "Remediation for $ctrl on $($Finding.ResourceName)" `
            -Details $_.Exception.Message -ReviewedBy $reviewer
    }
}
