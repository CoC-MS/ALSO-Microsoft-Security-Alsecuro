<#
.SYNOPSIS
    Interactive v2.0 review, remediation, waiver management, and checkpoint/resume workflow for Azure Security Baseline audits.

.DESCRIPTION
    Consumes a v2.0 (or v1.x) JSON/CSV compliance audit report (single or multi-subscription) and walks
    you interactively through each NonCompliant finding. Never performs unattended bulk auto-remediation.

    Interactive controls per finding:
      - Auto-remediable checks:
          [Y] Remediate this item (with inline ARM Resource ID pre-validation & post-write ARM verification)
          [A] Remediate ALL remaining items for this ControlId (disabled for Irreversible, Paid, and HighImpact controls)
          [N] Do not remediate -> [R] Risk Accepted / [F] False Positive (persisted to waivers.json with expiry & ticket) / [K] Keep Non-Compliant
          [S] Skip all remaining items for this ControlId (keep open / unreviewed)
          [Q] Quit & save checkpoint (resumable via -ResumeFromCheckpoint) + generate partial report
      - Manual checks (cannot be auto-remediated):
          [M] Manual Action Required / [R] Risk Accepted / [F] False Positive / [S] Skip remaining for ControlId / [Q] Quit & save checkpoint

    Generates a dual-tier offline HTML report, JSON, CSV, pre-change rollback snapshot (executable via
    Invoke-AzureSecurityRollback.ps1), and updates the persistent expiry-enforced waiver register.

.PARAMETER AuditReportPath
    Path to the Phase 1 compliance audit report (.json or .csv). Required unless -ResumeFromCheckpoint is provided.

.PARAMETER ResumeFromCheckpoint
    Path to a previously saved RemediationCheckpoint_*.json file to resume a paused review session exactly where it stopped.

.PARAMETER SubscriptionId
    Optional filter to review only specific Subscription ID(s) from a multi-subscription audit report.

.PARAMETER ConfigPath
    Path to remediation defaults JSON. Defaults to .\config\remediation.json.

.PARAMETER WaiverPath
    Path to persistent waiver register JSON (e.g., .\config\waivers.json) where RiskAccepted / FalsePositive
    decisions are saved with expiry dates and optional ticket references. Defaults to .\config\waivers.json.

.PARAMETER OutputPath
    Directory for updated compliance reports, pre-change snapshots, and checkpoints. Defaults to .\reports.

.PARAMETER Area
    Optional filter by security area(s).

.PARAMETER ControlId
    Optional filter by specific Control ID(s), e.g., 'CMP-02', 'NET-03', 'NET-07'.

.PARAMETER ResourceGroupName
    Optional include filter by Resource Group name(s) (wildcards supported).

.PARAMETER ExcludeResourceGroup
    Optional exclude filter by Resource Group name(s) (wildcards supported).

.PARAMETER ResourceName
    Optional include filter by Resource Name(s) (wildcards supported).

.PARAMETER ExcludeResourceName
    Optional exclude filter by Resource Name(s) (wildcards supported).

.PARAMETER LogAnalyticsWorkspaceId
    Optional pre-supplied Log Analytics Workspace ARM Resource ID (for LOG-01, LOG-02, DB-02, AKS-05).

.PARAMETER DiagnosticStorageAccountId
    Optional pre-supplied Storage Account ARM Resource ID for diagnostic logs (LOG-01, LOG-02, DB-02).

.PARAMETER DiagnosticSettingName
    Name for created/updated Diagnostic Settings. Defaults to config\remediation.json.

.PARAMETER FlowLogStorageAccountId
    Optional pre-supplied Storage Account ARM Resource ID for VNet Flow Logs (LOG-03; must match VNet region).

.PARAMETER FlowLogStorageByRegion
    Optional hashtable mapping Azure regions to Storage Account ARM Resource IDs for multi-region VNet Flow Logs (LOG-03).

.PARAMETER FlowLogRetentionDays
    Retention days for VNet Flow Logs (LOG-03). Defaults to config\remediation.json (90).

.PARAMETER LogAnalyticsRetentionDays
    Target retention days for Log Analytics Workspaces (LOG-04). Defaults to config\remediation.json (90).

.PARAMETER BlobSoftDeleteDays
    Target Blob Soft Delete retention days (RES-02). Defaults to config\remediation.json (7).

.PARAMETER DiskNetworkAccessPolicy
    Managed Disk network access policy (CMP-02): 'DenyAll' or 'AllowPrivate'.

.PARAMETER WebAppMinTlsVersion
    Minimum TLS version for App Services / Function Apps (CMP-05): '1.2' or '1.3'.

.PARAMETER WebAppFtpsState
    FTPS state for App Services / Function Apps (CMP-05): 'Disabled' or 'FtpsOnly'.

.PARAMETER StorageMinTlsVersion
    Minimum TLS version for Storage Accounts (NET-03): 'TLS1_2' or 'TLS1_3'.

.PARAMETER LockName
    Management lock name applied by RES-05. Defaults to config\remediation.json ('Baseline-CanNotDelete').

.PARAMETER SecurityContactEmail
    Optional pre-supplied semicolon-separated security contact email(s) for MDC-02.

.PARAMETER SecurityContactPhone
    Optional phone number for MDC-02 security contact.

.PARAMETER AlertMinSeverity
    Minimum alert severity for MDC-02 email notifications: 'Low', 'Medium', or 'High'.

.PARAMETER NotifySubscriptionRoles
    Subscription RBAC roles notified for MDC-02 (Owner, Contributor, ServiceAdmin, AccountAdmin).

.PARAMETER DefenderVmSubPlan
    Sub-plan when enabling Defender for Servers via MDC-01: 'P1' or 'P2'. When it is not given, the
    interactive run asks for each subscription; -NonInteractive uses defenderVmSubPlan from config/remediation.json.
    A sub-plan the subscription already has is always kept.

.PARAMETER DefenderStorageSubPlan
    Sub-plan when enabling Defender for Storage via MDC-01: 'DefenderForStorageV2' (default; the classic
    'PerStorageAccount' / 'PerTransaction' plans are retired by Microsoft for new or re-enabled subscriptions).
    A sub-plan the subscription already has is always kept.

.PARAMETER DefaultWaiverExpiryDays
    Default validity window in days when recording a RiskAccepted or FalsePositive waiver (default: 90).

.PARAMETER CreateDownloadZip
    Package generated reports and snapshots into a space-free zip archive for easy Azure Cloud Shell download.

.PARAMETER SkipHtmlReport
    Skip generating the dual-tier HTML report.

.PARAMETER PassThru
    Return all updated finding objects to the PowerShell pipeline.

.EXAMPLE
    .\Invoke-AzureSecurityRemediation.ps1 -AuditReportPath .\reports\AzureSecurityAudit_Sub_20261126.json

.EXAMPLE
    .\Invoke-AzureSecurityRemediation.ps1 -AuditReportPath .\reports\AzureSecurityAudit_Sub_20261126.json -WhatIf

.EXAMPLE
    .\Invoke-AzureSecurityRemediation.ps1 -ResumeFromCheckpoint .\reports\RemediationCheckpoint_20261126.json
#>
#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'ByReport', SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ByReport')]
    [string]$AuditReportPath,

    [Parameter(Mandatory, ParameterSetName = 'ByCheckpoint')]
    [string]$ResumeFromCheckpoint,

    [Parameter()]
    [string[]]$SubscriptionId,

    [Parameter()]
    [string]$ConfigPath = (Join-Path (Join-Path $PSScriptRoot 'config') 'remediation.json'),

    [Parameter()]
    [string]$WaiverPath = (Join-Path (Join-Path $PSScriptRoot 'config') 'waivers.json'),

    [Parameter()]
    [string]$OutputPath = (Join-Path $PSScriptRoot 'reports'),

    [Parameter()]
    [ValidateSet(
        'Access & Identity',
        'Compute',
        'Infrastructure & Networking',
        'Logging & Auditing',
        'Resilience & Recovery',
        'Clusters (AKS)',
        'Databases',
        'Defender for Cloud'
    )]
    [string[]]$Area,

    [Parameter()]
    [string[]]$ControlId,

    # ALSECURO PATCH: exact selection 'CONTROL|resourceId', one entry per chosen resource. A control with entries is limited to them; a control without entries is not limited.
    [Parameter()]
    [string[]]$SelectedResource,

    [Parameter()]
    [string[]]$ResourceGroupName,

    [Parameter()]
    [string[]]$ExcludeResourceGroup,

    [Parameter()]
    [string[]]$ResourceName,

    [Parameter()]
    [string[]]$ExcludeResourceName,

    [Parameter()]
    [string]$LogAnalyticsWorkspaceId,

    [Parameter()]
    [string]$DiagnosticStorageAccountId,

    [Parameter()]
    [string]$DiagnosticSettingName,

    [Parameter()]
    [string]$FlowLogStorageAccountId,

    [Parameter()]
    [hashtable]$FlowLogStorageByRegion = @{},

    [Parameter()]
    [ValidateRange(-1, 365)]
    [int]$FlowLogRetentionDays = -1,

    [Parameter()]
    [ValidateRange(0, 730)]
    [int]$LogAnalyticsRetentionDays = 0,

    [Parameter()]
    [ValidateRange(0, 365)]
    [int]$BlobSoftDeleteDays = 0,

    [Parameter()]
    [ValidateSet('', 'DenyAll', 'AllowPrivate')]
    [string]$DiskNetworkAccessPolicy = '',

    [Parameter()]
    [ValidateSet('', '1.2', '1.3')]
    [string]$WebAppMinTlsVersion = '',

    [Parameter()]
    [ValidateSet('', 'Disabled', 'FtpsOnly')]
    [string]$WebAppFtpsState = '',

    [Parameter()]
    [ValidateSet('', 'TLS1_2', 'TLS1_3')]
    [string]$StorageMinTlsVersion = '',

    [Parameter()]
    [string]$LockName,

    [Parameter()]
    [string]$SecurityContactEmail,

    [Parameter()]
    [string]$SecurityContactPhone,

    [Parameter()]
    [ValidateSet('', 'Low', 'Medium', 'High')]
    [string]$AlertMinSeverity = '',

    [Parameter()]
    [ValidateSet('Owner', 'Contributor', 'ServiceAdmin', 'AccountAdmin')]
    [string[]]$NotifySubscriptionRoles,

    [Parameter()]
    [ValidateSet('', 'P1', 'P2')]
    [string]$DefenderVmSubPlan = '',

    [Parameter()]
    [ValidateSet('', 'DefenderForStorageV2', 'PerStorageAccount', 'PerTransaction')]
    [string]$DefenderStorageSubPlan = '',

    [Parameter()]
    [ValidateRange(0, 365)]
    [int]$DefaultWaiverExpiryDays = 0,

    [Parameter()]
    [switch]$CreateDownloadZip,

    [Parameter()]
    [switch]$SkipHtmlReport,

    [Parameter()]
    [switch]$PassThru,

    [Parameter()]
    [ValidateSet('Auto', 'DeviceCode', 'ServicePrincipal', 'ManagedIdentity', 'AzCli', 'AccessToken')]
    [string]$AuthMethod = 'Auto',

    [Parameter()]
    [string]$TenantId,

    [Parameter()]
    [string]$ClientId,

    [Parameter()]
    [System.Security.SecureString]$ClientSecret,

    [Parameter()]
    [string]$ManagedIdentityClientId,

    [Parameter()]
    [System.Security.SecureString]$AccessToken,

    [Parameter()]
    [System.Security.SecureString]$GraphAccessToken,

    # Unattended mode used by ALSecuro (the GUI collected every decision up front): no prompts at all. Every selected auto-remediable finding is applied, the values the controls need come
    # from the parameters above (a control with a missing value is skipped), and -ConfirmHighImpact stands in for typing YES on HighImpact / Irreversible / Paid controls.
    [Parameter()]
    [switch]$NonInteractive,

    [Parameter()]
    [switch]$ConfirmHighImpact
)

$ErrorActionPreference = 'Stop'

# No PowerShell modules are imported; all Azure access is REST.
if (-not (Test-Path -Path $ConfigPath)) {
    throw "Remediation configuration file not found at: $ConfigPath"
}
$remConfig = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
$defs = $remConfig.defaults

$libDir      = Join-Path $PSScriptRoot 'lib'
$handlersDir = Join-Path $PSScriptRoot 'handlers'
. (Join-Path $libDir 'CoreApi.ps1')
. (Join-Path $libDir 'RestAuth.ps1')
. (Join-Path $libDir 'SchemaAndState.ps1')
. (Join-Path $libDir 'HtmlReporter.ps1')
. (Join-Path $handlersDir 'RemediationHandlers.ps1')

Initialize-CoreApiState

# Apply defaults from config\remediation.json
if ([string]::IsNullOrWhiteSpace($DiagnosticSettingName))   { $DiagnosticSettingName   = [string]$defs.diagnosticSettingName }
if ($FlowLogRetentionDays -lt 0)                            { $FlowLogRetentionDays    = [int]$defs.flowLogRetentionDays }
if ($LogAnalyticsRetentionDays -le 0)                       { $LogAnalyticsRetentionDays = [int]$defs.logAnalyticsRetentionDays }
if ($BlobSoftDeleteDays -le 0)                              { $BlobSoftDeleteDays      = [int]$defs.blobSoftDeleteDays }
if ([string]::IsNullOrWhiteSpace($DiskNetworkAccessPolicy)) { $DiskNetworkAccessPolicy = [string]$defs.diskNetworkAccessPolicy }
if ([string]::IsNullOrWhiteSpace($WebAppMinTlsVersion))     { $WebAppMinTlsVersion     = [string]$defs.webAppMinTlsVersion }
if ([string]::IsNullOrWhiteSpace($WebAppFtpsState))         { $WebAppFtpsState         = [string]$defs.webAppFtpsState }
if ([string]::IsNullOrWhiteSpace($StorageMinTlsVersion))    { $StorageMinTlsVersion    = [string]$defs.storageMinTlsVersion }
if ([string]::IsNullOrWhiteSpace($LockName))                { $LockName                = [string]$defs.lockName }
if ([string]::IsNullOrWhiteSpace($AlertMinSeverity))        { $AlertMinSeverity        = [string]$defs.alertMinSeverity }
if (-not $NotifySubscriptionRoles -or $NotifySubscriptionRoles.Count -eq 0) {
    $NotifySubscriptionRoles = @($defs.notifySubscriptionRoles | ForEach-Object { [string]$_ })
}
if ([string]::IsNullOrWhiteSpace($DefenderVmSubPlan))       { $DefenderVmSubPlan       = [string]$defs.defenderVmSubPlan }
if ([string]::IsNullOrWhiteSpace($DefenderStorageSubPlan))  { $DefenderStorageSubPlan  = [string]$defs.defenderStorageSubPlan }
if ($DefaultWaiverExpiryDays -le 0)                         { $DefaultWaiverExpiryDays = [int]$defs.defaultWaiverExpiryDays }
$requiredActivityLogCategories = @($defs.requiredActivityLogCategories | ForEach-Object { [string]$_ })
$verifyMaxPoll  = if ($defs.verifyMaxPollAttempts) { [int]$defs.verifyMaxPollAttempts } else { 4 }
$verifyPollInt  = if ($null -ne $defs.verifyPollIntervalSeconds) { [int]$defs.verifyPollIntervalSeconds } else { 5 }

$azContext = Initialize-AzSecContext -BoundParameters $PSBoundParameters
if (-not $azContext -or -not $azContext.Account.Id) {
    throw 'No active Azure session could be established.'
}
$reviewer = [string]$azContext.Account.Id

# Load checkpoint if resuming
$checkpointCompletedKeys = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
$priorReviewedResults    = New-Object System.Collections.Generic.List[object]
$priorSnapshots          = [ordered]@{}

if ($PSCmdlet.ParameterSetName -eq 'ByCheckpoint') {
    $cp = Import-ReviewCheckpoint -Path $ResumeFromCheckpoint
    $AuditReportPath = [string]$cp.AuditReportPath
    foreach ($ck in @($cp.CompletedKeys)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ck)) { [void]$checkpointCompletedKeys.Add([string]$ck) }
    }
    foreach ($pr in @($cp.ReviewedResults)) {
        if ($null -ne $pr) { $priorReviewedResults.Add($pr) }
    }
    if ($cp.Snapshots) {
        foreach ($sp in $cp.Snapshots.PSObject.Properties) {
            $priorSnapshots[$sp.Name] = $sp.Value
        }
    }
    if ($cp.SessionOptions) {
        if ([string]::IsNullOrWhiteSpace($LogAnalyticsWorkspaceId) -and $cp.SessionOptions.LogAnalyticsWorkspaceId) { $LogAnalyticsWorkspaceId = [string]$cp.SessionOptions.LogAnalyticsWorkspaceId }
        if ([string]::IsNullOrWhiteSpace($DiagnosticStorageAccountId) -and $cp.SessionOptions.DiagnosticStorageAccountId) { $DiagnosticStorageAccountId = [string]$cp.SessionOptions.DiagnosticStorageAccountId }
        if ([string]::IsNullOrWhiteSpace($FlowLogStorageAccountId) -and $cp.SessionOptions.FlowLogStorageAccountId) { $FlowLogStorageAccountId = [string]$cp.SessionOptions.FlowLogStorageAccountId }
        if ([string]::IsNullOrWhiteSpace($SecurityContactEmail) -and $cp.SessionOptions.SecurityContactEmail) { $SecurityContactEmail = [string]$cp.SessionOptions.SecurityContactEmail }
    }
    Write-UiLine "[*] Resuming from checkpoint: $ResumeFromCheckpoint ($($checkpointCompletedKeys.Count) finding(s) already completed)" -ForegroundColor Cyan
}

# Load Audit Report (.json or .csv)
if (-not (Test-Path -Path $AuditReportPath)) {
    throw "Audit report not found at: $AuditReportPath"
}
$resolvedReportPath = (Resolve-Path -Path $AuditReportPath).Path
$ext = [System.IO.Path]::GetExtension($resolvedReportPath).ToLowerInvariant()

$rawFindings = @()
if ($ext -eq '.json') {
    $jsonDoc = Get-Content -Path $resolvedReportPath -Raw | ConvertFrom-Json
    $rawFindings = if ($jsonDoc.PSObject.Properties['Results']) { @($jsonDoc.Results) } else { @($jsonDoc) }
    if ($jsonDoc.PSObject.Properties['BaselineConfig'] -and $jsonDoc.BaselineConfig.thresholds -and $jsonDoc.BaselineConfig.thresholds.requiredActivityLogCategories) {
        $requiredActivityLogCategories = @($jsonDoc.BaselineConfig.thresholds.requiredActivityLogCategories | ForEach-Object { [string]$_ })
    }
} elseif ($ext -eq '.csv') {
    $rawFindings = @(Import-Csv -Path $resolvedReportPath | ForEach-Object {
        [PSCustomObject]@{
            SubscriptionId      = $_.SubscriptionId
            SubscriptionName    = $_.SubscriptionName
            ControlId           = $_.ControlId
            Area                = $_.Area
            ControlName         = $_.ControlName
            Severity            = $_.Severity
            Status              = $_.Status
            OriginalStatus      = if ($_.PSObject.Properties['OriginalStatus'] -and $_.OriginalStatus) { $_.OriginalStatus } else { $_.Status }
            ResourceName        = $_.ResourceName
            ResourceGroup       = $_.ResourceGroup
            ResourceType        = $_.ResourceType
            ResourceId          = $_.ResourceId
            CurrentValue        = $_.CurrentValue
            ExpectedValue       = $_.ExpectedValue
            AutoRemediable      = ([string]$_.AutoRemediable -ieq 'True')
            RemediationHint     = $_.RemediationHint
            WaiverStatus        = if ($_.PSObject.Properties['WaiverStatus']) { $_.WaiverStatus } else { 'None' }
            WaiverExpiresUtc    = if ($_.PSObject.Properties['WaiverExpiresUtc']) { $_.WaiverExpiresUtc } else { '' }
            WaiverJustification = if ($_.PSObject.Properties['WaiverJustification']) { $_.WaiverJustification } else { '' }
            WaiverApprovedBy    = if ($_.PSObject.Properties['WaiverApprovedBy']) { $_.WaiverApprovedBy } else { '' }
            WaiverTicketRef     = if ($_.PSObject.Properties['WaiverTicketRef']) { $_.WaiverTicketRef } else { '' }
        }
    })
} else {
    throw "Unsupported audit report extension '$ext'. Supply a .json or .csv file generated by Invoke-AzureSecurityAudit.ps1."
}

# Filter NonCompliant candidates
$subFilterSet = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
foreach ($sid in @($SubscriptionId)) {
    if (-not [string]::IsNullOrWhiteSpace($sid)) { [void]$subFilterSet.Add($sid.Trim()) }
}
$upperControls = if ($ControlId) { @($ControlId | ForEach-Object { $_.ToUpperInvariant() }) } else { @() }

# ALSECURO PATCH: per-control set of the exact resource ids the operator selected
$selectedByControl = @{}
foreach ($sr in @($SelectedResource)) {
    $p = [string]$sr -split '\|', 2
    if ($p.Count -eq 2 -and $p[0] -and $p[1]) {
        $ck = $p[0].Trim().ToUpperInvariant()
        if (-not $selectedByControl.ContainsKey($ck)) { $selectedByControl[$ck] = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase) }
        [void]$selectedByControl[$ck].Add($p[1].Trim())
    }
}

$candidates = New-Object System.Collections.Generic.List[object]
$candidateKeySet = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)

foreach ($f in $rawFindings) {
    if ($subFilterSet.Count -gt 0 -and -not $subFilterSet.Contains([string]$f.SubscriptionId)) { continue }
    if ($f.Status -ine 'NonCompliant') { continue }
    if ($Area -and $Area.Count -gt 0 -and -not ($Area -contains $f.Area)) { continue }
    if ($upperControls.Count -gt 0 -and -not ($upperControls -contains ([string]$f.ControlId).ToUpperInvariant())) { continue }
    $selSet = $selectedByControl[([string]$f.ControlId).ToUpperInvariant()]   # ALSECURO PATCH: not selected - never touched
    if ($null -ne $selSet -and -not $selSet.Contains([string]$f.ResourceId)) { continue }

    if ($ResourceGroupName -and $ResourceGroupName.Count -gt 0) {
        $rgOk = $false
        foreach ($pat in $ResourceGroupName) { if ([string]$f.ResourceGroup -like $pat) { $rgOk = $true; break } }
        if (-not $rgOk) { continue }
    }
    if ($ExcludeResourceGroup -and $ExcludeResourceGroup.Count -gt 0) {
        $rgEx = $false
        foreach ($pat in $ExcludeResourceGroup) { if ([string]$f.ResourceGroup -like $pat) { $rgEx = $true; break } }
        if ($rgEx) { continue }
    }
    if ($ResourceName -and $ResourceName.Count -gt 0) {
        $rnOk = $false
        foreach ($pat in $ResourceName) { if ([string]$f.ResourceName -like $pat) { $rnOk = $true; break } }
        if (-not $rnOk) { continue }
    }
    if ($ExcludeResourceName -and $ExcludeResourceName.Count -gt 0) {
        $rnEx = $false
        foreach ($pat in $ExcludeResourceName) { if ([string]$f.ResourceName -like $pat) { $rnEx = $true; break } }
        if ($rnEx) { continue }
    }

    $candidates.Add($f)
    [void]$candidateKeySet.Add((Get-FindingKey -SubscriptionId $f.SubscriptionId -ControlId $f.ControlId -ResourceId $f.ResourceId))
}

# Group by ControlId (keeping RES-05 locks last) so control-level batch decisions [A]/[S] flow naturally
$nonLock = @($candidates | Where-Object { $_.ControlId -ine 'RES-05' } | Sort-Object ControlId, SubscriptionName, ResourceName)
$locks   = @($candidates | Where-Object { $_.ControlId -ieq 'RES-05' } | Sort-Object SubscriptionName, ResourceName)
$orderedCandidates = @($nonLock) + @($locks)

# Separate already-completed items (from checkpoint) vs pending items
$pendingFindings = @($orderedCandidates | Where-Object {
    $k = Get-FindingKey -SubscriptionId $_.SubscriptionId -ControlId $_.ControlId -ResourceId $_.ResourceId
    -not $checkpointCompletedKeys.Contains($k)
})

# Carry over non-candidate rows with ACCURATE categories (fixing v1 bug where Manual/Error became Unreviewed)
$carryOverResults = New-Object System.Collections.Generic.List[object]
foreach ($orig in $rawFindings) {
    if ($subFilterSet.Count -gt 0 -and -not $subFilterSet.Contains([string]$orig.SubscriptionId)) { continue }
    $k = Get-FindingKey -SubscriptionId $orig.SubscriptionId -ControlId $orig.ControlId -ResourceId $orig.ResourceId
    if ($candidateKeySet.Contains($k) -and $orig.Status -ieq 'NonCompliant') { continue }

    $st = [string]$orig.Status
    $cat = switch ($st) {
        'Compliant'     { 'AlreadyCompliant' }
        'NotApplicable' { 'NotApplicable' }
        'RiskAccepted'  { 'RiskAccepted' }
        'FalsePositive' { 'FalsePositive' }
        'Manual'        { 'AuditManual' }
        'Error'         { 'AuditError' }
        'NonCompliant'  { 'Unreviewed' }
        default         { 'Unreviewed' }
    }
    $newSt = if ($st -eq 'NonCompliant') { 'Unreviewed' } else { $st }
    $just  = if ($orig.PSObject.Properties['WaiverJustification']) { [string]$orig.WaiverJustification } else { '' }
    $exp   = if ($orig.PSObject.Properties['WaiverExpiresUtc']) { [string]$orig.WaiverExpiresUtc } else { '' }
    $tkt   = if ($orig.PSObject.Properties['WaiverTicketRef']) { [string]$orig.WaiverTicketRef } else { '' }
    $who   = if ($orig.PSObject.Properties['WaiverApprovedBy']) { [string]$orig.WaiverApprovedBy } else { '' }

    $carryOverResults.Add((New-RemediationResult -Finding $orig -NewStatus $newSt -Category $cat `
        -ActionTaken 'Carried over from audit' -Details 'Outside active review filter or already resolved.' `
        -Justification $just -WaiverExpiresUtc $exp -WaiverTicketRef $tkt -ReviewedBy $who))
}

$isWhatIfMode = [bool]$WhatIfPreference
$modeLabel = if ($isWhatIfMode) { 'INTERACTIVE DRY-RUN (-WhatIf)' } else { 'INTERACTIVE REVIEW & REMEDIATION' }
$uniqueSubs = @($rawFindings | Select-Object -ExpandProperty SubscriptionId -Unique)

Write-UiLine "" -ForegroundColor White
Write-UiLine "======================================================================" -ForegroundColor DarkCyan
Write-UiLine " $($remConfig.remediationProfile) v$($remConfig.version)  [$modeLabel]" -ForegroundColor $(if ($isWhatIfMode) { 'Cyan' } else { 'Yellow' })
Write-UiLine " Reviewer     : $reviewer" -ForegroundColor Gray
Write-UiLine " Audit Source : $resolvedReportPath ($($uniqueSubs.Count) subscription(s))" -ForegroundColor Gray
Write-UiLine " Waiver File  : $WaiverPath" -ForegroundColor Gray
Write-UiLine " Pending Items: $($pendingFindings.Count) NonCompliant finding(s) to review" -ForegroundColor White
Write-UiLine "======================================================================" -ForegroundColor DarkCyan

if ($pendingFindings.Count -eq 0) {
    Write-UiLine "No pending NonCompliant findings to review." -ForegroundColor Green
    $allOut = @($priorReviewedResults.ToArray()) + @($carryOverResults.ToArray())
    if ($PassThru) { return $allOut }
    return
}

# Build context & load existing waiver register
$waiverList = Import-WaiverRegister -Path $WaiverPath
$waiversModified = $false

$remContext = [PSCustomObject]@{
    SubscriptionId   = if ($pendingFindings.Count -gt 0) { [string]$pendingFindings[0].SubscriptionId } else { [string]$azContext.Subscription.Id }
    SubscriptionName = if ($pendingFindings.Count -gt 0) { [string]$pendingFindings[0].SubscriptionName } else { [string]$azContext.Subscription.Name }
    Reviewer         = $reviewer
    IsWhatIf         = $isWhatIfMode
    Snapshots        = $priorSnapshots
    Cache            = @{}
    Options          = [PSCustomObject]@{
        LogAnalyticsWorkspaceId       = $LogAnalyticsWorkspaceId
        DiagnosticStorageAccountId    = $DiagnosticStorageAccountId
        DiagnosticSettingName         = $DiagnosticSettingName
        RequiredActivityLogCategories = $requiredActivityLogCategories
        FlowLogStorageAccountId       = $FlowLogStorageAccountId
        FlowLogStorageByRegion        = $FlowLogStorageByRegion
        FlowLogRetentionDays          = $FlowLogRetentionDays
        LogAnalyticsRetentionDays     = $LogAnalyticsRetentionDays
        BlobSoftDeleteDays            = $BlobSoftDeleteDays
        DiskNetworkAccessPolicy       = $DiskNetworkAccessPolicy
        WebAppMinTlsVersion           = $WebAppMinTlsVersion
        WebAppFtpsState               = $WebAppFtpsState
        StorageMinTlsVersion          = $StorageMinTlsVersion
        LockName                      = $LockName
        SecurityContactEmail          = $SecurityContactEmail
        SecurityContactPhone          = $SecurityContactPhone
        AlertMinSeverity              = $AlertMinSeverity
        NotifySubscriptionRoles       = $NotifySubscriptionRoles
        DefenderVmSubPlan             = $DefenderVmSubPlan
        DefenderStorageSubPlan        = $DefenderStorageSubPlan
        DefaultWaiverExpiryDays       = $DefaultWaiverExpiryDays
        VerifyMaxPollAttempts         = $verifyMaxPoll
        VerifyPollIntervalSeconds     = $verifyPollInt
    }
}

# Interactive prompt helpers
function Read-MenuChoice {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [Parameter(Mandatory)][string[]]$ValidChoices
    )
    $upperValid = @($ValidChoices | ForEach-Object { $_.ToUpperInvariant() })
    while ($true) {
        $raw = Read-Host -Prompt $Prompt
        $ans = if ($null -ne $raw) { $raw.Trim().ToUpperInvariant() } else { '' }
        if ($upperValid -contains $ans) { return $ans }
        Write-UiLine "  Invalid choice '$raw'. Valid options: $($upperValid -join ', ')" -ForegroundColor Red
    }
}

function Test-LiveArmResource {
    param(
        [Parameter(Mandatory)][string]$ResourceId,
        [Parameter(Mandatory)][string]$ApiVersion
    )
    try {
        $obj = Invoke-ArmRestGet -Path "${ResourceId}?api-version=$ApiVersion"
        return [PSCustomObject]@{ Exists = ($null -ne $obj); Object = $obj; Error = '' }
    } catch {
        return [PSCustomObject]@{ Exists = $false; Object = $null; Error = $_.Exception.Message }
    }
}

function Request-ValidatedControlInput {
    param(
        [Parameter(Mandatory)]$Preview,
        [Parameter(Mandatory)]$Finding,
        [Parameter(Mandatory)]$Context
    )

    $opts = $Context.Options
    if ($NonInteractive) {
        foreach ($need in @($Preview.NeedsInput)) {
            $have = switch ($need) {
                'DiagnosticDestination' { (-not [string]::IsNullOrWhiteSpace($opts.LogAnalyticsWorkspaceId)) -or (-not [string]::IsNullOrWhiteSpace($opts.DiagnosticStorageAccountId)) }
                'LogAnalyticsWorkspaceId' { -not [string]::IsNullOrWhiteSpace($opts.LogAnalyticsWorkspaceId) }
                'FlowLogStorage' { (-not [string]::IsNullOrWhiteSpace($opts.FlowLogStorageAccountId)) -or ($opts.FlowLogStorageByRegion -and $opts.FlowLogStorageByRegion.Count -gt 0) }
                'SecurityContactEmail' { -not [string]::IsNullOrWhiteSpace($opts.SecurityContactEmail) }
                default { $true }
            }
            if (-not $have) { $script:NonIntWhy = "Needs a value that was not provided: $need"; return $false }
        }
        return $true
    }
    foreach ($need in @($Preview.NeedsInput)) {
        switch ($need) {
            'DiagnosticDestination' {
                $hasLa = -not [string]::IsNullOrWhiteSpace($opts.LogAnalyticsWorkspaceId)
                $hasSa = -not [string]::IsNullOrWhiteSpace($opts.DiagnosticStorageAccountId)
                if (-not ($hasLa -or $hasSa)) {
                    Write-UiLine '  Target required: Log Analytics Workspace ARM Resource ID (or Storage Account ID).' -ForegroundColor Yellow
                    while ($true) {
                        $val = Read-Host '  Enter Log Analytics Workspace ID (or type STORAGE to use Storage Account, Enter to cancel)'
                        if ([string]::IsNullOrWhiteSpace($val)) { return $false }
                        $trimmed = $val.Trim()
                        if ($trimmed -ieq 'STORAGE') {
                            $saVal = Read-Host '  Enter Diagnostic Storage Account ARM Resource ID (or Enter to cancel)'
                            if ([string]::IsNullOrWhiteSpace($saVal)) { return $false }
                            $saTrim = $saVal.Trim()
                            if (-not (Test-ArmResourceId -ResourceId $saTrim -ExpectedResourceType 'Microsoft.Storage/storageAccounts')) {
                                Write-UiLine '  Invalid Storage Account ARM Resource ID format. Expected /subscriptions/<guid>/resourceGroups/<rg>/providers/Microsoft.Storage/storageAccounts/<name>.' -ForegroundColor Red
                                continue
                            }
                            if (-not $Context.IsWhatIf) {
                                $chk = Test-LiveArmResource -ResourceId $saTrim -ApiVersion '2023-05-01'
                                if (-not $chk.Exists) {
                                    Write-UiLine "  Storage Account could not be verified via ARM GET: $($chk.Error)" -ForegroundColor Red
                                    continue
                                }
                            }
                            $opts.DiagnosticStorageAccountId = $saTrim
                            break
                        }
                        if (-not (Test-ArmResourceId -ResourceId $trimmed -ExpectedResourceType 'Microsoft.OperationalInsights/workspaces')) {
                            Write-UiLine '  Invalid Log Analytics Workspace ARM Resource ID format. Expected /subscriptions/<guid>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<name>.' -ForegroundColor Red
                            continue
                        }
                        if (-not $Context.IsWhatIf) {
                            $chk = Test-LiveArmResource -ResourceId $trimmed -ApiVersion '2023-09-01'
                            if (-not $chk.Exists) {
                                Write-UiLine "  Workspace could not be verified via ARM GET: $($chk.Error)" -ForegroundColor Red
                                continue
                            }
                        }
                        $opts.LogAnalyticsWorkspaceId = $trimmed
                        break
                    }
                }
            }
            'LogAnalyticsWorkspaceId' {
                if ([string]::IsNullOrWhiteSpace($opts.LogAnalyticsWorkspaceId)) {
                    Write-UiLine '  Target required: Log Analytics Workspace ARM Resource ID.' -ForegroundColor Yellow
                    while ($true) {
                        $val = Read-Host '  Enter Log Analytics Workspace ARM Resource ID (or Enter to cancel)'
                        if ([string]::IsNullOrWhiteSpace($val)) { return $false }
                        $trimmed = $val.Trim()
                        if (-not (Test-ArmResourceId -ResourceId $trimmed -ExpectedResourceType 'Microsoft.OperationalInsights/workspaces')) {
                            Write-UiLine '  Invalid Log Analytics Workspace ARM Resource ID format.' -ForegroundColor Red
                            continue
                        }
                        if (-not $Context.IsWhatIf) {
                            $chk = Test-LiveArmResource -ResourceId $trimmed -ApiVersion '2023-09-01'
                            if (-not $chk.Exists) {
                                Write-UiLine "  Workspace could not be verified via ARM GET: $($chk.Error)" -ForegroundColor Red
                                continue
                            }
                        }
                        $opts.LogAnalyticsWorkspaceId = $trimmed
                        break
                    }
                }
            }
            'FlowLogStorage' {
                $hasDefault = -not [string]::IsNullOrWhiteSpace($opts.FlowLogStorageAccountId)
                $hasMap     = ($opts.FlowLogStorageByRegion -and $opts.FlowLogStorageByRegion.Count -gt 0)
                if (-not ($hasDefault -or $hasMap)) {
                    Write-UiLine "  VNet Flow Log target required: Storage Account ARM ID in the same region as '$($Finding.ResourceName)'." -ForegroundColor Yellow
                    while ($true) {
                        $val = Read-Host '  Enter Flow Log Storage Account ARM Resource ID (or Enter to cancel)'
                        if ([string]::IsNullOrWhiteSpace($val)) { return $false }
                        $trimmed = $val.Trim()
                        if (-not (Test-ArmResourceId -ResourceId $trimmed -ExpectedResourceType 'Microsoft.Storage/storageAccounts')) {
                            Write-UiLine '  Invalid Storage Account ARM Resource ID format.' -ForegroundColor Red
                            continue
                        }
                        if (-not $Context.IsWhatIf) {
                            $chk = Test-LiveArmResource -ResourceId $trimmed -ApiVersion '2023-05-01'
                            if (-not $chk.Exists) {
                                Write-UiLine "  Storage Account could not be verified via ARM GET: $($chk.Error)" -ForegroundColor Red
                                continue
                            }
                        }
                        $opts.FlowLogStorageAccountId = $trimmed
                        break
                    }
                }
            }
            'SecurityContactEmail' {
                if ([string]::IsNullOrWhiteSpace($opts.SecurityContactEmail)) {
                    Write-UiLine '  Security Contact email address(es) required (semicolon-separated for multiple).' -ForegroundColor Yellow
                    while ($true) {
                        $val = Read-Host '  Enter Security Contact email(s) (or Enter to cancel)'
                        if ([string]::IsNullOrWhiteSpace($val)) { return $false }
                        $trimmed = $val.Trim()
                        if ($trimmed -notmatch '^[^@\s;]+@[^@\s;]+\.[^@\s;]+(\s*;\s*[^@\s;]+@[^@\s;]+\.[^@\s;]+)*$') {
                            Write-UiLine '  Invalid email format. Example: secops@company.com or sec@a.com;ops@a.com' -ForegroundColor Red
                            continue
                        }
                        $opts.SecurityContactEmail = $trimmed
                        break
                    }
                }
            }
        }
    }
    return $true
}

function Invoke-RiskDecisionDialog {
    param(
        [Parameter(Mandatory)]$Finding,
        [Parameter(Mandatory)][bool]$IsManualControl,
        [Parameter(Mandatory)]$Context
    )

    if ($IsManualControl) {
        Write-UiLine '  Classify this manual check:' -ForegroundColor Cyan
        Write-UiLine '    [M] Manual Action Required  [R] Risk Accepted  [F] False Positive  [S] Skip all remaining for ControlId  [Q] Quit & save checkpoint' -ForegroundColor White
        $choice = Read-MenuChoice -Prompt '  Select [M/R/F/S/Q]' -ValidChoices @('M', 'R', 'F', 'S', 'Q')
        if ($choice -eq 'Q') { return [PSCustomObject]@{ ControlSignal = 'QUIT'; Result = $null; Waiver = $null } }
        if ($choice -eq 'S') { return [PSCustomObject]@{ ControlSignal = 'SKIP_CONTROL'; Result = $null; Waiver = $null } }
    } else {
        Write-UiLine '  Do you accept this risk or want to mark this check as False Positive?' -ForegroundColor Cyan
        Write-UiLine '    [R] Risk Accepted  [F] False Positive  [K] Keep Non-Compliant (do not accept risk)' -ForegroundColor White
        $choice = Read-MenuChoice -Prompt '  Select [R/F/K]' -ValidChoices @('R', 'F', 'K')
    }

    switch ($choice) {
        'M' {
            $res = New-RemediationResult -Finding $Finding -NewStatus 'ManualActionRequired' -Category 'ManualActionRequired' `
                -ActionTaken 'Manual action required (cannot be auto-remediated)' `
                -Details "Reviewed: requires manual engineering action. $($Finding.RemediationHint)" -ReviewedBy $Context.Reviewer
            return [PSCustomObject]@{ ControlSignal = 'OK'; Result = $res; Waiver = $null }
        }
        { $_ -in @('R', 'F') } {
            $decision = if ($_ -eq 'R') { 'RiskAccepted' } else { 'FalsePositive' }
            $defaultNote = if ($_ -eq 'R') { 'Risk accepted during interactive baseline review.' } else { 'Marked False Positive during interactive baseline review.' }
            $note = Read-Host "  Justification for $decision (optional, Enter for default)"
            if ([string]::IsNullOrWhiteSpace($note)) { $note = $defaultNote }
            $ticket = Read-Host '  Ticket reference (optional, e.g., SEC-1042, Enter to skip)'
            $expDaysDefault = [int]$Context.Options.DefaultWaiverExpiryDays
            $expInput = Read-Host "  Waiver expiry in days (default: $expDaysDefault)"
            $expDays = $expDaysDefault
            $parsedDays = 0
            if (-not [string]::IsNullOrWhiteSpace($expInput) -and [int]::TryParse($expInput.Trim(), [ref]$parsedDays) -and $parsedDays -gt 0 -and $parsedDays -le 365) {
                $expDays = $parsedDays
            }
            $nowUtc = (Get-Date).ToUniversalTime()
            $expUtc = $nowUtc.AddDays($expDays).ToString('yyyy-MM-ddTHH:mm:ssZ')

            $waiverObj = [PSCustomObject]@{
                SubscriptionId = [string]$Finding.SubscriptionId
                ControlId      = ([string]$Finding.ControlId).ToUpperInvariant()
                ResourceId     = [string]$Finding.ResourceId
                ResourceName   = [string]$Finding.ResourceName
                Decision       = $decision
                Justification  = $note.Trim()
                ApprovedBy     = $Context.Reviewer
                ApprovedUtc    = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                ExpiresUtc     = $expUtc
                TicketRef      = if ($ticket) { $ticket.Trim() } else { '' }
            }

            $res = New-RemediationResult -Finding $Finding -NewStatus $decision -Category $decision `
                -ActionTaken "$decision (waiver expires $expUtc)" `
                -Details "Reviewed: non-compliant status accepted ($decision)." `
                -Justification $waiverObj.Justification -WaiverExpiresUtc $expUtc `
                -WaiverTicketRef $waiverObj.TicketRef -ReviewedBy $Context.Reviewer
            return [PSCustomObject]@{ ControlSignal = 'OK'; Result = $res; Waiver = $waiverObj }
        }
        default {
            $res = New-RemediationResult -Finding $Finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' `
                -ActionTaken 'Remediation declined (kept NonCompliant)' `
                -Details 'Remediation declined and risk not accepted; remains open.' -ReviewedBy $Context.Reviewer
            return [PSCustomObject]@{ ControlSignal = 'OK'; Result = $res; Waiver = $null }
        }
    }
}

# 7. Interactive review loop with control-level batch decisions [A]/[S] & checkpoint/resume
$reviewedResults = New-Object System.Collections.Generic.List[object]
foreach ($pr in $priorReviewedResults) { $reviewedResults.Add($pr) }
$completedKeys = New-Object System.Collections.Generic.List[string]
foreach ($ck in $checkpointCompletedKeys) { $completedKeys.Add($ck) }

$batchApproveControls = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
$batchSkipControls    = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
$quitEarly = $false
$total = $pendingFindings.Count

for ($idx = 0; $idx -lt $total; $idx++) {
    $finding = $pendingFindings[$idx]
    $ctrl    = ([string]$finding.ControlId).ToUpperInvariant()
    $fKey    = Get-FindingKey -SubscriptionId $finding.SubscriptionId -ControlId $ctrl -ResourceId $finding.ResourceId

    if ($quitEarly) {
        $reviewedResults.Add((New-RemediationResult -Finding $finding -NewStatus 'Unreviewed' -Category 'Unreviewed' `
            -ActionTaken 'Not reviewed (session paused)' -Details 'Saved in checkpoint; resume with -ResumeFromCheckpoint.' -ReviewedBy $reviewer))
        continue
    }

    if ($batchSkipControls.Contains($ctrl)) {
        $reviewedResults.Add((New-RemediationResult -Finding $finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' `
            -ActionTaken "Skipped via batch [S] for $ctrl" -Details 'Skipped with remaining items of this control; remains open.' -ReviewedBy $reviewer))
        $completedKeys.Add($fKey)
        continue
    }

    $preview = Get-RemediationPreviewInfo -Finding $finding -Context $remContext
    $num = $idx + 1

    # Batch-approved auto-remediation path (only reachable for controls where AllowBatchAll is true)
    if ($preview.CanAutoRemediate -and $preview.AllowBatchAll -and $batchApproveControls.Contains($ctrl)) {
        Write-UiLine (" [{0}/{1}] {2} | {3} -> [BATCH APPLY]" -f $num, $total, $ctrl, $finding.ResourceName) -ForegroundColor Cyan
        $res = Invoke-ControlRemediation -Finding $finding -Context $remContext
        $reviewedResults.Add($res)
        $completedKeys.Add($fKey)
        $c = if ($res.Category -eq 'Remediated') { 'Green' } else { 'Red' }
        Write-UiLine ("   -> [{0}] {1}" -f $res.NewStatus.ToUpperInvariant(), $res.Details) -ForegroundColor $c
        continue
    }

    $remainingSameCtrl = @($pendingFindings[$idx..($total - 1)] | Where-Object { ([string]$_.ControlId).ToUpperInvariant() -eq $ctrl }).Count

    Write-UiLine "" -ForegroundColor White
    Write-UiLine "----------------------------------------------------------------------" -ForegroundColor DarkGray
    Write-UiLine (" [{0} / {1}]  {2}  |  {3}  |  Severity: {4}  |  Impact: {5}" -f $num, $total, $ctrl, $finding.Area, $finding.Severity, $preview.ImpactLevel) -ForegroundColor White
    Write-UiLine ("   Sub      : {0} ({1})" -f $finding.SubscriptionName, $finding.SubscriptionId) -ForegroundColor Gray
    Write-UiLine ("   Check    : {0}" -f $finding.ControlName) -ForegroundColor Cyan
    Write-UiLine ("   Resource : {0}  (RG: {1} | {2})" -f $finding.ResourceName, $(if ($finding.ResourceGroup) { $finding.ResourceGroup } else { 'Subscription' }), $finding.ResourceType) -ForegroundColor Gray
    Write-UiLine ("   Current  : {0}" -f $finding.CurrentValue) -ForegroundColor Red
    Write-UiLine ("   Expected : {0}" -f $finding.ExpectedValue) -ForegroundColor Green

    if ($preview.CanAutoRemediate) {
        Write-UiLine ("   Action   : {0}" -f $preview.Action) -ForegroundColor Yellow
        if ($preview.Warning) {
            Write-UiLine ("   WARNING  : {0}" -f $preview.Warning) -ForegroundColor Red
        }

        $validOpts = @('Y', 'N', 'S', 'Q')
        $promptStr = '  Reconfigure this setting? [Y] Yes  [N] No'
        if ($preview.AllowBatchAll -and $remainingSameCtrl -gt 1) {
            $validOpts = @('Y', 'A', 'N', 'S', 'Q')
            $promptStr = "  Reconfigure this setting? [Y] Yes  [A] Yes to ALL $remainingSameCtrl for $ctrl  [N] No  [S] Skip $ctrl  [Q] Quit & checkpoint"
        } else {
            $promptStr = "  Reconfigure this setting? [Y] Yes  [N] No  [S] Skip $ctrl  [Q] Quit & checkpoint"
        }

        $script:NonIntWhy = 'Not applied'
        $ans = if ($NonInteractive) { 'Y' } else { Read-MenuChoice -Prompt $promptStr -ValidChoices $validOpts }

        if ($ans -eq 'Q') {
            $quitEarly = $true
            $reviewedResults.Add((New-RemediationResult -Finding $finding -NewStatus 'Unreviewed' -Category 'Unreviewed' `
                -ActionTaken 'Not reviewed (session paused)' -Details 'Saved in checkpoint; resume with -ResumeFromCheckpoint.' -ReviewedBy $reviewer))
            Write-UiLine '  Pausing review - saving checkpoint & generating partial report.' -ForegroundColor Yellow
            continue
        }
        if ($ans -eq 'S') {
            [void]$batchSkipControls.Add($ctrl)
            $reviewedResults.Add((New-RemediationResult -Finding $finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' `
                -ActionTaken "Skipped via batch [S] for $ctrl" -Details 'Skipped remaining items of this control; remains open.' -ReviewedBy $reviewer))
            $completedKeys.Add($fKey)
            continue
        }

        $proceed = ($ans -eq 'Y' -or $ans -eq 'A')
        if ($proceed -and $preview.NeedsInput.Count -gt 0) {
            $hasInputs = Request-ValidatedControlInput -Preview $preview -Finding $finding -Context $remContext
            if (-not $hasInputs) {
                Write-UiLine '  Reconfiguration cancelled (missing required input).' -ForegroundColor DarkYellow
                $proceed = $false
            }
        }

        if ($proceed -and $preview.RequireTypeYes) {
            Write-UiLine ("  ! {0}" -f $preview.Warning) -ForegroundColor Red
            $confirmWord = if ($NonInteractive) { if ($ConfirmHighImpact) { 'YES' } else { '' } } else { Read-Host '  Type YES to confirm this high-impact/irreversible/paid change (or press Enter to cancel)' }
            if ($confirmWord.Trim() -cne 'YES') {
                $script:NonIntWhy = 'High-impact / irreversible / paid change: the confirmation (YES) was not given'
                Write-UiLine '  Confirmation not provided; reconfiguration cancelled.' -ForegroundColor DarkYellow
                $proceed = $false
            }
        }

        if ($proceed -and -not $NonInteractive -and $ctrl -eq 'MDC-01' -and [string]$finding.ResourceId -match '/pricings/VirtualMachines$' -and -not $PSBoundParameters.ContainsKey('DefenderVmSubPlan')) {
            # Defender for Servers has two paid plans: the operator chooses (asked per subscription; -DefenderVmSubPlan skips the question)
            Write-UiLine '  Defender for Servers plan:' -ForegroundColor Cyan
            Write-UiLine '    [1] Plan 1 - Defender for Endpoint integration, basic protection (lower cost)' -ForegroundColor Gray
            Write-UiLine '    [2] Plan 2 - Plan 1 plus vulnerability assessment, file integrity monitoring, just-in-time VM access, 500 MB/day Log Analytics allowance' -ForegroundColor Gray
            Write-UiLine '    A plan this subscription already has is kept.' -ForegroundColor Gray
            $vmAns = Read-MenuChoice -Prompt '  Choose [1] Plan 1  [2] Plan 2  [C] Cancel' -ValidChoices @('1', '2', 'C')
            if ($vmAns -eq 'C') { Write-UiLine '  Reconfiguration cancelled.' -ForegroundColor DarkYellow; $proceed = $false }
            else { $remContext.Options.DefenderVmSubPlan = "P$vmAns" }
        }

        if ($proceed) {
            if ($ans -eq 'A' -and $preview.AllowBatchAll) {
                [void]$batchApproveControls.Add($ctrl)
            }
            $res = Invoke-ControlRemediation -Finding $finding -Context $remContext
            $reviewedResults.Add($res)
            $completedKeys.Add($fKey)
            $c = if ($res.Category -eq 'Remediated') { 'Green' } elseif ($res.Category -eq 'ManualActionRequired') { 'Yellow' } else { 'Red' }
            Write-UiLine ("  -> [{0}] {1}" -f $res.NewStatus.ToUpperInvariant(), $res.Details) -ForegroundColor $c
        } elseif ($NonInteractive) {
            $reviewedResults.Add((New-RemediationResult -Finding $finding -NewStatus 'NonCompliant' -Category 'OpenNonCompliant' -ActionTaken 'Not applied' -Details ([string]$script:NonIntWhy) -ReviewedBy $reviewer))
            $completedKeys.Add($fKey)
            Write-UiLine ("  -> [SKIPPED] {0}" -f $script:NonIntWhy) -ForegroundColor Yellow
        } else {
            $dec = Invoke-RiskDecisionDialog -Finding $finding -IsManualControl $false -Context $remContext
            $reviewedResults.Add($dec.Result)
            $completedKeys.Add($fKey)
            if ($null -ne $dec.Waiver) {
                $waiverList = Merge-WaiverEntry -ExistingWaivers $waiverList -NewWaiver $dec.Waiver
                $waiversModified = $true
            }
            Write-UiLine ("  -> [{0}] {1}" -f $dec.Result.NewStatus.ToUpperInvariant(), $(if ($dec.Result.Justification) { $dec.Result.Justification } else { $dec.Result.Details })) -ForegroundColor Magenta
        }
    } else {
        Write-UiLine '   NOTE     : Cannot be remediated automatically - requires manual action.' -ForegroundColor Yellow
        Write-UiLine ("   Guidance : {0}" -f $finding.RemediationHint) -ForegroundColor Gray
        if ($NonInteractive) {
            $reviewedResults.Add((New-RemediationResult -Finding $finding -NewStatus 'ManualActionRequired' -Category 'ManualActionRequired' -ActionTaken 'Manual action required (cannot be auto-remediated)' -Details "Manual action required. $($finding.RemediationHint)" -ReviewedBy $reviewer))
            $completedKeys.Add($fKey)
            continue
        }

        $dec = Invoke-RiskDecisionDialog -Finding $finding -IsManualControl $true -Context $remContext
        if ($dec.ControlSignal -eq 'QUIT') {
            $quitEarly = $true
            $reviewedResults.Add((New-RemediationResult -Finding $finding -NewStatus 'Unreviewed' -Category 'Unreviewed' `
                -ActionTaken 'Not reviewed (session paused)' -Details 'Saved in checkpoint; resume with -ResumeFromCheckpoint.' -ReviewedBy $reviewer))
            Write-UiLine '  Pausing review - saving checkpoint & generating partial report.' -ForegroundColor Yellow
            continue
        }
        if ($dec.ControlSignal -eq 'SKIP_CONTROL') {
            [void]$batchSkipControls.Add($ctrl)
            $reviewedResults.Add((New-RemediationResult -Finding $finding -NewStatus 'ManualActionRequired' -Category 'ManualActionRequired' `
                -ActionTaken "Skipped via batch [S] for $ctrl" -Details "Manual action required. $($finding.RemediationHint)" -ReviewedBy $reviewer))
            $completedKeys.Add($fKey)
            continue
        }

        $reviewedResults.Add($dec.Result)
        $completedKeys.Add($fKey)
        if ($null -ne $dec.Waiver) {
            $waiverList = Merge-WaiverEntry -ExistingWaivers $waiverList -NewWaiver $dec.Waiver
            $waiversModified = $true
        }
        $c = if ($dec.Result.Category -eq 'ManualActionRequired') { 'Yellow' } else { 'Magenta' }
        Write-UiLine ("  -> [{0}] {1}" -f $dec.Result.NewStatus.ToUpperInvariant(), $(if ($dec.Result.Justification) { $dec.Result.Justification } else { $dec.Result.Details })) -ForegroundColor $c
    }
}

# 8. Persist waivers, checkpoint (if paused), pre-change rollback snapshot, and updated reports
if (-not (Test-Path -Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force -WhatIf:$false -Confirm:$false | Out-Null
}

$timestamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$slug = if ($uniqueSubs.Count -eq 1 -and $rawFindings.Count -gt 0) {
    ($rawFindings[0].SubscriptionName -replace '[^a-zA-Z0-9\-_]', '_').Trim('_')
} else {
    "MultiSub_$($uniqueSubs.Count)"
}
if (-not $slug) { $slug = 'AzureScope' }

$prefix   = if ($isWhatIfMode) { 'AzureSecurityReview_WhatIf' } else { 'AzureSecurityReview' }
$baseName = "${prefix}_${slug}_${timestamp}"

$jsonFile       = Join-Path $OutputPath "$baseName.json"
$csvFile        = Join-Path $OutputPath "$baseName.csv"
$htmlFile       = Join-Path $OutputPath "$baseName.html"
$snapshotFile   = Join-Path $OutputPath "RemediationSnapshot_${slug}_${timestamp}.json"
$checkpointFile = Join-Path $OutputPath "RemediationCheckpoint_${slug}_${timestamp}.json"

if ($waiversModified -and -not $isWhatIfMode) {
    Export-WaiverRegister -Waivers $waiverList -Path $WaiverPath
}

$checkpointSaved = $false
if ($quitEarly) {
    $completedReviewedOnly = @($reviewedResults | Where-Object { $_.Category -ne 'Unreviewed' })
    Export-ReviewCheckpoint -Path $checkpointFile -AuditReportPath $resolvedReportPath -Reviewer $reviewer `
        -CompletedKeys $completedKeys.ToArray() -ReviewedResults $completedReviewedOnly `
        -Snapshots $remContext.Snapshots -SessionOptions $remContext.Options
    $checkpointSaved = $true
}

$snapshotSaved = $false
if (-not $isWhatIfMode -and $remContext.Snapshots.Count -gt 0) {
    $snapPayload = [ordered]@{
        SchemaVersion = '2.0'
        CapturedUtc   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        ExecutedBy    = $reviewer
        AuditSource   = $resolvedReportPath
        Resources     = $remContext.Snapshots
    }
    Export-Utf8NoBomFile -Path $snapshotFile -Content ($snapPayload | ConvertTo-Json -Depth 12)
    $snapshotSaved = $true
}

$allUpdatedResults = @($reviewedResults.ToArray()) + @($carryOverResults.ToArray())
$summary = Get-ComplianceSummary -Results $allUpdatedResults

$metadata = [PSCustomObject]@{
    SchemaVersion  = '2.0'
    ProfileName    = $remConfig.remediationProfile
    ProfileVersion = $remConfig.version
    ExecutedUtc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    ExecutedBy     = $reviewer
    AuditSource    = $resolvedReportPath
    WaiverFile     = $WaiverPath
    WhatIfMode     = $isWhatIfMode
    SnapshotFile   = if ($snapshotSaved) { $snapshotFile } else { '' }
    CheckpointFile = if ($checkpointSaved) { $checkpointFile } else { '' }
}

$jsonPayload = [ordered]@{
    Metadata = $metadata
    Summary  = $summary
    Results  = $allUpdatedResults
}
Export-Utf8NoBomFile -Path $jsonFile -Content ($jsonPayload | ConvertTo-Json -Depth 12)
$allUpdatedResults | Export-Csv -Path $csvFile -Encoding UTF8 -WhatIf:$false -Confirm:$false

if (-not $SkipHtmlReport) {
    Export-BaselineHtmlReport -Results $allUpdatedResults -Summary $summary -Metadata $metadata -OutputPath $htmlFile -ReportMode 'Review'
}

$downloadZipPath = ''
if ($CreateDownloadZip) {
    $zipName = "remediation-reports-${timestamp}.zip"
    $targetZipDir = if ($env:HOME -and (Test-Path -Path $env:HOME)) { $env:HOME } else { $OutputPath }
    $downloadZipPath = Join-Path $targetZipDir $zipName
    $filesToZip = @($jsonFile, $csvFile)
    if (-not $SkipHtmlReport -and (Test-Path -Path $htmlFile)) { $filesToZip += $htmlFile }
    if ($snapshotSaved) { $filesToZip += $snapshotFile }
    Compress-Archive -Path $filesToZip -DestinationPath $downloadZipPath -Force -WhatIf:$false -Confirm:$false
}

# 9. Final executive summary
$remList    = @($allUpdatedResults | Where-Object { $_.Category -eq 'Remediated' })
$manList    = @($allUpdatedResults | Where-Object { $_.Category -eq 'ManualActionRequired' })
$acceptList = @($allUpdatedResults | Where-Object { $_.Category -in @('RiskAccepted', 'FalsePositive') })
$openList   = @($allUpdatedResults | Where-Object { $_.Category -in @('OpenNonCompliant', 'Failed', 'Unreviewed') })

Write-UiLine "" -ForegroundColor White
Write-UiLine "======================================================================" -ForegroundColor DarkCyan
Write-UiLine " FINAL COMPLIANCE REVIEW & REMEDIATION SUMMARY" -ForegroundColor Cyan
Write-UiLine (" Score : Before={0}% | Raw Technical={1}% | Effective (Waiver-Adjusted)={2}%" -f $summary.BeforeComplianceScore, $summary.RawComplianceScore, $summary.EffectiveComplianceScore) -ForegroundColor Green
Write-UiLine (" Verified Remediated: {0} | Pending Verify: {1} | Manual Action: {2} | RiskAccepted: {3} | FalsePositive: {4} | Open/Failed: {5}" -f `
    $summary.RemediatedVerified, $summary.RemediatedPendingVerification, $summary.ManualActionRequired, $summary.RiskAccepted, $summary.FalsePositive, ($summary.NonCompliant + $summary.Failed + $summary.RemediationVerificationFailed)) -ForegroundColor White
Write-UiLine (" Non-Scored (excluded from score denominator): N/A={0} | AuditManual={1} | AuditErrors={2} | Unreviewed={3}" -f `
    $summary.NotApplicable, $summary.Manual, $summary.Errors, $summary.Unreviewed) -ForegroundColor Gray
Write-UiLine "======================================================================" -ForegroundColor DarkCyan

Write-UiLine "`n1. REMEDIATED PARAMETERS ($($remList.Count)):" -ForegroundColor Green
if ($remList.Count -gt 0) { Write-UiLine (($remList | Select-Object ControlId, ResourceName, NewStatus, ActionTaken | Format-Table -AutoSize -Wrap | Out-String).TrimEnd()) } else { Write-UiLine '   None.' -ForegroundColor Gray }

Write-UiLine "2. CANNOT BE AUTO-REMEDIATED - MANUAL ACTION REQUIRED ($($manList.Count)):" -ForegroundColor Yellow
if ($manList.Count -gt 0) { Write-UiLine (($manList | Select-Object ControlId, ResourceName, PreviousValue, RemediationHint | Format-Table -AutoSize -Wrap | Out-String).TrimEnd()) } else { Write-UiLine '   None.' -ForegroundColor Gray }

Write-UiLine "3. REVIEWED - RISK ACCEPTED & FALSE POSITIVES ($($acceptList.Count)):" -ForegroundColor Magenta
if ($acceptList.Count -gt 0) { Write-UiLine (($acceptList | Select-Object ControlId, ResourceName, NewStatus, WaiverExpiresUtc, WaiverTicketRef, Justification | Format-Table -AutoSize -Wrap | Out-String).TrimEnd()) } else { Write-UiLine '   None.' -ForegroundColor Gray }

if ($openList.Count -gt 0) {
    Write-UiLine "4. REMAINING OPEN / FAILED / UNREVIEWED ($($openList.Count)):" -ForegroundColor Red
    Write-UiLine (($openList | Select-Object ControlId, ResourceName, NewStatus, Details | Format-Table -AutoSize -Wrap | Out-String).TrimEnd())
}

Write-UiLine 'Artifacts saved:' -ForegroundColor Cyan
Write-UiLine "  JSON       : $jsonFile" -ForegroundColor White
Write-UiLine "  CSV        : $csvFile" -ForegroundColor White
if (-not $SkipHtmlReport) { Write-UiLine "  HTML       : $htmlFile" -ForegroundColor White }
if ($snapshotSaved)       { Write-UiLine "  Snapshot   : $snapshotFile" -ForegroundColor Yellow }
if ($waiversModified -and -not $isWhatIfMode) { Write-UiLine "  Waivers    : $WaiverPath (updated)" -ForegroundColor Magenta }
if ($checkpointSaved)     { Write-UiLine "  Checkpoint : $checkpointFile (resume with -ResumeFromCheckpoint)" -ForegroundColor Yellow }
if ($downloadZipPath)     { Write-UiLine "  ZIP        : $downloadZipPath" -ForegroundColor Green }
Write-UiLine "======================================================================" -ForegroundColor DarkCyan

if ($PassThru) {
    return $allUpdatedResults
}
