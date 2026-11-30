<#
.SYNOPSIS
    Runs the v2.0 custom Azure Security Baseline compliance audit across one or more Azure subscriptions.

.DESCRIPTION
    Evaluates 47 custom technical security controls across eight areas:
      1. Access & Identity (IAM-01..IAM-07)
      2. Compute (CMP-01..CMP-08)
      3. Infrastructure & Networking (NET-01..NET-08)
      4. Logging & Auditing (LOG-01..LOG-05)
      5. Resilience & Recovery (RES-01..RES-07)
      6. Clusters (AKS) (AKS-01..AKS-05)
      7. Databases (DB-01..DB-05)
      8. Defender for Cloud (MDC-01..MDC-02)

    Operates strictly on the Azure control plane (Azure Resource Graph, ARM REST API, optional Microsoft Graph)
    with read-only permissions and zero dependency on Defender for Cloud recommendations or Azure Policy.
    Supports multi-subscription / Management Group scopes, expiry-enforced waivers, baseline drift comparison,
    dual-tier offline HTML reporting, and Cloud Shell report zip packaging.

.PARAMETER SubscriptionId
    One or more Azure Subscription IDs to audit. If omitted (and neither -AllSubscriptions nor -ManagementGroupId
    is specified), audits the active AzContext subscription.

.PARAMETER AllSubscriptions
    Audit all Enabled subscriptions accessible to the signed-in Azure account.

.PARAMETER ManagementGroupId
    Audit all Enabled subscriptions descending from the specified Azure Management Group ID.

.PARAMETER ExcludeSubscriptionId
    Optional list of Subscription IDs to exclude when using -AllSubscriptions or -ManagementGroupId.

.PARAMETER ConfigPath
    Path to the baseline configuration JSON file. Defaults to .\config\baseline.json.

.PARAMETER WaiverPath
    Optional path to an expiry-enforced waiver register JSON (e.g., .\config\waivers.json).
    Active waivers mark findings RiskAccepted/FalsePositive; expired waivers revert to NonCompliant with [EXPIRED WAIVER].

.PARAMETER PreviousReportPath
    Optional path to a prior v2.0 JSON audit or review report to compute baseline drift
    (Regressed, NewNonCompliant, ExpiredWaiver, Fixed, NewlyDiscoveredResource, RemovedResource).

.PARAMETER OutputPath
    Directory where JSON, CSV, and HTML reports are saved. Defaults to .\reports.

.PARAMETER Area
    Optional list of security areas to evaluate. If omitted, all eight areas are evaluated.

.PARAMETER ControlId
    Optional list of specific Control IDs to evaluate (e.g., 'IAM-01', 'NET-07', 'RES-06').

.PARAMETER CreateDownloadZip
    Package the generated JSON, CSV, and HTML reports into a space-free zip archive (with Azure Cloud Shell
    download guidance printed at the end).

.PARAMETER SkipHtmlReport
    Skip generating the dual-tier HTML report (outputs JSON and CSV only).

.PARAMETER PassThru
    Return the raw finding objects to the PowerShell pipeline.

.EXAMPLE
    .\Invoke-AzureSecurityAudit.ps1

.EXAMPLE
    .\Invoke-AzureSecurityAudit.ps1 -SubscriptionId "11111111-...", "22222222-..." -WaiverPath .\config\waivers.json

.EXAMPLE
    .\Invoke-AzureSecurityAudit.ps1 -ManagementGroupId "mg-prod" -ExcludeSubscriptionId "99999999-..." -PreviousReportPath .\reports\prior.json

.EXAMPLE
    .\Invoke-AzureSecurityAudit.ps1 -AllSubscriptions -Area "Access & Identity", "Infrastructure & Networking" -CreateDownloadZip
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter()]
    [string[]]$SubscriptionId,

    [Parameter()]
    [switch]$AllSubscriptions,

    [Parameter()]
    [string]$ManagementGroupId,

    [Parameter()]
    [string[]]$ExcludeSubscriptionId,

    [Parameter()]
    [string]$ConfigPath = (Join-Path (Join-Path $PSScriptRoot 'config') 'baseline.json'),

    [Parameter()]
    [string]$WaiverPath,

    [Parameter()]
    [string]$PreviousReportPath,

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

    [Parameter()]
    [switch]$CreateDownloadZip,

    [Parameter()]
    [switch]$SkipHtmlReport,

    [Parameter()]
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

# 1. Verify required modules
$requiredModules = @('Az.Accounts', 'Az.ResourceGraph')
$missingModules = @()
foreach ($mod in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $mod)) {
        $missingModules += $mod
    }
}
if ($missingModules.Count -gt 0) {
    throw "Missing required PowerShell module(s): $($missingModules -join ', '). Install with: Install-Module $($missingModules -join ', ') -Scope CurrentUser"
}
foreach ($mod in $requiredModules) {
    Import-Module -Name $mod -ErrorAction Stop
}

# 2. Load configuration & libraries
if (-not (Test-Path -Path $ConfigPath)) {
    throw "Baseline configuration file not found at: $ConfigPath"
}
$config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json

$libDir    = Join-Path $PSScriptRoot 'lib'
$checksDir = Join-Path $PSScriptRoot 'checks'
. (Join-Path $libDir 'CoreApi.ps1')
. (Join-Path $libDir 'SchemaAndState.ps1')
. (Join-Path $libDir 'HtmlReporter.ps1')
. (Join-Path $checksDir '01-AccessIdentity.ps1')
. (Join-Path $checksDir '02-Compute.ps1')
. (Join-Path $checksDir '03-InfraNetworking.ps1')
. (Join-Path $checksDir '04-LoggingAuditing.ps1')
. (Join-Path $checksDir '05-ResilienceRecovery.ps1')
. (Join-Path $checksDir '06-Clusters.ps1')
. (Join-Path $checksDir '07-Databases.ps1')
. (Join-Path $checksDir '08-DefenderCoverage.ps1')

Initialize-CoreApiState

# 3. Validate Azure session & resolve target subscriptions
$azContext = Get-AzContext -ErrorAction SilentlyContinue
if (-not $azContext -or -not $azContext.Account) {
    throw "No active Azure session found. Please run 'Connect-AzAccount' first."
}

$scopeType = if ($ManagementGroupId) {
    "ManagementGroup:$ManagementGroupId"
} elseif ($AllSubscriptions) {
    'AllEnabledSubscriptions'
} elseif ($SubscriptionId -and $SubscriptionId.Count -gt 1) {
    'SubscriptionList'
} else {
    'SingleSubscription'
}

$targetSubs = Resolve-TargetSubscriptionList `
    -SubscriptionId $SubscriptionId `
    -AllSubscriptions:$AllSubscriptions `
    -ManagementGroupId $ManagementGroupId `
    -ExcludeSubscriptionId $ExcludeSubscriptionId `
    -ActiveContext $azContext

if ($targetSubs.Count -eq 0) {
    throw 'No target Azure subscriptions resolved for the requested scope.'
}

# 4. Load optional waivers & previous report for drift detection
$waivers = @()
$waiverFileResolved = ''
if (-not [string]::IsNullOrWhiteSpace($WaiverPath)) {
    if (-not (Test-Path -Path $WaiverPath)) {
        throw "Waiver file not found at: $WaiverPath"
    }
    $waiverFileResolved = (Resolve-Path -Path $WaiverPath).Path
    $waivers = Import-WaiverRegister -Path $waiverFileResolved
}

$previousResults = $null
$prevReportResolved = ''
if (-not [string]::IsNullOrWhiteSpace($PreviousReportPath)) {
    if (-not (Test-Path -Path $PreviousReportPath)) {
        throw "Previous report file not found at: $PreviousReportPath"
    }
    $prevReportResolved = (Resolve-Path -Path $PreviousReportPath).Path
    $prevDoc = Get-Content -Path $prevReportResolved -Raw | ConvertFrom-Json
    $previousResults = if ($prevDoc.PSObject.Properties['Results']) { @($prevDoc.Results) } else { @($prevDoc) }
}

Write-UiLine "" -ForegroundColor White
Write-UiLine "======================================================================" -ForegroundColor DarkCyan
Write-UiLine " $($config.baselineName) (v$($config.baselineVersion))" -ForegroundColor Cyan
Write-UiLine " Scope         : $scopeType ($($targetSubs.Count) subscription(s))" -ForegroundColor White
Write-UiLine " Executed By   : $($azContext.Account.Id)" -ForegroundColor Gray
if ($waiverFileResolved) { Write-UiLine " Waiver File   : $waiverFileResolved ($($waivers.Count) entry/entries)" -ForegroundColor Gray }
if ($prevReportResolved) { Write-UiLine " Drift Baseline: $prevReportResolved" -ForegroundColor Gray }
Write-UiLine "======================================================================" -ForegroundColor DarkCyan

# 5. Execute all 8 check stages across every resolved subscription
$stages = @(
    @{ Name = 'Access & Identity';           Fn = 'Invoke-AccessIdentityCheck' },
    @{ Name = 'Compute';                     Fn = 'Invoke-ComputeCheck' },
    @{ Name = 'Infrastructure & Networking'; Fn = 'Invoke-InfraNetworkingCheck' },
    @{ Name = 'Logging & Auditing';          Fn = 'Invoke-LoggingAuditingCheck' },
    @{ Name = 'Resilience & Recovery';       Fn = 'Invoke-ResilienceRecoveryCheck' },
    @{ Name = 'Clusters (AKS)';              Fn = 'Invoke-ClusterCheck' },
    @{ Name = 'Databases';                   Fn = 'Invoke-DatabaseCheck' },
    @{ Name = 'Defender for Cloud';          Fn = 'Invoke-DefenderCoverageCheck' }
)

$filterAreas = if ($Area) { @($Area) } else { @() }
$filterControls = if ($ControlId) { @($ControlId | ForEach-Object { $_.ToUpperInvariant() }) } else { @() }
$allResults = New-Object System.Collections.Generic.List[object]

$subIndex = 0
foreach ($sub in $targetSubs) {
    $subIndex++
    Write-UiLine "" -ForegroundColor White
    Write-UiLine ("[{0}/{1}] Subscription: {2} ({3})" -f $subIndex, $targetSubs.Count, $sub.Name, $sub.Id) -ForegroundColor Cyan

    $auditContext = [PSCustomObject]@{
        SubscriptionId   = $sub.Id
        SubscriptionName = $sub.Name
        TenantId         = $sub.TenantId
        Config           = $config
        FilterAreas      = $filterAreas
        FilterControlIds = $filterControls
    }

    foreach ($stage in $stages) {
        if ($filterAreas.Count -gt 0 -and -not ($filterAreas -contains $stage.Name)) {
            continue
        }
        Write-UiLine "  [*] Checking $($stage.Name)..." -ForegroundColor Yellow
        $stageResults = & $stage.Fn -Context $auditContext
        foreach ($item in @($stageResults)) {
            if ($null -ne $item) {
                $allResults.Add($item)
            }
        }
    }
}

$resultsArray = $allResults.ToArray()

# 6. Apply expiry-enforced waivers
$waiversApplied = $null
if ($waivers.Count -gt 0) {
    $waiversApplied = Resolve-AuditWaiver -Results $resultsArray -Waivers $waivers
}

# 7. Compute drift against previous report (if supplied)
$drift = $null
if ($null -ne $previousResults) {
    $drift = Compare-AuditDrift -CurrentResults $resultsArray -PreviousResults $previousResults
}

# 8. Compute unified summary (Raw & Effective scores, BySubscription, ByArea, BySeverity)
$summary = Get-ComplianceSummary -Results $resultsArray

# 9. Export JSON, CSV, HTML, and optional Cloud Shell download zip
if (-not (Test-Path -Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$scopeSlug = if ($targetSubs.Count -eq 1) {
    ($targetSubs[0].Name -replace '[^a-zA-Z0-9\-_]', '_').Trim('_')
} elseif ($ManagementGroupId) {
    "MG_" + ($ManagementGroupId -replace '[^a-zA-Z0-9\-_]', '_')
} else {
    "MultiSub_$($targetSubs.Count)"
}
if (-not $scopeSlug) { $scopeSlug = 'AzureScope' }

$timestamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$baseName  = "AzureSecurityAudit_${scopeSlug}_${timestamp}"

$jsonFile = Join-Path $OutputPath "$baseName.json"
$csvFile  = Join-Path $OutputPath "$baseName.csv"
$htmlFile = Join-Path $OutputPath "$baseName.html"

$generatedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$metadata = [PSCustomObject]@{
    SchemaVersion      = '2.0'
    BaselineName       = $config.baselineName
    BaselineVersion    = $config.baselineVersion
    GeneratedUtc       = $generatedUtc
    ExecutedBy         = $azContext.Account.Id
    TenantId           = $azContext.Tenant.Id
    ScopeType          = $scopeType
    Subscriptions      = @($targetSubs)
    WaiverFile         = $waiverFileResolved
    PreviousReportFile = $prevReportResolved
}

$jsonPayload = [ordered]@{
    Metadata       = $metadata
    Summary        = $summary
    WaiversApplied = $waiversApplied
    Drift          = $drift
    BaselineConfig = $config
    Results        = $resultsArray
}
Export-Utf8NoBomFile -Path $jsonFile -Content ($jsonPayload | ConvertTo-Json -Depth 12)
$resultsArray | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8

if (-not $SkipHtmlReport) {
    Export-BaselineHtmlReport -Results $resultsArray -Summary $summary -Metadata $metadata -OutputPath $htmlFile -ReportMode 'Audit' -Drift $drift -WaiversApplied $waiversApplied
}

$downloadZipPath = ''
if ($CreateDownloadZip) {
    $zipName = "audit-reports-${timestamp}.zip"
    $targetZipDir = if ($env:HOME -and (Test-Path -Path $env:HOME)) { $env:HOME } else { $OutputPath }
    $downloadZipPath = Join-Path $targetZipDir $zipName
    $filesToZip = @($jsonFile, $csvFile)
    if (-not $SkipHtmlReport -and (Test-Path -Path $htmlFile)) { $filesToZip += $htmlFile }
    Compress-Archive -Path $filesToZip -DestinationPath $downloadZipPath -Force
}

# 10. Console executive summary
$scoreColor = if ($summary.EffectiveComplianceScore -ge 80) { 'Green' } elseif ($summary.EffectiveComplianceScore -ge 50) { 'Yellow' } else { 'Red' }
Write-UiLine "" -ForegroundColor White
Write-UiLine "--------------------------- AUDIT SUMMARY ----------------------------" -ForegroundColor DarkCyan
Write-UiLine (" Raw Technical Score      : {0}% ({1} Compliant / {2} Evaluated)" -f $summary.RawComplianceScore, $summary.Compliant, $summary.Evaluated) -ForegroundColor $scoreColor
Write-UiLine (" Effective Score (Waived) : {0}% (includes {1} RiskAccepted, {2} FalsePositive)" -f $summary.EffectiveComplianceScore, $summary.RiskAccepted, $summary.FalsePositive) -ForegroundColor $scoreColor
Write-UiLine (" Non-Compliant: {0} | N/A: {1} | Manual: {2} | Errors: {3} | Expired Waivers: {4}" -f $summary.NonCompliant, $summary.NotApplicable, $summary.Manual, $summary.Errors, $summary.ExpiredWaivers) -ForegroundColor Gray

if ($null -ne $drift) {
    $dc = $drift.SummaryCounts
    Write-UiLine (" Drift vs Prior Report    : Regressed={0}, NewNonCompliant={1}, ExpiredWaiver={2}, Fixed={3}, NewRes={4}, Removed={5}" -f `
        $dc.Regressed, $dc.NewNonCompliant, $dc.ExpiredWaiver, $dc.Fixed, $dc.NewlyDiscoveredResource, $dc.RemovedResource) -ForegroundColor Yellow
}

if ($summary.BySubscription.Count -gt 1) {
    Write-UiLine "" -ForegroundColor White
    $summary.BySubscription | Format-Table -AutoSize SubscriptionName, Compliant, NonCompliant, RiskAccepted, FalsePositive, Manual, Errors, @{Label='Raw %'; Expression={$_.RawComplianceScore}}, @{Label='Eff %'; Expression={$_.EffectiveComplianceScore}}
}

$summary.ByArea | Format-Table -AutoSize Area, Compliant, NonCompliant, RiskAccepted, FalsePositive, NotApplicable, Manual, Errors, @{Label='Raw %'; Expression={$_.RawComplianceScore}}, @{Label='Eff %'; Expression={$_.EffectiveComplianceScore}}

Write-UiLine "Reports saved:" -ForegroundColor Cyan
Write-UiLine "  JSON : $jsonFile" -ForegroundColor White
Write-UiLine "  CSV  : $csvFile" -ForegroundColor White
if (-not $SkipHtmlReport) {
    Write-UiLine "  HTML : $htmlFile" -ForegroundColor White
}
if ($downloadZipPath) {
    Write-UiLine "  ZIP  : $downloadZipPath" -ForegroundColor Green
    Write-UiLine "  Cloud Shell download: download `"$downloadZipPath`" (or copy to ~/clouddrive/ if prompted)" -ForegroundColor Gray
}
Write-UiLine "----------------------------------------------------------------------" -ForegroundColor DarkCyan

if ($PassThru) {
    return $resultsArray
}
