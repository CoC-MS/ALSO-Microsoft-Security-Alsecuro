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
    is specified), audits the default subscription of the session (Azure CLI default, $env:AZURE_SUBSCRIPTION_ID, or the
    only accessible subscription).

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

.PARAMETER SkipDefenderInsights
    Skip the Microsoft Defender for Cloud insights section (secure score, recommendations, alerts). The section is
    read-only, informational (it does not affect the compliance score) and shows "Not Applicable" for subscriptions
    where Defender for Cloud is not enabled. It runs when -Area is omitted or includes 'Defender for Cloud'.

.PARAMETER AuthMethod
    How to sign in. No PowerShell module is needed for any method.
      Auto             (default) Cloud Shell / Managed Identity, else an existing 'az login' session, else DeviceCode.
      DeviceCode       Interactive device-code sign-in (MFA-capable).
      ServicePrincipal App registration; requires -TenantId, -ClientId, -ClientSecret.
      ManagedIdentity  System- or user-assigned (-ManagedIdentityClientId) managed identity.
      AzCli            Re-use the Azure CLI session.
      AccessToken      Supply -AccessToken (ARM) and optionally -GraphAccessToken (Microsoft Graph).
    If a session already exists from .\Connect-AzureSecurity.ps1 and no auth parameter is given, it is re-used.

.PARAMETER TenantId
    Entra tenant ID or domain (required for ServicePrincipal; optional otherwise).

.PARAMETER ClientId
    Application (client) ID for ServicePrincipal sign-in.

.PARAMETER ClientSecret
    Client secret (SecureString) for ServicePrincipal sign-in.

.PARAMETER ManagedIdentityClientId
    Client ID of a user-assigned managed identity (omit for system-assigned).

.PARAMETER AccessToken
    ARM bearer token (SecureString) for AuthMethod AccessToken.

.PARAMETER GraphAccessToken
    Optional Microsoft Graph bearer token (SecureString). Without it, IAM-03 and IAM-06 report Manual.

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
    [string]$ConfigPath = '',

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
    [switch]$PassThru,

    [Parameter()]
    [switch]$SkipDefenderInsights,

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
    [System.Security.SecureString]$GraphAccessToken
)

#region Embedded Baseline Configuration & Modules (auto-generated by Build-CloudShellBundle.ps1)
$script:EmbeddedBaselineJson = @'
{
  "baselineName": "Custom Azure Basic Security Baseline",
  "baselineVersion": "2.0.0",
  "thresholds": {
    "minSubscriptionOwners": 2,
    "maxSubscriptionOwners": 3,
    "breakGlassPrincipalIds": [],
    "disallowedWildcardActions": [
      "*",
      "*/*",
      "*/write",
      "*/delete",
      "Microsoft.Authorization/*",
      "Microsoft.Authorization/*/write",
      "Microsoft.Authorization/*/delete"
    ],
    "pimMonitoredRoleDefinitionIds": [
      "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
      "b24988ac-6180-42a0-ab88-20f7382dd24c",
      "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
      "f58310d9-a9f6-439a-9e8d-f62e7b41a168"
    ],
    "maxStandingPrivilegedAssignments": 0,
    "diskEncryptionMode": "Any",
    "restrictedInboundPorts": [22, 3389, 5985, 5986, 1433, 3306, 5432],
    "exemptSubnetNames": [
      "GatewaySubnet",
      "AzureFirewallSubnet",
      "AzureFirewallManagementSubnet",
      "AzureBastionSubnet",
      "RouteServerSubnet"
    ],
    "allowedPublicIpAttachmentTypes": [
      "microsoft.network/applicationgateways",
      "microsoft.network/azurefirewalls",
      "microsoft.network/bastionhosts",
      "microsoft.network/virtualnetworkgateways",
      "microsoft.network/natgateways"
    ],
    "requiredActivityLogCategories": [
      "Administrative",
      "Security",
      "Policy",
      "Alert"
    ],
    "requiredActivityLogAlertOperations": [
      "Microsoft.Authorization/policyAssignments/write",
      "Microsoft.Authorization/policyAssignments/delete",
      "Microsoft.Network/networkSecurityGroups/write",
      "Microsoft.Network/networkSecurityGroups/delete",
      "Microsoft.Security/securitySolutions/write",
      "Microsoft.Security/securitySolutions/delete",
      "Microsoft.KeyVault/vaults/delete",
      "Microsoft.Authorization/roleAssignments/write"
    ],
    "minActivityLogAlertCoverageCount": 3,
    "minLogAnalyticsRetentionDays": 90,
    "minBlobSoftDeleteDays": 7,
    "allowedStorageRedundancySkus": [
      "Standard_ZRS",
      "Standard_GRS",
      "Standard_RAGRS",
      "Standard_GZRS",
      "Standard_RAGZRS",
      "Premium_ZRS"
    ],
    "allowedRecoveryVaultRedundancy": [
      "GeoRedundant",
      "ZoneRedundant"
    ],
    "requireRecoveryVaultImmutability": false,
    "sqlFlagAllowAzureServicesRule": true,
    "criticalLockResourceTypes": [
      "microsoft.keyvault/vaults",
      "microsoft.network/virtualnetworks",
      "microsoft.recoveryservices/vaults",
      "microsoft.sql/servers",
      "microsoft.containerservice/managedclusters"
    ],
    "expectedDefenderPlans": [
      "CloudPosture",
      "VirtualMachines",
      "StorageAccounts",
      "SqlServers",
      "KeyVaults",
      "Containers",
      "AppServices",
      "Arm",
      "OpenSourceRelationalDatabases",
      "CosmosDbs"
    ]
  },
  "exclusions": {
    "resourceGroups": [
      "NetworkWatcherRG",
      "DefaultResourceGroup-*",
      "cloud-shell-storage-*",
      "MC_*"
    ],
    "tags": {
      "SecurityBaselineExempt": "true"
    }
  },
  "disabledControls": []
}
'@

# --- BEGIN EMBEDDED: lib\CoreApi.ps1 ---
$script:CoreApiState = @{
    GraphToken         = $null
    GraphTokenExpires  = [datetime]::MinValue
    ArgTimestamps      = New-Object System.Collections.Generic.Queue[datetime]
    ArgWindowSeconds   = 5.2
    ArgMaxInWindow     = 14
    DefaultMaxRetries  = 4
    DefaultBaseDelay   = 2
    DefaultMaxDelay    = 30
    SubscriptionCache  = @{}
}

function Initialize-CoreApiState {
    [CmdletBinding()]
    param()

    $script:CoreApiState.GraphToken = $null
    $script:CoreApiState.GraphTokenExpires = [datetime]::MinValue
    $script:CoreApiState.ArgTimestamps = New-Object System.Collections.Generic.Queue[datetime]
    $script:CoreApiState.SubscriptionCache = @{}
}

function Write-UiLine {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Interactive CLI UX requires colored console output.')]
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$Message = '',

        [ConsoleColor]$ForegroundColor = [ConsoleColor]::White,

        [switch]$NoNewline
    )

    if ($NoNewline) {
        Write-Host -Object $Message -ForegroundColor $ForegroundColor -NoNewline
    } else {
        Write-Host -Object $Message -ForegroundColor $ForegroundColor
    }
}

function Invoke-RetrySleep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [double]$Seconds
    )

    if ($Seconds -gt 0) {
        $ms = [int][math]::Ceiling($Seconds * 1000)
        Start-Sleep -Milliseconds $ms
    }
}

function Get-RetryAfterSecond {
    [CmdletBinding()]
    param(
        $Headers
    )

    if ($null -eq $Headers) {
        return $null
    }

    $rawVal = $null
    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($k in $Headers.Keys) {
            if ([string]$k -ieq 'Retry-After') {
                $rawVal = $Headers[$k]
                break
            }
        }
    } else {
        try {
            if ($Headers.PSObject.Properties['RetryAfter'] -and $null -ne $Headers.RetryAfter) {
                if ($null -ne $Headers.RetryAfter.Delta) {
                    return [double]$Headers.RetryAfter.Delta.TotalSeconds
                }
                if ($null -ne $Headers.RetryAfter.Date) {
                    $delta = ($Headers.RetryAfter.Date.UtcDateTime - (Get-Date).ToUniversalTime()).TotalSeconds
                    if ($delta -gt 0) { return [double]$delta }
                }
            }
            if ($Headers -is [System.Net.WebHeaderCollection]) {
                $rawVal = $Headers['Retry-After']
            } elseif ($Headers.PSObject.Methods['TryGetValues']) {
                $vals = $null
                if ($Headers.TryGetValues('Retry-After', [ref]$vals) -and $vals) {
                    $rawVal = @($vals)[0]
                }
            }
        } catch {
            Write-Verbose "Could not inspect Retry-After header: $($_.Exception.Message)"
        }
    }

    if ($rawVal -is [array] -and $rawVal.Count -gt 0) {
        $rawVal = $rawVal[0]
    }
    if ($null -eq $rawVal) {
        return $null
    }

    $strVal = ([string]$rawVal).Trim()
    $numSeconds = 0.0
    if ([double]::TryParse($strVal, [ref]$numSeconds)) {
        return [math]::Max(1.0, $numSeconds)
    }

    $parsedDate = [datetime]::MinValue
    if ([datetime]::TryParse($strVal, [ref]$parsedDate)) {
        $diff = ($parsedDate.ToUniversalTime() - (Get-Date).ToUniversalTime()).TotalSeconds
        if ($diff -gt 0) {
            return $diff
        }
    }

    return $null
}

function Get-BackoffDelaySecond {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$Attempt,
        [double]$BaseDelaySeconds = 2,
        [double]$MaxDelaySeconds = 30,
        $RetryAfterSeconds = $null
    )

    if ($null -ne $RetryAfterSeconds -and [double]$RetryAfterSeconds -gt 0) {
        return [math]::Min([double]$MaxDelaySeconds, [double]$RetryAfterSeconds)
    }

    $exp = $BaseDelaySeconds * [math]::Pow(2, [math]::Max(0, $Attempt - 1))
    $jitter = (Get-Random -Minimum 0 -Maximum 500) / 1000.0
    return [math]::Min($MaxDelaySeconds, ($exp + $jitter))
}

function Test-TransientStatusCode {
    [CmdletBinding()]
    param(
        [int]$StatusCode
    )

    return ($StatusCode -in @(429, 500, 502, 503, 504))
}

function Get-HttpErrorDetail {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$ErrorRecord
    )

    $statusCode = 0
    $retryAfter = $null
    $ex = $ErrorRecord.Exception

    if ($ex -and $ex.PSObject.Properties['Response'] -and $null -ne $ex.Response) {
        $resp = $ex.Response
        try {
            if ($resp.PSObject.Properties['StatusCode']) {
                $statusCode = [int]$resp.StatusCode
            }
            if ($resp.PSObject.Properties['Headers'] -and $null -ne $resp.Headers) {
                $retryAfter = Get-RetryAfterSecond -Headers $resp.Headers
            }
        } catch {
            Write-Verbose "Failed extracting response metadata: $($_.Exception.Message)"
        }
    }

    if ($statusCode -eq 0 -and $ex.Message -match '\b(429|500|502|503|504|403|404)\b') {
        $statusCode = [int]$Matches[1]
    }

    return [PSCustomObject]@{
        StatusCode        = $statusCode
        RetryAfterSeconds = $retryAfter
        Message           = $ex.Message
    }
}

function Wait-ArgQuotaSlot {
    [CmdletBinding()]
    param()

    $now = (Get-Date).ToUniversalTime()
    $window = [double]$script:CoreApiState.ArgWindowSeconds
    $maxReq = [int]$script:CoreApiState.ArgMaxInWindow
    $queue  = $script:CoreApiState.ArgTimestamps

    while ($queue.Count -gt 0 -and ($now - $queue.Peek()).TotalSeconds -ge $window) {
        [void]$queue.Dequeue()
    }

    if ($queue.Count -ge $maxReq) {
        $oldest = $queue.Peek()
        $waitSec = $window - ($now - $oldest).TotalSeconds
        if ($waitSec -gt 0) {
            Write-Verbose ("ARG quota pacing: sleeping {0:N2}s to stay under 15 req/5s tenant limit." -f $waitSec)
            Invoke-RetrySleep -Seconds $waitSec
        }
        $now = (Get-Date).ToUniversalTime()
        while ($queue.Count -gt 0 -and ($now - $queue.Peek()).TotalSeconds -ge $window) {
            [void]$queue.Dequeue()
        }
    }

    $queue.Enqueue((Get-Date).ToUniversalTime())
}

function Invoke-ArgQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Query,
        [Parameter(Mandatory)][string[]]$SubscriptionId,
        [int]$MaxRetries = 4
    )

    $allResults = New-Object System.Collections.Generic.List[object]
    $skipToken = $null
    $argPath = '/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01'

    do {
        $options = [ordered]@{ '$top' = 1000; resultFormat = 'objectArray' }
        if ($skipToken) {
            $options['$skipToken'] = $skipToken
        }
        $bodyJson = ([ordered]@{
            subscriptions = @($SubscriptionId)
            query         = $Query
            options       = $options
        } | ConvertTo-Json -Depth 5 -Compress)

        $attempt = 0
        $response = $null
        while ($true) {
            $attempt++
            Wait-ArgQuotaSlot
            $raw = Invoke-ArmRestRaw -Method 'POST' -Path $argPath -Payload $bodyJson -MaxRetries 0
            $code = [int]$raw.StatusCode
            $isThrottle = (Test-TransientStatusCode -StatusCode $code) -or ($raw.Content -match 'RateLimiting|TooManyRequests|Throttled')
            if ($isThrottle -and $attempt -le $MaxRetries) {
                $ra = Get-RetryAfterSecond -Headers $raw.Headers
                if ($null -eq $ra -and $raw.Headers.ContainsKey('x-ms-user-quota-resets-after')) {
                    $span = [TimeSpan]::Zero
                    if ([TimeSpan]::TryParse([string]$raw.Headers['x-ms-user-quota-resets-after'], [ref]$span)) { $ra = [math]::Max(1.0, $span.TotalSeconds) }
                }
                $delay = Get-BackoffDelaySecond -Attempt $attempt -RetryAfterSeconds $ra
                Write-Verbose ("ARG transient/throttle error HTTP {0} (attempt {1}/{2}); retrying in {3:N2}s." -f $code, $attempt, $MaxRetries, $delay)
                Invoke-RetrySleep -Seconds $delay
                continue
            }
            if ($code -lt 200 -or $code -ge 300) {
                throw "Azure Resource Graph query failed with HTTP ${code}: $($raw.Content)"
            }
            $response = if ([string]::IsNullOrWhiteSpace($raw.Content)) { $null } else { $raw.Content | ConvertFrom-Json }
            break
        }

        if ($null -ne $response) {
            foreach ($item in @($response.data)) {
                if ($null -ne $item) {
                    $allResults.Add($item)
                }
            }
            $nextToken = $response.PSObject.Properties['$skipToken']
            if ($nextToken -and $nextToken.Value) {
                $skipToken = [string]$nextToken.Value
            } else {
                $skipToken = $null
            }
        } else {
            $skipToken = $null
        }
    } while ($skipToken)

    return ,$allResults.ToArray()
}

function Invoke-ArmRestRaw {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'PUT', 'PATCH', 'DELETE', 'POST')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [string]$Payload = '',
        [int]$MaxRetries = 4
    )

    $attempt = 0
    while ($true) {
        $attempt++

        try {
            $resp = Invoke-ArmHttp -Method $Method -Path $Path -Payload $Payload
            $code = [int]$resp.StatusCode

            if (Test-TransientStatusCode -StatusCode $code) {
                if ($attempt -le $MaxRetries) {
                    $hdrs = if ($resp.PSObject.Properties['Headers']) { $resp.Headers } else { $null }
                    $ra = Get-RetryAfterSecond -Headers $hdrs
                    $delay = Get-BackoffDelaySecond -Attempt $attempt -RetryAfterSeconds $ra
                    Write-Verbose ("ARM REST {0} '{1}' returned HTTP {2} (attempt {3}/{4}); retrying in {5:N2}s." -f $Method, $Path, $code, $attempt, $MaxRetries, $delay)
                    Invoke-RetrySleep -Seconds $delay
                    continue
                }
            }
            return $resp
        } catch {
            $errInfo = Get-HttpErrorDetail -ErrorRecord $_
            $isNetwork = ($_.Exception -is [System.Net.Http.HttpRequestException]) -or
                         ($_.Exception -is [System.Threading.Tasks.TaskCanceledException]) -or
                         ($_.Exception -is [System.IO.IOException])
            if (($isNetwork -or (Test-TransientStatusCode -StatusCode $errInfo.StatusCode)) -and $attempt -le $MaxRetries) {
                $delay = Get-BackoffDelaySecond -Attempt $attempt -RetryAfterSeconds $errInfo.RetryAfterSeconds
                Write-Verbose ("ARM REST {0} '{1}' exception HTTP {2} (attempt {3}/{4}); retrying in {5:N2}s." -f $Method, $Path, $errInfo.StatusCode, $attempt, $MaxRetries, $delay)
                Invoke-RetrySleep -Seconds $delay
                continue
            }
            throw
        }
    }
}

function Invoke-ArmRestGet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$Paginate,
        [int]$MaxRetries = 4
    )

    if (-not $Paginate) {
        $resp = Invoke-ArmRestRaw -Method 'GET' -Path $Path -MaxRetries $MaxRetries
        if ($resp.StatusCode -lt 200 -or $resp.StatusCode -ge 300) {
            throw "ARM REST GET '$Path' failed with HTTP $($resp.StatusCode): $($resp.Content)"
        }
        if ([string]::IsNullOrWhiteSpace($resp.Content)) {
            return $null
        }
        return ($resp.Content | ConvertFrom-Json)
    }

    $items = New-Object System.Collections.Generic.List[object]
    $nextPath = $Path

    while ($nextPath) {
        $resp = Invoke-ArmRestRaw -Method 'GET' -Path $nextPath -MaxRetries $MaxRetries
        if ($resp.StatusCode -lt 200 -or $resp.StatusCode -ge 300) {
            throw "ARM REST GET '$nextPath' failed with HTTP $($resp.StatusCode): $($resp.Content)"
        }
        if ([string]::IsNullOrWhiteSpace($resp.Content)) {
            break
        }
        $payload = $resp.Content | ConvertFrom-Json
        if ($payload.PSObject.Properties['value'] -and $null -ne $payload.value) {
            foreach ($entry in $payload.value) {
                $items.Add($entry)
            }
        }
        if ($payload.PSObject.Properties['nextLink'] -and -not [string]::IsNullOrWhiteSpace($payload.nextLink)) {
            $uri = [System.Uri]$payload.nextLink
            $nextPath = $uri.PathAndQuery
        } else {
            $nextPath = $null
        }
    }

    return ,$items.ToArray()
}

function Invoke-ArmRestWrite {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('PUT', 'PATCH')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Body,
        [int]$MaxRetries = 4
    )

    $payloadJson = if ($Body -is [string]) {
        $Body
    } else {
        $Body | ConvertTo-Json -Depth 12 -Compress
    }

    $resp = Invoke-ArmRestRaw -Method $Method -Path $Path -Payload $payloadJson -MaxRetries $MaxRetries
    if ($resp.StatusCode -lt 200 -or $resp.StatusCode -ge 300) {
        throw "ARM REST $Method '$Path' failed with HTTP $($resp.StatusCode): $($resp.Content)"
    }
    if ([string]::IsNullOrWhiteSpace($resp.Content)) {
        return $null
    }
    try {
        return ($resp.Content | ConvertFrom-Json)
    } catch {
        return $resp.Content
    }
}

function Invoke-ArmRestDelete {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$IgnoreNotFound,
        [int]$MaxRetries = 4
    )

    $resp = Invoke-ArmRestRaw -Method 'DELETE' -Path $Path -MaxRetries $MaxRetries
    if ($IgnoreNotFound -and $resp.StatusCode -eq 404) {
        return [PSCustomObject]@{ StatusCode = 404; AlreadyAbsent = $true }
    }
    if ($resp.StatusCode -lt 200 -or $resp.StatusCode -ge 300) {
        throw "ARM REST DELETE '$Path' failed with HTTP $($resp.StatusCode): $($resp.Content)"
    }
    return [PSCustomObject]@{ StatusCode = $resp.StatusCode; AlreadyAbsent = $false }
}

function Get-CachedGraphToken {
    [CmdletBinding()]
    param(
        [switch]$ForceRefresh
    )

    $nowUtc = (Get-Date).ToUniversalTime()
    if (-not $ForceRefresh -and -not [string]::IsNullOrWhiteSpace($script:CoreApiState.GraphToken)) {
        if ($script:CoreApiState.GraphTokenExpires -gt $nowUtc.AddMinutes(5)) {
            return $script:CoreApiState.GraphToken
        }
    }

    $plain = Get-AzSecAccessToken -Resource Graph -ForceRefresh:$ForceRefresh
    $script:CoreApiState.GraphToken = $plain
    $script:CoreApiState.GraphTokenExpires = $nowUtc.AddMinutes(45)
    return $plain
}

function Invoke-GraphRestGet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$AccessToken,
        [switch]$Paginate,
        [int]$MaxPages = 20,
        [int]$MaxRetries = 4
    )

    $invokeSingle = {
        param([string]$TargetUri, [string]$Token, [int]$Retries)
        $headers = @{ Authorization = "Bearer $Token" }
        $attempt = 0
        while ($true) {
            $attempt++
            try {
                return Invoke-RestMethod -Method GET -Uri $TargetUri -Headers $headers -ErrorAction Stop
            } catch {
                $errInfo = Get-HttpErrorDetail -ErrorRecord $_
                if ((Test-TransientStatusCode -StatusCode $errInfo.StatusCode) -and $attempt -le $Retries) {
                    $delay = Get-BackoffDelaySecond -Attempt $attempt -RetryAfterSeconds $errInfo.RetryAfterSeconds
                    Write-Verbose ("Graph GET '{0}' HTTP {1} (attempt {2}/{3}); retrying in {4:N2}s." -f $TargetUri, $errInfo.StatusCode, $attempt, $Retries, $delay)
                    Invoke-RetrySleep -Seconds $delay
                    continue
                }
                throw
            }
        }
    }

    if (-not $Paginate) {
        return (& $invokeSingle $Uri $AccessToken $MaxRetries)
    }

    $items = New-Object System.Collections.Generic.List[object]
    $nextUri = $Uri
    $pageCount = 0

    while ($nextUri -and $pageCount -lt $MaxPages) {
        $pageCount++
        $resp = & $invokeSingle $nextUri $AccessToken $MaxRetries
        if ($resp -and $resp.PSObject.Properties['value'] -and $null -ne $resp.value) {
            foreach ($entry in $resp.value) {
                $items.Add($entry)
            }
        }
        if ($resp -and $resp.PSObject.Properties['@odata.nextLink'] -and -not [string]::IsNullOrWhiteSpace($resp.'@odata.nextLink')) {
            $nextUri = [string]$resp.'@odata.nextLink'
        } else {
            $nextUri = $null
        }
    }

    return ,$items.ToArray()
}

function Test-ArmResourceId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ResourceId,
        [string]$ExpectedResourceType = ''
    )

    if ([string]::IsNullOrWhiteSpace($ResourceId)) {
        return $false
    }
    $trimmed = $ResourceId.Trim()
    $basePattern = '^/subscriptions/[0-9a-fA-F-]{36}(/resourceGroups/[^/]+/providers/[^/]+/[^/]+/.+)?$'
    if ($trimmed -notmatch $basePattern) {
        return $false
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedResourceType)) {
        $escaped = [regex]::Escape($ExpectedResourceType)
        if ($trimmed -notmatch "/providers/$escaped/[^/]+") {
            return $false
        }
    }
    return $true
}

function Get-ArmSubscription {
    <# REST replacement for Get-AzSubscription. Returns Id, Name, TenantId, State. #>
    [CmdletBinding()]
    param(
        [string]$SubscriptionId
    )

    $convert = {
        param($s)
        [PSCustomObject]@{
            Id       = [string]$s.subscriptionId
            Name     = [string]$s.displayName
            TenantId = [string]$s.tenantId
            State    = [string]$s.state
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($SubscriptionId)) {
        $one = Invoke-ArmRestGet -Path "/subscriptions/$($SubscriptionId.Trim())?api-version=2022-12-01"
        if ($null -eq $one) { throw "Subscription '$SubscriptionId' was not found or is not accessible." }
        return (& $convert $one)
    }

    $all = Invoke-ArmRestGet -Path '/subscriptions?api-version=2022-12-01' -Paginate
    return ,@(foreach ($s in @($all)) { & $convert $s })
}

function Resolve-TargetSubscriptionList {
    [CmdletBinding()]
    param(
        [string[]]$SubscriptionId,
        [switch]$AllSubscriptions,
        [string]$ManagementGroupId,
        [string[]]$ExcludeSubscriptionId,
        $ActiveContext
    )

    $excludeSet = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($exId in @($ExcludeSubscriptionId)) {
        if (-not [string]::IsNullOrWhiteSpace($exId)) {
            [void]$excludeSet.Add($exId.Trim())
        }
    }

    $resolved = New-Object System.Collections.Generic.List[object]
    $seen = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)

    $addSub = {
        param([string]$Id, [string]$Name, [string]$TenantId)
        if ([string]::IsNullOrWhiteSpace($Id)) { return }
        $cleanId = $Id.Trim()
        if ($excludeSet.Contains($cleanId) -or $seen.Contains($cleanId)) { return }
        [void]$seen.Add($cleanId)
        $resolved.Add([PSCustomObject]@{
            Id       = $cleanId
            Name     = if ($Name) { $Name } else { $cleanId }
            TenantId = $TenantId
        })
    }

    if (-not [string]::IsNullOrWhiteSpace($ManagementGroupId)) {
        $mgPath = "/providers/Microsoft.Management/managementGroups/$($ManagementGroupId.Trim())/descendants?api-version=2020-05-01"
        $descendants = Invoke-ArmRestGet -Path $mgPath -Paginate
        $allEnabled = @{}
        try {
            foreach ($s in @(Get-ArmSubscription)) {
                if ($s.State -ieq 'Enabled') {
                    $allEnabled[$s.Id.ToLowerInvariant()] = $s
                }
            }
        } catch {
            Write-Verbose "Could not enumerate subscriptions for MG state cross-check: $($_.Exception.Message)"
        }

        foreach ($d in @($descendants)) {
            if ($d.type -ieq '/subscriptions' -and $d.name) {
                $sid = [string]$d.name
                $key = $sid.ToLowerInvariant()
                if ($allEnabled.Count -gt 0 -and -not $allEnabled.ContainsKey($key)) {
                    continue
                }
                $dName = if ($d.properties -and $d.properties.displayName) { [string]$d.properties.displayName } elseif ($allEnabled.ContainsKey($key)) { [string]$allEnabled[$key].Name } else { $sid }
                $tId   = if ($allEnabled.ContainsKey($key)) { [string]$allEnabled[$key].TenantId } elseif ($ActiveContext) { [string]$ActiveContext.Tenant.Id } else { '' }
                & $addSub $sid $dName $tId
            }
        }
    } elseif ($AllSubscriptions) {
        $subs = @(Get-ArmSubscription | Where-Object { $_.State -ieq 'Enabled' })
        foreach ($s in $subs) {
            & $addSub ([string]$s.Id) ([string]$s.Name) ([string]$s.TenantId)
        }
    } elseif ($SubscriptionId -and $SubscriptionId.Count -gt 0) {
        foreach ($sid in $SubscriptionId) {
            if ([string]::IsNullOrWhiteSpace($sid)) { continue }
            $subObj = Get-ArmSubscription -SubscriptionId $sid.Trim()
            & $addSub ([string]$subObj.Id) ([string]$subObj.Name) ([string]$subObj.TenantId)
        }
    } elseif ($ActiveContext -and $ActiveContext.Subscription -and $ActiveContext.Subscription.Id) {
        $defId = [string]$ActiveContext.Subscription.Id
        $defName = [string]$ActiveContext.Subscription.Name
        if ([string]::IsNullOrWhiteSpace($defName)) {
            try { $defName = [string](Get-ArmSubscription -SubscriptionId $defId).Name } catch { $defName = $defId }
        }
        & $addSub $defId $defName ([string]$ActiveContext.Tenant.Id)
    } else {
        # No default subscription in a REST session: auto-select only when it is unambiguous.
        $enabled = @(Get-ArmSubscription | Where-Object { $_.State -ieq 'Enabled' })
        if ($enabled.Count -eq 1) {
            & $addSub ([string]$enabled[0].Id) ([string]$enabled[0].Name) ([string]$enabled[0].TenantId)
        } elseif ($enabled.Count -gt 1) {
            $list = ($enabled | ForEach-Object { "$($_.Name) ($($_.Id))" }) -join '; '
            throw "Multiple subscriptions are accessible. Specify -SubscriptionId, -AllSubscriptions or -ManagementGroupId. Accessible: $list"
        }
    }

    return ,$resolved.ToArray()
}
# --- END EMBEDDED: lib\CoreApi.ps1 ---

# --- BEGIN EMBEDDED: lib\RestAuth.ps1 ---
<#
    REST-only authentication and HTTP transport for the Azure Security Baseline.

    No PowerShell modules (Az.*, Microsoft.Graph.*, MSAL.PS ...) are imported or required.
    Everything is built on .NET (System.Net.Http) and the Microsoft Entra / Azure Resource Manager /
    Azure Resource Graph / Microsoft Graph REST endpoints.

    Supported sign-in methods:
      DeviceCode       Interactive user sign-in with the device-code flow (works anywhere, MFA-capable).
      ServicePrincipal App registration + client secret (unattended).
      ManagedIdentity  Azure Cloud Shell, VM, App Service / Functions, Automation (system- or user-assigned).
      AzCli            Re-use an existing 'az login' session (Azure CLI is an executable, not a PowerShell module).
      AccessToken      Bring your own bearer token(s) for ARM (and optionally Microsoft Graph).
      Auto             Cloud Shell/Managed Identity -> Azure CLI session -> device code.
#>

$script:AzSecEndpoints = @{
    Arm   = 'https://management.azure.com'
    Graph = 'https://graph.microsoft.com'
    Login = 'https://login.microsoftonline.com'
}
# Public "Microsoft Azure PowerShell" first-party client; used only for the device-code flow, no module needed.
$script:AzSecDefaultClientId = '1950a258-227b-4e31-a9cf-717495945fc2'
$script:RestHttp = @{ Client = $null }

function Get-RestHttpClient {
    [CmdletBinding()]
    param()

    if ($null -eq $script:RestHttp.Client) {
        Add-Type -AssemblyName System.Net.Http
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        } catch {
            Write-Verbose "Could not enforce TLS 1.2: $($_.Exception.Message)"
        }
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
        $client = New-Object System.Net.Http.HttpClient -ArgumentList $handler
        $client.Timeout = [TimeSpan]::FromSeconds(120)
        $script:RestHttp.Client = $client
    }
    return $script:RestHttp.Client
}

function Invoke-RestHttp {
    <#
    .SYNOPSIS
        Minimal HTTP helper that never throws on non-2xx. Returns StatusCode, Content (string) and Headers.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [hashtable]$Headers,
        [string]$Body,
        [string]$ContentType = 'application/json',
        [hashtable]$Form
    )

    $client = Get-RestHttpClient
    $httpMethod = New-Object System.Net.Http.HttpMethod -ArgumentList $Method.ToUpperInvariant()
    $req = New-Object System.Net.Http.HttpRequestMessage -ArgumentList $httpMethod, $Uri
    $resp = $null
    try {
        if ($Headers) {
            foreach ($k in @($Headers.Keys)) {
                [void]$req.Headers.TryAddWithoutValidation([string]$k, [string]$Headers[$k])
            }
        }
        if ($Form) {
            $dict = New-Object 'System.Collections.Generic.Dictionary[string,string]'
            foreach ($k in $Form.Keys) { $dict[[string]$k] = [string]$Form[$k] }
            $req.Content = New-Object System.Net.Http.FormUrlEncodedContent -ArgumentList $dict
        } elseif ($PSBoundParameters.ContainsKey('Body') -and $null -ne $Body) {
            $req.Content = New-Object System.Net.Http.StringContent -ArgumentList $Body, ([Text.Encoding]::UTF8), $ContentType
        }

        $resp = $client.SendAsync($req).GetAwaiter().GetResult()
        $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $hdrs = @{}
        foreach ($h in $resp.Headers) { $hdrs[[string]$h.Key] = ($h.Value -join ',') }
        foreach ($h in $resp.Content.Headers) { $hdrs[[string]$h.Key] = ($h.Value -join ',') }

        return [PSCustomObject]@{
            StatusCode = [int]$resp.StatusCode
            Content    = $text
            Headers    = $hdrs
        }
    } finally {
        if ($resp) { $resp.Dispose() }
        $req.Dispose()
    }
}

function ConvertTo-PlainText {
    [CmdletBinding()]
    param($Value)

    if ($null -eq $Value) { return '' }
    if ($Value -is [System.Security.SecureString]) {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
        try {
            return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
    return [string]$Value
}

function Get-JwtClaim {
    [CmdletBinding()]
    param([string]$Token)

    try {
        $parts = $Token.Split('.')
        if ($parts.Count -lt 2) { return $null }
        $p = $parts[1].Replace('-', '+').Replace('_', '/')
        switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
        $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p))
        return ($json | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Get-AzSecResourceUri {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Arm', 'Graph')][string]$Resource)

    if ($Resource -eq 'Arm') { return 'https://management.azure.com/' }
    return 'https://graph.microsoft.com'
}

function Get-AadErrorText {
    [CmdletBinding()]
    param($Response)

    try {
        $o = $Response.Content | ConvertFrom-Json
        if ($o.error_description) { return ("{0}: {1}" -f $o.error, ($o.error_description -split "`r?`n")[0]) }
        if ($o.error) { return [string]$o.error }
    } catch {
        Write-Verbose "Non-JSON error body: $($_.Exception.Message)"
    }
    return "HTTP $($Response.StatusCode) $($Response.Content)"
}

function New-TokenEntry {
    [CmdletBinding()]
    param([string]$Token, [datetime]$ExpiresUtc)
    return @{ Token = $Token; Expires = $ExpiresUtc }
}

function Invoke-AadTokenRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][hashtable]$Form
    )

    $uri = "$($script:AzSecEndpoints.Login)/$TenantId/oauth2/v2.0/token"
    return (Invoke-RestHttp -Method POST -Uri $uri -Form $Form)
}

function Start-DeviceCodeLogin {
    [CmdletBinding()]
    param(
        [string]$TenantId,
        [Parameter(Mandatory)][string]$ClientId
    )

    $tenant = if ([string]::IsNullOrWhiteSpace($TenantId)) { 'organizations' } else { $TenantId }
    $scope = 'https://management.azure.com/.default offline_access openid profile'
    $dcResp = Invoke-RestHttp -Method POST -Uri "$($script:AzSecEndpoints.Login)/$tenant/oauth2/v2.0/devicecode" -Form @{ client_id = $ClientId; scope = $scope }
    if ($dcResp.StatusCode -ne 200) {
        throw "Device-code request failed: $(Get-AadErrorText -Response $dcResp)"
    }
    $dc = $dcResp.Content | ConvertFrom-Json

    Write-UiLine '' -ForegroundColor White
    Write-UiLine ' Azure sign-in required (device code flow)' -ForegroundColor Cyan
    Write-UiLine "   1. Open  : $($dc.verification_uri)" -ForegroundColor White
    Write-UiLine "   2. Enter : $($dc.user_code)" -ForegroundColor Yellow
    Write-UiLine '   3. Sign in with an account that has Reader (audit) or the required remediation roles.' -ForegroundColor White
    Write-UiLine '' -ForegroundColor White

    $interval = [math]::Max(1, [int]$dc.interval)
    $deadline = (Get-Date).AddSeconds([int]$dc.expires_in)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $interval
        $tok = Invoke-AadTokenRequest -TenantId $tenant -Form @{
            grant_type  = 'urn:ietf:params:oauth:grant-type:device_code'
            client_id   = $ClientId
            device_code = $dc.device_code
        }
        if ($tok.StatusCode -eq 200) {
            return ($tok.Content | ConvertFrom-Json)
        }
        $err = $null
        try { $err = ($tok.Content | ConvertFrom-Json).error } catch { $err = $null }
        if ($err -eq 'authorization_pending') { continue }
        if ($err -eq 'slow_down') { $interval += 5; continue }
        throw "Device-code sign-in failed: $(Get-AadErrorText -Response $tok)"
    }
    throw 'Device-code sign-in timed out before the code was entered.'
}

function Get-ManagedIdentityToken {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ResourceUri,
        [string]$ClientId
    )

    $enc = [Uri]::EscapeDataString($ResourceUri)
    $resp = $null
    if ($env:IDENTITY_ENDPOINT -and $env:IDENTITY_HEADER) {
        # App Service / Functions / Automation
        $uri = "$($env:IDENTITY_ENDPOINT)?resource=$enc&api-version=2019-08-01"
        if ($ClientId) { $uri += "&client_id=$ClientId" }
        $resp = Invoke-RestHttp -Method GET -Uri $uri -Headers @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER }
    } elseif ($env:MSI_ENDPOINT) {
        # Azure Cloud Shell
        $form = @{ resource = $ResourceUri }
        if ($ClientId) { $form['client_id'] = $ClientId }
        $resp = Invoke-RestHttp -Method POST -Uri $env:MSI_ENDPOINT -Headers @{ Metadata = 'true' } -Form $form
    } else {
        # Azure VM / VMSS (IMDS)
        $uri = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$enc"
        if ($ClientId) { $uri += "&client_id=$ClientId" }
        $resp = Invoke-RestHttp -Method GET -Uri $uri -Headers @{ Metadata = 'true' }
    }

    if ($resp.StatusCode -ne 200) {
        throw "Managed identity token request failed (HTTP $($resp.StatusCode)): $($resp.Content)"
    }
    $o = $resp.Content | ConvertFrom-Json
    $exp = (Get-Date).ToUniversalTime().AddMinutes(30)
    if ($o.expires_on) {
        $epoch = 0L
        if ([long]::TryParse([string]$o.expires_on, [ref]$epoch)) {
            $exp = [DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime
        }
    }
    return (New-TokenEntry -Token ([string]$o.access_token) -ExpiresUtc $exp)
}

function Test-AzCliAvailable {
    [CmdletBinding()]
    param()
    return [bool](Get-Command -Name 'az' -CommandType Application, ExternalScript -ErrorAction SilentlyContinue)
}

function Invoke-AzCliJson {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Arguments)

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & az @Arguments --output json 2>$null
        $code = $LASTEXITCODE
    } catch {
        return $null
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) { return $null }
    $txt = ($out -join "`n")
    if ([string]::IsNullOrWhiteSpace($txt)) { return $null }
    return ($txt | ConvertFrom-Json)
}

function Get-AzCliToken {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ResourceUri,
        [string]$TenantId
    )

    $args2 = @('account', 'get-access-token', '--resource', $ResourceUri)
    if ($TenantId) { $args2 += @('--tenant', $TenantId) }
    $o = Invoke-AzCliJson -Arguments $args2
    if ($null -eq $o -or [string]::IsNullOrWhiteSpace([string]$o.accessToken)) {
        throw "Azure CLI could not issue a token for '$ResourceUri'. Run 'az login' first."
    }
    $exp = (Get-Date).ToUniversalTime().AddMinutes(30)
    if ($o.PSObject.Properties['expires_on'] -and $o.expires_on) {
        $exp = [DateTimeOffset]::FromUnixTimeSeconds([long]$o.expires_on).UtcDateTime
    } elseif ($o.PSObject.Properties['expiresOn'] -and $o.expiresOn) {
        $parsed = [datetime]::MinValue
        if ([datetime]::TryParse([string]$o.expiresOn, [ref]$parsed)) { $exp = $parsed.ToUniversalTime() }
    }
    return (New-TokenEntry -Token ([string]$o.accessToken) -ExpiresUtc $exp)
}

function Resolve-AzSecAuthMethod {
    [CmdletBinding()]
    param(
        [string]$AuthMethod = 'Auto',
        [string]$ClientId,
        $ClientSecret,
        $AccessToken
    )

    if ($AuthMethod -and $AuthMethod -ne 'Auto') { return $AuthMethod }
    if ($AccessToken) { return 'AccessToken' }
    if ($ClientId -and $ClientSecret) { return 'ServicePrincipal' }
    if ($env:MSI_ENDPOINT -or ($env:IDENTITY_ENDPOINT -and $env:IDENTITY_HEADER)) { return 'ManagedIdentity' }
    if (Test-AzCliAvailable) {
        $acct = Invoke-AzCliJson -Arguments @('account', 'show')
        if ($null -ne $acct) { return 'AzCli' }
    }
    return 'DeviceCode'
}

function Request-AzSecToken {
    <# Acquire a fresh token for the session (no cache). Returns @{ Token; Expires } #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][ValidateSet('Arm', 'Graph')][string]$Resource
    )

    $resUri = Get-AzSecResourceUri -Resource $Resource
    switch ($Session.Method) {
        'AccessToken' {
            $static = $Session.StaticTokens[$Resource]
            if ([string]::IsNullOrWhiteSpace($static)) {
                throw "No $Resource access token was supplied (-$(if ($Resource -eq 'Graph') { 'GraphAccessToken' } else { 'AccessToken' }))."
            }
            $claims = Get-JwtClaim -Token $static
            $exp = (Get-Date).ToUniversalTime().AddMinutes(30)
            if ($claims -and $claims.exp) { $exp = [DateTimeOffset]::FromUnixTimeSeconds([long]$claims.exp).UtcDateTime }
            return (New-TokenEntry -Token $static -ExpiresUtc $exp)
        }
        'ManagedIdentity' {
            return (Get-ManagedIdentityToken -ResourceUri $resUri -ClientId $Session.ManagedIdentityClientId)
        }
        'AzCli' {
            return (Get-AzCliToken -ResourceUri $resUri -TenantId $Session.TenantId)
        }
        'ServicePrincipal' {
            $resp = Invoke-AadTokenRequest -TenantId $Session.TenantId -Form @{
                grant_type    = 'client_credentials'
                client_id     = $Session.ClientId
                client_secret = (ConvertTo-PlainText $Session.ClientSecret)
                scope         = "$($resUri.TrimEnd('/'))/.default"
            }
            if ($resp.StatusCode -ne 200) { throw "Service principal token request failed: $(Get-AadErrorText -Response $resp)" }
            $o = $resp.Content | ConvertFrom-Json
            return (New-TokenEntry -Token ([string]$o.access_token) -ExpiresUtc ((Get-Date).ToUniversalTime().AddSeconds([int]$o.expires_in)))
        }
        'DeviceCode' {
            $resp = Invoke-AadTokenRequest -TenantId $Session.TenantId -Form @{
                grant_type    = 'refresh_token'
                client_id     = $Session.ClientId
                refresh_token = $Session.RefreshToken
                scope         = "$($resUri.TrimEnd('/'))/.default offline_access"
            }
            if ($resp.StatusCode -ne 200) { throw "Token refresh for $Resource failed: $(Get-AadErrorText -Response $resp)" }
            $o = $resp.Content | ConvertFrom-Json
            if ($o.refresh_token) { $Session.RefreshToken = [string]$o.refresh_token }
            return (New-TokenEntry -Token ([string]$o.access_token) -ExpiresUtc ((Get-Date).ToUniversalTime().AddSeconds([int]$o.expires_in)))
        }
        default { throw "Unsupported auth method '$($Session.Method)'." }
    }
}

function Get-AzSecAccessToken {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Arm', 'Graph')][string]$Resource,
        [switch]$ForceRefresh
    )

    $session = $global:AzSecRestSession
    if ($null -eq $session) {
        throw 'No Azure session. Run .\Connect-AzureSecurity.ps1 first (or pass the auth parameters to the audit script).'
    }

    $entry = $session.Tokens[$Resource]
    $now = (Get-Date).ToUniversalTime()
    if (-not $ForceRefresh -and $null -ne $entry -and $entry.Expires -gt $now.AddMinutes(5)) {
        return [string]$entry.Token
    }

    $fresh = Request-AzSecToken -Session $session -Resource $Resource
    $session.Tokens[$Resource] = $fresh
    return [string]$fresh.Token
}

function Connect-AzSecSession {
    <#
    .SYNOPSIS
        Signs in using REST only and stores the session in $global:AzSecRestSession.
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Auto', 'DeviceCode', 'ServicePrincipal', 'ManagedIdentity', 'AzCli', 'AccessToken')]
        [string]$AuthMethod = 'Auto',
        [string]$TenantId,
        [string]$ClientId,
        [System.Security.SecureString]$ClientSecret,
        [string]$ManagedIdentityClientId,
        [System.Security.SecureString]$AccessToken,
        [System.Security.SecureString]$GraphAccessToken
    )

    $method = Resolve-AzSecAuthMethod -AuthMethod $AuthMethod -ClientId $ClientId -ClientSecret $ClientSecret -AccessToken $AccessToken

    $session = [PSCustomObject]@{
        Method                  = $method
        TenantId                = $TenantId
        ClientId                = $ClientId
        ClientSecret            = $ClientSecret
        ManagedIdentityClientId = $ManagedIdentityClientId
        RefreshToken            = ''
        AccountId               = ''
        DefaultSubscriptionId   = ''
        DefaultSubscriptionName = ''
        Tokens                  = @{}
        StaticTokens            = @{ Arm = (ConvertTo-PlainText $AccessToken); Graph = (ConvertTo-PlainText $GraphAccessToken) }
    }

    switch ($method) {
        'ServicePrincipal' {
            if (-not $TenantId -or -not $ClientId -or $null -eq $ClientSecret) {
                throw 'ServicePrincipal sign-in requires -TenantId, -ClientId and -ClientSecret.'
            }
            $session.AccountId = "ServicePrincipal:$ClientId"
        }
        'AccessToken' {
            if ([string]::IsNullOrWhiteSpace($session.StaticTokens.Arm)) { throw 'AccessToken sign-in requires -AccessToken (ARM bearer token).' }
        }
        'DeviceCode' {
            if (-not $session.ClientId) { $session.ClientId = $script:AzSecDefaultClientId }
            $login = Start-DeviceCodeLogin -TenantId $TenantId -ClientId $session.ClientId
            $session.RefreshToken = [string]$login.refresh_token
            $idClaims = if ($login.id_token) { Get-JwtClaim -Token ([string]$login.id_token) } else { $null }
            if ($idClaims) {
                if ($idClaims.tid) { $session.TenantId = [string]$idClaims.tid }
                $session.AccountId = [string]$(if ($idClaims.preferred_username) { $idClaims.preferred_username } elseif ($idClaims.upn) { $idClaims.upn } else { $idClaims.oid })
            }
            $session.Tokens['Arm'] = New-TokenEntry -Token ([string]$login.access_token) -ExpiresUtc ((Get-Date).ToUniversalTime().AddSeconds([int]$login.expires_in))
        }
        'AzCli' {
            if (-not (Test-AzCliAvailable)) { throw "Azure CLI ('az') was not found on PATH." }
            $acct = Invoke-AzCliJson -Arguments @('account', 'show')
            if ($null -eq $acct) { throw "Azure CLI has no active login. Run 'az login' first." }
            if (-not $session.TenantId) { $session.TenantId = [string]$acct.tenantId }
            $session.AccountId = [string]$acct.user.name
            $session.DefaultSubscriptionId = [string]$acct.id
            $session.DefaultSubscriptionName = [string]$acct.name
        }
    }

    $global:AzSecRestSession = $session

    # Acquire (and validate) the ARM token now so sign-in problems surface immediately.
    $armToken = Get-AzSecAccessToken -Resource Arm
    $claims = Get-JwtClaim -Token $armToken
    if ($claims) {
        if (-not $session.TenantId -and $claims.tid) { $session.TenantId = [string]$claims.tid }
        if (-not $session.AccountId) {
            $session.AccountId = [string]$(
                if ($claims.upn) { $claims.upn }
                elseif ($claims.unique_name) { $claims.unique_name }
                elseif ($claims.appid) { "App:$($claims.appid)" }
                else { "Principal:$($claims.oid)" })
        }
    }
    if (-not $session.DefaultSubscriptionId -and $env:AZURE_SUBSCRIPTION_ID) {
        $session.DefaultSubscriptionId = $env:AZURE_SUBSCRIPTION_ID
    }

    return (Get-AzSecContext)
}

function Get-AzSecContext {
    [CmdletBinding()]
    param()

    $s = $global:AzSecRestSession
    if ($null -eq $s) { return $null }
    return [PSCustomObject]@{
        Account      = [PSCustomObject]@{ Id = [string]$s.AccountId }
        Tenant       = [PSCustomObject]@{ Id = [string]$s.TenantId }
        Subscription = [PSCustomObject]@{ Id = [string]$s.DefaultSubscriptionId; Name = [string]$s.DefaultSubscriptionName }
        AuthMethod   = [string]$s.Method
    }
}

function Initialize-AzSecContext {
    <#
    .SYNOPSIS
        Reuses the current REST session or signs in using the auth parameters the caller bound.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$BoundParameters)

    $authKeys = 'AuthMethod', 'TenantId', 'ClientId', 'ClientSecret', 'ManagedIdentityClientId', 'AccessToken', 'GraphAccessToken'
    $connectArgs = @{}
    foreach ($k in $authKeys) {
        if ($BoundParameters.ContainsKey($k)) { $connectArgs[$k] = $BoundParameters[$k] }
    }

    if ($connectArgs.Count -eq 0 -and $null -ne $global:AzSecRestSession) {
        return (Get-AzSecContext)
    }
    return (Connect-AzSecSession @connectArgs)
}

function Disconnect-AzSecSession {
    [CmdletBinding()]
    param()
    $global:AzSecRestSession = $null
}

function Invoke-ArmHttp {
    <#
    .SYNOPSIS
        Authenticated ARM call. Retries once with a refreshed token on HTTP 401.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [string]$Payload
    )

    $uri = if ($Path -match '^https?://') { $Path } else { "$($script:AzSecEndpoints.Arm)$Path" }
    # Test seam: a scriptblock in $global:AzSecArmTransport receives ($Method, $Path, $Payload) and returns the response object.
    if ($null -ne $global:AzSecArmTransport) {
        return (& $global:AzSecArmTransport $Method $Path $Payload)
    }
    for ($i = 0; $i -lt 2; $i++) {
        $token = Get-AzSecAccessToken -Resource Arm -ForceRefresh:($i -gt 0)
        $headers = @{ Authorization = "Bearer $token" }
        if ($Payload) {
            $resp = Invoke-RestHttp -Method $Method -Uri $uri -Headers $headers -Body $Payload
        } else {
            $resp = Invoke-RestHttp -Method $Method -Uri $uri -Headers $headers
        }
        if ($resp.StatusCode -ne 401 -or $global:AzSecRestSession.Method -eq 'AccessToken') { return $resp }
    }
    return $resp
}
# --- END EMBEDDED: lib\RestAuth.ps1 ---

# --- BEGIN EMBEDDED: lib\SchemaAndState.ps1 ---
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
# --- END EMBEDDED: lib\SchemaAndState.ps1 ---

# --- BEGIN EMBEDDED: lib\HtmlReporter.ps1 ---
function ConvertTo-SafeHtml {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }
    return ([System.Net.WebUtility]::HtmlEncode($Text) -replace "'", '&#39;')
}

function Get-StatusBadgeClass {
    [CmdletBinding()]
    param(
        [string]$Status
    )

    switch ($Status) {
        'Compliant'                     { return 'badge-ok' }
        'RemediatedVerified'            { return 'badge-ok' }
        'Remediated'                    { return 'badge-ok' }
        'RemediatedPendingVerification' { return 'badge-info' }
        'WhatIf'                        { return 'badge-info' }
        'RiskAccepted'                  { return 'badge-accept' }
        'FalsePositive'                 { return 'badge-fp' }
        'ManualActionRequired'          { return 'badge-warn' }
        'Manual'                        { return 'badge-warn' }
        'NotApplicable'                 { return 'badge-na' }
        'Unreviewed'                    { return 'badge-na' }
        default                         { return 'badge-fail' }
    }
}

function Export-BaselineHtmlReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Results,
        [Parameter(Mandatory)]$Summary,
        [Parameter(Mandatory)]$Metadata,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateSet('Audit', 'Review')][string]$ReportMode = 'Audit',
        $Drift = $null,
        $WaiversApplied = $null,
        [AllowNull()][object[]]$DefenderInsights = $null
    )

    $arr = @($Results)
    $getStatus = {
        param($x)
        if ($x.PSObject.Properties['NewStatus'] -and -not [string]::IsNullOrWhiteSpace([string]$x.NewStatus)) {
            return [string]$x.NewStatus
        }
        return [string]$x.Status
    }

    # Build Per-Subscription table rows
    $subRowsHtml = New-Object System.Text.StringBuilder
    foreach ($s in @($Summary.BySubscription)) {
        $rawCol = if ($s.RawComplianceScore -ge 80) { '#107c10' } elseif ($s.RawComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
        $effCol = if ($s.EffectiveComplianceScore -ge 80) { '#107c10' } elseif ($s.EffectiveComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
        [void]$subRowsHtml.AppendLine("<tr>")
        [void]$subRowsHtml.AppendLine("  <td><strong>$(ConvertTo-SafeHtml $s.SubscriptionName)</strong><div class='sub mono'>$(ConvertTo-SafeHtml $s.SubscriptionId)</div></td>")
        [void]$subRowsHtml.AppendLine("  <td class='num ok'>$($s.Compliant)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num ok'>$($s.Remediated)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num accept'>$($s.RiskAccepted + $s.FalsePositive)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num fail'>$($s.NonCompliant)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num muted'>$($s.NotApplicable)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num warn'>$($s.Manual) / $($s.Errors)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num' style='color:$rawCol;font-weight:700'>$($s.RawComplianceScore)%</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num' style='color:$effCol;font-weight:700'>$($s.EffectiveComplianceScore)%</td>")
        [void]$subRowsHtml.AppendLine("</tr>")
    }

    # Build Per-Area table rows
    $areaRowsHtml = New-Object System.Text.StringBuilder
    foreach ($a in @($Summary.ByArea)) {
        $barColor = if ($a.EffectiveComplianceScore -ge 80) { '#107c10' } elseif ($a.EffectiveComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
        [void]$areaRowsHtml.AppendLine("<tr>")
        [void]$areaRowsHtml.AppendLine("  <td><strong>$(ConvertTo-SafeHtml $a.Area)</strong></td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num ok'>$($a.Compliant + $a.Remediated)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num accept'>$($a.RiskAccepted + $a.FalsePositive)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num fail'>$($a.NonCompliant)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num muted'>$($a.NotApplicable)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num warn'>$($a.Manual) / $($a.Errors)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num'>$($a.RawComplianceScore)%</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='bar-cell'><div class='bar-wrap'><div class='bar-fill' style='width:$($a.EffectiveComplianceScore)%;background:$barColor'></div></div><span class='bar-lbl'>$($a.EffectiveComplianceScore)%</span></td>")
        [void]$areaRowsHtml.AppendLine("</tr>")
    }

    # Build Severity breakdown rows
    $sevRowsHtml = New-Object System.Text.StringBuilder
    foreach ($sv in @($Summary.BySeverity)) {
        $sCls = switch ($sv.Severity) { 'High' { 'sev-high' } 'Medium' { 'sev-med' } default { 'sev-low' } }
        [void]$sevRowsHtml.AppendLine("<tr><td><span class='sev $sCls'>$(ConvertTo-SafeHtml $sv.Severity)</span></td><td class='num'>$($sv.Total)</td><td class='num ok'>$($sv.Compliant)</td><td class='num accept'>$($sv.Waived)</td><td class='num fail'>$($sv.NonCompliant)</td></tr>")
    }

    # Optional Drift section
    $driftSectionHtml = ''
    if ($null -ne $Drift) {
        $dc = $Drift.SummaryCounts
        $deltaRows = New-Object System.Text.StringBuilder
        if (@($Drift.Deltas).Count -eq 0) {
            [void]$deltaRows.AppendLine("<tr><td colspan='6' class='muted'>No drift detected compared to previous baseline report.</td></tr>")
        } else {
            foreach ($d in @($Drift.Deltas)) {
                $dCls = switch ($d.DriftState) {
                    'Fixed'                   { 'badge-ok' }
                    'NewlyDiscoveredResource' { 'badge-info' }
                    'RemovedResource'         { 'badge-na' }
                    default                   { 'badge-fail' }
                }
                [void]$deltaRows.AppendLine("<tr>")
                [void]$deltaRows.AppendLine("  <td><span class='badge $dCls'>$(ConvertTo-SafeHtml $d.DriftState)</span></td>")
                [void]$deltaRows.AppendLine("  <td class='mono'>$(ConvertTo-SafeHtml $d.ControlId)</td>")
                [void]$deltaRows.AppendLine("  <td>$(ConvertTo-SafeHtml $d.ResourceName)</td>")
                [void]$deltaRows.AppendLine("  <td class='small muted'>$(ConvertTo-SafeHtml $d.PreviousStatus)</td>")
                [void]$deltaRows.AppendLine("  <td class='small'><strong>$(ConvertTo-SafeHtml $d.CurrentStatus)</strong></td>")
                [void]$deltaRows.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $d.Details)</td>")
                [void]$deltaRows.AppendLine("</tr>")
            }
        }
        $driftSectionHtml = @"
  <section class="card">
    <h2>Baseline Drift Summary</h2>
    <p class="desc">Comparison against previous report: <strong>$(ConvertTo-SafeHtml $Metadata.PreviousReportFile)</strong></p>
    <div class="mini-grid">
      <div class="mini fail">Regressed: <strong>$($dc.Regressed)</strong></div>
      <div class="mini fail">New Non-Compliant: <strong>$($dc.NewNonCompliant)</strong></div>
      <div class="mini warn">Expired Waivers: <strong>$($dc.ExpiredWaiver)</strong></div>
      <div class="mini ok">Fixed: <strong>$($dc.Fixed)</strong></div>
      <div class="mini info">New Resources: <strong>$($dc.NewlyDiscoveredResource)</strong></div>
      <div class="mini muted">Removed: <strong>$($dc.RemovedResource)</strong></div>
    </div>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Drift State</th><th>Control</th><th>Resource</th><th>Previous</th><th>Current</th><th>Details</th></tr></thead>
        <tbody>$($deltaRows.ToString())</tbody>
      </table>
    </div>
  </section>
"@
    }

    # Review-mode specialized executive tables (Remediated / Manual Action / Risk Accepted & FP)
    $reviewSectionsHtml = ''
    if ($ReportMode -eq 'Review') {
        $remItems = @($arr | Where-Object { (& $getStatus $_) -in @('RemediatedVerified', 'RemediatedPendingVerification', 'Remediated', 'WhatIf') })
        $manItems = @($arr | Where-Object { (& $getStatus $_) -eq 'ManualActionRequired' })
        $accItems = @($arr | Where-Object { (& $getStatus $_) -in @('RiskAccepted', 'FalsePositive') })

        $remSb = New-Object System.Text.StringBuilder
        if ($remItems.Count -eq 0) {
            [void]$remSb.AppendLine("<tr><td colspan='6' class='muted'>No parameters were remediated in this session.</td></tr>")
        } else {
            foreach ($r in $remItems) {
                $st = & $getStatus $r
                $cls = Get-StatusBadgeClass -Status $st
                $act = if ($r.PSObject.Properties['ActionTaken']) { [string]$r.ActionTaken } else { '' }
                $det = if ($r.PSObject.Properties['Details']) { [string]$r.Details } else { '' }
                $prev = if ($r.PSObject.Properties['PreviousValue']) { [string]$r.PreviousValue } else { [string]$r.CurrentValue }
                [void]$remSb.AppendLine("<tr><td class='mono'>$(ConvertTo-SafeHtml $r.ControlId)</td><td><strong>$(ConvertTo-SafeHtml $r.ResourceName)</strong><div class='sub'>$(ConvertTo-SafeHtml $r.SubscriptionName) &bull; $(ConvertTo-SafeHtml $r.ResourceGroup)</div></td><td><span class='badge $cls'>$(ConvertTo-SafeHtml $st)</span></td><td class='small'>$(ConvertTo-SafeHtml $act)</td><td class='small'>$(ConvertTo-SafeHtml $prev)</td><td class='small'>$(ConvertTo-SafeHtml $det)</td></tr>")
            }
        }

        $manSb = New-Object System.Text.StringBuilder
        if ($manItems.Count -eq 0) {
            [void]$manSb.AppendLine("<tr><td colspan='5' class='muted'>No controls currently pending manual action.</td></tr>")
        } else {
            foreach ($r in $manItems) {
                $prev = if ($r.PSObject.Properties['PreviousValue']) { [string]$r.PreviousValue } else { [string]$r.CurrentValue }
                [void]$manSb.AppendLine("<tr><td class='mono'>$(ConvertTo-SafeHtml $r.ControlId)</td><td><strong>$(ConvertTo-SafeHtml $r.ResourceName)</strong><div class='sub'>$(ConvertTo-SafeHtml $r.SubscriptionName) &bull; $(ConvertTo-SafeHtml $r.Area)</div></td><td class='small'>$(ConvertTo-SafeHtml $prev)</td><td class='small'>$(ConvertTo-SafeHtml $r.ExpectedValue)</td><td class='small'>$(ConvertTo-SafeHtml $r.RemediationHint)</td></tr>")
            }
        }

        $accSb = New-Object System.Text.StringBuilder
        if ($accItems.Count -eq 0) {
            [void]$accSb.AppendLine("<tr><td colspan='7' class='muted'>No controls marked as Risk Accepted or False Positive.</td></tr>")
        } else {
            foreach ($r in $accItems) {
                $st = & $getStatus $r
                $cls = Get-StatusBadgeClass -Status $st
                $just = if ($r.PSObject.Properties['Justification'] -and $r.Justification) { [string]$r.Justification } elseif ($r.PSObject.Properties['WaiverJustification']) { [string]$r.WaiverJustification } else { '' }
                $exp  = if ($r.PSObject.Properties['WaiverExpiresUtc']) { [string]$r.WaiverExpiresUtc } else { '' }
                $tkt  = if ($r.PSObject.Properties['WaiverTicketRef']) { [string]$r.WaiverTicketRef } else { '' }
                $who  = if ($r.PSObject.Properties['ReviewedBy'] -and $r.ReviewedBy) { [string]$r.ReviewedBy } elseif ($r.PSObject.Properties['WaiverApprovedBy']) { [string]$r.WaiverApprovedBy } else { '' }
                $prev = if ($r.PSObject.Properties['PreviousValue']) { [string]$r.PreviousValue } else { [string]$r.CurrentValue }
                [void]$accSb.AppendLine("<tr><td class='mono'>$(ConvertTo-SafeHtml $r.ControlId)</td><td><strong>$(ConvertTo-SafeHtml $r.ResourceName)</strong><div class='sub'>$(ConvertTo-SafeHtml $r.SubscriptionName)</div></td><td><span class='badge $cls'>$(ConvertTo-SafeHtml $st)</span></td><td class='small'>$(ConvertTo-SafeHtml $prev)</td><td class='small'>$(ConvertTo-SafeHtml $just)</td><td class='small mono'>$(ConvertTo-SafeHtml $tkt)</td><td class='small'>$(ConvertTo-SafeHtml $who)<div class='sub'>Expires: $(ConvertTo-SafeHtml $exp)</div></td></tr>")
            }
        }

        $snapNote = if ($Metadata.PSObject.Properties['SnapshotFile'] -and $Metadata.SnapshotFile) {
            " Pre-change rollback snapshot: <code>$(ConvertTo-SafeHtml $Metadata.SnapshotFile)</code>"
        } else { '' }

        $reviewSectionsHtml = @"
  <section class="card">
    <h2>Remediated Parameters ($($remItems.Count))</h2>
    <p class="desc">Settings approved interactively and reconfigured via ARM REST APIs.$snapNote</p>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Control</th><th>Resource</th><th>Verification Status</th><th>Action Applied</th><th>Prior Value</th><th>Details</th></tr></thead>
        <tbody>$($remSb.ToString())</tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>Manual Action Required ($($manItems.Count))</h2>
    <p class="desc">Non-compliant checks that cannot be safely auto-remediated and require manual engineering action.</p>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Control</th><th>Resource</th><th>Observed State</th><th>Expected State</th><th>Manual Guidance</th></tr></thead>
        <tbody>$($manSb.ToString())</tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>Reviewed &mdash; Risk Accepted &amp; False Positives ($($accItems.Count))</h2>
    <p class="desc">Non-compliant checks formally reviewed and accepted with expiry-enforced waivers.</p>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Control</th><th>Resource</th><th>Decision</th><th>Observed State</th><th>Justification</th><th>Ticket</th><th>Reviewer / Expiry</th></tr></thead>
        <tbody>$($accSb.ToString())</tbody>
      </table>
    </div>
  </section>
"@
    }

    # Build Technical Deep-Dive filter options & table rows
    $subFilterOpts  = New-Object System.Text.StringBuilder
    foreach ($sn in @($arr | Select-Object -ExpandProperty SubscriptionName -Unique | Sort-Object)) {
        [void]$subFilterOpts.AppendLine("<option value='$(ConvertTo-SafeHtml $sn)'>$(ConvertTo-SafeHtml $sn)</option>")
    }
    $areaFilterOpts = New-Object System.Text.StringBuilder
    foreach ($an in @($arr | Select-Object -ExpandProperty Area -Unique | Sort-Object)) {
        [void]$areaFilterOpts.AppendLine("<option value='$(ConvertTo-SafeHtml $an)'>$(ConvertTo-SafeHtml $an)</option>")
    }
    $apiFilterOpts  = New-Object System.Text.StringBuilder
    foreach ($ap in @($arr | Where-Object { $_.PSObject.Properties['ApiSurface'] -and $_.ApiSurface } | Select-Object -ExpandProperty ApiSurface -Unique | Sort-Object)) {
        [void]$apiFilterOpts.AppendLine("<option value='$(ConvertTo-SafeHtml $ap)'>$(ConvertTo-SafeHtml $ap)</option>")
    }

    $techRowsHtml = New-Object System.Text.StringBuilder
    foreach ($r in $arr) {
        $st = & $getStatus $r
        $stCls = Get-StatusBadgeClass -Status $st
        $sevCls = switch ($r.Severity) { 'High' { 'sev-high' } 'Medium' { 'sev-med' } default { 'sev-low' } }
        $apiSurf = if ($r.PSObject.Properties['ApiSurface']) { [string]$r.ApiSurface } else { 'ARM' }
        $impact  = if ($r.PSObject.Properties['ImpactLevel']) { [string]$r.ImpactLevel } else { 'Moderate' }
        $obsVal  = if ($r.PSObject.Properties['PreviousValue'] -and $ReportMode -eq 'Review') { [string]$r.PreviousValue } else { [string]$r.CurrentValue }
        $waiverNote = ''
        if ($r.PSObject.Properties['WaiverStatus'] -and $r.WaiverStatus -ne 'None' -and -not [string]::IsNullOrWhiteSpace([string]$r.WaiverStatus)) {
            $wj = if ($r.PSObject.Properties['WaiverJustification']) { [string]$r.WaiverJustification } else { '' }
            $we = if ($r.PSObject.Properties['WaiverExpiresUtc']) { [string]$r.WaiverExpiresUtc } else { '' }
            $waiverNote = "Waiver ($($r.WaiverStatus), exp $we): $wj"
        } elseif ($r.PSObject.Properties['Justification'] -and -not [string]::IsNullOrWhiteSpace([string]$r.Justification)) {
            $waiverNote = "Justification: $($r.Justification)"
        }
        $actionNote = if ($r.PSObject.Properties['ActionTaken'] -and $r.ActionTaken) { [string]$r.ActionTaken } elseif ($r.AutoRemediable) { "Auto ($impact)" } else { "Manual ($impact)" }
        $detailNote = if ($r.PSObject.Properties['Details'] -and $r.Details) { [string]$r.Details } else { [string]$r.RemediationHint }
        $driftBadge = ''
        if ($r.PSObject.Properties['DriftState'] -and $r.DriftState -notin @('', 'Baseline', 'Unchanged')) {
            $driftBadge = "<div class='sub'>Drift: <strong>$(ConvertTo-SafeHtml $r.DriftState)</strong></div>"
        }

        [void]$techRowsHtml.AppendLine("<tr data-status='$(ConvertTo-SafeHtml $st)' data-sub='$(ConvertTo-SafeHtml $r.SubscriptionName)' data-area='$(ConvertTo-SafeHtml $r.Area)' data-sev='$(ConvertTo-SafeHtml $r.Severity)' data-api='$(ConvertTo-SafeHtml $apiSurf)'>")
        [void]$techRowsHtml.AppendLine("  <td class='mono'>$(ConvertTo-SafeHtml $r.ControlId)<div class='sub'>$(ConvertTo-SafeHtml $apiSurf)</div></td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $r.SubscriptionName)</td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $r.Area)</td>")
        [void]$techRowsHtml.AppendLine("  <td><span class='sev $sevCls'>$(ConvertTo-SafeHtml $r.Severity)</span></td>")
        [void]$techRowsHtml.AppendLine("  <td><strong>$(ConvertTo-SafeHtml $r.ResourceName)</strong><div class='sub'>$(ConvertTo-SafeHtml $r.ControlName)</div><div class='sub'>RG: $(ConvertTo-SafeHtml $r.ResourceGroup) &bull; $(ConvertTo-SafeHtml $r.ResourceType)</div></td>")
        [void]$techRowsHtml.AppendLine("  <td><span class='badge $stCls'>$(ConvertTo-SafeHtml $st)</span>$driftBadge</td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $obsVal)</td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $r.ExpectedValue)</td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'><span class='rem-tag'>$(ConvertTo-SafeHtml $actionNote)</span><div class='sub'>$(ConvertTo-SafeHtml $detailNote)</div>$(if ($waiverNote) { "<div class='sub accept'>$(ConvertTo-SafeHtml $waiverNote)</div>" })</td>")
        [void]$techRowsHtml.AppendLine("</tr>")
    }

    $mdcTabButtonHtml = ''
    $mdcPanelHtml = ''
    if ($null -ne $DefenderInsights -and @($DefenderInsights).Count -gt 0) {
        $mdcTabButtonHtml = '<button class="tab-btn" data-tab="mdcTab">Defender for Cloud</button>'
        $mdcSb = New-Object System.Text.StringBuilder
        foreach ($di in @($DefenderInsights)) {
            $subHdr = "<h2>$(ConvertTo-SafeHtml $di.SubscriptionName) <span class='sub mono'>$(ConvertTo-SafeHtml $di.SubscriptionId)</span></h2>"
            if ($di.Status -eq 'NotApplicable') {
                [void]$mdcSb.AppendLine("<section class='card'>$subHdr<p><span class='badge badge-na'>Not Applicable</span> &nbsp; Microsoft Defender for Cloud is not enabled for this subscription (no Defender plans, secure score, recommendations or alerts).</p></section>")
                continue
            }
            if ($di.Status -eq 'Error') {
                [void]$mdcSb.AppendLine("<section class='card'>$subHdr<p><span class='badge badge-fail'>Error</span> &nbsp; $(ConvertTo-SafeHtml $di.StatusDetail)</p></section>")
                continue
            }

            $ss = $di.SecureScore
            if ($ss.Available) {
                $ssCol = if ($ss.Percentage -ge 80) { '#107c10' } elseif ($ss.Percentage -ge 50) { '#ca5010' } else { '#a4262c' }
                $ssKpi = "<div class='kpi'><div class='lbl'>Secure Score</div><div class='val' style='color:$ssCol'>$($ss.Percentage)%</div><div class='sub'>$($ss.Current) of $($ss.Max) points</div></div>"
            } else {
                $ssKpi = "<div class='kpi'><div class='lbl'>Secure Score</div><div class='val muted'>Not Applicable</div><div class='sub'>No secure score available</div></div>"
            }
            $rs = $di.RecommendationSummary
            $als = $di.AlertSummary
            $recKpi = if ($rs) { "<div class='kpi'><div class='lbl'>Open Recommendations</div><div class='val fail'>$($rs.Unhealthy)</div><div class='sub'>$($rs.High) High &bull; $($rs.Medium) Medium &bull; $($rs.Low) Low &bull; $($rs.UnhealthyResources) resources</div></div>" } else { "<div class='kpi'><div class='lbl'>Open Recommendations</div><div class='val muted'>n/a</div></div>" }
            $alKpi = if ($als) { "<div class='kpi'><div class='lbl'>Security Alerts ($($als.LookbackDays) days)</div><div class='val fail'>$($als.Total)</div><div class='sub'>$($als.Active) Active &bull; $($als.High) High &bull; $($als.Medium) Medium &bull; $($als.Low) Low</div></div>" } else { "<div class='kpi'><div class='lbl'>Security Alerts</div><div class='val muted'>n/a</div></div>" }
            $plansTxt = if (@($di.EnabledPlans).Count -gt 0) { (@($di.EnabledPlans) -join ', ') } else { 'None (free tier)' }

            [void]$mdcSb.AppendLine("<section class='card'>$subHdr<p class='desc'>Defender plans on Standard tier: $(ConvertTo-SafeHtml $plansTxt)</p>")
            if ($di.StatusDetail) { [void]$mdcSb.AppendLine("<p class='small warn'>$(ConvertTo-SafeHtml $di.StatusDetail)</p>") }
            [void]$mdcSb.AppendLine("<div class='kpi-grid'>$ssKpi$recKpi$alKpi</div>")

            # Secure score controls
            [void]$mdcSb.AppendLine("<h3>Secure Score by Control</h3>")
            if (@($di.SecureScoreControls).Count -eq 0) {
                [void]$mdcSb.AppendLine("<p class='muted small'>Not Applicable - no secure score control data.</p>")
            } else {
                [void]$mdcSb.AppendLine("<div class='table-scroll'><table><thead><tr><th>Control</th><th class='num'>Score</th><th class='num'>Max</th><th class='num'>Potential +</th><th class='num'>Unhealthy</th><th class='num'>Healthy</th></tr></thead><tbody>")
                foreach ($c in @($di.SecureScoreControls)) {
                    [void]$mdcSb.AppendLine("<tr><td>$(ConvertTo-SafeHtml $c.Control)</td><td class='num'>$($c.CurrentScore)</td><td class='num'>$($c.MaxScore)</td><td class='num warn'>$($c.PotentialIncrease)</td><td class='num fail'>$($c.UnhealthyResources)</td><td class='num ok'>$($c.HealthyResources)</td></tr>")
                }
                [void]$mdcSb.AppendLine("</tbody></table></div>")
            }

            # Recommendations
            [void]$mdcSb.AppendLine("<h3>Recommendations (unhealthy)</h3>")
            if (@($di.Recommendations).Count -eq 0) {
                $recMsg = if ($rs -and $rs.Definitions -gt 0) { 'No open recommendations - all assessed resources are healthy.' } else { 'Not Applicable - no Defender for Cloud assessments found.' }
                [void]$mdcSb.AppendLine("<p class='muted small'>$recMsg</p>")
            } else {
                [void]$mdcSb.AppendLine("<div class='table-scroll'><table><thead><tr><th>Severity</th><th>Recommendation</th><th class='num'>Unhealthy</th><th class='num'>Healthy</th><th>Affected resources (sample)</th></tr></thead><tbody>")
                foreach ($rec in @($di.Recommendations)) {
                    $sCls = switch ($rec.Severity) { 'High' { 'sev-high' } 'Medium' { 'sev-med' } default { 'sev-low' } }
                    $names = (@($rec.AffectedResources | Select-Object -First 5 | ForEach-Object { ([string]$_ -split '/')[-1] }) -join ', ')
                    if ($rec.UnhealthyResources -gt 5) { $names += " (+$($rec.UnhealthyResources - 5) more)" }
                    [void]$mdcSb.AppendLine("<tr><td><span class='sev $sCls'>$(ConvertTo-SafeHtml $rec.Severity)</span></td><td>$(ConvertTo-SafeHtml $rec.Recommendation)<div class='sub mono'>$(ConvertTo-SafeHtml $rec.RecommendationId)</div></td><td class='num fail'>$($rec.UnhealthyResources)</td><td class='num ok'>$($rec.HealthyResources)</td><td class='small'>$(ConvertTo-SafeHtml $names)</td></tr>")
                }
                [void]$mdcSb.AppendLine("</tbody></table></div>")
            }

            # Alerts
            [void]$mdcSb.AppendLine("<h3>Security Alerts (last $($di.AlertSummary.LookbackDays) days)</h3>")
            if (@($di.Alerts).Count -eq 0) {
                [void]$mdcSb.AppendLine("<p class='muted small'>No security alerts in the lookback window.</p>")
            } else {
                [void]$mdcSb.AppendLine("<div class='table-scroll'><table><thead><tr><th>Severity</th><th>Alert</th><th>Status</th><th>Generated (UTC)</th><th>Affected entity</th><th>Product</th></tr></thead><tbody>")
                foreach ($al in @($di.Alerts)) {
                    $sCls = switch ($al.Severity) { 'High' { 'sev-high' } 'Medium' { 'sev-med' } default { 'sev-low' } }
                    $stCls2 = if ($al.Status -ieq 'Active') { 'badge-fail' } else { 'badge-na' }
                    [void]$mdcSb.AppendLine("<tr><td><span class='sev $sCls'>$(ConvertTo-SafeHtml $al.Severity)</span></td><td>$(ConvertTo-SafeHtml $al.Alert)<div class='sub'>$(ConvertTo-SafeHtml $al.Intent)</div></td><td><span class='badge $stCls2'>$(ConvertTo-SafeHtml $al.Status)</span></td><td class='small'>$(ConvertTo-SafeHtml $al.TimeGeneratedUtc)</td><td class='small'>$(ConvertTo-SafeHtml $al.CompromisedEntity)</td><td class='small'>$(ConvertTo-SafeHtml $al.Product)</td></tr>")
                }
                [void]$mdcSb.AppendLine("</tbody></table></div>")
            }
            [void]$mdcSb.AppendLine("</section>")
        }
        $mdcPanelHtml = @"
  <div id="mdcTab" class="tab-panel">
    <div class="formula-box">Microsoft Defender for Cloud data is informational and read-only. It is <strong>not</strong> included in the compliance scores above.</div>
    $($mdcSb.ToString())
  </div>
"@
    }

    $titleText = if ($ReportMode -eq 'Review') { "$($Metadata.ProfileName) (v$($Metadata.ProfileVersion))" } else { "$($Metadata.BaselineName) (v$($Metadata.BaselineVersion))" }
    $modeLabel = if ($ReportMode -eq 'Review') {
        if ($Metadata.PSObject.Properties['WhatIfMode'] -and $Metadata.WhatIfMode) { 'REVIEW DRY-RUN (-WhatIf)' } else { 'INTERACTIVE REMEDIATION &amp; RISK REVIEW' }
    } else {
        'CUSTOM BASELINE AUDIT (v2.0)'
    }
    $headerAccent = if ($ReportMode -eq 'Review' -and -not ($Metadata.PSObject.Properties['WhatIfMode'] -and $Metadata.WhatIfMode)) { '#107c10' } else { '#0078d4' }
    $rawColor = if ($Summary.RawComplianceScore -ge 80) { '#107c10' } elseif ($Summary.RawComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
    $effColor = if ($Summary.EffectiveComplianceScore -ge 80) { '#107c10' } elseif ($Summary.EffectiveComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
    $remediatedTotal = $Summary.RemediatedVerified + $Summary.RemediatedPendingVerification + $Summary.WhatIfPlanned
    $failingTotal = $Summary.NonCompliant + $Summary.ManualActionRequired + $Summary.RemediationVerificationFailed + $Summary.Failed
    $waivedTotal = $Summary.RiskAccepted + $Summary.FalsePositive
    $nonScoredTotal = $Summary.NotApplicable + $Summary.Manual + $Summary.Errors + $Summary.Unreviewed

    $waiverBanner = ''
    if ($null -ne $WaiversApplied) {
        $waiverBanner = " &nbsp;|&nbsp; Waivers: $($WaiversApplied.ActiveApplied) active, $($WaiversApplied.ExpiredFound) expired"
    }

    $generatedStamp = if ($Metadata.PSObject.Properties['GeneratedUtc']) { [string]$Metadata.GeneratedUtc } else { [string]$Metadata.ExecutedUtc }
    $subCount = @($Summary.BySubscription).Count
    $scopeText = if ($subCount -gt 1) { "$subCount subscriptions" } elseif ($subCount -eq 1) { "$($Summary.BySubscription[0].SubscriptionName) ($($Summary.BySubscription[0].SubscriptionId))" } else { 'N/A' }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>$(ConvertTo-SafeHtml $titleText)</title>
<style>
  :root { --navy:#0f2b5b; --blue:#0078d4; --bg:#f5f7fa; --card:#ffffff; --border:#d8dee6; --text:#242424; --muted:#5f6368; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:'Segoe UI',system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); font-size:13px; line-height:1.45; }
  header { background:var(--navy); color:#fff; padding:18px 26px; border-bottom:4px solid $headerAccent; }
  header h1 { margin:0 0 4px 0; font-size:20px; font-weight:600; }
  header .mode { display:inline-block; background:$headerAccent; color:#fff; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:700; margin-left:8px; vertical-align:middle; }
  header .meta { color:#d2e3f8; font-size:12px; margin-top:4px; }
  .tabs { background:#fff; border-bottom:1px solid var(--border); padding:0 26px; display:flex; gap:4px; }
  .tab-btn { border:none; background:none; padding:12px 18px; font-size:13px; font-weight:600; color:var(--muted); cursor:pointer; border-bottom:3px solid transparent; }
  .tab-btn.active { color:var(--navy); border-bottom-color:var(--blue); }
  main { max-width:1520px; margin:18px auto; padding:0 20px 44px; }
  .tab-panel { display:none; }
  .tab-panel.active { display:block; }
  .kpi-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(165px,1fr)); gap:12px; margin-bottom:16px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:6px; padding:14px 16px; }
  .kpi .lbl { font-size:11px; text-transform:uppercase; letter-spacing:.4px; color:var(--muted); }
  .kpi .val { font-size:24px; font-weight:700; margin-top:4px; }
  .kpi .sub { font-size:11px; color:var(--muted); margin-top:3px; }
  .formula-box { background:#eef4fb; border:1px solid #c7dcf5; border-radius:6px; padding:10px 14px; margin-bottom:16px; font-size:12px; color:#0f2b5b; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:6px; padding:16px 18px; margin-bottom:16px; }
  .card h2 { margin:0 0 8px 0; font-size:15px; color:var(--navy); }
  .card p.desc { margin:0 0 12px 0; color:var(--muted); font-size:12px; }
  .two-col { display:grid; grid-template-columns:2fr 1fr; gap:16px; }
  @media (max-width: 960px) { .two-col { grid-template-columns:1fr; } }
  .mini-grid { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; }
  .mini { padding:5px 10px; border-radius:4px; border:1px solid var(--border); background:#fafbfd; font-size:12px; }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid #e8ecf1; vertical-align:top; }
  th { background:#f0f4f9; color:var(--navy); font-weight:600; font-size:12px; position:sticky; top:0; }
  tr:hover td { background:#fafcff; }
  .num { text-align:right; font-variant-numeric:tabular-nums; }
  .ok { color:#107c10; } .fail { color:#a4262c; } .warn { color:#9d5d00; } .info { color:#0078d4; } .accept { color:#5c2d91; } .muted { color:var(--muted); }
  .mono { font-family:Consolas,monospace; font-weight:600; color:var(--navy); white-space:nowrap; }
  .small { font-size:12px; }
  .sub { font-size:11px; color:var(--muted); margin-top:2px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:12px; font-size:11px; font-weight:600; white-space:nowrap; }
  .badge-ok { background:#dff6dd; color:#107c10; }
  .badge-info { background:#e6f2fb; color:#005a9e; }
  .badge-warn { background:#fff4ce; color:#8a5200; }
  .badge-fail { background:#fde7e9; color:#a4262c; }
  .badge-accept { background:#efe7f8; color:#5c2d91; }
  .badge-fp { background:#e0f2f1; color:#00695c; }
  .badge-na { background:#edf1f5; color:#5f6368; }
  .sev { display:inline-block; padding:2px 6px; border-radius:4px; font-size:11px; font-weight:600; }
  .sev-high { background:#fde7e9; color:#a4262c; }
  .sev-med { background:#fff4ce; color:#8a5200; }
  .sev-low { background:#e6f2fb; color:#005a9e; }
  .rem-tag { display:inline-block; padding:1px 6px; border-radius:4px; background:#eef4fb; color:#0f2b5b; font-size:11px; font-weight:600; }
  .bar-cell { width:205px; }
  .bar-wrap { display:inline-block; width:130px; height:10px; background:#e8ecf1; border-radius:5px; overflow:hidden; vertical-align:middle; margin-right:8px; }
  .bar-fill { height:100%; }
  .bar-lbl { font-weight:600; font-size:12px; }
  .controls { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:12px; }
  .controls button { border:1px solid var(--border); background:#fff; padding:5px 11px; border-radius:4px; cursor:pointer; font-size:12px; }
  .controls button.active { background:var(--blue); color:#fff; border-color:var(--blue); }
  .controls select, .controls input { border:1px solid var(--border); border-radius:4px; padding:6px 10px; font-size:12px; }
  .controls input { min-width:220px; }
  .table-scroll { overflow-x:auto; }
  h3 { margin:16px 0 6px 0; font-size:13px; color:var(--navy); }
</style>
</head>
<body>
<header>
  <h1>$(ConvertTo-SafeHtml $titleText) <span class="mode">$modeLabel</span></h1>
  <div class="meta">Scope: <strong>$(ConvertTo-SafeHtml $scopeText)</strong> &nbsp;|&nbsp; Executed By: $(ConvertTo-SafeHtml $Metadata.ExecutedBy) &nbsp;|&nbsp; Generated: $(ConvertTo-SafeHtml $generatedStamp)$waiverBanner</div>
</header>
<nav class="tabs">
  <button class="tab-btn active" data-tab="execTab">Executive Summary</button>
  <button class="tab-btn" data-tab="techTab">Technical Deep-Dive ($($arr.Count))</button>
  $mdcTabButtonHtml
</nav>
<main>
  <div id="execTab" class="tab-panel active">
    <section class="kpi-grid">
      <div class="kpi"><div class="lbl">Raw Technical Score</div><div class="val" style="color:$rawColor">$($Summary.RawComplianceScore)%</div><div class="sub">$($Summary.Compliant + $remediatedTotal) of $($Summary.Evaluated) evaluated</div></div>
      <div class="kpi"><div class="lbl">Effective Score (Waiver-Adjusted)</div><div class="val" style="color:$effColor">$($Summary.EffectiveComplianceScore)%</div><div class="sub">Includes $waivedTotal Risk Accepted / FP</div></div>
      <div class="kpi"><div class="lbl">Compliant / Remediated</div><div class="val ok">$($Summary.Compliant + $remediatedTotal)</div><div class="sub">$($Summary.Compliant) Compliant &bull; $remediatedTotal Remediated</div></div>
      <div class="kpi"><div class="lbl">Open Non-Compliant</div><div class="val fail">$failingTotal</div><div class="sub">$($Summary.NonCompliant) Open &bull; $($Summary.ManualActionRequired) Manual Action &bull; $($Summary.Failed + $Summary.RemediationVerificationFailed) Failed</div></div>
      <div class="kpi"><div class="lbl">Waived (Accepted / FP)</div><div class="val accept">$waivedTotal</div><div class="sub">$($Summary.RiskAccepted) Risk Accepted &bull; $($Summary.FalsePositive) FP &bull; $($Summary.ExpiredWaivers) Expired</div></div>
      <div class="kpi"><div class="lbl">Non-Scored Visibility</div><div class="val muted">$nonScoredTotal</div><div class="sub">$($Summary.NotApplicable) N/A &bull; $($Summary.Manual) Manual &bull; $($Summary.Errors) Errors &bull; $($Summary.Unreviewed) Unreviewed</div></div>
    </section>

    <div class="formula-box">
      <strong>Score Formulas:</strong>
      Raw = <code>$(ConvertTo-SafeHtml $Summary.ScoreFormulas.Raw)</code> &nbsp;|&nbsp;
      Effective = <code>$(ConvertTo-SafeHtml $Summary.ScoreFormulas.Effective)</code>
    </div>

    $driftSectionHtml
    $reviewSectionsHtml

    <section class="card">
      <h2>Compliance by Subscription ($subCount)</h2>
      <div class="table-scroll">
        <table>
          <thead><tr><th>Subscription</th><th class="num">Compliant</th><th class="num">Remediated</th><th class="num">Waived</th><th class="num">Non-Compliant</th><th class="num">N/A</th><th class="num">Manual / Err</th><th class="num">Raw %</th><th class="num">Effective %</th></tr></thead>
          <tbody>$($subRowsHtml.ToString())</tbody>
        </table>
      </div>
    </section>

    <div class="two-col">
      <section class="card">
        <h2>Compliance by Security Area</h2>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Area</th><th class="num">Pass</th><th class="num">Waived</th><th class="num">Fail</th><th class="num">N/A</th><th class="num">Manual / Err</th><th class="num">Raw %</th><th>Effective Score</th></tr></thead>
            <tbody>$($areaRowsHtml.ToString())</tbody>
          </table>
        </div>
      </section>
      <section class="card">
        <h2>Severity Breakdown</h2>
        <table>
          <thead><tr><th>Severity</th><th class="num">Total</th><th class="num">Pass</th><th class="num">Waived</th><th class="num">Open Fail</th></tr></thead>
          <tbody>$($sevRowsHtml.ToString())</tbody>
        </table>
      </section>
    </div>
  </div>

  <div id="techTab" class="tab-panel">
    <section class="card">
      <h2>Technical Findings Explorer</h2>
      <div class="controls">
        <button class="active" data-filter="ALL">All ($($arr.Count))</button>
        <button data-filter="FAILING">Open Failing ($failingTotal)</button>
        <button data-filter="PASSING">Compliant/Remediated ($($Summary.Compliant + $remediatedTotal))</button>
        <button data-filter="WAIVED">Risk Accepted / FP ($waivedTotal)</button>
        <button data-filter="NONSCORED">N/A / Manual / Error ($nonScoredTotal)</button>
        <select id="subFilter"><option value="ALL">All Subscriptions</option>$($subFilterOpts.ToString())</select>
        <select id="areaFilter"><option value="ALL">All Areas</option>$($areaFilterOpts.ToString())</select>
        <select id="sevFilter"><option value="ALL">All Severities</option><option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option></select>
        <select id="apiFilter"><option value="ALL">All API Surfaces</option>$($apiFilterOpts.ToString())</select>
        <input id="searchBox" type="text" placeholder="Search control ID, resource, RG, justification..." />
      </div>
      <div class="table-scroll">
        <table id="techTable">
          <thead>
            <tr>
              <th>Control / API</th><th>Subscription</th><th>Area</th><th>Severity</th>
              <th>Resource &amp; Check</th><th>Status</th><th>Observed Value</th>
              <th>Expected Value</th><th>Remediation / Waiver Details</th>
            </tr>
          </thead>
          <tbody>$($techRowsHtml.ToString())</tbody>
        </table>
      </div>
    </section>
  </div>
$mdcPanelHtml
</main>
<script>
(function(){
  var tabBtns = document.querySelectorAll('.tab-btn');
  var panels = document.querySelectorAll('.tab-panel');
  for (var t = 0; t < tabBtns.length; t++) {
    tabBtns[t].addEventListener('click', function(){
      for (var k = 0; k < tabBtns.length; k++) tabBtns[k].classList.remove('active');
      for (var p = 0; p < panels.length; p++) panels[p].classList.remove('active');
      this.classList.add('active');
      var target = document.getElementById(this.getAttribute('data-tab'));
      if (target) target.classList.add('active');
    });
  }

  var statusBucket = 'ALL';
  var filterBtns = document.querySelectorAll('.controls button');
  var subSel = document.getElementById('subFilter');
  var areaSel = document.getElementById('areaFilter');
  var sevSel = document.getElementById('sevFilter');
  var apiSel = document.getElementById('apiFilter');
  var searchBox = document.getElementById('searchBox');
  var rows = document.querySelectorAll('#techTable tbody tr');

  var failingSet = { NonCompliant:1, ManualActionRequired:1, RemediationVerificationFailed:1, Failed:1 };
  var passingSet = { Compliant:1, RemediatedVerified:1, RemediatedPendingVerification:1, Remediated:1, WhatIf:1 };
  var waivedSet  = { RiskAccepted:1, FalsePositive:1 };
  var nonScoredSet = { NotApplicable:1, Manual:1, Error:1, Unreviewed:1 };

  function matchBucket(st){
    if (statusBucket === 'ALL') return true;
    if (statusBucket === 'FAILING') return !!failingSet[st];
    if (statusBucket === 'PASSING') return !!passingSet[st];
    if (statusBucket === 'WAIVED') return !!waivedSet[st];
    if (statusBucket === 'NONSCORED') return !!nonScoredSet[st];
    return st === statusBucket;
  }

  function applyFilters(){
    var sVal = subSel.value;
    var aVal = areaSel.value;
    var vVal = sevSel.value;
    var pVal = apiSel.value;
    var q = (searchBox.value || '').toLowerCase();
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      var ok = matchBucket(r.getAttribute('data-status')) &&
               (sVal === 'ALL' || r.getAttribute('data-sub') === sVal) &&
               (aVal === 'ALL' || r.getAttribute('data-area') === aVal) &&
               (vVal === 'ALL' || r.getAttribute('data-sev') === vVal) &&
               (pVal === 'ALL' || r.getAttribute('data-api') === pVal) &&
               (!q || r.textContent.toLowerCase().indexOf(q) !== -1);
      r.style.display = ok ? '' : 'none';
    }
  }

  for (var b = 0; b < filterBtns.length; b++) {
    filterBtns[b].addEventListener('click', function(){
      for (var k = 0; k < filterBtns.length; k++) filterBtns[k].classList.remove('active');
      this.classList.add('active');
      statusBucket = this.getAttribute('data-filter');
      applyFilters();
    });
  }
  subSel.addEventListener('change', applyFilters);
  areaSel.addEventListener('change', applyFilters);
  sevSel.addEventListener('change', applyFilters);
  apiSel.addEventListener('change', applyFilters);
  searchBox.addEventListener('input', applyFilters);
})();
</script>
</body>
</html>
"@

    Export-Utf8NoBomFile -Path $OutputPath -Content $html
}
# --- END EMBEDDED: lib\HtmlReporter.ps1 ---

# --- BEGIN EMBEDDED: lib\DefenderInsights.ps1 ---
<#
    Microsoft Defender for Cloud (MDC) insights: secure score, recommendations and security alerts.
    Pure REST (Azure Resource Graph + ARM) - no PowerShell modules. Read-only, informational: these results are
    reported in their own section and never change the baseline compliance score.
#>

function ConvertTo-InsightSeverityRank {
    param([string]$Severity)
    switch -Regex ($Severity) {
        '^High$'          { return 0 }
        '^Medium$'        { return 1 }
        '^Low$'           { return 2 }
        '^Informational$' { return 3 }
        default           { return 4 }
    }
}

function Invoke-InsightArgQuery {
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][string]$SubscriptionId)
    # Invoke-ArgQuery returns the row array as a single object; emit the rows individually so @() flattens it.
    $rows = Invoke-ArgQuery -Query $Query -SubscriptionId $SubscriptionId
    foreach ($row in $rows) { $row }
}

function Get-DefenderInsight {
    <#
    .SYNOPSIS
        Collects Defender for Cloud secure score, recommendations and alerts for one subscription.
    .DESCRIPTION
        Status is 'Active' when Defender for Cloud is in use (any Defender plan on Standard tier, or a secure score,
        recommendations or alerts exist), 'NotApplicable' when none of these exist, and 'Error' when nothing could be read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [string]$SubscriptionName = '',
        [ValidateRange(1, 90)][int]$AlertLookbackDays = 30,
        [ValidateRange(1, 5000)][int]$MaxAlerts = 500,
        [ValidateRange(1, 100)][int]$MaxAffectedResources = 25
    )

    $problems = New-Object System.Collections.Generic.List[string]
    $subLiteral = $SubscriptionId

    # 1. Defender plans (pricings)
    $plansOk = $false
    $enabledPlans = @()
    try {
        $pricings = $null
        try {
            $pricings = Invoke-ArmRestGet -Path "/subscriptions/$SubscriptionId/providers/Microsoft.Security/pricings?api-version=2024-01-01" -Paginate
        } catch {
            $pricings = Invoke-ArmRestGet -Path "/subscriptions/$SubscriptionId/providers/Microsoft.Security/pricings?api-version=2023-01-01" -Paginate
        }
        $plansOk = $true
        $enabledPlans = @($pricings | Where-Object {
            $_.properties -and $_.properties.pricingTier -ieq 'Standard' -and $_.properties.deprecated -ne $true
        } | ForEach-Object { [string]$_.name } | Sort-Object)
    } catch {
        $problems.Add("Defender plans: $($_.Exception.Message)")
    }

    # 2. Secure score (overall + per control)
    $score = [PSCustomObject]@{ Available = $false; Current = $null; Max = $null; Percentage = $null }
    $scoreControls = @()
    try {
        $rows = @(Invoke-InsightArgQuery -SubscriptionId $subLiteral -Query @"
securityresources
| where type == 'microsoft.security/securescores'
| project name, current = todouble(properties.score.current), maxScore = todouble(properties.score.max), pct = todouble(properties.score.percentage)
"@)
        $overall = @($rows | Where-Object { $_.name -eq 'ascScore' }) | Select-Object -First 1
        if (-not $overall) { $overall = $rows | Select-Object -First 1 }
        if ($overall -and $null -ne $overall.maxScore -and [double]$overall.maxScore -gt 0) {
            $pct = if ($null -ne $overall.pct) { [math]::Round([double]$overall.pct * 100, 1) } else { [math]::Round(([double]$overall.current / [double]$overall.maxScore) * 100, 1) }
            $score = [PSCustomObject]@{
                Available  = $true
                Current    = [math]::Round([double]$overall.current, 2)
                Max        = [math]::Round([double]$overall.maxScore, 2)
                Percentage = $pct
            }
        }
    } catch {
        $problems.Add("Secure score: $($_.Exception.Message)")
    }
    if ($score.Available) {
        try {
            $ctrlRows = @(Invoke-InsightArgQuery -SubscriptionId $subLiteral -Query @"
securityresources
| where type == 'microsoft.security/securescores/securescorecontrols'
| project name, displayName = tostring(properties.displayName), current = todouble(properties.score.current), maxScore = todouble(properties.score.max),
          unhealthy = toint(properties.unhealthyResourceCount), healthy = toint(properties.healthyResourceCount), notApplicable = toint(properties.notApplicableResourceCount)
"@)
            $scoreControls = @($ctrlRows | Where-Object { $_.displayName } | ForEach-Object {
                $mx = if ($null -ne $_.maxScore) { [double]$_.maxScore } else { 0.0 }
                $cu = if ($null -ne $_.current) { [double]$_.current } else { 0.0 }
                [PSCustomObject]@{
                    Control             = [string]$_.displayName
                    CurrentScore        = [math]::Round($cu, 2)
                    MaxScore            = [math]::Round($mx, 2)
                    PotentialIncrease   = [math]::Round(($mx - $cu), 2)
                    UnhealthyResources  = [int]$_.unhealthy
                    HealthyResources    = [int]$_.healthy
                    NotApplicableResources = [int]$_.notApplicable
                }
            } | Sort-Object -Property @{ Expression = 'PotentialIncrease'; Descending = $true }, Control)
        } catch {
            $problems.Add("Secure score controls: $($_.Exception.Message)")
        }
    }

    # 3. Recommendations (assessments), aggregated per recommendation
    $recs = @()
    $recsOk = $false
    $recSummary = [PSCustomObject]@{ Definitions = 0; Unhealthy = 0; Healthy = 0; NotApplicable = 0; UnhealthyResources = 0; High = 0; Medium = 0; Low = 0 }
    try {
        $rows = @(Invoke-InsightArgQuery -SubscriptionId $subLiteral -Query @"
securityresources
| where type == 'microsoft.security/assessments'
| extend statusCode = tostring(properties.status.code),
         displayName = tostring(coalesce(properties.displayName, properties.metadata.displayName, name)),
         severity = tostring(properties.metadata.severity),
         assessmentType = tostring(properties.metadata.assessmentType),
         resId = tostring(coalesce(properties.resourceDetails.Id, properties.resourceDetails.id))
| summarize unhealthy = countif(statusCode == 'Unhealthy'),
            healthy = countif(statusCode == 'Healthy'),
            notApplicable = countif(statusCode == 'NotApplicable'),
            affected = make_set_if(resId, statusCode == 'Unhealthy', $MaxAffectedResources)
  by name, displayName, severity, assessmentType
"@)
        $recsOk = $true
        $recSummary.Definitions = $rows.Count
        $recList = New-Object System.Collections.Generic.List[object]
        foreach ($r in $rows) {
            $u = [int]$r.unhealthy
            $recSummary.Healthy += [int]$r.healthy
            $recSummary.NotApplicable += [int]$r.notApplicable
            if ($u -le 0) { continue }
            $recSummary.Unhealthy++
            $recSummary.UnhealthyResources += $u
            switch -Regex ([string]$r.severity) { '^High$' { $recSummary.High++ } '^Medium$' { $recSummary.Medium++ } '^Low$' { $recSummary.Low++ } }
            $recList.Add([PSCustomObject]@{
                RecommendationId   = [string]$r.name
                Recommendation     = [string]$r.displayName
                Severity           = if ($r.severity) { [string]$r.severity } else { 'Unknown' }
                AssessmentType     = [string]$r.assessmentType
                UnhealthyResources = $u
                HealthyResources   = [int]$r.healthy
                NotApplicableResources = [int]$r.notApplicable
                AffectedResources  = @($r.affected | Where-Object { $_ })
            })
        }
        $recs = @($recList | Sort-Object -Property @{ Expression = { ConvertTo-InsightSeverityRank $_.Severity } }, @{ Expression = 'UnhealthyResources'; Descending = $true }, Recommendation)
    } catch {
        $problems.Add("Recommendations: $($_.Exception.Message)")
    }

    # 4. Security alerts
    $alerts = @()
    $alertsOk = $false
    $alertSummary = [PSCustomObject]@{ LookbackDays = $AlertLookbackDays; Total = 0; Active = 0; High = 0; Medium = 0; Low = 0; Informational = 0 }
    try {
        $rows = @(Invoke-InsightArgQuery -SubscriptionId $subLiteral -Query @"
securityresources
| where type == 'microsoft.security/locations/alerts'
| extend p = properties
| extend generated = coalesce(todatetime(p.TimeGeneratedUtc), todatetime(p.timeGeneratedUtc), todatetime(p.StartTimeUtc), todatetime(p.startTimeUtc))
| where generated >= ago(${AlertLookbackDays}d)
| project name, alertName = tostring(coalesce(p.AlertDisplayName, p.alertDisplayName)), severity = tostring(coalesce(p.Severity, p.severity)),
          status = tostring(coalesce(p.Status, p.status)), generated = tostring(generated),
          compromised = tostring(coalesce(p.CompromisedEntity, p.compromisedEntity)), product = tostring(coalesce(p.ProductName, p.productName)),
          intent = tostring(coalesce(p.Intent, p.intent)), alertType = tostring(coalesce(p.AlertType, p.alertType)),
          description = tostring(coalesce(p.Description, p.description))
| order by generated desc
| take $MaxAlerts
"@)
        $alertsOk = $true
        $alerts = @($rows | ForEach-Object {
            [PSCustomObject]@{
                AlertId           = [string]$_.name
                Alert             = [string]$_.alertName
                Severity          = [string]$_.severity
                Status            = [string]$_.status
                TimeGeneratedUtc  = [string]$_.generated
                CompromisedEntity = [string]$_.compromised
                Product           = [string]$_.product
                Intent            = [string]$_.intent
                AlertType         = [string]$_.alertType
                Description       = [string]$_.description
            }
        })
        $alertSummary.Total = $alerts.Count
        $alertSummary.Active = @($alerts | Where-Object { $_.Status -ieq 'Active' }).Count
        $alertSummary.High = @($alerts | Where-Object { $_.Severity -ieq 'High' }).Count
        $alertSummary.Medium = @($alerts | Where-Object { $_.Severity -ieq 'Medium' }).Count
        $alertSummary.Low = @($alerts | Where-Object { $_.Severity -ieq 'Low' }).Count
        $alertSummary.Informational = @($alerts | Where-Object { $_.Severity -ieq 'Informational' }).Count
    } catch {
        $problems.Add("Alerts: $($_.Exception.Message)")
    }

    # 5. Applicability
    $hasData = $score.Available -or ($recSummary.Definitions -gt 0) -or ($alertSummary.Total -gt 0)
    $anyQueryWorked = $plansOk -or $recsOk -or $alertsOk -or $score.Available
    if ($enabledPlans.Count -gt 0 -or $hasData) {
        $status = 'Active'
        $tier = if ($enabledPlans.Count -gt 0) { "Defender plans enabled ($($enabledPlans.Count))" } else { 'Free tier (foundational posture only)' }
        $detail = if ($problems.Count -gt 0) { "Partial data: $($problems -join ' | ')" } else { '' }
    } elseif ($anyQueryWorked) {
        $status = 'NotApplicable'
        $tier = 'Not enabled'
        $detail = 'Microsoft Defender for Cloud is not enabled for this subscription (no Defender plans, secure score, recommendations or alerts).'
    } else {
        $status = 'Error'
        $tier = 'Unknown'
        $detail = "Could not read Defender for Cloud data. $($problems -join ' | ')"
    }

    return [PSCustomObject]@{
        SubscriptionId        = $SubscriptionId
        SubscriptionName      = $SubscriptionName
        Status                = $status
        Tier                  = $tier
        StatusDetail          = $detail
        EnabledPlans          = @($enabledPlans)
        SecureScore           = $score
        SecureScoreControls   = @($scoreControls)
        RecommendationSummary = $recSummary
        Recommendations       = @($recs)
        AlertSummary          = $alertSummary
        Alerts                = @($alerts)
    }
}
# --- END EMBEDDED: lib\DefenderInsights.ps1 ---

# --- BEGIN EMBEDDED: checks\01-AccessIdentity.ps1 ---
function Invoke-AccessIdentityCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Access & Identity'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $ownerRoleGuid = '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
    $contributorRoleGuid = 'b24988ac-6180-42a0-ab88-20f7382dd24c'
    $uaaRoleGuid = '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
    $rbacAdminRoleGuid = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'
    $roleNameLookup = @{
        $ownerRoleGuid       = 'Owner'
        $contributorRoleGuid = 'Contributor'
        $uaaRoleGuid         = 'User Access Administrator'
        $rbacAdminRoleGuid   = 'RBAC Administrator'
    }
    $subScope = "/subscriptions/$subId"

    $breakGlassSet = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    if ($cfg.thresholds.breakGlassPrincipalIds) {
        foreach ($bg in @($cfg.thresholds.breakGlassPrincipalIds)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$bg)) {
                [void]$breakGlassSet.Add(([string]$bg).Trim())
            }
        }
    }

    $needIam01 = Test-ControlSelected -ControlId 'IAM-01' -Area $area -Context $Context
    $needIam02 = Test-ControlSelected -ControlId 'IAM-02' -Area $area -Context $Context
    $needIam03 = Test-ControlSelected -ControlId 'IAM-03' -Area $area -Context $Context
    $needIam04 = Test-ControlSelected -ControlId 'IAM-04' -Area $area -Context $Context
    $needIam05 = Test-ControlSelected -ControlId 'IAM-05' -Area $area -Context $Context
    $needIam06 = Test-ControlSelected -ControlId 'IAM-06' -Area $area -Context $Context
    $needIam07 = Test-ControlSelected -ControlId 'IAM-07' -Area $area -Context $Context

    $roleAssignments = $null
    $roleAssignmentsErr = $null
    if ($needIam01 -or $needIam03 -or $needIam06) {
        try {
            $raPath = "/subscriptions/$subId/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()"
            $roleAssignments = Invoke-ArmRestGet -Path $raPath -Paginate
        } catch {
            $roleAssignmentsErr = $_.Exception.Message
        }
    }

    # IAM-01: Subscription Owner count with principal-type breakdown & break-glass exclusion
    if ($needIam01) {
        $minOwners = [int]$cfg.thresholds.minSubscriptionOwners
        $maxOwners = [int]$cfg.thresholds.maxSubscriptionOwners

        if ($roleAssignmentsErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-01' -Area $area -ControlName 'Subscription Owner count within baseline threshold' `
                -Severity 'High' -Status 'Error' `
                -CurrentValue "Failed to read role assignments: $roleAssignmentsErr" `
                -ExpectedValue "$minOwners-$maxOwners Owners (excluding break-glass)" `
                -RemediationHint 'Ensure the auditing identity has Reader permissions on subscription RBAC assignments.'))
        } else {
            $allOwners = @($roleAssignments | Where-Object {
                $_.properties.roleDefinitionId -and ($_.properties.roleDefinitionId -imatch "$ownerRoleGuid$")
            })

            $excludedBreakGlass = @($allOwners | Where-Object {
                $_.properties.principalId -and $breakGlassSet.Contains([string]$_.properties.principalId)
            })
            $countedOwners = @($allOwners | Where-Object {
                -not ($_.properties.principalId -and $breakGlassSet.Contains([string]$_.properties.principalId))
            })

            $userOwners  = @($countedOwners | Where-Object { $_.properties.principalType -ieq 'User' }).Count
            $groupOwners = @($countedOwners | Where-Object { $_.properties.principalType -ieq 'Group' }).Count
            $spOwners    = @($countedOwners | Where-Object { $_.properties.principalType -ieq 'ServicePrincipal' }).Count
            $otherOwners = $countedOwners.Count - ($userOwners + $groupOwners + $spOwners)
            $directCount = @($countedOwners | Where-Object { $_.properties.scope -ieq $subScope }).Count
            $inheritedCount = $countedOwners.Count - $directCount

            $totalCounted = $countedOwners.Count
            $isCompliant = ($totalCounted -ge $minOwners -and $totalCounted -le $maxOwners)

            $breakdown = "Users: $userOwners, Groups: $groupOwners, ServicePrincipals: $spOwners"
            if ($otherOwners -gt 0) { $breakdown += ", Other: $otherOwners" }
            $bgNote = if ($excludedBreakGlass.Count -gt 0) { "; excluded break-glass: $($excludedBreakGlass.Count)" } else { '' }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-01' -Area $area -ControlName 'Subscription Owner count within baseline threshold' `
                -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -CurrentValue "$totalCounted Owner(s) [$breakdown] ($directCount direct, $inheritedCount inherited$bgNote)" `
                -ExpectedValue "Between $minOwners and $maxOwners Owners (excluding break-glass)" `
                -RemediationHint 'Maintain 2-3 Owners for continuity; move excess Owners to least-privilege roles or PIM Eligible. Configure breakGlassPrincipalIds in baseline.json for emergency accounts.'))
        }
    }

    # IAM-02: No custom RBAC roles with exact or near-wildcard permissions
    if ($needIam02) {
        $disallowedPatterns = if ($cfg.thresholds.disallowedWildcardActions) {
            @($cfg.thresholds.disallowedWildcardActions | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() })
        } else {
            @('*', '*/*', '*/write', '*/delete', 'microsoft.authorization/*', 'microsoft.authorization/*/write', 'microsoft.authorization/*/delete')
        }

        try {
            $rdPath = "/subscriptions/$subId/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01&`$filter=type eq 'CustomRole'"
            $customRoles = Invoke-ArmRestGet -Path $rdPath -Paginate
            $scopedCustomRoles = @($customRoles | Where-Object {
                $scopes = @($_.properties.assignableScopes)
                $match = $false
                foreach ($s in $scopes) {
                    if ($s -eq '/' -or $s -ieq $subScope -or ($s -like "$subScope/*") -or ($s -like '/providers/Microsoft.Management/managementGroups/*')) {
                        $match = $true
                        break
                    }
                }
                $match
            })

            if ($scopedCustomRoles.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-02' -Area $area -ControlName 'No custom RBAC roles with wildcard permissions' `
                    -Severity 'High' -Status 'NotApplicable' `
                    -ResourceType 'Microsoft.Authorization/roleDefinitions' `
                    -CurrentValue '0 custom roles found' `
                    -ExpectedValue 'No custom roles granting wildcard or broad write/auth actions' `
                    -RemediationHint 'No custom roles defined at this subscription scope.'))
            } else {
                $flaggedRoles = New-Object System.Collections.Generic.List[object]
                foreach ($role in $scopedCustomRoles) {
                    $matchedActions = New-Object System.Collections.Generic.List[string]
                    foreach ($perm in @($role.properties.permissions)) {
                        $allActs = @($perm.actions) + @($perm.dataActions)
                        foreach ($act in $allActs) {
                            if ([string]::IsNullOrWhiteSpace([string]$act)) { continue }
                            $norm = ([string]$act).Trim().ToLowerInvariant()
                            if ($disallowedPatterns -contains $norm) {
                                $matchedActions.Add([string]$act)
                            }
                        }
                    }
                    if ($matchedActions.Count -gt 0) {
                        $flaggedRoles.Add([PSCustomObject]@{
                            Role    = $role
                            Matches = @($matchedActions | Select-Object -Unique)
                        })
                    }
                }

                if ($flaggedRoles.Count -eq 0) {
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'IAM-02' -Area $area -ControlName 'No custom RBAC roles with wildcard permissions' `
                        -Severity 'High' -Status 'Compliant' `
                        -ResourceType 'Microsoft.Authorization/roleDefinitions' `
                        -CurrentValue "$($scopedCustomRoles.Count) custom role(s) checked; none grant disallowed wildcard actions" `
                        -ExpectedValue 'Explicit least-privilege actions only' `
                        -RemediationHint 'Continue following least-privilege permissions for custom roles.'))
                } else {
                    foreach ($item in $flaggedRoles) {
                        $wRole = $item.Role
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'IAM-02' -Area $area -ControlName 'No custom RBAC roles with wildcard permissions' `
                            -Severity 'High' -Status 'NonCompliant' `
                            -ResourceName $wRole.properties.roleName `
                            -ResourceType 'Microsoft.Authorization/roleDefinitions' `
                            -ResourceId $wRole.id `
                            -CurrentValue "Custom role '$($wRole.properties.roleName)' grants broad wildcard action(s): $($item.Matches -join ', ')" `
                            -ExpectedValue 'Explicit least-privilege actions only (no *, */*, */write, Microsoft.Authorization/*)' `
                            -RemediationHint 'Replace wildcard actions in the custom role definition with explicit resource provider operations.'))
                    }
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-02' -Area $area -ControlName 'No custom RBAC roles with wildcard permissions' `
                -Severity 'High' -Status 'Error' `
                -CurrentValue "Failed to query custom role definitions: $($_.Exception.Message)" `
                -ExpectedValue 'No custom roles granting wildcard actions' `
                -RemediationHint 'Verify Reader permissions on Microsoft.Authorization/roleDefinitions.'))
        }
    }

    # IAM-03: No Guest accounts assigned Owner or Contributor (direct User, transitive Group members, and PIM Eligible)
    if ($needIam03) {
        if ($roleAssignmentsErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                -Severity 'High' -Status 'Error' `
                -CurrentValue "Failed to read role assignments: $roleAssignmentsErr" `
                -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                -RemediationHint 'Verify Reader permissions on subscription RBAC assignments.'))
        } else {
            $userSources  = @{}
            $groupSources = @{}

            $addPrincipal = {
                param([hashtable]$TargetMap, [string]$Id, [string]$SourceLabel)
                if ([string]::IsNullOrWhiteSpace($Id)) { return }
                if (-not $TargetMap.ContainsKey($Id)) {
                    $TargetMap[$Id] = New-Object System.Collections.Generic.List[string]
                }
                if (-not $TargetMap[$Id].Contains($SourceLabel)) {
                    $TargetMap[$Id].Add($SourceLabel)
                }
            }

            foreach ($ra in @($roleAssignments)) {
                $rp = $ra.properties
                if (-not $rp -or -not $rp.roleDefinitionId) { continue }
                $rGuid = (($rp.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                if ($rGuid -ne $ownerRoleGuid -and $rGuid -ne $contributorRoleGuid) { continue }
                $rLabel = $roleNameLookup[$rGuid]
                if ($rp.principalType -ieq 'User') {
                    & $addPrincipal $userSources ([string]$rp.principalId) "Direct $rLabel"
                } elseif ($rp.principalType -ieq 'Group') {
                    & $addPrincipal $groupSources ([string]$rp.principalId) "Group $rLabel"
                }
            }

            # Best-effort inspection of PIM Eligible Owner/Contributor assignments
            $pimNote = ''
            try {
                $eligPath = "/subscriptions/$subId/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01&`$filter=atScope()"
                $eligList = Invoke-ArmRestGet -Path $eligPath -Paginate
                foreach ($el in @($eligList)) {
                    $ep = $el.properties
                    if (-not $ep -or -not $ep.roleDefinitionId) { continue }
                    $rGuid = (($ep.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                    if ($rGuid -ne $ownerRoleGuid -and $rGuid -ne $contributorRoleGuid) { continue }
                    $rLabel = $roleNameLookup[$rGuid]
                    if ($ep.principalType -ieq 'User') {
                        & $addPrincipal $userSources ([string]$ep.principalId) "PIM-Eligible $rLabel"
                    } elseif ($ep.principalType -ieq 'Group') {
                        & $addPrincipal $groupSources ([string]$ep.principalId) "PIM-Eligible Group $rLabel"
                    }
                }
            } catch {
                $pimNote = '; PIM eligibility schedules unreadable'
            }

            if ($userSources.Count -eq 0 -and $groupSources.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                    -Severity 'High' -Status 'Compliant' `
                    -CurrentValue "0 User or Group assignments to Owner/Contributor at subscription scope$pimNote" `
                    -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                    -RemediationHint 'No action needed.'))
            } else {
                $graphToken = $null
                $graphError = $null
                try {
                    $graphToken = Get-CachedGraphToken
                } catch {
                    $graphError = $_.Exception.Message
                }

                if (-not $graphToken) {
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                        -Severity 'High' -Status 'Manual' `
                        -CurrentValue "Found $($userSources.Count) User(s) and $($groupSources.Count) Group(s) with Owner/Contributor; Graph token unavailable ($graphError)$pimNote" `
                        -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                        -RemediationHint 'Grant Entra Directory.Read.All (or manually inspect Users and Group members with Owner/Contributor in Entra ID).'))
                } else {
                    $guestsFound      = New-Object System.Collections.Generic.List[string]
                    $unresolvedUsers  = New-Object System.Collections.Generic.List[string]
                    $unresolvedGroups = New-Object System.Collections.Generic.List[string]
                    $checkedUsers     = 0
                    $checkedGroups    = 0

                    foreach ($principalId in $userSources.Keys) {
                        try {
                            $u = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/users/${principalId}?`$select=id,userPrincipalName,userType" -AccessToken $graphToken
                            $checkedUsers++
                            if ($u.userType -ieq 'Guest' -or ($u.userPrincipalName -like '*#EXT#*')) {
                                $via = ($userSources[$principalId] -join ', ')
                                $guestsFound.Add("$($u.userPrincipalName) [$via]")
                            }
                        } catch {
                            $unresolvedUsers.Add($principalId)
                        }
                    }

                    foreach ($grpId in $groupSources.Keys) {
                        try {
                            $members = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/groups/${grpId}/transitiveMembers/microsoft.graph.user?`$select=id,userPrincipalName,userType" -AccessToken $graphToken -Paginate -MaxPages 5
                            $checkedGroups++
                            foreach ($m in @($members)) {
                                if ($m.userType -ieq 'Guest' -or ($m.userPrincipalName -like '*#EXT#*')) {
                                    $via = ($groupSources[$grpId] -join ', ')
                                    $guestsFound.Add("$($m.userPrincipalName) [$via via group $grpId]")
                                }
                            }
                        } catch {
                            $unresolvedGroups.Add($grpId)
                        }
                    }

                    $uniqueGuests = @($guestsFound | Select-Object -Unique)
                    if ($uniqueGuests.Count -gt 0) {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                            -Severity 'High' -Status 'NonCompliant' `
                            -CurrentValue "Guest user(s) with Owner/Contributor: $($uniqueGuests -join '; ')$pimNote" `
                            -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                            -RemediationHint 'Remove external Guest accounts from Owner/Contributor roles and privileged Entra groups; use Azure Lighthouse or least-privilege RG scopes instead.'))
                    } elseif ($unresolvedUsers.Count -gt 0 -or $unresolvedGroups.Count -gt 0) {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                            -Severity 'High' -Status 'Manual' `
                            -CurrentValue "Resolved $checkedUsers user(s) & $checkedGroups group(s), but $($unresolvedUsers.Count) user(s) and $($unresolvedGroups.Count) group(s) could not be queried in Graph$pimNote" `
                            -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                            -RemediationHint 'Verify Entra Directory.Read.All permissions or manually verify remaining principals in Entra ID.'))
                    } else {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'IAM-03' -Area $area -ControlName 'No Guest accounts assigned Owner or Contributor (direct, group, or PIM)' `
                            -Severity 'High' -Status 'Compliant' `
                            -CurrentValue "Checked $checkedUsers direct/PIM user(s) and $checkedGroups privileged group(s); 0 Guest accounts found$pimNote" `
                            -ExpectedValue '0 Guest users with Owner or Contributor (direct, group, or PIM eligible)' `
                            -RemediationHint 'No action needed.'))
                    }
                }
            }
        }
    }

    # IAM-04: Key Vaults use Azure RBAC authorization
    if ($needIam04) {
        try {
            $kvQuery = @"
Resources
| where type =~ 'microsoft.keyvault/vaults'
| project id, name, resourceGroup, type, tags, enableRbac = properties.enableRbacAuthorization
"@
            $vaults = Invoke-ArgQuery -Query $kvQuery -SubscriptionId $subId
            $vaults = @($vaults | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($vaults.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-04' -Area $area -ControlName 'Key Vault uses Azure RBAC permission model' `
                    -Severity 'Medium' -Status 'NotApplicable' `
                    -ResourceType 'microsoft.keyvault/vaults' `
                    -CurrentValue '0 Key Vaults found in scope' `
                    -ExpectedValue 'enableRbacAuthorization = true' `
                    -RemediationHint 'No Key Vaults to evaluate.'))
            } else {
                foreach ($kv in $vaults) {
                    $rbacEnabled = ($kv.enableRbac -eq $true)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'IAM-04' -Area $area -ControlName 'Key Vault uses Azure RBAC permission model' `
                        -Severity 'Medium' -Status $(if ($rbacEnabled) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                        -CurrentValue $(if ($rbacEnabled) { 'Azure RBAC enabled' } else { 'Vault Access Policies (legacy)' }) `
                        -ExpectedValue 'Azure RBAC enabled (enableRbacAuthorization = true)' `
                        -RemediationHint 'Migrate existing Access Policies to equivalent Key Vault RBAC roles before enabling RBAC authorization.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-04' -Area $area -ControlName 'Key Vault uses Azure RBAC permission model' `
                -Severity 'Medium' -Status 'Error' `
                -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'enableRbacAuthorization = true' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # IAM-05: Privileged RBAC roles activated via PIM (no standing permanent human access; excludes configured break-glass)
    if ($needIam05) {
        $monitoredGuids = if ($cfg.thresholds.pimMonitoredRoleDefinitionIds) {
            @($cfg.thresholds.pimMonitoredRoleDefinitionIds | ForEach-Object { ([string]$_).ToLowerInvariant() })
        } else {
            @($ownerRoleGuid, $contributorRoleGuid, $uaaRoleGuid, $rbacAdminRoleGuid)
        }
        $maxStanding = if ($null -ne $cfg.thresholds.maxStandingPrivilegedAssignments) {
            [int]$cfg.thresholds.maxStandingPrivilegedAssignments
        } else { 0 }

        try {
            $activeSchedPath   = "/subscriptions/$subId/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01&`$filter=atScope()"
            $eligibleSchedPath = "/subscriptions/$subId/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01&`$filter=atScope()"

            $activeSchedules   = Invoke-ArmRestGet -Path $activeSchedPath -Paginate
            $eligibleSchedules = Invoke-ArmRestGet -Path $eligibleSchedPath -Paginate

            $pimEligibleCount  = 0
            $pimActivatedCount = 0
            $standingPermanent = New-Object System.Collections.Generic.List[string]
            $spPermanentCount  = 0
            $bgExcludedCount   = 0

            foreach ($elig in @($eligibleSchedules)) {
                $ep = $elig.properties
                if (-not $ep -or -not $ep.roleDefinitionId) { continue }
                $rGuid = (($ep.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                if ($monitoredGuids -contains $rGuid) {
                    $pimEligibleCount++
                }
            }

            foreach ($act in @($activeSchedules)) {
                $ap = $act.properties
                if (-not $ap -or -not $ap.roleDefinitionId) { continue }
                $rGuid = (($ap.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                if (-not ($monitoredGuids -contains $rGuid)) { continue }

                if ($ap.principalId -and $breakGlassSet.Contains([string]$ap.principalId)) {
                    $bgExcludedCount++
                    continue
                }

                $rLabel = if ($roleNameLookup.ContainsKey($rGuid)) { $roleNameLookup[$rGuid] } else { $rGuid }
                $pType  = [string]$ap.principalType

                $isPimOrTimeBound = ($ap.assignmentType -ieq 'Activated') -or
                                    (-not [string]::IsNullOrWhiteSpace([string]$ap.linkedRoleEligibilityScheduleInstanceId)) -or
                                    (-not [string]::IsNullOrWhiteSpace([string]$ap.endDateTime))

                if ($isPimOrTimeBound) {
                    $pimActivatedCount++
                } elseif ($pType -ieq 'ServicePrincipal') {
                    $spPermanentCount++
                } else {
                    $standingPermanent.Add("$rLabel ($pType)")
                }
            }

            $standingCount = $standingPermanent.Count
            $roleBreakdown = ''
            if ($standingCount -gt 0) {
                $grouped = $standingPermanent | Group-Object | ForEach-Object { "$($_.Count)x $($_.Name)" }
                $roleBreakdown = " [$($grouped -join ', ')]"
            }

            $isCompliant = ($standingCount -le $maxStanding)
            $currVal = "Standing permanent human assignments: $standingCount$roleBreakdown; PIM-eligible: $pimEligibleCount; PIM-activated/time-bound: $pimActivatedCount"
            if ($bgExcludedCount -gt 0) { $currVal += "; break-glass excluded: $bgExcludedCount" }
            if ($spPermanentCount -gt 0) { $currVal += "; ServicePrincipal standing (info): $spPermanentCount" }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-05' -Area $area -ControlName 'Privileged RBAC roles activated via PIM (no standing permanent access)' `
                -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -ResourceType 'Microsoft.Authorization/roleAssignmentScheduleInstances' `
                -CurrentValue $currVal `
                -ExpectedValue "<= $maxStanding standing permanent privileged User/Group assignments; use PIM Eligible + JIT activation" `
                -RemediationHint 'Convert permanent Owner/Contributor/User Access Administrator assignments to PIM Eligible roles requiring MFA and time-bound activation (requires Entra ID P2).'))
        } catch {
            $errMsg = $_.Exception.Message
            $isPermIssue = ($errMsg -match 'HTTP 403|AuthorizationFailed|Forbidden')
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-05' -Area $area -ControlName 'Privileged RBAC roles activated via PIM (no standing permanent access)' `
                -Severity 'High' -Status $(if ($isPermIssue) { 'Manual' } else { 'Error' }) `
                -ResourceType 'Microsoft.Authorization/roleAssignmentScheduleInstances' `
                -CurrentValue "Could not query PIM schedule instances: $errMsg" `
                -ExpectedValue 'Privileged RBAC roles managed via PIM Eligible assignments' `
                -RemediationHint 'Verify Reader permissions on roleAssignmentScheduleInstances / roleEligibilityScheduleInstances, or inspect PIM for Azure Resources manually.'))
        }
    }

    # IAM-06: MFA registered for privileged users & MFA enforcement enabled (respects breakGlassPrincipalIds)
    if ($needIam06) {
        $graphToken = $null
        $graphTokenErr = $null
        try {
            $graphToken = Get-CachedGraphToken
        } catch {
            $graphTokenErr = $_.Exception.Message
        }

        if (-not $graphToken) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-06' -Area $area -ControlName 'MFA registered for privileged users and MFA enforcement enabled' `
                -Severity 'High' -Status 'Manual' `
                -ResourceType 'Microsoft.Entra/MFA' `
                -CurrentValue "Microsoft Graph token unavailable ($graphTokenErr)" `
                -ExpectedValue 'MFA enforced via Conditional Access or Security Defaults, and MFA registered for all non-break-glass privileged users' `
                -RemediationHint 'Sign in with an Entra account having Reports Reader & Security Reader to automate MFA verification.'))
        } else {
            $secDefaultsEnabled = $null
            $secDefaultsErr = $null
            try {
                $sd = Invoke-GraphRestGet -Uri 'https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy' -AccessToken $graphToken
                $secDefaultsEnabled = ($sd.isEnabled -eq $true)
            } catch {
                $secDefaultsErr = $_.Exception.Message
            }

            $mfaCaPolicies = New-Object System.Collections.Generic.List[string]
            $caReadable = $false
            $caErr = $null
            try {
                $caList = Invoke-GraphRestGet -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' -AccessToken $graphToken -Paginate
                $caReadable = $true
                foreach ($pol in @($caList)) {
                    if ($pol.state -ine 'enabled') { continue }
                    $gc = $pol.grantControls
                    if (-not $gc) { continue }
                    $hasMfaControl = (@($gc.builtInControls) -contains 'mfa') -or ($null -ne $gc.authenticationStrength)
                    if (-not $hasMfaControl) { continue }

                    $incUsers = @($pol.conditions.users.includeUsers)
                    $incRoles = @($pol.conditions.users.includeRoles)
                    $incApps  = @($pol.conditions.applications.includeApplications)
                    $coversScope = ($incUsers -contains 'All') -or ($incRoles.Count -gt 0) -or ($incApps -contains 'All') -or ($incApps -contains '797f4846-ba00-4fd7-ba43-daf1f8f2050c')
                    if ($coversScope) {
                        $mfaCaPolicies.Add($pol.displayName)
                    }
                }
            } catch {
                $caErr = $_.Exception.Message
            }

            $enforcementStatus = 'Unknown'
            $enforcementSummary = ''
            if ($secDefaultsEnabled -eq $true) {
                $enforcementStatus = 'Enabled'
                $enforcementSummary = 'Security Defaults=Enabled'
            } elseif ($caReadable -and $mfaCaPolicies.Count -gt 0) {
                $enforcementStatus = 'Enabled'
                $enforcementSummary = "Conditional Access MFA policies enabled ($($mfaCaPolicies.Count)): $(($mfaCaPolicies | Select-Object -First 3) -join ', ')"
            } elseif ($secDefaultsEnabled -eq $false -and $caReadable -and $mfaCaPolicies.Count -eq 0) {
                $enforcementStatus = 'Disabled'
                $enforcementSummary = 'Security Defaults=Disabled and 0 enabled MFA Conditional Access policies'
            } else {
                $reasons = @()
                if ($secDefaultsErr) { $reasons += 'SecurityDefaults unreadable' }
                if ($caErr) { $reasons += 'CA policies unreadable' }
                $enforcementSummary = "Enforcement unreadable ($($reasons -join ', '))"
            }

            $monitoredGuids = if ($cfg.thresholds.pimMonitoredRoleDefinitionIds) {
                @($cfg.thresholds.pimMonitoredRoleDefinitionIds | ForEach-Object { ([string]$_).ToLowerInvariant() })
            } else {
                @($ownerRoleGuid, $contributorRoleGuid, $uaaRoleGuid, $rbacAdminRoleGuid)
            }

            $privUserIds = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
            $privGroupIds = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
            if ($null -ne $roleAssignments) {
                foreach ($ra in @($roleAssignments)) {
                    $rp = $ra.properties
                    if (-not $rp -or -not $rp.roleDefinitionId) { continue }
                    $rGuid = (($rp.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
                    if (-not ($monitoredGuids -contains $rGuid)) { continue }
                    if ($rp.principalType -ieq 'User' -and $rp.principalId) {
                        [void]$privUserIds.Add([string]$rp.principalId)
                    } elseif ($rp.principalType -ieq 'Group' -and $rp.principalId) {
                        [void]$privGroupIds.Add([string]$rp.principalId)
                    }
                }
            }

            $groupResolveNote = ''
            foreach ($grpId in $privGroupIds) {
                try {
                    $members = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/groups/${grpId}/transitiveMembers/microsoft.graph.user?`$select=id" -AccessToken $graphToken -Paginate -MaxPages 3
                    foreach ($m in @($members)) {
                        if ($m.id) { [void]$privUserIds.Add([string]$m.id) }
                    }
                } catch {
                    $groupResolveNote = '; some privileged group members could not be expanded'
                }
            }

            $excludedBreakGlassUsers = 0
            $evalUserIds = New-Object System.Collections.Generic.List[string]
            foreach ($uId in $privUserIds) {
                if ($breakGlassSet.Contains($uId)) {
                    $excludedBreakGlassUsers++
                } else {
                    $evalUserIds.Add($uId)
                }
            }
            $bgMfaNote = if ($excludedBreakGlassUsers -gt 0) { "; $excludedBreakGlassUsers break-glass account(s) excluded by config" } else { '' }

            $regStatus = 'Unknown'
            $regSummary = ''
            if ($evalUserIds.Count -gt 0) {
                $mfaRegistered = 0
                $mfaNotRegistered = New-Object System.Collections.Generic.List[string]
                $mfaUnreadable = 0
                $permDenied = $false

                foreach ($uId in $evalUserIds) {
                    try {
                        $reg = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails/${uId}" -AccessToken $graphToken
                        if ($reg.isMfaRegistered -eq $true -or $reg.isMfaCapable -eq $true) {
                            $mfaRegistered++
                        } else {
                            $label = if ($reg.userPrincipalName) { $reg.userPrincipalName } else { $uId }
                            $mfaNotRegistered.Add($label)
                        }
                    } catch {
                        $mfaUnreadable++
                        if ($_.Exception.Message -match '403|Forbidden|Authorization_RequestDenied') {
                            $permDenied = $true
                            break
                        }
                    }
                }

                if ($mfaNotRegistered.Count -gt 0) {
                    $regStatus = 'NonCompliant'
                    $regSummary = "$($mfaNotRegistered.Count) privileged user(s) WITHOUT MFA registered: $(($mfaNotRegistered | Select-Object -First 5) -join ', ') ($mfaRegistered registered$bgMfaNote$groupResolveNote)"
                } elseif ($permDenied -or $mfaUnreadable -gt 0) {
                    $regStatus = 'Unknown'
                    $regSummary = "MFA registration unreadable ($mfaRegistered verified, $mfaUnreadable unreadable; requires AuditLog.Read.All / Reports Reader$bgMfaNote$groupResolveNote)"
                } else {
                    $regStatus = 'Compliant'
                    $regSummary = "All $mfaRegistered privileged user(s) have MFA registered$bgMfaNote$groupResolveNote"
                }
            } elseif ($excludedBreakGlassUsers -gt 0) {
                $regStatus = 'Compliant'
                $regSummary = "Only $excludedBreakGlassUsers excluded break-glass user(s) found in privileged scope$groupResolveNote"
            } else {
                try {
                    $sample = Invoke-GraphRestGet -Uri "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?`$top=100" -AccessToken $graphToken
                    $entries = @($sample.value | Where-Object { -not $breakGlassSet.Contains([string]$_.id) })
                    if ($entries.Count -eq 0) {
                        $regStatus = 'Compliant'
                        $regSummary = "0 non-break-glass privileged User accounts at subscription scope$groupResolveNote"
                    } else {
                        $regYes = @($entries | Where-Object { $_.isMfaRegistered -eq $true -or $_.isMfaCapable -eq $true }).Count
                        $regNo  = $entries.Count - $regYes
                        if ($regNo -gt 0) {
                            $regStatus = 'NonCompliant'
                            $regSummary = "Tenant sample ($($entries.Count) users): $regYes MFA registered, $regNo NOT registered$groupResolveNote"
                        } else {
                            $regStatus = 'Compliant'
                            $regSummary = "Tenant sample ($($entries.Count) users): 100% MFA registered$groupResolveNote"
                        }
                    }
                } catch {
                    $regStatus = 'Unknown'
                    $regSummary = "MFA registration report unreadable (requires AuditLog.Read.All / Reports Reader$groupResolveNote)"
                }
            }

            $finalStatus = if ($enforcementStatus -eq 'Disabled' -or $regStatus -eq 'NonCompliant') {
                'NonCompliant'
            } elseif ($enforcementStatus -eq 'Enabled' -and $regStatus -eq 'Compliant') {
                'Compliant'
            } else {
                'Manual'
            }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-06' -Area $area -ControlName 'MFA registered for privileged users and MFA enforcement enabled' `
                -Severity 'High' -Status $finalStatus `
                -ResourceType 'Microsoft.Entra/MFA' `
                -CurrentValue "$enforcementSummary | $regSummary" `
                -ExpectedValue 'MFA enforced (Conditional Access or Security Defaults) and 100% of non-break-glass privileged users registered for MFA' `
                -RemediationHint 'Enable Conditional Access requiring MFA (or Security Defaults) and ensure every privileged account registers MFA. Configure breakGlassPrincipalIds in baseline.json for emergency accounts.'))
        }
    }

    # IAM-07 (NEW): No Classic Administrators (ServiceAdministrator / CoAdministrator) present
    if ($needIam07) {
        try {
            $classicPath = "/subscriptions/$subId/providers/Microsoft.Authorization/classicAdministrators?api-version=2015-07-01"
            $classicAdmins = Invoke-ArmRestGet -Path $classicPath -Paginate
            $legacyRoleEntries = New-Object System.Collections.Generic.List[string]

            foreach ($ca in @($classicAdmins)) {
                $roleStr = if ($ca.properties -and $ca.properties.role) { [string]$ca.properties.role } else { '' }
                $email   = if ($ca.properties -and $ca.properties.emailAddress) { [string]$ca.properties.emailAddress } else { [string]$ca.name }
                if ($roleStr -imatch 'CoAdministrator|ServiceAdministrator') {
                    $legacyRoleEntries.Add("$email ($roleStr)")
                }
            }

            $isCompliant = ($legacyRoleEntries.Count -eq 0)
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'IAM-07' -Area $area -ControlName 'No Classic Administrators (Service/Co-Administrators) present' `
                -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -ResourceType 'Microsoft.Authorization/classicAdministrators' `
                -CurrentValue $(if ($isCompliant) { '0 Classic Service/Co-Administrators found' } else { "Found $($legacyRoleEntries.Count): $($legacyRoleEntries -join '; ')" }) `
                -ExpectedValue '0 Classic ServiceAdministrator or CoAdministrator assignments' `
                -RemediationHint 'Remove remaining Classic Service/Co-Administrators and migrate permissions to Azure RBAC roles with PIM.'))
        } catch {
            $errMsg = $_.Exception.Message
            if ($errMsg -match 'HTTP 404|NotFound|Deprecated|Retired') {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-07' -Area $area -ControlName 'No Classic Administrators (Service/Co-Administrators) present' `
                    -Severity 'High' -Status 'Compliant' `
                    -ResourceType 'Microsoft.Authorization/classicAdministrators' `
                    -CurrentValue 'Classic Administrators API not active on this subscription (0 classic admins)' `
                    -ExpectedValue '0 Classic ServiceAdministrator or CoAdministrator assignments' `
                    -RemediationHint 'No action needed.'))
            } else {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'IAM-07' -Area $area -ControlName 'No Classic Administrators (Service/Co-Administrators) present' `
                    -Severity 'High' -Status 'Error' `
                    -ResourceType 'Microsoft.Authorization/classicAdministrators' `
                    -CurrentValue "Failed to query classicAdministrators: $errMsg" `
                    -ExpectedValue '0 Classic ServiceAdministrator or CoAdministrator assignments' `
                    -RemediationHint 'Verify Reader permissions on Microsoft.Authorization/classicAdministrators/read.'))
            }
        }
    }

    return ,$results.ToArray()
}
# --- END EMBEDDED: checks\01-AccessIdentity.ps1 ---

# --- BEGIN EMBEDDED: checks\02-Compute.ps1 ---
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
# --- END EMBEDDED: checks\02-Compute.ps1 ---

# --- BEGIN EMBEDDED: checks\03-InfraNetworking.ps1 ---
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
# --- END EMBEDDED: checks\03-InfraNetworking.ps1 ---

# --- BEGIN EMBEDDED: checks\04-LoggingAuditing.ps1 ---
function Get-ActivityLogAlertOperationName {
    [CmdletBinding()]
    param(
        $ConditionObject
    )

    $ops = New-Object System.Collections.Generic.List[string]
    if ($null -eq $ConditionObject -or $null -eq $ConditionObject.allOf) {
        return ,$ops.ToArray()
    }

    $inspectLeaf = {
        param($leaf)
        if ($null -eq $leaf) { return }
        if ($leaf.PSObject.Properties['field'] -and ([string]$leaf.field -ieq 'operationName')) {
            if ($leaf.PSObject.Properties['equals'] -and -not [string]::IsNullOrWhiteSpace([string]$leaf.equals)) {
                $ops.Add(([string]$leaf.equals).Trim())
            }
            if ($leaf.PSObject.Properties['containsAny'] -and $null -ne $leaf.containsAny) {
                foreach ($v in @($leaf.containsAny)) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$v)) {
                        $ops.Add(([string]$v).Trim())
                    }
                }
            }
        }
    }

    foreach ($clause in @($ConditionObject.allOf)) {
        if ($clause.PSObject.Properties['anyOf'] -and $null -ne $clause.anyOf) {
            foreach ($sub in @($clause.anyOf)) {
                & $inspectLeaf $sub
            }
        } else {
            & $inspectLeaf $clause
        }
    }

    return ,($ops | Select-Object -Unique)
}

function Invoke-LoggingAuditingCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Logging & Auditing'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $needLog01 = Test-ControlSelected -ControlId 'LOG-01' -Area $area -Context $Context
    $needLog02 = Test-ControlSelected -ControlId 'LOG-02' -Area $area -Context $Context
    $needLog03 = Test-ControlSelected -ControlId 'LOG-03' -Area $area -Context $Context
    $needLog04 = Test-ControlSelected -ControlId 'LOG-04' -Area $area -Context $Context
    $needLog05 = Test-ControlSelected -ControlId 'LOG-05' -Area $area -Context $Context

    # LOG-01: Subscription Activity Log Diagnostic Setting configured
    if ($needLog01) {
        $reqCategories = @($cfg.thresholds.requiredActivityLogCategories)
        try {
            $diagPath = "/subscriptions/$subId/providers/microsoft.insights/diagnosticSettings?api-version=2021-05-01-preview"
            $settings = Invoke-ArmRestGet -Path $diagPath -Paginate

            $enabledCategories = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
            $validSettingNames = New-Object System.Collections.Generic.List[string]

            foreach ($ds in $settings) {
                $p = $ds.properties
                if (-not $p) { continue }
                $hasDest = (-not [string]::IsNullOrWhiteSpace($p.workspaceId)) -or
                           (-not [string]::IsNullOrWhiteSpace($p.storageAccountId)) -or
                           (-not [string]::IsNullOrWhiteSpace($p.eventHubAuthorizationRuleId))
                if (-not $hasDest) { continue }

                $validSettingNames.Add($ds.name)
                foreach ($logEntry in @($p.logs)) {
                    if ($logEntry.enabled -eq $true -and $logEntry.category) {
                        [void]$enabledCategories.Add([string]$logEntry.category)
                    }
                }
            }

            $missing = @($reqCategories | Where-Object { -not $enabledCategories.Contains($_) })
            $isCompliant = ($validSettingNames.Count -gt 0 -and $missing.Count -eq 0)

            $currText = if ($validSettingNames.Count -eq 0) {
                'No Activity Log diagnostic settings configured'
            } elseif ($missing.Count -eq 0) {
                "Configured ($($validSettingNames -join ', ')) covering: $($reqCategories -join ', ')"
            } else {
                "Settings ($($validSettingNames -join ', ')) missing categories: $($missing -join ', ')"
            }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-01' -Area $area -ControlName 'Subscription Activity Log exported via Diagnostic Setting' `
                -Severity 'High' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -ResourceType 'Microsoft.Insights/diagnosticSettings' `
                -CurrentValue $currText `
                -ExpectedValue "Diagnostic setting exporting: $($reqCategories -join ', ')" `
                -RemediationHint 'Create a subscription Activity Log diagnostic setting targeting a Log Analytics workspace or Storage Account.'))
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-01' -Area $area -ControlName 'Subscription Activity Log exported via Diagnostic Setting' `
                -Severity 'High' -Status 'Error' -ResourceType 'Microsoft.Insights/diagnosticSettings' `
                -CurrentValue "Failed to read subscription diagnostic settings: $($_.Exception.Message)" `
                -ExpectedValue "Diagnostic setting exporting: $($reqCategories -join ', ')" `
                -RemediationHint 'Ensure Reader access to Microsoft.Insights/diagnosticSettings.'))
        }
    }

    # LOG-02: Key Vault AuditEvent diagnostic logging enabled
    if ($needLog02) {
        try {
            $kvQuery = @"
Resources
| where type =~ 'microsoft.keyvault/vaults'
| project id, name, resourceGroup, type, tags
"@
            $vaults = Invoke-ArgQuery -Query $kvQuery -SubscriptionId $subId
            $vaults = @($vaults | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($vaults.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'LOG-02' -Area $area -ControlName 'Key Vault AuditEvent diagnostic logging enabled' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.keyvault/vaults' `
                    -CurrentValue '0 Key Vaults found in scope' `
                    -ExpectedValue 'Diagnostic setting with AuditEvent (or audit/allLogs) enabled' `
                    -RemediationHint 'No Key Vaults to evaluate.'))
            } else {
                foreach ($kv in $vaults) {
                    try {
                        $kvDiag = Invoke-ArmRestGet -Path "$($kv.id)/providers/microsoft.insights/diagnosticSettings?api-version=2021-05-01-preview" -Paginate
                        $auditEnabled = $false
                        $settingNames = New-Object System.Collections.Generic.List[string]

                        foreach ($ds in $kvDiag) {
                            $p = $ds.properties
                            if (-not $p) { continue }
                            $hasDest = (-not [string]::IsNullOrWhiteSpace($p.workspaceId)) -or
                                       (-not [string]::IsNullOrWhiteSpace($p.storageAccountId)) -or
                                       (-not [string]::IsNullOrWhiteSpace($p.eventHubAuthorizationRuleId))
                            if (-not $hasDest) { continue }

                            foreach ($l in @($p.logs)) {
                                if ($l.enabled -eq $true -and (
                                    ($l.category -ieq 'AuditEvent') -or
                                    ($l.categoryGroup -ieq 'audit') -or
                                    ($l.categoryGroup -ieq 'allLogs')
                                )) {
                                    $auditEnabled = $true
                                    $settingNames.Add($ds.name)
                                    break
                                }
                            }
                        }

                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'LOG-02' -Area $area -ControlName 'Key Vault AuditEvent diagnostic logging enabled' `
                            -Severity 'High' -Status $(if ($auditEnabled) { 'Compliant' } else { 'NonCompliant' }) `
                            -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                            -CurrentValue $(if ($auditEnabled) { "Enabled via: $($settingNames -join ', ')" } else { 'No AuditEvent diagnostic setting found' }) `
                            -ExpectedValue 'Diagnostic setting with AuditEvent (or audit/allLogs) enabled' `
                            -RemediationHint 'Configure a Key Vault diagnostic setting sending AuditEvent logs to Log Analytics or Storage.'))
                    } catch {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'LOG-02' -Area $area -ControlName 'Key Vault AuditEvent diagnostic logging enabled' `
                            -Severity 'High' -Status 'Error' `
                            -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                            -CurrentValue "Failed to read diagnostic settings: $($_.Exception.Message)" `
                            -ExpectedValue 'Diagnostic setting with AuditEvent enabled' `
                            -RemediationHint 'Verify Reader permissions on Key Vault diagnostic settings.'))
                    }
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-02' -Area $area -ControlName 'Key Vault AuditEvent diagnostic logging enabled' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'Diagnostic setting with AuditEvent enabled' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # LOG-03: Virtual Networks have VNet Flow Logs enabled
    if ($needLog03) {
        try {
            $vnetQuery = @"
Resources
| where type =~ 'microsoft.network/virtualnetworks'
| project id, name, resourceGroup, type, tags
"@
            $vnets = Invoke-ArgQuery -Query $vnetQuery -SubscriptionId $subId
            $vnets = @($vnets | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($vnets.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'LOG-03' -Area $area -ControlName 'Virtual Networks have VNet Flow Logs enabled' `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.network/virtualnetworks' `
                    -CurrentValue '0 Virtual Networks found in scope' `
                    -ExpectedValue 'Active VNet Flow Log targeting the Virtual Network' `
                    -RemediationHint 'No Virtual Networks to evaluate.'))
            } else {
                $flQuery = @"
Resources
| where type =~ 'microsoft.network/networkwatchers/flowlogs'
| project id, name, enabled = properties.enabled, targetResourceId = tolower(tostring(properties.targetResourceId))
"@
                $flowLogs = Invoke-ArgQuery -Query $flQuery -SubscriptionId $subId
                $activeVnetTargets = @{}
                foreach ($fl in $flowLogs) {
                    if ($fl.enabled -eq $true -and $fl.targetResourceId) {
                        $activeVnetTargets[$fl.targetResourceId] = $fl.name
                    }
                }

                foreach ($vnet in $vnets) {
                    $key = $vnet.id.ToLowerInvariant()
                    $hasFl = $activeVnetTargets.ContainsKey($key)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'LOG-03' -Area $area -ControlName 'Virtual Networks have VNet Flow Logs enabled' `
                        -Severity 'Medium' -Status $(if ($hasFl) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $vnet.name -ResourceGroup $vnet.resourceGroup -ResourceType $vnet.type -ResourceId $vnet.id `
                        -CurrentValue $(if ($hasFl) { "Enabled (Flow Log: $($activeVnetTargets[$key]))" } else { 'No active VNet Flow Log found' }) `
                        -ExpectedValue 'Active VNet Flow Log targeting the Virtual Network' `
                        -RemediationHint 'Enable Network Watcher VNet Flow Logs targeting a same-region Storage Account.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-03' -Area $area -ControlName 'Virtual Networks have VNet Flow Logs enabled' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.network/virtualnetworks' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'Active VNet Flow Log targeting the Virtual Network' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # LOG-04: Log Analytics Workspace retention meets minimum days
    if ($needLog04) {
        $minDays = [int]$cfg.thresholds.minLogAnalyticsRetentionDays
        try {
            $laQuery = @"
Resources
| where type =~ 'microsoft.operationalinsights/workspaces'
| project id, name, resourceGroup, type, tags, retentionInDays = toint(properties.retentionInDays)
"@
            $workspaces = Invoke-ArgQuery -Query $laQuery -SubscriptionId $subId
            $workspaces = @($workspaces | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($workspaces.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'LOG-04' -Area $area -ControlName "Log Analytics Workspace retention >= $minDays days" `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.operationalinsights/workspaces' `
                    -CurrentValue '0 Log Analytics Workspaces found in scope' `
                    -ExpectedValue ">= $minDays days" `
                    -RemediationHint 'No Log Analytics Workspaces to evaluate.'))
            } else {
                foreach ($ws in $workspaces) {
                    $ret = [int]$ws.retentionInDays
                    $ok = ($ret -ge $minDays)
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'LOG-04' -Area $area -ControlName "Log Analytics Workspace retention >= $minDays days" `
                        -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $ws.name -ResourceGroup $ws.resourceGroup -ResourceType $ws.type -ResourceId $ws.id `
                        -CurrentValue "$ret days" `
                        -ExpectedValue ">= $minDays days" `
                        -RemediationHint "Increase workspace interactive data retention to at least $minDays days."))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-04' -Area $area -ControlName "Log Analytics Workspace retention >= $minDays days" `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.operationalinsights/workspaces' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue ">= $minDays days" `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    # LOG-05 (NEW): Activity Log Alert Rules configured for critical administrative/security operations
    if ($needLog05) {
        $reqOps = if ($cfg.thresholds.requiredActivityLogAlertOperations) {
            @($cfg.thresholds.requiredActivityLogAlertOperations | ForEach-Object { [string]$_ })
        } else {
            @(
                'Microsoft.Authorization/policyAssignments/write',
                'Microsoft.Authorization/policyAssignments/delete',
                'Microsoft.Network/networkSecurityGroups/write',
                'Microsoft.Network/networkSecurityGroups/delete',
                'Microsoft.KeyVault/vaults/delete',
                'Microsoft.Authorization/roleAssignments/write'
            )
        }
        $minCoverage = if ($null -ne $cfg.thresholds.minActivityLogAlertCoverageCount) {
            [int]$cfg.thresholds.minActivityLogAlertCoverageCount
        } else { 3 }

        try {
            $alerts = Invoke-ArmRestGet -Path "/subscriptions/$subId/providers/Microsoft.Insights/activityLogAlerts?api-version=2020-10-01" -Paginate
            $coveredOps = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
            $activeRuleCount = 0

            foreach ($al in @($alerts)) {
                $p = $al.properties
                if (-not $p -or $p.enabled -ne $true) { continue }
                $hasActions = ($null -ne $p.actions -and $null -ne $p.actions.actionGroups -and @($p.actions.actionGroups).Count -gt 0)
                if (-not $hasActions) { continue }

                $activeRuleCount++
                $opsInRule = Get-ActivityLogAlertOperationName -ConditionObject $p.condition
                foreach ($op in @($opsInRule)) {
                    [void]$coveredOps.Add($op)
                }
            }

            $matchedReq = @($reqOps | Where-Object { $coveredOps.Contains($_) })
            $missingReq = @($reqOps | Where-Object { -not $coveredOps.Contains($_) })
            $isCompliant = ($matchedReq.Count -ge $minCoverage)

            $currText = if ($activeRuleCount -eq 0) {
                '0 enabled Activity Log Alert rules with Action Groups found'
            } elseif ($isCompliant) {
                "$activeRuleCount active alert rule(s) covering $($matchedReq.Count)/$($reqOps.Count) tracked critical operations"
            } else {
                "$activeRuleCount active alert rule(s) covering $($matchedReq.Count)/$($reqOps.Count) critical operations (min $minCoverage). Missing sample: $(($missingReq | Select-Object -First 4) -join ', ')"
            }

            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-05' -Area $area -ControlName 'Activity Log Alert Rules configured for critical operations' `
                -Severity 'Medium' -Status $(if ($isCompliant) { 'Compliant' } else { 'NonCompliant' }) `
                -ResourceType 'Microsoft.Insights/activityLogAlerts' `
                -CurrentValue $currText `
                -ExpectedValue "Enabled Activity Log Alert rules with Action Groups covering >= $minCoverage critical operations" `
                -RemediationHint 'Create Azure Monitor Activity Log Alerts targeting an Action Group for critical operations (Policy, NSG, Key Vault delete, RBAC role assignments).'))
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'LOG-05' -Area $area -ControlName 'Activity Log Alert Rules configured for critical operations' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'Microsoft.Insights/activityLogAlerts' `
                -CurrentValue "Failed to read activityLogAlerts: $($_.Exception.Message)" `
                -ExpectedValue "Enabled Activity Log Alert rules covering >= $minCoverage critical operations" `
                -RemediationHint 'Verify Reader access to Microsoft.Insights/activityLogAlerts/read.'))
        }
    }

    return ,$results.ToArray()
}
# --- END EMBEDDED: checks\04-LoggingAuditing.ps1 ---

# --- BEGIN EMBEDDED: checks\05-ResilienceRecovery.ps1 ---
function Invoke-ResilienceRecoveryCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context
    )

    $area = 'Resilience & Recovery'
    $subId = $Context.SubscriptionId
    $subName = $Context.SubscriptionName
    $cfg = $Context.Config
    $results = New-Object System.Collections.Generic.List[object]

    $needRes01 = Test-ControlSelected -ControlId 'RES-01' -Area $area -Context $Context
    $needRes02 = Test-ControlSelected -ControlId 'RES-02' -Area $area -Context $Context
    $needRes03 = Test-ControlSelected -ControlId 'RES-03' -Area $area -Context $Context
    $needRes04 = Test-ControlSelected -ControlId 'RES-04' -Area $area -Context $Context
    $needRes05 = Test-ControlSelected -ControlId 'RES-05' -Area $area -Context $Context
    $needRes06 = Test-ControlSelected -ControlId 'RES-06' -Area $area -Context $Context
    $needRes07 = Test-ControlSelected -ControlId 'RES-07' -Area $area -Context $Context

    # Query Key Vaults once for RES-01 and RES-06
    $vaults = @()
    $kvErr = $null
    if ($needRes01 -or $needRes06) {
        try {
            $kvQuery = @"
Resources
| where type =~ 'microsoft.keyvault/vaults'
| project id, name, resourceGroup, type, tags,
          purgeProtection = properties.enablePurgeProtection,
          softDelete = properties.enableSoftDelete,
          publicNetworkAccess = tostring(properties.publicNetworkAccess),
          defaultAction = tostring(properties.networkAcls.defaultAction)
"@
            $rawVaults = Invoke-ArgQuery -Query $kvQuery -SubscriptionId $subId
            $vaults = @($rawVaults | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
        } catch {
            $kvErr = $_.Exception.Message
        }
    }

    # RES-01: Key Vault Purge Protection enabled
    if ($needRes01) {
        if ($kvErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-01' -Area $area -ControlName 'Key Vault Purge Protection enabled' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue "ARG query failed: $kvErr" `
                -ExpectedValue 'enablePurgeProtection = true' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($vaults.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-01' -Area $area -ControlName 'Key Vault Purge Protection enabled' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue '0 Key Vaults found in scope' `
                -ExpectedValue 'enablePurgeProtection = true' `
                -RemediationHint 'No Key Vaults to evaluate.'))
        } else {
            foreach ($kv in $vaults) {
                $ok = ($kv.purgeProtection -eq $true)
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-01' -Area $area -ControlName 'Key Vault Purge Protection enabled' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                    -CurrentValue $(if ($ok) { 'Enabled' } else { 'Disabled' }) `
                    -ExpectedValue 'enablePurgeProtection = true' `
                    -RemediationHint 'Enable Purge Protection on the Key Vault (note: irreversible once enabled).'))
            }
        }
    }

    # Query Storage Accounts once for RES-02 and RES-03
    $storageAccounts = @()
    $saErr = $null
    if ($needRes02 -or $needRes03) {
        try {
            $saQuery = @"
Resources
| where type =~ 'microsoft.storage/storageaccounts'
| project id, name, resourceGroup, type, kind, tags, skuName = tostring(sku.name)
"@
            $rawSas = Invoke-ArgQuery -Query $saQuery -SubscriptionId $subId
            $storageAccounts = @($rawSas | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })
        } catch {
            $saErr = $_.Exception.Message
        }
    }

    # RES-02: Storage Account Blob Soft Delete enabled
    if ($needRes02) {
        $minSoftDays = [int]$cfg.thresholds.minBlobSoftDeleteDays
        if ($saErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-02' -Area $area -ControlName "Storage Account Blob Soft Delete enabled (>= $minSoftDays days)" `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue "ARG query failed: $saErr" -ExpectedValue "enabled = true, days >= $minSoftDays" `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } else {
            $blobCapable = @($storageAccounts | Where-Object { $_.kind -ine 'FileStorage' })
            if ($blobCapable.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-02' -Area $area -ControlName "Storage Account Blob Soft Delete enabled (>= $minSoftDays days)" `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.storage/storageaccounts' `
                    -CurrentValue '0 Blob-capable Storage Accounts found in scope' `
                    -ExpectedValue "enabled = true, days >= $minSoftDays" `
                    -RemediationHint 'No Blob-capable Storage Accounts to evaluate.'))
            } else {
                foreach ($sa in $blobCapable) {
                    try {
                        $blobSvc = Invoke-ArmRestGet -Path "$($sa.id)/blobServices/default?api-version=2023-05-01"
                        $policy = $blobSvc.properties.deleteRetentionPolicy
                        $enabled = ($null -ne $policy -and $policy.enabled -eq $true)
                        $days = if ($enabled -and $null -ne $policy.days) { [int]$policy.days } else { 0 }
                        $ok = ($enabled -and $days -ge $minSoftDays)

                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'RES-02' -Area $area -ControlName "Storage Account Blob Soft Delete enabled (>= $minSoftDays days)" `
                            -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                            -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                            -CurrentValue $(if ($enabled) { "Enabled ($days days)" } else { 'Disabled' }) `
                            -ExpectedValue "Enabled (>= $minSoftDays days)" `
                            -RemediationHint "Enable Blob Soft Delete with retention of at least $minSoftDays days."))
                    } catch {
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'RES-02' -Area $area -ControlName "Storage Account Blob Soft Delete enabled (>= $minSoftDays days)" `
                            -Severity 'Medium' -Status 'Error' `
                            -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                            -CurrentValue "Failed to read blobServices properties: $($_.Exception.Message)" `
                            -ExpectedValue "Enabled (>= $minSoftDays days)" `
                            -RemediationHint 'Verify Reader access to Microsoft.Storage/storageAccounts/blobServices/read.'))
                    }
                }
            }
        }
    }

    # RES-03: Storage Account uses resilient redundancy (ZRS/GRS/GZRS)
    if ($needRes03) {
        $allowedSkus = @($cfg.thresholds.allowedStorageRedundancySkus)
        if ($saErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-03' -Area $area -ControlName 'Storage Account uses zone or geo-redundant replication' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue "ARG query failed: $saErr" -ExpectedValue "SKU in: $($allowedSkus -join ', ')" `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($storageAccounts.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-03' -Area $area -ControlName 'Storage Account uses zone or geo-redundant replication' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.storage/storageaccounts' `
                -CurrentValue '0 Storage Accounts found in scope' -ExpectedValue "SKU in: $($allowedSkus -join ', ')" `
                -RemediationHint 'No Storage Accounts to evaluate.'))
        } else {
            foreach ($sa in $storageAccounts) {
                $ok = ($allowedSkus -contains $sa.skuName)
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-03' -Area $area -ControlName 'Storage Account uses zone or geo-redundant replication' `
                    -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $sa.name -ResourceGroup $sa.resourceGroup -ResourceType $sa.type -ResourceId $sa.id `
                    -CurrentValue $sa.skuName `
                    -ExpectedValue "One of: $($allowedSkus -join ', ')" `
                    -RemediationHint 'Upgrade production Storage Account redundancy from LRS to ZRS, GRS, or GZRS (or exempt non-prod via tag/waiver).'))
            }
        }
    }

    # RES-04: Virtual Machines protected by Azure Backup
    if ($needRes04) {
        try {
            $vmQuery = @"
Resources
| where type =~ 'microsoft.compute/virtualmachines'
| project id, name, resourceGroup, type, tags
"@
            $vms = Invoke-ArgQuery -Query $vmQuery -SubscriptionId $subId
            $vms = @($vms | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($vms.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-04' -Area $area -ControlName 'Virtual Machines protected by Azure Backup' `
                    -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.compute/virtualmachines' `
                    -CurrentValue '0 Virtual Machines found in scope' `
                    -ExpectedValue 'VM protected in a Recovery Services Vault' `
                    -RemediationHint 'No Virtual Machines to evaluate.'))
            } else {
                $bkpQuery = @"
RecoveryServicesResources
| where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems'
| where tostring(properties.backupManagementType) =~ 'AzureIaasVM'
| project id,
          vmId = tolower(tostring(properties.sourceResourceId)),
          protectionState = tostring(properties.protectionState),
          vaultId = tostring(split(id, '/backupFabrics/')[0])
"@
                $protectedItems = Invoke-ArgQuery -Query $bkpQuery -SubscriptionId $subId
                $protectedMap = @{}
                foreach ($item in $protectedItems) {
                    if ($item.vmId) {
                        $vaultName = ($item.vaultId -split '/')[-1]
                        $protectedMap[$item.vmId] = "$($item.protectionState) (Vault: $vaultName)"
                    }
                }

                foreach ($vm in $vms) {
                    $key = $vm.id.ToLowerInvariant()
                    $isProtected = $protectedMap.ContainsKey($key)
                    $stateInfo = if ($isProtected) { $protectedMap[$key] } else { 'Not backed up in any Recovery Services Vault' }
                    $isHealthy = $isProtected -and ($stateInfo -notmatch '^ProtectionStopped')

                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'RES-04' -Area $area -ControlName 'Virtual Machines protected by Azure Backup' `
                        -Severity 'High' -Status $(if ($isHealthy) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $vm.name -ResourceGroup $vm.resourceGroup -ResourceType $vm.type -ResourceId $vm.id `
                        -CurrentValue $stateInfo `
                        -ExpectedValue 'Active Azure Backup protection in a Recovery Services Vault' `
                        -RemediationHint 'Enable Azure Backup for the VM in a Recovery Services Vault with an appropriate retention policy.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-04' -Area $area -ControlName 'Virtual Machines protected by Azure Backup' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.compute/virtualmachines' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue 'VM protected in a Recovery Services Vault' `
                -RemediationHint 'Verify Az.ResourceGraph permissions on RecoveryServicesResources.'))
        }
    }

    # RES-05: CanNotDelete Resource Lock on critical resources (supports Sub/RG/resource inheritance)
    if ($needRes05) {
        $criticalTypes = @($cfg.thresholds.criticalLockResourceTypes | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        if ($criticalTypes.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-05' -Area $area -ControlName 'CanNotDelete lock applied to critical resources' `
                -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'Critical Resources' `
                -CurrentValue 'No criticalLockResourceTypes configured in baseline.json' `
                -ExpectedValue 'CanNotDelete lock on resource, Resource Group, or Subscription' `
                -RemediationHint 'Configure criticalLockResourceTypes in config\baseline.json.'))
        } else {
            try {
                $locks = Invoke-ArmRestGet -Path "/subscriptions/$subId/providers/Microsoft.Authorization/locks?api-version=2020-05-01" -Paginate
                $deleteLockScopes = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)

                foreach ($lock in $locks) {
                    if ($lock.properties -and ($lock.properties.level -ieq 'CanNotDelete')) {
                        $scope = ($lock.id -replace '/providers/Microsoft\.Authorization/locks/[^/]+$', '')
                        if ($scope) { [void]$deleteLockScopes.Add($scope) }
                    }
                }

                $typeFilter = ($criticalTypes | ForEach-Object { "'$_'" }) -join ', '
                $critQuery = @"
Resources
| where tolower(type) in ($typeFilter)
| project id, name, resourceGroup, type, tags
"@
                $critResources = Invoke-ArgQuery -Query $critQuery -SubscriptionId $subId
                $critResources = @($critResources | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

                if ($critResources.Count -eq 0) {
                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'RES-05' -Area $area -ControlName 'CanNotDelete lock applied to critical resources' `
                        -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'Critical Resources' `
                        -CurrentValue '0 critical resources found in scope' `
                        -ExpectedValue 'CanNotDelete lock on resource, Resource Group, or Subscription' `
                        -RemediationHint 'No critical resources to evaluate.'))
                } else {
                    $subScope = "/subscriptions/$subId"
                    foreach ($res in $critResources) {
                        $rgScope = "/subscriptions/$subId/resourceGroups/$($res.resourceGroup)"
                        $lockOrigin = $null
                        if ($deleteLockScopes.Contains($res.id)) {
                            $lockOrigin = 'Resource level'
                        } elseif ($deleteLockScopes.Contains($rgScope)) {
                            $lockOrigin = 'Resource Group level (inherited)'
                        } elseif ($deleteLockScopes.Contains($subScope)) {
                            $lockOrigin = 'Subscription level (inherited)'
                        }

                        $ok = ($null -ne $lockOrigin)
                        $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                            -ControlId 'RES-05' -Area $area -ControlName 'CanNotDelete lock applied to critical resources' `
                            -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                            -ResourceName $res.name -ResourceGroup $res.resourceGroup -ResourceType $res.type -ResourceId $res.id `
                            -CurrentValue $(if ($ok) { "CanNotDelete lock ($lockOrigin)" } else { 'No CanNotDelete lock' }) `
                            -ExpectedValue 'CanNotDelete lock on resource, Resource Group, or Subscription' `
                            -RemediationHint 'Apply a CanNotDelete management lock on this resource or its Resource Group.'))
                    }
                }
            } catch {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-05' -Area $area -ControlName 'CanNotDelete lock applied to critical resources' `
                    -Severity 'Medium' -Status 'Error' -ResourceType 'Microsoft.Authorization/locks' `
                    -CurrentValue "Failed to evaluate locks: $($_.Exception.Message)" `
                    -ExpectedValue 'CanNotDelete lock on critical resources' `
                    -RemediationHint 'Verify Reader access to Microsoft.Authorization/locks.'))
            }
        }
    }

    # RES-06 (NEW): Key Vault Soft Delete enabled and Network ACLs restrict public access
    if ($needRes06) {
        if ($kvErr) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-06' -Area $area -ControlName 'Key Vault Soft Delete enabled and network access restricted' `
                -Severity 'High' -Status 'Error' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue "ARG query failed: $kvErr" `
                -ExpectedValue 'enableSoftDelete = true and (publicNetworkAccess = Disabled or networkAcls.defaultAction = Deny)' `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        } elseif ($vaults.Count -eq 0) {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-06' -Area $area -ControlName 'Key Vault Soft Delete enabled and network access restricted' `
                -Severity 'High' -Status 'NotApplicable' -ResourceType 'microsoft.keyvault/vaults' `
                -CurrentValue '0 Key Vaults found in scope' `
                -ExpectedValue 'enableSoftDelete = true and (publicNetworkAccess = Disabled or networkAcls.defaultAction = Deny)' `
                -RemediationHint 'No Key Vaults to evaluate.'))
        } else {
            foreach ($kv in $vaults) {
                $softDelOk = ($kv.softDelete -ne $false)
                $netOk = ($kv.publicNetworkAccess -ieq 'Disabled') -or ($kv.defaultAction -ieq 'Deny')
                $ok = ($softDelOk -and $netOk)
                $pna = if ($kv.publicNetworkAccess) { $kv.publicNetworkAccess } else { 'Enabled (default)' }
                $da  = if ($kv.defaultAction) { $kv.defaultAction } else { 'Allow (default)' }

                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-06' -Area $area -ControlName 'Key Vault Soft Delete enabled and network access restricted' `
                    -Severity 'High' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                    -ResourceName $kv.name -ResourceGroup $kv.resourceGroup -ResourceType $kv.type -ResourceId $kv.id `
                    -CurrentValue "enableSoftDelete=$softDelOk, publicNetworkAccess=$pna, networkAcls.defaultAction=$da" `
                    -ExpectedValue 'enableSoftDelete = true and (publicNetworkAccess = Disabled or networkAcls.defaultAction = Deny)' `
                    -RemediationHint 'Ensure Soft Delete is enabled and restrict Key Vault network access via Private Endpoint or networkAcls defaultAction=Deny.'))
            }
        }
    }

    # RES-07 (NEW): Recovery Services Vault redundancy, Soft Delete, and Immutability
    if ($needRes07) {
        $allowedRedundancy = if ($cfg.thresholds.allowedRecoveryVaultRedundancy) {
            @($cfg.thresholds.allowedRecoveryVaultRedundancy | ForEach-Object { [string]$_ })
        } else {
            @('GeoRedundant', 'ZoneRedundant')
        }
        $requireImmutable = ($cfg.thresholds.requireRecoveryVaultImmutability -eq $true)

        try {
            $rsvQuery = @"
Resources
| where type =~ 'microsoft.recoveryservices/vaults'
| project id, name, resourceGroup, type, tags,
          redundancy = tostring(properties.redundancySettings.standardTierStorageRedundancy),
          softDeleteState = tostring(properties.securitySettings.softDeleteSettings.softDeleteState),
          immutabilityState = tostring(properties.securitySettings.immutabilitySettings.state)
"@
            $rsvs = Invoke-ArgQuery -Query $rsvQuery -SubscriptionId $subId
            $rsvs = @($rsvs | Where-Object { -not (Test-ResourceExcluded -ResourceGroup $_.resourceGroup -Tags $_.tags -Config $cfg) })

            if ($rsvs.Count -eq 0) {
                $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                    -ControlId 'RES-07' -Area $area -ControlName 'Recovery Services Vault redundancy, Soft Delete, and Immutability configured' `
                    -Severity 'Medium' -Status 'NotApplicable' -ResourceType 'microsoft.recoveryservices/vaults' `
                    -CurrentValue '0 Recovery Services Vaults found in scope' `
                    -ExpectedValue "Redundancy in ($($allowedRedundancy -join ', ')), SoftDelete=Enabled/AlwaysOn" `
                    -RemediationHint 'No Recovery Services Vaults to evaluate.'))
            } else {
                foreach ($rsv in $rsvs) {
                    $redVal  = [string]$rsv.redundancy
                    $sdVal   = [string]$rsv.softDeleteState
                    $immVal  = if ([string]::IsNullOrWhiteSpace([string]$rsv.immutabilityState)) { 'Disabled' } else { [string]$rsv.immutabilityState }

                    if ([string]::IsNullOrWhiteSpace($redVal)) {
                        try {
                            $stCfg = Invoke-ArmRestGet -Path "$($rsv.id)/backupstorageconfig/vaultstorageconfig?api-version=2023-01-15"
                            if ($stCfg -and $stCfg.properties) {
                                $redVal = if ($stCfg.properties.storageModelType) { [string]$stCfg.properties.storageModelType } else { [string]$stCfg.properties.storageType }
                            }
                        } catch {
                            Write-Verbose "Could not read backupstorageconfig for $($rsv.name): $($_.Exception.Message)"
                        }
                    }

                    if ([string]::IsNullOrWhiteSpace($sdVal)) {
                        try {
                            $vCfg = Invoke-ArmRestGet -Path "$($rsv.id)/backupconfig/vaultconfig?api-version=2023-01-15"
                            if ($vCfg -and $vCfg.properties -and $vCfg.properties.softDeleteFeatureState) {
                                $sdVal = [string]$vCfg.properties.softDeleteFeatureState
                            }
                        } catch {
                            Write-Verbose "Could not read backupconfig for $($rsv.name): $($_.Exception.Message)"
                        }
                    }

                    if ([string]::IsNullOrWhiteSpace($redVal)) { $redVal = 'Unknown' }
                    if ([string]::IsNullOrWhiteSpace($sdVal))  { $sdVal  = 'Unknown' }

                    $issues = New-Object System.Collections.Generic.List[string]
                    if (-not ($allowedRedundancy -contains $redVal)) {
                        $issues.Add("redundancy=$redVal")
                    }
                    if ($sdVal -notin @('Enabled', 'AlwaysOn')) {
                        $issues.Add("softDelete=$sdVal")
                    }
                    if ($requireImmutable -and ($immVal -notin @('Locked', 'Unlocked'))) {
                        $issues.Add("immutability=$immVal")
                    }

                    $ok = ($issues.Count -eq 0)
                    $currSummary = "redundancy=$redVal, softDelete=$sdVal, immutability=$immVal"
                    $expSummary  = "Redundancy in ($($allowedRedundancy -join ', ')), SoftDelete=Enabled/AlwaysOn" + $(if ($requireImmutable) { ', Immutability=Locked/Unlocked' } else { ' (Immutability informational)' })

                    $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                        -ControlId 'RES-07' -Area $area -ControlName 'Recovery Services Vault redundancy, Soft Delete, and Immutability configured' `
                        -Severity 'Medium' -Status $(if ($ok) { 'Compliant' } else { 'NonCompliant' }) `
                        -ResourceName $rsv.name -ResourceGroup $rsv.resourceGroup -ResourceType $rsv.type -ResourceId $rsv.id `
                        -CurrentValue $(if ($ok) { $currSummary } else { "$currSummary | Gaps: $($issues -join '; ')" }) `
                        -ExpectedValue $expSummary `
                        -RemediationHint 'Configure GeoRedundant/ZoneRedundant backup storage (before registering workloads), keep Soft Delete AlwaysOn/Enabled, and enable Immutable Vault for ransomware resilience.'))
                }
            }
        } catch {
            $results.Add((New-CheckResult -SubscriptionId $subId -SubscriptionName $subName `
                -ControlId 'RES-07' -Area $area -ControlName 'Recovery Services Vault redundancy, Soft Delete, and Immutability configured' `
                -Severity 'Medium' -Status 'Error' -ResourceType 'microsoft.recoveryservices/vaults' `
                -CurrentValue "ARG query failed: $($_.Exception.Message)" `
                -ExpectedValue "Redundancy in ($($allowedRedundancy -join ', ')), SoftDelete=Enabled/AlwaysOn" `
                -RemediationHint 'Verify Az.ResourceGraph permissions.'))
        }
    }

    return ,$results.ToArray()
}
# --- END EMBEDDED: checks\05-ResilienceRecovery.ps1 ---

# --- BEGIN EMBEDDED: checks\06-Clusters.ps1 ---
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
# --- END EMBEDDED: checks\06-Clusters.ps1 ---

# --- BEGIN EMBEDDED: checks\07-Databases.ps1 ---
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
# --- END EMBEDDED: checks\07-Databases.ps1 ---

# --- BEGIN EMBEDDED: checks\08-DefenderCoverage.ps1 ---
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
# --- END EMBEDDED: checks\08-DefenderCoverage.ps1 ---
#endregion


$ErrorActionPreference = 'Stop'

# 2. Load configuration (external -ConfigPath if provided, else embedded default baseline.json)
if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
    if (-not (Test-Path -Path $ConfigPath)) {
        throw "Baseline configuration file not found at: $ConfigPath"
    }
    $config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
} else {
    $config = $script:EmbeddedBaselineJson | ConvertFrom-Json
}

Initialize-CoreApiState

# 3. Sign in over REST (or reuse the session created by Connect-AzureSecurity.ps1) & resolve target subscriptions
$azContext = Initialize-AzSecContext -BoundParameters $PSBoundParameters
if (-not $azContext -or -not $azContext.Account.Id) {
    throw 'No active Azure session could be established.'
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
$defenderInsights = New-Object System.Collections.Generic.List[object]
$collectInsights = (-not $SkipDefenderInsights) -and ($filterAreas.Count -eq 0 -or ($filterAreas -contains 'Defender for Cloud'))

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

    if ($collectInsights) {
        Write-UiLine "  [*] Collecting Defender for Cloud insights (secure score, recommendations, alerts)..." -ForegroundColor Yellow
        try {
            $defenderInsights.Add((Get-DefenderInsight -SubscriptionId $sub.Id -SubscriptionName $sub.Name))
        } catch {
            Write-UiLine "  [!] Defender for Cloud insights failed: $($_.Exception.Message)" -ForegroundColor DarkYellow
            $defenderInsights.Add([PSCustomObject]@{
                SubscriptionId = $sub.Id; SubscriptionName = $sub.Name; Status = 'Error'; Tier = 'Unknown'
                StatusDetail = $_.Exception.Message; EnabledPlans = @()
                SecureScore = [PSCustomObject]@{ Available = $false; Current = $null; Max = $null; Percentage = $null }
                SecureScoreControls = @(); RecommendationSummary = $null; Recommendations = @(); AlertSummary = $null; Alerts = @()
            })
        }
    }
}

$resultsArray = $allResults.ToArray()
$insightsArray = $defenderInsights.ToArray()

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
    DefenderForCloud = $insightsArray
    BaselineConfig = $config
    Results        = $resultsArray
}
Export-Utf8NoBomFile -Path $jsonFile -Content ($jsonPayload | ConvertTo-Json -Depth 12)
$resultsArray | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8

if (-not $SkipHtmlReport) {
    Export-BaselineHtmlReport -Results $resultsArray -Summary $summary -Metadata $metadata -OutputPath $htmlFile -ReportMode 'Audit' -Drift $drift -WaiversApplied $waiversApplied -DefenderInsights $insightsArray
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

if ($collectInsights) {
    Write-UiLine "Microsoft Defender for Cloud (informational, not part of the score):" -ForegroundColor Cyan
    foreach ($di in $insightsArray) {
        if ($di.Status -eq 'NotApplicable') {
            Write-UiLine ("  {0}: Not Applicable - Defender for Cloud is not enabled" -f $di.SubscriptionName) -ForegroundColor Gray
        } elseif ($di.Status -eq 'Error') {
            Write-UiLine ("  {0}: Error - {1}" -f $di.SubscriptionName, $di.StatusDetail) -ForegroundColor Red
        } else {
            $ss = if ($di.SecureScore.Available) { "{0}/{1} ({2}%)" -f $di.SecureScore.Current, $di.SecureScore.Max, $di.SecureScore.Percentage } else { 'Not Applicable' }
            $rc = if ($di.RecommendationSummary) { "{0} unhealthy ({1} High)" -f $di.RecommendationSummary.Unhealthy, $di.RecommendationSummary.High } else { 'n/a' }
            $ac = if ($di.AlertSummary) { "{0} in last {1}d ({2} active)" -f $di.AlertSummary.Total, $di.AlertSummary.LookbackDays, $di.AlertSummary.Active } else { 'n/a' }
            Write-UiLine ("  {0}: Secure Score {1} | Recommendations {2} | Alerts {3}" -f $di.SubscriptionName, $ss, $rc, $ac) -ForegroundColor White
        }
    }
    Write-UiLine "" -ForegroundColor White
}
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

