#Requires -Version 5.1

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
