# Microsoft Graph / ARM REST client: paging, $batch, retry/throttle handling, CSV usage reports.
# All traffic goes through Invoke-AsoHttp so tests / demo mode can swap the transport ($script:AsoHttpHandler).

$script:AsoHttpHandler = $null
function Set-AsoHttpHandler([scriptblock]$Handler) { $script:AsoHttpHandler = $Handler }

function Invoke-AsoHttp {
    param([string]$Method = 'GET', [string]$Uri, [hashtable]$Headers = @{}, $Body, [int]$MaxRetries = 5, [switch]$Raw)
    if ($script:AsoHttpHandler) { return & $script:AsoHttpHandler $Method $Uri $Body }
    $ProgressPreference = 'SilentlyContinue'
    $attempt = 0
    while ($true) {
        $attempt++
        try {
            $p = @{ Method = $Method; Uri = $Uri; Headers = $Headers; UseBasicParsing = $true; ErrorAction = 'Stop'; TimeoutSec = $(if ($Method -eq 'GET') { 60 } else { 120 }) }
            if ($null -ne $Body) { $p.Body = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 20 -Compress }; $p.ContentType = 'application/json' }
            $resp = Invoke-WebRequest @p
            if ($Raw) { return $resp }
            if (-not $resp.Content) { return $null }
            $txt = if ($resp.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($resp.Content) } else { [string]$resp.Content }
            return ($txt | ConvertFrom-Json)
        }
        catch {
            $status = 0
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }
            $raVal = $null; try { $ra = $_.Exception.Response.Headers | Where-Object { $_.Key -eq 'Retry-After' } | Select-Object -First 1; if ($ra) { $raVal = [string]($ra.Value | Select-Object -First 1) } } catch { }
            if ((Test-AsoHttpRetryable -Method $Method -Status $status -Uri $Uri) -and $attempt -le $MaxRetries) {
                $delay = Get-AsoRetryDelay -RetryAfter $raVal -Attempt $attempt
                Write-AsoLog "HTTP $status on $Method $Uri - retry $attempt in ${delay}s" 'DEBUG'
                Start-Sleep -Seconds $delay
                continue
            }
            $detail = ''
            try { $detail = $_.ErrorDetails.Message } catch { }
            if ($Method -eq 'POST' -and $status -in 500, 502, 504 -and -not (Test-AsoHttpRetryable -Method $Method -Status $status -Uri $Uri)) {
                $detail = "Microsoft returned a server error. The object may have been created anyway - check the tenant before running this again (not retried automatically to avoid duplicates). $detail"
            }
            $e = New-Object System.Exception("HTTP $status $Method $(($Uri -split '\?')[0]) $detail".Trim(), $_.Exception)
            $e.Data['StatusCode'] = $status
            throw $e
        }
    }
}

function Test-AsoHttpRetryable {
    <# Which failures are safe to send again. Reads, PATCH/PUT/DELETE are idempotent; a POST that creates something is only
       retried when Microsoft certainly did not process it (429 throttled, 503 unavailable) - a 500/502/504 may have created
       the object already, and sending it again would deploy a duplicate policy. $batch POSTs are reads, so they are retried. #>
    param([string]$Method, [int]$Status, [string]$Uri)
    if ($Status -notin 429, 500, 502, 503, 504) { return $false }
    if ($Method -ne 'POST') { return $true }
    if ($Status -in 429, 503) { return $true }
    return [bool](($Uri -split '\?')[0] -match '/\$batch$')
}

function Get-AsoRetryDelay {
    <# Retry-After may be seconds or an HTTP date; it is honoured but capped at 120 s, with a little jitter so parallel jobs do not retry in lock-step. #>
    param([string]$RetryAfter, [int]$Attempt)
    $sec = 0
    if ($RetryAfter) {
        $n = 0; $d = [datetimeoffset]::MinValue
        if ([int]::TryParse($RetryAfter.Trim(), [ref]$n)) { $sec = $n }
        elseif ([datetimeoffset]::TryParse($RetryAfter, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { $sec = [int][math]::Ceiling(($d - [datetimeoffset]::UtcNow).TotalSeconds) }
    }
    if ($sec -le 0) { $sec = [int][math]::Min(30, [math]::Pow(2, $Attempt)) }
    $sec = [math]::Min(120, $sec)
    [double]$sec + (Get-Random -Minimum 0.0 -Maximum 1.0)
}

function Get-AsoStatusCode($Err) { try { [int]$Err.Exception.Data['StatusCode'] } catch { 0 } }

function Invoke-AsoGraph {
    <# GET (default) with automatic paging. -Uri may be relative ('/users') or absolute. #>
    param(
        [Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Uri,
        [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems = 0, [switch]$Write
    )
    if ($Uri -notmatch '^https?://') { $Uri = 'https://graph.microsoft.com/' + $(if ($Beta) { 'beta' } else { 'v1.0' }) + '/' + $Uri.TrimStart('/') }
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    while ($next) {
        $h = @{ Authorization = "Bearer $(Get-AsoToken -Tenant $Tenant -Resource $(if ($Write) { 'graphwrite' } else { 'graph' }))" }
        if ($Eventual) { $h['ConsistencyLevel'] = 'eventual' }
        $r = Invoke-AsoHttp -Method $Method -Uri $next -Headers $h -Body $Body
        if ($null -eq $r) { break }
        if ($r.PSObject.Properties['value'] -and $Method -eq 'GET') {
            foreach ($i in @($r.value)) { $items.Add($i) }
            $next = if ($NoPaging) { $null } else { [string]$r.'@odata.nextLink' }
            if ($MaxItems -gt 0 -and $items.Count -ge $MaxItems) {
                if ($next) { Write-AsoLog "List capped at $MaxItems items, more exist: $(($Uri -split '\?')[0]) ($($Tenant.DisplayName))" 'WARN' }   # never a silent cut
                break
            }
        } else { return $r }
    }
    $items.ToArray()
}

$script:AsoBatchFailures = New-Object System.Collections.Generic.List[string]
function Invoke-AsoGraphBatch {
    <# Requests: array of @{ id; url } (relative, e.g. '/servicePrincipals/{id}/owners'). Returns hashtable id -> body (or $null on error). #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][object[]]$Requests, [switch]$Beta, [switch]$Eventual)
    $out = @{}
    $base = 'https://graph.microsoft.com/' + $(if ($Beta) { 'beta' } else { 'v1.0' })
    for ($i = 0; $i -lt $Requests.Count; $i += 20) {
        $chunk = @($Requests[$i..([math]::Min($i + 19, $Requests.Count - 1))])
        $payload = @{ requests = @($chunk | ForEach-Object {
                    $r = @{ id = [string]$_.id; method = 'GET'; url = [string]$_.url }
                    if ($Eventual) { $r.headers = @{ ConsistencyLevel = 'eventual' } }
                    $r }) }
        $h = @{ Authorization = "Bearer $(Get-AsoToken -Tenant $Tenant -Resource graph)" }
        $resp = Invoke-AsoHttp -Method POST -Uri "$base/`$batch" -Headers $h -Body $payload
        foreach ($rr in @($resp.responses)) {
            $id = [string]$rr.id; $req = @($chunk | Where-Object { [string]$_.id -eq $id })[0]
            if ([int]$rr.status -in 429, 503, 504 -and $req) {
                # throttled inside the batch: wait as Microsoft asks and fetch that one again (no silent gaps in admin / member counts)
                $wait = 3; try { if ($rr.headers.'Retry-After') { $wait = [math]::Min(30, [int]$rr.headers.'Retry-After') } } catch { }
                Start-Sleep -Seconds $wait
                try { $one = Invoke-AsoGraph -Tenant $Tenant -Uri ($base + [string]$req.url) -Eventual:$Eventual; $out[$id] = $(if ($one -is [array]) { [pscustomobject]@{ value = @($one) } } else { $one }) } catch { $out[$id] = $null }
                continue
            }
            $b = if ([int]$rr.status -ge 200 -and [int]$rr.status -lt 300) { $rr.body } else { $null }
            $segNa = $false; if ([int]$rr.status -eq 400) { try { $segNa = [string]$rr.body.error.message -match 'Resource not found for the segment' } catch { } }   # the object type has no such sub-resource (e.g. installSummary of a web link / store app): nothing to read, not a refusal
            if (-not $b -and [int]$rr.status -notin 404, 410 -and -not $segNa) {
                # a refused item (403 role, 401...) must not silently become "nothing there": Add-AsoSafe turns these into a note and a Partial status
                $em = ''; try { $em = [string]$rr.body.error.message } catch { }
                if ($null -eq $script:AsoBatchFailures) { $script:AsoBatchFailures = New-Object System.Collections.Generic.List[string] }
                [void]$script:AsoBatchFailures.Add("HTTP $($rr.status)$(if ($em) { ': ' + $em })")
            }
            if ($b -and $b.PSObject.Properties['@odata.nextLink'] -and $b.'@odata.nextLink' -and $b.PSObject.Properties['value']) {
                # more than one page (e.g. a group with more than 100 members): follow the remaining pages
                try { $more = @(Invoke-AsoGraph -Tenant $Tenant -Uri ([string]$b.'@odata.nextLink')); $b = [pscustomobject]@{ value = @(@($b.value) + $more) } }
                catch {
                    # the first page is kept, but the list is incomplete: say so (Partial) instead of a silently low count
                    if ($null -eq $script:AsoBatchFailures) { $script:AsoBatchFailures = New-Object System.Collections.Generic.List[string] }
                    [void]$script:AsoBatchFailures.Add("Next page of $([string]$req.url) could not be read: $($_.Exception.Message)")
                }
            }
            $out[$id] = $b
        }
    }
    $out
}

function Get-AsoGraphCsvReport {
    # Graph usage reports (e.g. getSharePointSiteUsageDetail) return CSV via redirect.
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Path)
    $uri = 'https://graph.microsoft.com/v1.0/' + $Path.TrimStart('/')
    if ($script:AsoHttpHandler) { return @(& $script:AsoHttpHandler 'GET' $uri $null) }
    $h = @{ Authorization = "Bearer $(Get-AsoToken -Tenant $Tenant -Resource graph)" }
    $resp = Invoke-AsoHttp -Method GET -Uri $uri -Headers $h -Raw
    $txt = if ($resp.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($resp.Content) } else { [string]$resp.Content }
    $txt = $txt.TrimStart([char]0xFEFF)
    @($txt | ConvertFrom-Csv)
}

function Invoke-AsoArm {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ApiVersion, [string]$Filter)
    $uri = if ($Path -match '^https?://') { $Path } else { 'https://management.azure.com' + $Path }
    if ($uri -notmatch 'api-version=') { $uri += $(if ($uri.Contains('?')) { '&' } else { '?' }) + "api-version=$ApiVersion" }
    if ($Filter) { $uri += '&$filter=' + [uri]::EscapeDataString($Filter) }
    $items = New-Object System.Collections.Generic.List[object]
    $next = $uri
    while ($next) {
        $h = @{ Authorization = "Bearer $(Get-AsoToken -Tenant $Tenant -Resource arm)" }
        $r = Invoke-AsoHttp -Method GET -Uri $next -Headers $h
        if ($null -eq $r) { break }
        foreach ($i in @($r.value)) { $items.Add($i) }
        $next = [string]$r.nextLink
    }
    $items.ToArray()
}

function Get-AsoDirectoryObjectNames {
    # Resolve principal ids -> {id, displayName, type, upn}. directoryObjects/getByIds in chunks; ids it does not return (or when the call fails) are looked up one by one as group / user / service principal / device.
    param([Parameter(Mandatory)]$Tenant, [string[]]$Ids)
    $map = @{}
    $ids = @($Ids | Where-Object { $_ } | Select-Object -Unique)
    for ($i = 0; $i -lt $ids.Count; $i += 500) {
        $chunk = @($ids[$i..([math]::Min($i + 499, $ids.Count - 1))])
        try {
            $r = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri '/directoryObjects/getByIds' -Body @{ ids = $chunk; types = @('user', 'group', 'servicePrincipal', 'device', 'application', 'orgContact', 'directoryRole') }
            foreach ($o in @($r.value)) {
                $type = ([string]$o.'@odata.type') -replace '#microsoft.graph.', ''
                $map[[string]$o.id] = [pscustomobject]@{ Id = $o.id; Name = $o.displayName; Upn = $o.userPrincipalName; Type = $type; UserType = $o.userType; Enabled = $o.accountEnabled }
            }
        } catch { Write-AsoLog "getByIds failed: $($_.Exception.Message)" 'WARN' }
    }
    $miss = @($ids | Where-Object { -not $map.ContainsKey([string]$_) } | Select-Object -First 250)
    if ($miss.Count) {
        $reqs = @(); foreach ($id in $miss) { $reqs += @{ id = "g|$id"; url = "/groups/$id`?`$select=id,displayName" }; $reqs += @{ id = "u|$id"; url = "/users/$id`?`$select=id,displayName,userPrincipalName,userType,accountEnabled" }; $reqs += @{ id = "s|$id"; url = "/servicePrincipals/$id`?`$select=id,displayName" }; $reqs += @{ id = "d|$id"; url = "/devices/$id`?`$select=id,displayName" } }
        try {
            $res = Invoke-AsoGraphBatch -Tenant $Tenant -Requests $reqs
            foreach ($id in $miss) { foreach ($k in 'g', 'u', 's', 'd') { $o = $res["$k|$id"]; if ($o -and $o.displayName) { $map[[string]$id] = [pscustomobject]@{ Id = $id; Name = $o.displayName; Upn = $o.userPrincipalName; Type = @{ g = 'group'; u = 'user'; s = 'servicePrincipal'; d = 'device' }[$k]; UserType = $o.userType; Enabled = $o.accountEnabled }; break } } }
        } catch { Write-AsoLog "Name lookup by id failed: $($_.Exception.Message)" 'WARN' }
    }
    $map
}
