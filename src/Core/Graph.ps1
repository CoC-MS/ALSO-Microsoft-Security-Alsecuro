# Microsoft Graph / ARM REST client: paging, $batch, retry/throttle handling, CSV usage reports.
# All traffic goes through Invoke-AsoHttp so tests / demo mode can swap the transport ($script:AsoHttpHandler).

$script:AsoHttpHandler = $null
function Set-AsoHttpHandler([scriptblock]$Handler) { $script:AsoHttpHandler = $Handler }

function Invoke-AsoHttp {
    param([string]$Method = 'GET', [string]$Uri, [hashtable]$Headers = @{}, $Body, [int]$MaxRetries = 5, [switch]$Raw, [string]$TenantId = '')
    if ($script:AsoHttpHandler) { return & $script:AsoHttpHandler $Method $Uri $Body }
    $ProgressPreference = 'SilentlyContinue'
    $attempt = 0
    while ($true) {
        $attempt++
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $p = @{ Method = $Method; Uri = $Uri; Headers = $Headers; UseBasicParsing = $true; ErrorAction = 'Stop'; TimeoutSec = $(if ($Method -eq 'GET') { 60 } else { 120 }) }
            if ($null -ne $Body) { $p.Body = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 20 -Compress }; $p.ContentType = 'application/json' }
            $resp = Invoke-WebRequest @p
            Add-AsoApiMetric -Uri $Uri -Method $Method -Status $(if ([int]$resp.StatusCode) { [int]$resp.StatusCode } else { 200 }) -Ms $sw.ElapsedMilliseconds -Retries ($attempt - 1) -TenantId $TenantId
            if ($Raw) { return $resp }
            if (-not $resp.Content) { return $null }
            $txt = if ($resp.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($resp.Content) } else { [string]$resp.Content }
            return ($txt | ConvertFrom-Json)
        }
        catch {
            $status = 0
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }
            $raVal = $null; try { $ra = $_.Exception.Response.Headers | Where-Object { $_.Key -eq 'Retry-After' } | Select-Object -First 1; if ($ra) { $raVal = [string]($ra.Value | Select-Object -First 1) } } catch { }
            $final = -not ((Test-AsoHttpRetryable -Method $Method -Status $status -Uri $Uri -Attempt $attempt) -and $attempt -le $MaxRetries)
            Add-AsoApiMetric -Uri $Uri -Method $Method -Status $status -Ms $sw.ElapsedMilliseconds -Retries ($attempt - 1) -TenantId $TenantId -Failed:$final
            if (-not $final) {
                $delay = Get-AsoRetryDelay -RetryAfter $raVal -Attempt $attempt
                Write-AsoLog "HTTP $status on $Method $(($Uri -split '\?')[0]) - retry $attempt in ${delay}s" 'DEBUG'   # never the query string: filters can hold names
                Start-Sleep -Seconds $delay
                continue
            }
            $detail = ''
            try { $detail = $_.ErrorDetails.Message } catch { }
            if ($Method -eq 'POST' -and $status -in 500, 502, 504 -and -not (Test-AsoHttpRetryable -Method $Method -Status $status -Uri $Uri)) {
                $detail = "Microsoft returned a server error. The object may have been created anyway - check the tenant before running this again (not retried automatically to avoid duplicates). $detail"
            }
            $rid = ''; try { $rh = $_.Exception.Response.Headers | Where-Object { $_.Key -in 'request-id', 'x-ms-request-id', 'client-request-id' } | Select-Object -First 1; if ($rh) { $rid = [string]($rh.Value | Select-Object -First 1) } } catch { }
            if ($rid -and $detail -notmatch [regex]::Escape($rid)) { $detail = "$detail (request-id $rid)".Trim() }   # what Microsoft support asks for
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
    param([string]$Method, [int]$Status, [string]$Uri, [int]$Attempt = 1)
    # a read that failed on the way (network, DNS, timeout = status 0, or 408) is tried twice more; a write never is - it may have arrived
    if ($Status -in 0, 408) { return ($Method -eq 'GET' -and $Attempt -le 2) }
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

function Clear-AsoAccessToken($Tenant, [string]$Resource) {
    <# Drops ONE cached access token (this customer + resource) so the next Get-AsoToken renews it. The sign-in itself stays. #>
    $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    $client = switch ($Resource) { 'arm' { 'Arm' } 'armwrite' { 'ArmWrite' } 'graphwrite' { 'GraphWrite' } 'mdewrite' { 'GraphWrite' } default { 'Graph' } }
    (Get-AsoAuthState).Tokens.Remove("$client|$tid|$Resource")
}
function Invoke-AsoHttpAuthed {
    <# Invoke-AsoHttp with the customer's token; a 401 (token refused - the request was NOT carried out, so this is safe for writes too)
       renews that one token and sends the request once more. A second 401 is reported as before. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Resource, [string]$Method = 'GET', [string]$Uri, [hashtable]$Headers, $Body)
    $tid = [string]$Tenant.TenantId
    try { return Invoke-AsoHttp -Method $Method -Uri $Uri -Headers $Headers -Body $Body -TenantId $tid }
    catch {
        if ((Get-AsoStatusCode $_) -ne 401) { throw }
        Write-AsoLog "HTTP 401 for $($Tenant.DisplayName) ($Resource): renewing the access token once" 'INFO'
        Clear-AsoAccessToken $Tenant $Resource
        $h2 = @{}; foreach ($k in @($Headers.Keys)) { $h2[$k] = $Headers[$k] }; $h2['Authorization'] = "Bearer $(Get-AsoToken -Tenant $Tenant -Resource $Resource)"
        Invoke-AsoHttp -Method $Method -Uri $Uri -Headers $h2 -Body $Body -TenantId $tid
    }
}

# ---------- API metrics (in memory, shared by all jobs through the auth state; no data, no tokens, no query strings) ----------
function Get-AsoApiService([string]$Uri) {
    $h = ''; try { $h = ([uri]$Uri).Host.ToLowerInvariant() } catch { }
    if ($h -eq 'graph.microsoft.com') { 'Microsoft Graph' } elseif ($h -eq 'management.azure.com') { 'Azure Resource Manager' }
    elseif ($h -like '*.compliance.protection.outlook.com') { 'Purview (Security & Compliance)' } elseif ($h -eq 'outlook.office365.com') { 'Exchange Online' }
    elseif ($h -like 'api.security*.microsoft.com') { 'Defender for Endpoint' } elseif ($h -eq 'login.microsoftonline.com') { 'Sign-in (Entra ID)' } elseif ($h) { $h } else { 'other' }
}
function Get-AsoApiMetricStore {
    $s = Get-AsoAuthState
    if (-not $s.ContainsKey('ApiMetrics')) { [System.Threading.Monitor]::Enter($s.SyncRoot); try { if (-not $s.ContainsKey('ApiMetrics')) { $s['ApiMetrics'] = [hashtable]::Synchronized(@{ Since = [datetime]::UtcNow; Services = @{}; Tenants = @{}; Slow = (New-Object System.Collections.Generic.List[object]) }) } } finally { [System.Threading.Monitor]::Exit($s.SyncRoot) } }
    $s['ApiMetrics']
}
function Add-AsoApiMetric {
    param([string]$Uri, [string]$Method, [int]$Status, [long]$Ms, [int]$Retries = 0, [string]$TenantId = '', [switch]$Failed)
    try {
        $m = Get-AsoApiMetricStore; $svc = Get-AsoApiService $Uri
        $path = (($Uri -split '\?')[0] -replace '^https?://[^/]+', '') -replace '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '{id}'
        [System.Threading.Monitor]::Enter($m.SyncRoot)
        try {
            $x = $m.Services[$svc]; if (-not $x) { $x = @{ calls = 0; failed = 0; ms = [long]0; max = [long]0; e4 = 0; e5 = 0; t429 = 0; net = 0; retries = 0 }; $m.Services[$svc] = $x }
            $x.calls++; $x.ms += $Ms; if ($Ms -gt $x.max) { $x.max = $Ms }
            if ($Status -eq 429) { $x.t429++ } elseif ($Status -ge 500) { $x.e5++ } elseif ($Status -ge 400) { $x.e4++ } elseif ($Status -eq 0) { $x.net++ }
            if (-not $Failed -and ($Status -ge 400 -or $Status -eq 0)) { $x.retries++ }   # a failed attempt that is sent again
            if ($Failed) { $x.failed++ }
            if ($TenantId) { $k = $TenantId.ToLowerInvariant(); $t = $m.Tenants[$k]; if (-not $t) { $t = @{ calls = 0; failed = 0; t429 = 0 }; $m.Tenants[$k] = $t }; $t.calls++; if ($Failed) { $t.failed++ }; if ($Status -eq 429) { $t.t429++ } }
            if ($m.Slow.Count -lt 10 -or $Ms -gt $m.Slow[$m.Slow.Count - 1].ms) {
                $m.Slow.Add([pscustomobject]@{ service = $svc; method = $Method; path = $(if ($path.Length -gt 140) { $path.Substring(0, 140) } else { $path }); ms = $Ms; status = $Status; whenUtc = [datetime]::UtcNow.ToString('o') })
                $sorted = @($m.Slow | Sort-Object ms -Descending | Select-Object -First 10); $m.Slow.Clear(); foreach ($y in $sorted) { $m.Slow.Add($y) }
            }
        } finally { [System.Threading.Monitor]::Exit($m.SyncRoot) }
    } catch { }
}
function Get-AsoApiMetrics {
    <# A copy for the GUI (Settings > API diagnostics): counts per Microsoft service and per customer, the slowest calls (path without query). Never data or tokens. #>
    $m = Get-AsoApiMetricStore
    [System.Threading.Monitor]::Enter($m.SyncRoot)
    try {
        $svc = @(foreach ($k in @($m.Services.Keys | Sort-Object)) { $x = $m.Services[$k]; [pscustomobject]@{ service = $k; calls = $x.calls; failed = $x.failed; avgMs = $(if ($x.calls) { [int]($x.ms / $x.calls) } else { 0 }); maxMs = $x.max; errors4xx = $x.e4; errors5xx = $x.e5; throttled = $x.t429; network = $x.net; retried = $x.retries } })
        $tk = @($m.Tenants.Keys); $tv = @(foreach ($k in $tk) { $t = $m.Tenants[$k]; @{ id = $k; calls = $t.calls; failed = $t.failed; throttled = $t.t429 } })
        $slow = @($m.Slow.ToArray()); $since = $m.Since
    } finally { [System.Threading.Monitor]::Exit($m.SyncRoot) }
    $names = @{}; foreach ($c in @(Get-AsoCustomers)) { $names[([string]$c.TenantId).ToLowerInvariant()] = [string]$c.DisplayName }
    $ten = @($tv | ForEach-Object { [pscustomobject]@{ tenant = $(if ($names[$_.id]) { $names[$_.id] } else { $_.id }); calls = $_.calls; failed = $_.failed; throttled = $_.throttled } } | Sort-Object calls -Descending | Select-Object -First 25)
    [pscustomobject]@{ sinceUtc = $since.ToString('o'); services = @($svc); tenants = @($ten); slowest = $slow }
}

function Get-AsoStatusCode($Err) { try { [int]$Err.Exception.Data['StatusCode'] } catch { 0 } }

function Invoke-AsoGraph {
    <# GET (default) with automatic paging. -Uri may be relative ('/users') or absolute. #>
    param(
        [Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Uri,
        [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems = 0, [switch]$Write, [string]$Prefer = ''
    )
    if ($Uri -notmatch '^https?://') { $Uri = 'https://graph.microsoft.com/' + $(if ($Beta) { 'beta' } else { 'v1.0' }) + '/' + $Uri.TrimStart('/') }
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    $res = if ($Write) { 'graphwrite' } else { 'graph' }
    while ($next) {
        $h = @{ Authorization = "Bearer $(Get-AsoToken -Tenant $Tenant -Resource $res)" }
        if ($Eventual) { $h['ConsistencyLevel'] = 'eventual' }
        if ($Prefer) { $h['Prefer'] = $Prefer }   # e.g. include-unknown-enum-members (documented Graph header for evolvable enums)
        $r = Invoke-AsoHttpAuthed -Tenant $Tenant -Resource $res -Method $Method -Uri $next -Headers $h -Body $Body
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
$script:AsoBatchRetryWaits = 0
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
        $round = 0
        while ($chunk.Count) {
            $round++
            if ($round -gt 1) { $payload = @{ requests = @($chunk | ForEach-Object { $r = @{ id = [string]$_.id; method = 'GET'; url = [string]$_.url }; if ($Eventual) { $r.headers = @{ ConsistencyLevel = 'eventual' } }; $r }) } }
            $h = @{ Authorization = "Bearer $(Get-AsoToken -Tenant $Tenant -Resource graph)" }
            $resp = Invoke-AsoHttpAuthed -Tenant $Tenant -Resource graph -Method POST -Uri "$base/`$batch" -Headers $h -Body $payload
            $again = New-Object System.Collections.Generic.List[object]; $wait = 0
            foreach ($rr in @($resp.responses)) {
                $id = [string]$rr.id; $req = @($chunk | Where-Object { [string]$_.id -eq $id })[0]
                if ([int]$rr.status -in 429, 503, 504 -and $req) {
                    # throttled inside the batch: collect them, wait ONCE as long as Microsoft asks (longest Retry-After), then send them again together
                    $ra = 3; try { if ($rr.headers.'Retry-After') { $ra = [math]::Min(30, [int]$rr.headers.'Retry-After') } } catch { }
                    if ($round -le 3) { $again.Add($req); $wait = [math]::Max($wait, $ra); continue }
                    # still throttled after 3 batch rounds: that one item on its own (with the normal per-request retries) - no silent gaps in admin / member counts
                    try { $one = Invoke-AsoGraph -Tenant $Tenant -Uri ($base + [string]$req.url) -Eventual:$Eventual; $out[$id] = $(if ($one -is [array]) { [pscustomobject]@{ value = @($one) } } else { $one }) } catch { $out[$id] = $null; if ($null -eq $script:AsoBatchFailures) { $script:AsoBatchFailures = New-Object System.Collections.Generic.List[string] }; [void]$script:AsoBatchFailures.Add("Throttled by Microsoft, not read: $([string]$req.url)") }
                    continue
                }
                $b = if ([int]$rr.status -ge 200 -and [int]$rr.status -lt 300) { $rr.body } else { $null }
                $segNa = $false; if ([int]$rr.status -eq 400) { try { $segNa = [string]$rr.body.error.message -match 'Resource not found for the segment' } catch { } }   # the object type has no such sub-resource (e.g. installSummary of a web link / store app): nothing to read, not a refusal
                if (-not $b -and [int]$rr.status -notin 404, 410 -and -not $segNa) {
                    # a refused item (403 role, 401...) must not silently become "nothing there": Add-AsoSafe turns these into a note and a Partial status
                    $em = ''; try { $em = [string]$rr.body.error.message } catch { }
                    if ($null -eq $script:AsoBatchFailures) { $script:AsoBatchFailures = New-Object System.Collections.Generic.List[string] }
                    [void]$script:AsoBatchFailures.Add("HTTP $($rr.status)$(if ($em) { ': ' + $em })$(if ($req) { ' [' + (([string]$req.url) -replace '\?.*$', '') + ']' })")   # the request path (no query) says WHICH item was refused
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
            if ($again.Count) { $script:AsoBatchRetryWaits++; Start-Sleep -Seconds $wait }
            $chunk = $again.ToArray()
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
        $r = Invoke-AsoHttpAuthed -Tenant $Tenant -Resource arm -Method GET -Uri $next -Headers $h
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
