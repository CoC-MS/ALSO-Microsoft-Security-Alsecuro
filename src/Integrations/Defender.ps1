# Microsoft Defender for Endpoint API (api.securitycenter.microsoft.com): custom indicators (IP addresses, URLs / domains, file hashes, certificates).
# Same Microsoft sign-in as Graph (resource 'mde' / 'mdewrite' in Get-AsoToken); GDAP customers through the partner sign-in.

$script:AsoMdeHosts = @('https://api.securitycenter.microsoft.com', 'https://api.security.microsoft.com')
$script:AsoMdeTypes = @('FileSha1', 'FileSha256', 'FileMd5', 'CertificateThumbprint', 'IpAddress', 'DomainName', 'Url')
$script:AsoMdeActions = @('Allowed', 'Audit', 'Warn', 'Block', 'BlockAndRemediate', 'AlertAndBlock', 'Alert')
$script:AsoMdeSeverities = @('Informational', 'Low', 'Medium', 'High')
$script:AsoMdeMaxPerTenant = 15000
$script:AsoMdeBatch = 500

function Get-AsoMdeCloneTypes {
    @([pscustomobject]@{ Id = 'MdeIndicator'; Title = 'Defender for Endpoint: custom indicators (IP, URL / domain, file, certificate)'; Kind = 'collection'; Transport = 'mde'; Key = 'key'; IdProp = 'id'; Order = 30; Risk = 'Medium'; Backup = $true; Beta = $false; Update = 'POST' })
}

function Invoke-AsoMde {
    <# One Defender for Endpoint API call. Retries throttling / server errors, falls back to the second API host. Errors: 'MdeNotAvailable: <reason>' when the tenant has no Defender for Endpoint or the app lacks the permission. #>
    param([Parameter(Mandatory)]$Tenant, [string]$Method = 'GET', [Parameter(Mandatory)][string]$Path, $Body, [switch]$Write)
    if ($Tenant.Source -eq 'Demo') { return Invoke-AsoDemoMde -Tenant $Tenant -Method $Method -Path $Path -Body $Body }
    $tok = Get-AsoToken -Tenant $Tenant -Resource $(if ($Write) { 'mdewrite' } else { 'mde' })
    $h = @{ Authorization = "Bearer $tok" }
    $json = if ($null -ne $Body) { $Body | ConvertTo-Json -Depth 20 -Compress } else { $null }
    $hostIdx = 0; $try = 0
    while ($true) {
        $try++
        $uri = if ($Path -match '^https://') { $Path } else { $script:AsoMdeHosts[$hostIdx] + $Path }
        try {
            $p = @{ Method = $Method; Uri = $uri; Headers = $h; TimeoutSec = 120; ErrorAction = 'Stop' }
            if ($null -ne $json) { $p.Body = [Text.Encoding]::UTF8.GetBytes($json); $p.ContentType = 'application/json; charset=utf-8' }
            $sw = [Diagnostics.Stopwatch]::StartNew(); $res = Invoke-RestMethod @p; Add-AsoApiMetric -Uri $uri -Method $Method -Status 200 -Ms $sw.ElapsedMilliseconds -Retries ($try - 1) -TenantId ([string]$Tenant.TenantId); return $res
        } catch {
            $sc = 0; try { $sc = [int]$_.Exception.Response.StatusCode } catch { }
            Add-AsoApiMetric -Uri $uri -Method $Method -Status $sc -Ms $(if ($sw) { $sw.ElapsedMilliseconds } else { 0 }) -Retries ($try - 1) -TenantId ([string]$Tenant.TenantId) -Failed:(-not ($sc -in 429, 500, 502, 503, 504 -and $try -lt 5))
            $detail = ''; try { $detail = [string]$_.ErrorDetails.Message } catch { }
            if (($sc -eq 0 -or $sc -eq 404 -and $detail -notmatch 'indicator') -and $hostIdx -lt $script:AsoMdeHosts.Count - 1 -and $Path -notmatch '^https://') { $hostIdx++; continue }
            if ($sc -in 429, 500, 502, 503, 504 -and $try -lt 5) { $wait = 5 * $try; try { $ra = [int]$_.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds; if ($ra -gt 0) { $wait = [math]::Min(60, $ra) } } catch { }; Start-Sleep -Seconds $wait; continue }
            if ($sc -eq 401 -or ($sc -eq 403 -and $detail -match '(?i)not.*onboard|no.*license|tenant.*not.*(found|provisioned)|InvalidTenant')) { throw "MdeNotAvailable: Defender for Endpoint is not available in this tenant ($sc - no Defender for Endpoint / Defender for Business licence, or it was never set up)." }
            if ($sc -eq 403) { throw "MdeNotAvailable: access denied by Defender for Endpoint (403). The signed-in admin needs the Security Administrator role (GDAP), and the ALSecuro apps need the Defender for Endpoint permission (press 'Approve Defender for Endpoint access' - an administrator of the customer approves it on Microsoft's consent screen - then try again)." }
            $msg = $detail; try { $e = $detail | ConvertFrom-Json; if ($e.error.message) { $msg = [string]$e.error.message } } catch { }
            throw "Defender for Endpoint API $Method $Path failed ($sc): $(if ($msg) { $msg } else { $_.Exception.Message })"
        }
    }
}

function Get-AsoMdeIndicators {
    param([Parameter(Mandatory)]$Tenant)
    $out = New-Object System.Collections.Generic.List[object]
    $next = '/api/indicators'
    while ($next) {
        $r = Invoke-AsoMde -Tenant $Tenant -Path $next
        foreach ($i in @($r.value)) { if ($i) { $i | Add-Member -NotePropertyName key -NotePropertyValue "$($i.indicatorType)|$(([string]$i.indicatorValue).ToLowerInvariant())" -Force; $out.Add($i) } }
        $next = [string]$r.'@odata.nextLink'
        if ($out.Count -gt 50000) { break }
    }
    $out.ToArray()
}

function ConvertTo-AsoMdeProps {
    param($Item, [string]$Mode)
    $p = [ordered]@{}
    foreach ($k in 'indicatorType', 'indicatorValue', 'action', 'severity', 'title', 'description', 'recommendedActions', 'generateAlert', 'expirationTime', 'category', 'application', 'educateUrl') {
        $v = $Item.$k; if ($null -eq $v -or [string]$v -eq '') { continue }
        if ($k -eq 'expirationTime') { try { $v = ([datetime]$v).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $v = [string]$v } }
        $p[$k] = $(if ($v -is [bool]) { $v } else { [string]$v })
    }
    $mt = @($Item.mitreTechniques | Where-Object { $_ }); if ($mt.Count) { $p['mitreTechniques'] = @($mt | Sort-Object) }
    $notes = @()
    $rb = @($Item.rbacGroupNames | Where-Object { $_ })
    if ($rb.Count) { if ($Mode -eq 'Portable') { $notes += 'Limited to device groups of the source tenant - copied for all devices.' } else { $p['rbacGroupNames'] = @($rb | Sort-Object) } }
    @{ Props = $p; Notes = $notes; Needs = $false }
}

function ConvertTo-AsoMdeBody($Props) {
    $b = [ordered]@{}; foreach ($k in @($Props.Keys)) { if ($k -notmatch '^_') { $b[$k] = $Props[$k] } }
    if (-not $b.Contains('title') -or -not $b['title']) { $b['title'] = "$($b['indicatorType']) $($b['indicatorValue'])" }
    if (-not $b.Contains('description') -or -not $b['description']) { $b['description'] = $b['title'] }
    $b
}

function Invoke-AsoMdeApply {
    param($Tenant, $Row, $Props, [switch]$WhatIf)
    $o = @{ Outcome = ''; Detail = ''; Action = 'POST /api/indicators'; Id = [string]$Row.CurrentId; Created = $null; Updated = $null }
    if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = $(if ($Row.State -eq 'Missing') { 'Would create' } else { "Would update $(@($Row.Diff).Count) setting(s)" }); return $o }
    $prior = $null
    if ($Row.State -ne 'Missing') { $cur = @(Get-AsoMdeIndicators -Tenant $Tenant | Where-Object { [string]$_.id -eq [string]$Row.CurrentId -or $_.key -eq [string]$Row.Name }) | Select-Object -First 1; if ($cur) { $prior = (ConvertTo-AsoMdeProps -Item $cur -Mode 'Backup').Props } }
    $r = Invoke-AsoMde -Tenant $Tenant -Method POST -Path '/api/indicators' -Body (ConvertTo-AsoMdeBody $Props) -Write
    $o.Id = [string]$r.id
    if ($Row.State -eq 'Missing') { $o.Outcome = 'Created'; $o.Detail = 'Created'; $o.Created = [ordered]@{ transport = 'mde'; type = 'MdeIndicator'; name = [string]$Row.Name; id = [string]$r.id; uri = 'mde:/api/indicators' } }
    else { $o.Outcome = 'Updated'; $o.Detail = "Updated $(@($Row.Diff).Count) setting(s)"; if ($prior) { $o.Updated = [ordered]@{ transport = 'mde'; type = 'MdeIndicator'; name = [string]$Row.Name; id = [string]$r.id; method = 'POST'; path = 'mde:/api/indicators'; prior = $prior } } }
    $o
}

function Remove-AsoMdeIndicators($Tenant, [string[]]$Ids) {
    $ids2 = @($Ids | Where-Object { $_ }); $done = 0
    for ($i = 0; $i -lt $ids2.Count; $i += $script:AsoMdeBatch) {
        $chunk = @($ids2[$i..([math]::Min($i + $script:AsoMdeBatch, $ids2.Count) - 1)])
        try { [void](Invoke-AsoMde -Tenant $Tenant -Method POST -Path '/api/indicators/BatchDelete' -Body @{ IndicatorIds = @($chunk | ForEach-Object { [long]$_ }) } -Write) }
        catch { if ([string]$_.Exception.Message -match 'MdeNotAvailable') { throw }; foreach ($x in $chunk) { try { [void](Invoke-AsoMde -Tenant $Tenant -Method DELETE -Path "/api/indicators/$x" -Write) } catch { if ([string]$_.Exception.Message -notmatch '\(404\)') { throw } } } }
        $done += $chunk.Count
    }
    $done
}

function Undo-AsoMdeEntry {
    param($Tenant, $Entry, [string]$Kind)
    if ($Kind -eq 'updated') {
        $prior = $Entry.prior | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
        [void](Invoke-AsoMde -Tenant $Tenant -Method POST -Path '/api/indicators' -Body (ConvertTo-AsoMdeBody $prior) -Write); return 'Reverted'
    }
    $ids = if ($Entry.PSObject.Properties['ids'] -and @($Entry.ids).Count) { @($Entry.ids) } else { @([string]$Entry.id) }
    [void](Remove-AsoMdeIndicators $Tenant $ids)
    'Deleted'
}

# ---------- import file (Defender portal CSV format, or a plain list) ----------
function Get-AsoMdeTypeFor([string]$Value) {
    $v = $Value.Trim()
    if ($v -match '^[0-9a-fA-F]{64}$') { return 'FileSha256' }
    if ($v -match '^[0-9a-fA-F]{40}$') { return 'FileSha1' }
    if ($v -match '^[0-9a-fA-F]{32}$') { return 'FileMd5' }
    $ip = $null; if ([System.Net.IPAddress]::TryParse($v, [ref]$ip)) { return 'IpAddress' }
    if ($v -match '^(?i)https?://' -or $v -match '/') { return 'Url' }
    if ($v -match '^(?i)([a-z0-9-]+\.)+[a-z]{2,}$') { return 'DomainName' }
    ''
}
function Test-AsoMdeIndicator($Ind) {
    # returns '' when valid, else the reason (shown per row)
    $t = [string]$Ind.indicatorType; $v = [string]$Ind.indicatorValue; $a = [string]$Ind.action
    if (-not $v) { return 'No value.' }
    if ($t -notin $script:AsoMdeTypes) { return "Unknown type '$t' (use $($script:AsoMdeTypes -join ', '))." }
    switch ($t) {
        'FileSha256' { if ($v -notmatch '^[0-9a-fA-F]{64}$') { return 'Not a SHA-256 hash (64 hex characters).' } }
        'FileSha1' { if ($v -notmatch '^[0-9a-fA-F]{40}$') { return 'Not a SHA-1 hash (40 hex characters).' } }
        'FileMd5' { if ($v -notmatch '^[0-9a-fA-F]{32}$') { return 'Not an MD5 hash (32 hex characters).' } }
        'CertificateThumbprint' { if ($v -notmatch '^[0-9a-fA-F]{40}$') { return 'Not a certificate thumbprint (40 hex characters).' } }
        'IpAddress' { $ip = $null; if (-not [System.Net.IPAddress]::TryParse($v, [ref]$ip)) { return 'Not a valid IP address (ranges / CIDR are not supported by Defender).' }; if ($ip.AddressFamily -eq 'InterNetwork' -and $v -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)') { return 'Private IP addresses are not supported by Defender for Endpoint indicators.' } }
        'DomainName' { if ($v -notmatch '^(?i)([a-z0-9-]+\.)+[a-z]{2,}$') { return 'Not a valid domain name.' } }
        'Url' { if ($v -notmatch '^(?i)(https?://)?[^\s/]+\.[^\s/]+(/\S*)?$') { return 'Not a valid URL.' } }
    }
    if ($a -notin $script:AsoMdeActions) { return "Unknown action '$a' (use $($script:AsoMdeActions -join ', '))." }
    if ($t -in 'IpAddress', 'DomainName', 'Url' -and $a -in 'BlockAndRemediate') { return "Action '$a' is only for files and certificates (use Block, Warn, Audit or Allowed)." }
    if ($t -eq 'CertificateThumbprint' -and $a -notin 'Allowed', 'Block', 'BlockAndRemediate', 'Audit', 'AlertAndBlock', 'Alert') { return "Action '$a' is not allowed for certificates." }
    if ($t -like 'File*' -and $a -eq 'Warn') { return "Action 'Warn' is only for IP addresses, URLs and domains." }
    if ($Ind.severity -and [string]$Ind.severity -notin $script:AsoMdeSeverities) { return "Unknown severity '$($Ind.severity)'." }
    if ($Ind.expirationTime) { try { if (([datetime]$Ind.expirationTime).ToUniversalTime() -lt (Get-Date).ToUniversalTime()) { return 'Expiration time is in the past.' } } catch { return 'Expiration time is not a date.' } }
    if ([string]$Ind.title -and ([string]$Ind.title).Length -gt 200) { return 'Title is longer than 200 characters.' }
    ''
}

function ConvertFrom-AsoIndicatorFile {
    <# Parses an import file: Defender portal CSV (IndicatorType,IndicatorValue,ExpirationTime,Action,Severity,Title,Description,RecommendedActions,RbacGroups,Category,MitreTechniques,GenerateAlert),
       JSON (array of indicators) or a plain list (one value per line, type detected). Defaults fill empty columns. Returns @{ Valid; Invalid; Duplicates }. #>
    param([string]$Text, [hashtable]$Defaults = @{})
    $def = @{ action = 'Block'; severity = 'Medium'; generateAlert = $true; expirationDays = 0; title = ''; description = '' }; foreach ($k in $Defaults.Keys) { if ($null -ne $Defaults[$k] -and [string]$Defaults[$k] -ne '') { $def[$k] = $Defaults[$k] } }
    $Text = ([string]$Text).TrimStart([char]0xFEFF).Trim()
    $raw = @()
    if ($Text.StartsWith('[') -or $Text.StartsWith('{')) {
        $j = $Text | ConvertFrom-Json; $arr = if ($j.PSObject.Properties['value']) { @($j.value) } elseif ($j.PSObject.Properties['Indicators']) { @($j.Indicators) } else { @($j) }
        $i = 0; foreach ($x in $arr) { $i++; $h = @{ _line = $i }; foreach ($p in $x.PSObject.Properties) { $h[$p.Name.Substring(0, 1).ToLowerInvariant() + $p.Name.Substring(1)] = $p.Value }; $raw += $h }
    } else {
        $lines = @($Text -split "`r?`n")
        $first = [string]$lines[0]
        if ($first -match '(?i)indicator\s*value|indicatorvalue') {
            $sep = if (($first.Split(';').Count) -gt ($first.Split(',').Count)) { ';' } else { ',' }
            $rows = @($lines | ConvertFrom-Csv -Delimiter $sep); $i = 1
            foreach ($r in $rows) {
                $i++; $h = @{ _line = $i }
                foreach ($p in $r.PSObject.Properties) {
                    $n = ($p.Name -replace '\s', '').ToLowerInvariant(); $v = ([string]$p.Value).Trim()
                    switch ($n) { 'indicatortype' { $h.indicatorType = $v } 'indicatorvalue' { $h.indicatorValue = $v } 'expirationtime' { $h.expirationTime = $v } 'action' { $h.action = $v } 'severity' { $h.severity = $v } 'title' { $h.title = $v } 'description' { $h.description = $v }
                        'recommendedactions' { $h.recommendedActions = $v } 'rbacgroups' { $h.rbacGroupNames = @($v -split '[;|]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } 'category' { $h.category = $v } 'mitretechniques' { $h.mitreTechniques = @($v -split '[;|,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } 'generatealert' { if ($v) { $h.generateAlert = ($v -match '^(?i)(true|yes|1)$') } } }
                }
                $raw += $h
            }
        } else {
            $i = 0; foreach ($l in $lines) { $i++; $v = ($l -replace '#.*$', '').Trim().Trim(',', ';', '"'); if ($v) { $raw += @{ _line = $i; indicatorValue = $v } } }
        }
    }
    $valid = New-Object System.Collections.Generic.List[object]; $invalid = New-Object System.Collections.Generic.List[object]; $seen = @{}; $dup = 0
    $aliases = @{ ip = 'IpAddress'; ipaddress = 'IpAddress'; url = 'Url'; domain = 'DomainName'; domainname = 'DomainName'; sha256 = 'FileSha256'; filesha256 = 'FileSha256'; sha1 = 'FileSha1'; filesha1 = 'FileSha1'; md5 = 'FileMd5'; filemd5 = 'FileMd5'; certificate = 'CertificateThumbprint'; certificatethumbprint = 'CertificateThumbprint' }
    $actAliases = @{ allow = 'Allowed'; allowed = 'Allowed'; audit = 'Audit'; warn = 'Warn'; block = 'Block'; blockandremediate = 'BlockAndRemediate'; blockexecution = 'Block'; alertandblock = 'AlertAndBlock'; alert = 'Alert' }
    foreach ($h in $raw) {
        $v = ([string]$h.indicatorValue).Trim()
        $t = [string]$h.indicatorType; if ($t) { $tk = $t.ToLowerInvariant() -replace '\s', ''; if ($aliases.ContainsKey($tk)) { $t = $aliases[$tk] } } else { $t = Get-AsoMdeTypeFor $v }
        if ($t -like 'File*' -or $t -eq 'CertificateThumbprint') { $v = $v.ToLowerInvariant() }
        $a = if ($h.action) { [string]$h.action } else { [string]$def.action }; $ak = $a.ToLowerInvariant() -replace '\s', ''; if ($actAliases.ContainsKey($ak)) { $a = $actAliases[$ak] }
        if ($a -eq 'Block' -and $t -like 'File*' -and $def.fileAction) { $a = [string]$def.fileAction }
        $exp = [string]$h.expirationTime; if (-not $exp -and [int]$def.expirationDays -gt 0) { $exp = (Get-Date).ToUniversalTime().AddDays([int]$def.expirationDays).ToString('yyyy-MM-ddTHH:mm:ssZ') }
        $ind = [ordered]@{ indicatorType = $t; indicatorValue = $v; action = $a; severity = $(if ($h.severity) { (Get-Culture).TextInfo.ToTitleCase(([string]$h.severity).ToLowerInvariant()) } else { [string]$def.severity }) }
        $ind.title = if ($h.title) { [string]$h.title } elseif ($def.title) { [string]$def.title } else { "$t $v" }
        $ind.description = if ($h.description) { [string]$h.description } elseif ($def.description) { [string]$def.description } else { 'Imported with ALSecuro by ALSO Group' }
        if ($exp) { try { $ind.expirationTime = ([datetime]$exp).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $ind.expirationTime = $exp } }
        $ind.generateAlert = if ($null -ne $h.generateAlert) { [bool]$h.generateAlert } else { [bool]$def.generateAlert }
        if ($ind.action -in 'Allowed', 'Audit' -and $null -eq $h.generateAlert) { $ind.generateAlert = ($ind.action -eq 'Audit') }
        foreach ($k in 'recommendedActions', 'category') { if ($h[$k]) { $ind[$k] = [string]$h[$k] } }
        if (@($h.rbacGroupNames).Count) { $ind.rbacGroupNames = @($h.rbacGroupNames) }
        if (@($h.mitreTechniques).Count) { $ind.mitreTechniques = @($h.mitreTechniques) }
        $why = Test-AsoMdeIndicator ([pscustomobject]$ind)
        if ($why) { $invalid.Add([pscustomobject]@{ line = $h._line; value = [string]$h.indicatorValue; type = $t; reason = $why }); continue }
        $key = "$t|$($v.ToLowerInvariant())"; if ($seen.ContainsKey($key)) { $dup++; continue }; $seen[$key] = $true
        $valid.Add([pscustomobject]$ind)
    }
    if ($valid.Count -gt $script:AsoMdeMaxPerTenant) { throw "The file has $($valid.Count) indicators - Defender for Endpoint allows at most $($script:AsoMdeMaxPerTenant) per tenant." }
    @{ Valid = $valid.ToArray(); Invalid = $invalid.ToArray(); Duplicates = $dup }
}

function Compare-AsoMdeIndicators {
    <# What an import would do in one tenant: New / Update / Same per indicator (existing ones read first). #>
    param($Tenant, $Indicators, $Existing)
    $map = @{}; foreach ($e in @($Existing)) { if ($e) { $map[[string]$e.key] = $e } }
    $out = foreach ($i in @($Indicators)) {
        $k = "$($i.indicatorType)|$(([string]$i.indicatorValue).ToLowerInvariant())"
        $e = $map[$k]
        if (-not $e) { [pscustomobject]@{ Key = $k; State = 'New'; Indicator = $i; Existing = $null; Diff = @() }; continue }
        $have = (ConvertTo-AsoMdeProps -Item $e -Mode 'Backup').Props; $diff = @()
        foreach ($f in 'action', 'severity', 'title', 'description', 'expirationTime', 'generateAlert', 'recommendedActions', 'category') { if ($null -ne $i.$f -and [string]$i.$f -ne '' -and [string]$i.$f -ne [string]$have[$f]) { $diff += $f } }
        [pscustomobject]@{ Key = $k; State = $(if ($diff.Count) { 'Update' } else { 'Same' }); Indicator = $i; Existing = $have; Diff = $diff; Id = [string]$e.id }
    }
    @($out)
}

function Import-AsoMdeIndicators {
    <# Creates / updates indicators in ONE tenant in batches of 500 (POST /api/indicators/import). Returns @{ Results; RestorePoint }.
       The restore point lists the created ids (Undo deletes them) and the previous values of the updated ones. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Indicators, [switch]$WhatIf, [scriptblock]$OnProgress, [string]$Label = 'Defender for Endpoint indicators')
    $existing = @(Get-AsoMdeIndicators -Tenant $Tenant)
    $plan = @(Compare-AsoMdeIndicators -Tenant $Tenant -Indicators $Indicators -Existing $existing)
    $todo = @($plan | Where-Object { $_.State -ne 'Same' })
    $res = New-Object System.Collections.Generic.List[object]
    foreach ($p in @($plan | Where-Object State -eq 'Same')) { $res.Add([pscustomobject]@{ Type = 'MdeIndicator'; Name = $p.Key; Action = ''; Outcome = 'Unchanged'; Detail = 'Already in the tenant with the same settings'; Id = $p.Id; TenantId = $Tenant.TenantId; Tenant = $Tenant.DisplayName }) }
    $newCount = @($existing).Count + @($todo | Where-Object State -eq 'New').Count
    if ($newCount -gt $script:AsoMdeMaxPerTenant) { throw "This would bring the tenant to $newCount indicators - Defender for Endpoint allows at most $($script:AsoMdeMaxPerTenant)." }
    if ($WhatIf) {
        foreach ($p in $todo) { $res.Add([pscustomobject]@{ Type = 'MdeIndicator'; Name = $p.Key; Action = 'POST /api/indicators/import'; Outcome = 'WhatIf'; Detail = $(if ($p.State -eq 'New') { 'Would create' } else { "Would update: $($p.Diff -join ', ')" }); Id = [string]$p.Id; TenantId = $Tenant.TenantId; Tenant = $Tenant.DisplayName }) }
        return @{ Results = $res.ToArray(); RestorePoint = $null }
    }
    $rp = [ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = $Tenant.TenantId; tenantName = $Tenant.DisplayName; createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); snapshot = $Label; whatIf = $false; created = @(); updated = @(); deleted = @() }
    $createdIds = New-Object System.Collections.Generic.List[string]; $byKey = @{}; foreach ($p in $todo) { $byKey[$p.Key] = $p }
    $rpFile = $null
    try {
        for ($i = 0; $i -lt $todo.Count; $i += $script:AsoMdeBatch) {
            $chunk = @($todo[$i..([math]::Min($i + $script:AsoMdeBatch, $todo.Count) - 1)])
            if ($OnProgress) { & $OnProgress ("PROGRESS|{0}|{1}: {2}-{3} of {4}" -f [int](100 * $i / [math]::Max(1, $todo.Count)), $Tenant.DisplayName, ($i + 1), ($i + $chunk.Count), $todo.Count) }
            $body = @{ Indicators = @($chunk | ForEach-Object { ConvertTo-AsoMdeBody (ConvertTo-AsoOrderedFromObj $_.Indicator) }) }
            $r = Invoke-AsoMde -Tenant $Tenant -Method POST -Path '/api/indicators/import' -Body $body -Write
            $vals = @($r.value); $j = 0
            foreach ($c in $chunk) {
                $v = $(if ($j -lt $vals.Count) { $vals[$j] }); $j++
                # the response lists the indicators in the same order (indicator = value); matched by value when present
                $m = @($vals | Where-Object { $_ -and ([string]$_.indicator).ToLowerInvariant() -eq ([string]$c.Indicator.indicatorValue).ToLowerInvariant() }) | Select-Object -First 1; if ($m) { $v = $m }
                $failed = $v -and $v.isFailed
                $o = [ordered]@{ Type = 'MdeIndicator'; Name = $c.Key; Action = 'POST /api/indicators/import'; Outcome = ''; Detail = ''; Id = [string]$(if ($v) { $v.id }); TenantId = $Tenant.TenantId; Tenant = $Tenant.DisplayName }
                if ($failed) { $o.Outcome = 'Failed'; $o.Detail = [string]$v.failureReason }
                elseif ($c.State -eq 'New') { $o.Outcome = 'Created'; $o.Detail = 'Created'; if ($o.Id) { $createdIds.Add($o.Id) } }
                else { $o.Outcome = 'Updated'; $o.Detail = "Updated: $($c.Diff -join ', ')"; $rp.updated += [ordered]@{ transport = 'mde'; type = 'MdeIndicator'; name = $c.Key; id = [string]$c.Id; method = 'POST'; path = 'mde:/api/indicators'; prior = $c.Existing } }
                $res.Add([pscustomobject]$o)
            }
        }
    } catch {
        $err = Get-AsoErrText $_
        $doneKeys = @{}; foreach ($x in $res) { $doneKeys[$x.Name] = $true }
        foreach ($p in $todo) { if (-not $doneKeys.ContainsKey($p.Key)) { $res.Add([pscustomobject]@{ Type = 'MdeIndicator'; Name = $p.Key; Action = 'POST /api/indicators/import'; Outcome = 'Failed'; Detail = $err; Id = ''; TenantId = $Tenant.TenantId; Tenant = $Tenant.DisplayName }) } }
    } finally {
        if ($createdIds.Count) { $rp.created += [ordered]@{ transport = 'mde'; type = 'MdeIndicator'; name = "$($createdIds.Count) indicator(s)"; id = $createdIds[0]; ids = @($createdIds); uri = 'mde:/api/indicators' } }
        if ($rp.created.Count -or $rp.updated.Count) { $rpFile = New-AsoRestorePointPath $Tenant 'mde'; Save-AsoJson -Object $rp -Path $rpFile -Depth 20 }
    }
    @{ Results = $res.ToArray(); RestorePoint = $rpFile }
}
function ConvertTo-AsoOrderedFromObj($o) { $h = [ordered]@{}; if ($o -is [System.Collections.IDictionary]) { foreach ($k in $o.Keys) { $h[$k] = $o[$k] } } else { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }; $h }

function Get-AsoMdeStatus {
    <# Can ALSecuro use Defender for Endpoint in this tenant? @{ ok; count; reason } - reads the indicator list once (cached 10 minutes). #>
    param($Tenant)
    if (-not $script:AsoMdeStatusCache) { $script:AsoMdeStatusCache = @{} }
    $k = [string]$Tenant.TenantId; $c = $script:AsoMdeStatusCache[$k]
    if ($c -and ((Get-Date) - $c.At).TotalMinutes -lt 10) { return $c.Value }
    $v = try { $n = @(Get-AsoMdeIndicators -Tenant $Tenant).Count; @{ ok = $true; count = $n; reason = '' } } catch { @{ ok = $false; count = 0; reason = ([string]$_.Exception.Message -replace '^(MdeNotAvailable|NotSignedIn|NeedsReauth):\s*', '') } }
    $script:AsoMdeStatusCache[$k] = @{ At = Get-Date; Value = $v }
    $v
}
