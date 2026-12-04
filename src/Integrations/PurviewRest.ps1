# Microsoft Purview / Exchange Online over REST (the way CIPP does it): Security & Compliance and Exchange cmdlets are sent to Microsoft's admin API (InvokeCommand)
# with a normal OAuth token - no ExchangeOnlineManagement module, no hidden PowerShell window, no module sign-in. Works for direct customers and for GDAP customers
# (the partner's Purview sign-in is redeemed for the customer tenant). The same job scripts as the module worker run here: every cmdlet they call is a small proxy function.

$script:AsoCcHost = @{}
$script:AsoCcModuleVersion = '3.9.2'

function Get-AsoCcErrText($Err) {
    # Microsoft's own error text from the admin API (details -> inner exception -> message), never a raw JSON dump
    $raw = ''; try { $raw = [string]$Err.ErrorDetails.Message } catch { }
    if (-not $raw) { $m = [string]$Err.Exception.Message; $i = $m.IndexOf('{'); if ($i -ge 0) { $raw = $m.Substring($i) } }
    $msg = ''
    if ($raw) {
        try {
            $j = $raw | ConvertFrom-Json -ErrorAction Stop
            $d = @($j.error.details | ForEach-Object { [string]$_.message } | Where-Object { $_ })
            $msg = if ($d.Count) { $d -join ' ' } elseif ($j.error.innererror.internalException.message) { [string]$j.error.innererror.internalException.message } elseif ($j.error.innererror.message) { [string]$j.error.innererror.message } else { [string]$j.error.message }
        } catch { }
    }
    if (-not $msg) { $msg = [string]$Err.Exception.Message }
    ($msg -replace '\s+', ' ').Trim()
}

function Get-AsoInitialDomain($Tenant) {
    # the <name>.onmicrosoft.com domain (Security & Compliance routes on it); remembered on the customer
    $c = Get-AsoCustomer $Tenant.TenantId
    if ($c -and $c.PSObject.Properties['InitialDomain'] -and $c.InitialDomain) { return [string]$c.InitialDomain }
    $d = ''
    try { $d = [string](@(Invoke-AsoGraph -Tenant $Tenant -Uri '/domains?$select=id,isInitial') | Where-Object { $_.isInitial } | Select-Object -First 1).id } catch { }
    if (-not $d -and ([string]$Tenant.DefaultDomain) -like '*.onmicrosoft.com') { $d = [string]$Tenant.DefaultDomain }
    if ($d) { try { [void](Set-AsoCustomer -TenantId $Tenant.TenantId -InitialDomain $d) } catch { } }
    $d
}

function Get-AsoComplianceHost($Tenant, [string]$Token) {
    # region discovery: the AutogenSession banner redirects to the customer's Security & Compliance pod (cached per customer)
    $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    if ($script:AsoCcHost.ContainsKey($tid)) { return $script:AsoCcHost[$tid] }
    # remembered on disk too: every Purview job runs in its own runspace and would otherwise ask Microsoft again (one extra round trip per job)
    $hf = Join-Path (Get-AsoPurviewDir) 'cc-hosts.json'; $known = @{}
    try { if (Test-Path -LiteralPath $hf) { $j = Get-Content -LiteralPath $hf -Raw | ConvertFrom-Json; foreach ($pr in $j.PSObject.Properties) { $known[$pr.Name] = [string]$pr.Value } } } catch { }
    if ($known[$tid] -match '^[a-z0-9]+\.ps\.compliance\.protection\.outlook\.com$|^ps\.compliance\.protection\.outlook\.com$') { $script:AsoCcHost[$tid] = $known[$tid]; return $known[$tid] }
    $h = 'ps.compliance.protection.outlook.com'; $found = $false
    try {
        $req = [Net.HttpWebRequest]::Create("https://ps.compliance.protection.outlook.com/adminapi/beta/$tid/EXOBanner('AutogenSession')?Version=$($script:AsoCcModuleVersion)")
        $req.Method = 'GET'; $req.AllowAutoRedirect = $false; $req.Timeout = 30000; $req.Headers['Authorization'] = "Bearer $Token"
        $resp = $null
        try { $resp = $req.GetResponse() } catch { $ex = $_.Exception; while ($ex -and -not ($ex -is [Net.WebException])) { $ex = $ex.InnerException }; if ($ex) { $resp = $ex.Response } }
        if ($resp) {
            $loc = [string]$resp.Headers['Location']; $resp.Close()
            if ($loc) { $first = (([uri]$loc).Host -split '\.')[0]; if ($first -match '^[a-z0-9]+$') { $h = "$first.ps.compliance.protection.outlook.com"; $found = $true } }
        }
    } catch { Write-AsoLog "Security & Compliance region lookup for $($Tenant.DisplayName): $($_.Exception.Message)" 'INFO' }
    $script:AsoCcHost[$tid] = $h
    if ($found) { try { $known[$tid] = $h; ConvertTo-Json -InputObject $known | Set-Content -LiteralPath $hf -Encoding UTF8 } catch { } }   # only a real answer is remembered (a failed lookup is asked again next time)
    $h
}

# Exchange Online cmdlets (the unified audit log switch, mail flow and Defender for Office 365 live in Exchange, not in Security & Compliance)
$script:AsoExoNouns = 'AdminAuditLogConfig|OrganizationConfig|HostedContentFilter(Policy|Rule)|HostedOutboundSpamFilter(Policy|Rule)|HostedConnectionFilterPolicy|AntiPhish(Policy|Rule)|MalwareFilter(Policy|Rule)|SafeLinks(Policy|Rule)|SafeAttachment(Policy|Rule)|AtpPolicyForO365|EOPProtectionPolicyRule|ATPProtectionPolicyRule|TransportRule|QuarantinePolicy|DkimSigningConfig|RemoteDomain|InboundConnector|OutboundConnector|AcceptedDomain|TransportConfig|ExternalInOutlook|OwaMailboxPolicy|Mailbox|InboxRule|MailboxStatistics|CASMailbox|MailboxPermission|RecipientPermission|EXOMailbox'
function Test-AsoExoCmdlet([string]$Cmdlet) { $Cmdlet -match "^(Get|Set|New|Remove|Enable|Disable)-($($script:AsoExoNouns))$" }

function Test-AsoCcReadCmdlet([string]$Cmdlet) { $Cmdlet -match '^(Get|Test|Search|Export|Read)-' }
function Find-AsoCcCreated {
    <# After a server error on New-X -Name N: returns the object when Get-X -Identity N finds it (the create went through), else $null. Other verbs: $null. #>
    param($Tenant, [string]$Cmdlet, [hashtable]$Params)
    if ($Cmdlet -notmatch '^New-(.+)$') { return $null }
    $name = ''; foreach ($k in 'Name', 'Identity', 'DisplayName') { if ($Params -and $Params.ContainsKey($k) -and $Params[$k]) { $name = [string]$Params[$k]; break } }
    if (-not $name) { return $null }
    try { $o = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Get-$($Matches[1])" -Params @{ Identity = $name }); if ($o.Count) { return $o[0] } } catch { }
    $null
}
function Test-AsoCcRemoved {
    <# After a timeout / server error on Remove-X -Identity I: asks Get-X -Identity I (up to 3 times, 15 s apart).
       'gone' = it no longer exists; 'pending' = Microsoft shows it as PendingDeletion; '' = still there or unknown (then the caller reports the error). Never re-sends the removal. #>
    param($Tenant, [string]$Cmdlet, [hashtable]$Params)
    if ($Cmdlet -notmatch '^Remove-(.+)$') { return '' }
    $get = "Get-$($Matches[1])"; $id = if ($Params -and $Params.ContainsKey('Identity')) { [string]$Params['Identity'] } else { '' }
    if (-not $id) { return '' }
    foreach ($i in 1..3) {
        $o = $null
        try { $o = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet $get -Params @{ Identity = $id }) }
        catch { if ([string]$_.Exception.Message -match "couldn't be found|could not be found|not found|doesn't exist|does not exist|ManagementObjectNotFound") { return 'gone' }; return '' }
        if (-not $o.Count) { return 'gone' }
        if (@($o[0].Mode, $o[0].DistributionStatus) | Where-Object { [string]$_ -match 'PendingDeletion' }) { return 'pending' }
        if ($i -lt 3) { Start-Sleep -Seconds 15 }
    }
    ''
}
function Invoke-AsoComplianceCmd {
    <# Runs ONE cmdlet through the admin API and returns its output objects (all pages). Throws Microsoft's error text. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Cmdlet, [hashtable]$Params = @{})
    if ($Tenant.Source -eq 'Demo' -and (Get-Command Invoke-AsoDemoExo -ErrorAction SilentlyContinue)) { return Invoke-AsoDemoExo -Tenant $Tenant -Cmdlet $Cmdlet -Params $Params }
    $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    $exo = Test-AsoExoCmdlet $Cmdlet
    $tok = Get-AsoIppsToken $Tenant $(if ($exo) { 'exo' } else { 'ipps' })
    if (-not $tok) { throw $(if ($script:AsoIppsLastError) { $script:AsoIppsLastError } else { "NotSignedIn: there is no Purview sign-in for '$($Tenant.DisplayName)'." }) }
    $mbx = if ($Cmdlet -eq 'Set-AdminAuditLogConfig') { '8cc370d3-822a-4ab8-a926-bb94bd0641a9' } else { 'bb558c35-97f1-4cb9-8ff7-d53741dc928c' }
    if ($exo) { $base = 'https://outlook.office365.com'; $anchor = "APP:SystemMailbox{$mbx}@$tid" }
    else {
        $base = 'https://' + (Get-AsoComplianceHost $Tenant $tok.AccessToken)
        $dom = Get-AsoInitialDomain $Tenant
        $anchor = if ($dom) { "UPN:SystemMailbox{$mbx}@$dom" } else { "APP:SystemMailbox{$mbx}@$tid" }
    }
    $p = @{}; foreach ($k in @($Params.Keys)) { $p[$k] = $Params[$k] }
    $body = ConvertTo-Json -Depth 20 -Compress -InputObject @{ CmdletInput = @{ CmdletName = $Cmdlet; Parameters = $p } }
    $h = @{ Authorization = "Bearer $($tok.AccessToken)"; Prefer = 'odata.maxpagesize=1000'; 'X-AnchorMailbox' = $anchor }
    $uri = "$base/adminapi/beta/$tid/InvokeCommand"
    $ProgressPreference = 'SilentlyContinue'
    # reads may be retried freely; a create / change / delete is only re-sent when Microsoft says it did NOT process it (429 = throttled, 401 = token refused)
    $isRead = Test-AsoCcReadCmdlet $Cmdlet; $reauth = $false
    # a removal that takes longer than 90 s is checked with a read instead of waiting the full 3 minutes (Microsoft finishes it in the background)
    $tmo = if ($Cmdlet -like 'Remove-*') { 90 } else { 180 }
    while ($uri) {
        $r = $null; $try = 0
        while ($true) {
            $try++
            $sw = [Diagnostics.Stopwatch]::StartNew()
            try { $r = Invoke-RestMethod -Method Post -Uri $uri -Headers $h -Body ([Text.Encoding]::UTF8.GetBytes($body)) -ContentType 'application/json; charset=utf-8' -TimeoutSec $tmo -ErrorAction Stop; Add-AsoApiMetric -Uri "$uri/$Cmdlet" -Method 'POST' -Status 200 -Ms $sw.ElapsedMilliseconds -Retries ($try - 1) -TenantId $tid; if ($sw.Elapsed.TotalSeconds -gt 20) { Write-AsoLog "Slow admin API call: $Cmdlet took $([int]$sw.Elapsed.TotalSeconds) s for $($Tenant.DisplayName)" 'INFO' }; break }
            catch {
                $st = 0; try { $st = [int]$_.Exception.Response.StatusCode } catch { }
                # HTTP 500 is also how the admin API answers ordinary cmdlet errors ("couldn't be found"): only retry what looks temporary
                # a bare 500 ("An error has occurred" / empty) is also how features the customer has no licence for answer: retry it once, quickly - not 4 times (that cost ~30 s per unlicensed area)
                $et = [string](Get-AsoCcErrText $_)
                $hard = $st -in 429, 502, 503, 504 -or ($st -eq 500 -and $et -match 'time(d)? ?out|temporar|try again|throttl|busy|unavailable')
                $soft = $st -eq 500 -and $et -match '^\s*$|internal server error|An error has occurred'
                if (-not $isRead) { $hard = $st -eq 429; $soft = $false }
                Add-AsoApiMetric -Uri "$uri/$Cmdlet" -Method 'POST' -Status $st -Ms $sw.ElapsedMilliseconds -Retries ($try - 1) -TenantId $tid -Failed:(-not (($hard -and $try -le 4) -or ($soft -and $try -le 1) -or ($st -eq 401 -and -not $reauth)))
                if ($st -eq 401 -and -not $reauth) {
                    $reauth = $true; (Get-AsoAuthState).Tokens.Remove("Ipps|$tid|$(if ($exo) { 'exo' } else { 'ipps' })")
                    $tok = Get-AsoIppsToken $Tenant $(if ($exo) { 'exo' } else { 'ipps' }); if ($tok) { $h.Authorization = "Bearer $($tok.AccessToken)"; continue }
                }
                if ($hard -and $try -le 4) { $ra = 0; try { $ra = [int]$_.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds } catch { }; Start-Sleep -Seconds ([math]::Min(30, [math]::Max($ra, 2 * $try))); continue }
                if ($soft -and $try -le 1) { Start-Sleep -Seconds 2; continue }
                if ($st -eq 401) { (Get-AsoAuthState).Tokens.Remove("Ipps|$tid|$(if ($exo) { 'exo' } else { 'ipps' })") }
                if (-not $isRead -and ($st -eq 0 -or $st -ge 500)) {
                    # the request may have been carried out before the error: a New-* is checked by name, so a created object is reported (and recorded for Undo), never re-created
                    $gone = Test-AsoCcRemoved -Tenant $Tenant -Cmdlet $Cmdlet -Params $Params
                    if ($gone -eq 'gone') { Write-AsoLog "$Cmdlet answered HTTP $st for $($Tenant.DisplayName), but a check shows the object is gone - treated as removed." 'WARN'; return }
                    if ($gone -eq 'pending') { Write-AsoLog "$Cmdlet answered HTTP $st for $($Tenant.DisplayName); Microsoft shows the object as PendingDeletion." 'WARN'; throw "PendingDeletion: Microsoft accepted the deletion and is still processing it (the request answered HTTP $st)." }
                    $found = Find-AsoCcCreated -Tenant $Tenant -Cmdlet $Cmdlet -Params $Params
                    if ($found) { Write-AsoLog "$Cmdlet answered HTTP $st for $($Tenant.DisplayName), but the object exists - treated as created." 'WARN'; return $found }
                    throw ("$Cmdlet failed (HTTP $st): " + (Get-AsoCcErrText $_) + ' The change may still have been carried out - check before running it again.')
                }
                $script:AsoCcFail = [int]$script:AsoCcFail + 1; $script:AsoCcLastFail = "HTTP $st $([string](Get-AsoCcErrText $_))"
                throw ("$Cmdlet failed$(if ($st -eq 404) { ' (HTTP 404 - not found)' }): " + (Get-AsoCcErrText $_))
            }
        }
        $script:AsoCcOk = [int]$script:AsoCcOk + 1; if (-not $isRead) { $script:AsoCcWrites = [int]$script:AsoCcWrites + 1 }   # this job got an answer from the admin API (see Invoke-AsoPurviewRestBody: module fallback)
        if ($null -eq $r) { break }
        $vals = if ($r.PSObject.Properties['value']) { $r.value } elseif ($r.PSObject.Properties['@adminapi.warnings']) { @() } else { $r }
        foreach ($v in @($vals)) { if ($null -ne $v) { $v } }
        $uri = if ($r.PSObject.Properties['@odata.nextLink']) { [string]$r.'@odata.nextLink' } else { '' }
    }
}

function Invoke-AsoCcProxy([string]$Cmdlet, [object[]]$A) {
    # turns "Get-Label -Identity x -ErrorAction Stop" / splatted calls into a parameter table and sends it to the admin API
    $p = @{}; $ea = 'Stop'; $i = 0; $isName = { param($x) $x -is [string] -and $x -match '^-[A-Za-z][A-Za-z0-9]*:?$' }
    while ($i -lt $A.Count) {
        $x = $A[$i]
        if (& $isName $x) {
            $k = ([string]$x).TrimStart('-').TrimEnd(':'); $colon = ([string]$x).EndsWith(':')
            if ($colon -or ($i + 1 -lt $A.Count -and -not (& $isName $A[$i + 1]))) { $v = $A[$i + 1]; $i += 2 } else { $v = $true; $i++ }
            if ($k -eq 'ErrorAction') { $ea = [string]$v; continue }
            if ($k -in 'Confirm', 'WarningAction', 'ErrorVariable', 'Verbose', 'Debug', 'OutVariable', 'InformationAction') { continue }
            if ($v -is [switch]) { $v = [bool]$v }
            $p[$k] = $v
        } else { $i++ }
    }
    # read in advance (in parallel) for this job: a parameterless read is answered from that result once; everything else goes to Microsoft as before
    if (-not $p.Count -and $script:AsoCcPrefetch -and $script:AsoCcPrefetch.ContainsKey($Cmdlet)) { $pre = $script:AsoCcPrefetch[$Cmdlet]; $script:AsoCcPrefetch.Remove($Cmdlet); return $pre }
    try { Invoke-AsoComplianceCmd -Tenant $script:AsoCcTenant -Cmdlet $Cmdlet -Params $p }
    catch { if ($ea -in 'SilentlyContinue', 'Ignore') { return }; throw }
}

function Invoke-AsoCcHttpBatch {
    <# Sends several admin API requests at the same time (at most -Throttle in flight). Each request: @{ Key; Uri; Body; Headers }.
       Returns key -> @{ Status; Text; Ms; Error } (Status 0 = no answer). Separate so tests can replace the transport. #>
    param([Parameter(Mandatory)][object[]]$Requests, [int]$Throttle = 4, [int]$TimeoutSec = 180)
    $client = [System.Net.Http.HttpClient]::new(); $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    $out = @{}; $queue = [System.Collections.Generic.Queue[object]]::new(); foreach ($r in $Requests) { $queue.Enqueue($r) }
    $running = [System.Collections.Generic.List[object]]::new()
    try {
        while ($queue.Count -or $running.Count) {
            while ($queue.Count -and $running.Count -lt $Throttle) {
                $r = $queue.Dequeue(); $msg = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, [string]$r.Uri)
                foreach ($k in $r.Headers.Keys) { [void]$msg.Headers.TryAddWithoutValidation([string]$k, [string]$r.Headers[$k]) }
                $msg.Content = [System.Net.Http.StringContent]::new([string]$r.Body, [Text.Encoding]::UTF8, 'application/json')
                $running.Add([pscustomobject]@{ Key = $r.Key; Task = $client.SendAsync($msg); Sw = [Diagnostics.Stopwatch]::StartNew(); Msg = $msg })
            }
            $i = [System.Threading.Tasks.Task]::WaitAny([System.Threading.Tasks.Task[]]@($running | ForEach-Object { $_.Task }))
            $done = $running[$i]; $running.RemoveAt($i)
            try { $resp = $done.Task.GetAwaiter().GetResult(); $txt = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult(); $out[$done.Key] = @{ Status = [int]$resp.StatusCode; Text = $txt; Ms = $done.Sw.ElapsedMilliseconds; Error = '' }; $resp.Dispose() }
            catch { $out[$done.Key] = @{ Status = 0; Text = ''; Ms = $done.Sw.ElapsedMilliseconds; Error = [string]$_.Exception.Message } }
            $done.Msg.Dispose()
        }
    } finally { $client.Dispose() }
    $out
}

function Invoke-AsoCcPrefetch {
    <#
      Reads several parameterless Security & Compliance cmdlets AT THE SAME TIME (Purview list: one request per area instead of one after another).
      Only clean answers (HTTP 2xx, all pages) are kept in $script:AsoCcPrefetch; anything else is left out, so the job sends that cmdlet the normal
      way (Invoke-AsoComplianceCmd: token renewal, throttling and unlicensed-area handling). Reads only - never a change.
    #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Cmdlets, [int]$Throttle = 4)
    $script:AsoCcPrefetch = @{}
    $list = @($Cmdlets | Where-Object { $_ -and (Test-AsoCcReadCmdlet $_) -and -not (Test-AsoExoCmdlet $_) } | Select-Object -Unique)
    if ($list.Count -lt 2 -or $Tenant.Source -eq 'Demo') { return 0 }   # one area gains nothing from running in parallel
    $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    $tok = Get-AsoIppsToken $Tenant 'ipps'; if (-not $tok) { return 0 }
    $base = 'https://' + (Get-AsoComplianceHost $Tenant $tok.AccessToken); $dom = Get-AsoInitialDomain $Tenant
    $anchor = if ($dom) { 'UPN:SystemMailbox{bb558c35-97f1-4cb9-8ff7-d53741dc928c}@' + $dom } else { 'APP:SystemMailbox{bb558c35-97f1-4cb9-8ff7-d53741dc928c}@' + $tid }
    $h = @{ Authorization = "Bearer $($tok.AccessToken)"; Prefer = 'odata.maxpagesize=1000'; 'X-AnchorMailbox' = $anchor }
    $uri = "$base/adminapi/beta/$tid/InvokeCommand"
    $req = @($list | ForEach-Object { @{ Key = $_; Uri = $uri; Headers = $h; Body = (ConvertTo-Json -Depth 5 -Compress -InputObject @{ CmdletInput = @{ CmdletName = $_; Parameters = @{} } }) } })
    $res = Invoke-AsoCcHttpBatch -Requests $req -Throttle $Throttle
    $kept = 0
    foreach ($c in $list) {
        $r = $res[$c]; if (-not $r) { continue }
        Add-AsoApiMetric -Uri "$uri/$c" -Method 'POST' -Status ([int]$r.Status) -Ms ([int64]$r.Ms) -Retries 0 -TenantId $tid -Failed:(-not ($r.Status -ge 200 -and $r.Status -lt 300))
        if (-not ($r.Status -ge 200 -and $r.Status -lt 300)) { continue }   # left to the normal path (it retries / renews / explains)
        try {
            $j = $r.Text | ConvertFrom-Json -ErrorAction Stop
            $items = New-Object System.Collections.Generic.List[object]
            $vals = if ($j.PSObject.Properties['value']) { $j.value } elseif ($j.PSObject.Properties['@adminapi.warnings']) { @() } else { $j }
            foreach ($v in @($vals)) { if ($null -ne $v) { $items.Add($v) } }
            $next = if ($j.PSObject.Properties['@odata.nextLink']) { [string]$j.'@odata.nextLink' } else { '' }
            while ($next) {   # more pages (rare for these lists): fetched one after another
                $pg = Invoke-RestMethod -Method Post -Uri $next -Headers $h -Body ([Text.Encoding]::UTF8.GetBytes($req[[array]::IndexOf($list, $c)].Body)) -ContentType 'application/json; charset=utf-8' -TimeoutSec 180 -ErrorAction Stop
                foreach ($v in @($pg.value)) { if ($null -ne $v) { $items.Add($v) } }
                $next = if ($pg.PSObject.Properties['@odata.nextLink']) { [string]$pg.'@odata.nextLink' } else { '' }
            }
            $script:AsoCcPrefetch[$c] = $items.ToArray(); $kept++
        } catch { $script:AsoCcPrefetch.Remove($c) }   # not usable: the normal path reads it
    }
    $kept
}

function Add-AsoCcLog([string]$Text) {
    if (-not $script:AsoCcLog) { return }
    foreach ($try in 1..5) { try { [IO.File]::AppendAllText($script:AsoCcLog, $Text + "`r`n", (New-Object Text.UTF8Encoding($false))); return } catch { Start-Sleep -Milliseconds 100 } }
}

function Invoke-AsoPurviewRestBody {
    <# Runs a Purview job script (deploy / list / remove) with every Security & Compliance cmdlet it uses answered by the admin API. Output goes to the job's log file, ending with ##DONE##. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Body, [Parameter(Mandatory)][string]$Log, [string[]]$Prefetch, [switch]$AllowFallback)
    $script:AsoCcTenant = $Tenant; $script:AsoCcLog = $Log; $script:AsoCcPrefetch = @{}
    $script:AsoCcOk = 0; $script:AsoCcFail = 0; $script:AsoCcWrites = 0; $script:AsoCcLastFail = ''; $fallback = ''
    $names = @([regex]::Matches($Body, '\b(Get|Set|New|Remove)-(Label|LabelPolicy|Dlp[A-Za-z]+|AutoSensitivityLabel[A-Za-z]+|Retention[A-Za-z]+|ComplianceTag|InsiderRiskPolicy|SupervisoryReview[A-Za-z0-9]+|AdminAuditLogConfig)\b') | ForEach-Object { $_.Value } | Select-Object -Unique)
    foreach ($n in $names) { Set-Item -Path "function:global:$n" -Value ([scriptblock]::Create('Invoke-AsoCcProxy ''' + $n + ''' $args')) }
    Set-Item -Path 'function:global:Write-Host' -Value { param([Parameter(Position = 0)]$Object, $ForegroundColor, $BackgroundColor, [switch]$NoNewline, $Separator) Add-AsoCcLog ([string]$Object) }
    try {
        Add-AsoCcLog 'Connected to Security & Compliance (Microsoft admin API, no PowerShell module).'
        if (@($Prefetch).Count -gt 1) {
            $pt = [Diagnostics.Stopwatch]::StartNew()
            try { $n = Invoke-AsoCcPrefetch -Tenant $Tenant -Cmdlets $Prefetch; if ($n) { $script:AsoCcOk += [int]$n; Add-AsoCcLog ("Read {0} of {1} area(s) at the same time in {2} s." -f $n, @($Prefetch).Count, [int]$pt.Elapsed.TotalSeconds) } }
            catch { $script:AsoCcPrefetch = @{}; Add-AsoCcLog ('Reading in parallel was not possible (' + $_.Exception.Message + ') - the areas are read one after another.') }
        }
        try { . ([scriptblock]::Create($Body)) } catch { Add-AsoCcLog ('ERROR: ' + $_.Exception.Message) }
    } finally {
        foreach ($n in @($names) + 'Write-Host') { Remove-Item -LiteralPath "Function:\$n" -Force -ErrorAction SilentlyContinue }
        $script:AsoCcPrefetch = @{}
        # The admin API answered NOT ONE call of this job and it is not a permission refusal: the route itself does not work (for example Microsoft changed it).
        # Nothing was changed, so the same job can safely run once through the documented ExchangeOnlineManagement module instead (Complete-AsoPurviewRestJob).
        if ($AllowFallback -and (Test-AsoCcRouteBroken)) { $fallback = [string]$script:AsoCcLastFail; Add-AsoCcLog "The Microsoft admin API did not answer any request of this job ($(if ($fallback.Length -gt 160) { $fallback.Substring(0, 160) } else { $fallback })) - nothing was changed. Running it through the ExchangeOnlineManagement module instead..." }
        else { Add-AsoCcLog '##DONE##' }
    }
    if ($fallback) { [pscustomobject]@{ AsoPurviewFallback = $fallback } }
}
function Test-AsoCcRouteBroken {
    <# $true when this job's admin API calls all failed, none succeeded, nothing was written, and the failure is not Microsoft refusing the account (a refusal would be the same through the module) #>
    if ([int]$script:AsoCcOk -gt 0 -or [int]$script:AsoCcWrites -gt 0 -or [int]$script:AsoCcFail -lt 1) { return $false }
    [string]$script:AsoCcLastFail -notmatch '^HTTP (401|403)\b|access.?denied|not authorized|unauthorized|forbidden|permission|role assignment|isn''t within your current|AADSTS'
}

function Test-AsoPurviewRest($Tenant) {
    # REST is used whenever a Purview sign-in (own or partner) gives a token for this customer
    if ($Tenant.Source -eq 'Demo') { return $false }
    if (-not (Get-AsoIppsSessionKey $Tenant)) { return $false }
    [bool](Get-AsoIppsToken $Tenant)
}
