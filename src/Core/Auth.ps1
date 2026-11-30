# Interactive sign-in (OAuth2 auth-code + PKCE, loopback redirect, system browser).
# - No web server is exposed: a one-shot listener on 127.0.0.1 receives the sign-in redirect and closes.
# - Access/refresh tokens live ONLY in memory (never written to disk) and die with the process.
# - Supports direct customer sign-in and partner (GDAP) sign-in that reaches many customer tenants.

$script:AsoClients = @{
    Graph = '14d82eec-204b-4c2f-b7e8-296a70dab67e'   # Microsoft Graph Command Line Tools
    Arm   = '1950a258-227b-4e31-a9cf-717495945fc2'   # Azure PowerShell
    GraphWrite = '14d82eec-204b-4c2f-b7e8-296a70dab67e'   # same public client, separate session with WRITE scopes (clone / restore only)
}
# Write scopes are requested ONLY when the operator explicitly enables changes for a tenant.
$script:AsoWriteScopes = @(
    'Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess', 'Policy.ReadWrite.Authorization', 'Policy.ReadWrite.AuthenticationMethod', 'Policy.ReadWrite.ConsentRequest',
    'Application.Read.All', 'DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementApps.ReadWrite.All'
)

# Read-only scopes used by the assessments (least privilege). Stage-1 enforcement uses its own elevated sign-in.
$script:AsoGraphScopes = @(
    'Organization.Read.All', 'Directory.Read.All', 'User.Read.All', 'Group.Read.All', 'GroupMember.Read.All',
    'Application.Read.All', 'DelegatedPermissionGrant.Read.All',
    'RoleManagement.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.Read.Directory',
    'PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup',
    'AuditLog.Read.All', 'Reports.Read.All', 'UserAuthenticationMethod.Read.All',
    'Policy.Read.All', 'Sites.Read.All', 'Device.Read.All',
    'DeviceManagementManagedDevices.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All',
    'SecurityAlert.Read.All', 'SecurityIncident.Read.All', 'SharePointTenantSettings.Read.All'
)
$script:AsoPartnerScopes = @('DelegatedAdminRelationship.Read.All', 'Organization.Read.All')

function New-AsoAuthState {
    [hashtable]::Synchronized(@{
            Sessions = [hashtable]::Synchronized(@{})   # "<client>|<tenantKey>" -> @{ RefreshToken; Account; HomeTenantId }
            Tokens   = [hashtable]::Synchronized(@{})   # "<client>|<tenantId>|<resource>" -> @{ AccessToken; Expires }
        })
}
function Set-AsoAuthState($State) { $script:AsoAuthState = $State }
function Get-AsoAuthState { if (-not $script:AsoAuthState) { $script:AsoAuthState = New-AsoAuthState }; $script:AsoAuthState }

function ConvertFrom-AsoJwt([string]$Jwt) {
    try {
        $p = $Jwt.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
    } catch { $null }
}

function Invoke-AsoBrowserSignIn {
    <#
      Opens the system browser, waits for the loopback redirect, redeems the code.
      Returns the raw token response (access_token, refresh_token, id_token, scope, expires_in).
    #>
    param(
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][string[]]$Scopes,        # fully-qualified, e.g. https://graph.microsoft.com/User.Read.All
        [string]$Authority = 'organizations',           # tenant id / domain / organizations
        [string]$LoginHint = '',
        [int]$TimeoutSeconds = 300
    )
    $b64 = { param([byte[]]$b) [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rand = { param($n) $x = New-Object byte[] $n; $rng.GetBytes($x); & $b64 $x }
    $verifier = & $rand 48
    $challenge = & $b64 ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier)))
    $state = & $rand 16
    $port = Get-Random -Minimum 49200 -Maximum 65000
    $redirect = "http://localhost:$port/"
    $scope = (@($Scopes) + 'offline_access' + 'openid' + 'profile') -join ' '
    $q = "client_id=$ClientId&response_type=code&response_mode=query&redirect_uri=$([uri]::EscapeDataString($redirect))" +
        "&scope=$([uri]::EscapeDataString($scope))&state=$state&code_challenge=$challenge&code_challenge_method=S256&prompt=select_account"
    if ($LoginHint) { $q += "&login_hint=$([uri]::EscapeDataString($LoginHint))" }
    $authUrl = "https://login.microsoftonline.com/$Authority/oauth2/v2.0/authorize?$q"

    $listener = New-Object Net.HttpListener
    $listener.Prefixes.Add($redirect)
    $listener.Start()
    try {
        if ($env:OS -like '*Windows*' -or $IsWindows) { Start-Process $authUrl } elseif ($IsMacOS) { & open $authUrl } else { & xdg-open $authUrl }
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $resp = $null
        while (-not $resp -and (Get-Date) -lt $deadline) {
            $task = $listener.GetContextAsync()
            while (-not $task.Wait(500)) { if ((Get-Date) -gt $deadline) { break } }
            if (-not $task.IsCompleted) { break }
            $ctx = $task.Result
            $qs = $ctx.Request.QueryString
            $ok = [bool]$qs['code']
            $isAuth = $ok -or $qs['error']
            $html = if (-not $isAuth) { '' } elseif ($ok) { '<h2>ALSO Secure by Default</h2><p>Sign-in complete. You can close this tab and return to the application.</p>' } else { '<h2>ALSO Secure by Default</h2><p>Sign-in failed. Return to the application for details.</p>' }
            $bytes = [Text.Encoding]::UTF8.GetBytes("<html><head><title>ALSO Secure by Default</title></head><body style='font-family:Segoe UI;margin:3em'>$html</body></html>")
            $ctx.Response.StatusCode = if ($isAuth) { 200 } else { 404 }
            $ctx.Response.ContentType = 'text/html; charset=utf-8'
            $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length); $ctx.Response.Close()
            if ($isAuth) { $resp = $qs }
        }
        if (-not $resp) { throw "Timed out waiting for browser sign-in ($TimeoutSeconds s)." }
        if ($resp['error']) { throw "$($resp['error']): $($resp['error_description'])" }
        if ($resp['state'] -ne $state) { throw 'Sign-in response state mismatch (possible tampering).' }
    }
    finally { try { $listener.Stop(); $listener.Close() } catch { } }

    $ProgressPreference = 'SilentlyContinue'
    Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$Authority/oauth2/v2.0/token" -Body @{
        client_id = $ClientId; grant_type = 'authorization_code'; code = $resp['code']; redirect_uri = $redirect; code_verifier = $verifier; scope = $scope }
}

function Connect-AsoTenant {
    <#
      Direct sign-in to one customer tenant (operator signs in with an admin account of that tenant, or a guest/GDAP identity).
      Registers the tenant in the customer list.
    #>
    param([string]$TenantHint = 'organizations', [string]$LoginHint = '')
    $state = Get-AsoAuthState
    $scopes = $script:AsoGraphScopes | ForEach-Object { "https://graph.microsoft.com/$_" }
    $tok = Invoke-AsoBrowserSignIn -ClientId $script:AsoClients.Graph -Scopes $scopes -Authority $TenantHint -LoginHint $LoginHint
    $id = ConvertFrom-AsoJwt $tok.id_token
    if (-not $id.tid) { throw 'Sign-in did not return a tenant id.' }
    $tid = $id.tid.ToLowerInvariant()
    $state.Sessions["Graph|$tid"] = @{ RefreshToken = $tok.refresh_token; Account = [string]$id.preferred_username; HomeTenantId = $tid }
    $state.Tokens["Graph|$tid|graph"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    $org = (Invoke-RestMethod -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id,displayName,verifiedDomains' -Headers @{ Authorization = "Bearer $($tok.access_token)" }).value | Select-Object -First 1
    $dom = ($org.verifiedDomains | Where-Object { $_.isInitial } | Select-Object -First 1).name
    $c = Set-AsoCustomer -TenantId $tid -DisplayName $org.displayName -DefaultDomain $dom -Source Direct -SignedInAs ([string]$id.preferred_username)
    Write-AsoLog "Signed in to tenant $($org.displayName) ($tid) as $($id.preferred_username)"
    $c
}

function Connect-AsoPartner {
    <#
      Partner (MSP) sign-in. Imports every GDAP customer so they can be assessed without further sign-ins.
      Requires an account in the partner tenant holding an active GDAP relationship with the customers.
    #>
    param([string]$LoginHint = '')
    $state = Get-AsoAuthState
    $scopes = ($script:AsoGraphScopes + $script:AsoPartnerScopes | Select-Object -Unique) | ForEach-Object { "https://graph.microsoft.com/$_" }
    $tok = Invoke-AsoBrowserSignIn -ClientId $script:AsoClients.Graph -Scopes $scopes -Authority 'organizations' -LoginHint $LoginHint
    $id = ConvertFrom-AsoJwt $tok.id_token
    $ptid = $id.tid.ToLowerInvariant()
    $state.Sessions["Graph|$ptid"] = @{ RefreshToken = $tok.refresh_token; Account = [string]$id.preferred_username; HomeTenantId = $ptid }
    $state.Tokens["Graph|$ptid|graph"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    $h = @{ Authorization = "Bearer $($tok.access_token)" }
    $uri = 'https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminCustomers'
    $added = New-Object System.Collections.Generic.List[object]
    while ($uri) {
        $r = Invoke-RestMethod -Uri $uri -Headers $h
        foreach ($cu in @($r.value)) {
            if (-not $cu.tenantId) { continue }
            $added.Add((Set-AsoCustomer -TenantId $cu.tenantId -DisplayName $cu.displayName -Source GDAP -Via $ptid -SignedInAs ([string]$id.preferred_username)))
        }
        $uri = $r.'@odata.nextLink'
    }
    Write-AsoLog "Partner sign-in $($id.preferred_username): imported $($added.Count) GDAP customer(s)"
    $added.ToArray()
}

function Connect-AsoTenantWrite {
    <# Separate sign-in with write scopes for ONE tenant (needed to apply a golden config or restore a backup). #>
    param([Parameter(Mandatory)][string]$TenantId)
    $state = Get-AsoAuthState
    $scopes = $script:AsoWriteScopes | ForEach-Object { "https://graph.microsoft.com/$_" }
    $tok = Invoke-AsoBrowserSignIn -ClientId $script:AsoClients.GraphWrite -Scopes $scopes -Authority $TenantId
    $id = ConvertFrom-AsoJwt $tok.id_token
    $tid = $TenantId.ToLowerInvariant()
    $state.Sessions["GraphWrite|$tid"] = @{ RefreshToken = $tok.refresh_token; Account = [string]$id.preferred_username; HomeTenantId = [string]$id.tid }
    $state.Tokens["GraphWrite|$tid|graphwrite"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    Write-AsoLog "WRITE sign-in for tenant $tid as $($id.preferred_username)" 'WARN'
    $id.preferred_username
}

function Connect-AsoAzure {
    # Azure Resource Manager sign-in for a tenant (Azure roles / Azure baseline). Separate consent (Azure management API).
    param([Parameter(Mandatory)][string]$TenantId)
    $state = Get-AsoAuthState
    $tok = Invoke-AsoBrowserSignIn -ClientId $script:AsoClients.Arm -Scopes @('https://management.azure.com/user_impersonation') -Authority $TenantId
    $id = ConvertFrom-AsoJwt $tok.id_token
    $state.Sessions["Arm|$($TenantId.ToLowerInvariant())"] = @{ RefreshToken = $tok.refresh_token; Account = [string]$id.preferred_username; HomeTenantId = [string]$id.tid }
    $state.Tokens["Arm|$($TenantId.ToLowerInvariant())|arm"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    Write-AsoLog "Azure sign-in for tenant $TenantId as $($id.preferred_username)"
    $id.preferred_username
}

function Test-AsoSignedIn {
    param($Tenant, [ValidateSet('Graph', 'Arm', 'GraphWrite')][string]$Client = 'Graph')
    if ($script:AsoHttpHandler) { return $true }
    $s = Get-AsoAuthState
    $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    $s.Sessions.ContainsKey("$Client|$tid") -or ($Tenant.Via -and $Client -eq 'Graph' -and $s.Sessions.ContainsKey("Graph|$(([string]$Tenant.Via).ToLowerInvariant())"))
}

function Get-AsoToken {
    param([Parameter(Mandatory)]$Tenant, [ValidateSet('graph', 'arm', 'graphwrite')][string]$Resource = 'graph')
    if ($script:AsoHttpHandler) { return 'demo-token' }   # demo / test transport: no real sign-in
    $state = Get-AsoAuthState
    $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    $client = switch ($Resource) { 'arm' { 'Arm' } 'graphwrite' { 'GraphWrite' } default { 'Graph' } }
    $cacheKey = "$client|$tid|$Resource"
    $c = $state.Tokens[$cacheKey]
    if ($c -and $c.Expires -gt (Get-Date)) { return $c.AccessToken }

    $sess = $state.Sessions["$client|$tid"]
    $sessKey = "$client|$tid"
    if (-not $sess -and $Tenant.Via -and $client -eq 'Graph') { $sessKey = "Graph|$(([string]$Tenant.Via).ToLowerInvariant())"; $sess = $state.Sessions[$sessKey] }
    if (-not $sess) { throw $(if ($client -eq 'GraphWrite') { "NotSignedIn: changes are not enabled for '$($Tenant.DisplayName)'. Use 'Enable changes' first." } else { "NotSignedIn: no active $client sign-in for '$($Tenant.DisplayName)'. Use Sign in." }) }

    $scope = if ($Resource -eq 'arm') { 'https://management.azure.com/.default' } else { 'https://graph.microsoft.com/.default' }
    $ProgressPreference = 'SilentlyContinue'
    $r = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$tid/oauth2/v2.0/token" -Body @{
        client_id = $script:AsoClients[$client]; grant_type = 'refresh_token'; refresh_token = $sess.RefreshToken; scope = "$scope offline_access" }
    if ($r.refresh_token) { $sess.RefreshToken = $r.refresh_token }
    $state.Tokens[$cacheKey] = @{ AccessToken = $r.access_token; Expires = (Get-Date).AddSeconds([int]$r.expires_in - 120) }
    $r.access_token
}

function Disconnect-AsoAll { $s = Get-AsoAuthState; $s.Sessions.Clear(); $s.Tokens.Clear(); Write-AsoLog 'All sessions cleared' }
