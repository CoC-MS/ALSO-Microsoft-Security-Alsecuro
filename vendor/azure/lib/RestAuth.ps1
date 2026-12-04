#Requires -Version 5.1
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

function Get-AzSecRenewedToken {
    <# ALSECURO PATCH: reads the token for $Resource from the file named in $env:ALSECURO_TOKEN_RENEW_FILE (JSON { arm, graph }; DPAPI text on Windows). '' when there is none or it cannot be read. #>
    param([Parameter(Mandatory)][ValidateSet('Arm', 'Graph')][string]$Resource)
    $f = [string]$env:ALSECURO_TOKEN_RENEW_FILE
    if (-not $f -or -not (Test-Path -LiteralPath $f)) { return '' }
    try {
        $raw = ([IO.File]::ReadAllText($f)).Trim()
        if (-not $raw.StartsWith('{')) { $raw = ConvertFrom-SecureString (ConvertTo-SecureString $raw) -AsPlainText }
        $o = $raw | ConvertFrom-Json
        $t = if ($Resource -eq 'Graph') { [string]$o.graph } else { [string]$o.arm }
        if ($t) { return $t }
    } catch { }
    ''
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
            # ALSECURO PATCH (see ../ALSECURO-PATCHES.md): a caller that keeps a renewal file fresh hands over a newer token for long runs.
            # Without the environment variable nothing changes.
            $renewed = Get-AzSecRenewedToken -Resource $Resource
            if ($renewed) { $Session.StaticTokens[$Resource] = $renewed }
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
        if ($resp.StatusCode -ne 401 -or ($global:AzSecRestSession.Method -eq 'AccessToken' -and -not $env:ALSECURO_TOKEN_RENEW_FILE)) { return $resp }   # ALSECURO PATCH: with a renewal file a 401 is retried once with the renewed token
    }
    return $resp
}
