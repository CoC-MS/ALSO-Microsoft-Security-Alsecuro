<#
.SYNOPSIS
    Signs in to Azure using REST only (no Az.* or other PowerShell modules) and keeps the session for the
    audit, remediation and rollback scripts in the same PowerShell window.

.DESCRIPTION
    Stores the session in $global:AzSecRestSession. Subsequent runs of Invoke-AzureSecurityAudit.ps1,
    Invoke-AzureSecurityRemediation.ps1 and Invoke-AzureSecurityRollback.ps1 re-use it automatically unless you
    pass explicit auth parameters to them. Tokens are kept in memory only and are never written to disk.

.PARAMETER AuthMethod
    Auto (default), DeviceCode, ServicePrincipal, ManagedIdentity, AzCli or AccessToken.

.PARAMETER TenantId
    Entra tenant ID or domain. Required for ServicePrincipal; optional otherwise (recommended for guests).

.PARAMETER ClientId
    Application (client) ID for ServicePrincipal.

.PARAMETER ClientSecret
    Client secret (SecureString) for ServicePrincipal.

.PARAMETER ManagedIdentityClientId
    Client ID of a user-assigned managed identity (omit for system-assigned).

.PARAMETER AccessToken
    ARM bearer token (SecureString) for AuthMethod AccessToken.

.PARAMETER GraphAccessToken
    Optional Microsoft Graph bearer token (SecureString).

.PARAMETER Disconnect
    Clear the stored session.

.EXAMPLE
    .\Connect-AzureSecurity.ps1

.EXAMPLE
    .\Connect-AzureSecurity.ps1 -AuthMethod DeviceCode -TenantId contoso.onmicrosoft.com

.EXAMPLE
    $secret = Read-Host 'Client secret' -AsSecureString
    .\Connect-AzureSecurity.ps1 -AuthMethod ServicePrincipal -TenantId <tenant> -ClientId <appId> -ClientSecret $secret
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Auto', 'DeviceCode', 'ServicePrincipal', 'ManagedIdentity', 'AzCli', 'AccessToken')]
    [string]$AuthMethod = 'Auto',

    [string]$TenantId,

    [string]$ClientId,

    [System.Security.SecureString]$ClientSecret,

    [string]$ManagedIdentityClientId,

    [System.Security.SecureString]$AccessToken,

    [System.Security.SecureString]$GraphAccessToken,

    [switch]$Disconnect
)

$ErrorActionPreference = 'Stop'

$libDir = Join-Path $PSScriptRoot 'lib'
. (Join-Path $libDir 'CoreApi.ps1')
. (Join-Path $libDir 'RestAuth.ps1')

if ($Disconnect) {
    Disconnect-AzSecSession
    Write-UiLine 'Azure Security REST session cleared.' -ForegroundColor Green
    return
}

$connectArgs = @{}
foreach ($k in 'AuthMethod', 'TenantId', 'ClientId', 'ClientSecret', 'ManagedIdentityClientId', 'AccessToken', 'GraphAccessToken') {
    if ($PSBoundParameters.ContainsKey($k)) { $connectArgs[$k] = $PSBoundParameters[$k] }
}
$ctx = Connect-AzSecSession @connectArgs

Write-UiLine '' -ForegroundColor White
Write-UiLine " Signed in as : $($ctx.Account.Id)" -ForegroundColor Green
Write-UiLine " Auth method  : $($ctx.AuthMethod)" -ForegroundColor Gray
Write-UiLine " Tenant       : $($ctx.Tenant.Id)" -ForegroundColor Gray

$subs = @(Get-ArmSubscription | Where-Object { $_.State -ieq 'Enabled' })
Write-UiLine " Subscriptions: $($subs.Count) enabled" -ForegroundColor Gray
foreach ($s in $subs) {
    Write-UiLine ("   - {0} ({1})" -f $s.Name, $s.Id) -ForegroundColor White
}
Write-UiLine '' -ForegroundColor White
Write-UiLine ' Next: .\Invoke-AzureSecurityAudit.ps1 -SubscriptionId <id>   (or -AllSubscriptions)' -ForegroundColor Cyan
