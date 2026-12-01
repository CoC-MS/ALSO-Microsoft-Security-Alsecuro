# Registers the two multi-tenant Microsoft Entra apps ALSecuro signs in with (instead of the generic Microsoft Graph Command Line Tools client):
#   "ALSecuro by ALSO Group Assessment"     - read-only delegated Graph permissions (assessments, alerts, reports)
#   "ALSecuro by ALSO Group Enforce/Delete" - write delegated permissions (deploy, change, undo/delete), only used when you enable changes
# Both are public clients (no secrets), redirect http://localhost. Customers approve them once (consent); in each customer tenant they appear as an enterprise application.

$script:AsoAppDefs = @(
    @{ Key = 'Assessment'; Setting = 'assessmentAppId'; Name = 'ALSecuro by ALSO Group Assessment'; Note = 'Read-only delegated Microsoft Graph permissions used by ALSecuro by ALSO Group to assess customer tenants.' }
    @{ Key = 'Enforce'; Setting = 'enforceAppId'; Name = 'ALSecuro by ALSO Group Enforce/Delete'; Note = 'Delegated Microsoft Graph write permissions used by ALSecuro by ALSO Group to deploy, change and undo policies. Only used when an operator enables changes.' }
)
$script:AsoGraphAppId = '00000003-0000-0000-c000-000000000000'
$script:AsoArmAppId = '797f4846-ba00-4fd7-ba43-dac1f8f63013'          # Azure Service Management API
$script:AsoArmScopeId = '41094075-9dad-400e-a0bd-54e686782033'         # user_impersonation (delegated)
$script:AsoAppsVersion = 3

function Get-AsoDeepScanScopes {
    # The read-only Graph permissions the deep scan asks for: taken from the bundled module when present, otherwise this list.
    $f = Join-Path (Get-AsoRoot) 'vendor/zerotrust/ZeroTrustAssessment/public/Get-ZtGraphScope.ps1'
    if (Test-Path $f) { $m = @([IO.File]::ReadAllLines($f) | ForEach-Object { if ($_ -match "^\s*'([A-Za-z0-9\.\-]+\.[A-Za-z0-9\.\-]+)'\s*$") { $Matches[1] } }); if ($m.Count -gt 10) { return $m } }
    @('Application.Read.All', 'AttackSimulation.Read.All', 'AuditLog.Read.All', 'CopilotPackages.Read.All', 'CrossTenantInformation.ReadBasic.All', 'CustomSecAttributeAssignment.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'DeviceManagementRBAC.Read.All', 'DeviceManagementServiceConfig.Read.All', 'Directory.Read.All', 'DirectoryRecommendations.Read.All', 'EntitlementManagement.Read.All', 'IdentityRiskEvent.Read.All', 'IdentityRiskyServicePrincipal.Read.All', 'IdentityRiskyUser.Read.All', 'LifecycleWorkflows-Workflow.Read.All', 'NetworkAccess.Read.All', 'Policy.Read.All', 'Policy.Read.ConditionalAccess', 'Policy.Read.PermissionGrant', 'PrivilegedAccess.Read.AzureAD', 'PrivilegedAssignmentSchedule.Read.AzureADGroup', 'PrivilegedEligibilitySchedule.Read.AzureADGroup', 'Reports.Read.All', 'RoleManagement.Read.All', 'SecurityAlert.Read.All', 'SecurityEvents.Read.All', 'SecurityIdentitiesHealth.Read.All', 'SecurityIdentitiesSensors.Read.All', 'SecurityIncident.Read.All', 'ThreatHunting.Read.All', 'UserAuthenticationMethod.Read.All')
}

function Get-AsoAppScopesFor([string]$Key) {
    if ($Key -eq 'Assessment') { return @($script:AsoGraphScopes + $script:AsoPartnerScopes + (Get-AsoDeepScanScopes) | Select-Object -Unique) }
    @($script:AsoWriteScopes | Select-Object -Unique)
}

function Get-AsoAppStatus {
    $a = [string](Get-AsoLocalSetting 'assessmentAppId' ''); $e = [string](Get-AsoLocalSetting 'enforceAppId' '')
    [pscustomobject]@{ Registered = [bool]($a -and $e); AssessmentAppId = $a; EnforceAppId = $e; AssessmentName = $script:AsoAppDefs[0].Name; EnforceName = $script:AsoAppDefs[1].Name
        Version = [int](Get-AsoLocalSetting 'appsVersion' 0); NeedsUpdate = [bool](($a -and $e) -and [int](Get-AsoLocalSetting 'appsVersion' 0) -lt $script:AsoAppsVersion); Tenant = [string](Get-AsoLocalSetting 'appsTenantId' ''); RegisteredUtc = [string](Get-AsoLocalSetting 'appsRegisteredUtc' ''); Fallback = (-not ($a -and $e)) }
}

function New-AsoAppRegistrations {
    <# Creates (or updates) both apps in the tenant the token belongs to. Needs Application.ReadWrite.All (delegated) of an Application Administrator / Global Administrator. #>
    param([Parameter(Mandatory)][string]$Token)
    $h = @{ Authorization = "Bearer $Token" }; $gb = 'https://graph.microsoft.com/v1.0'
    $sp = Invoke-AsoHttp -Method GET -Uri "$gb/servicePrincipals(appId='$($script:AsoGraphAppId)')?`$select=id,oauth2PermissionScopes" -Headers $h
    $idByName = @{}; foreach ($x in @($sp.oauth2PermissionScopes)) { $idByName[[string]$x.value] = [string]$x.id }
    $out = [ordered]@{}; $notes = New-Object System.Collections.Generic.List[string]
    foreach ($def in $script:AsoAppDefs) {
        $access = @(); $missing = @()
        foreach ($n in (Get-AsoAppScopesFor $def.Key)) { if ($idByName.ContainsKey($n)) { $access += @{ id = $idByName[$n]; type = 'Scope' } } else { $missing += $n } }
        if ($missing.Count) { $notes.Add("$($def.Name): not available as delegated Graph permission, skipped: $($missing -join ', ')") }
        $body = @{ displayName = $def.Name; signInAudience = 'AzureADMultipleOrgs'; isFallbackPublicClient = $true; notes = $def.Note; tags = @('ALSecuro')
            publicClient = @{ redirectUris = @('http://localhost') }; requiredResourceAccess = @(@{ resourceAppId = $script:AsoGraphAppId; resourceAccess = $access }) }
        if ($def.Key -eq 'Assessment') { $body.requiredResourceAccess += @{ resourceAppId = $script:AsoArmAppId; resourceAccess = @(@{ id = $script:AsoArmScopeId; type = 'Scope' }) } }   # Azure sign-in for the Azure baseline: no separate Microsoft app needed
        $q = [uri]::EscapeDataString("displayName eq '$($def.Name -replace "'", "''")'")
        $found = @((Invoke-AsoHttp -Method GET -Uri "$gb/applications?`$filter=$q&`$select=id,appId" -Headers $h).value) | Select-Object -First 1
        if ($found) { [void](Invoke-AsoHttp -Method PATCH -Uri "$gb/applications/$($found.id)" -Headers $h -Body $body); $appId = [string]$found.appId; $notes.Add("$($def.Name): updated") }
        else { $new = Invoke-AsoHttp -Method POST -Uri "$gb/applications" -Headers $h -Body $body; $appId = [string]$new.appId; $notes.Add("$($def.Name): created") }
        # the enterprise application (service principal) in this tenant
        $spf = @((Invoke-AsoHttp -Method GET -Uri "$gb/servicePrincipals?`$filter=appId eq '$appId'&`$select=id" -Headers $h).value) | Select-Object -First 1
        if (-not $spf) {
            # a brand-new app needs a few seconds before its enterprise application can be created
            $ok = $false
            foreach ($try in 1..6) { try { [void](Invoke-AsoHttp -Method POST -Uri "$gb/servicePrincipals" -Headers $h -Body @{ appId = $appId; tags = @('ALSecuro') }); $ok = $true; break } catch { if ($script:AsoHttpHandler) { break }; Start-Sleep -Seconds (5 * $try) } }
            if (-not $ok -and -not $script:AsoHttpHandler) { $notes.Add("$($def.Name): enterprise application could not be created yet - it is created automatically at the first sign-in") }
        }
        $out[$def.Key] = $appId
    }
    [pscustomobject]@{ AssessmentAppId = $out['Assessment']; EnforceAppId = $out['Enforce']; Notes = $notes.ToArray() }
}

function Register-AsoApps {
    # Operator signs in once with an admin account of their OWN (partner) tenant; the two apps are created there.
    $scopes = @('https://graph.microsoft.com/Application.ReadWrite.All')
    $tok = Invoke-AsoBrowserSignIn -ClientId $script:AsoClients.Graph -Scopes $scopes -Authority 'organizations'
    $id = ConvertFrom-AsoJwt $tok.id_token
    Send-AsoMessage 'Registering the ALSecuro apps in Microsoft Entra...'
    $r = New-AsoAppRegistrations -Token $tok.access_token
    if (-not $script:AsoHttpHandler) { Send-AsoMessage 'Waiting for Microsoft Entra to publish the new apps (about 30 seconds)...'; Start-Sleep -Seconds 30 }
    Set-AsoLocalSetting 'assessmentAppId' $r.AssessmentAppId; Set-AsoLocalSetting 'enforceAppId' $r.EnforceAppId; Set-AsoLocalSetting 'appsTenantId' ([string]$id.tid); Set-AsoLocalSetting 'appsVersion' $script:AsoAppsVersion; Set-AsoLocalSetting 'appsRegisteredUtc' ((Get-Date).ToUniversalTime().ToString('o'))
    Disconnect-AsoAll   # earlier sign-ins belong to the old client id
    Write-AsoLog "ALSecuro apps registered in tenant $($id.tid): $($r.AssessmentAppId), $($r.EnforceAppId). $($r.Notes -join ' | ')"
    $r
}

function Reset-AsoApps { Set-AsoLocalSetting 'assessmentAppId' ''; Set-AsoLocalSetting 'enforceAppId' ''; Set-AsoLocalSetting 'appsVersion' 0; Disconnect-AsoAll }

function Get-AsoConsentLinks([string]$TenantId) {
    $st = Get-AsoAppStatus; if (-not $st.Registered) { return @() }
    @(@{ Name = $st.AssessmentName; Url = "https://login.microsoftonline.com/$TenantId/adminconsent?client_id=$($st.AssessmentAppId)&redirect_uri=$([uri]::EscapeDataString('http://localhost'))" },
      @{ Name = $st.EnforceName; Url = "https://login.microsoftonline.com/$TenantId/adminconsent?client_id=$($st.EnforceAppId)&redirect_uri=$([uri]::EscapeDataString('http://localhost'))" })
}
