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
$script:AsoAppsVersion = 8   # 8: Partner Center removed from the app (customer tenants have no Partner Center service - AADSTS650052); 7: Exchange.Manage (Exchange / Purview), like CIPP; 6: Defender for Endpoint indicators
$script:AsoExoAppId = '00000002-0000-0ff1-ce00-000000000000'   # Office 365 Exchange Online (also the Security & Compliance / Purview admin API)
$script:AsoExoScopeId = 'ab4f2b77-0b06-4fc1-a9de-02113fc2ab7c'   # Exchange.Manage (delegated)
$script:AsoPcAppId = 'fa3d9a0c-3fb0-42cc-9193-47c7ecd2edbd'    # Microsoft Partner Center API
$script:AsoPcScopeId = '1cebfa2a-fb4d-419e-b5f9-839b4383e05a'   # user_impersonation (delegated) - Assessment app only
$script:AsoMdeAppId = 'fc780465-2017-40d4-a0c5-307022471b92'   # WindowsDefenderATP


function Get-AsoAppScopesFor([string]$Key) {
    # the SAME lists the sign-ins use (Auth.ps1): a scope added there lands in the app registration, its manifest and every customer's consent automatically
    if ($Key -eq 'Assessment') { return @(@(Get-AsoAllReadScopes -IncludeRefused) + $script:AsoGraphScopes + $script:AsoPartnerScopes | Select-Object -Unique) }
    @(Get-AsoAllWriteScopes)
}
function Get-AsoAppScopeSignature {
    # changes whenever a permission is added or removed in a newer ALSecuro version -> "Update apps" is offered (no version number to remember)
    $txt = ((@(Get-AsoAppScopesFor 'Assessment') | Sort-Object) -join ' ') + '|' + ((@(Get-AsoAppScopesFor 'Enforce') | Sort-Object) -join ' ') + '|mde|arm|nativeclient|exo'
    $sha = [Security.Cryptography.SHA256]::Create(); try { -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($txt))[0..7] | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
}

function Test-AsoOwnAppsEnabled { $e = (Get-AsoConfig).entraApps; [bool]($e -and $e.enabled -eq $true) }   # own Entra apps are OFF by default: ALSecuro signs in with the Microsoft Graph Command Line Tools client
function Test-AsoGdapOwnApps { [bool](Get-AsoLocalSetting 'gdapOwnApps' $false) }   # Settings switch (off by default): GDAP customers - and ONLY they - use the ALSecuro apps; direct customers keep Microsoft Graph Command Line Tools
function Get-AsoAppId([string]$Key) {
    if (-not (Test-AsoOwnAppsEnabled)) { return '' }
    # this PC's own registration first, otherwise the IDs shipped in config/app.json (registered once by the publisher)
    $name = if ($Key -eq 'Enforce') { 'enforceAppId' } else { 'assessmentAppId' }
    $l = [string](Get-AsoLocalSetting $name ''); if ($l) { return $l }
    $e = (Get-AsoConfig).entraApps; if ($e -and $e.PSObject.Properties[$name]) { return [string]$e.$name }
    ''
}
function Get-AsoGdapAppId {
    <# The ALSecuro read app for GDAP - ONLY when the own apps are switched on (entraApps.enabled). Otherwise GDAP signs in with Microsoft Graph
       Command Line Tools like direct customers (the operator's choice), and nothing ALSecuro-specific is approved in customer tenants. #>
    if (-not (Test-AsoOwnAppsEnabled) -and -not (Test-AsoGdapOwnApps)) { return '' }
    $l = [string](Get-AsoLocalSetting 'assessmentAppId' ''); if ($l) { return $l }
    $e = (Get-AsoConfig).entraApps; if ($e -and $e.PSObject.Properties['assessmentAppId']) { return [string]$e.assessmentAppId }
    ''
}
function Test-AsoGdapWriteApp { (Test-AsoGdapOwnApps) -and (Test-AsoEnforceAppReady) }   # GDAP changes go through the ALSecuro write app (so the remembered read sign-in cannot make changes)
function Get-AsoGdapAppsView {
    <# For the Settings page: the 'ALSecuro apps for GDAP customers' switch and what is still missing. No secrets (the apps are public clients without one). #>
    $a = [string](Get-AsoLocalSetting 'assessmentAppId' ''); $w = [string](Get-AsoLocalSetting 'enforceAppId' ''); $local = [bool]$a
    $e = (Get-AsoConfig).entraApps; if (-not $a -and $e -and $e.assessmentAppId) { $a = [string]$e.assessmentAppId }; if (-not $w -and $e -and $e.enforceAppId) { $w = [string]$e.enforceAppId }
    $on = Test-AsoGdapOwnApps; $ready = [bool]($on -and (Test-AsoGdapAppReady))
    $uses = $false; try { if ($ready) { $st = Get-AsoAuthState; $uses = @($st.Sessions.Keys | Where-Object { $_ -like 'Graph|*' -and [string]$st.Sessions[$_].ClientId -eq $a }).Count -gt 0 } } catch { }
    [pscustomobject]@{ enabled = $on; forAll = (Test-AsoOwnAppsEnabled); registered = [bool]($a -and $w); assessmentAppId = $a; enforceAppId = $w
        needsUpdate = [bool]($a -and $w -and $local -and ((Get-AsoGdapAppsVer) -lt $script:AsoAppsVersion -or [string](Get-AsoLocalSetting 'appsScopeSig' '') -ne (Get-AsoAppScopeSignature)))
        ready = $ready; writeReady = [bool]($on -and (Test-AsoEnforceAppReady)); partnerUsesApp = $uses }
}
function Get-AsoEnforceAppId {
    # the ALSecuro WRITE app ('Enforce/Delete'): this PC's registration, otherwise the shipped one - also when entraApps.enabled is off (like the read app)
    $l = [string](Get-AsoLocalSetting 'enforceAppId' ''); if ($l) { return $l }
    $e = (Get-AsoConfig).entraApps; if ($e -and $e.PSObject.Properties['enforceAppId']) { return [string]$e.enforceAppId }
    ''
}
function Test-AsoEnforceAppReady { [bool](Get-AsoEnforceAppId) -and (Test-AsoGdapAppReady) }   # both apps are registered (and updated) together
function Get-AsoGdapAppsVer {
    $l = [int](Get-AsoLocalSetting 'appsVersion' 0); if ($l -and [string](Get-AsoLocalSetting 'assessmentAppId' '')) { return $l }
    $e = (Get-AsoConfig).entraApps; if ($e -and $e.appsVersion) { return [int]$e.appsVersion }
    0
}
function Test-AsoGdapAppReady {
    # registered, and (for this PC's own registration) with every permission the current version needs
    $a = Get-AsoGdapAppId; if (-not $a) { return $false }
    if ([string](Get-AsoLocalSetting 'assessmentAppId' '')) { return ((Get-AsoGdapAppsVer) -ge $script:AsoAppsVersion -and [string](Get-AsoLocalSetting 'appsScopeSig' '') -eq (Get-AsoAppScopeSignature)) }
    $true
}
function Get-AsoAppsVer {
    if (-not (Test-AsoOwnAppsEnabled)) { return 0 }
    $l = [int](Get-AsoLocalSetting 'appsVersion' 0); if ($l -and [string](Get-AsoLocalSetting 'assessmentAppId' '')) { return $l }
    $e = (Get-AsoConfig).entraApps; if ($e -and $e.appsVersion) { return [int]$e.appsVersion }
    0
}
function Save-AsoAppConfig {
    # writes the IDs into config/app.json of the program folder so the publisher can commit them (best effort)
    param([string]$AssessmentAppId, [string]$EnforceAppId, [string]$TenantId, [int]$Version)
    $f = Join-Path (Get-AsoRoot) 'config/app.json'; $o = Read-AsoJson $f; if (-not $o) { return }
    $ea = [ordered]@{ _comment = [string]$o.entraApps._comment; enabled = $(if ($o.entraApps -and $null -ne $o.entraApps.enabled) { [bool]$o.entraApps.enabled } else { $true }); assessmentAppId = $AssessmentAppId; enforceAppId = $EnforceAppId; tenantId = $TenantId; appsVersion = $Version }
    $o | Add-Member -NotePropertyName entraApps -NotePropertyValue ([pscustomobject]$ea) -Force
    try { [IO.File]::WriteAllText($f, ($o | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false))) } catch { Write-AsoLog "Could not write the app IDs to config/app.json: $($_.Exception.Message)" 'WARN' }
}
function Sync-AsoAppConfig {
    # an installation that registered the apps itself exports the IDs into config/app.json (once)
    $l = [string](Get-AsoLocalSetting 'assessmentAppId' ''); $m = [string](Get-AsoLocalSetting 'enforceAppId' ''); $e = (Get-AsoConfig).entraApps
    if ($l -and $m -and (-not $e -or -not $e.assessmentAppId)) { Save-AsoAppConfig -AssessmentAppId $l -EnforceAppId $m -TenantId ([string](Get-AsoLocalSetting 'appsTenantId' '')) -Version ([int](Get-AsoLocalSetting 'appsVersion' 0)) }
}
function Get-AsoAppStatus {
    $a = Get-AsoAppId 'Assessment'; $e = Get-AsoAppId 'Enforce'; $local = [bool]([string](Get-AsoLocalSetting 'assessmentAppId' ''))
    $v = Get-AsoAppsVer
    [pscustomobject]@{ Registered = [bool]($a -and $e); AssessmentAppId = $a; EnforceAppId = $e; AssessmentName = $script:AsoAppDefs[0].Name; EnforceName = $script:AsoAppDefs[1].Name; Source = $(if ($local) { 'local' } else { 'shipped' })
        Version = $v; NeedsUpdate = [bool](($a -and $e) -and $local -and ($v -lt $script:AsoAppsVersion -or [string](Get-AsoLocalSetting 'appsScopeSig' '') -ne (Get-AsoAppScopeSignature)))
        GdapReady = (Test-AsoGdapAppReady); GdapAppId = (Get-AsoGdapAppId); Tenant = $(if ($local) { [string](Get-AsoLocalSetting 'appsTenantId' '') } else { [string](Get-AsoConfig).entraApps.tenantId }); RegisteredUtc = [string](Get-AsoLocalSetting 'appsRegisteredUtc' ''); Fallback = (-not ($a -and $e)) }
}

function Write-AsoAppRegistrationChange([string]$TenantId, [string]$Account, [string]$Kind, [string]$Outcome) {
    if (-not $TenantId) { return }
    try { [void](Add-AsoChangeLogEntry -Kind $Kind -TenantId $TenantId -Customer 'Operator tenant' -Account $Account -Route 'Microsoft Entra' -Counts @{ $Outcome = 1 }) }
    catch { Write-AsoLog "Change log: app registration could not be recorded: $($_.Exception.Message)" 'ERROR' }
}
function Test-AsoAppDefinitionChanged($Found, $Body) {
    foreach ($key in 'displayName', 'signInAudience', 'isFallbackPublicClient', 'notes', 'tags', 'publicClient', 'requiredResourceAccess') {
        if (-not $Found.PSObject.Properties[$key]) { return $null }
    }
    foreach ($key in 'displayName', 'signInAudience', 'isFallbackPublicClient', 'notes') { if ([string]$Found.$key -cne [string]$Body[$key]) { return $true } }
    if ((@($Found.tags | Sort-Object) -join '|') -cne (@($Body.tags | Sort-Object) -join '|')) { return $true }
    if ((@($Found.publicClient.redirectUris | Sort-Object) -join '|') -cne (@($Body.publicClient.redirectUris | Sort-Object) -join '|')) { return $true }
    $access = { param($entries) @($entries | ForEach-Object { $r = $_; [string]$r.resourceAppId + ':' + (@($r.resourceAccess | ForEach-Object { ([string]$_.id).ToLowerInvariant() + '/' + [string]$_.type } | Sort-Object) -join ',') } | Sort-Object) -join '|' }
    (& $access $Found.requiredResourceAccess) -cne (& $access $Body.requiredResourceAccess)
}

function New-AsoAppRegistrations {
    <# Creates (or updates) both apps in the tenant the token belongs to. Needs Application.ReadWrite.All (delegated) of an Application Administrator / Global Administrator. #>
    param([Parameter(Mandatory)][string]$Token, [string]$TenantId = '', [string]$Account = '')
    $h = @{ Authorization = "Bearer $Token" }; $gb = 'https://graph.microsoft.com/v1.0'
    $sp = Invoke-AsoHttp -Method GET -Uri "$gb/servicePrincipals(appId='$($script:AsoGraphAppId)')?`$select=id,oauth2PermissionScopes" -Headers $h
    $idByName = @{}; foreach ($x in @($sp.oauth2PermissionScopes)) { $idByName[[string]$x.value] = [string]$x.id }
    $out = [ordered]@{}; $notes = New-Object System.Collections.Generic.List[string]
    # Defender for Endpoint (custom indicators): its delegated permission ids are read from the WindowsDefenderATP enterprise app of this tenant
    $mdeScopes = @{}
    try { $msp = Invoke-AsoHttp -Method GET -Uri "$gb/servicePrincipals(appId='$($script:AsoMdeAppId)')?`$select=id,oauth2PermissionScopes" -Headers $h; foreach ($x in @($msp.oauth2PermissionScopes)) { $mdeScopes[[string]$x.value] = [string]$x.id } } catch { }
    foreach ($def in $script:AsoAppDefs) {
        $access = @(); $missing = @()
        foreach ($n in (Get-AsoAppScopesFor $def.Key)) { if ($idByName.ContainsKey($n)) { $access += @{ id = $idByName[$n]; type = 'Scope' } } else { $missing += $n } }
        if ($missing.Count) { $notes.Add("$($def.Name): not available as delegated Graph permission, skipped: $($missing -join ', ')") }
        $body = @{ displayName = $def.Name; signInAudience = 'AzureADMultipleOrgs'; isFallbackPublicClient = $true; notes = $def.Note; tags = @('ALSecuro')
            publicClient = @{ redirectUris = @('http://localhost', 'https://login.microsoftonline.com/common/oauth2/nativeclient') }; requiredResourceAccess = @(@{ resourceAppId = $script:AsoGraphAppId; resourceAccess = $access }) }
        if ($true) { $body.requiredResourceAccess += @{ resourceAppId = $script:AsoArmAppId; resourceAccess = @(@{ id = $script:AsoArmScopeId; type = 'Scope' }) } }
        $mdePick = @($(if ($def.Key -eq 'Enforce') { 'Ti.ReadWrite.All', 'Ti.ReadWrite' } else { 'Ti.Read.All', 'Ti.ReadWrite' }) | Where-Object { $mdeScopes.ContainsKey($_) }) | Select-Object -First 1
        # Exchange Online / Purview admin API (both apps), like CIPP's app. NOT Partner Center: a .default consent in a customer without the Partner Center service fails (AADSTS650052)
        $body.requiredResourceAccess += @{ resourceAppId = $script:AsoExoAppId; resourceAccess = @(@{ id = $script:AsoExoScopeId; type = 'Scope' }) }
        $out["Mde$($def.Key)"] = [string]$mdePick
        if ($mdePick) { $body.requiredResourceAccess += @{ resourceAppId = $script:AsoMdeAppId; resourceAccess = @(@{ id = $mdeScopes[$mdePick]; type = 'Scope' }) } }
        elseif ($def.Key -eq 'Enforce') { $notes.Add('Defender for Endpoint permission skipped: Defender for Endpoint is not set up in your own tenant, so its permission cannot be added automatically. Add "WindowsDefenderATP > Ti.ReadWrite" (delegated) to the Enforce app by hand to import custom indicators.') }   # Azure sign-in for the Azure baseline: no separate Microsoft app needed
        $q = [uri]::EscapeDataString("displayName eq '$($def.Name -replace "'", "''")'")
        $found = @((Invoke-AsoHttp -Method GET -Uri "$gb/applications?`$filter=$q&`$select=id,appId,displayName,signInAudience,isFallbackPublicClient,notes,tags,publicClient,requiredResourceAccess" -Headers $h).value) | Select-Object -First 1
        if ($found) {
            $changed = Test-AsoAppDefinitionChanged $found $body
            try { [void](Invoke-AsoHttp -Method PATCH -Uri "$gb/applications/$($found.id)" -Headers $h -Body $body) }
            catch { Write-AsoAppRegistrationChange $TenantId $Account 'App registration update' 'Unknown'; throw }
            if ($null -eq $changed) { Write-AsoAppRegistrationChange $TenantId $Account 'App registration update' 'Unknown' }
            elseif ($changed) { Write-AsoAppRegistrationChange $TenantId $Account 'App registration update' 'Updated' }
            $appId = [string]$found.appId; $notes.Add("$($def.Name): updated")
        }
        else {
            try { $new = Invoke-AsoHttp -Method POST -Uri "$gb/applications" -Headers $h -Body $body }
            catch { Write-AsoAppRegistrationChange $TenantId $Account 'App registration creation' 'Unknown'; throw }
            Write-AsoAppRegistrationChange $TenantId $Account 'App registration creation' 'Created'
            $appId = [string]$new.appId; $notes.Add("$($def.Name): created")
        }
        # the enterprise application (service principal) in this tenant
        $spf = @((Invoke-AsoHttp -Method GET -Uri "$gb/servicePrincipals?`$filter=appId eq '$appId'&`$select=id" -Headers $h).value) | Select-Object -First 1
        if (-not $spf) {
            # a brand-new app needs a few seconds before its enterprise application can be created
            $ok = $false
            foreach ($try in 1..6) { try { [void](Invoke-AsoHttp -Method POST -Uri "$gb/servicePrincipals" -Headers $h -Body @{ appId = $appId; tags = @('ALSecuro') }); $ok = $true; break } catch { if ($script:AsoHttpHandler) { break }; Start-Sleep -Seconds (5 * $try) } }
            Write-AsoAppRegistrationChange $TenantId $Account 'App service principal creation' $(if ($ok) { 'Created' } else { 'Unknown' })
            if (-not $ok -and -not $script:AsoHttpHandler) { $notes.Add("$($def.Name): enterprise application could not be created yet - it is created automatically at the first sign-in") }
        }
        $out[$def.Key] = $appId
    }
    [pscustomobject]@{ AssessmentAppId = $out['Assessment']; EnforceAppId = $out['Enforce']; MdeAssessment = [string]$out['MdeAssessment']; MdeEnforce = [string]$out['MdeEnforce']; Notes = $notes.ToArray() }
}

function Register-AsoApps {
    # Operator signs in once with an admin account of their OWN (partner) tenant; the two apps are created there.
    $scopes = @('https://graph.microsoft.com/Application.ReadWrite.All')
    $localBefore = @('assessmentAppId', 'enforceAppId', 'appsTenantId', 'appsVersion', 'appsScopeSig', 'appsMdeScopeA', 'appsMdeScopeE' | ForEach-Object { [string](Get-AsoLocalSetting $_ '') }) -join '|'
    $oldA = [string](Get-AsoLocalSetting 'assessmentAppId' ''); if (-not $oldA) { $oldA = Get-AsoGdapAppId }; $oldE = [string](Get-AsoLocalSetting 'enforceAppId' ''); if (-not $oldE) { $oldE = Get-AsoAppId 'Enforce' }
    $tok = Invoke-AsoBrowserSignIn -ClientId $script:AsoClients.Graph -Scopes $scopes -Authority 'organizations'
    $id = ConvertFrom-AsoJwt $tok.id_token
    Send-AsoMessage 'Registering the ALSecuro apps in Microsoft Entra...'
    $r = New-AsoAppRegistrations -Token $tok.access_token -TenantId ([string]$id.tid) -Account ([string]$id.preferred_username)
    if (-not $script:AsoHttpHandler) { Send-AsoMessage 'Waiting for Microsoft Entra to publish the new apps (about 30 seconds)...'; Start-Sleep -Seconds 30 }
    Set-AsoLocalSetting 'assessmentAppId' $r.AssessmentAppId; Set-AsoLocalSetting 'enforceAppId' $r.EnforceAppId; Set-AsoLocalSetting 'appsTenantId' ([string]$id.tid); Set-AsoLocalSetting 'appsVersion' $script:AsoAppsVersion; Set-AsoLocalSetting 'appsRegisteredUtc' ((Get-Date).ToUniversalTime().ToString('o'))
    Save-AsoAppConfig -AssessmentAppId $r.AssessmentAppId -EnforceAppId $r.EnforceAppId -TenantId ([string]$id.tid) -Version $script:AsoAppsVersion
    Set-AsoLocalSetting 'appsScopeSig' (Get-AsoAppScopeSignature)
    Set-AsoLocalSetting 'appsMdeScopeA' ([string]$r.MdeAssessment); Set-AsoLocalSetting 'appsMdeScopeE' ([string]$r.MdeEnforce)   # what the apps may do in Defender for Endpoint - also approved in GDAP customers
    $localAfter = @('assessmentAppId', 'enforceAppId', 'appsTenantId', 'appsVersion', 'appsScopeSig', 'appsMdeScopeA', 'appsMdeScopeE' | ForEach-Object { [string](Get-AsoLocalSetting $_ '') }) -join '|'
    if ($localBefore -cne $localAfter) {
        try { [void](Add-AsoChangeLogEntry -Kind 'ALSecuro app settings updated' -Customer 'ALSecuro settings' -Counts @{ Updated = 1 }) }
        catch { Write-AsoLog "Change log: app settings could not be recorded: $($_.Exception.Message)" 'ERROR' }
    }
    # only a NEW app id makes the earlier sign-ins useless; updating the permissions of the same apps keeps every customer signed in (new permissions are then approved per customer with Update permissions)
    if ($oldA -ne $r.AssessmentAppId -or $oldE -ne $r.EnforceAppId) {
        # only the sign-ins issued by the REPLACED apps stop working; sign-ins of other apps (direct sign-in with Microsoft's apps) are kept
        $st = Get-AsoAuthState; $gone = @($oldA, $oldE | Where-Object { $_ }); $n = 0
        foreach ($k in @($st.Sessions.Keys)) { if ([string]$st.Sessions[$k].ClientId -in $gone) { $st.Sessions.Remove($k); $n++ } }
        if ($n) { $st.Tokens.Clear(); Save-AsoTokenCache; Write-AsoLog "ALSecuro apps replaced - $n sign-in(s) of the old apps cleared (sign in again)" }
    } else { Write-AsoLog 'ALSecuro apps updated in place - existing sign-ins are kept' }
    Write-AsoLog "ALSecuro apps registered in tenant $($id.tid): $($r.AssessmentAppId), $($r.EnforceAppId). $($r.Notes -join ' | ')"
    $r
}

function Reset-AsoApps { foreach ($k in 'assessmentAppId', 'enforceAppId', 'appsScopeSig', 'appsMdeScopeA', 'appsMdeScopeE') { Set-AsoLocalSetting $k '' }; Set-AsoLocalSetting 'appsVersion' 0; Set-AsoLocalSetting 'gdapOwnApps' $false; Disconnect-AsoAll }   # nothing of the old apps stays behind (permission signature, Defender scopes, GDAP switch)

function Get-AsoConsentLinks([string]$TenantId) {
    $st = Get-AsoAppStatus; if (-not $st.Registered) { return @() }
    # v2 admin consent for everything the app is registered with (.default); afterwards Microsoft shows its own confirmation (the redirect target is not needed)
    $mk = { param($cid) "https://login.microsoftonline.com/$TenantId/v2.0/adminconsent?client_id=$cid&scope=$([uri]::EscapeDataString('https://graph.microsoft.com/.default'))&redirect_uri=$([uri]::EscapeDataString('https://login.microsoftonline.com/common/oauth2/nativeclient'))" }
    @(@{ Name = $st.AssessmentName; Url = (& $mk $st.AssessmentAppId) }, @{ Name = $st.EnforceName; Url = (& $mk $st.EnforceAppId) })
}

function Get-AsoAppManifest {
    # Paste-ready app manifest properties (with the real Microsoft Graph permission IDs) so the apps can be created by hand in the Entra admin center - no Microsoft tool sign-in needed.
    param([ValidateSet('Assessment', 'Enforce')][string]$Key)
    $m = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/graph-permissions.json')
    $names = @(Get-AsoAppScopesFor $Key)
    $graph = @(); $skipped = @()
    foreach ($n in $names) { $id = [string]$m.graph.$n; if ($id) { $graph += [ordered]@{ id = $id; type = 'Scope' } } else { $skipped += $n } }
    $o = [ordered]@{
        signInAudience = 'AzureADMultipleOrgs'; isFallbackPublicClient = $true; publicClient = [ordered]@{ redirectUris = @('http://localhost', 'https://login.microsoftonline.com/common/oauth2/nativeclient') }
        requiredResourceAccess = @(@([ordered]@{ resourceAppId = $script:AsoGraphAppId; resourceAccess = $graph }, [ordered]@{ resourceAppId = [string]$m.arm.resourceAppId; resourceAccess = @([ordered]@{ id = [string]$m.arm.scopeId; type = 'Scope' }) }, [ordered]@{ resourceAppId = [string]$m.exo.resourceAppId; resourceAccess = @([ordered]@{ id = [string]$m.exo.scopeId; type = 'Scope' }) }))
    }
    [pscustomobject]@{ Name = ($script:AsoAppDefs | Where-Object { $_.Key -eq $Key }).Name; Json = ($o | ConvertTo-Json -Depth 8); Permissions = $names.Count + 2; Skipped = $skipped }
}

function Set-AsoAppIds {
    param([Parameter(Mandatory)][string]$AssessmentAppId, [Parameter(Mandatory)][string]$EnforceAppId)
    foreach ($x in $AssessmentAppId, $EnforceAppId) { if ($x -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { throw "'$x' is not an Application (client) ID (a GUID)." } }
    Set-AsoLocalSetting 'assessmentAppId' $AssessmentAppId.ToLowerInvariant(); Set-AsoLocalSetting 'enforceAppId' $EnforceAppId.ToLowerInvariant(); Set-AsoLocalSetting 'appsVersion' $script:AsoAppsVersion
    # apps created by hand from the manifest ALSecuro shows carry the current permission list (the Defender for Endpoint scope is not part of that manifest)
    Set-AsoLocalSetting 'appsScopeSig' (Get-AsoAppScopeSignature); Set-AsoLocalSetting 'appsMdeScopeA' ''; Set-AsoLocalSetting 'appsMdeScopeE' ''
    Save-AsoAppConfig -AssessmentAppId $AssessmentAppId.ToLowerInvariant() -EnforceAppId $EnforceAppId.ToLowerInvariant() -TenantId '' -Version $script:AsoAppsVersion
    if (Test-AsoOwnAppsEnabled) { Disconnect-AsoAll }
    else {
        # the apps are used for GDAP only: direct customers stay signed in; only the partner sign-ins have to be made again with the new app
        $st = Get-AsoAuthState; $via = @(Get-AsoCustomers | Where-Object { $_.Via } | ForEach-Object { ([string]$_.Via).ToLowerInvariant() } | Select-Object -Unique); $n = 0
        foreach ($k in @($st.Sessions.Keys)) { $t = ($k -split '\|', 2)[1]; if ($t -in $via -and $k -notlike 'GraphWrite|*' -and $k -notlike 'ArmWrite|*') { $direct = Get-AsoCustomer $t; if (-not $direct -or [string]$direct.Source -ne 'Direct') { $st.Sessions.Remove($k); $n++ } } }
        if ($n) { $st.Tokens.Clear(); Save-AsoTokenCache; Write-AsoLog "ALSecuro app IDs saved - $n partner sign-in(s) cleared (use Partner sign-in again)" }
    }
}
