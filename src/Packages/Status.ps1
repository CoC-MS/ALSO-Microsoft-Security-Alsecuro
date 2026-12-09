# Isolated, read-only operational snapshots. No assessment runner, consent or tenant write is used.
function Get-AsoStatusRegistry {
    $groups = [ordered]@{
        Identity = @(
            @('stale-users', 'Stale users', 'users', 'amber'),
            @('disabled-licensed-users', 'Disabled users with licences', 'users', 'amber'),
            @('inactive-guests', 'Inactive guests', 'users', 'amber'),
            @('users-without-mfa', 'MFA not registered', 'mfa', 'red'),
            @('risky-users', 'Users at risk', 'risk', 'amber'),
            @('pending-guest-invites', 'Old pending invitations', 'users', 'amber'))
        Devices = @(
            @('stale-entra-devices', 'Stale Entra devices', 'entra', 'amber'),
            @('entra-not-in-intune', 'Entra devices not in Intune', 'entra', 'amber'),
            @('stale-intune-devices', 'Stale Intune devices', 'intune', 'amber'),
            @('noncompliant-devices', 'Non-compliant devices', 'intune', 'red'),
            @('devices-in-grace', 'Compliance grace period', 'intune', 'amber'),
            @('devices-no-compliance-policy', 'No compliance policy (Intune-reported)', 'coverage', 'amber'),
            @('unencrypted-devices', 'Unencrypted devices', 'intune', 'red'),
            @('jailbroken-devices', 'Jailbroken or rooted devices', 'intune', 'red'),
            @('outdated-os', 'OS below configured minimum', 'intune', 'amber'))
        'Credentials & Apple' = @(
            @('expiring-app-credentials', 'App secrets and certificates', 'apps', 'amber'),
            @('expiring-apns', 'Apple push certificate', 'apns', 'amber'),
            @('expiring-dep', 'Apple enrolment tokens', 'dep', 'amber'),
            @('expiring-vpp', 'Apple app purchase tokens', 'vpp', 'amber'),
            @('expiring-enterprise-certificates', 'Enterprise app certificates', 'enterprise', 'amber'))
        Connectors = @(
            @('threat-connectors', 'Defender / threat connectors', 'connectors', 'amber'),
            @('autopilot-sync', 'Windows Autopilot sync', 'autopilot', 'amber'))
        'Tenant & licensing' = @(
            @('directory-sync', 'Directory sync', 'organization', 'amber'),
            @('unassigned-licences', 'Unassigned licence seats', 'skus', 'amber'),
            @('overassigned-licences', 'Over-assigned licence seats', 'skus', 'red'),
            @('unverified-domains', 'Unverified domains', 'domains', 'amber'))
        'Access continuity' = @(
            @('gdap-ending', 'GDAP ending soon', 'health', 'amber'),
            @('break-glass-health', 'Break-glass health', 'health', 'red'))
    }
    $units = @{ users = 'users'; mfa = 'users'; risk = 'users'; entra = 'devices'; intune = 'devices'; coverage = 'devices'; apps = 'credentials'; enterprise = 'credentials'; apns = 'certificates'; dep = 'tokens'; vpp = 'tokens'; connectors = 'connectors'; domains = 'domains' }
    foreach ($g in $groups.Keys) { foreach ($r in $groups[$g]) {
        [pscustomobject]@{ id = $r[0]; title = $r[1]; group = $g; source = $r[2]; level = $r[3]; beta = $r[2] -in 'dep', 'autopilot'; unit = $(if ($r[0] -match 'licences$') { 'seats' } elseif ($r[0] -in 'gdap-ending', 'break-glass-health', 'directory-sync', 'autopilot-sync') { 'customers' } else { $units[$r[2]] }) }
    } }
}

function Get-AsoStatusSettings {
    $s = [ordered]@{ userDays = 90; guestDays = 90; entraDeviceDays = 90; intuneDeviceDays = 90; credentialWarnDays = 30; pendingGuestInviteDays = 30; directorySyncWarnHours = 24; autopilotSyncWarnHours = 168; osMinimumVersions = @{ Windows = ''; macOS = ''; iOS = ''; Android = '' } }
    foreach ($v in @((Get-AsoConfig).status, (Get-AsoLocalSetting 'statusSettings'))) {
        if (-not $v) { continue }
        foreach ($k in @($s.Keys)) { if ($null -ne $v.$k) { $s[$k] = $v.$k } }
    }
    [pscustomobject]$s
}
function Set-AsoStatusSettings($Patch) {
    if ($null -eq $Patch -or ($Patch -isnot [Collections.IDictionary] -and $Patch -isnot [pscustomobject])) { throw 'Status settings must be an object.' }
    $Patch = [pscustomobject]$Patch
    $s = Get-AsoStatusSettings
    foreach ($p in $Patch.PSObject.Properties) {
        $k = $p.Name; $v = $p.Value
        if (-not $s.PSObject.Properties[$k]) { throw "Unknown Status setting: $k" }
        if ($k -eq 'osMinimumVersions') {
            if ($null -eq $v -or ($v -isnot [Collections.IDictionary] -and $v -isnot [pscustomobject])) { throw 'OS minimums must be an object keyed by platform.' }
            $v = [pscustomobject]$v
            $os = [ordered]@{}
            foreach ($x in $v.PSObject.Properties) { if ($x.Name -notin 'Windows', 'macOS', 'iOS', 'Android') { throw "Unsupported OS platform: $($x.Name)" } }
            foreach ($platform in 'Windows', 'macOS', 'iOS', 'Android') {
                $text = if ($v.PSObject.Properties[$platform]) { [string]$v.$platform } else { [string]$s.osMinimumVersions.$platform }
                if ($text -and -not (ConvertTo-AsoStatusVersion $text)) { throw "$platform minimum must have 1-4 numeric components (for example 10.0.26100)." }
                $os[$platform] = $text
            }
            $s.$k = [pscustomobject]$os
        } else {
            $max = if ($k -match 'Hours$') { 8760 } else { 3650 }
            if ([string]$v -notmatch '^\d+$' -or [double]$v -lt 1 -or [double]$v -gt $max) { throw "$k must be an integer from 1 to $max." }
            $s.$k = [int]$v
        }
    }
    Set-AsoLocalSetting 'statusSettings' $s
    $s
}
function ConvertTo-AsoStatusVersion([string]$Text) {
    if ($Text -notmatch '^\d{1,9}(\.\d{1,9}){0,3}$') { return $null }
    $parts = @($Text.Split('.')); while ($parts.Count -lt 4) { $parts += '0' }
    [version]($parts -join '.')
}
function Get-AsoStatusDate($Value, [datetimeoffset]$Now) {
    $d = [datetimeoffset]::MinValue
    if (-not $Value -or -not [datetimeoffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $null }
    if ($d.Year -lt 2000 -or $d -gt $Now) { return $null }
    $d.ToUniversalTime()
}
function Get-AsoStatusGuid($Value) {
    $id = [guid]::Empty
    if ([guid]::TryParse([string]$Value, [ref]$id) -and $id -ne [guid]::Empty) { return $id.ToString() }
    ''
}
function Get-AsoStatusFile([string]$TenantId) {
    $id = Get-AsoStatusGuid $TenantId; if (-not $id) { throw 'Invalid Status tenant ID.' }
    Join-Path (Get-AsoSubDir 'status') "$id.json"
}
function Get-AsoStatusSnapshot([string]$TenantId) {
    $d = Read-AsoJson (Get-AsoStatusFile $TenantId)
    if ($d -and $d.schema -ne 'alsecuro.status/1') { throw 'Unsupported Status cache version. Refresh this customer.' }
    $d
}
function Get-AsoStatusSourceSpecs {
    # Selections are also persistence allowlists. Credential/token content never enters a snapshot.
    @(
        @('users', '/users', 'id,displayName,userPrincipalName,userType,accountEnabled,assignedLicenses,externalUserState,externalUserStateChangeDateTime,signInActivity', 'User.Read.All', '500'),
        @('entra', '/devices', 'id,deviceId,displayName,accountEnabled,operatingSystem,operatingSystemVersion,trustType,profileType,isManaged,managementType,mdmAppId,enrollmentType,enrollmentProfileName,registrationDateTime,approximateLastSignInDateTime', 'Device.Read.All', '999'),
        @('intune', '/deviceManagement/managedDevices', 'id,azureADDeviceId,deviceName,operatingSystem,osVersion,userPrincipalName,enrolledDateTime,lastSyncDateTime,managementAgent,deviceEnrollmentType,deviceRegistrationState,complianceState,complianceGracePeriodExpirationDateTime,isEncrypted,jailBroken', 'DeviceManagementManagedDevices.Read.All', '1000'),
        @('mfa', '/reports/authenticationMethods/userRegistrationDetails', 'id,userPrincipalName,userDisplayName,isMfaRegistered', 'AuditLog.Read.All', ''),
        @('risk', '/identityProtection/riskyUsers', 'id,userDisplayName,userPrincipalName,riskState,riskLevel,riskLastUpdatedDateTime,isDeleted', 'IdentityRiskyUser.Read.All', '500'),
        @('apps', '/applications', 'id,appId,displayName,passwordCredentials,keyCredentials', 'Application.Read.All', '100'),
        @('enterprise', '/servicePrincipals', 'id,appId,displayName,accountEnabled,servicePrincipalType,preferredSingleSignOnMode,preferredTokenSigningKeyThumbprint,keyCredentials', 'Application.Read.All', '100'),
        @('apns', '/deviceManagement/applePushNotificationCertificate', 'id,appleIdentifier,expirationDateTime', 'DeviceManagementServiceConfig.Read.All', ''),
        @('dep', '/deviceManagement/depOnboardingSettings', 'id,tokenName,tokenExpirationDateTime', 'DeviceManagementServiceConfig.Read.All', ''),
        @('vpp', '/deviceAppManagement/vppTokens', 'id,displayName,expirationDateTime,state', 'DeviceManagementServiceConfig.Read.All', ''),
        @('connectors', '/deviceManagement/mobileThreatDefenseConnectors', 'id,lastHeartbeatDateTime,partnerState,partnerUnresponsivenessThresholdInDays,androidEnabled,iosEnabled,windowsEnabled,androidMobileApplicationManagementEnabled,iosMobileApplicationManagementEnabled,microsoftDefenderForEndpointAttachEnabled', 'DeviceManagementServiceConfig.Read.All', ''),
        @('autopilot', '/deviceManagement/windowsAutopilotSettings', 'id,lastSyncDateTime,lastManualSyncTriggerDateTime,syncStatus', 'DeviceManagementServiceConfig.Read.All', ''),
        @('autopilotInventory', '/deviceManagement/windowsAutopilotDeviceIdentities', 'id', 'DeviceManagementServiceConfig.Read.All', ''),
        @('organization', '/organization', 'id,displayName,onPremisesSyncEnabled,onPremisesLastSyncDateTime', 'Organization.Read.All', ''),
        @('skus', '/subscribedSkus', 'id,skuId,skuPartNumber,appliesTo,capabilityStatus,consumedUnits,prepaidUnits,servicePlans', 'Organization.Read.All', ''),
        @('domains', '/domains', 'id,isVerified,isDefault,isInitial,authenticationType', 'Directory.Read.All', '')
    ) | ForEach-Object { [pscustomobject]@{ id = $_[0]; path = $_[1]; fields = $_[2]; scopes = @($_[3].Split(',')); top = $_[4]; beta = $_[0] -in 'dep', 'autopilot' } }
}
function Select-AsoStatusMetadata($Items, [string]$Fields) {
    foreach ($x in @($Items)) {
        if (-not $x) { continue }
        $o = [ordered]@{}
        foreach ($f in $Fields.Split(',')) {
            if ($x -is [Collections.IDictionary]) { if (-not $x.Contains($f)) { continue } }
            elseif (-not $x.PSObject.Properties[$f]) { continue }
            $v = $x.$f
            switch ($f) {
                signInActivity { $v = @{ lastSuccessfulSignInDateTime = $v.lastSuccessfulSignInDateTime } }
                assignedLicenses { if ($null -ne $v) { $v = @($v | Where-Object { $_ } | ForEach-Object { @{ skuId = $_.skuId } }) } }
                prepaidUnits { $v = @{ enabled = $v.enabled; warning = $v.warning; suspended = $v.suspended; lockedOut = $v.lockedOut } }
                servicePlans { $v = @($v | Where-Object { $_ } | ForEach-Object { @{ servicePlanId = $_.servicePlanId; servicePlanName = $_.servicePlanName; provisioningStatus = $_.provisioningStatus } }) }
                { $_ -in 'passwordCredentials', 'keyCredentials' } {
                    if ($null -ne $v) { $v = @($v | Where-Object { $_ } | ForEach-Object { @{ keyId = $_.keyId; displayName = $_.displayName; type = $_.type; usage = $_.usage; endDateTime = $_.endDateTime; startDateTime = $_.startDateTime; customKeyIdentifier = $_.customKeyIdentifier } }) }
                }
            }
            $o[$f] = $v
        }
        [pscustomobject]$o
    }
}
function New-AsoStatusSource($Items = @(), [string]$State = 'available', [string]$Reason = '', [string]$Version = 'v1.0', [string]$Path = '') {
    [pscustomobject]@{ state = $State; reason = $Reason; version = $Version; path = $Path; observedUtc = [datetimeoffset]::UtcNow.ToString('o'); collectionId = ''; items = @($Items) }
}
function Read-AsoStatusSources($Tenant, $StopFlag) {
    $s = @{}
    foreach ($spec in Get-AsoStatusSourceSpecs) {
        if ($StopFlag -and $StopFlag.Value) { throw 'Status refresh cancelled.' }
        $uri = $spec.path + '?$select=' + $spec.fields
        if ($spec.top) { $uri += '&$top=' + $spec.top }
        if ($spec.id -eq 'risk') { $uri += "&`$filter=riskState eq 'atRisk'" }
        $version = if ($spec.beta) { 'beta' } else { 'v1.0' }
        try {
            $missing = @(Get-AsoMissingScopes -Tenant $Tenant -Needed $spec.scopes)
            if ($missing.Count) { throw "Existing read permission is not granted: $($missing -join ', '). Status does not request consent." }
            try {
                if ($spec.id -eq 'users' -and @(Get-AsoMissingScopes -Tenant $Tenant -Needed @('AuditLog.Read.All')).Count) { throw 'Sign-in activity requires the existing AuditLog.Read.All read permission.' }
                $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri $uri -Beta:$spec.beta)
            }
            catch {
                if ($spec.id -eq 'users') {
                    $s.signIns = New-AsoStatusSource -State unavailable -Reason (Get-AsoErrText $_)
                    $fields = $spec.fields -replace ',signInActivity', ''
                    $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri ($spec.path + '?$select=' + $fields + '&$top=500'))
                } elseif ($spec.id -eq 'entra') {
                    $s.enrollmentContext = New-AsoStatusSource -State unavailable -Reason (Get-AsoErrText $_)
                    $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/devices?$select=id,deviceId,displayName,accountEnabled,operatingSystem,approximateLastSignInDateTime&$top=999')
                } else { throw }
            }
            $s[$spec.id] = New-AsoStatusSource -Items @(Select-AsoStatusMetadata $items $spec.fields) -Version $version -Path $spec.path
        } catch {
            # Exception bodies may contain response values. Persist only the existing safe diagnostic formatter.
            $reason = Get-AsoErrText $_
            $s[$spec.id] = New-AsoStatusSource -State unavailable -Reason $reason -Version $version -Path $spec.path
            Write-AsoLog "Status source $($spec.id) unavailable for $($Tenant.TenantId): $reason" 'WARN'
        }
    }
    $s.visibility = New-AsoStatusSource -State unknown -Reason 'Tenant-wide Intune visibility is not verified for this read context (including GDAP/custom scoped roles).'
    if (-not $Tenant.Via) {
        try {
            $claims = ConvertFrom-AsoJwt (Get-AsoToken -Tenant $Tenant -Resource graph)
            if ([string]$claims.tid -eq [string]$Tenant.TenantId -and (Get-AsoStatusGuid $claims.oid)) {
                $roles = @(Invoke-AsoGraph -Tenant $Tenant -Uri ("/roleManagement/directory/roleAssignments?`$filter=principalId eq '$($claims.oid)'&`$select=id,roleDefinitionId,directoryScopeId,appScopeId"))
                $full = @($roles | Where-Object { $_.directoryScopeId -eq '/' -and -not $_.appScopeId -and $_.roleDefinitionId -in '62e90394-69f5-4237-9190-012177145e10', '3a2c62db-5318-420d-8d74-23affee5d9d5' })
                if ($full.Count) { $s.visibility = New-AsoStatusSource -Items $full }
            }
        } catch { $s.visibility.reason = 'Active tenant-wide role evidence could not be read: ' + (Get-AsoErrText $_) }
    }
    try {
        $rows = @(); $errors = @()
        $summaries = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/deviceCompliancePolicySettingStateSummaries?$select=id,setting,settingName,platformType')
        foreach ($summary in $summaries | Where-Object { $_.setting -eq 'DefaultDeviceCompliancePolicy.RequireDeviceCompliancePolicyAssigned' }) {
            try {
                $id = [uri]::EscapeDataString([string]$summary.id)
                $report = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/deviceCompliancePolicySettingStateSummaries/$id/deviceComplianceSettingStates")
                $rows += @(Select-AsoStatusMetadata $report 'id,deviceId,deviceName,userId,userPrincipalName,state')
            } catch { $errors += (Get-AsoErrText $_) }
        }
        $s.coverage = New-AsoStatusSource -Items $rows -State $(if ($errors.Count) { 'partial' } elseif (-not $rows.Count) { 'unknown' } else { 'available' }) -Reason $(if ($errors.Count) { $errors -join '; ' } else { 'Intune-reported coverage only; missing/default-compliant rows do not prove assignment.' })
    } catch { $s.coverage = New-AsoStatusSource -State unavailable -Reason (Get-AsoErrText $_) }
    # A negative coverage report can contradict the applied-policy view. Check only reported negatives.
    $s.appliedPolicies = New-AsoStatusSource
    foreach ($id in @($s.coverage.items | Where-Object state -eq 'nonCompliant' | ForEach-Object { Get-AsoStatusGuid $_.deviceId } | Where-Object { $_ } | Select-Object -Unique)) {
        if ($StopFlag -and $StopFlag.Value) { throw 'Status refresh cancelled.' }
        try {
            $pol = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/managedDevices/$id/deviceCompliancePolicyStates")
            $s.appliedPolicies.items += [pscustomobject]@{ deviceId = $id; policies = @(Select-AsoStatusMetadata $pol 'id,displayName,state'); known = $true }
        } catch { $s.appliedPolicies.items += [pscustomobject]@{ deviceId = $id; policies = @(); known = $false; reason = (Get-AsoErrText $_) } }
    }
    $health = Get-AsoHealth $Tenant
    $healthItems = @()
    if ($health) { $healthItems = @([pscustomobject]@{ checkedUtc = $health.checkedUtc; error = $health.error; findings = @(Select-AsoStatusMetadata $health.findings 'key,level,text') }) }
    $s.health = New-AsoStatusSource -Items $healthItems -Version local -Path 'health'
    $collectionId = [guid]::NewGuid().ToString()
    foreach ($source in $s.Values) { $source.collectionId = $collectionId }
    $s
}

function New-AsoStatusEvidence($Object, [string]$Reason, [string]$Level = 'amber', [int]$Quantity = 1) {
    $name = [string]$Object.displayName; if (-not $name) { $name = [string]$Object.deviceName }; if (-not $name) { $name = [string]$Object.userDisplayName }; if (-not $name) { $name = [string]$Object.userPrincipalName }; if (-not $name) { $name = [string]$Object.id }
    [pscustomobject]@{ id = [string]$Object.id; name = $name; principal = [string]$Object.userPrincipalName; reason = $Reason; level = $Level; quantity = $Quantity; evidence = $Object }
}
function Get-AsoStatusChecks($Sources, $Settings, $Tenant, [datetimeoffset]$Now = [datetimeoffset]::UtcNow) {
    $read = @{}
    foreach ($sourceId in (@(Get-AsoStatusSourceSpecs | ForEach-Object id) + @('coverage', 'health', 'visibility', 'appliedPolicies'))) {
        $read[$sourceId] = if ($Sources.$sourceId) { $Sources.$sourceId } else { New-AsoStatusSource -State unavailable -Reason 'Not collected yet.' }
    }
    foreach ($optional in 'signIns', 'enrollmentContext') { if ($Sources.$optional) { $read[$optional] = $Sources.$optional } }
    $Sources = $read
    $results = @{}
    foreach ($r in Get-AsoStatusRegistry) {
        $src = $Sources.($r.source)
        $results[$r.id] = [pscustomobject]@{ id = $r.id; availability = $(if ($src) { $src.state } else { 'unavailable' }); reason = $(if ($src) { $src.reason } else { 'Not collected yet.' }); level = 'unknown'; count = $null; evaluated = 0; rows = [Collections.Generic.List[object]]::new(); unknownRows = [Collections.Generic.List[object]]::new(); observedUtc = [string]$src.observedUtc; version = [string]$src.version }
    }
    if ($Sources.risk.state -in 'available', 'partial') {
        $p2 = @($Sources.skus.items | Where-Object { $_.capabilityStatus -in 'Enabled', 'Warning' } | ForEach-Object { $_.servicePlans } | Where-Object { $_.servicePlanName -eq 'AAD_PREMIUM_P2' -and $_.provisioningStatus -eq 'Success' })
        if (-not $p2.Count) {
            $results['risky-users'].availability = 'unavailable'
            $results['risky-users'].reason = if ($Sources.skus.state -ne 'available' -or @($Sources.skus.items | Where-Object { -not $_.PSObject.Properties['servicePlans'] }).Count) { 'Entra ID P2 licence coverage could not be verified from subscribed SKUs.' } else { 'Entra ID P2 is required; no active P2 service plan was found.' }
        }
    }
    function Add-StatusRow([string]$Id, $Object, [string]$Reason, [string]$Level = 'amber', [int]$Quantity = 1) { $results[$Id].rows.Add((New-AsoStatusEvidence $Object $Reason $Level $Quantity)) }
    function Add-StatusUnknown([string]$Id, $Object, [string]$Reason) { $results[$Id].unknownRows.Add((New-AsoStatusEvidence $Object $Reason 'unknown')) }
    function Test-StatusAge([string]$Id, $Object, $Value, [double]$Days, [string]$Label) {
        $d = Get-AsoStatusDate $Value $Now
        if (-not $d) { Add-StatusUnknown $Id $Object "$Label is missing, invalid or in the future."; return }
        $results[$Id].evaluated++
        if (($Now - $d).TotalDays -ge $Days) { Add-StatusRow $Id $Object "$Label $($d.ToString('u')); threshold $Days day(s)." }
    }
    function Test-StatusExpiry([string]$Id, $Object, $Value) {
        $d = [datetimeoffset]::MinValue
        if (-not $Value -or -not [datetimeoffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d) -or $d.Year -lt 2000) { Add-StatusUnknown $Id $Object 'Expiry is missing or invalid.'; return }
        $results[$Id].evaluated++
        if ($d -le $Now.AddDays($Settings.credentialWarnDays)) { Add-StatusRow $Id $Object "Expires $($d.ToUniversalTime().ToString('u'))." $(if ($d -le $Now) { 'red' } else { 'amber' }) }
    }
    $users = @{}; foreach ($u in @($Sources.users.items)) {
        $users[[string]$u.id] = $u
        if ($u.userType -eq 'Guest' -and $u.externalUserState -eq 'PendingAcceptance') { Test-StatusAge 'pending-guest-invites' $u $u.externalUserStateChangeDateTime $Settings.pendingGuestInviteDays 'Invitation state changed' }
        elseif ($u.userType -eq 'Guest' -and -not $u.externalUserState) { Add-StatusUnknown 'pending-guest-invites' $u 'Invitation state not returned.' }
        if ($u.accountEnabled -isnot [bool]) { foreach ($id in 'stale-users', 'disabled-licensed-users', 'inactive-guests', 'users-without-mfa') { Add-StatusUnknown $id $u 'Enabled state is not known.' }; continue }
        if (-not $u.accountEnabled) {
            if ($null -eq $u.assignedLicenses) { Add-StatusUnknown 'disabled-licensed-users' $u 'Licence assignments not returned.' }
            else {
                $assigned = @($u.assignedLicenses | Where-Object { Get-AsoStatusGuid $_.skuId })
                if ($assigned.Count -lt @($u.assignedLicenses).Count) { Add-StatusUnknown 'disabled-licensed-users' $u 'Some assigned SKU identities are invalid or missing.' }
                else { $results['disabled-licensed-users'].evaluated++ }
                if ($assigned.Count) {
                    $copy = $u.PSObject.Copy()
                    $names = @($assigned | ForEach-Object { $lic = $_; $sku = @($Sources.skus.items | Where-Object { $_.skuId -eq $lic.skuId }) | Select-Object -First 1; if ($sku) { Get-AsoSkuName $sku.skuPartNumber } else { [string]$lic.skuId } })
                    $copy | Add-Member -NotePropertyName licenceNames -NotePropertyValue $names -Force
                    Add-StatusRow 'disabled-licensed-users' $copy 'Disabled account still has assigned licences.'
                }
            }
            continue
        }
        if ($u.userType -eq 'Member') { Test-StatusAge 'stale-users' $u $u.signInActivity.lastSuccessfulSignInDateTime $Settings.userDays 'Last successful sign-in' }
        elseif ($u.userType -eq 'Guest' -and $u.externalUserState -ne 'PendingAcceptance') { Test-StatusAge 'inactive-guests' $u $u.signInActivity.lastSuccessfulSignInDateTime $Settings.guestDays 'Last successful sign-in' }
        elseif ($u.userType -ne 'Guest') { Add-StatusUnknown 'stale-users' $u 'User type is not known.'; Add-StatusUnknown 'users-without-mfa' $u 'User type is not known.' }
    }
    if ($Sources.signIns) { foreach ($id in 'stale-users', 'inactive-guests') { $results[$id].reason = $Sources.signIns.reason; $results[$id].availability = 'unavailable' } }
    if ($Sources.users.state -in 'available', 'partial' -and $Sources.mfa.state -in 'available', 'partial') {
        $reg = @{}; foreach ($m in @($Sources.mfa.items)) { $reg[[string]$m.id] = $m }
        foreach ($u in @($Sources.users.items | Where-Object { $_.accountEnabled -eq $true -and $_.userType -eq 'Member' })) {
            $m = $reg[[string]$u.id]
            if (-not $m -or $m.isMfaRegistered -isnot [bool]) { Add-StatusUnknown 'users-without-mfa' $u 'MFA registration report row not available.' }
            else { $results['users-without-mfa'].evaluated++; if (-not $m.isMfaRegistered) { Add-StatusRow 'users-without-mfa' $u 'No MFA registered (registration is not MFA enforcement).' 'red' } }
        }
    } elseif ($Sources.users.state -notin 'available', 'partial') { $results['users-without-mfa'].availability = 'unavailable'; $results['users-without-mfa'].reason = 'User inventory unavailable; enabled members cannot be established.' }
    foreach ($u in @($Sources.risk.items)) {
        if ($u.riskState -eq 'atRisk' -and $u.isDeleted -isnot [bool]) { Add-StatusUnknown 'risky-users' $u 'Deleted-user state was not returned.'; continue }
        if ($u.riskState -eq 'atRisk' -and $u.isDeleted -eq $false) {
            $level = switch ($u.riskLevel) { high { 'red' }; { $_ -in 'medium', 'low' } { 'amber' }; default { 'unknown' } }
            Add-StatusRow 'risky-users' $u "At risk; level: $($u.riskLevel); updated: $($u.riskLastUpdatedDateTime)." $level
        }
    }
    $intuneById = @{}; $join = @{}; $unmappable = $false
    foreach ($d in @($Sources.intune.items)) {
        $intuneById[[string]$d.id] = $d
        $key = Get-AsoStatusGuid $d.azureADDeviceId
        if ($key) { if (-not $join.ContainsKey($key)) { $join[$key] = @() }; $join[$key] += $d } else { $unmappable = $true }
        Test-StatusAge 'stale-intune-devices' $d $d.lastSyncDateTime $Settings.intuneDeviceDays 'Last Intune sync'
        if ($d.complianceState -in 'noncompliant', 'compliant', 'inGracePeriod') { $results['noncompliant-devices'].evaluated++; $results['devices-in-grace'].evaluated++ }
        if ($d.complianceState -eq 'noncompliant') { Add-StatusRow 'noncompliant-devices' $d 'Intune reports noncompliant.' 'red' }
        elseif ($d.complianceState -notin 'compliant', 'inGracePeriod') { Add-StatusUnknown 'noncompliant-devices' $d "Compliance state: $($d.complianceState). Policy errors/conflicts are not assessed." }
        if ($d.complianceState -eq 'inGracePeriod') { Add-StatusRow 'devices-in-grace' $d "In grace period; reported expiry: $($d.complianceGracePeriodExpirationDateTime). An absent/past expiry does not change the reported state." }
        elseif ($d.complianceState -notin 'compliant', 'noncompliant') { Add-StatusUnknown 'devices-in-grace' $d 'Compliance grace state not known.' }
        if ($d.operatingSystem -in 'Windows', 'macOS', 'Mac OS X') {
            if ($d.isEncrypted -isnot [bool]) { Add-StatusUnknown 'unencrypted-devices' $d 'Encryption state not reported.' }
            else { $results['unencrypted-devices'].evaluated++; if (-not $d.isEncrypted) { Add-StatusRow 'unencrypted-devices' $d 'Intune reports isEncrypted=false.' 'red' } }
        } else { Add-StatusUnknown 'unencrypted-devices' $d 'Encryption signal not evaluated for this platform.' }
        if ($d.operatingSystem -in 'iOS', 'iPadOS', 'Android') {
            if ([string]$d.jailBroken -in 'true', 'false') { $results['jailbroken-devices'].evaluated++ }
            if ([string]$d.jailBroken -ieq 'true') { Add-StatusRow 'jailbroken-devices' $d 'Intune reports jailbroken/rooted.' 'red' }
            elseif ([string]$d.jailBroken -ine 'false') { Add-StatusUnknown 'jailbroken-devices' $d 'Root/jailbreak state not reported.' }
        }
        $platform = switch ([string]$d.operatingSystem) { 'Windows' { 'Windows' }; { $_ -in 'macOS', 'Mac OS X' } { 'macOS' }; { $_ -in 'iOS', 'iPadOS' } { 'iOS' }; 'Android' { 'Android' }; default { '' } }
        if (-not $platform -or -not $Settings.osMinimumVersions.$platform) { Add-StatusUnknown 'outdated-os' $d 'Platform minimum not configured or platform unsupported.' }
        else {
            $version = ConvertTo-AsoStatusVersion ([string]$d.osVersion); $minimum = ConvertTo-AsoStatusVersion ([string]$Settings.osMinimumVersions.$platform)
            if (-not $version -or -not $minimum) { Add-StatusUnknown 'outdated-os' $d 'Numeric platform OS version not available.' }
            else { $results['outdated-os'].evaluated++; if ($version -lt $minimum) { Add-StatusRow 'outdated-os' $d "Reported $($d.osVersion); configured $platform minimum $minimum." } }
        }
    }
    foreach ($d in @($Sources.entra.items)) {
        if ($d.accountEnabled -isnot [bool]) { Add-StatusUnknown 'stale-entra-devices' $d 'Entra enabled state not known.' }
        elseif ($d.accountEnabled) { Test-StatusAge 'stale-entra-devices' $d $d.approximateLastSignInDateTime $Settings.entraDeviceDays 'Approximate last Entra device sign-in' }
        $key = Get-AsoStatusGuid $d.deviceId; $matches = @(); if ($key -and $join.ContainsKey($key)) { $matches = @($join[$key]) }
        $sameRefresh = $Sources.entra.collectionId -and $Sources.entra.collectionId -eq $Sources.intune.collectionId -and $Sources.intune.collectionId -eq $Sources.visibility.collectionId
        if (-not $sameRefresh) { Add-StatusUnknown 'entra-not-in-intune' $d 'Entra, Intune and access evidence are not from the same refresh.'; continue }
        $positive = @($matches | Where-Object { $_.managementAgent -in 'mdm', 'easMdm', 'intuneClient', 'easIntuneClient', 'configurationManagerClientMdm', 'configurationManagerClientMdmEas' -and $_.deviceRegistrationState -eq 'registered' -and $_.deviceEnrollmentType -and $_.deviceEnrollmentType -notin 'unknown', 'unknownFutureValue' })
        if ($positive.Count) { $results['entra-not-in-intune'].evaluated++; continue }
        if (-not $key -or $matches.Count -or $Sources.entra.state -ne 'available' -or $Sources.intune.state -ne 'available' -or $Sources.visibility.state -ne 'available' -or $Sources.enrollmentContext -or $unmappable -or $d.mdmAppId -or $d.enrollmentProfileName -or $d.managementType -eq 'MDM') {
            Add-StatusUnknown 'entra-not-in-intune' $d ("Enrollment/management uncertain. " + $Sources.visibility.reason + ' Requires complete same-refresh inventories, usable GUIDs and no contradictory enrollment/provider evidence.')
        } else { $results['entra-not-in-intune'].evaluated++; Add-StatusRow 'entra-not-in-intune' $d "No corresponding Intune enrollment/managed-device record in the complete inventory checked at $($Sources.intune.observedUtc). Not a claim that the device was never enrolled." }
    }
    $coverageSeen = @{}
    foreach ($group in @($Sources.coverage.items | Group-Object deviceId)) {
        $id = Get-AsoStatusGuid $group.Name; $device = $intuneById[$id]
        if (-not $device) { foreach ($row in $group.Group) { Add-StatusUnknown 'devices-no-compliance-policy' $row 'Report device ID could not be reliably correlated to a managed-device ID.' }; continue }
        $coverageSeen[$id] = $true
        $negative = @($group.Group | Where-Object state -eq 'nonCompliant')
        $contradiction = @($group.Group | Where-Object { $_.state -ne 'nonCompliant' }).Count -gt 0
        $applied = @($Sources.appliedPolicies.items | Where-Object deviceId -eq $id) | Select-Object -First 1
        $nonDefault = @($applied.policies | Where-Object { -not $_.id -or $_.id -notmatch '^DefaultDeviceCompliancePolicy([_-]|$)' })
        if ($negative.Count -and -not $contradiction -and $applied.known -eq $true -and -not $nonDefault.Count) { Add-StatusRow 'devices-no-compliance-policy' $device 'Intune reports RequireDeviceCompliancePolicyAssigned=nonCompliant; no contradictory applied-policy evidence. Reporting context can lag.' }
        else { Add-StatusUnknown 'devices-no-compliance-policy' $device 'No reliable negative assignment signal, or applied/per-user policy evidence is contradictory/unavailable.' }
    }
    foreach ($d in @($Sources.intune.items)) { if (-not $coverageSeen[[string]$d.id]) { Add-StatusUnknown 'devices-no-compliance-policy' $d 'No usable default-policy assignment-coverage report row.' } }
    foreach ($pair in @(@('apps', 'expiring-app-credentials'), @('enterprise', 'expiring-enterprise-certificates'))) {
        foreach ($app in @($Sources.($pair[0]).items)) {
            foreach ($type in @('keyCredentials', $(if ($pair[0] -eq 'apps') { 'passwordCredentials' }))) {
                if (-not $type) { continue }
                if ($null -eq $app.$type) { Add-StatusUnknown $pair[1] $app "$type metadata not returned."; continue }
                foreach ($c in @($app.$type)) {
                    if (-not $c) { continue }
                    $row = [pscustomobject]@{ id = "$($pair[0])|$($app.id)|$type|$($c.keyId)"; displayName = $app.displayName; objectId = $app.id; appId = $app.appId; keyId = $c.keyId; credentialType = $type; endDateTime = $c.endDateTime; usage = $c.usage; ssoMode = $app.preferredSingleSignOnMode; preferredSigningThumbprint = $app.preferredTokenSigningKeyThumbprint; customKeyIdentifier = $c.customKeyIdentifier; accountEnabled = $app.accountEnabled }
                    if (-not $app.id -or -not $c.keyId) { Add-StatusUnknown $pair[1] $row 'Application or credential identity not returned.' } else { Test-StatusExpiry $pair[1] $row $c.endDateTime }
                }
            }
        }
    }
    foreach ($pair in @(@('apns', 'expiring-apns', 'expirationDateTime'), @('dep', 'expiring-dep', 'tokenExpirationDateTime'), @('vpp', 'expiring-vpp', 'expirationDateTime'))) {
        foreach ($token in @($Sources.($pair[0]).items)) { Test-StatusExpiry $pair[1] $token $token.($pair[2]) }
        if ($Sources.($pair[0]).state -eq 'available' -and -not @($Sources.($pair[0]).items).Count) { $results[$pair[1]].availability = 'notApplicable'; $results[$pair[1]].reason = 'Not configured.' }
    }
    foreach ($c in @($Sources.connectors.items)) {
        $enabled = @('androidEnabled', 'iosEnabled', 'windowsEnabled', 'androidMobileApplicationManagementEnabled', 'iosMobileApplicationManagementEnabled', 'microsoftDefenderForEndpointAttachEnabled' | Where-Object { $c.$_ -eq $true }).Count -gt 0
        if ($c.partnerState -eq 'notSetUp' -or (-not $enabled -and $c.partnerState -eq 'available')) { continue }
        if ($c.partnerState -in 'error', 'unresponsive' -or ($enabled -and $c.partnerState -eq 'unavailable')) { Add-StatusRow 'threat-connectors' $c "Partner state: $($c.partnerState)." 'red' }
        elseif ($c.partnerState -eq 'enabled' -or $enabled) {
            $threshold = [double]0
            if ([double]::TryParse([string]$c.partnerUnresponsivenessThresholdInDays, [ref]$threshold) -and $threshold -gt 0) { Test-StatusAge 'threat-connectors' $c $c.lastHeartbeatDateTime $threshold 'Last connector heartbeat' }
            else { Add-StatusUnknown 'threat-connectors' $c 'Tenant heartbeat threshold is missing.' }
            if ($c.partnerState -notin 'enabled', 'available') { Add-StatusUnknown 'threat-connectors' $c "Unknown partner state: $($c.partnerState)." }
        } else { Add-StatusUnknown 'threat-connectors' $c 'Configured/enabled connector state could not be established.' }
    }
    foreach ($a in @($Sources.autopilot.items)) {
        if ($a.syncStatus -eq 'failed') { Add-StatusRow 'autopilot-sync' $a 'Autopilot sync failed (beta).' 'red' }
        elseif ($a.syncStatus -eq 'inProgress') { Test-StatusAge 'autopilot-sync' $a $a.lastManualSyncTriggerDateTime ($Settings.autopilotSyncWarnHours / 24) 'Manual sync trigger (in progress)' }
        elseif ($a.syncStatus -eq 'completed') { Test-StatusAge 'autopilot-sync' $a $a.lastSyncDateTime ($Settings.autopilotSyncWarnHours / 24) 'Last Autopilot sync' }
        elseif ($Sources.autopilotInventory.state -eq 'available' -and -not @($Sources.autopilotInventory.items).Count) { $results['autopilot-sync'].availability = 'notApplicable'; $results['autopilot-sync'].reason = 'No Autopilot inventory or usable sync evidence.' }
        else { Add-StatusUnknown 'autopilot-sync' $a 'Autopilot sync state is unknown.' }
    }
    if ($Sources.autopilot.state -eq 'available' -and -not @($Sources.autopilot.items).Count) { $results['autopilot-sync'].availability = 'unknown'; $results['autopilot-sync'].reason = 'Autopilot settings were not returned.' }
    if ($Sources.organization.state -eq 'available' -and @($Sources.organization.items).Count -ne 1) { $results['directory-sync'].availability = 'unknown'; $results['directory-sync'].reason = 'A complete organization record was not returned.' }
    foreach ($org in @($Sources.organization.items)) {
        if ($org.onPremisesSyncEnabled -is [bool] -and $org.onPremisesSyncEnabled) { Test-StatusAge 'directory-sync' $org $org.onPremisesLastSyncDateTime ($Settings.directorySyncWarnHours / 24) 'Last directory sync' }
        elseif ($org.PSObject.Properties['onPremisesSyncEnabled'] -and ($null -eq $org.onPremisesSyncEnabled -or $org.onPremisesSyncEnabled -is [bool]) -and $Sources.organization.state -eq 'available') { $results['directory-sync'].availability = 'notApplicable'; $results['directory-sync'].reason = 'Directory sync disabled or cloud-only tenant.' }
        else { Add-StatusUnknown 'directory-sync' $org 'Directory sync configuration not returned.' }
    }
    foreach ($sku in @($Sources.skus.items)) {
        if ($sku.appliesTo -eq 'Company') { continue }
        $valid = $sku.appliesTo -eq 'User' -and $sku.capabilityStatus -eq 'Enabled'
        foreach ($value in @($sku.consumedUnits, $sku.prepaidUnits.enabled, $sku.prepaidUnits.warning, $sku.prepaidUnits.suspended)) { if ($null -eq $value -or [string]$value -notmatch '^\d+$') { $valid = $false } }
        if ($sku.prepaidUnits.warning -gt 0 -or $sku.prepaidUnits.suspended -gt 0 -or $sku.prepaidUnits.lockedOut -gt 0) { $valid = $false }
        if (-not $valid) { foreach ($id in 'unassigned-licences', 'overassigned-licences') { Add-StatusUnknown $id $sku 'SKU capacity/capability is incomplete or includes warning, suspended or locked-out seats.' }; continue }
        $results['unassigned-licences'].evaluated++; $results['overassigned-licences'].evaluated++
        $free = [math]::Max(0, [long]$sku.prepaidUnits.enabled - [long]$sku.consumedUnits); $over = [math]::Max(0, [long]$sku.consumedUnits - [long]$sku.prepaidUnits.enabled)
        $name = Get-AsoSkuName ([string]$sku.skuPartNumber); $sku | Add-Member -NotePropertyName displayName -NotePropertyValue $name -Force
        if ($free) { Add-StatusRow 'unassigned-licences' $sku "$free unassigned seats; not a measure of product usage or savings." 'amber' $free }
        if ($over) { Add-StatusRow 'overassigned-licences' $sku "$over seats beyond enabled capacity." 'red' $over }
    }
    foreach ($d in @($Sources.domains.items)) {
        if ($d.isVerified -isnot [bool]) { Add-StatusUnknown 'unverified-domains' $d 'Verification state not returned.' }
        elseif (-not $d.isVerified) { Add-StatusRow 'unverified-domains' $d 'Domain verification is pending.' }
    }
    $health = @($Sources.health.items | Where-Object { $_ }) | Select-Object -First 1
    $bg = $results['break-glass-health']
    if (-not $health -or -not $health.checkedUtc -or $health.error) { $bg.availability = 'unavailable'; $bg.reason = $(if ($health.error) { $health.error } else { 'No successful local Health check. Run Health separately.' }) }
    else {
        $bg.observedUtc = [string]$health.checkedUtc
        foreach ($f in @($health.findings | Where-Object { $_.key -like 'bg-*' })) { Add-StatusRow 'break-glass-health' ([pscustomobject]@{ id = $f.key; displayName = 'Break-glass health'; checkedUtc = $health.checkedUtc }) $f.text $(if ($f.level -eq 'problem') { 'red' } else { 'amber' }) }
    }
    $gdap = $results['gdap-ending']
    if ([string]$Tenant.Source -ne 'GDAP') { $gdap.availability = 'notApplicable'; $gdap.reason = 'Not a GDAP customer.' }
    else {
        $end = Get-AsoGdapEndDate $Tenant
        if (-not $end) { $gdap.availability = 'unknown'; $gdap.reason = 'GDAP end date not known.' }
        else {
            $gdap.availability = 'available'; $gdap.observedUtc = [string]$Tenant.GdapCheckedUtc
            $finding = Get-AsoGdapHealthFinding -Tenant $Tenant -Now $Now.UtcDateTime -WarnDays (Get-AsoHealthSettings).GdapWarnDays
            if ($finding) { Add-StatusRow 'gdap-ending' ([pscustomobject]@{ id = $Tenant.TenantId; displayName = $Tenant.DisplayName; endDateTime = $end.ToString('o') }) $finding.text $(if ($finding.level -eq 'problem') { 'red' } else { 'amber' }) }
        }
    }
    foreach ($r in Get-AsoStatusRegistry) {
        $c = $results[$r.id]
        $deduped = @($c.rows | Group-Object id | ForEach-Object { $_.Group[0] })
        $c.rows.Clear(); foreach ($row in $deduped) { $c.rows.Add($row) }
        if ($c.availability -in 'available', 'partial') {
            $c.count = [int](($c.rows | Measure-Object quantity -Sum).Sum)
            if ($r.id -eq 'break-glass-health' -and $c.count -gt 0) { $c.count = 1 }
            if ($c.unknownRows.Count -or $c.availability -eq 'partial') { $c.availability = 'partial'; if (-not $c.reason) { $c.reason = 'Some objects could not be evaluated; see unknown evidence.' } }
            $c.level = if (@($c.rows | Where-Object level -eq 'red').Count) { 'red' } elseif (@($c.rows | Where-Object level -eq 'amber').Count) { 'amber' } elseif ($c.rows.Count -or $c.availability -eq 'partial') { 'unknown' } else { 'green' }
            if ($c.availability -eq 'partial' -and -not $c.rows.Count -and -not $c.evaluated) { $c.count = $null; $c.level = 'unknown' }
        }
        if ($r.id -eq 'outdated-os' -and -not @('Windows', 'macOS', 'iOS', 'Android' | Where-Object { $Settings.osMinimumVersions.$_ }).Count) { $c.availability = 'notConfigured'; $c.reason = 'Set platform minimums in Status Settings.'; $c.count = $null; $c.level = 'unknown' }
        [pscustomobject]@{ id = $c.id; availability = $c.availability; reason = $c.reason; level = $c.level; count = $c.count; unknown = $c.unknownRows.Count; observedUtc = $c.observedUtc; version = $c.version; rows = @($c.rows.ToArray()); unknownRows = @($c.unknownRows.ToArray()) }
    }
}

function Invoke-AsoStatusRefresh($Tenant, [switch]$Force, $StopFlag, [datetime]$Now = (Get-Date)) {
    $id = [string]$Tenant.TenantId; $day = $Now.ToString('yyyy-MM-dd')
    $claim = Invoke-AsoStoreLocked {
        if (-not (Get-AsoCustomer $id)) { return $null }
        $old = Get-AsoStatusSnapshot $id
        if (-not $Force -and $old.attemptDay -eq $day) { return $null }
        $doc = [pscustomobject]@{ schema = 'alsecuro.status/1'; tenantId = $id; attemptDay = $day; triedUtc = $Now.ToUniversalTime().ToString('o'); checkedUtc = ''; state = 'running'; error = ''; sources = [pscustomobject]@{}; historical = $null }
        if ($old) {
            $history = @{}
            foreach ($check in @($old.historical.checks | Where-Object { $_ })) { $history[$check.id] = $check }
            $historyUtc = [string]$old.historical.checkedUtc
            if ($old.checkedUtc) {
                foreach ($check in @(Get-AsoStatusChecks $old.sources (Get-AsoStatusSettings) $Tenant)) {
                    if ($check.availability -eq 'available' -or ($check.availability -eq 'partial' -and $null -ne $check.count -and $history[$check.id].availability -ne 'available')) {
                        $history[$check.id] = $check; $historyUtc = $old.checkedUtc
                    }
                }
            }
            if ($history.Count) { $doc.historical = [pscustomobject]@{ checkedUtc = $historyUtc; checks = @($history.Values) } }
        }
        Save-AsoJson $doc (Get-AsoStatusFile $id) -Depth 20
        $doc
    }
    if (-not $claim) { return }
    try {
        if ([string]$Tenant.Source -eq 'Demo') { $claim.sources = Get-AsoStatusDemoSources $Tenant } else { $claim.sources = Read-AsoStatusSources $Tenant $StopFlag }
        $claim.checkedUtc = [datetimeoffset]::UtcNow.ToString('o'); $claim.state = 'done'
    } catch {
        $claim.state = 'failed'; $claim.error = Get-AsoErrText $_
        Write-AsoLog "Status refresh failed for ${id}: $($claim.error)" 'WARN'
    }
    Invoke-AsoStoreLocked {
        if (Get-AsoCustomer $id) { Save-AsoJson $claim (Get-AsoStatusFile $id) -Depth 20 }
    }
    $checks = @(Get-AsoStatusChecks $claim.sources (Get-AsoStatusSettings) $Tenant)
    $unknown = @($checks | Where-Object { $_.availability -notin 'available', 'notApplicable', 'notConfigured' })
    [pscustomobject]@{ AsoTenantOutcome = [string]$Tenant.DisplayName; TenantId = $id; State = $(if ($claim.error) { 'failed' } elseif ($unknown.Count) { 'partial' } else { 'ok' }); Error = $(if ($claim.error) { $claim.error } elseif ($unknown.Count) { "$($unknown.Count) check(s) have unavailable or partial coverage." } else { '' }) }
}
