# Tenant configuration as code (DSC-style): snapshot a tenant -> compare (Test) -> apply (Set) -> undo, plus versioned backups / restore.
#
#  * Document = declarative list of resources { name, type, properties }. Same shape for "golden" (portable) and "backup" (same-tenant) snapshots.
#  * golden / portable mode: tenant-specific references (users, groups, locations) are removed or tokenised so the config can be applied to ANOTHER tenant.
#  * backup mode: references are kept so the SAME tenant can be restored exactly.
#  * Apply never deletes. New Conditional Access policies are created REPORT-ONLY. Intune policies are created UNASSIGNED. Every apply writes a restore point.
#  * Applying needs a separate write sign-in (Connect-AsoTenantWrite); assessments stay read-only.

$script:AsoCloneSchema = 'alsecuro.tenant-config/1'

function Get-AsoCloneTypes {
    @(
        @{ Id = 'NamedLocation'; Title = 'Named locations'; Kind = 'collection'; List = '/identity/conditionalAccess/namedLocations'; Key = 'displayName'; Create = '/identity/conditionalAccess/namedLocations'; Update = 'PATCH'; Order = 1; Risk = 'Low' }
        @{ Id = 'AuthorizationPolicy'; Title = 'Tenant user & guest settings'; Kind = 'singleton'; List = '/policies/authorizationPolicy'; Update = 'PATCH'; Order = 2; Risk = 'Medium'
            Keep = 'allowInvitesFrom', 'allowedToSignUpEmailBasedSubscriptions', 'allowedToUseSSPR', 'allowEmailVerifiedUsersToJoinOrganization', 'blockMsolPowerShell', 'guestUserRoleId', 'defaultUserRolePermissions', 'allowExternalIdentitiesToLeave' }
        @{ Id = 'AuthorizationPolicyBeta'; Title = 'Tenant user settings (preview API): user consent to risky apps'; Kind = 'singleton'; List = '/policies/authorizationPolicy'; Beta = $true; Update = 'PATCH'; Order = 2; Risk = 'Medium'; Keep = 'allowUserConsentForRiskyApps', 'defaultUserRolePermissions'
            SubKeep = @{ defaultUserRolePermissions = @('allowedToCreateAgentIdentityBlueprints') } }   # agent identity blueprints only exist in the preview API (TS-USERS-AGENTBP)
        @{ Id = 'AuthMethodConfig'; Title = 'Authentication methods policy'; Kind = 'collection'; List = '/policies/authenticationMethodsPolicy'; ListProp = 'authenticationMethodConfigurations'; Key = 'id'; Update = 'PATCH'; UpdatePath = '/policies/authenticationMethodsPolicy/authenticationMethodConfigurations'; NoCreate = $true; Order = 3; Risk = 'Medium'
            Drop = 'includeTargets', 'excludeTargets' }
        @{ Id = 'AdminConsentRequestPolicy'; Title = 'Admin consent workflow'; Kind = 'singleton'; List = '/policies/adminConsentRequestPolicy'; Update = 'PUT'; Order = 4; Risk = 'Low'; Keep = 'isEnabled', 'notifyReviewers', 'remindersEnabled', 'requestDurationInDays', 'reviewers' }   # PUT replaces the whole policy: without reviewers a restore / undo would empty them
        @{ Id = 'AuthFlowsPolicy'; Title = 'Guest self-service sign-up (user flows)'; Kind = 'singleton'; List = '/policies/authenticationFlowsPolicy'; Update = 'PATCH'; Order = 4; Risk = 'Low'; Keep = 'selfServiceSignUp' }
        @{ Id = 'SecurityDefaults'; Title = 'Security defaults'; Kind = 'singleton'; List = '/policies/identitySecurityDefaultsEnforcementPolicy'; Update = 'PATCH'; Order = 4; Risk = 'High'; Keep = 'isEnabled' }
        @{ Id = 'DeviceRegistration'; Title = 'Device settings (MFA to join, Windows LAPS, device limit)'; Kind = 'singleton'; List = '/policies/deviceRegistrationPolicy'; Update = 'PUT'; Order = 4; Risk = 'Medium'; Keep = 'multiFactorAuthConfiguration', 'localAdminPassword', 'userDeviceQuota'
            PutWhole = 'userDeviceQuota', 'multiFactorAuthConfiguration', 'azureADRegistration', 'azureADJoin', 'localAdminPassword' }   # Microsoft only takes PUT with every required property: the target's own join / registration scope is kept
        @{ Id = 'SharePointSettings'; Title = 'SharePoint and OneDrive settings (sharing, OneDrive retention, idle sign-out)'; Kind = 'singleton'; List = '/admin/sharepoint/settings'; Update = 'PATCH'; Order = 4; Risk = 'Medium'; Keep = 'sharingCapability', 'isResharingByExternalUsersEnabled', 'isLegacyAuthProtocolsEnabled', 'isRequireAcceptingUserToMatchInvitedUserEnabled', 'deletedUserPersonalSiteRetentionPeriodInDays', 'idleSessionSignOut' }
        @{ Id = 'AppManagementPolicy'; Title = 'Application policies (Enterprise applications)'; Kind = 'singleton'; List = '/policies/defaultAppManagementPolicy'; Update = 'PATCH'; Order = 4; Risk = 'Medium'; Keep = 'isEnabled', 'applicationRestrictions', 'servicePrincipalRestrictions' }
        @{ Id = 'EnrollmentRestrictions'; Title = 'Intune enrollment restrictions (default, personally owned devices)'; Kind = 'singleton'; List = '/deviceManagement/deviceEnrollmentConfigurations/{tenantId}_DefaultPlatformRestrictions'; Update = 'PATCH'; Order = 4; Risk = 'Medium'; Keep = '@odata.type', 'iosRestriction', 'androidRestriction', 'androidForWorkRestriction', 'macOSRestriction', 'windowsRestriction' }
        @{ Id = 'PimRoleSettings'; Title = 'PIM: authentication context on role activation'; Kind = 'singleton'; List = 'pim'; Update = 'PATCH'; Order = 11; Risk = 'High'; Keep = 'roles' }
        @{ Id = 'IntuneCompliancePolicy'; Title = 'Intune compliance policies'; Kind = 'collection'; List = '/deviceManagement/deviceCompliancePolicies'; Key = 'displayName'; Create = '/deviceManagement/deviceCompliancePolicies'; Update = 'PATCH'; Order = 5; Risk = 'Medium'
            Expand = 'scheduledActionsForRule($expand=scheduledActionConfigurations)'; UpdateStrip = 'scheduledActionsForRule' }   # the actions (mark non-compliant, notify) are required to recreate the policy, but cannot be PATCHed
        @{ Id = 'IntuneSettingsCatalog'; Title = 'Intune settings catalog policies'; Kind = 'collection'; List = '/deviceManagement/configurationPolicies'; Key = 'name'; Create = '/deviceManagement/configurationPolicies'; Update = 'PUT'; Settings = $true; Beta = $true; Order = 6; Risk = 'Medium' }
        @{ Id = 'IntuneDeviceConfiguration'; Title = 'Intune device configuration profiles'; Kind = 'collection'; List = '/deviceManagement/deviceConfigurations'; Key = 'displayName'; Create = '/deviceManagement/deviceConfigurations'; Update = 'PATCH'; Beta = $true; Order = 7; Risk = 'Medium' }
        @{ Id = 'AppProtectionIos'; Title = 'Intune app protection (iOS)'; Kind = 'collection'; List = '/deviceAppManagement/iosManagedAppProtections'; Key = 'displayName'; Create = '/deviceAppManagement/iosManagedAppProtections'; Update = 'PATCH'; Order = 8; Risk = 'Medium'; Expand = 'apps'; TargetApps = $true }
        @{ Id = 'AppProtectionAndroid'; Title = 'Intune app protection (Android)'; Kind = 'collection'; List = '/deviceAppManagement/androidManagedAppProtections'; Key = 'displayName'; Create = '/deviceAppManagement/androidManagedAppProtections'; Update = 'PATCH'; Order = 9; Risk = 'Medium'; Expand = 'apps'; TargetApps = $true }
        @{ Id = 'ConditionalAccessPolicy'; Title = 'Conditional Access policies'; Kind = 'collection'; List = '/identity/conditionalAccess/policies'; Key = 'displayName'; Create = '/identity/conditionalAccess/policies'; Update = 'PATCH'; Order = 10; Risk = 'High' }
        # ---- more tenant-wide settings (everything Microsoft Graph can read AND write) ----
        @{ Id = 'AuthMethodsPolicyRoot'; Title = 'Authentication methods: registration campaign, report suspicious activity, system-preferred MFA'; Kind = 'singleton'; List = '/policies/authenticationMethodsPolicy'; Update = 'PATCH'; Order = 3; Risk = 'Medium'
            Keep = 'registrationEnforcement', 'reportSuspiciousActivitySettings', 'systemCredentialPreferences' }
        @{ Id = 'AuthStrength'; Title = 'Custom authentication strengths'; Kind = 'collection'; List = '/policies/authenticationStrengthPolicies'; Filter = '[string]$_.policyType -eq ''custom'''; Key = 'displayName'; Create = '/policies/authenticationStrengthPolicies'; Update = 'PATCH'; Order = 2; Risk = 'Medium'
            Keep = 'displayName', 'description', 'allowedCombinations' }
        @{ Id = 'CrossTenantDefault'; Title = 'Cross-tenant access: default settings (B2B collaboration, B2B direct connect, trust)'; Kind = 'singleton'; List = '/policies/crossTenantAccessPolicy/default'; Update = 'PATCH'; Order = 3; Risk = 'High'
            Keep = 'inboundTrust', 'b2bCollaborationInbound', 'b2bCollaborationOutbound', 'b2bDirectConnectInbound', 'b2bDirectConnectOutbound', 'automaticUserConsentSettings', 'tenantRestrictions' }
        @{ Id = 'CrossTenantPartner'; Title = 'Cross-tenant access: organisational settings (partner tenants)'; Kind = 'collection'; List = '/policies/crossTenantAccessPolicy/partners'; Key = 'tenantId'; IdProp = 'tenantId'; Create = '/policies/crossTenantAccessPolicy/partners'; Update = 'PATCH'; Order = 3; Risk = 'High'
            Keep = 'tenantId', 'inboundTrust', 'b2bCollaborationInbound', 'b2bCollaborationOutbound', 'b2bDirectConnectInbound', 'b2bDirectConnectOutbound', 'automaticUserConsentSettings', 'tenantRestrictions'; UpdateStrip = 'tenantId' }
        @{ Id = 'DirectorySetting'; Title = 'Directory settings (Microsoft 365 group creation and guests, password protection, user consent)'; Kind = 'collection'; List = '/groupSettings'; Key = 'displayName'; Create = '/groupSettings'; Update = 'PATCH'; Order = 3; Risk = 'Medium'
            Keep = 'templateId', 'values'; UpdateStrip = 'templateId' }
        @{ Id = 'IntuneTenantSettings'; Title = 'Intune tenant settings (devices without a compliance policy, compliance validity period)'; Kind = 'singleton'; List = '/deviceManagement'; Update = 'PATCH'; Order = 4; Risk = 'Medium'
            Keep = 'settings'; SubKeep = @{ settings = @('secureByDefault', 'deviceComplianceCheckinThresholdDays', 'isScheduledActionEnabled') } }
        @{ Id = 'EnrollmentDeviceLimit'; Title = 'Intune enrollment: device limit (default)'; Kind = 'singleton'; List = '/deviceManagement/deviceEnrollmentConfigurations/{tenantId}_DefaultLimit'; Update = 'PATCH'; Order = 4; Risk = 'Low'; Keep = '@odata.type', 'limit' }
        @{ Id = 'EnrollmentWhfb'; Title = 'Intune enrollment: Windows Hello for Business (default)'; Kind = 'singleton'; List = '/deviceManagement/deviceEnrollmentConfigurations/{tenantId}_DefaultWindowsHelloForBusiness'; Update = 'PATCH'; Order = 4; Risk = 'Medium'
            Keep = '@odata.type', 'state', 'pinMinimumLength', 'pinMaximumLength', 'pinUppercaseCharactersUsage', 'pinLowercaseCharactersUsage', 'pinSpecialCharactersUsage', 'securityDeviceRequired', 'unlockWithBiometricsEnabled', 'remotePassportEnabled', 'pinPreviousBlockCount', 'pinExpirationInDays', 'enhancedBiometricsState', 'securityKeyForSignIn' }
        @{ Id = 'EnrollmentEspDefault'; Title = 'Intune enrollment: Enrollment Status Page (default)'; Kind = 'singleton'; List = '/deviceManagement/deviceEnrollmentConfigurations/{tenantId}_DefaultWindows10EnrollmentCompletionPageConfiguration'; Update = 'PATCH'; Order = 4; Risk = 'Medium'
            Keep = '@odata.type', 'showInstallationProgress', 'blockDeviceSetupRetryByUser', 'allowDeviceResetOnInstallFailure', 'allowLogCollectionOnInstallFailure', 'customErrorMessage', 'installProgressTimeoutInMinutes', 'allowDeviceUseOnInstallFailure', 'trackInstallProgressForAutopilotOnly', 'disableUserStatusTrackingAfterFirstUser' }
        # ---- more Intune policy types ----
        @{ Id = 'IntuneGroupPolicy'; Title = 'Intune administrative templates (ADMX / Group Policy)'; Kind = 'collection'; List = '/deviceManagement/groupPolicyConfigurations'; Key = 'displayName'; Create = '/deviceManagement/groupPolicyConfigurations'; Update = 'GPDEF'; GroupPolicy = $true; Beta = $true; Order = 7; Risk = 'Medium' }
        @{ Id = 'AssignmentFilter'; Title = 'Intune assignment filters'; Kind = 'collection'; List = '/deviceManagement/assignmentFilters'; Key = 'displayName'; Create = '/deviceManagement/assignmentFilters'; Update = 'PATCH'; Beta = $true; Order = 5; Risk = 'Low'; UpdateStrip = 'platform' }
        @{ Id = 'RoleScopeTag'; Title = 'Intune scope tags'; Kind = 'collection'; List = '/deviceManagement/roleScopeTags'; Filter = '-not $_.isBuiltIn'; Key = 'displayName'; Create = '/deviceManagement/roleScopeTags'; Update = 'PATCH'; Beta = $true; Order = 1; Risk = 'Low'; Keep = 'displayName', 'description' }
        @{ Id = 'DeviceCategory'; Title = 'Intune device categories'; Kind = 'collection'; List = '/deviceManagement/deviceCategories'; Key = 'displayName'; Create = '/deviceManagement/deviceCategories'; Update = 'PATCH'; Order = 5; Risk = 'Low'; Keep = 'displayName', 'description' }
        @{ Id = 'TermsAndConditions'; Title = 'Intune terms and conditions'; Kind = 'collection'; List = '/deviceManagement/termsAndConditions'; Key = 'displayName'; Create = '/deviceManagement/termsAndConditions'; Update = 'PATCH'; Order = 9; Risk = 'Low' }
        @{ Id = 'FeatureUpdateProfile'; Title = 'Windows feature update profiles'; Kind = 'collection'; List = '/deviceManagement/windowsFeatureUpdateProfiles'; Key = 'displayName'; Create = '/deviceManagement/windowsFeatureUpdateProfiles'; Update = 'PATCH'; Beta = $true; Order = 9; Risk = 'Medium' }
        @{ Id = 'QualityUpdateProfile'; Title = 'Windows quality update profiles (expedited updates)'; Kind = 'collection'; List = '/deviceManagement/windowsQualityUpdateProfiles'; Key = 'displayName'; Create = '/deviceManagement/windowsQualityUpdateProfiles'; Update = 'PATCH'; Beta = $true; Order = 9; Risk = 'Medium' }
        @{ Id = 'MacScript'; Title = 'macOS shell scripts'; Kind = 'collection'; List = '/deviceManagement/deviceShellScripts'; Key = 'displayName'; Create = '/deviceManagement/deviceShellScripts'; Update = 'PATCH'; ReadEach = $true; Beta = $true; Order = 9; Risk = 'High' }
        @{ Id = 'AppProtectionWindows'; Title = 'Intune app protection (Windows)'; Kind = 'collection'; List = '/deviceAppManagement/windowsManagedAppProtections'; Key = 'displayName'; Create = '/deviceAppManagement/windowsManagedAppProtections'; Update = 'PATCH'; Beta = $true; Order = 8; Risk = 'Medium'; Expand = 'apps'; TargetApps = $true }
        @{ Id = 'AppConfigMam'; Title = 'Intune app configuration (managed apps)'; Kind = 'collection'; List = '/deviceAppManagement/targetedManagedAppConfigurations'; Key = 'displayName'; Create = '/deviceAppManagement/targetedManagedAppConfigurations'; Update = 'PATCH'; Beta = $true; Order = 8; Risk = 'Medium'; Expand = 'apps'; TargetApps = $true }
        @{ Id = 'AgentLifecycle'; Title = 'Agent identities: default inactivity lifecycle policy'; Kind = 'collection'; List = '/identityGovernance/lifecycleWorkflows/lifecyclePolicies'; Filter = '[string]$_.displayName -like ''Default Agent Identity Inactivity*'''; Key = 'displayName'; Update = 'PATCH'; NoCreate = $true; Optional = $true; Order = 4; Risk = 'Medium'
            Keep = '@odata.type', 'isEnabled' }   # same API as Tenant-wide settings TS-AGENT-LIFECYCLE; Microsoft creates the policy itself (preview: not in every tenant yet, so a read error is 'not included', not a backup error)
        @{ Id = 'AppConfigManaged'; Title = 'Intune app configuration (managed devices)'; Kind = 'collection'; List = '/deviceAppManagement/mobileAppConfigurations'; Key = 'displayName'; Create = '/deviceAppManagement/mobileAppConfigurations'; Update = 'PATCH'; Beta = $true; Order = 8; Risk = 'Medium'; NoPortable = $true }   # points at the tenant's own app ids: backup only
    ) | ForEach-Object { $o = [pscustomobject]$_; if (-not $o.PSObject.Properties['Backup']) { $o | Add-Member -NotePropertyName Backup -NotePropertyValue $true }; $o }
}
function Get-AsoAllCloneTypes {
    # Built-in types + types declared in config/package-types.json (deployable package folders and 'unsupported' placeholders). Cached: called per row.
    if ($script:AsoAllTypesCache -and ((Get-Date) - $script:AsoAllTypesAt).TotalMinutes -lt 5) { return $script:AsoAllTypesCache }
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($t in Get-AsoCloneTypes) { $all.Add($t) }
    foreach ($t in Get-AsoExoCloneTypes) { $all.Add($t) }   # Exchange Online / Defender for Office 365 (CloneExt.ps1)
    foreach ($t in Get-AsoGxCloneTypes) { $all.Add($t) }
    foreach ($t in Get-AsoMdeCloneTypes) { $all.Add($t) }   # Defender for Endpoint custom indicators (Integrations/Defender.ps1)    # legacy Intune baselines, custom ADMX, collaboration restrictions (CloneGraphExt.ps1)
    $known = @{}; foreach ($t in $all) { $known[$t.Id] = $true }
    $pt = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/package-types.json')
    foreach ($p in $pt.types.PSObject.Properties) {
        $d = $p.Value
        if ($known.ContainsKey([string]$d.id)) { continue }; $known[[string]$d.id] = $true
        if ($d.unsupported) { $all.Add([pscustomobject]@{ Id = [string]$d.id; Title = $p.Name; Kind = 'unsupported'; Unsupported = $true; Note = [string]$d.note; Order = 99; Risk = 'Info' }); continue }
        $all.Add([pscustomobject]@{ Id = [string]$d.id; Title = $(if ($d.title) { [string]$d.title } else { $p.Name }); Kind = 'collection'; List = [string]$d.list; Key = [string]$d.key; Create = [string]$d.create; Update = $(if ($d.update) { [string]$d.update } else { 'PATCH' }); Beta = [bool]$d.beta; Order = [int]$d.order; Risk = [string]$d.risk
                Whitelist = @($d.whitelist); KeepId = [bool]$d.keepId; PackageOnly = -not [bool]$d.backup; Backup = [bool]$d.backup; Settings = [bool]$d.settings; Expand = [string]$d.expand; Filter = [string]$d.filter; ReadEach = [bool]$d.readEach })
    }
    $script:AsoAllTypesCache = $all.ToArray(); $script:AsoAllTypesAt = Get-Date
    $script:AsoAllTypesCache
}
function Get-AsoSnapshotTypes([string]$Mode = 'Backup') {
    # what a backup (everything readable and restorable) or a golden snapshot (only what can be copied to ANOTHER tenant) contains
    @(Get-AsoAllCloneTypes | Where-Object { -not $_.Unsupported -and $_.Backup -and ($Mode -ne 'Portable' -or -not $_.NoPortable) } | Sort-Object Order, Title)
}
function Get-AsoTypeRoot($Type, $Tenant) { (([string]$Type.List).Replace('{tenantId}', [string]$Tenant.TenantId) -split '\?')[0] }
function Get-AsoTypeIdProp($Type) { if ($Type.IdProp) { [string]$Type.IdProp } else { 'id' } }

# ---------- Intune administrative templates (Group Policy): the values live in definitionValues, written with updateDefinitionValues ----------
function Test-AsoHasKey($o, [string]$k) { if ($null -eq $o) { return $false }; if ($o -is [System.Collections.IDictionary]) { return $o.Contains($k) }; [bool]$o.PSObject.Properties[$k] }
function Get-AsoGpoValues($Tenant, [string]$ConfigId) {
    # Microsoft allows only ONE level of $expand here (a nested presentationValues($expand=presentation) answers HTTP 400 "expand path too deep"):
    # the definitions in one call, then each value's presentation values with their presentation (one level) in its own call
    $vals = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/groupPolicyConfigurations/$ConfigId/definitionValues?`$expand=definition(`$select=id,displayName,classType,categoryPath)" -Beta)
    foreach ($dv in @($vals | Where-Object { $_ -and $_.definition -and $_.id })) {
        $pv = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/groupPolicyConfigurations/$ConfigId/definitionValues/$($dv.id)/presentationValues?`$expand=presentation(`$select=id,label)" -Beta)
        if ($dv -is [System.Collections.IDictionary]) { $dv['presentationValues'] = $pv } else { $dv | Add-Member -NotePropertyName presentationValues -NotePropertyValue $pv -Force }
    }
    @($vals | Where-Object { $_ -and $_.definition } | ForEach-Object {
            $dv = $_
            $pvs = @(@($dv.presentationValues) | Where-Object { $_ } | ForEach-Object {
                    $pv = $_; $o = [ordered]@{ '@odata.type' = [string]$pv.'@odata.type'; presentationId = [string]$pv.presentation.id; label = [string]$pv.presentation.label }
                    if (Test-AsoHasKey $pv 'values') { $o['values'] = @(ConvertTo-AsoCleanBody $pv.values $false) } elseif (Test-AsoHasKey $pv 'value') { $o['value'] = $pv.value }
                    [pscustomobject]$o } | Sort-Object presentationId)
            [pscustomobject][ordered]@{ definitionId = [string]$dv.definition.id; name = "$($dv.definition.categoryPath) > $($dv.definition.displayName) ($($dv.definition.classType))"; enabled = [bool]$dv.enabled; presentationValues = $pvs }
        } | Sort-Object definitionId)
}
function Set-AsoGpoValues($Tenant, [string]$ConfigId, $Values, [switch]$Replace) {
    # Replace = remove every current value first (restore / update), so the template ends exactly like the saved one
    $del = @(); if ($Replace) { $del = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/groupPolicyConfigurations/$ConfigId/definitionValues?`$select=id" -Beta | ForEach-Object { [string]$_.id }) }
    $g = 'https://graph.microsoft.com/beta/deviceManagement/groupPolicyDefinitions'
    $Values = Resolve-AsoGpoIngested $Tenant $Values   # custom (uploaded) ADMX: ids differ per tenant
    $added = @(foreach ($v in @($Values)) {
            if (-not $v) { continue }; $defId = [string]$v.definitionId; if (-not $defId) { continue }
            $pvs = @(foreach ($p in @($v.presentationValues)) {
                    if (-not $p) { continue }
                    $h = @{ '@odata.type' = [string]$p.'@odata.type'; 'presentation@odata.bind' = "$g('$defId')/presentations('$($p.presentationId)')" }
                    if (Test-AsoHasKey $p 'values') { $h['values'] = @($p.values) } elseif (Test-AsoHasKey $p 'value') { $h['value'] = $p.value }
                    $h })
            @{ 'definition@odata.bind' = "$g('$defId')"; enabled = [bool]$v.enabled; presentationValues = $pvs } })
    [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/deviceManagement/groupPolicyConfigurations/$ConfigId/updateDefinitionValues" -Body @{ added = $added; updated = @(); deletedIds = $del } -Write -Beta)
}

function ConvertTo-AsoSnapshotProps {
    <# One resource as it is stored in a snapshot (and compared): the same function for the snapshot and for the live tenant, so both have exactly the same shape. #>
    param($Def, $Item, [string]$Mode, [hashtable]$LocNames, $Tenant)
    if ((Test-AsoExtType $Def) -and $Def.Transport -eq 'exo') { return ConvertTo-AsoExoProps -Def $Def -Item $Item -Mode $Mode -Tenant $Tenant }
    if ((Test-AsoExtType $Def) -and $Def.Transport -eq 'mde') { return ConvertTo-AsoMdeProps -Item $Item -Mode $Mode }
    if ((Test-AsoExtType $Def) -and $Def.Transport -eq 'gx') { return ConvertTo-AsoGxProps -Def $Def -Item $Item -Mode $Mode }
    $notes = @(); $needs = $false
    if ($Def.Id -eq 'ConditionalAccessPolicy' -and $Mode -eq 'Portable') { $t = ConvertTo-AsoPortableCa -Policy $Item -LocationNames $LocNames; return @{ Props = $t.Body; Notes = @($t.Notes); Needs = [bool]$t.NeedsMapping } }
    if ($Def.GroupPolicy) { $props = [ordered]@{ displayName = [string]$Item.displayName; description = [string]$Item.description; definitionValues = @($Item.definitionValues) } }
    elseif ($Def.Keep) { $props = [ordered]@{}; foreach ($k in $Def.Keep) { if ($null -ne $Item.$k) { $props[$k] = ConvertTo-AsoCleanBody $Item.$k $false } } }
    elseif (@($Def.Whitelist | Where-Object { $_ }).Count) { $props = [ordered]@{}; foreach ($k in $Def.Whitelist) { if ($k -and $null -ne $Item.$k) { $props[$k] = ConvertTo-AsoCleanBody $Item.$k $false } } }   # package types (config/package-types.json) that name their writable properties
    else { $props = ConvertTo-AsoCleanBody $Item; if ($Def.Drop -and $Mode -eq 'Portable') { foreach ($k in $Def.Drop) { $props.Remove($k) } } }
    if ($Def.SubKeep) { foreach ($k in @($Def.SubKeep.Keys)) { if ($props.Contains($k) -and $props[$k] -is [System.Collections.IDictionary]) { $sub = [ordered]@{}; foreach ($k2 in $Def.SubKeep[$k]) { if ($props[$k].Contains($k2)) { $sub[$k2] = $props[$k][$k2] } }; $props[$k] = $sub } } }
    if ($Def.KeepId -and $null -ne $Item.id -and -not $props.Contains('id')) { $props.Insert(0, 'id', [string]$Item.id) }   # authentication contexts c1..c99: the id IS the object (created with PATCH on it)
    foreach ($oma in @($props['omaSettings'] | Where-Object { $_ })) { if ($Item.omaSettings -and @($Item.omaSettings | Where-Object { $_.isEncrypted -and [string]$_.omaUri -eq [string]$oma['omaUri'] }).Count) { $notes += "OMA-URI '$($oma['omaUri'])' holds an encrypted (secret) value: Microsoft only returns a reference, so the value is NOT in this copy. MANUAL ACTION: enter it again in Intune after applying." } }
    if ($Def.TargetApps) { $props['targetApps'] = @(@($Item.apps) | Where-Object { $_ -and $_.mobileAppIdentifier } | ForEach-Object { [ordered]@{ mobileAppIdentifier = (ConvertTo-AsoCleanBody $_.mobileAppIdentifier $false) } } | Sort-Object { $_.mobileAppIdentifier | ConvertTo-Json -Compress }) }
    if ($Mode -eq 'Portable') {
        if ($props.Contains('roleScopeTagIds')) { $props['roleScopeTagIds'] = @('0') }   # scope tag ids belong to the source tenant
        if ($Def.Id -in 'AuthMethodConfig', 'AuthMethodsPolicyRoot') { $notes += @(Remove-AsoGroupTargets $props) }   # group targets belong to the source tenant (the target's own targets stay)
        if ($Def.Id -eq 'AdminConsentRequestPolicy' -and $props.Contains('reviewers')) { $all = @($props['reviewers']); $props['reviewers'] = @($all | Where-Object { -not (Test-AsoTenantReviewer $_) }); if ($props['reviewers'].Count -ne $all.Count) { $notes += 'Reviewers that are users or groups of the source tenant left out (the target keeps its own).' } }
        if ($Def.Id -eq 'DirectorySetting' -and $props.Contains('values')) {
            $guid = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
            $drop = @(@($props['values']) | Where-Object { [string]$_['value'] -match $guid })
            if ($drop.Count) { $props['values'] = @(@($props['values']) | Where-Object { [string]$_['value'] -notmatch $guid }); $notes += "Left out (they point at objects of the source tenant): $((@($drop | ForEach-Object { $_['name'] })) -join ', ')." }
        }
    }
    @{ Props = $props; Notes = $notes; Needs = $needs }
}
function Get-AsoInventoryTypes { @((Read-AsoJson (Join-Path (Get-AsoRoot) 'config/tenant-inventory.json')).types) }   # what the Delete window can list and delete
function Get-AsoCaPolicyList {
    <# Every Conditional Access policy: the v1.0 list plus the policies only the beta address returns (v1.0 leaves out policies that use a preview condition).
       Those are marked with _betaOnly. A failing beta read never fails the call: the v1.0 list is returned and $script:AsoCaBetaError says why it may be incomplete. #>
    param([Parameter(Mandatory)]$Tenant, [int]$MaxItems = 0)
    $script:AsoCaBetaError = ''
    $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/policies' -MaxItems $MaxItems)
    try {
        $seen = @{}; foreach ($x in $items) { if ($x -and $x.id) { $seen[[string]$x.id] = $true } }
        foreach ($x in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/policies' -Beta -MaxItems $MaxItems)) { if ($x -and $x.id -and -not $seen[[string]$x.id]) { $x | Add-Member -NotePropertyName _betaOnly -NotePropertyValue $true -Force; $items += $x } }
    } catch { $script:AsoCaBetaError = Get-AsoErrText $_ }
    @($items)
}
function Get-AsoInventoryType([string]$Id) { Get-AsoInventoryTypes | Where-Object { $_.id -eq $Id } | Select-Object -First 1 }
function Get-AsoOwnAppIds {
    # ALSecuro's own app registrations (Assessment / Enforce) and the clients it signs in with: never offered for deletion (deleting them locks ALSecuro out of the customer)
    if ($script:AsoOwnAppIds -and ((Get-Date) - $script:AsoOwnAppIdsAt).TotalSeconds -lt 60) { return $script:AsoOwnAppIds }   # cached: the Delete list filters every enterprise app with it
    $ids = @(); foreach ($k in 'Graph', 'GraphWrite') { try { $ids += @(Get-AsoRefreshClients $k) } catch { } }
    foreach ($n in 'assessmentAppId', 'enforceAppId') { try { $v = [string](Get-AsoLocalSetting $n ''); if ($v) { $ids += $v } } catch { } }
    $script:AsoOwnAppIds = @($ids | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Select-Object -Unique); $script:AsoOwnAppIdsAt = Get-Date
    $script:AsoOwnAppIds
}
function Reset-AsoDeleteGuard { $script:AsoDeleteGuard = @{} }
function Get-AsoDeleteGuard($Tenant) {
    <# Read once per delete run and customer: the signed-in account and the enabled Global Administrator users (documented Graph: /me, /directoryRoles(roleTemplateId=...)/members). When a read fails the check is skipped for that part - it never blocks on a guess. #>
    if (-not $script:AsoDeleteGuard) { $script:AsoDeleteGuard = @{} }
    $k = [string]$Tenant.TenantId; if ($script:AsoDeleteGuard.ContainsKey($k)) { return $script:AsoDeleteGuard[$k] }
    $g = @{ Me = ''; Admins = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
    try { $me = Invoke-AsoGraph -Tenant $Tenant -Uri '/me?$select=id'; if ($me -and $me.id) { $g.Me = [string]$me.id } } catch { }
    try { foreach ($m in @(Invoke-AsoGraph -Tenant $Tenant -Uri "/directoryRoles(roleTemplateId='62e90394-69f5-4237-9190-012177145e10')/members?`$select=id,accountEnabled")) { if ($m -and $m.id -and [string]$m.'@odata.type' -ne '#microsoft.graph.servicePrincipal' -and [string]$m.'@odata.type' -ne '#microsoft.graph.group' -and $m.accountEnabled -ne $false) { [void]$g.Admins.Add([string]$m.id) } } } catch { }
    $script:AsoDeleteGuard[$k] = $g; $g
}
function Get-AsoInventoryDeleteBlock($Tenant, $T, $Row) {
    <# Server-side re-check before the Delete window deletes anything: built-in defaults and ALSecuro's own apps are refused even when a (stale or crafted) row asks for them. Returns the reason, '' = may be deleted. #>
    $n = [string]$Row.Name; $id = [string]$Row.CurrentId
    switch ([string]$T.id) {
        'EnrollmentConfiguration' { if ($id -match '(?i)_Default|^Default' -or $n -match '^(?i)All users and all devices$') { return 'Built-in default enrollment configuration (priority 0): it always exists and cannot be deleted. Change it in Intune instead.' } }
        'NamedLocation' { if ($n -match '(?i)Compliant Network') { return 'The built-in "All Compliant Network locations" belongs to Global Secure Access and cannot be deleted.' } }
        'ServicePrincipal' {
            $sp = $null; try { $sp = Invoke-AsoGraph -Tenant $Tenant -Uri "/servicePrincipals/$id`?`$select=id,appId,displayName,tags,appOwnerOrganizationId" } catch { }
            $own = Get-AsoOwnAppIds
            if (($sp -and ([string]$sp.appId).ToLowerInvariant() -in $own) -or ($sp -and @($sp.tags) -contains 'ALSecuro') -or $n -match '^ALSecuro\b') { return 'This is ALSecuro''s own app in the customer tenant: deleting it would lock ALSecuro out. Remove it in Settings (app registration) if you really want to.' }
            if ($sp -and [string]$sp.appOwnerOrganizationId -in 'f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47') { return 'A Microsoft first-party app cannot be deleted here.' }
        }
        'Application' {
            $ap = $null; try { $ap = Invoke-AsoGraph -Tenant $Tenant -Uri "/applications/$id`?`$select=id,appId,displayName" } catch { }
            if ($ap -and ([string]$ap.appId).ToLowerInvariant() -in @(Get-AsoOwnAppIds)) { return 'This is ALSecuro''s own app registration: deleting it would lock ALSecuro out of every customer. Remove it in Settings (app registration) if you really want to.' }
        }
        'User' {
            $g = Get-AsoDeleteGuard $Tenant
            if ($g.Me -and $id -eq $g.Me) { return 'This is the account ALSecuro is signed in with for this customer: it cannot delete itself.' }
            if ($g.Admins.Contains($id)) {
                if ($g.Admins.Count -le 1) { return 'This is the last active Global Administrator of the tenant: deleting it would lock everyone out. Not deleted.' }
                [void]$g.Admins.Remove($id)   # counted as gone from here on, so a batch can never remove the last one
            }
        }
        'ExoQuarantinePolicy' { if ($n -in 'AdminOnlyAccessPolicy', 'DefaultFullAccessPolicy', 'DefaultFullAccessWithNotificationPolicy', 'NotificationEnabledPolicy', 'DefaultGlobalTag') { return 'Built-in quarantine policy: it cannot be deleted.' } }
        'ExoRemoteDomain' { if ($n -eq 'Default' -or $id -eq 'Default') { return 'The built-in Default remote domain (*) cannot be deleted. Change it in Tenant-wide settings or the Exchange admin center instead.' } }
    }
    ''
}
function Get-AsoInventoryBase($T) { ([string]$T.list -split '\?')[0] }
function New-AsoRestorePointPath($Tenant, [string]$Suffix = '') {
    <# A restore-point file name that is never reused: two applies for the same customer in the same second (for example Conditional Access, then Windows) must not overwrite each other's Undo data. #>
    $dir = Get-AsoBackupDir $Tenant; $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss'); $n = 0
    do { $f = Join-Path $dir ("restorepoint-{0}{1}{2}.json" -f $stamp, $(if ($n) { "-$n" } else { '' }), $(if ($Suffix) { "-$Suffix" } else { '' })); $n++ } while (Test-Path -LiteralPath $f)
    $f
}
function Get-AsoPutWholeBody {
    <# For APIs that only take PUT with the whole object (deviceRegistrationPolicy): the current values of every required property, with the changed ones laid over (one level deep). #>
    param($Current, [string[]]$Props, $Overlay)
    $h = if ($Current) { $Current | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable } else { @{} }
    $b = [ordered]@{}; foreach ($k in $Props) { if ($h.ContainsKey($k) -and $null -ne $h[$k]) { $b[$k] = $h[$k] } }
    if ($Overlay) { foreach ($k in @($Overlay.Keys)) { $v = $Overlay[$k]; if ($v -is [System.Collections.IDictionary] -and $b[$k] -is [System.Collections.IDictionary]) { foreach ($k2 in @($v.Keys)) { $b[$k][$k2] = $v[$k2] } } else { $b[$k] = $v } } }
    $b
}
function Get-AsoCloneType([string]$Id) { Get-AsoAllCloneTypes | Where-Object { $_.Id -eq $Id } | Select-Object -First 1 }

function Get-AsoPortalUrl([string]$TenantId, [string]$Type, [string]$Id) {
    $e = "https://entra.microsoft.com/$TenantId/#view/"; $i = "https://intune.microsoft.com/$TenantId/#view/"
    $x = 'https://admin.exchange.microsoft.com/#/'; $sec = 'https://security.microsoft.com/'
    switch -Regex ($Type) {
        # Exchange Online: Defender for Office 365 threat policies live in the Defender portal, mail flow / organisation settings in the Exchange admin center
        '^Exo(RemoteDomain|DefaultRemoteDomain)$' { return "${x}remotedomains" }
        '^Exo(Inbound|Outbound)Connector$' { return "${x}connectors" }
        '^ExoTransportRule$' { return "${x}transportrules" }
        '^Exo(Organization|TransportConfig|ExternalInOutlook|OwaDefault)$' { return 'https://admin.exchange.microsoft.com/' }
        '^ExoAuditLog$' { return 'https://purview.microsoft.com/audit/auditsearch' }
        '^ExoQuarantinePolicy$' { return "${sec}quarantinePolicies" }
        '^ExoDkim$' { return "${sec}authentication?viewid=DKIM" }
        '^ExoPreset' { return "${sec}presetSecurityPolicies" }
        '^Exo' { return "${sec}threatpolicy" }
        '^Pv' { return 'https://purview.microsoft.com/' }
        '^Mde' { return "${sec}indicators" }
        '^ConditionalAccessPolicy$' { if ($Id) { return "${e}Microsoft_AAD_ConditionalAccess/PolicyBlade/policyId/$Id" }; return "${e}Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies" }
        '^NamedLocation$' { return "${e}Microsoft_AAD_ConditionalAccess/NamedLocationsBlade" }
        '^AuthenticationContext$' { return "${e}Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/AuthenticationContext" }
        '^AuthStrength$' { return "${e}Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/AuthenticationStrength" }
        '^Group$' { if ($Id) { return "${e}Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/$Id" }; return "${e}Microsoft_AAD_IAM/GroupsManagementMenuBlade/~/AllGroups" }
        '^(AuthMethodConfig|AuthMethodsPolicyRoot)$' { return "${e}Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/AdminAuthMethods" }
        '^AuthorizationPolicy(Beta)?$' { return "${e}Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/UserSettings" }
        '^AdminConsentRequestPolicy$' { return "${e}Microsoft_AAD_IAM/ConsentPoliciesMenuBlade/~/AdminConsentSettings" }
        'Compliance' { return "${i}Microsoft_Intune_DeviceSettings/DevicesComplianceMenu/~/policies" }
        '^AppProtection|^AppConfig' { return "${i}Microsoft_Intune_DeviceSettings/AppsMenu/~/protection" }
        '^(Autopilot|Enrollment)' { return "${i}Microsoft_Intune_Enrollment/EnrollmentMenu/~/windowsEnrollment" }
        '^(IntuneDeviceConfiguration|IntuneSettingsCatalog|UpdateRing|AdminTemplate|DriverUpdateProfile|PlatformScript|HealthScript|NotificationTemplate)' { return "${i}Microsoft_Intune_DeviceSettings/DevicesMenu/~/configuration" }
        default { return "https://intune.microsoft.com/$TenantId" }
    }
}

function Get-AsoErrText($Err) {
    # Turns 'HTTP 403 POST https://graph.microsoft.com/v1.0/groups {json}' into a readable one-liner and adds a hint for the usual causes.
    $m = [string]$Err.Exception.Message; $code = ''; $msg = ''
    $i = $m.IndexOf('{'); if ($i -ge 0) { try { $j = $m.Substring($i) | ConvertFrom-Json; $code = [string]$j.error.code; $msg = [string]$j.error.message } catch { } }
    # Intune answers with a second JSON text inside the message: keep its sentence, drop the wrapper and the support ids
    if ($msg -match '"Message"\s*:\s*"((?:[^"\\]|\\.)+)"') { $msg = $Matches[1] }
    $msg = $msg -replace '\s+-\s+Operation ID \(for customer support\).*$', ''
    $http = [regex]::Match($m, '^HTTP (\d+) (\w+) (\S+)')
    $head = if ($http.Success) { "HTTP $($http.Groups[1].Value) on $($http.Groups[2].Value) $($http.Groups[3].Value -replace '^https://graph.microsoft.com/', '')" } else { '' }
    $txt = if ($msg) { "$head - ${code}: $msg" } else { $m }
    $hint = ''
    if ($m -match ' \| Hint: ') { return $(if ($m.Length -gt 1400) { $m.Substring(0, 1400) + '...' } else { $m }) }   # already a readable text with its hint (re-thrown by a step): never a second hint
    if ($http.Success -and $http.Groups[2].Value -eq 'GET' -and $m -match 'HTTP 40[13]') { $hint = $(if ($m -match 'must have one of the following scopes|does not contain valid permissions|Insufficient privileges') { ' | Hint: ALSecuro does not have this read permission for the customer yet. Use Update permissions on the Customers page (an admin of the customer approves it once).' } elseif ($m -match 'deviceAppManagement|deviceManagement') { ' | Hint: the signed-in account cannot read this in Intune. It needs an Intune role that can read it (Intune Administrator, or Global Reader - activate it first when it is a PIM role), and the customer needs an Intune licence. Then press Read again.' } else { ' | Hint: the signed-in account cannot read this. Give it Global Reader (or activate its PIM role) and try again.' }) }
    elseif ($m -match 'HTTP 40[13]|Authorization_RequestDenied|Forbidden|Insufficient privileges|Forbidden') {
        $hint = if ($m -match 'must have one of the following scopes:\s*([A-Za-z0-9\.\-, ]+?)(\s+-\s|"|$)') { " | Hint: the sign-in that was used does not carry the permission Microsoft names ($($Matches[1].Trim())). Start again: ALSecuro asks for the sign-in once more and uses that sign-in for the change." }
        elseif ($m -match '(?i)conditionalAccess') { ' | Hint: a permission is missing for this change. Deploy again and approve the permission request (an admin of the customer must consent); the signed-in account also needs the Conditional Access Administrator role for Conditional Access policies.' }
        else { ' | Hint: Microsoft refused this change. Either the permission was not approved when changes were enabled, or the admin role of the signed-in account does not cover this object. The activity log (Settings) shows the permissions and admin roles of the sign-in that was used.' }
    }
    elseif ($m -match 'NotSignedIn|NeedsReauth') { $hint = $(if ($m -match 'Purview|Exchange|Security & Compliance') { ' | Hint: this needs the Exchange / Purview sign-in for this customer, which is missing or has expired. Run it again (Read again / Deploy again) - ALSecuro then opens the Microsoft sign-in for Exchange / Purview in a browser tab.' } else { ' | Hint: run it again and sign in when asked.' }) }
    elseif ($m -match 'HTTP 400' -and $m -match '(?i)(application|service principal|appId).{0,80}(not found|does not exist|invalid)') { $hint = ' | Hint: the policy targets an app that does not exist in this tenant yet (for example an Intune or Windows 365 app that was never used). Open that service once in the tenant, or remove the app from the policy, then deploy again.' }
    elseif ($m -match 'HTTP 400' -and $http.Success -and $http.Groups[2].Value -eq 'DELETE') { $hint = ' | Hint: Microsoft does not delete this object in its current state - the message says what has to change first.' }
    elseif ($m -match 'HTTP 400') { $hint = ' | Hint: Microsoft rejected the policy content. Open the Activity log in Settings for the full response.' }
    elseif ($m -match 'HTTP 409') { $hint = ' | Hint: an object with this name already exists.' }
    if ($txt.Length -gt 900) { $txt = $txt.Substring(0, 900) + '...' }
    $txt + $hint
}

# ---------- normalisation ----------
function ConvertTo-AsoCleanBody {
    param($Node, [bool]$Top = $true, [string]$ParentKey = '')
    $dropTop = 'id', 'createdDateTime', 'lastModifiedDateTime', 'modifiedDateTime', 'version', 'isAssigned', 'deployedAppCount', 'settingCount', 'assignments', 'apps', 'creationSource',
    'deviceStatuses', 'userStatuses', 'deviceStatusOverview', 'userStatusOverview', 'deviceStatusSummary', 'userStatusSummary', 'deviceSettingStateSummaries', 'scheduledActionsForRule@odata.context', 'supportsScopeTags'
    if ($null -eq $Node) { return $null }
    if ($Node -is [string] -or $Node -is [ValueType]) { return $Node }
    if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [System.Collections.IDictionary]) { return , @(foreach ($i in $Node) { ConvertTo-AsoCleanBody $i $false $ParentKey }) }
    $h = [ordered]@{}
    foreach ($p in $Node.PSObject.Properties) {
        $k = [string]$p.Name; $v = $p.Value
        if ($k -like '*@odata.*' -and $k -ne '@odata.type') { continue }
        if ($k -like '#microsoft.graph.*') { continue }
        if ($Top -and $k -in $dropTop) { continue }
        if (-not $Top -and $k -eq 'id' -and $ParentKey -notin 'authenticationStrength', 'includeTargets', 'excludeTargets', 'includeTarget', 'excludeTarget' -and "$v" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { continue }
        if ($null -eq $v) { continue }
        if ($ParentKey -eq 'omaSettings' -and $k -in 'isEncrypted', 'secretReferenceValueId', 'isReadOnly') { continue }   # read-only properties Intune refuses on create
        $h[$k] = ConvertTo-AsoCleanBody $v $false $k
    }
    $h
}

function Test-AsoTenantGuid($v) { "$v" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -and "$v" -ne '00000000-0000-0000-0000-000000000000' }   # the all-zero id = 'nobody' (Microsoft's default exclude target), valid in every tenant
function Test-AsoTenantReviewer($r) { [string]$(if ($r -is [System.Collections.IDictionary]) { $r['query'] } else { $r.query }) -match '/(users|groups)/[0-9a-fA-F-]{36}' }   # role reviewers (role template ids) are the same in every tenant
function Remove-AsoGroupTargets($Node, [string]$Path = '') {
    <# Portable copies of authentication-method settings: include / exclude targets that name a group of the source tenant are taken out (never left as a target without id).
       A single includeTarget / excludeTarget naming such a group takes its whole feature setting out. Returns the notes. #>
    $notes = @(); if ($Node -isnot [System.Collections.IDictionary]) { return }
    foreach ($k in @($Node.Keys)) {
        $v = $Node[$k]; $p = if ($Path) { "$Path.$k" } else { [string]$k }
        if ($k -in 'includeTargets', 'excludeTargets' -and $null -ne $v) {
            $all = @($v); $keep = @($all | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and (Test-AsoTenantGuid $_['id'])) })
            if ($keep.Count -ne $all.Count) { $notes += "$p`: $($all.Count - $keep.Count) group(s) of the source tenant left out$(if (-not $keep.Count -and $k -eq 'includeTargets') { ' - the target keeps its own' })." }
            if (-not $keep.Count -and $k -eq 'includeTargets' -and $all.Count) { $Node.Remove($k) } else { $Node[$k] = $keep }
        } elseif ($v -is [System.Collections.IDictionary]) {
            $drop = @($v.Keys | Where-Object { $_ -in 'includeTarget', 'excludeTarget' -and $v[$_] -is [System.Collections.IDictionary] -and (Test-AsoTenantGuid $v[$_]['id']) }).Count
            if ($drop) { $Node.Remove($k); $notes += "$p left out (it is limited to a group of the source tenant)."; continue }
            $notes += @(Remove-AsoGroupTargets $v $p)
        } elseif ($v -is [System.Collections.IList]) { foreach ($x in $v) { if ($x -is [System.Collections.IDictionary]) { $notes += @(Remove-AsoGroupTargets $x $p) } } }
    }
    $notes
}

function ConvertTo-AsoFlatMap($Node,[string]$Path = '', [hashtable]$Map = $null) {
    if ($null -eq $Map) { $Map = @{} }
    if ($null -eq $Node) { return $Map }
    if ($Node -is [string] -or $Node -is [ValueType]) { $Map[$Path] = [string]$Node; return $Map }
    if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [System.Collections.IDictionary]) {
        $items = @($Node)
        if ($items.Count -eq 0) { $Map[$Path] = '[]'; return $Map }
        if ($items | Where-Object { $_ -isnot [string] -and $_ -isnot [ValueType] }) { $i = 0; foreach ($x in $items) { [void](ConvertTo-AsoFlatMap $x "$Path[$i]" $Map); $i++ } }
        else { $Map[$Path] = (@($items | ForEach-Object { [string]$_ } | Sort-Object) -join ',') }
        return $Map
    }
    $props = if ($Node -is [System.Collections.IDictionary]) { $Node.Keys | ForEach-Object { [pscustomobject]@{ Name = $_; Value = $Node[$_] } } } else { $Node.PSObject.Properties }
    foreach ($p in $props) { [void](ConvertTo-AsoFlatMap $p.Value $(if ($Path) { "$Path.$($p.Name)" } else { [string]$p.Name }) $Map) }
    $Map
}

# ---------- Conditional Access portability ----------
function ConvertTo-AsoPortableCa {
    <# Removes tenant-specific user/group ids, tokenises named locations by display name. Returns @{ Body; NeedsMapping; Notes } #>
    param($Policy, [hashtable]$LocationNames)
    $b = ConvertTo-AsoCleanBody $Policy
    $notes = New-Object System.Collections.Generic.List[string]
    $u = $b['conditions']['users']
    if ($u) {
        $iu = @($u['includeUsers'] | Where-Object { $_ -in 'All', 'None', 'GuestsOrExternalUsers' })
        if (@($u['includeUsers']).Count -ne $iu.Count) { $notes.Add('Specific included users removed (tenant-specific).') }
        if (@($u['includeGroups']).Count) { $notes.Add("$(@($u['includeGroups']).Count) included group(s) removed (tenant-specific).") }
        if (@($u['excludeUsers'] | Where-Object { $_ -notin 'GuestsOrExternalUsers' }).Count -or @($u['excludeGroups']).Count) { $notes.Add('Excluded users/groups removed - add your break-glass group before enforcing.') }
        $u['includeUsers'] = @($iu); $u['includeGroups'] = @()
        $u['excludeUsers'] = @($u['excludeUsers'] | Where-Object { $_ -eq 'GuestsOrExternalUsers' }); $u['excludeGroups'] = @()
    }
    $loc = $b['conditions']['locations']
    if ($loc) {
        foreach ($k in 'includeLocations', 'excludeLocations') {
            $loc[$k] = @(@($loc[$k]) | ForEach-Object { if ($_ -in 'All', 'AllTrusted') { $_ } elseif ($LocationNames -and $LocationNames.ContainsKey([string]$_)) { '@name:' + $LocationNames[[string]$_] } else { '@name:' + $_ } })
        }
    }
    $hasInclude = $u -and (@($u['includeUsers']).Count -or @($u['includeRoles']).Count -or $u['includeGuestsOrExternalUsers'])
    $needs = -not $hasInclude
    if ($needs) { $notes.Add('Policy targeted specific users/groups only: needs manual mapping, not applied automatically.') }
    @{ Body = $b; NeedsMapping = $needs; Notes = @($notes) }
}

# ---------- export ----------
function Get-AsoCloneResources {
    <# Reads one type from a tenant. Returns raw objects (id included). #>
    param($Tenant, $Type, [switch]$NoSettings)
    if (Test-AsoExtType $Type) { return @(Get-AsoExtResources $Tenant $Type) }   # Exchange / Defender for Endpoint
    $beta = [bool]$Type.Beta
    if ($Type.Id -eq 'PimRoleSettings') {
        # per privileged role: which authentication context (if any) is required on activation
        $roles = [ordered]@{}
        foreach ($role in Get-AsoPimRoles) {
            $pid1 = Get-AsoPimPolicyId $Tenant $role.id; if (-not $pid1) { continue }
            $rc = Invoke-AsoGraph -Tenant $Tenant -Uri "/policies/roleManagementPolicies/$pid1/rules/AuthenticationContext_EndUser_Assignment"
            $roles[$role.name] = [pscustomobject]@{ authContext = $(if ($rc.isEnabled -and $rc.claimValue) { [string]$rc.claimValue } else { '' }) }
        }
        return @(([pscustomobject]@{ id = 'pim'; roles = [pscustomobject]$roles }) | ConvertTo-Json -Depth 6 | ConvertFrom-Json)
    }
    if ($Type.Kind -eq 'singleton') { $r = Invoke-AsoGraph -Tenant $Tenant -Uri ([string]$Type.List).Replace('{tenantId}', [string]$Tenant.TenantId) -Beta:$beta; return @($r) }
    $uri = [string]$Type.List; $root = Get-AsoTypeRoot $Type $Tenant
    if ($Type.ListProp) { $r = Invoke-AsoGraph -Tenant $Tenant -Uri $uri -Beta:$beta; return @($r.$($Type.ListProp)) }
    $perItemExpand = $false
    if ($Type.Expand -and -not $Type.ReadEach) {
        # one call with $expand; a few Intune lists refuse $expand on the collection - then every item is read on its own (same content)
        try { $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri ($uri + $(if ($uri.Contains('?')) { '&' } else { '?' }) + '$expand=' + $Type.Expand) -Beta:$beta) }
        catch { if ((Get-AsoStatusCode $_) -ne 400) { throw }; $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri $uri -Beta:$beta); $perItemExpand = $true }
    } else { $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri $uri -Beta:$beta) }
    if ($Type.Filter) { $sb = [scriptblock]::Create([string]$Type.Filter); $items = @($items | Where-Object $sb) }
    if ($Type.ReadEach -or $perItemExpand) {
        # the list leaves out content (script text, expanded children): read every item on its own
        $q = if ($Type.Expand) { '?$expand=' + $Type.Expand } else { '' }
        $items = @(foreach ($i in $items) {
                if (-not $i) { continue }
                $full = $null
                try { $full = Invoke-AsoGraph -Tenant $Tenant -Uri "$root/$($i.id)$q" -Beta:$beta } catch { if (-not $q -or (Get-AsoStatusCode $_) -ne 400) { throw }; $full = Invoke-AsoGraph -Tenant $Tenant -Uri "$root/$($i.id)" -Beta:$beta }
                if ($full) { $full } else { $i } })
    }
    if ($Type.Settings -and -not $NoSettings) { foreach ($i in $items) { $i | Add-Member -NotePropertyName settings -NotePropertyValue @(Invoke-AsoGraph -Tenant $Tenant -Uri "$root/$($i.id)/settings" -Beta:$beta) -Force } }
    if ($Type.GroupPolicy -and -not $NoSettings) { foreach ($i in $items) { $i | Add-Member -NotePropertyName definitionValues -NotePropertyValue @(Get-AsoGpoValues $Tenant ([string]$i.id)) -Force } }
    $items
}

function Get-AsoCloneItem {
    <# One live object of a type, read the same way as Get-AsoCloneResources (expanded children, settings, template values) - for restore points and updates. #>
    param($Tenant, $Type, [string]$Id)
    $beta = [bool]$Type.Beta
    if ($Type.Kind -eq 'singleton') { return Invoke-AsoGraph -Tenant $Tenant -Uri ([string]$Type.List).Replace('{tenantId}', [string]$Tenant.TenantId) -Beta:$beta }
    $root = if ($Type.UpdatePath) { [string]$Type.UpdatePath } else { Get-AsoTypeRoot $Type $Tenant }
    $q = if ($Type.Expand) { '?$expand=' + $Type.Expand } else { '' }
    $it = Invoke-AsoGraph -Tenant $Tenant -Uri "$root/$Id$q" -Beta:$beta
    if ($it -is [array]) { $it = @($it | Where-Object { $_ -and [string]$_.id -eq $Id }) | Select-Object -First 1 }   # never a list instead of the one object (the prior value for Undo must be that object)
    if ($it -and $Type.Settings) { $it | Add-Member -NotePropertyName settings -NotePropertyValue @(Invoke-AsoGraph -Tenant $Tenant -Uri "$root/$Id/settings" -Beta:$beta) -Force }
    if ($it -and $Type.GroupPolicy) { $it | Add-Member -NotePropertyName definitionValues -NotePropertyValue @(Get-AsoGpoValues $Tenant $Id) -Force }
    $it
}

function Invoke-AsoCloneWrite {
    <# Writes one object back (update / undo). Handles the types whose content needs a second call: app lists, authentication-strength combinations, template values. #>
    param($Tenant, $Type, [string]$Method, [string]$Path, [System.Collections.IDictionary]$Body)
    $beta = [bool]$Type.Beta
    $b = [ordered]@{}; foreach ($k in @($Body.Keys)) { $b[$k] = $Body[$k] }
    foreach ($k in @($Type.UpdateStrip)) { if ($k -and $b.Contains($k)) { $b.Remove($k) } }
    if ($Type.KeepId -and $b.Contains('id')) { $b.Remove('id') }   # the id is in the path; it is stored only so the object can be created again
    $apps = $null; if ($Type.TargetApps -and $b.Contains('targetApps')) { $apps = @($b['targetApps']); $b.Remove('targetApps') }
    if ($Type.GroupPolicy) {
        $vals = @($b['definitionValues'])
        [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri $Path -Body @{ displayName = [string]$b['displayName']; description = [string]$b['description'] } -Write -Beta)
        Set-AsoGpoValues -Tenant $Tenant -ConfigId ($Path.Split('/')[-1]) -Values $vals -Replace
        return
    }
    $comb = $null; if ($Type.Id -eq 'AuthStrength' -and $b.Contains('allowedCombinations')) { $comb = @($b['allowedCombinations']); $b.Remove('allowedCombinations') }
    if ($b.Count) { [void](Invoke-AsoGraph -Tenant $Tenant -Method $Method -Uri $Path -Body $b -Write -Beta:$beta) }
    if ($null -ne $comb) { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "$Path/updateAllowedCombinations" -Body @{ allowedCombinations = $comb } -Write) }
    if ($null -ne $apps) { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "$Path/targetApps" -Body @{ apps = @($apps) } -Write -Beta:$beta) }
}

# ---------- Intune assignments (backups only) ----------
# Who a policy is assigned to is saved with a BACKUP (never with a golden snapshot: group ids mean nothing in another tenant) and can be restored into the same tenant.
# Covered: compliance policies, settings catalog, device configuration profiles and administrative templates - their documented "assign" action takes { assignments: [ { target } ] }.
$script:AsoAssignTypes = @('IntuneCompliancePolicy', 'IntuneSettingsCatalog', 'IntuneDeviceConfiguration', 'IntuneGroupPolicy')
function Test-AsoAssignType($Def) { [string]$Def.Id -in $script:AsoAssignTypes }
function Get-AsoAssignRoot($Def) { ([string]$Def.List -split '\?')[0] }
function ConvertTo-AsoAssignList($Raw, [hashtable]$Names = @{}) {
    # Graph assignments -> a small, sorted list: only what is needed to assign again (target kind, group, filter) plus the group name for reading
    @(foreach ($a in @($Raw | Where-Object { $_ -and $_.target })) {
            $t = $a.target; $gid = [string]$t.groupId; $fid = [string]$t.deviceAndAppManagementAssignmentFilterId; $ft = [string]$t.deviceAndAppManagementAssignmentFilterType
            if (-not $fid -or $fid -eq '00000000-0000-0000-0000-000000000000') { $fid = ''; $ft = '' }; if ($ft -eq 'none') { $ft = '' }
            [pscustomobject][ordered]@{ odataType = [string]$t.'@odata.type'; groupId = $gid; groupName = $(if ($gid -and $Names.ContainsKey($gid)) { [string]$Names[$gid] } else { '' }); filterId = $fid; filterType = $ft }
        }) | Sort-Object odataType, groupId, filterId
}
function Get-AsoAssignKeys($List) { @(@($List | Where-Object { $_ }) | ForEach-Object { "$($_.odataType)|$($_.groupId)|$($_.filterId)|$($_.filterType)".ToLowerInvariant() } | Sort-Object -Unique) }
function Format-AsoAssignText($List) {
    $l = @($List | Where-Object { $_ }); if (-not $l.Count) { return '(not assigned)' }
    (@($l | ForEach-Object { $k = [string]$_.odataType; $w = if ($k -match 'allLicensedUsers') { 'All users' } elseif ($k -match 'allDevices') { 'All devices' } elseif ($k -match 'exclusionGroup') { "Exclude group $(if ($_.groupName) { $_.groupName } else { $_.groupId })" } elseif ($k -match 'groupAssignment') { "Group $(if ($_.groupName) { $_.groupName } else { $_.groupId })" } else { $k -replace '^#microsoft\.graph\.', '' }; if ($_.filterId) { "$w (filter $($_.filterType) $($_.filterId))" } else { $w } }) -join '; ')
}
function Get-AsoLiveAssignments {
    <# id -> assignment list of every given object of one type (one batch call per 20). An object whose assignments could not be read is NOT in the result (unknown is never treated as "not assigned"). #>
    param($Tenant, $Def, [string[]]$Ids, [switch]$WithNames)
    $out = @{}; $ids2 = @($Ids | Where-Object { $_ } | Select-Object -Unique); if (-not $ids2.Count) { return $out }
    $root = Get-AsoAssignRoot $Def
    $res = Invoke-AsoGraphBatch -Tenant $Tenant -Requests @($ids2 | ForEach-Object { @{ id = $_; url = "$root/$_/assignments" } }) -Beta
    $raw = @{}; foreach ($i in $ids2) { if ($res -and $res.ContainsKey($i) -and $null -ne $res[$i]) { $raw[$i] = @($res[$i].value | Where-Object { $_ }) } }
    $names = @{}
    if ($WithNames) { $gids = @($raw.Values | ForEach-Object { $_ } | ForEach-Object { [string]$_.target.groupId } | Where-Object { $_ } | Select-Object -Unique); if ($gids.Count) { try { $nm = Get-AsoDirectoryObjectNames -Tenant $Tenant -Ids $gids; foreach ($k in @($nm.Keys)) { $names[[string]$k] = [string]$nm[$k].displayName } } catch { } } }
    foreach ($i in @($raw.Keys)) { $out[$i] = @(ConvertTo-AsoAssignList $raw[$i] $names) }
    $out
}
function Set-AsoAssignments {
    <# Restores the saved assignments of ONE object. Groups and filters that no longer exist are left out and named. The assignments it replaces go into the restore point (Undo puts them back). Returns text for the result row. #>
    param($Tenant, $Def, [string]$Id, $Wanted, $Rp, [string]$Name, [switch]$IsNew)
    $root = Get-AsoAssignRoot $Def; $keep = @(); $gone = @()
    foreach ($a in @($Wanted | Where-Object { $_ })) {
        $ok = $true
        if ($a.groupId) { try { [void](Invoke-AsoGraph -Tenant $Tenant -Uri "/groups/$($a.groupId)?`$select=id") } catch { if ((Get-AsoStatusCode $_) -eq 404) { $ok = $false; $gone += "group $(if ($a.groupName) { $a.groupName } else { $a.groupId })" } else { throw } } }
        if ($ok -and $a.filterId) { try { [void](Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/assignmentFilters/$($a.filterId)?`$select=id" -Beta) } catch { if ((Get-AsoStatusCode $_) -eq 404) { $ok = $false; $gone += "filter $($a.filterId)" } else { throw } } }
        if ($ok) { $keep += $a }
    }
    $toBody = { param($l) @($l | ForEach-Object { $t = [ordered]@{ '@odata.type' = [string]$_.odataType }; if ($_.groupId) { $t['groupId'] = [string]$_.groupId }; if ($_.filterId) { $t['deviceAndAppManagementAssignmentFilterId'] = [string]$_.filterId; $t['deviceAndAppManagementAssignmentFilterType'] = [string]$_.filterType }; @{ target = $t } }) }
    $goneTxt = $(if ($gone.Count) { " Left out because it no longer exists: $($gone -join ', ')." } else { '' })
    if (-not $IsNew) {
        $live = Get-AsoLiveAssignments -Tenant $Tenant -Def $Def -Ids @($Id)
        if (-not $live.ContainsKey($Id)) { throw 'The current assignments could not be read, so they were not replaced.' }
        if (((Get-AsoAssignKeys $live[$Id]) -join ',') -eq ((Get-AsoAssignKeys $keep) -join ',')) { return "Assignments are already as in the backup.$goneTxt" }
        $Rp.updated += [ordered]@{ type = $Def.Id; name = "$Name (assignments)"; id = $Id; method = 'ASSIGN'; path = "$root/$Id/assign"; prior = @{ assignments = @(& $toBody $live[$Id]) }; beta = $true }
    } elseif (-not $keep.Count) { return "No assignments to restore.$goneTxt" }
    [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "$root/$Id/assign" -Body @{ assignments = @(& $toBody $keep) } -Write -Beta)
    "Assignments restored: $(Format-AsoAssignText $keep).$goneTxt"
}

function Export-AsoTenantSnapshot {
    <#
      Mode 'Portable' = golden config for other tenants. Mode 'Backup' = exact same-tenant restore point (keeps references).
      Types: ids from Get-AsoCloneTypes (default all). Returns the document (not yet saved).
    #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Types, [ValidateSet('Portable', 'Backup')][string]$Mode = 'Portable', [string]$Name, [scriptblock]$OnProgress)
    # every type that can be read AND written back (built-in tenant settings and policies + the backup-capable package types)
    $defs = if ($Types) { @(Get-AsoAllCloneTypes | Where-Object { $Types -contains $_.Id -and -not $_.Unsupported -and $_.Backup -and ($Mode -ne 'Portable' -or -not $_.NoPortable) } | Sort-Object Order) } else { Get-AsoSnapshotTypes $Mode }
    $res = New-Object System.Collections.Generic.List[object]; $errors = New-Object System.Collections.Generic.List[string]
    $locNames = @{}; $skipped = New-Object System.Collections.Generic.List[string]; $exoNote = $false
    # Conditional Access without "Named locations" ticked: the policies still store their locations by NAME (an id means nothing in another tenant)
    if (@($defs | Where-Object { $_.Id -eq 'ConditionalAccessPolicy' }).Count -and -not @($defs | Where-Object { $_.Id -eq 'NamedLocation' }).Count) { try { foreach ($l in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/namedLocations')) { $locNames[[string]$l.id] = [string]$l.displayName } } catch { } }
    foreach ($d in $defs) {
        if ($OnProgress) { & $OnProgress "$($Tenant.DisplayName): reading $($d.Title)..." }
        try { $items = @(Get-AsoCloneResources -Tenant $Tenant -Type $d) }
        catch {
            $em = [string]$_.Exception.Message
            if ((Test-AsoExtType $d) -and (Get-AsoExoNotAvailable $em)) { $skipped.Add("$($d.Title): not part of this tenant's licence"); continue }
            if ((Test-AsoExtType $d) -and $em -match 'NotSignedIn|no Purview sign-in|partner Purview sign-in') { if (-not $exoNote) { $exoNote = $true; $errors.Add($(if ($em -match 'partner Purview sign-in cannot reach') { 'Exchange Online, Defender for Office 365 and Purview: your partner sign-in could not reach this customer, so these policies are not in the snapshot. Usual cause: the GDAP relationship lacks the role Exchange Administrator or Compliance Administrator.' } else { 'Exchange Online, Defender for Office 365 and Purview: not signed in to Exchange / Purview for this customer, so these policies are not in the snapshot. Sign in once (Remediation > Purview or Settings) - for GDAP customers one partner sign-in covers all.' })) }; continue }
            if ((Test-AsoExtType $d) -and $em -match '^(MdeNotAvailable|ApiNotAvailable):') { $skipped.Add("$($d.Title): $($em -replace '^(MdeNotAvailable|ApiNotAvailable):\s*', '')"); continue }
            $sc = Get-AsoStatusCode $_
            if ($d.Optional) {
                # 403 = the read sign-in has no permission for this preview API (expected, nothing is wrong); anything else stays a warning
                if ($sc -eq 403) { $skipped.Add("$($d.Title): optional preview setting, not readable with the read sign-in - left out of the snapshot (Remediation still deploys and checks it with the write sign-in)"); Write-AsoLog "Snapshot $($Tenant.DisplayName): $($d.Title) is an optional preview setting the read sign-in cannot read (HTTP 403) - left out of the snapshot, nothing else is affected" }
                else { $skipped.Add("$($d.Title): not available in this tenant (Microsoft preview feature)"); Write-AsoLog "Snapshot $($Tenant.DisplayName): $($d.Title) not readable$(if ($sc) { " (HTTP $sc)" }): $(Get-AsoAadstsShort $em)" 'WARN' }
                continue
            }   # preview APIs: missing is normal, not a backup error
            $errors.Add("$($d.Title): $em"); Write-AsoLog "Snapshot $($Tenant.DisplayName): $($d.Title) not readable$(if ($sc) { " (HTTP $sc)" }): $(Get-AsoAadstsShort $em)" 'WARN'; continue
        }
        if ($d.Id -eq 'NamedLocation') { foreach ($l in $items) { $locNames[[string]$l.id] = [string]$l.displayName } }
        # a backup also keeps who each Intune policy is assigned to (a failed read is reported - the policy itself is still saved, without an assignment list)
        $asg = $null
        if ($Mode -eq 'Backup' -and (Test-AsoAssignType $d) -and @($items | Where-Object { $_ }).Count) {
            if ($OnProgress) { & $OnProgress "$($Tenant.DisplayName): reading the assignments of $($d.Title)..." }
            try { $asg = Get-AsoLiveAssignments -Tenant $Tenant -Def $d -Ids @($items | Where-Object { $_ } | ForEach-Object { [string]$_.$(Get-AsoTypeIdProp $d) }) -WithNames } catch { $asg = $null; Write-AsoLog "Snapshot $($Tenant.DisplayName): assignments of $($d.Title) not readable: $($_.Exception.Message)" 'WARN' }
            $nAsg = $(if ($asg) { $asg.Count } else { 0 }); if ($nAsg -lt @($items | Where-Object { $_ }).Count) { $skipped.Add("$($d.Title): the assignments of $(@($items | Where-Object { $_ }).Count - $nAsg) polic$(if ((@($items | Where-Object { $_ }).Count - $nAsg) -eq 1) { 'y' } else { 'ies' }) could not be read (the policies themselves are saved)") }
        }
        foreach ($it in $items) {
            if (-not $it) { continue }
            $sp = ConvertTo-AsoSnapshotProps -Def $d -Item $it -Mode $Mode -LocNames $locNames -Tenant $Tenant
            $key = if ($d.Kind -eq 'singleton') { $d.Id } else { [string]$it.$($d.Key) }
            $item = [ordered]@{ name = "$($d.Id)/$key"; type = "ALSO.Tenant/$($d.Id)"; key = $key; properties = $sp.Props; needsMapping = [bool]$sp.Needs; notes = @($sp.Notes) }
            if ($Mode -eq 'Backup') { $item.sourceId = [string]$it.$(Get-AsoTypeIdProp $d) }
            if ($asg -and $item.sourceId -and $asg.ContainsKey([string]$item.sourceId)) { $item.assignments = @($asg[[string]$item.sourceId]) }
            $res.Add([pscustomobject]$item)
        }
    }
    [pscustomobject][ordered]@{
        schema = $script:AsoCloneSchema; mode = $Mode; name = $(if ($Name) { $Name } else { "$($Tenant.DisplayName) $(Get-Date -Format 'yyyy-MM-dd HH:mm')" })
        source = [pscustomobject]@{ tenantId = $Tenant.TenantId; tenantName = $Tenant.DisplayName; domain = $Tenant.DefaultDomain }
        createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); createdBy = [string]$Tenant.SignedInAs
        types = @($defs | ForEach-Object { $_.Id }); errors = @($errors); notIncluded = @($skipped); resources = $res.ToArray()
    }
}

# ---------- storage ----------
# Golden snapshots follow the trusted backup location: NEW ones are saved in <location>\golden. Files saved earlier stay where they are and are still
# listed, compared, exported and deletable - nothing is moved (every location that was ever used is remembered in the local setting 'backupDirsSeen').
function Get-AsoBackupBasesSeen {
    $all = @(@(Get-AsoBackupBase) + @(Get-AsoLocalSetting 'backupDirsSeen' @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $seen = @{}; @($all | Where-Object { $k = $_.TrimEnd('\', '/').ToLowerInvariant(); if ($seen[$k]) { $false } else { $seen[$k] = $true; $true } })
}
function Add-AsoBackupBaseSeen([string]$Path) {
    if (-not $Path) { return }
    $cur = @(Get-AsoLocalSetting 'backupDirsSeen' @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if (@($cur | Where-Object { $_.TrimEnd('\', '/') -ieq $Path.TrimEnd('\', '/') }).Count) { return }
    Set-AsoLocalSetting 'backupDirsSeen' @($cur + $Path | Select-Object -Last 20)
}
function Get-AsoGoldenDirs {
    $dirs = @(); $b = Get-AsoBackupBase
    if ($b) { $g = Join-Path $b 'golden'; try { if (-not (Test-Path -LiteralPath $g)) { New-Item -ItemType Directory -Path $g -Force -ErrorAction Stop | Out-Null }; $dirs += $g } catch { Write-AsoLog "Golden snapshots: $g cannot be used ($($_.Exception.Message)) - the data folder is used" 'WARN' } }
    foreach ($o in @(Get-AsoBackupBasesSeen | Where-Object { $_ -ne $b })) { $g = Join-Path $o 'golden'; if (Test-Path -LiteralPath $g) { $dirs += $g } }
    @($dirs) + @(Get-AsoSubDir 'golden') | Select-Object -Unique
}
function Get-AsoGoldenDir { @(Get-AsoGoldenDirs)[0] }   # where NEW golden snapshots are saved
function Get-AsoBackupDir($Tenant) { $d = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'backups'; if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }; $d }

# Backup FILES can live in a folder the operator chose (local setting 'backupDir', e.g. an encrypted drive / trusted location): <base>\<customer>-<tenantId>\.
# Restore points (needed for Undo) always stay in the per-customer data folder above.
function Get-AsoBackupBase { $b = [string](Get-AsoLocalSetting 'backupDir' ''); if ($b) { $b } else { '' } }
function Get-AsoBackupFilesDir($Tenant) {
    $b = Get-AsoBackupBase; if (-not $b) { return (Get-AsoBackupDir $Tenant) }
    $d = Join-Path $b ((ConvertTo-AsoSlug ([string]$Tenant.DisplayName)) + '-' + [string]$Tenant.TenantId)
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }; $d
}
function Get-AsoBackupFileList($Tenant) {
    $dirs = @(Get-AsoBackupDir $Tenant); $b = Get-AsoBackupBase
    # found by tenant id: backups made before the customer was renamed stay in the list
    # every location that was ever used is read: backups made before the location was changed stay in the list
    foreach ($bb in @(Get-AsoBackupBasesSeen)) { if (Test-Path -LiteralPath $bb) { $dirs += @(Get-ChildItem -LiteralPath $bb -Directory -Filter ("*-" + [string]$Tenant.TenantId) -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) } }
    $dirs | Select-Object -Unique | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter 'backup-*.json' -ErrorAction SilentlyContinue } | Sort-Object LastWriteTime -Descending
}
function Test-AsoBackupLocation([string]$Path) {
    # Returns @{ ok; error; path } - the folder must exist (or be creatable) and be writable.
    if (-not $Path) { return @{ ok = $false; error = 'Enter a folder.' } }
    try {
        $full = [IO.Path]::GetFullPath($Path)
        if (-not (Test-Path -LiteralPath $full)) { New-Item -ItemType Directory -Path $full -Force | Out-Null }
        $probe = Join-Path $full ('.alsecuro-write-test-' + [guid]::NewGuid().ToString('N')); Set-Content -LiteralPath $probe -Value 'x'; Remove-Item -LiteralPath $probe -Force
        @{ ok = $true; path = $full }
    } catch { @{ ok = $false; error = "Cannot write to that folder: $($_.Exception.Message)" } }
}

function Get-AsoGoldenFile([string]$Name) {
    <# File for a golden snapshot name. The same name replaces its own file (taking the snapshot again updates it); a DIFFERENT name that happens to
       give the same file name (letters outside a-z are replaced: "Müller" / "Möller") gets its own file, and a very long name is shortened. #>
    $slug = ConvertTo-AsoSlug $Name; if ($slug.Length -gt 80) { $slug = $slug.Substring(0, 80).TrimEnd('_') }
    $sha = [Security.Cryptography.SHA1]::Create(); $h = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Name)) | Select-Object -First 4 | ForEach-Object { $_.ToString('x2') })
    $dirs = @(Get-AsoGoldenDirs); $taken = $false
    # a snapshot with this name already exists (in any of the locations): that file is updated where it is
    foreach ($d in $dirs) { foreach ($n in "$slug.json", "$slug-$h.json") { $f = Join-Path $d $n; if (Test-Path -LiteralPath $f) { $old = $null; try { $old = Read-AsoJson $f } catch { }; if ($old -and [string]$old.name -ceq [string]$Name) { return $f }; if ($n -eq "$slug.json") { $taken = $true } } } }
    Join-Path $dirs[0] $(if ($taken) { "$slug-$h.json" } else { "$slug.json" })
}
function Save-AsoGoldenSnapshot($Doc) {
    $f = Get-AsoGoldenFile ([string]$Doc.name)
    Save-AsoJson -Object $Doc -Path $f -Depth 30; $f
}
function Get-AsoGoldenSnapshots {
    $seenName = @{}   # the same file name in two locations: the one in the current location is listed
    @(Get-AsoGoldenDirs | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter *.json -ErrorAction SilentlyContinue } | Where-Object { if ($seenName[$_.Name]) { $false } else { $seenName[$_.Name] = $true; $true } }) | Sort-Object LastWriteTime -Descending | ForEach-Object {
        $d = Read-AsoJson $_.FullName
        if ($d -and $d.schema -eq $script:AsoCloneSchema) { [pscustomobject]@{ Name = $d.name; Source = $d.source.tenantName; Created = ([datetime]$d.createdUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm'); Resources = @($d.resources).Count; Mode = $d.mode; File = $_.FullName } }
    }
}
function Import-AsoSnapshotFile([string]$Path) {
    $d = Read-AsoJson $Path
    if (-not $d -or $d.schema -ne $script:AsoCloneSchema) { throw 'Not an ALSecuro tenant-config document.' }
    if ($d.mode -ne 'Portable') { throw 'Only portable (golden) snapshots can be imported; backups are tied to their tenant.' }
    $dest = Get-AsoGoldenFile ([string]$d.name); Copy-Item $Path $dest -Force; $dest
}

# ---------- test (compare) ----------
function Get-AsoReadableReadError($Err) {
    $full = Get-AsoErrText $Err; Write-AsoLog "Could not read: $full" 'WARN'
    if ($full -match 'Resource not found for the segment') { return 'This Intune area could not be read from the tenant (the Microsoft API did not recognise it). Nothing was changed - try again; the activity log has the full response.' }
    if ($full -match 'HTTP 403|Forbidden|Authorization_RequestDenied') { return 'Not allowed to read this area: the signed-in account or its approved permissions are not enough. The activity log has the full response.' }
    $short = ($full -replace '\s+', ' '); if ($short.Length -gt 220) { $short = $short.Substring(0, 220) + '...' }; $short
}
function Test-AsoDefaultEnrollmentPage($Name, $Body) {
    # The tenant's built-in default Enrollment Status Page (priority 0) always exists: it can be edited but never created.
    $isEsp = ([string]$Body['@odata.type'] -match 'windows10EnrollmentCompletionPageConfiguration') -or ([string]$Name -match 'EnrollmentCompletionPageConfiguration')
    $isEsp -and (([string]$Name -match 'DefaultWindows10EnrollmentCompletionPageConfiguration') -or ($Body.ContainsKey('priority') -and [int]$Body['priority'] -eq 0))
}
function Test-AsoTenantAgainstSnapshot {
    <# DSC "Test": desired = snapshot document. Returns one row per resource: InDesiredState | Missing | Drifted | NeedsMapping | Unreadable #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Snapshot, [scriptblock]$OnProgress, [hashtable]$Cache, [switch]$CompareAssignments)
    $out = New-Object System.Collections.Generic.List[object]; $liveAsg = @{}   # -CompareAssignments (restore from a backup only): type id -> { object id -> assignments }
    $locNames = @{}; if ($null -eq $Cache) { $Cache = @{} }   # the caller can pass a hashtable to get the live objects that were read (drift watch: 'added' objects)
    $typeIds = @($Snapshot.resources | ForEach-Object { ([string]$_.type).Split('/')[-1] } | Select-Object -Unique)
    # Conditional Access without its named locations in the source: the location names of this tenant are still needed to compare policies
    if ($typeIds -contains 'ConditionalAccessPolicy' -and $typeIds -notcontains 'NamedLocation') { try { foreach ($l in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/namedLocations')) { $locNames[[string]$l.id] = [string]$l.displayName } } catch { } }
    foreach ($d in (Get-AsoAllCloneTypes | Where-Object { $typeIds -contains $_.Id -and -not $_.Unsupported } | Sort-Object Order)) {
        if ($OnProgress) { & $OnProgress "Comparing $($d.Title) in $($Tenant.DisplayName)..." }
        try { $cache[$d.Id] = @(Get-AsoCloneResources -Tenant $Tenant -Type $d -NoSettings:($Snapshot.mode -eq 'Package' -and -not $Snapshot.compareContent)) }
        catch {
            $em = [string]$_.Exception.Message
            $st0 = 'Unreadable'; $det = $null
            if ((Test-AsoExtType $d) -and (Get-AsoExoNotAvailable $em)) { $st0 = 'Unsupported'; $det = 'Not available in this tenant: its licence does not include this area (for example Defender for Office 365 Plan 1 for Safe Links / Safe Attachments).' }
            elseif ((Test-AsoExtType $d) -and $em -match 'NotSignedIn|no Purview sign-in|partner Purview sign-in') { $det = $(if ($em -match 'partner Purview sign-in cannot reach') { 'Your partner sign-in could not reach Exchange / Purview of this customer. Usual cause: the GDAP relationship lacks the role Exchange Administrator or Compliance Administrator. Add the role, then compare again.' } else { 'Not signed in to Exchange / Purview for this customer. Sign in once (for GDAP customers one partner sign-in covers all), then compare again.' }) }
            elseif ((Test-AsoExtType $d) -and $em -match '^(MdeNotAvailable|ApiNotAvailable):') { $st0 = 'Unsupported'; $det = ($em -replace '^(MdeNotAvailable|ApiNotAvailable):\s*', '') }
            if (-not $det) { $det = Get-AsoReadableReadError $_ }
            foreach ($r in @($Snapshot.resources | Where-Object { $_.type -eq "ALSO.Tenant/$($d.Id)" })) { $out.Add([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $d.Id; Name = $r.key; State = $st0; Detail = $det; Diff = @(); Risk = $d.Risk; Resource = $r; CurrentId = '' }) }; continue
        }
        if ($d.Id -eq 'NamedLocation') { foreach ($l in $cache[$d.Id]) { $locNames[[string]$l.id] = [string]$l.displayName } }
    }
    $usedLive = @{}
    foreach ($r in @($Snapshot.resources)) {
        $d = Get-AsoCloneType (([string]$r.type).Split('/')[-1]); if (-not $d) { continue }
        if ($d.Unsupported) { $out.Add([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $d.Id; Name = [string]$r.key; State = 'Unsupported'; Detail = [string]$d.Note; Diff = @(); Risk = 'Info'; Resource = $r; CurrentId = '' }); continue }
        if (-not $cache.ContainsKey($d.Id)) { continue }
        $row = [ordered]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $d.Id; Name = [string]$r.key; State = ''; Detail = ''; Diff = @(); Risk = $d.Risk; Resource = $r; CurrentId = '' }
        if ($d.Id -eq 'EnrollmentConfiguration') { $pb = @{}; foreach ($pp in $r.properties.PSObject.Properties) { $pb[$pp.Name] = $pp.Value }; if (Test-AsoDefaultEnrollmentPage -Name ([string]$r.key) -Body $pb) { $row.State = 'Unsupported'; $row.Detail = 'The tenant''s built-in default Enrollment Status Page always exists and cannot be created. Change it in Intune > Devices > Enrollment > Windows > Enrollment Status Page > Default.'; $out.Add([pscustomobject]$row); continue } }
        if ($r.needsMapping -and $Snapshot.mode -eq 'Portable') { $row.State = 'NeedsMapping'; $row.Detail = (@($r.notes) -join ' '); $out.Add([pscustomobject]$row); continue }
        $idp = Get-AsoTypeIdProp $d; $srcId = if ($r.PSObject.Properties['sourceId']) { [string]$r.sourceId } else { '' }
        $current = if ($d.Kind -eq 'singleton') { @($cache[$d.Id])[0] }
        else {
            # a backup matches its own object by id first (a renamed policy is 'changed', not 'deleted' + a duplicate on restore), then by name
            # one live object is matched by one source object only: two policies with the same name never share (and overwrite) the same target
            if (-not $usedLive.ContainsKey($d.Id)) { $usedLive[$d.Id] = @{} }; $ul = $usedLive[$d.Id]
            $m = $null; if ($Snapshot.mode -eq 'Backup' -and $srcId) { $m = @($cache[$d.Id] | Where-Object { [string]$_.$idp -eq $srcId -and -not $ul.ContainsKey([string]$_.$idp) }) | Select-Object -First 1 }
            if (-not $m) { $m = @($cache[$d.Id] | Where-Object { [string]$_.$($d.Key) -eq [string]$r.key -and -not $ul.ContainsKey([string]$_.$idp) }) | Select-Object -First 1 }
            if ($m -and [string]$m.$idp) { $ul[[string]$m.$idp] = $true }
            $m
        }
        if (-not $current) { $row.State = 'Missing'; $row.Detail = $(if ($d.NoCreate) { 'Not present and cannot be created' } else { 'Will be created' }); $out.Add([pscustomobject]$row); continue }
        $row.CurrentId = [string]$current.$idp
        if ($Snapshot.mode -eq 'Package' -and (-not $Snapshot.compareContent -or $d.Id -in 'Group', 'AuthenticationContext')) { $row.State = 'InDesiredState'; $row.Detail = 'Already in tenant (matched by name)'; $out.Add([pscustomobject]$row); continue }
        # normalise current to the same shape as the snapshot
        $cur = (ConvertTo-AsoSnapshotProps -Def $d -Item $current -Mode ([string]$Snapshot.mode) -LocNames $locNames -Tenant $Tenant).Props
        $want = ConvertTo-AsoFlatMap $r.properties; $have = ConvertTo-AsoFlatMap $cur
        $diff = New-Object System.Collections.Generic.List[object]
        foreach ($k in ($want.Keys | Sort-Object)) {
            if ($d.Id -eq 'ConditionalAccessPolicy' -and $k -eq 'state' -and $Snapshot.mode -ne 'Backup') { continue }   # a golden config never forces the on/off state; a backup restores it
            if ($Snapshot.mode -eq 'Package' -and $d.Id -eq 'ConditionalAccessPolicy' -and $k -match '^(conditions\.users\.|conditions\.locations\.|grantControls\.authenticationStrength\.)') { continue }   # tenant-specific ids
            if ($Snapshot.mode -eq 'Package' -and $k -match '(^|\.)(id|createdDateTime|modifiedDateTime|lastModifiedDateTime)$') { continue }
            # the strength a policy requires is compared by NAME: its id belongs to one tenant, its own timestamps and details belong to the strength (compared as its own row)
            if ($d.Id -eq 'ConditionalAccessPolicy' -and $k -like 'grantControls.authenticationStrength.*' -and ($k -match '\.(createdDateTime|modifiedDateTime)$' -or ($Snapshot.mode -ne 'Backup' -and $k -ne 'grantControls.authenticationStrength.displayName'))) { continue }
            if ($d.Id -eq 'AdmxUpload' -and $k -match '(^|\.)content$') { continue }   # compared through its sha256 (the file itself is too long to show)
            $h = if ($have.ContainsKey($k)) { $have[$k] } else { '(not set)' }
            if ($h -ne $want[$k]) { $diff.Add([pscustomobject]@{ Property = $k; Desired = $want[$k]; Current = $h }) }
        }
        # restore from a backup: who the policy is assigned to is compared too (only when the backup holds the list and the live one can be read)
        if ($CompareAssignments -and $Snapshot.mode -eq 'Backup' -and (Test-AsoAssignType $d) -and $r.PSObject.Properties['assignments']) {
            if (-not $liveAsg.ContainsKey($d.Id)) { try { $liveAsg[$d.Id] = Get-AsoLiveAssignments -Tenant $Tenant -Def $d -Ids @($cache[$d.Id] | Where-Object { $_ } | ForEach-Object { [string]$_.$idp }) -WithNames } catch { $liveAsg[$d.Id] = @{} } }
            $la = $liveAsg[$d.Id]
            if ($la.ContainsKey($row.CurrentId) -and ((Get-AsoAssignKeys $r.assignments) -join ',') -ne ((Get-AsoAssignKeys $la[$row.CurrentId]) -join ',')) { $diff.Add([pscustomobject]@{ Property = 'assignments'; Desired = (Format-AsoAssignText $r.assignments); Current = (Format-AsoAssignText $la[$row.CurrentId]) }) }
        }
        if ($diff.Count) { $row.State = 'Drifted'; $row.Diff = $diff.ToArray(); $row.Detail = "$($diff.Count) difference(s): " + ((@($diff | Select-Object -First 3 | ForEach-Object { $_.Property }) -join ', ')) + $(if ($d.Kind -ne 'singleton' -and [string]$current.$($d.Key) -ne [string]$r.key) { " (renamed, now '$([string]$current.$($d.Key))')" } else { '' }) }
        else { $row.State = 'InDesiredState' }
        $out.Add([pscustomobject]$row)
    }
    $out.ToArray()
}

function Save-AsoCloneStateResult {
    # Dashboard result 'GoldenDrift' (vs golden) or 'Backups' (vs last backup).
    param($Tenant, $Rows, [string]$Kind, [string]$Name)
    $id = if ($Kind -eq 'Golden') { 'GoldenDrift' } else { 'Backups' }
    $res = New-AsoResult -Id $id -Title $(if ($Kind -eq 'Golden') { "Configuration vs golden: $Name" } else { 'Configuration backups' }) -Tenant $Tenant
    $g = { param($s) @($Rows | Where-Object State -eq $s).Count }
    $res.Kpis.Add((New-AsoKpi 'inSync' 'In desired state' (& $g 'InDesiredState') 'ok'))
    $res.Kpis.Add((New-AsoKpi 'missing' $(if ($Kind -eq 'Golden') { 'Missing vs golden' } else { 'Deleted since backup' }) (& $g 'Missing') $(if (& $g 'Missing') { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'drifted' $(if ($Kind -eq 'Golden') { 'Drifted vs golden' } else { 'Changed since backup' }) (& $g 'Drifted') $(if (& $g 'Drifted') { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'needsMapping' 'Need manual mapping' (& $g 'NeedsMapping') 'info'))
    $bk = @(Get-AsoBackupFileList $Tenant)
    if ($Kind -ne 'Golden') {
        $age = if ($bk.Count) { [int]((Get-Date) - $bk[0].LastWriteTime).TotalDays } else { $null }
        $res.Kpis.Add((New-AsoKpi 'backupAgeDays' 'Days since last backup' $age $(if ($null -eq $age -or $age -gt 14) { 'bad' } elseif ($age -gt 7) { 'warn' } else { 'ok' })))
        $res.Kpis.Add((New-AsoKpi 'backups' 'Backups stored' $bk.Count 'info'))
    }
    foreach ($grp in ($Rows | Where-Object { $_.State -in 'Missing', 'Drifted' } | Group-Object Type)) {
        $sev = if ($grp.Name -eq 'ConditionalAccessPolicy') { 'High' } else { 'Medium' }
        $res.Findings.Add((New-AsoFinding -Severity $sev -Title "$(if ($Kind -eq 'Golden') { 'Drift from golden' } else { 'Changed since backup' }): $($grp.Name)" -Detail ((@($grp.Group | Select-Object -First 5 -ExpandProperty Name)) -join ', ') -Count $grp.Count -Recommendation 'Review in Clone & Backup; apply the golden config or restore from backup.'))
    }
    $res.Tables.Add((New-AsoTable 'state' 'Resources' @((New-AsoCol State 'State' badge), (New-AsoCol Type 'Type'), (New-AsoCol Name 'Resource'), (New-AsoCol Risk 'Risk'), (New-AsoCol Detail 'Detail')) `
            @($Rows | Sort-Object @{e = { switch ($_.State) { 'Drifted' { 0 } 'Missing' { 1 } 'NeedsMapping' { 2 } 'Unreadable' { 3 } default { 4 } } } }, Type, Name | Select-Object State, Type, Name, Risk, Detail)))
    $diffs = @($Rows | Where-Object { $_.Diff.Count } | ForEach-Object { $r = $_; $_.Diff | ForEach-Object { [pscustomobject]@{ Type = $r.Type; Resource = $r.Name; Property = $_.Property; Desired = $_.Desired; Current = $_.Current } } })
    $res.Tables.Add((New-AsoTable 'diff' 'Property differences' @((New-AsoCol Type 'Type'), (New-AsoCol Resource 'Resource'), (New-AsoCol Property 'Property'), (New-AsoCol Desired 'Desired'), (New-AsoCol Current 'Current')) $diffs))
    Save-AsoResult $res; $res
}

# ---------- apply (Set) ----------
function Resolve-AsoCaLocationTokens {
    param($Body, [hashtable]$TargetLocIds)
    $miss = @()
    $loc = $Body['conditions']['locations']
    if ($loc) { foreach ($k in 'includeLocations', 'excludeLocations') { $loc[$k] = @(@($loc[$k]) | ForEach-Object { if ("$_" -like '@name:*') { $n = "$_".Substring(6); if ($TargetLocIds.ContainsKey($n)) { $TargetLocIds[$n] } else { $miss += $n; $null } } else { $_ } } | Where-Object { $_ }) } }
    $miss
}

function Merge-AsoCaTenantRefs {
    # When UPDATING a CA policy, keep the target's own user/group references (the golden config has none of them).
    param($Body, $Current)
    $cu = $Current.conditions.users; $bu = $Body['conditions']['users']
    if ($cu -and $bu) {
        foreach ($k in 'includeUsers', 'excludeUsers', 'includeGroups', 'excludeGroups') {
            $keep = @($cu.$k | Where-Object { $_ -and $_ -notin 'All', 'None', 'GuestsOrExternalUsers' })
            $bu[$k] = @(@($bu[$k]) + $keep | Select-Object -Unique)
        }
    }
}

function Resolve-AsoPackageIds {
    # Replace the package author's object ids (groups, locations, auth contexts) with the ids of the same-named objects in the target tenant.
    param([string]$Json, $Migration, [hashtable]$TargetMap)
    $missing = @()
    foreach ($o in @($Migration)) {
        $type = [string]$o.Type; $name = [string]$o.DisplayName; $old = [string]$o.Id
        if (-not $old -or $Json -notlike "*$old*") { continue }
        $m = $TargetMap[$type]
        if ($m -and $m.ContainsKey($name)) { if ($m[$name] -ne $old) { $Json = $Json.Replace($old, [string]$m[$name]) } } else { $missing += "$type '$name'" }
    }
    @{ Json = $Json; Missing = $missing }
}

function Invoke-AsoCloneApply {
    <#
      DSC "Set" for the selected Test rows (Missing / Drifted). Never deletes. Writes a restore point BEFORE finishing (also on error).
      -RestoreOriginalState : (backup restore) create CA policies in their original state instead of report-only.
    #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Rows, [Parameter(Mandatory)]$Snapshot, [string[]]$ExcludeGroupIds, [switch]$RestoreOriginalState, [string]$PackageCaState = 'disabled', [switch]$IncludeDrifted, [switch]$WhatIf, [scriptblock]$OnProgress, [hashtable]$StopFlag, [switch]$SkipExclusionGroups, [switch]$RestoreAssignments)
    # assignments are only ever restored from a BACKUP into the tenant it was taken from (the group ids belong to that tenant)
    $doAsg = [bool]$RestoreAssignments -and [string]$Snapshot.mode -eq 'Backup' -and $Snapshot.source -and [string]$Snapshot.source.tenantId -eq [string]$Tenant.TenantId
    $ts = (Get-Date).ToString('yyyyMMdd-HHmmss'); if (-not $script:AsoRunCreated) { $script:AsoRunCreated = New-Object System.Collections.Generic.List[string] }; $createdIds = $script:AsoRunCreated; $idx = 0
    $rp = [ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = $Tenant.TenantId; tenantName = $Tenant.DisplayName; createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); snapshot = $Snapshot.name; whatIf = [bool]$WhatIf; created = @(); updated = @() }
    $results = New-Object System.Collections.Generic.List[object]
    $targetLoc = @{}
    $script:AsStrengthCache = $null   # read fresh for every run: a preview's planned strengths never reach a real run
    $graphRows = @($Rows | Where-Object { -not (Test-AsoExtType (Get-AsoCloneType ([string]$_.Type))) }).Count
    if ($graphRows) { try { foreach ($l in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/namedLocations')) { $targetLoc[[string]$l.displayName] = [string]$l.id } } catch { } }
    $isPackage = ($Snapshot.mode -eq 'Package')
    if ($Snapshot.mode -eq 'Backup') { $RestoreOriginalState = $true }   # a backup restore puts Conditional Access policies back exactly as they were (on / off / report-only)
    $targetMap = @{ Group = @{}; NamedLocation = @{}; AuthenticationContext = @{} }
    if ($isPackage) {
        foreach ($pair in @(@('Group', '/groups?$select=id,displayName&$top=999', 'displayName', $false), @('NamedLocation', '/identity/conditionalAccess/namedLocations', 'displayName', $false), @('AuthenticationContext', '/identity/conditionalAccess/authenticationContextClassReferences', 'displayName', $false))) {
            try { foreach ($x in @(Invoke-AsoGraph -Tenant $Tenant -Uri $pair[1])) { $targetMap[$pair[0]][[string]$x.$($pair[2])] = [string]$x.id } } catch { }
        }
    }
    $todo = @($Rows | Where-Object { $_.State -in 'Missing', 'Drifted' -and ($_.State -eq 'Missing' -or -not $isPackage -or ($IncludeDrifted -and $_.State -eq 'Drifted' -and $_.Type -ne 'ConditionalAccessPolicy')) } | Sort-Object @{e = { (Get-AsoCloneType $_.Type).Order } })
    if ($isPackage -and $SkipExclusionGroups) {
        # Deploy the Conditional Access policies WITHOUT the per-policy exclusion groups: the package groups are taken out of every policy's excludeGroups and are not created.
        # Groups a policy still needs (for example include groups) are added again by the dependency step below.
        $pkgGroupIds = @(@($Snapshot.migration | Where-Object { [string]$_.Type -eq 'Group' }) | ForEach-Object { [string]$_.Id })
        # work on COPIES: the rows come from the shared compare cache - changing them in place would also drop the exclusions from a later deploy that wants them
        $todo = @($todo | ForEach-Object { if ($_.Type -eq 'ConditionalAccessPolicy') { $cp = $_.PSObject.Copy(); $cp.Resource = ($_.Resource | ConvertTo-Json -Depth 50 | ConvertFrom-Json -AsHashtable); $cp } else { $_ } })
        foreach ($row0 in @($todo | Where-Object Type -eq 'ConditionalAccessPolicy')) {
            try {
                $u = $row0.Resource.properties['conditions']['users']
                if ($u -and $u['excludeGroups']) { $keepG = @(@($u['excludeGroups']) | Where-Object { [string]$_ -notin $pkgGroupIds }); if ($keepG.Count) { $u['excludeGroups'] = $keepG } else { $u.Remove('excludeGroups') } }
            } catch { }
        }
        $todo = @($todo | Where-Object { $_.Type -ne 'Group' })
    }
    if ($isPackage) {
        # Like IntuneManagement's import: groups / named locations / authentication contexts that a Conditional Access policy refers to are created automatically when the tenant does not have them yet.
        $names = @{}; foreach ($t0 in $todo) { $names["$($t0.Type)|$($t0.Name)"] = $true }; $extra = New-Object System.Collections.Generic.List[object]
        foreach ($row0 in @($todo | Where-Object Type -eq 'ConditionalAccessPolicy')) {
            $js0 = $row0.Resource.properties | ConvertTo-Json -Depth 30
            foreach ($o in @($Snapshot.migration)) {
                $old = [string]$o.Id; if (-not $old -or $js0 -notlike "*$old*") { continue }
                $ty = [string]$o.Type; $nm = [string]$o.DisplayName
                if ($targetMap[$ty] -and $targetMap[$ty].ContainsKey($nm)) { continue }
                if ($names.ContainsKey("$ty|$nm")) { continue }
                $res0 = @($Snapshot.resources | Where-Object { $_.type -eq "ALSO.Tenant/$ty" -and $_.key -eq $nm }) | Select-Object -First 1
                if ($res0) { $names["$ty|$nm"] = $true; $extra.Add([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $ty; Name = $nm; State = 'Missing'; Detail = 'Dependency, added automatically'; Diff = @(); Risk = 'Low'; Resource = $res0; CurrentId = '' }) }
            }
        }
        if ($extra.Count) { $todo = @(@($extra.ToArray()) + @($todo) | Sort-Object @{e = { (Get-AsoCloneType $_.Type).Order } }) }
    }
    try {
        foreach ($row in $todo) {
            $d = Get-AsoCloneType $row.Type; $idx++
            $useBeta = [bool]$d.Beta -or ($isPackage -and $d.Id -in 'ConditionalAccessPolicy', 'NamedLocation')   # the package exports come from the beta API (compliant network locations, CAE strictLocation ...)
            if ($StopFlag -and $StopFlag.stop) {
                $results.Add([pscustomobject]([ordered]@{ Type = $d.Id; Name = $row.Name; Action = ''; Outcome = 'Skipped'; Detail = 'Stopped by you before this item'; Id = ''; TenantId = $Tenant.TenantId })); continue
            }
            if ($OnProgress) { & $OnProgress ("PROGRESS|{0}|{1}: {2} item {3} of {4} - {5}: {6}" -f [int](100 * ($idx - 1) / [math]::Max(1, @($todo).Count)), [string]$Tenant.DisplayName, $(if ($WhatIf) { 'preview of' } else { 'deploying' }), $idx, @($todo).Count, $(if ($d.Title) { [string]$d.Title } else { [string]$d.Id }), $row.Name) }
            $r = [ordered]@{ Type = $d.Id; Name = $row.Name; Action = ''; Outcome = ''; Detail = ''; Id = [string]$row.CurrentId; TenantId = $Tenant.TenantId }
            if (Test-AsoExtType $d) {
                # Exchange Online / Defender for Office 365 / Defender for Endpoint: its own API, same restore point
                try {
                    $xb = $row.Resource.properties | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
                    $x = Invoke-AsoExtApply -Tenant $Tenant -Def $d -Row $row -Props $xb -Mode ([string]$Snapshot.mode) -WhatIf:$WhatIf
                    $r.Action = $x.Action; $r.Outcome = $x.Outcome; $r.Detail = $x.Detail; if ($x.Id) { $r.Id = $x.Id }
                    if ($x.Created) { $rp.created += $x.Created }; if ($x.Updated) { $rp.updated += $x.Updated }
                } catch { $r.Outcome = 'Failed'; $r.Detail = Get-AsoErrText $_; if ($r.Detail -match 'HTTP 403') { Write-AsoWriteDenied -Tenant $Tenant -What "$($d.Id) '$($row.Name)'"; $r.Detail += Format-AsoGdapWriteGap (Get-AsoGdapWriteRoleGap -Tenant $Tenant -Types @([string]$d.Id)) ([string]$d.Id) }; Write-AsoLog "Clone apply $($d.Id)/$($row.Name) failed: $($_.Exception.Message)" 'ERROR' }
                $results.Add([pscustomobject]$r); continue
            }
            try {
                $json = $row.Resource.properties | ConvertTo-Json -Depth 30
                if ($isPackage -and $d.Id -in 'ConditionalAccessPolicy') {
                    $rz = Resolve-AsoPackageIds -Json $json -Migration $Snapshot.migration -TargetMap $targetMap
                    if ($rz.Missing.Count) { throw "Dependencies not found in the target tenant: $(($rz.Missing | Select-Object -Unique) -join ', '). Deploy the package Groups/Named locations first." }
                    $json = $rz.Json
                }
                $body = $json | ConvertFrom-Json -AsHashtable
                if ($d.Id -eq 'ConditionalAccessPolicy' -and $body['grantControls'] -and $body['grantControls']['authenticationStrength']) {
                    $as = $body['grantControls']['authenticationStrength']; $asId = [string]$as['id']; $asName = [string]$as['displayName']
                    if ($asId -notmatch '^00000000-0000-0000-0000-00000000000\d$') {
                        if (-not $script:AsStrengthCache -or $script:AsStrengthFor -ne $Tenant.TenantId) { $script:AsStrengthCache = @{}; $script:AsStrengthFor = $Tenant.TenantId; try { foreach ($x in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/policies/authenticationStrengthPolicies')) { $script:AsStrengthCache[[string]$x.displayName] = [string]$x.id } } catch { } }
                        if ($asName -and $script:AsStrengthCache.ContainsKey($asName)) { $asId = $script:AsStrengthCache[$asName] } else { throw "Custom authentication strength '$asName' does not exist in this tenant. Create it first (Entra > Protection > Authentication methods > Authentication strengths) or use the built-in phishing-resistant strength." }
                    }
                    $body['grantControls']['authenticationStrength'] = @{ id = $asId }
                }
                if ($d.Id -eq 'PimRoleSettings') {
                    # SETS a required authentication context where the source has one; the target needs Entra ID P2, the same context id and an enabled CA policy with a grant control that requires it.
                    # A backup restore also CLEARS a context the backup did not have (a golden copy never removes the target's protection).
                    $r.Action = 'PIM role settings'; $msgs = New-Object System.Collections.Generic.List[string]; $okN = 0; $badN = 0
                    $info = Get-AsoPimAuthContextInfo -Tenant $Tenant; $want = $body['roles']
                    foreach ($rn in @($want.Keys)) {
                        $cid = [string]$want[$rn]['authContext']
                        $role = @(Get-AsoPimRoles | Where-Object { $_.name -eq $rn })[0]; if (-not $role) { continue }
                        if (-not $cid) {
                            if ($Snapshot.mode -ne 'Backup') { continue }
                            $x = Clear-AsoPimAuthContext -Tenant $Tenant -RoleName $rn -RoleId $role.id -Dry:([bool]$WhatIf) -Rp $rp; if (-not $x) { continue }
                            $msgs.Add("$($rn): authentication context removed - $($x.Outcome)$(if ($x.Detail -and $x.Outcome -eq 'Failed') { ' - ' + $x.Detail })"); if ($x.Outcome -in 'Updated', 'WhatIf') { $okN++ } else { $badN++ }; continue
                        }
                        $cx = @($info.contexts | Where-Object { [string]$_.id -eq $cid })[0]
                        if (-not $info.p2) { $msgs.Add("$($rn): no Entra ID P2"); $badN++; continue }
                        if (-not $cx) { $msgs.Add("$($rn): authentication context $cid does not exist in this tenant"); $badN++; continue }
                        if (-not $cx.ready) { $msgs.Add("$($rn): no Conditional Access policy requires $cid - $($cx.name) (ALSO policy E5-ALSO-CA106-Tier0Admins-AllApps-AnyPlatform-Grant-RequirePhishingResistantMFAOnRoleActivation)"); $badN++; continue }
                        $x = Set-AsoPimAuthContext -Tenant $Tenant -RoleName $rn -RoleId $role.id -ContextId $cid -ContextName ([string]$cx.name) -Dry:([bool]$WhatIf) -Rp $rp
                        $msgs.Add("$($rn): $($x.Outcome)$(if ($x.Detail -and $x.Outcome -eq 'Failed') { ' - ' + $x.Detail })"); if ($x.Outcome -in 'Updated', 'WhatIf') { $okN++ } else { $badN++ }
                    }
                    $r.Outcome = if ($WhatIf) { 'WhatIf' } elseif ($okN -and -not $badN) { 'Updated' } elseif ($okN) { 'Partial' } elseif ($badN) { 'Skipped' } else { 'AlreadyPresent' }
                    $r.Detail = $(if ($msgs.Count) { $msgs -join '; ' } else { 'Nothing to set (the source requires no authentication context)' })
                    $results.Add([pscustomobject]$r); continue
                }
                $manual = @(@($row.Resource.notes) | Where-Object { [string]$_ -match 'MANUAL ACTION' })   # e.g. encrypted OMA-URI values: never silently treated as restored
                if ($body.ContainsKey('omaSettings')) { foreach ($oma in @($body['omaSettings'])) { if ($oma -is [System.Collections.IDictionary]) { foreach ($rk in 'isEncrypted', 'secretReferenceValueId', 'isReadOnly') { if ($oma.Contains($rk)) { $oma.Remove($rk) } } } } }
                $locMsgs = @(); if ($d.Id -eq 'NotificationTemplate' -and $body.ContainsKey('localizedNotificationMessages')) { $locMsgs = @($body['localizedNotificationMessages']); [void]$body.Remove('localizedNotificationMessages') }   # created one by one after the template
                if ($d.Id -eq 'IntuneSettingsCatalog' -and $body.ContainsKey('settings')) { $body['settings'] = @(Remove-AsoTenantBoundSettings @($body['settings'])) }   # connector onboarding blobs are tenant-bound: Graph refuses the exported ValueState
                $ntPatch = $false; $ntDefaultLocale = $null; if ($d.Id -eq 'NotificationTemplate' -and $row.State -eq 'Missing' -and $locMsgs.Count -and $body.ContainsKey('defaultLocale')) { $ntDefaultLocale = $body['defaultLocale']; [void]$body.Remove('defaultLocale') }   # Graph refuses a default locale before its language text exists: set after the texts
                if ($d.Id -eq 'EnrollmentConfiguration' -and (Test-AsoDefaultEnrollmentPage -Name $row.Name -Body $body)) {
                    $r.Outcome = 'Skipped'; $r.Detail = 'This is the tenant''s built-in default Enrollment Status Page. It always exists and cannot be created. Change it in Intune > Devices > Enrollment > Windows > Enrollment Status Page > Default if you want these settings.'
                    $results.Add([pscustomobject]$r); continue
                }
                if ($isPackage -and $d.Id -eq 'Group' -and -not $body.ContainsKey('mailNickname')) { $body['mailNickname'] = 'also-' + [guid]::NewGuid().ToString('N').Substring(0, 12) }
                if ($d.Id -eq 'ConditionalAccessPolicy') {
                    if ($Snapshot.mode -eq 'Portable') { $miss = Resolve-AsoCaLocationTokens -Body $body -TargetLocIds $targetLoc; if ($miss) { throw "Named location(s) not found in target: $($miss -join ', ')" } }
                }
                if ($row.State -eq 'Missing') {
                    if ($d.NoCreate) { throw 'Cannot be created (exists by default).' }
                    if ($d.Id -eq 'ConditionalAccessPolicy') {
                        if ($isPackage) { $body['state'] = $PackageCaState } elseif (-not $RestoreOriginalState) { $body['state'] = 'enabledForReportingButNotEnforced' }
                        if ($ExcludeGroupIds) { $body['conditions']['users']['excludeGroups'] = @(@($body['conditions']['users']['excludeGroups']) + $ExcludeGroupIds | Select-Object -Unique) }
                    }
                    $r.Action = "POST $($d.Create)"
                    $postApps = $null; if ($d.TargetApps -and $body.Contains('targetApps')) { $postApps = @($body['targetApps']); $body.Remove('targetApps') }
                    $gpVals = $null; if ($d.GroupPolicy) { $gpVals = @($body['definitionValues']); $body.Remove('definitionValues') }
                    if ($d.Id -eq 'CrossTenantPartner' -and -not $body.Contains('tenantId')) { $body['tenantId'] = [string]$row.Name }
                    if ($Snapshot.mode -eq 'Portable' -and $body.Contains('roleScopeTagIds')) { $body['roleScopeTagIds'] = @('0') }
                    if ($WhatIf) { $r.Outcome = 'WhatIf'; $r.Detail = 'Would create'; if ($targetMap.ContainsKey($d.Id)) { $targetMap[$d.Id][[string]$row.Name] = 'planned-' + [guid]::NewGuid().ToString() }
                        # the preview knows what this same run would create: a policy that uses a location / strength from the selection is not shown as failing
                        if ($d.Id -eq 'NamedLocation') { $targetLoc[[string]$row.Name] = 'planned-' + [guid]::NewGuid().ToString() }
                        if ($d.Id -eq 'AuthStrength') { if (-not $script:AsStrengthCache -or $script:AsStrengthFor -ne $Tenant.TenantId) { $script:AsStrengthCache = @{}; $script:AsStrengthFor = $Tenant.TenantId; try { foreach ($x in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/policies/authenticationStrengthPolicies')) { $script:AsStrengthCache[[string]$x.displayName] = [string]$x.id } } catch { } }; $script:AsStrengthCache[[string]$row.Name] = '00000000-0000-0000-0000-0000000000ff' } }
                    else {
                        $new = $null; $try = 0
                        while ($true) {
                            $try++
                            try {
                                if ($d.Id -eq 'AuthenticationContext') {
                                    # contexts c1..c99 have fixed ids and cannot be POSTed: they are created with PATCH on their id
                                    $cid = [string]$body['id']; if (-not $cid) { throw 'The authentication context has no id (c1 - c99).' }
                                    $pb = @{ displayName = [string]$body['displayName']; description = [string]$body['description']; isAvailable = $(if ($body.Contains('isAvailable')) { [bool]$body['isAvailable'] } else { $true }) }
                                    $new = Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$($d.Create)/$cid" -Body $pb -Write; if (-not $new) { $new = [pscustomobject]@{ id = $cid } }
                                } elseif ($d.Id -eq 'NotificationTemplate') {
                                    # Graph answers a bare "An error has occurred" when it dislikes any property: retry with fewer, the rest is set by PATCH afterwards
                                    $ntSteps = @($body, @{ displayName = $body['displayName']; brandingOptions = $body['brandingOptions'] }, @{ displayName = $body['displayName'] }); $ntErr = $null; $new = $null
                                    foreach ($ntBody in $ntSteps) {
                                        foreach ($nk in @($ntBody.Keys)) { if ($null -eq $ntBody[$nk]) { $ntBody.Remove($nk) } }
                                        try { $new = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri $d.Create -Body $ntBody -Write -Beta:$useBeta; $ntErr = $null; if ($ntBody.Count -lt $body.Count) { $ntPatch = $true }; break } catch { if (-not $ntErr) { $ntErr = $_ } }
                                    }
                                    if ($ntErr) { throw $ntErr }
                                } else { $new = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri $d.Create -Body $body -Write -Beta:$useBeta }
                                break
                            }
                            catch {
                                # Only objects created in THIS run can still be replicating: retry briefly for those, fail at once for anything else (a persistent 400 means the policy itself is not valid for this tenant).
                                $refNew = $false; foreach ($cid in $createdIds) { if ($json -like "*$cid*") { $refNew = $true; break } }
                                if ($d.Id -eq 'ConditionalAccessPolicy' -and $refNew -and $try -lt 4 -and [string]$_.Exception.Message -match 'HTTP 400' -and [string]$_.Exception.Message -match '(?i)not found|does not exist|doesn.t exist|invalid.*(group|user|location|reference)') { if ($OnProgress) { & $OnProgress "Waiting for Entra to replicate new objects ($try/3)..." }; Start-Sleep -Seconds (5 * $try); continue }
                                throw
                            }
                        }
                        $newId = if ($d.IdProp -and $new) { [string]$new.$($d.IdProp) } elseif ($new) { [string]$new.id } else { '' }
                        if (-not $newId -and $d.IdProp) { $newId = [string]$body[$d.IdProp] }
                        $new = [pscustomobject]@{ id = $newId }
                        $rp.created += [ordered]@{ type = $d.Id; name = $row.Name; id = $newId; uri = $d.Create; beta = $useBeta }
                        $after = @()
                        if ($null -ne $postApps) { try { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "$($d.Create)/$newId/targetApps" -Body @{ apps = $postApps } -Write -Beta:$useBeta) } catch { $after += "the app list could not be set: $(Get-AsoErrText $_)" } }
                        if ($null -ne $gpVals) { try { Set-AsoGpoValues -Tenant $Tenant -ConfigId $newId -Values $gpVals } catch { $after += "the template settings could not be set: $(Get-AsoErrText $_)" } }; if ($d.Id -in 'Group', 'NamedLocation', 'AuthenticationContext') { $createdIds.Add([string]$new.id) }
                        if ($d.Id -eq 'NotificationTemplate' -and $locMsgs.Count) { $locFail = @(Set-AsoLocalizedMessages -Tenant $Tenant -Path "$($d.Create)/$($new.id)" -Messages $locMsgs -Beta:$useBeta -New); if ($locFail.Count) { $after += "$($locFail.Count) language text(s) failed: $($locFail -join ' | ')" }
                            if ($ntDefaultLocale -or $ntPatch) { try { $pb = @{}; $dl = $(if ($ntDefaultLocale) { $ntDefaultLocale } else { $body['defaultLocale'] }); if ($dl) { $pb['defaultLocale'] = $dl }; if ($ntPatch -and $body['brandingOptions']) { $pb['brandingOptions'] = $body['brandingOptions'] }; if ($pb.Count) { [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$($d.Create)/$($new.id)" -Body $pb -Write -Beta:$useBeta) } } catch { $after += "the default language / branding could not be set: $(Get-AsoErrText $_)" } } }
                        if ($d.Id -eq 'NamedLocation') { $targetLoc[[string]$row.Name] = [string]$new.id }
                        if ($d.Id -eq 'AuthStrength' -and $new -and $new.id -and $script:AsStrengthCache -and $script:AsStrengthFor -eq $Tenant.TenantId) { $script:AsStrengthCache[[string]$row.Name] = [string]$new.id }
                        if ($targetMap.ContainsKey($d.Id)) { $targetMap[$d.Id][[string]$row.Name] = [string]$new.id }
                        $r.Id = [string]$new.id; $r.Outcome = $(if ($after.Count) { 'Partial' } else { 'Created' }); $r.Detail = $(if ($after.Count) { 'Created, but ' + ($after -join '; ') } elseif ($d.Id -eq 'ConditionalAccessPolicy' -and $isPackage) { "Created, state: $PackageCaState (review, pilot, then enable)" } elseif ($d.Id -eq 'ConditionalAccessPolicy' -and -not $RestoreOriginalState) { 'Created in REPORT-ONLY mode' } elseif ($d.Id -like 'Intune*' -or $d.Id -like 'AppProtection*') { 'Created without assignments' } else { 'Created' })
                        if ($doAsg -and (Test-AsoAssignType $d) -and $row.Resource.PSObject.Properties['assignments'] -and $newId) {
                            try { $at = Set-AsoAssignments -Tenant $Tenant -Def $d -Id $newId -Wanted $row.Resource.assignments -Rp $rp -Name ([string]$row.Name) -IsNew; $r.Detail = ($r.Detail -replace 'Created without assignments', 'Created') + ". $at" }
                            catch { $r.Outcome = 'Partial'; $r.Detail += ". The assignments could NOT be restored: $(Get-AsoErrText $_)" }
                        }
                        if ($manual.Count) { $r.Detail += ' | ' + ($manual -join ' ') }
                    }
                } elseif (@($row.Diff).Count -and -not @($row.Diff | Where-Object { [string]$_.Property -ne 'assignments' }).Count) {
                    # only the assignments differ from the backup: the policy itself is not written
                    $r.Action = 'POST assign'
                    if (-not $doAsg) { $r.Outcome = 'Skipped'; $r.Detail = 'Only the assignments differ from the backup. Tick "Also restore assignments" to put them back.' }
                    elseif ($WhatIf) { $r.Outcome = 'WhatIf'; $r.Detail = "Would restore the assignments: $(Format-AsoAssignText $row.Resource.assignments)" }
                    else { $r.Detail = Set-AsoAssignments -Tenant $Tenant -Def $d -Id ([string]$row.CurrentId) -Wanted $row.Resource.assignments -Rp $rp -Name ([string]$row.Name); $r.Outcome = $(if ($r.Detail -like 'Assignments are already*') { 'Skipped' } else { 'Updated' }) }
                } else {
                    $cur = if ($d.Id -eq 'PimRoleSettings') { $null } else { Get-AsoCloneItem -Tenant $Tenant -Type $d -Id ([string]$row.CurrentId) }
                    if ($d.Id -eq 'ConditionalAccessPolicy') { if ($Snapshot.mode -ne 'Backup') { $body.Remove('state') }; if ($Snapshot.mode -eq 'Portable') { Merge-AsoCaTenantRefs -Body $body -Current $cur } }
                    if ($d.Id -eq 'IntuneCompliancePolicy' -and $body.Contains('scheduledActionsForRule')) { $body.Remove('scheduledActionsForRule') }   # the actions cannot be changed with PATCH
                    if ($Snapshot.mode -eq 'Portable' -and $body.Contains('roleScopeTagIds')) { $body.Remove('roleScopeTagIds') }   # keep the target's own scope tags
                    $path = if ($d.UpdatePath) { "$($d.UpdatePath)/$($row.CurrentId)" } elseif ($d.Kind -eq 'singleton') { ([string]$d.List).Replace('{tenantId}', [string]$Tenant.TenantId) } else { "$(Get-AsoTypeRoot $d $Tenant)/$($row.CurrentId)" }
                    if ($d.Id -eq 'AuthMethodConfig' -and -not $body.Contains('@odata.type') -and $cur.'@odata.type') { $body['@odata.type'] = $cur.'@odata.type' }
                    if ($d.Id -eq 'AdminConsentRequestPolicy' -and $Snapshot.mode -eq 'Portable' -and $cur) { $body['reviewers'] = @(@($body['reviewers'] | Where-Object { $_ }) + @(@(ConvertTo-AsoCleanBody @($cur.reviewers) $false) | Where-Object { $_ -and (Test-AsoTenantReviewer $_) })) }   # PUT: the target's own user / group reviewers stay
                    if ($d.PutWhole) { $body = Get-AsoPutWholeBody -Current $cur -Props $d.PutWhole -Overlay $body }
                    $r.Action = "$($d.Update) $path"
                    if ($WhatIf) { $r.Outcome = 'WhatIf'; $r.Detail = "Would update $($row.Diff.Count) propert$(if ($row.Diff.Count -eq 1) { 'y' } else { 'ies' })" }
                    else {
                        # the prior value in the same shape the write uses (only the managed properties for settings objects), so Undo writes back exactly what was there
                        $prior = if ($d.Keep -or $d.SubKeep -or $d.GroupPolicy -or $d.TargetApps) { (ConvertTo-AsoSnapshotProps -Def $d -Item $cur -Mode 'Backup').Props } else { ConvertTo-AsoCleanBody $cur }
                        if ($d.Id -eq 'IntuneCompliancePolicy' -and $prior.Contains('scheduledActionsForRule')) { $prior.Remove('scheduledActionsForRule') }
                        if ($d.PutWhole) { $prior = Get-AsoPutWholeBody -Current $cur -Props $d.PutWhole }
                        # language texts are a navigation property: never PATCHed with the template, kept beside it so Undo can write them back one by one
                        $priorLoc = $null; if ($d.Id -eq 'NotificationTemplate' -and $prior.Contains('localizedNotificationMessages')) { $priorLoc = @($prior['localizedNotificationMessages']); $prior.Remove('localizedNotificationMessages') }
                        # properties this update sets that were EMPTY before: they are not in the prior value, so Undo clears them again (only where Microsoft returned them as empty)
                        $unset = @(); if ([string]$d.Update -eq 'PATCH' -and -not ($d.Keep -or $d.SubKeep -or $d.GroupPolicy -or $d.TargetApps -or $d.PutWhole) -and $body -is [System.Collections.IDictionary]) { $unset = @($body.Keys | Where-Object { $k = [string]$_; $k -notlike '@*' -and $k -ne 'localizedNotificationMessages' -and $null -ne $body[$k] -and -not $prior.Contains($k) -and $cur.PSObject.Properties[$k] -and $null -eq $cur.$k } | ForEach-Object { [string]$_ }) }
                        $rp.updated += [ordered]@{ type = $d.Id; name = $row.Name; id = $row.CurrentId; method = $d.Update; path = $path; prior = $prior; priorUnset = $unset; beta = [bool]$d.Beta; localized = $priorLoc }
                        Invoke-AsoCloneWrite -Tenant $Tenant -Type $d -Method $(if ($d.GroupPolicy) { 'PATCH' } else { $d.Update }) -Path $path -Body $body
                        $r.Outcome = 'Updated'; $r.Detail = "Updated $($row.Diff.Count) propert$(if ($row.Diff.Count -eq 1) { 'y' } else { 'ies' })"
                        if (@($row.Diff | Where-Object { [string]$_.Property -eq 'assignments' }).Count) {
                            if (-not $doAsg) { $r.Detail += '. The assignments also differ and were left as they are (tick "Also restore assignments" to put them back)' }
                            else { try { $r.Detail += '. ' + (Set-AsoAssignments -Tenant $Tenant -Def $d -Id ([string]$row.CurrentId) -Wanted $row.Resource.assignments -Rp $rp -Name ([string]$row.Name)) } catch { $r.Outcome = 'Partial'; $r.Detail += ". The assignments could NOT be restored: $(Get-AsoErrText $_)" } }
                        }
                        if ($d.Id -eq 'NotificationTemplate' -and $locMsgs.Count) { $locFail = @(Set-AsoLocalizedMessages -Tenant $Tenant -Path $path -Messages $locMsgs -Beta:([bool]$d.Beta)); if ($locFail.Count) { $r.Outcome = 'Partial'; $r.Detail += ", but $($locFail.Count) language text(s) failed: $($locFail -join ' | ')" } }
                        if ($manual.Count) { $r.Detail += ' | ' + ($manual -join ' ') }
                    }
                }
            } catch {
                if ($d.Id -eq 'NamedLocation' -and [string]$row.Name -like '*Compliant Network*') { $r.Outcome = 'Skipped'; $r.Detail = 'The "All Compliant Network locations" location only exists when Global Secure Access is enabled in the tenant (Entra > Global Secure Access). Policies that use it are not created until then.'; Write-AsoLog "Compliant network location skipped for $($Tenant.DisplayName): $($_.Exception.Message)" 'WARN' }
                else { $r.Outcome = 'Failed'; $r.Detail = Get-AsoErrText $_; if ($r.Detail -match 'HTTP 403') { Write-AsoWriteDenied -Tenant $Tenant -What "$($d.Id) '$($row.Name)'"; $r.Detail += Format-AsoGdapWriteGap (Get-AsoGdapWriteRoleGap -Tenant $Tenant -Types @([string]$d.Id)) ([string]$d.Id) }; Write-AsoLog "Clone apply $($d.Id)/$($row.Name) failed: $($_.Exception.Message)" 'ERROR' }
            }
            $results.Add([pscustomobject]$r)
        }
    } finally {
        if (-not $WhatIf -and ($rp.created.Count -or $rp.updated.Count)) {
            $rpFile = New-AsoRestorePointPath $Tenant
            Save-AsoJson -Object $rp -Path $rpFile -Depth 40; Write-AsoLog "Restore point saved: $rpFile"
            $results | Add-Member -NotePropertyName RestorePoint -NotePropertyValue $rpFile -Force -ErrorAction SilentlyContinue
        }
    }
    $results.ToArray()
}

function Remove-AsoTenantBoundSettings {
    <# Settings catalog: drops settings that cannot be copied to another tenant (Defender onboarding blob from the connector, encrypted values). #>
    param($Settings)
    # An encrypted secret (valueState encryptedValueToken) is a token of the SOURCE tenant: Graph refuses it on create. It is left out, also when nested
    # as a child (e.g. MDE "Onboarding from connector" under "Auto from connector": the parent choice is kept, Intune fills the connector token itself).
    $isSecret = { param($i) $i -is [System.Collections.IDictionary] -and $i['simpleSettingValue'] -is [System.Collections.IDictionary] -and [string]$i['simpleSettingValue']['valueState'] -match '(?i)encrypted' }
    $clean = $null
    $clean = {
        param($i)
        if ($i -isnot [System.Collections.IDictionary]) { return }
        foreach ($vk in 'choiceSettingValue', 'groupSettingCollectionValue', 'simpleSettingCollectionValue') {
            $v = $i[$vk]; if ($null -eq $v) { continue }
            foreach ($one in @($v)) {
                if ($one -isnot [System.Collections.IDictionary] -or -not $one.Contains('children')) { continue }
                $one['children'] = @(@($one['children']) | Where-Object { -not (& $isSecret $_) } | ForEach-Object { & $clean $_; $_ })
            }
        }
    }
    foreach ($s in @($Settings)) {
        if ($s -isnot [System.Collections.IDictionary]) { $s; continue }
        $inst = $s['settingInstance']
        if (& $isSecret $inst) { continue }
        & $clean $inst
        $s
    }
}

function Set-AsoLocalizedMessages {
    <# Intune notification template language texts (a navigation property, never part of the template's own PATCH): an existing locale is PATCHed, a new one POSTed. Returns the failures. #>
    param($Tenant, [string]$Path, $Messages, [switch]$Beta, [switch]$New)
    $have = @{}; if (-not $New) { foreach ($x in @(Invoke-AsoGraph -Tenant $Tenant -Uri "$Path/localizedNotificationMessages" -Beta:$Beta)) { if ($x -and $x.locale) { $have[([string]$x.locale).ToLowerInvariant()] = [string]$x.id } } }
    $fail = @()
    foreach ($lm in @($Messages | Where-Object { $_ })) {
        $lb = [ordered]@{}; foreach ($k in 'locale', 'subject', 'messageTemplate', 'isDefault') { if ($lm -is [System.Collections.IDictionary]) { if ($lm.Contains($k)) { $lb[$k] = $lm[$k] } } elseif ($null -ne $lm.$k) { $lb[$k] = $lm.$k } }
        $loc = ([string]$lb['locale']).ToLowerInvariant()
        try {
            if ($have.ContainsKey($loc)) { $lb.Remove('locale'); [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$Path/localizedNotificationMessages/$($have[$loc])" -Body $lb -Write -Beta:$Beta) }
            else { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "$Path/localizedNotificationMessages" -Body $lb -Write -Beta:$Beta) }
        } catch { $fail += "$loc`: $(Get-AsoErrText $_)" }
    }
    $fail
}

function Clear-AsoPimAuthContext {
    <# Backup restore of a role that had NO authentication context on activation: the context requirement is turned off and MFA on activation (PIM's default) is required again,
       so the role is never left without either. Returns $null when the role has no context now. Prior rules are saved in the restore point. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$RoleName, [Parameter(Mandatory)][string]$RoleId, [bool]$Dry, $Rp)
    $pid1 = Get-AsoPimPolicyId $Tenant $RoleId; if (-not $pid1) { return $null }
    $base = "/policies/roleManagementPolicies/$pid1/rules"
    $ctxRule = Invoke-AsoGraph -Tenant $Tenant -Uri "$base/AuthenticationContext_EndUser_Assignment"; if (-not ($ctxRule.isEnabled -and $ctxRule.claimValue)) { return $null }
    $o = [ordered]@{ Outcome = ''; Detail = '' }
    if ($Dry) { $o.Outcome = 'WhatIf'; return [pscustomobject]$o }
    try {
        $enRule = Invoke-AsoGraph -Tenant $Tenant -Uri "$base/Enablement_EndUser_Assignment"
        $clean = { param($r) $h = $r | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable; foreach ($k in @($h.Keys | Where-Object { $_ -like '*@odata.context' })) { $h.Remove($k) }; $h }
        $priorCtx = & $clean $ctxRule; $priorEn = & $clean $enRule
        $Rp.updated += [ordered]@{ type = 'PimRoleSetting'; name = "PIM activation of $($RoleName): authentication context (cleared by backup restore)"; id = ''; method = 'PATCH'; path = "$base/AuthenticationContext_EndUser_Assignment"; prior = $priorCtx; beta = $false }
        $Rp.updated += [ordered]@{ type = 'PimRoleSetting'; name = "PIM activation of $($RoleName): activation requirements (cleared by backup restore)"; id = ''; method = 'PATCH'; path = "$base/Enablement_EndUser_Assignment"; prior = $priorEn; beta = $false }
        [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$base/AuthenticationContext_EndUser_Assignment" -Body @{ '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyAuthenticationContextRule'; id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $false; claimValue = ''; target = $priorCtx['target'] } -Write)
        $en = @(@($priorEn['enabledRules']) | Where-Object { $_ }); if ($en -notcontains 'MultiFactorAuthentication') { $en += 'MultiFactorAuthentication' }
        try { [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$base/Enablement_EndUser_Assignment" -Body @{ '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyEnablementRule'; id = 'Enablement_EndUser_Assignment'; enabledRules = $en; target = $priorEn['target'] } -Write) }
        catch {
            # MFA could not be required: put the context back at once, a role must never be activatable without either
            $err = Get-AsoErrText $_
            try { [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$base/AuthenticationContext_EndUser_Assignment" -Body $priorCtx -Write); $err += ' The authentication context was put back, nothing is changed.'; $Rp.updated = @($Rp.updated | Select-Object -SkipLast 2) }
            catch { $err += " IMPORTANT: the authentication context could not be put back ($(Get-AsoErrText $_)) - check the PIM settings of '$RoleName' or use Undo." }
            throw $err
        }
        $o.Outcome = 'Updated'; $o.Detail = 'Authentication context turned off, MFA on activation required'
    } catch { $o.Outcome = 'Failed'; $o.Detail = $(if ($_.Exception.Message -match '^HTTP') { Get-AsoErrText $_ } else { [string]$_.Exception.Message }) }
    [pscustomobject]$o
}

function Remove-AsoFromRestrictedUnits {
    <# A user or group that is a member of a RESTRICTED MANAGEMENT administrative unit (RMAU) cannot be deleted until it is taken out of that unit (Entra blocks it).
       Removes the membership first and returns a message for the result row ('' when no restricted unit is involved). With -WhatIf only reports what would happen. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Id, [ValidateSet('users', 'groups')][string]$Kind = 'users', [switch]$WhatIf)
    $units = @(); $script:AsoRmauRemoved = @()   # ids of the units the object was taken out of (saved in the restore point, Undo puts it back)
    $what = $(if ($Kind -eq 'groups') { 'group' } else { 'account' })
    try { $units = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/$Kind/$Id/memberOf/microsoft.graph.administrativeUnit?`$select=id,displayName,isMemberManagementRestricted" -Beta) } catch { return '' }
    $names = @()
    foreach ($au in @($units | Where-Object { $_ -and $_.isMemberManagementRestricted })) {
        if ($WhatIf) { $names += [string]$au.displayName; continue }
        try { [void](Invoke-AsoGraph -Tenant $Tenant -Method DELETE -Uri "/directory/administrativeUnits/$($au.id)/members/$Id/`$ref" -Write -Beta); $names += [string]$au.displayName; $script:AsoRmauRemoved += [ordered]@{ id = [string]$au.id; name = [string]$au.displayName } }
        catch { if ((Get-AsoErrText $_) -match 'HTTP 403') { Write-AsoWriteDenied -Tenant $Tenant -What "taking the $what out of the restricted unit '$($au.displayName)'" }; throw "The $what is a member of the restricted management administrative unit '$($au.displayName)' and could not be removed from it first: $(Get-AsoErrText $_). Remove it from that unit in Entra (needs Privileged Role Administrator or an administrator scoped to the unit), then run this again." }
    }
    if (-not $names.Count) { return '' }
    if ($WhatIf) { "Would be removed from restricted management administrative unit(s) first: $($names -join ', ')." } else { "Removed from restricted management administrative unit(s) first: $($names -join ', ')." }
}
function Remove-AsoUserFromRestrictedUnits { param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$UserId, [switch]$WhatIf) Remove-AsoFromRestrictedUnits -Tenant $Tenant -Id $UserId -Kind users -WhatIf:$WhatIf }
function Add-AsoBackToUnits {
    <# Undo: puts a restored user / group back into the restricted administrative units it was taken out of. A unit that was deleted and recreated in the same run is found by its new id. Returns text for the result row. #>
    param($Tenant, $Units, [string]$ObjectId, [hashtable]$IdMap = @{})
    $txt = ''
    foreach ($au in @($Units | Where-Object { $_ -and $_.id })) {
        $aid = [string]$au.id; if ($IdMap.ContainsKey($aid)) { $aid = $IdMap[$aid] }
        try { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/directory/administrativeUnits/$aid/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$ObjectId" } -Write -Beta); $txt += "; added back to the restricted administrative unit '$($au.name)'" }
        catch { $txt += "; could NOT be added back to the restricted administrative unit '$($au.name)': $(Get-AsoErrText $_)" }
    }
    $txt
}
function Get-AsoRouteText($Tenant) {
    # how ALSecuro reaches this customer, for the activity log: 'direct sign-in' or 'GDAP through partner <tenant id>' (no account names, no tokens)
    if ($Tenant.Via -and [string]$Tenant.Source -ne 'Direct') { "GDAP through partner tenant $([string]$Tenant.Via)" } elseif ([string]$Tenant.Source -eq 'Demo') { 'demo data' } else { 'direct sign-in' }
}
function Write-AsoChangeLog {
    <# One activity-log line per item a change run touched: customer, kind, name, outcome and Microsoft's answer (with its request-id when it failed).
       Previews are not logged per item. Never contains tokens, passwords or policy content. #>
    param([Parameter(Mandatory)]$Tenant, [string]$Verb = 'Change', $Row, [switch]$Dry)
    if ($Dry -or -not $Row) { return }
    try {
        $oc = [string]$Row.Outcome; $lvl = $(if ($oc -eq 'Failed') { 'WARN' } else { 'INFO' })
        $det = ([string]$Row.Detail) -replace '\s+', ' '; if ($det.Length -gt 600) { $det = $det.Substring(0, 600) + '...' }
        Write-AsoLog "$Verb $($Tenant.DisplayName): $([string]$Row.Type) '$([string]$Row.Name)' - ${oc}$(if ($det) { ": $det" })" $lvl
    } catch { }
}
function New-AsoRunHalt {
    # per job: stops a run over many customers when 3 customers in a row fail completely (something is wrong with the change itself, not with one customer)
    @{ Row = @(); Halt = $false }
}
function Step-AsoRunHalt($Halt, [string]$TenantId, $Rows) {
    $o = @($Rows | Where-Object { $_ -and $_.PSObject.Properties['Outcome'] -and $_.Outcome -ne 'Skipped' }); if (-not $o.Count) { return }
    if (@($o | Where-Object { $_.Outcome -ne 'Failed' }).Count) { $Halt.Row = @(); return }
    if ($TenantId -notin $Halt.Row) { $Halt.Row = @($Halt.Row) + $TenantId }
    if (@($Halt.Row).Count -ge 3 -and -not $Halt.Halt) { $Halt.Halt = $true; Write-AsoLog 'The run was stopped: 3 customers in a row failed completely. The remaining customers were not started.' 'WARN' }
}
function Write-AsoWriteDenied {
    <# Microsoft answered 403 to a change: one activity-log line with what the sign-in that was used really carries (permission NAMES and admin role names / ids from the token claims - never the token).
       Shows at once whether the permission was in use and whether the account's admin role was active in that sign-in. At most once a minute per customer. #>
    param([Parameter(Mandatory)]$Tenant, [string]$What = '')
    try {
        if (-not $script:AsoDeniedAt) { $script:AsoDeniedAt = @{} }; $k = [string]$Tenant.TenantId
        if ($script:AsoDeniedAt[$k] -and ((Get-Date) - $script:AsoDeniedAt[$k]).TotalSeconds -lt 60) { return }
        $script:AsoDeniedAt[$k] = Get-Date
        $c = ConvertFrom-AsoJwt (Get-AsoToken -Tenant $Tenant -Resource graphwrite); if (-not $c) { return }
        $known = @{ '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'; 'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'; '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'; '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'; 'fdd7a751-b60b-444a-984c-02652fe8fa1c' = 'Groups Administrator'; 'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'; 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'; '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'; 'b79fbf4d-3ef9-4689-8143-76b194e85509' = 'Default user (no admin role)' }
        $roles = @(@($c.wids) | Where-Object { $_ } | ForEach-Object { if ($known[[string]$_]) { $known[[string]$_] } else { [string]$_ } })
        $w = @(([string]$c.scp) -split ' ' | Where-Object { $_ -match 'ReadWrite|\.Write' } | Sort-Object)
        Write-AsoLog "Change refused by Microsoft (403) for $($Tenant.DisplayName)$(if ($What) { ": $What" }). Route: $(Get-AsoRouteText $Tenant). The sign-in that was used: account $([string]$c.upn)$(if (-not $c.upn) { [string]$c.unique_name }); admin roles in it: $(if ($roles.Count) { $roles -join ', ' } else { 'none listed' }); change permissions in it: $(if ($w.Count) { $w -join ', ' } else { 'none' })" 'WARN'
    } catch { }
}
function Get-AsoSpKindText {
    # what kind of enterprise application Microsoft refused to delete (read only): agent identities and managed identities are not ordinary apps
    param([Parameter(Mandatory)]$Tenant, [string]$Id)
    try {
        $sp = Invoke-AsoGraph -Tenant $Tenant -Uri "/servicePrincipals/$Id" -Beta; if ($sp -is [array]) { $sp = $sp[0] }
        $ot = ([string]$sp.'@odata.type') -replace '^#microsoft\.graph\.', ''
        " This object is: type $([string]$sp.servicePrincipalType)$(if ($ot -and $ot -ne 'servicePrincipal') { " ($ot)" })$(if (@($sp.tags).Count) { ', tags ' + (@($sp.tags | Select-Object -First 4) -join ', ') })."
    } catch { '' }
}
function Get-AsoRmauKind([string]$Uri) { if ($Uri -eq '/users') { 'users' } elseif ($Uri -eq '/groups') { 'groups' } else { '' } }

function Get-AsoRestorePoints($Tenant) {
    Get-ChildItem (Get-AsoBackupDir $Tenant) -Filter 'restorepoint-*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | ForEach-Object {
        $d = Read-AsoJson $_.FullName
        $cr = @($d.created | Where-Object { $_ }); $up = @($d.updated | Where-Object { $_ }); $dl = @($d.deleted | Where-Object { $_ })
        $items = @(@($cr | ForEach-Object { "Created: $($_.type) $($_.name)" }) + @($up | ForEach-Object { "Changed: $($_.type) $($_.name)" }) + @($dl | ForEach-Object { "Deleted: $($_.type) $($_.name)" }))
        $crN = 0; foreach ($c in $cr) { $crN += $(if ($c.PSObject.Properties['ids'] -and @($c.ids).Count) { @($c.ids).Count } else { 1 }) }   # one entry can stand for a batch (Defender indicators)
        [pscustomobject]@{ File = $_.FullName; Name = $_.Name; CreatedUtc = ([datetime]$d.createdUtc).ToUniversalTime().ToString('o'); Created = ([datetime]$d.createdUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm'); Snapshot = [string]$d.snapshot; Created_n = $crN; Updated_n = $up.Count; Deleted_n = $dl.Count; Undone = [bool]$d.undoneUtc; Items = $items; Types = @(@($d.created) + @($d.updated) + @($d.deleted) | ForEach-Object { [string]$_.type; if ([string]$_.type -eq 'TenantSetting' -and $_.path) { Get-AsoWriteTypeForPath ([string]$_.path) } } | Where-Object { $_ } | Select-Object -Unique) }   # tenant settings: the write permission of the API they changed
    }
}

function Undo-AsoCloneApply {
    <# Reverts a restore point: deletes what the apply created, writes back the prior state of what it updated. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$RestorePointFile, [switch]$WhatIf)
    $rp = Read-AsoJson $RestorePointFile
    if (-not $rp -or $rp.schema -ne 'alsecuro.restore-point/1') { throw 'Not a restore point file.' }
    if ($rp.tenantId -ne $Tenant.TenantId) { throw 'This restore point belongs to a different tenant.' }
    $out = New-Object System.Collections.Generic.List[object]
    # every item remembers when it was undone (undoneUtc), so running Undo again after a partial failure never deletes / recreates the same thing twice
    $markDone = { param($Item) if (-not $WhatIf) { $Item | Add-Member -NotePropertyName undoneUtc -NotePropertyValue (Get-Date).ToUniversalTime().ToString('o') -Force; $script:AsoRpDirty = $true } }
    $isDone = { param($Item) [bool]($Item.PSObject.Properties['undoneUtc'] -and $Item.undoneUtc) }
    $script:AsoRpDirty = $false; $stillUsed = $false
    # newest change first: when several settings changed the same object (e.g. Application policies), the oldest saved value is written last and wins
    $updatedRev = @($rp.updated | Where-Object { $_ }); [array]::Reverse($updatedRev)
    foreach ($u in $updatedRev) {
        $o = [ordered]@{ Action = 'Revert'; Type = $u.type; Name = $u.name; Outcome = ''; Detail = '' }
        try {
            if (& $isDone $u) { $o.Outcome = 'Skipped'; $o.Detail = 'Already undone earlier.' }
            elseif ($WhatIf) { $o.Outcome = 'WhatIf' } else {
                if ($u.PSObject.Properties['transport'] -and [string]$u.transport -in 'exo', 'mde', 'gx') { $script:AsoUndoNote = ''; $o.Outcome = Undo-AsoExtEntry -Tenant $Tenant -Entry $u -Kind updated; if ($script:AsoUndoNote) { $o.Detail = $script:AsoUndoNote }; & $markDone $u; $out.Add([pscustomobject]$o); continue }
                $body = $u.prior | ConvertTo-Json -Depth 40 | ConvertFrom-Json -AsHashtable
                # assignments a restore replaced: the earlier list is assigned again
                if ([string]$u.method -eq 'ASSIGN') { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri ([string]$u.path) -Body @{ assignments = @($body['assignments'] | Where-Object { $_ }) } -Write -Beta); $o.Outcome = 'Reverted'; $o.Detail = 'The earlier assignments are back'; & $markDone $u; $out.Add([pscustomobject]$o); continue }
                $ut = Get-AsoCloneType ([string]$u.type)
                # notification template language texts: written one by one after the template (older restore points still carry them inside the prior value)
                $loc = $null; if ($u.PSObject.Properties['localized'] -and $u.localized) { $loc = @($u.localized) }; if ([string]$u.type -eq 'NotificationTemplate' -and $body.ContainsKey('localizedNotificationMessages')) { if (-not $loc) { $loc = @($body['localizedNotificationMessages']) }; $body.Remove('localizedNotificationMessages') }
                if ($ut -and ($ut.GroupPolicy -or $ut.TargetApps -or $ut.Id -eq 'AuthStrength' -or $ut.UpdateStrip -or $ut.KeepId)) { Invoke-AsoCloneWrite -Tenant $Tenant -Type $ut -Method $(if ($ut.GroupPolicy) { 'PATCH' } else { [string]$u.method }) -Path ([string]$u.path) -Body $body }
                else { [void](Invoke-AsoGraph -Tenant $Tenant -Method $u.method -Uri $u.path -Body $body -Write -Beta:([bool]$u.beta)) }
                $o.Outcome = 'Reverted'
                # what was empty before the change is cleared again in its own call: a refusal never hides that the saved values are back
                $pu = @(); if ($u.PSObject.Properties['priorUnset']) { $pu = @($u.priorUnset | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
                if ($pu.Count -and [string]$u.method -eq 'PATCH') {
                    $nb = @{}; foreach ($k in $pu) { $nb[$k] = $null }
                    try { [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri $u.path -Body $nb -Write -Beta:([bool]$u.beta)) }
                    catch { $o.Outcome = 'Partial'; $o.Detail = "The saved values are back, but these were empty before and could not be cleared again: $($pu -join ', ') ($(Get-AsoErrText $_)). Clear them in the portal." }
                }
                if ($loc) { $lf = @(Set-AsoLocalizedMessages -Tenant $Tenant -Path ([string]$u.path) -Messages $loc -Beta:([bool]$u.beta)); if ($lf.Count) { $o.Outcome = 'Failed'; $o.Detail = "The template was reverted, but $($lf.Count) language text(s) were not: $($lf -join ' | ')"; $out.Add([pscustomobject]$o); continue } }
                & $markDone $u
            }
        } catch { $o.Outcome = 'Failed'; $o.Detail = $_.Exception.Message }
        $out.Add([pscustomobject]$o)
    }
    # newest first: policies are removed before the locations / authentication contexts / groups they use
    $createdRev = @($rp.created | Where-Object { $_ }); [array]::Reverse($createdRev)
    foreach ($c in $createdRev) {
        $o = [ordered]@{ Action = 'Delete created'; Type = $c.type; Name = $c.name; Outcome = ''; Detail = '' }
        try {
            if (& $isDone $c) { $o.Outcome = 'Skipped'; $o.Detail = 'Already undone earlier.' }
            elseif ($WhatIf) { $o.Outcome = 'WhatIf'; $rk = Get-AsoRmauKind ([string]$c.uri); if ($rk) { $o.Detail = Remove-AsoFromRestrictedUnits -Tenant $Tenant -Id ([string]$c.id) -Kind $rk -WhatIf } }
            elseif ($c.PSObject.Properties['transport'] -and [string]$c.transport -in 'exo', 'mde', 'gx') { $o.Outcome = Undo-AsoExtEntry -Tenant $Tenant -Entry $c -Kind created; & $markDone $c } else {
                $pre = ''; $rk = Get-AsoRmauKind ([string]$c.uri); if ($rk) { $pre = Remove-AsoFromRestrictedUnits -Tenant $Tenant -Id ([string]$c.id) -Kind $rk }
                try { [void](Invoke-AsoGraph -Tenant $Tenant -Method DELETE -Uri "$($c.uri)/$($c.id)" -Write -Beta:([bool]$c.beta)); $o.Outcome = 'Deleted'; if ($pre) { $o.Detail = $pre }; & $markDone $c }
                catch {
                    $em = [string]$_.Exception.Message
                    if ((Get-AsoStatusCode $_) -eq 404) { $o.Outcome = 'AlreadyGone'; & $markDone $c }
                    elseif ($em -match 'Deletion of .{0,3}Compliant Network.{0,3} named location is not allowed') { $o.Outcome = 'Skipped'; $o.Detail = 'The built-in "All Compliant Network locations" cannot be deleted (it belongs to Global Secure Access). It was left in place.' }
                    elseif ($em -match 'cannot be deleted because it is referenced') { $o.Outcome = 'Skipped'; $o.Detail = 'Still used by other policies, so it was left in place.'; $stillUsed = $true }   # not done: the restore point stays active, Undo can run again later
                    else { throw }
                }
            }
        } catch { $o.Outcome = 'Failed'; $o.Detail = Get-AsoErrText $_ }
        $out.Add([pscustomobject]$o)
    }
    # deleted items come back in dependency order: groups, locations, strengths and contexts first, Conditional Access policies last - with the new ids of what was recreated filled in
    $undoRank = { param($x) switch ([string]$x.type) { 'AdministrativeUnit' { -1 } 'Group' { 0 } 'NamedLocation' { 1 } 'AuthenticationStrength' { 1 } 'AuthenticationContext' { 1 } 'ConditionalAccessPolicy' { 3 } default { 2 } } }
    $n1 = 0; $delOrdered = @($rp.deleted | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ X = $_; K = (& $undoRank $_); I = ($n1++) } } | Sort-Object K, I | ForEach-Object { $_.X })
    $idMap = @{}; $notBack = @{}; $auBack = New-Object System.Collections.Generic.List[object]   # old id -> new id of recreated objects; old id -> name of objects that did not come back
    foreach ($x in $delOrdered) { if ($x.PSObject.Properties['newId'] -and $x.newId -and $x.id) { $idMap[[string]$x.id] = [string]$x.newId } }
    foreach ($dl in $delOrdered) {
        $o = [ordered]@{ Action = 'Restore deleted'; Type = $dl.type; Name = $dl.name; Outcome = ''; Detail = '' }
        try {
            if (& $isDone $dl) { $o.Outcome = 'Skipped'; $o.Detail = 'Already restored earlier.' }
            elseif ([string]$dl.restore -eq 'none') { $o.Outcome = 'Skipped'; $o.Detail = 'This kind of object cannot be restored by Undo (only recreated by hand).' }   # before WhatIf: the preview must not promise a restore
            elseif ($WhatIf) { $o.Outcome = 'WhatIf' }
            elseif ($dl.PSObject.Properties['transport'] -and [string]$dl.transport -eq 'mde') { $b = $dl.body | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable; $nw = Invoke-AsoMde -Tenant $Tenant -Method POST -Path '/api/indicators' -Body (ConvertTo-AsoMdeBody $b) -Write; $o.Outcome = 'Created'; $o.Detail = "Indicator recreated (new id $($nw.id))"; & $markDone $dl }
            elseif ($dl.PSObject.Properties['transport'] -and [string]$dl.transport -eq 'exo') {
                # partial = only the rule was removed (the policy is still there): the policy is updated and its rule created again
                $b = $dl.body | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable; $xd = Get-AsoCloneType ([string]$dl.type); if (-not $xd) { throw "Unknown type $($dl.type)." }; $part = [bool]($dl.PSObject.Properties['partial'] -and $dl.partial)
                $sk = @(Set-AsoExoObject -Tenant $Tenant -Def $xd -Name ([string]$dl.name) -Props $b -Create:(-not $part)); $o.Outcome = 'Created'; $o.Detail = "$(if ($part) { 'Rule recreated, policy updated' } else { "Recreated$(if ($xd.RuleNoun) { ' with its rule' })" })$(if ($sk.Count) { '. Not available in this tenant (left out): ' + ($sk -join ', ') })"; & $markDone $dl }
            elseif ([string]$dl.restore -eq 'bin') {
                [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/directory/deletedItems/$($dl.id)/restore" -Body @{} -Write); $o.Outcome = 'Created'; $o.Detail = 'Restored from the Entra recycle bin (kept for 30 days)'; & $markDone $dl
                $o.Detail += (Add-AsoBackToUnits -Tenant $Tenant -Units $dl.units -ObjectId ([string]$dl.id) -IdMap $idMap)
            } elseif ([string]$dl.type -eq 'AuthenticationContext') {
                # contexts c1..c99 cannot be POSTed: the same id is made available again with PATCH (as when a backup creates one)
                $body = $dl.body | ConvertTo-Json -Depth 40 | ConvertFrom-Json -AsHashtable; $cid = [string]$dl.id; if (-not $cid) { throw 'The authentication context has no id (c1 - c99).' }
                [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$([string]$dl.create)/$cid" -Body @{ displayName = [string]$body['displayName']; description = [string]$body['description']; isAvailable = $(if ($body -and $body.ContainsKey('isAvailable')) { [bool]$body['isAvailable'] } else { $true }) } -Write); $o.Outcome = 'Created'; $o.Detail = "Authentication context $cid set up again"; & $markDone $dl
            } else {
                $json = $dl.body | ConvertTo-Json -Depth 40; $wasOn = $false
                if ([string]$dl.type -eq 'ConditionalAccessPolicy') {
                    # a policy never points at an object that did not come back, and it is never switched on by Undo
                    $gone = @($notBack.Keys | Where-Object { $json -match [regex]::Escape($_) } | ForEach-Object { $notBack[$_] }); if ($gone.Count) { throw "Not recreated: it uses $($gone -join ', '), which could not be restored. Restore that first, then run Undo again." }
                    foreach ($k in @($idMap.Keys)) { $json = $json.Replace($k, $idMap[$k]) }
                }
                $body = $json | ConvertFrom-Json -AsHashtable
                if ([string]$dl.type -eq 'ConditionalAccessPolicy' -and [string]$body['state'] -eq 'enabled') { $body['state'] = 'disabled'; $wasOn = $true }
                $nw = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri ([string]$dl.create) -Body $body -Write -Beta:([bool]$dl.beta)
                if ($nw -and $nw.id -and $dl.id -and [string]$nw.id -ne [string]$dl.id) { $idMap[[string]$dl.id] = [string]$nw.id; $dl | Add-Member -NotePropertyName newId -NotePropertyValue ([string]$nw.id) -Force }   # kept in the restore point: a later Undo run still knows the new id
                $o.Outcome = 'Created'; $o.Detail = $(if ([string]$dl.type -eq 'ConditionalAccessPolicy') { "Recreated from the saved copy (new object id)$(if ($wasOn) { '. It was On when it was deleted - it is recreated OFF: check it and switch it on yourself.' })" } elseif ([string]$dl.type -eq 'AdministrativeUnit') { 'Recreated from the saved copy (new object id; role assignments scoped to the unit are not restored)' } else { 'Recreated from the saved copy (new object id; assignments and members are not restored)' }); & $markDone $dl
                if ($nw -and $nw.id) { $o.Detail += (Add-AsoBackToUnits -Tenant $Tenant -Units $dl.units -ObjectId ([string]$nw.id) -IdMap $idMap) }
                if ([string]$dl.type -eq 'AdministrativeUnit' -and $nw -and $nw.id -and @($dl.members | Where-Object { $_ }).Count) { $auBack.Add(@{ Row = $o; Id = [string]$nw.id; Members = @($dl.members | Where-Object { $_ } | ForEach-Object { [string]$_ }) }) }
            }
        } catch { $o.Outcome = 'Failed'; $o.Detail = Get-AsoErrText $_; if ($dl.id -and [string]$dl.type -in 'Group', 'NamedLocation', 'AuthenticationStrength', 'AuthenticationContext') { $notBack[[string]$dl.id] = "$($dl.type) '$($dl.name)'" } }
        $out.Add($o)
    }
    # members of a recreated administrative unit go back last, when the users and groups of this run exist again (recreated objects under their new id)
    foreach ($ab in $auBack) {
        $okN = 0; $bad = 0
        foreach ($m in $ab.Members) { $mid = $(if ($idMap.ContainsKey($m)) { $idMap[$m] } else { $m }); try { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/directory/administrativeUnits/$($ab.Id)/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$mid" } -Write -Beta); $okN++ } catch { $bad++ } }
        $ab.Row.Detail += "; $okN member(s) added back$(if ($bad) { ", $bad could NOT be added back (deleted, or not allowed) - check the unit in Entra" })"; if ($bad -and $ab.Row.Outcome -eq 'Created') { $ab.Row.Outcome = 'Partial' }
    }
    $out = [System.Collections.Generic.List[object]]@($out | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } })
    if (-not $WhatIf) {
        if (@($out | Where-Object Outcome -eq 'Failed').Count -eq 0 -and -not $stillUsed) { $rp | Add-Member -NotePropertyName undoneUtc -NotePropertyValue (Get-Date).ToUniversalTime().ToString('o') -Force; $script:AsoRpDirty = $true }
        if ($script:AsoRpDirty) { Save-AsoJson -Object $rp -Path $RestorePointFile -Depth 40 }
    }
    $out.ToArray()
}

# ---------- backups ----------
function Get-AsoBackupHashFile([string]$File) { $File -replace '\.json$', '.sha256' }
function Test-AsoBackupIntegrity([string]$File) {
    <# 'ok' = the file is exactly as ALSecuro saved it; 'unverified' = saved by an older version (no checksum); 'changed' = differs from what was saved; 'damaged' = cannot be read #>
    $doc = $null; try { $doc = Read-AsoJson $File } catch { }
    if ($null -eq $doc -or -not $doc.PSObject.Properties['resources']) { return 'damaged' }
    $hf = Get-AsoBackupHashFile $File
    if (-not (Test-Path -LiteralPath $hf)) { return 'unverified' }
    $want = ''; try { $want = ([IO.File]::ReadAllText($hf)).Trim() } catch { }
    $have = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
    if ($want -and $want -ieq $have) { 'ok' } else { 'changed' }
}
function Get-AsoBackups {
    param([Parameter(Mandatory)]$Tenant)
    Get-AsoBackupFileList $Tenant | ForEach-Object {
        # one damaged file must not hide every other backup of the customer
        $d = $null; try { $d = Read-AsoJson $_.FullName } catch { }
        $chk = Test-AsoBackupIntegrity $_.FullName
        $when = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); try { if ($d -and $d.createdUtc) { $when = ([datetime]$d.createdUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } } catch { }
        [pscustomobject]@{ File = $_.FullName; Created = $when; Resources = $(if ($d) { @($d.resources).Count } else { 0 }); SizeKB = [int]($_.Length / 1KB)
            Types = $(if ($chk -eq 'damaged') { '(damaged - cannot be read)' } elseif ($chk -eq 'changed') { '(changed after it was saved - not used)' } else { (@($d.types) -join ', ') }); Integrity = $chk }
    }
}

function New-AsoTenantBackup {
    <# Exact (non-portable) snapshot of the tenant configuration. Read-only against the tenant. Keeps the newest -Keep backups. #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Types, [int]$Keep = 30, [scriptblock]$OnProgress, [switch]$Scheduled)
    $doc = Export-AsoTenantSnapshot -Tenant $Tenant -Types $Types -Mode Backup -Name "Backup $($Tenant.DisplayName)" -OnProgress $OnProgress
    # nothing readable = no backup: an empty file would count as one of the kept backups and could never be restored
    if (-not @($doc.resources).Count) { throw "Nothing could be read, so no backup was saved.$(if (@($doc.errors).Count) { ' ' + (@($doc.errors | Select-Object -First 3) -join ' | ') })" }
    $bdir = Get-AsoBackupFilesDir $Tenant; $f = Join-Path $bdir ("backup-{0}{1}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'), $(if ($Scheduled) { '-auto' } else { '' }))   # '-auto' marks a scheduled backup: retention of scheduled backups never touches the ones made by hand
    Save-AsoJson -Object $doc -Path $f -Depth 40
    # checksum next to the backup: a restore refuses a file that was damaged or changed after it was saved
    try { [IO.File]::WriteAllText((Get-AsoBackupHashFile $f), (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash) } catch { Write-AsoLog "Backup checksum could not be written: $($_.Exception.Message)" 'WARN' }
    # the limit of backups made by hand counts those only; scheduled backups have their own retention (Remove-AsoScheduledBackups)
    $all = @(Get-ChildItem -LiteralPath $bdir -Filter 'backup-*.json' | Where-Object { $_.Name -notlike '*-auto.json' } | Sort-Object LastWriteTime -Descending)
    if (-not $Scheduled -and $all.Count -gt $Keep) { $all | Select-Object -Skip $Keep | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force; Remove-Item -LiteralPath (Get-AsoBackupHashFile $_.FullName) -Force -ErrorAction SilentlyContinue } }
    Write-AsoLog "Backup saved for $($Tenant.DisplayName): $($doc.resources.Count) resources"
    [pscustomobject]@{ File = $f; Resources = @($doc.resources).Count; Errors = @($doc.errors); NotIncluded = @($doc.notIncluded) }
}

# ---- scheduled backups: retention and "what changed between the two newest backups" (local files only - no call to Microsoft) ----
function Test-AsoScheduledBackupName([string]$Name) { $Name -like 'backup-*-auto.json' }
function Get-AsoBackupScheduleFile($Tenant) { Join-Path (Get-AsoTenantDir ([string]$Tenant.TenantId)) 'scheduled-backup-state.json' }   # the name must not look like a backup file (backup-*.json)
function Get-AsoBackupScheduleState($Tenant) { $d = $null; try { $d = Read-AsoJson (Get-AsoBackupScheduleFile $Tenant) } catch { }; $d }
function Set-AsoBackupScheduleState {
    param([Parameter(Mandatory)]$Tenant, [hashtable]$Patch)
    $h = [ordered]@{}; $o = Get-AsoBackupScheduleState $Tenant
    if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $(if ($p.Value -is [datetime]) { $p.Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $p.Value }) } }
    foreach ($k in $Patch.Keys) { $h[$k] = $Patch[$k] }
    Save-AsoJson -Object $h -Path (Get-AsoBackupScheduleFile $Tenant) -Depth 6
}
function Remove-AsoScheduledBackups {
    <# Keeps the newest -Keep SCHEDULED backups of a customer and removes older scheduled ones. Never removed: backups made by hand, the newest backup of the customer,
       and a scheduled backup that is damaged or was changed after it was saved (it is kept and reported, so nobody loses the evidence). Returns Removed and Kept (file names). #>
    param([Parameter(Mandatory)]$Tenant, [int]$Keep = 12)
    if ($Keep -lt 1) { $Keep = 1 }
    $files = @(Get-AsoBackupFileList $Tenant); $newest = if ($files.Count) { $files[0].FullName } else { '' }
    $auto = @($files | Where-Object { Test-AsoScheduledBackupName $_.Name })
    $removed = New-Object System.Collections.Generic.List[string]; $kept = New-Object System.Collections.Generic.List[string]
    foreach ($f in @($auto | Select-Object -Skip $Keep)) {
        if ($f.FullName -eq $newest) { continue }
        $chk = Test-AsoBackupIntegrity $f.FullName
        if ($chk -in 'damaged', 'changed') { $kept.Add("$($f.Name) ($chk)"); continue }
        try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; Remove-Item -LiteralPath (Get-AsoBackupHashFile $f.FullName) -Force -ErrorAction SilentlyContinue; $removed.Add($f.Name) }
        catch { Write-AsoLog "Scheduled backup $($f.Name) of $($Tenant.DisplayName) could not be removed: $($_.Exception.Message)" 'WARN' }
    }
    if ($removed.Count) { Write-AsoLog "Backup retention for $($Tenant.DisplayName): removed $($removed.Count) scheduled backup(s) older than the newest $Keep." }
    [pscustomobject]@{ Removed = $removed.ToArray(); Kept = $kept.ToArray() }
}
function Compare-AsoBackupDocs {
    <# What differs between two backup documents of the same customer: Added, Removed, Changed (with the names of the changed properties). Objects are matched by id, then by name. Pure function. #>
    param($Old, $New)
    $out = New-Object System.Collections.Generic.List[object]
    $idx = @{}; $byName = @{}; $used = @{}
    foreach ($r in @($Old.resources)) { if (-not $r) { continue }; $t = ([string]$r.type).Split('/')[-1]; $sid = if ($r.PSObject.Properties['sourceId']) { [string]$r.sourceId } else { '' }; if ($sid) { $idx["$t|$sid"] = $r }; $nk = "$t|$(([string]$r.key).ToLowerInvariant())"; if (-not $byName.ContainsKey($nk)) { $byName[$nk] = $r } }
    foreach ($r in @($New.resources)) {
        if (-not $r) { continue }
        $t = ([string]$r.type).Split('/')[-1]; $sid = if ($r.PSObject.Properties['sourceId']) { [string]$r.sourceId } else { '' }
        $o = $null; if ($sid -and $idx.ContainsKey("$t|$sid")) { $o = $idx["$t|$sid"] }
        if (-not $o) { $c = $byName["$t|$(([string]$r.key).ToLowerInvariant())"]; if ($c -and -not $used.ContainsKey([Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($c))) { $o = $c } }
        if (-not $o) { $out.Add([pscustomobject]@{ Type = $t; Name = [string]$r.key; Change = 'Added'; Props = @(); ByAlsecuro = $false }); continue }
        $used[[Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($o)] = $true
        $a = ConvertTo-AsoFlatMap $o.properties; $b = ConvertTo-AsoFlatMap $r.properties; $diff = New-Object System.Collections.Generic.List[string]
        foreach ($k in @(@($a.Keys) + @($b.Keys) | Select-Object -Unique | Sort-Object)) { if ([string]$a[$k] -cne [string]$b[$k]) { $diff.Add($(if ($k -match '^(@odata\.[A-Za-z]+|[^.\[]+)') { $Matches[1] } else { $k })) } }
        if ([string]$o.key -cne [string]$r.key) { $diff.Add('name') }
        if ($diff.Count) { $out.Add([pscustomobject]@{ Type = $t; Name = [string]$r.key; Change = 'Changed'; Props = @($diff | Select-Object -Unique | Select-Object -First 8); ByAlsecuro = $false }) }
    }
    foreach ($r in @($Old.resources)) { if ($r -and -not $used.ContainsKey([Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($r))) { $out.Add([pscustomobject]@{ Type = ([string]$r.type).Split('/')[-1]; Name = [string]$r.key; Change = 'Removed'; Props = @(); ByAlsecuro = $false }) } }
    # a type that is in only one of the two backups (not licensed any more, could not be read that day) says nothing about its objects: leave those rows out and name the types
    $tOld = @($Old.resources | ForEach-Object { ([string]$_.type).Split('/')[-1] } | Select-Object -Unique); $tNew = @($New.resources | ForEach-Object { ([string]$_.type).Split('/')[-1] } | Select-Object -Unique)
    $only = @(@($tOld | Where-Object { $tNew -notcontains $_ }) + @($tNew | Where-Object { $tOld -notcontains $_ }))
    [pscustomobject]@{ Rows = @($out.ToArray() | Where-Object { $only -notcontains $_.Type }); TypesNotCompared = $only }
}
function Get-AsoBackupChanges {
    <# Compares the two newest readable backups of a customer on this PC. Rows whose name is in a restore point of an ALSecuro run between the two backups are marked ByAlsecuro
       (matched by name through the change log), so what is left was changed by someone else. Reads local files only. #>
    param([Parameter(Mandatory)]$Tenant)
    $ok = @(Get-AsoBackupFileList $Tenant | Where-Object { (Test-AsoBackupIntegrity $_.FullName) -in 'ok', 'unverified' } | Select-Object -First 2)
    if ($ok.Count -lt 2) { return [pscustomobject]@{ Ready = $false; Reason = 'Two backups are needed to see what changed. This customer has ' + $ok.Count + ' readable backup(s).'; From = ''; To = ''; Rows = @(); TypesNotCompared = @() } }
    $new = Read-AsoJson $ok[0].FullName; $old = Read-AsoJson $ok[1].FullName
    $iso = { param($d, $f) $v = $null; try { $v = ([datetime]$d.createdUtc).ToUniversalTime() } catch { }; if (-not $v) { $v = $f.LastWriteTimeUtc }; $v }
    $from = & $iso $old $ok[1]; $to = & $iso $new $ok[0]
    $cmp = Compare-AsoBackupDocs -Old $old -New $new
    $mine = @{}
    try {
        $rpDir = Get-AsoBackupDir $Tenant
        foreach ($e in ([object[]](Get-AsoChangeLog -TenantId ([string]$Tenant.TenantId)))) {
            $at = $null; try { $at = ([datetime]$e.utc).ToUniversalTime() } catch { }; if (-not $at -or $at -lt $from.AddMinutes(-1) -or $at -gt $to.AddMinutes(1)) { continue }
            foreach ($n in @($e.restorePoints)) { $rp = $null; try { $rp = Read-AsoJson (Join-Path $rpDir ([string]$n)) } catch { }; if (-not $rp) { continue }
                foreach ($lst in 'created', 'updated', 'deleted') { foreach ($i in @($rp.$lst | Where-Object { $_ -and $_.name })) { $mine[([string]$i.name).ToLowerInvariant()] = $true } } }
        }
    } catch { }
    foreach ($r in @($cmp.Rows)) { if ($mine.ContainsKey(([string]$r.Name).ToLowerInvariant())) { $r.ByAlsecuro = $true } }
    [pscustomobject]@{ Ready = $true; Reason = ''; From = $from.ToString('yyyy-MM-ddTHH:mm:ssZ'); To = $to.ToString('yyyy-MM-ddTHH:mm:ssZ'); Rows = @($cmp.Rows); TypesNotCompared = @($cmp.TypesNotCompared) }
}
function Invoke-AsoScheduledBackup {
    <# One customer: backup (read sign-in only), retention of scheduled backups, comparison with the backup before. The outcome is stored per customer; a failure is stored too and never removes anything. #>
    param([Parameter(Mandatory)]$Tenant, [int]$Keep = 12, [scriptblock]$OnProgress)
    $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    try {
        $b = New-AsoTenantBackup -Tenant $Tenant -Scheduled -OnProgress $OnProgress
        $ret = Remove-AsoScheduledBackups -Tenant $Tenant -Keep $Keep
        $ch = $null; try { $ch = Get-AsoBackupChanges -Tenant $Tenant } catch { Write-AsoLog "Backup comparison for $($Tenant.DisplayName): $($_.Exception.Message)" 'WARN' }
        $outside = if ($ch -and $ch.Ready) { @($ch.Rows | Where-Object { -not $_.ByAlsecuro }).Count } else { 0 }; $all = if ($ch -and $ch.Ready) { @($ch.Rows).Count } else { 0 }
        $patch = @{ lastScheduledUtc = $now; lastTriedUtc = $now; error = ''; changes = $all; outside = $outside; changesFromUtc = $(if ($ch -and $ch.Ready) { $ch.From } else { '' }); partial = [bool]@($b.Errors).Count }
        if (@($ret.Removed).Count -or @($ret.Kept).Count) { $patch.removed = @($ret.Removed); $patch.keptDamaged = @($ret.Kept); $patch.removedUtc = $now }
        Set-AsoBackupScheduleState -Tenant $Tenant -Patch $patch
        [pscustomobject]@{ Tenant = [string]$Tenant.DisplayName; TenantId = [string]$Tenant.TenantId; Ok = $true; Outside = $outside; Changes = $all; Removed = @($ret.Removed).Count; Error = '' }
    } catch {
        $em = [string]$_.Exception.Message; Write-AsoLog "Scheduled backup failed for $($Tenant.DisplayName): $em" 'ERROR'
        try { Set-AsoBackupScheduleState -Tenant $Tenant -Patch @{ lastTriedUtc = $now; error = $em } } catch { }
        [pscustomobject]@{ Tenant = [string]$Tenant.DisplayName; TenantId = [string]$Tenant.TenantId; Ok = $false; Outside = 0; Changes = 0; Removed = 0; Error = $em }
    }
}

function Compare-AsoBackupWithLive {
    param([Parameter(Mandatory)]$Tenant, [string]$BackupFile, [scriptblock]$OnProgress)
    if (-not $BackupFile) { $BackupFile = (Get-AsoBackups -Tenant $Tenant | Select-Object -First 1).File }
    if (-not $BackupFile) { return , @([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = 'Backup'; Name = '(no backup)'; State = 'Unreadable'; Detail = 'No backup exists for this customer yet. Run "Back up now" first.'; Diff = @(); Risk = 'Info'; Resource = $null; CurrentId = '' }) }
    $chk = Test-AsoBackupIntegrity $BackupFile
    if ($chk -in 'damaged', 'changed') {
        # never compare against / restore from a file that is not what ALSecuro saved: nothing is changed in the tenant
        $why = if ($chk -eq 'damaged') { 'The backup file is damaged and cannot be read - nothing was restored. Choose another backup.' } else { 'The backup file was changed after ALSecuro saved it (checksum does not match) - nothing was restored. Choose another backup.' }
        Write-AsoLog "Backup $([IO.Path]::GetFileName($BackupFile)) for $($Tenant.DisplayName): $chk - not used" 'WARN'
        return , @([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = 'Backup'; Name = [IO.Path]::GetFileName($BackupFile); State = 'Unreadable'; Detail = $why; Diff = @(); Risk = 'Info'; Resource = $null; CurrentId = '' })
    }
    if ($chk -eq 'unverified') { Write-AsoLog "Backup $([IO.Path]::GetFileName($BackupFile)) was saved by an older version without a checksum - used without verification" 'INFO' }
    $snap = Read-AsoJson $BackupFile
    $rows = Test-AsoTenantAgainstSnapshot -Tenant $Tenant -Snapshot $snap -OnProgress $OnProgress -CompareAssignments
    [void](Save-AsoCloneStateResult -Tenant $Tenant -Rows $rows -Kind 'Backup' -Name 'last backup')
    ,@($rows)
}
