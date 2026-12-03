# Tenant-wide settings: read from Graph (read-only), compared with config/tenant-baseline.json, reported as Compliant / Drift / Info.

function Get-AsoDnsRecords([string]$Name, [string]$Type) {
    # Public DNS lookup (only the domain name leaves the machine). Returns $null if lookups are unavailable.
    if ($script:AsoHttpHandler -and (Get-Command Get-AsoDemoDns -ErrorAction SilentlyContinue)) { return Get-AsoDemoDns $Name $Type }
    if (-not (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)) { return $null }
    try {
        $r = @(Resolve-DnsName -Name $Name -Type $Type -DnsOnly -QuickTimeout -ErrorAction Stop)
        if ($Type -eq 'TXT') { return @($r | Where-Object { $_.Type -eq 'TXT' } | ForEach-Object { ($_.Strings -join '') }) }
        return @($r | Where-Object { $_.Type -eq $Type } | ForEach-Object { if ($_.NameHost) { [string]$_.NameHost } else { [string]$_.Name } })
    } catch { return @() }
}

function Invoke-AsoTenantSettingsAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'TenantSettings' -Title 'Tenant-wide settings' -Tenant $Tenant
    $base = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/tenant-baseline.json'); $x = $base.expected
    $ctx = @{ authzBeta = $null; amp = $null; mdm = @(); authz = $null; sd = $null; consent = $null; dev = $null; xt = $null; org = $null; spo = $null; gs = @(); doms = @(); ca = @(); ea = @(); xfp = $null; enr = @(); appmp = $null; dm = $null }
    $unavailable = New-Object System.Collections.Generic.List[string]
    $get = { param($key, $uri, [switch]$Beta, [switch]$List)
        try { $ctx[$key] = if ($List) { @(Invoke-AsoGraph -Tenant $Tenant -Uri $uri -Beta:$Beta) } else { Invoke-AsoGraph -Tenant $Tenant -Uri $uri -Beta:$Beta } }
        catch { $sc = Get-AsoStatusCode $_; if ($sc -in 400, 401, 403, 404) { $unavailable.Add("$key ($sc)") } else { $unavailable.Add("$key ($($_.Exception.Message))") } }
    }
    & $get 'authz' '/policies/authorizationPolicy'
    & $get 'authzBeta' '/policies/authorizationPolicy' -Beta
    & $get 'sd' '/policies/identitySecurityDefaultsEnforcementPolicy'
    & $get 'consent' '/policies/adminConsentRequestPolicy'
    & $get 'dev' '/policies/deviceRegistrationPolicy'
    & $get 'xt' '/policies/crossTenantAccessPolicy/default'
    & $get 'org' '/organization' -List
    & $get 'spo' '/admin/sharepoint/settings'
    & $get 'gs' '/groupSettings' -List
    & $get 'doms' '/domains' -List
    & $get 'ca' '/identity/conditionalAccess/policies' -List
    & $get 'xfp' '/policies/authenticationFlowsPolicy'
    & $get 'enr' '/deviceManagement/deviceEnrollmentConfigurations' -List
    & $get 'appmp' '/policies/defaultAppManagementPolicy'
    & $get 'dm' "/deviceManagement?`$select=settings"
    & $get 'amp' '/policies/authenticationMethodsPolicy'
    & $get 'mdm' '/policies/mobileDeviceManagementPolicies' -List
    & $get 'ea' "/users?`$filter=startswith(userPrincipalName,'$($x.emergencyAccountPrefix)')&`$select=id,userPrincipalName,accountEnabled" -List

    $rows = New-Object System.Collections.Generic.List[object]
    $add = { param($Area, $Setting, $Current, $Expected, [string]$Status, [string]$Sev, [string]$Key, [string]$Why, [string]$Link)
        $rows.Add([pscustomobject]@{ Area = $Area; Setting = $Setting; Current = [string]$Current; Expected = [string]$Expected; Status = $Status; Severity = $(if ($Status -eq 'Drift') { $Sev } else { '' }); Key = $Key; Why = $Why; Link = $Link }) }
    $cmp = { param($Area, $Setting, $Current, $Want, $Sev, $Key, $Why, $Link, $Fmt)
        if ($null -eq $Current) { & $add $Area $Setting 'unavailable' ($Want -join ' / ') 'Unavailable' '' $Key $Why $Link; return }
        $ok = if ($Want -is [array]) { $Want -contains $Current } else { [string]$Current -eq [string]$Want }
        $show = if ($Fmt) { & $Fmt $Current } else { $Current }
        & $add $Area $Setting $show $(if ($Want -is [array]) { $Want -join ' or ' } else { $Want }) $(if ($ok) { 'Compliant' } else { 'Drift' }) $Sev $Key $Why $Link
    }
    $ent = 'https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/UserSettings'
    $a = $ctx.authz
    if ($a) {
        $d = $a.defaultUserRolePermissions
        & $cmp 'Users' 'Users can register applications' $d.allowedToCreateApps $x.usersCanRegisterApps 'Medium' 'TS-USERS-APPS' 'Lets any user create app registrations (a common path for consent phishing and shadow IT).' $ent
        if ($ctx.authzBeta -and $ctx.authzBeta.defaultUserRolePermissions.PSObject.Properties['allowedToCreateAgentIdentityBlueprints']) { & $cmp 'Users' 'Users can create agent identity blueprints' $ctx.authzBeta.defaultUserRolePermissions.allowedToCreateAgentIdentityBlueprints $false 'Medium' 'TS-USERS-AGENTBP' 'Blueprints create agent identities; only admins should be able to introduce new AI agents.' $ent }
        & $cmp 'Users' 'Users can create security groups' $d.allowedToCreateSecurityGroups $x.usersCanCreateSecurityGroups 'Low' 'TS-USERS-GROUPS' 'Uncontrolled group creation makes access governance harder.' $ent
        & $cmp 'Users' 'Users can create tenants' $d.allowedToCreateTenants $(-not $x.restrictTenantCreation) 'Medium' 'TS-TENANT-CREATE' 'Restrict tenant creation to admins.' $ent
        $gr = @{}; foreach ($p in $base.guestRoles.PSObject.Properties) { $gr[$p.Name] = $p.Value }
        & $cmp 'External collaboration' 'Guest user access restrictions' $a.guestUserRoleId $x.guestUserRoleId 'High' 'TS-GUEST-ROLE' 'Guests should only see their own profile and memberships.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AllowlistPolicyBlade' { param($v) if ($gr.ContainsKey([string]$v)) { $gr[[string]$v] } else { $v } }
        & $cmp 'External collaboration' 'Who can invite guests' $a.allowInvitesFrom @($x.allowInvitesFrom) 'Medium' 'TS-INVITES' 'Limit guest invitations to admins and the Guest Inviter role.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AllowlistPolicyBlade'
        if ($a.PSObject.Properties['allowExternalIdentitiesToLeave']) { & $cmp 'External collaboration' 'Allow external users to remove themselves from your organization' $a.allowExternalIdentitiesToLeave $x.allowExternalIdentitiesToLeave 'Low' 'TS-GUEST-LEAVE' 'Guests that no longer need access can remove themselves (GDPR-friendly, keeps the guest list clean).' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AllowlistPolicyBlade' }
        if ($ctx.authzBeta -and $ctx.authzBeta.PSObject.Properties['allowUserConsentForRiskyApps']) { & $cmp 'Applications' 'Users can consent to risky apps' ([bool]$ctx.authzBeta.allowUserConsentForRiskyApps) $false 'Medium' 'TS-RISKY-CONSENT' 'Apps that Microsoft flags as risky should always need an admin to approve them.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/ConsentPoliciesMenuBlade/~/UserSettings' }
        & $cmp 'Users' 'Email-verified users can join the organisation' $a.allowEmailVerifiedUsersToJoinOrganization $x.allowEmailVerifiedUsersToJoinOrganization 'Medium' 'TS-EMAIL-JOIN' 'Prevents self-service joining via email verification.' $ent
        if ($a.PSObject.Properties['allowedToSignUpEmailBasedSubscriptions']) { & $cmp 'Users' 'Users can sign up for email-based subscriptions' ([bool]$a.allowedToSignUpEmailBasedSubscriptions) $false 'Low' 'TS-EMAIL-SUBS' 'Self-service sign-up creates unmanaged trial subscriptions and shadow IT under your tenant.' $ent }
        if ($d.PSObject.Properties['allowedToReadBitlockerKeysForOwnedDevice']) { & $cmp 'Devices' 'Users can recover the BitLocker key of their own devices' ([bool]$d.allowedToReadBitlockerKeysForOwnedDevice) $false 'Low' 'TS-BITLOCKER-SELF' 'A stolen account should not be able to unlock the encrypted disk of a stolen laptop; recovery goes through the helpdesk.' 'https://entra.microsoft.com/#view/Microsoft_AAD_Devices/DevicesMenuBlade/~/DeviceSettings/menuId~/null' }
        & $cmp 'Users' 'Legacy MSOnline PowerShell blocked' $a.blockMsolPowerShell $x.blockMsolPowerShell 'Low' 'TS-MSOL' 'The MSOnline module is deprecated and bypasses newer controls.' $ent
        $ids = @($a.permissionGrantPolicyIdsAssignedToDefaultUserRole)
        $cur = if ($ids -contains 'ManagePermissionGrantsForSelf.microsoft-user-default-legacy') { 'Users can consent to any app (legacy)' } elseif ($ids -contains $x.userConsentPolicy) { $x.userConsentPolicy } elseif ($ids.Count -eq 0) { 'Users cannot consent to apps' } else { $ids -join ', ' }
        $okConsent = ($ids -contains $x.userConsentPolicy) -or ($ids.Count -eq 0)
        & $add 'Applications' 'User consent to apps' $cur "$($x.userConsentPolicy) (or none)" $(if ($okConsent) { 'Compliant' } else { 'Drift' }) 'High' 'TS-CONSENT' 'Unrestricted user consent allows illicit consent grants.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/ConsentPoliciesMenuBlade/~/UserSettings'
        & $add 'Users' 'Self-service password reset allowed for users' $a.allowedToUseSSPR 'true' 'Info' '' 'TS-SSPR' 'Informational: SSPR scope is configured separately in Entra.' ''
    }
    if ($ctx.xfp -and $ctx.xfp.PSObject.Properties['selfServiceSignUp']) { & $cmp 'External collaboration' 'Enable guest self-service sign up via user flows' $ctx.xfp.selfServiceSignUp.isEnabled $x.guestSelfServiceSignUp 'Medium' 'TS-GUEST-SIGNUP' 'Self-service sign-up lets outsiders create guest accounts without an invitation.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AllowlistPolicyBlade' }
    # Intune enrollment restrictions (the default "All users" platform restriction): personally owned devices
    $enrCfg = @($ctx.enr | Where-Object { [string]$_.id -like '*_DefaultPlatformRestrictions' -or ([string]$_.'@odata.type' -like '*PlatformRestrictionsConfiguration' -and [int]$_.priority -eq 0) }) | Select-Object -First 1
    if ($enrCfg) {
        $pl = @('iosRestriction', 'androidRestriction', 'androidForWorkRestriction', 'macOSRestriction', 'windowsRestriction') | Where-Object { $enrCfg.PSObject.Properties[$_] -and $enrCfg.$_ }
        if ($pl) { $nb = @($pl | Where-Object { $enrCfg.$_.personalDeviceEnrollmentBlocked -eq $true }).Count
            $curE = if ($nb -eq @($pl).Count) { 'Block (all platforms)' } elseif ($nb -eq 0) { 'Allow (Microsoft default)' } else { 'Block on some platforms' }
            & $cmp 'Devices' 'Enrollment restrictions: personally owned devices (default All users restriction)' $curE 'Block (all platforms)' 'Low' 'TS-ENROLL-BYOD' 'Personal devices enrolled as corporate devices are harder to protect and wipe.' 'https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesEnrollmentMenuBlade/~/restrictions' }
    }
    # Enterprise applications > Application policies
    if ($ctx.appmp) { $regApp = @(Get-AsoTSettingRegistry | Where-Object { $_.appPolicy })
        foreach ($ra in $regApp) { $stA = Get-AsoAppPolicyEntryState $ctx.appmp $ra.appPolicy; & $add 'Applications' ([string]$ra.portal) $stA 'On' $(if ($stA -eq 'On') { 'Compliant' } else { 'Drift' }) 'Low' ([string]$ra.key) 'App management policies limit how apps and service principals get credentials, identifier URIs and sign-in audiences.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AppManagementPoliciesBlade' } }
    # PIM (Entra ID P2): what activating Global Administrator requires
    try {
        $pimPid = Get-AsoPimPolicyId $Tenant '62e90394-69f5-4237-9190-012177145e10'
        if ($pimPid) {
            $rc = Invoke-AsoGraph -Tenant $Tenant -Uri "/policies/roleManagementPolicies/$pimPid/rules/AuthenticationContext_EndUser_Assignment"
            $re = Invoke-AsoGraph -Tenant $Tenant -Uri "/policies/roleManagementPolicies/$pimPid/rules/Enablement_EndUser_Assignment"
            $curP = if ($rc.isEnabled -and $rc.claimValue) { "Microsoft Entra Conditional Access authentication context ($($rc.claimValue))" } elseif (@($re.enabledRules) -contains 'MultiFactorAuthentication') { 'Azure MFA' } else { 'None' }
            & $add 'Privileged access' 'PIM: on activation of Global Administrator, require' $curP 'Microsoft Entra Conditional Access authentication context' $(if ($curP -like 'Microsoft Entra Conditional Access*') { 'Compliant' } else { 'Drift' }) 'Medium' 'TS-PIM-AUTHCTX' 'An authentication context lets a Conditional Access policy demand phishing-resistant MFA (and more) exactly when the most powerful role is activated.' 'https://entra.microsoft.com/#view/Microsoft_Azure_PIMCommon/ResourceMenuBlade/~/roles/resourceId//resourceType/tenant/provider/aadroles'
        }
    } catch { $unavailable.Add("PIM role settings ($((Get-AsoStatusCode $_)))") }
    $c = $ctx.consent
    if ($c) { & $cmp 'Applications' 'Admin consent request workflow' $c.isEnabled $x.adminConsentWorkflow 'Medium' 'TS-CONSENT-WF' 'Without a workflow, users cannot request consent and admins get ad-hoc requests.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/ConsentPoliciesMenuBlade/~/AdminConsentSettings'
        & $add 'Applications' 'Admin consent reviewers configured' @($c.reviewers).Count '>= 1' $(if (@($c.reviewers).Count -ge 1 -or -not $c.isEnabled) { if ($c.isEnabled) { 'Compliant' } else { 'Info' } } else { 'Drift' }) 'Medium' 'TS-CONSENT-REV' 'A workflow with no reviewers goes nowhere.' '' }
    $sd = $ctx.sd
    if ($sd) {
        $caOn = @($ctx.ca | Where-Object state -eq 'enabled').Count
        $okSd = ([bool]$sd.isEnabled) -or ($caOn -ge 1)
        & $add 'Baseline protection' 'Security defaults or Conditional Access' "Security defaults: $(if ($sd.isEnabled) { 'on' } else { 'off' }); enforced CA policies: $caOn" 'Security defaults on, or at least one enforced Conditional Access policy' $(if ($okSd) { 'Compliant' } else { 'Drift' }) 'High' 'TS-SECDEF' 'A tenant with neither has no baseline MFA protection.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/EntraPoliciesMenuBlade/~/SecurityDefaults'
    }
    $dv = $ctx.dev
    if ($dv) {
        & $cmp 'Devices' 'MFA required to register / join devices' $dv.multiFactorAuthConfiguration $x.deviceMfa 'Medium' 'TS-DEVMFA' 'Protects device registration from stolen-password abuse.' 'https://entra.microsoft.com/#view/Microsoft_AAD_Devices/DevicesMenuBlade/~/DeviceSettings'
        if ($dv.localAdminPassword) { & $cmp 'Devices' 'Windows LAPS enabled for the tenant' $dv.localAdminPassword.isEnabled $x.localAdminPassword 'Medium' 'TS-LAPS' 'Unique, rotated local admin passwords.' 'https://entra.microsoft.com/#view/Microsoft_AAD_Devices/DevicesMenuBlade/~/DeviceSettings' }
        & $add 'Devices' 'Maximum devices per user' $dv.userDeviceQuota 'Info' 'Info' '' 'TS-QUOTA' '' ''
    }
    $xt = $ctx.xt
    if ($xt) {
        & $add 'External collaboration' 'Inbound B2B collaboration (default)' ([string]$xt.b2bCollaborationInbound.usersAndGroups.accessType) 'Info' 'Info' '' 'TS-XT-IN' 'Default cross-tenant inbound B2B access.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/CompanyRelationshipsMenuBlade/~/CrossTenantAccessSettings'
        & $add 'External collaboration' 'Accept MFA from other tenants' ([string]$xt.inboundTrust.isMfaAccepted) 'Info' 'Info' '' 'TS-XT-MFA' 'Trust of external MFA claims.' ''
    }
    $o = @($ctx.org) | Select-Object -First 1
    if ($o) {
        & $add 'Organisation' 'Tenant' "$($o.displayName) ($($o.tenantType))" 'Info' 'Info' '' 'TS-ORG' '' ''
        & $add 'Organisation' 'Directory synchronisation' $(if ($o.onPremisesSyncEnabled) { 'Hybrid (synced from AD)' } else { 'Cloud only' }) 'Info' 'Info' '' 'TS-SYNC' '' ''
        $tn = @($o.technicalNotificationMails | Where-Object { $_ }).Count
        & $add 'Organisation' 'Technical contact configured' $(if ($tn) { "$tn address(es)" } else { 'none' }) '>= 1' $(if ($tn) { 'Compliant' } else { 'Drift' }) 'Low' 'TS-TECHCONTACT' 'Microsoft sends service and security notices here.' 'https://admin.microsoft.com/Adminportal/Home#/Settings/Services/:/Settings/L1/Organization'
    }
    $pwNever = @($ctx.doms | Where-Object { $_.isVerified -and $_.passwordValidityPeriodInDays -ne $x.passwordValidityDays -and $null -ne $_.passwordValidityPeriodInDays })
    if ($ctx.doms.Count) { & $add 'Passwords' 'Password expiry (verified domains)' $(if ($pwNever.Count) { "$($pwNever.Count) domain(s) expire passwords" } else { 'never expire' }) 'never expire (with MFA)' $(if ($pwNever.Count) { 'Drift' } else { 'Compliant' }) 'Low' 'TS-PWEXP' 'Forced rotation weakens passwords; rely on MFA and breach detection (NIST 800-63B).' 'https://admin.microsoft.com/Adminportal/Home#/Settings/Security' ; & $add 'Organisation' 'Verified domains' @($ctx.doms | Where-Object isVerified).Count 'Info' 'Info' '' 'TS-DOMAINS' '' '' }
    $uni = $ctx.gs | Where-Object { $_.displayName -eq 'Group.Unified' } | Select-Object -First 1
    if ($uni) { $gv = @{}; foreach ($v in @($uni.values)) { $gv[$v.name] = $v.value }
        if ($gv.ContainsKey('AllowGuestsToBeGroupOwner')) { & $cmp 'Groups' 'Guests can own Microsoft 365 groups' ([System.Convert]::ToBoolean($gv['AllowGuestsToBeGroupOwner'])) $x.guestsCanOwnGroups 'Medium' 'TS-GUESTOWN' 'Guest-owned groups are ungovernable.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/GroupsManagementMenuBlade/~/General' }
        if ($gv.ContainsKey('EnableGroupCreation')) { & $add 'Groups' 'All users can create Microsoft 365 groups' $gv['EnableGroupCreation'] 'Info' 'Info' '' 'TS-GROUPCREATE' 'Informational.' '' } }
    $pw = $ctx.gs | Where-Object { $_.displayName -eq 'Password Rule Settings' } | Select-Object -First 1
    if ($pw) { $pv = @{}; foreach ($v in @($pw.values)) { $pv[$v.name] = $v.value }; & $add 'Passwords' 'Custom banned password list' $(if ($pv['EnableBannedPasswordCheck'] -eq 'True') { 'enabled' } else { 'disabled' }) 'enabled' $(if ($pv['EnableBannedPasswordCheck'] -eq 'True') { 'Compliant' } else { 'Drift' }) 'Low' 'TS-BANNED' 'Block company-specific weak passwords.' 'https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/PasswordProtection' }
    else { & $add 'Passwords' 'Password protection (custom banned list)' 'not configured (Microsoft global list only)' 'configured' 'Drift' 'Low' 'TS-BANNED' 'Add a tenant banned-password list.' 'https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/PasswordProtection' }
    $sp = $ctx.spo
    if ($sp) {
        $spl = 'https://admin.microsoft.com/sharepoint?page=sharing&modern=true'
        & $cmp 'SharePoint and OneDrive' 'External sharing level' ([string]$sp.sharingCapability) @($x.sharingCapability) 'Medium' 'TS-SPO-SHARING' 'Anyone links expose content without authentication.' $spl
        & $cmp 'SharePoint and OneDrive' 'External users can reshare' $sp.isResharingByExternalUsersEnabled $x.resharingByExternalUsers 'Medium' 'TS-SPO-RESHARE' 'Guests re-sharing content defeats owner control.' $spl
        & $cmp 'SharePoint and OneDrive' 'Legacy authentication protocols allowed' $sp.isLegacyAuthProtocolsEnabled $x.legacyAuthProtocols 'High' 'TS-SPO-LEGACY' 'Legacy auth cannot be protected by MFA.' $spl
        & $cmp 'SharePoint and OneDrive' 'Guest must sign in with the invited account' $sp.isRequireAcceptingUserToMatchInvitedUserEnabled $x.requireAcceptingUserToMatchInvitedUser 'Medium' 'TS-SPO-INVITEMATCH' 'Stops invitation links being redeemed by other accounts.' $spl
        if ($null -ne $sp.deletedUserPersonalSiteRetentionPeriodInDays) { $rd = [int]$sp.deletedUserPersonalSiteRetentionPeriodInDays; & $add 'SharePoint and OneDrive' 'Keep the OneDrive of deleted users' "$rd days" '365 days' $(if ($rd -ge 365) { 'Compliant' } else { 'Drift' }) 'Low' 'TS-SPO-ODRETAIN' 'Files of people who leave stay recoverable for a year (30 days is often too short for a handover or a legal request).' 'https://admin.microsoft.com/sharepoint?page=settings&modern=true' }
        if ($sp.idleSessionSignOut) { & $cmp 'SharePoint and OneDrive' 'Idle session sign-out on unmanaged devices' ([bool]$sp.idleSessionSignOut.isEnabled) $true 'Low' 'TS-SPO-IDLE' 'A browser left open on a shared or private computer is signed out after an hour of inactivity.' 'https://admin.microsoft.com/sharepoint?page=accessControl&modern=true' }
        & $add 'SharePoint and OneDrive' 'Sharing domain restriction' ([string]$sp.sharingDomainRestrictionMode) 'Info' 'Info' '' 'TS-SPO-DOMAINS' '' $spl
    }
    # --- sign-in methods (tenant authentication methods policy) ---
    $amp = $ctx.amp
    if ($amp) {
        $cfgs = @{}; foreach ($m in @($amp.authenticationMethodConfigurations)) { $cfgs[[string]$m.id] = [string]$m.state }
        $amLink = 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/AdminAuthMethods'
        if ($cfgs.ContainsKey('Fido2')) { & $cmp 'Sign-in methods' 'Passkeys (FIDO2) enabled' $cfgs['Fido2'] 'enabled' 'Medium' 'TS-FIDO2' 'Phishing-resistant sign-in for admins and high-risk users.' $amLink }
        if ($cfgs.ContainsKey('MicrosoftAuthenticator')) { & $cmp 'Sign-in methods' 'Microsoft Authenticator enabled' $cfgs['MicrosoftAuthenticator'] 'enabled' 'Medium' 'TS-AUTHENTICATOR' 'The recommended MFA method.' $amLink }
        $ma = @($amp.authenticationMethodConfigurations | Where-Object { [string]$_.id -eq 'MicrosoftAuthenticator' })[0]
        if ($ma -and [string]$ma.state -eq 'enabled' -and $ma.featureSettings) { $fa = [string]$ma.featureSettings.displayAppInformationRequiredState.state; $fl = [string]$ma.featureSettings.displayLocationInformationRequiredState.state; & $cmp 'Sign-in methods' 'Authenticator shows application name and location' $(if ($fa -eq 'enabled' -and $fl -eq 'enabled') { 'enabled' } elseif ($fa -eq 'disabled' -or $fl -eq 'disabled') { 'disabled' } else { 'default' }) 'enabled' 'Low' 'TS-AUTH-DISPLAY' 'Users see which app asks and where the sign-in comes from, so an MFA-fatigue attack from another country is easy to spot and deny.' $amLink }
        if ($cfgs.ContainsKey('SoftwareOath')) { & $cmp 'Sign-in methods' 'Third-party software OATH tokens disabled' $cfgs['SoftwareOath'] 'disabled' 'Low' 'TS-SOFTOATH' 'Third-party authenticator codes can be phished; Microsoft Authenticator (number matching) and passkeys are stronger.' $amLink }
        if ($cfgs.ContainsKey('Sms')) { & $cmp 'Sign-in methods' 'SMS sign-in disabled' $cfgs['Sms'] 'disabled' 'Low' 'TS-SMS' 'SMS is phishable and SIM-swappable.' $amLink }
        if ($cfgs.ContainsKey('TemporaryAccessPass')) { & $cmp 'Sign-in methods' 'Temporary Access Pass enabled' $cfgs['TemporaryAccessPass'] 'enabled' 'Low' 'TS-TAP' 'A time-limited pass lets new users and lost-device users register passkeys / Authenticator without a password.' $amLink }
        if ($amp.PSObject.Properties['systemCredentialPreferences'] -and $amp.systemCredentialPreferences) { & $cmp 'Sign-in methods' 'System-preferred multifactor authentication' ([string]$amp.systemCredentialPreferences.state) @('enabled', 'default') 'Low' 'TS-SYSPREF' 'Users are asked for their strongest registered method first instead of SMS or voice.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/AuthMethodsSettings' }
        $rc = if ($amp.PSObject.Properties['registrationEnforcement'] -and $amp.registrationEnforcement) { $amp.registrationEnforcement.authenticationMethodsRegistrationCampaign } else { $null }
        if ($rc) { & $cmp 'Sign-in methods' 'Registration campaign' ([string]$rc.state) 'enabled' 'Low' 'TS-REG-CAMPAIGN' 'Users who only have SMS / voice (or nothing) are asked at sign-in to set up Microsoft Authenticator.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/RegistrationCampaign' }
        if ($amp.PSObject.Properties['reportSuspiciousActivitySettings'] -and $amp.reportSuspiciousActivitySettings) { & $cmp 'Sign-in methods' 'Report suspicious activity' ([string]$amp.reportSuspiciousActivitySettings.state) 'enabled' 'Low' 'TS-REPORT-SUSP' 'Users who get an MFA prompt they did not start can report it; the account is marked high risk for Identity Protection.' 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/AuthMethodsSettings' }
        if ($cfgs.ContainsKey('Voice')) { & $cmp 'Sign-in methods' 'Voice call disabled' $cfgs['Voice'] 'disabled' 'Low' 'TS-VOICE' 'Voice calls are phishable.' $amLink }
    }
    if ($ctx.dm -and $ctx.dm.settings -and $null -ne $ctx.dm.settings.secureByDefault) { & $cmp 'Devices' 'Devices with no compliance policy assigned' $(if ($ctx.dm.settings.secureByDefault) { 'Not compliant' } else { 'Compliant' }) 'Not compliant' 'Medium' 'TS-INTUNE-NOPOLICY' 'Otherwise a device that no compliance policy targets counts as compliant and passes "require compliant device" in Conditional Access.' 'https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesComplianceMenu/~/complianceSettings' }
    # --- Intune automatic enrollment scope ---
    $intune = @($ctx.mdm | Where-Object { $_.id -eq '0000000a-0000-0000-c000-000000000000' -or $_.displayName -match 'Intune' }) | Select-Object -First 1
    if ($intune) { & $cmp 'Devices' 'Intune automatic enrollment (MDM user scope)' ([string]$intune.appliesTo) 'all' 'Medium' 'TS-MDM' 'Without automatic enrollment, devices stay unmanaged.' 'https://intune.microsoft.com/#view/Microsoft_Intune_Enrollment/EnrollmentMenu/~/windows' }
    # --- email authentication (SPF / DMARC / DKIM) for verified custom domains: public DNS lookups only ---
    $dnsOk = $true
    foreach ($dm in @($ctx.doms | Where-Object { $_.isVerified -and $_.id -notlike '*.onmicrosoft.com' } | Select-Object -First 10)) {
        $name = [string]$dm.id; $txt = Get-AsoDnsRecords $name 'TXT'; if ($null -eq $txt) { $dnsOk = $false; break }
        $spf = @($txt | Where-Object { $_ -match '^v=spf1' }) | Select-Object -First 1
        $spfOk = [bool]($spf -and $spf -match '[-~]all\s*$' -and $spf -match 'protection\.outlook\.com')
        & $add 'Email authentication' "SPF ($name)" $(if ($spf) { $spf } else { 'no SPF record' }) 'v=spf1 include:spf.protection.outlook.com -all' $(if ($spfOk) { 'Compliant' } else { 'Drift' }) 'Medium' 'TS-SPF' 'SPF tells receivers which servers may send for the domain.' ''
        $dmarc = @(Get-AsoDnsRecords "_dmarc.$name" 'TXT' | Where-Object { $_ -match '^v=DMARC1' }) | Select-Object -First 1
        $pol = if ($dmarc -match 'p=(\w+)') { $Matches[1] } else { '' }
        & $add 'Email authentication' "DMARC ($name)" $(if ($dmarc) { "policy p=$pol" } else { 'no DMARC record' }) 'p=quarantine or p=reject' $(if ($pol -in 'quarantine', 'reject') { 'Compliant' } else { 'Drift' }) 'Medium' 'TS-DMARC' 'DMARC stops spoofed mail from your domain.' ''
        $k1 = Get-AsoDnsRecords "selector1._domainkey.$name" 'CNAME'; $k2 = Get-AsoDnsRecords "selector2._domainkey.$name" 'CNAME'
        & $add 'Email authentication' "DKIM ($name)" $(if ($k1 -and $k2) { 'selector1 + selector2 published' } else { 'selectors missing' }) 'selector1 + selector2 CNAMEs' $(if ($k1 -and $k2) { 'Compliant' } else { 'Drift' }) 'Medium' 'TS-DKIM' 'DKIM signs outgoing mail.' ''
    }
    if (-not $dnsOk) { & $add 'Email authentication' 'SPF / DMARC / DKIM' 'DNS lookups are not available on this computer' 'Info' 'Info' '' 'TS-DNS' '' '' }
    $ea = @($ctx.ea | Where-Object { $_.accountEnabled -ne $false })
    & $add 'Emergency access' "Emergency access accounts ($($x.emergencyAccountPrefix)*)" "$($ea.Count) found" ">= $($x.minEmergencyAccounts)" $(if ($ea.Count -ge [int]$x.minEmergencyAccounts) { 'Compliant' } else { 'Drift' }) 'Medium' 'TS-BG' 'Break-glass accounts prevent lock-out. (Detected by the ALSO naming convention; other naming schemes need a manual check.)' 'https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/AllUsers'

    # Microsoft's own portal wording for every setting and value (never raw true/false, ids or API words)
    $regAll = @(Get-AsoTSettingRegistry)
    foreach ($r in $rows) {
        if (-not $r.Key) { continue }
        $rg = @($regAll | Where-Object { [string]$_.key -eq [string]$r.Key }) | Select-Object -First 1; if (-not $rg) { continue }
        if ($rg.portal) { $r.Setting = [string]$rg.portal }
        if ($r.Current -ne 'unavailable') { $r.Current = [string](Get-AsoTSettingLabel -Key ([string]$r.Key) -Current $r.Current -Registry $regAll) }
        $r.Expected = [string]$rg.options.recommended.label
    }
    foreach ($r in $rows) { foreach ($f in 'Current', 'Expected') { switch -Regex ([string]$r.$f) { '^(?i:true)$' { $r.$f = 'Yes' } '^(?i:false)$' { $r.$f = 'No' } } } }   # no raw true/false anywhere
    $scored = @($rows | Where-Object Status -in 'Compliant', 'Drift'); $drift = @($rows | Where-Object Status -eq 'Drift'); $hi = @($drift | Where-Object Severity -eq 'High')
    $pct = if ($scored.Count) { [math]::Round(100.0 * ($scored.Count - $drift.Count) / $scored.Count, 0) } else { $null }
    $res.Kpis.Add((New-AsoKpi 'compliancePct' 'Settings compliant' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 90) { 'ok' } elseif ($pct -ge 70) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'drift' 'Settings that drift from baseline' $drift.Count $(if ($drift.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'highDrift' 'High-risk drifts' $hi.Count $(if ($hi.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'checked' 'Settings checked' $rows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'scored' 'Scored settings' $scored.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'compliantCount' 'Compliant settings' ($scored.Count - $drift.Count) 'info'))
    foreach ($r in $drift) { $res.Findings.Add((New-AsoFinding -Severity $r.Severity -Title "Tenant setting: $($r.Setting)" -Detail "Current: $($r.Current) | Expected: $($r.Expected). $($r.Why)" -Count 1 -Key $r.Key -Recommendation 'See "How to fix" below.')) }
    if ($unavailable.Count) { $res.Notes.Add("Some settings could not be read (permissions or licence): $($unavailable -join '; '). Sign in again to consent to new read permissions."); if ($res.Status -eq 'Completed') { $res.Status = 'Partial' } }
    $order = @{ Drift = 0; Unavailable = 1; Compliant = 2; Info = 3 }
    $res.Tables.Add((New-AsoTable 'settings' 'Tenant-wide settings' @((New-AsoCol Area 'Area'), (New-AsoCol Setting 'Setting'), (New-AsoCol Status 'Status' badge), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Current 'Current'), (New-AsoCol Expected 'Expected'), (New-AsoCol Why 'Why it matters'), (New-AsoCol Link 'Portal')) `
            @($rows | Sort-Object @{e = { $order[$_.Status] } }, Area, Setting | Select-Object Area, Setting, Status, Severity, Current, Expected, Why, Link, Key)))
    $res
}
