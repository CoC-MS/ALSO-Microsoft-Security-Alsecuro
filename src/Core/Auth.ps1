# Interactive sign-in (OAuth2 auth-code + PKCE, loopback redirect, system browser).
# - No web server is exposed: a one-shot listener on 127.0.0.1 receives the sign-in redirect and closes.
# - Access tokens live only in memory. Refresh tokens of read-only Graph and Exchange/Purview sessions are, on Windows and when
#   'remember sign-ins' is on, saved encrypted with DPAPI for this Windows user (Save-AsoTokenCache), and so are the Azure sign-ins (Azure has no
#   read-only sign-in: that token can do what the signed-in account's Azure roles allow). Write sessions ('Enable changes') never are.
# - Supports direct customer sign-in and partner (GDAP) sign-in that reaches many customer tenants.

$script:AsoClients = @{
    Graph = '14d82eec-204b-4c2f-b7e8-296a70dab67e'   # Microsoft Graph Command Line Tools
    Arm   = '1950a258-227b-4e31-a9cf-717495945fc2'   # Azure PowerShell
    GraphWrite = '14d82eec-204b-4c2f-b7e8-296a70dab67e'   # same public client, separate session with WRITE scopes (clone / restore only)
}
function Get-AsoGraphScopeList([string]$Kind) {
    # With ALSecuro's own apps the sign-in asks for everything the app was registered with (.default): the customer approves ONCE.
    $own = if ($Kind -eq 'GraphWrite') { (Get-AsoAppId 'Enforce') } else { (Get-AsoAppId 'Assessment') }
    if ($own) { return @('https://graph.microsoft.com/.default') }   # only when entraApps.enabled = true
    $null
}
function Get-AsoClientId {
    <# Direct (normal) customer sign-ins: Microsoft's own public clients - Microsoft Graph Command Line Tools, Azure PowerShell, Exchange Online PowerShell -
       unless the own apps are switched on (entraApps.enabled). GDAP never comes here for its app: the partner sign-in, Grant access, partner Azure and
       Exchange / Purview of GDAP customers use the ALSecuro app only when the own apps are switched on (Get-AsoGdapAppId). #>
    param([string]$Kind)
    switch ($Kind) {
        'Graph' { $a = (Get-AsoAppId 'Assessment'); if ($a) { return $a }; return $script:AsoClients.Graph }
        'GraphWrite' { $a = (Get-AsoAppId 'Enforce'); if ($a) { return $a }; return $script:AsoClients.GraphWrite }
        'ArmWrite' { $x = (Get-AsoAppId 'Enforce'); if ($x -and (Get-AsoAppsVer) -ge 4) { return $x }; return $script:AsoClients.Arm }
        'Arm' { $x = (Get-AsoAppId 'Assessment'); if ($x -and (Get-AsoAppsVer) -ge 2) { return $x }; return $script:AsoClients.Arm }
        'Ipps' { $x = (Get-AsoAppId 'Assessment'); if ($x -and (Get-AsoAppsVer) -ge 7) { return $x }; return $script:AsoIppsClient }
        default { return $script:AsoClients[$Kind] }
    }
}
function Get-AsoWriteClientFor([string]$TenantId, [ValidateSet('GraphWrite', 'ArmWrite')][string]$Kind = 'GraphWrite') {
    <# The client 'Enable changes' signs in with. A GDAP customer uses the ALSecuro write app when the Settings switch 'ALSecuro apps for GDAP customers'
       is on and the app is registered (then the remembered read sign-in - another app with read permissions only - cannot make changes).
       Direct customers and everything else: as before (Get-AsoClientId). #>
    try {
        if ((Test-AsoGdapWriteApp) -and ($Kind -ne 'ArmWrite' -or (Get-AsoGdapAppsVer) -ge 4)) { $c = Get-AsoCustomer $TenantId; if ($c -and $c.Via -and [string]$c.Source -eq 'GDAP') { return (Get-AsoEnforceAppId) } }
    } catch { }
    Get-AsoClientId $Kind
}
# Write scopes are requested ONLY when the operator explicitly enables changes for a tenant.
$script:AsoWriteScopes = @(
    'Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess', 'Policy.ReadWrite.Authorization', 'Policy.ReadWrite.AuthenticationMethod', 'Policy.ReadWrite.ConsentRequest',
    'Application.Read.All', 'DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementApps.ReadWrite.All',
    'DeviceManagementServiceConfig.ReadWrite.All', 'Group.ReadWrite.All', 'Policy.ReadWrite.DeviceConfiguration', 'SharePointTenantSettings.ReadWrite.All',
    # restore / clone of the remaining tenant-wide settings (cross-tenant access, directory settings, application policies, authentication flows, Intune scope tags and device categories)
    'Policy.ReadWrite.CrossTenantAccess', 'Directory.ReadWrite.All', 'Policy.ReadWrite.ApplicationConfiguration', 'Policy.ReadWrite.AuthenticationFlows', 'DeviceManagementRBAC.ReadWrite.All', 'DeviceManagementManagedDevices.ReadWrite.All'
)

# Read-only scopes used by the assessments (least privilege). Stage-1 enforcement uses its own elevated sign-in.
$script:AsoGraphScopes = @(
    'Organization.Read.All', 'Directory.Read.All', 'User.Read.All', 'Group.Read.All', 'GroupMember.Read.All',
    'Application.Read.All', 'DelegatedPermissionGrant.Read.All',
    'RoleManagement.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.Read.Directory',
    'PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup',
    'AuditLog.Read.All', 'Reports.Read.All', 'UserAuthenticationMethod.Read.All',
    'Policy.Read.All', 'Sites.Read.All', 'Device.Read.All',
    'DeviceManagementManagedDevices.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementServiceConfig.Read.All',
    'SecurityAlert.Read.All', 'SecurityIncident.Read.All', 'SharePointTenantSettings.Read.All', 'SecurityEvents.Read.All', 'ThreatHunting.Read.All'
)
$script:AsoPartnerScopes = @('DelegatedAdminRelationship.Read.All', 'Organization.Read.All')

# ---- Permissions on demand: sign-in asks only for the base scopes; every section asks for what IT needs when it is first used. ----
$script:AsoBaseScopes = @('Organization.Read.All', 'Directory.Read.All')
$script:AsoSectionScopes = @{
    EnterpriseApps    = @('Application.Read.All', 'DelegatedPermissionGrant.Read.All')
    Roles             = @('User.Read.All', 'RoleManagement.Read.Directory', 'RoleManagementPolicy.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.Read.Directory', 'PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup', 'GroupMember.Read.All')
    AuthMethods       = @('User.Read.All', 'Reports.Read.All', 'AuditLog.Read.All', 'UserAuthenticationMethod.Read.All', 'Policy.Read.All', 'RoleManagement.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.Read.Directory', 'GroupMember.Read.All', 'PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup')   # who is an admin: read from the role assignments (active, eligible, via groups)
    InactiveUsers     = @('User.Read.All', 'AuditLog.Read.All', 'RoleManagement.Read.Directory')
    SitesGroups       = @('User.Read.All', 'Group.Read.All', 'GroupMember.Read.All', 'Sites.Read.All', 'Reports.Read.All')
    Devices           = @('Device.Read.All', 'DeviceManagementManagedDevices.Read.All')
    ConditionalAccess = @('Policy.Read.All', 'Application.Read.All', 'Group.Read.All')
    TenantSettings    = @('Policy.Read.All', 'Application.Read.All', 'RoleManagementPolicy.Read.Directory', 'SharePointTenantSettings.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All')
    Licensing         = @('User.Read.All')
    SecurityAlerts    = @('SecurityAlert.Read.All', 'SecurityIncident.Read.All')
    SecureScore       = @('SecurityEvents.Read.All')
    Vulnerabilities   = @('ThreatHunting.Read.All')
    UsersInventory    = @('User.Read.All', 'AuditLog.Read.All', 'Reports.Read.All', 'IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All', 'UserAuthenticationMethod.Read.All', 'RoleManagement.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.Read.Directory', 'GroupMember.Read.All', 'PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup')
    Guests            = @('User.Read.All', 'AuditLog.Read.All', 'GroupMember.Read.All', 'RoleManagement.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.Read.Directory', 'PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup')
    IntuneConfig      = @('DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementRBAC.Read.All', 'Group.Read.All', 'DeviceManagementScripts.Read.All')
    Exchange          = @('User.Read.All')   # Exchange itself is read with the Exchange / Purview sign-in
    Purview           = @('User.Read.All')   # read with the Purview sign-in
    Defender          = @('ThreatHunting.Read.All', 'DeviceManagementManagedDevices.Read.All')   # indicators: Defender for Endpoint API (ALSecuro apps v6)
    InvIntune         = @('DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementScripts.Read.All')
    InvConditionalAccess = @('Policy.Read.All', 'Application.Read.All')
    PurviewLabels     = @('InformationProtectionPolicy.Read', 'RecordsManagement.Read.All')
    PimPolicy         = @('RoleManagementPolicy.Read.Directory', 'Policy.Read.All')
    InvGroups         = @('Group.Read.All')
    InvUsers          = @('User.Read.All')
    InvApplications   = @('Application.Read.All')
    InvDevices        = @('Device.Read.All', 'DeviceManagementManagedDevices.Read.All')
    # policy compare / deploy preview (reads what is deployed)
    PolicyRead        = @('Policy.Read.All', 'Application.Read.All', 'Group.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementScripts.Read.All')
    DriftWatch        = @('Policy.Read.All', 'Application.Read.All', 'Group.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementServiceConfig.Read.All', 'SharePointTenantSettings.Read.All')
    # configuration backup / golden snapshot: everything Clone & Backup can read (tenant-wide settings, every Intune policy type, scope tags, device categories)
    BackupRead        = @('Policy.Read.All', 'Application.Read.All', 'Group.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementRBAC.Read.All', 'DeviceManagementManagedDevices.Read.All', 'SharePointTenantSettings.Read.All', 'RoleManagementPolicy.Read.Directory', 'DeviceManagementScripts.Read.All')
}
function Get-AsoAllReadScopes {
    <# Every READ-ONLY scope ALSecuro uses (all assessments, inventory, compare / preview). Asked ONCE at onboarding so no section interrupts the operator later. Never contains a write scope.
       THE single source of truth: onboarding (direct + GDAP), re-auth, "Update permissions", the own app registration and the permission page all use this list, so a scope added to
       $script:AsoSectionScopes is asked for everywhere automatically. #>
    param([switch]$IncludeRefused)
    $bad = Get-AsoBadScopes
    @($script:AsoBaseScopes + @($script:AsoSectionScopes.Values | ForEach-Object { $_ }) | Where-Object { $_ -and $_ -notlike '*ReadWrite*' -and ($IncludeRefused -or -not $bad[$_.ToLowerInvariant()]) } | Select-Object -Unique)
}
function Get-AsoAllWriteScopes {
    # every write scope any change type can ask for (own Enforce app registration / manifest)
    @(@($script:AsoWriteScopes) + @($script:AsoWriteScopeByType.Values | ForEach-Object { $_ }) | Where-Object { $_ } | Select-Object -Unique)
}
function Get-AsoAuthErrorHelp {
    <# Plain-language explanation of a Microsoft sign-in / consent error, with what to do about it. Returns '' when the error is not recognised. #>
    param([string]$Text)
    $t = [string]$Text
    if ($t -match 'cancelled|canceled|access_denied.*(declined|denied)|AADSTS65004') { return 'The permission request was cancelled or declined, so nothing was granted. Press Try again and choose Accept on the Microsoft screen.' }
    if ($t -match 'Timed out') { return 'No sign-in was completed in the browser window in time. Press Try again and finish the Microsoft sign-in.' }
    if ($t -match 'AADSTS90094|AADSTS65001.*admin|admin(istrator)? (has to|must|needs to) (grant|approve|consent)|need admin approval') { return 'Microsoft needs an ADMINISTRATOR of this customer to approve these permissions (the customer does not allow users to consent). Sign in with a Global Administrator (or Privileged Role / Cloud Application Administrator) of the customer and accept.' }
    if ($t -match 'AADSTS65001|consent_required') { return 'The permissions have not been approved for this customer yet. Sign in again and accept the Microsoft permission screen (an admin of the customer may be needed).' }
    if ($t -match 'AADSTS650052') { $svc = ''; if ($t -match "service '([0-9a-f-]{36})'\(([^)]+)\)") { $svc = " ($($Matches[2]))" }; return "The app asks for a Microsoft service$svc that this tenant does not have (no service principal for it) - this is a setting of the app's permission list, not a deleted app. Customer sign-ins use Microsoft's apps; if this appears for the ALSecuro app, update the ALSecuro apps (Security info) and sign in again." }
    if ($t -match 'AADSTS700016|AADSTS50020|application .* not found|service principal') { return 'The sign-in app (ALSecuro or Microsoft Graph Command Line Tools) enterprise app is missing in this customer tenant - for example it was deleted. Use Re-authenticate with an admin account and accept the permission screen - Microsoft re-creates it.' }
    if ($t -match 'AADSTS70000\b|AADSTS70008\b|AADSTS50173|AADSTS700082') { return 'The remembered sign-in can no longer be renewed: it was revoked, has expired, or the app it belongs to was removed from this customer. Use Re-authenticate.' }
    if ($t -match 'AADSTS50105|AADSTS53003|AADSTS530003|blocked by (a )?Conditional Access|AADSTS50158|AADSTS50097') { return 'A Conditional Access policy of the customer blocked this sign-in (for example it needs a compliant device or a trusted location). Sign in from a device / location the policy allows, or ask the customer admin.' }
    if ($t -match 'AADSTS50076|AADSTS50079|AADSTS50072') { return 'The customer requires multi-factor authentication for this account. Complete the MFA prompt in the browser window and try again.' }
    if ($t -match 'AADSTS50126|AADSTS50034|AADSTS90072|AADSTS50020') { return 'This account is not allowed in the customer tenant. Sign in with an administrator account of that tenant (or a GDAP partner account).' }
    if ($t -match 'AADSTS7000218|AADSTS50194|AADSTS700025') { return 'The sign-in client is not accepted by this tenant. Use the standard sign-in (Microsoft Graph Command Line Tools) or register the ALSecuro apps in Settings.' }
    ''
}
# Write permissions per kind of policy: asked only when that kind is actually deployed, changed or undone.
$script:AsoWriteScopeByType = @{
    ConditionalAccessPolicy   = @('Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess', 'Application.Read.All', 'Group.ReadWrite.All')
    NamedLocation             = @('Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess')
    AuthorizationPolicy       = @('Policy.Read.All', 'Policy.ReadWrite.Authorization')
    AuthorizationPolicyBeta   = @('Policy.Read.All', 'Policy.ReadWrite.Authorization')
    AuthMethodConfig          = @('Policy.Read.All', 'Policy.ReadWrite.AuthenticationMethod')
    AdminConsentRequestPolicy = @('Policy.Read.All', 'Policy.ReadWrite.ConsentRequest')
    IntuneCompliancePolicy    = @('DeviceManagementConfiguration.ReadWrite.All', 'Group.ReadWrite.All')
    IntuneSettingsCatalog     = @('DeviceManagementConfiguration.ReadWrite.All', 'Group.ReadWrite.All')
    IntuneDeviceConfiguration = @('DeviceManagementConfiguration.ReadWrite.All', 'Group.ReadWrite.All')
    AppProtectionIos          = @('DeviceManagementApps.ReadWrite.All', 'Group.ReadWrite.All')
    AppProtectionAndroid      = @('DeviceManagementApps.ReadWrite.All', 'Group.ReadWrite.All')
    AppProtection             = @('DeviceManagementApps.ReadWrite.All', 'Group.ReadWrite.All')
    BuiltInApp                = @('DeviceManagementApps.ReadWrite.All')
    IntuneComplianceV2        = @('DeviceManagementConfiguration.ReadWrite.All', 'Group.ReadWrite.All')
    AutopilotProfile          = @('DeviceManagementServiceConfig.ReadWrite.All')
    EnrollmentConfiguration   = @('DeviceManagementServiceConfig.ReadWrite.All')
    NotificationTemplate      = @('DeviceManagementServiceConfig.ReadWrite.All')
    PlatformScript            = @('DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementScripts.ReadWrite.All')
    HealthScript              = @('DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementScripts.ReadWrite.All')
    DriverUpdateProfile       = @('DeviceManagementConfiguration.ReadWrite.All')
    UpdateRing                = @('DeviceManagementConfiguration.ReadWrite.All')
    Group                     = @('Group.ReadWrite.All', 'AdministrativeUnit.ReadWrite.All')
    AdministrativeUnit        = @('AdministrativeUnit.ReadWrite.All')
    RoleAssignableGroup       = @('Group.ReadWrite.All', 'AdministrativeUnit.ReadWrite.All', 'RoleManagement.ReadWrite.Directory')   # Delete window only: Microsoft documents RoleManagement.ReadWrite.Directory for deleting a role-assignable group
    User                      = @('User.ReadWrite.All', 'AdministrativeUnit.ReadWrite.All')
    Application               = @('Application.ReadWrite.All')
    ServicePrincipal          = @('Application.ReadWrite.All')
    Device                    = @('Device.ReadWrite.All')
    ManagedDevice             = @('DeviceManagementManagedDevices.ReadWrite.All')
    IntuneGroupPolicy         = @('DeviceManagementConfiguration.ReadWrite.All')
    AdmxUpload                = @('DeviceManagementConfiguration.ReadWrite.All')
    CollaborationRestrictions = @('Policy.Read.All', 'Policy.ReadWrite.Authorization', 'Policy.ReadWrite.ApplicationConfiguration')
    IntuneIntent              = @('DeviceManagementConfiguration.ReadWrite.All')
    AppProtectionWindows      = @('DeviceManagementApps.ReadWrite.All')
    AppConfigManaged          = @('DeviceManagementApps.ReadWrite.All')
    MacScript                 = @('DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementScripts.ReadWrite.All')
    FeatureUpdateProfile      = @('DeviceManagementConfiguration.ReadWrite.All')
    QualityUpdateProfile      = @('DeviceManagementConfiguration.ReadWrite.All')
    AssignmentFilter          = @('DeviceManagementConfiguration.ReadWrite.All')
    AuthStrength              = @('Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess')
    AuthenticationContext     = @('Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess')
    SharePointSettings        = @('SharePointTenantSettings.ReadWrite.All')
    DeviceRegistration        = @('Policy.Read.All', 'Policy.ReadWrite.DeviceConfiguration')
    SecurityDefaults          = @('Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess')
    BreakGlassUser            = @('User.ReadWrite.All', 'AdministrativeUnit.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'RoleManagement.ReadWrite.Directory')
    BreakGlassGroup           = @('Group.ReadWrite.All', 'AdministrativeUnit.ReadWrite.All', 'GroupMember.ReadWrite.All', 'User.ReadWrite.All', 'RoleManagement.ReadWrite.Directory')
    BreakGlassRole            = @('RoleManagement.ReadWrite.Directory')
    BreakGlassMember          = @('GroupMember.ReadWrite.All')
    AgentLifecycle            = @('LifecyclePolicies-AgentId.ReadWrite.All')
    EnrollmentRestrictions    = @('DeviceManagementServiceConfig.ReadWrite.All')
    PimRoleSettings           = @('RoleManagementPolicy.ReadWrite.Directory', 'Policy.Read.All')
    PimPolicy                 = @('RoleManagementPolicy.ReadWrite.Directory', 'Policy.Read.All')
    AppManagementPolicy       = @('Policy.Read.All', 'Policy.ReadWrite.ApplicationConfiguration')
    AuthFlowsPolicy           = @('Policy.Read.All', 'Policy.ReadWrite.AuthenticationFlows')
    AuthMethodsPolicyRoot     = @('Policy.Read.All', 'Policy.ReadWrite.AuthenticationMethod')
    CrossTenantDefault        = @('Policy.Read.All', 'Policy.ReadWrite.CrossTenantAccess')
    CrossTenantPartner        = @('Policy.Read.All', 'Policy.ReadWrite.CrossTenantAccess')
    DirectorySetting          = @('Directory.ReadWrite.All')
    IntuneTenantSettings      = @('DeviceManagementServiceConfig.ReadWrite.All', 'DeviceManagementConfiguration.ReadWrite.All')
    EnrollmentDeviceLimit     = @('DeviceManagementServiceConfig.ReadWrite.All')
    EnrollmentWhfb            = @('DeviceManagementServiceConfig.ReadWrite.All')
    EnrollmentEspDefault      = @('DeviceManagementServiceConfig.ReadWrite.All')
    RoleScopeTag              = @('DeviceManagementRBAC.ReadWrite.All')
    DeviceCategory            = @('DeviceManagementManagedDevices.ReadWrite.All')
    TermsAndConditions        = @('DeviceManagementServiceConfig.ReadWrite.All')
    AppConfigMam              = @('DeviceManagementApps.ReadWrite.All')
    TenantSetting             = @('Policy.Read.All', 'Policy.ReadWrite.Authorization', 'Policy.ReadWrite.AuthenticationMethod', 'Policy.ReadWrite.ConsentRequest', 'Policy.ReadWrite.DeviceConfiguration', 'Policy.ReadWrite.ConditionalAccess', 'SharePointTenantSettings.ReadWrite.All', 'LifecyclePolicies-AgentId.ReadWrite.All')
}
function Get-AsoWriteTypeForPath([string]$Path) {
    switch -Wildcard ($Path) { '*lifecyclePolicies*' { 'AgentLifecycle' } '*authorizationPolicy*' { 'AuthorizationPolicy' } '*authenticationMethods*' { 'AuthMethodConfig' } '*adminConsentRequest*' { 'AdminConsentRequestPolicy' } '*deviceRegistration*' { 'DeviceRegistration' } '*SecurityDefaults*' { 'SecurityDefaults' } '/admin/sharepoint*' { 'SharePointSettings' } '*defaultAppManagementPolicy*' { 'AppManagementPolicy' } '*authenticationFlowsPolicy*' { 'AuthFlowsPolicy' } '*deviceEnrollmentConfigurations*' { 'EnrollmentConfiguration' } '*groupSettings*' { 'DirectorySetting' } '/deviceManagement' { 'IntuneTenantSettings' } default { 'TenantSetting' } }
}
function Get-AsoReadScopesFor([string[]]$Sections) { @($script:AsoBaseScopes + ($Sections | ForEach-Object { $script:AsoSectionScopes[$_] }) | Where-Object { $_ -and -not (Get-AsoBadScopes)[$_.ToLowerInvariant()] } | Select-Object -Unique) }
function Get-AsoWriteScopesFor([string[]]$Types) {
    $l = @(); $unknown = $false
    if (@($Types | Where-Object { $_ }).Count -and -not @($Types | Where-Object { $_ -and $_ -notmatch '^(Exo|Mde|Pv)' }).Count) { return @() }   # only Exchange / Purview / Defender for Endpoint: their own sign-in, no Graph write permission
    $Types = @($Types | Where-Object { $_ -notmatch '^(Exo|Mde|Pv)' })
    foreach ($t in @($Types | Where-Object { $_ })) { $m = $script:AsoWriteScopeByType[[string]$t]; if ($m) { $l += $m } else { $unknown = $true } }
    # a type this table does not know (for example a new package folder): ask for the Intune write set as well, so nothing fails with 403
    if (-not @($Types | Where-Object { $_ }).Count) { return @($script:AsoWriteScopes) }
    if ($unknown -or -not $l.Count) { $l += @('DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementApps.ReadWrite.All', 'DeviceManagementServiceConfig.ReadWrite.All', 'Group.ReadWrite.All') }
    $l = @($l | Select-Object -Unique)
    @($l | Select-Object -Unique)
}
function Get-AsoGrantedScopes {
    <# Scopes this tenant's sign-in already has (decoded from the access token). $null = could not be determined. #>
    param([Parameter(Mandatory)]$Tenant, [ValidateSet('graph', 'graphwrite')][string]$Resource = 'graph')
    if ($script:AsoHttpHandler) { return @('*') }
    # a failing token request is not repeated for every section / every poll (each try can take long): remembered for 2 minutes
    if (-not $script:AsoTokFail) { $script:AsoTokFail = @{} }; $fk = "$($Tenant.TenantId)|$Resource"
    if ($script:AsoTokFail[$fk] -and ((Get-Date) - $script:AsoTokFail[$fk]).TotalMinutes -lt 2) { return $null }
    try { $tok = Get-AsoToken -Tenant $Tenant -Resource $Resource } catch { if ([string]$_.Exception.Message -notmatch '^(NotSignedIn|NeedsReauth)') { $script:AsoTokFail[$fk] = Get-Date }; return $null }   # 'not signed in' answers at once and must not hide the result of the sign-in that follows
    $script:AsoTokFail.Remove($fk)
    $c = ConvertFrom-AsoJwt $tok; if (-not $c -or -not $c.scp) { return $null }
    $out = @(([string]$c.scp) -split ' ' | Where-Object { $_ })
    # the scopes Microsoft reported at sign-in are remembered on the session: a harmless difference in the token claim must not trigger another prompt
    try { $sk = if ($Resource -eq 'graphwrite') { 'GraphWrite' } else { 'Graph' }; $sess = (Get-AsoAuthState).Sessions["$sk|$(([string]$Tenant.TenantId).ToLowerInvariant())"]; if ($sess -and $sess.Scopes) { $out = @($out + @($sess.Scopes) | Select-Object -Unique) } } catch { }
    $out
}
function Get-AsoMissingScopes {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string[]]$Needed, [ValidateSet('graph', 'graphwrite')][string]$Resource = 'graph')
    $g = Get-AsoGrantedScopes -Tenant $Tenant -Resource $Resource
    if ($null -eq $g) { return @() }     # cannot tell: do not nag, the call itself reports a 403
    if ($g -contains '*') { return @() }
    $have = @($g | ForEach-Object { $_.ToLowerInvariant() })
    @($Needed | Where-Object { $_.ToLowerInvariant() -notin $have -and -not ($_ -like '*.Read.*' -and ($_ -replace '\.Read\.', '.ReadWrite.').ToLowerInvariant() -in $have) })
}

function New-AsoAuthState {
    [hashtable]::Synchronized(@{
            Sessions = [hashtable]::Synchronized(@{})   # "<client>|<tenantKey>" -> @{ RefreshToken; Account; HomeTenantId }
            Tokens   = [hashtable]::Synchronized(@{})   # "<client>|<tenantId>|<resource>" -> @{ AccessToken; Expires }
            NeedsReauth = [hashtable]::Synchronized(@{}) # session key -> reason (refresh token rejected / expired)
            CancelSignIn = $false                        # set by the UI (Cancel) to stop a browser sign-in that is waiting
            NeedsConsent = [hashtable]::Synchronized(@{}) # customer tenant id -> reason (the ALSecuro app is not approved in that tenant yet)
            BadScopes = [hashtable]::Synchronized(@{})    # scope (lower case) -> $true: Microsoft refused it as invalid; never asked again
        })
}
function Set-AsoAuthState($State) { $script:AsoAuthState = $State }
function Get-AsoAuthState { if (-not $script:AsoAuthState) { $script:AsoAuthState = New-AsoAuthState }; $script:AsoAuthState }
function ConvertTo-AsoScopeNames([string]$Scope) {
    <# token 'scope' text -> plain permission names (Microsoft may return them with or without the resource prefix) #>
    @($Scope -split ' ' | ForEach-Object { $_ -replace '^https://graph\.microsoft\.com/', '' } | Where-Object { $_ -and $_ -notin 'openid', 'profile', 'offline_access', 'email', '.default' })
}
function Get-AsoRefreshLocks { $s = Get-AsoAuthState; if (-not $s.ContainsKey('RefreshLocks') -or $null -eq $s.RefreshLocks) { $s.RefreshLocks = [hashtable]::Synchronized(@{}) }; $s.RefreshLocks }
function Use-AsoRefreshLock([string]$RefreshLockName, [scriptblock]$RefreshLockScript) {
    <# Runs the script block while holding the per-key renewal lock (shared by every job through the auth state); returns its output.
       Parameter and variable names are unusual on purpose: the script block sees this function's variables, so a '$Key' here hid the caller's '$key'
       (PowerShell names are case-insensitive) and every Purview renewal looked for the wrong sign-in. #>
    $refLocks = Get-AsoRefreshLocks; $refLk = $refLocks[$RefreshLockName]
    if (-not $refLk) { [System.Threading.Monitor]::Enter($refLocks.SyncRoot); try { $refLk = $refLocks[$RefreshLockName]; if (-not $refLk) { $refLk = New-Object object; $refLocks[$RefreshLockName] = $refLk } } finally { [System.Threading.Monitor]::Exit($refLocks.SyncRoot) } }
    $refTaken = $false
    try { [System.Threading.Monitor]::Enter($refLk, [ref]$refTaken); & $RefreshLockScript } finally { if ($refTaken) { [System.Threading.Monitor]::Exit($refLk) } }
}
function Get-AsoBlocked { $s = Get-AsoAuthState; if (-not $s.ContainsKey('Blocked') -or $null -eq $s.Blocked) { $s.Blocked = [hashtable]::Synchronized(@{}) }; $s.Blocked }
function Test-AsoTenantBlocked($Tenant, [int]$Minutes = 30) {
    <# a customer refused the partner sign-in (MFA / Conditional Access of the customer): background polls leave it alone for a while instead of retrying every 90 s #>
    $b = (Get-AsoBlocked)[([string]$Tenant.TenantId).ToLowerInvariant()]
    [bool]($b -and ((Get-Date) - $b.Since).TotalMinutes -lt $Minutes)
}
function Get-AsoBadScopes { $s = Get-AsoAuthState; if (-not $s.ContainsKey('BadScopes') -or $null -eq $s.BadScopes) { $s.BadScopes = [hashtable]::Synchronized(@{}) }; $s.BadScopes }

function ConvertFrom-AsoJwt([string]$Jwt) {
    try {
        $p = $Jwt.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
    } catch { $null }
}

function Get-AsoAuthorizeScopeString {
    <# Scopes for the authorize URL: Microsoft Graph scopes are written short (unprefixed = Graph on the v2 endpoint), de-duplicated, and a Read scope is dropped when its ReadWrite twin is requested. #>
    param([string[]]$Scopes)
    $seen = New-Object System.Collections.Generic.List[string]
    foreach ($x in @($Scopes | Where-Object { $_ })) {
        $n = if ($x -like 'https://graph.microsoft.com/*' -and $x -notlike '*/.default') { $x.Substring('https://graph.microsoft.com/'.Length) } else { $x }
        if (-not ($seen | Where-Object { $_ -ieq $n })) { $seen.Add($n) }
    }
    $rw = @($seen | Where-Object { $_ -like '*.ReadWrite.*' })
    $out = @($seen | Where-Object { $n = $_; -not ($n -like '*.Read.*' -and @($rw | Where-Object { $_ -ieq ($n -replace '\.Read\.', '.ReadWrite.') }).Count) })
    (@($out) + 'offline_access' + 'openid' + 'profile') -join ' '
}
# ---- one browser tab for a chain of sign-in steps: the page of a finished step asks ALSecuro's loopback listener where to go next (/aso-next) ----
$script:AsoTab = $null
function Get-AsoTabPollScript {
    "<script>(function(){var n=0;function p(){n++;fetch('/aso-next',{cache:'no-store'}).then(function(r){return r.json();}).then(function(j){if(j&&j.url){location.replace(j.url);return;}if(j&&j.html){document.querySelector('.c').innerHTML=j.html;return;}setTimeout(p,700);}).catch(function(){if(n<400){setTimeout(p,1500);}});}setTimeout(p,400);})();</script>"
}
function Send-AsoTabJson($Ctx, $Obj) {
    try {
        $b = [Text.Encoding]::UTF8.GetBytes(($Obj | ConvertTo-Json -Compress))
        $Ctx.Response.StatusCode = 200; $Ctx.Response.ContentType = 'application/json; charset=utf-8'; $Ctx.Response.Headers['Cache-Control'] = 'no-store'
        $Ctx.Response.ContentLength64 = $b.Length; $Ctx.Response.OutputStream.Write($b, 0, $b.Length); $Ctx.Response.Close()
    } catch { }
}
function Close-AsoBrowserTab {
    <# Ends a kept sign-in tab: the page shows the final summary card (a list of what was connected), then the loopback listener stops. Never throws. #>
    param([string]$Title = 'Sign-in complete', [object[]]$Lines = @(), [string]$Text = 'Go back to ALSecuro: your customers and their status are on the Customers page.')
    $t = $script:AsoTab; $script:AsoTab = $null
    if (-not $t -or -not $t.Listener) { return }
    $enc = { param($x) [Net.WebUtility]::HtmlEncode([string]$x) }
    $li = (@($Lines) | ForEach-Object { "<li style='margin:4px 0'>$(if ($_.Ok) { '<b style=""color:#107c10"">&#10003;</b>' } else { '<b style=""color:#c19c00"">&ndash;</b>' }) $(& $enc $_.Name)$(if ($_.Why) { "<br><span class=m>$(& $enc $_.Why)</span>" })</li>" }) -join ''
    $html = "<div class=ic>&#10003;</div><h1>$(& $enc $Title)</h1>$(if ($li) { "<ul style='text-align:left;list-style:none;padding:0;margin:12px auto;max-width:440px'>$li</ul>" })<p>$(& $enc $Text)</p><p class=m>You can close this tab.</p>"
    try {
        # the page polls every ~0.7 s: answer it (and anything else it asks) for a few seconds, then stop
        $until = (Get-Date).AddSeconds(6); $answered = $false
        while ((Get-Date) -lt $until -and -not $answered) {
            $task = $t.Listener.GetContextAsync()
            if (-not $task.Wait(2500)) { break }
            $ctx = $task.Result
            if ($ctx.Request.Url.AbsolutePath -eq '/aso-next') { Send-AsoTabJson $ctx @{ html = $html }; $answered = $true }
            else { try { $ctx.Response.StatusCode = 404; $ctx.Response.Close() } catch { } }
        }
    } catch { }
    finally { try { $t.Listener.Stop(); $t.Listener.Close() } catch { } }
}
function Get-AsoSignInWait {
    <# The interactive sign-in currently waiting for the browser (url of its local start page, step, since), or $null. Read by GET state. #>
    $w = (Get-AsoAuthState).SignInWait; if (-not $w) { return $null }
    if (((Get-Date) - [datetime]$w.since).TotalSeconds -gt ([int]$w.timeoutSec + 30)) { return $null }   # a crashed job never leaves a stale link behind
    [pscustomobject]@{ url = [string]$w.url; step = [string]$w.step; since = [string]$w.since }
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
        [string]$Prompt = 'select_account',
        [int]$TimeoutSeconds = 300,
        [string]$StepTitle = 'Sign-in complete',    # shown on the page the browser lands on after the sign-in
        [string]$StepText = 'You can close this tab and go back to ALSecuro. Your customers and their status are on the Customers page.',
        [switch]$RedirectNoSlash,                    # clients registered with 'http://localhost' (no path), e.g. the Exchange / Security & Compliance PowerShell client
        [switch]$HoldTab,                            # keep the browser tab on ALSecuro's page afterwards: the next step (-UseTab) continues in the SAME tab (one tab for the whole customer sign-in)
        [switch]$UseTab,                             # continue in the tab kept by -HoldTab instead of opening a new one (falls back to a new tab when none is kept)
        [string[]]$ConsentScopes = @()               # permissions of ANOTHER Microsoft API approved on the same Microsoft screen (authorize only - the token is for -Scopes):
                                                     # e.g. Defender for Endpoint reading, so onboarding shows ONE consent screen instead of a second one later
    )
    $b64 = { param([byte[]]$b) [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rand = { param($n) $x = New-Object byte[] $n; $rng.GetBytes($x); & $b64 $x }
    $verifier = & $rand 48
    $challenge = & $b64 ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier)))
    $state = & $rand 16
    $held = $null; if ($UseTab -and $script:AsoTab -and $script:AsoTab.Listener -and $script:AsoTab.Listener.IsListening) { $held = $script:AsoTab }
    $port = if ($held) { $held.Port } else { Get-Random -Minimum 49200 -Maximum 65000 }
    $listenPrefix = "http://localhost:$port/"; $redirect = if ($RedirectNoSlash) { "http://localhost:$port" } else { $listenPrefix }
    $scope = Get-AsoAuthorizeScopeString $Scopes
    $authScope = (@($scope) + @($ConsentScopes | Where-Object { $_ })) -join ' '   # Microsoft records consent for every API named here; the code is redeemed for $scope only
    $q = "client_id=$ClientId&response_type=code&response_mode=query&redirect_uri=$([uri]::EscapeDataString($redirect))" +
        "&scope=$([uri]::EscapeDataString($authScope))&state=$state&code_challenge=$challenge&code_challenge_method=S256"
    if ($Prompt) { $q += "&prompt=$Prompt" }
    if ($LoginHint) { $q += "&login_hint=$([uri]::EscapeDataString($LoginHint))" }
    $authUrl = "https://login.microsoftonline.com/$Authority/oauth2/v2.0/authorize?$q"
    # a long address (many permissions) is never cut by Windows: the browser opens a short local address that forwards to Microsoft
    $openUrl = if ($authUrl.Length -gt 1900) { "$($listenPrefix)aso-start" } else { $authUrl }
    if ($authUrl.Length -gt 16000) { throw "Too many permissions were requested at once ($(@($scope -split ' ').Count) scopes, address length $($authUrl.Length)). Run the steps one after the other." }

    $AsoCancelState = Get-AsoAuthState; $AsoCancelState.CancelSignIn = $false
    if (Get-Command Send-AsoMessage -ErrorAction SilentlyContinue) { Send-AsoMessage 'Waiting for you to sign in in the browser window (press Cancel to stop)...' }
    if ($held) { $listener = $held.Listener; $script:AsoTab = $null }
    else {
        if ($script:AsoTab) { Close-AsoBrowserTab }
        $listener = New-Object Net.HttpListener
        $listener.Prefixes.Add($listenPrefix)
        $listener.Start()
    }
    $keep = $false
    # an interactive step tells the GUI where its page is: if the tab did not open, was closed or is hidden, the operator opens it again instead of waiting for the time-out
    if (-not $held -and $Prompt -ne 'none') { $AsoCancelState.SignInWait = @{ url = "$($listenPrefix)aso-start"; step = $StepTitle; since = (Get-Date).ToUniversalTime().ToString('o'); timeoutSec = $TimeoutSeconds } }
    try {
        if (-not $held) { if ($env:OS -like '*Windows*' -or $IsWindows) { Start-Process $openUrl } elseif ($IsMacOS) { & open $openUrl } else { & xdg-open $openUrl } }
        else { Write-AsoLog "Sign-in step '$StepTitle' continues in the same browser tab" 'DEBUG' }
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $resp = $null; $tokRes = $null; $exErr = ''
        while (-not $resp -and (Get-Date) -lt $deadline) {
            $task = $listener.GetContextAsync()
            while (-not $task.Wait(500)) { if ((Get-Date) -gt $deadline -or $AsoCancelState.CancelSignIn) { break } }
            if ($AsoCancelState.CancelSignIn) { throw 'Sign-in cancelled.' }
            if (-not $task.IsCompleted) { break }
            $ctx = $task.Result
            if ($ctx.Request.Url.AbsolutePath -eq '/aso-start') { $ctx.Response.StatusCode = 302; $ctx.Response.RedirectLocation = $authUrl; $ctx.Response.Close(); continue }
            if ($ctx.Request.Url.AbsolutePath -eq '/aso-next') { Send-AsoTabJson $ctx @{ url = $authUrl }; continue }   # the kept tab asks where to go next: this step's Microsoft address
            $qs = $ctx.Request.QueryString
            if (($qs['code'] -or $qs['error']) -and [string]$qs['state'] -ne $state) {
                # not the answer to THIS sign-in (another local program or web page calling the loopback port, or a stale tab):
                # ignore it and keep waiting - it must neither cancel the sign-in nor change which permissions are asked for
                Write-AsoLog "Sign-in step '$StepTitle': ignored a loopback request without the matching state" 'WARN'
                try { $ctx.Response.StatusCode = 400; $ctx.Response.Close() } catch { }
                continue
            }
            if ($qs['error']) { Write-AsoLog "Sign-in step '$StepTitle': Microsoft answered $([string]$qs['error']) - $(Get-AsoAadstsShort ([string]$qs['error_description']))" 'DEBUG' }
            $ok = [bool]$qs['code']
            $isAuth = $ok -or $qs['error']
            $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
            # Redeem the code BEFORE answering the browser: the page must only say 'complete' when the token was really issued
            if ($ok -and [string]$qs['state'] -eq $state) {
                $ProgressPreference = 'SilentlyContinue'
                try {
                    $tokRes = Invoke-RestMethod -TimeoutSec 30 -Method Post -Uri "https://login.microsoftonline.com/$Authority/oauth2/v2.0/token" -Body @{
                        client_id = $ClientId; grant_type = 'authorization_code'; code = [string]$qs['code']; redirect_uri = $redirect; code_verifier = $verifier; scope = $scope }
                } catch {
                    $exErr = ''; try { $exErr = [string]$_.ErrorDetails.Message } catch { }; if (-not $exErr) { $exErr = [string]$_.Exception.Message }; if (-not $exErr) { $exErr = 'token request failed' }
                }
            }
            $card = if (-not $isAuth) { '' } elseif ($ok -and $tokRes) { "<div class=ic>&#10003;</div><h1>$(& $enc $StepTitle)</h1><p>$(& $enc $StepText)</p><p class=m>You can close this tab.</p>" }
                    elseif ($Prompt -eq '' -and -not $ok) { "<div class=ic>&#8987;</div><h1>Microsoft needs a confirmation</h1><p>New permissions have to be approved. A normal sign-in window opens next.</p>" }
                    elseif ($Prompt -eq 'none') { "<div class=ic>&#8987;</div><h1>$(if ($StepTitle -match 'Step 2') { 'Azure was not connected silently' } else { 'Not connected silently' })</h1><p>That is fine: ALSecuro asks again, with one click, when an Azure check needs it. You can close this tab and go back to ALSecuro.</p>" }
                    else { "<div class=ic style='background:#a4262c;box-shadow:0 0 14px rgba(164,38,44,.5)'>!</div><h1>Sign-in was not completed</h1><p>$(if ($exErr) { & $enc $(if ((Get-AsoAuthErrorHelp $exErr)) { Get-AsoAuthErrorHelp $exErr } else { 'Microsoft did not issue the token.' }) } else { 'Go back to ALSecuro for details.' })</p>" }
            $hold = $HoldTab -and $isAuth -and ($ok -and $tokRes -or $Prompt -eq 'none')   # silent steps that were refused also keep the tab: the chain goes on
            if ($hold) { $card = ($card -replace '<p class=m>You can close this tab\.</p>', '' -replace ' You can close this tab and go back to ALSecuro\.', '') + "<p class=m>Continuing with the next step in this tab - please wait...</p>" + (Get-AsoTabPollScript) }
            $page = "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta name=color-scheme content='dark light'><title>ALSecuro by ALSO Group</title><style>:root{--bg:#faf9f8;--panel:#fff;--text:#242424;--muted:#616161;--line:#e1dfdd}@media(prefers-color-scheme:dark){:root{--bg:#1b1a19;--panel:#292827;--text:#f3f2f1;--muted:#c8c6c4;--line:#484644}}html,body{margin:0;height:100%}body{background:var(--bg);color:var(--text);font-family:'Segoe UI Variable Text','Segoe UI',system-ui,Arial,sans-serif;display:flex;flex-direction:column}header{background:#1f1f1f;color:#fff;height:48px;display:flex;align-items:baseline;padding:0 16px;gap:8px;flex:none;line-height:48px}header b{font-size:26px;font-weight:800;letter-spacing:-.5px}header .a{color:#4fd18b}header .l{color:#a98bff}header .s{color:#5aa0ff}header span{color:#c8c6c4;font-size:12px}main{flex:1;display:grid;place-items:center;padding:24px}.c{max-width:560px;width:100%;padding:32px;text-align:center;background:var(--panel);border:1px solid var(--line);border-radius:4px;box-shadow:0 1.6px 3.6px rgba(0,0,0,.13),0 .3px .9px rgba(0,0,0,.1)}.ic{width:56px;height:56px;border-radius:50%;background:#107c10;color:#fff;font-size:30px;line-height:56px;margin:0 auto 16px;box-shadow:0 0 14px rgba(16,124,16,.5)}h1{font-size:22px;font-weight:600;margin:0 0 10px}p{font-size:15px;line-height:1.5;margin:6px 0}.m{color:var(--muted);font-size:13px}</style></head><body><header><b><span class=a style='font-size:26px;color:#4fd18b;font-weight:800'>A</span><span class=l style='font-size:26px;color:#a98bff;font-weight:800'>L</span><span class=s style='font-size:26px;color:#5aa0ff;font-weight:800'>S</span>ecuro</b><span>by ALSO Group</span></header><main><div class=c>$card</div></main></body></html>"
            $bytes = [Text.Encoding]::UTF8.GetBytes($page)
            $ctx.Response.StatusCode = if ($isAuth) { 200 } else { 404 }
            $ctx.Response.ContentType = 'text/html; charset=utf-8'; $ctx.Response.ContentLength64 = $bytes.Length
            $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length); $ctx.Response.Close()
            if ($isAuth) { $resp = $qs; if ($hold) { $keep = $true } }
        }
        if (-not $resp) { throw "Timed out waiting for browser sign-in ($TimeoutSeconds s)." }
        if ($resp['error']) {
            # one unknown permission must never block the whole sign-in: drop it, remember it, and ask again without it
            if ([string]$resp['error_description'] -match "asked for scope '([^']+)' that doesn't exist" -and -not $script:AsoScopeRetry) {
                $bad = $Matches[1]; (Get-AsoBadScopes)[$bad.ToLowerInvariant()] = $true
                Write-AsoLog "Microsoft does not know the permission '$bad' - it is left out and the sign-in is repeated" 'WARN'
                $script:AsoScopeRetry = $true
                try { return Invoke-AsoBrowserSignIn -ClientId $ClientId -Scopes @($Scopes | Where-Object { ($_ -replace '^https://graph\.microsoft\.com/', '') -ine $bad }) -Authority $Authority -LoginHint $LoginHint -Prompt $Prompt -TimeoutSeconds $TimeoutSeconds -StepTitle $StepTitle -StepText $StepText -RedirectNoSlash:$RedirectNoSlash -HoldTab:$HoldTab -UseTab:$UseTab }
                finally { $script:AsoScopeRetry = $false }
            }
            # the extra API (Defender for Endpoint) does not exist in this tenant or cannot be approved: never block the sign-in for it - ask again without it
            if (@($ConsentScopes).Count -and [string]$resp['error'] -ne 'access_denied' -and [string]$resp['error_description'] -match 'AADSTS(650057|500011|65002|650052|70011)') {
                Write-AsoLog "Sign-in step '$StepTitle': the additional permission ($(@($ConsentScopes) -join ', ')) cannot be approved in this tenant ($(Get-AsoAadstsShort ([string]$resp['error_description']))) - signing in without it" 'WARN'
                return Invoke-AsoBrowserSignIn -ClientId $ClientId -Scopes $Scopes -Authority $Authority -LoginHint $LoginHint -Prompt $Prompt -TimeoutSeconds $TimeoutSeconds -StepTitle $StepTitle -StepText $StepText -RedirectNoSlash:$RedirectNoSlash -HoldTab:$HoldTab -UseTab:$UseTab
            }
            if ($Prompt -in 'none', '' -and ($resp['error'] -in 'login_required', 'interaction_required', 'consent_required', 'account_selection_required' -or [string]$resp['error_description'] -match 'AADSTS(65001|90094|50058|50076|50079)')) { throw "InteractionRequired: $($resp['error'])" }
            $raw = "$($resp['error']): $($resp['error_description'])"; $help = Get-AsoAuthErrorHelp $raw
            if ($help) { throw "$help (Microsoft said: $(([string]$resp['error_description'] -split "`n")[0]))" }
            throw $raw
        }
        if ($resp['state'] -ne $state) { throw 'Sign-in response state mismatch (possible tampering).' }
    }
    finally {
        if ($AsoCancelState.SignInWait -and $AsoCancelState.SignInWait.url -eq "$($listenPrefix)aso-start") { $AsoCancelState.SignInWait = $null }
        if ($keep) { $script:AsoTab = @{ Listener = $listener; Port = $port; Since = Get-Date } }
        else { try { if ($resp) { Start-Sleep -Milliseconds 250 }; $listener.Stop(); $listener.Close() } catch { } }   # the answer page is fully sent before the local listener closes
    }

    if ($exErr) {
        $d = ($exErr -replace '\s+', ' ').Trim()
        # silent attempts (prompt=none): anything Microsoft wants the user to see becomes 'InteractionRequired' so the caller falls back to a normal sign-in
        if ($Prompt -eq 'none' -and $d -match 'interaction_required|consent_required|login_required|invalid_grant|AADSTS(65001|90094|50058|50076|50079|50072|50173|700082|70043|50078|53003|530003|50158|50097|50105)') { throw "InteractionRequired: $(Get-AsoAadstsShort $d)" }
        $help = Get-AsoAuthErrorHelp $d; if ($help) { throw "$help (Microsoft said: $($d.Substring(0, [math]::Min(220, $d.Length))))" }
        throw "Microsoft did not issue the token: $($d.Substring(0, [math]::Min(300, $d.Length)))"
    }
    if (-not $tokRes) { throw 'Microsoft did not issue the token (no answer from the token service).' }
    $tokRes | Add-Member -NotePropertyName client_id -NotePropertyValue $ClientId -Force   # a refresh token only works with the app that issued it: the session remembers it
    $tokRes
}

function Get-AsoRenewReason([string]$Detail) {
    # why a remembered sign-in can no longer be renewed, in words - the AADSTS code stays at the end for support
    $code = if ($Detail -match '(AADSTS\d+)') { $Matches[1] } else { '' }
    $tail = if ($code) { " ($code)" } else { '' }
    if ($Detail -match 'AADSTS(65001|70000|700016|7000218)\b') { return "the ALSecuro sign-in app was removed from this customer (enterprise app deleted) or its permissions were withdrawn - use Re-authenticate$tail" }
    if ($Detail -match 'AADSTS(70043|70044)\b') { return "a Conditional Access sign-in frequency policy of the signed-in account requires a new sign-in (a policy decision - ALSecuro never works around it) - use Re-authenticate$tail" }
    if ($Detail -match 'AADSTS(50173|50133|50132)\b') { return "the password of the signed-in account changed or its sessions were revoked - use Re-authenticate$tail" }
    if ($Detail -match 'AADSTS700082\b') { return "the remembered sign-in was not used for 90 days - use Re-authenticate$tail" }
    if ($Detail -match 'AADSTS(50076|50079|50078)\b') { return "Conditional Access requires multi-factor authentication again - use Re-authenticate$tail" }
    if ($Detail -match 'AADSTS53003\b') { return "Conditional Access blocks this sign-in (for example location or device policy) - check the policy, then Re-authenticate$tail" }
    if ($Detail -match 'AADSTS(50057|50053)\b') { return "the signed-in account is disabled or locked - use another account or unlock it, then Re-authenticate$tail" }
    if ($Detail -match 'AADSTS700084\b') { return "the remembered sign-in expired - use Re-authenticate$tail" }
    Get-AsoAadstsShort $Detail
}

function Get-AsoAadstsShort {
    # 'AADSTS70043: The refresh token has expired ...' -> 'AADSTS70043 The refresh token has expired ...' (first sentence, max 180 chars) for the log / UI
    param([string]$Text)
    $t = [string]$Text
    try { $j = $t | ConvertFrom-Json -ErrorAction Stop; if ($j.error_description) { $t = [string]$j.error_description } elseif ($j.error) { $t = [string]$j.error } } catch { }
    $t = (($t -split "`r?`n")[0] -replace '\s+', ' ').Trim()
    $t = $t -replace '\s*Trace ID:.*$', ''
    if ($t.Length -gt 180) { $t = $t.Substring(0, 180) + '...' }
    $t
}

function Connect-AsoTenant {
    <#
      Direct sign-in to one customer tenant (operator signs in with an admin account of that tenant, or a guest/GDAP identity).
      Registers the tenant in the customer list.
    #>
    param([string]$TenantHint = 'organizations', [string]$LoginHint = '', [string[]]$Scopes = @(), [switch]$AzureFollows)
    $state = Get-AsoAuthState
    $scopes = Get-AsoGraphScopeList 'Graph'; if (-not $scopes) { $scopes = @(Get-AsoAllReadScopes) + @($Scopes | Where-Object { $_ -and $_ -notlike '*ReadWrite*' }) | Select-Object -Unique | ForEach-Object { "https://graph.microsoft.com/$_" } }   # the full READ-ONLY set, once (no write scope)
    # Defender for Endpoint reading is approved on the SAME Microsoft screen as Microsoft 365 (one consent screen for the whole onboarding)
    $tok = Invoke-AsoBrowserSignIn -ClientId (Get-AsoClientId 'Graph') -Scopes $scopes -ConsentScopes @($script:AsoMdeConsentScope) -Authority $TenantHint -LoginHint $LoginHint -HoldTab:$AzureFollows -StepTitle $(if ($AzureFollows) { 'Step 1 of 3 complete' } else { 'Sign-in complete' }) -StepText $(if ($AzureFollows) { 'Microsoft 365 / Entra is connected. Azure, then Exchange and Purview connect next in this same tab, by themselves - keep it open for a few seconds.' } else { 'You are signed in. Go back to ALSecuro.' })
    $id = ConvertFrom-AsoJwt $tok.id_token
    if (-not $id.tid) { Close-AsoBrowserTab -Title 'Sign-in was not completed' -Text 'Microsoft did not return a tenant. Go back to ALSecuro and try again.'; throw 'Sign-in did not return a tenant id.' }
    $tid = $id.tid.ToLowerInvariant()
    $state.Sessions["Graph|$tid"] = @{ RefreshToken = $tok.refresh_token; ClientId = [string]$tok.client_id; Account = [string]$id.preferred_username; HomeTenantId = $tid; Scopes = @(ConvertTo-AsoScopeNames ([string]$tok.scope)) }
    $state.Tokens["Graph|$tid|graph"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    $state.NeedsReauth.Remove("Graph|$tid")
    try { $org = @((Invoke-AsoHttp -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id,displayName,verifiedDomains' -Headers @{ Authorization = "Bearer $($tok.access_token)" }).value) | Select-Object -First 1 }
    catch {
        # no customer can be added without its organization details: do not leave a sign-in behind that belongs to no customer
        if (-not (Get-AsoCustomer $tid)) { $state.Sessions.Remove("Graph|$tid"); $state.Tokens.Remove("Graph|$tid|graph") } else { Save-AsoTokenCache }   # an existing customer keeps the NEW sign-in, also after a restart
        throw "Signed in, but the organization details of the tenant could not be read: $($_.Exception.Message)"
    }
    Save-AsoTokenCache
    $dom = ($org.verifiedDomains | Where-Object { $_.isInitial } | Select-Object -First 1).name
    $c = Set-AsoCustomer -TenantId $tid -DisplayName $org.displayName -DefaultDomain $dom -Source Direct -SignedInAs ([string]$id.preferred_username)
    Write-AsoLog "Signed in to tenant $($org.displayName) ($tid) as $($id.preferred_username)"
    $state.Tokens.Remove("Graph|$tid|graph")   # next token via .default: includes every permission consented so far
    $c
}

function Connect-AsoPartner {
    <#
      Partner (MSP) sign-in. Imports every GDAP customer so they can be assessed without further sign-ins.
      Requires an account in the partner tenant holding an active GDAP relationship with the customers.
    #>
    param([string]$LoginHint = '')
    $state = Get-AsoAuthState
    # Microsoft Graph Command Line Tools (like direct customers); the ALSecuro app only when the own apps are switched on
    $gdapApp = if (Test-AsoGdapAppReady) { Get-AsoGdapAppId } else { Get-AsoClientId 'Graph' }
    $scopes = if (Test-AsoGdapAppReady) { @('https://graph.microsoft.com/.default') } else { @($script:AsoPartnerScopes | Select-Object -Unique | ForEach-Object { "https://graph.microsoft.com/$_" }) }
    $tok = Invoke-AsoBrowserSignIn -ClientId $gdapApp -Scopes $scopes -Authority 'organizations' -LoginHint $LoginHint
    $id = ConvertFrom-AsoJwt $tok.id_token
    if (-not $id -or -not $id.tid) { throw 'Partner sign-in: Microsoft did not say which partner tenant signed in. Please try again.' }
    $ptid = ([string]$id.tid).ToLowerInvariant()
    # the partner tenant can also be a Direct customer (the MSP's own tenant): keep what that direct sign-in knew (its approved permissions)
    $prev = $state.Sessions["Graph|$ptid"]
    $ns = @{ RefreshToken = $tok.refresh_token; ClientId = [string]$tok.client_id; Account = [string]$id.preferred_username; HomeTenantId = $ptid }
    if ($prev -and $prev.Scopes) { $ns.Scopes = $prev.Scopes; $state.Tokens.Remove("Graph|$ptid|graph") }   # its next token is renewed with every approved permission, not the partner-only ones
    else { $state.Tokens["Graph|$ptid|graph"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) } }
    $state.Sessions["Graph|$ptid"] = $ns
    $state.NeedsReauth.Remove("Graph|$ptid"); Save-AsoTokenCache
    $added = @(Sync-AsoGdapCustomers -PartnerTenantId $ptid -Account ([string]$id.preferred_username) -Headers @{ Authorization = "Bearer $($tok.access_token)" })
    $script:AsoPartnerCheck = @{}
    $added
}
function Sync-AsoGdapCustomers {
    <# The GDAP customer list of one partner sign-in (like CIPP's tenant list refresh): imports new customers, updates relationship status, end date and roles.
       Without -Headers it uses the REMEMBERED partner sign-in (no browser) - the daily automatic sync. Never removes a customer (no data loss): a relationship
       that is gone only changes its status to 'terminated', so the customer shows 'GDAP inactive'. A customer added with its own sign-in stays Direct. Read only. #>
    param([Parameter(Mandatory)][string]$PartnerTenantId, [string]$Account = '', [hashtable]$Headers)
    $state = Get-AsoAuthState; $ptid = $PartnerTenantId.ToLowerInvariant()
    if (-not $Headers) {
        $ps = $state.Sessions["Graph|$ptid"]; if (-not $ps) { throw "NotSignedIn: no remembered partner sign-in for tenant $ptid. Use Partner sign-in." }
        if (-not $Account) { $Account = [string]$ps.Account }
        $Headers = @{ Authorization = "Bearer $(Get-AsoToken -Tenant ([pscustomobject]@{ TenantId = $ptid; DisplayName = 'your partner sign-in'; Source = 'Direct' }) -Resource graph)" }   # NeedsReauth -> the GDAP customers show 'partner sign-in expired'
    }
    # GDAP relationships: only an ACTIVE relationship gives access. Pending, approved-but-not-active, expired and terminated ones must never count as connected.
    $rel = $null
    try { $rel = Get-AsoGdapRelationshipMap -Headers $Headers }
    catch { Write-AsoLog "GDAP sync: the GDAP relationships could not be read ($($_.Exception.Message)) - relationship status is not checked this time" 'WARN' }
    $nowUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    # the roles YOUR user really has in each customer: a relationship's role only counts when it is assigned to a security group you are in.
    # Unknown (group read refused, or an assignment read failed) is stored as nothing - the relationship's roles are then shown as before.
    $userRoles = @{}
    if ($rel) {
        $grp = Get-AsoGdapUserGroups $Headers
        if ($null -eq $grp) { Write-AsoLog 'GDAP sync: your group memberships could not be read - roles are shown per relationship, not per user' 'WARN' }
        else { foreach ($k in @($rel.Keys)) { if ($rel[$k].Status -ne 'active') { continue }; $set = New-Object System.Collections.Generic.HashSet[string]; $bad = $false; foreach ($rid in @($rel[$k].RelIds)) { $rr = Get-AsoGdapRelationshipRoles -Headers $Headers -RelationshipId $rid -Groups $grp; if ($rr.Error) { $bad = $true; break }; foreach ($x in @($rr.Ids)) { [void]$set.Add($x) } }; if (-not $bad) { $userRoles[$k] = @($set) } } }
    }
    $uri = 'https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminCustomers'
    $added = New-Object System.Collections.Generic.List[object]; $seen = @{}
    try {
        while ($uri) {
            $r = Invoke-AsoHttp -Uri $uri -Headers $Headers
            foreach ($cu in @($r.value)) {
                $ctid = ([string]$cu.tenantId).ToLowerInvariant()
                if ($ctid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { continue }
                $seen[$ctid] = 1
                $ex = Get-AsoCustomer $ctid
                $keepDirect = $ex -and [string]$ex.Source -eq 'Direct'   # a customer you added with its own sign-in stays Direct; GDAP is only remembered as a second route
                $p = @{ TenantId = $ctid; DisplayName = [string]$cu.displayName; Via = $ptid }
                if ($Account -and -not $keepDirect) { $p.SignedInAs = $Account }   # a directly onboarded customer keeps its own admin as the sign-in account
                if (-not $keepDirect) { $p.Source = 'GDAP' }
                if ($rel) { $g = $rel[$ctid]; $p.GdapStatus = $(if ($g) { $g.Status } else { 'none' }); $p.GdapEnds = $(if ($g) { [string]$g.Ends } else { '' }); $p.GdapRoles = $(if ($g) { @($g.Roles) } else { @() }); $p.GdapCheckedUtc = $nowUtc; $p.GdapAutoExtend = $(if ($g) { [string]$g.Auto } else { '' }); if ($userRoles.ContainsKey($ctid)) { $p.GdapUserRoleIds = @($userRoles[$ctid]); $p.GdapUserRolesUtc = $nowUtc } }
                $added.Add((Set-AsoCustomer @p))
                $ck = "Graph|$ctid"; if (-not $keepDirect -and $state.Sessions.ContainsKey($ck)) { $state.Sessions.Remove($ck); $state.NeedsReauth.Remove($ck) }   # GDAP reads through this partner sign-in only
            }
            $uri = $r.'@odata.nextLink'
        }
    }
    catch {
        Save-AsoTokenCache
        if ($added.Count) { throw "Partner sign-in: the customer list stopped after $($added.Count) customer(s) ($($_.Exception.Message)). Those are imported; run Partner sign-in again to import the rest." }
        throw
    }
    # GDAP customers of THIS partner sign-in that Microsoft no longer lists: the relationship is gone. Kept (with their data), marked so nothing reads through GDAP.
    $gone = 0
    if ($rel) {
        foreach ($c in @(Get-AsoCustomers | Where-Object { [string]$_.Via -ieq $ptid -and [string]$_.Source -eq 'GDAP' -and [string]$_.GdapStatus -and -not $seen.ContainsKey(([string]$_.TenantId).ToLowerInvariant()) })) {   # never-checked customers (older versions) keep working as before
            $g = $rel[([string]$c.TenantId).ToLowerInvariant()]
            $stNew = if ($g -and $g.Status -ne 'active') { [string]$g.Status } else { 'terminated' }
            if ([string]$c.GdapStatus -ne $stNew) { [void](Set-AsoCustomer -TenantId $c.TenantId -GdapStatus $stNew -GdapRoles @() -GdapCheckedUtc $nowUtc); $gone++ }
        }
    }
    Save-AsoTokenCache
    $inactive = @($added | Where-Object { $_ -and -not (Test-AsoGdapUsable $_) }).Count
    Write-AsoLog "GDAP customers of $(if ($Account) { $Account } else { $ptid }): $($added.Count) listed$(if ($inactive) { " - $inactive without an active GDAP relationship" })$(if ($gone) { " - $gone no longer listed by Microsoft (kept, marked GDAP inactive)" })"
    $added.ToArray()
}

$script:AsoGdapOrder = @('activating', 'approved', 'approvalPending', 'created', 'terminationRequested', 'terminating', 'expired', 'terminated', 'none')
# ---------- GDAP like CIPP: the ALSecuro app approved in every GDAP customer through Partner Center, and a per-customer access check ----------
$script:AsoPartnerCenterScope = 'https://api.partnercenter.microsoft.com/user_impersonation'
function Get-AsoGdapConsentPath { Join-Path (Get-AsoSubDir 'store') 'gdap-app-consent.json' }
function Get-AsoGdapConsentMap {
    $o = Read-AsoJson (Get-AsoGdapConsentPath); $m = @{}
    if ($o) { foreach ($p in $o.PSObject.Properties) { $m[$p.Name] = $p.Value } }
    $m
}
function Set-AsoGdapConsentResults([hashtable]$Results) {
    # one locked write for many customers (results of one run)
    $mx = New-Object System.Threading.Mutex($false, 'ALSecuro-gdap-consent'); $got = $false
    try { try { $got = $mx.WaitOne(10000) } catch [System.Threading.AbandonedMutexException] { $got = $true }
        $m = Get-AsoGdapConsentMap; foreach ($k in $Results.Keys) { $m[$k] = $Results[$k] }
        Save-AsoJson -Object ([pscustomobject]$m) -Path (Get-AsoGdapConsentPath) -Depth 5
    } finally { if ($got) { try { $mx.ReleaseMutex() } catch { } }; $mx.Dispose() }
}
function Get-AsoGdapConsentKey([string]$TenantId, [string]$Key) { $t = $TenantId.ToLowerInvariant(); if ($Key -eq 'Enforce') { "$t|enforce" } else { $t } }
function Get-AsoGdapConsentGrants {
    <# What an ALSecuro app is approved for in a GDAP customer - the SAME permission lists the app is registered with:
       Assessment (read): every Microsoft Graph read permission; Enforce (write, used only when you enable changes): the Graph write permissions.
       Both: Azure Service Management user_impersonation, Office 365 Exchange Online Exchange.Manage (Exchange / Purview) and Defender for Endpoint
       (the scope picked at registration). What the signed-in partner may really do still depends on their GDAP / Azure / Exchange roles. #>
    param([ValidateSet('Assessment', 'Enforce')][string]$Key = 'Assessment')
    $src = if ($Key -eq 'Enforce') { @(Get-AsoAllWriteScopes) } else { @(Get-AsoAllReadScopes -IncludeRefused) }
    $graph = @($src | ForEach-Object { ([string]$_) -replace '^https://graph\.microsoft\.com/', '' } | Where-Object { $_ -and $_ -notmatch '^(openid|profile|offline_access|email)$' -and $_ -notmatch '^https?://' } | Select-Object -Unique | Sort-Object)
    $ver = Get-AsoGdapAppsVer
    $g = @([pscustomobject]@{ enterpriseApplicationId = $script:AsoGraphAppId; scope = ($graph -join ',') })
    if (($Key -eq 'Assessment' -and $ver -ge 2) -or ($Key -eq 'Enforce' -and $ver -ge 4)) { $g += [pscustomobject]@{ enterpriseApplicationId = $script:AsoArmAppId; scope = 'user_impersonation' } }
    if ($ver -ge 7) { $g += [pscustomobject]@{ enterpriseApplicationId = $script:AsoExoAppId; scope = 'Exchange.Manage' } }
    $mde = [string](Get-AsoLocalSetting $(if ($Key -eq 'Enforce') { 'appsMdeScopeE' } else { 'appsMdeScopeA' }) '')
    if ($mde -and $ver -ge 7) { $g += [pscustomobject]@{ enterpriseApplicationId = $script:AsoMdeAppId; scope = $mde } }
    $g
}
function Get-AsoGdapConsentSignature {
    param([ValidateSet('Assessment', 'Enforce')][string]$Key = 'Assessment')
    $id = if ($Key -eq 'Enforce') { Get-AsoEnforceAppId } else { Get-AsoGdapAppId }
    "$id|" + ((@(Get-AsoGdapConsentGrants -Key $Key) | ForEach-Object { "$($_.enterpriseApplicationId)=$($_.scope)" }) -join ';')
}
function Get-AsoPartnerCenterToken {
    <# Partner Center access token from the remembered partner sign-in (same ALSecuro app, same account). Since apps version 7 Partner Center is part of
       the app registration, so the partner sign-in already approved it (.default). For an app not updated yet, YOUR tenant approves Partner Center
       access once: with -Interactive a sign-in window asks for it; otherwise the reason is thrown. #>
    param([Parameter(Mandatory)][string]$PartnerTenantId, [switch]$Interactive)
    $st = Get-AsoAuthState; $ptid = $PartnerTenantId.ToLowerInvariant(); $sess = $st.Sessions["Graph|$ptid"]
    if (-not $sess) { throw "NotSignedIn: no partner sign-in for tenant $ptid. Use Partner sign-in." }
    $scopes = @($script:AsoPartnerCenterScope)   # asked only in YOUR partner tenant - Partner Center is not part of the app registration (customer tenants have no Partner Center service, AADSTS650052)
    $d = ''
    foreach ($sc in $scopes) {
        try {
            $r = Invoke-AsoRefreshToken -Session $sess -Client 'Graph' -Authority $ptid -Scope "$sc offline_access"
            if ($r.refresh_token -and $r.refresh_token -ne $sess.RefreshToken) { $sess.RefreshToken = [string]$r.refresh_token; Save-AsoTokenCache }
            return [string]$r.access_token
        } catch {
            $d = ''; try { $d = [string]$_.ErrorDetails.Message } catch { }; if (-not $d) { $d = [string]$_.Exception.Message }
            if ($d -notmatch 'consent_required|interaction_required|invalid_scope|AADSTS(65001|65004|50076|50079|70011)') { throw "PartnerCenter: $(Get-AsoAadstsShort $d)" }
        }
    }
    if (-not $Interactive) { throw "PartnerCenter: Partner Center access has not been approved for the ALSecuro app in your tenant yet - use 'Approve ALSecuro apps in GDAP customers' once ($(Get-AsoAadstsShort $d))" }
    $tok = Invoke-AsoBrowserSignIn -ClientId ([string]$sess.ClientId) -Scopes @($script:AsoPartnerCenterScope) -Authority $ptid -LoginHint ([string]$sess.Account) -StepTitle 'Partner Center access approved' -StepText 'ALSecuro can now approve its apps in your GDAP customers.'
    [string]$tok.access_token
}
function Grant-AsoGdapAppConsent {
    <# Approves the ALSecuro apps in GDAP customers through Microsoft's Partner Center API (POST /v1/customers/{id}/applicationconsents - the documented
       Control Panel Vendor / secure application model consent, as CIPP does): the read app (Assessment) and the write app (Enforce, used only when you
       enable changes). Microsoft requires: the partner user is in the AdminAgents group and holds Cloud Application Administrator (or Application
       Administrator) through GDAP in that customer.
       Re-approval like CIPP: when a newer ALSecuro version needs more permissions (the recorded permission signature differs), the app's approval in
       that customer is removed (DELETE .../applicationconsents/{appId}) and granted again with the full list. A failed POST after that DELETE is
       recorded as 'removed' and the next run only POSTs (never DELETEs again). Every action is logged; failures are not retried in the same run.
       Rules that keep this safe (1.1.46):
        - an approval ALSecuro has NO record of ('already exists') is never removed by itself: it is recorded as 'approved earlier, permission list not
          verified'. Only an explicit action (-Force: the Approve button / Grant access) re-approves it with the current list.
        - 'already exists' AFTER a removal is a failure, not an approval.
        - Partner Center takes ONE request per app. When Microsoft refuses the full list for a reason other than access (for example a service the
          customer does not have), shorter lists are tried: without Defender for Endpoint, then Graph + Azure, then Graph only. What was left out
          is recorded and shown; it is tried again only on an explicit action.
        - the write app (Enforce) is approved only with -IncludeWrite (explicit action), never at the automatic refresh. #>
    param([Parameter(Mandatory)][string]$PartnerTenantId, $Tenants, [switch]$Interactive, [switch]$Force, [switch]$IncludeWrite, [switch]$WriteOnly, [switch]$Automatic)
    $st = Get-AsoAuthState; $ptid = $PartnerTenantId.ToLowerInvariant(); $sess = $st.Sessions["Graph|$ptid"]
    $sum = [ordered]@{ Approved = 0; Already = 0; Reapproved = 0; Failed = 0; Skipped = 0; Why = '' }
    $app = Get-AsoGdapAppId
    if (-not $sess -or -not $app -or [string]$sess.ClientId -ne $app) { $sum.Why = 'the partner sign-in does not use the ALSecuro app - use Partner sign-in again'; return [pscustomobject]$sum }
    $apps = @(); if (-not $WriteOnly) { $apps += [pscustomobject]@{ Key = 'Assessment'; Id = $app; Label = 'read app' } }
    if ($IncludeWrite -or $WriteOnly) { if (Test-AsoEnforceAppReady) { $apps += [pscustomobject]@{ Key = 'Enforce'; Id = (Get-AsoEnforceAppId); Label = 'write app' } } elseif ($WriteOnly) { $sum.Why = 'the ALSecuro write app is not registered (or needs an update) - see Settings'; return [pscustomobject]$sum } }
    foreach ($a in $apps) { $a | Add-Member -NotePropertyName Sig -NotePropertyValue (Get-AsoGdapConsentSignature -Key $a.Key); $a | Add-Member -NotePropertyName Grants -NotePropertyValue @(Get-AsoGdapConsentGrants -Key $a.Key) }
    $done = Get-AsoGdapConsentMap
    $list = @(@($(if ($Tenants) { $Tenants } else { Get-AsoCustomers })) | Where-Object { [string]$_.Via -ieq $ptid -and [string]$_.Source -eq 'GDAP' -and (Test-AsoGdapUsable $_) })
    $work = @(); $skip = 0
    foreach ($t in $list) { foreach ($a in $apps) {
            $k = Get-AsoGdapConsentKey ([string]$t.TenantId) $a.Key; $x = $done[$k]
            if (-not $Force -and $x -and [string]$x.state -in 'approved', 'exists' -and ([string]$x.sig -eq $a.Sig -or $x.unverified)) { $skip++; continue }   # 'unverified' (approved by something else): left alone until an explicit action
            $work += [pscustomobject]@{ T = $t; A = $a; K = $k; Prev = $x }
        } }
    $sum.Skipped = $skip
    if (-not $work.Count) { return [pscustomobject]$sum }
    $pc = $null; try { $pc = Get-AsoPartnerCenterToken -PartnerTenantId $ptid -Interactive:$Interactive } catch { $sum.Why = ([string]$_.Exception.Message -replace '^PartnerCenter:\s*', ''); $sum.Failed = $work.Count; Write-AsoLog "GDAP app approval not possible: $($sum.Why)" 'WARN'; return [pscustomobject]$sum }
    $hdr = @{ Authorization = "Bearer $pc"; Accept = 'application/json' }
    $res = @{}; $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $errInfo = { param($E) $c = 0; try { $c = [int]$E.Exception.Data['StatusCode'] } catch { }; $m = [string]$E.Exception.Message; [pscustomobject]@{ Code = $c; Msg = $m; Exists = ($c -eq 409 -or $m -match 'Permission entry already exists|already exists') } }
    $refusal = { param($I) if ($I.Code -in 401, 403) { "Microsoft refused (HTTP $($I.Code)): your partner user must be in the AdminAgents group and hold Cloud Application Administrator through GDAP in this customer. Or use Grant access." } else { "Microsoft refused (HTTP $($I.Code)): $(if ($I.Msg.Length -gt 220) { $I.Msg.Substring(0, 220) } else { $I.Msg })" } }
    $auditRun = [guid]::NewGuid().ToString('N')
    foreach ($w in $work) {
        $t = $w.T; $a = $w.A; $tid = ([string]$t.TenantId).ToLowerInvariant(); $name = [string]$t.DisplayName
        $base = "https://api.partnercenter.microsoft.com/v1/customers/$tid/applicationconsents"
        $body = [pscustomobject]@{ applicationId = $a.Id; applicationGrants = $a.Grants }
        $prevState = if ($w.Prev) { [string]$w.Prev.state } else { '' }
        # re-approval (remove + grant again) only with a record of OURS: approved before with a different permission list, or - on an explicit action -
        # an approval we could not verify / one that left services out. A 'removed' record only POSTs.
        $prevLeft = @(); if ($w.Prev -and $w.Prev.PSObject.Properties['left']) { $prevLeft = @($w.Prev.left | Where-Object { $_ }) }
        $reset = $prevState -in 'approved', 'exists' -and (([string]$w.Prev.sig -ne $a.Sig -and -not $w.Prev.unverified) -or ($Force -and ($w.Prev.unverified -or $prevLeft.Count)))
        $state = ''; $why = ''; $left = @(); $unverified = $false; $removed = $false; $i = $null
        if ($reset) {
            try { [void](Invoke-AsoHttp -Method DELETE -Uri "$base/$($a.Id)" -Headers $hdr -MaxRetries 1 -TenantId $tid); $removed = $true; Write-AsoLog "ALSecuro $($a.Label): approval removed in GDAP customer '$name' to approve the new permission list (Partner Center)" }
            catch { $i = & $errInfo $_; if ($i.Code -ne 404) { $state = 'failed'; $why = "Re-approval not started (removing the old approval failed): $(& $refusal $i)" } }
        }
        if (-not $state) {
            # the ladder: full list first, then shorter ones - only after a refusal that is neither 'already exists' nor an access / transport problem
            $steps = @(Get-AsoGdapConsentLadder $a.Grants); $i = $null
            foreach ($step in $steps) {
                try {
                    [void](Invoke-AsoHttp -Method POST -Uri $base -Headers $hdr -Body ([pscustomobject]@{ applicationId = $a.Id; applicationGrants = @($step.Grants) }) -MaxRetries 1 -TenantId $tid)
                    $state = 'approved'; $left = @($step.Left); $i = $null; break
                } catch { $i = & $errInfo $_; if ($i.Exists -or $i.Code -in 401, 403 -or $i.Code -lt 400 -or $i.Code -ge 500) { break } }
            }
            if ($state -eq 'approved') {
                if ($reset -or $prevState -eq 'removed') { $sum.Reapproved++ } else { $sum.Approved++ }
                if ($left.Count) { $why = "Approved without: $($left -join ', ') (Microsoft refused the full list for this customer). Use Approve again when the customer has the service." }
                Write-AsoLog "ALSecuro $($a.Label) approved in GDAP customer '$name' through Partner Center$(if ($reset) { ' (new permission list)' })$(if ($left.Count) { ' - WITHOUT ' + ($left -join ', ') })"
            }
            elseif ($i -and $i.Exists -and $reset) { $state = 'failed'; $why = 'Microsoft still reports the old approval after it was removed, so the new permission list was not approved. Try Approve again in a few minutes.' }
            elseif ($i -and $i.Exists) {
                # approved earlier - by this record (same list) or by something we have no record of: never removed here
                $state = 'exists'; $sum.Already++; $unverified = -not ($w.Prev -and [string]$w.Prev.sig -eq $a.Sig -and $prevState -in 'approved', 'exists' -and -not $w.Prev.unverified)
                if ($unverified) { $why = 'Approved earlier (not by this ALSecuro) - its permission list is not verified. Use Approve to grant the current list.' }
            }
            else { $state = if ($reset) { 'removed' } else { 'failed' }; $why = if ($reset) { "Approval removed - re-approval failed: $(& $refusal $i) Use Approve again, or Grant access." } else { & $refusal $i } }
        }
        if ($state -in 'failed', 'removed') { $sum.Failed++; Write-AsoLog "ALSecuro $($a.Label) approval in GDAP customer '$name' failed: $why" 'WARN' }
        elseif ($a.Key -eq 'Assessment') { $st.NeedsConsent.Remove($tid) }
        if ($state -ne 'exists' -and [string]$t.Source -ne 'Demo') {
            $outcome = if ($state -eq 'approved' -and -not $left.Count) { 'Updated' } elseif ($removed -or ($state -eq 'approved' -and $left.Count)) { 'Partial' } elseif ($i -and ($i.Code -lt 400 -or $i.Code -ge 500)) { 'Unknown' } else { 'Failed' }
            $type = if ($a.Key -eq 'Assessment') { 'GDAP read app' } else { 'GDAP write app' }
            try { [void](Add-AsoChangeLogEntry -Kind 'GDAP app approval' -TenantId $tid -Customer $name -Account ([string]$sess.Account) -Route 'Partner Center' -Counts @{ $outcome = 1 } -RunId $auditRun -Initiator $(if ($Automatic) { 'system' } else { '' }) -Items @([pscustomobject]@{ Type = $type; Outcome = $outcome })) }
            catch { Write-AsoLog "Change log: GDAP approval could not be recorded: $($_.Exception.Message)" 'ERROR' }
        }
        # a record keeps the signature it was APPROVED with: a failed / removed one keeps the old one so the next run knows what to do
        $sig = if ($state -in 'approved', 'exists') { $a.Sig } elseif ($w.Prev) { [string]$w.Prev.sig } else { '' }
        $res[$w.K] = [pscustomobject]@{ state = $state; why = $why; utc = $now; sig = $sig; app = $a.Key; left = @($left); unverified = [bool]$unverified }
    }
    if ($res.Count) { Set-AsoGdapConsentResults $res }
    [pscustomobject]$sum
}
function Get-AsoGdapConsentLadder($Grants) {
    <# The permission lists to try for one app in one customer, longest first: full; without Defender for Endpoint; Graph + Azure; Graph only. Each step
       says what it leaves out (by name). Steps that equal an earlier one are dropped. #>
    $names = @{ $script:AsoMdeAppId = 'Defender for Endpoint'; $script:AsoExoAppId = 'Exchange / Purview'; $script:AsoArmAppId = 'Azure' }
    $all = @($Grants); $out = @(); $seen = @{}
    foreach ($keep in @(@($script:AsoGraphAppId, $script:AsoArmAppId, $script:AsoExoAppId, $script:AsoMdeAppId), @($script:AsoGraphAppId, $script:AsoArmAppId, $script:AsoExoAppId), @($script:AsoGraphAppId, $script:AsoArmAppId), @($script:AsoGraphAppId))) {
        $g = @($all | Where-Object { [string]$_.enterpriseApplicationId -in $keep }); $k = (@($g | ForEach-Object { [string]$_.enterpriseApplicationId }) -join ',')
        if (-not $g.Count -or $seen[$k]) { continue }; $seen[$k] = $true
        $out += [pscustomobject]@{ Grants = $g; Left = @($all | Where-Object { [string]$_.enterpriseApplicationId -notin $keep } | ForEach-Object { $n = $names[[string]$_.enterpriseApplicationId]; if ($n) { $n } else { [string]$_.enterpriseApplicationId } }) }
    }
    $out
}
function Test-AsoGdapWriteApproved($Tenant) {
    <# $true when the ALSecuro write app is recorded as approved in this GDAP customer (Partner Center) #>
    $x = (Get-AsoGdapConsentMap)[(Get-AsoGdapConsentKey ([string]$Tenant.TenantId) 'Enforce')]
    [bool]($x -and [string]$x.state -in 'approved', 'exists')
}
function Format-AsoGdapConsentState($Cs) {
    if (-not $Cs) { return 'not approved by ALSecuro yet' }
    switch ([string]$Cs.state) { 'approved' { 'approved (Partner Center)' + $(if (@($Cs.left | Where-Object { $_ }).Count) { ' without ' + (@($Cs.left) -join ', ') } else { '' }) } 'exists' { 'approved earlier' + $(if ($Cs.unverified) { ' (permission list not verified)' } else { '' }) } 'removed' { "approval removed - re-approval failed: $([string]$Cs.why)" } default { "not approved: $([string]$Cs.why)" } }
}
function Format-AsoGdapConsentSummary($R) {
    if (-not $R) { return '' }
    $p = @(); if ($R.Approved) { $p += "$($R.Approved) approved" }; if ($R.Reapproved) { $p += "$($R.Reapproved) re-approved with new permissions" }; if ($R.Already) { $p += "$($R.Already) already approved" }; if ($R.Failed) { $p += "$($R.Failed) failed" }
    if (-not $p.Count) { return $(if ($R.Why) { "ALSecuro app approval: $($R.Why)." } else { '' }) }
    "ALSecuro app in GDAP customers: $($p -join ', ')$(if ($R.Why) { " ($($R.Why))" })."
}
function Get-AsoGdapUserGroups([hashtable]$Headers) {
    <# The security groups (transitive) of the signed-in partner user, as a set of lower-case ids. $null when Microsoft refused the read (= membership unknown). #>
    try {
        $groups = New-Object System.Collections.Generic.HashSet[string]; $u = 'https://graph.microsoft.com/v1.0/me/transitiveMemberOf/microsoft.graph.group?$select=id&$top=999'
        while ($u) { $r = Invoke-AsoHttp -Uri $u -Headers $Headers; foreach ($g in @($r.value)) { [void]$groups.Add(([string]$g.id).ToLowerInvariant()) }; $u = $r.'@odata.nextLink' }
        , $groups
    } catch { $null }
}
function Get-AsoGdapRelationshipRoles {
    <# Role template ids ONE relationship gives through its active access assignments - only those assigned to a group in $Groups ($Groups = $null: every group, membership unknown).
       Returns @{ Ids = <string[]>; Error = '' }; a failed read gives Error (never an empty 'no roles'). #>
    param([hashtable]$Headers, [string]$RelationshipId, $Groups)
    $ids = New-Object System.Collections.Generic.HashSet[string]
    try {
        $u = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships/$RelationshipId/accessAssignments"
        while ($u) { $r = Invoke-AsoHttp -Uri $u -Headers $Headers; foreach ($a in @($r.value)) { if ([string]$a.status -and [string]$a.status -ne 'active') { continue }; $gid = ([string]$a.accessContainer.accessContainerId).ToLowerInvariant(); if ($null -eq $Groups -or $Groups.Contains($gid)) { foreach ($ur in @($a.accessDetails.unifiedRoles)) { if ($ur.roleDefinitionId) { [void]$ids.Add(([string]$ur.roleDefinitionId).ToLowerInvariant()) } } } }; $u = $r.'@odata.nextLink' }
        @{ Ids = @($ids); Error = '' }
    } catch { @{ Ids = @($ids); Error = "access assignments could not be read: $(Get-AsoAadstsShort ([string]$_.Exception.Message))" } }
}
function Test-AsoGdapAccess {
    <# Like CIPP's tenant access check, read only: per GDAP customer the relationship, the roles the SIGNED-IN partner user really has (roles of the
       relationship's access assignments whose security group the user is in), what is missing for reading, and whether Microsoft 365, Exchange /
       Purview and Azure answer. Stored on the customer (no tokens). #>
    param([Parameter(Mandatory)]$Tenants)
    $st = Get-AsoAuthState; $out = @()
    if (-not $script:AsoGdapRoleCfg) { $script:AsoGdapRoleCfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/gdap-roles.json') }
    $byId = @{}; $byName = @{}; foreach ($p in @($script:AsoGdapRoleCfg.roleTemplateIds.PSObject.Properties)) { $byId[([string]$p.Value).ToLowerInvariant()] = $p.Name; $byName[$p.Name] = ([string]$p.Value).ToLowerInvariant() }
    $consent = Get-AsoGdapConsentMap
    foreach ($grp in @($Tenants | Where-Object { $_.Via } | Group-Object { ([string]$_.Via).ToLowerInvariant() })) {
        $ptid = $grp.Name; $pt = [pscustomobject]@{ TenantId = $ptid; DisplayName = 'your partner sign-in'; Source = 'Direct' }
        $h = $null; $pWhy = ''; try { $h = @{ Authorization = "Bearer $(Get-AsoToken -Tenant $pt -Resource graph)" } } catch { $pWhy = ([string]$_.Exception.Message -replace '^\w+:\s*', '') }
        # the partner user's security groups (transitive) and every relationship's access assignments: group -> roles
        $groups = $null; $memWhy = ''; $assign = @{}; $relIds = @{}; $relFail = $false
        if ($h) {
            $groups = Get-AsoGdapUserGroups $h; if ($null -eq $groups) { $memWhy = 'group membership not checked (Microsoft refused reading your group memberships)' }
            try {
                $u = 'https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships?$select=id,status,customer'
                while ($u) { $r = Invoke-AsoHttp -Uri $u -Headers $h; foreach ($x in @($r.value)) { if ([string]$x.status -in 'active', 'expiring') { $c = ([string]$x.customer.tenantId).ToLowerInvariant(); if (-not $relIds[$c]) { $relIds[$c] = @() }; $relIds[$c] += [string]$x.id } }; $u = $r.'@odata.nextLink' }
            } catch { $relFail = $true; $relIds = @{}; $memWhy = "the GDAP relationships could not be read right now, so the roles were not checked ($(Get-AsoAadstsShort ([string]$_.Exception.Message)))" }   # a failed read is 'unknown' - never 'all roles missing'
        }
        foreach ($t in @($grp.Group)) {
            $tid = ([string]$t.TenantId).ToLowerInvariant()
            $o = [ordered]@{ relationship = $(if (Test-AsoGdapUsable $t) { 'active' } else { [string]$t.GdapStatus }); ends = [string]$t.GdapEnds; roles = @(); roleIds = @(); missing = @(); membershipChecked = $false; note = ''; graph = ''; exchange = ''; azure = ''; app = '' }
            $o.app = Format-AsoGdapConsentState $consent[$tid]; 
            if (-not (Test-AsoGdapUsable $t)) { $o.note = Get-AsoGdapText $t; $o.graph = $o.exchange = $o.azure = 'skipped (GDAP not active)'; $out += [pscustomobject]@{ TenantId = $tid; Access = [pscustomobject]$o }; continue }
            if ($pWhy) { $o.note = "partner sign-in: $pWhy"; $o.graph = $o.exchange = $o.azure = 'skipped (partner sign-in)'; $out += [pscustomobject]@{ TenantId = $tid; Access = [pscustomobject]$o }; continue }
            # effective roles: relationship roles granted to a group the user is in
            $eff = New-Object System.Collections.Generic.HashSet[string]
            foreach ($rid in @($relIds[$tid])) {
                if (-not $rid) { continue }
                $rr = Get-AsoGdapRelationshipRoles -Headers $h -RelationshipId $rid -Groups $groups; foreach ($x in @($rr.Ids)) { [void]$eff.Add($x) }; if ($rr.Error) { $o.note = $rr.Error }
            }
            $o.membershipChecked = ($null -ne $groups) -and -not $relFail; if ($memWhy) { $o.note = (@($o.note, $memWhy) | Where-Object { $_ }) -join '; ' }
            $o.roleIds = @($eff); $o.roles = @($eff | ForEach-Object { if ($byId[$_]) { $byId[$_] } else { "role $_" } } | Sort-Object -Unique)
            $covered = @($script:AsoGdapRoleCfg.readBaseline.coveredBy | Where-Object { $byName[$_] -and $eff.Contains($byName[$_]) }).Count -gt 0
            $o.missing = if ($covered -or $relFail) { @() } else { @($script:AsoGdapRoleCfg.readBaseline.roles | Where-Object { -not $byName[$_] -or -not $eff.Contains($byName[$_]) }) }
            # can ALSecuro read? (read-only calls)
            try { $gt = Get-AsoToken -Tenant $t -Resource graph; [void](Invoke-AsoHttp -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id' -Headers @{ Authorization = "Bearer $gt" } -MaxRetries 1 -TenantId $tid); $o.graph = 'OK' } catch { $o.graph = ([string]$_.Exception.Message -replace '^\w+:\s*', '') }
            try { $xt = Get-AsoIppsToken -Tenant $t -Resource 'exo'; $o.exchange = if ($xt) { 'OK' } else { 'not connected - no Exchange / Purview sign-in (use Partner sign-in again)' } } catch { $o.exchange = ([string]$_.Exception.Message -replace '^\w+:\s*', '') }
            try { $at = Get-AsoToken -Tenant $t -Resource arm; $sr = Invoke-AsoHttp -Uri 'https://management.azure.com/subscriptions?api-version=2022-12-01' -Headers @{ Authorization = "Bearer $at" } -MaxRetries 1 -TenantId $tid; $n = @($sr.value).Count; $o.azure = if ($n) { "OK ($n subscription(s))" } else { 'OK - no Azure subscription visible (normal without Azure roles / an Azure plan)' } } catch { $o.azure = ([string]$_.Exception.Message -replace '^\w+:\s*', '') }
            $out += [pscustomobject]@{ TenantId = $tid; Access = [pscustomobject]$o }
        }
    }
    $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    foreach ($x in $out) { [void](Set-AsoCustomer -TenantId $x.TenantId -GdapAccess $x.Access -GdapAccessCheckedUtc $now) }
    $out
}

function Get-AsoGdapRelationshipMap {
    <# Reads every GDAP relationship of the signed-in partner and folds them per customer tenant:
       Status = 'active' when at least one relationship is active (or 'expiring', which is still active) and not past its end date; otherwise the most hopeful other status.
       Ends   = the latest end date of the active relationships. Roles = Entra role template ids granted by the active relationships. #>
    param([hashtable]$Headers)
    $map = @{}
    $now = [datetimeoffset]::UtcNow
    $uri = 'https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships'
    while ($uri) {
        $r = Invoke-AsoHttp -Uri $uri -Headers $Headers
        foreach ($x in @($r.value)) {
            $ctid = ''; try { $ctid = ([string]$x.customer.tenantId).ToLowerInvariant() } catch { }
            if (-not $ctid) { continue }
            if (-not $map.ContainsKey($ctid)) { $map[$ctid] = @{ Status = 'none'; Ends = ''; Auto = ''; RelIds = New-Object System.Collections.Generic.List[string]; Roles = New-Object System.Collections.Generic.HashSet[string]; Names = New-Object System.Collections.Generic.List[string] } }
            $m = $map[$ctid]; $st = [string]$x.status
            $end = Get-AsoGdapEndDate @{ GdapEnds = $x.endDateTime }   # JSON gives a DateTime or text: both handled, always UTC
            if ($st -in 'active', 'expiring' -and $end -and $end -le $now) { $st = 'expired' }   # the status can lag behind the end date
            if ($st -in 'active', 'expiring') {
                $m.Status = 'active'
                # auto-extend of the relationship that ends LAST: 'yes' = Microsoft extends it by itself (the stored end date then moves), 'no' = it really ends on that date
                if ($end -and (-not $m.Ends -or $end -gt [datetimeoffset]::Parse($m.Ends, [Globalization.CultureInfo]::InvariantCulture))) { $m.Ends = $end.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ'); $ae = [string]$x.autoExtendDuration; $m.Auto = $(if (-not $ae) { '' } elseif ($ae -match '^P(T?0+[A-Z])+$|^PT0S$|^P0D$') { 'no' } else { 'yes' }) }
                if ($x.id) { $m.RelIds.Add([string]$x.id) }
                foreach ($ur in @($x.accessDetails.unifiedRoles)) { if ($ur.roleDefinitionId) { [void]$m.Roles.Add(([string]$ur.roleDefinitionId).ToLowerInvariant()) } }
            }
            elseif ($m.Status -ne 'active') {
                $a = [array]::IndexOf($script:AsoGdapOrder, $st); $b = [array]::IndexOf($script:AsoGdapOrder, [string]$m.Status)
                if ($a -ge 0 -and ($b -lt 0 -or $a -lt $b)) { $m.Status = $st }
                if ($st -eq 'expired' -and $end -and -not $m.Ends) { $m.Ends = $end.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ') }
            }
            if ($x.displayName) { $m.Names.Add([string]$x.displayName) }
        }
        $uri = $r.'@odata.nextLink'
    }
    foreach ($k in @($map.Keys)) { $map[$k].Roles = @($map[$k].Roles); $map[$k].RelIds = @($map[$k].RelIds) }
    $map
}

function Test-AsoGdapUsable($Tenant) {
    <# $true when the customer's GDAP relationship is active - or was never checked (customers imported by an older version keep working as before) #>
    $s = ''; try { if ($Tenant.PSObject.Properties['GdapStatus']) { $s = [string]$Tenant.GdapStatus } elseif ($Tenant -is [hashtable]) { $s = [string]$Tenant['GdapStatus'] } } catch { }
    if (-not $s) { return $true }
    if ($s -ne 'active') { return $false }
    # 'active' at the last refresh but the end date has passed since: ended for certain only when the relationship does not extend itself.
    # With auto-extend (or when that is not known) it may have been extended - it stays usable and the next refresh settles it (Test-AsoGdapStale).
    if ((Test-AsoGdapStale $Tenant) -and (Get-AsoGdapField $Tenant 'GdapAutoExtend') -eq 'no') { return $false }
    $true
}
function Get-AsoGdapField($Tenant, [string]$Name) { try { if ($Tenant -is [hashtable]) { return [string]$Tenant[$Name] }; if ($Tenant.PSObject.Properties[$Name]) { return [string]$Tenant.$Name } } catch { }; '' }
function Test-AsoGdapStale($Tenant) {
    <# $true when the stored relationship says 'active' but its stored end date has passed: the GDAP refresh has to read it again #>
    if ((Get-AsoGdapField $Tenant 'GdapStatus') -ne 'active') { return $false }
    $e = Get-AsoGdapEndDate $Tenant; [bool]($e -and $e -le [datetimeoffset]::UtcNow)
}

function Get-AsoGdapRoleInfo($Tenant) {
    <# The Entra roles the ACTIVE GDAP relationships give the partner in this customer (by name), and which roles of the read baseline
       (config/gdap-roles.json readBaseline) are missing. Only known when Partner sign-in read the relationships. Checked = $true when the roles are
       those of the signed-in partner user (group membership read at the refresh or by the access check), $false when only the relationship's roles are known. #>
    $ids = @(); try { $ids = @($Tenant.GdapRoles | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() }) } catch { }
    if (-not $script:AsoGdapRoleCfg) { $script:AsoGdapRoleCfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/gdap-roles.json') }
    # newest knowledge wins: the per-user roles of the last refresh, else a manual access check that is not older than the relationship data, else the relationship's roles
    $utc = { param($v) $d = Get-AsoGdapEndDate @{ GdapEnds = $v }; if ($d) { $d } else { [datetimeoffset]::MinValue } }   # customers.json gives a time back as text or as a DateTime
    $chk = [datetimeoffset]::MinValue; try { $chk = & $utc $Tenant.GdapCheckedUtc } catch { }; $own = $false
    try { if ($Tenant.PSObject.Properties['GdapUserRolesUtc'] -and $Tenant.GdapUserRolesUtc -and (& $utc $Tenant.GdapUserRolesUtc) -ge $chk) { $own = $true; $ids = @($Tenant.GdapUserRoleIds | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() }); if (-not $ids.Count -and [string]$Tenant.GdapStatus -eq 'active') { return [pscustomobject]@{ Granted = @(); Missing = @($script:AsoGdapRoleCfg.readBaseline.roles); Checked = $true } } } } catch { }
    try { if (-not $own -and $Tenant.GdapAccess -and $Tenant.GdapAccess.membershipChecked -and (& $utc $Tenant.GdapAccessCheckedUtc) -ge $chk) { $own = $true; $ids = @($Tenant.GdapAccess.roleIds | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() }); if (-not $ids.Count -and [string]$Tenant.GdapStatus -eq 'active') { return [pscustomobject]@{ Granted = @(); Missing = @($script:AsoGdapRoleCfg.readBaseline.roles); Checked = $true } } } } catch { }   # the access check knows what YOUR user really has (group membership)
    if ([string]$Tenant.GdapStatus -ne 'active' -or -not $ids.Count) { return $null }
    if (-not $script:AsoGdapRoleCfg) { $script:AsoGdapRoleCfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/gdap-roles.json') }
    $byId = @{}; $byName = @{}
    foreach ($p in @($script:AsoGdapRoleCfg.roleTemplateIds.PSObject.Properties)) { $byId[([string]$p.Value).ToLowerInvariant()] = $p.Name; $byName[$p.Name] = ([string]$p.Value).ToLowerInvariant() }
    $names = @($ids | ForEach-Object { if ($byId[$_]) { $byId[$_] } else { "role $_" } } | Sort-Object -Unique)
    $covered = @($script:AsoGdapRoleCfg.readBaseline.coveredBy | Where-Object { $byName[$_] -and $byName[$_] -in $ids }).Count -gt 0
    $missing = if ($covered) { @() } else { @($script:AsoGdapRoleCfg.readBaseline.roles | Where-Object { -not $byName[$_] -or $byName[$_] -notin $ids }) }
    [pscustomobject]@{ Granted = $names; Missing = @($missing); Checked = [bool]$own }   # Checked: these are the roles YOUR user has (group membership read), not just the relationship's
}
function Get-AsoGdapWriteRoleGap {
    <# GDAP customers only: the kinds of objects ($Types) the partner account's GDAP roles in this customer do NOT allow to change, as @{ Type; Needs = role names (any one) }.
       Empty when the customer is not GDAP, when the roles are not known (never guessed), or when everything is covered. Has = the roles known; Checked = they are the signed-in user's own roles. #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Types = @())
    $none = [pscustomobject]@{ Gaps = @(); Has = @(); Checked = $false; Known = $false }
    if (-not $Tenant.Via -or [string]$Tenant.Source -eq 'Direct') { return $none }
    $ri = $null; try { $ri = Get-AsoGdapRoleInfo $Tenant } catch { }; if (-not $ri) { return $none }
    $cfg = $script:AsoGdapRoleCfg.writeRoles; if (-not $cfg) { return $none }
    $has = @($ri.Granted | Where-Object { $_ })
    $out = [pscustomobject]@{ Gaps = @(); Has = $has; Checked = [bool]$ri.Checked; Known = $true }
    if (@($cfg.coveredBy | Where-Object { $_ -in $has }).Count) { return $out }
    $gaps = @()
    foreach ($t in @($Types | Where-Object { $_ } | Select-Object -Unique)) {
        $rule = @($cfg.rules | Where-Object { [string]$t -match [string]$_.pattern })[0]; if (-not $rule) { continue }   # no rule (Exchange, Purview, Defender: other sign-ins): nothing is claimed
        if (-not @($rule.roles | Where-Object { $_ -in $has }).Count) { $gaps += [pscustomobject]@{ Type = [string]$t; Needs = @($rule.roles) } }
    }
    $out.Gaps = @($gaps); $out
}
function Format-AsoGdapWriteGap($Gap, [string]$Type) {
    # one sentence for a preview row or an error ('' when this kind is covered or nothing is known)
    $g = @($Gap.Gaps | Where-Object { $_.Type -eq $Type })[0]; if (-not $g) { return '' }
    " GDAP: $(if ($Gap.Checked) { 'your partner account' } else { 'the GDAP relationship' }) has no role in this customer that allows this change - it needs $($g.Needs -join ' or ') (or Global Administrator). Roles $(if ($Gap.Checked) { 'you have' } else { 'in the relationship' }): $(if (@($Gap.Has).Count) { @($Gap.Has) -join ', ' } else { 'none' })."
}
function Get-AsoPartnerImportSummary($Customers) {
    <# ': 38 with an active GDAP relationship, 2 awaiting approval, 1 expired or ended, 3 missing GDAP roles' for the Partner sign-in message ('' when nothing to say). Text only. #>
    $ok = 0; $wait = 0; $ended = 0; $roles = 0; $unknown = 0
    foreach ($c in @($Customers)) {
        $s = ''; try { $s = [string]$c.GdapStatus } catch { }
        if (-not $s) { $unknown++ } elseif (Test-AsoGdapUsable $c) { $ok++; $ri = $null; try { $ri = Get-AsoGdapRoleInfo $c } catch { }; if ($ri -and @($ri.Missing).Count) { $roles++ } }
        elseif ($s -in @('approvalPending', 'created', 'approved', 'activating')) { $wait++ } else { $ended++ }
    }
    $p = @(); if ($ok) { $p += "$ok with an active GDAP relationship (whether each one answers shows on the Customers page after the first read)" }; if ($wait) { $p += "$wait awaiting approval or activation" }; if ($ended) { $p += "$ended expired, terminated or without a relationship" }; if ($roles) { $p += "$roles missing GDAP roles" }; if ($unknown) { $p += "$unknown with unknown GDAP status" }
    if ($p.Count) { ': ' + ($p -join ', ') } else { '' }
}
function Get-AsoGdapEndDate($Tenant) {
    <# GdapEnds as [datetimeoffset] (customers.json gives it back as text or, after JSON parsing, as a DateTime), $null when unknown #>
    $v = $null; try { $v = $Tenant.GdapEnds } catch { }
    if (-not $v) { return $null }
    if ($v -is [datetime]) { return [datetimeoffset]$(if ($v.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($v, 'Utc') } else { $v }) }
    if ($v -is [datetimeoffset]) { return $v }
    $d = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse([string]$v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d }
    $null
}
function Get-AsoGdapText($Tenant) {
    <# What is wrong with this customer's GDAP relationship and how to fix it ('' when nothing). #>
    $s = ''; try { $s = [string]$Tenant.GdapStatus } catch { }
    if (-not $s) { return '' }
    $ends = ''; $ed = Get-AsoGdapEndDate $Tenant; if ($ed) { $ends = $ed.ToLocalTime().ToString('yyyy-MM-dd') }
    $fix = 'Then use Partner sign-in again so ALSecuro reads the new status.'
    switch ($s) {
        'active' { if (-not (Test-AsoGdapUsable $Tenant)) { return "The GDAP relationship with this customer ended on $ends (it does not extend itself). Create a new relationship in Partner Center (Customers > Admin relationships) and have the customer approve it. $fix" }; return '' }
        'expired' { return "The GDAP relationship with this customer expired$(if ($ends) { " on $ends" }). Create a new relationship in Partner Center (Customers > Admin relationships) and have the customer approve it. $fix" }
        'terminated' { return "The GDAP relationship with this customer was terminated. Create a new relationship in Partner Center (Customers > Admin relationships) and have the customer approve it. $fix" }
        { $_ -in 'terminationRequested', 'terminating' } { return "The GDAP relationship with this customer is being terminated. Create a new relationship in Partner Center if you still manage this customer. $fix" }
        { $_ -in 'approvalPending', 'created' } { return "The GDAP relationship is not approved yet. Send the approval link from Partner Center (Customers > Admin relationships) to a Global Administrator of the customer. $fix" }
        { $_ -in 'approved', 'activating' } { return "The customer approved the GDAP relationship and Microsoft is still activating it (this can take a few minutes). $fix" }
        'none' { return "No GDAP relationship with this customer was found for your partner account. Create one in Partner Center (Customers > Admin relationships). $fix" }
        default { return "The GDAP relationship status is '$s', which gives no access. Check it in Partner Center (Customers > Admin relationships). $fix" }
    }
}


function Get-AsoTokenLack([string]$AccessToken, $Scopes) {
    <# Change permissions the sign-in was granted ($Scopes, from the session) that this access token does not carry. Empty when all are there or when it cannot be told. Names only. #>
    $c = $null; try { $c = ConvertFrom-AsoJwt $AccessToken } catch { }
    if (-not $c -or -not $c.scp) { return @() }
    $have = @(([string]$c.scp) -split ' ' | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    @(@($Scopes) | Where-Object { $_ -and [string]$_ -match 'ReadWrite|\.Write' -and ([string]$_).ToLowerInvariant() -notin $have } | Select-Object -Unique)
}
function Get-AsoWriteTokenGap {
    <# Permissions these object types need, that were approved at "Enable changes", and that the token ALSecuro would use right now does not carry.
       Read from the token itself (nothing remembered is added), so a change is never started with a sign-in that cannot make it. Empty = fine or cannot be told. #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Types = @())
    if ($script:AsoHttpHandler -and -not $script:AsoTokenGapTest) { return @() }
    try {
        $need = @(Get-AsoWriteScopesFor $Types); if (-not $need.Count) { return @() }
        $sess = (Get-AsoAuthState).Sessions["GraphWrite|$(([string]$Tenant.TenantId).ToLowerInvariant())"]; if (-not $sess -or -not $sess.Scopes) { return @() }
        $appr = @(@($sess.Scopes) | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $lack = @(Get-AsoTokenLack (Get-AsoToken -Tenant $Tenant -Resource graphwrite) @($need | Where-Object { $_.ToLowerInvariant() -in $appr }))
        return $lack
    } catch { return @() }
}
function Write-AsoWriteStart {
    <# One activity-log line when changes are about to start: account, route and whether the sign-in carries what the change needs (names only, never the token). At most once per 20 seconds per customer and set of types. #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Types = @())
    try {
        if ($script:AsoHttpHandler -and -not $script:AsoTokenGapTest) { return }
        if (-not $script:AsoWriteStartAt) { $script:AsoWriteStartAt = @{} }; $k = "$($Tenant.TenantId)|$(@($Types | Sort-Object) -join ',')"
        if ($script:AsoWriteStartAt[$k] -and ((Get-Date) - $script:AsoWriteStartAt[$k]).TotalSeconds -lt 20) { return }
        $script:AsoWriteStartAt[$k] = Get-Date
        $c = ConvertFrom-AsoJwt (Get-AsoToken -Tenant $Tenant -Resource graphwrite); if (-not $c) { return }
        $have = @(([string]$c.scp) -split ' ' | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
        $need = @(Get-AsoWriteScopesFor $Types | Where-Object { $_ -match 'ReadWrite|\.Write' }); $miss = @($need | Where-Object { $_.ToLowerInvariant() -notin $have })
        $route = ''; try { $route = Get-AsoRouteText $Tenant } catch { }
        Write-AsoLog "Changes for $($Tenant.DisplayName) ($(@($Types | Where-Object { $_ } | Select-Object -Unique) -join ', ')): account $([string]$c.upn)$(if (-not $c.upn) { [string]$c.unique_name })$(if ($route) { ", $route" }); permissions needed: $($need -join ', ') - $(if ($miss.Count) { 'NOT in the sign-in: ' + ($miss -join ', ') } else { 'all in the sign-in' })" $(if ($miss.Count) { 'WARN' } else { 'INFO' })
    } catch { }
}

# ---------- one partner sign-in for changes in GDAP customers (ALSecuro write app) ----------
# NOT verified against real tenants by the developer: built on the documented GDAP behaviour reads already use (a partner sign-in redeemed for the customer tenant).
function Get-AsoPartnerWriteMinutes { $m = 60; try { $v = [int](Get-AsoConfig).changes.partnerSignInMinutes; if ($v -ge 5 -and $v -le 480) { $m = $v } } catch { }; $m }
function Test-AsoPartnerWriteRoute($Tenant) {
    # changes for this customer can go through the partner's one write sign-in: GDAP customer, the Settings switch is on, the write app is approved in the customer
    try { [bool]($Tenant.Via -and [string]$Tenant.Source -eq 'GDAP' -and (Test-AsoGdapWriteApp) -and (Test-AsoGdapWriteApproved $Tenant)) } catch { $false }
}
function Disconnect-AsoPartnerWrite([string]$PartnerTenantId, [string]$Why = '') {
    <# Ends the partner sign-in for changes and drops every customer token that was made from it. Customers' own write sign-ins are not touched. #>
    $st = Get-AsoAuthState; $k = "GraphWritePartner|$($PartnerTenantId.ToLowerInvariant())"
    if (-not $st.Sessions.ContainsKey($k)) { return }
    $st.Sessions.Remove($k)
    foreach ($tk in @($st.Tokens.Keys)) { $c = $st.Tokens[$tk]; if ($c -and $c.Partner -and [string]$c.Partner -eq $PartnerTenantId.ToLowerInvariant()) { $st.Tokens.Remove($tk) } }
    Write-AsoLog "The partner sign-in for changes (GDAP customers, partner tenant $PartnerTenantId) has ended$(if ($Why) { ": $Why" })." 'INFO'
}
function Get-AsoWriteActor($Tenant, [string]$For = 'Graph') {
    <# Who is signed in for changes in this customer right now, and through which route - for the change log. Reads only; never a token. Same order as Get-AsoToken: the customer's own sign-in first, then the partner's. #>
    if (-not $Tenant) { return @{ Account = ''; Route = '' } }
    if ([string]$Tenant.Source -eq 'Demo') { return @{ Account = '(demo data)'; Route = 'Demo' } }
    $st = Get-AsoAuthState; $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    # Purview and Azure changes use their own sign-ins (Security & Compliance, Azure management): the customer's own first, then the partner's
    if ($For -in 'Purview', 'Azure') {
        $kind = if ($For -eq 'Purview') { 'Ipps' } else { 'ArmWrite' }
        $o = $st.Sessions["$kind|$tid"]; if ($o -and $o.Account) { return @{ Account = [string]$o.Account; Route = 'Customer sign-in' } }
        if ($Tenant.Via) { $o = $st.Sessions["$kind|$(([string]$Tenant.Via).ToLowerInvariant())"]; if ($o -and $o.Account) { return @{ Account = [string]$o.Account; Route = 'GDAP partner sign-in' } } }
        return @{ Account = ''; Route = '' }
    }
    $s = $st.Sessions["GraphWrite|$tid"]; if ($s -and $s.Account) { return @{ Account = [string]$s.Account; Route = 'Customer sign-in' } }
    if ($Tenant.Via) { $ps = $st.Sessions["GraphWritePartner|$(([string]$Tenant.Via).ToLowerInvariant())"]; if ($ps -and $ps.Account) { return @{ Account = [string]$ps.Account; Route = 'GDAP partner sign-in' } } }
    foreach ($k in 'ArmWrite', 'Ipps', 'Graph') { $o = $st.Sessions["$k|$tid"]; if ($o -and $o.Account) { return @{ Account = [string]$o.Account; Route = 'Customer sign-in' } } }
    @{ Account = ''; Route = '' }
}
function Get-AsoPartnerWriteSession([string]$PartnerTenantId) {
    <# The partner's sign-in for changes while it is alive, else $null. It lives in memory only and ends by itself when no change used it for Get-AsoPartnerWriteMinutes. #>
    if (-not $PartnerTenantId) { return $null }
    $s = (Get-AsoAuthState).Sessions["GraphWritePartner|$($PartnerTenantId.ToLowerInvariant())"]; if (-not $s) { return $null }
    $mins = Get-AsoPartnerWriteMinutes
    if ($s.LastUsed -and ((Get-Date) - [datetime]$s.LastUsed).TotalMinutes -gt $mins) { Disconnect-AsoPartnerWrite $PartnerTenantId "no change used it for $mins minutes"; return $null }
    $s
}
function Connect-AsoPartnerWrite {
    <# ONE sign-in to the ALSecuro write app in the partner tenant. It then allows changes in every GDAP customer where the write app is approved and the
       signed-in account's GDAP roles allow the change (Microsoft enforces the roles). Never written to disk. #>
    param([Parameter(Mandatory)][string]$PartnerTenantId, [string]$LoginHint = '')
    $cid = Get-AsoEnforceAppId; if (-not $cid) { throw 'The ALSecuro write app is not registered on this PC (Settings > ALSecuro apps for GDAP customers).' }
    $ptid = $PartnerTenantId.ToLowerInvariant()
    Write-AsoLog "WRITE sign-in for GDAP customers: one sign-in to the ALSecuro write app in partner tenant $ptid" 'INFO'
    $tok = Invoke-AsoBrowserSignIn -ClientId $cid -Scopes @('https://graph.microsoft.com/.default') -Authority $ptid -LoginHint $LoginHint -Prompt 'select_account' -StepTitle 'Permission to make changes approved' -StepText 'You can close this tab and go back to ALSecuro. This sign-in covers your GDAP customers where the ALSecuro write app is approved.'
    $id = ConvertFrom-AsoJwt $tok.id_token
    if ([string]$id.tid -and ([string]$id.tid).ToLowerInvariant() -ne $ptid) { throw "The sign-in was made in another tenant ($([string]$id.tid)) than the partner tenant. Sign in with your partner account." }
    (Get-AsoAuthState).Sessions["GraphWritePartner|$ptid"] = @{ RefreshToken = $tok.refresh_token; ClientId = [string]$tok.client_id; Account = [string]$id.preferred_username; HomeTenantId = [string]$id.tid; PartnerWrite = $true; LastUsed = (Get-Date); Since = (Get-Date) }
    Write-AsoLog "WRITE sign-in for GDAP customers as $($id.preferred_username) (partner tenant $ptid): kept in memory only, ends after $(Get-AsoPartnerWriteMinutes) minutes without a change" 'WARN'
    [string]$id.preferred_username
}
function Disconnect-AsoWrite {
    <# "End the sign-ins for changes": every write sign-in (customers' own, the partner one, Azure) and every token made from them. Read sign-ins stay. Returns how many ended. #>
    $st = Get-AsoAuthState; $n = 0
    foreach ($k in @($st.Sessions.Keys)) { if ([string]$k -match '^(GraphWrite|GraphWritePartner|ArmWrite)\|') { $st.Sessions.Remove($k); $n++ } }
    foreach ($k in @($st.Tokens.Keys)) { if ([string]$k -match '^(GraphWrite|ArmWrite)\|') { $st.Tokens.Remove($k) } }
    Write-AsoLog "Sign-ins for changes ended by the operator ($n)" 'INFO'
    $n
}

function Connect-AsoTenantWrite {
    <# Separate sign-in with write scopes for ONE tenant (needed to apply a golden config or restore a backup). #>
    param([Parameter(Mandatory)][string]$TenantId, [string[]]$Scopes = @(), [string]$LoginHint = '')
    $state = Get-AsoAuthState
    # Write permissions ACCUMULATE: a new sign-in asks for what is needed now plus what this session already has, so later steps never ask again.
    $have = @(); try { $have = @(Get-AsoGrantedScopes -Tenant ([pscustomobject]@{ TenantId = $TenantId; DisplayName = $TenantId; Via = '' }) -Resource graphwrite | Where-Object { $_ -and $_ -ne '*' -and $_ -like '*.*' }) } catch { }
    $want = if ($Scopes.Count) { @($Scopes | Select-Object -Unique) } else { @($script:AsoWriteScopes) }   # only what is needed now: earlier permissions stay consented and come back with the next token (.default)
    $wcid = Get-AsoWriteClientFor $TenantId 'GraphWrite'; $ownGdap = ($wcid -ne (Get-AsoClientId 'GraphWrite'))
    $scopes = if ($ownGdap) { @('https://graph.microsoft.com/.default') } else { Get-AsoGraphScopeList 'GraphWrite' }; if (-not $scopes) { $scopes = $want | ForEach-Object { "https://graph.microsoft.com/$_" } }
    $haveL = @($have | ForEach-Object { $_.ToLowerInvariant() }); $new = @($want | Where-Object { $_.ToLowerInvariant() -notin $haveL })
    # silent sign-in only when no NEW permission is needed; new permissions need the Microsoft consent screen
    $prompt = if ($LoginHint -and -not $new.Count) { '' } else { 'select_account' }
    Write-AsoLog "WRITE sign-in for ${TenantId}: asking for $($want -join ', ') (new: $(if ($new.Count) { $new -join ', ' } else { 'none' }); prompt: $(if ($prompt) { $prompt } else { 'silent' }))" 'INFO'
    try { $tok = Invoke-AsoBrowserSignIn -ClientId $wcid -Scopes $scopes -Authority $TenantId -LoginHint $LoginHint -Prompt $prompt -StepTitle 'Permission to make changes approved' -StepText 'You can close this tab and go back to ALSecuro: the deployment continues there.' }
    catch {
        if ($prompt -eq '' -and [string]$_.Exception.Message -match '^InteractionRequired') { Write-AsoLog 'Silent write sign-in was refused - asking again with the Microsoft screen' 'INFO'; $tok = Invoke-AsoBrowserSignIn -ClientId $wcid -Scopes $scopes -Authority $TenantId -LoginHint $LoginHint -Prompt 'select_account' -StepTitle 'Permission to make changes approved' -StepText 'You can close this tab and go back to ALSecuro: the deployment continues there.' }
        else { throw }
    }
    $id = ConvertFrom-AsoJwt $tok.id_token
    $tid = $TenantId.ToLowerInvariant()
    $granted = @(([string]$tok.scope) -split ' ' | ForEach-Object { $_ -replace '^https://graph\.microsoft\.com/', '' } | Where-Object { $_ -and $_ -notin 'openid', 'profile', 'offline_access', 'email' })
    $prevS = @(); try { $prevS = @($state.Sessions["GraphWrite|$tid"].Scopes) } catch { }
    $state.NeedsReauth.Remove("GraphWrite|$tid")
    $state.Sessions["GraphWrite|$tid"] = @{ RefreshToken = $tok.refresh_token; ClientId = [string]$tok.client_id; Account = [string]$id.preferred_username; HomeTenantId = [string]$id.tid; Scopes = @($prevS + $granted | Where-Object { $_ } | Select-Object -Unique) }
    # The token of THIS sign-in is the one that verifiably carries what was just approved (its permission list is the 'granted' line below): it is used for its
    # lifetime. A token asked for again right after a new approval can still lack the new permission (seen on real tenants: every change refused with 403).
    if ($tok.access_token -and [int]$tok.expires_in -gt 300) { $state.Tokens["GraphWrite|$tid|graphwrite"] = @{ AccessToken = [string]$tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) } }
    else { $state.Tokens.Remove("GraphWrite|$tid|graphwrite") }
    $grantedL = @($granted | ForEach-Object { $_.ToLowerInvariant() }); $miss = @($want | Where-Object { $_.ToLowerInvariant() -notin $grantedL })
    Write-AsoLog "WRITE sign-in for tenant $tid as $($id.preferred_username); granted: $($granted -join ', ')$(if ($miss.Count) { '; NOT granted: ' + ($miss -join ', ') })" 'WARN'
    $id.preferred_username
}

function Connect-AsoAzure {
    # Azure Resource Manager sign-in for a tenant (Azure roles / Azure baseline). Separate consent (Azure management API).
    # With a login hint the token is first requested SILENTLY (prompt=none: the browser tab opens and closes by itself, no click) because the operator just signed in to Entra.
    # Only when Microsoft needs interaction does a normal sign-in window appear (never with -Silent).
    param([Parameter(Mandatory)][string]$TenantId, [string]$LoginHint = '', [switch]$Silent, [string]$StepTitle = 'Step 2 of 2 complete - all done', [switch]$InTab, [string]$ClientId = '')
    $armCid = if ($ClientId) { $ClientId } else { Get-AsoClientId 'Arm' }   # GDAP: the ALSecuro app (like the partner Microsoft 365 sign-in)
    $state = Get-AsoAuthState; $state["AzureSilentWhy|$($TenantId.ToLowerInvariant())"] = ''
    $scopes = @('https://management.azure.com/user_impersonation'); $tok = $null
    if ($LoginHint) {
        # first WITHOUT the browser: the Microsoft 365 sign-in of a moment ago may already be valid for Azure (same app) - then no page is shown at all
        if ($InTab) { $tok = Get-AsoTokenFromSibling -TenantId $TenantId -Scope 'https://management.azure.com/user_impersonation' }
        if (-not $tok) { try { $tok = Invoke-AsoBrowserSignIn -ClientId $armCid -Scopes $scopes -Authority $TenantId -LoginHint $LoginHint -Prompt 'none' -TimeoutSeconds 45 -UseTab:$InTab -HoldTab:$InTab -StepTitle $StepTitle -StepText 'Azure is connected too.' }
        catch {
            # a silent attempt is never fatal: whatever Microsoft says, fall back to the normal Azure sign-in (or report 'not connected' with -Silent)
            $why = Get-AsoAadstsShort ([string]$_.Exception.Message -replace '^InteractionRequired:\s*', '')
            $state["AzureSilentWhy|$($TenantId.ToLowerInvariant())"] = $why
            Write-AsoLog "Azure was not connected silently for tenant $TenantId ($why)$(if ($Silent) { '' } else { ' - asking with a normal sign-in' })" 'INFO'
        } }
    }
    if (-not $tok) {
        if ($Silent) { return $null }
        $tok = Invoke-AsoBrowserSignIn -ClientId $armCid -Scopes $scopes -Authority $TenantId -LoginHint $LoginHint -Prompt $(if ($LoginHint) { '' } else { 'select_account' })
    }
    $id = ConvertFrom-AsoJwt $tok.id_token; $acct = if ($id -and $id.preferred_username) { [string]$id.preferred_username } elseif ($LoginHint) { $LoginHint } else { 'signed-in user' }
    $state.NeedsReauth.Remove("Arm|$($TenantId.ToLowerInvariant())")
    $state.Sessions["Arm|$($TenantId.ToLowerInvariant())"] = @{ RefreshToken = $tok.refresh_token; ClientId = [string]$tok.client_id; Account = $acct; HomeTenantId = $(if ($id -and $id.tid) { [string]$id.tid } else { $TenantId.ToLowerInvariant() }) }
    $state.Tokens["Arm|$($TenantId.ToLowerInvariant())|arm"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    Save-AsoTokenCache   # remembered: Azure keeps working after a restart for as long as Microsoft accepts the sign-in
    Write-AsoLog "Azure sign-in for tenant $TenantId as $acct"
    $acct
}

function Connect-AsoPartnerAzure {
    <# ONE Azure sign-in in the PARTNER tenant that reaches every GDAP customer's Azure: CSP (Azure plan) subscriptions through the Admin Agents (AOBO) access and subscriptions where the partner's group has an Azure role.
       -Write signs in with the Enforce/Delete app for remediation. The read sign-in is remembered (encrypted), the write one is kept in memory only. Returns the partner tenant id. #>
    param([string]$LoginHint = '', [string]$PartnerTenantId = 'organizations', [switch]$Write)
    $state = Get-AsoAuthState; $client = if ($Write) { 'ArmWrite' } else { 'Arm' }
    $pcid = if (-not $Write -and (Test-AsoGdapAppReady) -and (Get-AsoGdapAppsVer) -ge 2) { Get-AsoGdapAppId } else { Get-AsoClientId $client }   # GDAP read: the ALSecuro app (like the partner sign-in)
    $tok = Invoke-AsoBrowserSignIn -ClientId $pcid -Scopes @('https://management.azure.com/user_impersonation') -Authority $PartnerTenantId -LoginHint $LoginHint -Prompt $(if ($LoginHint) { '' } else { 'select_account' }) -StepTitle 'Azure connected for your GDAP customers' -StepText 'ALSecuro now checks which customers have Azure subscriptions. You can close this tab.'
    $id = ConvertFrom-AsoJwt $tok.id_token; $ptid = ([string]$id.tid).ToLowerInvariant()
    $state.Sessions["$client|$ptid"] = @{ RefreshToken = $tok.refresh_token; ClientId = [string]$tok.client_id; Account = [string]$id.preferred_username; HomeTenantId = $ptid }
    $state.Tokens["$client|$ptid|$($client.ToLowerInvariant())"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    if ($client -eq 'Arm') { Save-AsoTokenCache }
    Write-AsoLog "Partner Azure $(if ($Write) { 'WRITE ' })sign-in in tenant $ptid as $($id.preferred_username)"
    $ptid
}

# ---- Security & Compliance (Purview) sign-in through ALSecuro's own sign-in page ----
# The token is requested for Microsoft's Exchange / Security & Compliance PowerShell client (the same client the ExchangeOnlineManagement module uses) and handed to Connect-IPPSSession -AccessToken,
# so the operator sees ALSecuro's sign-in page instead of the module's. The refresh token stays in memory only (like the Azure sessions); a new token is fetched silently when the session is renewed.
$script:AsoIppsClient = 'fb78d390-0c51-40cd-8e17-fdbfab77341b'
$script:AsoIppsScope = 'https://ps.compliance.protection.outlook.com/.default'
function Connect-AsoIpps {
    # -Silent: only the automatic attempt (prompt=none, right after the Microsoft 365 sign-in, no click); returns $false with the reason in the log instead of opening a sign-in window.
    param([Parameter(Mandatory)][string]$TenantId, [string]$LoginHint = '', [switch]$Silent, [string]$StepTitle = 'Purview connected', [switch]$InTab)
    $cid = Get-AsoClientId 'Ipps'
    $tok = $null; $txt = 'ALSecuro is now connected to Exchange Online and Purview (Security & Compliance) for this customer. You can close this tab and go back to ALSecuro.'
    # the ALSecuro app: the Microsoft 365 sign-in of the same app already covers Exchange / Purview (one refresh token, like CIPP) - no browser page at all
    $g0 = (Get-AsoAuthState).Sessions["Graph|$($TenantId.ToLowerInvariant())"]
    if ($g0 -and [string]$g0.ClientId -and [string]$g0.ClientId -eq (Get-AsoGdapAppId) -and (Get-AsoGdapAppsVer) -ge 7) { $cid = [string]$g0.ClientId }   # partner (GDAP) sign-in with the ALSecuro app: Exchange / Purview from the same app
    if ($cid -ne $script:AsoIppsClient) { $tok = Get-AsoTokenFromSibling -TenantId $TenantId -Scope $script:AsoIppsScope }
    if (-not $tok) { try { $tok = Invoke-AsoBrowserSignIn -ClientId $cid -Scopes @($script:AsoIppsScope) -Authority $TenantId -LoginHint $LoginHint -Prompt $(if ($Silent -and $LoginHint) { 'none' } else { '' }) -TimeoutSeconds $(if ($Silent) { 45 } else { 300 }) -RedirectNoSlash -UseTab:$InTab -HoldTab:$InTab -StepTitle $StepTitle -StepText $(if ($InTab) { 'Exchange Online and Purview are connected too.' } else { $txt }) }
    catch {
        $why = Get-AsoAadstsShort ([string]$_.Exception.Message -replace '^InteractionRequired:\s*', '')
        if ($Silent) { $st = Get-AsoAuthState; $st["IppsSilentWhy|$($TenantId.ToLowerInvariant())"] = $why; Write-AsoLog "Exchange / Purview was not connected silently for tenant $TenantId ($why)" 'INFO'; return $false }
        if ([string]$_.Exception.Message -notmatch '^InteractionRequired') { throw }
    } }
    if (-not $tok) { $tok = Invoke-AsoBrowserSignIn -ClientId $cid -Scopes @($script:AsoIppsScope) -Authority $TenantId -LoginHint $LoginHint -Prompt 'select_account' -RedirectNoSlash -StepTitle $StepTitle -StepText $txt }
    $state = Get-AsoAuthState; $tid = $TenantId.ToLowerInvariant()
    $acct = ''; try { $acct = [string](ConvertFrom-AsoJwt $tok.id_token).preferred_username } catch { }
    if (-not $acct) { $g0 = $state.Sessions["Graph|$tid"]; if ($g0) { $acct = [string]$g0.Account } }
    $state.NeedsReauth.Remove("Ipps|$tid")
    $state.Sessions["Ipps|$tid"] = @{ RefreshToken = $tok.refresh_token; ClientId = [string]$tok.client_id; Account = $acct; HomeTenantId = $tid }
    $state.Tokens["Ipps|$tid|ipps"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    $state.Remove("IppsSilentWhy|$tid"); Save-AsoTokenCache
    $pr = Get-AsoPartnerRefused; foreach ($k in @($pr.Keys | Where-Object { "$_" -like 'Ipps|*' -and "$_" -ne "Ipps|$tid" })) { $pr.Remove($k) }   # a new partner sign-in gets a fresh try for every customer
    Write-AsoLog "Exchange / Purview (Security & Compliance) sign-in for tenant $TenantId"
    $true
}
function Get-AsoIppsWhyText($Tenant) {
    # why the automatic Exchange / Purview connection did not work (for the report note), '' when unknown
    $st = Get-AsoAuthState; $w = ''
    foreach ($k in @([string]$Tenant.TenantId, [string]$Tenant.Via)) { if ($k -and $st["IppsSilentWhy|$($k.ToLowerInvariant())"]) { $w = [string]$st["IppsSilentWhy|$($k.ToLowerInvariant())"]; break } }
    if ($w) { " Last automatic attempt: $w" } else { '' }
}
function Get-AsoTokenFromSibling {
    <# Redeems the customer's fresh Microsoft 365 sign-in for another resource with the SAME app, without any browser page. Returns a token response (with client_id) or $null - Microsoft refuses it when the app has no consent for that resource. #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$Scope)
    $tid = $TenantId.ToLowerInvariant(); $g = (Get-AsoAuthState).Sessions["Graph|$tid"]
    if (-not $g -or -not $g.RefreshToken -or -not $g.ClientId) { return $null }
    try {
        $ProgressPreference = 'SilentlyContinue'
        $r = Invoke-RestMethod -TimeoutSec 20 -Method Post -Uri "https://login.microsoftonline.com/$tid/oauth2/v2.0/token" -Body @{ client_id = [string]$g.ClientId; grant_type = 'refresh_token'; refresh_token = $g.RefreshToken; scope = "$Scope openid profile offline_access" }
        if (-not $r.access_token -or -not $r.refresh_token) { return $null }
        $r | Add-Member -NotePropertyName client_id -NotePropertyValue ([string]$g.ClientId) -Force
        if (-not $r.id_token) { $r | Add-Member -NotePropertyName id_token -NotePropertyValue '' -Force }
        Write-AsoLog "Connected $Scope for tenant $tid with the Microsoft 365 sign-in (no browser page needed)" 'DEBUG'
        $r
    } catch { $null }
}
function Connect-AsoFollowUps {
    <# After a customer (or partner) sign-in: connect Azure and Exchange / Purview silently (no click: the operator has just signed in). Returns a one-line summary; never throws. #>
    param([Parameter(Mandatory)][string]$TenantId, [string]$LoginHint = '', [switch]$Partner)
    $tid = $TenantId.ToLowerInvariant(); $st = Get-AsoAuthState; $miss = @()
    $inTab = [bool]$script:AsoTab   # the Microsoft 365 step kept its tab: Azure and Exchange / Purview continue in it, then one summary page
    $lines = @([pscustomobject]@{ Name = 'Microsoft 365 / Entra ID'; Ok = $true; Why = '' })
    # Azure read: for a customer its own Azure sign-in; for the partner (GDAP, like CIPP) ONE partner Azure sign-in ("Arm|<partner tenant>", the same session
    # Partner Azure creates) that reaches the GDAP customers' Azure through the partner's Azure roles / CSP access - no separate click any more
    $az = $null; $azCid = if ($Partner -and (Get-AsoGdapAppsVer) -ge 2) { Get-AsoGdapAppId } else { '' }
    try { $az = Connect-AsoAzure -TenantId $TenantId -LoginHint $LoginHint -Silent -InTab:$inTab -ClientId $azCid -StepTitle $(if ($Partner) { 'Azure connected for your GDAP customers' } else { 'Step 2 complete - Azure connected' }) } catch { $st["AzureSilentWhy|$tid"] = Get-AsoAadstsShort $_.Exception.Message }
    if (-not $az) { $miss += "Azure ($([string]$st["AzureSilentWhy|$tid"]))" }
    $lines += [pscustomobject]@{ Name = $(if ($Partner) { 'Azure (partner, all GDAP customers)' } else { 'Azure' }); Ok = [bool]$az; Why = $(if (-not $az) { "Not connected: $([string]$st["AzureSilentWhy|$tid"]). $(if ($Partner) { 'Use Partner Azure sign-in' } else { 'Use Connect Azure on the Customers page' }) when needed." } else { '' }) }
    $ip = $false; try { $ip = Connect-AsoIpps -TenantId $TenantId -LoginHint $LoginHint -Silent -InTab:$([bool]$script:AsoTab) -StepTitle $(if ($Partner) { 'Exchange and Purview connected for your GDAP customers' } else { 'Step 3 complete - Exchange and Purview connected' }) } catch { $st["IppsSilentWhy|$tid"] = Get-AsoAadstsShort $_.Exception.Message }
    if (-not $ip) { $miss += "Exchange / Purview ($([string]$st["IppsSilentWhy|$tid"]))" }
    $lines += [pscustomobject]@{ Name = 'Exchange Online and Purview'; Ok = [bool]$ip; Why = $(if (-not $ip) { "Not connected: $([string]$st["IppsSilentWhy|$tid"]). Use Sign in to Purview on the Customers page when needed." } else { '' }) }
    if (-not $Partner) {
        # Defender for Endpoint (custom indicators) has its own Microsoft API: its READ approval is part of onboarding, so later reads (Delete window,
        # golden snapshots, deployments) do not stop for it. Asked only when Microsoft says it is not approved yet; skipped when the tenant has no
        # Defender for Endpoint. The administrator approves it on Microsoft's own consent screen - nothing is approved without it.
        $md = Connect-AsoMdeRead -TenantId $tid -LoginHint $LoginHint -InTab:([bool]$script:AsoTab)
        if (-not $md.Ok) { $miss += "Defender for Endpoint reading ($($md.Why))" }
        $lines += [pscustomobject]@{ Name = 'Defender for Endpoint (read)'; Ok = [bool]$md.Ok; Why = $md.Why }
    }
    Close-AsoBrowserTab -Title $(if ($miss.Count) { 'Sign-in complete' } else { 'All done - everything is connected' }) -Lines $lines
    if ($miss.Count) { Write-AsoLog "Sign-in follow-up for tenant ${TenantId}: not connected - $($miss -join '; ')" 'WARN' }
    if ($miss.Count) { 'Not connected: ' + ($miss -join '; ') + '. Use Connect Azure / Sign in to Purview on the Customers page when needed.' } else { '' }
}
function Get-AsoMdeGdapText {
    # GDAP customers: Defender for Endpoint is approved together with the ALSecuro app through Partner Center (no consent screen per customer)
    $mde = [string](Get-AsoLocalSetting 'appsMdeScopeA' '')
    if ($mde) { "Defender for Endpoint is not approved in this GDAP customer yet. It is approved together with the ALSecuro app through Partner Center: press 'Approve ALSecuro app in GDAP customers' on the Customers page - no consent screen per customer." }
    else { "Defender for Endpoint is not part of the ALSecuro apps: your own tenant had no Defender for Endpoint when the apps were registered, so its permission could not be added. Register the ALSecuro apps again after Defender for Endpoint is set up in your own tenant, then press 'Approve ALSecuro app in GDAP customers' on the Customers page." }
}
function Connect-AsoMdeRead {
    <# Onboarding step: makes sure Defender for Endpoint may be READ for this customer. Never throws; returns Ok / Why for the sign-in summary.
       Already approved -> nothing is shown. No Defender for Endpoint in the tenant -> skipped (Ok). Not approved -> Microsoft's consent screen
       (Grant-AsoMdeConsent -Mode Read) in the sign-in tab. #>
    param([Parameter(Mandatory)][string]$TenantId, [string]$LoginHint = '', [switch]$InTab)
    $c = Get-AsoCustomer $TenantId
    if (-not $c -or $c.Source -eq 'Demo') { return [pscustomobject]@{ Ok = $true; Why = '' } }   # not a registered customer (yet) / demo: nothing to check
    $why = ''
    try { [void](Get-AsoToken -Tenant $c -Resource mde); return [pscustomobject]@{ Ok = $true; Why = '' } } catch { $why = [string]$_.Exception.Message -replace '^\w+:\s*', '' }
    if ($why -match 'not set up in this tenant') { Write-AsoLog "Defender for Endpoint reading for tenant ${TenantId}: skipped - $why"; return [pscustomobject]@{ Ok = $true; Why = 'Not set up in this tenant (no Defender for Endpoint) - nothing to approve.' } }
    if ($why -notmatch 'not been approved') { Write-AsoLog "Defender for Endpoint reading for tenant ${TenantId}: not checked - $why" 'WARN'; return [pscustomobject]@{ Ok = $false; Why = "Not checked: $why" } }
    try {
        if ($LoginHint -and -not $c.SignedInAs) { $c | Add-Member -NotePropertyName SignedInAs -NotePropertyValue $LoginHint -Force }
        [void](Grant-AsoMdeConsent -Tenant $c -Mode Read -InTab:$InTab)
        [pscustomobject]@{ Ok = $true; Why = '' }
    } catch {
        $w = Get-AsoAadstsShort ([string]$_.Exception.Message)
        Write-AsoLog "Defender for Endpoint reading for tenant ${TenantId} not approved during the sign-in: $w" 'WARN'
        [pscustomobject]@{ Ok = $false; Why = "Not approved ($w). An administrator of the customer can approve it later - ALSecuro asks again when Defender for Endpoint is first read." }
    }
}
# A customer that was added with its own sign-in AND sits under the partner tenant: the partner sign-in stays first (one sign-in covers them all).
# Only when Microsoft refuses the partner sign-in for such a customer, its own sign-in is used from then on (until ALSecuro is closed, or the partner signs in again).
# Pure GDAP customers never take this path: they are reached through the partner sign-in only.
function Test-AsoOwnSignInTenant($Tenant) { [bool]($Tenant -and $Tenant.Via -and [string]$Tenant.Source -notin 'GDAP', 'Demo') }
function Get-AsoPartnerRefused { $s = Get-AsoAuthState; if (-not $s.ContainsKey('PartnerRefused') -or $null -eq $s.PartnerRefused) { $s.PartnerRefused = [hashtable]::Synchronized(@{}) }; $s.PartnerRefused }
function Set-AsoPartnerRefused($Tenant, [ValidateSet('Ipps', 'Arm')][string]$Kind) { if (Test-AsoOwnSignInTenant $Tenant) { (Get-AsoPartnerRefused)["$Kind|$(([string]$Tenant.TenantId).ToLowerInvariant())"] = $true } }
function Test-AsoOwnRoute($Tenant, [ValidateSet('Ipps', 'Arm')][string]$Kind) { (Test-AsoOwnSignInTenant $Tenant) -and [bool](Get-AsoPartnerRefused)["$Kind|$(([string]$Tenant.TenantId).ToLowerInvariant())"] }
function Get-AsoIppsSessionKey($Tenant) {
    # the customer's own Purview sign-in, or (GDAP) the partner's Purview sign-in: Microsoft's Exchange / Security & Compliance client honours GDAP, so ONE partner sign-in reaches every customer
    $s = (Get-AsoAuthState).Sessions; $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    if ($s.ContainsKey("Ipps|$tid")) { return "Ipps|$tid" }
    if ($Tenant.Via -and -not (Test-AsoOwnRoute $Tenant 'Ipps')) { $k = "Ipps|$(([string]$Tenant.Via).ToLowerInvariant())"; if ($s.ContainsKey($k)) { return $k } }
    $null
}
function Get-AsoIppsToken($Tenant, [ValidateSet('ipps', 'exo')][string]$Resource = 'ipps') {
    $state = Get-AsoAuthState; $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    $c = $state.Tokens["Ipps|$tid|$Resource"]; if ($c -and $c.Expires -gt (Get-Date).AddMinutes(20)) { return @{ AccessToken = $c.AccessToken; Expires = $c.Expires } }
    $script:AsoIppsLastError = ''   # the reason belongs to THIS customer: never show the refusal of another customer
    $key = Get-AsoIppsSessionKey $Tenant; if (-not $key) { return $null }
    # one renewal per Purview sign-in at a time: Microsoft rotates the refresh token, and two renewals with the same old one
    # (parallel jobs, or many GDAP customers on ONE partner sign-in) can make the sign-in invalid
    Use-AsoRefreshLock "Ipps|$key" {
    $c = $state.Tokens["Ipps|$tid|$Resource"]; if ($c -and $c.Expires -gt (Get-Date).AddMinutes(20)) { return @{ AccessToken = $c.AccessToken; Expires = $c.Expires } }
    $sess = $state.Sessions[$key]; if (-not $sess) { return $null }
    $scope = if ($Resource -eq 'exo') { 'https://outlook.office365.com/.default' } else { $script:AsoIppsScope }
    $ProgressPreference = 'SilentlyContinue'
    try { $r = Invoke-RestMethod -TimeoutSec 30 -Method Post -Uri "https://login.microsoftonline.com/$tid/oauth2/v2.0/token" -Body @{ client_id = $(if ($sess.ClientId) { [string]$sess.ClientId } else { $script:AsoIppsClient }); grant_type = 'refresh_token'; refresh_token = $sess.RefreshToken; scope = "$scope offline_access" } }
    catch {
        $d = ''; try { $d = [string]$_.ErrorDetails.Message } catch { }
        $partner = ($key -ne "Ipps|$tid")
        # an expired / revoked sign-in is forgotten; a refusal by ONE GDAP customer (missing GDAP role, MFA demand) never drops the partner sign-in
        if ($d -match 'invalid_grant.*AADSTS(50173|700082|700084)|AADSTS(50173|700082|700084)' -or (-not $partner -and $d -match 'invalid_grant|interaction_required|AADSTS(65001)')) { $state.Sessions.Remove($key); Write-AsoLog "Exchange / Purview sign-in for '$($Tenant.DisplayName)' expired: $(Get-AsoAadstsShort $d)" 'WARN'; Save-AsoTokenCache }
        if ($partner) { $script:AsoIppsLastError = "The partner Purview sign-in cannot reach '$($Tenant.DisplayName)': $(if ($d.Length -gt 220) { $d.Substring(0, 220) } else { $d })"
            if ($d -notmatch 'AADSTS(50173|700082|700084)') { Set-AsoPartnerRefused $Tenant 'Ipps' } }   # a refusal for THIS customer (not an ended partner sign-in): its own sign-in is offered next
        return $null
    }
    if ($r.refresh_token -and $r.refresh_token -ne $sess.RefreshToken) { $sess.RefreshToken = $r.refresh_token; Save-AsoTokenCache }
    $e = (Get-Date).AddSeconds([int]$r.expires_in - 120); $state.Tokens["Ipps|$tid|$Resource"] = @{ AccessToken = $r.access_token; Expires = $e }
    @{ AccessToken = $r.access_token; Expires = $e }
    }
}
function Get-AsoArmFallbackSession($Tenant) {
    # Azure READ access without a second sign-in: when Azure and Graph use the same (ALSecuro Assessment) app, the remembered read-only customer sign-in can be redeemed for Azure Resource Manager too.
    # this only works when the app was approved for the Azure management API (Connect Azure did that once); the Azure session made from it is then remembered like any Azure sign-in
    $same = (Get-AsoClientId 'Arm') -eq (Get-AsoClientId 'Graph') -or ($Tenant.Via -and (Test-AsoGdapAppReady) -and (Get-AsoGdapAppsVer) -ge 2)   # GDAP: partner sign-in and partner Azure use the same ALSecuro app
    if (-not $same) { return $null }
    $s = Get-AsoAuthState; $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    if ($s.ArmFallbackFail -and $s.ArmFallbackFail[$tid] -and ((Get-Date) - $s.ArmFallbackFail[$tid]).TotalHours -lt 6) { return $null }   # Azure was refused recently: do not try again every round
    $g = $s.Sessions["Graph|$tid"]; if (-not $g -and $Tenant.Via) { $g = $s.Sessions["Graph|$(([string]$Tenant.Via).ToLowerInvariant())"] }
    $g
}
function Test-AsoSignedIn {
    param($Tenant, [ValidateSet('Graph', 'Arm', 'GraphWrite', 'ArmWrite')][string]$Client = 'Graph')
    if ($script:AsoHttpHandler) { return $true }
    if ($Client -eq 'Graph') { return ((Get-AsoSessionState $Tenant) -eq 'signed-in') }
    $s = Get-AsoAuthState
    $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    if ($s.Sessions.ContainsKey("$Client|$tid")) { return $true }
    if ($Client -eq 'GraphWrite' -and (Test-AsoPartnerWriteRoute $Tenant) -and (Get-AsoPartnerWriteSession ([string]$Tenant.Via))) { return $true }   # GDAP: the partner's one sign-in for changes
    if ($Client -in 'Arm', 'ArmWrite' -and $Tenant.Via -and -not (Test-AsoOwnRoute $Tenant 'Arm') -and $s.Sessions.ContainsKey("$Client|$(([string]$Tenant.Via).ToLowerInvariant())")) { return $true }   # GDAP: one partner Azure sign-in reaches every customer (CSP / AOBO)
    if ($Client -eq 'Arm' -and (Get-AsoArmFallbackSession $Tenant)) { return $true }
    $false
}

function Get-AsoToken {
    param([Parameter(Mandatory)]$Tenant, [ValidateSet('graph', 'arm', 'graphwrite', 'armwrite', 'mde', 'mdewrite')][string]$Resource = 'graph')
    if ($script:AsoHttpHandler) { return 'demo-token' }   # demo / test transport: no real sign-in
    $state = Get-AsoAuthState
    $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    $client = switch ($Resource) { 'arm' { 'Arm' } 'armwrite' { 'ArmWrite' } 'graphwrite' { 'GraphWrite' } 'mdewrite' { 'GraphWrite' } default { 'Graph' } }   # Defender for Endpoint: same sign-in, other resource
    $authority = $tid
    $cacheKey = "$client|$tid|$Resource$(if ($authority -ne $tid) { '|lh' })"
    $c = $state.Tokens[$cacheKey]
    if ($c -and $c.Expires -gt (Get-Date)) {
        if (-not $c.Partner) { return $c.AccessToken }
        # a token made from the partner sign-in for changes is only used while that sign-in is alive
        $ps0 = Get-AsoPartnerWriteSession ([string]$c.Partner); if ($ps0) { $ps0.LastUsed = (Get-Date); return $c.AccessToken }
    }

    $sess = $state.Sessions["$client|$tid"]
    $sessKey = "$client|$tid"
    # a GDAP customer's own leftover sign-in (from an earlier consent or fallback) that Microsoft already refused must not shadow the working partner sign-in
    if ($sess -and $sess.DeadToken -and $sess.DeadToken -eq $sess.RefreshToken -and $Tenant.Via -and [string]$Tenant.Source -ne 'Direct' -and $client -in 'Graph', 'Arm' -and $state.Sessions["$client|$(([string]$Tenant.Via).ToLowerInvariant())"]) {
        $state.Sessions.Remove($sessKey); $state.NeedsReauth.Remove($sessKey); $sess = $null; Save-AsoTokenCache
    }
    if (-not $sess -and $Tenant.Via -and $client -in 'Graph', 'Arm', 'ArmWrite' -and -not ($client -in 'Arm', 'ArmWrite' -and (Test-AsoOwnRoute $Tenant 'Arm'))) { $k2 = "$client|$(([string]$Tenant.Via).ToLowerInvariant())"; if ($state.Sessions[$k2]) { $sessKey = $k2; $sess = $state.Sessions[$k2] } }
    # changes in a GDAP customer: the partner's ONE write sign-in (ALSecuro write app), when the customer has no write sign-in of its own
    $pw = $false
    if (-not $sess -and $client -eq 'GraphWrite' -and (Test-AsoPartnerWriteRoute $Tenant)) { $ps = Get-AsoPartnerWriteSession ([string]$Tenant.Via); if ($ps) { $sess = $ps; $sessKey = "GraphWritePartner|$(([string]$Tenant.Via).ToLowerInvariant())"; $pw = $true; $ps.LastUsed = (Get-Date) } }
    $fromGraph = $false
    if (-not $sess -and $client -eq 'Arm') { $gs = Get-AsoArmFallbackSession $Tenant; if ($gs) { $sess = @{ RefreshToken = $gs.RefreshToken; Account = $gs.Account; HomeTenantId = $gs.HomeTenantId; ClientId = [string]$gs.ClientId }; $fromGraph = $true } }
    $viaRoute = ($sessKey -ne "$client|$tid") -or ($fromGraph -and -not $state.Sessions.ContainsKey("Graph|$tid"))
    if ($sess -and $viaRoute -and $Tenant.Via -and -not (Test-AsoGdapUsable $Tenant)) {
        # the partner route only works while the GDAP relationship is active: never try it for an expired / pending / terminated one
        throw "GdapInactive: $(Get-AsoGdapText $Tenant)"
    }
    if (-not $sess) { throw $(if ($client -eq 'GraphWrite') { "NotSignedIn: changes are not enabled for '$($Tenant.DisplayName)'. Use 'Enable changes' first." } else { "NotSignedIn: no active $client sign-in for '$($Tenant.DisplayName)'. Use Sign in." }) }

    $scope = if ($Resource -in 'arm', 'armwrite') { 'https://management.azure.com/.default' } elseif ($Resource -in 'mde', 'mdewrite') { 'https://api.securitycenter.microsoft.com/.default' } else { 'https://graph.microsoft.com/.default' }
    # one renewal per customer + resource at a time: parallel jobs asking at the same moment wait for the first one and reuse its token
    # (per customer, not per partner sign-in, so hundreds of GDAP customers still renew in parallel)
    $locks = Get-AsoRefreshLocks; $lk = $locks[$cacheKey]
    if (-not $lk) { [System.Threading.Monitor]::Enter($locks.SyncRoot); try { $lk = $locks[$cacheKey]; if (-not $lk) { $lk = New-Object object; $locks[$cacheKey] = $lk } } finally { [System.Threading.Monitor]::Exit($locks.SyncRoot) } }
    $lockTaken = $false
    try {
        [System.Threading.Monitor]::Enter($lk, [ref]$lockTaken)
        $c = $state.Tokens[$cacheKey]
        if ($c -and $c.Expires -gt (Get-Date)) { return $c.AccessToken }
        # Microsoft already refused THIS refresh token (expired, revoked, consent removed): callers waiting on the lock, and every later read,
        # get the answer at once instead of sending the dead token again (a new sign-in replaces the session and so clears this)
        if ($sess.DeadToken -and $sess.DeadToken -eq $sess.RefreshToken) { throw "NeedsReauth: the sign-in for '$($Tenant.DisplayName)' has expired or was revoked. Use Re-authenticate." }
        $ProgressPreference = 'SilentlyContinue'
        try {
            $r = Invoke-AsoRefreshToken -Session $sess -Client $client -Authority $authority -Scope "$scope offline_access"
            if ($sessKey -and $state.Sessions[$sessKey] -and -not $state.Sessions[$sessKey].ClientId -and $sess.ClientId) { $state.Sessions[$sessKey].ClientId = $sess.ClientId; if ($client -eq 'Graph') { Save-AsoTokenCache } }
        } catch {
            $detail = ''; try { $detail = [string]$_.ErrorDetails.Message } catch { }
            if ($Resource -in 'mde', 'mdewrite') {
                # Defender for Endpoint is optional: a refusal never marks the Microsoft 365 sign-in as expired or the customer as 'needs consent'
                $why = if ($detail -match 'AADSTS500011|AADSTS650057') { 'Defender for Endpoint is not set up in this tenant (no Defender for Endpoint / Defender for Business licence, or it was never opened in security.microsoft.com).' }
                elseif ($detail -match 'AADSTS65001|consent_required|AADSTS90094') { if ([string]$Tenant.Source -eq 'GDAP' -and (Test-AsoGdapAppReady)) { Get-AsoMdeGdapText } elseif ([string]$Tenant.Source -eq 'GDAP') { "Defender for Endpoint has not been approved for ALSecuro in this customer yet. Press 'Approve Defender for Endpoint access': an administrator account of the customer itself approves it on Microsoft's consent screen - then go Back and press Next again." } else { "Defender for Endpoint has not been approved for ALSecuro in this customer yet. Use Re-authenticate on the Customers page (it is approved on the same Microsoft screen as the sign-in), or press 'Approve Defender for Endpoint access' - then go Back and press Next again." } }
                elseif ($detail -match 'invalid_grant|interaction_required|AADSTS(50076|50079|50173|700082)') { 'the sign-in has to be renewed (Re-authenticate).' }
                else { "Microsoft refused the Defender for Endpoint sign-in ($(if ($detail.Length -gt 160) { $detail.Substring(0, 160) } else { $detail }))." }
                throw "MdeNotAvailable: $why"
            }
            if ($pw) {
                # the partner sign-in for changes: a refusal never marks the customer's READ sign-in, consent or 'blocked' state
                if ($detail -match 'AADSTS(50173|700082|700084|70043)') { Disconnect-AsoPartnerWrite ([string]$Tenant.Via) 'Microsoft no longer accepts it'; throw "NotSignedIn: the partner sign-in for changes has expired. Sign in again for the GDAP customers." }
                if ($detail -notmatch 'AADSTS|invalid_grant|interaction_required|consent_required|invalid_scope|unauthorized_client') { throw }
                throw "WriteRefused: Microsoft refused the partner sign-in for changes in '$($Tenant.DisplayName)' ($(Get-AsoAadstsShort $detail)). Check that the ALSecuro write app is approved in this customer and that the GDAP relationship is active - or sign in with an admin of the customer for this one."
            }
            # only a real refusal by Microsoft is remembered (6 hours); a timeout or server error is tried again at the next read
            if ($fromGraph -and $detail -notmatch 'AADSTS|invalid_grant|interaction_required|consent_required|invalid_scope|unauthorized_client') { throw }
            if ($fromGraph) { if (-not $state.ArmFallbackFail) { $state.ArmFallbackFail = [hashtable]::Synchronized(@{}) }; $state.ArmFallbackFail[$tid] = Get-Date; throw "NotSignedIn: Azure is not connected for '$($Tenant.DisplayName)' (the Azure management permission was not approved with the customer sign-in). Press Connect Azure on the Customers page. $(if ($detail.Length -gt 160) { $detail.Substring(0, 160) } else { $detail })" }
            $viaPartner = ($sessKey -ne "$client|$tid")
            # (never for a customer that was onboarded directly: its own sign-in is renewed with Re-authenticate, not silently replaced by the partner route)
            if (-not $viaPartner -and $Tenant.Via -and [string]$Tenant.Source -ne 'Direct' -and $client -in 'Graph', 'Arm' -and $state.Sessions["$client|$(([string]$Tenant.Via).ToLowerInvariant())"] -and $detail -match 'invalid_grant|interaction_required') {
                # an old per-customer GDAP session (from an earlier consent) expired: drop it and read through the partner sign-in again
                $state.Sessions.Remove($sessKey); $state.NeedsReauth.Remove($sessKey); Save-AsoTokenCache
                Write-AsoLog "GDAP customer '$($Tenant.DisplayName)': old customer sign-in expired - using the partner sign-in again" 'INFO'
                return (Get-AsoToken -Tenant $Tenant -Resource $Resource)
            }
            if ($viaPartner -and $client -eq 'Graph' -and $detail -match 'invalid_grant|interaction_required' -and $detail -notmatch 'AADSTS(50173|700082|700084)') {
                # is it the CUSTOMER refusing (its MFA / CA) or the PARTNER sign-in that ran out (sign-in frequency, password change...)? Ask the partner tenant itself (remembered 2 minutes).
                $pWhy = Test-AsoPartnerSession -SessionKey $sessKey -Session $sess -Client $client
                if ($pWhy) {
                    $state.NeedsReauth[$sessKey] = $pWhy
                    Write-AsoLog "The partner sign-in needs to be renewed ($sessKey): $pWhy" 'WARN'
                    throw "NeedsReauth: the partner sign-in has expired ($pWhy). Use Partner sign-in to renew it - this covers every GDAP customer."
                }
            }
            if ($viaPartner -and $client -in 'Arm', 'ArmWrite' -and $detail -notmatch 'AADSTS(50173|700082|700084)') { Set-AsoPartnerRefused $Tenant 'Arm'; throw "AzureSignInRefused: Microsoft refused the partner sign-in into the tenant of '$($Tenant.DisplayName)' ($(if ($detail.Length -gt 200) { $detail.Substring(0, 200) } else { $detail }))" }   # one customer refusing Azure never marks the partner sign-in
            if ($viaPartner -and $detail -match 'consent_required|AADSTS(65001|650052|90094|500011|70011)') {
                $state.NeedsConsent[$tid] = $(if ($detail.Length -gt 200) { $detail.Substring(0, 200) } else { $detail })
                Write-AsoLog "Customer '$($Tenant.DisplayName)' has not approved the ALSecuro app yet" 'WARN'
                throw "ConsentRequired: '$($Tenant.DisplayName)' has not approved the ALSecuro app yet. Use Grant access."
            }
            # GDAP: an MFA / Conditional Access demand of ONE customer must not mark the partner sign-in (and so every GDAP customer) as expired
            if ($viaPartner -and $detail -notmatch 'invalid_grant.*AADSTS(50173|700082|700084)|AADSTS(50173|700082|700084)') { (Get-AsoBlocked)[$tid] = @{ Reason = (Get-AsoAadstsShort $detail); Since = Get-Date }; throw "CustomerSignInBlocked: the sign-in to '$($Tenant.DisplayName)' was refused by this customer (for example MFA or Conditional Access of the customer): $(if ($detail.Length -gt 200) { $detail.Substring(0, 200) } else { $detail })" }
            if ($detail -match 'invalid_grant|interaction_required|consent_required|AADSTS(50173|700082|50076|50079|65001|70043|50078)') {
                $why = Get-AsoRenewReason $detail
                # a write sign-in is never remembered or renewed by Re-authenticate: it is dropped, so "Enable changes" is offered again
                if ($client -in 'GraphWrite', 'ArmWrite' -and -not $viaPartner) { $state.Sessions.Remove($sessKey); $state.NeedsReauth.Remove($sessKey); $state.Tokens.Remove($cacheKey); throw "NotSignedIn: the sign-in that allows changes for '$($Tenant.DisplayName)' has expired ($why). Use 'Enable changes' again." }
                # several reads ask at the same time (alerts, dashboard, permission check): the reason is logged once, not once per read
                $first = $false; [System.Threading.Monitor]::Enter($state.NeedsReauth.SyncRoot); try { $first = $state.NeedsReauth[$sessKey] -ne $why; $state.NeedsReauth[$sessKey] = $why } finally { [System.Threading.Monitor]::Exit($state.NeedsReauth.SyncRoot) }
                if ($first) { Write-AsoLog "Sign-in for '$($Tenant.DisplayName)' needs to be renewed ($sessKey): $why" 'WARN' }
                if (-not $fromGraph -and $sess.RefreshToken) { $sess.DeadToken = $sess.RefreshToken }
                throw "NeedsReauth: the sign-in for '$($Tenant.DisplayName)' has expired or was revoked. Use Re-authenticate."
            }
            throw
        }
        if ($Resource -eq 'graphwrite' -and $sess.Scopes -and -not $pw) {
            # A renewed token must carry what was approved at "Enable changes". When it does not (Microsoft can take a moment after a new approval), ask again -
            # first for the permissions by name (Microsoft's own client only; ALSecuro's own write app has a fixed list), then once more as before. A token request, never a change.
            $lack = @(Get-AsoTokenLack $r.access_token $sess.Scopes)
            for ($try = 1; $lack.Count -and $try -le 2; $try++) {
                Start-Sleep -Seconds $(if ($null -ne $script:AsoTokenRetryWaitSec) { [int]$script:AsoTokenRetryWaitSec } else { 4 })
                $named = ($try -eq 1 -and [string]$sess.ClientId -eq [string]$script:AsoClients.GraphWrite)
                $sc2 = if ($named) { (@(@($sess.Scopes) | Where-Object { [string]$_ -like '*.*' -and [string]$_ -notmatch '^https?:|\.default$' } | ForEach-Object { "https://graph.microsoft.com/$_" }) + 'offline_access') -join ' ' } else { "$scope offline_access" }
                try {
                    $r2 = Invoke-AsoRefreshToken -Session $sess -Client $client -Authority $authority -Scope $sc2
                    if ($r2.refresh_token) { $sess.RefreshToken = $r2.refresh_token }
                    $l2 = @(Get-AsoTokenLack $r2.access_token $sess.Scopes); if ($r2.access_token -and $l2.Count -lt $lack.Count) { $r = $r2; $lack = $l2 }
                } catch { }   # the first token stays in use: a refused extra request never drops the sign-in
            }
            if ($lack.Count) { Write-AsoLog "The sign-in for changes of '$($Tenant.DisplayName)' was renewed, but Microsoft left out permissions that were approved: $($lack -join ', '). Changes that need them are not started; press 'Enable changes' again." 'WARN' }
        }
        if ($r.refresh_token -and $r.refresh_token -ne $sess.RefreshToken) { $sess.RefreshToken = $r.refresh_token; if ($client -in 'Graph', 'Arm' -and -not $fromGraph) { Save-AsoTokenCache } }   # Microsoft rotates refresh tokens: the newest one is what is remembered
        if ($fromGraph -and $state.Sessions.ContainsKey("Graph|$tid")) { $state.Sessions["Arm|$tid"] = @{ RefreshToken = $(if ($r.refresh_token) { $r.refresh_token } else { $sess.RefreshToken }); Account = $sess.Account; HomeTenantId = $sess.HomeTenantId; ClientId = [string]$sess.ClientId }; Write-AsoLog "Azure read access for '$($Tenant.DisplayName)' taken from the customer sign-in (no extra Azure sign-in)" ; Save-AsoTokenCache }
        if ($pw) { $state.Tokens[$cacheKey] = @{ AccessToken = $r.access_token; Expires = (Get-Date).AddSeconds([int]$r.expires_in - 120); Partner = ([string]$Tenant.Via).ToLowerInvariant() }; return $r.access_token }
        if (-not $fromGraph) { $sess.LastRenewed = (Get-Date).ToUniversalTime().ToString('o') }; $state.NeedsReauth.Remove($sessKey); $state.NeedsConsent.Remove($tid); (Get-AsoBlocked).Remove($tid)
        $state.Tokens[$cacheKey] = @{ AccessToken = $r.access_token; Expires = (Get-Date).AddSeconds([int]$r.expires_in - 120) }
        $r.access_token
    }
    finally { if ($lockTaken) { [System.Threading.Monitor]::Exit($lk) } }
}

function Test-AsoPartnerSession {
    <# '' when the partner refresh token still works in the PARTNER's own tenant, otherwise the short reason. Remembered for 2 minutes per session. #>
    param([string]$SessionKey, $Session, [string]$Client = 'Graph')
    if (-not $script:AsoPartnerCheck) { $script:AsoPartnerCheck = @{} }
    $c = $script:AsoPartnerCheck[$SessionKey]; if ($c -and ((Get-Date) - $c.at).TotalMinutes -lt 2) { return $c.why }
    $ptid = ($SessionKey -split '\|', 2)[1]; $why = ''
    try {
        $r = Invoke-RestMethod -TimeoutSec 30 -Method Post -Uri "https://login.microsoftonline.com/$ptid/oauth2/v2.0/token" -Body @{ client_id = $(if ($Session.ClientId) { [string]$Session.ClientId } else { Get-AsoClientId $Client }); grant_type = 'refresh_token'; refresh_token = $Session.RefreshToken; scope = 'https://graph.microsoft.com/.default offline_access' }
        if ($r.refresh_token) { $Session.RefreshToken = $r.refresh_token; Save-AsoTokenCache }
    } catch {
        $d = ''; try { $d = [string]$_.ErrorDetails.Message } catch { }; if (-not $d) { $d = [string]$_.Exception.Message }
        if ($d -match 'invalid_grant|interaction_required') { $why = Get-AsoAadstsShort $d; if (-not $why) { $why = 'refused' } }
    }
    $script:AsoPartnerCheck[$SessionKey] = @{ at = Get-Date; why = $why }
    $why
}
function Remove-AsoTenantSessions {
    # forget every sign-in of removed customers (Graph read / write, Azure, Exchange...): keys are "<kind>|<tenantId>" and tokens "<kind>|<tenantId>|<resource>".
    # A partner session (GDAP) stays while another customer still uses it.
    param([string[]]$TenantIds)
    $s = Get-AsoAuthState; $keep = @{}; foreach ($c in @(Get-AsoCustomers)) { if ($c.Via) { $keep[([string]$c.Via).ToLowerInvariant()] = 1 } }
    $n = 0
    foreach ($id in @($TenantIds | ForEach-Object { ([string]$_).ToLowerInvariant() })) {
        if ($keep.ContainsKey($id)) { continue }
        foreach ($h in @($s.Sessions, $s.Tokens, $s.NeedsReauth, $s.NeedsConsent)) { if ($null -eq $h) { continue }; foreach ($k in @($h.Keys)) { $p = ([string]$k).Split('|'); $kt = if ($p.Count -ge 2) { $p[1] } else { $p[0] }; if ($kt.ToLowerInvariant() -eq $id) { $h.Remove($k); $n++ } } }
    }
    if ($n) { try { Save-AsoTokenCache } catch { } }
}
function Get-AsoRefreshClients([string]$Client) {
    # app ids a session of this kind can have been issued with: the configured one first, then the ALSecuro apps (even when switched off in config/app.json), then the Microsoft fallback
    $own = @(); foreach ($n in $(if ($Client -in 'GraphWrite', 'ArmWrite', 'MdeWrite') { 'enforceAppId', 'assessmentAppId' } else { 'assessmentAppId', 'enforceAppId' })) { $v = [string](Get-AsoLocalSetting $n ''); if ($v) { $own += $v }; $e = (Get-AsoConfig).entraApps; if ($e -and $e.PSObject.Properties[$n] -and $e.$n) { $own += [string]$e.$n } }
    @(@(Get-AsoClientId $Client) + $own + @($script:AsoClients.Graph, $script:AsoClients.Arm) | Where-Object { $_ } | Select-Object -Unique)
}
function Invoke-AsoRefreshToken {
    <# Redeems a refresh token with the app that issued it. A session saved before ALSecuro remembered the app (or after config/app.json changed) does not know it:
       then the known clients are tried in turn, and the one that works is stored on the session. #>
    param([Parameter(Mandatory)]$Session, [string]$Client, [string]$Authority, [string]$Scope)
    $cands = if ($Session.ClientId) { @([string]$Session.ClientId) } else { Get-AsoRefreshClients $Client }
    $first = $null
    foreach ($cid in $cands) {
        try {
            $r = Invoke-RestMethod -TimeoutSec 30 -Method Post -Uri "https://login.microsoftonline.com/$Authority/oauth2/v2.0/token" -Body @{ client_id = $cid; grant_type = 'refresh_token'; refresh_token = $Session.RefreshToken; scope = $Scope }
            if (-not $Session.ClientId) { $Session.ClientId = $cid; if ($cid -ne $cands[0]) { Write-AsoLog "Sign-in renewed with app $cid (the app that issued it) - remembered for next time" 'INFO' } }
            return $r
        } catch {
            if (-not $first) { $first = $_ }; $d = ''; try { $d = [string]$_.ErrorDetails.Message } catch { }
            # only 'wrong app for this token' errors try the next client; anything else (expired, MFA, Conditional Access...) is the real answer
            if ($Session.ClientId -or $d -notmatch 'AADSTS(65001|70000|700016|7000218|70002|50011|90094|650057)|unauthorized_client|invalid_client') { throw }
        }
    }
    # every app refused: the answer of the FIRST app (the configured one, normally the issuer) is the real reason - the later ones only say 'not my token'
    if ($cands.Count -gt 1) { Write-AsoLog "Sign-in renewal: none of the $($cands.Count) known apps could renew this sign-in (the app may have been removed from the customer) - Re-authenticate is needed" 'WARN' }
    throw $first
}
function Invoke-AsoSessionKeepAlive {
    <# Keeps the REMEMBERED READ sign-ins alive, like other MSP tools do: each Microsoft 365 (Graph), Azure (Arm) and Exchange / Purview (Ipps)
       sign-in - direct or GDAP partner - is renewed once a day with the app that issued it and the same read permission it already has.
       Microsoft then hands out a new refresh token, so a sign-in in regular use never reaches its inactivity limit; a revoked one is found early.
       Write sign-ins ('Enable changes') are never touched. No new permissions are asked for. Tokens are never logged. #>
    param([switch]$Force, [int]$MinHours = 20)
    $st = Get-AsoAuthState; $sum = [ordered]@{ Renewed = 0; Skipped = 0; NeedsReauth = 0; Errors = 0 }
    foreach ($key in @((Get-AsoTokenCacheSessions).Keys)) {
        $sess = $st.Sessions[$key]; if (-not $sess -or -not $sess.RefreshToken) { continue }
        $kind, $tid = ([string]$key).Split('|', 2)
        if ($kind -notin 'Graph', 'Arm', 'Ipps') { continue }   # read sign-ins only (Get-AsoTokenCacheSessions already excludes the write kinds)
        $last = [datetime]::MinValue; if ($sess.LastRenewed) { try { $last = [datetime]::Parse([string]$sess.LastRenewed, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() } catch { } }
        if (-not $Force -and ((Get-Date) - $last).TotalHours -lt $MinHours) { $sum.Skipped++; continue }
        if ($sess.DeadToken -and $sess.DeadToken -eq $sess.RefreshToken) { $sum.NeedsReauth++; continue }   # Microsoft already refused this token: never send it again
        $scope = switch ($kind) { 'Arm' { 'https://management.azure.com/.default' } 'Ipps' { $script:AsoIppsScope } default { 'https://graph.microsoft.com/.default' } }
        try {
            # the same lock a report uses for this sign-in (Get-AsoIppsToken: "Ipps|<session key>", Get-AsoToken: "<kind>|<tenant>|<resource>"), so the two never renew at the same moment
            $lockName = if ($kind -eq 'Ipps') { "Ipps|$key" } else { "$key|$($kind.ToLowerInvariant())" }
            Use-AsoRefreshLock $lockName {
                $r = if ($kind -eq 'Ipps') {
                    Invoke-RestMethod -TimeoutSec 30 -Method Post -Uri "https://login.microsoftonline.com/$tid/oauth2/v2.0/token" -Body @{ client_id = $(if ($sess.ClientId) { [string]$sess.ClientId } else { $script:AsoIppsClient }); grant_type = 'refresh_token'; refresh_token = $sess.RefreshToken; scope = "$scope offline_access" }
                } else { Invoke-AsoRefreshToken -Session $sess -Client $kind -Authority $tid -Scope "$scope offline_access" }
                if ($r.refresh_token) { $sess.RefreshToken = [string]$r.refresh_token }
                $sess.LastRenewed = (Get-Date).ToUniversalTime().ToString('o')
                if ($r.access_token -and $r.expires_in) {
                    $res = switch ($kind) { 'Arm' { 'arm' } 'Ipps' { 'ipps' } default { 'graph' } }
                    $st.Tokens["$kind|$tid|$res"] = @{ AccessToken = [string]$r.access_token; Expires = (Get-Date).AddSeconds([int]$r.expires_in - 120) }
                }
            }
            $st.NeedsReauth.Remove($key); $sum.Renewed++
        } catch {
            $d = ''; try { $d = [string]$_.ErrorDetails.Message } catch { }; if (-not $d) { $d = [string]$_.Exception.Message }
            if ($d -match 'invalid_grant|interaction_required') {
                # a real refusal by Microsoft (revoked, password change, Conditional Access, account disabled...): flagged so the operator sees WHY
                $why = Get-AsoRenewReason $d; $st.NeedsReauth[$key] = $why; $sess.DeadToken = $sess.RefreshToken; $sum.NeedsReauth++
                Write-AsoLog "Remembered $kind sign-in ($tid, $($sess.Account)) needs to be renewed: $why" 'WARN'
            } else {
                # network error, timeout, Microsoft busy: nothing is marked - the next round tries again
                $sum.Errors++; Write-AsoLog "Keep-alive of the $kind sign-in ($tid) did not reach Microsoft - tried again later: $(Get-AsoAadstsShort $d)" 'INFO'
            }
        }
    }
    if ($sum.Renewed -or $sum.NeedsReauth) { Save-AsoTokenCache }
    [pscustomobject]$sum
}
function Get-AsoRememberedSessions {
    <# The remembered read sign-ins for the Security page - never a token: kind, tenant, account, last renewal and state only. #>
    $st = Get-AsoAuthState; $names = @{}; foreach ($c in @(Get-AsoCustomers)) { $names[([string]$c.TenantId).ToLowerInvariant()] = [string]$c.DisplayName }
    $vias = @{}; foreach ($c in @(Get-AsoCustomers)) { if ($c.Via) { $v = ([string]$c.Via).ToLowerInvariant(); $vias[$v] = 1 + [int]$vias[$v] } }
    foreach ($key in @((Get-AsoTokenCacheSessions).Keys | Sort-Object)) {
        $s0 = $st.Sessions[$key]; $kind, $tid = ([string]$key).Split('|', 2)
        $why = [string]$st.NeedsReauth[$key]
        [pscustomobject]@{
            kind        = $(switch ($kind) { 'Arm' { 'Azure (read)' } 'Ipps' { 'Exchange / Purview (read)' } default { 'Microsoft 365 (read)' } })
            tenantId    = $tid
            tenant      = $(if ($vias[$tid]) { "Partner sign-in (GDAP) - reaches $($vias[$tid]) customer(s)" } elseif ($names[$tid]) { $names[$tid] } else { $tid })
            account     = [string]$s0.Account
            lastRenewed = [string]$s0.LastRenewed
            state       = $(if ($why) { "Re-authenticate: $why" } else { 'OK' })
        }
    }
}
function Disconnect-AsoAll { $s = Get-AsoAuthState; $s.Sessions.Clear(); $s.Tokens.Clear(); $s.NeedsReauth.Clear(); $s.NeedsConsent.Clear(); Clear-AsoTokenCache; Write-AsoLog 'All sessions cleared (including remembered sign-ins)' }


# ---------- remembered sign-ins (encrypted with Windows DPAPI, this Windows user only) ----------
# Remembered: the read-only Microsoft Graph sessions, the Exchange Online / Purview (IPPS) sessions and the Azure sessions (direct and GDAP partner).
# Write sessions (GraphWrite / ArmWrite / MdeWrite - 'Enable changes') are never stored.
function Get-AsoTokenCacheSessions {
    # the sessions that are remembered (one place, so the test checks exactly what is saved)
    $st = Get-AsoAuthState; $o = [ordered]@{}
    foreach ($k in @($st.Sessions.Keys)) { if ([string]$k -match '^(Graph|Ipps|Arm)\|') { $s0 = $st.Sessions[$k]; $o[$k] = @{ RefreshToken = [string]$s0.RefreshToken; Account = [string]$s0.Account; HomeTenantId = [string]$s0.HomeTenantId; Scopes = @($s0.Scopes | Where-Object { $_ }); ClientId = [string]$s0.ClientId; LastRenewed = [string]$s0.LastRenewed } } }
    $o
}
function Get-AsoTokenCachePath { Join-Path (Get-AsoSubDir 'tokens') 'graph-sessions.dpapi' }

function Save-AsoTokenCache {
    if (-not $IsWindows) { return }
    if (-not (Get-AsoLocalSetting 'rememberSignIns' $true)) { return }
    try {
        $o = Get-AsoTokenCacheSessions   # Exchange / Purview and Azure too: reports must not lose them at every restart
        $json = $o | ConvertTo-Json -Depth 4 -Compress
        $enc = ConvertFrom-SecureString (ConvertTo-SecureString $json -AsPlainText -Force)   # DPAPI, CurrentUser scope
        $f = Get-AsoTokenCachePath; $dir = Split-Path $f
        if (-not (Test-Path (Join-Path $dir '.protected'))) { Protect-AsoFolder $dir; Set-Content (Join-Path $dir '.protected') 'x' -Encoding ASCII }
        $m = New-Object System.Threading.Mutex($false, 'ALSecuro-token-cache'); $got = $false
        try { try { $got = $m.WaitOne(10000) } catch [System.Threading.AbandonedMutexException] { $got = $true }
            $tmp = "$f.$([guid]::NewGuid().ToString('N')).tmp"; [IO.File]::WriteAllText($tmp, $enc, [Text.Encoding]::ASCII)   # never a half-written cache: write aside, then replace
            if ([IO.File]::Exists($f)) { [IO.File]::Replace($tmp, $f, [NullString]::Value) } else { [IO.File]::Move($tmp, $f) }
        } finally { if ($got) { try { $m.ReleaseMutex() } catch { } }; $m.Dispose() }
    } catch { Write-AsoLog "Could not save remembered sign-ins: $($_.Exception.Message)" 'WARN' }
}

function Restore-AsoTokenCache {
    if (-not $IsWindows) { return 0 }
    $f = Get-AsoTokenCachePath; if (-not (Test-Path $f)) { return 0 }
    if (-not (Get-AsoLocalSetting 'rememberSignIns' $true)) { return 0 }
    try {
        $sec = ConvertTo-SecureString ([IO.File]::ReadAllText($f).Trim())
        $json = ConvertFrom-SecureString $sec -AsPlainText; $o = $json | ConvertFrom-Json; $st = Get-AsoAuthState; $n = 0
        foreach ($p in $o.PSObject.Properties) { $st.Sessions[$p.Name] = @{ RefreshToken = [string]$p.Value.RefreshToken; Account = [string]$p.Value.Account; HomeTenantId = [string]$p.Value.HomeTenantId; Scopes = @($p.Value.Scopes | Where-Object { $_ }); ClientId = [string]$p.Value.ClientId; LastRenewed = [string]$p.Value.LastRenewed }; $n++ }
        Write-AsoLog "Restored $n remembered sign-in(s)"; $n
    } catch { Write-AsoLog "Remembered sign-ins could not be read (different Windows user or corrupted): $($_.Exception.Message)" 'WARN'; 0 }
}

function Clear-AsoTokenCache { $f = Get-AsoTokenCachePath; if (Test-Path $f) { Remove-Item $f -Force -ErrorAction SilentlyContinue } }

function Get-AsoSessionState {
    <# 'signed-in' | 'reauth' | 'none' | 'partner-reauth' | 'partner-none' | 'gdap-inactive' (the GDAP relationship is not active) for a customer #>
    param($Tenant)
    $st = Get-AsoAuthState; $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    $key = "Graph|$tid"
    if ($st.NeedsConsent.ContainsKey($tid) -and -not $st.Sessions.ContainsKey($key)) { return 'consent' }
    if ($st.Sessions.ContainsKey($key) -and -not ($Tenant.Via -and $st.NeedsReauth.ContainsKey($key))) { if ($st.NeedsReauth.ContainsKey($key)) { return 'reauth' } else { return 'signed-in' } }
    if ($Tenant.Via) {
        $pk = "Graph|$(([string]$Tenant.Via).ToLowerInvariant())"
        if ($st.Sessions.ContainsKey($pk)) { if (-not (Test-AsoGdapUsable $Tenant)) { return 'gdap-inactive' }; if ($st.NeedsReauth.ContainsKey($pk)) { return 'partner-reauth' } else { return 'signed-in' } }
        return 'partner-none'
    }
    if ($st.NeedsReauth.ContainsKey($key)) { return 'reauth' }
    'none'
}

function Grant-AsoConsent {
    <# Interactive sign-in INTO one customer tenant with the ALSecuro app and the consent prompt forced - for GDAP customers (the partner admin approves the app for the customer) and for customers whose admin has not approved yet. #>
    param([Parameter(Mandatory)]$Tenant, [ValidateSet('Graph', 'GraphWrite')][string]$Kind = 'Graph', [string[]]$Scopes = @())
    $state = Get-AsoAuthState; $tid = ([string]$Tenant.TenantId).ToLowerInvariant()
    $scopes = Get-AsoGraphScopeList $Kind; if (-not $scopes) { $list = if ($Scopes.Count) { @($script:AsoBaseScopes + $Scopes | Select-Object -Unique) } elseif ($Kind -eq 'Graph') { Get-AsoAllReadScopes } else { $script:AsoWriteScopes }; $scopes = $list | ForEach-Object { "https://graph.microsoft.com/$_" } }
    $cid = Get-AsoClientId $Kind
    if ($Kind -eq 'Graph' -and $Tenant.Via -and [string]$Tenant.Source -ne 'Direct' -and (Test-AsoGdapAppReady)) { $cid = Get-AsoGdapAppId; $scopes = @('https://graph.microsoft.com/.default') }   # GDAP: approve the SAME app the partner sign-in uses
    $tok = Invoke-AsoBrowserSignIn -ClientId $cid -Scopes $scopes -Authority $tid -LoginHint ([string]$Tenant.SignedInAs) -Prompt 'consent'
    $id = ConvertFrom-AsoJwt $tok.id_token
    Write-AsoConsentRequestChange $Tenant "Graph $Kind consent request" ([string]$id.preferred_username)
    $res = if ($Kind -eq 'Graph') { 'graph' } else { 'graphwrite' }
    if ($Kind -eq 'Graph' -and $Tenant.Via -and [string]$Tenant.Source -ne 'Direct') {
        # GDAP: this sign-in only APPROVES the app in the customer. Reading keeps going through the ONE partner sign-in (renewed by Partner sign-in),
        # so no customer session is stored that could expire later without a way to renew it.
        $state.Sessions.Remove("Graph|$tid"); $state.NeedsReauth.Remove("Graph|$tid")
    } else {
        # keep the permissions this sign-in already knew and add the newly approved ones (the 'read permissions' count must not drop to 0)
        $prevS = @(); if ($state.Sessions["$Kind|$tid"]) { $prevS = @($state.Sessions["$Kind|$tid"].Scopes) }
        $state.Sessions["$Kind|$tid"] = @{ RefreshToken = $tok.refresh_token; ClientId = [string]$tok.client_id; Account = [string]$id.preferred_username; HomeTenantId = [string]$id.tid; Scopes = @(@($prevS) + @(ConvertTo-AsoScopeNames ([string]$tok.scope)) | Where-Object { $_ } | Select-Object -Unique) }
    }
    $state.Tokens["$Kind|$tid|$res"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    $state.NeedsConsent.Remove($tid); $state.NeedsReauth.Remove("$Kind|$tid"); if ($Kind -eq 'Graph') { Save-AsoTokenCache }
    Write-AsoLog "Access granted for tenant $tid ($Kind) by $($id.preferred_username)"
}

function Write-AsoConsentRequestChange($Tenant, [string]$Kind, [string]$Account) {
    if ([string]$Tenant.Source -eq 'Demo') { return }
    try { [void](Add-AsoChangeLogEntry -Kind $Kind -TenantId ([string]$Tenant.TenantId) -Customer ([string]$Tenant.DisplayName) -Account $Account -Route 'Microsoft consent' -Counts @{ Unknown = 1 }) }
    catch { Write-AsoLog "Change log: consent request could not be recorded: $($_.Exception.Message)" 'ERROR' }
}

$script:AsoMdeConsentScope = 'https://api.securitycenter.microsoft.com/Ti.ReadWrite'   # Defender for Endpoint delegated permission for custom indicators (list, create, delete)
function Grant-AsoMdeConsent {
    <# Microsoft's own consent screen, in the browser, for Defender for Endpoint custom indicators ('Ti.ReadWrite'). -Mode Read = ALSecuro's read app
       (asked when indicators are first read), Write = its change app (asked right before indicators are created or deleted), Both = one after the other
       in one tab. An administrator of the customer must approve it; nothing is approved without that screen. Returns the account that approved. #>
    # -InTab: a step of the customer sign-in (onboarding) - continues in its tab and leaves the tab open for the sign-in's summary page
    param([Parameter(Mandatory)]$Tenant, [ValidateSet('Read', 'Write', 'Both')][string]$Mode = 'Both', [switch]$InTab)
    $state = Get-AsoAuthState; $tid = ([string]$Tenant.TenantId).ToLowerInvariant(); $who = [string]$Tenant.SignedInAs
    $done = 'Go back to ALSecuro - it continues by itself.'
    # the consent goes to the client that will read / change: for a GDAP customer the ALSecuro apps when they are in use, otherwise the Microsoft client
    $mdeRead = if ($Tenant.Via -and [string]$Tenant.Source -eq 'GDAP' -and (Test-AsoGdapAppReady)) { Get-AsoGdapAppId } else { Get-AsoClientId 'Graph' }
    # GDAP customer without the ALSecuro apps: an administrator of the CUSTOMER approves, so the partner account is not pre-filled
    if ([string]$Tenant.Source -eq 'GDAP' -and -not (Test-AsoGdapAppReady)) { $who = '' }
    try {
        if ($Mode -in 'Read', 'Both') {
            $tok = Invoke-AsoBrowserSignIn -ClientId $mdeRead -Scopes @($script:AsoMdeConsentScope) -Authority $tid -LoginHint $who -Prompt 'consent' -HoldTab -UseTab:$InTab -StepTitle $(if ($Mode -eq 'Both') { 'Step 1 of 2 done' } else { 'Defender for Endpoint approved for reading' }) -StepText $(if ($Mode -eq 'Both') { 'Defender for Endpoint approved for reading. Continue with step 2 (making changes) in this tab.' } else { $done })
            $id = ConvertFrom-AsoJwt $tok.id_token; Write-AsoConsentRequestChange $Tenant 'Defender read consent request' ([string]$id.preferred_username); if ($id.preferred_username) { $who = [string]$id.preferred_username }
        }
        if ($Mode -in 'Write', 'Both') {
            $tok = Invoke-AsoBrowserSignIn -ClientId (Get-AsoWriteClientFor $tid 'GraphWrite') -Scopes @($script:AsoMdeConsentScope) -Authority $tid -LoginHint $who -Prompt 'consent' -UseTab:($Mode -eq 'Both') -HoldTab:($Mode -eq 'Write')
            $writeId = ConvertFrom-AsoJwt $tok.id_token; Write-AsoConsentRequestChange $Tenant 'Defender write consent request' ([string]$writeId.preferred_username)
        }
        if (-not $InTab) { Close-AsoBrowserTab -Title $(if ($Mode -eq 'Write') { 'Defender for Endpoint approved for changes' } else { 'Defender for Endpoint approved' }) -Text $done }
    } catch { if (-not $InTab) { Close-AsoBrowserTab -Title 'Defender for Endpoint was not fully approved' -Text 'Go back to ALSecuro. Any earlier completed approval may still apply.' }; throw }
    # forget the Defender tokens and refusals of this customer: the next call asks Microsoft again and gets the approved permission
    foreach ($k in @($state.Tokens.Keys | Where-Object { $_ -match "^(Graph|GraphWrite)\|$([regex]::Escape($tid))\|mde" })) { $state.Tokens.Remove($k) }
    if ($script:AsoTokFail) { foreach ($k in @($script:AsoTokFail.Keys | Where-Object { $_ -like "$tid|mde*" })) { $script:AsoTokFail.Remove($k) } }
    Write-AsoLog "Defender for Endpoint (custom indicators, $($Mode.ToLower())) approved for tenant $tid by $who" 'INFO'
    $who
}

function Connect-AsoAzureWrite {
    # Azure Resource Manager sign-in with the ALSecuro by ALSO Group Enforce/Delete app - only for Azure remediation / rollback (changes Azure resources).
    param([Parameter(Mandatory)][string]$TenantId, [string]$LoginHint = '')
    $state = Get-AsoAuthState; $tid = $TenantId.ToLowerInvariant()
    $tok = Invoke-AsoBrowserSignIn -ClientId (Get-AsoWriteClientFor $TenantId 'ArmWrite') -Scopes @('https://management.azure.com/user_impersonation') -Authority $TenantId -LoginHint $LoginHint -Prompt $(if ($LoginHint) { '' } else { 'select_account' })
    $id = ConvertFrom-AsoJwt $tok.id_token
    $state.NeedsReauth.Remove("ArmWrite|$tid")
    $state.Sessions["ArmWrite|$tid"] = @{ RefreshToken = $tok.refresh_token; ClientId = [string]$tok.client_id; Account = [string]$id.preferred_username; HomeTenantId = [string]$id.tid }
    $state.Tokens["ArmWrite|$tid|armwrite"] = @{ AccessToken = $tok.access_token; Expires = (Get-Date).AddSeconds([int]$tok.expires_in - 120) }
    Write-AsoLog "Azure WRITE sign-in for tenant $tid as $($id.preferred_username)" 'WARN'
    $id.preferred_username
}
