# Demo / test transport: a deterministic fake Microsoft Graph + ARM so the real assessment code can run with no tenant.
# Used by tests/Test-Offline.ps1 and by "Load demo customers" in the GUI (safe for sales demos: no real data).

$script:AsoDemoSeed = 1
$script:AsoDemoWrites = @()
$script:AsoDemoRng = $null

function Get-AsoDemoTenants {
    @(
        @{ Id = '11111111-aaaa-4aaa-8aaa-000000000001'; Name = 'Contoso Logistics (demo)'; Domain = 'contosologistics.onmicrosoft.com'; Quality = 0.35 }
        @{ Id = '22222222-bbbb-4bbb-8bbb-000000000002'; Name = 'Fabrikam Dental (demo)'; Domain = 'fabrikamdental.onmicrosoft.com'; Quality = 0.7 }
        @{ Id = '33333333-cccc-4ccc-8ccc-000000000003'; Name = 'Northwind Legal (demo)'; Domain = 'northwindlegal.onmicrosoft.com'; Quality = 0.95 }
    )
}

function Initialize-AsoDemo {
    param([switch]$RegisterCustomers)
    Set-AsoHttpHandler { param($m, $u, $b) Invoke-AsoDemoHandler $m $u $b }
    if ($RegisterCustomers) {
        $i = 0
        foreach ($t in Get-AsoDemoTenants) {
            $i++; $g = @{}
            # fake GDAP states so the Customers page shows the warnings: one relationship ending soon, one expired
            if ($i -eq 2) { $g = @{ GdapStatus = 'active'; GdapEnds = (Get-Date).ToUniversalTime().AddDays(12).ToString('yyyy-MM-ddTHH:mm:ssZ'); GdapRoles = @(); GdapCheckedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } }
            if ($i -eq 3) { $g = @{ GdapStatus = 'expired'; GdapEnds = (Get-Date).ToUniversalTime().AddDays(-5).ToString('yyyy-MM-ddTHH:mm:ssZ'); GdapRoles = @(); GdapCheckedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } }
            [void](Set-AsoCustomer -TenantId $t.Id -DisplayName $t.Name -DefaultDomain $t.Domain -Source Demo -Tags @('demo') @g)
        }
    }
}
function Stop-AsoDemo { Set-AsoHttpHandler $null }

function Get-AsoStatusDemoSources($Tenant) {
    # Status fixtures are independent: existing demo assessment calculations are unchanged.
    $bad = [string]$Tenant.TenantId -like '11111111*'
    $mixed = [string]$Tenant.TenantId -like '22222222*'
    $s = @{}; foreach ($spec in Get-AsoStatusSourceSpecs) { $s[$spec.id] = New-AsoStatusSource -Version $(if ($spec.beta) { 'beta' } else { 'v1.0' }) -Path $spec.path }
    $uid = New-DemoGuid "$($Tenant.TenantId)-status-user"; $did = New-DemoGuid "$($Tenant.TenantId)-status-device"
    $mid = New-DemoGuid "$($Tenant.TenantId)-status-managed"; $skuId = New-DemoGuid 'status-license'
    $old = New-DemoDate $(if ($bad) { 140 } else { 4 })
    $s.users.items = @(ConvertTo-DemoObj @(
        @{ id = $uid; displayName = 'Alex Synthetic'; userPrincipalName = 'alex@synthetic.example'; userType = 'Member'; accountEnabled = $true; assignedLicenses = @(@{ skuId = $skuId }); signInActivity = @{ lastSuccessfulSignInDateTime = $old } },
        @{ id = (New-DemoGuid 'status-disabled'); displayName = 'Disabled Synthetic'; userPrincipalName = 'disabled@synthetic.example'; userType = 'Member'; accountEnabled = $false; assignedLicenses = @($(if ($bad) { @{ skuId = $skuId } })) },
        @{ id = (New-DemoGuid 'status-guest'); displayName = 'Guest Synthetic'; userPrincipalName = 'guest@synthetic.example'; userType = 'Guest'; accountEnabled = $true; externalUserState = 'Accepted'; externalUserStateChangeDateTime = $old; signInActivity = @{ lastSuccessfulSignInDateTime = $old } },
        @{ id = (New-DemoGuid 'status-pending-guest'); displayName = 'Invited Synthetic'; userPrincipalName = 'invited@synthetic.example'; userType = 'Guest'; accountEnabled = $true; externalUserState = 'PendingAcceptance'; externalUserStateChangeDateTime = $old; signInActivity = $null },
        @{ id = (New-DemoGuid 'status-missing-history'); displayName = 'New Synthetic User'; userPrincipalName = 'new@synthetic.example'; userType = 'Member'; accountEnabled = $true; assignedLicenses = @(); signInActivity = $null }
    ))
    $s.mfa.items = @(ConvertTo-DemoObj @(@{ id = $uid; isMfaRegistered = -not $bad }, @{ id = (New-DemoGuid 'status-missing-history'); isMfaRegistered = $true }))
    $s.entra.items = @(ConvertTo-DemoObj @(
        @{ id = (New-DemoGuid 'status-entra-object'); deviceId = $did; displayName = 'SYNTHETIC-WIN-01'; operatingSystem = 'Windows'; accountEnabled = $true; isManaged = $true; approximateLastSignInDateTime = $old },
        @{ id = (New-DemoGuid 'status-unmatched-object'); deviceId = (New-DemoGuid 'status-unmatched-device'); displayName = 'SYNTHETIC-UNMANAGED'; operatingSystem = 'Windows'; accountEnabled = $true; isManaged = $false; approximateLastSignInDateTime = (New-DemoDate 3) }
    ))
    $s.intune.items = @(ConvertTo-DemoObj @(
        @{ id = $mid; azureADDeviceId = $did; deviceName = 'SYNTHETIC-WIN-01'; operatingSystem = 'Windows'; osVersion = '10.0.19045.5000'; userPrincipalName = 'alex@synthetic.example'; managementAgent = 'mdm'; deviceRegistrationState = 'registered'; deviceEnrollmentType = 'windowsAzureADJoin'; enrolledDateTime = (New-DemoDate 200); lastSyncDateTime = $old; complianceState = $(if ($bad) { 'noncompliant' } else { 'compliant' }); isEncrypted = -not $bad; jailBroken = 'False' },
        @{ id = (New-DemoGuid 'status-mobile'); azureADDeviceId = (New-DemoGuid 'status-mobile-entra'); deviceName = 'SYNTHETIC-MOBILE-02'; operatingSystem = 'iOS'; osVersion = '17.1'; lastSyncDateTime = (New-DemoDate 1); complianceState = $(if ($bad) { 'inGracePeriod' } else { 'compliant' }); complianceGracePeriodExpirationDateTime = (New-DemoDate -3); jailBroken = $(if ($bad) { 'True' } else { 'False' }); managementAgent = 'mdm'; deviceRegistrationState = 'registered'; deviceEnrollmentType = 'appleBulkWithUser' }
    ))
    $s.visibility = New-AsoStatusSource -State $(if ($mixed) { 'unknown' } else { 'available' }) -Reason $(if ($mixed) { 'Synthetic scoped Intune role: tenant-wide visibility cannot be verified.' } else { 'Synthetic tenant-wide administrator evidence.' })
    $s.coverage = New-AsoStatusSource -Items @(ConvertTo-DemoObj @{ id = 'coverage'; deviceId = $mid; deviceName = 'SYNTHETIC-WIN-01'; state = $(if ($bad) { 'nonCompliant' } else { 'compliant' }) })
    $s.appliedPolicies = New-AsoStatusSource -Items @(ConvertTo-DemoObj @{ deviceId = $mid; known = $true; policies = @() })
    if ($bad) { $s.risk.items = @(ConvertTo-DemoObj @{ id = $uid; userDisplayName = 'Alex Synthetic'; userPrincipalName = 'alex@synthetic.example'; riskState = 'atRisk'; riskLevel = 'high'; riskLastUpdatedDateTime = (New-DemoDate 1); isDeleted = $false }) }
    if ($mixed) { $s.risk = New-AsoStatusSource -State unavailable -Reason 'Synthetic customer has no Entra ID P2 licence.' }
    $expires = New-DemoDate $(if ($bad) { 2 } elseif ($mixed) { -12 } else { -200 })
    foreach ($source in 'apps', 'enterprise') {
        $s[$source].items = @(ConvertTo-DemoObj @{ id = (New-DemoGuid "status-$source"); appId = (New-DemoGuid 'status-app'); displayName = 'Synthetic Integration'; accountEnabled = $true; preferredSingleSignOnMode = 'saml'; keyCredentials = @(@{ keyId = (New-DemoGuid "status-$source-key"); type = 'AsymmetricX509Cert'; usage = 'Sign'; endDateTime = $expires }); passwordCredentials = @() })
    }
    $s.apns.items = @(ConvertTo-DemoObj @{ id = 'synthetic-apns'; appleIdentifier = 'synthetic@example.invalid'; expirationDateTime = $expires })
    $s.dep.items = @(ConvertTo-DemoObj @{ id = 'synthetic-dep'; tokenName = 'Synthetic enrolment'; tokenExpirationDateTime = $expires })
    $s.vpp.items = @(ConvertTo-DemoObj @{ id = 'synthetic-vpp'; displayName = 'Synthetic purchases'; expirationDateTime = $expires })
    $s.connectors.items = @(ConvertTo-DemoObj @{ id = 'fc780465-2017-40d4-a0c5-307022471b92'; partnerState = $(if ($bad) { 'unresponsive' } else { 'enabled' }); lastHeartbeatDateTime = (New-DemoDate 1); partnerUnresponsivenessThresholdInDays = 7; windowsEnabled = $true; microsoftDefenderForEndpointAttachEnabled = $true })
    $s.autopilot.items = @(ConvertTo-DemoObj @{ id = 'synthetic-autopilot'; syncStatus = $(if ($bad) { 'failed' } else { 'completed' }); lastSyncDateTime = (New-DemoDate 1); lastManualSyncTriggerDateTime = (New-DemoDate 1) })
    $s.autopilotInventory.items = @(ConvertTo-DemoObj @{ id = 'synthetic-autopilot-device' })
    $s.organization.items = @(ConvertTo-DemoObj @{ id = $Tenant.TenantId; displayName = $Tenant.DisplayName; onPremisesSyncEnabled = $bad; onPremisesLastSyncDateTime = (New-DemoDate 3) })
    $s.skus.items = @(ConvertTo-DemoObj @(
        @{ id = 'synthetic-sku'; skuId = $skuId; skuPartNumber = 'SPE_E3'; appliesTo = 'User'; capabilityStatus = 'Enabled'; consumedUnits = 20; prepaidUnits = @{ enabled = 25; warning = 0; suspended = 0; lockedOut = 0 }; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) },
        @{ id = 'synthetic-excess-sku'; skuPartNumber = 'ENTERPRISEPACK'; appliesTo = 'User'; capabilityStatus = 'Enabled'; consumedUnits = $(if ($bad) { 12 } else { 10 }); prepaidUnits = @{ enabled = 10; warning = 0; suspended = 0; lockedOut = 0 } }
    ))
    $s.domains.items = @(ConvertTo-DemoObj @{ id = 'pending.synthetic.example'; isVerified = -not $bad; isDefault = $false; isInitial = $false; authenticationType = 'Managed' })
    $s.health = New-AsoStatusSource -Version local -Items @(ConvertTo-DemoObj @{ checkedUtc = (New-DemoDate 1); error = ''; findings = @($(if ($bad) { @{ key = 'bg-one'; level = 'warning'; text = 'Synthetic Health: only one emergency account.' } })) })
    $collectionId = [guid]::NewGuid().ToString()
    foreach ($source in $s.Values) { $source.collectionId = $collectionId }
    $s
}

function Set-AsoDemoTenant($Tenant) {
    $q = 0.5; foreach ($t in Get-AsoDemoTenants) { if ($t.Id -eq $Tenant.TenantId) { $q = $t.Quality } }
    $script:AsoDemoQuality = $q
    $script:AsoDemoRng = New-Object System.Random([math]::Abs($Tenant.TenantId.GetHashCode()))
}
function Get-DemoRand([int]$Max) { $script:AsoDemoRng.Next($Max) }
function Get-DemoBad([double]$Weight = 1.0) { ($script:AsoDemoRng.NextDouble() * $Weight) -gt $script:AsoDemoQuality }
function ConvertTo-DemoObj($o) { $j = ConvertTo-Json -InputObject $o -Depth 20; if ($j) { ConvertFrom-Json -InputObject $j } }
function New-DemoDate([int]$DaysAgo) { (Get-Date).ToUniversalTime().AddDays(-$DaysAgo).ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Get-AsoDemoData {
    if ($script:AsoDemoCache -and $script:AsoDemoCacheFor -eq $script:AsoDemoQuality) { return $script:AsoDemoCache }
    $q = $script:AsoDemoQuality; $d = @{}
    $first = 'Anna', 'Ben', 'Carla', 'David', 'Eva', 'Felix', 'Greta', 'Hugo', 'Ines', 'Jon', 'Kira', 'Liam', 'Mia', 'Noah', 'Olga', 'Paul', 'Quinn', 'Rosa', 'Sven', 'Tina'
    $n = 30 + [int](40 * (1 - $q)); $users = @()
    for ($i = 0; $i -lt $n; $i++) {
        $isGuest = ($i % 7 -eq 6); $name = "$($first[$i % 20]) Demo$i"
        $inactive = Get-DemoBad 1.2
        $users += @{ id = (New-DemoGuid "user-$q-$i"); displayName = $name; userPrincipalName = "$($first[$i % 20]).demo$i@$(if($isGuest){'partner.example'}else{'tenant.example'})".ToLower(); userType = $(if ($isGuest) { 'Guest' } else { 'Member' })
            accountEnabled = -not ($i % 19 -eq 18); createdDateTime = (New-DemoDate (200 + $i)); assignedLicenses = @($(if ($i % 5 -ne 4) { @{ skuId = [guid]::NewGuid().ToString() } }))
            externalUserState = $(if ($isGuest) { if ($i % 14 -eq 13) { 'PendingAcceptance' } else { 'Accepted' } } else { $null }); externalUserStateChangeDateTime = (New-DemoDate 120); onPremisesSyncEnabled = ($i % 3 -eq 0); department = 'Ops'
            signInActivity = $(if ($i % 17 -eq 16) { $null } else { @{ lastSignInDateTime = (New-DemoDate $(if ($inactive) { 100 + (Get-DemoRand 300) } else { Get-DemoRand 30 })); lastNonInteractiveSignInDateTime = $null } }) }
    }
    $d.users = $users
    $d.gaId = $users[0].id; $d.admins = @($users[0], $users[1], $users[2]) + $(if (Get-DemoBad) { @($users[6]) } else { @() })
    $d.groupId = New-DemoGuid "group-$q"
    $apps = @(); $regs = @()
    $dangerRoles = @(@{ id = 'r1'; value = 'Mail.ReadWrite' }, @{ id = 'r2'; value = 'Directory.ReadWrite.All' }, @{ id = 'r3'; value = 'Sites.FullControl.All' }, @{ id = 'r4'; value = 'User.Read.All' }, @{ id = 'r5'; value = 'Group.Read.All' })
    $d.roles = $dangerRoles
    $d.resId = [guid]::NewGuid().ToString()
    $names = 'Backup Suite', 'CRM Connector', 'HR Portal SSO', 'Legacy Sync Tool', 'Marketing Automation', 'Ticket Bot', 'Reporting Service', 'Mail Archiver', 'Dev Test App', 'Invoice OCR', 'Wiki Plugin', 'Pen-test Tool'
    for ($i = 0; $i -lt $names.Count; $i++) {
        $id = [guid]::NewGuid().ToString(); $appId = [guid]::NewGuid().ToString(); $bad = Get-DemoBad 1.3
        $pw = @(); if ($i % 2 -eq 0) { $pw += @{ displayName = 'secret'; startDateTime = (New-DemoDate $(if ($bad) { 900 } else { 100 })); endDateTime = (New-DemoDate $(if ($bad -and $i % 4 -eq 0) { 30 } else { -200 })) } }
        $key = @(); if ($i % 3 -eq 0) { $key += @{ displayName = 'cert'; startDateTime = (New-DemoDate 300); endDateTime = (New-DemoDate $(if ($bad) { -1500 } else { -300 })) } }
        $own = @(); if (-not ($bad -and $i % 3 -ne 0)) { $own += @{ id = $users[$i].id; displayName = $users[$i].displayName; userPrincipalName = $users[$i].userPrincipalName; userType = 'Member' } }
        $apps += @{ id = $id; appId = $appId; displayName = $names[$i]; appOwnerOrganizationId = $(if ($i % 4 -eq 3) { [guid]::NewGuid().ToString() } else { 'self' }); accountEnabled = $true; servicePrincipalType = 'Application'; createdDateTime = (New-DemoDate 400)
            appRoleAssignmentRequired = ($i % 2 -eq 0); verifiedPublisher = @{ displayName = $(if ($i % 3 -eq 0) { 'Contoso Software' } else { $null }) }; passwordCredentials = @(); keyCredentials = @(); owners = $own; _bad = $bad }
        $regs += @{ id = [guid]::NewGuid().ToString(); appId = $appId; displayName = $names[$i]; passwordCredentials = $pw; keyCredentials = $key; owners = $own; createdDateTime = (New-DemoDate 400) }
    }
    $d.apps = $apps; $d.regs = $regs
    $d.cache = $true; $script:AsoDemoCache = $d; $script:AsoDemoCacheFor = $q
    $d
}


function New-DemoGuid([string]$Seed) { $h = [Security.Cryptography.MD5]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($Seed)); (New-Object Guid (,$h)).ToString() }

function New-AsoDemoCa($d) {
            $mk = { param($name, $state, $users, $apps, $grant, $extra) $p = @{ id = (New-DemoGuid $name); displayName = $name; state = $state; createdDateTime = (New-DemoDate 90); modifiedDateTime = (New-DemoDate $(if ($state -eq 'enabled') { 20 } else { 80 }))
                    conditions = @{ users = $users; applications = $apps; clientAppTypes = @('all') }; grantControls = $grant; sessionControls = $null }; foreach ($k in $extra.Keys) { $p.conditions[$k] = $extra[$k] }; $p }
            $bg = @($d.users[0].id, $d.users[1].id)
            $pol = @()
            $pol += & $mk 'CA001 Require MFA all users' $(if (Get-DemoBad 0.9) { 'enabledForReportingButNotEnforced' } else { 'enabled' }) @{ includeUsers = @('All'); excludeUsers = @($bg + $(if (Get-DemoBad) { @($d.users[2].id, $d.users[3].id, $d.users[4].id, $d.users[5].id) } else { @() })); excludeGroups = @($(if (Get-DemoBad) { $d.groupId, (New-DemoGuid "xg1-$($script:AsoDemoQuality)"), (New-DemoGuid "xg2-$($script:AsoDemoQuality)") })) } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('mfa') } @{}
            $pol += & $mk 'CA002 Admins phishing-resistant' 'enabled' @{ includeRoles = @('62e90394-69f5-4237-9190-012177145e10', 'e8611ab8-c189-46e8-94e1-60213ab1f814', '194ae4cb-b126-40b2-bd5b-6091b380977d', 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c', '29232cdf-9323-42fd-ade2-1d097af3e4de', 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'); excludeUsers = $bg } @{ includeApplications = @('All') } @{ operator = 'OR'; authenticationStrength = @{ displayName = 'Phishing-resistant MFA' } } @{}
            if (-not (Get-DemoBad 0.8)) { $pol += & $mk 'CA003 Block legacy auth' 'enabled' @{ includeUsers = @('All'); excludeUsers = $bg } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('block') } @{ clientAppTypes = @('exchangeActiveSync', 'other') } }
            if (-not (Get-DemoBad 0.6)) { $pol += & $mk 'CA004 Security info registration' 'enabled' @{ includeUsers = @('All'); excludeUsers = $bg } @{ includeUserActions = @('urn:user:registersecurityinfo') } @{ operator = 'OR'; builtInControls = @('mfa') } @{} }
            if (-not (Get-DemoBad 0.7)) { $pol += & $mk 'CA005 Sign-in risk' 'enabled' @{ includeUsers = @('All'); excludeUsers = $bg } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('mfa') } @{ signInRiskLevels = @('medium', 'high') } }
            if (-not (Get-DemoBad 0.5)) { $pol += & $mk 'CA006 Compliant device' 'enabled' @{ includeUsers = @('All'); excludeUsers = $bg } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('compliantDevice') } @{} }
            $pol += & $mk 'TEMP Vendor access' 'disabled' @{ includeUsers = @('All'); excludeUsers = @() } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('block') } @{}
    $pol += & $mk 'CA007 Block untrusted locations' 'enabledForReportingButNotEnforced' @{ includeUsers = @('All'); excludeUsers = $bg } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('block') } @{ locations = @{ includeLocations = @('All'); excludeLocations = @((New-DemoGuid 'HQ')) } }
    ,$pol
}

function Get-AsoDemoConfig {
    $tid = [string]$script:AsoCurrentTenantId
    $script:AsoDemoHasTvm = ([math]::Abs(('tvm' + $tid).GetHashCode()) % 4 -ne 0)
    if ($script:AsoDemoCfg -and $script:AsoDemoCfgFor -eq $tid) { return $script:AsoDemoCfg }
    $q = $script:AsoDemoQuality; $d = Get-AsoDemoData
    $rng = New-Object System.Random([math]::Abs(('cfg' + $tid).GetHashCode()))
    $save = $script:AsoDemoRng; $script:AsoDemoRng = $rng
    try {
        $keep = { param($w) ($rng.NextDouble() -ge ((1 - $q) * $w)) }
        $cfg = @{}
        $cfg.ca = New-Object System.Collections.ArrayList; foreach ($p in (New-AsoDemoCa $d)) { [void]$cfg.ca.Add($p) }
        $cfg.locations = New-Object System.Collections.ArrayList
        [void]$cfg.locations.Add(@{ '@odata.type' = '#microsoft.graph.ipNamedLocation'; id = (New-DemoGuid 'HQ'); displayName = 'HQ'; isTrusted = $true; ipRanges = @(@{ '@odata.type' = '#microsoft.graph.iPv4CidrRange'; cidrAddress = '203.0.113.0/24' }); createdDateTime = (New-DemoDate 100); modifiedDateTime = (New-DemoDate 10) })
        if (& $keep 0.5) { [void]$cfg.locations.Add(@{ '@odata.type' = '#microsoft.graph.countryNamedLocation'; id = (New-DemoGuid 'Blocked countries'); displayName = 'Blocked countries'; countriesAndRegions = @('KP', 'IR'); includeUnknownCountriesAndRegions = $false }) }
        $bad = -not (& $keep 1.0)
        $cfg.authz = @{ id = 'authorizationPolicy'; allowInvitesFrom = $(if ($bad) { 'everyone' } else { 'adminsAndGuestInviters' }); allowedToUseSSPR = $true; allowEmailVerifiedUsersToJoinOrganization = $false; allowedToSignUpEmailBasedSubscriptions = $bad; blockMsolPowerShell = (-not $bad)
            permissionGrantPolicyIdsAssignedToDefaultUserRole = @($(if ($bad) { 'ManagePermissionGrantsForSelf.microsoft-user-default-legacy' } else { 'ManagePermissionGrantsForSelf.microsoft-user-default-low' })); guestUserRoleId = $(if ($bad) { 'a0b1b346-4d3e-4e8b-98f8-753987be4970' } else { '2af84b1e-32c8-42b7-82bc-daa82404023b' }); allowExternalIdentitiesToLeave = (-not $bad); defaultUserRolePermissions = @{ allowedToCreateApps = $bad; allowedToCreateSecurityGroups = $bad; allowedToCreateTenants = $false; allowedToReadOtherUsers = $true; allowedToReadBitlockerKeysForOwnedDevice = $bad } }
        if ($q -ge 0.5) { [void]$cfg.ca.Add(@{ id = (New-DemoGuid 'CA900AuthContext'); displayName = 'E5-ALSO-CA106-Tier0Admins-AllApps-AnyPlatform-Grant-RequirePhishingResistantMFAOnRoleActivation'; state = 'disabled'; conditions = @{ applications = @{ includeApplications = @(); includeAuthenticationContextClassReferences = @('c1') }; users = @{ includeUsers = @('All') } }; grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }) }
        $cfg.xfp = @{ id = 'authenticationFlowsPolicy'; selfServiceSignUp = @{ isEnabled = $bad } }
        $pb = (-not $bad); $cfg.enr = @{ id = "${tid}_DefaultPlatformRestrictions"; '@odata.type' = '#microsoft.graph.deviceEnrollmentPlatformRestrictionsConfiguration'; priority = 0; iosRestriction = @{ platformBlocked = $false; personalDeviceEnrollmentBlocked = $pb }; androidRestriction = @{ platformBlocked = $false; personalDeviceEnrollmentBlocked = $pb }; androidForWorkRestriction = @{ platformBlocked = $false; personalDeviceEnrollmentBlocked = $pb }; macOSRestriction = @{ platformBlocked = $false; personalDeviceEnrollmentBlocked = $pb }; windowsRestriction = @{ platformBlocked = $false; personalDeviceEnrollmentBlocked = $pb } }
        $on = { param($b) @{ state = $(if ($b) { 'enabled' } else { 'disabled' }); restrictForAppsCreatedAfterDateTime = $(if ($b) { '2025-01-01T00:00:00Z' } else { $null }) } }
        $cfg.appmp = @{ id = 'defaultAppManagementPolicy'; isEnabled = $true
            applicationRestrictions = @{ passwordCredentials = @($(if (-not $bad) { @{ restrictionType = 'passwordAddition'; maxLifetime = $null; state = 'enabled'; restrictForAppsCreatedAfterDateTime = '2025-01-01T00:00:00Z' } })); keyCredentials = @(); identifierUris = @{ nonDefaultUriAddition = (& $on $false); uriAdditionWithoutUniqueTenantIdentifier = (& $on (-not $bad)) }; audiences = @{ azureAdMultipleOrgs = (& $on $false); personalMicrosoftAccount = (& $on (-not $bad)) } }
            servicePrincipalRestrictions = @{ passwordCredentials = @(); keyCredentials = @() } }
        $cfg.HasAzure = ($rng.NextDouble() -lt 0.6)
        $cfg.sms = $(if ($bad) { 'enabled' } else { 'disabled' })
        $cfg.consent = @{ id = 'adminConsentRequestPolicy'; isEnabled = (& $keep 1.0); notifyReviewers = $true; remindersEnabled = $true; requestDurationInDays = 30; reviewers = @() }
        $cfg.compliance = New-Object System.Collections.ArrayList
        if (& $keep 0.6) { [void]$cfg.compliance.Add(@{ '@odata.type' = '#microsoft.graph.windows10CompliancePolicy'; id = (New-DemoGuid 'Win - Baseline'); displayName = 'Win - Baseline'; passwordRequired = $true; bitLockerEnabled = (& $keep 1.0); osMinimumVersion = '10.0.19045'; createdDateTime = (New-DemoDate 90) }) }
        if (& $keep 0.6) { [void]$cfg.compliance.Add(@{ '@odata.type' = '#microsoft.graph.iosCompliancePolicy'; id = (New-DemoGuid 'iOS - Baseline'); displayName = 'iOS - Baseline'; passcodeRequired = $true; osMinimumVersion = '17.0' }) }
        $cfg.catalog = New-Object System.Collections.ArrayList
        if (& $keep 0.6) { [void]$cfg.catalog.Add(@{ id = (New-DemoGuid 'Win - Defender baseline'); name = 'Win - Defender baseline'; platforms = 'windows10'; technologies = 'mdm'; description = ''; settingCount = 1; createdDateTime = (New-DemoDate 60) }) }
        $cfg.extra = @{}
        $cfg.catSettings = @(@{ id = '0'; settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring'; choiceSettingValue = @{ value = 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring_1'; children = @() } } })
        $script:AsoDemoCfg = $cfg; $script:AsoDemoCfgFor = $tid
    } finally { $script:AsoDemoRng = $save }
    $script:AsoDemoCfg
}

function Get-AsoDemoDns([string]$Name, [string]$Type) {
    $q = $script:AsoDemoQuality
    if ($Name -like '_dmarc.*') { if ($q -ge 0.9) { return @('v=DMARC1; p=reject; rua=mailto:d@demo') } elseif ($q -ge 0.5) { return @('v=DMARC1; p=none') } else { return @() } }
    if ($Name -like 'selector*._domainkey.*') { if ($q -ge 0.5) { return @('selector._domainkey.demo.onmicrosoft.com') } else { return @() } }
    if ($Type -eq 'TXT') { if ($q -ge 0.9) { return @('v=spf1 include:spf.protection.outlook.com -all') } elseif ($q -ge 0.5) { return @('v=spf1 include:spf.protection.outlook.com ~all') } else { return @() } }
    @()
}

function Invoke-AsoDemoHandler {
    param([string]$Method, [string]$Uri, $Body)
    $d = Get-AsoDemoData; $q = $script:AsoDemoQuality; $path = ($Uri -replace '^https://(graph|management)\.[a-z.]+/(v1\.0/|beta/)?', '/')
    $out = $null
    if ($Method -eq 'POST' -and $path -eq '/applications') { return ConvertTo-DemoObj @{ id = [guid]::NewGuid().ToString(); appId = [guid]::NewGuid().ToString() } }
    if ($Method -eq 'POST' -and $path -eq '/servicePrincipals') { return ConvertTo-DemoObj @{ id = [guid]::NewGuid().ToString() } }
    $gx = Invoke-AsoDemoGx -Method $Method -Path $path -Body $Body; if ($gx) { if ($Method -ne 'GET') { $script:AsoDemoWrites += "$Method $path" }; return $gx.out }
    if ($Method -ne 'GET' -and $path -notmatch '\$batch|getByIds|runHuntingQuery|ResourceGraph') {
        $cfg = Get-AsoDemoConfig; $script:AsoDemoWrites += "$Method $path"
        $lists = @{ '/identity/conditionalAccess/policies' = $cfg.ca; '/identity/conditionalAccess/namedLocations' = $cfg.locations; '/deviceManagement/deviceCompliancePolicies' = $cfg.compliance; '/deviceManagement/configurationPolicies' = $cfg.catalog }
        $base = ($path -replace '/[0-9a-fA-F\-]{36}$', '')
        $bodyH = $Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
        if ($Method -eq 'POST' -and -not $lists.ContainsKey($base)) { $bodyH['id'] = [guid]::NewGuid().ToString(); if (-not $cfg.extra.ContainsKey($base)) { $cfg.extra[$base] = New-Object System.Collections.ArrayList }; [void]$cfg.extra[$base].Add($bodyH); return ConvertTo-DemoObj @{ id = $bodyH['id'] } }
        if ($Method -eq 'DELETE' -and -not $lists.ContainsKey($base) -and $cfg.extra.ContainsKey($base)) { $id = $path.Split('/')[-1]; foreach ($h in @($cfg.extra[$base] | Where-Object { $_.id -eq $id })) { $cfg.extra[$base].Remove($h) }; return $null }
        if ($Method -eq 'POST' -and $lists.ContainsKey($base)) { $bodyH['id'] = [guid]::NewGuid().ToString(); [void]$lists[$base].Add($bodyH); return ConvertTo-DemoObj @{ id = $bodyH['id'] } }
        if ($Method -eq 'DELETE' -and $lists.ContainsKey($base)) { $id = $path.Split('/')[-1]; $hit = @($lists[$base] | Where-Object { $_.id -eq $id }); foreach ($h in $hit) { $lists[$base].Remove($h) }; return $null }
        if ($Method -in 'PATCH', 'PUT') {
            $id = $path.Split('/')[-1]
            $target = $null
            if ($lists.ContainsKey($base)) { $target = @($lists[$base] | Where-Object { $_.id -eq $id }) | Select-Object -First 1 }
            elseif ($path -like '*authorizationPolicy') { $target = $cfg.authz } elseif ($path -like '*adminConsentRequestPolicy') { $target = $cfg.consent } elseif ($path -like '*authenticationFlowsPolicy') { $target = $cfg.xfp } elseif ($path -like '*deviceRegistrationPolicy') { $target = $cfg.dev } elseif ($path -like '*/admin/sharepoint/settings') { $target = $cfg.spo } elseif ($path -like '*DefaultPlatformRestrictions') { $target = $cfg.enr } elseif ($path -like '*defaultAppManagementPolicy') { $target = $cfg.appmp } elseif ($path -match '/deviceManagement$') { if (-not $cfg.dm) { $cfg.dm = @{ id = 'deviceManagement'; settings = @{ secureByDefault = ($q -ge 0.7); deviceComplianceCheckinThresholdDays = 30; isScheduledActionEnabled = $true } } }; $target = $cfg.dm }
            if ($target) { foreach ($k in $bodyH.Keys) { $target[$k] = $bodyH[$k] } }
            if ($path -like '*configurations/Sms' -and $bodyH.state) { $cfg.sms = $bodyH.state }
        }
        return $null
    }
    switch -Regex ($path) {
        '/\$batch' {
            $resp = @(foreach ($r in @($Body.requests)) {
                    $inner = Invoke-AsoDemoHandler 'GET' ('https://graph.microsoft.com/v1.0' + $r.url) $null
                    @{ id = $r.id; status = 200; body = $inner } })
            return ConvertTo-DemoObj @{ responses = $resp }
        }
        '/providers/Microsoft.Security/pricings' { $out = @{ value = @(@{ name = 'VirtualMachines'; properties = @{ pricingTier = $(if ($q -ge 0.5) { 'Standard' } else { 'Free' }); subPlan = $(if ($q -ge 0.5) { 'P2' } else { $null }); enablementTime = $(if ($q -ge 0.5) { (New-DemoDate 200) } else { $null }) } }, @{ name = 'StorageAccounts'; properties = @{ pricingTier = 'Free' } }, @{ name = 'Arm'; properties = @{ pricingTier = 'Standard'; enablementTime = (New-DemoDate 90) } }, @{ name = 'CloudPosture'; properties = @{ pricingTier = $(if ($q -ge 0.9) { 'Standard' } else { 'Free' }) } }, @{ name = 'KeyVaults'; properties = @{ pricingTier = $(if ($q -ge 0.7) { 'Standard' } else { 'Free' }); subPlan = $(if ($q -ge 0.7) { 'PerKeyVault' } else { $null }) } }) } }
        '/assignments(\?|$)' { $out = @{ value = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }) } }
        '^/directoryRoleTemplates' { $out = @{ value = @(@{ id = 'def-ga'; displayName = 'Global Administrator' }) } }
        '/security/secureScores' {
            $max = 198; $cur = [math]::Round($max * (0.25 + 0.6 * $q), 1)
            $out = @{ value = @(0..9 | ForEach-Object { $day = $_; @{ id = "s$day"; createdDateTime = (New-DemoDate (3 * $day)); currentScore = [math]::Round($cur - 1.5 * $day, 1); maxScore = $max; averageComparativeScores = @(@{ basis = 'AllTenants'; averageScore = 71.2 }, @{ basis = 'TotalSeats'; averageScore = 80.5 }); controlScores = @(@{ controlName = 'AdminMFAV2'; score = 10 }, @{ controlName = 'BlockLegacyAuthentication'; score = $(if ($q -ge 0.5) { 8 } else { 0 }) }) } }) }
        }
        '/security/secureScoreControlProfiles' {
            $out = @{ value = @(@{ id = 'AdminMFAV2'; title = 'Ensure multifactor authentication is enabled for all users in administrative roles'; maxScore = 10; rank = 1; service = 'AzureAD'; controlCategory = 'Identity'; implementationCost = 'Low'; userImpact = 'Low'; tier = 'Core'; deprecated = $false }, @{ id = 'BlockLegacyAuthentication'; title = 'Block legacy authentication'; maxScore = 8; rank = 2; service = 'AzureAD'; controlCategory = 'Identity'; implementationCost = 'Moderate'; userImpact = 'Moderate'; tier = 'Core'; deprecated = $false }, @{ id = 'mdo_safelinksforemail'; title = 'Turn on Safe Links for Office applications'; maxScore = 6; rank = 3; service = 'MDO'; controlCategory = 'Apps'; implementationCost = 'Low'; userImpact = 'Low'; tier = 'Core'; deprecated = $false }, @{ id = 'old'; title = 'Retired action'; maxScore = 3; rank = 9; deprecated = $true }) }
        }
        'ResourceGraph/resources' {
            $qs = [string]$Body.Query; $bad = $q -lt 0.7
            $rows = @(0..3 | ForEach-Object { @{ id = "/subscriptions/sub-1/resourceGroups/rg$_/providers/x/res$_"; name = "res$_"; subscriptionId = 'sub-1'; resourceGroup = "rg$_"; ok = (-not ($bad -and $_ % 2 -eq 0)); cur = $(if ($bad -and $_ % 2 -eq 0) { 'false' } else { 'true' }) } })
            if ($qs -match 'securityRules') { $rows = @(if ($bad) { @{ id = '/x/nsg'; name = 'nsg1 / allow-rdp'; subscriptionId = 'sub-1'; resourceGroup = 'rg0'; ok = $false; cur = 'inbound port 3389 from internet' } }) }
            $out = @{ data = $rows }
        }
        '/security/runHuntingQuery' {
            if (-not $script:AsoDemoHasTvm -and -not ([string]$Body.Query -match '^DeviceInfo' -and $q -ge 0.5)) { throw 'HTTP 403 POST /security/runHuntingQuery {"error":{"code":"Forbidden","message":"Defender for Endpoint is not enabled for this tenant"}}' }
            $qs = [string]$Body.Query; $bad = [math]::Max(1, [int](10 * (1 - $q)))
            if ($qs -match 'by Severity=VulnerabilitySeverityLevel') { $out = @{ results = @(@{ Severity = 'Critical'; Cves = $bad + 1; ExposedDevices = 4 + $bad; ExploitableCves = [int]($bad / 3) }, @{ Severity = 'High'; Cves = 3 * $bad; ExposedDevices = 9 + $bad; ExploitableCves = [int]($bad / 2) }, @{ Severity = 'Medium'; Cves = 8 * $bad; ExposedDevices = 12; ExploitableCves = 0 }, @{ Severity = 'Low'; Cves = 3; ExposedDevices = 2; ExploitableCves = 0 }) } }
            elseif ($qs -match 'Devices=dcount\(DeviceId\)$') { $out = @{ results = @(@{ Devices = 14 + $bad }) } }
            elseif ($qs -match 'make_set') { $out = @{ results = @(1..([math]::Min(12, 3 + $bad)) | ForEach-Object { @{ CveId = "CVE-2025-$(1000 + $_)"; Severity = $(if ($_ % 3 -eq 0) { 'Critical' } else { 'High' }); CvssScore = [math]::Round(9.8 - $_ * 0.2, 1); IsExploitAvailable = [int]($_ % 2 -eq 0); PublishedDate = (New-DemoDate (20 + $_)); ExposedDevices = 2 + $_; Software = @('Google Chrome', 'Microsoft Edge'); VulnerabilityDescription = 'Remote code execution vulnerability (demo).' } }) } }
            elseif ($qs -match '^DeviceInfo') { $out = @{ results = @(0..11 | ForEach-Object { @{ DeviceName = "DEV-$($_ * 4)"; OSPlatform = 'Windows11'; OSVersion = '10.0.26100'; OnboardingStatus = $(if ($_ -eq 11 -and $q -lt 0.9) { 'Can be onboarded' } else { 'Onboarded' }); SensorHealthState = $(if ($_ -eq 7 -and $q -lt 0.7) { 'Inactive' } else { 'Active' }); ExposureLevel = @('Low', 'Medium', 'High')[$_ % 3]; DeviceType = 'Workstation'; MachineGroup = 'UnassignedGroup'; LastSeen = (New-DemoDate ($_ % 5)) } }) } }
            elseif ($qs -match 'by SoftwareVendor') { $out = @{ results = @(@{ SoftwareVendor = 'google'; SoftwareName = 'chrome'; CriticalCves = 2 + $bad; HighCves = 6; Devices = 11 }, @{ SoftwareVendor = 'microsoft'; SoftwareName = 'edge'; CriticalCves = 1; HighCves = 4; Devices = 9 }, @{ SoftwareVendor = 'adobe'; SoftwareName = 'acrobat_reader_dc'; CriticalCves = 0; HighCves = 5; Devices = 6 }) } }
            else { $out = @{ results = @(@{ DeviceName = 'DEV-1'; OSPlatform = 'Windows11'; CriticalCves = 2 + $bad; HighCves = 7 }, @{ DeviceName = 'DEV-5'; OSPlatform = 'Windows10'; CriticalCves = 1; HighCves = 9 }, @{ DeviceName = 'MAC-2'; OSPlatform = 'macOS'; CriticalCves = 0; HighCves = 3 }) } }
        }
        '^/servicePrincipals\(appId=' { $names = @($script:AsoGraphScopes + $script:AsoPartnerScopes + $script:AsoWriteScopes | Select-Object -Unique); $out = @{ id = (New-DemoGuid 'graph-sp'); oauth2PermissionScopes = @($names | Where-Object { $_ -ne 'SharePointTenantSettings.Read.All' } | ForEach-Object { @{ value = $_; id = (New-DemoGuid "scope-$_") } }) } }
        '^/applications\?.*displayName' { $out = @{ value = @() } }
        '^/servicePrincipals\?.*filter=appId' { $out = @{ value = @() } }
        '^/servicePrincipals\?(?!.*filter=appId)' { $out = @{ value = @($d.apps | ForEach-Object { $c = $_.Clone(); $c.Remove('_bad'); if ($c.appOwnerOrganizationId -eq 'self') { $c.appOwnerOrganizationId = $script:AsoCurrentTenantId }; $c }) } }
        '^/applications\?(?!.*displayName)' { $out = @{ value = $d.regs } }
        '^/oauth2PermissionGrants' { $out = @{ value = @($d.apps | Where-Object { $_._bad } | Select-Object -First 4 | ForEach-Object { @{ clientId = $_.id; consentType = 'AllPrincipals'; resourceId = $d.resId; scope = 'Mail.ReadWrite Files.ReadWrite.All User.Read' } }) } }
        '^/servicePrincipals/([^/]+)/appRoleAssignments' {
            $id = $Matches[1]; $app = $d.apps | Where-Object { $_.id -eq $id }; $v = @()
            if ($app) { $idx = [array]::IndexOf(@($d.apps | ForEach-Object { $_.id }), $id); $v += @{ id = 'x'; appRoleId = 'r4'; resourceId = $d.resId; resourceDisplayName = 'Microsoft Graph' }; if ($app._bad) { $v += @{ id = 'y'; appRoleId = $(if ($idx % 2) { 'r2' } else { 'r1' }); resourceId = $d.resId; resourceDisplayName = 'Microsoft Graph' } } }
            $out = @{ value = $v }
        }
        '^/servicePrincipals/([^/?]+)\?' { $out = @{ id = $Matches[1]; displayName = 'Microsoft Graph'; appRoles = $d.roles } }
        '/roleManagement/directory/roleDefinitions' { $out = @{ value = @(@{ id = 'def-ga'; displayName = 'Global Administrator'; templateId = '62e90394-69f5-4237-9190-012177145e10'; isPrivileged = $true }, @{ id = 'def-ex'; displayName = 'Exchange Administrator'; templateId = '29232cdf-9323-42fd-ade2-1d097af3e4de'; isPrivileged = $true }, @{ id = 'def-rd'; displayName = 'Global Reader'; templateId = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'; isPrivileged = $false }) } }
        '/roleManagement/directory/roleAssignments\?\$select' { $out = @{ value = @($d.admins | ForEach-Object { @{ principalId = $_.id } }) } }
        '/roleManagement/directory/roleAssignments\?(?!\$select)' {
            $v = @($d.admins | ForEach-Object { @{ id = [guid]::NewGuid().ToString(); principalId = $_.id; roleDefinitionId = 'def-ga'; directoryScopeId = '/'; principal = @{ '@odata.type' = '#microsoft.graph.user'; id = $_.id; displayName = $_.displayName; userPrincipalName = $_.userPrincipalName; userType = $_.userType; accountEnabled = $_.accountEnabled } } })
            $v += @{ id = 'g1'; principalId = $d.groupId; roleDefinitionId = 'def-ex'; directoryScopeId = '/'; principal = @{ '@odata.type' = '#microsoft.graph.group'; id = $d.groupId; displayName = 'Role-Exchange-Admins' } }
            $out = @{ value = $v }
        }
        '/roleManagement/directory/roleEligibilitySchedules' { $out = @{ value = @() } }
        '/roleManagement/directory/roleEligibilityScheduleInstances' { $out = @{ value = @(@{ principalId = $d.users[3].id; roleDefinitionId = 'def-ga'; directoryScopeId = '/'; endDateTime = $null; principal = @{ '@odata.type' = '#microsoft.graph.user'; id = $d.users[3].id; displayName = $d.users[3].displayName; userPrincipalName = $d.users[3].userPrincipalName; userType = 'Member'; accountEnabled = $true } }) } }
        '/roleManagement/directory/roleAssignmentScheduleInstances' { $out = @{ value = @(@{ principalId = $d.users[1].id; roleDefinitionId = 'def-ga'; directoryScopeId = '/'; assignmentType = 'Activated'; endDateTime = (New-DemoDate -1) }) } }
        '/groups/[^/]+/transitiveMembers/\$count' { $out = 7 }
        '/groups/([^/]+)/transitiveMembers(?!/\$count)' { $out = @{ value = @($d.users[4], $d.users[5] | ForEach-Object { @{ id = $_.id; displayName = $_.displayName; userPrincipalName = $_.userPrincipalName; userType = $_.userType; accountEnabled = $true } }) } }
        '/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances' { $out = @{ value = @(@{ principalId = $d.users[7].id; accessId = 'member'; endDateTime = $null; principal = @{ '@odata.type' = '#microsoft.graph.user'; id = $d.users[7].id; displayName = $d.users[7].displayName; userPrincipalName = $d.users[7].userPrincipalName; userType = 'Member'; accountEnabled = $true } }) } }
        '/identityGovernance/privilegedAccess/group/assignmentScheduleInstances' { $out = @{ value = @() } }
        '/reports/authenticationMethods/userRegistrationDetails' {
            $i = 0; $out = @{ value = @($d.users | ForEach-Object { $i++; $bad = ($i % 4 -eq 0) -and (Get-DemoBad 1.3)
                    $m = if ($bad -and $i % 8 -eq 0) { @() } elseif ($bad) { @('mobilePhone') } elseif ($i % 5 -eq 0) { @('fido2SecurityKey', 'microsoftAuthenticatorPush') } else { @('microsoftAuthenticatorPush', 'softwareOneTimePasscode') }
                    @{ id = $_.id; userDisplayName = $_.displayName; userPrincipalName = $_.userPrincipalName; userType = $_.userType.ToLower(); isAdmin = [bool]($d.admins | Where-Object { $_.id -eq $_.id } | Select-Object -First 0); isMfaRegistered = ($m.Count -gt 0 -and -not $bad); isMfaCapable = ($m.Count -gt 0); isPasswordlessCapable = ($m -contains 'fido2SecurityKey'); isSsprRegistered = $true
                        methodsRegistered = $m; defaultMfaMethod = $(if ($m.Count) { $m[0] } else { 'none' }); lastUpdatedDateTime = (New-DemoDate 30) } }) }
            foreach ($row in $out.value) { if (@($d.admins | ForEach-Object { $_.id }) -contains $row.id) { $row.isAdmin = $true } }
        }
        '/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/([^/]+)' { $cid = $Matches[1]; $st = if ($cid -eq 'Sms') { (Get-AsoDemoConfig).sms } else { 'enabled' }; $out = @{ '@odata.type' = "#microsoft.graph.$($cid.ToLower())AuthenticationMethodConfiguration"; id = $cid; state = $st; includeTargets = @(@{ id = 'all_users' }); excludeTargets = @() } }
        '/policies/authenticationMethodsPolicy(?!/)' { $out = @{ registrationEnforcement = @{ authenticationMethodsRegistrationCampaign = @{ state = $(if ($q -ge 0.5) { 'enabled' } else { 'default' }); snoozeDurationInDays = 1 } }; reportSuspiciousActivitySettings = @{ state = $(if ($q -ge 0.7) { 'enabled' } else { 'default' }); voiceReportingCode = 0 }; systemCredentialPreferences = @{ state = 'default' }; authenticationMethodConfigurations = @(@{ id = 'Fido2'; state = $(if ($q -ge 0.5) { 'enabled' } else { 'disabled' }); includeTargets = @(@{ id = 'all_users' }); excludeTargets = @() }, @{ id = 'Sms'; state = (Get-AsoDemoConfig).sms; includeTargets = @(@{ id = 'all_users' }); excludeTargets = @() }, @{ id = 'MicrosoftAuthenticator'; state = 'enabled'; includeTargets = @(@{ id = 'all_users' }); excludeTargets = @(); featureSettings = @{ displayAppInformationRequiredState = @{ state = $(if ($q -ge 0.7) { 'enabled' } else { 'default' }) }; displayLocationInformationRequiredState = @{ state = $(if ($q -ge 0.7) { 'enabled' } else { 'default' }) } } }, @{ id = 'SoftwareOath'; state = $(if ($q -ge 0.7) { 'disabled' } else { 'enabled' }); includeTargets = @(@{ id = 'all_users' }); excludeTargets = @() }) } }
        '^/users\?(?!.*startswith)' {
            $u = $d.users; if ($path -notmatch 'signInActivity') { $u = @($u | ForEach-Object { $c = $_.Clone(); $c.Remove('signInActivity'); $c }) }
            $out = @{ value = $u }
        }
        'getSharePointSiteUsageDetail' {
            return ConvertTo-DemoObj @(0..24 | ForEach-Object { $bad = Get-DemoBad 1.4; @{ 'Site URL' = "https://tenant.sharepoint.com/sites/site$_"; 'Owner Display Name' = $(if ($bad -and $_ % 3 -eq 0) { '' } else { "Owner $_" }); 'Owner Principal Name' = $(if ($bad -and $_ % 3 -eq 0) { '' } else { "owner$_@tenant.example" }); 'Is Deleted' = 'False'
                        'Last Activity Date' = $(if ($bad) { ((Get-Date).AddDays(-150 - $_).ToString('yyyy-MM-dd')) } else { ((Get-Date).AddDays(-$_).ToString('yyyy-MM-dd')) }); 'File Count' = '120'; 'Active File Count' = '10'; 'Storage Used (Byte)' = '5242880'; 'Root Web Template' = 'Team Site' } })
        }
        'getOffice365GroupsActivityDetail' { return ConvertTo-DemoObj @(@{ 'Group Id' = $d.groupId; 'Last Activity Date' = ''; 'Member Count' = '0'; 'External Member Count' = '0' }) }
        '^/groups\?' {
            $out = @{ value = @(0..14 | ForEach-Object { $bad = Get-DemoBad 1.3; @{ id = $(if ($_ -eq 0) { $d.groupId } else { [guid]::NewGuid().ToString() }); displayName = "Team $_"; groupTypes = @($(if ($_ % 2 -eq 0) { 'Unified' })); mailEnabled = ($_ % 2 -eq 0); securityEnabled = ($_ % 2 -eq 1); visibility = 'Private'
                        createdDateTime = (New-DemoDate 400); resourceProvisioningOptions = @($(if ($_ % 4 -eq 0) { 'Team' })); owners = @($(if (-not ($bad -and $_ % 2 -eq 0)) { @{ id = $d.users[$_].id; displayName = $d.users[$_].displayName; userPrincipalName = $d.users[$_].userPrincipalName; accountEnabled = $true; userType = 'Member' } })); onPremisesSyncEnabled = $false } }) }
        }
        '/deviceManagement/managedDevices' {
            $out = @{ value = @(0..39 | ForEach-Object { $ix = $_; $bad = Get-DemoBad 1.2; $os = @('Windows', 'iOS', 'Android', 'macOS')[$_ % 4]; @{ id = [guid]::NewGuid().ToString(); deviceName = "DEV-$_"; operatingSystem = $os; osVersion = $(switch ($os) { 'Windows' { @('10.0.26100.2605', '10.0.26100.2605', '10.0.22631.4602', '10.0.19045.5247')[$ix % 7 % 4] } 'macOS' { @('15.1.1', '15.1.1', '14.6.1')[$ix % 3] } 'iOS' { @('18.1.1', '18.1.1', '17.7.2', '16.7.10')[$ix % 5 % 4] } default { @('15', '14', '15', '13')[$ix % 6 % 4] } }); complianceState = $(if ($bad) { 'noncompliant' } else { 'compliant' })
                        lastSyncDateTime = (New-DemoDate $(if ($bad -and $_ % 3 -eq 0) { 150 } else { Get-DemoRand 20 })); userPrincipalName = $d.users[$_ % 10].userPrincipalName; isEncrypted = -not ($bad -and ($os -eq 'Windows' -or ($os -eq 'Android' -and $_ % 2 -eq 0))); managedDeviceOwnerType = 'company'
                        enrolledDateTime = (New-DemoDate 300); jailBroken = 'False'; model = 'X1'; manufacturer = 'Lenovo'; serialNumber = "SN$_"; azureADDeviceId = "aad-$_" } }) }
        }
        '^/devices\?' { $out = @{ value = @(0..49 | ForEach-Object { $bad = Get-DemoBad 1.2; @{ id = [guid]::NewGuid().ToString(); deviceId = "aad-$_"; displayName = "DEV-$_"; operatingSystem = 'Windows'; operatingSystemVersion = '10.0'; trustType = 'AzureAd'; isCompliant = -not $bad; isManaged = ($_ -lt 40); accountEnabled = $true
                        approximateLastSignInDateTime = (New-DemoDate $(if ($bad -and $_ % 2 -eq 0) { 200 } else { Get-DemoRand 20 })); registrationDateTime = (New-DemoDate 300) } }) } }
        '/conditionalAccess/policies' { $out = @{ value = @((Get-AsoDemoConfig).ca) } }
        '/conditionalAccess/namedLocations' { $out = @{ value = @((Get-AsoDemoConfig).locations) } }
        '/directoryObjects/getByIds' { $ids = @($Body.ids); $out = @{ value = @($ids | ForEach-Object { $id = $_; $u = $d.users | Where-Object { $_.id -eq $id } | Select-Object -First 1; if ($u) { @{ '@odata.type' = '#microsoft.graph.user'; id = $u.id; displayName = $u.displayName; userPrincipalName = $u.userPrincipalName; userType = $u.userType; accountEnabled = $u.accountEnabled } } else { @{ '@odata.type' = '#microsoft.graph.group'; id = $id; displayName = 'Exclusion group' } } }) } }
        '^/subscriptions\?' { $out = @{ value = @(@{ subscriptionId = 'sub-1'; displayName = 'Prod'; state = 'Enabled' }) } }
        'roleDefinitions\?api' { $out = @{ value = @(@{ id = '/x/roleDefinitions/owner-id'; properties = @{ roleName = 'Owner' } }, @{ id = '/x/roleDefinitions/reader-id'; properties = @{ roleName = 'Reader' } }) } }
        'providers/Microsoft.Authorization/roleAssignments\?' { $out = @{ value = @(@{ properties = @{ principalId = $d.users[0].id; roleDefinitionId = '/x/roleDefinitions/owner-id'; scope = '/subscriptions/sub-1'; principalType = 'User' } }, @{ properties = @{ principalId = $d.users[8].id; roleDefinitionId = '/x/roleDefinitions/reader-id'; scope = '/subscriptions/sub-1/resourceGroups/rg1'; principalType = 'User' } }, @{ properties = @{ principalId = '00000000-0000-0000-0000-00000000a201'; roleDefinitionId = '/x/roleDefinitions/owner-id'; scope = '/subscriptions/sub-1'; principalType = 'Group' } }) } }
        'providers/Microsoft.Authorization/roleEligibilityScheduleInstances' { $out = @{ value = @(@{ properties = @{ principalId = $d.users[1].id; roleDefinitionId = '/x/roleDefinitions/owner-id'; scope = '/subscriptions/sub-1' } }) } }
        'providers/Microsoft.Authorization/roleAssignmentScheduleInstances' { $out = @{ value = @() } }
        '/policies/authorizationPolicy' { $out = (Get-AsoDemoConfig).authz }
        '/policies/adminConsentRequestPolicy' { $out = (Get-AsoDemoConfig).consent }
        '/deviceManagement/deviceCompliancePolicies' { $out = @{ value = @((Get-AsoDemoConfig).compliance) } }
        '/deviceManagement/configurationPolicies/[^/]+/settings' { $out = @{ value = @((Get-AsoDemoConfig).catSettings) } }
        '/deviceManagement/configurationPolicies(\?|$)' { $out = @{ value = @((Get-AsoDemoConfig).catalog) } }
        '/deviceManagement/deviceConfigurations|/deviceAppManagement/' { $out = @{ value = @() } }
        '/security/alerts_v2' {
            $sev = 'informational', 'low', 'medium', 'high'; $titles = 'Suspicious sign-in from anonymous IP', 'Malware detected on endpoint', 'Mass download of SharePoint files', 'Impossible travel activity', 'Inbox rule forwarding to external address', 'Password spray attack', 'Suspicious OAuth app consent', 'Ransomware behavior detected'
            $out = @{ value = @(0..([int](4 + 14 * (1 - $q)))) | ForEach-Object { $i = $_; @{ id = "da$i$($q)"; title = $titles[$i % 8]; severity = $sev[[math]::Min(3, 1 + ($i % 4))]; status = @('new', 'inProgress', 'resolved')[$i % 3]; classification = $(if ($i % 3 -eq 2) { 'truePositive' } else { $null })
                    serviceSource = @('microsoftDefenderForEndpoint', 'microsoftDefenderForOffice365', 'microsoftDefenderForIdentity', 'microsoftDefenderForCloudApps', 'azureAdIdentityProtection')[$i % 5]; category = @('InitialAccess', 'Execution', 'Persistence', 'CredentialAccess', 'Exfiltration', 'LateralMovement')[$i % 6]; detectionSource = @('microsoftDefenderForEndpoint', 'antivirus', 'customDetection', 'microsoftDefenderForOffice365', 'identityProtection')[$i % 5]; determination = $(if ($i % 3 -eq 2) { @('malware', 'phishing', 'unwantedSoftware', 'compromisedAccount')[$i % 4] } else { 'notAvailable' }); threatDisplayName = @('Trojan:Win32/Wacatac', 'Phish/Credential harvest', 'Anonymous IP sign-in', $null)[$i % 4]; systemTags = @($(if ($i % 2 -eq 0) { 'Ransomware' }), $(if ($i % 3 -eq 0) { 'Credential theft' })) | Where-Object { $_ }; evidence = @(@{ '@odata.type' = '#microsoft.graph.security.deviceEvidence'; deviceDnsName = "DEV-$($i % 7).demo.local" }, @{ '@odata.type' = '#microsoft.graph.security.userEvidence'; userAccount = @{ userPrincipalName = "user$($i % 5)@demo.example" } }); incidentId = "$([int]($i / 2) + 1)"
                    createdDateTime = (New-DemoDate (1 + $i * 2)); lastUpdateDateTime = (New-DemoDate $i); assignedTo = $(if ($i % 4 -eq 0) { 'soc@msp.example' } else { $null }); alertWebUrl = "https://security.microsoft.com/alerts/da$i"; mitreTechniques = @('T1078') } } }
        }
        '/security/incidents' { $out = @{ value = @(1..([int](2 + 6 * (1 - $q)))) | ForEach-Object { @{ id = "$_"; displayName = "Incident $_ - multi-stage"; severity = @('low', 'medium', 'high')[$_ % 3]; status = @('active', 'inProgress', 'resolved')[$_ % 3]; classification = 'unknown'; assignedTo = $null; createdDateTime = (New-DemoDate (2 * $_)); lastUpdateDateTime = (New-DemoDate $_); incidentWebUrl = "https://security.microsoft.com/incidents/$_" } } } }
        '/authenticationContextClassReferences|/deviceManagement/(windowsAutopilotDeploymentProfiles|deviceEnrollmentConfigurations|notificationMessageTemplates|deviceManagementScripts|deviceHealthScripts|windowsDriverUpdateProfiles|compliancePolicies)' { $out = @{ value = @() } }
        '/identity/conditionalAccess/authenticationContextClassReferences' { $out = @{ value = @(@{ id = 'c1'; displayName = 'Tier 0 Admins'; isAvailable = $true }, @{ id = 'c2'; displayName = 'Sensitive actions'; isAvailable = $true }) } }
        '/policies/roleManagementPolicyAssignments' { $out = @{ value = @(@{ policyId = 'demo-pim-policy'; roleDefinitionId = '62e90394-69f5-4237-9190-012177145e10' }) } }
        '/roleManagementPolicies/[^/]+/rules/AuthenticationContext_EndUser_Assignment' { $out = @{ id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $false; claimValue = $null; target = @{ caller = 'EndUser'; operations = @('all'); level = 'Assignment' } } }
        '/roleManagementPolicies/[^/]+/rules/Enablement_EndUser_Assignment' { $out = @{ id = 'Enablement_EndUser_Assignment'; enabledRules = @('MultiFactorAuthentication', 'Justification'); target = @{ caller = 'EndUser'; operations = @('all'); level = 'Assignment' } } }
        '/policies/authenticationFlowsPolicy' { $out = (Get-AsoDemoConfig).xfp }
        '/policies/defaultAppManagementPolicy' { $out = (Get-AsoDemoConfig).appmp }
        '/deviceManagement/deviceEnrollmentConfigurations(\?|$)' { $out = @{ value = @((Get-AsoDemoConfig).enr) } }
        '/deviceManagement/deviceEnrollmentConfigurations/[^/]+$' { $out = (Get-AsoDemoConfig).enr }
        '/subscribedSkus' {
            $pl = { param($n) @($n | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success' } }) }
            $sk = @(@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 25 }; consumedUnits = 22; servicePlans = (& $pl 'AAD_PREMIUM', 'INTUNE_A', 'WINDEFATP') })
            if ($q -ge 0.9) { $sk = @(@{ skuPartNumber = 'SPE_E5'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 40 }; consumedUnits = 33; servicePlans = (& $pl 'AAD_PREMIUM', 'AAD_PREMIUM_P2', 'INTUNE_A', 'WINDEFATP', 'ATP_ENTERPRISE', 'ATA', 'ADALLOM_S_STANDALONE', 'MIP_S_CLP2', 'INSIDER_RISK', 'EQUIVIO_ANALYTICS') }, @{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 10 }; consumedUnits = 8; servicePlans = (& $pl 'AAD_PREMIUM', 'INTUNE_A', 'WINDEFATP') }) }   # mixed licences: most users on E5, some on Business Premium
            elseif ($q -ge 0.5) { $sk += @{ skuPartNumber = 'M365_DEFENDER_SUITE'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 25 }; consumedUnits = 20; servicePlans = (& $pl 'WINDEFATP', 'ATP_ENTERPRISE', 'ATA', 'ADALLOM_S_STANDALONE') } }
            # server licences are separate products (never part of a user plan)
            if ($q -ge 0.9) { $sk += @{ skuPartNumber = 'MDATP_Server'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 6 }; consumedUnits = 5; servicePlans = (& $pl 'WINDEFATP') } }
            elseif ($q -ge 0.5) { $sk += @{ skuPartNumber = 'MDE_SMB_SERVERS'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 3 }; consumedUnits = 2; servicePlans = (& $pl 'MDE_SMB_SERVERS') } }
            $out = @{ value = $sk }
        }
        '^/users\?.*startswith' { $n = if ($q -ge 0.9) { 2 } elseif ($q -ge 0.5) { 1 } else { 0 }; $out = @{ value = @(1..$n | Where-Object { $_ -gt 0 } | ForEach-Object { @{ id = [guid]::NewGuid().ToString(); userPrincipalName = "svr_ea_0$_@demo"; accountEnabled = $true } }) } }
        '/policies/identitySecurityDefaultsEnforcementPolicy' { $out = @{ isEnabled = ($q -lt 0.3) } }
        '/policies/deviceRegistrationPolicy' { $dc = Get-AsoDemoConfig; if (-not $dc.dev) { $dc.dev = @{ multiFactorAuthConfiguration = $(if ($q -ge 0.9) { 'required' } else { 'notRequired' }); userDeviceQuota = 50; localAdminPassword = @{ isEnabled = ($q -ge 0.6) }; azureADRegistration = @{ isAdminConfigurable = $false; allowedToRegister = @{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' } }; azureADJoin = @{ isAdminConfigurable = $true; allowedToJoin = @{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' }; localAdmins = @{ enableGlobalAdmins = $true; registeringUsers = @{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' } } } } }; $out = $dc.dev }
        '/policies/crossTenantAccessPolicy/default' { $out = @{ b2bCollaborationInbound = @{ usersAndGroups = @{ accessType = 'allowed' } }; inboundTrust = @{ isMfaAccepted = ($q -ge 0.6) } } }
        '^/deviceManagement(\?|$)' { $dc = Get-AsoDemoConfig; if (-not $dc.dm) { $dc.dm = @{ id = 'deviceManagement'; settings = @{ secureByDefault = ($q -ge 0.7); deviceComplianceCheckinThresholdDays = 30; isScheduledActionEnabled = $true } } }; $out = $dc.dm }
        '/admin/sharepoint/settings' { $dc = Get-AsoDemoConfig; if (-not $dc.spo) { $dc.spo = @{ sharingCapability = $(if ($q -lt 0.5) { 'externalUserAndGuestSharing' } elseif ($q -lt 0.9) { 'externalUserSharingOnly' } else { 'existingExternalUserSharingOnly' }); isResharingByExternalUsersEnabled = ($q -lt 0.7); isLegacyAuthProtocolsEnabled = ($q -lt 0.5); isRequireAcceptingUserToMatchInvitedUserEnabled = ($q -ge 0.5); sharingDomainRestrictionMode = 'none'; deletedUserPersonalSiteRetentionPeriodInDays = $(if ($q -ge 0.7) { 365 } else { 30 }); idleSessionSignOut = @{ isEnabled = ($q -ge 0.9); warnAfterInSeconds = 0; signOutAfterInSeconds = 0 } } }; $out = $dc.spo }
        '^/groupSettings' { $v = @(@{ id = 'g1'; displayName = 'Group.Unified'; values = @(@{ name = 'AllowGuestsToBeGroupOwner'; value = $(if ($q -lt 0.7) { 'true' } else { 'false' }) }, @{ name = 'EnableGroupCreation'; value = 'true' }) }); if ($q -ge 0.9) { $v += @{ id = 'g2'; displayName = 'Password Rule Settings'; values = @(@{ name = 'EnableBannedPasswordCheck'; value = 'True' }) } }; $out = @{ value = $v } }
        '^/domains' { $pw = $(if ($q -lt 0.7) { 90 } else { 2147483647 }); $out = @{ value = @(@{ id = 'demo.onmicrosoft.com'; isVerified = $true; isInitial = $true; isDefault = $false; passwordValidityPeriodInDays = $pw }, @{ id = 'demo-corp.example'; isVerified = $true; isInitial = $false; isDefault = $true; passwordValidityPeriodInDays = $pw }) } }
        '/policies/mobileDeviceManagementPolicies' { $out = @{ value = @(@{ id = '0000000a-0000-0000-c000-000000000000'; displayName = 'Microsoft Intune'; appliesTo = $(if ($q -ge 0.7) { 'all' } elseif ($q -ge 0.4) { 'selected' } else { 'none' }) }) } }
        '/organization' { $out = @{ value = @(@{ id = $script:AsoCurrentTenantId; displayName = 'Demo'; tenantType = 'AAD'; onPremisesSyncEnabled = ($q -lt 0.7); technicalNotificationMails = @($(if ($q -ge 0.5) { 'it@demo.example' })) }) } }
        # Clone & Backup: the remaining tenant-wide settings and Intune areas (empty or default values in the demo)
        '/policies/authenticationStrengthPolicies|/policies/crossTenantAccessPolicy/partners|/deviceManagement/(groupPolicyConfigurations|assignmentFilters|roleScopeTags|deviceCategories|termsAndConditions|windowsFeatureUpdateProfiles|windowsQualityUpdateProfiles|deviceShellScripts)' { $out = @{ value = @() } }
        # reports: users, guests, Intune, Defender (Stage 4)
        '/identityProtection/riskyUsers' { $n = if ($q -ge 0.9) { 0 } elseif ($q -ge 0.5) { 1 } else { 3 }; $out = @{ value = @(0..($n - 1) | Where-Object { $_ -ge 0 -and $n -gt 0 } | ForEach-Object { $u = $d.users[3 + $_]; @{ id = $u.id; userPrincipalName = $u.userPrincipalName; userDisplayName = $u.displayName; riskLevel = @('high', 'medium', 'low')[$_ % 3]; riskState = 'atRisk'; riskDetail = 'none'; riskLastUpdatedDateTime = (New-DemoDate (2 + $_)) } }) } }
        '/identityProtection/riskDetections' { $n = [int](8 * (1 - $q)); $out = @{ value = @(0..$n | Where-Object { $n -gt 0 -and $_ -lt $n } | ForEach-Object { $u = $d.users[3 + ($_ % 3)]; @{ id = "rd$_"; userPrincipalName = $u.userPrincipalName; riskEventType = @('unfamiliarFeatures', 'anonymizedIPAddress', 'passwordSpray', 'impossibleTravel')[$_ % 4]; riskLevel = @('medium', 'high', 'low')[$_ % 3]; riskState = 'atRisk'; detectedDateTime = (New-DemoDate (1 + 2 * $_)); ipAddress = "203.0.113.$(10 + $_)"; location = @{ city = 'Lagos'; countryOrRegion = 'NG' } } }) } }
        'getMailboxUsageDetail' { return ConvertTo-DemoObj @($d.users | Where-Object { $_.userType -eq 'Member' } | ForEach-Object { $i = [array]::IndexOf($d.users, $_); @{ 'User Principal Name' = $_.userPrincipalName; 'Display Name' = $_.displayName; 'Is Deleted' = 'False'; 'Storage Used (Byte)' = [string](1GB * (1 + $i % 9)); 'Item Count' = [string](3000 + 100 * $i); 'Has Archive' = $(if ($i % 4 -eq 0) { 'True' } else { 'False' }); 'Last Activity Date' = (Get-Date).AddDays(-($i % 20)).ToString('yyyy-MM-dd') } }) }
        'getOneDriveUsageAccountDetail' { return ConvertTo-DemoObj @($d.users | Where-Object { $_.userType -eq 'Member' } | ForEach-Object { $i = [array]::IndexOf($d.users, $_); @{ 'Owner Principal Name' = $_.userPrincipalName; 'Owner Display Name' = $_.displayName; 'Is Deleted' = 'False'; 'Storage Used (Byte)' = [string](0.5GB * (1 + $i % 7)); 'File Count' = [string](400 + 25 * $i); 'Active File Count' = [string](20 + $i); 'Last Activity Date' = (Get-Date).AddDays(-($i % 30)).ToString('yyyy-MM-dd') } }) }
        'getTeamsTeamActivityDetail' { $ix = 0; return ConvertTo-DemoObj @(0..14 | Where-Object { $_ % 4 -eq 0 } | ForEach-Object { $bad = ($_ -eq 4 -and $q -lt 0.7); @{ 'Team Id' = $(if ($_ -eq 0) { $d.groupId } else { New-DemoGuid "team-$q-$_" }); 'Team Name' = "Team $_"; 'Team Type' = $(if ($_ % 8 -eq 0) { 'Private' } else { 'Public' }); 'Is Deleted' = 'False'; 'Last Activity Date' = $(if ($bad) { (Get-Date).AddDays(-200).ToString('yyyy-MM-dd') } else { (Get-Date).AddDays(-$_).ToString('yyyy-MM-dd') }); 'Active Users' = [string](12 - $_ / 2); 'Active Channels' = '3'; 'Guests' = $(if ($_ -eq 4) { '2' } else { '0' }); 'Channel Messages' = '140'; 'Post Messages' = '40'; 'Reply Messages' = '90'; 'Meetings Organized' = '6' } }) }
        '/auditLogs/directoryAudits' { $out = @{ value = @($d.users | Where-Object { $_.userType -eq 'Guest' } | Select-Object -First 3 | ForEach-Object { @{ id = "au-$($_.id)"; activityDisplayName = 'Invite external user'; activityDateTime = (New-DemoDate 12); initiatedBy = @{ user = @{ userPrincipalName = $d.users[1].userPrincipalName } }; targetResources = @(@{ id = $_.id; userPrincipalName = $_.userPrincipalName }) } }) } }
        '^/users/([^/?]+)/authentication/methods' {
            # live methods of one user (admins): fixed per user so a run is reproducible; mirrors the mix of the registration report
            $uid = $Matches[1]; $ix = [array]::IndexOf(@($d.users | ForEach-Object { $_.id }), $uid) + 1
            $mm = @(@{ '@odata.type' = '#microsoft.graph.passwordAuthenticationMethod'; id = 'pw' })
            if ($ix -gt 0 -and $ix % 8 -eq 0) { }
            elseif ($ix % 4 -eq 0) { $mm += @{ '@odata.type' = '#microsoft.graph.phoneAuthenticationMethod'; id = 'ph'; phoneType = 'mobile'; phoneNumber = '+47 000000' } }
            elseif ($ix % 5 -eq 0) { $mm += @{ '@odata.type' = '#microsoft.graph.fido2AuthenticationMethod'; id = 'f2'; model = 'Demo key' }; $mm += @{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod'; id = 'ma' } }
            else { $mm += @{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod'; id = 'ma' }; $mm += @{ '@odata.type' = '#microsoft.graph.softwareOathAuthenticationMethod'; id = 'so' } }
            $out = @{ value = $mm }
        }
        '^/users/([^/?]+)/memberOf' { $uid = $Matches[1]; $ix = [array]::IndexOf(@($d.users | ForEach-Object { $_.id }), $uid); $out = @{ value = @(@{ '@odata.type' = '#microsoft.graph.group'; id = $d.groupId; displayName = 'Team 0'; groupTypes = @('Unified'); resourceProvisioningOptions = @('Team'); isAssignableToRole = $false }) + @($(if ($ix -eq 6 -and $q -lt 0.5) { @{ '@odata.type' = '#microsoft.graph.group'; id = 'g-priv'; displayName = 'Role-Exchange-Admins'; groupTypes = @(); isAssignableToRole = $true } })) } }
        '^/users/([^/?]+)\?' { $uid = $Matches[1]; $u = @($d.users | Where-Object { $_.id -eq $uid })[0]; $out = if ($u) { @{ id = $u.id; accountEnabled = $u.accountEnabled; assignedLicenses = $u.assignedLicenses } } else { @{ id = $uid; accountEnabled = ($q -lt 0.7); assignedLicenses = @() } } }
        '/deviceManagement/windowsAutopilotDeviceIdentities' { $out = @{ value = @(0..([int](4 + 6 * $q)) | ForEach-Object { @{ id = "ap$_"; serialNumber = "PF3K$(1000 + $_)"; manufacturer = 'Lenovo'; model = 'ThinkPad T14'; groupTag = $(if ($_ % 3 -eq 0) { 'Sales' } else { 'Office' }); deploymentProfileAssignmentStatus = $(if ($_ % 5 -eq 4 -and $q -lt 0.7) { 'notAssigned' } else { 'assignedUnkownSyncState' }); enrollmentState = $(if ($_ % 4 -eq 3) { 'notContacted' } else { 'enrolled' }); userPrincipalName = ''; lastContactedDateTime = (New-DemoDate ($_ * 3)) } }) } }
        '/deviceCompliancePolicies/[^/]+/deviceStatusOverview' { $out = @{ compliantCount = 30 - [int](12 * (1 - $q)); nonCompliantCount = [int](12 * (1 - $q)); errorCount = $(if ($q -lt 0.5) { 2 } else { 0 }); conflictCount = 0; notApplicableCount = 4 } }
        '/deviceAppManagement/mobileApps(\?|$)' { $out = @{ value = @(
                    @{ '@odata.type' = '#microsoft.graph.officeSuiteApp'; id = 'app-m365'; displayName = 'Microsoft 365 Apps for enterprise'; publisher = 'Microsoft'; createdDateTime = (New-DemoDate 300); assignments = @(@{ intent = 'required'; target = @{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }) }
                    @{ '@odata.type' = '#microsoft.graph.winGetApp'; id = 'app-chrome'; displayName = 'Google Chrome'; publisher = 'Google LLC'; createdDateTime = (New-DemoDate 200); assignments = @(@{ intent = 'required'; target = @{ '@odata.type' = '#microsoft.graph.allLicensedUsersAssignmentTarget' } }) }
                    @{ '@odata.type' = '#microsoft.graph.win32LobApp'; id = 'app-vpn'; displayName = 'Company VPN client'; publisher = 'Contoso'; displayVersion = '7.2.1'; createdDateTime = (New-DemoDate 150); assignments = @(@{ intent = 'required'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $d.groupId } }) }
                    @{ '@odata.type' = '#microsoft.graph.iosVppApp'; id = 'app-teams-ios'; displayName = 'Microsoft Teams (iOS)'; publisher = 'Microsoft'; createdDateTime = (New-DemoDate 100); assignments = @() }) } }
        '/mobileApps/([^/]+)/installSummary' { $aid = $Matches[1]; $out = @{ installedDeviceCount = 25; failedDeviceCount = $(if ($aid -eq 'app-vpn' -and $q -lt 0.9) { 3 } else { 0 }); failedUserCount = 0; pendingInstallDeviceCount = 1 } }
        '/deviceAppManagement/(ios|android)ManagedAppProtections' { $pl = $Matches[1]; $out = @{ value = @($(if ($q -ge 0.5) { @{ '@odata.type' = "#microsoft.graph.$($pl)ManagedAppProtection"; id = "mam-$pl"; displayName = "ALSO $pl app protection"; lastModifiedDateTime = (New-DemoDate 40); assignments = @(@{ target = @{ '@odata.type' = '#microsoft.graph.allLicensedUsersAssignmentTarget' } }) } })) } }
        '^/deviceManagement/roleDefinitions(\?|$)' { $out = @{ value = @(@{ id = 'ir-admin'; displayName = 'Intune Administrator role'; isBuiltIn = $true }, @{ id = 'ir-help'; displayName = 'Help Desk Operator'; isBuiltIn = $true }) } }
        '^/deviceManagement/roleDefinitions/([^/]+)/roleAssignments' { $out = @{ value = @($(if ($Matches[1] -eq 'ir-help') { @{ id = 'ira-1'; displayName = 'Helpdesk - all devices' } })) } }
        '^/deviceManagement/roleAssignments/([^/?]+)' { $out = @{ id = $Matches[1]; displayName = 'Helpdesk - all devices'; members = @($d.groupId); scopeMembers = @(); resourceScopes = @(); scopeType = 'allDevices'; roleScopeTagIds = @('0') } }
        '^/policies/roleManagementPolicies/([^/?]+)(\?|$)' { $good = ($q -ge 0.7); $out = @{ id = $Matches[1]; rules = @(
                    @{ id = 'Expiration_EndUser_Assignment'; maximumDuration = $(if ($good) { 'PT8H' } else { 'PT10H' }) }
                    @{ id = 'Enablement_EndUser_Assignment'; enabledRules = @($(if ($q -ge 0.5) { 'MultiFactorAuthentication' }), $(if ($good) { 'Justification' })) | Where-Object { $_ } }
                    @{ id = 'Approval_EndUser_Assignment'; setting = @{ isApprovalRequired = ($q -ge 0.9) } }
                    @{ id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $false; claimValue = $null }
                    @{ id = 'Expiration_Admin_Eligibility'; isExpirationRequired = $good; maximumDuration = 'P365D' }
                    @{ id = 'Notification_Admin_EndUser_Assignment'; isDefaultRecipientsEnabled = $true; notificationRecipients = @($(if ($good) { 'soc@msp.example' })) }) } }
        default { throw "Demo handler: no fixture for $Method $path" }
    }
    if ($out -is [int]) { return $out }
    $bp = ($path -split '\?')[0]; $cx = Get-AsoDemoConfig
    if ($out -is [hashtable] -and $out.ContainsKey('value') -and $cx.extra.ContainsKey($bp)) { $out['value'] = @($out['value']) + @($cx.extra[$bp]) }
    ConvertTo-DemoObj $out
}

# ---------- Exchange Online / Defender for Office 365 (demo): an in-memory Exchange per demo tenant, answering the admin API cmdlets ----------
function Get-AsoDemoExoStore($Tenant) {
    if (-not $script:AsoDemoExo) { $script:AsoDemoExo = @{} }
    $tid = [string]$Tenant.TenantId; if ($script:AsoDemoExo.ContainsKey($tid)) { return $script:AsoDemoExo[$tid] }
    $q = $script:AsoDemoQuality; $mdo = ($q -ge 0.5)
    $L = { param($a) $l = New-Object System.Collections.ArrayList; foreach ($x in @($a)) { if ($x) { $o = [ordered]@{}; foreach ($k in $x.Keys) { $o[$k] = $x[$k] }; [void]$l.Add($o) } }; , $l }
    $st = @{
        HostedContentFilterPolicy      = & $L @(@{ Name = 'Default'; IsDefault = $true; Guid = (New-DemoGuid "$tid-hcf-def"); BulkThreshold = $(if ($q -ge 0.5) { 6 } else { 7 }); SpamAction = 'MoveToJmf'; HighConfidenceSpamAction = $(if ($q -ge 0.7) { 'Quarantine' } else { 'MoveToJmf' }); PhishSpamAction = 'Quarantine'; HighConfidencePhishAction = 'Quarantine'; SpamZapEnabled = $true; PhishZapEnabled = $true; QuarantineRetentionPeriod = 30; WhenChanged = (New-DemoDate 40) },
            $(if ($q -ge 0.5) { @{ Name = 'ALSO anti-spam'; IsDefault = $false; Guid = (New-DemoGuid "$tid-hcf-also"); BulkThreshold = 5; SpamAction = 'Quarantine'; HighConfidenceSpamAction = 'Quarantine'; PhishSpamAction = 'Quarantine'; HighConfidencePhishAction = 'Quarantine'; SpamZapEnabled = $true; PhishZapEnabled = $true; QuarantineRetentionPeriod = 30; AllowedSenderDomains = @() } }))
        HostedContentFilterRule        = & $L @($(if ($q -ge 0.5) { @{ Name = 'ALSO anti-spam'; HostedContentFilterPolicy = 'ALSO anti-spam'; State = 'Enabled'; Priority = 0; RecipientDomainIs = @([string]$Tenant.DefaultDomain) } }))
        HostedOutboundSpamFilterPolicy = & $L @(@{ Name = 'Default'; IsDefault = $true; Guid = (New-DemoGuid "$tid-out"); AutoForwardingMode = $(if ($q -ge 0.5) { 'Off' } else { 'Automatic' }); RecipientLimitExternalPerHour = 0; RecipientLimitInternalPerHour = 0; RecipientLimitPerDay = 0; ActionWhenThresholdReached = 'BlockUserForToday' })
        HostedOutboundSpamFilterRule   = & $L @()
        HostedConnectionFilterPolicy   = & $L @(@{ Name = 'Default'; Identity = 'Default'; IsDefault = $true; Guid = (New-DemoGuid "$tid-conn"); IPAllowList = @(); IPBlockList = @(); EnableSafeList = $false })
        AntiPhishPolicy                = & $L @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; Guid = (New-DemoGuid "$tid-ap"); Enabled = $true; EnableSpoofIntelligence = $true; EnableFirstContactSafetyTips = ($q -ge 0.5); EnableUnauthenticatedSender = $true; AuthenticationFailAction = 'MoveToJmf'; HonorDmarcPolicy = $true })
        AntiPhishRule                  = & $L @()
        MalwareFilterPolicy            = & $L @(@{ Name = 'Default'; IsDefault = $true; Guid = (New-DemoGuid "$tid-mw"); EnableFileFilter = ($q -ge 0.3); FileTypeAction = 'Reject'; ZapEnabled = $true; QuarantineTag = 'AdminOnlyAccessPolicy' })
        MalwareFilterRule              = & $L @()
        SafeLinksPolicy                = & $L @($(if ($mdo) { @{ Name = 'ALSO Safe Links'; IsDefault = $false; Guid = (New-DemoGuid "$tid-sl"); EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true; TrackClicks = $true; AllowClickThrough = $false; ScanUrls = $true; DeliverMessageAfterScan = $true } }))
        SafeLinksRule                  = & $L @($(if ($mdo) { @{ Name = 'ALSO Safe Links'; SafeLinksPolicy = 'ALSO Safe Links'; State = 'Enabled'; Priority = 0; RecipientDomainIs = @([string]$Tenant.DefaultDomain) } }))
        SafeAttachmentPolicy           = & $L @($(if ($mdo) { @{ Name = 'ALSO Safe Attachments'; IsDefault = $false; Guid = (New-DemoGuid "$tid-sa"); Enable = $true; Action = 'Block'; QuarantineTag = 'AdminOnlyAccessPolicy' } }))
        SafeAttachmentRule             = & $L @($(if ($mdo) { @{ Name = 'ALSO Safe Attachments'; SafeAttachmentPolicy = 'ALSO Safe Attachments'; State = 'Enabled'; Priority = 0; RecipientDomainIs = @([string]$Tenant.DefaultDomain) } }))
        AtpPolicyForO365               = & $L @(@{ Name = 'Default'; Identity = 'Default'; Guid = (New-DemoGuid "$tid-atp"); EnableATPForSPOTeamsODB = $mdo; EnableSafeDocs = $false; AllowSafeDocsOpen = $false })
        EOPProtectionPolicyRule        = & $L @(@{ Name = 'Standard Preset Security Policy'; Guid = (New-DemoGuid "$tid-eop"); State = $(if ($q -ge 0.7) { 'Enabled' } else { 'Disabled' }); Priority = 1; RecipientDomainIs = @([string]$Tenant.DefaultDomain) })
        ATPProtectionPolicyRule        = & $L @()
        TransportRule                  = & $L @($(if ($q -ge 0.5) { @{ Name = 'Block automatic forwarding to external recipients'; Guid = (New-DemoGuid "$tid-tr1"); State = 'Enabled'; Priority = 0; Mode = 'Enforce'; SentToScope = 'NotInOrganization'; MessageTypeMatches = 'AutoForward'; RejectMessageReasonText = 'External forwarding is not allowed.'; RejectMessageEnhancedStatusCode = '5.7.1' } }))
        QuarantinePolicy               = & $L @(@{ Name = 'AdminOnlyAccessPolicy'; QuarantinePolicyType = 'QuarantinePolicy'; Guid = (New-DemoGuid "$tid-q1") }, @{ Name = 'DefaultFullAccessPolicy'; QuarantinePolicyType = 'QuarantinePolicy'; Guid = (New-DemoGuid "$tid-q2") }, @{ Name = 'DefaultGlobalTag'; QuarantinePolicyType = 'GlobalQuarantinePolicy'; Guid = (New-DemoGuid "$tid-q3") })
        RemoteDomain                   = & $L @(@{ Name = 'Default'; DomainName = '*'; IsDefault = $true; Guid = (New-DemoGuid "$tid-rd"); AutoForwardEnabled = ($q -lt 0.5); AutoReplyEnabled = $true; DeliveryReportEnabled = $true; NDREnabled = $true; AllowedOOFType = 'External' })
        DkimSigningConfig              = & $L @(@{ Name = 'demo.onmicrosoft.com'; Domain = 'demo.onmicrosoft.com'; Guid = (New-DemoGuid "$tid-dk"); Enabled = $true }, $(if ($q -ge 0.7) { @{ Name = [string]$Tenant.DefaultDomain; Domain = [string]$Tenant.DefaultDomain; Guid = (New-DemoGuid "$tid-dk2"); Enabled = $true; Selector1CNAME = "selector1-$(([string]$Tenant.DefaultDomain) -replace '\.', '-')._domainkey.demo.onmicrosoft.com" } }))
        OrganizationConfig             = & $L @(@{ Name = 'Demo'; Guid = (New-DemoGuid "$tid-org"); AuditDisabled = $false; OAuth2ClientProfileEnabled = $true; MailTipsAllTipsEnabled = $true; MailTipsExternalRecipientsTipsEnabled = ($q -ge 0.5); CustomerLockBoxEnabled = $false })
        AdminAuditLogConfig            = & $L @(@{ Name = 'Admin Audit Log Settings'; Guid = (New-DemoGuid "$tid-aal"); UnifiedAuditLogIngestionEnabled = ($q -ge 0.4) })
        TransportConfig                = & $L @(@{ Name = 'Transport Settings'; Guid = (New-DemoGuid "$tid-tc"); SmtpClientAuthenticationDisabled = ($q -ge 0.7) })
        ExternalInOutlook              = & $L @(@{ Name = 'ExternalInOutlook'; Identity = 'ExternalInOutlook'; Guid = (New-DemoGuid "$tid-eio"); Enabled = ($q -ge 0.5); AllowList = @() })
        OwaMailboxPolicy               = & $L @(@{ Name = 'OwaMailboxPolicy-Default'; Identity = 'OwaMailboxPolicy-Default'; IsDefault = $true; Guid = (New-DemoGuid "$tid-owa"); AdditionalStorageProvidersAvailable = ($q -lt 0.9) })
        OutboundConnector              = & $L @()
        InboundConnector               = & $L @()
        AcceptedDomain                 = & $L @(@{ Name = 'demo.onmicrosoft.com'; DomainName = 'demo.onmicrosoft.com' }, @{ Name = [string]$Tenant.DefaultDomain; DomainName = [string]$Tenant.DefaultDomain })
        Mailbox                        = & $L (@(@(Get-AsoDemoData).users | Where-Object { $_.userType -eq 'Member' } | ForEach-Object { $i = [array]::IndexOf(@(Get-AsoDemoData).users, $_); @{ Name = $_.displayName; DisplayName = $_.displayName; UserPrincipalName = $_.userPrincipalName; PrimarySmtpAddress = $_.userPrincipalName; RecipientTypeDetails = 'UserMailbox'; ExternalDirectoryObjectId = $_.id; Guid = (New-DemoGuid "$tid-mbx-$i"); ForwardingSmtpAddress = $(if ($i -eq 1 -and $q -lt 0.5) { 'smtp:private.mail@gmail.com' } else { $null }); DeliverToMailboxAndForward = $true; LitigationHoldEnabled = ($q -ge 0.9 -and $i -lt 3); AuditEnabled = -not ($i -eq 4 -and $q -lt 0.5); ArchiveStatus = $(if ($i % 4 -eq 0) { 'Active' } else { 'None' }); HiddenFromAddressListsEnabled = $false; WhenCreated = (New-DemoDate (200 + $i)) } }) + @(@{ Name = 'Info'; DisplayName = 'Info'; UserPrincipalName = "info@$([string]$Tenant.DefaultDomain)"; PrimarySmtpAddress = "info@$([string]$Tenant.DefaultDomain)"; RecipientTypeDetails = 'SharedMailbox'; ExternalDirectoryObjectId = (New-DemoGuid "$tid-shared-info"); Guid = (New-DemoGuid "$tid-mbx-info"); AuditEnabled = $true; ArchiveStatus = 'None'; WhenCreated = (New-DemoDate 500) }, @{ Name = 'Meeting Room 1'; DisplayName = 'Meeting Room 1'; UserPrincipalName = "room1@$([string]$Tenant.DefaultDomain)"; PrimarySmtpAddress = "room1@$([string]$Tenant.DefaultDomain)"; RecipientTypeDetails = 'RoomMailbox'; ExternalDirectoryObjectId = (New-DemoGuid "$tid-room1"); Guid = (New-DemoGuid "$tid-mbx-room"); AuditEnabled = $true; ArchiveStatus = 'None'; WhenCreated = (New-DemoDate 400) }))
        InboxRule                      = & $L @($(if ($q -lt 0.7) { $u2 = @(Get-AsoDemoData).users[2]; @{ Name = 'Copy to home'; Mailbox = $u2.userPrincipalName; Enabled = $true; ForwardTo = @('"Home" [SMTP:me.at.home@outlook.com]'); Guid = (New-DemoGuid "$tid-ir1") } }), @{ Name = 'Newsletters'; Mailbox = (@(Get-AsoDemoData).users[0]).userPrincipalName; Enabled = $true; MoveToFolder = 'Newsletters'; Guid = (New-DemoGuid "$tid-ir2") })
        Label                          = & $L @($(if ($q -ge 0.5) { @{ Name = 'Public'; DisplayName = 'Public'; Guid = (New-DemoGuid "$tid-l1"); ImmutableId = (New-DemoGuid "$tid-l1"); Priority = 0; ContentType = @('File', 'Email'); Disabled = $false; Tooltip = 'Can be shared publicly' }, @{ Name = 'Confidential'; DisplayName = 'Confidential'; Guid = (New-DemoGuid "$tid-l2"); ImmutableId = (New-DemoGuid "$tid-l2"); Priority = 2; ContentType = @('File', 'Email', 'Site, UnifiedGroup'); EncryptionEnabled = $true; Disabled = $false; Tooltip = 'Internal business data' }; @{ Name = 'Highly Confidential'; DisplayName = 'Highly Confidential'; Guid = (New-DemoGuid "$tid-l3"); ImmutableId = (New-DemoGuid "$tid-l3"); Priority = 3; ContentType = @('File', 'Email'); EncryptionEnabled = $true; Disabled = $false; Tooltip = 'Only named people' }; $(if ($q -ge 0.7) { @{ Name = 'HC-Finance'; DisplayName = 'Finance'; Guid = (New-DemoGuid "$tid-l4"); ImmutableId = (New-DemoGuid "$tid-l4"); ParentId = (New-DemoGuid "$tid-l3"); Priority = 4; ContentType = @('File', 'Email'); Disabled = $false; Tooltip = 'Finance team only'; LabelActions = @('{"Type":"applycontentmarking","SubType":"footer","Settings":[{"Key":"text","Value":"Highly Confidential - Finance"},{"Key":"fontsize","Value":"10"},{"Key":"alignment","Value":"Center"},{"Key":"disabled","Value":"false"}]}', ('{"Type":"encrypt","SubType":null,"Settings":[{"Key":"protectiontype","Value":"template"},{"Key":"rightsdefinitions","Value":"[{\"Identity\":\"' + [string]$Tenant.DefaultDomain + '\",\"Rights\":\"VIEW,EDIT\"},{\"Identity\":\"cfo@' + [string]$Tenant.DefaultDomain + '\",\"Rights\":\"OWNER\"}]"},{"Key":"disabled","Value":"false"}]}')) } }) }))
        LabelPolicy                    = & $L @($(if ($q -ge 0.5) { @{ Name = 'ALSO label policy'; Guid = (New-DemoGuid "$tid-lp"); Labels = @('Public', 'Confidential', $(if ($q -ge 0.7) { 'Highly Confidential' })) | Where-Object { $_ }; ExchangeLocation = @('All'); ModernGroupLocation = @(); Enabled = $true; DistributionStatus = 'Success'; Settings = @("[mandatory, $(if ($q -ge 0.9) { 'true' } else { 'false' })]") } }))
        DlpCompliancePolicy            = & $L @($(if ($q -ge 0.5) { @{ Name = 'ALSO - Financial data'; Guid = (New-DemoGuid "$tid-dlp1"); Mode = $(if ($q -ge 0.9) { 'Enable' } else { 'TestWithNotifications' }); Enabled = $true; ExchangeLocation = @('All'); SharePointLocation = @('All'); OneDriveLocation = @('All'); TeamsLocation = @('All'); EndpointDlpLocation = @(); DistributionStatus = 'Success'; WhenChanged = (New-DemoDate 30) } }), $(if ($q -ge 0.7) { @{ Name = 'ALSO - Personal data (GDPR)'; Guid = (New-DemoGuid "$tid-dlp2"); Mode = 'Enable'; Enabled = $true; ExchangeLocation = @('All'); SharePointLocation = @('All'); OneDriveLocation = @('All'); TeamsLocation = @(); EndpointDlpLocation = @('All'); DistributionStatus = 'Success'; WhenChanged = (New-DemoDate 60) } }))
        RetentionCompliancePolicy      = & $L @($(if ($q -ge 0.7) { @{ Name = 'ALSO - Keep 7 years'; Guid = (New-DemoGuid "$tid-ret1"); Enabled = $true; Mode = 'Enforce'; ExchangeLocation = @('All'); SharePointLocation = @('All'); OneDriveLocation = @('All'); ModernGroupLocation = @('All'); DistributionStatus = 'Success' } }))
        DlpComplianceRule              = & $L @($(if ($q -ge 0.5) { @{ Name = 'ALSO - Financial data - low volume'; ParentPolicyName = 'ALSO - Financial data'; Policy = (New-DemoGuid "$tid-dlp1"); Guid = (New-DemoGuid "$tid-dlpr1"); Disabled = $false; NotifyUser = @('Owner'); ReportSeverityLevel = 'Low'; ContentContainsSensitiveInformation = @(@{ name = 'Credit Card Number'; id = '50842eb7-edc8-4019-85dd-5a5c1f2bb085'; mincount = '1'; maxcount = '9'; confidencelevel = 'High' }) } }), $(if ($q -ge 0.5) { @{ Name = 'ALSO - Financial data - high volume'; ParentPolicyName = 'ALSO - Financial data'; Policy = (New-DemoGuid "$tid-dlp1"); Guid = (New-DemoGuid "$tid-dlpr2"); Disabled = $false; BlockAccess = $true; NotifyUser = @('Owner', "compliance@$([string]$Tenant.DefaultDomain)"); GenerateIncidentReport = @('SiteAdmin'); ReportSeverityLevel = 'High'; ContentContainsSensitiveInformation = @(@{ name = 'Credit Card Number'; id = '50842eb7-edc8-4019-85dd-5a5c1f2bb085'; mincount = '10'; maxcount = '-1'; confidencelevel = 'High' }) } }), $(if ($q -ge 0.7) { @{ Name = 'ALSO - GDPR rule'; ParentPolicyName = 'ALSO - Personal data (GDPR)'; Policy = (New-DemoGuid "$tid-dlp2"); Guid = (New-DemoGuid "$tid-dlpr3"); Disabled = $false; NotifyUser = @('Owner'); ContentContainsSensitiveInformation = @(@{ name = 'EU National Identification Number'; mincount = '1'; maxcount = '-1' }) } }))
        ComplianceTag                  = & $L @($(if ($q -ge 0.5) { @{ Name = 'Contracts - 10 years'; Guid = (New-DemoGuid "$tid-tag1"); RetentionAction = 'KeepAndDelete'; RetentionDuration = 3650; RetentionType = 'CreationAgeInDays'; IsRecordLabel = $false; Comment = 'ALSO' } }))
        RetentionComplianceRule        = & $L @($(if ($q -ge 0.7) { @{ Name = 'ALSO - Keep 7 years rule'; Policy = (New-DemoGuid "$tid-ret1"); RetentionDuration = 2555; RetentionComplianceAction = 'Keep' } }))
    }
    $script:AsoDemoExo[$tid] = $st; $st
}
function Update-AsoDemoLabelActions($o) {
    # like Purview: the content marking / encryption parameters of New-Label / Set-Label show up as LabelActions JSON in Get-Label
    $acts = @()
    foreach ($sub in 'Header', 'Footer') { if ($o["ApplyContentMarking${sub}Enabled"]) { $st = @(); foreach ($m in @(@('Text', 'text'), @('FontSize', 'fontsize'), @('FontColor', 'fontcolor'), @('Alignment', 'alignment'), @('Margin', 'margin'))) { if ($null -ne $o["ApplyContentMarking$sub$($m[0])"]) { $st += @{ Key = $m[1]; Value = [string]$o["ApplyContentMarking$sub$($m[0])"] } } }; $acts += (@{ Type = 'applycontentmarking'; SubType = $sub.ToLowerInvariant(); Settings = $st } | ConvertTo-Json -Depth 5 -Compress) } }
    if ($o['ApplyWaterMarkingEnabled']) { $st = @(); foreach ($m in @(@('Text', 'text'), @('FontSize', 'fontsize'), @('FontColor', 'fontcolor'), @('Layout', 'layout'))) { if ($null -ne $o["ApplyWaterMarking$($m[0])"]) { $st += @{ Key = $m[1]; Value = [string]$o["ApplyWaterMarking$($m[0])"] } } }; $acts += (@{ Type = 'applywatermarking'; SubType = $null; Settings = $st } | ConvertTo-Json -Depth 5 -Compress) }
    if ($o['EncryptionEnabled'] -and $o['EncryptionProtectionType']) {
        $st = @(@{ Key = 'protectiontype'; Value = ([string]$o['EncryptionProtectionType']).ToLowerInvariant() })
        if ($o['EncryptionRightsDefinitions']) { $rd = @(([string]$o['EncryptionRightsDefinitions']) -split ';' | Where-Object { $_ } | ForEach-Object { $i = $_.LastIndexOf(':'); @{ Identity = $_.Substring(0, $i); Rights = $_.Substring($i + 1) } }); $st += @{ Key = 'rightsdefinitions'; Value = (ConvertTo-Json -InputObject $rd -Compress) } }
        $acts += (@{ Type = 'encrypt'; SubType = $null; Settings = $st } | ConvertTo-Json -Depth 5 -Compress)
    }
    if ($acts.Count) { $o['LabelActions'] = $acts }
}

function Invoke-AsoDemoExo {
    param($Tenant, [string]$Cmdlet, [hashtable]$Params = @{})
    $verb, $noun = $Cmdlet.Split('-', 2); $st = Get-AsoDemoExoStore $Tenant
    if (-not $st.ContainsKey($noun)) { throw "The term '$Cmdlet' is not recognized as a name of a cmdlet." }
    if ($noun -in 'SafeLinksPolicy', 'SafeLinksRule', 'SafeAttachmentPolicy', 'SafeAttachmentRule', 'ATPProtectionPolicyRule' -and $script:AsoDemoQuality -lt 0.5) { throw "The term '$Cmdlet' is not recognized as a name of a cmdlet." }
    $list = $st[$noun]; if ($noun -eq 'InboxRule' -and $verb -eq 'Get' -and $Params.ContainsKey('Mailbox')) { $mb = [string]$Params['Mailbox']; return @($list | Where-Object { [string]$_['Mailbox'] -eq $mb } | ForEach-Object { [pscustomobject]$_ }) }
    $id = [string]$(if ($Params.ContainsKey('Identity')) { $Params['Identity'] } elseif ($Params.ContainsKey('Name')) { $Params['Name'] } else { '' })
    $find = { @($list | Where-Object { $id -and ([string]$_['Name'] -eq $id -or [string]$_['Identity'] -eq $id -or [string]$_['Guid'] -eq $id) }) | Select-Object -First 1 }
    if ($verb -ne 'Get') { $script:AsoDemoWrites += "$Cmdlet $id" }
    switch ($verb) {
        'Get' { if ($id) { $x = & $find; if (-not $x -and $noun -notin 'OrganizationConfig', 'AdminAuditLogConfig', 'AtpPolicyForO365', 'HostedConnectionFilterPolicy', 'TransportConfig', 'ExternalInOutlook') { throw "The operation couldn't be performed because object '$id' couldn't be found." }; if (-not $x) { $x = @($list)[0] }; return [pscustomobject]$x }; return @($list | ForEach-Object { [pscustomobject]$_ }) }
        'New' {
            if (& $find) { throw "An object with the name '$id' already exists." }
            $o = [ordered]@{ Guid = [guid]::NewGuid().ToString(); IsDefault = $false }
            if ($noun -like '*ComplianceRule' -and $Params.ContainsKey('Policy')) { $o['ParentPolicyName'] = [string]$Params['Policy'] }
            if ($noun -like '*CompliancePolicy' -and -not $Params.ContainsKey('Enabled')) { $o['Enabled'] = $true }
            if ($noun -eq 'LabelPolicy' -and $Params.ContainsKey('AdvancedSettings')) { $o['Settings'] = @($Params['AdvancedSettings'].Keys | ForEach-Object { "[$_, $($Params['AdvancedSettings'][$_])]" }) }
            foreach ($k in $Params.Keys) { if ($k -eq 'Enabled' -and $noun -like '*Rule' -and $noun -notlike '*ComplianceRule') { $o['State'] = $(if ($Params[$k]) { 'Enabled' } else { 'Disabled' }) } else { $o[$k] = $Params[$k] } }
            if ($noun -eq 'Label') { Update-AsoDemoLabelActions $o }
            [void]$list.Add($o); return [pscustomobject]$o
        }
        'Set' { $x = if ($id) { & $find } else { @($list)[0] }; if (-not $x) { throw "The operation couldn't be performed because object '$id' couldn't be found." }; foreach ($k in $Params.Keys) { if ($k -in 'Identity', 'Confirm') { continue }; $m = [regex]::Match([string]$k, '^(Add|Remove)(.*(Location(Exception)?|Labels))$'); if ($k -eq 'AdvancedSettings' -and $noun -eq 'LabelPolicy') { $cur = [ordered]@{}; foreach ($sx in @($x['Settings'])) { $mm = [regex]::Match([string]$sx, '^\[\s*([^,]+),\s*(.*)\]$'); if ($mm.Success) { $cur[$mm.Groups[1].Value.Trim()] = $mm.Groups[2].Value.Trim() } }; foreach ($ak in @($Params[$k].Keys)) { $cur[[string]$ak] = [string]$Params[$k][$ak] }; $x['Settings'] = @($cur.Keys | ForEach-Object { "[$_, $($cur[$_])]" }) } elseif ($m.Success) { $base = $m.Groups[2].Value; $cur = @(@($x[$base]) | Where-Object { $_ }); $x[$base] = $(if ($m.Groups[1].Value -eq 'Add') { @($cur + @($Params[$k]) | Select-Object -Unique) } else { @($cur | Where-Object { $_ -notin @($Params[$k]) }) }) } else { $x[$k] = $Params[$k] } }; if ($noun -eq 'Label') { Update-AsoDemoLabelActions $x }; return }
        'Enable' { $x = & $find; if ($x) { $x['State'] = 'Enabled' }; return }
        'Disable' { $x = & $find; if ($x) { $x['State'] = 'Disabled' }; return }
        'Remove' { $x = & $find; if (-not $x) { throw "The operation couldn't be performed because object '$id' couldn't be found." }; $list.Remove($x); $rn = $noun -replace 'Policy$', 'Rule'; if ($noun -like '*CompliancePolicy' -and $st.ContainsKey($rn)) { foreach ($r in @($st[$rn] | Where-Object { [string]$_['ParentPolicyName'] -eq [string]$x['Name'] -or [string]$_['Policy'] -eq [string]$x['Guid'] })) { $st[$rn].Remove($r) } }; return }   # removing a policy removes its rules, like Purview
    }
}

function Get-AsoDemoGxStore {
    # legacy Intune baselines, custom ADMX files and collaboration restrictions of the current demo tenant (kept in memory so apply / undo are visible)
    $cfg = Get-AsoDemoConfig
    if (-not $cfg.gx) {
        $q = $script:AsoDemoQuality; $tid = [string]$script:AsoCurrentTenantId
        $g = @{ intents = New-Object System.Collections.ArrayList; admx = New-Object System.Collections.ArrayList; collab = $null }
        if ($q -ge 0.5) {
            [void]$g.intents.Add(@{ id = (New-DemoGuid "intent$tid"); displayName = 'ALSO Windows security baseline'; description = 'Baseline'; templateId = '034ccd46-190c-4afc-adf1-ad7cc11262eb'; roleScopeTagIds = @('0')
                    settings = @(@{ '@odata.type' = '#microsoft.graph.deviceManagementBooleanSettingInstance'; id = 's1'; definitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_firewallBlockStatefulFTP'; valueJson = 'true' }
                        @{ '@odata.type' = '#microsoft.graph.deviceManagementStringSettingInstance'; id = 's2'; definitionId = 'deviceConfiguration--windows10GeneralConfiguration_defenderCloudBlockLevel'; valueJson = '"high"' }) })
            [void]$g.admx.Add(@{ id = (New-DemoGuid "admx$tid"); fileName = 'contoso-app.admx'; defaultLanguageCode = 'en-US'; targetPrefix = 'contosoapp'; targetNamespace = 'Contoso.Policies.App'; status = 'available'
                    content = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('<policyDefinitions revision="1.0" schemaVersion="1.0"/>')); groupPolicyUploadedLanguageFiles = @(@{ fileName = 'contoso-app.adml'; languageCode = 'en-US'; content = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('<policyDefinitionResources/>')) }) })
            $g.collab = @{ id = (New-DemoGuid "b2b$tid"); type = 'B2BManagementPolicy'; displayName = 'B2BManagementPolicy'; definition = @('{"B2BManagementPolicy":{"InvitationsAllowedAndBlockedDomainsPolicy":{"BlockedDomains":["gmail.com","outlook.com"]},"AutoRedeemPolicy":{"AdminConsentedForUsersIntoTenantIds":[]}}}') }
        }
        $cfg.gx = $g
    }
    $cfg.gx
}
function Invoke-AsoDemoGx {
    param([string]$Method, [string]$Path, $Body)
    if ($Path -notmatch '^/(deviceManagement/(intents|templates/[^/]+/createInstance|groupPolicyUploadedDefinitionFiles|groupPolicyDefinitions)|legacy/policies)') { return $null }
    $g = Get-AsoDemoGxStore; $p = ($Path -split '\?')[0]
    $b = if ($null -ne $Body) { $Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable } else { @{} }
    $res = { param($o) @{ out = $(if ($null -ne $o) { ConvertTo-DemoObj $o } else { $null }) } }
    switch -Regex ("$Method $p") {
        '^GET /deviceManagement/intents$' { return & $res @{ value = @($g.intents | ForEach-Object { $c = @{}; foreach ($k in $_.Keys) { if ($k -ne 'settings') { $c[$k] = $_[$k] } }; $c }) } }
        '^GET /deviceManagement/intents/([^/]+)/settings$' { $i = @($g.intents | Where-Object { $_.id -eq $Matches[1] }) | Select-Object -First 1; return & $res @{ value = @($(if ($i) { $i.settings })) } }
        '^POST /deviceManagement/templates/([^/]+)/createInstance$' { $n = @{ id = [guid]::NewGuid().ToString(); displayName = $b.displayName; description = $b.description; templateId = $Matches[1]; roleScopeTagIds = @('0'); settings = @($b.settingsDelta) }; [void]$g.intents.Add($n); return & $res @{ id = $n.id } }
        '^PATCH /deviceManagement/intents/([^/]+)$' { $i = @($g.intents | Where-Object { $_.id -eq $Matches[1] }) | Select-Object -First 1; if ($i) { foreach ($k in $b.Keys) { $i[$k] = $b[$k] } }; return & $res $null }
        '^POST /deviceManagement/intents/([^/]+)/updateSettings$' { $i = @($g.intents | Where-Object { $_.id -eq $Matches[1] }) | Select-Object -First 1; if ($i) { $m = @{}; foreach ($s in @($i.settings)) { $m[[string]$s.definitionId] = $s }; foreach ($s in @($b.settings)) { $m[[string]$s.definitionId] = $s }; $i.settings = @($m.Values) }; return & $res $null }
        '^DELETE /deviceManagement/intents/([^/]+)$' { foreach ($i in @($g.intents | Where-Object { $_.id -eq $Matches[1] })) { $g.intents.Remove($i) }; return & $res $null }
        '^GET /deviceManagement/groupPolicyUploadedDefinitionFiles$' { return & $res @{ value = @($g.admx | ForEach-Object { @{ id = $_.id; fileName = $_.fileName; status = $_.status } }) } }
        '^GET /deviceManagement/groupPolicyUploadedDefinitionFiles/([^/]+)$' { $i = @($g.admx | Where-Object { $_.id -eq $Matches[1] }) | Select-Object -First 1; if (-not $i) { throw [System.Exception]::new('404 Not Found') }; return & $res $i }
        '^POST /deviceManagement/groupPolicyUploadedDefinitionFiles$' { $b['id'] = [guid]::NewGuid().ToString(); $b['status'] = 'available'; [void]$g.admx.Add($b); return & $res @{ id = $b.id } }
        '^POST /deviceManagement/groupPolicyUploadedDefinitionFiles/([^/]+)/uploadNewVersion$' { $i = @($g.admx | Where-Object { $_.id -eq $Matches[1] }) | Select-Object -First 1; if ($i) { $i.content = $b.content; $i.groupPolicyUploadedLanguageFiles = @($b.groupPolicyUploadedLanguageFiles) }; return & $res $null }
        '^DELETE /deviceManagement/groupPolicyUploadedDefinitionFiles/([^/]+)$' { foreach ($i in @($g.admx | Where-Object { $_.id -eq $Matches[1] })) { $g.admx.Remove($i) }; return & $res $null }
        '^GET /deviceManagement/groupPolicyDefinitions' { return & $res @{ value = @() } }
        '^GET /legacy/policies$' { return & $res @{ value = @($(if ($g.collab) { $g.collab })) } }
        '^PATCH /legacy/policies/([^/]+)$' { if ($g.collab) { $g.collab.definition = @($b.definition) }; return & $res $null }
        '^POST /legacy/policies$' { $b['id'] = [guid]::NewGuid().ToString(); $g.collab = $b; return & $res @{ id = $b.id } }
    }
    $null
}

function Invoke-AsoDemoMde {
    # Defender for Endpoint indicators of a demo tenant (in memory). Low-quality demo tenants have no Defender for Endpoint.
    param($Tenant, [string]$Method, [string]$Path, $Body)
    if (-not $script:AsoDemoMde) { $script:AsoDemoMde = @{} }
    $tid = [string]$Tenant.TenantId; $dq = @(Get-AsoDemoTenants | Where-Object { $_.Id -eq $tid })[0]; $q = if ($dq) { [double]$dq.Quality } else { $script:AsoDemoQuality }
    if (-not $script:AsoDemoMde.ContainsKey($tid)) {
        $l = New-Object System.Collections.ArrayList
        if ($q -ge 0.5) {
            [void]$l.Add(@{ id = '101'; indicatorValue = '203.0.113.66'; indicatorType = 'IpAddress'; action = 'Block'; severity = 'High'; title = 'Known C2 server'; description = 'Threat intel'; generateAlert = $true; createdBy = 'admin@demo.example'; creationTimeDateTimeUtc = (New-DemoDate 40); source = 'Demo' })
            [void]$l.Add(@{ id = '102'; indicatorValue = 'phish-login.example'; indicatorType = 'DomainName'; action = 'Warn'; severity = 'Medium'; title = 'Phishing domain'; description = 'Reported by users'; generateAlert = $false; createdBy = 'admin@demo.example'; creationTimeDateTimeUtc = (New-DemoDate 12); source = 'Demo' })
        }
        $script:AsoDemoMde[$tid] = @{ On = ($q -ge 0.3); List = $l; Seq = 500 }
    }
    $st = $script:AsoDemoMde[$tid]
    if (-not $st.On) { throw 'MdeNotAvailable: Defender for Endpoint is not available in this tenant (401 - no Defender for Endpoint / Defender for Business licence, or it was never set up).' }
    if ($Method -ne 'GET') { $script:AsoDemoWrites += "MDE $Method $(($Path -split '\?')[0])" }
    $b = if ($null -ne $Body) { $Body | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable } else { @{} }
    $upsert = { param($x) $e = @($st.List | Where-Object { $_.indicatorType -eq $x.indicatorType -and ([string]$_.indicatorValue).ToLowerInvariant() -eq ([string]$x.indicatorValue).ToLowerInvariant() }) | Select-Object -First 1
        if ($e) { foreach ($k in $x.Keys) { $e[$k] = $x[$k] }; return $e }
        $st.Seq++; $n = @{ id = [string]$st.Seq; createdBy = 'alsecuro@demo.example'; creationTimeDateTimeUtc = (New-DemoDate 0); source = 'ALSecuro' }; foreach ($k in $x.Keys) { $n[$k] = $x[$k] }; [void]$st.List.Add($n); $n }
    switch -Regex ("$Method $(($Path -split '\?')[0])") {
        '^GET /api/indicators$' { return ConvertTo-DemoObj @{ value = @($st.List) } }
        '^POST /api/indicators$' { return ConvertTo-DemoObj (& $upsert $b) }
        '^POST /api/indicators/import$' { return ConvertTo-DemoObj @{ value = @(foreach ($x in @($b.Indicators)) { $n = & $upsert $x; @{ id = $n.id; indicator = $n.indicatorValue; isFailed = $false; failureReason = $null } }) } }
        '^POST /api/indicators/BatchDelete$' { $ids = @($b.IndicatorIds | ForEach-Object { [string]$_ }); foreach ($e in @($st.List | Where-Object { [string]$_.id -in $ids })) { $st.List.Remove($e) }; return $null }
        '^DELETE /api/indicators/(\d+)$' { $id = $Matches[1]; $e = @($st.List | Where-Object { [string]$_.id -eq $id }); if (-not $e.Count) { throw 'Defender for Endpoint API DELETE failed (404): not found' }; foreach ($x in $e) { $st.List.Remove($x) }; return $null }
    }
    throw "Demo Defender: no fixture for $Method $Path"
}
