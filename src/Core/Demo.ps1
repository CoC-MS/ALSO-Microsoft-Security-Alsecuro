# Demo / test transport: a deterministic fake Microsoft Graph + ARM so the real assessment code can run with no tenant.
# Used by tests/Test-Offline.ps1 and by "Load demo customers" in the GUI (safe for sales demos: no real data).

$script:AsoDemoSeed = 1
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
    if ($RegisterCustomers) { foreach ($t in Get-AsoDemoTenants) { [void](Set-AsoCustomer -TenantId $t.Id -DisplayName $t.Name -DefaultDomain $t.Domain -Source Demo -Tags @('demo')) } }
}
function Stop-AsoDemo { Set-AsoHttpHandler $null }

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
        $users += @{ id = [guid]::NewGuid().ToString(); displayName = $name; userPrincipalName = "$($first[$i % 20]).demo$i@$(if($isGuest){'partner.example'}else{'tenant.example'})".ToLower(); userType = $(if ($isGuest) { 'Guest' } else { 'Member' })
            accountEnabled = -not ($i % 19 -eq 18); createdDateTime = (New-DemoDate (200 + $i)); assignedLicenses = @($(if ($i % 5 -ne 4) { @{ skuId = [guid]::NewGuid().ToString() } }))
            externalUserState = $(if ($isGuest) { if ($i % 14 -eq 13) { 'PendingAcceptance' } else { 'Accepted' } } else { $null }); externalUserStateChangeDateTime = (New-DemoDate 120); onPremisesSyncEnabled = ($i % 3 -eq 0); department = 'Ops'
            signInActivity = $(if ($i % 17 -eq 16) { $null } else { @{ lastSignInDateTime = (New-DemoDate $(if ($inactive) { 100 + (Get-DemoRand 300) } else { Get-DemoRand 30 })); lastNonInteractiveSignInDateTime = $null } }) }
    }
    $d.users = $users
    $d.gaId = $users[0].id; $d.admins = @($users[0], $users[1], $users[2]) + $(if (Get-DemoBad) { @($users[6]) } else { @() })
    $d.groupId = [guid]::NewGuid().ToString()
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

function Invoke-AsoDemoHandler {
    param([string]$Method, [string]$Uri, $Body)
    $d = Get-AsoDemoData; $q = $script:AsoDemoQuality; $path = ($Uri -replace '^https://(graph|management)\.[a-z.]+/(v1\.0/|beta/)?', '/')
    $out = $null
    switch -Regex ($path) {
        '/\$batch' {
            $resp = @(foreach ($r in @($Body.requests)) {
                    $inner = Invoke-AsoDemoHandler 'GET' ('https://graph.microsoft.com/v1.0' + $r.url) $null
                    @{ id = $r.id; status = 200; body = $inner } })
            return ConvertTo-DemoObj @{ responses = $resp }
        }
        '^/servicePrincipals\?' { $out = @{ value = @($d.apps | ForEach-Object { $c = $_.Clone(); $c.Remove('_bad'); if ($c.appOwnerOrganizationId -eq 'self') { $c.appOwnerOrganizationId = $script:AsoCurrentTenantId }; $c }) } }
        '^/applications\?' { $out = @{ value = $d.regs } }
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
        '/roleEligibilityScheduleInstances' { $out = @{ value = @(@{ principalId = $d.users[3].id; roleDefinitionId = 'def-ga'; directoryScopeId = '/'; endDateTime = $null; principal = @{ '@odata.type' = '#microsoft.graph.user'; id = $d.users[3].id; displayName = $d.users[3].displayName; userPrincipalName = $d.users[3].userPrincipalName; userType = 'Member'; accountEnabled = $true } }) } }
        '/roleAssignmentScheduleInstances' { $out = @{ value = @(@{ principalId = $d.users[1].id; roleDefinitionId = 'def-ga'; directoryScopeId = '/'; assignmentType = 'Activated'; endDateTime = (New-DemoDate -1) }) } }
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
        '/policies/authenticationMethodsPolicy' { $out = @{ authenticationMethodConfigurations = @(@{ id = 'Fido2'; state = 'enabled'; includeTargets = @(@{ id = 'all_users' }); excludeTargets = @() }, @{ id = 'Sms'; state = 'enabled'; includeTargets = @(@{ id = 'all_users' }); excludeTargets = @() }, @{ id = 'MicrosoftAuthenticator'; state = 'enabled'; includeTargets = @(@{ id = 'all_users' }); excludeTargets = @() }) } }
        '^/users\?' {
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
            $out = @{ value = @(0..39 | ForEach-Object { $bad = Get-DemoBad 1.2; $os = @('Windows', 'iOS', 'Android', 'macOS')[$_ % 4]; @{ id = [guid]::NewGuid().ToString(); deviceName = "DEV-$_"; operatingSystem = $os; osVersion = '10.0'; complianceState = $(if ($bad) { 'noncompliant' } else { 'compliant' })
                        lastSyncDateTime = (New-DemoDate $(if ($bad -and $_ % 3 -eq 0) { 150 } else { Get-DemoRand 20 })); userPrincipalName = $d.users[$_ % 10].userPrincipalName; isEncrypted = -not ($bad -and $os -eq 'Windows'); managedDeviceOwnerType = 'company'
                        enrolledDateTime = (New-DemoDate 300); jailBroken = 'False'; model = 'X1'; manufacturer = 'Lenovo'; serialNumber = "SN$_"; azureADDeviceId = "aad-$_" } }) }
        }
        '^/devices\?' { $out = @{ value = @(0..49 | ForEach-Object { $bad = Get-DemoBad 1.2; @{ id = [guid]::NewGuid().ToString(); deviceId = "aad-$_"; displayName = "DEV-$_"; operatingSystem = 'Windows'; operatingSystemVersion = '10.0'; trustType = 'AzureAd'; isCompliant = -not $bad; isManaged = ($_ -lt 40); accountEnabled = $true
                        approximateLastSignInDateTime = (New-DemoDate $(if ($bad -and $_ % 2 -eq 0) { 200 } else { Get-DemoRand 20 })); registrationDateTime = (New-DemoDate 300) } }) } }
        '/conditionalAccess/policies' {
            $mk = { param($name, $state, $users, $apps, $grant, $extra) $p = @{ id = [guid]::NewGuid().ToString(); displayName = $name; state = $state; createdDateTime = (New-DemoDate 90); modifiedDateTime = (New-DemoDate $(if ($state -eq 'enabled') { 20 } else { 80 }))
                    conditions = @{ users = $users; applications = $apps; clientAppTypes = @('all') }; grantControls = $grant; sessionControls = $null }; foreach ($k in $extra.Keys) { $p.conditions[$k] = $extra[$k] }; $p }
            $bg = @($d.users[0].id, $d.users[1].id)
            $pol = @()
            $pol += & $mk 'CA001 Require MFA all users' $(if (Get-DemoBad 0.9) { 'enabledForReportingButNotEnforced' } else { 'enabled' }) @{ includeUsers = @('All'); excludeUsers = @($bg + $(if (Get-DemoBad) { @($d.users[2].id, $d.users[3].id, $d.users[4].id, $d.users[5].id) } else { @() })); excludeGroups = @($(if (Get-DemoBad) { $d.groupId, [guid]::NewGuid().ToString(), [guid]::NewGuid().ToString() })) } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('mfa') } @{}
            $pol += & $mk 'CA002 Admins phishing-resistant' 'enabled' @{ includeRoles = @('62e90394-69f5-4237-9190-012177145e10', 'e8611ab8-c189-46e8-94e1-60213ab1f814', '194ae4cb-b126-40b2-bd5b-6091b380977d', 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c', '29232cdf-9323-42fd-ade2-1d097af3e4de', 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'); excludeUsers = $bg } @{ includeApplications = @('All') } @{ operator = 'OR'; authenticationStrength = @{ displayName = 'Phishing-resistant MFA' } } @{}
            if (-not (Get-DemoBad 0.8)) { $pol += & $mk 'CA003 Block legacy auth' 'enabled' @{ includeUsers = @('All'); excludeUsers = $bg } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('block') } @{ clientAppTypes = @('exchangeActiveSync', 'other') } }
            if (-not (Get-DemoBad 0.6)) { $pol += & $mk 'CA004 Security info registration' 'enabled' @{ includeUsers = @('All'); excludeUsers = $bg } @{ includeUserActions = @('urn:user:registersecurityinfo') } @{ operator = 'OR'; builtInControls = @('mfa') } @{} }
            if (-not (Get-DemoBad 0.7)) { $pol += & $mk 'CA005 Sign-in risk' 'enabled' @{ includeUsers = @('All'); excludeUsers = $bg } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('mfa') } @{ signInRiskLevels = @('medium', 'high') } }
            if (-not (Get-DemoBad 0.5)) { $pol += & $mk 'CA006 Compliant device' 'enabled' @{ includeUsers = @('All'); excludeUsers = $bg } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('compliantDevice') } @{} }
            $pol += & $mk 'TEMP Vendor access' 'disabled' @{ includeUsers = @('All'); excludeUsers = @() } @{ includeApplications = @('All') } @{ operator = 'OR'; builtInControls = @('block') } @{}
            $out = @{ value = $pol }
        }
        '/conditionalAccess/namedLocations' { $out = @{ value = @(@{ id = 'loc1'; displayName = 'HQ'; isTrusted = $true }) } }
        '/directoryObjects/getByIds' { $ids = @($Body.ids); $out = @{ value = @($ids | ForEach-Object { $id = $_; $u = $d.users | Where-Object { $_.id -eq $id } | Select-Object -First 1; if ($u) { @{ '@odata.type' = '#microsoft.graph.user'; id = $u.id; displayName = $u.displayName; userPrincipalName = $u.userPrincipalName; userType = $u.userType; accountEnabled = $u.accountEnabled } } else { @{ '@odata.type' = '#microsoft.graph.group'; id = $id; displayName = 'Exclusion group' } } }) } }
        '^/subscriptions\?' { $out = @{ value = @(@{ subscriptionId = 'sub-1'; displayName = 'Prod'; state = 'Enabled' }) } }
        'roleDefinitions\?api' { $out = @{ value = @(@{ id = '/x/roleDefinitions/owner-id'; properties = @{ roleName = 'Owner' } }, @{ id = '/x/roleDefinitions/reader-id'; properties = @{ roleName = 'Reader' } }) } }
        'providers/Microsoft.Authorization/roleAssignments\?' { $out = @{ value = @(@{ properties = @{ principalId = $d.users[0].id; roleDefinitionId = '/x/roleDefinitions/owner-id'; scope = '/subscriptions/sub-1'; principalType = 'User' } }, @{ properties = @{ principalId = $d.users[8].id; roleDefinitionId = '/x/roleDefinitions/reader-id'; scope = '/subscriptions/sub-1/resourceGroups/rg1'; principalType = 'User' } }) } }
        'roleEligibilityScheduleInstances' { $out = @{ value = @(@{ properties = @{ principalId = $d.users[1].id; roleDefinitionId = '/x/roleDefinitions/owner-id'; scope = '/subscriptions/sub-1' } }) } }
        'roleAssignmentScheduleInstances' { $out = @{ value = @() } }
        '/organization' { $out = @{ value = @(@{ id = $script:AsoCurrentTenantId; displayName = 'Demo' }) } }
        default { throw "Demo handler: no fixture for $Method $path" }
    }
    if ($out -is [int]) { return $out }
    ConvertTo-DemoObj $out
}
