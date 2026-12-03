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
        @{ Id = 'AuthMethodConfig'; Title = 'Authentication methods policy'; Kind = 'collection'; List = '/policies/authenticationMethodsPolicy'; ListProp = 'authenticationMethodConfigurations'; Key = 'id'; Update = 'PATCH'; UpdatePath = '/policies/authenticationMethodsPolicy/authenticationMethodConfigurations'; NoCreate = $true; Order = 3; Risk = 'Medium'
            Drop = 'includeTargets', 'excludeTargets' }
        @{ Id = 'AdminConsentRequestPolicy'; Title = 'Admin consent workflow'; Kind = 'singleton'; List = '/policies/adminConsentRequestPolicy'; Update = 'PUT'; Order = 4; Risk = 'Low'; Keep = 'isEnabled', 'notifyReviewers', 'remindersEnabled', 'requestDurationInDays' }
        @{ Id = 'AuthFlowsPolicy'; Title = 'Guest self-service sign-up (user flows)'; Kind = 'singleton'; List = '/policies/authenticationFlowsPolicy'; Update = 'PATCH'; Order = 4; Risk = 'Low'; Keep = 'selfServiceSignUp' }
        @{ Id = 'SecurityDefaults'; Title = 'Security defaults'; Kind = 'singleton'; List = '/policies/identitySecurityDefaultsEnforcementPolicy'; Update = 'PATCH'; Order = 4; Risk = 'High'; Keep = 'isEnabled' }
        @{ Id = 'DeviceRegistration'; Title = 'Device settings (MFA to join, Windows LAPS)'; Kind = 'singleton'; List = '/policies/deviceRegistrationPolicy'; Update = 'PATCH'; Order = 4; Risk = 'Medium'; Keep = 'multiFactorAuthConfiguration', 'localAdminPassword' }
        @{ Id = 'SharePointSettings'; Title = 'SharePoint and OneDrive sharing settings'; Kind = 'singleton'; List = '/admin/sharepoint/settings'; Update = 'PATCH'; Order = 4; Risk = 'Medium'; Keep = 'sharingCapability', 'isResharingByExternalUsersEnabled', 'isLegacyAuthProtocolsEnabled', 'isRequireAcceptingUserToMatchInvitedUserEnabled' }
        @{ Id = 'AppManagementPolicy'; Title = 'Application policies (Enterprise applications)'; Kind = 'singleton'; List = '/policies/defaultAppManagementPolicy'; Update = 'PATCH'; Order = 4; Risk = 'Medium'; Keep = 'isEnabled', 'applicationRestrictions', 'servicePrincipalRestrictions' }
        @{ Id = 'EnrollmentRestrictions'; Title = 'Intune enrollment restrictions (default, personally owned devices)'; Kind = 'singleton'; List = '/deviceManagement/deviceEnrollmentConfigurations/{tenantId}_DefaultPlatformRestrictions'; Update = 'PATCH'; Order = 4; Risk = 'Medium'; Keep = '@odata.type', 'iosRestriction', 'androidRestriction', 'androidForWorkRestriction', 'macOSRestriction', 'windowsRestriction' }
        @{ Id = 'PimRoleSettings'; Title = 'PIM: authentication context on role activation'; Kind = 'singleton'; List = 'pim'; Update = 'PATCH'; Order = 11; Risk = 'High'; Keep = 'roles' }
        @{ Id = 'IntuneCompliancePolicy'; Title = 'Intune compliance policies'; Kind = 'collection'; List = '/deviceManagement/deviceCompliancePolicies'; Key = 'displayName'; Create = '/deviceManagement/deviceCompliancePolicies'; Update = 'PATCH'; Order = 5; Risk = 'Medium' }
        @{ Id = 'IntuneSettingsCatalog'; Title = 'Intune settings catalog policies'; Kind = 'collection'; List = '/deviceManagement/configurationPolicies'; Key = 'name'; Create = '/deviceManagement/configurationPolicies'; Update = 'PUT'; Settings = $true; Beta = $true; Order = 6; Risk = 'Medium' }
        @{ Id = 'IntuneDeviceConfiguration'; Title = 'Intune device configuration profiles'; Kind = 'collection'; List = '/deviceManagement/deviceConfigurations'; Key = 'displayName'; Create = '/deviceManagement/deviceConfigurations'; Update = 'PATCH'; Beta = $true; Order = 7; Risk = 'Medium' }
        @{ Id = 'AppProtectionIos'; Title = 'Intune app protection (iOS)'; Kind = 'collection'; List = '/deviceAppManagement/iosManagedAppProtections'; Key = 'displayName'; Create = '/deviceAppManagement/iosManagedAppProtections'; Update = 'PATCH'; Order = 8; Risk = 'Medium' }
        @{ Id = 'AppProtectionAndroid'; Title = 'Intune app protection (Android)'; Kind = 'collection'; List = '/deviceAppManagement/androidManagedAppProtections'; Key = 'displayName'; Create = '/deviceAppManagement/androidManagedAppProtections'; Update = 'PATCH'; Order = 9; Risk = 'Medium' }
        @{ Id = 'ConditionalAccessPolicy'; Title = 'Conditional Access policies'; Kind = 'collection'; List = '/identity/conditionalAccess/policies'; Key = 'displayName'; Create = '/identity/conditionalAccess/policies'; Update = 'PATCH'; Order = 10; Risk = 'High' }
    ) | ForEach-Object { [pscustomobject]$_ }
}
function Get-AsoAllCloneTypes {
    # Built-in types + types declared in config/package-types.json (deployable package folders and 'unsupported' placeholders)
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($t in Get-AsoCloneTypes) { $all.Add($t) }
    $known = @{}; foreach ($t in $all) { $known[$t.Id] = $true }
    $pt = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/package-types.json')
    foreach ($p in $pt.types.PSObject.Properties) {
        $d = $p.Value
        if ($known.ContainsKey([string]$d.id)) { continue }; $known[[string]$d.id] = $true
        if ($d.unsupported) { $all.Add([pscustomobject]@{ Id = [string]$d.id; Title = $p.Name; Kind = 'unsupported'; Unsupported = $true; Note = [string]$d.note; Order = 99; Risk = 'Info' }); continue }
        $all.Add([pscustomobject]@{ Id = [string]$d.id; Title = $p.Name; Kind = 'collection'; List = [string]$d.list; Key = [string]$d.key; Create = [string]$d.create; Update = 'PATCH'; Beta = [bool]$d.beta; Order = [int]$d.order; Risk = [string]$d.risk; Whitelist = @($d.whitelist); KeepId = [bool]$d.keepId; PackageOnly = $true })
    }
    $all.ToArray()
}
function Get-AsoInventoryTypes { @((Read-AsoJson (Join-Path (Get-AsoRoot) 'config/tenant-inventory.json')).types) }   # what the Delete window can list and delete
function Get-AsoInventoryType([string]$Id) { Get-AsoInventoryTypes | Where-Object { $_.id -eq $Id } | Select-Object -First 1 }
function Get-AsoInventoryBase($T) { ([string]$T.list -split '\?')[0] }
function Get-AsoCloneType([string]$Id) { Get-AsoAllCloneTypes | Where-Object { $_.Id -eq $Id } | Select-Object -First 1 }

function Get-AsoPortalUrl([string]$TenantId, [string]$Type, [string]$Id) {
    $e = "https://entra.microsoft.com/$TenantId/#view/"; $i = "https://intune.microsoft.com/$TenantId/#view/"
    switch -Regex ($Type) {
        '^ConditionalAccessPolicy$' { if ($Id) { return "${e}Microsoft_AAD_ConditionalAccess/PolicyBlade/policyId/$Id" }; return "${e}Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies" }
        '^NamedLocation$' { return "${e}Microsoft_AAD_ConditionalAccess/NamedLocationsBlade" }
        '^AuthenticationContext$' { return "${e}Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies" }
        '^Group$' { if ($Id) { return "${e}Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/$Id" }; return "${e}Microsoft_AAD_IAM/GroupsManagementMenuBlade/~/AllGroups" }
        '^(AuthMethodConfig|AuthorizationPolicy|AdminConsentRequestPolicy)$' { return "${e}Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/AdminAuthMethods" }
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
    $http = [regex]::Match($m, '^HTTP (\d+) (\w+) (\S+)')
    $head = if ($http.Success) { "HTTP $($http.Groups[1].Value) on $($http.Groups[2].Value) $($http.Groups[3].Value -replace '^https://graph.microsoft.com/', '')" } else { '' }
    $txt = if ($msg) { "$head - ${code}: $msg" } else { $m }
    $hint = ''
    if ($m -match 'HTTP 40[13]|Authorization_RequestDenied|Forbidden|Insufficient privileges|Forbidden') { $hint = ' | Hint: a permission is missing for this change. Deploy again and approve the permission request (an admin of the customer must consent); the signed-in account also needs the Conditional Access Administrator role for Conditional Access policies.' }
    elseif ($m -match 'NotSignedIn|NeedsReauth') { $hint = ' | Hint: deploy again and sign in when asked.' }
    elseif ($m -match 'HTTP 400' -and $m -match '(?i)(application|service principal|appId).{0,80}(not found|does not exist|invalid)') { $hint = ' | Hint: the policy targets an app that does not exist in this tenant yet (for example an Intune or Windows 365 app that was never used). Open that service once in the tenant, or remove the app from the policy, then deploy again.' }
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
        if (-not $Top -and $k -eq 'id' -and $ParentKey -notin 'authenticationStrength' -and "$v" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { continue }
        if ($null -eq $v) { continue }
        if ($ParentKey -eq 'omaSettings' -and $k -in 'isEncrypted', 'secretReferenceValueId', 'isReadOnly') { continue }   # read-only properties Intune refuses on create
        $h[$k] = ConvertTo-AsoCleanBody $v $false $k
    }
    $h
}

function ConvertTo-AsoFlatMap($Node, [string]$Path = '', [hashtable]$Map = $null) {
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
    $uri = $Type.List
    if ($Type.ListProp) { $r = Invoke-AsoGraph -Tenant $Tenant -Uri $uri -Beta:$beta; return @($r.$($Type.ListProp)) }
    $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri $uri -Beta:$beta)
    if ($Type.Settings -and -not $NoSettings) { foreach ($i in $items) { $i | Add-Member -NotePropertyName settings -NotePropertyValue @(Invoke-AsoGraph -Tenant $Tenant -Uri "$($Type.List)/$($i.id)/settings" -Beta:$beta) -Force } }
    $items
}

function Export-AsoTenantSnapshot {
    <#
      Mode 'Portable' = golden config for other tenants. Mode 'Backup' = exact same-tenant restore point (keeps references).
      Types: ids from Get-AsoCloneTypes (default all). Returns the document (not yet saved).
    #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Types, [ValidateSet('Portable', 'Backup')][string]$Mode = 'Portable', [string]$Name, [scriptblock]$OnProgress)
    $defs = Get-AsoCloneTypes | Where-Object { (-not $Types) -or ($Types -contains $_.Id) } | Sort-Object Order
    $res = New-Object System.Collections.Generic.List[object]; $errors = New-Object System.Collections.Generic.List[string]
    $locNames = @{}
    foreach ($d in $defs) {
        if ($OnProgress) { & $OnProgress "Reading $($d.Title)..." }
        try { $items = @(Get-AsoCloneResources -Tenant $Tenant -Type $d) }
        catch { $sc = Get-AsoStatusCode $_; $errors.Add("$($d.Title): $($_.Exception.Message)"); if ($sc -in 400, 403, 404) { Write-AsoLog "Snapshot: $($d.Title) not readable ($sc)" 'WARN' }; continue }
        if ($d.Id -eq 'NamedLocation') { foreach ($l in $items) { $locNames[[string]$l.id] = [string]$l.displayName } }
        foreach ($it in $items) {
            if (-not $it) { continue }
            $notes = @(); $needs = $false
            if ($d.Id -eq 'ConditionalAccessPolicy' -and $Mode -eq 'Portable') { $t = ConvertTo-AsoPortableCa -Policy $it -LocationNames $locNames; $props = $t.Body; $notes = $t.Notes; $needs = $t.NeedsMapping }
            elseif ($d.Keep) { $props = [ordered]@{}; foreach ($k in $d.Keep) { if ($null -ne $it.$k) { $props[$k] = ConvertTo-AsoCleanBody $it.$k $false } } }
            else { $props = ConvertTo-AsoCleanBody $it; if ($d.Drop -and $Mode -eq 'Portable') { foreach ($k in $d.Drop) { $props.Remove($k) } } }
            $key = if ($d.Kind -eq 'singleton') { $d.Id } else { [string]$it.$($d.Key) }
            $item = [ordered]@{ name = "$($d.Id)/$key"; type = "ALSO.Tenant/$($d.Id)"; key = $key; properties = $props; needsMapping = $needs; notes = $notes }
            if ($Mode -eq 'Backup') { $item.sourceId = [string]$it.id }
            $res.Add([pscustomobject]$item)
        }
    }
    [pscustomobject][ordered]@{
        schema = $script:AsoCloneSchema; mode = $Mode; name = $(if ($Name) { $Name } else { "$($Tenant.DisplayName) $(Get-Date -Format 'yyyy-MM-dd HH:mm')" })
        source = [pscustomobject]@{ tenantId = $Tenant.TenantId; tenantName = $Tenant.DisplayName; domain = $Tenant.DefaultDomain }
        createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); createdBy = [string]$Tenant.SignedInAs
        types = @($defs | ForEach-Object { $_.Id }); errors = @($errors); resources = $res.ToArray()
    }
}

# ---------- storage ----------
function Get-AsoGoldenDir { Get-AsoSubDir 'golden' }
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
    if ($b) { $c = Join-Path $b ((ConvertTo-AsoSlug ([string]$Tenant.DisplayName)) + '-' + [string]$Tenant.TenantId); if (Test-Path -LiteralPath $c) { $dirs += $c } }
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

function Save-AsoGoldenSnapshot($Doc) {
    $f = Join-Path (Get-AsoGoldenDir) ((ConvertTo-AsoSlug $Doc.name) + '.json')
    Save-AsoJson -Object $Doc -Path $f -Depth 30; $f
}
function Get-AsoGoldenSnapshots {
    Get-ChildItem (Get-AsoGoldenDir) -Filter *.json -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | ForEach-Object {
        $d = Read-AsoJson $_.FullName
        if ($d -and $d.schema -eq $script:AsoCloneSchema) { [pscustomobject]@{ Name = $d.name; Source = $d.source.tenantName; Created = ([datetime]$d.createdUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm'); Resources = @($d.resources).Count; Mode = $d.mode; File = $_.FullName } }
    }
}
function Import-AsoSnapshotFile([string]$Path) {
    $d = Read-AsoJson $Path
    if (-not $d -or $d.schema -ne $script:AsoCloneSchema) { throw 'Not an ALSecuro tenant-config document.' }
    if ($d.mode -ne 'Portable') { throw 'Only portable (golden) snapshots can be imported; backups are tied to their tenant.' }
    $dest = Join-Path (Get-AsoGoldenDir) ((ConvertTo-AsoSlug $d.name) + '.json'); Copy-Item $Path $dest -Force; $dest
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
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Snapshot, [scriptblock]$OnProgress)
    $out = New-Object System.Collections.Generic.List[object]
    $locNames = @{}; $cache = @{}
    $typeIds = @($Snapshot.resources | ForEach-Object { ([string]$_.type).Split('/')[-1] } | Select-Object -Unique)
    foreach ($d in (Get-AsoAllCloneTypes | Where-Object { $typeIds -contains $_.Id -and -not $_.Unsupported } | Sort-Object Order)) {
        if ($OnProgress) { & $OnProgress "Comparing $($d.Title) in $($Tenant.DisplayName)..." }
        try { $cache[$d.Id] = @(Get-AsoCloneResources -Tenant $Tenant -Type $d -NoSettings:($Snapshot.mode -eq 'Package' -and -not $Snapshot.compareContent)) }
        catch { foreach ($r in @($Snapshot.resources | Where-Object { $_.type -eq "ALSO.Tenant/$($d.Id)" })) { $out.Add([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $d.Id; Name = $r.key; State = 'Unreadable'; Detail = (Get-AsoReadableReadError $_); Diff = @(); Risk = $d.Risk; Resource = $r; CurrentId = '' }) }; continue }
        if ($d.Id -eq 'NamedLocation') { foreach ($l in $cache[$d.Id]) { $locNames[[string]$l.id] = [string]$l.displayName } }
    }
    foreach ($r in @($Snapshot.resources)) {
        $d = Get-AsoCloneType (([string]$r.type).Split('/')[-1]); if (-not $d) { continue }
        if ($d.Unsupported) { $out.Add([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $d.Id; Name = [string]$r.key; State = 'Unsupported'; Detail = [string]$d.Note; Diff = @(); Risk = 'Info'; Resource = $r; CurrentId = '' }); continue }
        if (-not $cache.ContainsKey($d.Id)) { continue }
        $row = [ordered]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $d.Id; Name = [string]$r.key; State = ''; Detail = ''; Diff = @(); Risk = $d.Risk; Resource = $r; CurrentId = '' }
        if ($d.Id -eq 'EnrollmentConfiguration') { $pb = @{}; foreach ($pp in $r.properties.PSObject.Properties) { $pb[$pp.Name] = $pp.Value }; if (Test-AsoDefaultEnrollmentPage -Name ([string]$r.key) -Body $pb) { $row.State = 'Unsupported'; $row.Detail = 'The tenant''s built-in default Enrollment Status Page always exists and cannot be created. Change it in Intune > Devices > Enrollment > Windows > Enrollment Status Page > Default.'; $out.Add([pscustomobject]$row); continue } }
        if ($r.needsMapping -and $Snapshot.mode -eq 'Portable') { $row.State = 'NeedsMapping'; $row.Detail = (@($r.notes) -join ' '); $out.Add([pscustomobject]$row); continue }
        $current = if ($d.Kind -eq 'singleton') { @($cache[$d.Id])[0] } else { @($cache[$d.Id] | Where-Object { [string]$_.$($d.Key) -eq [string]$r.key }) | Select-Object -First 1 }
        if (-not $current) { $row.State = 'Missing'; $row.Detail = $(if ($d.NoCreate) { 'Not present and cannot be created' } else { 'Will be created' }); $out.Add([pscustomobject]$row); continue }
        $row.CurrentId = [string]$current.id
        if ($Snapshot.mode -eq 'Package' -and (-not $Snapshot.compareContent -or $d.Id -in 'Group', 'AuthenticationContext')) { $row.State = 'InDesiredState'; $row.Detail = 'Already in tenant (matched by name)'; $out.Add([pscustomobject]$row); continue }
        # normalise current to the same shape as the snapshot
        if ($d.Id -eq 'ConditionalAccessPolicy' -and $Snapshot.mode -eq 'Portable') { $cur = (ConvertTo-AsoPortableCa -Policy $current -LocationNames $locNames).Body }
        elseif ($d.Keep) { $cur = [ordered]@{}; foreach ($k in $d.Keep) { if ($null -ne $current.$k) { $cur[$k] = ConvertTo-AsoCleanBody $current.$k $false } } }
        else { $cur = ConvertTo-AsoCleanBody $current; if ($d.Drop -and $Snapshot.mode -eq 'Portable') { foreach ($k in $d.Drop) { $cur.Remove($k) } } }
        $want = ConvertTo-AsoFlatMap $r.properties; $have = ConvertTo-AsoFlatMap $cur
        $diff = New-Object System.Collections.Generic.List[object]
        foreach ($k in ($want.Keys | Sort-Object)) {
            if ($d.Id -eq 'ConditionalAccessPolicy' -and $k -eq 'state') { continue }
            if ($Snapshot.mode -eq 'Package' -and $d.Id -eq 'ConditionalAccessPolicy' -and $k -match '^(conditions\.users\.|conditions\.locations\.|grantControls\.authenticationStrength\.)') { continue }   # tenant-specific ids
            if ($Snapshot.mode -eq 'Package' -and $k -match '(^|\.)(id|createdDateTime|modifiedDateTime|lastModifiedDateTime)$') { continue }
            if ($d.Id -eq 'ConditionalAccessPolicy' -and $Snapshot.mode -eq 'Backup' -and $k -like 'conditions.users.*') { }
            $h = if ($have.ContainsKey($k)) { $have[$k] } else { '(not set)' }
            if ($h -ne $want[$k]) { $diff.Add([pscustomobject]@{ Property = $k; Desired = $want[$k]; Current = $h }) }
        }
        if ($diff.Count) { $row.State = 'Drifted'; $row.Diff = $diff.ToArray(); $row.Detail = "$($diff.Count) difference(s): " + ((@($diff | Select-Object -First 3 | ForEach-Object { $_.Property }) -join ', ')) }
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
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Rows, [Parameter(Mandatory)]$Snapshot, [string[]]$ExcludeGroupIds, [switch]$RestoreOriginalState, [string]$PackageCaState = 'disabled', [switch]$IncludeDrifted, [switch]$WhatIf, [scriptblock]$OnProgress, [hashtable]$StopFlag, [switch]$SkipExclusionGroups)
    $ts = (Get-Date).ToString('yyyyMMdd-HHmmss'); if (-not $script:AsoRunCreated) { $script:AsoRunCreated = New-Object System.Collections.Generic.List[string] }; $createdIds = $script:AsoRunCreated; $idx = 0
    $rp = [ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = $Tenant.TenantId; tenantName = $Tenant.DisplayName; createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); snapshot = $Snapshot.name; whatIf = [bool]$WhatIf; created = @(); updated = @() }
    $results = New-Object System.Collections.Generic.List[object]
    $targetLoc = @{}
    try { foreach ($l in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/namedLocations')) { $targetLoc[[string]$l.displayName] = [string]$l.id } } catch { }
    $isPackage = ($Snapshot.mode -eq 'Package')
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
            if ($OnProgress) { & $OnProgress ("PROGRESS|{0}|{1} {2}/{3}: {4} {5}" -f [int](100 * ($idx - 1) / [math]::Max(1, @($todo).Count)), $(if ($WhatIf) { 'Planning' } else { 'Applying' }), $idx, @($todo).Count, $d.Id, $row.Name) }
            $r = [ordered]@{ Type = $d.Id; Name = $row.Name; Action = ''; Outcome = ''; Detail = ''; Id = [string]$row.CurrentId; TenantId = $Tenant.TenantId }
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
                    # only SETS a required authentication context where the source has one; the target needs Entra ID P2, the same context id and an enabled CA policy with a grant control that requires it
                    $r.Action = 'PIM role settings'; $msgs = New-Object System.Collections.Generic.List[string]; $okN = 0; $badN = 0
                    $info = Get-AsoPimAuthContextInfo -Tenant $Tenant; $want = $body['roles']
                    foreach ($rn in @($want.Keys)) {
                        $cid = [string]$want[$rn]['authContext']; if (-not $cid) { continue }
                        $role = @(Get-AsoPimRoles | Where-Object { $_.name -eq $rn })[0]; if (-not $role) { continue }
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
                if ($body.ContainsKey('omaSettings')) { foreach ($oma in @($body['omaSettings'])) { if ($oma -is [System.Collections.IDictionary]) { foreach ($rk in 'isEncrypted', 'secretReferenceValueId', 'isReadOnly') { if ($oma.Contains($rk)) { $oma.Remove($rk) } } } } }
                $locMsgs = @(); if ($d.Id -eq 'NotificationTemplate' -and $body.ContainsKey('localizedNotificationMessages')) { $locMsgs = @($body['localizedNotificationMessages']); [void]$body.Remove('localizedNotificationMessages') }   # created one by one after the template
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
                    if ($WhatIf) { $r.Outcome = 'WhatIf'; $r.Detail = 'Would create'; if ($targetMap.ContainsKey($d.Id)) { $targetMap[$d.Id][[string]$row.Name] = 'planned-' + [guid]::NewGuid().ToString() } }
                    else {
                        $new = $null; $try = 0
                        while ($true) {
                            $try++
                            try {
                                if ($d.Id -eq 'AuthenticationContext') {
                                    # contexts c1..c99 have fixed ids and cannot be POSTed: they are created with PATCH on their id
                                    $cid = [string]$body['id']; if (-not $cid) { throw 'The authentication context has no id (c1 - c99).' }
                                    $pb = @{ displayName = [string]$body['displayName']; description = [string]$body['description']; isAvailable = $true }
                                    $new = Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "$($d.Create)/$cid" -Body $pb -Write; if (-not $new) { $new = [pscustomobject]@{ id = $cid } }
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
                        $rp.created += [ordered]@{ type = $d.Id; name = $row.Name; id = [string]$new.id; uri = $d.Create; beta = $useBeta }; if ($d.Id -in 'Group', 'NamedLocation', 'AuthenticationContext') { $createdIds.Add([string]$new.id) }
                        if ($d.Id -eq 'NotificationTemplate' -and $locMsgs.Count) {
                            $locFail = @()
                            foreach ($lm in $locMsgs) {
                                $lb = [ordered]@{}; foreach ($k in 'locale', 'subject', 'messageTemplate', 'isDefault') { if ($lm -is [System.Collections.IDictionary]) { if ($lm.Contains($k)) { $lb[$k] = $lm[$k] } } elseif ($null -ne $lm.$k) { $lb[$k] = $lm.$k } }
                                try { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "$($d.Create)/$($new.id)/localizedNotificationMessages" -Body $lb -Write -Beta:$useBeta) } catch { $locFail += "$($lb['locale']): $(Get-AsoErrText $_)" }
                            }
                            if ($locFail.Count) { $r.Detail = "Template created, but $($locFail.Count) language text(s) failed: $($locFail -join ' | ')" }
                        }
                        if ($d.Id -eq 'NamedLocation') { $targetLoc[[string]$row.Name] = [string]$new.id }
                        if ($targetMap.ContainsKey($d.Id)) { $targetMap[$d.Id][[string]$row.Name] = [string]$new.id }
                        $r.Id = [string]$new.id; $r.Outcome = 'Created'; $r.Detail = $(if ($d.Id -eq 'ConditionalAccessPolicy' -and $isPackage) { "Created, state: $PackageCaState (review, pilot, then enable)" } elseif ($d.Id -eq 'ConditionalAccessPolicy' -and -not $RestoreOriginalState) { 'Created in REPORT-ONLY mode' } elseif ($d.Id -like 'Intune*' -or $d.Id -like 'AppProtection*') { 'Created without assignments' } else { 'Created' })
                    }
                } else {
                    $cur = if ($d.Id -eq 'PimRoleSettings') { $null } elseif ($d.Kind -eq 'singleton') { Invoke-AsoGraph -Tenant $Tenant -Uri ([string]$d.List).Replace('{tenantId}', [string]$Tenant.TenantId) -Beta:([bool]$d.Beta) } elseif ($d.UpdatePath) { Invoke-AsoGraph -Tenant $Tenant -Uri "$($d.UpdatePath)/$($row.CurrentId)" -Beta:([bool]$d.Beta) } else { Invoke-AsoGraph -Tenant $Tenant -Uri "$($d.List)/$($row.CurrentId)" -Beta:([bool]$d.Beta) }
                    if ($d.Id -eq 'ConditionalAccessPolicy') { $body.Remove('state'); if ($Snapshot.mode -eq 'Portable') { Merge-AsoCaTenantRefs -Body $body -Current $cur } }
                    $path = if ($d.UpdatePath) { "$($d.UpdatePath)/$($row.CurrentId)" } elseif ($d.Kind -eq 'singleton') { ([string]$d.List).Replace('{tenantId}', [string]$Tenant.TenantId) } else { "$($d.List)/$($row.CurrentId)" }
                    if ($d.Id -eq 'AuthMethodConfig' -and -not $body.Contains('@odata.type') -and $cur.'@odata.type') { $body['@odata.type'] = $cur.'@odata.type' }
                    $r.Action = "$($d.Update) $path"
                    if ($WhatIf) { $r.Outcome = 'WhatIf'; $r.Detail = "Would update $($row.Diff.Count) propert$(if ($row.Diff.Count -eq 1) { 'y' } else { 'ies' })" }
                    else {
                        $prior = ConvertTo-AsoCleanBody $cur
                        if ($d.Settings -and $null -eq $prior['settings']) { $prior['settings'] = ConvertTo-AsoCleanBody @(Invoke-AsoGraph -Tenant $Tenant -Uri "$($d.List)/$($row.CurrentId)/settings") $false }
                        $rp.updated += [ordered]@{ type = $d.Id; name = $row.Name; id = $row.CurrentId; method = $d.Update; path = $path; prior = $prior; beta = [bool]$d.Beta }
                        [void](Invoke-AsoGraph -Tenant $Tenant -Method $d.Update -Uri $path -Body $body -Write -Beta:([bool]$d.Beta))
                        $r.Outcome = 'Updated'; $r.Detail = "Updated $($row.Diff.Count) propert$(if ($row.Diff.Count -eq 1) { 'y' } else { 'ies' })"
                    }
                }
            } catch {
                if ($d.Id -eq 'NamedLocation' -and [string]$row.Name -like '*Compliant Network*') { $r.Outcome = 'Skipped'; $r.Detail = 'The "All Compliant Network locations" location only exists when Global Secure Access is enabled in the tenant (Entra > Global Secure Access). Policies that use it are not created until then.'; Write-AsoLog "Compliant network location skipped for $($Tenant.DisplayName): $($_.Exception.Message)" 'WARN' }
                else { $r.Outcome = 'Failed'; $r.Detail = Get-AsoErrText $_; Write-AsoLog "Clone apply $($d.Id)/$($row.Name) failed: $($_.Exception.Message)" 'ERROR' }
            }
            $results.Add([pscustomobject]$r)
        }
    } finally {
        if (-not $WhatIf -and ($rp.created.Count -or $rp.updated.Count)) {
            $rpFile = Join-Path (Get-AsoBackupDir $Tenant) "restorepoint-$ts.json"
            Save-AsoJson -Object $rp -Path $rpFile -Depth 40; Write-AsoLog "Restore point saved: $rpFile"
            $results | Add-Member -NotePropertyName RestorePoint -NotePropertyValue $rpFile -Force -ErrorAction SilentlyContinue
        }
    }
    $results.ToArray()
}

function Remove-AsoUserFromRestrictedUnits {
    <# A user that is a member of a RESTRICTED MANAGEMENT administrative unit (RMAU) cannot be deleted until it is taken out of that unit (Entra blocks it).
       Removes the membership first and returns a message for the result row ('' when no restricted unit is involved). With -WhatIf only reports what would happen. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$UserId, [switch]$WhatIf)
    $units = @(); $script:AsoRmauRemoved = @()   # ids of the units the user was taken out of (saved in the restore point, Undo puts the user back)
    try { $units = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/users/$UserId/memberOf/microsoft.graph.administrativeUnit?`$select=id,displayName,isMemberManagementRestricted" -Beta) } catch { return '' }
    $names = @()
    foreach ($au in @($units | Where-Object { $_ -and $_.isMemberManagementRestricted })) {
        if ($WhatIf) { $names += [string]$au.displayName; continue }
        try { [void](Invoke-AsoGraph -Tenant $Tenant -Method DELETE -Uri "/directory/administrativeUnits/$($au.id)/members/$UserId/`$ref" -Write -Beta); $names += [string]$au.displayName; $script:AsoRmauRemoved += [ordered]@{ id = [string]$au.id; name = [string]$au.displayName } }
        catch { throw "The account is a member of the restricted management administrative unit '$($au.displayName)' and could not be removed from it first: $(Get-AsoErrText $_). Remove it from that unit in Entra (needs Privileged Role Administrator or an administrator scoped to the unit), then run this again." }
    }
    if (-not $names.Count) { return '' }
    if ($WhatIf) { "Would be removed from restricted management administrative unit(s) first: $($names -join ', ')." } else { "Removed from restricted management administrative unit(s) first: $($names -join ', ')." }
}

function Get-AsoRestorePoints($Tenant) {
    Get-ChildItem (Get-AsoBackupDir $Tenant) -Filter 'restorepoint-*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | ForEach-Object {
        $d = Read-AsoJson $_.FullName
        $items = @(@($d.created | ForEach-Object { "Created: $($_.type) $($_.name)" }) + @($d.updated | ForEach-Object { "Changed: $($_.type) $($_.name)" }) + @($d.deleted | ForEach-Object { "Deleted: $($_.type) $($_.name)" }))
        [pscustomobject]@{ File = $_.FullName; Name = $_.Name; CreatedUtc = ([datetime]$d.createdUtc).ToUniversalTime().ToString('o'); Created = ([datetime]$d.createdUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm'); Snapshot = [string]$d.snapshot; Created_n = @($d.created).Count; Updated_n = @($d.updated).Count; Deleted_n = @($d.deleted).Count; Undone = [bool]$d.undoneUtc; Items = $items; Types = @(@($d.created) + @($d.updated) + @($d.deleted) | ForEach-Object { [string]$_.type } | Where-Object { $_ } | Select-Object -Unique) }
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
    $script:AsoRpDirty = $false
    # newest change first: when several settings changed the same object (e.g. Application policies), the oldest saved value is written last and wins
    $updatedRev = @($rp.updated | Where-Object { $_ }); [array]::Reverse($updatedRev)
    foreach ($u in $updatedRev) {
        $o = [ordered]@{ Action = 'Revert'; Type = $u.type; Name = $u.name; Outcome = ''; Detail = '' }
        try {
            if (& $isDone $u) { $o.Outcome = 'Skipped'; $o.Detail = 'Already undone earlier.' }
            elseif ($WhatIf) { $o.Outcome = 'WhatIf' } else {
                $body = $u.prior | ConvertTo-Json -Depth 40 | ConvertFrom-Json -AsHashtable
                [void](Invoke-AsoGraph -Tenant $Tenant -Method $u.method -Uri $u.path -Body $body -Write -Beta:([bool]$u.beta)); $o.Outcome = 'Reverted'; & $markDone $u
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
            elseif ($WhatIf) { $o.Outcome = 'WhatIf'; if ([string]$c.uri -eq '/users') { $o.Detail = Remove-AsoUserFromRestrictedUnits -Tenant $Tenant -UserId ([string]$c.id) -WhatIf } } else {
                $pre = ''; if ([string]$c.uri -eq '/users') { $pre = Remove-AsoUserFromRestrictedUnits -Tenant $Tenant -UserId ([string]$c.id) }
                try { [void](Invoke-AsoGraph -Tenant $Tenant -Method DELETE -Uri "$($c.uri)/$($c.id)" -Write -Beta:([bool]$c.beta)); $o.Outcome = 'Deleted'; if ($pre) { $o.Detail = $pre }; & $markDone $c }
                catch {
                    $em = [string]$_.Exception.Message
                    if ((Get-AsoStatusCode $_) -eq 404) { $o.Outcome = 'AlreadyGone'; & $markDone $c }
                    elseif ($em -match 'Deletion of .{0,3}Compliant Network.{0,3} named location is not allowed') { $o.Outcome = 'Skipped'; $o.Detail = 'The built-in "All Compliant Network locations" cannot be deleted (it belongs to Global Secure Access). It was left in place.' }
                    elseif ($em -match 'cannot be deleted because it is referenced') { $o.Outcome = 'Skipped'; $o.Detail = 'Still used by other policies, so it was left in place.' }
                    else { throw }
                }
            }
        } catch { $o.Outcome = 'Failed'; $o.Detail = Get-AsoErrText $_ }
        $out.Add([pscustomobject]$o)
    }
    foreach ($dl in @($rp.deleted | Where-Object { $_ })) {
        $o = [ordered]@{ Action = 'Restore deleted'; Type = $dl.type; Name = $dl.name; Outcome = ''; Detail = '' }
        try {
            if (& $isDone $dl) { $o.Outcome = 'Skipped'; $o.Detail = 'Already restored earlier.' }
            elseif ($WhatIf) { $o.Outcome = 'WhatIf' }
            elseif ([string]$dl.restore -eq 'none') { $o.Outcome = 'Skipped'; $o.Detail = 'This kind of object cannot be restored by Undo (only recreated by hand).' }
            elseif ([string]$dl.restore -eq 'bin') {
                [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/directory/deletedItems/$($dl.id)/restore" -Body @{} -Write); $o.Outcome = 'Created'; $o.Detail = 'Restored from the Entra recycle bin (kept for 30 days)'; & $markDone $dl
                foreach ($au in @($dl.units | Where-Object { $_ -and $_.id })) {
                    try { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/directory/administrativeUnits/$($au.id)/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($dl.id)" } -Write -Beta); $o.Detail += "; added back to the restricted administrative unit '$($au.name)'" }
                    catch { $o.Detail += "; could NOT be added back to the restricted administrative unit '$($au.name)': $(Get-AsoErrText $_)" }
                }
            } else {
                $body = $dl.body | ConvertTo-Json -Depth 40 | ConvertFrom-Json -AsHashtable
                [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri ([string]$dl.create) -Body $body -Write -Beta:([bool]$dl.beta)); $o.Outcome = 'Created'; $o.Detail = 'Recreated from the saved copy (new object id; assignments and members are not restored)'; & $markDone $dl
            }
        } catch { $o.Outcome = 'Failed'; $o.Detail = Get-AsoErrText $_ }
        $out.Add([pscustomobject]$o)
    }
    if (-not $WhatIf) {
        if (@($out | Where-Object Outcome -eq 'Failed').Count -eq 0) { $rp | Add-Member -NotePropertyName undoneUtc -NotePropertyValue (Get-Date).ToUniversalTime().ToString('o') -Force; $script:AsoRpDirty = $true }
        if ($script:AsoRpDirty) { Save-AsoJson -Object $rp -Path $RestorePointFile -Depth 40 }
    }
    $out.ToArray()
}

# ---------- backups ----------
function Get-AsoBackups {
    param([Parameter(Mandatory)]$Tenant)
    Get-AsoBackupFileList $Tenant | ForEach-Object {
        $d = Read-AsoJson $_.FullName
        [pscustomobject]@{ File = $_.FullName; Created = ([datetime]$d.createdUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm'); Resources = @($d.resources).Count; SizeKB = [int]($_.Length / 1KB); Types = (@($d.types) -join ', ') }
    }
}

function New-AsoTenantBackup {
    <# Exact (non-portable) snapshot of the tenant configuration. Read-only against the tenant. Keeps the newest -Keep backups. #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Types, [int]$Keep = 30, [scriptblock]$OnProgress)
    $doc = Export-AsoTenantSnapshot -Tenant $Tenant -Types $Types -Mode Backup -Name "Backup $($Tenant.DisplayName)" -OnProgress $OnProgress
    $bdir = Get-AsoBackupFilesDir $Tenant; $f = Join-Path $bdir ("backup-{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
    Save-AsoJson -Object $doc -Path $f -Depth 40
    $all = @(Get-ChildItem -LiteralPath $bdir -Filter 'backup-*.json' | Sort-Object LastWriteTime -Descending)
    if ($all.Count -gt $Keep) { $all | Select-Object -Skip $Keep | Remove-Item -Force }
    Write-AsoLog "Backup saved for $($Tenant.DisplayName): $($doc.resources.Count) resources"
    [pscustomobject]@{ File = $f; Resources = @($doc.resources).Count; Errors = @($doc.errors) }
}

function Compare-AsoBackupWithLive {
    param([Parameter(Mandatory)]$Tenant, [string]$BackupFile, [scriptblock]$OnProgress)
    if (-not $BackupFile) { $BackupFile = (Get-AsoBackups -Tenant $Tenant | Select-Object -First 1).File }
    if (-not $BackupFile) { throw 'No backup exists for this customer yet.' }
    $snap = Read-AsoJson $BackupFile
    $rows = Test-AsoTenantAgainstSnapshot -Tenant $Tenant -Snapshot $snap -OnProgress $OnProgress
    [void](Save-AsoCloneStateResult -Tenant $Tenant -Rows $rows -Kind 'Backup' -Name 'last backup')
    ,@($rows)
}
