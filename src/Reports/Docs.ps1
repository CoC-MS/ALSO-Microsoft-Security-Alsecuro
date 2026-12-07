# Configuration documentation at SETTING level (in the spirit of IntuneManagement's documentation): every Conditional Access policy, Intune / Defender (endpoint security)
# policy, tenant-wide setting and - for customers with Azure - the Azure settings, as a Word file (.docx, built natively, no Office needed) and a print-ready page (Save as PDF).

function ConvertTo-AsoXmlText([string]$s) { $s = [regex]::Replace([string]$s, '[\x00-\x08\x0B\x0C\x0E-\x1F]', ''); [Security.SecurityElement]::Escape($s) }

function Get-AsoDocHuman([string]$n) {
    if (-not $n) { return '' }
    $x = ($n -creplace '([a-z0-9])([A-Z])', '$1 $2') -replace '[_\.]+', ' ' -replace '\s+', ' '
    $x = $x.Trim(); if ($x.Length) { $x.Substring(0, 1).ToUpper() + $x.Substring(1) } else { $x }
}

function Get-AsoDocValue($v) {
    if ($null -eq $v) { return '' }
    if ($v -is [bool]) { return $(if ($v) { 'Yes' } else { 'No' }) }
    if ($v -is [System.Collections.IDictionary]) { return (($v.Keys | ForEach-Object { "$(Get-AsoDocHuman $_): $(Get-AsoDocValue $v[$_])" }) -join '; ') }
    if ($v -is [array] -or ($v -is [System.Collections.IEnumerable] -and $v -isnot [string])) { return ((@($v) | ForEach-Object { Get-AsoDocValue $_ }) -join ', ') }
    if ($v -is [pscustomobject]) { return (($v.PSObject.Properties | Where-Object { $null -ne $_.Value -and $_.Name -notlike '@odata*' } | ForEach-Object { "$(Get-AsoDocHuman $_.Name): $(Get-AsoDocValue $_.Value)" }) -join '; ') }
    [string]$v
}

function ConvertTo-AsoDocFlatRows($Obj, [string]$Prefix = '', [int]$Depth = 0, $Skip = @()) {
    # flattens a policy object into @(name, value) rows with readable names
    $rows = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Obj -or $Depth -gt 5) { return @() }
    $props = if ($Obj -is [System.Collections.IDictionary]) { $Obj.Keys | ForEach-Object { [pscustomobject]@{ Name = $_; Value = $Obj[$_] } } } else { $Obj.PSObject.Properties }
    foreach ($p in $props) {
        $n = [string]$p.Name; $v = $p.Value
        if ($n -like '*@odata*' -or $n -in $Skip -or $null -eq $v -or ($v -is [string] -and $v -eq '')) { continue }
        $label = $(if ($Prefix) { "$Prefix > " } else { '' }) + (Get-AsoDocHuman $n)
        if ($v -is [pscustomobject] -or $v -is [System.Collections.IDictionary]) { foreach ($r in (ConvertTo-AsoDocFlatRows $v $label ($Depth + 1) $Skip)) { $rows.Add($r) } }
        elseif ($v -is [array] -and @($v).Count -and ($v[0] -is [pscustomobject] -or $v[0] -is [System.Collections.IDictionary])) { $i = 0; foreach ($e in $v) { $i++; foreach ($r in (ConvertTo-AsoDocFlatRows $e "$label #$i" ($Depth + 1) $Skip)) { $rows.Add($r) } } }
        else { $val = Get-AsoDocValue $v; if ($val -ne '') { $isXmlFile = (Get-AsoDocHuman $n) -ieq 'File contents' -and $val -match '^\s*(<\?xml|<plist)'; $rows.Add(@($label, $(if ($val.Length -gt 600 -and -not $isXmlFile) { $val.Substring(0, 600) + '...' } else { $val }))) } }
    }
    $rows.ToArray()
}

# ---------- name resolution ----------
function New-AsoDocLookup($Tenant) {
    $L = @{ Dir = @{}; Roles = @{}; Locs = @{}; Apps = @{}; Filters = @{}; Defs = @{}; DefFetched = 0 }
    try { foreach ($rt in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/directoryRoleTemplates?$select=id,displayName')) { $L.Roles[[string]$rt.id] = [string]$rt.displayName } } catch { }
    try { foreach ($loc in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/namedLocations')) { $L.Locs[[string]$loc.id] = [string]$loc.displayName } } catch { }
    try { foreach ($f in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/assignmentFilters?$select=id,displayName' -Beta)) { $L.Filters[[string]$f.id] = [string]$f.displayName } } catch { }
    try { foreach ($f in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/authenticationStrength/policies?$select=id,displayName')) { $L.Locs[[string]$f.id] = [string]$f.displayName } } catch { }
    try { foreach ($f in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identityGovernance/termsOfUse/agreements?$select=id,displayName')) { $L.Locs[[string]$f.id] = [string]$f.displayName } } catch { }
    $L
}
function Resolve-AsoDocIds($Tenant, $L, [string[]]$Ids) {
    $need = @($Ids | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' -and -not $L.Dir.ContainsKey($_) -and -not $L.Roles.ContainsKey($_) } | Select-Object -Unique)
    if ($need.Count) { $m = Get-AsoDirectoryObjectNames -Tenant $Tenant -Ids $need; foreach ($k in $m.Keys) { $L.Dir[$k] = $(if ($m[$k].Upn) { "$($m[$k].Name) ($($m[$k].Upn))" } else { [string]$m[$k].Name }) } }
}
function Get-AsoDocName($L, [string]$Id) {
    if ($Id -eq 'All') { return 'All' }; if ($Id -eq 'None') { return 'None' }; if ($Id -eq 'GuestsOrExternalUsers') { return 'Guest or external users' }; if ($Id -eq 'AllTrusted') { return 'All trusted locations' }
    if ($L.Dir.ContainsKey($Id)) { return $L.Dir[$Id] }; if ($L.Roles.ContainsKey($Id)) { return $L.Roles[$Id] }; if ($L.Locs.ContainsKey($Id)) { return $L.Locs[$Id] }; if ($L.Apps.ContainsKey($Id)) { return $L.Apps[$Id] }; if ($L.Filters.ContainsKey($Id)) { return $L.Filters[$Id] }
    $Id
}
$script:AsoWellKnownApps = @{ '00000002-0000-0ff1-ce00-000000000000' = 'Office 365 Exchange Online'; '00000003-0000-0ff1-ce00-000000000000' = 'Office 365 SharePoint Online'; '00000003-0000-0000-c000-000000000000' = 'Microsoft Graph'; '797f4846-ba00-4fd7-ba43-dac1f8f63013' = 'Windows Azure Service Management API'; 'd4ebce55-015a-49b5-a083-c84d1797ae8c' = 'Microsoft Intune Enrollment'; '0000000a-0000-0000-c000-000000000000' = 'Microsoft Intune'; 'Office365' = 'Office 365'; 'MicrosoftAdminPortals' = 'Microsoft Admin Portals'; '2793995e-0a7d-40d7-bd35-6968ba142197' = 'My Apps'; 'c44b4083-3bb0-49c1-b47d-974e53cbdf3c' = 'Azure portal'; '1b3c667f-cde3-4090-b60b-3d2abd0117f0' = 'Windows Azure Active Directory'; '29d9ed98-a469-4536-ade2-f981bc1d605e' = 'Microsoft Authentication Broker' }

# ---------- Conditional Access ----------
function Get-AsoCaDocRows($P, $L) {
    $r = New-Object System.Collections.Generic.List[object]; $add = { param($k, $v) $s = if ($v -is [array]) { ($v | Where-Object { $_ }) -join '; ' } else { [string]$v }; if ($s) { $r.Add(@($k, $s)) } }
    $nm = { param($ids) @($ids | Where-Object { $_ } | ForEach-Object { Get-AsoDocName $L ([string]$_) }) }
    & $add 'State' $(switch ([string]$P.state) { 'enabled' { 'On' } 'disabled' { 'Off' } 'enabledForReportingButNotEnforced' { 'Report-only' } default { [string]$P.state } })
    & $add 'Created' ([string]$P.createdDateTime); & $add 'Last modified' ([string]$P.modifiedDateTime)
    $u = $P.conditions.users
    if ($u) {
        & $add 'Users - include' (& $nm @($u.includeUsers)); & $add 'Groups - include' (& $nm @($u.includeGroups)); & $add 'Roles - include' (& $nm @($u.includeRoles))
        if ($u.includeGuestsOrExternalUsers) { & $add 'Guests / external users - include' (Get-AsoDocValue $u.includeGuestsOrExternalUsers) }
        & $add 'Users - exclude' (& $nm @($u.excludeUsers)); & $add 'Groups - exclude' (& $nm @($u.excludeGroups)); & $add 'Roles - exclude' (& $nm @($u.excludeRoles))
        if ($u.excludeGuestsOrExternalUsers) { & $add 'Guests / external users - exclude' (Get-AsoDocValue $u.excludeGuestsOrExternalUsers) }
    }
    $a = $P.conditions.applications
    if ($a) { & $add 'Target resources - include' (& $nm @($a.includeApplications)); & $add 'Target resources - exclude' (& $nm @($a.excludeApplications)); & $add 'User actions' @($a.includeUserActions); & $add 'Authentication context' @($a.includeAuthenticationContextClassReferences) }
    $c = $P.conditions
    & $add 'User risk levels' @($c.userRiskLevels); & $add 'Sign-in risk levels' @($c.signInRiskLevels); & $add 'Insider risk levels' ([string]$c.insiderRiskLevels)
    if ($c.platforms) { & $add 'Device platforms - include' @($c.platforms.includePlatforms); & $add 'Device platforms - exclude' @($c.platforms.excludePlatforms) }
    if ($c.locations) { & $add 'Locations - include' (& $nm @($c.locations.includeLocations)); & $add 'Locations - exclude' (& $nm @($c.locations.excludeLocations)) }
    & $add 'Client apps' @($c.clientAppTypes)
    if ($c.devices -and $c.devices.deviceFilter) { & $add 'Device filter' "$($c.devices.deviceFilter.mode): $($c.devices.deviceFilter.rule)" }
    if ($c.authenticationFlows) { & $add 'Authentication flows' (Get-AsoDocValue $c.authenticationFlows) }
    $g = $P.grantControls
    if ($g) {
        & $add 'Grant - operator' ([string]$g.operator); & $add 'Grant - require' (@($g.builtInControls) | ForEach-Object { Get-AsoDocHuman $_ }); & $add 'Grant - custom controls' @($g.customAuthenticationFactors)
        if ($g.authenticationStrength) { & $add 'Grant - authentication strength' $(if ($g.authenticationStrength.displayName) { [string]$g.authenticationStrength.displayName } else { [string]$g.authenticationStrength.id }) }
        & $add 'Grant - terms of use' (& $nm @($g.termsOfUse))
    }
    $s = $P.sessionControls
    if ($s) {
        if ($s.signInFrequency -and $s.signInFrequency.isEnabled) { & $add 'Session - sign-in frequency' $(if ($s.signInFrequency.type) { "$($s.signInFrequency.value) $($s.signInFrequency.type)" } else { [string]$s.signInFrequency.frequencyInterval }) }
        if ($s.persistentBrowser -and $s.persistentBrowser.isEnabled) { & $add 'Session - persistent browser' ([string]$s.persistentBrowser.mode) }
        if ($s.applicationEnforcedRestrictions -and $s.applicationEnforcedRestrictions.isEnabled) { & $add 'Session - app enforced restrictions' 'On' }
        if ($s.cloudAppSecurity -and $s.cloudAppSecurity.isEnabled) { & $add 'Session - Defender for Cloud Apps' ([string]$s.cloudAppSecurity.cloudAppSecurityType) }
        if ($s.continuousAccessEvaluation) { & $add 'Session - continuous access evaluation' ([string]$s.continuousAccessEvaluation.mode) }
        if ($s.disableResilienceDefaults) { & $add 'Session - resilience defaults disabled' 'Yes' }
    }
    $r.ToArray()
}

# ---------- Intune ----------
function Get-AsoAssignmentText($Assignments, $L) {
    $out = @()
    foreach ($a in @($Assignments)) {
        $t = $a.target; $ty = ([string]$t.'@odata.type') -replace '#microsoft.graph.', ''
        $what = switch ($ty) { 'allDevicesAssignmentTarget' { 'All devices' } 'allLicensedUsersAssignmentTarget' { 'All users' } 'groupAssignmentTarget' { "Group: $(Get-AsoDocName $L ([string]$t.groupId))" } 'exclusionGroupAssignmentTarget' { "EXCLUDE group: $(Get-AsoDocName $L ([string]$t.groupId))" } default { $ty } }
        if ($t.deviceAndAppManagementAssignmentFilterId) { $what += " (filter $($t.deviceAndAppManagementAssignmentFilterType): $(Get-AsoDocName $L ([string]$t.deviceAndAppManagementAssignmentFilterId)))" }
        $out += $what
    }
    if (-not $out.Count) { 'Not assigned' } else { $out -join '; ' }
}

function Get-AsoCatalogRows($Settings, $L, $Tenant) {
    $defs = $L.Defs
    foreach ($s in @($Settings)) { foreach ($d in @($s.settingDefinitions)) { if ($d.id) { $defs[[string]$d.id] = $d } } }
    $rows = New-Object System.Collections.Generic.List[object]
    $getDef = { param($id) if (-not $defs.ContainsKey($id) -and $L.DefFetched -lt 400) { $L.DefFetched++; try { $defs[$id] = Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/configurationSettings/$id" -Beta } catch { $defs[$id] = $null } }; $defs[$id] }
    $walk = $null
    $walk = {
        param($i, [int]$ind)
        if (-not $i) { return }
        $id = [string]$i.settingDefinitionId; $d = & $getDef $id
        $name = if ($d -and $d.displayName) { [string]$d.displayName } else { Get-AsoDocHuman (($id -split '_')[-1]) }
        $pad = ('  ' * $ind)
        $opt = { param($v) $o = if ($d) { @($d.options | Where-Object { $_.itemId -eq $v })[0] } else { $null }; if ($o -and $o.displayName) { [string]$o.displayName } else { [string]$v } }
        $ty = ([string]$i.'@odata.type') -replace '#microsoft.graph.deviceManagementConfiguration', ''
        switch ($ty) {
            'ChoiceSettingInstance' { $rows.Add(@("$pad$name", (& $opt $i.choiceSettingValue.value))); foreach ($c in @($i.choiceSettingValue.children)) { & $walk $c ($ind + 1) } }
            'SimpleSettingInstance' { $v = $i.simpleSettingValue.value; $rows.Add(@("$pad$name", $(if ($i.simpleSettingValue.'@odata.type' -match 'Secret') { '(secret, hidden)' } else { [string]$v }))) }
            'SimpleSettingCollectionInstance' { $rows.Add(@("$pad$name", ((@($i.simpleSettingCollectionValue) | ForEach-Object { [string]$_.value }) -join ', '))) }
            'ChoiceSettingCollectionInstance' { $rows.Add(@("$pad$name", ((@($i.choiceSettingCollectionValue) | ForEach-Object { & $opt $_.value }) -join ', '))); foreach ($v in @($i.choiceSettingCollectionValue)) { foreach ($c in @($v.children)) { & $walk $c ($ind + 1) } } }
            'GroupSettingCollectionInstance' { $rows.Add(@("$pad$name", '')); foreach ($g in @($i.groupSettingCollectionValue)) { foreach ($c in @($g.children)) { & $walk $c ($ind + 1) } } }
            'GroupSettingInstance' { $rows.Add(@("$pad$name", '')); foreach ($c in @($i.groupSettingValue.children)) { & $walk $c ($ind + 1) } }
            default { $rows.Add(@("$pad$name", (Get-AsoDocValue ($i.PSObject.Properties | Where-Object { $_.Name -like '*Value' } | Select-Object -First 1).Value))) }
        }
    }
    foreach ($s in @($Settings)) { & $walk $s.settingInstance 0 }
    $rows.ToArray()
}

$script:AsoGuidRx = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
function Resolve-AsoDocBlocks($Tenant, $L, $Blocks) {
    # Last pass over the whole document: every id that is still a GUID (groups, users, apps, roles, filters, locations ...) is looked up and replaced by its name. Unknown ids stay as they are.
    $skipTable = { param($bl) @($bl.cols | Where-Object { $_ -match 'ID$' }).Count -gt 0 }
    $found = New-Object System.Collections.Generic.HashSet[string]
    $scan = { param($t) foreach ($m in [regex]::Matches([string]$t, $script:AsoGuidRx)) { [void]$found.Add($m.Value.ToLowerInvariant()) } }
    foreach ($bl in $Blocks) {
        switch ($bl.t) { 'p' { & $scan $bl.x } 'kv' { foreach ($r in $bl.rows) { & $scan $r[1] } } 'table' { if (-not (& $skipTable $bl)) { foreach ($r in $bl.rows) { foreach ($c in $r) { & $scan $c } } } } }
    }
    $known = { param($g) $L.Dir.ContainsKey($g) -or $L.Roles.ContainsKey($g) -or $L.Locs.ContainsKey($g) -or $L.Apps.ContainsKey($g) -or $L.Filters.ContainsKey($g) }
    $unknown = @($found | Where-Object { -not (& $known $_) } | Select-Object -First 700)
    if ($unknown.Count) {
        Resolve-AsoDocIds $Tenant $L $unknown
        $apps = @($unknown | Where-Object { -not (& $known $_) } | Select-Object -First 150)
        foreach ($a in $apps) { if ($script:AsoWellKnownApps.ContainsKey($a)) { $L.Apps[$a] = $script:AsoWellKnownApps[$a] } }
        $reqs = @($apps | Where-Object { -not (& $known $_) } | ForEach-Object { @{ id = $_; url = "/servicePrincipals?`$filter=appId eq '$_'&`$select=appId,displayName" } })
        if ($reqs.Count) { try { $res = Invoke-AsoGraphBatch -Tenant $Tenant -Requests $reqs; foreach ($k in $res.Keys) { $v = @($res[$k].value)[0]; if ($v -and $v.displayName) { $L.Apps[$k] = [string]$v.displayName } } } catch { } }
    }
    $fix = { param($t) if ($null -eq $t) { return $t }; [regex]::Replace([string]$t, $script:AsoGuidRx, { param($m) $g = $m.Value.ToLowerInvariant(); $n = Get-AsoDocName $L $g; if ($n -and $n -ne $g) { $n } else { $m.Value } }) }
    foreach ($bl in $Blocks) {
        switch ($bl.t) {
            'p' { $bl.x = & $fix $bl.x }
            'kv' { $bl.rows = @($bl.rows | ForEach-Object { , @($_[0], (& $fix $_[1])) }) }
            'table' { if (-not (& $skipTable $bl)) { $bl.rows = @($bl.rows | ForEach-Object { , @(@($_) | ForEach-Object { & $fix $_ }) }) } }
        }
    }
}

function Get-AsoConfigDocData {
    param([Parameter(Mandatory)]$Tenant, [scriptblock]$OnProgress)
    $say = { param($m) if ($OnProgress) { & $OnProgress $m } }
    $b = New-Object System.Collections.Generic.List[object]; $errors = New-Object System.Collections.Generic.List[string]; $count = 0
    $lic = Get-AsoResult $Tenant.TenantId 'Licensing'; $planTxt = if ($lic -and $lic.Profile) { [string]$lic.Profile.BaseLabel + $(if (@($lic.Profile.Addons).Count) { ' + ' + (@($lic.Profile.Addons) -join ' + ') } else { '' }) } else { 'not detected' }
    $b.Add(@{ t = 'kv'; rows = @(@('Customer', $Tenant.DisplayName), @('Primary domain', $Tenant.DefaultDomain), @('Licence plan', $planTxt), @('Scope', 'Read-only snapshot of the live configuration (setting level)')) })
    $L = New-AsoDocLookup $Tenant

    # --- Tenant-wide settings (Entra, SharePoint, devices, email authentication) ---
    & $say 'Tenant-wide settings...'
    $ts = Get-AsoResult $Tenant.TenantId 'TenantSettings'
    if ($ts) {
        $t = @($ts.Tables | Where-Object { $_.Id -eq 'settings' })[0]
        if ($t) {
            $b.Add(@{ t = 'h1'; x = 'Tenant-wide settings' }); $b.Add(@{ t = 'p'; x = "Read $(([datetime]$ts.GeneratedUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm')). Status compares the setting with the ALSO baseline." })
            foreach ($grp in @($t.Rows | Group-Object Area)) { $b.Add(@{ t = 'h2'; x = [string]$grp.Name }); $b.Add(@{ t = 'table'; cols = @('Setting', 'Current value', 'Baseline', 'Status'); rows = @($grp.Group | ForEach-Object { , @([string]$_.Setting, (Get-AsoDocValue $_.Current), (Get-AsoDocValue $_.Expected), [string]$_.Status) }) }); $count += @($grp.Group).Count }
        }
    }
    $am = Get-AsoResult $Tenant.TenantId 'AuthMethods'
    if ($am) { $pt = @($am.Tables | Where-Object { $_.Id -eq 'policy' })[0]; if ($pt) { $b.Add(@{ t = 'h2'; x = 'Authentication methods policy' }); $b.Add(@{ t = 'table'; cols = @('Method', 'State', 'Included targets', 'Excluded targets'); rows = @($pt.Rows | ForEach-Object { , @([string]$_.Method, [string]$_.State, (Get-AsoDocValue $_.Targets), (Get-AsoDocValue $_.ExcludedGroups)) }) }); $count += @($pt.Rows).Count } }

    # --- Conditional Access ---
    & $say 'Conditional Access...'
    $ca = @(); try { $ca = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/policies') } catch { $errors.Add("Conditional Access: $(Get-AsoErrText $_)") }
    if ($ca.Count) {
        $ids = New-Object System.Collections.Generic.List[string]
        foreach ($p in $ca) { foreach ($x in @($p.conditions.users.includeUsers) + @($p.conditions.users.excludeUsers) + @($p.conditions.users.includeGroups) + @($p.conditions.users.excludeGroups)) { if ($x) { $ids.Add([string]$x) } } }
        Resolve-AsoDocIds $Tenant $L $ids.ToArray()
        $apps = @($ca | ForEach-Object { @($_.conditions.applications.includeApplications) + @($_.conditions.applications.excludeApplications) } | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' } | Select-Object -Unique | Select-Object -First 80)
        foreach ($a in $apps) { if ($script:AsoWellKnownApps.ContainsKey($a)) { $L.Apps[$a] = $script:AsoWellKnownApps[$a] } else { try { $sp = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/servicePrincipals?`$filter=appId eq '$a'&`$select=displayName" -NoPaging)[0]; if ($sp) { $L.Apps[$a] = [string]$sp.displayName } } catch { } } }
        foreach ($k in $script:AsoWellKnownApps.Keys) { if (-not $L.Apps.ContainsKey($k)) { $L.Apps[$k] = $script:AsoWellKnownApps[$k] } }
        $b.Add(@{ t = 'h1'; x = "Conditional Access policies ($($ca.Count))" })
        $b.Add(@{ t = 'table'; cols = @('Policy', 'State', 'Grant', 'Last modified'); rows = @($ca | Sort-Object displayName | ForEach-Object { , @([string]$_.displayName, $(switch ([string]$_.state) { 'enabled' { 'On' } 'disabled' { 'Off' } default { 'Report-only' } }), ((@($_.grantControls.builtInControls) | ForEach-Object { Get-AsoDocHuman $_ }) -join " $($_.grantControls.operator) "), [string]$_.modifiedDateTime) }) })
        foreach ($p in ($ca | Sort-Object displayName)) { $b.Add(@{ t = 'h3'; x = [string]$p.displayName }); $b.Add(@{ t = 'kv'; rows = @(Get-AsoCaDocRows $p $L) }); $count++ }
    }

    # --- Intune / Defender (endpoint security) ---
    $types = @(Get-AsoCloneTypes | Where-Object { $_.Id -in 'IntuneCompliancePolicy', 'IntuneDeviceConfiguration', 'IntuneSettingsCatalog', 'AppProtectionIos', 'AppProtectionAndroid' })
    $titles = @{ IntuneCompliancePolicy = 'Device compliance policies'; IntuneDeviceConfiguration = 'Device configuration profiles'; IntuneSettingsCatalog = 'Settings catalog and endpoint security policies (Defender, firewall, attack surface reduction ...)'; AppProtectionIos = 'App protection policies - iOS/iPadOS'; AppProtectionAndroid = 'App protection policies - Android' }
    $skipProps = 'id', 'createdDateTime', 'lastModifiedDateTime', 'version', 'roleScopeTagIds', 'supportsScopeTags', 'isAssigned', 'deployedAppCount', 'settingCount', 'creationSource', 'templateReference', 'settings', 'assignments', 'displayName', 'name', 'description', 'platforms', 'technologies'
    foreach ($d in $types) {
        & $say "$($d.Title)..."
        $items = @(); try { $items = @(Get-AsoCloneResources -Tenant $Tenant -Type $d -NoSettings) } catch { $errors.Add("$($d.Title): $(Get-AsoErrText $_)"); continue }
        if (-not $items.Count) { continue }
        # assignments for all policies of the type in batches
        $asg = @{}
        try { $asg = Invoke-AsoGraphBatch -Tenant $Tenant -Beta -Requests @($items | ForEach-Object { @{ id = [string]$_.id; url = "$($d.List)/$($_.id)/assignments" } }) } catch { }
        $gids = @($asg.Values | ForEach-Object { @($_.value) } | ForEach-Object { $_.target.groupId } | Where-Object { $_ })
        if ($gids.Count) { Resolve-AsoDocIds $Tenant $L $gids }
        $catalog = @{}
        if ($d.Settings) { try { $catalog = Invoke-AsoGraphBatch -Tenant $Tenant -Beta -Requests @($items | ForEach-Object { @{ id = [string]$_.id; url = "$($d.List)/$($_.id)/settings?`$expand=settingDefinitions" } }) } catch { } }
        $b.Add(@{ t = 'h1'; x = "$($titles[$d.Id]) ($($items.Count))" })
        $b.Add(@{ t = 'table'; cols = @('Policy', 'Platform', 'Assigned to', 'Last modified'); rows = @($items | Sort-Object { [string]$_.$($d.Key) } | ForEach-Object { , @([string]$_.$($d.Key), $(if ($_.platforms) { [string]$_.platforms } else { ([string]$_.'@odata.type' -replace '#microsoft.graph.', '' -replace 'CompliancePolicy|Configuration|ManagedAppProtection', '') }), (Get-AsoAssignmentText $asg[[string]$_.id].value $L), [string]$_.lastModifiedDateTime) }) })
        foreach ($it in ($items | Sort-Object { [string]$_.$($d.Key) })) {
            $name = [string]$it.$($d.Key); $b.Add(@{ t = 'h3'; x = $name }); $count++
            $meta = @(@('Type', ([string]$it.'@odata.type' -replace '#microsoft.graph.', '')), @('Description', [string]$it.description), @('Platform', [string]$it.platforms), @('Technology', [string]$it.technologies), @('Created', [string]$it.createdDateTime), @('Last modified', [string]$it.lastModifiedDateTime), @('Assigned to', (Get-AsoAssignmentText $asg[[string]$it.id].value $L))) | Where-Object { $_[1] }
            $b.Add(@{ t = 'kv'; rows = @($meta) })
            if ($d.Settings) {
                $srows = @(Get-AsoCatalogRows @($catalog[[string]$it.id].value) $L $Tenant)
                if ($srows.Count) { $b.Add(@{ t = 'table'; cols = @('Setting', 'Value'); rows = @($srows | ForEach-Object { , @([string]$_[0], [string]$_[1]) }) }) } else { $b.Add(@{ t = 'p'; x = 'No settings could be read for this policy.' }) }
            } else {
                $srows = @(ConvertTo-AsoDocFlatRows $it '' 0 $skipProps)
                if ($srows.Count) { $b.Add(@{ t = 'table'; cols = @('Setting', 'Value'); rows = @($srows | ForEach-Object { , @([string]$_[0], [string]$_[1]) }) }) }
            }
        }
    }

    # --- Exchange Online / Defender for Office 365, Purview, Defender for Endpoint (from the latest report results; no extra sign-in) ---
    $resTable = { param($R, [string]$TableId, [string[]]$Keys, [string[]]$Heads, [int]$Max = 400)
        $tb = @($R.Tables | Where-Object { $_.Id -eq $TableId })[0]; if (-not $tb -or -not @($tb.Rows).Count) { return $false }
        $b.Add(@{ t = 'table'; cols = $Heads; rows = @(@($tb.Rows) | Select-Object -First $Max | ForEach-Object { $row = $_; , @($Keys | ForEach-Object { [string]$row.$_ }) }) })
        if (@($tb.Rows).Count -gt $Max) { $b.Add(@{ t = 'p'; x = "First $Max of $(@($tb.Rows).Count) rows." }) }
        $true }
    $resIntro = { param($R, [string]$Title, [string]$Missing)
        $b.Add(@{ t = 'h1'; x = $Title })
        if (-not $R) { $b.Add(@{ t = 'p'; x = $Missing }); return $false }
        if ($R.Status -in 'Unavailable', 'Failed' -or -not @($R.Tables).Count) {   # never print "None" for something that could not be read
            $why = ((@($R.Notes) | Select-Object -First 2) -join ' '); $b.Add(@{ t = 'p'; x = "Could not be read$(if ($R.Status -eq 'Failed') { ' (the last run failed)' }): $(if ($why) { $why } else { 'run the report again.' })" }); return $false }
        $b.Add(@{ t = 'p'; x = "From the report of $(([datetime]$R.GeneratedUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm'))." }); $true }
    & $say 'Exchange Online and Defender for Office 365...'
    $exR = Get-AsoResult $Tenant.TenantId 'Exchange'
    if (& $resIntro $exR 'Exchange Online and Defender for Office 365' 'Run the "Exchange Online & Defender for Office 365" report (needs the Purview / Exchange sign-in) to include this section.') {
        $b.Add(@{ t = 'h2'; x = 'E-mail protection (anti-spam, anti-phishing, anti-malware, Safe Links, Safe Attachments)' }); [void](& $resTable $exR 'mdo' @('Area', 'Setting', 'Current', 'Recommended', 'Status') @('Area', 'Setting', 'Current value', 'ALSO recommendation', 'Status'))
        $b.Add(@{ t = 'h2'; x = 'Mail flow rules, connectors and remote domains' }); if (-not (& $resTable $exR 'mailflow' @('Kind', 'Name', 'State', 'Detail') @('Kind', 'Name', 'State', 'Detail'))) { $b.Add(@{ t = 'p'; x = 'None.' }) }
        $b.Add(@{ t = 'h2'; x = 'DKIM' }); [void](& $resTable $exR 'dkim' @('Domain', 'Dkim', 'Selector1') @('Domain', 'DKIM', 'Selector 1 CNAME'))
        $b.Add(@{ t = 'h2'; x = 'Forwarding' }); if (-not (& $resTable $exR 'forwarding' @('Mailbox', 'Source', 'Rule', 'ForwardsTo', 'External') @('Mailbox', 'Source', 'Inbox rule', 'Forwards to', 'Where'))) { $b.Add(@{ t = 'p'; x = 'No mailbox or inbox rule forwards e-mail.' }) }
        $count++
    }
    & $say 'Purview...'
    $pvR = Get-AsoResult $Tenant.TenantId 'Purview'
    if (& $resIntro $pvR 'Microsoft Purview' 'Run the "Purview" report (needs the Purview sign-in) to include this section.') {
        [void](& $resTable $pvR 'purviewsummary' @('Area', 'State') @('Area', 'State'))
        $b.Add(@{ t = 'h2'; x = 'Sensitivity labels' }); if (-not (& $resTable $pvR 'labels' @('Label', 'Scope', 'Encryption', 'Published') @('Label', 'Applies to', 'Encrypts', 'Published'))) { $b.Add(@{ t = 'p'; x = 'None.' }) }
        $b.Add(@{ t = 'h2'; x = 'Label policies' }); if (-not (& $resTable $pvR 'labelpolicies' @('Policy', 'Labels', 'Users', 'Mandatory', 'DefaultLabel') @('Policy', 'Labels', 'Users', 'Mandatory', 'Default label'))) { $b.Add(@{ t = 'p'; x = 'None.' }) }
        $b.Add(@{ t = 'h2'; x = 'Data loss prevention' }); if (-not (& $resTable $pvR 'dlp' @('Policy', 'Mode', 'Exchange', 'SharePoint', 'OneDrive', 'Teams', 'Devices') @('Policy', 'Mode', 'Exchange', 'SharePoint', 'OneDrive', 'Teams', 'Devices'))) { $b.Add(@{ t = 'p'; x = 'None.' }) }
        $b.Add(@{ t = 'h2'; x = 'Retention' }); if (-not (& $resTable $pvR 'retention' @('Policy', 'Duration', 'Action', 'Exchange', 'SharePoint', 'OneDrive', 'Teams') @('Policy', 'Keep for', 'Then', 'Exchange', 'SharePoint', 'OneDrive', 'Teams'))) { $b.Add(@{ t = 'p'; x = 'None.' }) }
        $count++
    }
    $mdR = Get-AsoResult $Tenant.TenantId 'Defender'
    if ($mdR -and $mdR.Status -ne 'Unavailable' -and @($mdR.Tables | Where-Object { $_.Id -eq 'indicators' }).Count) {
        $b.Add(@{ t = 'h1'; x = 'Defender for Endpoint custom indicators' })
        if (-not (& $resTable $mdR 'indicators' @('Type', 'Value', 'Action', 'Severity', 'Title', 'Expires') @('Type', 'Value', 'Action', 'Severity', 'Title', 'Expires') 2000)) { $b.Add(@{ t = 'p'; x = 'No custom indicators.' }) }
        $count++
    }

    # --- Azure: subscriptions, Defender for Cloud and the result of every baseline control (47 controls) ---
    $azc = Get-AsoCustomer $Tenant.TenantId
    $azDir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $auditF = Get-ChildItem $azDir -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $azDoc = if ($auditF) { try { Read-AsoJson $auditF.FullName } catch { $null } } else { $null }
    $az = Get-AsoResult $Tenant.TenantId 'AzureBaseline'
    $b.Add(@{ t = 'h1'; x = 'Azure' })
    if (-not $azDoc -and -not $az) {
        $b.Add(@{ t = 'p'; x = $(if ($azc.AzureMessage) { [string]$azc.AzureMessage } elseif ($null -ne $azc.AzureSubCount -and [int]$azc.AzureSubCount -eq 0) { 'No Azure subscriptions were found for this customer, so there is no Azure configuration to document.' } else { 'Azure has not been checked for this customer yet. Run an assessment (customers with Azure subscriptions get the full Azure baseline automatically).' }) })
    }
    else {
        $k = @{}; if ($az) { foreach ($x in @($az.Kpis)) { $k[[string]$x.Key] = $x.Value } }
        $azRows = @(); if ($azDoc) { $azRows = @($azDoc.Results | Where-Object { $_ }) }
        $sumRows = @(@('Compliance score', $(if ($null -ne $k['score']) { "$($k['score']) %" } else { 'n/a' })), @('Compliant checks', [string]$k['compliantCount']), @('Non-compliant findings', [string]$k['nonCompliant']), @('Source', $(if ($auditF) { "Azure security baseline audit, $($auditF.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))" } else { 'Azure security checks (basic assessment)' })))
        $b.Add(@{ t = 'h2'; x = 'Overview' }); $b.Add(@{ t = 'kv'; rows = $sumRows })
        if ($azDoc -and $azDoc.Metadata -and @($azDoc.Metadata.Subscriptions).Count) {
            $b.Add(@{ t = 'h2'; x = 'Subscriptions' }); $b.Add(@{ t = 'table'; cols = @('Subscription', 'Subscription ID'); rows = @($azDoc.Metadata.Subscriptions | ForEach-Object { , @([string]$(if ($_.Name) { $_.Name } else { $_.DisplayName }), [string]$(if ($_.Id) { $_.Id } else { $_.SubscriptionId })) }) })
        }
        $mdc = @(); if ($azDoc) { $mdc = @($azDoc.DefenderForCloud | Where-Object { $_ }) }
        if ($mdc.Count) {
            $b.Add(@{ t = 'h2'; x = 'Microsoft Defender for Cloud' })
            $b.Add(@{ t = 'table'; cols = @('Subscription', 'Status', 'Plans / tier', 'Secure score', 'Open recommendations', 'High', 'Active alerts'); rows = @($mdc | ForEach-Object { , @([string]$_.SubscriptionName, [string]$_.Status, [string]$_.Tier, $(if ($_.SecureScore -and $_.SecureScore.Available) { "$($_.SecureScore.Percentage) %" } else { 'n/a' }), [string]$_.RecommendationSummary.Unhealthy, [string]$_.RecommendationSummary.High, [string]$_.AlertSummary.Active) }) })
            $recs = @(); foreach ($m in $mdc) { foreach ($r in @($m.Recommendations)) { $recs += , @([string]$m.SubscriptionName, [string]$r.Recommendation, [string]$r.Severity, [string]$r.UnhealthyResources) } }
            if ($recs.Count) { $b.Add(@{ t = 'h3'; x = 'Open recommendations' }); $b.Add(@{ t = 'table'; cols = @('Subscription', 'Recommendation', 'Severity', 'Unhealthy resources'); rows = @($recs | Select-Object -First 150) }) }
        }
        if ($azRows.Count) {
            $b.Add(@{ t = 'h2'; x = 'Baseline controls by area (current configuration)' })
            foreach ($grp in @($azRows | Group-Object Area)) {
                $b.Add(@{ t = 'h3'; x = [string]$grp.Name })
                $b.Add(@{ t = 'table'; cols = @('Control', 'Check', 'Status', 'Severity', 'Subscription', 'Resource', 'Current value', 'Expected'); rows = @($grp.Group | ForEach-Object { , @([string]$_.ControlId, [string]$_.ControlName, [string]$_.Status, [string]$_.Severity, [string]$_.SubscriptionName, [string]$_.ResourceName, (Get-AsoDocValue $_.CurrentValue), (Get-AsoDocValue $_.ExpectedValue)) }) }); $count += @($grp.Group).Count
            }
            $fail = @($azRows | Where-Object { $_.Status -eq 'NonCompliant' } | Group-Object ControlId)
            if ($fail.Count) { $b.Add(@{ t = 'h2'; x = 'Failing controls and how to fix them' }); $b.Add(@{ t = 'table'; cols = @('Control', 'Check', 'Severity', 'Resources', 'How to fix'); rows = @($fail | ForEach-Object { $f0 = $_.Group[0]; , @([string]$_.Name, [string]$f0.ControlName, [string]$f0.Severity, [string]$_.Count, [string]$f0.RemediationHint) }) }) }
        }
        elseif ($az) {
            $ft = @($az.Tables | Where-Object { $_.Id -eq 'findings' })[0]
            if ($ft) { foreach ($grp in @($ft.Rows | Group-Object Area)) { $b.Add(@{ t = 'h2'; x = [string]$grp.Name }); $b.Add(@{ t = 'table'; cols = @('Check', 'Status', 'Severity', 'Subscription', 'Resource', 'Current value', 'Expected'); rows = @($grp.Group | ForEach-Object { , @([string]$_.ControlName, [string]$_.Status, [string]$_.Severity, [string]$_.SubscriptionName, [string]$_.ResourceName, (Get-AsoDocValue $_.CurrentValue), (Get-AsoDocValue $_.ExpectedValue)) }) }); $count += @($grp.Group).Count } }
        }
    }
    if ($errors.Count) { $b.Add(@{ t = 'h1'; x = 'Not readable' }); foreach ($e in $errors) { $b.Add(@{ t = 'p'; x = $e }) } }
    & $say 'Resolving names...'; try { Resolve-AsoDocBlocks $Tenant $L $b } catch { Write-AsoLog "Documentation name resolution: $($_.Exception.Message)" 'WARN' }
    $now = Get-Date; $tz = [TimeZoneInfo]::Local
    $meta = @(@('Tenant name', [string]$Tenant.DisplayName), @('Tenant ID', [string]$Tenant.TenantId), @('Generated', ($now.ToString('yyyy-MM-dd HH:mm:ss') + ' (' + $(if ($tz.IsDaylightSavingTime($now)) { $tz.DaylightName } else { $tz.StandardName }) + ', UTC' + $now.ToString('zzz') + ')')), @('Generated (UTC)', $now.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'), @('Created by', 'ALSecuro by ALSO Group (read-only)'))
    [pscustomobject]@{ Title = "Configuration documentation - $($Tenant.DisplayName)"; Blocks = $b.ToArray(); Items = $count; Meta = $meta }
}

# ---------- renderers ----------
function Get-AsoDocBranding {
    $saved = Get-AsoLocalSetting 'documentationBranding'
    $name = if ($saved.name) { [string]$saved.name } else { 'ALSO' }
    $accent = if ([string]$saved.accent -match '^[0-9A-Fa-f]{6}$') { ([string]$saved.accent).ToUpperInvariant() } else { 'FF7731' }
    $footer = if ($saved.footer) { [string]$saved.footer } else { 'ALSO  |  MICROSOFT SECURITY' }
    [pscustomobject]@{ name = $name; accent = $accent; footer = $footer; logo = [string]$saved.logo; template = [string]$saved.template }
}

function Test-AsoDocTemplate([byte[]]$Bytes) {
    if ($Bytes.Length -gt 5MB) { throw 'The template must be no larger than 5 MB.' }
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $memory = [IO.MemoryStream]::new($Bytes, $false)
    try {
        $zip = [IO.Compression.ZipArchive]::new($memory, [IO.Compression.ZipArchiveMode]::Read)
        try {
            $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $total = 0L
            foreach ($entry in $zip.Entries) {
                if (-not $names.Add($entry.FullName) -or $entry.FullName -match '(^/|\\|(^|/)\.\.(/|$))' -or $entry.FullName -match '(?i)(vbaProject|activeX|embeddings|\.bin$)') { throw 'The template contains an unsupported or unsafe package part.' }
                $total += $entry.Length
                if ($total -gt 30MB -or $names.Count -gt 300) { throw 'The template expands beyond the supported size.' }
                if ($entry.FullName -like '*.xml' -or $entry.FullName -like '*.rels') {
                    $reader = [IO.StreamReader]::new($entry.Open()); try { [xml]$rels = $reader.ReadToEnd() } finally { $reader.Dispose() }
                    if (-not $rels -or -not $rels.DocumentElement) { throw "The template contains an empty XML part: $($entry.FullName)" }
                    if ($entry.FullName -like '*.rels') { foreach ($rel in $rels.SelectNodes('//*[local-name()="Relationship"]')) { if ([string]$rel.TargetMode -ieq 'External' -or [string]$rel.Target -match '(^[a-z][a-z0-9+.-]*:|^/|\\)') { throw 'The template contains external or unsupported relationships.' } } }
                }
            }
            foreach ($part in '[Content_Types].xml', 'word/document.xml', 'word/_rels/document.xml.rels', 'word/styles.xml', 'word/settings.xml', 'word/fontTable.xml', 'word/theme/theme1.xml', 'word/media/image1.png', 'word/header1.xml', 'word/_rels/header1.xml.rels', 'word/footer1.xml') { if (-not $zip.GetEntry($part)) { throw "The template is missing $part." } }
            $read = { param($part) $reader = [IO.StreamReader]::new($zip.GetEntry($part).Open()); try { $reader.ReadToEnd() } finally { $reader.Dispose() } }
            $types = & $read '[Content_Types].xml'; $document = & $read 'word/document.xml'; $styles = & $read 'word/styles.xml'; $footerPart = & $read 'word/footer1.xml'
            [xml]$parsedDoc = $document; [xml]$parsedStyles = $styles; [xml]$headerDoc = & $read 'word/header1.xml'; [xml]$docRels = & $read 'word/_rels/document.xml.rels'; [xml]$headerRels = & $read 'word/_rels/header1.xml.rels'
            if ($types -notmatch 'wordprocessingml\.template\.main\+xml' -or $document -notmatch 'DOCPROPERTY\s+Title' -or $document -notmatch 'TOC\s+\\' -or $document -notmatch '<w:sectPr' -or $document -notmatch 'Policies, profiles and configuration' -or $footerPart -notmatch 'ALSO  \|  MICROSOFT SECURITY' -or $styles -notmatch 'w:styleId="ALSOTable"' -or $styles -notmatch 'w:styleId="Heading1"' -or $styles -notmatch 'w:styleId="Heading2"' -or $styles -notmatch 'w:styleId="Heading3"') { throw 'Use a template based on the ALSO documentation template, with its cover, contents and styles intact.' }
            $docNs = [Xml.XmlNamespaceManager]::new($parsedDoc.NameTable); $docNs.AddNamespace('w', 'http://schemas.openxmlformats.org/wordprocessingml/2006/main')
            if (-not $parsedDoc.SelectSingleNode('/w:document/w:body/w:sectPr', $docNs)) { throw 'The template is missing its final document section.' }
            if (@($parsedDoc.SelectNodes('//*[local-name()="instrText"]') | Where-Object { $_.InnerText -match '^\s*DATE\b' }).Count) { throw 'The template has an unsupported updating date field.' }
            foreach ($pair in @(@($parsedDoc, $docRels), @($headerDoc, $headerRels))) {
                $image = $pair[0].SelectSingleNode('//*[local-name()="blip"]'); if (-not $image) { throw 'The template is missing its cover or header logo.' }
                $id = $image.GetAttribute('embed', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships')
                $rel = @($pair[1].SelectNodes('//*[local-name()="Relationship"]') | Where-Object { $_.Id -eq $id }) | Select-Object -First 1
                if (-not $rel -or [string]$rel.Target -ne 'media/image1.png') { throw 'The template must retain the ALSO logo relationships.' }
            }
        } finally { $zip.Dispose() }
    } finally { $memory.Dispose() }
}

function Set-AsoDocBranding($Body) {
    if ($Body.reset) { Set-AsoLocalSetting 'documentationBranding' $null; return }
    $current = Get-AsoDocBranding
    $name = ([string]$Body.name).Trim(); $footer = ([string]$Body.footer).Trim(); $accent = ([string]$Body.accent).TrimStart('#')
    if (-not $name -or $name.Length -gt 120 -or -not $footer -or $footer.Length -gt 200 -or $accent -notmatch '^[0-9A-Fa-f]{6}$') { throw 'Enter a company name, footer text and a six-digit accent colour.' }
    $logo = $current.logo; $template = $current.template
    if ($Body.ContainsKey('logo')) {
        $logo = [string]$Body.logo
        if ($logo) {
            $bytes = [Convert]::FromBase64String($logo)
            if ($bytes.Length -lt 24 -or $bytes.Length -gt 2MB -or [Convert]::ToBase64String($bytes[0..7]) -ne 'iVBORw0KGgo=' -or [Text.Encoding]::ASCII.GetString($bytes,12,4) -ne 'IHDR') { throw 'Choose a PNG logo no larger than 2 MB.' }
            $width = [BitConverter]::ToUInt32(@($bytes[19],$bytes[18],$bytes[17],$bytes[16]),0); $height = [BitConverter]::ToUInt32(@($bytes[23],$bytes[22],$bytes[21],$bytes[20]),0)
            if (-not $width -or -not $height -or $width -gt 8192 -or $height -gt 8192) { throw 'The PNG logo dimensions must be between 1 and 8192 pixels.' }
            if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
                Add-Type -AssemblyName System.Drawing
                $imageStream = [IO.MemoryStream]::new($bytes, $false)
                try { $image = [Drawing.Image]::FromStream($imageStream, $true, $true); try { if ($image.RawFormat.Guid -ne [Drawing.Imaging.ImageFormat]::Png.Guid) { throw 'The logo must be a PNG image.' } } finally { $image.Dispose() } } catch { throw 'The logo is not a readable PNG image.' } finally { $imageStream.Dispose() }
            }
        }
    }
    if ($Body.ContainsKey('template')) { $template = [string]$Body.template; if ($template) { Test-AsoDocTemplate ([Convert]::FromBase64String($template)) } }
    Set-AsoLocalSetting 'documentationBranding' @{ name = $name; footer = $footer; accent = $accent.ToUpperInvariant(); logo = $logo; template = $template }
}

function Get-AsoDocLogoPath { Join-Path (Get-AsoRoot) 'assets/alsecuro-logo.png' }
function Get-AsoDocLogoUri {
    $branding = Get-AsoDocBranding
    if ($branding.logo) { return 'data:image/png;base64,' + $branding.logo }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $template = Join-Path (Get-AsoRoot) 'assets/also-documentation.dotx'
    $zip = [IO.Compression.ZipFile]::OpenRead($template)
    try {
        $entry = $zip.GetEntry('word/media/image1.png')
        if (-not $entry) { throw 'The ALSO documentation template has no cover logo.' }
        $source = $entry.Open(); $buffer = [IO.MemoryStream]::new()
        try { $source.CopyTo($buffer); 'data:image/png;base64,' + [Convert]::ToBase64String($buffer.ToArray()) } finally { $source.Dispose(); $buffer.Dispose() }
    } finally { $zip.Dispose() }
}
function ConvertTo-AsoDocHtml($Model) {
    $sb = New-Object Text.StringBuilder; $e = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }; $branding = Get-AsoDocBranding
    [void]$sb.Append("<!doctype html><html><head><meta charset=utf-8><title>$(& $e $Model.Title)</title><style>body{font:12px/1.4 'Segoe UI Variable Text','Segoe UI',Arial,sans-serif;margin:0;color:#242424}.dochead{background:#1f1f1f;color:#fff;padding:10px 24px;font-size:20px;font-weight:700}.docbody{margin:24px}h1{font-size:18px;border-bottom:2px solid #0f6cbd;padding-bottom:3px;margin-top:28px;page-break-before:always}h2{font-size:15px;color:#0f6cbd;margin:18px 0 4px}h3{font-size:13px;margin:16px 0 4px;page-break-after:avoid}.t{font-size:26px;font-weight:700;color:#0f6cbd}table{border-collapse:collapse;width:100%;margin:6px 0 10px}th,td{border:1px solid #c9d2dc;padding:3px 6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#f3f2f1}table.kv td:first-child{width:28%;font-weight:600;background:#faf9f8}.note{color:#5b6678}.toc a{color:#0f6cbd;text-decoration:none}@media print{tr{page-break-inside:avoid}.noprint{display:none}}</style></head><body><div class='dochead noprint'>ALSecuro <span style='font-weight:400;font-size:12px;color:#c8c6c4'>by ALSO Group</span></div><div class=docbody><div class=noprint style='background:#fff4ce;padding:8px;margin-bottom:12px;border-left:4px solid #8a5a00'>Choose <b>Save as PDF</b> in the print dialog. <button onclick='window.print()'>Print / Save as PDF</button></div>")
    $logo = Get-AsoDocLogoUri; if ($logo) { [void]$sb.Append("<p><img src='$logo' alt='$(& $e $branding.name)' style='max-height:70px;max-width:260px'></p>") }
    [void]$sb.Append("<p>$(& $e $branding.name)</p>")
    [void]$sb.Append("<div class=t>$(& $e $Model.Title)</div>")
    if ($Model.Meta) { [void]$sb.Append('<table class=kv><tbody>'); foreach ($r in $Model.Meta) { [void]$sb.Append("<tr><td>$(& $e $r[0])</td><td>$(& $e $r[1])</td></tr>") }; [void]$sb.Append('</tbody></table>') }
    $h1 = @($Model.Blocks | Where-Object { $_.t -eq 'h1' }); if ($h1.Count) { [void]$sb.Append('<h2>Contents</h2><div class=toc>'); $n = 0; foreach ($h in $h1) { $n++; [void]$sb.Append("<div><a href='#s$n'>$(& $e $h.x)</a></div>") }; [void]$sb.Append('</div>') }
    $n = 0
    foreach ($bl in $Model.Blocks) {
        switch ($bl.t) {
            'h1' { $n++; [void]$sb.Append("<h1 id='s$n'>$(& $e $bl.x)</h1>") }
            'h2' { [void]$sb.Append("<h2>$(& $e $bl.x)</h2>") }
            'h3' { [void]$sb.Append("<h3>$(& $e $bl.x)</h3>") }
            'p' { [void]$sb.Append("<p>$(& $e $bl.x)</p>") }
            'kv' { [void]$sb.Append('<table class=kv><tbody>'); foreach ($r in $bl.rows) { [void]$sb.Append("<tr><td>$(& $e $r[0])</td><td>$(& $e $r[1])</td></tr>") }; [void]$sb.Append('</tbody></table>') }
            'table' { [void]$sb.Append('<table><thead><tr>' + (($bl.cols | ForEach-Object { "<th>$(& $e $_)</th>" }) -join '') + '</tr></thead><tbody>'); foreach ($r in $bl.rows) { [void]$sb.Append('<tr>' + (($r | ForEach-Object { "<td>$(& $e $_)</td>" }) -join '') + '</tr>') }; [void]$sb.Append('</tbody></table>') }
        }
    }
    [void]$sb.Append("<footer>$(& $e $branding.footer)</footer><script>if(location.hash==='#print'){window.print();}</script></div></body></html>"); $sb.ToString().Replace('#0f6cbd', "#$($branding.accent)")
}

function Set-AsoDocxTemplate([string]$Path, [string]$Title) {
    $template = Join-Path (Get-AsoRoot) 'assets/also-documentation.dotx'
    if (-not (Test-Path -LiteralPath $template -PathType Leaf)) { throw 'The ALSO documentation template is missing.' }
    $branding = Get-AsoDocBranding
    $temp = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $wns = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
    $source = [IO.Compression.ZipFile]::OpenRead($Path)
    $templateStream = $null
    if ($branding.template) {
        try {
            $templateBytes = [Convert]::FromBase64String($branding.template); Test-AsoDocTemplate $templateBytes
            $templateStream = [IO.MemoryStream]::new($templateBytes, $false)
            $base = [IO.Compression.ZipArchive]::new($templateStream, [IO.Compression.ZipArchiveMode]::Read)
        } catch { Write-AsoLog "Custom documentation template unusable; using ALSO default: $($_.Exception.Message)" 'WARN'; if ($templateStream) { $templateStream.Dispose(); $templateStream = $null }; $base = [IO.Compression.ZipFile]::OpenRead($template) }
    } else { $base = [IO.Compression.ZipFile]::OpenRead($template) }
    try {
        $read = { param($zip, $name) $entry = $zip.GetEntry($name); if (-not $entry) { throw "Missing Word package part: $name" }; $reader = [IO.StreamReader]::new($entry.Open()); try { $reader.ReadToEnd() } finally { $reader.Dispose() } }
        $doc = [xml](& $read $base 'word/document.xml')
        $generated = [xml](& $read $source 'word/document.xml')
        $ns = [Xml.XmlNamespaceManager]::new($doc.NameTable); $ns.AddNamespace('w', $wns)
        $bodyNode = $doc.SelectSingleNode('/w:document/w:body', $ns)
        $section = $bodyNode.SelectSingleNode('./w:sectPr', $ns)
        if (-not $section) { throw 'The ALSO template has no final section.' }
        foreach ($field in @($bodyNode.SelectNodes('.//w:fldSimple', $ns))) {
            $instruction = $field.GetAttribute('instr', $wns)
            $text = if ($instruction -match '^\s*DOCPROPERTY\s+Title\b') { $Title } elseif ($instruction -match '^\s*DATE\b') { (Get-Date).ToString('d MMMM yyyy') } else { $null }
            if ($null -ne $text) {
                $r = $doc.CreateElement('w', 'r', $wns); $t = $doc.CreateElement('w', 't', $wns); $t.InnerText = $text; [void]$r.AppendChild($t); [void]$field.ParentNode.ReplaceChild($r, $field)
            }
        }
        foreach ($instruction in @($bodyNode.SelectNodes('.//w:instrText', $ns) | Where-Object { $_.InnerText -match '^\s*TOC\b' })) {
            $begin = $instruction.SelectSingleNode('preceding::w:fldChar[@w:fldCharType="begin"][1]', $ns)
            if ($begin) { [void]$begin.SetAttribute('dirty', $wns, 'true') }
        }
        $subtitle = $bodyNode.SelectSingleNode('.//w:t[text()="Policies, profiles and configuration"]', $ns)
        if ($subtitle -and $branding.name -ne 'ALSO') { $subtitle.InnerText = "$($branding.name) | Policies, profiles and configuration" }
        $gns = [Xml.XmlNamespaceManager]::new($generated.NameTable); $gns.AddNamespace('w', $wns)
        foreach ($node in $generated.SelectNodes('/w:document/w:body/*[not(self::w:sectPr)]', $gns)) { [void]$bodyNode.InsertBefore($doc.ImportNode($node, $true), $section) }
        $ct = (& $read $base '[Content_Types].xml').Replace('application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml')
        $settings = [xml](& $read $base 'word/settings.xml'); $settingsNs = [Xml.XmlNamespaceManager]::new($settings.NameTable); $settingsNs.AddNamespace('w', $wns)
        $updateFields = $settings.SelectSingleNode('/w:settings/w:updateFields', $settingsNs)
        if (-not $updateFields) { $updateFields = $settings.CreateElement('w', 'updateFields', $wns); $compat = $settings.SelectSingleNode('/w:settings/w:compat', $settingsNs); if ($compat) { [void]$settings.DocumentElement.InsertBefore($updateFields, $compat) } else { [void]$settings.DocumentElement.AppendChild($updateFields) } }
        [void]$updateFields.SetAttribute('val', $wns, 'true')
        $header = & $read $base 'word/header1.xml'
        if ($branding.logo) {
            $logoBytes = [Convert]::FromBase64String($branding.logo)
            $width = [BitConverter]::ToUInt32(@($logoBytes[19],$logoBytes[18],$logoBytes[17],$logoBytes[16]),0); $height = [BitConverter]::ToUInt32(@($logoBytes[23],$logoBytes[22],$logoBytes[21],$logoBytes[20]),0)
            foreach ($part in @($doc, ([xml]$header))) {
                $drawingNs = [Xml.XmlNamespaceManager]::new($part.NameTable); $drawingNs.AddNamespace('wp','http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing'); $drawingNs.AddNamespace('a','http://schemas.openxmlformats.org/drawingml/2006/main')
                $logo = $part.SelectSingleNode('(//a:blip)[1]', $drawingNs)
                $logoId = $logo.GetAttribute('embed', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships')
                foreach ($inline in $part.SelectNodes('//wp:inline', $drawingNs)) {
                    $image = $inline.SelectSingleNode('.//a:blip', $drawingNs)
                    if (-not $image -or $image.GetAttribute('embed', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships') -ne $logoId) { continue }
                    $extent = $inline.SelectSingleNode('./wp:extent', $drawingNs); if (-not $extent) { continue }
                    $cx = [long]$extent.GetAttribute('cx'); $cy = [long]$extent.GetAttribute('cy'); $scale = [math]::Min($cx / $width, $cy / $height); $newX = [long]($width * $scale); $newY = [long]($height * $scale)
                    $extent.SetAttribute('cx', [string]$newX); $extent.SetAttribute('cy', [string]$newY)
                    $transform = $inline.SelectSingleNode('.//a:xfrm/a:ext', $drawingNs); if ($transform) { $transform.SetAttribute('cx', [string]$newX); $transform.SetAttribute('cy', [string]$newY) }
                }
                if ($part.DocumentElement.LocalName -eq 'hdr') { $header = $part.OuterXml }
            }
        }
        $footer = (& $read $base 'word/footer1.xml').Replace('ALSO  |  MICROSOFT SECURITY', (ConvertTo-AsoXmlText $branding.footer))
        $fontDoc = [xml](& $read $base 'word/fontTable.xml'); $fontNs = [Xml.XmlNamespaceManager]::new($fontDoc.NameTable); $fontNs.AddNamespace('w', $wns)
        foreach ($fontName in 'Inter', 'Archivo') {
            $font = $fontDoc.SelectSingleNode("/w:fonts/w:font[@w:name='$fontName']", $fontNs)
            if (-not $font) { $font = $fontDoc.CreateElement('w', 'font', $wns); [void]$font.SetAttribute('name', $wns, $fontName); [void]$fontDoc.DocumentElement.AppendChild($font) }
            $alt = $font.SelectSingleNode('./w:altName', $fontNs); if (-not $alt) { $alt = $fontDoc.CreateElement('w', 'altName', $wns); [void]$font.PrependChild($alt) }; [void]$alt.SetAttribute('val', $wns, 'Arial')
        }
        $fonts = $fontDoc.OuterXml
        $out = [IO.Compression.ZipFile]::Open($temp, [IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($entry in $base.Entries) {
                $dest = $out.CreateEntry($entry.FullName); $stream = $dest.Open()
                try {
                    if ($entry.FullName -eq 'word/media/image1.png' -and $branding.logo) { $stream.Write($logoBytes, 0, $logoBytes.Length) }
                    elseif ($entry.FullName -in 'word/document.xml', '[Content_Types].xml', 'word/header1.xml', 'word/footer1.xml', 'word/styles.xml', 'word/fontTable.xml', 'word/settings.xml', 'word/theme/theme1.xml') {
                        $value = switch ($entry.FullName) { 'word/document.xml' { $doc.OuterXml } '[Content_Types].xml' { $ct } 'word/header1.xml' { $header } 'word/footer1.xml' { $footer } 'word/fontTable.xml' { $fonts } 'word/settings.xml' { $settings.OuterXml } default { & $read $base $entry.FullName } }
                        if ($entry.FullName -in 'word/document.xml', 'word/header1.xml', 'word/styles.xml', 'word/theme/theme1.xml') { $value = $value.Replace('FF7731', $branding.accent) }
                        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($value); $stream.Write($bytes, 0, $bytes.Length)
                    } else { $inputStream = $entry.Open(); try { $inputStream.CopyTo($stream) } finally { $inputStream.Dispose() } }
                } finally { $stream.Dispose() }
            }
        } finally { $out.Dispose() }
    } catch { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force }; throw } finally { $source.Dispose(); $base.Dispose(); if ($templateStream) { $templateStream.Dispose() } }
    try { [IO.File]::Copy($temp, $Path, $true) } finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force } }
}

function Save-AsoDocx($Model, [string]$Path) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $x = { param($s) ConvertTo-AsoXmlText $s }
    $run = { param($t, [bool]$bold = $false, [int]$size = 0)
        $rpr = ''; if ($bold) { $rpr += '<w:b/>' }; if ($size) { $rpr += ('<w:sz w:val="' + $size + '"/>') }
        '<w:r><w:rPr>' + $rpr + '</w:rPr><w:t xml:space="preserve">' + (& $x $t) + '</w:t></w:r>' }
    $cell = { param($t, [int]$w, [bool]$bold = $false, [string]$fill = '', [bool]$code = $false) $t = [string]$t; if ($t.Length -gt 1500 -and -not $code) { $t = $t.Substring(0, 1500) + '...' }; $content = if ($code) { '<w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas" w:eastAsia="Consolas"/><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr>' + ((@($t -split "`r?`n") | ForEach-Object { '<w:t xml:space="preserve">' + (& $x $_) + '</w:t>' }) -join '<w:br/>') + '</w:r>' } else { & $run $t $bold }; '<w:tc><w:tcPr><w:tcW w:w="' + $w + '" w:type="pct"/>' + $(if ($fill) { '<w:shd w:val="clear" w:fill="' + $fill + '"/>' } else { '' }) + '</w:tcPr><w:p><w:pPr><w:pStyle w:val="' + $(if ($bold) { 'ALSOTableHeader' } else { 'ALSOTableText' }) + '"/></w:pPr>' + $content + '</w:p></w:tc>' }
    $body = New-Object Text.StringBuilder
    $logoF = Get-AsoDocLogoPath; $hasLogo = Test-Path $logoF
    if ($hasLogo) { $cx = 2400000; $lb = [IO.File]::ReadAllBytes($logoF); $lw = (([int]$lb[16] -shl 24) -bor ([int]$lb[17] -shl 16) -bor ([int]$lb[18] -shl 8) -bor [int]$lb[19]); $lh = (([int]$lb[20] -shl 24) -bor ([int]$lb[21] -shl 16) -bor ([int]$lb[22] -shl 8) -bor [int]$lb[23]); $cy = if ($lw -gt 0 -and $lh -gt 0) { [int]($cx * $lh / $lw) } else { [int]($cx / 10) }; [void]$body.Append('<w:p><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="' + $cx + '" cy="' + $cy + '"/><wp:docPr id="1" name="ALSecuro logo"/><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="0" name="alsecuro-logo.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rId2"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="' + $cx + '" cy="' + $cy + '"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>') }
    [void]$body.Append("<w:p><w:pPr><w:pStyle w:val=`"Title`"/></w:pPr>$(& $run $Model.Title)</w:p>")
    [void]$body.Clear()
    if ($Model.Meta) {
        [void]$body.Append('<w:tbl><w:tblPr><w:tblStyle w:val="ALSOTable"/><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid><w:gridCol w:w="2792"/><w:gridCol w:w="6514"/></w:tblGrid>')
        foreach ($r in $Model.Meta) { [void]$body.Append('<w:tr><w:trPr><w:cantSplit/></w:trPr>' + (& $cell $r[0] 1500 $true) + (& $cell $r[1] 3500) + '</w:tr>') }
        [void]$body.Append('</w:tbl><w:p/>')
    }
    foreach ($bl in $Model.Blocks) {
        switch ($bl.t) {
            'h1' { [void]$body.Append("<w:p><w:pPr><w:pStyle w:val=`"Heading1`"/><w:pageBreakBefore/></w:pPr>$(& $run $bl.x)</w:p>") }
            'h2' { [void]$body.Append("<w:p><w:pPr><w:pStyle w:val=`"Heading2`"/></w:pPr>$(& $run $bl.x)</w:p>") }
            'h3' { [void]$body.Append("<w:p><w:pPr><w:pStyle w:val=`"Heading3`"/></w:pPr>$(& $run $bl.x)</w:p>") }
            'p' { [void]$body.Append("<w:p>$(& $run $bl.x)</w:p>") }
            'kv' {
                [void]$body.Append('<w:tbl><w:tblPr><w:tblStyle w:val="ALSOTable"/><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid><w:gridCol w:w="2792"/><w:gridCol w:w="6514"/></w:tblGrid>')
                foreach ($r in $bl.rows) { $code = [string]$r[0] -match '(^| > )File contents$' -and ([string]$r[1]).Length -gt 200 -and [string]$r[1] -match '^\s*(<\?xml|<plist)'; [void]$body.Append('<w:tr>' + $(if (-not $code) { '<w:trPr><w:cantSplit/></w:trPr>' } else { '' }) + (& $cell $r[0] 1500 $true) + (& $cell $r[1] 3500 $false '' $code) + '</w:tr>') }
                [void]$body.Append('</w:tbl><w:p/>')
            }
            'table' {
                [void]$body.Append('<w:tbl><w:tblPr><w:tblStyle w:val="ALSOTable"/><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/><w:tblLook w:val="04A0" w:firstRow="1" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="0" w:noVBand="1"/></w:tblPr>')
                $n = @($bl.cols).Count; $w = [int](5000 / [math]::Max(1, $n))
                $hasXml = $n -eq 2 -and @($bl.rows | Where-Object { [string]$_[0] -match '(^| > )File contents$' -and ([string]$_[1]).Length -gt 200 -and [string]$_[1] -match '^\s*(<\?xml|<plist)' }).Count -gt 0
                $widths = if ($hasXml) { @(1500, 3500) } else { @(1..$n | ForEach-Object { $w }) }
                [void]$body.Append('<w:tblGrid>' + (($widths | ForEach-Object { "<w:gridCol w:w=`"$([int]($_ * 9306 / 5000))`"/>" }) -join '') + '</w:tblGrid>')
                $cells = for ($i = 0; $i -lt $n; $i++) { & $cell $bl.cols[$i] $widths[$i] $true }
                [void]$body.Append('<w:tr><w:trPr><w:tblHeader/></w:trPr>' + ($cells -join '') + '</w:tr>')
                foreach ($r in $bl.rows) {
                    $code = $hasXml -and [string]$r[0] -match '(^| > )File contents$' -and ([string]$r[1]).Length -gt 200 -and [string]$r[1] -match '^\s*(<\?xml|<plist)'
                    $cells = for ($i = 0; $i -lt @($r).Count; $i++) { & $cell $r[$i] $widths[$i] $false '' ($code -and $i -eq 1) }
                    [void]$body.Append('<w:tr>' + $(if (-not $code) { '<w:trPr><w:cantSplit/></w:trPr>' } else { '' }) + ($cells -join '') + '</w:tr>')
                }
                [void]$body.Append('</w:tbl><w:p/>')
            }
        }
    }
    $sect = '<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/><w:pgMar w:top="900" w:right="900" w:bottom="900" w:left="900" w:header="400" w:footer="400" w:gutter="0"/></w:sectPr>'
    $doc = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>' + $body.ToString() + $sect + '</w:body></w:document>'
    $styles = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="20"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="80"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:rPr><w:b/><w:color w:val="00677F"/><w:sz w:val="44"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="320" w:after="100"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:color w:val="00677F"/><w:sz w:val="32"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="240" w:after="80"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:color w:val="00677F"/><w:sz w:val="26"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="200" w:after="60"/><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/></w:rPr></w:style><w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="4" w:color="C9D2DC"/><w:left w:val="single" w:sz="4" w:color="C9D2DC"/><w:bottom w:val="single" w:sz="4" w:color="C9D2DC"/><w:right w:val="single" w:sz="4" w:color="C9D2DC"/><w:insideH w:val="single" w:sz="4" w:color="C9D2DC"/><w:insideV w:val="single" w:sz="4" w:color="C9D2DC"/></w:tblBorders><w:tblCellMar><w:left w:w="70" w:type="dxa"/><w:right w:w="70" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style></w:styles>'
    $ct = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>'
    $rels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
    $drels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' + $(if ($hasLogo) { '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/alsecuro-logo.png"/>' } else { '' }) + '</Relationships>'
    $stage = $Path + '.' + [guid]::NewGuid().ToString('N') + '.stage'
    try {
        $zip = [IO.Compression.ZipFile]::Open($stage, 'Create')
        try {
            foreach ($e in @(@('[Content_Types].xml', $ct), @('_rels/.rels', $rels), @('word/document.xml', $doc), @('word/styles.xml', $styles), @('word/_rels/document.xml.rels', $drels))) {
                $entry = $zip.CreateEntry($e[0]); $st = $entry.Open(); try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($e[1]); $st.Write($bytes, 0, $bytes.Length) } finally { $st.Dispose() }
            }
            if ($hasLogo) { $entry = $zip.CreateEntry('word/media/alsecuro-logo.png'); $st = $entry.Open(); try { $bytes = [IO.File]::ReadAllBytes($logoF); $st.Write($bytes, 0, $bytes.Length) } finally { $st.Dispose() } }
        } finally { $zip.Dispose() }
        Set-AsoDocxTemplate -Path $stage -Title $Model.Title
        [IO.File]::Copy($stage, $Path, $true)
    } finally { if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Force } }
}

function Export-AsoConfigDocument {
    <# Reads the customer's live configuration (read-only) and writes <reports>/docs/<customer>-<timestamp>.docx and .html. #>
    param([Parameter(Mandatory)]$Tenant, [scriptblock]$OnProgress)
    $model = Get-AsoConfigDocData -Tenant $Tenant -OnProgress $OnProgress
    $dir = Join-Path (Get-AsoSubDir 'reports') 'docs'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $base = ((ConvertTo-AsoSlug $Tenant.DisplayName) -replace '\.{2,}', '.') + '-' + ([string]$Tenant.TenantId).Substring(0, [Math]::Min(8, ([string]$Tenant.TenantId).Length)) + '-configuration-' + (Get-Date).ToString('yyyyMMdd-HHmmss')   # tenant id: two similar names never overwrite each other
    $docx = Join-Path $dir "$base.docx"; $html = Join-Path $dir "$base.html"
    Save-AsoDocx -Model $model -Path $docx
    Export-Utf8NoBomFile $html (ConvertTo-AsoDocHtml $model)
    [pscustomobject]@{ Docx = $docx; Html = $html; Resources = $model.Items }
}
