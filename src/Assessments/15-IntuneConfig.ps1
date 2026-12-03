# Intune configuration inventory: every policy (configuration, settings catalog, compliance, administrative templates, endpoint security,
# update rings, scripts, app protection) with its assignments, apps with install failures, Autopilot devices, compliance status per policy
# and Intune admin role assignments (RBAC + scope tags).

function Get-AsoIntuneTargetText($Assignments, [hashtable]$Names, [hashtable]$Filters) {
    $parts = foreach ($a in @($Assignments)) {
        if (-not $a) { continue }
        $t = $a.target; if (-not $t) { continue }
        $ty = [string]$t.'@odata.type'
        $g = [string]$t.groupId; $gn = if ($g -and $Names.ContainsKey($g)) { $Names[$g] } elseif ($g) { $g } else { '' }
        $s = switch -Regex ($ty) { 'allLicensedUsers' { 'All users' } 'allDevices' { 'All devices' } 'exclusionGroup' { "Exclude: $gn" } 'groupAssignment' { $gn } default { ($ty -replace '^#microsoft\.graph\.', '') } }
        if ($a.intent -and [string]$a.intent -ne 'required') { $s = "$s ($($a.intent))" }
        $f = [string]$t.deviceAndAppManagementAssignmentFilterId
        if ($f -and $f -ne '00000000-0000-0000-0000-000000000000') { $s = "$s [filter $($t.deviceAndAppManagementAssignmentFilterType): $(if ($Filters.ContainsKey($f)) { $Filters[$f] } else { $f })]" }
        $s
    }
    (@($parts) -join '; ')
}
function Get-AsoIntuneTypeName([string]$OdataType, [string]$Fallback) {
    $t = $OdataType -replace '^#microsoft\.graph\.', ''
    switch -Regex ($t) {
        'windowsUpdateForBusinessConfiguration' { 'Windows update ring' }
        'CompliancePolicy$' { 'Compliance' }
        'EndpointProtection' { 'Endpoint protection' }
        'GeneralConfiguration|general' { 'Device restrictions' }
        'CustomConfiguration' { 'Custom (OMA-URI)' }
        'wifi|WiFi' { 'Wi-Fi' }
        'vpn|Vpn' { 'VPN' }
        'Certificate|scep|pkcs|Pkcs|Scep' { 'Certificate' }
        'EmailProfile|easEmail' { 'E-mail profile' }
        'kiosk|Kiosk' { 'Kiosk' }
        'healthMonitoring' { 'Health monitoring' }
        'identityProtection' { 'Identity protection' }
        'deliveryOptimization' { 'Delivery optimization' }
        default { if ($Fallback) { $Fallback } elseif ($t) { $t } else { 'Configuration' } }
    }
}
function Get-AsoIntunePlatform([string]$OdataType, [string]$Platforms) {
    if ($Platforms) { return ($Platforms -replace 'windows10', 'Windows' -replace 'macOS', 'macOS' -replace 'iOS', 'iOS/iPadOS' -replace 'android', 'Android') }
    switch -Regex ($OdataType) { '(?i)windows|win10|win32|windowsUpdate' { 'Windows' } '(?i)macOS' { 'macOS' } '(?i)ios' { 'iOS/iPadOS' } '(?i)android' { 'Android' } '(?i)aosp' { 'Android (AOSP)' } default { '' } }
}

function Invoke-AsoIntuneConfigAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'IntuneConfig' -Title 'Intune policies, apps and Autopilot' -Tenant $Tenant
    $c = @{ items = New-Object System.Collections.Generic.List[object]; apps = @(); appStatus = @{}; autopilot = @(); comp = @{}; rbac = @(); filters = @{}; names = @{}; }
    $add = { param($Kind, $List, [switch]$NoAssign) foreach ($p in @($List)) { if ($p) { $c.items.Add([pscustomobject]@{ Kind = $Kind; P = $p; NoAssign = [bool]$NoAssign }) } } }

    # Intune present? (no licence / permission -> the whole report is skipped with one clear note instead of a dozen failed sections)
    try { & $add 'Compliance' @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/deviceCompliancePolicies?$expand=assignments') }
    catch {
        $m = [string]$_.Exception.Message
        if ($m -match 'HTTP 40[13]|Forbidden|Unauthorized|not.*licen') { $res.Status = 'Unavailable'; $res.Notes.Add('Intune is not available for this customer (no Intune licence, or the Intune read permissions were not approved). Skipped.'); return $res }
        $res.Notes.Add("Section 'Compliance policies' could not be completed: $m"); $res.Status = 'Partial'
    }
    # Policies (every list is its own section so one missing API never hides the others)
    $src = @(
        @{ s = 'Configuration profiles'; k = 'Configuration profile'; u = '/deviceManagement/deviceConfigurations?$expand=assignments'; b = $false }
        @{ s = 'Settings catalog'; k = 'Settings catalog'; u = '/deviceManagement/configurationPolicies?$expand=assignments&$top=100'; b = $true }
        @{ s = 'Administrative templates'; k = 'Administrative template'; u = '/deviceManagement/groupPolicyConfigurations?$expand=assignments'; b = $true }
        @{ s = 'Feature updates'; k = 'Windows feature update'; u = '/deviceManagement/windowsFeatureUpdateProfiles?$expand=assignments'; b = $true }
        @{ s = 'Quality updates'; k = 'Windows quality update'; u = '/deviceManagement/windowsQualityUpdateProfiles?$expand=assignments'; b = $true }
        @{ s = 'Driver updates'; k = 'Windows driver update'; u = '/deviceManagement/windowsDriverUpdateProfiles?$expand=assignments'; b = $true }
        @{ s = 'Platform scripts'; k = 'Platform script'; u = '/deviceManagement/deviceManagementScripts?$expand=assignments'; b = $true }
        @{ s = 'Remediations'; k = 'Remediation'; u = '/deviceManagement/deviceHealthScripts?$expand=assignments'; b = $true }
        @{ s = 'App protection (iOS)'; k = 'App protection'; u = '/deviceAppManagement/iosManagedAppProtections?$expand=assignments'; b = $false }
        @{ s = 'App protection (Android)'; k = 'App protection'; u = '/deviceAppManagement/androidManagedAppProtections?$expand=assignments'; b = $false }
        @{ s = 'App protection (Windows)'; k = 'App protection'; u = '/deviceAppManagement/windowsManagedAppProtections?$expand=assignments'; b = $true }
        @{ s = 'App configuration'; k = 'App configuration'; u = '/deviceAppManagement/mobileAppConfigurations?$expand=assignments'; b = $false }
    )
    foreach ($x in $src) {
        $sx = $x
        Add-AsoSafe $res $sx.s {
            try { & $add $sx.k @(Invoke-AsoGraph -Tenant $Tenant -Uri $sx.u -Beta:$sx.b) }
            catch { if ([string]$_.Exception.Message -notmatch 'HTTP 40[034]|not.*(licen|enabled)|Forbidden') { throw } }   # area not licensed / not offered for this tenant: nothing to list
        }
    }
    Add-AsoSafe $res 'Endpoint security (legacy templates)' { & $add 'Endpoint security / baseline (legacy)' @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/intents' -Beta) -NoAssign }
    Add-AsoSafe $res 'Assignment filters' { foreach ($f in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/assignmentFilters' -Beta)) { if ($f.id) { $c.filters[[string]$f.id] = [string]$f.displayName } } }
    Add-AsoSafe $res 'Apps' { $c.apps = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceAppManagement/mobileApps?$expand=assignments&$top=500' -Beta) }
    Add-AsoSafe $res 'App install status' {
        $assigned = @($c.apps | Where-Object { @($_.assignments).Count } | Select-Object -First 300)
        if ($assigned.Count) {
            $b = Invoke-AsoGraphBatch -Tenant $Tenant -Beta -Requests @($assigned | ForEach-Object { @{ id = [string]$_.id; url = "/deviceAppManagement/mobileApps/$($_.id)/installSummary" } })
            foreach ($a in $assigned) { if ($b[[string]$a.id]) { $c.appStatus[[string]$a.id] = $b[[string]$a.id] } }
        }
    }
    Add-AsoSafe $res 'Autopilot devices' { $c.autopilot = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/windowsAutopilotDeviceIdentities' -MaxItems 20000) }
    Add-AsoSafe $res 'Compliance status' {
        $cp = @($c.items | Where-Object { $_.Kind -eq 'Compliance' } | Select-Object -First 200)
        if ($cp.Count) { $b = Invoke-AsoGraphBatch -Tenant $Tenant -Requests @($cp | ForEach-Object { @{ id = [string]$_.P.id; url = "/deviceManagement/deviceCompliancePolicies/$($_.P.id)/deviceStatusOverview" } }); foreach ($p in $cp) { if ($b[[string]$p.P.id]) { $c.comp[[string]$p.P.id] = $b[[string]$p.P.id] } } }
    }
    Add-AsoSafe $res 'Intune admin roles' {
        $defs = @{}; foreach ($d in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/roleDefinitions' -Beta)) { if ($d.id) { $defs[[string]$d.id] = $d } }
        $tags = @{}; try { foreach ($t in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/roleScopeTags' -Beta)) { $tags[[string]$t.id] = [string]$t.displayName } } catch { }
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($d in $defs.Values) {
            $as = @(); try { $as = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/roleDefinitions/$($d.id)/roleAssignments" -Beta) } catch { }
            foreach ($a in $as) {
                $full = $a; try { $full = Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/roleAssignments/$($a.id)" -Beta } catch { }
                $list.Add([pscustomobject]@{ Role = [string]$d.displayName; BuiltIn = [bool]$d.isBuiltIn; Assignment = [string]$a.displayName; Members = @($full.members); Scope = @($full.resourceScopes) + @($full.scopeMembers); ScopeType = [string]$full.scopeType; Tags = @(@($full.roleScopeTagIds) | ForEach-Object { if ($tags.ContainsKey([string]$_)) { $tags[[string]$_] } else { $_ } }) })
            }
        }
        $c.rbac = $list.ToArray()
    }

    # group names for assignments and RBAC members
    $gids = New-Object System.Collections.Generic.HashSet[string]
    foreach ($i in $c.items) { foreach ($a in @($i.P.assignments)) { if ($a.target.groupId) { [void]$gids.Add([string]$a.target.groupId) } } }
    foreach ($a in $c.apps) { foreach ($x in @($a.assignments)) { if ($x.target.groupId) { [void]$gids.Add([string]$x.target.groupId) } } }
    foreach ($r in $c.rbac) { foreach ($m in @($r.Members) + @($r.Scope)) { if ($m) { [void]$gids.Add([string]$m) } } }
    Add-AsoSafe $res 'Group names' {
        $ids = @($gids); for ($i = 0; $i -lt $ids.Count; $i += 1000) {
            $chunk = @($ids[$i..([math]::Min($i + 999, $ids.Count - 1))])
            $r = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri '/directoryObjects/getByIds' -Body @{ ids = $chunk; types = @('group', 'user', 'device') }
            foreach ($o in @($r.value) + @($(if ($r -is [array]) { $r }))) { if ($o.id) { $c.names[[string]$o.id] = [string]$o.displayName } }
        }
    }

    $pRows = New-Object System.Collections.Generic.List[object]
    foreach ($i in $c.items) {
        $p = $i.P; $ty = [string]$p.'@odata.type'
        $name = if ($p.displayName) { [string]$p.displayName } else { [string]$p.name }
        $kind = $i.Kind
        if ($kind -eq 'Configuration profile') { $kind = Get-AsoIntuneTypeName $ty 'Configuration profile' }
        if ($kind -eq 'Settings catalog' -and $p.templateReference -and $p.templateReference.templateFamily -and [string]$p.templateReference.templateFamily -ne 'none') { $kind = "Endpoint security: $(([string]$p.templateReference.templateFamily) -replace '^endpointSecurity', '' -replace '([a-z])([A-Z])', '$1 $2')" }
        $assigned = if ($i.NoAssign) { $null } else { [bool]@(@($p.assignments) | Where-Object { $_ }).Count }
        $target = if ($i.NoAssign) { '(not read)' } else { Get-AsoIntuneTargetText $p.assignments $c.names $c.filters }
        $mod = ConvertTo-AsoDay $p.lastModifiedDateTime
        $plat = Get-AsoIntunePlatform $ty $(if ($p.platforms) { [string]$p.platforms } else { '' })
        $cs = $c.comp[[string]$p.id]
        $pRows.Add([pscustomobject]@{
                Name = $name; Type = $kind; Platform = $plat; Assigned = $(if ($null -eq $assigned) { '' } elseif ($assigned) { 'Yes' } else { 'No' }); AssignedTo = $target
                LastModified = if ($mod) { $mod.ToString('yyyy-MM-dd') } else { '' }; ScopeTags = (@($p.roleScopeTagIds) -join ', '); Description = [string]$p.description
                Compliant = if ($cs) { [int]$cs.compliantCount } else { $null }; NonCompliant = if ($cs) { [int]$cs.nonCompliantCount } else { $null }; Errors = if ($cs) { [int]$cs.errorCount + [int]$cs.conflictCount } else { $null }
                Unassigned = ($assigned -eq $false)
            })
    }
    $aRows = @($c.apps | Where-Object { $_ -and [string]$_.'@odata.type' -notmatch 'managedAndroidStoreApp|managedIOSStoreApp' -or @($_.assignments).Count } | ForEach-Object {
            $s = $c.appStatus[[string]$_.id]
            [pscustomobject]@{
                App = [string]$_.displayName; Type = (([string]$_.'@odata.type' -replace '^#microsoft\.graph\.', '') -replace 'App$', ' app' -replace 'win32Lob', 'Win32' -replace 'winGet', 'WinGet (store)' -replace 'microsoftStoreForBusiness', 'Store for Business' -replace 'officeSuite', 'Microsoft 365 Apps' -replace 'webApp', 'Web link')
                Publisher = [string]$_.publisher; Version = $(if ($_.displayVersion) { [string]$_.displayVersion } elseif ($_.version) { [string]$_.version } else { '' }); Assigned = $(if (@($_.assignments).Count) { 'Yes' } else { 'No' })
                AssignedTo = (Get-AsoIntuneTargetText $_.assignments $c.names $c.filters); Installed = if ($s) { [int]$s.installedDeviceCount } else { $null }; Failed = if ($s) { [int]$s.failedDeviceCount + [int]$s.failedUserCount } else { $null }
                Pending = if ($s) { [int]$s.pendingInstallDeviceCount } else { $null }; Created = $(if ($_.createdDateTime) { ([datetime]$_.createdDateTime).ToString('yyyy-MM-dd') } else { '' })
            } } | Sort-Object @{e = { - [int]$_.Failed } }, App)
    $apRows = @($c.autopilot | ForEach-Object {
            $lc = ConvertTo-AsoDay $_.lastContactedDateTime
            [pscustomobject]@{ Serial = [string]$_.serialNumber; Model = [string]$_.model; Manufacturer = [string]$_.manufacturer; GroupTag = [string]$_.groupTag; Profile = [string]$_.deploymentProfileAssignmentStatus; Enrollment = [string]$_.enrollmentState; User = [string]$_.userPrincipalName; LastContact = if ($lc -and $lc.Year -gt 2000) { $lc.ToString('yyyy-MM-dd') } else { '' } }
        } | Sort-Object Serial)
    $rRows = @($c.rbac | ForEach-Object {
            $r = $_
            [pscustomobject]@{ Role = $r.Role; BuiltIn = $(if ($r.BuiltIn) { 'Built-in' } else { 'Custom' }); Assignment = $r.Assignment; Members = (@($r.Members | ForEach-Object { if ($c.names.ContainsKey([string]$_)) { $c.names[[string]$_] } else { $_ } }) -join '; ')
                Scope = $(if ($r.ScopeType -match 'all') { "All ($($r.ScopeType))" } else { (@($r.Scope | Where-Object { $_ } | ForEach-Object { if ($c.names.ContainsKey([string]$_)) { $c.names[[string]$_] } else { $_ } }) -join '; ') }); ScopeTags = ($r.Tags -join ', ') }
        } | Sort-Object Role)

    $unassigned = @($pRows | Where-Object Unassigned)
    $appFail = @($aRows | Where-Object { [int]$_.Failed -gt 0 })
    $nonComp = [int](($pRows | Measure-Object NonCompliant -Sum).Sum)
    $res.Kpis.Add((New-AsoKpi 'intunePolicies' 'Intune policies' $pRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'unassignedPolicies' 'Policies not assigned to anyone' $unassigned.Count $(if ($unassigned.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'intuneApps' 'Apps' $aRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'appFailures' 'Apps with install failures' $appFail.Count $(if ($appFail.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'autopilotDevices' 'Autopilot devices' $apRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'nonCompliantByPolicy' 'Non-compliant device results' $nonComp $(if ($nonComp) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'intuneRoleAssignments' 'Intune role assignments' $rRows.Count 'info'))
    if (-not @($pRows | Where-Object { $_.Type -eq 'Compliance' }).Count -and $pRows.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'No Intune compliance policy' -Recommendation 'Create compliance policies per platform and use them in Conditional Access (require compliant device).' -Key 'noCompliance')) }
    if (-not @($pRows | Where-Object { $_.Type -eq 'App protection' }).Count -and $pRows.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'No app protection policy for iOS / Android' -Recommendation 'Protect company data on phones with app protection (MAM) policies.' -Key 'noAppProtection')) }
    if ($unassigned.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Intune policies that are not assigned' -Detail ((@($unassigned | Select-Object -First 8 -ExpandProperty Name)) -join ', ') -Count $unassigned.Count -Recommendation 'Assign them or delete them so the configuration stays clear.' -Key 'unassignedPolicies')) }
    if ($appFail.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Apps failing to install' -Detail ((@($appFail | Select-Object -First 8 -ExpandProperty App)) -join ', ') -Count $appFail.Count -Recommendation 'Check the install status in Intune > Apps and fix the package or detection rule.' -Key 'appFailures')) }
    $res.Tables.Add((New-AsoTable 'policies' 'Intune policies and assignments' @(
                (New-AsoCol Name 'Policy'), (New-AsoCol Type 'Type'), (New-AsoCol Platform 'Platform'), (New-AsoCol Assigned 'Assigned' badge), (New-AsoCol AssignedTo 'Assigned to'), (New-AsoCol LastModified 'Last changed' date),
                (New-AsoCol Compliant 'Compliant' number), (New-AsoCol NonCompliant 'Not compliant' number), (New-AsoCol Errors 'Errors' number), (New-AsoCol ScopeTags 'Scope tags')
            ) @($pRows | Sort-Object Type, Name)))
    $res.Tables.Add((New-AsoTable 'apps' 'Apps' @((New-AsoCol App 'App'), (New-AsoCol Type 'Type'), (New-AsoCol Publisher 'Publisher'), (New-AsoCol Version 'Version'), (New-AsoCol Assigned 'Assigned' badge), (New-AsoCol AssignedTo 'Assigned to'), (New-AsoCol Installed 'Installed' number), (New-AsoCol Failed 'Failed' number), (New-AsoCol Pending 'Pending' number)) $aRows))
    $res.Tables.Add((New-AsoTable 'autopilot' 'Autopilot devices' @((New-AsoCol Serial 'Serial number'), (New-AsoCol Manufacturer 'Manufacturer'), (New-AsoCol Model 'Model'), (New-AsoCol GroupTag 'Group tag'), (New-AsoCol Profile 'Profile status' badge), (New-AsoCol Enrollment 'Enrolment' badge), (New-AsoCol User 'User'), (New-AsoCol LastContact 'Last contact' date)) $apRows))
    $res.Tables.Add((New-AsoTable 'intunerbac' 'Intune admin roles' @((New-AsoCol Role 'Role'), (New-AsoCol BuiltIn 'Kind'), (New-AsoCol Assignment 'Assignment'), (New-AsoCol Members 'Admins (groups)'), (New-AsoCol Scope 'Scope (groups)'), (New-AsoCol ScopeTags 'Scope tags')) $rRows))
    $res
}
