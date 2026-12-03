# Inactive SharePoint sites, sites without owners, groups/teams without owners or inactive.

function Invoke-AsoSitesGroupsAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $t = $Config.thresholds
    $res = New-AsoResult -Id 'SitesGroups' -Title 'Sites, groups and teams hygiene' -Tenant $Tenant
    $ctx = @{ sites = @(); gAct = @(); groups = @() }
    $now = (Get-Date).ToUniversalTime()

    $ctx.sitesOk = $false
    Add-AsoSafe $res 'SharePoint site usage' { $ctx.sites = @(Get-AsoGraphCsvReport -Tenant $Tenant -Path "/reports/getSharePointSiteUsageDetail(period='D180')"); $ctx.sitesOk = $true }
    # the usage report leaves "Site URL" empty when Microsoft 365 conceals site names in reports (the default) - the address and name then come from the
    # Graph site list, matched on the site collection id. When the report cannot be read at all, the list still shows the sites (without usage numbers).
    $ctx.siteList = @{}; $ctx.listOnly = $false
    if (-not $ctx.sitesOk -or @($ctx.sites | Where-Object { -not [string]$_.'Site URL' -and $_.'Site Id' }).Count) {
        try {
            foreach ($x in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/sites?search=*&$select=id,webUrl,displayName,createdDateTime,lastModifiedDateTime&$top=999')) {
                $parts = ([string]$x.id) -split ','; $k = if ($parts.Count -ge 2) { $parts[1] } else { [string]$x.id }
                if ($k) { $ctx.siteList[$k.ToLowerInvariant()] = $x }
            }
        } catch { $res.Notes.Add("The SharePoint site list could not be read: $(Get-AsoErrText $_)") }
        if (-not $ctx.sitesOk -and $ctx.siteList.Count) {
            $ctx.listOnly = $true
            $ctx.sites = @($ctx.siteList.Values | ForEach-Object { [pscustomobject]@{ 'Site Id' = (([string]$_.id) -split ',')[1]; 'Site URL' = [string]$_.webUrl; 'Last Activity Date' = [string]$_.lastModifiedDateTime; 'Is Deleted' = 'False'; 'Owner Display Name' = ''; 'Owner Principal Name' = ''; 'Storage Used (Byte)' = ''; 'Root Web Template' = ''; 'File Count' = 0; 'Active File Count' = 0; 'Page View Count' = 0; ListOnly = $true } })
            $res.Notes.Add('The SharePoint usage report could not be read, so the sites come from the SharePoint site list: "last activity" is the last change, and owners and storage are not shown. The usage report needs the Reports Reader (or Global Reader) role and the permission Reports.Read.All.')
        }
    }
    Add-AsoSafe $res 'Group activity report' { $ctx.gAct = @(Get-AsoGraphCsvReport -Tenant $Tenant -Path "/reports/getOffice365GroupsActivityDetail(period='D180')") }
    Add-AsoSafe $res 'Groups' { $ctx.groups = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/groups?$select=id,displayName,groupTypes,mail,mailNickname,mailEnabled,securityEnabled,visibility,createdDateTime,renewedDateTime,resourceProvisioningOptions,membershipRule,onPremisesSyncEnabled&$top=999') }
    # Owners: $expand=owners is capped at 20 objects by Graph, so read them with $batch (20 groups per call, all owners of each group).
    Add-AsoSafe $res 'Group owners' {
        $need = @($ctx.groups | Where-Object { -not $_.PSObject.Properties['owners'] -and (@($_.groupTypes) -contains 'Unified' -or ($_.securityEnabled -and -not $_.onPremisesSyncEnabled)) })
        if ($need.Count) {
            $reqs = @($need | ForEach-Object { @{ id = [string]$_.id; url = "/groups/$($_.id)/owners?`$select=id,displayName,userPrincipalName,accountEnabled,userType&`$top=100" } })
            $ob = Invoke-AsoGraphBatch -Tenant $Tenant -Requests $reqs
            foreach ($g in $need) { $b = $ob[[string]$g.id]; $g | Add-Member -NotePropertyName owners -NotePropertyValue @($b.value) -Force; if ($null -eq $b) { $g | Add-Member -NotePropertyName ownersUnknown -NotePropertyValue $true -Force } }
        }
    }
    foreach ($g in @($ctx.groups)) { if ($g -and -not $g.PSObject.Properties['owners'] -and (@($g.groupTypes) -contains 'Unified' -or ($g.securityEnabled -and -not $g.onPremisesSyncEnabled))) { $g | Add-Member -NotePropertyName ownersUnknown -NotePropertyValue $true -Force } }   # owners could not be read: never counted as "no owner"

    # --- sites ---
    $byAlias = @{}; foreach ($g in $ctx.groups) { if ($g.mailNickname -and (@($g.groupTypes) -contains 'Unified')) { $byAlias[([string]$g.mailNickname).ToLowerInvariant()] = $g } }
    $systemRx = '(?i)/(portals/|search$|search/|sites/contentTypeHub|sites/appcatalog|sites/CompliancePolicyCenter|sites/Search)|-my\.sharepoint\.com'
    $refresh = ''
    $siteRows = New-Object System.Collections.Generic.List[object]
    $concealed = $false
    foreach ($s in $ctx.sites) {
        if ($s.'Is Deleted' -eq 'True') { continue }
        $lst = $null; $sid = ([string]$s.'Site Id').ToLowerInvariant(); if ($sid -and $ctx.siteList.ContainsKey($sid)) { $lst = $ctx.siteList[$sid] }
        if (-not [string]$s.'Site URL' -and $lst) { $s | Add-Member -NotePropertyName 'Site URL' -NotePropertyValue ([string]$lst.webUrl) -Force }
        if (-not [string]$s.'Site URL') { continue }   # neither the report nor the site list knows this site (deleted / no access)
        if (-not $refresh -and $s.'Report Refresh Date') { $refresh = [string]$s.'Report Refresh Date' }
        if ([string]$s.'Site URL' -match $systemRx) { continue }
        $lastRaw = [string]$s.'Last Activity Date'
        $last = $null; if ($lastRaw) { try { $last = ([datetime]$lastRaw).ToUniversalTime() } catch { } }
        $days = if ($last) { [int]($now - $last).TotalDays } else { $null }
        $owner = [string]$s.'Owner Display Name'; $upn = [string]$s.'Owner Principal Name'
        $hidden = ($owner -match '^[0-9A-F]{32}$') -or ($upn -match '^[0-9A-F]{32}$'); if ($hidden) { $concealed = $true; $owner = ''; $upn = '' }
        # Group-connected sites (Teams, M365 groups): the real owners are the group owners, matched by the site URL alias = group mail nickname.
        $alias = ''; if ([string]$s.'Site URL' -match '(?i)/(sites|teams)/([^/]+)') { $alias = $Matches[2].ToLowerInvariant() }
        $ownerSource = 'Site owner'; $grp = $null; if ($alias -and $byAlias.ContainsKey($alias)) { $grp = $byAlias[$alias] }
        if ($grp -and -not $grp.ownersUnknown) {
            $go = @($grp.owners); $ownerSource = 'Group owners'
            $owner = (@($go | ForEach-Object { if ($_.displayName) { $_.displayName } else { $_.userPrincipalName } }) -join '; '); $upn = (@($go | ForEach-Object { $_.userPrincipalName } | Where-Object { $_ }) -join '; ')
        }
        $inactive = (-not $last) -or ($days -ge [int]$t.inactiveSiteDays)
        if ($s.PSObject.Properties['ListOnly'] -and -not $grp) { $hidden = $true }   # owner not known without the usage report: never counted as "no owner"
        $noOwner = [string]::IsNullOrWhiteSpace($owner) -and [string]::IsNullOrWhiteSpace($upn) -and -not $hidden
        $storageGb = if ($s.'Storage Used (Byte)') { [math]::Round([double]$s.'Storage Used (Byte)' / 1GB, 2) } else { 0 }
        $tpl = [string]$s.'Root Web Template'
        $type = if ($grp) { if (@($grp.resourceProvisioningOptions) -contains 'Team') { 'Microsoft Teams team site' } else { 'Microsoft 365 group site' } } elseif ($tpl -match '(?i)communication') { 'Communication site' } elseif ($tpl) { $tpl } else { 'Site' }
        $name = ''; if ([string]$s.'Site URL' -match '(?i)/(sites|teams)/([^/]+)') { $name = $Matches[2] } else { $name = ([string]$s.'Site URL' -replace '^https://', '').TrimEnd('/') }
        if ($grp -and $grp.displayName) { $name = [string]$grp.displayName } elseif ($lst -and $lst.displayName) { $name = [string]$lst.displayName }
        $status = if ($inactive -and $noOwner) { 'Inactive, no owner' } elseif ($inactive) { 'Inactive' } elseif ($noOwner) { 'No owner' } else { 'OK' }
        $action = switch ($status) { 'Inactive, no owner' { 'Archive or delete: nobody owns it and nobody uses it' } 'Inactive' { 'Ask the owner, then archive or delete' } 'No owner' { 'Assign at least two owners' } default { '' } }
        $ownerCount = if ($grp -and -not $grp.ownersUnknown) { @($grp.owners).Count } elseif ($noOwner -or $hidden) { if ($hidden) { $null } else { 0 } } else { 1 }
        $siteRows.Add([pscustomobject]@{
                Site = $name; Url = [string]$s.'Site URL'; Type = $type; Status = $status; Owner = $(if ($hidden -and $s.PSObject.Properties['ListOnly']) { '(unknown - the usage report could not be read)' } elseif ($hidden) { '(names hidden by Microsoft 365 privacy setting)' } elseif ($noOwner) { '(none)' } else { $owner }); OwnerUpn = $upn; OwnerCount = $ownerCount
                LastActivity = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }; DaysInactive = $days; Files = [int]$s.'File Count'; ActiveFiles = [int]$s.'Active File Count'; PageViews = [int]$s.'Page View Count'; StorageGB = $storageGb
                Inactive = $inactive; NoOwner = $noOwner; Action = $action; OwnerSource = $(if ($hidden) { 'Hidden' } else { $ownerSource })
            })
    }
    if ($refresh) { $res.Notes.Add("SharePoint activity comes from the Microsoft 365 usage report, last refreshed by Microsoft on $refresh (it lags 2-3 days). System sites (hubs, search, app catalog, OneDrive) are excluded.") }
    if (@($ctx.sites | Where-Object { $_.'Site Id' -and -not $_.PSObject.Properties['ListOnly'] }).Count -and $ctx.siteList.Count -and -not $ctx.listOnly) { $res.Notes.Add('Microsoft 365 hides site names in usage reports for this customer: the site addresses and names were taken from the SharePoint site list instead.') }
    if ($concealed) { $res.Notes.Add('Microsoft 365 "conceal user, group and site names" is on: owner names in usage reports are hashed. Turn it off in the M365 admin center > Settings > Reports to see real owner names.') }

    # --- groups ---
    $act = @{}; foreach ($a in $ctx.gAct) { $id = [string]$a.'Group Id'; if ($id) { $act[$id] = $a } }
    $gRows = New-Object System.Collections.Generic.List[object]
    foreach ($g in $ctx.groups) {
        $isUnified = @($g.groupTypes) -contains 'Unified'
        $isTeam = @($g.resourceProvisioningOptions) -contains 'Team'
        $type = if ($isTeam) { 'Team' } elseif ($isUnified) { 'Microsoft 365' } elseif ($g.securityEnabled -and $g.mailEnabled) { 'Mail-enabled security' } elseif ($g.securityEnabled) { 'Security' } else { 'Distribution' }
        $owners = @($g.owners)
        $enabledOwners = @($owners | Where-Object { $_.accountEnabled -ne $false })
        $guestOnly = ($owners.Count -gt 0) -and (@($owners | Where-Object { $_.userType -ne 'Guest' }).Count -eq 0)
        $a = $act[[string]$g.id]
        $lastRaw = if ($a) { [string]$a.'Last Activity Date' } else { '' }
        $last = $null; if ($lastRaw) { try { $last = ([datetime]$lastRaw).ToUniversalTime() } catch { } }
        $days = if ($last) { [int]($now - $last).TotalDays } else { $null }
        $created = if ($g.createdDateTime) { ([datetime]$g.createdDateTime).ToUniversalTime() } else { $null }
        $old = $created -and (($now - $created).TotalDays -gt [int]$t.inactiveGroupDays)
        $inactive = $false
        if ($isUnified -and $a) { $inactive = (-not $last -and $old) -or ($days -ge [int]$t.inactiveGroupDays) }
        $members = if ($a -and $a.'Member Count') { [int]$a.'Member Count' } else { $null }
        $ext = if ($a -and $a.'External Member Count') { [int]$a.'External Member Count' } else { 0 }
        $empty = ($isUnified -and $null -ne $members -and $members -eq 0)
        $flags = @()
        if ($g.ownersUnknown) { $flags += 'Owners not readable' } elseif ($owners.Count -eq 0) { $flags += 'No owner' } elseif ($enabledOwners.Count -eq 0) { $flags += 'Only disabled owners' } elseif ($owners.Count -eq 1) { $flags += 'Single owner' }
        if ($guestOnly) { $flags += 'Guest-only owners' }
        if ($inactive) { $flags += 'Inactive' }
        if ($empty) { $flags += 'Empty' }
        if ($ext -gt 0 -and $g.visibility -eq 'Public') { $flags += 'Public with guests' }
        $gRows.Add([pscustomobject]@{
                Name = [string]$g.displayName; Type = $type; Visibility = [string]$g.visibility; Owners = (@($owners | ForEach-Object { if ($_.userPrincipalName) { $_.userPrincipalName } else { $_.displayName } }) -join '; '); OwnerCount = $owners.Count
                Members = $members; ExternalMembers = $ext; LastActivity = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }; DaysInactive = $days
                Created = if ($created) { $created.ToString('yyyy-MM-dd') } else { '' }; Dynamic = [bool]$g.membershipRule; Synced = [bool]$g.onPremisesSyncEnabled; Mail = [string]$g.mail
                NoOwner = ($owners.Count -eq 0 -and -not $g.ownersUnknown); Inactive = $inactive; Empty = $empty; Flags = ($flags -join ', ')
            })
    }
    $gNoOwner = @($gRows | Where-Object { $_.NoOwner -and -not $_.Synced -and $_.Type -in 'Team', 'Microsoft 365', 'Security' })
    $m365NoOwner = @($gRows | Where-Object { $_.NoOwner -and $_.Type -in 'Team', 'Microsoft 365' })
    $gInactive = @($gRows | Where-Object Inactive)
    $gEmpty = @($gRows | Where-Object Empty)
    $sInactive = @($siteRows | Where-Object Inactive)
    $sNoOwner = @($siteRows | Where-Object NoOwner)

    $res.Kpis.Add((New-AsoKpi 'sites' 'SharePoint sites' $siteRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'sitesStorageGB' 'SharePoint storage used (GB)' ([math]::Round(($siteRows | Measure-Object StorageGB -Sum).Sum, 1)) 'info'))
    $res.Kpis.Add((New-AsoKpi 'sitesInactiveNoOwner' 'Inactive sites with no owner' @($siteRows | Where-Object { $_.Status -eq 'Inactive, no owner' }).Count $(if (@($siteRows | Where-Object { $_.Status -eq 'Inactive, no owner' }).Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'inactiveSites' "Inactive sites (>= $($t.inactiveSiteDays)d)" $sInactive.Count $(if ($sInactive.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'sitesNoOwner' 'Sites without owner' $sNoOwner.Count $(if ($sNoOwner.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'groups' 'Groups and teams' $gRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'groupsNoOwner' 'Groups without owner' $gNoOwner.Count $(if ($gNoOwner.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'm365NoOwner' 'M365 groups / Teams without owner' $m365NoOwner.Count $(if ($m365NoOwner.Count) { 'bad' } else { 'ok' })))
    if (-not $ctx.sitesOk) { Set-AsoKpisUnknown $res @('sitesInactiveNoOwner', 'inactiveSites', 'sitesNoOwner') }
    $res.Kpis.Add((New-AsoKpi 'inactiveGroups' 'Inactive M365 groups' $gInactive.Count $(if ($gInactive.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'emptyGroups' 'Empty M365 groups' $gEmpty.Count $(if ($gEmpty.Count) { 'warn' } else { 'ok' })))
    if ($m365NoOwner.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Microsoft 365 groups / Teams without owners' -Count $m365NoOwner.Count -Recommendation 'Assign owners (ownerless groups cannot be governed, expire or be access-reviewed).')) }
    if ($sNoOwner.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'SharePoint sites without an owner' -Count $sNoOwner.Count -Recommendation 'Assign site owners or archive the site.')) }
    $sBoth = @($siteRows | Where-Object { $_.Status -eq 'Inactive, no owner' })
    if ($sBoth.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'SharePoint sites that are inactive AND have no owner' -Detail ((@($sBoth | Select-Object -First 8 -ExpandProperty Site)) -join ', ') -Count $sBoth.Count -Recommendation 'Safe first candidates to archive or delete.')) }
    if ($sInactive.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title "Inactive SharePoint sites (no activity for $($t.inactiveSiteDays)+ days)" -Detail ((@($sInactive | Select-Object -First 8 -ExpandProperty Site)) -join ', ') -Count $sInactive.Count -Recommendation 'Archive or delete after owner confirmation; consider site lifecycle policies.')) }
    if ($gInactive.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Inactive Microsoft 365 groups' -Count $gInactive.Count -Recommendation 'Enable group expiration policy.')) }

    $res.Tables.Add((New-AsoTable 'sites' 'SharePoint sites - what needs action first' @(
                (New-AsoCol Site 'Site'), (New-AsoCol Status 'Status' badge), (New-AsoCol Type 'Type'), (New-AsoCol Owner 'Owner(s)'), (New-AsoCol OwnerCount 'Owners' number), (New-AsoCol LastActivity 'Last activity' date), (New-AsoCol DaysInactive 'Days inactive' number),
                (New-AsoCol StorageGB 'Storage (GB)' number), (New-AsoCol Files 'Files' number), (New-AsoCol Action 'Recommended action'), (New-AsoCol Url 'Address')
            ) @($siteRows | Sort-Object @{e = { switch ($_.Status) { 'Inactive, no owner' { 0 } 'No owner' { 1 } 'Inactive' { 2 } default { 3 } } } }, @{e = { -[int]$_.StorageGB } })))
    $byType = @($siteRows | Group-Object Type | Sort-Object Count -Descending | ForEach-Object { $g = $_.Group; [pscustomobject]@{ Type = $_.Name; Sites = $_.Count; Inactive = @($g | Where-Object Inactive).Count; NoOwner = @($g | Where-Object NoOwner).Count; StorageGB = [math]::Round(($g | Measure-Object StorageGB -Sum).Sum, 1) } })
    $res.Tables.Add((New-AsoTable 'sitetypes' 'SharePoint sites by type' @((New-AsoCol Type 'Type'), (New-AsoCol Sites 'Sites' number), (New-AsoCol Inactive 'Inactive' number), (New-AsoCol NoOwner 'No owner' number), (New-AsoCol StorageGB 'Storage (GB)' number)) $byType))
    $res.Tables.Add((New-AsoTable 'groups' 'Groups and teams' @(
                (New-AsoCol Name 'Name'), (New-AsoCol Type 'Type'), (New-AsoCol Flags 'Flags' badge), (New-AsoCol Owners 'Owners'), (New-AsoCol OwnerCount 'Owner #' number), (New-AsoCol Members 'Members' number), (New-AsoCol ExternalMembers 'Guests' number),
                (New-AsoCol Visibility 'Visibility'), (New-AsoCol LastActivity 'Last activity' date), (New-AsoCol Created 'Created' date), (New-AsoCol Dynamic 'Dynamic'), (New-AsoCol Synced 'Synced from AD')
            ) @($gRows | Sort-Object @{e = { -not $_.Flags } }, Name)))

    # Microsoft Teams: activity, guests and owners per team (Teams usage report; needs Reports.Read.All)
    if (@(Get-AsoMissingScopes -Tenant $Tenant -Needed @('Reports.Read.All')).Count) { $res.Notes.Add('The Teams activity table needs the permission "Reports.Read.All" (it is requested by the Users, licences and risk report).') }
    else {
        Add-AsoSafe $res 'Teams activity' {
            $tAct = @(Get-AsoGraphCsvReport -Tenant $Tenant -Path "/reports/getTeamsTeamActivityDetail(period='D90')" | Where-Object { $_.'Is Deleted' -ne 'True' })
            $gById = @{}; foreach ($g in $ctx.groups) { $gById[[string]$g.id] = $g }
            $tRows = @($tAct | ForEach-Object {
                    $g = $gById[[string]$_.'Team Id']; $own = if ($g) { @($g.owners) } else { @() }
                    $last = $null; if ($_.'Last Activity Date') { try { $last = ([datetime]$_.'Last Activity Date').ToUniversalTime() } catch { } }
                    $days = if ($last) { [int]($now - $last).TotalDays } else { $null }
                    $flags = @(); if ($g -and -not $own.Count) { $flags += 'No owner' }; if ($null -eq $days -or $days -ge [int]$t.inactiveGroupDays) { $flags += 'Inactive' }; if ([int]$_.'Guests' -gt 0 -and [string]$_.'Team Type' -eq 'Public') { $flags += 'Public with guests' }
                    [pscustomobject]@{ Team = $(if ($_.'Team Name') { [string]$_.'Team Name' } elseif ($g) { [string]$g.displayName } else { [string]$_.'Team Id' }); Visibility = [string]$_.'Team Type'; Flags = ($flags -join ', '); Owners = (@($own | ForEach-Object { if ($_.userPrincipalName) { $_.userPrincipalName } else { $_.displayName } }) -join '; ')
                        ActiveUsers = [int]$_.'Active Users'; Guests = [int]$_.'Guests'; ActiveChannels = [int]$_.'Active Channels'; Messages = [int]$_.'Channel Messages' + [int]$_.'Post Messages' + [int]$_.'Reply Messages'; Meetings = [int]$_.'Meetings Organized'
                        LastActivity = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }; DaysInactive = $days }
                } | Sort-Object @{e = { -not $_.Flags } }, Team)
            $tIn = @($tRows | Where-Object { $_.Flags -match 'Inactive' })
            $res.Kpis.Add((New-AsoKpi 'teams' 'Teams' $tRows.Count 'info'))
            $res.Kpis.Add((New-AsoKpi 'teamsInactive' "Inactive teams (>= $($t.inactiveGroupDays)d)" $tIn.Count $(if ($tIn.Count) { 'warn' } else { 'ok' })))
            $res.Kpis.Add((New-AsoKpi 'teamsWithGuests' 'Teams with guests' @($tRows | Where-Object { $_.Guests -gt 0 }).Count 'info'))
            $res.Tables.Add((New-AsoTable 'teams' 'Microsoft Teams (last 90 days)' @((New-AsoCol Team 'Team'), (New-AsoCol Visibility 'Visibility'), (New-AsoCol Flags 'Flags' badge), (New-AsoCol Owners 'Owners'), (New-AsoCol ActiveUsers 'Active users' number), (New-AsoCol Guests 'Guests' number), (New-AsoCol ActiveChannels 'Active channels' number), (New-AsoCol Messages 'Messages' number), (New-AsoCol Meetings 'Meetings' number), (New-AsoCol LastActivity 'Last activity' date), (New-AsoCol DaysInactive 'Days inactive' number)) $tRows))
        }
    }
    $res
}
