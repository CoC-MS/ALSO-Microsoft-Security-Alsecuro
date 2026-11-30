# Inactive SharePoint sites, sites without owners, groups/teams without owners or inactive.

function Invoke-AsoSitesGroupsAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $t = $Config.thresholds
    $res = New-AsoResult -Id 'SitesGroups' -Title 'Sites, groups and teams hygiene' -Tenant $Tenant
    $ctx = @{ sites = @(); gAct = @(); groups = @() }
    $now = (Get-Date).ToUniversalTime()

    Add-AsoSafe $res 'SharePoint site usage' { $ctx.sites = @(Get-AsoGraphCsvReport -Tenant $Tenant -Path "/reports/getSharePointSiteUsageDetail(period='D180')") }
    Add-AsoSafe $res 'Group activity report' { $ctx.gAct = @(Get-AsoGraphCsvReport -Tenant $Tenant -Path "/reports/getOffice365GroupsActivityDetail(period='D180')") }
    Add-AsoSafe $res 'Groups' { $ctx.groups = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/groups?$select=id,displayName,groupTypes,mail,mailEnabled,securityEnabled,visibility,createdDateTime,renewedDateTime,resourceProvisioningOptions,membershipRule,onPremisesSyncEnabled&$expand=owners($select=id,displayName,userPrincipalName,accountEnabled,userType)&$top=100') }

    # --- sites ---
    $siteRows = New-Object System.Collections.Generic.List[object]
    $concealed = $false
    foreach ($s in $ctx.sites) {
        if ($s.'Is Deleted' -eq 'True') { continue }
        $lastRaw = [string]$s.'Last Activity Date'
        $last = $null; if ($lastRaw) { try { $last = ([datetime]$lastRaw).ToUniversalTime() } catch { } }
        $days = if ($last) { [int]($now - $last).TotalDays } else { $null }
        $owner = [string]$s.'Owner Display Name'; $upn = [string]$s.'Owner Principal Name'
        if ($owner -match '^[0-9A-F]{32}$') { $concealed = $true }
        $inactive = (-not $last) -or ($days -ge [int]$t.inactiveSiteDays)
        $noOwner = [string]::IsNullOrWhiteSpace($owner) -and [string]::IsNullOrWhiteSpace($upn)
        $storageMb = if ($s.'Storage Used (Byte)') { [math]::Round([double]$s.'Storage Used (Byte)' / 1MB, 1) } else { 0 }
        $siteRows.Add([pscustomobject]@{
                Url = [string]$s.'Site URL'; Template = [string]$s.'Root Web Template'; Owner = $owner; OwnerUpn = $upn; LastActivity = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }
                DaysInactive = $days; Files = [int]$s.'File Count'; ActiveFiles = [int]$s.'Active File Count'; StorageMB = $storageMb
                Inactive = $inactive; NoOwner = $noOwner; Flags = ((@(if ($inactive) { 'Inactive' }; if ($noOwner) { 'No owner' })) -join ', ')
            })
    }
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
        if ($owners.Count -eq 0) { $flags += 'No owner' } elseif ($enabledOwners.Count -eq 0) { $flags += 'Only disabled owners' } elseif ($owners.Count -eq 1) { $flags += 'Single owner' }
        if ($guestOnly) { $flags += 'Guest-only owners' }
        if ($inactive) { $flags += 'Inactive' }
        if ($empty) { $flags += 'Empty' }
        if ($ext -gt 0 -and $g.visibility -eq 'Public') { $flags += 'Public with guests' }
        $gRows.Add([pscustomobject]@{
                Name = [string]$g.displayName; Type = $type; Visibility = [string]$g.visibility; Owners = (@($owners | ForEach-Object { if ($_.userPrincipalName) { $_.userPrincipalName } else { $_.displayName } }) -join '; '); OwnerCount = $owners.Count
                Members = $members; ExternalMembers = $ext; LastActivity = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }; DaysInactive = $days
                Created = if ($created) { $created.ToString('yyyy-MM-dd') } else { '' }; Dynamic = [bool]$g.membershipRule; Synced = [bool]$g.onPremisesSyncEnabled; Mail = [string]$g.mail
                NoOwner = ($owners.Count -eq 0); Inactive = $inactive; Empty = $empty; Flags = ($flags -join ', ')
            })
    }
    $gNoOwner = @($gRows | Where-Object { $_.NoOwner -and -not $_.Synced -and $_.Type -in 'Team', 'Microsoft 365', 'Security' })
    $m365NoOwner = @($gRows | Where-Object { $_.NoOwner -and $_.Type -in 'Team', 'Microsoft 365' })
    $gInactive = @($gRows | Where-Object Inactive)
    $gEmpty = @($gRows | Where-Object Empty)
    $sInactive = @($siteRows | Where-Object Inactive)
    $sNoOwner = @($siteRows | Where-Object NoOwner)

    $res.Kpis.Add((New-AsoKpi 'sites' 'SharePoint sites' $siteRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'inactiveSites' "Inactive sites (>= $($t.inactiveSiteDays)d)" $sInactive.Count $(if ($sInactive.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'sitesNoOwner' 'Sites without owner' $sNoOwner.Count $(if ($sNoOwner.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'groups' 'Groups and teams' $gRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'groupsNoOwner' 'Groups without owner' $gNoOwner.Count $(if ($gNoOwner.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'm365NoOwner' 'M365 groups / Teams without owner' $m365NoOwner.Count $(if ($m365NoOwner.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'inactiveGroups' 'Inactive M365 groups' $gInactive.Count $(if ($gInactive.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'emptyGroups' 'Empty M365 groups' $gEmpty.Count $(if ($gEmpty.Count) { 'warn' } else { 'ok' })))
    if ($m365NoOwner.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Microsoft 365 groups / Teams without owners' -Count $m365NoOwner.Count -Recommendation 'Assign owners (ownerless groups cannot be governed, expire or be access-reviewed).')) }
    if ($sNoOwner.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'SharePoint sites without an owner' -Count $sNoOwner.Count -Recommendation 'Assign site owners or archive the site.')) }
    if ($sInactive.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Inactive SharePoint sites' -Count $sInactive.Count -Recommendation 'Archive or delete after owner confirmation; consider site lifecycle policies.')) }
    if ($gInactive.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Inactive Microsoft 365 groups' -Count $gInactive.Count -Recommendation 'Enable group expiration policy.')) }

    $res.Tables.Add((New-AsoTable 'sites' 'SharePoint sites' @(
                (New-AsoCol Url 'Site URL'), (New-AsoCol Flags 'Flags' badge), (New-AsoCol Owner 'Owner'), (New-AsoCol OwnerUpn 'Owner UPN'), (New-AsoCol LastActivity 'Last activity' date), (New-AsoCol DaysInactive 'Days inactive' number),
                (New-AsoCol Files 'Files' number), (New-AsoCol ActiveFiles 'Active files' number), (New-AsoCol StorageMB 'Storage (MB)' number), (New-AsoCol Template 'Template')
            ) @($siteRows | Sort-Object @{e = { -not $_.Flags } }, @{e = { -[int]$_.DaysInactive } })))
    $res.Tables.Add((New-AsoTable 'groups' 'Groups and teams' @(
                (New-AsoCol Name 'Name'), (New-AsoCol Type 'Type'), (New-AsoCol Flags 'Flags' badge), (New-AsoCol Owners 'Owners'), (New-AsoCol OwnerCount 'Owner #' number), (New-AsoCol Members 'Members' number), (New-AsoCol ExternalMembers 'Guests' number),
                (New-AsoCol Visibility 'Visibility'), (New-AsoCol LastActivity 'Last activity' date), (New-AsoCol Created 'Created' date), (New-AsoCol Dynamic 'Dynamic'), (New-AsoCol Synced 'Synced from AD')
            ) @($gRows | Sort-Object @{e = { -not $_.Flags } }, Name)))
    $res
}
