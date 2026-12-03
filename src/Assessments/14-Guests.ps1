# Guest (B2B) inventory: who the guests are, where they come from, who invited them, whether they ever accepted / signed in,
# which groups / Teams they are in and whether they hold admin roles. Also guests per source domain.

function Invoke-AsoGuestsAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'Guests' -Title 'Guest users' -Tenant $Tenant
    $now = (Get-Date).ToUniversalTime()
    $inactiveDays = 90; try { if ($Config.thresholds.inactiveGuestDays) { $inactiveDays = [int]$Config.thresholds.inactiveGuestDays } elseif ($Config.thresholds.inactiveUserDays) { $inactiveDays = [int]$Config.thresholds.inactiveUserDays } } catch { }
    $c = @{ guests = @(); invitedBy = @{}; groups = @{}; roles = @{}; signIn = $true; auditOk = $false }
    $sel = 'id,displayName,userPrincipalName,mail,userType,accountEnabled,createdDateTime,externalUserState,externalUserStateChangeDateTime,creationType,companyName'

    Add-AsoSafe $res 'Guests' {
        $u = "/users?`$filter=userType eq 'Guest'&`$select=$sel"
        try { $c.guests = @(Invoke-AsoGraph -Tenant $Tenant -Uri "$u,signInActivity&`$top=999") }
        catch {
            if (-not (Test-AsoLicenceError $_.Exception.Message)) { throw }
            $c.signIn = $false; $c.guests = @(Invoke-AsoGraph -Tenant $Tenant -Uri "$u&`$top=999")
            $res.Notes.Add('Guest sign-in dates need Entra ID P1 (or the AuditLog.Read.All permission); "inactive" is not evaluated.')
        }
        $c.guests = @($c.guests | Where-Object { [string]$_.userType -eq 'Guest' })
    }
    Add-AsoSafe $res 'Invitations (audit log)' {
        $since = $now.AddDays(-30).ToString('yyyy-MM-ddTHH:mm:ssZ')
        try {
            foreach ($a in @(Invoke-AsoGraph -Tenant $Tenant -Uri "/auditLogs/directoryAudits?`$filter=activityDisplayName eq 'Invite external user' and activityDateTime ge $since&`$top=500" -MaxItems 5000)) {
                $by = if ($a.initiatedBy.user) { [string]$a.initiatedBy.user.userPrincipalName } elseif ($a.initiatedBy.app) { "App: $($a.initiatedBy.app.displayName)" } else { '' }
                foreach ($t in @($a.targetResources)) { if ($t.id -and -not $c.invitedBy.ContainsKey([string]$t.id)) { $c.invitedBy[[string]$t.id] = $by } }
            }
            $c.auditOk = $true
        } catch { if (Test-AsoLicenceError $_.Exception.Message) { $res.Notes.Add('"Invited by" needs the AuditLog.Read.All permission and Entra ID P1; the column is empty.') } else { throw } }
    }
    Add-AsoSafe $res 'Guest roles' {
        $defs = @{}; foreach ($d in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId')) { $defs[[string]$d.id] = [string]$d.displayName; if ($d.templateId) { $defs[[string]$d.templateId] = [string]$d.displayName } }
        foreach ($a in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleAssignments?$filter=directoryScopeId eq ''/''')) { $p = [string]$a.principalId; if ($p) { $n = $defs[[string]$a.roleDefinitionId]; if (-not $n) { $n = 'Admin role' }; if (-not $c.roles.ContainsKey($p)) { $c.roles[$p] = @() }; $c.roles[$p] += $n } }
    }
    # Memberships: one $batch call per 20 guests; capped so a tenant with tens of thousands of guests stays fast.
    $cap = 1500
    Add-AsoSafe $res 'Guest memberships' {
        $list = @($c.guests | Select-Object -First $cap)
        if ($list.Count) {
            $reqs = @($list | ForEach-Object { @{ id = [string]$_.id; url = "/users/$($_.id)/memberOf?`$select=id,displayName,groupTypes,resourceProvisioningOptions,securityEnabled,isAssignableToRole&`$top=200" } })
            $b = Invoke-AsoGraphBatch -Tenant $Tenant -Requests $reqs
            foreach ($g in $list) { $r = $b[[string]$g.id]; if ($r) { $c.groups[[string]$g.id] = @(@($r.value) | Where-Object { [string]$_.'@odata.type' -ne '#microsoft.graph.directoryRole' }) } }
        }
        if ($c.guests.Count -gt $cap) { $res.Notes.Add("Group memberships were read for the first $cap of $($c.guests.Count) guests.") }
    }

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($g in $c.guests) {
        $id = [string]$g.id
        $mail = if ($g.mail) { [string]$g.mail } else { ([string]$g.userPrincipalName -replace '#EXT#.*$', '' -replace '_([^_]+)$', '@$1') }
        $dom = if ($mail -match '@(.+)$') { $Matches[1].ToLowerInvariant() } else { '' }
        $state = if ($g.externalUserState) { [string]$g.externalUserState } else { 'Accepted' }
        $created = ConvertTo-AsoDay $g.createdDateTime
        $si = $g.signInActivity
        $last = @((ConvertTo-AsoDay $(if ($si) { $si.lastSignInDateTime })), (ConvertTo-AsoDay $(if ($si) { $si.lastNonInteractiveSignInDateTime })) | Where-Object { $_ } | Sort-Object -Descending)[0]
        $days = if ($last) { [int]($now - $last).TotalDays } else { $null }
        $age = if ($created) { [int]($now - $created).TotalDays } else { $null }
        $pendingOld = ($state -eq 'PendingAcceptance') -and $null -ne $age -and $age -gt 30
        $inactive = $c.signIn -and [bool]$g.accountEnabled -and $state -ne 'PendingAcceptance' -and ((-not $last -and $null -ne $age -and $age -gt $inactiveDays) -or ($null -ne $days -and $days -ge $inactiveDays))
        $grp = if ($c.groups.ContainsKey($id)) { @($c.groups[$id]) } else { @() }
        $teams = @($grp | Where-Object { @($_.resourceProvisioningOptions) -contains 'Team' })
        $priv = @($grp | Where-Object { $_.isAssignableToRole })
        $roles = if ($c.roles.ContainsKey($id)) { @($c.roles[$id]) } else { @() }
        $flags = @()
        if ($roles.Count) { $flags += 'Admin role' }
        if ($priv.Count) { $flags += 'In role-assignable group' }
        if ($pendingOld) { $flags += 'Invitation not accepted (30+ days)' }
        if ($inactive) { $flags += 'Inactive' }
        if (-not $g.accountEnabled) { $flags += 'Disabled' }
        $rows.Add([pscustomobject]@{
                Name = [string]$g.displayName; Mail = $mail; Domain = $dom; Company = [string]$g.companyName; State = $state; Enabled = [bool]$g.accountEnabled; Flags = ($flags -join ', ')
                InvitedBy = [string]$c.invitedBy[$id]; Created = if ($created) { $created.ToString('yyyy-MM-dd') } else { '' }; LastSignIn = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }; DaysSinceSignIn = $days
                Groups = @($grp).Count; Teams = (@($teams | ForEach-Object { $_.displayName }) -join '; '); GroupNames = (@($grp | Select-Object -First 15 | ForEach-Object { $_.displayName }) -join '; '); Roles = ($roles -join '; ')
                Inactive = $inactive; PendingOld = $pendingOld; Privileged = [bool]($roles.Count -or $priv.Count)
            })
    }
    $dRows = @($rows | Group-Object Domain | ForEach-Object { $x = $_.Group; [pscustomobject]@{ Domain = $(if ($_.Name) { $_.Name } else { '(unknown)' }); Guests = $_.Count; Pending = @($x | Where-Object { $_.State -eq 'PendingAcceptance' }).Count; Inactive = @($x | Where-Object Inactive).Count; InTeams = @($x | Where-Object { $_.Teams }).Count; Privileged = @($x | Where-Object Privileged).Count } } | Sort-Object Guests -Descending)

    $inact = @($rows | Where-Object Inactive); $pend = @($rows | Where-Object PendingOld); $priv = @($rows | Where-Object Privileged)
    $res.Kpis.Add((New-AsoKpi 'guests' 'Guest users' $rows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'guestDomains' 'Guest source domains' $dRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'guestsInactive' "Inactive guests (>= $inactiveDays d)" $inact.Count $(if ($inact.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'guestsPending' 'Invitations not accepted (30+ days)' $pend.Count $(if ($pend.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'guestsPrivileged' 'Guests with admin roles / in role-assignable groups' $priv.Count $(if ($priv.Count) { 'bad' } else { 'ok' })))
    if ($priv.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Guests with admin roles or in role-assignable groups' -Detail ((@($priv | Select-Object -First 8 -ExpandProperty Mail)) -join ', ') -Count $priv.Count -Recommendation 'Remove the roles from guests; use GDAP or a member admin account for partners.' -Key 'guestsPrivileged')) }
    if ($inact.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title "Guests with no sign-in for $inactiveDays+ days" -Count $inact.Count -Recommendation 'Remove them or set up Entra access reviews for guests.' -Key 'guestsInactive')) }
    if ($pend.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Guest invitations never accepted (30+ days)' -Count $pend.Count -Recommendation 'Delete the pending guest accounts.' -Key 'guestsPending')) }
    $res.Tables.Add((New-AsoTable 'guests' 'Guest users' @(
                (New-AsoCol Name 'Name'), (New-AsoCol Mail 'E-mail'), (New-AsoCol Domain 'Domain'), (New-AsoCol State 'Invitation' badge), (New-AsoCol Flags 'Flags' badge), (New-AsoCol InvitedBy 'Invited by (30 days)'), (New-AsoCol Created 'Created' date),
                (New-AsoCol LastSignIn 'Last sign-in' date), (New-AsoCol DaysSinceSignIn 'Days since sign-in' number), (New-AsoCol Groups 'Groups' number), (New-AsoCol Teams 'Teams'), (New-AsoCol Roles 'Admin roles'), (New-AsoCol GroupNames 'Group names')
            ) @($rows | Sort-Object @{e = { -not $_.Privileged } }, @{e = { -not $_.Flags } }, Name)))
    $res.Tables.Add((New-AsoTable 'guestdomains' 'Guests per source domain' @((New-AsoCol Domain 'Domain'), (New-AsoCol Guests 'Guests' number), (New-AsoCol Pending 'Not accepted' number), (New-AsoCol Inactive 'Inactive' number), (New-AsoCol InTeams 'In Teams' number), (New-AsoCol Privileged 'Privileged' number)) $dRows))
    $res
}
