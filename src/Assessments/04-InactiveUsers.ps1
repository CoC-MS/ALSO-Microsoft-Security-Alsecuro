# Inactive users: internal / guest / admin.

function Invoke-AsoInactiveUsersAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $t = $Config.thresholds
    $res = New-AsoResult -Id 'InactiveUsers' -Title 'Inactive users (internal, guests, admins)' -Tenant $Tenant
    $ctx = @{ users = @(); adminIds = @(); hasSignIn = $true }
    $sel = 'id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,assignedLicenses,onPremisesSyncEnabled,externalUserState,externalUserStateChangeDateTime,department,jobTitle'
    Add-AsoSafe $res 'Users' {
        try { $ctx.users = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/users?`$select=$sel,signInActivity&`$top=500") }
        catch {
            if ((Get-AsoStatusCode $_) -in 400, 403) {
                $ctx.hasSignIn = $false
                $res.Notes.Add('Sign-in activity is unavailable (requires Entra ID P1/P2 and AuditLog.Read.All). Inactivity is estimated from account creation date only.')
                $ctx.users = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/users?`$select=$sel&`$top=500")
            } else { throw }
        }
    }
    Add-AsoSafe $res 'Administrators' {
        $ctx.adminIds = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/roleManagement/directory/roleAssignments?$select=principalId' | ForEach-Object { [string]$_.principalId } | Select-Object -Unique)
    }
    $admins = @{}; foreach ($a in $ctx.adminIds) { $admins[$a] = $true }
    $now = (Get-Date).ToUniversalTime()

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($u in $ctx.users) {
        $cat = if ($admins.ContainsKey([string]$u.id)) { 'Admin' } elseif ($u.userType -eq 'Guest') { 'Guest' } else { 'Internal' }
        $threshold = switch ($cat) { 'Admin' { [int]$t.inactiveAdminDays } 'Guest' { [int]$t.inactiveGuestDays } default { [int]$t.inactiveUserDays } }
        $dates = @($u.signInActivity.lastSignInDateTime, $u.signInActivity.lastNonInteractiveSignInDateTime, $u.signInActivity.lastSuccessfulSignInDateTime) | Where-Object { $_ } | ForEach-Object { ([datetime]$_).ToUniversalTime() }
        $last = if ($dates) { ($dates | Sort-Object -Descending | Select-Object -First 1) } else { $null }
        $created = if ($u.createdDateTime) { ([datetime]$u.createdDateTime).ToUniversalTime() } else { $null }
        $days = if ($last) { [int]($now - $last).TotalDays } else { $null }
        $ageDays = if ($created) { [int]($now - $created).TotalDays } else { $null }
        $never = (-not $last) -and $ctx.hasSignIn
        $inactive = if ($last) { $days -ge $threshold } elseif ($ctx.hasSignIn) { ($null -ne $ageDays -and $ageDays -ge $threshold) } else { ($null -ne $ageDays -and $ageDays -ge $threshold) }
        $pending = ($u.externalUserState -eq 'PendingAcceptance')
        $pendingOld = $pending -and $u.externalUserStateChangeDateTime -and (([datetime]$u.externalUserStateChangeDateTime).ToUniversalTime() -lt $now.AddDays(-[int]$t.pendingGuestInviteDays))
        $licensed = @($u.assignedLicenses).Count -gt 0
        $reason = @()
        if ($never) { $reason += 'Never signed in' } elseif ($inactive) { $reason += "No sign-in for $days days" }
        if ($pendingOld) { $reason += 'Invitation pending' }
        if ($inactive -and $licensed) { $reason += 'Licensed' }
        if ($u.accountEnabled -eq $false -and $licensed) { $reason += 'Disabled but licensed' }
        $rows.Add([pscustomobject]@{
                Category = $cat; Name = [string]$u.displayName; Upn = [string]$u.userPrincipalName; Enabled = [bool]$u.accountEnabled; Licensed = $licensed
                LastSignIn = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }; DaysInactive = $days; NeverSignedIn = $never; Created = if ($created) { $created.ToString('yyyy-MM-dd') } else { '' }
                Synced = [bool]$u.onPremisesSyncEnabled; InvitationState = [string]$u.externalUserState; Department = [string]$u.department
                Inactive = [bool]($inactive -or $pendingOld -or ($u.accountEnabled -eq $false -and $licensed)); Reason = ($reason -join '; ')
            })
    }
    $inact = @($rows | Where-Object Inactive)
    $iInt = @($inact | Where-Object { $_.Category -eq 'Internal' -and $_.Enabled })
    $iGuest = @($inact | Where-Object { $_.Category -eq 'Guest' })
    $iAdmin = @($inact | Where-Object { $_.Category -eq 'Admin' -and $_.Enabled })
    $lic = @($inact | Where-Object { $_.Licensed })
    $res.Kpis.Add((New-AsoKpi 'users' 'Total users' $rows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'guests' 'Guests' @($rows | Where-Object Category -eq 'Guest').Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'inactiveInternal' "Inactive internal users (>= $($t.inactiveUserDays)d)" $iInt.Count $(if ($iInt.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'inactiveGuests' "Inactive guests (>= $($t.inactiveGuestDays)d)" $iGuest.Count $(if ($iGuest.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'inactiveAdmins' "Inactive admins (>= $($t.inactiveAdminDays)d)" $iAdmin.Count $(if ($iAdmin.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'inactiveLicensed' 'Inactive but licensed' $lic.Count $(if ($lic.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'neverSignedIn' 'Never signed in' @($rows | Where-Object NeverSignedIn).Count 'info'))
    if ($iAdmin.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Inactive administrator accounts' -Detail ((@($iAdmin | Select-Object -First 8 -ExpandProperty Upn)) -join ', ') -Count $iAdmin.Count -Recommendation 'Disable or remove role assignments from unused admin accounts.')) }
    if ($iGuest.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Inactive or never-accepted guest accounts' -Count $iGuest.Count -Recommendation 'Run guest access reviews; remove stale guests.')) }
    if ($iInt.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Inactive internal accounts' -Count $iInt.Count -Recommendation 'Disable, reclaim licences, and delete after retention period.')) }
    if ($lic.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Licences assigned to inactive accounts' -Count $lic.Count -Recommendation 'Reclaim licences to reduce cost.')) }

    $cols = @((New-AsoCol Category 'Category' badge), (New-AsoCol Name 'Name'), (New-AsoCol Upn 'UPN'), (New-AsoCol Enabled 'Enabled'), (New-AsoCol Licensed 'Licensed'), (New-AsoCol LastSignIn 'Last sign-in' date), (New-AsoCol DaysInactive 'Days inactive' number),
        (New-AsoCol Created 'Created' date), (New-AsoCol Synced 'Synced from AD'), (New-AsoCol InvitationState 'Invitation'), (New-AsoCol Department 'Department'), (New-AsoCol Reason 'Reason'))
    $res.Tables.Add((New-AsoTable 'inactive' 'Inactive accounts' $cols @($inact | Sort-Object Category, @{e = { -[int]$_.DaysInactive } })))
    $res.Tables.Add((New-AsoTable 'all' 'All users (with activity)' $cols @($rows | Sort-Object Category, Name)))
    $res
}
