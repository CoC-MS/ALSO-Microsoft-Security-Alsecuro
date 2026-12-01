# Enterprise application assessment: permissions (application + delegated), credentials, owners, dangerous grants.

$script:AsoMsTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
$script:AsoDangerMap = $null

function Get-AsoDangerMap {
    if ($script:AsoDangerMap) { return $script:AsoDangerMap }
    $raw = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/dangerous-permissions.json')
    $m = @{ application = @{}; delegated = @{}; wildcards = @() }
    foreach ($kind in 'application', 'delegated') {
        foreach ($sev in 'Critical', 'High', 'Medium') {
            foreach ($n in @($raw.$kind.$sev)) { if ($n -and -not $m[$kind].ContainsKey($n)) { $m[$kind][$n] = $sev } }
        }
    }
    foreach ($sev in 'Critical', 'High', 'Medium') { foreach ($w in @($raw.wildcardPatterns.$sev)) { $m.wildcards += [pscustomobject]@{ Pattern = $w; Severity = $sev } } }
    $script:AsoDangerMap = $m
    $m
}

function Get-AsoPermissionSeverity([string]$Name, [ValidateSet('application', 'delegated')][string]$Kind) {
    $m = Get-AsoDangerMap
    if ($m[$Kind].ContainsKey($Name)) { return $m[$Kind][$Name] }
    foreach ($w in $m.wildcards) { if ($Name -like $w.Pattern) { return $w.Severity } }
    $null
}

function Get-AsoSeverityRank([string]$Sev) { switch ($Sev) { 'Critical' { 4 } 'High' { 3 } 'Medium' { 2 } 'Low' { 1 } default { 0 } } }

function Invoke-AsoEnterpriseAppsAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $t = $Config.thresholds
    $res = New-AsoResult -Id 'EnterpriseApps' -Title 'Enterprise application assessment' -Tenant $Tenant
    $now = (Get-Date).ToUniversalTime()

    $ctx = @{ sps = @(); appRegs = @(); grants = @() }; $resNames = @{}

    Add-AsoSafe $res 'Service principals' {
        $ctx.sps = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId,accountEnabled,servicePrincipalType,tags,createdDateTime,appRoleAssignmentRequired,verifiedPublisher,passwordCredentials,keyCredentials&$expand=owners($select=id,displayName,userPrincipalName,userType)&$top=100')
    }
    Add-AsoSafe $res 'App registrations' {
        $ctx.appRegs = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials,createdDateTime,signInAudience&$expand=owners($select=id,displayName,userPrincipalName,userType)&$top=100')
    }
    Add-AsoSafe $res 'Delegated permission grants' {
        $ctx.grants = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/oauth2PermissionGrants')
    }
    $sps = @($ctx.sps); $appRegs = @($ctx.appRegs); $grants = @($ctx.grants)

    $spById = @{}; foreach ($s in $sps) { $spById[[string]$s.id] = $s }
    $regByAppId = @{}; foreach ($a in $appRegs) { $regByAppId[[string]$a.appId] = $a }

    $apps = @($sps | Where-Object { $_.servicePrincipalType -eq 'Application' })
    $thirdParty = @($apps | Where-Object { $script:AsoMsTenants -notcontains ([string]$_.appOwnerOrganizationId) })
    $msApps = $apps.Count - $thirdParty.Count

    # --- application permissions (app role assignments) via $batch ---
    $assignments = @{}   # spId -> list
    Add-AsoSafe $res 'Application permissions' {
        $reqs = @($thirdParty | ForEach-Object { @{ id = [string]$_.id; url = "/servicePrincipals/$($_.id)/appRoleAssignments?`$select=id,appRoleId,resourceId,resourceDisplayName&`$top=200" } })
        if ($reqs.Count -gt 0) {
            $b = Invoke-AsoGraphBatch -Tenant $Tenant -Requests $reqs
            foreach ($k in $b.Keys) { if ($b[$k]) { $assignments[$k] = @($b[$k].value) } }
        }
    }
    # resolve role/scope ids -> names for every referenced resource SP
    $roleNames = @{}   # "resourceId|roleId" -> value
    Add-AsoSafe $res 'Permission names' {
        $resIds = @(@($assignments.Values | ForEach-Object { $_ } | ForEach-Object { [string]$_.resourceId }) + @($grants | ForEach-Object { [string]$_.resourceId }) | Where-Object { $_ } | Select-Object -Unique)
        $reqs = @($resIds | ForEach-Object { @{ id = $_; url = "/servicePrincipals/$_`?`$select=id,displayName,appRoles" } })
        if ($reqs.Count -gt 0) {
            $b = Invoke-AsoGraphBatch -Tenant $Tenant -Requests $reqs
            foreach ($k in $b.Keys) {
                if ($b[$k]) {
                    $resNames[$k] = $b[$k].displayName
                    foreach ($r in @($b[$k].appRoles)) { $roleNames["$k|$($r.id)"] = [string]$r.value }
                }
            }
        }
    }

    # --- build tables ---
    $permRows = New-Object System.Collections.Generic.List[object]
    $credRows = New-Object System.Collections.Generic.List[object]
    $ownerRows = New-Object System.Collections.Generic.List[object]
    $appRows = New-Object System.Collections.Generic.List[object]

    $grantsByClient = @{}; foreach ($g in $grants) { $k = [string]$g.clientId; if (-not $grantsByClient.ContainsKey($k)) { $grantsByClient[$k] = New-Object System.Collections.Generic.List[object] }; $grantsByClient[$k].Add($g) }

    $credFn = {
        param($AppName, $AppId, $Cred, $Type, $Source)
        $start = if ($Cred.startDateTime) { ([datetime]$Cred.startDateTime).ToUniversalTime() } else { $null }
        $end = if ($Cred.endDateTime) { ([datetime]$Cred.endDateTime).ToUniversalTime() } else { $null }
        $life = if ($start -and $end) { [int]($end - $start).TotalDays } else { $null }
        $left = if ($end) { [int]($end - $now).TotalDays } else { $null }
        $maxLife = if ($Type -eq 'Secret') { [int]$t.secretMaxLifetimeDays } else { [int]$t.certMaxLifetimeDays }
        $flags = @()
        if ($end -and $end -lt $now) { $flags += 'Expired' }
        elseif ($end -and $left -le [int]$t.credentialExpiringSoonDays) { $flags += 'Expiring soon' }
        if ($life -and $life -gt $maxLife) { $flags += 'Long-lived' }
        $status = if ($flags -contains 'Expired') { 'Expired' } elseif ($flags -contains 'Expiring soon') { 'Expiring soon' } elseif ($flags -contains 'Long-lived') { 'Long-lived' } else { 'OK' }
        [pscustomobject]@{
            App = $AppName; AppId = $AppId; Type = $Type; Name = [string]$Cred.displayName; Source = $Source
            Start = if ($start) { $start.ToString('yyyy-MM-dd') } else { '' }; End = if ($end) { $end.ToString('yyyy-MM-dd') } else { '' }
            LifetimeDays = $life; DaysToExpiry = $left; Status = $status; Flags = ($flags -join ', ')
        }
    }

    $enrichedApps = @{}
    foreach ($sp in $thirdParty) {
        $reg = $regByAppId[[string]$sp.appId]
        $owners = @($sp.owners); if ($owners.Count -eq 0 -and $reg) { $owners = @($reg.owners) }
        foreach ($o in $owners) { $ownerRows.Add([pscustomobject]@{ App = $sp.displayName; Owner = $o.displayName; Upn = $o.userPrincipalName; Type = if ($o.userType) { $o.userType } else { 'ServicePrincipal' } }) }

        $myCreds = New-Object System.Collections.Generic.List[object]
        foreach ($c in @($sp.passwordCredentials)) { $myCreds.Add((& $credFn $sp.displayName $sp.appId $c 'Secret' 'Enterprise app')) }
        foreach ($c in @($sp.keyCredentials)) { $myCreds.Add((& $credFn $sp.displayName $sp.appId $c 'Certificate' 'Enterprise app')) }
        if ($reg) {
            foreach ($c in @($reg.passwordCredentials)) { $myCreds.Add((& $credFn $sp.displayName $sp.appId $c 'Secret' 'App registration')) }
            foreach ($c in @($reg.keyCredentials)) { $myCreds.Add((& $credFn $sp.displayName $sp.appId $c 'Certificate' 'App registration')) }
        }
        foreach ($c in $myCreds) { $credRows.Add($c) }

        $myPerms = New-Object System.Collections.Generic.List[object]
        foreach ($a in @($assignments[[string]$sp.id])) {
            $name = $roleNames["$($a.resourceId)|$($a.appRoleId)"]; if (-not $name) { $name = "($($a.appRoleId))" }
            $myPerms.Add([pscustomobject]@{ App = $sp.displayName; Kind = 'Application'; Resource = [string]$(if ($resNames[[string]$a.resourceId]) { $resNames[[string]$a.resourceId] } else { $a.resourceDisplayName }); Permission = $name
                    Severity = [string](Get-AsoPermissionSeverity $name 'application'); Consent = 'Admin (no user)'; Scope = 'Tenant-wide' })
        }
        $myGrants = if ($grantsByClient.ContainsKey([string]$sp.id)) { $grantsByClient[[string]$sp.id].ToArray() } else { @() }
        foreach ($g in $myGrants) {
            foreach ($scope in @(([string]$g.scope).Split(' ', [StringSplitOptions]::RemoveEmptyEntries))) {
                $consent = if ($g.consentType -eq 'AllPrincipals') { 'Admin (all users)' } else { 'User' }
                $myPerms.Add([pscustomobject]@{ App = $sp.displayName; Kind = 'Delegated'; Resource = [string]$resNames[[string]$g.resourceId]; Permission = $scope
                        Severity = [string](Get-AsoPermissionSeverity $scope 'delegated'); Consent = $consent; Scope = if ($g.consentType -eq 'AllPrincipals') { 'All users' } else { "1 user" } })
            }
        }
        foreach ($p in $myPerms) { $permRows.Add($p) }

        $maxSev = ($myPerms | Where-Object { $_.Severity } | Sort-Object { Get-AsoSeverityRank $_.Severity } -Descending | Select-Object -First 1).Severity
        $critApp = @($myPerms | Where-Object { $_.Kind -eq 'Application' -and $_.Severity -eq 'Critical' }).Count
        $highApp = @($myPerms | Where-Object { $_.Kind -eq 'Application' -and $_.Severity -eq 'High' }).Count
        $dangerDel = @($myPerms | Where-Object { $_.Kind -eq 'Delegated' -and $_.Severity -in 'Critical', 'High' -and $_.Consent -eq 'Admin (all users)' }).Count
        $expired = @($myCreds | Where-Object { $_.Status -eq 'Expired' }).Count
        $soon = @($myCreds | Where-Object { $_.Status -eq 'Expiring soon' }).Count
        $long = @($myCreds | Where-Object { $_.Flags -like '*Long-lived*' }).Count

        $score = [math]::Min(100, $critApp * 35 + $highApp * 8 + $dangerDel * 10 + $(if ($owners.Count -eq 0) { 10 } else { 0 }) + $expired * 3 + $long * 5 + $(if ($sp.accountEnabled -eq $false) { -10 } else { 0 }))
        $risk = if ($critApp -gt 0 -or $score -ge 60) { 'Critical' } elseif ($score -ge 30) { 'High' } elseif ($score -ge 10) { 'Medium' } else { 'Low' }

        $appRows.Add([pscustomobject]@{
                Name = $sp.displayName; AppId = $sp.appId; Publisher = [string]$(if ($sp.verifiedPublisher.displayName) { $sp.verifiedPublisher.displayName } elseif ($sp.appOwnerOrganizationId -ieq $Tenant.TenantId) { '(this tenant)' } else { '(unverified)' })
                Enabled = [bool]($sp.accountEnabled -ne $false); Owners = (@($owners | ForEach-Object { if ($_.userPrincipalName) { $_.userPrincipalName } else { $_.displayName } }) -join '; '); OwnerCount = $owners.Count
                AppPerms = @($myPerms | Where-Object Kind -eq 'Application').Count; DelegatedPerms = @($myPerms | Where-Object Kind -eq 'Delegated').Count
                DangerousPerms = @($myPerms | Where-Object { $_.Severity -in 'Critical', 'High' }).Count; TopPermissionSeverity = [string]$maxSev
                Secrets = @($myCreds | Where-Object Type -eq 'Secret').Count; Certificates = @($myCreds | Where-Object Type -eq 'Certificate').Count
                ExpiredCreds = $expired; ExpiringCreds = $soon; LongLivedCreds = $long
                AssignmentRequired = [bool]$sp.appRoleAssignmentRequired; Created = if ($sp.createdDateTime) { ([datetime]$sp.createdDateTime).ToString('yyyy-MM-dd') } else { '' }
                RiskScore = $score; Risk = $risk
            })
    }

    # credentials of in-tenant app registrations without an enterprise app row (still relevant)
    $seen = @{}; foreach ($sp in $thirdParty) { $seen[[string]$sp.appId] = $true }
    foreach ($reg in $appRegs) {
        if ($seen.ContainsKey([string]$reg.appId)) { continue }
        foreach ($c in @($reg.passwordCredentials)) { $credRows.Add((& $credFn $reg.displayName $reg.appId $c 'Secret' 'App registration (no enterprise app)')) }
        foreach ($c in @($reg.keyCredentials)) { $credRows.Add((& $credFn $reg.displayName $reg.appId $c 'Certificate' 'App registration (no enterprise app)')) }
    }

    # --- KPIs / findings ---
    $critApps = @($appRows | Where-Object { $_.Risk -eq 'Critical' })
    $noOwner = @($appRows | Where-Object { $_.OwnerCount -eq 0 })
    $expiredC = @($credRows | Where-Object { $_.Status -eq 'Expired' })
    $soonC = @($credRows | Where-Object { $_.Status -eq 'Expiring soon' })
    $longC = @($credRows | Where-Object { $_.Flags -like '*Long-lived*' })
    $dangerApp = @($permRows | Where-Object { $_.Kind -eq 'Application' -and $_.Severity -in 'Critical', 'High' } | Select-Object -ExpandProperty App -Unique)
    $dangerDelApps = @($permRows | Where-Object { $_.Kind -eq 'Delegated' -and $_.Severity -in 'Critical', 'High' -and $_.Consent -eq 'Admin (all users)' } | Select-Object -ExpandProperty App -Unique)

    $res.Kpis.Add((New-AsoKpi 'apps' 'Third-party / custom enterprise apps' $appRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'riskCritical' 'Apps with critical risk' $critApps.Count $(if ($critApps.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'dangerousAppPerms' 'Apps with dangerous application permissions' $dangerApp.Count $(if ($dangerApp.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'appsWithOwner' 'Apps with an owner' ($appRows.Count - $noOwner.Count) 'info'))
    $res.Kpis.Add((New-AsoKpi 'noOwner' 'Apps without owner' $noOwner.Count $(if ($noOwner.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'expiredCreds' 'Expired credentials' $expiredC.Count $(if ($expiredC.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'expiringCreds' "Credentials expiring <= $($t.credentialExpiringSoonDays)d" $soonC.Count $(if ($soonC.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'longLivedCreds' 'Long-lived credentials' $longC.Count $(if ($longC.Count) { 'warn' } else { 'ok' })))

    if ($critApps.Count) {
        $names = (@($critApps | Select-Object -First 8 -ExpandProperty Name)) -join ', '
        $res.Findings.Add((New-AsoFinding -Severity Critical -Title 'Apps with critical permissions' -Detail $names -Count $critApps.Count -Recommendation 'Review necessity; remove tenant-wide high-privilege app roles or replace with scoped alternatives (e.g. Sites.Selected).'))
    }
    if ($dangerDelApps.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Admin-consented (all users) delegated high-privilege scopes' -Detail ((@($dangerDelApps | Select-Object -First 8)) -join ', ') -Count $dangerDelApps.Count -Recommendation 'Revoke the grant or restrict with app assignment + user consent policy.')) }
    if ($noOwner.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Enterprise apps without an owner' -Detail ((@($noOwner | Select-Object -First 8 -ExpandProperty Name)) -join ', ') -Count $noOwner.Count -Recommendation 'Assign at least two owners or retire the app.')) }
    if ($expiredC.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Expired secrets / certificates still present' -Count $expiredC.Count -Recommendation 'Remove expired credentials to reduce clutter and avoid outages from missed rotation.')) }
    if ($longC.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Long-lived credentials' -Detail "Secrets > $($t.secretMaxLifetimeDays)d or certificates > $($t.certMaxLifetimeDays)d" -Count $longC.Count -Recommendation 'Rotate to shorter lifetimes; prefer certificates / managed identities / workload identity federation.')) }
    $res.Notes.Add("$msApps Microsoft first-party service principals were excluded from the analysis.")

    $res.Tables.Add((New-AsoTable 'apps' 'Enterprise applications' @(
                (New-AsoCol Name 'Application'), (New-AsoCol Risk 'Risk' badge), (New-AsoCol RiskScore 'Score' number), (New-AsoCol Publisher 'Publisher'), (New-AsoCol Enabled 'Enabled'),
                (New-AsoCol Owners 'Owners'), (New-AsoCol OwnerCount 'Owner #' number), (New-AsoCol AppPerms 'App perms' number), (New-AsoCol DelegatedPerms 'Delegated perms' number),
                (New-AsoCol DangerousPerms 'Dangerous perms' number), (New-AsoCol TopPermissionSeverity 'Top perm severity' badge), (New-AsoCol Secrets 'Secrets' number), (New-AsoCol Certificates 'Certs' number),
                (New-AsoCol ExpiredCreds 'Expired' number), (New-AsoCol ExpiringCreds 'Expiring' number), (New-AsoCol LongLivedCreds 'Long-lived' number), (New-AsoCol AssignmentRequired 'Assignment required'), (New-AsoCol Created 'Created' date), (New-AsoCol AppId 'App ID')
            ) @($appRows | Sort-Object RiskScore -Descending)))
    $res.Tables.Add((New-AsoTable 'permissions' 'Permissions (application and delegated)' @(
                (New-AsoCol App 'Application'), (New-AsoCol Kind 'Type'), (New-AsoCol Resource 'Resource API'), (New-AsoCol Permission 'Permission'), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Consent 'Consent'), (New-AsoCol Scope 'Scope')
            ) @($permRows | Sort-Object @{e = { Get-AsoSeverityRank $_.Severity }; Descending = $true }, App) 'Dangerous permissions are flagged using config/dangerous-permissions.json.'))
    $res.Tables.Add((New-AsoTable 'credentials' 'Secrets and certificates' @(
                (New-AsoCol App 'Application'), (New-AsoCol Type 'Type'), (New-AsoCol Name 'Credential name'), (New-AsoCol Status 'Status' badge), (New-AsoCol Start 'Start' date), (New-AsoCol End 'End' date),
                (New-AsoCol LifetimeDays 'Lifetime (d)' number), (New-AsoCol DaysToExpiry 'Days left' number), (New-AsoCol Source 'Source')
            ) @($credRows | Sort-Object @{e = { switch ($_.Status) { 'Expired' { 0 } 'Expiring soon' { 1 } 'Long-lived' { 2 } default { 3 } } } }, App)))
    $ownerSummary = @($ownerRows | Group-Object { if ($_.Upn) { $_.Upn } else { $_.Owner } } | ForEach-Object {
            $f = $_.Group | Select-Object -First 1
            $names = (@($_.Group | Select-Object -First 8 -ExpandProperty App)) -join ', '; if ($_.Count -gt 8) { $names += ", +$($_.Count - 8) more" }
            [pscustomobject]@{ Owner = [string]$f.Owner; Upn = [string]$f.Upn; Type = [string]$f.Type; Apps = $_.Count; AppNames = $names } } | Sort-Object Apps -Descending)
    $res.Tables.Add((New-AsoTable 'ownersummary' 'Who owns which apps' @((New-AsoCol Owner 'Owner'), (New-AsoCol Upn 'UPN'), (New-AsoCol Type 'Type'), (New-AsoCol Apps 'Apps owned' number), (New-AsoCol AppNames 'Applications')) $ownerSummary))
    $res.Tables.Add((New-AsoTable 'owners' 'Application owners' @((New-AsoCol App 'Application'), (New-AsoCol Owner 'Owner'), (New-AsoCol Upn 'UPN'), (New-AsoCol Type 'Type')) @($ownerRows | Sort-Object App)))
    $res
}
