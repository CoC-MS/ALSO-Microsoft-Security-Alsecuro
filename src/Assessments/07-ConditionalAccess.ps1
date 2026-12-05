# Conditional Access: policy inventory, exclusion analysis, coverage gap analysis, and change drift between runs.

function Get-AsoCaCanonicalHash($Policy) {
    $copy = $Policy | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    foreach ($p in 'id', 'modifiedDateTime', 'createdDateTime') { $copy.PSObject.Properties.Remove($p) }
    $json = $copy | ConvertTo-Json -Depth 20 -Compress
    $sha = [Security.Cryptography.SHA256]::Create()
    -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($json)) | ForEach-Object { $_.ToString('x2') })
}

function Test-AsoCaGrantsMfa($P) {
    $g = $P.grantControls
    if (-not $g) { return $false }
    (@($g.builtInControls) -contains 'mfa') -or [bool]$g.authenticationStrength
}
function Test-AsoCaBlocks($P) { $g = $P.grantControls; [bool]($g -and (@($g.builtInControls) -contains 'block')) }
function Test-AsoCaAllUsers($P) { @($P.conditions.users.includeUsers) -contains 'All' }
function Test-AsoCaAllApps($P) { @($P.conditions.applications.includeApplications) -contains 'All' }

function Invoke-AsoConditionalAccessAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $t = $Config.thresholds
    $res = New-AsoResult -Id 'ConditionalAccess' -Title 'Conditional Access: drift, exclusions and gaps' -Tenant $Tenant
    $base = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/ca-baseline.json')
    $privTemplates = @($base.privilegedRoleTemplateIds)
    $ctx = @{ policies = @(); locations = @() }
    $now = (Get-Date).ToUniversalTime()
    $ctx.polOk = $false
    Add-AsoSafe $res 'Policies' {
        $ctx.policies = @(Get-AsoCaPolicyList -Tenant $Tenant); $ctx.polOk = $true
        $nb = @($ctx.policies | Where-Object { $_._betaOnly }).Count
        if ($nb) { $res.Notes.Add("$nb Conditional Access policy(ies) use a preview feature and are only returned by Microsoft's beta address; they are included here.") }
        elseif ($script:AsoCaBetaError) { Write-AsoLog "Conditional Access for $($Tenant.DisplayName): policies that use a preview feature could not be read ($($script:AsoCaBetaError)) - the list may be incomplete" 'WARN' }
    }
    if (-not $ctx.polOk) {
        # without the policies every gap and every "removed" policy would be false (and the empty snapshot would turn the next run into "all added"): keep the last good result
        $res.Status = 'Failed'; return $res
    }
    Add-AsoSafe $res 'Named locations' { $ctx.locations = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identity/conditionalAccess/namedLocations') }
    $policies = @($ctx.policies)
    $trusted = @{}; foreach ($l in $ctx.locations) { if ($l.isTrusted) { $trusted[[string]$l.id] = [string]$l.displayName } }

    # resolve every excluded user/group id once
    $exIds = @($policies | ForEach-Object { @($_.conditions.users.excludeUsers) + @($_.conditions.users.excludeGroups) } | Where-Object { $_ -and $_ -notin 'GuestsOrExternalUsers', 'None', 'All' } | Select-Object -Unique)
    $ctx.names = @{}; Add-AsoSafe $res 'Excluded principals' { $ctx.names = Get-AsoDirectoryObjectNames -Tenant $Tenant -Ids $exIds }; $names = $ctx.names
    $groupSizes = @{}
    Add-AsoSafe $res 'Excluded group sizes' {
        $gids = @($policies | ForEach-Object { @($_.conditions.users.excludeGroups) } | Where-Object { $_ } | Select-Object -Unique)
        if ($gids.Count) {
            $b = Invoke-AsoGraphBatch -Tenant $Tenant -Eventual -Requests @($gids | ForEach-Object { @{ id = $_; url = "/groups/$_/transitiveMembers/`$count" } })
            foreach ($k in $b.Keys) { if ($null -ne $b[$k]) { $groupSizes[$k] = [int]$b[$k] } }
        }
    }
    $nm = { param($id) if ($names.ContainsKey([string]$id)) { $names[[string]$id].Name } else { [string]$id } }

    $enabled = @($policies | Where-Object { $_.state -eq 'enabled' })
    $report = @($policies | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
    $disabled = @($policies | Where-Object { $_.state -eq 'disabled' })

    # ---- per-policy rows + exclusion analysis ----
    $pRows = New-Object System.Collections.Generic.List[object]
    $exRows = New-Object System.Collections.Generic.List[object]
    $excludedFrom = @{}   # principal id -> list of policy names
    foreach ($p in $policies) {
        $u = $p.conditions.users
        $exUsers = @($u.excludeUsers | Where-Object { $_ -and $_ -notin 'GuestsOrExternalUsers', 'None' })
        $exGroups = @($u.excludeGroups | Where-Object { $_ })
        $exRoles = @($u.excludeRoles | Where-Object { $_ })
        $exGuest = [bool]($u.excludeGuestsOrExternalUsers -or (@($u.excludeUsers) -contains 'GuestsOrExternalUsers'))
        $exGroupMembers = 0; foreach ($g in $exGroups) { if ($groupSizes.ContainsKey([string]$g)) { $exGroupMembers += $groupSizes[[string]$g] } }
        $exApps = @($p.conditions.applications.excludeApplications | Where-Object { $_ })
        $trustedEx = @($p.conditions.locations.excludeLocations | Where-Object { $_ -eq 'AllTrusted' -or $trusted.ContainsKey([string]$_) })
        $issues = @()
        if ($p.state -ne 'disabled') {
            if ($exUsers.Count -gt [int]$t.caMaxExcludedUsers) { $issues += "Excludes $($exUsers.Count) individual users" }
            if ($exGroups.Count -gt [int]$t.caMaxExcludedGroups) { $issues += "Excludes $($exGroups.Count) groups" }
            if ($exGroupMembers -gt [int]$t.caMaxExcludedGroupMembers) { $issues += "Excluded groups contain $exGroupMembers members" }
            if ($exGuest -and (Test-AsoCaAllUsers $p)) { $issues += 'Excludes guests / external users' }
            if ($exRoles.Count -gt 0 -and (Test-AsoCaGrantsMfa $p)) { $issues += "Excludes $($exRoles.Count) directory role(s) from MFA/strength policy" }
            if ($trustedEx.Count -gt 0 -and (Test-AsoCaGrantsMfa $p)) { $issues += 'Trusted locations bypass this control' }
            if ($exApps.Count -gt 0 -and (Test-AsoCaAllApps $p)) { $issues += "Excludes $($exApps.Count) cloud app(s)" }
        }
        if ($p.state -eq 'enabledForReportingButNotEnforced' -and $p.modifiedDateTime -and ([datetime]$p.modifiedDateTime).ToUniversalTime() -lt $now.AddDays(-[int]$t.caStalePolicyDays)) { $issues += "Report-only for > $($t.caStalePolicyDays) days" }
        if ($p.state -eq 'disabled' -and $p.modifiedDateTime -and ([datetime]$p.modifiedDateTime).ToUniversalTime() -lt $now.AddDays(-[int]$t.caStalePolicyDays)) { $issues += "Disabled for > $($t.caStalePolicyDays) days" }

        foreach ($id in ($exUsers + $exGroups)) { if (-not $excludedFrom.ContainsKey([string]$id)) { $excludedFrom[[string]$id] = New-Object System.Collections.Generic.List[string] }; if ($p.state -eq 'enabled') { $excludedFrom[[string]$id].Add([string]$p.displayName) } }
        foreach ($id in $exUsers) { $exRows.Add([pscustomobject]@{ Policy = [string]$p.displayName; State = [string]$p.state; Kind = 'User'; Excluded = (& $nm $id); Detail = if ($names.ContainsKey([string]$id)) { [string]$names[[string]$id].Upn } else { '' } }) }
        foreach ($id in $exGroups) { $exRows.Add([pscustomobject]@{ Policy = [string]$p.displayName; State = [string]$p.state; Kind = 'Group'; Excluded = (& $nm $id); Detail = if ($groupSizes.ContainsKey([string]$id)) { "$($groupSizes[[string]$id]) members" } else { '' } }) }
        foreach ($id in $exRoles) { $exRows.Add([pscustomobject]@{ Policy = [string]$p.displayName; State = [string]$p.state; Kind = 'Role'; Excluded = [string]$id; Detail = '' }) }
        if ($exGuest) { $exRows.Add([pscustomobject]@{ Policy = [string]$p.displayName; State = [string]$p.state; Kind = 'Guests'; Excluded = 'Guests / external users'; Detail = '' }) }
        foreach ($id in $trustedEx) { $exRows.Add([pscustomobject]@{ Policy = [string]$p.displayName; State = [string]$p.state; Kind = 'Location'; Excluded = $(if ($trusted.ContainsKey([string]$id)) { $trusted[[string]$id] } else { 'All trusted locations' }); Detail = '' }) }

        $inc = if (Test-AsoCaAllUsers $p) { 'All users' } else {
            $parts = @(); if (@($u.includeUsers | Where-Object { $_ -and $_ -ne 'None' }).Count) { $parts += "$(@($u.includeUsers | Where-Object { $_ -and $_ -ne 'None' }).Count) user(s)" }
            if (@($u.includeGroups).Count) { $parts += "$(@($u.includeGroups).Count) group(s)" }; if (@($u.includeRoles).Count) { $parts += "$(@($u.includeRoles).Count) role(s)" }
            if ($u.includeGuestsOrExternalUsers) { $parts += 'guests/external' }; $parts -join ', ' }
        $apps = if (Test-AsoCaAllApps $p) { 'All cloud apps' } elseif (@($p.conditions.applications.includeUserActions).Count) { ($p.conditions.applications.includeUserActions -join ', ') } else { "$(@($p.conditions.applications.includeApplications).Count) app(s)" }
        $grant = if (Test-AsoCaBlocks $p) { 'Block' } elseif ($p.grantControls) { $gc = @($p.grantControls.builtInControls); if ($p.grantControls.authenticationStrength) { $gc += "strength:$($p.grantControls.authenticationStrength.displayName)" }; ($gc -join ' ') } else { '' }
        $pRows.Add([pscustomobject]@{
                Name = [string]$p.displayName; State = $(switch ($p.state) { 'enabled' { 'On' } 'enabledForReportingButNotEnforced' { 'Report-only' } default { 'Off' } }); Users = $inc; Apps = $apps; Grant = $grant
                ClientApps = (@($p.conditions.clientAppTypes) -join ', '); Platforms = (@($p.conditions.platforms.includePlatforms) -join ', '); SignInRisk = (@($p.conditions.signInRiskLevels) -join ', '); UserRisk = (@($p.conditions.userRiskLevels) -join ', ')
                ExcludedUsers = $exUsers.Count; ExcludedGroups = $exGroups.Count; ExcludedGroupMembers = $exGroupMembers; ExcludedRoles = $exRoles.Count; Issues = ($issues -join '; '); IssueCount = $issues.Count
                Modified = if ($p.modifiedDateTime) { ([datetime]$p.modifiedDateTime).ToString('yyyy-MM-dd') } else { '' }; Created = if ($p.createdDateTime) { ([datetime]$p.createdDateTime).ToString('yyyy-MM-dd') } else { '' }
            })
    }

    # ---- break-glass: principals excluded from >= 80% of enabled policies that apply to all users ----
    $allUserEnabled = @($enabled | Where-Object { Test-AsoCaAllUsers $_ })
    $bg = @()
    if ($allUserEnabled.Count -ge 2) {
        $bg = @($excludedFrom.Keys | Where-Object { $names.ContainsKey($_) -and $names[$_].Type -in 'user', 'group' -and ($excludedFrom[$_].Count / [double]$allUserEnabled.Count) -ge 0.8 })
    }
    $bgSet = @{}; foreach ($b in $bg) { $bgSet[$b] = $true }
    # top excluded principals (excluding break-glass candidates)
    $topEx = @($excludedFrom.Keys | Where-Object { -not $bgSet.ContainsKey($_) } | ForEach-Object { [pscustomobject]@{ Principal = (& $nm $_); Kind = $(if ($names.ContainsKey($_)) { $names[$_].Type } else { '' }); Policies = $excludedFrom[$_].Count; PolicyNames = (($excludedFrom[$_] | Select-Object -Unique) -join '; ') } } | Where-Object { $_.Policies -ge 2 } | Sort-Object Policies -Descending)

    # ---- gap analysis ----
    $gapRows = New-Object System.Collections.Generic.List[object]
    $addGap = { param($Check, $Status, $Evidence, $Detail) $gapRows.Add([pscustomobject]@{ Id = $Check.id; Check = $Check.title; Severity = $Check.severity; Status = $Status; Policies = ($Evidence -join '; '); Detail = $Detail }) }
    $reportAll = @($report)
    foreach ($c in $base.checks) {
        $match = @(); $partial = @(); $handled = $false
        switch ($c.kind) {
            'mfaAllUsers' {
                $match = @($enabled | Where-Object { (Test-AsoCaAllUsers $_) -and (Test-AsoCaAllApps $_) -and (Test-AsoCaGrantsMfa $_) -and -not $_.conditions.userRiskLevels.Count -and -not $_.conditions.signInRiskLevels.Count })
                $partial = @($report | Where-Object { (Test-AsoCaAllUsers $_) -and (Test-AsoCaAllApps $_) -and (Test-AsoCaGrantsMfa $_) })
            }
            'mfaAdmins' {
                $match = @($enabled | Where-Object { (Test-AsoCaGrantsMfa $_) -and (((Test-AsoCaAllUsers $_) -and (Test-AsoCaAllApps $_)) -or (@($_.conditions.users.includeRoles | Where-Object { $privTemplates -contains $_ }).Count -ge 5)) })
                $partial = @($enabled | Where-Object { (Test-AsoCaGrantsMfa $_) -and (@($_.conditions.users.includeRoles).Count -gt 0) }) + @($report | Where-Object { (Test-AsoCaGrantsMfa $_) -and (@($_.conditions.users.includeRoles).Count -gt 0 -or (Test-AsoCaAllUsers $_)) })
            }
            'blockLegacy' {
                $match = @($enabled | Where-Object { (Test-AsoCaBlocks $_) -and (Test-AsoCaAllUsers $_) -and (@($_.conditions.clientAppTypes) -contains 'exchangeActiveSync') -and (@($_.conditions.clientAppTypes) -contains 'other') })
                $partial = @($enabled | Where-Object { (Test-AsoCaBlocks $_) -and (@($_.conditions.clientAppTypes) -contains 'other' -or @($_.conditions.clientAppTypes) -contains 'exchangeActiveSync') }) + @($report | Where-Object { (Test-AsoCaBlocks $_) -and (@($_.conditions.clientAppTypes) -contains 'other') })
            }
            'mfaGuests' {
                $match = @($enabled | Where-Object { (Test-AsoCaGrantsMfa $_) -and ($_.conditions.users.includeGuestsOrExternalUsers -or ((Test-AsoCaAllUsers $_) -and (Test-AsoCaAllApps $_) -and -not $_.conditions.users.excludeGuestsOrExternalUsers -and -not (@($_.conditions.users.excludeUsers) -contains 'GuestsOrExternalUsers'))) })
                $partial = @($report | Where-Object { (Test-AsoCaGrantsMfa $_) -and ($_.conditions.users.includeGuestsOrExternalUsers -or (Test-AsoCaAllUsers $_)) })
            }
            'mfaAzureMgmt' {
                $match = @($enabled | Where-Object { (Test-AsoCaGrantsMfa $_) -and ((@($_.conditions.applications.includeApplications) -contains '797f4846-ba00-4fd7-ba43-dac1f8f63013') -or ((Test-AsoCaAllApps $_) -and (Test-AsoCaAllUsers $_))) })
                $partial = @($report | Where-Object { (Test-AsoCaGrantsMfa $_) -and ((@($_.conditions.applications.includeApplications) -contains '797f4846-ba00-4fd7-ba43-dac1f8f63013') -or (Test-AsoCaAllApps $_)) })
            }
            'secInfoRegistration' {
                $match = @($enabled | Where-Object { @($_.conditions.applications.includeUserActions) -contains 'urn:user:registersecurityinfo' })
                $partial = @($report | Where-Object { @($_.conditions.applications.includeUserActions) -contains 'urn:user:registersecurityinfo' })
            }
            'signInRisk' {
                $match = @($enabled | Where-Object { @($_.conditions.signInRiskLevels).Count -gt 0 -and ((Test-AsoCaGrantsMfa $_) -or (Test-AsoCaBlocks $_)) })
                $partial = @($report | Where-Object { @($_.conditions.signInRiskLevels).Count -gt 0 })
            }
            'userRisk' {
                $match = @($enabled | Where-Object { @($_.conditions.userRiskLevels) -contains 'high' -and ((@($_.grantControls.builtInControls) -contains 'passwordChange') -or (Test-AsoCaBlocks $_)) })
                $partial = @($report | Where-Object { @($_.conditions.userRiskLevels).Count -gt 0 })
            }
            'deviceCompliance' {
                $match = @($enabled | Where-Object { (@($_.grantControls.builtInControls) -contains 'compliantDevice') -or (@($_.grantControls.builtInControls) -contains 'domainJoinedDevice') })
                $partial = @($report | Where-Object { (@($_.grantControls.builtInControls) -contains 'compliantDevice') })
            }
            'adminSession' {
                $match = @($enabled | Where-Object { $_.sessionControls.signInFrequency.isEnabled -or ($_.sessionControls.persistentBrowser.isEnabled -and $_.sessionControls.persistentBrowser.mode -eq 'never') })
                $partial = @($report | Where-Object { $_.sessionControls.signInFrequency.isEnabled })
            }
            'breakGlass' {
                $handled = $true
                if ($bg.Count -ge 2) { & $addGap $c 'Covered' @($bg | ForEach-Object { & $nm $_ }) "$($bg.Count) principal(s) excluded from >= 80% of all-user policies." }
                elseif ($bg.Count -eq 1) { & $addGap $c 'Partial' @($bg | ForEach-Object { & $nm $_ }) 'Only one consistently excluded account found; two emergency access accounts are recommended.' }
                else { & $addGap $c 'Gap' @() 'No account is consistently excluded from all-user policies. Verify emergency access accounts exist and are excluded.' }
            }
        }
        if ($handled) { continue }
        if ($match.Count -gt 0) {
            $heavy = @($match | Where-Object { ([int]$_.conditions.users.excludeUsers.Count + [int]$_.conditions.users.excludeGroups.Count) -gt ([int]$t.caMaxExcludedUsers + [int]$t.caMaxExcludedGroups) })
            if ($heavy.Count -eq $match.Count) { & $addGap $c 'Partial' @($match | ForEach-Object { $_.displayName }) 'Policy exists but has extensive exclusions that weaken coverage.' }
            else { & $addGap $c 'Covered' @($match | ForEach-Object { $_.displayName }) '' }
        }
        elseif ($partial.Count -gt 0) { & $addGap $c 'Partial' @($partial | ForEach-Object { $_.displayName } | Select-Object -Unique) 'Matching policy exists but is report-only or only covers a subset of users/apps.' }
        else { & $addGap $c 'Gap' @() 'No enabled policy implements this control.' }
    }

    # ---- drift vs previous snapshot ----
    $driftRows = New-Object System.Collections.Generic.List[object]
    $prev = $null; try { $prev = Get-AsoSnapshot -TenantId $Tenant.TenantId -Name 'ca-policies' } catch { }
    $curSnap = @($policies | ForEach-Object { [pscustomobject]@{ Id = [string]$_.id; Name = [string]$_.displayName; State = [string]$_.state; Hash = (Get-AsoCaCanonicalHash $_); Modified = [string]$_.modifiedDateTime } })
    if ($prev -and $prev.Policies) {
        $pm = @{}; foreach ($x in @($prev.Policies)) { $pm[[string]$x.Id] = $x }
        $cm = @{}; foreach ($x in $curSnap) { $cm[$x.Id] = $x }
        foreach ($x in $curSnap) {
            if (-not $pm.ContainsKey($x.Id)) { $driftRows.Add([pscustomobject]@{ Change = 'Added'; Policy = $x.Name; From = ''; To = $x.State; Modified = $x.Modified; Since = [string]$prev.CapturedUtc }) }
            else {
                $o = $pm[$x.Id]
                if ($o.State -ne $x.State) { $driftRows.Add([pscustomobject]@{ Change = 'State changed'; Policy = $x.Name; From = $o.State; To = $x.State; Modified = $x.Modified; Since = [string]$prev.CapturedUtc }) }
                elseif ($o.Hash -ne $x.Hash) { $driftRows.Add([pscustomobject]@{ Change = 'Modified'; Policy = $x.Name; From = 'previous definition'; To = 'new definition'; Modified = $x.Modified; Since = [string]$prev.CapturedUtc }) }
            }
        }
        foreach ($x in @($prev.Policies)) { if (-not $cm.ContainsKey([string]$x.Id)) { $driftRows.Add([pscustomobject]@{ Change = 'Removed'; Policy = $x.Name; From = $x.State; To = ''; Modified = ''; Since = [string]$prev.CapturedUtc }) } }
    } else { $res.Notes.Add('First run for this tenant: baseline snapshot stored. Drift will be shown from the next run.') }
    Save-AsoSnapshot -TenantId $Tenant.TenantId -Name 'ca-policies' -Data ([pscustomobject]@{ CapturedUtc = $res.GeneratedUtc; Policies = $curSnap })

    # ---- KPIs / findings ----
    $gaps = @($gapRows | Where-Object { $_.Status -eq 'Gap' -and $_.Severity -ne 'Info' }); $parts = @($gapRows | Where-Object Status -eq 'Partial')
    $excess = @($pRows | Where-Object { $_.IssueCount -gt 0 -and $_.State -ne 'Off' })
    $covered = @($gapRows | Where-Object Status -eq 'Covered').Count
    $cov = if ($gapRows.Count) { [math]::Round(100.0 * ($covered + 0.5 * $parts.Count) / $gapRows.Count, 0) } else { 0 }
    $res.Kpis.Add((New-AsoKpi 'policies' 'CA policies' $policies.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'enabled' 'Enforced' $enabled.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'reportOnly' 'Report-only' $report.Count $(if ($report.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'disabled' 'Disabled' $disabled.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'coverage' 'Baseline coverage' $cov $(if ($cov -ge 85) { 'ok' } elseif ($cov -ge 60) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'gaps' 'Coverage gaps' $gaps.Count $(if ($gaps.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'partial' 'Partial coverage' $parts.Count $(if ($parts.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'excessiveExclusions' 'Policies with excessive exclusions / issues' $excess.Count $(if ($excess.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'drift' 'Changes since last run' $driftRows.Count $(if ($driftRows.Count) { 'warn' } else { 'ok' })))
    foreach ($g in $gaps) { $sev = if ($g.Severity -in 'Critical', 'High', 'Medium', 'Low') { $g.Severity } else { 'Info' }; $res.Findings.Add((New-AsoFinding -Severity $sev -Key $g.Id -Title "Gap: $($g.Check)" -Detail $g.Detail -Count 1 -Recommendation 'Deploy the matching ALSO Conditional Access policy from Remediation / Deployment (created off; pilot, then enable).')) }
    if ($excess.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Policies with excessive exclusions or hygiene issues' -Detail ((@($excess | Select-Object -First 5 -ExpandProperty Name)) -join ', ') -Count $excess.Count -Recommendation 'Replace individual exclusions with a single governed break-glass group; time-box temporary exclusions.')) }
    if ($topEx.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Principals excluded from multiple enforced policies' -Detail ((@($topEx | Select-Object -First 5 -ExpandProperty Principal)) -join ', ') -Count $topEx.Count -Recommendation 'Review whether these principals effectively bypass your controls.')) }
    if ($driftRows.Count) { $res.Findings.Add((New-AsoFinding -Severity Info -Title 'Conditional Access changed since the last assessment' -Count $driftRows.Count -Recommendation 'Review the ''Drift since last assessment'' table in the report and confirm each change was authorised.')) }

    $res.Tables.Add((New-AsoTable 'gaps' 'Coverage gap analysis' @((New-AsoCol Check 'Control'), (New-AsoCol Status 'Status' badge), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Policies 'Satisfying policies'), (New-AsoCol Detail 'Detail'), (New-AsoCol Id 'Id')) $gapRows.ToArray()))
    $res.Tables.Add((New-AsoTable 'policies' 'Policy inventory' @(
                (New-AsoCol Name 'Policy'), (New-AsoCol State 'State' badge), (New-AsoCol IssueCount 'Issues' number), (New-AsoCol Issues 'Issue detail'), (New-AsoCol Users 'Users'), (New-AsoCol Apps 'Apps'), (New-AsoCol Grant 'Grant'),
                (New-AsoCol ExcludedUsers 'Excl. users' number), (New-AsoCol ExcludedGroups 'Excl. groups' number), (New-AsoCol ExcludedGroupMembers 'Excl. group members' number), (New-AsoCol ExcludedRoles 'Excl. roles' number),
                (New-AsoCol ClientApps 'Client apps'), (New-AsoCol Platforms 'Platforms'), (New-AsoCol SignInRisk 'Sign-in risk'), (New-AsoCol UserRisk 'User risk'), (New-AsoCol Modified 'Modified' date), (New-AsoCol Created 'Created' date)
            ) @($pRows | Sort-Object @{e = { -$_.IssueCount } }, Name)))
    $res.Tables.Add((New-AsoTable 'exclusions' 'Exclusions' @((New-AsoCol Policy 'Policy'), (New-AsoCol State 'State'), (New-AsoCol Kind 'Type' badge), (New-AsoCol Excluded 'Excluded'), (New-AsoCol Detail 'Detail')) @($exRows | Sort-Object Policy, Kind)))
    $res.Tables.Add((New-AsoTable 'topExcluded' 'Principals excluded from several enforced policies (break-glass candidates removed)' @((New-AsoCol Principal 'Principal'), (New-AsoCol Kind 'Type'), (New-AsoCol Policies 'Policies' number), (New-AsoCol PolicyNames 'Policy names')) @($topEx)))
    $res.Tables.Add((New-AsoTable 'drift' 'Drift since last assessment' @((New-AsoCol Change 'Change' badge), (New-AsoCol Policy 'Policy'), (New-AsoCol From 'From'), (New-AsoCol To 'To'), (New-AsoCol Modified 'Modified' date), (New-AsoCol Since 'Compared with snapshot')) $driftRows.ToArray()))
    $res
}
