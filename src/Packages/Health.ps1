# Health check: are the emergency (break-glass) accounts of a customer really usable, and does the GDAP relationship end soon?
# Read-only: documented Microsoft Graph v1.0 reads with the read sign-in. Nothing is changed and no password is ever read or stored.
# The result per customer is kept on this PC (health/<tenant>.json): findings in plain words, never account secrets.
# Honest limits: the last sign-in of an account needs Entra ID P1 in the customer (else it is reported as "not known");
# a Global Administrator role that is only eligible (PIM) counts as missing, because an emergency account must work without activation.

function Get-AsoHealthSettings {
    # config healthCheck: days between scheduled checks per customer (0 = off), days before the GDAP end that count as "soon", days a sign-in of an emergency account is reported
    $d = 7; $g = 30; $u = 30; $c = 30
    try { $h = (Get-AsoConfig).healthCheck; if ($h) { if ($null -ne $h.days) { $d = [double]$h.days }; if ($null -ne $h.gdapWarnDays) { $g = [int]$h.gdapWarnDays }; if ($null -ne $h.usedDays) { $u = [int]$h.usedDays }; if ($null -ne $h.credentialWarnDays) { $c = [int]$h.credentialWarnDays } } } catch { }
    if ($g -lt 1) { $g = 1 }; if ($u -lt 1) { $u = 1 }; if ($c -lt 1) { $c = 1 }
    @{ Days = $d; GdapWarnDays = $g; UsedDays = $u; CredentialWarnDays = $c }
}
function Get-AsoHealthFile([string]$TenantId) {
    if ($TenantId -notmatch '^[0-9a-fA-F\-]{36}$') { throw 'Not a tenant id.' }
    Join-Path (Get-AsoSubDir 'health') ($TenantId.ToLowerInvariant() + '.json')
}
function Get-AsoHealth($Tenant) { try { Read-AsoJson (Get-AsoHealthFile ([string]$Tenant.TenantId)) } catch { $null } }

function Get-AsoBreakGlassHealthData {
    <# Reads what the check needs. Every part that cannot be read is named in Errors and is then NOT judged (never reported as a problem). #>
    param([Parameter(Mandatory)]$Tenant)
    $s = Get-AsoBreakGlassState -Tenant $Tenant
    $d = [ordered]@{ GroupId = [string]$s.GroupId; GroupName = [string]$s.GroupName; Prefix = [string]$s.Prefix; Accounts = @(); Members = $null; Admins = $null; Policies = $null; Errors = @() }
    if ($s.ReadError) { $d.Errors += [string]$s.ReadError; return [pscustomobject]$d }
    $pre = [string]$s.Prefix; $users = @()
    try { $users = @(Invoke-AsoGraph -Tenant $Tenant -Uri ("/users?`$filter=startswith(userPrincipalName,'$pre')&`$select=id,userPrincipalName,accountEnabled")) } catch { $d.Errors += "The emergency accounts could not be read: $(Get-AsoErrText $_)"; return [pscustomobject]$d }
    $acc = @()
    foreach ($u in $users) {
        $last = $null; $known = $false
        # one read per account (documented: GET /users/{id}?$select=signInActivity). Needs Entra ID P1 in the customer - without it the last sign-in is "not known".
        try { $x = Invoke-AsoGraph -Tenant $Tenant -Uri ("/users/$([string]$u.id)?`$select=id,signInActivity"); $known = $true
            foreach ($p in 'lastSignInDateTime', 'lastNonInteractiveSignInDateTime', 'lastSuccessfulSignInDateTime') { $v = $null; try { $v = $x.signInActivity.$p } catch { }; if ($v) { try { $t = ([datetime]$v).ToUniversalTime(); if (-not $last -or $t -gt $last) { $last = $t } } catch { } } }
        } catch { }
        $acc += [pscustomobject]@{ Id = [string]$u.id; Upn = [string]$u.userPrincipalName; Enabled = [bool]$u.accountEnabled; SignInKnown = $known; LastSignInUtc = $last }
    }
    $d.Accounts = $acc
    if ($d.GroupId) { try { $d.Members = @(Invoke-AsoGraph -Tenant $Tenant -Uri ("/groups/$($d.GroupId)/members?`$select=id") | ForEach-Object { [string]$_.id }) } catch { $d.Errors += "The members of the exclusion group could not be read: $(Get-AsoErrText $_)" } }
    if ($acc.Count) { try { $d.Admins = @(Invoke-AsoGraph -Tenant $Tenant -Uri ("/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$($script:AsoGlobalAdminRoleId)'") | Where-Object { [string]$_.directoryScopeId -in '', '/' } | ForEach-Object { [string]$_.principalId }) } catch { $d.Errors += "The Global Administrator assignments could not be read: $(Get-AsoErrText $_)" } }
    if ($d.GroupId -or $acc.Count) { try { $d.Policies = @(Get-AsoCaPolicyList -Tenant $Tenant -MaxItems 1500 | ForEach-Object { [pscustomobject]@{ Name = [string]$_.displayName; State = [string]$_.state; ExcludeGroups = @($_.conditions.users.excludeGroups | Where-Object { $_ } | ForEach-Object { [string]$_ }); ExcludeUsers = @($_.conditions.users.excludeUsers | Where-Object { $_ } | ForEach-Object { [string]$_ }) } }) } catch { $d.Errors += "The Conditional Access policies could not be read: $(Get-AsoErrText $_)" } }
    [pscustomobject]$d
}

function New-AsoHealthFinding([string]$Key, [string]$Level, [string]$Text) { [pscustomobject]@{ key = $Key; level = $Level; text = $Text } }

function Test-AsoBreakGlassHealth {
    <# Judges the data that was read. Level 'problem' = the emergency access may not work; 'warning' = look at it. No network call. #>
    param($Data, [datetime]$Now = (Get-Date), [int]$UsedDays = 30)
    $f = New-Object System.Collections.Generic.List[object]
    $acc = @($Data.Accounts)
    if (-not $Data.GroupId -and -not $acc.Count) { $f.Add((New-AsoHealthFinding 'bg-none' 'problem' 'No break-glass accounts are set up. If Conditional Access or MFA fails, nobody can get into this tenant.')); return $f.ToArray() }
    if (-not $acc.Count) { $f.Add((New-AsoHealthFinding 'bg-noaccounts' 'problem' "The exclusion group exists, but there is no emergency account ($($Data.Prefix)...).")) }
    elseif ($acc.Count -lt 2) { $f.Add((New-AsoHealthFinding 'bg-one' 'warning' 'There is only one emergency account. Microsoft recommends two.')) }
    if (-not $Data.GroupId) { $f.Add((New-AsoHealthFinding 'bg-nogroup' 'problem' "The exclusion group '$($Data.GroupName)' is missing, so the emergency accounts are not excluded from the Conditional Access policies.")) }
    foreach ($a in $acc) {
        $n = ($a.Upn -split '@')[0]
        if (-not $a.Enabled) { $f.Add((New-AsoHealthFinding "bg-disabled|$($a.Id)" 'problem' "$n is switched off (sign-in blocked).")) }
        if ($Data.GroupId -and $null -ne $Data.Members -and $a.Id -notin @($Data.Members)) { $f.Add((New-AsoHealthFinding "bg-notmember|$($a.Id)" 'problem' "$n is not a member of the exclusion group.")) }
        if ($null -ne $Data.Admins -and $a.Id -notin @($Data.Admins)) { $f.Add((New-AsoHealthFinding "bg-noadmin|$($a.Id)" 'problem' "$n is not a permanent Global Administrator (an eligible role does not count: it needs activation).")) }
        if ($a.SignInKnown -and $a.LastSignInUtc -and ($Now.ToUniversalTime() - $a.LastSignInUtc).TotalDays -le $UsedDays) { $f.Add((New-AsoHealthFinding "bg-used|$($a.Id)|$($a.LastSignInUtc.ToString('yyyy-MM-dd'))" 'warning' "$n was used on $($a.LastSignInUtc.ToString('yyyy-MM-dd')). Check that this was a planned test or a real emergency.")) }
    }
    if ($null -ne $Data.Policies) {
        $ids = @($acc | ForEach-Object { $_.Id })
        $open = @($Data.Policies | Where-Object { $p = $_; $p.State -eq 'enabled' -and -not ($Data.GroupId -and $Data.GroupId -in @($p.ExcludeGroups)) -and -not ($ids.Count -and -not @($ids | Where-Object { $_ -notin @($p.ExcludeUsers) }).Count) })
        if ($open.Count) { $f.Add((New-AsoHealthFinding 'bg-policies' 'problem' "$($open.Count) switched-on Conditional Access policy / policies do not exclude the emergency accounts: $((@($open | Select-Object -First 5 | ForEach-Object { $_.Name }) -join '; '))$(if ($open.Count -gt 5) { " and $($open.Count - 5) more" }).")) }
    }
    $f.ToArray()   # items are emitted one by one: callers wrap the call in @()
}

function Get-AsoGdapHealthFinding {
    <# The GDAP relationship of a GDAP customer ends soon or has ended. From the customer list on this PC - no network call. $null when there is nothing to say. #>
    param($Tenant, [datetime]$Now = (Get-Date), [int]$WarnDays = 30)
    if (-not ($Tenant.Via -and [string]$Tenant.Source -eq 'GDAP')) { return $null }
    $end = Get-AsoGdapEndDate $Tenant; if (-not $end) { return $null }
    $left = [int][math]::Floor(($end.UtcDateTime - $Now.ToUniversalTime()).TotalDays); $day = $end.UtcDateTime.ToString('yyyy-MM-dd')
    if ($left -lt 0) { return (New-AsoHealthFinding "gdap-ended|$day" 'problem' "The GDAP relationship ended on $day. Request a new one in Partner Center.") }
    if ($left -le $WarnDays) { return (New-AsoHealthFinding "gdap-soon|$day" 'warning' "The GDAP relationship ends on $day ($left day(s) left). Renew it in Partner Center - a relationship without auto-extend ends for good.") }
    $null
}

function Get-AsoAppCredentialFinding {
    <# App secrets and certificates that end soon or ended in the last 30 days, from the "Secrets and certificates" table of the last assessment on this PC - no network call.
       Only names and end dates are used; the assessment never stores a secret value. $null when there is nothing to say or no assessment yet. #>
    param($Tenant, [datetime]$Now = (Get-Date), [int]$WarnDays = 30)
    $r = $null; try { $r = Get-AsoResult ([string]$Tenant.TenantId) 'EnterpriseApps' } catch { }
    if (-not $r) { return $null }
    $rows = @($r.Tables | Where-Object { $_ -and [string]$_.Id -eq 'credentials' } | ForEach-Object { $_.Rows } | Where-Object { $_ -and $_.PSObject.Properties['End'] -and $_.End })
    $today = $Now.ToUniversalTime().Date; $hit = @()
    foreach ($x in $rows) {
        $end = [datetime]::MinValue; if (-not [datetime]::TryParseExact([string]$x.End, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$end)) { continue }
        $left = [int]($end - $today).TotalDays
        if ($left -le $WarnDays -and $left -ge -30) { $hit += [pscustomobject]@{ Left = $left; Text = "$([string]$x.App) ($(([string]$x.Type).ToLowerInvariant()), $(if ($left -lt 0) { 'ended' } else { 'ends' }) $([string]$x.End))" } }
    }
    if (-not $hit.Count) { return $null }
    $hit = @($hit | Sort-Object Left)
    New-AsoHealthFinding "apps-expiring|$($hit.Count)|$($hit[0].Text)" 'warning' "$($hit.Count) app secret(s) or certificate(s) end within $WarnDays days or ended recently: $((@($hit | Select-Object -First 5 | ForEach-Object { $_.Text }) -join '; '))$(if ($hit.Count -gt 5) { " and $($hit.Count - 5) more" }). An app with an ended secret stops working. (From the last assessment - run the assessment again for current dates.)"
}

function Get-AsoHealthPublicText($Finding) {
    # the text of a finding for documents that leave the PC: findings about one account are given without the account name
    switch -Regex ([string]$Finding.key) {
        '^bg-disabled\|' { return 'An emergency account is switched off (sign-in blocked).' }
        '^bg-notmember\|' { return 'An emergency account is not a member of the exclusion group.' }
        '^bg-noadmin\|' { return 'An emergency account is not a permanent Global Administrator.' }
        '^bg-used\|' { return "An emergency account was used on $(([string]$Finding.key -split '\|')[-1]). Check that this was a planned test or a real emergency." }
        '^bg-noaccounts$' { return 'The exclusion group exists, but there is no emergency account.' }
        '^bg-nogroup$' { return 'The exclusion group is missing, so the emergency accounts are not excluded from the Conditional Access policies.' }
        '^apps-expiring\|' { return "$(([string]$Finding.key -split '\|')[1]) app secret(s) or certificate(s) end soon or ended recently." }
        default { return [string]$Finding.text }
    }
}

function Get-AsoHealthReportResult {
    <# The stored health check of one customer as a report page (Microsoft 365 > Identity), so it is part of the customer's Microsoft 365 report. $null when no check has run yet.
       Only used for the report pages: it is not an assessment result and does not count in any score. Texts leave the PC in the report, so account names are left out like in the other documents. #>
    param($Tenant)
    $h = Get-AsoHealth $Tenant; if (-not $h) { return $null }
    $r = New-AsoResult -Id 'BreakGlassHealth' -Title 'Break-glass and GDAP health' -Tenant $Tenant
    $when = [string]$h.checkedUtc; if (-not $when) { $when = [string]$h.triedUtc }
    try { $r.GeneratedUtc = ([datetime]$when).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { }
    $fs = @($h.findings | Where-Object { $_ }); $pr = @($fs | Where-Object { $_.level -eq 'problem' }).Count; $wr = @($fs | Where-Object { $_.level -eq 'warning' }).Count
    $r.Kpis.Add((New-AsoKpi 'bgProblems' 'Problems' $pr $(if ($pr) { 'bad' } else { 'ok' })))
    $r.Kpis.Add((New-AsoKpi 'bgWarnings' 'Warnings' $wr $(if ($wr) { 'warn' } else { 'ok' })))
    $r.Kpis.Add((New-AsoKpi 'bgAccounts' 'Emergency accounts' ([int]$h.accounts) $(if ([int]$h.accounts -ge 2) { 'ok' } else { 'warn' })))
    if ($h.gdapEnds) { $r.Kpis.Add((New-AsoKpi 'bgGdap' 'GDAP ends' ([string]$h.gdapEnds) 'info')) }
    foreach ($f in $fs) {
        $sev = if ($f.level -eq 'problem') { 'High' } else { 'Medium' }
        $r.Findings.Add((New-AsoFinding -Severity $sev -Title (Get-AsoHealthPublicText $f) -Key ([string]$f.key)))
    }
    $rows = @($fs | ForEach-Object { [pscustomobject]@{ Level = $(if ($_.level -eq 'problem') { 'Problem' } else { 'Warning' }); Text = [string]$_.text } })
    $r.Tables.Add((New-AsoTable -Id 'health' -Title 'What to look at' -Columns @((New-AsoCol 'Level' 'Level' 'badge'), (New-AsoCol 'Text' 'Finding')) -Rows $rows))
    if ($h.error) { $r.Status = 'Partial'; $r.Notes.Add("The last check could not read everything: $([string]$h.error)") }
    $r.Notes.Add('Read-only check of the emergency (break-glass) accounts, GDAP and app secrets. Run "Check now" in ALSecuro to refresh it.')
    $r
}

function Invoke-AsoHealthCheck {
    <# Runs the check for one customer and stores the result. Returns the stored document plus NewProblems (problems that were not there at the check before). Never throws. #>
    param([Parameter(Mandatory)]$Tenant)
    $cfg = Get-AsoHealthSettings; $now = Get-Date; $old = Get-AsoHealth $Tenant
    $find = @(); $errs = @(); $accN = 0; $group = $false
    try {
        $data = Get-AsoBreakGlassHealthData -Tenant $Tenant
        $errs = @($data.Errors); $accN = @($data.Accounts).Count; $group = [bool]$data.GroupId
        # a part that could not be read is not judged: with a read error only the findings that need no further data are kept
        if (-not $errs.Count) { $find += @(Test-AsoBreakGlassHealth -Data $data -Now $now -UsedDays $cfg.UsedDays) }
    } catch { $errs += (Get-AsoErrText $_) }
    $g = Get-AsoGdapHealthFinding -Tenant $Tenant -Now $now -WarnDays $cfg.GdapWarnDays; if ($g) { $find += $g }
    $ac = $null; try { $ac = Get-AsoAppCredentialFinding -Tenant $Tenant -Now $now -WarnDays $cfg.CredentialWarnDays } catch { }; if ($ac) { $find += $ac }
    $gEnd = Get-AsoGdapEndDate $Tenant
    $oldKeys = @(); if ($old) { $oldKeys = @($old.findings | Where-Object { $_ -and $_.level -eq 'problem' } | ForEach-Object { [string]$_.key }) }
    $new = @($find | Where-Object { $_.level -eq 'problem' -and [string]$_.key -notin $oldKeys })
    $doc = [ordered]@{ schema = 'alsecuro.health/1'; tenantId = [string]$Tenant.TenantId; triedUtc = $now.ToUniversalTime().ToString('o')
        checkedUtc = $(if ($errs.Count -and $old -and $old.checkedUtc) { $(try { ([datetime]$old.checkedUtc).ToUniversalTime().ToString('o') } catch { '' }) } elseif ($errs.Count) { '' } else { $now.ToUniversalTime().ToString('o') })
        error = ((@($errs) -join ' ').Trim()); accounts = $accN; group = $group; gdapEnds = $(if ($gEnd) { $gEnd.UtcDateTime.ToString('yyyy-MM-dd') } else { '' })
        findings = @($find | ForEach-Object { [ordered]@{ key = [string]$_.key; level = [string]$_.level; text = [string]$_.text } }) }
    try { Save-AsoJson -Object $doc -Path (Get-AsoHealthFile ([string]$Tenant.TenantId)) -Depth 5 } catch { }
    [pscustomobject]@{ Tenant = [string]$Tenant.DisplayName; TenantId = [string]$Tenant.TenantId; Problems = @($find | Where-Object level -eq 'problem').Count; Warnings = @($find | Where-Object level -eq 'warning').Count; NewProblems = $new.Count; Error = [string]$doc.error }
}
