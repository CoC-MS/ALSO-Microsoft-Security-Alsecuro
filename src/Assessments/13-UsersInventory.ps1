# User inventory: one row per user with licences, MFA, admin roles, sign-in, mailbox / OneDrive size and risk level,
# plus licence usage (subscribed SKUs), risky users and recent risk detections (Entra ID Protection, needs Entra ID P2).

$script:AsoSkuNames = @{
    SPB = 'Microsoft 365 Business Premium'; O365_BUSINESS_PREMIUM = 'Microsoft 365 Business Standard'; O365_BUSINESS_ESSENTIALS = 'Microsoft 365 Business Basic'; SMB_BUSINESS = 'Microsoft 365 Apps for business'
    SPE_E3 = 'Microsoft 365 E3'; SPE_E5 = 'Microsoft 365 E5'; SPE_F1 = 'Microsoft 365 F3'; ENTERPRISEPACK = 'Office 365 E3'; ENTERPRISEPREMIUM = 'Office 365 E5'; STANDARDPACK = 'Office 365 E1'; DESKLESSPACK = 'Office 365 F3'
    EXCHANGESTANDARD = 'Exchange Online (Plan 1)'; EXCHANGEENTERPRISE = 'Exchange Online (Plan 2)'; EXCHANGEDESKLESS = 'Exchange Online Kiosk'; AAD_PREMIUM = 'Entra ID P1'; AAD_PREMIUM_P2 = 'Entra ID P2'
    EMS = 'Enterprise Mobility + Security E3'; EMSPREMIUM = 'Enterprise Mobility + Security E5'; INTUNE_A = 'Intune Plan 1'; ATP_ENTERPRISE = 'Defender for Office 365 (Plan 1)'; THREAT_INTELLIGENCE = 'Defender for Office 365 (Plan 2)'
    WIN_DEF_ATP = 'Defender for Endpoint P2'; DEFENDER_ENDPOINT_P1 = 'Defender for Endpoint P1'; MDATP_XPLAT = 'Defender for Endpoint P2'; M365_DEFENDER_SUITE = 'Microsoft Defender Suite'; IDENTITY_THREAT_PROTECTION = 'Microsoft 365 E5 Security'
    INFORMATION_PROTECTION_COMPLIANCE = 'Microsoft 365 E5 Compliance'; POWER_BI_PRO = 'Power BI Pro'; POWER_BI_STANDARD = 'Power BI (free)'; FLOW_FREE = 'Power Automate (free)'; TEAMS_EXPLORATORY = 'Teams Exploratory'
    MCOEV = 'Teams Phone Standard'; MCOMEETADV = 'Audio Conferencing'; PROJECTPROFESSIONAL = 'Project Plan 3'; VISIOCLIENT = 'Visio Plan 2'; Microsoft_Teams_Enterprise_New = 'Microsoft Teams Enterprise'
    O365_w_o_Teams_Bundle_M3 = 'Microsoft 365 E3 (no Teams)'; Microsoft_365_E5_No_Teams = 'Microsoft 365 E5 (no Teams)'; Microsoft_365_Copilot = 'Microsoft 365 Copilot'; RIGHTSMANAGEMENT = 'Azure Information Protection P1'
}
function Get-AsoSkuName([string]$Part) { if ($script:AsoSkuNames.ContainsKey($Part)) { $script:AsoSkuNames[$Part] } elseif ($Part) { $Part -replace '_', ' ' } else { 'Unknown licence' } }
function Test-AsoLicenceError([string]$Msg) { -not (Test-AsoRoleError $Msg) -and $Msg -match 'HTTP 40[13]|Forbidden|premium licen|not licensed|Entra ID P|AAD Premium|tenant .*license|Authorization_RequestDenied' }
function ConvertTo-AsoDay($v) { if (-not $v) { return $null }; try { ([datetime]$v).ToUniversalTime() } catch { $null } }

function Invoke-AsoUsersInventoryAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'UsersInventory' -Title 'Users, licences and risk' -Tenant $Tenant
    $now = (Get-Date).ToUniversalTime()
    $inactiveDays = 90; try { if ($Config.thresholds.inactiveUserDays) { $inactiveDays = [int]$Config.thresholds.inactiveUserDays } } catch { }
    $c = @{ users = @(); reg = @{}; skus = @(); roles = @{}; mbx = @{}; od = @{}; risky = @(); detections = @(); signIn = $true; riskNote = '' }
    $sel = 'id,displayName,userPrincipalName,mail,userType,accountEnabled,assignedLicenses,createdDateTime,onPremisesSyncEnabled,department,jobTitle,usageLocation'

    Add-AsoSafe $res 'Users' {
        try { $c.users = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/users?`$select=$sel,signInActivity&`$top=999") }
        catch {
            if (-not (Test-AsoLicenceError $_.Exception.Message)) { throw }
            $c.signIn = $false; $c.users = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/users?`$select=$sel&`$top=999")
            $res.Notes.Add('Last sign-in dates need Entra ID P1 (or the AuditLog.Read.All permission); they are left empty.')
        }
    }
    Add-AsoSafe $res 'Licences' { $c.skus = @((Invoke-AsoGraph -Tenant $Tenant -Uri '/subscribedSkus') | Where-Object { $_ }) }
    $c.regOk = $false
    Add-AsoSafe $res 'MFA registration' {
        try { foreach ($r in @(Invoke-AsoGraph -Tenant $Tenant -Uri '/reports/authenticationMethods/userRegistrationDetails?$top=999')) { if ($r.id) { $c.reg[[string]$r.id] = $r } }; $c.regOk = $true }
        catch { if (Test-AsoLicenceError $_.Exception.Message) { $res.Notes.Add('MFA registration details need Entra ID P1: the MFA columns are empty.') } else { throw } }
    }
    # admin roles: active AND eligible (PIM), direct and via groups / PIM groups (the same reader as the Roles report)
    $c.live = @{}
    Add-AsoSafe $res 'Admin roles' {
        $er = Get-AsoEntraRoleRows -Tenant $Tenant -Res $res
        foreach ($r in @($er.Rows | Where-Object { $_.Type -in 'User', 'Guest' -and $_.PrincipalId })) {
            $p = [string]$r.PrincipalId; $n = "$($r.Role)$(if ($r.State -like 'Eligible*') { ' (eligible)' })"
            if (-not $c.roles.ContainsKey($p)) { $c.roles[$p] = New-Object System.Collections.Generic.List[string] }
            if (-not $c.roles[$p].Contains($n)) { $c.roles[$p].Add($n) }
        }
    }
    # admins: methods read directly (the registration report can be a day behind) - the same rule as the Authentication methods report
    if ($c.roles.Count) {
        $admNames = @{}; foreach ($u in @($c.users)) { if ($u.id -and $c.roles.ContainsKey([string]$u.id)) { $admNames[[string]$u.id] = $(if ($u.userPrincipalName) { [string]$u.userPrincipalName } else { [string]$u.displayName }) } }
        Add-AsoSafe $res 'Authentication methods of administrators' {
            $ids = @($c.roles.Keys); $b = Invoke-AsoGraphBatch -Tenant $Tenant -Requests @($ids | ForEach-Object { @{ id = "a$_"; url = "/users/$_/authentication/methods" } })
            foreach ($k in $ids) { if ($null -ne $b["a$k"]) { $c.live[$k] = @(ConvertTo-AsoMethodNames @($b["a$k"].value)) } }
        } -Names $admNames
    }
    Add-AsoSafe $res 'Mailbox usage' { foreach ($m in @(Get-AsoGraphCsvReport -Tenant $Tenant -Path "/reports/getMailboxUsageDetail(period='D30')")) { if ($m.'Is Deleted' -ne 'True' -and $m.'User Principal Name') { $c.mbx[([string]$m.'User Principal Name').ToLowerInvariant()] = $m } } }
    Add-AsoSafe $res 'OneDrive usage' { foreach ($o in @(Get-AsoGraphCsvReport -Tenant $Tenant -Path "/reports/getOneDriveUsageAccountDetail(period='D30')")) { if ($o.'Is Deleted' -ne 'True' -and $o.'Owner Principal Name') { $c.od[([string]$o.'Owner Principal Name').ToLowerInvariant()] = $o } } }
    Add-AsoSafe $res 'Risky users' {
        try { $c.risky = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/identityProtection/riskyUsers?$filter=riskState eq ''atRisk'' or riskState eq ''confirmedCompromised''&$top=500' -MaxItems 2000) }
        catch { if (Test-AsoLicenceError $_.Exception.Message) { $c.riskNote = 'Risky users and risk detections need Entra ID P2 (Identity Protection) and were skipped.' } else { throw } }
    }
    if (-not $c.riskNote) {
        Add-AsoSafe $res 'Risk detections' {
            $since = $now.AddDays(-30).ToString('yyyy-MM-ddTHH:mm:ssZ')
            try { $c.detections = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/identityProtection/riskDetections?`$filter=detectedDateTime ge $since&`$top=500" -MaxItems 1000) }
            catch { if (Test-AsoLicenceError $_.Exception.Message) { $c.riskNote = 'Risk detections need Entra ID P2 (Identity Protection) and were skipped.' } else { throw } }
        }
    }
    if ($c.riskNote) { $res.Notes.Add($c.riskNote) }

    $skuById = @{}; foreach ($s in $c.skus) { if ($s.skuId) { $skuById[[string]$s.skuId] = [string]$s.skuPartNumber } }
    $riskBy = @{}; foreach ($r in $c.risky) { if ($r.id) { $riskBy[[string]$r.id] = $r } }
    $hashed = $false
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($u in $c.users) {
        $id = [string]$u.id; $upn = [string]$u.userPrincipalName; $k = $upn.ToLowerInvariant()
        $isGuest = [string]$u.userType -eq 'Guest'
        $lic = @(@($u.assignedLicenses) | Where-Object { $_ -and $_.skuId } | ForEach-Object { Get-AsoSkuName $skuById[[string]$_.skuId] })
        $reg = $c.reg[$id]
        $methods = if ($c.live.ContainsKey($id)) { @($c.live[$id]) } elseif ($reg) { @($reg.methodsRegistered | Where-Object { $_ }) } else { @() }
        $known = $c.live.ContainsKey($id) -or [bool]$reg
        $sv = Get-AsoMethodStrength $methods
        $mfa = if ($known) { [bool]$sv.Mfa } else { $null }
        $phr = if ($known) { [bool]$sv.Phish } else { $null }
        $si = $u.signInActivity
        $last = ConvertTo-AsoDay $(if ($si) { $si.lastSignInDateTime })
        $lastNi = ConvertTo-AsoDay $(if ($si) { $si.lastNonInteractiveSignInDateTime })
        $lastAny = @($last, $lastNi | Where-Object { $_ } | Sort-Object -Descending)[0]
        $days = if ($lastAny) { [int]($now - $lastAny).TotalDays } else { $null }
        $created = ConvertTo-AsoDay $u.createdDateTime
        $inactive = $c.signIn -and [bool]$u.accountEnabled -and ((-not $lastAny -and $created -and ($now - $created).TotalDays -gt $inactiveDays) -or ($null -ne $days -and $days -ge $inactiveDays))
        $m = $c.mbx[$k]; $o = $c.od[$k]
        $roles = if ($c.roles.ContainsKey($id)) { @($c.roles[$id]) } else { @() }
        $rk = $riskBy[$id]
        $flags = @()
        if (-not $isGuest -and $u.accountEnabled -and $mfa -eq $false) { $flags += 'No MFA' }
        if ($roles.Count -and $mfa -eq $false) { $flags += 'Admin without MFA' }
        if ($roles.Count -and $phr -eq $false) { $flags += 'Admin without phishing-resistant MFA' }
        if (-not $u.accountEnabled -and $lic.Count) { $flags += 'Disabled with licence' }
        if ($inactive) { $flags += 'Inactive' }
        if ($rk) { $flags += "Risk: $($rk.riskLevel)" }
        $rows.Add([pscustomobject]@{
                Name = [string]$u.displayName; Upn = $upn; Type = $(if ($isGuest) { 'Guest' } else { 'Member' }); Enabled = [bool]$u.accountEnabled; Flags = ($flags -join ', ')
                Licences = ($lic -join '; '); LicenceCount = $lic.Count; Mfa = $(if ($null -eq $mfa) { '' } elseif ($mfa) { 'Yes' } else { 'No' }); PhishingResistant = $(if ($null -eq $phr) { '' } elseif ($phr) { 'Yes' } else { 'No' })
                DefaultMethod = $(if ($reg) { [string]$reg.defaultMfaMethod } else { '' }); Methods = ($methods -join ', '); Roles = ($roles -join '; '); IsAdmin = [bool]$roles.Count
                LastSignIn = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }; LastNonInteractive = if ($lastNi) { $lastNi.ToString('yyyy-MM-dd') } else { '' }; DaysSinceSignIn = $days; Inactive = $inactive
                Created = if ($created) { $created.ToString('yyyy-MM-dd') } else { '' }; Synced = [bool]$u.onPremisesSyncEnabled; Department = [string]$u.department; JobTitle = [string]$u.jobTitle; UsageLocation = [string]$u.usageLocation
                MailboxGB = if ($m -and $m.'Storage Used (Byte)') { [math]::Round([double]$m.'Storage Used (Byte)' / 1GB, 2) } else { $null }; Archive = $(if ($m) { [string]$m.'Has Archive' } else { '' })
                OneDriveGB = if ($o -and $o.'Storage Used (Byte)') { [math]::Round([double]$o.'Storage Used (Byte)' / 1GB, 2) } else { $null }; OneDriveFiles = if ($o) { [int]$o.'File Count' } else { $null }
                RiskLevel = if ($rk) { [string]$rk.riskLevel } else { '' }; RiskState = if ($rk) { [string]$rk.riskState } else { '' }
            })
    }
    if ($c.mbx.Count -and -not @($rows | Where-Object { $null -ne $_.MailboxGB }).Count) { $hashed = $true }
    if ($hashed) { $res.Notes.Add('Mailbox and OneDrive sizes could not be matched to users: Microsoft 365 "conceal user, group and site names" is on (M365 admin center > Settings > Org settings > Reports).') }

    # licences
    $lRows = @($c.skus | Where-Object { $_.capabilityStatus -ne 'Deleted' } | ForEach-Object {
            $tot = [int]$_.prepaidUnits.enabled; $used = [int]$_.consumedUnits
            [pscustomobject]@{ Licence = (Get-AsoSkuName ([string]$_.skuPartNumber)); Sku = [string]$_.skuPartNumber; Status = [string]$_.capabilityStatus; Purchased = $tot; Assigned = $used; Available = [math]::Max(0, $tot - $used); Warning = [int]$_.prepaidUnits.warning; Suspended = [int]$_.prepaidUnits.suspended }
        } | Sort-Object Purchased -Descending)
    $wasteDisabled = @($rows | Where-Object { -not $_.Enabled -and $_.LicenceCount -gt 0 })
    $wasteInactive = @($rows | Where-Object { $_.Enabled -and $_.Inactive -and $_.LicenceCount -gt 0 -and $_.Type -eq 'Member' })
    $paidFree = [int](($lRows | Where-Object { $_.Sku -notmatch '(?i)FREE|TRIAL|EXPLORATORY|VIRAL|POWER_BI_STANDARD|STREAM|WINDOWS_STORE|MCOPSTNC|CCIBOTS' -and $_.Purchased -lt 10000 } | Measure-Object Available -Sum).Sum)

    $members = @($rows | Where-Object { $_.Type -eq 'Member' })
    $enabled = @($members | Where-Object Enabled)
    $noMfa = @($enabled | Where-Object { $_.Mfa -eq 'No' -and $_.LicenceCount -gt 0 })
    $adminNoMfa = @($rows | Where-Object { $_.IsAdmin -and $_.Mfa -eq 'No' })
    $adminNoPhr = @($rows | Where-Object { $_.IsAdmin -and $_.PhishingResistant -eq 'No' })   # the same rule as the Authentication methods report (disabled admins too)
    $riskHigh = @($c.risky | Where-Object { $_.riskLevel -eq 'high' -or $_.riskState -eq 'confirmedCompromised' })

    $res.Kpis.Add((New-AsoKpi 'members' 'Member accounts' $members.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'enabledMembers' 'Enabled member accounts' $enabled.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'licensedUsers' 'Licensed users' @($rows | Where-Object { $_.LicenceCount -gt 0 }).Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'usersNoMfa' 'Licensed users without MFA' $(if ($c.regOk) { $noMfa.Count } else { $null }) $(if (-not $c.regOk) { 'info' } elseif ($noMfa.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'adminsNoPhishResistant' 'Admins without phishing-resistant MFA' $(if ($c.regOk) { $adminNoPhr.Count } else { $null }) $(if (-not $c.regOk) { 'info' } elseif ($adminNoPhr.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'disabledLicensed' 'Disabled users still licensed' $wasteDisabled.Count $(if ($wasteDisabled.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'unusedLicences' 'Purchased licences not assigned' $paidFree $(if ($paidFree -gt 0) { 'warn' } else { 'ok' })))
    if (-not $c.riskNote) {
        $res.Kpis.Add((New-AsoKpi 'riskyUsers' 'Risky users (Identity Protection)' @($c.risky).Count $(if ($riskHigh.Count) { 'bad' } elseif (@($c.risky).Count) { 'warn' } else { 'ok' })))
        $res.Kpis.Add((New-AsoKpi 'riskDetections30d' 'Risk detections (30 days)' @($c.detections).Count 'info'))
    }

    if ($adminNoMfa.Count) { $res.Findings.Add((New-AsoFinding -Severity Critical -Title 'Admins without any MFA method registered' -Detail ((@($adminNoMfa | Select-Object -First 8 -ExpandProperty Upn)) -join ', ') -Count $adminNoMfa.Count -Recommendation 'Register MFA for every admin now and enforce it with Conditional Access.' -Key 'adminNoMfa')) }
    if ($noMfa.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Licensed users without MFA' -Detail ((@($noMfa | Select-Object -First 8 -ExpandProperty Upn)) -join ', ') -Count $noMfa.Count -Recommendation 'Run an MFA registration campaign and require MFA for all users with Conditional Access.' -Key 'usersNoMfa')) }
    if ($riskHigh.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Users at high risk or confirmed compromised' -Detail ((@($riskHigh | Select-Object -First 8 | ForEach-Object { $_.userPrincipalName })) -join ', ') -Count $riskHigh.Count -Recommendation 'Reset the password, revoke sessions and review the sign-ins; enable a user-risk Conditional Access policy.' -Key 'riskyUsers')) }
    if ($adminNoPhr.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Admins without phishing-resistant MFA (FIDO2 / Windows Hello / passkey)' -Count $adminNoPhr.Count -Recommendation 'Give admins a passkey or FIDO2 key and require the phishing-resistant authentication strength for admin roles.' -Key 'adminNoPhr')) }
    if ($wasteDisabled.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Disabled accounts still hold licences' -Detail ((@($wasteDisabled | Select-Object -First 8 -ExpandProperty Upn)) -join ', ') -Count $wasteDisabled.Count -Recommendation 'Remove the licences (or convert to shared mailboxes) to save cost.' -Key 'disabledLicensed')) }
    if ($wasteInactive.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title "Licensed users with no sign-in for $inactiveDays+ days" -Count $wasteInactive.Count -Recommendation 'Confirm with the customer and remove the licence or disable the account.' -Key 'inactiveLicensed')) }
    if ($paidFree -gt 0) { $res.Findings.Add((New-AsoFinding -Severity Info -Title 'Purchased licences that are not assigned' -Count $paidFree -Recommendation 'Reduce the subscription at the next renewal or assign the licences.' -Key 'unusedLicences')) }

    $res.Tables.Add((New-AsoTable 'users' 'All users' @(
                (New-AsoCol Name 'Name'), (New-AsoCol Upn 'User name'), (New-AsoCol Type 'Type'), (New-AsoCol Enabled 'Enabled'), (New-AsoCol Flags 'Flags' badge), (New-AsoCol Licences 'Licences'), (New-AsoCol Mfa 'MFA'), (New-AsoCol PhishingResistant 'Phishing-resistant'),
                (New-AsoCol DefaultMethod 'Default method'), (New-AsoCol Roles 'Admin roles'), (New-AsoCol LastSignIn 'Last sign-in' date), (New-AsoCol LastNonInteractive 'Last non-interactive' date), (New-AsoCol DaysSinceSignIn 'Days since sign-in' number),
                (New-AsoCol MailboxGB 'Mailbox (GB)' number), (New-AsoCol Archive 'Archive'), (New-AsoCol OneDriveGB 'OneDrive (GB)' number), (New-AsoCol RiskLevel 'Risk' badge), (New-AsoCol Created 'Created' date), (New-AsoCol Synced 'Synced from AD'),
                (New-AsoCol Department 'Department'), (New-AsoCol JobTitle 'Job title'), (New-AsoCol UsageLocation 'Usage location')
            ) @($rows | Sort-Object @{e = { -not $_.Flags } }, @{e = { -not $_.IsAdmin } }, Name)))
    $res.Tables.Add((New-AsoTable 'licences' 'Licences' @((New-AsoCol Licence 'Licence'), (New-AsoCol Sku 'SKU'), (New-AsoCol Status 'Status' badge), (New-AsoCol Purchased 'Purchased' number), (New-AsoCol Assigned 'Assigned' number), (New-AsoCol Available 'Available' number), (New-AsoCol Suspended 'Suspended' number)) $lRows))
    if (-not $c.riskNote) {
        $res.Tables.Add((New-AsoTable 'riskyusers' 'Risky users (Identity Protection)' @((New-AsoCol User 'User'), (New-AsoCol Name 'Name'), (New-AsoCol RiskLevel 'Risk level' badge), (New-AsoCol RiskState 'State' badge), (New-AsoCol Detail 'Detail'), (New-AsoCol Updated 'Last updated' date)) @(
                    $c.risky | ForEach-Object { [pscustomobject]@{ User = [string]$_.userPrincipalName; Name = [string]$_.userDisplayName; RiskLevel = [string]$_.riskLevel; RiskState = [string]$_.riskState; Detail = [string]$_.riskDetail; Updated = $(if ($_.riskLastUpdatedDateTime) { ([datetime]$_.riskLastUpdatedDateTime).ToString('yyyy-MM-dd') } else { '' }) } } | Sort-Object @{e = { switch ($_.RiskLevel) { 'high' { 0 } 'medium' { 1 } default { 2 } } } })))
        $res.Tables.Add((New-AsoTable 'riskdetections' 'Risk detections (last 30 days)' @((New-AsoCol Detected 'Detected' date), (New-AsoCol User 'User'), (New-AsoCol Event 'Detection'), (New-AsoCol RiskLevel 'Risk level' badge), (New-AsoCol State 'State' badge), (New-AsoCol Ip 'IP address'), (New-AsoCol Location 'Location')) @(
                    $c.detections | ForEach-Object { [pscustomobject]@{ Detected = $(if ($_.detectedDateTime) { ([datetime]$_.detectedDateTime).ToString('yyyy-MM-dd') } else { '' }); User = [string]$_.userPrincipalName; Event = [string]$_.riskEventType; RiskLevel = [string]$_.riskLevel; State = [string]$_.riskState; Ip = [string]$_.ipAddress; Location = $(if ($_.location) { (@($_.location.city, $_.location.countryOrRegion) | Where-Object { $_ }) -join ', ' } else { '' }) } } | Sort-Object Detected -Descending)))
    }
    $res
}
