# Authentication methods registered across users (userRegistrationDetails) + tenant authentication methods policy.

$script:AsoPhishResMethods = 'fido2SecurityKey', 'windowsHelloForBusiness', 'passKeyDeviceBound', 'passKeyDeviceBoundAuthenticator', 'passKeyDeviceBoundWindowsHello', 'certificateBasedAuthentication', 'platformCredential'
function ConvertTo-AsoMethodNames([object[]]$Methods) {
    <# /users/{id}/authentication/methods objects -> the method names of the registration report (so both sources are judged the same way). The password is not a method here. #>
    foreach ($x in @($Methods | Where-Object { $_ })) {
        switch (([string]$x.'@odata.type') -replace '^#microsoft\.graph\.', '') {
            'fido2AuthenticationMethod' { 'fido2SecurityKey' }
            'windowsHelloForBusinessAuthenticationMethod' { 'windowsHelloForBusiness' }
            'platformCredentialAuthenticationMethod' { 'platformCredential' }
            'x509CertificateAuthenticationMethod' { 'certificateBasedAuthentication' }
            'microsoftAuthenticatorAuthenticationMethod' { 'microsoftAuthenticatorPush' }
            'passwordlessMicrosoftAuthenticatorAuthenticationMethod' { 'microsoftAuthenticatorPasswordless' }
            'softwareOathAuthenticationMethod' { 'softwareOneTimePasscode' }
            'hardwareOathAuthenticationMethod' { 'hardwareOneTimePasscode' }
            'phoneAuthenticationMethod' { switch ([string]$x.phoneType) { 'alternateMobile' { 'alternateMobilePhone' } 'office' { 'officePhone' } default { 'mobilePhone' } } }
            'emailAuthenticationMethod' { 'email' }
            'temporaryAccessPassAuthenticationMethod' { 'temporaryAccessPass' }
            'passwordAuthenticationMethod' { }
            default { ([string]$x.'@odata.type') -replace '^#microsoft\.graph\.', '' }
        }
    }
}
function Get-AsoMethodStrength([string[]]$Methods) {
    <# One rule for every report: email, security questions and a Temporary Access Pass are not MFA; SMS / voice is MFA but weak. #>
    $m = @($Methods | Where-Object { $_ } | Select-Object -Unique)
    $notMfa = 'email', 'securityQuestion', 'temporaryAccessPass'; $phone = 'mobilePhone', 'alternateMobilePhone', 'officePhone'
    $mfa = @($m | Where-Object { $_ -notin $notMfa })
    $st = if (-not $m.Count) { 'None' } elseif (@($m | Where-Object { $_ -in $script:AsoPhishResMethods }).Count) { 'Phishing-resistant' } elseif (@($mfa | Where-Object { $_ -notin $phone }).Count) { 'Standard MFA' } elseif ($mfa.Count) { 'Weak (SMS/voice only)' } else { 'No MFA' }
    @{ Strength = $st; Mfa = ($st -in 'Phishing-resistant', 'Standard MFA', 'Weak (SMS/voice only)'); Phish = ($st -eq 'Phishing-resistant') }
}

function Invoke-AsoAuthMethodsAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'AuthMethods' -Title 'Authentication methods in use' -Tenant $Tenant
    $ctx = @{ reg = @(); policy = $null }
    $ctx.regOk = $false
    Add-AsoSafe $res 'User registration details' { $ctx.reg = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/reports/authenticationMethods/userRegistrationDetails?$top=999'); $ctx.regOk = $true }
    Add-AsoSafe $res 'Authentication methods policy' { $ctx.policy = Invoke-AsoGraph -Tenant $Tenant -Uri '/policies/authenticationMethodsPolicy' }
    $reg = @($ctx.reg)

    $phishRes = $script:AsoPhishResMethods
    $weak = 'mobilePhone', 'alternateMobilePhone', 'officePhone', 'email'
    $labels = @{
        mobilePhone = 'SMS / voice (mobile phone)'; alternateMobilePhone = 'Voice (alternate phone)'; officePhone = 'Voice (office phone)'; email = 'Email OTP'
        microsoftAuthenticatorPush = 'Authenticator app (push)'; microsoftAuthenticatorPasswordless = 'Authenticator (passwordless)'; softwareOneTimePasscode = 'Software OATH token (TOTP)'
        hardwareOneTimePasscode = 'Hardware OATH token'; fido2SecurityKey = 'FIDO2 security key'; windowsHelloForBusiness = 'Windows Hello for Business'; temporaryAccessPass = 'Temporary Access Pass'
        passKeyDeviceBound = 'Passkey (device-bound)'; passKeyDeviceBoundAuthenticator = 'Passkey in Authenticator'; passKeyDeviceBoundWindowsHello = 'Passkey (Windows Hello)'; securityQuestion = 'Security questions'
        certificateBasedAuthentication = 'Certificate-based auth'; platformCredential = 'Platform credential (macOS)'; passwordlessPhoneSignIn = 'Authenticator (passwordless)'
    }
    $userRows = New-Object System.Collections.Generic.List[object]
    $methodCount = @{}
    # who is an admin: every Entra role holder - active AND eligible (PIM), direct, via groups and PIM groups. Microsoft's isAdmin flag in the
    # registration report only knows active roles (and is refreshed with a delay), so it is used only when the roles cannot be read.
    $adm = @{}; $ctx.rolesOk = $false
    Add-AsoSafe $res 'Administrator roles' {
        $er = Get-AsoEntraRoleRows -Tenant $Tenant -Res $res
        foreach ($r in @($er.Rows | Where-Object { $_.Type -in 'User', 'Guest' -and $_.PrincipalId })) {
            $k = [string]$r.PrincipalId; if (-not $adm.ContainsKey($k)) { $adm[$k] = @{ Upn = [string]$r.Upn; Name = [string]$r.Principal; Type = [string]$r.Type; Roles = New-Object System.Collections.Generic.List[string] } }
            $lbl = "$($r.Role) ($(if ($r.State -like 'Eligible*') { 'eligible' } else { 'active' }))"; if (-not $adm[$k].Roles.Contains($lbl)) { $adm[$k].Roles.Add($lbl) }
        }
        $ctx.rolesOk = $er.ActiveOk   # without the role assignments nobody would be an admin: then the isAdmin fallback is used
    }
    if (-not $ctx.rolesOk) { $res.Notes.Add("Administrator roles could not be read: 'Admin' falls back to Microsoft's isAdmin flag of the registration report, which leaves out eligible (PIM) and group-based admins.") }
    # admins: their methods are read directly from Microsoft (the registration report can be a day behind and may not list new accounts)
    $live = @{}
    if ($adm.Count) {
        $admNames = @{}; foreach ($k in @($adm.Keys)) { $admNames[$k] = $(if ($adm[$k].Upn) { $adm[$k].Upn } else { $adm[$k].Name }) }
        Add-AsoSafe $res 'Authentication methods of administrators' {
            $ids = @($adm.Keys); $b = Invoke-AsoGraphBatch -Tenant $Tenant -Requests @($ids | ForEach-Object { @{ id = "a$_"; url = "/users/$_/authentication/methods" } })
            foreach ($k in $ids) { $body = $b["a$k"]; if ($null -ne $body) { $live[$k] = @(ConvertTo-AsoMethodNames @($body.value)) } }
            $missed = @($ids | Where-Object { -not $live.ContainsKey($_) }); $miss = $missed.Count
            if ($miss) { $who = @($missed | Select-Object -First 5 | ForEach-Object { if ($adm[$_].Upn) { $adm[$_].Upn } elseif ($adm[$_].Name) { $adm[$_].Name } else { $_ } }) -join ', '; $res.Notes.Add("The registered methods of $miss administrator(s) could not be read directly: $who$(if ($miss -gt 5) { " and $($miss - 5) more" }) (the signed-in account needs Global Reader or Privileged Authentication Administrator) - the registration report is used for them where it lists them.") }
        } -Names $admNames
    }
    $seen = @{}
    $addRow = {
        param($Id, $Name, $Upn, $UserType, [string[]]$m, $u, [string]$Source)
        $isAdm = if ($ctx.rolesOk) { $adm.ContainsKey([string]$Id) } else { [bool]($u -and $u.isAdmin) }
        $sv = if ($null -eq $m) { @{ Strength = 'Unknown'; Mfa = $null } } else { Get-AsoMethodStrength $m }
        if ($null -ne $m) { foreach ($x in $m) { if (-not $methodCount.ContainsKey($x)) { $methodCount[$x] = 0 }; $methodCount[$x]++ } }
        $userRows.Add([pscustomobject]@{
                User = [string]$Name; Upn = [string]$Upn; Type = $UserType; Admin = [bool]$isAdm; Roles = $(if ($adm.ContainsKey([string]$Id)) { @($adm[[string]$Id].Roles) -join '; ' } else { '' })
                MfaRegistered = $sv.Mfa; MfaCapable = $(if ($u) { [bool]$u.isMfaCapable } else { $sv.Mfa }); PasswordlessCapable = $(if ($u) { [bool]$u.isPasswordlessCapable } else { $null }); SsprRegistered = $(if ($u) { [bool]$u.isSsprRegistered } else { $null })
                DefaultMethod = $(if ($u) { [string]$u.defaultMfaMethod } else { '' }); Methods = $(if ($null -eq $m) { '' } else { (@($m | ForEach-Object { if ($labels[$_]) { $labels[$_] } else { $_ } }) -join '; ') }); MethodCount = $(if ($null -eq $m) { 0 } else { $m.Count })
                Strength = $sv.Strength; Source = $Source; LastUpdated = $(if ($u -and $u.lastUpdatedDateTime) { ([datetime]$u.lastUpdatedDateTime).ToString('yyyy-MM-dd') } else { '' })
            })
    }
    foreach ($u in $reg) {
        $id = [string]$u.id; $seen[$id] = $true
        if ($live.ContainsKey($id)) { & $addRow $id $u.userDisplayName $u.userPrincipalName $(if ($u.userType -eq 'guest') { 'Guest' } else { 'Member' }) $live[$id] $u 'Live (admin)' }
        else { & $addRow $id $u.userDisplayName $u.userPrincipalName $(if ($u.userType -eq 'guest') { 'Guest' } else { 'Member' }) @($u.methodsRegistered | Where-Object { $_ }) $u 'Registration report' }
    }
    # admins the registration report does not list (new accounts, or the report could not be read)
    foreach ($k in @($adm.Keys | Where-Object { -not $seen.ContainsKey($_) })) {
        $a = $adm[$k]; & $addRow $k $a.Name $a.Upn $(if ($a.Type -eq 'Guest') { 'Guest' } else { 'Member' }) $(if ($live.ContainsKey($k)) { $live[$k] } else { $null }) $null $(if ($live.ContainsKey($k)) { 'Live (admin)' } else { 'Not readable' })
    }
    $unk = @($userRows | Where-Object { $_.Admin -and $_.Strength -eq 'Unknown' })
    if ($unk.Count) { $res.Notes.Add("$($unk.Count) administrator(s) could not be checked (no registration data and their methods could not be read): $((@($unk | Select-Object -First 6 -ExpandProperty Upn)) -join ', '). They are not counted in the admin MFA boxes.") }

    $total = $userRows.Count
    $noMfa = @($userRows | Where-Object { $_.MfaRegistered -eq $false })
    # the same rules as the dashboard boxes / drill-down lists (Get-AsoDrillDefs): an admin that could not be checked is never counted as OK or as missing MFA
    $adminNoMfa = @($userRows | Where-Object { $_.Admin -and $_.MfaRegistered -eq $false })
    $adminNoPhish = @($userRows | Where-Object { $_.Admin -and $_.Strength -notin 'Phishing-resistant', 'Unknown' })
    $weakOnly = @($userRows | Where-Object { $_.Strength -like 'Weak*' })
    $noMethods = @($userRows | Where-Object { $_.MethodCount -eq 0 })
    $phishUsers = @($userRows | Where-Object { $_.Strength -eq 'Phishing-resistant' })
    $pwless = @($userRows | Where-Object { $_.PasswordlessCapable })
    $pct = { param($n) if ($total) { [math]::Round(100.0 * $n / $total, 1) } else { 0 } }
    $mfaPct = & $pct (@($userRows | Where-Object { $_.MfaRegistered -eq $true }).Count)

    $res.Kpis.Add((New-AsoKpi 'users' 'Users evaluated' $total 'info'))
    $res.Kpis.Add((New-AsoKpi 'mfaPct' 'MFA registered' $mfaPct $(if ($mfaPct -ge 95) { 'ok' } elseif ($mfaPct -ge 80) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'noMfa' 'Users without MFA' $noMfa.Count $(if ($noMfa.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'adminNoMfa' 'Admins without MFA' $adminNoMfa.Count $(if ($adminNoMfa.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'adminNoPhishRes' 'Admins without phishing-resistant method' $adminNoPhish.Count $(if ($adminNoPhish.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'weakOnly' 'Users with only SMS / voice' $weakOnly.Count $(if ($weakOnly.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'phishResPct' 'Phishing-resistant registered' (& $pct $phishUsers.Count) 'info' '%'))
    $res.Kpis.Add((New-AsoKpi 'passwordlessPct' 'Passwordless capable' (& $pct $pwless.Count) 'info' '%'))
    if (-not $ctx.regOk) { Set-AsoKpisUnknown $res @(@('users', 'mfaPct', 'noMfa', 'weakOnly', 'phishResPct', 'passwordlessPct') + $(if ($live.Count) { @() } else { @('adminNoMfa', 'adminNoPhishRes') })) }

    if ($adminNoMfa.Count) { $res.Findings.Add((New-AsoFinding -Severity Critical -Title 'Administrators without MFA registered' -Detail ((@($adminNoMfa | Select-Object -First 8 -ExpandProperty Upn)) -join ', ') -Count $adminNoMfa.Count -Recommendation 'Register MFA immediately and enforce via Conditional Access.')) }
    if ($noMfa.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Users without MFA registered' -Count $noMfa.Count -Recommendation 'Run a registration campaign; require MFA registration through Conditional Access.')) }
    if ($adminNoPhish.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Administrators without a phishing-resistant method' -Count $adminNoPhish.Count -Recommendation 'Issue FIDO2 keys / passkeys / Windows Hello and require phishing-resistant authentication strength.')) }
    if ($weakOnly.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Users relying only on SMS / voice' -Count $weakOnly.Count -Recommendation 'Move users to Microsoft Authenticator or passkeys.')) }

    # tenant policy
    $polRows = New-Object System.Collections.Generic.List[object]
    foreach ($c in @($ctx.policy.authenticationMethodConfigurations)) {
        $polRows.Add([pscustomobject]@{ Method = [string]$c.id; State = [string]$c.state; ExcludedGroups = @($c.excludeTargets | Where-Object { $_.id -ne 'all_users' }).Count; Targets = (@($c.includeTargets | ForEach-Object { $_.id }) -join ', ') })
    }
    $sms = $polRows | Where-Object { $_.Method -eq 'Sms' -and $_.State -eq 'enabled' }
    if ($sms) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'SMS sign-in method enabled in tenant policy' -Recommendation 'Disable SMS for sign-in where Authenticator / passkeys are available.')) }

    $methodRows = @($methodCount.Keys | ForEach-Object { [pscustomobject]@{ Method = $(if ($labels[$_]) { $labels[$_] } else { $_ }); Users = $methodCount[$_]; Percent = (& $pct $methodCount[$_]); Class = $(if ($phishRes -contains $_) { 'Phishing-resistant' } elseif ($weak -contains $_) { 'Weak' } else { 'Standard' }) } } | Sort-Object Users -Descending)
    $res.Tables.Add((New-AsoTable 'methods' 'Methods registered (users per method)' @((New-AsoCol Method 'Method'), (New-AsoCol Class 'Class' badge), (New-AsoCol Users 'Users' number), (New-AsoCol Percent '% of users' number)) $methodRows))
    $res.Tables.Add((New-AsoTable 'users' 'Per-user registration' @(
                (New-AsoCol User 'User'), (New-AsoCol Upn 'UPN'), (New-AsoCol Type 'Type'), (New-AsoCol Admin 'Admin'), (New-AsoCol Roles 'Admin roles'), (New-AsoCol Strength 'Strength' badge), (New-AsoCol MfaRegistered 'MFA registered'),
                (New-AsoCol PasswordlessCapable 'Passwordless capable'), (New-AsoCol SsprRegistered 'SSPR registered'), (New-AsoCol DefaultMethod 'Default MFA method'), (New-AsoCol Methods 'Registered methods'), (New-AsoCol MethodCount 'Count' number), (New-AsoCol Source 'Source'), (New-AsoCol LastUpdated 'Updated' date)
            ) @($userRows | Sort-Object @{e = { -not $_.Admin } }, MfaRegistered, User)))
    $res.Tables.Add((New-AsoTable 'policy' 'Tenant authentication methods policy' @((New-AsoCol Method 'Method'), (New-AsoCol State 'State' badge), (New-AsoCol Targets 'Included targets'), (New-AsoCol ExcludedGroups 'Excluded targets' number)) $polRows.ToArray()))
    if (-not $ctx.regOk) {
        # unread report = no 'methods' table (n/a); the 'users' table stays only when the admins were checked directly (then it lists only admins)
        foreach ($tb in @($res.Tables | Where-Object { $_.Id -eq 'methods' -or ($_.Id -eq 'users' -and -not $live.Count) })) { [void]$res.Tables.Remove($tb) }
        if ($live.Count) { $res.Notes.Add('The registration report could not be read (it needs Entra ID P1/P2 and Reports.Read.All): only administrators are listed, checked directly.') }
    }
    $res
}
