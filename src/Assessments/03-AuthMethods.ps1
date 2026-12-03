# Authentication methods registered across users (userRegistrationDetails) + tenant authentication methods policy.

function Invoke-AsoAuthMethodsAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'AuthMethods' -Title 'Authentication methods in use' -Tenant $Tenant
    $ctx = @{ reg = @(); policy = $null }
    $ctx.regOk = $false
    Add-AsoSafe $res 'User registration details' { $ctx.reg = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/reports/authenticationMethods/userRegistrationDetails?$top=999'); $ctx.regOk = $true }
    Add-AsoSafe $res 'Authentication methods policy' { $ctx.policy = Invoke-AsoGraph -Tenant $Tenant -Uri '/policies/authenticationMethodsPolicy' }
    $reg = @($ctx.reg)

    $phishRes = 'fido2SecurityKey', 'windowsHelloForBusiness', 'passKeyDeviceBound', 'passKeyDeviceBoundAuthenticator', 'passKeyDeviceBoundWindowsHello', 'certificateBasedAuthentication'
    $weak = 'mobilePhone', 'alternateMobilePhone', 'officePhone', 'email'
    $labels = @{
        mobilePhone = 'SMS / voice (mobile phone)'; alternateMobilePhone = 'Voice (alternate phone)'; officePhone = 'Voice (office phone)'; email = 'Email OTP'
        microsoftAuthenticatorPush = 'Authenticator app (push)'; microsoftAuthenticatorPasswordless = 'Authenticator (passwordless)'; softwareOneTimePasscode = 'Software OATH token (TOTP)'
        hardwareOneTimePasscode = 'Hardware OATH token'; fido2SecurityKey = 'FIDO2 security key'; windowsHelloForBusiness = 'Windows Hello for Business'; temporaryAccessPass = 'Temporary Access Pass'
        passKeyDeviceBound = 'Passkey (device-bound)'; passKeyDeviceBoundAuthenticator = 'Passkey in Authenticator'; passKeyDeviceBoundWindowsHello = 'Passkey (Windows Hello)'; securityQuestion = 'Security questions'
        certificateBasedAuthentication = 'Certificate-based auth'; passwordlessPhoneSignIn = 'Authenticator (passwordless)'
    }
    $userRows = New-Object System.Collections.Generic.List[object]
    $methodCount = @{}
    foreach ($u in $reg) {
        $m = @($u.methodsRegistered | Where-Object { $_ })
        foreach ($x in $m) { if (-not $methodCount.ContainsKey($x)) { $methodCount[$x] = 0 }; $methodCount[$x]++ }
        $hasPhish = @($m | Where-Object { $phishRes -contains $_ }).Count -gt 0
        $onlyWeak = ($m.Count -gt 0) -and (@($m | Where-Object { $weak -notcontains $_ -and $_ -ne 'securityQuestion' }).Count -eq 0)
        $strength = if ($m.Count -eq 0) { 'None' } elseif ($hasPhish) { 'Phishing-resistant' } elseif ($onlyWeak) { 'Weak (SMS/voice/email only)' } elseif ($u.isMfaRegistered) { 'Standard MFA' } else { 'No MFA' }
        $userRows.Add([pscustomobject]@{
                User = [string]$u.userDisplayName; Upn = [string]$u.userPrincipalName; Type = if ($u.userType -eq 'guest') { 'Guest' } else { 'Member' }; Admin = [bool]$u.isAdmin
                MfaRegistered = [bool]$u.isMfaRegistered; MfaCapable = [bool]$u.isMfaCapable; PasswordlessCapable = [bool]$u.isPasswordlessCapable; SsprRegistered = [bool]$u.isSsprRegistered
                DefaultMethod = [string]$u.defaultMfaMethod; Methods = (@($m | ForEach-Object { if ($labels[$_]) { $labels[$_] } else { $_ } }) -join '; '); MethodCount = $m.Count
                Strength = $strength; LastUpdated = if ($u.lastUpdatedDateTime) { ([datetime]$u.lastUpdatedDateTime).ToString('yyyy-MM-dd') } else { '' }
            })
    }

    $total = $userRows.Count
    $noMfa = @($userRows | Where-Object { -not $_.MfaRegistered })
    $adminNoMfa = @($userRows | Where-Object { $_.Admin -and -not $_.MfaRegistered })
    $adminNoPhish = @($userRows | Where-Object { $_.Admin -and $_.Strength -ne 'Phishing-resistant' })
    $weakOnly = @($userRows | Where-Object { $_.Strength -like 'Weak*' })
    $noMethods = @($userRows | Where-Object { $_.MethodCount -eq 0 })
    $phishUsers = @($userRows | Where-Object { $_.Strength -eq 'Phishing-resistant' })
    $pwless = @($userRows | Where-Object { $_.PasswordlessCapable })
    $pct = { param($n) if ($total) { [math]::Round(100.0 * $n / $total, 1) } else { 0 } }
    $mfaPct = & $pct (@($userRows | Where-Object MfaRegistered).Count)

    $res.Kpis.Add((New-AsoKpi 'users' 'Users evaluated' $total 'info'))
    $res.Kpis.Add((New-AsoKpi 'mfaPct' 'MFA registered' $mfaPct $(if ($mfaPct -ge 95) { 'ok' } elseif ($mfaPct -ge 80) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'noMfa' 'Users without MFA' $noMfa.Count $(if ($noMfa.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'adminNoMfa' 'Admins without MFA' $adminNoMfa.Count $(if ($adminNoMfa.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'adminNoPhishRes' 'Admins without phishing-resistant method' $adminNoPhish.Count $(if ($adminNoPhish.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'weakOnly' 'Users with only SMS/voice/email' $weakOnly.Count $(if ($weakOnly.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'phishResPct' 'Phishing-resistant registered' (& $pct $phishUsers.Count) 'info' '%'))
    $res.Kpis.Add((New-AsoKpi 'passwordlessPct' 'Passwordless capable' (& $pct $pwless.Count) 'info' '%'))
    if (-not $ctx.regOk) { Set-AsoKpisUnknown $res @('users', 'mfaPct', 'noMfa', 'adminNoMfa', 'adminNoPhishRes', 'weakOnly', 'phishResPct', 'passwordlessPct') }

    if ($adminNoMfa.Count) { $res.Findings.Add((New-AsoFinding -Severity Critical -Title 'Administrators without MFA registered' -Detail ((@($adminNoMfa | Select-Object -First 8 -ExpandProperty Upn)) -join ', ') -Count $adminNoMfa.Count -Recommendation 'Register MFA immediately and enforce via Conditional Access.')) }
    if ($noMfa.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Users without MFA registered' -Count $noMfa.Count -Recommendation 'Run a registration campaign; require MFA registration through Conditional Access.')) }
    if ($adminNoPhish.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Administrators without a phishing-resistant method' -Count $adminNoPhish.Count -Recommendation 'Issue FIDO2 keys / passkeys / Windows Hello and require phishing-resistant authentication strength.')) }
    if ($weakOnly.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Users relying only on SMS / voice / email' -Count $weakOnly.Count -Recommendation 'Move users to Microsoft Authenticator or passkeys.')) }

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
                (New-AsoCol User 'User'), (New-AsoCol Upn 'UPN'), (New-AsoCol Type 'Type'), (New-AsoCol Admin 'Admin'), (New-AsoCol Strength 'Strength' badge), (New-AsoCol MfaRegistered 'MFA registered'),
                (New-AsoCol PasswordlessCapable 'Passwordless capable'), (New-AsoCol SsprRegistered 'SSPR registered'), (New-AsoCol DefaultMethod 'Default MFA method'), (New-AsoCol Methods 'Registered methods'), (New-AsoCol MethodCount 'Count' number), (New-AsoCol LastUpdated 'Updated' date)
            ) @($userRows | Sort-Object @{e = { -not $_.Admin } }, MfaRegistered, User)))
    $res.Tables.Add((New-AsoTable 'policy' 'Tenant authentication methods policy' @((New-AsoCol Method 'Method'), (New-AsoCol State 'State' badge), (New-AsoCol Targets 'Included targets'), (New-AsoCol ExcludedGroups 'Excluded targets' number)) $polRows.ToArray()))
    if (-not $ctx.regOk) { foreach ($tb in @($res.Tables | Where-Object { $_.Id -in 'users', 'methods' })) { [void]$res.Tables.Remove($tb) } }   # unread = no table, so the boxes show n/a
    $res
}
