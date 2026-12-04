# Break-glass (emergency access) package: two cloud-only Global Administrator accounts (svr_ea_01 / svr_ea_02) plus the security group that every
# ALSO Conditional Access policy excludes. Available for every tenant (Business Basic and up): it needs no licence.
# Passwords are generated here, shown to the operator ONCE (to store offline) and never written to disk.

$script:AsoBgGroupName = 'ALSO-CA-BreakGlass-Exclude'
function Get-AsoBgGroupName { $script:AsoBgGroupName }
$script:AsoGlobalAdminRoleId = '62e90394-69f5-4237-9190-012177145e10'

function Get-AsoBgPrefix { $b = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/tenant-baseline.json'); $p = [string]$b.expected.emergencyAccountPrefix; if ($p) { $p } else { 'svr_ea_' } }

function New-AsoRandomPassword([int]$Length = 32) {
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%*+-=?@^_')
    $all = -join $sets; $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $pick = { param([string]$chars) $b = New-Object byte[] 4; $rng.GetBytes($b); $chars[[int]([BitConverter]::ToUInt32($b, 0) % $chars.Length)] }
    $out = New-Object System.Collections.Generic.List[char]
    foreach ($s in $sets) { $out.Add((& $pick $s)) }
    while ($out.Count -lt $Length) { $out.Add((& $pick $all)) }
    # shuffle
    $arr = $out.ToArray(); for ($i = $arr.Length - 1; $i -gt 0; $i--) { $b = New-Object byte[] 4; $rng.GetBytes($b); $j = [int]([BitConverter]::ToUInt32($b, 0) % ($i + 1)); $t = $arr[$i]; $arr[$i] = $arr[$j]; $arr[$j] = $t }
    -join $arr
}

function Get-AsoBreakGlassState {
    <# Read-only: does this tenant have the break-glass group and emergency accounts? #>
    param([Parameter(Mandatory)]$Tenant)
    $pre = Get-AsoBgPrefix
    $g = $null; $users = @(); $err = ''
    # a read error is reported (ReadError), never taken as "not there": otherwise a second group / account would be created next to the existing one
    try { $g = @(Invoke-AsoGraph -Tenant $Tenant -Uri ("/groups?`$filter=displayName eq '" + $script:AsoBgGroupName + "'&`$select=id,displayName")) | Where-Object { [string]$_.displayName -eq $script:AsoBgGroupName } | Select-Object -First 1 } catch { $err = "The groups could not be read: $(Get-AsoErrText $_)" }
    try { $users = @(Invoke-AsoGraph -Tenant $Tenant -Uri ("/users?`$filter=startswith(userPrincipalName,'$pre')&`$select=id,userPrincipalName,accountEnabled")) } catch { if (-not $err) { $err = "The users could not be read: $(Get-AsoErrText $_)" } }
    [pscustomobject]@{ TenantId = [string]$Tenant.TenantId; Tenant = [string]$Tenant.DisplayName; GroupId = $(if ($g) { [string]$g.id } else { '' }); GroupName = $script:AsoBgGroupName; Accounts = @($users | ForEach-Object { [string]$_.userPrincipalName }); Prefix = $pre; ReadError = $err }
}

function Invoke-AsoBreakGlassSetup {
    <#
      Creates (idempotently) the break-glass group, the emergency accounts and the Global Administrator role assignment, and puts the accounts in the group.
      Output rows have the same shape as the other apply results; rows with a Secret property carry a generated password (the caller shows it once and drops it).
      A restore point is written so the whole setup can be undone from the deployment history.
    #>
    param([Parameter(Mandatory)]$Tenant, [int]$Accounts = 2, [bool]$CreateAccounts = $true, [switch]$WhatIf, [scriptblock]$OnProgress)
    $ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $rp = [ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = $Tenant.TenantId; tenantName = $Tenant.DisplayName; createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); snapshot = 'Break-glass accounts'; whatIf = [bool]$WhatIf; created = @(); updated = @() }
    $mk = { param($Type, $Name, $Outcome, $Detail) [pscustomobject]@{ Type = $Type; Name = $Name; Action = ''; Outcome = $Outcome; Detail = $Detail; Tenant = [string]$Tenant.DisplayName; TenantId = [string]$Tenant.TenantId; Id = '' } }
    $pre = Get-AsoBgPrefix; $st = Get-AsoBreakGlassState -Tenant $Tenant
    # the accounts go on the initial *.onmicrosoft.com domain (never federated, never removed), as Microsoft recommends for emergency access
    $domain = ''; try { $dm = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/domains'); $d1 = $dm | Where-Object { $_.isInitial } | Select-Object -First 1; if (-not $d1) { $d1 = $dm | Where-Object { $_.isDefault } | Select-Object -First 1 }; if ($d1) { $domain = [string]$d1.id } } catch { }
    if (-not $domain) { $domain = [string]$Tenant.DefaultDomain }
    $rows = New-Object System.Collections.Generic.List[object]
    if ($st.ReadError) { $rows.Add((& $mk 'BreakGlass' 'Break-glass setup' 'Failed' "$($st.ReadError) Nothing was created, so no duplicate group or account can appear - try again.")); return $rows.ToArray() }
    try {
        # 1) group
        $gid = $st.GroupId
        if ($gid) { $rows.Add((& $mk 'BreakGlassGroup' $script:AsoBgGroupName 'Skipped' 'Group already exists')) }
        elseif ($WhatIf) { $gid = 'planned'; $rows.Add((& $mk 'BreakGlassGroup' $script:AsoBgGroupName 'WhatIf' 'Would create the security group that every ALSO Conditional Access policy excludes')) }
        else {
            if ($OnProgress) { & $OnProgress "Creating group $($script:AsoBgGroupName)" }
            $g = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri '/groups' -Body @{ displayName = $script:AsoBgGroupName; description = 'Emergency access (break-glass) accounts - excluded from all ALSO Conditional Access policies. Created by ALSecuro.'; mailEnabled = $false; mailNickname = 'also-breakglass-' + [guid]::NewGuid().ToString('N').Substring(0, 8); securityEnabled = $true } -Write
            $gid = [string]$g.id; $rp.created += [ordered]@{ type = 'BreakGlassGroup'; name = $script:AsoBgGroupName; id = $gid; uri = '/groups'; beta = $false }
            $rows.Add((& $mk 'BreakGlassGroup' $script:AsoBgGroupName 'Created' 'Security group created'))
        }
        # 2) accounts
        if ($CreateAccounts) {
            if (-not $domain) { throw 'The tenant default domain could not be determined.' }
            foreach ($i in 1..$Accounts) {
                $upn = ('{0}{1:00}@{2}' -f $pre, $i, $domain); $name = ('Emergency Access {0:00}' -f $i)
                # an account with this number on ANY domain counts (older versions used the default domain): never a second set of Global Administrators
                $have = @($st.Accounts | Where-Object { $_ -like ('{0}{1:00}@*' -f $pre, $i) }) | Select-Object -First 1; $exists = [bool]$have; if ($exists) { $upn = [string]$have }
                if ($exists -or $WhatIf) {
                    # preview and re-runs list EXACTLY what the deploy does: account, Global Administrator role, group membership (existing accounts get missing role / membership added)
                    $uid = ''; $isGa = $false; $isMember = $false
                    if ($exists) {
                        $rows.Add((& $mk 'BreakGlassUser' $upn 'Skipped' 'Account already exists (password unchanged)'))
                        try { $uid = [string](Invoke-AsoGraph -Tenant $Tenant -Uri "/users/$([uri]::EscapeDataString($upn))?`$select=id").id } catch { }
                        if ($uid) {
                            try { $isGa = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/roleManagement/directory/roleAssignments?`$filter=principalId eq '$uid' and roleDefinitionId eq '$($script:AsoGlobalAdminRoleId)'").Count -gt 0 } catch { }
                            if ($gid -and $gid -ne 'planned') { try { $isMember = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/groups/$gid/members?`$select=id" | Where-Object { [string]$_.id -eq $uid }).Count -gt 0 } catch { } }
                        }
                    } else { $rows.Add((& $mk 'BreakGlassUser' $upn 'WhatIf' 'Would create a cloud-only account with a long random password (shown once)')) }
                    if ($isGa) { $rows.Add((& $mk 'BreakGlassRole' $upn 'Skipped' 'Already Global Administrator')) }
                    elseif ($WhatIf) { $rows.Add((& $mk 'BreakGlassRole' $upn 'WhatIf' 'Would assign Global Administrator (permanent)')) }
                    elseif ($uid) { try { $ra = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri '/roleManagement/directory/roleAssignments' -Body @{ principalId = $uid; roleDefinitionId = $script:AsoGlobalAdminRoleId; directoryScopeId = '/' } -Write; if ($ra.id) { $rp.created += [ordered]@{ type = 'BreakGlassRole'; name = "Global Administrator for $upn"; id = [string]$ra.id; uri = '/roleManagement/directory/roleAssignments'; beta = $false } }; $rows.Add((& $mk 'BreakGlassRole' $upn 'Created' 'Global Administrator assigned (permanent)')) } catch { $rows.Add((& $mk 'BreakGlassRole' $upn 'Failed' (Get-AsoErrText $_))) } }
                    if ($isMember) { $rows.Add((& $mk 'BreakGlassMember' $upn 'Skipped' 'Already in the break-glass group')) }
                    elseif ($WhatIf) { $rows.Add((& $mk 'BreakGlassMember' $upn 'WhatIf' "Would add to the group $($script:AsoBgGroupName)")) }
                    elseif ($uid -and $gid -and $gid -ne 'planned') { try { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/groups/$gid/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$uid" } -Write); $rp.created += [ordered]@{ type = 'BreakGlassMember'; name = "$upn in $($script:AsoBgGroupName)"; id = "$uid/`$ref"; uri = "/groups/$gid/members"; beta = $false }; $rows.Add((& $mk 'BreakGlassMember' $upn 'Created' 'Added to the break-glass group')) } catch { $rows.Add((& $mk 'BreakGlassMember' $upn 'Failed' (Get-AsoErrText $_))) } }
                    continue
                }
                if ($OnProgress) { & $OnProgress "Creating $upn" }
                $pw = New-AsoRandomPassword 32
                $u = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri '/users' -Body @{ accountEnabled = $true; displayName = $name; mailNickname = ('{0}{1:00}' -f $pre, $i); userPrincipalName = $upn; passwordPolicies = 'DisablePasswordExpiration'; passwordProfile = @{ forceChangePasswordNextSignIn = $false; password = $pw } } -Write
                $uid = [string]$u.id; $rp.created += [ordered]@{ type = 'BreakGlassUser'; name = $upn; id = $uid; uri = '/users'; beta = $false }
                $row = & $mk 'BreakGlassUser' $upn 'Created' 'Cloud-only account created. The password is shown once - store it offline.'; $row | Add-Member -NotePropertyName Secret -NotePropertyValue $pw; $row | Add-Member -NotePropertyName Upn -NotePropertyValue $upn; $rows.Add($row)
                try { $ra = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri '/roleManagement/directory/roleAssignments' -Body @{ principalId = $uid; roleDefinitionId = $script:AsoGlobalAdminRoleId; directoryScopeId = '/' } -Write; if ($ra -and $ra.id) { $rp.created += [ordered]@{ type = 'BreakGlassRole'; name = "Global Administrator for $upn"; id = [string]$ra.id; uri = '/roleManagement/directory/roleAssignments'; beta = $false } }; $rows.Add((& $mk 'BreakGlassRole' $upn 'Created' 'Global Administrator assigned (permanent)')) }
                catch { $rows.Add((& $mk 'BreakGlassRole' $upn 'Failed' (Get-AsoErrText $_))) }
                if ($gid -and $gid -ne 'planned') { try { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/groups/$gid/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$uid" } -Write); $rp.created += [ordered]@{ type = 'BreakGlassMember'; name = "$upn in $($script:AsoBgGroupName)"; id = "$uid/`$ref"; uri = "/groups/$gid/members"; beta = $false }; $rows.Add((& $mk 'BreakGlassMember' $upn 'Created' 'Added to the break-glass group')) } catch { $rows.Add((& $mk 'BreakGlassMember' $upn 'Failed' (Get-AsoErrText $_))) } }
            }
        }
    } catch { $rows.Add((& $mk 'BreakGlass' 'Break-glass setup' 'Failed' (Get-AsoErrText $_))) }
    finally {
        if (-not $WhatIf -and $rp.created.Count) { $f = New-AsoRestorePointPath $Tenant; Save-AsoJson -Object $rp -Path $f -Depth 20 }
    }
    $rows.ToArray()
}

function Find-AsoSecurityGroups($Tenant, [string]$Text) {
    <# Security groups of this customer whose name contains the text (max 25), for choosing the customer's own break-glass group. Read only. #>
    $q = $Text.Trim() -replace '["\\\x00-\x1f]', ''; if ($q.Length -lt 2) { return @() }
    if ($q.Length -gt 120) { $q = $q.Substring(0, 120) }
    $hit = @(Invoke-AsoGraph -Tenant $Tenant -Uri ("/groups?`$search=" + [uri]::EscapeDataString('"displayName:' + $q + '"') + "&`$select=id,displayName,securityEnabled&`$top=100") -Eventual -NoPaging)
    @($hit | Where-Object { $_ -and $_.id -and $_.securityEnabled -and ([string]$_.displayName).IndexOf($q, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | Sort-Object { [string]$_.displayName } | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ id = [string]$_.id; name = [string]$_.displayName } })
}
function Test-AsoExcludeGroupId($Tenant, [string]$Id) {
    <# A group id chosen in the window is read back in THIS customer before anything is created with it. Returns @{ Name; Error } - Error '' = a security group of this customer. #>
    try {
        $g = Invoke-AsoGraph -Tenant $Tenant -Uri "/groups/$Id`?`$select=id,displayName,securityEnabled"
        if ($g -is [array]) { $g = @($g | Where-Object { $_ -and [string]$_.id -eq $Id })[0] }
        if (-not $g -or [string]$g.id -ne $Id) { return @{ Name = ''; Error = 'the group does not exist in this customer' } }
        if (-not $g.securityEnabled) { return @{ Name = [string]$g.displayName; Error = "'$($g.displayName)' is not a security group" } }
        return @{ Name = [string]$g.displayName; Error = '' }
    } catch { return @{ Name = ''; Error = $(if ((Get-AsoStatusCode $_) -eq 404) { 'the group does not exist in this customer' } else { "it could not be read ($(Get-AsoErrText $_))" }) } }
}
function Resolve-AsoExcludeGroup($Tenant, [string]$Name) {
    # the extra group to exclude from new Conditional Access policies, found by its exact name in this customer: one match = its id, else a result row saying why it is not excluded
    $row = { param($o, $d) [pscustomobject]@{ Type = 'Group'; Name = $Name; Action = ''; Outcome = $o; Detail = $d; TenantId = $Tenant.TenantId; Id = '' } }
    try {
        $q = $Name.Replace("'", "''")
        $hit = @(@(Invoke-AsoGraph -Tenant $Tenant -Uri ("/groups?`$filter=displayName eq '" + $q + "'&`$select=id,displayName")) | Where-Object { $_ -and [string]$_.displayName -eq $Name })
        if ($hit.Count -eq 1) { return @{ Id = [string]$hit[0].id; Row = $null } }
        return @{ Id = ''; Row = (& $row 'Skipped' $(if ($hit.Count) { "$($hit.Count) groups have this name - none of them is excluded. Use a unique name." } else { 'No group with this name in this customer - not excluded.' })) }
    } catch { return @{ Id = ''; Row = (& $row 'Failed' "The group could not be looked up - not excluded: $(Get-AsoErrText $_)") } }
}

function Get-AsoInventorySource([string]$Type, [string]$Name) {
    <# Source column of the Delete list. Break-glass: the emergency accounts (configured prefix, user name or UPN) and their exclusion group.
       ALSO template: only object types ALSO ships as templates (policies, profiles, groups, locations ...) whose name carries ALSO as a word in
       capitals (BP-ALSO-CA001, "ALSO - Compliance - ..."). Users and devices are never templates, so a domain such as alsosec.eu is not one. #>
    $pre = Get-AsoBgPrefix
    if ($Name -eq $script:AsoBgGroupName -or ($Type -eq 'User' -and $pre -and $Name.StartsWith($pre, [StringComparison]::OrdinalIgnoreCase))) { return 'Break-glass' }
    if ($Type -in 'User', 'Device', 'ManagedDevice', 'Application', 'ServicePrincipal', 'MdeIndicator') { return 'Other' }
    if ($Name -cmatch '(?<![A-Za-z])ALSO(?![A-Za-z])') { return 'ALSO template' }
    'Other'
}
