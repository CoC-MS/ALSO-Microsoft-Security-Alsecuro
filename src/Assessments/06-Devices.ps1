# Intune-managed and Entra-registered devices: inactive, non-compliant, unencrypted, unmanaged.

function Get-AsoOsFamily([string]$Os) {
    switch -Regex ($Os) { '^(?i)windows' { 'Windows' } '^(?i)(mac|osx)' { 'macOS' } '^(?i)(ios|ipados|iphone|ipad)' { 'iOS' } '^(?i)android' { 'Android' } '^(?i)(linux|ubuntu|debian|rhel|red hat)' { 'Linux' } default { if ($Os) { 'Other' } else { 'Unknown' } } }
}
function ConvertTo-AsoOsVersion([string]$V) { $m = [regex]::Match($V, '^\d+(\.\d+){0,3}'); if (-not $m.Success) { return $null }; $p = @($m.Value -split '\.'); while ($p.Count -lt 2) { $p += '0' }; try { [version]($p -join '.') } catch { $null } }

function Invoke-AsoDevicesAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $t = $Config.thresholds
    $res = New-AsoResult -Id 'Devices' -Title 'Devices: inactive and non-compliant' -Tenant $Tenant
    $ctx = @{ intune = @(); entra = @(); intuneOk = $true }
    $now = (Get-Date).ToUniversalTime()
    Add-AsoSafe $res 'Intune managed devices' {
        try { $ctx.intune = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,osVersion,complianceState,lastSyncDateTime,userPrincipalName,isEncrypted,managedDeviceOwnerType,enrolledDateTime,jailBroken,model,manufacturer,serialNumber,azureADDeviceId,managementAgent&$top=1000') }
        catch { if ((Get-AsoStatusCode $_) -in 400, 403, 404) { $ctx.intuneOk = $false; $res.Notes.Add('Intune devices not available (no Intune licence / permission).') } else { throw } }
    }
    Add-AsoSafe $res 'Entra devices' { $ctx.entra = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/devices?$select=id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,isCompliant,isManaged,accountEnabled,approximateLastSignInDateTime,registrationDateTime,profileType,managementType&$top=999') }

    $iRows = New-Object System.Collections.Generic.List[object]
    $intuneByAad = @{}
    foreach ($d in $ctx.intune) {
        $last = if ($d.lastSyncDateTime) { ([datetime]$d.lastSyncDateTime).ToUniversalTime() } else { $null }
        $days = if ($last) { [int]($now - $last).TotalDays } else { $null }
        $inactive = (-not $last) -or ($days -ge [int]$t.inactiveDeviceDays)
        $os = [string]$d.operatingSystem
        $needsEnc = $os -in 'Windows', 'macOS'
        $unenc = $needsEnc -and ($d.isEncrypted -eq $false)
        $nonc = $d.complianceState -in 'noncompliant', 'error', 'conflict'
        $flags = @(); if ($inactive) { $flags += 'Inactive' }; if ($nonc) { $flags += 'Non-compliant' }; if ($unenc) { $flags += 'Not encrypted' }; if ($d.jailBroken -eq 'True') { $flags += 'Jailbroken/rooted' }
        if ($d.azureADDeviceId) { $intuneByAad[[string]$d.azureADDeviceId] = $true }
        $iRows.Add([pscustomobject]@{
                Device = [string]$d.deviceName; User = [string]$d.userPrincipalName; OS = $os; OSVersion = [string]$d.osVersion; Compliance = [string]$d.complianceState; Encrypted = $d.isEncrypted
                LastSync = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }; DaysInactive = $days; Ownership = [string]$d.managedDeviceOwnerType; Model = ("$($d.manufacturer) $($d.model)").Trim()
                Serial = [string]$d.serialNumber; Enrolled = if ($d.enrolledDateTime) { ([datetime]$d.enrolledDateTime).ToString('yyyy-MM-dd') } else { '' }
                Inactive = $inactive; NonCompliant = $nonc; Unencrypted = $unenc; Flags = ($flags -join ', ')
            })
    }
    # per-OS encryption and update state (not updated = behind the newest OS version seen for that OS in THIS customer)
    foreach ($r in $iRows) { $r | Add-Member -NotePropertyName Family -NotePropertyValue (Get-AsoOsFamily $r.OS) -Force }
    $newest = @{}; foreach ($g in @($iRows | Group-Object Family)) { $vs = @($g.Group | ForEach-Object { ConvertTo-AsoOsVersion $_.OSVersion } | Where-Object { $_ }); if ($vs.Count) { $newest[$g.Name] = ($vs | Sort-Object -Descending | Select-Object -First 1) } }
    foreach ($r in $iRows) {
        $cv = ConvertTo-AsoOsVersion $r.OSVersion; $nv = $newest[$r.Family]; $behind = ''; $notUpd = $false
        if ($cv -and $nv -and $cv -lt $nv) { $notUpd = $true; $behind = if ($cv.Major -lt $nv.Major) { "Major ($($cv.Major) < $($nv.Major))" } elseif ($cv.Minor -lt $nv.Minor) { "Minor ($($cv.Major).$($cv.Minor) < $($nv.Major).$($nv.Minor))" } else { 'Build / patch' } }
        $r | Add-Member -NotePropertyName NotUpdated -NotePropertyValue $notUpd -Force; $r | Add-Member -NotePropertyName Behind -NotePropertyValue $behind -Force; $r | Add-Member -NotePropertyName NewestVersion -NotePropertyValue $(if ($nv) { $nv.ToString() } else { '' }) -Force
        $r | Add-Member -NotePropertyName NotEncrypted -NotePropertyValue ($r.Encrypted -eq $false) -Force
        if ($notUpd -and $r.Flags -notlike '*Not updated*') { $r.Flags = (@($r.Flags, 'Not updated') | Where-Object { $_ }) -join ', ' }
    }
    $eRows = New-Object System.Collections.Generic.List[object]
    foreach ($d in $ctx.entra) {
        $last = if ($d.approximateLastSignInDateTime) { ([datetime]$d.approximateLastSignInDateTime).ToUniversalTime() } else { $null }
        $days = if ($last) { [int]($now - $last).TotalDays } else { $null }
        $stale = (-not $last) -or ($days -ge [int]$t.inactiveDeviceDays)
        $inIntune = $intuneByAad.ContainsKey([string]$d.deviceId)
        $unmanaged = ($ctx.intuneOk) -and (-not $inIntune) -and ($d.trustType -in 'Workplace', 'AzureAd') -and ($d.operatingSystem -in 'Windows', 'MacMDM', 'macOS', 'iOS', 'Android', 'iPadOS')
        $flags = @(); if ($stale) { $flags += 'Stale' }; if ($unmanaged) { $flags += 'Not in Intune' }; if ($d.accountEnabled -eq $false) { $flags += 'Disabled' }
        $eRows.Add([pscustomobject]@{
                Device = [string]$d.displayName; OS = [string]$d.operatingSystem; OSVersion = [string]$d.operatingSystemVersion; TrustType = [string]$d.trustType; Managed = [bool]$d.isManaged; Compliant = $d.isCompliant
                LastSignIn = if ($last) { $last.ToString('yyyy-MM-dd') } else { '' }; DaysInactive = $days; Registered = if ($d.registrationDateTime) { ([datetime]$d.registrationDateTime).ToString('yyyy-MM-dd') } else { '' }
                Enabled = [bool]($d.accountEnabled -ne $false); Stale = $stale; Unmanaged = $unmanaged; Flags = ($flags -join ', ')
            })
    }
    $nonc = @($iRows | Where-Object NonCompliant); $inact = @($iRows | Where-Object Inactive); $unenc = @($iRows | Where-Object Unencrypted)
    $jb = @($iRows | Where-Object { $_.Flags -like '*Jailbroken*' }); $stale = @($eRows | Where-Object { $_.Stale -and $_.Enabled }); $unm = @($eRows | Where-Object Unmanaged)
    $compliantPct = if ($iRows.Count) { [math]::Round(100.0 * @($iRows | Where-Object { $_.Compliance -eq 'compliant' }).Count / $iRows.Count, 1) } else { $null }

    $res.Kpis.Add((New-AsoKpi 'intuneDevices' 'Intune-managed devices' $iRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'compliancePct' 'Compliance rate' $compliantPct $(if ($null -eq $compliantPct) { 'info' } elseif ($compliantPct -ge 95) { 'ok' } elseif ($compliantPct -ge 80) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'nonCompliant' 'Non-compliant devices' $nonc.Count $(if ($nonc.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'inactiveIntune' "Inactive managed devices (>= $($t.inactiveDeviceDays)d)" $inact.Count $(if ($inact.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'unencrypted' 'Unencrypted Windows/macOS' $unenc.Count $(if ($unenc.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'staleEntra' 'Stale Entra devices' $stale.Count $(if ($stale.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'unmanagedEntra' 'Entra-registered, not in Intune' $unm.Count $(if ($unm.Count) { 'warn' } else { 'ok' })))
    $fams = 'Windows', 'macOS', 'iOS', 'Android', 'Linux'
    $res.Kpis.Add((New-AsoKpi 'unencryptedAll' 'Devices without encryption (all OS)' @($iRows | Where-Object NotEncrypted).Count $(if (@($iRows | Where-Object NotEncrypted).Count) { 'bad' } else { 'ok' })))
    foreach ($fam in $fams) { $cnt = @($iRows | Where-Object { $_.Family -eq $fam -and $_.NotEncrypted }).Count; $res.Kpis.Add((New-AsoKpi "unencrypted$fam" "$fam devices without encryption" $cnt $(if ($cnt) { 'bad' } else { 'ok' }))) }
    $nu = @($iRows | Where-Object NotUpdated)
    $res.Kpis.Add((New-AsoKpi 'notUpdated' 'Devices not updated (behind the newest OS in this customer)' $nu.Count $(if ($nu.Count) { 'warn' } else { 'ok' })))
    foreach ($fam in $fams) { $cnt = @($nu | Where-Object { $_.Family -eq $fam }).Count; $res.Kpis.Add((New-AsoKpi "notUpdated$fam" "$fam devices not updated" $cnt $(if ($cnt) { 'warn' } else { 'ok' }))) }
    if ($nu.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Devices not updated' -Count $nu.Count -Detail 'Older OS version than the newest device of the same OS in this customer.' -Recommendation 'Deploy update rings / OS update policies and review devices that are not taking updates.')) }
    if ($jb.Count) { $res.Findings.Add((New-AsoFinding -Severity Critical -Title 'Jailbroken / rooted devices enrolled' -Count $jb.Count -Recommendation 'Block via compliance policy and retire the device.')) }
    if ($unenc.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Devices without disk encryption' -Count $unenc.Count -Recommendation 'Deploy BitLocker / FileVault policy and require encryption in compliance.')) }
    if ($nonc.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Non-compliant devices' -Count $nonc.Count -Recommendation 'Investigate failing settings; enforce compliance in Conditional Access.')) }
    if ($inact.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Managed devices not synced recently' -Count $inact.Count -Recommendation 'Retire or wipe lost/unused devices; enable auto-cleanup rule.')) }
    if ($stale.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Stale Entra device objects' -Count $stale.Count -Recommendation 'Disable then delete stale device objects.')) }
    if ($unm.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Registered devices not managed by Intune' -Count $unm.Count -Recommendation 'Enrol or restrict (compliant-device CA policy).')) }

    $res.Tables.Add((New-AsoTable 'encbyos' 'Encryption by OS' @((New-AsoCol OS 'OS'), (New-AsoCol Devices 'Devices' number), (New-AsoCol Encrypted 'Encrypted' number), (New-AsoCol NotEncrypted 'Not encrypted' number), (New-AsoCol Unknown 'Unknown' number), (New-AsoCol Pct 'Encrypted %' number)) `
            @($fams | ForEach-Object { $f = $_; $g = @($iRows | Where-Object { $_.Family -eq $f }); if ($g.Count) { $e = @($g | Where-Object { $_.Encrypted -eq $true }).Count; [pscustomobject]@{ OS = $f; Devices = $g.Count; Encrypted = $e; NotEncrypted = @($g | Where-Object NotEncrypted).Count; Unknown = @($g | Where-Object { $null -eq $_.Encrypted }).Count; Pct = [math]::Round(100.0 * $e / $g.Count, 0) } } })))
    $res.Tables.Add((New-AsoTable 'unencrypted' 'Devices without encryption' @((New-AsoCol OS 'OS'), (New-AsoCol Device 'Device'), (New-AsoCol User 'User'), (New-AsoCol OSVersion 'OS version'), (New-AsoCol Compliance 'Compliance'), (New-AsoCol LastSync 'Last sync' date)) `
            @($iRows | Where-Object NotEncrypted | Sort-Object Family, Device | ForEach-Object { [pscustomobject]@{ OS = $_.Family; Device = $_.Device; User = $_.User; OSVersion = $_.OSVersion; Compliance = $_.Compliance; LastSync = $_.LastSync } })))
    $res.Tables.Add((New-AsoTable 'notupdated' 'Devices not updated' @((New-AsoCol OS 'OS'), (New-AsoCol Device 'Device'), (New-AsoCol User 'User'), (New-AsoCol OSVersion 'OS version'), (New-AsoCol NewestVersion 'Newest in this customer'), (New-AsoCol Behind 'Behind by'), (New-AsoCol LastSync 'Last sync' date)) `
            @($iRows | Where-Object NotUpdated | Sort-Object Family, Device | ForEach-Object { [pscustomobject]@{ OS = $_.Family; Device = $_.Device; User = $_.User; OSVersion = $_.OSVersion; NewestVersion = $_.NewestVersion; Behind = $_.Behind; LastSync = $_.LastSync } })))
    $res.Tables.Add((New-AsoTable 'intune' 'Intune managed devices' @(
                (New-AsoCol Device 'Device'), (New-AsoCol Flags 'Flags' badge), (New-AsoCol User 'User'), (New-AsoCol OS 'OS'), (New-AsoCol OSVersion 'OS version'), (New-AsoCol Compliance 'Compliance'), (New-AsoCol Encrypted 'Encrypted'),
                (New-AsoCol LastSync 'Last sync' date), (New-AsoCol DaysInactive 'Days inactive' number), (New-AsoCol Ownership 'Ownership'), (New-AsoCol Model 'Model'), (New-AsoCol Serial 'Serial'), (New-AsoCol Enrolled 'Enrolled' date)
            ) @($iRows | Sort-Object @{e = { -not $_.Flags } }, Device)))
    $res.Tables.Add((New-AsoTable 'entra' 'Entra ID devices' @(
                (New-AsoCol Device 'Device'), (New-AsoCol Flags 'Flags' badge), (New-AsoCol OS 'OS'), (New-AsoCol OSVersion 'OS version'), (New-AsoCol TrustType 'Join type'), (New-AsoCol Managed 'Managed'), (New-AsoCol Compliant 'Compliant'),
                (New-AsoCol LastSignIn 'Last sign-in' date), (New-AsoCol DaysInactive 'Days inactive' number), (New-AsoCol Registered 'Registered' date), (New-AsoCol Enabled 'Enabled')
            ) @($eRows | Sort-Object @{e = { -not $_.Flags } }, Device)))
    $res.Notes.Add('Not updated = the OS version is lower than the newest version of the same OS found on any managed device of this customer. Encryption per OS comes from Intune (isEncrypted).')
    $res
}
