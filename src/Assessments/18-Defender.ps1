# Defender for Endpoint: custom indicators (IP / URL / domain / file / certificate) and device onboarding / sensor health.
# Indicators come from the Defender for Endpoint API (needs the ALSecuro apps v6 with the Defender permission);
# onboarding comes from Advanced Hunting (DeviceInfo) through Microsoft Graph, compared with the Windows devices in Intune.

function Invoke-AsoDefenderAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'Defender' -Title 'Defender for Endpoint (indicators and onboarding)' -Tenant $Tenant
    $c = @{ ind = $null; indNote = ''; dev = $null; devNote = ''; intune = @() }

    try { $c.ind = @(Get-AsoMdeIndicators -Tenant $Tenant) }
    catch {
        $m = [string]$_.Exception.Message
        $c.indNote = if ($m -match '^MdeNotAvailable:\s*(.*)$') { "Custom indicators could not be read: $($Matches[1])" } else { "Custom indicators could not be read: $(($m -replace '\s+', ' ').Substring(0, [math]::Min(240, $m.Length)))" }
    }
    try {
        $c.dev = @(Invoke-AsoHunt -Tenant $Tenant -Query 'DeviceInfo | where Timestamp > ago(30d) | summarize arg_max(Timestamp, *) by DeviceId | project DeviceName, OSPlatform, OSVersion, OnboardingStatus, SensorHealthState, ExposureLevel, DeviceType, MachineGroup, LastSeen=Timestamp | take 10000')
    } catch {
        $m = [string]$_.Exception.Message
        $c.devNote = if ($m -match 'HTTP 40[13]|Forbidden|Unauthorized|not (found|licensed|enabled)|Table.*(not|does)') { 'Device onboarding needs Defender for Endpoint (or Defender for Business) and the ThreatHunting.Read.All permission.' } else { "Device onboarding could not be read: $(($m -replace '\s+', ' ').Substring(0, [math]::Min(240, $m.Length)))" }
    }
    if ($null -eq $c.ind -and $null -eq $c.dev) {
        $res.Status = 'Unavailable'
        $res.Notes.Add('Defender for Endpoint is not available for this customer (no Defender for Endpoint / Defender for Business, or the permissions are missing). Skipped.')
        foreach ($n in $c.indNote, $c.devNote) { if ($n) { $res.Notes.Add($n) } }
        return $res
    }
    foreach ($n in $c.indNote, $c.devNote) { if ($n) { $res.Notes.Add($n) } }
    if ($null -ne $c.dev) {
        Add-AsoSafe $res 'Intune devices' { $c.intune = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,lastSyncDateTime,userPrincipalName&$filter=operatingSystem eq ''Windows''' -MaxItems 20000 | Where-Object { [string]$_.operatingSystem -eq 'Windows' }) }
    }

    $now = (Get-Date).ToUniversalTime()
    $iRows = @(@($c.ind) | Where-Object { $_ } | ForEach-Object {
            $exp = ConvertTo-AsoDay $_.expirationTime
            [pscustomobject]@{ Type = [string]$_.indicatorType; Value = [string]$_.indicatorValue; Action = [string]$_.action; Severity = [string]$_.severity; Title = [string]$_.title; Alert = $(if ($_.generateAlert) { 'Yes' } else { 'No' })
                Expires = if ($exp) { $exp.ToString('yyyy-MM-dd') } else { 'Never' }; Expired = [bool]($exp -and $exp -lt $now); CreatedBy = [string]$_.createdBy; Created = $(if ($_.creationTimeDateTimeUtc) { ([datetime]$_.creationTimeDateTimeUtc).ToString('yyyy-MM-dd') } else { '' }); Source = [string]$_.sourceType; DeviceGroups = (@($_.rbacGroupNames) -join ', ') }
        } | Sort-Object Type, Value)
    $dRows = @(@($c.dev) | Where-Object { $_ } | ForEach-Object {
            $ls = ConvertTo-AsoDay $_.LastSeen
            [pscustomobject]@{ Device = [string]$_.DeviceName; Platform = [string]$_.OSPlatform; Version = [string]$_.OSVersion; Onboarding = [string]$_.OnboardingStatus; Sensor = [string]$_.SensorHealthState; Exposure = [string]$_.ExposureLevel; DeviceGroup = [string]$_.MachineGroup; LastSeen = if ($ls) { $ls.ToString('yyyy-MM-dd') } else { '' } }
        } | Sort-Object @{e = { $_.Onboarding -eq 'Onboarded' } }, Device)
    $mdeNames = @{}; foreach ($d in $dRows) { if ($d.Onboarding -eq 'Onboarded' -and $d.Device) { $mdeNames[(([string]$d.Device) -split '\.')[0].ToLowerInvariant()] = $true } }
    $missing = @($c.intune | Where-Object { $_.deviceName -and -not $mdeNames.ContainsKey(([string]$_.deviceName).ToLowerInvariant()) } | ForEach-Object {
            [pscustomobject]@{ Device = [string]$_.deviceName; Platform = 'Windows'; Version = ''; Onboarding = 'Not onboarded (managed by Intune)'; Sensor = ''; Exposure = ''; DeviceGroup = ''; LastSeen = $(if ($_.lastSyncDateTime) { ([datetime]$_.lastSyncDateTime).ToString('yyyy-MM-dd') } else { '' }) }
        })
    if ($null -ne $c.dev) { $dRows = @($missing) + @($dRows) }

    $notOn = @($dRows | Where-Object { $_.Onboarding -and $_.Onboarding -ne 'Onboarded' })
    $unhealthy = @($dRows | Where-Object { $_.Onboarding -eq 'Onboarded' -and $_.Sensor -and $_.Sensor -ne 'Active' })
    $expired = @($iRows | Where-Object Expired)
    if ($null -ne $c.ind) {
        $res.Kpis.Add((New-AsoKpi 'indicators' 'Custom indicators' $iRows.Count 'info'))
        $res.Kpis.Add((New-AsoKpi 'indicatorsBlock' 'Block indicators' @($iRows | Where-Object { $_.Action -match 'Block|AlertAndBlock' }).Count 'info'))
        $res.Kpis.Add((New-AsoKpi 'indicatorsExpired' 'Expired indicators' $expired.Count $(if ($expired.Count) { 'warn' } else { 'ok' })))
    }
    if ($null -ne $c.dev) {
        $res.Kpis.Add((New-AsoKpi 'mdeDevices' 'Devices seen by Defender (30 days)' @($dRows | Where-Object { $_.Onboarding -eq 'Onboarded' }).Count 'info'))
        $res.Kpis.Add((New-AsoKpi 'notOnboarded' 'Devices not onboarded' $notOn.Count $(if ($notOn.Count) { 'bad' } else { 'ok' })))
        $res.Kpis.Add((New-AsoKpi 'sensorUnhealthy' 'Onboarded devices with sensor problems' $unhealthy.Count $(if ($unhealthy.Count) { 'warn' } else { 'ok' })))
    }
    if ($notOn.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Devices not onboarded to Defender for Endpoint' -Detail ((@($notOn | Select-Object -First 8 -ExpandProperty Device)) -join ', ') -Count $notOn.Count -Recommendation 'Onboard them with the Intune EDR policy (Endpoint security > Endpoint detection and response) or the local onboarding script.' -Key 'notOnboarded')) }
    if ($unhealthy.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Defender sensor inactive or misconfigured' -Detail ((@($unhealthy | Select-Object -First 8 -ExpandProperty Device)) -join ', ') -Count $unhealthy.Count -Recommendation 'Check the devices in Defender > Device inventory > Sensor health.' -Key 'sensorUnhealthy')) }
    if ($expired.Count) { $res.Findings.Add((New-AsoFinding -Severity Info -Title 'Expired custom indicators' -Count $expired.Count -Recommendation 'Delete them or import a fresh list with the deployment wizard (Defender for Endpoint indicators).' -Key 'indicatorsExpired')) }
    if ($null -ne $c.ind) { $res.Tables.Add((New-AsoTable 'indicators' 'Custom indicators (IP, URL, domain, file, certificate)' @((New-AsoCol Type 'Type'), (New-AsoCol Value 'Value'), (New-AsoCol Action 'Action' badge), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Title 'Title'), (New-AsoCol Alert 'Alert'), (New-AsoCol Expires 'Expires' date), (New-AsoCol DeviceGroups 'Device groups'), (New-AsoCol CreatedBy 'Created by'), (New-AsoCol Created 'Created' date), (New-AsoCol Source 'Source')) $iRows)) }
    if ($null -ne $c.dev) { $res.Tables.Add((New-AsoTable 'onboarding' 'Device onboarding and sensor health' @((New-AsoCol Device 'Device'), (New-AsoCol Platform 'Platform'), (New-AsoCol Version 'OS version'), (New-AsoCol Onboarding 'Onboarding' badge), (New-AsoCol Sensor 'Sensor' badge), (New-AsoCol Exposure 'Exposure' badge), (New-AsoCol DeviceGroup 'Device group'), (New-AsoCol LastSeen 'Last seen' date)) $dRows)) }
    $res
}
