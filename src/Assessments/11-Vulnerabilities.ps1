# Defender Vulnerability Management: vulnerabilities (CVEs) on the customer's devices, read with Advanced Hunting through Microsoft Graph (security/runHuntingQuery).
# Customers without Defender for Endpoint / Defender Vulnerability Management are skipped with a note.

function Invoke-AsoHunt {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Query)
    $r = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri '/security/runHuntingQuery' -Body @{ Query = $Query }
    @($r.results)
}

function Invoke-AsoVulnerabilitiesAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'Vulnerabilities' -Title 'Vulnerabilities (Defender Vulnerability Management)' -Tenant $Tenant
    $kb = 'DeviceTvmSoftwareVulnerabilitiesKB | project CveId, VulnerabilitySeverityLevel, CvssScore, IsExploitAvailable, PublishedDate, VulnerabilityDescription'
    $q = @{
        counts = "DeviceTvmSoftwareVulnerabilities | join kind=inner (DeviceTvmSoftwareVulnerabilitiesKB | project CveId, VulnerabilitySeverityLevel, IsExploitAvailable) on CveId | summarize Cves=dcount(CveId), ExposedDevices=dcount(DeviceId), ExploitableCves=dcountif(CveId, IsExploitAvailable == 1) by Severity=VulnerabilitySeverityLevel"
        all = "DeviceTvmSoftwareVulnerabilities | summarize Devices=dcount(DeviceId)"
        cves = "DeviceTvmSoftwareVulnerabilities | summarize ExposedDevices=dcount(DeviceId), Software=make_set(SoftwareName, 3) by CveId | join kind=inner ($kb) on CveId | where VulnerabilitySeverityLevel in ('Critical','High') | project CveId, Severity=VulnerabilitySeverityLevel, CvssScore, IsExploitAvailable, PublishedDate, ExposedDevices, Software, VulnerabilityDescription | order by IsExploitAvailable desc, CvssScore desc | take 500"
        software = "DeviceTvmSoftwareVulnerabilities | join kind=inner (DeviceTvmSoftwareVulnerabilitiesKB | project CveId, VulnerabilitySeverityLevel) on CveId | where VulnerabilitySeverityLevel in ('Critical','High') | summarize CriticalCves=dcountif(CveId, VulnerabilitySeverityLevel == 'Critical'), HighCves=dcountif(CveId, VulnerabilitySeverityLevel == 'High'), Devices=dcount(DeviceId) by SoftwareVendor, SoftwareName | order by CriticalCves desc, HighCves desc | take 40"
        devices = "DeviceTvmSoftwareVulnerabilities | join kind=inner (DeviceTvmSoftwareVulnerabilitiesKB | project CveId, VulnerabilitySeverityLevel) on CveId | where VulnerabilitySeverityLevel in ('Critical','High') | summarize CriticalCves=dcountif(CveId, VulnerabilitySeverityLevel == 'Critical'), HighCves=dcountif(CveId, VulnerabilitySeverityLevel == 'High') by DeviceName, OSPlatform | order by CriticalCves desc, HighCves desc | take 50"
    }
    $d = @{}
    try { $d.counts = @(Invoke-AsoHunt -Tenant $Tenant -Query $q.counts) }
    catch {
        $m = [string]$_.Exception.Message
        $res.Status = 'Unavailable'
        # the hunting query ran but the device vulnerability tables do not exist in this tenant: no Defender Vulnerability Management data
        if ($m -match 'Failed to resolve (table|column|scalar)|DeviceTvm\w* .*(resolve|not found)') { $res.Notes.Add('No device vulnerability data in this customer''s advanced hunting (the DeviceTvm tables do not exist): it needs Defender for Endpoint Plan 2 or Defender Vulnerability Management - with Defender for Business or Plan 1 vulnerabilities are shown only in the Defender portal. Skipped.'); return $res }
        $res.Notes.Add($(if ($m -match 'HTTP 40[13]|Forbidden|Unauthorized|not (found|licensed)|Table.*(not|does)|Failed to resolve (table|column|scalar)|DeviceTvm\w* .*(resolve|not found)') { 'Defender Vulnerability Management data is not available for this customer: it needs Defender for Endpoint (Plan 2 or Defender Vulnerability Management) and the ThreatHunting.Read.All permission to be approved. Skipped.' } else { "Vulnerability data could not be read: $(($m -replace '\s+', ' ').Substring(0, [math]::Min(240, $m.Length)))" }))
        return $res
    }
    Add-AsoSafe $res 'Exposed devices' { $d.all = @(Invoke-AsoHunt -Tenant $Tenant -Query $q.all) }
    Add-AsoSafe $res 'Vulnerability list' { $d.cves = @(Invoke-AsoHunt -Tenant $Tenant -Query $q.cves) }
    Add-AsoSafe $res 'Vulnerable software' { $d.software = @(Invoke-AsoHunt -Tenant $Tenant -Query $q.software) }
    Add-AsoSafe $res 'Vulnerable devices' { $d.devices = @(Invoke-AsoHunt -Tenant $Tenant -Query $q.devices) }

    $by = @{}; foreach ($r in $d.counts) { $by[[string]$r.Severity] = $r }
    $n = { param($s) if ($by.ContainsKey($s)) { [int]$by[$s].Cves } else { 0 } }
    $crit = & $n 'Critical'; $high = & $n 'High'; $med = & $n 'Medium'; $low = & $n 'Low'
    $expl = [int](($d.counts | Where-Object { $_.Severity -in 'Critical', 'High' } | Measure-Object ExploitableCves -Sum).Sum)
    $exposed = if (@($d.all).Count) { [int]@($d.all)[0].Devices } else { 0 }
    $devCrit = @($d.devices | Where-Object { [int]$_.CriticalCves -gt 0 }).Count
    $res.Kpis.Add((New-AsoKpi 'critical' 'Critical vulnerabilities (CVEs)' $crit $(if ($crit) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'high' 'High vulnerabilities (CVEs)' $high $(if ($high) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'medium' 'Medium vulnerabilities (CVEs)' $med 'info'))
    $res.Kpis.Add((New-AsoKpi 'low' 'Low vulnerabilities (CVEs)' $low 'info'))
    $res.Kpis.Add((New-AsoKpi 'exploitable' 'Critical / high with a known exploit' $expl $(if ($expl) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'exposedDevices' 'Devices with vulnerabilities' $exposed 'info'))
    $res.Kpis.Add((New-AsoKpi 'devicesCritical' 'Devices with a critical vulnerability' $devCrit $(if ($devCrit) { 'bad' } else { 'ok' })))
    if ($expl) { $res.Findings.Add((New-AsoFinding -Severity Critical -Title "Critical / high vulnerabilities with a known exploit ($expl)" -Detail ((@($d.cves | Where-Object { $_.IsExploitAvailable -in 1, $true, 'true', 'True' } | Select-Object -First 6 -ExpandProperty CveId)) -join ', ') -Count $expl -Recommendation 'Patch or mitigate these first: attackers already have working exploits.')) }
    if ($crit) { $res.Findings.Add((New-AsoFinding -Severity High -Title "Critical vulnerabilities on devices ($crit CVEs)" -Detail ((@($d.software | Where-Object { [int]$_.CriticalCves -gt 0 } | Select-Object -First 5 | ForEach-Object { $_.SoftwareName }) -join ', ')) -Count $crit -Recommendation 'Update the affected software (see Top vulnerable software) and re-check after the next scan.')) }
    if ($high) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title "High-severity vulnerabilities on devices ($high CVEs)" -Count $high -Recommendation 'Schedule patching; prioritise internet-facing and admin devices.')) }

    $res.Tables.Add((New-AsoTable 'cves' 'Critical and high vulnerabilities (exploitable first)' @((New-AsoCol CveId 'CVE'), (New-AsoCol Severity 'Severity' badge), (New-AsoCol CvssScore 'CVSS' number), (New-AsoCol IsExploitAvailable 'Exploit available'), (New-AsoCol ExposedDevices 'Exposed devices' number), (New-AsoCol Software 'Software'), (New-AsoCol PublishedDate 'Published' date), (New-AsoCol VulnerabilityDescription 'Description')) `
            @($d.cves | ForEach-Object { [pscustomobject]@{ CveId = [string]$_.CveId; Severity = [string]$_.Severity; CvssScore = $_.CvssScore; IsExploitAvailable = $(if ($_.IsExploitAvailable -in 1, $true, 'true', 'True') { 'Yes' } else { 'No' }); ExposedDevices = [int]$_.ExposedDevices; Software = $(if ($_.Software -is [array]) { $_.Software -join ', ' } else { [string]$_.Software }); PublishedDate = [string]$_.PublishedDate; VulnerabilityDescription = [string]$_.VulnerabilityDescription } })))
    $res.Tables.Add((New-AsoTable 'software' 'Top vulnerable software' @((New-AsoCol SoftwareName 'Software'), (New-AsoCol SoftwareVendor 'Vendor'), (New-AsoCol CriticalCves 'Critical CVEs' number), (New-AsoCol HighCves 'High CVEs' number), (New-AsoCol Devices 'Devices' number)) @($d.software | ForEach-Object { [pscustomobject]@{ SoftwareName = [string]$_.SoftwareName; SoftwareVendor = [string]$_.SoftwareVendor; CriticalCves = [int]$_.CriticalCves; HighCves = [int]$_.HighCves; Devices = [int]$_.Devices } })))
    $res.Tables.Add((New-AsoTable 'devices' 'Most vulnerable devices' @((New-AsoCol DeviceName 'Device'), (New-AsoCol OSPlatform 'OS'), (New-AsoCol CriticalCves 'Critical CVEs' number), (New-AsoCol HighCves 'High CVEs' number)) @($d.devices | ForEach-Object { [pscustomobject]@{ DeviceName = [string]$_.DeviceName; OSPlatform = [string]$_.OSPlatform; CriticalCves = [int]$_.CriticalCves; HighCves = [int]$_.HighCves } })))
    $res
}
