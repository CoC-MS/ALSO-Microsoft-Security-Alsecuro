# Microsoft Graph returns 'unknownFutureValue' for alert sources added after an enum was published (Sentinel, Defender for Cloud, DLP, Insider Risk ...)
# unless the client asks for them with this documented header (evolvable enums).
$script:AsoAlertEnumPrefer = 'include-unknown-enum-members'
# Microsoft Defender XDR alerts + incidents (Graph security API, read-only) for cross-customer monitoring.
# A full pull runs with each assessment; Update-AsoAlertsIncremental then keeps it current by fetching only what changed (every ~90 s).

function Get-AsoAlertsRawPath($Tenant) { Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'alerts-raw.json' }

function Get-AsoAlertAssets($a) {
    # impacted assets from the alert evidence (devices, users, mailboxes, Azure resources, apps, files, IPs...) - shown and filterable like the Defender portal.
    # Named assets come first; IP addresses last. Placeholder addresses (0.0.0.0, as in Defender for Cloud sample alerts) are not assets.
    $named = New-Object System.Collections.Generic.List[string]; $ips = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($a.evidence)) {
        $t = ([string]$e.'@odata.type') -replace '^#microsoft\.graph\.security\.', '' -replace '^#microsoft\.graph\.', ''
        $v = switch ($t) {
            'deviceEvidence' { if ($e.deviceDnsName) { [string]$e.deviceDnsName } else { [string]$e.hostName } }
            'userEvidence' { if ($e.userAccount.userPrincipalName) { [string]$e.userAccount.userPrincipalName } elseif ($e.userAccount.accountName) { [string]$e.userAccount.accountName } else { [string]$e.userAccount.displayName } }
            'mailboxEvidence' { [string]$e.primaryAddress }
            'azureResourceEvidence' { if ($e.resourceName) { [string]$e.resourceName } elseif ($e.resourceId) { ([string]$e.resourceId -split '/')[-1] } else { '' } }
            'oauthApplicationEvidence' { [string]$e.displayName }
            'cloudApplicationEvidence' { [string]$e.displayName }
            'blobContainerEvidence' { [string]$e.name }
            'blobEvidence' { [string]$e.name }
            'securityGroupEvidence' { [string]$e.displayName }
            'kubernetesClusterEvidence' { [string]$e.name }
            'fileEvidence' { [string]$e.fileDetails.fileName }
            'urlEvidence' { [string]$e.url }
            'ipEvidence' { $ip = [string]$e.ipAddress; $x = $null; if ($ip -and [Net.IPAddress]::TryParse($ip, [ref]$x) -and -not $x.Equals([Net.IPAddress]::Any) -and -not $x.Equals([Net.IPAddress]::IPv6Any)) { if (-not $ips.Contains($ip)) { $ips.Add($ip) } }; '' }
            default { '' }
        }
        if ($v -and -not $named.Contains($v)) { $named.Add($v) }
    }
    $out = @(@($named) + @($ips))
    if (-not $out.Count -and $a.assets) { $out = @(@($a.assets) | Where-Object { $_ } | ForEach-Object { [string]$_ } | Where-Object { $_ -notmatch '^0+(\.0+){3}$' } | Select-Object -Unique) }
    @($out | Select-Object -First 8)
}
function ConvertTo-AsoIsoUtc($v) {
    # Graph dates arrive as DateTime objects (Kind depends on the PowerShell version): keep them as an unambiguous UTC ISO string so a later parse can never shift them by the time-zone offset (negative alert ages)
    if ($null -eq $v -or [string]$v -eq '') { return '' }
    if ($v -is [datetime]) { $d = $v; if ($d.Kind -eq [DateTimeKind]::Unspecified) { $d = [datetime]::SpecifyKind($d, [DateTimeKind]::Utc) }; return $d.ToUniversalTime().ToString('o') }
    try { [datetime]::Parse([string]$v, [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal).ToString('o') } catch { [string]$v }
}
function ConvertTo-AsoAlertRaw($a) {
    [pscustomobject]@{ id = [string]$a.id; title = [string]$a.title; severity = [string]$a.severity; status = [string]$a.status; serviceSource = [string]$a.serviceSource; category = [string]$a.category
        createdDateTime = (ConvertTo-AsoIsoUtc $a.createdDateTime); lastUpdateDateTime = (ConvertTo-AsoIsoUtc $a.lastUpdateDateTime); assignedTo = [string]$a.assignedTo; classification = [string]$a.classification; incidentId = [string]$a.incidentId; alertWebUrl = [string]$a.alertWebUrl
        detectionSource = [string]$a.detectionSource; determination = [string]$a.determination; mitreTechniques = @($a.mitreTechniques | ForEach-Object { [string]$_ }); threatName = $(if ($a.threatDisplayName) { [string]$a.threatDisplayName } else { [string]$a.threatFamilyName })
        tags = @($a.systemTags | ForEach-Object { [string]$_ }); assets = @(Get-AsoAlertAssets $a) }
}

function ConvertTo-AsoIncidentRow {
    # One Graph security incident -> one table row. Missing fields stay empty; unknown enum values are kept as text. Alert counts come from the alert rows that carry the incident id.
    param($Incident, [object[]]$AlertRows)
    $now = (Get-Date).ToUniversalTime(); $status = [string]$Incident.status; $sev = ([string]$Incident.severity).ToLowerInvariant()
    $created = $null; try { if ($Incident.createdDateTime) { $created = ([datetime]$Incident.createdDateTime).ToUniversalTime() } } catch { }
    $updated = $null; try { if ($Incident.lastUpdateDateTime) { $updated = ([datetime]$Incident.lastUpdateDateTime).ToUniversalTime() } } catch { }
    $own = @($AlertRows | Where-Object { [string]$_.IncidentId -eq [string]$Incident.id })
    [pscustomobject]@{
        Id = [string]$Incident.id; Severity = $sev; Status = $status; Name = [string]$Incident.displayName; Classification = [string]$Incident.classification; Determination = [string]$Incident.determination
        AssignedTo = [string]$Incident.assignedTo; AlertCount = $own.Count; Tags = (@($Incident.systemTags) + @($Incident.customTags) | Where-Object { $_ } | ForEach-Object { [string]$_ }) -join ', '
        Created = $(if ($created) { $created.ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { '' }); Updated = $(if ($updated) { $updated.ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { '' })
        CreatedUtc = $(if ($created) { $created.ToString('o') } else { '' }); AgeHours = $(if ($created) { [math]::Max(0, [int][math]::Floor(($now - $created).TotalHours)) } else { $null })
        Open = ($status -notin 'resolved', 'redirected'); Link = [string]$Incident.incidentWebUrl }
}

function New-AsoAlertsResult {
    param($Tenant, [object[]]$Alerts, [object[]]$Incidents, [int]$Days, [string[]]$Notes)
    $res = New-AsoResult -Id 'SecurityAlerts' -Title 'Defender alerts and incidents' -Tenant $Tenant
    $now = (Get-Date).ToUniversalTime(); $cut = $now.AddDays(-$Days)
    $rank = @{ high = 0; medium = 1; low = 2; informational = 3; unknown = 4 }
    $rows = @($Alerts | Where-Object { $_.createdDateTime -and ([datetime]$_.createdDateTime).ToUniversalTime() -ge $cut } | ForEach-Object {
            $created = ([datetime]$_.createdDateTime).ToUniversalTime(); $open = [string]$_.status -notin 'resolved', 'redirected'
            [pscustomobject]@{
                Id = [string]$_.id; Severity = [string]$_.severity; Status = [string]$_.status; Title = [string]$_.title; Source = [string]$_.serviceSource; Category = [string]$_.category
                Created = $created.ToLocalTime().ToString('yyyy-MM-dd HH:mm'); AgeHours = [math]::Max(0, [int][math]::Floor(($now - $created).TotalHours))
                Updated = if ($_.lastUpdateDateTime) { ([datetime]$_.lastUpdateDateTime).ToUniversalTime().ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { '' }
                AssignedTo = [string]$_.assignedTo; Classification = [string]$_.classification; IncidentId = [string]$_.incidentId; Open = $open; Link = [string]$_.alertWebUrl
                DetectionSource = [string]$_.detectionSource; Determination = [string]$_.determination; Mitre = (@($_.mitreTechniques) -join ', '); ThreatName = [string]$_.threatName; Tags = (@($_.tags) -join ', '); Assets = (@($_.assets) -join ', ') } })
    $open = @($rows | Where-Object Open); $hc = @($open | Where-Object { $_.Severity -in 'high', 'critical' })
    $new24 = @($rows | Where-Object { $_.AgeHours -le 24 }); $unassigned = @($open | Where-Object { -not $_.AssignedTo -and $_.Severity -in 'high', 'medium' })
    $oldest = ($open | Sort-Object AgeHours -Descending | Select-Object -First 1).AgeHours
    $res.Kpis.Add((New-AsoKpi 'open' 'Open alerts' $open.Count $(if ($open.Count -gt 10) { 'bad' } elseif ($open.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'openHighCritical' 'Open high severity alerts' $hc.Count $(if ($hc.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'new24h' 'New in last 24 h' $new24.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'unassigned' 'Unassigned (medium and high)' $unassigned.Count $(if ($unassigned.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'oldestOpenHours' 'Oldest open alert (hours)' $oldest 'info'))
    $res.Kpis.Add((New-AsoKpi 'incidentsActive' 'Active incidents' @($Incidents | Where-Object { $_.status -ne 'resolved' }).Count 'info'))
    if ($hc.Count) { $res.Findings.Add((New-AsoFinding -Severity Critical -Title 'Open high-severity Defender alerts' -Detail ((@($hc | Select-Object -First 4 -ExpandProperty Title)) -join '; ') -Count $hc.Count -Recommendation 'Triage in the Microsoft Defender portal (links in the alerts list).')) }
    if ($unassigned.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Medium/high alerts nobody owns' -Count $unassigned.Count -Recommendation 'Assign alerts to an analyst.')) }
    foreach ($n in $Notes) { if ($n) { $res.Notes.Add($n) } }
    $res.Notes.Add("Alerts created in the last $Days days. Refreshed incrementally about every 90 seconds while ALSecuro is open.")
    $res.Tables.Add((New-AsoTable 'alerts' 'Alerts' @((New-AsoCol Severity 'Severity' badge), (New-AsoCol Status 'Status' badge), (New-AsoCol Title 'Alert'), (New-AsoCol Source 'Source'), (New-AsoCol Category 'Category'), (New-AsoCol Created 'Created' date), (New-AsoCol AgeHours 'Age (h)' number),
                (New-AsoCol AssignedTo 'Assigned to'), (New-AsoCol Classification 'Classification'), (New-AsoCol Determination 'Determination'), (New-AsoCol DetectionSource 'Detection source'), (New-AsoCol ThreatName 'Threat'), (New-AsoCol Mitre 'MITRE techniques'), (New-AsoCol Tags 'Tags'), (New-AsoCol Assets 'Impacted assets'), (New-AsoCol IncidentId 'Incident'), (New-AsoCol Link 'Defender portal link')) `
            @($rows | Sort-Object @{e = { -[int]$_.Open } }, @{e = { $rank[$_.Severity] } }, @{e = { $_.AgeHours } })))
    $incRows = @($Incidents | ForEach-Object { ConvertTo-AsoIncidentRow -Incident $_ -AlertRows $rows } | Sort-Object CreatedUtc -Descending)
    $res.Tables.Add((New-AsoTable 'incidents' 'Incidents' @((New-AsoCol Severity 'Severity' badge), (New-AsoCol Status 'Status' badge), (New-AsoCol Name 'Incident'), (New-AsoCol AlertCount 'Alerts' number), (New-AsoCol Classification 'Classification'), (New-AsoCol Determination 'Determination'), (New-AsoCol AssignedTo 'Assigned to'), (New-AsoCol Created 'Created' date), (New-AsoCol Updated 'Updated' date), (New-AsoCol Link 'Defender portal link')) $incRows))
    $res
}

function Invoke-AsoSecurityAlertsAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $t = $Config.thresholds; $days = if ($t.alertLookbackDays) { [int]$t.alertLookbackDays } else { 30 }
    $notes = @(); $alerts = @(); $inc = @()
    $since = (Get-Date).ToUniversalTime().AddDays(-$days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $alertsOk = $true; $roleErr = $false
    try { $alerts = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/security/alerts_v2?`$filter=createdDateTime ge $since&`$top=500" -MaxItems 2000 -Prefer $script:AsoAlertEnumPrefer) }
    catch {
        if ((Get-AsoStatusCode $_) -in 401, 403) { $alertsOk = $false; $roleErr = Test-AsoRoleError $_.Exception.Message
            $notes += $(if ($roleErr) { 'Alerts could not be read: the signed-in account has no active Security Reader / Global Reader role (for example an expired PIM activation).' } else { 'Alerts not available: needs Microsoft Defender XDR / Microsoft 365 E5-class licensing and the SecurityAlert.Read.All permission (re-authenticate to consent).' }) }
        else { throw } }
    $incErr = ''
    try { $inc = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/security/incidents?`$filter=createdDateTime ge $since&`$top=50" -MaxItems 500) }
    catch { if ((Get-AsoStatusCode $_) -notin 401, 403) { throw }; $incErr = 'Incidents could not be read: needs the SecurityIncident.Read.All permission (re-authenticate to consent) and an active Security Reader / Global Reader role.' }
    if (-not $alertsOk) {
        # never "0 open alerts" when nothing could be read; the alert history file is left as it is
        $r = New-AsoAlertsResult -Tenant $Tenant -Alerts @() -Incidents @() -Days $days -Notes $notes
        $r.Status = $(if ($roleErr) { 'Failed' } else { 'Unavailable' }); Set-AsoKpisUnknown $r @('open', 'openHighCritical', 'new24h', 'unassigned', 'oldestOpenHours', 'incidentsActive'); return $r
    }
    Save-AsoJson -Object @($alerts | ForEach-Object { ConvertTo-AsoAlertRaw $_ }) -Path (Get-AsoAlertsRawPath $Tenant) -Depth 4
    $res = New-AsoAlertsResult -Tenant $Tenant -Alerts @($alerts | ForEach-Object { ConvertTo-AsoAlertRaw $_ }) -Incidents $inc -Days $days -Notes $notes
    if ($incErr) { $res | Add-Member -NotePropertyName IncidentsError -NotePropertyValue $incErr -Force; Set-AsoKpisUnknown $res @('incidentsActive') }
    $res
}

function Update-AsoAlertsIncremental {
    <# Fast refresh: fetch only alerts changed since the last poll, merge, rebuild the result. Returns @{ New = rows of NEW open high-severity alerts }. #>
    param([Parameter(Mandatory)]$Tenant, $Config)
    if (-not $Config) { $Config = Get-AsoConfig }
    $days = if ($Config.thresholds.alertLookbackDays) { [int]$Config.thresholds.alertLookbackDays } else { 30 }
    $rawPath = Get-AsoAlertsRawPath $Tenant; $prev = Get-AsoResult $Tenant.TenantId 'SecurityAlerts'
    $oldFmt = $false; if (Test-Path $rawPath) { $peek = @(Read-AsoJson $rawPath); if ($peek.Count -and -not $peek[0].PSObject.Properties['detectionSource']) { $oldFmt = $true } }
    # read before ALSecuro asked for the newer source values: Microsoft answered 'unknownFutureValue' (e.g. Sentinel, Defender for Cloud, DLP) - pull everything again once
    if (-not $oldFmt -and (Test-Path $rawPath) -and @($peek | Where-Object { [string]$_.serviceSource -eq 'unknownFutureValue' -or [string]$_.detectionSource -eq 'unknownFutureValue' }).Count) { $oldFmt = $true }   # stored before the extra Defender fields existed: pull everything again once
    if (-not (Test-Path $rawPath) -and $prev -and [string]$prev.Status -in 'Unavailable', 'Failed' -and ((Get-Date).ToUniversalTime() - ([datetime]$prev.GeneratedUtc).ToUniversalTime()).TotalMinutes -lt 60) { return [pscustomobject]@{ New = @() } }   # alerts not readable here (licence / role): retry hourly, not every poll
    if (-not (Test-Path $rawPath) -or -not $prev -or $oldFmt) { $r = Invoke-AsoSecurityAlertsAssessment -Tenant $Tenant -Config $Config; Save-AsoResult $r; return [pscustomobject]@{ New = @() } }
    $existing = @(Read-AsoJson $rawPath); $known = @{}; foreach ($a in $existing) { $known[[string]$a.id] = $a }
    # poll stamp kept OUTSIDE the customer folder: a poll that finds nothing new writes nothing there (no cache invalidation, no history noise)
    $stDir = Get-AsoSubDir 'state'; $stFile = Join-Path $stDir "alerts-poll-$(([string]$Tenant.TenantId).ToLowerInvariant()).json"; $st = Read-AsoJson $stFile
    $sinceBase = if ($st -and $st.pollUtc) { [datetime]$st.pollUtc } else { [datetime]$prev.GeneratedUtc }
    $since = $sinceBase.ToUniversalTime().AddMinutes(-10).ToString('yyyy-MM-ddTHH:mm:ssZ'); $pollUtc = (Get-Date).ToUniversalTime().ToString('o')
    $changed = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/security/alerts_v2?`$filter=lastUpdateDateTime ge $since&`$top=200" -MaxItems 1000 -Prefer $script:AsoAlertEnumPrefer)
    $new = New-Object System.Collections.Generic.List[object]; $diffN = 0
    foreach ($c in $changed) {
        $raw = ConvertTo-AsoAlertRaw $c
        if ($known.ContainsKey($raw.id) -and (($known[$raw.id] | ConvertTo-Json -Depth 4 -Compress) -eq ($raw | ConvertTo-Json -Depth 4 -Compress))) { continue }   # seen before, unchanged
        $diffN++
        $recent = $false; try { $recent = $raw.createdDateTime -and ([datetime]$raw.createdDateTime).ToUniversalTime() -ge $sinceBase.ToUniversalTime().AddMinutes(-30) } catch { }   # an old alert that was only updated (assigned, commented) is not "new"
        if ($recent -and -not $known.ContainsKey($raw.id) -and $raw.status -ne 'resolved' -and $raw.severity -in 'high', 'critical') { $new.Add([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Id = $raw.id; Title = $raw.title; Severity = $raw.severity; Link = $raw.alertWebUrl; Created = $raw.createdDateTime }) }
        $known[$raw.id] = $raw
    }
    $cut = (Get-Date).ToUniversalTime().AddDays(-$days)
    $all = @($known.Values | Where-Object { $k = $true; try { if ($_.createdDateTime) { $k = ([datetime]$_.createdDateTime).ToUniversalTime() -ge $cut } } catch { }; $k })   # same window as the full pull
    if ($all.Count -lt $known.Count) { $diffN++ }
    $incSince = $cut.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $inc = @(); $incErr = ''
    try { $inc = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/security/incidents?`$filter=createdDateTime ge $incSince&`$top=50" -MaxItems 500) } catch { $incErr = 'Incidents could not be read: needs the SecurityIncident.Read.All permission (re-authenticate to consent) and an active Security Reader / Global Reader role.' }
    $incSig = $incErr + (@($inc | ForEach-Object { "$($_.id)|$($_.status)|$($_.lastUpdateDateTime)" } | Sort-Object) -join ';')
    $staleHours = ((Get-Date).ToUniversalTime() - ([datetime]$prev.GeneratedUtc).ToUniversalTime()).TotalHours
    if (-not $diffN -and $st -and [string]$st.incSig -eq $incSig -and $staleHours -lt 1) { Save-AsoJson -Object @{ pollUtc = $pollUtc; incSig = $incSig } -Path $stFile; return [pscustomobject]@{ New = @() } }   # nothing changed (ages are refreshed at least hourly)
    Save-AsoJson -Object @{ pollUtc = $pollUtc; incSig = $incSig } -Path $stFile
    Save-AsoJson -Object $all -Path $rawPath -Depth 4
    $res = New-AsoAlertsResult -Tenant $Tenant -Alerts $all -Incidents $inc -Days $days -Notes @()
    if ($incErr) { $res | Add-Member -NotePropertyName IncidentsError -NotePropertyValue $incErr -Force; Set-AsoKpisUnknown $res @('incidentsActive') }
    Save-AsoResult $res
    [pscustomobject]@{ New = $new.ToArray() }
}
