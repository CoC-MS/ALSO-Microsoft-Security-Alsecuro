# Microsoft Defender XDR alerts + incidents (Graph security API, read-only) for cross-customer monitoring.

function Invoke-AsoSecurityAlertsAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $t = $Config.thresholds
    $days = if ($t.alertLookbackDays) { [int]$t.alertLookbackDays } else { 30 }
    $res = New-AsoResult -Id 'SecurityAlerts' -Title 'Defender alerts and incidents' -Tenant $Tenant
    $ctx = @{ alerts = @(); incidents = @() }
    $since = (Get-Date).ToUniversalTime().AddDays(-$days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-AsoSafe $res 'Alerts' {
        try { $ctx.alerts = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/security/alerts_v2?`$filter=createdDateTime ge $since&`$top=500" -MaxItems 2000) }
        catch { if ((Get-AsoStatusCode $_) -in 401, 403) { $res.Notes.Add('Alerts not available: needs Microsoft Defender XDR / Microsoft 365 E5-class licensing and the SecurityAlert.Read.All permission (sign in again to consent).') } else { throw } }
    }
    Add-AsoSafe $res 'Incidents' {
        try { $ctx.incidents = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/security/incidents?`$filter=createdDateTime ge $since&`$top=50" -MaxItems 500) }
        catch { if ((Get-AsoStatusCode $_) -notin 401, 403) { throw } }
    }
    $now = (Get-Date).ToUniversalTime()
    $rank = @{ high = 0; medium = 1; low = 2; informational = 3; unknown = 4 }
    $rows = @($ctx.alerts | ForEach-Object {
            $created = if ($_.createdDateTime) { ([datetime]$_.createdDateTime).ToUniversalTime() } else { $null }
            $open = [string]$_.status -ne 'resolved'
            [pscustomobject]@{
                Severity = [string]$_.severity; Status = [string]$_.status; Title = [string]$_.title; Source = [string]$_.serviceSource; Category = [string]$_.category
                Created = if ($created) { $created.ToString('yyyy-MM-dd HH:mm') } else { '' }; AgeHours = if ($created) { [int]($now - $created).TotalHours } else { $null }
                Updated = if ($_.lastUpdateDateTime) { ([datetime]$_.lastUpdateDateTime).ToString('yyyy-MM-dd HH:mm') } else { '' }
                AssignedTo = [string]$_.assignedTo; Classification = [string]$_.classification; IncidentId = [string]$_.incidentId; Open = $open; Link = [string]$_.alertWebUrl
            } })
    $open = @($rows | Where-Object Open)
    $hc = @($open | Where-Object { $_.Severity -in 'high', 'critical' })
    $new24 = @($rows | Where-Object { $null -ne $_.AgeHours -and $_.AgeHours -le 24 })
    $unassigned = @($open | Where-Object { -not $_.AssignedTo -and $_.Severity -in 'high', 'medium' })
    $oldest = ($open | Where-Object { $null -ne $_.AgeHours } | Sort-Object AgeHours -Descending | Select-Object -First 1).AgeHours
    $res.Kpis.Add((New-AsoKpi 'open' 'Open alerts' $open.Count $(if ($open.Count -gt 10) { 'bad' } elseif ($open.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'openHighCritical' 'Open high severity alerts' $hc.Count $(if ($hc.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'new24h' 'New in last 24 h' $new24.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'unassigned' 'Unassigned (medium and high)' $unassigned.Count $(if ($unassigned.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'oldestOpenHours' 'Oldest open alert (hours)' $oldest 'info'))
    $res.Kpis.Add((New-AsoKpi 'incidentsActive' 'Active incidents' @($ctx.incidents | Where-Object { $_.status -ne 'resolved' }).Count 'info'))
    if ($hc.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Open high-severity Defender alerts' -Detail ((@($hc | Select-Object -First 4 -ExpandProperty Title)) -join '; ') -Count $hc.Count -Recommendation 'Triage in the Microsoft Defender portal (links in the report).')) }
    if ($unassigned.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Medium/high alerts nobody owns' -Count $unassigned.Count -Recommendation 'Assign alerts to an analyst.')) }
    $res.Notes.Add("Alerts created in the last $days days.")
    $res.Tables.Add((New-AsoTable 'alerts' 'Alerts' @((New-AsoCol Severity 'Severity' badge), (New-AsoCol Status 'Status' badge), (New-AsoCol Title 'Alert'), (New-AsoCol Source 'Source'), (New-AsoCol Category 'Category'), (New-AsoCol Created 'Created' date), (New-AsoCol AgeHours 'Age (h)' number),
                (New-AsoCol AssignedTo 'Assigned to'), (New-AsoCol Classification 'Classification'), (New-AsoCol IncidentId 'Incident'), (New-AsoCol Link 'Defender portal link')) `
            @($rows | Sort-Object @{e = { -[int]$_.Open } }, @{e = { $rank[$_.Severity] } }, @{e = { $_.AgeHours } })))
    $res.Tables.Add((New-AsoTable 'incidents' 'Incidents' @((New-AsoCol Severity 'Severity' badge), (New-AsoCol Status 'Status' badge), (New-AsoCol Name 'Incident'), (New-AsoCol Classification 'Classification'), (New-AsoCol AssignedTo 'Assigned to'), (New-AsoCol Created 'Created' date), (New-AsoCol Updated 'Updated' date), (New-AsoCol Link 'Defender portal link')) `
            @($ctx.incidents | ForEach-Object { [pscustomobject]@{ Severity = [string]$_.severity; Status = [string]$_.status; Name = [string]$_.displayName; Classification = [string]$_.classification; AssignedTo = [string]$_.assignedTo
                        Created = if ($_.createdDateTime) { ([datetime]$_.createdDateTime).ToString('yyyy-MM-dd HH:mm') } else { '' }; Updated = if ($_.lastUpdateDateTime) { ([datetime]$_.lastUpdateDateTime).ToString('yyyy-MM-dd HH:mm') } else { '' }; Link = [string]$_.incidentWebUrl } } | Sort-Object Created -Descending)))
    $res
}
