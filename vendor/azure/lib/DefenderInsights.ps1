#Requires -Version 5.1
<#
    Microsoft Defender for Cloud (MDC) insights: secure score, recommendations and security alerts.
    Pure REST (Azure Resource Graph + ARM) - no PowerShell modules. Read-only, informational: these results are
    reported in their own section and never change the baseline compliance score.
#>

function ConvertTo-InsightSeverityRank {
    param([string]$Severity)
    switch -Regex ($Severity) {
        '^High$'          { return 0 }
        '^Medium$'        { return 1 }
        '^Low$'           { return 2 }
        '^Informational$' { return 3 }
        default           { return 4 }
    }
}

function Invoke-InsightArgQuery {
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][string]$SubscriptionId)
    # Invoke-ArgQuery returns the row array as a single object; emit the rows individually so @() flattens it.
    $rows = Invoke-ArgQuery -Query $Query -SubscriptionId $SubscriptionId
    foreach ($row in $rows) { $row }
}

function Get-DefenderInsight {
    <#
    .SYNOPSIS
        Collects Defender for Cloud secure score, recommendations and alerts for one subscription.
    .DESCRIPTION
        Status is 'Active' when Defender for Cloud is in use (any Defender plan on Standard tier, or a secure score,
        recommendations or alerts exist), 'NotApplicable' when none of these exist, and 'Error' when nothing could be read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [string]$SubscriptionName = '',
        [ValidateRange(1, 90)][int]$AlertLookbackDays = 30,
        [ValidateRange(1, 5000)][int]$MaxAlerts = 500,
        [ValidateRange(1, 100)][int]$MaxAffectedResources = 25
    )

    $problems = New-Object System.Collections.Generic.List[string]
    $subLiteral = $SubscriptionId

    # 1. Defender plans (pricings)
    $plansOk = $false
    $enabledPlans = @()
    try {
        $pricings = $null
        try {
            $pricings = Invoke-ArmRestGet -Path "/subscriptions/$SubscriptionId/providers/Microsoft.Security/pricings?api-version=2024-01-01" -Paginate
        } catch {
            $pricings = Invoke-ArmRestGet -Path "/subscriptions/$SubscriptionId/providers/Microsoft.Security/pricings?api-version=2023-01-01" -Paginate
        }
        $plansOk = $true
        $enabledPlans = @($pricings | Where-Object {
            $_.properties -and $_.properties.pricingTier -ieq 'Standard' -and $_.properties.deprecated -ne $true
        } | ForEach-Object { [string]$_.name } | Sort-Object)
    } catch {
        $problems.Add("Defender plans: $($_.Exception.Message)")
    }

    # 2. Secure score (overall + per control)
    $score = [PSCustomObject]@{ Available = $false; Current = $null; Max = $null; Percentage = $null }
    $scoreControls = @()
    try {
        $rows = @(Invoke-InsightArgQuery -SubscriptionId $subLiteral -Query @"
securityresources
| where type == 'microsoft.security/securescores'
| project name, current = todouble(properties.score.current), maxScore = todouble(properties.score.max), pct = todouble(properties.score.percentage)
"@)
        $overall = @($rows | Where-Object { $_.name -eq 'ascScore' }) | Select-Object -First 1
        if (-not $overall) { $overall = $rows | Select-Object -First 1 }
        if ($overall -and $null -ne $overall.maxScore -and [double]$overall.maxScore -gt 0) {
            $pct = if ($null -ne $overall.pct) { [math]::Round([double]$overall.pct * 100, 1) } else { [math]::Round(([double]$overall.current / [double]$overall.maxScore) * 100, 1) }
            $score = [PSCustomObject]@{
                Available  = $true
                Current    = [math]::Round([double]$overall.current, 2)
                Max        = [math]::Round([double]$overall.maxScore, 2)
                Percentage = $pct
            }
        }
    } catch {
        $problems.Add("Secure score: $($_.Exception.Message)")
    }
    if ($score.Available) {
        try {
            $ctrlRows = @(Invoke-InsightArgQuery -SubscriptionId $subLiteral -Query @"
securityresources
| where type == 'microsoft.security/securescores/securescorecontrols'
| project name, displayName = tostring(properties.displayName), current = todouble(properties.score.current), maxScore = todouble(properties.score.max),
          unhealthy = toint(properties.unhealthyResourceCount), healthy = toint(properties.healthyResourceCount), notApplicable = toint(properties.notApplicableResourceCount)
"@)
            $scoreControls = @($ctrlRows | Where-Object { $_.displayName } | ForEach-Object {
                $mx = if ($null -ne $_.maxScore) { [double]$_.maxScore } else { 0.0 }
                $cu = if ($null -ne $_.current) { [double]$_.current } else { 0.0 }
                [PSCustomObject]@{
                    Control             = [string]$_.displayName
                    CurrentScore        = [math]::Round($cu, 2)
                    MaxScore            = [math]::Round($mx, 2)
                    PotentialIncrease   = [math]::Round(($mx - $cu), 2)
                    UnhealthyResources  = [int]$_.unhealthy
                    HealthyResources    = [int]$_.healthy
                    NotApplicableResources = [int]$_.notApplicable
                }
            } | Sort-Object -Property @{ Expression = 'PotentialIncrease'; Descending = $true }, Control)
        } catch {
            $problems.Add("Secure score controls: $($_.Exception.Message)")
        }
    }

    # 3. Recommendations (assessments), aggregated per recommendation
    $recs = @()
    $recsOk = $false
    $recSummary = [PSCustomObject]@{ Definitions = 0; Unhealthy = 0; Healthy = 0; NotApplicable = 0; UnhealthyResources = 0; High = 0; Medium = 0; Low = 0 }
    try {
        $rows = @(Invoke-InsightArgQuery -SubscriptionId $subLiteral -Query @"
securityresources
| where type == 'microsoft.security/assessments'
| extend statusCode = tostring(properties.status.code),
         displayName = tostring(coalesce(properties.displayName, properties.metadata.displayName, name)),
         severity = tostring(properties.metadata.severity),
         assessmentType = tostring(properties.metadata.assessmentType),
         resId = tostring(coalesce(properties.resourceDetails.Id, properties.resourceDetails.id))
| summarize unhealthy = countif(statusCode == 'Unhealthy'),
            healthy = countif(statusCode == 'Healthy'),
            notApplicable = countif(statusCode == 'NotApplicable'),
            affected = make_set_if(resId, statusCode == 'Unhealthy', $MaxAffectedResources)
  by name, displayName, severity, assessmentType
"@)
        $recsOk = $true
        $recSummary.Definitions = $rows.Count
        $recList = New-Object System.Collections.Generic.List[object]
        foreach ($r in $rows) {
            $u = [int]$r.unhealthy
            $recSummary.Healthy += [int]$r.healthy
            $recSummary.NotApplicable += [int]$r.notApplicable
            if ($u -le 0) { continue }
            $recSummary.Unhealthy++
            $recSummary.UnhealthyResources += $u
            switch -Regex ([string]$r.severity) { '^High$' { $recSummary.High++ } '^Medium$' { $recSummary.Medium++ } '^Low$' { $recSummary.Low++ } }
            $recList.Add([PSCustomObject]@{
                RecommendationId   = [string]$r.name
                Recommendation     = [string]$r.displayName
                Severity           = if ($r.severity) { [string]$r.severity } else { 'Unknown' }
                AssessmentType     = [string]$r.assessmentType
                UnhealthyResources = $u
                HealthyResources   = [int]$r.healthy
                NotApplicableResources = [int]$r.notApplicable
                AffectedResources  = @($r.affected | Where-Object { $_ })
            })
        }
        $recs = @($recList | Sort-Object -Property @{ Expression = { ConvertTo-InsightSeverityRank $_.Severity } }, @{ Expression = 'UnhealthyResources'; Descending = $true }, Recommendation)
    } catch {
        $problems.Add("Recommendations: $($_.Exception.Message)")
    }

    # 4. Security alerts
    $alerts = @()
    $alertsOk = $false
    $alertSummary = [PSCustomObject]@{ LookbackDays = $AlertLookbackDays; Total = 0; Active = 0; High = 0; Medium = 0; Low = 0; Informational = 0 }
    try {
        $rows = @(Invoke-InsightArgQuery -SubscriptionId $subLiteral -Query @"
securityresources
| where type == 'microsoft.security/locations/alerts'
| extend p = properties
| extend generated = coalesce(todatetime(p.TimeGeneratedUtc), todatetime(p.timeGeneratedUtc), todatetime(p.StartTimeUtc), todatetime(p.startTimeUtc))
| where generated >= ago(${AlertLookbackDays}d)
| project name, alertName = tostring(coalesce(p.AlertDisplayName, p.alertDisplayName)), severity = tostring(coalesce(p.Severity, p.severity)),
          status = tostring(coalesce(p.Status, p.status)), generated = tostring(generated),
          compromised = tostring(coalesce(p.CompromisedEntity, p.compromisedEntity)), product = tostring(coalesce(p.ProductName, p.productName)),
          intent = tostring(coalesce(p.Intent, p.intent)), alertType = tostring(coalesce(p.AlertType, p.alertType)),
          description = tostring(coalesce(p.Description, p.description))
| order by generated desc
| take $MaxAlerts
"@)
        $alertsOk = $true
        $alerts = @($rows | ForEach-Object {
            [PSCustomObject]@{
                AlertId           = [string]$_.name
                Alert             = [string]$_.alertName
                Severity          = [string]$_.severity
                Status            = [string]$_.status
                TimeGeneratedUtc  = [string]$_.generated
                CompromisedEntity = [string]$_.compromised
                Product           = [string]$_.product
                Intent            = [string]$_.intent
                AlertType         = [string]$_.alertType
                Description       = [string]$_.description
            }
        })
        $alertSummary.Total = $alerts.Count
        $alertSummary.Active = @($alerts | Where-Object { $_.Status -ieq 'Active' }).Count
        $alertSummary.High = @($alerts | Where-Object { $_.Severity -ieq 'High' }).Count
        $alertSummary.Medium = @($alerts | Where-Object { $_.Severity -ieq 'Medium' }).Count
        $alertSummary.Low = @($alerts | Where-Object { $_.Severity -ieq 'Low' }).Count
        $alertSummary.Informational = @($alerts | Where-Object { $_.Severity -ieq 'Informational' }).Count
    } catch {
        $problems.Add("Alerts: $($_.Exception.Message)")
    }

    # 5. Applicability
    $hasData = $score.Available -or ($recSummary.Definitions -gt 0) -or ($alertSummary.Total -gt 0)
    $anyQueryWorked = $plansOk -or $recsOk -or $alertsOk -or $score.Available
    if ($enabledPlans.Count -gt 0 -or $hasData) {
        $status = 'Active'
        $tier = if ($enabledPlans.Count -gt 0) { "Defender plans enabled ($($enabledPlans.Count))" } else { 'Free tier (foundational posture only)' }
        $detail = if ($problems.Count -gt 0) { "Partial data: $($problems -join ' | ')" } else { '' }
    } elseif ($anyQueryWorked) {
        $status = 'NotApplicable'
        $tier = 'Not enabled'
        $detail = 'Microsoft Defender for Cloud is not enabled for this subscription (no Defender plans, secure score, recommendations or alerts).'
    } else {
        $status = 'Error'
        $tier = 'Unknown'
        $detail = "Could not read Defender for Cloud data. $($problems -join ' | ')"
    }

    return [PSCustomObject]@{
        SubscriptionId        = $SubscriptionId
        SubscriptionName      = $SubscriptionName
        Status                = $status
        Tier                  = $tier
        StatusDetail          = $detail
        EnabledPlans          = @($enabledPlans)
        SecureScore           = $score
        SecureScoreControls   = @($scoreControls)
        RecommendationSummary = $recSummary
        Recommendations       = @($recs)
        AlertSummary          = $alertSummary
        Alerts                = @($alerts)
    }
}
