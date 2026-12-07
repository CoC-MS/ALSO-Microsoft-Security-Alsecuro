#Requires -Version 5.1
<#
    Microsoft Defender for Cloud (MDC) insights: secure score, recommendations and security alerts.
    Pure REST (Azure Resource Graph + ARM) - no PowerShell modules. Read-only, informational: these results are
    reported in their own section and never change the baseline compliance score.
#>

function ConvertTo-InsightSeverityRank {
    param([string]$Severity)
    switch -Regex ($Severity) {
        '^Critical$'      { return 0 }
        '^High$'          { return 1 }
        '^Medium$'        { return 2 }
        '^Low$'           { return 3 }
        '^Informational$' { return 4 }
        default           { return 5 }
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
    # ALSECURO PATCH: also project metadata.categories, description, remediationDescription and preserve Healthy/NotApplicable status rows for portal-parity filtering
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
         metaCats = properties.metadata.categories,
         metaDesc = tostring(properties.metadata.description),
         metaRem = tostring(properties.metadata.remediationDescription),
         resId = tostring(coalesce(properties.resourceDetails.Id, properties.resourceDetails.id))
| summarize unhealthy = countif(statusCode == 'Unhealthy'),
            healthy = countif(statusCode == 'Healthy'),
            notApplicable = countif(statusCode == 'NotApplicable'),
            affected = make_set_if(resId, statusCode == 'Unhealthy', $MaxAffectedResources),
            anyRes = make_set_if(resId, isnotempty(resId), 5),
            categories = take_any(metaCats),
            description = take_any(metaDesc),
            remediation = take_any(metaRem)
  by name, displayName, severity, assessmentType
"@)
        $recsOk = $true
        $recSummary.Definitions = $rows.Count
        $recList = New-Object System.Collections.Generic.List[object]
        $otherList = New-Object System.Collections.Generic.List[object]
        foreach ($r in $rows) {
            $u = [int]$r.unhealthy
            $h = [int]$r.healthy
            $na = [int]$r.notApplicable
            $recSummary.Healthy += $h
            $recSummary.NotApplicable += $na
            $cats = @($r.categories | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $affList = @($r.affected | Where-Object { $_ })
            if (-not $affList.Count -and $r.anyRes) { $affList = @($r.anyRes | Where-Object { $_ }) }
            $status = if ($u -gt 0) { 'Unhealthy' } elseif ($h -gt 0) { 'Healthy' } else { 'NotApplicable' }
            $itemObj = [PSCustomObject]@{
                RecommendationId       = [string]$r.name
                Recommendation         = [string]$r.displayName
                Severity               = if ($r.severity) { [string]$r.severity } else { 'Unknown' }
                Status                 = $status
                AssessmentType         = [string]$r.assessmentType
                MetadataCategories     = $cats
                Description            = [string]$r.description
                Remediation            = [string]$r.remediation
                UnhealthyResources     = $u
                HealthyResources       = $h
                NotApplicableResources = $na
                AffectedResources      = $affList
            }
            if ($u -gt 0) {
                $recSummary.Unhealthy++
                $recSummary.UnhealthyResources += $u
                switch -Regex ([string]$r.severity) { '^High$' { $recSummary.High++ } '^Medium$' { $recSummary.Medium++ } '^Low$' { $recSummary.Low++ } }
                $recList.Add($itemObj)
            } else {
                $otherList.Add($itemObj)
            }
        }
        $sortedUnhealthy = @($recList | Sort-Object -Property @{ Expression = { ConvertTo-InsightSeverityRank $_.Severity } }, @{ Expression = 'UnhealthyResources'; Descending = $true }, Recommendation)
        $sortedOther = @($otherList | Sort-Object -Property Status, @{ Expression = { ConvertTo-InsightSeverityRank $_.Severity } }, Recommendation | Select-Object -First 200)
        $recs = @($sortedUnhealthy + $sortedOther)
    } catch {
        $problems.Add("Recommendations: $($_.Exception.Message)")
    }

    # 3b. Sub-assessments (vulnerabilities & secrets) - read-only ARG query
    # ALSECURO PATCH: collects Defender for Cloud vulnerability and secret-scanning sub-assessments using the same read-only ARM token.
    # Never queries, stores, logs or returns secret values or matched content snippets.
    $subAssessments = @()
    $subOk = $false
    try {
        $subRows = @(Invoke-InsightArgQuery -SubscriptionId $subLiteral -Query @"
securityresources
| where type == 'microsoft.security/assessments/subassessments'
| extend statusCode = tostring(properties.status.code),
         severity = tostring(coalesce(properties.status.severity, properties.metadata.severity)),
         displayName = tostring(coalesce(properties.displayName, name)),
         subCat = tostring(properties.category),
         parentAssessmentId = extract('/assessments/([^/]+)/subAssessments/', 1, id),
         resId = tostring(coalesce(properties.resourceDetails.Id, properties.resourceDetails.id)),
         assessedType = tostring(properties.additionalData.assessedResourceType),
         desc = tostring(properties.description),
         rem = tostring(properties.remediation),
         imp = tostring(properties.impact),
         swName = tostring(coalesce(properties.additionalData.softwareName, properties.additionalData.data.SoftwareName, properties.additionalData.vendorName)),
         swVer = tostring(coalesce(properties.additionalData.softwareVersion, properties.additionalData.data.SoftwareVersion)),
         fixVer = tostring(coalesce(properties.additionalData.fixedVersion, properties.additionalData.data.FixedVersion)),
         cvss = todouble(coalesce(properties.additionalData.cvss.['3.1'].base, properties.additionalData.cvss.['3.0'].base, properties.additionalData.cvss.['2.0'].base, properties.additionalData.data.CvssScore)),
         cves = properties.additionalData.cve,
         secType = tostring(coalesce(properties.additionalData.secretType, properties.additionalData.ruleName, properties.additionalData.data.SecretType)),
         secLoc = tostring(coalesce(properties.additionalData.filePath, properties.additionalData.location, properties.additionalData.data.Location))
| project name, parentAssessmentId, displayName, subCat, statusCode, severity, resId, assessedType, desc, rem, imp, swName, swVer, fixVer, cvss, cves, secType, secLoc
| take 1000
"@)
        $subOk = $true
        $subList = New-Object System.Collections.Generic.List[object]
        foreach ($sr in $subRows) {
            $cveIds = New-Object System.Collections.Generic.List[string]
            foreach ($cv in @($sr.cves)) {
                $ct = if ($cv -is [string]) { $cv } elseif ($cv -and $cv.PSObject.Properties['title']) { [string]$cv.title } else { '' }
                if ($ct -match 'CVE-\d{4}-\d+') { $cveIds.Add($Matches[0]) }
            }
            $subList.Add([PSCustomObject]@{
                SubAssessmentId        = [string]$sr.name
                ParentRecommendationId = [string]$sr.parentAssessmentId
                Title                  = [string]$sr.displayName
                SubAssessmentCategory  = [string]$sr.subCat
                AssessedResourceType   = [string]$sr.assessedType
                Status                 = if ($sr.statusCode) { [string]$sr.statusCode } else { 'Unhealthy' }
                Severity               = if ($sr.severity) { [string]$sr.severity } else { 'Medium' }
                ResourceId             = [string]$sr.resId
                Description            = [string]$sr.desc
                Remediation            = [string]$sr.rem
                Impact                 = [string]$sr.imp
                Product                = [string]$sr.swName
                InstalledVersion       = [string]$sr.swVer
                FixedVersion           = [string]$sr.fixVer
                CvssScore              = $(if ($null -ne $sr.cvss -and [string]$sr.cvss -ne '' -and [double]$sr.cvss -gt 0) { [math]::Round([double]$sr.cvss, 1) } else { $null })
                CveIds                 = @($cveIds | Select-Object -Unique)
                SecretType             = [string]$sr.secType
                SecretLocation         = [string]$sr.secLoc
            })
        }
        $subAssessments = @($subList | Sort-Object -Property @{ Expression = { ConvertTo-InsightSeverityRank $_.Severity } }, Title)
    } catch {
        $problems.Add("Sub-assessments: $($_.Exception.Message)")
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
    $hasData = $score.Available -or ($recSummary.Definitions -gt 0) -or ($alertSummary.Total -gt 0) -or ($subAssessments.Count -gt 0)
    $anyQueryWorked = $plansOk -or $recsOk -or $alertsOk -or $subOk -or $score.Available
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
        SubscriptionId          = $SubscriptionId
        SubscriptionName        = $SubscriptionName
        Status                  = $status
        Tier                    = $tier
        StatusDetail            = $detail
        EnabledPlans            = @($enabledPlans)
        SecureScore             = $score
        SecureScoreControls     = @($scoreControls)
        RecommendationSummary   = $recSummary
        Recommendations         = @($recs)
        SubAssessmentsCollected = $subOk
        SubAssessments          = @($subAssessments)
        AlertSummary            = $alertSummary
        Alerts                  = @($alerts)
    }
}
