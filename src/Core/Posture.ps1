# Combined Security Posture Score calculation + dashboard configuration loader.
# Single source of truth for ALSecuro M365 score, ALSecuro Cloud score, percent normalization, and combined posture scores.
# All weights, scoring curve parameters, thresholds, navigation settings and plain-language info texts live in config/dashboard-cards.json.

function Get-AsoDashboardConfig {
    if (-not $script:AsoDashCfg) {
        $script:AsoDashCfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/dashboard-cards.json')
    }
    $script:AsoDashCfg
}

function Get-AsoFindingDocsConfig {
    if (-not $script:AsoFindingDocsCfg) {
        $script:AsoFindingDocsCfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/finding-docs.json')
    }
    $script:AsoFindingDocsCfg
}

function ConvertTo-AsoPercentScale {
    <#
      Normalizes a score to a 0-100 percentage (rounded to 1 decimal, or $null if missing/invalid).
      When -Current and -Max are provided (with Max > 0), computes 100 * Current / Max directly.
      When -Value is provided with -UnitFraction (or when Current/Max confirm a 0-1 fraction), scales 0..1 to 0..100.
    #>
    param(
        $Value = $null,
        $Current = $null,
        $Max = $null,
        [switch]$UnitFraction,
        [int]$Decimals = 1
    )
    if ($null -ne $Current -and $null -ne $Max -and [string]$Current -ne '' -and [string]$Max -ne '') {
        try {
            $mx = [double]$Max; $cu = [double]$Current
            if ($mx -gt 0 -and -not [double]::IsNaN($cu) -and -not [double]::IsNaN($mx)) {
                return [math]::Round([math]::Max(0.0, [math]::Min(100.0, 100.0 * $cu / $mx)), $Decimals)
            }
        } catch { }
    }
    if ($null -eq $Value -or [string]$Value -eq '') { return $null }
    try {
        $d = [double]$Value
        if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return $null }
        if ($UnitFraction -and $d -gt 0.0 -and $d -le 1.0) { $d = $d * 100.0 }
        return [math]::Round([math]::Max(0.0, [math]::Min(100.0, $d)), $Decimals)
    } catch { return $null }
}

function Get-AsoHealthScoreFromFindings {
    <#
      Computes the ALSecuro health score (0-100) from a set of findings using weights and scoring curve from config/dashboard-cards.json.
      - Default mode 'exponential': round(100 * exp(-penalty / decayScale)) (default decayScale = 100).
        Matches linear subtraction closely for few findings (e.g. 1 Critical -> 92, 1 High -> 97, 0 findings -> 100) while preventing
        multi-section M365 assessments from collapsing to a false 0% floor on realistic tenants.
      - Legacy mode 'linear': max(0, round(100 - penalty)).
    #>
    param(
        [object[]]$Findings,
        $Penalties = $null,
        [string]$Mode = '',
        [double]$DecayScale = 0
    )
    $cfg = Get-AsoDashboardConfig
    if (-not $Penalties) {
        $Penalties = if ($cfg -and $cfg.posture -and $cfg.posture.findingPenalties) { $cfg.posture.findingPenalties } else { $null }
    }
    $scCfg = if ($cfg -and $cfg.posture -and $cfg.posture.scoring) { $cfg.posture.scoring } else { $null }
    if (-not $Mode) { $Mode = if ($scCfg -and $scCfg.mode) { [string]$scCfg.mode } else { 'exponential' } }
    if ($DecayScale -le 0) { $DecayScale = if ($scCfg -and $scCfg.decayScale -and [double]$scCfg.decayScale -gt 0) { [double]$scCfg.decayScale } else { 100.0 } }

    $w = @{ Critical = 8.0; High = 3.0; Medium = 1.0; Low = 0.25; Info = 0.0 }
    if ($Penalties) {
        foreach ($k in 'Critical', 'High', 'Medium', 'Low', 'Info') {
            $v = if ($Penalties -is [hashtable]) { $Penalties[$k] } elseif ($Penalties.PSObject.Properties[$k]) { $Penalties.$k } else { $null }
            if ($null -ne $v) { $w[$k] = [double]$v }
        }
    }
    $pen = 0.0
    foreach ($f in @($Findings | Where-Object { $_ })) {
        $sev = [string]$f.Severity
        if ($w.ContainsKey($sev)) { $pen += $w[$sev] }
    }
    if ($pen -le 0.0) { return 100 }
    if ($Mode -eq 'linear') {
        return [int][math]::Max(0, [math]::Min(100, [math]::Round(100.0 - $pen, 0)))
    }
    [int][math]::Max(0, [math]::Min(100, [math]::Round(100.0 * [math]::Exp(-$pen / $DecayScale), 0)))
}

function Get-AsoM365ScoreFromResults {
    <#
      Single source of truth for ALSecuro Score M365 from a customer's stored assessment results.
      - Includes ONLY M365-category results (per config/report-categories.json), excluding Failed/Unavailable runs,
        AzureBaseline, SecurityAssessment, SecurityAlerts, SecureScore, Licensing, GoldenDrift and Backups.
      - Deduplicates known cross-assessment duplicate findings when both source assessments exist so the same issue
        (e.g. admins without MFA reported by both AuthMethods and UsersInventory) is not penalized twice.
      - Returns Score = $null (n/a) when no completed/partial M365 assessment data exists, never 0 or 100.
    #>
    param([object[]]$Results, $Penalties = $null, [string]$Mode = '', [double]$DecayScale = 0)
    $cfg = Get-AsoDashboardConfig
    $dedup = $true
    if ($cfg -and $cfg.posture -and $cfg.posture.scoring -and $cfg.posture.scoring.PSObject.Properties['deduplicateCrossSection']) {
        $dedup = [bool]$cfg.posture.scoring.deduplicateCrossSection
    }

    $allM365 = @($Results | Where-Object { $_ -and $_.Id -and (Get-AsoCategory ([string]$_.Id)).Cat -eq 'M365' })
    $valid   = @($allM365 | Where-Object { [string]$_.Status -notin 'Failed', 'Unavailable' })
    $failed  = @($allM365 | Where-Object { [string]$_.Status -eq 'Failed' })

    if (-not $valid.Count) {
        $reason = if ($failed.Count) { 'Last Microsoft 365 assessment failed.' } else { 'Microsoft 365 assessments have not run yet.' }
        return [pscustomobject]@{
            Score = $null; HasData = $false; Reason = $reason; EvaluatedResults = 0; FailedResults = $failed.Count
            Critical = $null; High = $null; Medium = $null; Low = $null; TotalFindings = $null; DuplicateCount = 0; LatestUtc = ''
        }
    }

    $presentIds = @{}; foreach ($r in $valid) { $presentIds[[string]$r.Id] = $true }
    $scored = New-Object System.Collections.Generic.List[object]
    $rawAll = New-Object System.Collections.Generic.List[object]
    $dupCount = 0
    $dates = New-Object System.Collections.Generic.List[datetime]
    foreach ($r in $valid) {
        if ($r.PSObject.Properties['GeneratedUtc'] -and $r.GeneratedUtc) {
            try { $dates.Add(([datetime]$r.GeneratedUtc).ToUniversalTime()) } catch { }
        }
        $rid = [string]$r.Id
        foreach ($f in @($r.Findings | Where-Object { $_ })) {
            $rawAll.Add($f)
            $k = if ($f.PSObject.Properties['Key']) { [string]$f.Key } else { '' }
            if ($dedup) {
                if ($rid -eq 'UsersInventory' -and $presentIds.ContainsKey('AuthMethods') -and $k -in 'adminNoMfa', 'usersNoMfa', 'adminNoPhr') { $dupCount++; continue }
                if ($rid -eq 'Guests' -and $presentIds.ContainsKey('Roles') -and $k -eq 'guestsPrivileged') { $dupCount++; continue }
                if ($rid -eq 'Guests' -and $presentIds.ContainsKey('InactiveUsers') -and $k -eq 'guestsInactive') { $dupCount++; continue }
                if ($rid -eq 'UsersInventory' -and $presentIds.ContainsKey('InactiveUsers') -and $k -eq 'inactiveLicensed') { $dupCount++; continue }
            }
            $scored.Add($f)
        }
    }

    $scArr = $scored.ToArray()
    $rawArr = $rawAll.ToArray()
    $scoreVal = Get-AsoHealthScoreFromFindings -Findings $scArr -Penalties $Penalties -Mode $Mode -DecayScale $DecayScale
    $latestUtc = if ($dates.Count) { ($dates | Sort-Object -Descending | Select-Object -First 1).ToString('o') } else { '' }
    # Critical/High/Medium/Low counts match the visible M365 findings & pillar totals; Score uses deduplicated $scArr so overlapping checks are not penalized twice
    $crit = @($rawArr | Where-Object Severity -eq 'Critical').Count
    $high = @($rawArr | Where-Object Severity -eq 'High').Count
    $med  = @($rawArr | Where-Object Severity -eq 'Medium').Count
    $low  = @($rawArr | Where-Object Severity -eq 'Low').Count

    [pscustomobject]@{
        Score = $scoreVal; HasData = $true; Reason = ''; EvaluatedResults = $valid.Count; FailedResults = $failed.Count
        Critical = $crit; High = $high; Medium = $med; Low = $low; TotalFindings = ($crit + $high + $med + $low); DuplicateCount = $dupCount; LatestUtc = $latestUtc
    }
}

function Get-AsoAzureScoreFromResult {
    <#
      Single source of truth for ALSecuro Score Cloud, Azure raw technical score, and Defender for Cloud secure score.
      Returns $null with plain-language Reason whenever a source is missing, failed or not applicable.
    #>
    param($AzureResult, $Customer = $null, $Penalties = $null, [string]$Mode = '', [double]$DecayScale = 0)
    $noSubs = [bool]($Customer -and $Customer.AzureCheckedUtc -and $null -ne $Customer.AzureSubCount -and [int]$Customer.AzureSubCount -eq 0)
    if (-not $AzureResult -or [string]$AzureResult.Status -in 'Failed', 'Unavailable') {
        $reason = if ($AzureResult -and [string]$AzureResult.Status -eq 'Failed') { 'Last Azure baseline audit failed.' }
            elseif ($noSubs) { 'No Azure subscriptions found for this customer.' }
            else { 'ALSO Azure baseline audit has not run yet.' }
        return [pscustomobject]@{
            HealthScore = $null; RawScore = $null; MdcSecureScore = $null; HasBaseline = $false; HasMdc = $false
            Reason = $reason; MdcReason = $(if ($noSubs) { 'No Azure subscriptions found for this customer.' } else { 'Microsoft Defender for Cloud is not enabled or not assessed yet.' })
            LatestUtc = ''; MdcUtc = ''
        }
    }

    $az = @{}; foreach ($k in @($AzureResult.Kpis)) { $az[[string]$k.Key] = $k.Value }
    $azIsScript = [bool](($AzureResult.PSObject.Properties['ImportVersion'] -and [int]$AzureResult.ImportVersion -ge 2) -or (@($AzureResult.Notes | Where-Object { $_ -like 'Source: AzureSecurity*' }).Count -gt 0))
    $rawScore = if ($azIsScript -and $null -ne $az['score']) { ConvertTo-AsoPercentScale -Value $az['score'] } else { $null }

    $healthScore = $null
    $bcRows = @($AzureResult.Tables | Where-Object { $_.Id -eq 'bycontrol' })[0]
    $evalN = if ($null -ne $az['evaluated']) { [int]$az['evaluated'] } else { 0 }
    $compN = if ($null -ne $az['compliantCount']) { [int]$az['compliantCount'] } else { 0 }
    $ncN   = if ($null -ne $az['nonCompliant']) { [int]$az['nonCompliant'] } else { 0 }
    if ($bcRows -and @($bcRows.Rows).Count) {
        $healthScore = Get-AsoHealthScoreFromFindings -Findings @($bcRows.Rows) -Penalties $Penalties -Mode $Mode -DecayScale $DecayScale
    } elseif ($evalN -gt 0 -or $compN -gt 0 -or $ncN -gt 0 -or @($AzureResult.Findings).Count -gt 0) {
        $healthScore = Get-AsoHealthScoreFromFindings -Findings @($AzureResult.Findings) -Penalties $Penalties -Mode $Mode -DecayScale $DecayScale
    }

    # Defender for Cloud Secure Score: prefer exact Current/Max sum across scored subscriptions (guards against 0-1 scale mixups)
    $mdcScore = $null
    $mdcTbl = @($AzureResult.Tables | Where-Object { $_.Id -eq 'mdcscores' })[0]
    if ($mdcTbl -and @($mdcTbl.Rows).Count) {
        $sumCur = 0.0; $sumMax = 0.0; $pctList = New-Object System.Collections.Generic.List[double]
        foreach ($sr in @($mdcTbl.Rows | Where-Object { $_ -and [string]$_.Status -eq 'Active' })) {
            if ($null -ne $sr.Max -and [double]$sr.Max -gt 0 -and $null -ne $sr.Current) {
                $sumCur += [double]$sr.Current; $sumMax += [double]$sr.Max
            } elseif ($null -ne $sr.Percent) {
                $pVal = ConvertTo-AsoPercentScale -Value $sr.Percent
                if ($null -ne $pVal) { $pctList.Add($pVal) }
            }
        }
        if ($sumMax -gt 0) { $mdcScore = ConvertTo-AsoPercentScale -Current $sumCur -Max $sumMax }
        elseif ($pctList.Count) { $mdcScore = [math]::Round(($pctList | Measure-Object -Average).Average, 1) }
    }
    if ($null -eq $mdcScore -and $null -ne $az['mdcSecureScore']) {
        $mdcScore = ConvertTo-AsoPercentScale -Value $az['mdcSecureScore']
    }

    $hasMdc = [bool](([int]$az['mdcActive'] -gt 0) -or ($null -ne $mdcScore) -or ($null -ne $az['mdcRecommendations']) -or ($null -ne $az['mdcAlerts']))
    $genUtc = if ($AzureResult.PSObject.Properties['GeneratedUtc'] -and $AzureResult.GeneratedUtc) { try { ([datetime]$AzureResult.GeneratedUtc).ToUniversalTime().ToString('o') } catch { [string]$AzureResult.GeneratedUtc } } else { '' }
    $mdcReason = if ($null -ne $mdcScore) { '' } elseif (-not $hasMdc) { 'Microsoft Defender for Cloud is not enabled or not applicable.' } else { 'Microsoft Defender for Cloud reported no secure score.' }
    $baseReason = if ($null -ne $healthScore) { '' } else { 'No Azure resources to evaluate.' }

    [pscustomobject]@{
        HealthScore = $healthScore; RawScore = $rawScore; MdcSecureScore = $mdcScore
        HasBaseline = $azIsScript; HasMdc = $hasMdc
        Reason = $baseReason; MdcReason = $mdcReason; LatestUtc = $genUtc; MdcUtc = $(if ($hasMdc) { $genUtc } else { '' })
    }
}

function Get-AsoPostureScore {
    <#
      Combines component scores into one Security Posture Score (0-100, 1 decimal) using weights from config/dashboard-cards.json.
      - Domain = 'm365': combines ALSecuro Score M365 + Microsoft Secure Score.
      - Domain = 'azure': combines ALSecuro Score Cloud + Microsoft Defender for Cloud secure score (only when MDC data exists).
      When both sources exist: weighted sum normalised by their weights (default equal 50% / 50%).
      When only one source exists: uses that source at 100% weight and notes why the other is not included.
      When no source exists: returns Score = $null, Mode = 'none', Status = 'na'.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('m365', 'azure')][string]$Domain,
        $AlsecuroScore = $null,
        $ExternalScore = $null,
        [string]$AlsecuroMissingReason = 'Not assessed yet.',
        [string]$ExternalMissingReason = '',
        $WeightsOverride = $null,
        $ThresholdsOverride = $null
    )
    $cfg = Get-AsoDashboardConfig
    $goodT = 70.0; $warnT = 50.0
    if ($ThresholdsOverride) {
        if ($null -ne $ThresholdsOverride.good) { $goodT = [double]$ThresholdsOverride.good }
        if ($null -ne $ThresholdsOverride.warn) { $warnT = [double]$ThresholdsOverride.warn }
    } elseif ($cfg -and $cfg.posture -and $cfg.posture.thresholds) {
        if ($null -ne $cfg.posture.thresholds.good) { $goodT = [double]$cfg.posture.thresholds.good }
        if ($null -ne $cfg.posture.thresholds.warn) { $warnT = [double]$cfg.posture.thresholds.warn }
    }

    $wA = 0.5; $wE = 0.5
    $wSrc = if ($WeightsOverride) { $WeightsOverride } elseif ($cfg -and $cfg.posture -and $cfg.posture.weights -and $cfg.posture.weights.$Domain) { $cfg.posture.weights.$Domain } else { $null }
    if ($wSrc) {
        $extKey = if ($Domain -eq 'm365') { 'microsoftSecureScore' } else { 'defenderForCloud' }
        $vA = if ($wSrc -is [hashtable]) { $wSrc['alsecuro'] } elseif ($wSrc.PSObject.Properties['alsecuro']) { $wSrc.alsecuro } else { $null }
        $vE = if ($wSrc -is [hashtable]) { $wSrc[$extKey] } elseif ($wSrc.PSObject.Properties[$extKey]) { $wSrc.$extKey } else { $null }
        if ($null -ne $vA) { $wA = [double]$vA }
        if ($null -ne $vE) { $wE = [double]$vE }
    }

    $valA = ConvertTo-AsoPercentScale -Value $AlsecuroScore
    $valE = ConvertTo-AsoPercentScale -Value $ExternalScore
    $hasA = ($null -ne $valA)
    $hasE = ($null -ne $valE)

    $labelA = if ($Domain -eq 'm365') { 'ALSecuro Score M365' } else { 'ALSecuro Score Cloud' }
    $keyA   = if ($Domain -eq 'm365') { 'm365Score' } else { 'azureScore' }
    $labelE = if ($Domain -eq 'm365') { 'Microsoft Secure Score' } else { 'Microsoft Defender for Cloud Secure Score' }
    $keyE   = if ($Domain -eq 'm365') { 'secureScore' } else { 'mdcSecureScore' }
    if (-not $ExternalMissingReason) {
        $ExternalMissingReason = if ($Domain -eq 'm365') { 'Microsoft Secure Score not available yet.' } else { 'Microsoft Defender for Cloud not applicable or no secure score reported.' }
    }

    $score = $null; $mode = 'none'; $note = ''; $appA = 0.0; $appE = 0.0
    if ($hasA -and $hasE) {
        $wSum = $wA + $wE
        if ($wSum -le 0) { $wA = 0.5; $wE = 0.5; $wSum = 1.0 }
        $appA = [math]::Round($wA / $wSum, 4); $appE = [math]::Round($wE / $wSum, 4)
        $score = [math]::Round(($valA * $appA) + ($valE * $appE), 1)
        $mode = 'combined'
        $note = "Combined from $labelA ($([int][math]::Round($appA * 100))%) and $labelE ($([int][math]::Round($appE * 100))%)."
    } elseif ($hasA) {
        $appA = 1.0; $score = $valA; $mode = 'single'
        $note = "Based on $labelA alone ($ExternalMissingReason)"
    } elseif ($hasE) {
        $appE = 1.0; $score = $valE; $mode = 'single'
        $note = "Based on $labelE alone ($AlsecuroMissingReason)"
    } else {
        $mode = 'none'
        $note = "No posture data available yet ($AlsecuroMissingReason)"
    }

    $status = if ($null -eq $score) { 'na' } elseif ($score -ge $goodT) { 'ok' } elseif ($score -ge $warnT) { 'warn' } else { 'bad' }
    $statusLabel = if ($null -eq $score) { 'No data' } elseif ($score -ge $goodT) { 'Good' } else { 'Needs attention' }

    [pscustomobject]@{
        Domain      = $Domain
        Score       = $score
        Status      = $status
        StatusLabel = $statusLabel
        Mode        = $mode
        Note        = $note
        Components  = @(
            [pscustomobject]@{ Key = $keyA; Label = $labelA; Value = $valA; ConfiguredWeight = $wA; AppliedWeight = $appA; Available = $hasA; Reason = $(if ($hasA) { '' } else { $AlsecuroMissingReason }) }
            [pscustomobject]@{ Key = $keyE; Label = $labelE; Value = $valE; ConfiguredWeight = $wE; AppliedWeight = $appE; Available = $hasE; Reason = $(if ($hasE) { '' } else { $ExternalMissingReason }) }
        )
    }
}

function Get-AsoMultiCustomerPostureSummary {
    <# Aggregates per-customer posture results across multiple customers: averages only customers that have data and records counts & component averages. #>
    param([object[]]$CustomerRows, [ValidateSet('m365', 'azure')][string]$Domain)
    $prop = if ($Domain -eq 'm365') { 'm365Posture' } else { 'azurePosture' }
    $rows = @($CustomerRows | Where-Object { $_ })
    $with = @($rows | Where-Object { $_.$prop -and $null -ne $_.$prop.Score })
    $score = if ($with.Count) { [math]::Round(($with | ForEach-Object { [double]$_.$prop.Score } | Measure-Object -Average).Average, 1) } else { $null }
    $compA = New-Object System.Collections.Generic.List[double]
    $compE = New-Object System.Collections.Generic.List[double]
    $singleOnly = 0; $noMdc = 0
    foreach ($r in $rows) {
        $p = $r.$prop; if (-not $p) { continue }
        if ($p.Mode -eq 'single') { $singleOnly++ }
        $cs = @($p.Components)
        if ($cs.Count -ge 1 -and $cs[0].Available -and $null -ne $cs[0].Value) { $compA.Add([double]$cs[0].Value) }
        if ($cs.Count -ge 2 -and $cs[1].Available -and $null -ne $cs[1].Value) { $compE.Add([double]$cs[1].Value) }
        elseif ($Domain -eq 'azure' -and $null -ne $p.Score) { $noMdc++ }
    }
    $avgA = if ($compA.Count) { [math]::Round(($compA | Measure-Object -Average).Average, 1) } else { $null }
    $avgE = if ($compE.Count) { [math]::Round(($compE | Measure-Object -Average).Average, 1) } else { $null }
    $cfg = Get-AsoDashboardConfig
    $goodT = if ($cfg -and $cfg.posture -and $cfg.posture.thresholds) { [double]$cfg.posture.thresholds.good } else { 70.0 }
    $warnT = if ($cfg -and $cfg.posture -and $cfg.posture.thresholds) { [double]$cfg.posture.thresholds.warn } else { 50.0 }
    $status = if ($null -eq $score) { 'na' } elseif ($score -ge $goodT) { 'ok' } elseif ($score -ge $warnT) { 'warn' } else { 'bad' }
    $statusLabel = if ($null -eq $score) { 'No data' } elseif ($score -ge $goodT) { 'Good' } else { 'Needs attention' }
    [pscustomobject]@{
        Domain          = $Domain
        Score           = $score
        Status          = $status
        StatusLabel     = $statusLabel
        IncludedCount   = $with.Count
        TotalCount      = $rows.Count
        AlsecuroAvg     = $avgA
        AlsecuroCount   = $compA.Count
        ExternalAvg     = $avgE
        ExternalCount   = $compE.Count
        SingleOnlyCount = $singleOnly
        NoMdcCount      = $noMdc
    }
}
