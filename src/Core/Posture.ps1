# Combined Security Posture Score calculation + dashboard configuration loader.
# All weights, thresholds and plain-language info texts live in config/dashboard-cards.json so they can be adjusted without code changes.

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

function Get-AsoHealthScoreFromFindings {
    <#
      Computes the ALSecuro health score (0-100) from a set of findings:
      100 minus the weighted sum of findings (default: Critical 8, High 3, Medium 1, Low 0.25, Info 0), floored at 0.
    #>
    param([object[]]$Findings, $Penalties = $null)
    if (-not $Penalties) {
        $cfg = Get-AsoDashboardConfig
        $Penalties = if ($cfg -and $cfg.posture -and $cfg.posture.findingPenalties) { $cfg.posture.findingPenalties } else { $null }
    }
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
    [int][math]::Max(0, [math]::Round(100.0 - $pen, 0))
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

    $hasA = ($null -ne $AlsecuroScore -and [string]$AlsecuroScore -ne '')
    $hasE = ($null -ne $ExternalScore -and [string]$ExternalScore -ne '')
    $valA = if ($hasA) { [math]::Round([math]::Max(0.0, [math]::Min(100.0, [double]$AlsecuroScore)), 1) } else { $null }
    $valE = if ($hasE) { [math]::Round([math]::Max(0.0, [math]::Min(100.0, [double]$ExternalScore)), 1) } else { $null }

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
    <# Aggregates per-customer posture results across multiple customers: averages only customers that have data and records counts. #>
    param([object[]]$CustomerRows, [ValidateSet('m365', 'azure')][string]$Domain)
    $prop = if ($Domain -eq 'm365') { 'm365Posture' } else { 'azurePosture' }
    $rows = @($CustomerRows | Where-Object { $_ })
    $with = @($rows | Where-Object { $_.$prop -and $null -ne $_.$prop.Score })
    $score = if ($with.Count) { [math]::Round(($with | ForEach-Object { [double]$_.$prop.Score } | Measure-Object -Average).Average, 1) } else { $null }
    $cfg = Get-AsoDashboardConfig
    $goodT = if ($cfg -and $cfg.posture -and $cfg.posture.thresholds) { [double]$cfg.posture.thresholds.good } else { 70.0 }
    $warnT = if ($cfg -and $cfg.posture -and $cfg.posture.thresholds) { [double]$cfg.posture.thresholds.warn } else { 50.0 }
    $status = if ($null -eq $score) { 'na' } elseif ($score -ge $goodT) { 'ok' } elseif ($score -ge $warnT) { 'warn' } else { 'bad' }
    $statusLabel = if ($null -eq $score) { 'No data' } elseif ($score -ge $goodT) { 'Good' } else { 'Needs attention' }
    [pscustomobject]@{
        Domain        = $Domain
        Score         = $score
        Status        = $status
        StatusLabel   = $statusLabel
        IncludedCount = $with.Count
        TotalCount    = $rows.Count
    }
}
