# Microsoft Secure Score: the tenant's own score exactly as the Microsoft Defender portal shows it (Graph security/secureScores), with the improvement actions behind it.

function Invoke-AsoSecureScoreAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'SecureScore' -Title 'Microsoft Secure Score' -Tenant $Tenant
    $ctx = @{ scores = @(); profiles = @() }
    Add-AsoSafe $res 'Secure Score' { $ctx.scores = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/security/secureScores?$top=30' -NoPaging) }
    Add-AsoSafe $res 'Secure Score actions' { $ctx.profiles = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/security/secureScoreControlProfiles') }
    if (-not $ctx.scores.Count) {
        $res.Notes.Add('No Microsoft Secure Score data returned for this tenant (needs a Defender / Microsoft 365 security licence and the SecurityEvents.Read.All permission).')
        # If the Secure Score fetch itself failed (transient / permission error), mark Failed so Save-AsoResult preserves the last good score instead of wiping it out.
        if ($res.PSObject.Properties['_Sections'] -and [int]$res._Sections.failed -gt 0) { $res.Status = 'Failed' }
        elseif ($res.Status -eq 'Completed') { $res.Status = 'Unavailable' }
        return $res
    }

    $sorted = @($ctx.scores | Sort-Object { [datetime]$_.createdDateTime } -Descending)
    $cur = $sorted[0]; $max = [double]$cur.maxScore; $score = [double]$cur.currentScore
    $pct = if ($max -gt 0) { ConvertTo-AsoPercentScale -Current $score -Max $max } else { $null }
    $old = @($sorted | Where-Object { ([datetime]$_.createdDateTime) -le ([datetime]$cur.createdDateTime).AddDays(-28) } | Select-Object -First 1)[0]
    $change = if ($old -and [double]$old.maxScore -gt 0) { [math]::Round($pct - (100 * [double]$old.currentScore / [double]$old.maxScore), 2) } else { $null }
    $cmp = @{}; foreach ($c in @($cur.averageComparativeScores)) { $cmp[[string]$c.basis] = [double]$c.averageScore }
    $pctOf = { param($v) if ($max -gt 0 -and $null -ne $v) { [math]::Round(100 * $v / $max, 1) } else { $null } }

    $res.Kpis.Add((New-AsoKpi 'percent' 'Microsoft Secure Score' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 70) { 'ok' } elseif ($pct -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'current' 'Points achieved' $score 'info'))
    $res.Kpis.Add((New-AsoKpi 'max' 'Points possible' $max 'info'))
    if ($null -ne $change) { $res.Kpis.Add((New-AsoKpi 'change28d' 'Change in the last 28 days (points %)' $change $(if ($change -lt 0) { 'warn' } else { 'info' }))) }
    foreach ($b in $cmp.Keys) { $res.Kpis.Add((New-AsoKpi ("avg$b") "Average, $b" (& $pctOf $cmp[$b]) 'info' '%')) }
    $res.Notes.Add("Score taken from Microsoft on $(([datetime]$cur.createdDateTime).ToString('yyyy-MM-dd')): $score of $max points = $pct % (the same figure as the Secure Score page in the Defender portal).")

    # improvement actions = control profiles joined with the points currently achieved
    $got = @{}; foreach ($c in @($cur.controlScores)) { $got[[string]$c.controlName] = $c }
    $rows = @($ctx.profiles | Where-Object { -not $_.deprecated } | ForEach-Object {
            $p = $_; $g = $got[[string]$p.id]; $gotPts = if ($g) { [double]$g.score } else { 0 }; $mx = [double]$p.maxScore; $gap = [math]::Round($mx - $gotPts, 2)
            $state = ''; $us = @($p.controlStateUpdates | Select-Object -Last 1)[0]; if ($us) { $state = [string]$us.state }
            [pscustomobject]@{ Action = [string]$p.title; Category = [string]$p.controlCategory; Service = [string]$p.service; Points = $gotPts; MaxPoints = $mx; Gap = $gap; Cost = [string]$p.implementationCost; UserImpact = [string]$p.userImpact; Tier = [string]$p.tier; State = $(if ($gap -le 0) { 'Done' } elseif ($state) { $state } else { 'To address' }); Rank = [int]$p.rank }
        } | Sort-Object @{e = { -$_.Gap } }, Rank)
    $open = @($rows | Where-Object { $_.Gap -gt 0 -and $_.State -notin 'Ignored', 'ThirdParty' })
    $res.Kpis.Add((New-AsoKpi 'openActions' 'Improvement actions still open' $open.Count $(if ($open.Count) { 'warn' } else { 'ok' })))
    if ($null -ne $pct -and $pct -lt 50) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title "Microsoft Secure Score is $pct %" -Detail ((@($open | Select-Object -First 5 -ExpandProperty Action)) -join '; ') -Count $open.Count -Recommendation 'Work through the improvement actions with the most points first (see the table).')) }
    elseif ($null -ne $pct -and $pct -lt 70) { $res.Findings.Add((New-AsoFinding -Severity Low -Title "Microsoft Secure Score is $pct %" -Detail ((@($open | Select-Object -First 5 -ExpandProperty Action)) -join '; ') -Count $open.Count -Recommendation 'Work through the improvement actions with the most points first.')) }
    $res.Tables.Add((New-AsoTable 'actions' 'Improvement actions (most points first)' @((New-AsoCol Action 'Action'), (New-AsoCol State 'Status' badge), (New-AsoCol Points 'Points' number), (New-AsoCol MaxPoints 'Max' number), (New-AsoCol Gap 'Points to gain' number), (New-AsoCol Category 'Category'), (New-AsoCol Service 'Product'), (New-AsoCol Cost 'Effort'), (New-AsoCol UserImpact 'User impact'), (New-AsoCol Tier 'Tier')) $rows))
    $trend = @($sorted | Select-Object -First 30 | Sort-Object { [datetime]$_.createdDateTime } | ForEach-Object { [pscustomobject]@{ Date = ([datetime]$_.createdDateTime).ToString('yyyy-MM-dd'); Points = [double]$_.currentScore; Max = [double]$_.maxScore; Percent = $(if ([double]$_.maxScore -gt 0) { [math]::Round(100 * [double]$_.currentScore / [double]$_.maxScore, 2) } else { $null }) } })
    $res.Tables.Add((New-AsoTable 'trend' 'Score history' @((New-AsoCol Date 'Date' date), (New-AsoCol Percent 'Score %' number), (New-AsoCol Points 'Points' number), (New-AsoCol Max 'Max points' number)) $trend))
    $res
}
