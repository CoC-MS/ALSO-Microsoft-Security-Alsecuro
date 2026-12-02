#Requires -Version 5.1

function ConvertTo-SafeHtml {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }
    return ([System.Net.WebUtility]::HtmlEncode($Text) -replace "'", '&#39;')
}

function Get-StatusBadgeClass {
    [CmdletBinding()]
    param(
        [string]$Status
    )

    switch ($Status) {
        'Compliant'                     { return 'badge-ok' }
        'RemediatedVerified'            { return 'badge-ok' }
        'Remediated'                    { return 'badge-ok' }
        'RemediatedPendingVerification' { return 'badge-info' }
        'WhatIf'                        { return 'badge-info' }
        'RiskAccepted'                  { return 'badge-accept' }
        'FalsePositive'                 { return 'badge-fp' }
        'ManualActionRequired'          { return 'badge-warn' }
        'Manual'                        { return 'badge-warn' }
        'NotApplicable'                 { return 'badge-na' }
        'Unreviewed'                    { return 'badge-na' }
        default                         { return 'badge-fail' }
    }
}

function Export-BaselineHtmlReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Results,
        [Parameter(Mandatory)]$Summary,
        [Parameter(Mandatory)]$Metadata,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateSet('Audit', 'Review')][string]$ReportMode = 'Audit',
        $Drift = $null,
        $WaiversApplied = $null,
        [AllowNull()][object[]]$DefenderInsights = $null
    )

    $arr = @($Results)
    $getStatus = {
        param($x)
        if ($x.PSObject.Properties['NewStatus'] -and -not [string]::IsNullOrWhiteSpace([string]$x.NewStatus)) {
            return [string]$x.NewStatus
        }
        return [string]$x.Status
    }

    # Build Per-Subscription table rows
    $subRowsHtml = New-Object System.Text.StringBuilder
    foreach ($s in @($Summary.BySubscription)) {
        $rawCol = if ($s.RawComplianceScore -ge 80) { '#107c10' } elseif ($s.RawComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
        $effCol = if ($s.EffectiveComplianceScore -ge 80) { '#107c10' } elseif ($s.EffectiveComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
        [void]$subRowsHtml.AppendLine("<tr>")
        [void]$subRowsHtml.AppendLine("  <td><strong>$(ConvertTo-SafeHtml $s.SubscriptionName)</strong><div class='sub mono'>$(ConvertTo-SafeHtml $s.SubscriptionId)</div></td>")
        [void]$subRowsHtml.AppendLine("  <td class='num ok'>$($s.Compliant)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num ok'>$($s.Remediated)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num accept'>$($s.RiskAccepted + $s.FalsePositive)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num fail'>$($s.NonCompliant)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num muted'>$($s.NotApplicable)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num warn'>$($s.Manual) / $($s.Errors)</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num' style='color:$rawCol;font-weight:700'>$($s.RawComplianceScore)%</td>")
        [void]$subRowsHtml.AppendLine("  <td class='num' style='color:$effCol;font-weight:700'>$($s.EffectiveComplianceScore)%</td>")
        [void]$subRowsHtml.AppendLine("</tr>")
    }

    # Build Per-Area table rows
    $areaRowsHtml = New-Object System.Text.StringBuilder
    foreach ($a in @($Summary.ByArea)) {
        $barColor = if ($a.EffectiveComplianceScore -ge 80) { '#107c10' } elseif ($a.EffectiveComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
        [void]$areaRowsHtml.AppendLine("<tr>")
        [void]$areaRowsHtml.AppendLine("  <td><strong>$(ConvertTo-SafeHtml $a.Area)</strong></td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num ok'>$($a.Compliant + $a.Remediated)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num accept'>$($a.RiskAccepted + $a.FalsePositive)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num fail'>$($a.NonCompliant)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num muted'>$($a.NotApplicable)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num warn'>$($a.Manual) / $($a.Errors)</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='num'>$($a.RawComplianceScore)%</td>")
        [void]$areaRowsHtml.AppendLine("  <td class='bar-cell'><div class='bar-wrap'><div class='bar-fill' style='width:$($a.EffectiveComplianceScore)%;background:$barColor'></div></div><span class='bar-lbl'>$($a.EffectiveComplianceScore)%</span></td>")
        [void]$areaRowsHtml.AppendLine("</tr>")
    }

    # Build Severity breakdown rows
    $sevRowsHtml = New-Object System.Text.StringBuilder
    foreach ($sv in @($Summary.BySeverity)) {
        $sCls = switch ($sv.Severity) { 'High' { 'sev-high' } 'Medium' { 'sev-med' } default { 'sev-low' } }
        [void]$sevRowsHtml.AppendLine("<tr><td><span class='sev $sCls'>$(ConvertTo-SafeHtml $sv.Severity)</span></td><td class='num'>$($sv.Total)</td><td class='num ok'>$($sv.Compliant)</td><td class='num accept'>$($sv.Waived)</td><td class='num fail'>$($sv.NonCompliant)</td></tr>")
    }

    # Optional Drift section
    $driftSectionHtml = ''
    if ($null -ne $Drift) {
        $dc = $Drift.SummaryCounts
        $deltaRows = New-Object System.Text.StringBuilder
        if (@($Drift.Deltas).Count -eq 0) {
            [void]$deltaRows.AppendLine("<tr><td colspan='6' class='muted'>No drift detected compared to previous baseline report.</td></tr>")
        } else {
            foreach ($d in @($Drift.Deltas)) {
                $dCls = switch ($d.DriftState) {
                    'Fixed'                   { 'badge-ok' }
                    'NewlyDiscoveredResource' { 'badge-info' }
                    'RemovedResource'         { 'badge-na' }
                    default                   { 'badge-fail' }
                }
                [void]$deltaRows.AppendLine("<tr>")
                [void]$deltaRows.AppendLine("  <td><span class='badge $dCls'>$(ConvertTo-SafeHtml $d.DriftState)</span></td>")
                [void]$deltaRows.AppendLine("  <td class='mono'>$(ConvertTo-SafeHtml $d.ControlId)</td>")
                [void]$deltaRows.AppendLine("  <td>$(ConvertTo-SafeHtml $d.ResourceName)</td>")
                [void]$deltaRows.AppendLine("  <td class='small muted'>$(ConvertTo-SafeHtml $d.PreviousStatus)</td>")
                [void]$deltaRows.AppendLine("  <td class='small'><strong>$(ConvertTo-SafeHtml $d.CurrentStatus)</strong></td>")
                [void]$deltaRows.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $d.Details)</td>")
                [void]$deltaRows.AppendLine("</tr>")
            }
        }
        $driftSectionHtml = @"
  <section class="card">
    <h2>Baseline Drift Summary</h2>
    <p class="desc">Comparison against previous report: <strong>$(ConvertTo-SafeHtml $Metadata.PreviousReportFile)</strong></p>
    <div class="mini-grid">
      <div class="mini fail">Regressed: <strong>$($dc.Regressed)</strong></div>
      <div class="mini fail">New Non-Compliant: <strong>$($dc.NewNonCompliant)</strong></div>
      <div class="mini warn">Expired Waivers: <strong>$($dc.ExpiredWaiver)</strong></div>
      <div class="mini ok">Fixed: <strong>$($dc.Fixed)</strong></div>
      <div class="mini info">New Resources: <strong>$($dc.NewlyDiscoveredResource)</strong></div>
      <div class="mini muted">Removed: <strong>$($dc.RemovedResource)</strong></div>
    </div>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Drift State</th><th>Control</th><th>Resource</th><th>Previous</th><th>Current</th><th>Details</th></tr></thead>
        <tbody>$($deltaRows.ToString())</tbody>
      </table>
    </div>
  </section>
"@
    }

    # Review-mode specialized executive tables (Remediated / Manual Action / Risk Accepted & FP)
    $reviewSectionsHtml = ''
    if ($ReportMode -eq 'Review') {
        $remItems = @($arr | Where-Object { (& $getStatus $_) -in @('RemediatedVerified', 'RemediatedPendingVerification', 'Remediated', 'WhatIf') })
        $manItems = @($arr | Where-Object { (& $getStatus $_) -eq 'ManualActionRequired' })
        $accItems = @($arr | Where-Object { (& $getStatus $_) -in @('RiskAccepted', 'FalsePositive') })

        $remSb = New-Object System.Text.StringBuilder
        if ($remItems.Count -eq 0) {
            [void]$remSb.AppendLine("<tr><td colspan='6' class='muted'>No parameters were remediated in this session.</td></tr>")
        } else {
            foreach ($r in $remItems) {
                $st = & $getStatus $r
                $cls = Get-StatusBadgeClass -Status $st
                $act = if ($r.PSObject.Properties['ActionTaken']) { [string]$r.ActionTaken } else { '' }
                $det = if ($r.PSObject.Properties['Details']) { [string]$r.Details } else { '' }
                $prev = if ($r.PSObject.Properties['PreviousValue']) { [string]$r.PreviousValue } else { [string]$r.CurrentValue }
                [void]$remSb.AppendLine("<tr><td class='mono'>$(ConvertTo-SafeHtml $r.ControlId)</td><td><strong>$(ConvertTo-SafeHtml $r.ResourceName)</strong><div class='sub'>$(ConvertTo-SafeHtml $r.SubscriptionName) &bull; $(ConvertTo-SafeHtml $r.ResourceGroup)</div></td><td><span class='badge $cls'>$(ConvertTo-SafeHtml $st)</span></td><td class='small'>$(ConvertTo-SafeHtml $act)</td><td class='small'>$(ConvertTo-SafeHtml $prev)</td><td class='small'>$(ConvertTo-SafeHtml $det)</td></tr>")
            }
        }

        $manSb = New-Object System.Text.StringBuilder
        if ($manItems.Count -eq 0) {
            [void]$manSb.AppendLine("<tr><td colspan='5' class='muted'>No controls currently pending manual action.</td></tr>")
        } else {
            foreach ($r in $manItems) {
                $prev = if ($r.PSObject.Properties['PreviousValue']) { [string]$r.PreviousValue } else { [string]$r.CurrentValue }
                [void]$manSb.AppendLine("<tr><td class='mono'>$(ConvertTo-SafeHtml $r.ControlId)</td><td><strong>$(ConvertTo-SafeHtml $r.ResourceName)</strong><div class='sub'>$(ConvertTo-SafeHtml $r.SubscriptionName) &bull; $(ConvertTo-SafeHtml $r.Area)</div></td><td class='small'>$(ConvertTo-SafeHtml $prev)</td><td class='small'>$(ConvertTo-SafeHtml $r.ExpectedValue)</td><td class='small'>$(ConvertTo-SafeHtml $r.RemediationHint)</td></tr>")
            }
        }

        $accSb = New-Object System.Text.StringBuilder
        if ($accItems.Count -eq 0) {
            [void]$accSb.AppendLine("<tr><td colspan='7' class='muted'>No controls marked as Risk Accepted or False Positive.</td></tr>")
        } else {
            foreach ($r in $accItems) {
                $st = & $getStatus $r
                $cls = Get-StatusBadgeClass -Status $st
                $just = if ($r.PSObject.Properties['Justification'] -and $r.Justification) { [string]$r.Justification } elseif ($r.PSObject.Properties['WaiverJustification']) { [string]$r.WaiverJustification } else { '' }
                $exp  = if ($r.PSObject.Properties['WaiverExpiresUtc']) { [string]$r.WaiverExpiresUtc } else { '' }
                $tkt  = if ($r.PSObject.Properties['WaiverTicketRef']) { [string]$r.WaiverTicketRef } else { '' }
                $who  = if ($r.PSObject.Properties['ReviewedBy'] -and $r.ReviewedBy) { [string]$r.ReviewedBy } elseif ($r.PSObject.Properties['WaiverApprovedBy']) { [string]$r.WaiverApprovedBy } else { '' }
                $prev = if ($r.PSObject.Properties['PreviousValue']) { [string]$r.PreviousValue } else { [string]$r.CurrentValue }
                [void]$accSb.AppendLine("<tr><td class='mono'>$(ConvertTo-SafeHtml $r.ControlId)</td><td><strong>$(ConvertTo-SafeHtml $r.ResourceName)</strong><div class='sub'>$(ConvertTo-SafeHtml $r.SubscriptionName)</div></td><td><span class='badge $cls'>$(ConvertTo-SafeHtml $st)</span></td><td class='small'>$(ConvertTo-SafeHtml $prev)</td><td class='small'>$(ConvertTo-SafeHtml $just)</td><td class='small mono'>$(ConvertTo-SafeHtml $tkt)</td><td class='small'>$(ConvertTo-SafeHtml $who)<div class='sub'>Expires: $(ConvertTo-SafeHtml $exp)</div></td></tr>")
            }
        }

        $snapNote = if ($Metadata.PSObject.Properties['SnapshotFile'] -and $Metadata.SnapshotFile) {
            " Pre-change rollback snapshot: <code>$(ConvertTo-SafeHtml $Metadata.SnapshotFile)</code>"
        } else { '' }

        $reviewSectionsHtml = @"
  <section class="card">
    <h2>Remediated Parameters ($($remItems.Count))</h2>
    <p class="desc">Settings approved interactively and reconfigured via ARM REST APIs.$snapNote</p>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Control</th><th>Resource</th><th>Verification Status</th><th>Action Applied</th><th>Prior Value</th><th>Details</th></tr></thead>
        <tbody>$($remSb.ToString())</tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>Manual Action Required ($($manItems.Count))</h2>
    <p class="desc">Non-compliant checks that cannot be safely auto-remediated and require manual engineering action.</p>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Control</th><th>Resource</th><th>Observed State</th><th>Expected State</th><th>Manual Guidance</th></tr></thead>
        <tbody>$($manSb.ToString())</tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>Reviewed &mdash; Risk Accepted &amp; False Positives ($($accItems.Count))</h2>
    <p class="desc">Non-compliant checks formally reviewed and accepted with expiry-enforced waivers.</p>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Control</th><th>Resource</th><th>Decision</th><th>Observed State</th><th>Justification</th><th>Ticket</th><th>Reviewer / Expiry</th></tr></thead>
        <tbody>$($accSb.ToString())</tbody>
      </table>
    </div>
  </section>
"@
    }

    # Build Technical Deep-Dive filter options & table rows
    $subFilterOpts  = New-Object System.Text.StringBuilder
    foreach ($sn in @($arr | Select-Object -ExpandProperty SubscriptionName -Unique | Sort-Object)) {
        [void]$subFilterOpts.AppendLine("<option value='$(ConvertTo-SafeHtml $sn)'>$(ConvertTo-SafeHtml $sn)</option>")
    }
    $areaFilterOpts = New-Object System.Text.StringBuilder
    foreach ($an in @($arr | Select-Object -ExpandProperty Area -Unique | Sort-Object)) {
        [void]$areaFilterOpts.AppendLine("<option value='$(ConvertTo-SafeHtml $an)'>$(ConvertTo-SafeHtml $an)</option>")
    }
    $apiFilterOpts  = New-Object System.Text.StringBuilder
    foreach ($ap in @($arr | Where-Object { $_.PSObject.Properties['ApiSurface'] -and $_.ApiSurface } | Select-Object -ExpandProperty ApiSurface -Unique | Sort-Object)) {
        [void]$apiFilterOpts.AppendLine("<option value='$(ConvertTo-SafeHtml $ap)'>$(ConvertTo-SafeHtml $ap)</option>")
    }

    $techRowsHtml = New-Object System.Text.StringBuilder
    foreach ($r in $arr) {
        $st = & $getStatus $r
        $stCls = Get-StatusBadgeClass -Status $st
        $sevCls = switch ($r.Severity) { 'High' { 'sev-high' } 'Medium' { 'sev-med' } default { 'sev-low' } }
        $apiSurf = if ($r.PSObject.Properties['ApiSurface']) { [string]$r.ApiSurface } else { 'ARM' }
        $impact  = if ($r.PSObject.Properties['ImpactLevel']) { [string]$r.ImpactLevel } else { 'Moderate' }
        $obsVal  = if ($r.PSObject.Properties['PreviousValue'] -and $ReportMode -eq 'Review') { [string]$r.PreviousValue } else { [string]$r.CurrentValue }
        $waiverNote = ''
        if ($r.PSObject.Properties['WaiverStatus'] -and $r.WaiverStatus -ne 'None' -and -not [string]::IsNullOrWhiteSpace([string]$r.WaiverStatus)) {
            $wj = if ($r.PSObject.Properties['WaiverJustification']) { [string]$r.WaiverJustification } else { '' }
            $we = if ($r.PSObject.Properties['WaiverExpiresUtc']) { [string]$r.WaiverExpiresUtc } else { '' }
            $waiverNote = "Waiver ($($r.WaiverStatus), exp $we): $wj"
        } elseif ($r.PSObject.Properties['Justification'] -and -not [string]::IsNullOrWhiteSpace([string]$r.Justification)) {
            $waiverNote = "Justification: $($r.Justification)"
        }
        $actionNote = if ($r.PSObject.Properties['ActionTaken'] -and $r.ActionTaken) { [string]$r.ActionTaken } elseif ($r.AutoRemediable) { "Auto ($impact)" } else { "Manual ($impact)" }
        $detailNote = if ($r.PSObject.Properties['Details'] -and $r.Details) { [string]$r.Details } else { [string]$r.RemediationHint }
        $driftBadge = ''
        if ($r.PSObject.Properties['DriftState'] -and $r.DriftState -notin @('', 'Baseline', 'Unchanged')) {
            $driftBadge = "<div class='sub'>Drift: <strong>$(ConvertTo-SafeHtml $r.DriftState)</strong></div>"
        }

        [void]$techRowsHtml.AppendLine("<tr data-status='$(ConvertTo-SafeHtml $st)' data-sub='$(ConvertTo-SafeHtml $r.SubscriptionName)' data-area='$(ConvertTo-SafeHtml $r.Area)' data-sev='$(ConvertTo-SafeHtml $r.Severity)' data-api='$(ConvertTo-SafeHtml $apiSurf)'>")
        [void]$techRowsHtml.AppendLine("  <td class='mono'>$(ConvertTo-SafeHtml $r.ControlId)<div class='sub'>$(ConvertTo-SafeHtml $apiSurf)</div></td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $r.SubscriptionName)</td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $r.Area)</td>")
        [void]$techRowsHtml.AppendLine("  <td><span class='sev $sevCls'>$(ConvertTo-SafeHtml $r.Severity)</span></td>")
        [void]$techRowsHtml.AppendLine("  <td><strong>$(ConvertTo-SafeHtml $r.ResourceName)</strong><div class='sub'>$(ConvertTo-SafeHtml $r.ControlName)</div><div class='sub'>RG: $(ConvertTo-SafeHtml $r.ResourceGroup) &bull; $(ConvertTo-SafeHtml $r.ResourceType)</div></td>")
        [void]$techRowsHtml.AppendLine("  <td><span class='badge $stCls'>$(ConvertTo-SafeHtml $st)</span>$driftBadge</td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $obsVal)</td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'>$(ConvertTo-SafeHtml $r.ExpectedValue)</td>")
        [void]$techRowsHtml.AppendLine("  <td class='small'><span class='rem-tag'>$(ConvertTo-SafeHtml $actionNote)</span><div class='sub'>$(ConvertTo-SafeHtml $detailNote)</div>$(if ($waiverNote) { "<div class='sub accept'>$(ConvertTo-SafeHtml $waiverNote)</div>" })</td>")
        [void]$techRowsHtml.AppendLine("</tr>")
    }

    $mdcTabButtonHtml = ''
    $mdcPanelHtml = ''
    if ($null -ne $DefenderInsights -and @($DefenderInsights).Count -gt 0) {
        $mdcTabButtonHtml = '<button class="tab-btn" data-tab="mdcTab">Defender for Cloud</button>'
        $mdcSb = New-Object System.Text.StringBuilder
        foreach ($di in @($DefenderInsights)) {
            $subHdr = "<h2>$(ConvertTo-SafeHtml $di.SubscriptionName) <span class='sub mono'>$(ConvertTo-SafeHtml $di.SubscriptionId)</span></h2>"
            if ($di.Status -eq 'NotApplicable') {
                [void]$mdcSb.AppendLine("<section class='card'>$subHdr<p><span class='badge badge-na'>Not Applicable</span> &nbsp; Microsoft Defender for Cloud is not enabled for this subscription (no Defender plans, secure score, recommendations or alerts).</p></section>")
                continue
            }
            if ($di.Status -eq 'Error') {
                [void]$mdcSb.AppendLine("<section class='card'>$subHdr<p><span class='badge badge-fail'>Error</span> &nbsp; $(ConvertTo-SafeHtml $di.StatusDetail)</p></section>")
                continue
            }

            $ss = $di.SecureScore
            if ($ss.Available) {
                $ssCol = if ($ss.Percentage -ge 80) { '#107c10' } elseif ($ss.Percentage -ge 50) { '#ca5010' } else { '#a4262c' }
                $ssKpi = "<div class='kpi'><div class='lbl'>Secure Score</div><div class='val' style='color:$ssCol'>$($ss.Percentage)%</div><div class='sub'>$($ss.Current) of $($ss.Max) points</div></div>"
            } else {
                $ssKpi = "<div class='kpi'><div class='lbl'>Secure Score</div><div class='val muted'>Not Applicable</div><div class='sub'>No secure score available</div></div>"
            }
            $rs = $di.RecommendationSummary
            $als = $di.AlertSummary
            $recKpi = if ($rs) { "<div class='kpi'><div class='lbl'>Open Recommendations</div><div class='val fail'>$($rs.Unhealthy)</div><div class='sub'>$($rs.High) High &bull; $($rs.Medium) Medium &bull; $($rs.Low) Low &bull; $($rs.UnhealthyResources) resources</div></div>" } else { "<div class='kpi'><div class='lbl'>Open Recommendations</div><div class='val muted'>n/a</div></div>" }
            $alKpi = if ($als) { "<div class='kpi'><div class='lbl'>Security Alerts ($($als.LookbackDays) days)</div><div class='val fail'>$($als.Total)</div><div class='sub'>$($als.Active) Active &bull; $($als.High) High &bull; $($als.Medium) Medium &bull; $($als.Low) Low</div></div>" } else { "<div class='kpi'><div class='lbl'>Security Alerts</div><div class='val muted'>n/a</div></div>" }
            $plansTxt = if (@($di.EnabledPlans).Count -gt 0) { (@($di.EnabledPlans) -join ', ') } else { 'None (free tier)' }

            [void]$mdcSb.AppendLine("<section class='card'>$subHdr<p class='desc'>Defender plans on Standard tier: $(ConvertTo-SafeHtml $plansTxt)</p>")
            if ($di.StatusDetail) { [void]$mdcSb.AppendLine("<p class='small warn'>$(ConvertTo-SafeHtml $di.StatusDetail)</p>") }
            [void]$mdcSb.AppendLine("<div class='kpi-grid'>$ssKpi$recKpi$alKpi</div>")

            # Secure score controls
            [void]$mdcSb.AppendLine("<h3>Secure Score by Control</h3>")
            if (@($di.SecureScoreControls).Count -eq 0) {
                [void]$mdcSb.AppendLine("<p class='muted small'>Not Applicable - no secure score control data.</p>")
            } else {
                [void]$mdcSb.AppendLine("<div class='table-scroll'><table><thead><tr><th>Control</th><th class='num'>Score</th><th class='num'>Max</th><th class='num'>Potential +</th><th class='num'>Unhealthy</th><th class='num'>Healthy</th></tr></thead><tbody>")
                foreach ($c in @($di.SecureScoreControls)) {
                    [void]$mdcSb.AppendLine("<tr><td>$(ConvertTo-SafeHtml $c.Control)</td><td class='num'>$($c.CurrentScore)</td><td class='num'>$($c.MaxScore)</td><td class='num warn'>$($c.PotentialIncrease)</td><td class='num fail'>$($c.UnhealthyResources)</td><td class='num ok'>$($c.HealthyResources)</td></tr>")
                }
                [void]$mdcSb.AppendLine("</tbody></table></div>")
            }

            # Recommendations
            [void]$mdcSb.AppendLine("<h3>Recommendations (unhealthy)</h3>")
            if (@($di.Recommendations).Count -eq 0) {
                $recMsg = if ($rs -and $rs.Definitions -gt 0) { 'No open recommendations - all assessed resources are healthy.' } else { 'Not Applicable - no Defender for Cloud assessments found.' }
                [void]$mdcSb.AppendLine("<p class='muted small'>$recMsg</p>")
            } else {
                [void]$mdcSb.AppendLine("<div class='table-scroll'><table><thead><tr><th>Severity</th><th>Recommendation</th><th class='num'>Unhealthy</th><th class='num'>Healthy</th><th>Affected resources (sample)</th></tr></thead><tbody>")
                foreach ($rec in @($di.Recommendations)) {
                    $sCls = switch ($rec.Severity) { 'High' { 'sev-high' } 'Medium' { 'sev-med' } default { 'sev-low' } }
                    $names = (@($rec.AffectedResources | Select-Object -First 5 | ForEach-Object { ([string]$_ -split '/')[-1] }) -join ', ')
                    if ($rec.UnhealthyResources -gt 5) { $names += " (+$($rec.UnhealthyResources - 5) more)" }
                    [void]$mdcSb.AppendLine("<tr><td><span class='sev $sCls'>$(ConvertTo-SafeHtml $rec.Severity)</span></td><td>$(ConvertTo-SafeHtml $rec.Recommendation)<div class='sub mono'>$(ConvertTo-SafeHtml $rec.RecommendationId)</div></td><td class='num fail'>$($rec.UnhealthyResources)</td><td class='num ok'>$($rec.HealthyResources)</td><td class='small'>$(ConvertTo-SafeHtml $names)</td></tr>")
                }
                [void]$mdcSb.AppendLine("</tbody></table></div>")
            }

            # Alerts
            [void]$mdcSb.AppendLine("<h3>Security Alerts (last $($di.AlertSummary.LookbackDays) days)</h3>")
            if (@($di.Alerts).Count -eq 0) {
                [void]$mdcSb.AppendLine("<p class='muted small'>No security alerts in the lookback window.</p>")
            } else {
                [void]$mdcSb.AppendLine("<div class='table-scroll'><table><thead><tr><th>Severity</th><th>Alert</th><th>Status</th><th>Generated (UTC)</th><th>Affected entity</th><th>Product</th></tr></thead><tbody>")
                foreach ($al in @($di.Alerts)) {
                    $sCls = switch ($al.Severity) { 'High' { 'sev-high' } 'Medium' { 'sev-med' } default { 'sev-low' } }
                    $stCls2 = if ($al.Status -ieq 'Active') { 'badge-fail' } else { 'badge-na' }
                    [void]$mdcSb.AppendLine("<tr><td><span class='sev $sCls'>$(ConvertTo-SafeHtml $al.Severity)</span></td><td>$(ConvertTo-SafeHtml $al.Alert)<div class='sub'>$(ConvertTo-SafeHtml $al.Intent)</div></td><td><span class='badge $stCls2'>$(ConvertTo-SafeHtml $al.Status)</span></td><td class='small'>$(ConvertTo-SafeHtml $al.TimeGeneratedUtc)</td><td class='small'>$(ConvertTo-SafeHtml $al.CompromisedEntity)</td><td class='small'>$(ConvertTo-SafeHtml $al.Product)</td></tr>")
                }
                [void]$mdcSb.AppendLine("</tbody></table></div>")
            }
            [void]$mdcSb.AppendLine("</section>")
        }
        $mdcPanelHtml = @"
  <div id="mdcTab" class="tab-panel">
    <div class="formula-box">Microsoft Defender for Cloud data is informational and read-only. It is <strong>not</strong> included in the compliance scores above.</div>
    $($mdcSb.ToString())
  </div>
"@
    }

    $titleText = if ($ReportMode -eq 'Review') { "$($Metadata.ProfileName) (v$($Metadata.ProfileVersion))" } else { "$($Metadata.BaselineName) (v$($Metadata.BaselineVersion))" }
    $modeLabel = if ($ReportMode -eq 'Review') {
        if ($Metadata.PSObject.Properties['WhatIfMode'] -and $Metadata.WhatIfMode) { 'REVIEW DRY-RUN (-WhatIf)' } else { 'INTERACTIVE REMEDIATION &amp; RISK REVIEW' }
    } else {
        'CUSTOM BASELINE AUDIT (v2.0)'
    }
    $headerAccent = if ($ReportMode -eq 'Review' -and -not ($Metadata.PSObject.Properties['WhatIfMode'] -and $Metadata.WhatIfMode)) { '#107c10' } else { '#0078d4' }
    $rawColor = if ($Summary.RawComplianceScore -ge 80) { '#107c10' } elseif ($Summary.RawComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
    $effColor = if ($Summary.EffectiveComplianceScore -ge 80) { '#107c10' } elseif ($Summary.EffectiveComplianceScore -ge 50) { '#ca5010' } else { '#a4262c' }
    $remediatedTotal = $Summary.RemediatedVerified + $Summary.RemediatedPendingVerification + $Summary.WhatIfPlanned
    $failingTotal = $Summary.NonCompliant + $Summary.ManualActionRequired + $Summary.RemediationVerificationFailed + $Summary.Failed
    $waivedTotal = $Summary.RiskAccepted + $Summary.FalsePositive
    $nonScoredTotal = $Summary.NotApplicable + $Summary.Manual + $Summary.Errors + $Summary.Unreviewed

    $waiverBanner = ''
    if ($null -ne $WaiversApplied) {
        $waiverBanner = " &nbsp;|&nbsp; Waivers: $($WaiversApplied.ActiveApplied) active, $($WaiversApplied.ExpiredFound) expired"
    }

    $generatedStamp = if ($Metadata.PSObject.Properties['GeneratedUtc']) { [string]$Metadata.GeneratedUtc } else { [string]$Metadata.ExecutedUtc }
    $subCount = @($Summary.BySubscription).Count
    $scopeText = if ($subCount -gt 1) { "$subCount subscriptions" } elseif ($subCount -eq 1) { "$($Summary.BySubscription[0].SubscriptionName) ($($Summary.BySubscription[0].SubscriptionId))" } else { 'N/A' }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>$(ConvertTo-SafeHtml $titleText)</title>
<style>
  :root { --navy:#0f2b5b; --blue:#0078d4; --bg:#f5f7fa; --card:#ffffff; --border:#d8dee6; --text:#242424; --muted:#5f6368; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:'Segoe UI',system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); font-size:13px; line-height:1.45; }
  header { background:var(--navy); color:#fff; padding:18px 26px; border-bottom:4px solid $headerAccent; }
  header h1 { margin:0 0 4px 0; font-size:20px; font-weight:600; }
  header .mode { display:inline-block; background:$headerAccent; color:#fff; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:700; margin-left:8px; vertical-align:middle; }
  header .meta { color:#d2e3f8; font-size:12px; margin-top:4px; }
  .tabs { background:#fff; border-bottom:1px solid var(--border); padding:0 26px; display:flex; gap:4px; }
  .tab-btn { border:none; background:none; padding:12px 18px; font-size:13px; font-weight:600; color:var(--muted); cursor:pointer; border-bottom:3px solid transparent; }
  .tab-btn.active { color:var(--navy); border-bottom-color:var(--blue); }
  main { max-width:1520px; margin:18px auto; padding:0 20px 44px; }
  .tab-panel { display:none; }
  .tab-panel.active { display:block; }
  .kpi-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(165px,1fr)); gap:12px; margin-bottom:16px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:6px; padding:14px 16px; }
  .kpi .lbl { font-size:11px; text-transform:uppercase; letter-spacing:.4px; color:var(--muted); }
  .kpi .val { font-size:24px; font-weight:700; margin-top:4px; }
  .kpi .sub { font-size:11px; color:var(--muted); margin-top:3px; }
  .formula-box { background:#eef4fb; border:1px solid #c7dcf5; border-radius:6px; padding:10px 14px; margin-bottom:16px; font-size:12px; color:#0f2b5b; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:6px; padding:16px 18px; margin-bottom:16px; }
  .card h2 { margin:0 0 8px 0; font-size:15px; color:var(--navy); }
  .card p.desc { margin:0 0 12px 0; color:var(--muted); font-size:12px; }
  .two-col { display:grid; grid-template-columns:2fr 1fr; gap:16px; }
  @media (max-width: 960px) { .two-col { grid-template-columns:1fr; } }
  .mini-grid { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; }
  .mini { padding:5px 10px; border-radius:4px; border:1px solid var(--border); background:#fafbfd; font-size:12px; }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid #e8ecf1; vertical-align:top; }
  th { background:#f0f4f9; color:var(--navy); font-weight:600; font-size:12px; position:sticky; top:0; }
  tr:hover td { background:#fafcff; }
  .num { text-align:right; font-variant-numeric:tabular-nums; }
  .ok { color:#107c10; } .fail { color:#a4262c; } .warn { color:#9d5d00; } .info { color:#0078d4; } .accept { color:#5c2d91; } .muted { color:var(--muted); }
  .mono { font-family:Consolas,monospace; font-weight:600; color:var(--navy); white-space:nowrap; }
  .small { font-size:12px; }
  .sub { font-size:11px; color:var(--muted); margin-top:2px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:12px; font-size:11px; font-weight:600; white-space:nowrap; }
  .badge-ok { background:#dff6dd; color:#107c10; }
  .badge-info { background:#e6f2fb; color:#005a9e; }
  .badge-warn { background:#fff4ce; color:#8a5200; }
  .badge-fail { background:#fde7e9; color:#a4262c; }
  .badge-accept { background:#efe7f8; color:#5c2d91; }
  .badge-fp { background:#e0f2f1; color:#00695c; }
  .badge-na { background:#edf1f5; color:#5f6368; }
  .sev { display:inline-block; padding:2px 6px; border-radius:4px; font-size:11px; font-weight:600; }
  .sev-high { background:#fde7e9; color:#a4262c; }
  .sev-med { background:#fff4ce; color:#8a5200; }
  .sev-low { background:#e6f2fb; color:#005a9e; }
  .rem-tag { display:inline-block; padding:1px 6px; border-radius:4px; background:#eef4fb; color:#0f2b5b; font-size:11px; font-weight:600; }
  .bar-cell { width:205px; }
  .bar-wrap { display:inline-block; width:130px; height:10px; background:#e8ecf1; border-radius:5px; overflow:hidden; vertical-align:middle; margin-right:8px; }
  .bar-fill { height:100%; }
  .bar-lbl { font-weight:600; font-size:12px; }
  .controls { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:12px; }
  .controls button { border:1px solid var(--border); background:#fff; padding:5px 11px; border-radius:4px; cursor:pointer; font-size:12px; }
  .controls button.active { background:var(--blue); color:#fff; border-color:var(--blue); }
  .controls select, .controls input { border:1px solid var(--border); border-radius:4px; padding:6px 10px; font-size:12px; }
  .controls input { min-width:220px; }
  .table-scroll { overflow-x:auto; }
  h3 { margin:16px 0 6px 0; font-size:13px; color:var(--navy); }
</style>
</head>
<body>
<header>
  <h1>$(ConvertTo-SafeHtml $titleText) <span class="mode">$modeLabel</span></h1>
  <div class="meta">Scope: <strong>$(ConvertTo-SafeHtml $scopeText)</strong> &nbsp;|&nbsp; Executed By: $(ConvertTo-SafeHtml $Metadata.ExecutedBy) &nbsp;|&nbsp; Generated: $(ConvertTo-SafeHtml $generatedStamp)$waiverBanner</div>
</header>
<nav class="tabs">
  <button class="tab-btn active" data-tab="execTab">Executive Summary</button>
  <button class="tab-btn" data-tab="techTab">Technical Deep-Dive ($($arr.Count))</button>
  $mdcTabButtonHtml
</nav>
<main>
  <div id="execTab" class="tab-panel active">
    <section class="kpi-grid">
      <div class="kpi"><div class="lbl">Raw Technical Score</div><div class="val" style="color:$rawColor">$($Summary.RawComplianceScore)%</div><div class="sub">$($Summary.Compliant + $remediatedTotal) of $($Summary.Evaluated) evaluated</div></div>
      <div class="kpi"><div class="lbl">Effective Score (Waiver-Adjusted)</div><div class="val" style="color:$effColor">$($Summary.EffectiveComplianceScore)%</div><div class="sub">Includes $waivedTotal Risk Accepted / FP</div></div>
      <div class="kpi"><div class="lbl">Compliant / Remediated</div><div class="val ok">$($Summary.Compliant + $remediatedTotal)</div><div class="sub">$($Summary.Compliant) Compliant &bull; $remediatedTotal Remediated</div></div>
      <div class="kpi"><div class="lbl">Open Non-Compliant</div><div class="val fail">$failingTotal</div><div class="sub">$($Summary.NonCompliant) Open &bull; $($Summary.ManualActionRequired) Manual Action &bull; $($Summary.Failed + $Summary.RemediationVerificationFailed) Failed</div></div>
      <div class="kpi"><div class="lbl">Waived (Accepted / FP)</div><div class="val accept">$waivedTotal</div><div class="sub">$($Summary.RiskAccepted) Risk Accepted &bull; $($Summary.FalsePositive) FP &bull; $($Summary.ExpiredWaivers) Expired</div></div>
      <div class="kpi"><div class="lbl">Non-Scored Visibility</div><div class="val muted">$nonScoredTotal</div><div class="sub">$($Summary.NotApplicable) N/A &bull; $($Summary.Manual) Manual &bull; $($Summary.Errors) Errors &bull; $($Summary.Unreviewed) Unreviewed</div></div>
    </section>

    <div class="formula-box">
      <strong>Score Formulas:</strong>
      Raw = <code>$(ConvertTo-SafeHtml $Summary.ScoreFormulas.Raw)</code> &nbsp;|&nbsp;
      Effective = <code>$(ConvertTo-SafeHtml $Summary.ScoreFormulas.Effective)</code>
    </div>

    $driftSectionHtml
    $reviewSectionsHtml

    <section class="card">
      <h2>Compliance by Subscription ($subCount)</h2>
      <div class="table-scroll">
        <table>
          <thead><tr><th>Subscription</th><th class="num">Compliant</th><th class="num">Remediated</th><th class="num">Waived</th><th class="num">Non-Compliant</th><th class="num">N/A</th><th class="num">Manual / Err</th><th class="num">Raw %</th><th class="num">Effective %</th></tr></thead>
          <tbody>$($subRowsHtml.ToString())</tbody>
        </table>
      </div>
    </section>

    <div class="two-col">
      <section class="card">
        <h2>Compliance by Security Area</h2>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Area</th><th class="num">Pass</th><th class="num">Waived</th><th class="num">Fail</th><th class="num">N/A</th><th class="num">Manual / Err</th><th class="num">Raw %</th><th>Effective Score</th></tr></thead>
            <tbody>$($areaRowsHtml.ToString())</tbody>
          </table>
        </div>
      </section>
      <section class="card">
        <h2>Severity Breakdown</h2>
        <table>
          <thead><tr><th>Severity</th><th class="num">Total</th><th class="num">Pass</th><th class="num">Waived</th><th class="num">Open Fail</th></tr></thead>
          <tbody>$($sevRowsHtml.ToString())</tbody>
        </table>
      </section>
    </div>
  </div>

  <div id="techTab" class="tab-panel">
    <section class="card">
      <h2>Technical Findings Explorer</h2>
      <div class="controls">
        <button class="active" data-filter="ALL">All ($($arr.Count))</button>
        <button data-filter="FAILING">Open Failing ($failingTotal)</button>
        <button data-filter="PASSING">Compliant/Remediated ($($Summary.Compliant + $remediatedTotal))</button>
        <button data-filter="WAIVED">Risk Accepted / FP ($waivedTotal)</button>
        <button data-filter="NONSCORED">N/A / Manual / Error ($nonScoredTotal)</button>
        <select id="subFilter"><option value="ALL">All Subscriptions</option>$($subFilterOpts.ToString())</select>
        <select id="areaFilter"><option value="ALL">All Areas</option>$($areaFilterOpts.ToString())</select>
        <select id="sevFilter"><option value="ALL">All Severities</option><option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option></select>
        <select id="apiFilter"><option value="ALL">All API Surfaces</option>$($apiFilterOpts.ToString())</select>
        <input id="searchBox" type="text" placeholder="Search control ID, resource, RG, justification..." />
      </div>
      <div class="table-scroll">
        <table id="techTable">
          <thead>
            <tr>
              <th>Control / API</th><th>Subscription</th><th>Area</th><th>Severity</th>
              <th>Resource &amp; Check</th><th>Status</th><th>Observed Value</th>
              <th>Expected Value</th><th>Remediation / Waiver Details</th>
            </tr>
          </thead>
          <tbody>$($techRowsHtml.ToString())</tbody>
        </table>
      </div>
    </section>
  </div>
$mdcPanelHtml
</main>
<script>
(function(){
  var tabBtns = document.querySelectorAll('.tab-btn');
  var panels = document.querySelectorAll('.tab-panel');
  for (var t = 0; t < tabBtns.length; t++) {
    tabBtns[t].addEventListener('click', function(){
      for (var k = 0; k < tabBtns.length; k++) tabBtns[k].classList.remove('active');
      for (var p = 0; p < panels.length; p++) panels[p].classList.remove('active');
      this.classList.add('active');
      var target = document.getElementById(this.getAttribute('data-tab'));
      if (target) target.classList.add('active');
    });
  }

  var statusBucket = 'ALL';
  var filterBtns = document.querySelectorAll('.controls button');
  var subSel = document.getElementById('subFilter');
  var areaSel = document.getElementById('areaFilter');
  var sevSel = document.getElementById('sevFilter');
  var apiSel = document.getElementById('apiFilter');
  var searchBox = document.getElementById('searchBox');
  var rows = document.querySelectorAll('#techTable tbody tr');

  var failingSet = { NonCompliant:1, ManualActionRequired:1, RemediationVerificationFailed:1, Failed:1 };
  var passingSet = { Compliant:1, RemediatedVerified:1, RemediatedPendingVerification:1, Remediated:1, WhatIf:1 };
  var waivedSet  = { RiskAccepted:1, FalsePositive:1 };
  var nonScoredSet = { NotApplicable:1, Manual:1, Error:1, Unreviewed:1 };

  function matchBucket(st){
    if (statusBucket === 'ALL') return true;
    if (statusBucket === 'FAILING') return !!failingSet[st];
    if (statusBucket === 'PASSING') return !!passingSet[st];
    if (statusBucket === 'WAIVED') return !!waivedSet[st];
    if (statusBucket === 'NONSCORED') return !!nonScoredSet[st];
    return st === statusBucket;
  }

  function applyFilters(){
    var sVal = subSel.value;
    var aVal = areaSel.value;
    var vVal = sevSel.value;
    var pVal = apiSel.value;
    var q = (searchBox.value || '').toLowerCase();
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      var ok = matchBucket(r.getAttribute('data-status')) &&
               (sVal === 'ALL' || r.getAttribute('data-sub') === sVal) &&
               (aVal === 'ALL' || r.getAttribute('data-area') === aVal) &&
               (vVal === 'ALL' || r.getAttribute('data-sev') === vVal) &&
               (pVal === 'ALL' || r.getAttribute('data-api') === pVal) &&
               (!q || r.textContent.toLowerCase().indexOf(q) !== -1);
      r.style.display = ok ? '' : 'none';
    }
  }

  for (var b = 0; b < filterBtns.length; b++) {
    filterBtns[b].addEventListener('click', function(){
      for (var k = 0; k < filterBtns.length; k++) filterBtns[k].classList.remove('active');
      this.classList.add('active');
      statusBucket = this.getAttribute('data-filter');
      applyFilters();
    });
  }
  subSel.addEventListener('change', applyFilters);
  areaSel.addEventListener('change', applyFilters);
  sevSel.addEventListener('change', applyFilters);
  apiSel.addEventListener('change', applyFilters);
  searchBox.addEventListener('input', applyFilters);
})();
</script>
</body>
</html>
"@

    Export-Utf8NoBomFile -Path $OutputPath -Content $html
}
