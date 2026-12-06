# Customer report: one readable page per customer for a non-technical owner - where they stand against the ALSO baseline, what was done, what is open.
# Built from the same local data as the evidence pack (Get-AsoEvidenceData). Nothing is read from Microsoft and nothing is sent anywhere.
# It never contains passwords, tokens, policy contents, account names of emergency accounts or the name of the technician.

function Get-AsoCustomerReportData {
    <# The plain-words content of the report for one customer (testable without HTML). #>
    param([Parameter(Mandatory)]$Tenant, [int]$Days = 90)
    $d = Get-AsoEvidenceData -Tenant $Tenant -Days $Days
    $b = $d.Baseline; $checked = [bool]$b.checked
    $done = [int]$b.inPlace + [int]$b.accepted; $all = $done + [int]$b.missing + [int]$b.different; $open = [int]$b.missing + [int]$b.different
    $pct = $(if ($checked -and $all -gt 0) { [int][math]::Floor(100 * $done / $all) } else { $null })
    $level = $(if ($null -eq $pct) { 'unknown' } elseif ($open -eq 0) { 'good' } elseif ($pct -ge 80) { 'fair' } else { 'weak' })
    $headline = $(switch ($level) {
            'good' { 'All security settings of the baseline for your licence are in place.' }
            'fair' { "Most of the baseline is in place. $open setting(s) are still open." }
            'weak' { "A large part of the baseline is not in place yet. $open setting(s) are open." }
            default { 'The security settings were not compared with the baseline yet.' } })
    $trend = ''
    if ($d.Trend -and $null -ne $d.Trend.wasPct -and $null -ne $d.Trend.pct -and $d.Trend.wasDay) {
        $trend = $(if ($d.Trend.pct -gt $d.Trend.wasPct) { "Up from $($d.Trend.wasPct)% on $($d.Trend.wasDay)." } elseif ($d.Trend.pct -lt $d.Trend.wasPct) { "Down from $($d.Trend.wasPct)% on $($d.Trend.wasDay) - settings were changed or removed since then." } else { "Unchanged since $($d.Trend.wasDay)." })
    }
    # work done: one line per kind of change, without the technician's account
    $work = @($d.Changes | Group-Object { [string]$_.Kind } | Sort-Object Count -Descending | ForEach-Object { [pscustomobject]@{ What = $_.Name; Times = $_.Count; Last = (@($_.Group | ForEach-Object { [string]$_.When }) | Sort-Object | Select-Object -Last 1) } })
    $bkBad = @($d.Backups | Where-Object { $_.Integrity -match 'CHANGED|DAMAGED' }).Count
    $safety = New-Object System.Collections.Generic.List[object]
    $safety.Add([pscustomobject]@{ Topic = 'Backup of the security configuration'; Known = $true; Ok = ($d.BackupCount -gt 0 -and -not $bkBad); Text = $(if (-not $d.BackupCount) { 'No backup exists yet.' } elseif ($bkBad) { "$($d.BackupCount) backup(s) exist, but $bkBad of the newest could not be verified." } else { "$($d.BackupCount) backup(s) exist. The newest is from $($d.Backups[0].When) and was verified." }) })
    $hp = @($d.Health.findings | Where-Object { $_.Level -eq 'Problem' }); $hw = @($d.Health.findings | Where-Object { $_.Level -eq 'Warning' })
    $safety.Add([pscustomobject]@{ Topic = 'Emergency access and partner access'; Known = ([bool]$d.Health.checked -and -not $d.Health.error); Ok = ([bool]$d.Health.checked -and -not $d.Health.error -and -not $hp.Count); Text = $(if (-not $d.Health.checked) { 'Not checked yet.' } elseif ($d.Health.error) { 'The last check could not read everything, so no verdict is given.' } elseif ($hp.Count) { "$($hp.Count) problem(s) need attention: $((@($hp | ForEach-Object { $_.Text }) -join ' '))" } elseif ($hw.Count) { "No problem. $($hw.Count) point(s) to look at: $((@($hw | ForEach-Object { $_.Text }) -join ' '))" } else { 'Checked - no problem found.' }) })
    $out = @($d.Outside.rows).Count
    $safety.Add([pscustomobject]@{ Topic = 'Changes made outside our tooling'; Known = [bool]$d.Outside.ready; Ok = ([bool]$d.Outside.ready -and $out -eq 0); Text = $(if (-not $d.Outside.ready) { 'Cannot be told yet - two backups are needed to compare.' } elseif ($out) { "$out security setting(s) were changed by someone else between the two newest backups. We review these with you." } else { 'None between the two newest backups.' }) })
    [pscustomobject]@{ Name = $d.Name; Domain = $d.Domain; Licence = $d.Licence; Days = $Days; Checked = [string]$b.checked; CheckError = [string]$b.error
        Percent = $pct; InPlace = $done; Total = $all; OpenCount = $open; Level = $level; Headline = $headline; Trend = $trend
        Work = $work; Open = @($b.open | Where-Object { $_.State -ne 'Could not be read' }); Agreed = @($b.acceptedItems); Safety = $safety.ToArray(); History = @($d.History) }
}

function New-AsoCustomerReport {
    <# Writes one HTML page per customer (reports/customer) and returns the file names. Every value is HTML-encoded. #>
    param([Parameter(Mandatory)]$Tenants, [int]$Days = 90)
    $list = @($Tenants | Where-Object { $_ }); if (-not $list.Count) { throw 'Choose at least one customer.' }
    if ($Days -lt 1) { $Days = 1 }; if ($Days -gt 730) { $Days = 730 }
    $e = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $lt = { param($u) if (-not $u) { return '' }; try { ([datetime]$u).ToLocalTime().ToString('yyyy-MM-dd') } catch { [string]$u } }
    $dir = Join-Path (Get-AsoSubDir 'reports') 'customer'; if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss'); $files = New-Object System.Collections.Generic.List[string]
    foreach ($t in $list) {
        $r = Get-AsoCustomerReportData -Tenant $t -Days $Days
        $safe = (([string]$r.Name -replace '[^A-Za-z0-9]+', '-').Trim('-')); if (-not $safe) { $safe = 'customer' }; if ($safe.Length -gt 40) { $safe = $safe.Substring(0, 40).Trim('-') }
        $name = "customer-report-$safe-$(([string]$t.TenantId -replace '[^0-9a-zA-Z]', '').ToLowerInvariant().PadRight(8, '0').Substring(0, 8))-$stamp.html"
        $col = $(switch ($r.Level) { 'good' { '#1a7f4b' } 'fair' { '#b97a00' } 'weak' { '#b3261e' } default { '#5b6677' } })
        $sb = New-Object Text.StringBuilder
        [void]$sb.Append('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Security status report</title><style>body{font:15px/1.5 Segoe UI,Arial,sans-serif;color:#1c2330;margin:32px auto;max-width:860px;padding:0 20px}h1{font-size:24px;margin:0 0 2px}h2{font-size:18px;margin:30px 0 8px;border-bottom:2px solid #dfe5ee;padding-bottom:4px}table{border-collapse:collapse;width:100%;margin:6px 0 12px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e3e8ef;vertical-align:top}th{background:#f4f6fa}.m{color:#5b6677}.big{display:flex;gap:22px;align-items:center;border:1px solid #dfe5ee;border-radius:8px;padding:16px 20px;margin:14px 0}.num{font-size:44px;font-weight:700;line-height:1}.bar{height:10px;background:#e3e8ef;border-radius:5px;overflow:hidden;margin-top:8px}.bar div{height:10px}.ok{color:#1a7f4b;font-weight:600}.no{color:#b3261e;font-weight:600}@media print{body{margin:8mm auto}}</style></head><body>')
        [void]$sb.Append('<h1>Security status report</h1><p class="m">' + (& $e $r.Name) + $(if ($r.Domain) { ' (' + (& $e $r.Domain) + ')' } else { '' }) + ' - created ' + (& $e ((Get-Date).ToString('yyyy-MM-dd'))) + $(if ($r.Licence) { ' - licence: ' + (& $e $r.Licence) } else { '' }) + '</p>')
        [void]$sb.Append('<h2>Where you stand</h2><div class="big"><div class="num" style="color:' + $col + '">' + $(if ($null -ne $r.Percent) { "$($r.Percent)%" } else { '-' }) + '</div><div style="flex:1"><b>' + (& $e $r.Headline) + '</b><br>' + $(if ($null -ne $r.Percent) { (& $e "$($r.InPlace) of $($r.Total) security settings of the baseline are in place or agreed as an exception (checked $(& $lt $r.Checked)). $($r.Trend)") + '<div class="bar"><div style="width:' + [int]$r.Percent + '%;background:' + $col + '"></div></div>' } else { 'A comparison will be part of the next report.' }) + '</div></div>')
        [void]$sb.Append('<p class="m">The baseline is the set of security settings recommended for your Microsoft licence: sign-in protection, device rules, e-mail protection and data protection.' + $(if ($r.CheckError) { ' The newest check could not read everything, so the figures are from the last complete check.' } else { '' }) + '</p>')
        [void]$sb.Append('<h2>What we did in the last ' + [int]$r.Days + ' days</h2>')
        if (@($r.Work).Count) { [void]$sb.Append('<table><tr><th>Work</th><th>Times</th><th>Last on</th></tr>'); foreach ($w in @($r.Work)) { [void]$sb.Append('<tr><td>' + (& $e $w.What) + '</td><td>' + [int]$w.Times + '</td><td>' + (& $e (& $lt $w.Last)) + '</td></tr>') }; [void]$sb.Append('</table>') } else { [void]$sb.Append('<p class="m">No change was made in this period.</p>') }
        [void]$sb.Append('<h2>What is still open</h2>')
        $op = @($r.Open)
        if (-not $r.Checked) { [void]$sb.Append('<p class="m">Not compared yet.</p>') }
        elseif (-not $op.Count) { [void]$sb.Append('<p class="ok">Nothing is open.</p>') }
        else { [void]$sb.Append('<p>' + $op.Count + ' setting(s) of the baseline are missing or differ from the recommendation' + $(if ($op.Count -gt 40) { ' (the first 40 are listed)' } else { '' }) + ':</p><table><tr><th>Setting</th><th>Area</th><th>State</th></tr>'); foreach ($o in @($op | Select-Object -First 40)) { [void]$sb.Append('<tr><td>' + (& $e $o.Name) + '</td><td>' + (& $e $o.Type) + '</td><td>' + (& $e $(if ($o.State -eq 'Missing') { 'Not set up' } else { 'Set differently' })) + '</td></tr>') }; [void]$sb.Append('</table>') }
        if (@($r.Agreed).Count) { [void]$sb.Append('<h2>Agreed exceptions</h2><p class="m">Settings that deliberately differ from the baseline, with the reason.</p><table><tr><th>Setting</th><th>Reason</th></tr>'); foreach ($a in @($r.Agreed)) { [void]$sb.Append('<tr><td>' + (& $e $a.Name) + '</td><td>' + (& $e $a.Note) + '</td></tr>') }; [void]$sb.Append('</table>') }
        [void]$sb.Append('<h2>Your safety net</h2><table><tr><th>Topic</th><th>Status</th><th></th></tr>')
        foreach ($s in @($r.Safety)) { [void]$sb.Append('<tr><td>' + (& $e $s.Topic) + '</td><td class="' + $(if ($s.Ok) { 'ok">OK' } elseif (-not $s.Known) { 'm">Not known yet' } else { 'no">Look at it' }) + '</td><td>' + (& $e $s.Text) + '</td></tr>') }
        [void]$sb.Append('</table>')
        if (@($r.History).Count -gt 1) { [void]$sb.Append('<h2>Development</h2><table><tr><th>Checked</th><th>Baseline in place</th><th>Open</th></tr>'); foreach ($h in @($r.History)) { [void]$sb.Append('<tr><td>' + (& $e $h.day) + '</td><td>' + $(if ($null -ne $h.pct) { "$([int]$h.pct)%" } else { '-' }) + '</td><td>' + ([int]$h.missing + [int]$h.different) + '</td></tr>') }; [void]$sb.Append('</table>') }
        [void]$sb.Append('<p class="m">This report shows the state at the last check and the last backup. It contains no passwords, no account names of emergency accounts and no policy contents.</p></body></html>')
        [IO.File]::WriteAllText((Join-Path $dir $name), $sb.ToString(), (New-Object Text.UTF8Encoding($false)))
        $files.Add($name)
    }
    [pscustomobject]@{ Files = $files.ToArray(); Customers = $files.Count }
}
