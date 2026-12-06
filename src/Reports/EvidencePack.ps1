# Evidence pack: one printable document per run with, for every chosen customer, what ALSecuro knows about its security baseline - for audits, cyber-insurance forms and customer reviews.
# Built only from data on this PC (baseline check, change log, backups, last assessment). Nothing is read from Microsoft and nothing is sent anywhere. It never contains passwords, tokens or policy contents.

function Get-AsoEvidenceData {
    <# Everything the pack shows for one customer, as plain data (testable without HTML). -Days: how far back changes are listed. #>
    param([Parameter(Mandatory)]$Tenant, [int]$Days = 90)
    $tid = [string]$Tenant.TenantId; $since = (Get-Date).ToUniversalTime().AddDays(-$Days)
    $lic = ''; try { $p = Get-AsoTenantProfileFromResult $Tenant; if ($p) { $lic = "$([string]$p.BaseLabel)$(if (@($p.Addons).Count) { ' + ' + (@($p.Addons) -join ', ') })" } } catch { }
    # baseline
    $b = $null; try { $b = Get-AsoBaselineCheck $Tenant } catch { }
    $base = [ordered]@{ checked = ''; error = ''; inPlace = $null; missing = $null; different = $null; unreadable = $null; accepted = $null; open = @(); acceptedItems = @() }
    if ($b) {
        $base.checked = ConvertTo-AsoIsoUtc $b.checkedUtc; $base.error = [string]$b.error
        if ($b.counts) { foreach ($k in 'inPlace', 'missing', 'different', 'unreadable', 'accepted') { $base[$k] = [int]$b.counts.$k } }
        $base.open = @($b.items | Where-Object { $_ -and -not $_.accepted } | ForEach-Object { [pscustomobject]@{ Type = [string]$_.type; Name = [string]$_.name; State = $(if ([string]$_.state -eq 'Unreadable') { 'Could not be read' } else { [string]$_.state }) } })
        $base.acceptedItems = @($b.items | Where-Object { $_ -and $_.accepted } | ForEach-Object { [pscustomobject]@{ Type = [string]$_.type; Name = [string]$_.name; Note = [string]$_.note } })
    }
    # changes from the change log
    $log = @(); try { $log = [object[]](Get-AsoChangeLog -TenantId $tid) } catch { }
    $changes = @($log | Where-Object { $at = $null; try { $at = ([datetime]$_.utc).ToUniversalTime() } catch { }; $at -and $at -ge $since } | ForEach-Object {
            [pscustomobject]@{ When = $_.utc; Kind = $_.kind; By = $(if ($_.account) { $_.account } else { 'not recorded' }); Route = $_.route; Result = ((@($_.counts.PSObject.Properties) | ForEach-Object { "$($_.Name) $($_.Value)" }) -join ', ') } })
    $bgRuns = @($log | Where-Object { $_.kind -eq 'Break-glass accounts' })
    # backups
    $bk = @(); try { $bk = @(Get-AsoBackupFileList $Tenant | Select-Object -First 12 | ForEach-Object { [pscustomobject]@{ When = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); Made = $(if (Test-AsoScheduledBackupName $_.Name) { 'Scheduled' } else { 'By hand' }); Integrity = $(switch (Test-AsoBackupIntegrity $_.FullName) { 'ok' { 'Checksum matches' } 'unverified' { 'No checksum (older version)' } 'changed' { 'CHANGED after it was saved' } default { 'DAMAGED - cannot be read' } }) } }) } catch { }
    $bkAll = 0; try { $bkAll = @(Get-AsoBackupFileList $Tenant).Count } catch { }
    # outside changes between the two newest backups
    $ch = $null; try { $ch = Get-AsoBackupChanges -Tenant $Tenant } catch { }
    $outside = [ordered]@{ ready = [bool]($ch -and $ch.Ready); reason = $(if ($ch) { [string]$ch.Reason } else { 'The backups could not be compared.' }); from = $(if ($ch) { [string]$ch.From } else { '' }); to = $(if ($ch) { [string]$ch.To } else { '' }); total = 0; rows = @() }
    if ($ch -and $ch.Ready) { $outside.total = @($ch.Rows).Count; $outside.rows = @($ch.Rows | Where-Object { -not $_.ByAlsecuro } | ForEach-Object { [pscustomobject]@{ Change = $_.Change; Type = $_.Type; Name = $_.Name; Props = (@($_.Props) -join ', ') } }) }
    # emergency access (break-glass): the finding of the last Conditional Access assessment and the set-up runs in the change log - never account names or passwords
    $bg = [ordered]@{ status = ''; detail = ''; setUp = @($bgRuns | ForEach-Object { "$($_.utc) by $(if ($_.account) { $_.account } else { 'not recorded' })" }) }
    try { $r = Get-AsoResult $tid 'ConditionalAccess'; if ($r) { $row = @($r.Tables | ForEach-Object { $_.Rows } | Where-Object { $_ -and $_.PSObject.Properties['Check'] -and $_.PSObject.Properties['Status'] -and ([string]$_.Id -match '(?i)break.?glass|emergency' -or [string]$_.Check -match '(?i)break.?glass|emergency access') }) | Select-Object -First 1; if ($row) { $bg.status = [string]$row.Status; $bg.detail = [string]$row.Detail } } } catch { }
    # baseline over time (counts per day of check) and the last health check - findings without account names
    $hist = @(); $trend = $null; try { $hist = @(Get-AsoBaselineHistory $Tenant); $trend = Get-AsoBaselineTrend $Tenant } catch { }
    if ($hist.Count -gt 12) { $hist = @($hist | Group-Object { $_.day.Substring(0, 7) } | ForEach-Object { $_.Group[-1] } | Select-Object -Last 12) }   # more than 12 checks: the last check of each month
    $hl = [ordered]@{ checked = ''; error = ''; findings = @() }
    try { $h = Get-AsoHealth $Tenant; if ($h) { $hl.checked = ConvertTo-AsoIsoUtc $h.checkedUtc; $hl.error = [string]$h.error; $hl.findings = @($h.findings | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Level = $(if ([string]$_.level -eq 'problem') { 'Problem' } else { 'Warning' }); Text = (Get-AsoHealthPublicText $_) } }) } } catch { }
    [pscustomobject]@{ History = $hist; Trend = $trend; Health = [pscustomobject]$hl; Name = [string]$Tenant.DisplayName; TenantId = $tid; Domain = [string]$Tenant.DefaultDomain; Licence = $lic; Access = $(switch ([string]$Tenant.Source) { 'GDAP' { 'Through the partner (GDAP)' } 'Demo' { 'Demo data' } default { 'Direct sign-in' } })
        Baseline = [pscustomobject]$base; Changes = $changes; Backups = $bk; BackupCount = $bkAll; Outside = [pscustomobject]$outside; BreakGlass = [pscustomobject]$bg; Days = $Days }
}

function New-AsoEvidencePack {
    <# Writes one HTML document (reports/evidence) with a section per customer and returns its file name. Every value is HTML-encoded. #>
    param([Parameter(Mandatory)]$Tenants, [int]$Days = 90)
    $list = @($Tenants | Where-Object { $_ }); if (-not $list.Count) { throw 'Choose at least one customer.' }
    if ($Days -lt 1) { $Days = 1 }; if ($Days -gt 730) { $Days = 730 }
    $e = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $lt = { param($u) if (-not $u) { return '' }; try { ([datetime]$u).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { [string]$u } }
    $tbl = { param($heads, $rows, $empty) if (-not @($rows).Count) { return '<p class="m">' + (& $e $empty) + '</p>' }; $h = '<table><tr>' + ((@($heads) | ForEach-Object { '<th>' + (& $e $_) + '</th>' }) -join '') + '</tr>'; foreach ($r in @($rows)) { $h += '<tr>' + ((@($r) | ForEach-Object { '<td>' + (& $e $_) + '</td>' }) -join '') + '</tr>' }; $h + '</table>' }
    $dir = Join-Path (Get-AsoSubDir 'reports') 'evidence'; if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $name = "evidence-pack-$((Get-Date).ToString('yyyyMMdd-HHmmss')).html"
    $v = $null; try { $v = Test-AsoChangeLog } catch { }
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Evidence pack</title><style>body{font:14px/1.45 Segoe UI,Arial,sans-serif;color:#1c2330;margin:28px;max-width:1100px}h1{font-size:22px;margin:0 0 4px}h2{font-size:19px;margin:30px 0 6px;border-bottom:2px solid #dfe5ee;padding-bottom:4px}h3{font-size:15px;margin:18px 0 4px}table{border-collapse:collapse;width:100%;margin:6px 0 12px}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e3e8ef;vertical-align:top}th{background:#f4f6fa}.m{color:#5b6677}.w{background:#fff6e0;border:1px solid #ecd9a0;padding:6px 10px;border-radius:4px}.cust{page-break-before:always}.cust:first-of-type{page-break-before:auto}@media print{body{margin:10mm}}</style></head><body>')
    [void]$sb.Append('<h1>Evidence pack</h1><p class="m">Created ' + (& $e ((Get-Date).ToString('yyyy-MM-dd HH:mm'))) + ' by ALSecuro ' + (& $e (Get-AsoLocalVersion)) + ' from the data on this computer: last baseline check, change log, backups and last assessment. ' + $list.Count + ' customer(s). Changes are listed for the last ' + $Days + ' days. Nothing was read from Microsoft to create this document; run a baseline check and a backup first if you need current values.</p>')
    [void]$sb.Append('<p class="' + $(if ($v -and $v.ok) { 'm' } else { 'w' }) + '">Change log on this computer: ' + $(if (-not $v) { 'could not be verified.' } elseif ($v.ok) { 'intact (' + [int]$v.count + ' entries, hash chain verified ' + (& $e (& $lt $v.checkedUtc)) + ').' } else { 'NOT intact at entry ' + [int]$v.firstBad + ': ' + (& $e $v.reason) }) + ' The log starts with version 1.4.0; earlier changes are not in it.</p>')
    $n = 0
    foreach ($t in $list) {
        $d = Get-AsoEvidenceData -Tenant $t -Days $Days; $n++
        [void]$sb.Append('<div class="cust"><h2>' + (& $e $d.Name) + '</h2>')
        [void]$sb.Append((& $tbl @('Tenant ID', 'Domain', 'Licence (detected)', 'Access') @(, @($d.TenantId, $d.Domain, $(if ($d.Licence) { $d.Licence } else { 'not detected' }), $d.Access)) ''))
        [void]$sb.Append('<h3>Baseline status</h3>')
        if (-not $d.Baseline.checked) { [void]$sb.Append('<p class="w">This customer was never checked against the baseline.</p>') }
        else {
            if ($d.Baseline.error) { [void]$sb.Append('<p class="w">The last check could not read the customer (' + (& $e $d.Baseline.error) + '). The values below are from the last successful check.</p>') }
            [void]$sb.Append('<p>Checked ' + (& $e (& $lt $d.Baseline.checked)) + ': ' + [int]$d.Baseline.inPlace + ' item(s) in place, ' + [int]$d.Baseline.missing + ' missing, ' + [int]$d.Baseline.different + ' different, ' + [int]$d.Baseline.accepted + ' accepted deviation(s), ' + [int]$d.Baseline.unreadable + ' could not be read.</p>')
            if (@($d.History).Count -gt 1) { [void]$sb.Append('<h3>Baseline over time</h3><p class="m">Share of the baseline that is in place or an accepted deviation, per check' + $(if ($d.Trend -and $d.Trend.points -gt 12) { ' (the last check of each month)' } else { '' }) + '.</p>' + (& $tbl @('Checked (UTC day)', 'In place or accepted', 'In place', 'Missing', 'Different', 'Accepted') @($d.History | ForEach-Object { , @($_.day, $(if ($null -ne $_.pct) { "$($_.pct)%" } else { '-' }), $_.inPlace, $_.missing, $_.different, $_.accepted) }) '')) }
            [void]$sb.Append('<h3>Accepted deviations</h3>' + (& $tbl @('Type', 'Item', 'Reason given') @($d.Baseline.acceptedItems | ForEach-Object { , @($_.Type, $_.Name, $_.Note) }) 'None.'))
            $op = @($d.Baseline.open); [void]$sb.Append('<h3>Open deviations' + $(if ($op.Count -gt 200) { ' (first 200 of ' + $op.Count + ')' } else { '' }) + '</h3>' + (& $tbl @('Type', 'Item', 'State') @($op | Select-Object -First 200 | ForEach-Object { , @($_.Type, $_.Name, $_.State) }) 'None - the baseline for this licence is in place.'))
        }
        [void]$sb.Append('<h3>Changes made with ALSecuro in the last ' + $Days + ' days</h3>' + (& $tbl @('When', 'Kind', 'Done by', 'Route', 'Result') @($d.Changes | ForEach-Object { , @((& $lt $_.When), $_.Kind, $_.By, $_.Route, $_.Result) }) 'No change is recorded for this period.'))
        [void]$sb.Append('<h3>Backups</h3><p>' + [int]$d.BackupCount + ' backup(s) on this computer' + $(if (@($d.Backups).Count -lt $d.BackupCount) { ', the newest ' + @($d.Backups).Count + ' are listed' } else { '' }) + '.</p>' + (& $tbl @('Saved', 'Made', 'Integrity') @($d.Backups | ForEach-Object { , @($_.When, $_.Made, $_.Integrity) }) 'No backup exists for this customer.'))
        [void]$sb.Append('<h3>Changes found between the two newest backups</h3>')
        if (-not $d.Outside.ready) { [void]$sb.Append('<p class="m">' + (& $e $d.Outside.reason) + '</p>') }
        else { $or = @($d.Outside.rows); [void]$sb.Append('<p>Between ' + (& $e (& $lt $d.Outside.from)) + ' and ' + (& $e (& $lt $d.Outside.to)) + ': ' + [int]$d.Outside.total + ' item(s) changed, ' + $or.Count + ' of them not by ALSecuro' + $(if ($or.Count -gt 100) { ' (first 100 listed)' } else { '' }) + '.</p>' + (& $tbl @('Change', 'Type', 'Item', 'Changed properties') @($or | Select-Object -First 100 | ForEach-Object { , @($_.Change, $_.Type, $_.Name, $_.Props) }) 'Nothing was changed outside ALSecuro.')) }
        [void]$sb.Append('<h3>Emergency access (break-glass)</h3><p>' + $(if ($d.BreakGlass.status) { 'Last Conditional Access assessment: ' + (& $e $(switch ($d.BreakGlass.status) { 'Covered' { 'in place' } 'Partial' { 'partly in place' } 'Gap' { 'NOT found' } default { $d.BreakGlass.status } })) + ' - ' + (& $e $d.BreakGlass.detail) } else { 'The last assessment holds no result for emergency access accounts.' }) + $(if (@($d.BreakGlass.setUp).Count) { ' Set up with ALSecuro: ' + (& $e ((@($d.BreakGlass.setUp) | ForEach-Object { $p = $_ -split ' by ', 2; (& $lt $p[0]) + ' by ' + $p[1] }) -join '; ')) + '.' } else { '' }) + ' Account names and passwords are never part of this document.</p>')
        [void]$sb.Append('<h3>Health check (emergency access, GDAP, app secrets)</h3>')
        if (-not $d.Health.checked) { [void]$sb.Append('<p class="m">' + $(if ($d.Health.error) { 'The health check could not read this customer: ' + (& $e $d.Health.error) } else { 'No health check was run for this customer yet.' }) + '</p>') }
        else { [void]$sb.Append($(if ($d.Health.error) { '<p class="w">The last try could not read the customer (' + (& $e $d.Health.error) + '). The findings below are from that try and may be incomplete.</p>' } else { '' }) + '<p>Checked ' + (& $e (& $lt $d.Health.checked)) + '.</p>' + (& $tbl @('Level', 'Finding') @($d.Health.findings | ForEach-Object { , @($_.Level, $_.Text) }) 'No problem and no warning was found.')) }
        [void]$sb.Append('</div>')
    }
    [void]$sb.Append('<p class="m">How to read this: "in place" means the item exists in the customer with the name of the ALSO baseline; policy contents are compared on demand in the deployment preview. "Done by" is the account that was signed in for the change. Integrity of a backup is checked against the checksum saved with it.</p></body></html>')
    [IO.File]::WriteAllText((Join-Path $dir $name), $sb.ToString(), (New-Object Text.UTF8Encoding($false)))
    [pscustomobject]@{ Html = $name; Customers = $n }
}
