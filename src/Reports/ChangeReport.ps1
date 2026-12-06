# Change report: one document for one or more runs (deployments, restores, deletes, tenant-wide changes), built from the restore points on this PC.
# It lists per customer what was created, changed and deleted, and what was undone since. Nothing is read from Microsoft and nothing is sent anywhere.

function Get-AsoChangeReportRows {
    <# $Entries: objects with Tenant (customer record) and File (restore point). Returns one row per item. Pure apart from reading the files. #>
    param($Entries)
    $rows = New-Object System.Collections.Generic.List[object]
    $log = @(); try { $log = [object[]](Get-AsoChangeLog) } catch { }
    foreach ($en in @($Entries)) {
        if (-not $en -or -not $en.File) { continue }
        $d = $null; try { $d = Read-AsoJson $en.File } catch { }
        if (-not $d -or [string]$d.schema -ne 'alsecuro.restore-point/1') { continue }
        $when = ''; try { $when = ([datetime]$d.createdUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { }
        $run = $(if ($d.snapshot) { [string]$d.snapshot } else { 'Deployment' }); $cust = $(if ($en.Tenant -and $en.Tenant.DisplayName) { [string]$en.Tenant.DisplayName } else { [string]$d.tenantName })
        $who = $null; try { $who = Find-AsoChangeLogActor -Log $log -TenantId ([string]$d.tenantId) -RestorePointFile ([string]$en.File) -CreatedUtc $d.createdUtc } catch { }
        $by = $(if ($who -and $who.account) { [string]$who.account } else { 'not recorded' }); $route = $(if ($who) { [string]$who.route } else { '' })
        foreach ($pair in @(@('Created', 'created'), @('Changed', 'updated'), @('Deleted', 'deleted'))) {
            foreach ($i in @($d.($pair[1]) | Where-Object { $_ })) {
                $n = 1; if ($i.PSObject.Properties['ids'] -and @($i.ids).Count) { $n = @($i.ids).Count }
                $un = ''; if ($i.PSObject.Properties['undoneUtc'] -and $i.undoneUtc) { try { $un = ([datetime]$i.undoneUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { $un = 'yes' } }
                $rows.Add([pscustomobject]@{ Customer = $cust; When = $when; Run = $run; Action = $pair[0]; Type = [string]$i.type; Item = $(if ($n -gt 1) { "$([string]$i.name) ($n items)" } else { [string]$i.name }); Undone = $un; DoneBy = $by; Route = $route })
            }
        }
    }
    $rows.ToArray()
}

function New-AsoChangeReport {
    <# Writes the HTML and CSV report into reports/changes and returns the file names. #>
    param($Entries, [string]$Title = 'Change report')
    $rows = [object[]](Get-AsoChangeReportRows $Entries); if (-not $rows -or -not $rows.Count) { throw 'The chosen runs contain no changes.' }
    $e = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $dir = Join-Path (Get-AsoSubDir 'reports') 'changes'; if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss'); $base = "change-report-$stamp"
    $custs = @($rows | ForEach-Object { $_.Customer } | Select-Object -Unique | Sort-Object)
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>' + (& $e $Title) + '</title><style>body{font:14px/1.45 Segoe UI,Arial,sans-serif;color:#1c2330;margin:28px;max-width:1100px}h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:26px 0 6px;border-bottom:2px solid #dfe5ee;padding-bottom:4px}table{border-collapse:collapse;width:100%;margin:6px 0 14px}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e3e8ef;vertical-align:top}th{background:#f3f6fa;font-weight:600}.m{color:#5b6677}.u{color:#8a5a00}.n{text-align:right}@media print{body{margin:10mm}h2{break-after:avoid}tr{break-inside:avoid}}</style></head><body>')
    [void]$sb.Append('<h1>' + (& $e $Title) + '</h1><p class="m">Created ' + (& $e ((Get-Date).ToString('yyyy-MM-dd HH:mm'))) + ' by ALSecuro ' + (& $e (Get-AsoLocalVersion)) + ' from the change history on this computer. ' + $custs.Count + ' customer(s), ' + $rows.Count + ' item(s).</p>')
    [void]$sb.Append('<h2>Summary</h2><table><tr><th>Customer</th><th class="n">Created</th><th class="n">Changed</th><th class="n">Deleted</th><th class="n">Undone since</th></tr>')
    foreach ($c in $custs) { $mine = @($rows | Where-Object { $_.Customer -eq $c }); [void]$sb.Append('<tr><td>' + (& $e $c) + '</td><td class="n">' + @($mine | Where-Object Action -eq 'Created').Count + '</td><td class="n">' + @($mine | Where-Object Action -eq 'Changed').Count + '</td><td class="n">' + @($mine | Where-Object Action -eq 'Deleted').Count + '</td><td class="n">' + @($mine | Where-Object { $_.Undone }).Count + '</td></tr>') }
    [void]$sb.Append('</table>')
    foreach ($c in $custs) {
        [void]$sb.Append('<h2>' + (& $e $c) + '</h2><table><tr><th>When</th><th>Run</th><th>Action</th><th>Type</th><th>Item</th><th>Undone</th><th>Done by</th><th>Route</th></tr>')
        foreach ($r in @($rows | Where-Object { $_.Customer -eq $c } | Sort-Object When, Run, Action, Type, Item)) { [void]$sb.Append('<tr><td>' + (& $e $r.When) + '</td><td>' + (& $e $r.Run) + '</td><td>' + (& $e $r.Action) + '</td><td>' + (& $e $r.Type) + '</td><td>' + (& $e $r.Item) + '</td><td class="u">' + (& $e $r.Undone) + '</td><td>' + (& $e $r.DoneBy) + '</td><td>' + (& $e $r.Route) + '</td></tr>') }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append('<p class="m">Conditional Access policies deployed by ALSecuro are created switched off or report-only and Intune policies unassigned, unless stated otherwise in the run. Items marked "Undone" were taken back with Undo at the time shown. "Done by" is the account that was signed in for the change, from the change log on this computer; runs made before version 1.4.0 show "not recorded".</p></body></html>')
    [IO.File]::WriteAllText((Join-Path $dir "$base.html"), $sb.ToString(), (New-Object Text.UTF8Encoding($false)))
    # CSV: values that a spreadsheet could read as a formula are prefixed, so the file is safe to open
    $csv = @($rows | ForEach-Object { $o = [ordered]@{}; foreach ($p in $_.PSObject.Properties) { $v = [string]$p.Value; if ($v -match '^[=+\-@\t\r]') { $v = "'" + $v }; $o[$p.Name] = $v }; [pscustomobject]$o } | ConvertTo-Csv -NoTypeInformation)
    [IO.File]::WriteAllLines((Join-Path $dir "$base.csv"), $csv, (New-Object Text.UTF8Encoding($true)))
    [pscustomobject]@{ Html = "$base.html"; Csv = "$base.csv"; Items = $rows.Count; Customers = $custs.Count }
}
