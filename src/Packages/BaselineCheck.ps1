# Baseline check: compares a customer with the ALSO baseline for its licence. READ-ONLY - it uses the read sign-in only and never changes a tenant.
# The result is kept per customer on this PC (tenants/<id>/baseline-check.json): what is missing or different, what is new since the last check, what was accepted.

function Get-AsoBaselineCheckFile($Tenant) { Join-Path (Get-AsoTenantDir ([string]$Tenant.TenantId)) 'baseline-check.json' }
function ConvertTo-AsoIsoUtc($Value) { if ($Value -is [datetime]) { $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { [string]$Value } }   # a time read back from JSON comes as a date object: always hand out the same text form
function Get-AsoBaselineCheck($Tenant) { $d = $null; try { $d = Read-AsoJson (Get-AsoBaselineCheckFile $Tenant) } catch { }; $d }

function ConvertTo-AsoBaselineItems {
    <# Plan rows (Get-AsoPackagePlan) and the tenant-wide setting rows of the last assessment -> one list of items with a state: InPlace, Missing, Different, Unreadable. Pure function. #>
    param($PlanRows, $SettingRows)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($PlanRows)) {
        if (-not $r) { continue }
        $st = switch ([string]$r.State) { 'InDesiredState' { 'InPlace' } 'Missing' { 'Missing' } 'Drifted' { 'Different' } 'Unreadable' { 'Unreadable' } default { '' } }   # Skipped / NeedsMapping / Unsupported: not part of the baseline for this customer
        if (-not $st) { continue }
        $out.Add([pscustomobject]@{ key = ("{0}|{1}" -f [string]$r.Type, [string]$r.Name).ToLowerInvariant(); type = [string]$r.Type; name = [string]$r.Name; family = [string]$r.Family; tier = [string]$r.Tier; state = $st; detail = [string]$r.Detail })
    }
    foreach ($r in @($SettingRows)) {
        if (-not $r -or -not $r.Key) { continue }
        $st = switch ([string]$r.Status) { 'Compliant' { 'InPlace' } 'OK' { 'InPlace' } 'Drift' { 'Different' } 'Gap' { 'Different' } default { '' } }
        if (-not $st) { continue }
        $out.Add([pscustomobject]@{ key = ("setting|{0}" -f [string]$r.Key).ToLowerInvariant(); type = 'Tenant-wide setting'; name = $(if ($r.Setting) { [string]$r.Setting } else { [string]$r.Key }); family = 'Settings'; tier = ''; state = $st; detail = $(if ($st -eq 'Different') { "Now: $([string]$r.Current)$(if ($r.Expected) { " - recommended: $([string]$r.Expected)" })" } else { '' }) })
    }
    $out.ToArray()
}

function Get-AsoBaselineItems {
    <# Reads the customer (policies by name against the package for its licence) and adds the tenant-wide settings from the last assessment. Read sign-in only. #>
    param([Parameter(Mandatory)]$Tenant, [scriptblock]$OnProgress)
    $profile = Get-AsoTenantProfileFromResult $Tenant; if (-not $profile) { $profile = Get-AsoLicenseProfile -Tenant $Tenant }
    $plan = Get-AsoPackagePlan -Tenant $Tenant -Profile $profile -OnlyApplicable $true -CompareContent $false -OnProgress $OnProgress
    $set = @()
    foreach ($pair in @(@('TenantSettings', 'settings'), @('Exchange', 'mdo'))) {
        $res = $null; try { $res = Get-AsoResult ([string]$Tenant.TenantId) $pair[0] } catch { }
        if ($res) { $tb = @($res.Tables | Where-Object { $_.Id -eq $pair[1] })[0]; if ($tb) { $set += @($tb.Rows | Where-Object { $_.Key }) } }
    }
    ConvertTo-AsoBaselineItems -PlanRows @($plan.Rows) -SettingRows $set
}

function Save-AsoBaselineCheck {
    <# Stores the result. A deviation is "new" when the previous successful check did not have it. A failed check keeps the previous items and records the error - a customer that could not be read is never shown as compliant. #>
    param([Parameter(Mandatory)]$Tenant, $Items, [string]$ErrorText = '')
    $prev = Get-AsoBaselineCheck $Tenant; $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $acc = [ordered]@{}; if ($prev -and $prev.accepted) { foreach ($p in $prev.accepted.PSObject.Properties) { $acc[$p.Name] = $p.Value } }
    if ($ErrorText) {
        $doc = [ordered]@{ schema = 'alsecuro.baseline-check/1'; tenantId = [string]$Tenant.TenantId; checkedUtc = $(if ($prev) { ConvertTo-AsoIsoUtc $prev.checkedUtc } else { '' }); triedUtc = $now; error = $ErrorText
            counts = $(if ($prev) { $prev.counts } else { $null }); items = $(if ($prev) { @($prev.items) } else { @() }); accepted = $acc }
        Save-AsoJson -Object $doc -Path (Get-AsoBaselineCheckFile $Tenant) -Depth 6; return [pscustomobject]$doc
    }
    $had = @{}; $first = -not ($prev -and $prev.checkedUtc); if (-not $first) { foreach ($i in @($prev.items)) { if ($i -and $i.state -in 'Missing', 'Different') { $had[[string]$i.key] = 1 } } }
    $dev = New-Object System.Collections.Generic.List[object]; $c = @{ inPlace = 0; missing = 0; different = 0; unreadable = 0; accepted = 0; new = 0 }
    foreach ($i in @($Items)) {
        if (-not $i) { continue }
        switch ([string]$i.state) {
            'InPlace' { $c.inPlace++ }
            'Unreadable' { $c.unreadable++; $dev.Add([pscustomobject]@{ key = $i.key; type = $i.type; name = $i.name; family = $i.family; tier = $i.tier; state = 'Unreadable'; detail = $i.detail; new = $false; accepted = $false; note = '' }) }
            default {
                $isAcc = $acc.Contains([string]$i.key); $isNew = (-not $first) -and (-not $had.ContainsKey([string]$i.key)) -and (-not $isAcc)
                if ($isAcc) { $c.accepted++ } elseif ($i.state -eq 'Missing') { $c.missing++ } else { $c.different++ }
                if ($isNew) { $c.new++ }
                $dev.Add([pscustomobject]@{ key = $i.key; type = $i.type; name = $i.name; family = $i.family; tier = $i.tier; state = [string]$i.state; detail = $i.detail; new = $isNew; accepted = $isAcc; note = $(if ($isAcc) { [string]$acc[[string]$i.key] } else { '' }) })
            }
        }
    }
    $doc = [ordered]@{ schema = 'alsecuro.baseline-check/1'; tenantId = [string]$Tenant.TenantId; checkedUtc = $now; triedUtc = $now; error = ''; counts = $c; items = $dev.ToArray(); accepted = $acc }
    Save-AsoJson -Object $doc -Path (Get-AsoBaselineCheckFile $Tenant) -Depth 6
    [pscustomobject]$doc
}

function Get-AsoBaselineQueue {
    <# The fix queue: per customer the open deviations ALSecuro can fix through the normal deployment - missing policies (created) and tenant-wide settings that differ (changed).
       Left out: accepted deviations, items that could not be read, and the policy part of customers whose last check failed (their stored items may be out of date).
       $Docs: objects with Tenant (customer record), Check (stored baseline result or $null) and optionally LastChangeUtc (newest change-log entry). Pure function - nothing is read or changed here. #>
    param($Docs)
    $rows = New-Object System.Collections.Generic.List[object]; $notRead = 0; $notChecked = 0
    foreach ($d in @($Docs)) {
        if (-not $d -or -not $d.Tenant) { continue }
        $c = $d.Check; $open = @(); $checked = ''
        if (-not $c -or -not $c.checkedUtc) { $notChecked++ }
        elseif ([string]$c.error) { $notRead++ }
        else {
            $checked = ConvertTo-AsoIsoUtc $c.checkedUtc
            $open = @($c.items | Where-Object { $_ -and -not $_.accepted -and (([string]$_.state -eq 'Missing' -and [string]$_.type -ne 'Tenant-wide setting') -or ([string]$_.state -eq 'Different' -and [string]$_.type -eq 'Tenant-wide setting')) })
        }
        # Azure and Purview come from the last assessment (not from the baseline check): Azure = failing controls that can be remediated automatically, Purview = baseline areas without an ALSO object
        $az = @(); if ($d.PSObject.Properties['Azure']) { $az = @($d.Azure | Where-Object { $_ }) }
        $pv = @(); if ($d.PSObject.Properties['Purview']) { $pv = @($d.Purview | Where-Object { $_ }) }
        if (-not $open.Count -and -not $az.Count -and -not $pv.Count) { continue }
        $pol = @($open | Where-Object { [string]$_.type -ne 'Tenant-wide setting' }); $set = @($open | Where-Object { [string]$_.type -eq 'Tenant-wide setting' })
        $stale = $false
        if ($checked -and $d.PSObject.Properties['LastChangeUtc'] -and $d.LastChangeUtc) { try { $stale = ([datetime]$d.LastChangeUtc).ToUniversalTime() -gt ([datetime]$checked).ToUniversalTime() } catch { } }
        $items = @($open | ForEach-Object { [pscustomobject]@{ key = [string]$_.key; type = [string]$_.type; name = [string]$_.name; family = [string]$_.family; state = [string]$_.state; detail = [string]$_.detail; new = [bool]$_.new } })
        $items += @($az | ForEach-Object { [pscustomobject]@{ key = "azure|$([string]$_.controlId)".ToLowerInvariant(); type = 'Azure control'; name = "$([string]$_.controlId) $([string]$_.check)"; family = 'Azure'; state = 'Failing'; detail = "$([int]$_.resources) resource(s)$(if ([string]$_.impact -in 'HighImpact', 'Irreversible', 'Paid') { " - $([string]$_.impact): asks for a typed confirmation" })"; new = $false } })
        $items += @($pv | ForEach-Object { [pscustomobject]@{ key = "purview|$([string]$_)".ToLowerInvariant(); type = 'Purview baseline'; name = [string]$_; family = 'Purview'; state = 'Missing'; detail = 'No ALSO baseline object of this kind was found at the last assessment.'; new = $false } })
        $rows.Add([pscustomobject]@{ tenantId = [string]$d.Tenant.TenantId; name = [string]$d.Tenant.DisplayName; checkedUtc = $checked; policies = $pol.Count; settings = $set.Count; azure = $az.Count; purview = $pv.Count; new = @($open | Where-Object { $_.new }).Count; stale = $stale
                families = @($pol | ForEach-Object { [string]$_.family } | Where-Object { $_ } | Select-Object -Unique); items = $items })
    }
    $arr = $rows.ToArray(); $sum = { param($p) [int](($arr | Measure-Object -Property $p -Sum).Sum) }
    [pscustomobject]@{ rows = $arr; customers = $arr.Count; policies = (& $sum 'policies'); settings = (& $sum 'settings'); azure = (& $sum 'azure'); purview = (& $sum 'purview'); items = ((& $sum 'policies') + (& $sum 'settings') + (& $sum 'azure') + (& $sum 'purview')); notRead = $notRead; notChecked = $notChecked }
}

function Set-AsoBaselineAccepted {
    <# Marks deviations as accepted (not reported again) or takes that back. Only keys that are in the stored result are accepted. Returns the number changed. #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Keys, [bool]$On, [string]$Note = '')
    $d = Get-AsoBaselineCheck $Tenant; if (-not $d) { return 0 }
    $acc = [ordered]@{}; if ($d.accepted) { foreach ($p in $d.accepted.PSObject.Properties) { $acc[$p.Name] = $p.Value } }
    $n = 0; $noteT = ([string]$Note).Trim(); if ($noteT.Length -gt 200) { $noteT = $noteT.Substring(0, 200) }
    $c = @{ inPlace = [int]$d.counts.inPlace; missing = 0; different = 0; unreadable = 0; accepted = 0; new = 0 }
    foreach ($i in @($d.items)) {
        if ($i.state -in 'Missing', 'Different' -and @($Keys) -contains [string]$i.key) {
            if ($On -and -not $i.accepted) { $acc[[string]$i.key] = $noteT; $i.accepted = $true; $i.note = $noteT; $i.new = $false; $n++ }
            elseif (-not $On -and $i.accepted) { $acc.Remove([string]$i.key); $i.accepted = $false; $i.note = ''; $n++ }
        }
        if ($i.state -eq 'Unreadable') { $c.unreadable++ } elseif ($i.accepted) { $c.accepted++ } elseif ($i.state -eq 'Missing') { $c.missing++ } else { $c.different++ }
        if ($i.new) { $c.new++ }
    }
    if ($n) { $doc = [ordered]@{ schema = [string]$d.schema; tenantId = [string]$d.tenantId; checkedUtc = (ConvertTo-AsoIsoUtc $d.checkedUtc); triedUtc = (ConvertTo-AsoIsoUtc $d.triedUtc); error = [string]$d.error; counts = $c; items = @($d.items); accepted = $acc }; Save-AsoJson -Object $doc -Path (Get-AsoBaselineCheckFile $Tenant) -Depth 6 }
    $n
}
