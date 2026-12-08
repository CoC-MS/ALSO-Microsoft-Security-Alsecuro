# Drift watch: every customer has an APPROVED BASELINE of its security-critical configuration (Conditional Access, tenant-wide settings,
# Intune tenant settings and compliance, Exchange organisation settings). Each assessment run compares the live tenant with that baseline.
# A change is not silently "accepted" by the next run (unlike the per-run Conditional Access drift): it stays until it is
#   - reverted  (one click, the baseline values are written back through the Clone & Backup engine; a restore point makes it undoable), or
#   - accepted  (the baseline takes the new value).
# Files per customer: drift-baseline.json (a Backup-mode snapshot) and drift-state.json (when each change was first seen; drives notifications).

$script:AsoDriftWatchTypes = @(
    'ConditionalAccessPolicy', 'NamedLocation', 'AuthStrength', 'AuthorizationPolicy', 'AuthorizationPolicyBeta', 'AuthMethodConfig', 'AuthMethodsPolicyRoot',
    'SecurityDefaults', 'CrossTenantDefault', 'DeviceRegistration', 'SharePointSettings', 'AdminConsentRequestPolicy', 'AppManagementPolicy', 'AuthFlowsPolicy',
    'DirectorySetting', 'IntuneTenantSettings', 'EnrollmentRestrictions', 'IntuneCompliancePolicy',
    'ExoOrganization', 'ExoAuditLog', 'ExoTransportConfig', 'ExoExternalInOutlook', 'ExoOutboundSpamPolicy', 'ExoRemoteDomain'
)

function Get-AsoDriftWatchTypes { @($script:AsoDriftWatchTypes | Where-Object { $d = Get-AsoCloneType $_; $d -and $d.Backup -and -not $d.Unsupported }) }
function Get-AsoDriftBaselineFile([string]$TenantId) { Join-Path (Get-AsoTenantDir $TenantId) 'drift-baseline.json' }
function Get-AsoDriftStateFile([string]$TenantId) { Join-Path (Get-AsoTenantDir $TenantId) 'drift-state.json' }
function Get-AsoDriftBaseline([string]$TenantId) { $f = Get-AsoDriftBaselineFile $TenantId; if (Test-Path -LiteralPath $f) { Read-AsoJson $f } else { $null } }

function New-AsoDriftBaseline {
    <# Reads the watched configuration and stores it as the approved baseline (read-only against the tenant). #>
    param([Parameter(Mandatory)]$Tenant, [scriptblock]$OnProgress)
    $doc = Export-AsoTenantSnapshot -Tenant $Tenant -Types (Get-AsoDriftWatchTypes) -Mode Backup -Name "Approved baseline $($Tenant.DisplayName)" -OnProgress $OnProgress
    $doc | Add-Member -NotePropertyName approvedUtc -NotePropertyValue ((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) -Force
    # the types that were actually READ: only these can report 'added' objects (an unreadable type would otherwise show every object as new later)
    $errs = @($doc.errors | ForEach-Object { [string]$_ }); $exoMissing = @($errs | Where-Object { $_ -match '^Exchange Online, Defender for Office 365 and Purview: not signed in' }).Count
    $read = @($doc.types | Where-Object { $d = Get-AsoCloneType ([string]$_); $t = [string]$d.Title; -not ($exoMissing -and (Test-AsoExtType $d)) -and -not @($errs | Where-Object { $_.StartsWith("$($t): ") }).Count })
    $doc | Add-Member -NotePropertyName watchedTypes -NotePropertyValue $read -Force
    Save-AsoJson -Object $doc -Path (Get-AsoDriftBaselineFile $Tenant.TenantId) -Depth 40
    Save-AsoJson -Object ([pscustomobject]@{ items = @() }) -Path (Get-AsoDriftStateFile $Tenant.TenantId) -Depth 6
    Write-AsoLog "Drift baseline approved for $($Tenant.DisplayName): $(@($doc.resources).Count) resources"
    $doc
}

function Get-AsoDriftItems {
    <# Live tenant vs approved baseline. One item per changed / deleted / added object (Id = 'Type|Name', stable across runs). #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Baseline, [scriptblock]$OnProgress)
    $cache = @{}
    $rows = @(Test-AsoTenantAgainstSnapshot -Tenant $Tenant -Snapshot $Baseline -Cache $cache -OnProgress $OnProgress)
    $items = New-Object System.Collections.Generic.List[object]; $unread = New-Object System.Collections.Generic.List[string]
    foreach ($r in $rows) {
        $d = Get-AsoCloneType ([string]$r.Type); $title = if ($d) { [string]$d.Title } else { [string]$r.Type }
        switch ([string]$r.State) {
            'Drifted' { $items.Add([pscustomobject]@{ Id = "$($r.Type)|$($r.Name)"; Change = 'Changed'; Type = [string]$r.Type; Area = $title; Name = [string]$r.Name; Risk = [string]$r.Risk; Detail = [string]$r.Detail; Diff = @($r.Diff | Select-Object -First 40); CanRevert = $true }) }
            'Missing' { $items.Add([pscustomobject]@{ Id = "$($r.Type)|$($r.Name)"; Change = 'Deleted'; Type = [string]$r.Type; Area = $title; Name = [string]$r.Name; Risk = [string]$r.Risk; Detail = $(if ($d -and $d.NoCreate) { 'Removed; this kind of object cannot be created again by ALSecuro' } else { 'Removed since the baseline was approved' }); Diff = @(); CanRevert = -not ($d -and $d.NoCreate) }) }
            'Unreadable' { $u = "$title ($($r.Detail))"; if ($unread -notcontains $u) { $unread.Add($u) } }
        }
    }
    # objects created since the baseline (collections only): matched by id first, then by name.
    # A watched type with no object in the baseline (e.g. no Conditional Access policy at all) is not read by the compare, so read it here.
    $watched = if ($Baseline.PSObject.Properties['watchedTypes']) { @($Baseline.watchedTypes) } else { @($Baseline.types) }
    foreach ($tid in $watched) {
        $d = Get-AsoCloneType ([string]$tid); if (-not $d -or $d.Kind -eq 'singleton' -or $d.Unsupported) { continue }
        if (-not $cache.ContainsKey($d.Id)) { try { $cache[$d.Id] = @(Get-AsoCloneResources -Tenant $Tenant -Type $d) } catch { continue } }
        $base = @($Baseline.resources | Where-Object { [string]$_.type -eq "ALSO.Tenant/$($d.Id)" })
        $ids = @{}; $keys = @{}; foreach ($b in $base) { if ($b.PSObject.Properties['sourceId'] -and $b.sourceId) { $ids[[string]$b.sourceId] = 1 }; $keys[[string]$b.key] = 1 }
        $idp = Get-AsoTypeIdProp $d
        foreach ($it in @($cache[$d.Id])) {
            if (-not $it) { continue }
            $k = [string]$it.$($d.Key); $i = [string]$it.$idp
            if (($i -and $ids.ContainsKey($i)) -or $keys.ContainsKey($k)) { continue }
            $items.Add([pscustomobject]@{ Id = "$($d.Id)|$k"; Change = 'Added'; Type = $d.Id; Area = [string]$d.Title; Name = $k; Risk = [string]$d.Risk; Detail = $(if ($d.Id -eq 'ConditionalAccessPolicy') { "New policy, state: $([string]$it.state)" } else { 'Created since the baseline was approved' }); Diff = @(); CanRevert = $false })
        }
    }
    [pscustomobject]@{ Items = $items.ToArray(); Unreadable = $unread.ToArray() }
}

function Update-AsoDriftState {
    <# Remembers when each drift item was first seen; returns the items with FirstSeenUtc and New (= not seen in the previous run). #>
    param([string]$TenantId, $Items)
    $f = Get-AsoDriftStateFile $TenantId; $old = @{}
    $st = if (Test-Path -LiteralPath $f) { Read-AsoJson $f } else { $null }
    foreach ($x in @($st.items)) { if ($x -and $x.id) { $old[[string]$x.id] = [string]$x.firstSeenUtc } }
    $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $out = foreach ($i in @($Items)) {
        $seen = if ($old.ContainsKey($i.Id)) { $old[$i.Id] } else { $now }
        $i | Add-Member -NotePropertyName FirstSeenUtc -NotePropertyValue $seen -Force
        $i | Add-Member -NotePropertyName New -NotePropertyValue (-not $old.ContainsKey($i.Id)) -Force
        $i
    }
    Save-AsoJson -Object ([pscustomobject]@{ items = @(@($out) | ForEach-Object { [pscustomobject]@{ id = $_.Id; firstSeenUtc = $_.FirstSeenUtc } }) }) -Path $f -Depth 6
    @($out)
}

function Invoke-AsoDriftWatchAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'DriftWatch' -Title 'Drift watch: changes against the approved baseline' -Tenant $Tenant
    $base = Get-AsoDriftBaseline $Tenant.TenantId
    if (-not $base) {
        try { $base = New-AsoDriftBaseline -Tenant $Tenant }
        catch { $res.Status = 'Failed'; $res.Notes.Add("The baseline could not be read: $(Get-AsoErrText $_)"); return $res }
        $res.Notes.Add("First run: the current configuration was approved as the baseline ($(@($base.resources).Count) objects). Changes are shown from the next run. Use Approve baseline on the Alerts page after planned changes.")
        foreach ($e in @($base.errors)) { $res.Notes.Add("Not watched (could not be read): $e") }
        $items = @(); $unread = @()
    } else {
        $dr = Get-AsoDriftItems -Tenant $Tenant -Baseline $base
        $items = @(Update-AsoDriftState -TenantId $Tenant.TenantId -Items $dr.Items); $unread = @($dr.Unreadable)
        if ($unread.Count) {
            $res.Notes.Add("Not compared this run (could not be read): $($unread -join '; ')")
            if (@($unread | Where-Object { $_ -notmatch 'Not signed in to Exchange' }).Count -and $res.Status -eq 'Completed') { $res.Status = 'Partial' }   # a missing Exchange sign-in is a known, explained gap
        }
        $nw = @((Get-AsoDriftWatchTypes) | Where-Object { @($base.types) -notcontains $_ -or ($base.PSObject.Properties['watchedTypes'] -and @($base.watchedTypes) -notcontains $_) } | ForEach-Object { (Get-AsoCloneType $_).Title })
        if ($nw.Count) { $res.Notes.Add("Not in the approved baseline yet (could not be read when it was approved, or added in a newer ALSecuro version): $($nw -join ', '). Approve the baseline again to watch them.") }
    }
    $hi = @($items | Where-Object { $_.Risk -eq 'High' -or $_.Type -eq 'ConditionalAccessPolicy' })
    $res.Kpis.Add((New-AsoKpi 'driftItems' 'Changes since the approved baseline' $items.Count $(if ($hi.Count) { 'bad' } elseif ($items.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'driftChanged' 'Changed' @($items | Where-Object Change -eq 'Changed').Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'driftDeleted' 'Deleted' @($items | Where-Object Change -eq 'Deleted').Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'driftAdded' 'Added' @($items | Where-Object Change -eq 'Added').Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'baselineObjects' 'Objects in the baseline' @($base.resources).Count 'info'))
    foreach ($g in ($items | Group-Object Area)) {
        $sev = if (@($g.Group | Where-Object { $_.Type -eq 'ConditionalAccessPolicy' -or $_.Risk -eq 'High' }).Count) { 'High' } else { 'Medium' }
        $res.Findings.Add((New-AsoFinding -Severity $sev -Title "Configuration drift: $($g.Name)" -Detail ((@($g.Group | Select-Object -First 6 | ForEach-Object { "$($_.Change): $($_.Name)" })) -join '; ') -Count $g.Count -Key 'drift' -Recommendation 'Revert it on the Alerts page (Configuration drift) if the change was not planned, or approve it as the new baseline.'))
    }
    $res.Tables.Add((New-AsoTable 'drift' 'Changes since the approved baseline' @((New-AsoCol Change 'Change' badge), (New-AsoCol Area 'Area'), (New-AsoCol Name 'Object'), (New-AsoCol Detail 'Detail'), (New-AsoCol Risk 'Risk' badge), (New-AsoCol FirstSeenUtc 'First seen' date)) `
            @($items | Sort-Object @{e = { if ($_.Type -eq 'ConditionalAccessPolicy') { 0 } else { 1 } } }, Area, Name | Select-Object Id, Change, Type, Area, Name, Detail, Risk, FirstSeenUtc, New, CanRevert)))
    $diffs = @($items | Where-Object { @($_.Diff).Count } | ForEach-Object { $i = $_; @($i.Diff) | ForEach-Object { [pscustomobject]@{ Area = $i.Area; Object = $i.Name; Property = $_.Property; Baseline = [string]$_.Desired; Now = [string]$_.Current } } })
    $res.Tables.Add((New-AsoTable 'diff' 'What changed (property by property)' @((New-AsoCol Area 'Area'), (New-AsoCol Object 'Object'), (New-AsoCol Property 'Property'), (New-AsoCol Baseline 'Approved baseline'), (New-AsoCol Now 'Now')) $diffs))
    $res | Add-Member -NotePropertyName BaselineUtc -NotePropertyValue ([string]$(if ($base.approvedUtc) { $base.approvedUtc } else { $base.createdUtc })) -Force
    $res
}

function Invoke-AsoDriftRevert {
    <# Writes the baseline values back for the chosen drift items (Changed / Deleted). Added objects are never deleted here. Returns outcome rows. #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Ids, [switch]$WhatIf, [scriptblock]$OnProgress)
    $base = Get-AsoDriftBaseline $Tenant.TenantId; if (-not $base) { throw 'No approved baseline for this customer yet - run an assessment first.' }
    $rows = @(Test-AsoTenantAgainstSnapshot -Tenant $Tenant -Snapshot $base -OnProgress $OnProgress | Where-Object { $_.State -in 'Missing', 'Drifted' -and $Ids -contains "$($_.Type)|$($_.Name)" })
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($id in $Ids) { if (-not @($rows | Where-Object { "$($_.Type)|$($_.Name)" -eq $id }).Count) { $out.Add([pscustomobject]@{ Type = ($id -split '\|')[0]; Name = ($id -split '\|', 2)[-1]; Outcome = 'Skipped'; Detail = 'Nothing to revert: it already matches the baseline, or it is a new object (approve it, or remove it with Remediation / Deployment > Delete).' }) } }
    if ($rows.Count) { foreach ($r in @(Invoke-AsoCloneApply -Tenant $Tenant -Rows $rows -Snapshot $base -IncludeDrifted -WhatIf:$WhatIf -OnProgress $OnProgress)) { $out.Add($r) } }
    $out.ToArray()
}

function Approve-AsoDriftItems {
    <# The baseline takes the live value of the chosen items (all = a fresh baseline). #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Ids, [switch]$All, [scriptblock]$OnProgress)
    $base = Get-AsoDriftBaseline $Tenant.TenantId
    if ($All -or -not $base) {
        $before = if ($base) { @($base.resources | Sort-Object type, key) | ConvertTo-Json -Depth 40 -Compress } else { '' }
        $d = New-AsoDriftBaseline -Tenant $Tenant -OnProgress $OnProgress
        $after = @($d.resources | Sort-Object type, key) | ConvertTo-Json -Depth 40 -Compress
        if ($before -cne $after) { Write-AsoDriftBaselineChange $Tenant }
        return "New baseline approved ($(@($d.resources).Count) objects)."
    }
    $types = @($Ids | ForEach-Object { ($_ -split '\|')[0] } | Select-Object -Unique)
    $live = Export-AsoTenantSnapshot -Tenant $Tenant -Types $types -Mode Backup -OnProgress $OnProgress
    $res = New-Object System.Collections.Generic.List[object]; foreach ($r in @($base.resources)) { $res.Add($r) }
    $n = 0
    foreach ($id in $Ids) {
        $t, $name = $id -split '\|', 2; $rt = "ALSO.Tenant/$t"
        $old = @($res | Where-Object { [string]$_.type -eq $rt -and [string]$_.key -eq $name })
        $sid = @($old | ForEach-Object { if ($_.PSObject.Properties['sourceId']) { [string]$_.sourceId } } | Where-Object { $_ })
        foreach ($o in $old) { [void]$res.Remove($o) }
        $new = @($live.resources | Where-Object { [string]$_.type -eq $rt -and ([string]$_.key -eq $name -or ($_.PSObject.Properties['sourceId'] -and $sid -contains [string]$_.sourceId)) })
        foreach ($x in $new) { $res.Add($x) }
        $n++
    }
    $before = @($base.resources | Sort-Object type, key) | ConvertTo-Json -Depth 40 -Compress
    $base.resources = $res.ToArray()
    if (@($base.types) -notcontains $null) { $base.types = @(@($base.types) + $types | Select-Object -Unique) }
    Save-AsoJson -Object $base -Path (Get-AsoDriftBaselineFile $Tenant.TenantId) -Depth 40
    if ($before -cne (@($base.resources | Sort-Object type, key) | ConvertTo-Json -Depth 40 -Compress)) { Write-AsoDriftBaselineChange $Tenant }
    "$n change(s) approved into the baseline."
}

function Write-AsoDriftBaselineChange($Tenant) {
    try { [void](Add-AsoChangeLogEntry -Kind 'Drift baseline approved' -TenantId ([string]$Tenant.TenantId) -Customer ([string]$Tenant.DisplayName) -Counts @{ Updated = 1 }) }
    catch { Write-AsoLog "Change log: drift baseline approval could not be recorded: $($_.Exception.Message)" 'ERROR' }
}
