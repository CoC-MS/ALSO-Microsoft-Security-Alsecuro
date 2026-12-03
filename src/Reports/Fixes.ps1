# "How to fix" for every report finding: automatic in ALSecuro (with a link to the right remediation screen) or manual steps with direct, tenant-specific portal links.
# Sources: config/tenant-settings-apply.json (tenant-wide settings ALSecuro can change), config/azure-remediation-controls.json (Azure controls ALSecuro can fix),
# config/remediation-map.json + remediation-guides.json (policy packages and guides), config/manual-fixes.json (manual steps for the rest).

$script:AsoFixCfg = $null
function Get-AsoFixConfig {
    if (-not $script:AsoFixCfg) {
        $root = Get-AsoRoot
        $ts = @{}; foreach ($s in @((Read-AsoJson (Join-Path $root 'config/tenant-settings-apply.json')).settings)) { $ts[[string]$s.key] = $s }
        $az = @{}; $azc = (Read-AsoJson (Join-Path $root 'config/azure-remediation-controls.json')).controls; if ($azc) { foreach ($p in $azc.PSObject.Properties) { $az[$p.Name] = $p.Value } }
        $mf = Read-AsoJson (Join-Path $root 'config/manual-fixes.json')
        $man = @{}; if ($mf -and $mf.keys) { foreach ($p in $mf.keys.PSObject.Properties) { $man[$p.Name] = $p.Value } }
        $script:AsoFixCfg = @{ Ts = $ts; Az = $az; Man = $man; Titles = @($(if ($mf) { $mf.titles })); AzGeneric = $(if ($mf) { $mf.azure } else { $null }); Rules = @(Get-AsoRemediationRules) }
    }
    $script:AsoFixCfg
}

function ConvertTo-AsoTenantPortalUrl([string]$Url, [string]$TenantId) {
    # open the portal in the customer's tenant (partners with GDAP land in the right directory)
    if (-not $Url -or -not $TenantId) { return $Url }
    if ($Url -match '^https://(entra|intune)\.microsoft\.com/#') { return $Url -replace '^(https://(entra|intune)\.microsoft\.com)/#', "`$1/$TenantId/#" }
    if ($Url -match '^https://portal\.azure\.com/#(?!@)') { return $Url -replace '^https://portal\.azure\.com/#', "https://portal.azure.com/#@$TenantId/" }
    if ($Url -match '^https://security\.microsoft\.com/' -and $Url -notmatch '[?&]tid=') { return $Url + $(if ($Url.Contains('?')) { '&' } else { '?' }) + "tid=$TenantId" }
    $Url
}

$script:AsoFixApp = @{
    settings   = @{ Label = 'Fix in ALSecuro: Tenant-wide settings'; Where = 'Remediation / Deployment > Guided deployment / remediation > Tenant-wide settings (preview first, the previous value is saved for Undo)' }
    azure      = @{ Label = 'Fix in ALSecuro: Azure remediation'; Where = 'Remediation / Deployment > Guided deployment / remediation > Azure remediation (preview first, a rollback snapshot is saved)' }
    breakglass = @{ Label = 'Fix in ALSecuro: Break-glass accounts'; Where = 'Remediation / Deployment > Guided deployment / remediation > Break-glass accounts' }
    guided     = @{ Label = 'Fix in ALSecuro: Guided deployment / remediation'; Where = 'Remediation / Deployment > Guided deployment / remediation (Conditional Access created OFF, Intune policies unassigned, every deployment can be undone)' }
}

function New-AsoFix([string]$Mode, [string]$Text, [string]$App, [string]$TenantId, $Steps, $Links) {
    $a = if ($App) { $script:AsoFixApp[$App] } else { $null }
    [pscustomobject]@{
        Mode  = $Mode   # auto | partial | manual
        Text  = $Text
        App   = $(if ($a) { [pscustomobject]@{ Label = $a.Label; Where = $a.Where; Href = "/#packages?fix=$App$(if ($TenantId) { "&t=$TenantId" })" } } else { $null })
        Steps = @($Steps | Where-Object { $_ } | ForEach-Object { [string]$_ })
        Links = @($Links | Where-Object { $_ -and $_.Url } | ForEach-Object { [pscustomobject]@{ Label = [string]$_.Label; Url = (ConvertTo-AsoTenantPortalUrl ([string]$_.Url) $TenantId) } } | Group-Object Url | ForEach-Object { $_.Group[0] })
    }
}
function ConvertTo-AsoFixLinks($Pairs) { @($Pairs | Where-Object { $_ } | ForEach-Object { if ($_ -is [array] -or $_ -is [System.Collections.IList]) { [pscustomobject]@{ Label = [string]$_[0]; Url = [string]$_[1] } } else { [pscustomobject]@{ Label = [string]$_.text; Url = [string]$_.url } } }) }

function Get-AsoFindingFix {
    <# The fix for ONE finding of a stored result. #>
    param([Parameter(Mandatory)]$Result, [Parameter(Mandatory)]$Finding)
    $cfg = Get-AsoFixConfig; $tid = [string]$Result.TenantId; $key = [string]$Finding.Key; $rid = [string]$Result.Id
    $portal = @(Get-AsoReportPortalLinks -TenantId $tid -ResultId $rid | ForEach-Object { [pscustomobject]@{ Label = $_.Label; Url = $_.Url } })
    $rec = [string]$Finding.Recommendation; if ($rec -match 'fix plan|How to fix|Remediate \(interactive\)') { $rec = '' }

    if ($rid -eq 'TenantSettings' -and $key) {
        $row = @(@($Result.Tables | Where-Object { $_.Id -eq 'settings' })[0].Rows | Where-Object { [string]$_.Key -eq $key })[0]
        $rowLink = if ($row -and $row.Link) { [pscustomobject]@{ Label = 'Open the setting in the portal'; Url = [string]$row.Link } } else { $null }
        $m = $cfg.Man[$key]
        if ($cfg.Ts.ContainsKey($key)) {
            $s = $cfg.Ts[$key]
            return New-AsoFix 'auto' "ALSecuro can set this for you: '$([string]$s.options.recommended.label)'." 'settings' $tid @() $(if ($rowLink) { @($rowLink) } else { @($portal | Select-Object -First 1) })
        }
        if ($m -and $m.auto) { return New-AsoFix 'auto' 'ALSecuro can fix this for you.' ([string]$m.auto) $tid @() (@($rowLink) + @(ConvertTo-AsoFixLinks $m.links)) }
        if ($m) { return New-AsoFix 'manual' 'Not automated in ALSecuro yet - change it in the portal:' '' $tid @($m.steps) (@($rowLink) + @(ConvertTo-AsoFixLinks $m.links)) }
        return New-AsoFix 'manual' 'Not automated in ALSecuro yet - change it in the portal.' '' $tid @($(if ($row -and $row.Why) { [string]$row.Why }), $rec) (@($rowLink) + $portal)
    }

    if ($rid -eq 'AzureBaseline') {
        $area = ([string]$Finding.Title) -replace '^Azure:\s*', ''
        $byc = @(@($Result.Tables | Where-Object { $_.Id -eq 'bycontrol' })[0].Rows | Where-Object { [string]$_.Area -eq $area })
        $auto = @($byc | Where-Object { $cfg.Az.ContainsKey([string]$_.ControlId) }); $man = @($byc | Where-Object { -not $cfg.Az.ContainsKey([string]$_.ControlId) })
        $azLinks = @(ConvertTo-AsoFixLinks $cfg.AzGeneric.links)
        $steps = @(foreach ($c in ($man | Select-Object -First 12)) { "$($c.ControlId) $($c.ControlName)$(if ($c.Resources) { " ($($c.Resources) resource(s))" }): $(if ($c.Hint -and [string]$c.Hint -notmatch 'Remediation / Deployment|Remediate \(interactive\)') { $c.Hint } else { 'change the resource setting in the Azure portal (see the control in the Failing controls table)' })" })
        if ($man.Count -gt 12) { $steps += "+ $($man.Count - 12) more control(s) - see the 'Failing controls' table." }
        if ($man.Count) { $steps += @($cfg.AzGeneric.steps) }
        $autoTxt = if ($auto.Count) { "Automatic in ALSecuro: $((@($auto | ForEach-Object { [string]$_.ControlId }) | Select-Object -Unique) -join ', ')." } else { '' }
        if ($auto.Count -and -not $man.Count) { return New-AsoFix 'auto' $autoTxt 'azure' $tid @() $azLinks }
        if ($auto.Count) { return New-AsoFix 'partial' "$autoTxt The other controls in this area are manual:" 'azure' $tid $steps $azLinks }
        return New-AsoFix 'manual' 'Not automated in ALSecuro yet - fix in the Azure portal:' '' $tid $(if ($steps.Count) { $steps } else { @($rec) + @($cfg.AzGeneric.steps) }) $azLinks
    }

    if ($rid -eq 'Exchange' -and $key -eq 'mdoGaps') {
        # organisation settings (auditing, modern authentication, SMTP AUTH, External tag...) are Tenant-wide settings; the policy gaps are fixed with the Standard preset or the ALSO Exchange baseline
        $gaps = @(@($Result.Tables | Where-Object { $_.Id -eq 'mdo' })[0].Rows | Where-Object { [string]$_.Status -eq 'Gap' })
        $auto = @($gaps | Where-Object { $_.Key -and $cfg.Ts.ContainsKey([string]$_.Key) }); $other = @($gaps | Where-Object { -not ($_.Key -and $cfg.Ts.ContainsKey([string]$_.Key)) })
        if ($auto.Count) {
            $txt = "Automatic in ALSecuro (Tenant-wide settings): $((@($auto | ForEach-Object { [string]$_.Setting })) -join '; ')."
            if (-not $other.Count) { return New-AsoFix 'auto' $txt 'settings' $tid @() @($portal | Select-Object -First 1) }
            return New-AsoFix 'partial' "$txt The other gaps:" 'settings' $tid (@($other | Select-Object -First 12 | ForEach-Object { "$($_.Area): $($_.Setting) (now: $($_.Current); recommended: $($_.Recommended))" }) + @($(if ($rec) { $rec }))) $portal
        }
    }
    # findings without a key that a tenant-wide setting fixes (for example "SMS sign-in method enabled")
    $tm = @($cfg.Titles | Where-Object { [string]$_.area -eq $rid -and ([string]$Finding.Title).IndexOf([string]$_.match, [StringComparison]::OrdinalIgnoreCase) -ge 0 })[0]
    $tmFix = if ($tm) { New-AsoFix 'auto' ([string]$tm.text) ([string]$tm.auto) $tid @() @($portal | Select-Object -First 1) } else { $null }
    if ($tmFix -and -not @($cfg.Rules | Where-Object { $_.area -eq $rid -and $_.title -and [regex]::IsMatch([string]$Finding.Title, [string]$_.title) }).Count) { return $tmFix }
    # every other area: ALSO policy packages (automatic) and guides (manual) from the remediation map
    $pkg = @(); $guides = @()
    foreach ($rule in ($cfg.Rules | Where-Object { $_.area -eq $rid })) {
        $hit = if ($rule.key) { $key -eq [string]$rule.key } elseif ($rule.keys) { @($rule.keys) -contains $key } elseif ($rule.title) { [regex]::IsMatch([string]$Finding.Title, [string]$rule.title) } else { $false }
        if (-not $hit) { continue }
        foreach ($a in @($rule.actions)) { if ($a.kind -eq 'package') { $pkg += [string]$a.label } elseif ($a.kind -eq 'manual' -and $a.guide) { $g = Get-AsoRemediationGuide ([string]$a.guide); if ($g) { $guides += $g } } }
    }
    $gSteps = @($guides | ForEach-Object { @($_.steps) }); $gLinks = @($guides | ForEach-Object { ConvertTo-AsoFixLinks $_.links })
    $m = if ($key) { $cfg.Man[$key] } else { $null }; if ($m) { $gSteps += @($m.steps); $gLinks += @(ConvertTo-AsoFixLinks $m.links) }
    if ($rec -and $rec -notmatch 'Remediation / Deployment|Packages & Fixes') { $gSteps = @($rec) + @($gSteps) }   # the finding's own advice stays visible inside the fix box
    if ($pkg.Count) { return New-AsoFix $(if ($gSteps.Count) { 'partial' } else { 'auto' }) "Automatic in ALSecuro (if the customer's licence covers it): $((@($pkg | Select-Object -Unique)) -join '; ')." 'guided' $tid $(if ($gSteps.Count) { @('Also do by hand:') + $gSteps }) (@($gLinks) + $portal) }
    New-AsoFix 'manual' 'Manual - use the portal:' '' $tid $gSteps (@($gLinks) + $portal)
}

function Add-AsoReportFixes {
    <# A copy of the result for a report: every finding carries .Fix, and the Azure / tenant-settings / Exchange protection tables get a "Fix in ALSecuro" column. The stored result is not changed. #>
    param([Parameter(Mandatory)]$Result)
    $cfg = Get-AsoFixConfig
    $fs = @(foreach ($f in $Result.Findings) { $c = $f | Select-Object *; if ([string]$f.Severity -ne 'Info') { try { $c | Add-Member -NotePropertyName Fix -NotePropertyValue (Get-AsoFindingFix -Result $Result -Finding $f) -Force } catch { } }; $c })
    $tbls = @(foreach ($t in $Result.Tables) {
            $col = $null; $val = $null
            if ($Result.Id -eq 'AzureBaseline' -and $t.Id -in 'bycontrol', 'findings', 'allchecks') { $col = 'AsoFix'; $val = { param($r) if ([string]$r.Status -in 'Compliant', 'NotApplicable') { '' } elseif ($cfg.Az.ContainsKey([string]$r.ControlId)) { 'Automatic (Azure remediation)' } else { 'Manual (Azure portal)' } } }
            elseif ($Result.Id -eq 'AzureBaseline' -and $t.Id -eq 'mdcrecs') { $col = 'AsoFix'; $val = { param($r) 'Manual (Defender for Cloud)' } }
            elseif ($Result.Id -eq 'TenantSettings' -and $t.Id -eq 'settings') { $col = 'AsoFix'; $val = { param($r) if ([string]$r.Status -ne 'Drift') { '' } elseif ($cfg.Ts.ContainsKey([string]$r.Key) -or ($cfg.Man[[string]$r.Key] -and $cfg.Man[[string]$r.Key].auto)) { 'Automatic (ALSecuro)' } else { 'Manual (portal)' } } }
            elseif ($Result.Id -eq 'Exchange' -and $t.Id -eq 'mdo') { $col = 'AsoFix'; $val = { param($r) if ([string]$r.Status -ne 'Gap') { '' } elseif ($r.Key -and $cfg.Ts.ContainsKey([string]$r.Key)) { 'Automatic (ALSecuro)' } else { 'Preset policy / ALSO baseline' } } }
            if (-not $col) { $t; continue }
            $rows = @(foreach ($r in $t.Rows) { $x = $r | Select-Object *; $x | Add-Member -NotePropertyName $col -NotePropertyValue (& $val $r) -Force; $x })
            $cols = @($t.Columns) + @([pscustomobject]@{ key = $col; label = 'Fix in ALSecuro'; type = 'text' })
            $n = $t | Select-Object *; $n.Rows = $rows; $n.Columns = $cols; $n
        })
    $o = $Result | Select-Object *; $o.Findings = $fs; $o.Tables = $tbls; $o
}
