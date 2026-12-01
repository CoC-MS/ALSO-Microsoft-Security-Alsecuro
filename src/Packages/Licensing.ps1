# Licence detection per tenant + licensing-guide parsing (read live from the synced policy repos) -> recommended package tier per family.

$script:AsoLicMap = $null
function Get-AsoLicMap { if (-not $script:AsoLicMap) { $script:AsoLicMap = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/license-map.json') }; $script:AsoLicMap }
function Get-AsoPackageFamilies { @((Read-AsoJson (Join-Path (Get-AsoRoot) 'config/packages.json')).families) }
function Get-AsoPackageFamily([string]$Id) { Get-AsoPackageFamilies | Where-Object { $_.id -eq $Id } | Select-Object -First 1 }

function Test-AsoAnyLike([string]$Text, [object[]]$Patterns) { foreach ($p in @($Patterns)) { if ($Text -like $p) { return $true } }; $false }

function Get-AsoLicenseProfile {
    <# Reads /subscribedSkus and returns the tenant's licence profile: base plan, add-ons, capabilities, raw SKUs. #>
    param([Parameter(Mandatory)]$Tenant)
    $map = Get-AsoLicMap
    $skus = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/subscribedSkus')
    # 'Warning' = in grace period, still licensed. Units may be 0 for suspended SKUs only.
    $active = @($skus | Where-Object { $_.capabilityStatus -in 'Enabled', 'Warning' -and ([int]$_.prepaidUnits.enabled + [int]$_.prepaidUnits.warning) -gt 0 })
    $plans = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $active) { foreach ($p in @($s.servicePlans)) { if ($p.provisioningStatus -eq 'Success') { [void]$plans.Add([string]$p.servicePlanName) } } }
    $bases = @($map.bases | Where-Object { $b = $_; @($active | Where-Object { Test-AsoAnyLike ([string]$_.skuPartNumber) $b.skuPatterns }).Count -gt 0 } | Sort-Object rank -Descending)
    $base = $bases | Select-Object -First 1; $inferred = $false
    if (-not $base -and $map.inference) {
        foreach ($rule in $map.inference.rules) { if (@($rule.allPlans | Where-Object { -not $plans.Contains($_) }).Count -eq 0) { $base = $map.bases | Where-Object { $_.id -eq $rule.base } | Select-Object -First 1; $inferred = $true; break } }
    }
    $matchedSkus = @($active | Where-Object { $s = $_; (@($map.bases) + @($map.addons) | Where-Object { Test-AsoAnyLike ([string]$s.skuPartNumber) $_.skuPatterns }).Count -gt 0 } | ForEach-Object { [string]$_.skuPartNumber })
    $unmatched = @($active | Where-Object { $matchedSkus -notcontains [string]$_.skuPartNumber } | ForEach-Object { [string]$_.skuPartNumber })
    $addons = New-Object System.Collections.Generic.List[string]
    foreach ($a in $map.addons) {
        $hit = @($active | Where-Object { Test-AsoAnyLike ([string]$_.skuPartNumber) $a.skuPatterns }).Count -gt 0
        if (-not $hit -and $a.servicePlansAll) { $hit = @($a.servicePlansAll | Where-Object { -not $plans.Contains($_) }).Count -eq 0 }
        if (-not $hit -and $a.servicePlansAny) { foreach ($sp in $a.servicePlansAny) { if (@($plans | Where-Object { $_ -like $sp }).Count) { $hit = $true; break } } }
        if ($hit) { $addons.Add($a.id) }
    }
    $evidence = New-Object System.Collections.Generic.List[string]
    if ($base) { $bsk = @($active | Where-Object { Test-AsoAnyLike ([string]$_.skuPartNumber) $base.skuPatterns } | ForEach-Object { [string]$_.skuPartNumber }); $evidence.Add($(if ($bsk.Count) { "$($base.label): SKU $($bsk -join ', ')" } else { "$($base.label): inferred from service plans" })) }
    foreach ($a in $addons) { $am = $map.addons | Where-Object { $_.id -eq $a } | Select-Object -First 1; $ask = @($active | Where-Object { Test-AsoAnyLike ([string]$_.skuPartNumber) $am.skuPatterns } | ForEach-Object { [string]$_.skuPartNumber }); $evidence.Add("$($am.label): SKU $($ask -join ', ')") }
    $caps = @($map.capabilities.PSObject.Properties | Where-Object { $c = $_; @($c.Value | Where-Object { $plans.Contains($_) }).Count -gt 0 } | ForEach-Object { $_.Name })
    $override = [string]$Tenant.LicenseOverride
    $overridden = $false
    if ($override) {
        $parts = @($override -split '[+,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $ob = $map.bases | Where-Object { $parts -contains $_.id } | Select-Object -First 1
        if ($ob) { $base = $ob }; $addons = New-Object System.Collections.Generic.List[string]; foreach ($p in $parts) { if ($map.addons | Where-Object { $_.id -eq $p }) { $addons.Add($p) } }; $overridden = $true
    }
    [pscustomobject]@{
        Base = $(if ($base) { [string]$base.id } else { '' }); BaseLabel = $(if ($base) { [string]$base.label } else { 'None detected' }); BaseRank = $(if ($base) { [int]$base.rank } else { 0 })
        Version = [int]$map.version; Evidence = @($evidence); Addons = @($addons); Capabilities = $caps; Overridden = $overridden; Inferred = $inferred; Unmatched = $unmatched; ActiveSkus = @($active | ForEach-Object { [string]$_.skuPartNumber })
        Skus = @($skus | ForEach-Object { [pscustomobject]@{ Sku = [string]$_.skuPartNumber; Status = [string]$_.capabilityStatus; Purchased = [int]$_.prepaidUnits.enabled; Assigned = [int]$_.consumedUnits } })
    }
}

function Get-AsoEffectiveAddons($Profile) {
    # Higher plans include add-ons: E5 includes Defender + Purview suites functionality, E7 includes all.
    $map = Get-AsoLicMap; $set = New-Object System.Collections.Generic.HashSet[string]; foreach ($a in @($Profile.Addons)) { [void]$set.Add($a) }
    $b = $map.bases | Where-Object { $_.id -eq $Profile.Base } | Select-Object -First 1
    if ($b -and $b.implies) { foreach ($i in $b.implies) { [void]$set.Add($i) } }
    @($set)
}

function Get-AsoLicenseGuide {
    <# Parses the licensing guide tables of a family's synced README. Returns rows { Tier; License; Support; Base; Addons; Mode }. #>
    param([Parameter(Mandatory)]$Family)
    $src = Get-AsoPolicySources | Where-Object { $_.id -eq $Family.source } | Select-Object -First 1
    $root = if ($src) { Get-AsoSourceContent $src } else { $null }
    if (-not $root) { return @() }
    $readme = Join-Path $root 'README.md'; if (-not (Test-Path $readme)) { return @() }
    $lines = Get-Content $readme -Encoding UTF8
    $tierKeys = @($Family.tierOrder)
    $rows = New-Object System.Collections.Generic.List[object]; $tier = $null; $inGuide = $false
    foreach ($l in $lines) {
        if ($l -match '^#{2,4}\s') {
            if ($l -match '(?i)licens') { $inGuide = $true }
            $best = $null; $pos = 99999
            foreach ($k in $tierKeys) { $m = [regex]::Match($l, "(?<![A-Za-z0-9])$([regex]::Escape($k))(?![A-Za-z0-9])"); if ($m.Success -and $m.Index -lt $pos) { $best = $k; $pos = $m.Index } }
            if ($best) { $tier = $best } elseif ($l -match '^#{2,3}\s' -and $l -notmatch '(?i)licens') { $tier = $null }
            continue
        }
        if (-not $tier -or $l -notmatch '^\|') { continue }
        $cells = @($l.Trim().Trim('|') -split '\|' | ForEach-Object { $_.Trim() })
        if ($cells.Count -lt 2 -or $cells[0] -match '^[-: ]+$' -or $cells[0] -match '^(License|Licence)$') { continue }
        $lic = $cells[0] -replace '\*', ''
        $baseM = $null; $bp = 99999
        foreach ($pair in @(@('E7', 'Microsoft 365 E7|\bE7\b'), @('E5', 'Microsoft 365 E5|\bE5\b'), @('E3', 'Microsoft 365 E3|\bE3\b'), @('BP', 'Business Premium'), @('F3', '\bF3\b'), @('F1', '\bF1\b'))) {
            $m = [regex]::Match($lic, $pair[1]); if ($m.Success -and $m.Index -lt $bp) { $baseM = $pair[0]; $bp = $m.Index }
        }
        if (-not $baseM) { continue }
        $addons = @(); foreach ($pair in @(@('DefenderSuite', 'Defender Suite'), @('PurviewSuite', 'Purview Suite'), @('Agent365', 'Agent 365'), @('IntuneSuite', 'Intune Suite'))) { if ($lic -match $pair[1]) { $addons += $pair[0] } }
        $sup = if ($cells[1] -match '✅') { 'Full' } elseif ($cells[1] -match '⚠') { 'Limited' } elseif ($cells[1] -match '❌') { 'None' } else { 'Full' }
        $rows.Add([pscustomobject]@{ Tier = $tier; License = $lic; Support = $sup; Base = $baseM; Addons = $addons; Mode = $(if ($lic -match 'and/or') { 'Any' } else { 'All' }); Note = $cells[1] })
    }
    $rows.ToArray()
}

function Resolve-AsoPackageTier {
    <# Which package tier of a family fits this licence profile, according to the family's own guide. #>
    param([Parameter(Mandatory)]$Family, [Parameter(Mandatory)]$Profile)
    $res = [ordered]@{ Family = $Family.id; Tier = ''; Support = ''; Evidence = ''; Reason = ''; Eligible = $true }
    $eff = @(Get-AsoEffectiveAddons $Profile)
    if ($Family.needsAddon -and ($eff -notcontains $Family.needsAddon)) { $res.Eligible = $false; $res.Reason = "Needs $($Family.needsAddon) (E5-class licence)."; if ($Profile.Base -in 'E5', 'E7') { $res.Eligible = $true } else { return [pscustomobject]$res } }
    if ($Family.serverTag) {
        $res.Tier = 'ALL'; $res.Support = 'Full'
        $tag = if ($Profile.BaseRank -ge 4) { 'MDES' } elseif ($Profile.Base -eq 'BP') { 'MDBS' } else { '' }
        $res.Evidence = "Variant tag $tag (from Linux/Windows Server guide: Business Premium -> MDBS, E3/E5/E7 -> MDES)"; $res.Reason = $tag
        if (-not $tag) { $res.Eligible = $false; $res.Reason = 'No Microsoft 365 plan that includes Defender for servers licensing detected.' }
        return [pscustomobject]$res
    }
    if (-not $Family.guide -or $Family.tierOrder.Count -le 1) { $res.Tier = [string]$Family.defaultTier; $res.Support = 'Full'; $res.Evidence = 'Single package'; return [pscustomobject]$res }
    $guide = @(Get-AsoLicenseGuide -Family $Family)
    if (-not $guide.Count) { $res.Tier = [string]$Family.defaultTier; $res.Support = 'Unknown'; $res.Reason = 'Licensing guide not found in the synced repo; defaulted to the lowest tier. Check the repo README.'; return [pscustomobject]$res }
    $map = Get-AsoLicMap; $rank = @{}; foreach ($b in $map.bases) { $rank[$b.id] = [int]$b.rank }
    $matches = @($guide | Where-Object {
            $r = $_
            if ($Profile.BaseRank -lt [int]$rank[$r.Base]) { return $false }
            if (-not $r.Addons.Count) { return $true }
            if ($r.Mode -eq 'Any') { return @($r.Addons | Where-Object { $eff -contains $_ }).Count -gt 0 }
            @($r.Addons | Where-Object { $eff -notcontains $_ }).Count -eq 0
        })
    $order = @($Family.tierOrder)
    $pick = $null
    foreach ($sup in 'Full', 'Limited') {
        $cand = @($matches | Where-Object Support -eq $sup | Sort-Object { [array]::IndexOf($order, $_.Tier) } -Descending)
        if ($cand.Count) { $pick = $cand[0]; break }
    }
    if (-not $pick) { $res.Eligible = $false; $res.Reason = "No row in the $($Family.title) licensing guide matches '$($Profile.BaseLabel) + $(@($Profile.Addons) -join ', ')'."; return [pscustomobject]$res }
    $res.Tier = $pick.Tier; $res.Support = $pick.Support; $res.Evidence = $pick.License; $res.Reason = $pick.Note
    [pscustomobject]$res
}

function Get-AsoDeviceOsCounts($Tenant) {
    $d = Get-AsoResult $Tenant.TenantId 'Devices'; if (-not $d) { return $null }
    $t = @($d.Tables | Where-Object { $_.Id -eq 'intune' })[0]; $c = @{}
    foreach ($r in @($t.Rows)) { $os = [string]$r.OS; if (-not $c.ContainsKey($os)) { $c[$os] = 0 }; $c[$os]++ }
    $c
}

function Get-AsoPackageRecommendations {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Profile)
    $osc = Get-AsoDeviceOsCounts $Tenant
    foreach ($f in Get-AsoPackageFamilies) {
        $r = Resolve-AsoPackageTier -Family $f -Profile $Profile
        $applies = if ($f.os -and $osc) { if (($f.os -eq 'Windows Server') -or ($f.os -eq 'Linux')) { 'Check servers' } elseif ($osc.ContainsKey($f.os) -and $osc[$f.os] -gt 0) { "$($osc[$f.os]) device(s)" } else { 'No devices seen' } } elseif ($f.os) { 'Unknown (run Devices assessment)' } else { 'Tenant-wide' }
        $needsIntune = $f.os -and ($Profile.Capabilities -notcontains 'Intune')
        [pscustomobject]@{ Family = $f.id; Title = $f.title; Tier = $r.Tier; Support = $r.Support; Eligible = ($r.Eligible -and -not $needsIntune); Applies = $applies; Evidence = $r.Evidence; Reason = $(if ($needsIntune) { 'Intune licence not detected' } else { $r.Reason }) }
    }
}

function Invoke-AsoLicensingAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'Licensing' -Title 'Licensing and recommended policy packages' -Tenant $Tenant
    $ctx = @{ p = $null }
    Add-AsoSafe $res 'Licences' { $ctx.p = Get-AsoLicenseProfile -Tenant $Tenant }
    $p = $ctx.p; if (-not $p) { return $res }
    $recs = @(Get-AsoPackageRecommendations -Tenant $Tenant -Profile $p)
    $eligible = @($recs | Where-Object Eligible)
    $res | Add-Member -NotePropertyName Profile -NotePropertyValue ([pscustomobject]@{ Version = $p.Version; Base = $p.Base; BaseLabel = $p.BaseLabel; BaseRank = $p.BaseRank; Addons = @($p.Addons); Capabilities = @($p.Capabilities); Overridden = $p.Overridden; Inferred = $p.Inferred; Evidence = @($p.Evidence); ActiveSkus = @($p.ActiveSkus) }) -Force
    $res.Kpis.Add((New-AsoKpi 'plan' 'Detected plan' $p.BaseLabel $(if ($p.Base) { 'info' } else { 'warn' })))
    $res.Kpis.Add((New-AsoKpi 'addons' 'Add-ons detected' (@($p.Addons).Count) 'info'))
    $res.Kpis.Add((New-AsoKpi 'packagesEligible' 'Policy packages applicable' $eligible.Count 'info'))
    if ($p.Unmatched.Count) { $res.Notes.Add("SKUs not recognised as a base plan or add-on (check config/license-map.json): $($p.Unmatched -join ', ')") }
    if (-not $p.Base) { $res.Notes.Add("No base plan could be determined. Active SKUs: $($p.ActiveSkus -join ', '). Set the licence override on the Packages page.") }
    foreach ($e in @($p.Evidence)) { $res.Notes.Add("Evidence - $e") }
    $res.Notes.Add("Detected: $($p.BaseLabel)$(if (@($p.Addons).Count) { ' + ' + (@($p.Addons) -join ' + ') })$(if ($p.Overridden) { ' (manual override)' })$(if ($p.Inferred) { ' (inferred from service plans - verify)' }). Detection is best-effort - verify against the customer's real licences. Capabilities: $($p.Capabilities -join ', ')")
    if (-not $p.Base) { $res.Findings.Add((New-AsoFinding -Severity Info -Title 'No Microsoft 365 base plan recognised' -Recommendation 'Set the licence profile manually for this customer (Packages page).')) }
    $res.Tables.Add((New-AsoTable 'recommendations' 'Recommended policy packages (from the licensing guides)' @((New-AsoCol Title 'Package family'), (New-AsoCol Tier 'Recommended tier' badge), (New-AsoCol Support 'Support' badge), (New-AsoCol Eligible 'Applicable'), (New-AsoCol Applies 'Devices'), (New-AsoCol Evidence 'Matched licence row'), (New-AsoCol Reason 'Note')) `
            @($recs | Select-Object Title, Tier, Support, Eligible, Applies, Evidence, Reason)))
    $res.Tables.Add((New-AsoTable 'skus' 'Subscribed SKUs' @((New-AsoCol Sku 'SKU'), (New-AsoCol Status 'Status'), (New-AsoCol Purchased 'Purchased' number), (New-AsoCol Assigned 'Assigned' number)) @($p.Skus | Sort-Object Sku)))
    $res
}
