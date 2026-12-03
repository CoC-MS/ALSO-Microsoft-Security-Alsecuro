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
    # server licences: separate products, never part of a user plan
    $servers = New-Object System.Collections.Generic.List[object]
    foreach ($s in $active) {
        $part = [string]$s.skuPartNumber; $spn = @($s.servicePlans | Where-Object { $_.provisioningStatus -ne 'Disabled' } | ForEach-Object { [string]$_.servicePlanName })
        foreach ($e in @($map.servers.skus)) {
            $hit = Test-AsoAnyLike $part $e.skuPatterns
            if (-not $hit -and $e.servicePlansAny -and -not (@($map.bases) + @($map.addons) | Where-Object { Test-AsoAnyLike $part $_.skuPatterns })) { foreach ($sp in $spn) { if (Test-AsoAnyLike $sp $e.servicePlansAny) { $hit = $true; break } } }
            if ($hit) { $servers.Add([pscustomobject]@{ Id = [string]$e.id; Label = [string]$e.label; Sku = $part; Purchased = [int]$s.prepaidUnits.enabled + [int]$s.prepaidUnits.warning; Assigned = [int]$s.consumedUnits }); $matchedSkus += $part; break }
        }
    }
    $unmatched = @($unmatched | Where-Object { $_ -notin @($servers.ToArray() | ForEach-Object { $_.Sku }) })
    $dfs = Get-AsoDefenderForServersAzure $Tenant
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
        $os = @($parts | Where-Object { $_ -in 'MDBS', 'MDES', 'DFS' })
        if ($os.Count) { $servers = New-Object System.Collections.Generic.List[object]; foreach ($x in $os) { if ($x -eq 'DFS') { $dfs = [pscustomobject]@{ State = 'On'; Plans = @('set manually'); Subscriptions = @(); Detail = 'Defender for Servers set manually (licence override)' } } else { $servers.Add([pscustomobject]@{ Id = $x; Label = $(@($map.servers.skus | Where-Object { $_.id -eq $x })[0].label); Sku = 'override'; Purchased = 0; Assigned = 0 }) } } }
    }
    [pscustomobject]@{
        Base = $(if ($base) { [string]$base.id } else { '' }); BaseLabel = $(if ($base) { [string]$base.label } else { 'None detected' }); BaseRank = $(if ($base) { [int]$base.rank } else { 0 })
        Servers = $servers.ToArray(); AzureServers = $dfs
        Version = [int]$map.version; Evidence = @($evidence); Addons = @($addons); Capabilities = $caps; Overridden = $overridden; Inferred = $inferred; Unmatched = $unmatched; ActiveSkus = @($active | ForEach-Object { [string]$_.skuPartNumber })
        Skus = @($skus | ForEach-Object { [pscustomobject]@{ Sku = [string]$_.skuPartNumber; Status = [string]$_.capabilityStatus; Purchased = [int]$_.prepaidUnits.enabled; Assigned = [int]$_.consumedUnits } })
    }
}

function Get-AsoDefenderForServersAzure($Tenant) {
    # Microsoft Defender for Servers (P1 / P2) is an Azure plan (Defender for Cloud) per subscription - read from the customer's connected subscriptions
    $c = Get-AsoCustomer $Tenant.TenantId; $subs = @($c.AzureSubscriptionIds | Where-Object { $_ })
    if (-not $subs.Count) { return [pscustomobject]@{ State = 'NotConnected'; Plans = @(); Subscriptions = @(); Detail = 'Azure is not connected for this customer, so Defender for Servers (P1 / P2) could not be checked.' } }
    $on = @(); $err = @()
    foreach ($sub in $subs) {
        try { $pr = Invoke-AsoArm -Tenant $Tenant -Path "/subscriptions/$sub/providers/Microsoft.Security/pricings/VirtualMachines" -ApiVersion '2024-01-01'; $x = @(@($pr) | Where-Object { -not $_.name -or [string]$_.name -eq 'VirtualMachines' })[0]
            if ([string]$x.properties.pricingTier -eq 'Standard') { $on += [pscustomobject]@{ Subscription = $sub; Plan = $(if ([string]$x.properties.subPlan) { [string]$x.properties.subPlan } else { 'P2' }) } } }
        catch { $err += $sub }
    }
    $plans = @($on | ForEach-Object { $_.Plan } | Select-Object -Unique | Sort-Object)
    $state = if ($on.Count) { 'On' } elseif ($err.Count -eq $subs.Count) { 'Unknown' } else { 'Off' }
    [pscustomobject]@{ State = $state; Plans = $plans; Subscriptions = @($on | ForEach-Object { $_.Subscription }); Detail = $(switch ($state) { 'On' { "Defender for Servers $($plans -join ' / ') is on in $($on.Count) of $($subs.Count) subscription(s)" } 'Off' { "Defender for Servers is off in all $($subs.Count) connected subscription(s)" } default { 'Defender for Servers could not be read (no Azure Reader access?)' } }) }
}
function Get-AsoServerLicence($Profile, [string]$Os) {
    <# The server variant (MDBS / MDES / DFS) the ALSO server guides allow for this customer. They cannot be mixed: when more than one is found the result says so. #>
    $have = @(@($Profile.Servers) | Where-Object { $_ } | ForEach-Object { $_.Id } | Select-Object -Unique)
    $dfsOn = $Profile.AzureServers -and [string]$Profile.AzureServers.State -eq 'On'
    $out = [ordered]@{ Tag = ''; Found = @(); Warn = ''; Why = '' }
    $found = @(); foreach ($x in @($Profile.Servers)) { if ($x) { $found += "$($x.Label) ($($x.Sku): $($x.Purchased) bought, $($x.Assigned) assigned)" } }
    if ($dfsOn) { $found += "Microsoft Defender for Servers ($(@($Profile.AzureServers.Plans) -join ' / ')) in Defender for Cloud - Azure / Arc servers" }
    $out.Found = $found
    $mdesBase = if ($Os -eq 'Linux') { [int]$Profile.BaseRank -ge 4 -or $Profile.Base -eq 'F3' } else { [int]$Profile.BaseRank -ge 4 }
    $mdbsBase = $Profile.Base -eq 'BP' -or @($Profile.Capabilities) -contains 'DefenderForBusiness'
    $cand = @()
    if ($have -contains 'MDES') { if ($mdesBase) { $cand += 'MDES' } else { $out.Warn += "Microsoft Defender for Endpoint for Servers found, but the guide expects Microsoft 365 E3 / E5 / E7$(if ($Os -eq 'Linux') { ' / F3' }) with it (detected: $($Profile.BaseLabel)). " } }
    if ($have -contains 'MDBS') { if ($mdbsBase) { $cand += 'MDBS' } else { $out.Warn += "Microsoft Defender for Business Servers found, but it needs Microsoft 365 Business Premium (or Defender for Business) (detected: $($Profile.BaseLabel)). " } }
    if ($dfsOn) { $cand += 'DFS' }
    if (-not $cand.Count) {
        $out.Why = 'No server licence found. Servers are not covered by user licences: needs Microsoft Defender for Business Servers (with Business Premium), Microsoft Defender for Endpoint for Servers (with E3 / E5 / E7' + $(if ($Os -eq 'Linux') { ' / F3' }) + '), or Microsoft Defender for Servers P1 / P2 in Defender for Cloud (Azure / Arc servers).' + $(if ($Profile.AzureServers -and [string]$Profile.AzureServers.State -in 'NotConnected', 'Unknown') { ' ' + [string]$Profile.AzureServers.Detail } else { '' })
        return [pscustomobject]$out
    }
    $out.Tag = $cand[0]
    if ($cand.Count -gt 1) { $out.Warn += "More than one server licence type found ($($cand -join ', ')): the ALSO guide does not support mixing them on the same servers. $($cand[0]) is used - choose another with the licence override if your servers use $($cand[1..($cand.Count - 1)] -join ' / ')." }
    $out.Why = switch ($out.Tag) { 'MDBS' { 'Microsoft 365 Business Premium + Microsoft Defender for Business Servers (on-premises servers)' } 'MDES' { "$($Profile.BaseLabel) + Microsoft Defender for Endpoint for Servers (on-premises servers)" } 'DFS' { "Microsoft Defender for Servers $(@($Profile.AzureServers.Plans) -join ' / ') in Defender for Cloud (Azure / Arc servers)" } }
    [pscustomobject]$out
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
    if ($Family.needsAddon -and ($eff -notcontains $Family.needsAddon)) { $res.Eligible = $false; $res.Reason = "Needs $($Family.needsAddon) (E5-class licence)."; if ($Profile.Base -in 'E5', 'E7') { $res.Eligible = $true; $res.Reason = '' } else { return [pscustomobject]$res } }
    if ($Family.serverTag) {
        $res.Tier = 'ALL'; $res.Support = 'Full'
        $sl = Get-AsoServerLicence $Profile ([string]$Family.os)
        $res.Reason = $sl.Tag   # the variant tag the package filter uses
        $res.Evidence = $(if ($sl.Tag) { "$($sl.Tag): $($sl.Why)" } else { $sl.Why }) + $(if ($sl.Found.Count) { ' | Found: ' + ($sl.Found -join '; ') } else { '' }) + $(if ($sl.Warn) { ' | ' + $sl.Warn.Trim() } else { '' })
        if ($sl.Warn) { $res.Support = 'Limited' }
        if (-not $sl.Tag) { $res.Eligible = $false; $res.Support = 'None'; $res.Reason = $sl.Why }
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
    foreach ($r in @($t.Rows)) { $os = [string]$r.OS; if ($os -eq 'iPadOS') { $os = 'iOS' }; if (-not $c.ContainsKey($os)) { $c[$os] = 0 }; $c[$os]++ }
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
    $res | Add-Member -NotePropertyName Profile -NotePropertyValue ([pscustomobject]@{ Version = $p.Version; Base = $p.Base; BaseLabel = $p.BaseLabel; BaseRank = $p.BaseRank; Addons = @($p.Addons); Capabilities = @($p.Capabilities); Overridden = $p.Overridden; Inferred = $p.Inferred; Evidence = @($p.Evidence); ActiveSkus = @($p.ActiveSkus); Servers = @($p.Servers); AzureServers = $p.AzureServers }) -Force
    $res.Kpis.Add((New-AsoKpi 'plan' 'Detected plan' $p.BaseLabel $(if ($p.Base) { 'info' } else { 'warn' })))
    $res.Kpis.Add((New-AsoKpi 'addons' 'Add-ons detected' (@($p.Addons).Count) 'info'))
    $res.Kpis.Add((New-AsoKpi 'packagesEligible' 'Policy packages applicable' $eligible.Count 'info'))
    if ($p.Unmatched.Count) { $res.Notes.Add("SKUs not recognised as a base plan, add-on or server licence (check config/license-map.json): $($p.Unmatched -join ', '). If one of them is a server licence, set MDBS, MDES or DFS in the customer's licence override.") }
    if (-not $p.Base) { $res.Notes.Add("No base plan could be determined. Active SKUs: $($p.ActiveSkus -join ', '). Choose the solutions and tiers manually in Remediation / Deployment > Guided deployment / remediation > Choose solutions.") }
    foreach ($e in @($p.Evidence)) { $res.Notes.Add("Evidence - $e") }
    $res.Notes.Add("Detected: $($p.BaseLabel)$(if (@($p.Addons).Count) { ' + ' + (@($p.Addons) -join ' + ') })$(if ($p.Overridden) { ' (manual override)' })$(if ($p.Inferred) { ' (inferred from service plans - verify)' }). Detection is best-effort - verify against the customer's real licences. Capabilities: $($p.Capabilities -join ', ')")
    if (-not $p.Base) { $res.Findings.Add((New-AsoFinding -Severity Info -Title 'No Microsoft 365 base plan recognised' -Recommendation 'Choose the tier manually in Remediation / Deployment (Guided deployment / remediation > Choose solutions).')) }
    # server licences: own KPI, table and notes
    $slW = Get-AsoServerLicence $p 'Windows Server'
    $res.Kpis.Add((New-AsoKpi 'serverLicence' 'Server licence' $(if ($slW.Tag) { $slW.Tag } else { 'None found' }) $(if ($slW.Warn) { 'warn' } elseif ($slW.Tag) { 'info' } else { 'warn' })))
    $srows = @(@($p.Servers) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Licence = $_.Label; Tag = $_.Id; Source = "Microsoft 365 SKU $($_.Sku)"; Purchased = $_.Purchased; Assigned = $_.Assigned; Covers = 'On-premises servers (onboarded to Defender for Endpoint)' } })
    $az = $p.AzureServers; $srows += [pscustomobject]@{ Licence = 'Microsoft Defender for Servers (P1 & P2)'; Tag = 'DFS'; Source = $(if ($az) { [string]$az.Detail } else { 'Not checked' }); Purchased = $null; Assigned = $null; Covers = 'Azure VMs and Azure Arc servers (Defender for Cloud, per subscription)' }
    $res.Tables.Add((New-AsoTable 'servers' 'Server licences (Defender for servers)' @((New-AsoCol Licence 'Licence'), (New-AsoCol Tag 'ALSO tag' badge), (New-AsoCol Source 'Where it was found'), (New-AsoCol Purchased 'Purchased' number), (New-AsoCol Assigned 'Assigned' number), (New-AsoCol Covers 'Covers')) $srows))
    if ($slW.Tag) { $res.Notes.Add("Server licence: $($slW.Tag) - $($slW.Why)") } else { $res.Notes.Add("Server licence: $($slW.Why)") }
    if ($slW.Warn) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Server licensing needs a check' -Detail $slW.Warn.Trim() -Recommendation 'Make sure each server has exactly one server licence type (MDBS, MDES or DFS) and that it matches the Microsoft 365 plan.')) }
    $res.Tables.Add((New-AsoTable 'recommendations' 'Recommended policy packages (from the licensing guides)' @((New-AsoCol Title 'Package family'), (New-AsoCol Tier 'Recommended tier' badge), (New-AsoCol Support 'Support' badge), (New-AsoCol Eligible 'Applicable'), (New-AsoCol Applies 'Devices'), (New-AsoCol Evidence 'Matched licence row'), (New-AsoCol Reason 'Note')) `
            @($recs | Select-Object Title, Tier, Support, Eligible, Applies, Evidence, Reason)))
    $res.Tables.Add((New-AsoTable 'skus' 'Subscribed SKUs' @((New-AsoCol Sku 'SKU'), (New-AsoCol Status 'Status'), (New-AsoCol Purchased 'Purchased' number), (New-AsoCol Assigned 'Assigned' number)) @($p.Skus | Sort-Object Sku)))
    $res
}
