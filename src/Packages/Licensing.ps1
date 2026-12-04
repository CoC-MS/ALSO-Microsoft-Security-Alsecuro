# Licence detection per tenant + licensing-guide parsing (read live from the synced policy repos) -> recommended package tier per family.

$script:AsoLicMap = $null
function Get-AsoLicMap { if (-not $script:AsoLicMap) { $script:AsoLicMap = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/license-map.json') }; $script:AsoLicMap }
function Get-AsoPackageFamilies { @((Read-AsoJson (Join-Path (Get-AsoRoot) 'config/packages.json')).families) }
# Purview: licence -> package from the licensing table of the Purview repo README ("E5 tag" / "BP tag"). Only for licensing - not a policy package family.
function Get-AsoPurviewFamily { [pscustomobject]@{ id = 'Purview'; title = 'Purview'; source = 'purview'; os = $null; guide = $true; tierOrder = @('BP', 'E5'); defaultTier = 'BP' } }
# how well a licence is covered by a package, with the same marks as the ALSO licensing guides (✅ / ⚠️ / ❌) - for display only; logic keeps the plain value
function Format-AsoSupport([string]$Support) { switch ($Support) { 'Full' { '✅ Full support' } 'Limited' { '⚠️ Limited support' } 'None' { '❌ Not covered' } 'Unknown' { '❔ Unknown' } default { $Support } } }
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
    # every base plan the tenant has, with its seats: users can be on different plans (mixed licences), and one package tier does not fit all of them
    $sumU = { param($list, [string]$f) $n = 0; foreach ($x in @($list)) { if ($f -eq 'p') { $n += [int]$x.prepaidUnits.enabled + [int]$x.prepaidUnits.warning } else { $n += [int]$x.consumedUnits } }; $n }
    $baseUse = @(foreach ($b in $bases) { $bs = @($active | Where-Object { Test-AsoAnyLike ([string]$_.skuPartNumber) $b.skuPatterns }); [pscustomobject]@{ Id = [string]$b.id; Label = [string]$b.label; Rank = [int]$b.rank; Skus = @($bs | ForEach-Object { [string]$_.skuPartNumber }); Purchased = (& $sumU $bs 'p'); Assigned = (& $sumU $bs 'a') } })
    $addonUse = @(foreach ($a in $map.addons) { $as = @($active | Where-Object { Test-AsoAnyLike ([string]$_.skuPartNumber) $a.skuPatterns }); if ($as.Count) { [pscustomobject]@{ Id = [string]$a.id; Label = [string]$a.label; Skus = @($as | ForEach-Object { [string]$_.skuPartNumber }); Purchased = (& $sumU $as 'p'); Assigned = (& $sumU $as 'a') } } })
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
    $mdc = Get-AsoDefenderForCloudPlans $Tenant
    $dfs = Get-AsoDefenderForServersAzure $Tenant -Plans $mdc
    $evidence = New-Object System.Collections.Generic.List[string]
    if ($base) { $bsk = @($active | Where-Object { Test-AsoAnyLike ([string]$_.skuPartNumber) $base.skuPatterns } | ForEach-Object { [string]$_.skuPartNumber }); $evidence.Add($(if ($bsk.Count) { "$($base.label): SKU $($bsk -join ', ')" } else { "$($base.label): inferred from service plans" })) }
    foreach ($a in $addons) { $am = $map.addons | Where-Object { $_.id -eq $a } | Select-Object -First 1; $ask = @($active | Where-Object { Test-AsoAnyLike ([string]$_.skuPartNumber) $am.skuPatterns } | ForEach-Object { [string]$_.skuPartNumber }); $evidence.Add("$($am.label): SKU $($ask -join ', ')") }
    $caps = @($map.capabilities.PSObject.Properties | Where-Object { $c = $_; @($c.Value | Where-Object { $plans.Contains($_) }).Count -gt 0 } | ForEach-Object { $_.Name })
    $override = [string]$Tenant.LicenseOverride
    $overridden = $false
    if ($override) {
        $parts = @($override -split '[+,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $ob = $map.bases | Where-Object { $parts -contains $_.id } | Select-Object -First 1
        if ($ob) { $base = $ob }; $baseUse = @(); $addonUse = @(); $addons = New-Object System.Collections.Generic.List[string]; foreach ($p in $parts) { if ($map.addons | Where-Object { $_.id -eq $p }) { $addons.Add($p) } }; $overridden = $true
        $os = @($parts | Where-Object { $_ -in 'MDBS', 'MDES', 'DFS' })
        if ($os.Count) { $servers = New-Object System.Collections.Generic.List[object]; foreach ($x in $os) { if ($x -eq 'DFS') { $dfs = [pscustomobject]@{ State = 'On'; Plans = @('set manually'); Subscriptions = @(); Detail = 'Defender for Servers set manually (licence override)' } } else { $servers.Add([pscustomobject]@{ Id = $x; Label = $(@($map.servers.skus | Where-Object { $_.id -eq $x })[0].label); Sku = 'override'; Purchased = 0; Assigned = 0 }) } } }
    }
    [pscustomobject]@{
        Base = $(if ($base) { [string]$base.id } else { '' }); BaseLabel = $(if ($base) { [string]$base.label } else { 'None detected' }); BaseRank = $(if ($base) { [int]$base.rank } else { 0 })
        Servers = $servers.ToArray(); AzureServers = $dfs; BaseUse = $baseUse; AddonUse = $addonUse; CloudPlans = $mdc
        Version = [int]$map.version; Evidence = @($evidence); Addons = @($addons); Capabilities = $caps; Overridden = $overridden; Inferred = $inferred; Unmatched = $unmatched; ActiveSkus = @($active | ForEach-Object { [string]$_.skuPartNumber })
        Skus = @($skus | ForEach-Object { [pscustomobject]@{ Sku = [string]$_.skuPartNumber; Status = [string]$_.capabilityStatus; Purchased = [int]$_.prepaidUnits.enabled; Assigned = [int]$_.consumedUnits } })
    }
}

$script:AsoMdcPlanNames = [ordered]@{ VirtualMachines = 'Defender for Servers'; SqlServers = 'Defender for Azure SQL Databases'; SqlServerVirtualMachines = 'Defender for SQL servers on machines'; OpenSourceRelationalDatabases = 'Defender for open-source relational databases'; CosmosDbs = 'Defender for Azure Cosmos DB'; StorageAccounts = 'Defender for Storage'; AppServices = 'Defender for App Service'; KeyVaults = 'Defender for Key Vault'; Arm = 'Defender for Resource Manager'; Dns = 'Defender for DNS'; Containers = 'Defender for Containers'; KubernetesService = 'Defender for Kubernetes (retired)'; ContainerRegistry = 'Defender for container registries (retired)'; CloudPosture = 'Defender CSPM'; Api = 'Defender for APIs'; AI = 'Defender for AI services' }
function Get-AsoDefenderForCloudPlans($Tenant) {
    <# Every Microsoft Defender for Cloud plan per connected subscription (Pricings - List, Azure Resource Manager; needs Reader / Security Reader). Rows: Subscription, Plan, PlanName, On, Tier, SubPlan, Since. #>
    $c = Get-AsoCustomer $Tenant.TenantId
    # the stored subscription list is from the last Azure check: when that is older than a day it is read again (no sign-in window), so a subscription
    # that became visible since then is included
    try {
        if ($c -and [string]$c.Source -ne 'Demo' -and $c.AzureCheckedUtc -and ((Get-Date).ToUniversalTime() - ([datetime]$c.AzureCheckedUtc).ToUniversalTime()).TotalHours -gt 24 -and (Test-AsoSignedIn -Tenant $Tenant -Client Arm)) { [void](Invoke-AsoAzurePrecheck -Tenant $Tenant -Force -NoPrompt); $c = Get-AsoCustomer $Tenant.TenantId }
    } catch { }
    $subs = @($c.AzureSubscriptionIds | Where-Object { $_ })
    $out = [pscustomobject]@{ State = 'NotConnected'; Subscriptions = $subs.Count; Failed = @(); FailedWhy = ''; Rows = @() }
    if (-not $subs.Count) { return $out }
    $rows = New-Object System.Collections.Generic.List[object]; $failed = @(); $why = ''
    foreach ($sub in $subs) {
        try {
            foreach ($p in @(Invoke-AsoArm -Tenant $Tenant -Path "/subscriptions/$sub/providers/Microsoft.Security/pricings" -ApiVersion '2024-01-01')) {
                if (-not $p -or -not $p.name) { continue }
                $n = [string]$p.name; $tier = [string]$p.properties.pricingTier
                $rows.Add([pscustomobject]@{ Subscription = $sub; Plan = $n; PlanName = $(if ($script:AsoMdcPlanNames.Contains($n)) { $script:AsoMdcPlanNames[$n] } else { "Defender plan $n" }); On = ($tier -eq 'Standard'); Tier = $tier; SubPlan = [string]$p.properties.subPlan; Since = [string]$p.properties.enablementTime; Deprecated = [bool]$p.properties.deprecated })
            }
        } catch { $failed += $sub; if (-not $why) { $m = ([string]$_.Exception.Message) -replace '\s+', ' '; $why = if ($m -match '\b403\b|AuthorizationFailed|does not have authorization|Forbidden') { 'no access (needs Reader or Security Reader on the subscription)' } else { $m.Substring(0, [math]::Min(140, $m.Length)) } } }
    }
    $out.Rows = $rows.ToArray(); $out.Failed = $failed; $out.FailedWhy = $why
    $out.State = if ($failed.Count -eq $subs.Count) { 'Unknown' } elseif ($failed.Count) { 'Partial' } else { 'Read' }
    $out
}
function Get-AsoDefenderForServersAzure($Tenant, $Plans) {
    # Microsoft Defender for Servers (P1 / P2) is an Azure plan (Defender for Cloud) per subscription - taken from the plans read from the customer's connected subscriptions
    if (-not $Plans) { $Plans = Get-AsoDefenderForCloudPlans $Tenant }
    $nSubs = [int]$Plans.Subscriptions
    if ($Plans.State -eq 'NotConnected') { return [pscustomobject]@{ State = 'NotConnected'; Plans = @(); Subscriptions = @(); Detail = 'Azure is not connected for this customer, so Defender for Servers (P1 / P2) could not be checked.' } }
    $on = @(@($Plans.Rows) | Where-Object { $_.Plan -eq 'VirtualMachines' -and $_.On } | ForEach-Object { [pscustomobject]@{ Subscription = $_.Subscription; Plan = $(if ($_.SubPlan) { $_.SubPlan } else { 'P2' }) } })
    # $tiers, NOT a lower-case 'plans': PowerShell names are case-insensitive, that would overwrite the Plans parameter
    $tiers = @($on | ForEach-Object { $_.Plan } | Select-Object -Unique | Sort-Object)
    # a subscription that could not be read is NOT 'off': the plan may be on exactly there
    $nFail = @($Plans.Failed).Count; $read = @(@($Plans.Rows) | ForEach-Object { [string]$_.Subscription } | Select-Object -Unique)
    $state = if ($on.Count) { 'On' } elseif ($nFail) { 'Unknown' } else { 'Off' }
    $ids = { param($l) $l = @($l); (@($l | Select-Object -First 4) -join ', ') + $(if ($l.Count -gt 4) { " and $($l.Count - 4) more" } else { '' }) }
    $detail = switch ($state) {
        'On' { "Defender for Servers $($tiers -join ' / ') is on in $($on.Count) of $nSubs subscription(s)" + $(if ($nFail) { " ($nFail could not be read)" } else { '' }) }
        'Off' { "Defender for Servers is off for the whole subscription in all $nSubs subscription(s) ALSecuro can see for this customer ($(& $ids $read)). If your plan is in another subscription, the signed-in account needs Reader on it (then press Re-check Azure on the Customers page); if it is switched on for single servers only, choose 'Defender for Servers (Azure)' as the tier yourself." }
        default { "Defender for Servers could not be checked completely: $nFail of $nSubs subscription(s) could not be read ($(& $ids @($Plans.Failed)): $([string]$Plans.FailedWhy))$(if ($read.Count) { "; it is off in the $($read.Count) that could be read" }). Give the signed-in account Reader or Security Reader on the subscription, or choose 'Defender for Servers (Azure)' as the tier yourself." }
    }
    if (-not $script:AsoDfsLogged) { $script:AsoDfsLogged = @{} }
    $lk = "$($Tenant.TenantId)|$state|$($tiers -join '/')|$nSubs|$nFail"
    if (-not $script:AsoDfsLogged[$lk]) { $script:AsoDfsLogged[$lk] = $true; try { Write-AsoLog "Defender for Servers (Azure) for $($Tenant.DisplayName): $state$(if ($tiers.Count) { ' ' + ($tiers -join ' / ') }) - $nSubs subscription(s), $($read.Count) read, $nFail not readable$(if ($nFail) { ' (' + [string]$Plans.FailedWhy + ')' })" } catch { } }
    [pscustomobject]@{ State = $state; Plans = $tiers; Subscriptions = @($on | ForEach-Object { $_.Subscription }); Detail = $detail }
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
        $out.Why = 'No server licence found. Servers are not covered by user licences: needs Microsoft Defender for Business Servers (with Business Premium), Microsoft Defender for Endpoint for Servers (with E3 / E5 / E7' + $(if ($Os -eq 'Linux') { ' / F3' }) + '), or Microsoft Defender for Servers P1 / P2 in Defender for Cloud (Azure / Arc servers).' + $(if ($Profile.AzureServers -and [string]$Profile.AzureServers.Detail) { ' Azure: ' + [string]$Profile.AzureServers.Detail } else { '' })
        return [pscustomobject]$out
    }
    $out.Tag = $cand[0]
    if ($cand.Count -gt 1) { $out.Warn += "More than one server licence type found ($($cand -join ', ')): the ALSO guide does not support mixing them on the same servers. $($cand[0]) is used - choose another with the licence override if your servers use $($cand[1..($cand.Count - 1)] -join ' / ')." }
    $out.Why = switch ($out.Tag) { 'MDBS' { 'Microsoft 365 Business Premium + Microsoft Defender for Business Servers (on-premises servers)' } 'MDES' { "$($Profile.BaseLabel) + Microsoft Defender for Endpoint for Servers (on-premises servers)" } 'DFS' { "Microsoft Defender for Servers $(@($Profile.AzureServers.Plans) -join ' / ') in Defender for Cloud (Azure / Arc servers)" } }
    [pscustomobject]$out
}

function Get-AsoEffectiveAddons($Profile, [string]$Base) {
    # Higher plans include add-ons: E5 includes Defender + Purview suites functionality, E7 includes all. -Base: the add-ons a user on that plan has.
    $map = Get-AsoLicMap; $set = New-Object System.Collections.Generic.HashSet[string]; foreach ($a in @($Profile.Addons)) { [void]$set.Add($a) }
    $bid = if ($Base) { $Base } else { [string]$Profile.Base }
    $b = $map.bases | Where-Object { $_.id -eq $bid } | Select-Object -First 1
    if ($b -and $b.implies) { foreach ($i in $b.implies) { [void]$set.Add($i) } }
    @($set)
}

function Get-AsoLicenceMix($Profile) {
    <# Users on more than one base plan, and add-ons that only part of the licensed users have. Only from real seat counts (assigned licences); an override means the operator decided. #>
    $map = Get-AsoLicMap
    $use = @(@($Profile.BaseUse) | Where-Object { $_ -and [int]$_.Assigned -gt 0 } | Sort-Object Rank -Descending)
    $total = 0; foreach ($u in $use) { $total += [int]$u.Assigned }
    $partial = @(foreach ($a in @($Profile.AddonUse)) {
            if (-not $a -or $total -le 0) { continue }
            $implied = 0; foreach ($u in $use) { $b = $map.bases | Where-Object { $_.id -eq $u.Id } | Select-Object -First 1; if ($b -and @($b.implies) -contains $a.Id) { $implied += [int]$u.Assigned } }
            $cov = [math]::Min($total, [int]$a.Assigned + $implied)
            if ($cov -lt $total) { [pscustomobject]@{ Id = $a.Id; Label = $a.Label; Covered = $cov; Total = $total } }
        })
    [pscustomobject]@{ Mixed = ($use.Count -gt 1 -and -not $Profile.Overridden); Bases = $use; Total = $total; PartialAddons = $(if ($Profile.Overridden) { @() } else { $partial }) }
}

function Get-AsoLicenseGuide {
    <# Parses the licensing guide tables of a family's synced README. Returns rows { Tier; License; Support; Base; Addons; Mode }. #>
    param([Parameter(Mandatory)]$Family)
    $src = Get-AsoPolicySources -WithGuides | Where-Object { $_.id -eq $Family.source } | Select-Object -First 1
    $gr = if ($src) { Get-AsoGuideReadme $src } else { $null }   # newest README: refreshed from GitHub regularly, else the downloaded package's
    if (-not $gr) { return @() }
    $readme = $gr.Path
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

function Get-AsoLicenseGuideInfo {
    # where each licensing guide was read from, and how old it is (shown in the Licensing report)
    foreach ($src in @(Get-AsoGuideSources)) {
        $gr = Get-AsoGuideReadme $src
        [pscustomobject]@{ Source = [string]$src.name; Text = $(if ($gr) { "$($gr.From), $($gr.When.ToLocalTime().ToString('yyyy-MM-dd HH:mm'))" } else { 'not downloaded yet - Policy sources > Update' }) }
    }
}

function Resolve-AsoPackageTier {
    <# Which package tier of a family fits this licence profile, according to the family's own guide. #>
    param([Parameter(Mandatory)]$Family, [Parameter(Mandatory)]$Profile)
    $res = [ordered]@{ Family = $Family.id; Tier = ''; Support = ''; Evidence = ''; Reason = ''; Eligible = $true; LicenceNote = '' }
    $eff = @(Get-AsoEffectiveAddons $Profile)
    if ($Family.needsAddon -and ($eff -notcontains $Family.needsAddon)) { $res.Eligible = $false; $res.Reason = "Needs $($Family.needsAddon) (E5-class licence)."; if ($Profile.Base -in 'E5', 'E7') { $res.Eligible = $true; $res.Reason = '' } else { return [pscustomobject]$res } }
    if ($Family.needsAddon) { $pa = @(@((Get-AsoLicenceMix $Profile).PartialAddons) | Where-Object { $_.Id -eq $Family.needsAddon })[0]; if ($pa) { $res.LicenceNote = "Mixed licences: only $($pa.Covered) of $($pa.Total) licensed user(s) have $($pa.Label) (bought separately or included in their plan). Assign these policies only to those users (for example with a licence-based group)." } }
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
    $order = @($Family.tierOrder)
    $pickFor = {
        param([int]$BaseRank, [string[]]$Eff)
        $m = @($guide | Where-Object {
                $r = $_
                if ($BaseRank -lt [int]$rank[$r.Base]) { return $false }
                if (-not $r.Addons.Count) { return $true }
                if ($r.Mode -eq 'Any') { return @($r.Addons | Where-Object { $Eff -contains $_ }).Count -gt 0 }
                @($r.Addons | Where-Object { $Eff -notcontains $_ }).Count -eq 0
            })
        foreach ($sup in 'Full', 'Limited') {
            # highest tier first; within a tier the row closest to the customer's own plan (highest base, then most add-ons) is the evidence shown
            $cand = @($m | Where-Object Support -eq $sup | Sort-Object @{ e = { [array]::IndexOf($order, $_.Tier) }; Descending = $true }, @{ e = { [int]$rank[$_.Base] }; Descending = $true }, @{ e = { @($_.Addons).Count }; Descending = $true })
            if ($cand.Count) { return $cand[0] }
        }
        $null
    }
    $pick = & $pickFor ([int]$Profile.BaseRank) $eff
    if (-not $pick) { $res.Eligible = $false; $res.Reason = "No row in the $($Family.title) licensing guide matches '$($Profile.BaseLabel) + $(@($Profile.Addons) -join ', ')'."; return [pscustomobject]$res }
    $res.Tier = $pick.Tier; $res.Support = $pick.Support; $res.Evidence = $pick.License; $res.Reason = $pick.Note
    # mixed licences: the tier is chosen for the highest plan - say which users it does not fit
    $mix = Get-AsoLicenceMix $Profile; $parts = @()
    if ($mix.Mixed) {
        foreach ($u in @($mix.Bases | Where-Object { $_.Id -ne $Profile.Base })) {
            $pu = & $pickFor ([int]$u.Rank) @(Get-AsoEffectiveAddons $Profile $u.Id)
            if (-not $pu) { $parts += "$($u.Assigned) user(s) on $($u.Label) are not covered by any $($Family.title) package" }
            elseif ($pu.Tier -ne $pick.Tier) { $parts += "$($u.Assigned) user(s) on $($u.Label) fit $($pu.Tier) ($($pu.Support))" }
        }
    }
    foreach ($a in @($mix.PartialAddons)) {
        if (@($pick.Addons) -notcontains $a.Id) { continue }   # the chosen row does not need this add-on
        $pa = & $pickFor ([int]$Profile.BaseRank) @(@(Get-AsoEffectiveAddons $Profile) | Where-Object { $_ -ne $a.Id })
        $parts += "$($a.Label) covers $($a.Covered) of $($a.Total) licensed user(s); users without it fit $(if ($pa) { "$($pa.Tier) ($($pa.Support))" } else { 'no package' })"
    }
    if ($parts.Count) {
        $top = @($mix.Bases | Where-Object { $_.Id -eq $Profile.Base })[0]
        $res.LicenceNote = $(if ($res.LicenceNote) { $res.LicenceNote + ' ' } else { '' }) + "Mixed licences: $(if ($top) { "$($top.Assigned) user(s) on $($top.Label) fit $($pick.Tier)" } else { "$($pick.Tier) fits $($Profile.BaseLabel)" }); $($parts -join '; '). $($pick.Tier) is recommended for the highest licence - assign its policies only to users who have that licence (for example with a licence-based group), or choose a lower tier for everyone."
    }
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
        [pscustomobject]@{ Family = $f.id; Title = $f.title; Tier = $r.Tier; Support = $r.Support; Eligible = ($r.Eligible -and -not $needsIntune); Applies = $applies; Evidence = $r.Evidence; Reason = $(if ($needsIntune) { 'Intune licence not detected' } else { $r.Reason }); LicenceNote = [string]$r.LicenceNote }
    }
    # Purview next to the other solutions: the same licence -> package matching, from the Purview repo's licensing table
    $pf = Get-AsoPurviewFamily; $pr = Resolve-AsoPackageTier -Family $pf -Profile $Profile
    [pscustomobject]@{ Family = 'Purview'; Title = 'Purview (information protection)'; Tier = $(if ($pr.Tier) { "$($pr.Tier) tag" } else { '' }); Support = $pr.Support; Eligible = [bool]$pr.Eligible; Applies = 'Tenant'; Evidence = $pr.Evidence; Reason = $pr.Reason; LicenceNote = [string]$pr.LicenceNote }
}

function Invoke-AsoLicensingAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'Licensing' -Title 'Licensing and recommended policy packages' -Tenant $Tenant
    $ctx = @{ p = $null }
    Add-AsoSafe $res 'Licences' { $ctx.p = Get-AsoLicenseProfile -Tenant $Tenant }
    $p = $ctx.p; if (-not $p) { return $res }
    $recs = @(Get-AsoPackageRecommendations -Tenant $Tenant -Profile $p)
    $eligible = @($recs | Where-Object { $_.Eligible -and $_.Family -ne 'Purview' })
    $res | Add-Member -NotePropertyName Profile -NotePropertyValue ([pscustomobject]@{ Version = $p.Version; Base = $p.Base; BaseLabel = $p.BaseLabel; BaseRank = $p.BaseRank; Addons = @($p.Addons); Capabilities = @($p.Capabilities); Overridden = $p.Overridden; Inferred = $p.Inferred; Evidence = @($p.Evidence); ActiveSkus = @($p.ActiveSkus); Servers = @($p.Servers); AzureServers = $p.AzureServers; BaseUse = @($p.BaseUse); AddonUse = @($p.AddonUse); CloudPlans = $p.CloudPlans }) -Force
    $res.Kpis.Add((New-AsoKpi 'plan' 'Detected plan' $p.BaseLabel $(if ($p.Base) { 'info' } else { 'warn' })))
    $res.Kpis.Add((New-AsoKpi 'addons' 'Add-ons detected' (@($p.Addons).Count) 'info'))
    $res.Kpis.Add((New-AsoKpi 'packagesEligible' 'Policy packages applicable' $eligible.Count 'info'))
    if ($p.Unmatched.Count) { $res.Notes.Add("SKUs not recognised as a base plan, add-on or server licence (check config/license-map.json): $($p.Unmatched -join ', '). If one of them is a server licence, set MDBS, MDES or DFS in the customer's licence override.") }
    if (-not $p.Base) { $res.Notes.Add("No base plan could be determined. Active SKUs: $($p.ActiveSkus -join ', '). Choose the solutions and tiers manually in Remediation / Deployment > Automatic or Manually > Choose solutions.") }
    foreach ($e in @($p.Evidence)) { $res.Notes.Add("Evidence - $e") }
    $res.Notes.Add("Detected: $($p.BaseLabel)$(if (@($p.Addons).Count) { ' + ' + (@($p.Addons) -join ' + ') })$(if ($p.Overridden) { ' (manual override)' })$(if ($p.Inferred) { ' (inferred from service plans - verify)' }). Detection is best-effort - verify against the customer's real licences. Capabilities: $($p.Capabilities -join ', ')")
    if (-not $p.Base) { $res.Findings.Add((New-AsoFinding -Severity Info -Title 'No Microsoft 365 base plan recognised' -Recommendation 'Choose the tier manually in Remediation / Deployment (Automatic or Manually > Choose solutions).')) }
    # server licences: own KPI, table and notes
    $slW = Get-AsoServerLicence $p 'Windows Server'
    $res.Kpis.Add((New-AsoKpi 'serverLicence' 'Server licence' $(if ($slW.Tag) { $slW.Tag } else { 'None found' }) $(if ($slW.Warn) { 'warn' } elseif ($slW.Tag) { 'info' } else { 'warn' })))
    $srows = @(@($p.Servers) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Licence = $_.Label; Tag = $_.Id; Source = "Microsoft 365 SKU $($_.Sku)"; Purchased = $_.Purchased; Assigned = $_.Assigned; Covers = 'On-premises servers (onboarded to Defender for Endpoint)' } })
    $az = $p.AzureServers; $srows += [pscustomobject]@{ Licence = 'Microsoft Defender for Servers (P1 & P2)'; Tag = 'DFS'; Source = $(if ($az) { [string]$az.Detail } else { 'Not checked' }); Purchased = $null; Assigned = $null; Covers = 'Azure VMs and Azure Arc servers (Defender for Cloud, per subscription)' }
    $res.Tables.Add((New-AsoTable 'servers' 'Server licences (Defender for servers)' @((New-AsoCol Licence 'Licence'), (New-AsoCol Tag 'ALSO tag' badge), (New-AsoCol Source 'Where it was found'), (New-AsoCol Purchased 'Purchased' number), (New-AsoCol Assigned 'Assigned' number), (New-AsoCol Covers 'Covers')) $srows))
    if ($slW.Tag) { $res.Notes.Add("Server licence: $($slW.Tag) - $($slW.Why)") } else { $res.Notes.Add("Server licence: $($slW.Why)") }
    if ($slW.Warn) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Server licensing needs a check' -Detail $slW.Warn.Trim() -Recommendation 'Make sure each server has exactly one server licence type (MDBS, MDES or DFS) and that it matches the Microsoft 365 plan.')) }
    $res.Tables.Add((New-AsoTable 'recommendations' 'Recommended policy packages (from the licensing guides)' @((New-AsoCol Title 'Package family'), (New-AsoCol Tier 'Recommended tier' badge), (New-AsoCol Support 'Support' badge), (New-AsoCol Eligible 'Applicable'), (New-AsoCol Applies 'Devices'), (New-AsoCol Evidence 'Matched licence row'), (New-AsoCol Reason 'Note'), (New-AsoCol LicenceNote 'Mixed licences')) `
            @($recs | Select-Object Title, Tier, @{ n = 'Support'; e = { Format-AsoSupport $_.Support } }, Eligible, Applies, Evidence, Reason, LicenceNote)))
    # mixed licences: which plans users are on, and add-ons only some of them have
    $mix = Get-AsoLicenceMix $p
    if (@($p.BaseUse).Count -or @($p.AddonUse).Count) {
        $mrows = @(@($p.BaseUse) | ForEach-Object { [pscustomobject]@{ Licence = $_.Label; Kind = 'Base plan'; Skus = (@($_.Skus) -join ', '); Purchased = $_.Purchased; Assigned = $_.Assigned; Note = $(if ($_.Id -eq $p.Base) { 'Used for the recommended tiers' } elseif ([int]$_.Assigned -gt 0) { 'Users on this plan may need a lower tier - see Mixed licences' } else { 'No users assigned' }) } })
        $mrows += @(@($p.AddonUse) | ForEach-Object { $a = $_; $pa = @($mix.PartialAddons | Where-Object { $_.Id -eq $a.Id })[0]; [pscustomobject]@{ Licence = $a.Label; Kind = 'Add-on'; Skus = (@($a.Skus) -join ', '); Purchased = $a.Purchased; Assigned = $a.Assigned; Note = $(if ($pa) { "Covers $($pa.Covered) of $($pa.Total) licensed user(s) (seats + plans that include it)" } else { 'Covers all licensed users' }) } })
        $res.Tables.Add((New-AsoTable 'licencemix' 'Licence mix (users per plan and add-on)' @((New-AsoCol Licence 'Licence'), (New-AsoCol Kind 'Kind' badge), (New-AsoCol Skus 'SKU'), (New-AsoCol Purchased 'Purchased' number), (New-AsoCol Assigned 'Assigned' number), (New-AsoCol Note 'Note')) $mrows))
    }
    $mixed = @($recs | Where-Object { $_.Eligible -and $_.LicenceNote })
    if ($mixed.Count) {
        $res.Notes.Add("Mixed licences: $(if ($mix.Mixed) { "users are on $(@($mix.Bases | ForEach-Object { "$($_.Label) ($($_.Assigned))" }) -join ', ')" } else { 'some add-ons cover only part of the users' }). The recommended tiers follow the highest licence; $($mixed.Count) package famil$(if ($mixed.Count -eq 1) { 'y does' } else { 'ies do' }) not fit every user - see the Mixed licences column.")
        $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Mixed licences - one policy package does not fit every user' -Detail (@($mixed | ForEach-Object { "$($_.Title): $($_.LicenceNote)" }) -join ' | ') -Recommendation 'Deploy the higher tier only to users with the matching licence (licence-based groups), or choose the lower tier for everyone in Choose solutions. Licensing features to users who are not licensed for them is not allowed by Microsoft licensing terms.'))
    }
    # Microsoft Defender for Cloud plans (Azure): every plan, per connected subscription
    $cp = $p.CloudPlans
    if ($cp -and $cp.State -ne 'NotConnected') {
        $prow = @(@($cp.Rows) | Sort-Object PlanName, Subscription | ForEach-Object { [pscustomobject]@{ Plan = $_.PlanName; Subscription = $_.Subscription; State = $(if ($_.On) { 'On' } else { 'Off' }); SubPlan = $_.SubPlan; Since = $_.Since; ApiName = $_.Plan } })
        $res.Tables.Add((New-AsoTable 'mdcplans' 'Microsoft Defender for Cloud plans (Azure subscriptions)' @((New-AsoCol Plan 'Plan'), (New-AsoCol Subscription 'Subscription'), (New-AsoCol State 'State' badge), (New-AsoCol SubPlan 'Sub-plan'), (New-AsoCol Since 'Enabled since' date), (New-AsoCol ApiName 'Plan name in Azure')) $prow))
        $onN = @(@($cp.Rows) | Where-Object On | ForEach-Object { $_.PlanName } | Select-Object -Unique)
        $res.Kpis.Add((New-AsoKpi 'mdcPlansOn' 'Defender for Cloud plans on' $onN.Count 'info'))
        $res.Notes.Add("Defender for Cloud: $(if ($onN.Count) { "plans on in at least one subscription: $($onN -join ', ')" } else { 'no paid plan is on' }) ($($cp.Subscriptions) subscription(s) connected$(if (@($cp.Failed).Count) { ", $(@($cp.Failed).Count) could not be read - Reader / Security Reader is needed" })). Plans that are on in only some subscriptions are listed per subscription in the table.")
    } elseif ($cp) { $res.Notes.Add('Defender for Cloud plans: Azure is not connected for this customer, so the plans could not be read.') }
    # where the licensing tables came from (GitHub README, refreshed regularly)
    foreach ($gi in @(Get-AsoLicenseGuideInfo)) { $res.Notes.Add("Licensing guide - $($gi.Source): $($gi.Text)") }
    $res.Tables.Add((New-AsoTable 'skus' 'Subscribed SKUs' @((New-AsoCol Sku 'SKU'), (New-AsoCol Status 'Status'), (New-AsoCol Purchased 'Purchased' number), (New-AsoCol Assigned 'Assigned' number)) @($p.Skus | Sort-Object Sku)))
    $res
}
