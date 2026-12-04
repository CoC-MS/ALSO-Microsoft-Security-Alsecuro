# ALSO policy packages (exports from the CoC-MS policy repos) -> deployable snapshot documents -> compare / apply / undo via the Clone engine.
# Packages are Graph / Intune exports (JSON, some UTF-16) with a MigrationTable.json that maps group / location ids by name.

function Read-AsoJsonAuto([string]$Path) {
    # Exports come as UTF-8 (with/without BOM) or UTF-16; detect by BOM.
    $b = [IO.File]::ReadAllBytes($Path)
    $txt = if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { [Text.Encoding]::Unicode.GetString($b, 2, $b.Length - 2) }
    elseif ($b.Length -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { [Text.Encoding]::BigEndianUnicode.GetString($b, 2, $b.Length - 2) }
    elseif ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { [Text.Encoding]::UTF8.GetString($b, 3, $b.Length - 3) }
    else { [Text.Encoding]::UTF8.GetString($b) }
    $txt | ConvertFrom-Json
}

function Test-AsoAnyPolicyCached {
    # true when at least one policy repository was downloaded before (so 'cached policies in use' is true)
    foreach ($src in @(Get-AsoPolicySources)) { try { if (Get-AsoSourceContent $src) { return $true } } catch { } }
    $false
}
function Get-AsoPackageRoot($Family, [string]$Tier) {
    $src = Get-AsoPolicySources | Where-Object { $_.id -eq $Family.source } | Select-Object -First 1
    $content = if ($src) { Get-AsoSourceContent $src } else { $null }
    if (-not $content) { throw "Policy repository for '$($Family.title)' is not downloaded yet (auto-sync runs at start; use 'Sync policies now' on the Settings page if you were offline at the first start)." }
    $rel = [string]$Family.tiers.$Tier; if (-not $rel) { throw "Unknown tier '$Tier' for $($Family.id)." }
    $p = Join-Path $content $rel
    if (-not (Test-Path $p)) { throw "Package folder '$rel' not found in the synced repository." }
    $p
}

function New-AsoPackageSnapshot {
    <# Builds a deployable document from a package folder. Server variants (MDBS/MDES/DFS) are filtered by file-name tag. #>
    param($Family, [string]$Tier = 'Import', [string]$ServerTag, [string]$Root, [string]$Name, [switch]$CompareContent)
    if (-not $Family) { $Family = [pscustomobject]@{ id = 'Import'; title = $(if ($Name) { $Name } else { 'Imported folder' }); source = 'import' } }
    $root = if ($Root) { $Root } else { Get-AsoPackageRoot -Family $Family -Tier $Tier }
    $pt = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/package-types.json')
    $typeByFolder = @{}; foreach ($p in $pt.types.PSObject.Properties) { $typeByFolder[$p.Name] = $p.Value }
    $allTypes = Get-AsoAllCloneTypes; $tags = 'MDBS', 'MDES', 'DFS'; $tagsSeen = New-Object System.Collections.Generic.HashSet[string]
    $migration = New-Object System.Collections.Generic.List[object]
    $res = New-Object System.Collections.Generic.List[object]; $skipped = New-Object System.Collections.Generic.List[string]
    foreach ($m in Get-ChildItem $root -Recurse -Filter 'MigrationTable.json' -File) { try { foreach ($o in @((Read-AsoJsonAuto $m.FullName).Objects)) { $migration.Add($o) } } catch { $skipped.Add("$($m.Name): migration table unreadable - groups and locations are not mapped") } }
    $dirs = @(Get-ChildItem $root -Recurse -Directory | Where-Object { $typeByFolder.ContainsKey($_.Name) })
    foreach ($dir in $dirs) {
        $cfg = $typeByFolder[$dir.Name]
        foreach ($f in Get-ChildItem $dir.FullName -Filter *.json -File) {
            if ($f.Name -in 'MigrationTable.json', 'build-manifest.json' -or $f.Name -like '*_Settings.json') { continue }
            if ($ServerTag) {
                $has = @($tags | Where-Object { $f.Name -match "(?<![A-Za-z])$_(?![A-Za-z])" }); foreach ($h in $has) { [void]$tagsSeen.Add($h) }
                if ($has.Count -and ($has -notcontains $ServerTag)) { continue }
            }
            try { $j = Read-AsoJsonAuto $f.FullName } catch { $skipped.Add("$($f.Name): not valid JSON"); continue }
            $typeId = [string]$cfg.id
            if ($cfg.special -eq 'appProtection') { $typeId = if ([string]$j.'@odata.type' -match 'ios') { 'AppProtectionIos' } elseif ([string]$j.'@odata.type' -match 'android') { 'AppProtectionAndroid' } elseif ([string]$j.'@odata.type' -match 'windowsManagedAppProtection') { 'AppProtectionWindows' } else { $null } }
            if (-not $typeId) { $skipped.Add("$($f.Name): unknown app protection type"); continue }
            if ($cfg.special -eq 'apps' -and [string]$j.'@odata.type' -in @($cfg.builtInTypes)) { $typeId = 'BuiltInApp' }   # Microsoft's own apps without an installer file (macOS Defender) are created like a policy
            # Conditional Access is its own solution: the device platform packages (Windows, macOS, iOS / iPadOS, Android, Linux ...) do not deploy CA objects,
            # nor the groups they ship for them (the CA exclusion groups) - device policies are created unassigned, so they need no group
            if ([string]$Family.id -notin 'ConditionalAccess', 'Import' -and ($typeId -in 'ConditionalAccessPolicy', 'NamedLocation', 'AuthStrength', 'AuthenticationContext', 'Group' -or $f.FullName -match '[\\/][^\\/]*_CA_POLICIES[\\/]')) { continue }
            $t = $allTypes | Where-Object { $_.Id -eq $typeId } | Select-Object -First 1
            $keyProp = if ($t.Key) { [string]$t.Key } else { 'displayName' }
            $key = [string]$j.$keyProp; if (-not $key) { $key = [string]$j.displayName; if (-not $key) { $key = [string]$j.name } }; if (-not $key) { $key = [IO.Path]::GetFileNameWithoutExtension($f.Name) }
            $props = $null
            if (-not $t.Unsupported) {
                $props = ConvertTo-AsoCleanBody $j
                foreach ($k in 'priorityMetaData', 'isAssigned', 'supportedDeviceTypes') { if ($props.Contains($k) -and $k -ne 'supportedDeviceTypes') { $props.Remove($k) } }
                if ($t.Whitelist -and @($t.Whitelist).Count) { $w = [ordered]@{}; foreach ($k in $t.Whitelist) { if ($null -ne $j.$k) { $w[$k] = ConvertTo-AsoCleanBody $j.$k $false } }; $props = $w }
                if ($t.Id -eq 'Group') { foreach ($k in 'membershipRule', 'membershipRuleProcessingState') { if ($props.Contains($k) -and -not $props[$k]) { $props.Remove($k) } } }
            }
            $res.Add([pscustomobject][ordered]@{ name = "$typeId/$key"; type = "ALSO.Tenant/$typeId"; key = $key; properties = $props; needsMapping = $false; notes = @(); sourceFile = $f.FullName.Substring($root.Length).TrimStart('\', '/'); onboarding = [bool]($f.FullName -match 'MDE_AUTO_ONBOARDING|Auto Enrollment to MDE|Microsoft Defender (policy|Antivirus|Security)') })
            # The package's MigrationTable only lists groups. Named locations are referenced by id in the policies too, so map them by name as well
            # (authentication contexts keep their fixed ids c1..c99 and need no mapping).
            if ($typeId -eq 'NamedLocation' -and $j.id -and -not @($migration | Where-Object { [string]$_.Id -eq [string]$j.id }).Count) { $migration.Add([pscustomobject]@{ Type = 'NamedLocation'; DisplayName = $key; Id = [string]$j.id }) }
        }
    }
    [pscustomobject][ordered]@{
        schema = 'alsecuro.tenant-config/1'; mode = 'Package'; compareContent = [bool]$CompareContent; name = $(if ($Name) { $Name } else { "ALSO $($Family.title) $Tier" })
        package = [pscustomobject]@{ family = $Family.id; tier = $Tier; serverTag = $ServerTag; serverTagsInRepo = @($tagsSeen | Sort-Object) }
        source = [pscustomobject]@{ tenantId = ''; tenantName = "ALSO policy repository ($($Family.source))"; domain = '' }
        createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); types = @($res | ForEach-Object { ([string]$_.type).Split('/')[-1] } | Select-Object -Unique)
        errors = @($skipped); migration = $migration.ToArray(); resources = $res.ToArray()
    }
}


function Get-AsoPackagePlan {
    <# Compare the recommended (or overridden) package of each eligible family with the tenant. Returns rows (Test results) + the snapshot docs by family. #>
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Profile, [string[]]$Families, [hashtable]$TierOverride = @{}, [bool]$OnlyApplicable = $true, [scriptblock]$OnProgress, [bool]$CompareContent = $false)
    $rows = New-Object System.Collections.Generic.List[object]; $docs = @{}
    foreach ($f in Get-AsoPackageFamilies) {
        if ($Families -and $Families -notcontains $f.id) { continue }
        $rec = Resolve-AsoPackageTier -Family $f -Profile $Profile
        $tier = if ($TierOverride.ContainsKey($f.id)) { [string]$TierOverride[$f.id] } else { [string]$rec.Tier }
        $skip = $null
        # servers: exactly ONE variant (MDBS / MDES / DFS) - the licence decides, or the operator names the variant as the override
        $sTag = ''; if ($f.serverTag) { if ($tier -in 'MDBS', 'MDES', 'DFS') { $sTag = $tier; $tier = 'ALL' } elseif ($rec.Reason -in 'MDBS', 'MDES', 'DFS') { $sTag = [string]$rec.Reason } elseif ($TierOverride.ContainsKey($f.id)) { $skip = 'No server licence found - choose the server variant (MDBS, MDES or DFS) as the tier.' } }
        if ($skip) { }
        elseif (-not $rec.Eligible -and -not $TierOverride.ContainsKey($f.id)) { $skip = [string]$rec.Reason; if (-not $skip) { $skip = 'Not included in this customer''s licence according to the ALSO licensing guide.' } }
        elseif ($f.os -and $Profile.Capabilities -notcontains 'Intune' -and -not $TierOverride.ContainsKey($f.id)) { $skip = 'No Intune licence detected for this customer.' }
        elseif (-not $tier) { $skip = 'No matching tier in the licensing guide.' }
        if ($skip) { $rows.Add([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $f.id; Name = [string]$f.title; State = 'Skipped'; Detail = $skip; Diff = @(); Risk = 'Info'; Resource = $null; CurrentId = ''; Family = $f.id; Tier = '' }); continue }
        if ($OnlyApplicable -and $f.os -and $f.os -notin 'Windows Server', 'Linux') { $osc = Get-AsoDeviceOsCounts $Tenant; if ($osc -and (-not $osc.ContainsKey($f.os) -or $osc[$f.os] -eq 0) -and -not $TierOverride.ContainsKey($f.id)) { continue } }
        if ($OnProgress) { & $OnProgress "Building package $($f.title) ($tier)..." }
        try {
            $doc = New-AsoPackageSnapshot -CompareContent:$CompareContent -Family $f -Tier $tier -ServerTag $sTag
            $docs[$f.id] = $doc
            # servers: the licence is fine, but the ALSO repo may not have policies for this variant yet - say so instead of showing nothing
            if ($sTag -and -not @($doc.resources).Count) { $inRepo = @($doc.package.serverTagsInRepo); $rows.Add([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $f.id; Name = [string]$f.title; State = 'Skipped'; Detail = "Server licence found: $sTag. The ALSO $($f.title) repository has no $sTag policies yet$(if ($inRepo.Count) { " (it has: $($inRepo -join ', '))" }) - nothing to deploy. The variants cannot be mixed on the same servers."; Diff = @(); Risk = 'Info'; Resource = $null; CurrentId = ''; Family = $f.id; Tier = '' }); continue }
            $ln = if ($TierOverride.ContainsKey($f.id)) { '' } else { [string]$rec.LicenceNote }   # mixed licences: the recommended tier does not fit every user
            foreach ($r in (Test-AsoTenantAgainstSnapshot -Tenant $Tenant -Snapshot $doc -OnProgress $OnProgress)) { $r | Add-Member -NotePropertyName Family -NotePropertyValue $f.id -Force; $r | Add-Member -NotePropertyName Tier -NotePropertyValue $tier -Force; $r | Add-Member -NotePropertyName LicenceNote -NotePropertyValue $ln -Force; $r | Add-Member -NotePropertyName Support -NotePropertyValue $(if ($TierOverride.ContainsKey($f.id)) { '' } else { [string]$rec.Support }) -Force; $rows.Add($r) }
        } catch { $rows.Add([pscustomobject]@{ Tenant = $Tenant.DisplayName; TenantId = $Tenant.TenantId; Type = $f.id; Name = "$($f.title) $tier"; State = 'Unreadable'; Detail = $_.Exception.Message; Diff = @(); Risk = 'Info'; Resource = $null; CurrentId = ''; Family = $f.id; Tier = $tier }) }
    }
    [pscustomobject]@{ Rows = $rows.ToArray(); Docs = $docs }
}
