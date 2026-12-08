# Dashboard / report grouping: Microsoft 365 (Identity, Devices, Apps, Data) and Azure (6 shared categories).
# Everything is driven by config/report-categories.json and config/azure-mappings.json so teammates can adjust mappings without code changes.

function Get-AsoCategoryConfig { if (-not $script:AsoCatCfg) { $script:AsoCatCfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/report-categories.json') }; $script:AsoCatCfg }

function Get-AsoAzureMappingsConfig {
    if (-not $script:AsoAzMapCfg) {
        $script:AsoAzMapCfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/azure-mappings.json')
    }
    $script:AsoAzMapCfg
}

function Get-AsoAzureTabConfig {
    <# Returns the per-tab view, filter, and column definition from config/azure-mappings.json ('baseline' or 'mdcrecs'). #>
    param([ValidateSet('baseline', 'mdcrecs')][string]$Tab = 'baseline')
    $cfg = Get-AsoAzureMappingsConfig
    if ($cfg -and $cfg.azureTabs -and $cfg.azureTabs.PSObject.Properties[$Tab]) {
        return $cfg.azureTabs.$Tab
    }
    $null
}

function Get-AsoMdcTypeLabel {
    <# Maps plural MDC strip class ('Misconfigurations' | 'Vulnerabilities' | 'Secrets') to singular Type label ('Misconfiguration' | 'Vulnerability' | 'Secret'). #>
    param([string]$MdcClass = 'Misconfigurations')
    $cfg = Get-AsoAzureMappingsConfig
    if ($cfg -and $cfg.mdcClassification -and $cfg.mdcClassification.typeLabels -and $cfg.mdcClassification.typeLabels.PSObject.Properties[$MdcClass]) {
        return [string]$cfg.mdcClassification.typeLabels.$MdcClass
    }
    switch ($MdcClass) {
        'Vulnerabilities' { 'Vulnerability' }
        'Secrets'         { 'Secret' }
        default           { 'Misconfiguration' }
    }
}

function Get-AsoCategory {
    <# Returns @{ Cat; Sub } for a result id, optionally refined by a table id, a control id (Azure checks: an area such as 'Infrastructure & Networking' mixes storage, network and database controls) or an area (setting area / Azure area). 'Overview' = shown in the overview strip. #>
    param([Parameter(Mandatory)][string]$ResultId, [string]$Area, [string]$Table, [string]$Control)
    $cfg = Get-AsoCategoryConfig
    if ($Table) { $t = @($cfg.tableRules | Where-Object { $_.result -eq $ResultId -and $_.table -eq $Table })[0]; if ($t) { return @{ Cat = [string]$t.cat; Sub = [string]$t.sub } } }
    if ($Control) { $k = @($cfg.controlRules | Where-Object { $_.result -eq $ResultId -and $_.control -eq $Control })[0]; if ($k) { return @{ Cat = [string]$k.cat; Sub = [string]$k.sub } } }
    if ($Area) { $r = @($cfg.areaRules | Where-Object { $_.result -eq $ResultId -and $_.area -eq $Area })[0]; if ($r) { return @{ Cat = [string]$r.cat; Sub = [string]$r.sub } } }
    $d = $cfg.resultDefaults.$ResultId
    if ($d) { return @{ Cat = [string]$d.cat; Sub = [string]$d.sub } }
    @{ Cat = 'M365'; Sub = 'Other' }   # unmapped result: never dropped
}
function Get-AsoCategoryId([string]$Cat) { $c = @((Get-AsoCategoryConfig).categories | Where-Object { $_.id -eq $Cat -or $_.title -eq $Cat })[0]; if ($c) { [string]$c.id } else { $Cat } }

function Get-AsoResourceTypeInfo {
    <#
      Resolves an Azure ARM ResourceType or ResourceId to a human-readable friendly label and optional category hint
      from config/azure-mappings.json. Subscription- and tenant-level checks are grouped under 'Subscription / tenant level'.
      Unknown ARM types fall back to humanising the last type segment cleanly.
    #>
    param([string]$ResourceType = '', [string]$ResourceId = '')
    $mapCfg = Get-AsoAzureMappingsConfig
    $subLbl = if ($mapCfg -and $mapCfg.subscriptionLevelLabel) { [string]$mapCfg.subscriptionLevelLabel } else { 'Subscription / tenant level' }
    $rtMap = if ($mapCfg -and $mapCfg.resourceTypes) { $mapCfg.resourceTypes } else { $null }

    $raw = ([string]$ResourceType).Trim()
    $subPath = ''
    if ($ResourceId) {
        if ($ResourceId -match '/providers/([^/]+/[^/]+/[^/]+/[^/]+)(?:/|$)') {
            # e.g. /providers/Microsoft.Sql/servers/s1/databases/db1 -> Microsoft.Sql/servers/databases
            $parts = $Matches[1] -split '/'
            if ($parts.Count -ge 4) { $subPath = "$($parts[0])/$($parts[1])/$($parts[3])" }
        }
        if (-not $raw) {
            if ($subPath) { $raw = $subPath }
            elseif ($ResourceId -match '/providers/([^/]+/[^/]+)') { $raw = $Matches[1] }
            elseif ($ResourceId -match '^/subscriptions/[^/]+/?$' -or $ResourceId -match '^/providers/Microsoft\.Management/') { $raw = 'subscription' }
        }
    }
    if (-not $raw) {
        return [pscustomobject]@{ RawType = 'subscription'; Label = $subLbl; CategoryHint = 'Governance & Compliance'; IsSubscriptionLevel = $true; SpecificCategory = $false }
    }

    $candidates = New-Object System.Collections.Generic.List[string]
    if ($subPath) { $candidates.Add($subPath.ToLowerInvariant()) }
    $candidates.Add($raw.ToLowerInvariant())
    if ($raw -match '^([^/]+/[^/]+)/') { $candidates.Add($Matches[1].ToLowerInvariant()) }

    if ($rtMap) {
        foreach ($cand in $candidates) {
            if ($rtMap.PSObject.Properties[$cand]) {
                $e = $rtMap.$cand
                $isSub = [bool]($e.PSObject.Properties['subscriptionLevel'] -and $e.subscriptionLevel)
                $specCat = [bool]($e.PSObject.Properties['specificCategory'] -and $e.specificCategory)
                return [pscustomobject]@{
                    RawType             = $raw
                    Label               = [string]$e.label
                    CategoryHint        = $(if ($e.PSObject.Properties['category']) { [string]$e.category } else { '' })
                    IsSubscriptionLevel = $isSub
                    SpecificCategory    = ($specCat -or (-not $isSub))
                }
            }
        }
    }

    # Unknown resource type: humanize last segment cleanly (e.g. Microsoft.Foo/myWidgetTypes -> My Widget Types)
    $seg = if ($raw -match '/([^/]+)$') { $Matches[1] } else { $raw }
    $human = ($seg -creplace '([a-z0-9])([A-Z])', '$1 $2') -replace '[_-]+', ' '
    $human = $human.Trim()
    if ($human.Length -gt 0) { $human = $human.Substring(0, 1).ToUpperInvariant() + $human.Substring(1) } else { $human = $subLbl }
    [pscustomobject]@{ RawType = $raw; Label = $human; CategoryHint = ''; IsSubscriptionLevel = $false; SpecificCategory = $false }
}

function Get-AsoResourceTypeLabel {
    param([string]$ResourceType = '', [string]$ResourceId = '')
    (Get-AsoResourceTypeInfo -ResourceType $ResourceType -ResourceId $ResourceId).Label
}

function Get-AsoMdcCategory {
    <#
      Maps a Microsoft Defender for Cloud recommendation or sub-assessment to one of the 6 shared Azure categories
      in documented order of preference:
        1. MDC metadata categories (properties.metadata.categories) via config/azure-mappings.json
        2. Resource type map (Get-AsoResourceTypeInfo) for workload / specific resource types
        3. Config recommendation overrides (by RecommendationId, then title patterns in azure-mappings.json / report-categories.json)
        4. Documented fallback: 'Defender for Cloud' (never 'Other')
    #>
    param(
        [string]$Recommendation = '',
        [string]$ResourceType = '',
        [string]$ResourceId = '',
        [string[]]$MetadataCategories = @(),
        [string]$RecommendationId = ''
    )
    $mapCfg = Get-AsoAzureMappingsConfig
    $validCats = @('Identity & Access', 'Compute', 'Network', 'Storage & Data', 'Governance & Compliance', 'Defender for Cloud')

    # 1. MDC metadata categories (e.g. IdentityAndAccess, Compute, Networking, Data)
    if ($mapCfg -and $mapCfg.mdcMetadataCategories -and $MetadataCategories) {
        foreach ($mc in @($MetadataCategories | Where-Object { $_ })) {
            $key = ([string]$mc).Trim().ToLowerInvariant() -replace '[\s_-]+', ''
            if ($mapCfg.mdcMetadataCategories.PSObject.Properties[$key]) {
                $mapped = [string]$mapCfg.mdcMetadataCategories.$key
                if ($mapped -in $validCats) { return $mapped }
            }
        }
    }

    # 2. Resource type map (only when it identifies a specific workload/provider category, not a generic subscription target)
    $rtInfo = Get-AsoResourceTypeInfo -ResourceType $ResourceType -ResourceId $ResourceId
    if ($rtInfo -and $rtInfo.SpecificCategory -and $rtInfo.CategoryHint -and ($rtInfo.CategoryHint -in $validCats)) {
        return [string]$rtInfo.CategoryHint
    }

    # 3. Config map by RecommendationId, then title patterns
    if ($mapCfg -and $mapCfg.mdcRecommendationOverrides) {
        $ov = $mapCfg.mdcRecommendationOverrides
        if ($RecommendationId -and $ov.byId) {
            $idLow = $RecommendationId.Trim().ToLowerInvariant()
            if ($ov.byId.PSObject.Properties[$idLow]) {
                $mappedId = [string]$ov.byId.$idLow
                if ($mappedId -in $validCats) { return $mappedId }
            }
        }
        $txtHay = ([string]$Recommendation).ToLowerInvariant()
        if ($txtHay -and $ov.byTitle) {
            foreach ($rule in @($ov.byTitle)) {
                if ($rule.pattern -and $txtHay -match [string]$rule.pattern) {
                    $c = [string]$rule.category
                    if ($c -in $validCats) { return $c }
                }
            }
        }
    }

    # Fallback check against legacy mdcCategoryRules in config/report-categories.json
    $catCfg = Get-AsoCategoryConfig
    $resHay = ("$ResourceType $ResourceId").ToLowerInvariant()
    $txtHay2 = ([string]$Recommendation).ToLowerInvariant()
    foreach ($rule in @($catCfg.mdcCategoryRules | Where-Object { $_.match -eq 'resource' })) {
        if ($resHay -and $resHay -match [string]$rule.pattern) { return [string]$rule.sub }
    }
    foreach ($rule in @($catCfg.mdcCategoryRules | Where-Object { $_.match -eq 'text' })) {
        if ($txtHay2 -and $txtHay2 -match [string]$rule.pattern) { return [string]$rule.sub }
    }

    # 4. Documented fallback: Defender for Cloud (never silently 'Other')
    'Defender for Cloud'
}

function Get-AsoMdcClassification {
    <#
      Classifies a Microsoft Defender for Cloud recommendation or sub-assessment into:
        'Misconfigurations' | 'Vulnerabilities' | 'Secrets'
      Driven by config/azure-mappings.json (mdcClassification). Unknown items default to 'Misconfigurations'
      and report UnknownHint so callers can log/surface them cleanly without customer data.
    #>
    param(
        [string]$Recommendation = '',
        [string]$RecommendationId = '',
        [string]$AssessmentType = '',
        [string]$SubAssessmentCategory = '',
        [string]$AssessedResourceType = ''
    )
    $mapCfg = Get-AsoAzureMappingsConfig
    $clsCfg = if ($mapCfg -and $mapCfg.mdcClassification) { $mapCfg.mdcClassification } else { $null }
    $defKind = if ($clsCfg -and $clsCfg.default) { [string]$clsCfg.default } else { 'Misconfigurations' }

    # 1. Sub-assessment assessedResourceType (highest specificity for real ARG subassessments)
    if ($AssessedResourceType -and $clsCfg -and $clsCfg.assessedResourceTypes) {
        $kArt = $AssessedResourceType.Trim().ToLowerInvariant() -replace '[\s_-]+', ''
        if ($clsCfg.assessedResourceTypes.PSObject.Properties[$kArt]) {
            return [pscustomobject]@{ Kind = [string]$clsCfg.assessedResourceTypes.$kArt; Matched = $true; UnknownHint = '' }
        }
    }

    # 2. Sub-assessment category (e.g. Vulnerability, Secrets, SoftwareUpdate, SQL, ContainerRegistry)
    if ($SubAssessmentCategory -and $clsCfg -and $clsCfg.subAssessmentCategories) {
        $kCat = $SubAssessmentCategory.Trim().ToLowerInvariant() -replace '[\s_-]+', ''
        if ($clsCfg.subAssessmentCategories.PSObject.Properties[$kCat]) {
            return [pscustomobject]@{ Kind = [string]$clsCfg.subAssessmentCategories.$kCat; Matched = $true; UnknownHint = '' }
        }
    }

    # 3. Recommendation / parent assessment ID
    if ($RecommendationId -and $clsCfg -and $clsCfg.recommendationIds) {
        $idLow = $RecommendationId.Trim().ToLowerInvariant()
        if ($clsCfg.recommendationIds.PSObject.Properties[$idLow]) {
            return [pscustomobject]@{ Kind = [string]$clsCfg.recommendationIds.$idLow; Matched = $true; UnknownHint = '' }
        }
    }

    # 4. Title pattern rules (Secrets checked before Vulnerabilities so secret findings are never swallowed)
    $txt = ([string]$Recommendation).Trim().ToLowerInvariant()
    if ($txt -and $clsCfg -and $clsCfg.titlePatterns) {
        foreach ($p in @($clsCfg.titlePatterns)) {
            if ($p.pattern -and $txt -match [string]$p.pattern) {
                return [pscustomobject]@{ Kind = [string]$p.kind; Matched = $true; UnknownHint = '' }
            }
        }
    }

    # 5. Standard BuiltIn / CustomerManaged / CustomPolicy assessments without vuln/secret signals -> Misconfigurations
    $knownBuiltIn = @('builtin', 'customermanaged', 'custompolicy', 'builtInPolicy', '')
    $hint = ''
    if ($SubAssessmentCategory) { $hint = "subAssessmentCategory:$SubAssessmentCategory" }
    elseif ($AssessedResourceType) { $hint = "assessedResourceType:$AssessedResourceType" }
    elseif ($AssessmentType -and ($AssessmentType.Trim().ToLowerInvariant() -notin $knownBuiltIn)) { $hint = "assessmentType:$AssessmentType" }

    [pscustomobject]@{ Kind = $defKind; Matched = ($hint -eq ''); UnknownHint = $hint }
}
