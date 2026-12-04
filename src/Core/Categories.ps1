# Dashboard / report grouping: Microsoft 365 (Identity, Devices, Apps, Data) and Azure (sub-categories by area).
# Everything is driven by config/report-categories.json so a teammate can re-sort items without code changes.

function Get-AsoCategoryConfig { if (-not $script:AsoCatCfg) { $script:AsoCatCfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/report-categories.json') }; $script:AsoCatCfg }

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

function Get-AsoMdcCategory {
    <# Derives one of the 6 Azure dashboard categories for a Microsoft Defender for Cloud recommendation from resource type / Resource ID first, then recommendation title. #>
    param([string]$Recommendation = '', [string]$ResourceType = '', [string]$ResourceId = '')
    $cfg = Get-AsoCategoryConfig
    $resHay = ("$ResourceType $ResourceId").ToLowerInvariant()
    $txtHay = ([string]$Recommendation).ToLowerInvariant()
    foreach ($rule in @($cfg.mdcCategoryRules | Where-Object { $_.match -eq 'resource' })) {
        if ($resHay -and $resHay -match [string]$rule.pattern) { return [string]$rule.sub }
    }
    foreach ($rule in @($cfg.mdcCategoryRules | Where-Object { $_.match -eq 'text' })) {
        if ($txtHay -and $txtHay -match [string]$rule.pattern) { return [string]$rule.sub }
    }
    'Defender for Cloud'
}

function Get-AsoResourceTypeLabel {
    <# Turns an ARM ResourceType or ResourceId (e.g. /subscriptions/.../providers/Microsoft.Storage/storageAccounts/sa1) into a readable label (Storage Accounts, Virtual Machines, Key Vaults, ...). #>
    param([string]$ResourceType = '', [string]$ResourceId = '')
    $rt = ([string]$ResourceType).Trim()
    if (-not $rt -and $ResourceId) {
        if ($ResourceId -match '/providers/([^/]+/[^/]+)') { $rt = $Matches[1] }
        elseif ($ResourceId -match '^/subscriptions/[^/]+/?$') { $rt = 'Subscription' }
    }
    if (-not $rt) { return 'Subscription' }
    $low = $rt.ToLowerInvariant()
    $map = @{
        'subscription'                                   = 'Subscription'
        'microsoft.storage/storageaccounts'              = 'Storage Accounts'
        'microsoft.compute/virtualmachines'              = 'Virtual Machines'
        'microsoft.compute/disks'                        = 'Managed Disks'
        'microsoft.web/sites'                            = 'App Services'
        'microsoft.containerservice/managedclusters'     = 'AKS Clusters'
        'microsoft.containerregistry/registries'         = 'Container Registries'
        'microsoft.network/networksecuritygroups'        = 'Network Security Groups'
        'microsoft.network/virtualnetworks'              = 'Virtual Networks'
        'microsoft.network/publicipaddresses'            = 'Public IP Addresses'
        'microsoft.network/applicationgateways'          = 'Application Gateways'
        'microsoft.network/azurefirewalls'               = 'Azure Firewalls'
        'microsoft.keyvault/vaults'                      = 'Key Vaults'
        'microsoft.sql/servers'                          = 'SQL Servers'
        'microsoft.sql/servers/databases'                = 'SQL Databases'
        'microsoft.dbforpostgresql/flexibleservers'      = 'PostgreSQL Servers'
        'microsoft.dbformysql/flexibleservers'           = 'MySQL Servers'
        'microsoft.documentdb/databaseaccounts'          = 'Cosmos DB Accounts'
        'microsoft.operationalinsights/workspaces'       = 'Log Analytics Workspaces'
        'microsoft.recoveryservices/vaults'              = 'Recovery Services Vaults'
        'microsoft.authorization/roleassignments'        = 'RBAC Role Assignments'
        'microsoft.authorization/roledefinitions'        = 'RBAC Role Definitions'
        'microsoft.insights/activitylogalerts'           = 'Activity Log Alerts'
        'microsoft.insights/diagnosticsettings'          = 'Diagnostic Settings'
        'microsoft.security/pricings'                    = 'Defender for Cloud Plans'
        'microsoft.security/securitycontacts'            = 'Security Contacts'
    }
    if ($map.ContainsKey($low)) { return $map[$low] }
    if ($rt -match '/([^/]+)$') {
        $seg = $Matches[1]
        return (($seg -creplace '([a-z])([A-Z])', '$1 $2').Substring(0, 1).ToUpper() + ($seg -creplace '([a-z])([A-Z])', '$1 $2').Substring(1))
    }
    $rt
}
