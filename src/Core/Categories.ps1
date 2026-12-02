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
