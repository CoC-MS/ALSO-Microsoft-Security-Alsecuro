# Customer registry + assessment result store (all local files, per-user data dir).

function Get-AsoCustomerFile { Join-Path (Get-AsoSubDir 'store') 'customers.json' }

function Get-AsoCustomers {
    $raw = Read-AsoJson (Get-AsoCustomerFile)
    if ($null -eq $raw) { return @() }
    @($raw) | Where-Object { $_ -and $_.TenantId }
}

function Save-AsoCustomers([object[]]$Customers) {
    Save-AsoJson -Object @($Customers) -Path (Get-AsoCustomerFile) -Depth 6
}

function Get-AsoCustomer([string]$TenantId) {
    Get-AsoCustomers | Where-Object { $_.TenantId -ieq $TenantId } | Select-Object -First 1
}

function Set-AsoCustomer {
    # Upsert. Unspecified properties of an existing customer are preserved.
    param(
        [Parameter(Mandatory)][string]$TenantId, [string]$DisplayName, [string]$DefaultDomain,
        [ValidateSet('Direct', 'GDAP', 'Demo')][string]$Source, [string]$Via, [string[]]$Tags, [string]$Notes,
        [string]$SignedInAs, [string[]]$AzureSubscriptionIds, [string]$LicenseOverride, [string]$AzureCheckedUtc, $AzureSubCount, [string]$AzureStatus, [string]$AzureMessage
    )
    $all = @(Get-AsoCustomers)
    $c = $all | Where-Object { $_.TenantId -ieq $TenantId } | Select-Object -First 1
    if (-not $c) {
        $c = [pscustomobject]@{ TenantId = $TenantId.ToLowerInvariant(); DisplayName = $TenantId; DefaultDomain = ''; Source = 'Direct'; Via = ''; Tags = @(); Notes = ''
            AddedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); SignedInAs = ''; AzureSubscriptionIds = @() }
        $all += $c
    }
    foreach ($k in 'DisplayName', 'DefaultDomain', 'Source', 'Via', 'Notes', 'SignedInAs', 'LicenseOverride', 'AzureCheckedUtc', 'AzureStatus', 'AzureMessage') {
        if ($PSBoundParameters.ContainsKey($k) -and $null -ne $PSBoundParameters[$k]) { $c | Add-Member -NotePropertyName $k -NotePropertyValue $PSBoundParameters[$k] -Force }
    }
    if ($PSBoundParameters.ContainsKey('AzureSubCount')) { $c | Add-Member -NotePropertyName AzureSubCount -NotePropertyValue $AzureSubCount -Force }
    if ($PSBoundParameters.ContainsKey('Tags')) { $c | Add-Member -NotePropertyName Tags -NotePropertyValue @($Tags) -Force }
    if ($PSBoundParameters.ContainsKey('AzureSubscriptionIds')) { $c | Add-Member -NotePropertyName AzureSubscriptionIds -NotePropertyValue @($AzureSubscriptionIds) -Force }
    Save-AsoCustomers $all
    $c
}

function Remove-AsoCustomer([string]$TenantId, [switch]$DeleteData) {
    Save-AsoCustomers @(Get-AsoCustomers | Where-Object { $_.TenantId -ine $TenantId })
    if ($DeleteData) {
        $d = Get-AsoTenantDir $TenantId
        if (Test-Path $d) { Remove-Item $d -Recurse -Force }
    }
}

function Get-AsoTenantDir([string]$TenantId) {
    # Tenant id is used as a folder name: only accept GUID-ish values to prevent path traversal.
    if ($TenantId -notmatch '^[0-9a-zA-Z\-]{8,64}$') { throw "Invalid tenant id '$TenantId'." }
    $p = Join-Path (Get-AsoSubDir 'tenants') $TenantId.ToLowerInvariant()
    if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    $p
}

function Save-AsoResult($Result) {
    $dir = Get-AsoTenantDir $Result.TenantId
    $name = ConvertTo-AsoSlug $Result.Id
    Save-AsoJson -Object $Result -Path (Join-Path $dir "$name.json") -Depth 14
    # Append compact KPI history for trending (kept to the last 120 entries per assessment).
    $histFile = Join-Path $dir "$name.history.json"
    $hist = @(Read-AsoJson $histFile)
    $entry = [pscustomobject]@{ Utc = $Result.GeneratedUtc; Kpis = @($Result.Kpis | ForEach-Object { [pscustomobject]@{ Key = $_.Key; Value = $_.Value } }) }
    $hist = @($hist | Where-Object { $_ }) + $entry
    if ($hist.Count -gt 120) { $hist = $hist[($hist.Count - 120)..($hist.Count - 1)] }
    Save-AsoJson -Object $hist -Path $histFile -Depth 6
}

function Get-AsoResult([string]$TenantId, [string]$Id) {
    Read-AsoJson (Join-Path (Get-AsoTenantDir $TenantId) ((ConvertTo-AsoSlug $Id) + '.json'))
}

function Get-AsoResultHistory([string]$TenantId, [string]$Id) {
    @(Read-AsoJson (Join-Path (Get-AsoTenantDir $TenantId) ((ConvertTo-AsoSlug $Id) + '.history.json'))) | Where-Object { $_ }
}

function Save-AsoSnapshot {
    # Generic named snapshot for drift detection (e.g. Conditional Access policy set).
    param([string]$TenantId, [string]$Name, $Data)
    Save-AsoJson -Object $Data -Path (Join-Path (Get-AsoTenantDir $TenantId) ("snapshot-$(ConvertTo-AsoSlug $Name).json")) -Depth 20
}
function Get-AsoSnapshot([string]$TenantId, [string]$Name) {
    Read-AsoJson (Join-Path (Get-AsoTenantDir $TenantId) ("snapshot-$(ConvertTo-AsoSlug $Name).json"))
}
