# Customer registry + assessment result store (all local files, per-user data dir).

function Get-AsoCustomerFile { Join-Path (Get-AsoSubDir 'store') 'customers.json' }
function Invoke-AsoStoreLocked([scriptblock]$Script) {
    # the customer list is changed by the server AND by parallel background jobs: one change at a time (named mutex, also across processes), so no update is ever lost
    $m = New-Object System.Threading.Mutex($false, 'ALSecuro-store-customers'); $got = $false
    try { try { $got = $m.WaitOne(15000) } catch [System.Threading.AbandonedMutexException] { $got = $true }; & $Script } finally { if ($got) { try { $m.ReleaseMutex() } catch { } }; $m.Dispose() }
}

function Get-AsoCustomers {
    $f = Get-AsoCustomerFile; $raw = Read-AsoJson $f
    if ($null -eq $raw -and (Test-Path -LiteralPath $f)) { $raw = Read-AsoJson ($f -replace '\.json$', '.backup.json'); if ($null -ne $raw) { Write-AsoLog 'customers.json could not be read - the last good copy (customers.backup.json) is used' 'WARN' } }
    if ($null -eq $raw) { return @() }
    @($raw) | Where-Object { $_ -and $_.TenantId }
}

function Save-AsoCustomers([object[]]$Customers) {
    $f = Get-AsoCustomerFile
    Save-AsoJson -Object @($Customers) -Path $f -Depth 6
    if (@($Customers).Count) { try { Save-AsoJson -Object @($Customers) -Path ($f -replace '\.json$', '.backup.json') -Depth 6 } catch { } }   # last good copy
}

function Get-AsoCustomer([string]$TenantId) {
    Get-AsoCustomers | Where-Object { $_.TenantId -ieq $TenantId } | Select-Object -First 1
}

function Set-AsoCustomer {
    # Upsert. Unspecified properties of an existing customer are preserved.
    param(
        [Parameter(Mandatory)][string]$TenantId, [string]$DisplayName, [string]$DefaultDomain,
        [ValidateSet('Direct', 'GDAP', 'Demo')][string]$Source, [string]$Via, [string[]]$Tags, [string]$Notes,
        [string]$SignedInAs, [string[]]$AzureSubscriptionIds, [string]$LicenseOverride, [string]$AzureCheckedUtc, $AzureSubCount, [string]$AzureStatus, [string]$AzureMessage, [string]$AzureAccess, [string]$InitialDomain
    )
    $bp = $PSBoundParameters
    Invoke-AsoStoreLocked { Set-AsoCustomerUnlocked @bp }
}
function Set-AsoCustomerUnlocked {
    param(
        [Parameter(Mandatory)][string]$TenantId, [string]$DisplayName, [string]$DefaultDomain,
        [ValidateSet('Direct', 'GDAP', 'Demo')][string]$Source, [string]$Via, [string[]]$Tags, [string]$Notes,
        [string]$SignedInAs, [string[]]$AzureSubscriptionIds, [string]$LicenseOverride, [string]$AzureCheckedUtc, $AzureSubCount, [string]$AzureStatus, [string]$AzureMessage, [string]$AzureAccess, [string]$InitialDomain
    )
    $all = @(Get-AsoCustomers)
    $c = $all | Where-Object { $_.TenantId -ieq $TenantId } | Select-Object -First 1
    if (-not $c) {
        $c = [pscustomobject]@{ TenantId = $TenantId.ToLowerInvariant(); DisplayName = $TenantId; DefaultDomain = ''; Source = 'Direct'; Via = ''; Tags = @(); Notes = ''
            AddedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); SignedInAs = ''; AzureSubscriptionIds = @() }
        $all += $c
    }
    foreach ($k in 'DisplayName', 'DefaultDomain', 'Source', 'Via', 'Notes', 'SignedInAs', 'LicenseOverride', 'AzureCheckedUtc', 'AzureStatus', 'AzureMessage', 'AzureAccess', 'InitialDomain') {
        if ($PSBoundParameters.ContainsKey($k) -and $null -ne $PSBoundParameters[$k]) { $c | Add-Member -NotePropertyName $k -NotePropertyValue $PSBoundParameters[$k] -Force }
    }
    if ($PSBoundParameters.ContainsKey('AzureSubCount')) { $c | Add-Member -NotePropertyName AzureSubCount -NotePropertyValue $AzureSubCount -Force }
    if ($PSBoundParameters.ContainsKey('Tags')) { $c | Add-Member -NotePropertyName Tags -NotePropertyValue @($Tags) -Force }
    if ($PSBoundParameters.ContainsKey('AzureSubscriptionIds')) { $c | Add-Member -NotePropertyName AzureSubscriptionIds -NotePropertyValue @($AzureSubscriptionIds) -Force }
    Save-AsoCustomers $all
    $c
}

function Remove-AsoCustomer([string]$TenantId, [switch]$DeleteData) {
    Invoke-AsoStoreLocked { Save-AsoCustomers @(Get-AsoCustomers | Where-Object { $_.TenantId -ine $TenantId }) }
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
    $secs = $null; if ($Result.PSObject.Properties['_Sections']) { $secs = $Result._Sections; $Result.PSObject.Properties.Remove('_Sections') }
    if ($secs -and [int]$secs.failed -gt 0 -and [int]$secs.ok -eq 0 -and [string]$Result.Status -ne 'Failed') {
        # nothing could be read (sign-in blocked, expired PIM role, missing GDAP role...): an all-zero result must never replace the last good data
        $Result.Status = 'Failed'
    }
    if ([string]$Result.Status -eq 'Failed') {
        # never replace good data with an empty failed run: keep the last good result and only record why the latest refresh failed
        $prev = Read-AsoJson (Join-Path $dir "$name.json")
        if ($prev -and [string]$prev.Status -in 'Completed', 'Partial') {
            $why = (@($Result.Notes) -join ' ') -replace '\s+', ' '; if ($why.Length -gt 400) { $why = $why.Substring(0, 400) }
            $prev | Add-Member -NotePropertyName LastRefreshError -NotePropertyValue ([pscustomobject]@{ Utc = (Get-Date).ToUniversalTime().ToString('o'); Message = $why }) -Force
            Save-AsoJson -Object $prev -Path (Join-Path $dir "$name.json") -Depth 14
            Write-AsoLog "Refresh of $($Result.Id) for $($Result.TenantName) failed - the last good result from $($prev.GeneratedUtc) is kept: $why" 'WARN'
            return
        }
    } else { $Result.PSObject.Properties.Remove('LastRefreshError') }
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
