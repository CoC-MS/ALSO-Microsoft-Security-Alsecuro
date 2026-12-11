# Customer registry + assessment result store (all local files, per-user data dir).

function Get-AsoCustomerFile { Join-Path (Get-AsoSubDir 'store') 'customers.json' }
function Invoke-AsoStoreLocked([scriptblock]$Script) {
    # the customer list is changed by the server AND by parallel background jobs: one change at a time (named mutex, also across processes), so no update is ever lost.
    # If the lock cannot be had in 15 s nothing is written (a write without the lock could silently undo another change).
    Invoke-AsoNamedLock 'store-customers' $Script
}

$script:AsoCustCache = $null
function Get-AsoCustomers {
    $f = Get-AsoCustomerFile
    if (-not (Test-Path -LiteralPath $f)) { return @() }
    # read cache: the list is read for every customer row / lookup; with hundreds of customers re-parsing the file each time made the console slow.
    # It is keyed on the file's write time + size, so a change by another runspace or process is always seen. Callers get copies, never the cached objects.
    $fi = $null; try { $fi = [IO.FileInfo]::new($f) } catch { }
    $key = if ($fi) { "$($fi.LastWriteTimeUtc.Ticks)|$($fi.Length)" } else { '' }
    if ($key -and $script:AsoCustCache -and $script:AsoCustCache.Key -eq $key) { return @($script:AsoCustCache.Items | ForEach-Object { $_.PSObject.Copy() }) }
    $items = @(Get-AsoCustomersFromDisk $f)
    if ($key -and $items.Count) { $script:AsoCustCache = @{ Key = $key; Items = @($items | ForEach-Object { $_.PSObject.Copy() }) } } else { $script:AsoCustCache = $null }
    $items
}
function Get-AsoCustomersFromDisk([string]$f) {
    # an empty list is written as '[]' (older versions wrote an empty file): that is "no customers", NOT a damaged file - the backup must not bring removed customers back
    $txt = $null; try { $txt = [IO.File]::ReadAllText($f) } catch { }
    if ($null -ne $txt -and ($txt.Trim() -eq '' -or $txt.Trim() -eq '[]')) { return @() }
    $raw = $null; $why = ''
    if ($null -ne $txt) { try { $raw = $txt | ConvertFrom-Json -ErrorAction Stop } catch { $why = $_.Exception.Message } }
    else { $raw = Read-AsoJson $f; if ($null -eq $raw) { $why = 'locked' } }   # another program (antivirus, backup, sync) held the file: Read-AsoJson retries
    if ($null -eq $raw) {
        $bf = $f -replace '\.json$', '.backup.json'; $raw = Read-AsoJson $bf
        if ($null -ne $raw) {
            if ($null -ne $txt -and $why) { Repair-AsoCustomerFile -Path $f -Backup $bf -Damaged $txt -Why $why }
            elseif (-not $script:AsoCustWarnAt -or ((Get-Date) - $script:AsoCustWarnAt).TotalMinutes -ge 10) { $script:AsoCustWarnAt = Get-Date; Write-AsoLog 'customers.json could not be opened (locked by another program?) - the last good copy (customers.backup.json) is used for now' 'WARN' }
        }
    }
    if ($null -eq $raw) { return @() }
    @($raw) | Where-Object { $_ -and $_.TenantId }
}

function Repair-AsoCustomerFile([string]$Path, [string]$Backup, [string]$Damaged, [string]$Why) {
    # customers.json can be read but is not valid JSON: put the last good copy back ONCE (it used to be re-read and warned about on every request, for good).
    # The damaged file is kept next to it, so nothing is lost and the cause can be looked at. Only when the file is still the same damaged text (under the store lock).
    try {
        Invoke-AsoNamedLock 'store-customers' {
            $now = $null; try { $now = [IO.File]::ReadAllText($Path) } catch { }
            if ($now -ne $Damaged) { return }   # someone saved the list in the meantime
            $keep = $Path -replace '\.json$', ".damaged-$((Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')).json"
            [IO.File]::WriteAllText($keep, $Damaged, (New-Object Text.UTF8Encoding($false)))
            Save-AsoJson -Object ([IO.File]::ReadAllText($Backup)) -Path $Path -Raw
            $script:AsoCustCache = $null
            Write-AsoLog "customers.json was damaged ($(if ($Why.Length -gt 160) { $Why.Substring(0, 160) } else { $Why })) - restored from the last good copy (customers.backup.json); the damaged file was kept as $(Split-Path $keep -Leaf)" 'WARN'
        } -LockTimeoutMs 3000
    } catch { Write-AsoLog "customers.json is damaged and could not be restored yet: $($_.Exception.Message)" 'WARN' }
}
function Save-AsoCustomers([object[]]$Customers) {
    $script:AsoCustCache = $null
    $f = Get-AsoCustomerFile
    if (-not @($Customers).Count) { Save-AsoJson -Object '[]' -Path $f -Raw; return }   # '@() | ConvertTo-Json' is empty text, which looked like a damaged file
    Save-AsoJson -Object @($Customers) -Path $f -Depth 6
    if (@($Customers).Count) { try { Save-AsoJson -Object @($Customers) -Path ($f -replace '\.json$', '.backup.json') -Depth 6 } catch { } }   # last good copy
}

function Get-AsoCustomer([string]$TenantId) {
    Get-AsoCustomers | Where-Object { $_.TenantId -ieq $TenantId } | Select-Object -First 1
}

# ---- customer groups (manual): names and members in local-settings.json; a group never owns a customer - deleting it changes nothing else ----
function Test-AsoGroupName([string]$Name) { $n = ([string]$Name).Trim(); ($n.Length -ge 1) -and ($n.Length -le 40) -and ($n -match '^[\p{L}\p{N} _.,&()+#/-]+$') }
function Get-AsoManualGroups {
    $known = @{}; foreach ($c in @(Get-AsoCustomers)) { $known[[string]$c.TenantId] = 1 }
    foreach ($g in @(Get-AsoLocalSetting 'customerGroups' @())) {
        if (-not $g -or -not $g.id) { continue }
        [pscustomobject]@{ id = [string]$g.id; name = [string]$g.name; kind = 'manual'; members = @(@($g.members) | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $known.ContainsKey($_) } | Select-Object -Unique) }   # a removed customer is no member any more
    }
}
function Set-AsoCustomerGroup {
    # Creates (no -Id) or changes a manual group. Members must be known customers; the name must be unique.
    param([string]$Id = '', [Parameter(Mandatory)][string]$Name, [string[]]$Members = @())
    $n = ([string]$Name).Trim(); if (-not (Test-AsoGroupName $n)) { throw 'The group name must be 1 to 40 characters: letters, digits, spaces and . , & ( ) + # / - _' }
    $known = @{}; foreach ($c in @(Get-AsoCustomers)) { $known[[string]$c.TenantId] = 1 }
    $m = @(@($Members) | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique); $bad = @($m | Where-Object { -not $known.ContainsKey($_) })
    if ($bad.Count) { throw "Unknown customer in the group: $($bad[0])" }
    $all = @(Get-AsoManualGroups); if (@($all | Where-Object { $_.name -ieq $n -and $_.id -ne $Id }).Count) { throw "A group named '$n' already exists." }
    if ($Id) { $g = @($all | Where-Object { $_.id -eq $Id })[0]; if (-not $g) { throw 'The group no longer exists.' }; $g.name = $n; $g.members = $m }
    else { if ($all.Count -ge 100) { throw 'There are already 100 groups.' }; $g = [pscustomobject]@{ id = 'g' + [guid]::NewGuid().ToString('N').Substring(0, 12); name = $n; kind = 'manual'; members = $m }; $all += $g }
    Set-AsoLocalSetting 'customerGroups' @($all | ForEach-Object { [pscustomobject]@{ id = $_.id; name = $_.name; members = @($_.members) } })
    $g
}
function Remove-AsoCustomerGroup([string]$Id) {
    $all = @(Get-AsoManualGroups); $left = @($all | Where-Object { $_.id -ne $Id }); if ($left.Count -eq $all.Count) { return $false }
    Set-AsoLocalSetting 'customerGroups' @($left | ForEach-Object { [pscustomobject]@{ id = $_.id; name = $_.name; members = @($_.members) } }); $true
}

function Set-AsoCustomer {
    # Upsert. Unspecified properties of an existing customer are preserved.
    param(
        [Parameter(Mandatory)][string]$TenantId, [string]$DisplayName, [string]$DefaultDomain,
        [ValidateSet('Direct', 'GDAP', 'Demo')][string]$Source, [string]$Via, [string[]]$Tags, [string]$Notes,
        [string]$SignedInAs, [string[]]$AzureSubscriptionIds, [string]$LicenseOverride, [string]$AzureCheckedUtc, $AzureSubCount, [string]$AzureStatus, [string]$AzureMessage, [string]$AzureAccess, [string]$InitialDomain,
        [string]$GdapStatus, [string]$GdapEnds, [string[]]$GdapRoles, [string]$GdapCheckedUtc, $GdapAccess, [string]$GdapAccessCheckedUtc, [string]$GdapAutoExtend, [string[]]$GdapUserRoleIds, [string]$GdapUserRolesUtc
    )
    $bp = $PSBoundParameters
    Invoke-AsoStoreLocked { Set-AsoCustomerUnlocked @bp }
}
function Set-AsoCustomerUnlocked {
    param(
        [Parameter(Mandatory)][string]$TenantId, [string]$DisplayName, [string]$DefaultDomain,
        [ValidateSet('Direct', 'GDAP', 'Demo')][string]$Source, [string]$Via, [string[]]$Tags, [string]$Notes,
        [string]$SignedInAs, [string[]]$AzureSubscriptionIds, [string]$LicenseOverride, [string]$AzureCheckedUtc, $AzureSubCount, [string]$AzureStatus, [string]$AzureMessage, [string]$AzureAccess, [string]$InitialDomain,
        [string]$GdapStatus, [string]$GdapEnds, [string[]]$GdapRoles, [string]$GdapCheckedUtc, $GdapAccess, [string]$GdapAccessCheckedUtc, [string]$GdapAutoExtend, [string[]]$GdapUserRoleIds, [string]$GdapUserRolesUtc
    )
    $all = @(Get-AsoCustomers)
    $c = $all | Where-Object { $_.TenantId -ieq $TenantId } | Select-Object -First 1
    # only a sign-in / GDAP import / demo set-up (they pass -Source) may ADD a customer. A background update (Azure check, licence, domain...) that finishes
    # after the customer was removed must not bring it back.
    if (-not $c -and -not $PSBoundParameters.ContainsKey('Source')) { return $null }
    if (-not $c) {
        $c = [pscustomobject]@{ TenantId = $TenantId.ToLowerInvariant(); DisplayName = $TenantId; DefaultDomain = ''; Source = 'Direct'; Via = ''; Tags = @(); Notes = ''
            AddedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); SignedInAs = ''; AzureSubscriptionIds = @() }
        $all += $c
    }
    foreach ($k in 'DisplayName', 'DefaultDomain', 'Source', 'Via', 'Notes', 'SignedInAs', 'LicenseOverride', 'AzureCheckedUtc', 'AzureStatus', 'AzureMessage', 'AzureAccess', 'InitialDomain', 'GdapStatus', 'GdapEnds', 'GdapCheckedUtc', 'GdapAccessCheckedUtc', 'GdapAutoExtend', 'GdapUserRolesUtc') {
        if ($PSBoundParameters.ContainsKey($k) -and $null -ne $PSBoundParameters[$k]) { $c | Add-Member -NotePropertyName $k -NotePropertyValue $PSBoundParameters[$k] -Force }
    }
    if ($PSBoundParameters.ContainsKey('AzureSubCount')) { $c | Add-Member -NotePropertyName AzureSubCount -NotePropertyValue $AzureSubCount -Force }
    if ($PSBoundParameters.ContainsKey('Tags')) { $c | Add-Member -NotePropertyName Tags -NotePropertyValue @($Tags) -Force }
    if ($PSBoundParameters.ContainsKey('GdapAccess') -and $null -ne $GdapAccess) { $c | Add-Member -NotePropertyName GdapAccess -NotePropertyValue $GdapAccess -Force }   # the last GDAP access check (no tokens)
    if ($PSBoundParameters.ContainsKey('GdapUserRoleIds')) { $c | Add-Member -NotePropertyName GdapUserRoleIds -NotePropertyValue @($GdapUserRoleIds) -Force }   # the roles the signed-in partner USER really has (group membership checked at the GDAP refresh)
    if ($PSBoundParameters.ContainsKey('GdapRoles')) { $c | Add-Member -NotePropertyName GdapRoles -NotePropertyValue @($GdapRoles) -Force }
    if ($PSBoundParameters.ContainsKey('AzureSubscriptionIds')) { $c | Add-Member -NotePropertyName AzureSubscriptionIds -NotePropertyValue @($AzureSubscriptionIds) -Force }
    Save-AsoCustomers $all
    $c
}

function Remove-AsoCustomers {
    <# Removes customers from the list in ONE locked write, forgets their sign-ins and (optionally) deletes their stored data.
       A folder that cannot be deleted (a file still open, e.g. by a running job) does not stop the others; returns the ids whose data could not be fully deleted. #>
    param([string[]]$TenantIds, [switch]$DeleteData)
    $ids = @($TenantIds | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Select-Object -Unique); if (-not $ids.Count) { return @() }
    Invoke-AsoStoreLocked { Save-AsoCustomers @(Get-AsoCustomers | Where-Object { $ids -notcontains ([string]$_.TenantId).ToLowerInvariant() }) }
    if (Get-Command Remove-AsoTenantSessions -ErrorAction SilentlyContinue) { try { Remove-AsoTenantSessions -TenantIds $ids } catch { Write-AsoLog "Sign-ins of removed customers could not all be cleared: $($_.Exception.Message)" 'WARN' } }
    $bad = New-Object System.Collections.Generic.List[string]
    if ($DeleteData) {
        foreach ($id in $ids) {
            if ($id -notmatch '^[0-9a-zA-Z\-]{8,64}$') { continue }
            $sf = Join-Path (Get-AsoSubDir 'status') "$id.json"
            try { if (Test-Path -LiteralPath $sf) { Remove-Item -LiteralPath $sf -Force -ErrorAction Stop } }
            catch { $bad.Add($id); Write-AsoLog "Status cache for removed customer $id could not be deleted: $($_.Exception.Message)" 'WARN' }
            $d = Join-Path (Get-AsoSubDir 'tenants') $id
            if (-not (Test-Path -LiteralPath $d)) { continue }
            try { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction Stop }
            catch { Start-Sleep -Milliseconds 400; try { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction Stop } catch { $bad.Add($id); Write-AsoLog "Data of removed customer $id could not be fully deleted: $($_.Exception.Message)" 'WARN' } }
        }
        if ($bad.Count) { $pf = Join-Path (Get-AsoSubDir 'store') 'pending-delete.json'; $old = @(Read-AsoJson $pf | Where-Object { $_ }); Save-AsoJson -Object @(@($old) + $bad.ToArray() | Select-Object -Unique) -Path $pf -Depth 3 }
    }
    Write-AsoLog "Removed $($ids.Count) customer(s)"
    $bad.ToArray()
}
function Complete-AsoPendingDeletes {
    # data folders of removed customers that were still in use at removal time (called at start-up). A customer that was added again is never touched.
    $pf = Join-Path (Get-AsoSubDir 'store') 'pending-delete.json'; if (-not (Test-Path -LiteralPath $pf)) { return }
    $left = New-Object System.Collections.Generic.List[string]
    foreach ($id in @(Read-AsoJson $pf | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })) {
        if ($id -notmatch '^[0-9a-zA-Z\-]{8,64}$' -or (Get-AsoCustomer $id)) { continue }
        $sf = Join-Path (Get-AsoSubDir 'status') "$id.json"
        try { if (Test-Path -LiteralPath $sf) { Remove-Item -LiteralPath $sf -Force -ErrorAction Stop } } catch { $left.Add($id); Write-AsoLog "Pending Status cache deletion failed for ${id}: $($_.Exception.Message)" 'WARN' }
        $d = Join-Path (Get-AsoSubDir 'tenants') $id
        try { if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction Stop } } catch { $left.Add($id) }
    }
    if ($left.Count) { Save-AsoJson -Object $left.ToArray() -Path $pf -Depth 3 } else { Remove-Item -LiteralPath $pf -Force -ErrorAction SilentlyContinue }
}
function Remove-AsoCustomer([string]$TenantId, [switch]$DeleteData) { [void](Remove-AsoCustomers -TenantIds @($TenantId) -DeleteData:$DeleteData) }

function Get-AsoTenantDir([string]$TenantId) {
    # Tenant id is used as a folder name: only accept GUID-ish values to prevent path traversal.
    if ($TenantId -notmatch '^[0-9a-zA-Z\-]{8,64}$') { throw "Invalid tenant id '$TenantId'." }
    $p = Join-Path (Get-AsoSubDir 'tenants') $TenantId.ToLowerInvariant()
    if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    $p
}

function Save-AsoResult($Result) {
    if (-not (Get-AsoCustomer ([string]$Result.TenantId))) { Write-AsoLog "Result $($Result.Id) not saved: the customer was removed while it ran"; return }   # a job that finishes after the removal must not re-create the data folder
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
    $path = Join-Path (Get-AsoTenantDir $TenantId) ((ConvertTo-AsoSlug $Id) + '.json')
    $result = Read-AsoJson $path
    if ($result -and $Id -eq 'SecurityAlerts') {
        $tables = @($result.Tables | Where-Object { $_.Id -ne 'incidents' })
        $kpis = @($result.Kpis | Where-Object { $_.Key -ne 'incidentsActive' })
        $hasIncidentCache = @($result.Tables | Where-Object { $_.Id -eq 'incidents' }).Count -gt 0 -or
            @($result.Kpis | Where-Object { $_.Key -eq 'incidentsActive' }).Count -gt 0 -or
            $result.PSObject.Properties['IncidentsError']
        if ($hasIncidentCache) {
            $result.Tables = $tables
            $result.Kpis = $kpis
            if ($result.PSObject.Properties['IncidentsError']) { $result.PSObject.Properties.Remove('IncidentsError') }
            Save-AsoJson -Object $result -Path $path -Depth 14
        }
    }
    $result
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
