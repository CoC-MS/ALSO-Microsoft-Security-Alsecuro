param([Parameter(Mandatory)][string]$DataDir)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $DataDir) { throw 'Use a new, empty, test-owned data directory.' }
$env:ASO_DATA_DIR = $DataDir
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\Core\Common.ps1')
. (Join-Path $root 'src\Core\Runner.ps1')
foreach ($file in Get-AsoModuleFiles) { . $file }
. (Join-Path $root 'src\Server\Api.ps1')
Set-AsoHttpHandler { throw 'Unexpected network request in Status tests.' }
$script:StatusInteractiveCalled = $false
function Invoke-AsoBrowserSignIn { $script:StatusInteractiveCalled = $true; throw 'Interactive authentication is forbidden in Status tests.' }
function Assert($Condition, [string]$Message) { if (-not $Condition) { throw "Status assertion failed: $Message" } }
function Reject([scriptblock]$Action, [string]$Message) { $failed = $false; try { & $Action | Out-Null } catch { $failed = $true }; Assert $failed $Message }
function Check([string]$Id) { @($script:checks | Where-Object id -eq $Id)[0] }
$tenant = [pscustomobject]@{ TenantId = '11111111-aaaa-4aaa-8aaa-000000000001'; DisplayName = 'Synthetic Status customer'; Source = 'Demo' }
[void](Set-AsoCustomer -TenantId $tenant.TenantId -DisplayName $tenant.DisplayName -Source Demo)
$initial = Get-AsoStatusView
Assert ($initial.ok -and $initial.rows[0].state -eq 'notCollected') 'First cache-only visit works without any snapshot or network.'
1..6 | ForEach-Object { [void]$script:ActiveJobs.Add([pscustomobject]@{ Name = 'Synthetic queue blocker'; Pending = $false; Immediate = $false; Info = @{ quiet = $true } }) }
$queued = Invoke-AsoApi -Method POST -Path 'status/refresh' -Body @{ force = $false }
$coalesced = Invoke-AsoApi -Method POST -Path 'status/refresh' -Body @{ force = $true }
Assert ($queued.jobId -eq $coalesced.jobId -and @($script:ActiveJobs | Where-Object Name -eq 'Workspace Status').Count -eq 1) 'Simultaneous tabs/manual refresh reuse the queued Status job.'
$script:ActiveJobs.Clear()
$now = [datetimeoffset]::UtcNow
$settings = Get-AsoStatusSettings
$src = Get-AsoStatusDemoSources $tenant
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check stale-users).count -eq 1) 'Stale enabled member uses successful sign-in.'
Assert ((Check disabled-licensed-users).count -eq 1) 'Disabled licences are independent.'
Assert ((Check users-without-mfa).count -eq 1) 'Enabled member with explicit registration false.'
Assert ((Check outdated-os).availability -eq 'notConfigured') 'No invented OS minimum.'
Assert ((Check entra-not-in-intune).count -eq 1) 'Join uses deviceId, not either object ID.'
Assert ((Check noncompliant-devices).count -eq 1) 'Only explicit noncompliant devices.'
Assert ((Check devices-in-grace).count -eq 1) 'Grace is a separate finding.'
Assert ((Check overassigned-licences).count -eq 2) 'Count excess seats, not SKUs.'
Assert ((Check unassigned-licences).count -eq 5) 'Count spare seats, not usage.'
Assert ((Check risky-users).level -eq 'red') 'High atRisk user.'
Assert ((Check devices-no-compliance-policy).count -eq 1) 'Explicit corroborated negative report.'
Assert ((Check expiring-enterprise-certificates).count -eq 1) 'Enterprise signing metadata is separate.'
Assert ((Check threat-connectors).level -eq 'red') 'Unresponsive connector.'
Assert ((Check autopilot-sync).level -eq 'red') 'Failed beta sync.'
Assert ((Check unverified-domains).count -eq 1) 'Explicit unverified domain.'

$user = $src.users.items[0]
$user.signInActivity.lastSuccessfulSignInDateTime = $now.AddDays(-90).ToString('o')
$user.signInActivity | Add-Member lastSignInDateTime $now.ToString('o') -Force
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check stale-users).count -eq 1) 'Failed/recent attempt does not reset successful inactivity.'
$user.signInActivity.lastSuccessfulSignInDateTime = $now.AddDays(-90).AddSeconds(1).ToString('o')
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check stale-users).count -eq 0) 'Exact threshold uses timestamp, not rounded days.'
$user.signInActivity.lastSuccessfulSignInDateTime = $null
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check stale-users).level -eq 'unknown') 'Missing successful history is not green/stale.'

$src = Get-AsoStatusDemoSources $tenant
$settings.osMinimumVersions = [pscustomobject]@{ Windows = '10.0.26100'; macOS = ''; iOS = '17.1.0'; Android = '' }
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check outdated-os).count -eq 1) 'Numeric build comparisons and trailing-zero equality.'
$src.intune.items[0].isEncrypted = $null
$src.intune.items[0].complianceState = 'error'
$src.intune.items[1].jailBroken = ''
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check unencrypted-devices).count -eq $null) 'Null encryption is unknown.'
Assert ((Check noncompliant-devices).count -eq 0 -and (Check noncompliant-devices).availability -eq 'partial') 'Policy errors are not noncompliant findings or healthy.'
Assert ((Check jailbroken-devices).count -eq $null) 'Empty jailbreak is unknown.'
$src = Get-AsoStatusDemoSources $tenant
$src.visibility.state = 'unknown'
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check entra-not-in-intune).count -eq 0 -and (Check entra-not-in-intune).unknown -eq 1) 'Scoped/GDAP visibility blocks negative conclusions but keeps positive match.'
$src.visibility.state = 'available'
$src.intune.collectionId = 'different-refresh'
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check entra-not-in-intune).count -eq $null) 'Mixed-refresh inventories never produce current absence conclusions.'
$src.intune.collectionId = $src.entra.collectionId
$src.intune.items[0].azureADDeviceId = $src.intune.items[0].azureADDeviceId.ToUpperInvariant()
$src.intune.items += $src.intune.items[0]
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check entra-not-in-intune).count -eq 1) 'Duplicate re-enrolments and GUID case do not create false absences.'
$src.intune.items[0].azureADDeviceId = '00000000-0000-0000-0000-000000000000'
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check entra-not-in-intune).count -eq $null) 'Unmappable rows block unsupported negative conclusions.'
$src = Get-AsoStatusDemoSources $tenant
$src.appliedPolicies.items[0].policies = @([pscustomobject]@{ id = 'policy'; displayName = 'Actual assigned policy'; state = 'compliant' })
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check devices-no-compliance-policy).count -eq $null) 'Applied-policy contradiction makes coverage unknown.'
$src.skus.items[1].prepaidUnits.warning = 4
$src.domains.items[0].isVerified = $null
$src.risk = New-AsoStatusSource -State unavailable -Reason 'Entra ID P2 not available.'
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check overassigned-licences).count -eq 0 -and (Check overassigned-licences).unknown -eq 1) 'Grace/warning capacity is not oversold seats.'
Assert ((Check unverified-domains).count -eq $null) 'Null verification is not false.'
Assert ((Check risky-users).count -eq $null) 'Missing P2 does not count as zero risk.'
$src = Get-AsoStatusDemoSources $tenant
$src.skus.items[0].servicePlans = @()
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check risky-users).availability -eq 'unavailable') 'An otherwise successful risk read cannot disguise missing P2 licence evidence.'
$src.organization.items = @([pscustomobject]@{ id = 'org' })
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check directory-sync).level -eq 'unknown') 'An omitted sync property is not cloud-only.'
$src = Get-AsoStatusDemoSources $tenant
$src.autopilot.items[0].syncStatus = 'inProgress'
$src.autopilot.items[0].lastManualSyncTriggerDateTime = $now.AddHours(-169).ToString('o')
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check autopilot-sync).count -eq 1) 'Stuck manual Autopilot sync respects configured age.'
$src.autopilot.items[0].lastManualSyncTriggerDateTime = $now.AddMinutes(-3).ToString('o')
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check autopilot-sync).count -eq 0) 'Recent in-progress Autopilot is not a failure.'
$src = Get-AsoStatusDemoSources $tenant
$src.entra.items[0].accountEnabled = $false
$src.users.items[3].accountEnabled = $false
$src.health.items[0].findings += [pscustomobject]@{ key = 'bg-disabled|synthetic'; level = 'problem'; text = 'Synthetic account disabled.' }
$checks = @(Get-AsoStatusChecks $src $settings $tenant $now)
Assert ((Check stale-entra-devices).count -eq 0) 'Stale Entra check excludes disabled records independently of unmanaged records.'
Assert ((Check pending-guest-invites).count -eq 1) 'Pending invitation age does not depend on enabled/sign-in state.'
Assert ((Check inactive-guests).count -eq 1) 'Pending invitations are not inactive-guest evidence.'
Assert ((Check break-glass-health).count -eq 1 -and (Check break-glass-health).rows.Count -eq 2) 'Break-glass tile counts customers, details retain individual Health findings.'

$before = (Get-AsoConfig).thresholds | ConvertTo-Json -Compress
Set-AsoLocalSetting 'unrelated' 'preserved'
[void](Set-AsoStatusSettings ([pscustomobject]@{ userDays = 120; osMinimumVersions = [pscustomobject]@{ Windows = '10.0.26100' } }))
Assert ((Get-AsoStatusSettings).userDays -eq 120) 'Status settings persist.'
Assert ((Get-AsoLocalSetting unrelated) -eq 'preserved') 'Other local settings preserved.'
Assert (((Get-AsoConfig).thresholds | ConvertTo-Json -Compress) -eq $before) 'Assessment thresholds unchanged.'
$saved = Invoke-AsoApi -Method POST -Path 'status/settings' -Body @{ userDays = 120; osMinimumVersions = @{ Windows = '10.0.26100' } }
Assert ($saved.ok -and $saved.settings.userDays -eq 120) 'Actual HTTP hashtable body validates and persists settings.'
Reject { Set-AsoStatusSettings ([pscustomobject]@{ userDays = 0 }) } 'Invalid setting rejected.'
Reject { Set-AsoStatusSettings ([pscustomobject]@{ userDays = 1.5 }) } 'Fractional day rejected.'
Reject { Set-AsoStatusSettings ([pscustomobject]@{ osMinimumVersions = [pscustomobject]@{ Windows = 'Windows 11' } }) } 'Marketing version rejected.'
Reject { Set-AsoStatusSettings ([pscustomobject]@{ assessmentHours = 4 }) } 'Non-Status setting rejected.'
Reject { Get-AsoStatusFile '..\escape' } 'Path traversal rejected.'

# The actual collector uses fake HTTP, including full pagination and a sign-in-only fallback.
$script:StatusHttpCalls = [Collections.Generic.List[string]]::new()
$script:StatusFailLaterPage = $false
Set-AsoHttpHandler {
    param($method, $uri, $body)
    if ($method -ne 'GET') { throw 'Tenant writes are forbidden in Status.' }
    $script:StatusHttpCalls.Add($uri)
    if ($uri -like '*users?*signInActivity*') { throw 'HTTP 403 signInActivity requires Entra ID P1.' }
    if ($uri -like '*nextStatusPage=2') {
        if ($script:StatusFailLaterPage) { throw 'Synthetic later-page failure.' }
        return ConvertTo-DemoObj @{ value = @(@{ id = 'base-user-2'; accountEnabled = $false; assignedLicenses = @(@{ skuId = 'cccccccc-1111-4111-8111-111111111111' }) }) }
    }
    if ($uri -like '*/users?*') { return ConvertTo-DemoObj @{ value = @(@{ id = 'base-user'; accountEnabled = $false; assignedLicenses = @(@{ skuId = 'cccccccc-1111-4111-8111-111111111111' }) }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?nextStatusPage=2' } }
    if ($uri -like '*/applications?*') { return ConvertTo-DemoObj @{ value = @(@{ id = 'app'; displayName = 'Synthetic'; keyCredentials = @(@{ keyId = 'key'; key = 'NEVER-PERSIST'; endDateTime = '2040-01-01T00:00:00Z' }); passwordCredentials = @(@{ keyId = 'pw'; secretText = 'NEVER-PERSIST'; endDateTime = '2040-01-01T00:00:00Z' }) }) } }
    if ($uri -like '*/vppTokens?*') { return ConvertTo-DemoObj @{ value = @(@{ id = 'vpp'; token = 'NEVER-PERSIST'; expirationDateTime = '2040-01-01T00:00:00Z' }) } }
    return ConvertTo-DemoObj @{ value = @() }
}
$read = Read-AsoStatusSources $tenant
$checks = @(Get-AsoStatusChecks $read (Get-AsoStatusSettings) $tenant)
Assert ((Check disabled-licensed-users).count -eq 2) 'Base-user fallback follows all pages.'
Assert ((Check stale-users).availability -eq 'unavailable') 'Failed sign-in projection remains unavailable.'
Assert (($read | ConvertTo-Json -Depth 20) -notmatch 'NEVER-PERSIST|secretText') 'Credential/key/token values excluded from persistence.'
Assert (@($StatusHttpCalls | Where-Object { $_ -match '/beta/deviceManagement/(depOnboardingSettings|windowsAutopilotSettings)' }).Count -eq 2) 'Only documented beta sources use beta.'
Assert (-not @($StatusHttpCalls | Where-Object { $_ -match '/sync($|\?)' }).Count) 'No Autopilot sync action.'
$projected = @(Select-AsoStatusMetadata @([pscustomobject]@{ id = 'app'; passwordCredentials = $null }) 'id,passwordCredentials')
Assert ($null -eq $projected[0].passwordCredentials) 'Null credential metadata is not rewritten into a healthy empty list.'
$script:StatusFailLaterPage = $true
$read = Read-AsoStatusSources $tenant
$checks = @(Get-AsoStatusChecks $read (Get-AsoStatusSettings) $tenant)
Assert ((Check disabled-licensed-users).availability -eq 'unavailable' -and (Check disabled-licensed-users).count -eq $null) 'Later-page failures never produce a complete-looking partial inventory.'
$script:StatusFailLaterPage = $false

$attempt = @(Invoke-AsoStatusRefresh -Tenant $tenant)
Assert ($attempt.Count -eq 1) 'First daily visit attempts customer.'
$attempt = @(Invoke-AsoStatusRefresh -Tenant $tenant)
Assert ($attempt.Count -eq 0) 'Repeated entry uses persisted gate.'
[void](Invoke-AsoStatusRefresh -Tenant $tenant -Force)
Assert ((Get-AsoStatusSnapshot $tenant.TenantId).historical.checkedUtc) 'Prior snapshot remains historical.'
$failedSource = Get-AsoStatusSnapshot $tenant.TenantId
$failedSource.sources.users.state = 'unavailable'
Save-AsoJson $failedSource (Get-AsoStatusFile $tenant.TenantId) -Depth 20
[void](Invoke-AsoStatusRefresh -Tenant $tenant -Force)
$lastUsable = @((Get-AsoStatusSnapshot $tenant.TenantId).historical.checks | Where-Object id -eq 'stale-users')[0]
Assert ($lastUsable.count -eq 1) 'A failed source cannot erase its earlier usable historical evidence.'
$nextDay = (Get-Date).AddDays(1)
Assert (@(Invoke-AsoStatusRefresh -Tenant $tenant -Now $nextDay).Count -eq 1) 'Next local day eligible.'
$liveShape = $tenant.PSObject.Copy(); $liveShape.Source = 'Direct'
$cancelled = @(Invoke-AsoStatusRefresh -Tenant $liveShape -Force -StopFlag @{ Value = $true })
Assert ($cancelled[0].State -eq 'failed' -and (Get-AsoStatusSnapshot $tenant.TenantId).historical.checkedUtc) 'Cancelled current read preserves historical evidence.'
Assert (-not @(Invoke-AsoStatusRefresh -Tenant $tenant).Count) 'Cancelled attempt does not automatically retry on every entry.'
[void](Invoke-AsoStatusRefresh -Tenant $tenant -Force)
$details = Get-AsoStatusDetails @{ tenant = $tenant.TenantId; check = 'stale-users'; page = 'bad' }
Assert ($details.ok -eq $false) 'Invalid detail page rejected.'
$doc = Get-AsoStatusSnapshot $tenant.TenantId
$many = @(1..1601 | ForEach-Object { [pscustomobject]@{ id = "u$_"; accountEnabled = $false; assignedLicenses = @([pscustomobject]@{ skuId = 'cccccccc-1111-4111-8111-111111111111' }) } })
$doc.sources.users.items = $many
Save-AsoJson $doc (Get-AsoStatusFile $tenant.TenantId) -Depth 20
$details = Get-AsoStatusDetails @{ tenant = $tenant.TenantId; check = 'disabled-licensed-users'; page = '17' }
Assert ($details.total -eq 1601 -and $details.rows.Count -eq 1) 'Evidence beyond makeTable cap is accessible.'
$details = Get-AsoStatusDetails @{ tenant = $tenant.TenantId; check = 'disabled-licensed-users'; sort = 'name'; order = 'desc'; q = 'u160' }
Assert ($details.total -eq 3 -and $details.rows[0].id -eq 'u1601') 'Evidence is filtered and sorted before pagination.'
$details = Get-AsoStatusDetails @{ tenant = $tenant.TenantId; check = 'disabled-licensed-users'; sort = 'evidence' }
Assert (-not $details.ok) 'Unexpected sort properties are rejected.'
$view = Get-AsoStatusView
Assert ($view.ok -and -not $view.rows[0].checks[0].PSObject.Properties['rows']) 'Overview omits bulk object evidence.'
Set-AsoLocalSetting 'readOnlyMode' $true
Assert (-not (Test-AsoReadOnlyGuard POST status/refresh @{})) 'Status local operations work in read-only mode.'
$pending = Join-Path (Get-AsoSubDir 'store') 'pending-delete.json'
Save-AsoJson -Object @($tenant.TenantId) -Path $pending
Complete-AsoPendingDeletes
Assert (Test-Path -LiteralPath (Get-AsoStatusFile $tenant.TenantId)) 'Pending deletion never touches registered customers.'
[void](Remove-AsoCustomers -TenantIds @($tenant.TenantId) -DeleteData)
Assert (-not (Test-Path -LiteralPath (Get-AsoStatusFile $tenant.TenantId))) 'Customer removal deletes Status cache even without assessment folder.'
Assert (-not @(Invoke-AsoStatusRefresh -Tenant $tenant -Force).Count) 'Removed customer cannot be resurrected by worker.'
Save-AsoJson -Object @{ synthetic = $true } -Path (Get-AsoStatusFile $tenant.TenantId)
Save-AsoJson -Object @($tenant.TenantId) -Path $pending
Complete-AsoPendingDeletes
Assert (-not (Test-Path -LiteralPath (Get-AsoStatusFile $tenant.TenantId))) 'Pending deletion also removes orphaned Status-only cache.'
Assert (-not $script:StatusInteractiveCalled) 'Status never invokes interactive authentication.'
Write-Host 'Status backend tests passed.'
