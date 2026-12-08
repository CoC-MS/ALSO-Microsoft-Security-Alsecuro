$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path ([IO.Path]::GetTempPath()) ('alsecuro-activity-' + [guid]::NewGuid().ToString('N'))
$oldDir = $env:ASO_DATA_DIR
$env:ASO_DATA_DIR = $dir
try {
    . (Join-Path $root 'src\Core\Common.ps1')
    . (Join-Path $root 'src\Core\ChangeLog.ps1')
    . (Join-Path $root 'src\Server\Api.ps1')
    function Assert-Activity($condition, [string]$message) { if (-not $condition) { throw $message } }
    $old = '{"seq":1,"utc":"2020-01-01T00:00:00Z","kind":"Delete","tenantId":"old","customer":"Old","account":"old@example.com","counts":{"Deleted":1},"prev":""}'
    $hash = Get-AsoChangeLogHash '' $old
    [IO.File]::WriteAllText((Get-AsoChangeLogFile), "$hash $old`n", [Text.UTF8Encoding]::new($false))
    Save-AsoJson -Object @{ count = 1; hash = $hash } -Path (Get-AsoChangeLogHeadFile)
    function Get-AsoCustomer([string]$id) { [pscustomobject]@{ TenantId = $id; DisplayName = $id; Source = 'Direct' } }
    function Get-AsoWriteActor($customer) { @{ Account = 'executor@example.com'; Route = 'Customer sign-in' } }
    function Get-AsoBackupDir($customer) { $env:ASO_DATA_DIR }
    $job = [pscustomobject]@{ Name = 'Deploy'; Arguments = @{ Dry = $false }; Info = @{ started = (Get-Date).ToUniversalTime().ToString('o') } }
    $rows = @(
        [pscustomobject]@{ TenantId = 'one'; Type = 'Group'; Name = 'secret-name'; Detail = 'secret-detail'; Outcome = 'Created' },
        [pscustomobject]@{ TenantId = 'two'; Type = 'secret-type'; Secret = 'secret-value'; Outcome = 'Failed' }
    )
    Add-AsoChangeLogRun 'Deploy (automatic rule)' $rows $job
    $entries = [object[]](Get-AsoChangeLog)
    Assert-Activity ($entries.Count -eq 3) 'Expected legacy and two customer entries.'
    Assert-Activity ($entries[0].runId -and $entries[0].runId -eq $entries[1].runId) 'Customer entries must share a run id.'
    Assert-Activity ($entries[0].initiator -eq 'system' -and $entries[1].account -eq 'executor@example.com') 'System initiator and execution account must be separate.'
    Assert-Activity ($entries[2].initiator -eq '' -and $entries[2].items.Count -eq 0) 'Historical attribution and details must remain unknown.'
    Assert-Activity ($entries[0].items[0].type -eq 'Item' -and $entries[1].items[0].type -eq 'Group') 'Only approved item types may be retained.'
    Assert-Activity (([IO.File]::ReadAllText((Get-AsoChangeLogFile))) -notmatch 'secret-') 'Row secrets must not be recorded.'
    Assert-Activity ((Test-AsoChangeLog).ok) 'Appending to the historical chain must preserve integrity.'
    $before = $entries.Count
    $job.Arguments.Dry = $true; Add-AsoChangeLogRun 'Deploy' $rows $job
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq $before) 'Previews must not be logged.'
    Add-AsoLocalChange 'Alert settings updated'
    $local = ([object[]](Get-AsoChangeLog))[0]
    Assert-Activity ($local.customer -eq 'ALSecuro settings' -and $local.account -eq '' -and $local.counts.Updated -eq 1) 'Local settings must not claim an execution account.'
    function Disconnect-AsoWrite { 0 }
    $startCount = ([object[]](Get-AsoChangeLog)).Count
    $enabled = Api-ReadOnlySet @{ on = $true }
    $again = Api-ReadOnlySet @{ on = $true }
    $refused = Api-ReadOnlySet @{ on = $false }
    Assert-Activity ($enabled.ok -and $again.ok -and $refused.needsConfirm) 'Read-only confirmation behaviour changed.'
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq ($startCount + 1)) 'Only an actual read-only setting change should be logged.'
    $disabled = Api-ReadOnlySet @{ on = $false; confirmed = $true }
    Assert-Activity ($disabled.ok -and ([object[]](Get-AsoChangeLog))[0].kind -eq 'Read-only mode disabled') 'Read-only disable should be recorded.'

    $job.Arguments.Dry = $false; $job.Arguments.T = Get-AsoCustomer 'one'
    $n = ([object[]](Get-AsoChangeLog)).Count
    Add-AsoChangeLogRun 'Undo' @() $job $job.Arguments.T @{ Failed = $true }
    Assert-Activity (([object[]](Get-AsoChangeLog))[0].counts.Unknown -eq 1) 'A failed job without results must have an unknown outcome.'
    $job.Arguments.Dry = $true; Add-AsoChangeLogRun 'Undo' @() $job $job.Arguments.T @{ Failed = $true }
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq ($n + 1)) 'Failed previews must not be logged.'
    $job.Arguments.Dry = $false
    Add-AsoChangeLogRun 'Deploy' @([pscustomobject]@{ TenantId = 'one'; Type = 'Group'; Outcome = 'Failed'; Detail = 'Only partly created: private detail' }) $job
    $partial = ([object[]](Get-AsoChangeLog))[0]
    Assert-Activity ($partial.counts.Partial -eq 1 -and $partial.items[0].outcome -eq 'Partial') 'Known partial deployment must not be reported as a complete failure.'
    Assert-Activity (([IO.File]::ReadAllText((Get-AsoChangeLogFile))) -notmatch 'private detail') 'Partial outcome details must not enter the change log.'
    function Get-AsoTenantsFromBody { param($Body) @(Get-AsoCustomer 'one') }
    function Get-AsoRestorePoints { param($Tenant) @([pscustomobject]@{ Undone = $false; File = 'restore.json'; Types = @(); Created = 'today'; Created_n = 1; Updated_n = 0 }) }
    function New-AsoNeedWriteFor { param($Tenants, $Types) $null }
    function Format-AsoOutcomeSummary { param($Rows, $Title) 'done' }
    function Add-AsoWebJob {
        param($Name, $Arguments, $Script, $OnDone)
        $j = [pscustomobject]@{ Name = $Name; Arguments = $Arguments; Info = @{ started = (Get-Date).ToUniversalTime().ToString('o') } }
        [void](& $OnDone @{ Output = @([pscustomobject]@{ Type = 'Undo'; Outcome = 'Deleted' }); Failed = $false } $j)
    }
    $n = ([object[]](Get-AsoChangeLog)).Count
    [void](Api-Undo @{ confirmed = $true; typed = 'UNDO'; dry = $false })
    [void](Api-Undo @{ dry = $true })
    $undo = ([object[]](Get-AsoChangeLog))[0]
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq ($n + 1) -and $undo.kind -eq 'Undo' -and $undo.counts.Deleted -eq 1) 'Direct undo must record the completed change, but not its preview.'

    function Get-AsoPurviewLogInfo { param($type, $id) @{ exists = $false; done = $false } }
    $customer = Get-AsoCustomer 'one'
    Add-AsoChangeLogPending 'pvrun' $customer 'Purview deploy'
    Assert-Activity ((Test-Path -LiteralPath (Get-AsoChangeLogPendingFile)) -and $script:ChangeLogPending.Count -eq 1) 'Pending Purview runs must be persisted.'
    $script:ChangeLogPending.Clear(); Restore-AsoChangeLogPending
    Assert-Activity ($script:ChangeLogPending.Count -eq 1) 'Pending Purview runs must survive restart.'
    $script:ChangeLogPending[0].Started = (Get-Date).AddHours(-7); Save-AsoChangeLogPending
    Complete-AsoChangeLogPending
    Assert-Activity ($script:ChangeLogPending.Count -eq 0 -and ([object[]](Get-AsoChangeLog))[0].counts.Unknown -eq 1) 'Timed-out Purview runs must be recorded as unknown.'
    $n = ([object[]](Get-AsoChangeLog)).Count
    $script:ChangeLogPending.Clear(); Restore-AsoChangeLogPending
    Assert-Activity ($script:ChangeLogPending.Count -eq 0 -and ([object[]](Get-AsoChangeLog)).Count -eq $n) 'Finished pending runs must not be replayed.'
    $log = Join-Path $dir 'purview-run.txt'
    [IO.File]::WriteAllText($log, "##ROW##{`"Outcome`":`"Created`"}`n", [Text.UTF8Encoding]::new($false))
    Add-AsoChangeLogPending 'pvrun' $customer 'Purview deploy' @{ LogFile = $log }
    $script:ChangeLogPending.Clear(); Restore-AsoChangeLogPending
    $script:ChangeLogPending[0].Started = (Get-Date).AddHours(-7)
    Complete-AsoChangeLogPending
    $pendingEntry = ([object[]](Get-AsoChangeLog))[0]
    Assert-Activity ($pendingEntry.counts.Created -eq 1 -and $pendingEntry.counts.Unknown -eq 1) 'A recovered incomplete Purview log must retain observed changes and flag the remainder unknown.'
    function Get-AsoTenantDir($id) { $env:ASO_DATA_DIR }
    Add-AsoAzureChangeLog 'one' 'rem' $false @{ Failed = $true } @{ Account = 'executor@example.com'; Route = 'Azure' }
    Assert-Activity (([object[]](Get-AsoChangeLog))[0].counts.Unknown -eq 1) 'Missing Azure results must not be reported as a known failure.'

    $script:testNotify = @{ Windows = $false; Teams = ''; Webhook = '' }
    function Get-AsoNotifyConfig { $script:testNotify.Clone() }
    function Set-AsoNotifyConfig { param($Windows = $null, $Teams = $null, $Webhook = $null); foreach ($k in 'Windows', 'Teams', 'Webhook') { if ($null -ne (Get-Variable $k -ValueOnly)) { $script:testNotify[$k] = Get-Variable $k -ValueOnly } } }
    function Get-AsoNotifyView { @{} }
    $n = ([object[]](Get-AsoChangeLog)).Count
    [void](Api-NotifySet @{ windows = $false })
    [void](Api-NotifySet @{ webhook = 'https://secret.example/private-token' })
    [void](Api-NotifySet @{ webhook = 'https://secret.example/private-token' })
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq ($n + 1)) 'Only actual alert-setting changes should be logged.'
    Assert-Activity (([IO.File]::ReadAllText((Get-AsoChangeLogFile))) -notmatch 'private-token|secret\.example') 'Alert addresses must never enter the change log.'
    $script:testGroup = [pscustomobject]@{ id = 'group'; name = 'Initial'; members = @('one') }
    function Get-AsoManualGroups { $script:testGroup }
    function Set-AsoCustomerGroup { param($Id, $Name, $Members) $script:testGroup = [pscustomobject]@{ id = $Id; name = $Name; members = @($Members) }; $script:testGroup }
    $n = ([object[]](Get-AsoChangeLog)).Count
    [void](Invoke-AsoApi -Method POST -Path 'groups/save' -Body @{ id = 'group'; name = 'Initial'; members = @('one') })
    [void](Invoke-AsoApi -Method POST -Path 'groups/save' -Body @{ id = 'group'; name = 'Updated'; members = @('one') })
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq ($n + 1)) 'A customer group change, but not a no-op, must be logged.'
    $n = ([object[]](Get-AsoChangeLog)).Count
    [void](Invoke-AsoApi -Method POST -Path 'gdap/autoconsent' -Body @{ enabled = $true })
    [void](Invoke-AsoApi -Method POST -Path 'gdap/autoconsent' -Body @{ enabled = $false })
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq ($n + 1)) 'The automatic consent setting must not log its default again.'

    . (Join-Path $root 'src\Core\Auth.ps1')
    $script:consentState = @{ Tokens = @{}; NeedsConsent = @{}; NeedsReauth = @{}; Sessions = @{} }
    function Get-AsoAuthState { $script:consentState }
    function Get-AsoClientId { param($kind) 'test-client' }
    function Get-AsoWriteClientFor { param($id, $kind) 'test-write-client' }
    function Close-AsoBrowserTab { param($Title, $Text) }
    function ConvertFrom-AsoJwt { param($jwt) @{ preferred_username = 'approver@example.test' } }
    $script:consentCalls = 0
    function Invoke-AsoBrowserSignIn {
        param($ClientId, $Scopes, $Authority, $LoginHint, $Prompt, [switch]$HoldTab, [switch]$UseTab, $StepTitle, $StepText)
        $script:consentCalls++; if ($script:consentCalls -eq 2) { throw 'stubbed refusal' }; @{ id_token = 'never-log-token' }
    }
    $n = ([object[]](Get-AsoChangeLog)).Count
    try { [void](Grant-AsoMdeConsent -Tenant $customer -Mode Both); throw 'Expected the stubbed refusal.' } catch { if ($_.Exception.Message -ne 'stubbed refusal') { throw } }
    $entry = ([object[]](Get-AsoChangeLog))[0]
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq ($n + 1) -and $entry.kind -eq 'Defender read consent request' -and $entry.counts.Unknown -eq 1 -and $entry.account -eq 'approver@example.test' -and -not $entry.initiator) 'A completed first consent step must survive a later refusal without claiming a new grant or initiator.'

    $partner = 'partner'; $gdap = [pscustomobject]@{ TenantId = 'customer'; DisplayName = 'Customer'; Source = 'GDAP'; Via = $partner }
    $script:consentState.Sessions["Graph|$partner"] = @{ ClientId = 'test-client'; Account = 'executor@example.test' }
    function Get-AsoGdapAppId { 'test-client' }
    function Get-AsoGdapConsentSignature { param($Key) 'new-signature' }
    function Get-AsoGdapConsentGrants { param($Key) @([pscustomobject]@{ enterpriseApplicationId = 'graph'; scope = 'read' }) }
    function Get-AsoGdapConsentMap { @{ customer = [pscustomobject]@{ state = 'approved'; sig = 'old-signature'; unverified = $false; left = @() } } }
    function Get-AsoGdapConsentKey { param($id, $key) $id }
    function Test-AsoGdapUsable { param($tenant) $true }
    function Get-AsoPartnerCenterToken { param($PartnerTenantId, [switch]$Interactive) 'secret-pc-token' }
    function Get-AsoGdapConsentLadder { param($Grants) @([pscustomobject]@{ Grants = @($Grants); Left = @() }) }
    function Set-AsoGdapConsentResults { param($results) }
    function Invoke-AsoHttp {
        param($Method, $Uri, $Headers, $Body, $MaxRetries, $TenantId)
        if ($Method -eq 'POST') { $e = [Exception]::new('stubbed forbidden'); $e.Data['StatusCode'] = 403; throw $e }
    }
    $n = ([object[]](Get-AsoChangeLog)).Count
    [void](Grant-AsoGdapAppConsent -PartnerTenantId $partner -Tenants @($gdap) -Automatic)
    $entry = ([object[]](Get-AsoChangeLog))[0]
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq ($n + 1) -and $entry.counts.Partial -eq 1 -and $entry.initiator -eq 'system' -and $entry.account -eq 'executor@example.test' -and $entry.items[0].type -eq 'GDAP read app') 'Successful removal followed by refused reapproval must be recorded as partial and automatic.'
    Assert-Activity (([IO.File]::ReadAllText((Get-AsoChangeLogFile))) -notmatch 'never-log-token|secret-pc-token') 'Consent tokens must not enter the change log.'

    . (Join-Path $root 'src\Core\AppRegistration.ps1')
    $expectedApp = @{ displayName = 'app'; signInAudience = 'AzureADMultipleOrgs'; isFallbackPublicClient = $true; notes = 'note'; tags = @('ALSecuro'); publicClient = @{ redirectUris = @('one', 'two') }; requiredResourceAccess = @(@{ resourceAppId = 'graph'; resourceAccess = @(@{ id = 'abc'; type = 'Scope' }) }) }
    $existingApp = $expectedApp | ConvertTo-Json -Depth 6 | ConvertFrom-Json
    Assert-Activity (-not (Test-AsoAppDefinitionChanged $existingApp $expectedApp)) 'An identical app registration update must not be reported as a change.'
    $existingApp.notes = 'different'
    Assert-Activity (Test-AsoAppDefinitionChanged $existingApp $expectedApp) 'Changed app registrations must be detected.'
    function Get-AsoAppScopesFor { param($Key) @() }
    $script:AsoHttpHandler = $true; $script:appCreates = 0
    function Invoke-AsoHttp {
        param($Method, $Uri, $Headers, $Body, $MaxRetries, $TenantId)
        if ($Method -eq 'GET' -and $Uri -like '*servicePrincipals(appId=*') { return @{ oauth2PermissionScopes = @() } }
        if ($Method -eq 'GET') { return @{ value = @() } }
        if ($Method -eq 'POST' -and $Uri -like '*/applications') {
            $script:appCreates++; if ($script:appCreates -eq 2) { throw 'stubbed app failure' }; return @{ appId = 'created-app' }
        }
        if ($Method -eq 'POST' -and $Uri -like '*/servicePrincipals') { return @{} }
        throw 'Unexpected stub request.'
    }
    $n = ([object[]](Get-AsoChangeLog)).Count
    try { [void](New-AsoAppRegistrations -Token 'secret-app-token' -TenantId 'operator' -Account 'admin@example.test'); throw 'Expected the stubbed app failure.' } catch { if ($_.Exception.Message -ne 'stubbed app failure') { throw } }
    $recent = @(([object[]](Get-AsoChangeLog))[0..1])
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq ($n + 3) -and $recent[0].counts.Unknown -eq 1 -and $recent[1].counts.Created -eq 1) 'App registration must retain successful earlier mutations and the uncertain later result.'
    Assert-Activity (([IO.File]::ReadAllText((Get-AsoChangeLogFile))) -notmatch 'secret-app-token') 'App registration tokens must not enter the change log.'

    . (Join-Path $root 'src\Assessments\19-DriftWatch.ps1')
    $script:driftResource = [pscustomobject]@{ type = 'ALSO.Tenant/Group'; key = 'example'; value = 1 }
    $script:driftBase = [pscustomobject]@{ resources = @($script:driftResource); types = @('Group') }
    $script:driftLive = $script:driftResource
    function Get-AsoDriftBaseline { param($id) $script:driftBase }
    function Get-AsoDriftBaselineFile { param($id) Join-Path $env:ASO_DATA_DIR 'drift-test.json' }
    function Export-AsoTenantSnapshot { param($Tenant, $Types, $Mode, $OnProgress) [pscustomobject]@{ resources = @($script:driftLive) } }
    $n = ([object[]](Get-AsoChangeLog)).Count
    [void](Approve-AsoDriftItems -Tenant $customer -Ids @('Group|example'))
    Assert-Activity (([object[]](Get-AsoChangeLog)).Count -eq $n) 'Approving an unchanged drift baseline must not add an entry.'
    $script:driftLive = [pscustomobject]@{ type = 'ALSO.Tenant/Group'; key = 'example'; value = 2 }
    [void](Approve-AsoDriftItems -Tenant $customer -Ids @('Group|example'))
    Assert-Activity (([object[]](Get-AsoChangeLog))[0].kind -eq 'Drift baseline approved') 'A changed drift baseline must be recorded.'
    Assert-Activity ((Test-AsoChangeLog).ok) 'The complete chain must verify.'
    Write-Host 'Activity log focused tests passed.'
} finally {
    $env:ASO_DATA_DIR = $oldDir
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
}
