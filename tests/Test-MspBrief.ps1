$ErrorActionPreference = 'Stop'
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\src\Server\Api.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'API source did not parse.' }
$function = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AsoMspBrief' }, $true)
if (-not $function) { throw 'Brief projection is missing.' }
. ([scriptblock]::Create($function.Extent.Text))
function Get-AsoCustomer($Id) {
    if ($Id -eq '11111111-1111-1111-1111-111111111111') { return [pscustomobject]@{ TenantId = $Id; DisplayName = 'Synthetic A'; Source = 'Demo' } }
    return $null
}
function Get-AsoStatusGuid($Id) { if ($Id -match '^[0-9a-f-]{36}$') { return $Id }; return '' }
function Get-AsoStatusSnapshot($Id) { [pscustomobject]@{ state = 'failed'; error = 'private error'; checkedUtc = '2026-01-01T00:00:00Z'; sources = @{} } }
function Get-AsoStatusSettings { return @{} }
function Get-AsoStatusRegistry {
    @([pscustomobject]@{ id = 'users-without-mfa'; title = 'MFA not registered'; group = 'Identity'; unit = 'users' },
      [pscustomobject]@{ id = 'break-glass-health'; title = 'Break-glass health'; group = 'Access continuity'; unit = 'customers' },
      [pscustomobject]@{ id = 'future-private-check'; title = 'Private'; group = 'Internal'; unit = 'items' })
}
function Get-AsoStatusChecks($Sources, $Settings, $Tenant) {
    @([pscustomobject]@{ id = 'users-without-mfa'; availability = 'partial'; count = 2; unknown = 1; observedUtc = '2026-01-01T00:00:00Z'; reason = 'private'; rows = @(@{ principal = 'secret@example.test'; evidence = @{ secret = 'private' } }) },
      [pscustomobject]@{ id = 'break-glass-health'; availability = 'available'; count = 1; unknown = 0 })
}
function Get-AsoDocBranding { @{ name = 'Synthetic brand'; accent = '123456'; footer = 'Footer' } }
function Get-AsoDocLogoUri { 'data:image/png;base64,AA==' }
function New-AsoErr($Message) { @{ ok = $false; error = $Message } }
function Get-AsoErrText($ErrorRecord) { $ErrorRecord.Exception.Message }

$r = Get-AsoMspBrief @{ tenant = '11111111-1111-1111-1111-111111111111' }
if (-not $r.ok -or $r.customer -ne 'Synthetic A' -or -not $r.collectionError) { throw 'Customer or failed collection state was lost.' }
if (@($r.checks).Count -ne 1 -or $r.checks[0].count -ne 2 -or $r.checks[0].unknown -ne 1) { throw 'Safe check projection is incorrect.' }
$json = $r | ConvertTo-Json -Depth 10 -Compress
if ($json -match 'secret@example|private|break-glass|evidence|principal') { throw 'Private source data escaped the projection.' }
if ((Get-AsoMspBrief @{ tenant = '22222222-2222-2222-2222-222222222222' }).ok -ne $false) { throw 'Unknown customer was accepted.' }
. "$PSScriptRoot\..\src\Packages\Status.ps1"
function Get-AsoStatusSnapshot($Id) { return $null }
function Get-AsoConfig { return @{} }
function Get-AsoLocalSetting($Key) { return $null }
$empty = Get-AsoMspBrief @{ tenant = '11111111-1111-1111-1111-111111111111' }
if (-not $empty.ok) { throw "Empty cached snapshot failed: $($empty.error)" }
if ($empty.state -ne 'notCollected' -or @($empty.checks).Count -ne 26) { throw 'Empty cache must retain all non-internal checks.' }
if (@($empty.checks | Where-Object { $_.availability -eq 'unavailable' -and ($null -ne $_.count -or $_.observedUtc) }).Count) { throw 'Unavailable cache was presented as observed or as zero.' }
Write-Host 'MSP brief projection tests passed.'
