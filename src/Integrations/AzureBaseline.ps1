# Azure baseline: ALSO's custom 47-control audit + interactive remediation/rollback (vendor/azure). Results imported to the dashboard.

function Get-AsoAzureDir { Join-Path (Get-AsoRoot) 'vendor/azure' }

function Get-AsoAzureRemediationReadiness {
    # The remediation + rollback scripts dot-source lib\*.ps1 and handlers\RemediationHandlers.ps1 next to them.
    $d = Get-AsoAzureDir
    $need = 'lib/CoreApi.ps1', 'lib/SchemaAndState.ps1', 'lib/HtmlReporter.ps1', 'handlers/RemediationHandlers.ps1', 'config/remediation.json'
    $missing = @($need | Where-Object { -not (Test-Path (Join-Path $d $_)) })
    [pscustomobject]@{ Ready = ($missing.Count -eq 0); Missing = $missing }
}

function Get-AsoAzureOutcome {
    <# Turns an Azure sign-in / subscription-listing problem into a status and a plain-language message (never a raw error). #>
    param([string]$Text, [int]$Count = -1, [switch]$Gdap, [string]$Access = '')
    $t = [string]$Text
    if ($Count -eq 0 -and $Gdap) { return @{ Status = 'NoSubscriptions'; Message = 'No Azure subscription is visible to your partner account for this customer. Azure plan (CSP) subscriptions appear automatically through GDAP (Admin Agents); other subscriptions need an Azure role (Reader, or Contributor for remediation) for your partner security group on the subscription. Checked again after 7 days, or press Re-check Azure.' } }
    if ($Count -gt 0 -and $Access -eq 'CSP') { return @{ Status = 'Connected'; Message = "$Count Azure subscription(s) found through the partner access (GDAP / Admin Agents or an Azure role for your partner group)." } }
    if ($Count -eq 0) { return @{ Status = 'NoSubscriptions'; Message = 'No Azure subscription is visible to the account you signed in with, so the Azure checks are skipped. Either the customer has no Azure (normal for customers that only use Microsoft 365), or this account has no Azure role: an Entra role such as Global Administrator gives no access to subscriptions - it needs at least Reader on the subscription (or management group). Checked again automatically after 7 days, or click the status and press Re-check Azure.' } }
    if ($Count -gt 0) { return @{ Status = 'Connected'; Message = "$Count Azure subscription(s) found and checked." } }
    # the customer TENANT refused the partner sign-in (before Azure was even asked): an Azure role cannot fix this, so it is said as what it is
    if ($t -match 'AzureSignInRefused') { return @{ Status = 'NoAccess'; Message = "Microsoft refused the partner sign-in into this customer's tenant, so Azure could not be checked: $(Get-AsoAadstsShort $t). Usual causes: the GDAP relationship gives your account no role in this customer, the customer's MFA / Conditional Access blocks partner sign-ins, or the ALSecuro app is not approved there. An Azure role does not change this. Microsoft 365 / Entra checks are not affected." } }
    if ($t -match 'NoAccess|AuthorizationFailed|\b403\b|Forbidden|does not have authorization|not authorized|AADSTS(65001|90094|50105|53003)|InvalidAuthenticationToken|no access') { return @{ Status = 'NoAccess'; Message = 'The account you signed in with has no access to this customer''s Azure subscriptions (it needs at least Reader on the subscription, or the customer has not approved Azure access). Microsoft 365 / Entra checks are not affected. Sign in with an account that has Azure access and press Re-check Azure.' } }
    if ($t -match 'InteractionRequired|NotSignedIn|NeedsReauth|Timed out|cancel') { return @{ Status = 'NotConnected'; Message = 'Azure is not connected for this customer yet (it needs one extra Microsoft sign-in). Press Connect Azure when you want the Azure checks. Microsoft 365 / Entra checks are not affected.' } }
    $help = Get-AsoAuthErrorHelp $t
    @{ Status = 'Error'; Message = $(if ($help) { $help } else { 'Azure could not be checked right now: ' + (($t -replace '\s+', ' ').Substring(0, [math]::Min(200, ($t -replace '\s+', ' ').Length))) + ' Microsoft 365 / Entra checks are not affected.' }) }
}

function Invoke-AsoAzurePrecheck {
    <#
      Does this customer have Azure subscriptions? Signs in to Azure Resource Manager (silent when a Microsoft session exists), lists subscriptions and remembers the answer AND a plain-language status:
      NoSubscriptions -> baseline skipped (re-checked after 7 days); Connected -> baseline queued; NoAccess / NotConnected / Error -> message shown to the operator, never a failure of the sign-in.
    #>
    param([Parameter(Mandatory)]$Tenant, [switch]$Force, [switch]$NoPrompt)
    $c = Get-AsoCustomer $Tenant.TenantId
    if (-not $Force -and $c.AzureCheckedUtc -and [int]$c.AzureSubCount -eq 0 -and ((Get-Date).ToUniversalTime() - ([datetime]$c.AzureCheckedUtc).ToUniversalTime()).TotalDays -lt 7) { $o = Get-AsoAzureOutcome -Count 0; return [pscustomobject]@{ Count = 0; Skipped = $true; Error = ''; Status = $o.Status; Message = $o.Message; Ids = @() } }
    $save = { param($o) [void](Set-AsoCustomer -TenantId $Tenant.TenantId -AzureStatus $o.Status -AzureMessage $o.Message) }
    try {
        if (-not (Test-AsoSignedIn -Tenant $Tenant -Client Arm)) {
            if ($NoPrompt -or $Tenant.Via) { $o = if ($Tenant.Via) { @{ Status = 'NotConnected'; Message = 'Azure is not connected for your GDAP customers yet. Press "Connect Azure for GDAP customers" on the Customers page (one partner sign-in for all of them).' } } else { Get-AsoAzureOutcome -Text 'InteractionRequired' }; if (-not $c.AzureStatus) { & $save $o }; return [pscustomobject]@{ Count = -2; Skipped = $true; Error = ''; Status = $o.Status; Message = $o.Message; Ids = @() } }
            [void](Connect-AsoAzure -TenantId $Tenant.TenantId -LoginHint ([string]$c.SignedInAs))
        }
        $tid = ([string]$Tenant.TenantId).ToLowerInvariant(); $access = 'Direct'; $subs = @(); $aoboErr = $null
        try { $subs = @(Invoke-AsoArm -Tenant $Tenant -Path '/subscriptions' -ApiVersion '2022-12-01' | Where-Object { $_.state -eq 'Enabled' -and (-not $_.tenantId -or ([string]$_.tenantId).ToLowerInvariant() -eq $tid) }) } catch { $aoboErr = $_ }
        if ($Tenant.Via -and $subs.Count) { $access = 'CSP' }   # GDAP: only the customer tenant itself (CSP Admin Agents / an Azure role for the partner group) - Azure Lighthouse is not used
        if ($aoboErr -and -not $subs.Count) { throw $aoboErr }
        $o = Get-AsoAzureOutcome -Count $subs.Count -Gdap:([bool]$Tenant.Via) -Access $access
        [void](Set-AsoCustomer -TenantId $Tenant.TenantId -AzureCheckedUtc (Get-Date).ToUniversalTime().ToString('o') -AzureSubCount $subs.Count -AzureSubscriptionIds @($subs | ForEach-Object { [string]$_.subscriptionId }) -AzureStatus $o.Status -AzureMessage $o.Message -AzureAccess $(if ($subs.Count) { $access } else { '' }))
        [pscustomobject]@{ Count = $subs.Count; Skipped = $false; Error = ''; Status = $o.Status; Message = $o.Message; Ids = @($subs | ForEach-Object { [string]$_.subscriptionId }) }
    } catch { $o = Get-AsoAzureOutcome -Text $_.Exception.Message; & $save $o; Write-AsoLog "Azure check for $($Tenant.DisplayName): $($o.Status) - $($_.Exception.Message)" 'INFO'; [pscustomobject]@{ Count = -1; Skipped = $false; Error = ''; Status = $o.Status; Message = $o.Message; Ids = @() } }
}

function Get-AsoAzureTokens {
    # Short-lived Azure + Graph access tokens for the Azure audit console (so it needs no second sign-in). -Write uses the Enforce/Delete app.
    param($Tenant, [switch]$Write)
    # a NEWLY issued token: the toolkit cannot renew it, so it gets the longest life Microsoft gives (about 60-90 minutes), not a cached one that ends soon
    $res = if ($Write) { 'armwrite' } else { 'arm' }; Clear-AsoAccessToken $Tenant $res
    $arm = Get-AsoToken -Tenant $Tenant -Resource $res     # throws a clear error when there is no Azure sign-in
    $graph = ''; try { $graph = Get-AsoToken -Tenant $Tenant -Resource graph } catch { }
    $acct = ''
    try { $c = ConvertFrom-AsoJwt $arm; foreach ($k in 'upn', 'unique_name', 'preferred_username', 'email') { if (-not $acct -and $c.$k) { $acct = [string]$c.$k } } } catch { }
    if (-not $acct) { $acct = [string](Get-AsoCustomer $Tenant.TenantId).SignedInAs }
    if (-not $acct) { $acct = 'alsecuro' }
    @{ arm = $arm; graph = $graph; account = $acct }
}

# ---- long Azure runs: the toolkit gets ONE access token (about 60-90 minutes). While a run is alive ALSecuro keeps a fresh token in a renewal file
# (user-only tokens folder, DPAPI-protected on Windows, no refresh token in it); the toolkit reads it when its token is about to end. Removed when no Azure run is alive.
function Write-AsoAzRenewFile {
    param([Parameter(Mandatory)][string]$File, [Parameter(Mandatory)]$Tenant, [switch]$Write)
    $tok = Get-AsoAzureTokens -Tenant $Tenant -Write:$Write
    $json = @{ arm = [string]$tok.arm; graph = [string]$tok.graph } | ConvertTo-Json -Compress
    $text = if ($IsWindows) { ConvertFrom-SecureString (ConvertTo-SecureString $json -AsPlainText -Force) } else { $json }   # DPAPI, CurrentUser scope
    $tmp = "$File.$([guid]::NewGuid().ToString('N')).tmp"; [IO.File]::WriteAllText($tmp, $text, (New-Object Text.UTF8Encoding($false)))
    if ([IO.File]::Exists($File)) { [IO.File]::Replace($tmp, $File, [NullString]::Value) } else { [IO.File]::Move($tmp, $File) }
}
function Update-AsoAzRenewFiles([string[]]$Files) {
    <# Puts a newly issued token into each renewal file (file name: azrenew-<tenant id>-<r|w>-<guid>.tok). A failure is logged - the run then ends with Microsoft's 401 errors in its own log. #>
    foreach ($f in @($Files | Where-Object { $_ -and (Test-Path -LiteralPath $_) })) {
        if ([IO.Path]::GetFileName($f) -notmatch '^azrenew-([0-9a-f\-]{36})-(r|w)-[0-9a-f]{32}\.tok$') { continue }
        $tid = $Matches[1]; $w = $Matches[2] -eq 'w'
        try { $c = Get-AsoCustomer $tid; if (-not $c) { throw 'the customer no longer exists' }; Write-AsoAzRenewFile -File $f -Tenant $c -Write:$w; [pscustomobject]@{ Renewed = $tid } }
        catch { Write-AsoLog "Azure run for $tid`: the Azure sign-in could not be renewed during the run ($(([string]$_.Exception.Message) -replace '\s+', ' ')) - if the run reports HTTP 401 errors, run it again" 'WARN' }
    }
}
function New-AsoAzAuthSnippet {
    # PowerShell text for the toolkit run: reads the one-time token file (and deletes it), builds the module-free sign-in parameters ($auth) for the Azure security baseline toolkit.
    param($Tenant, [switch]$Write)
    $tok = Get-AsoAzureTokens -Tenant $Tenant -Write:$Write
    $tokFile = Join-Path (Get-AsoSubDir 'tokens') ('azrun-' + [guid]::NewGuid().ToString('N') + '.json')
    [IO.File]::WriteAllText($tokFile, ($tok | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
    # renewal file for runs that outlive the token (kept fresh by the server while the run is alive - Invoke-AsoTick)
    $renew = Join-Path (Get-AsoSubDir 'tokens') ("azrenew-{0}-{1}-{2}.tok" -f ([string]$Tenant.TenantId).ToLowerInvariant(), $(if ($Write) { 'w' } else { 'r' }), [guid]::NewGuid().ToString('N'))
    try { $json = @{ arm = [string]$tok.arm; graph = [string]$tok.graph } | ConvertTo-Json -Compress; [IO.File]::WriteAllText($renew, $(if ($IsWindows) { ConvertFrom-SecureString (ConvertTo-SecureString $json -AsPlainText -Force) } else { $json }), (New-Object Text.UTF8Encoding($false))) } catch { $renew = '' }
    $(if ($renew) { "`$env:ALSECURO_TOKEN_RENEW_FILE = $(ConvertTo-AsoPsLiteral $renew); " } else { '' }) + "`$aso = Get-Content -Raw -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) | ConvertFrom-Json; Remove-Item -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) -Force -ErrorAction SilentlyContinue; if (-not `$aso.arm) { throw 'No Azure access token was handed over - start again.' }; `$auth = @{ AuthMethod = 'AccessToken'; TenantId = $(ConvertTo-AsoPsLiteral ([string]$Tenant.TenantId)); AccessToken = (ConvertTo-SecureString `$aso.arm -AsPlainText -Force) }; if (`$aso.graph) { `$auth.GraphAccessToken = (ConvertTo-SecureString `$aso.graph -AsPlainText -Force) }"
}
function Get-AsoAzureAuditLog($Tenant) { Join-Path (Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure') 'audit-log.txt' }

function Start-AsoAzureAudit {
    # Full 47-control audit of the Azure security baseline toolkit (module-free REST). Runs HIDDEN: output goes to audit-log.txt, the report is imported when it ends.
    param([Parameter(Mandatory)]$Tenant, [string[]]$SubscriptionIds)
    $script = Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityAudit.ps1'
    if (-not (Test-Path $script)) { throw "Missing $script" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'; New-Item -ItemType Directory -Path $out -Force | Out-Null
    # the audit writes into a scratch folder; Publish-AsoAzureAuditRun moves a VALID report into place afterwards, so a failed run never touches the last good one
    $run = Join-Path $out '_run'; if (Test-Path -LiteralPath $run) { Remove-Item -LiteralPath $run -Recurse -Force -ErrorAction SilentlyContinue }; New-Item -ItemType Directory -Path $run -Force | Out-Null
    $subs = if ($SubscriptionIds) { $SubscriptionIds } elseif ($Tenant.AzureSubscriptionIds) { @($Tenant.AzureSubscriptionIds) } else { @() }
    $scope = if ($subs.Count) { '-SubscriptionId ' + (($subs | Where-Object { $_ -match '^[0-9a-fA-F\-]{36}$' } | ForEach-Object { "'$_'" }) -join ',') } else { '-AllSubscriptions' }
    $prev = Get-ChildItem $out -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $waiver = Join-Path $out 'waivers.json'
    $cmd = "$(New-AsoAzAuthSnippet -Tenant $Tenant); & $(ConvertTo-AsoPsLiteral $script) @auth $scope -OutputPath $(ConvertTo-AsoPsLiteral $run)"
    if (Test-Path $waiver) { $cmd += " -WaiverPath $(ConvertTo-AsoPsLiteral $waiver)" }
    if ($prev) { $cmd += " -PreviousReportPath $(ConvertTo-AsoPsLiteral $prev.FullName)" }
    Start-AsoHiddenRun -Title "ALSecuro - Azure baseline - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir) -LogFile (Get-AsoAzureAuditLog $Tenant)
}

function Get-AsoAzureStatusFile($Tenant) { Join-Path (Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure') 'audit-status.json' }
function Get-AsoAzureAuditStatus($Tenant) {
    # last audit outcome (status complete/partial/failed + timestamps); falls back to the newest report file for tenants audited before the status file existed
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $f = Get-AsoAzureStatusFile $Tenant
    $s = $null; if (Test-Path -LiteralPath $f) { try { $s = Read-AsoJson $f } catch { } }
    if (-not $s) {
        $a = Get-ChildItem $dir -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $a) { return [pscustomobject]@{ status = 'none'; startedUtc = ''; finishedUtc = ''; dataUtc = ''; error = ''; errors = 0 } }
        $u = $a.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        return [pscustomobject]@{ status = 'complete'; startedUtc = ''; finishedUtc = $u; dataUtc = $u; error = ''; errors = 0 }
    }
    $s
}
function Publish-AsoAzureAuditRun {
    <# Called when the hidden audit ended. Validates the report in azure\_run (has Results + Summary), then moves it into azure\ and records audit-status.json.
       On any problem the previous report is left untouched and the status becomes 'failed' (with the old dataUtc), so old data is never presented as a fresh result. #>
    param([Parameter(Mandatory)]$Tenant, $Started, [string]$LogTail = '')
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'; $run = Join-Path $dir '_run'
    $prev = Get-AsoAzureAuditStatus $Tenant
    $st = [ordered]@{ status = 'failed'; startedUtc = $(if ($Started) { ([datetime]$Started).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }); finishedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); dataUtc = [string]$prev.dataUtc; error = ''; errors = 0; errorAreas = @{} }
    try {
        $json = Get-ChildItem -LiteralPath $run -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $json) { $st.error = 'The audit did not write a report.' }
        else {
            $doc = $null; try { $doc = Read-AsoJson $json.FullName } catch { }
            if (-not $doc -or -not $doc.PSObject.Properties['Results'] -or -not $doc.Summary) { $st.error = 'The audit report is incomplete or unreadable.' }
            else {
                foreach ($f in @(Get-ChildItem -LiteralPath $run -File -ErrorAction SilentlyContinue | Sort-Object { $_.Name -eq $json.Name })) { Move-Item -LiteralPath $f.FullName -Destination (Join-Path $dir $f.Name) -Force }
                $st.dataUtc = $json.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                $st.errors = [int]$doc.Summary.Errors
                $areas = @{}; foreach ($r in @($doc.Results | Where-Object { [string]$_.Status -eq 'Error' })) { $a = [string]$r.Area; if (-not $areas.ContainsKey($a)) { $areas[$a] = 0 }; $areas[$a]++ }
                $st.errorAreas = $areas
                $st.status = $(if ($st.errors -gt 0) { 'partial' } else { 'complete' })
                if ($st.errors -gt 0) { $st.error = "$($st.errors) check(s) could not be evaluated." }
            }
        }
    } catch { $st.error = $_.Exception.Message }
    if ($st.status -eq 'failed' -and $LogTail) { $st.error = ($st.error + ' ' + (($LogTail -replace '(?i)(bearer|token)\S*\s+\S+', '$1 ***') -replace '\s+', ' ')).Trim() }
    if (Test-Path -LiteralPath $run) { Remove-Item -LiteralPath $run -Recurse -Force -ErrorAction SilentlyContinue }
    $tmp = (Get-AsoAzureStatusFile $Tenant) + '.tmp'
    ([pscustomobject]$st | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination (Get-AsoAzureStatusFile $Tenant) -Force
    [pscustomobject]$st
}

function Get-AsoAzureRemediationLog($Tenant) { Join-Path (Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure') 'remediation-log.txt' }
function Start-AsoAzureRemediation {
    # Unattended remediation of the findings the GUI selected (nothing is asked in a window): HIDDEN run, output in remediation-log.txt, rollback snapshot + review JSON written by the toolkit.
    # -Inputs carries the values some controls need (workspace / storage ids, contact email); -ConfirmHighImpact is passed only when the operator typed YES in the app.
    param([Parameter(Mandatory)]$Tenant, [switch]$WhatIf, [string[]]$ControlIds, [string[]]$SelectedResources, [hashtable]$Inputs = @{}, [switch]$ConfirmHighImpact)
    $ready = Get-AsoAzureRemediationReadiness
    if (-not $ready.Ready) { throw "Azure remediation needs these files in vendor/azure: $($ready.Missing -join ', ')" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $audit = Get-ChildItem $out -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $audit) { throw 'Run the Azure audit first.' }
    $script = Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityRemediation.ps1'
    if (-not $WhatIf -and -not (Test-AsoSignedIn -Tenant $Tenant -Client ArmWrite)) { throw 'NeedsAzureWrite: sign in for Azure changes first.' }
    $cmd = "$(New-AsoAzAuthSnippet -Tenant $Tenant -Write:(-not $WhatIf)); & $(ConvertTo-AsoPsLiteral $script) @auth -NonInteractive -AuditReportPath $(ConvertTo-AsoPsLiteral $audit.FullName) -OutputPath $(ConvertTo-AsoPsLiteral $out) -WaiverPath $(ConvertTo-AsoPsLiteral (Join-Path $out 'waivers.json'))"
    $ids = @($ControlIds | Where-Object { $_ -match '^[A-Z]{2,4}-\d{2}$' }); if ($ids.Count) { $cmd += ' -ControlId ' + (($ids | ForEach-Object { "'$_'" }) -join ',') }
    $arm = '^/subscriptions/[0-9a-fA-F\-]{36}/resourceGroups/[A-Za-z0-9_.()\-]+/providers/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.()\-]+$'
    if ([string]$Inputs.logDest -match $arm) { if ([string]$Inputs.logDest -match '/Microsoft\.Storage/storageAccounts/') { $cmd += " -DiagnosticStorageAccountId $(ConvertTo-AsoPsLiteral ([string]$Inputs.logDest))" } else { $cmd += " -LogAnalyticsWorkspaceId $(ConvertTo-AsoPsLiteral ([string]$Inputs.logDest))" } }
    if ([string]$Inputs.la -match $arm) { $cmd += " -LogAnalyticsWorkspaceId $(ConvertTo-AsoPsLiteral ([string]$Inputs.la))" }
    if ([string]$Inputs.flow -match $arm) { $cmd += " -FlowLogStorageAccountId $(ConvertTo-AsoPsLiteral ([string]$Inputs.flow))" }
    if ([string]$Inputs.email -match '^[^@\s,;''\u2018-\u201B"`$]+@[^@\s,;''\u2018-\u201B"`$]+\.[^@\s,;''\u2018-\u201B"`$]+$') { $cmd += " -SecurityContactEmail $(ConvertTo-AsoPsLiteral ([string]$Inputs.email))" }
    if ([string]$Inputs.vmPlan -cin 'P1', 'P2') { $cmd += " -DefenderVmSubPlan $([string]$Inputs.vmPlan)" }   # Defender for Servers plan chosen in the app
    $days = 0; if ([int]::TryParse([string]$Inputs.retentionDays, [ref]$days) -and $days -ge 30 -and $days -le 730) { $cmd += " -LogAnalyticsRetentionDays $days" }   # Log Analytics retention chosen in the app (Azure allows 30-730)
    # exact resources the operator ticked ('CONTROL|resourceId'): a control with entries is limited to them, nothing else is touched
    $sel = @($SelectedResources | Where-Object { $_ -match '^[A-Z]{2,4}-\d{2}\|/subscriptions/[0-9a-fA-F\-]{36}/' -and $_ -notmatch '[''"`$;&\r\n]' })
    if ($sel.Count) { $cmd += ' -SelectedResource ' + (($sel | ForEach-Object { ConvertTo-AsoPsLiteral $_ }) -join ',') }
    if ($ConfirmHighImpact) { $cmd += ' -ConfirmHighImpact' }
    if ($WhatIf) { $cmd += ' -WhatIf' }
    $lf = Get-AsoAzureRemediationLog $Tenant; if (Test-Path -LiteralPath $lf) { Remove-Item -LiteralPath $lf -Force -ErrorAction SilentlyContinue }   # never show the previous run's log as this run's result
    Start-AsoHiddenRun -Title "ALSecuro - Azure remediation - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir) -LogFile (Get-AsoAzureRemediationLog $Tenant)
}

function Get-AsoAzureRollbackLog($Tenant) { Join-Path (Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure') 'rollback-log.txt' }
function Start-AsoAzureRollback {
    param([Parameter(Mandatory)]$Tenant, [switch]$WhatIf)
    $ready = Get-AsoAzureRemediationReadiness
    if (-not $ready.Ready) { throw "Azure rollback needs: $($ready.Missing -join ', ')" }
    $out = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $snap = Get-ChildItem $out -Filter 'RemediationSnapshot_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $snap) { throw 'No remediation snapshot found for this customer.' }
    if (-not $WhatIf -and -not (Test-AsoSignedIn -Tenant $Tenant -Client ArmWrite)) { throw 'NeedsAzureWrite: sign in for Azure changes first.' }
    $cmd = "$(New-AsoAzAuthSnippet -Tenant $Tenant -Write:(-not $WhatIf)); & $(ConvertTo-AsoPsLiteral (Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityRollback.ps1')) @auth -SnapshotPath $(ConvertTo-AsoPsLiteral $snap.FullName) -OutputPath $(ConvertTo-AsoPsLiteral $out)"
    if ($WhatIf) { $cmd += ' -WhatIf' } else { $cmd += ' -Force' }   # the app already asked for the typed UNDO: no prompt in a window
    $lf = Get-AsoAzureRollbackLog $Tenant; if (Test-Path -LiteralPath $lf) { Remove-Item -LiteralPath $lf -Force -ErrorAction SilentlyContinue }
    $proc = Start-AsoHiddenRun -Title "ALSecuro - Azure rollback - $($Tenant.DisplayName)" -Command $cmd -WorkingDirectory (Get-AsoAzureDir) -LogFile (Get-AsoAzureRollbackLog $Tenant)
    if ($proc) { $proc | Add-Member -NotePropertyName AsoSnapshot -NotePropertyValue $snap.FullName -Force }
    $proc
}
function Complete-AsoAzureRollback {
    <# After a REAL rollback: reads the rollback result file; when nothing failed, the snapshot is renamed RolledBack_* so it is never applied a second time
       (a later rollback would otherwise overwrite newer changes with these old values). Returns the summary. #>
    param([Parameter(Mandatory)]$Tenant, [string]$Snapshot, [datetime]$Since)
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $f = Get-ChildItem $dir -Filter 'AzureSecurityRollback_*.json' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*WhatIf*' -and $_.LastWriteTime -ge $Since.AddSeconds(-2) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $f) { return [pscustomobject]@{ Ok = $false; Failed = 0; RolledBack = 0; Text = 'The rollback did not write a result - see the output.' } }
    $sum = (Read-AsoJson $f.FullName).Summary
    $ok = ([int]$sum.Failed -eq 0)
    if ($ok -and $Snapshot -and (Test-Path -LiteralPath $Snapshot)) { Rename-Item -LiteralPath $Snapshot -NewName ('RolledBack_' + [IO.Path]::GetFileName($Snapshot)) -Force -ErrorAction SilentlyContinue }
    [pscustomobject]@{ Ok = $ok; Failed = [int]$sum.Failed; RolledBack = [int]$sum.RolledBack; Text = '' }
}

function Get-AsoAzSevRank([string]$s) { switch ($s) { 'Critical' { 0 } 'High' { 1 } 'Medium' { 2 } 'Low' { 3 } default { 4 } } }
function Get-AsoAzStatusRank([string]$s) { switch ($s) { 'NonCompliant' { 0 } 'RemediationVerificationFailed' { 1 } 'Failed' { 2 } 'ManualActionRequired' { 3 } 'Error' { 4 } 'Manual' { 5 } 'RiskAccepted' { 6 } 'FalsePositive' { 7 } 'Compliant' { 8 } 'RemediatedVerified' { 9 } 'RemediatedPendingVerification' { 10 } 'NotApplicable' { 11 } default { 12 } } }
function Import-AsoAzureReport {
    param([Parameter(Mandatory)]$Tenant)
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'azure'
    $review = Get-ChildItem $dir -Filter 'AzureSecurityReview_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $audit = Get-ChildItem $dir -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $file = $audit   # always the AUDIT: a remediation review (possibly only a preview) never replaces the measured state - a real remediation is followed by a new audit
    if (-not $file) { return $null }
    $doc = Read-AsoJson $file.FullName; $sum = $doc.Summary
    $res = New-AsoResult -Id 'AzureBaseline' -Title 'ALSO Azure security baseline (47 controls)' -Tenant $Tenant
    $res.GeneratedUtc = $file.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $res | Add-Member -NotePropertyName ImportVersion -NotePropertyValue 6 -Force
    $res | Add-Member -NotePropertyName SourceAuditFile -NotePropertyValue $file.Name -Force
    $hasEvalProp = $sum -and $sum.PSObject.Properties['Evaluated']
    $evalCount = if ($hasEvalProp) { [int]$sum.Evaluated } else { [int]$sum.Compliant + [int]$sum.NonCompliant + [int]$sum.RiskAccepted + [int]$sum.FalsePositive }
    $raw = if ($hasEvalProp -and [int]$sum.Evaluated -eq 0) { $null } elseif ($null -ne $sum.RawComplianceScore) { [math]::Round([double]$sum.RawComplianceScore, 1) } else { $null }
    $nc = @($doc.Results | Where-Object { $_.Status -eq 'NonCompliant' })
    $byc = New-Object System.Collections.Generic.List[object]
    foreach ($g in ($nc | Group-Object ControlId)) { $f0 = $g.Group[0]; $byc.Add([pscustomobject]@{ ControlId = [string]$g.Name; ControlName = [string]$f0.ControlName; Area = [string]$f0.Area; Severity = [string]$f0.Severity; Resources = $g.Count; AutoRemediable = [string]$f0.AutoRemediable; Impact = [string]$f0.ImpactLevel; Hint = [string]$f0.RemediationHint }) }
    $healthSc = if ($evalCount -gt 0 -or $nc.Count -gt 0) { Get-AsoHealthScoreFromFindings -Findings $byc.ToArray() } else { $null }
    $res.Kpis.Add((New-AsoKpi 'score' 'Raw technical score' $raw $(if ($null -eq $raw) { 'info' } elseif ($raw -ge 80) { 'ok' } elseif ($raw -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'healthScore' 'ALSecuro Score Cloud' $healthSc $(if ($null -eq $healthSc) { 'info' } elseif ($healthSc -ge 70) { 'ok' } elseif ($healthSc -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'evaluated' 'Evaluated checks' $evalCount 'info'))
    $res.Kpis.Add((New-AsoKpi 'compliantCount' 'Compliant checks' $sum.Compliant 'info'))
    $res.Kpis.Add((New-AsoKpi 'nonCompliant' 'Non-compliant findings' $sum.NonCompliant $(if ($sum.NonCompliant) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'notApplicable' 'Not applicable (no resources)' ([int]$sum.NotApplicable) 'info'))
    $res.Kpis.Add((New-AsoKpi 'riskAccepted' 'Risk accepted / false positive' ([int]$sum.RiskAccepted + [int]$sum.FalsePositive) 'info'))
    $res.Kpis.Add((New-AsoKpi 'expiredWaivers' 'Expired waivers' $sum.ExpiredWaivers $(if ($sum.ExpiredWaivers) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'errors' 'Check errors' $sum.Errors $(if ($sum.Errors) { 'warn' } else { 'ok' })))
    foreach ($grp in ($nc | Group-Object Area)) {
        $hi = @($grp.Group | Where-Object Severity -eq 'High').Count
        $res.Findings.Add((New-AsoFinding -Severity $(if ($hi) { 'High' } else { 'Medium' }) -Title "Azure: $($grp.Name)" -Detail ((@($grp.Group | Select-Object -ExpandProperty ControlId -Unique | Select-Object -First 8)) -join ', ') -Count $grp.Count -Recommendation 'Use Remediation / Deployment > Automatic or Manually (Azure) to fix these, with a preview first.'))
    }
    # ---- Defender for Cloud insights (real MDC secure score, recommendations, alerts) ----
    $mdcAll = @($doc.DefenderForCloud | Where-Object { $_ })
    $mdc = @($mdcAll | Where-Object { [string]$_.Status -eq 'Active' })
    $res.Kpis.Add((New-AsoKpi 'mdcActive' 'Subscriptions with Defender for Cloud' $mdc.Count 'info'))
    if ($mdc.Count) {
        $scoredSubs = @($mdc | Where-Object { $_.SecureScore -and $_.SecureScore.Available })
        $avg = $null
        if ($scoredSubs.Count -gt 0) {
            $sumCur = 0.0; $sumMax = 0.0
            foreach ($s in $scoredSubs) {
                if ($null -ne $s.SecureScore.Max -and [double]$s.SecureScore.Max -gt 0 -and $null -ne $s.SecureScore.Current) {
                    $sumCur += [double]$s.SecureScore.Current; $sumMax += [double]$s.SecureScore.Max
                }
            }
            if ($sumMax -gt 0) { $avg = ConvertTo-AsoPercentScale -Current $sumCur -Max $sumMax }
            else {
                $pcts = @($scoredSubs | Where-Object { $null -ne $_.SecureScore.Percentage } | ForEach-Object { ConvertTo-AsoPercentScale -Value $_.SecureScore.Percentage } | Where-Object { $null -ne $_ })
                if ($pcts.Count) { $avg = [math]::Round(($pcts | Measure-Object -Average).Average, 1) }
            }
        }
        $recU = 0; $recH = 0; $alA = 0; $alH = 0
        foreach ($m in $mdc) {
            if ($m.RecommendationSummary) { $recU += [int]$m.RecommendationSummary.Unhealthy; $recH += [int]$m.RecommendationSummary.High }
            if ($m.AlertSummary) { $alA += [int]$m.AlertSummary.Active; $alH += [int]$m.AlertSummary.High }
        }
        $res.Kpis.Add((New-AsoKpi 'mdcSecureScore' 'Defender for Cloud secure score' $avg $(if ($null -eq $avg) { 'info' } elseif ($avg -ge 70) { 'ok' } elseif ($avg -ge 50) { 'warn' } else { 'bad' }) '%'))
        $res.Kpis.Add((New-AsoKpi 'mdcRecommendations' 'Open Defender recommendations' $recU $(if ($recU) { 'warn' } else { 'ok' })))
        $res.Kpis.Add((New-AsoKpi 'mdcHighRecs' 'High-severity recommendations' $recH $(if ($recH) { 'bad' } else { 'ok' })))
        $res.Kpis.Add((New-AsoKpi 'mdcAlerts' 'Active Defender for Cloud alerts' $alA $(if ($alA) { 'bad' } else { 'ok' })))
        $srows = New-Object System.Collections.Generic.List[object]
        foreach ($m in $mdcAll) {
            $ss = $m.SecureScore
            $srows.Add([pscustomobject]@{
                Subscription = $(if ($m.SubscriptionName) { [string]$m.SubscriptionName } else { [string]$m.SubscriptionId })
                Status       = [string]$m.Status
                Current      = $(if ($ss -and $ss.Available) { [double]$ss.Current } else { $null })
                Max          = $(if ($ss -and $ss.Available) { [double]$ss.Max } else { $null })
                Percent      = $(if ($ss -and $ss.Available -and $null -ne $ss.Percentage) { [math]::Round([double]$ss.Percentage, 1) } else { $null })
            })
        }
        if ($srows.Count) { $res.Tables.Add((New-AsoTable 'mdcscores' 'Defender for Cloud Secure Score per subscription' @((New-AsoCol Subscription 'Subscription'), (New-AsoCol Status 'Status' badge), (New-AsoCol Current 'Score' number), (New-AsoCol Max 'Max' number), (New-AsoCol Percent 'Percent' number)) $srows.ToArray())) }
        $rrows = New-Object System.Collections.Generic.List[object]
        $subRows = New-Object System.Collections.Generic.List[object]
        $unknownHints = New-Object System.Collections.Generic.List[string]
        $subCollected = $false
        foreach ($m in $mdc) {
            if ($m.PSObject.Properties['SubAssessmentsCollected'] -and $m.SubAssessmentsCollected) { $subCollected = $true }
            elseif ($m.PSObject.Properties['SubAssessments'] -and @($m.SubAssessments).Count -gt 0) { $subCollected = $true }
            foreach ($r in @($m.Recommendations)) {
                $aff = @($r.AffectedResources | Where-Object { $_ } | ForEach-Object { [string]$_ })
                $firstRid = if ($aff.Count) { $aff[0] } else { '' }
                $recId = [string]$r.RecommendationId
                $mdcRt = Get-AsoResourceTypeLabel -ResourceId $firstRid
                $cls = Get-AsoMdcClassification -Recommendation ([string]$r.Recommendation) -RecommendationId $recId -AssessmentType ([string]$r.AssessmentType)
                if ($cls.UnknownHint -and -not $unknownHints.Contains($cls.UnknownHint)) { $unknownHints.Add($cls.UnknownHint) }
                $st = if ($r.PSObject.Properties['Status'] -and $r.Status) { [string]$r.Status } elseif ([int]$r.UnhealthyResources -gt 0) { 'Unhealthy' } elseif ([int]$r.HealthyResources -gt 0) { 'Healthy' } else { 'NotApplicable' }
                $naCount = if ($r.PSObject.Properties['NotApplicableResources']) { [int]$r.NotApplicableResources } else { 0 }
                $rrows.Add([pscustomobject]@{
                    SubscriptionId     = [string]$m.SubscriptionId
                    Subscription       = [string]$m.SubscriptionName
                    RecommendationId   = $recId
                    Recommendation     = [string]$r.Recommendation
                    Severity           = [string]$r.Severity
                    Status             = $st
                    MdcClass           = [string]$cls.Kind
                    MdcType            = (Get-AsoMdcTypeLabel ([string]$cls.Kind))
                    ResourceType       = $mdcRt
                    AssessmentType     = [string]$r.AssessmentType
                    Description        = $(if ($r.PSObject.Properties['Description']) { [string]$r.Description } else { '' })
                    Remediation        = $(if ($r.PSObject.Properties['Remediation']) { [string]$r.Remediation } else { '' })
                    Unhealthy          = [int]$r.UnhealthyResources
                    Healthy            = [int]$r.HealthyResources
                    NotApplicable      = $naCount
                    AffectedResources  = $aff
                })
            }
            foreach ($sa in @($(if ($m.PSObject.Properties['SubAssessments']) { $m.SubAssessments }))) {
                if (-not $sa) { continue }
                $sRid = if ($sa.PSObject.Properties['ResourceId']) { [string]$sa.ResourceId } else { '' }
                $sParentId = if ($sa.PSObject.Properties['ParentRecommendationId']) { [string]$sa.ParentRecommendationId } else { '' }
                $sSubCat = if ($sa.PSObject.Properties['SubAssessmentCategory']) { [string]$sa.SubAssessmentCategory } else { '' }
                $sArt = if ($sa.PSObject.Properties['AssessedResourceType']) { [string]$sa.AssessedResourceType } else { '' }
                $sTitle = if ($sa.PSObject.Properties['Title']) { [string]$sa.Title } else { [string]$sa.SubAssessmentId }
                $sCls = Get-AsoMdcClassification -Recommendation $sTitle -RecommendationId $sParentId -SubAssessmentCategory $sSubCat -AssessedResourceType $sArt
                if ($sCls.UnknownHint -and -not $unknownHints.Contains($sCls.UnknownHint)) { $unknownHints.Add($sCls.UnknownHint) }
                $sRt = Get-AsoResourceTypeLabel -ResourceId $sRid
                $sName = if ($sRid -match '/([^/]+)$') { $Matches[1] } else { [string]$m.SubscriptionName }
                $sRg = if ($sRid -match '/resourceGroups/([^/]+)/') { $Matches[1] } else { '' }
                $sCves = if ($sa.PSObject.Properties['CveIds']) { @($sa.CveIds | Where-Object { $_ -match '^CVE-\d{4}-\d+$' } | ForEach-Object { [string]$_ } | Select-Object -Unique) } else { @() }
                $sSt = if ($sa.PSObject.Properties['Status'] -and $sa.Status) { [string]$sa.Status } else { 'Unhealthy' }
                # Never import or store any secret value or matched snippet - only SecretType and SecretLocation
                $subRows.Add([pscustomobject]@{
                    SubscriptionId         = [string]$m.SubscriptionId
                    Subscription           = [string]$m.SubscriptionName
                    SubAssessmentId        = [string]$sa.SubAssessmentId
                    ParentRecommendationId = $sParentId
                    Title                  = $sTitle
                    Severity               = $(if ($sa.PSObject.Properties['Severity'] -and $sa.Severity) { [string]$sa.Severity } else { 'Medium' })
                    Status                 = $sSt
                    MdcClass               = [string]$sCls.Kind
                    MdcType                = (Get-AsoMdcTypeLabel ([string]$sCls.Kind))
                    SubAssessmentCategory  = $sSubCat
                    AssessedResourceType   = $sArt
                    ResourceType           = $sRt
                    ResourceId             = $sRid
                    ResourceGroup          = $sRg
                    ResourceName           = $sName
                    Description            = $(if ($sa.PSObject.Properties['Description']) { [string]$sa.Description } else { '' })
                    Remediation            = $(if ($sa.PSObject.Properties['Remediation']) { [string]$sa.Remediation } else { '' })
                    Impact                 = $(if ($sa.PSObject.Properties['Impact']) { [string]$sa.Impact } else { '' })
                    Product                = $(if ($sa.PSObject.Properties['Product']) { [string]$sa.Product } else { '' })
                    InstalledVersion       = $(if ($sa.PSObject.Properties['InstalledVersion']) { [string]$sa.InstalledVersion } else { '' })
                    FixedVersion           = $(if ($sa.PSObject.Properties['FixedVersion']) { [string]$sa.FixedVersion } else { '' })
                    CvssScore              = $(if ($sa.PSObject.Properties['CvssScore'] -and $null -ne $sa.CvssScore -and [string]$sa.CvssScore -ne '') { [double]$sa.CvssScore } else { $null })
                    CveIds                 = $sCves
                    SecretType             = $(if ($sa.PSObject.Properties['SecretType']) { [string]$sa.SecretType } else { '' })
                    SecretLocation         = $(if ($sa.PSObject.Properties['SecretLocation']) { [string]$sa.SecretLocation } else { '' })
                })
            }
        }
        if ($unknownHints.Count) {
            if (-not $script:AsoLoggedUnknownMdcHints) { $script:AsoLoggedUnknownMdcHints = @{} }
            $freshHints = @($unknownHints | Where-Object { -not $script:AsoLoggedUnknownMdcHints.ContainsKey($_) })
            if ($freshHints.Count) {
                foreach ($fh in $freshHints) { $script:AsoLoggedUnknownMdcHints[$fh] = $true }
                Write-AsoLog "MDC classification defaulted to Misconfigurations for unmapped type(s): $($freshHints -join ', '). Extend config/azure-mappings.json (mdcClassification) if needed." 'INFO'
            }
        }
        $res | Add-Member -NotePropertyName MdcSubAssessmentsCollected -NotePropertyValue $subCollected -Force
        $res | Add-Member -NotePropertyName MdcUnknownHints -NotePropertyValue $unknownHints.ToArray() -Force
        $res.Tables.Add((New-AsoTable 'mdcrecs' 'Defender for Cloud recommendations' @((New-AsoCol Subscription 'Subscription'), (New-AsoCol Recommendation 'Title'), (New-AsoCol MdcType 'Type' badge), (New-AsoCol Status 'Status' badge), (New-AsoCol Severity 'Risk level' badge), (New-AsoCol Unhealthy 'Unhealthy resources' number), (New-AsoCol Healthy 'Healthy resources' number), (New-AsoCol RecommendationId 'Recommendation ID')) @($rrows | Sort-Object @{e = { if ($_.Status -eq 'Unhealthy') { 0 } elseif ($_.Status -eq 'Healthy') { 1 } else { 2 } } }, @{e = { Get-AsoAzSevRank $_.Severity } }, @{e = { -$_.Unhealthy } } | Select-Object -First 600)))
        if ($subRows.Count) {
            $res.Tables.Add((New-AsoTable 'mdcsubassessments' 'Defender for Cloud vulnerabilities & secrets' @((New-AsoCol Subscription 'Subscription'), (New-AsoCol Title 'Title'), (New-AsoCol MdcType 'Type' badge), (New-AsoCol Severity 'Risk level' badge), (New-AsoCol Status 'Status' badge), (New-AsoCol ResourceName 'Resource'), (New-AsoCol Product 'Product'), (New-AsoCol SubAssessmentId 'Recommendation ID')) @($subRows | Sort-Object @{e = { Get-AsoAzSevRank $_.Severity } }, Title | Select-Object -First 1000)))
        }
        $arows = New-Object System.Collections.Generic.List[object]
        foreach ($m in $mdc) {
            foreach ($x in @($m.Alerts | Where-Object { $_ })) {
                $arows.Add([pscustomobject]@{
                    AlertId        = [string]$x.AlertId
                    SubscriptionId = [string]$m.SubscriptionId
                    Subscription   = [string]$m.SubscriptionName
                    Alert          = [string]$x.Alert
                    Severity       = [string]$x.Severity
                    Status         = [string]$x.Status
                    Time           = [string]$x.TimeGeneratedUtc
                    Entity         = [string]$x.CompromisedEntity
                    Product        = [string]$x.Product
                    Intent         = [string]$x.Intent
                    AlertType      = [string]$x.AlertType
                    Description    = [string]$x.Description
                })
            }
        }
        $alHighActive = @($arows | Where-Object { $_.Severity -in 'High', 'Critical' -and $_.Status -notin 'Dismissed', 'Resolved' }).Count
        $res.Kpis.Add((New-AsoKpi 'mdcHighAlerts' 'High-severity Defender for Cloud alerts' $alHighActive $(if ($alHighActive) { 'bad' } else { 'ok' })))
        if ($arows.Count) { $res.Tables.Add((New-AsoTable 'mdcalerts' 'Defender for Cloud alerts' @((New-AsoCol Subscription 'Subscription'), (New-AsoCol Alert 'Alert'), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Status 'Status' badge), (New-AsoCol Time 'Time'), (New-AsoCol Entity 'Entity')) @($arows | Sort-Object @{e = { Get-AsoAzSevRank $_.Severity } }, @{e = { $_.Time }; Descending = $true } | Select-Object -First 300))) }
    }
    # ---- drift since the previous audit ----
    $dr = $doc.Drift
    if ($dr -and $dr.SummaryCounts) {
        $res.Kpis.Add((New-AsoKpi 'driftNew' 'New findings since the last audit' ([int]$dr.SummaryCounts.NewNonCompliant + [int]$dr.SummaryCounts.Regressed) $(if ([int]$dr.SummaryCounts.NewNonCompliant + [int]$dr.SummaryCounts.Regressed) { 'warn' } else { 'ok' })))
        $res.Kpis.Add((New-AsoKpi 'driftFixed' 'Fixed since the last audit' ([int]$dr.SummaryCounts.Fixed) 'info'))
        $dl = @($dr.Deltas | Where-Object { $_ -and [string]$_.DriftState -notin 'Unchanged', 'Baseline' })
        if ($dl.Count) { $res.Tables.Add((New-AsoTable 'drift' 'Changes since the last audit' @((New-AsoCol DriftState 'Change' badge), (New-AsoCol ControlId 'Control'), (New-AsoCol Area 'Area'), (New-AsoCol ResourceName 'Resource'), (New-AsoCol PreviousStatus 'Before'), (New-AsoCol CurrentStatus 'Now')) @($dl | Select-Object DriftState, ControlId, Area, ResourceName, PreviousStatus, CurrentStatus | Select-Object -First 300))) }
    }
    # ---- per-sub-category evaluation counts (so areas with 0 evaluated resources show N/A) and all individual checks ----
    $evalStatuses = @('Compliant', 'NonCompliant', 'RiskAccepted', 'FalsePositive', 'RemediatedVerified', 'RemediatedPendingVerification', 'RemediationVerificationFailed', 'ManualActionRequired', 'Failed')
    $subMap = [ordered]@{}
    $azCatCfg = @((Get-AsoCategoryConfig).categories | Where-Object { $_.id -eq 'Azure' })[0]
    if ($azCatCfg) { foreach ($sb in @($azCatCfg.subs)) { $subMap[[string]$sb.id] = @{ Evaluated = 0; Compliant = 0; NonCompliant = 0; HighNonCompliant = 0; NotApplicable = 0; Total = 0 } } }
    $allRows = New-Object System.Collections.Generic.List[object]
    foreach ($item in @($doc.Results)) {
        if (-not $item) { continue }
        $cx = Get-AsoCategory 'AzureBaseline' -Area ([string]$item.Area) -Control ([string]$item.ControlId)
        $sid = if ($cx -and $cx.Sub) { [string]$cx.Sub } else { 'Governance & Compliance' }
        if (-not $subMap.Contains($sid)) { $subMap[$sid] = @{ Evaluated = 0; Compliant = 0; NonCompliant = 0; HighNonCompliant = 0; NotApplicable = 0; Total = 0 } }
        $st = [string]$item.Status
        $subMap[$sid].Total++
        if ($st -in $evalStatuses) { $subMap[$sid].Evaluated++ }
        if ($st -eq 'Compliant') { $subMap[$sid].Compliant++ }
        elseif ($st -eq 'NonCompliant') {
            $subMap[$sid].NonCompliant++
            if ([string]$item.Severity -in 'High', 'Critical') { $subMap[$sid].HighNonCompliant++ }
        } elseif ($st -eq 'NotApplicable') { $subMap[$sid].NotApplicable++ }
        $allRows.Add([pscustomobject]@{
            Sub = $sid; Category = $sid; ControlId = [string]$item.ControlId; Status = $st; Severity = [string]$item.Severity
            Area = [string]$item.Area; ControlName = [string]$item.ControlName
            SubscriptionId = [string]$item.SubscriptionId; SubscriptionName = [string]$item.SubscriptionName
            ResourceName = [string]$item.ResourceName; ResourceGroup = [string]$item.ResourceGroup
            ResourceType = [string]$item.ResourceType; ResourceId = [string]$item.ResourceId
            CurrentValue = [string]$item.CurrentValue; ExpectedValue = [string]$item.ExpectedValue
            AutoRemediable = $item.AutoRemediable; ImpactLevel = [string]$item.ImpactLevel
            WaiverStatus = [string]$item.WaiverStatus; WaiverExpiresUtc = [string]$item.WaiverExpiresUtc; WaiverJustification = [string]$item.WaiverJustification
            DriftState = [string]$item.DriftState; RemediationHint = [string]$item.RemediationHint
        })
    }
    $subStatRows = @($subMap.Keys | ForEach-Object { $v = $subMap[$_]; [pscustomobject]@{ Sub = $_; Evaluated = $v.Evaluated; Compliant = $v.Compliant; NonCompliant = $v.NonCompliant; HighNonCompliant = $v.HighNonCompliant; NotApplicable = $v.NotApplicable; Total = $v.Total } })
    $res.Tables.Add((New-AsoTable 'substats' 'Azure baseline coverage per area' @((New-AsoCol Sub 'Area'), (New-AsoCol Evaluated 'Evaluated' number), (New-AsoCol Compliant 'Compliant' number), (New-AsoCol NonCompliant 'Non-compliant' number), (New-AsoCol HighNonCompliant 'High' number), (New-AsoCol NotApplicable 'Not applicable' number), (New-AsoCol Total 'Total' number)) $subStatRows))
    $res.Tables.Add((New-AsoTable 'allchecks' 'ALSO Azure baseline checks (all evaluated and N/A)' @((New-AsoCol ControlId 'Control'), (New-AsoCol Status 'Status' badge), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Category 'Category'), (New-AsoCol Area 'Area'), (New-AsoCol ControlName 'Check'), (New-AsoCol SubscriptionName 'Subscription'), (New-AsoCol ResourceName 'Resource'), (New-AsoCol CurrentValue 'Current'), (New-AsoCol ExpectedValue 'Expected'), (New-AsoCol RemediationHint 'Hint')) `
            @($allRows | Sort-Object @{e = { Get-AsoAzStatusRank $_.Status } }, @{e = { Get-AsoAzSevRank $_.Severity } }, ControlId | Select-Object -First 5000)))
    # ---- one row per failing control (what remediation works on) ----
    $res.Tables.Add((New-AsoTable 'bycontrol' 'Failing controls (remediation plan)' @((New-AsoCol ControlId 'Control'), (New-AsoCol ControlName 'Check'), (New-AsoCol Area 'Area'), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Resources 'Resources'), (New-AsoCol AutoRemediable 'Auto-remediable'), (New-AsoCol Impact 'Impact'), (New-AsoCol Hint 'How to fix')) @($byc | Sort-Object @{e = { Get-AsoAzSevRank $_.Severity } }, ControlId)))
    $wa = @($doc.Results | Where-Object { $_.WaiverStatus -and $_.WaiverStatus -notin 'None', '' })
    if ($wa.Count) { $res.Tables.Add((New-AsoTable 'waivers' 'Waivers (risk accepted / false positive / expired)' @((New-AsoCol ControlId 'Control'), (New-AsoCol WaiverStatus 'Waiver' badge), (New-AsoCol ResourceName 'Resource'), (New-AsoCol WaiverExpiresUtc 'Expires'), (New-AsoCol WaiverJustification 'Justification')) @($wa | Select-Object ControlId, WaiverStatus, ResourceName, WaiverExpiresUtc, WaiverJustification | Select-Object -First 200))) }
    $res.Notes.Add("Source: $($file.Name)")
    $res.Tables.Add((New-AsoTable 'findings' 'Azure findings' @((New-AsoCol ControlId 'Control'), (New-AsoCol Status 'Status' badge), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Category 'Category'), (New-AsoCol Area 'Area'), (New-AsoCol ControlName 'Check'), (New-AsoCol SubscriptionName 'Subscription'), (New-AsoCol ResourceName 'Resource'),
                (New-AsoCol CurrentValue 'Current'), (New-AsoCol ExpectedValue 'Expected'), (New-AsoCol AutoRemediable 'Auto-remediable'), (New-AsoCol WaiverStatus 'Waiver'), (New-AsoCol RemediationHint 'Hint')) `
            @($allRows | Where-Object { $_.Status -notin 'Compliant', 'NotApplicable' } | Sort-Object @{e = { Get-AsoAzSevRank $_.Severity } }, ControlId)))
    Save-AsoResult $res
    [void](Update-AsoSecurityAssessment -Tenant $Tenant)
    $res
}

# Log Analytics workspaces and storage accounts of a customer (picked in the Azure remediation options). Lives here, not in the server, because it runs in a background job.
function Get-AsoAzureTargetsFor($c) {
    $o = [ordered]@{ tenantId = [string]$c.TenantId; name = $c.DisplayName; workspaces = @(); storage = @(); error = '' }
    if ($c.Source -eq 'Demo') { $sid = '00000000-0000-0000-0000-0000000000d1'; $o.workspaces = @([pscustomobject]@{ id = "/subscriptions/$sid/resourceGroups/rg-monitor/providers/Microsoft.OperationalInsights/workspaces/law-security"; name = 'law-security (Prod, westeurope)' }); $o.storage = @([pscustomobject]@{ id = "/subscriptions/$sid/resourceGroups/rg-monitor/providers/Microsoft.Storage/storageAccounts/stlogsdemo"; name = 'stlogsdemo (Prod, westeurope)' }); return [pscustomobject]$o }
    try {
        $subs = @(Invoke-AsoArm -Tenant $c -Path '/subscriptions' -ApiVersion '2022-12-01' | Where-Object { $_.state -eq 'Enabled' -and (-not $_.tenantId -or [string]$_.tenantId -eq [string]$c.TenantId) })   # only the customer's OWN subscriptions (never one of another tenant that this sign-in can also see)
        foreach ($s in $subs) {
            $o.workspaces += @(Invoke-AsoArm -Tenant $c -Path "/subscriptions/$($s.subscriptionId)/providers/Microsoft.OperationalInsights/workspaces" -ApiVersion '2023-09-01' | ForEach-Object { [pscustomobject]@{ id = [string]$_.id; name = "$($_.name) ($($s.displayName), $($_.location))" } })
            $o.storage += @(Invoke-AsoArm -Tenant $c -Path "/subscriptions/$($s.subscriptionId)/providers/Microsoft.Storage/storageAccounts" -ApiVersion '2023-01-01' | ForEach-Object { [pscustomobject]@{ id = [string]$_.id; name = "$($_.name) ($($s.displayName), $($_.location))" } })
        }
    } catch { $o.error = "Azure resources could not be listed: $($_.Exception.Message)" }
    [pscustomobject]$o
}
