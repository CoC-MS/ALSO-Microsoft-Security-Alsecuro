<# Offline end-to-end test: fake Graph transport -> all 7 assessments -> stored results -> HTML dashboard. No tenant required. #>
param([string]$DataDir = (Join-Path ([IO.Path]::GetTempPath()) 'alsecuro-test'))
$ErrorActionPreference = 'Stop'
$env:ASO_DATA_DIR = $DataDir
if (Test-Path $DataDir) { Remove-Item $DataDir -Recurse -Force }
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/Core/Common.ps1'); . (Join-Path $root 'src/Core/Runner.ps1')
foreach ($f in (Get-AsoModuleFiles -Root $root)) { . $f }
Initialize-AsoDemo -RegisterCustomers
$fail = 0
foreach ($c in Get-AsoCustomers) {
    Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId
    $r = Invoke-AsoTenantAssessment -Tenant $c -Config (Get-AsoConfig)
    foreach ($x in $r) {
        $bad = ($x.Status -eq 'Failed') -or (@($x.Notes | Where-Object { $_ -like "Section*" }).Count -gt 0)
        if ($bad) { $fail++ }
        $rc = (@($x.Tables | ForEach-Object { $_.Rows.Count }) -join '/')
        $note = if ($bad) { ' <-- ' + ($x.Notes -join ' | ') } else { '' }
        if ($x.Id -eq 'Roles') { $az = @(($x.Tables | Where-Object Id -eq 'azure').Rows); if ($az.Count) { $viaG = @($az | Where-Object { $_.Via -like 'Group:*' -or $_.Via -like 'PIM group:*' }).Count; Write-Host ("  Azure roles: {0} rows, {1} via groups, {2} eligible" -f $az.Count, $viaG, @($az | Where-Object { $_.State -like 'Eligible*' }).Count); if (-not $viaG) { Write-Host '  Azure group members missing' -ForegroundColor Red; $fail++ } } }
        Write-Host ('{0,-26} {1,-18} {2,-9} KPIs={3} Findings={4} Rows={5}{6}' -f $c.DisplayName, $x.Id, $x.Status, $x.Kpis.Count, $x.Findings.Count, $rc, $note)
    }
}
# ---- combined security assessment (Azure baseline + tenant settings), demo samples ----
foreach ($c in Get-AsoCustomers) { Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId; New-AsoDemoSecurityReports -Tenant $c -Azure
    $sa = Get-AsoResult $c.TenantId 'SecurityAssessment'; $ts = Get-AsoResult $c.TenantId 'TenantSettings'
    $k = @{}; foreach ($x in $sa.Kpis) { $k[$x.Key] = $x.Value }; $tk = @{}; foreach ($x in $ts.Kpis) { $tk[$x.Key] = $x.Value }
    Write-Host ("{0,-26} security score={1}% azureFindings={2} settingsDrift={3} | tenant settings: {4}% compliant, {5} drift, status {6}" -f $c.DisplayName, $k.overallPct, $k.azureFindings, $k.settingsDrift, $tk.compliancePct, $tk.drift, $ts.Status)
    if ($null -eq $k.overallPct -or $null -eq $tk.compliancePct) { Write-Host '  combined/tenant-settings result incomplete' -ForegroundColor Red; $fail++ } }
# ---- clone / backup engine ----
$tenants = @(Get-AsoCustomers); $golden = $tenants | Where-Object DisplayName -like 'Northwind*'; $target = $tenants | Where-Object DisplayName -like 'Contoso*'
Set-AsoDemoTenant $golden; $script:AsoCurrentTenantId = $golden.TenantId
$doc = Export-AsoTenantSnapshot -Tenant $golden -Mode Portable -Name 'Golden test'
Write-Host ("Golden snapshot: {0} resources, errors={1}, needsMapping={2}" -f $doc.resources.Count, $doc.errors.Count, @($doc.resources | Where-Object needsMapping).Count)
Set-AsoDemoTenant $target; $script:AsoCurrentTenantId = $target.TenantId
$rows = Test-AsoTenantAgainstSnapshot -Tenant $target -Snapshot $doc
Write-Host ('Before apply: ' + ((($rows | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
if (-not ($rows | Where-Object State -in 'Missing', 'Drifted')) { Write-Host 'No drift found - test data problem' -ForegroundColor Red; $fail++ }
$plan = Invoke-AsoCloneApply -Tenant $target -Rows $rows -Snapshot $doc -WhatIf
Write-Host ("WhatIf plan items: {0} (writes so far: {1})" -f $plan.Count, @($script:AsoDemoWrites).Count)
$applied = Invoke-AsoCloneApply -Tenant $target -Rows $rows -Snapshot $doc -ExcludeGroupIds @('00000000-0000-0000-0000-00000000b6b6')
Write-Host ('Applied: ' + ((($applied | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
$rows2 = Test-AsoTenantAgainstSnapshot -Tenant $target -Snapshot $doc
Write-Host ('After apply:  ' + ((($rows2 | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
$rp = Get-AsoRestorePoints $target | Select-Object -First 1
if (-not $rp) { Write-Host 'No restore point written' -ForegroundColor Red; $fail++ }
$undo = Undo-AsoCloneApply -Tenant $target -RestorePointFile $rp.File
Write-Host ('Undo: ' + ((($undo | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
if (@($undo | Where-Object { $_.Outcome -eq 'Failed' -or -not $_.Type }).Count) { @($undo | Where-Object { $_.Outcome -eq 'Failed' -or -not $_.Type }) | ForEach-Object { Write-Host "   $($_.Type) $($_.Name): $($_.Detail)" }; Write-Host '  undo produced a failed or empty row' -ForegroundColor Red; $fail++ }
$rows3 = Test-AsoTenantAgainstSnapshot -Tenant $target -Snapshot $doc
Write-Host ('After undo:   ' + ((($rows3 | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')))
[void](Save-AsoCloneStateResult -Tenant $target -Rows $rows -Kind Golden -Name $doc.name)
foreach ($c in $tenants) { Set-AsoDemoTenant $c; $script:AsoCurrentTenantId = $c.TenantId; $b = New-AsoTenantBackup -Tenant $c -Keep 3; $cmp = Compare-AsoBackupWithLive -Tenant $c; Write-Host ("Backup {0}: {1} resources; vs live: {2}" -f $c.DisplayName, $b.Resources, ((($cmp | Group-Object State | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')) ) }
# Backup location: files go to the chosen folder (one sub-folder per customer), restore points stay in the data folder, both are listed
$bkBase = Join-Path ([IO.Path]::GetTempPath()) ('aso-bk-' + [guid]::NewGuid().ToString('N'))
$chk = Test-AsoBackupLocation $bkBase; if (-not $chk.ok) { throw "Backup location check failed: $($chk.error)" }
Set-AsoLocalSetting 'backupDir' $chk.path
$c0 = $tenants | Select-Object -First 1; Set-AsoDemoTenant $c0; $script:AsoCurrentTenantId = $c0.TenantId
$nb = New-AsoTenantBackup -Tenant $c0 -Keep 3
if (-not $nb.File.StartsWith($chk.path)) { throw "Backup was not written to the chosen location: $($nb.File)" }
$listed = @(Get-AsoBackups -Tenant $c0); if (-not ($listed | Where-Object { $_.File -eq $nb.File })) { throw 'Backup in the chosen location is not listed' }
$cmpF = Compare-AsoBackupWithLive -Tenant $c0 -BackupFile $nb.File
Write-Host ("Backup location: {0} -> {1} backup(s) listed, compare rows={2}" -f $chk.path, $listed.Count, @($cmpF).Count)
Set-AsoLocalSetting 'backupDir' ''; Remove-Item -LiteralPath $bkBase -Recurse -Force -ErrorAction SilentlyContinue
$dash = Export-AsoDashboard
Write-Host "Dashboard: $dash ($([int]((Get-Item $dash).Length/1KB)) KB)"
# ---- break-glass package ----
$bgT = @(Get-AsoCustomers)[0]; Set-AsoDemoTenant $bgT; $script:AsoCurrentTenantId = $bgT.TenantId
$bgDry = @(Invoke-AsoBreakGlassSetup -Tenant $bgT -WhatIf); $bgRun = @(Invoke-AsoBreakGlassSetup -Tenant $bgT)
$bgPw = @($bgRun | Where-Object { $_.PSObject.Properties['Secret'] })
Write-Host ("Break-glass: dry={0} rows, created={1}, accounts with password={2}" -f $bgDry.Count, @($bgRun | Where-Object Outcome -eq 'Created').Count, $bgPw.Count)
$bgHad = @($bgRun | Where-Object { $_.Type -eq 'BreakGlassUser' -and $_.Outcome -eq 'Skipped' }).Count   # an account with the same number on another domain is reused, never duplicated
if (($bgPw.Count + $bgHad) -ne 2 -or @($bgRun | Where-Object { $_.Type -eq 'BreakGlassUser' -and [string]$_.Name -notlike '*@demo.onmicrosoft.com' -and $_.Outcome -ne 'Skipped' }).Count -or @($bgPw | Where-Object { $_.Secret.Length -ne 32 }).Count -or @($bgRun | Where-Object Outcome -eq 'Failed').Count) { Write-Host '  break-glass setup incomplete' -ForegroundColor Red; $fail++ }
# ---- Purview command builders + inventory table ----
$pvDir = Join-Path (Get-AsoSubDir 'sources') 'purview/content/Purview'; New-Item -ItemType Directory -Path $pvDir -Force | Out-Null; Set-Content -Path (Join-Path $pvDir 'Deploy-PurviewBestPractice.ps1') -Value '# test stub'
$pvT = [pscustomobject]@{ TenantId = '99999999-aaaa-4aaa-8aaa-000000000009'; DisplayName = 'PV Test'; Source = 'Direct'; DefaultDomain = 'pv.onmicrosoft.com' }; [void](Set-AsoCustomer -TenantId $pvT.TenantId -DisplayName 'PV Test' -DefaultDomain 'pv.onmicrosoft.com' -Source Direct -SignedInAs 'admin@pv.onmicrosoft.com')
$pvC = New-AsoPurviewNativeDeployCommand -Tenant $pvT -Options @{ skipDlp = $true } -WhatIf $true
$pvErr = $null; [void][Management.Automation.Language.Parser]::ParseInput($pvC.Body, [ref]$null, [ref]$pvErr)
$pvOk = ($pvErr.Count -eq 0) -and ($pvC.Body -match 'New-Label') -and ($pvC.Body -match 'whatIf = \$true') -and ($pvC.Body -match 'dlp = \$false') -and ($pvC.Kind -eq 'deploy')
$pvL = New-AsoPurviewListCommand -Tenant $pvT -OutFile (Join-Path $pvDir 'x.json'); $pvR = New-AsoPurviewRemoveCommand -Tenant $pvT -InFile 'a.json' -ResultFile 'b.json' -BackupFile 'c.json' -WhatIf $true
$invTypes = @(Get-AsoInventoryTypes); $secs = @($invTypes | Select-Object -ExpandProperty section -Unique)
Write-Host ("Purview: deploy command ok={0}, list/remove commands built={1}; inventory: {2} types in {3} sections" -f $pvOk, ($pvL.Command -match 'Get-DlpCompliancePolicy' -and $pvR.Command -match 'Remove-DlpCompliancePolicy'), $invTypes.Count, $secs.Count)
if (-not $pvOk -or $secs.Count -lt 6 -or -not ($pvL.Command -match 'Get-Label') -or -not ($pvR.Command -match 'WhatIf')) { Write-Host '  purview / inventory check failed' -ForegroundColor Red; $fail++ }
# ---- Azure remediation: unattended (-NonInteractive) run needs no window and no prompt; missing input / missing YES are skipped with a reason ----
$azd = Join-Path ([IO.Path]::GetTempPath()) ('aso-azrem-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $azd -Force | Out-Null
$azF = { param($c, $n, $a, $res, $rt) [pscustomobject]@{ SubscriptionId = '11111111-1111-1111-1111-111111111111'; SubscriptionName = 'Sub1'; ControlId = $c; Area = $a; ControlName = $n; Severity = 'High'; Status = 'NonCompliant'; OriginalStatus = 'NonCompliant'; ResourceName = $res; ResourceGroup = 'rg1'; ResourceType = $rt; ResourceId = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg1/providers/$rt/$res"; CurrentValue = 'x'; ExpectedValue = 'y'; AutoRemediable = $true; RemediationHint = 'hint'; WaiverStatus = 'None' } }
@{ Results = @((& $azF 'LOG-01' 'Activity log' 'Logging & Auditing' 'sub1' 'Microsoft.Resources/subscriptions'), (& $azF 'CMP-04' 'HTTPS only' 'Compute' 'app1' 'Microsoft.Web/sites'), (& $azF 'MDC-01' 'Defender plan' 'Defender for Cloud' 'VirtualMachines' 'Microsoft.Security/pricings')) } | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $azd 'audit.json') -Encoding UTF8
$b64 = { param($o) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
$azJwt = "$(& $b64 @{ alg = 'none' }).$(& $b64 @{ upn = 'tester@contoso.com'; tid = '11111111-1111-1111-1111-111111111111'; oid = '22222222-2222-2222-2222-222222222222'; exp = ([int][double]::Parse((Get-Date -UFormat %s)) + 3600) }).sig"
$azRun = "`$t = ConvertTo-SecureString '$azJwt' -AsPlainText -Force; & '$(Join-Path (Get-AsoAzureDir) 'Invoke-AzureSecurityRemediation.ps1')' -AuditReportPath '$(Join-Path $azd 'audit.json')' -OutputPath '$azd' -WaiverPath '$(Join-Path $azd 'w.json')' -AuthMethod AccessToken -AccessToken `$t -TenantId 11111111-1111-1111-1111-111111111111 -NonInteractive -SkipHtmlReport -WhatIf"
$azP = Start-Process -FilePath (Get-AsoPwsh -MinVersion ([version]'7.0')) -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $azRun) -PassThru -RedirectStandardOutput (Join-Path $azd 'out.txt') -RedirectStandardError (Join-Path $azd 'err.txt')
$azDone = $azP.WaitForExit(150000); if (-not $azDone) { try { $azP.Kill() } catch { } }
$azJ = Get-ChildItem $azd -Filter 'AzureSecurityReview*.json' | Select-Object -First 1; $azOut = if (Test-Path (Join-Path $azd 'out.txt')) { Get-Content (Join-Path $azd 'out.txt') -Raw } else { '' }
$azOk = $azDone -and $azJ -and ($azOut -match 'Needs a value that was not provided: DiagnosticDestination') -and ($azOut -match 'confirmation \(YES\) was not given') -and ($azOut -match '\[WHATIF\]')
Write-Host ("Azure remediation unattended: finished={0}, review written={1}, input/YES skips reported={2}" -f $azDone, [bool]$azJ, [bool]$azOk)
if (-not $azOk) { Write-Host '  azure unattended remediation check failed' -ForegroundColor Red; $fail++ }
Remove-Item $azd -Recurse -Force -ErrorAction SilentlyContinue
# ---- tenant-wide settings: portal wording, new settings, application policies ----
$tsReg = @(Get-AsoTSettingRegistry)
$tsNoPortal = @($tsReg | Where-Object { -not $_.portal }).Count
$tsGuest = Get-AsoTSettingLabel -Key 'TS-GUEST-ROLE' -Current '10dae51f-b6af-4016-8d66-8c2a99b929b3' -Registry $tsReg
$tsApps = Get-AsoTSettingLabel -Key 'TS-USERS-APPS' -Current $false -Registry $tsReg
$tsPol = [pscustomobject]@{ isEnabled = $false; applicationRestrictions = [pscustomobject]@{ passwordCredentials = @() }; servicePrincipalRestrictions = $null }
$tsSpec = @($tsReg | Where-Object id -eq 'TS-APP-PWLIFE')[0].appPolicy
$tsPt = New-AsoAppPolicyPatch -Current $tsPol -Spec $tsSpec -On $true
$tsE = $tsPt.Body.applicationRestrictions.passwordCredentials[0]
$tsOk = ($tsNoPortal -eq 0) -and ($tsGuest -like 'Guest users have limited access*') -and ($tsApps -eq 'No') -and ($tsE.maxLifetime -eq 'P180D') -and ($tsE.state -eq 'enabled') -and ((Get-AsoAppPolicyEntryState $tsPt.Next $tsSpec) -eq 'On') -and ($tsPt.Prior.isEnabled -eq $false) -and (@($tsReg | Where-Object { $_.appPolicy }).Count -ge 9) -and ((Get-AsoWriteTypeForPath '/policies/defaultAppManagementPolicy') -eq 'AppManagementPolicy')
Write-Host ("Tenant settings: {0} settings, all with portal names={1}; guest label='{2}'; application policies={3}; patch ok={4}" -f $tsReg.Count, ($tsNoPortal -eq 0), $tsGuest, @($tsReg | Where-Object { $_.appPolicy }).Count, $tsOk)
if (-not $tsOk) { Write-Host '  tenant settings check failed' -ForegroundColor Red; $fail++ }
# ---- write scopes: session record is merged with the token claim (no second prompt for a harmless claim difference) ----
$savedH = $script:AsoHttpHandler; $script:AsoHttpHandler = $null
try {
    $b64u = { param($o) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $jwt = "x.$(& $b64u @{ scp = 'Policy.Read.All Group.ReadWrite.All' }).y"; $stt = Get-AsoAuthState; $tq = 'aaaaaaaa-1111-4111-8111-000000000077'
    $stt.Tokens["GraphWrite|$tq|graphwrite"] = @{ AccessToken = $jwt; Expires = (Get-Date).AddMinutes(30) }; $stt.Sessions["GraphWrite|$tq"] = @{ RefreshToken = 'r'; Scopes = @('Policy.ReadWrite.ConditionalAccess') }
    $gs = @(Get-AsoGrantedScopes -Tenant ([pscustomobject]@{ TenantId = $tq; DisplayName = 'x'; Via = '' }) -Resource graphwrite)
    $miss = @(Get-AsoMissingScopes -Tenant ([pscustomobject]@{ TenantId = $tq; DisplayName = 'x'; Via = '' }) -Needed @('Policy.ReadWrite.ConditionalAccess', 'Group.ReadWrite.All', 'User.ReadWrite.All') -Resource graphwrite)
    Write-Host ("Write scopes: granted={0}; missing={1}" -f ($gs -join ','), ($miss -join ','))
    if ($gs -notcontains 'Policy.ReadWrite.ConditionalAccess' -or $miss.Count -ne 1 -or $miss[0] -ne 'User.ReadWrite.All') { Write-Host '  write scope merge failed' -ForegroundColor Red; $fail++ }
} finally { $script:AsoHttpHandler = $savedH }
# ---- authorize URL stays short (AADSTS90015 guard) ----
$allTypes = @($script:AsoWriteScopeByType.Keys); $worst = @(Get-AsoWriteScopesFor $allTypes + (Get-AsoReadScopesFor @($script:AsoSectionScopes.Keys)) | Select-Object -Unique)
$sstr = Get-AsoAuthorizeScopeString (@($worst) | ForEach-Object { "https://graph.microsoft.com/$_" })
$encLen = [uri]::EscapeDataString($sstr).Length
$dup = @(@($sstr -split ' ') | Group-Object { $_.ToLowerInvariant() } | Where-Object Count -gt 1).Count
$readTwin = @(@($sstr -split ' ') | Where-Object { $n = $_; $n -like '*.Read.*' -and @($sstr -split ' ' | Where-Object { $_ -ieq ($n -replace '\.Read\.', '.ReadWrite.') }).Count }).Count
Write-Host ("Authorize scopes (worst case: every write type + every read section): {0} scopes, encoded length {1}" -f (@($sstr -split ' ').Count), $encLen)
if ($encLen -gt 1500 -or $sstr -match 'https://graph\.microsoft\.com/' -or $dup -or $readTwin) { Write-Host '  authorize scope string too long or not normalised' -ForegroundColor Red; $fail++ }
$guard = $false; try { $huge = 1..1500 | ForEach-Object { "Some.Made.Up$_" }; $null = Invoke-AsoBrowserSignIn -ClientId 'x' -Scopes $huge -TimeoutSeconds 1 } catch { $guard = ($_.Exception.Message -match 'Too many permissions') }
if (-not $guard) { Write-Host '  oversize guard did not trigger' -ForegroundColor Red; $fail++ }
# a long sign-in address (many permissions) opens a short local address that forwards to Microsoft (never cut off by Windows)
$script:lgOpened = ''; $script:lgResp = $null
function xdg-open { param($u) $script:lgOpened = $u; $hh = New-Object Net.Http.HttpClientHandler; $hh.AllowAutoRedirect = $false; $hh.UseProxy = $false; $script:lgResp = (New-Object Net.Http.HttpClient($hh)).GetAsync($u) }
try { $null = Invoke-AsoBrowserSignIn -ClientId 'x' -Scopes (1..150 | ForEach-Object { "Some.Made.Up$_" }) -TimeoutSeconds 3 } catch { }
$lgLoc = ''; try { $rr = $script:lgResp.GetAwaiter().GetResult(); $lgLoc = [string]$rr.Headers.Location } catch { }
Remove-Item function:xdg-open
$lgOk = ($script:lgOpened -like 'http://localhost:*/aso-start') -and ($lgLoc -like 'https://login.microsoftonline.com/*/oauth2/v2.0/authorize?*Some.Made.Up150*')
Write-Host ("Long sign-in address: opened via local forward={0}" -f $lgOk)
if (-not $lgOk) { Write-Host "  long address check FAILED: opened=$($script:lgOpened) location=$($lgLoc.Substring(0, [math]::Min(120, $lgLoc.Length)))" -ForegroundColor Red; $fail++ }
# ---- permissions model: one read-only consent at onboarding, friendly sign-in errors, Azure outcomes ----
$allRead = @(Get-AsoAllReadScopes); $wr = @($allRead | Where-Object { $_ -like '*ReadWrite*' })
$aq = Get-AsoAuthorizeScopeString @($allRead | ForEach-Object { "https://graph.microsoft.com/$_" }); $urlLen = ("client_id=14d82eec-204b-4c2f-b7e8-296a70dab67e&response_type=code&response_mode=query&redirect_uri=http%3A%2F%2Flocalhost%3A65000%2F&scope=" + [uri]::EscapeDataString($aq) + "&state=aaaaaaaaaaaaaaaaaaaaaa&code_challenge=" + ('a' * 43) + "&code_challenge_method=S256&prompt=select_account&login_hint=" + ('x' * 60) + "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?").Length
$helpOk = (Get-AsoAuthErrorHelp 'AADSTS90094: admin consent') -match 'ADMINISTRATOR' -and (Get-AsoAuthErrorHelp 'AADSTS700016: Application not found') -match 'enterprise app' -and (Get-AsoAuthErrorHelp 'AADSTS70000: The provided value for the input parameter grant is not valid') -match 'Re-authenticate' -and (Get-AsoAuthErrorHelp 'Sign-in cancelled.') -match 'cancelled' -and -not (Get-AsoAuthErrorHelp 'something odd')
$azO = @((Get-AsoAzureOutcome -Count 0).Status, (Get-AsoAzureOutcome -Count 3).Status, (Get-AsoAzureOutcome -Text 'AuthorizationFailed: no').Status, (Get-AsoAzureOutcome -Text 'InteractionRequired').Status, (Get-AsoAzureOutcome -Text 'weird failure').Status) -join ','
Write-Host ("Permissions: {0} read scopes at onboarding (write scopes in set: {1}), authorize URL ~{2} chars; error help ok={3}; Azure outcomes={4}" -f $allRead.Count, $wr.Count, $urlLen, $helpOk, $azO)
if ($wr.Count -or $urlLen -gt 1900 -or -not $helpOk -or $azO -ne 'NoSubscriptions,Connected,NoAccess,NotConnected,Error') { Write-Host '  permissions model check FAILED' -ForegroundColor Red; $fail++ }
# ---- renewal failure: one readable WARN for several parallel reads ----
$rnText = Get-AsoRenewReason "AADSTS65001: The user or administrator has not consented to use the application with ID '14d82eec' named 'Microsoft Graph Command Line Tools'."
$rnExp = Get-AsoRenewReason 'AADSTS70043: The refresh token has expired'
$svH = $script:AsoHttpHandler; $script:AsoHttpHandler = $null
$rnTid = '99999999-0000-4000-8000-00000000abcd'; $rnSt = Get-AsoAuthState; $rnSt.Sessions["Graph|$rnTid"] = @{ RefreshToken = 'x'; Account = 'a@b'; ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e' }
$rnOrig = ${function:Invoke-AsoRefreshToken}
function Invoke-AsoRefreshToken { $er = New-Object System.Management.Automation.ErrorRecord ([Exception]'400'), 'x', 'InvalidOperation', $null; $er.ErrorDetails = New-Object System.Management.Automation.ErrorDetails '{"error":"invalid_grant","error_description":"AADSTS65001: The user or administrator has not consented to use the application"}'; throw $er }
$rnTen = [pscustomobject]@{ TenantId = $rnTid; DisplayName = 'Renew Test Customer' }
$rnErr = @(1..3 | ForEach-Object { try { [void](Get-AsoToken -Tenant $rnTen); 'no error' } catch { $_.Exception.Message } })
$rnLog = Join-Path (Get-AsoSubDir 'logs') ('aso-{0}.log' -f (Get-Date).ToString('yyyyMMdd'))
$rnN = @(Get-Content -LiteralPath $rnLog | Where-Object { $_ -match "Renew Test Customer' needs to be renewed" }).Count
Set-Item Function:\Invoke-AsoRefreshToken $rnOrig; $script:AsoHttpHandler = $svH; $rnSt.Sessions.Remove("Graph|$rnTid"); $rnSt.NeedsReauth.Remove("Graph|$rnTid")
$rnOk = $rnText -match 'enterprise app deleted' -and $rnText -match '\(AADSTS65001\)' -and $rnExp -match 'sign-in frequency' -and $rnExp -match '\(AADSTS70043\)' -and $rnN -eq 1 -and @($rnErr | Where-Object { $_ -match '^NeedsReauth' }).Count -eq 3
Write-Host ("Renewal failure: readable reason={0}, WARN lines for 3 reads={1}, all reads told to re-authenticate={2}" -f ($rnText -match 'enterprise app deleted'), $rnN, (@($rnErr | Where-Object { $_ -match '^NeedsReauth' }).Count -eq 3))
if (-not $rnOk) { Write-Host "  renewal failure check FAILED: $rnText | $rnExp | $($rnErr -join ' / ')" -ForegroundColor Red; $fail++ }
# ---- Intune deployment fixes: beta for settings catalog / device configuration, OMA read-only properties, default ESP, readable read errors ----
$oma = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.windows10CustomConfiguration'; displayName = 'x'; omaSettings = @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.omaSettingString'; displayName = 'o'; omaUri = './a'; value = 'v'; isEncrypted = $false; secretReferenceValueId = $null }) }
$cleanOma = ConvertTo-AsoCleanBody $oma; $omaItem = @($cleanOma['omaSettings'])[0]
$betaOk = (Get-AsoCloneType 'IntuneSettingsCatalog').Beta -and (Get-AsoCloneType 'IntuneDeviceConfiguration').Beta -and (Get-AsoInventoryType 'IntuneSettingsCatalog').beta -and (Get-AsoInventoryType 'IntuneDeviceConfiguration').beta
$espOk = (Test-AsoDefaultEnrollmentPage -Name 'BP - ALSO - DefaultWindows10EnrollmentCompletionPageConfiguration' -Body @{ '@odata.type' = '#microsoft.graph.windows10EnrollmentCompletionPageConfiguration' }) -and -not (Test-AsoDefaultEnrollmentPage -Name 'BP - ALSO - Enrollment Status Page - Profile Configuration Page' -Body @{ '@odata.type' = '#microsoft.graph.windows10EnrollmentCompletionPageConfiguration'; priority = 1 })
$errT = Get-AsoReadableReadError ([System.Management.Automation.ErrorRecord]::new([Exception]::new("HTTP 400 on GET v1.0/deviceManagement/configurationPolicies - BadRequest: Resource not found for the segment 'configurationPolicies'."), 'x', 'NotSpecified', $null))
Write-Host ("Intune fixes: OMA stripped={0}, beta flags={1}, default ESP detected={2}, readable error={3}" -f (-not $omaItem.Contains('isEncrypted') -and $omaItem.Contains('omaUri')), $betaOk, $espOk, ($errT -match 'could not be read'))
if ($omaItem.Contains('isEncrypted') -or -not $betaOk -or -not $espOk -or $errT -notmatch 'could not be read') { Write-Host '  Intune fixes check FAILED' -ForegroundColor Red; $fail++ }
# notification template: created without inline language texts, then one POST per language; default ESP is not deployable
$ntRes = @([pscustomobject]@{ type = 'ALSO.Tenant/NotificationTemplate'; key = 'TplX'; properties = [pscustomobject]@{ displayName = 'TplX'; defaultLocale = 'en-US'; brandingOptions = 'none'; localizedNotificationMessages = @([pscustomobject]@{ locale = 'en-US'; subject = 's'; messageTemplate = 'm'; isDefault = $true }, [pscustomobject]@{ locale = 'de-DE'; subject = 's2'; messageTemplate = 'm2'; isDefault = $false }) } },
    [pscustomobject]@{ type = 'ALSO.Tenant/EnrollmentConfiguration'; key = 'BP - DefaultWindows10EnrollmentCompletionPageConfiguration'; properties = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.windows10EnrollmentCompletionPageConfiguration'; displayName = 'BP - DefaultWindows10EnrollmentCompletionPageConfiguration'; priority = 0 } })
$ntSnap = [pscustomobject]@{ schema = 'alsecuro.tenant-config/1'; mode = 'Package'; compareContent = $false; name = 't'; migration = @(); resources = $ntRes; types = @('NotificationTemplate', 'EnrollmentConfiguration') }
Set-AsoDemoTenant $tenants[0]; $script:AsoCurrentTenantId = $tenants[0].TenantId
$ntRows = @(Test-AsoTenantAgainstSnapshot -Tenant $tenants[0] -Snapshot $ntSnap); $script:AsoDemoWrites = @()
$ntApply = @(Invoke-AsoCloneApply -Tenant $tenants[0] -Rows @($ntRows | Where-Object State -eq 'Missing') -Snapshot $ntSnap)
$ntPosts = @($script:AsoDemoWrites | Where-Object { $_ -like 'POST *localizedNotificationMessages' }).Count
Write-Host ("Notification template: created={0}, language POSTs={1}, default ESP state={2}" -f @($ntApply | Where-Object Outcome -eq 'Created').Count, $ntPosts, (@($ntRows | Where-Object Type -eq 'EnrollmentConfiguration')[0].State))
if ($ntPosts -ne 2 -or @($ntRows | Where-Object Type -eq 'EnrollmentConfiguration')[0].State -ne 'Unsupported') { Write-Host '  notification/ESP check FAILED' -ForegroundColor Red; $fail++ }
# ---- Purview runs hidden: log file, done marker, bundled Graph modules not exposed ----
$hLog = Join-Path ([IO.Path]::GetTempPath()) ('aso-hid-' + [guid]::NewGuid().ToString('N') + '.log')
$hp = Start-AsoHiddenRun -Title 'test' -Command "Write-Host 'hello'; throw 'boom'" -LogFile $hLog; [void]$hp.WaitForExit(30000)
$hTxt = if (Test-Path $hLog) { Get-Content $hLog -Raw } else { '' }; Remove-Item $hLog -Force -ErrorAction SilentlyContinue
$prel = Get-AsoPurviewPrelude; $modLine = @($prel.Lines | Where-Object { $_ -like '*PSModulePath*' })[0]
$graphLinked = (Test-Path (Join-Path (Get-AsoPurviewDir) 'modules/Microsoft.Graph.Authentication'))
Write-Host ("Hidden run: output captured={0}, done marker={1}, error captured={2}; Purview module folder excludes Microsoft.Graph={3}" -f ($hTxt -match 'hello'), ($hTxt -match '##DONE##'), ($hTxt -match 'ERROR: boom'), (-not $graphLinked))
if ($hTxt -notmatch 'hello' -or $hTxt -notmatch '##DONE##' -or $hTxt -notmatch 'ERROR: boom' -or $graphLinked) { Write-Host '  hidden run check FAILED' -ForegroundColor Red; $fail++ }
# ---- Azure baseline toolkit v2 (module-free, hidden) + Defender / drift boxes + Purview full inventory ----
$azFiles = 'Invoke-AzureSecurityAudit.ps1', 'Invoke-AzureSecurityRemediation.ps1', 'Invoke-AzureSecurityRollback.ps1', 'lib/CoreApi.ps1', 'lib/RestAuth.ps1', 'checks/08-DefenderCoverage.ps1', 'handlers/RemediationHandlers.ps1', 'config/baseline.json'
$azMissing = @($azFiles | Where-Object { -not (Test-Path (Join-Path (Get-AsoAzureDir) $_)) })
$azDemo = @(Get-AsoCustomers | Where-Object { $_.Source -eq 'Demo' })[0]; Set-AsoDemoTenant $azDemo; New-AsoDemoSecurityReports -Tenant $azDemo -Azure
$azRes = Get-AsoResult $azDemo.TenantId 'AzureBaseline'; $azK = @($azRes.Kpis | ForEach-Object { $_.Key })
$azT = @($azRes.Tables | ForEach-Object { $_.Id })
$azSnip = ''; try { $azSnip = New-AsoAzAuthSnippet -Tenant (Get-AsoCustomer $azDemo.TenantId) } catch { $azSnip = "ERR $($_.Exception.Message)" }
$plCmd = New-AsoPurviewListCommand -Tenant $pvT -OutFile (Join-Path $pvDir 'x-all.json') -All; $prCmd = New-AsoPurviewRemoveCommand -Tenant $pvT -InFile 'a.json' -ResultFile 'b.json' -BackupFile 'c.json' -WhatIf $true
$plKinds = 'Auto-labeling policy', 'DSPM for AI policy', 'Insider Risk policy', 'Retention label', 'Communication compliance policy'
Write-Host ("Azure toolkit: files missing={0}; KPIs defender/drift={1}/{2}; tables={3}" -f $azMissing.Count, (($azK -contains 'mdcSecureScore') -and ($azK -contains 'mdcAlerts')), (($azK -contains 'driftNew') -and ($azK -contains 'driftFixed')), ($azT -join ','))
$plMiss = @($plKinds | Where-Object { $plCmd.Command -notlike "*$_*" -or $prCmd.Command -notlike "*$_*" }); if ($plCmd.Body -like '*Get-AdminAuditLogConfig*') { $plMiss += 'audit log must not be read by the Purview delete list' }; if ($plMiss.Count) { Write-Host ("  Purview inventory kinds missing: $($plMiss -join ', ')") -ForegroundColor Red; $fail++ }
if ($azMissing.Count -or $azK -notcontains 'mdcSecureScore' -or $azK -notcontains 'driftNew' -or 'bycontrol' -notin $azT -or 'mdcrecs' -notin $azT) { Write-Host '  Azure toolkit check FAILED' -ForegroundColor Red; $fail++ }
# ---- Purview list job: runs against stub cmdlets, writes the JSON per area (no 'Argument types do not match'), IPPS-only connect, worker loop parses ----
$plStub = @'
function Get-DlpCompliancePolicy { [pscustomobject]@{ Name = 'BP-ALSO - DLP 1'; Identity = 'd1'; Guid = [guid]::NewGuid(); Mode = 'Enable'; Comment = '[Managed by SMBTool Purview Toolkit]' }; [pscustomobject]@{ Name = 'DSPM for AI - x'; Identity = 'd2'; Guid = [guid]::NewGuid(); Mode = 'Enable'; Comment = $null }; [pscustomobject]@{ Name = 'Default policy for devices'; Identity = 'd3'; Guid = [guid]::NewGuid(); Mode = 'TestWithNotifications'; WhenChangedUTC = [datetime]'2026-05-01T10:00:00Z' } }
function Get-AutoSensitivityLabelPolicy { [pscustomobject]@{ Name = 'auto1'; Identity = 'a1'; Mode = 'TestWithoutNotifications'; ApplySensitivityLabel = 'Confidential'; Comment = 'c' } }
function Get-LabelPolicy { [pscustomobject]@{ Name = 'lp1'; Identity = 'l1'; Enabled = $true; Comment = @('a', 'b') } }
function Get-Label { [pscustomobject]@{ Name = 'lab1'; DisplayName = 'Label 1'; Identity = 'lb1'; Disabled = $false; Comment = ('x' * 300) } }
function Get-RetentionCompliancePolicy { [pscustomobject]@{ Name = 'ret1'; Identity = 'r1'; Enabled = $true }; [pscustomobject]@{ Name = 'locked1'; Identity = 'r2'; Enabled = $true; RestrictiveRetention = $true } }
function Get-ComplianceTag { [pscustomobject]@{ Name = 'tag1'; Identity = 't1'; RetentionAction = 'Keep' } }
function Get-InsiderRiskPolicy { [pscustomobject]@{ Name = 'ir1'; Identity = 'i1'; Enabled = $true; InsiderRiskScenario = 'DataTheft' } }
function Get-SupervisoryReviewPolicyV2 { throw 'not licensed' }
function Get-AdminAuditLogConfig { [pscustomobject]@{ Name = 'Admin'; Identity = 'x'; UnifiedAuditLogIngestionEnabled = $true } }
'@
$plOut = Join-Path $pvDir 'stub-list.json'; Remove-Item $plOut -Force -ErrorAction SilentlyContinue
$plJob = New-AsoPurviewListCommand -Tenant $pvT -OutFile $plOut -All; $plErr = ''
try { & ([scriptblock]::Create($plStub + "`n" + $plJob.Body)) *> $null } catch { $plErr = $_.Exception.Message }
$plRows = @(); if (Test-Path $plOut) { $plRows = @(Get-Content $plOut -Raw | ConvertFrom-Json) }
$wk = New-AsoPurviewWorkerCommand -Tenant $pvT; $wkParse = $null; [void][Management.Automation.Language.Parser]::ParseInput($wk.Command, [ref]$null, [ref]$wkParse)
Write-Host ("Purview list job: error='{0}', rows={1}, kinds={2}, IPPS-only={3}, worker script parses={4}" -f $plErr, $plRows.Count, (@($plRows | ForEach-Object { $_.kind } | Select-Object -Unique).Count), (($plJob.Command -like '*Connect-IPPSSession*') -and ($plJob.Command -notlike '*Connect-ExchangeOnline*') -and ($plJob.Command -notlike '*Connect-SPOService*')), (-not $wkParse.Count))
if ($plErr -or $plRows.Count -lt 8 -or $plJob.Command -notlike '*Connect-IPPSSession*' -or $wkParse.Count) { Write-Host '  Purview list job check FAILED' -ForegroundColor Red; $fail++ }
# source classification ('[...]' in the tag is a -like character class: it used to mark EVERY object as an ALSO template), real dates, locked retention, read errors reported
$pr = @{}; foreach ($x in $plRows) { $pr[[string]$x.name] = $x }
$srcOk = $pr['BP-ALSO - DLP 1'].managed -and -not $pr['auto1'].managed -and -not $pr['lp1'].managed -and $pr['Default policy for devices'].msdefault -and $pr['DSPM for AI - x'].msdefault -and -not $pr['auto1'].msdefault
$dateOk = ([datetime]$pr['Default policy for devices'].changed).ToUniversalTime() -eq ([datetime]'2026-05-01T10:00:00Z').ToUniversalTime() -and $pr['Default policy for devices'].state -eq 'TestWithNotifications'
$lockOk = $pr['locked1'].readonly -and -not $pr['ret1'].readonly
$errF = "$plOut.errors"; $errOk = (Test-Path $errF) -and ((Get-Content $errF -Raw) -match 'communication compliance.*not licensed')
# removal: a label still published in a policy that is NOT selected is skipped (not a raw Microsoft error); sublabels go before parents; DSPM rules are saved
$rmIn = Join-Path $pvDir 'stub-rm-in.json'; $rmRes = Join-Path $pvDir 'stub-rm-res.json'; $rmBk = Join-Path $pvDir 'stub-rm-bk.json'; Remove-Item $rmRes, $rmBk -Force -ErrorAction SilentlyContinue
@(@{ kind = 'Sensitivity label'; name = 'Parent'; identity = 'p1'; guid = 'p1' }, @{ kind = 'Sensitivity label'; name = 'Child'; identity = 'c1'; guid = 'c1'; parent = 'p1' }, @{ kind = 'Sensitivity label'; name = 'Published'; identity = 'pub1'; guid = 'pub1' }, @{ kind = 'DSPM for AI policy'; name = 'ai'; identity = 'ai1' }) | ConvertTo-Json | Set-Content $rmIn
$rmStub = @'
$global:rmOrder = @()
function Get-LabelPolicy { param($Identity, $ErrorAction) if (-not $Identity) { [pscustomobject]@{ Name = 'Other policy'; Labels = @('pub1') } } }
function Get-Label { param($Identity) [pscustomobject]@{ Name = $Identity } }
function Remove-Label { param($Identity, $Confirm) $global:rmOrder += $Identity }
function Get-DlpCompliancePolicy { param($Identity) [pscustomobject]@{ Name = $Identity } }
function Get-DlpComplianceRule { param($Policy, $ErrorAction) [pscustomobject]@{ Name = 'ai-rule' } }
function Remove-DlpCompliancePolicy { param($Identity, $Confirm) }
'@
$rmJob = New-AsoPurviewRemoveCommand -Tenant $pvT -InFile $rmIn -ResultFile $rmRes -BackupFile $rmBk -WhatIf $false; $rmErr = ''
try { & ([scriptblock]::Create($rmStub + "`n" + $rmJob.Body)) *> $null } catch { $rmErr = $_.Exception.Message }
$rr = @{}; if (Test-Path $rmRes) { foreach ($x in @(Get-Content $rmRes -Raw | ConvertFrom-Json)) { $rr[[string]$x.Name] = $x } }
$rmOk = -not $rmErr -and $rr['Published'].Outcome -eq 'Skipped' -and $rr['Published'].Detail -like '*Other policy*' -and $rr['Child'].Outcome -eq 'Deleted' -and (($global:rmOrder -join ',') -eq 'c1,p1') -and ((Get-Content $rmBk -Raw) -like '*ai-rule*')
Write-Host ("Purview delete safety: sources ok={0}, real date + mode={1}, locked retention read-only={2}, read errors reported={3}, removal (published skipped, child first, AI rules saved)={4} {5}" -f $srcOk, $dateOk, $lockOk, $errOk, $rmOk, $rmErr)
if (-not ($srcOk -and $dateOk -and $lockOk -and $errOk -and $rmOk)) { Write-Host '  Purview delete safety check FAILED' -ForegroundColor Red; $fail++ }
# ---- configuration documentation: Word file is valid XML with an Azure section and percentage-width tables (no cut-off on the right) ----
$docR = Export-AsoConfigDocument -Tenant $azDemo
Add-Type -AssemblyName System.IO.Compression.FileSystem
$dz = [IO.Compression.ZipFile]::OpenRead($docR.Docx); $de = $dz.GetEntry('word/document.xml'); $dsr = New-Object IO.StreamReader($de.Open()); $dx = $dsr.ReadToEnd(); $dsr.Close(); $dz.Dispose()
$dxOk = $true; try { [xml]$null = $dx } catch { $dxOk = $false }
Write-Host ("Documentation: xml valid={0}, Azure section={1}, Defender section={2}, pct widths={3}, Exchange / MDO={4}, Purview={5}, indicators={6}" -f $dxOk, ($dx -match '>Azure<'), ($dx -match 'Microsoft Defender for Cloud'), ($dx -match 'w:type="pct"'), ($dx -match 'Exchange Online and Defender for Office 365'), ($dx -match '>Microsoft Purview<'), ($dx -match 'Defender for Endpoint custom indicators|>Exchange Online'))
if (-not $dxOk -or $dx -notmatch '>Azure<' -or $dx -notmatch 'w:type="pct"' -or $dx -notmatch 'Exchange Online and Defender for Office 365' -or $dx -notmatch '>Microsoft Purview<') { Write-Host '  documentation check FAILED' -ForegroundColor Red; $fail++ }
# Template parts, fixed date, updating contents and long file contents formatting.
$docXml = '<?xml version="1.0"?>' + ('x' * 1800)
$docRows = @(ConvertTo-AsoDocFlatRows ([pscustomobject]@{ fileContents = $docXml }))
$docModel = @{ Title = 'Template & test'; Blocks = @(@{ t = 'table'; cols = @('Setting', 'Value'); rows = @(, @('Profile > File contents', $docXml)) }) }
$docTest = Join-Path $DataDir 'template-test.docx'
Save-AsoDocx $docModel $docTest
$dz = [IO.Compression.ZipFile]::OpenRead($docTest)
try {
    $readPart = { param($name) $entry = $dz.GetEntry($name); if (-not $entry) { return '' }; $r = [IO.StreamReader]::new($entry.Open()); try { $r.ReadToEnd() } finally { $r.Dispose() } }
    $bodyXml = & $readPart 'word/document.xml'; $typesXml = & $readPart '[Content_Types].xml'; $settingsXml = & $readPart 'word/settings.xml'
    $templateOk = $dz.GetEntry('word/theme/theme1.xml') -and $dz.GetEntry('word/header1.xml') -and $dz.GetEntry('word/footer1.xml') -and $bodyXml.Contains('Template &amp; test') -and $bodyXml.Contains('TOC \h') -and $settingsXml.Contains('updateFields') -and $bodyXml.Contains('tblHeader') -and $bodyXml.Contains('Consolas') -and $bodyXml.Contains('w:val="17"') -and $bodyXml.Contains(('x' * 1800)) -and $bodyXml.Contains('w:w="1500"') -and $bodyXml.Contains('w:w="3500"') -and $bodyXml -notmatch 'w:instr="DATE\b' -and $typesXml.Contains('wordprocessingml.document.main+xml') -and $docRows[0][1] -eq $docXml
} finally { $dz.Dispose() }
Write-Host "Documentation template and XML formatting: $([bool]$templateOk)"
if (-not $templateOk) { Write-Host '  documentation template check FAILED' -ForegroundColor Red; $fail++ }
$brandModel = @{ Title = 'Brand test'; Blocks = @(@{ t = 'h1'; x = 'Test' }) }
$brandInput = @{ name = 'Example & Co'; accent = '#123456'; footer = 'Contact & support'; logo = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $root 'assets/also-logo.png'))); template = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $root 'assets/also-documentation.dotx'))) }
Set-AsoDocBranding $brandInput
$brandPath = Join-Path $DataDir 'brand-test.docx'; Save-AsoDocx $brandModel $brandPath
$dz = [IO.Compression.ZipFile]::OpenRead($brandPath)
try {
    $readPart = { param($name) $r = [IO.StreamReader]::new($dz.GetEntry($name).Open()); try { $r.ReadToEnd() } finally { $r.Dispose() } }
    $brandBody = & $readPart 'word/document.xml'; $brandStyle = & $readPart 'word/styles.xml'; $brandFooter = & $readPart 'word/footer1.xml'; $brandFonts = & $readPart 'word/fontTable.xml'; $brandTheme = & $readPart 'word/theme/theme1.xml'
    $logoStream = $dz.GetEntry('word/media/image1.png').Open(); $logoBytes = [IO.MemoryStream]::new()
    try { $logoStream.CopyTo($logoBytes); $logoMatches = [Convert]::ToBase64String($logoBytes.ToArray()) -eq $brandInput.logo } finally { $logoStream.Dispose(); $logoBytes.Dispose() }
    $brandOk = $brandBody.Contains('Example &amp; Co') -and $brandStyle.Contains('123456') -and $brandTheme.Contains('123456') -and $brandFooter.Contains('Contact &amp; support') -and $brandFonts.Contains('Arial') -and $logoMatches
} finally { $dz.Dispose() }
$brandHtml = ConvertTo-AsoDocHtml $brandModel
$brandOk = $brandOk -and $brandHtml.Contains('#123456') -and $brandHtml.Contains('Example &amp; Co') -and $brandHtml.Contains('Contact &amp; support')
$extraTemplate = Join-Path $DataDir 'extra-image.dotx'
Copy-Item (Join-Path $root 'assets/also-documentation.dotx') $extraTemplate
$tz = [IO.Compression.ZipFile]::Open($extraTemplate, [IO.Compression.ZipArchiveMode]::Update)
try {
    $readTemplatePart = { param($name) $r = [IO.StreamReader]::new($tz.GetEntry($name).Open()); try { $r.ReadToEnd() } finally { $r.Dispose() } }
    $writeTemplatePart = { param($name, $value) $old = $tz.GetEntry($name); if ($old) { $old.Delete() }; $w = [IO.StreamWriter]::new($tz.CreateEntry($name).Open()); try { $w.Write($value) } finally { $w.Dispose() } }
    [xml]$extraDoc = & $readTemplatePart 'word/document.xml'
    $n = [Xml.XmlNamespaceManager]::new($extraDoc.NameTable); $n.AddNamespace('w', 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'); $n.AddNamespace('wp', 'http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing'); $n.AddNamespace('a', 'http://schemas.openxmlformats.org/drawingml/2006/main')
    $extraParagraph = $extraDoc.SelectSingleNode('(//wp:inline)[1]/ancestor::w:p[1]', $n).CloneNode($true)
    [void]$extraParagraph.SelectSingleNode('.//a:blip', $n).SetAttribute('embed', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships', 'rIdAdditionalImage')
    $extraExtent = $extraParagraph.SelectSingleNode('.//wp:extent', $n); $extraExtent.SetAttribute('cx', '1234567'); $extraExtent.SetAttribute('cy', '7654321')
    $body = $extraDoc.SelectSingleNode('/w:document/w:body', $n); [void]$body.InsertBefore($extraParagraph, $body.SelectSingleNode('./w:sectPr', $n))
    & $writeTemplatePart 'word/document.xml' $extraDoc.OuterXml
    [xml]$extraRels = & $readTemplatePart 'word/_rels/document.xml.rels'
    $newRel = $extraRels.CreateElement('Relationship', $extraRels.DocumentElement.NamespaceURI); $newRel.SetAttribute('Id', 'rIdAdditionalImage'); $newRel.SetAttribute('Type', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/image'); $newRel.SetAttribute('Target', 'media/other.png'); [void]$extraRels.DocumentElement.AppendChild($newRel)
    & $writeTemplatePart 'word/_rels/document.xml.rels' $extraRels.OuterXml
    $sourceLogo = $tz.GetEntry('word/media/image1.png').Open(); $extraLogo = $tz.CreateEntry('word/media/other.png').Open()
    try { $sourceLogo.CopyTo($extraLogo) } finally { $sourceLogo.Dispose(); $extraLogo.Dispose() }
} finally { $tz.Dispose() }
$brandInput.template = [Convert]::ToBase64String([IO.File]::ReadAllBytes($extraTemplate)); Set-AsoDocBranding $brandInput
Save-AsoDocx $brandModel $brandPath
$dz = [IO.Compression.ZipFile]::OpenRead($brandPath)
try {
    $r = [IO.StreamReader]::new($dz.GetEntry('word/document.xml').Open()); try { [xml]$extraResult = $r.ReadToEnd() } finally { $r.Dispose() }
    $extraResultExtent = $extraResult.SelectSingleNode('//*[local-name()="blip" and @*[local-name()="embed"]="rIdAdditionalImage"]/ancestor::*[local-name()="inline"]/*[local-name()="extent"]')
    $brandOk = $brandOk -and $extraResultExtent.cx -eq '1234567' -and $extraResultExtent.cy -eq '7654321'
} finally { $dz.Dispose() }
$badTemplate = Join-Path $DataDir 'bad-settings.dotx'; Copy-Item (Join-Path $root 'assets/also-documentation.dotx') $badTemplate
$tz = [IO.Compression.ZipFile]::Open($badTemplate, [IO.Compression.ZipArchiveMode]::Update)
try { $tz.GetEntry('word/settings.xml').Delete(); $w = [IO.StreamWriter]::new($tz.CreateEntry('word/settings.xml').Open()); try { $w.Write('<broken') } finally { $w.Dispose() } } finally { $tz.Dispose() }
$badTemplateBytes = [IO.File]::ReadAllBytes($badTemplate); $badSettingsRejected = $false
try { Test-AsoDocTemplate $badTemplateBytes } catch { $badSettingsRejected = $true }
Set-AsoLocalSetting 'documentationBranding' @{ name = 'Fallback'; accent = 'FF7731'; footer = 'ALSO  |  MICROSOFT SECURITY'; template = [Convert]::ToBase64String($badTemplateBytes) }
Save-AsoDocx $brandModel $brandPath
$dz = [IO.Compression.ZipFile]::OpenRead($brandPath)
try { $r = [IO.StreamReader]::new($dz.GetEntry('word/settings.xml').Open()); try { [xml]$fallbackSettings = $r.ReadToEnd() } finally { $r.Dispose() }; $brandOk = $brandOk -and $badSettingsRejected -and [bool]$fallbackSettings.DocumentElement } finally { $dz.Dispose() }
$invalidTemplateRejected = $false
try { Set-AsoDocBranding @{ name = 'Example'; accent = '123456'; footer = 'Contact'; template = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('not a template')) } } catch { $invalidTemplateRejected = $true }
$invalidLogoRejected = $false
try { Set-AsoDocBranding @{ name = 'Example'; accent = '123456'; footer = 'Contact'; logo = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('not a PNG')) } } catch { $invalidLogoRejected = $true }
$brandOk = $brandOk -and $invalidTemplateRejected -and $invalidLogoRejected -and (Get-AsoDocBranding).name -eq 'Fallback'
Set-AsoLocalSetting 'documentationBranding' @{ name = 'Fallback'; accent = '123456'; footer = 'Contact'; template = 'broken' }
Save-AsoDocx $brandModel $brandPath
$dz = [IO.Compression.ZipFile]::OpenRead($brandPath)
try { $brandOk = $brandOk -and [bool]$dz.GetEntry('word/theme/theme1.xml') } finally { $dz.Dispose() }
$protectedPath = Join-Path $DataDir 'protected-output.docx'; [IO.File]::WriteAllText($protectedPath, 'existing output')
Set-AsoLocalSetting 'documentationBranding' @{ name = 'Fallback'; accent = '123456'; footer = 'Contact'; logo = 'broken' }
$exportFailed = $false
try { Save-AsoDocx $brandModel $protectedPath } catch { $exportFailed = $true }
$brandOk = $brandOk -and $exportFailed -and [IO.File]::ReadAllText($protectedPath) -eq 'existing output' -and -not @(Get-ChildItem -LiteralPath $DataDir -Filter 'protected-output.docx.*.stage').Count
Set-AsoDocBranding @{ reset = $true }
$brandOk = $brandOk -and (Get-AsoDocBranding).name -eq 'ALSO' -and -not (Get-AsoDocBranding).template -and -not (Get-AsoDocBranding).logo
$defaultPath = Join-Path $DataDir 'default-brand-test.docx'; Save-AsoDocx $brandModel $defaultPath
$defaultZip = [IO.Compression.ZipFile]::OpenRead($defaultPath); $templateZip = [IO.Compression.ZipFile]::OpenRead((Join-Path $root 'assets/also-documentation.dotx'))
try {
    $partBytes = { param($zip, $name) $stream = $zip.GetEntry($name).Open(); $buffer = [IO.MemoryStream]::new(); try { $stream.CopyTo($buffer); [Convert]::ToBase64String($buffer.ToArray()) } finally { $stream.Dispose(); $buffer.Dispose() } }
    $defaultLogo = & $partBytes $defaultZip 'word/media/image1.png'; $templateLogo = & $partBytes $templateZip 'word/media/image1.png'
    foreach ($part in 'word/styles.xml', 'word/theme/theme1.xml', 'word/header1.xml') { $brandOk = $brandOk -and (& $partBytes $defaultZip $part) -eq (& $partBytes $templateZip $part) }
    $r = [IO.StreamReader]::new($defaultZip.GetEntry('word/document.xml').Open()); try { [xml]$defaultDoc = $r.ReadToEnd() } finally { $r.Dispose() }
    $r = [IO.StreamReader]::new($templateZip.GetEntry('word/document.xml').Open()); try { [xml]$templateDoc = $r.ReadToEnd() } finally { $r.Dispose() }
    $defaultExtent = $defaultDoc.SelectSingleNode('//*[local-name()="inline"]/*[local-name()="extent"]'); $templateExtent = $templateDoc.SelectSingleNode('//*[local-name()="inline"]/*[local-name()="extent"]')
    $coverColors = { param($doc) $n = [Xml.XmlNamespaceManager]::new($doc.NameTable); $n.AddNamespace('w', 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'); @($doc.SelectNodes('/w:document/w:body/w:p[position() <= 7]//@w:fill | /w:document/w:body/w:p[position() <= 7]//@w:color | /w:document/w:body/w:p[position() <= 7]//w:color/@w:val', $n) | ForEach-Object { $_.Value }) -join ',' }
    $brandOk = $brandOk -and $defaultLogo -eq $templateLogo -and $defaultExtent.cx -eq $templateExtent.cx -and $defaultExtent.cy -eq $templateExtent.cy -and (& $coverColors $defaultDoc) -eq (& $coverColors $templateDoc) -and (Get-AsoDocLogoUri) -eq ('data:image/png;base64,' + $templateLogo) -and $defaultDoc.OuterXml.Contains('Policies, profiles and configuration') -and -not $defaultDoc.OuterXml.Contains('ALSO | Policies')
} finally { $defaultZip.Dispose(); $templateZip.Dispose() }
Write-Host "Documentation branding, validation, fallback and reset: $([bool]$brandOk)"
if (-not $brandOk) { Write-Host '  documentation branding check FAILED' -ForegroundColor Red; $fail++ }
# ---- documentation: ids that are still GUIDs get replaced by names (groups, apps, filters ...), ID columns are left alone ----
$gL = @{ Dir = @{ '11111111-2222-3333-4444-555555555555' = 'Finance group' }; Roles = @{}; Locs = @{}; Apps = @{ '66666666-7777-8888-9999-000000000000' = 'Contoso App' }; Filters = @{ 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' = 'Win11 filter' }; Defs = @{}; DefFetched = 0 }
$gB = @(@{ t = 'kv'; rows = @(, @('Assigned to', 'Group: 11111111-2222-3333-4444-555555555555 (filter include: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee)')) }, @{ t = 'table'; cols = @('Setting', 'Value'); rows = @(, @('App', '66666666-7777-8888-9999-000000000000')) }, @{ t = 'table'; cols = @('Subscription', 'Subscription ID'); rows = @(, @('Prod', '11111111-2222-3333-4444-555555555555')) })
Resolve-AsoDocBlocks $azDemo $gL $gB
$gOk = ($gB[0].rows[0][1] -like '*Finance group*') -and ($gB[0].rows[0][1] -like '*Win11 filter*') -and ($gB[1].rows[0][1] -eq 'Contoso App') -and ($gB[2].rows[0][1] -like '1111*')
Write-Host ("Documentation names: resolved={0}" -f $gOk)
if (-not $gOk) { Write-Host '  documentation name resolution FAILED' -ForegroundColor Red; $fail++ }
# ---- every dashboard box is clickable: a tile without its own detail list falls back to the findings of its category (report: generic tile click) ----
$apiTxt = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw; $drillIds = @([regex]::Matches($apiTxt, '(?m)^\s+(\w+)\s+= @\{ Title = ') | ForEach-Object { $_.Groups[1].Value })
$noDrill = @((Get-AsoCategoryConfig).tiles | Where-Object { $_.drill -and $_.drill -notin $drillIds -and $_.drill -notin 'customers', 'alerts', 'reauth' -and $_.drill -notlike 'f:*' -and $_.drill -notlike 'cat:*' })
$htmlTxt = Get-AsoHtmlThemeJs; $appJs = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
Write-Host ("Clickable boxes: tiles with an unknown detail id (use the category fallback)={0}; report click handler={1}; app fallback={2}" -f $noDrill.Count, ($htmlTxt -match 'asoDrill'), ($appJs -match "action.indexOf\('cat:'\)"))
if ($htmlTxt -notmatch 'asoDrill' -or $appJs -notmatch "action.indexOf\('cat:'\)") { Write-Host '  clickable boxes check FAILED' -ForegroundColor Red; $fail++ }
# ---- every PowerShell file must parse (the server files are not dot-sourced by these tests) ----
$parseBad = 0; foreach ($pf in (Get-ChildItem (Join-Path $root 'src') -Recurse -Filter *.ps1) + (Get-Item (Join-Path $root 'Start-ALSecuro.ps1'))) { $pe = $null; [void][Management.Automation.Language.Parser]::ParseFile($pf.FullName, [ref]$null, [ref]$pe); if ($pe -and $pe.Count) { $parseBad++; Write-Host ("  PARSE ERROR {0}:{1} {2}" -f $pf.Name, $pe[0].Extent.StartLineNumber, $pe[0].Message) -ForegroundColor Red; $fail++ } }
Write-Host "Parse check: $parseBad file(s) with errors"
# ---- categories (Microsoft 365 / Azure) and the new Devices content ----
$catCfg = Get-AsoCategoryConfig; $subIds = @{}; foreach ($c in $catCfg.categories) { foreach ($sb in $c.subs) { $subIds["$($c.id)|$($sb.id)"] = $true } }
$badRules = @(@($catCfg.areaRules) + @($catCfg.tableRules) | Where-Object { -not $subIds["$($_.cat)|$($_.sub)"] }).Count
$badTiles = @($catCfg.tiles | Where-Object { $_.sub -ne '*' -and $_.cat -ne 'Overview' -and -not $subIds["$($_.cat)|$($_.sub)"] }).Count
$ids = @(Get-AsoAssessmentCatalog | ForEach-Object { $_.Id }); $noCat = @($ids | Where-Object { -not $catCfg.resultDefaults.$_ }).Count
$devR = Get-AsoResult (Get-AsoCustomers)[0].TenantId 'Devices'; $devTables = @($devR.Tables | ForEach-Object { $_.Id })
$azSub = (Get-AsoCategory 'AzureBaseline' 'Key Vault').Sub; $rolesAz = (Get-AsoCategory 'Roles' -Table 'azure').Cat
Write-Host ("Categories: {0} tiles, bad rules={1}, bad tiles={2}, results without category={3}; Devices tables: {4}; Key Vault -> {5}; Roles azure table -> {6}" -f @($catCfg.tiles).Count, $badRules, $badTiles, $noCat, ($devTables -join ','), $azSub, $rolesAz)
if ($badRules -or $badTiles -or $noCat -or ($devTables -notcontains 'intune') -or ($devTables -contains 'encbyos') -or ($devTables -contains 'notupdated') -or $azSub -ne 'Storage & Data' -or $rolesAz -ne 'Azure') { Write-Host '  category map check failed' -ForegroundColor Red; $fail++ }
# ---- custom Azure script findings must land in their sub-categories (areas/controls of the script, not the native check) ----
$azCount = @{}; foreach ($dc in (Get-AsoCustomers)) { $azr = Get-AsoResult $dc.TenantId 'AzureBaseline'; if (-not $azr) { continue }; $azf = @($azr.Tables | Where-Object { $_.Id -eq 'findings' })[0]; foreach ($ar in @($azf.Rows | Where-Object { $_.Status -eq 'NonCompliant' })) { $k = (Get-AsoCategory 'AzureBaseline' -Area ([string]$ar.Area) -Control ([string]$ar.ControlId)).Sub; $azCount[$k] = 1 + [int]$azCount[$k] } }
$azMapped = @('Identity & Access', 'Compute', 'Network', 'Storage & Data', 'Governance & Compliance', 'Defender for Cloud' | Where-Object { $azCount[$_] }).Count
$azCtl = (Get-AsoCategory 'AzureBaseline' -Area 'Resilience & Recovery' -Control 'RES-04').Sub; $azArea = (Get-AsoCategory 'AzureBaseline' -Area 'Infrastructure & Networking' -Control 'NET-01').Sub
Write-Host ("Azure sub-categories (demo): {0}; RES-04 -> {1}; NET-01 -> {2}" -f (($azCount.Keys | Sort-Object | ForEach-Object { "$_=$($azCount[$_])" }) -join ', '), $azCtl, $azArea)
if ($azMapped -lt 2 -or $azCtl -ne 'Compute' -or $azArea -ne 'Network') { Write-Host '  Azure sub-category mapping FAILED' -ForegroundColor Red; $fail++ }
# ---- Purview over Microsoft's admin API (CIPP way, direct + GDAP) and Azure through GDAP ----
$rt = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; DisplayName = 'GDAP Co'; Source = 'GDAP'; Via = 'aaaaaaaa-2222-3333-4444-555555555555'; SignedInAs = 'admin@partner.com'; DefaultDomain = ''; InitialDomain = 'gdapco.onmicrosoft.com' }
[void](Set-AsoCustomer -TenantId $rt.TenantId -DisplayName $rt.DisplayName -Source GDAP -Via $rt.Via -SignedInAs $rt.SignedInAs -InitialDomain $rt.InitialDomain)
$script:AsoCcHost[$rt.TenantId] = 'eur03b.ps.compliance.protection.outlook.com'
$ccCalls = New-Object System.Collections.Generic.List[object]
function Get-AsoIppsToken($Tenant, $Resource = 'ipps') { @{ AccessToken = "tok-$Resource"; Expires = (Get-Date).AddHours(1) } }
function Invoke-RestMethod { param($Method, $Uri, $Headers, $Body, $ContentType, $TimeoutSec, $ErrorAction)
    $j = [Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json; $n = $j.CmdletInput.CmdletName; $ccCalls.Add([pscustomobject]@{ Uri = $Uri; Anchor = $Headers['X-AnchorMailbox']; Cmd = $n; P = $j.CmdletInput.Parameters })
    if ($n -eq 'Get-AdminAuditLogConfig') { return [pscustomobject]@{ value = @([pscustomobject]@{ UnifiedAuditLogIngestionEnabled = $false }) } }
    if ($n -eq 'Get-DlpSensitiveInformationType') { if ($Uri -notlike '*page2*') { return [pscustomobject]@{ value = @([pscustomobject]@{ Name = 'Credit Card Number' }); '@odata.nextLink' = "$Uri`?page2" } }; return [pscustomobject]@{ value = @([pscustomobject]@{ Name = 'Sweden National ID' }) } }
    if ($n -like 'Get-*' -and $j.CmdletInput.Parameters.Identity) { throw '{"error":{"details":[{"message":"The object could not be found."}]}}' }
    [pscustomobject]@{ value = @([pscustomobject]@{ Name = 'ok' }) } }
$ccLog = Join-Path $DataDir 'cc.log'; Set-Content -LiteralPath $ccLog -Value ''
$dc = New-AsoPurviewNativeDeployCommand -Tenant $rt -Options @{} -WhatIf $false; Invoke-AsoPurviewRestBody -Tenant $rt -Body $dc.Body -Log $ccLog
$ccTxt = Get-Content -LiteralPath $ccLog -Raw
$audit = @($ccCalls | Where-Object Cmd -eq 'Set-AdminAuditLogConfig')[0]; $lbl = @($ccCalls | Where-Object Cmd -eq 'New-Label')[0]
$okAudit = $audit -and $audit.Uri -like 'https://outlook.office365.com/adminapi/beta/11111111-*/InvokeCommand' -and $audit.Anchor -like 'APP:SystemMailbox{8cc370d3-*}@11111111-*'
$okCc = $lbl -and $lbl.Uri -like 'https://eur03b.ps.compliance.protection.outlook.com/*' -and $lbl.Anchor -eq 'UPN:SystemMailbox{bb558c35-97f1-4cb9-8ff7-d53741dc928c}@gdapco.onmicrosoft.com'
$okPage = @($ccCalls | Where-Object { $_.Cmd -eq 'Get-DlpSensitiveInformationType' }).Count -eq 2
$okDone = $ccTxt -match '##DONE##' -and $ccTxt -match 'Done in \d+ s: 8 created' -and $ccTxt -notmatch 'Failed ' -and ([regex]::Matches($ccTxt, '##ROW##')).Count -eq 9 -and $ccTxt -match '"Area":"Prerequisite","Name":"Sensitivity labels in SharePoint and OneDrive","Outcome":"Manual"' -and @($ccCalls | Where-Object { $_.Cmd -like 'Get-*' -and $_.P.Identity -and $_.Cmd -ne 'Get-Label' }).Count -eq 0 -and @($ccCalls | Where-Object Cmd -eq 'Get-Label').Count -eq 2
Remove-Item Function:\Invoke-RestMethod, Function:\Get-AsoIppsToken -ErrorAction SilentlyContinue
$whOk = (Get-Command Write-Host).CommandType -eq 'Cmdlet'
$px = @{}; $ccCalls.Clear(); function Invoke-AsoComplianceCmd { param($Tenant, $Cmdlet, $Params) $ccCalls.Add($Params) }; $script:AsoCcTenant = $rt
Invoke-AsoCcProxy 'Remove-RetentionCompliancePolicy' @('-Identity', 'abc', '-ForceDeletion', '-Confirm:', $false, '-ErrorAction', 'Stop'); $pp = $ccCalls[0]
$okProxy = $pp.Identity -eq 'abc' -and $pp.ForceDeletion -eq $true -and -not $pp.ContainsKey('Confirm') -and -not $pp.ContainsKey('ErrorAction')
Remove-Item Function:\Invoke-AsoComplianceCmd -ErrorAction SilentlyContinue; . (Join-Path $root 'src/Integrations/PurviewRest.ps1')
Write-Host "Purview admin API: audit log via Exchange anchor=$okAudit, compliance host+anchor=$okCc, paging=$okPage, deploy ok=$okDone, proxy args=$okProxy, Write-Host restored=$whOk"
if (-not ($okAudit -and $okCc -and $okPage -and $okDone -and $okProxy -and $whOk)) { Write-Host $ccTxt; Write-Host ('rows={0}; calls: {1}' -f ([regex]::Matches($ccTxt, '##ROW##')).Count, (($ccCalls | ForEach-Object { "$($_.Cmd)$(if ($_.P -and $_.P.Identity) { '(' + $_.P.Identity + ')' })" }) -join ', ')); $fail++ }
# Azure: GDAP customer - CSP / role subscriptions in the customer tenant are found; none -> partner-role hint (Azure Lighthouse is not used)
(Get-AsoAuthState).Sessions["Arm|$($rt.Via)"] = @{ RefreshToken = 'x' }
function Invoke-AsoArm { param($Tenant, $Path, $ApiVersion) @([pscustomobject]@{ subscriptionId = 'sub-csp-1'; tenantId = '11111111-2222-3333-4444-555555555555'; state = 'Enabled' }) }
$pc = Invoke-AsoAzurePrecheck -Tenant (Get-AsoCustomer $rt.TenantId) -Force -NoPrompt; $cz = Get-AsoCustomer $rt.TenantId
$okLh = $pc.Count -eq 1 -and $cz.AzureAccess -eq 'CSP' -and $cz.AzureStatus -eq 'Connected' -and $cz.AzureMessage -notmatch 'Lighthouse'
function Invoke-AsoArm { param($Tenant, $Path, $ApiVersion) @() }
$pc2 = Invoke-AsoAzurePrecheck -Tenant (Get-AsoCustomer $rt.TenantId) -Force -NoPrompt; $cz2 = Get-AsoCustomer $rt.TenantId
$okNone = $pc2.Count -eq 0 -and $cz2.AzureStatus -eq 'NoSubscriptions' -and $cz2.AzureMessage -match 'partner' -and $cz2.AzureMessage -notmatch 'Lighthouse'
Remove-Item Function:\Invoke-AsoArm -ErrorAction SilentlyContinue; . (Join-Path $root 'src/Core/Graph.ps1'); . (Join-Path $root 'src/Core/Auth.ps1')
$noLh = -not @(Get-ChildItem (Join-Path $root 'src'), (Join-Path $root 'config') -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.js', '.json', '.html' } | Select-String -Pattern 'Lighthouse' | Where-Object { $_.Line -notmatch 'Lighthouse is not used' }).Count
Write-Host "Azure via GDAP: CSP subscription found=$okLh, none -> partner hint=$okNone, no Lighthouse path left=$noLh"
if (-not ($okLh -and $okNone -and $noLh)) { $fail++ }
Remove-AsoCustomer -TenantId $rt.TenantId -DeleteData
# ---- removing customers: a late background update must not bring a removed customer back; sessions + data go too ----
$rmIds = @('aaaaaaaa-0000-4000-8000-00000000e001', 'aaaaaaaa-0000-4000-8000-00000000e002', 'aaaaaaaa-0000-4000-8000-00000000e003')
foreach ($i in $rmIds) { [void](Set-AsoCustomer -TenantId $i -DisplayName "Remove test $i" -Source Direct); Save-AsoJson -Object @{ x = 1 } -Path (Join-Path (Get-AsoTenantDir $i) 'probe.json') -Depth 2; (Get-AsoAuthState).Sessions["Graph|$i"] = @{ RefreshToken = 'x' }; (Get-AsoAuthState).NeedsReauth["Graph|$i"] = 'x' }
$rmBad = @(Remove-AsoCustomers -TenantIds $rmIds -DeleteData)
[void](Set-AsoCustomer -TenantId $rmIds[0] -AzureStatus 'Connected' -AzureMessage 'late Azure check'); [void](Set-AsoCustomer -TenantId $rmIds[1] -LicenseOverride 'E5')
$rmLate = New-AsoResult -Id 'Licensing' -Title 'late' -Tenant ([pscustomobject]@{ TenantId = $rmIds[2]; DisplayName = 'x' }); Save-AsoResult $rmLate
$rmLeft = @(Get-AsoCustomers | Where-Object { $_.TenantId -in $rmIds }).Count; $rmDirs = @($rmIds | Where-Object { Test-Path (Join-Path (Get-AsoSubDir 'tenants') $_) }).Count
$rmSess = @((Get-AsoAuthState).Sessions.Keys + (Get-AsoAuthState).NeedsReauth.Keys | Where-Object { $_ -match 'aaaaaaaa-0000' }).Count
Write-Host "Remove customers: left=$rmLeft data folders left=$rmDirs sessions left=$rmSess not deleted=$($rmBad.Count)"
# removing ALL customers: the list must stay empty (an empty list used to be written as an empty file, read as 'damaged', and the backup brought everyone back)
$rmKeep = @(Get-AsoCustomers); Save-AsoCustomers @(); $rmAll = @(Get-AsoCustomers).Count; $rmTxt = [IO.File]::ReadAllText((Get-AsoCustomerFile)).Trim(); Save-AsoCustomers $rmKeep
Write-Host "Remove all customers: after removing all=$rmAll (file '$rmTxt'), restored=$(@(Get-AsoCustomers).Count)"
if ($rmAll -ne 0 -or $rmTxt -ne '[]' -or @(Get-AsoCustomers).Count -ne $rmKeep.Count) { $rmLeft = 99 }
if ($rmLeft -or $rmDirs -or $rmSess -or $rmBad.Count) { Write-Host '  Remove customers FAILED' -ForegroundColor Red; $fail++ }
# ---- Clone & Backup coverage: every tenant-wide setting / policy type in the backup, restore matches by id, multi-call writes ----
Initialize-AsoDemo; $bkT = $tenants | Where-Object DisplayName -like 'Northwind*' | Select-Object -First 1; Set-AsoDemoTenant $bkT; $script:AsoCurrentTenantId = $bkT.TenantId
$bkTypes = @(Get-AsoSnapshotTypes 'Backup' | ForEach-Object Id); $gdTypes = @(Get-AsoSnapshotTypes 'Portable' | ForEach-Object Id)
$wantTypes = 'AuthMethodsPolicyRoot', 'AuthStrength', 'CrossTenantDefault', 'CrossTenantPartner', 'DirectorySetting', 'IntuneTenantSettings', 'EnrollmentWhfb', 'IntuneGroupPolicy', 'AssignmentFilter', 'RoleScopeTag', 'MacScript', 'PlatformScript', 'HealthScript', 'AutopilotProfile', 'NotificationTemplate', 'IntuneComplianceV2', 'AuthenticationContext', 'AppConfigManaged', 'FeatureUpdateProfile'
$missT = @($wantTypes | Where-Object { $_ -notin $bkTypes })
$typesOk = (-not $missT.Count) -and ('AppConfigManaged' -notin $gdTypes) -and ('UpdateRing' -notin $bkTypes) -and ('Group' -notin $bkTypes)
$bkDoc = Export-AsoTenantSnapshot -Tenant $bkT -Mode Backup
$bkRows = @(Test-AsoTenantAgainstSnapshot -Tenant $bkT -Snapshot $bkDoc)
$bkBad = @($bkRows | Where-Object { $_.State -ne 'InDesiredState' })
# a renamed Conditional Access policy is matched by its id (Drifted + 'renamed'), not reported as deleted
$caRes = @($bkDoc.resources | Where-Object { $_.type -eq 'ALSO.Tenant/ConditionalAccessPolicy' })[0]
if (-not $caRes) { Write-Host ("   backup has no CA policy; types: " + ((@($bkDoc.resources | Group-Object type | ForEach-Object { "$($_.Name)=$($_.Count)" })) -join ', ') + ' errors: ' + (@($bkDoc.errors) -join ' | ')) }
$ren = $caRes | ConvertTo-Json -Depth 40 | ConvertFrom-Json; $ren.key = 'Old name of the policy'; $ren.properties.displayName = 'Old name of the policy'
$renRow = @(Test-AsoTenantAgainstSnapshot -Tenant $bkT -Snapshot ([pscustomobject]@{ schema = $bkDoc.schema; mode = 'Backup'; name = 'b'; resources = @($ren); types = @('ConditionalAccessPolicy') }))[0]
$renOk = $renRow.State -eq 'Drifted' -and $renRow.Detail -match 'renamed' -and $renRow.CurrentId -eq $caRes.sourceId
# backup restore puts the CA state back; a golden never does
$st = $caRes | ConvertTo-Json -Depth 40 | ConvertFrom-Json; $st.properties.state = $(if ($st.properties.state -eq 'disabled') { 'enabled' } else { 'disabled' })
$stB = @(Test-AsoTenantAgainstSnapshot -Tenant $bkT -Snapshot ([pscustomobject]@{ schema = $bkDoc.schema; mode = 'Backup'; name = 'b'; resources = @($st); types = @('ConditionalAccessPolicy') }))[0].State
# snapshot shapes: portable scope tags reset, directory-setting GUID values left out, app lists kept
$dsP = ConvertTo-AsoSnapshotProps -Def (Get-AsoCloneType 'DirectorySetting') -Item ([pscustomobject]@{ id = 'x'; displayName = 'Group.Unified'; templateId = 't'; values = @([pscustomobject]@{ name = 'GroupCreationAllowedGroupId'; value = '11111111-2222-3333-4444-555555555555' }, [pscustomobject]@{ name = 'EnableGroupCreation'; value = 'false' }) }) -Mode Portable
$apP = ConvertTo-AsoSnapshotProps -Def (Get-AsoCloneType 'AppProtectionIos') -Item ([pscustomobject]@{ id = 'x'; displayName = 'iOS'; roleScopeTagIds = @('5'); apps = @([pscustomobject]@{ id = 'a'; mobileAppIdentifier = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.iosMobileAppIdentifier'; bundleId = 'com.microsoft.office.outlook' } }) }) -Mode Portable
$shapeOk = @($dsP.Props['values']).Count -eq 1 -and $dsP.Notes.Count -eq 1 -and @($apP.Props['roleScopeTagIds'])[0] -eq '0' -and @($apP.Props['targetApps']).Count -eq 1 -and -not $apP.Props.Contains('apps')
# writes that need a second call (stubbed Graph): app list, authentication-strength combinations, administrative template values
$global:GCalls = New-Object System.Collections.Generic.List[object]
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    $global:GCalls.Add([pscustomobject]@{ M = $Method; U = $Uri; B = $Body }); if ($Method -eq 'GET' -and $Uri -like '*definitionValues*') { return @([pscustomobject]@{ id = 'old1' }) }; $null }
Invoke-AsoCloneWrite -Tenant $bkT -Type (Get-AsoCloneType 'AppProtectionIos') -Method PATCH -Path '/deviceAppManagement/iosManagedAppProtections/p1' -Body ([ordered]@{ displayName = 'iOS'; targetApps = @(@{ mobileAppIdentifier = @{ bundleId = 'x' } }) })
Invoke-AsoCloneWrite -Tenant $bkT -Type (Get-AsoCloneType 'AuthStrength') -Method PATCH -Path '/policies/authenticationStrengthPolicies/s1' -Body ([ordered]@{ displayName = 'S'; allowedCombinations = @('fido2') })
Invoke-AsoCloneWrite -Tenant $bkT -Type (Get-AsoCloneType 'IntuneGroupPolicy') -Method PATCH -Path '/deviceManagement/groupPolicyConfigurations/g1' -Body ([ordered]@{ displayName = 'G'; description = ''; definitionValues = @([pscustomobject]@{ definitionId = 'd1'; enabled = $true; presentationValues = @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupPolicyPresentationValueText'; presentationId = 'p1'; value = 'abc' }) }) })
$gc = $global:GCalls.ToArray()
$appOk = ($gc | Where-Object { $_.M -eq 'PATCH' -and $_.U -like '*iosManagedAppProtections/p1' -and -not $_.B.Contains('targetApps') }) -and ($gc | Where-Object { $_.M -eq 'POST' -and $_.U -like '*p1/targetApps' })
$asOk = ($gc | Where-Object { $_.M -eq 'PATCH' -and $_.U -like '*s1' -and -not $_.B.Contains('allowedCombinations') }) -and ($gc | Where-Object { $_.U -like '*s1/updateAllowedCombinations' })
$gpCall = @($gc | Where-Object { $_.U -like '*g1/updateDefinitionValues' })[0]
$gpOk = $gpCall -and @($gpCall.B.deletedIds)[0] -eq 'old1' -and ([string]@($gpCall.B.added)[0]['definition@odata.bind'] -like "*groupPolicyDefinitions('d1')") -and ([string]@(@($gpCall.B.added)[0].presentationValues)[0]['presentation@odata.bind'] -like "*presentations('p1')")
Remove-Item Function:\Invoke-AsoGraph -ErrorAction SilentlyContinue; . (Join-Path $root 'src/Core/Graph.ps1')
Write-Host ("Clone & Backup: types in backup={0} (missing: {1}), golden excludes app-config-devices={2}; demo backup {3} resources, {4} read errors, not in desired state after backup={5}; renamed matched by id={6}; CA state restored by backup={7}; shapes={8}; app list={9}, auth strength={10}, admin template={11}" -f $bkTypes.Count, ($missT -join ','), ('AppConfigManaged' -notin $gdTypes), @($bkDoc.resources).Count, @($bkDoc.errors).Count, $bkBad.Count, $renOk, ($stB -eq 'Drifted'), $shapeOk, [bool]$appOk, [bool]$asOk, [bool]$gpOk)
if ($bkBad.Count) { $bkBad | Select-Object -First 5 | ForEach-Object { Write-Host "   $($_.Type) $($_.Name) $($_.State) $($_.Detail)" } }
if (@($bkDoc.errors).Count) { @($bkDoc.errors) | Select-Object -First 5 | ForEach-Object { Write-Host "   read error: $_" } }
if (-not ($typesOk -and -not @($bkDoc.errors).Count -and -not $bkBad.Count -and $renOk -and $stB -eq 'Drifted' -and $shapeOk -and $appOk -and $asOk -and $gpOk)) { Write-Host '  Clone & Backup coverage check FAILED' -ForegroundColor Red; $fail++ }
# ---- Exchange Online / Defender for Office 365 in Clone & Backup (demo Exchange): golden from one tenant, applied to another, undone ----
Initialize-AsoDemo; $exSrc = $tenants | Where-Object DisplayName -like 'Northwind*' | Select-Object -First 1; $exDst = $tenants | Where-Object DisplayName -like 'Contoso*' | Select-Object -First 1
Set-AsoDemoTenant $exSrc; $script:AsoCurrentTenantId = $exSrc.TenantId
$exIds = @(Get-AsoAllCloneTypes | Where-Object { $_.Id -like 'Exo*' } | ForEach-Object Id)
$exDoc = Export-AsoTenantSnapshot -Tenant $exSrc -Types $exIds -Mode Portable
$exRule = @($exDoc.resources | Where-Object { $_.key -eq 'ALSO anti-spam' })[0].properties.rule
Set-AsoDemoTenant $exDst; $script:AsoCurrentTenantId = $exDst.TenantId
$exRows = @(Test-AsoTenantAgainstSnapshot -Tenant $exDst -Snapshot $exDoc); $script:AsoDemoWrites = @()
$exRes = @(Invoke-AsoCloneApply -Tenant $exDst -Rows @($exRows | Where-Object { $_.State -in 'Missing', 'Drifted' }) -Snapshot $exDoc)
$exW = @($script:AsoDemoWrites)
$exAfter = @(Test-AsoTenantAgainstSnapshot -Tenant $exDst -Snapshot $exDoc | Where-Object { $_.State -in 'Missing', 'Drifted' })
$script:AsoDemoWrites = @(); $exUndo = @(Undo-AsoCloneApply -Tenant $exDst -RestorePointFile (@($exRes)[0].RestorePoint)); $exUw = @($script:AsoDemoWrites)
$exOk = (@($exDoc.resources).Count -ge 12) -and -not @($exDoc.errors).Count -and -not @($exDoc.resources | Where-Object { $_.type -eq 'ALSO.Tenant/ExoDkim' }).Count -and (@($exRule.RecipientDomainIs)[0] -eq '@default') -and
    ($exW -contains 'New-HostedContentFilterRule ALSO anti-spam') -and -not @($exW | Where-Object { $_ -like 'New-HostedContentFilterPolicy Default*' }).Count -and -not $exAfter.Count -and
    (@($exRows | Where-Object { $_.Type -eq 'ExoSafeLinksPolicy' })[0].State -eq 'Unsupported') -and ($exUw -contains 'Remove-HostedContentFilterRule ALSO anti-spam') -and ($exUw -contains 'Remove-HostedContentFilterPolicy ALSO anti-spam') -and -not @($exUndo | Where-Object Outcome -eq 'Failed').Count -and
    (@(Get-AsoWriteScopesFor @('ExoAntiSpamPolicy')).Count -eq 0)
Write-Host ("Exchange / Defender for Office 365 clone: {0} resources, domain token={1}, created with rule={2}, default never created={3}, in desired state after apply={4}, no MDO licence -> Unsupported={5}, undo removes rule + policy={6}, no Graph write scopes={7}" -f @($exDoc.resources).Count, @($exRule.RecipientDomainIs)[0], ($exW -contains 'New-HostedContentFilterRule ALSO anti-spam'), (-not @($exW | Where-Object { $_ -like 'New-HostedContentFilterPolicy Default*' }).Count), (-not $exAfter.Count), (@($exRows | Where-Object { $_.Type -eq 'ExoSafeLinksPolicy' })[0].State), ($exUw -contains 'Remove-HostedContentFilterPolicy ALSO anti-spam'), (@(Get-AsoWriteScopesFor @('ExoAntiSpamPolicy')).Count -eq 0))
if (-not $exOk) { $exAfter | ForEach-Object { Write-Host "   still: $($_.State) $($_.Type) $($_.Name) $($_.Detail)" }; Write-Host '  Exchange clone check FAILED' -ForegroundColor Red; $fail++ }
# ---- Clone & Backup fixes: group targets of authentication methods, authentication context ids, admin consent reviewers, undo of deleted / still-used items, Exchange create / rule names ----
$g1 = '11111111-2222-3333-4444-555555555555'
$amB = ConvertTo-AsoSnapshotProps -Def (Get-AsoCloneType 'AuthMethodConfig') -Item ([pscustomobject]@{ id = 'Fido2'; state = 'enabled'; includeTargets = @([pscustomobject]@{ targetType = 'group'; id = $g1 }) }) -Mode Backup
$amR = ConvertTo-AsoSnapshotProps -Def (Get-AsoCloneType 'AuthMethodsPolicyRoot') -Item ([pscustomobject]@{ registrationEnforcement = [pscustomobject]@{ authenticationMethodsRegistrationCampaign = [pscustomobject]@{ state = 'enabled'; includeTargets = @([pscustomobject]@{ targetType = 'group'; id = $g1 }, [pscustomobject]@{ targetType = 'group'; id = 'all_users' }); excludeTargets = @([pscustomobject]@{ targetType = 'group'; id = $g1 }) } } }) -Mode Portable
$amF = ConvertTo-AsoSnapshotProps -Def (Get-AsoCloneType 'AuthMethodConfig') -Item ([pscustomobject]@{ id = 'MicrosoftAuthenticator'; state = 'enabled'; includeTargets = @([pscustomobject]@{ targetType = 'group'; id = $g1 }); featureSettings = [pscustomobject]@{ displayAppInformationRequiredState = [pscustomobject]@{ state = 'enabled'; includeTarget = [pscustomobject]@{ targetType = 'group'; id = $g1 } }; numberMatchingRequiredState = [pscustomobject]@{ state = 'enabled'; includeTarget = [pscustomobject]@{ targetType = 'group'; id = 'all_users' }; excludeTarget = [pscustomobject]@{ targetType = 'group'; id = '00000000-0000-0000-0000-000000000000' } } } }) -Mode Portable
$camp = $amR.Props['registrationEnforcement']['authenticationMethodsRegistrationCampaign']
$fixTargets = (@($amB.Props['includeTargets'])[0]['id'] -eq $g1) -and (@($camp['includeTargets']).Count -eq 1) -and (@($camp['includeTargets'])[0]['id'] -eq 'all_users') -and (@($camp['excludeTargets']).Count -eq 0) -and $amR.Notes.Count -ge 2 -and
    -not $amF.Props.Contains('includeTargets') -and -not $amF.Props['featureSettings'].Contains('displayAppInformationRequiredState') -and $amF.Props['featureSettings'].Contains('numberMatchingRequiredState')
$acP = ConvertTo-AsoSnapshotProps -Def (Get-AsoCloneType 'AuthenticationContext') -Item ([pscustomobject]@{ id = 'c3'; displayName = 'Tier 0'; description = 'd'; isAvailable = $true; '@odata.context' = 'x' }) -Mode Backup
$fixAc = $acP.Props['id'] -eq 'c3' -and $acP.Props['displayName'] -eq 'Tier 0' -and $acP.Props['isAvailable'] -eq $true
$rvItem = [pscustomobject]@{ isEnabled = $true; notifyReviewers = $true; remindersEnabled = $true; requestDurationInDays = 30; reviewers = @([pscustomobject]@{ query = "/v1.0/users/$g1"; queryType = 'MicrosoftGraph' }, [pscustomobject]@{ query = "/beta/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '62e90394-69f5-4237-9190-012177145e10'"; queryType = 'MicrosoftGraph' }) }
$rvB = ConvertTo-AsoSnapshotProps -Def (Get-AsoCloneType 'AdminConsentRequestPolicy') -Item $rvItem -Mode Backup; $rvP = ConvertTo-AsoSnapshotProps -Def (Get-AsoCloneType 'AdminConsentRequestPolicy') -Item $rvItem -Mode Portable
$fixRev = @($rvB.Props['reviewers']).Count -eq 2 -and @($rvP.Props['reviewers']).Count -eq 1 -and ([string]@($rvP.Props['reviewers'])[0]['query'] -like '*roleAssignments*')
# undo: 'none' items are Skipped in the preview too; an object still in use keeps the restore point active; a deleted authentication context comes back with PATCH on its id; KeepId never PATCHes the id
$fxRp = New-AsoRestorePointPath $bkT
Save-AsoJson -Path $fxRp -Depth 10 -Object ([ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = $bkT.TenantId; tenantName = $bkT.DisplayName; createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); snapshot = 't'; created = @([ordered]@{ type = 'NamedLocation'; name = 'L1'; id = 'loc1'; uri = '/identity/conditionalAccess/namedLocations'; beta = $false }); updated = @()
        deleted = @([ordered]@{ type = 'Device'; name = 'D1'; id = 'dev1'; restore = 'none' }, [ordered]@{ type = 'AuthenticationContext'; name = 'Tier 0'; id = 'c5'; create = '/identity/conditionalAccess/authenticationContextClassReferences'; restore = 'recreate'; beta = $false; body = @{ displayName = 'Tier 0'; description = 'x' } }) })
$fxPrev = @(Undo-AsoCloneApply -Tenant $bkT -RestorePointFile $fxRp -WhatIf)
$global:GCalls = New-Object System.Collections.Generic.List[object]
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    $global:GCalls.Add([pscustomobject]@{ M = $Method; U = $Uri; B = $Body }); if ($Method -eq 'DELETE') { throw 'HTTP 400 DELETE https://graph.microsoft.com/v1.0/x {"error":{"code":"Request_BadRequest","message":"The named location cannot be deleted because it is referenced by a policy."}}' }; $null }
$fxRun = @(Undo-AsoCloneApply -Tenant $bkT -RestorePointFile $fxRp); $fxAfter = Read-AsoJson $fxRp
Invoke-AsoCloneWrite -Tenant $bkT -Type (Get-AsoCloneType 'AuthenticationContext') -Method PATCH -Path '/identity/conditionalAccess/authenticationContextClassReferences/c3' -Body ([ordered]@{ id = 'c3'; displayName = 'Tier 0' })
$fxGc = $global:GCalls.ToArray()
Remove-Item Function:\Invoke-AsoGraph -ErrorAction SilentlyContinue; . (Join-Path $root 'src/Core/Graph.ps1')
$fixUndo = (@($fxPrev | Where-Object Type -eq 'Device')[0].Outcome -eq 'Skipped') -and (@($fxRun | Where-Object Type -eq 'NamedLocation')[0].Outcome -eq 'Skipped') -and -not [bool]$fxAfter.undoneUtc -and
    (@($fxRun | Where-Object Type -eq 'AuthenticationContext')[0].Outcome -eq 'Created') -and @($fxGc | Where-Object { $_.M -eq 'PATCH' -and $_.U -like '*authenticationContextClassReferences/c5' }).Count -and
    @($fxGc | Where-Object { $_.M -eq 'PATCH' -and $_.U -like '*/c3' -and -not $_.B.Contains('id') }).Count
Remove-Item -LiteralPath $fxRp -Force -ErrorAction SilentlyContinue
# Exchange: remote domains are created with New-RemoteDomain's own parameters then set; Undo finds a rule named differently from its policy; a failed rule removes the new policy again
Initialize-AsoDemo; Set-AsoDemoTenant $exDst; $script:AsoCurrentTenantId = $exDst.TenantId; $script:AsoDemoWrites = @()
[void](Set-AsoExoObject -Tenant $exDst -Def (Get-AsoCloneType 'ExoRemoteDomain') -Name 'Partner' -Props ([ordered]@{ DomainName = 'partner.example'; AutoForwardEnabled = $false }) -Create)
$rdNew = @(Invoke-AsoComplianceCmd -Tenant $exDst -Cmdlet 'Get-RemoteDomain' | Where-Object { $_.Name -eq 'Partner' })[0]
$fixRd = ($script:AsoDemoWrites -contains 'New-RemoteDomain Partner') -and ($script:AsoDemoWrites -contains 'Set-RemoteDomain Partner') -and $rdNew.DomainName -eq 'partner.example' -and $rdNew.AutoForwardEnabled -eq $false
$asDef = Get-AsoCloneType 'ExoAntiSpamPolicy'
[void](Set-AsoExoObject -Tenant $exDst -Def $asDef -Name 'Fix P1' -Props ([ordered]@{ BulkThreshold = 6; rule = [ordered]@{ Name = 'Fix R1'; RecipientDomainIs = @('contoso.example') } }) -Create)
$p2Err = ''; try { [void](Set-AsoExoObject -Tenant $exDst -Def $asDef -Name 'Fix P2' -Props ([ordered]@{ BulkThreshold = 6; rule = [ordered]@{ Name = 'Fix R1'; RecipientDomainIs = @('contoso.example') } }) -Create) } catch { $p2Err = $_.Exception.Message }
$p2Left = @(Invoke-AsoComplianceCmd -Tenant $exDst -Cmdlet 'Get-HostedContentFilterPolicy' | Where-Object { $_.Name -eq 'Fix P2' }).Count
$script:AsoDemoWrites = @(); $unR = Undo-AsoExtEntry -Tenant $exDst -Entry ([pscustomobject]@{ transport = 'exo'; type = 'ExoAntiSpamPolicy'; name = 'Fix P1' }) -Kind created
$fixRule = ($script:AsoDemoWrites -contains 'Remove-HostedContentFilterRule Fix R1') -and $unR -eq 'Deleted' -and $p2Err -match 'removed again' -and $p2Left -eq 0
[void](Undo-AsoExtEntry -Tenant $exDst -Entry ([pscustomobject]@{ transport = 'exo'; type = 'ExoRemoteDomain'; name = 'Partner' }) -Kind created)
$fixScopes = (@(Get-AsoWriteScopesFor @('PvDlpPolicy')).Count -eq 0) -and (@(Get-AsoWriteScopesFor @('PvDlpPolicy', 'NamedLocation')) -contains 'Policy.ReadWrite.ConditionalAccess') -and ((Get-AsoPortalUrl 't' 'PvDlpPolicy' '') -like 'https://purview.microsoft.com*') -and ((Get-AsoPortalUrl 't' 'ExoRemoteDomain' '') -like 'https://admin.exchange.microsoft.com*') -and
    ((Get-AsoPortalUrl 't' 'ExoAntiSpamPolicy' '') -like 'https://security.microsoft.com*') -and ((Get-AsoPortalUrl 't' 'AuthStrength' '') -like 'https://entra.microsoft.com*') -and [bool](Get-AsoCloneType 'AgentLifecycle') -and ('defaultUserRolePermissions' -in @((Get-AsoCloneType 'AuthorizationPolicyBeta').Keep))
$fixInv = @('ExoQuarantinePolicy', 'ExoRemoteDomain', 'ExoInboundConnector', 'ExoOutboundConnector' | Where-Object { (Get-AsoInventoryType $_).transport -eq 'exo' }).Count -eq 4 -and
    (Get-AsoInventoryDeleteBlock -Tenant $exDst -T (Get-AsoInventoryType 'EnrollmentConfiguration') -Row ([pscustomobject]@{ Name = 'x'; CurrentId = "$($exDst.TenantId)_DefaultPlatformRestrictions" })) -and
    (Get-AsoInventoryDeleteBlock -Tenant $exDst -T (Get-AsoInventoryType 'NamedLocation') -Row ([pscustomobject]@{ Name = 'All Compliant Network locations'; CurrentId = 'x' })) -and
    -not (Get-AsoInventoryDeleteBlock -Tenant $exDst -T (Get-AsoInventoryType 'NamedLocation') -Row ([pscustomobject]@{ Name = 'Office'; CurrentId = 'x' }))
Write-Host ("Clone & Backup fixes: group targets kept / portable dropped={0}, auth context id={1}, consent reviewers={2}, undo none/still-used/auth context={3}, remote domain create={4}, rule by own name + orphan removed={5}, Purview/portal/types={6}, delete inventory={7}" -f $fixTargets, $fixAc, $fixRev, $fixUndo, $fixRd, $fixRule, $fixScopes, $fixInv)
if (-not ($fixTargets -and $fixAc -and $fixRev -and $fixUndo -and $fixRd -and $fixRule -and $fixScopes -and $fixInv)) { if (-not $fixUndo) { $fxPrev + $fxRun | ForEach-Object { Write-Host "   undo: $($_.Action) $($_.Type) $($_.Outcome) $($_.Detail)" } }; if (-not $fixRule) { Write-Host "   p2: $p2Err / left=$p2Left / undo=$unR / writes: $($script:AsoDemoWrites -join '; ')" }; Write-Host '  Clone & Backup fixes check FAILED' -ForegroundColor Red; $fail++ }
# ---- legacy Intune baselines, custom ADMX files, collaboration restrictions (transport 'gx') ----
Initialize-AsoDemo; Set-AsoDemoTenant $exSrc; $script:AsoCurrentTenantId = $exSrc.TenantId
$gxIds = 'IntuneIntent', 'AdmxUpload', 'CollaborationRestrictions'
$gxDoc = Export-AsoTenantSnapshot -Tenant $exSrc -Types $gxIds -Mode Portable
$gxBk = Export-AsoTenantSnapshot -Tenant $exSrc -Types $gxIds -Mode Backup
$gxAdmx = @($gxDoc.resources | Where-Object { $_.type -eq 'ALSO.Tenant/AdmxUpload' })[0]
# drift in the source: a baseline setting and the blocked domains change -> the backup restores them, undo brings the drift back
$gs = Get-AsoDemoGxStore; @($gs.intents)[0].settings[0].valueJson = 'false'; $gs.collab.definition = @('{"B2BManagementPolicy":{"InvitationsAllowedAndBlockedDomainsPolicy":{"BlockedDomains":["gmail.com"]}}}')
$gxBr = @(Test-AsoTenantAgainstSnapshot -Tenant $exSrc -Snapshot $gxBk); $gxBd = @($gxBr | Where-Object State -eq 'Drifted' | ForEach-Object Type)
$gxBres = @(Invoke-AsoCloneApply -Tenant $exSrc -Rows @($gxBr | Where-Object State -eq 'Drifted') -Snapshot $gxBk)
$gxBclean = -not @(Test-AsoTenantAgainstSnapshot -Tenant $exSrc -Snapshot $gxBk | Where-Object { $_.State -ne 'InDesiredState' }).Count
[void](Undo-AsoCloneApply -Tenant $exSrc -RestorePointFile (@($gxBres)[0].RestorePoint)); $gxBundo = (@((Get-AsoDemoGxStore).intents)[0].settings | Where-Object { $_.definitionId -like '*StatefulFTP' }).valueJson -eq 'false'
# golden copy into a tenant without any of them: created, then undone
Set-AsoDemoTenant $exDst; $script:AsoCurrentTenantId = $exDst.TenantId; $script:AsoDemoWrites = @()
$gxRows = @(Test-AsoTenantAgainstSnapshot -Tenant $exDst -Snapshot $gxDoc)
$gxRes = @(Invoke-AsoCloneApply -Tenant $exDst -Rows @($gxRows | Where-Object { $_.State -in 'Missing', 'Drifted' }) -Snapshot $gxDoc); $gxW = @($script:AsoDemoWrites)
$gxAfter = @(Test-AsoTenantAgainstSnapshot -Tenant $exDst -Snapshot $gxDoc | Where-Object { $_.State -ne 'InDesiredState' })
[void](Undo-AsoCloneApply -Tenant $exDst -RestorePointFile (@($gxRes)[0].RestorePoint)); $gxG = Get-AsoDemoGxStore
$gxOk = (@($gxDoc.resources).Count -eq 3) -and -not @($gxDoc.errors).Count -and $gxAdmx.properties.sha256 -and ($gxBd -contains 'IntuneIntent') -and ($gxBd -contains 'CollaborationRestrictions') -and $gxBclean -and $gxBundo -and
    ($gxW -match 'createInstance').Count -and ($gxW -contains 'POST /deviceManagement/groupPolicyUploadedDefinitionFiles') -and -not $gxAfter.Count -and -not $gxG.intents.Count -and -not $gxG.admx.Count -and
    (@(Get-AsoWriteScopesFor @('AdmxUpload')) -contains 'DeviceManagementConfiguration.ReadWrite.All')
Write-Host ("Legacy baselines / ADMX / collaboration restrictions: {0} resources, backup drift found={1}, restored={2}, undo={3}, golden created={4}, in desired state after apply={5}" -f @($gxDoc.resources).Count, ($gxBd -join '+'), $gxBclean, $gxBundo, (($gxW | Where-Object { $_ -match '^POST' }) -join '; '), (-not $gxAfter.Count))
if ($gxAfter.Count) { $gxAfter | ForEach-Object { Write-Host "   $($_.Type) $($_.State) $($_.Detail)" } }
if (-not $gxOk) { Write-Host '  Legacy baselines / ADMX / collaboration check FAILED' -ForegroundColor Red; $fail++ }
# ---- Defender for Endpoint custom indicators: import file (portal CSV / plain list), preview, import in batches, undo, backup / golden, Delete window ----
$csv = @"
IndicatorType,IndicatorValue,ExpirationTime,Action,Severity,Title,Description,RecommendedActions,RbacGroups,Category,MitreTechniques,GenerateAlert
IpAddress,198.51.100.7,,Block,High,Bad IP,From TI feed,,,,,TRUE
Url,https://evil.example/login,,Warn,,Phish page,,,,,,
DomainName,phish-login.example,,Block,High,Phishing domain,Reported by users,,,,,
FileSha256,$('a' * 64),,BlockAndRemediate,High,Malware,,,,,,TRUE
IpAddress,10.0.0.5,,Block,High,Private,,,,,,
FileSha256,1234,,Block,High,Bad hash,,,,,,
Url,https://evil.example/login,,Warn,,Phish page,,,,,,
"@
$mp = ConvertFrom-AsoIndicatorFile -Text $csv -Defaults @{ severity = 'Low' }
$mpList = ConvertFrom-AsoIndicatorFile -Text "203.0.113.9`nbad.example`n$('b' * 40)`n# comment" -Defaults @{ action = 'Block'; fileAction = 'Audit'; expirationDays = 30 }
$parseOk = (@($mp.Valid).Count -eq 4) -and (@($mp.Invalid).Count -eq 2) -and ($mp.Duplicates -eq 1) -and (@($mp.Valid | Where-Object indicatorType -eq 'Url')[0].severity -eq 'Low') -and
    (@($mpList.Valid).Count -eq 3) -and ((@($mpList.Valid | ForEach-Object indicatorType) -join ',') -eq 'IpAddress,DomainName,FileSha1') -and (@($mpList.Valid)[2].action -eq 'Audit') -and @($mpList.Valid)[0].expirationTime
Initialize-AsoDemo; $mdT = $tenants | Where-Object DisplayName -like 'Fabrikam*' | Select-Object -First 1; $mdN = $tenants | Where-Object DisplayName -like 'Northwind*' | Select-Object -First 1
Set-AsoDemoTenant $mdT; $script:AsoCurrentTenantId = $mdT.TenantId; $script:AsoDemoMde = @{}
$mdPrev = Import-AsoMdeIndicators -Tenant $mdT -Indicators $mp.Valid -WhatIf
$mdPrevNew = @($mdPrev.Results | Where-Object { $_.Outcome -eq 'WhatIf' -and $_.Detail -eq 'Would create' }).Count; $mdPrevUpd = @($mdPrev.Results | Where-Object { $_.Outcome -eq 'WhatIf' -and $_.Detail -like 'Would update*' }).Count
$script:AsoDemoWrites = @(); $mdRun = Import-AsoMdeIndicators -Tenant $mdT -Indicators $mp.Valid; $mdW = @($script:AsoDemoWrites)
$mdAfter = @(Get-AsoMdeIndicators -Tenant $mdT).Count
$mdAgain = Import-AsoMdeIndicators -Tenant $mdT -Indicators $mp.Valid -WhatIf; $mdSame = @($mdAgain.Results | Where-Object Outcome -eq 'Unchanged').Count
[void](Undo-AsoCloneApply -Tenant $mdT -RestorePointFile $mdRun.RestorePoint)
$mdUndone = @(Get-AsoMdeIndicators -Tenant $mdT); $mdRestored = @($mdUndone | Where-Object indicatorValue -eq 'phish-login.example')[0]
# backup + golden copy into another tenant
$mdDoc = Export-AsoTenantSnapshot -Tenant $mdT -Types 'MdeIndicator' -Mode Portable
[void](Get-AsoMdeIndicators -Tenant $mdN); $script:AsoDemoMde[[string]$mdN.TenantId].List.Clear()
$mdRows = @(Test-AsoTenantAgainstSnapshot -Tenant $mdN -Snapshot $mdDoc); $mdNbefore = @(Get-AsoMdeIndicators -Tenant $mdN).Count
$mdCl = @(Invoke-AsoCloneApply -Tenant $mdN -Rows @($mdRows | Where-Object { $_.State -in 'Missing', 'Drifted' }) -Snapshot $mdDoc)
$mdClean = -not @(Test-AsoTenantAgainstSnapshot -Tenant $mdN -Snapshot $mdDoc | Where-Object State -ne 'InDesiredState').Count
# no Defender for Endpoint: skipped with the reason, never an error in a backup
$script:AsoDemoMde[[string]$mdN.TenantId].On = $false
$mdNo = Export-AsoTenantSnapshot -Tenant $mdN -Types 'MdeIndicator' -Mode Backup; $mdNoCmp = @(Test-AsoTenantAgainstSnapshot -Tenant $mdN -Snapshot $mdDoc)[0].State
$mdOk = $parseOk -and $mdPrevNew -eq 3 -and $mdPrevUpd -eq 1 -and ($mdW -contains 'MDE POST /api/indicators/import') -and $mdAfter -eq 5 -and $mdSame -eq 4 -and @($mdUndone).Count -eq 2 -and $mdRestored.action -eq 'Warn' -and
    @($mdDoc.resources).Count -eq 2 -and ($mdCl | Where-Object Outcome -eq 'Created').Count -eq 2 -and $mdClean -and -not @($mdNo.errors).Count -and @($mdNo.notIncluded).Count -eq 1 -and $mdNoCmp -eq 'Unsupported' -and
    (@(Get-AsoWriteScopesFor @('MdeIndicator')).Count -eq 0) -and (Get-AsoInventoryType 'MdeIndicator').transport -eq 'mde'
Write-Host ("Defender indicators: parse ok={0} (valid {1}, invalid {2}, duplicates {3}), preview new={4} update={5}, imported -> {6} in tenant, re-run unchanged={7}, undo -> {8} left (updated one restored={9}), golden copy created={10} clean={11}, no MDE -> notIncluded={12} compare={13}" -f $parseOk, @($mp.Valid).Count, @($mp.Invalid).Count, $mp.Duplicates, $mdPrevNew, $mdPrevUpd, $mdAfter, $mdSame, @($mdUndone).Count, ($mdRestored.action -eq 'Warn'), @($mdCl | Where-Object Outcome -eq 'Created').Count, $mdClean, @($mdNo.notIncluded).Count, $mdNoCmp)
if (-not $mdOk) { @($mp.Invalid) | ForEach-Object { Write-Host "   invalid line $($_.line): $($_.reason)" }; Write-Host '  Defender indicators check FAILED' -ForegroundColor Red; $fail++ }
# ---- reports: users, guests, Intune, Exchange / Defender for Office 365, Purview, Defender for Endpoint (+ PIM settings, Teams) ----
$rpT = @(Get-AsoCustomers); $rpC = $rpT | Where-Object DisplayName -like 'Contoso*'; $rpN = $rpT | Where-Object DisplayName -like 'Northwind*'
$rpGet = { param($t, $id) Get-AsoResult $t.TenantId $id }
$rpTab = { param($r, $tid) @(@($r.Tables | Where-Object { $_.Id -eq $tid })[0].Rows) }
$rpKpi = { param($r, $k) @($r.Kpis | Where-Object { $_.Key -eq $k })[0].Value }
$need = @{ UsersInventory = 'users', 'licences', 'riskyusers', 'riskdetections'; Guests = 'guests', 'guestdomains'; IntuneConfig = 'policies', 'apps', 'autopilot', 'intunerbac'; Exchange = 'mailboxes', 'forwarding', 'mailflow', 'mdo', 'dkim'; Purview = 'purviewsummary', 'labels', 'labelpolicies', 'dlp', 'retention'; Defender = 'indicators' }
$rpMissing = @(foreach ($k in $need.Keys) { $r = & $rpGet $rpC $k; if (-not $r) { "$k(no result)" } else { foreach ($tb in $need[$k]) { if (-not @($r.Tables | Where-Object Id -eq $tb).Count) { "$k.$tb" } } } })
$rpC_ex = & $rpGet $rpC 'Exchange'; $rpN_ex = & $rpGet $rpN 'Exchange'; $rpC_pv = & $rpGet $rpC 'Purview'; $rpN_pv = & $rpGet $rpN 'Purview'
$extC = @(& $rpTab $rpC_ex 'forwarding' | Where-Object { $_.External -eq 'External' }).Count; $extN = @(& $rpTab $rpN_ex 'forwarding' | Where-Object { $_.External -eq 'External' }).Count
$ruleFwd = @(& $rpTab $rpC_ex 'forwarding' | Where-Object { $_.Source -eq 'Inbox rule' -and $_.External -eq 'External' }).Count
$sharedSi = [int](& $rpKpi $rpC_ex 'sharedSignInEnabled'); $mdoNl = @(& $rpTab $rpC_ex 'mdo' | Where-Object Status -eq 'Not licensed').Count
$dlpC = @(& $rpTab $rpC_pv 'dlp').Count; $dlpN = @(& $rpTab $rpN_pv 'dlp' | Where-Object Mode -eq 'Enforced').Count
$usrC = & $rpGet $rpC 'UsersInventory'; $noMfa = [int](& $rpKpi $usrC 'usersNoMfa'); $risky = @(& $rpTab $usrC 'riskyusers').Count; $mbxSize = @(& $rpTab $usrC 'users' | Where-Object { $null -ne $_.MailboxGB }).Count
$gC = & $rpGet $rpC 'Guests'; $gPriv = [int](& $rpKpi $gC 'guestsPrivileged'); $gInv = @(& $rpTab $gC 'guests' | Where-Object { $_.InvitedBy }).Count
$itC = & $rpGet $rpC 'IntuneConfig'; $appFail = @(& $rpTab $itC 'apps' | Where-Object { [int]$_.Failed -gt 0 }).Count; $compSt = @($rpT | ForEach-Object { & $rpTab (& $rpGet $_ 'IntuneConfig') 'policies' } | Where-Object { $null -ne $_.NonCompliant }).Count
$roC = & $rpGet $rpC 'Roles'; $pimRows = @(& $rpTab $roC 'pimsettings').Count; $pimGapN = [int](& $rpKpi (& $rpGet $rpN 'Roles') 'pimSettingGaps')
$teams = @(& $rpTab (& $rpGet $rpC 'SitesGroups') 'teams').Count
# Exchange / Purview without the Exchange sign-in: one clear 'Unavailable' note, no failed sections
$rpReal = [pscustomobject]@{ TenantId = '99999999-2222-3333-4444-555555555555'; DisplayName = 'No Exchange Co'; Source = 'Direct'; DefaultDomain = 'x.example' }
Stop-AsoDemo; $exU = Invoke-AsoExchangeAssessment -Tenant $rpReal -Config (Get-AsoConfig); $pvU = Invoke-AsoPurviewAssessment -Tenant $rpReal -Config (Get-AsoConfig); Initialize-AsoDemo
$unavOk = ($exU.Status -eq 'Unavailable') -and ($pvU.Status -eq 'Unavailable') -and -not @(@($exU.Notes) + @($pvU.Notes) | Where-Object { $_ -like 'Section*' }).Count
# every new dashboard box points at a drill definition whose result + table exist (Contoso, demo)
if (-not (Get-Command Get-AsoDrillDefs -ErrorAction SilentlyContinue)) { $apiAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'src/Server/Api.ps1'), [ref]$null, [ref]$null); $ddFn = $apiAst.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AsoDrillDefs' }, $true); . ([scriptblock]::Create($ddFn.Extent.Text)) }
$dd = Get-AsoDrillDefs; $newTiles = 'usersNoMfa', 'riskyUsers', 'pimGaps', 'guestsInactive', 'guestsPrivileged', 'disabledLicensed', 'unassignedPolicies', 'notOnboarded', 'mdeIndicators', 'appFailures', 'externalForwarding', 'mdoGaps', 'sharedSignIn', 'dlpNotEnforced', 'teamsInactive'
$badDrill = @($newTiles | Where-Object { $t = $_; $tile = @($catCfg.tiles | Where-Object key -eq $t)[0]; $def = $dd[$t]; -not $tile -or -not $def -or -not ($rpT | Where-Object { $r = Get-AsoResult $_.TenantId $def.R; $r -and @($r.Tables | Where-Object Id -eq $def.T).Count }) })
$rpOk = (-not $rpMissing.Count) -and $extC -ge 2 -and $extN -eq 0 -and $ruleFwd -ge 1 -and $sharedSi -ge 1 -and $mdoNl -eq 3 -and $dlpC -eq 0 -and $dlpN -eq 2 -and $noMfa -gt 0 -and $risky -gt 0 -and $mbxSize -gt 0 -and $gPriv -ge 1 -and $gInv -ge 1 -and $appFail -ge 1 -and $compSt -ge 1 -and $pimRows -ge 1 -and $pimGapN -eq 0 -and $teams -gt 0 -and $unavOk -and -not $badDrill.Count
Write-Host ("Reports: missing tables={0}; external forwarding Contoso={1} (inbox rules {2}) Northwind={3}; shared sign-in={4}; MDO not licensed rows={5}; DLP Contoso={6} Northwind enforced={7}; users no MFA={8}, risky={9}, mailbox sizes={10}; guests privileged={11}, invited-by={12}; app failures={13}, compliance status rows={14}; PIM rows={15} (Northwind gaps {16}); teams={17}; no sign-in -> Unavailable={18}; tiles without report={19}" -f ($rpMissing -join ','), $extC, $ruleFwd, $extN, $sharedSi, $mdoNl, $dlpC, $dlpN, $noMfa, $risky, $mbxSize, $gPriv, $gInv, $appFail, $compSt, $pimRows, $pimGapN, $teams, $unavOk, ($badDrill -join ','))
if (-not $rpOk) { Write-Host '  reports check FAILED' -ForegroundColor Red; @(@($exU.Notes) + @($pvU.Notes)) | ForEach-Object { Write-Host "   $_" }; $fail++ }
# ---- Dashboard redesign: posture score combinations, card catalogue metrics, full Azure/MDC/M365 mapping, filter logic, CSV/XLSX export + formula guard, finding detail shape, Microsoft HTTPS docs ----
. (Join-Path $root 'src/Server/Api.ps1')
$script:AsoRowCache = @{}; $script:AsoDashFrag = @{}
$dash = Api-Dashboard
# 1. Posture score combination tests: both sources, ALSecuro only, external only, none, custom weights
$psBoth   = Get-AsoPostureScore -Domain 'm365' -AlsecuroScore 80 -ExternalScore 60
$psOneA   = Get-AsoPostureScore -Domain 'azure' -AlsecuroScore 75 -ExternalScore $null
$psOneE   = Get-AsoPostureScore -Domain 'm365' -AlsecuroScore $null -ExternalScore 64
$psNone   = Get-AsoPostureScore -Domain 'azure' -AlsecuroScore $null -ExternalScore $null
$psCustom = Get-AsoPostureScore -Domain 'm365' -AlsecuroScore 80 -ExternalScore 40 -WeightsOverride @{ alsecuro = 0.75; microsoftSecureScore = 0.25 }
$psOk = ($psBoth.Score -eq 70.0 -and $psBoth.Mode -eq 'combined' -and $psBoth.Status -eq 'ok') -and
    ($psOneA.Score -eq 75.0 -and $psOneA.Mode -eq 'single' -and $psOneA.Note -match 'alone') -and
    ($psOneE.Score -eq 64.0 -and $psOneE.Mode -eq 'single' -and $psOneE.Status -eq 'warn') -and
    ($null -eq $psNone.Score -and $psNone.Mode -eq 'none' -and $psNone.Status -eq 'na') -and
    ($psCustom.Score -eq 70.0)
# 2. Card definitions reference existing metrics on dashboard customer rows
$sampleCust = $dash.customers[0]; $custProps = @($sampleCust.PSObject.Properties.Name)
$dCfg = Get-AsoDashboardConfig
$missingCardMetrics = New-Object System.Collections.Generic.List[string]
foreach ($oc in @($dCfg.overviewCards)) {
    if ($oc.metric -and $oc.metric -notlike '@*' -and $oc.metric -notin $custProps) { $missingCardMetrics.Add("overview:$($oc.id)->$($oc.metric)") }
}
foreach ($tl in @((Get-AsoCategoryConfig).tiles)) {
    if ($tl.field -and $tl.field -notlike '@*' -and $tl.field -notin $custProps) { $missingCardMetrics.Add("tile:$($tl.key)->$($tl.field)") }
}
# 3. Every 47 Azure baseline control (SchemaAndState.ps1 + checks), 14 native checks, MDC recommendations & sub-assessments map to exactly one of the 6 categories; resource type friendly mapping & MDC classification
$validAzCats = @('Identity & Access', 'Compute', 'Network', 'Storage & Data', 'Governance & Compliance', 'Defender for Cloud')
$azCtrlUnmapped = New-Object System.Collections.Generic.List[string]
. (Join-Path $root 'vendor/azure/lib/SchemaAndState.ps1')
$script:BaselineControlCatalog = $null
$cat47 = Get-BaselineControlCatalog
foreach ($cid in $cat47.Keys) {
    $entry = $cat47[$cid]
    $mapped = Get-AsoCategory 'AzureBaseline' -Area ([string]$entry.Area) -Control ([string]$cid)
    if ($mapped.Cat -ne 'Azure' -or $mapped.Sub -notin $validAzCats) { $azCtrlUnmapped.Add("cat47:${cid}->$($mapped.Sub)") }
}
foreach ($cf in (Get-ChildItem (Join-Path $root 'vendor/azure/checks') -Filter *.ps1)) {
    $txt = Get-Content $cf.FullName -Raw
    $area = if ($txt -match "\`$area\s*=\s*'([^']+)'") { $Matches[1] } else { '' }
    foreach ($cid in ([regex]::Matches($txt, "-ControlId\s+'([A-Z]+-\d+)'") | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)) {
        $mapped = Get-AsoCategory 'AzureBaseline' -Area $area -Control $cid
        if ($mapped.Cat -ne 'Azure' -or $mapped.Sub -notin $validAzCats) { $azCtrlUnmapped.Add("$cid->$($mapped.Sub)") }
    }
}
foreach ($ncChk in (Get-AsoAzureNativeChecks)) {
    $mappedN = Get-AsoCategory 'AzureBaseline' -Area ([string]$ncChk.Area) -Control ([string]$ncChk.Id)
    if ($mappedN.Cat -ne 'Azure' -or $mappedN.Sub -notin $validAzCats) { $azCtrlUnmapped.Add("native:$($ncChk.Id)->$($mappedN.Sub)") }
}
$mdcMapOk = ((Get-AsoMdcCategory -Recommendation 'Machines should have vulnerability assessment' -ResourceId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1' -MetadataCategories @('Compute')) -eq 'Compute') -and
    ((Get-AsoMdcCategory -Recommendation 'Storage accounts should restrict network access' -ResourceId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st1' -MetadataCategories @('Data')) -eq 'Storage & Data') -and
    ((Get-AsoMdcCategory -Recommendation 'MFA should be enabled on accounts with owner permissions' -ResourceId '/subscriptions/s' -MetadataCategories @('IdentityAndAccess')) -eq 'Identity & Access') -and
    ((Get-AsoMdcCategory -Recommendation 'NSG should restrict management ports' -ResourceId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg1') -eq 'Network') -and
    ((Get-AsoMdcCategory -Recommendation 'Unknown custom partner check without metadata') -eq 'Defender for Cloud') -and
    (@($dash.mdcRecs | Where-Object { $_.PSObject.Properties['category'] }).Count -eq 0) -and
    (@($dash.mdcRecs | Where-Object { $_.mdcType -notin 'Misconfiguration', 'Vulnerability', 'Secret' }).Count -eq 0)
$rtMapOk = ((Get-AsoResourceTypeLabel -ResourceType 'microsoft.compute/virtualmachines') -eq 'Virtual Machines') -and
    ((Get-AsoResourceTypeLabel -ResourceType 'microsoft.logic/workflows') -eq 'Logic Apps') -and
    ((Get-AsoResourceTypeLabel -ResourceType 'Subscription') -eq 'Subscription / tenant level') -and
    ((Get-AsoResourceTypeLabel -ResourceType 'Microsoft.Security/pricings') -eq 'Subscription / tenant level') -and
    ((Get-AsoResourceTypeLabel -ResourceType 'Microsoft.Security/securityContacts') -eq 'Subscription / tenant level') -and
    ((Get-AsoResourceTypeLabel -ResourceType 'Microsoft.Authorization/roleDefinitions') -eq 'Subscription / tenant level') -and
    ((Get-AsoResourceTypeLabel -ResourceType 'Microsoft.Custom/myWidgetItems') -eq 'My Widget Items') -and
    ((Get-AsoResourceTypeLabel -ResourceId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/servers/sql1/databases/db1') -eq 'SQL Databases')
$clsMis = Get-AsoMdcClassification -Recommendation 'Storage accounts should restrict network access' -AssessmentType 'BuiltIn'
$clsVul = Get-AsoMdcClassification -Recommendation 'Update .net_framework' -SubAssessmentCategory 'Vulnerability' -AssessedResourceType 'ServerVulnerabilityAssessment'
$clsSec = Get-AsoMdcClassification -Recommendation 'Machines should have secrets findings resolved' -SubAssessmentCategory 'Secrets' -AssessedResourceType 'SecretScanning'
$clsUnk = Get-AsoMdcClassification -Recommendation 'Completely novel partner rule' -SubAssessmentCategory 'ExperimentalNewThing'
$mdcClsOk = ($clsMis.Kind -eq 'Misconfigurations' -and $clsMis.Matched) -and
    ($clsVul.Kind -eq 'Vulnerabilities' -and $clsVul.Matched) -and
    ($clsSec.Kind -eq 'Secrets' -and $clsSec.Matched) -and
    ($clsUnk.Kind -eq 'Misconfigurations' -and -not $clsUnk.Matched -and $clsUnk.UnknownHint -eq 'subAssessmentCategory:ExperimentalNewThing') -and
    (@($dash.mdcRecs | Where-Object { $_.mdcClass -eq 'Misconfigurations' }).Count -gt 0) -and
    (@($dash.mdcRecs | Where-Object { $_.mdcClass -eq 'Vulnerabilities' }).Count -gt 0) -and
    (@($dash.mdcRecs | Where-Object { $_.mdcClass -eq 'Secrets' }).Count -gt 0) -and
    (@($dash.customers | Where-Object { -not $_.azHasMdc }).Count -ge 1)
$validGroups = @($dCfg.m365Pillars | ForEach-Object { $_.groups } | ForEach-Object { [string]$_.id })
$m365Unmapped = New-Object System.Collections.Generic.List[string]
foreach ($aid in @((Get-AsoAssessmentCatalog | ForEach-Object Id) | Where-Object { $_ -notin 'SecureScore', 'Licensing', 'SecurityAlerts' })) {
    $mg = Get-AsoM365FindingGroup -ResultId $aid -Sub (Get-AsoCategory $aid).Sub
    if (-not $mg -or $mg.Group -notin $validGroups) { $m365Unmapped.Add("$aid->$($mg.Group)") }
}
# 4. Filter logic (category, severity, subscription, resource type, MDC class, status, 'all selected = no filter', recId, search)
$fAll = @($dash.azureFindings)
$fCat = @(Get-AsoFilteredAzureFindings -Rows $fAll -Categories @('Compute'))
$fSub = @(Get-AsoFilteredAzureFindings -Rows $fAll -Subscriptions @('Prod'))
$fRt  = @(Get-AsoFilteredAzureFindings -Rows $fAll -ResourceTypes @('Storage Accounts'))
$fAnd = @(Get-AsoFilteredAzureFindings -Rows $fAll -Categories @('Storage & Data') -Severities @('High') -RecId 'NET-')
$fStar = @(Get-AsoFilteredAzureFindings -Rows $fAll -Categories @('*') -ResourceTypes @('*'))
$mAll = @($dash.mdcRecs)
$mVul = @(Get-AsoFilteredAzureFindings -Rows $mAll -MdcClasses @('Vulnerabilities'))
$mSec = @(Get-AsoFilteredAzureFindings -Rows $mAll -MdcClasses @('Secrets'))
$mMis = @(Get-AsoFilteredAzureFindings -Rows $mAll -MdcClasses @('Misconfigurations'))
$mStU = @(Get-AsoFilteredAzureFindings -Rows $mAll -Statuses @('Unhealthy'))
$fltOk = ($fAll.Count -gt 0) -and ($fStar.Count -eq $fAll.Count) -and
    (@($fCat | Where-Object { $_.category -ne 'Compute' }).Count -eq 0) -and
    (@($fSub | Where-Object { $_.subscription -ne 'Prod' }).Count -eq 0) -and
    (@($fRt | Where-Object { $_.resourceType -ne 'Storage Accounts' }).Count -eq 0) -and
    (@($fAnd | Where-Object { $_.category -ne 'Storage & Data' -or $_.severity -ne 'High' -or $_.controlId -notlike '*NET-*' }).Count -eq 0) -and
    (($mMis.Count + $mVul.Count + $mSec.Count) -eq $mAll.Count) -and ($mVul.Count -gt 0) -and ($mSec.Count -gt 0) -and ($mStU.Count -gt 0) -and
    (@($mStU | Where-Object { $_.status -ne 'Unhealthy' }).Count -eq 0)
# 5. Export output (row count, formula-injection guard on =, +, -, @, valid CSV & XLSX)
$exCols = @(@{ key = 'title'; label = 'Finding' }, @{ key = 'current'; label = 'Current' }, @{ key = 'resourceId'; label = 'Resource ID' })
$exRows = @(
    [pscustomobject]@{ title = '=HYPERLINK("http://bad","x")'; current = '+1+2'; resourceId = '/subscriptions/1' }
    [pscustomobject]@{ title = '-cmd|calc'; current = '@SUM(A1)'; resourceId = '/subscriptions/2' }
)
$csvBytes = ConvertTo-AsoFindingsCsvBytes -Columns $exCols -Rows $exRows
$csvTxt = [Text.Encoding]::UTF8.GetString($csvBytes)
$csvLines = @($csvTxt.TrimStart([char]0xFEFF).Trim() -split "\r?\n")
$xlsxBytes = ConvertTo-AsoFindingsXlsxBytes -Columns $exCols -Rows $exRows -SheetName 'Azure'
$xlsxXml = ''
Add-Type -AssemblyName System.IO.Compression | Out-Null
$xms = New-Object IO.MemoryStream(, $xlsxBytes); $xzip = New-Object IO.Compression.ZipArchive($xms, [IO.Compression.ZipArchiveMode]::Read)
try { $sr = New-Object IO.StreamReader($xzip.GetEntry('xl/worksheets/sheet1.xml').Open()); $xlsxXml = $sr.ReadToEnd(); $sr.Close() } finally { $xzip.Dispose(); $xms.Dispose() }
$xDoc = [xml]$xlsxXml; $xCells = @($xDoc.worksheet.sheetData.row | ForEach-Object { $_.c } | ForEach-Object { [string]$_.is.InnerText })
$expOk = ($csvBytes[0] -eq 0xEF -and $csvBytes[1] -eq 0xBB -and $csvBytes[2] -eq 0xBF) -and ($csvLines.Count -eq 3) -and
    ($csvTxt -match [regex]::Escape("'=HYPERLINK")) -and ($csvTxt -match [regex]::Escape("'+1+2")) -and ($csvTxt -match [regex]::Escape("'-cmd")) -and ($csvTxt -match [regex]::Escape("'@SUM")) -and
    ($xlsxBytes[0] -eq 0x50 -and $xlsxBytes[1] -eq 0x4B) -and ($xCells -contains "'=HYPERLINK(""http://bad"",""x"")") -and ($xCells -contains "'@SUM(A1)") -and ($xCells -contains "'+1+2") -and ($xCells -contains "'-cmd|calc")
# 6. Finding-detail shape for Azure baseline, MDC recommendation, MDC vulnerability, MDC secret (zero secret values), and M365 finding
$azF0 = $dash.azureFindings[0]
$mdcR0 = @($dash.mdcRecs | Where-Object { $_.source -eq 'mdcrec' })[0]
$mdcV0 = @($dash.mdcRecs | Where-Object { $_.source -eq 'mdcsub' -and $_.mdcClass -eq 'Vulnerabilities' })[0]
$mdcS0 = @($dash.mdcRecs | Where-Object { $_.source -eq 'mdcsub' -and $_.mdcClass -eq 'Secrets' })[0]
$m365F0 = $dash.allM365Findings[0]
$detAz = Api-FindingDetail @{ source = 'baseline'; tenantId = $azF0.tenantId; controlId = $azF0.controlId; resource = $azF0.resource; subscription = $azF0.subscription }
$detMdc = Api-FindingDetail @{ source = 'mdcrec'; tenantId = $mdcR0.tenantId; recommendationId = $mdcR0.recommendationId; title = $mdcR0.title; subscription = $mdcR0.subscription }
$detVuln = Api-FindingDetail @{ source = 'mdcsub'; tenantId = $mdcV0.tenantId; recommendationId = $mdcV0.recommendationId; resourceId = $mdcV0.resourceId }
$detSec  = Api-FindingDetail @{ source = 'mdcsub'; tenantId = $mdcS0.tenantId; recommendationId = $mdcS0.recommendationId; resourceId = $mdcS0.resourceId }
$detM365 = Api-FindingDetail @{ source = 'm365'; tenantId = $m365F0.tenantId; resultId = $m365F0.resultId; title = $m365F0.title; controlId = $m365F0.key }
$detSecJson = $detSec | ConvertTo-Json -Depth 6
$detOk = $detAz.ok -and $detAz.finding.controlId -eq $azF0.controlId -and $detAz.finding.resource.resourceId -like '/subscriptions/*' -and
    $detMdc.ok -and $detMdc.finding.recommendationId -eq $mdcR0.recommendationId -and $detMdc.finding.mdcType -in 'Misconfiguration', 'Vulnerability', 'Secret' -and $null -eq $detMdc.finding.config -and $detMdc.finding.mdcCompliance -and $detMdc.finding.resource.affected.Count -gt 0 -and
    $detVuln.ok -and $detVuln.finding.vulnMeta -and $detVuln.finding.vulnMeta.cveIds.Count -gt 0 -and $detVuln.finding.vulnMeta.fixedVersion -and
    $detSec.ok -and $detSec.finding.secretMeta -and $detSec.finding.secretMeta.secretType -and $detSec.finding.secretMeta.location -and ($detSecJson -notmatch 'secretValue') -and
    $detM365.ok -and $detM365.finding.title -eq $m365F0.title -and $detM365.finding.docs.Count -gt 0
# 7. Every doc link in config/finding-docs.json must be a Microsoft HTTPS URL
$docsCfg = Get-AsoFindingDocsConfig; $badDocUrls = New-Object System.Collections.Generic.List[string]
foreach ($secObj in @($docsCfg.controls, $docsCfg.results)) {
    foreach ($p in $secObj.PSObject.Properties) {
        foreach ($d in @($p.Value.docs)) {
            if ([string]$d.url -notmatch '^https://(learn|docs)\.microsoft\.com/') { $badDocUrls.Add("$($p.Name):$($d.url)") }
        }
    }
}
$alBoth = Api-Alerts @{ filter = 'all' }; $alMdcCount = @($alBoth.rows | Where-Object { $_.source -eq 'microsoftDefenderForCloud' }).Count
# 8. Simplified config-driven left menu: Workspace first, Security Assessment second (with Vulnerabilities), Assessment Center label, showSubCategories = false
$navCfg = $dCfg.nav
$navGrps = @($navCfg.groups)
$wsItems = @($navGrps[0].items | ForEach-Object { [string]$_.label })
$saItems = @($navGrps[1].items | ForEach-Object { [string]$_.label })
$acItem = @($navGrps[0].items | Where-Object { $_.id -eq 'assessment' -or $_.id -eq 'status' })
$apiSt = Get-AsoApiState
$appJsRaw = Get-Content -Raw (Join-Path $root 'src/Web/app.js')
$dashJsRaw = Get-Content -Raw (Join-Path $root 'src/Web/dashboard.js')
$navOk = ($navCfg.showSubCategories -eq $false) -and
    ($navGrps.Count -ge 4) -and ($navGrps[0].title -eq 'Workspace') -and ($navGrps[1].title -eq 'Reports') -and ($navGrps[2].title -eq 'Threat Detection') -and ($navGrps[3].title -eq 'Changes') -and
    (($wsItems -join ',') -eq 'Home,Customers,Documentation,MSP playbooks') -and
    (($saItems -join ',') -eq 'Overview,Microsoft 365,Azure') -and
    ($acItem.Count -eq 0) -and ((@($navGrps[2].items | ForEach-Object { [string]$_.label }) -join ',') -eq 'Security Alerts,Security Incidents') -and
    ((@($navGrps[3].items | ForEach-Object { [string]$_.label }) -join ',') -eq 'Remediation / Deployment,Clone & Backup,Undo / Delete,Activity log') -and ($dashJsRaw -match "pLow === 'reports'") -and
    ($dashJsRaw -match "pLow === 'vulns'") -and
    ($null -ne $apiSt.navConfig) -and ($apiSt.navConfig.showSubCategories -eq $false) -and
    ($appJsRaw -notmatch "\['assessment',\s*'Assessment Center'\]") -and ($appJsRaw -match "tab=assess") -and
    ($dashJsRaw -match 'function resolveDeepLink') -and ($dashJsRaw -match 'az-catbar')
# 9. Unified ALSecuro M365 score (same across Overview, M365 posture, Assessment Center & reports; no false 0%; n/a when missing; deduplication; percent scaling; multi-customer mixed availability)
$secAss = Api-SecAssess
$custRowsNow = @(Get-AsoCustomerRows)
$dashHtmlPath = Export-AsoDashboard -SkipTenantPages
$dashHtmlRaw = Get-Content -Raw $dashHtmlPath
$dashHtmlJson = if ($dashHtmlRaw -match '(?s)<script type="application/json" id="data">(.*?)</script>') { $Matches[1] | ConvertFrom-Json } else { $null }
$scoreMatchOk = $true; $assessedDemoCnt = 0; $unassessedNaOk = $true
foreach ($dc in @($dash.customers)) {
    $cr0 = @($custRowsNow | Where-Object { $_.tenantId -eq $dc.tenantId })[0]
    $sr0 = @($secAss.rows | Where-Object { $_.tenantId -eq $dc.tenantId })[0]
    $hr0 = if ($dashHtmlJson) { @($dashHtmlJson.Customers | Where-Object { $_.Id -eq $dc.tenantId })[0] } else { $null }
    $pComp0 = if ($dc.m365Posture -and @($dc.m365Posture.Components).Count -ge 1) { $dc.m365Posture.Components[0].Value } else { $null }
    if ($dc.m365HasData) {
        $assessedDemoCnt++
        if ($null -eq $dc.m365Score -or $dc.m365Score -le 0 -or $dc.m365Score -ne $cr0.m365Score -or $dc.m365Score -ne $sr0.m365Score -or $dc.m365Score -ne $sr0.overallPct -or ([math]::Round([double]$dc.m365Score, 1) -ne [double]$pComp0) -or ($hr0 -and $hr0.M365Score -ne $dc.m365Score)) {
            $scoreMatchOk = $false
            Write-Host ("  M365 score mismatch for $($dc.name): dash=$($dc.m365Score) rows=$($cr0.m365Score) secAssess=$($sr0.m365Score)/$($sr0.overallPct) postureComp=$pComp0 html=$($hr0.M365Score)") -ForegroundColor Red
        }
    } else {
        # Unassessed customers (like PV Test) must return null (n/a), never 0
        if ($null -ne $dc.m365Score -or $null -ne $dc.m365PostureScore -or $dc.m365Posture.Status -ne 'na' -or $null -ne $dc.critical -or $null -ne $dc.high) {
            $unassessedNaOk = $false
            Write-Host ("  Unassessed customer $($dc.name) returned non-null score/counts: m365=$($dc.m365Score) posture=$($dc.m365PostureScore) crit=$($dc.critical)") -ForegroundColor Red
        }
    }
}
$scoreMatchOk = $scoreMatchOk -and ($assessedDemoCnt -ge 3) -and $unassessedNaOk
# Missing data -> n/a (excluded from combined posture), legitimate 0% included, cross-section deduplication, linear vs exponential mode, percent scaling, mixed multi-customer avg
$m365Empty = Get-AsoM365ScoreFromResults -Results @()
$m365OnlyFailed = Get-AsoM365ScoreFromResults -Results @([pscustomobject]@{ Id = 'Roles'; Status = 'Failed'; Findings = @() })
$m365DedupRes = @(
    [pscustomobject]@{ Id = 'AuthMethods'; Status = 'Completed'; GeneratedUtc = (Get-Date).ToUniversalTime().ToString('o'); Findings = @([pscustomobject]@{ Severity = 'Critical'; Key = 'adminNoMfa'; Title = 'Admins without MFA' }) }
    [pscustomobject]@{ Id = 'UsersInventory'; Status = 'Completed'; GeneratedUtc = (Get-Date).ToUniversalTime().ToString('o'); Findings = @([pscustomobject]@{ Severity = 'Critical'; Key = 'adminNoMfa'; Title = 'Admins without MFA (dup)' }) }
    [pscustomobject]@{ Id = 'SecurityAlerts'; Status = 'Completed'; GeneratedUtc = (Get-Date).ToUniversalTime().ToString('o'); Findings = @([pscustomobject]@{ Severity = 'Critical'; Key = 'alert'; Title = 'Open alert' }) }
    [pscustomobject]@{ Id = 'SecureScore'; Status = 'Completed'; GeneratedUtc = (Get-Date).ToUniversalTime().ToString('o'); Findings = @([pscustomobject]@{ Severity = 'Medium'; Key = 'ss'; Title = 'Low secure score' }) }
)
$m365DedupSc = Get-AsoM365ScoreFromResults -Results $m365DedupRes
$m365Expected1Crit = Get-AsoHealthScoreFromFindings -Findings @([pscustomobject]@{ Severity = 'Critical' })
$linSc = Get-AsoHealthScoreFromFindings -Findings @(@(1..15) | ForEach-Object { [pscustomobject]@{ Severity = 'Critical' } }) -Mode 'linear'
$expSc = Get-AsoHealthScoreFromFindings -Findings @(@(1..15) | ForEach-Object { [pscustomobject]@{ Severity = 'Critical' } }) -Mode 'exponential'
$psLegitZero = Get-AsoPostureScore -Domain 'm365' -AlsecuroScore 0 -ExternalScore 50
$psMissingA  = Get-AsoPostureScore -Domain 'm365' -AlsecuroScore $null -ExternalScore 50
$pctFromCm   = ConvertTo-AsoPercentScale -Current 18.08 -Max 40
$pctFromFrac = ConvertTo-AsoPercentScale -Value 0.452 -UnitFraction
$pctFromNull = ConvertTo-AsoPercentScale -Value $null
$mixedRows = @(
    [pscustomobject]@{ m365Posture = (Get-AsoPostureScore -Domain 'm365' -AlsecuroScore 80 -ExternalScore 60) }
    [pscustomobject]@{ m365Posture = (Get-AsoPostureScore -Domain 'm365' -AlsecuroScore $null -ExternalScore $null) }
    [pscustomobject]@{ m365Posture = (Get-AsoPostureScore -Domain 'm365' -AlsecuroScore 40 -ExternalScore $null) }
)
$mixedSum = Get-AsoMultiCustomerPostureSummary -CustomerRows $mixedRows -Domain 'm365'
$scoreEdgeOk = ($null -eq $m365Empty.Score -and -not $m365Empty.HasData) -and
    ($null -eq $m365OnlyFailed.Score -and -not $m365OnlyFailed.HasData -and $m365OnlyFailed.FailedResults -eq 1) -and
    ($m365DedupSc.Score -eq $m365Expected1Crit -and $m365DedupSc.DuplicateCount -eq 1) -and
    ($linSc -eq 0 -and $expSc -gt 0 -and $expSc -lt 50) -and
    ($psLegitZero.Score -eq 25.0 -and $psLegitZero.Mode -eq 'combined') -and
    ($psMissingA.Score -eq 50.0 -and $psMissingA.Mode -eq 'single') -and
    ($pctFromCm -eq 45.2 -and $pctFromFrac -eq 45.2 -and $null -eq $pctFromNull) -and
    ($mixedSum.Score -eq 55.0 -and $mixedSum.IncludedCount -eq 2 -and $mixedSum.TotalCount -eq 3 -and $mixedSum.AlsecuroAvg -eq 60.0 -and $mixedSum.ExternalAvg -eq 60.0)
# 10. Azure tab separation: baseline keeps 6-category sync; MDC tab config has NO category chips/filter/matrix; MDC counts by type & risk match filtered table; old MDC category filter ignored; export columns separated per tab
$azCatSyncOk = $true
$sumCats = 0
foreach ($cn in $validAzCats) {
    $nCat = @(Get-AsoFilteredAzureFindings -Rows @($dash.azureFindings) -Source 'baseline' -Categories @($cn)).Count
    $nDirect = @($dash.azureFindings | Where-Object { $_.category -eq $cn }).Count
    if ($nCat -ne $nDirect) { $azCatSyncOk = $false }
    $sumCats += $nCat
    $nCatHigh = @(Get-AsoFilteredAzureFindings -Rows @($dash.azureFindings) -Source 'baseline' -Categories @($cn) -Severities @('High')).Count
    $nDirectHigh = @($dash.azureFindings | Where-Object { $_.category -eq $cn -and $_.severity -eq 'High' }).Count
    if ($nCatHigh -ne $nDirectHigh) { $azCatSyncOk = $false }
}
if ($sumCats -ne @($dash.azureFindings).Count) { $azCatSyncOk = $false }
$tabBaseCfg = Get-AsoAzureTabConfig -Tab 'baseline'
$tabMdcCfg  = Get-AsoAzureTabConfig -Tab 'mdcrecs'
$mdcColKeys = @($tabMdcCfg.columns | ForEach-Object { [string]$_.key })
$mdcExpKeys = @(Get-AsoFindingsExportColumns -Source 'mdcrec' | ForEach-Object { [string]$_.key })
$baseExpKeys = @(Get-AsoFindingsExportColumns -Source 'baseline' | ForEach-Object { [string]$_.key })
# Old category filter on MDC source must be ignored (returns all MDC rows); MDC filters on baseline source must be ignored (returns all baseline rows)
$mdcIgnoreCat = @(Get-AsoFilteredAzureFindings -Rows @($dash.mdcRecs) -Source 'mdcrec' -Categories @('Compute')).Count -eq @($dash.mdcRecs).Count
$baseIgnoreMdc = @(Get-AsoFilteredAzureFindings -Rows @($dash.azureFindings) -Source 'baseline' -MdcClasses @('Secrets') -Statuses @('Healthy')).Count -eq @($dash.azureFindings).Count
$mdcTypeSum = 0
foreach ($mc in 'Misconfigurations', 'Vulnerabilities', 'Secrets') {
    $nType = @(Get-AsoFilteredAzureFindings -Rows @($dash.mdcRecs) -Source 'mdcrec' -MdcClasses @($mc)).Count
    $nTypeDir = @($dash.mdcRecs | Where-Object { $_.mdcClass -eq $mc }).Count
    if ($nType -ne $nTypeDir) { $azCatSyncOk = $false }
    $mdcTypeSum += $nType
}
$mdcSevSum = 0
foreach ($sv in 'Critical', 'High', 'Medium', 'Low') {
    $nSv = @(Get-AsoFilteredAzureFindings -Rows @($dash.mdcRecs) -Source 'mdcrec' -Severities @($sv)).Count
    $nSvDir = @($dash.mdcRecs | Where-Object { $_.severity -eq $sv }).Count
    if ($nSv -ne $nSvDir) { $azCatSyncOk = $false }
    $mdcSevSum += $nSv
}
$mdcSepOk = ($tabBaseCfg.showCategoryChips -eq $true -and $tabBaseCfg.showCategoryMatrix -eq $true -and $tabBaseCfg.showMdcStrip -eq $false -and (@($tabBaseCfg.filters) -contains 'category')) -and
    ($tabMdcCfg.showCategoryChips -eq $false -and $tabMdcCfg.showCategoryMatrix -eq $false -and $tabMdcCfg.showMdcStrip -eq $true -and (@($tabMdcCfg.filters) -notcontains 'category')) -and
    ($mdcColKeys -notcontains 'category' -and $mdcColKeys -notcontains 'controlId' -and $mdcColKeys -contains 'mdcType' -and $mdcColKeys -contains 'recommendationId') -and
    ($mdcExpKeys -notcontains 'category' -and $mdcExpKeys -notcontains 'controlId' -and $mdcExpKeys -notcontains 'expected' -and $mdcExpKeys -contains 'mdcType' -and $mdcExpKeys -contains 'recommendationId' -and $baseExpKeys -contains 'category' -and $baseExpKeys -contains 'controlId') -and
    $mdcIgnoreCat -and $baseIgnoreMdc -and ($mdcTypeSum -eq @($dash.mdcRecs).Count) -and ($mdcSevSum -eq @($dash.mdcRecs).Count)
Write-Host ("Dashboard redesign: posture={0}; missingCardMetrics={1}; azUnmapped={2}; mdcMap={3}; rtMap={4}; mdcCls={5}; m365Unmapped={6}; filters={7}; export={8}; detailShape={9}; badDocUrls={10}; mdcAlertsInUnified={11}; nav={12}; scoreUnified={13}; scoreEdges={14}; azCatSync={15}; mdcSep={16}" -f $psOk, $missingCardMetrics.Count, $azCtrlUnmapped.Count, $mdcMapOk, $rtMapOk, $mdcClsOk, $m365Unmapped.Count, $fltOk, $expOk, $detOk, $badDocUrls.Count, $alMdcCount, $navOk, $scoreMatchOk, $scoreEdgeOk, $azCatSyncOk, $mdcSepOk)
if (-not ($psOk -and $missingCardMetrics.Count -eq 0 -and $azCtrlUnmapped.Count -eq 0 -and $mdcMapOk -and $rtMapOk -and $mdcClsOk -and $m365Unmapped.Count -eq 0 -and $fltOk -and $expOk -and $detOk -and $badDocUrls.Count -eq 0 -and $alMdcCount -gt 0 -and $navOk -and $scoreMatchOk -and $scoreEdgeOk -and $azCatSyncOk -and $mdcSepOk)) {
    if ($missingCardMetrics.Count) { Write-Host ("  missing card metrics: $($missingCardMetrics -join ', ')") -ForegroundColor Red }
    if ($azCtrlUnmapped.Count) { Write-Host ("  unmapped Azure controls: $($azCtrlUnmapped -join ', ')") -ForegroundColor Red }
    if (-not $rtMapOk) { Write-Host "  resource type mapping check failed" -ForegroundColor Red }
    if (-not $mdcClsOk) { Write-Host "  MDC classification check failed" -ForegroundColor Red }
    if ($m365Unmapped.Count) { Write-Host ("  unmapped M365 assessments: $($m365Unmapped -join ', ')") -ForegroundColor Red }
    if ($badDocUrls.Count) { Write-Host ("  bad doc URLs: $($badDocUrls -join ', ')") -ForegroundColor Red }
    if (-not $navOk) { Write-Host "  nav config check failed: ws=$($wsItems -join ',') sa=$($saItems -join ',')" -ForegroundColor Red }
    if (-not $scoreEdgeOk) { Write-Host "  score edge check failed: empty=$($m365Empty.Score) dedup=$($m365DedupSc.Score)/$m365Expected1Crit lin=$linSc exp=$expSc pct=$pctFromCm/$pctFromFrac mixed=$($mixedSum.Score)/$($mixedSum.IncludedCount)" -ForegroundColor Red }
    if (-not $azCatSyncOk) { Write-Host "  Azure category count sync check failed" -ForegroundColor Red }
    if (-not $mdcSepOk) { Write-Host "  MDC tab separation check failed: ignoreCat=$mdcIgnoreCat ignoreMdc=$baseIgnoreMdc mdcCols=$($mdcColKeys -join ',') mdcExp=$($mdcExpKeys -join ',')" -ForegroundColor Red }
    Write-Host '  Dashboard redesign check FAILED' -ForegroundColor Red; $fail++
}
# ---- Re-authentication: role errors collapse, silent Azure never fatal, code exchange before the 'complete' page ----
$raR = [pscustomobject]@{ TenantName = 'Role Co'; Status = 'Completed'; Notes = (New-Object System.Collections.Generic.List[string]) }
Add-AsoSafe $raR 'Users' { throw 'HTTP 403: Authentication_RequestFromUnsupportedUserRole' }
Add-AsoSafe $raR 'Intune' { throw 'HTTP 403: One of the following roles is required: Intune Administrator' }
Add-AsoSafe $raR 'Secure Score' { throw 'HTTP 401: user does not have valid roles' }
Add-AsoSafe $raR 'Other' { throw 'HTTP 500: boom' }
$raRoleOk = ($raR.Notes.Count -eq 2) -and ([string]$raR.Notes[0] -match 'Affected: Users, Intune, Secure Score$') -and ($raR.Status -eq 'Partial')
$raShort = Get-AsoAadstsShort '{"error":"invalid_grant","error_description":"AADSTS70043: The refresh token has expired due to sign-in frequency checks by conditional access.\r\nTrace ID: 123"}'
$raShortOk = $raShort -like 'AADSTS70043: The refresh token has expired*' -and $raShort -notmatch 'Trace'
$raOrig = ${function:Invoke-AsoBrowserSignIn}; $script:raCalls = @()
$raJwt = 'e30.' + ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"preferred_username":"a@x.example","tid":"t1"}')).TrimEnd('=').Replace('+', '-').Replace('/', '_')) + '.s'
function Invoke-AsoBrowserSignIn { param($ClientId, $Scopes, $Authority, $LoginHint, $Prompt, $TimeoutSeconds, $StepTitle, $StepText) $script:raCalls += [string]$Prompt; if ($Prompt -eq 'none') { throw 'AADSTS7000112: Application is disabled.' }; [pscustomobject]@{ id_token = $raJwt; access_token = 'a'; refresh_token = 'r'; expires_in = 3600 } }
$raSil = Connect-AsoAzure -TenantId '11111111-aaaa-bbbb-cccc-000000000001' -LoginHint 'a@x.example' -Silent
$raSilWhy = [string](Get-AsoAuthState)['AzureSilentWhy|11111111-aaaa-bbbb-cccc-000000000001']
$script:raCalls = @(); $raInt = Connect-AsoAzure -TenantId '11111111-aaaa-bbbb-cccc-000000000001' -LoginHint 'a@x.example'
$raAzOk = ($null -eq $raSil) -and ($raSilWhy -match 'AADSTS7000112') -and ($raInt -eq 'a@x.example') -and (($script:raCalls -join ',') -eq 'none,')
Set-Item function:Invoke-AsoBrowserSignIn $raOrig
(Get-AsoAuthState).Sessions.Remove('Arm|11111111-aaaa-bbbb-cccc-000000000001'); (Get-AsoAuthState).Tokens.Remove('Arm|11111111-aaaa-bbbb-cccc-000000000001|arm')
# real loopback listener: the browser gets a code, the token exchange fails -> page must NOT say 'complete', silent -> InteractionRequired
$raPages = New-Object System.Collections.Generic.List[object]
function xdg-open { param($u) $q = [uri]$u; $st = ([regex]::Match($q.Query, 'state=([^&]+)')).Groups[1].Value; $rd = [uri]::UnescapeDataString(([regex]::Match($q.Query, 'redirect_uri=([^&]+)')).Groups[1].Value); $hc = New-Object Net.Http.HttpClient; $raPages.Add($hc.GetStringAsync("$($rd)?code=c1&state=$st")) }
function Invoke-RestMethod { throw 'AADSTS65001: The user or administrator has not consented to use the application.' }
$raEx1 = ''; try { [void](Invoke-AsoBrowserSignIn -ClientId 'c' -Scopes @('https://management.azure.com/user_impersonation') -Authority 't' -LoginHint 'a' -Prompt 'none' -TimeoutSeconds 15 -StepTitle 'Step 2 of 2 complete - all done') } catch { $raEx1 = $_.Exception.Message }
$raPg1 = ''; try { $raPg1 = $raPages[0].GetAwaiter().GetResult() } catch { }
$raEx2 = ''; try { [void](Invoke-AsoBrowserSignIn -ClientId 'c' -Scopes @('https://management.azure.com/user_impersonation') -Authority 't' -Prompt 'select_account' -TimeoutSeconds 15 -StepTitle 'Step 2 of 2 complete - all done') } catch { $raEx2 = $_.Exception.Message }
$raPg2 = ''; try { $raPg2 = $raPages[1].GetAwaiter().GetResult() } catch { }
Remove-Item function:xdg-open, function:Invoke-RestMethod
$raLoopOk = ($raEx1 -like 'InteractionRequired: AADSTS65001*') -and ($raPg1 -match 'Azure was not connected silently') -and ($raPg1 -notmatch 'Step 2 of 2 complete') -and ($raEx2 -match 'approve') -and ($raPg2 -match 'Sign-in was not completed') -and ($raPg2 -notmatch 'Step 2 of 2 complete')
Write-Host ("Re-auth: role notes collapsed={0}; AADSTS short={1}; silent Azure fallback={2}; exchange-before-page={3}" -f $raRoleOk, $raShortOk, $raAzOk, $raLoopOk)
if (-not ($raRoleOk -and $raShortOk -and $raAzOk -and $raLoopOk)) { Write-Host '  re-auth check FAILED' -ForegroundColor Red; $raR.Notes | ForEach-Object { Write-Host "   $_" }; Write-Host "   short=$raShort; calls=$($script:raCalls -join ','); why=$raSilWhy; ex1=$raEx1; ex2=$raEx2"; Write-Host "   pg1=$($raPg1.Length) $(if ($raPg1 -match '<h1>([^<]+)') { $Matches[1] })"; Write-Host "   pg2=$(if ($raPg2 -match '<h1>([^<]+)') { $Matches[1] })"; $fail++ }
# ---- Sign-in follow-ups: Azure + Exchange / Purview connect silently after the Microsoft 365 sign-in ----
$fuOrig = ${function:Invoke-AsoBrowserSignIn}; $script:fuMode = 'ok'; $script:fuCalls = @()
function Invoke-AsoBrowserSignIn { param($ClientId, $Scopes, $Authority, $LoginHint, $Prompt, $TimeoutSeconds, $StepTitle, $StepText, [switch]$RedirectNoSlash) $script:fuCalls += "$Prompt|$StepTitle"; if ($script:fuMode -eq 'noipps' -and $ClientId -eq $script:AsoIppsClient) { throw 'InteractionRequired: AADSTS50076: MFA required' }; [pscustomobject]@{ id_token = $raJwt; access_token = 'a'; refresh_token = 'r'; expires_in = 3600 } }
$fuT = '22222222-aaaa-bbbb-cccc-000000000002'
$fu1 = Connect-AsoFollowUps -TenantId $fuT -LoginHint 'a@x.example'
$fuOk1 = (-not $fu1) -and (Get-AsoAuthState).Sessions.ContainsKey("Ipps|$fuT") -and (Get-AsoAuthState).Sessions.ContainsKey("Arm|$fuT") -and (($script:fuCalls -join ';') -match 'none\|Step 2 complete.*;none\|Step 3 complete')
(Get-AsoAuthState).Sessions.Remove("Ipps|$fuT"); $script:fuMode = 'noipps'; $script:fuCalls = @()
$fu2 = Connect-AsoFollowUps -TenantId $fuT -LoginHint 'a@x.example'
$fuWhy = Get-AsoIppsWhyText ([pscustomobject]@{ TenantId = $fuT })
$fuOk2 = ($fu2 -match 'Exchange / Purview \(AADSTS50076') -and -not (Get-AsoAuthState).Sessions.ContainsKey("Ipps|$fuT") -and ($fuWhy -match 'AADSTS50076') -and @($script:fuCalls | Where-Object { $_ -notlike 'none|*' }).Count -eq 0
$script:fuCalls = @(); $fu3 = Connect-AsoFollowUps -TenantId 'aaaaaaaa-0000-0000-0000-00000000000a' -LoginHint 'p@partner.example' -Partner
$fuOk3 = ($script:fuCalls.Count -eq 2) -and @($script:fuCalls | Where-Object { $_ -like 'none|*GDAP*' }).Count -eq 2   # 1.1.23: partner = Azure AND Exchange / Purview, both silent (like CIPP: one partner sign-in)
Set-Item function:Invoke-AsoBrowserSignIn $fuOrig
foreach ($k in "Arm|$fuT", "Ipps|$fuT") { (Get-AsoAuthState).Sessions.Remove($k) }
$fuEx = Invoke-AsoExchangeAssessment -Tenant ([pscustomobject]@{ TenantId = $fuT; DisplayName = 'FU Co'; Source = 'Direct'; DefaultDomain = 'fu.example' }) -Config (Get-AsoConfig)
$fuNoteOk = ($fuEx.Status -eq 'Unavailable') -and (@($fuEx.Notes) -join ' ') -match 'connects by itself when you sign in.*AADSTS50076'
Write-Host ("Sign-in follow-ups: all connected silently={0}; Exchange refused -> reported, no window={1}; partner = Azure + Exchange={2}; report note explains={3}" -f $fuOk1, $fuOk2, $fuOk3, $fuNoteOk)
if (-not ($fuOk1 -and $fuOk2 -and $fuOk3 -and $fuNoteOk)) { Write-Host '  sign-in follow-up check FAILED' -ForegroundColor Red; Write-Host "   fu1=$fu1; fu2=$fu2; calls=$($script:fuCalls -join ' ; '); notes=$(@($fuEx.Notes) -join ' | ')"; $fail++ }
# ---- Purview run log -> result rows for the GUI (no console text) ----
$pvLt = (Get-AsoCustomers | Where-Object { $_.Source -ne 'Demo' } | Select-Object -First 1); if (-not $pvLt) { $pvLt = $rt }
$pvLf = Get-AsoPurviewLogFile 'run' $pvLt.TenantId
Set-Content -LiteralPath $pvLf -Value ("Connecting to Security & Compliance...`r`nExists         Audit log: Unified audit log already on`r`n##ROW##{""Area"":""Audit log"",""Name"":""Unified audit log"",""Outcome"":""Exists"",""Detail"":""already on""}`r`n##ROW##{""Area"":""DLP policy"",""Name"":""BP-ALSO-DLP"",""Outcome"":""Would create"",""Detail"":""""}`r`nDone in 9 s: 1 created / changed`r`n##DONE##") -Encoding UTF8
$pvLog = Api-PurviewLog @{ kind = 'run'; tenants = [string]$pvLt.TenantId }; $pvL1 = @($pvLog.logs)[0]
$pvLogOk = $pvL1.done -and @($pvL1.rows).Count -eq 2 -and $pvL1.rows[1].outcome -eq 'Would create' -and $pvL1.text -notmatch '##ROW##' -and $pvL1.text -match 'Done in 9 s'
Remove-Item -LiteralPath $pvLf -Force -ErrorAction SilentlyContinue
Write-Host ("Purview run view: rows parsed={0}" -f $pvLogOk)
if (-not $pvLogOk) { Write-Host '  Purview run log check FAILED' -ForegroundColor Red; $pvL1 | Format-List | Out-String | Write-Host; $fail++ }
# ---- Background jobs only load the module files: a job script must never call a function that exists only in src/Server ----
$bjMod = @{}; foreach ($f in @(Get-AsoModuleFiles -Root $root) + @((Join-Path $root 'src/Core/Common.ps1'), (Join-Path $root 'src/Core/Runner.ps1'))) { ([Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$null)).FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $bjMod[$_.Name] = 1 } }
$bjSrv = @{}; $bjBad = @()
$bjAsts = @(Get-ChildItem (Join-Path $root 'src/Server') -Filter *.ps1 | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Ast = [Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$null) } })
foreach ($x in $bjAsts) { $x.Ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { if (-not $bjMod[$_.Name]) { $bjSrv[$_.Name] = 1 } } }
foreach ($x in $bjAsts) {
    foreach ($cmd in $x.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -in 'Add-AsoWebJob', 'Start-AsoAsync', 'Start-AsoJob' }, $true)) {
        $els = @($cmd.CommandElements)
        for ($i = 1; $i -lt $els.Count; $i++) {
            if ($els[$i] -isnot [Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
            if ($els[$i - 1] -is [Management.Automation.Language.CommandParameterAst] -and $els[$i - 1].ParameterName -eq 'OnDone') { continue }   # OnDone runs on the server thread
            foreach ($u in $els[$i].FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true)) { $n = $u.GetCommandName(); if ($n -and $bjSrv[$n]) { $bjBad += "$($x.Name):$($u.Extent.StartLineNumber) $n" } }
        }
    }
}
Write-Host ("Background jobs: server-only functions called from job scripts={0}" -f ($bjBad -join ', '))
if ($bjBad.Count) { Write-Host '  background job check FAILED' -ForegroundColor Red; $fail++ }
# ---- Missing data must never look good: refused reads give n/a (not 0), a fully refused run keeps the last good result, refused $batch items are reported ----
$mdT = @(Get-AsoCustomers | Where-Object { $_.Source -eq 'Demo' })[0]; Set-AsoDemoTenant $mdT; $script:AsoCurrentTenantId = $mdT.TenantId
$mdHandlerOk = { param($m, $u, $b) Invoke-AsoDemoHandler $m $u $b }
$script:mdPats = @('/reports/authenticationMethods', '/authentication/methods', '/identity/conditionalAccess/policies', 'appRoleAssignments', '/deviceManagement/managedDevices', '/security/alerts_v2')
function script:Test-MdFault([string]$u) { foreach ($p in $script:mdPats) { if ($u -match [regex]::Escape($p)) { return $true } }; $false }
$mdCaBefore = Get-AsoResult $mdT.TenantId 'ConditionalAccess'
Set-AsoHttpHandler { param($m, $u, $b)
    if ($u -match '\$batch') { $resp = @(foreach ($r in @($b.requests)) { if (Test-MdFault ([string]$r.url)) { @{ id = $r.id; status = 403; body = @{ error = @{ code = 'Forbidden'; message = 'Authentication_RequestFromUnsupportedUserRole' } } } } else { @{ id = $r.id; status = 200; body = (Invoke-AsoDemoHandler 'GET' ('https://graph.microsoft.com/v1.0' + $r.url) $null) } } }); return (ConvertTo-DemoObj @{ responses = $resp }) }
    if (Test-MdFault $u) { $e = New-Object System.Exception("HTTP 403 $m $(($u -split '\?')[0]) {`"error`":{`"code`":`"Forbidden`",`"message`":`"Authentication_RequestFromUnsupportedUserRole`"}}"); $e.Data['StatusCode'] = 403; throw $e }
    Invoke-AsoDemoHandler $m $u $b }
$mdRs = @(Invoke-AsoTenantAssessment -Tenant $mdT -Config (Get-AsoConfig) -Assessments @('AuthMethods', 'ConditionalAccess', 'EnterpriseApps', 'Devices', 'SecurityAlerts'))
Set-AsoHttpHandler $mdHandlerOk
$mdK = @{}; foreach ($r in $mdRs) { foreach ($k in $r.Kpis) { $mdK["$($r.Id).$($k.Key)"] = $k.Value } }
$mdNa = ($null -eq $mdK['AuthMethods.adminNoMfa']) -and ($null -eq $mdK['Devices.nonCompliant']) -and ($null -eq $mdK['Devices.unmanagedEntra']) -and ($null -eq $mdK['SecurityAlerts.openHighCritical'])
$mdCaAfter = Get-AsoResult $mdT.TenantId 'ConditionalAccess'
$mdKept = $mdCaBefore -and ([string]$mdCaAfter.GeneratedUtc -eq [string]$mdCaBefore.GeneratedUtc) -and $mdCaAfter.LastRefreshError
$mdEa = @($mdRs | Where-Object Id -eq 'EnterpriseApps')[0]; $mdBatch = ($mdEa.Status -eq 'Partial') -and ((@($mdEa.Notes) -join ' ') -match "could not be read \(HTTP 403")
[void](Invoke-AsoTenantAssessment -Tenant $mdT -Config (Get-AsoConfig) -Assessments @('AuthMethods', 'ConditionalAccess', 'EnterpriseApps', 'Devices', 'SecurityAlerts'))   # good data back for the checks that follow / the next run
$mdAllR = New-AsoResult -Id 'X' -Title 'X' -Tenant $mdT; Add-AsoSafe $mdAllR 'A' { throw 'HTTP 403 Forbidden' }; Add-AsoSafe $mdAllR 'B' { throw 'HTTP 401' }
$mdAllFailed = ($mdAllR._Sections.failed -eq 2 -and $mdAllR._Sections.ok -eq 0)
Write-Host ("Missing data: refused reads -> n/a={0}; CA kept last good result={1}; refused batch items noted={2}; all sections failed detected={3}" -f $mdNa, [bool]$mdKept, $mdBatch, $mdAllFailed)
if (-not ($mdNa -and $mdKept -and $mdBatch -and $mdAllFailed)) { Write-Host '  missing-data check FAILED' -ForegroundColor Red; Write-Host ($mdK.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' '; $fail++ }
# ---- Sign-in / consent: GDAP never gets stuck, partner expiry is flagged once, every permission comes from ONE list ----
$auH = $script:AsoHttpHandler; Set-AsoHttpHandler $null
$auSt = Get-AsoAuthState; $auP = 'aaaaaaaa-0000-0000-0000-00000000000p'; $auC = 'cccccccc-0000-0000-0000-00000000000c'
$auT = [pscustomobject]@{ TenantId = $auC; DisplayName = 'Gdap Test'; Source = 'GDAP'; Via = $auP; SignedInAs = 'adm@partner.example' }
$auJwt = 'e30.' + ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"preferred_username":"adm@partner.example","tid":"' + $auP + '"}')).TrimEnd('=').Replace('+', '-').Replace('/', '_')) + '.s'
$auOrigBs = ${function:Invoke-AsoBrowserSignIn}
function Invoke-AsoBrowserSignIn { param($ClientId, $Scopes, $Authority, $LoginHint, $Prompt, $TimeoutSeconds, $StepTitle, $StepText) [pscustomobject]@{ id_token = $auJwt; access_token = 'at'; refresh_token = 'rt-cust'; expires_in = 3600 } }
$auSt.Sessions["Graph|$auP"] = @{ RefreshToken = 'rt-partner'; Account = 'adm@partner.example'; HomeTenantId = $auP }
$auSt.Sessions["Graph|$auC"] = @{ RefreshToken = 'rt-old'; Account = 'x'; HomeTenantId = $auP }; $auSt.NeedsReauth["Graph|$auC"] = 'AADSTS700082'
$auApp0 = Get-AsoLocalSetting 'assessmentAppId' ''; Set-AsoLocalSetting 'assessmentAppId' 'alsecuro-test-app'   # GDAP approves the ALSecuro app only (1.1.23)
Grant-AsoConsent -Tenant $auT -Kind Graph
Set-AsoLocalSetting 'assessmentAppId' $auApp0
$au1 = (-not $auSt.Sessions.ContainsKey("Graph|$auC")) -and (-not $auSt.NeedsReauth.ContainsKey("Graph|$auC")) -and (Get-AsoSessionState $auT) -eq 'signed-in'
Set-Item function:Invoke-AsoBrowserSignIn $auOrigBs
# an old customer session that expired falls back to the partner sign-in
$script:auCalls = @()
function Invoke-RestMethod { param($TimeoutSec, $Method, $Uri, $Body) $script:auCalls += "$($Body.refresh_token)@$(([uri]$Uri).Segments[1].TrimEnd('/'))"
    if ($Body.refresh_token -eq 'rt-old') { $e = [Exception]::new('bad'); $er = [Management.Automation.ErrorRecord]::new($e, 'x', 'NotSpecified', $null); $er.ErrorDetails = [Management.Automation.ErrorDetails]::new('{"error":"invalid_grant","error_description":"AADSTS700082: The refresh token has expired due to inactivity."}'); throw $er }
    [pscustomobject]@{ access_token = 'at-ok'; refresh_token = $Body.refresh_token; expires_in = 3600 } }
$auSt.Sessions["Graph|$auC"] = @{ RefreshToken = 'rt-old'; Account = 'x'; HomeTenantId = $auP }; $auSt.Tokens.Clear()
$au2tok = ''; try { $au2tok = Get-AsoToken -Tenant $auT -Resource graph } catch { $au2tok = "ERR $($_.Exception.Message)" }
$au2 = ($au2tok -eq 'at-ok') -and -not $auSt.Sessions.ContainsKey("Graph|$auC") -and (($script:auCalls -join ',') -match "rt-partner@$auC")
# partner sign-in expired (sign-in frequency): flagged ONCE on the partner, not as a customer block
function Invoke-RestMethod { param($TimeoutSec, $Method, $Uri, $Body) $e = [Exception]::new('bad'); $er = [Management.Automation.ErrorRecord]::new($e, 'x', 'NotSpecified', $null); $er.ErrorDetails = [Management.Automation.ErrorDetails]::new('{"error":"invalid_grant","error_description":"AADSTS70043: The refresh token has expired due to sign-in frequency checks by conditional access."}'); throw $er }
$auSt.Tokens.Clear(); $script:AsoPartnerCheck = @{}
$au3e = ''; try { [void](Get-AsoToken -Tenant $auT -Resource graph) } catch { $au3e = $_.Exception.Message }
$au3 = ($au3e -like 'NeedsReauth:*partner*') -and $auSt.NeedsReauth.ContainsKey("Graph|$auP") -and (Get-AsoSessionState $auT) -eq 'partner-reauth'
# the CUSTOMER refuses (its own MFA / CA) while the partner sign-in works: only that customer is blocked
$auSt.NeedsReauth.Clear(); $script:AsoPartnerCheck = @{}
function Invoke-RestMethod { param($TimeoutSec, $Method, $Uri, $Body) if ($Uri -match $auC) { $e = [Exception]::new('bad'); $er = [Management.Automation.ErrorRecord]::new($e, 'x', 'NotSpecified', $null); $er.ErrorDetails = [Management.Automation.ErrorDetails]::new('{"error":"interaction_required","error_description":"AADSTS50076: Due to a configuration change made by your administrator, you must use multi-factor authentication."}'); throw $er }; [pscustomobject]@{ access_token = 'at-p'; refresh_token = 'rt-partner'; expires_in = 3600 } }
$au4e = ''; try { [void](Get-AsoToken -Tenant $auT -Resource graph) } catch { $au4e = $_.Exception.Message }
$au4 = ($au4e -like 'CustomerSignInBlocked:*') -and -not $auSt.NeedsReauth.ContainsKey("Graph|$auP")
Remove-Item function:Invoke-RestMethod
$auSt.Sessions.Remove("Graph|$auP"); $auSt.Sessions.Remove("Graph|$auC"); $auSt.NeedsReauth.Clear(); $auSt.Tokens.Clear(); Set-AsoHttpHandler $auH
# every Graph path an assessment calls is covered by the permissions of ITS section (onboarding asks for the union of all sections)
$auNeed = [ordered]@{ '/reports/get' = 'Reports.Read.All'; 'userRegistrationDetails' = 'AuditLog.Read.All'; 'roleManagementPolicies' = 'RoleManagementPolicy.Read.Directory'; 'identityProtection/riskyUsers' = 'IdentityRiskyUser.Read.All'; 'riskDetections' = 'IdentityRiskEvent.Read.All'
    'security/alerts_v2' = 'SecurityAlert.Read.All'; 'security/incidents' = 'SecurityIncident.Read.All'; 'secureScores' = 'SecurityEvents.Read.All'; 'runHuntingQuery' = 'ThreatHunting.Read.All'; 'deviceManagement/managedDevices' = 'DeviceManagementManagedDevices.Read.All'
    'identity/conditionalAccess' = 'Policy.Read.All'; 'roleManagement/directory' = 'RoleManagement.Read.Directory'; 'oauth2PermissionGrants' = 'DelegatedPermissionGrant.Read.All'; 'deviceManagement/roleScopeTags' = 'DeviceManagementRBAC.Read.All' }
$auGaps = @()
foreach ($f in Get-ChildItem (Join-Path $root 'src/Assessments') -Filter *.ps1) {
    $txt = Get-Content -LiteralPath $f.FullName -Raw; $rid = ([regex]::Match($txt, "New-AsoResult -Id '([A-Za-z]+)'")).Groups[1].Value
    if (-not $rid -or -not $script:AsoSectionScopes.ContainsKey($rid) -or $rid -in 'Exchange', 'Purview') { continue }
    $have = @(Get-AsoReadScopesFor @($rid))
    foreach ($k in $auNeed.Keys) { if ($txt -match [regex]::Escape($k) -and $have -notcontains $auNeed[$k]) { $auGaps += "$rid needs $($auNeed[$k]) ($k)" } }
}
$auAll = @(Get-AsoAllReadScopes); $auApp = @(Get-AsoAppScopesFor 'Assessment'); $auAppW = @(Get-AsoAppScopesFor 'Enforce')
$auAppOk = -not @($auAll | Where-Object { $_ -notin $auApp }).Count -and -not @(@($script:AsoWriteScopeByType.Values | ForEach-Object { $_ }) | Where-Object { $_ -notin $auAppW }).Count
(Get-AsoBadScopes)['made.up.scope'] = $true; $auBad = (Get-AsoAuthState).BadScopes['made.up.scope'] -eq $true; (Get-AsoBadScopes).Remove('made.up.scope')
Write-Host ("Sign-in GDAP/direct: GDAP consent keeps partner path={0}; expired old customer session -> partner={1}; partner expiry flagged on partner={2}; customer MFA only blocks that customer={3}; section permission gaps={4}; own apps carry every scope={5}; refused scope shared={6}" -f $au1, $au2, $au3, $au4, ($auGaps -join '; '), $auAppOk, $auBad)
if (-not ($au1 -and $au2 -and $au3 -and $au4 -and -not $auGaps.Count -and $auAppOk -and $auBad)) { Write-Host "  sign-in check FAILED (au2tok=$au2tok calls=$($script:auCalls -join ',') au3e=$au3e au4e=$au4e)" -ForegroundColor Red; $fail++ }
# ---- Purview in Clone & Backup: golden copy (labels + sublabels, label policy, retention, DLP with several rules) -> empty tenant -> in desired state -> undo; backup round trip ----
$pvG = @(Get-AsoCustomers) | Where-Object DisplayName -like 'Northwind*'; $pvTg = @(Get-AsoCustomers) | Where-Object DisplayName -like 'Contoso*'
Set-AsoDemoTenant $pvG; $script:AsoCurrentTenantId = $pvG.TenantId
$pvDoc = Export-AsoTenantSnapshot -Tenant $pvG -Mode Portable -Name 'Purview golden' -Types @(Get-AsoAllCloneTypes | Where-Object { $_.Id -like 'Pv*' } | ForEach-Object { $_.Id })
$pvBk = Export-AsoTenantSnapshot -Tenant $pvG -Mode Backup -Types @(Get-AsoAllCloneTypes | Where-Object { $_.Id -like 'Pv*' } | ForEach-Object { $_.Id })
$pvBkOk = -not @(Test-AsoTenantAgainstSnapshot -Tenant $pvG -Snapshot $pvBk | Where-Object { $_.State -ne 'InDesiredState' }).Count
$pvSub = $pvDoc.resources | Where-Object { $_.type -like '*/PvSensitivitySubLabel' } | Select-Object -First 1
$pvDlp = $pvDoc.resources | Where-Object { $_.key -eq 'ALSO - Financial data' }
$pvPortOk = $pvSub -and ([string]($pvSub.properties | ConvertTo-Json -Depth 9 -Compress) -notmatch 'cfo@') -and ([string]($pvSub.properties | ConvertTo-Json -Depth 9 -Compress) -match '@default') -and @($pvDlp.properties.rules).Count -eq 2 -and ([string]($pvDlp.properties | ConvertTo-Json -Depth 9 -Compress) -notmatch 'compliance@')
Set-AsoDemoTenant $pvTg; $script:AsoCurrentTenantId = $pvTg.TenantId
$pvR1 = @(Test-AsoTenantAgainstSnapshot -Tenant $pvTg -Snapshot $pvDoc); $pvAp = @(Invoke-AsoCloneApply -Tenant $pvTg -Rows $pvR1 -Snapshot $pvDoc)
$pvR2 = @(Test-AsoTenantAgainstSnapshot -Tenant $pvTg -Snapshot $pvDoc)
$pvRp = Get-AsoRestorePoints $pvTg | Select-Object -First 1; $pvUn = @(Undo-AsoCloneApply -Tenant $pvTg -RestorePointFile $pvRp.File)
$pvR3 = @(Test-AsoTenantAgainstSnapshot -Tenant $pvTg -Snapshot $pvDoc)
$pvOk = $pvBkOk -and $pvPortOk -and $pvDoc.resources.Count -ge 8 -and @($pvAp | Where-Object Outcome -eq 'Failed').Count -eq 0 -and -not @($pvR2 | Where-Object { $_.State -ne 'InDesiredState' }).Count -and -not @($pvUn | Where-Object Outcome -eq 'Failed').Count -and (($pvR1 | ForEach-Object { $_.State }) -join ',') -eq (($pvR3 | ForEach-Object { $_.State }) -join ',')
Write-Host ("Purview clone: {0} resources, portable (people dropped, own domain tokenised, all DLP rules)={1}, applied={2}, in desired state after apply={3}, undo restores={4}, backup round trip={5}" -f $pvDoc.resources.Count, $pvPortOk, (($pvAp | Group-Object Outcome | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '), (-not @($pvR2 | Where-Object { $_.State -ne 'InDesiredState' }).Count), ((($pvR1 | ForEach-Object { $_.State }) -join ',') -eq (($pvR3 | ForEach-Object { $_.State }) -join ',')), $pvBkOk)
if (-not $pvOk) { @($pvR2 | Where-Object { $_.State -ne 'InDesiredState' }) | ForEach-Object { Write-Host "   $($_.Type) $($_.Name) $($_.State) $($_.Detail)" }; Write-Host '  Purview clone check FAILED' -ForegroundColor Red; $fail++ }
# ---- server licences: never from the user plan alone; MDBS / MDES / DFS per the ALSO server guides, mixing reported ----
$slP = { param($base, $rank, $srv, $dfs, $caps) [pscustomobject]@{ Base = $base; BaseLabel = $base; BaseRank = $rank; Capabilities = @($caps); Servers = @($srv | ForEach-Object { [pscustomobject]@{ Id = $_; Label = $_; Sku = 'x'; Purchased = 1; Assigned = 1 } }); AzureServers = [pscustomobject]@{ State = $dfs; Plans = @('P2'); Subscriptions = @(); Detail = '' } } }
$sl1 = Get-AsoServerLicence (& $slP 'E5' 5 @() 'Off' @()) 'Windows Server'
$sl2 = Get-AsoServerLicence (& $slP 'BP' 3 @('MDBS') 'Off' @()) 'Windows Server'
$sl3 = Get-AsoServerLicence (& $slP 'E3' 4 @('MDES') 'Off' @()) 'Windows Server'
$sl4 = Get-AsoServerLicence (& $slP 'F3' 2 @('MDES') 'Off' @()) 'Linux'
$sl5 = Get-AsoServerLicence (& $slP 'F3' 2 @('MDES') 'Off' @()) 'Windows Server'
$sl6 = Get-AsoServerLicence (& $slP 'BP' 3 @() 'On' @()) 'Windows Server'
$sl7 = Get-AsoServerLicence (& $slP 'E5' 5 @('MDES') 'On' @()) 'Windows Server'
$sl8 = Get-AsoServerLicence (& $slP 'E3' 4 @('MDBS') 'Off' @()) 'Windows Server'
$famW = Get-AsoPackageFamily 'WindowsServer'; $rec1 = Resolve-AsoPackageTier -Family $famW -Profile (& $slP 'E5' 5 @() 'NotConnected' @())
$slOk = (-not $sl1.Tag) -and $sl2.Tag -eq 'MDBS' -and $sl3.Tag -eq 'MDES' -and $sl4.Tag -eq 'MDES' -and (-not $sl5.Tag) -and $sl6.Tag -eq 'DFS' -and $sl7.Tag -eq 'MDES' -and $sl7.Warn -match 'mixing' -and (-not $sl8.Tag) -and $sl8.Warn -match 'Business Premium' -and -not $rec1.Eligible -and $rec1.Evidence -match 'not covered by user licences'
$skuMap = (Get-AsoLicMap).servers.skus; $hitSku = { param($sku) foreach ($e in $skuMap) { if (Test-AsoAnyLike $sku $e.skuPatterns) { return $e.id } }; '' }
$slSku = (& $hitSku 'MDATP_Server') -eq 'MDES' -and (& $hitSku 'MDE_SMB_SERVERS') -eq 'MDBS' -and (& $hitSku 'WIN_DEF_ATP') -eq '' -and (& $hitSku 'MDE_SMB') -eq '' -and (& $hitSku 'MDATP_XPLAT') -eq ''
Write-Host ("Server licences: E5 alone -> none={0}; BP+MDBS={1}; E3+MDES={2}; Linux F3+MDES={3}; Windows F3+MDES -> none={4}; DFS={5}; mixed warned={6}; MDBS without BP warned={7}; package not offered without a server licence={8}; SKU names (MDATP_Server -> MDES, client SKUs ignored)={9}" -f (-not $sl1.Tag), $sl2.Tag, $sl3.Tag, $sl4.Tag, (-not $sl5.Tag), $sl6.Tag, [bool]($sl7.Warn -match 'mixing'), [bool]($sl8.Warn), (-not $rec1.Eligible), $slSku)
if (-not ($slOk -and $slSku)) { Write-Host '  server licence check FAILED' -ForegroundColor Red; $fail++ }
# ---- report "How to fix": automatic in ALSecuro (app link) or manual steps with tenant portal links ----
$fxT = @(Get-AsoCustomers)[0]; $fxTs = Add-AsoReportFixes -Result (Get-AsoResult $fxT.TenantId 'TenantSettings')
$fxAuto = @($fxTs.Findings | Where-Object { $_.Fix.Mode -eq 'auto' -and $_.Fix.App.Href -like "/#packages?fix=settings&t=$($fxT.TenantId)" }).Count
$fxMan = @($fxTs.Findings | Where-Object { $_.Fix.Mode -eq 'manual' -and @($_.Fix.Steps).Count })
$fxLinks = -not @($fxTs.Findings | ForEach-Object { @($_.Fix.Links) } | Where-Object { $_.Url -match '^https://(entra|intune)\.microsoft\.com/#' }).Count   # every Entra / Intune link opens in the customer's tenant
$fxCol = [bool](@($fxTs.Tables | Where-Object Id -eq 'settings')[0].Columns | Where-Object key -eq 'AsoFix')
$fxStored = -not (Get-AsoResult $fxT.TenantId 'TenantSettings').Findings[0].PSObject.Properties['Fix']   # the stored result is not changed
$fxAz = Get-AsoResult $fxT.TenantId 'AzureBaseline'; $fxAzOk = $true; if ($fxAz) { $fxA = Add-AsoReportFixes -Result $fxAz; $fxAzOk = @($fxA.Findings | Where-Object { $_.Fix.Mode -in 'auto', 'partial' -and $_.Fix.App.Href -like '/#packages?fix=azure*' }).Count -ge 1 }
$fxReg = @(Get-AsoTSettingRegistry | ForEach-Object { [string]$_.key }); $fxNew = -not @('TS-CONSENT-WF', 'TS-GUESTOWN', 'TS-SYSPREF', 'TS-REPORT-SUSP', 'TS-TAP', 'TS-RISKY-CONSENT' | Where-Object { $fxReg -notcontains $_ }).Count
$fxUrl = (ConvertTo-AsoTenantPortalUrl 'https://portal.azure.com/#view/X' 'abc') -eq 'https://portal.azure.com/#@abc/view/X' -and (ConvertTo-AsoTenantPortalUrl 'https://security.microsoft.com/x?a=1' 'abc') -eq 'https://security.microsoft.com/x?a=1&tid=abc'
Write-Host ("Report fixes: tenant settings automatic={0}, manual with steps={1}, tenant links={2}, table column={3}, stored result untouched={4}, Azure partly automatic={5}, new automatic settings={6}, portal urls={7}" -f $fxAuto, $fxMan.Count, $fxLinks, $fxCol, $fxStored, $fxAzOk, $fxNew, $fxUrl)
if (-not ($fxAuto -ge 5 -and $fxLinks -and $fxCol -and $fxStored -and $fxAzOk -and $fxNew -and $fxUrl)) { Write-Host '  report fixes FAILED' -ForegroundColor Red; $fail++ }
# ---- Exchange Online / Purview organisation settings in Tenant-wide settings: registry -> clone type, write + undo, report rows ----
$exReg = @(Get-AsoTSettingRegistry | Where-Object { $_.exo })
$exTypesOk = -not @($exReg | Where-Object { $d = Get-AsoCloneType ([string]$_.exo); -not $d -or @(@($_.options.recommended.body.PSObject.Properties.Name) + @($_.options.alternative.body.PSObject.Properties.Name) | Where-Object { $_ -notin @($d.Keep) }).Count }).Count
$exLow = @(Get-AsoDemoTenants | Sort-Object Quality)[0].Id; $exC = @(Get-AsoCustomers | Where-Object { $_.TenantId -eq $exLow })[0];   # the weakest demo customer has Exchange gaps
 Set-AsoDemoTenant $exC; $script:AsoCurrentTenantId = $exC.TenantId
$exDef = Get-AsoCloneType 'ExoTransportConfig'; $exBefore = [bool]@(Get-AsoExoObjects $exC $exDef)[0].SmtpClientAuthenticationDisabled
[void](Set-AsoExoObject -Tenant $exC -Def $exDef -Name 'ExoTransportConfig' -Props @{ SmtpClientAuthenticationDisabled = (-not $exBefore) })
$exAfter = [bool]@(Get-AsoExoObjects $exC $exDef)[0].SmtpClientAuthenticationDisabled
$exUndo = Undo-AsoExtEntry -Tenant $exC -Entry ([pscustomobject]@{ transport = 'exo'; type = 'ExoTransportConfig'; name = 'SMTP AUTH'; prior = [pscustomobject]@{ SmtpClientAuthenticationDisabled = $exBefore } }) -Kind updated
$exBack = [bool]@(Get-AsoExoObjects $exC $exDef)[0].SmtpClientAuthenticationDisabled
$exRes = Invoke-AsoExchangeAssessment -Tenant $exC -Config (Get-AsoConfig)
$exRows = @(@($exRes.Tables | Where-Object { $_.Id -eq 'mdo' })[0].Rows | Where-Object { $_.Key })
$exRep = Add-AsoReportFixes -Result $exRes; $exCol = @(@($exRep.Tables | Where-Object { $_.Id -eq 'mdo' })[0].Rows | Where-Object { $_.AsoFix -eq 'Automatic (ALSecuro)' }).Count
$exFind = @($exRep.Findings | Where-Object { $_.Key -eq 'mdoGaps' })[0]
$exOk = $exTypesOk -and $exReg.Count -ge 7 -and ($exAfter -ne $exBefore) -and ($exUndo -eq 'Reverted') -and ($exBack -eq $exBefore) -and $exRows.Count -ge 6 -and $exCol -ge 1 -and $exFind -and ([string]$exFind.Fix.Mode -in 'auto', 'partial')
Write-Host ("Exchange tenant settings: registry={0} types ok={1}; write {2}->{3}, undo={4} back={5}; keyed report rows={6}, automatic column={7}, finding fix={8}" -f $exReg.Count, $exTypesOk, $exBefore, $exAfter, $exUndo, $exBack, $exRows.Count, $exCol, $(if ($exFind) { $exFind.Fix.Mode }))
if (-not $exOk) { Write-Host '  Exchange tenant settings FAILED' -ForegroundColor Red; $fail++ }
# ---- PUT-only APIs (deviceRegistrationPolicy): every required property is sent, the change laid over ----
$pwCur = [pscustomobject]@{ id = 'deviceRegistrationPolicy'; userDeviceQuota = 20; multiFactorAuthConfiguration = 'notRequired'; azureADRegistration = [pscustomobject]@{ isAdminConfigurable = $false }; azureADJoin = [pscustomobject]@{ isAdminConfigurable = $true; allowedToJoin = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.noDeviceRegistrationMembership' } }; localAdminPassword = [pscustomobject]@{ isEnabled = $false } }
$pwB = Get-AsoPutWholeBody -Current $pwCur -Props @('userDeviceQuota', 'multiFactorAuthConfiguration', 'azureADRegistration', 'azureADJoin', 'localAdminPassword') -Overlay @{ localAdminPassword = @{ isEnabled = $true } }
$pwReg = @(Get-AsoTSettingRegistry | Where-Object { $_.path -like '*deviceRegistrationPolicy*' -and $_.method -eq 'PUT' -and @($_.whole).Count -eq 5 }).Count
$pwOk = ($pwB.Count -eq 5) -and ($pwB.localAdminPassword.isEnabled -eq $true) -and ($pwB.userDeviceQuota -eq 20) -and ($pwB.azureADJoin.allowedToJoin.'@odata.type' -like '*noDevice*') -and -not $pwB.Contains('id') -and $pwReg -eq 2 -and (Get-AsoCloneType 'DeviceRegistration').Update -eq 'PUT'
Write-Host ("PUT-only settings: whole body keys={0}, change applied={1}, registry entries={2}, clone PUT={3}" -f $pwB.Count, $pwB.localAdminPassword.isEnabled, $pwReg, (Get-AsoCloneType 'DeviceRegistration').Update)
if (-not $pwOk) { Write-Host '  PUT-only settings FAILED' -ForegroundColor Red; $fail++ }
# ---- sign-in renewal uses the app that issued the token (an update that switched the client caused AADSTS65001 for every remembered sign-in) ----
$rtCalls = New-Object System.Collections.Generic.List[string]; $rtGood = 'aaaaaaaa-1111-4111-8111-00000000a55e'
Set-AsoLocalSetting 'assessmentAppId' $rtGood
function Invoke-RestMethod { param($Uri, $Method, $Body, $TimeoutSec) $rtCalls.Add([string]$Body.client_id); if ($Body.client_id -ne $rtGood) { $e = [System.Management.Automation.ErrorRecord]::new([Exception]::new('400'), 'x', 'InvalidOperation', $null); $e.ErrorDetails = [System.Management.Automation.ErrorDetails]::new('{"error":"invalid_client","error_description":"AADSTS65001: The user or administrator has not consented to use the application"}'); throw $e }; [pscustomobject]@{ access_token = 'at'; refresh_token = 'rt2'; expires_in = 3600 } }
$rtSess = @{ RefreshToken = 'rt1'; Account = 'a'; HomeTenantId = 't' }
$rtR = Invoke-AsoRefreshToken -Session $rtSess -Client 'Graph' -Authority 't' -Scope 'https://graph.microsoft.com/.default offline_access'
$rtFirst = @($rtCalls).Count; $rtCalls.Clear()
$rtR2 = Invoke-AsoRefreshToken -Session $rtSess -Client 'Graph' -Authority 't' -Scope 'x'
$rtExpired = $false; $rtSess2 = @{ RefreshToken = 'rt1'; ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e' }; $rtCalls.Clear(); try { [void](Invoke-AsoRefreshToken -Session $rtSess2 -Client 'Graph' -Authority 't' -Scope 'x') } catch { $rtExpired = $true }
Remove-Item Function:\Invoke-RestMethod; Set-AsoLocalSetting 'assessmentAppId' ''
$rtOk = $rtR.access_token -eq 'at' -and $rtSess.ClientId -eq $rtGood -and $rtFirst -ge 2 -and @($rtCalls).Count -eq 1 -and $rtExpired
Write-Host ("Sign-in renewal: right app found after {0} tries, remembered={1}, next renewal 1 try, known app not retried={2}" -f $rtFirst, ($rtSess.ClientId -eq $rtGood), $rtExpired)
if (-not $rtOk) { Write-Host '  Sign-in renewal FAILED' -ForegroundColor Red; $fail++ }
# ---- drift watch: approved baseline -> change -> detect -> revert / approve; added + deleted objects ----
$dwT = @(Get-AsoCustomers | Where-Object DisplayName -like 'Fabrikam*')[0]; Set-AsoDemoTenant $dwT; $script:AsoCurrentTenantId = $dwT.TenantId
Remove-Item -LiteralPath (Get-AsoDriftBaselineFile $dwT.TenantId) -ErrorAction SilentlyContinue
[void](Invoke-AsoDriftWatchAssessment -Tenant $dwT); $dw0 = Invoke-AsoDriftWatchAssessment -Tenant $dwT
$dwCa = @(Invoke-AsoGraph -Tenant $dwT -Uri '/identity/conditionalAccess/policies'); $dwP = $dwCa[0]
[void](Invoke-AsoGraph -Tenant $dwT -Method PATCH -Uri "/identity/conditionalAccess/policies/$($dwP.id)" -Body @{ state = 'disabled' } -Write)
[void](Invoke-AsoGraph -Tenant $dwT -Method POST -Uri '/identity/conditionalAccess/policies' -Body @{ displayName = 'Drift test new policy'; state = 'enabledForReportingButNotEnforced'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }; grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } } -Write)
$dw1 = Invoke-AsoDriftWatchAssessment -Tenant $dwT; $dwRows = @(($dw1.Tables | Where-Object Id -eq 'drift').Rows)
$dwChg = @($dwRows | Where-Object { $_.Change -eq 'Changed' -and $_.Name -eq $dwP.displayName }).Count; $dwAdd = @($dwRows | Where-Object { $_.Change -eq 'Added' -and $_.Name -eq 'Drift test new policy' }).Count
$dwRev = @(Invoke-AsoDriftRevert -Tenant $dwT -Ids @($dwRows | ForEach-Object Id)); $dwState = [string](@(Invoke-AsoGraph -Tenant $dwT -Uri '/identity/conditionalAccess/policies') | Where-Object { $_.id -eq $dwP.id }).state
$dwSkip = @($dwRev | Where-Object { $_.Outcome -eq 'Skipped' -and $_.Name -eq 'Drift test new policy' }).Count
$dw2 = Invoke-AsoDriftWatchAssessment -Tenant $dwT; $dwLeft = @(($dw2.Tables | Where-Object Id -eq 'drift').Rows | ForEach-Object Change)
$dwMsg = Approve-AsoDriftItems -Tenant $dwT -Ids @(($dw2.Tables | Where-Object Id -eq 'drift').Rows | ForEach-Object Id)
$dw3 = Invoke-AsoDriftWatchAssessment -Tenant $dwT; $dwEnd = @(($dw3.Tables | Where-Object Id -eq 'drift').Rows).Count
$dwOk = (@(($dw0.Tables | Where-Object Id -eq 'drift').Rows).Count -eq 0) -and $dwChg -eq 1 -and $dwAdd -eq 1 -and $dwState -eq [string]$dwP.state -and $dwSkip -eq 1 -and ($dwLeft -join ',') -eq 'Added' -and $dwEnd -eq 0 -and (Get-AsoAssessmentCatalog | Where-Object Id -eq 'DriftWatch')
Write-Host ("Drift watch: clean={0} changed={1} added={2}; revert state={3} (was {4}), new object skipped={5}; left={6}; {7} end={8}" -f @(($dw0.Tables | Where-Object Id -eq 'drift').Rows).Count, $dwChg, $dwAdd, $dwState, $dwP.state, $dwSkip, ($dwLeft -join ','), $dwMsg, $dwEnd)
if (-not $dwOk) { Write-Host '  Drift watch FAILED' -ForegroundColor Red; $fail++ }
# ---- one browser tab for the whole customer sign-in: Microsoft 365 -> Azure (silent, refused) -> Exchange / Purview (silent, ok) -> summary page ----
$ctJwt = 'e30.' + ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"tid":"c0ffee00-0000-4000-8000-000000000001","preferred_username":"admin@chain.test"}')).TrimEnd('=').Replace('+', '-').Replace('/', '_')) + '.x'
$ctTid = 'c0ffee00-0000-4000-8000-000000000001'; $script:ctOpened = 0; $script:ctJob = $null; $ctTokCalls = New-Object System.Collections.Generic.List[string]
$ctSim = {
    param($u)
    $h = [Net.Http.HttpClient]::new(); $h.Timeout = [TimeSpan]::FromSeconds(60); $seen = New-Object System.Collections.Generic.List[string]
    $go = { param($url) $q = [Web.HttpUtility]::ParseQueryString(([uri]$url).Query); $seen.Add("$($q['client_id'])|$($q['prompt'])")
        $t = if ($q['client_id'] -eq '1950a258-227b-4e31-a9cf-717495945fc2') { "$($q['redirect_uri'])?error=interaction_required&error_description=AADSTS50058+no+session&state=$($q['state'])" } else { "$($q['redirect_uri'])?code=c1&state=$($q['state'])" }
        @{ base = ([uri]$q['redirect_uri']).GetLeftPart('Authority'); page = $h.GetStringAsync($t).Result } }
    $r = & $go $u; $final = ''
    for ($i = 0; $i -lt 200 -and $r.page -match 'aso-next'; $i++) {
        $j = $h.GetStringAsync("$($r.base)/aso-next").Result | ConvertFrom-Json
        if ($j.url) { $r = & $go $j.url; continue }
        if ($j.html) { $final = [string]$j.html; break }
        Start-Sleep -Milliseconds 300
    }
    [pscustomobject]@{ steps = @($seen); final = $final }
}
function xdg-open { param($u) $script:ctOpened++; $script:ctJob = Start-ThreadJob -ScriptBlock $ctSim -ArgumentList $u }
function Invoke-RestMethod { param($Uri, $Method, $Body, $TimeoutSec, $Headers) $ctTokCalls.Add("$($Body.grant_type)|$($Body.client_id)")
    if ($Body.grant_type -eq 'refresh_token') { $e = [System.Management.Automation.ErrorRecord]::new([Exception]::new('400'), 'x', 'InvalidOperation', $null); $e.ErrorDetails = [System.Management.Automation.ErrorDetails]::new('{"error":"invalid_grant","error_description":"AADSTS65001: not consented"}'); throw $e }
    [pscustomobject]@{ access_token = 'at'; refresh_token = 'rt'; expires_in = 3600; id_token = $ctJwt; scope = 'User.Read' } }
$ctErr = ''
try {
    $ctTok = Invoke-AsoBrowserSignIn -ClientId (Get-AsoClientId 'Graph') -Scopes @('https://graph.microsoft.com/User.Read') -Authority $ctTid -LoginHint 'admin@chain.test' -HoldTab -TimeoutSeconds 30 -StepTitle 'Step 1 of 3 complete'
    (Get-AsoAuthState).Sessions["Graph|$ctTid"] = @{ RefreshToken = 'rt'; ClientId = [string]$ctTok.client_id; Account = 'admin@chain.test'; HomeTenantId = $ctTid }
    $ctHeld = [bool]$script:AsoTab
    $ctMiss = Connect-AsoFollowUps -TenantId $ctTid -LoginHint 'admin@chain.test'
} catch { $ctErr = $_.Exception.Message } finally { Close-AsoBrowserTab }
$ctRes = $null; if ($script:ctJob) { $ctRes = $script:ctJob | Wait-Job -Timeout 60 | Receive-Job; $script:ctJob | Remove-Job -Force }
Remove-Item Function:\Invoke-RestMethod, Function:\xdg-open
$ctIpps = (Get-AsoAuthState).Sessions.ContainsKey("Ipps|$ctTid"); $ctArm = (Get-AsoAuthState).Sessions.ContainsKey("Arm|$ctTid")
$ctOk = -not $ctErr -and $script:ctOpened -eq 1 -and $ctHeld -and @($ctRes.steps).Count -eq 3 -and $ctRes.final -match 'Exchange Online and Purview' -and $ctRes.final -match 'Azure' -and $ctIpps -and -not $ctArm -and $ctMiss -match 'Azure' -and -not $script:AsoTab -and @($ctTokCalls | Where-Object { $_ -like 'refresh_token|*' }).Count -eq 1
Write-Host ("One-tab sign-in: browser opened {0}x, steps in the tab={1} ({2}), summary page={3}, Exchange/Purview connected={4}, Azure not connected={5}, browserless Azure tried={6} {7}" -f $script:ctOpened, @($ctRes.steps).Count, (@($ctRes.steps) -join ', '), [bool]$ctRes.final, $ctIpps, (-not $ctArm), @($ctTokCalls | Where-Object { $_ -like 'refresh_token|*' }).Count, $ctErr)
if (-not $ctOk) { Write-Host '  One-tab sign-in FAILED' -ForegroundColor Red; $fail++ }
(Get-AsoAuthState).Sessions.Remove("Graph|$ctTid"); (Get-AsoAuthState).Sessions.Remove("Ipps|$ctTid")
# ---- GDAP onboarding audit: relationship status, Direct customer kept, token isolation, loopback state, HTTP retry rules, PowerShell literals ----
$gdOrigH = $script:AsoHttpHandler; $gdOrigB = ${function:Invoke-AsoBrowserSignIn}
$gP = 'aaaaaaaa-0000-4000-8000-0000000000a1'
$gC = @{}; foreach ($n in 1..9) { $gC[$n] = 'cccccccc-0000-4000-8000-00000000000' + $n }
$gOld = 'cccccccc-0000-4000-8000-000000000010'
$gNow = [datetimeoffset]::UtcNow
function gdIso($d) { $gNow.AddDays($d).ToString('yyyy-MM-ddTHH:mm:ssZ') }
$gRel = @(
    @{ id = 'r1'; displayName = 'r1'; status = 'active'; endDateTime = (gdIso 300); customer = @{ tenantId = $gC[1] }; accessDetails = @{ unifiedRoles = @(@{ roleDefinitionId = '5d6b6bb7-de71-4623-b4af-96380a352509' }) } }
    @{ id = 'r2'; displayName = 'r2'; status = 'approvalPending'; endDateTime = (gdIso 300); customer = @{ tenantId = $gC[2] } }
    @{ id = 'r3'; displayName = 'r3'; status = 'active'; endDateTime = (gdIso -2); customer = @{ tenantId = $gC[3] } }
    @{ id = 'r4'; displayName = 'r4'; status = 'terminated'; endDateTime = (gdIso -40); customer = @{ tenantId = $gC[4] } }
    @{ id = 'r5a'; displayName = 'r5a'; status = 'expired'; endDateTime = (gdIso -100); customer = @{ tenantId = $gC[5] } }
    @{ id = 'r5b'; displayName = 'r5b'; status = 'active'; endDateTime = (gdIso 200); customer = @{ tenantId = $gC[5] }; accessDetails = @{ unifiedRoles = @(@{ roleDefinitionId = '62e90394-69f5-4237-9190-012177145e10' }) } }
    @{ id = 'r6'; displayName = 'r6'; status = 'active'; endDateTime = (gdIso 10.5); customer = @{ tenantId = $gC[6] } }
    @{ id = 'r8'; displayName = 'r8'; status = 'approved'; endDateTime = (gdIso 300); customer = @{ tenantId = $gC[8] } }
    @{ id = 'r9'; displayName = 'r9'; status = 'active'; endDateTime = (gdIso 300); customer = @{ tenantId = $gC[9] } }
)
$script:gdCalls = New-Object System.Collections.Generic.List[string]
Set-AsoHttpHandler {
    param($Method, $Uri, $Body)
    $script:gdCalls.Add($Uri)
    # 1.1.45: the refresh also reads the signed-in user's groups and each active relationship's access assignments
    $o = if ($Uri -like '*me/transitiveMemberOf*') { @{ value = @(@{ id = 'gd-group-1' }) } }
    elseif ($Uri -match 'delegatedAdminRelationships/(r\w+)/accessAssignments') { $gdR = $gRel | Where-Object { $_.id -eq $Matches[1] }; @{ value = @($(if ($gdR.accessDetails) { @{ status = 'active'; accessContainer = @{ accessContainerId = 'gd-group-1' }; accessDetails = $gdR.accessDetails } })) } }
    elseif ($Uri -like '*delegatedAdminRelationships*') { @{ value = $gRel } }
    elseif ($Uri -like '*delegatedAdminCustomers?page=2') { @{ value = @(5..9 | ForEach-Object { @{ tenantId = $gC[$_]; displayName = "GDAP Co $_" } }) } }
    elseif ($Uri -like '*delegatedAdminCustomers') { @{ value = @(1..4 | ForEach-Object { @{ tenantId = $gC[$_]; displayName = "GDAP Co $_" } }) + @(@{ tenantId = 'not-a-guid'; displayName = 'Bad' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminCustomers?page=2' } }
    else { @{ value = @() } }
    $o | ConvertTo-Json -Depth 10 | ConvertFrom-Json
}
$gJwt = 'e30.' + ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("{`"preferred_username`":`"admin@partner.example`",`"tid`":`"$gP`"}")).TrimEnd('=').Replace('+', '-').Replace('/', '_')) + '.s'
function Invoke-AsoBrowserSignIn { param($ClientId, $Scopes, $Authority, $LoginHint, $Prompt, $TimeoutSeconds, $StepTitle, $StepText) @{ id_token = $gJwt; access_token = 'partner-at'; refresh_token = 'partner-rt'; expires_in = 3600; client_id = 'cid' } }
# a customer you added Direct (its own sign-in with approved permissions) that also has a GDAP relationship, and one imported by an older version (no status)
[void](Set-AsoCustomer -TenantId $gC[9] -DisplayName 'Direct Co' -Source Direct)
$st = Get-AsoAuthState; $st.Sessions["Graph|$($gC[9])"] = @{ RefreshToken = 'direct-rt'; ClientId = 'cid'; Account = 'a@direct.example'; HomeTenantId = $gC[9]; Scopes = @('Directory.Read.All', 'Policy.Read.All') }
[void](Set-AsoCustomer -TenantId $gOld -DisplayName 'Old GDAP Co' -Source GDAP -Via $gP)
$gdApp0 = Get-AsoLocalSetting 'assessmentAppId' ''; Set-AsoLocalSetting 'assessmentAppId' 'alsecuro-test-app'   # 1.1.23: GDAP signs in with the ALSecuro app only
$gdErr = ''; $gdImp = @(); try { $gdImp = @(Connect-AsoPartner) } catch { $gdErr = $_.Exception.Message }
Set-AsoLocalSetting 'assessmentAppId' $gdApp0
$gS = @{}; foreach ($n in 1..9) { $gS[$n] = Get-AsoSessionState (Get-AsoCustomer $gC[$n]) }
$gOldS = Get-AsoSessionState (Get-AsoCustomer $gOld)
$gRows = @{}; foreach ($r in @(Get-AsoCustomerRows)) { $gRows[$r.tenantId] = $r }
$gStatusOk = $gS[1] -eq 'signed-in' -and $gS[2] -eq 'gdap-inactive' -and $gS[3] -eq 'gdap-inactive' -and $gS[4] -eq 'gdap-inactive' -and $gS[5] -eq 'signed-in' -and $gS[6] -eq 'signed-in' -and $gS[7] -eq 'gdap-inactive' -and $gS[8] -eq 'gdap-inactive' -and $gOldS -eq 'signed-in'
$gTextOk = $gRows[$gC[3]].gdapText -match 'expired' -and $gRows[$gC[2]].gdapText -match 'not approved' -and $gRows[$gC[7]].gdapText -match 'No GDAP relationship' -and $gRows[$gC[4]].action -eq 'gdap' -and $gRows[$gC[6]].gdapDaysLeft -eq 10 -and $gRows[$gC[1]].gdapDaysLeft -ge 298 -and $gRows[$gC[1]].gdapText -eq ''
$gRolesOk = @((Get-AsoCustomer $gC[5]).GdapRoles) -contains '62e90394-69f5-4237-9190-012177145e10' -and @((Get-AsoCustomer $gC[1]).GdapRoles).Count -eq 1 -and (@($gRows[$gC[1]].gdapMissingRoles) -join ',') -eq 'Global Reader' -and (@($gRows[$gC[1]].gdapRoles) -join ',') -eq 'Security Reader' -and $null -eq $gRows[$gC[5]].gdapMissingRoles -and @($gRows[$gC[6]].gdapRoles).Count -eq 0 -and @($gRows[$gC[6]].gdapMissingRoles).Count -ge 1 -and $gRows[$gC[1]].gdapRolesChecked -eq $true   # 1.1.45: a relationship that gives your user no role says so
$gLive = @(Get-AsoLiveTenants | ForEach-Object { $_.TenantId })
$gLiveOk = ($gC[1] -in $gLive) -and ($gC[2] -notin $gLive) -and ($gC[3] -notin $gLive) -and ($gC[4] -notin $gLive) -and ($gOld -in $gLive)
$gNoDelOk = @(1..9 | Where-Object { Get-AsoCustomer $gC[$_] }).Count -eq 9 -and -not (Get-AsoCustomer 'not-a-guid')
$gD = Get-AsoCustomer $gC[9]
$gDirectOk = $gD.Source -eq 'Direct' -and $gD.Via -eq $gP -and $st.Sessions["Graph|$($gC[9])"].RefreshToken -eq 'direct-rt' -and @($st.Sessions["Graph|$($gC[9])"].Scopes).Count -eq 2 -and (Get-AsoCustomer $gC[1]).Source -eq 'GDAP'
# the assessment leaves out an inactive customer with the reason instead of asking for a sign-in
$gAs = Api-Assess @{ tenantIds = @($gC[3]); ids = @('Users') }
$gAssessOk = ($gAs.ok -eq $false) -and ([string]$gAs.error -match 'No active GDAP relationship')
# token isolation: no partner token for an inactive customer; an active GDAP customer redeems the PARTNER refresh token against the CUSTOMER authority; a Direct customer uses its own
$script:AsoHttpHandler = $null
$script:gdRef = @(); $gdRefOrig = ${function:Invoke-AsoRefreshToken}
function Invoke-AsoRefreshToken { param($Session, $Client, $Authority, $Scope) $script:gdRef += "$($Session.RefreshToken)@$Authority"; @{ access_token = "at-$Authority"; refresh_token = $Session.RefreshToken; expires_in = 3600 } }
$gT3 = ''; try { [void](Get-AsoToken -Tenant (Get-AsoCustomer $gC[3])) } catch { $gT3 = $_.Exception.Message }
$gT1 = Get-AsoToken -Tenant (Get-AsoCustomer $gC[1]); $gT9 = Get-AsoToken -Tenant (Get-AsoCustomer $gC[9])
$gIsoOk = ($gT3 -like 'GdapInactive:*expired*') -and ($gT1 -eq "at-$($gC[1])") -and ($gT9 -eq "at-$($gC[9])") -and (($script:gdRef -join ',') -eq "partner-rt@$($gC[1]),direct-rt@$($gC[9])") -and ($st.Tokens.Keys -notcontains "Graph|$($gC[3])|graph")
# a customer that refuses the partner sign-in is recorded and left alone by background polls for a while
function Invoke-AsoRefreshToken { param($Session, $Client, $Authority, $Scope) $e = [Exception]::new('refused'); throw (New-Object Management.Automation.ErrorRecord($e, 'x', 'NotSpecified', $null)) }
$gB = ''; try { [void](Get-AsoToken -Tenant (Get-AsoCustomer $gC[6])) } catch { $gB = $_.Exception.Message }
$gBlockedOk = ($gB -like 'CustomerSignInBlocked:*') -and (Test-AsoTenantBlocked (Get-AsoCustomer $gC[6])) -and ($gC[6] -notin @(Get-AsoLiveTenants | ForEach-Object { $_.TenantId }))
Set-Item function:Invoke-AsoRefreshToken $gdRefOrig; (Get-AsoBlocked).Remove($gC[6])
# HTTP: a create (POST) that got 500 is not sent again (duplicate policy), a throttled one is; Retry-After as date is honoured and capped
$script:gdHttp = 0; $script:gdSleep = @()
function Start-Sleep { param([double]$Seconds) $script:gdSleep += $Seconds }
function Invoke-WebRequest {
    param($Method, $Uri, $Headers, $UseBasicParsing, $ErrorAction, $TimeoutSec, $Body, $ContentType)
    $script:gdHttp++
    $code = if ($Uri -like '*throttle*' -and $script:gdHttp -eq 1) { 429 } elseif ($Uri -like '*boom*') { 500 } else { 0 }
    if ($code) { $m = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]$code); if ($code -eq 429) { [void]$m.Headers.TryAddWithoutValidation('Retry-After', $gNow.AddHours(1).ToString('r')) }; throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('x', $m) }
    [pscustomobject]@{ Content = '{"id":"new"}' }
}
$gH1 = ''; try { [void](Invoke-AsoHttp -Method POST -Uri 'https://graph.microsoft.com/v1.0/boom' -Body @{}) } catch { $gH1 = $_.Exception.Message }
$gH1n = $script:gdHttp; $script:gdHttp = 0
$gH2 = Invoke-AsoHttp -Method POST -Uri 'https://graph.microsoft.com/v1.0/throttle' -Body @{}
$gH2n = $script:gdHttp; $script:gdHttp = 0
$gH3 = ''; try { [void](Invoke-AsoHttp -Method GET -Uri 'https://graph.microsoft.com/v1.0/boom' -MaxRetries 2) } catch { $gH3 = $_.Exception.Message }
$gH3n = $script:gdHttp
Remove-Item function:Invoke-WebRequest, function:Start-Sleep
$gHttpOk = ($gH1n -eq 1) -and ($gH1 -match 'may have been created') -and ($gH2n -eq 2) -and ($gH2.id -eq 'new') -and ($script:gdSleep[0] -ge 120 -and $script:gdSleep[0] -lt 121) -and ($gH3n -eq 3) -and (Test-AsoHttpRetryable -Method POST -Status 500 -Uri 'https://graph.microsoft.com/v1.0/$batch') -and -not (Test-AsoHttpRetryable -Method POST -Status 502 -Uri 'https://graph.microsoft.com/v1.0/deviceManagement/x')
$script:AsoHttpHandler = $gdOrigH
# loopback: a request without the matching state can neither end the sign-in nor drop a permission; the real answer still counts
function xdg-open { param($u) $q = [uri]$u; $sx = ([regex]::Match($q.Query, 'state=([^&]+)')).Groups[1].Value; $rd = [uri]::UnescapeDataString(([regex]::Match($q.Query, 'redirect_uri=([^&]+)')).Groups[1].Value)
    $script:gdLb = Start-ThreadJob -ArgumentList $rd, $sx { param($rd, $sx) $hc = [Net.Http.HttpClient]::new(); try { [void]$hc.GetStringAsync("$($rd)?error=invalid_scope&error_description=AADSTS70011+asked+for+scope+%27Evil.Read%27+that+doesn%27t+exist").GetAwaiter().GetResult() } catch { }; try { [void]$hc.GetStringAsync("$($rd)?error=access_denied&error_description=AADSTS65004+declined&state=$sx").GetAwaiter().GetResult() } catch { } } }
Set-Item function:Invoke-AsoBrowserSignIn $gdOrigB
$gL = ''; try { [void](Invoke-AsoBrowserSignIn -ClientId 'c' -Scopes @('https://graph.microsoft.com/User.Read') -Authority 't' -Prompt 'select_account' -TimeoutSeconds 20 -StepTitle 'x') } catch { $gL = $_.Exception.Message }
if ($script:gdLb) { $script:gdLb | Wait-Job -Timeout 10 | Out-Null; $script:gdLb | Remove-Job -Force }
Remove-Item function:xdg-open
$gLoopOk = ($gL -notmatch 'Timed out') -and ($gL -match 'access_denied|65004|declined') -and -not (Get-AsoBadScopes).ContainsKey('evil.read')
# literals for hidden PowerShell runs: every single-quote form is escaped, nothing runs
$gLitOk = $true
foreach ($v in @("a'b", "a$([char]0x2018)`$(1+1)$([char]0x2019)b", "x$([char]0x201A)y$([char]0x201B)z", 'plain')) { $tk = $null; $er = $null; $ast = [Management.Automation.Language.Parser]::ParseInput("Write-Output $(ConvertTo-AsoPsLiteral $v)", [ref]$tk, [ref]$er); if ($er.Count -or $ast.FindAll({ $args[0] -is [Management.Automation.Language.SubExpressionAst] }, $true).Count -or (& ([scriptblock]::Create("Write-Output $(ConvertTo-AsoPsLiteral $v)"))) -ne $v) { $gLitOk = $false } }
Write-Host ("GDAP audit: import error='{0}'; states={1}; texts/expiry={2}; roles={3}; live list={4}; none deleted={5}; Direct kept={6}; assess leaves out={7}; token isolation={8}; refused customer paused={9}; HTTP retry rules={10}; loopback state={11}; literals={12}" -f $gdErr, $gStatusOk, $gTextOk, $gRolesOk, $gLiveOk, $gNoDelOk, $gDirectOk, $gAssessOk, $gIsoOk, $gBlockedOk, $gHttpOk, $gLoopOk, $gLitOk)
if ($gdErr -or -not ($gStatusOk -and $gTextOk -and $gRolesOk -and $gLiveOk -and $gNoDelOk -and $gDirectOk -and $gAssessOk -and $gIsoOk -and $gBlockedOk -and $gHttpOk -and $gLoopOk -and $gLitOk)) {
    Write-Host '  GDAP audit check FAILED' -ForegroundColor Red; $fail++
    foreach ($n in 1, 2, 3, 4, 6, 7) { $rr = $gRows[$gC[$n]]; Write-Host "   row $n action=$($rr.action) days=$($rr.gdapDaysLeft) status=$($rr.gdapStatus) text=$($rr.gdapText)" }
    Write-Host ("   states: " + (($gS.Keys | Sort-Object | ForEach-Object { "$_=$($gS[$_])" }) -join ' ') + " old=$gOldS; T3=$gT3; refs=$($script:gdRef -join ','); B=$gB; H1=$gH1n/$gH1; H2=$gH2n; sleep=$($script:gdSleep -join ','); H3=$gH3n; L=$gL; assess=$($gAs.error)")
}
Remove-AsoCustomers -TenantIds (@($gC.Values) + $gOld + $gP) | Out-Null
foreach ($k in @($st.Sessions.Keys | Where-Object { $_ -like "*|$gP" })) { $st.Sessions.Remove($k) }; foreach ($k in @($st.Tokens.Keys | Where-Object { $_ -like "*$gP*" -or $_ -like '*cccccccc-0000-4000*' })) { $st.Tokens.Remove($k) }
# ---- Backup integrity: checksum written, changed / damaged files refused, one bad file does not hide the others, old files still usable ----
$biT = @(Get-AsoCustomers | Where-Object DisplayName -like 'Contoso*')[0]; Set-AsoDemoTenant $biT; $script:AsoCurrentTenantId = $biT.TenantId
$bi1 = New-AsoTenantBackup -Tenant $biT -Types @('ConditionalAccessPolicy')
$biOk1 = (Test-AsoBackupIntegrity $bi1.File) -eq 'ok'
$biCopy = $bi1.File -replace 'backup-', 'backup-00changed-'; Copy-Item $bi1.File $biCopy; Copy-Item (Get-AsoBackupHashFile $bi1.File) (Get-AsoBackupHashFile $biCopy); Add-Content -LiteralPath $biCopy -Value ' '
$biBad = $bi1.File -replace 'backup-', 'backup-00damaged-'; Set-Content -LiteralPath $biBad -Value '{ not json'
$biOld = $bi1.File -replace 'backup-', 'backup-00old-'; Copy-Item $bi1.File $biOld
$biList = @(); $biListErr = ''; try { $biList = @(Get-AsoBackups -Tenant $biT) } catch { $biListErr = $_.Exception.Message }
$biCmp = @(Compare-AsoBackupWithLive -Tenant $biT -BackupFile $biCopy)
$biCmp2 = @(Compare-AsoBackupWithLive -Tenant $biT -BackupFile $biBad)
$biOkAll = $biOk1 -and -not $biListErr -and $biList.Count -ge 4 -and (@($biList | Where-Object { $_.Integrity -eq 'damaged' }).Count -eq 1) -and ((Test-AsoBackupIntegrity $biCopy) -eq 'changed') -and ((Test-AsoBackupIntegrity $biOld) -eq 'unverified') -and $biCmp.Count -eq 1 -and $biCmp[0].State -eq 'Unreadable' -and $biCmp[0].Detail -match 'changed' -and $biCmp2[0].Detail -match 'damaged'
Write-Host ("Backup integrity: saved ok={0}; list with damaged file={1} ({2}); changed refused={3}; damaged refused={4}; old file unverified={5}" -f $biOk1, $biList.Count, $biListErr, ($biCmp[0].State -eq 'Unreadable'), ($biCmp2[0].Detail -match 'damaged'), ((Test-AsoBackupIntegrity $biOld) -eq 'unverified'))
if (-not $biOkAll) { Write-Host '  Backup integrity check FAILED' -ForegroundColor Red; $fail++ }
# ---- UX 1.1.10: GET backups passes the integrity check to the GUI; Partner sign-in message counts the GDAP states ----
$uxBk = Invoke-AsoApi -Method 'GET' -Path 'backups' -Query @{ tenant = [string]$biT.TenantId } -Body $null
$uxBkOk = @($uxBk.backups | Where-Object { $_.integrity -eq 'damaged' }).Count -eq 1 -and @($uxBk.backups | Where-Object { $_.integrity -eq 'changed' }).Count -eq 1 -and @($uxBk.backups | Where-Object { -not $_.integrity }).Count -eq 0
$uxFut = [datetime]::UtcNow.AddDays(200).ToString('o'); $uxPast = [datetime]::UtcNow.AddDays(-2).ToString('o')
$uxSum = Get-AsoPartnerImportSummary @([pscustomobject]@{ GdapStatus = 'active'; GdapEnds = $uxFut; GdapRoles = @() }, [pscustomobject]@{ GdapStatus = 'approvalPending' }, [pscustomobject]@{ GdapStatus = 'expired'; GdapEnds = $uxPast }, [pscustomobject]@{ GdapStatus = '' })
$uxSumOk = $uxSum -match '1 with an active GDAP relationship' -and $uxSum -notmatch 'connected' -and $uxSum -match '1 awaiting' -and $uxSum -match '1 expired' -and $uxSum -match '1 with unknown' -and (Get-AsoPartnerImportSummary @()) -eq ''
Write-Host ("UX API: backups integrity field={0}; partner summary='{1}'" -f $uxBkOk, $uxSum)
if (-not ($uxBkOk -and $uxSumOk)) { Write-Host '  UX API check FAILED' -ForegroundColor Red; $fail++ }
foreach ($x in $biCopy, $biBad, $biOld, $bi1.File) { Remove-Item -LiteralPath $x, (Get-AsoBackupHashFile $x) -Force -ErrorAction SilentlyContinue }
# ---- API audit 1.1.11 (C1-C4): injection-safe templates, Purview write retries, removal safety copy, partly created Purview objects ----
$apEvil = [pscustomobject]@{ TenantId = $pvT.TenantId; DisplayName = "Evil$([char]0x2019); Write-Host PWNED; $([char]0x2018)x"; Source = 'Direct'; DefaultDomain = 'evil.onmicrosoft.com' }
$apC = New-AsoPurviewNativeDeployCommand -Tenant $apEvil -WhatIf $true; $apE = $null; $apAst = [Management.Automation.Language.Parser]::ParseInput($apC.Body, [ref]$null, [ref]$apE)
$apPwn = @($apAst.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-Host' -and $n.Extent.Text -match 'PWNED' }, $true)).Count
$apLit = [Management.Automation.Language.Parser]::ParseInput("'" + (ConvertTo-AsoPsQuotedContent $apEvil.DisplayName) + "'", [ref]$null, [ref]$null).EndBlock.Statements[0].PipelineElements[0].Expression.Value -eq $apEvil.DisplayName
$c1Ok = $apE.Count -eq 0 -and $apPwn -eq 0 -and $apLit
# C2: mocked admin API
$apSave = @{}; foreach ($f in 'Get-AsoIppsToken', 'Get-AsoComplianceHost', 'Get-AsoInitialDomain', 'Start-Sleep') { $apSave[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue) }
function Get-AsoIppsToken { [pscustomobject]@{ AccessToken = 'tok' } }; function Get-AsoComplianceHost { 'eur.ps.compliance.protection.outlook.com' }; function Get-AsoInitialDomain { 'x.onmicrosoft.com' }; function Start-Sleep { }
$script:apCalls = New-Object System.Collections.Generic.List[string]; $script:apPlan = @{}
function Invoke-RestMethod {
    param($Method, $Uri, $Headers, $Body, $ContentType, $TimeoutSec, $ErrorAction)
    $n = ([Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json).CmdletInput.CmdletName; $script:apCalls.Add($n)
    $q = $script:apPlan[$n]; if ($q -and $q.Count) { $st = $q[0]; $script:apPlan[$n] = @($q | Select-Object -Skip 1); if ($st -gt 0) { throw [Microsoft.PowerShell.Commands.HttpResponseException]::new("Response status code $st", [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]$st)) } }
    [pscustomobject]@{ value = @([pscustomobject]@{ Name = 'L1' }) }
}
$apT = [pscustomobject]@{ TenantId = '99999999-aaaa-4aaa-8aaa-00000000000c'; DisplayName = 'CC Test'; Source = 'Direct' }
$script:apCalls.Clear(); $script:apPlan = @{ 'New-Label' = @(502) }; $a1 = @(Invoke-AsoComplianceCmd -Tenant $apT -Cmdlet 'New-Label' -Params @{ Name = 'L1' }); $c2a = ($script:apCalls -join ',') -eq 'New-Label,Get-Label' -and $a1[0].Name -eq 'L1'
$script:apCalls.Clear(); $script:apPlan = @{ 'New-Label' = @(429) }; [void](Invoke-AsoComplianceCmd -Tenant $apT -Cmdlet 'New-Label' -Params @{ Name = 'L1' }); $c2b = ($script:apCalls -join ',') -eq 'New-Label,New-Label'
$script:apCalls.Clear(); $script:apPlan = @{ 'Get-Label' = @(502) }; [void](Invoke-AsoComplianceCmd -Tenant $apT -Cmdlet 'Get-Label' -Params @{ Identity = 'L1' }); $c2c = ($script:apCalls -join ',') -eq 'Get-Label,Get-Label'
$script:apCalls.Clear(); $script:apPlan = @{ 'Set-Label' = @(502) }; $c2dErr = ''; try { [void](Invoke-AsoComplianceCmd -Tenant $apT -Cmdlet 'Set-Label' -Params @{ Identity = 'L1' }) } catch { $c2dErr = $_.Exception.Message }; $c2d = ($script:apCalls -join ',') -eq 'Set-Label' -and $c2dErr -match 'may still have been carried out'
$script:apCalls.Clear(); $script:apPlan = @{ 'New-Label' = @(502); 'Get-Label' = @(404) }; $c2eErr = ''; try { [void](Invoke-AsoComplianceCmd -Tenant $apT -Cmdlet 'New-Label' -Params @{ Name = 'L1' }) } catch { $c2eErr = $_.Exception.Message }; $c2e = ($script:apCalls -join ',') -eq 'New-Label,Get-Label' -and $c2eErr -match 'HTTP 502'
Remove-Item function:Invoke-RestMethod
foreach ($f in @($apSave.Keys)) { Remove-Item "function:$f" -ErrorAction SilentlyContinue; if ($apSave[$f]) { Set-Item "function:$f" -Value $apSave[$f].ScriptBlock } }
$c2Ok = $c2a -and $c2b -and $c2c -and $c2d -and $c2e
# C3 + C4 (deploy): safety copy before every removal; retention rule its own step; failed labels never put into the policy
$apR = New-AsoPurviewRemoveCommand -Tenant $pvT -InFile 'a.json' -ResultFile 'b.json' -BackupFile 'c.json' -WhatIf $false
$apRE = $null; [void][Management.Automation.Language.Parser]::ParseInput($apR.Body, [ref]$null, [ref]$apRE)
$apRemoves = [regex]::Matches($apR.Body, '(?<!Save-Backup; )Remove-(DlpCompliancePolicy|AutoSensitivityLabelRule|AutoSensitivityLabelPolicy|ComplianceTag|InsiderRiskPolicy|SupervisoryReviewRule|SupervisoryReviewPolicyV2|LabelPolicy|Label|RetentionCompliancePolicy) -Identity').Count
$c3Ok = $apRE.Count -eq 0 -and $apRemoves -eq 0 -and ([regex]::Matches($apR.Body, 'Save-Backup; Remove-').Count -ge 10)
$apD = New-AsoPurviewNativeDeployCommand -Tenant $pvT -Options @{ applyRetention = $true } -WhatIf $false
$c4a = $apD.Body -match "Step 'Retention rule'" -and $apD.Body -match "if \(\`$ok -or \(Has 'Get-Label'"
# C4 (clone): New-DlpCompliancePolicy worked, a rule failed -> Failed, but recorded for Undo
$apSave2 = @{}; foreach ($f in 'Set-AsoExoObject', 'Invoke-AsoComplianceCmd') { $apSave2[$f] = Get-Item "function:$f" }
function Set-AsoExoObject { throw 'New-DlpComplianceRule failed: bad parameter' }; function Invoke-AsoComplianceCmd { [pscustomobject]@{ Name = 'P1' } }
$apX = Invoke-AsoExtApply -Tenant $apT -Def (Get-AsoCloneType 'PvDlpPolicy') -Row ([pscustomobject]@{ State = 'Missing'; Name = 'P1'; CurrentId = '' }) -Props @{ Name = 'P1' }
function Invoke-AsoComplianceCmd { throw 'not found' }
$apX2Err = ''; try { [void](Invoke-AsoExtApply -Tenant $apT -Def (Get-AsoCloneType 'PvDlpPolicy') -Row ([pscustomobject]@{ State = 'Missing'; Name = 'P1'; CurrentId = '' }) -Props @{ Name = 'P1' }) } catch { $apX2Err = $_.Exception.Message }
foreach ($f in @($apSave2.Keys)) { Set-Item "function:$f" -Value $apSave2[$f].ScriptBlock }
$c4b = $apX.Outcome -eq 'Failed' -and $apX.Created.name -eq 'P1' -and $apX.Detail -match 'Undo removes it' -and $apX2Err -match 'bad parameter'
Write-Host ("API audit C1-C4: display-name injection blocked={0}; Purview write retries (New 5xx->checked, New 429->retried, Get 5xx->retried, Set 5xx->not re-sent, New 5xx not there->failed)={1}/{2}/{3}/{4}/{5}; removal copy before every remove={6}; deploy rule/label steps={7}; partly created policy recorded={8}" -f $c1Ok, $c2a, $c2b, $c2c, $c2d, $c2e, $c3Ok, $c4a, $c4b)
if (-not ($c1Ok -and $c2Ok -and $c3Ok -and $c4a -and $c4b)) { Write-Host '  API audit C1-C4 check FAILED' -ForegroundColor Red; $fail++ }
# ---- API audit 1.1.11 (H7, M1, M2, M3): token renewal on 401, network retry for reads only, throttled batch items together, API metrics ----
$hxOrigH = $script:AsoHttpHandler; $script:AsoHttpHandler = $null; $hxTokOrig = Get-Item function:Get-AsoToken
$script:hxN = @{}; $script:hxSleep = @(); $script:hxTok = 0
function Get-AsoToken { param($Tenant, $Resource) $script:hxTok++; "tok$($script:hxTok)" }
function Start-Sleep { param([double]$Seconds) $script:hxSleep += $Seconds }
function Invoke-WebRequest {
    param($Method, $Uri, $Headers, $UseBasicParsing, $ErrorAction, $TimeoutSec, $Body, $ContentType)
    $k = ($Uri -split '\?')[0] -replace '.*/', ''; $script:hxN[$k] = 1 + [int]$script:hxN[$k]; $n = $script:hxN[$k]
    if ($k -eq 'net' -and $n -le 2) { throw [Net.Http.HttpRequestException]::new('No such host is known.') }
    if ($k -eq 'netpost') { throw [Net.Http.HttpRequestException]::new('The operation was canceled.') }
    if ($k -eq 'auth401' -and $Headers.Authorization -eq 'Bearer tok1') { $m = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]401); [void]$m.Headers.TryAddWithoutValidation('request-id', 'rid-123'); throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('x', $m) }
    if ($k -eq '$batch') {
        $ids = @(($Body | ConvertFrom-Json).requests | ForEach-Object { $_.id })
        $resp = @($ids | ForEach-Object { if ($n -eq 1 -and $_ -in 'b', 'c') { @{ id = $_; status = 429; headers = @{ 'Retry-After' = $(if ($_ -eq 'b') { '7' } else { '5' }) } } } else { @{ id = $_; status = 200; body = @{ id = $_ } } } })
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ responses = $resp } | ConvertTo-Json -Depth 6) }
    }
    [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"id":"ok"}]}' }
}
$hxT = [pscustomobject]@{ TenantId = $pvT.TenantId; DisplayName = 'PV Test' }
$m1a = @(Invoke-AsoGraph -Tenant $hxT -Uri 'https://graph.microsoft.com/v1.0/net?$filter=displayName eq ''Secret Name'''); $m1aN = $script:hxN['net']
$m1bErr = ''; try { [void](Invoke-AsoHttp -Method POST -Uri 'https://graph.microsoft.com/v1.0/netpost' -Body @{}) } catch { $m1bErr = $_.Exception.Message }
$m1Ok = $m1a.Count -eq 1 -and $m1aN -eq 3 -and $script:hxN['netpost'] -eq 1 -and $m1bErr -match '^HTTP 0 POST'
$script:hxTok = 0; $h7 = @(Invoke-AsoGraph -Tenant $hxT -Uri '/auth401'); $h7Ok = $h7.Count -eq 1 -and $script:hxN['auth401'] -eq 2 -and $script:hxTok -eq 2
$script:hxSleep = @(); $m2 = Invoke-AsoGraphBatch -Tenant $hxT -Requests @(@{ id = 'a'; url = '/x/a' }, @{ id = 'b'; url = '/x/b' }, @{ id = 'c'; url = '/x/c' })
$m2Ok = $script:hxN['$batch'] -eq 2 -and @($script:hxSleep).Count -eq 1 -and $script:hxSleep[0] -eq 7 -and $m2['a'].id -eq 'a' -and $m2['b'].id -eq 'b' -and $m2['c'].id -eq 'c'
$hxM = Get-AsoApiMetrics; $hxG = @($hxM.services | Where-Object service -eq 'Microsoft Graph')[0]; $hxJson = $hxM | ConvertTo-Json -Depth 5
$m3Ok = $hxG.calls -ge 8 -and $hxG.network -ge 2 -and $hxG.errors4xx -ge 1 -and $hxG.retried -ge 3 -and $hxJson -notmatch 'Secret Name|tok\d|Bearer|filter' -and @($hxM.tenants | Where-Object tenant -eq 'PV Test').Count -eq 1 -and (Invoke-AsoApi -Method 'GET' -Path 'diagnostics/api' -Body $null -Query @{}).metrics.services.Count -ge 1
Remove-Item function:Invoke-WebRequest, function:Start-Sleep; Set-Item function:Get-AsoToken -Value $hxTokOrig.ScriptBlock; $script:AsoHttpHandler = $hxOrigH
Write-Host ("API audit H7/M1/M2/M3: 401 renews token once={0}; network error: GET retried, POST not={1}; throttled batch items re-sent together after one wait={2}; metrics without query/token={3}" -f $h7Ok, $m1Ok, $m2Ok, $m3Ok)
if (-not ($h7Ok -and $m1Ok -and $m2Ok -and $m3Ok)) { Write-Host ("  API audit H7/M1/M2/M3 check FAILED: n=" + (($script:hxN.Keys | ForEach-Object { "$_=$($script:hxN[$_])" }) -join ',') + " sleep=$($script:hxSleep -join ',') tok=$($script:hxTok) g=$($hxG | ConvertTo-Json -Compress) m1b=$m1bErr") -ForegroundColor Red; $fail++ }
# ---- API audit H5: one Purview token renewal at a time per sign-in (two real background jobs race for it) ----
$h5s = Get-AsoAuthState; $h5s.Remove('H5Done'); $h5s.Remove('H5N')
$h5sb = { Use-AsoRefreshLock 'Ipps|Ipps|h5test' { $s = Get-AsoAuthState; if (-not $s['H5Done']) { [Threading.Thread]::Sleep(1500); $s['H5N'] = 1 + [int]$s['H5N']; $s['H5Done'] = $true } } }
$h5j = @(1, 2 | ForEach-Object { Start-AsoJob -Name "h5-$_" -Script $h5sb })
$h5t0 = Get-Date; while (@($h5j | Where-Object { -not $_.Handle.IsCompleted }).Count -and ((Get-Date) - $h5t0).TotalSeconds -lt 120) { [Threading.Thread]::Sleep(200) }
$h5Err = @($h5j | ForEach-Object { (Get-AsoJobState $_).Error } | Where-Object { $_ })
$h5Ok = [int]$h5s['H5N'] -eq 1 -and -not $h5Err.Count -and (Get-Content (Join-Path $root 'src/Core/Auth.ps1') -Raw) -match 'Use-AsoRefreshLock "Ipps\|\$key"' -and (Get-Content (Join-Path $root 'src/Core/Auth.ps1') -Raw) -notmatch 'function Use-AsoRefreshLock\(\[string\]\$Key'
Write-Host ("API audit H5: renewals under one lock={0} (renewals done={1}{2})" -f $h5Ok, [int]$h5s['H5N'], $(if ($h5Err.Count) { '; errors: ' + ($h5Err -join ' | ') }))
if (-not $h5Ok) { Write-Host '  API audit H5 check FAILED' -ForegroundColor Red; $fail++ }
# ---- API audit H1: a job where customers failed is never plain success ----
$h1A = [pscustomobject]@{ TenantId = 'a'; DisplayName = 'Alpha' }; $h1B = [pscustomobject]@{ TenantId = 'b'; DisplayName = 'Beta' }; $h1C = [pscustomobject]@{ TenantId = 'c'; DisplayName = 'Gamma' }
$h1ok = [pscustomobject]@{ Status = 'Completed'; Notes = @() }; $h1bad = [pscustomobject]@{ Status = 'Failed'; Notes = @('HTTP 403 Forbidden') }
$h1m = @((New-AsoTenantOutcome $h1A @($h1ok, $h1ok)), (New-AsoTenantOutcome $h1B @($h1bad, $h1bad)), (New-AsoTenantOutcome $h1C @($h1ok, $h1bad)))
$h1o = Get-AsoJobOutcome ([pscustomobject]@{ Failed = $false; Output = @($h1m + 'done') })
$h1all = Get-AsoJobOutcome ([pscustomobject]@{ Failed = $false; Output = @(New-AsoTenantOutcome $h1A @() 'NotSignedIn: no sign-in') })
$h1good = Get-AsoJobOutcome ([pscustomobject]@{ Failed = $false; Output = @(New-AsoTenantOutcome $h1A @($h1ok)) })
$h1rows = Get-AsoJobOutcome ([pscustomobject]@{ Failed = $false; Output = @([pscustomobject]@{ Name = 'x'; Outcome = 'Created' }, [pscustomobject]@{ Name = 'y'; Outcome = 'Failed' }) })
$h1rowsF = Get-AsoJobOutcome ([pscustomobject]@{ Failed = $false; Output = @([pscustomobject]@{ Name = 'y'; Outcome = 'Failed' }, [pscustomobject]@{ Name = 'z'; Outcome = 'Skipped' }) })
$h1cmp = Get-AsoJobOutcome ([pscustomobject]@{ Failed = $false; Output = @([pscustomobject]@{ Tenant = $h1A; Rows = @(); Error = '' }, [pscustomobject]@{ Tenant = $h1B; Rows = @(); Error = 'HTTP 401' }) })
$h1Ok = $h1o.outcome -eq 'partial' -and $h1o.note -match '^1 of 3 customer\(s\) failed: Beta \(2 of 2 check\(s\) failed - HTTP 403' -and $h1o.note -match 'Gamma \(1 of 2' -and $h1all.outcome -eq 'failed' -and $h1good.outcome -eq 'success' -and $h1rows.outcome -eq 'partial' -and $h1rowsF.outcome -eq 'failed' -and $h1cmp.outcome -eq 'partial' -and (Get-AsoJobOutcome ([pscustomobject]@{ Failed = $true; Output = @() })).outcome -eq 'failed'
Write-Host ("API audit H1: job outcome partial/failed/success detected={0} ('{1}')" -f $h1Ok, $h1o.note)
if (-not $h1Ok) { Write-Host '  API audit H1 check FAILED' -ForegroundColor Red; $fail++ }
# ---- API audit H2/H3/M5/M6 (Azure, app side): crashed run ends, expired-token hint, fresh token, Resource Graph cut marked ----
$azC = Get-AsoCustomer $pvT.TenantId; $azId = [string]$azC.TenantId
$azLf = Get-AsoAzureRemediationLog $azC; New-Item -ItemType Directory -Path (Split-Path $azLf) -Force | Out-Null
Set-Content -LiteralPath $azLf -Value "Remediating SEC-01...`nERROR: (ExpiredAuthenticationToken) The access token expiry UTC time is earlier than current UTC time." -Encoding UTF8
$script:AzureRemStart[$azId] = (Get-Date).AddMinutes(-2); $script:AzureRemPlan[$azId] = @{ controls = @('SEC-01'); whatIf = $false }; $script:AzureRunJob.Remove($azId)
$azR = @((Api-AzureRemediation @{ tenants = $azId }).tenants)[0]
$h2Ok = $azR.done -and $azR.failed -and $azR.log -match 'ended without completing' -and $azR.log -match '^NOTE: the Azure sign-in token expired'
$script:AzureRemStart.Remove($azId); $script:AzureRemPlan.Remove($azId); Remove-Item -LiteralPath $azLf -Force
$azSt = Get-AsoAuthState; $azKey = "Arm|$($azId.ToLowerInvariant())|arm"; $azSt.Tokens[$azKey] = @{ AccessToken = 'cached-old'; Expires = (Get-Date).AddMinutes(30) }
$azOrigH = $script:AsoHttpHandler; $script:AsoHttpHandler = $null; $azTokErr = ''; $azTok = $null; try { $azTok = Get-AsoAzureTokens -Tenant $azC } catch { $azTokErr = $_.Exception.Message }; $script:AsoHttpHandler = $azOrigH
$h3Ok = ($azTokErr -or $azTok.arm) -and [string]$azTok.arm -ne 'cached-old' -and ([string]$azSt.Tokens[$azKey].AccessToken -ne 'cached-old')   # never the cached token: a new one, or a clear 'not signed in'
$azArmOrig = Get-Item function:Invoke-AsoArmPost; $script:azArgN = 0
function Invoke-AsoArmPost { param($Tenant, $Uri, $Body) $script:azArgN++; [pscustomobject]@{ data = @(1..1000 | ForEach-Object { [pscustomobject]@{ id = $_ } }); '$skipToken' = 'more' } }
$script:AsoBatchFailures = New-Object System.Collections.Generic.List[string]
$azRows = @(Invoke-AsoResourceGraph -Tenant $azC -Subscriptions @('s') -Query 'resources')
Set-Item function:Invoke-AsoArmPost -Value $azArmOrig.ScriptBlock
$m5Ok = $azRows.Count -eq 20000 -and $script:azArgN -eq 20 -and (@($script:AsoBatchFailures) -join ' ') -match 'Azure Resource Graph returned more than 20000'
$script:AsoBatchFailures.Clear()
$m6Ok = (Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw) -match "AddMinutes\(-10\) \} \| Remove-Item" -and (Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw) -match 'WaitForExit\(3 \* 3600 \* 1000\)'
Write-Host ("API audit Azure: crashed run reported as ended={0}; fresh token for the toolkit={1}; Resource Graph cut marked={2}; token-file sweep 10 min + 3 h run limit={3}" -f $h2Ok, $h3Ok, $m5Ok, $m6Ok)
if (-not ($h2Ok -and $h3Ok -and $m5Ok -and $m6Ok)) { Write-Host ("  API audit Azure check FAILED: " + ($azR | ConvertTo-Json -Compress -Depth 3) + " tokErr=$azTokErr argN=$($script:azArgN)") -ForegroundColor Red; $fail++ }
# ---- API audit H6: Stop of one apply run; a new run never clears it ----
$h6a = [hashtable]::Synchronized(@{ stop = $false }); $h6b = [hashtable]::Synchronized(@{ stop = $false }); $script:ApplyStops['901'] = $h6a; $script:ApplyStops['902'] = $h6b
[void](Invoke-AsoApi -Method 'POST' -Path 'pkg/stop' -Body ([pscustomobject]@{ jobId = 901 }) -Query @{})
$h6one = $h6a.stop -and -not $h6b.stop
[void](Invoke-AsoApi -Method 'POST' -Path 'pkg/stop' -Body ([pscustomobject]@{}) -Query @{}); $h6all = $h6b.stop
$script:ApplyStops.Remove('901'); $script:ApplyStops.Remove('902')
$h6Ok = $h6one -and $h6all -and (Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw) -notmatch '\$script:ApplyStop\.stop = \$false'
Write-Host ("API audit H6: stop targets its own run={0}; stop without id stops all={1}" -f $h6one, $h6all)
if (-not $h6Ok) { Write-Host '  API audit H6 check FAILED' -ForegroundColor Red; $fail++ }
# ---- Sign-in fix: a Purview token is renewed from the customer's own Purview sign-in (the lock must not hide the session key) ----
foreach ($ipFn in 'Get-AsoIppsToken', 'Get-AsoIppsSessionKey', 'Use-AsoRefreshLock') { $ipAst = ([Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'src/Core/Auth.ps1'), [ref]$null, [ref]$null)).Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $ipFn }, $true); . ([scriptblock]::Create($ipAst.Extent.Text)) }   # earlier sections stub these out
$ipT = [pscustomobject]@{ TenantId = '7c0ffee0-0000-4000-8000-00000000abcd'; DisplayName = 'Ipps Renew Test'; Source = 'Direct'; Via = '' }; $ipSt = Get-AsoAuthState; $ipTid = $ipT.TenantId
$ipSt.Sessions["Ipps|$ipTid"] = @{ RefreshToken = 'rt-ipps-1'; ClientId = 'fb78d390-0c51-40cd-8e17-fdbfab77341b'; Account = 'admin@test'; HomeTenantId = $ipTid }; $ipSt.Tokens.Remove("Ipps|$ipTid|ipps")
$script:ipBody = $null; function Invoke-RestMethod { param($TimeoutSec, $Method, $Uri, $Body) $script:ipBody = $Body; [pscustomobject]@{ access_token = 'at-ipps-new'; refresh_token = 'rt-ipps-2'; expires_in = 3600 } }
$ipTok = Get-AsoIppsToken $ipT
$ipOk1 = $ipTok -and $ipTok.AccessToken -eq 'at-ipps-new' -and $script:ipBody.refresh_token -eq 'rt-ipps-1' -and $ipSt.Sessions["Ipps|$ipTid"].RefreshToken -eq 'rt-ipps-2'
# an expired Purview sign-in is forgotten under ITS key (not a lock name)
$ipSt.Tokens.Remove("Ipps|$ipTid|ipps")
function Invoke-RestMethod { param($TimeoutSec, $Method, $Uri, $Body) $e = [Microsoft.PowerShell.Commands.HttpResponseException]::new('400', [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]400)); $r = [Management.Automation.ErrorRecord]::new($e, 'x', 'InvalidOperation', $null); $r.ErrorDetails = [Management.Automation.ErrorDetails]::new('{"error":"invalid_grant","error_description":"AADSTS700082: The refresh token has expired"}'); throw $r }
$ipTok2 = Get-AsoIppsToken $ipT
$ipOk2 = -not $ipTok2 -and -not $ipSt.Sessions.ContainsKey("Ipps|$ipTid")
Remove-Item function:Invoke-RestMethod; $ipSt.Tokens.Remove("Ipps|$ipTid|ipps"); $ipSt.Sessions.Remove("Ipps|$ipTid")
Write-Host ("Sign-in fix: Purview token renewed from the session={0}; expired Purview sign-in forgotten={1}" -f $ipOk1, $ipOk2)
if (-not ($ipOk1 -and $ipOk2)) { Write-Host '  Purview renewal check FAILED' -ForegroundColor Red; $fail++ }
# ---- Sign-in fix: a new customer's first assessment waits until its sign-in chain (Azure, Exchange, Purview) has finished ----
$aaSaved = @($script:ActiveJobs); $script:ActiveJobs.Clear()
$aaIdle = Test-AsoAutoAssessWait
[void]$script:ActiveJobs.Add([pscustomobject]@{ Name = 'Customer sign-in (browser)' }); $aaSign = Test-AsoAutoAssessWait; $script:ActiveJobs.Clear()
[void]$script:ActiveJobs.Add([pscustomobject]@{ Name = 'Re-authenticate Contoso' }); $aaRe = Test-AsoAutoAssessWait; $script:ActiveJobs.Clear()
[void]$script:ActiveJobs.Add([pscustomobject]@{ Name = 'Alerts (auto)' }); $aaOther = Test-AsoAutoAssessWait; $script:ActiveJobs.Clear()
foreach ($x in $aaSaved) { [void]$script:ActiveJobs.Add($x) }
$aaOk = -not $aaIdle -and $aaSign -and $aaRe -and -not $aaOther
Write-Host ("Sign-in fix: first assessment waits for a running sign-in={0}" -f $aaOk)
if (-not $aaOk) { Write-Host '  auto-assessment wait check FAILED' -ForegroundColor Red; $fail++ }
# ---- Sign-in fix: a damaged customers.json is restored from the last good copy once (not warned about on every request) ----
$cjF = Get-AsoCustomerFile; $cjB = $cjF -replace '\.json$', '.backup.json'; $cjOrig = [IO.File]::ReadAllText($cjF); $cjOrigB = if (Test-Path $cjB) { [IO.File]::ReadAllText($cjB) } else { $null }
$cjList = '[{"TenantId":"11111111-aaaa-4aaa-8aaa-000000000001","DisplayName":"Backup Customer"}]'
[IO.File]::WriteAllText($cjB, $cjList); [IO.File]::WriteAllText($cjF, '[{"TenantId":"11111111-aaaa-4aaa-8aaa-0000000000'); $script:AsoCustCache = $null
$cj1 = @(Get-AsoCustomers)
$cjFixed = [IO.File]::ReadAllText($cjF) -match 'Backup Customer'; $cjKept = @(Get-ChildItem (Split-Path $cjF) -Filter 'customers.damaged-*.json')
$cj2 = @(Get-AsoCustomers)
$cjOk = $cj1.Count -eq 1 -and $cj1[0].DisplayName -eq 'Backup Customer' -and $cjFixed -and $cjKept.Count -eq 1 -and [IO.File]::ReadAllText($cjKept[0].FullName) -match '0000000000$' -and $cj2.Count -eq 1
# an empty list is still "no customers" (the backup must not bring removed customers back)
[IO.File]::WriteAllText($cjF, '[]'); $script:AsoCustCache = $null; $cjEmpty = @(Get-AsoCustomers).Count -eq 0
$cjKept | Remove-Item -Force; [IO.File]::WriteAllText($cjF, $cjOrig); if ($null -ne $cjOrigB) { [IO.File]::WriteAllText($cjB, $cjOrigB) } else { Remove-Item $cjB -Force }; $script:AsoCustCache = $null
Write-Host ("Sign-in fix: damaged customers.json restored once from the backup={0}; empty list stays empty={1}" -f $cjOk, $cjEmpty)
if (-not ($cjOk -and $cjEmpty)) { Write-Host '  customers.json repair check FAILED' -ForegroundColor Red; $fail++ }
# ---- Sign-in fix: a refresh token Microsoft refused is not sent again (once per sign-in, one log line); a new sign-in works again ----
foreach ($dtFn in 'Get-AsoToken', 'Invoke-AsoRefreshToken') { $dtAst = ([Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'src/Core/Auth.ps1'), [ref]$null, [ref]$null)).Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $dtFn }, $true); . ([scriptblock]::Create($dtAst.Extent.Text)) }
$dtT = [pscustomobject]@{ TenantId = '7c0ffee0-0000-4000-8000-0000000dead1'; DisplayName = 'Dead Token Test'; Source = 'Direct'; Via = '' }; $dtSt = Get-AsoAuthState; $dtK = "Graph|$($dtT.TenantId)"
$dtSt.Sessions[$dtK] = @{ RefreshToken = 'rt-dead'; ClientId = 'cid'; Account = 'a'; HomeTenantId = $dtT.TenantId }; $dtSt.Tokens.Remove("$dtK|graph"); $dtSt.NeedsReauth.Remove($dtK)
$dtH = $script:AsoHttpHandler; $script:AsoHttpHandler = $null; $script:dtN = 0
function Invoke-RestMethod { param($TimeoutSec, $Method, $Uri, $Body) $script:dtN++; if ($Body.refresh_token -eq 'rt-dead') { $e = [Exception]::new('bad'); $er = [Management.Automation.ErrorRecord]::new($e, 'x', 'NotSpecified', $null); $er.ErrorDetails = [Management.Automation.ErrorDetails]::new('{"error":"invalid_grant","error_description":"AADSTS70000: Provided grant is invalid or malformed."}'); throw $er }; [pscustomobject]@{ access_token = 'at-new'; refresh_token = 'rt-new2'; expires_in = 3600 } }
$dtE = @(); foreach ($i in 1..3) { try { [void](Get-AsoToken -Tenant $dtT -Resource graph) } catch { $dtE += [string]$_.Exception.Message } }
$dtOnce = $script:dtN -eq 1 -and $dtE.Count -eq 3 -and @($dtE | Where-Object { $_ -match '^NeedsReauth' }).Count -eq 3
$dtSt.Sessions[$dtK] = @{ RefreshToken = 'rt-fresh'; ClientId = 'cid'; Account = 'a'; HomeTenantId = $dtT.TenantId }   # what a new sign-in does
$dtTok = $null; try { $dtTok = Get-AsoToken -Tenant $dtT -Resource graph } catch { }
$dtAgain = $dtTok -eq 'at-new' -and $script:dtN -eq 2
Remove-Item function:Invoke-RestMethod; $script:AsoHttpHandler = $dtH; $dtSt.Sessions.Remove($dtK); $dtSt.Tokens.Remove("$dtK|graph"); $dtSt.NeedsReauth.Remove($dtK)
# the GUI learns where a waiting sign-in page is (and never after its time-out)
$dtSt.SignInWait = @{ url = 'http://localhost:51234/aso-start'; step = 'Sign-in complete'; since = (Get-Date).ToUniversalTime().ToString('o'); timeoutSec = 300 }; $dtW1 = Get-AsoSignInWait
$dtSt.SignInWait = @{ url = 'http://localhost:51234/aso-start'; step = 'x'; since = (Get-Date).AddMinutes(-20).ToUniversalTime().ToString('o'); timeoutSec = 300 }; $dtW2 = Get-AsoSignInWait; $dtSt.SignInWait = $null
$dtWait = $dtW1.url -eq 'http://localhost:51234/aso-start' -and $null -eq $dtW2 -and (Get-AsoApiState).PSObject -ne $null
Write-Host ("Sign-in fix: refused refresh token sent once (calls={0})={1}; new sign-in renews={2}; waiting sign-in page shown to the GUI={3}" -f $script:dtN, $dtOnce, $dtAgain, $dtWait)
if (-not ($dtOnce -and $dtAgain -and $dtWait)) { Write-Host '  dead token / sign-in wait check FAILED' -ForegroundColor Red; $fail++ }
# ---- 1.1.14: Purview delete runs visibly (one line per item, progress file), a timed-out removal is checked instead of reported as failed; audit log not in the Purview list ----
$fx = { param($n, $f) $a = ([Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$null)).Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true); . ([scriptblock]::Create($a.Extent.Text.Replace('function ', 'function global:'))) }
$prF = Join-Path $root 'src/Integrations/PurviewRest.ps1'
foreach ($n in 'Invoke-AsoComplianceCmd', 'Test-AsoCcRemoved', 'Find-AsoCcCreated') { & $fx $n $prF }
$v4Save = @{}; foreach ($f in 'Get-AsoIppsToken', 'Get-AsoComplianceHost', 'Get-AsoInitialDomain', 'Start-Sleep', 'Write-AsoLog') { $v4Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue) }
function global:Get-AsoIppsToken { [pscustomobject]@{ AccessToken = 'tok' } }; function global:Get-AsoComplianceHost { 'eur.ps.compliance.protection.outlook.com' }; function global:Get-AsoInitialDomain { 'x.onmicrosoft.com' }; function global:Start-Sleep { }
$global:v4Log = New-Object System.Collections.Generic.List[string]; function global:Write-AsoLog { param($Message, $Level) $global:v4Log.Add([string]$Message) }
$global:v4Calls = New-Object System.Collections.Generic.List[string]; $global:v4Plan = @{}; $global:v4Get = $null; $global:v4Tmo = @{}
function global:Invoke-RestMethod {
    param($Method, $Uri, $Headers, $Body, $ContentType, $TimeoutSec, $ErrorAction)
    $n = ([Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json).CmdletInput.CmdletName; $global:v4Calls.Add($n); $global:v4Tmo[$n] = $TimeoutSec
    $q = $global:v4Plan[$n]; if ($q -and $q.Count) { $st = $q[0]; $global:v4Plan[$n] = @($q | Select-Object -Skip 1); if ($st -gt 0) { throw [Microsoft.PowerShell.Commands.HttpResponseException]::new("Response status code $st", [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]$st)) } }
    if ($n -like 'Get-*') { return [pscustomobject]@{ value = @($global:v4Get) } }
    [pscustomobject]@{ value = @() }
}
$v4T = [pscustomobject]@{ TenantId = '99999999-aaaa-4aaa-8aaa-00000000000d'; DisplayName = 'V4 Test'; Source = 'Direct' }
# a) timed out, Microsoft shows PendingDeletion -> 'PendingDeletion:' (never sent again)
$global:v4Calls.Clear(); $global:v4Plan = @{ 'Remove-DlpCompliancePolicy' = @(502) }; $global:v4Get = [pscustomobject]@{ Name = 'P'; Mode = 'PendingDeletion' }
$v4a = ''; try { Invoke-AsoComplianceCmd -Tenant $v4T -Cmdlet 'Remove-DlpCompliancePolicy' -Params @{ Identity = 'P' } } catch { $v4a = $_.Exception.Message }
$v4aOk = $v4a -match '^PendingDeletion' -and ($global:v4Calls -join ',') -eq 'Remove-DlpCompliancePolicy,Get-DlpCompliancePolicy' -and $global:v4Tmo['Remove-DlpCompliancePolicy'] -eq 90 -and $global:v4Tmo['Get-DlpCompliancePolicy'] -eq 180
# b) timed out, the object is gone (404) -> success, logged
$global:v4Calls.Clear(); $global:v4Log.Clear(); $global:v4Plan = @{ 'Remove-DlpCompliancePolicy' = @(502); 'Get-DlpCompliancePolicy' = @(404) }
$v4b = ''; try { Invoke-AsoComplianceCmd -Tenant $v4T -Cmdlet 'Remove-DlpCompliancePolicy' -Params @{ Identity = 'P' } } catch { $v4b = $_.Exception.Message }
$v4bOk = -not $v4b -and ($global:v4Log -join ' ') -match 'treated as removed' -and @($global:v4Calls | Where-Object { $_ -eq 'Remove-DlpCompliancePolicy' }).Count -eq 1
# c) timed out, still there (not pending) -> the 'may still have been carried out' error after 3 checks, removal not repeated
$global:v4Calls.Clear(); $global:v4Plan = @{ 'Remove-DlpCompliancePolicy' = @(502) }; $global:v4Get = [pscustomobject]@{ Name = 'P'; Mode = 'Enable' }
$v4c = ''; try { Invoke-AsoComplianceCmd -Tenant $v4T -Cmdlet 'Remove-DlpCompliancePolicy' -Params @{ Identity = 'P' } } catch { $v4c = $_.Exception.Message }
$v4cOk = $v4c -match 'may still have been carried out' -and @($global:v4Calls | Where-Object { $_ -eq 'Get-DlpCompliancePolicy' }).Count -eq 3 -and @($global:v4Calls | Where-Object { $_ -eq 'Remove-DlpCompliancePolicy' }).Count -eq 1
Remove-Item function:Invoke-RestMethod -ErrorAction SilentlyContinue
# d) the removal script: every item announced before it is sent (log + progress file), PendingDeletion -> 'Deleting', progress file gone at the end
$v4In = Join-Path $pvDir 'v4-in.json'; $v4Res = Join-Path $pvDir 'v4-res.json'; $v4Bk = Join-Path $pvDir 'v4-bk.json'; Remove-Item $v4Res, "$v4Res.progress", $v4Bk -Force -ErrorAction SilentlyContinue
Set-Content -LiteralPath $v4In -Value (ConvertTo-Json -Depth 4 -InputObject @(@{ kind = 'DLP policy'; name = 'P1'; identity = 'P1' }, @{ kind = 'DLP policy'; name = 'P2'; identity = 'P2' })) -Encoding UTF8
$global:v4Prog = @()
$v4Stub = @'
function Get-DlpCompliancePolicy { param($Identity) $global:v4Prog += [string](Get-Content -LiteralPath ($global:v4ResPath + '.progress') -Raw -ErrorAction SilentlyContinue); [pscustomobject]@{ Name = $Identity } }
function Get-DlpComplianceRule { param($Policy, $ErrorAction) }
function Remove-DlpCompliancePolicy { param($Identity, $Confirm) if ($Identity -eq 'P1') { throw 'PendingDeletion: Microsoft accepted the deletion and is still processing it (the request answered HTTP 0).' } }
'@
$global:v4ResPath = $v4Res; $global:v4Log.Clear()
$v4Job = New-AsoPurviewRemoveCommand -Tenant $pvT -InFile $v4In -ResultFile $v4Res -BackupFile $v4Bk -WhatIf $false; $v4dErr = ''
try { & ([scriptblock]::Create($v4Stub + "`n" + $v4Job.Body)) *> $null } catch { $v4dErr = $_.Exception.Message }
$v4r = @{}; if (Test-Path $v4Res) { foreach ($x in @(Get-Content $v4Res -Raw | ConvertFrom-Json)) { $v4r[[string]$x.Name] = $x } }
$v4dOk = -not $v4dErr -and $v4r['P1'].Outcome -eq 'Deleting' -and $v4r['P2'].Outcome -eq 'Deleted' -and -not (Test-Path "$v4Res.progress") -and ($global:v4Prog -join '|') -match 'Removing DLP policy: P1 \(1 of 2\)' -and ($global:v4Prog -join '|') -match 'P2 \(2 of 2\)' -and ($global:v4Log -join '|') -match 'Purview .*Removing DLP policy: P2 \(2 of 2\)'
foreach ($f in @($v4Save.Keys)) { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue; Remove-Item "function:$f" -ErrorAction SilentlyContinue; if ($v4Save[$f]) { Set-Item "function:global:$f" -Value $v4Save[$f].ScriptBlock } }
$v4List = New-AsoPurviewListCommand -Tenant $pvT -OutFile (Join-Path $pvDir 'v4-list.json') -All
$v4eOk = $v4List.Body -notmatch 'AdminAuditLogConfig|audit log status' -and $v4List.Body -match '\$areaTotal = 8\b'
$v4Ui = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$v4fOk = $v4Ui -match 'pvRunText\(pend, prog, t1\)' -and $v4Ui -match 'W\.pvReading' -and $v4Ui -match "filter\(function \(r\) \{ return !r\.preview; \}\)" -and (Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw) -match 'progress = @\(\$progress\)'
Write-Host ("Purview delete 1.1.14: timeout + PendingDeletion -> pending (90 s removal timeout)={0}; timeout + gone -> removed={1}; timeout + still there -> error, not re-sent={2}; script shows each item + Deleting outcome={3} {4}; audit log not listed={5}; UI progress / no early 'Nothing found'={6}" -f $v4aOk, $v4bOk, $v4cOk, $v4dOk, $v4dErr, $v4eOk, $v4fOk)
if (-not ($v4aOk -and $v4bOk -and $v4cOk -and $v4dOk -and $v4eOk -and $v4fOk)) { Write-Host '  Purview delete 1.1.14 check FAILED' -ForegroundColor Red; $fail++ }
# ---- 1.1.14: Exchange Online and Defender for Office 365 are two sections; Exchange sign-in asked before reading; Defender for Endpoint approval ----
$v5Inv = @(Get-AsoInventoryTypes)
$v5Exo = @($v5Inv | Where-Object section -eq 'Exchange' | ForEach-Object id) | Sort-Object; $v5Mdo = @($v5Inv | Where-Object section -eq 'MDO' | ForEach-Object id) | Sort-Object
$v5aOk = ($v5Exo -join ',') -eq 'ExoInboundConnector,ExoOutboundConnector,ExoRemoteDomain,ExoTransportRule' -and $v5Mdo.Count -eq 7 -and @($v5Inv | Where-Object { $_.id -like 'AppProtection*' -and $_.section -ne 'Intune' }).Count -eq 0 -and
    @($v5Inv | Where-Object { $_.id -like 'Exo*' } | Where-Object { (Get-AsoExoArea $_.id) -ne $(if ($_.section -eq 'MDO') { 'Defender for Office 365' } else { 'Exchange Online' }) }).Count -eq 0 -and (Get-AsoExoArea 'ExoDkim') -eq 'Defender for Office 365' -and (Get-AsoExoArea 'ExoOrganization') -eq 'Exchange Online'
$v5bOk = $v4Ui -match "\['Exchange', 'Exchange Online'\], \['MDO', 'Defender for Office 365'\]" -and $v4Ui -notmatch "Exchange / Defender for Office 365'\]" -and $v4Ui -match "\['Intune', 'Intune \(all categories\)'\]"
$v5h1 = Get-AsoErrText ([pscustomobject]@{ Exception = [Exception]::new("NotSignedIn: there is no Purview sign-in for 'X'.") }); $v5h2 = Get-AsoErrText ([pscustomobject]@{ Exception = [Exception]::new("NotSignedIn: Azure is not connected for 'X'.") })
$v5cOk = $v5h1 -match 'Exchange / Purview sign-in' -and $v5h1 -notmatch 'Hint: deploy again' -and $v5h2 -match 'sign in when asked'
$apiF = Join-Path $root 'src/Server/Api.ps1'; $script:ExoAsked = @{}; & $fx 'New-AsoNeedExoSignIn' $apiF
$v5Save = Get-Item function:Get-AsoIppsToken -ErrorAction SilentlyContinue; function global:Get-AsoIppsToken { param($Tenant, $Resource) $null }
$v5T = [pscustomobject]@{ TenantId = '99999999-aaaa-4aaa-8aaa-00000000000e'; DisplayName = 'V5 Test'; Source = 'Direct' }; $v5D = [pscustomobject]@{ TenantId = '99999999-aaaa-4aaa-8aaa-00000000000f'; DisplayName = 'Demo'; Source = 'Demo' }
$v5n1 = New-AsoNeedExoSignIn @($v5T, $v5D); $v5n2 = New-AsoNeedExoSignIn @($v5T)
Remove-Item function:global:Get-AsoIppsToken -ErrorAction SilentlyContinue; if ($v5Save) { Set-Item function:global:Get-AsoIppsToken -Value $v5Save.ScriptBlock }
$v5dOk = $v5n1.needsPurviewSignIn -and @($v5n1.tenantIds).Count -eq 1 -and $v5n1.tenantIds[0] -eq $v5T.TenantId -and $null -eq $v5n2
# MDE approval: Microsoft's consent screen (prompt=consent) for the read app, then the change app, Ti.ReadWrite only; cached Defender tokens dropped
$v5Sv = @{}; foreach ($f in 'Invoke-AsoBrowserSignIn', 'Close-AsoBrowserTab', 'ConvertFrom-AsoJwt', 'Write-AsoLog') { $v5Sv[$f] = Get-Item "function:$f" -ErrorAction SilentlyContinue }
$global:v5Si = New-Object System.Collections.Generic.List[object]
function global:Invoke-AsoBrowserSignIn { param($ClientId, $Scopes, $Authority, $LoginHint, $Prompt, $StepTitle, $StepText, [switch]$HoldTab, [switch]$UseTab) $global:v5Si.Add([pscustomobject]@{ C = $ClientId; S = ($Scopes -join ' '); P = $Prompt; A = $Authority; H = [bool]$HoldTab; U = [bool]$UseTab }); @{ id_token = 'x' } }
function global:Close-AsoBrowserTab { param($Title, $Lines, $Text) }; function global:ConvertFrom-AsoJwt { param($t) [pscustomobject]@{ preferred_username = 'admin@v5.test' } }; function global:Write-AsoLog { param($Message, $Level) }
$v5st = Get-AsoAuthState; $v5tid = $v5T.TenantId; $v5st.Tokens["Graph|$v5tid|mde"] = @{ AccessToken = 'old' }; $v5st.Tokens["GraphWrite|$v5tid|mdewrite"] = @{ AccessToken = 'old' }; $v5st.Tokens["Graph|$v5tid|graph"] = @{ AccessToken = 'keep' }
$v5who = Grant-AsoMdeConsent -Tenant $v5T
foreach ($f in @($v5Sv.Keys)) { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue; if ($v5Sv[$f]) { Set-Item "function:global:$f" -Value $v5Sv[$f].ScriptBlock } }
$v5eOk = $global:v5Si.Count -eq 2 -and @($global:v5Si | Where-Object { $_.P -ne 'consent' -or $_.S -ne 'https://api.securitycenter.microsoft.com/Ti.ReadWrite' -or $_.A -ne $v5tid }).Count -eq 0 -and $global:v5Si[0].C -eq (Get-AsoClientId 'Graph') -and $global:v5Si[1].C -eq (Get-AsoClientId 'GraphWrite') -and $global:v5Si[0].H -and $global:v5Si[1].U -and
    -not $v5st.Tokens.ContainsKey("Graph|$v5tid|mde") -and -not $v5st.Tokens.ContainsKey("GraphWrite|$v5tid|mdewrite") -and $v5st.Tokens.ContainsKey("Graph|$v5tid|graph") -and $v5who -eq 'admin@v5.test'
$v5st.Tokens.Remove("Graph|$v5tid|graph")
# the GUI button appears for both Defender for Endpoint permission messages (the JS pattern is checked against the server texts)
$v5rx = [regex]::Match($v4Ui, 'var MDE_CONSENT_RX = /([^\n]+)/;').Groups[1].Value
$v5m1 = [regex]::Match((Get-Content (Join-Path $root 'src/Core/Auth.ps1') -Raw), 'AADSTS65001\|consent_required\|AADSTS90094''\) \{ (?:if \(\[string\]\$Tenant\.Source -eq ''GDAP'' -and \(Test-AsoGdapAppReady\)\) \{ Get-AsoMdeGdapText \} elseif \(\[string\]\$Tenant\.Source -eq ''GDAP''\) \{ )?"([^"]+)"').Groups[1].Value; $v5m2 = [regex]::Match((Get-Content (Join-Path $root 'src/Integrations/Defender.ps1') -Raw), 'access denied by Defender for Endpoint \(403\)[^"]+').Value
$v5fOk = $v5rx -and $v5m1 -match $v5rx -and $v5m2 -match $v5rx -and $v5m1 -match 'Approve Defender for Endpoint access' -and $v4Ui -match "api\('POST', 'mde/consent'" -and (Get-Content $apiF -Raw) -match "'POST mde/consent' \{ return Api-MdeConsent"
Write-Host ("Sections 1.1.14: Exchange Online / Defender for Office 365 split (app protection stays in Intune)={0}; GUI tabs={1}; Exchange sign-in hint={2}; Exchange sign-in asked before reading, once={3}; Defender for Endpoint consent (2 steps, consent screen, Ti.ReadWrite, tokens dropped)={4}; button shown for the permission texts={5}" -f $v5aOk, $v5bOk, $v5cOk, $v5dOk, $v5eOk, $v5fOk)
if (-not ($v5aOk -and $v5bOk -and $v5cOk -and $v5dOk -and $v5eOk -and $v5fOk)) { Write-Host '  sections 1.1.14 check FAILED' -ForegroundColor Red; $fail++ }
# ---- 1.1.16: report details - permanent roles via groups, admin MFA from roles + live methods, tiles = report KPIs ----
foreach ($fn in 'Get-AsoEntraRoleRows', 'Get-AsoMethodStrength', 'ConvertTo-AsoMethodNames') { $fa = ([Management.Automation.Language.Parser]::ParseFile("$root/src/Assessments/$(if ($fn -eq 'Get-AsoEntraRoleRows') { '02-Roles.ps1' } else { '03-AuthMethods.ps1' })", [ref]$null, [ref]$null)).Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $fn }, $true); . ([scriptblock]::Create(($fa.Extent.Text -replace '^function\s+', 'function global:'))) }
$rdT = @(Get-AsoCustomers | Where-Object { $_.Source -eq 'Demo' })[0]; Set-AsoDemoTenant $rdT; $script:AsoCurrentTenantId = $rdT.TenantId
$rdP = { param($id, $n, $g) @{ '@odata.type' = $(if ($g) { '#microsoft.graph.group' } else { '#microsoft.graph.user' }); id = $id; displayName = $n; userPrincipalName = $(if ($g) { $null } else { "$n@test.invalid" }); userType = 'Member'; accountEnabled = $true } }
$script:rdFix = {
    param([string]$u)
    $path = ($u -replace '^https://graph.microsoft.com/(v1.0|beta)', '')
    switch -Regex ($path) {
        '^/roleManagement/directory/roleDefinitions' { return @{ value = @(@{ id = 'ga'; displayName = 'Global Administrator'; templateId = '62e90394-69f5-4237-9190-012177145e10'; isPrivileged = $true }, @{ id = 'rd'; displayName = 'Global Reader'; templateId = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'; isPrivileged = $false }) } }
        '^/roleManagement/directory/roleAssignments(\?|$)' { return @{ value = @(
                    @{ principalId = 'uA'; roleDefinitionId = 'ga'; directoryScopeId = '/'; principal = (& $rdP 'uA' 'alice' $false) },
                    @{ principalId = 'uB'; roleDefinitionId = 'ga'; directoryScopeId = '/'; principal = (& $rdP 'uB' 'bob' $false) },
                    @{ principalId = 'uR'; roleDefinitionId = 'rd'; directoryScopeId = '/'; principal = (& $rdP 'uR' 'reader' $false) },
                    @{ principalId = 'g1'; roleDefinitionId = 'ga'; directoryScopeId = '/'; principal = (& $rdP 'g1' 'GA-Group' $true) },
                    @{ principalId = 'g3'; roleDefinitionId = 'ga'; directoryScopeId = '/'; principal = (& $rdP 'g3' 'GA-Activated-Group' $true) }) } }
        '^/roleManagement/directory/roleEligibilityScheduleInstances' { return @{ value = @(@{ principalId = 'g2'; roleDefinitionId = 'ga'; directoryScopeId = '/'; principal = (& $rdP 'g2' 'GA-Eligible-Group' $true) }, @{ principalId = 'uE'; roleDefinitionId = 'ga'; directoryScopeId = '/'; principal = (& $rdP 'uE' 'eve' $false) }) } }
        '^/roleManagement/directory/roleAssignmentScheduleInstances' { return @{ value = @(@{ principalId = 'uA'; roleDefinitionId = 'ga'; directoryScopeId = '/'; assignmentType = 'Assigned' }, @{ principalId = 'uB'; roleDefinitionId = 'ga'; directoryScopeId = '/'; assignmentType = 'Activated'; endDateTime = (Get-Date).AddHours(4).ToString('o') }, @{ principalId = 'g1'; roleDefinitionId = 'ga'; directoryScopeId = '/'; assignmentType = 'Assigned' }, @{ principalId = 'g3'; roleDefinitionId = 'ga'; directoryScopeId = '/'; assignmentType = 'Activated'; endDateTime = (Get-Date).AddHours(2).ToString('o') }) } }
        '^/groups/g1/transitiveMembers' { if ($path -match 'skiptoken') { return @{ value = @(@{ id = 'u3'; displayName = 'paged'; userPrincipalName = 'paged@test.invalid'; userType = 'Member'; accountEnabled = $true }) } }; return @{ value = @(@{ id = 'u1'; displayName = 'standing'; userPrincipalName = 'standing@test.invalid'; userType = 'Member'; accountEnabled = $true }, @{ id = 'u2'; displayName = 'pimactive'; userPrincipalName = 'pimactive@test.invalid'; userType = 'Member'; accountEnabled = $true }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/groups/g1/transitiveMembers?$skiptoken=x' } }
        '^/groups/g2/transitiveMembers' { return @{ value = @() } }
        '^/groups/g3/transitiveMembers' { return @{ value = @(@{ id = 'u9'; displayName = 'viaactivatedgroup'; userPrincipalName = 'v@test.invalid'; userType = 'Member'; accountEnabled = $true }) } }
        'privilegedAccess/group/assignmentScheduleInstances.*g1' { return @{ value = @(@{ principalId = 'u2'; accessId = 'member'; assignmentType = 'activated'; endDateTime = (Get-Date).AddHours(3).ToString('o'); principal = (& $rdP 'u2' 'pimactive' $false) }) } }
        'privilegedAccess/group/assignmentScheduleInstances.*g2' { return @{ value = @(@{ principalId = 'u4'; accessId = 'member'; assignmentType = 'assigned'; principal = (& $rdP 'u4' 'activeInEligGroup' $false) }) } }
        'privilegedAccess/group/' { return @{ value = @() } }
        default { return $null }
    }
}
Set-AsoHttpHandler { param($m, $u, $b)
    if ($u -match '\$batch') { $resp = @(foreach ($r in @($b.requests)) { $x = & $script:rdFix ([string]$r.url); if ($null -eq $x) { $x = @{ value = @() } }; @{ id = $r.id; status = 200; body = $x } }); return (ConvertTo-DemoObj @{ responses = $resp }) }
    $x = & $script:rdFix $u; if ($null -ne $x) { return (ConvertTo-DemoObj $x) }
    Invoke-AsoDemoHandler $m $u $b }
$rdRes = New-AsoResult -Id 'Roles' -Title 'x' -Tenant $rdT
$rdEr = Get-AsoEntraRoleRows -Tenant $rdT -Res $rdRes
Set-AsoHttpHandler { param($m, $u, $b) Invoke-AsoDemoHandler $m $u $b }
$rdPerm = @($rdEr.Rows | Where-Object Permanent -eq 'Yes' | ForEach-Object Principal | Sort-Object)
$rdState = { param($n, $via) [string](@($rdEr.Rows | Where-Object { $_.Principal -eq $n -and $_.Via -like "$via*" })[0].State) }
$rdOk1 = (($rdPerm -join ',') -eq 'alice,paged,standing')   # direct permanent + permanent group members (incl. 2nd page); not: activated bob, PIM-activated member, reader (not privileged), eligible, member of a PIM-activated group
$rdOk2 = ((& $rdState 'activeInEligGroup' 'PIM group') -like 'Eligible in PIM group*') -and ((& $rdState 'pimactive' 'PIM group') -like 'Active in PIM group*') -and ((& $rdState 'viaactivatedgroup' 'Group') -eq 'Active (PIM-activated) (via group)')
$rdOk3 = $rdEr.ActiveOk -and @($rdEr.Rows | Where-Object { $_.Principal -eq 'eve' -and $_.State -eq 'Eligible' }).Count -eq 1
# method strength rules
$ms = { param([string[]]$m) (Get-AsoMethodStrength $m).Strength }
$rdOk4 = ((& $ms @()) -eq 'None') -and ((& $ms @('email')) -eq 'No MFA') -and ((& $ms @('temporaryAccessPass')) -eq 'No MFA') -and ((& $ms @('mobilePhone')) -eq 'Weak (SMS/voice only)') -and ((& $ms @('mobilePhone', 'microsoftAuthenticatorPush')) -eq 'Standard MFA') -and ((& $ms @('softwareOneTimePasscode', 'fido2SecurityKey')) -eq 'Phishing-resistant') -and ((& $ms @('platformCredential')) -eq 'Phishing-resistant') -and ((& $ms @('windowsHelloForBusiness')) -eq 'Phishing-resistant') -and ((Get-AsoMethodStrength @('email')).Mfa -eq $false) -and ((Get-AsoMethodStrength @('mobilePhone')).Mfa -eq $true)
$mn = @(ConvertTo-AsoMethodNames @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.passwordAuthenticationMethod' }, [pscustomobject]@{ '@odata.type' = '#microsoft.graph.fido2AuthenticationMethod' }, [pscustomobject]@{ '@odata.type' = '#microsoft.graph.phoneAuthenticationMethod'; phoneType = 'alternateMobile' }, [pscustomobject]@{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod' }, [pscustomobject]@{ '@odata.type' = '#microsoft.graph.emailAuthenticationMethod' }))
$rdOk5 = (($mn -join ',') -eq 'fido2SecurityKey,alternateMobilePhone,microsoftAuthenticatorPush,email')
# whole demo run: admin set includes eligible + group admins, tiles = report KPIs
$rdRs = @{}; foreach ($x in @(Invoke-AsoTenantAssessment -Tenant $rdT -Config (Get-AsoConfig) -Assessments @('Roles', 'AuthMethods', 'UsersInventory', 'Guests'))) { $rdRs[$x.Id] = $x }
$rdAdm = @(($rdRs.AuthMethods.Tables | Where-Object Id -eq 'users').Rows | Where-Object Admin)
$rdRoleIds = @(@(($rdRs.Roles.Tables | Where-Object Id -eq 'entra').Rows) | Where-Object { $_.Type -in 'User', 'Guest' -and $_.PrincipalId } | ForEach-Object PrincipalId | Select-Object -Unique)
$rdOk6 = $rdAdm.Count -ge $rdRoleIds.Count -and @($rdAdm | Where-Object { $_.Source -eq 'Live (admin)' }).Count -eq $rdAdm.Count -and @($rdAdm | Where-Object { [string]$_.Roles -match 'eligible' }).Count -ge 1
foreach ($fn in 'Get-AsoDrillDefs', 'Select-AsoDrillRows') { $fa = ([Management.Automation.Language.Parser]::ParseFile("$root/src/Server/Api.ps1", [ref]$null, [ref]$null)).Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $fn }, $true); . ([scriptblock]::Create(($fa.Extent.Text -replace '^function\s+', 'function global:'))) }
$rdDefs = Get-AsoDrillDefs; $rdKv = { param($r, $k) [string](@($r.Kpis | Where-Object Key -eq $k)[0].Value) }
$rdPairs = @(@('permPriv', 'Roles', 'permanentPriv'), @('adminNoMfa', 'AuthMethods', 'adminNoMfa'), @('adminNoPhish', 'AuthMethods', 'adminNoPhishRes'), @('usersNoMfa', 'UsersInventory', 'usersNoMfa'), @('guestsPrivileged', 'Guests', 'guestsPrivileged'), @('entraActivePriv', 'Roles', 'entraActivePrivPeople'), @('gaAll', 'Roles', 'gaTotal'))
$rdMis = @(foreach ($p in $rdPairs) { $c1 = @(Select-AsoDrillRows $rdDefs[$p[0]] $rdRs[$p[1]]).Count; if ("$c1" -ne (& $rdKv $rdRs[$p[1]] $p[2])) { "$($p[0]) box=$c1 report=$(& $rdKv $rdRs[$p[1]] $p[2])" } })
$rdOk7 = $rdMis.Count -eq 0
$rdInvPhr = [string](& $rdKv $rdRs.UsersInventory 'adminsNoPhishResistant'); $rdOk8 = $rdInvPhr -eq (& $rdKv $rdRs.AuthMethods 'adminNoPhishRes')
Write-Host "Report details 1.1.16: permanent = direct + standing group members (paged), not PIM-activated=$rdOk1 [$($rdPerm -join ',')]; effective PIM-group state=$rdOk2; eligible kept=$rdOk3; method strength=$rdOk4; method names=$rdOk5; admins from roles + live methods=$rdOk6; boxes = report KPIs=$rdOk7 $($rdMis -join '; '); inventory = auth methods admins=$rdOk8"
if (-not ($rdOk1 -and $rdOk2 -and $rdOk3 -and $rdOk4 -and $rdOk5 -and $rdOk6 -and $rdOk7 -and $rdOk8)) { Write-Host '  report details check FAILED' -ForegroundColor Red; $fail++ }
# ---- 1.1.17: Purview label names + retention removal, Exchange read summary, Defender for Endpoint consent read / write, GUI changes ----
$v6List = Join-Path $pvDir 'v6-list.json'; Remove-Item $v6List -Force -ErrorAction SilentlyContinue
$v6Job = New-AsoPurviewListCommand -Tenant $pvT -OutFile $v6List -All
try { & ([scriptblock]::Create($plStub + "`n" + $v6Job.Body)) *> $null } catch { }
$v6L = @(@(Get-Content $v6List -Raw | ConvertFrom-Json) | Where-Object kind -eq 'Sensitivity label')[0]
$v6aOk = $v6L.name -eq 'Label 1' -and $v6L.oname -eq 'lab1'
$v6In = Join-Path $pvDir 'v6-rm-in.json'; $v6Res = Join-Path $pvDir 'v6-rm-res.json'; $v6Bk = Join-Path $pvDir 'v6-rm-bk.json'; Remove-Item $v6Res, $v6Bk -Force -ErrorAction SilentlyContinue
@(@{ kind = 'Retention policy'; name = 'Normal'; identity = 'rN' }, @{ kind = 'Retention policy'; name = 'Pending'; identity = 'rP' }) | ConvertTo-Json | Set-Content $v6In
$v6Stub = @'
$global:v6Calls = @()
function Get-RetentionCompliancePolicy { param($Identity, $ErrorAction) if ($Identity -eq 'rP') { [pscustomobject]@{ Name = 'Pending'; Mode = 'PendingDeletion' } } elseif ($Identity) { [pscustomobject]@{ Name = $Identity; Mode = 'Enforce'; DistributionStatus = 'Success' } } }
function Remove-RetentionCompliancePolicy { param($Identity, [switch]$ForceDeletion, $Confirm) $global:v6Calls += "$Identity|$([bool]$ForceDeletion)" }
'@
$v6Rm = New-AsoPurviewRemoveCommand -Tenant $pvT -InFile $v6In -ResultFile $v6Res -BackupFile $v6Bk -WhatIf $false
try { & ([scriptblock]::Create($v6Stub + "`n" + $v6Rm.Body)) *> $null } catch { }
$v6bOk = (($global:v6Calls -join ',') -eq 'rN|False,rP|True') -and @(@(Get-Content $v6Res -Raw | ConvertFrom-Json) | Where-Object Outcome -eq 'Deleted').Count -eq 2
# Defender for Endpoint: read approval alone (read app), write approval alone (change app)
$v6Sv = @{}; foreach ($f in 'Invoke-AsoBrowserSignIn', 'Close-AsoBrowserTab', 'ConvertFrom-AsoJwt', 'Write-AsoLog') { $v6Sv[$f] = Get-Item "function:$f" -ErrorAction SilentlyContinue }
$global:v6Si = New-Object System.Collections.Generic.List[object]
function global:Invoke-AsoBrowserSignIn { param($ClientId, $Scopes, $Authority, $LoginHint, $Prompt, $StepTitle, $StepText, [switch]$HoldTab, [switch]$UseTab) $global:v6Si.Add([pscustomobject]@{ C = $ClientId; P = $Prompt; H = [bool]$HoldTab; U = [bool]$UseTab }); @{ id_token = 'x' } }
function global:Close-AsoBrowserTab { param($Title, $Lines, $Text) }; function global:ConvertFrom-AsoJwt { param($t) [pscustomobject]@{ preferred_username = 'admin@v6.test' } }; function global:Write-AsoLog { param($Message, $Level) }
[void](Grant-AsoMdeConsent -Tenant $v5T -Mode Read); $v6r = $global:v6Si.ToArray(); $global:v6Si.Clear()
[void](Grant-AsoMdeConsent -Tenant $v5T -Mode Write); $v6w = $global:v6Si.ToArray()
foreach ($f in @($v6Sv.Keys)) { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue; if ($v6Sv[$f]) { Set-Item "function:global:$f" -Value $v6Sv[$f].ScriptBlock } }
$v6cOk = $v6r.Count -eq 1 -and $v6r[0].C -eq (Get-AsoClientId 'Graph') -and $v6r[0].P -eq 'consent' -and $v6w.Count -eq 1 -and $v6w[0].C -eq (Get-AsoClientId 'GraphWrite') -and $v6w[0].H -and -not $v6w[0].U
# asked automatically: only when Microsoft says 'not approved', never for demo customers, once per 10 minutes
$script:MdeAsked = @{}; & $fx 'New-AsoNeedMdeConsent' $apiF
$v6TokSv = Get-Item function:Get-AsoToken -ErrorAction SilentlyContinue
function global:Get-AsoToken { param($Tenant, $Resource) if ($Tenant.TenantId -eq $v5T.TenantId) { throw "MdeNotAvailable: Defender for Endpoint has not been approved for ALSecuro in this customer yet." }; 'tok' }
$v6n1 = New-AsoNeedMdeConsent @($v5T, $v5D) -Write; $v6n2 = New-AsoNeedMdeConsent @($v5T) -Write; $v6n3 = New-AsoNeedMdeConsent @($v5T)
Remove-Item function:global:Get-AsoToken -ErrorAction SilentlyContinue; if ($v6TokSv) { Set-Item function:global:Get-AsoToken -Value $v6TokSv.ScriptBlock }
$v6dOk = $v6n1.needsMdeConsent -and $v6n1.mode -eq 'write' -and @($v6n1.tenantIds).Count -eq 1 -and $null -eq $v6n2 -and $v6n3.mode -eq 'read'
$v6Api = Get-Content $apiF -Raw; $v6Ui = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$v6eOk = $v6Api -match "transport -eq 'mde' \}\)\.Count\) \{ \`$nm = New-AsoNeedMdeConsent" -and $v6Api -match 'New-AsoNeedMdeConsent \$Tenants -Write' -and $v6Ui -match 'r\.needsMdeConsent' -and $v6Api -match 'ReadInfo = ' -and $v6Api -match 'info = @\(\$script:InvInfo'
$v6fOk = $v6Ui -notmatch "text: 'High impact'" -and $v6Ui -notmatch 'Save / print as HTML report' -and $v6Ui -match "\{ on: false, tier: 'auto' \}" -and $v6Ui -match 'pv: false, mi: false' -and $v6Ui.IndexOf("class: 'wzcompare'") -lt $v6Ui.IndexOf("var treeBox = el('div')") -and $v6Ui.IndexOf("class: 'wzcompare'") -gt 0 -and
    $v6Ui -match "subTool\('packages', 'manual'\)" -and $v6Ui -match "subTool\('undo', 'delete'\)" -and $v6Ui -match "subTool\('clone', 'restore'\)" -and $v6Ui -match 'SUBTOOLS\[p\]\[a\.open\]\(\)'
Write-Host ("Fixes 1.1.17: label display name (internal name kept)={0}; retention policy -ForceDeletion only when PendingDeletion={1}; Defender approval read / write separately={2}; asked automatically before read / change={3}; wired (read tab, delete, GUI, Exchange read summary)={4}; GUI (no High impact badge, no report link, nothing pre-ticked, compare on top, tools in new tab)={5}" -f $v6aOk, $v6bOk, $v6cOk, $v6dOk, $v6eOk, $v6fOk)
if (-not ($v6aOk -and $v6bOk -and $v6cOk -and $v6dOk -and $v6eOk -and $v6fOk)) { Write-Host '  fixes 1.1.17 check FAILED' -ForegroundColor Red; $fail++ }
# ---- 1.1.18: alert assets, dashboard pins, mixed licences, licensing guides from GitHub, Defender for Cloud plans, updater ----
$w8a = [pscustomobject]@{ evidence = @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.security.ipEvidence'; ipAddress = '00.00.00.00' }, [pscustomobject]@{ '@odata.type' = '#microsoft.graph.security.azureResourceEvidence'; resourceName = 'stg-sample' }, [pscustomobject]@{ '@odata.type' = '#microsoft.graph.security.ipEvidence'; ipAddress = '203.0.113.7' }, [pscustomobject]@{ '@odata.type' = '#microsoft.graph.security.oauthApplicationEvidence'; displayName = 'Sample App' }) }
$w8 = @(Get-AsoAlertAssets $w8a); $w8b = @(Get-AsoAlertAssets ([pscustomobject]@{ evidence = @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.security.ipEvidence'; ipAddress = '0.0.0.0' }) }))
$w8Ok = ($w8 -join ',') -eq 'stg-sample,Sample App,203.0.113.7' -and $w8b.Count -eq 0
$w8Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw; $w8Pin = $w8Js -notmatch 'every box pinned'
# mixed licences: tier per plan, add-on only for some users (guide stubbed; no real tenant data)
$w8Fam = [pscustomobject]@{ id = 'T'; title = 'Test family'; guide = $true; tierOrder = @('Lo', 'Hi'); defaultTier = 'Lo'; source = 'none' }
$w8Guide = @([pscustomobject]@{ Tier = 'Hi'; License = 'Microsoft 365 E5'; Support = 'Full'; Base = 'E5'; Addons = @(); Mode = 'All'; Note = '' }, [pscustomobject]@{ Tier = 'Hi'; License = 'Business Premium + Defender Suite'; Support = 'Full'; Base = 'BP'; Addons = @('DefenderSuite'); Mode = 'All'; Note = '' }, [pscustomobject]@{ Tier = 'Lo'; License = 'Business Premium'; Support = 'Full'; Base = 'BP'; Addons = @(); Mode = 'All'; Note = '' })
$w8Orig = ${function:Get-AsoLicenseGuide}; ${function:global:Get-AsoLicenseGuide} = { param($Family) $w8Guide }
$w8P1 = [pscustomobject]@{ Base = 'E5'; BaseLabel = 'Microsoft 365 E5'; BaseRank = 5; Addons = @(); Capabilities = @(); Overridden = $false; BaseUse = @([pscustomobject]@{ Id = 'E5'; Label = 'Microsoft 365 E5'; Rank = 5; Assigned = 30 }, [pscustomobject]@{ Id = 'BP'; Label = 'Microsoft 365 Business Premium'; Rank = 3; Assigned = 10 }); AddonUse = @() }
$w8R1 = Resolve-AsoPackageTier -Family $w8Fam -Profile $w8P1
$w8P2 = [pscustomobject]@{ Base = 'BP'; BaseLabel = 'Microsoft 365 Business Premium'; BaseRank = 3; Addons = @('DefenderSuite'); Capabilities = @(); Overridden = $false; BaseUse = @([pscustomobject]@{ Id = 'BP'; Label = 'Microsoft 365 Business Premium'; Rank = 3; Assigned = 20 }); AddonUse = @([pscustomobject]@{ Id = 'DefenderSuite'; Label = 'Defender Suite'; Assigned = 5 }) }
$w8R2 = Resolve-AsoPackageTier -Family $w8Fam -Profile $w8P2
$w8P3 = [pscustomobject]@{ Base = 'BP'; BaseLabel = 'Microsoft 365 Business Premium'; BaseRank = 3; Addons = @(); Capabilities = @(); Overridden = $false; BaseUse = @([pscustomobject]@{ Id = 'BP'; Label = 'Microsoft 365 Business Premium'; Rank = 3; Assigned = 20 }); AddonUse = @() }
$w8R3 = Resolve-AsoPackageTier -Family $w8Fam -Profile $w8P3
$w8P4 = $w8P1.PSObject.Copy(); $w8P4.Overridden = $true; $w8R4 = Resolve-AsoPackageTier -Family $w8Fam -Profile $w8P4
${function:global:Get-AsoLicenseGuide} = $w8Orig
$w8Mix = $w8R1.Tier -eq 'Hi' -and $w8R1.LicenceNote -match '10 user\(s\) on Microsoft 365 Business Premium fit Lo' -and $w8R2.Tier -eq 'Hi' -and $w8R2.LicenceNote -match 'covers 5 of 20' -and $w8R2.LicenceNote -match 'fit Lo' -and -not $w8R3.LicenceNote -and $w8R3.Tier -eq 'Lo' -and -not $w8R4.LicenceNote
# licensing guide: the README fetched on its own wins when it is newer than the downloaded package
$w8Src = [pscustomobject]@{ id = 'w8guide'; name = 'W8'; repo = 'x/y'; branch = 'main' }; $w8Dir = Get-AsoSourceDir $w8Src
New-Item -ItemType Directory -Path (Join-Path $w8Dir 'content'), (Join-Path $w8Dir 'guide') -Force | Out-Null
Set-Content (Join-Path $w8Dir 'content/README.md') '| old |'; Set-Content (Join-Path $w8Dir '.commit') 'abc'; [IO.File]::SetLastWriteTimeUtc((Join-Path $w8Dir '.commit'), (Get-Date).ToUniversalTime().AddHours(-5))
Set-Content (Join-Path $w8Dir 'guide/README.md') '| new |'
$w8G1 = Get-AsoGuideReadme $w8Src; [IO.File]::SetLastWriteTimeUtc((Join-Path $w8Dir 'guide/README.md'), (Get-Date).ToUniversalTime().AddHours(-9)); $w8G2 = Get-AsoGuideReadme $w8Src
Remove-Item $w8Dir -Recurse -Force
$w8PsTxt = Get-Content (Join-Path $root 'src/Integrations/PolicySources.ps1') -Raw
$w8Guide2 = $w8G1.From -eq 'GitHub README' -and $w8G2.From -eq 'downloaded policy package' -and $w8PsTxt -match 'raw\.githubusercontent\.com/\$\(\$Source\.repo\)/\$branch/README\.md' -and $w8PsTxt -match 'Update-AsoLicenseGuide -Source \$s' -and $w8PsTxt -match 'has no tables'
# Licensing report of the demo customers: licence mix + Defender for Cloud plans
$w8Lic = @(Get-AsoCustomers | ForEach-Object { Get-AsoResult $_.TenantId 'Licensing' } | Where-Object { $_ })
$w8Tab = @($w8Lic | ForEach-Object { @($_.Tables | ForEach-Object { $_.Id }) }) | Select-Object -Unique
$w8E5 = @($w8Lic | Where-Object { @($_.Profile.BaseUse).Count -gt 1 })
$w8Az0 = @(Get-AsoCustomers | Where-Object { $_.Source -eq 'Demo' })[0]; $w8Subs = @($w8Az0.AzureSubscriptionIds); [void](Set-AsoCustomer -TenantId $w8Az0.TenantId -AzureSubscriptionIds @('sub-1'))
$w8Az = Get-AsoCustomer $w8Az0.TenantId
if ($w8Az) { Initialize-AsoDemo; Set-AsoDemoTenant $w8Az; $script:AsoCurrentTenantId = $w8Az.TenantId; $w8Cp = Get-AsoDefenderForCloudPlans $w8Az; $w8Dfs = Get-AsoDefenderForServersAzure $w8Az -Plans $w8Cp; $w8LicR = Invoke-AsoLicensingAssessment -Tenant $w8Az; Stop-AsoDemo }
[void](Set-AsoCustomer -TenantId $w8Az0.TenantId -AzureSubscriptionIds $w8Subs)
$w8Plans = @($w8Cp.Rows)
$w8Rep = ($w8Tab -contains 'licencemix') -and @($w8LicR.Tables | Where-Object Id -eq 'mdcplans').Count -eq 1 -and $w8Dfs.State -in 'On', 'Off' -and $w8E5.Count -ge 1 -and @($w8Plans | Where-Object { $_.PlanName -eq 'Defender CSPM' }).Count -ge 1 -and @($w8Plans | Where-Object { $_.PlanName -eq 'Defender for Servers' }).Count -ge 1
# the in-app update is removed: no update code, routes, UI or config left
$w8Js2 = Get-Content (Join-Path $root 'src/Web/app.js') -Raw; $w8Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw
$w8Upd = -not (Test-Path (Join-Path $root 'src/Core/Update.ps1')) -and -not (Test-Path (Join-Path $root 'tools/Apply-Update.ps1')) -and $w8Api -notmatch "'(GET|POST) update" -and $w8Api -notmatch 'Get-AsoUpdateInfo' -and $w8Js2 -notmatch 'startAppUpdate|Check for app update' -and -not (Get-AsoConfig).PSObject.Properties['update'] -and (Get-AsoLocalVersion) -match '^\d+\.\d+\.\d+$'
Write-Host ("Fixes 1.1.18: alert assets (named first, placeholder IP dropped)={0}; pins never reset={1}; mixed licences (per plan, partial add-on, none when single / override)={2}; licensing guide refreshed from GitHub={3}; Licensing report (licence mix, Defender for Cloud plans)={4}; in-app update removed={5}" -f $w8Ok, $w8Pin, $w8Mix, $w8Guide2, $w8Rep, $w8Upd)
if (-not ($w8Ok -and $w8Pin -and $w8Mix -and $w8Guide2 -and $w8Rep -and $w8Upd)) { Write-Host "  1.1.18 check FAILED (assets=$($w8 -join ',') r1=$($w8R1.Tier)/$($w8R1.LicenceNote) r2=$($w8R2.Tier)/$($w8R2.LicenceNote) r3=$($w8R3.Tier)/$($w8R3.LicenceNote) r4=$($w8R4.LicenceNote) g=$($w8G1.From)/$($w8G2.From) tabs=$($w8Tab -join ',') e5=$($w8E5.Count) plans=$($w8Plans.Count))" -ForegroundColor Red; $fail++ }
# ---------- 1.1.20: Purview reads only the ticked areas and in parallel, label names, sites with concealed names, GDAP partner groups, one Undo list ----------
$x0 = [pscustomobject]@{ TenantId = '12121212-1212-1212-1212-121212121212'; DisplayName = 'X20'; Source = 'Direct' }
[void](Set-AsoCustomer -TenantId $x0.TenantId -DisplayName 'X20' -Source Direct -SignedInAs 'admin@x20.example')
$x0f = Join-Path $DataDir 'x20-inv.json'
$x0c = New-AsoPurviewListCommand -Tenant $x0 -OutFile $x0f -All -Areas 'dlp', 'label'
$x0Areas = @([regex]::Matches($x0c.Body, '(?m)^\s*Read-Area ')).Count
$x0Ok = @($x0c.Areas).Count -eq 2 -and @($x0c.Prefetch) -contains 'Get-Label' -and @($x0c.Prefetch) -contains 'Get-DlpCompliancePolicy' -and @($x0c.Prefetch).Count -eq 2 -and $x0c.Body -notmatch 'Get-RetentionCompliancePolicy' -and $x0c.Body -notmatch '#A:'
$x0Bad = Api-PurviewList @{ tenantIds = @($x0.TenantId); areas = @('dlp', 'Remove-Everything') }
$x0Ok = $x0Ok -and $x0Bad.ok -eq $false -and [string]$x0Bad.error -match 'Unknown Purview area'
# parallel prefetch: clean answers cached and served once; a throttled one falls back; a call with parameters never uses the cache
$x1Orig = @{}; foreach ($n in 'Get-AsoIppsToken', 'Get-AsoComplianceHost', 'Get-AsoInitialDomain', 'Invoke-AsoCcHttpBatch', 'Invoke-AsoComplianceCmd') { $x1Orig[$n] = (Get-Item "Function:\$n").ScriptBlock }
$script:x1Sent = New-Object System.Collections.Generic.List[string]
Set-Item Function:\Get-AsoIppsToken { param($T, $K) [pscustomobject]@{ AccessToken = 'test-token' } }
Set-Item Function:\Get-AsoComplianceHost { param($T, $Tok) 'eur.ps.compliance.protection.outlook.com' }
Set-Item Function:\Get-AsoInitialDomain { param($T) 'x20.onmicrosoft.com' }
Set-Item Function:\Invoke-AsoCcHttpBatch { param($Requests, $Throttle, $TimeoutSec) $o = @{}; foreach ($r in $Requests) { $o[$r.Key] = if ($r.Key -eq 'Get-DlpCompliancePolicy') { @{ Status = 429; Text = ''; Ms = 5 } } else { @{ Status = 200; Text = '{"value":[{"Name":"pre-' + $r.Key + '"}]}'; Ms = 5 } } }; $o }
Set-Item Function:\Invoke-AsoComplianceCmd { param($Tenant, $Cmdlet, $Params) $script:x1Sent.Add("$Cmdlet|$(@($Params.Keys) -join ',')"); [pscustomobject]@{ Name = "live-$Cmdlet" } }
$x1Log = Join-Path $DataDir 'x20-run.txt'
$x1Body = 'Write-Host ("A=" + (@(Get-Label)[0].Name)); Write-Host ("B=" + (@(Get-Label -Identity x -ErrorAction Stop)[0].Name)); Write-Host ("C=" + (@(Get-Label)[0].Name)); Write-Host ("D=" + (@(Get-DlpCompliancePolicy)[0].Name))'
Invoke-AsoPurviewRestBody -Tenant $x0 -Body $x1Body -Log $x1Log -Prefetch 'Get-Label', 'Get-DlpCompliancePolicy'
foreach ($n in $x1Orig.Keys) { Set-Item "Function:\$n" $x1Orig[$n] }
$x1Txt = Get-Content $x1Log -Raw
$x1Ok = $x1Txt -match 'A=pre-Get-Label' -and $x1Txt -match 'B=live-Get-Label' -and $x1Txt -match 'C=live-Get-Label' -and $x1Txt -match 'D=live-Get-DlpCompliancePolicy' -and $x1Txt -match 'Read 1 of 2 area' -and $x1Txt -notmatch 'test-token' -and @($script:x1Sent | Where-Object { $_ -eq 'Get-Label|Identity' }).Count -eq 1
# deployment: a customer label with the same display name is not created again, and the reads are done in parallel first
$x2c = New-AsoPurviewNativeDeployCommand -Tenant $x0 -Options @{ skipTenantSettings = $true; skipDlp = $true } -WhatIf $true
$x2Orig = (Get-Item Function:\Invoke-AsoComplianceCmd).ScriptBlock
Set-Item Function:\Invoke-AsoComplianceCmd { param($Tenant, $Cmdlet, $Params) if ($Cmdlet -eq 'Get-Label') { [pscustomobject]@{ Name = 'Confidential-MS'; DisplayName = 'Confidential'; Identity = 'g1' } } elseif ($Cmdlet -eq 'Get-LabelPolicy') { @() } else { @() } }
$x2Log = Join-Path $DataDir 'x20-dep.txt'; Invoke-AsoPurviewRestBody -Tenant $x0 -Body $x2c.Body -Log $x2Log -Prefetch @($x2c.Prefetch)
Set-Item Function:\Invoke-AsoComplianceCmd $x2Orig
$x2Rows = @(Get-Content $x2Log | Where-Object { $_ -like '##ROW##*' } | ForEach-Object { $_.Substring(7) | ConvertFrom-Json })
$x2Ok = @($x2c.Prefetch) -contains 'Get-Label' -and @($x2c.Prefetch) -notcontains 'Get-DlpCompliancePolicy' -and @($x2Rows | Where-Object { $_.Name -eq 'Confidential' -and $_.Outcome -eq 'Exists' }).Count -eq 1 -and @($x2Rows | Where-Object { $_.Name -eq 'General' -and $_.Outcome -eq 'Would create' }).Count -eq 1 -and @($x2Rows | Where-Object { $_.Area -eq 'Label policy' -and $_.Outcome -eq 'Would create' }).Count -eq 1
# SharePoint sites: names concealed in the usage report -> address and name from the site list (matched on Site Id); report not readable -> the site list
$x3Sid = '31313131-3131-3131-3131-313131313131'; $x3H = $script:AsoHttpHandler; $x3Ms = (Get-Item Function:\Get-AsoMissingScopes).ScriptBlock; Set-Item Function:\Get-AsoMissingScopes { param($Tenant, $Needed) @() }
$script:x3Fail = $false
Set-AsoHttpHandler { param($m, $u, $b)
    if ($u -match 'getSharePointSiteUsageDetail') { if ($script:x3Fail) { throw 'HTTP 403 Forbidden' }; return @([pscustomobject]@{ 'Report Refresh Date' = '2026-12-01'; 'Site Id' = $x3Sid; 'Site URL' = ''; 'Owner Display Name' = 'A1B2C3D4E5F60718293A4B5C6D7E8F90'; 'Owner Principal Name' = ''; 'Is Deleted' = 'False'; 'Last Activity Date' = '2026-11-30'; 'File Count' = '3'; 'Active File Count' = '1'; 'Page View Count' = '5'; 'Storage Used (Byte)' = '1073741824'; 'Root Web Template' = 'Team Site' }) }
    if ($u -match '/sites\?search') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = "x20.sharepoint.com,$x3Sid,abc"; webUrl = 'https://x20.sharepoint.com/sites/Finance'; displayName = 'Finance team' }) } }
    [pscustomobject]@{ value = @() } }
$x3R = Invoke-AsoSitesGroupsAssessment -Tenant $x0 -Config (Get-AsoConfig)
$script:x3Fail = $true; $x3R2 = Invoke-AsoSitesGroupsAssessment -Tenant $x0 -Config (Get-AsoConfig)
$script:AsoHttpHandler = $x3H; Set-Item Function:\Get-AsoMissingScopes $x3Ms
$x3a = @(($x3R.Tables | Where-Object Id -eq 'sites').Rows); $x3b = @(($x3R2.Tables | Where-Object Id -eq 'sites').Rows)
$x3Ok = $x3a.Count -eq 1 -and $x3a[0].Site -eq 'Finance team' -and $x3a[0].Url -like '*/sites/Finance' -and $x3a[0].StorageGB -eq 1 -and $x3b.Count -eq 1 -and $x3b[0].Status -notmatch 'no owner' -and (@($x3R2.Notes) -join ' ') -match 'site list'
# GDAP partner groups in the roles report: partner access, no "could not be read" notes, no PIM for Groups calls for them
$script:x4Pim = 0; $x4H = $script:AsoHttpHandler
Set-AsoHttpHandler { param($m, $u, $b)
    if ($u -match 'roleDefinitions') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'r1'; displayName = 'Global Administrator'; templateId = '62e90394-69f5-4237-9190-012177145e10'; isPrivileged = $true }) } }
    if ($u -match 'roleManagement/directory/roleAssignments\?') { return [pscustomobject]@{ value = @([pscustomobject]@{ principalId = 'g-gdap'; roleDefinitionId = 'r1'; directoryScopeId = '/'; principal = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.group'; displayName = 'O365SupportGDAP @( Test Partner CSP , testpartner.onmicrosoft.com )' } }) } }
    if ($u -match '\$batch') { if (($b | ConvertTo-Json -Depth 6) -match 'privilegedAccess') { $script:x4Pim++ }; return [pscustomobject]@{ responses = @() } }
    [pscustomobject]@{ value = @() } }
$x4Res = New-AsoResult -Id 'Roles' -Title 't' -Tenant $x0; $x4 = Get-AsoEntraRoleRows -Tenant $x0 -Res $x4Res
$script:AsoHttpHandler = $x4H
$x4Ok = @($x4.Rows | Where-Object { $_.Type -eq 'Partner (GDAP)' -and $_.Via -eq 'Partner: Test Partner CSP' }).Count -eq 1 -and -not ((@($x4Res.Notes) -join ' ') -match 'could not be read') -and (@($x4Res.Notes) -join ' ') -match 'GDAP' -and $script:x4Pim -eq 0
$x4Txt = Get-Content (Join-Path $root 'src/Assessments/02-Roles.ps1') -Raw
$x4Ok = $x4Ok -and $x4Txt -match 'Press Connect Azure on the Customers page once - it is then remembered'
# browser: the delete window reads nothing on open, one Undo list, tools in the same tab, reports link back to Reports
$x5Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw; $x5Html = Get-Content (Join-Path $root 'src/Reports/Html.ps1') -Raw
$x5Undo = $x5Js.Substring($x5Js.IndexOf('function openUndoWizard'), 12000)
$x5Ok = $x5Js -match "cur: '', pick: \{\}, pvAreas: null" -and $x5Undo -notmatch 'Azure remediation\x27, ' -and $x5Undo -match "'purview/deployments'" -and $x5Undo -match "'azure/snapshots'" -and $x5Undo -notmatch "tab: opts.tab" -and $x5Js -match 'function subTool\(page, key\) \{ return function \(\) \{ SUBTOOLS\[page\]\[key\]\(\); \}; \}' -and $x5Js -notmatch "'#' \+ page \+ '\?open='" -and $x5Html -match 'data-app=""reports""' -and $x5Html -match "getAttribute\('data-app'\)==='reports'"
[void](Remove-AsoCustomers -TenantIds @($x0.TenantId))
Write-Host ("Fixes 1.1.20: Purview list reads only the ticked areas={0}; parallel reads (cached once, throttled falls back, no token in log)={1}; deploy keeps same-named customer labels={2}; SharePoint sites with concealed names / report not readable={3}; GDAP partner groups + Azure note={4}; browser (read nothing on open, one Undo list, same tab, back to Reports)={5}" -f $x0Ok, $x1Ok, $x2Ok, $x3Ok, $x4Ok, $x5Ok)
if (-not ($x0Ok -and $x1Ok -and $x2Ok -and $x3Ok -and $x4Ok -and $x5Ok)) { Write-Host "  1.1.20 check FAILED (areas=$x0Areas pre=$(@($x0c.Prefetch) -join ',') bad=$($x0Bad.error) | log=$($x1Txt -replace '\s+', ' ') sent=$($script:x1Sent -join ';') | dep=$(($x2Rows | ForEach-Object { "$($_.Name):$($_.Outcome)" }) -join ',') | sites=$(($x3a | ForEach-Object { "$($_.Site)/$($_.Url)/$($_.StorageGB)" }) -join ',') / $(($x3b | ForEach-Object { "$($_.Site)/$($_.Status)" }) -join ',') | roles=$(($x4.Rows | ForEach-Object { "$($_.Type)/$($_.Via)" }) -join ',') notes=$(@($x4Res.Notes) -join ' ') pim=$($script:x4Pim))"; $fail++ }
# ---------- 1.1.21: Azure sign-ins remembered (write sign-ins never); Purview licence from the Purview repo's licensing table ----------
$y1St = Get-AsoAuthState; $y1Tid = '21212121-2121-2121-2121-212121212121'; $y1Keys = 'Graph', 'Ipps', 'Arm', 'GraphWrite', 'ArmWrite'
foreach ($k in $y1Keys) { $y1St.Sessions["$k|$y1Tid"] = @{ RefreshToken = "rt-$k"; Account = 'a@x'; HomeTenantId = $y1Tid; ClientId = 'c' } }
$y1Saved = @((Get-AsoTokenCacheSessions).Keys | Where-Object { $_ -like "*|$y1Tid" })
$y1Ok = ($y1Saved -contains "Arm|$y1Tid") -and ($y1Saved -contains "Graph|$y1Tid") -and ($y1Saved -contains "Ipps|$y1Tid") -and ($y1Saved -notcontains "GraphWrite|$y1Tid") -and ($y1Saved -notcontains "ArmWrite|$y1Tid")
# a rotated Azure refresh token is remembered at once
$script:y1Saves = 0; $y1Orig = @{}; foreach ($n in 'Save-AsoTokenCache', 'Invoke-AsoRefreshToken', 'Get-AsoToken') { $y1Orig[$n] = (Get-Item "Function:\$n").ScriptBlock }
Set-Item Function:\Save-AsoTokenCache { $script:y1Saves++ }
$y1Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'src/Core/Auth.ps1'), [ref]$null, [ref]$null)
Set-Item Function:\Get-AsoToken (@($y1Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AsoToken' }, $true))[0].Body.GetScriptBlock())   # the real one (an earlier section stubs it)
Set-Item Function:\Invoke-AsoRefreshToken { param($Session, $Client, $Authority, $Scope) [pscustomobject]@{ access_token = 'at-new'; refresh_token = 'rt-rotated'; expires_in = 3600 } }
$y1H = $script:AsoHttpHandler; $script:AsoHttpHandler = $null
$y1T = [pscustomobject]@{ TenantId = $y1Tid; DisplayName = 'Y21'; Source = 'Direct' }
$y1At = try { Get-AsoToken -Tenant $y1T -Resource arm } catch { "ERR $($_.Exception.Message)" }
$script:AsoHttpHandler = $y1H; foreach ($n in $y1Orig.Keys) { Set-Item "Function:\$n" $y1Orig[$n] }
$y1Ok = $y1Ok -and $y1At -eq 'at-new' -and $y1St.Sessions["Arm|$y1Tid"].RefreshToken -eq 'rt-rotated' -and $script:y1Saves -ge 1
foreach ($k in $y1Keys) { $y1St.Sessions.Remove("$k|$y1Tid"); $y1St.Tokens.Remove("$k|$y1Tid|$($k.ToLowerInvariant())") }
$y1Auth = Get-Content (Join-Path $root 'src/Core/Auth.ps1') -Raw
$y1Ok = $y1Ok -and $y1Auth -match "if \(\`$client -eq 'Arm'\) \{ Save-AsoTokenCache \}" -and $y1Auth -match 'Save-AsoTokenCache   # remembered: Azure'
# Purview licence -> package from the Purview repo's licensing table (the README text as published)
$y2Src = @(Get-AsoGuideSources | Where-Object { $_.id -eq 'purview' })[0]
$y2Ok = [bool]$y2Src -and -not @(Get-AsoPolicySources | Where-Object { $_.id -eq 'purview' }).Count -and @(Get-AsoPolicySources -WithGuides | Where-Object { $_.id -eq 'purview' }).Count -eq 1
$y2Dir = Join-Path (Get-AsoSourceDir $y2Src) 'guide'; New-Item -ItemType Directory -Path $y2Dir -Force | Out-Null
$y2Readme = @'
# ALSO Microsoft Security Purview
### Quick navigation
| Section | What you will find |
|---|---|
| [Licensing considerations](#-licensing-considerations) | Licensing checks before selecting workloads. |
## 🔑 Licensing considerations
### Purview licensing guide
Choose one standalone package.
### ✅ (Full Experience) E5 tag
| License | Supported | Policy types |
|---|---|---|
| Microsoft 365 E7 | ✅ Full support | All policy types |
| Microsoft 365 E5 | ✅ Full support | All policy types |
| Microsoft 365 E3 + Purview Suite | ✅ Full support | All policy types |
| Business Premium + Purview Suite | ✅ Full support | All policy types |
### ⚠️ (Limited Experience) BP tag
| License | Supported Features |
|---|---|
| Microsoft 365 Business Premium | ⚠️ Supported with limitations (without full DLP, retention and labelling experience) |
| Microsoft 365 E3 | ⚠️ Supported with limitations (without full DLP, retention and labelling experience) |
| Microsoft 365 F3 | ⚠️ Supported with limitations (without full DLP, retention and labelling experience) |
| Microsoft 365 F1 + Purview Suite FLW | ⚠️ Supported with limitations (except e-DLP policies) |
| Microsoft 365 F3 + Purview Suite FLW | ⚠️ Supported with limitations (except e-DLP policies) |
| Microsoft 365 F1 | ⚠️ Only manual sensitivity labels. |
## 🌐 Deployment coverage
| Area | Included configuration |
|---|---|
| Tenant settings | audit |
'@
Set-Content -LiteralPath (Join-Path $y2Dir 'README.md') -Value $y2Readme -Encoding UTF8
$y2P = { param($b, $label, $rank, $addons, $use) [pscustomobject]@{ Base = $b; BaseLabel = $label; BaseRank = $rank; Addons = @($addons); Capabilities = @(); Overridden = $false; BaseUse = @($(if ($use) { $use } else { [pscustomobject]@{ Id = $b; Label = $label; Rank = $rank; Assigned = 10 } })); AddonUse = @($addons | ForEach-Object { [pscustomobject]@{ Id = $_; Label = $_; Assigned = 10 } }) } }
$y2Fam = Get-AsoPurviewFamily
$y2Cases = [ordered]@{
    E5 = (& $y2P 'E5' 'Microsoft 365 E5' 5 @()); BP = (& $y2P 'BP' 'Microsoft 365 Business Premium' 3 @()); BPPS = (& $y2P 'BP' 'Microsoft 365 Business Premium' 3 @('PurviewSuite'))
    E3PS = (& $y2P 'E3' 'Microsoft 365 E3' 4 @('PurviewSuite')); E3 = (& $y2P 'E3' 'Microsoft 365 E3' 4 @()); F1 = (& $y2P 'F1' 'Microsoft 365 F1' 1 @()); F1PS = (& $y2P 'F1' 'Microsoft 365 F1' 1 @('PurviewSuite'))
    MIX = (& $y2P 'E5' 'Microsoft 365 E5' 5 @() @([pscustomobject]@{ Id = 'E5'; Label = 'Microsoft 365 E5'; Rank = 5; Assigned = 5 }, [pscustomobject]@{ Id = 'BP'; Label = 'Microsoft 365 Business Premium'; Rank = 3; Assigned = 20 })) }
$y2R = @{}; foreach ($k in $y2Cases.Keys) { $y2R[$k] = Resolve-AsoPackageTier -Family $y2Fam -Profile $y2Cases[$k] }
$y2Ok = $y2Ok -and $y2R.E5.Tier -eq 'E5' -and $y2R.BP.Tier -eq 'BP' -and $y2R.BP.Support -eq 'Limited' -and $y2R.BPPS.Tier -eq 'E5' -and $y2R.E3PS.Tier -eq 'E5' -and $y2R.E3.Tier -eq 'BP' -and $y2R.E3.Evidence -eq 'Microsoft 365 E3' -and
    $y2R.F1.Tier -eq 'BP' -and $y2R.F1.Reason -match 'Only manual sensitivity labels' -and $y2R.F1PS.Evidence -match 'F1 \+ Purview Suite FLW' -and $y2R.MIX.Tier -eq 'E5' -and $y2R.MIX.LicenceNote -match '20 user\(s\) on Microsoft 365 Business Premium fit BP'
# the Purview step and the deployment use it per customer
$y3Orig = (Get-Item Function:\Get-AsoTenantProfileFromResult).ScriptBlock; $script:y3Prof = $y2Cases.F1
Set-Item Function:\Get-AsoTenantProfileFromResult { param($Tenant) $script:y3Prof }
$y3T = [pscustomobject]@{ TenantId = '31313131-0000-0000-0000-000000000031'; DisplayName = 'Y21b'; Source = 'Direct' }
$y3F1 = Get-AsoPurviewLicence $y3T; $script:y3Prof = $y2Cases.E3PS; $y3E3 = Get-AsoPurviewLicence $y3T; $script:y3Prof = $y2Cases.BP; $y3BP = Get-AsoPurviewLicence $y3T
Remove-Item (Join-Path $y2Dir 'README.md') -Force; $script:y3Prof = $y2Cases.E5; $y3No = Get-AsoPurviewLicence $y3T
Set-Item Function:\Get-AsoTenantProfileFromResult $y3Orig
$y3Ok = $y3F1.labelsOnly -and $y3F1.bp -and $y3F1.package -match 'labels only' -and $y3F1.guide -match 'Row: Microsoft 365 F1' -and -not $y3E3.bp -and $y3E3.tier -eq 'E5' -and $y3E3.package -match 'E5 tag' -and $y3BP.bp -and -not $y3BP.labelsOnly -and $y3BP.package -match 'BP tag' -and
    -not $y3No.bp -and $y3No.guide -match 'not downloaded yet'
$y3Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw
$y3Ok = $y3Ok -and $y3Api -match "if \(\`$lic.labelsOnly\) \{\s+\`$o1\['skipDlp'\] = \`$true; \`$o1.Remove\('applyRetention'\)" -and $y3Api -match "if \(-not \`$lic.eligible\) \{ \`$notes \+="
$y3Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$y3Ok = $y3Ok -and $y3Js -match "\{ k: 'package', l: 'Purview package \(automatic\)' \}, \{ k: 'guide', l: 'From the licensing guide' \}"
# ✅ / ⚠️ / ❌ support marks of the licensing guides, for every solution (display only)
$y4Lic = @(Get-AsoCustomers | ForEach-Object { Get-AsoResult $_.TenantId 'Licensing' } | Where-Object { $_ })
$y4Sup = @($y4Lic | ForEach-Object { @(@($_.Tables | Where-Object Id -eq 'recommendations')[0].Rows) } | ForEach-Object { [string]$_.Support } | Select-Object -Unique)
$y4Html = Get-Content (Join-Path $root 'src/Reports/Html.ps1') -Raw
$y4Ok = (Format-AsoSupport 'Full') -eq '✅ Full support' -and (Format-AsoSupport 'Limited') -eq '⚠️ Limited support' -and (Format-AsoSupport 'None') -eq '❌ Not covered' -and $y3F1.guide -match '⚠️ Limited support' -and
    ($y4Sup.Count -eq 0 -or @($y4Sup | Where-Object { $_ -and $_ -notmatch '^(✅|⚠️|❌|❔)' }).Count -eq 0) -and $y3Js -match "if \(c0 === '\\u2705'\) \{ return 'badge b-ok'; \}" -and $y3Js -match 'var sup = ' -and $y4Html -match "u26a0'\)\{return 'badge b-warn';\}"
$y3Ok = $y3Ok -and $y4Ok
Write-Host ("Fixes 1.1.21: Azure sign-ins remembered, write sign-ins never, rotated token saved={0}; Purview guide source (no package download)={1}; Purview licence from the repo table (E5 / BP tag, F1 labels only, mixed)={2}; Purview step + deployment use it, fallback without guide, support marks={3}" -f $y1Ok, ($y2Ok -and $true), $y2Ok, $y3Ok)
if (-not ($y1Ok -and $y2Ok -and $y3Ok)) { Write-Host "  1.1.21 check FAILED (saved=$($y1Saved -join ',') at=$y1At saves=$($script:y1Saves) | $(($y2R.Keys | ForEach-Object { "$($_)=$($y2R[$_].Tier)/$($y2R[$_].Support)/$($y2R[$_].Evidence)/$($y2R[$_].LicenceNote)" }) -join '; ') | F1=$($y3F1.package)/$($y3F1.guide) E3=$($y3E3.package) BP=$($y3BP.package) no=$($y3No.bp)/$($y3No.guide) sup=$($y4Sup -join ',') y4=$y4Ok)"; $fail++ }
# ---------- 1.1.22: remembered READ sign-ins kept alive (like other MSP tools); clear re-auth reasons; write sign-ins never touched ----------
$z1St = Get-AsoAuthState; $z1Tid = '22222222-2222-2222-2222-222222222222'; $z1P = '22222222-0000-0000-0000-00000000aaaa'
$z1Keys = @("Graph|$z1Tid", "Arm|$z1Tid", "Ipps|$z1Tid", "Graph|$z1P", "GraphWrite|$z1Tid", "ArmWrite|$z1Tid")
foreach ($k in $z1Keys) { $z1St.Sessions[$k] = @{ RefreshToken = "rt-$k"; Account = 'ops@contoso.example'; HomeTenantId = $z1Tid; ClientId = 'c' } }
$z1St.Sessions["Arm|$z1P"] = @{ RefreshToken = 'rt-fresh'; Account = 'p@x'; HomeTenantId = $z1P; ClientId = 'c'; LastRenewed = (Get-Date).ToUniversalTime().ToString('o') }
$script:z1Saves = 0; $script:z1Calls = @(); $z1Orig = @{}; foreach ($n in 'Save-AsoTokenCache', 'Invoke-AsoRefreshToken') { $z1Orig[$n] = (Get-Item "Function:\$n").ScriptBlock }
Set-Item Function:\Save-AsoTokenCache { $script:z1Saves++ }
Set-Item Function:\Invoke-AsoRefreshToken { param($Session, $Client, $Authority, $Scope) $script:z1Calls += "$Client|$Authority|$Scope"; [pscustomobject]@{ access_token = 'at'; refresh_token = "rot-$Client-$Authority"; expires_in = 3600 } }
Set-Item Function:\Invoke-RestMethod { param($TimeoutSec, $Method, $Uri, $Body) $script:z1Calls += "Ipps|$Uri|$($Body.scope)"; [pscustomobject]@{ access_token = 'at'; refresh_token = 'rot-ipps'; expires_in = 3600 } }
$z1R = Invoke-AsoSessionKeepAlive
$z1Ok = $z1R.Renewed -ge 4 -and $z1St.Sessions["Graph|$z1Tid"].RefreshToken -eq "rot-Graph-$z1Tid" -and $z1St.Sessions["Arm|$z1Tid"].RefreshToken -eq "rot-Arm-$z1Tid" -and $z1St.Sessions["Ipps|$z1Tid"].RefreshToken -eq 'rot-ipps' -and $z1St.Sessions["Graph|$z1P"].RefreshToken -eq "rot-Graph-$z1P" `
    -and $z1St.Sessions["GraphWrite|$z1Tid"].RefreshToken -eq "rt-GraphWrite|$z1Tid" -and $z1St.Sessions["ArmWrite|$z1Tid"].RefreshToken -eq "rt-ArmWrite|$z1Tid" -and $z1St.Sessions["Arm|$z1P"].RefreshToken -eq 'rt-fresh' `
    -and $script:z1Saves -eq 1 -and $z1St.Sessions["Graph|$z1Tid"].LastRenewed -and -not @($script:z1Calls | Where-Object { $_ -match 'Write' }).Count `
    -and @($script:z1Calls | Where-Object { $_ -like "Arm|$z1Tid|https://management.azure.com/.default offline_access" }).Count -eq 1 -and @($script:z1Calls | Where-Object { $_ -like "Ipps|https://login.microsoftonline.com/$z1Tid/*|https://ps.compliance.protection.outlook.com/.default offline_access" }).Count -eq 1
$z1Ok1 = $z1Ok
# second round: nothing is due (renewed < 20 h ago); -Force renews again (the fresh partner Azure one too)
$script:z1Calls = @(); $z1R2 = Invoke-AsoSessionKeepAlive; $z1Ok = $z1Ok -and $z1R2.Renewed -eq 0 -and $script:z1Calls.Count -eq 0
$z1R3 = Invoke-AsoSessionKeepAlive -Force; $z1Ok = $z1Ok -and $z1R3.Renewed -ge 5 -and $z1St.Sessions["Arm|$z1P"].RefreshToken -eq "rot-Arm-$z1P"
$z1Ok2 = $z1Ok
# Microsoft refuses (Conditional Access sign-in frequency): flagged with the reason, dead token never resent; a network error marks nothing
Set-Item Function:\Invoke-AsoRefreshToken { param($Session, $Client, $Authority, $Scope)
    if ($Client -eq 'Graph' -and $Authority -ne '22222222-0000-0000-0000-00000000aaaa') { $e = [System.Management.Automation.ErrorRecord]::new([Exception]::new('400'), 'x', 'NotSpecified', $null); $e.ErrorDetails = [System.Management.Automation.ErrorDetails]::new('{"error":"invalid_grant","error_description":"AADSTS70043: The refresh token has expired or is invalid due to sign-in frequency checks by conditional access."}'); throw $e }
    throw [System.Net.Http.HttpRequestException]::new('No such host is known') }
Remove-Item Function:\Invoke-RestMethod
$script:z1Saves = 0; $z1R4 = Invoke-AsoSessionKeepAlive -Force
$z1Why = [string]$z1St.NeedsReauth["Graph|$z1Tid"]
$z1Ok = $z1Ok -and $z1Why -match 'sign-in frequency' -and $z1Why -match 'AADSTS70043' -and $z1St.Sessions["Graph|$z1Tid"].DeadToken -eq $z1St.Sessions["Graph|$z1Tid"].RefreshToken -and -not $z1St.NeedsReauth.ContainsKey("Arm|$z1Tid") -and -not $z1St.NeedsReauth.ContainsKey("Graph|$z1P") -and $z1R4.Errors -ge 2 -and $script:z1Saves -eq 1
$z1Ok3 = $z1Ok
# the dead customer token is not sent again
$script:z1Calls = @(); Set-Item Function:\Invoke-AsoRefreshToken { param($Session, $Client, $Authority, $Scope) $script:z1Calls += "$Client|$Authority"; throw [System.Net.Http.HttpRequestException]::new('offline') }
[void](Invoke-AsoSessionKeepAlive -Force); $z1Ok = $z1Ok -and ($script:z1Calls -notcontains "Graph|$z1Tid") -and ($script:z1Calls -contains "Graph|$z1P")
# the Security page list never carries a token
$z1Json = (Invoke-AsoApi -Method 'GET' -Path 'security/sessions' -Body $null) | ConvertTo-Json -Depth 6
$z1Ok = $z1Ok -and $z1Json -match 'sign-in frequency' -and $z1Json -match 'Azure \(read\)' -and $z1Json -notmatch 'RefreshToken|AccessToken|rot-|rt-' -and $z1Json -notmatch 'Write'
foreach ($n in $z1Orig.Keys) { Set-Item "Function:\$n" $z1Orig[$n] }
foreach ($k in @($z1Keys + "Arm|$z1P")) { $z1St.Sessions.Remove($k); $z1St.NeedsReauth.Remove($k) }; foreach ($k in @($z1St.Tokens.Keys | Where-Object { $_ -like "*$z1Tid*" -or $_ -like "*$z1P*" })) { $z1St.Tokens.Remove($k) }
# reasons in words for each documented code
$z2Map = @{ 'AADSTS70044' = 'sign-in frequency'; 'AADSTS50173' = 'password'; 'AADSTS50133' = 'password'; 'AADSTS700082' = '90 days'; 'AADSTS50076' = 'multi-factor'; 'AADSTS53003' = 'blocks'; 'AADSTS50057' = 'disabled'; 'AADSTS7000218' = 'app was removed' }
$z2Bad = @($z2Map.Keys | Where-Object { (Get-AsoRenewReason "invalid_grant $($_): text") -notmatch $z2Map[$_] })
# scheduler: only with Remember sign-ins on and a remembered sign-in; not in the first minute
$z2Hold = @{}; foreach ($k in @((Get-AsoTokenCacheSessions).Keys)) { $z2Hold[$k] = $z1St.Sessions[$k]; $z1St.Sessions.Remove($k) }
$script:KeepAliveStart = (Get-Date).AddMinutes(-5); $script:KeepAliveTick = (Get-Date).AddDays(-1)
$z2NoSess = Test-AsoKeepAliveDue -Now (Get-Date) -Hours 6
$z1St.Sessions["Graph|$z1Tid"] = @{ RefreshToken = 'r'; Account = 'a' }
$z2Due = Test-AsoKeepAliveDue -Now (Get-Date) -Hours 6
$z2Rem = Get-AsoLocalSetting 'rememberSignIns' $true; Set-AsoLocalSetting 'rememberSignIns' $false; $z2Off = Test-AsoKeepAliveDue -Now (Get-Date) -Hours 6; Set-AsoLocalSetting 'rememberSignIns' $z2Rem
$script:KeepAliveStart = Get-Date; $z2Early = Test-AsoKeepAliveDue -Now (Get-Date) -Hours 6
$z1St.Sessions.Remove("Graph|$z1Tid"); foreach ($k in $z2Hold.Keys) { $z1St.Sessions[$k] = $z2Hold[$k] }
$z2Ok = -not $z2Bad.Count -and -not $z2NoSess -and $z2Due -and -not $z2Off -and -not $z2Early
Write-Host ("Fixes 1.1.22: read sign-ins kept alive (Graph / Azure / Exchange-Purview, direct + partner; write never; once a day; one save), real refusals flagged with the reason, network errors not, no token on the Security page={0}; reasons per AADSTS code, scheduler only with Remember on={1}" -f $z1Ok, $z2Ok)
if (-not ($z1Ok -and $z2Ok)) { Write-Host "  1.1.22 check FAILED (steps=$z1Ok1/$z1Ok2/$z1Ok3 r=$($z1R | ConvertTo-Json -Compress) r2=$($z1R2 | ConvertTo-Json -Compress) r3=$($z1R3 | ConvertTo-Json -Compress) r4=$($z1R4 | ConvertTo-Json -Compress) why=$z1Why calls=$($script:z1Calls -join ';') bad=$($z2Bad -join ',') noSess=$z2NoSess due=$z2Due off=$z2Off early=$z2Early json=$z1Json)"; $fail++ }
# ---------- 1.1.23: GDAP like CIPP - ALSecuro app only, customer list sync, app approval through Partner Center, access check ----------
function Set-AsoTestOwnApps([bool]$On) { $p = Join-Path (Get-AsoDataDir) 'app.override.json'; if ($On) { [pscustomobject]@{ entraApps = [pscustomobject]@{ enabled = $true } } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $p -Encoding UTF8 } else { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } }
Set-AsoTestOwnApps $true   # GDAP uses the ALSecuro app only when the own apps are switched on (1.1.25: default is Microsoft Graph Command Line Tools)
$g1St = Get-AsoAuthState; $g1P = '23232323-0000-0000-0000-00000000aaaa'
$g1A = '23232323-0000-0000-0000-00000000000a'; $g1B = '23232323-0000-0000-0000-00000000000b'; $g1C = '23232323-0000-0000-0000-00000000000c'; $g1D = '23232323-0000-0000-0000-00000000000d'; $g1E = '23232323-0000-0000-0000-00000000000e'
$g1Keep = @{}; foreach ($n in 'assessmentAppId', 'appsVersion', 'appsScopeSig', 'gdapAutoConsent') { $g1Keep[$n] = Get-AsoLocalSetting $n $null }
Set-AsoLocalSetting 'assessmentAppId' 'alsecuro-app-1'; Set-AsoLocalSetting 'appsVersion' $script:AsoAppsVersion; Set-AsoLocalSetting 'appsScopeSig' (Get-AsoAppScopeSignature)
$g1Ready = (Test-AsoGdapAppReady) -and (Get-AsoGdapAppId) -eq 'alsecuro-app-1'
$g1St.Sessions["Graph|$g1P"] = @{ RefreshToken = 'rt-p'; ClientId = 'alsecuro-app-1'; Account = 'gdap@partner.example'; HomeTenantId = $g1P }
[void](Set-AsoCustomer -TenantId $g1A -DisplayName 'GA' -Source GDAP -Via $g1P -GdapStatus active)
[void](Set-AsoCustomer -TenantId $g1C -DisplayName 'GC' -Source GDAP -Via $g1P -GdapStatus active)
[void](Set-AsoCustomer -TenantId $g1D -DisplayName 'GD' -Source Direct)
$script:g1Posts = @(); $script:g1Dels = @(); $script:g1Fail403 = $g1E
$g1H = $script:AsoHttpHandler
$script:AsoHttpHandler = {
    param($m, $u, $b)
    if ($u -like '*delegatedAdminRelationships/rel-a/accessAssignments*') { return [pscustomobject]@{ value = @(
                [pscustomobject]@{ status = 'active'; accessContainer = [pscustomobject]@{ accessContainerId = 'grp-1' }; accessDetails = [pscustomobject]@{ unifiedRoles = @([pscustomobject]@{ roleDefinitionId = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451' }) } },
                [pscustomobject]@{ status = 'active'; accessContainer = [pscustomobject]@{ accessContainerId = 'grp-2' }; accessDetails = [pscustomobject]@{ unifiedRoles = @([pscustomobject]@{ roleDefinitionId = '5d6b6bb7-de71-4623-b4af-96380a352509' }) } }) } }
    if ($u -like '*delegatedAdminRelationships*') { return [pscustomobject]@{ value = @(
                [pscustomobject]@{ id = 'rel-a'; status = 'active'; displayName = 'A'; endDateTime = (Get-Date).AddDays(200).ToUniversalTime().ToString('o'); customer = [pscustomobject]@{ tenantId = $g1A }; accessDetails = [pscustomobject]@{ unifiedRoles = @([pscustomobject]@{ roleDefinitionId = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451' }) } },
                [pscustomobject]@{ id = 'rel-b'; status = 'active'; displayName = 'B'; endDateTime = (Get-Date).AddDays(100).ToUniversalTime().ToString('o'); customer = [pscustomobject]@{ tenantId = $g1B }; accessDetails = [pscustomobject]@{ unifiedRoles = @() } },
                [pscustomobject]@{ id = 'rel-e'; status = 'active'; displayName = 'E'; endDateTime = (Get-Date).AddDays(100).ToUniversalTime().ToString('o'); customer = [pscustomobject]@{ tenantId = $g1E }; accessDetails = [pscustomobject]@{ unifiedRoles = @() } },
                [pscustomobject]@{ id = 'rel-d'; status = 'active'; displayName = 'D'; endDateTime = (Get-Date).AddDays(100).ToUniversalTime().ToString('o'); customer = [pscustomobject]@{ tenantId = $g1D }; accessDetails = [pscustomobject]@{ unifiedRoles = @() } }) } }
    if ($u -like '*delegatedAdminCustomers*') { return [pscustomobject]@{ value = @([pscustomobject]@{ tenantId = $g1A; displayName = 'GA' }, [pscustomobject]@{ tenantId = $g1B; displayName = 'GB new' }, [pscustomobject]@{ tenantId = $g1D; displayName = 'GD' }, [pscustomobject]@{ tenantId = $g1E; displayName = 'GE' }) } }
    if ($u -like '*transitiveMemberOf*') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'grp-1' }) } }
    if ($u -like '*/organization*') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'x' }) } }
    if ($u -like '*management.azure.com/subscriptions*') { return [pscustomobject]@{ value = @([pscustomobject]@{ subscriptionId = 's1' }) } }
    if ($m -eq 'DELETE' -and $u -like '*api.partnercenter.microsoft.com/v1/customers/*/applicationconsents/*') { $script:g1Dels += $u; return $null }
    if ($u -like '*api.partnercenter.microsoft.com/v1/customers/*/applicationconsents') {
        $script:g1Posts += [pscustomobject]@{ u = $u; b = $b }
        if ($u -like "*$g1B*") { $e = New-Object System.Exception('HTTP 409 POST conflict'); $e.Data['StatusCode'] = 409; throw $e }
        if ($u -like "*$($script:g1Fail403)*") { $e = New-Object System.Exception('HTTP 403 POST forbidden'); $e.Data['StatusCode'] = 403; throw $e }
        return [pscustomobject]@{ applicationId = 'alsecuro-app-1' }
    }
    throw "unexpected $m $u"
}
# 1) sync from the remembered partner sign-in: new customer imported, ended one kept (terminated), Direct stays Direct
$g1Sync = @(Sync-AsoGdapCustomers -PartnerTenantId $g1P)
$cA = Get-AsoCustomer $g1A; $cB = Get-AsoCustomer $g1B; $cC = Get-AsoCustomer $g1C; $cD = Get-AsoCustomer $g1D
$g1Ok = $g1Ready -and $g1Sync.Count -eq 4 -and $cB -and $cB.Source -eq 'GDAP' -and $cB.Via -eq $g1P -and $cB.GdapStatus -eq 'active' -and $cC -and $cC.GdapStatus -eq 'terminated' -and $cD.Source -eq 'Direct' -and @($cA.GdapRoles).Count -eq 1 -and $cA.SignedInAs -eq 'gdap@partner.example'
$g1Ok1 = $g1Ok
# 2) app approval through Partner Center: read permissions only, 201 / 409 / 403 recorded, never retried, second run skips
$g1RtOrig = (Get-Item Function:\Invoke-AsoRefreshToken).ScriptBlock
Set-Item Function:\Invoke-AsoRefreshToken { param($Session, $Client, $Authority, $Scope) $script:g1PcScope = $Scope; [pscustomobject]@{ access_token = 'pc-token'; refresh_token = 'rt-p2'; expires_in = 3600 } }
$g1St.NeedsConsent[$g1A] = 'x'
$g1C1 = Grant-AsoGdapAppConsent -PartnerTenantId $g1P
$g1Map = Get-AsoGdapConsentMap
$g1Body = $script:g1Posts[0].b; $g1Graph = @($g1Body.applicationGrants | Where-Object { $_.enterpriseApplicationId -eq '00000003-0000-0000-c000-000000000000' })[0]
$g1Write = @(Get-AsoAllWriteScopes | ForEach-Object { ([string]$_) -replace '^https://graph\.microsoft\.com/', '' }) | Where-Object { $_ -notin @(Get-AsoAllReadScopes -IncludeRefused) }
$g1WriteIn = @(([string]$g1Graph.scope).Split(',') | Where-Object { $_ -in $g1Write })
# B answers 'already exists' without a record of ours: since 1.1.46 it is recorded as approved earlier (not verified) and NEVER removed by itself - 3 POSTs, no DELETE
$g1Ok = $g1Ok -and $g1C1.Approved -eq 1 -and $g1C1.Already -eq 1 -and $g1C1.Failed -eq 1 -and $script:g1Posts.Count -eq 3 -and @($script:g1Dels).Count -eq 0 -and $g1Map[$g1B].unverified -eq $true -and $g1Body.applicationId -eq 'alsecuro-app-1' -and $g1Graph.scope -match 'Directory\.Read\.All' -and -not $g1WriteIn.Count `
    -and $script:g1PcScope -like 'https://api.partnercenter.microsoft.com/user_impersonation*' -and $g1Map[$g1A].state -eq 'approved' -and $g1Map[$g1B].state -eq 'exists' -and $g1Map[$g1E].state -eq 'failed' -and $g1Map[$g1E].why -match 'AdminAgents' -and -not $g1Map.ContainsKey($g1D) -and -not $g1Map.ContainsKey($g1C) -and -not $g1St.NeedsConsent.ContainsKey($g1A)
$script:g1Posts = @(); $script:g1Fail403 = 'none'
$g1C2 = Grant-AsoGdapAppConsent -PartnerTenantId $g1P
$g1Ok = $g1Ok -and $g1C2.Skipped -eq 2 -and $script:g1Posts.Count -eq 1 -and $script:g1Posts[0].u -like "*$g1E*" -and (Get-AsoGdapConsentMap)[$g1E].state -eq 'approved'
# a partner sign-in with a Microsoft app never approves anything
$g1St.Sessions["Graph|$g1P"].ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'; $script:g1Posts = @()
$g1C3 = Grant-AsoGdapAppConsent -PartnerTenantId $g1P -Force; $g1Ok = $g1Ok -and $script:g1Posts.Count -eq 0 -and $g1C3.Why -match 'ALSecuro app'
$g1St.Sessions["Graph|$g1P"].ClientId = 'alsecuro-app-1'
Set-Item Function:\Invoke-AsoRefreshToken $g1RtOrig
$g1Ok2 = $g1Ok
# 3) access check: roles only through YOUR groups (grp-1 = Global Reader; grp-2 = Security Reader is not yours)
$g1Acc = @(Test-AsoGdapAccess -Tenants @((Get-AsoCustomer $g1A), (Get-AsoCustomer $g1C)))
$aA = @($g1Acc | Where-Object { $_.TenantId -eq $g1A })[0].Access; $aC = @($g1Acc | Where-Object { $_.TenantId -eq $g1C })[0].Access
$g1Ok = $g1Ok -and $aA.membershipChecked -and (@($aA.roles) -join ',') -eq 'Global Reader' -and (@($aA.missing) -join ',') -eq 'Security Reader' -and $aA.graph -eq 'OK' -and $aA.azure -like 'OK (1 *' -and $aA.exchange -like 'not connected*' -and $aA.app -like 'approved*' -and $aC.graph -like 'skipped*'
$g1Info = Get-AsoGdapRoleInfo (Get-AsoCustomer $g1A); $g1Ok = $g1Ok -and (@($g1Info.Granted) -join ',') -eq 'Global Reader'
$g1View = Invoke-AsoApi -Method 'GET' -Path 'gdap/access' -Body $null; $g1Json = $g1View | ConvertTo-Json -Depth 6
$g1Ok = $g1Ok -and @($g1View.rows).Count -ge 3 -and $g1Json -notmatch 'pc-token|rt-p|RefreshToken|AccessToken|demo-token'
$g1Ok3 = $g1Ok
# 4) a dead partner sign-in: the sync stops and imports nothing
$script:AsoHttpHandler = $g1H
$g1TokOrig = (Get-Item Function:\Get-AsoToken).ScriptBlock; Set-Item Function:\Get-AsoToken { param($Tenant, $Resource) throw 'NeedsReauth: the partner sign-in has expired' }
$g1Before = @(Get-AsoCustomers).Count; $g1Dead = try { [void](Sync-AsoGdapCustomers -PartnerTenantId $g1P); 'no error' } catch { [string]$_.Exception.Message }
Set-Item Function:\Get-AsoToken $g1TokOrig
$g1Ok = $g1Ok -and $g1Dead -match 'NeedsReauth' -and @(Get-AsoCustomers).Count -eq $g1Before
# 5) source checks: partner sign-in / Grant access / partner Azure use the ALSecuro app; the scheduler only syncs with a partner sign-in
$g1Auth = Get-Content (Join-Path $root 'src/Core/Auth.ps1') -Raw
$g1Ok = $g1Ok -and $g1Auth -match 'Invoke-AsoBrowserSignIn -ClientId \$gdapApp' -and $g1Auth -match '\$azCid = if \(\$Partner' -and $g1Auth -match "Test-AsoGdapAppReady\)\) \{ \`$cid = Get-AsoGdapAppId"
$g1St.Sessions.Remove("Graph|$g1P"); $g1NoJob = -not (Start-AsoGdapSyncJob -Quiet)
$g1Ok = $g1Ok -and $g1NoJob
# clean up
[void](Remove-AsoCustomers -TenantIds @($g1A, $g1B, $g1C, $g1D, $g1E) -DeleteData); Remove-Item -LiteralPath (Get-AsoGdapConsentPath) -Force -ErrorAction SilentlyContinue
foreach ($n in $g1Keep.Keys) { Set-AsoLocalSetting $n $(if ($null -eq $g1Keep[$n]) { $(if ($n -eq 'appsVersion') { 0 } elseif ($n -eq 'gdapAutoConsent') { $true } else { '' }) } else { $g1Keep[$n] }) }
Set-AsoTestOwnApps $false
Write-Host ("Fixes 1.1.23: GDAP like CIPP - customer sync (new imported, ended kept, Direct stays)={0}; ALSecuro app approved through Partner Center (read only, 409/403 recorded, no retry, Microsoft app never)={1}; access check (roles via your groups, M365/Exchange/Azure, no tokens)={2}; dead partner sign-in, ALSecuro app only, scheduler={3}" -f $g1Ok1, $g1Ok2, $g1Ok3, $g1Ok)
if (-not $g1Ok) { Write-Host "  1.1.23 check FAILED (ready=$g1Ready sync=$($g1Sync.Count) B=$($cB.Source)/$($cB.GdapStatus) C=$($cC.GdapStatus) D=$($cD.Source) rolesA=$(@($cA.GdapRoles).Count) c1=$($g1C1 | ConvertTo-Json -Compress) posts=$($script:g1Posts.Count) pcScope=$($script:g1PcScope) writeIn=$($g1WriteIn -join ',') c2=$($g1C2 | ConvertTo-Json -Compress) c3=$($g1C3 | ConvertTo-Json -Compress) aA=$($aA | ConvertTo-Json -Compress) aC=$($aC.graph) info=$($g1Info.Granted -join ',') dead=$g1Dead noJob=$g1NoJob)"; $fail++ }
# ---------- 1.1.25: Microsoft Graph Command Line Tools again for direct AND GDAP (as before); ALSecuro apps only with entraApps.enabled; no Partner Center in the app (AADSTS650052) ----------
$h1Keep = @{}; foreach ($n in 'assessmentAppId', 'enforceAppId', 'appsVersion', 'appsScopeSig', 'appsMdeScopeA', 'appsMdeScopeE') { $h1Keep[$n] = Get-AsoLocalSetting $n $null }
# 1) permission parity; the manifest carries Exchange.Manage but NOT Partner Center (customers without the Partner Center service could not approve the app)
$h1A = @(Get-AsoAppScopesFor 'Assessment'); $h1E = @(Get-AsoAppScopesFor 'Enforce')
$h1MissR = @(@(Get-AsoAllReadScopes -IncludeRefused) + $script:AsoGraphScopes + $script:AsoPartnerScopes | Where-Object { $_ -and $_ -notin $h1A })
$h1MissW = @(@(Get-AsoAllWriteScopes) | Where-Object { $_ -and $_ -notin $h1E })
$h1MA = Get-AsoAppManifest -Key Assessment; $h1ME = Get-AsoAppManifest -Key Enforce
$h1Reg = Get-Content (Join-Path $root 'src/Core/AppRegistration.ps1') -Raw
$h1Ok1 = -not $h1MissR.Count -and -not $h1MissW.Count -and $h1MA.Json -match 'ab4f2b77-0b06-4fc1-a9de-02113fc2ab7c' -and $h1ME.Json -match 'ab4f2b77-0b06-4fc1-a9de-02113fc2ab7c' -and $h1MA.Json -notmatch 'fa3d9a0c-3fb0-42cc-9193-47c7ecd2edbd' `
    -and $h1Reg -notmatch 'resourceAppId = \$script:AsoPcAppId' -and $script:AsoAppsVersion -ge 8
# 2) apps registered but own apps OFF (default): every sign-in - direct, GDAP, write, Azure, Exchange / Purview - uses Microsoft's apps, no app gate, no app approval
Set-AsoTestOwnApps $false
Set-AsoLocalSetting 'assessmentAppId' 'alsecuro-read-1'; Set-AsoLocalSetting 'enforceAppId' 'alsecuro-write-1'; Set-AsoLocalSetting 'appsVersion' $script:AsoAppsVersion; Set-AsoLocalSetting 'appsScopeSig' (Get-AsoAppScopeSignature)
$h1Off = @('Graph', 'GraphWrite', 'Arm', 'ArmWrite', 'Ipps' | ForEach-Object { Get-AsoClientId $_ })
$h1OffOk = ($h1Off -join ',') -eq '14d82eec-204b-4c2f-b7e8-296a70dab67e,14d82eec-204b-4c2f-b7e8-296a70dab67e,1950a258-227b-4e31-a9cf-717495945fc2,1950a258-227b-4e31-a9cf-717495945fc2,fb78d390-0c51-40cd-8e17-fdbfab77341b' `
    -and -not (Get-AsoGdapAppId) -and -not (Test-AsoGdapAppReady) -and -not (New-AsoNeedApps) -and $null -eq (Get-AsoGraphScopeList 'Graph') -and $null -eq (Get-AsoGraphScopeList 'GraphWrite')
# partner sign-in (GDAP) with Microsoft Graph Command Line Tools and the partner permissions (not .default)
$h1BsOrig = (Get-Item Function:\Invoke-AsoBrowserSignIn).ScriptBlock; $h1SyncOrig = (Get-Item Function:\Sync-AsoGdapCustomers).ScriptBlock
$script:h1Bs = $null
Set-Item Function:\Invoke-AsoBrowserSignIn { param($ClientId, $Scopes, $Authority, $LoginHint) $script:h1Bs = [pscustomobject]@{ c = $ClientId; s = @($Scopes) }; throw 'stop-here' }
$h1PErr = try { [void](Connect-AsoPartner); '' } catch { [string]$_.Exception.Message }
$h1OffOk = $h1OffOk -and $h1PErr -eq 'stop-here' -and $script:h1Bs.c -eq '14d82eec-204b-4c2f-b7e8-296a70dab67e' -and (@($script:h1Bs.s) -join ' ') -notmatch '\.default' -and (@($script:h1Bs.s) -join ' ') -match 'DelegatedAdminRelationship'
# Grant access for a GDAP customer: Microsoft Graph Command Line Tools too
$h1G = [pscustomobject]@{ TenantId = '25252525-0000-0000-0000-00000000000a'; Via = '25252525-0000-0000-0000-00000000aaaa'; Source = 'GDAP'; SignedInAs = 'x@y' }
$script:h1Bs = $null; try { [void](Grant-AsoConsent -Tenant $h1G) } catch { }; $h1OffOk = $h1OffOk -and $script:h1Bs.c -eq '14d82eec-204b-4c2f-b7e8-296a70dab67e'
Set-Item Function:\Invoke-AsoBrowserSignIn $h1BsOrig
# nothing to approve through Partner Center
$h1Cons = Invoke-AsoApi -Method 'POST' -Path 'gdap/consent' -Body ([pscustomobject]@{ confirmed = $true })
$h1OffOk = $h1OffOk -and $h1Cons.ok -eq $false -and [string]$h1Cons.error -match 'Command Line Tools'
# 3) own apps ON: ALSecuro apps (Exchange / Purview included), grants per app, write only in Enforce
Set-AsoTestOwnApps $true
$h1On = @('Graph', 'GraphWrite', 'Arm', 'ArmWrite', 'Ipps' | ForEach-Object { Get-AsoClientId $_ })
$h1Ok2 = $h1OffOk -and ($h1On -join ',') -eq 'alsecuro-read-1,alsecuro-write-1,alsecuro-read-1,alsecuro-write-1,alsecuro-read-1' -and (Test-AsoGdapAppReady)
$h1St = Get-AsoAuthState; $h1T = '24242424-0000-0000-0000-00000000000a'
$h1St.Sessions["GraphWrite|$h1T"] = @{ RefreshToken = 'w'; ClientId = 'alsecuro-write-1' }; $h1St.Sessions["ArmWrite|$h1T"] = @{ RefreshToken = 'w'; ClientId = 'alsecuro-write-1' }
$h1Ok2 = $h1Ok2 -and -not @((Get-AsoTokenCacheSessions).Keys | Where-Object { $_ -match 'Write' }).Count
$h1St.Sessions.Remove("GraphWrite|$h1T"); $h1St.Sessions.Remove("ArmWrite|$h1T")
Set-AsoLocalSetting 'appsMdeScopeA' 'Machine.Read'; Set-AsoLocalSetting 'appsMdeScopeE' ''
$h1GA = @(Get-AsoGdapConsentGrants -Key Assessment); $h1GE = @(Get-AsoGdapConsentGrants -Key Enforce)
$h1GraphA = ([string](@($h1GA | Where-Object { $_.enterpriseApplicationId -eq '00000003-0000-0000-c000-000000000000' })[0].scope)).Split(','); $h1GraphE = ([string](@($h1GE | Where-Object { $_.enterpriseApplicationId -eq '00000003-0000-0000-c000-000000000000' })[0].scope)).Split(',')
$h1Ok3 = 'Policy.ReadWrite.ConditionalAccess' -in $h1GraphE -and 'Policy.ReadWrite.ConditionalAccess' -notin $h1GraphA -and 'Directory.Read.All' -in $h1GraphA -and -not @($h1GraphA + $h1GraphE | Where-Object { $_ -match '^https?:|^offline_access$' }).Count `
    -and @($h1GA | Where-Object { $_.enterpriseApplicationId -eq '00000002-0000-0ff1-ce00-000000000000' -and $_.scope -eq 'Exchange.Manage' }).Count -eq 1 -and -not @($h1GA | Where-Object { $_.enterpriseApplicationId -eq 'fa3d9a0c-3fb0-42cc-9193-47c7ecd2edbd' }).Count `
    -and @($h1GA | Where-Object { $_.enterpriseApplicationId -eq 'fc780465-2017-40d4-a0c5-307022471b92' -and $_.scope -eq 'Machine.Read' }).Count -eq 1
# 4) (own apps ON) the read app is approved; an OLDER permission list is re-approved (DELETE then POST); a failed POST after the DELETE is flagged, next run POST only
$h1P = '24242424-0000-0000-0000-00000000aaaa'; $h1X = '24242424-0000-0000-0000-00000000000b'; $h1Y = '24242424-0000-0000-0000-00000000000c'
$h1St.Sessions["Graph|$h1P"] = @{ RefreshToken = 'rt-p'; ClientId = 'alsecuro-read-1'; Account = 'gdap@partner.example'; HomeTenantId = $h1P }
foreach ($x in @(@($h1T, 'HT'), @($h1X, 'HX'), @($h1Y, 'HY'))) { [void](Set-AsoCustomer -TenantId $x[0] -DisplayName $x[1] -Source GDAP -Via $h1P -GdapStatus active) }
Remove-Item -LiteralPath (Get-AsoGdapConsentPath) -Force -ErrorAction SilentlyContinue
Set-AsoGdapConsentResults @{ $h1X = [pscustomobject]@{ state = 'exists'; why = ''; utc = 'x'; sig = 'alsecuro-read-1|old-list' }; $h1Y = [pscustomobject]@{ state = 'approved'; why = ''; utc = 'x'; sig = (Get-AsoGdapConsentSignature -Key Assessment) } }
$script:h1Calls = @(); $script:h1FailPost = ''; $script:h1PcScope = ''
$h1H = $script:AsoHttpHandler; $h1RtOrig = (Get-Item Function:\Invoke-AsoRefreshToken).ScriptBlock
Set-Item Function:\Invoke-AsoRefreshToken { param($Session, $Client, $Authority, $Scope) $script:h1PcScope = $Scope; [pscustomobject]@{ access_token = 'pc-token'; refresh_token = 'rt-p'; expires_in = 3600 } }
$script:AsoHttpHandler = {
    param($m, $u, $b)
    if ($u -like 'https://api.partnercenter.microsoft.com/v1/customers/*') {
        $script:h1Calls += "$m $($u -replace '^https://api\.partnercenter\.microsoft\.com/v1/customers/', '')$(if ($b) { ' ' + $b.applicationId })"
        if ($m -eq 'POST' -and $script:h1FailPost -and $u -like "*$($script:h1FailPost)*") { $e = New-Object System.Exception('HTTP 403 POST forbidden'); $e.Data['StatusCode'] = 403; throw $e }
        return $null
    }
    throw "unexpected $m $u"
}
$h1C1 = Grant-AsoGdapAppConsent -PartnerTenantId $h1P
$h1Ok4a = $h1C1.Approved -eq 1 -and $h1C1.Reapproved -eq 1 -and $h1C1.Skipped -eq 1 -and $h1C1.Failed -eq 0 -and $script:h1PcScope -like 'https://api.partnercenter.microsoft.com/user_impersonation*' `
    -and ($script:h1Calls -join ';') -eq "POST $h1T/applicationconsents alsecuro-read-1;DELETE $h1X/applicationconsents/alsecuro-read-1;POST $h1X/applicationconsents alsecuro-read-1" -and -not @($script:h1Calls | Where-Object { $_ -match 'alsecuro-write' }).Count
$script:h1Calls = @(); $h1C2 = Grant-AsoGdapAppConsent -PartnerTenantId $h1P; $h1Ok4b = $script:h1Calls.Count -eq 0 -and $h1C2.Skipped -eq 3
Set-AsoGdapConsentResults @{ $h1T = [pscustomobject]@{ state = 'approved'; why = ''; utc = 'x'; sig = 'alsecuro-read-1|old-list' } }
$script:h1Calls = @(); $script:h1FailPost = $h1T
$h1C3 = Grant-AsoGdapAppConsent -PartnerTenantId $h1P; $h1R = (Get-AsoGdapConsentMap)[$h1T]
$h1Ok4c = ($script:h1Calls -join ';') -eq "DELETE $h1T/applicationconsents/alsecuro-read-1;POST $h1T/applicationconsents alsecuro-read-1" -and $h1C3.Failed -eq 1 -and $h1R.state -eq 'removed' -and $h1R.why -match 're-approval failed' -and $h1R.sig -eq 'alsecuro-read-1|old-list'
$script:h1Calls = @(); $script:h1FailPost = ''
$h1C4 = Grant-AsoGdapAppConsent -PartnerTenantId $h1P; $h1R = (Get-AsoGdapConsentMap)[$h1T]
$h1Ok4d = ($script:h1Calls -join ';') -eq "POST $h1T/applicationconsents alsecuro-read-1" -and $h1C4.Reapproved -eq 1 -and $h1R.state -eq 'approved'
$h1View = Invoke-AsoApi -Method 'GET' -Path 'gdap/access' -Body $null; $h1Row = @($h1View.rows | Where-Object { $_.tenantId -eq $h1T })[0]; $h1J = $h1View | ConvertTo-Json -Depth 6
$h1Ok4e = $h1Row.app -eq 'Approved' -and $h1View.appReady -and $h1J -notmatch 'pc-token|rt-p|RefreshToken|AccessToken'
$h1Ok4 = $h1Ok4a -and $h1Ok4b -and $h1Ok4c -and $h1Ok4d -and $h1Ok4e -and (Format-AsoGdapConsentSummary $h1C1) -match 're-approved'
# 5) AADSTS650052 is explained as a missing Microsoft service, not as a deleted app
$h1Help = Get-AsoAuthErrorHelp "AADSTS650052: The app is trying to access a service 'fa3d9a0c-3fb0-42cc-9193-47c7ecd2edbd'(Microsoft Partner Center) that your organization 'x' lacks a service principal for."
$h1Ok5 = $h1Help -match 'Microsoft Partner Center' -and $h1Help -notmatch 'deleted\.|is missing in this customer'
# clean up
$script:AsoHttpHandler = $h1H; Set-Item Function:\Invoke-AsoRefreshToken $h1RtOrig; $h1St.Sessions.Remove("Graph|$h1P")
[void](Remove-AsoCustomers -TenantIds @($h1T, $h1X, $h1Y) -DeleteData); Remove-Item -LiteralPath (Get-AsoGdapConsentPath) -Force -ErrorAction SilentlyContinue
Set-AsoTestOwnApps $false
foreach ($n in $h1Keep.Keys) { Set-AsoLocalSetting $n $(if ($null -eq $h1Keep[$n]) { $(if ($n -eq 'appsVersion') { 0 } else { '' }) } else { $h1Keep[$n] }) }
Write-Host ("Fixes 1.1.25: app permissions complete, no Partner Center in the app={0}; default = Microsoft Graph Command Line Tools for direct + GDAP (partner sign-in, Grant access, write, Azure, Exchange), no app gate / approval; ALSecuro apps only when switched on={1}; grants per app={2}; read app approval + re-approval DELETE->POST, failure flagged, POST-only retry={3}; AADSTS650052 explained={4}" -f $h1Ok1, $h1Ok2, $h1Ok3, $h1Ok4, $h1Ok5)
if (-not ($h1Ok1 -and $h1Ok2 -and $h1Ok3 -and $h1Ok4 -and $h1Ok5)) { Write-Host "  1.1.25 check FAILED (missR=$($h1MissR -join ',') missW=$($h1MissW -join ',') off=$($h1Off -join ',') offOk=$h1OffOk pErr=$h1PErr bs=$($script:h1Bs | ConvertTo-Json -Compress) cons=$($h1Cons | ConvertTo-Json -Compress) on=$($h1On -join ',') 4=$h1Ok4a/$h1Ok4b/$h1Ok4c/$h1Ok4d/$h1Ok4e c1=$($h1C1 | ConvertTo-Json -Compress) calls=$($script:h1Calls -join ';') pc=$($script:h1PcScope) r=$($h1R | ConvertTo-Json -Compress) help=$h1Help)"; $fail++ }
# ---------- 1.1.26: Automatic deployment - licence per platform from the ALSO licensing guides; no manual Purview licence choice in the automatic flow ----------
$k1Demo = @(Get-AsoCustomers | Where-Object { Get-AsoTenantProfileFromResult $_ })[0]
$k1New = '26262626-0000-0000-0000-00000000000a'; [void](Set-AsoCustomer -TenantId $k1New -DisplayName 'Not assessed' -Source Direct)
$k1R = Invoke-AsoApi -Method 'GET' -Path 'lic/plan' -Body $null -Query @{ tenants = "$($k1Demo.TenantId),$k1New" }
$k1Cols = @($k1R.columns | ForEach-Object { $_.l }); $k1Row = @($k1R.rows | Where-Object { $_.tenantId -eq $k1Demo.TenantId })[0]; $k1RowN = @($k1R.rows | Where-Object { $_.tenantId -eq $k1New })[0]
$k1Need = @('Windows', 'Windows Server', 'Linux Server', 'Linux Desktop', 'macOS', 'iOS / iPadOS', 'Android', 'Purview', 'Azure (Defender for Cloud plans)')
$k1Cells = @($k1R.columns | ForEach-Object { [string]$k1Row.($_.k) })
$k1Json = $k1R | ConvertTo-Json -Depth 6
$k1Ok = $k1R.ok -and -not @($k1Need | Where-Object { $_ -notin $k1Cols }).Count -and $k1Row.licence -and @($k1Cells | Where-Object { $_ -match '✅|⚠️|❌|❔' }).Count -ge 4 -and $k1RowN.licence -match 'run an assessment' -and $k1Json -notmatch 'RefreshToken|AccessToken|demo-token'
[void](Remove-AsoCustomers -TenantIds @($k1New) -DeleteData)
# the Purview licence radio exists only outside the automatic flow
$k1Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
# Defender for Cloud plans in words (no tokens): on, none on, not connected
$k1Mdc = Format-AsoCloudPlans ([pscustomobject]@{ State = 'Read'; Subscriptions = 2; Rows = @([pscustomobject]@{ Subscription = 's1'; Plan = 'VirtualMachines'; PlanName = 'Defender for Servers'; On = $true; SubPlan = 'P2' }, [pscustomobject]@{ Subscription = 's2'; Plan = 'VirtualMachines'; PlanName = 'Defender for Servers'; On = $false; SubPlan = '' }) })
$k1Ok = $k1Ok -and $k1Mdc -match 'Defender for Servers P2 \(1 of 2\)' -and (Format-AsoCloudPlans ([pscustomobject]@{ State = 'NotConnected'; Subscriptions = 0; Rows = @() })) -match 'not connected' -and (Format-AsoCloudPlans ([pscustomobject]@{ State = 'Read'; Subscriptions = 1; Rows = @() })) -match 'No paid'
$k1Ok2 = $k1Js -match "\{ t: 'Azure', icon: 'azure', d: 'Azure subscriptions of the customer - the Defender for Cloud plans are scanned" -and $k1Js -notmatch "isAuto \? null : \{ t: 'Azure'" -and $k1Js -notmatch "var CUSTCOLS = [^\n]*Findings score" -and $k1Js -match "var pvAuto = \(W\.baseMode \|\| opts\.mode\) === 'auto'" -and $k1Js -match "\(pvAuto \? \[\] : \[\['auto'" -and $k1Js -match "if \(!pvAuto\) \{ sh\.body\.appendChild\(lic\); \}" -and $k1Js -notmatch "if \(W\.mode === 'auto'\) \{ sh\.body\.appendChild\(licPlanBox\(\)\); \}"
Write-Host ("Fixes 1.1.26: licence per platform (Windows, Windows Server, Linux, macOS, iOS / iPadOS, Android, Purview) from the guides, unassessed customer explained, no tokens={0}; no manual licence choice in the automatic flow={1}" -f $k1Ok, $k1Ok2)
if (-not ($k1Ok -and $k1Ok2)) { Write-Host "  1.1.26 check FAILED (demo=$($k1Demo.DisplayName) cols=$($k1Cols -join ',') row=$($k1Row | ConvertTo-Json -Compress) rowN=$($k1RowN.licence) js=$k1Ok2)"; $fail++ }
# ---------- 1.1.27: alert sources (Graph evolvable enums), unclassified alerts, missing vulnerability tables ----------
$m1C = @(Get-AsoCustomers)[0]
# 1) alerts are read with Prefer: include-unknown-enum-members (otherwise Microsoft answers 'unknownFutureValue' for Sentinel, Defender for Cloud, DLP ...)
$m1H = $script:AsoHttpHandler; $script:m1Seen = @()
$m1Orig = (Get-Item Function:\Invoke-AsoHttpAuthed).ScriptBlock
Set-Item Function:\Invoke-AsoHttpAuthed { param($Tenant, $Resource, $Method, $Uri, $Headers, $Body) $script:m1Seen += [pscustomobject]@{ u = $Uri; p = [string]$Headers['Prefer'] }; [pscustomobject]@{ value = @() } }
[void](Invoke-AsoGraph -Tenant $m1C -Uri "/security/alerts_v2?`$top=1" -Prefer $script:AsoAlertEnumPrefer)
[void](Invoke-AsoGraph -Tenant $m1C -Uri '/organization')
Set-Item Function:\Invoke-AsoHttpAuthed $m1Orig
$m1Src = Get-Content (Join-Path $root 'src/Assessments/08-SecurityAlerts.ps1') -Raw
$m1Ok = $script:AsoAlertEnumPrefer -eq 'include-unknown-enum-members' -and $script:m1Seen[0].p -eq 'include-unknown-enum-members' -and -not $script:m1Seen[1].p `
    -and ([regex]::Matches($m1Src, '/security/alerts_v2\?[^\n]*-Prefer \$script:AsoAlertEnumPrefer')).Count -eq 2 -and $m1Src -match "-eq 'unknownFutureValue'"
# 2) labels in the console: newer sources named, an unclassified alert says so
$m1Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$m1Ok2 = $m1Js -match "microsoftSentinel: 'Microsoft Sentinel'" -and $m1Js -match "customTi: 'Custom TI" -and $m1Js -match "'\(not classified yet\)'" -and $m1Js -notmatch "'\(not set\)'" -and (Get-Content (Join-Path $root 'src/Web/app.css') -Raw) -match '\.facets>select\{min-height:0' -and $m1Js -match 'function vulnDetail\(kind, label, total, quiet\)' -and $m1Js -match "vulnDetail\(x\[3\], x\[0\], x\[1\]\)"
# 3) a customer without the DeviceTvm tables is 'not available', not an error
$m1HuntOrig = (Get-Item Function:\Invoke-AsoHunt).ScriptBlock
Set-Item Function:\Invoke-AsoHunt { param($Tenant, $Query) throw "HTTP 400 POST https://graph.microsoft.com/v1.0/security/runHuntingQuery { ""error"": { ""code"": ""BadRequest"", ""message"": ""'join' operator: Failed to resolve table or column expression named 'DeviceTvmSoftwareVulnerabilities'"" } }" }
$m1V = Invoke-AsoVulnerabilitiesAssessment -Tenant $m1C -Config (Get-AsoConfig)
Set-Item Function:\Invoke-AsoHunt $m1HuntOrig
$m1Ok3 = $m1V.Status -eq 'Unavailable' -and (@($m1V.Notes) -join ' ') -match 'Defender for Endpoint Plan 2' -and (@($m1V.Notes) -join ' ') -notmatch 'HTTP 400'
Write-Host ("Fixes 1.1.27: alerts read with the newer source values (Prefer header) and old 'unknownFutureValue' alerts re-read={0}; source names, 'not classified yet', filter box size, clickable vulnerability boxes={1}; missing vulnerability tables = not available={2}" -f $m1Ok, $m1Ok2, $m1Ok3)
if (-not ($m1Ok -and $m1Ok2 -and $m1Ok3)) { Write-Host "  1.1.27 check FAILED (seen=$($script:m1Seen | ConvertTo-Json -Compress) js=$m1Ok2 v=$($m1V.Status) $(@($m1V.Notes) -join ' | '))"; $fail++ }
# ---------- 1.1.28: Delete wizard - Tenant-wide settings is a section card like the others; Undo list filters keep what is ticked ----------
$n1Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$n1Del = $n1Js.Substring($n1Js.IndexOf("function dChoose() {"), 9000)
$n1Undo = $n1Js.Substring($n1Js.IndexOf('function openUndoWizard'), 9000)
$n1a = $n1Del -match "secs: \['Settings'\]" -and $n1Del -match "secs: \['Purview'\]" -and $n1Del -match "if \(k === 'Settings'\) \{ W.loaded.Settings = 'done'; \} else \{ load\(k\); \}" -and $n1Del -notmatch "x\[0\] === 'Settings' \|\| W.pick" -and $n1Del -notmatch "if \(x\[0\] === 'Settings'\) \{ return; \}"
$n1b = $n1Undo -match 'function pickedIds\(\)' -and $n1Undo -match 'split\(pickedIds\(\)\)' -and $n1Undo -match 'W.pick = pickedIds\(\)' -and $n1Undo -notmatch 'split\(tb.selected\(\)\)' -and $n1Undo -match 'Show already undone'
$n1c = $n1Js -match "typedConfirm" -and [version](Get-Content (Join-Path $root 'VERSION') -Raw).Trim() -ge [version]'1.1.28'
Write-Host ("Fixes 1.1.28: delete wizard sections incl. tenant-wide settings as cards={0}; undo filters keep ticks={1}; confirmations kept, version={2}" -f $n1a, $n1b, $n1c)
if (-not ($n1a -and $n1b -and $n1c)) { Write-Host "  1.1.28 check FAILED"; $fail++ }
# ---------- 1.1.29: Purview undo removes only what ALSecuro created; plain confirmations; Purview prerequisites ----------
$p1Tid = '29292929-2929-2929-2929-292929292929'
[void](Set-AsoCustomer -TenantId $p1Tid -DisplayName 'P29' -Source Direct -SignedInAs 'admin@p29.example')
$p1Dir = Get-AsoPurviewDir
# an old run log (display names only) and a new one (with the real object name)
Set-Content -LiteralPath (Join-Path $p1Dir "log-run-$p1Tid-1.txt") -Value @('Created  Retention policy: Mail 7 years', ('##ROW##' + (@{ Area = 'Retention policy'; Name = 'Mail 7 years'; Outcome = 'Created'; Detail = '' } | ConvertTo-Json -Compress)), ('##ROW##' + (@{ Area = 'Retention rule'; Name = 'Mail 7 years - keep'; Outcome = 'Created'; Detail = '' } | ConvertTo-Json -Compress)), ('##ROW##' + (@{ Area = 'Sensitivity label'; Name = 'Public'; Outcome = 'Exists'; Detail = '' } | ConvertTo-Json -Compress))) -Encoding UTF8
Set-Content -LiteralPath (Join-Path $p1Dir "log-run-$p1Tid-2.txt") -Value @(('##ROW##' + (@{ Area = 'DLP policy'; Name = 'BP-ALSO-DLP-Sensitive-Information'; Outcome = 'Created'; Detail = ''; Object = 'BP-ALSO-DLP-Sensitive-Information' } | ConvertTo-Json -Compress))) -Encoding UTF8
$p1Row = @((Api-PurviewDeployments).rows | Where-Object { $_.tenantId -eq $p1Tid })[0]
$p1Obj = @($p1Row.objects)
$p1a = $p1Row -and $p1Obj -contains 'BP-ALSO-Retention-Mail-7y' -and $p1Obj -contains 'BP-ALSO-Retention-Mail-7y-Rule' -and $p1Obj -contains 'BP-ALSO-DLP-Sensitive-Information' -and $p1Obj -notcontains 'BP-ALSO-Public' -and $p1Obj.Count -eq 3 -and $p1Row.what -match 'only what ALSecuro created'
$p1Pv = Get-Content (Join-Path $root 'src/Integrations/Purview.ps1') -Raw
$p1b = $p1Pv -match "Object = \[string\]\`$obj" -and $p1Pv -match "New-RetentionCompliancePolicy -Name 'BP-ALSO-Retention-Mail-7y' -ExchangeLocation All -Enabled \`$true -Comment \`$tag \} 'BP-ALSO-Retention-Mail-7y'" -and $p1Pv -match 'Enable-OrganizationCustomization' -and $p1Pv -match "'Manual' 'Check once per customer"
$p1Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$p1c = $p1Js -notmatch '[^\w.]confirm\(' -and $p1Js -match 'mine\[String\(r2.oname' -and $p1Js -match "W.pvObj\[x.tenantId\] = x.objects" -and $p1Js -match "WhatIf: 'Preview'" -and $p1Js -match 'function custNames\(ids\)'
[void](Remove-AsoCustomers -TenantIds @($p1Tid)); Remove-Item -LiteralPath (Join-Path $p1Dir "log-run-$p1Tid-1.txt"), (Join-Path $p1Dir "log-run-$p1Tid-2.txt") -Force -ErrorAction SilentlyContinue
Write-Host ("Fixes 1.1.29: Purview undo record holds only created object names (old + new logs)={0}; deploy rows carry the object name + prerequisites={1}; in-app confirmations, created-only filter, plain result words={2}" -f $p1a, $p1b, $p1c)
if (-not ($p1a -and $p1b -and $p1c)) { Write-Host "  1.1.29 check FAILED (objects=$($p1Obj -join ',') what=$($p1Row.what))"; $fail++ }
# --- 1.1.29: CA exclusion group by name (one lookup per customer), CA types only in the CA family, PIM card only for Entra ---
$q1H = $script:AsoHttpHandler; $q1Res = @{}
foreach ($case in 'one', 'none', 'two', 'err') {
    Set-AsoHttpHandler ([scriptblock]::Create("param(`$m, `$u, `$b) if (`$u -notmatch '/groups\?') { throw 'unexpected ' + `$u }; switch ('$case') { 'one' { ConvertTo-DemoObj @{ value = @(@{ id = 'g-1'; displayName = 'Break Glass' }) } } 'none' { ConvertTo-DemoObj @{ value = @() } } 'two' { ConvertTo-DemoObj @{ value = @(@{ id = 'g-1'; displayName = 'Break Glass' }, @{ id = 'g-2'; displayName = 'Break Glass' }) } } 'err' { throw 'HTTP 403 GET /groups' } }"))
    try { $q1Res[$case] = Resolve-AsoExcludeGroup -Tenant $mdT -Name 'Break Glass' } catch { $q1Res[$case] = @{ Id = 'THREW'; Row = $null } }
}
$script:AsoHttpHandler = $q1H
$q1a = ($q1Res.one.Id -eq 'g-1' -and -not $q1Res.one.Row) -and ($q1Res.none.Id -eq '' -and $q1Res.none.Row.Outcome -eq 'Skipped') -and ($q1Res.two.Id -eq '' -and $q1Res.two.Row.Detail -match '^2 groups') -and ($q1Res.err.Id -eq '' -and $q1Res.err.Row.Outcome -eq 'Failed')
$q1Pk = Get-Content (Join-Path $root 'src/Packages/Packages.ps1') -Raw; $q1Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw
$q1b = $q1Pk -match "notin 'ConditionalAccess', 'Import' -and \(\`$typeId -in 'ConditionalAccessPolicy', 'NamedLocation', 'AuthStrength', 'AuthenticationContext', 'Group'" -and $q1Api -notmatch 'function Resolve-AsoExcludeGroup' -and $q1Api -match 'XName = \$xName'
$q1c = $p1Js -match 'W.pimShown = !isMdo' -and $p1Js -match 'MDE Auto Onboarding' -and $p1Js -notmatch 'Policies that need named locations may fail' -and $p1Js -match "excludeGroupName: W.xName"
$q1Dir = Join-Path ([IO.Path]::GetTempPath()) ("aso-srv-" + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path (Join-Path $q1Dir 'SettingsCatalog') -Force | Out-Null
'{"name":"ALSO - MI - MDBS - Basic - v1.0 - Windows Server - AV","platforms":"windows10","technologies":"mdm,microsoftSense","settings":[]}' | Set-Content -LiteralPath (Join-Path $q1Dir 'SettingsCatalog/ALSO - MI - MDBS - Basic - v1.0 - Windows Server - AV.json') -Encoding utf8
$q1Fam = @(Get-AsoPackageFamilies | Where-Object id -eq 'WindowsServer')[0]
$q1Mdes = New-AsoPackageSnapshot -Family $q1Fam -Tier 'ALL' -ServerTag 'MDES' -Root $q1Dir; $q1Mdbs = New-AsoPackageSnapshot -Family $q1Fam -Tier 'ALL' -ServerTag 'MDBS' -Root $q1Dir
Remove-Item -LiteralPath $q1Dir -Recurse -Force -ErrorAction SilentlyContinue
$q1d = (@($q1Mdes.resources).Count -eq 0) -and (@($q1Mdes.package.serverTagsInRepo) -join ',') -eq 'MDBS' -and (@($q1Mdbs.resources).Count -eq 1) -and ($q1Pk -match 'has no \$sTag policies yet')
Write-Host ("Fixes 1.1.29b: exclusion group by name one/none/several/error={0}; CA policies only in the CA family, lookup runs in jobs={1}; PIM only with Entra, platform notes, no GUID box={2}; server variant without policies in the repo is reported={3}" -f $q1a, $q1b, $q1c, $q1d)
if (-not ($q1a -and $q1b -and $q1c -and $q1d)) { Write-Host "  1.1.29b check FAILED ($(($q1Res.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value.Id }) -join ' '))"; $fail++ }
# --- 1.1.30: device packages without CA groups, Microsoft apps without an installer file, Defender onboarding flag, Azure scan first, mode names ---
$r1Dir = Join-Path ([IO.Path]::GetTempPath()) ("aso-dev-" + [guid]::NewGuid().ToString('N'))
foreach ($d in 'Groups', 'ConditionalAccess', 'SettingsCatalog', 'MAC_CA_POLICIES_X/ALSO_MAC_CA_POLICIES/SettingsCatalog', 'ALSO_MACOS_MDE_AUTO_ONBOARDING/Applications', 'ALSO_MACOS_MDE_AUTO_ONBOARDING/SettingsCatalog', 'Applications') { New-Item -ItemType Directory -Path (Join-Path $r1Dir $d) -Force | Out-Null }
'{"displayName":"BP-ALSO-CA107 - Exclude","mailEnabled":false,"mailNickname":"x","securityEnabled":true}' | Set-Content -LiteralPath (Join-Path $r1Dir 'Groups/BP-ALSO-CA107 - Exclude.json') -Encoding utf8
'{"displayName":"BP-ALSO-CA107-Admins","state":"disabled","conditions":{},"grantControls":{}}' | Set-Content -LiteralPath (Join-Path $r1Dir 'ConditionalAccess/BP-ALSO-CA107-Admins.json') -Encoding utf8
'{"name":"ALSO - Win - Baseline","platforms":"windows10","technologies":"mdm","settings":[]}' | Set-Content -LiteralPath (Join-Path $r1Dir 'SettingsCatalog/ALSO - Win - Baseline.json') -Encoding utf8
'{"name":"ALSO - Mac - CA helper","platforms":"macOS","technologies":"mdm","settings":[]}' | Set-Content -LiteralPath (Join-Path $r1Dir 'MAC_CA_POLICIES_X/ALSO_MAC_CA_POLICIES/SettingsCatalog/ALSO - Mac - CA helper.json') -Encoding utf8
'{"@odata.type":"#microsoft.graph.macOSMicrosoftDefenderApp","id":"0308f1b6-0000-0000-0000-000000000000","displayName":"Microsoft Defender for Endpoint (macOS)","publisher":"Microsoft","isAssigned":true,"createdDateTime":"2024-01-01T00:00:00Z"}' | Set-Content -LiteralPath (Join-Path $r1Dir 'ALSO_MACOS_MDE_AUTO_ONBOARDING/Applications/Microsoft Defender for Endpoint (macOS).json') -Encoding unicode
'{"name":"ALSO - Mac - MDE System Extensions","platforms":"macOS","technologies":"mdm","settings":[]}' | Set-Content -LiteralPath (Join-Path $r1Dir 'ALSO_MACOS_MDE_AUTO_ONBOARDING/SettingsCatalog/ALSO - Mac - MDE System Extensions.json') -Encoding utf8
'{"@odata.type":"#microsoft.graph.winGetApp","displayName":"Company Portal","packageIdentifier":"9WZDNCRFJ3PZ"}' | Set-Content -LiteralPath (Join-Path $r1Dir 'Applications/Company Portal.json') -Encoding utf8
$r1Win = New-AsoPackageSnapshot -Family (@(Get-AsoPackageFamilies | Where-Object id -eq 'Windows')[0]) -Tier 'BP' -Root $r1Dir
$r1Ca = New-AsoPackageSnapshot -Family (@(Get-AsoPackageFamilies | Where-Object id -eq 'ConditionalAccess')[0]) -Tier 'BP' -Root $r1Dir
Remove-Item -LiteralPath $r1Dir -Recurse -Force -ErrorAction SilentlyContinue
$r1T = @($r1Win.resources | ForEach-Object { ([string]$_.type).Split('/')[-1] })
$r1a = ($r1T -notcontains 'Group') -and ($r1T -notcontains 'ConditionalAccessPolicy') -and -not @($r1Win.resources | Where-Object { $_.key -eq 'ALSO - Mac - CA helper' }).Count -and (@($r1Ca.resources | Where-Object { $_.type -match '/(Group|ConditionalAccessPolicy)$' }).Count -eq 2)
$r1App = @($r1Win.resources | Where-Object { $_.type -eq 'ALSO.Tenant/BuiltInApp' })[0]; $r1Man = @($r1Win.resources | Where-Object { $_.type -eq 'ALSO.Tenant/Application' })[0]
$r1Sys = @($r1Win.resources | Where-Object { $_.key -eq 'ALSO - Mac - MDE System Extensions' })[0]; $r1Base = @($r1Win.resources | Where-Object { $_.key -eq 'ALSO - Win - Baseline' })[0]
$r1b = $r1App -and [string]$r1App.properties.'@odata.type' -eq '#microsoft.graph.macOSMicrosoftDefenderApp' -and -not $r1App.properties.Contains('id') -and -not $r1App.properties.Contains('isAssigned') -and -not $r1App.properties.Contains('createdDateTime') -and $r1App.onboarding -and $r1Sys.onboarding -and -not $r1Base.onboarding -and $r1Man -and [string]$r1Man.key -eq 'Company Portal' -and $null -eq $r1Man.properties -and (Get-AsoCloneType 'BuiltInApp').Create -eq '/deviceAppManagement/mobileApps'
$r1Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw; $r1Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$r1c = $r1Api -match 'onboarding = \[bool\]' -and $r1Js -match "planCategory\(r.type, r\)" -and $r1Js -match "ids: azLic \? \['AzureBaseline', 'Licensing'\] : \['AzureBaseline'\]" -and $r1Js.IndexOf("ids: azLic ? ['AzureBaseline', 'Licensing']") -lt $r1Js.IndexOf("api('GET', 'azure/plan?tenants=") -and $r1Api -match 'plans = \$\(if \(\$pp\)'
$r1d = $r1Js -match "big\('Manually'," -and $r1Js -match "big\('Import your own JSON files', 'Your own policy JSON files for Intune, Defender and Entra" -and $r1Js -notmatch "'Choose solutions'" -and $r1Js -notmatch "isAuto \? null : \{ t: 'Defender'" -and $r1Js -match 'function queueBar\(\)' -and $r1Js -notmatch "big\('settings', 'Undo'" -and $r1Js -match "big\('Delete', 'Deletes or changes items" -and $r1Js -match "var pickBox = el\('div', \{ class: 'dtree rdpick' \}\)" -and $r1Js -notmatch "if \(W.mode === 'auto'\) \{ sh.body.appendChild\(licPlanBox\(\)\); \}"
Write-Host ("Fixes 1.1.30: device packages without CA groups / CA folders={0}; macOS Defender app created like a policy, onboarding flag, other apps manual={1}; review onboarding group + Azure scan before the list + plans={2}; Automatic / Manually / Import names, Defender in Automatic, queue bar, no licence table, Undo / Delete cards and Delete picker like deployment={3}" -f $r1a, $r1b, $r1c, $r1d)
if (-not ($r1a -and $r1b -and $r1c -and $r1d)) { Write-Host "  1.1.30 check FAILED (types=$($r1T -join ','))"; $fail++ }
# --- 1.1.31: Source column of the Delete list (users / devices are never ALSO templates; break-glass by its prefix), portal links only for one customer ---
$s1Pre = Get-AsoBgPrefix
$s1Cases = @(
    @('User', 'mm@alsosec.eu', 'Other'), @('User', 'Also.User@contoso.com', 'Other'), @('User', "$($s1Pre)01@contoso.onmicrosoft.com", 'Break-glass'), @('Device', 'ALSO-LAPTOP-01', 'Other'),
    @('Group', 'ALSO-CA-BreakGlass-Exclude', 'Break-glass'), @('Group', 'BP-ALSO-CA107-Admins - Exclude', 'ALSO template'), @('Group', 'Also Marketing', 'Other'),
    @('ConditionalAccessPolicy', 'BP-ALSO-CA001-AllUsers', 'ALSO template'), @('IntuneSettingsCatalog', 'NS - ALSO – MI – BP – Basic', 'ALSO template'), @('IntuneSettingsCatalog', 'Webinar - Defender Exclusions', 'Other'), @('IntuneSettingsCatalog', 'alsosec baseline', 'Other'))
$s1Bad = @($s1Cases | Where-Object { (Get-AsoInventorySource $_[0] $_[1]) -ne $_[2] } | ForEach-Object { "$($_[0])/$($_[1])=$(Get-AsoInventorySource $_[0] $_[1])" })
$s1Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw; $s1Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw
$s1b = $s1Js -match "concat\(chosen\(\)\.length === 1 \? \[\{ k: 'portal'" -and $s1Api -match 'Get-AsoInventorySource \(\[string\]\$r\.Type\)' -and $s1Api -notmatch "elseif \(\`$r\.Name -match 'ALSO'\)"
Write-Host ("Fixes 1.1.31: Delete list source - users / devices never templates, break-glass by prefix, ALSO as a capital word={0}; portal links only for one customer={1}" -f (-not $s1Bad.Count), $s1b)
if ($s1Bad.Count -or -not $s1b) { Write-Host "  1.1.31 check FAILED ($($s1Bad -join '; '))"; $fail++ }
# --- 1.1.32: Delete - Back returns to the choice of what to read; Defender for Endpoint without approval explains itself and offers the approval ---
$t1Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$t1a = $t1Js -match "sh\.nav\(function \(\) \{ if \(!picking\(\)\) \{ showPick\(true\);"
$t1b = $t1Js -match "if \(!r && sec === 'Defender'\) \{ W\.mdeNoConsent = true;" -and $t1Js -match "if \(sec === 'Defender' && W\.mdeNoConsent\) \{ var ab = btn\('Approve Defender for Endpoint access'" -and $t1Js -match "api\('POST', 'mde/consent', \{ tenantIds: chosen\(\), mode: 'read' \}\)"
Write-Host ("Fixes 1.1.32: Delete Back goes to the reading choice first={0}; Defender for Endpoint approval explained + button={1}" -f $t1a, $t1b)
if (-not ($t1a -and $t1b)) { Write-Host '  1.1.32 check FAILED'; $fail++ }
# ---- 1.1.33: activity log keeps every line under parallel writes; ADMX values read with one $expand level; Defender for Endpoint read approval in onboarding; job start / finish logged ----
$u1Dir = Join-Path ([IO.Path]::GetTempPath()) ("aso-u1-" + [guid]::NewGuid().ToString('n')); New-Item -ItemType Directory $u1Dir | Out-Null
$u1Mods = (Get-ChildItem (Join-Path $PSScriptRoot '..\src\Core') -Filter *.ps1 | ForEach-Object { $_.FullName })
$u1Jobs = 1..6 | ForEach-Object { $n = $_; Start-ThreadJob -ArgumentList $u1Mods, $u1Dir, $n -ScriptBlock { param($m, $d, $n) $env:ASO_DATA_DIR = $d; foreach ($f in $m) { . $f }; 1..150 | ForEach-Object { Write-AsoLog "u1 writer $n line $_" } } }
$u1Jobs | Wait-Job -Timeout 120 | Out-Null; $u1Jobs | Remove-Job -Force
$u1Lines = @(Get-ChildItem (Join-Path $u1Dir 'logs') -Filter 'aso-*.log' -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName } | Where-Object { $_ -match 'u1 writer' }).Count
Remove-Item $u1Dir -Recurse -Force -ErrorAction SilentlyContinue
$u1LogOk = ($u1Lines -eq 900)
$u1Sv = ${function:Invoke-AsoGraph}; $global:u1Uris = New-Object System.Collections.Generic.List[string]
function global:Invoke-AsoGraph { param($Tenant, $Uri, [switch]$Beta, $Method, $Body, [switch]$Write) $global:u1Uris.Add([string]$Uri)
    if ($Uri -match 'presentationValues\(') { throw 'HTTP 400 expand path too deep' }
    if ($Uri -match '/definitionValues/dv1/presentationValues') { return @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupPolicyPresentationValueText'; value = 'abc'; presentation = [pscustomobject]@{ id = 'p1'; label = 'L' } }) }
    if ($Uri -match '/definitionValues\?') { return @([pscustomobject]@{ id = 'dv1'; enabled = $true; definition = [pscustomobject]@{ id = 'd1'; displayName = 'Def'; classType = 'machine'; categoryPath = '\C' } }) }
    @() }
$u1Gpo = @(Get-AsoGpoValues -Tenant ([pscustomobject]@{ TenantId = 't' }) -ConfigId 'g1')
Set-Item function:global:Invoke-AsoGraph $u1Sv
$u1GpoOk = $u1Gpo.Count -eq 1 -and [string]$u1Gpo[0].definitionId -eq 'd1' -and @($u1Gpo[0].presentationValues).Count -eq 1 -and [string]$u1Gpo[0].presentationValues[0].presentationId -eq 'p1' -and [string]$u1Gpo[0].presentationValues[0].value -eq 'abc' -and -not @($global:u1Uris | Where-Object { $_ -match 'presentationValues\(' }).Count
$u1Save = @{}; foreach ($f in 'Get-AsoCustomer', 'Get-AsoToken', 'Grant-AsoMdeConsent') { $u1Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Get-AsoCustomer { param($TenantId) [pscustomobject]@{ TenantId = $TenantId; DisplayName = 'U1'; Source = 'Direct'; SignedInAs = 'a@u1.test' } }
$global:u1Grant = 0; $global:u1Mode = 'consent'
function global:Get-AsoToken { param($Tenant, $Resource) switch ($global:u1Mode) { 'ok' { 'tok' } 'none' { throw 'MdeNotAvailable: Defender for Endpoint is not set up in this tenant (no licence).' } default { throw "MdeNotAvailable: Defender for Endpoint has not been approved for ALSecuro in this customer yet." } } }
function global:Grant-AsoMdeConsent { param($Tenant, $Mode, [switch]$InTab) $global:u1Grant++; $global:u1GrantArgs = "$Mode|$InTab"; if ($global:u1Mode -eq 'deny') { throw 'access_denied' }; 'a@u1.test' }
$u1a = Connect-AsoMdeRead -TenantId 'u1' -InTab; $u1aG = $global:u1Grant; $u1aArgs = $global:u1GrantArgs
$global:u1Mode = 'ok'; $u1b = Connect-AsoMdeRead -TenantId 'u1'
$global:u1Mode = 'none'; $u1c = Connect-AsoMdeRead -TenantId 'u1'
$global:u1Mode = 'deny'; $u1d = { try { Connect-AsoMdeRead -TenantId 'u1' } catch { 'THREW' } }.Invoke()[0]
foreach ($f in $u1Save.Keys) { if ($u1Save[$f]) { Set-Item "function:global:$f" $u1Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
$u1MdeOk = $u1a.Ok -and $u1aG -eq 1 -and $u1aArgs -eq 'Read|True' -and $u1b.Ok -and $global:u1Grant -eq 2 -and $u1c.Ok -and $u1c.Why -match 'Not set up' -and $u1d -ne 'THREW' -and -not $u1d.Ok -and $u1d.Why -match 'Not approved'
$u1Auth = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Core\Auth.ps1'); $u1Api = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Server\Api.ps1')
$u1SrcOk = ($u1Auth -match "Connect-AsoMdeRead -TenantId \`$tid") -and ($u1Auth -match "Name = 'Defender for Endpoint \(read\)'") -and ($u1Api -match 'Write-AsoLog "Job started: \$Name"') -and ($u1Api -match 'Job finished: ')
Write-Host ("1.1.33: log lines kept under parallel writes={0} ({1}/900); ADMX one-level expand={2}; Defender read in onboarding={3}; job start/finish logged={4}" -f $u1LogOk, $u1Lines, $u1GpoOk, $u1MdeOk, $u1SrcOk)
if (-not ($u1LogOk -and $u1GpoOk -and $u1MdeOk -and $u1SrcOk)) { Write-Host '  1.1.33 check FAILED' -ForegroundColor Red; Write-Host "   uris=$($global:u1Uris -join ' ; ') a=$($u1a | ConvertTo-Json -Compress) c=$($u1c | ConvertTo-Json -Compress) d=$($u1d | ConvertTo-Json -Compress) args=$u1aArgs g=$($global:u1Grant)"; $fail++ }
# ---- 1.1.34: Exchange organisation settings go to Exchange Online, not to Security & Compliance ----
$v1Exo = @('Get-TransportConfig', 'Set-TransportConfig', 'Get-ExternalInOutlook', 'Set-ExternalInOutlook', 'Get-OwaMailboxPolicy', 'Set-OwaMailboxPolicy', 'Get-OrganizationConfig', 'Get-HostedContentFilterPolicy') | Where-Object { -not (Test-AsoExoCmdlet $_) }
$v1Cc = @('Get-DlpCompliancePolicy', 'Get-Label', 'Get-LabelPolicy', 'Get-RetentionCompliancePolicy', 'New-ComplianceTag') | Where-Object { Test-AsoExoCmdlet $_ }
$v1Ex = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Assessments\16-Exchange.ps1')
$v1Ok = -not $v1Exo.Count -and -not $v1Cc.Count -and ($v1Ex -match "could not be read: \`$em")
Write-Host ("1.1.34: Exchange settings routed to Exchange Online={0}; Purview cmdlets stay on Security & Compliance={1}; unread setting reported={2}" -f (-not $v1Exo.Count), (-not $v1Cc.Count), ($v1Ex -match "could not be read: \`$em"))
if (-not $v1Ok) { Write-Host "  1.1.34 check FAILED: exo-misrouted=$($v1Exo -join ',') cc-misrouted=$($v1Cc -join ',')" -ForegroundColor Red; $fail++ }
# ---- 1.1.36: Manual deployment scans Azure controls only (no licence / Defender for Cloud plans scan, no plans table); Automatic keeps both ----
$w1Js = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Web\app.js')
$w1Ok = ($w1Js -match "var azLic = \(W\.baseMode \|\| opts\.mode\) === 'auto'") -and ($w1Js -match "ids: azLic \? \['AzureBaseline', 'Licensing'\] : \['AzureBaseline'\]") -and ($w1Js -match "if \(azLic\) \{   // the plans table belongs to Automatic only")
Write-Host ("1.1.36: Azure step - licence scan and plans table only in Automatic={0}" -f $w1Ok)
if (-not $w1Ok) { Write-Host '  1.1.36 check FAILED' -ForegroundColor Red; $fail++ }
$w1Ok2 = ($w1Js -match "var SICON = \{ Users: 'user'") -and ($w1Js -match "\[hcb, osIcon\(g\.icon\), el\('div', \{ class: 'dcat-t' \}") -and ($w1Js -match "\[cb, osIcon\(SICON\[k\]") -and ($w1Js -match "t\.files != null")
Write-Host ("1.1.36: Delete choose step has the deployment icons={0}; no 'null policies' tier text={1}" -f ($w1Js -match "osIcon\(SICON\[k\]"), ($w1Js -match "t\.files != null"))
if (-not $w1Ok2) { Write-Host '  1.1.36 delete icons check FAILED' -ForegroundColor Red; $fail++ }
# ---- 1.1.37: one consent screen at onboarding (Defender for Endpoint on the Microsoft 365 screen); no stale / duplicate / GDAP approval tabs ----
$x1Auth = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Core\Auth.ps1'); $x1Api = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Server\Api.ps1')
$x1Src = ($x1Auth -match '\$authScope = \(@\(\$scope\) \+ @\(\$ConsentScopes') -and ($x1Auth -match '&scope=\$\(\[uri\]::EscapeDataString\(\$authScope\)\)') -and ($x1Auth -match 'code_verifier = \$verifier; scope = \$scope \}') -and ($x1Auth -match '-Scopes \$scopes -ConsentScopes @\(\$script:AsoMdeConsentScope\)') -and ($x1Auth -match "AADSTS\(650057\|500011\|65002\|650052\|70011\)") -and ($x1Api -match "SignInWait\.step\] -match 'Defender for Endpoint'|SignInWait\.step -match 'Defender for Endpoint'") -and ($x1Api -match 'removed meanwhile')
$x1Save = @{}; foreach ($f in 'Get-AsoToken', 'Get-AsoTenantsFromBody', 'Add-AsoWebJob', 'Test-AsoGdapAppReady') { $x1Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Get-AsoToken { param($Tenant, $Resource) throw 'MdeNotAvailable: Defender for Endpoint has not been approved for ALSecuro in this customer yet.' }
$x1G = [pscustomobject]@{ TenantId = 'g1'; DisplayName = 'Gdap One'; Source = 'GDAP'; Via = 'p1' }; $x1D = [pscustomobject]@{ TenantId = 'd1'; DisplayName = 'Direct One'; Source = 'Direct' }
# with the ALSecuro apps for GDAP in use a GDAP customer never gets a consent tab (approved through Partner Center); without them it is asked like any other customer (1.6.1)
function global:Test-AsoGdapAppReady { $false }; $script:MdeAsked = @{}; $x1N0 = New-AsoNeedMdeConsent @($x1G, $x1D); $x1N0Ok = $x1N0 -and @($x1N0.tenantIds) -contains 'g1' -and @($x1N0.tenantIds) -contains 'd1'
function global:Test-AsoGdapAppReady { $true }
$script:MdeAsked = @{}
$x1N = New-AsoNeedMdeConsent @($x1G, $x1D)
$x1NOk = $x1N0Ok -and $x1N -and $x1N.needsMdeConsent -and @($x1N.tenantIds) -contains 'd1' -and @($x1N.tenantIds) -notcontains 'g1'
function global:Get-AsoTenantsFromBody { param($Body) @($x1G) }; $global:x1Jobs = 0; function global:Add-AsoWebJob { $global:x1Jobs++; 1 }
$x1C = Api-MdeConsent @{ tenantIds = @('g1'); mode = 'read' }
$x1COk = $x1C.ok -eq $false -and [string]$x1C.error -match 'GDAP' -and $global:x1Jobs -eq 0
function global:Test-AsoGdapAppReady { $false }; $x1C2 = Api-MdeConsent @{ tenantIds = @('g1'); mode = 'read' }; $x1COk = $x1COk -and $x1C2.ok -eq $true -and $global:x1Jobs -eq 1 -and [string]$x1C2.message -match 'administrator account of the customer itself'
foreach ($f in $x1Save.Keys) { if ($x1Save[$f]) { Set-Item "function:global:$f" $x1Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
$script:MdeAsked = @{}
Write-Host ("1.1.37: Defender for Endpoint on the first consent screen, retry without it, stale approval stopped={0}; GDAP never gets a consent tab={1}; GDAP approval explains Partner Center={2}" -f $x1Src, $x1NOk, $x1COk)
if (-not ($x1Src -and $x1NOk -and $x1COk)) { Write-Host "  1.1.37 check FAILED: n=$($x1N | ConvertTo-Json -Compress) c=$($x1C | ConvertTo-Json -Compress) jobs=$global:x1Jobs" -ForegroundColor Red; $fail++ }
# ---- 1.1.38: Delete wizard reads through the footer Next (no separate Read button), steps "What to read" / "Select items" ----
$y1Js = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Web\app.js'); $y1Auth = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Core\Auth.ps1'); $y1Api = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Server\Api.ps1')
$y1Ok = ($y1Js -notmatch 'readBtn') -and ($y1Js -notmatch "'Read ' \+ n \+ ' section'") -and ($y1Js -match "'Next: read ' \+ nr \+ ' section'") -and ($y1Js -match "\['choose', 'What to read'\], \['items', 'Select items'\]") -and ($y1Js -match 'if \(toRead\(\)\.length\) \{ readTicked\(\); \}') -and ($y1Auth -notmatch 'then press Read again') -and ($y1Api -notmatch 'press Read again')
$y1Ok2 = ($y1Js -match "extra: isAuto \? null : sel") -and ($y1Js -match "if \(isAuto\) \{ cur\.tier = 'auto'; \}") -and ($y1Js -notmatch 'Everything ALSO offers') -and ($y1Js -match 'recommends what can be deployed and what cannot')
Write-Host ("1.1.38: Automatic has no tier choice and the new mode texts={0}" -f $y1Ok2)
if (-not $y1Ok2) { Write-Host '  1.1.38 auto tier check FAILED' -ForegroundColor Red; $fail++ }
Write-Host ("1.1.38: Delete wizard - Next reads the ticked sections, no hidden Read button={0}" -f $y1Ok)
if (-not $y1Ok) { Write-Host '  1.1.38 check FAILED' -ForegroundColor Red; $fail++ }
# ---- 1.1.39: wizard state after Back (Delete prune / tokens), no stuck windows on lost answers, Purview undo texts ----
$z1Js = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Web\app.js')
$z1Chk = [ordered]@{
  'delete prune'      = ($z1Js -match 'function prune\(\)') -and ($z1Js -match 'prune\(\);\s+if \(toRead\(\)\.length\)') -and ($z1Js -match "W\.cur = secs\[0\];")
  'delete tokens'     = ($z1Js -match 'function stale\(\) \{ return !sh\.alive\(\) \|\| !W\.tok \|\| W\.tok\[sec\] !== tk \|\| !W\.pick\[sec\]; \}') -and ($z1Js -match 'W\.tok = \{\}; W\.errs = \{\}')
  'delete errors'     = ($z1Js -match "if \(!p \|\| p\.ok === false\) \{ fail\('Reading failed: '") -and ($z1Js -match "\}\)\.catch\(function \(e\) \{ sh\.setStatus\(''\); fail\('Reading failed: '")
  'purview areas'     = ($z1Js -match 'W\.pvReadAreas !== pvAreaKey\(\)')
  'clone bg wait'     = ($z1Js -match 'function bgBusy\(\)') -and ($z1Js -match 'W\.bgTok !== bgTk')
  'preview reset'     = ($z1Js -match 'function stalePreview\(\)') -and ($z1Js -match "if \(W\.preview\) \{ W\.preview = null; pvBox\.textContent = ''")
  'catch handlers'    = ($z1Js -match 'wzRun[\s\S]{0,1200}\}\)\.catch\(function \(e\) \{\s+// no answer from ALSecuro') -and ($z1Js -match "\(dry \? 'Preview' : 'Deployment'\) \+ ': no answer from ALSecuro") -and ($z1Js -match 'function lockAz\(v\)') -and ($z1Js -match 'W\.azTok !== azTk') -and ($z1Js -match 'Still running after 30 minutes - not confirmed')
  'purview texts'     = ($z1Js -notmatch 'Undo / Delete > Delete > Purview') -and ($z1Js -match 'Purview baseline" row \(removes only what ALSecuro created\)') -and ($z1Js -match 'not Purview objects, devices or apps')
}
$z1Bad = @($z1Chk.Keys | Where-Object { -not $z1Chk[$_] })
Write-Host ("1.1.39: wizard state + error handling + Purview texts: {0}" -f ($(if ($z1Bad.Count) { 'FAILED ' + ($z1Bad -join ', ') } else { 'all True' })))
if ($z1Bad.Count) { Write-Host "  1.1.39 check FAILED: $($z1Bad -join ', ')" -ForegroundColor Red; $fail++ }
# ---- 1.1.40: bug sweep - PIM never drops MFA for an OFF policy, delete guards, Conditional Access undo (OFF + mapped ids), compare run id, same-name rows, golden file names, empty backup ----
$a2Save = @{}; foreach ($f in 'Invoke-AsoGraph', 'Get-AsoLicenseProfile', 'Get-AsoPimPolicyId', 'Export-AsoTenantSnapshot') { $a2Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$a2T = [pscustomobject]@{ TenantId = 'a2000000-0000-0000-0000-000000000001'; DisplayName = 'Sweep Test'; Source = 'Direct' }
function global:Get-AsoLicenseProfile { param($Tenant) [pscustomobject]@{ Capabilities = @('EntraP2') } }
function global:Get-AsoPimPolicyId { param($Tenant, $RoleId) $null }
$global:a2State = 'disabled'
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    if ($Uri -like '*authenticationContextClassReferences*') { return @([pscustomobject]@{ id = 'c1'; displayName = 'Tier 0 Admins'; isAvailable = $true }) }
    if ($Uri -like '*conditionalAccess/policies*') { return @([pscustomobject]@{ displayName = 'CA106'; state = $global:a2State; conditions = [pscustomobject]@{ applications = [pscustomobject]@{ includeAuthenticationContextClassReferences = @('c1') } }; grantControls = [pscustomobject]@{ builtInControls = @('mfa') } }) }
    @() }
$a2Off = (Get-AsoPimAuthContextInfo -Tenant $a2T).contexts[0]; $global:a2State = 'enabled'; $a2On = (Get-AsoPimAuthContextInfo -Tenant $a2T).contexts[0]
$a2Pim = (-not $a2Off.ready) -and $a2Off.hasPolicy -and $a2On.ready
# delete guards: signed-in account, last Global Administrator (a batch can never remove the last one)
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    if ($Uri -like '/me*') { return [pscustomobject]@{ id = 'me-1' } }
    if ($Uri -like '/directoryRoles*') { return @([pscustomobject]@{ id = 'ga-1'; accountEnabled = $true; '@odata.type' = '#microsoft.graph.user' }, [pscustomobject]@{ id = 'ga-2'; accountEnabled = $true; '@odata.type' = '#microsoft.graph.user' }, [pscustomobject]@{ id = 'ga-off'; accountEnabled = $false; '@odata.type' = '#microsoft.graph.user' }) }
    @() }
Reset-AsoDeleteGuard; $a2UT = @{ id = 'User' }
$a2G = @('me-1', 'user-9', 'ga-1', 'ga-2') | ForEach-Object { [string](Get-AsoInventoryDeleteBlock -Tenant $a2T -T $a2UT -Row ([pscustomobject]@{ Name = 'x'; CurrentId = $_ })) }
$a2Guard = ($a2G[0] -match 'signed in') -and ($a2G[1] -eq '') -and ($a2G[2] -eq '') -and ($a2G[3] -match 'last active Global Administrator')
# undo of a deleted Conditional Access policy + its named location: location first, policy OFF with the new location id
$a2Dir = Join-Path $DataDir 'a2'; New-Item -ItemType Directory -Path $a2Dir -Force | Out-Null; $a2Rp = Join-Path $a2Dir 'rp.json'
$a2Old = '11111111-1111-1111-1111-111111111111'; $a2New = '22222222-2222-2222-2222-222222222222'
@{ schema = 'alsecuro.restore-point/1'; tenantId = $a2T.TenantId; tenantName = 'Sweep Test'; createdUtc = '2026-01-01T00:00:00Z'; created = @(); updated = @()
   deleted = @(
     @{ type = 'ConditionalAccessPolicy'; name = 'CA1'; id = 'p-old'; create = '/identity/conditionalAccess/policies'; beta = $false; restore = 'recreate'; units = @(); body = @{ displayName = 'CA1'; state = 'enabled'; conditions = @{ locations = @{ includeLocations = @($a2Old) } } } },
     @{ type = 'NamedLocation'; name = 'HQ'; id = $a2Old; create = '/identity/conditionalAccess/namedLocations'; beta = $false; restore = 'recreate'; units = @(); body = @{ displayName = 'HQ' } }) } | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $a2Rp
$global:a2Posts = New-Object System.Collections.Generic.List[object]
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    if ($Method -eq 'POST') { $global:a2Posts.Add(@{ Uri = $Uri; Json = ($Body | ConvertTo-Json -Depth 20) }); if ($Uri -like '*namedLocations') { return [pscustomobject]@{ id = $global:a2NewId } } return [pscustomobject]@{ id = 'p-new' } }
    @() }
$global:a2NewId = $a2New; $a2U = @(Undo-AsoCloneApply -Tenant $a2T -RestorePointFile $a2Rp)
$a2CaPost = @($global:a2Posts | Where-Object { $_.Uri -like '*policies' })[0]
$a2Undo = ($global:a2Posts.Count -eq 2) -and ($global:a2Posts[0].Uri -like '*namedLocations') -and $a2CaPost -and ($a2CaPost.Json -match '"state":\s*"disabled"') -and ($a2CaPost.Json -match $a2New) -and ($a2CaPost.Json -notmatch $a2Old) -and (@($a2U | Where-Object { $_.Type -eq 'ConditionalAccessPolicy' })[0].Detail -match 'recreated OFF')
# compare run id: rows of an older comparison are refused; two missing objects with the same name get their own row id
$a2SaveSets = $script:CloneSets; $script:CloneSets = @{}
$a2Row = { param($src) [pscustomobject]@{ Tenant = 'Sweep Test'; TenantId = $a2T.TenantId; Type = 'ConditionalAccessPolicy'; Name = 'Block legacy auth'; State = 'Missing'; Detail = ''; Diff = @(); Risk = 'High'; Family = ''; Tier = ''; CurrentId = ''; Resource = [pscustomobject]@{ sourceId = $src; key = 'Block legacy auth' } } }
$a2R1 = & $a2Row 's1'; $a2R2 = & $a2Row 's2'
Set-AsoCloneSets @([pscustomobject]@{ Tenant = $a2T; Snapshot = [pscustomobject]@{ mode = 'Portable' }; Rows = @($a2R1, $a2R2); Error = '' })
$a2Ids = @((Register-AsoRow $a2R1 'clone').id, (Register-AsoRow $a2R2 'clone').id); $a2Run1 = [string]$script:CloneRun
Set-AsoCloneSets @([pscustomobject]@{ Tenant = $a2T; Snapshot = [pscustomobject]@{ mode = 'Backup' }; Rows = @((& $a2Row 's3')); Error = '' })
$a2Ap = Api-ApplyRows @{ rowIds = $a2Ids; dry = $true; bg = ''; run = $a2Run1 } 'clone'
$a2RunOk = ($a2Ids[0] -ne $a2Ids[1]) -and ($a2Ap.ok -eq $false) -and ([string]$a2Ap.error -match 'out of date') -and ($a2Run1 -ne [string]$script:CloneRun)
$script:CloneSets = $a2SaveSets
# golden file names: a different name never lands in another snapshot's file; the same name updates its own file
$a2F1 = Get-AsoGoldenFile 'Golden - Müller'; Save-AsoJson -Object @{ name = 'Golden - Müller' } -Path $a2F1 -Depth 3
$a2F2 = Get-AsoGoldenFile 'Golden - Möller'; $a2F1b = Get-AsoGoldenFile 'Golden - Müller'; $a2Long = [IO.Path]::GetFileName((Get-AsoGoldenFile ('G' * 300)))
Remove-Item -LiteralPath $a2F1 -Force -ErrorAction SilentlyContinue
$a2Gold = ($a2F1 -ne $a2F2) -and ($a2F1 -eq $a2F1b) -and ($a2Long.Length -le 90)
# an empty backup is not saved
function global:Export-AsoTenantSnapshot { [pscustomobject]@{ resources = @(); errors = @('Conditional Access: HTTP 403'); notIncluded = @() } }
$a2BkErr = ''; try { [void](New-AsoTenantBackup -Tenant $a2T) } catch { $a2BkErr = [string]$_.Exception.Message }
$a2Bk = $a2BkErr -match 'no backup was saved'
foreach ($f in $a2Save.Keys) { if ($a2Save[$f]) { Set-Item "function:global:$f" $a2Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
$a2Js = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Web\app.js')
$a2Src = ($a2Js -match "if \(!job \|\| !job\.id\) \{ return Promise\.resolve\(\{ ok: false, unknown: true") -and ($a2Js -match 'function wzProblem\(rows, job\)') -and ($a2Js -match "OUTCOME_TXT = \{ Partial: 'Partly done'") -and ($a2Js -match 'function confirmText\(\)') -and ($a2Js -match "if \(r\.highImpact\) \{ skipped\+\+; \}") -and ($a2Js -match "diff\.filter\(function \(r\) \{ return r\.risk !== 'High'; \}\)") -and ($a2Js -match "run: W\.run, dry: false") -and ((Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Reports\Fixes.ps1')) -notmatch 'Guided deployment')
Write-Host ("1.1.40: PIM keeps MFA while its policy is OFF={0}; delete guards (self, last Global Administrator)={1}; Conditional Access undo OFF + new ids, location first={2}; older comparison refused + same-name rows={3}; golden file names={4}; empty backup not saved={5}; client result / confirm / high-risk checks={6}" -f $a2Pim, $a2Guard, $a2Undo, $a2RunOk, $a2Gold, $a2Bk, $a2Src)
if (-not ($a2Pim -and $a2Guard -and $a2Undo -and $a2RunOk -and $a2Gold -and $a2Bk -and $a2Src)) { Write-Host "  1.1.40 check FAILED: guard=$($a2G -join ' / ') posts=$(($global:a2Posts | ForEach-Object { $_.Uri + ' ' + $_.Json }) -join ' || ') undo=$(($a2U | ForEach-Object { "$($_.Type):$($_.Outcome):$($_.Detail)" }) -join ' | ') apply=$($a2Ap | ConvertTo-Json -Compress) gold=$a2F1 | $a2F2 | $a2Long bk=$a2BkErr" -ForegroundColor Red; $fail++ }
# ---- 1.1.42: administrative units before accounts and groups (delete / undo), the customer's own break-glass group, counts, undo of what was empty before, Purview undo status ----
$b2Save = @{}; foreach ($f in 'Invoke-AsoGraph', 'Set-AsoExoObject', 'Invoke-AsoComplianceCmd', 'Invoke-AsoExoCmd', 'Get-AsoCustomers') { $b2Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$b2T = [pscustomobject]@{ TenantId = 'b2000000-0000-0000-0000-000000000001'; DisplayName = 'Unit Test'; Source = 'Direct'; DefaultDomain = 'unit.onmicrosoft.com' }
$global:b2Calls = New-Object System.Collections.Generic.List[object]
# a group in a restricted management unit is taken out of it first; the unit is remembered for Undo
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    $global:b2Calls.Add(@{ M = $Method; U = $Uri; B = $Body })
    if ($Uri -like '/groups/g1/memberOf/*') { return @([pscustomobject]@{ id = 'au-r'; displayName = 'Tier0'; isMemberManagementRestricted = $true }, [pscustomobject]@{ id = 'au-n'; displayName = 'Sales'; isMemberManagementRestricted = $false }) }
    @() }
$b2Pre = Remove-AsoFromRestrictedUnits -Tenant $b2T -Id 'g1' -Kind groups -WhatIf; $b2PreN = @($global:b2Calls | Where-Object { $_.M -eq 'DELETE' }).Count
$b2Msg = Remove-AsoFromRestrictedUnits -Tenant $b2T -Id 'g1' -Kind groups
$b2Rmau = ($b2Pre -match 'Would be removed.*Tier0') -and ($b2PreN -eq 0) -and ($b2Msg -match 'Removed from restricted.*Tier0') -and (@($global:b2Calls | Where-Object { $_.M -eq 'DELETE' -and $_.U -eq '/directory/administrativeUnits/au-r/members/g1/$ref' }).Count -eq 1) -and (@($script:AsoRmauRemoved).Count -eq 1) -and ((Get-AsoRmauKind '/groups') -eq 'groups') -and ((Get-AsoRmauKind '/users') -eq 'users') -and ((Get-AsoRmauKind '/x') -eq '')
# Undo of a deleted unit + one of its accounts: the unit comes back first, the account goes back into the NEW unit, the unit's saved members are added last
$b2Dir = Join-Path $DataDir 'b2'; New-Item -ItemType Directory -Path $b2Dir -Force | Out-Null; $b2Rp = Join-Path $b2Dir 'rp.json'
@{ schema = 'alsecuro.restore-point/1'; tenantId = $b2T.TenantId; tenantName = 'Unit Test'; createdUtc = '2026-01-01T00:00:00Z'; created = @(); updated = @()
   deleted = @(
     @{ type = 'User'; name = 'svr_ea_01@unit.test'; id = 'u-1'; create = ''; beta = $false; restore = 'bin'; body = $null; units = @(@{ id = 'au-old'; name = 'Tier0' }) },
     @{ type = 'AdministrativeUnit'; name = 'Tier0'; id = 'au-old'; create = '/directory/administrativeUnits'; beta = $false; restore = 'recreate'; units = @(); members = @('u-1', 'u-2'); body = @{ displayName = 'Tier0'; isMemberManagementRestricted = $true } }) } | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $b2Rp
$global:b2Calls.Clear()
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    $global:b2Calls.Add(@{ M = $Method; U = $Uri; B = $Body })
    if ($Method -eq 'POST' -and $Uri -eq '/directory/administrativeUnits') { return [pscustomobject]@{ id = 'au-new' } }
    if ($Method -eq 'POST' -and $Uri -like '*/au-new/members/$ref' -and ($Body['@odata.id'] -like '*/u-2')) { throw 'Resource u-2 does not exist' }
    @() }
$b2U = @(Undo-AsoCloneApply -Tenant $b2T -RestorePointFile $b2Rp); $b2P = @($global:b2Calls | Where-Object { $_.M -eq 'POST' })
$b2AuRow = @($b2U | Where-Object { $_.Type -eq 'AdministrativeUnit' })[0]
$b2Undo = ($b2P[0].U -eq '/directory/administrativeUnits') -and ($b2P[1].U -eq '/directory/deletedItems/u-1/restore') -and (@($b2P | Where-Object { $_.U -like '*au-old*' }).Count -eq 0) -and (@($b2P | Where-Object { $_.U -eq '/directory/administrativeUnits/au-new/members/$ref' }).Count -ge 2) -and ($b2AuRow.Outcome -eq 'Partial') -and ($b2AuRow.Detail -match '1 member\(s\) added back, 1 could NOT')
# the delete order and the new type
$b2Api = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Server\Api.ps1'); $b2Inv = Get-Content -Raw (Join-Path $PSScriptRoot '..\config\tenant-inventory.json') | ConvertFrom-Json
$b2Order = ($b2Api -match "'ConditionalAccessPolicy' \{ 0 \} 'AdministrativeUnit' \{ 1 \}.*'Group' \{ 4 \} default \{ 2 \}") -and (@($b2Inv.types | Where-Object { $_.id -eq 'AdministrativeUnit' -and $_.section -eq 'Users' -and $_.restore -eq 'recreate' }).Count -eq 1 -or @($b2Inv | ForEach-Object { $_.PSObject.Properties.Value } | ForEach-Object { $_ } | Where-Object { $_.id -eq 'AdministrativeUnit' }).Count -ge 1) -and ((Get-AsoWriteScopesFor @('Group')) -contains 'AdministrativeUnit.ReadWrite.All') -and ((Get-AsoWriteScopesFor @('AdministrativeUnit')) -contains 'AdministrativeUnit.ReadWrite.All')
# break-glass setup: every created object is in the restore point (group + per account: user, role, membership)
$global:b2Calls.Clear(); $global:b2N = 0
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    if ($Uri -like '/domains*') { return @([pscustomobject]@{ id = 'unit.onmicrosoft.com'; isInitial = $true; isDefault = $true }) }
    if ($Method -eq 'POST') { $global:b2N++; return [pscustomobject]@{ id = "new-$($global:b2N)" } }
    @() }
$b2Bg = @(Invoke-AsoBreakGlassSetup -Tenant $b2T -Accounts 2); $b2BgRp = @(Get-AsoRestorePoints $b2T | Where-Object { $_.Snapshot -eq 'Break-glass accounts' })[0]
$b2BgOk = (@($b2Bg | Where-Object Outcome -eq 'Created').Count -eq 7) -and $b2BgRp -and ($b2BgRp.Created_n -eq 7)
# the customer's own group: read back in that customer before it is used; the search only returns security groups that match
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    if ($Uri -like '/groups/sec-1*') { return [pscustomobject]@{ id = 'sec-1'; displayName = 'Emergency Access'; securityEnabled = $true } }
    if ($Uri -like '/groups/m365-1*') { return [pscustomobject]@{ id = 'm365-1'; displayName = 'Emergency Team'; securityEnabled = $false } }
    if ($Uri -like '/groups?$search=*') { $global:b2Search = $Uri; return @([pscustomobject]@{ id = 'sec-1'; displayName = 'Emergency Access'; securityEnabled = $true }, [pscustomobject]@{ id = 'm365-1'; displayName = 'Emergency Team'; securityEnabled = $false }, [pscustomobject]@{ id = 'sec-9'; displayName = 'Other'; securityEnabled = $true }) }
    throw 'Request_ResourceNotFound' }
$b2G1 = Test-AsoExcludeGroupId -Tenant $b2T -Id 'sec-1'; $b2G2 = Test-AsoExcludeGroupId -Tenant $b2T -Id 'm365-1'; $b2G3 = Test-AsoExcludeGroupId -Tenant $b2T -Id 'nope'
$b2Found = @(Find-AsoSecurityGroups -Tenant $b2T -Text 'emerg"ency'.Replace('"', '')); $b2Short = @(Find-AsoSecurityGroups -Tenant $b2T -Text 'e')
$b2Js = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Web\app.js')
$b2Own = ($b2G1.Error -eq '') -and ($b2G1.Name -eq 'Emergency Access') -and ($b2G2.Error -match 'not a security group') -and ($b2G3.Error) -and ($b2Found.Count -eq 1) -and ($b2Found[0].id -eq 'sec-1') -and ($b2Short.Count -eq 0) -and ($global:b2Search -notmatch "'") -and
    ($b2Api -match "'POST breakglass/groups' \{ return Api-BreakGlassGroups") -and ($b2Api -match 'Not created: the group chosen to exclude cannot be used') -and ((Api-ApplyRows @{ rowIds = @(); bgMap = @() } 'pkg').ok -eq $false) -and
    ($b2Js -match 'function bgOwnPicker\(sh, W, tenants, onChange\)') -and ($b2Js -match "value: 'own', text: 'Exclude the group\(s\) the customer already has") -and ($b2Js -match 'function ownReady\(\)') -and ($b2Js -match "if \(choice === 'own'\) \{ W\.bgMap = own; return Promise\.resolve\(true\); \}") -and ($b2Js -match 'W\.bgSend = function') -and ($b2Js -notmatch 'Also exclude a group of your own')
# undo: what was empty before is cleared in its own call; a refusal gives "Partly done", never "Reverted"
@{ schema = 'alsecuro.restore-point/1'; tenantId = $b2T.TenantId; tenantName = 'Unit Test'; createdUtc = '2026-01-01T00:00:00Z'; created = @(); deleted = @()
   updated = @(@{ type = 'B2Unknown'; name = 'P1'; id = 'p1'; method = 'PATCH'; path = '/x/p1'; prior = @{ displayName = 'Old' }; priorUnset = @('description'); beta = $false }) } | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $b2Rp
$global:b2Calls.Clear(); $global:b2Refuse = $false
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    $global:b2Calls.Add(@{ M = $Method; U = $Uri; B = $Body }); if ($global:b2Refuse -and $Body -and $Body.ContainsKey('description')) { throw 'description cannot be null' }; @() }
$b2R1 = @(Undo-AsoCloneApply -Tenant $b2T -RestorePointFile $b2Rp -WhatIf:$false)
$b2Clr = ($b2R1[0].Outcome -eq 'Reverted') -and ($global:b2Calls.Count -eq 2) -and ($global:b2Calls[0].B['displayName'] -eq 'Old') -and $global:b2Calls[1].B.ContainsKey('description') -and ($null -eq $global:b2Calls[1].B['description'])
@{ schema = 'alsecuro.restore-point/1'; tenantId = $b2T.TenantId; tenantName = 'Unit Test'; createdUtc = '2026-01-01T00:00:00Z'; created = @(); deleted = @()
   updated = @(@{ type = 'B2Unknown'; name = 'P1'; id = 'p1'; method = 'PATCH'; path = '/x/p1'; prior = @{ displayName = 'Old' }; priorUnset = @('description'); beta = $false }) } | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $b2Rp
$global:b2Refuse = $true; $b2R2 = @(Undo-AsoCloneApply -Tenant $b2T -RestorePointFile $b2Rp)
$b2Clr = $b2Clr -and ($b2R2[0].Outcome -eq 'Partial') -and ($b2R2[0].Detail -match 'could not be cleared again: description')
# Exchange: a rule the update created is removed by Undo, and a setting that was empty is emptied again
$global:b2Exo = New-Object System.Collections.Generic.List[object]
function global:Set-AsoExoObject { param($Tenant, $Def, [string]$Name, $Props, [switch]$Create) $global:b2Exo.Add(@{ C = 'SetObject'; N = $Name }); @() }
function global:Invoke-AsoComplianceCmd { param($Tenant, [string]$Cmdlet, [hashtable]$Params = @{}) $global:b2Exo.Add(@{ C = $Cmdlet; P = $Params }); @() }
function global:Invoke-AsoExoCmd { param($Tenant, [string]$Cmdlet, [hashtable]$Params, $Skipped) $global:b2Exo.Add(@{ C = $Cmdlet; P = $Params }) }
$script:AsoUndoNote = ''
$b2X = Undo-AsoExtEntry -Tenant $b2T -Kind updated -Entry ([pscustomobject]@{ transport = 'exo'; type = 'ExoAntiPhishPolicy'; name = 'Pol'; prior = [pscustomobject]@{ Enabled = $true }; rulesCreated = @('Pol-Rule'); priorUnset = @('AdminDisplayName') })
$b2RuleCmd = @($global:b2Exo | Where-Object { $_.C -eq 'Remove-AntiPhishRule' })[0]; $b2ClrCmd = @($global:b2Exo | Where-Object { $_.C -eq 'Set-AntiPhishPolicy' })[0]
$b2ExoOk = ($b2X -eq 'Reverted') -and ($global:b2Exo[0].C -eq 'SetObject') -and $b2RuleCmd -and ($b2RuleCmd.P.Identity -eq 'Pol-Rule') -and $b2ClrCmd -and $b2ClrCmd.P.ContainsKey('AdminDisplayName') -and ($null -eq $b2ClrCmd.P['AdminDisplayName']) -and ($b2ClrCmd.P.Identity -eq 'Pol')
$b2Ext = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Clone\CloneExt.ps1'); $b2Gx = Get-Content -Raw (Join-Path $PSScriptRoot '..\src\Clone\CloneGraphExt.ps1')
$b2ExoOk = $b2ExoOk -and ($b2Ext -match 'rulesCreated = \$made') -and ($b2Ext -match 'if \(-not \$Create\) \{ \$script:AsoExoRulesMade \+= \$rn \}') -and ($b2Gx -match 'try \{ \$st = Wait-AsoAdmxAvailable') -and ($b2Api -match '\} finally \{ if \(-not \$AsoArgs\.Dry -and \(\$rp\.updated\.Count -or \$rp\.created\.Count\)\)')
# Purview: an undo is remembered, the row shows Undone; a newer deployment is Active again
function global:Get-AsoCustomers { @($b2T) }
$b2Pd = Join-Path (Get-AsoTenantDir $b2T.TenantId) 'purview-deploys.json'
Save-AsoJson -Object @([pscustomobject]@{ log = 'log-run-x.txt'; whenUtc = (Get-Date).ToUniversalTime().AddHours(-2).ToString('o'); created = @('Sensitivity label: General'); objects = @('General') }) -Path $b2Pd -Depth 4
$b2S1 = [string]@((Api-PurviewDeployments).rows)[0].status; Add-AsoPurviewUndoRecord $b2T.TenantId @('General') @(); $b2S2 = [string]@((Api-PurviewDeployments).rows)[0].status
$b2Kn = @(Get-Content -LiteralPath $b2Pd -Raw | ConvertFrom-Json) + [pscustomobject]@{ log = 'log-run-y.txt'; whenUtc = (Get-Date).ToUniversalTime().AddMinutes(5).ToString('o'); created = @('DLP policy'); objects = @('BP-ALSO-DLP') }; Save-AsoJson -Object $b2Kn -Path $b2Pd -Depth 4
$b2S3 = [string]@((Api-PurviewDeployments).rows)[0].status
$b2Pv = ($b2S1 -eq 'Active') -and ($b2S2 -eq 'Undone') -and ($b2S3 -eq 'Active') -and ($b2Js -match "kind: 'Purview', status: x\.status \|\| 'Active'")
foreach ($f in $b2Save.Keys) { if ($b2Save[$f]) { Set-Item "function:global:$f" $b2Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
# counts: the indicator summary row carries the real numbers; the question names what is counted; no PIM line where no PIM change is sent
$b2Cnt = ($b2Api -match "N = \`$nums \}") -and ($b2Api -match 'n = \$\(if \(\$_\.PSObject\.Properties\[''N''\]\)') -and ($b2Js -match "if \(r\.n\) \{ \[\['would', 'would change'\]") -and ($b2Js -match "pimNow && pimNow\.choices\[id\]") -and ($b2Js -match "tk\.indexOf\(k\) >= 0") -and ($b2Js -match "modal\(ask, 'Customer: '") -and ($b2Js -notmatch "modal\('Deploy ' \+ total")
Write-Host ("1.1.42: group taken out of a restricted unit first={0}; undo: unit first, members back={1}; delete order + administrative unit type + write scope={2}; break-glass restore point complete={3}; customer's own group checked + picker={4}; undo clears what was empty={5}; Exchange rule made by an update removed + ADMX + settings finally={6}; Purview undo status={7}; counts={8}" -f $b2Rmau, $b2Undo, $b2Order, $b2BgOk, $b2Own, $b2Clr, $b2ExoOk, $b2Pv, $b2Cnt)
if (-not ($b2Rmau -and $b2Undo -and $b2Order -and $b2BgOk -and $b2Own -and $b2Clr -and $b2ExoOk -and $b2Pv -and $b2Cnt)) { Write-Host "  1.1.42 check FAILED: pre=$b2Pre | msg=$b2Msg | undoPosts=$(($b2P | ForEach-Object { $_.U }) -join ' , ') | undoRows=$(($b2U | ForEach-Object { "$($_.Type):$($_.Outcome):$($_.Detail)" }) -join ' | ') | bg=$(($b2Bg | ForEach-Object { "$($_.Type):$($_.Outcome)" }) -join ',') rpN=$($b2BgRp.Created_n) | g=$($b2G1.Error)/$($b2G2.Error)/$($b2G3.Error) found=$($b2Found.Count) search=$global:b2Search | clr=$(($b2R1 + $b2R2 | ForEach-Object { "$($_.Outcome):$($_.Detail)" }) -join ' | ') calls=$($global:b2Calls.Count) | exo=$b2X $(($global:b2Exo | ForEach-Object { $_.C }) -join ',') | pv=$b2S1/$b2S2/$b2S3" -ForegroundColor Red; $fail++ }
# ---- 1.1.43: backups keep the Intune assignments (restored only into the same tenant, only when asked, undone by Undo); golden snapshots in the trusted location; earlier locations stay listed ----
$b3Save = @{}; foreach ($f in 'Invoke-AsoGraph', 'Invoke-AsoGraphBatch', 'Get-AsoCloneResources', 'Get-AsoDirectoryObjectNames') { $b3Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$b3T = [pscustomobject]@{ TenantId = 'b3000000-0000-0000-0000-000000000001'; DisplayName = 'Unit Three'; Source = 'Direct'; DefaultDomain = 'three.onmicrosoft.com' }
$b3Def = Get-AsoCloneType 'IntuneCompliancePolicy'; $global:b3Calls = New-Object System.Collections.Generic.List[object]
$global:b3Live = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'g-old'; deviceAndAppManagementAssignmentFilterId = '00000000-0000-0000-0000-000000000000'; deviceAndAppManagementAssignmentFilterType = 'none' } })
function global:Invoke-AsoGraphBatch { param($Tenant, [object[]]$Requests, [switch]$Beta, [switch]$Eventual) $o = @{}; foreach ($r in $Requests) { $global:b3Calls.Add(@{ M = 'BATCH'; U = $r.url }); if ($r.id -eq 'unread') { $o[$r.id] = $null } else { $o[$r.id] = [pscustomobject]@{ value = @($global:b3Live | ForEach-Object { [pscustomobject]@{ id = $_.id; target = [pscustomobject]$_.target } }) } } }; $o }
function global:Get-AsoDirectoryObjectNames { param($Tenant, $Ids) $h = @{}; foreach ($i in @($Ids)) { $h[[string]$i] = [pscustomobject]@{ displayName = "Name of $i" } }; $h }
function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [string]$Method = 'GET', $Body, [switch]$Beta, [switch]$Write, [switch]$NoPaging, [switch]$Eventual, [int]$MaxItems)
    $global:b3Calls.Add(@{ M = $Method; U = $Uri; B = $Body }); if ($Uri -like '/groups/g-gone*') { $e = [System.Exception]::new('Request_ResourceNotFound 404'); $e.Data['StatusCode'] = 404; throw $e }; @() }
# helpers: only these four types; a "no filter" id is dropped; an unreadable object is not in the result
$b3L = Get-AsoLiveAssignments -Tenant $b3T -Def $b3Def -Ids @('p1', 'unread') -WithNames
$b3Help = (Test-AsoAssignType $b3Def) -and -not (Test-AsoAssignType (Get-AsoCloneType 'ConditionalAccessPolicy')) -and $b3L.ContainsKey('p1') -and -not $b3L.ContainsKey('unread') -and ($b3L['p1'][0].groupId -eq 'g-old') -and ($b3L['p1'][0].filterId -eq '') -and ($b3L['p1'][0].groupName -eq 'Name of g-old') -and
    ((Format-AsoAssignText $b3L['p1']) -eq 'Group Name of g-old') -and ((Format-AsoAssignText @()) -eq '(not assigned)') -and (@($global:b3Calls | Where-Object { $_.U -eq '/deviceManagement/deviceCompliancePolicies/p1/assignments' }).Count -eq 1)
# restore: only when asked, only into the tenant of the backup; a group that is gone is left out and named; the replaced list goes into the restore point
$b3Want = @([pscustomobject]@{ odataType = '#microsoft.graph.groupAssignmentTarget'; groupId = 'g-keep'; groupName = 'Keep'; filterId = ''; filterType = '' }, [pscustomobject]@{ odataType = '#microsoft.graph.groupAssignmentTarget'; groupId = 'g-gone'; groupName = 'Gone'; filterId = ''; filterType = '' })
$b3Row = [pscustomobject]@{ Tenant = 'Unit Three'; TenantId = $b3T.TenantId; Type = 'IntuneCompliancePolicy'; Name = 'Pol 1'; State = 'Drifted'; Detail = ''; Diff = @([pscustomobject]@{ Property = 'assignments'; Desired = 'x'; Current = 'y' }); Risk = 'Low'; CurrentId = 'p1'; Resource = [pscustomobject]@{ type = 'IntuneCompliancePolicy'; name = 'Pol 1'; sourceId = 'p1'; properties = [pscustomobject]@{ displayName = 'Pol 1' }; assignments = $b3Want } }
$b3Snap = [pscustomobject]@{ name = 'backup'; mode = 'Backup'; source = [pscustomobject]@{ tenantId = $b3T.TenantId; tenantName = 'Unit Three' }; resources = @($b3Row.Resource) }
$b3Other = [pscustomobject]@{ name = 'backup'; mode = 'Backup'; source = [pscustomobject]@{ tenantId = 'ffffffff-0000-0000-0000-000000000009'; tenantName = 'Other' }; resources = @($b3Row.Resource) }
$b3Wr = { @($global:b3Calls | Where-Object { $_.M -ne 'GET' -and $_.M -ne 'BATCH' }) }
$global:b3Calls.Clear(); $b3A1 = @(Invoke-AsoCloneApply -Tenant $b3T -Rows @($b3Row) -Snapshot $b3Snap); $b3W1 = @(& $b3Wr).Count
$global:b3Calls.Clear(); $b3A2 = @(Invoke-AsoCloneApply -Tenant $b3T -Rows @($b3Row) -Snapshot $b3Other -RestoreAssignments); $b3W2 = @(& $b3Wr).Count
$global:b3Calls.Clear(); $b3A3 = @(Invoke-AsoCloneApply -Tenant $b3T -Rows @($b3Row) -Snapshot $b3Snap -RestoreAssignments -WhatIf); $b3W3 = @(& $b3Wr).Count
$global:b3Calls.Clear(); $b3A4 = @(Invoke-AsoCloneApply -Tenant $b3T -Rows @($b3Row) -Snapshot $b3Snap -RestoreAssignments); $b3W4 = @(& $b3Wr)
$b3RpF = Get-ChildItem (Get-AsoBackupDir $b3T) -Filter 'restorepoint-*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$b3RpD = if ($b3RpF) { Get-Content -LiteralPath $b3RpF.FullName -Raw | ConvertFrom-Json } else { $null }; $b3RpU = @($b3RpD.updated | Where-Object { $_.method -eq 'ASSIGN' })
$b3Rest = ($b3A1[0].Outcome -eq 'Skipped') -and ($b3A1[0].Detail -match 'Also restore assignments') -and ($b3W1 -eq 0) -and ($b3A2[0].Outcome -eq 'Skipped') -and ($b3W2 -eq 0) -and ($b3A3[0].Outcome -eq 'WhatIf') -and ($b3W3 -eq 0) -and
    ($b3A4[0].Outcome -eq 'Updated') -and ($b3A4[0].Detail -match 'Assignments restored: Group Keep') -and ($b3A4[0].Detail -match 'no longer exists: group Gone') -and ($b3W4.Count -eq 1) -and ($b3W4[0].M -eq 'POST') -and ($b3W4[0].U -eq '/deviceManagement/deviceCompliancePolicies/p1/assign') -and
    (@($b3W4[0].B.assignments).Count -eq 1) -and ($b3W4[0].B.assignments[0].target.groupId -eq 'g-keep') -and ($b3RpU.Count -eq 1) -and ($b3RpU[0].prior.assignments[0].target.groupId -eq 'g-old')
# undo: the earlier list is assigned again
$global:b3Calls.Clear(); $b3Un = @(Undo-AsoCloneApply -Tenant $b3T -RestorePointFile $b3RpF.FullName -WhatIf:$false); $b3W5 = @(& $b3Wr)
$b3Undo = ($b3Un[0].Outcome -eq 'Reverted') -and ($b3W5.Count -eq 1) -and ($b3W5[0].U -eq '/deviceManagement/deviceCompliancePolicies/p1/assign') -and ($b3W5[0].B.assignments[0].target.groupId -eq 'g-old')
# export: a backup holds the list, a golden snapshot never does
function global:Get-AsoCloneResources { param($Tenant, $Type, [switch]$NoSettings) @([pscustomobject]@{ id = 'p1'; displayName = 'Pol 1'; '@odata.type' = '#microsoft.graph.windows10CompliancePolicy'; passwordRequired = $true }) }
$b3B = Export-AsoTenantSnapshot -Tenant $b3T -Types @('IntuneCompliancePolicy') -Mode Backup -Name 'b'; $b3G = Export-AsoTenantSnapshot -Tenant $b3T -Types @('IntuneCompliancePolicy') -Mode Portable -Name 'g'
$b3Exp = (@($b3B.resources).Count -eq 1) -and (@($b3B.resources[0].assignments).Count -eq 1) -and ($b3B.resources[0].assignments[0].groupId -eq 'g-old') -and (@($b3G.resources).Count -eq 1) -and -not ($b3G.resources[0].PSObject.Properties['assignments'] -or ($b3G.resources[0] -is [System.Collections.IDictionary] -and $b3G.resources[0].Contains('assignments')))
foreach ($f in $b3Save.Keys) { if ($b3Save[$f]) { Set-Item "function:global:$f" $b3Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
# golden snapshots: new ones go to <trusted location>\golden; the ones made before stay where they are and stay listed; nothing is moved
$b3Old = Get-AsoBackupBase; $b3Seen = @(Get-AsoLocalSetting 'backupDirsSeen' @())
$b3Doc = { param($n) [ordered]@{ schema = $script:AsoCloneSchema; name = $n; mode = 'Portable'; createdUtc = (Get-Date).ToUniversalTime().ToString('o'); source = @{ tenantId = 'x'; tenantName = 'Src' }; resources = @() } }
Set-AsoLocalSetting 'backupDir' ''; $b3F1 = Save-AsoGoldenSnapshot (& $b3Doc 'B3 before')
$b3Loc1 = Join-Path $DataDir 'b3-loc1'; $b3Loc2 = Join-Path $DataDir 'b3-loc2'; New-Item -ItemType Directory -Path $b3Loc1, $b3Loc2 -Force | Out-Null
Set-AsoLocalSetting 'backupDir' $b3Loc1; Add-AsoBackupBaseSeen $b3Loc1; $b3F2 = Save-AsoGoldenSnapshot (& $b3Doc 'B3 after'); $b3F1b = Save-AsoGoldenSnapshot (& $b3Doc 'B3 before')
$b3Bk = Get-AsoBackupFilesDir $b3T; '{}' | Set-Content -LiteralPath (Join-Path $b3Bk 'backup-20260101-000000.json')
Set-AsoLocalSetting 'backupDir' $b3Loc2; Add-AsoBackupBaseSeen $b3Loc2
if (-not (Get-Command Resolve-AsoSafePath -ErrorAction SilentlyContinue)) { $b3Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'src/Server/Server.ps1'), [ref]$null, [ref]$null); . ([scriptblock]::Create(($b3Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Resolve-AsoSafePath' }, $true)).Extent.Text)) }
$b3Names = @(Get-AsoGoldenSnapshots | ForEach-Object { $_.Name }); $b3BkList = @(Get-AsoBackupFileList $b3T)
$b3Gold = ($b3F1 -eq (Join-Path (Get-AsoSubDir 'golden') 'B3_before.json') -or (Split-Path $b3F1 -Parent) -eq (Get-AsoSubDir 'golden')) -and ((Split-Path $b3F2 -Parent) -eq (Join-Path $b3Loc1 'golden')) -and ($b3F1b -eq $b3F1) -and (Test-Path -LiteralPath $b3F1) -and (Test-Path -LiteralPath $b3F2) -and
    ($b3Names -contains 'B3 before') -and ($b3Names -contains 'B3 after') -and ((Get-AsoGoldenDir) -eq (Join-Path $b3Loc2 'golden')) -and ((Resolve-AsoGoldenPath ([IO.Path]::GetFileName($b3F2))) -eq $b3F2) -and (-not (Resolve-AsoGoldenPath '..\x.json')) -and
    ($b3BkList.Count -eq 1) -and ($b3BkList[0].FullName -like "$b3Loc1*")
Remove-Item -LiteralPath $b3F1, $b3F2 -Force -ErrorAction SilentlyContinue; Set-AsoLocalSetting 'backupDir' $b3Old; Set-AsoLocalSetting 'backupDirsSeen' $b3Seen
$b3Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw; $b3Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw; $b3Cl = Get-Content (Join-Path $root 'src/Clone/Clone.ps1') -Raw
$b3Src = ($b3Api -match 'was taken from another customer') -and ($b3Api -match "Asg = \(\[bool\]\`$Body\.assign -and \`$Kind -ne 'pkg'\)") -and ($b3Js -match "assign: restore && !!W\.assign") -and ($b3Js -match 'Also restore assignments') -and ($b3Cl -match 'Test-AsoTenantAgainstSnapshot -Tenant \$Tenant -Snapshot \$snap -OnProgress \$OnProgress -CompareAssignments') -and (@([regex]::Matches($b3Cl, 'Test-AsoTenantAgainstSnapshot [^\n]*-CompareAssignments')).Count -eq 1)
Write-Host ("1.1.43: assignment helpers={0}; restored only when asked + same tenant, gone group left out, restore point={1}; undo puts the earlier list back={2}; in backups only={3}; golden in the trusted location, earlier files and locations stay listed={4}; wiring={5}" -f $b3Help, $b3Rest, $b3Undo, $b3Exp, $b3Gold, $b3Src)
if (-not ($b3Help -and $b3Rest -and $b3Undo -and $b3Exp -and $b3Gold -and $b3Src)) { Write-Host "  1.1.43 check FAILED: live=$($b3L | ConvertTo-Json -Depth 5 -Compress) | a1=$($b3A1[0].Outcome):$($b3A1[0].Detail) | a2=$($b3A2[0].Outcome):$($b3A2[0].Detail) | a3=$($b3A3[0].Outcome):$($b3A3[0].Detail) | a4=$($b3A4[0].Outcome):$($b3A4[0].Detail) w=$(($b3W4 | ForEach-Object { "$($_.M) $($_.U)" }) -join ',') rp=$($b3RpU.Count) | undo=$($b3Un[0].Outcome):$($b3Un[0].Detail) | exp=$($b3B.resources | ConvertTo-Json -Depth 6 -Compress) err=$($b3B.errors -join ';') | gold f1=$b3F1 f2=$b3F2 f1b=$b3F1b names=$($b3Names -join ',') dir=$(Get-AsoGoldenDir) bk=$($b3BkList.Count)" -ForegroundColor Red; $fail++ }
# ---- 1.1.44: sign-in / consent / Azure fixes (write scopes with a hyphen, expired write sign-in, leftover GDAP sessions, Azure messages), idle shutdown + heartbeat ----
$b4Save = @{}; foreach ($f in 'Invoke-AsoRefreshToken', 'Save-AsoTokenCache', 'Get-AsoToken') { $b4Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$b4H = $script:AsoHttpHandler; $script:AsoHttpHandler = $null; $b4St = Get-AsoAuthState
$b4D = [pscustomobject]@{ TenantId = 'b4000000-0000-0000-0000-000000000001'; DisplayName = 'B4 Direct'; Source = 'Direct'; Via = '' }
$b4G = [pscustomobject]@{ TenantId = 'b4000000-0000-0000-0000-000000000002'; DisplayName = 'B4 Gdap'; Source = 'GDAP'; Via = 'b4000000-0000-0000-0000-0000000000aa'; GdapStatus = 'active' }
# the REAL Get-AsoToken is tested here (earlier sections may have left a stand-in behind)
$b4Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'src/Core/Auth.ps1'), [ref]$null, [ref]$null); Set-Item 'function:global:Get-AsoToken' ([scriptblock]::Create(($b4Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AsoToken' }, $true)).Body.GetScriptBlock().ToString()))
function global:Save-AsoTokenCache { }
$global:b4Used = New-Object System.Collections.Generic.List[string]
function global:Invoke-AsoRefreshToken { param($Session, $Client, $Authority, $Scope) $global:b4Used.Add([string]$Session.RefreshToken)
    if ([string]$Session.RefreshToken -like 'bad*') { $er = [System.Management.Automation.ErrorRecord]::new([Exception]::new('400'), 'x', 'NotSpecified', $null); $er.ErrorDetails = [System.Management.Automation.ErrorDetails]::new('{"error":"invalid_grant","error_description":"AADSTS70043: The refresh token has expired"}'); throw $er }
    [pscustomobject]@{ access_token = "at-$($Session.RefreshToken)"; refresh_token = $Session.RefreshToken; expires_in = 3600 } }
# an expired WRITE sign-in is dropped (so "Enable changes" is offered again), and "not signed in" is not remembered as a failed token read
$b4St.Sessions["GraphWrite|$($b4D.TenantId)"] = @{ RefreshToken = 'bad-w'; ClientId = 'c'; Account = 'a'; HomeTenantId = $b4D.TenantId }
$b4E1 = ''; try { [void](Get-AsoToken -Tenant $b4D -Resource graphwrite) } catch { $b4E1 = [string]$_.Exception.Message }
$script:AsoTokFail = @{}; $b4Gr = Get-AsoGrantedScopes -Tenant $b4D -Resource graphwrite
$b4Write = ($b4E1 -match '^NotSignedIn:.*Enable changes') -and -not $b4St.Sessions.ContainsKey("GraphWrite|$($b4D.TenantId)") -and -not (Test-AsoSignedIn $b4D -Client GraphWrite) -and ($null -eq $b4Gr) -and ($script:AsoTokFail.Count -eq 0)
# GDAP customer: its own refused Azure session no longer shadows the partner Azure sign-in; a Direct customer's own sign-in is never replaced
$b4St.Sessions["Arm|$($b4G.TenantId)"] = @{ RefreshToken = 'bad-own'; ClientId = 'c'; Account = 'a'; HomeTenantId = $b4G.TenantId }
$b4St.Sessions["Arm|$($b4G.Via)"] = @{ RefreshToken = 'good-partner'; ClientId = 'c'; Account = 'p'; HomeTenantId = $b4G.Via }
$b4T1 = ''; try { $b4T1 = Get-AsoToken -Tenant $b4G -Resource arm } catch { $b4T1 = "ERR $($_.Exception.Message)" }
$b4D2 = [pscustomobject]@{ TenantId = 'b4000000-0000-0000-0000-000000000003'; DisplayName = 'B4 Direct+Via'; Source = 'Direct'; Via = $b4G.Via }
$b4St.Sessions["Graph|$($b4D2.TenantId)"] = @{ RefreshToken = 'bad-direct'; ClientId = 'c'; Account = 'admin@cust'; HomeTenantId = $b4D2.TenantId }
$b4St.Sessions["Graph|$($b4G.Via)"] = @{ RefreshToken = 'good-partner-g'; ClientId = 'c'; Account = 'p'; HomeTenantId = $b4G.Via }
$b4E2 = ''; try { [void](Get-AsoToken -Tenant $b4D2 -Resource graph) } catch { $b4E2 = [string]$_.Exception.Message }
$b4Via = ($b4T1 -eq 'at-good-partner') -and -not $b4St.Sessions.ContainsKey("Arm|$($b4G.TenantId)") -and ($b4E2 -match '^NeedsReauth') -and $b4St.Sessions.ContainsKey("Graph|$($b4D2.TenantId)")
# the customer tenant refusing the partner sign-in is not reported as a missing Azure role
$b4St.Sessions["Arm|$($b4G.Via)"].RefreshToken = 'bad-partner'; $b4St.Tokens.Clear(); $b4E3 = ''; try { [void](Get-AsoToken -Tenant $b4G -Resource arm) } catch { $b4E3 = [string]$_.Exception.Message }
$b4O1 = Get-AsoAzureOutcome -Text $b4E3 -Gdap; $b4O2 = Get-AsoAzureOutcome -Count 0; $b4O3 = Get-AsoAzureOutcome -Text 'AuthorizationFailed 403'
$b4Az = ($b4E3 -match '^AzureSignInRefused') -and ($b4O1.Status -eq 'NoAccess') -and ($b4O1.Message -match 'refused the partner sign-in') -and ($b4O1.Message -notmatch 'needs at least Reader') -and ($b4O2.Message -match 'gives no access to subscriptions') -and ($b4O3.Message -match 'Reader')
foreach ($k in @($b4St.Sessions.Keys | Where-Object { $_ -like '*|b4000000-*' })) { $b4St.Sessions.Remove($k) }; foreach ($k in @($b4St.NeedsReauth.Keys | Where-Object { $_ -like '*|b4000000-*' })) { $b4St.NeedsReauth.Remove($k) }; $b4St.Tokens.Clear(); (Get-AsoBlocked).Clear(); $script:AsoTokFail = @{}
$script:AsoHttpHandler = $b4H
foreach ($f in $b4Save.Keys) { if ($b4Save[$f]) { Set-Item "function:global:$f" $b4Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
$b4Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw; $b4Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw; $b4Srv = Get-Content (Join-Path $root 'src/Server/Server.ps1') -Raw; $b4Au = Get-Content (Join-Path $root 'src/Core/Auth.ps1') -Raw; $b4Css = Get-Content (Join-Path $root 'src/Web/app.css') -Raw
$b4Sc = @(Get-AsoWriteScopesFor @('AgentLifecycle') | Where-Object { $_ -match '^[A-Za-z0-9\.\-]+$' })
$b4Src = ($b4Sc.Count -ge 1) -and (@([regex]::Matches($b4Api, [regex]::Escape("-match '^[A-Za-z0-9\.]+`$'"))).Count -eq 0) -and ($b4Api -match "notlike '\*ReadWrite\*' \}\); if \(-not \`$sc\.Count\)") -and ($b4Api -match 'are not valid - nothing was asked for') -and
    ($b4Au -match "if \(\`$Account -and -not \`$keepDirect\)") -and ($b4Au -match 'relFail = \$true') -and ($b4Js -match "j\.state === 'failed' && Date\.parse\(j\.finished") -and ($b4Api -match 'GdapCheckedUtc \} \| ForEach-Object')
$b4Idle = ($b4Srv -match 'function Get-AsoIdleMinutes') -and ($b4Srv -match 'The computer was asleep') -and ($b4Srv -notmatch 'TotalMinutes -gt 30 -and') -and ($b4Api -match "'GET ping' \{ return @\{ ok = \`$true \} \}") -and ($b4Js -match "fetch\('/api/ping'") -and ($b4Js -match 'ALSecuro is no longer running on this computer') -and ((Get-AsoConfig).server.idleShutdownMinutes -eq 480) -and ($b4Css -match '\.toolbar:has\(>\.btn:not\(\.sm\)\)>\.btn\.sm')
Write-Host ("1.1.44: expired write sign-in dropped + no stale 'cannot tell'={0}; GDAP leftover session falls back to the partner, Direct stays={1}; Azure messages (tenant refusal vs no role)={2}; scope names, extend, write result, GDAP wiring={3}; idle shutdown, heartbeat, button row={4}" -f $b4Write, $b4Via, $b4Az, $b4Src, $b4Idle)
if (-not ($b4Write -and $b4Via -and $b4Az -and $b4Src -and $b4Idle)) { Write-Host "  1.1.44 check FAILED: e1=$b4E1 gr=$($b4Gr -join ',') fail=$($script:AsoTokFail.Count) | t1=$b4T1 e2=$b4E2 used=$($global:b4Used -join ',') | e3=$b4E3 o1=$($b4O1.Status):$($b4O1.Message) o2=$($b4O2.Message) | sc=$($b4Sc -join ',')" -ForegroundColor Red; $fail++ }
# ---- 1.1.45: GDAP end date + auto-extend, the signed-in user's real roles, Azure sign-in renewal for long runs, Purview module fallback rules ----
$c5Past = [datetime]::UtcNow.AddDays(-3).ToString('o'); $c5Fut = [datetime]::UtcNow.AddDays(90).ToString('o'); $c5Now = [datetime]::UtcNow
$c5No = [pscustomobject]@{ TenantId = 'c5000000-0000-0000-0000-000000000001'; GdapStatus = 'active'; GdapEnds = $c5Past; GdapAutoExtend = 'no' }
$c5Yes = [pscustomobject]@{ TenantId = 'c5000000-0000-0000-0000-000000000002'; GdapStatus = 'active'; GdapEnds = $c5Past; GdapAutoExtend = 'yes' }
$c5Old = [pscustomobject]@{ TenantId = 'c5000000-0000-0000-0000-000000000003'; GdapStatus = 'active'; GdapEnds = $c5Past }
$c5Live = [pscustomobject]@{ TenantId = 'c5000000-0000-0000-0000-000000000004'; GdapStatus = 'active'; GdapEnds = $c5Fut; GdapAutoExtend = 'no' }
$c5End = (-not (Test-AsoGdapUsable $c5No)) -and (Test-AsoGdapUsable $c5Yes) -and (Test-AsoGdapUsable $c5Old) -and (Test-AsoGdapUsable $c5Live) -and (Test-AsoGdapStale $c5No) -and (Test-AsoGdapStale $c5Yes) -and (Test-AsoGdapStale $c5Old) -and (-not (Test-AsoGdapStale $c5Live)) -and
    ((Get-AsoGdapText $c5No) -match 'ended on \d{4}-\d\d-\d\d \(it does not extend itself\)') -and ((Get-AsoGdapText $c5Yes) -eq '') -and ((Get-AsoGdapText $c5Live) -eq '') -and (-not (Test-AsoGdapStale ([pscustomobject]@{ GdapStatus = 'expired'; GdapEnds = $c5Past }))) -and (Test-AsoGdapUsable ([pscustomobject]@{ GdapStatus = '' }))
# roles: Security Reader + Global Reader on the relationship; the user's groups only give Security Reader
$c5Sr = '5d723b24-28b1-4a04-9d3d-f4a8a7f0ca0a'; $c5Gr = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'
$c5H = $script:AsoHttpHandler; $global:c5Mode = 'ok'
$script:AsoHttpHandler = {
    param($m, $u, $b)
    if ($u -like '*me/transitiveMemberOf*') { if ($global:c5Mode -eq 'nogroups') { throw 'HTTP 403 Forbidden' }; return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'GRP-A' }) } }
    if ($u -like '*delegatedAdminRelationships/c5rel/accessAssignments*') { if ($global:c5Mode -eq 'noassign') { throw 'HTTP 500' }; return [pscustomobject]@{ value = @(
                [pscustomobject]@{ status = 'active'; accessContainer = [pscustomobject]@{ accessContainerId = 'grp-a' }; accessDetails = [pscustomobject]@{ unifiedRoles = @([pscustomobject]@{ roleDefinitionId = '5d723b24-28b1-4a04-9d3d-f4a8a7f0ca0a' }) } },
                [pscustomobject]@{ status = 'active'; accessContainer = [pscustomobject]@{ accessContainerId = 'grp-b' }; accessDetails = [pscustomobject]@{ unifiedRoles = @([pscustomobject]@{ roleDefinitionId = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451' }) } },
                [pscustomobject]@{ status = 'deleted'; accessContainer = [pscustomobject]@{ accessContainerId = 'grp-a' }; accessDetails = [pscustomobject]@{ unifiedRoles = @([pscustomobject]@{ roleDefinitionId = '62e90394-69f5-4237-9190-012177145e10' }) } }) } }
    throw "unexpected call $u"
}
$c5Grp = Get-AsoGdapUserGroups @{ Authorization = 'Bearer x' }
$c5R1 = Get-AsoGdapRelationshipRoles -Headers @{ Authorization = 'Bearer x' } -RelationshipId 'c5rel' -Groups $c5Grp
$c5R2 = Get-AsoGdapRelationshipRoles -Headers @{ Authorization = 'Bearer x' } -RelationshipId 'c5rel' -Groups $null
$global:c5Mode = 'nogroups'; $c5GrpNo = Get-AsoGdapUserGroups @{ Authorization = 'Bearer x' }
$global:c5Mode = 'noassign'; $c5R3 = Get-AsoGdapRelationshipRoles -Headers @{ Authorization = 'Bearer x' } -RelationshipId 'c5rel' -Groups $c5Grp
$script:AsoHttpHandler = $c5H
$c5Helpers = ($c5Grp -and $c5Grp.Contains('grp-a')) -and (@($c5R1.Ids).Count -eq 1 -and $c5R1.Ids[0] -eq $c5Sr -and -not $c5R1.Error) -and (@($c5R2.Ids).Count -eq 2) -and ($null -eq $c5GrpNo) -and ([string]$c5R3.Error -match 'could not be read')
# which knowledge wins in Get-AsoGdapRoleInfo
$c5T = { param($h) [pscustomobject]$h }
$c5I1 = Get-AsoGdapRoleInfo (& $c5T @{ GdapStatus = 'active'; GdapEnds = $c5Fut; GdapRoles = @($c5Sr, $c5Gr); GdapCheckedUtc = $c5Now.ToString('o'); GdapUserRoleIds = @($c5Sr); GdapUserRolesUtc = $c5Now.ToString('o') })                       # refresh knows the user's roles
$c5I2 = Get-AsoGdapRoleInfo (& $c5T @{ GdapStatus = 'active'; GdapEnds = $c5Fut; GdapRoles = @($c5Sr, $c5Gr); GdapCheckedUtc = $c5Now.ToString('o'); GdapUserRoleIds = @($c5Sr); GdapUserRolesUtc = $c5Now.AddDays(-2).ToString('o') })           # per-user data older than the relationship data: not used
$c5I3 = Get-AsoGdapRoleInfo (& $c5T @{ GdapStatus = 'active'; GdapEnds = $c5Fut; GdapRoles = @($c5Sr, $c5Gr); GdapCheckedUtc = $c5Now.ToString('o'); GdapAccess = [pscustomobject]@{ membershipChecked = $true; roleIds = @($c5Sr) }; GdapAccessCheckedUtc = $c5Now.AddDays(-5).ToString('o') })   # stale manual check: not used
$c5I4 = Get-AsoGdapRoleInfo (& $c5T @{ GdapStatus = 'active'; GdapEnds = $c5Fut; GdapRoles = @($c5Sr, $c5Gr); GdapCheckedUtc = $c5Now.AddHours(-1).ToString('o'); GdapAccess = [pscustomobject]@{ membershipChecked = $true; roleIds = @($c5Sr) }; GdapAccessCheckedUtc = $c5Now.ToString('o') })   # newer manual check: used
$c5I5 = Get-AsoGdapRoleInfo (& $c5T @{ GdapStatus = 'active'; GdapEnds = $c5Fut; GdapRoles = @($c5Sr, $c5Gr); GdapCheckedUtc = $c5Now.ToString('o'); GdapUserRoleIds = @(); GdapUserRolesUtc = $c5Now.ToString('o') })                            # the user is in none of the groups: no role at all
$c5I6 = Get-AsoGdapRoleInfo (& $c5T @{ GdapStatus = 'active'; GdapEnds = $c5Fut; GdapRoles = @($c5Sr, $c5Gr) })                                                                                                                                   # data of an older version
$c5Roles = (@($c5I1.Granted).Count -eq 1) -and (@($c5I2.Granted).Count -eq 2) -and (@($c5I3.Granted).Count -eq 2) -and (@($c5I4.Granted).Count -eq 1) -and (@($c5I5.Granted).Count -eq 0 -and @($c5I5.Missing).Count -ge 1) -and (@($c5I6.Granted).Count -eq 2)
# Azure sign-in renewal: file written by ALSecuro, read by the toolkit; nothing without the environment variable; odd file names are never touched
$c5Save = @{}; foreach ($f in 'Get-AsoAzureTokens', 'Get-AsoCustomer', 'Write-AsoLog') { $c5Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$global:c5Tok = 0; $global:c5Fail = $false
function global:Get-AsoAzureTokens { param($Tenant, [switch]$Write) if ($global:c5Fail) { throw 'NotSignedIn: the write sign-in has ended' }; $global:c5Tok++; @{ arm = "ARMSECRET$($global:c5Tok)$(if ($Write) { 'W' })"; graph = "GRAPHSECRET$($global:c5Tok)" } }
function global:Get-AsoCustomer { param($Id) [pscustomobject]@{ TenantId = [string]$Id; DisplayName = 'C5'; Source = 'Direct'; Via = '' } }
$global:c5Log = New-Object System.Collections.Generic.List[string]; function global:Write-AsoLog { param($Message, $Level) $global:c5Log.Add([string]$Message) }
$c5Tid = 'c5000000-0000-0000-0000-0000000000a1'; $c5TokDir = Get-AsoSubDir 'tokens'
$c5Snip = New-AsoAzAuthSnippet -Tenant ([pscustomobject]@{ TenantId = $c5Tid; DisplayName = 'C5'; Source = 'Direct' })
$c5Rf = @(Get-ChildItem $c5TokDir -Filter "azrenew-$c5Tid-r-*.tok"); $c5RfW = Join-Path $c5TokDir "azrenew-$c5Tid-w-$([guid]::NewGuid().ToString('N')).tok"; Set-Content -LiteralPath $c5RfW -Value '{}'
$c5Bad = Join-Path $c5TokDir 'azrenew-notatenant-r-1.tok'; Set-Content -LiteralPath $c5Bad -Value 'keep'
$c5RaAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'vendor/azure/lib/RestAuth.ps1'), [ref]$null, [ref]$null)
Set-Item 'function:global:Get-AzSecRenewedToken' ([scriptblock]::Create(($c5RaAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AzSecRenewedToken' }, $true)).Body.GetScriptBlock().ToString()))
$c5EnvOld = $env:ALSECURO_TOKEN_RENEW_FILE; $env:ALSECURO_TOKEN_RENEW_FILE = ''
$c5None = Get-AzSecRenewedToken -Resource Arm
$c5First = ''; $c5After = ''; $c5AfterG = ''; $c5WTok = ''
if ($c5Rf.Count -eq 1) {
    $env:ALSECURO_TOKEN_RENEW_FILE = $c5Rf[0].FullName; $c5First = Get-AzSecRenewedToken -Resource Arm
    $c5Upd = @(Update-AsoAzRenewFiles @($c5Rf[0].FullName, $c5RfW, $c5Bad, (Join-Path $c5TokDir 'azrenew-missing.tok')))
    $c5After = Get-AzSecRenewedToken -Resource Arm; $c5AfterG = Get-AzSecRenewedToken -Resource Graph
    $env:ALSECURO_TOKEN_RENEW_FILE = $c5RfW; $c5WTok = Get-AzSecRenewedToken -Resource Arm
    $global:c5Fail = $true
    $c5Upd2 = @(Update-AsoAzRenewFiles @($c5Rf[0].FullName)); $env:ALSECURO_TOKEN_RENEW_FILE = $c5Rf[0].FullName; $c5Kept = Get-AzSecRenewedToken -Resource Arm
}
$env:ALSECURO_TOKEN_RENEW_FILE = Join-Path $c5TokDir 'no-such-file.tok'; $c5Gone = Get-AzSecRenewedToken -Resource Arm
$env:ALSECURO_TOKEN_RENEW_FILE = $c5EnvOld
$c5LogAll = $global:c5Log -join "`n"
foreach ($f in $c5Save.Keys) { if ($c5Save[$f]) { Set-Item "function:global:$f" $c5Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
$c5BadKept = (Get-Content -LiteralPath $c5Bad -Raw).Trim() -eq 'keep'
Get-ChildItem $c5TokDir -Filter 'azrenew-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue; Get-ChildItem $c5TokDir -Filter 'azrun-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
$c5Ra = Get-Content (Join-Path $root 'vendor/azure/lib/RestAuth.ps1') -Raw; $c5Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw; $c5Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$c5Az = ($c5Snip -match 'ALSECURO_TOKEN_RENEW_FILE = ''[^'']*azrenew-') -and ($c5Snip -notmatch 'ARMSECRET') -and ($c5None -eq '') -and ($c5Gone -eq '') -and ($c5First -eq 'ARMSECRET1') -and ($c5After -eq 'ARMSECRET2') -and ($c5AfterG -eq 'GRAPHSECRET2') -and ($c5WTok -eq 'ARMSECRET3W') -and
    (@($c5Upd).Count -eq 2) -and $c5BadKept -and (@($c5Upd2).Count -eq 0) -and ($c5Kept -eq 'ARMSECRET2') -and ($c5LogAll -match 'could not be renewed during the run') -and ($c5LogAll -notmatch 'ARMSECRET|GRAPHSECRET') -and
    ($c5Ra -match "Method -eq 'AccessToken' -and -not \`$env:ALSECURO_TOKEN_RENEW_FILE\)") -and ($c5Ra -match '\$renewed = Get-AzSecRenewedToken -Resource \$Resource') -and (Test-Path (Join-Path $root 'vendor/azure/ALSECURO-PATCHES.md')) -and
    ($c5Api -match "Filter 'azrenew-\*\.tok'") -and ($c5Api -match "Name 'Azure run sign-in renewal'") -and ($c5Api -match 'AddMinutes\(-25\)')
# Purview: the module fallback only when the admin API answered nothing, nothing was written and it is not a refusal
$c5Cc = { param($ok, $fail, $wr, $last) $script:AsoCcOk = $ok; $script:AsoCcFail = $fail; $script:AsoCcWrites = $wr; $script:AsoCcLastFail = $last; Test-AsoCcRouteBroken }
$c5Pv = (& $c5Cc 0 2 0 'HTTP 404 Not Found') -and (-not (& $c5Cc 0 2 0 'HTTP 403 Forbidden')) -and (-not (& $c5Cc 0 1 0 'HTTP 401 Unauthorized')) -and (-not (& $c5Cc 0 1 0 'HTTP 400 The role assignment needed is missing')) -and (-not (& $c5Cc 3 1 0 'HTTP 404 Not Found')) -and
    (-not (& $c5Cc 1 1 1 'HTTP 500 Server error')) -and (-not (& $c5Cc 0 0 0 '')) -and (-not (& $c5Cc 0 1 0 'HTTP 400 AADSTS50076 MFA needed'))
$c5ConG = Get-AsoPurviewSessionConnect ([pscustomobject]@{ TenantId = $c5Tid; Via = 'c5000000-0000-0000-0000-0000000000ff' }) 'admin@partner.example' 'x.json'
$c5ConD = Get-AsoPurviewSessionConnect ([pscustomobject]@{ TenantId = $c5Tid; Via = '' }) 'admin@customer.example' 'x.json'
$c5Pv = $c5Pv -and ($c5ConG -notmatch 'UserPrincipalName') -and ($c5ConG -match 'never with an interactive sign-in') -and ($c5ConD -match 'UserPrincipalName') -and ($c5Api -match 'function Complete-AsoPurviewRestJob') -and ($c5Api -match 'Install-Module ExchangeOnlineManagement -Scope CurrentUser') -and ($c5Api -match 'Send-AsoPurviewJob \$cmd -ForceModule')
$c5Txt = ($c5Js -match 'GDAP end date passed') -and ($c5Api -match 'ALSecuro registers no app of its own in customer tenants') -and ($c5Api -match "Test-AsoGdapStale")
Write-Host ("1.1.45: GDAP end date / auto-extend / stale={0}; group + assignment helpers={1}; which role knowledge wins={2}; Azure sign-in renewal file (written, read, kept on failure, no token in logs)={3}; Purview fallback rules + no interactive sign-in for GDAP={4}; texts={5}" -f $c5End, $c5Helpers, $c5Roles, $c5Az, $c5Pv, $c5Txt)
if (-not ($c5End -and $c5Helpers -and $c5Roles -and $c5Az -and $c5Pv -and $c5Txt)) { Write-Host "  1.1.45 check FAILED: txt=[$(Get-AsoGdapText $c5No)] r1=$($c5R1.Ids -join ',') r2=$(@($c5R2.Ids).Count) r3=$($c5R3.Error) | i=$(@($c5I1.Granted).Count),$(@($c5I2.Granted).Count),$(@($c5I3.Granted).Count),$(@($c5I4.Granted).Count),$(@($c5I5.Granted).Count),$(@($c5I6.Granted).Count) | rf=$($c5Rf.Count) none=[$c5None] gone=[$c5Gone] first=$c5First after=$c5After g=$c5AfterG w=$c5WTok upd=$(@($c5Upd).Count) upd2=$(@($c5Upd2).Count) kept=$c5Kept bad=$c5BadKept log=$($c5LogAll -match 'could not be renewed')" -ForegroundColor Red; $fail++ }
# ---- 1.1.46: ALSecuro apps for GDAP customers (opt-in switch), write app only on an explicit action, safe re-approval, permission ladder, write sign-in gate ----
$c6Keys = 'assessmentAppId', 'enforceAppId', 'appsVersion', 'appsScopeSig', 'appsMdeScopeA', 'appsMdeScopeE', 'gdapOwnApps'; $c6Set = @{}; foreach ($k in $c6Keys) { $c6Set[$k] = Get-AsoLocalSetting $k $null }
$c6Save = @{}; foreach ($f in 'Get-AsoPartnerCenterToken', 'Save-AsoAppConfig', 'Save-AsoTokenCache', 'Clear-AsoTokenCache') { $c6Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Get-AsoPartnerCenterToken { param($PartnerTenantId, [switch]$Interactive) 'pc-token' }
function global:Save-AsoAppConfig { }
function global:Save-AsoTokenCache { }
function global:Clear-AsoTokenCache { }
Remove-Item -LiteralPath (Join-Path (Get-AsoDataDir) 'app.override.json') -Force -ErrorAction SilentlyContinue   # own apps for ALL customers off (the shipped default)
$c6P = 'c6000000-0000-4000-8000-0000000000aa'; $c6X = 'c6000000-0000-4000-8000-000000000001'; $c6Y = 'c6000000-0000-4000-8000-000000000002'; $c6Z = 'c6000000-0000-4000-8000-000000000003'; $c6W = 'c6000000-0000-4000-8000-000000000004'; $c6D = 'c6000000-0000-4000-8000-000000000005'; $c6Gone = 'c6000000-0000-4000-8000-000000000006'
$c6Fut = [datetime]::UtcNow.AddDays(100).ToString('o')
foreach ($x in @(@($c6X, 'C6 X'), @($c6Y, 'C6 Y'), @($c6Z, 'C6 Z'), @($c6W, 'C6 W'))) { [void](Set-AsoCustomer -TenantId $x[0] -DisplayName $x[1] -Source GDAP -Via $c6P -GdapStatus 'active' -GdapEnds $c6Fut) }
[void](Set-AsoCustomer -TenantId $c6Gone -DisplayName 'C6 Ended' -Source GDAP -Via $c6P -GdapStatus 'terminated'); [void](Set-AsoCustomer -TenantId $c6D -DisplayName 'C6 Direct' -Source Direct)
Set-AsoLocalSetting 'assessmentAppId' 'c6-read-app'; Set-AsoLocalSetting 'enforceAppId' 'c6-write-app'; Set-AsoLocalSetting 'appsVersion' $script:AsoAppsVersion; Set-AsoLocalSetting 'appsScopeSig' (Get-AsoAppScopeSignature); Set-AsoLocalSetting 'appsMdeScopeA' 'Ti.Read'; Set-AsoLocalSetting 'appsMdeScopeE' 'Ti.ReadWrite'
$c6Cmd = '14d82eec-204b-4c2f-b7e8-296a70dab67e'; $c6Az = '1950a258-227b-4e31-a9cf-717495945fc2'
# switch off (default): nothing uses the apps
Set-AsoLocalSetting 'gdapOwnApps' $false
$c6Off = ((Get-AsoGdapAppId) -eq '') -and (-not (Test-AsoGdapAppReady)) -and (-not (Test-AsoGdapWriteApp)) -and ((Get-AsoWriteClientFor $c6X 'GraphWrite') -eq $c6Cmd) -and ((Get-AsoWriteClientFor $c6X 'ArmWrite') -eq $c6Az) -and ((Get-AsoClientId 'Graph') -eq $c6Cmd) -and (-not (Get-AsoGdapAppsView).enabled)
# switch on: GDAP customers only; direct customers keep the Microsoft clients
$c6R1 = Invoke-AsoApi -Method 'POST' -Path 'gdap/ownapps' -Body ([pscustomobject]@{ enabled = $true }) -Query @{}
$c6R2 = Invoke-AsoApi -Method 'POST' -Path 'gdap/ownapps' -Body ([pscustomobject]@{ enabled = $true; confirmed = $true }) -Query @{}
$c6V = Get-AsoGdapAppsView
$c6On = ($c6R1.needsConfirm -eq $true) -and ($c6R2.ok -eq $true) -and ($c6R2.message -match 'Partner sign-in again') -and $c6V.enabled -and $c6V.registered -and $c6V.ready -and $c6V.writeReady -and (-not $c6V.partnerUsesApp) -and
    ((Get-AsoGdapAppId) -eq 'c6-read-app') -and (Test-AsoGdapAppReady) -and ((Get-AsoAppId 'Assessment') -eq '') -and ((Get-AsoClientId 'Graph') -eq $c6Cmd) -and ((Get-AsoClientId 'GraphWrite') -eq $c6Cmd) -and
    ((Get-AsoWriteClientFor $c6X 'GraphWrite') -eq 'c6-write-app') -and ((Get-AsoWriteClientFor $c6X 'ArmWrite') -eq 'c6-write-app') -and ((Get-AsoWriteClientFor $c6D 'GraphWrite') -eq $c6Cmd) -and ((Get-AsoWriteClientFor $c6D 'ArmWrite') -eq $c6Az) -and ((Get-AsoWriteClientFor 'c6000000-0000-4000-8000-0000000000ff' 'GraphWrite') -eq $c6Cmd)
# the ladder
$c6L = @(Get-AsoGdapConsentLadder @(Get-AsoGdapConsentGrants -Key Assessment)); $c6L2 = @(Get-AsoGdapConsentLadder @(@(Get-AsoGdapConsentGrants -Key Assessment) | Where-Object { $_.enterpriseApplicationId -ne $script:AsoMdeAppId }))
$c6Lad = ($c6L.Count -eq 4) -and (@($c6L[0].Left).Count -eq 0) -and ((@($c6L[1].Left) -join ',') -eq 'Defender for Endpoint') -and (@($c6L[2].Grants).Count -eq 2) -and (@($c6L[3].Grants).Count -eq 1) -and ($c6L[3].Grants[0].enterpriseApplicationId -eq $script:AsoGraphAppId) -and ((@($c6L[3].Left) -join ',') -match 'Azure') -and ($c6L2.Count -eq 3)
# Partner Center stand-in: Y and W already hold an approval; Z refuses any list with Defender for Endpoint (HTTP 400)
$c6H = $script:AsoHttpHandler; $global:c6Posts = New-Object System.Collections.Generic.List[object]; $global:c6Dels = New-Object System.Collections.Generic.List[string]; $global:c6Has = @{ $c6Y = $true; $c6W = $true }; $global:c6Ids = @{ Y = $c6Y; Z = $c6Z; W = $c6W }; $global:c6Mde = $script:AsoMdeAppId
$script:AsoHttpHandler = {
    param($m, $u, $b)
    if ($u -notmatch 'api\.partnercenter\.microsoft\.com/v1/customers/([0-9a-f\-]{36})/applicationconsents') { throw "unexpected $m $u" }
    $t = $Matches[1]
    if ($m -eq 'DELETE') { $global:c6Dels.Add($u); if ($t -ne $global:c6Ids.W) { $global:c6Has[$t] = $false }; return $null }   # W: Microsoft keeps reporting the old approval
    $global:c6Posts.Add([pscustomobject]@{ t = $t; app = [string]$b.applicationId; n = @($b.applicationGrants).Count })
    if ($global:c6Has[$t]) { $e = New-Object System.Exception('HTTP 409 Permission entry already exists'); $e.Data['StatusCode'] = 409; throw $e }
    if ($t -eq $global:c6Ids.Z -and @($b.applicationGrants | Where-Object { $_.enterpriseApplicationId -eq $global:c6Mde }).Count) { $e = New-Object System.Exception('HTTP 400 The resource service principal was not found'); $e.Data['StatusCode'] = 400; throw $e }
    [pscustomobject]@{ applicationId = [string]$b.applicationId }
}
$c6St = Get-AsoAuthState; $c6SessOld = $c6St.Sessions["Graph|$c6P"]; $c6St.Sessions["Graph|$c6P"] = @{ RefreshToken = 'c6-rt'; ClientId = 'c6-read-app'; Account = 'p@partner.example'; HomeTenantId = $c6P }
$c6St.Sessions["Graph|$c6D"] = @{ RefreshToken = 'c6-direct'; ClientId = $c6Cmd; Account = 'a@direct.example'; HomeTenantId = $c6D }
Set-AsoGdapConsentResults @{ $c6W = [pscustomobject]@{ state = 'approved'; why = ''; utc = 'x'; sig = 'c6-read-app|old-list'; app = 'Assessment' } }
$c6Mine = @($c6X, $c6Y, $c6Z, $c6W | ForEach-Object { Get-AsoCustomer $_ })
$c6G1 = Grant-AsoGdapAppConsent -PartnerTenantId $c6P -Tenants $c6Mine; $c6M = Get-AsoGdapConsentMap
$c6Run1 = ($c6G1.Approved -eq 2) -and ($c6G1.Already -eq 1) -and ($c6G1.Failed -eq 1) -and (@($global:c6Posts | Where-Object { $_.app -ne 'c6-read-app' }).Count -eq 0) -and
    ($c6M[$c6X].state -eq 'approved' -and @($c6M[$c6X].left).Count -eq 0) -and ($c6M[$c6Y].state -eq 'exists' -and $c6M[$c6Y].unverified -eq $true -and $c6M[$c6Y].why -match 'not verified') -and
    ($c6M[$c6Z].state -eq 'approved' -and (@($c6M[$c6Z].left) -join ',') -eq 'Defender for Endpoint' -and @($global:c6Posts | Where-Object { $_.t -eq $c6Z }).Count -eq 2) -and
    ($c6M[$c6W].state -eq 'failed' -and $c6M[$c6W].why -match 'still reports the old approval') -and ($global:c6Dels.Count -eq 1 -and $global:c6Dels[0] -like "*$c6W*") -and (-not $c6M.ContainsKey("$c6X|enforce"))
# the automatic run leaves the unverified and the partly approved ones alone
$global:c6Posts.Clear(); $global:c6Dels.Clear(); $c6G2 = Grant-AsoGdapAppConsent -PartnerTenantId $c6P -Tenants @($c6X, $c6Y, $c6Z | ForEach-Object { Get-AsoCustomer $_ })
$c6Run2 = ($c6G2.Skipped -eq 3) -and ($global:c6Posts.Count -eq 0) -and ($global:c6Dels.Count -eq 0)
# explicit action on Y: now it is re-approved with the current list (one DELETE, one POST)
$c6G3 = Grant-AsoGdapAppConsent -PartnerTenantId $c6P -Tenants @(Get-AsoCustomer $c6Y) -Force; $c6M = Get-AsoGdapConsentMap
$c6Run3 = ($c6G3.Reapproved -eq 1) -and ($global:c6Dels.Count -eq 1) -and ($c6M[$c6Y].state -eq 'approved') -and (-not $c6M[$c6Y].unverified)
# the write app: only with the explicit action, only in the chosen customer
$global:c6Posts.Clear(); $c6W0 = Test-AsoGdapWriteApproved (Get-AsoCustomer $c6X)
$c6G4 = Grant-AsoGdapAppConsent -PartnerTenantId $c6P -Tenants @(Get-AsoCustomer $c6X) -Force -WriteOnly; $c6M = Get-AsoGdapConsentMap
$c6Run4 = (-not $c6W0) -and ($c6G4.Approved -eq 1) -and ($global:c6Posts.Count -eq 1) -and ($global:c6Posts[0].app -eq 'c6-write-app') -and ($global:c6Posts[0].t -eq $c6X) -and ($c6M["$c6X|enforce"].state -eq 'approved') -and (Test-AsoGdapWriteApproved (Get-AsoCustomer $c6X)) -and (-not (Test-AsoGdapWriteApproved (Get-AsoCustomer $c6Y))) -and ($c6M[$c6X].state -eq 'approved')
# write sign-in gate (nothing is started: every answer is a refusal or the confirmation question)
$c6A1 = Invoke-AsoApi -Method 'POST' -Path 'writesignin' -Body ([pscustomobject]@{ tenantIds = @($c6Y) }) -Query @{}
$c6A2 = Invoke-AsoApi -Method 'POST' -Path 'writesignin' -Body ([pscustomobject]@{ tenantIds = @($c6Gone) }) -Query @{}
$c6A3 = Invoke-AsoApi -Method 'POST' -Path 'writesignin' -Body ([pscustomobject]@{ tenantIds = @($c6X) }) -Query @{}
$c6A4 = Invoke-AsoApi -Method 'POST' -Path 'writesignin' -Body ([pscustomobject]@{ tenantIds = @($c6D) }) -Query @{}
$c6A5 = Invoke-AsoApi -Method 'POST' -Path 'gdap/consentwrite' -Body ([pscustomobject]@{ tenantIds = @() }) -Query @{}
$c6A6 = Invoke-AsoApi -Method 'POST' -Path 'gdap/consentwrite' -Body ([pscustomobject]@{ tenantIds = @($c6Y) }) -Query @{}
$c6Gate = ($c6A1.ok -eq $false -and $c6A1.error -match 'write app is not approved in C6 Y') -and ($c6A2.ok -eq $false -and $c6A2.error -match 'not active for C6 Ended') -and ($c6A3.needsConfirm -eq $true -and $c6A3.message -match 'ALSecuro write app') -and
    ($c6A4.needsConfirm -eq $true -and $c6A4.message -match 'same Microsoft client') -and ($c6A5.ok -eq $false -and $c6A5.error -match 'Select the GDAP customers') -and ($c6A6.needsConfirm -eq $true -and $c6A6.message -match 'WRITE app in 1 selected')
# hand-entered IDs: usable for GDAP (permission signature stored), direct sign-ins stay, the partner sign-in has to be made again
Set-AsoLocalSetting 'appsScopeSig' ''; $c6NotReady = -not (Test-AsoGdapAppReady)
Set-AsoAppIds -AssessmentAppId 'C6000000-1111-4000-8000-000000000001' -EnforceAppId 'c6000000-1111-4000-8000-000000000002'
$c6Ids = $c6NotReady -and (Test-AsoGdapAppReady) -and ((Get-AsoGdapAppId) -eq 'c6000000-1111-4000-8000-000000000001') -and $c6St.Sessions.ContainsKey("Graph|$c6D") -and (-not $c6St.Sessions.ContainsKey("Graph|$c6P")) -and ((Get-AsoLocalSetting 'appsMdeScopeA' 'x') -eq '')
# switch off again: back to the Microsoft client, nothing else touched
$c6R3 = Invoke-AsoApi -Method 'POST' -Path 'gdap/ownapps' -Body ([pscustomobject]@{ enabled = $false }) -Query @{}
$c6Back = ($c6R3.ok -eq $true) -and ((Get-AsoGdapAppId) -eq '') -and ((Get-AsoWriteClientFor $c6X 'GraphWrite') -eq $c6Cmd) -and ((Get-AsoLocalSetting 'assessmentAppId' '') -ne '')
$c6A7 = Invoke-AsoApi -Method 'POST' -Path 'gdap/consentwrite' -Body ([pscustomobject]@{ tenantIds = @($c6X) }) -Query @{}; $c6Back = $c6Back -and ($c6A7.ok -eq $false -and $c6A7.error -match 'switched on')
$script:AsoHttpHandler = $c6H
$c6St.Sessions.Remove("Graph|$c6D"); if ($c6SessOld) { $c6St.Sessions["Graph|$c6P"] = $c6SessOld } else { $c6St.Sessions.Remove("Graph|$c6P") }
foreach ($k in $c6Keys) { Set-AsoLocalSetting $k $c6Set[$k] }
foreach ($f in $c6Save.Keys) { if ($c6Save[$f]) { Set-Item "function:global:$f" $c6Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
$c6ApiS = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw; $c6JsS = Get-Content (Join-Path $root 'src/Web/app.js') -Raw; $c6Reg = Get-Content (Join-Path $root 'src/Core/AppRegistration.ps1') -Raw
$c6Src = ($c6JsS -match "act\('gdap/ownapps'") -and ($c6JsS -match "act\('gdap/consentwrite', \{ tenantIds: selIds\(\) \}\)") -and ($c6ApiS -match 'gdapApps = \(Get-AsoGdapAppsView\)') -and ($c6ApiS -notmatch 'Grant-AsoGdapAppConsent[^\r\n]*-IncludeWrite') -and
    ($c6Reg -match "'appsScopeSig', 'appsMdeScopeA', 'appsMdeScopeE'") -and ((Get-AsoConfig).entraApps.enabled -ne $true) -and ($c6ApiS -match 'Read and write: both use the same Microsoft client')
Write-Host ("1.1.46: switch off = Microsoft clients={0}; switch on = GDAP only, direct unchanged={1}; permission ladder={2}; approval run (no DELETE without a record, ladder, 'exists' after removal = failed, read app only)={3}; automatic run leaves them alone={4}; explicit re-approval={5}; write app only on the explicit action={6}; write sign-in gate={7}; hand-entered IDs={8}; switch off again={9}; wiring={10}" -f $c6Off, $c6On, $c6Lad, $c6Run1, $c6Run2, $c6Run3, $c6Run4, $c6Gate, $c6Ids, $c6Back, $c6Src)
if (-not ($c6Off -and $c6On -and $c6Lad -and $c6Run1 -and $c6Run2 -and $c6Run3 -and $c6Run4 -and $c6Gate -and $c6Ids -and $c6Back -and $c6Src)) { Write-Host "  1.1.46 check FAILED: r1=$($c6R1 | ConvertTo-Json -Compress) r2=$($c6R2.message) v=$($c6V | ConvertTo-Json -Compress) | lad=$($c6L.Count)/$($c6L2.Count) | g1=$($c6G1 | ConvertTo-Json -Compress) map=$((Get-AsoGdapConsentMap).GetEnumerator() | Where-Object { $_.Key -like 'c6*' } | ForEach-Object { "$($_.Key.Substring(32)):$($_.Value.state):$($_.Value.unverified):$(@($_.Value.left) -join '+')" }) dels=$($global:c6Dels -join ' ') posts=$($global:c6Posts.Count) | g2=$($c6G2 | ConvertTo-Json -Compress) g3=$($c6G3 | ConvertTo-Json -Compress) g4=$($c6G4 | ConvertTo-Json -Compress) | a1=$($c6A1.error) a2=$($c6A2.error) a3=$($c6A3.message) a4=$($c6A4.message) a5=$($c6A5.error) a6=$($c6A6.message) a7=$($c6A7.error)" -ForegroundColor Red; $fail++ }
# ---- 1.1.47: Defender for Servers from Azure (unreadable subscription is not 'off', message says what was checked, stale subscription list refreshed), wizard: skip to the next item, Purview preview starts by itself ----
$d7Row = { param($sub, $on, $plan) [pscustomobject]@{ Subscription = $sub; Plan = 'VirtualMachines'; PlanName = 'Defender for Servers'; On = $on; Tier = $(if ($on) { 'Standard' } else { 'Free' }); SubPlan = $plan; Since = ''; Deprecated = $false } }
$d7T = [pscustomobject]@{ TenantId = 'd7000000-0000-4000-8000-000000000001'; DisplayName = 'D7 Co'; Source = 'Direct' }
$d7Part = Get-AsoDefenderForServersAzure $d7T -Plans ([pscustomobject]@{ State = 'Partial'; Subscriptions = 2; Failed = @('sub-2'); FailedWhy = 'no access (needs Reader or Security Reader on the subscription)'; Rows = @(& $d7Row 'sub-1' $false '') })
$d7Off = Get-AsoDefenderForServersAzure $d7T -Plans ([pscustomobject]@{ State = 'Read'; Subscriptions = 2; Failed = @(); FailedWhy = ''; Rows = @((& $d7Row 'sub-1' $false ''), (& $d7Row 'sub-2' $false '')) })
$d7On = Get-AsoDefenderForServersAzure $d7T -Plans ([pscustomobject]@{ State = 'Partial'; Subscriptions = 2; Failed = @('sub-2'); FailedWhy = 'x'; Rows = @(& $d7Row 'sub-1' $true 'P1') })
$d7None = Get-AsoDefenderForServersAzure $d7T -Plans ([pscustomobject]@{ State = 'NotConnected'; Subscriptions = 0; Failed = @(); Rows = @() })
$d7Prof = { param($az) [pscustomobject]@{ Servers = @(); AzureServers = $az; Base = 'E5'; BaseLabel = 'Microsoft 365 E5'; BaseRank = 5; Capabilities = @() } }
$d7L1 = Get-AsoServerLicence (& $d7Prof $d7Part) 'Windows'; $d7L2 = Get-AsoServerLicence (& $d7Prof $d7Off) 'Linux'; $d7L3 = Get-AsoServerLicence (& $d7Prof $d7On) 'Windows'
$d7State = ($d7Part.State -eq 'Unknown') -and ($d7Part.Detail -match '1 of 2 subscription\(s\) could not be read \(sub-2: no access') -and ($d7Part.Detail -match 'off in the 1 that could be read') -and ($d7Off.State -eq 'Off') -and ($d7Off.Detail -match 'sub-1, sub-2') -and ($d7Off.Detail -match "choose 'Defender for Servers \(Azure\)'") -and
    ($d7On.State -eq 'On') -and ((@($d7On.Plans) -join ',') -eq 'P1') -and ($d7None.State -eq 'NotConnected') -and
    ($d7L1.Tag -eq '') -and ($d7L1.Why -match 'Azure: Defender for Servers could not be checked completely') -and ($d7L2.Tag -eq '') -and ($d7L2.Why -match 'Azure: Defender for Servers is off for the whole subscription') -and ($d7L3.Tag -eq 'DFS')
# reading the plans: one subscription refuses; the stored list is refreshed only when it is older than a day
$d7Save = @{}; foreach ($f in 'Get-AsoCustomer', 'Invoke-AsoArm', 'Invoke-AsoAzurePrecheck', 'Test-AsoSignedIn') { $d7Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$global:d7Checked = [datetime]::UtcNow.AddDays(-3).ToString('o'); $global:d7Pre = 0
function global:Get-AsoCustomer { param($Id) [pscustomobject]@{ TenantId = [string]$Id; DisplayName = 'D7 Co'; Source = 'Direct'; AzureCheckedUtc = $global:d7Checked; AzureSubscriptionIds = @('sub-1', 'sub-2') } }
function global:Test-AsoSignedIn { param($Tenant, $Client) $true }
function global:Invoke-AsoAzurePrecheck { param($Tenant, [switch]$Force, [switch]$NoPrompt) $global:d7Pre++; $global:d7Checked = [datetime]::UtcNow.ToString('o') }
function global:Invoke-AsoArm { param($Tenant, $Path, $ApiVersion) if ($Path -like '*sub-2*') { throw 'HTTP 403 AuthorizationFailed: the client does not have authorization' }; @([pscustomobject]@{ name = 'VirtualMachines'; properties = [pscustomobject]@{ pricingTier = 'Free' } }, [pscustomobject]@{ name = 'StorageAccounts'; properties = [pscustomobject]@{ pricingTier = 'Standard' } }) }
$d7P1 = Get-AsoDefenderForCloudPlans $d7T; $d7P2 = Get-AsoDefenderForCloudPlans $d7T
foreach ($f in $d7Save.Keys) { if ($d7Save[$f]) { Set-Item "function:global:$f" $d7Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
$d7Read = ($d7P1.State -eq 'Partial') -and ((@($d7P1.Failed) -join ',') -eq 'sub-2') -and ($d7P1.FailedWhy -match 'needs Reader or Security Reader') -and (@($d7P1.Rows).Count -eq 2) -and ($global:d7Pre -eq 1) -and ((Get-AsoDefenderForServersAzure $d7T -Plans $d7P1).State -eq 'Unknown')
$d7Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$d7Wiz = ($d7Js -match "btn\('Skip to: ' \+ ADDON_LABEL\[W\.pending\[0\]\]") -and ($d7Js -match "W\.skipped\[now\] = true; startAddons\(W\.pending\)") -and ($d7Js -match "\(skipped\)") -and ($d7Js -match "btn\('Preview again'") -and ($d7Js -notmatch 'Preview \(-WhatIf\)') -and
    ($d7Js -match "nb\.disabled = true; nb\.title = 'The preview runs first'") -and ($d7Js -match "W\.pvPrevSig = sig") -and ($d7Js -match 'nb\.disabled = !previewed')
Write-Host ("1.1.47: Defender for Servers states and messages={0}; plans read with a refused subscription + stale list refreshed once={1}; wizard skip + Purview auto preview wiring={2}" -f $d7State, $d7Read, $d7Wiz)
if (-not ($d7State -and $d7Read -and $d7Wiz)) { Write-Host "  1.1.47 check FAILED: part=$($d7Part.State) [$($d7Part.Detail)] off=$($d7Off.State) [$($d7Off.Detail)] on=$($d7On.State)/$(@($d7On.Plans) -join ',') none=$($d7None.State) | l1=$($d7L1.Tag) [$($d7L1.Why)] l3=$($d7L3.Tag) | p1=$($d7P1.State) failed=$(@($d7P1.Failed) -join ',') why=$($d7P1.FailedWhy) rows=$(@($d7P1.Rows).Count) pre=$($global:d7Pre)" -ForegroundColor Red; $fail++ }
# ---- 1.1.48: activity log says more: optional preview type refused in a snapshot = info, refused batch item names the request and the administrator, Azure audit end is logged ----
$e8Save = @{}; foreach ($f in 'Write-AsoLog', 'Get-AsoCloneResources', 'Import-AsoAzureReport', 'Add-AsoJobHistoryPersisted') { $e8Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$global:e8Log = New-Object System.Collections.Generic.List[string]
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') [void]$global:e8Log.Add("[$Level] $Message") }
$e8T = [pscustomobject]@{ TenantId = 'e8000000-0000-4000-8000-000000000001'; DisplayName = 'E8 Co'; Source = 'Direct' }
# snapshot: 403 on the optional type = info + listed as not included, no error; another status stays a warning
$global:e8Sc = 403
function global:Get-AsoCloneResources { param($Tenant, $Type, [switch]$NoSettings) $e = New-Object System.Exception('Forbidden'); $e.Data['StatusCode'] = $global:e8Sc; throw $e }
$e8D1 = Export-AsoTenantSnapshot -Tenant $e8T -Types @('AgentLifecycle') -Mode Portable
$e8L1 = @($global:e8Log); $global:e8Log.Clear(); $global:e8Sc = 500
$e8D2 = Export-AsoTenantSnapshot -Tenant $e8T -Types @('AgentLifecycle') -Mode Portable
$e8L2 = @($global:e8Log); $global:e8Log.Clear()
$e8Snap = (@($e8D1.errors).Count -eq 0) -and ((@($e8D1.notIncluded) -join ' ') -match 'optional preview setting, not readable with the read sign-in') -and (@($e8L1 | Where-Object { $_ -match '^\[INFO\] Snapshot E8 Co: .*HTTP 403' }).Count -eq 1) -and (@($e8L1 | Where-Object { $_ -match '^\[WARN\]' }).Count -eq 0) -and
    (@($e8D2.errors).Count -eq 0) -and (@($e8L2 | Where-Object { $_ -match '^\[WARN\] Snapshot E8 Co: .*HTTP 500' }).Count -eq 1)
# batch: the refused item carries its request path; Add-AsoSafe puts the administrator's name in front
$e8Prev = $script:AsoHttpHandler
Set-AsoHttpHandler { param($m, $u, $b)
    if ($u -match '\$batch') { $resp = @(foreach ($r in @($b.requests)) { if ([string]$r.url -match 'adm-2') { @{ id = $r.id; status = 403; body = @{ error = @{ code = 'Forbidden'; message = 'Insufficient privileges to complete the operation.' } } } } else { @{ id = $r.id; status = 200; body = @{ value = @() } } } }); return (ConvertTo-DemoObj @{ responses = $resp }) }
    throw "unexpected $u" }
$e8R = New-AsoResult -Id 'X8' -Title 'X8' -Tenant $e8T; $e8Out = @{}
Add-AsoSafe $e8R 'Authentication methods of administrators' { $bb = Invoke-AsoGraphBatch -Tenant $e8T -Requests @('adm-1', 'adm-2' | ForEach-Object { @{ id = "a$_"; url = "/users/$_/authentication/methods?`$top=5" } }); foreach ($k in $bb.Keys) { $e8Out[$k] = $bb[$k] } } -Names @{ 'adm-1' = 'one@e8.example'; 'adm-2' = 'two@e8.example' }
$e8R2 = New-AsoResult -Id 'Y8' -Title 'Y8' -Tenant $e8T
Add-AsoSafe $e8R2 'Plain' { [void](Invoke-AsoGraphBatch -Tenant $e8T -Requests @(@{ id = 'x'; url = '/users/adm-2/authentication/methods' })) }
Set-AsoHttpHandler $e8Prev
$e8N = @($e8R.Notes) -join ' '; $e8L3 = @($global:e8Log); $global:e8Log.Clear()
$e8Batch = ($e8R.Status -eq 'Partial') -and ($null -ne $e8Out['aadm-1']) -and ($null -eq $e8Out['aadm-2']) -and ($e8N -match 'could not be read \(two@e8\.example: HTTP 403: Insufficient privileges to complete the operation\. \[/users/adm-2/authentication/methods\]\)') -and ($e8N -notmatch 'top=5') -and
    (@($e8L3 | Where-Object { $_ -match "^\[WARN\] Section 'Authentication methods of administrators' for E8 Co: 1 batch item\(s\) refused \(two@e8\.example: HTTP 403" }).Count -eq 1) -and ((@($e8R2.Notes) -join ' ') -match 'could not be read \(HTTP 403: .*\[/users/adm-2/authentication/methods\]\)')
# Azure audit: the end of the run is in the activity log - finished, failed, and an old report is not this run's result
function global:Add-AsoJobHistoryPersisted { param($i) }
$global:e8Rep = [pscustomobject]@{ GeneratedUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }
function global:Import-AsoAzureReport { param($Tenant) $global:e8Rep }
$e8H0 = $script:JobHistory.Count
$script:ConsoleLastStart = (Get-Date).AddMinutes(-12); Complete-AsoAzureAudit $e8T; $e8A1 = @($global:e8Log); $e8J1 = $script:JobHistory[0].state; $global:e8Log.Clear()
$global:e8Rep = $null; $script:ConsoleLastStart = (Get-Date).AddMinutes(-3); Complete-AsoAzureAudit $e8T; $e8A2 = @($global:e8Log); $e8J2 = $script:JobHistory[0].state; $global:e8Log.Clear()
$global:e8Rep = [pscustomobject]@{ GeneratedUtc = [datetime]::UtcNow.AddDays(-2).ToString('yyyy-MM-ddTHH:mm:ssZ') }; $script:ConsoleLastStart = (Get-Date).AddMinutes(-5); Complete-AsoAzureAudit $e8T; $e8A3 = @($global:e8Log); $e8J3 = $script:JobHistory[0]; $global:e8Log.Clear()
$script:ConsoleLastStart = $null; Complete-AsoAzureAudit $e8T; $e8A4 = @($global:e8Log); $e8J4 = $script:JobHistory[0].state; $global:e8Log.Clear()
for ($i = $script:JobHistory.Count - $e8H0; $i -gt 0; $i--) { $script:JobHistory.RemoveAt(0) }
$e8Az = (@($e8A1 | Where-Object { $_ -match '^\[INFO\] Background run finished: Azure baseline - E8 Co after 12 min, report imported' }).Count -eq 1) -and ($e8J1 -eq 'done') -and
    (@($e8A2 | Where-Object { $_ -match '^\[WARN\] Background run failed: Azure baseline - E8 Co after 3 min - no report' }).Count -eq 1) -and ($e8J2 -eq 'failed') -and
    (@($e8A3 | Where-Object { $_ -match '^\[WARN\] Background run failed: .*No new report was written; the earlier report of' }).Count -eq 1) -and ($e8J3.state -eq 'failed') -and ($e8J3.error -match 'earlier report') -and
    (@($e8A4 | Where-Object { $_ -match '^\[INFO\] Background run finished: Azure baseline - E8 Co, report imported' }).Count -eq 1) -and ($e8J4 -eq 'done')
foreach ($f in $e8Save.Keys) { if ($e8Save[$f]) { Set-Item "function:global:$f" $e8Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
Write-Host ("1.1.48: snapshot optional type refused = info, other status = warning={0}; refused batch item names request and administrator={1}; Azure audit end logged (finished / failed / old report)={2}" -f $e8Snap, $e8Batch, $e8Az)
if (-not ($e8Snap -and $e8Batch -and $e8Az)) { $fail++; Write-Host '1.1.48 check FAILED' }

# ---- 1.1.49: Delete window - policy only in beta is listed, published context / trusted location are unmarked first (and put back when the delete fails), role-assignable group asks one more permission, refused change logs what the sign-in carries, hints ----
$f9Save = @{}; foreach ($f in 'Write-AsoLog', 'Add-AsoWebJob', 'Get-AsoTenantsFromBody', 'Test-AsoNeedSignIn', 'New-AsoNeedScopes', 'Get-AsoRowsByIds', 'Get-AsoCustomer', 'New-AsoNeedWriteFor', 'Send-AsoMessage', 'Get-AsoToken', 'Reset-AsoDeleteGuard', 'Stop-AsoDemo', 'ConvertFrom-AsoJwt') { $f9Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$global:f9Log = New-Object System.Collections.Generic.List[string]; $global:f9Job = $null; $global:f9Types = @()
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') [void]$global:f9Log.Add("[$Level] $Message") }
function global:Add-AsoWebJob { param([string]$Name, $Arguments, [scriptblock]$Script, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) $global:f9Job = @{ Args = $Arguments; Script = $Script }; 1 }
$global:f9T = [pscustomobject]@{ TenantId = 'f9000000-0000-4000-8000-000000000001'; DisplayName = 'F9 Co'; Source = 'Direct'; Via = '' }
function global:Get-AsoTenantsFromBody { param($Body) @($global:f9T) }
function global:Test-AsoNeedSignIn { param($t) @() }
function global:New-AsoNeedScopes { $null }
function global:Get-AsoCustomer { param($id) $global:f9T }
function global:New-AsoNeedWriteFor { param($Tenants, [string[]]$Types = @(), [switch]$SessionOnly) $global:f9Types = @($Types); $null }
function global:Send-AsoMessage { param($m) }
function global:Reset-AsoDeleteGuard { }
function global:Stop-AsoDemo { }   # the job would switch the HTTP stand-in off
$f9Claims = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"upn":"admin@f9.example","scp":"Group.ReadWrite.All User.Read.All Policy.ReadWrite.ConditionalAccess","wids":["62e90394-69f5-4237-9190-012177145e10","11111111-2222-3333-4444-555555555555"]}')).TrimEnd('=').Replace('+', '-').Replace('/', '_')
$global:f9Tok = "SECRETHEAD.$f9Claims.SECRETSIG"
function global:Get-AsoToken { param($Tenant, $Resource) $global:f9Tok }
function global:ConvertFrom-AsoJwt([string]$Jwt) { try { $p = $Jwt.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }; [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json } catch { $null } }   # the real decoder: an earlier section leaves a stand-in behind
$f9Run = { $AsoArgs = $global:f9Job.Args; @(& $global:f9Job.Script) }
$f9Prev = $script:AsoHttpHandler; $global:f9Calls = New-Object System.Collections.Generic.List[string]; $global:f9BetaFail = $false; $global:f9DelFail = @{}
Set-AsoHttpHandler { param($m, $u, $b)
    $p = ([string]$u) -replace '^https://graph\.microsoft\.com', ''; [void]$global:f9Calls.Add("$m $p$(if ($b -and $m -eq 'PATCH') { ' ' + ($b | ConvertTo-Json -Compress) })")
    $deny = { param($code, $msg) $e = New-Object System.Exception("HTTP $code $m $u {`"error`":{`"code`":`"X`",`"message`":`"$msg`"}}"); $e.Data['StatusCode'] = $code; throw $e }
    if ($m -eq 'GET' -and $p -match '^/v1\.0/identity/conditionalAccess/policies') { return ConvertTo-DemoObj @{ value = @(@{ id = 'p1'; displayName = 'Normal policy'; state = 'enabled' }) } }
    if ($m -eq 'GET' -and $p -match '^/beta/identity/conditionalAccess/policies$|^/beta/identity/conditionalAccess/policies\?') { if ($global:f9BetaFail) { & $deny 403 'beta refused' }; return ConvertTo-DemoObj @{ value = @(@{ id = 'p1'; displayName = 'Normal policy'; state = 'enabled' }, @{ id = 'p2'; displayName = 'Preview policy'; state = 'enabled' }) } }
    if ($m -eq 'GET' -and $p -match 'namedLocations$') { return ConvertTo-DemoObj @{ value = @(@{ id = 'n1'; displayName = 'Office'; isTrusted = $true }, @{ id = 'n0'; displayName = 'All Compliant Network locations' }) } }
    if ($m -eq 'GET' -and $p -match 'authenticationStrength/policies') { return ConvertTo-DemoObj @{ value = @() } }
    if ($m -eq 'GET' -and $p -match 'authenticationContextClassReferences$') { return ConvertTo-DemoObj @{ value = @(@{ id = 'c1'; displayName = 'Tier0'; isAvailable = $true }) } }
    if ($m -eq 'GET' -and $p -match 'authenticationContextClassReferences/c1') { return ConvertTo-DemoObj @{ id = 'c1'; displayName = 'Tier0'; isAvailable = $true } }
    if ($m -eq 'GET' -and $p -match 'namedLocations/n1') { return ConvertTo-DemoObj @{ '@odata.type' = '#microsoft.graph.ipNamedLocation'; id = 'n1'; displayName = 'Office'; isTrusted = $true } }
    if ($m -eq 'GET' -and $p -match '^/beta/identity/conditionalAccess/policies/p2') { return ConvertTo-DemoObj @{ id = 'p2'; displayName = 'Preview policy'; state = 'enabled' } }
    if ($m -eq 'GET' -and $p -match '/groups/g1/memberOf') { return ConvertTo-DemoObj @{ value = @() } }
    if ($m -eq 'GET' -and $p -match '/groups/g1') { return ConvertTo-DemoObj @{ id = 'g1'; displayName = 'RA group'; securityEnabled = $true; mailEnabled = $false; mailNickname = 'ra'; isAssignableToRole = $true } }
    if ($m -eq 'PATCH') { return $null }
    if ($m -eq 'DELETE') { foreach ($k in $global:f9DelFail.Keys) { if ($p -match [regex]::Escape($k)) { & $deny $global:f9DelFail[$k] 'refused' } }; return $null }
    throw "unexpected $m $p" }
# list read: the policy only beta returns is listed and marked; a failing beta read keeps the v1.0 list and says so
[void](Api-TenantInventory ([pscustomobject]@{ section = 'Conditional Access' })); $f9L1 = & $f9Run
$global:f9BetaFail = $true; [void](Api-TenantInventory ([pscustomobject]@{ section = 'Conditional Access' })); $f9L2 = & $f9Run; $global:f9BetaFail = $false
$f9P2 = @($f9L1 | Where-Object { $_.PSObject.Properties['CurrentId'] -and $_.CurrentId -eq 'p2' })[0]; $f9C1 = @($f9L1 | Where-Object { $_.PSObject.Properties['CurrentId'] -and $_.CurrentId -eq 'c1' })[0]; $f9N1 = @($f9L1 | Where-Object { $_.PSObject.Properties['CurrentId'] -and $_.CurrentId -eq 'n1' })[0]
$f9List = $f9P2 -and ($f9P2.Flag -eq 'beta') -and ($f9P2.Info -match 'uses a preview feature') -and ($f9C1.Flag -eq 'published') -and ($f9N1.Flag -eq 'trusted') -and
    (@($f9L1 | Where-Object { $_.PSObject.Properties['ReadInfo'] -and $_.ReadInfo -match 'Named locations - 1 listed \(1 built-in or protected, not listed\)' }).Count -eq 1) -and
    (@($f9L2 | Where-Object { $_.PSObject.Properties['CurrentId'] -and $_.Type -eq 'ConditionalAccessPolicy' }).Count -eq 1) -and (@($f9L2 | Where-Object { $_.PSObject.Properties['ReadInfo'] -and $_.ReadInfo -match 'list may be incomplete' }).Count -eq 1)
# delete: unmark first, then delete; the beta-only policy goes through beta
$global:f9Rows = @($f9C1, $f9N1, $f9P2)
function global:Get-AsoRowsByIds { param($Ids) @($global:f9Rows) }
$global:f9Calls.Clear(); [void](Api-TenantDelete ([pscustomobject]@{ rowIds = @('x'); dry = $true })); $f9Dry = & $f9Run; $f9DryCalls = @($global:f9Calls | Where-Object { $_ -match '^(PATCH|DELETE|POST)' }).Count
$global:f9Calls.Clear(); [void](Api-TenantDelete ([pscustomobject]@{ rowIds = @('x'); dry = $false; confirmed = $true; typed = 'DELETE' })); $f9Del = & $f9Run; $f9W = @($global:f9Calls | Where-Object { $_ -match '^(PATCH|DELETE)' })
$f9Two = ($f9DryCalls -eq 0) -and ((@($f9Dry | Where-Object { $_.Name -eq 'Tier0' })[0].Detail) -match 'unpublished first') -and ((@($f9Dry | Where-Object { $_.Name -eq 'Office' })[0].Detail) -match 'mark is removed first') -and
    (@($f9Del | Where-Object { $_.Outcome -eq 'Deleted' }).Count -eq 3) -and (($f9W -join ' ; ') -match 'DELETE /beta/identity/conditionalAccess/policies/p2 ; PATCH /v1\.0/identity/conditionalAccess/authenticationContextClassReferences/c1 \{"isAvailable":false\} ; DELETE /v1\.0/identity/conditionalAccess/authenticationContextClassReferences/c1 ; PATCH /v1\.0/identity/conditionalAccess/namedLocations/n1 [^;]*"isTrusted":false[^;]* ; DELETE /v1\.0/identity/conditionalAccess/namedLocations/n1$') -and
    ((@($f9Del | Where-Object { $_.Name -eq 'Tier0' })[0].Detail) -match '^First unpublished\.')
# the delete is refused after the unmark: the mark is put back, the hint fits a delete, and it is there once
$global:f9Rows = @($f9C1); $global:f9DelFail = @{ 'authenticationContextClassReferences/c1' = 400 }; $global:f9Calls.Clear()
[void](Api-TenantDelete ([pscustomobject]@{ rowIds = @('x'); dry = $false; confirmed = $true; typed = 'DELETE' })); $f9Bad = @(& $f9Run)[0]; $f9BW = @($global:f9Calls | Where-Object { $_ -match '^(PATCH|DELETE)' })
$f9Back = ($f9Bad.Outcome -eq 'Failed') -and ($f9BW.Count -eq 3) -and ($f9BW[2] -match 'PATCH .*c1 \{"isAvailable":true\}') -and ($f9Bad.Detail -match 'The mark was put back, nothing is changed') -and ($f9Bad.Detail -match 'does not delete this object in its current state') -and ($f9Bad.Detail -notmatch 'rejected the policy content') -and (([regex]::Matches($f9Bad.Detail, 'Hint: ')).Count -eq 1)
# role-assignable group: one more permission is asked; a refused change logs permission names and roles, never the token
$f9G = [pscustomobject]@{ Tenant = 'F9 Co'; TenantId = $global:f9T.TenantId; State = 'Present'; Type = 'Group'; TypeTitle = 'Entra groups'; Section = 'Groups'; Name = 'RA group'; CurrentId = 'g1'; Detail = ''; Info = 'Security group, role-assignable'; Restore = 'group'; Flag = 'roleAssignable' }
$global:f9Rows = @($f9G); $global:f9DelFail = @{ '/groups/g1' = 403 }; $global:f9Log.Clear()
[void](Api-TenantDelete ([pscustomobject]@{ rowIds = @('x'); dry = $false; confirmed = $true; typed = 'DELETE' })); $f9GTypes = @($global:f9Types); $f9GR = @(& $f9Run)[0]
$f9Scopes = @(Get-AsoWriteScopesFor $f9GTypes); $f9Plain = @(Get-AsoWriteScopesFor @('Group'))
$f9DenLine = @($global:f9Log | Where-Object { $_ -match '^\[WARN\] Change refused by Microsoft \(403\) for F9 Co' })
$f9Deny = ($f9GTypes -contains 'RoleAssignableGroup') -and ($f9Scopes -contains 'RoleManagement.ReadWrite.Directory') -and ($f9Plain -notcontains 'RoleManagement.ReadWrite.Directory') -and ($f9GR.Outcome -eq 'Failed') -and ($f9GR.Detail -match 'Microsoft refused this change') -and ($f9GR.Detail -notmatch 'Conditional Access Administrator') -and
    ($f9DenLine.Count -eq 1) -and ($f9DenLine[0] -match 'account admin@f9\.example; admin roles in it: Global Administrator, 11111111-2222-3333-4444-555555555555; change permissions in it: Group\.ReadWrite\.All, Policy\.ReadWrite\.ConditionalAccess$') -and (($global:f9Log -join ' ') -notmatch 'SECRET')
Set-AsoHttpHandler $f9Prev
foreach ($f in $f9Save.Keys) { if ($f9Save[$f]) { Set-Item "function:global:$f" $f9Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
Get-ChildItem (Get-AsoBackupDir $global:f9T) -Filter 'restorepoint-*.json' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
Write-Host ("1.1.49: beta-only policy listed, flags, read info={0}; unmark then delete, beta delete={1}; refused delete puts the mark back, one fitting hint={2}; role-assignable permission, refused change logged without token={3}" -f [bool]$f9List, $f9Two, $f9Back, $f9Deny)
if (-not ($f9List -and $f9Two -and $f9Back -and $f9Deny)) { $fail++; Write-Host '1.1.49 check FAILED' }

# ---- 1.1.50: GDAP customers - roles that do not cover a change are named in the preview and in a refusal (never guessed), one log line per changed item, Conditional Access list shared with the assessment, Windows app protection read through beta ----
$g0Save = @{}; foreach ($f in 'Write-AsoLog', 'Add-AsoWebJob', 'Get-AsoRowsByIds', 'Get-AsoCustomer', 'New-AsoNeedWriteFor', 'Send-AsoMessage', 'Get-AsoToken', 'Reset-AsoDeleteGuard', 'Stop-AsoDemo', 'ConvertFrom-AsoJwt') { $g0Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$global:g0Log = New-Object System.Collections.Generic.List[string]; $global:g0Job = $null
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') [void]$global:g0Log.Add("[$Level] $Message") }
function global:Add-AsoWebJob { param([string]$Name, $Arguments, [scriptblock]$Script, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) $global:g0Job = @{ Args = $Arguments; Script = $Script }; 1 }
$g0Ca = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'; $g0Gr = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'; $g0Ga = '62e90394-69f5-4237-9190-012177145e10'
$g0Mk = { param($ids, $own) $t = [pscustomobject]@{ TenantId = 'a0000000-0000-4000-8000-0000000000a1'; DisplayName = 'G0 Co'; Source = 'GDAP'; Via = 'b0000000-0000-4000-8000-0000000000b1'; GdapStatus = 'active'; GdapRoles = @($ids); GdapCheckedUtc = '2026-12-01T00:00:00Z' }; if ($own) { $t | Add-Member GdapUserRoleIds @($ids); $t | Add-Member GdapUserRolesUtc '2026-12-02T00:00:00Z' }; $t }
$g0A = Get-AsoGdapWriteRoleGap -Tenant (& $g0Mk @($g0Ca, $g0Gr) $true) -Types @('ConditionalAccessPolicy', 'NamedLocation', 'Group', 'RoleAssignableGroup', 'ExoTransportRule', 'IntuneSettingsCatalog')
$g0B = Get-AsoGdapWriteRoleGap -Tenant (& $g0Mk @($g0Ga) $false) -Types @('Group', 'User')
$g0C = Get-AsoGdapWriteRoleGap -Tenant ([pscustomobject]@{ TenantId = 'x'; DisplayName = 'D'; Source = 'Direct'; Via = '' }) -Types @('Group')
$g0D = Get-AsoGdapWriteRoleGap -Tenant ([pscustomobject]@{ TenantId = 'y'; DisplayName = 'U'; Source = 'GDAP'; Via = 'p'; GdapStatus = 'active'; GdapRoles = @() }) -Types @('Group')
$g0Txt = Format-AsoGdapWriteGap $g0A 'Group'
$g0Gap = ((@($g0A.Gaps | ForEach-Object { $_.Type }) -join ',') -eq 'Group,RoleAssignableGroup,IntuneSettingsCatalog') -and $g0A.Checked -and $g0A.Known -and (@($g0B.Gaps).Count -eq 0) -and $g0B.Known -and (-not $g0B.Checked) -and (-not $g0C.Known) -and (@($g0C.Gaps).Count -eq 0) -and (-not $g0D.Known) -and
    ($g0Txt -match 'your partner account has no role in this customer that allows this change - it needs Groups Administrator or User Administrator \(or Global Administrator\)\. Roles you have: Conditional Access Administrator, Global Reader\.') -and ((Format-AsoGdapWriteGap $g0A 'ConditionalAccessPolicy') -eq '') -and ((Format-AsoGdapWriteGap $g0C 'Group') -eq '')
# delete for a GDAP customer: the preview names the missing role, a refusal repeats it, every changed item gets a log line
$global:g0T = & $g0Mk @($g0Ca, $g0Gr) $true
function global:Get-AsoCustomer { param($id) $global:g0T }
function global:New-AsoNeedWriteFor { param($Tenants, [string[]]$Types = @(), [switch]$SessionOnly) $null }
function global:Send-AsoMessage { param($m) }
function global:Reset-AsoDeleteGuard { }
function global:Stop-AsoDemo { }
function global:ConvertFrom-AsoJwt([string]$Jwt) { try { $p = $Jwt.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }; [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json } catch { $null } }
$g0Claims = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"upn":"tech@partner.example","scp":"Group.ReadWrite.All","wids":["b1be1c3e-b65d-4f19-8427-f6fa0d97feb9"]}')).TrimEnd('=').Replace('+', '-').Replace('/', '_')
$global:g0Tok = "SECRETHEAD.$g0Claims.SECRETSIG"; function global:Get-AsoToken { param($Tenant, $Resource) $global:g0Tok }
$g0Rows = @([pscustomobject]@{ Tenant = 'G0 Co'; TenantId = $global:g0T.TenantId; State = 'Present'; Type = 'Group'; TypeTitle = 'Entra groups'; Section = 'Groups'; Name = 'Grp A'; CurrentId = 'ga'; Detail = ''; Info = 'Security group'; Restore = 'group'; Flag = '' },
    [pscustomobject]@{ Tenant = 'G0 Co'; TenantId = $global:g0T.TenantId; State = 'Present'; Type = 'NamedLocation'; TypeTitle = 'Named locations'; Section = 'Conditional Access'; Name = 'Loc A'; CurrentId = 'la'; Detail = ''; Info = ''; Restore = 'recreate'; Flag = '' })
$global:g0Rows = $g0Rows; function global:Get-AsoRowsByIds { param($Ids) @($global:g0Rows) }
$g0Prev = $script:AsoHttpHandler
Set-AsoHttpHandler { param($m, $u, $b)
    $p = ([string]$u) -replace '^https://graph\.microsoft\.com', ''
    if ($m -eq 'GET' -and $p -match '/groups/ga/memberOf') { return ConvertTo-DemoObj @{ value = @() } }
    if ($m -eq 'GET' -and $p -match '/groups/ga') { return ConvertTo-DemoObj @{ id = 'ga'; displayName = 'Grp A'; securityEnabled = $true; mailEnabled = $false; mailNickname = 'ga' } }
    if ($m -eq 'GET' -and $p -match 'namedLocations/la') { return ConvertTo-DemoObj @{ id = 'la'; displayName = 'Loc A'; isTrusted = $false } }
    if ($m -eq 'DELETE' -and $p -match '/groups/ga') { $e = New-Object System.Exception("HTTP 403 DELETE $u {`"error`":{`"code`":`"Authorization_RequestDenied`",`"message`":`"Insufficient privileges to complete the operation.`"}}"); $e.Data['StatusCode'] = 403; throw $e }
    if ($m -eq 'DELETE') { return $null }
    if ($m -eq 'GET' -and $p -match '^/v1\.0/identity/conditionalAccess/policies') { return ConvertTo-DemoObj @{ value = @(@{ id = 'p1'; displayName = 'One' }) } }
    if ($m -eq 'GET' -and $p -match '^/beta/identity/conditionalAccess/policies') { return ConvertTo-DemoObj @{ value = @(@{ id = 'p1'; displayName = 'One' }, @{ id = 'p2'; displayName = 'Two' }) } }
    throw "unexpected $m $p" }
$g0Run = { $AsoArgs = $global:g0Job.Args; @(& $global:g0Job.Script) }
[void](Api-TenantDelete ([pscustomobject]@{ rowIds = @('x'); dry = $true })); $g0Dry = & $g0Run; $g0DryLog = @($global:g0Log); $global:g0Log.Clear()
[void](Api-TenantDelete ([pscustomobject]@{ rowIds = @('x'); dry = $false; confirmed = $true; typed = 'DELETE' })); $g0Del = & $g0Run; $g0DelLog = @($global:g0Log); $global:g0Log.Clear()
$g0dG = @($g0Dry | Where-Object Name -eq 'Grp A')[0]; $g0dL = @($g0Dry | Where-Object Name -eq 'Loc A')[0]; $g0xG = @($g0Del | Where-Object Name -eq 'Grp A')[0]; $g0xL = @($g0Del | Where-Object Name -eq 'Loc A')[0]
$g0Flow = ($g0dG.Detail -match '^Would delete\. GDAP: your partner account has no role .* needs Groups Administrator or User Administrator .* Microsoft will most likely refuse it\.$') -and ($g0dL.Detail -eq 'Would delete') -and
    (@($g0DryLog | Where-Object { $_ -match '^\[WARN\] Delete preview for G0 Co: 2 item\(s\), GDAP through partner tenant b0000000-0000-4000-8000-0000000000b1; GDAP roles of your account: Conditional Access Administrator, Global Reader; NOT covered: Group \(needs Groups Administrator or User Administrator\)$' }).Count -eq 1) -and (@($g0DryLog | Where-Object { $_ -match "^\[(INFO|WARN)\] Delete G0 Co: " }).Count -eq 0) -and
    ($g0xL.Outcome -eq 'Deleted') -and ($g0xG.Outcome -eq 'Failed') -and ($g0xG.Detail -match 'HTTP 403 on DELETE v1\.0/groups/ga') -and ($g0xG.Detail -match 'GDAP: your partner account has no role') -and
    (@($g0DelLog | Where-Object { $_ -match "^\[INFO\] Delete G0 Co: NamedLocation 'Loc A' - Deleted: Deleted \(a copy is saved for Undo\)$" }).Count -eq 1) -and (@($g0DelLog | Where-Object { $_ -match "^\[WARN\] Delete G0 Co: Group 'Grp A' - Failed: HTTP 403" }).Count -eq 1) -and
    (@($g0DelLog | Where-Object { $_ -match '^\[WARN\] Change refused by Microsoft \(403\) for G0 Co: .* Route: GDAP through partner tenant .* account tech@partner\.example; admin roles in it: Conditional Access Administrator; change permissions in it: Group\.ReadWrite\.All$' }).Count -eq 1) -and (($g0DelLog -join ' ') -notmatch 'SECRET')
# shared Conditional Access list and the Intune list address
$g0P = @(Get-AsoCaPolicyList -Tenant $global:g0T)
$g0Read = ($g0P.Count -eq 2) -and (@($g0P | Where-Object { $_._betaOnly }).Count -eq 1) -and ([string]@($g0P | Where-Object { $_._betaOnly })[0].id -eq 'p2') -and ([bool](Get-AsoInventoryType 'AppProtectionWindows').beta) -and ((Get-Content -Raw (Join-Path $root 'src/Assessments/07-ConditionalAccess.ps1')) -match 'Get-AsoCaPolicyList -Tenant \$Tenant')
Set-AsoHttpHandler $g0Prev
foreach ($f in $g0Save.Keys) { if ($g0Save[$f]) { Set-Item "function:global:$f" $g0Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
Get-ChildItem (Get-AsoBackupDir $global:g0T) -Filter 'restorepoint-*.json' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
Write-Host ("1.1.50: GDAP role gap (known roles only, own / relationship, direct = none)={0}; GDAP delete: preview warning, refusal text, one log line per item, no token={1}; shared Conditional Access list, Windows app protection through beta={2}" -f $g0Gap, $g0Flow, $g0Read)
if (-not ($g0Gap -and $g0Flow -and $g0Read)) { $fail++; Write-Host '1.1.50 check FAILED' }

# ---- 1.1.51: the style sheet is well formed - an unclosed block (for example a media query) silently puts every rule after it inside that block and breaks the whole layout ----
$h1Css = (Get-Content -Raw (Join-Path $root 'src/Web/app.css')) -replace '(?s)/\*.*?\*/', ''
$h1Depth = 0; $h1Max = 0; $h1Neg = $false; foreach ($ch in $h1Css.ToCharArray()) { if ($ch -eq '{') { $h1Depth++; if ($h1Depth -gt $h1Max) { $h1Max = $h1Depth } } elseif ($ch -eq '}') { $h1Depth--; if ($h1Depth -lt 0) { $h1Neg = $true } } }
$h1Ok = ($h1Depth -eq 0) -and (-not $h1Neg) -and ($h1Max -le 3) -and ($h1Css -match '@media \(max-width:700px\)\{\.brand \.logo-by\{display:none\}[^@{]*\}\s*#nav a\.navlow')
Write-Host ("1.1.51: style sheet blocks all closed, nothing nested deeper than a media query, logo media query closed={0}" -f $h1Ok)
if (-not $h1Ok) { $fail++; Write-Host '1.1.51 check FAILED' }

# ---- 1.1.53: the token of the "Enable changes" sign-in is the one that is used (a token asked for again right after a new approval can lack the new permission); a renewed token is checked against what was approved; changes are not started with a token that lacks the permission; shorter failure lines; beta address of the authorization policy ----
$k3Save = @{}; foreach ($f in 'Write-AsoLog', 'Invoke-AsoBrowserSignIn', 'Invoke-AsoRefreshToken', 'ConvertFrom-AsoJwt', 'Get-AsoCustomer', 'Get-AsoToken') { $k3Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$global:k3Log = New-Object System.Collections.Generic.List[string]
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') [void]$global:k3Log.Add("[$Level] $Message") }
function global:ConvertFrom-AsoJwt([string]$Jwt) { try { $p = $Jwt.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }; [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json } catch { $null } }
function global:Get-AsoCustomer { param($id) $null }
# the real token function (an earlier section leaves a stand-in behind in a full run)
$k3Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'src/Core/Auth.ps1'), [ref]$null, [ref]$null); Set-Item 'function:global:Get-AsoToken' ([scriptblock]::Create(($k3Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AsoToken' }, $true)).Body.GetScriptBlock().ToString()))
$k3Jwt = { param($json) 'SECRETHEAD.' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)).TrimEnd('=').Replace('+', '-').Replace('/', '_') + '.SECRETSIG' }
$k3Tid = 'c0000000-0000-4000-8000-0000000000c3'; $k3T = [pscustomobject]@{ TenantId = $k3Tid; DisplayName = 'K3 Co'; Source = 'Direct'; Via = '' }
$global:k3Full = & $k3Jwt '{"upn":"admin@k3.example","scp":"Group.ReadWrite.All AdministrativeUnit.ReadWrite.All User.Read.All"}'
$global:k3Less = & $k3Jwt '{"upn":"admin@k3.example","scp":"Group.ReadWrite.All User.Read.All"}'
$global:k3Sign = [pscustomobject]@{ access_token = $global:k3Full; refresh_token = 'SECRETREFRESH1'; id_token = (& $k3Jwt "{`"preferred_username`":`"admin@k3.example`",`"tid`":`"$k3Tid`"}"); scope = 'https://graph.microsoft.com/Group.ReadWrite.All https://graph.microsoft.com/AdministrativeUnit.ReadWrite.All https://graph.microsoft.com/User.Read.All openid profile'; expires_in = 3600; client_id = [string]$script:AsoClients.GraphWrite }
function global:Invoke-AsoBrowserSignIn { $global:k3Sign }
$global:k3Ref = New-Object System.Collections.Generic.List[string]; $global:k3RefFn = { param($sc) throw 'not expected' }
function global:Invoke-AsoRefreshToken { param($Session, [string]$Client, [string]$Authority, [string]$Scope) [void]$global:k3Ref.Add($Scope); & $global:k3RefFn $Scope }
$k3Prev = $script:AsoHttpHandler; $script:AsoHttpHandler = $null; $k3Wait = $script:AsoTokenRetryWaitSec; $script:AsoTokenRetryWaitSec = 0
$k3St = Get-AsoAuthState; $k3Key = "GraphWrite|$k3Tid"; $k3St.Sessions.Remove($k3Key); $k3St.Tokens.Remove("$k3Key|graphwrite")
try {
    # a) after the sign-in its own token is used: no second token request, nothing missing
    [void](Connect-AsoTenantWrite -TenantId $k3Tid -Scopes @('AdministrativeUnit.ReadWrite.All'))
    $k3A = ((Get-AsoToken -Tenant $k3T -Resource graphwrite) -eq $global:k3Full) -and ($global:k3Ref.Count -eq 0) -and (@(Get-AsoWriteTokenGap -Tenant $k3T -Types @('Group')).Count -eq 0) -and ($null -eq (New-AsoNeedWrite @($k3T) @('Group'))) -and
        (@($global:k3Log | Where-Object { $_ -match '^\[INFO\] Changes for K3 Co \(Group\): account admin@k3\.example, .*permissions needed: Group\.ReadWrite\.All, AdministrativeUnit\.ReadWrite\.All - all in the sign-in$' }).Count -eq 1)
    # b) renewal: '.default' leaves the new permission out -> asked again by name, that token is used
    $k3St.Tokens.Remove("$k3Key|graphwrite"); $global:k3Ref.Clear()
    $global:k3RefFn = { param($sc) [pscustomobject]@{ access_token = $(if ($sc -match '\.default') { $global:k3Less } else { $global:k3Full }); refresh_token = 'SECRETREFRESH2'; expires_in = 3600 } }
    $k3B = ((Get-AsoToken -Tenant $k3T -Resource graphwrite) -eq $global:k3Full) -and ($global:k3Ref.Count -eq 2) -and ($global:k3Ref[0] -match '^https://graph\.microsoft\.com/\.default offline_access$') -and
        ($global:k3Ref[1] -match 'https://graph\.microsoft\.com/AdministrativeUnit\.ReadWrite\.All') -and ($global:k3Ref[1] -match ' offline_access$') -and ($global:k3Ref[1] -notmatch '\.default')
    # c) Microsoft keeps leaving it out: three requests at most, one warning, and no change is started
    $k3St.Tokens.Remove("$k3Key|graphwrite"); $global:k3Ref.Clear(); $global:k3Log.Clear()
    $global:k3RefFn = { param($sc) [pscustomobject]@{ access_token = $global:k3Less; refresh_token = 'SECRETREFRESH3'; expires_in = 3600 } }
    $k3Tok = Get-AsoToken -Tenant $k3T -Resource graphwrite; $k3Gap = @(Get-AsoWriteTokenGap -Tenant $k3T -Types @('Group'))
    $k3N1 = New-AsoNeedWrite @($k3T) @('Group'); $k3N2 = New-AsoNeedWrite @($k3T) @('Group') -SessionOnly
    $k3C = ($k3Tok -eq $global:k3Less) -and ($global:k3Ref.Count -eq 3) -and (($k3Gap -join ',') -eq 'AdministrativeUnit.ReadWrite.All') -and
        ($k3N1.ok -eq $false) -and ($k3N1.needsWrite -eq $true) -and ((@($k3N1.missing) -join ',') -eq 'AdministrativeUnit.ReadWrite.All') -and ($k3N2.ok -eq $false) -and ($k3N2.needsWrite -eq $false) -and ([string]$k3N2.error -match 'Nothing was changed for K3 Co: Microsoft approved AdministrativeUnit\.ReadWrite\.All but has not put it in the sign-in yet') -and
        (@($global:k3Log | Where-Object { $_ -match "^\[WARN\] The sign-in for changes of 'K3 Co' was renewed, but Microsoft left out permissions that were approved: AdministrativeUnit\.ReadWrite\.All\." }).Count -eq 1) -and
        (@($global:k3Log | Where-Object { $_ -match '^\[WARN\] Changes not started for K3 Co: the sign-in in use does not carry AdministrativeUnit\.ReadWrite\.All' }).Count -eq 2) -and (($global:k3Log -join ' ') -notmatch 'SECRET')
    # a type whose permission was never approved is left to the existing check (no new blocking)
    $k3C = $k3C -and (@(Get-AsoWriteTokenGap -Tenant $k3T -Types @('ConditionalAccessPolicy')).Count -eq 0)
    # d) ALSecuro's own write app (fixed permission list): asked with '.default' only
    $k3St.Sessions[$k3Key].ClientId = 'own-write-app'; $k3St.Tokens.Remove("$k3Key|graphwrite"); $global:k3Ref.Clear()
    [void](Get-AsoToken -Tenant $k3T -Resource graphwrite)
    $k3D = ($global:k3Ref.Count -eq 3) -and (@($global:k3Ref | Where-Object { $_ -notmatch '\.default' }).Count -eq 0)
} finally {
    $k3St.Sessions.Remove($k3Key); $k3St.Tokens.Remove("$k3Key|graphwrite"); $script:AsoHttpHandler = $k3Prev; $script:AsoTokenRetryWaitSec = $k3Wait
    foreach ($f in $k3Save.Keys) { if ($k3Save[$f]) { Set-Item "function:global:$f" $k3Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
}
# e) failure texts: Intune's wrapped answer is one sentence with a fitting hint; equal failures are counted, not repeated
$k3Inner = "{`r`n  `"_version`": 3,`r`n  `"Message`": `"Application is not authorized to perform this operation. Application must have one of the following scopes: DeviceManagementConfiguration.ReadWrite.All, DeviceManagementEndpointSecurity.ReadWrite.All - Operation ID (for customer support): 00000000-0000-0000-0000-000000000000 - Activity ID: 22f233d4 - Url: https://proxy.example/deviceManagement/configurationPolicies?api-version=5026-09-11`",`r`n  `"CustomApiErrorPhrase`": `"`"`r`n}"
$k3Raw = 'HTTP 403 POST https://graph.microsoft.com/beta/deviceManagement/configurationPolicies ' + (@{ error = @{ code = 'Forbidden'; message = $k3Inner } } | ConvertTo-Json -Compress)
$k3Err = $null; try { throw $k3Raw } catch { $k3Err = $_ }
$k3Txt = Get-AsoErrText $k3Err
$k3Sum = Format-AsoOutcomeSummary @([pscustomobject]@{ Name = 'A'; Outcome = 'Failed'; Detail = 'boom' }, [pscustomobject]@{ Name = 'B'; Outcome = 'Failed'; Detail = 'boom' }, [pscustomobject]@{ Name = 'C'; Outcome = 'Failed'; Detail = 'boom' }, [pscustomobject]@{ Name = 'D'; Outcome = 'Failed'; Detail = 'other' }, [pscustomobject]@{ Name = 'E'; Outcome = 'Created'; Detail = '' }) 'Result:'
$k3E = ($k3Txt -eq 'HTTP 403 on POST beta/deviceManagement/configurationPolicies - Forbidden: Application is not authorized to perform this operation. Application must have one of the following scopes: DeviceManagementConfiguration.ReadWrite.All, DeviceManagementEndpointSecurity.ReadWrite.All | Hint: the sign-in that was used does not carry the permission Microsoft names (DeviceManagementConfiguration.ReadWrite.All, DeviceManagementEndpointSecurity.ReadWrite.All). Start again: ALSecuro asks for the sign-in once more and uses that sign-in for the change.') -and
    ($k3Sum -eq '1 created, 4 failed. Why it failed: A: boom (same reason for 2 more); D: other')
# f) tenant settings: beta address of the authorization policy, the agent lifecycle list is read with the sign-in that changes it
$k3Api = Get-Content -Raw (Join-Path $root 'src/Server/Api.ps1'); $k3CfgRaw = Get-Content -Raw (Join-Path $root 'config/tenant-settings-apply.json')
$k3F = ($k3Api -match [regex]::Escape("if (`$s.beta -and `$spath -eq '/policies/authorizationPolicy') { `$spath = '/policies/authorizationPolicy/authorizationPolicy' }")) -and ($k3Api -match [regex]::Escape('-Uri $s.path -Beta:([bool]$s.beta) -Write:(-not $AsoArgs.Dry)')) -and
    ([regex]::Matches($k3CfgRaw, '"path":\s*"/policies/authorizationPolicy",\s*"beta":\s*true').Count -ge 2)
Write-Host ("1.1.53: sign-in token used, no second request={0}; renewal asks by name when a permission is left out={1}; still left out = 3 requests, warning, no change started, no token in the log={2}; own write app keeps .default={3}; failure texts={4}; settings addresses={5}" -f $k3A, $k3B, $k3C, $k3D, $k3E, $k3F)
if (-not ($k3A -and $k3B -and $k3C -and $k3D -and $k3E -and $k3F)) { $fail++; Write-Host '1.1.53 check FAILED' }

# ---- 1.2.0: changes for many customers - ONE partner sign-in for approved GDAP customers (memory only, ends by itself), readiness per customer, ready-only runs, pilot first, stop after 3 failed customers, sign-ins one at a time ----
$m2Save = @{}; foreach ($f in 'Write-AsoLog', 'Invoke-AsoBrowserSignIn', 'Invoke-AsoRefreshToken', 'ConvertFrom-AsoJwt', 'Get-AsoCustomer', 'Get-AsoToken', 'Test-AsoGdapWriteApp', 'Test-AsoGdapWriteApproved', 'Get-AsoEnforceAppId', 'Test-AsoGdapUsable', 'Add-AsoWebJob', 'Get-AsoRowsByIds', 'New-AsoNeedWriteFor', 'Connect-AsoTenantWrite', 'Send-AsoMessage', 'Reset-AsoDeleteGuard', 'Stop-AsoDemo') { $m2Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$global:m2Log = New-Object System.Collections.Generic.List[string]; $global:m2Jobs = New-Object System.Collections.Generic.List[object]
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') [void]$global:m2Log.Add("[$Level] $Message") }
function global:ConvertFrom-AsoJwt([string]$Jwt) { try { $p = $Jwt.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }; [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json } catch { $null } }
$m2Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'src/Core/Auth.ps1'), [ref]$null, [ref]$null); Set-Item 'function:global:Get-AsoToken' ([scriptblock]::Create(($m2Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AsoToken' }, $true)).Body.GetScriptBlock().ToString()))
$m2Jwt = { param($json) 'SECRETHEAD.' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)).TrimEnd('=').Replace('+', '-').Replace('/', '_') + '.SECRETSIG' }
$m2P = 'b0000000-0000-4000-8000-0000000000b2'; $m2Ca = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'; $m2Ga = '62e90394-69f5-4237-9190-012177145e10'
$m2Mk = { param($n, $src, $roles) $t = [pscustomobject]@{ TenantId = "a0000000-0000-4000-8000-00000000000$n"; DisplayName = "M2 $n"; Source = $src; Via = $(if ($src -eq 'GDAP') { $m2P } else { '' }); GdapStatus = $(if ($src -eq 'GDAP') { 'active' } else { '' }); GdapRoles = @($roles); GdapCheckedUtc = '2026-12-01T00:00:00Z'; SignedInAs = 'a@x.example' }; if ($src -eq 'GDAP') { $t | Add-Member GdapUserRoleIds @($roles); $t | Add-Member GdapUserRolesUtc '2026-12-02T00:00:00Z' }; $t }
$global:m2G1 = & $m2Mk 1 'GDAP' @($m2Ga); $global:m2G2 = & $m2Mk 2 'GDAP' @($m2Ga); $global:m2G3 = & $m2Mk 3 'GDAP' @($m2Ca); $global:m2D1 = & $m2Mk 4 'Direct' @(); $global:m2D2 = & $m2Mk 5 'Direct' @(); $global:m2D3 = & $m2Mk 6 'Direct' @(); $global:m2Demo = [pscustomobject]@{ TenantId = 'a0000000-0000-4000-8000-000000000007'; DisplayName = 'M2 demo'; Source = 'Demo'; Via = '' }
$global:m2All = @($global:m2G1, $global:m2G2, $global:m2G3, $global:m2D1, $global:m2D2, $global:m2D3, $global:m2Demo)
function global:Get-AsoCustomer { param($id) @($global:m2All | Where-Object { [string]$_.TenantId -eq [string]$id })[0] }
function global:Test-AsoGdapWriteApp { $true }
function global:Test-AsoGdapWriteApproved($Tenant) { [string]$Tenant.TenantId -ne [string]$global:m2G2.TenantId }
function global:Get-AsoEnforceAppId { 'own-write-app' }
function global:Test-AsoGdapUsable($Tenant) { $true }
function global:Send-AsoMessage { param($m) }
function global:Invoke-AsoBrowserSignIn { [pscustomobject]@{ access_token = (& $m2Jwt '{"scp":"x"}'); refresh_token = 'SECRETPARTNERREFRESH'; id_token = (& $m2Jwt "{`"preferred_username`":`"tech@partner.example`",`"tid`":`"$m2P`"}"); scope = 'x'; expires_in = 3600; client_id = 'own-write-app' } }
$global:m2Ref = New-Object System.Collections.Generic.List[string]
function global:Invoke-AsoRefreshToken { param($Session, [string]$Client, [string]$Authority, [string]$Scope) [void]$global:m2Ref.Add("$Authority|$([string]$Session.ClientId)"); [pscustomobject]@{ access_token = "SECRETTOKEN-$Authority"; refresh_token = 'SECRETPARTNERREFRESH'; expires_in = 3600 } }
$m2Prev = $script:AsoHttpHandler; $script:AsoHttpHandler = $null; $m2St = Get-AsoAuthState; $m2Pilot = $script:AsoPilot; $script:AsoPilot = @{}
foreach ($k in @($m2St.Sessions.Keys | Where-Object { [string]$_ -match '^GraphWrite' })) { $m2St.Sessions.Remove($k) }; foreach ($k in @($m2St.Tokens.Keys | Where-Object { [string]$_ -match '^GraphWrite' })) { $m2St.Tokens.Remove($k) }
try {
    # a) readiness before any sign-in for changes
    $m2R0 = @(Get-AsoChangeReadiness $global:m2All @('Group', 'ConditionalAccessPolicy')); $m2S0 = @{}; foreach ($r in $m2R0) { $m2S0[[string]$r.name] = $r }
    $m2A = ($m2S0['M2 1'].state -eq 'partner') -and ($m2S0['M2 2'].state -eq 'approve') -and ($m2S0['M2 3'].state -eq 'partner') -and ((@($m2S0['M2 3'].skipTypes) -join ',') -eq 'Group') -and ($m2S0['M2 4'].state -eq 'signin') -and ($m2S0['M2 demo'].state -eq 'ready') -and
        ((@(Get-AsoChangeReadiness @($global:m2G3) @('Group'))[0]).state -eq 'signin') -and ((@(Get-AsoChangeReadiness @($global:m2D1) @('ExoTransportRule'))[0]).state -eq 'ready') -and (-not (Test-AsoSignedIn -Tenant $global:m2G1 -Client GraphWrite))
    # b) ONE partner sign-in: tokens for approved GDAP customers only, asked from the customer's tenant with the write app; never for unapproved or direct customers; not saved
    [void](Connect-AsoPartnerWrite -PartnerTenantId $m2P -LoginHint 'tech@partner.example')
    $m2T1 = Get-AsoToken -Tenant $global:m2G1 -Resource graphwrite; $m2E2 = ''; try { [void](Get-AsoToken -Tenant $global:m2G2 -Resource graphwrite) } catch { $m2E2 = [string]$_.Exception.Message }; $m2E4 = ''; try { [void](Get-AsoToken -Tenant $global:m2D1 -Resource graphwrite) } catch { $m2E4 = [string]$_.Exception.Message }
    $m2R1 = @(Get-AsoChangeReadiness $global:m2All @('Group', 'ConditionalAccessPolicy')); $m2S1 = @{}; foreach ($r in $m2R1) { $m2S1[[string]$r.name] = $r }
    $m2B = ($m2T1 -eq "SECRETTOKEN-$($global:m2G1.TenantId)") -and (($global:m2Ref -join ',') -eq "$($global:m2G1.TenantId)|own-write-app") -and ($m2E2 -match '^NotSignedIn') -and ($m2E4 -match '^NotSignedIn') -and
        (Test-AsoSignedIn -Tenant $global:m2G1 -Client GraphWrite) -and (-not (Test-AsoSignedIn -Tenant $global:m2G2 -Client GraphWrite)) -and (-not (Test-AsoSignedIn -Tenant $global:m2D1 -Client GraphWrite)) -and
        (-not @((Get-AsoTokenCacheSessions).Keys | Where-Object { [string]$_ -match 'GraphWrite' }).Count) -and ($m2S1['M2 1'].state -eq 'ready') -and ($m2S1['M2 3'].state -eq 'partly') -and ($m2S1['M2 2'].state -eq 'approve') -and ($m2S1['M2 4'].state -eq 'signin')
    # c) ready-only split and pilot guard
    $m2Sp = Get-AsoReadySplit $global:m2All @('Group', 'ConditionalAccessPolicy')
    $m2G0 = Test-AsoPilotGuard ([pscustomobject]@{}) @($global:m2G1, $global:m2G3) 'delete'
    Set-AsoPilotDone 'delete' @([pscustomobject]@{ Outcome = 'Failed'; TenantId = 'p1' }); $m2G0b = Test-AsoPilotGuard ([pscustomobject]@{}) @($global:m2G1, $global:m2G3) 'delete'
    Set-AsoPilotDone 'delete' @([pscustomobject]@{ Outcome = 'Deleted'; TenantId = 'p1' }, [pscustomobject]@{ Outcome = 'Failed'; TenantId = 'p1' })
    $m2C = ((@($m2Sp.Run | Sort-Object) -join ',') -eq (@($global:m2G1.TenantId, $global:m2G3.TenantId, $global:m2Demo.TenantId) -join ',')) -and (@($m2Sp.Skip).Count -eq 4) -and ((@($m2Sp.SkipTypes[[string]$global:m2G3.TenantId].Types) -join ',') -eq 'Group') -and
        ($m2G0.needsPilot -eq $true) -and ($m2G0.error -match 'Run it for ONE customer first') -and ($m2G0b.needsPilot -eq $true) -and ($null -eq (Test-AsoPilotGuard ([pscustomobject]@{}) @($global:m2G1, $global:m2G3) 'delete')) -and ((Test-AsoPilotGuard ([pscustomobject]@{}) @($global:m2G1, $global:m2G3) 'undo').needsPilot -eq $true) -and
        ((Test-AsoPilotGuard ([pscustomobject]@{}) @([pscustomobject]@{ TenantId = 'p1'; Source = 'Direct' }, $global:m2G1) 'delete').needsPilot -eq $true) -and ($null -eq (Test-AsoPilotGuard ([pscustomobject]@{}) @($global:m2G1, $global:m2Demo) 'undo')) -and ($null -eq (Test-AsoPilotGuard ([pscustomobject]@{}) @($global:m2G1) 'undo'))
    # d) a delete that takes the ready customers only: the direct customer without a sign-in and the kind the GDAP roles do not cover are listed as not started, nothing is sent for them
    function global:Add-AsoWebJob { param([string]$Name, $Arguments, [scriptblock]$Script, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) [void]$global:m2Jobs.Add(@{ Name = $Name; Args = $Arguments; Script = $Script }); 1 }
    function global:New-AsoNeedWriteFor { param($Tenants, [string[]]$Types = @(), [switch]$SessionOnly) $null }
    $m2Row = { param($t, $type, $name) [pscustomobject]@{ Tenant = $t.DisplayName; TenantId = $t.TenantId; State = 'Present'; Type = $type; TypeTitle = $type; Section = 'x'; Name = $name; CurrentId = "id-$name"; Detail = ''; Info = ''; Restore = 'recreate'; Flag = '' } }
    $global:m2Rows = @((& $m2Row $global:m2G3 'NamedLocation' 'Loc3'), (& $m2Row $global:m2G3 'Group' 'Grp3'), (& $m2Row $global:m2D1 'NamedLocation' 'Loc4'))
    function global:Get-AsoRowsByIds { param($Ids) @($global:m2Rows) }
    $m2Del = Api-TenantDelete ([pscustomobject]@{ rowIds = @('x'); dry = $false; readyOnly = $true; confirmed = $true; typed = 'DELETE' }); $m2J = $global:m2Jobs[$global:m2Jobs.Count - 1]
    $m2NoPilot = Api-TenantDelete ([pscustomobject]@{ rowIds = @('x'); dry = $false; confirmed = $true; typed = 'DELETE' })   # both customers at once, another pilot customer: allowed only because 'delete' has a pilot record (p1)
    $script:AsoPilot = @{}; $m2Refused = Api-TenantDelete ([pscustomobject]@{ rowIds = @('x'); dry = $false; confirmed = $true; typed = 'DELETE' })
    $m2D = ($m2Del.ok -eq $true) -and ($m2J.Name -eq 'Delete policies') -and (@($m2J.Args.Groups).Count -eq 1) -and ([string]$m2J.Args.Groups[0].Tenant.TenantId -eq [string]$global:m2G3.TenantId) -and ((@($m2J.Args.Groups[0].Rows | ForEach-Object { $_.Name }) -join ',') -eq 'Loc3') -and
        (@($m2J.Args.NotRun).Count -eq 2) -and (@($m2J.Args.NotRun | Where-Object { $_.Name -eq 'Loc4' -and $_.Outcome -eq 'Skipped' -and $_.Detail -match '^Not started: customer not ready - Sign in with an admin of the customer' }).Count -eq 1) -and (@($m2J.Args.NotRun | Where-Object { $_.Name -eq 'Grp3' -and $_.Detail -match 'Not covered by your GDAP roles: Group \(needs Groups Administrator or User Administrator\)' }).Count -eq 1) -and
        ($m2NoPilot.ok -eq $true) -and ($m2Refused.needsPilot -eq $true)
    # e) a run stops after 3 customers in a row failed completely; a success in between starts the count again
    $m2H = New-AsoRunHalt; $m2F = @([pscustomobject]@{ Outcome = 'Failed' }); $m2Ok = @([pscustomobject]@{ Outcome = 'Failed' }, [pscustomobject]@{ Outcome = 'Created' })
    Step-AsoRunHalt $m2H 't1' $m2F; Step-AsoRunHalt $m2H 't2' $m2F; Step-AsoRunHalt $m2H 't3' $m2Ok; Step-AsoRunHalt $m2H 't4' $m2F; Step-AsoRunHalt $m2H 't4' $m2F; Step-AsoRunHalt $m2H 't5' $m2F; $m2Mid = [bool]$m2H.Halt
    Step-AsoRunHalt $m2H 't6' @([pscustomobject]@{ Outcome = 'Skipped' }); Step-AsoRunHalt $m2H 't6' $m2F
    $m2E = (-not $m2Mid) -and $m2H.Halt -and (@($global:m2Log | Where-Object { $_ -match '^\[WARN\] The run was stopped: 3 customers in a row failed completely' }).Count -eq 1)
    # f) sign-ins: GDAP customers share the partner sign-in (no new job while it is alive); several other customers are asked one at a time, a failure does not stop the queue, Cancel does
    $global:m2Jobs.Clear(); $global:m2Asked = New-Object System.Collections.Generic.List[string]; $global:m2Mode = 'fail2'
    function global:Connect-AsoTenantWrite { param([string]$TenantId, [string[]]$Scopes = @(), [string]$LoginHint = '') [void]$global:m2Asked.Add($TenantId); if ($global:m2Mode -eq 'fail2' -and $TenantId -eq $global:m2D2.TenantId) { throw 'AADSTS50105: boom' }; if ($global:m2Mode -eq 'cancel' -and $TenantId -eq $global:m2D1.TenantId) { throw 'Sign-in cancelled.' }; 'a@x.example' }
    $m2W = Invoke-AsoApi -Method 'POST' -Path 'writesignin' -Body ([pscustomobject]@{ tenantIds = @($global:m2G1.TenantId, $global:m2G3.TenantId, $global:m2D1.TenantId, $global:m2D2.TenantId, $global:m2D3.TenantId); scopes = @('Group.ReadWrite.All'); confirmed = $true }) -Query @{}
    $m2Q = @($global:m2Jobs | Where-Object { $_.Name -eq 'Enable changes: 3 customers' })[0]; $m2QErr = ''; $AsoArgs = $m2Q.Args; try { & $m2Q.Script } catch { $m2QErr = [string]$_.Exception.Message }
    $m2Ask1 = @($global:m2Asked); $global:m2Asked.Clear(); $global:m2Mode = 'cancel'; $m2QErr2 = ''; try { & $m2Q.Script } catch { $m2QErr2 = [string]$_.Exception.Message }
    Disconnect-AsoPartnerWrite $m2P 'test'; $global:m2Jobs.Clear()
    [void](Invoke-AsoApi -Method 'POST' -Path 'writesignin' -Body ([pscustomobject]@{ tenantIds = @($global:m2G1.TenantId, $global:m2G3.TenantId); scopes = @('Group.ReadWrite.All'); confirmed = $true }) -Query @{})
    $m2Fq1 = ($m2W.ok -eq $true) -and ($null -ne $m2Q)
    $m2Fq2 = (($m2Ask1 -join ',') -eq (@($global:m2D1.TenantId, $global:m2D2.TenantId, $global:m2D3.TenantId) -join ','))
    $m2Fq3 = ($m2QErr -match '^Not signed in for 1 of 3 customer\(s\) - M2 5: AADSTS50105: boom$')
    $m2Fq4 = ((@($global:m2Asked.ToArray()) -join ',') -eq [string]$global:m2D1.TenantId) -and ($m2QErr2 -match '^Not signed in for 3 of 3') -and ($m2QErr2 -match 'M2 6: not asked \(cancelled before\)')
    $m2JobN = @($global:m2Jobs.ToArray()); $m2Fq5 = ($m2JobN.Count -eq 1) -and ([string]$m2JobN[0].Name -eq 'Enable changes for GDAP customers') -and ([string]$m2JobN[0].Args.P -eq $m2P)
    $m2Fq = $m2Fq1 -and $m2Fq2 -and $m2Fq3 -and $m2Fq4 -and $m2Fq5; if (-not $m2Fq) { Write-Host ("  f parts: {0} {1} {2} {3} {4} | asked1={5} | err={6} | err2={7} | jobs={8}" -f $m2Fq1, $m2Fq2, $m2Fq3, $m2Fq4, $m2Fq5, ($m2Ask1 -join ','), $m2QErr, $m2QErr2, (@($m2JobN | ForEach-Object { $_.Name }) -join ';')) }
    # g) the partner sign-in ends by itself and its customer tokens go with it; "end the sign-ins for changes" removes everything for changes and nothing else
    [void](Connect-AsoPartnerWrite -PartnerTenantId $m2P); [void](Get-AsoToken -Tenant $global:m2G1 -Resource graphwrite)
    $m2St.Sessions["GraphWritePartner|$m2P"].LastUsed = (Get-Date).AddMinutes(-61); $m2Ex = ''; try { [void](Get-AsoToken -Tenant $global:m2G1 -Resource graphwrite) } catch { $m2Ex = [string]$_.Exception.Message }
    $m2Gone = (-not $m2St.Sessions.ContainsKey("GraphWritePartner|$m2P")) -and (-not $m2St.Tokens.ContainsKey("GraphWrite|$($global:m2G1.TenantId)|graphwrite"))
    [void](Connect-AsoPartnerWrite -PartnerTenantId $m2P); $m2St.Sessions['Graph|keepme'] = @{ RefreshToken = 'r' }; $m2N = Disconnect-AsoWrite
    $m2Gx = ($m2Ex -match '^NotSignedIn') -and $m2Gone -and ($m2N -eq 1) -and $m2St.Sessions.ContainsKey('Graph|keepme') -and (@($global:m2Log | Where-Object { $_ -match 'has ended: no change used it for 60 minutes' }).Count -eq 1) -and (($global:m2Log -join ' ') -notmatch 'SECRET')
} finally {
    $m2St.Sessions.Remove('Graph|keepme'); foreach ($k in @($m2St.Sessions.Keys | Where-Object { [string]$_ -match '^GraphWrite' })) { $m2St.Sessions.Remove($k) }; foreach ($k in @($m2St.Tokens.Keys | Where-Object { [string]$_ -match '^GraphWrite' })) { $m2St.Tokens.Remove($k) }
    $script:AsoHttpHandler = $m2Prev; $script:AsoPilot = $m2Pilot
    foreach ($f in $m2Save.Keys) { if ($m2Save[$f]) { Set-Item "function:global:$f" $m2Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
}
# h) GUI wiring and the setting
$m2Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js')
$m2Hh = ($m2Js -match 'function manyGate\(ids, types, verb, opts\)') -and ([regex]::Matches($m2Js, 'manyGate\(manyIds, ').Count -eq 4) -and ([regex]::Matches($m2Js, 'manyRun\(g, ').Count -eq 5) -and ($m2Js -match "With more than one customer the preview runs first") -and ($m2Js -match '300000 \* Math\.max\(1, \(ids \|\| \[\]\)\.length\)') -and ([int](Get-AsoConfig).changes.partnerSignInMinutes -eq 60)
Write-Host ("1.2.0: readiness before sign-in={0}; one partner sign-in (approved GDAP only, not saved)={1}; ready-only split + pilot guard={2}; ready-only delete lists what was not started={3}; stop after 3 failed customers={4}; sign-ins one at a time, GDAP shared={5}; partner sign-in ends by itself, end all, no token in the log={6}; GUI wiring + setting={7}" -f $m2A, $m2B, $m2C, $m2D, $m2E, $m2Fq, $m2Gx, $m2Hh)
if (-not ($m2A -and $m2B -and $m2C -and $m2D -and $m2E -and $m2Fq -and $m2Gx -and $m2Hh)) { $fail++; Write-Host '1.2.0 check FAILED' }

# ---- 1.3.0: customer groups (own, by licence, by route), backup status per customer, one result per customer with "run again for the customers left" ----
$g3Save = @{}; foreach ($f in 'Write-AsoLog', 'Get-AsoCustomers', 'Get-AsoBackupFileList') { $g3Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$g3Old = Get-AsoLocalSetting 'customerGroups' $null
$global:g3Cust = @(1..4 | ForEach-Object { [pscustomobject]@{ TenantId = "c0000000-0000-4000-8000-00000000000$_"; DisplayName = "G3 $_"; Source = $(if ($_ -eq 4) { 'Demo' } elseif ($_ -eq 3) { 'GDAP' } else { 'Direct' }) } })
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') }
function global:Get-AsoCustomers { @($global:g3Cust) }
try {
    Set-AsoLocalSetting 'customerGroups' @()
    $g3A = Invoke-AsoApi -Method 'POST' -Path 'groups/save' -Body ([pscustomobject]@{ id = ''; name = '  Pilot customers '; members = @($global:g3Cust[0].TenantId.ToUpper(), $global:g3Cust[1].TenantId, $global:g3Cust[1].TenantId) }) -Query @{}
    $g3Dup = Invoke-AsoApi -Method 'POST' -Path 'groups/save' -Body ([pscustomobject]@{ id = ''; name = 'pilot CUSTOMERS'; members = @() }) -Query @{}
    $g3BadN = Invoke-AsoApi -Method 'POST' -Path 'groups/save' -Body ([pscustomobject]@{ id = ''; name = '<script>'; members = @() }) -Query @{}
    $g3BadM = Invoke-AsoApi -Method 'POST' -Path 'groups/save' -Body ([pscustomobject]@{ id = ''; name = 'Other'; members = @('not-a-customer') }) -Query @{}
    $g3Ren = Invoke-AsoApi -Method 'POST' -Path 'groups/save' -Body ([pscustomobject]@{ id = $g3A.id; name = 'Wave 1'; members = @($global:g3Cust[1].TenantId, $global:g3Cust[2].TenantId) }) -Query @{}
    $g3M = @(Get-AsoManualGroups)
    $g3One = ($g3A.ok -eq $true) -and ($g3A.id -match '^g[0-9a-f]{12}$') -and ($g3Dup.ok -eq $false) -and ($g3Dup.error -match 'already exists') -and ($g3BadN.ok -eq $false) -and ($g3BadM.ok -eq $false) -and ($g3BadM.error -match 'Unknown customer') -and ($g3Ren.ok -eq $true) -and ($g3M.Count -eq 1) -and ($g3M[0].name -eq 'Wave 1') -and ((@($g3M[0].members) -join ',') -eq "$($global:g3Cust[1].TenantId),$($global:g3Cust[2].TenantId)")
    # automatic groups from the rows the GUI already has: by licence (first part of the plan), by route; demo customers only in "Demo customers"
    $g3Rows = @([pscustomobject]@{ tenantId = $global:g3Cust[0].TenantId; plan = 'Business Premium + Defender for Office 365 P2'; source = 'Direct' }, [pscustomobject]@{ tenantId = $global:g3Cust[1].TenantId; plan = 'Business Premium'; source = 'Direct' }, [pscustomobject]@{ tenantId = $global:g3Cust[2].TenantId; plan = ''; source = 'GDAP' }, [pscustomobject]@{ tenantId = $global:g3Cust[3].TenantId; plan = 'E5'; source = 'Demo' })
    $g3G = [object[]](Get-AsoGroupRows $g3Rows); $g3By = @{}; foreach ($g in $g3G) { $g3By[[string]$g.id] = $g }
    $g3Two = ($g3G[0].kind -eq 'manual') -and (@($g3By['lic:Business Premium'].members).Count -eq 2) -and (@($g3By['lic:Licence not read yet'].members).Count -eq 1) -and (-not $g3By.ContainsKey('lic:E5')) -and (@($g3By['route:GDAP'].members).Count -eq 1) -and (@($g3By['route:Direct'].members).Count -eq 2) -and (@($g3By['route:Demo'].members).Count -eq 1)
    # a removed customer is no member any more; deleting a group leaves the customers alone
    $global:g3Cust = @($global:g3Cust | Where-Object { $_.DisplayName -ne 'G3 3' }); $g3After = @(Get-AsoManualGroups)[0]
    $g3Del = Invoke-AsoApi -Method 'POST' -Path 'groups/delete' -Body ([pscustomobject]@{ id = $g3A.id }) -Query @{}; $g3Del2 = Invoke-AsoApi -Method 'POST' -Path 'groups/delete' -Body ([pscustomobject]@{ id = $g3A.id }) -Query @{}
    $g3Three = (@($g3After.members).Count -eq 1) -and ($g3Del.ok -eq $true) -and ($g3Del.message -match 'customers are unchanged') -and ($g3Del2.ok -eq $false) -and (@(Get-AsoManualGroups).Count -eq 0) -and (@($global:g3Cust).Count -eq 3)
    # backup status: newest file per customer, no backup = -1
    function global:Get-AsoBackupFileList($Tenant) { if ($Tenant.DisplayName -eq 'G3 1') { [pscustomobject]@{ LastWriteTime = (Get-Date).AddDays(-40) }; [pscustomobject]@{ LastWriteTime = (Get-Date).AddDays(-3).AddMinutes(-5) } } }
    $g3Bk = Invoke-AsoApi -Method 'GET' -Path 'backups/status' -Body $null -Query @{}; $g3B1 = @($g3Bk.rows | Where-Object { $_.name -eq 'G3 1' })[0]; $g3B2 = @($g3Bk.rows | Where-Object { $_.name -eq 'G3 2' })[0]
    $g3Four = ($g3Bk.ok -eq $true) -and ($g3B1.days -eq 3) -and ($g3B2.days -eq -1) -and ($g3B2.last -eq '')
} finally {
    Set-AsoLocalSetting 'customerGroups' $(if ($null -ne $g3Old) { @($g3Old) } else { @() })
    foreach ($f in $g3Save.Keys) { if ($g3Save[$f]) { Set-Item "function:global:$f" $g3Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
}
$g3Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js')
$g3Five = ([regex]::Matches($g3Js, 'groupBar\(function').Count -eq 2) -and ($g3Js -match 'function openGroupEditor\(g\)') -and ([regex]::Matches($g3Js, 'runRetryBar\(r\.rows, ').Count -eq 3) -and ($g3Js -match "lastRunNote\('deploy'") -and ($g3Js -match "lastRunNote\('delete'") -and ($g3Js -match "noPilot: !!W\.retryNoPilot") -and ($g3Js -match 'Whole runs:') -and ($g3Js -match "'backups/status'")
Write-Host ("1.3.0: own groups saved / renamed / validated={0}; automatic groups by licence and route={1}; removed customer leaves, group delete keeps customers={2}; backup status per customer={3}; GUI wiring={4}" -f $g3One, $g3Two, $g3Three, $g3Four, $g3Five)
if (-not ($g3One -and $g3Two -and $g3Three -and $g3Four -and $g3Five)) { $fail++; Write-Host '1.3.0 check FAILED' }

# ---- 1.3.1: baseline check (read-only) - items from the package plan and the tenant-wide settings, new since the last check, accepted deviations, unreadable customers, schedule ----
$b1Save = @{}; foreach ($f in 'Write-AsoLog', 'Get-AsoCustomers', 'Get-AsoCustomer', 'Get-AsoLiveTenants', 'New-AsoNeedScopes', 'Add-AsoWebJob', 'Get-AsoBaselineItems', 'Get-AsoToken', 'Test-AsoNeedSignIn', 'Get-AsoConfig', 'Send-AsoMessage', 'Stop-AsoDemo') { $b1Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$global:b1T = [pscustomobject]@{ TenantId = 'd0000000-0000-4000-8000-000000000001'; DisplayName = 'B1 one'; Source = 'Direct' }; $global:b1U = [pscustomobject]@{ TenantId = 'd0000000-0000-4000-8000-000000000002'; DisplayName = 'B1 two'; Source = 'Direct' }
$global:b1Log = New-Object System.Collections.Generic.List[string]; $global:b1Jobs = New-Object System.Collections.Generic.List[object]; $global:b1Tok = New-Object System.Collections.Generic.List[string]
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') [void]$global:b1Log.Add("[$Level] $Message") }
function global:Get-AsoCustomers { @($global:b1T, $global:b1U) }
function global:Get-AsoCustomer { param($id) @(@($global:b1T, $global:b1U) | Where-Object { [string]$_.TenantId -eq [string]$id })[0] }
function global:Send-AsoMessage { param($m) }
function global:Stop-AsoDemo { }
$b1Tick = $script:BaselineTick; $b1Not = $script:BaselineNotice; $b1Act = $script:ActiveJobs
try {
    foreach ($t in $global:b1T, $global:b1U) { Remove-Item -LiteralPath (Get-AsoBaselineCheckFile $t) -ErrorAction SilentlyContinue }
    # a) items: plan rows + setting rows; what is not part of the baseline for this customer is left out
    $b1Plan = @([pscustomobject]@{ Type = 'ConditionalAccessPolicy'; Name = 'CA001'; State = 'InDesiredState'; Family = 'ca'; Tier = 'BP'; Detail = '' }, [pscustomobject]@{ Type = 'ConditionalAccessPolicy'; Name = 'CA002'; State = 'Missing'; Family = 'ca'; Tier = 'BP'; Detail = 'not found' }, [pscustomobject]@{ Type = 'windows'; Name = 'Windows'; State = 'Skipped'; Family = 'windows'; Tier = ''; Detail = 'no licence' }, [pscustomobject]@{ Type = 'DeviceConfig'; Name = 'Win-1'; State = 'Unreadable'; Family = 'windows'; Tier = 'BP'; Detail = '403' })
    $b1Set = @([pscustomobject]@{ Key = 'guestInvite'; Setting = 'Guest invitations'; Status = 'Drift'; Current = 'Everyone'; Expected = 'Admins' }, [pscustomobject]@{ Key = 'smtpAuth'; Setting = 'SMTP AUTH'; Status = 'OK'; Current = 'Off' }, [pscustomobject]@{ Key = ''; Setting = 'x'; Status = 'Drift' })
    $b1I = [object[]](ConvertTo-AsoBaselineItems -PlanRows $b1Plan -SettingRows $b1Set)
    $b1A = ($b1I.Count -eq 5) -and ((@($b1I | ForEach-Object { $_.state }) -join ',') -eq 'InPlace,Missing,Unreadable,Different,InPlace') -and ($b1I[1].key -eq 'conditionalaccesspolicy|ca002') -and ($b1I[3].key -eq 'setting|guestinvite') -and ($b1I[3].detail -match 'Now: Everyone - recommended: Admins')
    # b) first check: nothing is "new"; second check with one more deviation: that one is new; accepted ones are not open and not new
    $b1D1 = Save-AsoBaselineCheck -Tenant $global:b1T -Items $b1I
    $b1I2 = $b1I + [pscustomobject]@{ key = 'conditionalaccesspolicy|ca003'; type = 'ConditionalAccessPolicy'; name = 'CA003'; family = 'ca'; tier = 'BP'; state = 'Missing'; detail = '' }
    $b1D2 = Save-AsoBaselineCheck -Tenant $global:b1T -Items $b1I2
    $b1Acc = Set-AsoBaselineAccepted -Tenant $global:b1T -Keys @('setting|guestinvite', 'not-in-the-result', 'deviceconfig|win-1') -On $true -Note 'customer decision'
    $b1D3 = Get-AsoBaselineCheck $global:b1T; $b1D4 = Save-AsoBaselineCheck -Tenant $global:b1T -Items $b1I2
    $b1Back = Set-AsoBaselineAccepted -Tenant $global:b1T -Keys @('setting|guestinvite') -On $false; $b1D5 = Get-AsoBaselineCheck $global:b1T
    $b1B = ($b1D1.counts.new -eq 0) -and ($b1D1.counts.missing -eq 1) -and ($b1D1.counts.different -eq 1) -and ($b1D1.counts.unreadable -eq 1) -and ($b1D1.counts.inPlace -eq 2) -and ($b1D2.counts.new -eq 1) -and (@($b1D2.items | Where-Object { $_.new }).Count -eq 1) -and (@($b1D2.items | Where-Object { $_.new })[0].name -eq 'CA003') -and
        ($b1Acc -eq 1) -and ($b1D3.counts.accepted -eq 1) -and ($b1D3.counts.different -eq 0) -and ($b1D4.counts.accepted -eq 1) -and ($b1D4.counts.new -eq 0) -and ($b1D4.counts.missing -eq 2) -and (@($b1D4.items | Where-Object { $_.accepted })[0].note -eq 'customer decision') -and ($b1Back -eq 1) -and ($b1D5.counts.accepted -eq 0) -and ($b1D5.counts.different -eq 1)
    # c) a customer that cannot be read keeps its last result and carries the error - it is never shown as in place
    $b1E = Save-AsoBaselineCheck -Tenant $global:b1T -ErrorText 'NotSignedIn: sign in again'; $b1E2 = Save-AsoBaselineCheck -Tenant $global:b1U -ErrorText 'no repository'
    $b1Api = Api-Baseline; $b1R1 = @($b1Api.rows | Where-Object { $_.name -eq 'B1 one' })[0]; $b1R2 = @($b1Api.rows | Where-Object { $_.name -eq 'B1 two' })[0]
    $b1C = ($b1E.error -match 'NotSignedIn') -and (@($b1E.items).Count -eq 4) -and ([string]$b1E.checkedUtc -eq [string]$b1D4.checkedUtc) -and ($b1R1.checkedUtc -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') -and ($b1R1.error -match 'NotSignedIn') -and ($b1R1.missing -eq 2) -and ($b1R2.checkedUtc -eq '') -and ($null -eq $b1R2.inPlace) -and ($b1R2.error -eq 'no repository') -and ($b1Api.hours -eq 24)
    # d) the job: reads with the read sign-in only (a token for changes is never asked), one customer failing does not stop the next, the notice counts customers with new deviations
    function global:Add-AsoWebJob { param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) [void]$global:b1Jobs.Add(@{ Name = $Name; Args = $Arguments; Script = $Script; OnDone = $OnDone; Quiet = [bool]$Quiet }); 1 }
    function global:Get-AsoToken { param($Tenant, [string]$Resource = 'graph') [void]$global:b1Tok.Add($Resource); 'demo-token' }
    function global:Get-AsoBaselineItems { param($Tenant, [scriptblock]$OnProgress) [void](Get-AsoToken -Tenant $Tenant -Resource graph); if ($Tenant.DisplayName -eq 'B1 two') { throw 'boom' }; $global:b1Items }
    function global:Test-AsoNeedSignIn { param($t) @() }
    function global:New-AsoNeedScopes { param($Tenants, [string[]]$Sections) $null }
    $global:b1Items = $b1I2 + [pscustomobject]@{ key = 'conditionalaccesspolicy|ca004'; type = 'ConditionalAccessPolicy'; name = 'CA004'; family = 'ca'; tier = 'BP'; state = 'Missing'; detail = '' }
    $script:BaselineNotice = @{ seq = 3; text = '' }; $script:ActiveJobs = @()
    $b1Go = Api-BaselineCheck ([pscustomobject]@{ tenantIds = @($global:b1T.TenantId, $global:b1U.TenantId) }); $b1J = $global:b1Jobs[0]; $AsoArgs = $b1J.Args; $b1Out = @(& $b1J.Script); $b1Sum = & $b1J.OnDone ([pscustomobject]@{ Output = $b1Out }) $null
    $b1Dd = ($b1Go.ok -eq $true) -and ($b1J.Name -eq 'Baseline check') -and ($b1Out.Count -eq 2) -and ($b1Out[0].New -eq 1) -and ($b1Out[1].Error -match 'boom') -and (@($global:b1Tok | Where-Object { $_ -match 'write' }).Count -eq 0) -and ($script:BaselineNotice.seq -eq 4) -and ($script:BaselineNotice.text -match '^1 customer\(s\) have new deviations from the baseline: B1 one') -and
        ($b1Sum -match '2 customer\(s\) checked, 1 with deviations, 1 with new ones, 1 could not be read\. Nothing was changed\.') -and ((Get-AsoBaselineCheck $global:b1U).error -match 'boom')
    # e) schedule: not within 15 minutes of the last round, not while another job runs, 0 = off, only customers whose last try is older than the interval, never one that would need a sign-in or approval
    function global:Get-AsoLiveTenants { @($global:b1T, $global:b1U) }
    $global:b1Jobs.Clear(); $b1Now = Get-Date
    $script:BaselineTick = $b1Now.AddMinutes(-5); Invoke-AsoBaselineSchedule $b1Now; $b1S1 = $global:b1Jobs.Count
    $script:BaselineTick = $b1Now.AddMinutes(-20); Invoke-AsoBaselineSchedule $b1Now; $b1S2 = $global:b1Jobs.Count   # both were tried just now: nothing is due
    foreach ($t in $global:b1T, $global:b1U) { $f = Get-AsoBaselineCheckFile $t; $d = Read-AsoJson $f; $d.triedUtc = (Get-Date).ToUniversalTime().AddHours(-30).ToString('yyyy-MM-ddTHH:mm:ssZ'); Save-AsoJson -Object $d -Path $f -Depth 6 }
    $script:BaselineTick = $b1Now.AddMinutes(-20); $script:ActiveJobs = @([pscustomobject]@{ Name = 'Apply configuration'; Info = @{ quiet = $false } }); Invoke-AsoBaselineSchedule $b1Now; $b1S3 = $global:b1Jobs.Count
    $script:ActiveJobs = @(); function global:New-AsoNeedScopes { param($Tenants, [string[]]$Sections) if (@($Tenants)[0].DisplayName -eq 'B1 two') { @{ needsScopes = $true } } }
    $script:BaselineTick = $b1Now.AddMinutes(-20); Invoke-AsoBaselineSchedule $b1Now; $b1S4 = $global:b1Jobs.Count; $b1SJ = $global:b1Jobs[0]
    $b1Cfg = $b1Save['Get-AsoConfig']; function global:Get-AsoConfig { [pscustomobject]@{ baselineCheck = [pscustomobject]@{ hours = 0 }; refresh = [pscustomobject]@{} } }
    $global:b1Jobs.Clear(); $script:BaselineTick = $b1Now.AddMinutes(-20); Invoke-AsoBaselineSchedule $b1Now; $b1S5 = $global:b1Jobs.Count
    $b1Ee = ($b1S1 -eq 0) -and ($b1S2 -eq 0) -and ($b1S3 -eq 0) -and ($b1S4 -eq 1) -and $b1SJ.Quiet -and (@($b1SJ.Args.Tenants).Count -eq 1) -and ($b1SJ.Args.Tenants[0].DisplayName -eq 'B1 one') -and ($b1S5 -eq 0)
} finally {
    foreach ($t in $global:b1T, $global:b1U) { Remove-Item -LiteralPath (Get-AsoBaselineCheckFile $t) -ErrorAction SilentlyContinue }
    $script:BaselineTick = $b1Tick; $script:BaselineNotice = $b1Not; $script:ActiveJobs = $b1Act
    foreach ($f in $b1Save.Keys) { if ($b1Save[$f]) { Set-Item "function:global:$f" $b1Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
}
$b1Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js'); $b1Src = Get-Content -Raw (Join-Path $root 'src/Packages/BaselineCheck.ps1')
$b1F = ($b1Js -match 'function baselineCard\(\)') -and ($b1Js -match "m\.appendChild\(baselineCard\(\)\)") -and ($b1Js -match "'baseline/accept'") -and ($b1Js -match 'Deploy what is missing') -and ($b1Src -notmatch 'graphwrite|-Write\b|Invoke-AsoGraph[^\r\n]*(POST|PATCH|DELETE|PUT)') -and ([double](Get-AsoConfig).baselineCheck.hours -eq 24)
Write-Host ("1.3.1: baseline items={0}; new since last check + accepted={1}; unreadable keeps last result={2}; job reads only, notice={3}; schedule rules={4}; GUI + read-only source={5}" -f $b1A, $b1B, $b1C, $b1Dd, $b1Ee, $b1F)
if (-not ($b1A -and $b1B -and $b1C -and $b1Dd -and $b1Ee -and $b1F)) { $fail++; Write-Host '1.3.1 check FAILED' }

# ---- 1.3.2: change report (HTML + CSV from the restore points on this PC, nothing read from Microsoft), playbook in Documentation ----
$c2Save = @{}; foreach ($f in 'Write-AsoLog', 'Api-History') { $c2Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') }
$c2Dir = Join-Path (Get-AsoSubDir 'reports') 'changes'; $c2Tmp = Join-Path (Get-AsoDataDir) 'c2-test'; New-Item -ItemType Directory -Path $c2Tmp -Force | Out-Null; $c2Hist = $script:HistIndex
try {
    $c2F1 = Join-Path $c2Tmp 'restorepoint-1.json'; $c2F2 = Join-Path $c2Tmp 'restorepoint-2.json'; $c2F3 = Join-Path $c2Tmp 'other.json'
    Save-AsoJson -Path $c2F1 -Depth 6 -Object ([ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = 't1'; tenantName = 'C2 <One>'; createdUtc = '2026-12-01T10:00:00Z'; snapshot = 'ALSO Conditional Access BP'; created = @([ordered]@{ type = 'ConditionalAccessPolicy'; name = '=HYPERLINK("x")' }, [ordered]@{ type = 'Indicator'; name = 'Batch'; ids = @('a', 'b', 'c') }); updated = @([ordered]@{ type = 'Setting'; name = 'Guest <b>invite</b>'; undoneUtc = '2026-12-02T08:00:00Z' }); deleted = @() })
    Save-AsoJson -Path $c2F2 -Depth 6 -Object ([ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = 't2'; tenantName = 'C2 Two'; createdUtc = '2026-12-01T10:05:00Z'; snapshot = ''; created = @(); updated = @(); deleted = @([ordered]@{ type = 'Group'; name = 'Old group' }) })
    Save-AsoJson -Path $c2F3 -Depth 4 -Object ([ordered]@{ schema = 'something-else'; created = @([ordered]@{ type = 'x'; name = 'y' }) })
    $c2En = @([pscustomobject]@{ Tenant = [pscustomobject]@{ DisplayName = 'C2 <One>' }; File = $c2F1 }, [pscustomobject]@{ Tenant = $null; File = $c2F2 }, [pscustomobject]@{ Tenant = $null; File = $c2F3 }, [pscustomobject]@{ Tenant = $null; File = (Join-Path $c2Tmp 'missing.json') })
    $c2Rows = [object[]](Get-AsoChangeReportRows $c2En)
    $c2A = ($c2Rows.Count -eq 4) -and (@($c2Rows | Where-Object { $_.Item -eq 'Batch (3 items)' }).Count -eq 1) -and (@($c2Rows | Where-Object { $_.Action -eq 'Changed' -and $_.Undone })).Count -eq 1 -and (@($c2Rows | Where-Object { $_.Customer -eq 'C2 Two' -and $_.Action -eq 'Deleted' -and $_.Run -eq 'Deployment' }).Count -eq 1)
    $c2R = New-AsoChangeReport -Entries $c2En; $c2Html = Get-Content -Raw (Join-Path $c2Dir $c2R.Html); $c2Csv = Get-Content -Raw (Join-Path $c2Dir $c2R.Csv)
    $c2B = ($c2R.Items -eq 4) -and ($c2R.Customers -eq 2) -and ($c2Html -match 'C2 &lt;One&gt;') -and ($c2Html -notmatch '<b>invite</b>') -and ($c2Html -match 'Guest &lt;b&gt;invite&lt;/b&gt;') -and ($c2Html -notmatch '<script') -and ($c2Csv -match "'=HYPERLINK") -and ($c2Csv -match '"Customer","When","Run","Action","Type","Item","Undone"')
    $c2Empty = ''; try { [void](New-AsoChangeReport -Entries @([pscustomobject]@{ Tenant = $null; File = $c2F3 })) } catch { $c2Empty = [string]$_.Exception.Message }
    # route: only ids from the history list are used; unknown or malformed ids give no file
    $c2Id = 'a' * 40; $script:HistIndex = @{ $c2Id = @{ Tenant = [pscustomobject]@{ DisplayName = 'C2 <One>' }; File = $c2F1 } }; function global:Api-History { @{ ok = $true; rows = @() } }
    $c2Ok = Invoke-AsoApi -Method 'POST' -Path 'changereport' -Body ([pscustomobject]@{ ids = @($c2Id) }) -Query @{}
    $c2Bad = Invoke-AsoApi -Method 'POST' -Path 'changereport' -Body ([pscustomobject]@{ ids = @('../../etc/passwd', ('b' * 40)) }) -Query @{}; $c2None = Invoke-AsoApi -Method 'POST' -Path 'changereport' -Body ([pscustomobject]@{ ids = @('nope') }) -Query @{}
    $c2List = Invoke-AsoApi -Method 'GET' -Path 'changereports' -Body $null -Query @{}
    $c2C = ($c2Empty -match 'no changes') -and ($c2Ok.ok -eq $true) -and ($c2Ok.url -match '^/reports/changes/change-report-\d{8}-\d{6}\.html$') -and ($c2Ok.csv -match '\.csv$') -and ($c2Bad.ok -eq $false) -and ($c2Bad.error -match 'no longer in the history') -and ($c2None.ok -eq $false) -and (@($c2List.rows).Count -ge 1)
} finally {
    Remove-Item -LiteralPath $c2Tmp -Recurse -Force -ErrorAction SilentlyContinue; Get-ChildItem $c2Dir -Filter 'change-report-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue; $script:HistIndex = $c2Hist
    foreach ($f in $c2Save.Keys) { if ($c2Save[$f]) { Set-Item "function:global:$f" $c2Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
}
$c2Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js'); $c2Src = Get-Content -Raw (Join-Path $root 'src/Reports/ChangeReport.ps1')
$c2D = ($c2Js -match "act\('changereport', \{ ids: ids \}\)") -and ($c2Js -match 'Playbook: roll out the baseline to all customers') -and ($c2Js -match 'A customer is not ready - what to do') -and ($c2Src -notmatch 'Invoke-AsoGraph|Get-AsoToken|Invoke-RestMethod|Invoke-WebRequest')
Write-Host ("1.3.2: change report rows={0}; HTML encoded + CSV safe={1}; route takes history ids only={2}; GUI + local only={3}" -f $c2A, $c2B, $c2C, $c2D)
if (-not ($c2A -and $c2B -and $c2C -and $c2D)) { $fail++; Write-Host '1.3.2 check FAILED' }

# ---- 1.4.0: change log (append-only, hash chain, who and which route, never secrets) and fix queue (open fixable deviations from the stored baseline results) ----
$d0Save = @{}; foreach ($f in 'Write-AsoLog', 'Get-AsoCustomer', 'Get-AsoCustomers', 'Get-AsoWriteActor', 'Get-AsoBackupDir', 'Get-AsoBaselineCheck') { $d0Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$d0Real = @{}; foreach ($f in 'Get-AsoWriteActor') { $d0Real[$f] = $d0Save[$f] }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') }
$d0Dir = Get-AsoSubDir 'changelog'; Remove-Item (Join-Path $d0Dir '*') -Force -ErrorAction SilentlyContinue; $d0File = Get-AsoChangeLogFile; $d0Tmp = Join-Path (Get-AsoDataDir) 'd0-test'; New-Item -ItemType Directory -Path $d0Tmp -Force | Out-Null
$d0T1 = '11111111-1111-1111-1111-111111111111'; $d0T2 = '22222222-2222-2222-2222-222222222222'; $d0T3 = '33333333-3333-3333-3333-333333333333'
try {
    # log: three entries, newest first, chain intact, names cannot break the line format
    $d0S1 = Add-AsoChangeLogEntry -Kind 'Deploy' -TenantId $d0T1 -Customer "Evil`nName`t<b>" -Account 'admin@partner.example' -Route 'GDAP partner sign-in' -Counts @{ Created = 3; Failed = 1; Skipped = 0; 'Bad Key' = 4 } -RestorePoints @('C:\x\restorepoint-1.json') -StartedUtc '2026-12-01T09:59:00Z' -Job 'Apply configuration'
    $d0S2 = Add-AsoChangeLogEntry -Kind 'Delete' -TenantId $d0T2 -Customer 'Two' -Account 'admin@two.example' -Route 'Customer sign-in' -Counts @{ Deleted = 2 }
    $d0S3 = Add-AsoChangeLogEntry -Kind 'Undo' -TenantId $d0T1 -Customer 'One' -Account 'admin@partner.example' -Route 'GDAP partner sign-in' -Counts @{ Reverted = 3 } -RestorePoints @('restorepoint-1.json') -StartedUtc '2026-12-02T08:00:00Z'
    $d0All = [object[]](Get-AsoChangeLog); $d0One = [object[]](Get-AsoChangeLog -TenantId $d0T1); $d0V = Test-AsoChangeLog; $d0Raw = [IO.File]::ReadAllLines($d0File)
    $d0A1 = ($d0S1 -eq 1) -and ($d0S3 -eq 3) -and ($d0All.Count -eq 3) -and ($d0All[0].seq -eq 3) -and ($d0One.Count -eq 2) -and ($d0V.ok -eq $true) -and ($d0V.count -eq 3) -and ($d0Raw.Count -eq 3)
    $d0E = $d0All[2]; $d0A2 = ($d0E.customer -eq 'Evil Name <b>') -and ($d0E.counts.Created -eq 3) -and ($d0E.counts.Failed -eq 1) -and (-not $d0E.counts.PSObject.Properties['Skipped']) -and (@($d0E.counts.PSObject.Properties).Count -eq 2) -and ($d0E.restorePoints[0] -eq 'restorepoint-1.json') -and ($d0E.utc -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') -and ($d0E.startedUtc -eq '2026-12-01T09:59:00Z')
    $d0A = $d0A1 -and $d0A2
    # tampering: an edited entry, a removed entry, re-ordered entries and removed newest entries are all found
    $d0Keep = [IO.File]::ReadAllText($d0File); $d0Enc = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($d0File, $d0Keep.Replace('admin@two.example', 'other@two.example'), $d0Enc); $d0Edit = Test-AsoChangeLog
    [IO.File]::WriteAllText($d0File, (($d0Raw[0], $d0Raw[2]) -join "`n") + "`n", $d0Enc); $d0Gone = Test-AsoChangeLog
    [IO.File]::WriteAllText($d0File, (($d0Raw[1], $d0Raw[0], $d0Raw[2]) -join "`n") + "`n", $d0Enc); $d0Swap = Test-AsoChangeLog
    [IO.File]::WriteAllText($d0File, (($d0Raw[0], $d0Raw[1]) -join "`n") + "`n", $d0Enc); $d0Cut = Test-AsoChangeLog
    [IO.File]::WriteAllText($d0File, $d0Keep + "not a line`n", $d0Enc); $d0Junk = Test-AsoChangeLog
    [IO.File]::WriteAllText($d0File, $d0Keep, $d0Enc); $d0Head = Get-AsoChangeLogHeadFile; $d0HeadKeep = [IO.File]::ReadAllText($d0Head); Remove-Item -LiteralPath $d0Head -Force; $d0NoHead = Test-AsoChangeLog; [IO.File]::WriteAllText($d0Head, $d0HeadKeep, $d0Enc); $d0Back = Test-AsoChangeLog
    $d0B = (-not $d0Edit.ok) -and ($d0Edit.firstBad -eq 2) -and ($d0Edit.reason -match 'edited') -and (-not $d0Gone.ok) -and ($d0Gone.firstBad -eq 2) -and ($d0Gone.reason -match 'removed') -and (-not $d0Swap.ok) -and ($d0Swap.firstBad -eq 1) -and (-not $d0Cut.ok) -and ($d0Cut.firstBad -eq 3) -and ($d0Cut.reason -match 'newest entries were removed') -and (-not $d0Junk.ok) -and ($d0Junk.firstBad -eq 4) -and (-not $d0NoHead.ok) -and ($d0Back.ok -eq $true)
    # who: the customer's own sign-in first, then the partner's; demo is named as demo; nobody signed in gives an empty name (never a guess)
    $d0St = Get-AsoAuthState; $d0P = '99999999-9999-9999-9999-999999999999'
    $d0St.Sessions["GraphWritePartner|$d0P"] = @{ RefreshToken = 'SECRET-REFRESH-PARTNER'; Account = 'tech@partner.example' }; $d0St.Sessions["GraphWrite|$d0T2"] = @{ RefreshToken = 'SECRET-REFRESH-CUSTOMER'; Account = 'admin@two.example' }
    $d0W1 = Get-AsoWriteActor ([pscustomobject]@{ TenantId = $d0T1; Via = $d0P; Source = 'GDAP' }); $d0W2 = Get-AsoWriteActor ([pscustomobject]@{ TenantId = $d0T2; Via = $d0P; Source = 'GDAP' }); $d0W3 = Get-AsoWriteActor ([pscustomobject]@{ TenantId = $d0T3; Via = ''; Source = 'Direct' }); $d0W4 = Get-AsoWriteActor ([pscustomobject]@{ TenantId = $d0T3; Source = 'Demo' })
    $d0C1 = ($d0W1.Account -eq 'tech@partner.example') -and ($d0W1.Route -eq 'GDAP partner sign-in') -and ($d0W2.Account -eq 'admin@two.example') -and ($d0W2.Route -eq 'Customer sign-in') -and ($d0W3.Account -eq '') -and ($d0W4.Route -eq 'Demo')
    # a finished change job writes one entry per customer it tried to change: not for previews, not for customers where nothing was to do, never a token
    function global:Get-AsoCustomer([string]$TenantId) { [pscustomobject]@{ TenantId = $TenantId; DisplayName = "Cust $($TenantId.Substring(0, 1))"; Via = '99999999-9999-9999-9999-999999999999'; Source = 'GDAP' } }
    function global:Get-AsoBackupDir($Tenant) { $script:d0TmpDir }
    $script:d0TmpDir = $d0Tmp; Set-Content -LiteralPath (Join-Path $d0Tmp 'restorepoint-20261206-100000.json') -Value '{}'; Set-Content -LiteralPath (Join-Path $d0Tmp 'backup-1.json') -Value '{}'
    $d0Job = [pscustomobject]@{ Name = 'Apply configuration'; Arguments = @{ Dry = $false }; Info = [pscustomobject]@{ started = (Get-Date).ToUniversalTime().AddMinutes(-1).ToString('o') } }
    $d0Rows = @([pscustomobject]@{ Outcome = 'Created'; TenantId = $d0T1; Tenant = 'x' }, [pscustomobject]@{ Outcome = 'Created'; TenantId = $d0T1.ToUpper(); Tenant = 'x' }, [pscustomobject]@{ Outcome = 'Failed'; TenantId = $d0T1; Tenant = 'x'; Detail = 'Bearer SECRET-IN-DETAIL' }, [pscustomobject]@{ Outcome = 'Skipped'; TenantId = $d0T2 }, [pscustomobject]@{ Outcome = 'AlreadyPresent'; TenantId = $d0T2 }, [pscustomobject]@{ Outcome = 'WhatIf'; TenantId = $d0T3 }, 'a text line', $null)
    Add-AsoChangeLogRun 'Deploy' $d0Rows $d0Job; $d0N1 = ([object[]](Get-AsoChangeLog)).Count
    Add-AsoChangeLogRun 'Deploy' $d0Rows ([pscustomobject]@{ Name = 'Dry run'; Arguments = @{ Dry = $true }; Info = $d0Job.Info }); $d0N2 = ([object[]](Get-AsoChangeLog)).Count
    Add-AsoChangeLogRun 'Drift revert' @([pscustomobject]@{ Outcome = 'Updated' }) $d0Job ([pscustomobject]@{ TenantId = $d0T3; DisplayName = 'Three'; Source = 'Direct' }); $d0L = [object[]](Get-AsoChangeLog)
    $d0Txt = [IO.File]::ReadAllText($d0File)
    $d0C2 = ($d0N1 -eq 4) -and ($d0N2 -eq 4) -and ($d0L.Count -eq 5) -and ($d0L[1].kind -eq 'Deploy') -and ($d0L[1].tenantId -eq $d0T1) -and ($d0L[1].counts.Created -eq 2) -and ($d0L[1].counts.Failed -eq 1) -and ($d0L[1].account -eq 'tech@partner.example') -and ($d0L[1].route -eq 'GDAP partner sign-in') -and (@($d0L[1].restorePoints).Count -eq 1) -and ($d0L[1].restorePoints[0] -eq 'restorepoint-20261206-100000.json') -and ($d0L[0].kind -eq 'Drift revert') -and ($d0L[0].tenantId -eq $d0T3) -and ($d0L[0].counts.Updated -eq 1)
    $d0C3 = ($d0Txt -notmatch 'SECRET|Bearer|RefreshToken') -and ((Test-AsoChangeLog).ok -eq $true)
    # the job that created a restore point is found by its time window (an Undo of the same restore point lists the file too and must not win)
    $d0Act = Find-AsoChangeLogActor -Log ([object[]](Get-AsoChangeLog)) -TenantId $d0T1 -RestorePointFile 'C:\y\restorepoint-1.json' -CreatedUtc '2026-12-01T10:00:00Z'; $d0Act2 = Find-AsoChangeLogActor -Log ([object[]](Get-AsoChangeLog)) -TenantId $d0T2 -RestorePointFile 'none.json' -CreatedUtc '2020-01-01T00:00:00Z'
    $d0RpF = Join-Path $d0Tmp 'rp-report.json'; Save-AsoJson -Path $d0RpF -Depth 6 -Object ([ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = $d0T1; tenantName = 'One'; createdUtc = '2026-12-01T10:00:00Z'; snapshot = 'x'; created = @([ordered]@{ type = 'Group'; name = 'G' }); updated = @(); deleted = @() })
    $d0Rep = [object[]](Get-AsoChangeReportRows @([pscustomobject]@{ Tenant = $null; File = $d0RpF }))
    $d0C4 = ($d0Act.seq -eq 1) -and ($null -eq $d0Act2) -and ($d0Rep.Count -eq 1) -and ($d0Rep[0].DoneBy -eq 'admin@partner.example') -and ($d0Rep[0].Route -eq 'GDAP partner sign-in')
    $d0C = $d0C1 -and $d0C2 -and $d0C3 -and $d0C4
    # routes
    $d0R1 = Invoke-AsoApi -Method 'GET' -Path 'changelog' -Body $null -Query @{}; $d0R2 = Invoke-AsoApi -Method 'GET' -Path 'changelog' -Body $null -Query @{ tenant = $d0T2 }; $d0R3 = Invoke-AsoApi -Method 'GET' -Path 'changelog' -Body $null -Query @{ tenant = '..\x' }
    $d0R4 = Invoke-AsoApi -Method 'POST' -Path 'changelog/verify' -Body ([pscustomobject]@{}) -Query @{}; $d0R5 = Invoke-AsoApi -Method 'POST' -Path 'changelog/export' -Body ([pscustomobject]@{}) -Query @{}
    $d0Csv = ''; if ($d0R5.url) { $d0Csv = Get-Content -Raw (Join-Path (Join-Path (Get-AsoSubDir 'reports') 'changes') ([IO.Path]::GetFileName([string]$d0R5.url))) }
    $d0D = ($d0R1.total -eq 5) -and (@($d0R1.rows).Count -eq 5) -and ($d0R2.total -eq 1) -and ($d0R3.ok -eq $false) -and ($d0R4.result.ok -eq $true) -and ($d0R4.result.count -eq 5) -and ($d0R5.url -match '^/reports/changes/change-log-\d{8}-\d{6}\.csv$') -and ($d0Csv -match 'Execution account') -and ($d0Csv -match 'tech@partner.example') -and ($d0Csv -notmatch 'SECRET')
    # fix queue: missing policies and differing settings that are open; accepted, unreadable, failed and unchecked customers stay out
    $d0Mk = { param($k, $type, $state, $acc, $new) [pscustomobject]@{ key = $k; type = $type; name = "N $k"; family = 'Windows'; tier = 'BP'; state = $state; detail = ''; new = [bool]$new; accepted = [bool]$acc; note = '' } }
    $d0Docs = @(
        [pscustomobject]@{ Tenant = [pscustomobject]@{ TenantId = $d0T1; DisplayName = 'One' }; LastChangeUtc = '2026-12-05T10:00:00Z'; Check = [pscustomobject]@{ checkedUtc = '2026-12-04T10:00:00Z'; error = ''; items = @((& $d0Mk 'a' 'Policy' 'Missing' $false $true), (& $d0Mk 'b' 'Policy' 'Missing' $true $false), (& $d0Mk 'c' 'Policy' 'Unreadable' $false $false), (& $d0Mk 'd' 'Tenant-wide setting' 'Different' $false $false), (& $d0Mk 'e' 'Policy' 'Different' $false $false)) } },
        [pscustomobject]@{ Tenant = [pscustomobject]@{ TenantId = $d0T2; DisplayName = 'Two' }; LastChangeUtc = '2026-12-01T10:00:00Z'; Check = [pscustomobject]@{ checkedUtc = '2026-12-04T10:00:00Z'; error = 'no sign-in'; items = @((& $d0Mk 'a' 'Policy' 'Missing' $false $false)) } },
        [pscustomobject]@{ Tenant = [pscustomobject]@{ TenantId = $d0T3; DisplayName = 'Three' }; LastChangeUtc = $null; Check = $null },
        [pscustomobject]@{ Tenant = [pscustomobject]@{ TenantId = '44444444-4444-4444-4444-444444444444'; DisplayName = 'Four' }; LastChangeUtc = '2026-12-01T10:00:00Z'; Check = [pscustomobject]@{ checkedUtc = '2026-12-04T10:00:00Z'; error = ''; items = @((& $d0Mk 'a' 'Policy' 'Missing' $false $false)) } },
        [pscustomobject]@{ Tenant = [pscustomobject]@{ TenantId = '55555555-5555-5555-5555-555555555555'; DisplayName = 'Five' }; LastChangeUtc = $null; Check = [pscustomobject]@{ checkedUtc = '2026-12-04T10:00:00Z'; error = ''; items = @((& $d0Mk 'a' 'Policy' 'Missing' $true $false)) } })
    $d0Q = Get-AsoBaselineQueue $d0Docs; $d0Q1 = @($d0Q.rows | Where-Object { $_.name -eq 'One' })[0]; $d0Q4 = @($d0Q.rows | Where-Object { $_.name -eq 'Four' })[0]
    $d0F1 = ($d0Q.customers -eq 2) -and ($d0Q.items -eq 3) -and ($d0Q.policies -eq 2) -and ($d0Q.settings -eq 1) -and ($d0Q.notRead -eq 1) -and ($d0Q.notChecked -eq 1) -and ($d0Q1.policies -eq 1) -and ($d0Q1.settings -eq 1) -and ($d0Q1.new -eq 1) -and ($d0Q1.stale -eq $true) -and ($d0Q4.stale -eq $false) -and (@($d0Q1.items).Count -eq 2) -and (@($d0Q1.families) -contains 'Windows')
    $script:d0Docs = $d0Docs; function global:Get-AsoCustomers { @($script:d0Docs | ForEach-Object { $_.Tenant }) }; function global:Get-AsoBaselineCheck($Tenant) { @($script:d0Docs | Where-Object { $_.Tenant.TenantId -eq $Tenant.TenantId })[0].Check }
    $script:FixQueueSummary = $null; $d0QR = Invoke-AsoApi -Method 'GET' -Path 'baseline/queue' -Body $null -Query @{}
    $d0F2 = ($d0QR.ok -eq $true) -and ($d0QR.customers -eq 2) -and ($d0QR.items -eq 3) -and ($script:FixQueueSummary.customers -eq 2) -and ($script:FixQueueSummary.items -eq 3) -and (@($d0QR.rows | Where-Object { $_.name -eq 'One' })[0].stale -eq $true)
    $d0F = $d0F1 -and $d0F2
} finally {
    try { $d0St2 = Get-AsoAuthState; foreach ($k in @($d0St2.Sessions.Keys)) { if ([string]$k -match '99999999-9999|22222222-2222') { $d0St2.Sessions.Remove($k) } } } catch { }
    Remove-Item -LiteralPath $d0Tmp -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item (Join-Path $d0Dir '*') -Force -ErrorAction SilentlyContinue; Get-ChildItem (Join-Path (Get-AsoSubDir 'reports') 'changes') -Filter 'change-log-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue; $script:FixQueueSummary = $null
    foreach ($f in $d0Save.Keys) { if ($d0Save[$f]) { Set-Item "function:global:$f" $d0Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
}
$d0Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js'); $d0Src = Get-Content -Raw (Join-Path $root 'src/Core/ChangeLog.ps1'); $d0Api = Get-Content -Raw (Join-Path $root 'src/Server/Api.ps1')
$d0G = ($d0Js -match 'function openFixQueue\(onClose\)') -and ($d0Js -match "btn\('Review and fix', 'primary'") -and ($d0Js -match 'function changeLogCard\(\)') -and ($d0Js -match "act\('changelog/verify'\)") -and ($d0Js -match 'someone with full control of this PC can replace the whole log') -and ($d0Src -notmatch 'Invoke-AsoGraph|Get-AsoToken|Invoke-RestMethod|Invoke-WebRequest') -and (([regex]::Matches($d0Api, 'Add-AsoChangeLogRun ')).Count -ge 8) -and ($d0Api -notmatch "(?i)openFixQueue|baseline/fix'")
Write-Host ("1.4.0: change log entries + chain={0}; tampering found={1}; who / per customer / no secrets / report={2}; routes={3}; fix queue={4}; GUI + local only={5}" -f $d0A, $d0B, $d0C, $d0D, $d0F, $d0G)
if (-not ($d0A -and $d0B -and $d0C -and $d0D -and $d0F -and $d0G)) { $fail++; Write-Host '1.4.0 check FAILED' }

# ---- 1.4.1: scheduled backups (read-only, interval, retention that never removes backups made by hand, the newest or a damaged one) and what changed between the two newest backups ----
$e1Save = @{}; foreach ($f in 'Write-AsoLog', 'Get-AsoBackupFileList', 'Get-AsoBackupDir', 'Export-AsoTenantSnapshot', 'Get-AsoBackupFilesDir', 'Get-AsoLiveTenants', 'New-AsoNeedScopes', 'Add-AsoWebJob', 'Get-AsoConfig', 'Get-AsoBackupBase', 'Get-AsoCustomers', 'Get-AsoCustomer', 'Get-AsoSessionState', 'Get-AsoTenantDir') { $e1Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') }
$e1Tmp = Join-Path (Get-AsoDataDir) 'e1-test'; Remove-Item -LiteralPath $e1Tmp -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Path $e1Tmp -Force | Out-Null; $script:e1Dir = $e1Tmp
$e1Cl = Get-AsoSubDir 'changelog'; Remove-Item (Join-Path $e1Cl '*') -Force -ErrorAction SilentlyContinue
$e1T = [pscustomobject]@{ TenantId = 'e1e1e1e1-1111-1111-1111-111111111111'; DisplayName = 'E1 One'; Source = 'Direct'; Via = '' }
$e1Jobs = $script:ActiveJobs; $e1Tick = $script:BackupTick; $e1Notice = $script:BackupNotice
try {
    function global:Get-AsoBackupDir($Tenant) { $script:e1Dir }
    function global:Get-AsoBackupFilesDir($Tenant) { $script:e1Dir }
    function global:Get-AsoTenantDir([string]$TenantId) { $script:e1Dir }
    function global:Get-AsoBackupFileList($Tenant) { Get-ChildItem -LiteralPath $script:e1Dir -Filter 'backup-*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending }
    $e1Mk = { param($name, $daysAgo, $res, [switch]$NoHash, [switch]$Damage)
        $f = Join-Path $script:e1Dir $name; Save-AsoJson -Path $f -Depth 12 -Object ([ordered]@{ schema = 'x'; mode = 'Backup'; createdUtc = (Get-Date).ToUniversalTime().AddDays(-$daysAgo).ToString('yyyy-MM-ddTHH:mm:ssZ'); types = @('A'); resources = @($res) })
        if (-not $NoHash) { [IO.File]::WriteAllText((Get-AsoBackupHashFile $f), (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash) }
        if ($Damage) { Add-Content -LiteralPath $f -Value ' ' }
        (Get-Item -LiteralPath $f).LastWriteTime = (Get-Date).AddDays(-$daysAgo); $f }
    $e1R = { param($type, $key, $id, $props) [ordered]@{ type = "ALSO.Tenant/$type"; key = $key; sourceId = $id; properties = $props } }
    # retention: 5 scheduled + 2 by hand; keep 2 scheduled. The damaged old scheduled one stays, the ones by hand stay
    [void](& $e1Mk 'backup-20260101-000000.json' 60 @((& $e1R 'A' 'x' '1' @{ a = 1 })))
    [void](& $e1Mk 'backup-20260102-000000.json' 50 @((& $e1R 'A' 'x' '1' @{ a = 1 })))
    [void](& $e1Mk 'backup-20260103-000000-auto.json' 40 @((& $e1R 'A' 'x' '1' @{ a = 1 })))
    [void](& $e1Mk 'backup-20260104-000000-auto.json' 30 @((& $e1R 'A' 'x' '1' @{ a = 1 })) -Damage)
    [void](& $e1Mk 'backup-20260105-000000-auto.json' 20 @((& $e1R 'A' 'x' '1' @{ a = 1 })))
    [void](& $e1Mk 'backup-20260106-000000-auto.json' 10 @((& $e1R 'A' 'x' '1' @{ a = 1 })))
    [void](& $e1Mk 'backup-20260107-000000-auto.json' 5 @((& $e1R 'A' 'x' '1' @{ a = 1 })))
    $e1Ret = Remove-AsoScheduledBackups -Tenant $e1T -Keep 2; $e1Left = @(Get-ChildItem $e1Tmp -Filter 'backup-*.json' | ForEach-Object { $_.Name } | Sort-Object)
    $e1A1 = (@($e1Ret.Removed).Count -eq 2) -and (@($e1Ret.Removed) -contains 'backup-20260103-000000-auto.json') -and (@($e1Ret.Removed) -contains 'backup-20260105-000000-auto.json') -and (@($e1Ret.Kept).Count -eq 1) -and ($e1Ret.Kept[0] -match '20260104.*changed') -and ($e1Left.Count -eq 5) -and ($e1Left -contains 'backup-20260101-000000.json') -and ($e1Left -contains 'backup-20260102-000000.json') -and ($e1Left -contains 'backup-20260104-000000-auto.json') -and (-not (Test-Path (Join-Path $e1Tmp 'backup-20260103-000000-auto.sha256')))
    # only scheduled backups left and Keep smaller than 1: the newest backup of the customer is never removed
    Get-ChildItem $e1Tmp -Filter 'backup-*' | Remove-Item -Force; [void](& $e1Mk 'backup-20260201-000000-auto.json' 3 @((& $e1R 'A' 'x' '1' @{ a = 1 }))); $e1Ret2 = Remove-AsoScheduledBackups -Tenant $e1T -Keep 0
    $e1A2 = (@($e1Ret2.Removed).Count -eq 0) -and (Test-Path (Join-Path $e1Tmp 'backup-20260201-000000-auto.json'))
    # a backup by hand keeps its own limit and never removes a scheduled backup; a scheduled backup gets '-auto' and removes nothing by itself
    function global:Export-AsoTenantSnapshot { param($Tenant, $Types, $Mode, $Name, $OnProgress) [pscustomobject]@{ schema = 'x'; mode = 'Backup'; createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); types = @('A'); resources = @([ordered]@{ type = 'ALSO.Tenant/A'; key = 'x'; sourceId = '1'; properties = @{ a = 1 } }); errors = @(); notIncluded = @() } }
    $e1B1 = New-AsoTenantBackup -Tenant $e1T -Scheduled; Start-Sleep -Milliseconds 1100; $e1B2 = New-AsoTenantBackup -Tenant $e1T -Keep 1; Start-Sleep -Milliseconds 1100; $e1B3 = New-AsoTenantBackup -Tenant $e1T -Keep 1
    $e1Now = @(Get-ChildItem $e1Tmp -Filter 'backup-*.json' | ForEach-Object { $_.Name })
    $e1A3 = (Test-AsoScheduledBackupName ([IO.Path]::GetFileName($e1B1.File))) -and (-not (Test-AsoScheduledBackupName ([IO.Path]::GetFileName($e1B2.File)))) -and ($e1Now -contains [IO.Path]::GetFileName($e1B1.File)) -and ($e1Now -contains 'backup-20260201-000000-auto.json') -and ($e1Now -notcontains [IO.Path]::GetFileName($e1B2.File)) -and ($e1Now -contains [IO.Path]::GetFileName($e1B3.File)) -and ((Test-AsoBackupIntegrity $e1B1.File) -eq 'ok')
    $e1A = $e1A1 -and $e1A2 -and $e1A3
    # comparison of two backup documents: added, removed, changed (property names), renamed matched by id, a type in only one backup is not compared
    $e1Old = [pscustomobject]@{ resources = @((& $e1R 'CA' 'Block legacy' 'c1' @{ state = 'enabled'; conditions = @{ users = @{ include = @('All') } } }), (& $e1R 'CA' 'Old name' 'c2' @{ state = 'enabled' }), (& $e1R 'CA' 'Gone' 'c3' @{ state = 'enabled' }), (& $e1R 'CA' 'Same' 'c4' @{ state = 'enabled'; list = @('a', 'b') }), (& $e1R 'Intune' 'Only old' 'i1' @{ x = 1 })) | ForEach-Object { [pscustomobject]$_ } }
    $e1New = [pscustomobject]@{ resources = @((& $e1R 'CA' 'Block legacy' 'c1' @{ state = 'disabled'; conditions = @{ users = @{ include = @('All') } } }), (& $e1R 'CA' 'New name' 'c2' @{ state = 'enabled' }), (& $e1R 'CA' 'Same' 'c4' @{ state = 'enabled'; list = @('b', 'a') }), (& $e1R 'CA' 'Fresh' 'c9' @{ state = 'enabled' })) | ForEach-Object { [pscustomobject]$_ } }
    $e1Cmp = Compare-AsoBackupDocs -Old $e1Old -New $e1New; $e1Rows = @($e1Cmp.Rows)
    $e1C1 = ($e1Rows.Count -eq 4) -and (@($e1Rows | Where-Object { $_.Name -eq 'Block legacy' -and $_.Change -eq 'Changed' -and (@($_.Props) -join ',') -eq 'state' }).Count -eq 1) -and (@($e1Rows | Where-Object { $_.Name -eq 'New name' -and $_.Change -eq 'Changed' -and @($_.Props) -contains 'name' }).Count -eq 1) -and (@($e1Rows | Where-Object { $_.Name -eq 'Gone' -and $_.Change -eq 'Removed' }).Count -eq 1) -and (@($e1Rows | Where-Object { $_.Name -eq 'Fresh' -and $_.Change -eq 'Added' }).Count -eq 1) -and (@($e1Cmp.TypesNotCompared) -contains 'Intune') -and (-not @($e1Rows | Where-Object { $_.Name -eq 'Same' }).Count)
    # two newest readable backups; a change that an ALSecuro run made in between is marked (change log + restore point), the rest is somebody else's
    Get-ChildItem $e1Tmp -Filter 'backup-*' | Remove-Item -Force
    $e1One = Get-AsoBackupChanges -Tenant $e1T
    [void](& $e1Mk 'backup-20260301-000000-auto.json' 9 @((& $e1R 'CA' 'Block legacy' 'c1' @{ state = 'enabled' }), (& $e1R 'CA' 'Gone' 'c3' @{ state = 'enabled' })))
    [void](& $e1Mk 'backup-20260308-000000-auto.json' 2 @((& $e1R 'CA' 'Block legacy' 'c1' @{ state = 'disabled' }), (& $e1R 'CA' 'By tool' 'c7' @{ state = 'enabled' })))
    [void](& $e1Mk 'backup-20260309-000000-auto.json' 1 @((& $e1R 'CA' 'Broken' 'c8' @{ state = 'enabled' })) -Damage)
    Save-AsoJson -Path (Join-Path $e1Tmp 'restorepoint-e1.json') -Depth 6 -Object ([ordered]@{ schema = 'alsecuro.restore-point/1'; tenantId = $e1T.TenantId; created = @([ordered]@{ type = 'ConditionalAccessPolicy'; name = 'By tool' }); updated = @(); deleted = @() })
    [void](Add-AsoChangeLogEntry -Kind 'Deploy' -TenantId $e1T.TenantId -Customer 'E1 One' -Account 'a@b.example' -Route 'Customer sign-in' -Counts @{ Created = 1 } -RestorePoints @('restorepoint-e1.json'))
    $e1Line = [IO.File]::ReadAllText((Get-AsoChangeLogFile)); $e1Utc = (Get-Date).ToUniversalTime().AddDays(-5).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $e1Ch0 = Get-AsoBackupChanges -Tenant $e1T   # the run is outside the window between the two backups (it was "now"): nothing is marked
    function global:Get-AsoChangeLog { param([string]$TenantId = '', [int]$Max = 0) , @([pscustomobject]@{ tenantId = $TenantId; utc = $script:e1Utc; restorePoints = @('restorepoint-e1.json') }) }; $script:e1Utc = $e1Utc
    $e1Ch = Get-AsoBackupChanges -Tenant $e1T; Remove-Item 'function:global:Get-AsoChangeLog' -ErrorAction SilentlyContinue; . (Join-Path $root 'src/Core/ChangeLog.ps1')
    $e1C2 = (-not $e1One.Ready) -and ($e1One.Reason -match 'Two backups are needed') -and $e1Ch.Ready -and (@($e1Ch.Rows).Count -eq 3) -and (@($e1Ch.Rows | Where-Object { $_.ByAlsecuro }).Count -eq 1) -and (@($e1Ch.Rows | Where-Object { $_.ByAlsecuro })[0].Name -eq 'By tool') -and (-not @($e1Ch.Rows | Where-Object { $_.Name -eq 'Broken' }).Count) -and (-not @($e1Ch0.Rows | Where-Object { $_.ByAlsecuro }).Count)
    $e1C = $e1C1 -and $e1C2
    # one scheduled backup: saved, compared, state stored; a failure is stored and removes nothing
    function global:Export-AsoTenantSnapshot { param($Tenant, $Types, $Mode, $Name, $OnProgress) [pscustomobject]@{ schema = 'x'; mode = 'Backup'; createdUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); types = @('CA'); resources = @([ordered]@{ type = 'ALSO.Tenant/CA'; key = 'Block legacy'; sourceId = 'c1'; properties = @{ state = 'enabled' } }); errors = @(); notIncluded = @() } }
    $e1Run = Invoke-AsoScheduledBackup -Tenant $e1T -Keep 12; $e1St = Get-AsoBackupScheduleState $e1T
    function global:Export-AsoTenantSnapshot { param($Tenant, $Types, $Mode, $Name, $OnProgress) throw 'AADSTS-test: no sign-in' }
    $e1Cnt = @(Get-ChildItem $e1Tmp -Filter 'backup-*.json').Count; $e1Fail = Invoke-AsoScheduledBackup -Tenant $e1T -Keep 1; $e1St2 = Get-AsoBackupScheduleState $e1T
    $e1D1 = $e1Run.Ok -and ($e1Run.Changes -eq 2) -and ($e1Run.Outside -eq 1) -and ($e1St.error -eq '') -and ($null -ne $e1St.changes) -and (-not $e1Fail.Ok) -and ($e1St2.error -match 'no sign-in') -and (@(Get-ChildItem $e1Tmp -Filter 'backup-*.json').Count -eq $e1Cnt) -and ([string]$e1St2.lastScheduledUtc)
    # schedule: off with days 0; not while a job runs; due after N days; a failed try waits 6 hours; never asks for a sign-in; the job is quiet and uses no write token
    $script:e1Cfg = @{ days = 7; keep = 5 }; function global:Get-AsoConfig { [pscustomobject]@{ backupSchedule = [pscustomobject]$script:e1Cfg } }
    function global:Get-AsoBackupBase { '' }; function global:Get-AsoLiveTenants { @($script:e1Live) }; $script:e1Live = @($e1T); $script:e1Need = $null; function global:New-AsoNeedScopes($T, $S) { $script:e1Need }
    $script:e1Added = @(); function global:Add-AsoWebJob { param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) $script:e1Added += [pscustomobject]@{ Name = $Name; Args = $Arguments; Quiet = [bool]$Quiet; Script = $Script; OnDone = $OnDone }; 1 }
    $script:ActiveJobs = New-Object System.Collections.ArrayList; $e1NowT = Get-Date
    Set-AsoBackupScheduleState -Tenant $e1T -Patch @{ error = ''; lastTriedUtc = '' }
    $script:BackupTick = $e1NowT.AddHours(-1); Invoke-AsoBackupSchedule $e1NowT; $e1S1 = $script:e1Added.Count                        # newest backup is from just now: not due
    Get-ChildItem $e1Tmp -Filter 'backup-*.json' | ForEach-Object { $_.LastWriteTime = (Get-Date).AddDays(-8) }
    $script:BackupTick = $e1NowT.AddMinutes(-5); Invoke-AsoBackupSchedule $e1NowT; $e1S2 = $script:e1Added.Count                      # ticked 5 minutes ago: waits
    $script:BackupTick = $e1NowT.AddHours(-1); $script:e1Cfg.days = 0; Invoke-AsoBackupSchedule $e1NowT; $e1S3 = $script:e1Added.Count; $script:e1Cfg.days = 7   # switched off
    [void]$script:ActiveJobs.Add([pscustomobject]@{ Name = 'Apply configuration'; Info = [pscustomobject]@{ quiet = $false } }); Invoke-AsoBackupSchedule $e1NowT; $e1S4 = $script:e1Added.Count; $script:ActiveJobs.Clear()
    $script:e1Need = @{ ok = $false }; $script:BackupTick = $e1NowT.AddHours(-1); Invoke-AsoBackupSchedule $e1NowT; $e1S5 = $script:e1Added.Count; $script:e1Need = $null   # an approval would be needed: left out, nothing asked
    Set-AsoBackupScheduleState -Tenant $e1T -Patch @{ error = 'failed'; lastTriedUtc = (Get-Date).ToUniversalTime().AddHours(-1).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $script:BackupTick = $e1NowT.AddHours(-1); Invoke-AsoBackupSchedule $e1NowT; $e1S6 = $script:e1Added.Count                        # failed an hour ago: waits 6 hours
    Set-AsoBackupScheduleState -Tenant $e1T -Patch @{ error = ''; lastTriedUtc = '' }
    $script:BackupTick = $e1NowT.AddHours(-1); Invoke-AsoBackupSchedule $e1NowT; $e1S7 = $script:e1Added.Count; $e1J = $script:e1Added[0]
    $e1JobSrc = if ($e1J) { [string]$e1J.Script } else { '' }
    $script:BackupNotice = @{ seq = 3; text = '' }; $e1Sum = if ($e1J) { & $e1J.OnDone ([pscustomobject]@{ Output = @([pscustomobject]@{ Tenant = 'E1 One'; Ok = $true; Outside = 2 }, [pscustomobject]@{ Tenant = 'E1 Two'; Ok = $false; Outside = 0 }) }) $null } else { '' }
    $e1D2 = ($e1S1 -eq 0) -and ($e1S2 -eq 0) -and ($e1S3 -eq 0) -and ($e1S4 -eq 0) -and ($e1S5 -eq 0) -and ($e1S6 -eq 0) -and ($e1S7 -eq 1) -and ($e1J.Name -eq 'Scheduled backup') -and $e1J.Quiet -and ($e1J.Args.Keep -eq 5) -and ($e1JobSrc -match 'Invoke-AsoScheduledBackup') -and ($e1JobSrc -notmatch '-Write|GraphWrite') -and ($script:BackupNotice.seq -eq 4) -and ($script:BackupNotice.text -match '1 customer\(s\) were changed outside ALSecuro') -and ("$e1Sum" -match '1 saved, 1 failed')
    $e1D = $e1D1 -and $e1D2
    # routes: status (kind, next, changes) and changes (unknown customer refused)
    function global:Get-AsoCustomers { @($script:e1Live) }; function global:Get-AsoCustomer([string]$TenantId) { @($script:e1Live | Where-Object { $_.TenantId -eq $TenantId })[0] }; function global:Get-AsoSessionState($T) { 'signed-in' }
    $e1RS = Invoke-AsoApi -Method 'GET' -Path 'backups/status' -Body $null -Query @{}; $e1RC = Invoke-AsoApi -Method 'GET' -Path 'backups/changes' -Body $null -Query @{ tenant = $e1T.TenantId }; $e1RX = Invoke-AsoApi -Method 'GET' -Path 'backups/changes' -Body $null -Query @{ tenant = '..\..\x' }
    $e1Row = @($e1RS.rows)[0]
    $e1E = ($e1RS.days -eq 7) -and ($e1RS.keep -eq 5) -and ($e1Row.kind -eq 'Scheduled') -and ($e1Row.next -match '^Due') -and ($e1Row.days -eq 8) -and ($null -ne $e1Row.changes) -and ($e1RC.ok -eq $true) -and $e1RC.ready -and (@($e1RC.rows).Count -ge 1) -and (@($e1RC.rows)[0].by -in 'ALSecuro', 'Someone else') -and ($e1RX.ok -eq $false)
} finally {
    Remove-Item -LiteralPath $e1Tmp -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item (Join-Path $e1Cl '*') -Force -ErrorAction SilentlyContinue; $script:ActiveJobs = $e1Jobs; $script:BackupTick = $e1Tick; $script:BackupNotice = $e1Notice
    Remove-Item 'function:global:Get-AsoChangeLog' -ErrorAction SilentlyContinue
    foreach ($f in $e1Save.Keys) { if ($e1Save[$f]) { Set-Item "function:global:$f" $e1Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
}
$e1Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js'); $e1Cfg2 = Get-Content -Raw (Join-Path $root 'config/app.json') | ConvertFrom-Json
$e1G = ($e1Js -match 'function backupChanges\(tenantId\)') -and ($e1Js -match "api\('GET', 'backups/changes\?tenant=' \+ encodeURIComponent\(tenantId\)\)") -and ($e1Js -match 'backups you made by hand are never removed by the schedule') -and ($e1Js -match 's\.backupNotice') -and ($e1Cfg2.backupSchedule.days -eq 7) -and ($e1Cfg2.backupSchedule.keep -eq 12)
Write-Host ("1.4.1: retention rules={0}; backup comparison + by ALSecuro={1}; scheduled run + schedule rules={2}; routes={3}; GUI + config={4}" -f $e1A, $e1C, $e1D, $e1E, $e1G)
if (-not ($e1A -and $e1C -and $e1D -and $e1E -and $e1G)) { $fail++; Write-Host '1.4.1 check FAILED' }

# ---- 1.4.2: evidence pack (local data only, encoded, no secrets), saved deployment selections (only well-formed entries are stored), run-later state is kept ----
$f2Save = @{}; foreach ($f in 'Write-AsoLog', 'Get-AsoTenantProfileFromResult', 'Get-AsoBaselineCheck', 'Get-AsoBackupFileList', 'Get-AsoBackupChanges', 'Get-AsoResult', 'Get-AsoBackupDir', 'Add-AsoWebJob', 'Get-AsoTenantsFromBody', 'Test-AsoJobRunning', 'Set-AsoUiState') { $f2Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') }
$f2Cl = Get-AsoSubDir 'changelog'; Remove-Item (Join-Path $f2Cl '*') -Force -ErrorAction SilentlyContinue; $f2Dir = Join-Path (Get-AsoSubDir 'reports') 'evidence'
$f2T = [pscustomobject]@{ TenantId = 'f2f2f2f2-1111-1111-1111-111111111111'; DisplayName = 'F2 <One> & Co'; DefaultDomain = 'f2one.example'; Source = 'GDAP' }; $f2T2 = [pscustomobject]@{ TenantId = 'f2f2f2f2-2222-2222-2222-222222222222'; DisplayName = 'F2 Two'; DefaultDomain = 'f2two.example'; Source = 'Direct' }
try {
    function global:Get-AsoTenantProfileFromResult($Tenant) { if ($Tenant.DisplayName -eq 'F2 Two') { return $null }; [pscustomobject]@{ BaseLabel = 'Business Premium'; Addons = @('DefenderSuite') } }
    function global:Get-AsoBaselineCheck($Tenant) { if ($Tenant.DisplayName -eq 'F2 Two') { return $null }; [pscustomobject]@{ checkedUtc = '2026-12-01T10:00:00Z'; error = ''; counts = [pscustomobject]@{ inPlace = 40; missing = 1; different = 1; unreadable = 0; accepted = 1 }
            items = @([pscustomobject]@{ type = 'Policy'; name = 'Missing <script>alert(1)</script>'; state = 'Missing'; accepted = $false; note = '' }, [pscustomobject]@{ type = 'Tenant-wide setting'; name = 'Guest invites'; state = 'Different'; accepted = $true; note = 'Agreed with the customer & signed' }) } }
    function global:Get-AsoBackupFileList($Tenant) { @() }
    function global:Get-AsoBackupChanges { param($Tenant) if ($Tenant.DisplayName -eq 'F2 Two') { return [pscustomobject]@{ Ready = $false; Reason = 'Two backups are needed to see what changed. This customer has 0 readable backup(s).'; Rows = @() } }; [pscustomobject]@{ Ready = $true; Reason = ''; From = '2026-11-24T10:00:00Z'; To = '2026-12-01T10:00:00Z'; Rows = @([pscustomobject]@{ Type = 'CA'; Name = 'Portal edit'; Change = 'Changed'; Props = @('state'); ByAlsecuro = $false }, [pscustomobject]@{ Type = 'CA'; Name = 'Tool edit'; Change = 'Added'; Props = @(); ByAlsecuro = $true }) } }
    function global:Get-AsoResult([string]$TenantId, [string]$Id) { if ($Id -ne 'ConditionalAccess' -or $TenantId -notlike '*1111*') { return $null }; [pscustomobject]@{ Tables = @([pscustomobject]@{ Id = 'coverage'; Rows = @([pscustomobject]@{ Id = 'breakGlass'; Check = 'Emergency access accounts excluded'; Status = 'Covered'; Policies = 'bg-admin1@f2one.example; bg-admin2@f2one.example'; Detail = '2 principal(s) excluded from >= 80% of all-user policies.' }) }) } }
    [void](Add-AsoChangeLogEntry -Kind 'Deploy' -TenantId $f2T.TenantId -Customer $f2T.DisplayName -Account 'tech@partner.example' -Route 'GDAP partner sign-in' -Counts @{ Created = 12; Failed = 1 })
    [void](Add-AsoChangeLogEntry -Kind 'Break-glass accounts' -TenantId $f2T.TenantId -Customer $f2T.DisplayName -Account 'tech@partner.example' -Route 'GDAP partner sign-in' -Counts @{ Created = 3 })
    $f2D = Get-AsoEvidenceData -Tenant $f2T -Days 90; $f2D2 = Get-AsoEvidenceData -Tenant $f2T2 -Days 90
    $f2A = ($f2D.Licence -eq 'Business Premium + DefenderSuite') -and ($f2D.Access -match 'GDAP') -and ($f2D.Baseline.inPlace -eq 40) -and (@($f2D.Baseline.open).Count -eq 1) -and (@($f2D.Baseline.acceptedItems).Count -eq 1) -and ($f2D.Baseline.acceptedItems[0].Note -match 'Agreed') -and (@($f2D.Changes).Count -eq 2) -and ($f2D.Changes[0].By -eq 'tech@partner.example') -and ($f2D.Outside.total -eq 2) -and (@($f2D.Outside.rows).Count -eq 1) -and ($f2D.Outside.rows[0].Name -eq 'Portal edit') -and ($f2D.BreakGlass.status -eq 'Covered') -and (@($f2D.BreakGlass.setUp).Count -eq 1) -and ($f2D2.Licence -eq '') -and ($f2D2.Baseline.checked -eq '') -and (@($f2D2.Changes).Count -eq 0) -and (-not $f2D2.Outside.ready) -and ($f2D2.BreakGlass.status -eq '')
    $f2R = New-AsoEvidencePack -Tenants @($f2T, $f2T2) -Days 90; $f2Html = Get-Content -Raw (Join-Path $f2Dir $f2R.Html)
    $f2B = ($f2R.Customers -eq 2) -and ($f2R.Html -match '^evidence-pack-\d{8}-\d{6}\.html$') -and ($f2Html -match 'F2 &lt;One&gt; &amp; Co') -and ($f2Html -notmatch '<script') -and ($f2Html -match 'Missing &lt;script&gt;') -and ($f2Html -match 'Agreed with the customer &amp; signed') -and ($f2Html -match 'tech@partner.example') -and ($f2Html -match 'Change log on this computer: intact \(2 entries') -and ($f2Html -match 'never checked against the baseline') -and ($f2Html -match 'Portal edit') -and ($f2Html -notmatch 'Tool edit') -and ($f2Html -notmatch 'bg-admin1') -and ($f2Html -match 'in place - 2 principal')
    $f2Src = Get-Content -Raw (Join-Path $root 'src/Reports/EvidencePack.ps1'); $f2Empty = ''; try { [void](New-AsoEvidencePack -Tenants @() ) } catch { $f2Empty = [string]$_.Exception.Message }
    $f2B = $f2B -and ($f2Src -notmatch 'Invoke-AsoGraph|Get-AsoToken|Invoke-RestMethod|Invoke-WebRequest|-Write\b') -and ($f2Empty -match 'at least one customer')
    # route: a job with the chosen customers, days limited to the offered values, one at a time
    $script:f2Jobs = @(); function global:Add-AsoWebJob { param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) $script:f2Jobs += [pscustomobject]@{ Name = $Name; Args = $Arguments; Script = $Script; OnDone = $OnDone }; 1 }
    $script:f2Sel = @($f2T); function global:Get-AsoTenantsFromBody($Body) { @($script:f2Sel) }; $script:f2Run = $false; function global:Test-AsoJobRunning([string]$Name) { $script:f2Run }
    $f2P1 = Invoke-AsoApi -Method 'POST' -Path 'evidencepack' -Body ([pscustomobject]@{ tenantIds = @($f2T.TenantId); days = 365 }) -Query @{}; $f2P2 = Invoke-AsoApi -Method 'POST' -Path 'evidencepack' -Body ([pscustomobject]@{ tenantIds = @($f2T.TenantId); days = 99999 }) -Query @{}
    $script:f2Run = $true; $f2P3 = Invoke-AsoApi -Method 'POST' -Path 'evidencepack' -Body ([pscustomobject]@{ tenantIds = @($f2T.TenantId) }) -Query @{}; $script:f2Run = $false; $script:f2Sel = @(); $f2P4 = Invoke-AsoApi -Method 'POST' -Path 'evidencepack' -Body ([pscustomobject]@{}) -Query @{}
    $f2L = Invoke-AsoApi -Method 'GET' -Path 'evidencepacks' -Body $null -Query @{}; $f2Sum = & $script:f2Jobs[0].OnDone ([pscustomobject]@{ Output = @('text', [pscustomobject]@{ Html = 'evidence-pack-x.html'; Customers = 1 }) }) $null
    $f2C = ($f2P1.ok -eq $true) -and ($script:f2Jobs.Count -eq 2) -and ($script:f2Jobs[0].Name -eq 'Evidence pack') -and ($script:f2Jobs[0].Args.Days -eq 365) -and ($script:f2Jobs[1].Args.Days -eq 90) -and ($f2P3.ok -eq $false) -and ($f2P4.ok -eq $false) -and (@($f2L.rows).Count -ge 1) -and (@($f2L.rows)[0].url -match '^/reports/evidence/evidence-pack-') -and ("$f2Sum" -match 'created for 1 customer') -and ([string]$script:f2Jobs[0].Script -match 'New-AsoEvidencePack')
    # saved selections: only well-formed entries, at most 20, no duplicates; and the keys of "continue later" are accepted by the ui-state route
    $f2In = @([pscustomobject]@{ name = 'Windows only'; sol = [pscustomobject]@{ Windows = [pscustomobject]@{ on = $true; tier = 'E5' }; 'bad key!' = [pscustomobject]@{ on = $true; tier = 'BP' }; MacOS = [pscustomobject]@{ on = $true; tier = '<x>' } } }, [pscustomobject]@{ name = '<script>'; sol = [pscustomobject]@{ Windows = [pscustomobject]@{ tier = 'BP' } } }, [pscustomobject]@{ name = 'windows ONLY'; sol = [pscustomobject]@{ iOS = [pscustomobject]@{ tier = 'BP' } } }, [pscustomobject]@{ name = 'Empty'; sol = [pscustomobject]@{} }, 'text', $null) + @(1..25 | ForEach-Object { [pscustomobject]@{ name = "Sel $_"; sol = @{ Windows = @{ tier = 'auto' } } } })
    $f2S = [object[]](ConvertTo-AsoSavedSelections $f2In)
    $f2E1 = ($f2S.Count -eq 20) -and ($f2S[0].name -eq 'Windows only') -and (@($f2S[0].sol.Keys).Count -eq 2) -and ($f2S[0].sol['Windows'].tier -eq 'E5') -and ($f2S[0].sol['MacOS'].tier -eq 'auto') -and (-not @($f2S | Where-Object { $_.name -cmatch 'script|Empty|ONLY' }).Count) -and ($f2S[1].name -eq 'Sel 1') -and ($f2S[1].sol['Windows'].on -eq $true)
    $script:f2Patch = $null; function global:Set-AsoUiState($Patch) { $script:f2Patch = $Patch }
    $f2U = Invoke-AsoApi -Method 'POST' -Path 'uistate' -Body @{ solSaved = $f2In; lastRun_deploy = @{ ids = @('a') }; lastRun_delete = $null; evil = 'x' } -Query @{}
    $f2E2 = ($f2U.ok -eq $true) -and ($script:f2Patch.ContainsKey('lastRun_deploy')) -and ($script:f2Patch.ContainsKey('lastRun_delete')) -and (-not $script:f2Patch.ContainsKey('evil')) -and (@($script:f2Patch.solSaved).Count -eq 20)
    $f2E = $f2E1 -and $f2E2
} finally {
    Remove-Item (Join-Path $f2Cl '*') -Force -ErrorAction SilentlyContinue; Get-ChildItem $f2Dir -Filter 'evidence-pack-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    foreach ($f in $f2Save.Keys) { if ($f2Save[$f]) { Set-Item "function:global:$f" $f2Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
}
$f2Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js')
$f2G = ($f2Js -match 'function evidenceCard\(\)') -and ($f2Js -match "act\('evidencepack', \{ tenantIds: ids, days: days \}\)") -and ($f2Js -match 'function savedSelBar\(\)') -and ($f2Js -match 'saveUi\(\{ solSaved: rest \}\)') -and ($f2Js -match 'Add-ons such as break-glass accounts, tenant-wide settings, Purview and Azure are not saved')
Write-Host ("1.4.2: evidence data={0}; pack encoded, local, no account names={1}; route={2}; saved selections cleaned + run-later keys kept={3}; GUI={4}" -f $f2A, $f2B, $f2C, $f2E, $f2G)
if (-not ($f2A -and $f2B -and $f2C -and $f2E -and $f2G)) { $fail++; Write-Host '1.4.2 check FAILED' }

# ---- 1.5.0: Purview and Azure runs in the change log (previews and demo never), Azure controls and Purview areas in the fix queue (stored results only) ----
$h0Save = @{}; foreach ($f in 'Write-AsoLog', 'Get-AsoCustomer', 'Get-AsoCustomers', 'Get-AsoPurviewLogInfo', 'Get-AsoPurviewLogFile', 'Read-AsoSharedText', 'Get-AsoTenantDir', 'Get-AsoResult', 'Get-AsoPurviewLicence', 'Get-AsoAzurePlanRows', 'Get-AsoBaselineCheck') { $h0Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') $script:h0Log += "$Level $Message" }; $script:h0Log = @()
$h0Cl = Get-AsoSubDir 'changelog'; Remove-Item (Join-Path $h0Cl '*') -Force -ErrorAction SilentlyContinue; $h0Tmp = Join-Path (Get-AsoDataDir) 'h0-test'; Remove-Item -LiteralPath $h0Tmp -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Path (Join-Path $h0Tmp 'azure') -Force | Out-Null; $script:h0Dir = $h0Tmp
$h0T1 = 'a0a0a0a0-1111-1111-1111-111111111111'; $h0T2 = 'a0a0a0a0-2222-2222-2222-222222222222'; $h0P = 'a0a0a0a0-9999-9999-9999-999999999999'
$h0Pend = $script:ChangeLogPending; $h0Rem = $script:AzureRemStart; $h0Plan = $script:AzureRemPlan
try {
    $h0C1 = [pscustomobject]@{ TenantId = $h0T1; DisplayName = 'H0 One'; Via = $h0P; Source = 'GDAP' }; $h0C2 = [pscustomobject]@{ TenantId = $h0T2; DisplayName = 'H0 Two'; Via = ''; Source = 'Direct' }; $h0Demo = [pscustomobject]@{ TenantId = 'a0a0a0a0-3333-3333-3333-333333333333'; DisplayName = 'H0 Demo'; Source = 'Demo' }
    $script:h0Cust = @($h0C1, $h0C2, $h0Demo); function global:Get-AsoCustomer([string]$TenantId) { @($script:h0Cust | Where-Object { $_.TenantId -ieq $TenantId })[0] }; function global:Get-AsoCustomers { @($script:h0Cust) }
    $h0St = Get-AsoAuthState; $h0St.Sessions["Ipps|$h0P"] = @{ RefreshToken = 'SECRET-IPPS'; Account = 'pv@partner.example' }; $h0St.Sessions["ArmWrite|$h0T2"] = @{ RefreshToken = 'SECRET-ARM'; Account = 'az@two.example' }
    $h0W1 = Get-AsoWriteActor $h0C1 'Purview'; $h0W2 = Get-AsoWriteActor $h0C2 'Azure'; $h0W3 = Get-AsoWriteActor $h0C2 'Purview'
    $h0A = ($h0W1.Account -eq 'pv@partner.example') -and ($h0W1.Route -eq 'GDAP partner sign-in') -and ($h0W2.Account -eq 'az@two.example') -and ($h0W2.Route -eq 'Customer sign-in') -and ($h0W3.Account -eq '')
    # Purview: a started run is remembered with who was signed in; the entry is written when the run's log says it is done; demo customers are never noted
    $script:ChangeLogPending = New-Object System.Collections.ArrayList
    $script:h0Info = @{}; function global:Get-AsoPurviewLogInfo([string]$Kind, [string]$TenantId) { $x = $script:h0Info["$Kind|$TenantId"]; if ($x) { $x } else { [pscustomobject]@{ exists = $false; done = $false; failed = $false; text = '' } } }
    function global:Get-AsoPurviewLogFile([string]$Kind, [string]$TenantId) { "$Kind|$TenantId" }; $script:h0Raw = @{}; function global:Read-AsoSharedText([string]$File) { [string]$script:h0Raw[$File] }
    Add-AsoChangeLogPending 'pvrun' $h0C1 'Purview deploy'; Add-AsoChangeLogPending 'pvrun' $h0C1 'Purview deploy'; Add-AsoChangeLogPending 'pvrun' $h0Demo 'Purview deploy'
    $h0Res = Join-Path $h0Tmp 'result.json'; Add-AsoChangeLogPending 'pvremove' $h0C1 'Purview removal' @{ ResultFile = $h0Res }
    $h0N0 = $script:ChangeLogPending.Count; $h0St.Sessions.Remove("Ipps|$h0P")   # the sign-in ends before the run does: the name noted at the start is used
    Complete-AsoChangeLogPending; $h0N1 = ([object[]](Get-AsoChangeLog)).Count
    $script:h0Info["run|$h0T1"] = [pscustomobject]@{ exists = $true; done = $true; failed = $false; text = '' }
    $script:h0Raw["run|$h0T1"] = "Connecting`n##ROW##{`"Area`":`"Labels`",`"Name`":`"L1`",`"Outcome`":`"Created`",`"Detail`":`"Bearer SECRET-ROW`"}`n##ROW##{`"Area`":`"DLP`",`"Name`":`"D1`",`"Outcome`":`"Created`"}`n##ROW##{`"Area`":`"DLP`",`"Name`":`"D2`",`"Outcome`":`"Already exists`"}`n##ROW##not json`n##DONE##"
    Start-Sleep -Milliseconds 1100; Save-AsoJson -Path $h0Res -Depth 4 -Object @([ordered]@{ Type = 'DLP policy'; Name = 'D1'; Outcome = 'Deleted' }, [ordered]@{ Type = 'Label'; Name = 'L1'; Outcome = 'Failed'; Detail = 'in use' })
    Complete-AsoChangeLogPending; $h0L = [object[]](Get-AsoChangeLog); $h0Run = @($h0L | Where-Object { $_.kind -eq 'Purview deploy' })[0]; $h0Del = @($h0L | Where-Object { $_.kind -eq 'Purview removal' })[0]
    $h0B1 = ($h0N0 -eq 2) -and ($h0N1 -eq 0) -and ($h0L.Count -eq 2) -and ($script:ChangeLogPending.Count -eq 0) -and ($h0Run.account -eq 'pv@partner.example') -and ($h0Run.route -eq 'GDAP partner sign-in') -and ($h0Run.counts.Created -eq 2) -and ($h0Run.counts.Alreadyexists -eq 1) -and ($h0Del.counts.Deleted -eq 1) -and ($h0Del.counts.Failed -eq 1) -and ($h0Run.tenantId -eq $h0T1)
    # a failed run without rows is logged as failed; a run that never ends is dropped after 6 hours with a line in the activity log
    Add-AsoChangeLogPending 'pvrun' $h0C2 'Purview deploy'; $script:h0Info["run|$h0T2"] = [pscustomobject]@{ exists = $true; done = $true; failed = $true; text = 'ERROR: x' }; $script:h0Raw["run|$h0T2"] = "ERROR: x`n##DONE##"; Complete-AsoChangeLogPending
    $h0F = @(([object[]](Get-AsoChangeLog)) | Where-Object { $_.tenantId -eq $h0T2 })[0]
    Add-AsoChangeLogPending 'pvremove' $h0C2 'Purview removal' @{ ResultFile = (Join-Path $h0Tmp 'never.json') }; $script:ChangeLogPending[0].Started = (Get-Date).AddHours(-7); Complete-AsoChangeLogPending
    $h0B2 = ($h0F.counts.Failed -eq 1) -and ($h0F.account -eq '') -and ($script:ChangeLogPending.Count -eq 0) -and (([object[]](Get-AsoChangeLog)).Count -eq 3) -and (@($script:h0Log | Where-Object { $_ -match 'did not finish within 6 hours' }).Count -eq 1)
    $h0B = $h0B1 -and $h0B2
    # Azure: one entry per finished remediation / rollback from the run's own result file; never for a preview or a demo customer
    function global:Get-AsoTenantDir([string]$TenantId) { $script:h0Dir }
    $script:AzureRemStart = @{ $h0T2 = (Get-Date).AddMinutes(-5); "$h0T2|rb" = (Get-Date).AddMinutes(-2) }; $script:AzureRemPlan = @{ $h0T2 = @{ controls = @('NS-01', 'DP-02'); whatIf = $false } }
    Save-AsoJson -Path (Join-Path $h0Tmp 'azure/AzureSecurityReview-1.json') -Depth 5 -Object ([ordered]@{ Results = @([ordered]@{ ControlId = 'NS-01'; Category = 'Auto'; NewStatus = 'Remediated' }, [ordered]@{ ControlId = 'NS-01'; Category = 'Auto'; NewStatus = 'Remediated' }, [ordered]@{ ControlId = 'DP-02'; Category = 'Auto'; NewStatus = 'Failed' }, [ordered]@{ ControlId = 'XX-09'; Category = 'Auto'; NewStatus = 'Remediated' }, [ordered]@{ ControlId = 'NS-01'; Category = 'Unreviewed'; NewStatus = 'Open' }) })
    Save-AsoJson -Path (Join-Path $h0Tmp 'azure/AzureSecurityRollback-1.json') -Depth 5 -Object ([ordered]@{ Results = @([ordered]@{ ControlId = 'NS-01'; Outcome = 'Rolled back' }) })
    Add-AsoAzureChangeLog $h0T2 'rem' $true $null $null; Add-AsoAzureChangeLog $h0Demo.TenantId 'rem' $false $null $null; $h0Z0 = ([object[]](Get-AsoChangeLog)).Count
    Add-AsoAzureChangeLog $h0T2 'rem' $false $null $null; Add-AsoAzureChangeLog $h0T2 'rb' $false $null $null; Add-AsoAzureChangeLog $h0T1 'rem' $false $null $null
    $h0Z = [object[]](Get-AsoChangeLog); $h0Rm = @($h0Z | Where-Object { $_.kind -eq 'Azure remediation' -and $_.tenantId -eq $h0T2 })[0]; $h0Rb = @($h0Z | Where-Object { $_.kind -eq 'Azure rollback' })[0]; $h0Nf = @($h0Z | Where-Object { $_.kind -eq 'Azure remediation' -and $_.tenantId -eq $h0T1 })[0]
    $h0ApiSrc = Get-Content -Raw (Join-Path $root 'src/Server/Api.ps1'); $h0Txt = [IO.File]::ReadAllText((Get-AsoChangeLogFile))
    $h0C = ($h0Z0 -eq 3) -and ($h0Z.Count -eq 6) -and ($h0Rm.counts.Remediated -eq 2) -and ($h0Rm.counts.Failed -eq 1) -and ($h0Rm.account -eq 'az@two.example') -and ($h0Rb.counts.Rolledback -eq 1) -and ($h0Nf.counts.Failed -eq 1) -and ($h0Txt -notmatch 'SECRET|Bearer') -and ((Test-AsoChangeLog).ok -eq $true) -and ($h0ApiSrc -match 'Add-AsoAzureChangeLog `\$tid `\$k `\$w `\$s `\$null') -and ($h0ApiSrc -match "Add-AsoChangeLogPending 'pvrun' \`$c 'Purview deploy'") -and ($h0ApiSrc -match "if \(-not \`$what\) \{ Add-AsoChangeLogPending 'pvremove'")
    # fix queue: Azure = failing controls that can be remediated automatically; Purview = licensed areas without an ALSO object; no result = not in the queue
    $script:h0Az = @([pscustomobject]@{ tenantId = $h0T1; controlId = 'NS-01'; check = 'NSG'; resources = 3; auto = $true; impact = 'Low' }, [pscustomobject]@{ tenantId = $h0T1; controlId = 'DP-02'; check = 'Keys'; resources = 0; auto = $true; impact = '' }, [pscustomobject]@{ tenantId = $h0T1; controlId = 'IM-03'; check = 'Manual'; resources = 2; auto = $false; impact = '' }, [pscustomobject]@{ tenantId = $h0T1; controlId = 'LT-04'; check = 'Paid plan'; resources = 1; auto = $true; impact = 'Paid' })
    function global:Get-AsoAzurePlanRows([string[]]$Ids) { @($script:h0Az | Where-Object { $_.tenantId -in $Ids }) }
    $script:h0Pv = @{ $h0T1 = [pscustomobject]@{ Status = 'OK'; Tables = @([pscustomobject]@{ Id = 'labels'; Rows = @([pscustomobject]@{ Label = 'BP-ALSO-Confidential' }) }, [pscustomobject]@{ Id = 'dlp'; Rows = @([pscustomobject]@{ Policy = 'Own policy' }) }, [pscustomobject]@{ Id = 'retention'; Rows = @() }) }; $h0T2 = [pscustomobject]@{ Status = 'Unavailable'; Tables = @() } }
    function global:Get-AsoResult([string]$TenantId, [string]$Id) { if ($Id -eq 'Purview') { $script:h0Pv[$TenantId] } }
    $script:h0Lic = @{ eligible = $true; labelsOnly = $false }; function global:Get-AsoPurviewLicence($Tenant) { [pscustomobject]$script:h0Lic }
    $h0QA = @(Get-AsoQueueAzure $h0C1); $h0QP = @(Get-AsoQueuePurview $h0C1); $h0QP2 = @(Get-AsoQueuePurview $h0C2); $script:h0Lic.labelsOnly = $true; $h0QP3 = @(Get-AsoQueuePurview $h0C1); $script:h0Lic.eligible = $false; $h0QP4 = @(Get-AsoQueuePurview $h0C1); $script:h0Lic = @{ eligible = $true; labelsOnly = $false }
    $h0D1 = ($h0QA.Count -eq 2) -and (@($h0QA | ForEach-Object { $_.controlId }) -join ',') -eq 'NS-01,LT-04' -and (($h0QP -join ',') -eq 'DLP policies,Retention policies') -and ($h0QP2.Count -eq 0) -and ($h0QP3.Count -eq 0) -and ($h0QP4.Count -eq 0)
    function global:Get-AsoBaselineCheck($Tenant) { $null }; $script:FixQueueSummary = $null
    $h0Q = Invoke-AsoApi -Method 'GET' -Path 'baseline/queue' -Body $null -Query @{}; $h0Row = @($h0Q.rows)[0]
    $h0D2 = ($h0Q.customers -eq 1) -and ($h0Q.azure -eq 2) -and ($h0Q.purview -eq 2) -and ($h0Q.items -eq 4) -and ($h0Q.policies -eq 0) -and ($h0Q.notChecked -eq 3) -and ($h0Row.name -eq 'H0 One') -and (@($h0Row.items).Count -eq 4) -and (@($h0Row.items | Where-Object { $_.type -eq 'Azure control' -and $_.detail -match 'Paid: asks for a typed confirmation' }).Count -eq 1) -and ($script:FixQueueSummary.items -eq 4)
    $h0D = $h0D1 -and $h0D2
} finally {
    try { $h0St2 = Get-AsoAuthState; foreach ($k in @($h0St2.Sessions.Keys)) { if ([string]$k -match 'a0a0a0a0-') { $h0St2.Sessions.Remove($k) } } } catch { }
    Remove-Item -LiteralPath $h0Tmp -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item (Join-Path $h0Cl '*') -Force -ErrorAction SilentlyContinue; $script:ChangeLogPending = $h0Pend; $script:AzureRemStart = $h0Rem; $script:AzureRemPlan = $h0Plan; $script:FixQueueSummary = $null
    foreach ($f in $h0Save.Keys) { if ($h0Save[$f]) { Set-Item "function:global:$f" $h0Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
}
$h0Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js')
$h0G = ($h0Js -match "btn\('Fix Azure controls\.\.\.'") -and ($h0Js -match "btn\('Fix Purview baseline\.\.\.'") -and ($h0Js -match "mode: 'purview', lock: true, tenantIds: p\.map") -and ($h0Js -notmatch 'Purview and Azure runs are not in this log yet')
Write-Host ("1.5.0: who for Purview / Azure={0}; Purview runs logged when finished={1}; Azure runs logged, no previews, no secrets={2}; fix queue Azure + Purview={3}; GUI={4}" -f $h0A, $h0B, $h0C, $h0D, $h0G)
if (-not ($h0A -and $h0B -and $h0C -and $h0D -and $h0G)) { $fail++; Write-Host '1.5.0 check FAILED' }

# ---- 1.5.1: start with Windows in the background (per-user shortcut, read-only), alerts (Windows notification, Teams, webhook) without secrets in files or the log ----
$i1Save = @{}; foreach ($f in 'Write-AsoLog', 'Add-AsoWebJob', 'Send-AsoWindowsNotification', 'Send-AsoNotifyHttp', 'Test-AsoChangeLog', 'Get-AsoIdleMinutes', 'Get-AsoNotifyConfig') { $i1Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') $script:i1Log += "$Level $Message" }; $script:i1Log = @()
function global:Get-AsoIdleMinutes { 480 }
$i1Dir = Get-AsoSubDir 'notify'; Remove-Item (Join-Path $i1Dir '*') -Force -ErrorAction SilentlyContinue
$i1Secret = 'https://prod-12.westeurope.logic.azure.com/workflows/abc123/triggers/manual/paths/invoke?sig=TOPSECRETSIG'
$i1Tick = $script:ChangeLogWatchTick
try {
    # addresses: https only, complete, no user name or password, no spaces
    $i1A = (-not (Test-AsoNotifyUrl $i1Secret)) -and ((Test-AsoNotifyUrl 'http://example.com/hook') -match 'https') -and [bool](Test-AsoNotifyUrl '') -and [bool](Test-AsoNotifyUrl '/relative/path') -and [bool](Test-AsoNotifyUrl 'https://user:pw@example.com/x') -and [bool](Test-AsoNotifyUrl 'https://example.com/a b') -and [bool](Test-AsoNotifyUrl ('https://example.com/' + ('a' * 2000))) -and [bool](Test-AsoNotifyUrl 'file:///c:/x')
    # settings: a bad address changes nothing; the stored file and the view never hold the address (here: no DPAPI, memory only); remove works
    $i1Thrown = $false; try { Set-AsoNotifyConfig -Teams 'http://example.com/x' } catch { $i1Thrown = $true }
    $i1C0 = Get-AsoNotifyConfig
    Set-AsoNotifyConfig -Windows $true -Teams $i1Secret
    $i1C1 = Get-AsoNotifyConfig; $i1File = [string](Get-Content -Raw (Get-AsoNotifyFile)); $i1View = Get-AsoNotifyView; $i1ViewTxt = $i1View | ConvertTo-Json -Depth 5
    $i1R = Api-NotifySet ([pscustomobject]@{ webhook = 'http://plain.example/x' }); $i1R2 = Api-NotifySet @{ webhook = 'https://psa.example/api/alerts?key=WEBHOOKKEY' }; $i1R3 = Api-NotifySet ([pscustomobject]@{})
    $i1C2 = Get-AsoNotifyConfig
    $i1B = $i1Thrown -and (-not $i1C0.Teams) -and (-not $i1C0.Windows) -and ($i1C1.Teams -eq $i1Secret) -and $i1C1.Windows -and ($i1File -notmatch 'TOPSECRETSIG|logic\.azure') -and ($i1ViewTxt -notmatch 'TOPSECRETSIG|workflows') -and ($i1View.teamsHost -eq 'prod-12.westeurope.logic.azure.com') -and $i1View.teamsSet -and (-not $i1View.webhookSet) -and
        ($i1R.ok -eq $false) -and ($i1R.error -match 'https') -and $i1R2.ok -and ($i1R3.ok -eq $false) -and ($i1C2.Webhook -match 'WEBHOOKKEY') -and ($i1C2.Teams -eq $i1Secret) -and (-not (($script:i1Log -join "`n") -match 'TOPSECRETSIG|WEBHOOKKEY|psa\.example')) -and (($script:i1Log -join "`n") -match 'webhook address set') -and (($i1R2 | ConvertTo-Json -Depth 6) -notmatch 'WEBHOOKKEY')
    # the message: kind, count and customer names only; at most 20 names; control characters removed; both bodies are valid JSON
    $i1Names = @(1..25 | ForEach-Object { "Cust $_" }); $i1Names[0] = "Bad`r`nName`t1"
    $i1M = New-AsoNotifyMessage -Kind 'baseline' -Customers $i1Names -Count 25 -Version '9.9.9'; $i1G = $i1M.Webhook | ConvertFrom-Json; $i1T = $i1M.Teams | ConvertFrom-Json
    $i1Unk = $false; try { [void](New-AsoNotifyMessage -Kind 'nope') } catch { $i1Unk = $true }
    $i1Sig = New-AsoNotifyMessage -Kind 'signin' -Count 4; $i1Tst = New-AsoNotifyMessage -Kind 'test'
    $i1C = ($i1G.kind -eq 'baseline') -and ($i1G.count -eq 25) -and (@($i1G.customers).Count -eq 20) -and ($i1G.more -eq 5) -and ($i1G.version -eq '9.9.9') -and ($i1G.product -eq 'ALSecuro') -and ($i1G.customers[0] -notmatch '[\r\n\t]') -and ((@($i1G.PSObject.Properties.Name) | Sort-Object) -join ',') -eq 'count,customers,kind,more,product,title,utc,version' -and
        ($i1T.type -eq 'message') -and ($i1T.attachments[0].contentType -eq 'application/vnd.microsoft.card.adaptive') -and ($i1T.attachments[0].content.type -eq 'AdaptiveCard') -and ($i1T.attachments[0].content.body[1].text -match '25 customer\(s\).*and 5 more') -and $i1Unk -and ($i1Sig.Text -match '^4 sign-in') -and ($i1Tst.Title -eq 'ALSecuro: Test alert')
    # sending: nothing without a channel; the web requests run in a quiet job; the result is kept without the address; a failed delivery is a warning in the log
    $script:i1Jobs = @(); function global:Add-AsoWebJob { param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) $script:i1Jobs += [pscustomobject]@{ Name = $Name; Script = $Script; Arguments = $Arguments; OnDone = $OnDone; Quiet = [bool]$Quiet; Immediate = [bool]$Immediate }; 1 }
    $script:i1Win = @(); function global:Send-AsoWindowsNotification([string]$Title, [string]$Text) { $script:i1Win += "$Title|$Text"; $true }
    $i1RealHttp = $i1Save['Send-AsoNotifyHttp']
    $i1H1 = & $i1RealHttp -Url 'http://example.com/x' -Json '{}'; $i1H2 = & $i1RealHttp -Url 'https://127.0.0.1:1/hook/PATHSECRET?sig=QUERYSECRET' -Json '{}'
    $script:i1Sent = @(); function global:Send-AsoNotifyHttp { param([string]$Url, [string]$Json) $script:i1Sent += [pscustomobject]@{ Url = $Url; Json = $Json }; if ($Url -match 'psa') { [pscustomobject]@{ ok = $false; status = 500; error = 'The server answered with status 500.' } } else { [pscustomobject]@{ ok = $true; status = 202; error = '' } } }
    $i1S1 = Send-AsoAlert -Kind 'outside' -Customers @('Contoso', 'Fabrikam') -Count 2
    $i1J = $script:i1Jobs[0]; $AsoArgs = $i1J.Arguments; $i1Out = @(& $i1J.Script); $script:i1Log = @(); [void](& $i1J.OnDone ([pscustomobject]@{ Output = $i1Out }) $i1J)
    $i1Last = [string](Get-Content -Raw (Get-AsoNotifyLastFile)); $i1LastO = $i1Last | ConvertFrom-Json; $i1LogTxt = $script:i1Log -join "`n"
    Set-AsoNotifyConfig -Windows $false -Teams '' -Webhook ''; $script:i1Jobs = @(); $script:i1Win = @(); $i1S2 = Send-AsoAlert -Kind 'baseline' -Customers @('Contoso') -Count 1; $i1NoJob = $script:i1Jobs.Count
    Set-AsoNotifyConfig -Windows $true; $i1S3 = Send-AsoAlert -Kind 'backupFailed' -Customers @('Contoso') -Count 1; $i1T1 = Api-NotifyTest
    $i1D = $i1S1 -and ($i1J.Name -eq 'Alert') -and $i1J.Quiet -and $i1J.Immediate -and ($script:i1Sent.Count -eq 2) -and ($script:i1Sent[0].Url -eq $i1Secret) -and (($script:i1Sent[0].Json | ConvertFrom-Json).type -eq 'message') -and (($script:i1Sent[1].Json | ConvertFrom-Json).customers -join ',') -eq 'Contoso,Fabrikam' -and
        ($i1LastO.kind -eq 'outside') -and ($i1LastO.windows -eq $true) -and ($i1LastO.teams.ok -eq $true) -and ($i1LastO.webhook.ok -eq $false) -and ($i1LastO.webhook.status -eq 500) -and ($i1Last -notmatch 'TOPSECRETSIG|WEBHOOKKEY|logic\.azure|psa\.example') -and ($i1LogTxt -match '^WARN Alert \(outside\): Windows notification shown; Teams delivered; webhook failed') -and ($i1LogTxt -notmatch 'TOPSECRETSIG|WEBHOOKKEY') -and
        ($i1S2 -eq $false) -and ($i1NoJob -eq 0) -and $i1S3 -and ($script:i1Jobs.Count -eq 0) -and ($script:i1Win.Count -eq 2) -and ($script:i1Win[0] -match 'Scheduled backup failed\|1 customer\(s\): Contoso') -and $i1T1.ok -and
        ($i1H1.ok -eq $false) -and ($i1H1.error -match 'https') -and ($i1H2.ok -eq $false) -and ($i1H2.error -notmatch 'PATHSECRET|QUERYSECRET')
    Set-AsoNotifyConfig -Windows $false; $i1T2 = Api-NotifyTest; $i1D = $i1D -and ($i1T2.ok -eq $false)
    # the daily change-log check alerts once per break, again only when the break changes; the scheduled jobs send their alerts
    Set-AsoNotifyConfig -Windows $true; $script:i1Win = @(); Set-AsoLocalSetting 'changeLogAlerted' ''
    $script:i1Cl = [pscustomobject]@{ ok = $false; firstBad = 3; reason = 'This entry was edited after it was written.' }; function global:Test-AsoChangeLog { $script:i1Cl }
    $i1Now = Get-Date; $script:ChangeLogWatchTick = $i1Now.AddHours(-25); Invoke-AsoChangeLogWatch $i1Now; $i1W1 = $script:i1Win.Count
    Invoke-AsoChangeLogWatch $i1Now; $i1W2 = $script:i1Win.Count
    $script:ChangeLogWatchTick = $i1Now.AddHours(-25); Invoke-AsoChangeLogWatch $i1Now; $i1W3 = $script:i1Win.Count
    $script:i1Cl = [pscustomobject]@{ ok = $false; firstBad = 2; reason = 'x' }; $script:ChangeLogWatchTick = $i1Now.AddHours(-25); Invoke-AsoChangeLogWatch $i1Now; $i1W4 = $script:i1Win.Count
    $script:i1Cl = [pscustomobject]@{ ok = $true; firstBad = 0; reason = '' }; $script:ChangeLogWatchTick = $i1Now.AddHours(-25); Invoke-AsoChangeLogWatch $i1Now; $i1W5 = $script:i1Win.Count; $i1Seen = [string](Get-AsoLocalSetting 'changeLogAlerted' 'x')
    $i1Api = Get-Content -Raw (Join-Path $root 'src/Server/Api.ps1'); $i1Srv = Get-Content -Raw (Join-Path $root 'src/Server/Server.ps1')
    $i1E = ($i1W1 -eq 1) -and ($i1W2 -eq 1) -and ($i1W3 -eq 1) -and ($i1W4 -eq 2) -and ($i1W5 -eq 2) -and ($i1Seen -eq '') -and ($i1Api -match "Send-AsoAlert -Kind 'baseline'") -and ($i1Api -match "Send-AsoAlert -Kind 'outside'") -and ($i1Api -match "Send-AsoAlert -Kind 'backupFailed'") -and ($i1Api -match "Send-AsoAlert -Kind 'signin'") -and ($i1Api -match 'Invoke-AsoChangeLogWatch \$now')
    # start with Windows: a shortcut for this user only that starts the normal start script without a window; while it exists the idle stop is off. Not available outside Windows.
    $i1Sp = Get-AsoStartupLinkSpec; $i1Bv = Get-AsoBackgroundView; $i1Bs = Api-BackgroundSet ([pscustomobject]@{ enabled = $true })
    $i1F = ($i1Sp.Arguments -match '-File "[^"]*Start-ALSecuro\.ps1" -NoBrowser$') -and ($i1Sp.Arguments -notmatch '-Command|-Enc') -and ($i1Sp.Target -match 'pwsh') -and ($i1Srv -match '-and -not \(Test-AsoBackgroundOn\)\) \{ \$script:Web\.Running = \$false') -and ($i1Api -match "GetFolderPath\('Startup'\)") -and ($i1Api -notmatch 'schtasks|HKLM|Register-ScheduledTask') -and
        ($IsWindows -or ((-not (Test-AsoBackgroundOn)) -and (-not $i1Bv.available) -and (-not $i1Bv.enabled) -and ($i1Bs.ok -eq $false) -and ($i1Bs.error -match 'needs Windows'))) -and ($i1Api -match "'POST notify/set'") -and ($i1Api -match "'POST notify/test'") -and ($i1Api -match "'POST background/set'") -and ($i1Api -match 'notify = \(Get-AsoNotifyView\); background = \(Get-AsoBackgroundView\)')
    $i1Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js')
    $i1G2 = ($i1Js -match 'Background and alerts') -and ($i1Js -match "act\('background/set'") -and ($i1Js -match "act\('notify/test'") -and ($i1Js -match 'never changes a customer') -and ($i1Js -match 'is not shown again') -and ($i1Js -match 'Send test alert')
} finally {
    foreach ($f in $i1Save.Keys) { if ($i1Save[$f]) { Set-Item "function:global:$f" $i1Save[$f] } else { Remove-Item "function:$f" -ErrorAction SilentlyContinue } }
    $script:ChangeLogWatchTick = $i1Tick; try { Set-AsoNotifyConfig -Windows $false -Teams '' -Webhook '' } catch { }; Remove-Item (Join-Path $i1Dir '*') -Force -ErrorAction SilentlyContinue
}
Write-Host ("1.5.1: addresses https only={0}; settings without the address={1}; message content={2}; sending + result + log={3}; change-log watch + job alerts={4}; start with Windows={5}; GUI={6}" -f $i1A, $i1B, $i1C, $i1D, $i1E, $i1F, $i1G2)
if (-not ($i1A -and $i1B -and $i1C -and $i1D -and $i1E -and $i1F -and $i1G2)) { $fail++; Write-Host '1.5.1 check FAILED' }

# ---- 1.5.2: approved fix rule - creates MISSING, unassigned policies only; pilot first; stops at a failure; only with a live sign-in for changes; never Conditional Access or settings ----
$j2Fn = 'Write-AsoLog', 'Add-AsoWebJob', 'Get-AsoCustomers', 'Get-AsoCustomer', 'Test-AsoSignedIn', 'New-AsoNeedWrite', 'Test-AsoTenantBlocked', 'Get-AsoManualGroups', 'Api-BaselineQueue', 'Send-AsoAlert', 'Send-AsoMessage', 'Invoke-AsoFixRuleTenant', 'Get-AsoPackagePlan', 'Invoke-AsoCloneApply', 'Get-AsoTenantProfileFromResult', 'Get-AsoWriteActor', 'Get-AsoBackupDir', 'Initialize-AsoDemo', 'Set-AsoDemoTenant', 'Stop-AsoDemo'
$j2Save = @{}; foreach ($f in $j2Fn) { $j2Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') $script:j2Log += "$Level $Message" }; $script:j2Log = @()
Remove-Item (Join-Path (Get-AsoSubDir 'rules') '*') -Force -ErrorAction SilentlyContinue; $j2Cl = Get-AsoSubDir 'changelog'; Remove-Item (Join-Path $j2Cl '*') -Force -ErrorAction SilentlyContinue
$j2Jobs0 = $script:ActiveJobs; $j2Tick = $script:FixRuleTick; $j2Lcr = $script:LastChangeRequest; $j2Bn = $script:BaselineNotice
try {
    # what a rule can ever do is fixed in code: no Conditional Access, no tenant-wide (singleton) type, no high-risk type
    $j2Ty = @(Get-AsoFixRuleTypes); $j2All = @{}; foreach ($x in @(Get-AsoCloneTypes)) { $j2All[[string]$x.Id] = $x }
    $j2A = ($j2Ty.Count -ge 8) -and (-not @($j2Ty | Where-Object { -not $j2All.ContainsKey($_) -or $j2All[$_].Kind -ne 'collection' -or $j2All[$_].Risk -eq 'High' -or $_ -match 'Conditional|Auth|NamedLocation|CrossTenant|Script' }).Count) -and (@(Get-AsoFixRuleFamilies | ForEach-Object { $_.id }) -notcontains 'ConditionalAccess') -and (@(Get-AsoFixRuleFamilies).Count -ge 3)
    # which customers and items: pure selection from the fix queue
    $j2I = { param($t, $n, $f, $s) [pscustomobject]@{ key = "$t|$n".ToLowerInvariant(); type = $t; name = $n; family = $f; state = $s } }
    $j2Q = @(
        [pscustomobject]@{ tenantId = 'AAAAAAAA-0000-0000-0000-000000000001'; name = 'One'; checkedUtc = '2026-12-01T00:00:00Z'; stale = $false; items = @((& $j2I 'IntuneSettingsCatalog' 'W1' 'Windows' 'Missing'), (& $j2I 'ConditionalAccessPolicy' 'CA1' 'ConditionalAccess' 'Missing'), (& $j2I 'ConditionalAccessPolicy' 'CA2' 'Windows' 'Missing'), (& $j2I 'Tenant-wide setting' 'S1' 'Settings' 'Different'), (& $j2I 'IntuneCompliancePolicy' 'W2' 'Windows' 'Different'), (& $j2I 'IntuneCompliancePolicy' 'M1' 'MacOS' 'Missing'), (& $j2I 'MacScript' 'MS' 'Windows' 'Missing')) }
        [pscustomobject]@{ tenantId = 'aaaaaaaa-0000-0000-0000-000000000002'; name = 'Two'; checkedUtc = '2026-12-01T00:00:00Z'; stale = $true; items = @((& $j2I 'IntuneSettingsCatalog' 'W1' 'Windows' 'Missing')) }
        [pscustomobject]@{ tenantId = 'aaaaaaaa-0000-0000-0000-000000000003'; name = 'Three'; checkedUtc = '2026-12-02T00:00:00Z'; stale = $false; items = @((& $j2I 'IntuneSettingsCatalog' 'W1' 'Windows' 'Missing')) }
        [pscustomobject]@{ tenantId = 'aaaaaaaa-0000-0000-0000-000000000004'; name = 'Four'; checkedUtc = '2026-12-02T00:00:00Z'; stale = $false; items = @((& $j2I 'IntuneSettingsCatalog' 'W1' 'Windows' 'Missing')) }
        [pscustomobject]@{ tenantId = 'aaaaaaaa-0000-0000-0000-000000000005'; name = 'Five'; checkedUtc = ''; stale = $false; items = @((& $j2I 'Azure control' 'x' 'Azure' 'Failing')) })
    $j2R = { param($en, $fam, $scope, $att) [pscustomobject]@{ enabled = $en; families = @($fam); scope = $scope; stopped = $false; attempted = $att; pilotUtc = '' } }
    $j2Grp = @([pscustomobject]@{ id = 'g1'; members = @('aaaaaaaa-0000-0000-0000-000000000003') })
    $j2W1 = @(Select-AsoFixRuleWork -Rule (& $j2R $true 'Windows' 'all' @{}) -QueueRows $j2Q -Groups $j2Grp)
    $j2W2 = @(Select-AsoFixRuleWork -Rule (& $j2R $true 'Windows' 'g1' @{}) -QueueRows $j2Q -Groups $j2Grp); $j2W3 = @(Select-AsoFixRuleWork -Rule (& $j2R $true 'Windows' 'gone' @{}) -QueueRows $j2Q -Groups $j2Grp)
    $j2W4 = @(Select-AsoFixRuleWork -Rule (& $j2R $true 'Windows' 'all' @{ 'aaaaaaaa-0000-0000-0000-000000000003' = '2026-12-02T00:00:00Z'; 'aaaaaaaa-0000-0000-0000-000000000004' = '2026-11-30T00:00:00Z' }) -QueueRows $j2Q -Groups $j2Grp)
    $j2W5 = @(Select-AsoFixRuleWork -Rule (& $j2R $false 'Windows' 'all' @{}) -QueueRows $j2Q -Groups $j2Grp); $j2St = (& $j2R $true 'Windows' 'all' @{}); $j2St.stopped = $true; $j2W6 = @(Select-AsoFixRuleWork -Rule $j2St -QueueRows $j2Q -Groups $j2Grp); $j2W7 = @(Select-AsoFixRuleWork -Rule (& $j2R $true @() 'all' @{}) -QueueRows $j2Q -Groups $j2Grp)
    $j2B = ($j2W1.Count -eq 3) -and (($j2W1 | ForEach-Object { $_.name }) -join ',') -eq 'One,Three,Four' -and ($j2W1[0].keys.Count -eq 1) -and ($j2W1[0].keys[0] -eq 'intunesettingscatalog|w1') -and (($j2W1[0].types -join ',') -eq 'IntuneSettingsCatalog') -and ($j2W2.Count -eq 1) -and ($j2W2[0].name -eq 'Three') -and ($j2W3.Count -eq 0) -and
        (($j2W4 | ForEach-Object { $_.name }) -join ',') -eq 'One,Four' -and ($j2W5.Count -eq 0) -and ($j2W6.Count -eq 0) -and ($j2W7.Count -eq 0)
    # approving: needs the word typed; Conditional Access cannot be named; a missing group is refused; a new approval starts a new pilot
    $script:j2Groups = @([pscustomobject]@{ id = 'g1'; name = 'Pilot group'; kind = 'manual'; members = @('aaaaaaaa-0000-0000-0000-000000000003') }); function global:Get-AsoManualGroups { @($script:j2Groups) }
    $j2S1 = Api-FixRuleSet @{ enabled = $true; families = @('Windows', 'ConditionalAccess'); scope = 'all' }; $j2En1 = (Get-AsoFixRule).enabled
    $j2S2 = Api-FixRuleSet @{ enabled = $true; families = @('ConditionalAccess'); scope = 'all'; confirmed = $true; typed = 'APPROVE' }
    $j2S3 = Api-FixRuleSet @{ enabled = $true; families = @('Windows'); scope = 'nope'; confirmed = $true; typed = 'APPROVE' }
    $j2S4 = Api-FixRuleSet @{ enabled = $true; families = @('Windows', 'ConditionalAccess'); scope = 'all'; confirmed = $true; typed = 'approve' }
    $j2S5 = Api-FixRuleSet @{ enabled = $true; families = @('Windows', 'ConditionalAccess'); scope = 'all'; confirmed = $true; typed = 'APPROVE' }; $j2Rule = Get-AsoFixRule
    $j2Rule.pilotUtc = '2026-12-01T00:00:00Z'; $j2Rule.stopped = $true; $j2Rule.stopReason = 'x'; $j2Rule.attempted['a'] = 'b'; Save-AsoFixRule $j2Rule; $j2Res = Api-FixRuleResume; $j2Rule2 = Get-AsoFixRule
    $j2S6 = Api-FixRuleSet @{ enabled = $true; families = @('Windows'); scope = 'g1'; confirmed = $true; typed = 'APPROVE' }; $j2Rule3 = Get-AsoFixRule; $j2S7 = Api-FixRuleSet @{ enabled = $false }; $j2Off = (Get-AsoFixRule).enabled
    $j2C = $j2S1.needsConfirm -and ($j2S1.typed -eq 'APPROVE') -and ($j2S1.message -match 'ALL customers') -and ($j2S1.message -notmatch 'ConditionalAccess,|, ConditionalAccess') -and (-not $j2En1) -and ($j2S2.ok -eq $false) -and (-not $j2S2.needsConfirm) -and ($j2S3.ok -eq $false) -and $j2S4.needsConfirm -and $j2S5.ok -and $j2Rule.enabled -and (($j2Rule.families -join ',') -eq 'Windows') -and $j2Rule.approvedBy -and $j2Rule.approvedUtc -and
        $j2Res.ok -and (-not $j2Rule2.stopped) -and (-not $j2Rule2.pilotUtc) -and ($j2Rule2.attempted['a'] -eq 'b') -and $j2S6.ok -and ($j2Rule3.scope -eq 'g1') -and ($j2Rule3.attempted.Count -eq 0) -and $j2S7.ok -and (-not $j2Off) -and (($script:j2Log -join "`n") -match 'Approved fix rule: approved by')
    # the schedule: only with a live sign-in for changes, nothing else running, nobody working; the first run is ONE customer; a customer that is not ready is never prompted and not tried again
    [void](Api-FixRuleSet @{ enabled = $true; families = @('Windows'); scope = 'all'; confirmed = $true; typed = 'APPROVE' })
    $j2Mk = { param($n, $src) [pscustomobject]@{ TenantId = "aaaaaaaa-0000-0000-0000-00000000000$n"; DisplayName = @('', 'One', 'Two', 'Three', 'Four', 'Five')[$n]; Source = $src; Via = '' } }
    $script:j2Cust = @((& $j2Mk 1 'Direct'), (& $j2Mk 2 'Direct'), (& $j2Mk 3 'Direct'), (& $j2Mk 4 'Direct'), (& $j2Mk 5 'Direct')); function global:Get-AsoCustomers { @($script:j2Cust) }; function global:Get-AsoCustomer([string]$TenantId) { @($script:j2Cust | Where-Object { $_.TenantId -ieq $TenantId })[0] }
    $script:j2Live = @(); function global:Test-AsoSignedIn { param($Tenant, [string]$Client = 'Graph') ($Client -eq 'GraphWrite') -and ([string]$Tenant.DisplayName -in $script:j2Live) }
    $script:j2NotReady = @(); $script:j2NwCalls = @(); function global:New-AsoNeedWrite($Tenants, [string[]]$Types = @(), [switch]$SessionOnly) { $script:j2NwCalls += "$($Tenants[0].DisplayName)|$($Types -join '+')|$([bool]$SessionOnly)"; if ([string]$Tenants[0].DisplayName -in $script:j2NotReady) { @{ ok = $false; needsWrite = $false } } else { $null } }
    function global:Test-AsoTenantBlocked($Tenant, [int]$Minutes = 30) { $false }
    function global:Api-BaselineQueue { @{ ok = $true; rows = @($script:j2Rows) } }; $script:j2Rows = $j2Q
    $script:j2Jobs = @(); function global:Add-AsoWebJob { param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) $script:j2Jobs += [pscustomobject]@{ Name = $Name; Script = $Script; Arguments = $Arguments; OnDone = $OnDone; Quiet = [bool]$Quiet; Info = [pscustomobject]@{ started = (Get-Date).ToUniversalTime().ToString('o') } }; 1 }
    $script:ActiveJobs = New-Object System.Collections.ArrayList; $script:LastChangeRequest = $null; $j2Now = Get-Date
    $j2Run = { param($min) $script:FixRuleTick = $j2Now.AddMinutes(-$min); $script:j2Jobs = @(); Invoke-AsoFixRuleSchedule $j2Now; $script:j2Jobs.Count }
    $j2N1 = & $j2Run 6                                              # nobody signed in for changes
    $script:j2Live = @('One', 'Three', 'Four'); $j2N2 = & $j2Run 2  # not yet 5 minutes
    [void]$script:ActiveJobs.Add([pscustomobject]@{ Name = 'Apply configuration'; Info = [pscustomobject]@{ quiet = $false } }); $j2N3 = & $j2Run 6; $script:ActiveJobs.Clear()
    [void]$script:ActiveJobs.Add([pscustomobject]@{ Name = 'Alerts (auto)'; Info = [pscustomobject]@{ quiet = $true } }); $script:LastChangeRequest = $j2Now.AddMinutes(-3); $j2N4 = & $j2Run 6; $script:LastChangeRequest = $j2Now.AddMinutes(-11)
    $script:j2NotReady = @('One'); $j2N5 = & $j2Run 6; $j2Att = (Get-AsoFixRule).attempted['aaaaaaaa-0000-0000-0000-000000000001']; $j2Nw = $script:j2NwCalls -join ';'
    $script:j2NotReady = @(); $j2N6 = & $j2Run 6; $j2Pj = $script:j2Jobs[0]
    $j2D = ($j2N1 -eq 0) -and ($j2N2 -eq 0) -and ($j2N3 -eq 0) -and ($j2N4 -eq 0) -and ($j2N5 -eq 0) -and ($j2Att -eq '2026-12-01T00:00:00Z') -and ($j2Nw -eq 'One|IntuneSettingsCatalog|True') -and ($j2N6 -eq 1) -and ($j2Pj.Name -eq 'Approved fix rule') -and (-not $j2Pj.Quiet) -and $j2Pj.Arguments.Pilot -and (@($j2Pj.Arguments.Work).Count -eq 1) -and ($j2Pj.Arguments.Work[0].Tenant.DisplayName -eq 'Three') -and (($j2Pj.Arguments.Work[0].Work.keys -join ',') -eq 'intunesettingscatalog|w1')
    # the run: the pilot counts only without a failure; then the others; a failure stops the rule and alerts; everything is in the change log as "automatic rule"
    function global:Send-AsoMessage { param($m) }; function global:Initialize-AsoDemo { }; function global:Set-AsoDemoTenant { param($t) }; function global:Stop-AsoDemo { }
    function global:Get-AsoWriteActor($Tenant, [string]$For = 'Graph') { @{ Account = 'tech@msp.example'; Route = 'Customer sign-in' } }; function global:Get-AsoBackupDir($Tenant) { Join-Path (Get-AsoDataDir) 'j2-none' }
    $script:j2Alerts = @(); function global:Send-AsoAlert { param([string]$Kind, [string[]]$Customers = @(), [int]$Count = 0) $script:j2Alerts += "$Kind|$($Customers -join '+')"; $true }
    $script:j2Fail = @(); $script:j2Calls = @(); function global:Invoke-AsoFixRuleTenant { param($Tenant, [string[]]$Keys, [string[]]$Families, [hashtable]$StopFlag, [scriptblock]$OnProgress) $script:j2Calls += [string]$Tenant.DisplayName; if ([string]$Tenant.DisplayName -in $script:j2Fail) { throw 'boom' }; @([pscustomobject]@{ Type = 'IntuneSettingsCatalog'; Name = 'W1'; Action = 'Create'; Outcome = 'Created'; Detail = ''; TenantId = $Tenant.TenantId; Tenant = $Tenant.DisplayName; Id = 'x' }) }
    $j2Exec = { param($job) $AsoArgs = $job.Arguments; $o = @(& $job.Script); $sum = & $job.OnDone ([pscustomobject]@{ Output = $o }) $job; [pscustomobject]@{ Out = $o; Sum = [string]$sum } }
    $j2X1 = & $j2Exec $j2Pj; $j2Ra = Get-AsoFixRule; $j2Log1 = @(([object[]](Get-AsoChangeLog)) | Where-Object { $_.kind -eq 'Deploy (automatic rule)' })
    $j2N7 = & $j2Run 6; $j2Bj = $script:j2Jobs[0]; $script:j2Fail = @('Four'); $j2X2 = & $j2Exec $j2Bj; $j2Rb = Get-AsoFixRule; $j2Log2 = @(([object[]](Get-AsoChangeLog)) | Where-Object { $_.kind -eq 'Deploy (automatic rule)' })
    $j2N8 = & $j2Run 6; $j2View = Get-AsoFixRuleView
    # three customers failing completely in a row: the fourth is not started
    $script:j2Fail = @('One', 'Two', 'Three'); $script:j2Calls = @(); $j2Hj = [pscustomobject]@{ Name = 'Approved fix rule'; Arguments = @{ Pilot = $false; Stop = @{}; Work = @(1, 2, 3, 4 | ForEach-Object { @{ Tenant = (& $j2Mk $_ 'Direct'); Work = [pscustomobject]@{ keys = @('k'); families = @('Windows'); checkedUtc = 'c' } } }) }; Script = $j2Bj.Script }
    $AsoArgs = $j2Hj.Arguments; $j2Ho = @(& $j2Hj.Script)
    $j2E = ($j2X1.Sum -match '\(pilot\): 1 item\(s\) created for 1 customer') -and $j2Ra.pilotUtc -and ($j2Ra.pilotTenantId -match '0003$') -and (-not $j2Ra.stopped) -and ($j2Ra.attempted['aaaaaaaa-0000-0000-0000-000000000003'] -eq '2026-12-02T00:00:00Z') -and ($j2Log1.Count -eq 1) -and ($j2Log1[0].kind -eq 'Deploy (automatic rule)') -and ($j2Log1[0].account -eq 'tech@msp.example') -and ($j2Log1[0].counts.Created -eq 1) -and
        ($j2N7 -eq 1) -and (-not $j2Bj.Arguments.Pilot) -and ((@($j2Bj.Arguments.Work) | ForEach-Object { $_.Tenant.DisplayName }) -join ',') -eq 'Four' -and $j2Rb.stopped -and ($j2Rb.stopReason -match 'Four') -and ($j2Log2.Count -eq 2) -and ($j2Log2[0].counts.Unknown -eq 1) -and (@(([object[]](Get-AsoChangeLog)) | Where-Object { $_.kind -eq 'Automatic fix rule stopped' -and $_.initiator -eq 'system' }).Count -eq 1) -and ($j2N8 -eq 0) -and ($j2View.status -match '^Stopped') -and
        (($script:j2Alerts -join ';') -eq 'rule|Three;ruleStopped|Four') -and ($script:BaselineNotice.text -match 'Approved fix rule: 1 missing policy item') -and (($script:j2Calls -join ',') -eq 'One,Two,Three') -and ($j2Ho.Count -eq 4) -and ($j2Ho[3].Outcome -eq 'Skipped') -and ($j2Ho[3].Detail -match '3 customers in a row')
    # reading the customer again: only what is STILL missing, in the queue, of an allowed type; created through the normal apply without Conditional Access, drift or assignments
    Set-Item 'function:global:Invoke-AsoFixRuleTenant' $j2Save['Invoke-AsoFixRuleTenant']
    function global:Get-AsoTenantProfileFromResult($Tenant) { @{ x = 1 } }
    $script:j2PlanArgs = $null; function global:Get-AsoPackagePlan { param($Tenant, $Profile, [string[]]$Families, [hashtable]$TierOverride = @{}, [bool]$OnlyApplicable = $true, [scriptblock]$OnProgress, [bool]$CompareContent = $false) $script:j2PlanArgs = $Families
        $r = { param($t, $n, $f, $s) [pscustomobject]@{ Type = $t; Name = $n; Family = $f; State = $s; TenantId = $Tenant.TenantId } }
        [pscustomobject]@{ Rows = @((& $r 'IntuneSettingsCatalog' 'W1' 'Windows' 'Missing'), (& $r 'IntuneSettingsCatalog' 'W9' 'Windows' 'Missing'), (& $r 'IntuneCompliancePolicy' 'W2' 'Windows' 'Drifted'), (& $r 'ConditionalAccessPolicy' 'CA2' 'Windows' 'Missing'), (& $r 'IntuneSettingsCatalog' 'W3' 'Windows' 'InDesiredState'), (& $r 'IntuneCompliancePolicy' 'M1' 'MacOS' 'Missing')); Docs = @{ Windows = 'DOC-W'; MacOS = 'DOC-M' } } }
    $script:j2Apply = @(); function global:Invoke-AsoCloneApply { param($Tenant, $Rows, $Snapshot, [string[]]$ExcludeGroupIds, [switch]$RestoreOriginalState, [string]$PackageCaState = 'disabled', [switch]$IncludeDrifted, [switch]$WhatIf, [scriptblock]$OnProgress, [hashtable]$StopFlag, [switch]$SkipExclusionGroups, [switch]$RestoreAssignments)
        $script:j2Apply += [pscustomobject]@{ Rows = (@($Rows) | ForEach-Object { "$($_.Type)/$($_.Name)" }) -join ','; Doc = $Snapshot; Ca = $PackageCaState; Drift = [bool]$IncludeDrifted; WhatIf = [bool]$WhatIf; Skip = [bool]$SkipExclusionGroups; Asg = [bool]$RestoreAssignments; Orig = [bool]$RestoreOriginalState; Ex = @($ExcludeGroupIds).Count }
        @($Rows) | ForEach-Object { [pscustomobject]@{ Type = $_.Type; Name = $_.Name; Action = 'Create'; Outcome = 'Created'; Detail = ''; Id = 'n' } } }
    $j2T = @(Invoke-AsoFixRuleTenant -Tenant (& $j2Mk 1 'Direct') -Keys @('intunesettingscatalog|w1', 'conditionalaccesspolicy|ca2', 'intunecompliancepolicy|w2', 'intunecompliancepolicy|m1', 'intunesettingscatalog|w3') -Families @('Windows', 'MacOS', 'ConditionalAccess'))
    $j2Ap = @($script:j2Apply | Sort-Object Doc -Descending)
    $j2F = ($j2Ap.Count -eq 2) -and ($j2Ap[0].Rows -eq 'IntuneSettingsCatalog/W1') -and ($j2Ap[0].Doc -eq 'DOC-W') -and ($j2Ap[1].Rows -eq 'IntuneCompliancePolicy/M1') -and ($j2Ap[1].Doc -eq 'DOC-M') -and (-not @($script:j2Apply | Where-Object { $_.Ca -ne 'disabled' -or $_.Drift -or $_.WhatIf -or -not $_.Skip -or $_.Asg -or $_.Orig -or $_.Ex }).Count) -and (($script:j2PlanArgs -join ',') -eq 'Windows,MacOS') -and (@($j2T).Count -eq 2) -and (-not @($j2T | Where-Object { $_.TenantId -notmatch '0001$' -or $_.Tenant -ne 'One' }).Count)
    $j2Api = Get-Content -Raw (Join-Path $root 'src/Server/Api.ps1'); $j2Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js'); $j2Mod = Get-Content -Raw (Join-Path $root 'src/Packages/FixRule.ps1')
    $j2G = ($j2Api -match "'POST fixrule/set'") -and ($j2Api -match "'POST fixrule/resume'") -and ($j2Api -match 'Invoke-AsoFixRuleSchedule \$now') -and ($j2Api -match '\$script:LastChangeRequest = Get-Date') -and ($j2Mod -notmatch 'Remove-|-Method\s+(Delete|Patch)') -and ($j2Js -match 'Approved fix rule \(optional\)') -and ($j2Js -match "act\('fixrule/set'") -and ($j2Js -match "act\('fixrule/resume'") -and ($j2Js -match 'never touches Conditional Access')
} finally {
    foreach ($f in $j2Save.Keys) { if ($j2Save[$f]) { Set-Item "function:global:$f" $j2Save[$f] } else { Remove-Item "function:$f" -ErrorAction SilentlyContinue } }
    $script:ActiveJobs = $j2Jobs0; $script:FixRuleTick = $j2Tick; $script:LastChangeRequest = $j2Lcr; $script:BaselineNotice = $j2Bn; $script:FixQueueSummary = $null
    Remove-Item (Join-Path (Get-AsoSubDir 'rules') '*') -Force -ErrorAction SilentlyContinue; Remove-Item (Join-Path $j2Cl '*') -Force -ErrorAction SilentlyContinue
}
Write-Host ("1.5.2: fixed limits={0}; selection={1}; approval={2}; schedule gates + pilot={3}; run, stop, change log, alerts={4}; re-read and apply={5}; routes + GUI={6}" -f $j2A, $j2B, $j2C, $j2D, $j2E, $j2F, $j2G)
if (-not ($j2A -and $j2B -and $j2C -and $j2D -and $j2E -and $j2F -and $j2G)) { $fail++; Write-Host '1.5.2 check FAILED' }

# ---- 1.5.3: team folder (status and change log of every PC, never anything that gives access; other PCs' files are untrusted) and protected customers (name typed before a change) ----
$k3Save = @{}; foreach ($f in 'Write-AsoLog', 'Add-AsoWebJob', 'Get-AsoWriteActor') { $k3Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') $script:k3Log += "$Level $Message" }; $script:k3Log = @()
$k3Cl = Get-AsoSubDir 'changelog'; Remove-Item (Join-Path $k3Cl '*') -Force -ErrorAction SilentlyContinue
$k3Dir = Join-Path ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath((Get-AsoDataDir)).TrimEnd('\', '/'))) ("aso-team-" + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $k3Dir -Force | Out-Null
$k3Team = $script:TeamLast; $k3Unlock = $script:ProtectUnlock; $k3OldFolder = Get-AsoTeamFolder; $k3OldProt = @(Get-AsoLocalSetting 'protectedCustomers' @())
try {
    # the folder: a full path that exists, never ALSecuro's own data folder, a folder inside it or a folder that contains it
    $k3Data = [IO.Path]::GetFullPath((Get-AsoDataDir)).TrimEnd('\', '/'); $k3Sub = Join-Path $k3Data 'tokens'; New-Item -ItemType Directory -Path $k3Sub -Force | Out-Null
    $k3A = (-not (Test-AsoTeamFolder $k3Dir)) -and [bool](Test-AsoTeamFolder '') -and [bool](Test-AsoTeamFolder 'relative/folder') -and [bool](Test-AsoTeamFolder (Join-Path $k3Dir 'missing')) -and ((Test-AsoTeamFolder $k3Data) -match 'sign-ins') -and ((Test-AsoTeamFolder $k3Sub) -match 'sign-ins') -and ((Test-AsoTeamFolder ([IO.Path]::GetDirectoryName($k3Data))) -match 'sign-ins') -and [bool](Test-AsoTeamFolder ($k3Dir + '|x'))
    # what is published: named fields only, numbers as numbers, text without control characters
    [void](Add-AsoChangeLogEntry -Kind 'Deploy' -TenantId 't1' -Customer 'One' -Account 'a@x.example' -Route 'Customer sign-in' -Counts @{ Created = 2 }); [void](Add-AsoChangeLogEntry -Kind 'Undo' -TenantId 't1' -Customer 'One' -Account 'a@x.example' -Route 'Customer sign-in' -Counts @{ Deleted = 2 }); [void](Add-AsoChangeLogEntry -Kind 'Deploy' -TenantId 't2' -Customer 'Two' -Account 'b@x.example' -Route 'GDAP partner sign-in' -Counts @{ Failed = 1 })
    $k3Lines = [string[]](Read-AsoChangeLogLines); $k3Head = Read-AsoJson (Get-AsoChangeLogHeadFile)
    $k3Doc = New-AsoTeamDoc -Version '1.5.3' -Baseline @([pscustomobject]@{ tenantId = 't1'; name = "One`r`nX"; checkedUtc = '2026-12-01T00:00:00Z'; open = '7'; new = 'abc'; accepted = -4; notRead = $false; RefreshToken = 'SECRET-TOKEN'; items = @('policy content') }) -Backups @([pscustomobject]@{ tenantId = 't1'; name = 'One'; last = '2026-12-01 10:00'; kind = 'Scheduled'; failed = $true; outside = 3; path = 'C:\backups\SECRET-PATH' }) -Queue @([pscustomobject]@{ tenantId = 't1'; name = 'One'; policies = 5; settings = 1; azure = 2; purview = 0; items = @('SECRET-ITEM') }) -ChangeLines $k3Lines -ChangeHead $k3Head -Protected @('One')
    $k3Json = $k3Doc | ConvertTo-Json -Depth 6 -Compress
    $k3B = ($k3Json -notmatch 'SECRET|RefreshToken|policy content') -and ($k3Doc.baseline[0].open -eq 7) -and ($k3Doc.baseline[0].new -eq 0) -and ($k3Doc.baseline[0].accepted -eq 0) -and ($k3Doc.baseline[0].name -notmatch '[\r\n]') -and ($k3Doc.backups[0].failed -eq $true) -and ($k3Doc.changeLog.lines.Count -eq 3) -and ($k3Doc.changeLog.head.count -eq 3) -and (-not $k3Doc.changeLog.partial) -and ((@($k3Doc.Keys) -join ',') -eq 'schema,pc,user,version,publishedUtc,baseline,backups,queue,protected,changeLog')
    # writing: only this PC's own file; reading: every PC file, verified on its own; damaged, edited, foreign and oversized files never break the view
    $k3Me = Get-AsoTeamId; $k3File = Write-AsoTeamFile -Folder $k3Dir -Id $k3Me -Doc $k3Doc; $k3BadId = $false; try { [void](Write-AsoTeamFile -Folder $k3Dir -Id '..\evil' -Doc $k3Doc) } catch { $k3BadId = $true }
    $k3Other = { param($id, $mut) $d = $k3Json | ConvertFrom-Json -AsHashtable; $d.pc = $id; & $mut $d; [IO.File]::WriteAllText((Join-Path $k3Dir "$id.alsecuro-team.json"), ($d | ConvertTo-Json -Depth 6 -Compress)) }
    & $k3Other 'PC-EDITED' { param($d) $d.changeLog.lines[1] = $d.changeLog.lines[1].Replace('"customer":"One"', '"customer":"Other"') }
    & $k3Other 'PC-CUT' { param($d) $d.changeLog.lines = @($d.changeLog.lines[0], $d.changeLog.lines[1]) }
    & $k3Other 'PC-PARTIAL' { param($d) $d.changeLog.lines = @($d.changeLog.lines[1], $d.changeLog.lines[2]); $d.changeLog.partial = $true }
    & $k3Other 'PC-HOSTILE' { param($d) $d.user = '<script>alert(1)</script>' + ('x' * 5000); $d.baseline[0].open = 'DROP TABLE'; $d.baseline[0].name = @{ nested = 'object' }; $d.queue[0].policies = 999999999999; $d.extra = 'ignored'; $d.changeLog.lines = @('not a line', 12, @{ a = 1 }) }
    & $k3Other 'PC-SCHEMA' { param($d) $d.schema = 'something/else' }
    [IO.File]::WriteAllText((Join-Path $k3Dir 'PC-GARBAGE.alsecuro-team.json'), '{ this is not json'); [IO.File]::WriteAllText((Join-Path $k3Dir 'notes.json'), '{}')
    $k3Big = [IO.File]::Create((Join-Path $k3Dir 'PC-BIG.alsecuro-team.json')); $k3Big.SetLength(9MB); $k3Big.Dispose()
    $k3Rows = @(Read-AsoTeamFolder -Folder $k3Dir); $k3By = @{}; foreach ($r in $k3Rows) { $k3By[[string]$r.id] = $r }
    $k3Mine = $k3By[$k3Me]; $k3H = $k3By['PC-HOSTILE']
    $k3C = (Test-Path -LiteralPath $k3File) -and $k3BadId -and (@(Get-ChildItem -LiteralPath $k3Dir -Filter '*.tmp').Count -eq 0) -and ($k3Rows.Count -eq 8) -and $k3Mine.mine -and $k3Mine.chainOk -and ($k3Mine.entries -eq 3) -and ($k3Mine.changes.Count -eq 3) -and ($k3Mine.changes[0].kind -eq 'Deploy') -and ($k3Mine.changes[0].customer -eq 'Two') -and ($k3Mine.changes[0].counts.Failed -eq 1) -and ($k3Mine.deviations -eq 1) -and ($k3Mine.openItems -eq 7) -and ($k3Mine.queueItems -eq 8) -and ($k3Mine.backupProblems -eq 1) -and ($k3Mine.outside -eq 1) -and ($k3Mine.protected[0] -eq 'One') -and
        (-not $k3By['PC-EDITED'].chainOk) -and ($k3By['PC-EDITED'].chainNote -match '^Entry 2: This entry was edited') -and (-not $k3By['PC-CUT'].chainOk) -and ($k3By['PC-CUT'].chainNote -match 'newest entries were removed') -and $k3By['PC-PARTIAL'].chainOk -and ($k3By['PC-PARTIAL'].entries -eq 2) -and
        (-not $k3H.error) -and ($k3H.user.Length -le 60) -and ($k3H.baseline[0].open -eq 0) -and ($k3H.baseline[0].name.Length -le 200) -and ($k3H.queue[0].policies -eq 0) -and (-not $k3H.chainOk) -and ($k3H.changes.Count -eq 0) -and (-not $k3H.PSObject.Properties['extra']) -and
        ($k3By['PC-SCHEMA'].error -match 'not an ALSecuro team file') -and [bool]$k3By['PC-GARBAGE'].error -and ($k3By['PC-BIG'].error -match '8 MB') -and (-not $k3By.ContainsKey('notes'))
    # protected customers: a change is refused until the name was typed; open for 15 minutes; removing the protection needs the name too
    $k3Cust = @(Get-AsoCustomers | Select-Object -First 2); $k3P = $k3Cust[0]; $k3Q = $k3Cust[1]; Set-AsoLocalSetting 'protectedCustomers' @(); $script:ProtectUnlock = @{}
    $k3G0 = Test-AsoProtectedGuard @($k3P, $k3Q); $k3S1 = Api-ProtectSet @{ tenantId = [string]$k3P.TenantId; on = $true }
    $k3G1 = Test-AsoProtectedGuard @($k3Q, $k3P); $k3G2 = Test-AsoProtectedGuard @($k3Q); $k3Nw = New-AsoNeedWrite @($k3P) @('IntuneSettingsCatalog') -SessionOnly; $k3Nwf = New-AsoNeedWriteFor @($k3P) @('PvLabel')
    $k3U1 = Api-ProtectUnlock @{ tenantId = [string]$k3P.TenantId; typed = ([string]$k3P.DisplayName).ToUpperInvariant() + 'x' }; $k3G3 = Test-AsoProtectedGuard @($k3P)
    $k3U2 = Api-ProtectUnlock @{ tenantId = [string]$k3P.TenantId; typed = " $([string]$k3P.DisplayName) " }; $k3G4 = Test-AsoProtectedGuard @($k3P); $k3V = Get-AsoTeamView
    $script:ProtectUnlock[([string]$k3P.TenantId).ToLowerInvariant()] = (Get-Date).AddMinutes(-16); $k3G5 = Test-AsoProtectedGuard @($k3P)
    $k3U3 = Api-ProtectUnlock @{ tenantId = [string]$k3Q.TenantId; typed = [string]$k3Q.DisplayName }
    $k3R1 = Api-ProtectSet @{ tenantId = [string]$k3P.TenantId; on = $false; typed = 'wrong' }; $k3StillP = Test-AsoProtected $k3P; $k3R2 = Api-ProtectSet @{ tenantId = [string]$k3P.TenantId; on = $false; typed = [string]$k3P.DisplayName }; $k3G6 = Test-AsoProtectedGuard @($k3P)
    $k3Api = Get-Content -Raw (Join-Path $root 'src/Server/Api.ps1')
    $k3D = ($null -eq $k3G0) -and $k3S1.ok -and $k3G1.needsUnlock -and ($k3G1.tenantId -eq [string]$k3P.TenantId) -and ($k3G1.error -match 'Nothing was changed') -and ($null -eq $k3G2) -and $k3Nw.needsUnlock -and $k3Nwf.needsUnlock -and ($k3U1.ok -eq $false) -and $k3G3.needsUnlock -and $k3U2.ok -and ($null -eq $k3G4) -and $k3V.protected[0].unlocked -and $k3G5.needsUnlock -and ($k3U3.ok -eq $false) -and
        ($k3R1.ok -eq $false) -and $k3StillP -and $k3R2.ok -and ($null -eq $k3G6) -and ([regex]::Matches($k3Api, 'Test-AsoProtectedGuard ').Count -ge 6) -and ($k3Api -match '\(Test-AsoTenantBlocked \$t\) -or \(Test-AsoProtected \$t\)') -and (($script:k3Log -join "`n") -match 'unlocked for changes for 15 minutes')
    # the routes: a bad folder is refused and not stored; the file is written in a quiet job from local data; switching off stops it
    $script:k3Jobs = @(); function global:Add-AsoWebJob { param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) $script:k3Jobs += [pscustomobject]@{ Name = $Name; Script = $Script; Arguments = $Arguments; OnDone = $OnDone; Quiet = [bool]$Quiet }; 1 }
    Set-AsoLocalSetting 'teamFolder' ''; $k3T0 = Api-TeamPublish; $k3T0b = Api-TeamRead; $k3T1 = Api-TeamSet @{ folder = $k3Data }; $k3F1 = Get-AsoTeamFolder
    Remove-Item (Join-Path $k3Dir '*') -Force; $k3T2 = Api-TeamSet @{ folder = $k3Dir + [IO.Path]::DirectorySeparatorChar }; $k3F2 = Get-AsoTeamFolder; $k3J = $script:k3Jobs[0]
    $AsoArgs = $k3J.Arguments; $k3Out = @(& $k3J.Script); [void](& $k3J.OnDone ([pscustomobject]@{ Output = $k3Out; Error = '' })); $k3LastOk = [bool]$script:TeamLast.ok; $k3Written = @(Get-ChildItem -LiteralPath $k3Dir -File | ForEach-Object { $_.Name }); $k3Txt = [string](Get-Content -Raw (Join-Path $k3Dir $k3Written[0]))
    $k3Rd = Api-TeamRead; $k3Rj = $script:k3Jobs[-1]; $AsoArgs = $k3Rj.Arguments; $k3Read = @(& $k3Rj.Script)
    $k3T3 = Api-TeamSet @{ folder = '' }; $k3F3 = Get-AsoTeamFolder; $script:k3Jobs = @(); $k3No = Start-AsoTeamPublish
    $k3E = ($k3T0.ok -eq $false) -and ($k3T0b.ok -eq $false) -and ($k3T1.ok -eq $false) -and (-not $k3F1) -and $k3T2.ok -and ($k3F2 -eq $k3Dir) -and ($k3J.Name -eq 'Team folder') -and $k3J.Quiet -and ($k3Written.Count -eq 1) -and ($k3Written[0] -eq "$k3Me.alsecuro-team.json") -and ($k3Txt -match '"schema":"alsecuro.team/1"') -and ($k3Txt -notmatch 'RefreshToken|access_token|password') -and $k3LastOk -and
        $k3Rd.pending -and ($k3Read.Count -eq 1) -and $k3Read[0].mine -and $k3Read[0].chainOk -and ($k3Read[0].entries -eq 6) -and $k3T3.ok -and (-not $k3F3) -and ($k3No -eq $false) -and ($script:k3Jobs.Count -eq 0) -and (-not (($script:k3Log -join "`n") -match [regex]::Escape($k3Dir)))
    $k3Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js')
    $k3G = ($k3Api -match "'POST team/set'") -and ($k3Api -match "'POST team/view'") -and ($k3Api -match "'POST protect/unlock'") -and ($k3Js -match 'function teamCard') -and ($k3Js -match 'm\.appendChild\(teamCard\(\)\)') -and ($k3Js -match 'r\.needsUnlock') -and ($k3Js -match 'it is not an access control') -and ($k3Js -match 'Never written there: sign-ins')
} finally {
    foreach ($f in $k3Save.Keys) { if ($k3Save[$f]) { Set-Item "function:global:$f" $k3Save[$f] } else { Remove-Item "function:$f" -ErrorAction SilentlyContinue } }
    $script:TeamLast = $k3Team; $script:ProtectUnlock = $k3Unlock; Set-AsoLocalSetting 'teamFolder' $k3OldFolder; Set-AsoLocalSetting 'protectedCustomers' $k3OldProt
    Remove-Item -LiteralPath $k3Dir -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item (Join-Path $k3Cl '*') -Force -ErrorAction SilentlyContinue
}
Write-Host ("1.5.3: folder rules={0}; published fields only={1}; write own file, read all as untrusted, chain per PC={2}; protected customers={3}; routes + job={4}; GUI={5}" -f $k3A, $k3B, $k3C, $k3D, $k3E, $k3G)
if (-not ($k3A -and $k3B -and $k3C -and $k3D -and $k3E -and $k3G)) { $fail++; Write-Host '1.5.3 check FAILED' }

# ---- 1.5.4: results, progress and status in plain words (same wording for deploy, undo, backup and delete) ----
$k4R = { param($o, $n = 'x', $d = '') [pscustomobject]@{ Outcome = $o; Name = $n; Detail = $d; Tenant = 'T'; Type = 'ConditionalAccessPolicy' } }
$k4Dep = Format-AsoOutcomeSummary @((& $k4R 'WhatIf'), (& $k4R 'WhatIf')) 'Result:'
$k4Und = Format-AsoOutcomeSummary @((& $k4R 'WhatIf')) 'Undo:'
$k4Del = Format-AsoOutcomeSummary @((& $k4R 'WhatIf')) 'Delete:'
$k4Mix = Format-AsoOutcomeSummary @((& $k4R 'Created'), (& $k4R 'AlreadyPresent'), (& $k4R 'Failed' 'Pol A' 'no licence'), (& $k4R 'Failed' 'Pol B' 'no licence')) 'Result:'
$k4Non = Format-AsoOutcomeSummary @() 'Result:'
$k4A = $k4Dep -eq '2 would be created or changed. This was a preview - nothing was changed.' -and $k4Und -eq '1 would be taken back. This was a preview - nothing was changed.' -and
    $k4Del -eq '1 would be deleted or changed. This was a preview - nothing was changed.' -and $k4Mix -eq '1 created, 1 already there, 2 failed. Why it failed: Pol A: no licence (same reason for 1 more)' -and
    $k4Non -eq 'Nothing to do.' -and ($k4Dep + $k4Und + $k4Del + $k4Mix) -notmatch 'Result:|Undo:|Delete:|WhatIf'
$k4Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw; $k4Cl = Get-Content (Join-Path $root 'src/Clone/Clone.ps1') -Raw; $k4Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
# progress lines name the customer and the step; the result rows carry the readable type name; policy states are shown in words
$k4B = $k4Cl.Contains("'preview of' } else { 'deploying' }") -and $k4Api.Contains("'checking' } else { 'deleting' }") -and $k4Api.Contains('taking back') -and $k4Api.Contains('typeTitle = ') -and $k4Api.Contains("'enabledForReportingButNotEnforced' { 'Report-only' }") -and
    $k4Api.Contains('item(s) found.') -and $k4Api.Contains('backup(s) saved') -and -not $k4Api.Contains("'Backup finished.'") -and -not $k4Api.Contains('objects."')
$k4C = $k4Js.Contains('function wzDoneTitle(') -and $k4Js.Contains("'Finished - not everything worked'") -and $k4Js.Contains('var JOB_LABELS') -and $k4Js.Contains("x.typeTitle || x.type") -and
    $k4Js.Contains("'Would change' : 'No change needed'") -and $k4Js.Contains("' selected run(s)'") -and $k4Js.Contains('Waiting for you: choose the customer to start with.') -and
    -not $k4Js.Contains('through Microsoft Graph' + "' + (sp.purview") -and -not $k4Js.Contains("'Preview / other'")
Write-Host ("1.5.4: summaries in plain words per kind of run={0}; progress and rows={1}; GUI wording={2}" -f $k4A, $k4B, $k4C)
if (-not ($k4A -and $k4B -and $k4C)) { $fail++; Write-Host '1.5.4 check FAILED'; Write-Host "$k4Dep | $k4Und | $k4Del | $k4Mix | $k4Non" }

# ---- 1.5.5: health check - break-glass accounts that would really work, GDAP end dates (read-only, nothing judged that could not be read) ----
$k5Save = @{}; foreach ($f in 'Invoke-AsoGraph', 'Get-AsoCaPolicyList', 'Write-AsoLog') { $k5Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
$k5Now = [datetime]::SpecifyKind([datetime]'2026-12-06T10:00:00', 'Utc')
$k5Acc = { param($id, $en = $true, $last = $null) [pscustomobject]@{ Id = $id; Upn = "svr_ea_$id@x.onmicrosoft.com"; Enabled = $en; SignInKnown = $true; LastSignInUtc = $last } }
$k5Pol = { param($n, $st, $g = @(), $u = @()) [pscustomobject]@{ Name = $n; State = $st; ExcludeGroups = @($g); ExcludeUsers = @($u) } }
try {
    # a) the judgement itself (no network)
    $k5None = @(Test-AsoBreakGlassHealth -Data ([pscustomobject]@{ GroupId = ''; GroupName = 'G'; Prefix = 'svr_ea_'; Accounts = @(); Members = $null; Admins = $null; Policies = $null }) -Now $k5Now)
    $k5Good = @(Test-AsoBreakGlassHealth -Now $k5Now -Data ([pscustomobject]@{ GroupId = 'g1'; GroupName = 'G'; Prefix = 'svr_ea_'; Accounts = @((& $k5Acc 'a1'), (& $k5Acc 'a2' $true $k5Now.AddDays(-200))); Members = @('a1', 'a2'); Admins = @('a1', 'a2', 'zz')
                Policies = @((& $k5Pol 'P1' 'enabled' @('g1')), (& $k5Pol 'P2' 'enabled' @() @('a1', 'a2')), (& $k5Pol 'P3' 'disabled'), (& $k5Pol 'P4' 'enabledForReportingButNotEnforced')) }))
    $k5Bad = @(Test-AsoBreakGlassHealth -Now $k5Now -UsedDays 30 -Data ([pscustomobject]@{ GroupId = 'g1'; GroupName = 'G'; Prefix = 'svr_ea_'; Accounts = @((& $k5Acc 'a1' $false $k5Now.AddDays(-3))); Members = @('other'); Admins = @('other')
                Policies = @((& $k5Pol 'Open policy' 'enabled' @('g9')), (& $k5Pol 'Only one user' 'enabled' @() @('zz')), (& $k5Pol 'Fine' 'enabled' @('g1'))) }))
    $k5Unread = @(Test-AsoBreakGlassHealth -Now $k5Now -Data ([pscustomobject]@{ GroupId = 'g1'; GroupName = 'G'; Prefix = 'svr_ea_'; Accounts = @((& $k5Acc 'a1'), (& $k5Acc 'a2')); Members = $null; Admins = $null; Policies = $null }))
    $k5BadKeys = @($k5Bad | ForEach-Object { ([string]$_.key -split '\|')[0] })
    $k5A = $k5None.Count -eq 1 -and $k5None[0].key -eq 'bg-none' -and $k5None[0].level -eq 'problem' -and $k5Good.Count -eq 0 -and $k5Unread.Count -eq 0 -and
        (@('bg-one', 'bg-disabled', 'bg-notmember', 'bg-noadmin', 'bg-used', 'bg-policies') | Where-Object { $_ -notin $k5BadKeys }).Count -eq 0 -and $k5Bad.Count -eq 6 -and
        (@($k5Bad | Where-Object key -eq 'bg-policies')[0].text -like '2 switched-on*Open policy; Only one user*') -and @($k5Bad | Where-Object { $_.key -like 'bg-used*' })[0].level -eq 'warning'
    # b) GDAP end date from the customer list only
    $k5G = { param($days, $src = 'GDAP') [pscustomobject]@{ TenantId = '11111111-1111-4111-8111-111111111111'; DisplayName = 'C'; Source = $src; Via = $(if ($src -eq 'GDAP') { 'p' } else { '' }); GdapEnds = $k5Now.AddDays($days).ToString('o') } }
    $k5G1 = Get-AsoGdapHealthFinding -Tenant (& $k5G 10) -Now $k5Now -WarnDays 30; $k5G2 = Get-AsoGdapHealthFinding -Tenant (& $k5G -2) -Now $k5Now -WarnDays 30
    $k5B = $k5G1.level -eq 'warning' -and $k5G1.text -like '*10 day(s) left*' -and $k5G2.level -eq 'problem' -and $k5G2.key -like 'gdap-ended|*' -and
        $null -eq (Get-AsoGdapHealthFinding -Tenant (& $k5G 200) -Now $k5Now -WarnDays 30) -and $null -eq (Get-AsoGdapHealthFinding -Tenant (& $k5G 10 'Direct') -Now $k5Now -WarnDays 30)
    # c) the whole check with stand-ins for the Graph reads: stored result, new problems only once, a read error is never turned into a finding
    $script:k5Calls = @(); $script:k5Fail = $false; $script:k5Log = @()
    function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') $script:k5Log += "$Level $Message" }
    function global:Invoke-AsoGraph { param($Tenant, [string]$Uri, [switch]$Beta, [int]$MaxItems = 0, [string]$Method = 'GET', $Body)
        $script:k5Calls += "$Method $Uri"
        if ($Method -ne 'GET') { throw 'the health check must never write' }
        if ($Uri.StartsWith('/groups?')) { return @([pscustomobject]@{ id = 'g1'; displayName = (Get-AsoBgGroupName) }) }
        if ($Uri.StartsWith('/users?')) { if ($script:k5Fail) { throw 'HTTP 403 Forbidden' }; return @([pscustomobject]@{ id = 'a1'; userPrincipalName = 'svr_ea_01@x.onmicrosoft.com'; accountEnabled = $true }, [pscustomobject]@{ id = 'a2'; userPrincipalName = 'svr_ea_02@x.onmicrosoft.com'; accountEnabled = $false }) }
        if ($Uri -like '/users/*signInActivity*') { if ($Uri -like '/users/a2*') { throw 'needs a premium licence' }; return [pscustomobject]@{ id = 'a1'; signInActivity = [pscustomobject]@{ lastSignInDateTime = '2020-01-01T00:00:00Z' } } }
        if ($Uri -like '/groups/g1/members*') { return @([pscustomobject]@{ id = 'a1' }, [pscustomobject]@{ id = 'a2' }) }
        if ($Uri -like '/roleManagement/directory/roleAssignments*') { return @([pscustomobject]@{ principalId = 'a1'; directoryScopeId = '/' }, [pscustomobject]@{ principalId = 'a2'; directoryScopeId = '/administrativeUnits/x' }) }
        throw "unexpected read: $Uri" }
    function global:Get-AsoCaPolicyList { param($Tenant, [int]$MaxItems = 0) @([pscustomobject]@{ displayName = 'CA1'; state = 'enabled'; conditions = [pscustomobject]@{ users = [pscustomobject]@{ excludeGroups = @('g1'); excludeUsers = @() } } }) }
    $k5T = [pscustomobject]@{ TenantId = '5a5a5a5a-1111-4111-8111-555555555555'; DisplayName = 'Health Test'; Source = 'Direct'; Via = '' }
    Remove-Item (Get-AsoHealthFile $k5T.TenantId) -Force -ErrorAction SilentlyContinue
    $k5R1 = Invoke-AsoHealthCheck -Tenant $k5T; $k5D1 = Get-AsoHealth $k5T; $k5R2 = Invoke-AsoHealthCheck -Tenant $k5T
    $k5Raw = Get-Content (Get-AsoHealthFile $k5T.TenantId) -Raw
    $script:k5Fail = $true; $k5R3 = Invoke-AsoHealthCheck -Tenant $k5T; $k5D3 = Get-AsoHealth $k5T; $script:k5Fail = $false
    $k5Keys = @($k5D1.findings | ForEach-Object { ([string]$_.key -split '\|')[0] + '|' + ([string]$_.key -split '\|')[1] })
    $k5C = $k5R1.Problems -eq 2 -and $k5R1.NewProblems -eq 2 -and $k5R2.NewProblems -eq 0 -and $k5R1.Error -eq '' -and ('bg-disabled|a2' -in $k5Keys) -and ('bg-noadmin|a2' -in $k5Keys) -and $k5D1.findings.Count -eq 2 -and
        $k5D1.accounts -eq 2 -and $k5D1.group -eq $true -and $k5D1.checkedUtc -and $k5Raw -notmatch '(?i)password|token|secret' -and @($script:k5Calls | Where-Object { $_ -notlike 'GET *' }).Count -eq 0 -and
        $k5R3.Error -like '*could not be read*' -and $k5R3.Problems -eq 0 -and @($k5D3.findings).Count -eq 0 -and [bool]$k5D3.checkedUtc -and [math]::Abs((([datetime]$k5D3.checkedUtc).ToUniversalTime() - ([datetime]$k5D1.checkedUtc).ToUniversalTime()).TotalSeconds) -lt 30 -and ([datetime]$k5D3.triedUtc) -ge ([datetime]$k5D1.triedUtc)
    # d) view, routes, schedule, alert kind
    $k5Msg = New-AsoNotifyMessage -Kind 'health' -Customers @('Health Test') -Count 1 -Version '1.5.5'
    $k5Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw; $k5Hs = Get-Content (Join-Path $root 'src/Packages/Health.ps1') -Raw; $k5Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
    $k5Empty = Api-HealthCheck @{ tenantIds = @() }
    $k5D = $k5Msg.Title -eq 'ALSecuro: Break-glass accounts have a new problem' -and $k5Msg.Text -like '1 customer(s): Health Test*' -and $k5Empty.ok -eq $false -and
        $k5Api.Contains("'GET health' { return (Get-AsoHealthView) }") -and $k5Api.Contains("'POST health/check' { return Api-HealthCheck `$Body }") -and $k5Api.Contains('try { Invoke-AsoHealthSchedule $now }') -and
        $k5Api.Contains("New-AsoNeedScopes `$t @('ConditionalAccess', 'InactiveUsers')") -and $k5Hs -notmatch '(?i)-Method\s+(Post|Patch|Put|Delete)' -and $k5Hs -notmatch '/beta/' -and
        $k5Js.Contains('function healthCard()') -and $k5Js.Contains('m.appendChild(healthCard());') -and $k5Js.Contains("act('health/check'")
} finally {
    foreach ($f in $k5Save.Keys) { if ($k5Save[$f]) { Set-Item "function:global:$f" $k5Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
    try { Remove-Item (Get-AsoHealthFile '5a5a5a5a-1111-4111-8111-555555555555') -Force -ErrorAction SilentlyContinue } catch { }
}
Write-Host ("1.5.5: break-glass judgement (none, healthy, broken, unread parts not judged)={0}; GDAP end date={1}; whole check read-only, stored, new problems once, read error not a finding={2}; view, routes, schedule, alert={3}" -f $k5A, $k5B, $k5C, $k5D)
if (-not ($k5A -and $k5B -and $k5C -and $k5D)) { $fail++; Write-Host '1.5.5 check FAILED'; Write-Host "bad=$($k5BadKeys -join ',') r1=$($k5R1 | ConvertTo-Json -Compress) r3=$($k5R3 | ConvertTo-Json -Compress) keys=$($k5Keys -join ',') calls=$($script:k5Calls -join ' ; ')" }

# ---- 1.6.0: the readiness table names the extra sign-ins a run will ask for (both routes); app secrets and certificates that end soon ----
$k6Save = @{}; foreach ($f in 'Get-AsoResult') { $k6Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
try {
    $k6D = [pscustomobject]@{ TenantId = '6a6a6a6a-1111-4111-8111-666666666601'; DisplayName = 'Direct Co'; Source = 'Direct'; Via = '' }
    $k6G = [pscustomobject]@{ TenantId = '6a6a6a6a-1111-4111-8111-666666666602'; DisplayName = 'Gdap Co'; Source = 'GDAP'; Via = '6a6a6a6a-1111-4111-8111-6666666666ff' }
    $k6Demo = [pscustomobject]@{ TenantId = '6a6a6a6a-1111-4111-8111-666666666603'; DisplayName = 'Demo Co'; Source = 'Demo'; Via = '' }
    $k6R = @(Get-AsoChangeReadiness @($k6D, $k6G, $k6Demo) @('ExoTransportRule')); $k6By = @{}; foreach ($r in $k6R) { $k6By[[string]$r.name] = $r }
    $k6A = $k6R.Count -eq 3 -and $k6By['Direct Co'].state -eq 'ready' -and @($k6By['Direct Co'].asks).Count -eq 1 -and $k6By['Direct Co'].reason -like '*asked to sign in with an admin of the customer when the run starts*' -and
        $k6By['Gdap Co'].state -eq 'ready' -and $k6By['Gdap Co'].reason -like '*asked for your partner sign-in when the run starts*' -and $k6By['Gdap Co'].reason -notlike '*admin of the customer*' -and
        @($k6By['Demo Co'].asks).Count -eq 0 -and $k6By['Demo Co'].reason -eq 'Demo data'
    # a customer that is not ready keeps its own reason: nothing is added about later sign-ins
    $k6N = @(Get-AsoChangeReadiness @($k6D) @('Group', 'ExoTransportRule'))[0]
    $k6Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw
    $k6B = ($k6N.state -ne 'signin' -or @($k6N.asks).Count -eq 0) -and $k6Api.Contains("if (`$needMde -and -not (Test-AsoSignedIn -Tenant `$t -Client GraphWrite))") -and $k6Api.Contains("`$r.state -in 'ready', 'partly', 'partner'")
    # app secrets and certificates from the stored assessment: soon and recently ended are named, the rest is left out; no assessment = nothing said
    $k6Now = [datetime]::SpecifyKind([datetime]'2026-12-06T10:00:00', 'Utc')
    $script:k6Res = [pscustomobject]@{ Tables = @([pscustomobject]@{ Id = 'apps'; Rows = @([pscustomobject]@{ App = 'x' }) }, [pscustomobject]@{ Id = 'credentials'; Rows = @(
                    [pscustomobject]@{ App = 'Soon App'; Type = 'Secret'; End = '2026-12-20'; Status = 'OK' }, [pscustomobject]@{ App = 'Ended App'; Type = 'Certificate'; End = '2026-12-01'; Status = 'OK' },
                    [pscustomobject]@{ App = 'Old App'; Type = 'Secret'; End = '2025-01-01'; Status = 'Expired' }, [pscustomobject]@{ App = 'Far App'; Type = 'Secret'; End = '2027-12-01'; Status = 'OK' }, [pscustomobject]@{ App = 'No End'; Type = 'Secret'; End = ''; Status = 'OK' }) }) }
    function global:Get-AsoResult([string]$TenantId, [string]$Id) { if ($Id -eq 'EnterpriseApps') { $script:k6Res } else { $null } }
    $k6F = Get-AsoAppCredentialFinding -Tenant $k6D -Now $k6Now -WarnDays 30
    $script:k6Res = $null; $k6F0 = Get-AsoAppCredentialFinding -Tenant $k6D -Now $k6Now -WarnDays 30
    $k6C = $k6F.level -eq 'warning' -and $k6F.text -like '2 app secret(s) or certificate(s)*Ended App (certificate, ended 2026-12-01); Soon App (secret, ends 2026-12-20)*' -and $k6F.text -notmatch 'Old App|Far App|No End' -and $null -eq $k6F0 -and
        (Get-AsoHealthSettings).CredentialWarnDays -ge 1
} finally { foreach ($f in $k6Save.Keys) { if ($k6Save[$f]) { Set-Item "function:global:$f" $k6Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } } }
Write-Host ("1.6.0: readiness names the Exchange / Purview sign-in per route, demo untouched={0}; not-ready customers keep their reason, Defender note={1}; expiring app secrets from the stored assessment={2}" -f $k6A, $k6B, $k6C)
if (-not ($k6A -and $k6B -and $k6C)) { $fail++; Write-Host '1.6.0 check FAILED'; Write-Host ($k6R | ConvertTo-Json -Compress -Depth 3); Write-Host "$($k6F.text)" }

# ---- 1.6.1: a customer with its own sign-in under a partner keeps the partner route first and falls back to its own sign-in only after a refusal; Defender approval for GDAP customers without the ALSecuro apps ----
$k7St = Get-AsoAuthState; $k7Keep = @{}; foreach ($k in @($k7St.Sessions.Keys | Where-Object { "$_" -like 'Ipps|7b7b*' -or "$_" -like 'Arm|7b7b*' })) { $k7Keep[$k] = $k7St.Sessions[$k] }
$k7Via = '7b7b7b7b-1111-4111-8111-7777777777ff'
$k7H = [pscustomobject]@{ TenantId = '7b7b7b7b-1111-4111-8111-777777777701'; DisplayName = 'Hybrid Co'; Source = 'Direct'; Via = $k7Via }
$k7G = [pscustomobject]@{ TenantId = '7b7b7b7b-1111-4111-8111-777777777702'; DisplayName = 'Pure Gdap Co'; Source = 'GDAP'; Via = $k7Via }
$k7D = [pscustomobject]@{ TenantId = '7b7b7b7b-1111-4111-8111-777777777703'; DisplayName = 'Plain Co'; Source = 'Direct'; Via = '' }
try {
    (Get-AsoPartnerRefused).Clear(); $k7St.Sessions["Ipps|$k7Via"] = @{ RefreshToken = 'x'; Account = 'p@partner'; HomeTenantId = $k7Via }; $k7St.Sessions["Arm|$k7Via"] = @{ RefreshToken = 'x'; Account = 'p@partner'; HomeTenantId = $k7Via }
    # before any refusal: everyone under the partner uses the partner sign-in
    $k7A = (Get-AsoIppsSessionKey $k7H) -eq "Ipps|$k7Via" -and (Get-AsoIppsSessionKey $k7G) -eq "Ipps|$k7Via" -and $null -eq (Get-AsoIppsSessionKey $k7D) -and
        (Test-AsoOwnSignInTenant $k7H) -and -not (Test-AsoOwnSignInTenant $k7G) -and -not (Test-AsoOwnSignInTenant $k7D) -and -not (Test-AsoOwnRoute $k7H 'Ipps')
    # a refusal is recorded only for a customer that has its own sign-in; a pure GDAP customer never leaves the partner route
    Set-AsoPartnerRefused $k7H 'Ipps'; Set-AsoPartnerRefused $k7G 'Ipps'; Set-AsoPartnerRefused $k7D 'Ipps'
    $k7B = (Test-AsoOwnRoute $k7H 'Ipps') -and -not (Test-AsoOwnRoute $k7G 'Ipps') -and -not (Test-AsoOwnRoute $k7D 'Ipps') -and $null -eq (Get-AsoIppsSessionKey $k7H) -and (Get-AsoIppsSessionKey $k7G) -eq "Ipps|$k7Via" -and
        -not (Test-AsoOwnRoute $k7H 'Arm') -and (Get-AsoPartnerRefused).Count -eq 1
    # its own sign-in wins as soon as it exists
    $k7St.Sessions["Ipps|$($k7H.TenantId)"] = @{ RefreshToken = 'y'; Account = 'a@hybrid'; HomeTenantId = $k7H.TenantId }
    $k7C = (Get-AsoIppsSessionKey $k7H) -eq "Ipps|$($k7H.TenantId)"
    # Azure: the same rule for the partner Azure sign-in
    $script:k7Handler = $script:AsoHttpHandler
    Set-AsoPartnerRefused $k7H 'Arm'
    $k7Au = Get-Content (Join-Path $root 'src/Core/Auth.ps1') -Raw; $k7Api = Get-Content (Join-Path $root 'src/Server/Api.ps1') -Raw
    $k7E = (Test-AsoOwnRoute $k7H 'Arm') -and -not (Test-AsoOwnRoute $k7G 'Arm') -and
        $k7Au.Contains("-and -not (`$client -in 'Arm', 'ArmWrite' -and (Test-AsoOwnRoute `$Tenant 'Arm'))") -and $k7Au.Contains("{ Set-AsoPartnerRefused `$Tenant 'Arm'; throw `"AzureSignInRefused:") -and
        $k7Au.Contains("if (`$d -notmatch 'AADSTS(50173|700082|700084)') { Set-AsoPartnerRefused `$Tenant 'Ipps' }") -and
        @([regex]::Matches($k7Api, [regex]::Escape("-not `$_.Via -or (Test-AsoOwnRoute `$_ 'Arm')"))).Count -eq 2 -and $k7Api.Contains("-not `$_.Via -or (Test-AsoOwnRoute `$_ 'Ipps')") -and
        $k7Api.Contains("if (`$_.Via -and -not (Test-AsoOwnRoute `$_ 'Ipps')) { 'via|'")
    # Defender for Endpoint: GDAP customers are left out of the consent screen only when the ALSecuro apps for GDAP are in use
    $k7F = $k7Api.Contains("`$gd = @(`$t | Where-Object { `$_.Source -eq 'GDAP' -and `$mdeApps })") -and $k7Api.Contains("if (`$x.Source -eq 'Demo' -or (`$x.Source -eq 'GDAP' -and `$mdeApps)) { return `$false }") -and
        $k7Au.Contains("if ([string]`$Tenant.Source -eq 'GDAP' -and (Test-AsoGdapAppReady)) { Get-AsoMdeGdapText } elseif ([string]`$Tenant.Source -eq 'GDAP')") -and
        $k7Au.Contains("if ([string]`$Tenant.Source -eq 'GDAP' -and -not (Test-AsoGdapAppReady)) { `$who = '' }") -and $k7Api.Contains('administrator account of the customer itself')
} finally {
    (Get-AsoPartnerRefused).Clear(); foreach ($k in @($k7St.Sessions.Keys | Where-Object { "$_" -like 'Ipps|7b7b*' -or "$_" -like 'Arm|7b7b*' })) { $k7St.Sessions.Remove($k) }; foreach ($k in $k7Keep.Keys) { $k7St.Sessions[$k] = $k7Keep[$k] }
}
Write-Host ("1.6.1: partner route first for everyone under a partner={0}; refusal recorded only for a customer with its own sign-in, pure GDAP stays={1}; own sign-in wins={2}; Azure rule and sign-in routes={3}; Defender approval for GDAP without the apps={4}" -f $k7A, $k7B, $k7C, $k7E, $k7F)
if (-not ($k7A -and $k7B -and $k7C -and $k7E -and $k7F)) { $fail++; Write-Host '1.6.1 check FAILED' }

# ---- 1.6.2: onboarding guide (Security info page) and a short "what you need" window before each onboarding sign-in ----
$k8Js = Get-Content (Join-Path $root 'src/Web/app.js') -Raw
$k8I = $k8Js.IndexOf('function onboardingCard()'); $k8Fn = if ($k8I -ge 0) { $k8Js.Substring($k8I, $k8Js.IndexOf('// ----- Break-glass and GDAP health:', $k8I) - $k8I) } else { '' }
$k8A = $k8Fn -and $k8Fn.Contains('Way 1: GDAP (partner sign-in)') -and $k8Fn.Contains('Way 2: Direct sign-in to one customer') -and @([regex]::Matches($k8Fn, 'What you need|Steps|Options \(none are needed to start\)')).Count -ge 3 -and
    $k8Fn.Contains('Global Reader and Security Reader') -and $k8Fn.Contains('Microsoft Graph Command Line Tools') -and $k8Fn.Contains("onboardStart('partner')") -and $k8Fn.Contains("onboardStart('signin')") -and
    @([regex]::Matches($k8Fn, "act\('([a-z/]+)'")).Count -eq 0 -and $k8Fn -notmatch "api\('POST'" -and $k8Fn.Contains('A sign-in for changes is never remembered')
$k8Sec = $k8Js.Substring($k8Js.IndexOf('  security: function (m) {'), 900); $k8Doc = $k8Js.Substring($k8Js.IndexOf('  docs: function (m) {'), $k8Js.IndexOf('  vulns: function (m) {') - $k8Js.IndexOf('  docs: function (m) {'))
$k8B = $k8Sec.Contains('m.appendChild(onboardingCard());') -and -not $k8Doc.Contains('onboardingCard') -and $k8Js.Contains("el('a', { href: '#security', class: 'muted homelink', text: 'Onboarding guide: what you need' })")
# every onboarding button first shows what is needed; the sign-in starts only after "Start sign-in" and through the existing actions
$k8C = $k8Js.Contains("function onboardStart(kind)") -and $k8Js.Contains("modal(t[0], t[1], { ok: 'Start sign-in' }).then(function (ok) { if (ok) { return act(kind); } })") -and @([regex]::Matches($k8Js, "onboardStart\('partner'\)")).Count -eq 3 -and
    @([regex]::Matches($k8Js, "onboardStart\('signin'\)")).Count -eq 3 -and @([regex]::Matches($k8Js, "\{ act\('signin'\); \}")).Count -eq 0 -and $k8Js.Contains('sign in with your PARTNER account') -and $k8Js.Contains('sign in with the administrator of the CUSTOMER')
$k8B = $k8B -and $k8C
Write-Host ("1.6.2: onboarding guide content, existing sign-in actions only={0}; on the Security info page (not on Documentation), link from Home, shown before each onboarding sign-in={1}" -f $k8A, $k8B)
if (-not ($k8A -and $k8B)) { $fail++; Write-Host '1.6.2 check FAILED' }

# ---- 1.6.3: baseline history and trend, health check in the evidence pack (no account names), customer report (plain words, encoded, no technician account) ----
$k9Save = @{}; foreach ($f in 'Write-AsoLog', 'Add-AsoWebJob', 'Get-AsoTenantsFromBody', 'Test-AsoJobRunning') { $k9Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') }
$k9T = [pscustomobject]@{ TenantId = 'a9a9a9a9-1111-1111-1111-111111111111'; DisplayName = 'K9 <b>Bakery</b> & Sons'; DefaultDomain = 'k9bakery.example'; Source = 'Direct' }
$k9E = [pscustomobject]@{ TenantId = 'a9a9a9a9-2222-2222-2222-222222222222'; DisplayName = 'K9 Empty'; DefaultDomain = 'k9empty.example'; Source = 'GDAP' }
try {
    foreach ($f in (Get-AsoBaselineHistoryFile $k9T), (Get-AsoBaselineCheckFile $k9T), (Get-AsoHealthFile $k9T.TenantId)) { Remove-Item $f -Force -ErrorAction SilentlyContinue }
    $k9Now = Get-Date
    Add-AsoBaselineHistory -Tenant $k9T -Counts ([pscustomobject]@{ inPlace = 20; missing = 18; different = 2; accepted = 0; unreadable = 0 }) -Now $k9Now.AddDays(-60)
    Add-AsoBaselineHistory -Tenant $k9T -Counts ([pscustomobject]@{ inPlace = 1; missing = 39; different = 0; accepted = 0; unreadable = 0 }) -Now $k9Now.AddDays(-10)
    Add-AsoBaselineHistory -Tenant $k9T -Counts ([pscustomobject]@{ inPlace = 30; missing = 10; different = 0; accepted = 0; unreadable = 0 }) -Now $k9Now.AddDays(-10)   # same day: replaces
    $k9Items = @(1..8 | ForEach-Object { [pscustomobject]@{ key = "p$_"; type = 'Policy'; name = "Policy $_"; family = 'Windows'; tier = 'BP'; state = 'InPlace'; detail = '' } }) + @(
        [pscustomobject]@{ key = 'm1'; type = 'Policy'; name = 'Block <script>legacy</script> sign-in'; family = 'CA'; tier = 'BP'; state = 'Missing'; detail = '' },
        [pscustomobject]@{ key = 'd1'; type = 'Tenant-wide setting'; name = 'Guest invites'; family = 'Entra'; tier = 'BP'; state = 'Different'; detail = '' })
    [void](Save-AsoBaselineCheck -Tenant $k9T -Items $k9Items); [void](Set-AsoBaselineAccepted -Tenant $k9T -Keys @('d1') -On $true -Note 'Agreed with the owner & noted')
    [void](Save-AsoBaselineCheck -Tenant $k9T -Items $k9Items)                       # second check on the same day: still one point for today
    [void](Save-AsoBaselineCheck -Tenant $k9T -Items @() -ErrorText 'could not read')   # a failed check adds no point
    $k9H = @(Get-AsoBaselineHistory $k9T); $k9Tr = Get-AsoBaselineTrend $k9T; $k9D60 = $k9Now.AddDays(-60).ToUniversalTime().ToString('yyyy-MM-dd')
    $k9A = ($k9H.Count -eq 3) -and ($k9H[0].pct -eq 50) -and ($k9H[1].pct -eq 75) -and ($k9H[2].pct -eq 90) -and ($k9H[2].accepted -eq 1) -and ($k9Tr.pct -eq 90) -and ($k9Tr.wasPct -eq 50) -and ($k9Tr.text -eq "90% (was 50% on $k9D60)") -and
        ($null -eq (Get-AsoBaselineTrend $k9E)) -and ($null -eq (Get-AsoBaselinePercent ([pscustomobject]@{ inPlace = 0; missing = 0; different = 0; accepted = 0 }))) -and ((Get-Content -Raw (Get-AsoBaselineHistoryFile $k9T)) -notmatch 'Policy 1|Guest')
    $k9Api = Get-Content -Raw (Join-Path $root 'src/Server/Api.ps1'); $k9A = $k9A -and $k9Api.Contains('trend = $(try { $tr = Get-AsoBaselineTrend $c;')
    # health: stored findings carry account names; documents get them without
    Save-AsoJson -Object ([ordered]@{ schema = 'alsecuro.health/1'; tenantId = $k9T.TenantId; triedUtc = '2026-12-01T10:00:00.0000000Z'; checkedUtc = '2026-12-01T10:00:00.0000000Z'; error = ''; accounts = 2; group = $true; gdapEnds = ''
            findings = @([ordered]@{ key = 'bg-disabled|u1'; level = 'problem'; text = 'bg-admin1 is switched off (sign-in blocked).' }, [ordered]@{ key = 'bg-used|u2|2026-11-28'; level = 'warning'; text = 'bg-admin2 was used on 2026-11-28. Check that this was a planned test or a real emergency.' }, [ordered]@{ key = 'gdap-soon|2026-12-20'; level = 'warning'; text = 'The GDAP relationship ends on 2026-12-20 (19 day(s) left).' }) }) -Path (Get-AsoHealthFile $k9T.TenantId) -Depth 5
    [void](Add-AsoChangeLogEntry -Kind 'Deploy' -TenantId $k9T.TenantId -Customer $k9T.DisplayName -Account 'tech@partner.example' -Route 'Direct sign-in' -Counts @{ Created = 8 })
    [void](Add-AsoChangeLogEntry -Kind 'Deploy' -TenantId $k9T.TenantId -Customer $k9T.DisplayName -Account 'tech@partner.example' -Route 'Direct sign-in' -Counts @{ Created = 1 })
    $k9Ev = Get-AsoEvidenceData -Tenant $k9T -Days 90; $k9P = New-AsoEvidencePack -Tenants @($k9T, $k9E) -Days 90; $k9PH = Get-Content -Raw (Join-Path (Join-Path (Get-AsoSubDir 'reports') 'evidence') $k9P.Html)
    $k9B = (@($k9Ev.History).Count -eq 3) -and (@($k9Ev.Health.findings).Count -eq 3) -and ($k9Ev.Health.findings[0].Level -eq 'Problem') -and ($k9Ev.Health.findings[0].Text -eq 'An emergency account is switched off (sign-in blocked).') -and ($k9Ev.Health.findings[1].Text -match 'was used on 2026-11-28') -and ($k9Ev.Health.findings[2].Text -match 'GDAP relationship ends') -and
        ($k9PH -match 'Baseline over time') -and ($k9PH -match '<td>90%</td>') -and ($k9PH -match 'Health check \(emergency access') -and ($k9PH -notmatch 'bg-admin') -and ($k9PH -match 'No health check was run for this customer yet') -and ($k9PH -notmatch '<script')
    # customer report
    $k9R = Get-AsoCustomerReportData -Tenant $k9T -Days 90; $k9R0 = Get-AsoCustomerReportData -Tenant $k9E -Days 90
    $k9C = ($k9R.Percent -eq 90) -and ($k9R.InPlace -eq 9) -and ($k9R.Total -eq 10) -and ($k9R.OpenCount -eq 1) -and ($k9R.Level -eq 'fair') -and ($k9R.Trend -eq "Up from 50% on $k9D60.") -and (@($k9R.Work).Count -eq 1) -and ($k9R.Work[0].Times -eq 2) -and (@($k9R.Open).Count -eq 1) -and (@($k9R.Agreed).Count -eq 1) -and
        (@($k9R.Safety).Count -eq 3) -and (-not $k9R.Safety[0].Ok) -and (-not $k9R.Safety[1].Ok) -and ($k9R.Safety[1].Text -match '1 problem') -and ($null -eq $k9R0.Percent) -and ($k9R0.Level -eq 'unknown') -and ($k9R0.Headline -match 'not compared')
    $k9N = New-AsoCustomerReport -Tenants @($k9T, $k9E) -Days 90; $k9Dir = Join-Path (Get-AsoSubDir 'reports') 'customer'; $k9Html = Get-Content -Raw (Join-Path $k9Dir $k9N.Files[0]); $k9Html0 = Get-Content -Raw (Join-Path $k9Dir $k9N.Files[1])
    $k9Src = Get-Content -Raw (Join-Path $root 'src/Reports/CustomerReport.ps1'); $k9Empty = ''; try { [void](New-AsoCustomerReport -Tenants @()) } catch { $k9Empty = [string]$_.Exception.Message }
    $k9C = $k9C -and ($k9N.Customers -eq 2) -and ($k9N.Files[0] -match '^customer-report-K9-b-Bakery-b-Sons-a9a9a9a9-\d{8}-\d{6}\.html$') -and ($k9Html -match 'K9 &lt;b&gt;Bakery&lt;/b&gt; &amp; Sons') -and ($k9Html -notmatch '<script') -and ($k9Html -match 'Block &lt;script&gt;legacy') -and ($k9Html -match 'Not set up') -and ($k9Html -match 'Agreed with the owner &amp; noted') -and
        ($k9Html -notmatch 'tech@partner|bg-admin|a9a9a9a9-1111') -and ($k9Html -match '>90%<') -and ($k9Html -match 'Up from 50%') -and ($k9Html -match 'Look at it') -and ($k9Html0 -match 'Not known yet') -and ($k9Html0 -match 'no">Look at it') -and ($k9Html0 -match 'not compared with the baseline yet') -and ($k9Html0 -match 'No change was made in this period') -and
        ($k9Src -notmatch 'Invoke-AsoGraph|Get-AsoToken|Invoke-RestMethod|Invoke-WebRequest') -and ($k9Empty -match 'at least one customer')
    # route: a job with the chosen customers, days limited to the offered values, one at a time; list with links into reports/customer
    $script:k9Jobs = @(); function global:Add-AsoWebJob { param([string]$Name, [scriptblock]$Script, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [switch]$Quiet, [switch]$Immediate) $script:k9Jobs += [pscustomobject]@{ Name = $Name; Args = $Arguments; Script = $Script; OnDone = $OnDone }; 1 }
    $script:k9Sel = @($k9T); function global:Get-AsoTenantsFromBody($Body) { @($script:k9Sel) }; $script:k9Run = $false; function global:Test-AsoJobRunning([string]$Name) { $script:k9Run }
    $k9P1 = Invoke-AsoApi -Method 'POST' -Path 'customerreport' -Body ([pscustomobject]@{ tenantIds = @($k9T.TenantId); days = 30 }) -Query @{}; $k9P2 = Invoke-AsoApi -Method 'POST' -Path 'customerreport' -Body ([pscustomobject]@{ tenantIds = @($k9T.TenantId); days = 7 }) -Query @{}
    $script:k9Run = $true; $k9P3 = Invoke-AsoApi -Method 'POST' -Path 'customerreport' -Body ([pscustomobject]@{}) -Query @{}; $script:k9Run = $false; $script:k9Sel = @(); $k9P4 = Invoke-AsoApi -Method 'POST' -Path 'customerreport' -Body ([pscustomobject]@{}) -Query @{}
    $k9L = Invoke-AsoApi -Method 'GET' -Path 'customerreports' -Body $null -Query @{}; $k9Sum = & $script:k9Jobs[0].OnDone ([pscustomobject]@{ Output = @('text', [pscustomobject]@{ Files = @('a.html'); Customers = 1 }) }) $null
    $k9Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js')
    $k9D = ($k9P1.ok -eq $true) -and ($script:k9Jobs.Count -eq 2) -and ($script:k9Jobs[0].Name -eq 'Customer report') -and ($script:k9Jobs[0].Args.Days -eq 30) -and ($script:k9Jobs[1].Args.Days -eq 90) -and ($k9P3.ok -eq $false) -and ($k9P4.ok -eq $false) -and (@($k9L.rows).Count -ge 2) -and (@($k9L.rows)[0].url -match '^/reports/customer/customer-report-') -and ("$k9Sum" -match 'created for 1 customer') -and
        ([string]$script:k9Jobs[0].Script -match 'New-AsoCustomerReport') -and $k9Js.Contains("act('customerreport', { tenantIds: ids, days: days })") -and $k9Js.Contains("api('GET', 'customerreports')") -and $k9Js.Contains("{ k: 'trend', l: 'Baseline in place' }")
} catch { $k9A = $false; $k9B = $false; $k9C = $false; $k9D = $false; Write-Host "1.6.3 error: $($_.Exception.Message) @ $($_.InvocationInfo.ScriptLineNumber)" }
finally { foreach ($f in $k9Save.Keys) { if ($k9Save[$f]) { Set-Item "function:global:$f" $k9Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } } }
Write-Host ("1.6.3: baseline history per day, trend, counts only={0}; evidence pack with history and health without account names={1}; customer report in plain words, encoded, no technician or emergency account={2}; route and GUI={3}" -f $k9A, $k9B, $k9C, $k9D)
if (-not ($k9A -and $k9B -and $k9C -and $k9D)) { $fail++; Write-Host '1.6.3 check FAILED' }

# ---- 1.6.4: read-only mode - one guard in front of every change route; reading and previews keep working; switching off needs a confirmation ----
$m4Save = @{}; foreach ($f in 'Write-AsoLog', 'Disconnect-AsoWrite') { $m4Save[$f] = (Get-Item "function:$f" -ErrorAction SilentlyContinue).ScriptBlock }
function global:Write-AsoLog { param([string]$Message, [string]$Level = 'INFO') $script:m4Log += $Message }
$script:m4Log = @(); $script:m4Out = 0; function global:Disconnect-AsoWrite { $script:m4Out++; 2 }
try {
    Set-AsoLocalSetting 'readOnlyMode' $false
    $m4Always = @('writesignin', 'azurewritesignin', 'gdap/consentwrite'); $m4Prev = @('tsettings/apply', 'drift/revert', 'mde/import', 'history/undo', 'pim/authcontext', 'purview/run', 'purview/remove', 'tenant/delete', 'breakglass/setup', 'breakglass/groups', 'clone/apply', 'undo', 'pkg/apply', 'fix/apply')
    $m4Read = @('assess', 'backup', 'backup/compare', 'clone/compare', 'pkg/compare', 'baseline/check', 'health/check', 'evidencepack', 'customerreport', 'docs/build', 'signin', 'partner', 'changes/readiness', 'fix/build', 'tenant/inventory', 'purview/list', 'writesignout', 'readonly/set')
    $m4Off = -not @($m4Always + $m4Prev | Where-Object { Test-AsoReadOnlyGuard 'POST' $_ @{} }).Count
    $m4S1 = Invoke-AsoApi -Method 'POST' -Path 'readonly/set' -Body @{ on = $true } -Query @{}
    $m4A = $m4Off -and ($m4S1.ok -eq $true) -and ($m4S1.readOnly -eq $true) -and (Test-AsoReadOnlyMode) -and ($script:m4Out -eq 1) -and ("$($script:m4Log)" -match 'Read-only mode switched ON') -and ($m4S1.message -match '2 sign-in')
    # on: change routes are refused, their preview and every read route pass the guard, GET is never refused
    $m4B = (-not @($m4Always | Where-Object { -not (Test-AsoReadOnlyGuard 'POST' $_ @{ dry = $true }) }).Count) -and (-not @($m4Prev | Where-Object { -not (Test-AsoReadOnlyGuard 'POST' $_ @{}) }).Count) -and (-not @($m4Prev | Where-Object { -not (Test-AsoReadOnlyGuard 'POST' $_ ([pscustomobject]@{ dry = $false })) }).Count) -and
        (-not @($m4Prev | Where-Object { Test-AsoReadOnlyGuard 'POST' $_ @{ dry = $true } }).Count) -and (-not @($m4Prev | Where-Object { Test-AsoReadOnlyGuard 'POST' $_ ([pscustomobject]@{ whatIf = $true }) }).Count) -and (-not @($m4Read | Where-Object { Test-AsoReadOnlyGuard 'POST' $_ @{} }).Count) -and
        (-not @($m4Always + $m4Prev | Where-Object { Test-AsoReadOnlyGuard 'GET' $_ $null }).Count) -and
        [bool](Test-AsoReadOnlyGuard 'POST' 'azure' @{ what = 'Remediate' }) -and [bool](Test-AsoReadOnlyGuard 'POST' 'azure' @{ what = 'Rollback' }) -and (-not (Test-AsoReadOnlyGuard 'POST' 'azure' @{ what = 'Remediate'; whatIf = $true })) -and (-not (Test-AsoReadOnlyGuard 'POST' 'azure' @{ what = 'Audit' })) -and
        [bool](Test-AsoReadOnlyGuard 'POST' 'fixrule/set' @{ enabled = $true }) -and (-not (Test-AsoReadOnlyGuard 'POST' 'fixrule/set' @{ enabled = $false })) -and [bool](Test-AsoReadOnlyGuard 'POST' 'partner/azure' @{ write = $true }) -and (-not (Test-AsoReadOnlyGuard 'POST' 'partner/azure' @{}))
    $m4W = Invoke-AsoApi -Method 'POST' -Path 'writesignin' -Body @{ tenantIds = @('x') } -Query @{}; $m4U = Invoke-AsoApi -Method 'POST' -Path 'undo' -Body @{ ids = @('x') } -Query @{}
    $m4B = $m4B -and ($m4W.ok -eq $false) -and ($m4W.readOnly -eq $true) -and ($m4W.error -match 'read-only mode' -and $m4W.error -match 'Nothing was changed') -and ($m4U.readOnly -eq $true)
    # every route named in the guard exists, and every route that asks the protected-customer guard is covered by it
    $m4Api = Get-Content -Raw (Join-Path $root 'src/Server/Api.ps1')
    $m4B = $m4B -and $m4Api.Contains('fixRule = (Get-AsoFixRuleView); readOnly = (Test-AsoReadOnlyMode) } }') -and $m4Api.Contains('ok = $true; readOnly = (Test-AsoReadOnlyMode); customers = $stateRows;')
    $m4C = (-not @($m4Always + $m4Prev + 'azure', 'partner/azure', 'fixrule/set', 'readonly/set' | Where-Object { -not $m4Api.Contains("'POST $_'") }).Count) -and $m4Api.Contains('$ro = Test-AsoReadOnlyGuard $Method $Path $Body; if ($ro) { return $ro }') -and $m4Api.Contains('if (Test-AsoReadOnlyMode) { return }   # read-only mode: nothing is fixed by itself') -and
        ($m4Api.IndexOf('$ro = Test-AsoReadOnlyGuard $Method $Path $Body') -lt $m4Api.IndexOf("'GET ping' { return @{ ok = `$true } }   # heartbeat"))
    # off: asks first, then switches; the setting survives in the local settings file
    $m4S2 = Invoke-AsoApi -Method 'POST' -Path 'readonly/set' -Body @{ on = $false } -Query @{}; $m4Still = Test-AsoReadOnlyMode
    $m4S3 = Invoke-AsoApi -Method 'POST' -Path 'readonly/set' -Body @{ on = $false; confirmed = $true } -Query @{}; $m4S4 = Invoke-AsoApi -Method 'POST' -Path 'readonly/set' -Body @{ on = $false } -Query @{}
    $m4Js = Get-Content -Raw (Join-Path $root 'src/Web/app.js')
    $m4D = ($m4S2.ok -eq $false) -and $m4Still -and ($m4S3.ok -eq $true) -and (-not (Test-AsoReadOnlyMode)) -and ($m4S4.message -match 'already off') -and ($script:m4Out -eq 1) -and ("$($script:m4Log)" -match 'switched OFF') -and (-not (Test-AsoReadOnlyGuard 'POST' 'undo' @{})) -and
        $m4Js.Contains("act('readonly/set', { on: want })") -and $m4Js.Contains('It is a safety switch, not a lock') -and (@([regex]::Matches($m4Js, 'readOnlyNote\(\)')).Count -eq 4)
} catch { $m4A = $false; $m4B = $false; $m4C = $false; $m4D = $false; Write-Host "1.6.4 error: $($_.Exception.Message) @ $($_.InvocationInfo.ScriptLineNumber)" }
finally { try { Set-AsoLocalSetting 'readOnlyMode' $false } catch { }; foreach ($f in $m4Save.Keys) { if ($m4Save[$f]) { Set-Item "function:global:$f" $m4Save[$f] } else { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } } }
Write-Host ("1.6.4: read-only mode off by default, switching on ends change sign-ins={0}; change routes refused, previews and reads pass={1}; guard in front of all routes, named routes exist, fix rule stops={2}; switching off asks first, GUI={3}" -f $m4A, $m4B, $m4C, $m4D)
if (-not ($m4A -and $m4B -and $m4C -and $m4D)) { $fail++; Write-Host '1.6.4 check FAILED' }

# ---- Azure audit status: a failed run never replaces a good report, a valid run is published atomically ----
try {
    $azT = @(Get-AsoCustomers)[0]; $azD = Join-Path (Get-AsoTenantDir $azT.TenantId) 'azure'; $azR = Join-Path $azD '_run'
    New-Item -ItemType Directory -Path $azR -Force | Out-Null; Get-ChildItem $azD -Filter 'AzureSecurityAudit_*.json' -ErrorAction SilentlyContinue | Remove-Item -Force
    '{"Summary":{"Errors":0},"Results":[]}' | Set-Content (Join-Path $azR 'AzureSecurityAudit_good.json'); $azS1 = Publish-AsoAzureAuditRun -Tenant $azT -Started (Get-Date)
    New-Item -ItemType Directory -Path $azR -Force | Out-Null; '{broken' | Set-Content (Join-Path $azR 'AzureSecurityAudit_bad.json'); $azS2 = Publish-AsoAzureAuditRun -Tenant $azT -Started (Get-Date)
    New-Item -ItemType Directory -Path $azR -Force | Out-Null; $azS3 = Publish-AsoAzureAuditRun -Tenant $azT -Started (Get-Date)
    $azOk = ($azS1.status -eq 'complete') -and ($azS2.status -eq 'failed') -and ($azS3.status -eq 'failed') -and $azS2.dataUtc -eq $azS1.dataUtc -and (Test-Path (Join-Path $azD 'AzureSecurityAudit_good.json')) -and -not (Test-Path (Join-Path $azD 'AzureSecurityAudit_bad.json')) -and -not (Test-Path $azR) -and ((Get-AsoAzureAuditStatus $azT).status -eq 'failed')
} catch { $azOk = $false; Write-Host "Azure status error: $($_.Exception.Message)" }
Write-Host "Azure audit status: failed run keeps the last good report, valid run published={0}" -f $azOk
if (-not $azOk) { $fail++; Write-Host 'Azure audit status check FAILED' }
$azJs = Get-Content -Raw (Join-Path $root 'src/Web/app.js'); $azCat = Read-AsoJson (Join-Path $root 'config/azure-remediation-controls.json')
$azUi = (-not $azJs.Contains("r.controlId === 'MDC-01' && c.needs")) -and $azJs.Contains('resourcesByTenant') -and ($azCat.controls.'MDC-01'.subItems.StorageAccounts.needs.Count -eq 0) -and ($azCat.controls.'MDC-01'.subItems.VirtualMachines.needs -contains 'vmPlan') -and ($azCat.controls.'LOG-04'.needs -contains 'retentionDays')
Write-Host "Azure remediation: MDC-01 asks for the Servers plan only for Servers, LOG-04 asks for retention={0}" -f $azUi
if (-not $azUi) { $fail++; Write-Host 'Azure remediation catalogue check FAILED' }

if ($fail) { Write-Host "FAILED sections: $fail" -ForegroundColor Red; exit 1 } else { Write-Host 'ALL OK' -ForegroundColor Green }
