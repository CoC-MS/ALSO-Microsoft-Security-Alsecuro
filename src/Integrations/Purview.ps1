# Microsoft Purview: ALSecuro's own deployment, list and removal, all run as jobs in ONE hidden Security & Compliance session per customer (no ALSO toolkit, no GitHub source).
#   deploy -> New-AsoPurviewNativeDeployCommand (preview or deploy)   list -> everything that exists (JSON)   remove -> removes the ticked objects after saving a JSON copy
$script:AsoPurviewTag = '[Managed by SMBTool Purview Toolkit]'

function Get-AsoPurviewRoot { Get-AsoPurviewDir }   # no GitHub toolkit any more: jobs run from ALSecuro's own Purview folder
function Get-AsoPurviewDir { $d = Join-Path (Get-AsoDataDir) 'purview'; if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }; $d }

function Get-AsoPurviewLogFile([string]$Kind, [string]$TenantId) {
    # Every job writes its OWN log file (a second run never fights over a file the first one still has open); this returns the newest one of that kind for the customer.
    $base = Join-Path (Get-AsoPurviewDir) ("log-$Kind-$TenantId.txt")
    if ($script:PurviewLogPtr -and $script:PurviewLogPtr.ContainsKey($base)) { return $script:PurviewLogPtr[$base] }
    $base
}
function New-AsoPurviewJobLog([string]$Base) {
    if (-not $script:PurviewLogPtr) { $script:PurviewLogPtr = @{} }
    $stem = [IO.Path]::GetFileNameWithoutExtension($Base); $dir = Split-Path $Base
    foreach ($old in @(Get-ChildItem -LiteralPath $dir -Filter "$stem-*.txt" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -Skip 4)) { Remove-Item -LiteralPath $old.FullName -Force -ErrorAction SilentlyContinue }
    $f = Join-Path $dir ("{0}-{1}.txt" -f $stem, (Get-Date).Ticks); $script:PurviewLogPtr[$Base] = $f; $f
}

function Get-AsoPurviewPrelude {
    # The bundled Exchange Online / SharePoint modules are reused so nothing has to be downloaded. The bundled Microsoft.Graph.* modules are NOT exposed: the toolkit needs a matching SET of Graph modules
    # (Authentication + Beta sub-modules with the same version), so it uses the customer-PC's own consistent installation or installs it for the current user.
    $mods = Join-Path (Get-AsoZtRoot) 'm'   # kept short: the SharePoint module paths must stay under Windows' 260-character limit when the zip is unpacked
    $lines = @(
        "`$ProgressPreference = 'SilentlyContinue'",
        "if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) { try { Write-Host 'Preparing the PowerShell Gallery for the Microsoft Graph modules (one time, current user)...'; if (-not (Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue)) { [void](Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser) }; if (-not (Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue)) { Register-PSRepository -Default }; Set-PSRepository -Name PSGallery -InstallationPolicy Trusted } catch { Write-Host ('Note: ' + `$_.Exception.Message) } }")
    if (Test-Path $mods) {
        $use = $mods
        try {
            $mine = Join-Path (Get-AsoPurviewDir) 'modules'; if (-not (Test-Path $mine)) { New-Item -ItemType Directory -Path $mine -Force | Out-Null }
            foreach ($m in @(Get-ChildItem $mods -Directory | Where-Object { $_.Name -notlike 'Microsoft.Graph*' -and $_.Name -notin 'PowerShellGet', 'PackageManagement' })) {
                $l = Join-Path $mine $m.Name; if (Test-Path $l) { continue }
                try { New-Item -ItemType Junction -Path $l -Target $m.FullName -ErrorAction Stop | Out-Null } catch { }
                if (-not (Test-Path $l)) { New-Item -ItemType SymbolicLink -Path $l -Target $m.FullName -ErrorAction Stop | Out-Null }
            }
            if (-not @(Get-ChildItem $mine -ErrorAction SilentlyContinue).Count) { throw 'the module links could not be created' }
            $use = $mine
        } catch { Write-AsoLog "Purview module folder: $($_.Exception.Message)" 'WARN' }
        $lines += "`$env:PSModulePath = $(ConvertTo-AsoPsLiteral $use) + [IO.Path]::PathSeparator + `$env:PSModulePath"
        return @{ Bundled = $true; Lines = $lines }
    }
    @{ Bundled = $false; Lines = $lines }
}

function Get-AsoPurviewAdmin($Tenant) {
    $c = Get-AsoCustomer $Tenant.TenantId; $upn = [string]$c.SignedInAs
    if (-not $upn) { throw "The sign-in account for '$($Tenant.DisplayName)' is not known yet. Sign in to the customer first." }
    $upn
}
function Get-AsoPurviewConnectArgs($Tenant, [string]$Upn) {
    $a = "-TenantAdminUpn $(ConvertTo-AsoPsLiteral $Upn)"
    if ([string]$Tenant.Source -eq 'GDAP' -and $Tenant.DefaultDomain) { $a += " -DelegatedOrganization $(ConvertTo-AsoPsLiteral ([string]$Tenant.DefaultDomain))" }
    $a
}

function Get-AsoPurviewSessionConnect($Tenant, [string]$Upn, [string]$TokenFile = '') {
    # Security & Compliance (IPPS) only: that is all the list / remove jobs need, one sign-in instead of three.
    # -CommandName loads only the cmdlets the jobs use (the full Security & Compliance proxy has ~1000 and takes much longer); format data is skipped when this module version can
    $cmds = 'Set-AdminAuditLogConfig,New-Label,New-LabelPolicy,New-DlpCompliancePolicy,New-DlpComplianceRule,Get-DlpSensitiveInformationType,New-RetentionCompliancePolicy,New-RetentionComplianceRule,Get-RetentionComplianceRule,Get-AdminAuditLogConfig,Get-AutoSensitivityLabelPolicy,Get-AutoSensitivityLabelRule,Get-ComplianceTag,Get-DlpCompliancePolicy,Get-DlpComplianceRule,Get-InsiderRiskPolicy,Get-Label,Get-LabelPolicy,Get-RetentionCompliancePolicy,Get-SupervisoryReviewPolicyV2,Get-SupervisoryReviewRule,Remove-AutoSensitivityLabelPolicy,Remove-AutoSensitivityLabelRule,Remove-ComplianceTag,Remove-DlpCompliancePolicy,Remove-InsiderRiskPolicy,Remove-Label,Remove-LabelPolicy,Remove-RetentionCompliancePolicy,Remove-SupervisoryReviewPolicyV2,Remove-SupervisoryReviewRule'
    $c = "Import-Module ExchangeOnlineManagement -ErrorAction Stop`
`$ippsOpt = @{ CommandName = '$cmds' -split ','; ShowBanner = `$false }; `$pp = (Get-Command Connect-IPPSSession).Parameters; if (`$pp.ContainsKey('SkipLoadingFormatData')) { `$ippsOpt['SkipLoadingFormatData'] = `$true }; if (`$pp.ContainsKey('DisableWAM')) { `$ippsOpt['DisableWAM'] = `$true }`
`$asoConnected = `$false; `$asoExp = `$null
$(if ($TokenFile) { "try { `$asoTok = Get-Content -Raw -LiteralPath $(ConvertTo-AsoPsLiteral $TokenFile) | ConvertFrom-Json; Remove-Item -LiteralPath $(ConvertTo-AsoPsLiteral $TokenFile) -Force -ErrorAction SilentlyContinue
if (`$pp.ContainsKey('AccessToken')) { Connect-IPPSSession @ippsOpt -AccessToken `$asoTok.t -Organization `$asoTok.org -ErrorAction Stop | Out-Null; `$asoConnected = `$true; `$asoExp = [datetime]`$asoTok.exp; Write-Host 'Connected to Security & Compliance (ALSecuro sign-in).' } else { Write-Host 'This ExchangeOnlineManagement version cannot use the ALSecuro sign-in - the Microsoft sign-in opens instead.' } }
catch { Write-Host ('The ALSecuro sign-in was not accepted by Security & Compliance - the Microsoft sign-in opens instead: ' + `$_.Exception.Message) }" })
if (-not `$asoConnected) { $(if ($Tenant.Via) { "throw 'The partner sign-in was not accepted by Security & Compliance for this GDAP customer - nothing was changed. (A GDAP customer is only ever connected with the token of its own tenant, never with an interactive sign-in that could land in your partner tenant.)' }" } else { "Connect-IPPSSession @ippsOpt -UserPrincipalName $(ConvertTo-AsoPsLiteral $Upn) -ErrorAction Stop | Out-Null; Write-Host 'Connected to Security & Compliance.' }" })"
    $c
}
function Get-AsoPurviewJobDir($TenantId) { $d = Join-Path (Get-AsoPurviewDir) "jobs-$TenantId"; if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }; $d }
function New-AsoPurviewWorkerCommand {
    # A hidden worker keeps ONE Security & Compliance session open for a customer and runs the list / remove jobs dropped into its job folder (no new sign-in per step). Ends after 4 idle hours (the module renews its own token while connected).
    param([Parameter(Mandatory)]$Tenant, [string]$TokenFile = '')
    $root = Get-AsoPurviewRoot; if (-not $root) { throw 'The Purview templates have not been downloaded yet.' }
    $upn = Get-AsoPurviewAdmin $Tenant; $pre = Get-AsoPurviewPrelude; $dir = Get-AsoPurviewJobDir $Tenant.TenantId
    $loop = @'
$jobDir = __DIR__
$idle = Get-Date
Set-Content -LiteralPath (Join-Path $jobDir 'worker.alive') -Value (Get-Date).ToString('o')
while (((Get-Date) - $idle).TotalMinutes -lt 240) {
    Set-Content -LiteralPath (Join-Path $jobDir 'worker.alive') -Value (Get-Date).ToString('o')
    $job = Get-ChildItem -LiteralPath $jobDir -Filter 'job-*.ps1' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 1
    if (-not $job) { if ($asoExp -and (Get-Date) -gt $asoExp.AddMinutes(-5) -and -not (Get-ChildItem -LiteralPath $jobDir -Filter 'job-*.ps1' -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 700; continue }   # token about to expire and nothing to do: end - the next job starts a new session silently
    $idle = Get-Date
    $first = (Get-Content -LiteralPath $job.FullName -TotalCount 1); $logFile = ($first -replace '^#LOG=', '')
    $run = Join-Path $jobDir ('run-' + $job.Name); Move-Item -LiteralPath $job.FullName -Destination $run -Force
    Set-Content -LiteralPath $logFile -Value '' -Encoding UTF8
    try { & { try { . $run } catch { Write-Host ('ERROR: ' + $_.Exception.Message) } } *>&1 | ForEach-Object { ($_ | Out-String).TrimEnd() } | Add-Content -LiteralPath $logFile -Encoding UTF8 } catch { Add-Content -LiteralPath $logFile -Value ('ERROR: ' + $_.Exception.Message) -Encoding UTF8 }
    Add-Content -LiteralPath $logFile -Value '##DONE##' -Encoding UTF8
    Remove-Item -LiteralPath $run -Force -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath (Join-Path $jobDir 'worker.alive') -Force -ErrorAction SilentlyContinue
'@
    $loop = $loop.Replace('__DIR__', (ConvertTo-AsoPsLiteral $dir))
    [pscustomobject]@{ Title = "ALSecuro - Purview session - $($Tenant.DisplayName)"; Command = (@($pre.Lines) + (Get-AsoPurviewSessionConnect $Tenant $upn $TokenFile) + $loop) -join "`
"; WorkingDirectory = $root; JobDir = $dir; Log = (Get-AsoPurviewLogFile 'worker' $Tenant.TenantId) }
}
function New-AsoPurviewNativeDeployCommand {
    # ALSecuro's own Purview baseline (no ALSO toolkit, no extra modules): runs in the hidden Security & Compliance session (ONE sign-in). Idempotent: objects that already exist are skipped.
    param([Parameter(Mandatory)]$Tenant, [hashtable]$Options = @{}, [bool]$WhatIf = $true)
    $upn = Get-AsoPurviewAdmin $Tenant; $root = Get-AsoPurviewDir
    $report = Join-Path (Join-Path (Get-AsoSubDir 'reports') "tenants/$($Tenant.TenantId)") ("purview-$($(if ($WhatIf) { 'preview' } else { 'deploy' }))-$((Get-Date).ToString('yyyyMMdd-HHmm')).html")
    $null = New-Item -ItemType Directory -Path (Split-Path $report) -Force
    $opt = "@{ audit = $(if ($Options['skipTenantSettings']) { '$false' } else { '$true' }); labels = $(if ($Options['skipLabels']) { '$false' } else { '$true' }); dlp = $(if ($Options['skipDlp']) { '$false' } else { '$true' }); retention = $(if ($Options['applyRetention']) { '$true' } else { '$false' }); bp = $(if ($Options['bpOnly']) { '$true' } else { '$false' }) }"
    $body = @'
$ErrorActionPreference = 'Stop'
$whatIf = __WHATIF__; $o = __OPTS__; $tag = '__TAG__'
$res = New-Object System.Collections.Generic.List[object]
$runStart = Get-Date
function Add-Res($area, $name, $outcome, $detail = '', $obj = '') { $r = [pscustomobject]@{ Area = $area; Name = $name; Outcome = $outcome; Detail = [string]$detail; Object = [string]$obj }; $res.Add($r); Write-Host ('{0,-14} {1}: {2} {3}' -f $outcome, $area, $name, $detail); Write-Host ('##ROW##' + (ConvertTo-Json -InputObject $r -Compress)) }
# one list call per kind of object (not one call per object): every admin API call takes seconds
$have = @{}
$dispOf = @{}
function Has([string]$cmd, [string]$name) {
    if (-not $have.ContainsKey($cmd)) { try { $have[$cmd] = @(& $cmd -ErrorAction Stop | ForEach-Object { if ($cmd -eq 'Get-Label' -and $_.DisplayName) { $dispOf[([string]$_.DisplayName).ToLowerInvariant()] = [string]$_.Name }; [string]$_.Name; [string]$_.Identity } | Where-Object { $_ }) } catch { $have[$cmd] = 'LIST-FAILED' } }
    if ($have[$cmd] -is [string]) { return (Present { & $cmd -Identity $name -ErrorAction Stop }) }
    $have[$cmd] -contains $name
}
function Step($area, $name, [scriptblock]$exists, [scriptblock]$create, [string]$obj = '') {
    # $obj = the real object name in the tenant: Undo removes only the objects a run really created
    try {
        if (& $exists) { Add-Res $area $name 'Exists' 'already there - not changed' $obj; return $false }
        if ($whatIf) { Add-Res $area $name 'Would create' '' $obj; return $true }
        & $create | Out-Null; Add-Res $area $name 'Created' '' $obj; $true
    } catch { Add-Res $area $name 'Failed' $_.Exception.Message $obj; $false }
}
function Present([scriptblock]$get) { try { [bool](& $get) } catch { $false } }
if ($o.audit) {
    try { $c = Get-AdminAuditLogConfig; if ([bool]$c.UnifiedAuditLogIngestionEnabled) { Add-Res 'Audit log' 'Unified audit log' 'Exists' 'already on' }
          elseif ($whatIf) { Add-Res 'Audit log' 'Unified audit log' 'Would change' 'turn unified audit logging on' }
          else { Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true; Add-Res 'Audit log' 'Unified audit log' 'Changed' 'turned on (can take up to 60 minutes to start)' } }
    catch { $am = $_.Exception.Message
        # prerequisite of the ALSO Purview toolkit: a new ("dehydrated") tenant must be customised once before the audit log can be switched on
        if ($am -match 'Enable-OrganizationCustomization') { Add-Res 'Audit log' 'Unified audit log' 'Failed' 'This tenant must be prepared once first: run Enable-OrganizationCustomization in Exchange Online PowerShell, wait about an hour, then deploy again (or turn the audit log on in the Purview portal under Audit).' }
        else { Add-Res 'Audit log' 'Unified audit log' 'Failed' ($am + ' - turn it on in the Purview portal under Audit.') } }
}
if ($o.labels) {
    $labels = @(
        @{ n = 'BP-ALSO-Public'; d = 'Public'; t = 'Information that may be shared freely.'; mark = '' },
        @{ n = 'BP-ALSO-General'; d = 'General'; t = 'Everyday business information, not meant for the public.'; mark = '' },
        @{ n = 'BP-ALSO-Confidential'; d = 'Confidential'; t = 'Sensitive business information. Share only with those who need it.'; mark = 'Confidential' },
        @{ n = 'BP-ALSO-Highly-Confidential'; d = 'Highly Confidential'; t = 'Business-critical or regulated information. Strictly limited sharing.'; mark = 'Highly Confidential' })
    $made = @()
    foreach ($l in $labels) {
        $ln = $l
        # the customer already has a label with this name (often Microsoft's default labels): not created a second time and not put into the ALSO policy
        if (-not (Has 'Get-Label' $ln.n) -and $dispOf.ContainsKey($ln.d.ToLowerInvariant())) { Add-Res 'Sensitivity label' $ln.d 'Exists' ('the customer already has a label named ''' + $ln.d + ''' - not created again'); continue }
        $ok = Step 'Sensitivity label' $ln.d { Has 'Get-Label' $ln.n } {
            $p = @{ Name = $ln.n; DisplayName = $ln.d; Tooltip = $ln.t; Comment = $tag; ContentType = 'File, Email' }
            if ($ln.mark) { $p.ApplyContentMarkingFooterEnabled = $true; $p.ApplyContentMarkingFooterText = $ln.mark; $p.ApplyContentMarkingFooterFontSize = 10; $p.ApplyContentMarkingFooterAlignment = 'Center' }
            New-Label @p } $ln.n
        if ($ok -or (Has 'Get-Label' $ln.n)) { $made += $ln.n }   # a label that could not be created is never put into the label policy
    }
    # prerequisite of the ALSO Purview toolkit: labels only work on Office files in SharePoint and OneDrive once this is on. It is a SharePoint setting
    # (Set-SPOTenant -EnableAIPIntegration) that the Security & Compliance admin API cannot read or change, so it is shown as a manual step
    Add-Res 'Prerequisite' 'Sensitivity labels in SharePoint and OneDrive' 'Manual' 'Check once per customer: Purview portal > Information Protection > Sensitivity labels - if a banner offers "Turn on now", press it (or SharePoint Online PowerShell: Set-SPOTenant -EnableAIPIntegration $true).'
    $defId = ''; if (-not $whatIf) { try { $defId = [string](Get-Label -Identity 'BP-ALSO-General' -ErrorAction Stop).Guid } catch { } }
    if (-not $made.Count -and -not (Has 'Get-LabelPolicy' 'BP-ALSO-Label-Policy')) { Add-Res 'Label policy' 'ALSO label policy' 'Skipped' 'the customer already has its own labels with these names - no ALSO label policy is needed' }
    else { [void](Step 'Label policy' 'ALSO label policy' { Has 'Get-LabelPolicy' 'BP-ALSO-Label-Policy' } {
        $settings = @{ mandatory = 'false'; requiredowngradejustification = 'true' }; if ($defId) { $settings.defaultlabelid = $defId }
        New-LabelPolicy -Name 'BP-ALSO-Label-Policy' -Labels $made -ExchangeLocation All -Comment $tag -Settings $settings } 'BP-ALSO-Label-Policy') }
}
if ($o.dlp) {
    $ruleName = 'BP-ALSO-DLP-Rule-Financial-and-ID'; $ruleThere = Has 'Get-DlpComplianceRule' $ruleName
    $known = @(); if (-not $ruleThere) { try { $known = @(Get-DlpSensitiveInformationType | ForEach-Object { [string]$_.Name }) } catch { } }   # the long list is only read when the rule still has to be made
    $want = 'Credit Card Number', 'International Banking Account Number (IBAN)', 'EU Debit Card Number', 'Norway National Identity (ID) Number', 'Sweden National ID', 'Denmark Personal Identification Number'
    $sits = @($want | Where-Object { -not $known.Count -or $_ -in $known } | ForEach-Object { @{ Name = $_; minCount = '1' } })
    $pol = 'BP-ALSO-DLP-Sensitive-Information'
    $created = Step 'DLP policy' $pol { Has 'Get-DlpCompliancePolicy' $pol } {
        $p = @{ Name = $pol; Comment = $tag; Mode = 'TestWithNotifications'; ExchangeLocation = 'All'; SharePointLocation = 'All'; OneDriveLocation = 'All' }
        if (-not $o.bp) { $p.TeamsLocation = 'All' }
        New-DlpCompliancePolicy @p } $pol
    if ($ruleThere) { Add-Res 'DLP rule' 'Financial and national ID data' 'Exists' 'already there - not changed' }
    elseif ($sits.Count -and ($created -or $whatIf -or (Has 'Get-DlpCompliancePolicy' $pol))) {
        [void](Step 'DLP rule' 'Financial and national ID data' { $false } {
            New-DlpComplianceRule -Name 'BP-ALSO-DLP-Rule-Financial-and-ID' -Policy $pol -ContentContainsSensitiveInformation $sits -NotifyUser 'Owner' -Comment $tag } 'BP-ALSO-DLP-Rule-Financial-and-ID')
    } elseif (-not $sits.Count) { Add-Res 'DLP rule' 'Financial and national ID data' 'Skipped' 'none of the sensitive information types were found in this tenant' }
}
if ($o.retention) {
    # policy and rule are separate steps: a policy whose rule failed is reported as such, and the next run adds the missing rule
    $rpCreated = Step 'Retention policy' 'Mail 7 years' { Has 'Get-RetentionCompliancePolicy' 'BP-ALSO-Retention-Mail-7y' } {
        New-RetentionCompliancePolicy -Name 'BP-ALSO-Retention-Mail-7y' -ExchangeLocation All -Enabled $true -Comment $tag } 'BP-ALSO-Retention-Mail-7y'
    if ($rpCreated -or $whatIf -or (Has 'Get-RetentionCompliancePolicy' 'BP-ALSO-Retention-Mail-7y')) {
        [void](Step 'Retention rule' 'Mail 7 years - keep' { Has 'Get-RetentionComplianceRule' 'BP-ALSO-Retention-Mail-7y-Rule' } {
            New-RetentionComplianceRule -Name 'BP-ALSO-Retention-Mail-7y-Rule' -Policy 'BP-ALSO-Retention-Mail-7y' -RetentionDuration 2555 -RetentionComplianceAction Keep -ExpirationDateOption CreationAgeInDays } 'BP-ALSO-Retention-Mail-7y-Rule')
    }
}
# report
$enc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
$rows = ($res | ForEach-Object { '<tr><td>' + (& $enc $_.Area) + '</td><td>' + (& $enc $_.Name) + '</td><td>' + (& $enc $_.Outcome) + '</td><td>' + (& $enc $_.Detail) + '</td></tr>' }) -join "`n"
$html = '<!doctype html><meta charset="utf-8"><title>Purview ' + $(if ($whatIf) { 'preview' } else { 'deployment' }) + '</title><style>body{font:14px Segoe UI,Arial;margin:24px}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:6px 10px;text-align:left}th{background:#f3f2f1}</style><h2>Purview ' + $(if ($whatIf) { 'preview (nothing was changed)' } else { 'deployment' }) + ' - __TENANT__</h2><table><tr><th>Area</th><th>Name</th><th>Outcome</th><th>Detail</th></tr>' + $rows + '</table>'
Set-Content -LiteralPath '__REPORT__' -Value $html -Encoding UTF8
Write-Host ('Done in {3} s: {0} created / changed, {1} already there, {2} failed.' -f @($res | Where-Object { $_.Outcome -in 'Created', 'Changed', 'Would create', 'Would change' }).Count, @($res | Where-Object Outcome -eq 'Exists').Count, @($res | Where-Object Outcome -eq 'Failed').Count, [int]((Get-Date) - $runStart).TotalSeconds) -ForegroundColor Green
'@
    $body = $body.Replace('__WHATIF__', $(if ($WhatIf) { '$true' } else { '$false' })).Replace('__OPTS__', $opt).Replace('__TAG__', $script:AsoPurviewTag).Replace('__REPORT__', (ConvertTo-AsoPsQuotedContent $report)).Replace('__TENANT__', (ConvertTo-AsoPsQuotedContent ([string]$Tenant.DisplayName -replace '[<>&"'']', '')))   # display names come from the customer tenant: never let one end the string
    $body = (($body -split "`r?`n") -join "`n")
    # the lists the run checks first (what already exists) are read at the same time; each is read before anything of its kind is created
    $pre = @(); if (-not $Options['skipLabels']) { $pre += 'Get-Label', 'Get-LabelPolicy' }; if (-not $Options['skipDlp']) { $pre += 'Get-DlpComplianceRule', 'Get-DlpCompliancePolicy', 'Get-DlpSensitiveInformationType' }; if ($Options['applyRetention']) { $pre += 'Get-RetentionCompliancePolicy', 'Get-RetentionComplianceRule' }
    [pscustomobject]@{ Title = "ALSecuro - Purview $(if ($WhatIf) { 'preview' } else { 'deployment' }) - $($Tenant.DisplayName)"; Body = $body; Report = $report; Log = (Get-AsoPurviewLogFile 'run' $Tenant.TenantId); Kind = 'deploy'; Tenant = $Tenant; Prefetch = $pre }
}

# the areas the Purview list can read: key -> cmdlet, label, part of the 'what ALSO deployed' read (Managed)
$script:AsoPurviewListAreas = [ordered]@{
    dlp            = @{ Cmdlet = 'Get-DlpCompliancePolicy'; Label = 'DLP policies'; Managed = $true }
    autolabel      = @{ Cmdlet = 'Get-AutoSensitivityLabelPolicy'; Label = 'Auto-labeling policies'; Managed = $true }
    labelpolicy    = @{ Cmdlet = 'Get-LabelPolicy'; Label = 'Label policies'; Managed = $true }
    label          = @{ Cmdlet = 'Get-Label'; Label = 'Sensitivity labels'; Managed = $true }
    retention      = @{ Cmdlet = 'Get-RetentionCompliancePolicy'; Label = 'Retention policies'; Managed = $true }
    retentionlabel = @{ Cmdlet = 'Get-ComplianceTag'; Label = 'Retention labels'; Managed = $false }
    insiderrisk    = @{ Cmdlet = 'Get-InsiderRiskPolicy'; Label = 'Insider Risk policies'; Managed = $false }
    commcompliance = @{ Cmdlet = 'Get-SupervisoryReviewPolicyV2'; Label = 'Communication compliance policies'; Managed = $false }
}
function New-AsoPurviewListCommand {
    # Lists Purview objects of a tenant into a JSON file. -All = everything that exists (Delete window); otherwise only what the ALSO toolkit created (tag / BP-ALSO names).
    # -Areas: only these areas are read (keys of $script:AsoPurviewListAreas); default = every area of the mode
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$OutFile, [switch]$All, [string[]]$Areas)
    $root = Get-AsoPurviewRoot; if (-not $root) { throw 'The Purview templates have not been downloaded yet.' }
    $upn = Get-AsoPurviewAdmin $Tenant; $pre = Get-AsoPurviewPrelude
    $modeKeys = @($script:AsoPurviewListAreas.Keys | Where-Object { $All -or $script:AsoPurviewListAreas[$_].Managed })
    $use = if ($Areas) { @($modeKeys | Where-Object { $Areas -contains $_ }) } else { $modeKeys }
    if (-not $use.Count) { throw 'Choose at least one Purview area to read.' }
    $body = @'
$ErrorActionPreference = 'Stop'
$all = __ALL__
# __CONNECT__
$tag = '__TAG__'
function Test-Managed($o) { ([string]$o.Comment + ' ' + [string]$o.Description).Contains($tag) -or ([string]$o.Name -match '^(BP|E5-PS)-ALSO') }
function Test-MsDefault($o) { -not (Test-Managed $o) -and (([string]$o.Name -match '^(Default (DLP )?policy\b|Default policy for|Default (label|retention) policy|DSPM for AI|Microsoft )') -or [bool]$o.IsDefault -or [string]$o.CreatedBy -match '^(Microsoft|NT AUTHORITY|System)') }
function Get-When($o) { foreach ($p in 'WhenChangedUTC', 'WhenChanged', 'LastModifiedTime', 'ModificationTimeUtc', 'WhenCreatedUTC') { $v = $o.$p; if ($v) { try { return ([datetime]$v).ToUniversalTime().ToString('o') } catch { return [string]$v } } }; '' }
$areaErrors = New-Object System.Collections.Generic.List[string]
function Cut([string]$t, [int]$n = 140) { if ($t.Length -gt $n) { $t.Substring(0, $n) } else { $t } }
$items = New-Object System.Collections.Generic.List[object]
function Add-Item($kind, $o, [string]$state = '', [string]$info = '', [bool]$ro = $false, [string]$name = '') {
    $n = if ($name) { $name } else { [string]$o.Name }
    $items.Add([pscustomobject]@{ kind = $kind; name = $n; identity = $(if ([string]$o.Guid -match '^[0-9a-fA-F\-]{36}$') { [string]$o.Guid } elseif ($o.Identity -is [string]) { [string]$o.Identity } elseif ($o.Name) { [string]$o.Name } else { [string]$o.Identity }); guid = [string]$o.Guid; info = (Cut ($info + ' ' + [string]$o.Comment + [string]$o.Description).Trim()); managed = [bool](Test-Managed $o); msdefault = [bool](Test-MsDefault $o); changed = (Get-When $o); parent = [string]$o.ParentId; oname = [string]$o.Name; state = $state; readonly = $ro })
}
$st = @{ no = 0 }; $areaTotal = __TOTAL__; $started = Get-Date
function Save-Out { ConvertTo-Json -InputObject $items.ToArray() -Depth 4 | Set-Content -LiteralPath '__OUT__' -Encoding UTF8 }
function Read-Area([string]$label, [scriptblock]$sb) {
    $st.no++; $t0 = Get-Date
    Set-Content -LiteralPath '__OUT__.progress' -Value ("Reading {0} ({1}/{2}) - {3} s so far" -f $label, $st.no, $areaTotal, [int]((Get-Date) - $started).TotalSeconds) -Encoding UTF8
    Write-Host ("Reading {0}..." -f $label)
    try { & $sb } catch { $m = ("Could not read {0}: {1}" -f $label, $_.Exception.Message); $areaErrors.Add($m); Write-Host $m -ForegroundColor Yellow; ConvertTo-Json -InputObject $areaErrors.ToArray() | Set-Content -LiteralPath '__OUT__.errors' -Encoding UTF8 }
    Write-Host ("  {0}: {1} s, {2} object(s) so far" -f $label, [int]((Get-Date) - $t0).TotalSeconds, $items.Count); Save-Out
}
#A:dlp Read-Area 'DLP policies' { foreach ($o in @(Get-DlpCompliancePolicy)) { if ($all -or (Test-Managed $o)) { $kind = if ([string]$o.Name -match 'DSPM for AI|Copilot') { 'DSPM for AI policy' } else { 'DLP policy' }; Add-Item $kind $o ([string]$o.Mode) } } }
#A:autolabel Read-Area 'auto-labeling policies' { foreach ($o in @(Get-AutoSensitivityLabelPolicy)) { if ($all -or (Test-Managed $o)) { Add-Item 'Auto-labeling policy' $o ([string]$o.Mode) ([string]$o.ApplySensitivityLabel) } } }
#A:labelpolicy Read-Area 'label policies' { foreach ($o in @(Get-LabelPolicy)) { if ($all -or (Test-Managed $o)) { Add-Item 'Label policy' $o ([string]$(if ($o.Enabled -eq $false) { 'Disabled' } else { 'Published' })) } } }
#A:label Read-Area 'sensitivity labels' { foreach ($o in @(Get-Label)) { if ($all -or (Test-Managed $o)) { Add-Item 'Sensitivity label' $o ([string]$(if ($o.Disabled) { 'Disabled' } else { 'Active' })) $(if ($o.DisplayName -and [string]$o.DisplayName -ne [string]$o.Name) { 'Internal name: ' + [string]$o.Name } else { '' }) $false ([string]$(if ($o.DisplayName) { $o.DisplayName } else { $o.Name })) } } }   # labels made in the portal have a GUID as Name: show the name people know
#A:retention Read-Area 'retention policies' { foreach ($o in @(Get-RetentionCompliancePolicy)) { if ($all -or (Test-Managed $o)) { $lock = [bool]$o.RestrictiveRetention; Add-Item 'Retention policy' $o ([string]$(if ($lock) { 'Preservation Lock' } elseif ($o.Enabled -eq $false) { 'Disabled' } else { 'Enabled' })) $(if ($lock) { 'Preservation Lock - Microsoft does not allow this policy to be deleted' } else { '' }) $lock } } }
if ($all) {
#A:retentionlabel Read-Area 'retention labels' { foreach ($o in @(Get-ComplianceTag)) { Add-Item 'Retention label' $o ([string]$o.RetentionAction) } }
#A:insiderrisk Read-Area 'Insider Risk policies' { foreach ($o in @(Get-InsiderRiskPolicy)) { Add-Item 'Insider Risk policy' $o ([string]$(if ($o.Enabled -eq $false) { 'Disabled' } else { 'Enabled' })) ([string]$o.InsiderRiskScenario) } }
#A:commcompliance Read-Area 'communication compliance policies' { foreach ($o in @(Get-SupervisoryReviewPolicyV2)) { Add-Item 'Communication compliance policy' $o ([string]$(if ($o.Enabled -eq $false) { 'Disabled' } else { 'Enabled' })) } }
#A:dlp $ai = @($items | Where-Object { $_.kind -eq 'DSPM for AI policy' }).Count
#A:dlp $items.Add([pscustomobject]@{ kind = 'DSPM for AI status'; name = 'DSPM for AI / Copilot DLP policies'; identity = ''; guid = ''; info = ($ai.ToString() + ' policy/policies found'); managed = $false; state = $(if ($ai) { 'Present' } else { 'None' }); readonly = $true })
}
Save-Out
Remove-Item -LiteralPath '__OUT__.progress' -Force -ErrorAction SilentlyContinue
Write-Host ("Found {0} object(s). ALSecuro reads this list now." -f $items.Count) -ForegroundColor Green
'@
    # keep only the ticked areas' lines (#A:<key> marks the line of each area)
    $body = (@(($body -split "`r?`n") | ForEach-Object { if ($_ -match '^#A:(\w+) (.*)$') { if ($use -contains $Matches[1]) { $Matches[2] } } else { $_ } }) -join "`n")
    $body = $body.Replace('__ALL__', $(if ($All) { '$true' } else { '$false' })).Replace('__TOTAL__', [string]$use.Count).Replace('__TAG__', $script:AsoPurviewTag).Replace('__OUT__', (ConvertTo-AsoPsQuotedContent $OutFile))
    $body = (($body -split "`r?`n") -join "`n")
    $conn = Get-AsoPurviewSessionConnect $Tenant $upn
    [pscustomobject]@{ Title = "ALSecuro - Purview: read $(if ($All) { 'everything that exists' } else { 'what ALSO deployed' }) - $($Tenant.DisplayName)"; Body = $body.Replace('# __CONNECT__', ''); Command = (@($pre.Lines) + $body.Replace('# __CONNECT__', $conn)) -join "`n"; WorkingDirectory = $root; Log = (Get-AsoPurviewLogFile 'list' $Tenant.TenantId); Kind = 'list'; Tenant = $Tenant; Areas = $use; Prefetch = @($use | ForEach-Object { $script:AsoPurviewListAreas[$_].Cmdlet }) }
}

function New-AsoPurviewRemoveCommand {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$InFile, [Parameter(Mandatory)][string]$ResultFile, [Parameter(Mandatory)][string]$BackupFile, [bool]$WhatIf = $true)
    $root = Get-AsoPurviewRoot; if (-not $root) { throw 'The Purview templates have not been downloaded yet.' }
    $upn = Get-AsoPurviewAdmin $Tenant; $pre = Get-AsoPurviewPrelude
    $body = @'
$ErrorActionPreference = 'Stop'
$whatIf = __WHATIF__
# __CONNECT__
$todo = @(Get-Content -LiteralPath '__IN__' -Raw | ConvertFrom-Json)
$pubHold = @{ v = $null }
function Get-PubLabels { if ($null -eq $pubHold.v) { $m = @{}; foreach ($lp in @(Get-LabelPolicy -ErrorAction SilentlyContinue)) { foreach ($l in @($lp.Labels)) { $k = ([string]$l).ToLowerInvariant(); if (-not $m.ContainsKey($k)) { $m[$k] = @() }; $m[$k] += [string]$lp.Name } }; $pubHold.v = $m }; $pubHold.v }
function Wait-Gone([string]$cmd, [string[]]$ids) {
    # policy removal is asynchronous (PendingDeletion): wait up to 4 minutes so the labels of that policy can be removed in the same run
    $until = (Get-Date).AddMinutes(4)
    foreach ($i in $ids) { while ((Get-Date) -lt $until) { $o = $null; try { $o = & $cmd -Identity $i -ErrorAction Stop } catch { $o = $null }; if (-not $o) { break }; Start-Sleep -Seconds 10 } }
    (Get-Date) -lt $until
}
$selPol = @($todo | Where-Object { $_.kind -eq 'Label policy' } | ForEach-Object { [string]$_.name })
$removedLp = @(); $removedRp = @(); $waitedLp = $false; $waitedRp = $false
$order = @{ 'DLP policy' = 1; 'DSPM for AI policy' = 1; 'Auto-labeling policy' = 2; 'Label policy' = 3; 'Sensitivity label' = 4; 'Retention policy' = 5; 'Retention label' = 6; 'Insider Risk policy' = 7; 'Communication compliance policy' = 8 }
$results = New-Object System.Collections.Generic.List[object]; $backup = New-Object System.Collections.Generic.List[object]
# the JSON copy is written BEFORE every removal (not only at the end): a run that stops part-way still has the copy of everything it removed
function Save-Backup { if ($backup.Count) { ConvertTo-Json -InputObject $backup.ToArray() -Depth 6 | Set-Content -LiteralPath '__BACKUP__' -Encoding UTF8 } }
$sorted = @($todo | Sort-Object { $order[$_.kind] }, { if ($_.parent) { 0 } else { 1 } }); $stepNo = 0; $runStart = Get-Date
function Show-Step([string]$text) {
    # every item is announced BEFORE Microsoft is asked: the Delete window and the activity log show what is being worked on, even when one call takes minutes
    try { Set-Content -LiteralPath '__RES__.progress' -Value ("{0} - {1} s so far" -f $text, [int]((Get-Date) - $runStart).TotalSeconds) -Encoding UTF8 } catch { }
    Write-Host $text
    if (Get-Command Write-AsoLog -ErrorAction SilentlyContinue) { Write-AsoLog ('Purview __TENANT__: ' + $text) 'INFO' }
}
foreach ($t in $sorted) {
    $r = [ordered]@{ Type = $t.kind; Name = $t.name; Outcome = ''; Detail = '' }; $itemStart = Get-Date
    $stepNo++; Show-Step ("{0} {1}: {2} ({3} of {4})" -f $(if ($whatIf) { 'Checking' } else { 'Removing' }), $t.kind, $t.name, $stepNo, $sorted.Count)
    try {
        if ($t.kind -eq 'Sensitivity label') {
            $pub = Get-PubLabels; $in = @(); foreach ($k in @(([string]$t.name), ([string]$t.oname), ([string]$t.identity), ([string]$t.guid)) | Where-Object { $_ }) { $in += @($pub[$k.ToLowerInvariant()]) }
            $other = @($in | Where-Object { $_ -and $_ -notin $selPol } | Select-Object -Unique)
            if ($other.Count) { $r.Outcome = 'Skipped'; $r.Detail = 'Still published in label policy: ' + ($other -join ', ') + '. Remove it from that policy (or select the policy too), then run again.'; Write-Host ("{0,-9} {1}: {2}" -f $r.Outcome, $t.kind, $t.name); $results.Add([pscustomobject]$r); continue }
            if (-not $whatIf -and $removedLp.Count -and -not $waitedLp) { $waitedLp = $true; if (-not (Wait-Gone 'Get-LabelPolicy' $removedLp)) { Write-Host 'Label policy deletion is still pending at Microsoft.' } }
        }
        if ($t.kind -eq 'Retention label' -and -not $whatIf -and $removedRp.Count -and -not $waitedRp) { $waitedRp = $true; [void](Wait-Gone 'Get-RetentionCompliancePolicy' $removedRp) }
        if ($whatIf) { $r.Outcome = 'WhatIf'; $r.Detail = 'Would remove' }
        else {
            switch ($t.kind) {
                'DSPM for AI policy' { $backup.Add((Get-DlpCompliancePolicy -Identity $t.identity | Select-Object *)); Get-DlpComplianceRule -Policy $t.identity -ErrorAction SilentlyContinue | ForEach-Object { $backup.Add($_) }; Save-Backup; Remove-DlpCompliancePolicy -Identity $t.identity -Confirm:$false }
                'Auto-labeling policy' { $backup.Add((Get-AutoSensitivityLabelPolicy -Identity $t.identity | Select-Object *)); Get-AutoSensitivityLabelRule -Policy $t.identity -ErrorAction SilentlyContinue | ForEach-Object { $backup.Add($_); Save-Backup; Remove-AutoSensitivityLabelRule -Identity $_.Identity -Confirm:$false -ErrorAction SilentlyContinue }; Save-Backup; Remove-AutoSensitivityLabelPolicy -Identity $t.identity -Confirm:$false }
                'Retention label' { $backup.Add((Get-ComplianceTag -Identity $t.identity | Select-Object *)); Save-Backup; Remove-ComplianceTag -Identity $t.identity -Confirm:$false }
                'Insider Risk policy' { $backup.Add((Get-InsiderRiskPolicy -Identity $t.identity | Select-Object *)); Save-Backup; Remove-InsiderRiskPolicy -Identity $t.identity -Confirm:$false }
                'Communication compliance policy' { $backup.Add((Get-SupervisoryReviewPolicyV2 -Identity $t.identity | Select-Object *)); Get-SupervisoryReviewRule -Policy $t.identity -ErrorAction SilentlyContinue | ForEach-Object { $backup.Add($_); Save-Backup; Remove-SupervisoryReviewRule -Identity $_.Identity -Confirm:$false -ErrorAction SilentlyContinue }; Save-Backup; Remove-SupervisoryReviewPolicyV2 -Identity $t.identity -Confirm:$false }
                'DLP policy' { $backup.Add((Get-DlpCompliancePolicy -Identity $t.identity | Select-Object *)); Get-DlpComplianceRule -Policy $t.identity -ErrorAction SilentlyContinue | ForEach-Object { $backup.Add($_) }; Save-Backup; Remove-DlpCompliancePolicy -Identity $t.identity -Confirm:$false }
                'Label policy' { $backup.Add((Get-LabelPolicy -Identity $t.identity | Select-Object *)); Save-Backup; Remove-LabelPolicy -Identity $t.identity -Confirm:$false; $removedLp += [string]$t.identity }
                'Sensitivity label' { $backup.Add((Get-Label -Identity $t.identity | Select-Object *)); Save-Backup; Remove-Label -Identity $t.identity -Confirm:$false }
                'Retention policy' {
                    $rpo = Get-RetentionCompliancePolicy -Identity $t.identity; $backup.Add(($rpo | Select-Object *))
                    # Microsoft accepts -ForceDeletion only for a policy that is already in PendingDeletion; a normal policy is removed without it
                    $fp = @{ Identity = $t.identity; Confirm = $false }; if (@($rpo.Mode, $rpo.DistributionStatus) | Where-Object { [string]$_ -match 'PendingDeletion' }) { $fp['ForceDeletion'] = $true }
                    Save-Backup; Remove-RetentionCompliancePolicy @fp
                    $removedRp += [string]$t.identity }
            }
            $r.Outcome = 'Deleted'; $r.Detail = 'Removed (a JSON copy is saved to __BACKUP__)'
        }
    } catch {
        $r.Outcome = 'Failed'; $r.Detail = $_.Exception.Message
        # the request timed out but Microsoft shows the object as being deleted: not a failure, and never sent again
        if ($r.Detail -match '^PendingDeletion') { $r.Outcome = 'Deleting'; $r.Detail = 'Microsoft accepted the deletion and is still processing it (the request itself timed out). It disappears from Purview by itself - check again in a few minutes; do not delete it again.' }
        elseif ($t.kind -in 'Sensitivity label', 'Retention label' -and $r.Detail -match 'publish|in use|pending|policy') { $r.Detail += ' - the policy that published it may still be being deleted at Microsoft; run Delete again in a few minutes.' } }
    $secs = [int]((Get-Date) - $itemStart).TotalSeconds
    Write-Host ("{0,-9} {1}: {2} ({3} s)" -f $r.Outcome, $t.kind, $t.name, $secs)
    if (-not $whatIf -and $secs -ge 30) { $r.Detail += " ($secs s at Microsoft)" }
    $results.Add([pscustomobject]$r)
}
if ($backup.Count) { ConvertTo-Json -InputObject $backup.ToArray() -Depth 6 | Set-Content -LiteralPath '__BACKUP__' -Encoding UTF8 }
ConvertTo-Json -InputObject $results.ToArray() -Depth 4 | Set-Content -LiteralPath '__RES__' -Encoding UTF8
Remove-Item -LiteralPath '__RES__.progress' -Force -ErrorAction SilentlyContinue
Write-Host 'Done - ALSecuro reads the result now. Note: labels that are still published or in use cannot be removed until their policy is gone.' -ForegroundColor Green
'@
    $conn = Get-AsoPurviewSessionConnect $Tenant $upn
    $body = $body.Replace('__WHATIF__', $(if ($WhatIf) { '$true' } else { '$false' })).Replace('__IN__', (ConvertTo-AsoPsQuotedContent $InFile)).Replace('__RES__', (ConvertTo-AsoPsQuotedContent $ResultFile)).Replace('__BACKUP__', (ConvertTo-AsoPsQuotedContent $BackupFile)).Replace('__TENANT__', (ConvertTo-AsoPsQuotedContent ([string]$Tenant.DisplayName -replace '[<>&"'']', '')))
    [pscustomobject]@{ Title = "ALSecuro - Purview $(if ($WhatIf) { 'removal preview' } else { 'removal' }) - $($Tenant.DisplayName)"; Body = $body.Replace('# __CONNECT__', ''); Command = (@($pre.Lines) + $body.Replace('# __CONNECT__', $conn)) -join "`n"; WorkingDirectory = $root; Log = (Get-AsoPurviewLogFile 'remove' $Tenant.TenantId); Kind = 'remove'; Tenant = $Tenant }
}

function Read-AsoPurviewJson([string]$Path, [datetime]$NotBefore) {
    if (-not (Test-Path $Path)) { return $null }
    if ((Get-Item $Path).LastWriteTime -lt $NotBefore) { return $null }
    try { @((Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)) } catch { $null }
}
