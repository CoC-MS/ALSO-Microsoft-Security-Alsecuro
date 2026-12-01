# Microsoft Purview: deployment and removal through the ALSO Purview toolkit (repo CoC-MS/ALSO-Microsoft-Security-Purview, synced by the policy-source sync as source 'purview').
# The toolkit signs in itself to Exchange Online / Security & Compliance / SharePoint Online, so every run happens in a console window (like the deep scan):
#   deploy  -> Deploy-PurviewBestPractice.ps1 (-WhatIf for a preview)
#   list    -> lists what the toolkit created (managed tag or BP-ALSO / E5-PS-ALSO names) into a JSON file ALSecuro imports
#   remove  -> removes the ticked objects after saving a JSON copy
$script:AsoPurviewTag = '[Managed by SMBTool Purview Toolkit]'

function Get-AsoPurviewRoot {
    $src = Get-AsoPolicySources | Where-Object { $_.id -eq 'purview' } | Select-Object -First 1; if (-not $src) { return $null }
    $c = Get-AsoSourceContent $src; if (-not $c) { return $null }
    $r = Join-Path $c 'Purview'; if (Test-Path (Join-Path $r 'Deploy-PurviewBestPractice.ps1')) { $r } else { $null }
}
function Get-AsoPurviewDir { $d = Join-Path (Get-AsoDataDir) 'purview'; if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }; $d }

function Get-AsoPurviewPrelude {
    # Reuse the modules that ship with the deep-scan bundle (Exchange Online, SharePoint Online ...) so nothing has to be downloaded.
    $app = Join-Path (Get-AsoZtRoot) 'appdata'; $mods = Join-Path $app 'ZeroTrustAssessment/Modules'
    if (Test-Path $mods) { return @{ Bundled = $true; Lines = @("`$env:APPDATA = $(ConvertTo-AsoPsLiteral $app)", "`$env:PSModulePath = (Join-Path `$env:APPDATA 'ZeroTrustAssessment\Modules') + [IO.Path]::PathSeparator + `$env:PSModulePath") } }
    @{ Bundled = $false; Lines = @() }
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

function New-AsoPurviewDeployCommand {
    param([Parameter(Mandatory)]$Tenant, [hashtable]$Options = @{}, [bool]$WhatIf = $true)
    $root = Get-AsoPurviewRoot; if (-not $root) { throw 'The Purview templates have not been downloaded yet. Open Settings > Policy sources and run "Check for updates now".' }
    $upn = Get-AsoPurviewAdmin $Tenant; $pre = Get-AsoPurviewPrelude
    $report = Join-Path (Join-Path (Get-AsoSubDir 'reports') "tenants/$($Tenant.TenantId)") ("purview-$($(if ($WhatIf) { 'preview' } else { 'deploy' }))-$((Get-Date).ToString('yyyyMMdd-HHmm')).html")
    $null = New-Item -ItemType Directory -Path (Split-Path $report) -Force
    $args = @((Get-AsoPurviewConnectArgs $Tenant $upn), "-ReportPath $(ConvertTo-AsoPsLiteral $report)")
    foreach ($pair in @(@('skipTenantSettings', 'SkipTenantSettings'), @('skipLabels', 'SkipLabels'), @('skipDlp', 'SkipDLP'), @('applyRetention', 'ApplyRetention'), @('skipAi', 'SkipAIControls'), @('adoptExisting', 'AdoptExisting'), @('bpOnly', 'BPOnly'))) { if ($Options[$pair[0]]) { $args += "-$($pair[1])" } }
    if (-not $pre.Bundled) { $args += '-AutoInstallModules' }
    if ($WhatIf) { $args += '-WhatIf' }
    $line = "& $(ConvertTo-AsoPsLiteral (Join-Path $root 'Deploy-PurviewBestPractice.ps1')) $($args -join ' ')"
    [pscustomobject]@{ Title = "ALSecuro - Purview $(if ($WhatIf) { 'preview (-WhatIf)' } else { 'deployment' }) - $($Tenant.DisplayName)"; Command = (@($pre.Lines) + "Set-Location $(ConvertTo-AsoPsLiteral $root)" + $line) -join '; '; Report = $report; WorkingDirectory = $root }
}

function New-AsoPurviewListCommand {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$OutFile)
    $root = Get-AsoPurviewRoot; if (-not $root) { throw 'The Purview templates have not been downloaded yet.' }
    $upn = Get-AsoPurviewAdmin $Tenant; $pre = Get-AsoPurviewPrelude
    $body = @'
$ErrorActionPreference = 'Stop'
& __CONNECT__ __CONNARGS__ | Out-Null
$tag = '__TAG__'
function Test-Managed($o) { ([string]$o.Comment + ' ' + [string]$o.Description) -like "*$tag*" -or ([string]$o.Name -match '^(BP|E5-PS)-ALSO') }
$items = New-Object System.Collections.Generic.List[object]
function Add-Item($kind, $o) { $items.Add([pscustomobject]@{ kind = $kind; name = [string]$o.Name; identity = [string]$o.Identity; guid = [string]$o.Guid; info = ([string]$o.Comment).Substring(0, [math]::Min(120, ([string]$o.Comment).Length)) }) }
foreach ($o in @(Get-DlpCompliancePolicy)) { if (Test-Managed $o) { Add-Item 'DLP policy' $o } }
foreach ($o in @(Get-LabelPolicy)) { if (Test-Managed $o) { Add-Item 'Label policy' $o } }
foreach ($o in @(Get-Label)) { if (Test-Managed $o) { Add-Item 'Sensitivity label' $o } }
foreach ($o in @(Get-RetentionCompliancePolicy)) { if (Test-Managed $o) { Add-Item 'Retention policy' $o } }
ConvertTo-Json -InputObject @($items) -Depth 4 | Set-Content -LiteralPath '__OUT__' -Encoding UTF8
Write-Host ("Found {0} object(s). ALSecuro reads this list now - you can close this window." -f $items.Count) -ForegroundColor Green
'@
    $body = $body.Replace('__CONNECT__', (ConvertTo-AsoPsLiteral (Join-Path $root 'Modules/Connect-PurviewServices.ps1'))).Replace('__CONNARGS__', (Get-AsoPurviewConnectArgs $Tenant $upn)).Replace('__TAG__', $script:AsoPurviewTag).Replace('__OUT__', ($OutFile -replace "'", "''"))
    [pscustomobject]@{ Title = "ALSecuro - Purview: list what ALSO deployed - $($Tenant.DisplayName)"; Command = (@($pre.Lines) + (($body -split "`r?`n") -join "`n")) -join "`n"; WorkingDirectory = $root }
}

function New-AsoPurviewRemoveCommand {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$InFile, [Parameter(Mandatory)][string]$ResultFile, [Parameter(Mandatory)][string]$BackupFile, [bool]$WhatIf = $true)
    $root = Get-AsoPurviewRoot; if (-not $root) { throw 'The Purview templates have not been downloaded yet.' }
    $upn = Get-AsoPurviewAdmin $Tenant; $pre = Get-AsoPurviewPrelude
    $body = @'
$ErrorActionPreference = 'Stop'
$whatIf = __WHATIF__
& __CONNECT__ __CONNARGS__ | Out-Null
$todo = @(Get-Content -LiteralPath '__IN__' -Raw | ConvertFrom-Json)
$order = @{ 'DLP policy' = 1; 'Label policy' = 2; 'Sensitivity label' = 3; 'Retention policy' = 4 }
$results = New-Object System.Collections.Generic.List[object]; $backup = New-Object System.Collections.Generic.List[object]
foreach ($t in @($todo | Sort-Object { $order[$_.kind] })) {
    $r = [ordered]@{ Type = $t.kind; Name = $t.name; Outcome = ''; Detail = '' }
    try {
        if ($whatIf) { $r.Outcome = 'WhatIf'; $r.Detail = 'Would remove' }
        else {
            switch ($t.kind) {
                'DLP policy' { $backup.Add((Get-DlpCompliancePolicy -Identity $t.identity | Select-Object *)); Get-DlpComplianceRule -Policy $t.identity -ErrorAction SilentlyContinue | ForEach-Object { $backup.Add($_) }; Remove-DlpCompliancePolicy -Identity $t.identity -Confirm:$false }
                'Label policy' { $backup.Add((Get-LabelPolicy -Identity $t.identity | Select-Object *)); Remove-LabelPolicy -Identity $t.identity -Confirm:$false }
                'Sensitivity label' { $backup.Add((Get-Label -Identity $t.identity | Select-Object *)); Remove-Label -Identity $t.identity -Confirm:$false }
                'Retention policy' { $backup.Add((Get-RetentionCompliancePolicy -Identity $t.identity | Select-Object *)); Remove-RetentionCompliancePolicy -Identity $t.identity -ForceDeletion -Confirm:$false }
            }
            $r.Outcome = 'Deleted'; $r.Detail = 'Removed (a JSON copy is saved)'
        }
    } catch { $r.Outcome = 'Failed'; $r.Detail = $_.Exception.Message }
    Write-Host ("{0,-9} {1}: {2}" -f $r.Outcome, $t.kind, $t.name)
    $results.Add([pscustomobject]$r)
}
if ($backup.Count) { ConvertTo-Json -InputObject @($backup) -Depth 6 | Set-Content -LiteralPath '__BACKUP__' -Encoding UTF8 }
ConvertTo-Json -InputObject @($results) -Depth 4 | Set-Content -LiteralPath '__RES__' -Encoding UTF8
Write-Host 'Done - ALSecuro reads the result now. Note: labels that are still published or in use cannot be removed until their policy is gone.' -ForegroundColor Green
'@
    $body = $body.Replace('__WHATIF__', $(if ($WhatIf) { '$true' } else { '$false' })).Replace('__CONNECT__', (ConvertTo-AsoPsLiteral (Join-Path $root 'Modules/Connect-PurviewServices.ps1'))).Replace('__CONNARGS__', (Get-AsoPurviewConnectArgs $Tenant $upn)).Replace('__IN__', ($InFile -replace "'", "''")).Replace('__RES__', ($ResultFile -replace "'", "''")).Replace('__BACKUP__', ($BackupFile -replace "'", "''"))
    [pscustomobject]@{ Title = "ALSecuro - Purview $(if ($WhatIf) { 'removal preview' } else { 'removal' }) - $($Tenant.DisplayName)"; Command = (@($pre.Lines) + $body) -join "`n"; WorkingDirectory = $root }
}

function Read-AsoPurviewJson([string]$Path, [datetime]$NotBefore) {
    if (-not (Test-Path $Path)) { return $null }
    if ((Get-Item $Path).LastWriteTime -lt $NotBefore) { return $null }
    try { @((Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)) } catch { $null }
}
