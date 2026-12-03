# Microsoft Purview: sensitivity labels and label policies, DLP policies (test or enforced, where), retention policies with their duration,
# the unified audit log and whether insider risk / communication compliance are in use.
# Read through the Security & Compliance admin API with the Purview sign-in; without that sign-in the report is skipped with a note.

function Get-AsoPurviewLocText($Value) {
    $v = @(@($Value) | Where-Object { $_ } | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_.DisplayName) { [string]$_.DisplayName } elseif ($_.Name) { [string]$_.Name } else { [string]$_ } })
    if (-not $v.Count) { '' } elseif ($v -contains 'All') { 'All' } elseif ($v.Count -gt 3) { "$($v.Count) selected" } else { $v -join ', ' }
}

function Invoke-AsoPurviewAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'Purview' -Title 'Microsoft Purview (labels, DLP, retention, audit)' -Tenant $Tenant
    # the areas are read AT THE SAME TIME first (one round trip each, in parallel); whatever did not come back cleanly is read the normal way below
    $script:AsoCcPrefetch = @{}
    if ($Tenant.Source -ne 'Demo' -and (Get-Command Invoke-AsoCcPrefetch -ErrorAction SilentlyContinue)) { try { [void](Invoke-AsoCcPrefetch -Tenant $Tenant -Cmdlets 'Get-Label', 'Get-LabelPolicy', 'Get-DlpCompliancePolicy', 'Get-RetentionCompliancePolicy', 'Get-RetentionComplianceRule', 'Get-InsiderRiskPolicy', 'Get-SupervisoryReviewPolicyV2') } catch { $script:AsoCcPrefetch = @{} } }
    $x = { param([string]$Cmd, [hashtable]$P = @{})
        if (-not $P.Count -and $script:AsoCcPrefetch -and $script:AsoCcPrefetch.ContainsKey($Cmd)) { $v = $script:AsoCcPrefetch[$Cmd]; $script:AsoCcPrefetch.Remove($Cmd); return , @($v | Where-Object { $_ }) }
        , @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet $Cmd -Params $P | Where-Object { $_ }) }   # always an array (an empty result must not become $null)
    $c = @{ labels = @(); lpol = @(); dlp = @(); ret = @(); retRules = @(); audit = $null; irm = $null; cc = $null }

    try { $c.labels = & $x 'Get-Label' }
    catch {
        $m = [string]$_.Exception.Message
        if ($m -match '^NotSignedIn|no Purview sign-in|partner Purview sign-in cannot reach|AADSTS') {
            $res.Status = 'Unavailable'
            $res.Notes.Add($(if ($m -match '^NotSignedIn|no Purview sign-in') { ("Purview is read with the Exchange / Purview sign-in, which is not connected for this customer yet. It connects by itself when you sign in to the customer or press Re-authenticate (GDAP customers: Partner sign-in); otherwise use `"Sign in to Purview / Exchange`" on the Customers page. The report is then read again automatically." + $(Get-AsoIppsWhyText $Tenant)) } else { "Purview could not be reached with the partner sign-in: $m (the GDAP relationship needs the Compliance Administrator or Global Reader role)." }))
            return $res
        }
        $res.Notes.Add("Section 'Sensitivity labels' could not be completed: $m"); $res.Status = 'Partial'
    }
    Add-AsoSafe $res 'Label policies' { $c.lpol = & $x 'Get-LabelPolicy' }
    Add-AsoSafe $res 'DLP policies' { $c.dlp = & $x 'Get-DlpCompliancePolicy' }
    Add-AsoSafe $res 'Retention policies' { $c.ret = & $x 'Get-RetentionCompliancePolicy'; if ($c.ret.Count) { $c.retRules = & $x 'Get-RetentionComplianceRule' } }
    Add-AsoSafe $res 'Unified audit log' { $c.audit = @(& $x 'Get-AdminAuditLogConfig')[0] }
    try { $c.irm = @(& $x 'Get-InsiderRiskPolicy') } catch { $c.irm = $null }
    try { $c.cc = @(& $x 'Get-SupervisoryReviewPolicyV2') } catch { $c.cc = $null }
    $script:AsoCcPrefetch = @{}

    $lblById = @{}; foreach ($l in $c.labels) { foreach ($k in @($l.Guid, $l.ImmutableId, $l.Name)) { if ($k) { $lblById[[string]$k] = $l } } }
    $published = @{}; foreach ($p in $c.lpol) { if ($p.Enabled -ne $false) { foreach ($n in @($p.Labels) + @($p.ScopedLabels)) { if ($n) { $published[[string]$n] = $true } } } }
    $lRows = @($c.labels | ForEach-Object {
            $l = $_; $parent = if ($l.ParentId -and $lblById.ContainsKey([string]$l.ParentId)) { [string]$lblById[[string]$l.ParentId].DisplayName } else { '' }
            $pub = $published.ContainsKey([string]$l.Name) -or $published.ContainsKey([string]$l.Guid) -or $published.ContainsKey([string]$l.ImmutableId) -or $published.ContainsKey([string]$l.DisplayName)
            [pscustomobject]@{ Label = $(if ($parent) { "$parent / $($l.DisplayName)" } else { [string]$l.DisplayName }); Priority = [int]$l.Priority; Scope = (@($l.ContentType) -join ', '); Encryption = $(if ($l.EncryptionEnabled -or ([string]$l.LabelActions -match 'encrypt')) { 'Yes' } else { 'No' }); Published = $(if ($pub) { 'Yes' } else { 'No' }); Enabled = $(if ($l.Disabled) { 'No' } else { 'Yes' }); Tooltip = [string]$l.Tooltip }
        } | Sort-Object Priority)
    $lpRows = @($c.lpol | ForEach-Object {
            $s = [string](@($_.Settings) -join ' ')
            [pscustomobject]@{ Policy = [string]$_.Name; Labels = @(@($_.Labels) + @($_.ScopedLabels) | Where-Object { $_ }).Count; Users = (Get-AsoPurviewLocText $_.ExchangeLocation); Groups = (Get-AsoPurviewLocText $_.ModernGroupLocation); Mandatory = $(if ($s -match '(?i)mandatory,\s*true') { 'Yes' } else { 'No' }); DefaultLabel = $(if ($s -match '(?i)defaultlabelid,\s*([^\]\s]+)') { $id = $Matches[1]; if ($lblById.ContainsKey($id)) { [string]$lblById[$id].DisplayName } else { $id } } else { '' }); Status = [string]$_.DistributionStatus; Enabled = $(if ($_.Enabled -eq $false) { 'No' } else { 'Yes' }) }
        })
    $dRows = @($c.dlp | ForEach-Object {
            $mode = [string]$_.Mode
            [pscustomobject]@{ Policy = [string]$_.Name; Mode = $(switch ($mode) { 'Enable' { 'Enforced' } 'TestWithNotifications' { 'Test (with tips)' } 'TestWithoutNotifications' { 'Test' } 'Disable' { 'Off' } default { $mode } }); Exchange = (Get-AsoPurviewLocText $_.ExchangeLocation); SharePoint = (Get-AsoPurviewLocText $_.SharePointLocation); OneDrive = (Get-AsoPurviewLocText $_.OneDriveLocation); Teams = (Get-AsoPurviewLocText $_.TeamsLocation); Devices = (Get-AsoPurviewLocText $_.EndpointDlpLocation); Status = [string]$_.DistributionStatus; Changed = $(if ($_.WhenChanged) { try { ([datetime]$_.WhenChanged).ToString('yyyy-MM-dd') } catch { '' } } else { '' }); Enforced = ($mode -eq 'Enable' -and $_.Enabled -ne $false) }
        })
    $rule = @{}; foreach ($r in $c.retRules) { $k = [string]$r.Policy; if ($k -and -not $rule.ContainsKey($k)) { $rule[$k] = $r } }
    $rRows = @($c.ret | ForEach-Object {
            $r = $rule[[string]$_.Guid]; if (-not $r) { $r = $rule[[string]$_.Name] }; if (-not $r) { $r = $rule[[string]$_.Identity] }
            $dur = if ($r -and $r.RetentionDuration) { if ([string]$r.RetentionDuration -eq 'Unlimited') { 'Forever' } else { "$($r.RetentionDuration) days" } } else { '' }
            [pscustomobject]@{ Policy = [string]$_.Name; Enabled = $(if ($_.Enabled -eq $false) { 'No' } else { 'Yes' }); Mode = [string]$_.Mode; Duration = $dur; Action = $(if ($r) { [string]$r.RetentionComplianceAction } else { '' }); Exchange = (Get-AsoPurviewLocText $_.ExchangeLocation); SharePoint = (Get-AsoPurviewLocText $_.SharePointLocation); OneDrive = (Get-AsoPurviewLocText $_.OneDriveLocation); Groups = (Get-AsoPurviewLocText $_.ModernGroupLocation); Teams = (Get-AsoPurviewLocText (@($_.TeamsChannelLocation) + @($_.TeamsChatLocation))); Status = [string]$_.DistributionStatus }
        })
    $auditOn = if ($c.audit) { [bool]$c.audit.UnifiedAuditLogIngestionEnabled } else { $null }
    $sRows = @(
        [pscustomobject]@{ Area = 'Unified audit log'; State = $(if ($null -eq $auditOn) { 'Unknown' } elseif ($auditOn) { 'On' } else { 'Off' }); Note = 'Needed for every investigation and for Copilot / Purview reports.' }
        [pscustomobject]@{ Area = 'Sensitivity labels'; State = "$($lRows.Count) labels, $(@($lRows | Where-Object { $_.Published -eq 'Yes' }).Count) published"; Note = '' }
        [pscustomobject]@{ Area = 'Data loss prevention'; State = "$($dRows.Count) policies, $(@($dRows | Where-Object Enforced).Count) enforced"; Note = '' }
        [pscustomobject]@{ Area = 'Retention'; State = "$($rRows.Count) policies"; Note = '' }
        [pscustomobject]@{ Area = 'Insider risk management'; State = $(if ($null -eq $c.irm) { 'Not available' } elseif (@($c.irm).Count) { "$(@($c.irm).Count) policies" } else { 'Not used' }); Note = 'Needs Microsoft 365 E5 / E5 Compliance.' }
        [pscustomobject]@{ Area = 'Communication compliance'; State = $(if ($null -eq $c.cc) { 'Not available' } elseif (@($c.cc).Count) { "$(@($c.cc).Count) policies" } else { 'Not used' }); Note = 'Needs Microsoft 365 E5 / E5 Compliance.' }
    )

    $pubCount = @($lRows | Where-Object { $_.Published -eq 'Yes' }).Count
    $enf = @($dRows | Where-Object Enforced); $test = @($dRows | Where-Object { -not $_.Enforced -and $_.Mode -like 'Test*' })
    $res.Kpis.Add((New-AsoKpi 'labels' 'Sensitivity labels' $lRows.Count $(if ($lRows.Count) { 'info' } else { 'warn' })))
    $res.Kpis.Add((New-AsoKpi 'labelsPublished' 'Labels published to users' $pubCount $(if ($pubCount) { 'ok' } else { 'warn' })))
    $res.Kpis.Add((New-AsoKpi 'dlpPolicies' 'DLP policies' $dRows.Count $(if ($dRows.Count) { 'info' } else { 'warn' })))
    $res.Kpis.Add((New-AsoKpi 'dlpEnforced' 'DLP policies enforced' $enf.Count $(if ($enf.Count) { 'ok' } else { 'warn' })))
    $res.Kpis.Add((New-AsoKpi 'dlpTestOnly' 'DLP policies only in test mode' $test.Count $(if ($test.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'retentionPolicies' 'Retention policies' $rRows.Count $(if ($rRows.Count) { 'info' } else { 'warn' })))
    if ($null -ne $auditOn) { $res.Kpis.Add((New-AsoKpi 'auditOn' 'Unified audit log' $(if ($auditOn) { 'On' } else { 'Off' }) $(if ($auditOn) { 'ok' } else { 'bad' }))) }
    if ($auditOn -eq $false) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'The unified audit log is off' -Recommendation 'Turn it on (Purview > Audit, or Tenant-wide settings in ALSecuro) - without it no incident can be investigated.' -Key 'auditOff')) }
    if (-not $pubCount) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'No sensitivity labels are published to users' -Recommendation 'Deploy the ALSO Purview baseline labels and a label policy for all users.' -Key 'noLabels')) }
    if (-not $dRows.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'No DLP policy' -Recommendation 'Create DLP policies for the sensitive information types of the customer (start in test mode, then enforce).' -Key 'noDlp')) }
    elseif ($test.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'DLP policies still in test mode' -Detail (($test | Select-Object -First 8 -ExpandProperty Policy) -join ', ') -Count $test.Count -Recommendation 'Review the matches and switch the policies to enforced.' -Key 'dlpTestOnly')) }
    if (-not $rRows.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'No retention policy' -Recommendation 'Agree the retention period with the customer and create retention policies for Exchange, SharePoint, OneDrive and Teams.' -Key 'noRetention')) }
    $res.Tables.Add((New-AsoTable 'purviewsummary' 'Purview overview' @((New-AsoCol Area 'Area'), (New-AsoCol State 'State'), (New-AsoCol Note 'Note')) $sRows))
    $res.Tables.Add((New-AsoTable 'labels' 'Sensitivity labels' @((New-AsoCol Label 'Label'), (New-AsoCol Priority 'Order' number), (New-AsoCol Scope 'Applies to'), (New-AsoCol Encryption 'Encrypts'), (New-AsoCol Published 'Published' badge), (New-AsoCol Enabled 'Enabled'), (New-AsoCol Tooltip 'Tooltip')) $lRows))
    $res.Tables.Add((New-AsoTable 'labelpolicies' 'Label policies' @((New-AsoCol Policy 'Policy'), (New-AsoCol Labels 'Labels' number), (New-AsoCol Users 'Users'), (New-AsoCol Groups 'Groups'), (New-AsoCol Mandatory 'Mandatory labelling'), (New-AsoCol DefaultLabel 'Default label'), (New-AsoCol Enabled 'Enabled'), (New-AsoCol Status 'Distribution' badge)) $lpRows))
    $res.Tables.Add((New-AsoTable 'dlp' 'DLP policies' @((New-AsoCol Policy 'Policy'), (New-AsoCol Mode 'Mode' badge), (New-AsoCol Exchange 'Exchange'), (New-AsoCol SharePoint 'SharePoint'), (New-AsoCol OneDrive 'OneDrive'), (New-AsoCol Teams 'Teams'), (New-AsoCol Devices 'Devices'), (New-AsoCol Status 'Distribution' badge), (New-AsoCol Changed 'Changed' date)) $dRows))
    $res.Tables.Add((New-AsoTable 'retention' 'Retention policies' @((New-AsoCol Policy 'Policy'), (New-AsoCol Enabled 'Enabled'), (New-AsoCol Duration 'Keep for'), (New-AsoCol Action 'Then'), (New-AsoCol Exchange 'Exchange'), (New-AsoCol SharePoint 'SharePoint'), (New-AsoCol OneDrive 'OneDrive'), (New-AsoCol Groups 'M365 groups'), (New-AsoCol Teams 'Teams'), (New-AsoCol Status 'Distribution' badge)) $rRows))
    $res
}
