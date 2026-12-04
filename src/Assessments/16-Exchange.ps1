# Exchange Online and Defender for Office 365: mailboxes, external forwarding (mailbox + inbox rules), shared mailboxes that can sign in,
# mail flow (transport rules, connectors, remote domains), anti-spam / anti-phishing / malware / Safe Links / Safe Attachments state
# against the ALSO recommendation, and DKIM per domain.
# Read through the Exchange admin API with the Exchange / Purview sign-in; without that sign-in the report is skipped with a note.

function Get-AsoMailAddresses($Value) {
    @(foreach ($v in @($Value)) { if ($v) { foreach ($m in [regex]::Matches([string]$v, '(?i)(?:smtp:)?([a-z0-9._%+\-'']+@[a-z0-9.\-]+\.[a-z]{2,})')) { $m.Groups[1].Value.ToLowerInvariant() } } })
}

function Invoke-AsoExchangeAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $res = New-AsoResult -Id 'Exchange' -Title 'Exchange Online and Defender for Office 365' -Tenant $Tenant
    $x = { param([string]$Cmd, [hashtable]$P = @{}) , @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet $Cmd -Params $P | Where-Object { $_ }) }   # always an array (an empty result must not become $null)
    $c = @{ mbx = @(); domains = @(); rules = @{}; enabled = @{}; noMdo = $false; st = @{} }
    $ruleCap = 100; try { if ($Config.thresholds.inboxRuleScanMax) { $ruleCap = [int]$Config.thresholds.inboxRuleScanMax } } catch { }

    try { $c.domains = & $x 'Get-AcceptedDomain' }
    catch {
        $m = [string]$_.Exception.Message
        $res.Status = 'Unavailable'
        $res.Notes.Add($(if ($m -match '^NotSignedIn|no Purview sign-in') { ("Exchange Online is read with the Exchange / Purview sign-in, which is not connected for this customer yet. It connects by itself when you sign in to the customer or press Re-authenticate (GDAP customers: Partner sign-in); otherwise use `"Sign in to Purview / Exchange`" on the Customers page. The report is then read again automatically." + $(Get-AsoIppsWhyText $Tenant)) }
                elseif ($m -match '(?i)partner Purview sign-in cannot reach|AADSTS') { "Exchange Online could not be reached with the partner sign-in: $m (the GDAP relationship needs the Exchange Administrator or Global Reader role)." }
                else { "Exchange Online could not be read: $(($m -replace '\s+', ' ').Substring(0, [math]::Min(240, $m.Length)))" }))
        return $res
    }
    $own = @{}; foreach ($d in $c.domains) { $n = if ($d.DomainName) { [string]$d.DomainName } else { [string]$d.Name }; if ($n) { $own[$n.ToLowerInvariant()] = $true } }
    $isExternal = { param($addr) $dm = ([string]$addr -split '@')[-1]; $dm -and -not $own.ContainsKey($dm) }

    Add-AsoSafe $res 'Mailboxes' { $c.mbx = & $x 'Get-Mailbox' @{ ResultSize = 5000 }; if ($c.mbx.Count -ge 5000) { $res.Notes.Add('Only the first 5,000 mailboxes were read.') } }
    Add-AsoSafe $res 'Account state of shared mailboxes' {
        $shared = @($c.mbx | Where-Object { [string]$_.RecipientTypeDetails -match 'Shared|Room|Equipment' -and $_.ExternalDirectoryObjectId })
        if ($shared.Count) {
            $b = Invoke-AsoGraphBatch -Tenant $Tenant -Requests @($shared | ForEach-Object { @{ id = [string]$_.ExternalDirectoryObjectId; url = "/users/$($_.ExternalDirectoryObjectId)?`$select=id,accountEnabled,assignedLicenses" } })
            foreach ($s in $shared) { $u = $b[[string]$s.ExternalDirectoryObjectId]; if ($u) { $c.enabled[[string]$s.ExternalDirectoryObjectId] = $u } }
        }
    }
    Add-AsoSafe $res 'Inbox rules' {
        $users = @($c.mbx | Where-Object { [string]$_.RecipientTypeDetails -eq 'UserMailbox' } | Select-Object -First $ruleCap)
        foreach ($m in $users) {
            $id = if ($m.UserPrincipalName) { [string]$m.UserPrincipalName } else { [string]$m.PrimarySmtpAddress }
            try { $c.rules[$id] = & $x 'Get-InboxRule' @{ Mailbox = $id } } catch { if ([string]$_.Exception.Message -match 'NotSignedIn') { throw } }
        }
        if (@($c.mbx | Where-Object { [string]$_.RecipientTypeDetails -eq 'UserMailbox' }).Count -gt $ruleCap) { $res.Notes.Add("Inbox rules were checked for the first $ruleCap user mailboxes (mailbox forwarding is checked for all).") }
    }
    foreach ($n in 'TransportRule', 'InboundConnector', 'OutboundConnector', 'RemoteDomain', 'HostedContentFilterPolicy', 'HostedOutboundSpamFilterPolicy', 'AntiPhishPolicy', 'MalwareFilterPolicy', 'EOPProtectionPolicyRule', 'DkimSigningConfig', 'OrganizationConfig', 'AdminAuditLogConfig', 'TransportConfig', 'ExternalInOutlook', 'OwaMailboxPolicy', 'SafeLinksPolicy', 'SafeLinksRule', 'SafeAttachmentPolicy', 'SafeAttachmentRule', 'AtpPolicyForO365', 'ATPProtectionPolicyRule') { $c.st[$n] = @() }   # a failed section leaves an empty list, never $null
    foreach ($n in 'TransportRule', 'InboundConnector', 'OutboundConnector', 'RemoteDomain', 'HostedContentFilterPolicy', 'HostedOutboundSpamFilterPolicy', 'AntiPhishPolicy', 'MalwareFilterPolicy', 'EOPProtectionPolicyRule', 'DkimSigningConfig', 'OrganizationConfig', 'AdminAuditLogConfig') {
        $nn = $n; Add-AsoSafe $res $nn { $c.st[$nn] = & $x "Get-$nn" }
    }
    foreach ($n in 'TransportConfig', 'ExternalInOutlook', 'OwaMailboxPolicy') {   # organisation settings ALSecuro can change (Tenant-wide settings); an older tenant without one of these cmdlets just shows no row
        try { $c.st[$n] = & $x "Get-$n" } catch { $em = [string]$_.Exception.Message; if ($em -match 'NotSignedIn') { throw }; if ($em -notmatch 'not recognized|CommandNotFound') { $res.Notes.Add("Exchange setting '$n' could not be read: $em") } }   # any other refusal is reported, never hidden
    }
    foreach ($n in 'SafeLinksPolicy', 'SafeLinksRule', 'SafeAttachmentPolicy', 'SafeAttachmentRule', 'AtpPolicyForO365', 'ATPProtectionPolicyRule') {
        try { $c.st[$n] = & $x "Get-$n" } catch { if ([string]$_.Exception.Message -match 'not recognized|is not recognized|CommandNotFound|not available|licen') { $c.noMdo = $true } else { $res.Notes.Add("Section '$n' could not be completed: $($_.Exception.Message)"); if ($res.Status -eq 'Completed') { $res.Status = 'Partial' } } }
    }
    if ($c.noMdo) { $res.Notes.Add('Defender for Office 365 (Safe Links / Safe Attachments) is not licensed for this customer; those rows show "Not licensed".') }

    # --- mailboxes + forwarding ---
    $mRows = New-Object System.Collections.Generic.List[object]; $fRows = New-Object System.Collections.Generic.List[object]
    foreach ($m in $c.mbx) {
        $addr = [string]$m.PrimarySmtpAddress; $upn = if ($m.UserPrincipalName) { [string]$m.UserPrincipalName } else { $addr }
        $fwd = @(Get-AsoMailAddresses $m.ForwardingSmtpAddress); $fwdInt = [string]$m.ForwardingAddress
        $ext = @($fwd | Where-Object { & $isExternal $_ })
        foreach ($e in $fwd) { $fRows.Add([pscustomobject]@{ Mailbox = $addr; Source = 'Mailbox forwarding'; Rule = ''; ForwardsTo = $e; External = $(if (& $isExternal $e) { 'External' } else { 'Internal' }); KeepCopy = $(if ($m.DeliverToMailboxAndForward) { 'Yes' } else { 'No' }); Enabled = 'Yes' }) }
        if ($fwdInt -and -not $fwd.Count) { $fRows.Add([pscustomobject]@{ Mailbox = $addr; Source = 'Mailbox forwarding'; Rule = ''; ForwardsTo = $fwdInt; External = 'Internal / contact'; KeepCopy = $(if ($m.DeliverToMailboxAndForward) { 'Yes' } else { 'No' }); Enabled = 'Yes' }) }
        foreach ($r in @($c.rules[$upn])) {
            if (-not $r) { continue }
            $to = @(Get-AsoMailAddresses (@($r.ForwardTo) + @($r.ForwardAsAttachmentTo) + @($r.RedirectTo)))
            foreach ($e in $to) { $fRows.Add([pscustomobject]@{ Mailbox = $addr; Source = 'Inbox rule'; Rule = [string]$r.Name; ForwardsTo = $e; External = $(if (& $isExternal $e) { 'External' } else { 'Internal' }); KeepCopy = $(if ($r.DeleteMessage) { 'No (deletes)' } else { 'Yes' }); Enabled = $(if ($r.Enabled -eq $false) { 'No' } else { 'Yes' }) }) }
        }
        $type = [string]$m.RecipientTypeDetails
        $acct = $c.enabled[[string]$m.ExternalDirectoryObjectId]
        $signIn = if ($type -match 'Shared|Room|Equipment' -and $acct) { [bool]$acct.accountEnabled } else { $null }
        $flags = @()
        if ($ext.Count) { $flags += 'Forwards externally' }
        if ($signIn) { $flags += 'Sign-in enabled' }
        if ($m.AuditEnabled -eq $false) { $flags += 'Audit off' }
        $mRows.Add([pscustomobject]@{
                Mailbox = [string]$m.DisplayName; Address = $addr; Type = ($type -replace 'Mailbox$', ''); Flags = ($flags -join ', '); Forwarding = (@($fwd) + @($(if ($fwdInt -and -not $fwd.Count) { $fwdInt })) -join '; ')
                Archive = $(if ([string]$m.ArchiveStatus -eq 'Active') { 'Yes' } else { 'No' }); LitigationHold = $(if ($m.LitigationHoldEnabled) { 'Yes' } else { 'No' }); Audit = $(if ($m.AuditEnabled -eq $false) { 'Off' } else { 'On' })
                SignInEnabled = $(if ($null -eq $signIn) { '' } elseif ($signIn) { 'Yes' } else { 'No' }); Hidden = $(if ($m.HiddenFromAddressListsEnabled) { 'Yes' } else { 'No' }); Created = $(if ($m.WhenCreated) { try { ([datetime]$m.WhenCreated).ToString('yyyy-MM-dd') } catch { '' } } else { '' })
                ExternalFwd = [bool]$ext.Count; SharedSignIn = [bool]$signIn
            })
    }

    # --- mail flow ---
    $flow = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($c.st.TransportRule)) { $flow.Add([pscustomobject]@{ Kind = 'Mail flow rule'; Name = [string]$r.Name; State = [string]$r.State; Detail = (@($(if ($r.Mode) { "Mode $($r.Mode)" }), $(if ($r.Priority -ne $null) { "priority $($r.Priority)" }), $(if ($r.RedirectMessageTo -or $r.BlindCopyTo -or $r.AddToRecipients) { 'adds / redirects recipients' }), $(if ($r.SetSCL -eq -1) { 'bypasses spam filtering (SCL -1)' })) | Where-Object { $_ }) -join ', '; Risk = $(if ($r.SetSCL -eq -1) { 'Review' } elseif ($r.RedirectMessageTo -or $r.BlindCopyTo) { 'Review' } else { '' }) }) }
    foreach ($r in @($c.st.InboundConnector)) { $flow.Add([pscustomobject]@{ Kind = 'Inbound connector'; Name = [string]$r.Name; State = $(if ($r.Enabled) { 'Enabled' } else { 'Disabled' }); Detail = "From $([string]$r.ConnectorType); sender domains $(@($r.SenderDomains) -join ', ')"; Risk = '' }) }
    foreach ($r in @($c.st.OutboundConnector)) { $flow.Add([pscustomobject]@{ Kind = 'Outbound connector'; Name = [string]$r.Name; State = $(if ($r.Enabled) { 'Enabled' } else { 'Disabled' }); Detail = "Smart hosts $(@($r.SmartHosts) -join ', '); domains $(@($r.RecipientDomains) -join ', ')"; Risk = '' }) }
    foreach ($r in @($c.st.RemoteDomain)) { $flow.Add([pscustomobject]@{ Kind = 'Remote domain'; Name = "$([string]$r.Name) ($([string]$r.DomainName))"; State = ''; Detail = "Automatic forwarding $(if ($r.AutoForwardEnabled) { 'allowed' } else { 'blocked' })"; Risk = $(if ($r.AutoForwardEnabled -and [string]$r.DomainName -eq '*') { 'Review' } else { '' }) }) }

    # --- Defender for Office 365 / EOP state vs recommendation ---
    $mdo = New-Object System.Collections.Generic.List[object]
    $chk = { param($Area, $Setting, $Current, $Rec, [bool]$Ok, [string]$Status = '', [string]$Key = '') $mdo.Add([pscustomobject]@{ Area = $Area; Setting = $Setting; Current = [string]$Current; Recommended = $Rec; Status = $(if ($Status) { $Status } elseif ($Ok) { 'OK' } else { 'Gap' }); Key = $Key }) }   # Key = the Tenant-wide settings entry that fixes this row automatically
    $def = { param($List) $l = @($List); $d = @($l | Where-Object { $_.IsDefault }) | Select-Object -First 1; if ($d) { $d } else { $l | Select-Object -First 1 } }
    $hcf = & $def $c.st.HostedContentFilterPolicy
    if ($hcf) {
        & $chk 'Anti-spam (inbound)' 'Bulk e-mail threshold' $hcf.BulkThreshold '6 or lower' ([int]$hcf.BulkThreshold -le 6) '' 'TS-MDO-SPAM'
        & $chk 'Anti-spam (inbound)' 'High-confidence phishing' $hcf.HighConfidencePhishAction 'Quarantine' ([string]$hcf.HighConfidencePhishAction -eq 'Quarantine') '' 'TS-MDO-SPAM'
        & $chk 'Anti-spam (inbound)' 'High-confidence spam' $hcf.HighConfidenceSpamAction 'Quarantine' ([string]$hcf.HighConfidenceSpamAction -eq 'Quarantine') '' 'TS-MDO-SPAM'
        & $chk 'Anti-spam (inbound)' 'Zero-hour auto purge (spam / phishing)' "$($hcf.SpamZapEnabled) / $($hcf.PhishZapEnabled)" 'On / On' ($hcf.SpamZapEnabled -ne $false -and $hcf.PhishZapEnabled -ne $false) '' 'TS-MDO-SPAM'
    }
    $out = & $def $c.st.HostedOutboundSpamFilterPolicy
    if ($out) { & $chk 'Anti-spam (outbound)' 'Automatic external forwarding' $out.AutoForwardingMode 'Off' ([string]$out.AutoForwardingMode -eq 'Off') '' 'TS-MDO-OUTFWD' }
    $ap = & $def $c.st.AntiPhishPolicy
    if ($ap) {
        & $chk 'Anti-phishing' 'Spoof intelligence' $ap.EnableSpoofIntelligence 'On' ([bool]$ap.EnableSpoofIntelligence) '' 'TS-MDO-PHISH'
        & $chk 'Anti-phishing' 'First contact safety tip' $ap.EnableFirstContactSafetyTips 'On' ([bool]$ap.EnableFirstContactSafetyTips) '' 'TS-MDO-PHISH'
        & $chk 'Anti-phishing' 'Unauthenticated sender indicator' $ap.EnableUnauthenticatedSender 'On' ([bool]$ap.EnableUnauthenticatedSender) '' 'TS-MDO-PHISH'
        & $chk 'Anti-phishing' 'Honor DMARC policy' $ap.HonorDmarcPolicy 'On' ([bool]$ap.HonorDmarcPolicy) '' 'TS-MDO-PHISH'
        if (-not $c.noMdo) { & $chk 'Anti-phishing' 'Mailbox intelligence protection' $ap.EnableMailboxIntelligenceProtection 'On' ([bool]$ap.EnableMailboxIntelligenceProtection) '' 'TS-MDO-IMPERSONATION' }
    }
    $mw = & $def $c.st.MalwareFilterPolicy
    if ($mw) { & $chk 'Anti-malware' 'Common attachments filter' $mw.EnableFileFilter 'On' ([bool]$mw.EnableFileFilter) '' 'TS-MDO-MALWARE'; & $chk 'Anti-malware' 'Zero-hour auto purge' $mw.ZapEnabled 'On' ($mw.ZapEnabled -ne $false) '' 'TS-MDO-MALWARE' }
    $preset = @(@($c.st.EOPProtectionPolicyRule) + @($c.st.ATPProtectionPolicyRule) | Where-Object { [string]$_.State -eq 'Enabled' })
    & $chk 'Preset security policies' 'Standard / Strict preset enabled' $(if ($preset.Count) { (@($preset | ForEach-Object { $_.Name }) | Select-Object -Unique) -join ', ' } else { 'Off' }) 'Standard (or Strict) for all recipients' ([bool]$preset.Count)
    if ($c.noMdo) {
        foreach ($s in 'Safe Links', 'Safe Attachments', 'Safe Attachments for SharePoint / OneDrive / Teams') { & $chk 'Defender for Office 365' $s '' 'On' $false 'Not licensed' }
    } else {
        $slOn = @($c.st.SafeLinksRule | Where-Object { [string]$_.State -eq 'Enabled' }).Count -or @($c.st.ATPProtectionPolicyRule | Where-Object { [string]$_.State -eq 'Enabled' }).Count
        $saOn = @($c.st.SafeAttachmentRule | Where-Object { [string]$_.State -eq 'Enabled' }).Count -or @($c.st.ATPProtectionPolicyRule | Where-Object { [string]$_.State -eq 'Enabled' }).Count
        & $chk 'Defender for Office 365' 'Safe Links policy applied' $(if ($slOn) { 'Yes' } else { 'No' }) 'Yes (all recipients)' ([bool]$slOn) '' 'TS-MDO-SAFELINKS'
        & $chk 'Defender for Office 365' 'Safe Attachments policy applied' $(if ($saOn) { 'Yes' } else { 'No' }) 'Yes (all recipients)' ([bool]$saOn) '' 'TS-MDO-SAFEATT'
        $atp = @($c.st.AtpPolicyForO365)[0]
        if ($atp) { & $chk 'Defender for Office 365' 'Safe Attachments for SharePoint / OneDrive / Teams' $atp.EnableATPForSPOTeamsODB 'On' ([bool]$atp.EnableATPForSPOTeamsODB) '' 'TS-MDO-ATPSPO' }
    }
    $org = @($c.st.OrganizationConfig)[0]
    if ($org) {
        & $chk 'Organisation' 'Mailbox auditing (organisation)' $(if ($org.AuditDisabled) { 'Off' } else { 'On' }) 'On' (-not $org.AuditDisabled) '' 'TS-EXO-AUDIT'
        & $chk 'Organisation' 'Modern authentication' $(if ($org.OAuth2ClientProfileEnabled) { 'On' } else { 'Off' }) 'On' ([bool]$org.OAuth2ClientProfileEnabled) '' 'TS-EXO-MODERNAUTH'
        & $chk 'Organisation' 'External recipient MailTip' $(if ($org.MailTipsExternalRecipientsTipsEnabled) { 'On' } else { 'Off' }) 'On' ([bool]$org.MailTipsExternalRecipientsTipsEnabled) '' 'TS-EXO-MAILTIP'
    }
    $aal = @($c.st.AdminAuditLogConfig)[0]
    if ($aal) { & $chk 'Organisation' 'Unified audit log' $(if ($aal.UnifiedAuditLogIngestionEnabled) { 'On' } else { 'Off' }) 'On' ([bool]$aal.UnifiedAuditLogIngestionEnabled) '' 'TS-PV-AUDITLOG' }
    $tc = @($c.st.TransportConfig)[0]
    if ($tc -and $null -ne $tc.SmtpClientAuthenticationDisabled) { & $chk 'Organisation' 'SMTP AUTH (basic authentication for sending mail)' $(if ($tc.SmtpClientAuthenticationDisabled) { 'Off' } else { 'On' }) 'Off' ([bool]$tc.SmtpClientAuthenticationDisabled) '' 'TS-EXO-SMTPAUTH' }
    $eio = @($c.st.ExternalInOutlook)[0]
    if ($eio -and $null -ne $eio.Enabled) { & $chk 'Organisation' '"External" tag on e-mail from outside' $(if ($eio.Enabled) { 'On' } else { 'Off' }) 'On' ([bool]$eio.Enabled) '' 'TS-EXO-EXTTAG' }
    $owa = @(@($c.st.OwaMailboxPolicy) | Where-Object { $_.IsDefault -or [string]$_.Name -eq 'OwaMailboxPolicy-Default' })[0]
    if ($owa -and $null -ne $owa.AdditionalStorageProvidersAvailable) { & $chk 'Organisation' 'Outlook on the web: third-party file storage (Dropbox, Google Drive...)' $(if ($owa.AdditionalStorageProvidersAvailable) { 'Allowed' } else { 'Blocked' }) 'Blocked' (-not $owa.AdditionalStorageProvidersAvailable) '' 'TS-EXO-OWASTORAGE' }
    $rdDef = @($c.st.RemoteDomain | Where-Object { [string]$_.DomainName -eq '*' })[0]
    if ($rdDef) { & $chk 'Mail flow' 'Automatic forwarding (default remote domain)' $(if ($rdDef.AutoForwardEnabled) { 'Allowed' } else { 'Blocked' }) 'Blocked' (-not $rdDef.AutoForwardEnabled) '' 'TS-EXO-REMOTEFWD' }

    # --- DKIM ---
    $dk = @{}; foreach ($d in @($c.st.DkimSigningConfig)) { $n = if ($d.Domain) { [string]$d.Domain } else { [string]$d.Name }; if ($n) { $dk[$n.ToLowerInvariant()] = $d } }
    $dkRows = @($own.Keys | Sort-Object | ForEach-Object {
            $d = $dk[$_]; $isInit = $_ -like '*.onmicrosoft.com'
            [pscustomobject]@{ Domain = $_; Dkim = $(if ($d -and $d.Enabled) { 'Enabled' } elseif ($d) { 'Disabled' } else { 'Not configured' }); Selector1 = $(if ($d) { [string]$d.Selector1CNAME } else { '' }); Note = $(if ($isInit) { 'Microsoft domain (signed by default)' } else { '' }); Gap = (-not $isInit -and -not ($d -and $d.Enabled)) }
        })

    $extFwd = @($fRows | Where-Object { $_.External -eq 'External' -and $_.Enabled -eq 'Yes' })
    $extMbx = @($extFwd | Select-Object -ExpandProperty Mailbox -Unique)
    $sharedSi = @($mRows | Where-Object SharedSignIn)
    $noAudit = @($mRows | Where-Object { $_.Audit -eq 'Off' })
    $gaps = @($mdo | Where-Object { $_.Status -eq 'Gap' })
    $dkGap = @($dkRows | Where-Object Gap)
    $res.Kpis.Add((New-AsoKpi 'mailboxes' 'Mailboxes' $mRows.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'externalForwarding' 'Mailboxes forwarding externally' $extMbx.Count $(if ($extMbx.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'sharedSignInEnabled' 'Shared mailboxes with sign-in enabled' $sharedSi.Count $(if ($sharedSi.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'mailboxesNoAudit' 'Mailboxes with auditing off' $noAudit.Count $(if ($noAudit.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'mdoGaps' 'E-mail protection gaps' $gaps.Count $(if ($gaps.Count -ge 4) { 'bad' } elseif ($gaps.Count) { 'warn' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'dkimMissing' 'Domains without DKIM' $dkGap.Count $(if ($dkGap.Count) { 'warn' } else { 'ok' })))
    if ($extMbx.Count) { $res.Findings.Add((New-AsoFinding -Severity High -Title 'Mailboxes forwarding e-mail to external addresses' -Detail ((@($extFwd | Select-Object -First 8 | ForEach-Object { "$($_.Mailbox) -> $($_.ForwardsTo)" })) -join ', ') -Count $extMbx.Count -Recommendation 'Confirm each one with the customer; block automatic external forwarding in the outbound spam policy and allow it only for approved mailboxes.' -Key 'externalForwarding')) }
    if ($sharedSi.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Shared mailboxes whose account can sign in' -Detail ((@($sharedSi | Select-Object -First 8 -ExpandProperty Address)) -join ', ') -Count $sharedSi.Count -Recommendation 'Block sign-in for shared, room and equipment mailbox accounts in Entra ID.' -Key 'sharedSignIn')) }
    if ($gaps.Count) { $res.Findings.Add((New-AsoFinding -Severity $(if ($gaps.Count -ge 4) { 'High' } else { 'Medium' }) -Title 'E-mail protection settings below the ALSO recommendation' -Detail ((@($gaps | Select-Object -First 8 | ForEach-Object { "$($_.Area): $($_.Setting)" })) -join '; ') -Count $gaps.Count -Recommendation 'Turn on the Standard preset security policy (or deploy the ALSO Exchange / Defender for Office 365 baseline with Clone & Backup).' -Key 'mdoGaps')) }
    if ($noAudit.Count) { $res.Findings.Add((New-AsoFinding -Severity Low -Title 'Mailboxes with auditing turned off' -Count $noAudit.Count -Recommendation 'Turn mailbox auditing back on (Set-Mailbox -AuditEnabled $true).' -Key 'mailboxesNoAudit')) }
    if ($dkGap.Count) { $res.Findings.Add((New-AsoFinding -Severity Medium -Title 'Custom domains without DKIM signing' -Detail (($dkGap | ForEach-Object { $_.Domain }) -join ', ') -Count $dkGap.Count -Recommendation 'Publish the two DKIM CNAME records and enable DKIM signing in Defender > E-mail authentication.' -Key 'dkimMissing')) }

    $res.Tables.Add((New-AsoTable 'mailboxes' 'Mailboxes' @((New-AsoCol Mailbox 'Mailbox'), (New-AsoCol Address 'Address'), (New-AsoCol Type 'Type'), (New-AsoCol Flags 'Flags' badge), (New-AsoCol Forwarding 'Forwarding'), (New-AsoCol Archive 'Archive'), (New-AsoCol LitigationHold 'Litigation hold'), (New-AsoCol Audit 'Audit' badge), (New-AsoCol SignInEnabled 'Sign-in enabled (shared)'), (New-AsoCol Hidden 'Hidden from GAL'), (New-AsoCol Created 'Created' date)) @($mRows | Sort-Object @{e = { -not $_.Flags } }, Mailbox)))
    $res.Tables.Add((New-AsoTable 'forwarding' 'Forwarding (mailboxes and inbox rules)' @((New-AsoCol Mailbox 'Mailbox'), (New-AsoCol Source 'Source'), (New-AsoCol Rule 'Inbox rule'), (New-AsoCol ForwardsTo 'Forwards to'), (New-AsoCol External 'Where' badge), (New-AsoCol KeepCopy 'Keeps a copy'), (New-AsoCol Enabled 'Enabled')) @($fRows | Sort-Object @{e = { $_.External -ne 'External' } }, Mailbox)))
    $res.Tables.Add((New-AsoTable 'mailflow' 'Mail flow: rules, connectors, remote domains' @((New-AsoCol Kind 'Kind'), (New-AsoCol Name 'Name'), (New-AsoCol State 'State' badge), (New-AsoCol Detail 'Detail'), (New-AsoCol Risk 'Check' badge)) $flow.ToArray()))
    $res.Tables.Add((New-AsoTable 'mdo' 'E-mail protection (Exchange Online Protection / Defender for Office 365)' @((New-AsoCol Area 'Area'), (New-AsoCol Setting 'Setting'), (New-AsoCol Current 'Current'), (New-AsoCol Recommended 'ALSO recommendation'), (New-AsoCol Status 'Status' badge)) $mdo.ToArray()))
    $res.Tables.Add((New-AsoTable 'dkim' 'DKIM per domain' @((New-AsoCol Domain 'Domain'), (New-AsoCol Dkim 'DKIM' badge), (New-AsoCol Selector1 'Selector 1 CNAME'), (New-AsoCol Note 'Note')) $dkRows))
    $res
}
