# Clone & Backup for areas that are NOT in Microsoft Graph:
#   exo = Exchange Online / Defender for Office 365 policies, through Microsoft's Exchange admin API (InvokeCommand, same sign-in as Purview, works with GDAP)
#   mde = Defender for Endpoint custom indicators, through the Defender for Endpoint API
# The Graph engine in Clone.ps1 hands every row of such a type to the functions below (read, create, update, undo).

function Get-AsoExoCloneTypes {
    # Rule = the rule that scopes a policy to recipients (anti-spam, anti-phish, ...): created / changed together with its policy.
    # Keep = the writable settings that are stored and compared (Exchange returns many read-only properties).
    $ruleKeep = 'Priority', 'State', 'Comments', 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs'
    $outKeep = 'Priority', 'State', 'Comments', 'From', 'FromMemberOf', 'SenderDomainIs', 'ExceptIfFrom', 'ExceptIfFromMemberOf', 'ExceptIfSenderDomainIs'
    $custom = '-not $_.IsBuiltInProtection -and [string]$_.RecommendedPolicyType -notin ''Standard'', ''Strict'', ''BuiltInProtection'' -and [string]$_.Name -notmatch ''^(Standard|Strict) Preset Security Policy|Built-In Protection Policy'''
    @(
        @{ Id = 'ExoQuarantinePolicy'; Title = 'Exchange: quarantine policies'; Noun = 'QuarantinePolicy'; Order = 20; Risk = 'Low'
            Filter = '[string]$_.QuarantinePolicyType -ne ''GlobalQuarantinePolicy'' -and [string]$_.Name -notin ''AdminOnlyAccessPolicy'', ''DefaultFullAccessPolicy'', ''DefaultFullAccessWithNotificationPolicy'', ''NotificationEnabledPolicy'''
            Keep = 'EndUserQuarantinePermissionsValue', 'ESNEnabled' }
        @{ Id = 'ExoAntiSpamPolicy'; Title = 'Defender for Office 365: anti-spam (inbound)'; Noun = 'HostedContentFilterPolicy'; RuleNoun = 'HostedContentFilterRule'; PolicyParam = 'HostedContentFilterPolicy'; RuleKeep = $ruleKeep; Order = 21; Risk = 'Medium'; Filter = $custom
            Keep = 'AdminDisplayName', 'BulkThreshold', 'MarkAsSpamBulkMail', 'BulkSpamAction', 'SpamAction', 'HighConfidenceSpamAction', 'PhishSpamAction', 'HighConfidencePhishAction', 'QuarantineRetentionPeriod', 'SpamZapEnabled', 'PhishZapEnabled', 'InlineSafetyTipsEnabled',
            'AllowedSenders', 'AllowedSenderDomains', 'BlockedSenders', 'BlockedSenderDomains', 'EnableLanguageBlockList', 'LanguageBlockList', 'EnableRegionBlockList', 'RegionBlockList', 'IncreaseScoreWithImageLinks', 'IncreaseScoreWithNumericIps', 'IncreaseScoreWithRedirectToOtherPort', 'IncreaseScoreWithBizOrInfoUrls',
            'MarkAsSpamEmptyMessages', 'MarkAsSpamJavaScriptInHtml', 'MarkAsSpamFramesInHtml', 'MarkAsSpamObjectTagsInHtml', 'MarkAsSpamEmbedTagsInHtml', 'MarkAsSpamFormTagsInHtml', 'MarkAsSpamWebBugsInHtml', 'MarkAsSpamSensitiveWordList', 'MarkAsSpamSpfRecordHardFail', 'MarkAsSpamFromAddressAuthFail', 'MarkAsSpamNdrBackscatter',
            'SpamQuarantineTag', 'HighConfidenceSpamQuarantineTag', 'PhishQuarantineTag', 'HighConfidencePhishQuarantineTag', 'BulkQuarantineTag', 'TestModeAction', 'AddXHeaderValue', 'ModifySubjectValue', 'RedirectToRecipients' }
        @{ Id = 'ExoOutboundSpamPolicy'; Title = 'Defender for Office 365: anti-spam (outbound, auto-forwarding)'; Noun = 'HostedOutboundSpamFilterPolicy'; RuleNoun = 'HostedOutboundSpamFilterRule'; PolicyParam = 'HostedOutboundSpamFilterPolicy'; RuleKeep = $outKeep; Order = 21; Risk = 'Medium'; Filter = $custom
            Keep = 'AdminDisplayName', 'RecipientLimitExternalPerHour', 'RecipientLimitInternalPerHour', 'RecipientLimitPerDay', 'ActionWhenThresholdReached', 'AutoForwardingMode', 'BccSuspiciousOutboundMail', 'BccSuspiciousOutboundAdditionalRecipients', 'NotifyOutboundSpam', 'NotifyOutboundSpamRecipients' }
        @{ Id = 'ExoConnectionFilter'; Title = 'Defender for Office 365: connection filter (IP allow / block list)'; Noun = 'HostedConnectionFilterPolicy'; Kind = 'singleton'; Identity = 'Default'; Order = 21; Risk = 'Medium'
            Keep = 'IPAllowList', 'IPBlockList', 'EnableSafeList' }
        @{ Id = 'ExoAntiPhishPolicy'; Title = 'Defender for Office 365: anti-phishing'; Noun = 'AntiPhishPolicy'; RuleNoun = 'AntiPhishRule'; PolicyParam = 'AntiPhishPolicy'; RuleKeep = $ruleKeep; Order = 22; Risk = 'Medium'; Filter = $custom
            Keep = 'AdminDisplayName', 'Enabled', 'EnableSpoofIntelligence', 'EnableFirstContactSafetyTips', 'EnableUnauthenticatedSender', 'EnableViaTag', 'AuthenticationFailAction', 'HonorDmarcPolicy', 'DmarcQuarantineAction', 'DmarcRejectAction', 'SpoofQuarantineTag',
            'PhishThresholdLevel', 'EnableMailboxIntelligence', 'EnableMailboxIntelligenceProtection', 'MailboxIntelligenceProtectionAction', 'MailboxIntelligenceQuarantineTag', 'EnableOrganizationDomainsProtection', 'EnableTargetedDomainsProtection', 'TargetedDomainsToProtect', 'TargetedDomainProtectionAction', 'TargetedDomainQuarantineTag',
            'EnableTargetedUserProtection', 'TargetedUsersToProtect', 'TargetedUserProtectionAction', 'TargetedUserQuarantineTag', 'EnableSimilarUsersSafetyTips', 'EnableSimilarDomainsSafetyTips', 'EnableUnusualCharactersSafetyTips', 'ExcludedDomains', 'ExcludedSenders'
            PortableDrop = 'TargetedUsersToProtect', 'ExcludedSenders' }
        @{ Id = 'ExoAntiMalwarePolicy'; Title = 'Defender for Office 365: anti-malware'; Noun = 'MalwareFilterPolicy'; RuleNoun = 'MalwareFilterRule'; PolicyParam = 'MalwareFilterPolicy'; RuleKeep = $ruleKeep; Order = 22; Risk = 'Medium'; Filter = $custom
            Keep = 'AdminDisplayName', 'EnableFileFilter', 'FileTypes', 'FileTypeAction', 'ZapEnabled', 'QuarantineTag', 'EnableInternalSenderAdminNotifications', 'InternalSenderAdminAddress', 'EnableExternalSenderAdminNotifications', 'ExternalSenderAdminAddress', 'CustomNotifications', 'CustomFromName', 'CustomFromAddress'
            PortableDrop = 'InternalSenderAdminAddress', 'ExternalSenderAdminAddress', 'CustomFromAddress' }
        @{ Id = 'ExoSafeLinksPolicy'; Title = 'Defender for Office 365: Safe Links'; Noun = 'SafeLinksPolicy'; RuleNoun = 'SafeLinksRule'; PolicyParam = 'SafeLinksPolicy'; RuleKeep = $ruleKeep; Order = 23; Risk = 'Medium'; Filter = $custom; Mdo = $true
            Keep = 'AdminDisplayName', 'EnableSafeLinksForEmail', 'EnableSafeLinksForTeams', 'EnableSafeLinksForOffice', 'TrackClicks', 'AllowClickThrough', 'ScanUrls', 'EnableForInternalSenders', 'DeliverMessageAfterScan', 'DisableUrlRewrite', 'DoNotRewriteUrls', 'CustomNotificationText', 'EnableOrganizationBranding', 'UseTranslatedNotificationText' }
        @{ Id = 'ExoSafeAttachmentPolicy'; Title = 'Defender for Office 365: Safe Attachments'; Noun = 'SafeAttachmentPolicy'; RuleNoun = 'SafeAttachmentRule'; PolicyParam = 'SafeAttachmentPolicy'; RuleKeep = $ruleKeep; Order = 23; Risk = 'Medium'; Filter = $custom; Mdo = $true
            Keep = 'AdminDisplayName', 'Enable', 'Action', 'QuarantineTag', 'Redirect', 'RedirectAddress'; PortableDrop = 'RedirectAddress' }
        @{ Id = 'ExoAtpGlobal'; Title = 'Defender for Office 365: Safe Attachments for SharePoint, OneDrive and Teams, Safe Documents'; Noun = 'AtpPolicyForO365'; Kind = 'singleton'; Identity = 'Default'; Order = 23; Risk = 'Medium'; Mdo = $true
            Keep = 'EnableATPForSPOTeamsODB', 'EnableSafeDocs', 'AllowSafeDocsOpen' }
        @{ Id = 'ExoPresetEop'; Title = 'Preset security policies: Exchange Online Protection (Standard / Strict)'; Noun = 'EOPProtectionPolicyRule'; IsRule = $true; NoCreate = $true; Order = 24; Risk = 'High'
            Keep = 'State', 'Priority', 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs' }
        @{ Id = 'ExoPresetAtp'; Title = 'Preset security policies: Defender for Office 365 (Standard / Strict)'; Noun = 'ATPProtectionPolicyRule'; IsRule = $true; NoCreate = $true; Order = 24; Risk = 'High'; Mdo = $true
            Keep = 'State', 'Priority', 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs' }
        @{ Id = 'ExoTransportRule'; Title = 'Exchange: mail flow rules'; Noun = 'TransportRule'; IsRule = $true; Order = 25; Risk = 'High'
            Keep = 'State', 'Priority', 'Mode', 'Comments', 'RuleErrorAction', 'SenderAddressLocation', 'ActivationDate', 'ExpiryDate', 'StopRuleProcessing', 'SetAuditSeverity',
            'FromScope', 'SentToScope', 'From', 'FromMemberOf', 'SentTo', 'SentToMemberOf', 'SenderDomainIs', 'RecipientDomainIs', 'FromAddressContainsWords', 'RecipientAddressContainsWords', 'SubjectContainsWords', 'SubjectOrBodyContainsWords', 'SubjectMatchesPatterns', 'SubjectOrBodyMatchesPatterns',
            'HeaderContainsMessageHeader', 'HeaderContainsWords', 'HeaderMatchesMessageHeader', 'HeaderMatchesPatterns', 'AttachmentExtensionMatchesWords', 'AttachmentHasExecutableContent', 'AttachmentIsPasswordProtected', 'AttachmentIsUnsupported', 'AttachmentSizeOver', 'MessageTypeMatches', 'MessageSizeOver', 'SenderIpRanges', 'SCLOver', 'HasNoClassification', 'HasSenderOverride', 'WithImportance',
            'ExceptIfFromScope', 'ExceptIfSentToScope', 'ExceptIfFrom', 'ExceptIfFromMemberOf', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfSenderDomainIs', 'ExceptIfRecipientDomainIs', 'ExceptIfSubjectContainsWords', 'ExceptIfSubjectOrBodyContainsWords', 'ExceptIfHeaderContainsMessageHeader', 'ExceptIfHeaderContainsWords', 'ExceptIfAttachmentExtensionMatchesWords', 'ExceptIfSenderIpRanges', 'ExceptIfMessageTypeMatches',
            'SetSCL', 'PrependSubject', 'ApplyHtmlDisclaimerText', 'ApplyHtmlDisclaimerLocation', 'ApplyHtmlDisclaimerFallbackAction', 'SetHeaderName', 'SetHeaderValue', 'RemoveHeader', 'RejectMessageReasonText', 'RejectMessageEnhancedStatusCode', 'DeleteMessage', 'Quarantine', 'RedirectMessageTo', 'BlindCopyTo', 'AddToRecipients', 'CopyTo', 'ModerateMessageByUser', 'ModerateMessageByManager', 'GenerateIncidentReport', 'IncidentReportContent', 'ApplyRightsProtectionTemplate', 'RouteMessageOutboundConnector', 'RouteMessageOutboundRequireTls', 'ApplyOME', 'RemoveOME'
            PortableDrop = 'ApplyRightsProtectionTemplate', 'RouteMessageOutboundConnector', 'GenerateIncidentReport', 'ModerateMessageByUser', 'RedirectMessageTo', 'BlindCopyTo', 'AddToRecipients', 'CopyTo'; RecipientRule = $true }
        @{ Id = 'ExoRemoteDomain'; Title = 'Exchange: remote domains (automatic forwarding, replies, reports)'; Noun = 'RemoteDomain'; Order = 26; Risk = 'Medium'; CreateParams = @{ DomainName = 'DomainName' }
            Keep = 'DomainName', 'AutoForwardEnabled', 'AutoReplyEnabled', 'DeliveryReportEnabled', 'NDREnabled', 'AllowedOOFType', 'TNEFEnabled', 'CharacterSet', 'ContentType'; UpdateStrip = 'DomainName' }
        @{ Id = 'ExoDkim'; Title = 'Exchange: DKIM signing per domain'; Noun = 'DkimSigningConfig'; Order = 26; Risk = 'Medium'; NoCreate = $true; NoPortable = $true; Keep = 'Enabled' }
        @{ Id = 'ExoOrganization'; Title = 'Exchange: organisation settings (mailbox auditing, modern authentication, MailTips, customer lockbox)'; Noun = 'OrganizationConfig'; Kind = 'singleton'; Order = 20; Risk = 'Medium'
            Keep = 'AuditDisabled', 'OAuth2ClientProfileEnabled', 'MailTipsAllTipsEnabled', 'MailTipsExternalRecipientsTipsEnabled', 'MailTipsGroupMetricsEnabled', 'MailTipsLargeAudienceThreshold', 'CustomerLockBoxEnabled', 'FocusedInboxOn', 'SendFromAliasEnabled', 'ConnectorsEnabled', 'SmtpActionableMessagesEnabled' }
        @{ Id = 'ExoAuditLog'; Title = 'Microsoft 365 unified audit log'; Noun = 'AdminAuditLogConfig'; Kind = 'singleton'; Order = 20; Risk = 'High'; Keep = 'UnifiedAuditLogIngestionEnabled' }
        @{ Id = 'ExoOutboundConnector'; Title = 'Exchange: outbound connectors'; Noun = 'OutboundConnector'; Order = 26; Risk = 'High'; NoPortable = $true
            Keep = 'Enabled', 'ConnectorType', 'ConnectorSource', 'UseMXRecord', 'SmartHosts', 'RecipientDomains', 'TlsSettings', 'TlsDomain', 'IsTransportRuleScoped', 'RouteAllMessagesViaOnPremises', 'CloudServicesMailEnabled', 'Comment' }
        @{ Id = 'ExoInboundConnector'; Title = 'Exchange: inbound connectors'; Noun = 'InboundConnector'; Order = 26; Risk = 'High'; NoPortable = $true
            Keep = 'Enabled', 'ConnectorType', 'ConnectorSource', 'SenderDomains', 'SenderIPAddresses', 'RestrictDomainsToIPAddresses', 'RestrictDomainsToCertificate', 'RequireTls', 'TlsSenderCertificateName', 'CloudServicesMailEnabled', 'Comment' }
    ) | ForEach-Object {
        $h = $_; if (-not $h.Kind) { $h.Kind = 'collection' }; $h.Transport = 'exo'; $h.Key = 'Name'; $h.IdProp = 'Guid'; $h.Update = 'SET'; $h.Backup = $true; $h.Beta = $false
        [pscustomobject]$h
    }
}

# ---------- helpers ----------
function Test-AsoExtType($Type) { $Type -and $Type.PSObject.Properties['Transport'] -and [string]$Type.Transport -in 'exo', 'mde', 'gx' }
function Get-AsoExoNotAvailable([string]$Text) {
    # Microsoft's answer when the tenant has no licence for the cmdlet (for example no Defender for Office 365)
    $Text -match "(?i)is not recognized as|isn't recognized|not recognized as the name|is not available|CmdletAccessDenied|not within the user's RBAC|isn't within the scope|is not licensed|not have a license"
}
function ConvertTo-AsoExoValue($v) {
    # Exchange returns multi-valued properties as arrays of strings or as objects with a 'Name' / 'ToString'; store plain values
    if ($null -eq $v) { return $null }
    if ($v -is [string] -or $v -is [ValueType]) { return $v }
    if ($v -is [System.Collections.IEnumerable] -and $v -isnot [System.Collections.IDictionary]) { return , @(@($v) | ForEach-Object { ConvertTo-AsoExoValue $_ } | Where-Object { $null -ne $_ -and "$_" -ne '' } | Sort-Object { "$_" }) }
    if ($v.PSObject.Properties['Name']) { return [string]$v.Name }
    [string]$v
}
function Get-AsoTenantDomainTokens($Tenant) {
    $m = @{}
    $i = ''; try { $i = [string](Get-AsoInitialDomain $Tenant) } catch { }; if ($i) { $m[$i.ToLowerInvariant()] = '@initial' }
    $d = [string]$Tenant.DefaultDomain; if ($d) { $m[$d.ToLowerInvariant()] = '@default' }   # the default domain wins when both are the same
    $m
}

function ConvertTo-AsoExoProps {
    <# One Exchange object in snapshot shape. Portable: user / group references removed (note), the source tenant's own domains become tokens resolved in the target. #>
    param($Def, $Item, [string]$Mode, $Tenant)
    $props = [ordered]@{}; $notes = @(); $needs = $false
    foreach ($k in @($Def.Keep)) { if ($Item.PSObject.Properties[$k]) { $v = ConvertTo-AsoExoValue $Item.$k; if ($null -ne $v -and -not ($v -is [array] -and -not $v.Count) -and "$v" -ne '') { $props[$k] = $v } } }
    if ($Item.PSObject.Properties['IsDefault'] -and $Item.IsDefault) { $props['_default'] = $true }
    if ($Def.RuleNoun -and $Item.PSObject.Properties['_rule'] -and $Item._rule) {
        $r = [ordered]@{ Name = [string]$Item._rule.Name }
        foreach ($k in @($Def.RuleKeep)) { if ($Item._rule.PSObject.Properties[$k]) { $v = ConvertTo-AsoExoValue $Item._rule.$k; if ($null -ne $v -and -not ($v -is [array] -and -not $v.Count) -and "$v" -ne '') { $r[$k] = $v } } }
        $props['rule'] = $r
    }
    if ($Mode -eq 'Portable') {
        # priorities depend on the other rules of each tenant: a golden copy does not compare or force them
        if ($props.Contains('rule') -and $props['rule'].Contains('Priority')) { $props['rule'].Remove('Priority') }
        if ($Def.IsRule -and $props.Contains('Priority')) { $props.Remove('Priority') }
        foreach ($k in @($Def.PortableDrop | Where-Object { $_ })) { if ($props.Contains($k)) { $props.Remove($k); $notes += "$k left out (refers to the source tenant)." } }
        $tok = if ($Tenant) { Get-AsoTenantDomainTokens $Tenant } else { @{} }
        $fix = {
            param($h, [string[]]$People, [string[]]$Domains)
            $hadPeople = $false
            foreach ($k in $People) { if ($h.Contains($k)) { $h.Remove($k); $hadPeople = $true } }
            foreach ($k in $Domains) { if ($h.Contains($k)) { $h[$k] = @(@($h[$k]) | ForEach-Object { $x = ([string]$_).ToLowerInvariant(); if ($tok.ContainsKey($x)) { $tok[$x] } else { $_ } }) } }
            $hadPeople
        }
        $ppl = 'SentTo', 'SentToMemberOf', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'From', 'FromMemberOf', 'ExceptIfFrom', 'ExceptIfFromMemberOf'
        $dom = 'RecipientDomainIs', 'ExceptIfRecipientDomainIs', 'SenderDomainIs', 'ExceptIfSenderDomainIs'
        $target = if ($props.Contains('rule')) { $props['rule'] } elseif ($Def.IsRule) { $props } else { $null }
        if ($null -ne $target) {
            $had = & $fix $target $ppl $dom
            if ($had) {
                $notes += 'Users / groups the rule applied to were removed (they belong to the source tenant).'
                $scoped = @('RecipientDomainIs', 'SenderDomainIs', 'SentToScope', 'FromScope' | Where-Object { $target.Contains($_) }).Count
                if (-not $scoped -and -not $Def.RecipientRule) { $needs = $true; $notes += 'It only applied to specific users or groups: choose the recipients in the target before applying.' }
            }
        }
    }
    @{ Props = $props; Notes = $notes; Needs = $needs }
}

# ---------- read ----------
function Get-AsoExoObjects($Tenant, $Def) {
    $items = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Get-$($Def.Noun)" -Params $(if ($Def.Kind -eq 'singleton' -and $Def.Identity) { @{ Identity = [string]$Def.Identity } } else { @{} }))
    if ($Def.Filter) { $sb = [scriptblock]::Create([string]$Def.Filter); $items = @($items | Where-Object $sb) }
    if ($Def.RuleNoun) {
        $rules = @(); try { $rules = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Get-$($Def.RuleNoun)") } catch { if (-not (Get-AsoExoNotAvailable ([string]$_.Exception.Message))) { throw } }
        foreach ($i in $items) { $r = @($rules | Where-Object { [string]$_.($Def.PolicyParam) -eq [string]$i.Name }) | Select-Object -First 1; $i | Add-Member -NotePropertyName _rule -NotePropertyValue $r -Force }
    }
    if ($Def.Kind -eq 'singleton') { $items = @($items | Select-Object -First 1) }
    $items
}

function Get-AsoExtResources($Tenant, $Type) {
    switch ([string]$Type.Transport) {
        'exo' { return @(Get-AsoExoObjects $Tenant $Type) }
        'mde' { return @(Get-AsoMdeIndicators -Tenant $Tenant) }
        'gx' { return @(Get-AsoGxResources $Tenant $Type) }
    }
}

# ---------- write ----------
function Invoke-AsoExoCmd($Tenant, [string]$Cmdlet, [hashtable]$Params, [System.Collections.Generic.List[string]]$Skipped) {
    # A setting this tenant's licence does not offer ("A parameter cannot be found that matches parameter name 'X'") is left out and reported, the rest is still written.
    $p = @{}; foreach ($k in $Params.Keys) { $p[$k] = $Params[$k] }
    for ($i = 0; $i -lt 15; $i++) {
        try { return @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet $Cmdlet -Params $p) }
        catch {
            $m = [regex]::Match([string]$_.Exception.Message, "parameter (?:cannot be found that matches parameter )?name '([A-Za-z0-9]+)'")
            if ($m.Success -and $p.ContainsKey($m.Groups[1].Value) -and $m.Groups[1].Value -notin 'Identity', 'Name') { $p.Remove($m.Groups[1].Value); if ($Skipped) { $Skipped.Add($m.Groups[1].Value) }; continue }
            throw
        }
    }
}
function ConvertTo-AsoExoParams($Props, [string[]]$Strip = @()) {
    $p = @{}
    foreach ($k in @($Props.Keys)) {
        if ([string]$k -like '_*' -or $k -in 'rule', 'State' -or $k -in $Strip) { continue }
        $v = $Props[$k]; if ($v -is [System.Collections.IList]) { $v = @($v) }
        $p[[string]$k] = $v
    }
    $p
}
function Resolve-AsoExoDomainTokens($Tenant, $Props) {
    # '@default' / '@initial' (portable snapshots) -> the target's own domains
    $js = $Props | ConvertTo-Json -Depth 20
    if ($js -notmatch '"@(default|initial)"') { return $Props }
    $def = [string]$Tenant.DefaultDomain; $ini = ''; try { $ini = [string](Get-AsoInitialDomain $Tenant) } catch { }
    if (-not $def) { $def = $ini }
    ($js.Replace('"@default"', (ConvertTo-Json $def)).Replace('"@initial"', (ConvertTo-Json $ini))) | ConvertFrom-Json -AsHashtable
}

function Set-AsoExoObject {
    <# Creates or changes one Exchange object (policy + its rule, or a rule, or a singleton). Returns the names of settings this tenant does not support. #>
    param($Tenant, $Def, [string]$Name, $Props, [switch]$Create)
    $skipped = New-Object System.Collections.Generic.List[string]
    $Props = Resolve-AsoExoDomainTokens $Tenant $Props
    $p = ConvertTo-AsoExoParams $Props $(if ($Create) { @() } else { @($Def.UpdateStrip | Where-Object { $_ }) })
    $state = if ($Props.Contains('State')) { [string]$Props['State'] } else { '' }
    if ($Def.Kind -eq 'singleton') {
        if ($Def.Identity) { $p['Identity'] = [string]$Def.Identity }
        if ($p.Count -gt $(if ($Def.Identity) { 1 } else { 0 })) { [void](Invoke-AsoExoCmd $Tenant "Set-$($Def.Noun)" $p $skipped) }
        return @($skipped)
    }
    if ($Create) {
        $p['Name'] = $Name; if ($Def.IsRule) { $p.Remove('Priority') }   # a new rule goes last; its priority is set by the next compare / apply
        if ($Def.IsRule -and $state) { $p['Enabled'] = ($state -eq 'Enabled') }
        [void](Invoke-AsoExoCmd $Tenant "New-$($Def.Noun)" $p $skipped)
    } else {
        $p['Identity'] = $Name
        if ($p.Count -gt 1) { [void](Invoke-AsoExoCmd $Tenant "Set-$($Def.Noun)" $p $skipped) }
        if ($Def.IsRule -and $state) { [void](Invoke-AsoExoCmd $Tenant "$(if ($state -eq 'Enabled') { 'Enable' } else { 'Disable' })-$($Def.Noun)" @{ Identity = $Name } $skipped) }
    }
    if ($Def.RuleNoun -and $Props.Contains('rule') -and $Props['rule']) {
        $r = $Props['rule']; $rn = if ($r['Name']) { [string]$r['Name'] } else { $Name }
        $rp = ConvertTo-AsoExoParams $r @('Name')
        $exists = $false
        if (-not $Create) { try { $exists = [bool]@(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Get-$($Def.RuleNoun)" -Params @{ Identity = $rn }).Count } catch { $exists = $false } }
        if (-not @($rp.Keys | Where-Object { $_ -match 'SentTo|RecipientDomainIs|From|SenderDomainIs' }).Count) {
            # a rule needs recipients: all the target's accepted domains (the policy then covers the whole organisation, like the portal's "all recipients")
            $doms = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet 'Get-AcceptedDomain' | ForEach-Object { [string]$_.DomainName } | Where-Object { $_ })
            if ($doms.Count) { $rp[$(if ($Def.RuleNoun -like 'HostedOutbound*') { 'SenderDomainIs' } else { 'RecipientDomainIs' })] = $doms }
        }
        if ($exists) { $rp['Identity'] = $rn; [void](Invoke-AsoExoCmd $Tenant "Set-$($Def.RuleNoun)" $rp $skipped) }
        else { $rp.Remove('Priority'); $rp['Name'] = $rn; $rp[$Def.PolicyParam] = $Name; if ($r['State']) { $rp['Enabled'] = ([string]$r['State'] -eq 'Enabled') }; [void](Invoke-AsoExoCmd $Tenant "New-$($Def.RuleNoun)" $rp $skipped) }
        if ($exists -and $r['State']) { [void](Invoke-AsoExoCmd $Tenant "$(if ([string]$r['State'] -eq 'Enabled') { 'Enable' } else { 'Disable' })-$($Def.RuleNoun)" @{ Identity = $rn } $skipped) }
    }
    @($skipped)
}

function Invoke-AsoExtApply {
    <# One Missing / Drifted row of an Exchange or Defender for Endpoint type. Returns @{ Outcome; Detail; Action; Id; Created; Updated } (Created / Updated = restore point entries). #>
    param($Tenant, $Def, $Row, $Props, [string]$Mode, [switch]$WhatIf)
    $o = @{ Outcome = ''; Detail = ''; Action = ''; Id = [string]$Row.CurrentId; Created = $null; Updated = $null }
    $name = [string]$Row.Name
    if ($Def.Transport -eq 'mde') { return Invoke-AsoMdeApply -Tenant $Tenant -Row $Row -Props $Props -WhatIf:$WhatIf }
    if ($Def.Transport -eq 'gx') { return Invoke-AsoGxApply -Tenant $Tenant -Def $Def -Row $Row -Props $Props -WhatIf:$WhatIf }
    $isDefault = $Props.Contains('_default') -and $Props['_default']
    if ($Row.State -eq 'Missing') {
        if ($Def.NoCreate -or $isDefault -or $Def.Kind -eq 'singleton') {
            $o.Outcome = 'Skipped'
            $o.Detail = if ($Def.Id -in 'ExoPresetEop', 'ExoPresetAtp') { 'The preset security policy has never been turned on in this tenant. Turn it on once in Microsoft Defender > Email & collaboration > Policies > Preset security policies, then apply again.' } elseif ($Def.Id -eq 'ExoDkim') { 'DKIM for this domain needs the two CNAME records in DNS first (Microsoft Defender > Email authentication settings > DKIM).' } else { 'This object exists by default in every tenant and cannot be created.' }
            return $o
        }
        $o.Action = "New-$($Def.Noun)"
        if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = "Would create$(if ($Def.RuleNoun) { ' (with its rule)' })"; return $o }
        $sk = @(Set-AsoExoObject -Tenant $Tenant -Def $Def -Name $name -Props $Props -Create)
        $o.Outcome = 'Created'; $o.Detail = "Created$(if ($Def.RuleNoun) { ' with its rule' })$(if ($sk.Count) { '. Not available in this tenant (left out): ' + ($sk -join ', ') })"
        $o.Created = [ordered]@{ transport = 'exo'; type = $Def.Id; name = $name; id = $name; uri = "exo:$($Def.Noun)" }
        return $o
    }
    $o.Action = "Set-$($Def.Noun)"
    if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = "Would update $(@($Row.Diff).Count) setting(s)"; return $o }
    # the prior value, in the same shape, for Undo
    $cur = @(Get-AsoExoObjects $Tenant $Def | Where-Object { $Def.Kind -eq 'singleton' -or [string]$_.Name -eq $name -or [string]$_.Guid -eq [string]$Row.CurrentId }) | Select-Object -First 1
    $prior = if ($cur) { (ConvertTo-AsoExoProps -Def $Def -Item $cur -Mode 'Backup').Props } else { $null }
    $target = if ($cur -and $Def.Kind -ne 'singleton') { [string]$cur.Name } else { $name }
    $sk = @(Set-AsoExoObject -Tenant $Tenant -Def $Def -Name $target -Props $Props)
    $o.Outcome = 'Updated'; $o.Detail = "Updated $(@($Row.Diff).Count) setting(s)$(if ($sk.Count) { '. Not available in this tenant (left out): ' + ($sk -join ', ') })"
    if ($null -ne $prior) { $o.Updated = [ordered]@{ transport = 'exo'; type = $Def.Id; name = $target; id = [string]$Row.CurrentId; method = 'SET'; path = "exo:$($Def.Noun)"; prior = $prior } }
    $o
}

function Undo-AsoExtEntry {
    <# Reverts one restore-point entry of an Exchange / Defender for Endpoint type. Kind = created | updated. #>
    param($Tenant, $Entry, [ValidateSet('created', 'updated')][string]$Kind)
    $def = Get-AsoCloneType ([string]$Entry.type); if (-not $def) { throw "Unknown type $($Entry.type)." }
    if ($Entry.transport -eq 'mde') { return Undo-AsoMdeEntry -Tenant $Tenant -Entry $Entry -Kind $Kind }
    if ($Entry.transport -eq 'gx') { return Undo-AsoGxEntry -Tenant $Tenant -Entry $Entry -Kind $Kind }
    if ($Kind -eq 'updated') {
        $prior = $Entry.prior | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
        [void](Set-AsoExoObject -Tenant $Tenant -Def $def -Name ([string]$Entry.name) -Props $prior); return 'Reverted'
    }
    if ($def.RuleNoun) { try { [void](Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Remove-$($def.RuleNoun)" -Params @{ Identity = [string]$Entry.name; Confirm = $false }) } catch { if ([string]$_.Exception.Message -notmatch "(?i)couldn't be found|not found") { throw } } }
    try { [void](Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Remove-$($def.Noun)" -Params @{ Identity = [string]$Entry.name; Confirm = $false }) }
    catch { if ([string]$_.Exception.Message -match "(?i)couldn't be found|not found") { return 'AlreadyGone' }; throw }
    'Deleted'
}
