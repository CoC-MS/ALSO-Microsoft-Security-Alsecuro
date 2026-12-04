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
        @{ Id = 'ExoTransportConfig'; Title = 'Exchange: SMTP AUTH (basic authentication for sending mail) for the organisation'; Noun = 'TransportConfig'; Kind = 'singleton'; Order = 20; Risk = 'Medium'; Keep = 'SmtpClientAuthenticationDisabled' }
        @{ Id = 'ExoExternalInOutlook'; Title = 'Exchange: "External" tag on e-mail from outside the organisation'; Noun = 'ExternalInOutlook'; Kind = 'singleton'; Order = 20; Risk = 'Low'; Keep = 'Enabled' }
        @{ Id = 'ExoOwaDefault'; Title = 'Exchange: Outlook on the web default policy (third-party file storage)'; Noun = 'OwaMailboxPolicy'; Kind = 'singleton'; Identity = 'OwaMailboxPolicy-Default'; Order = 20; Risk = 'Low'; Keep = 'AdditionalStorageProvidersAvailable' }
        @{ Id = 'ExoOutboundConnector'; Title = 'Exchange: outbound connectors'; Noun = 'OutboundConnector'; Order = 26; Risk = 'High'; NoPortable = $true
            Keep = 'Enabled', 'ConnectorType', 'ConnectorSource', 'UseMXRecord', 'SmartHosts', 'RecipientDomains', 'TlsSettings', 'TlsDomain', 'IsTransportRuleScoped', 'RouteAllMessagesViaOnPremises', 'CloudServicesMailEnabled', 'Comment' }
        @{ Id = 'ExoInboundConnector'; Title = 'Exchange: inbound connectors'; Noun = 'InboundConnector'; Order = 26; Risk = 'High'; NoPortable = $true
            Keep = 'Enabled', 'ConnectorType', 'ConnectorSource', 'SenderDomains', 'SenderIPAddresses', 'RestrictDomainsToIPAddresses', 'RestrictDomainsToCertificate', 'RequireTls', 'TlsSenderCertificateName', 'CloudServicesMailEnabled', 'Comment' }
        # ---- the built-in DEFAULT policies (Tenant-wide settings > Defender for Office 365 changes them; Clone & Backup already covers them through the policy types above, so no backup here)
        @{ Id = 'ExoDefaultAntiSpam'; Title = 'Defender for Office 365: default anti-spam policy'; Noun = 'HostedContentFilterPolicy'; Kind = 'singleton'; Identity = 'Default'; Order = 21; Risk = 'Medium'; NoBackup = $true; Keep = 'BulkThreshold', 'HighConfidencePhishAction', 'HighConfidenceSpamAction', 'PhishSpamAction', 'SpamZapEnabled', 'PhishZapEnabled' }
        @{ Id = 'ExoDefaultOutboundSpam'; Title = 'Defender for Office 365: default outbound anti-spam policy'; Noun = 'HostedOutboundSpamFilterPolicy'; Kind = 'singleton'; Identity = 'Default'; Order = 21; Risk = 'Medium'; NoBackup = $true; Keep = 'AutoForwardingMode' }
        @{ Id = 'ExoDefaultAntiPhish'; Title = 'Defender for Office 365: default anti-phishing policy'; Noun = 'AntiPhishPolicy'; Kind = 'singleton'; Identity = 'Office365 AntiPhish Default'; Order = 22; Risk = 'Medium'; NoBackup = $true
            Keep = 'EnableSpoofIntelligence', 'EnableFirstContactSafetyTips', 'EnableUnauthenticatedSender', 'EnableViaTag', 'HonorDmarcPolicy', 'EnableMailboxIntelligence', 'EnableMailboxIntelligenceProtection', 'MailboxIntelligenceProtectionAction', 'EnableOrganizationDomainsProtection', 'EnableSimilarUsersSafetyTips', 'EnableSimilarDomainsSafetyTips', 'EnableUnusualCharactersSafetyTips', 'PhishThresholdLevel' }
        @{ Id = 'ExoDefaultMalware'; Title = 'Defender for Office 365: default anti-malware policy'; Noun = 'MalwareFilterPolicy'; Kind = 'singleton'; Identity = 'Default'; Order = 22; Risk = 'Medium'; NoBackup = $true; Keep = 'EnableFileFilter', 'ZapEnabled' }
        @{ Id = 'ExoDefaultRemoteDomain'; Title = 'Exchange: default remote domain (automatic forwarding)'; Noun = 'RemoteDomain'; Kind = 'singleton'; Identity = 'Default'; Order = 26; Risk = 'Medium'; NoBackup = $true; Keep = 'AutoForwardEnabled' }
        # ---- Purview (Security & Compliance, same admin API and sign-in). Several rules per policy (Rules = 'many'); locations are changed with Add-/Remove- parameters.
        @{ Id = 'PvRetentionLabel'; Title = 'Purview: retention labels'; Noun = 'ComplianceTag'; Order = 30; Risk = 'Medium'; Pv = $true; Filter = '-not $_.Regulatory'
            Keep = 'Comment', 'Notes', 'RetentionAction', 'RetentionDuration', 'RetentionType', 'IsRecordLabel', 'ReviewerEmail', 'EventType'; PortableDrop = 'ReviewerEmail', 'EventType'; UpdateStrip = 'IsRecordLabel', 'RetentionType' }
        @{ Id = 'PvSensitivityLabel'; Title = 'Purview: sensitivity labels'; Noun = 'Label'; Order = 31; Risk = 'Medium'; Pv = $true; Special = 'label'; Key = 'ClonePath'; Filter = '-not [string]$_.ParentId'
            Keep = 'DisplayName', 'Tooltip', 'Comment', 'ContentType', 'Disabled' }
        @{ Id = 'PvSensitivitySubLabel'; Title = 'Purview: sensitivity sublabels'; Noun = 'Label'; Order = 32; Risk = 'Medium'; Pv = $true; Special = 'label'; Key = 'ClonePath'; Filter = '[string]$_.ParentId'
            Keep = 'DisplayName', 'Tooltip', 'Comment', 'ContentType', 'Disabled' }
        @{ Id = 'PvLabelPolicy'; Title = 'Purview: sensitivity label policies (publishing, default label, mandatory labelling)'; Noun = 'LabelPolicy'; Order = 33; Risk = 'High'; Pv = $true; Special = 'labelpolicy'
            Keep = 'Comment', 'ExchangeLocation', 'ExchangeLocationException', 'ModernGroupLocation', 'ModernGroupLocationException' }
        @{ Id = 'PvRetentionPolicy'; Title = 'Purview: retention policies (with their rules)'; Noun = 'RetentionCompliancePolicy'; RuleNoun = 'RetentionComplianceRule'; Rules = 'many'; RuleParent = 'Policy', 'ParentPolicyName'; Order = 34; Risk = 'High'; Pv = $true
            Filter = '-not $_.RestrictiveRetention'
            Keep = 'Comment', 'Enabled', 'ExchangeLocation', 'ExchangeLocationException', 'SharePointLocation', 'SharePointLocationException', 'OneDriveLocation', 'OneDriveLocationException', 'ModernGroupLocation', 'ModernGroupLocationException', 'TeamsChannelLocation', 'TeamsChannelLocationException', 'TeamsChatLocation', 'TeamsChatLocationException', 'PublicFolderLocation'
            RuleKeep = 'Comment', 'Disabled', 'RetentionDuration', 'RetentionComplianceAction', 'ExpirationDateOption', 'RetentionDurationDisplayHint', 'ContentMatchQuery', 'PublishComplianceTag', 'ApplyComplianceTag' }
        @{ Id = 'PvDlpPolicy'; Title = 'Purview: data loss prevention (DLP) policies (with all their rules)'; Noun = 'DlpCompliancePolicy'; RuleNoun = 'DlpComplianceRule'; Rules = 'many'; RuleParent = 'ParentPolicyName', 'Policy'; Order = 35; Risk = 'High'; Pv = $true
            Keep = 'Comment', 'Mode', 'ExchangeLocation', 'SharePointLocation', 'SharePointLocationException', 'OneDriveLocation', 'OneDriveLocationException', 'TeamsLocation', 'TeamsLocationException', 'EndpointDlpLocation', 'EndpointDlpLocationException', 'OnPremisesScannerDlpLocation', 'ThirdPartyAppDlpLocation', 'PowerBIDlpLocation'
            RuleKeep = 'Comment', 'Disabled', 'ContentContainsSensitiveInformation', 'ExceptIfContentContainsSensitiveInformation', 'AccessScope', 'ExceptIfAccessScope', 'BlockAccess', 'BlockAccessScope', 'NotifyUser', 'NotifyUserType', 'NotifyPolicyTipCustomText', 'NotifyEmailCustomText', 'NotifyAllowOverride', 'NotifyOverrideRequirements', 'GenerateIncidentReport', 'IncidentReportContent', 'GenerateAlert', 'ReportSeverityLevel', 'ContentPropertyContainsWords', 'ContentExtensionMatchesWords', 'DocumentIsPasswordProtected', 'DocumentIsUnsupported', 'ProcessingLimitExceeded', 'StopPolicyProcessing', 'RecipientDomainIs', 'ExceptIfRecipientDomainIs', 'EndpointDlpRestrictions', 'RestrictBrowserAccess'
            RuleRaw = 'ContentContainsSensitiveInformation', 'ExceptIfContentContainsSensitiveInformation', 'EndpointDlpRestrictions' }
    ) | ForEach-Object {
        $h = $_; if (-not $h.Kind) { $h.Kind = 'collection' }; $h.Transport = 'exo'; if (-not $h.Key) { $h.Key = 'Name' }; $h.IdProp = 'Guid'; $h.Update = 'SET'; $h.Backup = -not $h.NoBackup; $h.Beta = $false
        [pscustomobject]$h
    }
}

# ---------- helpers ----------
$script:AsoPvDefaultName = '^(Default (DLP )?policy\b|Default policy for|DSPM for AI|Microsoft )'
function Get-AsoPvLocKeys($Def) { @($Def.Keep | Where-Object { $_ -match 'Location(Exception)?$' }) }
function Get-AsoPvLabelIndex($Tenant) {
    # every label of the tenant: name / guid / immutable id -> 'Parent/Child' path (paths are what a golden copy stores, the target resolves them to its own labels)
    $all = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet 'Get-Label')
    $byId = @{}; foreach ($l in $all) { foreach ($k in @($l.Guid, $l.ImmutableId, $l.Name, $l.Identity) | Where-Object { $_ }) { $byId[([string]$k).ToLowerInvariant()] = $l } }
    $path = @{}; $toPath = @{}
    foreach ($l in $all) {
        $dn = if ([string]$l.DisplayName) { [string]$l.DisplayName } else { [string]$l.Name }
        $pp = ''; if ([string]$l.ParentId) { $par = $byId[([string]$l.ParentId).ToLowerInvariant()]; if ($par) { $pp = $(if ([string]$par.DisplayName) { [string]$par.DisplayName } else { [string]$par.Name }) } }
        $pth = if ($pp) { "$pp/$dn" } else { $dn }; $path[$l] = $pth
        foreach ($k in @($l.Guid, $l.ImmutableId, $l.Name, $l.Identity) | Where-Object { $_ }) { $toPath[([string]$k).ToLowerInvariant()] = $pth }
    }
    $fromPath = @{}; foreach ($l in $all) { $fromPath[$path[$l].ToLowerInvariant()] = $l }
    @{ All = $all; ToPath = $toPath; FromPath = $fromPath; Path = $path }
}
function ConvertFrom-AsoLabelActions($Item) {
    # Get-Label returns content marking / encryption as JSON 'LabelActions'; New-Label / Set-Label take them as parameters
    $p = [ordered]@{}; $notes = @()
    foreach ($a in @($Item.LabelActions)) {
        if (-not $a) { continue }
        $o = $null; try { $o = if ($a -is [string]) { $a | ConvertFrom-Json } else { $a } } catch { continue }
        $set = @{}; foreach ($x in @($o.Settings)) { if ($x) { $set[([string]$x.Key).ToLowerInvariant()] = [string]$x.Value } }
        if ($set['disabled'] -eq 'true') { continue }
        $type = ([string]$o.Type).ToLowerInvariant(); $sub = ([string]$o.SubType).ToLowerInvariant()
        if ($type -eq 'applycontentmarking' -and $sub -in 'header', 'footer') {
            $pre = 'ApplyContentMarking' + $(if ($sub -eq 'header') { 'Header' } else { 'Footer' })
            $p["${pre}Enabled"] = $true
            foreach ($m in @(@('text', 'Text'), @('fontsize', 'FontSize'), @('fontcolor', 'FontColor'), @('alignment', 'Alignment'), @('margin', 'Margin'))) { if ($set.ContainsKey($m[0])) { $p["$pre$($m[1])"] = $set[$m[0]] } }
        } elseif ($type -eq 'applywatermarking') {
            $p['ApplyWaterMarkingEnabled'] = $true
            foreach ($m in @(@('text', 'Text'), @('fontsize', 'FontSize'), @('fontcolor', 'FontColor'), @('layout', 'Layout'))) { if ($set.ContainsKey($m[0])) { $p["ApplyWaterMarking$($m[1])"] = $set[$m[0]] } }
        } elseif ($type -eq 'encrypt') {
            $p['EncryptionEnabled'] = $true
            $pt = $set['protectiontype']; if ($pt) { $p['EncryptionProtectionType'] = switch ($pt.ToLowerInvariant()) { 'template' { 'Template' } 'userdefined' { 'UserDefined' } 'removeprotection' { 'RemoveProtection' } default { $pt } } }
            foreach ($m in @(@('contentexpiredondateindaysornever', 'EncryptionContentExpiredOnDateInDaysOrNever'), @('offlineaccessdays', 'EncryptionOfflineAccessDays'), @('donotforward', 'EncryptionDoNotForward'), @('encryptonly', 'EncryptionEncryptOnly'), @('promptuser', 'EncryptionPromptUser'))) { if ($set.ContainsKey($m[0]) -and $set[$m[0]] -ne '') { $v = $set[$m[0]]; if ($v -in 'true', 'false') { $v = ($v -eq 'true') }; $p[$m[1]] = $v } }
            if ($set['rightsdefinitions']) { try { $p['EncryptionRightsDefinitions'] = @(@($set['rightsdefinitions'] | ConvertFrom-Json) | ForEach-Object { [ordered]@{ Identity = [string]$_.Identity; Rights = [string]$_.Rights } } | Sort-Object { $_.Identity }) } catch { $notes += 'The encryption permissions could not be read; set them in Purview.' } }
            if ($set['doublekeyencryptionurl']) { $notes += 'Double Key Encryption is not copied.' }
        } elseif ($type) { $notes += "Label setting '$type' is not copied (set it in Purview)." }
    }
    @{ Props = $p; Notes = $notes }
}
function ConvertTo-AsoPvRightsString($v) { if ($v -is [string]) { return $v }; (@($v) | ForEach-Object { "$([string]$_['Identity']):$([string]$_['Rights'])" }) -join ';' }
function ConvertTo-AsoRawValue($v) { if ($null -eq $v) { return $null }; if ($v -is [string] -or $v -is [ValueType]) { return $v }; try { , ($v | ConvertTo-Json -Depth 20 -Compress | ConvertFrom-Json -AsHashtable) } catch { [string]$v } }

function Get-AsoExoArea([string]$Id) {
    # Exchange (Exo*) types belong to two products: email threat protection (anti-spam / phish / malware, Safe Links / Attachments, quarantine, presets, DKIM) is Defender for Office 365; the rest is Exchange Online
    if ($Id -match '^Exo(Default)?(AntiSpam|OutboundSpam|AntiPhish|AntiMalware|Malware|SafeLinks|SafeAttachment|Quarantine|AtpGlobal|Preset|ConnectionFilter|Dkim)') { 'Defender for Office 365' } else { 'Exchange Online' }
}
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
    if ($Def.Pv -and [string]$Item.Name -match $script:AsoPvDefaultName) { $props['_default'] = $true }   # Microsoft's own default policies: compared, never created
    if ($Def.Special -eq 'label') {
        $props['_name'] = [string]$Item.Name
        if ($Item.PSObject.Properties['_parentPath'] -and $Item._parentPath) { $props['_parent'] = [string]$Item._parentPath }
        $la = ConvertFrom-AsoLabelActions $Item; foreach ($k in $la.Props.Keys) { $props[$k] = $la.Props[$k] }; $notes += $la.Notes
    }
    if ($Def.Special -eq 'labelpolicy' -and $Item.PSObject.Properties['_labelPaths']) {
        $props['Labels'] = @($Item._labelPaths)
        if ($Item._settings -and $Item._settings.Count) { $props['AdvancedSettings'] = $Item._settings }
    }
    if ($Def.Rules -eq 'many' -and $Item.PSObject.Properties['_rules']) {
        $rl = New-Object System.Collections.Generic.List[object]
        foreach ($ru in @($Item._rules | Sort-Object { [string]$_.Name })) {
            $r = [ordered]@{ Name = [string]$ru.Name }
            foreach ($k in @($Def.RuleKeep)) { if ($ru.PSObject.Properties[$k]) { $v = if ($k -in @($Def.RuleRaw)) { ConvertTo-AsoRawValue $ru.$k } else { ConvertTo-AsoExoValue $ru.$k }; if ($null -ne $v -and -not ($v -is [array] -and -not $v.Count) -and "$v" -ne '') { $r[$k] = $v } } }
            $rl.Add($r)
        }
        $props['rules'] = $rl.ToArray()
    }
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
        if ($Def.Pv) {
            # locations: 'All' is portable; named mailboxes, sites, groups and devices belong to the source tenant
            foreach ($k in (Get-AsoPvLocKeys $Def)) {
                if (-not $props.Contains($k)) { continue }
                $vals = @($props[$k]); $keep = @($vals | Where-Object { [string]$_ -eq 'All' })
                if ($k -like '*Exception') { $keep = @() }
                if ($keep.Count -ne $vals.Count) { $notes += "$k`: specific users / sites / groups of the source tenant left out$(if (-not $keep.Count -and $k -notlike '*Exception') { ' - choose them in Purview after applying' })." }
                if ($keep.Count) { $props[$k] = $keep } else { $props.Remove($k) }
            }
            if ($props.Contains('rules')) {
                foreach ($r in @($props['rules'])) { foreach ($k in 'NotifyUser', 'GenerateIncidentReport', 'GenerateAlert') { if ($r.Contains($k)) { $all = @($r[$k]); $kp = @($all | Where-Object { [string]$_ -notmatch '@' }); if ($kp.Count -ne $all.Count) { $notes += "Rule '$($r['Name'])': e-mail addresses in $k left out." }; if ($kp.Count) { $r[$k] = $kp } else { $r.Remove($k) } } } }
            }
            if ($props.Contains('EncryptionRightsDefinitions')) {
                $rd = @(); foreach ($e in @($props['EncryptionRightsDefinitions'])) { $id = ([string]$e['Identity']).ToLowerInvariant(); if ($tok.ContainsKey($id)) { $rd += [ordered]@{ Identity = $tok[$id]; Rights = [string]$e['Rights'] } } elseif ($id -match '@') { $notes += "Encryption permission for '$($e['Identity'])' left out (a person or group of the source tenant)." } else { $rd += $e } }
                if ($rd.Count) { $props['EncryptionRightsDefinitions'] = $rd } else { $props.Remove('EncryptionRightsDefinitions'); if ([string]$props['EncryptionProtectionType'] -eq 'Template') { $needs = $true; $notes += 'Encryption only granted rights to people of the source tenant: choose who gets access in the target before applying.' } }
            }
        }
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
    if ($Def.Special -eq 'label' -or $Def.Special -eq 'labelpolicy') {
        $ix = Get-AsoPvLabelIndex $Tenant
        if ($Def.Special -eq 'label') { $items = @($ix.All); foreach ($l in $items) { $pth = $ix.Path[$l]; $l | Add-Member -NotePropertyName ClonePath -NotePropertyValue $pth -Force; $l | Add-Member -NotePropertyName _parentPath -NotePropertyValue $(if ($pth -match '/') { ($pth -split '/', 2)[0] } else { '' }) -Force } }
        else {
            foreach ($i in $items) {
                $lp = @(@($i.Labels) + @($i.ScopedLabels) | Where-Object { $_ } | ForEach-Object { $k = ([string]$_).ToLowerInvariant(); if ($ix.ToPath.ContainsKey($k)) { $ix.ToPath[$k] } else { [string]$_ } } | Select-Object -Unique | Sort-Object)
                $i | Add-Member -NotePropertyName _labelPaths -NotePropertyValue $lp -Force
                $st = [ordered]@{}
                foreach ($sx in @($i.Settings) | Sort-Object) { $m = [regex]::Match([string]$sx, '^\[\s*([^,\]]+)\s*,\s*(.*?)\s*\]$'); if ($m.Success) { $k = $m.Groups[1].Value.Trim(); $v = $m.Groups[2].Value.Trim(); $lk = $v.ToLowerInvariant(); if ($k -match '(?i)defaultlabel' -and $ix.ToPath.ContainsKey($lk)) { $v = 'label:' + $ix.ToPath[$lk] }; $st[$k] = $v } }
                $i | Add-Member -NotePropertyName _settings -NotePropertyValue $st -Force
            }
        }
    }
    if ($Def.Filter) { $sb = [scriptblock]::Create([string]$Def.Filter); $items = @($items | Where-Object $sb) }
    if ($Def.Noun -eq 'RemoteDomain') { foreach ($i in $items) { if (([string]$i.DomainName -eq '*' -or [string]$i.Name -eq 'Default') -and -not $i.IsDefault) { $i | Add-Member -NotePropertyName IsDefault -NotePropertyValue $true -Force } } }   # the built-in '*' remote domain: compared, never created, never listed for deletion
    if ($Def.Rules -eq 'many') {
        $rules = @(); try { $rules = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Get-$($Def.RuleNoun)") } catch { if (-not (Get-AsoExoNotAvailable ([string]$_.Exception.Message))) { throw } }
        foreach ($i in $items) { $ids = @([string]$i.Name, [string]$i.Guid, [string]$i.Identity, [string]$i.ExchangeObjectId) | Where-Object { $_ }; $rs = @($rules | Where-Object { $r = $_; @($Def.RuleParent | Where-Object { [string]$r.$_ -and [string]$r.$_ -in $ids }).Count }); $i | Add-Member -NotePropertyName _rules -NotePropertyValue $rs -Force }
    } elseif ($Def.RuleNoun) {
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

$script:AsoExoRulesMade = @()   # names of rules created while UPDATING a policy (Invoke-AsoExtApply records them for Undo)
function Set-AsoExoObject {
    <# Creates or changes one Exchange object (policy + its rule, or a rule, or a singleton). Returns the names of settings this tenant does not support. #>
    param($Tenant, $Def, [string]$Name, $Props, [switch]$Create)
    $skipped = New-Object System.Collections.Generic.List[string]
    $Props = Resolve-AsoExoDomainTokens $Tenant $Props
    if ($Def.Pv) { return @(Set-AsoPvObject -Tenant $Tenant -Def $Def -Name $Name -Props $Props -Create:$Create -Skipped $skipped) }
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
        if ($Def.CreateParams) {
            # New-<Noun> only takes a few parameters (New-RemoteDomain: Name, DomainName): create with those (CreateParams = cmdlet parameter -> stored property), set the rest afterwards
            $np = @{ Name = $Name }; foreach ($k in @($Def.CreateParams.Keys)) { $src = [string]$Def.CreateParams[$k]; if ($p.ContainsKey($src)) { $np[[string]$k] = $p[$src] } }
            [void](Invoke-AsoExoCmd $Tenant "New-$($Def.Noun)" $np $skipped)
            $sp = @{ Identity = $Name }; foreach ($k in @($p.Keys)) { if ($k -ne 'Name' -and $k -notin @($Def.CreateParams.Values) -and $k -notin @($Def.UpdateStrip)) { $sp[$k] = $p[$k] } }
            if ($sp.Count -gt 1) { [void](Invoke-AsoExoCmd $Tenant "Set-$($Def.Noun)" $sp $skipped) }
        } else { [void](Invoke-AsoExoCmd $Tenant "New-$($Def.Noun)" $p $skipped) }
    } else {
        $p['Identity'] = $Name
        if ($p.Count -gt 1) { [void](Invoke-AsoExoCmd $Tenant "Set-$($Def.Noun)" $p $skipped) }
        if ($Def.IsRule -and $state) { [void](Invoke-AsoExoCmd $Tenant "$(if ($state -eq 'Enabled') { 'Enable' } else { 'Disable' })-$($Def.Noun)" @{ Identity = $Name } $skipped) }
    }
    if ($Def.RuleNoun -and $Props.Contains('rule') -and $Props['rule']) {
      try {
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
        else { $rp.Remove('Priority'); $rp['Name'] = $rn; $rp[$Def.PolicyParam] = $Name; if ($r['State']) { $rp['Enabled'] = ([string]$r['State'] -eq 'Enabled') }; [void](Invoke-AsoExoCmd $Tenant "New-$($Def.RuleNoun)" $rp $skipped); if (-not $Create) { $script:AsoExoRulesMade += $rn } }   # a rule made while UPDATING a policy: recorded, so Undo removes it
        if ($exists -and $r['State']) { [void](Invoke-AsoExoCmd $Tenant "$(if ([string]$r['State'] -eq 'Enabled') { 'Enable' } else { 'Disable' })-$($Def.RuleNoun)" @{ Identity = $rn } $skipped) }
      } catch {
        # the policy was created a moment ago but its rule failed: remove the policy again, so no orphan is left behind that no restore point knows about
        if (-not $Create) { throw }
        $err = [string]$_.Exception.Message
        try { [void](Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Remove-$($Def.Noun)" -Params @{ Identity = $Name; Confirm = $false }) }
        catch { throw "The policy '$Name' was created but its rule could not be ($err), and the policy could not be removed again ($($_.Exception.Message)): remove it by hand in the portal." }
        throw "The rule could not be created, so the new policy '$Name' was removed again: $err"
      }
    }
    @($skipped)
}

function Set-AsoPvObject {
    <# Purview objects: locations through Add-/Remove- parameters, labels by path, several rules per policy. #>
    param($Tenant, $Def, [string]$Name, $Props, [switch]$Create, [System.Collections.Generic.List[string]]$Skipped)
    $locKeys = Get-AsoPvLocKeys $Def
    $p = ConvertTo-AsoExoParams $Props $(if ($Create) { @('Labels', 'AdvancedSettings') } else { @($Def.UpdateStrip | Where-Object { $_ }) + @('Labels', 'AdvancedSettings') + $locKeys })
    if ($p.Contains('EncryptionRightsDefinitions')) { $p['EncryptionRightsDefinitions'] = ConvertTo-AsoPvRightsString $p['EncryptionRightsDefinitions'] }
    if ($Def.Noun -eq 'RetentionCompliancePolicy' -and $p.ContainsKey('Enabled') -and $Create) { $en = $p['Enabled']; $p.Remove('Enabled') } else { $en = $null }
    $ix = $null; if ($Def.Special) { $ix = Get-AsoPvLabelIndex $Tenant }
    $resolveLabel = { param([string]$pth) $l = $ix.FromPath[$pth.ToLowerInvariant()]; if (-not $l) { throw "Label '$pth' is not in this tenant yet - apply the sensitivity labels first, then this policy." }; $l }
    if ($Def.Special -eq 'labelpolicy') {
        if ($Props.Contains('AdvancedSettings') -and $Props['AdvancedSettings']) { $as = @{}; foreach ($k in @($Props['AdvancedSettings'].Keys)) { $v = [string]$Props['AdvancedSettings'][$k]; if ($v -like 'label:*') { $v = [string](& $resolveLabel $v.Substring(6)).Guid }; $as[[string]$k] = $v }; $p['AdvancedSettings'] = $as }
    }
    $cur = $null
    if (-not $Create) { $cur = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Get-$($Def.Noun)" -Params @{ Identity = $Name }) | Select-Object -First 1 }
    if ($Create) {
        if ($Def.Special -eq 'label') { $p['Name'] = $(if ($Props['_name']) { [string]$Props['_name'] } else { $Name }); if ($Props['_parent']) { $p['ParentId'] = [string](& $resolveLabel ([string]$Props['_parent'])).Guid }; if (-not $p['DisplayName']) { $p['DisplayName'] = ($Name -split '/')[-1] }; if (-not $p['Tooltip']) { $p['Tooltip'] = $p['DisplayName'] } }
        else { $p['Name'] = $Name }
        if ($Def.Special -eq 'labelpolicy' -and $Props.Contains('Labels')) { $p['Labels'] = @(@($Props['Labels']) | ForEach-Object { [string](& $resolveLabel ([string]$_)).Name }) }
        [void](Invoke-AsoExoCmd $Tenant "New-$($Def.Noun)" $p $Skipped)
        if ($null -ne $en -and -not $en) { [void](Invoke-AsoExoCmd $Tenant "Set-$($Def.Noun)" @{ Identity = $Name; Enabled = $false } $Skipped) }
    } else {
        $p['Identity'] = $Name
        foreach ($k in $locKeys) {
            if (-not $Props.Contains($k) -and $Props.Contains('_noLoc')) { continue }
            $want = @(@($Props[$k]) | Where-Object { $_ } | ForEach-Object { [string]$_ }); $have = @(@($cur.$k) | Where-Object { $_ } | ForEach-Object { [string](ConvertTo-AsoExoValue $_) })
            $add = @($want | Where-Object { $_ -notin $have }); $rem = @($have | Where-Object { $_ -notin $want })
            if ($add.Count) { $p["Add$k"] = $add }; if ($rem.Count -and $Props.Contains($k)) { $p["Remove$k"] = $rem }
        }
        if ($Def.Special -eq 'labelpolicy' -and $Props.Contains('Labels')) {
            $want = @(@($Props['Labels']) | ForEach-Object { [string](& $resolveLabel ([string]$_)).Name })
            $have = @(@($cur.Labels) | Where-Object { $_ } | ForEach-Object { $k = ([string]$_).ToLowerInvariant(); $l = $null; if ($ix.ToPath.ContainsKey($k)) { $l = $ix.FromPath[$ix.ToPath[$k].ToLowerInvariant()] }; if ($l) { [string]$l.Name } else { [string]$_ } })
            $add = @($want | Where-Object { $_ -notin $have }); $rem = @($have | Where-Object { $_ -notin $want })
            if ($add.Count) { $p['AddLabels'] = $add }; if ($rem.Count) { $p['RemoveLabels'] = $rem }
        }
        if ($p.Count -gt 1) { [void](Invoke-AsoExoCmd $Tenant "Set-$($Def.Noun)" $p $Skipped) }
    }
    if ($Def.Rules -eq 'many' -and $Props.Contains('rules')) {
        $have = @(); if (-not $Create) { $ids = @($Name, [string]$cur.Guid, [string]$cur.Identity) | Where-Object { $_ }; $have = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Get-$($Def.RuleNoun)" | Where-Object { $r = $_; @($Def.RuleParent | Where-Object { [string]$r.$_ -and [string]$r.$_ -in $ids }).Count } | ForEach-Object { [string]$_.Name }) }
        foreach ($r in @($Props['rules'])) {
            $rn = [string]$r['Name']; $rp = ConvertTo-AsoExoParams $r @('Name')
            if ($rn -in $have) { $rp['Identity'] = $rn; [void](Invoke-AsoExoCmd $Tenant "Set-$($Def.RuleNoun)" $rp $Skipped) }
            else { $rp['Name'] = $rn; $rp['Policy'] = $Name; [void](Invoke-AsoExoCmd $Tenant "New-$($Def.RuleNoun)" $rp $Skipped); if (-not $Create) { $script:AsoExoRulesMade += $rn } }
        }
    }
    @($Skipped)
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
            if ($Def.Pv -and $isDefault) { $o.Detail = 'Microsoft default policy: Microsoft creates it in the tenant itself (for example when DSPM for AI or device onboarding is turned on). It is compared, never created.'; return $o }
            $o.Detail = if ($Def.Id -in 'ExoPresetEop', 'ExoPresetAtp') { 'The preset security policy has never been turned on in this tenant. Turn it on once in Microsoft Defender > Email & collaboration > Policies > Preset security policies, then apply again.' } elseif ($Def.Id -eq 'ExoDkim') { 'DKIM for this domain needs the two CNAME records in DNS first (Microsoft Defender > Email authentication settings > DKIM).' } else { 'This object exists by default in every tenant and cannot be created.' }
            return $o
        }
        $o.Action = "New-$($Def.Noun)"
        if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = "Would create$(if ($Def.RuleNoun) { ' (with its rule)' })"; return $o }
        $cn = if ($Def.Special -eq 'label' -and $Props['_name']) { [string]$Props['_name'] } else { $name }   # a label is created under its own name; the row key is its path
        try { $sk = @(Set-AsoExoObject -Tenant $Tenant -Def $Def -Name $name -Props $Props -Create) }
        catch {
            # Purview: New-<policy> went through but a later step (its rules, a setting) failed - the object exists now: put it in the restore point so Undo can remove it
            if (-not $Def.Pv) { throw }
            $err = Get-AsoErrText $_; $there = $false
            try { $there = [bool]@(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Get-$($Def.Noun)" -Params @{ Identity = $cn }).Count } catch { $there = $false }
            if (-not $there) { throw }
            $o.Outcome = 'Failed'; $o.Detail = "Only partly created: $err The $($Def.Noun) itself was created and is recorded in the restore point - Undo removes it, or apply again to finish it."
            $o.Created = [ordered]@{ transport = 'exo'; type = $Def.Id; name = $cn; id = $cn; uri = "exo:$($Def.Noun)" }
            return $o
        }
        $o.Outcome = 'Created'; $o.Detail = "Created$(if ($Def.Rules -eq 'many') { ' with ' + @($Props['rules']).Count + ' rule(s)' } elseif ($Def.RuleNoun) { ' with its rule' })$(if ($sk.Count) { '. Not available in this tenant (left out): ' + ($sk -join ', ') })"
        $o.Created = [ordered]@{ transport = 'exo'; type = $Def.Id; name = $cn; id = $cn; uri = "exo:$($Def.Noun)" }
        if ($Def.RuleNoun -and $Def.Rules -ne 'many' -and $Props.Contains('rule') -and $Props['rule']) { $o.Created['rule'] = $(if ($Props['rule']['Name']) { [string]$Props['rule']['Name'] } else { $name }) }   # Undo removes the rule by ITS name (it can differ from the policy's)
        return $o
    }
    $o.Action = "Set-$($Def.Noun)"
    if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = "Would update $(@($Row.Diff).Count) setting(s)"; return $o }
    # the prior value, in the same shape, for Undo
    $cur = @(Get-AsoExoObjects $Tenant $Def | Where-Object { $Def.Kind -eq 'singleton' -or [string]$_.Name -eq $name -or [string]$_.Guid -eq [string]$Row.CurrentId }) | Select-Object -First 1
    $prior = if ($cur) { (ConvertTo-AsoExoProps -Def $Def -Item $cur -Mode 'Backup').Props } else { $null }
    $target = if ($cur -and $Def.Kind -ne 'singleton') { [string]$cur.Name } else { $name }
    # settings this update fills that were EMPTY before (text, lists, Purview locations): not in the prior value, so Undo empties them again
    $unset = @(); if ($null -ne $prior) { $unset = @($Props.Keys | Where-Object { $k = [string]$_; $k -notlike '_*' -and $k -notin 'rule', 'rules', 'State', 'Labels', 'AdvancedSettings' -and -not $prior.Contains($k) -and ($Props[$k] -is [string] -or $Props[$k] -is [System.Collections.IList]) -and @($Props[$k] | Where-Object { $_ }).Count } | ForEach-Object { [string]$_ }) }
    $script:AsoExoRulesMade = @(); $failed = $null
    try { $sk = @(Set-AsoExoObject -Tenant $Tenant -Def $Def -Name $target -Props $Props) } catch { $failed = $_ }
    $made = @($script:AsoExoRulesMade | Where-Object { $_ } | Select-Object -Unique); $script:AsoExoRulesMade = @()
    # recorded even when a later step failed: what was changed or created up to then can still be undone
    if ($null -ne $prior) { $o.Updated = [ordered]@{ transport = 'exo'; type = $Def.Id; name = $target; id = [string]$Row.CurrentId; method = 'SET'; path = "exo:$($Def.Noun)"; prior = $prior; priorUnset = $unset; rulesCreated = $made } }
    if ($failed) { $o.Outcome = 'Failed'; $o.Detail = "Only partly updated: $(Get-AsoErrText $failed) What was changed is recorded in the restore point - Undo puts it back."; return $o }
    $o.Outcome = 'Updated'; $o.Detail = "Updated $(@($Row.Diff).Count) setting(s)$(if ($made.Count) { "; created the rule(s) $($made -join ', ')" })$(if ($sk.Count) { '. Not available in this tenant (left out): ' + ($sk -join ', ') })"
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
        [void](Set-AsoExoObject -Tenant $Tenant -Def $def -Name ([string]$Entry.name) -Props $prior)
        $notes = @()
        # rules that the update created are removed again
        $made = @(); if ($Entry.PSObject.Properties['rulesCreated']) { $made = @($Entry.rulesCreated | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
        foreach ($rn in $made) { try { [void](Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Remove-$($def.RuleNoun)" -Params @{ Identity = $rn; Confirm = $false }) } catch { if ([string]$_.Exception.Message -notmatch "(?i)couldn't be found|not found") { $notes += "the rule '$rn' that the change created could not be removed ($(Get-AsoErrText $_))" } } }
        # settings that were empty before are emptied again, in their own call (a refusal never hides that the saved values are back)
        $pu = @(); if ($Entry.PSObject.Properties['priorUnset']) { $pu = @($Entry.priorUnset | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
        if ($pu.Count) {
            try {
                if ($def.Pv) { $lk = @(Get-AsoPvLocKeys $def); $cl = @{ _clear = $true }; foreach ($k in $pu) { $cl[$k] = $(if ($k -in $lk) { , @() } else { $null }) }; [void](Set-AsoExoObject -Tenant $Tenant -Def $def -Name ([string]$Entry.name) -Props $cl) }
                else { $cp = @{}; foreach ($k in $pu) { $cp[$k] = $null }; if ($def.Kind -ne 'singleton') { $cp['Identity'] = [string]$Entry.name } elseif ($def.Identity) { $cp['Identity'] = [string]$def.Identity }; $skc = New-Object System.Collections.Generic.List[string]; [void](Invoke-AsoExoCmd $Tenant "Set-$($def.Noun)" $cp $skc) }
            } catch { $notes += "these were empty before and could not be emptied again: $($pu -join ', ') ($(Get-AsoErrText $_))" }
        }
        if ($notes.Count) { $script:AsoUndoNote = "The saved values are back, but $($notes -join '; '). Fix that in the portal."; return 'Partial' }
        return 'Reverted'
    }
    $ruleGone = @()
    if ($def.RuleNoun -and $def.Rules -ne 'many') {
        # the rule's own name: remembered in the entry, else the rule that points at this policy (portal-made rules are often named differently), else the policy name
        $rns = @(); if ($Entry.PSObject.Properties['rule'] -and $Entry.rule) { $rns = @([string]$Entry.rule) }
        else { try { $rns = @(Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Get-$($def.RuleNoun)" | Where-Object { [string]$_.($def.PolicyParam) -eq [string]$Entry.name } | ForEach-Object { [string]$_.Name } | Where-Object { $_ }) } catch { }; if (-not $rns.Count) { $rns = @([string]$Entry.name) } }
        foreach ($rn in $rns) { try { [void](Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Remove-$($def.RuleNoun)" -Params @{ Identity = $rn; Confirm = $false }); $ruleGone += $rn } catch { if ([string]$_.Exception.Message -notmatch "(?i)couldn't be found|not found") { throw } } }
    }
    try { [void](Invoke-AsoComplianceCmd -Tenant $Tenant -Cmdlet "Remove-$($def.Noun)" -Params @{ Identity = [string]$Entry.name; Confirm = $false }) }
    catch {
        if ([string]$_.Exception.Message -match "(?i)couldn't be found|not found") { return 'AlreadyGone' }
        if ($ruleGone.Count) { throw "PartialRemove: the rule '$($ruleGone -join ', ')' was removed, but the policy '$($Entry.name)' could not be: $($_.Exception.Message)" }   # the caller keeps its saved copy
        throw
    }
    'Deleted'
}
