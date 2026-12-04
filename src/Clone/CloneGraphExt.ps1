# Clone & Backup: Graph areas that need their own read / write calls (transport 'gx'):
#  - Intune security baselines and endpoint security policies on the legacy templates (deviceManagement/intents)
#  - Intune custom ADMX files (imported administrative templates)
#  - Entra collaboration restrictions (allow / block list of invitation domains) - best effort, Microsoft has no documented API

function Get-AsoGxCloneTypes {
    @(
        @{ Id = 'AdmxUpload'; Title = 'Intune custom ADMX files (imported administrative templates)'; List = '/deviceManagement/groupPolicyUploadedDefinitionFiles'; Key = 'fileName'; Order = 6; Risk = 'Low' }
        @{ Id = 'IntuneIntent'; Title = 'Intune security baselines and endpoint security (legacy templates)'; List = '/deviceManagement/intents'; Key = 'displayName'; Order = 6; Risk = 'Medium' }
        @{ Id = 'CollaborationRestrictions'; Title = 'External collaboration: allowed / blocked invitation domains'; Kind = 'singleton'; List = '/legacy/policies'; Key = 'id'; Order = 3; Risk = 'Medium' }
    ) | ForEach-Object {
        $h = $_; if (-not $h.Kind) { $h.Kind = 'collection' }; $h.Transport = 'gx'; $h.Backup = $true; $h.Beta = $true
        [pscustomobject]$h
    }
}

$script:AsoCollabPortal = 'Entra admin center > External Identities > External collaboration settings > Collaboration restrictions'

# ---------- read ----------
function Get-AsoGxResources($Tenant, $Type) {
    switch ([string]$Type.Id) {
        'IntuneIntent' {
            $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/intents' -Beta)
            foreach ($i in $items) { if ($i) { $i | Add-Member -NotePropertyName settings -NotePropertyValue @(Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/intents/$($i.id)/settings" -Beta) -Force } }
            return @($items | Where-Object { $_ })
        }
        'AdmxUpload' {
            $items = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/deviceManagement/groupPolicyUploadedDefinitionFiles' -Beta)
            # the list leaves out the file content: every file is read on its own
            return @(foreach ($i in $items) { if (-not $i) { continue }; $f = Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/groupPolicyUploadedDefinitionFiles/$($i.id)?`$expand=groupPolicyOperations" -Beta; if ($f) { $f } else { $i } })
        }
        'CollaborationRestrictions' { return @(Get-AsoCollabPolicy $Tenant) }
    }
}

function Get-AsoCollabPolicy($Tenant) {
    # the B2B management policy lives in the legacy policy store (beta /legacy/policies); its definition is a JSON string
    try { $all = @(Invoke-AsoGraph -Tenant $Tenant -Uri '/legacy/policies' -Beta) }
    catch {
        $sc = Get-AsoStatusCode $_
        if ($sc -in 400, 403, 404, 501) { throw "ApiNotAvailable: Microsoft does not expose the collaboration restrictions through its API for this tenant ($sc). Check them in $script:AsoCollabPortal." }
        throw
    }
    $p = @($all | Where-Object { $_ -and [string]$_.type -eq 'B2BManagementPolicy' }) | Select-Object -First 1
    $def = $null; if ($p -and @($p.definition).Count) { try { $def = [string](@($p.definition)[0]) | ConvertFrom-Json -AsHashtable } catch { $def = $null } }
    $inv = $null; if ($def -and $def['B2BManagementPolicy'] -and $def['B2BManagementPolicy']['InvitationsAllowedAndBlockedDomainsPolicy']) { $inv = $def['B2BManagementPolicy']['InvitationsAllowedAndBlockedDomainsPolicy'] }
    [pscustomobject]@{
        id = $(if ($p) { [string]$p.id } else { '' })
        allowedDomains = @($(if ($inv -and $inv['AllowedDomains']) { @($inv['AllowedDomains']) }) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -Unique)
        blockedDomains = @($(if ($inv -and $inv['BlockedDomains']) { @($inv['BlockedDomains']) }) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -Unique)
        _definition = $def
    }
}

function ConvertTo-AsoGxProps {
    param($Def, $Item, [string]$Mode)
    $notes = @()
    switch ([string]$Def.Id) {
        'IntuneIntent' {
            $set = [ordered]@{}
            foreach ($s in @($Item.settings | Where-Object { $_ -and $_.definitionId } | Sort-Object definitionId)) { $set[[string]$s.definitionId] = [ordered]@{ type = [string]$s.'@odata.type'; valueJson = [string]$s.valueJson } }
            $p = [ordered]@{ displayName = [string]$Item.displayName; description = [string]$Item.description; templateId = [string]$Item.templateId; settings = $set }
            if ($Mode -ne 'Portable' -and $Item.roleScopeTagIds) { $p['roleScopeTagIds'] = @($Item.roleScopeTagIds) }
            return @{ Props = $p; Notes = $notes; Needs = $false }
        }
        'AdmxUpload' {
            $langs = @(@($Item.groupPolicyUploadedLanguageFiles) | Where-Object { $_ -and $_.languageCode } | Sort-Object languageCode | ForEach-Object {
                    [ordered]@{ fileName = [string]$_.fileName; languageCode = [string]$_.languageCode; content = [string]$_.content; sha256 = (Get-AsoB64Hash ([string]$_.content)) } })
            $p = [ordered]@{ fileName = [string]$Item.fileName; defaultLanguageCode = [string]$Item.defaultLanguageCode
                content = [string]$Item.content; sha256 = (Get-AsoB64Hash ([string]$Item.content)); languageFiles = $langs }
            if (-not $Item.content) { $notes += 'Microsoft did not return the file content: this ADMX file can be compared but not restored - upload it again in Intune > Devices > Configuration > Import ADMX.' }
            return @{ Props = $p; Notes = $notes; Needs = $false }
        }
        'CollaborationRestrictions' {
            $p = [ordered]@{ allowedDomains = @($Item.allowedDomains); blockedDomains = @($Item.blockedDomains) }
            return @{ Props = $p; Notes = $notes; Needs = $false }
        }
    }
}
function Get-AsoB64Hash([string]$B64) {
    if (-not $B64) { return '' }
    $sha = [Security.Cryptography.SHA256]::Create(); try { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($B64))) -replace '-', '').Substring(0, 16).ToLowerInvariant() } finally { $sha.Dispose() }
}

# ---------- write ----------
function ConvertTo-AsoIntentSettings($Settings) {
    $h = $Settings; if ($h -isnot [System.Collections.IDictionary]) { $h = $h | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable }
    @(foreach ($k in @($h.Keys)) { $v = $h[$k]; @{ '@odata.type' = [string]$v['type']; definitionId = [string]$k; valueJson = [string]$v['valueJson'] } })
}
function Set-AsoIntent($Tenant, [string]$Id, $Props) {
    [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "/deviceManagement/intents/$Id" -Body @{ displayName = [string]$Props['displayName']; description = [string]$Props['description'] } -Write -Beta)
    $s = @(ConvertTo-AsoIntentSettings $Props['settings'])
    if ($s.Count) { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/deviceManagement/intents/$Id/updateSettings" -Body @{ settings = $s } -Write -Beta) }
}
function Wait-AsoAdmxAvailable($Tenant, [string]$Id) {
    # Intune processes an uploaded ADMX file in the background; templates that use it only work once it is 'available'
    for ($i = 0; $i -lt 20; $i++) {
        $f = Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/groupPolicyUploadedDefinitionFiles/$Id" -Beta
        $st = [string]$f.status
        if ($st -eq 'available' -or -not $st) { return 'available' }
        if ($st -match '(?i)failed') { throw "Intune could not process the ADMX file (status: $st). Check that its ADML language file matches and that any ADMX it depends on is uploaded first." }
        if ($script:AsoHttpHandler) { break }; Start-Sleep -Seconds 3
    }
    $st
}
function ConvertTo-AsoAdmxBody($Props, [switch]$Version) {
    $langs = @(@($Props['languageFiles']) | Where-Object { $_ } | ForEach-Object { @{ fileName = [string]$_['fileName']; languageCode = [string]$_['languageCode']; content = [string]$_['content'] } })
    if (-not [string]$Props['content']) { throw 'This backup has no ADMX file content (Microsoft did not return it when the backup was made). Upload the file again in Intune > Devices > Configuration > Import ADMX.' }
    if ($Version) { return @{ content = [string]$Props['content']; groupPolicyUploadedLanguageFiles = $langs } }
    @{ fileName = [string]$Props['fileName']; defaultLanguageCode = [string]$Props['defaultLanguageCode']; content = [string]$Props['content']; groupPolicyUploadedLanguageFiles = $langs }
}
function Set-AsoCollabPolicy($Tenant, $Props) {
    $cur = Get-AsoCollabPolicy $Tenant
    $def = if ($cur._definition) { $cur._definition } else { @{} }
    if (-not $def['B2BManagementPolicy']) { $def['B2BManagementPolicy'] = @{} }
    $allow = @(@($Props['allowedDomains']) | Where-Object { $_ }); $block = @(@($Props['blockedDomains']) | Where-Object { $_ })
    if ($allow.Count -and $block.Count) { throw 'Collaboration restrictions can either allow only some domains or block some domains, not both.' }
    if ($allow.Count -or $block.Count) { $def['B2BManagementPolicy']['InvitationsAllowedAndBlockedDomainsPolicy'] = $(if ($allow.Count) { @{ AllowedDomains = $allow } } else { @{ BlockedDomains = $block } }) }
    else { $def['B2BManagementPolicy'].Remove('InvitationsAllowedAndBlockedDomainsPolicy') }
    $json = $def | ConvertTo-Json -Depth 20 -Compress
    try {
        if ($cur.id) { [void](Invoke-AsoGraph -Tenant $Tenant -Method PATCH -Uri "/legacy/policies/$($cur.id)" -Body @{ definition = @($json) } -Write -Beta) }
        else { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri '/legacy/policies' -Body @{ displayName = 'B2BManagementPolicy'; type = 'B2BManagementPolicy'; isOrganizationDefault = $true; definition = @($json) } -Write -Beta) }
    } catch {
        $sc = Get-AsoStatusCode $_
        if ($sc -in 400, 403, 404, 405, 501) { throw "Microsoft does not allow changing the collaboration restrictions through its API for this tenant ($sc). Change them in $script:AsoCollabPortal." }
        throw
    }
}

function Resolve-AsoGpoIngested($Tenant, $Values) {
    <# Administrative templates built on a custom (uploaded) ADMX: the definition and presentation ids are different in every tenant.
       Re-maps them to the target's ids by 'category > name (class)' and the setting label. Built-in definitions are the same everywhere and stay. #>
    $vals = @($Values | Where-Object { $_ })
    if (-not $vals.Count) { return , @() }
    try { $defs = @(Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/groupPolicyDefinitions?`$filter=policyType eq 'admxIngested'&`$select=id,displayName,categoryPath,classType" -Beta) } catch { return , $vals }
    $defs = @($defs | Where-Object { $_ -and $_.id }); if (-not $defs.Count) { return , $vals }
    $ids = @{}; $byName = @{}; foreach ($d in $defs) { $ids[[string]$d.id] = $true; $byName["$($d.categoryPath) > $($d.displayName) ($($d.classType))"] = [string]$d.id }
    , @(foreach ($v in $vals) {
            $defId = [string]$v.definitionId; $nm = [string]$v.name
            if ($ids.ContainsKey($defId) -or -not $byName.ContainsKey($nm) -or $byName[$nm] -eq $defId) { $v; continue }
            $new = $byName[$nm]; $labels = @{}
            try { foreach ($p in @(Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/groupPolicyDefinitions/$new/presentations?`$select=id,label" -Beta)) { if ($p) { $labels[[string]$p.label] = [string]$p.id } } } catch { }
            $pvs = @(foreach ($pv in @($v.presentationValues)) { if (-not $pv) { continue }; $c = $pv | ConvertTo-Json -Depth 20 | ConvertFrom-Json; if ($labels.ContainsKey([string]$pv.label)) { $c.presentationId = $labels[[string]$pv.label] }; $c })
            [pscustomobject][ordered]@{ definitionId = $new; name = $nm; enabled = [bool]$v.enabled; presentationValues = $pvs }
        })
}

function Invoke-AsoGxApply {
    param($Tenant, $Def, $Row, $Props, [switch]$WhatIf)
    $o = @{ Outcome = ''; Detail = ''; Action = ''; Id = [string]$Row.CurrentId; Created = $null; Updated = $null }
    $name = [string]$Row.Name
    switch ([string]$Def.Id) {
        'CollaborationRestrictions' {
            $o.Action = 'PATCH legacy B2BManagementPolicy'
            if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = "Would set the collaboration restrictions (best effort: Microsoft has no documented API; if it refuses, change them in $script:AsoCollabPortal)"; return $o }
            $cur = Get-AsoCollabPolicy $Tenant; $prior = (ConvertTo-AsoGxProps -Def $Def -Item $cur).Props
            Set-AsoCollabPolicy $Tenant $Props
            $o.Outcome = 'Updated'; $o.Detail = 'Collaboration restrictions updated'
            $o.Updated = [ordered]@{ transport = 'gx'; type = $Def.Id; name = $name; id = [string]$cur.id; method = 'PATCH'; path = 'gx:CollaborationRestrictions'; prior = $prior }
            return $o
        }
        'IntuneIntent' {
            if ($Row.State -eq 'Missing') {
                $o.Action = 'POST createInstance'
                if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = 'Would create (unassigned)'; return $o }
                $tpl = [string]$Props['templateId']; if (-not $tpl) { throw 'The snapshot has no template id for this policy.' }
                $body = @{ displayName = [string]$Props['displayName']; description = [string]$Props['description']; settingsDelta = @(ConvertTo-AsoIntentSettings $Props['settings']) }
                if ($Props['roleScopeTagIds']) { $body['roleScopeTagIds'] = @($Props['roleScopeTagIds']) }
                try { $new = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/deviceManagement/templates/$tpl/createInstance" -Body $body -Write -Beta }
                catch { if ((Get-AsoStatusCode $_) -in 400, 404) { throw "Intune refused to create it from template $tpl - Microsoft may have retired this baseline version for new policies. Create it from the current version in Intune > Endpoint security > Security baselines. ($(Get-AsoErrText $_))" }; throw }
                $o.Id = [string]$new.id; $o.Outcome = 'Created'; $o.Detail = 'Created (unassigned)'
                $o.Created = [ordered]@{ transport = 'gx'; type = $Def.Id; name = $name; id = [string]$new.id; uri = '/deviceManagement/intents' }
                return $o
            }
            $o.Action = 'POST updateSettings'
            if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = "Would update $(@($Row.Diff).Count) setting(s)"; return $o }
            $cur = @(Get-AsoGxResources $Tenant $Def | Where-Object { [string]$_.id -eq [string]$Row.CurrentId }) | Select-Object -First 1
            $prior = if ($cur) { (ConvertTo-AsoGxProps -Def $Def -Item $cur -Mode 'Backup').Props } else { $null }
            Set-AsoIntent $Tenant ([string]$Row.CurrentId) $Props
            $o.Outcome = 'Updated'; $o.Detail = "Updated $(@($Row.Diff).Count) setting(s)"
            if ($prior) { $o.Updated = [ordered]@{ transport = 'gx'; type = $Def.Id; name = $name; id = [string]$Row.CurrentId; method = 'POST'; path = "/deviceManagement/intents/$($Row.CurrentId)"; prior = $prior } }
            return $o
        }
        'AdmxUpload' {
            if ($Row.State -eq 'Missing') {
                $o.Action = 'POST groupPolicyUploadedDefinitionFiles'
                if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = 'Would upload the ADMX / ADML files'; return $o }
                $new = Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri '/deviceManagement/groupPolicyUploadedDefinitionFiles' -Body (ConvertTo-AsoAdmxBody $Props) -Write -Beta
                $o.Id = [string]$new.id
                $o.Created = [ordered]@{ transport = 'gx'; type = $Def.Id; name = $name; id = [string]$new.id; uri = '/deviceManagement/groupPolicyUploadedDefinitionFiles' }
                # the file exists from here on: a failed wait still returns its restore-point entry, so Undo can remove it
                try { $st = Wait-AsoAdmxAvailable $Tenant ([string]$new.id) } catch { $o.Outcome = 'Failed'; $o.Detail = "Uploaded, but Intune did not accept it: $(Get-AsoErrText $_) The file is recorded in the restore point - Undo removes it."; return $o }
                $o.Outcome = 'Created'; $o.Detail = $(if ($st -eq 'available') { 'Uploaded and processed by Intune' } else { "Uploaded; Intune is still processing it (status: $st) - templates that use it may need a second apply" })
                return $o
            }
            $o.Action = 'POST uploadNewVersion'
            if ($WhatIf) { $o.Outcome = 'WhatIf'; $o.Detail = 'Would upload the saved version of the file'; return $o }
            $cur = Invoke-AsoGraph -Tenant $Tenant -Uri "/deviceManagement/groupPolicyUploadedDefinitionFiles/$($Row.CurrentId)" -Beta
            $prior = if ($cur -and $cur.content) { (ConvertTo-AsoGxProps -Def $Def -Item $cur).Props } else { $null }
            [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/deviceManagement/groupPolicyUploadedDefinitionFiles/$($Row.CurrentId)/uploadNewVersion" -Body (ConvertTo-AsoAdmxBody $Props -Version) -Write -Beta)
            [void](Wait-AsoAdmxAvailable $Tenant ([string]$Row.CurrentId))
            $o.Outcome = 'Updated'; $o.Detail = "Uploaded the saved version$(if (-not $prior) { ' (the previous version could not be read, so Undo cannot bring it back)' })"
            if ($prior) { $o.Updated = [ordered]@{ transport = 'gx'; type = $Def.Id; name = $name; id = [string]$Row.CurrentId; method = 'POST'; path = "/deviceManagement/groupPolicyUploadedDefinitionFiles/$($Row.CurrentId)"; prior = $prior } }
            return $o
        }
    }
}

function Undo-AsoGxEntry {
    param($Tenant, $Entry, [string]$Kind)
    $prior = if ($Entry.PSObject.Properties['prior']) { $Entry.prior | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable } else { $null }
    switch ([string]$Entry.type) {
        'CollaborationRestrictions' { Set-AsoCollabPolicy $Tenant $prior; return 'Reverted' }
        'IntuneIntent' {
            if ($Kind -eq 'updated') { Set-AsoIntent $Tenant ([string]$Entry.id) $prior; return 'Reverted' }
            try { [void](Invoke-AsoGraph -Tenant $Tenant -Method DELETE -Uri "/deviceManagement/intents/$($Entry.id)" -Write -Beta) } catch { if ((Get-AsoStatusCode $_) -eq 404) { return 'AlreadyGone' }; throw }
            return 'Deleted'
        }
        'AdmxUpload' {
            if ($Kind -eq 'updated') { [void](Invoke-AsoGraph -Tenant $Tenant -Method POST -Uri "/deviceManagement/groupPolicyUploadedDefinitionFiles/$($Entry.id)/uploadNewVersion" -Body (ConvertTo-AsoAdmxBody $prior -Version) -Write -Beta); return 'Reverted' }
            try { [void](Invoke-AsoGraph -Tenant $Tenant -Method DELETE -Uri "/deviceManagement/groupPolicyUploadedDefinitionFiles/$($Entry.id)" -Write -Beta) } catch { if ((Get-AsoStatusCode $_) -eq 404) { return 'AlreadyGone' }; throw }
            return 'Deleted'
        }
    }
    throw "Unknown type $($Entry.type)."
}
