# Azure security checks for the basic assessment, done with Azure REST APIs only (Azure Resource Graph + Azure Resource Manager): no PowerShell modules, no console window.
# Customers without subscriptions are skipped.

function Invoke-AsoArmPost {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)]$Body)
    $h = @{ Authorization = "Bearer $(Get-AsoToken -Tenant $Tenant -Resource arm)" }
    Invoke-AsoHttp -Method POST -Uri $Uri -Headers $h -Body $Body
}

function Invoke-AsoResourceGraph {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string[]]$Subscriptions, [Parameter(Mandatory)][string]$Query)
    $rows = New-Object System.Collections.Generic.List[object]; $skip = $null
    do {
        $opt = @{ '$top' = 1000; resultFormat = 'objectArray' }; if ($skip) { $opt['$skipToken'] = $skip }
        $r = Invoke-AsoArmPost -Tenant $Tenant -Uri 'https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01' -Body @{ subscriptions = @($Subscriptions); query = $Query; options = $opt }
        foreach ($x in @($r.data)) { $rows.Add($x) }
        $skip = [string]$r.'$skipToken'
    } while ($skip -and $rows.Count -lt 20000)
    if ($skip) {
        # never a silent cut: the result is marked Partial (Add-AsoSafe) and the log says which query stopped early
        Write-AsoLog "Azure Resource Graph: stopped at $($rows.Count) rows for $($Tenant.DisplayName), more exist" 'WARN'
        if ($null -eq $script:AsoBatchFailures) { $script:AsoBatchFailures = New-Object System.Collections.Generic.List[string] }
        [void]$script:AsoBatchFailures.Add("Azure Resource Graph returned more than $($rows.Count) rows - only the first $($rows.Count) were checked")
    }
    $rows.ToArray()
}

function Get-AsoAzureNativeChecks {
    $b = { param($Type, $Cond, $Cur, $Where = '') "resources | where type =~ '$Type' $Where | extend ok = ($Cond), cur = tostring($Cur) | project id, name, subscriptionId, resourceGroup, ok, cur" }
    @(
        @{ Id = 'STO-01'; Area = 'Storage'; Name = 'Storage accounts require secure transfer (HTTPS)'; Sev = 'High'; Expect = 'true'; Q = (& $b 'microsoft.storage/storageaccounts' 'tobool(properties.supportsHttpsTrafficOnly) == true' 'properties.supportsHttpsTrafficOnly') }
        @{ Id = 'STO-02'; Area = 'Storage'; Name = 'Storage accounts block anonymous blob access'; Sev = 'High'; Expect = 'false'; Q = (& $b 'microsoft.storage/storageaccounts' 'tobool(properties.allowBlobPublicAccess) == false' 'properties.allowBlobPublicAccess') }
        @{ Id = 'STO-03'; Area = 'Storage'; Name = 'Storage accounts require TLS 1.2 or newer'; Sev = 'Medium'; Expect = 'TLS1_2'; Q = (& $b 'microsoft.storage/storageaccounts' "tostring(properties.minimumTlsVersion) in ('TLS1_2','TLS1_3')" 'properties.minimumTlsVersion') }
        @{ Id = 'STO-04'; Area = 'Storage'; Name = 'Storage account firewall denies traffic by default'; Sev = 'Medium'; Expect = 'Deny'; Q = (& $b 'microsoft.storage/storageaccounts' "tostring(properties.networkAcls.defaultAction) =~ 'Deny'" 'properties.networkAcls.defaultAction') }
        @{ Id = 'KV-01'; Area = 'Key Vault'; Name = 'Key vaults have purge protection'; Sev = 'Medium'; Expect = 'true'; Q = (& $b 'microsoft.keyvault/vaults' 'tobool(properties.enablePurgeProtection) == true' 'properties.enablePurgeProtection') }
        @{ Id = 'KV-02'; Area = 'Key Vault'; Name = 'Key vaults have soft delete'; Sev = 'Medium'; Expect = 'true'; Q = (& $b 'microsoft.keyvault/vaults' 'tobool(properties.enableSoftDelete) != false' 'properties.enableSoftDelete') }
        @{ Id = 'KV-03'; Area = 'Key Vault'; Name = 'Key vaults are not open to all networks'; Sev = 'Medium'; Expect = 'Disabled or Deny'; Q = (& $b 'microsoft.keyvault/vaults' "tostring(properties.publicNetworkAccess) =~ 'Disabled' or tostring(properties.networkAcls.defaultAction) =~ 'Deny'" 'coalesce(tostring(properties.publicNetworkAccess), tostring(properties.networkAcls.defaultAction))') }
        @{ Id = 'KV-04'; Area = 'Key Vault'; Name = 'Key vaults use Azure RBAC for access'; Sev = 'Low'; Expect = 'true'; Q = (& $b 'microsoft.keyvault/vaults' 'tobool(properties.enableRbacAuthorization) == true' 'properties.enableRbacAuthorization') }
        @{ Id = 'SQL-01'; Area = 'SQL'; Name = 'SQL servers have public network access disabled'; Sev = 'Medium'; Expect = 'Disabled'; Q = (& $b 'microsoft.sql/servers' "tostring(properties.publicNetworkAccess) =~ 'Disabled'" 'properties.publicNetworkAccess') }
        @{ Id = 'SQL-02'; Area = 'SQL'; Name = 'SQL servers require TLS 1.2 or newer'; Sev = 'Medium'; Expect = '1.2'; Q = (& $b 'microsoft.sql/servers' "tostring(properties.minimalTlsVersion) in ('1.2','1.3')" 'properties.minimalTlsVersion') }
        @{ Id = 'WEB-01'; Area = 'App Service'; Name = 'App Service apps accept HTTPS only'; Sev = 'High'; Expect = 'true'; Q = (& $b 'microsoft.web/sites' 'tobool(properties.httpsOnly) == true' 'properties.httpsOnly') }
        @{ Id = 'WEB-02'; Area = 'App Service'; Name = 'App Service apps require TLS 1.2 or newer'; Sev = 'Medium'; Expect = '1.2'; Q = (& $b 'microsoft.web/sites' "tostring(properties.siteConfig.minTlsVersion) in ('1.2','1.3')" 'properties.siteConfig.minTlsVersion' '| where isnotnull(properties.siteConfig.minTlsVersion)') }
        @{ Id = 'WEB-03'; Area = 'App Service'; Name = 'App Service apps do not allow plain FTP'; Sev = 'Medium'; Expect = 'Disabled or FtpsOnly'; Q = (& $b 'microsoft.web/sites' "tostring(properties.siteConfig.ftpsState) in ('Disabled','FtpsOnly')" 'properties.siteConfig.ftpsState' '| where isnotnull(properties.siteConfig.ftpsState)') }
        @{ Id = 'NET-01'; Area = 'Networking'; Name = 'No network security group rule exposes SSH / RDP / any port to the internet'; Sev = 'High'; Expect = 'no rule'; Violations = $true
            Q = "resources | where type =~ 'microsoft.network/networksecuritygroups' | mv-expand rule = properties.securityRules | extend p = rule.properties | where tostring(p.access) =~ 'Allow' and tostring(p.direction) =~ 'Inbound' and tostring(p.sourceAddressPrefix) in~ ('*','Internet','0.0.0.0/0','any') | extend dp = tostring(p.destinationPortRange), dps = tostring(p.destinationPortRanges) | where dp in ('*','22','3389') or dps has '`"22`"' or dps has '`"3389`"' or dps has '`"*`"' | project id, name = strcat(name, ' / ', tostring(rule.name)), subscriptionId, resourceGroup, ok = false, cur = strcat('inbound port ', iff(isnotempty(dp), dp, dps), ' from internet')" }
    )
}

function Invoke-AsoAzureNativeAssessment {
    param([Parameter(Mandatory)]$Tenant, $Config)
    $c = Get-AsoCustomer $Tenant.TenantId
    $res = New-AsoResult -Id 'AzureBaseline' -Title 'Azure security checks (native, via Azure APIs)' -Tenant $Tenant
    $subs = @($c.AzureSubscriptionIds | Where-Object { $_ }); if (-not $subs.Count) { return $null }
    $names = @{}; try { foreach ($s in @(Invoke-AsoArm -Tenant $Tenant -Path '/subscriptions' -ApiVersion '2022-12-01')) { $names[[string]$s.subscriptionId] = [string]$s.displayName } } catch { }
    $rows = New-Object System.Collections.Generic.List[object]; $errors = 0
    $add = { param($Chk, $Status, $Sub, $Name, $Cur, $Rid = '', $Rg = '') $rows.Add([pscustomobject]@{ ControlId = $Chk.Id; Status = $Status; Severity = $Chk.Sev; Area = $Chk.Area; ControlName = $Chk.Name; SubscriptionId = $Sub; SubscriptionName = $(if ($names[$Sub]) { $names[$Sub] } else { $Sub }); ResourceName = $Name; ResourceGroup = $Rg; ResourceId = $(if ($Rid) { $Rid } else { "/subscriptions/$Sub" }); ResourceType = $(if ($Rid -match '/providers/([^/]+/[^/]+)') { $Matches[1] } else { 'Subscription' }); CurrentValue = $Cur; ExpectedValue = $Chk.Expect }) }
    foreach ($chk in Get-AsoAzureNativeChecks) {
        try {
            $r = @(Invoke-AsoResourceGraph -Tenant $Tenant -Subscriptions $subs -Query $chk.Q)
            if ($chk.Violations) { if ($r.Count) { foreach ($x in $r) { & $add $chk 'NonCompliant' ([string]$x.subscriptionId) ([string]$x.name) ([string]$x.cur) ([string]$x.id) ([string]$x.resourceGroup) } } else { & $add $chk 'Compliant' $subs[0] '(no matching rule)' 'none' '' '' } }
            else { foreach ($x in $r) { & $add $chk $(if ($x.ok -eq $true) { 'Compliant' } else { 'NonCompliant' }) ([string]$x.subscriptionId) ([string]$x.name) ([string]$x.cur) ([string]$x.id) ([string]$x.resourceGroup) } }
        } catch { $errors++; Write-AsoLog "Azure check $($chk.Id) failed for $($Tenant.DisplayName): $($_.Exception.Message)" 'WARN' }
    }
    # Microsoft Defender for Cloud plans (Azure Resource Manager)
    $plans = @(@{ N = 'VirtualMachines'; Sev = 'High'; T = 'Defender for Servers' }, @{ N = 'StorageAccounts'; Sev = 'Medium'; T = 'Defender for Storage' }, @{ N = 'SqlServers'; Sev = 'Medium'; T = 'Defender for SQL' }, @{ N = 'KeyVaults'; Sev = 'Medium'; T = 'Defender for Key Vault' }, @{ N = 'AppServices'; Sev = 'Medium'; T = 'Defender for App Service' }, @{ N = 'Arm'; Sev = 'Medium'; T = 'Defender for Resource Manager' })
    foreach ($sub in $subs) {
        try {
            $pr = @(Invoke-AsoArm -Tenant $Tenant -Path "/subscriptions/$sub/providers/Microsoft.Security/pricings" -ApiVersion '2023-01-01'); $byName = @{}; foreach ($p in $pr) { $byName[[string]$p.name] = [string]$p.properties.pricingTier }
            foreach ($pl in $plans) { $chk = @{ Id = "MDC-$($pl.N)"; Area = 'Defender for Cloud'; Name = "$($pl.T) is turned on"; Sev = $pl.Sev; Expect = 'Standard' }; $tier = $byName[$pl.N]; if ($null -ne $tier) { & $add $chk $(if ($tier -eq 'Standard') { 'Compliant' } else { 'NonCompliant' }) $sub $names[$sub] $tier } }
        } catch { $errors++ }
        try {
            $ra = @(Invoke-AsoArm -Tenant $Tenant -Path "/subscriptions/$sub/providers/Microsoft.Authorization/roleAssignments" -ApiVersion '2022-04-01')
            $owners = @($ra | Where-Object { [string]$_.properties.roleDefinitionId -like '*8e3af657-a8ff-443c-a75c-2fe8c4bcb635' -and [string]$_.properties.principalType -eq 'User' -and [string]$_.properties.scope -eq "/subscriptions/$sub" }).Count
            $chk = @{ Id = 'IAM-01'; Area = 'Access'; Name = 'No more than 3 users hold Owner on the subscription'; Sev = 'Medium'; Expect = '3 or fewer' }; & $add $chk $(if ($owners -le 3) { 'Compliant' } else { 'NonCompliant' }) $sub $names[$sub] "$owners owner(s)"
        } catch { $errors++ }
    }
    $nc = @($rows | Where-Object Status -eq 'NonCompliant'); $cc = $rows.Count - $nc.Count
    $score = if ($rows.Count) { [math]::Round(100.0 * $cc / $rows.Count, 0) } else { $null }
    $res.Kpis.Add((New-AsoKpi 'score' 'Azure compliance score' $score $(if ($null -eq $score) { 'info' } elseif ($score -ge 80) { 'ok' } elseif ($score -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'compliantCount' 'Compliant checks' $cc 'info'))
    $res.Kpis.Add((New-AsoKpi 'nonCompliant' 'Non-compliant findings' $nc.Count $(if ($nc.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'subscriptions' 'Subscriptions checked' $subs.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'errors' 'Checks that could not run' $errors $(if ($errors) { 'warn' } else { 'ok' })))
    foreach ($grp in @($nc | Group-Object Area)) {
        $hi = @($grp.Group | Where-Object { $_.Severity -in 'High', 'Critical' }).Count
        $res.Findings.Add((New-AsoFinding -Severity $(if ($hi) { 'High' } else { 'Medium' }) -Title "Azure: $($grp.Name)" -Detail ((@($grp.Group | Select-Object -ExpandProperty ControlName -Unique | Select-Object -First 4)) -join '; ') -Count $grp.Count -Recommendation 'Fix these Azure settings (see the findings table); most are one-click portal settings.'))
    }
    if ($errors) { $res.Notes.Add("$errors check(s) could not be read (the signed-in account needs at least Reader on the subscriptions).") }
    $res.Notes.Add('Native Azure checks read Azure Resource Graph and Azure Resource Manager only (no PowerShell modules).')
    $res.Tables.Add((New-AsoTable 'findings' 'Azure findings' @((New-AsoCol ControlId 'Control'), (New-AsoCol Status 'Status' badge), (New-AsoCol Severity 'Severity' badge), (New-AsoCol Area 'Area'), (New-AsoCol ControlName 'Check'), (New-AsoCol SubscriptionName 'Subscription'), (New-AsoCol ResourceName 'Resource'), (New-AsoCol CurrentValue 'Current'), (New-AsoCol ExpectedValue 'Expected')) @($rows | Sort-Object @{e = { if ($_.Status -eq 'NonCompliant') { 0 } else { 1 } } }, @{e = { switch ($_.Severity) { 'High' { 0 } 'Medium' { 1 } default { 2 } } } } | Select-Object -First 3000)))
    $res
}
