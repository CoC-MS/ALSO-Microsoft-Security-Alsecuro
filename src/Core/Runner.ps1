# Assessment registry + multi-tenant runner + background job plumbing (keeps the GUI responsive).

function Get-AsoAssessmentCatalog {
    @(
        [pscustomobject]@{ Id = 'EnterpriseApps'; Title = 'Enterprise applications'; Fn = 'Invoke-AsoEnterpriseAppsAssessment'; Icon = 'Apps' }
        [pscustomobject]@{ Id = 'Roles'; Title = 'Admin roles & PIM'; Fn = 'Invoke-AsoRolesAssessment'; Icon = 'Roles' }
        [pscustomobject]@{ Id = 'AuthMethods'; Title = 'Authentication methods'; Fn = 'Invoke-AsoAuthMethodsAssessment'; Icon = 'Auth' }
        [pscustomobject]@{ Id = 'InactiveUsers'; Title = 'Inactive users'; Fn = 'Invoke-AsoInactiveUsersAssessment'; Icon = 'Users' }
        [pscustomobject]@{ Id = 'SitesGroups'; Title = 'Sites & groups'; Fn = 'Invoke-AsoSitesGroupsAssessment'; Icon = 'Sites' }
        [pscustomobject]@{ Id = 'Devices'; Title = 'Devices'; Fn = 'Invoke-AsoDevicesAssessment'; Icon = 'Devices' }
        [pscustomobject]@{ Id = 'ConditionalAccess'; Title = 'Conditional Access'; Fn = 'Invoke-AsoConditionalAccessAssessment'; Icon = 'CA' }
        [pscustomobject]@{ Id = 'TenantSettings'; Title = 'Tenant-wide settings'; Fn = 'Invoke-AsoTenantSettingsAssessment'; Icon = 'Settings' }
        [pscustomobject]@{ Id = 'Licensing'; Title = 'Licensing and recommended packages'; Fn = 'Invoke-AsoLicensingAssessment'; Icon = 'Lic' }
        [pscustomobject]@{ Id = 'SecurityAlerts'; Title = 'Defender alerts'; Fn = 'Invoke-AsoSecurityAlertsAssessment'; Icon = 'Alerts' }
        [pscustomobject]@{ Id = 'SecureScore'; Title = 'Microsoft Secure Score'; Fn = 'Invoke-AsoSecureScoreAssessment'; Icon = 'Score' }
        [pscustomobject]@{ Id = 'Vulnerabilities'; Title = 'Vulnerabilities (Defender)'; Fn = 'Invoke-AsoVulnerabilitiesAssessment'; Icon = 'Vuln' }
        [pscustomobject]@{ Id = 'UsersInventory'; Title = 'Users, licences & risk'; Fn = 'Invoke-AsoUsersInventoryAssessment'; Icon = 'Users' }
        [pscustomobject]@{ Id = 'Guests'; Title = 'Guest users'; Fn = 'Invoke-AsoGuestsAssessment'; Icon = 'Users' }
        [pscustomobject]@{ Id = 'IntuneConfig'; Title = 'Intune policies, apps & Autopilot'; Fn = 'Invoke-AsoIntuneConfigAssessment'; Icon = 'Devices' }
        [pscustomobject]@{ Id = 'Exchange'; Title = 'Exchange Online & Defender for Office 365'; Fn = 'Invoke-AsoExchangeAssessment'; Icon = 'Mail' }
        [pscustomobject]@{ Id = 'Purview'; Title = 'Purview (labels, DLP, retention, audit)'; Fn = 'Invoke-AsoPurviewAssessment'; Icon = 'Data' }
        [pscustomobject]@{ Id = 'Defender'; Title = 'Defender for Endpoint (indicators, onboarding)'; Fn = 'Invoke-AsoDefenderAssessment'; Icon = 'Alerts' }
        [pscustomobject]@{ Id = 'DriftWatch'; Title = 'Drift watch (approved baseline)'; Fn = 'Invoke-AsoDriftWatchAssessment'; Icon = 'Settings' }
    )
}

function Get-AsoAllResultIds {
    # Assessments run by the app + results imported from the console tools (Azure baseline).
    @((Get-AsoAssessmentCatalog | ForEach-Object { $_.Id }) + 'AzureBaseline', 'SecurityAssessment', 'GoldenDrift', 'Backups')
}

function Get-AsoModuleFiles {
    # Callers must dot-source the returned paths at THEIR OWN top level: foreach ($f in Get-AsoModuleFiles) { . $f }
    param([string]$Root = (Get-AsoRoot))
    foreach ($dir in 'src/Core', 'src/Assessments', 'src/Reports', 'src/Integrations', 'src/Clone', 'src/Packages') {
        Get-ChildItem (Join-Path $Root $dir) -Filter *.ps1 -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName }
    }
}

function Invoke-AsoTenantAssessment {
    <# Runs the selected assessments for ONE tenant, saves results, returns the result objects. #>
    param([Parameter(Mandatory)]$Tenant, [string[]]$Assessments, $Config, [scriptblock]$OnProgress)
    if (-not $Config) { $Config = Get-AsoConfig }
    $cat = Get-AsoAssessmentCatalog
    if ($Assessments) { $cat = @($cat | Where-Object { $Assessments -contains $_.Id }) }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($a in $cat) {
        if ($OnProgress) { & $OnProgress "$($Tenant.DisplayName): $($a.Title)..." }
        Write-AsoLog "Assessing $($a.Id) for $($Tenant.DisplayName)"
        try {
            $r = & $a.Fn -Tenant $Tenant -Config $Config
        } catch {
            Write-AsoLog "$($a.Id) failed for $($Tenant.DisplayName): $($_.Exception.Message)" 'ERROR'
            $r = New-AsoResult -Id $a.Id -Title $a.Title -Tenant $Tenant
            $r.Status = 'Failed'; $r.Notes.Add($_.Exception.Message)
        }
        Save-AsoResult $r
        $out.Add($r)
    }
    try { if (Get-Command Update-AsoSecurityAssessment -ErrorAction SilentlyContinue) { [void](Update-AsoSecurityAssessment -Tenant $Tenant) } } catch { }
    $out.ToArray()
}

function New-AsoTenantOutcome($Tenant, $Results, [string]$Err = '') {
    <# One customer's outcome inside a multi-customer job: failed when every check failed (or it threw), partial when some did. #>
    $rs = @($Results | Where-Object { $_ -and $_.PSObject.Properties['Status'] }); $bad = @($rs | Where-Object { $_.Status -eq 'Failed' })
    $state = if ($Err) { 'failed' } elseif ($rs.Count -and $bad.Count -eq $rs.Count) { 'failed' } elseif ($bad.Count) { 'partial' } else { 'ok' }
    if (-not $Err -and $bad.Count) { $first = @($bad[0].Notes | Where-Object { $_ } | Select-Object -First 1); $Err = "$($bad.Count) of $($rs.Count) check(s) failed$(if ($first.Count) { ' - ' + ([string]$first[0] -replace '\s+', ' ').Substring(0, [math]::Min(160, ([string]$first[0] -replace '\s+', ' ').Length)) })" }
    [pscustomobject]@{ AsoTenantOutcome = [string]$Tenant.DisplayName; TenantId = [string]$Tenant.TenantId; State = $state; Error = $Err }
}
# ---------- background jobs (runspaces) ----------
function New-AsoJobQueue { [hashtable]::Synchronized(@{ Messages = [System.Collections.Concurrent.ConcurrentQueue[string]]::new(); Jobs = [System.Collections.ArrayList]::new() }) }

function Start-AsoJob {
    <#
      Run a scriptblock in a background runspace with all ALSecuro modules loaded and the shared auth state attached.
      The script receives $Args as a hashtable. Returns a job object; poll with Get-AsoJobState.
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][scriptblock]$Script, [hashtable]$Arguments = @{}, $Queue)
    $iss = [initialsessionstate]::CreateDefault()
    if ($IsWindows) { try { $iss.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass } catch { } }   # execution policy exists on Windows only
    $rs = [runspacefactory]::CreateRunspace($iss); if ($IsWindows) { $rs.ApartmentState = 'MTA' }; $rs.Open()
    $rs.SessionStateProxy.SetVariable('AsoRootPath', (Get-AsoRoot))
    $rs.SessionStateProxy.SetVariable('AsoAuthStateShared', (Get-AsoAuthState))
    $rs.SessionStateProxy.SetVariable('AsoJobQueue', $Queue)
    $rs.SessionStateProxy.SetVariable('AsoArgs', $Arguments)
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    $boot = {
        $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
        . (Join-Path $AsoRootPath 'src/Core/Common.ps1')
        . (Join-Path $AsoRootPath 'src/Core/Runner.ps1')
        foreach ($f in (Get-AsoModuleFiles -Root $AsoRootPath)) { . $f }
        Set-AsoAuthState $AsoAuthStateShared
        function Send-AsoMessage([string]$m) { if ($AsoJobQueue) { $AsoJobQueue.Messages.Enqueue($m) } }
    }
    [void]$ps.AddScript($boot.ToString()).AddStatement().AddScript($Script.ToString())
    $handle = $ps.BeginInvoke()
    $job = [pscustomobject]@{ Name = $Name; PowerShell = $ps; Handle = $handle; Runspace = $rs; Started = Get-Date; Reported = $false }
    if ($Queue) { [void]$Queue.Jobs.Add($job) }
    $job
}

function Get-AsoJobState {
    param($Job)
    if (-not $Job.Handle.IsCompleted) { return [pscustomobject]@{ Done = $false; Failed = $false; Output = @(); Error = '' } }
    $err = ''; $out = @(); $failed = $false
    try { $out = @($Job.PowerShell.EndInvoke($Job.Handle)) } catch { $failed = $true; $err = $_.Exception.InnerException.Message; if (-not $err) { $err = $_.Exception.Message } }
    if ($Job.PowerShell.Streams.Error.Count -gt 0 -and -not $failed) { $failed = $true; $err = ($Job.PowerShell.Streams.Error | Select-Object -Last 1).ToString() }
    try { $Job.PowerShell.Dispose(); $Job.Runspace.Dispose() } catch { }
    [pscustomobject]@{ Done = $true; Failed = $failed; Output = $out; Error = $err }
}
