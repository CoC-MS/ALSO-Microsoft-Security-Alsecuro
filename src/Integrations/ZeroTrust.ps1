# Microsoft Zero Trust Assessment (microsoft/zerotrustassessment) - orchestrated per customer, results imported to the dashboard.
# We run the official module (always current, MIT licensed) instead of copying its ~380 tests.

function Get-AsoZtRoot { Join-Path (Get-AsoRoot) 'vendor/zerotrust' }

function Test-AsoBundleFileHash([string]$Path, [string]$Expected) {
    # Git on Windows may convert line endings of text files (LF <-> CRLF). Accept a file when its hash matches as stored, or with either line-ending style; any other change fails.
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq $Expected) { return $true }
    $b = [IO.File]::ReadAllBytes($Path); if ($b.Length -gt 20MB) { return $false }
    $txt = [Text.Encoding]::Latin1.GetString($b); $lf = $txt -replace "`r`n", "`n"; $crlf = $lf -replace "`n", "`r`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    foreach ($v in $lf, $crlf) { $h = -join ($sha.ComputeHash([Text.Encoding]::Latin1.GetBytes($v)) | ForEach-Object { $_.ToString('X2') }); if ($h -eq $Expected) { return $true } }
    $false
}

function Get-AsoZtBundleStatus {
    <#
      The assessment engine runs ONLY from the bundled folder vendor/zerotrust (module + all dependencies, hash-verified). Nothing is installed from the internet at run time.
      Ready = bundle present, integrity intact, PowerShell version sufficient.
    #>
    $root = Get-AsoZtRoot
    $manifestPath = Join-Path $root 'bundle.json'; $psd1 = Join-Path $root 'ZeroTrustAssessment/ZeroTrustAssessment.psd1'
    $res = [ordered]@{ Ready = $false; Message = ''; Version = ''; BuiltUtc = ''; RequiredPwsh = ''; Files = 0; NeedsPwsh = $false }
    if (-not (Test-Path $manifestPath) -or -not (Test-Path $psd1)) {
        $res.Message = 'The deep-scan components are not part of this copy of ALSecuro (folder vendor/zerotrust). The released package includes them. If you downloaded the source from GitHub, open the repository > Actions > "Build deep-scan bundle" > Run workflow once (it adds the folder automatically), then download ALSecuro again.'
        return [pscustomobject]$res
    }
    $m = Read-AsoJson $manifestPath; $res.Version = [string]$m.moduleVersion; $res.BuiltUtc = [string]$m.builtUtc; $res.Files = @($m.files.PSObject.Properties).Count
    try { $req = (Import-PowerShellDataFile $psd1).PowerShellVersion; $res.RequiredPwsh = [string]$req } catch { }
    if ($res.RequiredPwsh -and -not (Find-AsoPwsh -MinVersion ([version]$res.RequiredPwsh))) {
        $res.Message = "Deep scans need PowerShell $($res.RequiredPwsh) or newer and this computer has $($PSVersionTable.PSVersion). Use the button below to install the newest PowerShell for your user (no administrator rights needed)."; $res.NeedsPwsh = $true; return [pscustomobject]$res
    }
    if ($script:ZtVerifiedStamp -ne $m.builtUtc) {
        $bad = @()
        foreach ($f in $m.files.PSObject.Properties) {
            $p = Join-Path $root ([string]$f.Name)
            if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $bad += "$($f.Name) (missing)"; continue }
            if (-not (Test-AsoBundleFileHash -Path $p -Expected ([string]$f.Value))) { $bad += $f.Name }
            if ($bad.Count -ge 3) { break }
        }
        if ($bad.Count) { $res.Message = "Integrity check failed - the deep-scan components were modified: $($bad -join ', '). Rebuild it."; return [pscustomobject]$res }
        $script:ZtVerifiedStamp = $m.builtUtc
    }
    $res.Ready = $true; $res.Message = "Deep-scan components $($res.Version), integrity verified ($($res.Files) files)."
    [pscustomobject]$res
}

function Start-AsoZeroTrustRun {
    param([Parameter(Mandatory)]$Tenant)
    $st = Get-AsoZtBundleStatus; if (-not $st.Ready) { throw $st.Message }
    $cfg = Get-AsoConfig
    $days = if ($cfg.deepScan.days) { [int]$cfg.deepScan.days } else { 30 }
    $root = Get-AsoZtRoot; $tid = [string]$Tenant.TenantId; $c = Get-AsoCustomer $tid
    $out = Join-Path (Get-AsoTenantDir $tid) 'zerotrust'; New-Item -ItemType Directory -Path $out -Force | Out-Null
    $appdata = Join-Path $root 'appdata'
    $log = Join-Path (Get-AsoSubDir 'logs') ("deepscan-$(ConvertTo-AsoSlug $Tenant.DisplayName)-$((Get-Date).ToString('yyyyMMdd-HHmm')).log")
    $unb = Join-Path (Get-AsoDataDir) ("zt-unblocked-$(([string]$st.BuiltUtc) -replace '[^0-9]', '').txt")
    # Graph: the deep scan signs in with ALSecuro's own app (-ClientId) when it is registered.
    $app = (Get-AsoAppId 'Assessment')
    # Azure: only for customers that have subscriptions; reuses the ALSecuro Azure sign-in (no extra prompt). Customers without Azure skip the Azure checks.
    $services = @('Graph', 'ExchangeOnline', 'SecurityCompliance', 'SharePointOnline', 'AipService'); $azPre = ''
    if ([int]$c.AzureSubCount -gt 0) {
        try {
            $tok = Get-AsoAzureTokens -Tenant $Tenant
            $tokFile = Join-Path (Get-AsoSubDir 'tokens') ('azrun-' + [guid]::NewGuid().ToString('N') + '.json')
            [IO.File]::WriteAllText($tokFile, ($tok | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
            $azPre = "`$aso = Get-Content -Raw -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) | ConvertFrom-Json; Remove-Item -LiteralPath $(ConvertTo-AsoPsLiteral $tokFile) -Force -ErrorAction SilentlyContinue; Import-Module Az.Accounts; Connect-AzAccount -AccessToken `$aso.arm -GraphAccessToken `$aso.graph -AccountId `$aso.account -Tenant $(ConvertTo-AsoPsLiteral $tid) -ErrorAction Stop | Out-Null"
            $services += 'Azure'
        } catch { Write-AsoLog "Deep scan: Azure part skipped for $($Tenant.DisplayName) - $($_.Exception.Message)" 'WARN' }
    }
    $connect = "Connect-ZtAssessment -TenantId $(ConvertTo-AsoPsLiteral $tid)" + $(if ($app) { " -ClientId $(ConvertTo-AsoPsLiteral $app)" }) + " -Service $(($services | ForEach-Object { ConvertTo-AsoPsLiteral $_ }) -join ',')"
    # APPDATA is redirected (for this console only) so the module finds its dependencies in the bundle and never downloads anything.
    $lines = @(
        "Start-Transcript -Path $(ConvertTo-AsoPsLiteral $log) | Out-Null"
        "`$env:APPDATA = $(ConvertTo-AsoPsLiteral $appdata)"
        "`$env:PSModulePath = (Join-Path `$env:APPDATA 'ZeroTrustAssessment\Modules') + [IO.Path]::PathSeparator + `$env:PSModulePath"
        "if ((`$IsWindows -or `$env:OS -like '*Windows*') -and -not (Test-Path -LiteralPath $(ConvertTo-AsoPsLiteral $unb))) { Write-Host 'Preparing the bundled components (one time)...'; Get-ChildItem -LiteralPath $(ConvertTo-AsoPsLiteral $root) -Recurse -File | Unblock-File -ErrorAction SilentlyContinue; Set-Content -LiteralPath $(ConvertTo-AsoPsLiteral $unb) -Value 'ok' }"
        "Import-Module $(ConvertTo-AsoPsLiteral (Join-Path $root 'ZeroTrustAssessment/ZeroTrustAssessment.psd1')) -Force"
        $(if ($azPre) { $azPre })
        $connect
        "Invoke-ZtAssessment -Path $(ConvertTo-AsoPsLiteral $out) -Days $days -DisableTelemetry"
        "Stop-Transcript | Out-Null"
    ) | Where-Object { $_ }
    Write-AsoLog "Deep scan for $($Tenant.DisplayName): services $($services -join ', '); Graph client $(if ($app) { 'ALSecuro app' } else { 'Microsoft default' }); log $log"
    Start-AsoConsole -Title "ALSecuro - deep scan - $($Tenant.DisplayName)" -Command ($lines -join '; ') -WorkingDirectory $out -MinPwsh $(if ($st.RequiredPwsh) { [version]$st.RequiredPwsh } else { [version]'7.0' })
}

function Install-AsoNewPwsh {
    # Only needed when this PC has a PowerShell older than the deep scan requires: installs the newest one for the current user (no admin).
    $script = Join-Path (Get-AsoRoot) 'tools/Install-PowerShell.ps1'
    if (-not $IsWindows -or -not (Test-Path $script)) { throw 'Automatic PowerShell installation is only available on Windows.' }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script 2>&1 | ForEach-Object { Send-AsoMessage ([string]$_) }
}

function Get-AsoZeroTrustReportHtml($Tenant) {
    $p = Join-Path (Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'zerotrust') 'ZeroTrustAssessmentReport.html'
    if (Test-Path $p) { $p } else { $null }
}

function Import-AsoZeroTrustReport {
    param([Parameter(Mandatory)]$Tenant)
    $dir = Join-Path (Get-AsoTenantDir $Tenant.TenantId) 'zerotrust'
    $file = Get-ChildItem $dir -Recurse -Filter 'ZeroTrustAssessmentReport.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $file) { return $null }
    $doc = Read-AsoJson $file.FullName
    $tests = @($doc.Tests)
    $res = New-AsoResult -Id 'ZeroTrust' -Title 'Deep scan' -Tenant $Tenant
    $res.GeneratedUtc = $file.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $passed = @($tests | Where-Object TestStatus -eq 'Passed'); $failed = @($tests | Where-Object TestStatus -eq 'Failed')
    $evaluated = $passed.Count + $failed.Count
    $pct = if ($evaluated) { [math]::Round(100.0 * $passed.Count / $evaluated, 0) } else { $null }
    $riskOf = { param($t) [string]$t.TestRisk }
    $hiFail = @($failed | Where-Object { (& $riskOf $_) -in 'High', 'Critical' })
    $res.Kpis.Add((New-AsoKpi 'passPct' 'Deep scan pass rate' $pct $(if ($null -eq $pct) { 'info' } elseif ($pct -ge 80) { 'ok' } elseif ($pct -ge 50) { 'warn' } else { 'bad' }) '%'))
    $res.Kpis.Add((New-AsoKpi 'passed' 'Passed tests' $passed.Count 'info'))
    $res.Kpis.Add((New-AsoKpi 'failed' 'Failed tests' $failed.Count $(if ($failed.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'highRiskFailed' 'High-risk failed' $hiFail.Count $(if ($hiFail.Count) { 'bad' } else { 'ok' })))
    $res.Kpis.Add((New-AsoKpi 'investigate' 'To investigate' @($tests | Where-Object TestStatus -eq 'Investigate').Count 'info'))
    foreach ($grp in ($failed | Group-Object { [string]$_.TestPillar })) {
        $h = @($grp.Group | Where-Object { (& $riskOf $_) -in 'High', 'Critical' }).Count
        $res.Findings.Add((New-AsoFinding -Severity $(if ($h) { 'High' } else { 'Medium' }) -Title "Deep scan - $($grp.Name): failed tests" -Count $grp.Count -Detail "$h high risk" -Recommendation 'Open the full engine report for remediation guidance per test.'))
    }
    $html = Get-AsoZeroTrustReportHtml $Tenant
    if ($html) { $res | Add-Member -NotePropertyName ExternalReport -NotePropertyValue $html -Force; $res.Notes.Add("Full Microsoft report: $html") }
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    $res.Tables.Add((New-AsoTable 'tests' 'Deep scan tests' @((New-AsoCol TestId 'Id'), (New-AsoCol Status 'Status' badge), (New-AsoCol Risk 'Risk' badge), (New-AsoCol Pillar 'Pillar'), (New-AsoCol Title 'Test'), (New-AsoCol Impact 'Impact'), (New-AsoCol Cost 'Implementation cost'), (New-AsoCol License 'Minimum licence')) `
            @($tests | Where-Object { $_.TestStatus -ne 'Passed' } | ForEach-Object { [pscustomobject]@{ TestId = [string]$_.TestId; Status = [string]$_.TestStatus; Risk = (& $riskOf $_); Pillar = [string]$_.TestPillar; Title = [string]$_.TestTitle; Impact = [string]$_.TestImpact; Cost = [string]$_.TestImplementationCost; License = (@($_.TestMinimumLicense) -join ', ') } } | Sort-Object @{e = { $rank[$_.Risk] } }, Pillar)))
    $res | Add-Member -NotePropertyName AllTitles -NotePropertyValue @($tests | ForEach-Object { [string]$_.TestTitle }) -Force
    Save-AsoResult $res
    [void](Update-AsoSecurityAssessment -Tenant $Tenant)
    $res
}


function Test-AsoVcRedist {
    <# The deep scan's local database engine needs the Microsoft Visual C++ Redistributable (x64). Windows only; $true elsewhere. #>
    if (-not $IsWindows) { return $true }
    try { $k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\X64' -ErrorAction Stop; return ([int]$k.Installed -eq 1) } catch { }
    try { return [bool](Test-Path (Join-Path $env:SystemRoot 'System32\vcruntime140.dll')) -and [bool](Test-Path (Join-Path $env:SystemRoot 'System32\msvcp140.dll')) } catch { return $false }
}
function Install-AsoVcRedist {
    <# Downloads Microsoft's installer, checks that it is signed by Microsoft, then runs it elevated (Windows shows its normal admin prompt). #>
    $f = Join-Path (Get-AsoSubDir 'tokens') 'vc_redist.x64.exe'
    Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vc_redist.x64.exe' -OutFile $f -UseBasicParsing
    $sig = Get-AuthenticodeSignature -FilePath $f
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { Remove-Item $f -Force -ErrorAction SilentlyContinue; throw 'The downloaded installer is not signed by Microsoft - not run.' }
    $p = Start-Process -FilePath $f -ArgumentList '/install', '/quiet', '/norestart' -Verb RunAs -Wait -PassThru
    Remove-Item $f -Force -ErrorAction SilentlyContinue
    if ($p.ExitCode -notin 0, 1638, 3010) { throw "The installer ended with code $($p.ExitCode)." }
    Write-AsoLog "Visual C++ Redistributable installed (exit code $($p.ExitCode))"
    $p.ExitCode
}
