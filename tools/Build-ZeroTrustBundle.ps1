<#
.SYNOPSIS
    Builds the self-contained assessment engine bundle (Microsoft's open-source assessment module + dependencies, plus Az modules for the Azure baseline) in vendor/zerotrust (module + every dependency + integrity manifest).
.DESCRIPTION
    Run once (needs internet). Afterwards deep scans run fully from the folder: no Install-Module,
    no downloads at run time, files verified against bundle.json before every run.
    Layout:
      vendor/zerotrust/ZeroTrustAssessment/                         the module (Microsoft, MIT)
      vendor/zerotrust/appdata/ZeroTrustAssessment/Modules/<name>/<version>/   pinned dependencies (PSFramework, Microsoft.Graph.Authentication, ...)
      vendor/zerotrust/bundle.json                                  versions + SHA256 of every file
#>
# bundleRevision: 2   (the workflow rebuilds the bundle when this number is higher than the one inside vendor/zerotrust/bundle.json)
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'vendor/zerotrust'),
    [string]$ModuleVersion
)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
if ($PSVersionTable.PSVersion -lt [version]'7.4') { throw "PowerShell 7.4+ is required to build the bundle (found $($PSVersionTable.PSVersion))." }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('ztbundle-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host '1/5 Downloading ZeroTrustAssessment from the PowerShell Gallery...' -ForegroundColor Cyan
    $p = @{ Name = 'ZeroTrustAssessment'; Repository = 'PSGallery'; Path = $tmp; TrustRepository = $true }
    if ($ModuleVersion) { $p.Version = $ModuleVersion }
    Save-PSResource @p
    $modDir = Get-ChildItem (Join-Path $tmp 'ZeroTrustAssessment') -Directory | Sort-Object { [version]($_.Name -replace '-.*') } -Descending | Select-Object -First 1
    $psd1 = Join-Path $modDir.FullName 'ZeroTrustAssessment.psd1'
    $manifest = Import-PowerShellDataFile $psd1
    Write-Host "   version $($manifest.ModuleVersion), requires PowerShell $($manifest.PowerShellVersion)"

    Write-Host '2/5 Resolving dependencies pinned by the module...' -ForegroundColor Cyan
    $deps = @(); foreach ($d in @($manifest.RequiredModules) + @($manifest.PrivateData.XPlatPowerShellRequiredModules) + @($manifest.PrivateData.WindowsPowerShellRequiredModules)) { if ($d) { $deps += [pscustomobject]@{ Name = $d.ModuleName; Version = $d.RequiredVersion } } }
    # Az.ResourceGraph is used by the Azure baseline; Save-PSResource also fetches its dependencies.
    foreach ($extra in 'Az.Accounts', 'Az.ResourceGraph') { if (-not ($deps | Where-Object Name -eq $extra)) { $deps += [pscustomobject]@{ Name = $extra; Version = $null } } }
    $deps = $deps | Sort-Object Name -Unique
    $depDir = Join-Path $tmp 'deps'; New-Item -ItemType Directory -Path $depDir | Out-Null
    foreach ($d in $deps) {
        Write-Host "   $($d.Name) $($d.Version)"
        $sp = @{ Name = $d.Name; Repository = 'PSGallery'; Path = $depDir; TrustRepository = $true }; if ($d.Version) { $sp.Version = $d.Version }
        Save-PSResource @sp
    }

    Write-Host '3/5 Assembling bundle folder...' -ForegroundColor Cyan
    if (Test-Path $OutDir) { Remove-Item $OutDir -Recurse -Force }
    $modOut = Join-Path $OutDir 'ZeroTrustAssessment'; $depOut = Join-Path $OutDir 'appdata/ZeroTrustAssessment/Modules'
    New-Item -ItemType Directory -Path $modOut, $depOut -Force | Out-Null
    Copy-Item (Join-Path $modDir.FullName '*') $modOut -Recurse -Force
    Copy-Item (Join-Path $depDir '*') $depOut -Recurse -Force
    # drop native libraries for other operating systems (this tool targets Windows)
    Get-ChildItem $OutDir -Recurse -File -Include *.dylib, *.so | Remove-Item -Force
    Get-ChildItem $OutDir -Recurse -Directory | Where-Object { $_.FullName -match '[\\/](osx|linux|macos)[^\\/]*$' -and $_.FullName -match '[\\/]runtimes[\\/]' } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host '4/5 Writing integrity manifest (SHA256 of every file)...' -ForegroundColor Cyan
    $files = [ordered]@{}; $len = (Resolve-Path $OutDir).Path.Length
    foreach ($f in Get-ChildItem $OutDir -Recurse -File | Where-Object { $_.Name -ne 'bundle.json' } | Sort-Object FullName) {
        $files[$f.FullName.Substring($len).TrimStart('\', '/').Replace('\', '/')] = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
    }
    $bundle = [ordered]@{ schema = 1; bundleRevision = 2; moduleVersion = [string]$manifest.ModuleVersion; requiredPowerShell = [string]$manifest.PowerShellVersion; builtUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        dependencies = @($deps | ForEach-Object { "$($_.Name) $($_.Version)" }); files = $files }
    [IO.File]::WriteAllText((Join-Path $OutDir 'bundle.json'), ($bundle | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
    $mb = [math]::Round(((Get-ChildItem $OutDir -Recurse -File | Measure-Object Length -Sum).Sum) / 1MB, 1)
    Write-Host "5/5 Done: $($files.Count) files, $mb MB in $OutDir" -ForegroundColor Green
    Write-Host 'Deep scans and the Azure baseline now run entirely from this folder (no installs, no downloads). Commit vendor/zerotrust to share it with the team.' -ForegroundColor Green
}
finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
