# Installs PowerShell 7 for the CURRENT USER only (no administrator rights needed) into %LOCALAPPDATA%\ALSecuro\pwsh.
# Runs in Windows PowerShell 5.1 (which every Windows has). The official zip is downloaded from the PowerShell GitHub releases
# and checked against the SHA-256 hash that Microsoft publishes with the release before it is unpacked.
param([string]$Dest = (Join-Path $env:LOCALAPPDATA 'ALSecuro\pwsh'))
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocol]::Tls12
    try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultCredentials } catch { }
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
    Write-Host 'Looking up the latest PowerShell 7 release...'
    $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/PowerShell/PowerShell/releases/latest' -Headers @{ 'User-Agent' = 'ALSecuro' } -UseBasicParsing
    $asset = @($rel.assets | Where-Object { $_.name -like "PowerShell-*-win-$arch.zip" })[0]
    $hashAsset = @($rel.assets | Where-Object { $_.name -eq 'hashes.sha256' })[0]
    if (-not $asset) { throw "No Windows $arch zip found in release $($rel.tag_name)." }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('aso-pwsh-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $tmp | Out-Null
    $zip = Join-Path $tmp $asset.name
    Write-Host "Downloading $($asset.name) ($([int]($asset.size / 1MB)) MB)..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip -UseBasicParsing -Headers @{ 'User-Agent' = 'ALSecuro' }
    if ($hashAsset) {
        $txt = (Invoke-WebRequest -Uri $hashAsset.browser_download_url -UseBasicParsing -Headers @{ 'User-Agent' = 'ALSecuro' }).Content
        if ($txt -is [byte[]]) { $txt = [Text.Encoding]::UTF8.GetString($txt) }
        $line = @($txt -split "`n" | Where-Object { $_ -match [regex]::Escape($asset.name) })[0]
        $want = ($line.Trim() -split '\s+')[0].ToUpperInvariant()
        $have = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToUpperInvariant()
        if ($want -ne $have) { throw 'The downloaded file does not match the published SHA-256 hash. Not installing.' }
        Write-Host 'Checksum verified.'
    }
    if (Test-Path $Dest) { Remove-Item $Dest -Recurse -Force }
    New-Item -ItemType Directory -Path $Dest -Force | Out-Null
    Write-Host 'Unpacking...'
    Expand-Archive -LiteralPath $zip -DestinationPath $Dest -Force
    Get-ChildItem -LiteralPath $Dest -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path (Join-Path $Dest 'pwsh.exe'))) { throw 'pwsh.exe was not found after unpacking.' }
    Write-Host "PowerShell $($rel.tag_name) installed for your user in $Dest" -ForegroundColor Green
}
catch {
    Write-Host ''
    Write-Host "Could not install PowerShell automatically: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'Typical causes: no internet access to github.com, or a proxy / security policy blocking the download.' -ForegroundColor Yellow
    exit 1
}
