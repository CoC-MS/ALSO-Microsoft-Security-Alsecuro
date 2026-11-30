# GitHub policy sources (public repos by default): download a branch as zip into the local cache and expose it to the tools.
# Optional private-repo access via the ASO_GITHUB_TOKEN environment variable (never stored by this app).

function Get-AsoPolicySources { @((Get-AsoConfig).policySources | Where-Object { $_ -and $_.enabled -ne $false }) }

function Test-AsoRepoName([string]$Repo, [string]$Branch) {
    ($Repo -match '^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$') -and ($Branch -match '^[A-Za-z0-9_.\-/]+$') -and ($Branch -notmatch '\.\.')
}

function Get-AsoSourceDir($Source) { Join-Path (Get-AsoSubDir 'sources') $Source.id }

function Update-AsoPolicySource {
    <# Downloads the latest branch zip for a policy source. Returns @{ Path; Commit; Updated } #>
    param([Parameter(Mandatory)]$Source)
    $branch = if ($Source.branch) { [string]$Source.branch } else { 'main' }
    if (-not (Test-AsoRepoName $Source.repo $branch)) { throw "Invalid repository or branch for source '$($Source.name)'." }
    $dest = Get-AsoSourceDir $Source
    $headers = @{ 'User-Agent' = 'ALSecuro'; Accept = 'application/vnd.github+json' }
    if ($env:ASO_GITHUB_TOKEN) { $headers.Authorization = "Bearer $($env:ASO_GITHUB_TOKEN)" }
    $commit = ''
    try { $commit = (Invoke-RestMethod -Uri "https://api.github.com/repos/$($Source.repo)/commits/$branch" -Headers $headers -TimeoutSec 30).sha } catch { Write-AsoLog "Commit lookup failed for $($Source.repo): $($_.Exception.Message)" 'WARN' }
    $stamp = Join-Path $dest '.commit'
    if ($commit -and (Test-Path $stamp) -and ((Get-Content $stamp -Raw).Trim() -eq $commit) -and (Test-Path (Join-Path $dest 'content'))) {
        return [pscustomobject]@{ Path = (Join-Path $dest 'content'); Commit = $commit; Updated = $false }
    }
    if ($Source.commit -and $commit -and ($commit -ne $Source.commit)) { throw "Source '$($Source.name)' is pinned to $($Source.commit) but the branch is at $commit. Update the pin in config after review." }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("alsecuro-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        $zip = Join-Path $tmp 'src.zip'
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri "https://codeload.github.com/$($Source.repo)/zip/refs/heads/$branch" -OutFile $zip -Headers $headers -UseBasicParsing -TimeoutSec 120
        Expand-Archive -Path $zip -DestinationPath (Join-Path $tmp 'x') -Force
        $inner = Get-ChildItem (Join-Path $tmp 'x') -Directory | Select-Object -First 1
        if (-not $inner) { throw 'Downloaded archive is empty.' }
        if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        Move-Item $inner.FullName (Join-Path $dest 'content')
        Set-Content -Path $stamp -Value $commit -Encoding ASCII
    } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    Write-AsoLog "Policy source '$($Source.name)' updated to $commit"
    [pscustomobject]@{ Path = (Join-Path $dest 'content'); Commit = $commit; Updated = $true }
}

function Get-AsoPolicySourceStatus {
    foreach ($s in Get-AsoPolicySources) {
        $dest = Get-AsoSourceDir $s; $stamp = Join-Path $dest '.commit'
        [pscustomobject]@{ Id = $s.id; Name = $s.name; Repo = $s.repo; Type = $s.type; Present = (Test-Path (Join-Path $dest 'content')); Commit = $(if (Test-Path $stamp) { (Get-Content $stamp -Raw).Trim().Substring(0, 7) } else { '' })
            Cached = $(if (Test-Path $stamp) { (Get-Item $stamp).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { 'never' }) }
    }
}

function Get-AsoPolicyFileCounts($Source) {
    $root = Join-Path (Get-AsoSourceDir $Source) 'content'
    if (-not (Test-Path $root)) { return $null }
    [pscustomobject]@{ Json = @(Get-ChildItem $root -Recurse -Filter *.json -ErrorAction SilentlyContinue).Count; Scripts = @(Get-ChildItem $root -Recurse -Filter *.ps1 -ErrorAction SilentlyContinue).Count }
}
