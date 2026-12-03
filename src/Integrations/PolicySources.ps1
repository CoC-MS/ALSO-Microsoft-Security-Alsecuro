# GitHub policy sources (public repos by default): download a branch as zip into the local cache and expose it to the tools.
# Optional private-repo access via the ASO_GITHUB_TOKEN environment variable (never stored by this app).

# type 'guide': only the README licensing table is used (e.g. Purview - ALSecuro deploys that baseline itself); never downloaded as a policy package
function Get-AsoPolicySources([switch]$WithGuides) { @((Get-AsoConfig).policySources | Where-Object { $_ -and $_.enabled -ne $false -and ($WithGuides -or [string]$_.type -ne 'guide') }) }

function Test-AsoRepoName([string]$Repo, [string]$Branch) {
    ($Repo -match '^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$') -and ($Branch -match '^[A-Za-z0-9_.\-/]+$') -and ($Branch -notmatch '\.\.')
}

function Get-AsoSourceContent($Source) { $p = Join-Path (Get-AsoSourceDir $Source) 'content'; if (Test-Path $p) { $p } else { $null } }

function Get-AsoFileManifest([string]$Root) {
    # relative path -> sha256 (used to tell the operator which policies are new / changed after an update)
    $m = @{}
    if (-not (Test-Path $Root)) { return $m }
    $len = $Root.Length
    foreach ($f in Get-ChildItem $Root -Recurse -File -Include *.json, *.md, *.ps1 -ErrorAction SilentlyContinue) {
        $m[$f.FullName.Substring($len).TrimStart('\', '/')] = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
    }
    $m
}

function Get-AsoSourceDir($Source) { Join-Path (Get-AsoSubDir 'sources') $Source.id }

function Get-AsoRemoteCommit($Source) {
    $branch = if ($Source.branch) { [string]$Source.branch } else { 'main' }
    $headers = @{ 'User-Agent' = 'ALSecuro'; Accept = 'application/vnd.github+json' }; if ($env:ASO_GITHUB_TOKEN) { $headers.Authorization = "Bearer $($env:ASO_GITHUB_TOKEN)" }
    try { (Invoke-RestMethod -Uri "https://api.github.com/repos/$($Source.repo)/commits/$branch" -Headers $headers -TimeoutSec 30).sha } catch { '' }
}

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
    if ($commit -and (Test-Path $stamp) -and ([IO.File]::ReadAllText($stamp).Trim() -eq $commit) -and (Test-Path (Join-Path $dest 'content'))) {
        Set-Content -Path (Join-Path $dest '.checked') -Value (Get-Date).ToUniversalTime().ToString('o') -Encoding ASCII
        return [pscustomobject]@{ Path = (Join-Path $dest 'content'); Commit = $commit; Updated = $false; Added = 0; Changed = 0; Removed = 0 }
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
        $oldManifest = Get-AsoFileManifest (Join-Path $dest 'content')
        if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        Move-Item $inner.FullName (Join-Path $dest 'content')
        Set-Content -Path $stamp -Value $commit -Encoding ASCII
        $newManifest = Get-AsoFileManifest (Join-Path $dest 'content')
        $added = @($newManifest.Keys | Where-Object { -not $oldManifest.ContainsKey($_) }).Count
        $changed = @($newManifest.Keys | Where-Object { $oldManifest.ContainsKey($_) -and $oldManifest[$_] -ne $newManifest[$_] }).Count
        $removed = @($oldManifest.Keys | Where-Object { -not $newManifest.ContainsKey($_) }).Count
        Save-AsoJson -Object @{ commit = $commit; updatedUtc = (Get-Date).ToUniversalTime().ToString('o'); added = $added; changed = $changed; removed = $removed } -Path (Join-Path $dest '.update.json')
    } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    Write-AsoLog "Policy source '$($Source.name)' updated to $commit"
    $u = Read-AsoJson (Join-Path $dest '.update.json')
    [pscustomobject]@{ Path = (Join-Path $dest 'content'); Commit = $commit; Updated = $true; Added = [int]$u.added; Changed = [int]$u.changed; Removed = [int]$u.removed }
}

function Get-AsoPolicySourceStatus {
    foreach ($s in Get-AsoPolicySources) {
        $dest = Get-AsoSourceDir $s; $stamp = Join-Path $dest '.commit'
        [pscustomobject]@{ Id = $s.id; Name = $s.name; Repo = $s.repo; Type = $s.type; Present = (Test-Path (Join-Path $dest 'content')); Commit = $(if (Test-Path $stamp) { $c = [IO.File]::ReadAllText($stamp).Trim(); $c.Substring(0, [math]::Min(7, $c.Length)) } else { '' })
            Cached = $(if (Test-Path $stamp) { [IO.File]::GetLastWriteTime($stamp).ToString('yyyy-MM-dd HH:mm') } else { 'never' }) }
    }
}

function Get-AsoPolicyFileCounts($Source) {
    $root = Join-Path (Get-AsoSourceDir $Source) 'content'
    if (-not (Test-Path $root)) { return $null }
    [pscustomobject]@{ Json = @(Get-ChildItem $root -Recurse -Filter *.json -ErrorAction SilentlyContinue).Count; Scripts = @(Get-ChildItem $root -Recurse -Filter *.ps1 -ErrorAction SilentlyContinue).Count }
}


function Get-AsoGuideSources {
    # policy sources whose README holds a licensing table (families with "guide": true)
    $ids = @((Read-AsoJson (Join-Path (Get-AsoRoot) 'config/packages.json')).families | Where-Object { $_.guide } | ForEach-Object { [string]$_.source } | Select-Object -Unique)
    @(Get-AsoPolicySources -WithGuides | Where-Object { $ids -contains [string]$_.id -or [string]$_.type -eq 'guide' })
}

function Get-AsoGuideReadme($Source) {
    <# The newest copy of a source's README.md: the one fetched on its own (guide/README.md) when it is newer than the downloaded package, else the package's. Returns @{ Path; From; When } or $null. #>
    $dir = Get-AsoSourceDir $Source; $g = Join-Path $dir 'guide/README.md'; $stamp = Join-Path $dir '.commit'
    $c = $null; $cr = Get-AsoSourceContent $Source; if ($cr) { $c = Join-Path $cr 'README.md'; if (-not (Test-Path $c)) { $c = $null } }
    $gT = if (Test-Path $g) { [IO.File]::GetLastWriteTimeUtc($g) } else { $null }
    $cT = if ($c) { if (Test-Path $stamp) { [IO.File]::GetLastWriteTimeUtc($stamp) } else { [IO.File]::GetLastWriteTimeUtc($c) } } else { $null }
    if ($gT -and (-not $cT -or $gT -gt $cT)) { return [pscustomobject]@{ Path = $g; From = 'GitHub README'; When = $gT } }
    if ($c) { return [pscustomobject]@{ Path = $c; From = 'downloaded policy package'; When = $cT } }
    $null
}

function Update-AsoLicenseGuide {
    <#
      Fetches only README.md (the licensing tables) of a source from GitHub, so the licence-to-package mapping stays current even when the
      policy packages themselves are only updated on request. One small read-only download; a failure keeps the copy already here.
    #>
    param([Parameter(Mandatory)]$Source, [switch]$Force)
    $branch = if ($Source.branch) { [string]$Source.branch } else { 'main' }
    if (-not (Test-AsoRepoName $Source.repo $branch)) { throw "Invalid repository or branch for source '$($Source.name)'." }
    $cfg = Get-AsoConfig; $hours = if ($cfg.autoSync.guideRefreshHours) { [double]$cfg.autoSync.guideRefreshHours } else { 6 }
    $dir = Join-Path (Get-AsoSourceDir $Source) 'guide'; $file = Join-Path $dir 'README.md'; $chk = Join-Path $dir '.checked'
    if (-not $Force -and (Test-Path $chk) -and ((Get-Date) - [IO.File]::GetLastWriteTime($chk)).TotalHours -lt $hours) { return $false }
    $headers = @{ 'User-Agent' = 'ALSecuro' }; if ($env:ASO_GITHUB_TOKEN) { $headers.Authorization = "Bearer $($env:ASO_GITHUB_TOKEN)" }
    $ProgressPreference = 'SilentlyContinue'
    $r = Invoke-WebRequest -Uri "https://raw.githubusercontent.com/$($Source.repo)/$branch/README.md" -Headers $headers -UseBasicParsing -TimeoutSec 30
    $text = [string]$r.Content
    if ($text.Length -gt 2MB -or $text -notmatch '(?m)^\|') { throw 'README.md has no tables (unexpected content) - kept the previous copy.' }   # never replace a good guide with an error page
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $old = if (Test-Path $file) { [IO.File]::ReadAllText($file) } else { '' }
    if ($old -ne $text) { [IO.File]::WriteAllText($file, $text, [Text.UTF8Encoding]::new($false)); Write-AsoLog "Licensing guide of '$($Source.name)' refreshed from GitHub" }
    else { [IO.File]::SetLastWriteTimeUtc($file, (Get-Date).ToUniversalTime()) }   # unchanged: still the newest known copy
    Set-Content -Path $chk -Value (Get-Date).ToUniversalTime().ToString('o') -Encoding ASCII
    ($old -ne $text)
}

function Invoke-AsoAutoSync {
    <#
      Keeps every configured GitHub source current (policy packages and the licensing guides in the READMEs. One-way: GitHub to this computer, never back).
      Cheap: one commit lookup per repo, download only when the branch moved. Throttled (minMinutesBetweenChecks) unless -Force.
      Returns a summary object; never throws for a single failing repo (offline use keeps the cached copy).
    #>
    param([switch]$Force, [scriptblock]$OnProgress)
    $cfg = Get-AsoConfig; $min = if ($cfg.autoSync.minMinutesBetweenChecks) { [int]$cfg.autoSync.minMinutesBetweenChecks } else { 30 }
    $sum = [pscustomobject]@{ Available = New-Object System.Collections.Generic.List[string]; Checked = 0; Updated = 0; Added = 0; Changed = 0; Failed = 0; Messages = New-Object System.Collections.Generic.List[string] }
    if ($cfg.autoSync.guides -ne $false) {
        foreach ($s in Get-AsoGuideSources) {
            try { if (Update-AsoLicenseGuide -Source $s -Force:$Force) { $sum.Messages.Add("$($s.name): licensing guide updated") } } catch { Write-AsoLog "Licensing guide $($s.name): $($_.Exception.Message)" 'WARN' }
        }
    }
    foreach ($s in Get-AsoPolicySources) {
        $chk = Join-Path (Get-AsoSourceDir $s) '.checked'
        if (-not $Force -and (Test-Path $chk) -and ((Get-Date) - [IO.File]::GetLastWriteTime($chk)).TotalMinutes -lt $min -and (Get-AsoSourceContent $s)) { continue }
        if ($OnProgress) { & $OnProgress "Checking $($s.name) for updates..." }
        # Content already present: by default only tell the operator an update exists (heads-up); the Update button downloads it.
        if (-not $Force -and $cfg.autoSync.mode -ne 'auto' -and (Get-AsoSourceContent $s)) {
            $stampF = Join-Path (Get-AsoSourceDir $s) '.commit'; $rc = Get-AsoRemoteCommit $s; $sum.Checked++
            if ($rc -and (Test-Path $stampF) -and ([IO.File]::ReadAllText($stampF).Trim() -ne $rc)) { $sum.Available.Add([string]$s.name) }
            Set-Content -Path $chk -Value (Get-Date).ToUniversalTime().ToString('o') -Encoding ASCII -ErrorAction SilentlyContinue
            continue
        }
        try {
            $r = Update-AsoPolicySource -Source $s; $sum.Checked++
            if ($r.Updated) { $sum.Updated++; $sum.Added += $r.Added; $sum.Changed += $r.Changed; $sum.Messages.Add("$($s.name): $($r.Added) new, $($r.Changed) changed file(s)") }
            Set-Content -Path $chk -Value (Get-Date).ToUniversalTime().ToString('o') -Encoding ASCII -ErrorAction SilentlyContinue
        } catch { $sum.Failed++; Write-AsoLog "Auto-sync $($s.name): $($_.Exception.Message)" 'WARN' }
    }
    $sum
}
