# In-app update: checks the ALSecuro repository for a newer VERSION and installs it without a manual download / unzip.
# The download is checked (all scripts must parse) BEFORE anything is replaced; a hidden helper swaps the files after the app has stopped,
# keeps a backup of the old program folder and puts it back if the copy fails, then starts ALSecuro again. Customer data (the data folder) is never touched.

$script:AsoUpdateCache = $null

function Get-AsoUpdateSource {
    # repository + branch from config/app.json "update" (the repository will move to another organisation: only the config changes)
    $u = $null; try { $u = (Get-AsoConfig).update } catch { }
    $repo = if ($u -and $u.repo) { [string]$u.repo } else { 'vladjoh/alsecuro' }
    $branch = if ($u -and $u.branch) { [string]$u.branch } else { 'main' }
    [pscustomobject]@{ Repo = $repo; Branch = $branch; Enabled = -not ($u -and $u.PSObject.Properties['enabled'] -and $u.enabled -eq $false) }
}

function Get-AsoLocalVersion {
    $f = Join-Path (Get-AsoRoot) 'VERSION'
    if (Test-Path -LiteralPath $f) { $v = ([IO.File]::ReadAllText($f)).Trim(); if ($v) { return $v } }
    '0.0.0'
}

function ConvertTo-AsoVersion([string]$Text) { $v = $null; if ([version]::TryParse((([string]$Text).Trim() -replace '[^0-9.].*$', ''), [ref]$v)) { $v } else { [version]'0.0' } }

function Test-AsoInstallUpdatable {
    # '' when the program folder can be updated in place, otherwise the reason
    $root = Get-AsoRoot
    if (Test-Path -LiteralPath (Join-Path $root '.git')) { return 'This copy of ALSecuro is a Git working folder - update it with git pull instead.' }
    try { $t = Join-Path $root ('.update-test-' + [guid]::NewGuid().ToString('N')); [IO.File]::WriteAllText($t, 'x'); Remove-Item -LiteralPath $t -Force } catch { return "The program folder cannot be written to ($root). Move ALSecuro to a folder in your profile, or download the new version manually." }
    ''
}

function Get-AsoUpdateInfo {
    <# Asks the repository for its VERSION (cached 30 minutes unless -Force). Never throws. #>
    param([switch]$Force)
    if (-not $Force -and $script:AsoUpdateCache -and ((Get-Date) - $script:AsoUpdateCache.CheckedAt).TotalMinutes -lt 30) { return $script:AsoUpdateCache.Info }
    $src = Get-AsoUpdateSource; $local = Get-AsoLocalVersion
    $lu = Get-AsoLastUpdateResult
    $o = [ordered]@{ lastFailed = $(if ($lu) { [string]$lu.message } else { '' }); current = $local; latest = ''; available = $false; repo = $src.Repo; branch = $src.Branch; notes = ''; date = ''; error = ''; canInstall = ''; checkedUtc = (Get-Date).ToUniversalTime().ToString('o') }
    if (-not $src.Enabled) { $o.error = 'Update checks are switched off in config/app.json.'; return [pscustomobject]$o }
    $ProgressPreference = 'SilentlyContinue'
    try {
        $remote = [string](Invoke-RestMethod -TimeoutSec 20 -Uri "https://raw.githubusercontent.com/$($src.Repo)/$($src.Branch)/VERSION" -Headers @{ 'Cache-Control' = 'no-cache' })
        $o.latest = $remote.Trim()
        $o.available = (ConvertTo-AsoVersion $o.latest) -gt (ConvertTo-AsoVersion $local)
    } catch { $o.error = "The update server could not be reached ($(([string]$_.Exception.Message -split "`n")[0]))." }
    if ($o.available) {
        try { $c = Invoke-RestMethod -TimeoutSec 20 -Uri "https://api.github.com/repos/$($src.Repo)/commits/$($src.Branch)" -Headers @{ 'User-Agent' = 'ALSecuro-updater'; Accept = 'application/vnd.github+json' }; $o.notes = (([string]$c.commit.message -split "`n")[0]); $o.date = [string]$c.commit.committer.date } catch { }
        $o.canInstall = Test-AsoInstallUpdatable
    }
    $info = [pscustomobject]$o
    $script:AsoUpdateCache = @{ CheckedAt = Get-Date; Info = $info }
    if ($o.available) { Write-AsoLog "Update available: ALSecuro $($o.latest) (installed $local)" }
    $info
}

function Merge-AsoAppConfig {
    <# New config/app.json from the update, keeping what belongs to this installation: the registered app IDs, changed thresholds / refresh / auto-sync values and own policy sources. #>
    param([Parameter(Mandatory)]$Old, [Parameter(Mandatory)]$New)
    foreach ($sec in 'thresholds', 'refresh', 'autoSync', 'update') {
        if (-not $Old.PSObject.Properties[$sec] -or $null -eq $Old.$sec) { continue }
        if (-not $New.PSObject.Properties[$sec] -or $null -eq $New.$sec) { $New | Add-Member -NotePropertyName $sec -NotePropertyValue $Old.$sec -Force; continue }
        foreach ($p in $Old.$sec.PSObject.Properties) { if ($p.Name -notlike '_*' -and -not ($sec -eq 'update' -and $p.Name -in 'repo', 'branch', 'url')) { $New.$sec | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force } }   # the update source comes from the release (the repository may move); the opt-out stays
    }
    if ($Old.entraApps -and $Old.entraApps.assessmentAppId -and -not ($New.entraApps -and $New.entraApps.assessmentAppId)) { $New | Add-Member -NotePropertyName entraApps -NotePropertyValue $Old.entraApps -Force }
    # whether this installation signs in with its own ALSecuro apps is ITS choice: an update must never switch the client (every remembered sign-in would fail with AADSTS65001)
    if ($Old.entraApps -and $null -ne $Old.entraApps.enabled -and $New.entraApps) { $New.entraApps | Add-Member -NotePropertyName enabled -NotePropertyValue ([bool]$Old.entraApps.enabled) -Force }
    if ($Old.policySources) {
        $ids = @(@($New.policySources) | ForEach-Object { [string]$_.id })
        $extra = @(@($Old.policySources) | Where-Object { $_.id -and [string]$_.id -notin $ids })
        if ($extra.Count) { $New | Add-Member -NotePropertyName policySources -NotePropertyValue (@($New.policySources) + $extra) -Force }
    }
    foreach ($p in $Old.PSObject.Properties) { if (-not $New.PSObject.Properties[$p.Name]) { $New | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value } }
    $New
}

function Test-AsoUpdatePackage {
    <# '' when the unpacked update looks complete and every script parses, otherwise the reason. #>
    param([Parameter(Mandatory)][string]$Dir)
    foreach ($f in 'Start-ALSecuro.ps1', 'Start.cmd', 'VERSION', 'src/Core/Common.ps1', 'src/Core/Runner.ps1', 'src/Server/Server.ps1', 'src/Server/Api.ps1', 'src/Web/index.html', 'src/Web/app.js', 'config/app.json') {
        if (-not (Test-Path -LiteralPath (Join-Path $Dir $f))) { return "the download is incomplete ($f is missing)" }
    }
    foreach ($ps in @(Get-ChildItem -LiteralPath $Dir -Recurse -File -Filter *.ps1)) {
        $errs = $null; [void][Management.Automation.Language.Parser]::ParseFile($ps.FullName, [ref]$null, [ref]$errs)
        if ($errs -and $errs.Count) { return "a script in the download does not parse ($($ps.FullName.Substring($Dir.Length + 1)): $($errs[0].Message))" }
    }
    try { $null = Get-Content -LiteralPath (Join-Path $Dir 'config/app.json') -Raw | ConvertFrom-Json -ErrorAction Stop } catch { return 'config/app.json in the download is not valid JSON' }
    ''
}

function Get-AsoUpdateHelperScript([string]$From) {
    # the helper that swaps the files after ALSecuro has stopped (tools/Apply-Update.ps1). -From: a downloaded version's folder - its own,
    # newer helper is used, so a fix in the helper works for the very update that brings it
    foreach ($d in @($From, (Get-AsoRoot)) | Where-Object { $_ }) { $f = Join-Path $d 'tools/Apply-Update.ps1'; if (Test-Path -LiteralPath $f) { return [IO.File]::ReadAllText($f) } }
    throw 'The update helper (tools/Apply-Update.ps1) is missing.'
}

$script:AsoUpdateResultLogged = $false
function Get-AsoLastUpdateResult {
    <# What the update helper reported last time (updates/last-update.json). A successful update is logged once and then forgotten; a failed one is kept and shown while the same version is still offered. #>
    $f = Join-Path (Join-Path (Get-AsoDataDir) 'updates') 'last-update.json'
    if (-not (Test-Path -LiteralPath $f)) { return $null }
    $r = $null; try { $r = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json } catch { return $null }
    if (-not $script:AsoUpdateResultLogged) {
        $script:AsoUpdateResultLogged = $true
        if ($r.ok) { Write-AsoLog "Update: $($r.message)" } else { Write-AsoLog "Update: $($r.message) (details: $($r.log))" 'WARN' }
    }
    if ($r.ok -or [string]$r.version -eq (Get-AsoLocalVersion)) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; return $null }
    $r
}

function Start-AsoUpdate {
    <#
      Downloads and checks the new version, then starts the hidden helper. Returns @{ ok; message } - on ok the caller stops the server
      (the helper waits for this process to end before it touches any file). Nothing is changed when a step fails.
    #>
    $info = Get-AsoUpdateInfo -Force
    if (-not $info.available) { return @{ ok = $false; error = $(if ($info.error) { $info.error } else { "ALSecuro $($info.current) is the newest version." }) } }
    $why = Test-AsoInstallUpdatable; if ($why) { return @{ ok = $false; error = $why } }
    $src = Get-AsoUpdateSource; $root = Get-AsoRoot
    $udir = Join-Path (Get-AsoDataDir) 'updates'; New-Item -ItemType Directory -Path $udir -Force | Out-Null
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss'); $zip = Join-Path $udir "alsecuro-$($info.latest)-$stamp.zip"; $ex = Join-Path $udir "unpack-$stamp"
    $ProgressPreference = 'SilentlyContinue'
    try {
        Write-AsoLog "Update: downloading ALSecuro $($info.latest) from $($src.Repo) ($($src.Branch))"
        Invoke-WebRequest -TimeoutSec 300 -Uri "https://codeload.github.com/$($src.Repo)/zip/refs/heads/$($src.Branch)" -OutFile $zip -Headers @{ 'User-Agent' = 'ALSecuro-updater' }
        Expand-Archive -LiteralPath $zip -DestinationPath $ex -Force
        $top = @(Get-ChildItem -LiteralPath $ex -Directory); $stage = if ($top.Count -eq 1 -and -not (Test-Path -LiteralPath (Join-Path $ex 'Start-ALSecuro.ps1'))) { $top[0].FullName } else { $ex }
        $bad = Test-AsoUpdatePackage $stage; if ($bad) { throw "The update was not installed: $bad. Nothing was changed." }
        $newVer = ([IO.File]::ReadAllText((Join-Path $stage 'VERSION'))).Trim()
        # keep this installation's settings in config/app.json
        $oldCfg = $null; try { $oldCfg = Get-Content -LiteralPath (Join-Path $root 'config/app.json') -Raw | ConvertFrom-Json } catch { }
        if ($oldCfg) { $nf = Join-Path $stage 'config/app.json'; $merged = Merge-AsoAppConfig -Old $oldCfg -New (Get-Content -LiteralPath $nf -Raw | ConvertFrom-Json); [IO.File]::WriteAllText($nf, ($merged | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false))) }
        foreach ($keep in '.unblocked') { $k = Join-Path $root $keep; if (Test-Path -LiteralPath $k) { Copy-Item -LiteralPath $k -Destination (Join-Path $stage $keep) -Force } }
        $helper = Join-Path $udir 'apply-update.ps1'; [IO.File]::WriteAllText($helper, (Get-AsoUpdateHelperScript -From $stage), (New-Object Text.UTF8Encoding($false)))
        Remove-Item -LiteralPath (Join-Path $udir 'last-update.json') -Force -ErrorAction SilentlyContinue
        $pwsh = (Get-Process -Id $PID).Path; $backup = Join-Path (Join-Path $udir 'backups') "alsecuro-$((Get-AsoLocalVersion))-$stamp"; $log = Join-Path $udir 'update.log'
        $hs = @{}; if ($IsWindows) { $hs.WindowStyle = 'Hidden' }
        $hp = Start-Process @hs -PassThru -FilePath $pwsh -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', $helper, '-WaitPid', $PID, '-Stage', $stage, '-Root', $root, '-Backup', $backup, '-Pwsh', $pwsh, '-Log', $log, '-Version', $newVer)
        Start-Sleep -Milliseconds 1500
        if (-not $hp -or $hp.HasExited) { throw "The update was not installed: the update helper did not start or stopped at once (exit code $(if ($hp) { $hp.ExitCode })) - security software may block hidden PowerShell scripts in $udir. See $log. Nothing was changed." }
        Write-AsoLog "Update: ALSecuro $newVer is ready - restarting (backup of the current version: $backup)"
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
        @{ ok = $true; version = $newVer; message = "ALSecuro $newVer is being installed. The app restarts by itself and opens in a new browser tab in about half a minute - you can close this tab." }
    } catch {
        foreach ($x in $zip, $ex) { if (Test-Path -LiteralPath $x) { Remove-Item -LiteralPath $x -Recurse -Force -ErrorAction SilentlyContinue } }
        Write-AsoLog "Update failed: $($_.Exception.Message)" 'WARN'
        @{ ok = $false; error = $(if ($_.Exception.Message -like 'The update was not installed*') { $_.Exception.Message } else { "The update could not be downloaded: $($_.Exception.Message). Nothing was changed." }) }
    }
}
