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
    $o = [ordered]@{ current = $local; latest = ''; available = $false; repo = $src.Repo; branch = $src.Branch; notes = ''; date = ''; error = ''; canInstall = ''; checkedUtc = (Get-Date).ToUniversalTime().ToString('o') }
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

function Get-AsoUpdateHelperScript {
    # runs hidden after ALSecuro has stopped: backup -> replace -> (restore on failure) -> start ALSecuro again
    @'
param([int]$WaitPid, [string]$Stage, [string]$Root, [string]$Backup, [string]$Pwsh, [string]$Log)
$ErrorActionPreference = 'Stop'
function L([string]$m) { try { Add-Content -LiteralPath $Log -Value ((Get-Date).ToString('s') + ' ' + $m) -Encoding UTF8 } catch { } }
$managed = 'src', 'config', 'tools', 'assets', 'vendor', 'tests'
try {
    L "waiting for ALSecuro (process $WaitPid) to stop"
    try { $p = Get-Process -Id $WaitPid -ErrorAction Stop; if (-not $p.WaitForExit(90000)) { L 'ALSecuro did not stop in time - stopping it'; Stop-Process -Id $WaitPid -Force; Start-Sleep -Seconds 2 } } catch { }
    Start-Sleep -Milliseconds 800
    L "backup of $Root to $Backup"
    New-Item -ItemType Directory -Path $Backup -Force | Out-Null
    foreach ($i in Get-ChildItem -LiteralPath $Root -Force) { Copy-Item -LiteralPath $i.FullName -Destination (Join-Path $Backup $i.Name) -Recurse -Force }
    try {
        foreach ($d in $managed) { $t = Join-Path $Root $d; if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t -Recurse -Force } }
        foreach ($i in Get-ChildItem -LiteralPath $Stage -Force) { Copy-Item -LiteralPath $i.FullName -Destination (Join-Path $Root $i.Name) -Recurse -Force }
        if ($IsWindows) { Get-ChildItem -LiteralPath $Root -Recurse -File | Unblock-File -ErrorAction SilentlyContinue }
        L 'new version installed'
    } catch {
        L "install failed: $($_.Exception.Message) - restoring the backup"
        foreach ($d in $managed) { $t = Join-Path $Root $d; if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction SilentlyContinue } }
        foreach ($i in Get-ChildItem -LiteralPath $Backup -Force) { Copy-Item -LiteralPath $i.FullName -Destination (Join-Path $Root $i.Name) -Recurse -Force }
        L 'backup restored'
    }
    try { Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction SilentlyContinue; $par = Split-Path $Stage; if ((Split-Path $par -Leaf) -like 'unpack-*') { Remove-Item -LiteralPath $par -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
    # keep the two newest backups
    try { Get-ChildItem -LiteralPath (Split-Path $Backup) -Directory | Sort-Object LastWriteTime -Descending | Select-Object -Skip 2 | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue } catch { }
} catch { L "update helper error: $($_.Exception.Message)" }
finally {
    L 'starting ALSecuro'
    $env:POWERSHELL_TELEMETRY_OPTOUT = '1'
    Start-Process -FilePath $Pwsh -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', (Join-Path $Root 'Start-ALSecuro.ps1')) -WindowStyle Hidden
}
'@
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
        $helper = Join-Path $udir 'apply-update.ps1'; [IO.File]::WriteAllText($helper, (Get-AsoUpdateHelperScript), (New-Object Text.UTF8Encoding($false)))
        $pwsh = (Get-Process -Id $PID).Path; $backup = Join-Path (Join-Path $udir 'backups') "alsecuro-$((Get-AsoLocalVersion))-$stamp"; $log = Join-Path $udir 'update.log'
        Start-Process -FilePath $pwsh -WindowStyle Hidden -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', $helper, '-WaitPid', $PID, '-Stage', $stage, '-Root', $root, '-Backup', $backup, '-Pwsh', $pwsh, '-Log', $log)
        Write-AsoLog "Update: ALSecuro $newVer is ready - restarting (backup of the current version: $backup)"
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
        @{ ok = $true; version = $newVer; message = "ALSecuro $newVer is being installed. The app restarts by itself and opens in a new browser tab in about half a minute - you can close this tab." }
    } catch {
        foreach ($x in $zip, $ex) { if (Test-Path -LiteralPath $x) { Remove-Item -LiteralPath $x -Recurse -Force -ErrorAction SilentlyContinue } }
        Write-AsoLog "Update failed: $($_.Exception.Message)" 'WARN'
        @{ ok = $false; error = $(if ($_.Exception.Message -like 'The update was not installed*') { $_.Exception.Message } else { "The update could not be downloaded: $($_.Exception.Message). Nothing was changed." }) }
    }
}
