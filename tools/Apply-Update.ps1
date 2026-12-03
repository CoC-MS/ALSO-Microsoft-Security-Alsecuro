<#
  ALSecuro update helper. Started hidden by the app (Start-AsoUpdate) and run from a copy in the data folder, never from the program folder.
  Waits for ALSecuro to stop, keeps a backup of the program files, then copies the new version over the old one FILE BY FILE
  (each copy is retried: OneDrive, antivirus or the search indexer can hold a file for a moment). Nothing is deleted before the
  new files are in place. If any file cannot be replaced, the backup is put back. The result is written to last-update.json so the
  app can show it, and ALSecuro is started again. Customer data (the data folder) is never touched.
#>
param([int]$WaitPid, [string]$Stage, [string]$Root, [string]$Backup, [string]$Pwsh, [string]$Log, [string]$Version)
$ErrorActionPreference = 'Stop'
$udir = Split-Path $Log; $resultFile = Join-Path $udir 'last-update.json'; $lock = Join-Path $udir 'installing.lock'
$managed = 'src', 'config', 'tools', 'assets', 'vendor', 'tests', 'docs'
function L([string]$m) { try { Add-Content -LiteralPath $Log -Value ((Get-Date).ToString('s') + ' ' + $m) -Encoding UTF8 } catch { } }
function Save-Result([bool]$Ok, [string]$Message) {
    try { [IO.File]::WriteAllText($resultFile, (@{ ok = $Ok; version = $Version; message = $Message; atUtc = (Get-Date).ToUniversalTime().ToString('o'); log = $Log } | ConvertTo-Json), (New-Object Text.UTF8Encoding($false))) } catch { }
}
function Invoke-Retry([scriptblock]$Action, [string]$What) {
    for ($i = 1; ; $i++) {
        try { & $Action; return } catch {
            if ($i -ge 12) { throw "$What - $($_.Exception.Message)" }
            Start-Sleep -Milliseconds (400 * [math]::Min($i, 5))
        }
    }
}
function Copy-Tree([string]$From, [string]$To, [string[]]$Only) {
    # copies every file under $From to the same place under $To, overwriting; returns the relative paths copied
    $out = New-Object System.Collections.Generic.List[string]
    $items = if ($Only) { @(foreach ($n in $Only) { $p = Join-Path $From $n; if (Test-Path -LiteralPath $p) { Get-Item -LiteralPath $p -Force } }) } else { @(Get-ChildItem -LiteralPath $From -Force) }
    foreach ($it in $items) {
        $files = if ($it.PSIsContainer) { @(Get-ChildItem -LiteralPath $it.FullName -Recurse -File -Force) } else { @($it) }
        foreach ($f in $files) {
            $rel = $f.FullName.Substring($From.TrimEnd('\', '/').Length + 1); $dst = Join-Path $To $rel
            $dd = Split-Path $dst; if (-not (Test-Path -LiteralPath $dd)) { [void](New-Item -ItemType Directory -Path $dd -Force) }
            $src = $f.FullName
            Invoke-Retry { if (Test-Path -LiteralPath $dst) { [IO.File]::SetAttributes($dst, [IO.FileAttributes]::Normal) }; [IO.File]::Copy($src, $dst, $true) } "could not write $rel"
            $out.Add($rel)
        }
    }
    $out
}
function Remove-Extra([string]$Dir, $Keep) {
    # files in the managed folders that the given set does not contain (best effort: a file that cannot be removed is only logged)
    foreach ($d in $managed) {
        $p = Join-Path $Dir $d; if (-not (Test-Path -LiteralPath $p)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $p -Recurse -File -Force)) {
            $rel = $f.FullName.Substring($Dir.TrimEnd('\', '/').Length + 1)
            if (-not $Keep.Contains($rel)) { try { Remove-Item -LiteralPath $f.FullName -Force } catch { L "could not remove old file $rel ($($_.Exception.Message))" } }
        }
    }
}
try {
    try { Set-Content -LiteralPath $lock -Value $PID -Encoding ASCII } catch { }
    L "update to $Version - waiting for ALSecuro (process $WaitPid) to stop"
    try { $p = Get-Process -Id $WaitPid -ErrorAction Stop; if (-not $p.WaitForExit(90000)) { L 'ALSecuro did not stop in time - stopping it'; Stop-Process -Id $WaitPid -Force; Start-Sleep -Seconds 2 } } catch { }
    Start-Sleep -Milliseconds 800
    $cmp = [StringComparer]::OrdinalIgnoreCase
    # backup: the program files the update replaces
    L "backup of $Root to $Backup"
    New-Item -ItemType Directory -Path $Backup -Force | Out-Null
    $rootFiles = @(Get-ChildItem -LiteralPath $Root -File -Force | ForEach-Object { $_.Name })
    $backed = New-Object System.Collections.Generic.HashSet[string]($cmp)
    foreach ($r in (Copy-Tree $Root $Backup (@($rootFiles) + $managed))) { [void]$backed.Add($r) }
    try {
        $new = New-Object System.Collections.Generic.HashSet[string]($cmp)
        foreach ($r in (Copy-Tree $Stage $Root $null)) { [void]$new.Add($r) }
        $got = ([IO.File]::ReadAllText((Join-Path $Root 'VERSION'))).Trim()
        if ($got -ne $Version) { throw "VERSION is $got after the copy, expected $Version" }
        Remove-Extra $Root $new
        if ($IsWindows) { Get-ChildItem -LiteralPath $Root -Recurse -File | Unblock-File -ErrorAction SilentlyContinue }
        L "new version $Version installed ($($new.Count) files)"
        Save-Result $true "ALSecuro $Version was installed."
    } catch {
        $why = $_.Exception.Message
        L "install failed: $why - restoring the backup"
        try {
            [void](Copy-Tree $Backup $Root $null)
            Remove-Extra $Root $backed   # files only the new version had must not be loaded by the old one
            L 'backup restored'
        } catch { L "restore failed: $($_.Exception.Message) - the backup is in $Backup" ; $why += " The previous version could not be fully restored - its copy is in $Backup." }
        Save-Result $false "The update to $Version was not installed: $why"
    }
    try { Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction SilentlyContinue; $par = Split-Path $Stage; if ((Split-Path $par -Leaf) -like 'unpack-*') { Remove-Item -LiteralPath $par -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
    # keep the two newest backups
    try { Get-ChildItem -LiteralPath (Split-Path $Backup) -Directory | Sort-Object LastWriteTime -Descending | Select-Object -Skip 2 | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue } catch { }
} catch { L "update helper error: $($_.Exception.Message)"; Save-Result $false "The update helper stopped: $($_.Exception.Message)" }
finally {
    try { Remove-Item -LiteralPath $lock -Force -ErrorAction SilentlyContinue } catch { }
    L 'starting ALSecuro'
    $env:POWERSHELL_TELEMETRY_OPTOUT = '1'
    $sp = @{ FilePath = $Pwsh; ArgumentList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', (Join-Path $Root 'Start-ALSecuro.ps1')) }; if ($IsWindows) { $sp.WindowStyle = 'Hidden' }
    try { Start-Process @sp } catch { L "ALSecuro could not be started again: $($_.Exception.Message) - start it with Start.cmd" }
}
