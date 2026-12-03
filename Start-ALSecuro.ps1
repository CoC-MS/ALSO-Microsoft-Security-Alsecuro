<#
.SYNOPSIS
    ALSecuro by ALSO Group - starts the local web application and opens it in your browser.
.DESCRIPTION
    Double-click Start.cmd (or run this script). A small local server listens on 127.0.0.1 only (random port, per-session secret,
    Host/Origin checks) and your default browser opens the ALSecuro console. Nothing is reachable from other computers.
    Requires PowerShell 7 (pwsh). Use the Quit button in Settings (or close the console process) to stop it.
#>
[CmdletBinding()]
param([switch]$NoBrowser, [int]$Port = 0)
$ErrorActionPreference = 'Stop'
try {
    # an update is being installed (the helper copies the new files): wait, so this start never loads half-copied files
    $ul = Join-Path $(if ($env:ASO_DATA_DIR) { $env:ASO_DATA_DIR } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'ALSecuro' } else { Join-Path $HOME '.alsecuro' }) 'updates/installing.lock'
    for ($w = 0; $w -lt 240 -and (Test-Path -LiteralPath $ul); $w++) {
        try { if (((Get-Date) - (Get-Item -LiteralPath $ul).LastWriteTime).TotalMinutes -gt 10) { break } } catch { break }   # left over from a stopped helper
        try { if (-not (Get-Process -Id ([int]([IO.File]::ReadAllText($ul).Trim())) -ErrorAction Stop)) { break } } catch { break }
        Start-Sleep -Seconds 1
    }
    . (Join-Path $PSScriptRoot 'src/Core/Common.ps1')
    . (Join-Path $PSScriptRoot 'src/Core/Runner.ps1')
    foreach ($f in (Get-AsoModuleFiles -Root $PSScriptRoot)) { . $f }
    . (Join-Path $PSScriptRoot 'src/Server/Api.ps1')
    . (Join-Path $PSScriptRoot 'src/Server/Server.ps1')
    $mutexName = 'Local\ALSecuro-' + ([Environment]::UserName -replace '[^A-Za-z0-9]', '')
    $created = $false; $mutex = New-Object Threading.Mutex($true, $mutexName, [ref]$created)
    if (-not $created) {
        # already running (the browser window was closed, the server still runs): open it again instead of an error
        $reopened = $false; try { $reopened = Open-AsoRunningInstance -NoBrowser:$NoBrowser } catch { }
        if ($reopened) { exit 0 }
        $msg = 'ALSecuro is already running for your Windows account but its window could not be opened again. Wait a few seconds and start it again, or restart the computer if it keeps happening.'
        if ($IsWindows) { Add-Type -AssemblyName System.Windows.Forms; [void][Windows.Forms.MessageBox]::Show($msg, 'ALSecuro by ALSO Group', 'OK', 'Information') } else { Write-Host $msg }
        exit 0
    }
    try { Start-AsoWebApp -NoBrowser:$NoBrowser -Port $Port } finally { try { $mutex.ReleaseMutex() } catch { } }
}
catch {
    try { Write-AsoLog "Fatal: $($_.Exception.Message)`n$($_.ScriptStackTrace)" 'ERROR' } catch { }
    if ($IsWindows) { try { Add-Type -AssemblyName System.Windows.Forms; [void][Windows.Forms.MessageBox]::Show("ALSecuro could not start:`n`n$($_.Exception.Message)", 'ALSecuro by ALSO Group', 'OK', 'Error') } catch { } }
    else { Write-Error $_ }
    exit 1
}
