<#
.SYNOPSIS
    ALSecuro by ALSO Group - starts the desktop application (local only, no web server).
.DESCRIPTION
    Double-click Start.cmd (or run this script). The window opens, sign in, assess, report, remediate.
    Requires Windows + PowerShell 7 (pwsh). WPF needs a single-threaded apartment, handled automatically.
#>
[CmdletBinding()]
param([switch]$Demo)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -and $PSVersionTable.PSEdition -eq 'Core') { throw 'ALSecuro runs on Windows (WPF desktop application).' }
if ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    $exe = (Get-Process -Id $PID).Path
    & $exe -NoProfile -ExecutionPolicy Bypass -STA -File $PSCommandPath @PSBoundParameters
    return
}
try {
    . (Join-Path $PSScriptRoot 'src/Core/Common.ps1')
    . (Join-Path $PSScriptRoot 'src/Core/Runner.ps1')
    foreach ($f in (Get-AsoModuleFiles -Root $PSScriptRoot)) { . $f }
    . (Join-Path $PSScriptRoot 'src/Gui/Gui.ps1')
    Show-AsoMainWindow
}
catch {
    try { Write-AsoLog "Fatal: $($_.Exception.Message)`n$($_.ScriptStackTrace)" 'ERROR' } catch { }
    Add-Type -AssemblyName PresentationFramework
    [void][Windows.MessageBox]::Show("ALSecuro could not start:`n`n$($_.Exception.Message)", 'ALSecuro by ALSO Group', 'OK', 'Error')
    exit 1
}
