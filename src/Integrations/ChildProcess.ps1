# Launch the interactive tools (Stage 1 script, Azure audit/remediation, Zero Trust) in their own visible PowerShell window.

function Get-AsoPwsh {
    $p = Get-Command pwsh -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($p) { return $p.Source }
    $w = Get-Command powershell.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($w) { return $w.Source }
    throw 'PowerShell 7 (pwsh) was not found. Install it from https://aka.ms/powershell'
}

function ConvertTo-AsoArgQuoted([string]$s) { '"' + ($s -replace '"', '\"') + '"' }

function Start-AsoConsole {
    <# Opens a new console window running a command, keeps it open at the end so the operator can read the result. #>
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Command, [string]$WorkingDirectory)
    $pwsh = Get-AsoPwsh
    $wrapped = "`$Host.UI.RawUI.WindowTitle = '$($Title -replace "'", "''")'; try { $Command } catch { Write-Host `$_.Exception.Message -ForegroundColor Red }; Write-Host ''; Read-Host 'Finished - press Enter to close this window'"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrapped))
    $p = @{ FilePath = $pwsh; ArgumentList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc); PassThru = $true }
    if ($WorkingDirectory) { $p.WorkingDirectory = $WorkingDirectory }
    Write-AsoLog "Console started: $Title"
    Start-Process @p
}

function ConvertTo-AsoPsLiteral([string]$s) { "'" + ($s -replace "'", "''") + "'" }
