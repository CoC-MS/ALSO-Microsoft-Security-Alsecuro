# Launch the interactive tools (Azure audit/remediation) in their own visible PowerShell window.

function Find-AsoPwsh {
    <# Finds a PowerShell 7 executable that is at least -MinVersion (this one, one on PATH, the per-user copy installed by Start.cmd, or Program Files). Returns $null when none is new enough. #>
    param([version]$MinVersion = [version]'7.0')
    $cands = New-Object System.Collections.Generic.List[string]
    $self = (Get-Process -Id $PID -ErrorAction SilentlyContinue).Path; if ($self -and $self -like '*pwsh*') { $cands.Add($self) }
    $p = Get-Command pwsh -ErrorAction SilentlyContinue | Select-Object -First 1; if ($p) { $cands.Add($p.Source) }
    if ($env:LOCALAPPDATA) { $cands.Add((Join-Path $env:LOCALAPPDATA 'ALSecuro/pwsh/pwsh.exe')) }
    if ($env:ProgramFiles) { foreach ($d in Get-ChildItem (Join-Path $env:ProgramFiles 'PowerShell') -Directory -ErrorAction SilentlyContinue) { $cands.Add((Join-Path $d.FullName 'pwsh.exe')) } }
    $best = $null; $bestV = [version]'0.0'
    foreach ($c in ($cands | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $c)) { continue }
        try { $v = [version](((Get-Item -LiteralPath $c).VersionInfo.ProductVersion) -replace '[-+ ].*$', '') } catch { continue }
        if ($v -ge $MinVersion -and $v -gt $bestV) { $best = $c; $bestV = $v }
    }
    $best
}

function Get-AsoPwsh {
    param([version]$MinVersion = [version]'7.0')
    $f = Find-AsoPwsh -MinVersion $MinVersion; if ($f) { return $f }
    $p = Get-Command pwsh -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($p) { return $p.Source }
    $w = Get-Command powershell.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($w) { return $w.Source }
    throw 'PowerShell 7 (pwsh) was not found. Start ALSecuro with Start.cmd, which can install it for your user.'
}

function ConvertTo-AsoArgQuoted([string]$s) { '"' + ($s -replace '"', '\"') + '"' }

function Start-AsoConsole {
    <# Opens a new console window running a command, keeps it open at the end so the operator can read the result. #>
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Command, [string]$WorkingDirectory, [hashtable]$Environment, [version]$MinPwsh = [version]'7.0')
    $pwsh = Get-AsoPwsh -MinVersion $MinPwsh
    $wrapped = "`$Host.UI.RawUI.WindowTitle = '$(ConvertTo-AsoPsQuotedContent $Title)'; try { $Command } catch { Write-Host `$_.Exception.Message -ForegroundColor Red }; Write-Host ''; Read-Host 'Finished - press Enter to close this window'"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrapped))
    $p = @{ FilePath = $pwsh; ArgumentList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc); PassThru = $true }
    if ($WorkingDirectory) { $p.WorkingDirectory = $WorkingDirectory }
    Write-AsoLog "Console started: $Title"
    # environment variables (e.g. short-lived tokens) are inherited by the child at launch and removed from this process right after
    $set = @(); if ($Environment) { foreach ($k in $Environment.Keys) { if ($Environment[$k]) { [Environment]::SetEnvironmentVariable([string]$k, [string]$Environment[$k], 'Process'); $set += [string]$k } } }
    try { Start-Process @p } finally { foreach ($k in $set) { [Environment]::SetEnvironmentVariable($k, $null, 'Process') } }
}

function Start-AsoHiddenRun {
    <# Runs a command in a HIDDEN PowerShell process (no console window). Everything it prints goes to -LogFile (so the app can show it), and the line ##DONE## is added at the end.
       Interactive Microsoft sign-in windows still open by themselves where a service needs them. Never prompts (-NonInteractive). #>
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Command, [Parameter(Mandatory)][string]$LogFile, [string]$WorkingDirectory, [version]$MinPwsh = [version]'7.0')
    $pwsh = Get-AsoPwsh -MinVersion $MinPwsh
    $lf = ConvertTo-AsoPsLiteral $LogFile
    $wrapped = "`$ErrorActionPreference = 'Continue'; `$ProgressPreference = 'SilentlyContinue'; `$ConfirmPreference = 'None'; [void](New-Item -ItemType Directory -Path (Split-Path $lf) -Force -ErrorAction SilentlyContinue); Set-Content -LiteralPath $lf -Value '' -Encoding UTF8; & { try { $Command } catch { Write-Host ('ERROR: ' + `$_.Exception.Message) } } *>&1 | ForEach-Object { (`$_ | Out-String).TrimEnd() } | Add-Content -LiteralPath $lf -Encoding UTF8; Add-Content -LiteralPath $lf -Value '##DONE##' -Encoding UTF8"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrapped))
    $p = @{ FilePath = $pwsh; ArgumentList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc); PassThru = $true }
    if ($IsWindows -or $env:OS -eq 'Windows_NT') { $p.WindowStyle = 'Hidden' }   # no console window
    if ($WorkingDirectory) { $p.WorkingDirectory = $WorkingDirectory }
    Write-AsoLog "Background run started: $Title"
    Start-Process @p
}

function ConvertTo-AsoPsQuotedContent([string]$s) {
    # the CONTENT of a single-quoted PowerShell string (for templates that already have the quotes around a placeholder):
    # doubles ' and the typographic quotes U+2018..U+201B, which PowerShell also treats as string ends
    [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($s)
}
function ConvertTo-AsoPsLiteral([string]$s) {
    # PowerShell also ends a single-quoted string at the typographic quotes U+2018..U+201B: double every one of them
    # (same rule as [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent), so a value can never break out
    "'" + [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($s) + "'"
}
