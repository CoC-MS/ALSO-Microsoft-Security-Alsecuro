# Launch the interactive tools (Azure audit/remediation, deep scan) in their own visible PowerShell window.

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
    $wrapped = "`$Host.UI.RawUI.WindowTitle = '$($Title -replace "'", "''")'; try { $Command } catch { Write-Host `$_.Exception.Message -ForegroundColor Red }; Write-Host ''; Read-Host 'Finished - press Enter to close this window'"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrapped))
    $p = @{ FilePath = $pwsh; ArgumentList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc); PassThru = $true }
    if ($WorkingDirectory) { $p.WorkingDirectory = $WorkingDirectory }
    Write-AsoLog "Console started: $Title"
    # environment variables (e.g. short-lived tokens) are inherited by the child at launch and removed from this process right after
    $set = @(); if ($Environment) { foreach ($k in $Environment.Keys) { if ($Environment[$k]) { [Environment]::SetEnvironmentVariable([string]$k, [string]$Environment[$k], 'Process'); $set += [string]$k } } }
    try { Start-Process @p } finally { foreach ($k in $set) { [Environment]::SetEnvironmentVariable($k, $null, 'Process') } }
}

function ConvertTo-AsoPsLiteral([string]$s) { "'" + ($s -replace "'", "''") + "'" }
