# Common helpers: paths, logging, JSON, HTML escaping, status model.
Set-StrictMode -Off

$script:AsoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

function Get-AsoRoot { $script:AsoRoot }

function Get-AsoDataDir {
    # Per-user data directory. Customer data NEVER leaves this folder unless an operator exports it.
    $base = if ($env:ASO_DATA_DIR) { $env:ASO_DATA_DIR }
            elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'ALSecuro' }
            else { Join-Path $HOME '.alsecuro' }
    # one-time migration from the folder name used by earlier builds
    if (-not $env:ASO_DATA_DIR) { $old = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'ALSO-SecureByDefault' } else { Join-Path $HOME '.also-securebydefault' }; if ((Test-Path $old) -and -not (Test-Path $base)) { try { Move-Item $old $base -Force } catch { } } }
    if (-not (Test-Path $base)) { New-Item -ItemType Directory -Path $base -Force | Out-Null }
    $base
}

function Get-AsoSubDir([string]$Name) {
    $p = Join-Path (Get-AsoDataDir) $Name
    if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    $p
}

function Write-AsoLog {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR', 'DEBUG')][string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $Level, $Message
    # parallel jobs (each its own runspace) write the same file: a write that finds the file busy waits briefly and tries again
    # instead of being dropped (before, a busy file silently lost the line, so the log missed operations)
    try {
        $f = Join-Path (Get-AsoSubDir 'logs') ('aso-{0}.log' -f (Get-Date).ToString('yyyyMMdd'))
        $f = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($f)
        $bytes = [Text.Encoding]::UTF8.GetBytes($line + [Environment]::NewLine)
        # one writer at a time: a named mutex shared by every runspace of the app (on Linux / macOS the file sharing flags alone do not stop two
        # appends from overwriting each other); without the mutex (not available) each failure is retried, up to about 3 seconds
        if ($null -eq $script:AsoLogMutex) { try { $script:AsoLogMutex = [System.Threading.Mutex]::new($false, 'ALSecuroActivityLog') } catch { $script:AsoLogMutex = $false } }
        $held = $false; if ($script:AsoLogMutex) { try { $held = $script:AsoLogMutex.WaitOne(5000) } catch [System.Threading.AbandonedMutexException] { $held = $true } catch { } }
        try {
            for ($i = 1; $i -le 150; $i++) {
                try { $fs = [IO.FileStream]::new($f, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read); try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }; break }
                catch { if ($i -eq 150) { throw }; Start-Sleep -Milliseconds (2 + (Get-Random -Maximum 30)) }
            }
        } finally { if ($held) { try { $script:AsoLogMutex.ReleaseMutex() } catch { } } }
    } catch { }
    if ($script:AsoUiLog) { try { [void]$script:AsoUiLog.Enqueue($line) } catch { } }
    if ($env:ASO_CONSOLE_LOG -eq '1') { Write-Host $line }
}

function Save-AsoJson {
    param([Parameter(Mandatory)][AllowEmptyCollection()]$Object, [Parameter(Mandatory)][string]$Path, [int]$Depth = 12, [switch]$Raw)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $json = if ($Raw) { [string]$Object } else { $Object | ConvertTo-Json -Depth $Depth }
    if ($null -eq $json -or $json -eq '') { $json = '[]' }   # an empty collection pipes nothing into ConvertTo-Json: write a real empty list, never an empty file
    # crash- and concurrency-safe: a UNIQUE temp file, then an atomic replace (the file is never missing or half-written, even with parallel jobs)
    $Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)   # .NET file calls need a full path
    $tmp = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($false)))
    for ($i = 1; $i -le 5; $i++) {
        try { if ([IO.File]::Exists($Path)) { try { [IO.File]::Replace($tmp, $Path, [NullString]::Value) } catch [System.PlatformNotSupportedException] { [IO.File]::Move($tmp, $Path, $true) } } else { [IO.File]::Move($tmp, $Path, $true) }; return }
        catch { if ($i -eq 5) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; throw }; Start-Sleep -Milliseconds (60 * $i) }
    }
}

function Read-AsoJson {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    # a file that is just being replaced by another job can be locked for a moment: retry before giving up
    for ($i = 1; $i -le 4; $i++) {
        try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) }
        catch { if ($i -eq 4) { Write-AsoLog "Cannot read $Path : $($_.Exception.Message)" 'WARN'; return $null }; Start-Sleep -Milliseconds (50 * $i) }
    }
}

function ConvertTo-AsoHtml([object]$Text) {
    # Tenant data (display names etc.) is attacker-controlled: ALWAYS escape before putting it in HTML.
    if ($null -eq $Text) { return '' }
    [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

function ConvertTo-AsoSafeJsonForHtml([object]$Object, [int]$Depth = 12) {
    # JSON that is safe inside <script type="application/json">: neutralise </script>, <!-- and line separators.
    $j = $Object | ConvertTo-Json -Depth $Depth -Compress
    if (-not $j) { $j = 'null' }
    $j.Replace('<', '<').Replace('>', '>').Replace('&', '&').Replace([string][char]0x2028, ' ').Replace([string][char]0x2029, ' ')
}

function ConvertTo-AsoSlug([string]$Text) {
    $s = ($Text -replace '[^a-zA-Z0-9\-_\.]', '_').Trim('_')
    if (-not $s) { 'tenant' } else { $s }
}

function Get-AsoAgeDays($Date) {
    if (-not $Date) { return $null }
    try { [int]((Get-Date).ToUniversalTime() - ([datetime]$Date).ToUniversalTime()).TotalDays } catch { $null }
}

function Get-AsoConfig {
    $cfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config\app.json')
    if (-not $cfg) { $cfg = Read-AsoJson (Join-Path (Get-AsoRoot) 'config/app.json') }
    # operator overrides live in the data dir so the repo copy stays pristine
    $ov = Read-AsoJson (Join-Path (Get-AsoDataDir) 'app.override.json')
    if ($ov -and $cfg) {
        foreach ($p in $ov.PSObject.Properties) { $cfg | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force }
    }
    $cfg
}

function New-AsoKpi {
    # Severity: ok | info | warn | bad  -> drives dashboard colour
    param([string]$Key, [string]$Label, $Value, [ValidateSet('ok', 'info', 'warn', 'bad')][string]$Severity = 'info', [string]$Unit = '')
    [pscustomobject]@{ Key = $Key; Label = $Label; Value = $Value; Severity = $Severity; Unit = $Unit }
}

function New-AsoFinding {
    param([ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity, [string]$Title, [string]$Detail = '', [int]$Count = 0, [string]$Recommendation = '', [string]$Key = '')
    [pscustomobject]@{ Severity = $Severity; Title = $Title; Detail = $Detail; Count = $Count; Recommendation = $Recommendation; Key = $Key }
}

function New-AsoTable {
    # Columns: array of @{ key='..'; label='..'; type='text|date|number|badge|list' }
    param([string]$Id, [string]$Title, [object[]]$Columns, [object[]]$Rows, [string]$Description = '')
    [pscustomobject]@{ Id = $Id; Title = $Title; Description = $Description; Columns = @($Columns); Rows = @($Rows) }
}

function New-AsoResult {
    param([string]$Id, [string]$Title, $Tenant)
    [pscustomobject]@{
        Id = $Id; Title = $Title
        TenantId = [string]$Tenant.TenantId; TenantName = [string]$Tenant.DisplayName
        GeneratedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Status = 'Completed'
        Kpis = New-Object System.Collections.Generic.List[object]
        Findings = New-Object System.Collections.Generic.List[object]
        Tables = New-Object System.Collections.Generic.List[object]
        Notes = New-Object System.Collections.Generic.List[string]
    }
}

function New-AsoCol([string]$Key, [string]$Label, [ValidateSet('text', 'date', 'number', 'badge', 'list')][string]$Type = 'text') {
    [pscustomobject]@{ key = $Key; label = $Label; type = $Type }
}

function Test-AsoRoleError([string]$Text) {
    # Microsoft's answers when the signed-in user has no directory / Intune / security role that allows reading (the app permission itself is fine)
    [string]$Text -match 'Authentication_RequestFromUnsupportedUserRole|One of the following roles is required|does not have valid roles|user does not have (a |the )?(valid |required )?role|S2SUnauthorized'
}
function Set-AsoKpisUnknown($Result, [string[]]$Keys) {
    # the data behind these KPIs could not be read: show n/a instead of a reassuring 0
    foreach ($k in $Result.Kpis) { if ([string]$k.Key -in $Keys) { $k.Value = $null; $k.Severity = 'info' } }
}
function Add-AsoSafe {
    # Run one assessment section; a failing section must not kill the whole assessment.
    # -Names: object id -> display name; a refused request for /users/<id>/... is then reported with the name instead of only the id.
    param($Result, [string]$Section, [scriptblock]$Body, [hashtable]$Names)
    if (-not $Result.PSObject.Properties['_Sections']) { $Result | Add-Member -NotePropertyName _Sections -NotePropertyValue @{ ok = 0; failed = 0 } -Force }
    $bf0 = 0; if ($script:AsoBatchFailures) { $bf0 = $script:AsoBatchFailures.Count }
    try {
        & $Body; $Result._Sections.ok++
        if ($script:AsoBatchFailures -and $script:AsoBatchFailures.Count -gt $bf0) {
            $fl = @($script:AsoBatchFailures | Select-Object -Skip $bf0); $script:AsoBatchFailures.RemoveRange($bf0, $fl.Count)
            if ($Names -and $Names.Count) { $fl = @($fl | ForEach-Object { $t = [string]$_; $m = [regex]::Match($t, '\[/(?:users|groups|servicePrincipals|devices)/([^/\]]+)'); if ($m.Success -and $Names.ContainsKey($m.Groups[1].Value) -and $Names[$m.Groups[1].Value]) { "$($Names[$m.Groups[1].Value]): $t" } else { $t } }) }
            $first = $fl[0]; $roleHit = @($fl | Where-Object { Test-AsoRoleError $_ }).Count
            $Result.Notes.Add("Section '$Section': $($fl.Count) item(s) could not be read ($first)$(if ($roleHit) { ' - the signed-in account is missing an admin / reader role' }). The numbers in this section may be too low.")
            $shown = @($fl | Select-Object -First 3) -join ' | '
            Write-AsoLog "Section '$Section' for $($Result.TenantName): $($fl.Count) batch item(s) refused ($shown$(if ($fl.Count -gt 3) { " | and $($fl.Count - 3) more" }))" 'WARN'
            if ($Result.Status -eq 'Completed') { $Result.Status = 'Partial' }
        }
    }
    catch {
        $msg = $_.Exception.Message
        if (Test-AsoRoleError $msg) {
            # the account has no (active) admin / reader role: ONE clear note per result instead of one per section
            $lead = 'The signed-in account has no admin role that can read this (for example an expired PIM activation). Activate the PIM role or assign Global Reader + Security Reader (Intune: Intune Administrator or a read-only Intune role), then run again. Affected: '
            $i = -1; for ($n = 0; $n -lt $Result.Notes.Count; $n++) { if ([string]$Result.Notes[$n] -like "$lead*") { $i = $n; break } }
            if ($i -ge 0) { $Result.Notes[$i] = "$($Result.Notes[$i]), $Section" }
            else { $Result.Notes.Add("$lead$Section"); Write-AsoLog "Section '$Section' failed for $($Result.TenantName): missing admin role ($msg)" 'WARN' }
        } else {
            Write-AsoLog "Section '$Section' failed for $($Result.TenantName): $msg" 'WARN'
            $Result.Notes.Add("Section '$Section' could not be completed: $msg")
        }
        if ($Result.Status -eq 'Completed') { $Result.Status = 'Partial' }
        $Result._Sections.failed++
    }
}


# ---------- local settings / UI state / data folder protection ----------
function Get-AsoLocalSetting([string]$Name, $Default = $null) {
    $o = Read-AsoJson (Join-Path (Get-AsoDataDir) 'local-settings.json')
    if ($o -and $o.PSObject.Properties[$Name]) { $o.$Name } else { $Default }
}
function Invoke-AsoNamedLock {
    <# One writer at a time for a small read-modify-write file (named mutex: also across runspaces and processes). Parameter names are unusual on purpose:
       the script block sees this function's variables, so they must not hide the caller's ($Name, $Value...). #>
    param([string]$LockName, [scriptblock]$LockScript, [int]$LockTimeoutMs = 15000)
    $lockM = New-Object System.Threading.Mutex($false, "ALSecuro-$LockName"); $lockGot = $false
    try {
        try { $lockGot = $lockM.WaitOne($LockTimeoutMs) } catch [System.Threading.AbandonedMutexException] { $lockGot = $true }
        if (-not $lockGot) { throw "Another ALSecuro task is still writing '$LockName' - nothing was changed. Please try again." }
        & $LockScript
    }
    finally { if ($lockGot) { try { $lockM.ReleaseMutex() } catch { } }; $lockM.Dispose() }
}
function Set-AsoLocalSetting([string]$Name, $Value) {
    Invoke-AsoNamedLock 'local-settings' {
        $f = Join-Path (Get-AsoDataDir) 'local-settings.json'; $h = [ordered]@{}
        $o = Read-AsoJson $f; if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
        $h[$Name] = $Value; Save-AsoJson -Object $h -Path $f -Depth 4
    }
}
function Get-AsoUiState { $o = Read-AsoJson (Join-Path (Get-AsoDataDir) 'ui-state.json'); if ($o) { $o } else { [pscustomobject]@{} } }
function Set-AsoUiState($Patch) {
    Invoke-AsoNamedLock 'ui-state' {
        $f = Join-Path (Get-AsoDataDir) 'ui-state.json'; $h = [ordered]@{}
        $o = Read-AsoJson $f; if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
        foreach ($k in $Patch.Keys) {
            if ($null -eq $Patch[$k]) { if ($h.Contains([string]$k)) { $h.Remove([string]$k) } }
            else { $h[[string]$k] = $Patch[$k] }
        }
        Save-AsoJson -Object $h -Path $f -Depth 6
    }
}

function Protect-AsoFolder([string]$Path) {
    # Only the current Windows user (and SYSTEM) can read the data / token folders.
    try {
        if ($IsWindows) { & icacls.exe $Path /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" "SYSTEM:(OI)(CI)F" 2>&1 | Out-Null }
        else { & chmod 700 $Path 2>&1 | Out-Null }
    } catch { Write-AsoLog "Could not restrict folder permissions on ${Path}: $($_.Exception.Message)" 'WARN' }
}
function Initialize-AsoDataSecurity {
    $d = Get-AsoDataDir
    if (-not (Test-Path (Join-Path $d '.protected'))) { Protect-AsoFolder $d; try { Set-Content -Path (Join-Path $d '.protected') -Value (Get-Date).ToString('o') -Encoding ASCII } catch { } }
}

function Get-AsoLocalVersion {
    # the installed version (VERSION file in the program folder)
    $f = Join-Path (Get-AsoRoot) 'VERSION'
    if (Test-Path -LiteralPath $f) { $v = ([IO.File]::ReadAllText($f)).Trim(); if ($v) { return $v } }
    '0.0.0'
}
