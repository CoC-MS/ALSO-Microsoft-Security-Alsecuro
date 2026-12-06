# Local web UI host. Loopback only (127.0.0.1), random port, per-session secret, strict Host/Origin checks, no CORS, security headers.
# Everything the UI shows is served from this process; nothing is sent to any cloud service by the UI itself.

$script:Web = @{ Token = ''; Port = 0; Listener = $null; LastPing = $null; Running = $false; Started = $null }

$script:AsoMime = @{ '.html' = 'text/html; charset=utf-8'; '.js' = 'text/javascript; charset=utf-8'; '.css' = 'text/css; charset=utf-8'; '.png' = 'image/png'; '.svg' = 'image/svg+xml'; '.json' = 'application/json; charset=utf-8'; '.csv' = 'text/csv; charset=utf-8'; '.xlsx' = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'; '.ico' = 'image/x-icon'; '.woff2' = 'font/woff2'; '.docx' = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'; '.pdf' = 'application/pdf' }

function New-AsoSessionToken { $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('x2') }) }

function Test-AsoConstEq([string]$a, [string]$b) {
    if ($a.Length -ne $b.Length) { return $false }
    $r = 0; for ($i = 0; $i -lt $a.Length; $i++) { $r = $r -bor ([int][char]$a[$i] -bxor [int][char]$b[$i]) }; $r -eq 0
}

function Set-AsoSecurityHeaders($Resp, [string]$Csp) {
    $Resp.Headers['Content-Security-Policy'] = $Csp
    $Resp.Headers['X-Content-Type-Options'] = 'nosniff'
    $Resp.Headers['Referrer-Policy'] = 'no-referrer'
    $Resp.Headers['Cache-Control'] = 'no-store'
    $Resp.Headers['X-Frame-Options'] = 'SAMEORIGIN'
    $Resp.Headers['Cross-Origin-Resource-Policy'] = 'same-origin'
}
$script:CspApp = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"
$script:CspReport = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'self'; base-uri 'none'"
$script:CspExternal = "default-src 'self' 'unsafe-inline' data: blob:; frame-ancestors 'self'; base-uri 'none'"

function Send-AsoBytes($Ctx, [byte[]]$Bytes, [string]$Type, [int]$Status = 200, [string]$Csp = $script:CspApp, [string]$FileName) {
    $r = $Ctx.Response; $r.StatusCode = $Status; $r.ContentType = $Type; Set-AsoSecurityHeaders $r $Csp
    if ($FileName) { $r.Headers['Content-Disposition'] = 'attachment; filename="' + ($FileName -replace '[^A-Za-z0-9._\-]', '_') + '"' }
    $r.ContentLength64 = $Bytes.Length
    try { $r.OutputStream.Write($Bytes, 0, $Bytes.Length) } catch { }
    try { $r.OutputStream.Close() } catch { }
}
function Send-AsoText($Ctx, [string]$Text, [string]$Type = 'text/plain; charset=utf-8', [int]$Status = 200) { Send-AsoBytes $Ctx ([Text.Encoding]::UTF8.GetBytes($Text)) $Type $Status }
function Send-AsoJson($Ctx, $Obj, [int]$Status = 200) { Send-AsoText $Ctx ($Obj | ConvertTo-Json -Depth 10 -Compress) 'application/json; charset=utf-8' $Status }
function Send-AsoFile($Ctx, [string]$Path, [string]$Csp = $script:CspApp, [string]$DownloadName) {
    $ext = [IO.Path]::GetExtension($Path).ToLowerInvariant(); $type = if ($script:AsoMime.ContainsKey($ext)) { $script:AsoMime[$ext] } else { 'application/octet-stream' }
    Send-AsoBytes $Ctx ([IO.File]::ReadAllBytes($Path)) $type 200 $Csp $DownloadName
}

function Resolve-AsoSafePath([string]$Root, [string]$Relative) {
    # Path traversal guard: the resolved file must stay inside $Root.
    $rel = [Uri]::UnescapeDataString($Relative).Replace('/', [IO.Path]::DirectorySeparatorChar).TrimStart([IO.Path]::DirectorySeparatorChar)
    if ($rel -match '\.\.' -or $rel.Contains([char]0)) { return $null }
    $full = [IO.Path]::GetFullPath((Join-Path $Root $rel)); $rootFull = [IO.Path]::GetFullPath($Root)
    if (-not $full.StartsWith($rootFull.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    if (Test-Path -LiteralPath $full -PathType Leaf) { $full } else { $null }
}

function Read-AsoRequestBody($Ctx) {
    $req = $Ctx.Request; if (-not $req.HasEntityBody) { return @{} }
    if ($req.ContentLength64 -gt 40MB) { throw 'Request too large.' }
    $sr = New-Object IO.StreamReader($req.InputStream, [Text.Encoding]::UTF8); $txt = $sr.ReadToEnd(); $sr.Close()
    if (-not $txt) { return @{} }
    $txt | ConvertFrom-Json -AsHashtable
}

function Test-AsoRequestAllowed($Ctx) {
    $req = $Ctx.Request; $port = $script:Web.Port
    $hostOk = @("127.0.0.1:$port", "localhost:$port") -contains [string]$req.Headers['Host']
    if (-not $hostOk) { return 'bad host' }          # DNS-rebinding defence
    if ($req.HttpMethod -ne 'GET') {
        $o = [string]$req.Headers['Origin']
        if ($o -and @("http://127.0.0.1:$port", "http://localhost:$port") -notcontains $o) { return 'bad origin' }
        if ([string]$req.Headers['X-ALSecuro'] -ne '1') { return 'missing header' }
        if (-not ([string]$req.ContentType).StartsWith('application/json')) { return 'bad content type' }
    }
    $c = $req.Cookies['aso']
    if (-not $c -or -not (Test-AsoConstEq $c.Value $script:Web.Token)) { return 'unauthorised' }
    $null
}

function Handle-AsoRequest($Ctx) {
    $req = $Ctx.Request; $resp = $Ctx.Response
    $path = $req.Url.AbsolutePath; $method = $req.HttpMethod
    try {
        # one-time entry: /?t=<token> -> cookie -> redirect (token never stays in the address bar / history)
        $hostOk = @("127.0.0.1:$($script:Web.Port)", "localhost:$($script:Web.Port)") -contains [string]$req.Headers['Host']
        if (-not $hostOk) { Send-AsoText $Ctx 'Forbidden' 'text/plain' 403; return }
        if ($method -eq 'GET' -and $path -eq '/' -and $req.QueryString['t']) {
            if (Test-AsoConstEq ([string]$req.QueryString['t']) $script:Web.Token) {
                $resp.Headers.Add('Set-Cookie', "aso=$($script:Web.Token); Path=/; HttpOnly; SameSite=Strict")
                $resp.StatusCode = 302; $resp.Headers['Location'] = '/'; Set-AsoSecurityHeaders $resp $script:CspApp; $resp.Close(); return
            }
            Send-AsoText $Ctx 'Invalid or expired link. Start ALSecuro again.' 'text/plain' 403; return
        }
        $deny = Test-AsoRequestAllowed $Ctx
        if ($deny) { Send-AsoText $Ctx "Forbidden ($deny). Open ALSecuro from the Start shortcut." 'text/plain' 403; return }
        $script:Web.LastPing = Get-Date

        if ($path.StartsWith('/api/')) {
            # API reads also need the app's header (a link or image on another site carries the cookie but never this header).
            # Only plain download links opened by the console itself are allowed without it.
            if ($method -eq 'GET' -and [string]$req.Headers['X-ALSecuro'] -ne '1' -and $path -notin '/api/golden/export') { Send-AsoText $Ctx 'Forbidden (missing header).' 'text/plain' 403; return }
            $body = if ($method -eq 'GET') { @{} } else { Read-AsoRequestBody $Ctx }
            $q = @{}; foreach ($k in $req.QueryString.AllKeys) { if ($k) { $q[$k] = $req.QueryString[$k] } }
            $result = Invoke-AsoApi -Method $method -Path $path.Substring(5) -Body $body -Query $q -Ctx $Ctx
            if ($null -ne $result -and $result -isnot [string] -and $result.PSObject.Properties['__sent']) { return }
            Send-AsoJson $Ctx $result; return
        }
        if ($method -ne 'GET') { Send-AsoText $Ctx 'Not found' 'text/plain' 404; return }
        $webRoot = Join-Path (Get-AsoRoot) 'src/Web'
        if ($path -eq '/') {
            $html = [IO.File]::ReadAllText((Join-Path $webRoot 'index.html')); $ui = Get-AsoUiState
            if ($ui.theme -eq 'dark') { $html = $html.Replace('data-theme="light"', 'data-theme="dark"') }
            Send-AsoText $Ctx $html 'text/html; charset=utf-8'; return
        }
        if ($path.StartsWith('/reports/')) { $f = Resolve-AsoSafePath (Get-AsoSubDir 'reports') $path.Substring(9); if ($f) { Send-AsoFile $Ctx $f $script:CspReport } else { Send-AsoText $Ctx 'Not found' 'text/plain' 404 }; return }
        $f = Resolve-AsoSafePath $webRoot $path
        if ($f) { Send-AsoFile $Ctx $f } else { $a = Resolve-AsoSafePath (Join-Path (Get-AsoRoot) 'assets') ($path -replace '^/assets/', ''); if ($a -and $path.StartsWith('/assets/')) { Send-AsoFile $Ctx $a } else { Send-AsoText $Ctx 'Not found' 'text/plain' 404 } }
    } catch {
        Write-AsoLog "Request $method $path failed: $($_.Exception.Message)" 'ERROR'
        try { Send-AsoJson $Ctx @{ ok = $false; error = $_.Exception.Message } 500 } catch { }
    }
}

function Get-AsoIdleMinutes {
    # How long the server keeps running with no request from a browser window (the open window sends a heartbeat every minute). config\app.json: server.idleShutdownMinutes (default 480, minimum 30).
    $n = 480; try { $x = [int](Get-AsoConfig).server.idleShutdownMinutes; if ($x -ge 30) { $n = $x } } catch { }; $n
}
function Open-AsoRunningInstance {
    # $true when ALSecuro already runs for this user and its console was opened in the browser again
    param([switch]$NoBrowser)
    $f = Join-Path (Get-AsoDataDir) 'running.json'; $r = Read-AsoJson $f
    if (-not $r -or -not $r.url -or -not $r.pid) { return $false }
    if (-not (Get-Process -Id ([int]$r.pid) -ErrorAction SilentlyContinue)) { return $false }
    try { $c = New-Object Net.Sockets.TcpClient; $ok = $c.ConnectAsync('127.0.0.1', [int]$r.port).Wait(1500) -and $c.Connected; $c.Dispose(); if (-not $ok) { return $false } } catch { return $false }
    if (-not $NoBrowser) { Start-Process ([string]$r.url) }
    $true
}
function Start-AsoWebApp {
    param([switch]$NoBrowser, [int]$Port = 0)
    $script:Web.Token = New-AsoSessionToken
    $listener = $null
    foreach ($i in 1..40) {
        $p = if ($Port) { $Port } else { Get-Random -Minimum 49300 -Maximum 65000 }
        $l = New-Object Net.HttpListener; $l.Prefixes.Add("http://127.0.0.1:$p/")
        try { $l.Start(); $listener = $l; $script:Web.Port = $p; break } catch { try { $l.Close() } catch { } }
    }
    if (-not $listener) { throw 'Could not open a local port for the user interface.' }
    $script:Web.Listener = $listener; $script:Web.Running = $true; $script:Web.Started = Get-Date; $script:Web.LastPing = Get-Date
    Initialize-AsoApp
    $url = "http://127.0.0.1:$($script:Web.Port)/?t=$($script:Web.Token)"
    Write-AsoLog "ALSecuro UI listening on 127.0.0.1:$($script:Web.Port)"
    if ($env:ASO_URL_FILE) { Set-Content -Path $env:ASO_URL_FILE -Value $url -Encoding ASCII }
    # a second start (e.g. after the browser window was closed) just opens this running console again: the address is kept in the user-only data folder
    $script:Web.RunFile = Join-Path (Get-AsoDataDir) 'running.json'
    try { Save-AsoJson -Object ([pscustomobject]@{ url = $url; pid = $PID; port = $script:Web.Port; started = (Get-Date).ToUniversalTime().ToString('o') }) -Path $script:Web.RunFile -Depth 3 } catch { }
    if (-not $NoBrowser) { try { Start-Process $url } catch { Write-Host "Open this address in your browser: $url" } }
    try {
        while ($script:Web.Running) {
            $task = $listener.GetContextAsync()
            while (-not $task.Wait(400)) {
                # the PC slept (or the process was suspended): the browser gets a fresh idle window instead of the server stopping the moment the PC wakes up
                if ($script:LastTickAt -and ((Get-Date) - $script:LastTickAt).TotalMinutes -gt 2) { $script:Web.LastPing = Get-Date; Write-AsoLog 'The computer was asleep - ALSecuro keeps running' }
                $script:LastTickAt = Get-Date; try { Invoke-AsoTick } catch { Write-AsoLog "Tick error: $($_.Exception.Message)" 'ERROR' }
                if (((Get-Date) - $script:Web.LastPing).TotalMinutes -gt (Get-AsoIdleMinutes) -and $script:ActiveJobs.Count -eq 0 -and $script:ConsoleQueue.Count -eq 0 -and -not (Test-AsoBackgroundOn)) { $script:Web.Running = $false; Write-AsoLog "No browser window has used ALSecuro for $(Get-AsoIdleMinutes) minutes - shutting down"; break }
                if (-not $script:Web.Running) { break }
            }
            if ($task.IsCompleted -and -not $task.IsFaulted) { Handle-AsoRequest $task.Result }
            # busy UI (several tabs polling): still let jobs finish and progress move at least every 400 ms
            if (-not $script:LastTickAt -or ((Get-Date) - $script:LastTickAt).TotalMilliseconds -ge 400) { $script:LastTickAt = Get-Date; try { Invoke-AsoTick } catch { Write-AsoLog "Tick error: $($_.Exception.Message)" 'ERROR' } }
        }
    } finally { try { $listener.Stop(); $listener.Close() } catch { }; try { if ($script:Web.RunFile) { Remove-Item -LiteralPath $script:Web.RunFile -Force -ErrorAction SilentlyContinue } } catch { }; Write-AsoLog 'ALSecuro stopped' }
}
