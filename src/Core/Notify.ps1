# Alerts: tell the MSP that something needs attention, without anyone having the window open.
# Three optional channels: a Windows notification on this PC, a Teams channel (webhook address of a Teams workflow) and a generic JSON webhook (ticket / PSA system).
# What is sent: the kind of event, how many customers and their names - never tokens, accounts, policy contents or file paths.
# A webhook address is a secret (whoever has it can post to the channel): it is stored encrypted for this Windows user (DPAPI), never shown again in the
# window, never written to the log. On other operating systems there is no DPAPI, so the address is kept in memory until ALSecuro closes.
# Only https addresses are accepted and redirects are not followed, so the text cannot end up somewhere else.

$script:AsoNotifyMem = @{ teams = ''; webhook = '' }

function Get-AsoNotifyFile { Join-Path (Get-AsoSubDir 'notify') 'notify.json' }
function Get-AsoNotifyLastFile { Join-Path (Get-AsoSubDir 'notify') 'last.json' }
function Get-AsoNotifyKinds {
    [ordered]@{
        baseline     = 'New deviations from the baseline'
        outside      = 'Changes made outside ALSecuro'
        backupFailed = 'Scheduled backup failed'
        health       = 'Break-glass accounts have a new problem'
        changelog    = 'The change log failed its check'
        signin       = 'Sign-ins for reading have ended'
        rule         = 'The approved fix rule created missing policies'
        ruleStopped  = 'The approved fix rule was stopped'
        test         = 'Test alert'
    }
}

function Test-AsoNotifyUrl([string]$Url) {
    <# '' when the address can be used, else the reason in plain words. #>
    if (-not $Url) { return 'Enter an address.' }
    if ($Url.Length -gt 2000) { return 'The address is too long (2000 characters at most).' }
    if ($Url -match '[\x00-\x20\x7f"<>\\^`{|}]') { return 'The address contains spaces or characters that are not allowed in a web address.' }
    $u = $null; if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { return 'This is not a complete web address.' }
    if ($u.Scheme -ne 'https') { return 'Only https addresses are accepted.' }
    if (-not $u.Host -or $u.UserInfo) { return 'The address must name a server and must not contain a user name or password.' }
    ''
}
function Protect-AsoNotifyText([string]$Text) {
    if (-not $IsWindows -or -not $Text) { return '' }
    ConvertFrom-SecureString (ConvertTo-SecureString $Text -AsPlainText -Force)   # DPAPI, CurrentUser scope
}
function Unprotect-AsoNotifyText([string]$Enc) {
    if (-not $IsWindows -or -not $Enc) { return '' }
    try { [Net.NetworkCredential]::new('', (ConvertTo-SecureString $Enc)).Password } catch { '' }   # another Windows user or PC: unreadable, treated as not set
}

function Get-AsoNotifyConfig {
    <# Windows (bool), Teams and Webhook (clear addresses, '' = not set). Only for sending - never return this to the browser. #>
    $d = Read-AsoJson (Get-AsoNotifyFile)
    $t = ''; $w = ''
    if ($IsWindows) { if ($d) { $t = Unprotect-AsoNotifyText ([string]$d.teams); $w = Unprotect-AsoNotifyText ([string]$d.webhook) } }
    else { $t = [string]$script:AsoNotifyMem.teams; $w = [string]$script:AsoNotifyMem.webhook }
    if ($t -and (Test-AsoNotifyUrl $t)) { $t = '' }; if ($w -and (Test-AsoNotifyUrl $w)) { $w = '' }
    @{ Windows = [bool]($d -and $d.windows); Teams = $t; Webhook = $w }
}
function Set-AsoNotifyConfig {
    <# $null = leave as it is, '' = remove. Throws with the reason when an address is not accepted. #>
    param($Windows = $null, $Teams = $null, $Webhook = $null)
    foreach ($x in @($Teams, $Webhook)) { if ($x) { $why = Test-AsoNotifyUrl ([string]$x); if ($why) { throw $why } } }
    Invoke-AsoNamedLock 'notify' {
        $d = Read-AsoJson (Get-AsoNotifyFile)
        $o = [ordered]@{ windows = [bool]($d -and $d.windows); teams = $(if ($d) { [string]$d.teams } else { '' }); webhook = $(if ($d) { [string]$d.webhook } else { '' }) }
        if ($null -ne $Windows) { $o.windows = [bool]$Windows }
        if ($null -ne $Teams) { $o.teams = Protect-AsoNotifyText ([string]$Teams); $script:AsoNotifyMem.teams = [string]$Teams }
        if ($null -ne $Webhook) { $o.webhook = Protect-AsoNotifyText ([string]$Webhook); $script:AsoNotifyMem.webhook = [string]$Webhook }
        Save-AsoJson -Object $o -Path (Get-AsoNotifyFile) -Depth 2
    }
}
function Get-AsoNotifyView {
    <# For the Settings page: what is switched on. Of an address only the server name is shown. #>
    $c = Get-AsoNotifyConfig; $hostOf = { param($u) if ($u) { try { ([Uri]$u).Host } catch { '' } } else { '' } }
    $last = Read-AsoJson (Get-AsoNotifyLastFile)
    [pscustomobject]@{ windows = $c.Windows; windowsAvailable = [bool]$IsWindows; teamsSet = [bool]$c.Teams; teamsHost = (& $hostOf $c.Teams); webhookSet = [bool]$c.Webhook; webhookHost = (& $hostOf $c.Webhook)
        stored = [bool]$IsWindows; last = $last }
}

function ConvertTo-AsoNotifyText([string]$Text, [int]$Max = 100) {
    $t = ($Text -replace '[\x00-\x1f\x7f]', ' ').Trim(); if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }; $t
}
function New-AsoNotifyMessage {
    <# One alert as title, one line of text, and the two JSON bodies. Customers: display names only. #>
    param([string]$Kind, [string[]]$Customers = @(), [int]$Count = 0, [string]$Version = '')
    $kinds = Get-AsoNotifyKinds; if (-not $kinds.Contains($Kind)) { throw "Unknown kind of alert: $Kind" }
    $names = @($Customers | Where-Object { $_ } | ForEach-Object { ConvertTo-AsoNotifyText $_ } | Select-Object -Unique)
    if ($Count -lt $names.Count) { $Count = $names.Count }
    $shown = @($names | Select-Object -First 20); $more = [math]::Max(0, $Count - $shown.Count)
    $title = "ALSecuro: $($kinds[$Kind])"
    $text = switch ($Kind) {
        'test' { 'This is a test. Alerts from this PC arrive here.' }
        'changelog' { 'The change log on the PC that sent this alert was edited, or entries were removed. Open Security info > Change log and press Verify.' }
        'signin' { "$Count sign-in(s) for reading have ended. Scheduled checks and backups skip these customers until someone signs in again." }
        default { "$Count customer(s)$(if ($shown.Count) { ': ' + ($shown -join ', ') })$(if ($more -and $shown.Count) { " and $more more" })." }
    }
    $utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $generic = [ordered]@{ product = 'ALSecuro'; version = $Version; kind = $Kind; title = [string]$kinds[$Kind]; count = $Count; customers = $shown; more = $more; utc = $utc } | ConvertTo-Json -Depth 3 -Compress
    # Teams workflow ("Post to a channel when a webhook request is received"): a message with one Adaptive Card
    $card = [ordered]@{ type = 'message'; attachments = @([ordered]@{ contentType = 'application/vnd.microsoft.card.adaptive'; content = [ordered]@{
                    '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'; type = 'AdaptiveCard'; version = '1.4'
                    body = @([ordered]@{ type = 'TextBlock'; text = $title; weight = 'Bolder'; size = 'Medium'; wrap = $true }, [ordered]@{ type = 'TextBlock'; text = $text; wrap = $true },
                        [ordered]@{ type = 'TextBlock'; text = "Sent $utc. Open ALSecuro on the PC that sent this alert to see the details."; isSubtle = $true; wrap = $true }) } }) } | ConvertTo-Json -Depth 8 -Compress
    [pscustomobject]@{ Kind = $Kind; Title = $title; Text = $text; Teams = $card; Webhook = $generic }
}

function Send-AsoNotifyHttp {
    <# Posts one JSON body. Returns ok / status / error; the error never contains the address. One try only - an alert is not worth hammering a server. #>
    param([string]$Url, [string]$Json)
    $why = Test-AsoNotifyUrl $Url; if ($why) { return [pscustomobject]@{ ok = $false; status = 0; error = $why } }
    try {
        $r = Invoke-WebRequest -Method Post -Uri $Url -Body ([Text.Encoding]::UTF8.GetBytes($Json)) -ContentType 'application/json; charset=utf-8' -TimeoutSec 15 -MaximumRedirection 0 -SkipHttpErrorCheck -UseBasicParsing -ErrorAction Stop
        $code = [int]$r.StatusCode
        if ($code -ge 200 -and $code -lt 300) { return [pscustomobject]@{ ok = $true; status = $code; error = '' } }
        [pscustomobject]@{ ok = $false; status = $code; error = $(if ($code -ge 300 -and $code -lt 400) { 'The server answered with a redirect, which is not followed.' } else { "The server answered with status $code." }) }
    } catch {
        $m = [string]$_.Exception.Message; $m = $m.Replace($Url, '(address)'); try { $q = ([Uri]$Url).PathAndQuery; if ($q.Length -gt 1) { $m = $m.Replace($q, '(path)') } } catch { }
        # with redirects switched off PowerShell reports a redirect answer as this error instead of a status
        if ($m -match 'Operation is not valid due to the current state') { $m = 'The server answered with a redirect, which is not followed.' }
        [pscustomobject]@{ ok = $false; status = 0; error = (ConvertTo-AsoNotifyText $m 200) }
    }
}

$script:AsoNotifyIcons = New-Object System.Collections.Generic.List[object]
function Send-AsoWindowsNotification([string]$Title, [string]$Text) {
    <# A notification in the Windows notification area. $true when Windows took it. #>
    if (-not $IsWindows) { return $false }
    try {
        Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing
        Clear-AsoWindowsNotifications -OlderThanSeconds 0
        $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Information; $n.Text = 'ALSecuro'; $n.Visible = $true
        $n.ShowBalloonTip(15000, (ConvertTo-AsoNotifyText $Title 60), (ConvertTo-AsoNotifyText $Text 250), [System.Windows.Forms.ToolTipIcon]::Info)
        $script:AsoNotifyIcons.Add(@{ Icon = $n; At = Get-Date })
        $true
    } catch { Write-AsoLog "Windows notification could not be shown: $($_.Exception.Message)" 'WARN'; $false }
}
function Clear-AsoWindowsNotifications([int]$OlderThanSeconds = 60) {
    # the icon in the notification area is removed again a minute after the notification
    foreach ($x in @($script:AsoNotifyIcons.ToArray())) { if (((Get-Date) - $x.At).TotalSeconds -ge $OlderThanSeconds) { try { $x.Icon.Visible = $false; $x.Icon.Dispose() } catch { }; [void]$script:AsoNotifyIcons.Remove($x) } }
}
