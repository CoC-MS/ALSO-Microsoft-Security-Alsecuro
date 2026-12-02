# Offline HTML reporting: multi-customer dashboard + per-customer detail reports.
# Self-contained files (no network, no external scripts). Tenant data is embedded as inert JSON and rendered with textContent only.
# Light theme is the default; dark theme is a toggle (remembered in the browser, or passed from the app via #theme=dark).

$script:AsoBrand = 'ALSecuro'
$script:AsoBrandSub = 'by ALSO Group'

$script:AsoDashColumns = @(
    @{ A = 'SecurityAssessment'; K = 'overallPct'; H = 'Security score' }
    @{ A = 'TenantSettings'; K = 'drift'; H = 'Tenant settings off baseline' }
    @{ A = 'TenantSettings'; K = 'highDrift'; H = 'High-risk setting drift' }
    @{ A = 'Licensing'; K = 'plan'; H = 'Licence plan' }
    @{ A = 'SecureScore'; K = 'percent'; H = 'Secure Score' }
    @{ A = 'Vulnerabilities'; K = 'critical'; H = 'Critical vulnerabilities' }
    @{ A = 'Vulnerabilities'; K = 'high'; H = 'High vulnerabilities' }
    @{ A = 'SecurityAlerts'; K = 'openHighCritical'; H = 'High alerts' }
    @{ A = 'SecurityAlerts'; K = 'open'; H = 'Open alerts' }
    @{ A = 'GoldenDrift'; K = 'drifted'; H = 'Drift vs golden' }
    @{ A = 'Backups'; K = 'backupAgeDays'; H = 'Backup age (d)' }
    @{ A = 'ConditionalAccess'; K = 'coverage'; H = 'CA coverage' }
    @{ A = 'ConditionalAccess'; K = 'excessiveExclusions'; H = 'CA exclusions' }
    @{ A = 'ConditionalAccess'; K = 'drift'; H = 'CA drift' }
    @{ A = 'EnterpriseApps'; K = 'riskCritical'; H = 'Critical apps' }
    @{ A = 'EnterpriseApps'; K = 'expiredCreds'; H = 'Expired creds' }
    @{ A = 'EnterpriseApps'; K = 'appsWithOwner'; H = 'Apps with owners' }
    @{ A = 'Roles'; K = 'gaActive'; H = 'Global admins' }
    @{ A = 'Roles'; K = 'permanentPriv'; H = 'Permanent priv.' }
    @{ A = 'AuthMethods'; K = 'mfaPct'; H = 'MFA %' }
    @{ A = 'AuthMethods'; K = 'adminNoMfa'; H = 'Admins no MFA' }
    @{ A = 'InactiveUsers'; K = 'inactiveInternal'; H = 'Inactive users' }
    @{ A = 'InactiveUsers'; K = 'inactiveGuests'; H = 'Inactive guests' }
    @{ A = 'SitesGroups'; K = 'm365NoOwner'; H = 'Groups w/o owner' }
    @{ A = 'SitesGroups'; K = 'inactiveSites'; H = 'Inactive sites' }
    @{ A = 'Devices'; K = 'nonCompliant'; H = 'Non-compliant' }
    @{ A = 'Devices'; K = 'inactiveIntune'; H = 'Inactive devices' }
    @{ A = 'Devices'; K = 'unencryptedAll'; H = 'Not encrypted' }
    @{ A = 'Devices'; K = 'notUpdated'; H = 'Not updated' }
    @{ A = 'AzureBaseline'; K = 'nonCompliant'; H = 'Azure findings' }
)

function Get-AsoLogoDataUri {
    if (-not $script:AsoLogoUri) {
        $f = Join-Path (Get-AsoRoot) 'assets/also-logo.png'
        $script:AsoLogoUri = if (Test-Path $f) { 'data:image/png;base64,' + [Convert]::ToBase64String([IO.File]::ReadAllBytes($f)) } else { '' }
    }
    $script:AsoLogoUri
}

function Get-AsoHtmlCss {
@'
:root{--bg:#f5f7fa;--panel:#fff;--panel2:#eef2f7;--text:#172033;--muted:#5b6678;--line:#dbe1e8;--accent:#00677f;--violet:#00677f;--orange:#ff7a1a;--hero:linear-gradient(135deg,#e4f6fa 0%,#f3eeff 55%,#fff1e6 100%);--accent-ink:#fff;--ok:#12805c;--okbg:#dff5ec;--warn:#9a6700;--warnbg:#fff1cc;--bad:#b42318;--badbg:#fde3e0;--info:#33527f;--infobg:#e6eefb;--shadow:0 2px 4px rgba(16,42,67,.04),0 10px 28px rgba(16,42,67,.08)}
[data-theme=dark]{--bg:#0f172a;--panel:#162033;--panel2:#1e2b44;--text:#e8edf7;--muted:#9aa9c6;--line:#2a3757;--accent:#3cc3df;--violet:#3cc3df;--hero:linear-gradient(135deg,#12303d,#162033);--accent-ink:#06142e;--ok:#4ade9f;--okbg:#10382d;--warn:#fbc34a;--warnbg:#3c2f0c;--bad:#ff8a80;--badbg:#431a18;--info:#9db9e8;--infobg:#1c2c4d;--shadow:0 1px 2px rgba(0,0,0,.4),0 4px 14px rgba(0,0,0,.35)}
*{box-sizing:border-box}html,body{margin:0}body{font-family:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;background:var(--bg);color:var(--text);font-size:14px;line-height:1.45}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
html.embed header.top,html.embed body:before{display:none}html.embed main{padding-top:10px}
body:before{content:'';display:block;height:5px;background:linear-gradient(90deg,#6fd36f,#00677f 22%,#7c4dff 45%,#ff7a1a 68%,#f5d90a 84%,#2d7bff)}
header.top{display:flex;align-items:center;gap:16px;padding:12px 28px;backdrop-filter:blur(14px);background:var(--panel);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
.brand{display:flex;align-items:baseline;gap:10px}.brand b.wm{font-size:26px;font-weight:800;letter-spacing:-.5px;color:var(--text)}.wm i{font-style:normal;-webkit-background-clip:text;background-clip:text;color:transparent}.wm .wA{background-image:linear-gradient(150deg,#7bd96f 10%,#00677f 90%)}.wm .wL{background-image:linear-gradient(160deg,#7c4dff 5%,#ff7a1a 95%)}.wm .wS{background-image:linear-gradient(165deg,#f5d90a 5%,#2d7bff 95%)}.wm .wO{background-image:linear-gradient(150deg,#111827 5%,#9aa3b2 95%)}[data-theme=dark] .wm .wO{background-image:linear-gradient(150deg,#fff 5%,#6b7280 95%)}.brand span{color:var(--muted);font-size:12px}
.spacer{flex:1}.btn{border:1px solid var(--line);background:var(--panel2);color:var(--text);padding:7px 16px;border-radius:999px;cursor:pointer;font:inherit}.btn:hover{border-color:var(--accent)}.eyebrow{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);font-weight:700}.hero{background:var(--hero);border:1px solid var(--line);border-radius:26px;padding:22px 24px;margin-bottom:20px;box-shadow:var(--shadow)}.hero h1{font-size:28px}.tile.first{background:var(--accent);color:var(--accent-ink);border-color:var(--accent)}.tile.first .l{color:var(--accent-ink);opacity:.85}
.btn.primary{background:var(--accent);color:var(--accent-ink);border-color:var(--accent)}
main{padding:20px 22px;max-width:none;width:100%;margin:0;box-sizing:border-box}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:26px 0 10px}.sub{color:var(--muted);margin-bottom:18px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:12px}
.tile{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--violet);border-radius:16px;padding:14px 16px;box-shadow:var(--shadow)}
.tile .v{font-size:28px;font-weight:700}.tile .l{color:var(--muted);font-size:12px}.tile.ok{border-left-color:var(--ok)}.tile.warn{border-left-color:var(--warn)}.tile.bad{border-left-color:var(--bad)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:18px;box-shadow:var(--shadow);overflow:hidden}
table{border-collapse:collapse;width:100%}th,td{padding:6px 8px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}td{max-width:560px}
th{background:var(--panel2);font-weight:600;font-size:12px;color:var(--muted);white-space:normal;min-width:64px;cursor:pointer;position:sticky;top:0}th.num,td.num{white-space:nowrap}a.cell-link{font-weight:600;white-space:nowrap}tr:hover td{background:var(--panel2)}
.card.click{cursor:pointer}.card.click:hover{border-color:var(--accent)}.scroll{max-height:calc(100vh - 260px);min-height:240px;overflow:auto}.num{text-align:right;font-variant-numeric:tabular-nums}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;background:var(--infobg);color:var(--info);white-space:nowrap}
.b-ok{background:var(--okbg);color:var(--ok)}.b-warn{background:var(--warnbg);color:var(--warn)}.b-bad{background:var(--badbg);color:var(--bad)}
.cell{display:inline-block;min-width:38px;text-align:center;padding:3px 8px;border-radius:8px;font-weight:600;background:var(--panel2);color:var(--muted)}
.c-ok{background:var(--okbg);color:var(--ok)}.c-warn{background:var(--warnbg);color:var(--warn)}.c-bad{background:var(--badbg);color:var(--bad)}.c-info{background:var(--infobg);color:var(--info)}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0 12px}.tab{padding:7px 14px;border-radius:8px;border:1px solid var(--line);background:var(--panel);cursor:pointer}.tab.on{background:var(--accent);color:var(--accent-ink);border-color:var(--accent)}
.bar{display:flex;gap:10px;align-items:center;padding:10px;border-bottom:1px solid var(--line);flex-wrap:wrap}.bar input{flex:1;min-width:200px;padding:8px 10px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--text);font:inherit}
.find{display:flex;gap:12px;padding:10px 14px;border-bottom:1px solid var(--line);align-items:flex-start}.find:last-child{border-bottom:0}.find .t{font-weight:600}.find .d{color:var(--muted);font-size:13px}
.score{display:inline-block;width:46px;height:46px;border-radius:50%;line-height:46px;text-align:center;font-weight:700;border:4px solid var(--info)}.score.ok{border-color:var(--ok)}.score.warn{border-color:var(--warn)}.score.bad{border-color:var(--bad)}
.note{background:var(--infobg);color:var(--info);border-radius:8px;padding:8px 12px;margin:6px 0;font-size:13px}.muted{color:var(--muted)}.more{padding:10px;text-align:center}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:16px}
'@
}

function Get-AsoHtmlThemeJs {
@'
function asoTheme(){var t='light';try{var m=/theme=(dark|light)/.exec(location.hash);if(m){t=m[1];}else{var s=localStorage.getItem('aso-theme');if(s){t=s;}}}catch(e){}
document.documentElement.setAttribute('data-theme',t);return t;}
function asoToggle(){var t=document.documentElement.getAttribute('data-theme')==='dark'?'light':'dark';document.documentElement.setAttribute('data-theme',t);try{localStorage.setItem('aso-theme',t);}catch(e){}
var b=document.getElementById('themeBtn');if(b){b.textContent=t==='dark'?'Light mode':'Dark mode';}}
if(/embed=1/.test(location.hash)){document.documentElement.className='embed';}
asoTheme();
function el(tag,cls,text){var e=document.createElement(tag);if(cls){e.className=cls;}if(text!==undefined&&text!==null){e.textContent=String(text);}return e;}
function badgeClass(v){v=String(v||'').toLowerCase();
if(/^(critical|high|bad|expired|gap|non-compliant|noncompliant|expired|weak|none|no mfa)/.test(v)){return 'badge b-bad';}
if(/^(medium|warn|partial|expiring|long-lived|stale|inactive|report-only|single owner|no owner|weak|not in intune|not encrypted)/.test(v)){return 'badge b-warn';}
if(/^(low|ok|covered|on|compliant|phishing|standard|admin)/.test(v)){return 'badge b-ok';}return 'badge';}
'@
}

function Get-AsoHtmlShell {
    param([string]$Title, [string]$Crumb, [string]$BodyHtml, [string]$DataJson, [string]$Script)
    $css = Get-AsoHtmlCss; $theme = Get-AsoHtmlThemeJs
    $t = ConvertTo-AsoHtml $Title; $c = $Crumb
    @"
<!DOCTYPE html><html lang="en" data-theme="light"><head><meta charset="utf-8"><meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<title>$t - $($script:AsoBrand)</title><style>$css</style></head><body>
<header class="top"><div class="brand"><b class="wm"><i class="wA">A</i><i class="wL">L</i><i class="wS">S</i>ecur<i class="wO">o</i></b><span>$($script:AsoBrandSub)</span></div><div>$c</div><div class="spacer"></div>
<button class="btn" id="themeBtn" onclick="asoToggle()">Dark mode</button></header>
<main>$BodyHtml</main>
<script type="application/json" id="data">$DataJson</script>
<script>$theme
(function(){var b=document.getElementById('themeBtn');if(b){b.textContent=document.documentElement.getAttribute('data-theme')==='dark'?'Light mode':'Dark mode';}})();
var DATA=JSON.parse(document.getElementById('data').textContent);
$Script
</script></body></html>
"@
}

function Get-AsoHealthScore($Findings) {
    $w = @{ Critical = 8; High = 3; Medium = 1; Low = 0.25; Info = 0 }
    $pen = 0.0; foreach ($f in $Findings) { $pen += $w[[string]$f.Severity] }
    [int][math]::Max(0, [math]::Round(100 - $pen))
}

function Get-AsoReportPortalLinks {
    <# Links to the admin portals of THIS customer's tenant so the operator can verify what a report says. Only used inside reports. #>
    param([string]$TenantId, [string]$ResultId)
    $e = "https://entra.microsoft.com/$TenantId/#view/"; $i = "https://intune.microsoft.com/$TenantId/#view/"; $d = "https://security.microsoft.com/?tid=$TenantId"; $l = @()
    $add = { param($Label, $Url) $script:__l += , @{ Label = $Label; Url = $Url } }; $script:__l = @()
    switch ($ResultId) {
        'EnterpriseApps' { & $add 'Entra: Enterprise applications' "${e}Microsoft_AAD_IAM/StartboardApplicationsMenuBlade/~/AppAppsPreview"; & $add 'Entra: App registrations' "${e}Microsoft_AAD_RegisteredApps/ApplicationsListBlade/quickStartType~/null/sourceType/Microsoft_AAD_IAM" }
        'Roles' { & $add 'Entra: Roles and administrators' "${e}Microsoft_AAD_IAM/RolesManagementMenuBlade/~/AllRoles"; & $add 'Entra: PIM' "https://entra.microsoft.com/$TenantId/#view/Microsoft_Azure_PIMCommon/CommonMenuBlade/~/quickStart" }
        'AuthMethods' { & $add 'Entra: Authentication methods' "${e}Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/AdminAuthMethods"; & $add 'Entra: User registration details' "${e}Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/UserRegistrationDetails" }
        'InactiveUsers' { & $add 'Entra: Users' "${e}Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/AllUsers" }
        'SitesGroups' { & $add 'Microsoft 365 admin: Active sites' 'https://admin.microsoft.com/sharepoint'; & $add 'Microsoft 365 admin: Groups' 'https://admin.microsoft.com/Adminportal/Home#/groups' }
        'Devices' { & $add 'Intune: Devices' "${i}Microsoft_Intune_Devices/DevicesMenu/~/overview"; & $add 'Entra: Devices' "${e}Microsoft_AAD_Devices/DevicesMenuBlade/~/Devices" }
        'ConditionalAccess' { & $add 'Entra: Conditional Access policies' "${e}Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies"; & $add 'Entra: Named locations' "${e}Microsoft_AAD_ConditionalAccess/NamedLocationsBlade" }
        'SecurityAlerts' { & $add 'Defender: Incidents' "https://security.microsoft.com/incidents?tid=$TenantId"; & $add 'Defender: Alerts' "https://security.microsoft.com/alerts?tid=$TenantId" }
        'TenantSettings' { & $add 'Entra: User settings' "${e}Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/UserSettings"; & $add 'Entra: External collaboration' "${e}Microsoft_AAD_IAM/AllowlistPolicyBlade"; & $add 'Entra: Authentication methods' "${e}Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/AdminAuthMethods"; & $add 'SharePoint admin: Sharing' 'https://admin.microsoft.com/sharepoint?page=sharing&modal=sharing' }
        'Licensing' { & $add 'Microsoft 365 admin: Licenses' 'https://admin.microsoft.com/Adminportal/Home#/licenses' }
        'SecureScore' { & $add 'Defender: Secure Score' "https://security.microsoft.com/securescore?tid=$TenantId" }
        'Vulnerabilities' { & $add 'Defender: Vulnerability management dashboard' "https://security.microsoft.com/vulnerabilities/vulnerability-management?tid=$TenantId"; & $add 'Defender: Weaknesses' "https://security.microsoft.com/vulnerabilities/vulnerability-management-weaknesses?tid=$TenantId" }
        'AzureBaseline' { & $add 'Azure portal' "https://portal.azure.com/$TenantId"; & $add 'Defender for Cloud' "https://portal.azure.com/$TenantId/#view/Microsoft_Azure_Security/SecurityMenuBlade/~/0" }
        'SecurityAssessment' { & $add 'Entra overview' "https://entra.microsoft.com/$TenantId"; & $add 'Defender portal' $d }
        'ZeroTrust' { & $add 'Entra overview' "https://entra.microsoft.com/$TenantId" }
        default { & $add 'Entra' "https://entra.microsoft.com/$TenantId" }
    }
    $out = @($script:__l); $script:__l = @(); $out
}

function Export-AsoDetailReport {
    param([Parameter(Mandatory)]$Result, [Parameter(Mandatory)][string]$Path, [string]$BackHref = 'index.html')
    $catx = Get-AsoCategory $Result.Id; $catTitle = @((Get-AsoCategoryConfig).categories | Where-Object { $_.id -eq $catx.Cat })[0].title; if (-not $catTitle) { $catTitle = [string]$catx.Cat }
    $Result = $Result | Select-Object *, @{ n = 'PortalLinks'; e = { @(Get-AsoReportPortalLinks -TenantId $Result.TenantId -ResultId $Result.Id) } }, @{ n = 'CatPath'; e = { $catTitle + $(if ($catx.Sub) { ' > ' + $catx.Sub } else { '' }) } }, @{ n = 'TableCats'; e = { @($Result.Tables | ForEach-Object { $tc = Get-AsoCategory $Result.Id -Table $_.Id; $tt = @((Get-AsoCategoryConfig).categories | Where-Object { $_.id -eq $tc.Cat })[0].title; [pscustomobject]@{ Id = $_.Id; Path = ($tt + $(if ($tc.Sub) { ' > ' + $tc.Sub } else { '' })) } }) } }
    $json = ConvertTo-AsoSafeJsonForHtml $Result 14
    $title = "$($Result.Title) - $($Result.TenantName)"
    $body = @'
<h1 id="h"></h1><div class="sub" id="sub"></div><div class="tiles" id="kpis"></div><div id="notes"></div>
<h2>Findings</h2><div class="card" id="findings"></div>
<h2>Details</h2><div class="tabs" id="tabs"></div><div class="card"><div class="bar"><input id="q" placeholder="Search..."><button class="btn" id="csv">Export CSV</button><span class="muted" id="cnt"></span></div><div class="scroll"><table id="tbl"></table></div><div class="more" id="more"></div></div>
'@
    $js = @'
var R=DATA,cur=0,sortKey=null,sortDir=1,limit=500;
document.getElementById('h').textContent=R.Title;document.getElementById('sub').textContent=R.CatPath+' | '+R.TenantName+' | generated '+R.GeneratedUtc+' | status: '+R.Status;
var k=document.getElementById('kpis');(R.Kpis||[]).forEach(function(x){var t=el('div','tile '+x.Severity);t.appendChild(el('div','v',(x.Value===null||x.Value===undefined?'n/a':x.Value)+(x.Unit||'')));t.appendChild(el('div','l',x.Label));k.appendChild(t);});
(R.Notes||[]).forEach(function(n){document.getElementById('notes').appendChild(el('div','note',n));});
if((R.PortalLinks||[]).length){var pl=el('div','note');pl.appendChild(el('b','','Verify in the portal: '));R.PortalLinks.forEach(function(x){if(/^https:\/\/(entra|intune|security|admin|portal)\.(microsoft|azure)\.com\//.test(x.Url)){var a=el('a','',x.Label);a.href=x.Url;a.target='_blank';a.rel='noopener noreferrer';a.style.marginRight='14px';pl.appendChild(a);}});document.getElementById('notes').appendChild(pl);}
var F=document.getElementById('findings');var order={Critical:0,High:1,Medium:2,Low:3,Info:4};
var fs=(R.Findings||[]).slice().sort(function(a,b){return order[a.Severity]-order[b.Severity];});
if(!fs.length){F.appendChild(el('div','find','No findings. 🎉'));}
fs.forEach(function(f){var r=el('div','find');r.appendChild(el('span',badgeClass(f.Severity),f.Severity));var d=el('div');d.appendChild(el('div','t',f.Title+(f.Count?' ('+f.Count+')':'')));if(f.Detail){d.appendChild(el('div','d',f.Detail));}if(f.Recommendation){d.appendChild(el('div','d','Recommendation: '+f.Recommendation));}r.appendChild(d);F.appendChild(r);});
var T=R.Tables||[];var tabs=document.getElementById('tabs');(function(){var m=/[#&]table=([A-Za-z0-9_-]+)/.exec(location.hash||'');if(m){for(var i=0;i<T.length;i++){if(T[i].Id===m[1]){cur=i;}}}})();
T.forEach(function(t,i){var tc=(R.TableCats||[]).filter(function(x){return x.Id===t.Id;})[0];var b=el('div','tab',t.Title+' ('+(t.Rows||[]).length+')'+(tc&&tc.Path&&tc.Path!==R.CatPath?' - '+tc.Path:''));b.onclick=function(){cur=i;sortKey=null;limit=500;document.getElementById('q').value='';draw();};tabs.appendChild(b);});
function rows(){var t=T[cur];var q=document.getElementById('q').value.toLowerCase();var r=(t.Rows||[]).filter(function(x){if(!q){return true;}for(var i=0;i<t.Columns.length;i++){var v=x[t.Columns[i].key];if(v!==null&&v!==undefined&&String(v).toLowerCase().indexOf(q)>=0){return true;}}return false;});
if(sortKey){r=r.slice().sort(function(a,b){var x=a[sortKey],y=b[sortKey];if(x===null||x===undefined||x===''){return 1;}if(y===null||y===undefined||y===''){return -1;}if(typeof x==='number'&&typeof y==='number'){return (x-y)*sortDir;}return String(x).localeCompare(String(y))*sortDir;});}return r;}
function draw(){var t=T[cur];var tb=document.getElementById('tbl');while(tb.firstChild){tb.removeChild(tb.firstChild);}
var tabsEl=tabs.childNodes;for(var i=0;i<tabsEl.length;i++){tabsEl[i].className=i===cur?'tab on':'tab';}
if(!t){return;}var th=el('thead');var hr=el('tr');t.Columns.forEach(function(c){var h=el('th',c.type==='number'?'num':'',c.label+(sortKey===c.key?(sortDir>0?' ▲':' ▼'):''));h.onclick=function(){if(sortKey===c.key){sortDir=-sortDir;}else{sortKey=c.key;sortDir=1;}draw();};hr.appendChild(h);});th.appendChild(hr);tb.appendChild(th);
var all=rows();var body=el('tbody');all.slice(0,limit).forEach(function(r){var tr=el('tr');t.Columns.forEach(function(c){var v=r[c.key];var td=el('td',c.type==='number'?'num':'');if(v===null||v===undefined||v===''){td.textContent='';}else if(c.type==='badge'){String(v).split(', ').forEach(function(p){td.appendChild(el('span',badgeClass(p),p));td.appendChild(document.createTextNode(' '));});}else if(v===true){td.textContent='Yes';}else if(v===false){td.textContent='No';}else{var sv=String(v);var lk=/^https:\/\/(entra|intune|security|admin|portal)\.(microsoft|azure)\.com\//.exec(sv);if(lk){var lab={entra:'Open in Entra',intune:'Open in Intune',security:'Open in Defender',admin:'Open in Microsoft 365 admin',portal:'Open in Azure'}[lk[1]];var an=el('a','cell-link',lab);an.href=sv;an.target='_blank';an.rel='noopener noreferrer';td.appendChild(an);}else{td.textContent=sv;}}tr.appendChild(td);});body.appendChild(tr);});tb.appendChild(body);
document.getElementById('cnt').textContent=all.length+' row(s)';var m=document.getElementById('more');while(m.firstChild){m.removeChild(m.firstChild);}
if(all.length>limit){var b=el('button','btn','Show more ('+(all.length-limit)+' hidden)');b.onclick=function(){limit+=1000;draw();};m.appendChild(b);}}
document.getElementById('q').oninput=function(){limit=500;draw();};
document.getElementById('csv').onclick=function(){var t=T[cur];if(!t){return;}function esc(v){v=(v===null||v===undefined)?'':String(v);if(/^[=+\-@\t\r]/.test(v)){v="'"+v;}return '"'+v.replace(/"/g,'""')+'"';}
var lines=[t.Columns.map(function(c){return esc(c.label);}).join(',')];rows().forEach(function(r){lines.push(t.Columns.map(function(c){return esc(r[c.key]);}).join(','));});
var csv='﻿'+lines.join('\r\n');var name=(R.TenantName+'-'+t.Id).replace(/[^a-z0-9\-_]/gi,'_')+'.csv';
if(window.navigator&&window.navigator.msSaveBlob){window.navigator.msSaveBlob(new Blob([csv],{type:'text/csv'}),name);return;}
var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));a.download=name;document.body.appendChild(a);a.click();document.body.removeChild(a);};
draw();
'@
    $crumb = "<a href=""$BackHref"">&larr; Customer overview</a>"
    $html = Get-AsoHtmlShell -Title $title -Crumb $crumb -BodyHtml $body -DataJson $json -Script $js
    Export-Utf8NoBomFile -Path $Path -Content $html
}

function Get-AsoCategoryTitle([string]$Id) { $c = @((Get-AsoCategoryConfig).categories | Where-Object { $_.id -eq $Id })[0]; if ($c) { [string]$c.title } else { $Id } }

function Export-AsoCustomerOverview {
    param([Parameter(Mandatory)]$Customer, [Parameter(Mandatory)][object[]]$Results, [Parameter(Mandatory)][string]$Path)
    # one card per (result, category): a result whose tables belong to different categories (for example Roles: Entra / PIM = Identity, Azure RBAC = Azure) shows up in both sections
    $parts = New-Object System.Collections.Generic.List[object]
    foreach ($r in $Results) {
        $tc = @($r.Tables | ForEach-Object { $c0 = Get-AsoCategory $r.Id -Table $_.Id; [pscustomobject]@{ Cat = $c0.Cat; Sub = $c0.Sub; Table = [string]$_.Id } })
        $groups = @($tc | Group-Object { "$($_.Cat)|$($_.Sub)" })
        if ($groups.Count -le 1) { $c1 = Get-AsoCategory $r.Id; $parts.Add([pscustomobject]@{ R = $r; Cat = $c1.Cat; Sub = $c1.Sub; Table = ''; Split = $false }) }
        else { foreach ($g in $groups) { $parts.Add([pscustomobject]@{ R = $r; Cat = $g.Group[0].Cat; Sub = $g.Group[0].Sub; Table = $g.Group[0].Table; Split = $true }) } }
    }
    $cards = @($parts | ForEach-Object {
            $r = $_.R; $azPart = ($_.Split -and $_.Cat -eq 'Azure')
            $kp = @($r.Kpis); $fi = @($r.Findings)
            if ($_.Split) { $kp = @(if ($azPart) { $kp | Where-Object { $_.Key -like 'azure*' } } else { $kp | Where-Object { $_.Key -notlike 'azure*' } }); $fi = @(if ($azPart) { $fi | Where-Object { [string]$_.Title -like '*Azure*' } } else { $fi | Where-Object { [string]$_.Title -notlike '*Azure*' } }) }
            [pscustomobject]@{ Id = $r.Id; Title = $(if ($azPart) { "$($r.Title) - Azure" } else { [string]$r.Title }); Cat = $_.Cat; Sub = $_.Sub; Status = $r.Status; Generated = $r.GeneratedUtc; Kpis = @($kp); Findings = @($fi)
                Href = "$(ConvertTo-AsoSlug $r.Id).html" + $(if ($_.Table) { "#table=$($_.Table)" } else { '' }); PortalLinks = @(Get-AsoReportPortalLinks -TenantId $Customer.TenantId -ResultId $r.Id) } })
    $data = [pscustomobject]@{
        Customer = [pscustomobject]@{ Name = $Customer.DisplayName; Domain = $Customer.DefaultDomain; TenantId = $Customer.TenantId }
        Categories = @((Get-AsoCategoryConfig).categories); Assessments = $cards
    }
    $body = '<h1 id="h"></h1><div class="sub" id="sub"></div><div class="card" style="padding:10px 14px;margin-bottom:10px"><div class="bar" style="padding:0;border:0"><b>Show:</b> <select id="fcat"></select> <select id="fsub"></select> <select id="fsev"><option value="">All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select> <input id="fq" placeholder="Search..."><button class="btn" id="freset">Reset</button></div></div><div id="secs"></div><h2>Findings</h2><div class="card" id="all"></div>'
    $js = @'
document.getElementById('h').textContent=DATA.Customer.Name;document.getElementById('sub').textContent=DATA.Customer.Domain+' | '+DATA.Customer.TenantId;
var order={Critical:0,High:1,Medium:2,Low:3,Info:4};var F={cat:'',sub:'',sev:'',q:''};
function readHash(){var h=location.hash||'';var m=/[#&]cat=([^&]*)/.exec(h);F.cat=m?decodeURIComponent(m[1]):'';m=/[#&]sub=([^&]*)/.exec(h);F.sub=m?decodeURIComponent(m[1]):'';}readHash();
var catSel=document.getElementById('fcat'),subSel=document.getElementById('fsub'),sevSel=document.getElementById('fsev'),qIn=document.getElementById('fq');
function fillCat(){catSel.textContent='';var o=el('option','','All categories');o.value='';catSel.appendChild(o);DATA.Categories.forEach(function(c){var x=el('option','',c.title);x.value=c.id;catSel.appendChild(x);});var ov=el('option','','Overview');ov.value='Overview';catSel.appendChild(ov);catSel.value=F.cat;}
function fillSub(){subSel.textContent='';var o=el('option','','All sub-categories');o.value='';subSel.appendChild(o);DATA.Categories.forEach(function(c){if(F.cat&&F.cat!==c.id){return;}(c.subs||[]).forEach(function(s){var x=el('option','',(F.cat?'':c.title+' - ')+s.title);x.value=s.id;subSel.appendChild(x);});});subSel.value=F.sub;}
function keep(a){if(F.cat&&a.Cat!==F.cat){return false;}if(F.sub&&a.Sub!==F.sub){return false;}return true;}
function draw(){var secs=document.getElementById('secs');secs.textContent='';var all=[];
var groups=DATA.Categories.map(function(c){return {id:c.id,title:c.title,subs:c.subs};});groups.push({id:'Overview',title:'Overview',subs:[{id:'',title:''}]});
groups.forEach(function(g){var items=DATA.Assessments.filter(function(a){return a.Cat===g.id&&keep(a);});if(!items.length){return;}
var sec=el('div','');var h=el('h2','',g.title);h.style.borderBottom='3px solid var(--accent)';h.style.paddingBottom='4px';sec.appendChild(h);
g.subs.forEach(function(s){var subItems=items.filter(function(a){return a.Sub===s.id;});if(!subItems.length){return;}if(s.title){var h3=el('h3','',s.title);h3.style.color='var(--accent)';sec.appendChild(h3);}
var grid=el('div','grid2');subItems.forEach(function(a){var c=el('div','card click');c.title='Open the detailed report';c.onclick=function(ev){if(ev.target.tagName!=='A'){location.href=a.Href;}};var p=el('div');p.style.padding='14px';var t=el('h2','',a.Title);t.style.margin='0 0 8px';p.appendChild(t);p.appendChild(el('div','muted',a.Status+' | '+a.Generated));
var tl=el('div','tiles');tl.style.margin='12px 0';(a.Kpis||[]).slice(0,4).forEach(function(x){var d=el('div','tile '+x.Severity);d.appendChild(el('div','v',(x.Value===null?'n/a':x.Value)+(x.Unit||'')));d.appendChild(el('div','l',x.Label));tl.appendChild(d);});p.appendChild(tl);
var l=el('a','',"Open detailed report →");l.href=a.Href;p.appendChild(l);(a.PortalLinks||[]).forEach(function(x){if(/^https:\/\/(entra|intune|security|admin|portal)\.(microsoft|azure)\.com\//.test(x.Url)){var q=el('a','',x.Label);q.href=x.Url;q.target='_blank';q.rel='noopener noreferrer';q.style.marginLeft='14px';p.appendChild(q);}});c.appendChild(p);grid.appendChild(c);
(a.Findings||[]).forEach(function(f){all.push({a:a,f:f});});});sec.appendChild(grid);});secs.appendChild(sec);});
if(!secs.childNodes.length){secs.appendChild(el('div','muted','Nothing to show for this filter.'));}
all=all.filter(function(x){if(F.sev&&x.f.Severity!==F.sev){return false;}if(F.q&&(x.f.Title+' '+(x.f.Detail||'')+' '+x.a.Title).toLowerCase().indexOf(F.q.toLowerCase())<0){return false;}return true;});
all.sort(function(x,y){return order[x.f.Severity]-order[y.f.Severity];});var A=document.getElementById('all');A.textContent='';
if(!all.length){A.appendChild(el('div','find','No findings for this filter.'));}
all.forEach(function(x){var r=el('div','find');r.appendChild(el('span',badgeClass(x.f.Severity),x.f.Severity));var d=el('div');var ta=el('a','t',x.f.Title+(x.f.Count?' ('+x.f.Count+')':''));ta.href=x.a.Href;ta.title='Open the detailed report';d.appendChild(ta);d.appendChild(el('div','d',x.a.Title+(x.f.Detail?' - '+x.f.Detail:'')));if(x.f.Recommendation){d.appendChild(el('div','d','Recommendation: '+x.f.Recommendation));}r.appendChild(d);A.appendChild(r);});}
catSel.onchange=function(){F.cat=catSel.value;F.sub='';fillSub();draw();};subSel.onchange=function(){F.sub=subSel.value;draw();};sevSel.onchange=function(){F.sev=sevSel.value;draw();};qIn.oninput=function(){F.q=qIn.value;draw();};
document.getElementById('freset').onclick=function(){F={cat:'',sub:'',sev:'',q:''};sevSel.value='';qIn.value='';fillCat();fillSub();draw();};
fillCat();fillSub();draw();
window.addEventListener('hashchange',function(){readHash();fillCat();fillSub();draw();});
'@
    $html = Get-AsoHtmlShell -Title $Customer.DisplayName -Crumb '<a href="../../dashboard.html">&larr; Dashboard</a>' -BodyHtml $body -DataJson (ConvertTo-AsoSafeJsonForHtml $data 12) -Script $js
    Export-Utf8NoBomFile -Path $Path -Content $html
}

function Export-AsoDashboard {
    <# Writes reports/dashboard.html + reports/tenants/<id>/*.html from stored results. Returns the dashboard path. #>
    param([string]$OutDir = (Get-AsoSubDir 'reports'))
    $customers = @(Get-AsoCustomers)
    $catalog = Get-AsoAssessmentCatalog
    $rows = New-Object System.Collections.Generic.List[object]
    $findAll = New-Object System.Collections.Generic.List[object]
    foreach ($c in $customers) {
        $tdir = Join-Path (Join-Path $OutDir 'tenants') $c.TenantId
        $results = @(Get-AsoAllResultIds | ForEach-Object { Get-AsoResult $c.TenantId $_ } | Where-Object { $_ })
        $cells = @{}; $allF = New-Object System.Collections.Generic.List[object]; $latest = ''
        foreach ($r in $results) {
            foreach ($k in @($r.Kpis)) { $cells["$($r.Id)|$($k.Key)"] = @{ v = $k.Value; s = $k.Severity; u = $k.Unit } }
            foreach ($f in @($r.Findings)) { $allF.Add($f); $fcx = Get-AsoCategory $r.Id $(if ($r.Id -eq 'AzureBaseline') { ([string]$f.Title) -replace '^Azure: ', '' } else { '' }); $findAll.Add([pscustomobject]@{ Customer = $c.DisplayName; CustomerId = $c.TenantId; Cat = $fcx.Cat; Sub = $fcx.Sub; Area = $r.Title; Severity = $f.Severity; Title = $f.Title; Count = $f.Count; Href = "tenants/$($c.TenantId)/$(ConvertTo-AsoSlug $r.Id).html" }) }
            $gen = ([datetime]$r.GeneratedUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); if ($gen -gt $latest) { $latest = $gen }
            Export-AsoDetailReport -Result $r -Path (Join-Path $tdir "$(ConvertTo-AsoSlug $r.Id).html") -BackHref 'index.html'
        }
        if ($results.Count) { Export-AsoCustomerOverview -Customer $c -Results $results -Path (Join-Path $tdir 'index.html') }
        $sev = @{ Critical = 0; High = 0; Medium = 0; Low = 0 }; foreach ($f in $allF) { if ($sev.ContainsKey([string]$f.Severity)) { $sev[[string]$f.Severity]++ } }
        $rows.Add([pscustomobject]@{
                Id = $c.TenantId; Name = $c.DisplayName; Domain = $c.DefaultDomain; Source = $c.Source; Tags = @($c.Tags); Assessed = [bool]$results.Count; Latest = $latest
                Score = if ($results.Count) { Get-AsoHealthScore $allF } else { $null }; Critical = $sev.Critical; High = $sev.High; Medium = $sev.Medium; Low = $sev.Low
                Cells = $cells; Href = $(if ($results.Count) { "tenants/$($c.TenantId)/index.html" } else { '' })
            })
    }
    $cols = @($script:AsoDashColumns | ForEach-Object { $cx = Get-AsoCategory $_.A; [pscustomobject]@{ A = $_.A; K = $_.K; H = $_.H; Cat = $cx.Cat; Sub = $cx.Sub; Href = (ConvertTo-AsoSlug $_.A) + '.html' } })
    $data = [pscustomobject]@{ Generated = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'; Customers = $rows.ToArray(); Categories = @((Get-AsoCategoryConfig).categories); Columns = $cols; Findings = @($findAll | Sort-Object @{e = { switch ($_.Severity) { 'Critical' { 0 } 'High' { 1 } 'Medium' { 2 } default { 3 } } } } | Select-Object -First 200) }
    $body = @'
<div class="hero"><div class="eyebrow">Multi-customer overview</div><h1>Security posture across your customers</h1><div class="sub" id="sub"></div>
<div class="tiles" id="tiles"></div></div>
<h2>Customers</h2><div class="card" style="padding:10px 14px;margin-bottom:10px"><div class="bar" style="padding:0;border:0"><b>Show:</b> <select id="fcat"></select> <select id="fsub"></select> <select id="fcust"></select> <button class="btn" id="freset">Reset</button></div></div><div class="card"><div class="bar"><input id="q" placeholder="Filter customers..."><span class="muted">Click a customer for its reports, or a cell for the detailed report of that area.</span></div><div class="scroll"><table id="tbl"></table></div></div>
<h2>Top findings across customers</h2><div class="card" id="top"></div>
'@
    $js = @'
document.getElementById('sub').textContent='Updated '+DATA.Generated+' | '+DATA.Customers.length+' customer(s)';
var C=DATA.Customers,assessed=C.filter(function(c){return c.Assessed;});
function sum(k){var s=0;C.forEach(function(c){s+=c[k]||0;});return s;}
var avg=assessed.length?Math.round(assessed.reduce(function(a,c){return a+c.Score;},0)/assessed.length):null;
var tl=[['Customers',C.length,'info'],['Assessed',assessed.length,'info'],['Average health score',avg===null?'n/a':avg,avg===null?'info':(avg>=80?'ok':(avg>=60?'warn':'bad'))],['Critical findings',sum('Critical'),sum('Critical')?'bad':'ok'],['High findings',sum('High'),sum('High')?'bad':'ok'],['Medium findings',sum('Medium'),sum('Medium')?'warn':'ok']];
var T=document.getElementById('tiles');tl.forEach(function(x){var t=el('div','tile '+x[2]+(x[0]==='Customers'?' first':''));t.appendChild(el('div','v',x[1]));t.appendChild(el('div','l',x[0]));T.appendChild(t);});
var sortKey='Score',dir=1;var F={cat:'',sub:'',cust:''};
var fcat=document.getElementById('fcat'),fsub=document.getElementById('fsub'),fcust=document.getElementById('fcust');
function fillF(){fcat.textContent='';var o=el('option','','All categories');o.value='';fcat.appendChild(o);DATA.Categories.forEach(function(c){var x=el('option','',c.title);x.value=c.id;fcat.appendChild(x);});fcat.value=F.cat;fsub.textContent='';var o2=el('option','','All sub-categories');o2.value='';fsub.appendChild(o2);DATA.Categories.forEach(function(c){if(F.cat&&F.cat!==c.id){return;}(c.subs||[]).forEach(function(s){var x=el('option','',(F.cat?'':c.title+' - ')+s.title);x.value=s.id;fsub.appendChild(x);});});fsub.value=F.sub;fcust.textContent='';var o3=el('option','','All customers');o3.value='';fcust.appendChild(o3);C.forEach(function(c){var x=el('option','',c.Name);x.value=c.Id;fcust.appendChild(x);});fcust.value=F.cust;}
function colOk(c){if(c.Cat==='Overview'){return true;}if(F.cat&&c.Cat!==F.cat){return false;}if(F.sub&&c.Sub!==F.sub&&c.Sub!=='*'){return false;}return true;}
function findOk(f){if(f.Cat==='Overview'){return !F.cat&&!F.sub;}if(F.cat&&f.Cat!==F.cat){return false;}if(F.sub&&f.Sub!==F.sub){return false;}return true;}
function cellClass(c){return c?'cell c-'+(c.s||'info'):'cell';}
function draw(){var tb=document.getElementById('tbl');while(tb.firstChild){tb.removeChild(tb.firstChild);}var q=document.getElementById('q').value.toLowerCase();
var th=el('thead');var hr=el('tr');var heads=[['Customer','Name'],['Score','Score'],['Crit','Critical'],['High','High']];heads.forEach(function(h){var x=el('th','',h[0]);x.onclick=function(){if(sortKey===h[1]){dir=-dir;}else{sortKey=h[1];dir=1;}draw();};hr.appendChild(x);});
DATA.Columns.filter(colOk).forEach(function(c){hr.appendChild(el('th','',c.H));});th.appendChild(hr);tb.appendChild(th);
var list=C.filter(function(c){return (!F.cust||c.Id===F.cust)&&(!q||(c.Name+' '+c.Domain+' '+c.Tags.join(' ')).toLowerCase().indexOf(q)>=0);}).sort(function(a,b){var x=a[sortKey],y=b[sortKey];if(x===null){return 1;}if(y===null){return -1;}if(typeof x==='number'){return (x-y)*dir;}return String(x).localeCompare(String(y))*dir;});
var body=el('tbody');list.forEach(function(c){var tr=el('tr');var td=el('td');if(c.Href){var a=el('a','',c.Name);a.href=c.Href;td.appendChild(a);}else{td.textContent=c.Name;}td.appendChild(el('div','muted',c.Domain+(c.Source==='GDAP'?' | GDAP':'')));tr.appendChild(td);
var sc=el('td');if(c.Score===null){sc.appendChild(el('span','muted','not assessed'));}else{sc.appendChild(el('span','score '+(c.Score>=80?'ok':(c.Score>=60?'warn':'bad')),c.Score));}tr.appendChild(sc);
tr.appendChild(el('td','num',c.Critical));tr.appendChild(el('td','num',c.High));
DATA.Columns.filter(colOk).forEach(function(col){var d=el('td','num');var cell=c.Cells[col.A+'|'+col.K];var s=el('span',cellClass(cell),cell&&cell.v!==null&&cell.v!==undefined?(cell.v+(cell.u||'')):'-');if(cell&&c.Href){var a=el('a');a.href='tenants/'+c.Id+'/'+col.Href;a.appendChild(s);d.appendChild(a);}else{d.appendChild(s);}tr.appendChild(d);});body.appendChild(tr);});tb.appendChild(body);}
document.getElementById('q').oninput=draw;fillF();draw();
fcat.onchange=function(){F.cat=fcat.value;F.sub='';fillF();draw();drawTop();};fsub.onchange=function(){F.sub=fsub.value;draw();drawTop();};fcust.onchange=function(){F.cust=fcust.value;draw();drawTop();};
document.getElementById('freset').onclick=function(){F={cat:'',sub:'',cust:''};fillF();draw();drawTop();};
var topEl=document.getElementById('top');if(!DATA.Findings.length){topEl.appendChild(el('div','find','No findings recorded yet. Run an assessment.'));}
function drawTop(){topEl.textContent='';var fl=DATA.Findings.filter(function(f){return findOk(f)&&(!F.cust||f.CustomerId===F.cust);});if(!fl.length){topEl.appendChild(el('div','find','No findings for this filter.'));}fl.slice(0,40).forEach(function(f){var r=el('div','find');r.appendChild(el('span',badgeClass(f.Severity),f.Severity));var d=el('div');var a=el('a','t',f.Title+(f.Count?' ('+f.Count+')':''));a.href=f.Href;d.appendChild(a);d.appendChild(el('div','d',f.Customer+' | '+f.Area));r.appendChild(d);topEl.appendChild(r);});}drawTop();
'@
    $path = Join-Path $OutDir 'dashboard.html'
    Export-Utf8NoBomFile -Path $path -Content (Get-AsoHtmlShell -Title 'Dashboard' -Crumb '' -BodyHtml $body -DataJson (ConvertTo-AsoSafeJsonForHtml $data 10) -Script $js)
    $path
}

function Export-Utf8NoBomFile([string]$Path, [string]$Content) {
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Content, (New-Object Text.UTF8Encoding($true)))
}
