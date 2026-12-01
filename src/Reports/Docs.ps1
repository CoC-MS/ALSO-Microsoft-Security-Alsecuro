# Configuration documentation: every policy and tenant-wide setting of a customer -> Word (.docx, built natively, no Office needed) or a print-ready page (Save as PDF).

function ConvertTo-AsoXmlText([string]$s) { $s = [regex]::Replace([string]$s, '[\x00-\x08\x0B\x0C\x0E-\x1F]', ''); [Security.SecurityElement]::Escape($s) }

function Get-AsoDocValue($v) {
    if ($null -eq $v) { return '' }
    if ($v -is [System.Collections.IDictionary]) { return (($v.Keys | ForEach-Object { "$_=$(Get-AsoDocValue $v[$_])" }) -join '; ') }
    if ($v -is [array] -or ($v -is [System.Collections.IEnumerable] -and $v -isnot [string])) { return ((@($v) | ForEach-Object { Get-AsoDocValue $_ }) -join ', ') }
    if ($v -is [pscustomobject]) { return (($v.PSObject.Properties | ForEach-Object { "$($_.Name)=$(Get-AsoDocValue $_.Value)" }) -join '; ') }
    [string]$v
}

function Get-AsoCaSummary($p) {
    $u = $p.conditions.users; $a = $p.conditions.applications
    $inc = @(); if ($u) { $inc += @($u.includeUsers); $inc += @($u.includeGroups | ForEach-Object { 'group' }); $inc += @($u.includeRoles | ForEach-Object { 'role' }) }
    $exc = @(); if ($u) { $exc += @($u.excludeUsers | Where-Object { $_ }); $exc += @($u.excludeGroups | Where-Object { $_ }); $exc += @($u.excludeRoles | Where-Object { $_ }) }
    $gc = $p.grantControls; $grant = if ($gc) { (@($gc.builtInControls) -join " $($gc.operator) ") + $(if ($gc.authenticationStrength) { ' authentication strength' }) } else { '' }
    $sc = $p.sessionControls; $sess = @(); if ($sc) { foreach ($pr in $sc.PSObject.Properties) { if ($pr.Value) { $sess += $pr.Name } } }
    [ordered]@{
        State = [string]$p.state; Users = ("Include: " + $(if ($inc.Count) { ($inc | Select-Object -Unique) -join ', ' } else { '-' }) + " | Exclude: $($exc.Count) object(s)")
        Apps = $(if ($a) { (@($a.includeApplications) -join ', ') + $(if (@($a.excludeApplications).Count) { " (excl. $(@($a.excludeApplications).Count))" } else { '' }) + $(if (@($a.includeUserActions).Count) { ' user actions: ' + (@($a.includeUserActions) -join ', ') } else { '' }) } else { '' })
        Conditions = ((@(if ($p.conditions.clientAppTypes) { 'clients: ' + (@($p.conditions.clientAppTypes) -join '/') }; if ($p.conditions.platforms) { 'platforms: ' + (@($p.conditions.platforms.includePlatforms) -join '/') }; if ($p.conditions.locations) { 'locations: include ' + (@($p.conditions.locations.includeLocations) -join '/') }; if (@($p.conditions.signInRiskLevels).Count) { 'sign-in risk: ' + (@($p.conditions.signInRiskLevels) -join '/') }; if (@($p.conditions.userRiskLevels).Count) { 'user risk: ' + (@($p.conditions.userRiskLevels) -join '/') }) -join '; '))
        Grant = $grant; Session = ($sess -join ', ')
    }
}

function New-AsoConfigDocModel {
    param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)]$Snapshot)
    $b = New-Object System.Collections.Generic.List[object]
    $lic = Get-AsoResult $Tenant.TenantId 'Licensing'; $planTxt = if ($lic -and $lic.Profile) { [string]$lic.Profile.BaseLabel + $(if (@($lic.Profile.Addons).Count) { ' + ' + (@($lic.Profile.Addons) -join ' + ') } else { '' }) } else { 'not detected' }
    $b.Add(@{ t = 'p'; x = "Customer: $($Tenant.DisplayName)   |   Domain: $($Tenant.DefaultDomain)   |   Tenant ID: $($Tenant.TenantId)" })
    $b.Add(@{ t = 'p'; x = "Licence plan: $planTxt   |   Documented: $((Get-Date).ToString('yyyy-MM-dd HH:mm'))   |   Read-only snapshot of the live configuration" })
    $sa = Get-AsoResult $Tenant.TenantId 'SecurityAssessment'; $ts = Get-AsoResult $Tenant.TenantId 'TenantSettings'
    if ($ts) {
        $t = @($ts.Tables | Where-Object { $_.Id -eq 'settings' })[0]
        if ($t) { $b.Add(@{ t = 'h1'; x = 'Tenant-wide settings' }); $b.Add(@{ t = 'table'; cols = @('Area', 'Setting', 'Status', 'Current', 'Expected'); rows = @($t.Rows | ForEach-Object { , @([string]$_.Area, [string]$_.Setting, [string]$_.Status, (Get-AsoDocValue $_.Current), (Get-AsoDocValue $_.Expected)) }) }) }
    }
    $names = @{ ConditionalAccessPolicy = 'Conditional Access policies'; NamedLocation = 'Named locations'; AuthorizationPolicy = 'User and guest settings'; AuthMethodConfig = 'Authentication methods'; AdminConsentRequestPolicy = 'Admin consent workflow'; IntuneCompliancePolicy = 'Intune compliance policies'; IntuneSettingsCatalog = 'Intune settings catalog policies'; IntuneDeviceConfiguration = 'Intune device configuration profiles'; AppProtectionIos = 'App protection policies (iOS)'; AppProtectionAndroid = 'App protection policies (Android)' }
    $order = 'ConditionalAccessPolicy', 'NamedLocation', 'AuthMethodConfig', 'AuthorizationPolicy', 'AdminConsentRequestPolicy', 'IntuneCompliancePolicy', 'IntuneDeviceConfiguration', 'IntuneSettingsCatalog', 'AppProtectionIos', 'AppProtectionAndroid'
    foreach ($tid in $order) {
        $items = @($Snapshot.resources | Where-Object { ([string]$_.type).Split('/')[-1] -eq $tid })
        if (-not $items.Count) { continue }
        $b.Add(@{ t = 'h1'; x = "$($names[$tid]) ($($items.Count))" })
        if ($tid -eq 'ConditionalAccessPolicy') {
            $b.Add(@{ t = 'table'; cols = @('Policy', 'State', 'Users', 'Applications', 'Conditions', 'Grant', 'Session'); rows = @($items | Sort-Object key | ForEach-Object { $s = Get-AsoCaSummary $_.properties; , @([string]$_.key, $s.State, $s.Users, $s.Apps, $s.Conditions, $s.Grant, $s.Session) }) })
        } elseif ($tid -eq 'IntuneSettingsCatalog') {
            $b.Add(@{ t = 'table'; cols = @('Policy', 'Platform', 'Technology', 'Settings', 'Description'); rows = @($items | Sort-Object key | ForEach-Object { $pp = $_.properties; , @([string]$_.key, [string]$pp.platforms, [string]$pp.technologies, [string]@($pp.settings).Count, [string]$pp.description) }) })
        } elseif ($tid -in 'NamedLocation') {
            $b.Add(@{ t = 'table'; cols = @('Name', 'Type', 'Details'); rows = @($items | Sort-Object key | ForEach-Object { $pp = $_.properties; , @([string]$_.key, ([string]$pp.'@odata.type' -replace '#microsoft.graph.', ''), $(if ($pp.ipRanges) { (@($pp.ipRanges | ForEach-Object { $_.cidrAddress }) -join ', ') } elseif ($pp.countriesAndRegions) { (@($pp.countriesAndRegions) -join ', ') } else { '' })) }) })
        } else {
            $skip = 'displayName', 'name', 'description', '@odata.type', 'roleScopeTagIds', 'version'
            $b.Add(@{ t = 'table'; cols = @('Name', 'Type', 'Key settings'); rows = @($items | Sort-Object key | ForEach-Object { $pp = $_.properties; $kv = @(); if ($pp) { foreach ($pr in $pp.PSObject.Properties) { if ($pr.Name -notin $skip -and $null -ne $pr.Value -and $kv.Count -lt 12) { $v = Get-AsoDocValue $pr.Value; if ($v.Length -gt 140) { $v = $v.Substring(0, 140) + '...' }; $kv += "$($pr.Name): $v" } } }; , @([string]$_.key, ([string]$pp.'@odata.type' -replace '#microsoft.graph.', ''), ($kv -join '; ')) }) })
        }
    }
    if (@($Snapshot.errors).Count) { $b.Add(@{ t = 'h1'; x = 'Not readable' }); foreach ($e in @($Snapshot.errors)) { $b.Add(@{ t = 'p'; x = [string]$e }) } }
    [pscustomobject]@{ Title = "Configuration documentation - $($Tenant.DisplayName)"; Blocks = $b.ToArray() }
}

function ConvertTo-AsoDocHtml($Model) {
    $sb = New-Object Text.StringBuilder; $e = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    [void]$sb.Append("<!doctype html><html><head><meta charset=utf-8><title>$(& $e $Model.Title)</title><style>body{font:12px/1.4 Segoe UI,Arial,sans-serif;margin:24px;color:#172033}h1{font-size:18px;border-bottom:2px solid #00677f;padding-bottom:3px;margin-top:26px}.t{font-size:24px;font-weight:700;color:#00677f}table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #c9d2dc;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#e3f4f8}.note{color:#5b6678}@media print{h1{page-break-after:avoid}tr{page-break-inside:avoid}.noprint{display:none}}</style></head><body><div class=noprint style='background:#fff1cc;padding:8px;margin-bottom:12px'>Choose <b>Save as PDF</b> in the print dialog. <button onclick='window.print()'>Print / Save as PDF</button></div><div class=t>$(& $e $Model.Title)</div><div class=note>ALSecuro by ALSO Group</div>")
    foreach ($bl in $Model.Blocks) {
        switch ($bl.t) {
            'h1' { [void]$sb.Append("<h1>$(& $e $bl.x)</h1>") }
            'p' { [void]$sb.Append("<p>$(& $e $bl.x)</p>") }
            'table' { [void]$sb.Append('<table><thead><tr>' + (($bl.cols | ForEach-Object { "<th>$(& $e $_)</th>" }) -join '') + '</tr></thead><tbody>'); foreach ($r in $bl.rows) { [void]$sb.Append('<tr>' + (($r | ForEach-Object { "<td>$(& $e $_)</td>" }) -join '') + '</tr>') }; [void]$sb.Append('</tbody></table>') }
        }
    }
    [void]$sb.Append("<script>if(location.hash==='#print'){window.print();}</script></body></html>"); $sb.ToString()
}

function Save-AsoDocx($Model, [string]$Path) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $x = { param($s) ConvertTo-AsoXmlText $s }
    $run = { param($t, [bool]$bold = $false, [int]$size = 0)
        $rpr = ''; if ($bold) { $rpr += '<w:b/>' }; if ($size) { $rpr += ('<w:sz w:val="' + $size + '"/>') }
        '<w:r><w:rPr>' + $rpr + '</w:rPr><w:t xml:space="preserve">' + (& $x $t) + '</w:t></w:r>' }
    $body = New-Object Text.StringBuilder
    [void]$body.Append("<w:p><w:pPr><w:pStyle w:val=`"Title`"/></w:pPr>$(& $run $Model.Title)</w:p><w:p>$(& $run 'ALSecuro by ALSO Group')</w:p>")
    foreach ($bl in $Model.Blocks) {
        switch ($bl.t) {
            'h1' { [void]$body.Append("<w:p><w:pPr><w:pStyle w:val=`"Heading1`"/></w:pPr>$(& $run $bl.x)</w:p>") }
            'p' { [void]$body.Append("<w:p>$(& $run $bl.x)</w:p>") }
            'table' {
                [void]$body.Append('<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/></w:tblPr>')
                $n = @($bl.cols).Count; $w = [int](15000 / [math]::Max(1, $n)); [void]$body.Append('<w:tblGrid>' + ((1..$n | ForEach-Object { "<w:gridCol w:w=`"$w`"/>" }) -join '') + '</w:tblGrid>')
                [void]$body.Append('<w:tr><w:trPr><w:tblHeader/></w:trPr>' + (($bl.cols | ForEach-Object { "<w:tc><w:tcPr><w:tcW w:w=`"$w`" w:type=`"dxa`"/><w:shd w:val=`"clear`" w:fill=`"E3F4F8`"/></w:tcPr><w:p>$(& $run $_ $true 16)</w:p></w:tc>" }) -join '') + '</w:tr>')
                foreach ($r in $bl.rows) { [void]$body.Append('<w:tr>' + (($r | ForEach-Object { $t = [string]$_; if ($t.Length -gt 1500) { $t = $t.Substring(0, 1500) + '...' }; "<w:tc><w:tcPr><w:tcW w:w=`"$w`" w:type=`"dxa`"/></w:tcPr><w:p>$(& $run $t $false 16)</w:p></w:tc>" }) -join '') + '</w:tr>') }
                [void]$body.Append('</w:tbl><w:p/>')
            }
        }
    }
    $sect = '<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/><w:pgMar w:top="900" w:right="900" w:bottom="900" w:left="900" w:header="400" w:footer="400" w:gutter="0"/></w:sectPr>'
    $doc = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' + $body.ToString() + $sect + '</w:body></w:document>'
    $styles = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="20"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="80"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:rPr><w:b/><w:color w:val="00677F"/><w:sz w:val="44"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="320" w:after="100"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:color w:val="00677F"/><w:sz w:val="30"/></w:rPr></w:style><w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="4" w:color="C9D2DC"/><w:left w:val="single" w:sz="4" w:color="C9D2DC"/><w:bottom w:val="single" w:sz="4" w:color="C9D2DC"/><w:right w:val="single" w:sz="4" w:color="C9D2DC"/><w:insideH w:val="single" w:sz="4" w:color="C9D2DC"/><w:insideV w:val="single" w:sz="4" w:color="C9D2DC"/></w:tblBorders><w:tblCellMar><w:left w:w="70" w:type="dxa"/><w:right w:w="70" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style></w:styles>'
    $ct = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>'
    $rels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
    $drels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>'
    if (Test-Path $Path) { Remove-Item $Path -Force }
    $zip = [IO.Compression.ZipFile]::Open($Path, 'Create')
    try {
        foreach ($e in @(@('[Content_Types].xml', $ct), @('_rels/.rels', $rels), @('word/document.xml', $doc), @('word/styles.xml', $styles), @('word/_rels/document.xml.rels', $drels))) {
            $entry = $zip.CreateEntry($e[0]); $st = $entry.Open(); try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($e[1]); $st.Write($bytes, 0, $bytes.Length) } finally { $st.Dispose() }
        }
    } finally { $zip.Dispose() }
}

function Export-AsoConfigDocument {
    <# Reads the customer's live configuration (read-only) and writes <reports>/docs/<customer>-<timestamp>.docx and .html. Returns both paths. #>
    param([Parameter(Mandatory)]$Tenant, [scriptblock]$OnProgress)
    $snap = Export-AsoTenantSnapshot -Tenant $Tenant -Mode Backup -Name 'documentation' -OnProgress $OnProgress
    $model = New-AsoConfigDocModel -Tenant $Tenant -Snapshot $snap
    $dir = Join-Path (Get-AsoSubDir 'reports') 'docs'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $base = (ConvertTo-AsoSlug $Tenant.DisplayName) + '-configuration-' + (Get-Date).ToString('yyyyMMdd-HHmm')
    $docx = Join-Path $dir "$base.docx"; $html = Join-Path $dir "$base.html"
    Save-AsoDocx -Model $model -Path $docx
    Export-Utf8NoBomFile $html (ConvertTo-AsoDocHtml $model)
    [pscustomobject]@{ Docx = $docx; Html = $html; Resources = @($snap.resources).Count }
}
