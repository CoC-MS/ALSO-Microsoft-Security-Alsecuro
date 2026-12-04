# Export filtered findings to CSV (UTF-8 BOM) and Excel (.xlsx, minimal OpenXML via ZipArchive, zero external modules).
# Guards every cell against spreadsheet formula injection (cells starting with =, +, -, @, tab or CR).

function Protect-AsoSpreadsheetCell {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    if ($s.Length -gt 0 -and $s -match '^[\s]*[=+\-@\t\r]') {
        return "'" + $s
    }
    $s
}

function ConvertTo-AsoFindingsCsvBytes {
    param(
        [Parameter(Mandatory)][object[]]$Columns,
        [AllowEmptyCollection()][object[]]$Rows = @()
    )
    $esc = {
        param($v)
        $s = Protect-AsoSpreadsheetCell $v
        '"' + ($s -replace '"', '""') + '"'
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine((@($Columns | ForEach-Object { & $esc $_.label }) -join ','))
    foreach ($r in @($Rows)) {
        $vals = foreach ($c in $Columns) {
            $k = [string]$c.key
            $v = if ($r -is [hashtable]) { $r[$k] } elseif ($r.PSObject.Properties[$k]) { $r.$k } else { '' }
            & $esc $v
        }
        [void]$sb.AppendLine(($vals -join ','))
    }
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    $pre = $utf8Bom.GetPreamble()
    $body = $utf8Bom.GetBytes($sb.ToString())
    $out = New-Object byte[] ($pre.Length + $body.Length)
    [Array]::Copy($pre, 0, $out, 0, $pre.Length)
    [Array]::Copy($body, 0, $out, $pre.Length, $body.Length)
    $out
}

function Get-AsoExcelColRef([int]$ColIndex) {
    # 0-based index -> Excel column letters (A, B, ..., Z, AA, AB...)
    $n = $ColIndex + 1
    $s = ''
    while ($n -gt 0) {
        $rem = ($n - 1) % 26
        $s = [char]([int][char]'A' + $rem) + $s
        $n = [math]::Floor(($n - 1) / 26)
    }
    $s
}

function ConvertTo-AsoXmlSafeText([string]$Text) {
    if (-not $Text) { return '' }
    # Strip invalid XML 1.0 control characters (keep tab, LF, CR)
    $clean = [regex]::Replace($Text, '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')
    [System.Security.SecurityElement]::Escape($clean)
}

function ConvertTo-AsoFindingsXlsxBytes {
    <#
      Writes a valid single-sheet Excel workbook (.xlsx) purely in memory using System.IO.Compression.ZipArchive.
      Every string cell uses inlineStr with formula-injection protection (no external modules, no temp files).
    #>
    param(
        [Parameter(Mandatory)][object[]]$Columns,
        [AllowEmptyCollection()][object[]]$Rows = @(),
        [string]$SheetName = 'Findings'
    )
    Add-Type -AssemblyName System.IO.Compression | Out-Null
    $safeSheet = (($SheetName -replace '[:\\/?*\[\]]', ' ').Trim())
    if (-not $safeSheet) { $safeSheet = 'Findings' }
    if ($safeSheet.Length -gt 31) { $safeSheet = $safeSheet.Substring(0, 31) }

    $sheetSb = New-Object System.Text.StringBuilder
    [void]$sheetSb.Append('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>')
    [void]$sheetSb.Append('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><sheetData>')

    # Header row (row 1, bold style s="1")
    [void]$sheetSb.Append('<row r="1">')
    for ($ci = 0; $ci -lt $Columns.Count; $ci++) {
        $ref = (Get-AsoExcelColRef $ci) + '1'
        $val = ConvertTo-AsoXmlSafeText (Protect-AsoSpreadsheetCell $Columns[$ci].label)
        [void]$sheetSb.Append("<c r=`"$ref`" s=`"1`" t=`"inlineStr`"><is><t>$val</t></is></c>")
    }
    [void]$sheetSb.Append('</row>')

    # Data rows
    $rowNum = 1
    foreach ($r in @($Rows)) {
        $rowNum++
        [void]$sheetSb.Append("<row r=`"$rowNum`">")
        for ($ci = 0; $ci -lt $Columns.Count; $ci++) {
            $k = [string]$Columns[$ci].key
            $raw = if ($r -is [hashtable]) { $r[$k] } elseif ($r.PSObject.Properties[$k]) { $r.$k } else { '' }
            $ref = (Get-AsoExcelColRef $ci) + $rowNum
            $txt = Protect-AsoSpreadsheetCell $raw
            if ($txt.Length -gt 32760) { $txt = $txt.Substring(0, 32760) }
            $xmlVal = ConvertTo-AsoXmlSafeText $txt
            [void]$sheetSb.Append("<c r=`"$ref`" t=`"inlineStr`"><is><t xml:space=`"preserve`">$xmlVal</t></is></c>")
        }
        [void]$sheetSb.Append('</row>')
    }
    $lastCol = Get-AsoExcelColRef ([math]::Max(0, $Columns.Count - 1))
    [void]$sheetSb.Append("</sheetData><autoFilter ref=`"A1:${lastCol}${rowNum}`"/></worksheet>")

    $contentTypes = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>'
    $rels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
    $wb = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="' + (ConvertTo-AsoXmlSafeText $safeSheet) + '" sheetId="1" r:id="rId1"/></sheets></workbook>'
    $wbRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>'
    $styles = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs></styleSheet>'

    $ms = New-Object System.IO.MemoryStream
    $zip = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
    $addEntry = {
        param([string]$Name, [string]$Text)
        $entry = $zip.CreateEntry($Name, [System.IO.Compression.CompressionLevel]::Fastest)
        $st = $entry.Open()
        try {
            $b = [Text.Encoding]::UTF8.GetBytes($Text)
            $st.Write($b, 0, $b.Length)
        } finally { $st.Dispose() }
    }
    try {
        & $addEntry '[Content_Types].xml' $contentTypes
        & $addEntry '_rels/.rels' $rels
        & $addEntry 'xl/workbook.xml' $wb
        & $addEntry 'xl/_rels/workbook.xml.rels' $wbRels
        & $addEntry 'xl/styles.xml' $styles
        & $addEntry 'xl/worksheets/sheet1.xml' $sheetSb.ToString()
    } finally { $zip.Dispose() }
    $bytes = $ms.ToArray()
    $ms.Dispose()
    $bytes
}
