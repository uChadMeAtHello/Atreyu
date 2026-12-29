[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot =
    if ($PSScriptRoot) {
        Split-Path -Parent $PSScriptRoot
    } else {
        (Get-Location).Path
    }

$DocsDir =
    Join-Path $RepoRoot "docs"
$MdPath =
    Join-Path $DocsDir "ATREYU-COMPLETE-HANDBOOK-v5.0.md"
$PdfPath =
    Join-Path $DocsDir "Atreyu_Complete_Handbook_v5.0.pdf"
$OldHtml =
    Join-Path $DocsDir "Atreyu_Complete_Handbook_v5.0.html"

if (-not (Test-Path $MdPath)) {
    throw "Missing docs\ATREYU-COMPLETE-HANDBOOK-v5.0.md"
}
if (Test-Path $OldHtml) {
    Remove-Item -Force $OldHtml
}

function ConvertTo-SafeAscii {
    param(
        [string]$Raw
    )
    if ([string]::IsNullOrEmpty($Raw)) {
        return ""
    }
    $s =
        $Raw.Replace([string][char]0x2014, " -- ")
    $s =
        $s.Replace([string][char]0x2013, "-")
    $s =
        $s.Replace([string][char]0x2192, "->")
    $s =
        $s.Replace([string][char]0x00B7, " | ")
    $s =
        $s.Replace([string][char]0x2022, "*")
    $s =
        $s.Replace([string][char]9, "    ")
    $s =
        [regex]::Replace($s, '[^\x20-\x7E]', '')
    return $s
}

function ConvertTo-PdfString {
    param(
        [string]$Txt
    )
    $c =
        ConvertTo-SafeAscii -Raw $Txt
    $c =
        $c.Replace("\", "\\")
    $c =
        $c.Replace("(", "\(")
    $c =
        $c.Replace(")", "\)")
    return $c
}

function Get-Slug {
    param(
        [string]$Raw
    )
    $c =
        ConvertTo-SafeAscii -Raw $Raw
    $c =
        [regex]::Replace($c, '[*`\[\]]', '')
    $lo =
        $c.ToLowerInvariant()
    return [regex]::Replace($lo, '[^a-z0-9]+', '-').Trim('-')
}

function Strip-Md {
    param(
        [string]$Raw
    )
    $c =
        ConvertTo-SafeAscii -Raw $Raw
    $c =
        $c.Replace("**", "")
    $c =
        $c.Replace([string][char]96, "")
    return $c
}

function Split-LinesFast {
    param(
        [string]$Text,
        [double]$CharWidthPt,
        [double]$MaxWidthPt
    )
    $out =
        New-Object System.Collections.Generic.List[string]
    $safe =
        Strip-Md -Raw $Text
    if ([string]::IsNullOrWhiteSpace($safe)) {
        $out.Add("")
        return $out
    }
    $maxChars =
        [Math]::Max(14, [int]([Math]::Floor($MaxWidthPt / $CharWidthPt)))
    $words =
        $safe -split '\s+'
    $cur = ""
    foreach (
        $w in
        $words
    ) {
        if ($w -eq "") {
            continue
        }
        $cand =
            if ($cur -eq "") { $w } else { $cur + " " + $w }
        if ($cand.Length -le $maxChars) {
            $cur =
                $cand
        } else {
            if ($cur -ne "") {
                $out.Add($cur)
            }
            $rem =
                $w
            while ($rem.Length -gt $maxChars) {
                $out.Add($rem.Substring(0, $maxChars))
                $rem =
                    $rem.Substring($maxChars)
            }
            $cur =
                $rem
        }
    }
    if ($cur -ne "") {
        $out.Add($cur)
    }
    if ($out.Count -eq 0) {
        $out.Add("")
    }
    return $out
}

$pages =
    New-Object System.Collections.Generic.List[object]
$headingMap = @{}
$st = @{
    CurPage  = $null
    CurY     = 744.0
    BotLimit = 52.0
}

function Add-PdfPage {
    $pg = [PSCustomObject]@{
        Stream = (New-Object System.Text.StringBuilder)
        Links  = (New-Object System.Collections.Generic.List[object])
    }
    $pages.Add($pg)
    if ($pages.Count -gt 1) {
        [void]$pg.Stream.AppendLine("0.80 0.84 0.88 RG 0.6 w 42 756 m 570 756 l S")
        [void]$pg.Stream.AppendLine("BT /F2 7.5 Tf 0.20 0.25 0.33 rg 1 0 0 1 42 762 Tm (ATREYU v2.0.0  |  COMPLETE OPERATOR & TRAINING HANDBOOK) Tj ET")
        [void]$pg.Stream.AppendLine("BT /F1 7.5 Tf 0.40 0.45 0.53 rg 1 0 0 1 452 762 Tm (Handbook Edition v5.0) Tj ET")
    }
    $st.CurPage =
        $pg
    $st.CurY = 740.0
}

function Require-Space {
    param(
        [double]$Need
    )
    $rem =
        $st.CurY -
        $Need
    if ($rem -lt $st.BotLimit) {
        Add-PdfPage
    }
}

Add-PdfPage
[void]$st.CurPage.Stream.AppendLine("0.043 0.055 0.078 rg 42 678 528 68 re f")
[void]$st.CurPage.Stream.AppendLine("0.80 0.84 0.88 RG 2.2 w 42 746 m 570 746 l S")
[void]$st.CurPage.Stream.AppendLine("BT /F2 14.0 Tf 1 1 1 rg 1 0 0 1 56 718 Tm (ATREYU  |  COMPLETE OPERATOR & TRAINING HANDBOOK) Tj ET")
[void]$st.CurPage.Stream.AppendLine("BT /F1 9.1 Tf 0.80 0.84 0.88 rg 1 0 0 1 56 696 Tm (Obsidian & Liquid Platinum Studio   |   Platform Release v2.0.0   |   Handbook Edition v5.0) Tj ET")
$st.CurY = 660.0

function Draw-ArchDiagram {
    Require-Space -Need 86.0
    $botD =
        $st.CurY - 76.0
    $s =
        $st.CurPage.Stream
    [void]$s.AppendLine(("0.97 0.98 0.99 rg 0.80 0.84 0.88 RG 0.8 w 42 {0:F1} 528 76 re B" -f $botD))
    $boxY =
        $botD + 14.0
    $lblY =
        $botD + 63.0
    $t1Y =
        $boxY + 26.0
    $t2Y =
        $boxY + 12.0
    $midY =
        $boxY + 21.0
    [void]$s.AppendLine(("BT /F2 7.5 Tf 0.20 0.25 0.33 rg 1 0 0 1 52 {0:F1} Tm (CONTROL-NET [internal: true - DB Isolated]) Tj ET" -f $lblY))
    [void]$s.AppendLine(("BT /F2 7.5 Tf 0.02 0.59 0.41 rg 1 0 0 1 324 {0:F1} Tm (SANDBOX-NET [Zero Route to Postgres!]) Tj ET" -f $lblY))
    [void]$s.AppendLine(("0.043 0.055 0.078 rg 52 {0:F1} 108 42 re f" -f $boxY))
    [void]$s.AppendLine(("BT /F2 8.2 Tf 1 1 1 rg 1 0 0 1 60 {0:F1} Tm (PostgreSQL 16) Tj ET" -f $t1Y))
    [void]$s.AppendLine(("BT /F1 7.0 Tf 0.65 0.71 0.78 rg 1 0 0 1 60 {0:F1} Tm (29 Tables + AES-GCM) Tj ET" -f $t2Y))
    [void]$s.AppendLine(("0.20 0.25 0.33 RG 1.4 w 160 {0:F1} m 176 {0:F1} l S" -f $midY))
    [void]$s.AppendLine(("0.043 0.055 0.078 rg 176 {0:F1} 112 42 re f" -f $boxY))
    [void]$s.AppendLine(("BT /F2 8.2 Tf 1 1 1 rg 1 0 0 1 184 {0:F1} Tm (atreyu-core :8787) Tj ET" -f $t1Y))
    [void]$s.AppendLine(("BT /F1 7.0 Tf 0.65 0.71 0.78 rg 1 0 0 1 184 {0:F1} Tm (42 Tools + Studio v2) Tj ET" -f $t2Y))
    [void]$s.AppendLine(("0.02 0.59 0.41 RG 2.0 w 288 {0:F1} m 324 {0:F1} l S" -f $midY))
    [void]$s.AppendLine(("BT /F2 7.0 Tf 0.02 0.59 0.41 rg 1 0 0 1 290 {0:F1} Tm (mTLS 1.3) Tj ET" -f ($midY + 5.0)))
    [void]$s.AppendLine(("0.043 0.055 0.078 rg 324 {0:F1} 120 42 re f" -f $boxY))
    [void]$s.AppendLine(("BT /F2 8.2 Tf 1 1 1 rg 1 0 0 1 332 {0:F1} Tm (atreyu-runner) Tj ET" -f $t1Y))
    [void]$s.AppendLine(("BT /F1 7.0 Tf 0.20 0.83 0.60 rg 1 0 0 1 332 {0:F1} Tm (:8788 MITM + :8789 OAST) Tj ET" -f $t2Y))
    [void]$s.AppendLine(("0.20 0.25 0.33 RG 1.4 w 444 {0:F1} m 460 {0:F1} l S" -f $midY))
    [void]$s.AppendLine(("0.10 0.13 0.18 rg 460 {0:F1} 100 42 re f" -f $boxY))
    [void]$s.AppendLine(("BT /F2 8.0 Tf 1 1 1 rg 1 0 0 1 468 {0:F1} Tm (Scoped Targets) Tj ET" -f $t1Y))
    [void]$s.AppendLine(("BT /F1 7.0 Tf 0.80 0.84 0.88 rg 1 0 0 1 468 {0:F1} Tm (Labs :3000 - :3003) Tj ET" -f $t2Y))
    $st.CurY =
        $botD - 10.0
}

$mdLines =
    [System.IO.File]::ReadAllLines($MdPath)
$lineCount =
    $mdLines.Length
$bt3 =
    ([string][char]96) * 3
$inToc = $false
$idx = 0

while (
    $idx -lt
    $lineCount
) {
    $rawLine =
        $mdLines[
            $idx
        ]
    $trimLine =
        $rawLine.Trim()

    if (($idx -eq 0) -and $trimLine.StartsWith("# ")) {
        $idx++
        continue
    }
    if ($trimLine -eq "") {
        $st.CurY -= 3.5
        $idx++
        continue
    }
    if ($trimLine -eq "---") {
        $inToc = $false
        Require-Space -Need 14.0
        $ry =
            $st.CurY - 4.0
        [void]$st.CurPage.Stream.AppendLine(("0.82 0.85 0.90 RG 0.6 w 42 {0:F1} m 570 {0:F1} l S" -f $ry))
        $st.CurY -= 10.0
        $idx++
        continue
    }

    if ($trimLine.StartsWith($bt3)) {
        $cLines =
            New-Object System.Collections.Generic.List[string]
        $idx++
        while (
            $idx -lt
            $lineCount
        ) {
            $cRaw =
                $mdLines[
                    $idx
                ]
            if ($cRaw.Trim().StartsWith($bt3)) {
                $idx++
                break
            }
            $sc =
                ConvertTo-SafeAscii -Raw $cRaw
            while ($sc.Length -gt 96) {
                $brk =
                    $sc.LastIndexOf(" ", 95)
                if ($brk -lt 20) {
                    $brk = 96
                }
                $part =
                    $sc.Substring(
                        0,
                        $brk
                    )
                $cLines.Add(
                    $part
                )
                $rest =
                    $sc.Substring(
                        $brk
                    )
                $sc = "  " +
                    $rest.TrimStart()
            }
            $cLines.Add($sc)
            $idx++
        }
        $cPos = 0
        $cTot =
            $cLines.Count
        while (
            $cPos -lt
            $cTot
        ) {
            $avail =
                $st.CurY -
                $st.BotLimit
            $fit =
                [int](($avail - 13.0) / 10.0)
            if ($fit -lt 3) {
                Add-PdfPage
                $avail =
                    $st.CurY -
                    $st.BotLimit
                $fit =
                    [int](($avail - 13.0) / 10.0)
            }
            $remC =
                $cTot -
                $cPos
            $take =
                [Math]::Min($remC, $fit)
            $bh =
                ($take * 10.0) + 10.0
            $bb =
                $st.CurY -
                $bh
            $bgArgs = @(
                $bb,
                $bh
            )
            [void]$st.CurPage.Stream.AppendLine(("0.06 0.09 0.16 rg 0.20 0.25 0.33 RG 0.7 w 42 {0:F1} 528 {1:F1} re B" -f $bgArgs))
            $ly =
                $st.CurY - 12.0
            for (
                $j = 0;
                $j -lt
                    $take;
                $j++
            ) {
                $pick =
                    $cPos +
                    $j
                $ec =
                    ConvertTo-PdfString -Txt $cLines[$pick]
                $lnArgs = @(
                    $ly,
                    $ec
                )
                [void]$st.CurPage.Stream.AppendLine(("BT /F4 7.4 Tf 0.89 0.91 0.94 rg 1 0 0 1 50 {0:F1} Tm ({1}) Tj ET" -f $lnArgs))
                $ly -= 10.0
            }
            $st.CurY =
                $bb - 5.5
            $cPos +=
                $take
        }
        continue
    }

    if ($trimLine.StartsWith(">")) {
        $qParts =
            New-Object System.Collections.Generic.List[string]
        while (
            $idx -lt
            $lineCount
        ) {
            $ql =
                $mdLines[
                    $idx
                ]
            if (-not $ql.Trim().StartsWith(">")) {
                break
            }
            $qParts.Add($ql.Trim().TrimStart('>').Trim())
            $idx++
        }
        $qw =
            Split-LinesFast -Text ($qParts -join " ") -CharWidthPt 4.7 -MaxWidthPt 500.0
        $qh =
            ($qw.Count * 12.0) + 10.0
        Require-Space -Need ($qh + 4.0)
        $qb =
            $st.CurY -
            $qh
        $qRect = @(
            $qb,
            $qh
        )
        [void]$st.CurPage.Stream.AppendLine(("0.97 0.98 0.99 rg 0.80 0.84 0.88 RG 0.6 w 42 {0:F1} 528 {1:F1} re B" -f $qRect))
        [void]$st.CurPage.Stream.AppendLine(("0.02 0.59 0.41 rg 42 {0:F1} 3.5 {1:F1} re f" -f $qRect))
        $qy =
            $st.CurY - 12.5
        foreach (
            $qItem in
            $qw
        ) {
            $eq =
                ConvertTo-PdfString -Txt $qItem
            $qArgs = @(
                $qy,
                $eq
            )
            [void]$st.CurPage.Stream.AppendLine(("BT /F3 8.7 Tf 0.06 0.09 0.16 rg 1 0 0 1 53 {0:F1} Tm ({1}) Tj ET" -f $qArgs))
            $qy -= 12.0
        }
        $st.CurY =
            $qb - 5.5
        continue
    }

    if ($trimLine.StartsWith("|")) {
        $tRows =
            New-Object System.Collections.Generic.List[object]
        while (
            $idx -lt
            $lineCount
        ) {
            $tl =
                $mdLines[
                    $idx
                ]
            $tt =
                $tl.Trim()
            if (-not $tt.StartsWith("|")) {
                break
            }
            $cells =
                $tt.Trim('|').Split('|')
            if ($cells[0].Trim() -match '^:?-{2,}:?\z') {
                $idx++
                continue
            }
            $tRows.Add($cells)
            $idx++
        }
        if ($tRows.Count -gt 0) {
            $colCnt =
                $tRows[0].Length
            $colW =
                New-Object double[] $colCnt
            if ($colCnt -eq 3) {
                $colW[0] = 128.0
                $colW[1] = 162.0
                $colW[2] = 238.0
            } elseif ($colCnt -eq 5) {
                $colW[0] = 92.0
                $colW[1] = 88.0
                $colW[2] = 156.0
                $colW[3] = 66.0
                $colW[4] = 126.0
            } else {
                $ew =
                    528.0 / $colCnt
                for (
                    $ci = 0;
                    $ci -lt
                        $colCnt;
                    $ci++
                ) {
                    $colW[$ci] =
                        $ew
                }
            }
            for (
                $ri = 0;
                $ri -lt
                    $tRows.Count;
                $ri++
            ) {
                $rCells =
                    $tRows[
                        $ri
                    ]
                $isHdr =
                    ($ri -eq 0)
                $wCells =
                    New-Object System.Collections.Generic.List[object]
                $maxL = 1
                for (
                    $ci = 0;
                    $ci -lt
                        $colCnt;
                    $ci++
                ) {
                    $cv =
                        if ($ci -lt $rCells.Length) { $rCells[$ci].Trim() } else { "" }
                    $cwMax =
                        $colW[$ci] - 10.0
                    $wl =
                        Split-LinesFast -Text $cv -CharWidthPt 4.4 -MaxWidthPt $cwMax
                    if ($wl.Count -gt $maxL) {
                        $maxL =
                            $wl.Count
                    }
                    $wCells.Add($wl)
                }
                $rh =
                    ($maxL * 10.4) + 6.5
                Require-Space -Need ($rh + 2.0)
                $rb =
                    $st.CurY -
                    $rh
                $cx = 42.0
                for (
                    $ci = 0;
                    $ci -lt
                        $colCnt;
                    $ci++
                ) {
                    $cw =
                        $colW[
                            $ci
                        ]
                    $rectArgs = @(
                        $cx,
                        $rb,
                        $cw,
                        $rh
                    )
                    if ($isHdr) {
                        [void]$st.CurPage.Stream.AppendLine(("0.043 0.055 0.078 rg 0.25 0.30 0.38 RG 0.5 w {0:F1} {1:F1} {2:F1} {3:F1} re B" -f $rectArgs))
                    } elseif (($ri % 2) -eq 0) {
                        [void]$st.CurPage.Stream.AppendLine(("0.97 0.98 0.99 rg 0.80 0.84 0.88 RG 0.5 w {0:F1} {1:F1} {2:F1} {3:F1} re B" -f $rectArgs))
                    } else {
                        [void]$st.CurPage.Stream.AppendLine(("1 1 1 rg 0.80 0.84 0.88 RG 0.5 w {0:F1} {1:F1} {2:F1} {3:F1} re B" -f $rectArgs))
                    }
                    $ty =
                        $st.CurY - 10.2
                    foreach (
                        $cl in
                        $wCells[$ci]
                    ) {
                        $ec =
                            ConvertTo-PdfString -Txt $cl
                        $txArgs = @(
                            ($cx + 5.0),
                            $ty,
                            $ec
                        )
                        if ($isHdr) {
                            [void]$st.CurPage.Stream.AppendLine(("BT /F2 7.8 Tf 1 1 1 rg 1 0 0 1 {0:F1} {1:F1} Tm ({2}) Tj ET" -f $txArgs))
                        } else {
                            [void]$st.CurPage.Stream.AppendLine(("BT /F1 7.8 Tf 0.12 0.16 0.23 rg 1 0 0 1 {0:F1} {1:F1} Tm ({2}) Tj ET" -f $txArgs))
                        }
                        $ty -= 10.4
                    }
                    $cx +=
                        $cw
                }
                $st.CurY =
                    $rb
            }
            $st.CurY -= 6.5
        }
        continue
    }

    if ($trimLine -match '^(#{1,3})\s+(.+)\z') {
        $hashes =
            $Matches[1]
        $rawT =
            $Matches[2]
        $slug =
            Get-Slug -Raw $rawT
        if ($rawT.Trim() -eq "Table of Contents") {
            $inToc = $true
        } elseif ($hashes.Length -le 2) {
            $inToc = $false
        }
        $hSz =
            if ($hashes.Length -eq 1) { 13.2 } elseif ($hashes.Length -eq 2) { 11.0 } else { 9.6 }
        $st.CurY -= 5.5
        Require-Space -Need 34.0

        if ($slug -ne "") {
            $pIdxNow =
                $pages.Count - 1
            $destY =
                [Math]::Min(788.0, ($st.CurY + 12.0))
            $headingMap[$slug] = [PSCustomObject]@{
                PageIdx = $pIdxNow
                Y       = $destY
            }
        }

        $hw =
            Split-LinesFast -Text $rawT -CharWidthPt ($hSz * 0.56) -MaxWidthPt 520.0
        foreach (
            $hl in
            $hw
        ) {
            $eh =
                ConvertTo-PdfString -Txt $hl
            $st.CurY -= ($hSz + 2.8)
            $hArgs = @(
                $hSz,
                $st.CurY,
                $eh
            )
            [void]$st.CurPage.Stream.AppendLine(("BT /F2 {0:F1} Tf 0.043 0.055 0.078 rg 1 0 0 1 42 {1:F1} Tm ({2}) Tj ET" -f $hArgs))
        }
        if ($hashes.Length -eq 1) {
            $uy =
                $st.CurY - 3.5
            [void]$st.CurPage.Stream.AppendLine(("0.043 0.055 0.078 RG 1.2 w 42 {0:F1} m 570 {0:F1} l S" -f $uy))
            $st.CurY -= 7.5
        } else {
            $st.CurY -= 3.5
        }
        if ($rawT.StartsWith("0.1 Dual-Network")) {
            Draw-ArchDiagram
        }
        $idx++
        continue
    }

    $isSub =
        ($rawLine.StartsWith("  * ") -or $rawLine.StartsWith("   ") -or $rawLine.StartsWith("    "))
    $isBul =
        ($trimLine.StartsWith("* ") -or ($trimLine -match '^\d+\.\s+'))
    if ($isBul) {
        $ix =
            if ($isSub) { 60.0 } else { 48.0 }
        $bwMax =
            568.0 -
            $ix
        $cleanB =
            [regex]::Replace($trimLine, '^\*\s+', '')
        $pref =
            if ($trimLine.StartsWith("* ")) { "* " } else { "" }
        $bw =
            Split-LinesFast -Text ($pref + $cleanB) -CharWidthPt 4.85 -MaxWidthPt $bwMax
        Require-Space -Need (($bw.Count * 12.2) + 2.0)

        $topLinkY =
            $st.CurY + 2.0
        foreach (
            $bl in
            $bw
        ) {
            $st.CurY -= 12.0
            $eb =
                ConvertTo-PdfString -Txt $bl
            if ($inToc) {
                $tf =
                    if ($isSub) { "F1" } else { "F2" }
                $tocArgs = @(
                    $tf,
                    $ix,
                    $st.CurY,
                    $eb
                )
                [void]$st.CurPage.Stream.AppendLine(("BT /{0} 8.9 Tf 0.06 0.23 0.46 rg 1 0 0 1 {1:F1} {2:F1} Tm ({3}) Tj ET" -f $tocArgs))
                $dy =
                    $st.CurY - 1.6
                $ex =
                    [Math]::Min(566.0, ($ix + ($bl.Length * 4.6)))
                $dotArgs = @(
                    $ix,
                    $dy,
                    $ex
                )
                [void]$st.CurPage.Stream.AppendLine(("0.62 0.70 0.80 RG 0.4 w [1 2] 0 d {0:F1} {1:F1} m {2:F1} {1:F1} l S [] 0 d" -f $dotArgs))
            } else {
                $bArgs = @(
                    $ix,
                    $st.CurY,
                    $eb
                )
                [void]$st.CurPage.Stream.AppendLine(("BT /F1 9.0 Tf 0.12 0.16 0.23 rg 1 0 0 1 {0:F1} {1:F1} Tm ({2}) Tj ET" -f $bArgs))
            }
        }
        if ($inToc) {
            $tSlug =
                Get-Slug -Raw $cleanB
            $botLinkY =
                $st.CurY - 2.0
            $st.CurPage.Links.Add([PSCustomObject]@{
                X1   = $ix
                Y1   = $botLinkY
                X2   = 568.0
                Y2   = $topLinkY
                Slug = $tSlug
            })
        }
        $st.CurY -= 1.8
        $idx++
        continue
    }

    $pw =
        Split-LinesFast -Text $trimLine -CharWidthPt 4.9 -MaxWidthPt 522.0
    foreach (
        $pl in
        $pw
    ) {
        Require-Space -Need 13.0
        $st.CurY -= 12.2
        $ep =
            ConvertTo-PdfString -Txt $pl
        $pArgs = @(
            $st.CurY,
            $ep
        )
        [void]$st.CurPage.Stream.AppendLine(("BT /F1 9.1 Tf 0.12 0.16 0.23 rg 1 0 0 1 42 {0:F1} Tm ({1}) Tj ET" -f $pArgs))
    }
    $st.CurY -= 2.8
    $idx++
}

$totalPages =
    $pages.Count
for (
    $pi = 0;
    $pi -lt
        $totalPages;
    $pi++
) {
    $pgO =
        $pages[
            $pi
        ]
    $pNum =
        $pi + 1
    [void]$pgO.Stream.AppendLine("0.80 0.84 0.88 RG 0.6 w 42 38 m 570 38 l S")
    [void]$pgO.Stream.AppendLine("BT /F1 7.5 Tf 0.40 0.45 0.53 rg 1 0 0 1 42 26 Tm (Atreyu v2.0.0  |  100% Clean-Room Autonomous Security Studio) Tj ET")
    $fArgs = @(
        $pNum,
        $totalPages
    )
    [void]$pgO.Stream.AppendLine(("BT /F2 7.5 Tf 0.20 0.25 0.33 rg 1 0 0 1 510 26 Tm (Page {0} of {1}) Tj ET" -f $fArgs))
}

function Find-HeadingTarget {
    param(
        [string]$QSlug
    )
    if ($headingMap.ContainsKey($QSlug)) {
        return $headingMap[$QSlug]
    }
    foreach (
        $k in
        $headingMap.Keys
    ) {
        if ($k.StartsWith($QSlug) -or $QSlug.StartsWith($k)) {
            return $headingMap[$k]
        }
    }
    $shortQ =
        if ($QSlug.Length -gt 12) { $QSlug.Substring(0, 12) } else { $QSlug }
    foreach (
        $k in
        $headingMap.Keys
    ) {
        if ($k.StartsWith($shortQ)) {
            return $headingMap[$k]
        }
    }
    return $null
}

$nextId = 8
$pageIds =
    New-Object int[] $totalPages
$contIds =
    New-Object int[] $totalPages
for (
    $pi = 0;
    $pi -lt
        $totalPages;
    $pi++
) {
    $contIds[$pi] =
        $nextId
    $nextId++
    $pageIds[$pi] =
        $nextId
    $nextId++
}

$pageAnnots =
    New-Object System.Collections.Generic.List[object]
$annotObjs =
    New-Object System.Collections.Generic.List[object]

for (
    $pi = 0;
    $pi -lt
        $totalPages;
    $pi++
) {
    $aList =
        New-Object System.Collections.Generic.List[int]
    foreach (
        $lk in
        $pages[$pi].Links
    ) {
        $tgt =
            Find-HeadingTarget -QSlug $lk.Slug
        if ($null -ne $tgt) {
            $aid =
                $nextId
            $nextId++
            $aList.Add($aid)
            $tpId =
                $pageIds[
                    $tgt.PageIdx
                ]
            $dArgs = @(
                $lk.X1,
                $lk.Y1,
                $lk.X2,
                $lk.Y2,
                $tpId,
                $tgt.Y
            )
            $dict = "<< /Type /Annot /Subtype /Link /Rect [{0:F1} {1:F1} {2:F1} {3:F1}] /Border [0 0 0] /Dest [{4} 0 R /XYZ null {5:F1} null] >>" -f $dArgs
            $annotObjs.Add([PSCustomObject]@{
                ObjId = $aid
                Dict  = $dict
            })
        }
    }
    $pageAnnots.Add($aList)
}

$totalObjs =
    $nextId - 1
$offsets =
    New-Object long[] ($totalObjs + 1)
$ms =
    New-Object System.IO.MemoryStream
$ascii =
    [System.Text.Encoding]::ASCII

function Write-Raw {
    param(
        [string]$S
    )
    $b =
        $ascii.GetBytes($S)
    $ms.Write($b, 0, $b.Length)
}

Write-Raw -S "%PDF-1.4`n"
$offsets[1] =
    $ms.Position
Write-Raw -S "1 0 obj`n<< /Type /Catalog /Pages 2 0 R >>`nendobj`n"

$kids =
    New-Object System.Collections.Generic.List[string]
foreach (
    $pgObjId in
    $pageIds
) {
    $kids.Add(("{0} 0 R" -f $pgObjId))
}
$offsets[2] =
    $ms.Position
$pRootArgs = @(
    ($kids -join " "),
    $totalPages
)
Write-Raw -S ("2 0 obj`n<< /Type /Pages /Kids [{0}] /Count {1} >>`nendobj`n" -f $pRootArgs)

$fonts = @(
    @{ Id = 3; Base = "Helvetica" },
    @{ Id = 4; Base = "Helvetica-Bold" },
    @{ Id = 5; Base = "Helvetica-Oblique" },
    @{ Id = 6; Base = "Courier" },
    @{ Id = 7; Base = "Courier-Bold" }
)
foreach (
    $fn in
    $fonts
) {
    $fid =
        $fn.Id
    $offsets[$fid] =
        $ms.Position
    $fnArgs = @(
        $fid,
        $fn.Base
    )
    Write-Raw -S ("{0} 0 obj`n<< /Type /Font /Subtype /Type1 /BaseFont /{1} /Encoding /WinAnsiEncoding >>`nendobj`n" -f $fnArgs)
}

for (
    $pi = 0;
    $pi -lt
        $totalPages;
    $pi++
) {
    $cid =
        $contIds[
            $pi
        ]
    $pgObjId =
        $pageIds[
            $pi
        ]
    $sBytes =
        $ascii.GetBytes($pages[$pi].Stream.ToString())
    $offsets[$cid] =
        $ms.Position
    $chArgs = @(
        $cid,
        $sBytes.Length
    )
    Write-Raw -S ("{0} 0 obj`n<< /Length {1} >>`nstream`n" -f $chArgs)
    $ms.Write($sBytes, 0, $sBytes.Length)
    Write-Raw -S "`nendstream`nendobj`n"

    $aStr = ""
    $pAn =
        $pageAnnots[
            $pi
        ]
    if ($pAn.Count -gt 0) {
        $ar =
            New-Object System.Collections.Generic.List[string]
        foreach (
            $av in
            $pAn
        ) {
            $ar.Add(("{0} 0 R" -f $av))
        }
        $aStr = " /Annots [" + ($ar -join " ") + "]"
    }
    $offsets[$pgObjId] =
        $ms.Position
    $pgArgs = @(
        $pgObjId,
        $cid,
        $aStr
    )
    Write-Raw -S ("{0} 0 obj`n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R /F5 7 0 R >> >> /Contents {1} 0 R{2} >>`nendobj`n" -f $pgArgs)
}

foreach (
    $ao in
    $annotObjs
) {
    $aid =
        $ao.ObjId
    $offsets[$aid] =
        $ms.Position
    $aoArgs = @(
        $aid,
        $ao.Dict
    )
    Write-Raw -S ("{0} 0 obj`n{1}`nendobj`n" -f $aoArgs)
}

$xrefPos =
    $ms.Position
$xrefSize =
    $totalObjs + 1
Write-Raw -S ("xref`n0 {0}`n0000000000 65535 f `n" -f $xrefSize)
for (
    $oi = 1;
    $oi -le
        $totalObjs;
    $oi++
) {
    Write-Raw -S ("{0:D10} 00000 n `n" -f $offsets[$oi])
}
$trArgs = @(
    $xrefSize,
    $xrefPos
)
Write-Raw -S ("trailer`n<< /Size {0} /Root 1 0 R >>`nstartxref`n{1}`n%%EOF`n" -f $trArgs)

[System.IO.File]::WriteAllBytes($PdfPath, $ms.ToArray())
$ms.Dispose()

$lenBytes =
    (Get-Item $PdfPath).Length
Write-Host -NoNewline "[PASS] Compiled Native Clickable-TOC PDF (" -ForegroundColor Green
Write-Host -NoNewline $totalPages -ForegroundColor Green
Write-Host -NoNewline " pages, " -ForegroundColor Green
Write-Host -NoNewline $annotObjs.Count -ForegroundColor Green
Write-Host -NoNewline " clickable TOC links, " -ForegroundColor Green
Write-Host -NoNewline $lenBytes -ForegroundColor Green
Write-Host -NoNewline " bytes) -> " -ForegroundColor Green
Write-Host $PdfPath -ForegroundColor Green