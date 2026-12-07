# ============================================================================
#  ANDROID DEEP TROJAN & SPYWARE SCANNER v5.1 (4-PASS PURE POWERSHELL AUDIT)
#  - 100% Pure PowerShell + built-in signed .NET Framework classes
#    (no .bat wrapper, no ExecutionPolicy Bypass, no inline C# / csc.exe).
#  - Offline-First + Optional Online Enrichment (never crashes if offline).
#  - Auto-masks hardware device serial numbers on screen & in saved reports.
#  - Zero-Key Live Stalkerware IOC Feed (AssoEchap/stalkerware-indicators):
#    matches known spyware/stalkerware package names AND signing certs (SHA-1).
#  - Optional VirusTotal API v3 Check for Yellow/Red Apps (hash-only lookup):
#    * 0 detections on VT -> automatically CLEARS & REMOVES app from Yellow list.
#    * 2+ malicious on VT -> automatically PROMOTES app to RED TROJAN FOUND.
#  - Clean Verdict UI: hides Yellow list behind a simple [Y/N] prompt.
#  - Optional ADB Debugging Lockdown prompt at the end.
# ============================================================================

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try {
    $Host.UI.RawUI.WindowTitle = "Android Deep Trojan & Spyware Scanner v5.1 (4-Pass Hybrid ADB Audit)"
} catch { }
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch { }

# Load built-in signed Microsoft .NET assemblies (no compilation / no csc.exe)
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Security

$script:AdbPath        = $null
$script:AaptPath       = $null
$script:DeviceSerial   = $null
$script:ScriptDir      = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:ReportLines    = New-Object System.Collections.Generic.List[string]
$script:TempDir        = Join-Path $env:TEMP ("adb_trojan_scan_" + (Get-Date -Format "yyyyMMdd_HHmmss"))
$script:IsOnline       = $false
$script:UserAgent      = "Android-ADB-Trojan-Scanner/5.1"

# Live Stalkerware IOC tables (populated automatically from GitHub if online)
$script:StalkerwarePkgs  = @{}   # package_name (lower) -> stalkerware family name
$script:StalkerwareCerts = @{}   # cert_sha1 (lower)    -> stalkerware family name

# Known confirmed Trojan SHA-256 hashes (lowercase)
$script:KnownTrojanHashes = @{
    "72b3a522810bd3fa0888a20884ff0702df2a207320b0d3f61d5efa70986b524c" = "Fake Mparivahan NextGen Dropper (Dec 2026)"
}

# Known AOSP generic testkey certificate SHA-256 (android@android.com)
$script:AospTestKeySha256 = "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc"

# Known local VPN blackhole IP used by SvcGuard to cut off Google Play Protect
$script:BlackholeIPs = @("10.99.0.1")

# Trusted official store installers (skipped from sideloaded scan)
$script:TrustedInstallers = @(
    "com.android.vending",
    "com.google.android.feedback",
    "com.amazon.venezia",
    "com.sec.android.app.samsungapps",
    "com.heytap.market",
    "com.oplus.market"
)

# Core OS / OEM package prefixes (prevents preloaded OEM packages from triggering sideloaded noise)
$script:CoreSystemPrefixes = @(
    "android",
    "com.android.",
    "com.google.android.",
    "com.samsung.",
    "com.sec.",
    "com.oplus.",
    "com.oneplus.",
    "com.coloros.",
    "com.heytap.",
    "com.miui.",
    "com.xiaomi.",
    "com.qualcomm.",
    "com.qti.",
    "com.mediatek.",
    "com.motorola.",
    "com.vivo.",
    "com.bbk.",
    "com.nothing.",
    "com.huawei.",
    "com.hihonor."
)

# Benign asset extensions skipped during Shannon entropy analysis
$script:SkipExtensions = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
@(
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".svg",
    ".mp3", ".mp4", ".m4a", ".ogg", ".opus", ".wav", ".flac", ".aac", ".webm", ".mkv", ".avi",
    ".ttf", ".otf", ".woff", ".woff2",
    ".zip", ".gz", ".br", ".zst", ".7z", ".xz", ".rar", ".apk", ".jar",
    ".so", ".dex", ".vdex", ".odex", ".art", ".arsc", ".xml", ".json", ".txt", ".html", ".htm", ".js", ".css", ".md",
    ".pdf", ".tflite", ".onnx", ".gguf", ".mlmodel", ".model", ".videofx", ".valdimodule", ".jsa",
    ".prof", ".profm", ".bundle", ".wasm", ".pak", ".proto", ".properties", ".version", ".lic", ".crt", ".pem", ".der"
) | ForEach-Object { [void]$script:SkipExtensions.Add($_) }

# Known dropper-style encrypted payload filenames
$script:DropperAssetNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
@(
    "res.dat", "analytics.cache", "payload.bin", "payload.dat", "stage2.dat", "classes.enc", "app.enc"
) | ForEach-Object { [void]$script:DropperAssetNames.Add($_) }

function Exit-WithPause {
    param([int]$Code = 0)
    Write-Host ""
    try {
        [void](Read-Host "Press Enter to close this window")
    } catch { }
    exit $Code
}

function Format-MaskedSerial {
    param([string]$Serial)
    if (-not $Serial) { return "****" }
    if ($Serial -match '^(\d+\.\d+)\.\d+\.\d+:\d+$') {
        return "$($Matches[1]).*.*:****"
    }
    if ($Serial.Length -gt 6) {
        $maskLen = [Math]::Min($Serial.Length - 6, 8)
        return $Serial.Substring(0, 3) + ('*' * $maskLen) + $Serial.Substring($Serial.Length - 3)
    }
    if ($Serial.Length -gt 2) {
        return $Serial.Substring(0, 1) + "***" + $Serial.Substring($Serial.Length - 1)
    }
    return "****"
}

function Test-IsCoreSystemPkg {
    param([string]$Pkg)
    foreach ($pref in $script:CoreSystemPrefixes) {
        if ($Pkg -eq $pref -or $Pkg.StartsWith($pref)) { return $true }
    }
    return $false
}

function Write-Log {
    param(
        [string]$Text = "",
        [ConsoleColor]$Color = [ConsoleColor]::Gray,
        [switch]$NoNewline
    )
    if ($NoNewline) {
        Write-Host $Text -ForegroundColor $Color -NoNewline
    } else {
        Write-Host $Text -ForegroundColor $Color
    }
    $script:ReportLines.Add($Text)
}

function Write-Banner {
    Clear-Host
    Write-Host "======================================================================" -ForegroundColor Cyan
    Write-Host "    ANDROID DEEP TROJAN & SPYWARE SCANNER v5.1 (PURE PS 4-PASS AUDIT) " -ForegroundColor Cyan
    Write-Host "======================================================================" -ForegroundColor Cyan
    Write-Host "  Mode  : Offline-First + Live Stalkerware Feed + VirusTotal Auto-Check" -ForegroundColor DarkCyan
    Write-Host "  Checks: Sideloaded & System Hooks | Bootloader/Root | Accessibility " -ForegroundColor DarkCyan
    Write-Host "          Device Admin | OTP/SMS | VPN Blackhole 10.99.0.1 | AXML     " -ForegroundColor DarkCyan
    Write-Host "          v1/v2/v3 Certs | Encrypted Dropper Payloads | VT Auto-Clear " -ForegroundColor DarkCyan
    Write-Host "======================================================================" -ForegroundColor Cyan
    Write-Host ""
    $script:ReportLines.Add("ANDROID DEEP TROJAN & SPYWARE SCANNER v5.1 - " + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
    $script:ReportLines.Add("======================================================================")
}

# ============================================================================
#  Zero-Key Online Stalkerware IOC Feed Loader (AssoEchap/stalkerware-indicators)
# ============================================================================
function Load-OnlineStalkerwareFeed {
    Write-Host "[*] Checking internet & fetching live Android stalkerware IOC feed..." -ForegroundColor DarkGray
    $iocUrl = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
    try {
        $resp = Invoke-WebRequest -Uri $iocUrl -UserAgent $script:UserAgent -UseBasicParsing -TimeoutSec 6 -ErrorAction Stop
        $content = $resp.Content
        if ($content -and $content.Length -gt 1000) {
            $script:IsOnline = $true
            $currentName = "Known Stalkerware"
            $section = ""
            foreach ($rawLine in ($content -split "`r?`n")) {
                if ($rawLine -match "^\s*-\s*name:\s*(.+)$") {
                    $currentName = $Matches[1].Trim().Trim('"').Trim("'")
                    $section = ""
                } elseif ($rawLine -match "^\s+packages:\s*$") {
                    $section = "packages"
                } elseif ($rawLine -match "^\s+certificates:\s*$") {
                    $section = "certificates"
                } elseif ($rawLine -match "^\s+[a-zA-Z0-9_-]+:\s*") {
                    $section = ""
                } elseif ($section -eq "packages" -and $rawLine -match "^\s*-\s*([a-zA-Z0-9_\.]+)\s*$") {
                    $pkgKey = $Matches[1].Trim().ToLower()
                    if ($pkgKey.Contains(".") -and (-not $script:StalkerwarePkgs.ContainsKey($pkgKey))) {
                        $script:StalkerwarePkgs[$pkgKey] = $currentName
                    }
                } elseif ($section -eq "certificates" -and $rawLine -match "^\s*-\s*([0-9a-fA-F]{40})\s*$") {
                    $certKey = $Matches[1].Trim().ToLower()
                    if (-not $script:StalkerwareCerts.ContainsKey($certKey)) {
                        $script:StalkerwareCerts[$certKey] = $currentName
                    }
                }
            }
            Write-Log "Online Threat Feed : ACTIVE (Loaded $($script:StalkerwarePkgs.Count) stalkerware packages & $($script:StalkerwareCerts.Count) spyware certs)" -Color DarkGreen
            return
        }
    } catch { }

    # Quick fallback connectivity test for VirusTotal even if GitHub was unreachable
    try {
        $null = Invoke-WebRequest -Uri "https://www.virustotal.com" -Method Head -UserAgent $script:UserAgent -UseBasicParsing -TimeoutSec 4 -ErrorAction Stop
        $script:IsOnline = $true
        Write-Log "Online Threat Feed : GitHub IOC feed skipped (timeout); internet is available for VirusTotal." -Color DarkYellow
    } catch {
        $script:IsOnline = $false
        Write-Log "Online Threat Feed : OFFLINE MODE (Running 100% local 4-pass forensic engine)" -Color DarkGray
    }
}

# ============================================================================
#  VirusTotal API v3 Hash Lookup (Sends SHA-256 hash ONLY - never uploads APK)
# ============================================================================
function Query-VirusTotalHash {
    param(
        [string]$Sha256,
        [string]$ApiKey
    )
    $result = [PSCustomObject]@{
        Status        = "ERROR"
        Malicious     = 0
        Suspicious    = 0
        Harmless      = 0
        Undetected    = 0
        TotalEngines  = 0
        ThreatLabel   = ""
        Summary       = "Not checked"
        HttpCode      = 0
    }

    if (-not $Sha256 -or -not $ApiKey) { return $result }

    $url = "https://www.virustotal.com/api/v3/files/$Sha256"
    $headers = @{
        "x-apikey"   = $ApiKey
        "accept"     = "application/json"
        "User-Agent" = $script:UserAgent
    }

    try {
        $json = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -TimeoutSec 15 -ErrorAction Stop
        $attrs = $json.data.attributes
        $stats = $attrs.last_analysis_stats
        $result.Malicious    = [int]$stats.malicious
        $result.Suspicious   = [int]$stats.suspicious
        $result.Harmless     = [int]$stats.harmless
        $result.Undetected   = [int]$stats.undetected
        $result.TotalEngines = $result.Malicious + $result.Suspicious + $result.Harmless + $result.Undetected
        $result.HttpCode     = 200

        if ($attrs.popular_threat_classification -and $attrs.popular_threat_classification.suggested_threat_label) {
            $result.ThreatLabel = $attrs.popular_threat_classification.suggested_threat_label.ToString()
        }

        if ($result.Malicious -ge 2 -or ($result.Malicious -eq 1 -and $result.Suspicious -ge 2)) {
            $result.Status = "MALICIOUS"
            $lbl = if ($result.ThreatLabel) { " [$($result.ThreatLabel)]" } else { "" }
            $result.Summary = "$($result.Malicious)/$($result.TotalEngines) Malicious, $($result.Suspicious) Suspicious$lbl"
        } elseif ($result.Malicious -eq 0 -and $result.Suspicious -eq 0 -and $result.TotalEngines -ge 20) {
            $result.Status = "CLEAN"
            $result.Summary = "0/$($result.TotalEngines) detections (Verified Clean on VirusTotal)"
        } else {
            $result.Status = "REVIEW"
            $result.Summary = "$($result.Malicious)/$($result.TotalEngines) Malicious, $($result.Suspicious) Suspicious (Low/uncertain score - review)"
        }
        return $result
    } catch {
        $code = 0
        try {
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                $code = [int]$_.Exception.Response.StatusCode
            }
        } catch { }
        $result.HttpCode = $code
        if ($code -eq 404) {
            $result.Status  = "NOT_FOUND"
            $result.Summary = "Hash not in VirusTotal database yet (custom/patched or brand-new APK)"
        } elseif ($code -eq 401) {
            $result.Status  = "AUTH_ERROR"
            $result.Summary = "Invalid VirusTotal API key (HTTP 401)"
        } elseif ($code -eq 429) {
            $result.Status  = "RATE_LIMIT"
            $result.Summary = "VirusTotal rate limit hit (HTTP 429)"
        } else {
            $result.Status  = "ERROR"
            $result.Summary = "VirusTotal lookup failed (HTTP $code)"
        }
        return $result
    }
}

# ============================================================================
#  Pure PowerShell Static APK Forensic Analyzer (Uses Built-In .NET Classes)
#  - SHA-256 hash
#  - v1 & v2/v3/v3.1 APK Signing Block X.509 certificate extraction
#  - Full AXML chunk & StringPool integrity validator (catches ARSCLib tricks)
#  - Shannon entropy scanner for opaque encrypted second-stage payloads
#  - Static DEX signature scanner for 10.99.0.1 / SvcGuard VPN blackholes
# ============================================================================
function Convert-BytesToHex {
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -eq 0) { return "" }
    return ([System.BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}

function Get-ShannonEntropy {
    param(
        [byte[]]$Data,
        [int]$Length
    )
    if ($Length -le 0) { return 0.0 }
    $counts = New-Object 'int[]' 256
    for ($i = 0; $i -lt $Length; $i++) {
        $counts[$Data[$i]]++
    }
    $entropy = 0.0
    $lenD = [double]$Length
    $log2 = [System.Math]::Log(2.0)
    for ($i = 0; $i -lt 256; $i++) {
        $c = $counts[$i]
        if ($c -gt 0) {
            $p = $c / $lenD
            $entropy -= $p * ([System.Math]::Log($p) / $log2)
        }
    }
    return $entropy
}

function Test-IsKnownBenignAssetPath {
    param([string]$LowerName)
    if ($LowerName.StartsWith("assets/dexopt/") -or
        $LowerName.StartsWith("assets/art-profile/") -or
        $LowerName.StartsWith("assets/juspay/") -or
        $LowerName.EndsWith("/baseline.prof") -or
        $LowerName.EndsWith("/baseline.profm") -or
        $LowerName.EndsWith("/index.android.bundle") -or
        $LowerName -eq "assets/index.android.bundle") {
        return $true
    }
    return $false
}

function Test-ValidateAxml {
    param(
        [byte[]]$Data,
        [PSCustomObject]$Res
    )
    if (-not $Data -or $Data.Length -lt 32) {
        $Res.ManifestCorrupted = $true
        $Res.ManifestNote = "AndroidManifest.xml truncated (< 32 bytes)"
        return
    }
    $rootType = [System.BitConverter]::ToUInt16($Data, 0)
    $rootHdr  = [System.BitConverter]::ToUInt16($Data, 2)
    $rootSize = [System.BitConverter]::ToUInt32($Data, 4)

    if (($rootType -ne 0x0003) -or ($rootHdr -ne 0x0008)) {
        $Res.ManifestCorrupted = $true
        $Res.ManifestNote = ("Malformed AXML root header (type=0x{0:X4}, hdr=0x{1:X4})" -f $rootType, $rootHdr)
        return
    }
    if (([int64]$rootSize -gt ([int64]$Data.Length + 64)) -or ($rootSize -lt 32)) {
        $Res.ManifestCorrupted = $true
        $Res.ManifestNote = ("AXML declared size ({0}) mismatches actual size ({1})" -f $rootSize, $Data.Length)
        return
    }

    $limit = [int][System.Math]::Min([int64]$rootSize, [int64]$Data.Length)
    $pos = [int]$rootHdr
    $chunkCount = 0

    while ((($pos + 8) -le $limit) -and ($chunkCount -lt 20000)) {
        $chunkCount++
        $cType = [System.BitConverter]::ToUInt16($Data, $pos)
        $cHdr  = [System.BitConverter]::ToUInt16($Data, $pos + 2)
        $cSize = [System.BitConverter]::ToUInt32($Data, $pos + 4)

        if (($cSize -lt 8) -or ($cHdr -lt 8) -or ($cHdr -gt $cSize) -or (([int64]$pos + [int64]$cSize) -gt ([int64]$limit + 16))) {
            $Res.ManifestCorrupted = $true
            $Res.ManifestNote = ("Corrupted AXML chunk at offset 0x{0:X} (type=0x{1:X4}, hdr={2}, size={3})" -f $pos, $cType, $cHdr, $cSize)
            return
        }

        if ($cType -eq 0x0001) {
            if ($cHdr -ne 0x001C) {
                $Res.ManifestCorrupted = $true
                $Res.ManifestNote = ("Tampered AXML StringPool headerSize=0x{0:X4} (expected 0x001C - ARSCLib anti-analysis trick)" -f $cHdr)
                return
            }
            if (($pos + 28) -le $limit) {
                $strCount     = [System.BitConverter]::ToUInt32($Data, $pos + 8)
                $styleCount   = [System.BitConverter]::ToUInt32($Data, $pos + 12)
                $stringsStart = [System.BitConverter]::ToUInt32($Data, $pos + 20)
                $minStart     = [uint64]$cHdr + (([uint64]$strCount + [uint64]$styleCount) * [uint64]4)
                if (($strCount -gt 200000) -or (($strCount -gt 0) -and (([uint64]$stringsStart -lt $minStart) -or ($stringsStart -gt $cSize)))) {
                    $Res.ManifestCorrupted = $true
                    $Res.ManifestNote = ("Corrupted AXML StringPool (stringCount={0}, stringsStart={1}, chunkSize={2})" -f $strCount, $stringsStart, $cSize)
                    return
                }
            }
        }
        $pos += [int]$cSize
    }
}

function Get-ApkV2V3Cert {
    param([string]$ApkPath)
    $fs = $null
    try {
        $fs = [System.IO.File]::OpenRead($ApkPath)
        $fileLen = $fs.Length
        if ($fileLen -lt 64) { return $null }

        $tailLen = [int][System.Math]::Min($fileLen, [int64]65557)
        $tail = New-Object 'byte[]' $tailLen
        [void]$fs.Seek($fileLen - $tailLen, [System.IO.SeekOrigin]::Begin)
        $r = $fs.Read($tail, 0, $tailLen)
        if ($r -lt 22) { return $null }

        $eocdIdx = -1
        for ($i = $r - 22; $i -ge 0; $i--) {
            if (($tail[$i] -eq 0x50) -and ($tail[$i + 1] -eq 0x4B) -and ($tail[$i + 2] -eq 0x05) -and ($tail[$i + 3] -eq 0x06)) {
                $commentLen = [System.BitConverter]::ToUInt16($tail, $i + 20)
                if (($i + 22 + [int]$commentLen) -eq $r) {
                    $eocdIdx = $i
                    break
                }
            }
        }
        if ($eocdIdx -lt 0) { return $null }

        $cdOffset = [int64][System.BitConverter]::ToUInt32($tail, $eocdIdx + 16)
        if (($cdOffset -lt 32) -or ($cdOffset -gt ($fileLen - 22))) { return $null }

        $footer = New-Object 'byte[]' 24
        [void]$fs.Seek($cdOffset - 24, [System.IO.SeekOrigin]::Begin)
        if ($fs.Read($footer, 0, 24) -ne 24) { return $null }

        $magic = [System.Text.Encoding]::ASCII.GetString($footer, 8, 16)
        if ($magic -ne "APK Sig Block 42") { return $null }

        $footerSize = [System.BitConverter]::ToUInt64($footer, 0)
        if (($footerSize -lt [uint64]24) -or ($footerSize -gt [uint64]67108864)) { return $null }

        $blockStart = $cdOffset - [int64]$footerSize - [int64]8
        if ($blockStart -lt 0) { return $null }

        $headerSizeBytes = New-Object 'byte[]' 8
        [void]$fs.Seek($blockStart, [System.IO.SeekOrigin]::Begin)
        if ($fs.Read($headerSizeBytes, 0, 8) -ne 8) { return $null }
        if ([System.BitConverter]::ToUInt64($headerSizeBytes, 0) -ne $footerSize) { return $null }

        $pairsLen = [int]($footerSize - [uint64]24)
        $pairs = New-Object 'byte[]' $pairsLen
        $pairsRead = 0
        while ($pairsRead -lt $pairsLen) {
            $n = $fs.Read($pairs, $pairsRead, $pairsLen - $pairsRead)
            if ($n -le 0) { break }
            $pairsRead += $n
        }
        if ($pairsRead -ne $pairsLen) { return $null }

        # Block IDs as explicit uint32 for PowerShell 5.1 & 7 compatibility:
        # v2 = 0x7109871a, v3 = 0xf05368c0, v3.1 = 0x1b93ad61
        $idV2  = [uint32]1896449818
        $idV3  = [uint32]4031998144
        $idV31 = [uint32]462663009

        $pos = 0
        while (($pos + 12) -le $pairsLen) {
            $pairLen = [System.BitConverter]::ToUInt64($pairs, $pos)
            $pos += 8
            if (($pairLen -lt [uint64]4) -or (([uint64]$pos + $pairLen) -gt [uint64]$pairsLen)) { break }

            $blockId = [System.BitConverter]::ToUInt32($pairs, $pos)
            $valStart = $pos + 4
            $valLen = [int]($pairLen - [uint64]4)

            if (($blockId -eq $idV2) -or ($blockId -eq $idV3) -or ($blockId -eq $idV31)) {
                try {
                    $o = $valStart
                    $end = $valStart + $valLen
                    if (($o + 12) -le $end) {
                        $o += 12  # skip signersLen, signerLen, signedDataLen
                        if (($o + 4) -le $end) {
                            $digestsLen = [System.BitConverter]::ToUInt32($pairs, $o)
                            $o += 4 + [int]$digestsLen
                            if (($o + 8) -le $end) {
                                $o += 4  # skip certsLen
                                $certLen = [System.BitConverter]::ToUInt32($pairs, $o)
                                $o += 4
                                if (($certLen -gt 0) -and (($o + [int]$certLen) -le $end)) {
                                    $certBytes = New-Object 'byte[]' ([int]$certLen)
                                    [System.Array]::Copy($pairs, $o, $certBytes, 0, [int]$certLen)
                                    $certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$certBytes)
                                    $scheme = if ($blockId -eq $idV2) { "v2" } elseif ($blockId -eq $idV3) { "v3" } else { "v3.1" }
                                    return [PSCustomObject]@{ Cert = $certObj; Scheme = $scheme }
                                }
                            }
                        }
                    }
                } catch { }
            }
            $pos += [int]$pairLen
        }
    } catch {
        return $null
    } finally {
        if ($fs) { $fs.Dispose() }
    }
    return $null
}

function Set-CertFields {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [string]$Scheme,
        [string]$AospTestKeySha256,
        [PSCustomObject]$Res
    )
    $Res.CertSubject = $Cert.Subject
    $Res.CertScheme  = $Scheme

    $csha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $Res.CertSha256 = Convert-BytesToHex ($csha256.ComputeHash($Cert.RawData))
    } finally {
        $csha256.Dispose()
    }

    $csha1 = [System.Security.Cryptography.SHA1]::Create()
    try {
        $Res.CertSha1 = Convert-BytesToHex ($csha1.ComputeHash($Cert.RawData))
    } finally {
        $csha1.Dispose()
    }

    if ($Res.CertSha256.Equals($AospTestKeySha256, [System.StringComparison]::OrdinalIgnoreCase) -or
        ($Res.CertSubject.IndexOf("android@android.com", [System.StringComparison]::OrdinalIgnoreCase) -ge 0)) {
        $Res.UsesAospTestKey = $true
    }
    if ($Res.CertSubject.IndexOf("CN=Android Debug", [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $Res.UsesDebugCert = $true
    }
}

function Invoke-ApkForensics {
    param(
        [string]$ApkPath,
        [string]$AospTestKeySha256
    )
    $res = [PSCustomObject]@{
        Sha256                  = ""
        UsesAospTestKey         = $false
        UsesDebugCert           = $false
        CertSubject             = ""
        CertSha256              = ""
        CertSha1                = ""
        CertScheme              = ""
        ManifestCorrupted       = $false
        ManifestNote            = ""
        HasBlackholePattern     = $false
        BlackholeMatch          = ""
        HighEntropyAssets       = New-Object System.Collections.Generic.List[string]
        SuspiciousDropperAssets = New-Object System.Collections.Generic.List[string]
        Error                   = ""
    }

    try {
        $fsHash = [System.IO.File]::OpenRead($ApkPath)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $res.Sha256 = Convert-BytesToHex ($sha.ComputeHash($fsHash))
        } finally {
            $sha.Dispose()
            $fsHash.Dispose()
        }

        $certExtracted = $false
        $v2Info = Get-ApkV2V3Cert -ApkPath $ApkPath
        if ($v2Info -and $v2Info.Cert) {
            Set-CertFields -Cert $v2Info.Cert -Scheme $v2Info.Scheme -AospTestKeySha256 $AospTestKeySha256 -Res $res
            $certExtracted = $true
        }

        $zip = [System.IO.Compression.ZipFile]::OpenRead($ApkPath)
        try {
            $foundManifest = $false

            foreach ($entry in $zip.Entries) {
                $fullName = $entry.FullName
                $lowerName = $fullName.ToLowerInvariant()

                if ($fullName -eq "AndroidManifest.xml") {
                    $foundManifest = $true
                    try {
                        $s = $entry.Open()
                        $ms = New-Object System.IO.MemoryStream
                        try {
                            $s.CopyTo($ms)
                            Test-ValidateAxml -Data $ms.ToArray() -Res $res
                        } finally {
                            $ms.Dispose()
                            $s.Dispose()
                        }
                    } catch {
                        $res.ManifestCorrupted = $true
                        $res.ManifestNote = "Failed reading AndroidManifest.xml (possible bad ZIP compression / tampering): " + $_.Exception.Message
                    }
                }

                if ((-not $certExtracted) -and $lowerName.StartsWith("meta-inf/") -and
                    ($lowerName.EndsWith(".rsa") -or $lowerName.EndsWith(".dsa") -or $lowerName.EndsWith(".ec"))) {
                    try {
                        $s = $entry.Open()
                        $ms = New-Object System.IO.MemoryStream
                        try {
                            $s.CopyTo($ms)
                            $pkcsBytes = $ms.ToArray()
                            $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
                            $cms.Decode($pkcsBytes)
                            if ($cms.Certificates.Count -gt 0) {
                                Set-CertFields -Cert $cms.Certificates[0] -Scheme "v1" -AospTestKeySha256 $AospTestKeySha256 -Res $res
                                $certExtracted = $true
                            }
                        } finally {
                            $ms.Dispose()
                            $s.Dispose()
                        }
                    } catch { }
                }

                if (($lowerName.StartsWith("assets/") -or $lowerName.StartsWith("res/raw/")) -and
                    ($entry.Length -ge 16384) -and ($entry.Length -le 25000000) -and
                    (-not (Test-IsKnownBenignAssetPath $lowerName))) {
                    $ext = [System.IO.Path]::GetExtension($lowerName)
                    $fileOnly = [System.IO.Path]::GetFileName($lowerName)
                    if (-not $script:SkipExtensions.Contains($ext)) {
                        try {
                            $s = $entry.Open()
                            try {
                                $sampleSize = [int][System.Math]::Min($entry.Length, [int64]65536)
                                $buf = New-Object 'byte[]' $sampleSize
                                $totalRead = 0
                                while ($totalRead -lt $sampleSize) {
                                    $n = $s.Read($buf, $totalRead, $sampleSize - $totalRead)
                                    if ($n -le 0) { break }
                                    $totalRead += $n
                                }
                                $knownMagic = $false
                                if ($totalRead -ge 4) {
                                    if (($buf[0] -eq 0x89 -and $buf[1] -eq 0x50 -and $buf[2] -eq 0x4E -and $buf[3] -eq 0x47) -or
                                        ($buf[0] -eq 0xFF -and $buf[1] -eq 0xD8 -and $buf[2] -eq 0xFF) -or
                                        ($buf[0] -eq 0x50 -and $buf[1] -eq 0x4B -and $buf[2] -eq 0x03 -and $buf[3] -eq 0x04) -or
                                        ($buf[0] -eq 0x1F -and $buf[1] -eq 0x8B) -or
                                        ($buf[0] -eq 0x7F -and $buf[1] -eq 0x45 -and $buf[2] -eq 0x4C -and $buf[3] -eq 0x46) -or
                                        ($buf[0] -eq 0x53 -and $buf[1] -eq 0x51 -and $buf[2] -eq 0x4C -and $buf[3] -eq 0x69) -or
                                        ($buf[0] -eq 0x4F -and $buf[1] -eq 0x67 -and $buf[2] -eq 0x67 -and $buf[3] -eq 0x53) -or
                                        ($buf[0] -eq 0x52 -and $buf[1] -eq 0x49 -and $buf[2] -eq 0x46 -and $buf[3] -eq 0x46) -or
                                        ($buf[0] -eq 0x70 -and $buf[1] -eq 0x72 -and $buf[2] -eq 0x6F -and $buf[3] -eq 0x00) -or
                                        ($buf[0] -eq 0x70 -and $buf[1] -eq 0x72 -and $buf[2] -eq 0x6D -and $buf[3] -eq 0x00) -or
                                        ($buf[0] -eq 0xC6 -and $buf[1] -eq 0x1F -and $buf[2] -eq 0xBC -and $buf[3] -eq 0x03) -or
                                        ($buf[0] -eq 0x28 -and $buf[1] -eq 0xB5 -and $buf[2] -eq 0x2F -and $buf[3] -eq 0xFD)) {
                                        $knownMagic = $true
                                    }
                                }
                                if ((-not $knownMagic) -and ($totalRead -ge 16384)) {
                                    $ent = Get-ShannonEntropy -Data $buf -Length $totalRead
                                    if ($ent -ge 7.92) {
                                        $sizeKb = [int64][System.Math]::Floor($entry.Length / 1024)
                                        $desc = ("{0} (entropy={1:F4}, size={2}KB)" -f $fullName, $ent, $sizeKb)
                                        $res.HighEntropyAssets.Add($desc)
                                        if ($script:DropperAssetNames.Contains($fileOnly) -and ($ent -ge 7.96)) {
                                            $res.SuspiciousDropperAssets.Add($desc)
                                        }
                                    }
                                }
                            } finally {
                                $s.Dispose()
                            }
                        } catch { }
                    }
                }

                if ($lowerName.StartsWith("classes") -and $lowerName.EndsWith(".dex") -and ($entry.Length -le 40000000)) {
                    try {
                        $s = $entry.Open()
                        $ms = New-Object System.IO.MemoryStream
                        try {
                            $s.CopyTo($ms)
                            $dexText = [System.Text.Encoding]::ASCII.GetString($ms.ToArray())
                            $hasIp = ($dexText.IndexOf("10.99.0.1", [System.StringComparison]::Ordinal) -ge 0)
                            if ($hasIp) {
                                $hasSvcGuard = ($dexText.IndexOf("SvcGuard", [System.StringComparison]::Ordinal) -ge 0)
                                $res.HasBlackholePattern = $true
                                $suffix = if ($hasSvcGuard) { " + SvcGuard" } else { "" }
                                $res.BlackholeMatch = $fullName + " contains hardcoded blackhole IP 10.99.0.1" + $suffix
                            }
                        } finally {
                            $ms.Dispose()
                            $s.Dispose()
                        }
                    } catch { }
                }
            }

            if (-not $foundManifest) {
                $res.ManifestCorrupted = $true
                $res.ManifestNote = "AndroidManifest.xml missing from APK"
            }
        } finally {
            $zip.Dispose()
        }
    } catch {
        $msg = $_.Exception.Message
        $res.Error = $msg
        if (($msg.IndexOf("End of Central Directory", [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -or
            ($msg.IndexOf("corrupt", [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -or
            ($msg.IndexOf("unsupported compression", [System.StringComparison]::OrdinalIgnoreCase) -ge 0)) {
            $res.ManifestCorrupted = $true
            $res.ManifestNote = "APK archive tampered / unsupported compression (" + $msg + ")"
        }
    }
    return $res
}

# ============================================================================
#  ADB Discovery & Helper Functions
# ============================================================================
function Find-Adb {
    $cmd = Get-Command adb -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @(
        (Join-Path $script:ScriptDir "adb.exe"),
        (Join-Path $env:LOCALAPPDATA "Android\Sdk\platform-tools\adb.exe"),
        "C:\platform-tools\adb.exe",
        "C:\adb\adb.exe",
        "C:\Program Files\Android\platform-tools\adb.exe"
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { return $c }
    }
    return $null
}

function Find-Aapt {
    $sdkRoot = Join-Path $env:LOCALAPPDATA "Android\Sdk\build-tools"
    if (Test-Path $sdkRoot) {
        $found = Get-ChildItem -Path $sdkRoot -Recurse -Filter "aapt2.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

function Invoke-Adb {
    param([string[]]$AdbArgs)
    $fullArgs = @()
    if ($script:DeviceSerial) { $fullArgs += @("-s", $script:DeviceSerial) }
    $fullArgs += $AdbArgs
    $out = & $script:AdbPath @fullArgs 2>&1
    return @($out | ForEach-Object { if ($_ -ne $null) { $_.ToString().TrimEnd("`r") } })
}

function Invoke-AdbShell {
    param([string]$ShellCmd)
    return Invoke-Adb -AdbArgs @("shell", $ShellCmd)
}

function Get-FriendlyAppName {
    param(
        [string]$Pkg,
        [string]$LocalApkPath,
        [string]$DumpsysText
    )
    if ($script:AaptPath -and $LocalApkPath -and (Test-Path -LiteralPath $LocalApkPath)) {
        try {
            $badging = & $script:AaptPath dump badging $LocalApkPath 2>$null
            foreach ($line in $badging) {
                if ($line -match "^application-label:'([^']+)'") {
                    return $Matches[1]
                }
            }
        } catch { }
    }
    if ($DumpsysText -and ($DumpsysText -match "nonLocalizedLabel=([^\r\n]+)")) {
        $lbl = $Matches[1].Trim()
        if ($lbl -and $lbl -ne "null") { return $lbl }
    }
    $parts = $Pkg.Split('.')
    $last = $parts[$parts.Length - 1]
    if ($last -match "^(app|android|mobile|client|main)$" -and $parts.Length -ge 2) {
        $last = $parts[$parts.Length - 2]
    }
    $clean = ($last -replace "[_-]", " ")
    if ($clean.Length -gt 0) {
        $clean = $clean.Substring(0,1).ToUpper() + $clean.Substring(1)
    }
    return "$clean (from package)"
}

# ============================================================================
#  STEP 0: Load Zero-Key Online IOC Feed + Connect to ADB Device
# ============================================================================
Write-Banner
Load-OnlineStalkerwareFeed

$script:AdbPath  = Find-Adb
$script:AaptPath = Find-Aapt

if (-not $script:AdbPath) {
    Write-Host "[!] adb.exe was not found in PATH or standard folders." -ForegroundColor Yellow
    $manualPath = Read-Host "Enter full path to adb.exe (or press Enter to exit)"
    if ($manualPath -and (Test-Path -LiteralPath $manualPath.Trim('"'))) {
        $script:AdbPath = $manualPath.Trim('"')
    } else {
        Write-Host "Install Android Platform-Tools and re-run this script." -ForegroundColor Red
        Exit-WithPause -Code 1
    }
}

Write-Host "[*] Using ADB: $($script:AdbPath)" -ForegroundColor DarkGray

function Get-ConnectedDevices {
    $raw = & $script:AdbPath devices 2>&1
    $list = @()
    foreach ($line in $raw) {
        $l = $line.ToString().Trim()
        if ($l -match "^(\S+)\s+(device|unauthorized|offline)$") {
            $list += [PSCustomObject]@{ Serial = $Matches[1]; State = $Matches[2] }
        }
    }
    return @($list)
}

$devices = @(Get-ConnectedDevices)
$readyDevices = @($devices | Where-Object { $_.State -eq "device" })

if ($readyDevices.Count -eq 0) {
    $unauth = @($devices | Where-Object { $_.State -eq "unauthorized" })
    if ($unauth.Count -gt 0) {
        Write-Host "[!] Device detected but UNAUTHORIZED. Unlock your phone and tap 'Allow USB debugging'." -ForegroundColor Yellow
        [void](Read-Host "Press Enter once you have tapped Allow")
        $readyDevices = @(Get-ConnectedDevices | Where-Object { $_.State -eq "device" })
    }
}

if ($readyDevices.Count -eq 0) {
    Write-Host "[*] No ADB device currently connected." -ForegroundColor Yellow
    Write-Host "    - For USB         : Plug in your phone with USB Debugging ON and press Enter." -ForegroundColor Gray
    Write-Host "    - For Wireless ADB: Type IP:PORT (e.g. 192.168.1.15:41235) and press Enter." -ForegroundColor Gray
    Write-Host "    - First-time pair : Type pair IP:PORT" -ForegroundColor Gray
    $connInput = (Read-Host "Connection").Trim()

    if ($connInput -match "^(?:adb\s+)?pair\s+(\S+)$") {
        $pairAddr = $Matches[1]
        $pairCode = (Read-Host "Enter 6-digit Wireless Pairing Code").Trim()
        & $script:AdbPath pair $pairAddr $pairCode
        $connAddr = (Read-Host "Now enter Wireless Debugging IP:PORT (from main Wireless Debugging screen)").Trim()
        if ($connAddr) { & $script:AdbPath connect $connAddr }
    } elseif ($connInput -match "^(?:adb\s+connect\s+)?(\S+:\d+)$") {
        & $script:AdbPath connect $Matches[1]
    }

    Start-Sleep -Seconds 1
    $readyDevices = @(Get-ConnectedDevices | Where-Object { $_.State -eq "device" })
}

if ($readyDevices.Count -eq 0) {
    Write-Host "[ERROR] Still no authorized ADB device found. Check USB / Wireless Debugging and try again." -ForegroundColor Red
    Exit-WithPause -Code 1
} elseif ($readyDevices.Count -eq 1) {
    $script:DeviceSerial = $readyDevices[0].Serial
} else {
    Write-Host "`nMultiple ADB devices found:" -ForegroundColor Yellow
    for ($i = 0; $i -lt $readyDevices.Count; $i++) {
        Write-Host "  [$($i+1)] $(Format-MaskedSerial $readyDevices[$i].Serial)" -ForegroundColor White
    }
    $choice = [int](Read-Host "Select device number")
    if ($choice -ge 1 -and $choice -le $readyDevices.Count) {
        $script:DeviceSerial = $readyDevices[$choice - 1].Serial
    } else {
        Write-Host "Invalid selection." -ForegroundColor Red
        Exit-WithPause -Code 1
    }
}

$devModel     = ((Invoke-AdbShell "getprop ro.product.model") -join "").Trim()
$devBrand     = ((Invoke-AdbShell "getprop ro.product.brand") -join "").Trim()
$androidVer   = ((Invoke-AdbShell "getprop ro.build.version.release") -join "").Trim()
$secPatch     = ((Invoke-AdbShell "getprop ro.build.version.security_patch") -join "").Trim()
$bootState    = ((Invoke-AdbShell "getprop ro.boot.verifiedbootstate") -join "").Trim().ToLower()
$flashLocked  = ((Invoke-AdbShell "getprop ro.boot.flash.locked") -join "").Trim()
$verityMode   = ((Invoke-AdbShell "getprop ro.boot.veritymode") -join "").Trim().ToLower()
$maskedSerial = Format-MaskedSerial $script:DeviceSerial

Write-Log "Connected Device   : $devBrand $devModel ($maskedSerial)" -Color Green
Write-Log "Android Version    : Android $androidVer (Security Patch: $secPatch)" -Color DarkGray
Write-Log "Verified Boot      : state=$bootState | bootloader_locked=$flashLocked | verity=$verityMode" -Color DarkGray
Write-Log ""

$findings = @{}

function Get-OrCreatePkg {
    param([string]$Pkg)
    $Pkg = $Pkg.Trim()
    if (-not $findings.ContainsKey($Pkg)) {
        $findings[$Pkg] = [PSCustomObject]@{
            Package              = $Pkg
            AppName              = ""
            Installer            = "unknown"
            ApkPath              = ""
            IsSideloaded         = $false
            IsOfficialStore      = $false
            IsThirdParty         = $false
            IsSystemApp          = $false
            IsSystemSideloadUpd  = $false
            IsOemPreload         = $false
            IsIconless           = $false
            VtStatus             = "NOT_CHECKED"
            VtSummary            = ""
            VtClearedYellow      = $false
            Services             = New-Object System.Collections.Generic.HashSet[string]
            ActiveHooks          = New-Object System.Collections.Generic.HashSet[string]
            Permissions          = New-Object System.Collections.Generic.HashSet[string]
            RequestedPerms       = New-Object System.Collections.Generic.HashSet[string]
            CriticalReasons      = New-Object System.Collections.Generic.List[string]
            WarningReasons       = New-Object System.Collections.Generic.List[string]
            Sha256               = ""
            CertSubject          = ""
            CertSha256           = ""
            CertSha1             = ""
            CertScheme           = ""
            Pass4Confirmed       = $false
        }
    }
    return $findings[$Pkg]
}

function Add-UniqueReason {
    param($List, [string]$Reason)
    if (-not $List.Contains($Reason)) { $List.Add($Reason) }
}

# ============================================================================
#  PASS 1 OF 4: SIDELOADED & SYSTEM APPS, STALKERWARE PKGS, HOOKS & SERVICES
# ============================================================================
Write-Log "[PASS 1/4] Scanning sideloaded apps, system hooks, permissions & running services..." -Color Cyan

$pkgLines = Invoke-AdbShell "pm list packages -3 -i"
$thirdPartySet = New-Object System.Collections.Generic.HashSet[string]
$officialStoreSet = New-Object System.Collections.Generic.HashSet[string]
$sideloadedList = New-Object System.Collections.Generic.List[string]

foreach ($line in $pkgLines) {
    $p = $null; $inst = "null"
    if ($line -match "^package:(\S+)\s+installer=(\S+)") {
        $p = $Matches[1]; $inst = $Matches[2]
    } elseif ($line -match "^package:(\S+)") {
        $p = $Matches[1]; $inst = "null"
    }
    if (-not $p) { continue }

    [void]$thirdPartySet.Add($p)
    $obj = Get-OrCreatePkg $p
    $obj.IsThirdParty = $true
    $obj.Installer = $inst

    # Immediate zero-key stalkerware package match (even if somehow installed via store)
    if ($script:StalkerwarePkgs.ContainsKey($p.ToLower())) {
        $fam = $script:StalkerwarePkgs[$p.ToLower()]
        Add-UniqueReason $obj.CriticalReasons "KNOWN STALKERWARE / SPYWARE PACKAGE MATCH (Echap IOC Feed): $fam"
    }

    if ($script:TrustedInstallers -contains $inst) {
        $obj.IsOfficialStore = $true
        [void]$officialStoreSet.Add($p)
    } elseif ((Test-IsCoreSystemPkg $p) -and ($inst -eq "null" -or $inst -eq "com.oplus.appdetail" -or $inst -eq "com.android.packageinstaller")) {
        $obj.IsOemPreload = $true
    } else {
        $obj.IsSideloaded = $true
        $sideloadedList.Add($p)
    }
}

$sysLines = Invoke-AdbShell "pm list packages -s -f -i"
$systemSet = New-Object System.Collections.Generic.HashSet[string]
$systemSideloadedUpdates = New-Object System.Collections.Generic.List[string]

foreach ($line in $sysLines) {
    if ($line -match "^package:(.+)=([a-zA-Z0-9_\.]+)\s+installer=(\S+)") {
        $path = $Matches[1]
        $p    = $Matches[2]
        $inst = $Matches[3]
        [void]$systemSet.Add($p)

        if ($script:StalkerwarePkgs.ContainsKey($p.ToLower())) {
            $obj = Get-OrCreatePkg $p
            $obj.IsSystemApp = $true
            $obj.ApkPath = $path
            Add-UniqueReason $obj.CriticalReasons "KNOWN STALKERWARE PACKAGE IN /SYSTEM (Echap IOC Feed): $($script:StalkerwarePkgs[$p.ToLower()])"
        }

        if ($path.StartsWith("/data/app/") -and ($script:TrustedInstallers -notcontains $inst) -and (-not (Test-IsCoreSystemPkg $p))) {
            $obj = Get-OrCreatePkg $p
            $obj.IsSystemApp = $true
            $obj.IsSystemSideloadUpd = $true
            $obj.ApkPath = $path
            $obj.Installer = $inst
            $systemSideloadedUpdates.Add($p)
        }
    }
}

Write-Log "  -> Skipping $($officialStoreSet.Count) Play Store / official store apps." -Color DarkGray
Write-Log "  -> Auditing $($sideloadedList.Count) sideloaded apps & $($systemSet.Count) system packages ($($systemSideloadedUpdates.Count) sideload-updated)." -Color Gray

function Test-ShouldTrackPkg {
    param([string]$Pkg)
    if ($findings.ContainsKey($Pkg) -and $findings[$Pkg].CriticalReasons.Count -gt 0) { return $true }
    if ($officialStoreSet.Contains($Pkg)) { return $false }
    if ($thirdPartySet.Contains($Pkg)) {
        if ($findings.ContainsKey($Pkg) -and $findings[$Pkg].IsOemPreload) { return $false }
        return $true
    }
    if (-not (Test-IsCoreSystemPkg $Pkg)) { return $true }
    return $false
}

# 1B. Accessibility Services (Enabled + Bound)
$accRaw = (Invoke-AdbShell "settings get secure enabled_accessibility_services") -join ""
$accServicesPass1 = @()
if ($accRaw -and $accRaw -ne "null") {
    $accServicesPass1 = @($accRaw.Split(':') | Where-Object { $_.Trim() -ne "" })
    foreach ($svc in $accServicesPass1) {
        if ($svc -match "^([^/]+)/(.+)$") {
            $p = $Matches[1]
            if (Test-ShouldTrackPkg $p) {
                $obj = Get-OrCreatePkg $p
                if ($systemSet.Contains($p) -and (-not $thirdPartySet.Contains($p))) { $obj.IsSystemApp = $true }
                [void]$obj.Services.Add("Accessibility: $svc")
                [void]$obj.ActiveHooks.Add("ACCESSIBILITY_SERVICE")
            }
        }
    }
}

$accDump = Invoke-AdbShell "dumpsys accessibility"
foreach ($line in $accDump) {
    if ($line -match "Service\[label=.*?, id=([^/\]]+/[^\]]+)\]") {
        $svc = $Matches[1]
        if ($svc -match "^([^/]+)/") {
            $p = $Matches[1]
            if (Test-ShouldTrackPkg $p) {
                $obj = Get-OrCreatePkg $p
                if ($systemSet.Contains($p) -and (-not $thirdPartySet.Contains($p))) { $obj.IsSystemApp = $true }
                [void]$obj.Services.Add("BoundAccessibility: $svc")
                [void]$obj.ActiveHooks.Add("ACCESSIBILITY_SERVICE")
            }
        }
    }
}

# 1C. Device Admins & Device/Profile Owners
$dpDump = Invoke-AdbShell "dumpsys device_policy"
foreach ($line in $dpDump) {
    if ($line -match "ComponentInfo\{([^/]+)/([^}]+)\}") {
        $p = $Matches[1]
        $cls = $Matches[2]
        if (Test-ShouldTrackPkg $p) {
            $obj = Get-OrCreatePkg $p
            if ($systemSet.Contains($p) -and (-not $thirdPartySet.Contains($p))) { $obj.IsSystemApp = $true }
            [void]$obj.Services.Add("DeviceAdmin: $p/$cls")
            [void]$obj.ActiveHooks.Add("DEVICE_ADMIN")
        }
    }
}

# 1D. Notification Listeners
$notifRaw = (Invoke-AdbShell "settings get secure enabled_notification_listeners") -join ""
if ($notifRaw -and $notifRaw -ne "null") {
    foreach ($svc in ($notifRaw.Split(':') | Where-Object { $_.Trim() -ne "" })) {
        if ($svc -match "^([^/]+)/(.+)$") {
            $p = $Matches[1]
            if (Test-ShouldTrackPkg $p) {
                $obj = Get-OrCreatePkg $p
                if ($systemSet.Contains($p) -and (-not $thirdPartySet.Contains($p))) { $obj.IsSystemApp = $true }
                [void]$obj.Services.Add("NotificationListener: $svc")
                [void]$obj.ActiveHooks.Add("NOTIFICATION_LISTENER")
            }
        }
    }
}

# 1E. High-Risk AppOps
$appOpsToCheck = @(
    @{ Op = "SYSTEM_ALERT_WINDOW";      Tag = "OVERLAY_DRAW_OVER_APPS" },
    @{ Op = "REQUEST_INSTALL_PACKAGES"; Tag = "INSTALL_UNKNOWN_APPS" },
    @{ Op = "READ_SMS";                 Tag = "READ_SMS" },
    @{ Op = "RECEIVE_SMS";              Tag = "RECEIVE_SMS" },
    @{ Op = "SEND_SMS";                 Tag = "SEND_SMS" },
    @{ Op = "CALL_PHONE";               Tag = "CALL_PHONE_USSD" },
    @{ Op = "PROJECT_MEDIA";            Tag = "SCREEN_CAPTURE" },
    @{ Op = "ACTIVATE_VPN";             Tag = "ACTIVATE_VPN" }
)

foreach ($item in $appOpsToCheck) {
    $opOut = Invoke-AdbShell "cmd appops query-op $($item.Op) allow"
    foreach ($line in $opOut) {
        $p = $line.Trim()
        if ($p -match "^[a-zA-Z0-9_\.]+$" -and (Test-ShouldTrackPkg $p)) {
            $obj = Get-OrCreatePkg $p
            if ($systemSet.Contains($p) -and (-not $thirdPartySet.Contains($p))) { $obj.IsSystemApp = $true }
            [void]$obj.Permissions.Add($item.Tag)
        }
    }
}

# 1F. Default SMS App check (only if sideloaded)
$defSms = ((Invoke-AdbShell "settings get secure sms_default_application") -join "").Trim()
if ($defSms -and (Test-ShouldTrackPkg $defSms)) {
    $obj = Get-OrCreatePkg $defSms
    [void]$obj.ActiveHooks.Add("DEFAULT_SMS_APP")
}

# 1G. Hidden / Iconless Sideloaded Apps check
$launcherDump = Invoke-AdbShell "cmd package query-activities -a android.intent.action.MAIN -c android.intent.category.LAUNCHER"
$hasLauncherSet = New-Object System.Collections.Generic.HashSet[string]
foreach ($line in $launcherDump) {
    if ($line -match "packageName=([a-zA-Z0-9_\.]+)") {
        [void]$hasLauncherSet.Add($Matches[1])
    }
}
foreach ($p in $sideloadedList) {
    if ($hasLauncherSet.Count -gt 0 -and (-not $hasLauncherSet.Contains($p))) {
        $findings[$p].IsIconless = $true
    }
}

# 1H. Running Services
$svcDumpPass1 = Invoke-AdbShell "dumpsys activity services"
foreach ($line in $svcDumpPass1) {
    if ($line -match "ServiceRecord\{[^\s]+\s+u\d+\s+([^/]+)/([^\}\s]+)\}") {
        $p = $Matches[1]
        $cls = $Matches[2]
        if ((Test-ShouldTrackPkg $p) -and $findings.ContainsKey($p)) {
            [void]$findings[$p].Services.Add("RunningService: $p/$cls")
        }
    }
}

Write-Log "  -> Pass 1 complete." -Color DarkGreen

# ============================================================================
#  PASS 2 OF 4: SYSTEM INTEGRITY, ROOT, VPN BLACKHOLE & PLAY PROTECT AUDIT
# ============================================================================
Write-Log "[PASS 2/4] Checking Verified Boot/Root, Play Protect VPN blackhole (10.99.0.1) & proxies..." -Color Cyan

$globalAlerts = New-Object System.Collections.Generic.List[string]
$globalNotes  = New-Object System.Collections.Generic.List[string]

$systemWritableRisk = $false
if ($bootState -eq "orange" -or $flashLocked -eq "0") {
    $systemWritableRisk = $true
    $globalNotes.Add("BOOTLOADER UNLOCKED (verifiedbootstate=$bootState, flash.locked=$flashLocked): /system partition is not locked by Verified Boot.")
} elseif ($bootState -eq "green" -and $flashLocked -eq "1") {
    $globalNotes.Add("Verified Boot is GREEN (Locked Bootloader): /system is read-only & cryptographically verified - sideloaded APKs cannot install as system apps.")
}

$suCheck = ((Invoke-AdbShell "which su 2>/dev/null; ls /system/bin/su /system/xbin/su /sbin/su /data/adb/magisk 2>/dev/null") -join " ").Trim()
if ($suCheck) {
    $systemWritableRisk = $true
    $globalNotes.Add("ROOT / MAGISK DETECTED ($suCheck): Verify only trusted apps hold root access.")
}

$ipAddr   = (Invoke-AdbShell "ip addr") -join "`n"
$ipRoute  = (Invoke-AdbShell "ip route show table all") -join "`n"
$connDump = Invoke-AdbShell "dumpsys connectivity"
$connText = $connDump -join "`n"

foreach ($bip in $script:BlackholeIPs) {
    if ($ipAddr.Contains($bip) -or $ipRoute.Contains($bip) -or $connText.Contains($bip)) {
        $globalAlerts.Add("CRITICAL: Detected hardcoded Play Protect blackhole VPN IP ($bip) active on device!")
    }
}

$activeVpnPkg = $null
foreach ($line in $connDump) {
    if ($line -match "Vpn.*package=([a-zA-Z0-9_\.]+)" -or $line -match "mPackage=([a-zA-Z0-9_\.]+)") {
        $cand = $Matches[1]
        if ($cand -ne "null" -and $cand -ne "[Legacy VPN]") {
            $activeVpnPkg = $cand
        }
    }
}

if ($activeVpnPkg) {
    $isBlackholeLive = $false
    foreach ($bip in $script:BlackholeIPs) {
        if ($ipAddr.Contains($bip) -or $ipRoute.Contains($bip) -or $connText.Contains($bip)) {
            $isBlackholeLive = $true
        }
    }
    if ($isBlackholeLive -or (Test-ShouldTrackPkg $activeVpnPkg)) {
        $vpnObj = Get-OrCreatePkg $activeVpnPkg
        if ($systemSet.Contains($activeVpnPkg) -and (-not $thirdPartySet.Contains($activeVpnPkg))) { $vpnObj.IsSystemApp = $true }
        [void]$vpnObj.ActiveHooks.Add("ACTIVE_VPN")
        [void]$vpnObj.Services.Add("ActiveVPN: $activeVpnPkg")

        if ($isBlackholeLive) {
            Add-UniqueReason $vpnObj.CriticalReasons "Active VPN blackhole (10.99.0.1) cutting off Google Play Protect!"
        }
        if (($connText -match "com\.google\.android\.gms" -or $connText -match "com\.android\.vending") -and ($vpnObj.IsSideloaded -or $vpnObj.IsSystemSideloadUpd)) {
            Add-UniqueReason $vpnObj.CriticalReasons "Sideloaded VPN app routes Google Play / GMS traffic (possible Play Protect blackhole)"
        }
    }
}

$ppConsent = ((Invoke-AdbShell "settings get global package_verifier_user_consent") -join "").Trim()
if ($ppConsent -eq "-1" -or $ppConsent -eq "0") {
    $globalNotes.Add("Google Play Protect appears DISABLED (package_verifier_user_consent=$ppConsent).")
}

$httpProxy = ((Invoke-AdbShell "settings get global http_proxy") -join "").Trim()
if ($httpProxy -and $httpProxy -ne "null" -and $httpProxy -ne ":0") {
    $globalAlerts.Add("SUSPICIOUS: Global HTTP proxy is configured ($httpProxy) - traffic could be intercepted.")
}

Write-Log "  -> Pass 2 complete." -Color DarkGreen

# ============================================================================
#  PASS 3 OF 4: DEEP STATIC APK FORENSICS (SIDELOADED + FLAGGED APPS)
# ============================================================================
Write-Log "[PASS 3/4] Running deep static APK forensics (SHA-256, v1/v2/v3 Certs, AXML, Entropy)..." -Color Cyan

New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null

$inspectTargets = New-Object System.Collections.Generic.HashSet[string]
foreach ($p in $sideloadedList) { [void]$inspectTargets.Add($p) }
foreach ($p in $systemSideloadedUpdates) { [void]$inspectTargets.Add($p) }

foreach ($kv in $findings.GetEnumerator()) {
    $o = $kv.Value
    if ($o.CriticalReasons.Count -gt 0) {
        [void]$inspectTargets.Add($o.Package)
        continue
    }
    if ($o.IsOfficialStore -or $o.IsOemPreload) { continue }
    $hasCriticalHook = (
        $o.ActiveHooks.Contains("ACCESSIBILITY_SERVICE") -or
        $o.ActiveHooks.Contains("DEVICE_ADMIN") -or
        $o.ActiveHooks.Contains("ACTIVE_VPN") -or
        $o.Permissions.Contains("READ_SMS") -or
        $o.Permissions.Contains("RECEIVE_SMS")
    )
    if ($hasCriticalHook) {
        [void]$inspectTargets.Add($o.Package)
    }
}

$totalTargets = $inspectTargets.Count
$idxCount = 0

foreach ($pkg in ($inspectTargets | Sort-Object)) {
    $idxCount++
    $obj = $findings[$pkg]
    Write-Host ("  [{0}/{1}] Inspecting {2}..." -f $idxCount, $totalTargets, $pkg) -ForegroundColor DarkGray

    $pkgDumpLines = Invoke-AdbShell "dumpsys package $pkg"
    $pkgDumpText  = $pkgDumpLines -join "`n"

    $permPatterns = @(
        @{ Rx = "android\.permission\.READ_SMS:\s*granted=true";                 Tag = "READ_SMS" },
        @{ Rx = "android\.permission\.RECEIVE_SMS:\s*granted=true";              Tag = "RECEIVE_SMS" },
        @{ Rx = "android\.permission\.SEND_SMS:\s*granted=true";                 Tag = "SEND_SMS" },
        @{ Rx = "android\.permission\.CALL_PHONE:\s*granted=true";               Tag = "CALL_PHONE_USSD" },
        @{ Rx = "android\.permission\.REQUEST_INSTALL_PACKAGES:\s*granted=true"; Tag = "INSTALL_UNKNOWN_APPS" }
    )
    foreach ($pp in $permPatterns) {
        if ($pkgDumpText -match $pp.Rx) { [void]$obj.Permissions.Add($pp.Tag) }
    }

    $reqPatterns = @(
        @{ Rx = "android\.permission\.READ_SMS\b";                 Tag = "REQ_SMS" },
        @{ Rx = "android\.permission\.RECEIVE_SMS\b";              Tag = "REQ_SMS" },
        @{ Rx = "android\.permission\.SEND_SMS\b";                 Tag = "REQ_SEND_SMS" },
        @{ Rx = "android\.permission\.CALL_PHONE\b";               Tag = "REQ_CALL_PHONE" },
        @{ Rx = "android\.permission\.SYSTEM_ALERT_WINDOW\b";      Tag = "REQ_OVERLAY" },
        @{ Rx = "android\.permission\.REQUEST_INSTALL_PACKAGES\b"; Tag = "REQ_INSTALL_APK" },
        @{ Rx = "android\.permission\.BIND_ACCESSIBILITY_SERVICE"; Tag = "REQ_ACCESSIBILITY" },
        @{ Rx = "android\.permission\.BIND_DEVICE_ADMIN";          Tag = "REQ_DEVICE_ADMIN" },
        @{ Rx = "android\.permission\.BIND_VPN_SERVICE";           Tag = "REQ_VPN" }
    )
    foreach ($rp in $reqPatterns) {
        if ($pkgDumpText -match $rp.Rx) { [void]$obj.RequestedPerms.Add($rp.Tag) }
    }

    $pmPaths = Invoke-AdbShell "pm path $pkg"
    $remoteApk = $null
    foreach ($pl in $pmPaths) {
        if ($pl -match "^package:(.+base\.apk)$") { $remoteApk = $Matches[1].Trim(); break }
    }
    if (-not $remoteApk -and $pmPaths.Count -gt 0 -and ($pmPaths[0] -match "^package:(.+)$")) {
        $remoteApk = $Matches[1].Trim()
    }
    if ($remoteApk) { $obj.ApkPath = $remoteApk }

    $localApk = $null
    if ($remoteApk) {
        $sizeStr = ((Invoke-AdbShell "stat -c %s `"$remoteApk`"") -join "").Trim()
        $apkBytes = 0L
        [void][long]::TryParse($sizeStr, [ref]$apkBytes)

        $mustPull = ($apkBytes -le 157286400) -or ($obj.ActiveHooks.Count -gt 0) -or ($obj.Permissions.Count -gt 0) -or ($obj.RequestedPerms.Contains("REQ_SMS"))
        if ($mustPull) {
            $safeName = ($pkg -replace "[^a-zA-Z0-9_\.-]", "_") + ".apk"
            $localApk = Join-Path $script:TempDir $safeName
            [void](Invoke-Adb -AdbArgs @("pull", $remoteApk, $localApk))
        } else {
            $onDevHash = ((Invoke-AdbShell "sha256sum `"$remoteApk`"") -join "").Trim()
            if ($onDevHash -match "^([0-9a-fA-F]{64})") { $obj.Sha256 = $Matches[1].ToLower() }
        }
    }

    $obj.AppName = Get-FriendlyAppName -Pkg $pkg -LocalApkPath $localApk -DumpsysText $pkgDumpText

    if ($localApk -and (Test-Path -LiteralPath $localApk)) {
        $fRes = Invoke-ApkForensics -ApkPath $localApk -AospTestKeySha256 $script:AospTestKeySha256
        $obj.Sha256      = $fRes.Sha256
        $obj.CertSubject = $fRes.CertSubject
        $obj.CertSha256  = $fRes.CertSha256
        $obj.CertSha1    = $fRes.CertSha1
        $obj.CertScheme  = $fRes.CertScheme

        # Check live Echap Stalkerware signing certificate (SHA-1) match
        if ($obj.CertSha1 -and $script:StalkerwareCerts.ContainsKey($obj.CertSha1.ToLower())) {
            $famCert = $script:StalkerwareCerts[$obj.CertSha1.ToLower()]
            Add-UniqueReason $obj.CriticalReasons "KNOWN STALKERWARE SIGNING CERTIFICATE MATCH (Echap IOC Feed): $famCert (SHA-1: $($obj.CertSha1))"
        }

        if ($obj.Sha256 -and $script:KnownTrojanHashes.ContainsKey($obj.Sha256)) {
            Add-UniqueReason $obj.CriticalReasons ("EXACT KNOWN TROJAN HASH MATCH: " + $script:KnownTrojanHashes[$obj.Sha256])
        }

        if ($fRes.HasBlackholePattern) {
            Add-UniqueReason $obj.CriticalReasons ("Play Protect VPN blackhole signature inside DEX: " + $fRes.BlackholeMatch)
        }

        if ($fRes.ManifestCorrupted) {
            Add-UniqueReason $obj.CriticalReasons ("Manifest/AXML anti-analysis tampering detected: " + $fRes.ManifestNote)
        }

        if ($fRes.SuspiciousDropperAssets.Count -gt 0) {
            $dropSummary = ($fRes.SuspiciousDropperAssets | Select-Object -First 3) -join "; "
            Add-UniqueReason $obj.CriticalReasons ("Known dropper-style encrypted payload asset detected: " + $dropSummary)
        }

        if ($fRes.UsesAospTestKey) {
            $hasTrojanTrait = ($obj.ActiveHooks.Contains("ACCESSIBILITY_SERVICE") -or
                               $obj.ActiveHooks.Contains("DEVICE_ADMIN") -or
                               $obj.Permissions.Contains("READ_SMS") -or
                               $obj.Permissions.Contains("RECEIVE_SMS") -or
                               $obj.RequestedPerms.Contains("REQ_SMS") -or
                               $obj.RequestedPerms.Contains("REQ_VPN") -or
                               $fRes.HighEntropyAssets.Count -gt 0 -or
                               $obj.IsIconless)
            if ($hasTrojanTrait) {
                if ($obj.IsSystemApp -and (-not $obj.IsSystemSideloadUpd)) {
                    Add-UniqueReason $obj.WarningReasons "System app signed with public AOSP Test Key (android@android.com)"
                } else {
                    Add-UniqueReason $obj.CriticalReasons "Signed with public AOSP Test Key (android@android.com) + suspicious privileges/payload"
                }
            } else {
                Add-UniqueReason $obj.WarningReasons "Signed with public AOSP Test Key (android@android.com) - common in trojans & unsigned mods"
            }
        } elseif ($fRes.UsesDebugCert) {
            if ($obj.ActiveHooks.Contains("ACCESSIBILITY_SERVICE") -or $obj.ActiveHooks.Contains("DEVICE_ADMIN") -or $obj.Permissions.Contains("READ_SMS")) {
                Add-UniqueReason $obj.CriticalReasons "Debug-signed APK holding high-risk banking/trojan permissions"
            } else {
                Add-UniqueReason $obj.WarningReasons "Signed with Android Debug certificate (normal if you compiled this APK yourself)"
            }
        }

        if ($fRes.HighEntropyAssets.Count -gt 0) {
            $assetSummary = ($fRes.HighEntropyAssets | Select-Object -First 3) -join "; "
            $hasRealTrojanContext = (
                $obj.ActiveHooks.Contains("ACCESSIBILITY_SERVICE") -or
                $obj.ActiveHooks.Contains("DEVICE_ADMIN") -or
                $obj.Permissions.Contains("READ_SMS") -or
                $obj.Permissions.Contains("RECEIVE_SMS") -or
                $obj.Permissions.Contains("SCREEN_CAPTURE") -or
                $obj.RequestedPerms.Contains("REQ_SMS") -or
                $obj.RequestedPerms.Contains("REQ_ACCESSIBILITY") -or
                $fRes.UsesAospTestKey -or
                $fRes.ManifestCorrupted
            )
            if ($hasRealTrojanContext) {
                Add-UniqueReason $obj.CriticalReasons "Hidden high-entropy encrypted payload in APK assets ($assetSummary) + banking/trojan capabilities"
            } else {
                Add-UniqueReason $obj.WarningReasons "Opaque high-entropy asset found ($assetSummary) - verify app is trusted"
            }
        }

        Remove-Item -LiteralPath $localApk -Force -ErrorAction SilentlyContinue
    }

    # Behavioral & System-App Anomaly Scoring
    $hasAcc     = $obj.ActiveHooks.Contains("ACCESSIBILITY_SERVICE")
    $hasAdmin   = $obj.ActiveHooks.Contains("DEVICE_ADMIN")
    $hasNotif   = $obj.ActiveHooks.Contains("NOTIFICATION_LISTENER")
    $hasSms     = $obj.Permissions.Contains("READ_SMS") -or $obj.Permissions.Contains("RECEIVE_SMS") -or $obj.Permissions.Contains("SEND_SMS")
    $hasCall    = $obj.Permissions.Contains("CALL_PHONE_USSD")
    $hasOverlay = $obj.Permissions.Contains("OVERLAY_DRAW_OVER_APPS")
    $hasInstall = $obj.Permissions.Contains("INSTALL_UNKNOWN_APPS")
    $hasScreen  = $obj.Permissions.Contains("SCREEN_CAPTURE")

    if ($obj.IsSystemSideloadUpd) {
        Add-UniqueReason $obj.WarningReasons "SYSTEM app was updated via sideloaded APK ($($obj.ApkPath), installer=$($obj.Installer))"
    }

    if ($obj.IsSideloaded -or $obj.IsSystemSideloadUpd) {
        $originTag = if ($obj.IsSystemSideloadUpd) { "SIDELOAD-UPDATED SYSTEM app" } else { "SIDELOADED app" }
        if ($hasAcc) {
            Add-UniqueReason $obj.CriticalReasons "$originTag has ACTIVE Accessibility Service (can log UPI/lockscreen PINs, read screens & auto-tap)"
        }
        if ($hasAdmin) {
            Add-UniqueReason $obj.CriticalReasons "$originTag holds ACTIVE Device Admin / Owner control (blocks uninstallation)"
        }
        if ($hasSms -and ($hasCall -or $hasOverlay -or $hasInstall -or $hasNotif -or $obj.IsIconless)) {
            Add-UniqueReason $obj.CriticalReasons "$originTag has SMS OTP access combined with Call/Overlay/Dropper/Stealth capabilities"
        } elseif ($hasSms) {
            Add-UniqueReason $obj.CriticalReasons "$originTag has granted SMS access (can silently intercept bank/UPI OTPs)"
        }
        if ($hasNotif -and ($hasOverlay -or $hasInstall -or $hasCall -or $obj.IsIconless)) {
            Add-UniqueReason $obj.CriticalReasons "$originTag has Notification Listener (OTP theft) + Overlay/Dropper/Stealth capabilities"
        } elseif ($hasNotif) {
            Add-UniqueReason $obj.WarningReasons "$originTag has Notification Listener access (can read incoming OTP notifications)"
        }
        if ($hasScreen) {
            Add-UniqueReason $obj.CriticalReasons "$originTag has Screen Capture (PROJECT_MEDIA) permission"
        }
        if ($hasOverlay -and $hasInstall) {
            Add-UniqueReason $obj.CriticalReasons "$originTag can both Draw Over Other Apps (invisible overlay) AND Install Unknown Apps (dropper)"
        } elseif ($hasOverlay) {
            Add-UniqueReason $obj.WarningReasons "$originTag has Draw Over Other Apps (SYSTEM_ALERT_WINDOW) permission"
        } elseif ($hasInstall) {
            Add-UniqueReason $obj.WarningReasons "$originTag has Install Unknown Apps permission (normal for patchers/updaters/messengers)"
        }

        $reqSms = $obj.RequestedPerms.Contains("REQ_SMS")
        $reqBankComboCount = 0
        foreach ($tag in @("REQ_CALL_PHONE", "REQ_OVERLAY", "REQ_INSTALL_APK", "REQ_ACCESSIBILITY", "REQ_DEVICE_ADMIN", "REQ_VPN")) {
            if ($obj.RequestedPerms.Contains($tag)) { $reqBankComboCount++ }
        }
        if ($reqSms -and $reqBankComboCount -ge 2) {
            Add-UniqueReason $obj.CriticalReasons "DORMANT TROJAN PROFILE: $originTag requests SMS interception + multiple banking-trojan permissions ($($obj.RequestedPerms -join ', '))"
        }

        if ($obj.IsIconless -and ($hasOverlay -or $hasCall -or $hasInstall -or $obj.Services.Count -gt 0)) {
            Add-UniqueReason $obj.WarningReasons "Sideloaded app has NO home-screen launcher icon while holding permissions or running services"
        }
    } elseif ($obj.IsSystemApp) {
        if ($hasAcc -and (-not (Test-IsCoreSystemPkg $pkg))) {
            if ($systemWritableRisk) {
                Add-UniqueReason $obj.CriticalReasons "NON-CORE SYSTEM APP holds ACTIVE Accessibility Service on unlocked/rooted device ($($obj.ApkPath))"
            } else {
                Add-UniqueReason $obj.WarningReasons "Non-core system app holds ACTIVE Accessibility Service ($($obj.ApkPath)) - verify it is legitimate"
            }
        }
        if ($hasAdmin -and (-not (Test-IsCoreSystemPkg $pkg))) {
            Add-UniqueReason $obj.WarningReasons "Non-core system app holds ACTIVE Device Admin ($($obj.ApkPath))"
        }
        if ($hasSms -and $hasOverlay -and (-not (Test-IsCoreSystemPkg $pkg))) {
            Add-UniqueReason $obj.WarningReasons "Non-core system app holds SMS + Overlay permissions ($($obj.ApkPath))"
        }
    }
}

Remove-Item -LiteralPath $script:TempDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Log "  -> Pass 3 complete." -Color DarkGreen

# ============================================================================
#  PASS 4 OF 4: INDEPENDENT RE-VERIFICATION & PERSISTENCE CROSS-CHECK
# ============================================================================
Write-Log "[PASS 4/4] Re-verifying live hooks, VPN routes & persistence (cross-checking Passes 1-3)..." -Color Cyan
Start-Sleep -Seconds 3

$accRaw2  = (Invoke-AdbShell "settings get secure enabled_accessibility_services") -join ""
$conn2    = (Invoke-AdbShell "dumpsys connectivity") -join "`n"
$svcDump2 = Invoke-AdbShell "dumpsys activity services"

if ($accRaw2 -and $accRaw2 -ne "null") {
    foreach ($svc in ($accRaw2.Split(':') | Where-Object { $_.Trim() -ne "" })) {
        if ($svc -match "^([^/]+)/(.+)$") {
            $p = $Matches[1]
            if (Test-ShouldTrackPkg $p) {
                $obj = Get-OrCreatePkg $p
                if (-not ($accServicesPass1 -contains $svc)) {
                    [void]$obj.Services.Add("TransientAccessibility: $svc")
                    Add-UniqueReason $obj.CriticalReasons "Accessibility service toggled/appeared mid-scan ($svc) - strong evasion indicator!"
                }
                $obj.Pass4Confirmed = $true
            }
        }
    }
}

foreach ($bip in $script:BlackholeIPs) {
    if ($conn2.Contains($bip) -and ($globalAlerts | Where-Object { $_ -like "*$bip*" }).Count -eq 0) {
        $globalAlerts.Add("CRITICAL (Pass 4): Hardcoded Play Protect blackhole IP ($bip) appeared during re-verification!")
    }
}

foreach ($line in $svcDump2) {
    if ($line -match "ServiceRecord\{[^\s]+\s+u\d+\s+([^/]+)/([^\}\s]+)\}") {
        $p = $Matches[1]
        $cls = $Matches[2]
        if ($findings.ContainsKey($p)) {
            [void]$findings[$p].Services.Add("RunningService: $p/$cls")
            $findings[$p].Pass4Confirmed = $true
        }
    }
}

Write-Log "  -> Pass 4 complete. All 4 local verification passes finished." -Color DarkGreen

# ============================================================================
#  ONLINE VIRUSTOTAL AUTO-CHECK (AUTO-CLEARS CLEAN YELLOW APPS & PROMOTES TROJANS)
# ============================================================================
$preTrojans  = @($findings.Values | Where-Object { $_.CriticalReasons.Count -gt 0 } | Sort-Object Package)
$preWarnings = @($findings.Values | Where-Object { $_.CriticalReasons.Count -eq 0 -and $_.WarningReasons.Count -gt 0 } | Sort-Object Package)
$vtCandidates = @($preTrojans + $preWarnings | Where-Object { $_.Sha256 })

$vtClearedList = New-Object System.Collections.Generic.List[object]

if ($script:IsOnline -and $vtCandidates.Count -gt 0) {
    $vtKey = if ($env:VT_API_KEY) { $env:VT_API_KEY.Trim() } else { "" }

    if (-not $vtKey) {
        Write-Host ""
        Write-Host "======================================================================" -ForegroundColor Cyan
        Write-Host "  ONLINE VIRUSTOTAL AUTO-VERIFICATION ($($vtCandidates.Count) app(s) ready to check)" -ForegroundColor Cyan
        Write-Host "  * Clean apps (0 detections) will be AUTOMATICALLY REMOVED from Yellow." -ForegroundColor DarkCyan
        Write-Host "  * Malicious apps (2+ detections) will be PROMOTED to RED TROJAN." -ForegroundColor DarkCyan
        Write-Host "  * Only SHA-256 hashes are sent (never your APKs or personal data)." -ForegroundColor DarkGray
        Write-Host "======================================================================" -ForegroundColor Cyan
        $vtKey = (Read-Host "Paste free VirusTotal API key (or press Enter to skip online VT check)").Trim()
    }

    if ($vtKey) {
        Write-Log ""
        Write-Log "[ONLINE VT] Checking $($vtCandidates.Count) flagged app hash(es) on VirusTotal..." -Color Cyan
        $vtIdx = 0
        foreach ($cand in $vtCandidates) {
            $vtIdx++
            if ($vtIdx -gt 1) {
                # Respect VirusTotal free Public API rate limit (4 requests / minute)
                Write-Host "  [Rate limit pause: 16s for VirusTotal free API...]" -ForegroundColor DarkGray
                Start-Sleep -Seconds 16
            }
            $dispName = if ($cand.AppName) { $cand.AppName } else { $cand.Package }
            Write-Host ("  [{0}/{1}] Querying VT for {2} ({3})..." -f $vtIdx, $vtCandidates.Count, $dispName, $cand.Package) -ForegroundColor Gray

            $vtRes = Query-VirusTotalHash -Sha256 $cand.Sha256 -ApiKey $vtKey
            $cand.VtStatus  = $vtRes.Status
            $cand.VtSummary = $vtRes.Summary

            if ($vtRes.Status -eq "AUTH_ERROR") {
                Write-Log "  [!] VirusTotal API key rejected (HTTP 401). Skipping remaining VT checks." -Color Red
                break
            } elseif ($vtRes.Status -eq "RATE_LIMIT") {
                Write-Log "  [!] VirusTotal rate limit reached (HTTP 429). Skipping remaining VT checks." -Color Yellow
                break
            } elseif ($vtRes.Status -eq "MALICIOUS") {
                Add-UniqueReason $cand.CriticalReasons ("VIRUSTOTAL CONFIRMED MALWARE: " + $vtRes.Summary)
                Write-Log "    -> [RED] $($cand.Package): $($vtRes.Summary)" -Color Red
            } elseif ($vtRes.Status -eq "CLEAN") {
                if ($cand.CriticalReasons.Count -eq 0) {
                    $cand.VtClearedYellow = $true
                    $vtClearedList.Add($cand)
                    Write-Log "    -> [CLEARED] $($cand.Package): $($vtRes.Summary) (Removed from Yellow list)" -Color Green
                } else {
                    Write-Log "    -> [INFO] $($cand.Package): $($vtRes.Summary) (Still RED due to critical local behavior/tampering)" -Color Yellow
                }
            } else {
                Write-Log "    -> [YELLOW] $($cand.Package): $($vtRes.Summary)" -Color Yellow
            }
        }
    }
}

Write-Log ""

# ============================================================================
#  FINAL VERDICT OUTPUT (RED FOR TROJAN / GREEN FOR SAFE)
# ============================================================================
$trojans  = @($findings.Values | Where-Object { $_.CriticalReasons.Count -gt 0 } | Sort-Object Package)
$warnings = @($findings.Values | Where-Object { $_.CriticalReasons.Count -eq 0 -and $_.WarningReasons.Count -gt 0 -and (-not $_.VtClearedYellow) } | Sort-Object Package)

if ($trojans.Count -gt 0 -or $globalAlerts.Count -gt 0) {
    Write-Host "======================================================================" -ForegroundColor Red
    Write-Host "                          !!! TROJAN FOUND !!!                        " -ForegroundColor White -BackgroundColor DarkRed
    Write-Host "======================================================================" -ForegroundColor Red
    $script:ReportLines.Add("!!! TROJAN FOUND !!!")
    Write-Log ""

    foreach ($ga in $globalAlerts) {
        Write-Log "  [DEVICE ALERT] $ga" -Color Red
    }
    if ($globalAlerts.Count -gt 0) { Write-Log "" }

    foreach ($t in $trojans) {
        $svcList = if ($t.Services.Count -gt 0) { ($t.Services | Sort-Object) -join ", " } else { "No active service running right now (static/permission trigger)" }
        $appDisp = if ($t.AppName) { $t.AppName } else { $t.Package }
        $typeTag = if ($t.IsSystemApp) { "SYSTEM APP" } else { "SIDELOADED" }

        Write-Log "  [TROJAN FOUND] ($typeTag)" -Color Red
        Write-Log "    App Name     : $appDisp" -Color Red
        Write-Log "    Package Name : $($t.Package)" -Color Red
        Write-Log "    Service Name : $svcList" -Color Red
        Write-Log "    Installer    : $($t.Installer)" -Color DarkRed
        if ($t.VtSummary) {
            Write-Log "    VT Result    : $($t.VtSummary)" -Color Yellow
        }
        if ($t.Sha256) {
            Write-Log "    APK SHA-256  : $($t.Sha256)" -Color Yellow
            Write-Log "    VirusTotal   : https://www.virustotal.com/gui/file/$($t.Sha256)" -Color DarkYellow
        }
        if ($t.CertSubject) {
            Write-Log "    Cert Signer  : $($t.CertSubject) [$($t.CertScheme)]" -Color DarkRed
        }
        Write-Log "    Why Flagged  :" -Color Red
        foreach ($r in $t.CriticalReasons) {
            Write-Log "      - $r" -Color Red
        }
        foreach ($w in $t.WarningReasons) {
            Write-Log "      - (Additional) $w" -Color Yellow
        }
        Write-Log "  --------------------------------------------------------------------" -Color DarkRed
    }
} else {
    Write-Host "======================================================================" -ForegroundColor Green
    Write-Host "                  NO TROJAN FOUND - YOU ARE ALL SAFE                  " -ForegroundColor Black -BackgroundColor Green
    Write-Host "======================================================================" -ForegroundColor Green
    $script:ReportLines.Add("NO TROJAN FOUND - YOU ARE ALL SAFE")
    Write-Log ""
    Write-Log "  All 4 verification passes completed cleanly:" -Color Green
    Write-Log "   - 0 known trojan hashes, 0 stalkerware IOCs, 0 Play Protect blackholes (10.99.0.1)" -Color Green
    Write-Log "   - 0 sideloaded or rogue system Accessibility / Device Admin / SMS hijackers" -Color Green
    Write-Log "   - 0 AXML manifest-tampered droppers or encrypted trojan payloads" -Color Green
    if ($vtClearedList.Count -gt 0) {
        Write-Log "   - $($vtClearedList.Count) sideloaded app(s) auto-verified CLEAN on VirusTotal & removed from warnings" -Color DarkGreen
    }
}

# Log VT-cleared apps silently to report file for record keeping
if ($vtClearedList.Count -gt 0) {
    $script:ReportLines.Add("")
    $script:ReportLines.Add("=== AUTO-CLEARED BY VIRUSTOTAL (0 DETECTIONS) ===")
    foreach ($c in $vtClearedList) {
        $script:ReportLines.Add("  [CLEAN] $($c.AppName) ($($c.Package)) - $($c.VtSummary)")
    }
}

# ============================================================================
#  ON-DEMAND YELLOW APPS VIEWER (ASK USER [Y/N] BEFORE DISPLAYING)
# ============================================================================
if ($warnings.Count -gt 0) {
    # Always append full yellow list to saved text report
    $script:ReportLines.Add("")
    $script:ReportLines.Add("=== YELLOW APPS (NOT TROJANS - ELEVATED PERMISSIONS) ===")
    foreach ($w in $warnings) {
        $appDisp = if ($w.AppName) { $w.AppName } else { $w.Package }
        $script:ReportLines.Add("  * $appDisp ($($w.Package)) | Installer: $($w.Installer)")
        if ($w.VtSummary) { $script:ReportLines.Add("    VT Result : $($w.VtSummary)") }
        if ($w.Sha256)    { $script:ReportLines.Add("    VT Link   : https://www.virustotal.com/gui/file/$($w.Sha256)") }
        foreach ($wr in $w.WarningReasons) { $script:ReportLines.Add("      - $wr") }
    }

    Write-Host ""
    Write-Host "----------------------------------------------------------------------" -ForegroundColor DarkYellow
    Write-Host "  [*] $($warnings.Count) Yellow sideloaded app(s) found (NOT Trojans - just elevated permissions)." -ForegroundColor Yellow
    $showYellow = (Read-Host "  Do you want to see the Yellow apps list? [Y / N]").Trim().ToUpper()

    if ($showYellow -eq "Y") {
        Write-Host ""
        Write-Host "======================================================================" -ForegroundColor Yellow
        Write-Host "  [BETTER CHECK THESE APPS] $($warnings.Count) Sideloaded App(s) (Not Trojans)" -ForegroundColor Yellow
        Write-Host "======================================================================" -ForegroundColor Yellow
        foreach ($w in $warnings) {
            $svcList = if ($w.Services.Count -gt 0) { ($w.Services | Sort-Object) -join ", " } else { "None active" }
            $appDisp = if ($w.AppName) { $w.AppName } else { $w.Package }
            Write-Host "  * App Name     : $appDisp" -ForegroundColor Yellow
            Write-Host "    Package Name : $($w.Package)" -ForegroundColor Yellow
            Write-Host "    Installer    : $($w.Installer)" -ForegroundColor DarkYellow
            Write-Host "    Service Name : $svcList" -ForegroundColor DarkYellow
            if ($w.VtSummary) {
                Write-Host "    VT Result    : $($w.VtSummary)" -ForegroundColor Cyan
            }
            if ($w.CertSubject) {
                Write-Host "    Cert Signer  : $($w.CertSubject) [$($w.CertScheme)]" -ForegroundColor DarkGray
            }
            if ($w.Sha256) {
                Write-Host "    VirusTotal   : https://www.virustotal.com/gui/file/$($w.Sha256)" -ForegroundColor DarkGray
            }
            foreach ($wr in $w.WarningReasons) {
                Write-Host "      - $wr" -ForegroundColor Yellow
            }
            Write-Host ""
        }
    } else {
        Write-Host "  [*] Yellow list hidden (full details are still saved in trojan_scan_report.txt)." -ForegroundColor DarkGray
    }
}

if ($globalNotes.Count -gt 0) {
    Write-Log ""
    Write-Log "Security & Device Integrity Notes:" -Color Cyan
    foreach ($gn in $globalNotes) {
        Write-Log "  - $gn" -Color Gray
    }
}

# Save full report BEFORE offering to turn off debugging
$reportPath = Join-Path $script:ScriptDir "trojan_scan_report.txt"
try {
    [System.IO.File]::WriteAllLines($reportPath, $script:ReportLines, [System.Text.Encoding]::UTF8)
    Write-Host ""
    Write-Host "[*] Full forensic report saved to: $reportPath" -ForegroundColor Cyan
} catch {
    $fallback = Join-Path $env:USERPROFILE "Desktop\trojan_scan_report.txt"
    [System.IO.File]::WriteAllLines($fallback, $script:ReportLines, [System.Text.Encoding]::UTF8)
    Write-Host "`n[*] Full forensic report saved to: $fallback" -ForegroundColor Cyan
}

# ============================================================================
#  OPTIONAL SECURITY LOCKDOWN: TURN OFF ADB DEBUGGING
# ============================================================================
Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  LOCKDOWN: Turn OFF ADB Debugging on your phone now?                 " -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  [1] Turn OFF Wireless Debugging only (Recommended)" -ForegroundColor White
Write-Host "  [2] Turn OFF BOTH Wireless Debugging & USB Debugging" -ForegroundColor White
Write-Host "  [3] Turn OFF Developer Options completely (disables all debugging)" -ForegroundColor White
Write-Host "  [N] Keep Debugging ON and exit" -ForegroundColor Gray
$lockChoice = (Read-Host "Choose [1 / 2 / 3 / N]").Trim().ToUpper()

if ($lockChoice -eq "1") {
    Write-Host "[*] Disabling Wireless Debugging..." -ForegroundColor Yellow
    [void](Invoke-AdbShell "settings put global adb_wifi_enabled 0")
    Write-Host "[OK] Command sent. Wireless Debugging is now OFF (ADB session disconnected as expected)." -ForegroundColor Green
    Write-Host "     Verify on phone: Settings -> Developer options -> Wireless debugging toggle is OFF." -ForegroundColor DarkGray
} elseif ($lockChoice -eq "2") {
    Write-Host "[*] Disabling BOTH USB Debugging and Wireless Debugging..." -ForegroundColor Yellow
    [void](Invoke-AdbShell "settings put global adb_enabled 0; settings put global adb_wifi_enabled 0")
    Write-Host "[OK] Command sent. Both Wireless Debugging and USB Debugging are now OFF." -ForegroundColor Green
    Write-Host "     Verify on phone: Settings -> Developer options -> both debugging toggles are OFF." -ForegroundColor DarkGray
} elseif ($lockChoice -eq "3") {
    Write-Host "[*] Disabling Wireless Debugging, USB Debugging & Developer Options..." -ForegroundColor Yellow
    [void](Invoke-AdbShell "settings put global adb_enabled 0; settings put global adb_wifi_enabled 0; settings put global development_settings_enabled 0")
    Write-Host "[OK] Command sent. Developer Options and all ADB debugging are now OFF." -ForegroundColor Green
    Write-Host "     Verify on phone: Settings -> System/Additional settings -> Developer options is hidden/OFF." -ForegroundColor DarkGray
} else {
    Write-Host "[*] Debugging left ON. Remember to turn off Wireless Debugging when finished!" -ForegroundColor DarkYellow
}

Exit-WithPause -Code 0
