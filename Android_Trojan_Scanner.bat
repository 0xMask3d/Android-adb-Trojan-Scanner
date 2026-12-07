@echo off
setlocal
title Android Deep Trojan & Spyware Scanner v5 (4-Pass Hybrid ADB Audit)
color 07
set "SCRIPT_PATH=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$lines = Get-Content -LiteralPath $env:SCRIPT_PATH -Encoding UTF8; $idx = [Array]::IndexOf($lines, '###POWERSHELL_START###'); if ($idx -lt 0) { Write-Host 'Launcher error.' -ForegroundColor Red; exit 1 }; $code = ($lines[($idx+1)..($lines.Length-1)] -join [Environment]::NewLine); & ([ScriptBlock]::Create($code))"
echo.
echo Press any key to close this window...
pause >nul
exit /b
###POWERSHELL_START###

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch { }

# ============================================================================
#  ANDROID DEEP TROJAN & SPYWARE SCANNER v5 (4-PASS HYBRID ADB AUDIT)
#  - Offline-First + Optional Online Enrichment (never crashes if offline).
#  - Zero-Key Live Stalkerware IOC Feed (AssoEchap/stalkerware-indicators):
#    matches known spyware/stalkerware package names AND signing certs (SHA-1).
#  - Automatic VirusTotal API v3 Check for Yellow/Red Apps (hash-only lookup):
#    * 0 detections on VT -> automatically CLEARS & REMOVES app from Yellow list!
#    * 2+ malicious on VT -> automatically PROMOTES app to RED TROJAN FOUND!
#    * Always displays the live VirusTotal score for any remaining Yellow apps.
#  - Clean Verdict UI: hides Yellow list behind a simple [Y/N] prompt.
#  - Optional ADB Debugging Lockdown prompt at the end.
# ============================================================================

$script:AdbPath        = $null
$script:AaptPath       = $null
$script:DeviceSerial   = $null
$script:ScriptDir      = Split-Path -Parent $env:SCRIPT_PATH
$script:ReportLines    = New-Object System.Collections.Generic.List[string]
$script:TempDir        = Join-Path $env:TEMP ("adb_trojan_scan_" + (Get-Date -Format "yyyyMMdd_HHmmss"))
$script:IsOnline       = $false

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
    Write-Host "     ANDROID DEEP TROJAN & SPYWARE SCANNER v5 (4-PASS HYBRID AUDIT)   " -ForegroundColor Cyan
    Write-Host "======================================================================" -ForegroundColor Cyan
    Write-Host "  Mode  : Offline-First + Live Stalkerware Feed + VirusTotal Auto-Check" -ForegroundColor DarkCyan
    Write-Host "  Checks: Sideloaded & System Hooks | Bootloader/Root | Accessibility " -ForegroundColor DarkCyan
    Write-Host "          Device Admin | OTP/SMS | VPN Blackhole 10.99.0.1 | AXML     " -ForegroundColor DarkCyan
    Write-Host "          v1/v2/v3 Certs | Encrypted Dropper Payloads | VT Auto-Clear " -ForegroundColor DarkCyan
    Write-Host "======================================================================" -ForegroundColor Cyan
    Write-Host ""
    $script:ReportLines.Add("ANDROID DEEP TROJAN & SPYWARE SCANNER v5 - " + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
    $script:ReportLines.Add("======================================================================")
}

# ============================================================================
#  Zero-Key Online Stalkerware IOC Feed Loader (AssoEchap/stalkerware-indicators)
# ============================================================================
function Load-OnlineStalkerwareFeed {
    Write-Host "[*] Checking internet & fetching live Android stalkerware IOC feed..." -ForegroundColor DarkGray
    $iocUrl = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
    try {
        $resp = Invoke-WebRequest -Uri $iocUrl -UseBasicParsing -TimeoutSec 6 -ErrorAction Stop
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
        $null = Invoke-WebRequest -Uri "https://www.virustotal.com" -Method Head -UseBasicParsing -TimeoutSec 4 -ErrorAction Stop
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
    $headers = @{ "x-apikey" = $ApiKey; "accept" = "application/json" }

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
#  Compile Fast Native .NET Static APK Forensic Analyzer
#  - SHA-256 hash
#  - v1 & v2/v3/v3.1 APK Signing Block X.509 certificate extraction (SHA-256 & SHA-1)
#  - Full AXML chunk & StringPool integrity validator (catches ARSCLib tricks)
#  - Shannon entropy scanner for opaque encrypted second-stage payloads
#  - Static DEX signature scanner for 10.99.0.1 / SvcGuard VPN blackholes
# ============================================================================
$csharpCode = @'
using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Collections.Generic;

public class ApkForensicResult {
    public string Sha256 = "";
    public bool UsesAospTestKey = false;
    public bool UsesDebugCert = false;
    public string CertSubject = "";
    public string CertSha256 = "";
    public string CertSha1 = "";
    public string CertScheme = "";
    public bool ManifestCorrupted = false;
    public string ManifestNote = "";
    public bool HasBlackholePattern = false;
    public string BlackholeMatch = "";
    public List<string> HighEntropyAssets = new List<string>();
    public List<string> SuspiciousDropperAssets = new List<string>();
    public string Error = "";
}

public static class ApkForensics {
    private static readonly HashSet<string> SkipExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".svg",
        ".mp3", ".mp4", ".m4a", ".ogg", ".opus", ".wav", ".flac", ".aac", ".webm", ".mkv", ".avi",
        ".ttf", ".otf", ".woff", ".woff2",
        ".zip", ".gz", ".br", ".zst", ".7z", ".xz", ".rar", ".apk", ".jar",
        ".so", ".dex", ".vdex", ".odex", ".art", ".arsc", ".xml", ".json", ".txt", ".html", ".htm", ".js", ".css", ".md",
        ".pdf", ".tflite", ".onnx", ".gguf", ".mlmodel", ".model", ".videofx", ".valdimodule", ".jsa",
        ".prof", ".profm", ".bundle", ".wasm", ".pak", ".proto", ".properties", ".version", ".lic", ".crt", ".pem", ".der"
    };

    private static readonly HashSet<string> DropperAssetNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "res.dat", "analytics.cache", "payload.bin", "payload.dat", "stage2.dat", "classes.enc", "app.enc"
    };

    private static string BytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.Length * 2);
        for (int i = 0; i < bytes.Length; i++) {
            sb.Append(bytes[i].ToString("x2"));
        }
        return sb.ToString();
    }

    private static double ComputeShannonEntropy(byte[] data, int length) {
        if (length <= 0) return 0.0;
        int[] counts = new int[256];
        for (int i = 0; i < length; i++) {
            counts[data[i]]++;
        }
        double entropy = 0.0;
        double lenD = (double)length;
        for (int i = 0; i < 256; i++) {
            if (counts[i] > 0) {
                double p = counts[i] / lenD;
                entropy -= p * (Math.Log(p) / Math.Log(2.0));
            }
        }
        return entropy;
    }

    private static bool ContainsAscii(byte[] haystack, int length, byte[] needle) {
        if (needle.Length == 0 || length < needle.Length) return false;
        int limit = length - needle.Length;
        for (int i = 0; i <= limit; i++) {
            if (haystack[i] != needle[0]) continue;
            bool match = true;
            for (int j = 1; j < needle.Length; j++) {
                if (haystack[i + j] != needle[j]) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

    private static bool IsKnownBenignAssetPath(string lowerName) {
        if (lowerName.StartsWith("assets/dexopt/") ||
            lowerName.StartsWith("assets/art-profile/") ||
            lowerName.StartsWith("assets/juspay/") ||
            lowerName.EndsWith("/baseline.prof") ||
            lowerName.EndsWith("/baseline.profm") ||
            lowerName.EndsWith("/index.android.bundle") ||
            lowerName == "assets/index.android.bundle") {
            return true;
        }
        return false;
    }

    private static void ValidateAxml(byte[] data, ApkForensicResult res) {
        if (data == null || data.Length < 32) {
            res.ManifestCorrupted = true;
            res.ManifestNote = "AndroidManifest.xml truncated (< 32 bytes)";
            return;
        }
        ushort rootType = BitConverter.ToUInt16(data, 0);
        ushort rootHdr  = BitConverter.ToUInt16(data, 2);
        uint rootSize   = BitConverter.ToUInt32(data, 4);

        if (rootType != 0x0003 || rootHdr != 0x0008) {
            res.ManifestCorrupted = true;
            res.ManifestNote = string.Format("Malformed AXML root header (type=0x{0:X4}, hdr=0x{1:X4})", rootType, rootHdr);
            return;
        }
        if (rootSize > (uint)data.Length + 64 || rootSize < 32) {
            res.ManifestCorrupted = true;
            res.ManifestNote = string.Format("AXML declared size ({0}) mismatches actual size ({1})", rootSize, data.Length);
            return;
        }

        int limit = (int)Math.Min((long)rootSize, (long)data.Length);
        int pos = rootHdr;
        int chunkCount = 0;

        while (pos + 8 <= limit && chunkCount < 20000) {
            chunkCount++;
            ushort cType = BitConverter.ToUInt16(data, pos);
            ushort cHdr  = BitConverter.ToUInt16(data, pos + 2);
            uint cSize   = BitConverter.ToUInt32(data, pos + 4);

            if (cSize < 8 || cHdr < 8 || cHdr > cSize || (long)pos + (long)cSize > (long)limit + 16) {
                res.ManifestCorrupted = true;
                res.ManifestNote = string.Format("Corrupted AXML chunk at offset 0x{0:X} (type=0x{1:X4}, hdr={2}, size={3})", pos, cType, cHdr, cSize);
                return;
            }

            if (cType == 0x0001) {
                if (cHdr != 0x001C) {
                    res.ManifestCorrupted = true;
                    res.ManifestNote = string.Format("Tampered AXML StringPool headerSize=0x{0:X4} (expected 0x001C - ARSCLib anti-analysis trick)", cHdr);
                    return;
                }
                if (pos + 28 <= limit) {
                    uint strCount     = BitConverter.ToUInt32(data, pos + 8);
                    uint styleCount   = BitConverter.ToUInt32(data, pos + 12);
                    uint stringsStart = BitConverter.ToUInt32(data, pos + 20);
                    ulong minStart    = (ulong)cHdr + ((ulong)strCount + (ulong)styleCount) * 4UL;
                    if (strCount > 200000 || (strCount > 0 && ((ulong)stringsStart < minStart || stringsStart > cSize))) {
                        res.ManifestCorrupted = true;
                        res.ManifestNote = string.Format("Corrupted AXML StringPool (stringCount={0}, stringsStart={1}, chunkSize={2})", strCount, stringsStart, cSize);
                        return;
                    }
                }
            }
            pos += (int)cSize;
        }
    }

    private static bool TryExtractV2V3Cert(string apkPath, out X509Certificate2 certOut, out string schemeOut) {
        certOut = null;
        schemeOut = "";
        try {
            using (FileStream fs = File.OpenRead(apkPath)) {
                long fileLen = fs.Length;
                if (fileLen < 64) return false;

                int tailLen = (int)Math.Min(fileLen, 65557L);
                byte[] tail = new byte[tailLen];
                fs.Seek(fileLen - tailLen, SeekOrigin.Begin);
                int r = fs.Read(tail, 0, tailLen);
                if (r < 22) return false;

                int eocdIdx = -1;
                for (int i = r - 22; i >= 0; i--) {
                    if (tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
                        ushort commentLen = BitConverter.ToUInt16(tail, i + 20);
                        if (i + 22 + commentLen == r) {
                            eocdIdx = i;
                            break;
                        }
                    }
                }
                if (eocdIdx < 0) return false;

                long cdOffset = (long)BitConverter.ToUInt32(tail, eocdIdx + 16);
                if (cdOffset < 32 || cdOffset > fileLen - 22) return false;

                byte[] footer = new byte[24];
                fs.Seek(cdOffset - 24, SeekOrigin.Begin);
                if (fs.Read(footer, 0, 24) != 24) return false;

                string magic = Encoding.ASCII.GetString(footer, 8, 16);
                if (magic != "APK Sig Block 42") return false;

                ulong footerSize = BitConverter.ToUInt64(footer, 0);
                if (footerSize < 24 || footerSize > 67108864UL) return false;

                long blockStart = cdOffset - (long)footerSize - 8L;
                if (blockStart < 0) return false;

                byte[] headerSizeBytes = new byte[8];
                fs.Seek(blockStart, SeekOrigin.Begin);
                if (fs.Read(headerSizeBytes, 0, 8) != 8) return false;
                if (BitConverter.ToUInt64(headerSizeBytes, 0) != footerSize) return false;

                int pairsLen = (int)(footerSize - 24UL);
                byte[] pairs = new byte[pairsLen];
                if (fs.Read(pairs, 0, pairsLen) != pairsLen) return false;

                int pos = 0;
                while (pos + 12 <= pairsLen) {
                    ulong pairLen = BitConverter.ToUInt64(pairs, pos);
                    pos += 8;
                    if (pairLen < 4 || (ulong)pos + pairLen > (ulong)pairsLen) break;

                    uint blockId = BitConverter.ToUInt32(pairs, pos);
                    int valStart = pos + 4;
                    int valLen = (int)(pairLen - 4UL);

                    if (blockId == 0x7109871aU || blockId == 0xf05368c0U || blockId == 0x1b93ad61U) {
                        try {
                            int o = valStart;
                            int end = valStart + valLen;
                            if (o + 12 <= end) {
                                uint signersLen = BitConverter.ToUInt32(pairs, o); o += 4;
                                uint signerLen = BitConverter.ToUInt32(pairs, o); o += 4;
                                uint signedDataLen = BitConverter.ToUInt32(pairs, o); o += 4;
                                if (o + 4 <= end) {
                                    uint digestsLen = BitConverter.ToUInt32(pairs, o);
                                    o += 4 + (int)digestsLen;
                                    if (o + 8 <= end) {
                                        uint certsLen = BitConverter.ToUInt32(pairs, o); o += 4;
                                        uint certLen = BitConverter.ToUInt32(pairs, o); o += 4;
                                        if (certLen > 0 && o + (int)certLen <= end) {
                                            byte[] certBytes = new byte[certLen];
                                            Array.Copy(pairs, o, certBytes, 0, (int)certLen);
                                            certOut = new X509Certificate2(certBytes);
                                            schemeOut = (blockId == 0x7109871aU) ? "v2" : (blockId == 0xf05368c0U ? "v3" : "v3.1");
                                            return true;
                                        }
                                    }
                                }
                            }
                        } catch { }
                    }
                    pos += (int)pairLen;
                }
            }
        } catch { }
        return false;
    }

    private static void PopulateCertFields(X509Certificate2 cert, string scheme, string aospTestKeySha256, ApkForensicResult res) {
        res.CertSubject = cert.Subject;
        res.CertScheme  = scheme;
        using (SHA256 csha256 = SHA256.Create()) {
            res.CertSha256 = BytesToHex(csha256.ComputeHash(cert.RawData));
        }
        using (SHA1 csha1 = SHA1.Create()) {
            res.CertSha1 = BytesToHex(csha1.ComputeHash(cert.RawData));
        }
        if (res.CertSha256.Equals(aospTestKeySha256, StringComparison.OrdinalIgnoreCase) ||
            res.CertSubject.IndexOf("android@android.com", StringComparison.OrdinalIgnoreCase) >= 0) {
            res.UsesAospTestKey = true;
        }
        if (res.CertSubject.IndexOf("CN=Android Debug", StringComparison.OrdinalIgnoreCase) >= 0) {
            res.UsesDebugCert = true;
        }
    }

    public static ApkForensicResult Analyze(string apkPath, string aospTestKeySha256) {
        ApkForensicResult res = new ApkForensicResult();
        try {
            using (FileStream fs = File.OpenRead(apkPath))
            using (SHA256 sha = SHA256.Create()) {
                res.Sha256 = BytesToHex(sha.ComputeHash(fs));
            }

            X509Certificate2 v2Cert;
            string v2Scheme;
            bool certExtracted = false;
            if (TryExtractV2V3Cert(apkPath, out v2Cert, out v2Scheme) && v2Cert != null) {
                PopulateCertFields(v2Cert, v2Scheme, aospTestKeySha256, res);
                certExtracted = true;
            }

            byte[] ipBytes = Encoding.ASCII.GetBytes("10.99.0.1");
            byte[] svcGuardBytes = Encoding.ASCII.GetBytes("SvcGuard");

            using (ZipArchive zip = ZipFile.OpenRead(apkPath)) {
                bool foundManifest = false;

                foreach (ZipArchiveEntry entry in zip.Entries) {
                    string fullName = entry.FullName;
                    string lowerName = fullName.ToLowerInvariant();

                    if (fullName == "AndroidManifest.xml") {
                        foundManifest = true;
                        try {
                            using (Stream s = entry.Open())
                            using (MemoryStream ms = new MemoryStream()) {
                                s.CopyTo(ms);
                                ValidateAxml(ms.ToArray(), res);
                            }
                        } catch (Exception mex) {
                            res.ManifestCorrupted = true;
                            res.ManifestNote = "Failed reading AndroidManifest.xml (possible bad ZIP compression / tampering): " + mex.Message;
                        }
                    }

                    if (!certExtracted && lowerName.StartsWith("meta-inf/") &&
                        (lowerName.EndsWith(".rsa") || lowerName.EndsWith(".dsa") || lowerName.EndsWith(".ec"))) {
                        try {
                            using (Stream s = entry.Open())
                            using (MemoryStream ms = new MemoryStream()) {
                                s.CopyTo(ms);
                                byte[] pkcsBytes = ms.ToArray();
                                SignedCms cms = new SignedCms();
                                cms.Decode(pkcsBytes);
                                if (cms.Certificates.Count > 0) {
                                    PopulateCertFields(cms.Certificates[0], "v1", aospTestKeySha256, res);
                                    certExtracted = true;
                                }
                            }
                        } catch { }
                    }

                    if ((lowerName.StartsWith("assets/") || lowerName.StartsWith("res/raw/")) &&
                        entry.Length >= 16384 && entry.Length <= 25000000 &&
                        !IsKnownBenignAssetPath(lowerName)) {
                        string ext = Path.GetExtension(lowerName);
                        string fileOnly = Path.GetFileName(lowerName);
                        if (!SkipExtensions.Contains(ext)) {
                            try {
                                using (Stream s = entry.Open()) {
                                    int sampleSize = (int)Math.Min(entry.Length, 524288);
                                    byte[] buf = new byte[sampleSize];
                                    int totalRead = 0;
                                    while (totalRead < sampleSize) {
                                        int n = s.Read(buf, totalRead, sampleSize - totalRead);
                                        if (n <= 0) break;
                                        totalRead += n;
                                    }
                                    bool knownMagic = false;
                                    if (totalRead >= 4) {
                                        if ((buf[0] == 0x89 && buf[1] == 0x50 && buf[2] == 0x4E && buf[3] == 0x47) ||
                                            (buf[0] == 0xFF && buf[1] == 0xD8 && buf[2] == 0xFF) ||
                                            (buf[0] == 0x50 && buf[1] == 0x4B && buf[2] == 0x03 && buf[3] == 0x04) ||
                                            (buf[0] == 0x1F && buf[1] == 0x8B) ||
                                            (buf[0] == 0x7F && buf[1] == 0x45 && buf[2] == 0x4C && buf[3] == 0x46) ||
                                            (buf[0] == 0x53 && buf[1] == 0x51 && buf[2] == 0x4C && buf[3] == 0x69) ||
                                            (buf[0] == 0x4F && buf[1] == 0x67 && buf[2] == 0x67 && buf[3] == 0x53) ||
                                            (buf[0] == 0x52 && buf[1] == 0x49 && buf[2] == 0x46 && buf[3] == 0x46) ||
                                            (buf[0] == 0x70 && buf[1] == 0x72 && buf[2] == 0x6F && buf[3] == 0x00) ||
                                            (buf[0] == 0x70 && buf[1] == 0x72 && buf[2] == 0x6D && buf[3] == 0x00) ||
                                            (buf[0] == 0xC6 && buf[1] == 0x1F && buf[2] == 0xBC && buf[3] == 0x03) ||
                                            (buf[0] == 0x28 && buf[1] == 0xB5 && buf[2] == 0x2F && buf[3] == 0xFD)) {
                                            knownMagic = true;
                                        }
                                    }
                                    if (!knownMagic && totalRead >= 16384) {
                                        double ent = ComputeShannonEntropy(buf, totalRead);
                                        if (ent >= 7.92) {
                                            string desc = string.Format("{0} (entropy={1:F4}, size={2}KB)", fullName, ent, entry.Length / 1024);
                                            res.HighEntropyAssets.Add(desc);
                                            if (DropperAssetNames.Contains(fileOnly) && ent >= 7.96) {
                                                res.SuspiciousDropperAssets.Add(desc);
                                            }
                                        }
                                    }
                                }
                            } catch { }
                        }
                    }

                    if (lowerName.StartsWith("classes") && lowerName.EndsWith(".dex") && entry.Length <= 40000000) {
                        try {
                            using (Stream s = entry.Open())
                            using (MemoryStream ms = new MemoryStream()) {
                                s.CopyTo(ms);
                                byte[] dexBytes = ms.ToArray();
                                bool hasIp = ContainsAscii(dexBytes, dexBytes.Length, ipBytes);
                                bool hasSvcGuard = ContainsAscii(dexBytes, dexBytes.Length, svcGuardBytes);
                                if (hasIp) {
                                    res.HasBlackholePattern = true;
                                    res.BlackholeMatch = fullName + " contains hardcoded blackhole IP 10.99.0.1" + (hasSvcGuard ? " + SvcGuard" : "");
                                }
                            }
                        } catch { }
                    }
                }

                if (!foundManifest) {
                    res.ManifestCorrupted = true;
                    res.ManifestNote = "AndroidManifest.xml missing from APK";
                }
            }
        } catch (Exception ex) {
            res.Error = ex.Message;
            if (ex.Message.IndexOf("End of Central Directory", StringComparison.OrdinalIgnoreCase) >= 0 ||
                ex.Message.IndexOf("corrupt", StringComparison.OrdinalIgnoreCase) >= 0 ||
                ex.Message.IndexOf("unsupported compression", StringComparison.OrdinalIgnoreCase) >= 0) {
                res.ManifestCorrupted = true;
                res.ManifestNote = "APK archive tampered / unsupported compression (" + ex.Message + ")";
            }
        }
        return res;
    }
}
'@

try {
    Add-Type -TypeDefinition $csharpCode -ReferencedAssemblies @("System.IO.Compression", "System.IO.Compression.FileSystem", "System.Security") -ErrorAction Stop
} catch {
    Write-Host "[ERROR] Failed to initialize .NET forensic module: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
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
        Write-Host "Install Android Platform-Tools and re-run this file." -ForegroundColor Red
        exit 1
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
        Read-Host "Press Enter once you have tapped Allow"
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
    exit 1
} elseif ($readyDevices.Count -eq 1) {
    $script:DeviceSerial = $readyDevices[0].Serial
} else {
    Write-Host "`nMultiple ADB devices found:" -ForegroundColor Yellow
    for ($i = 0; $i -lt $readyDevices.Count; $i++) {
        Write-Host "  [$($i+1)] $($readyDevices[$i].Serial)" -ForegroundColor White
    }
    $choice = [int](Read-Host "Select device number")
    if ($choice -ge 1 -and $choice -le $readyDevices.Count) {
        $script:DeviceSerial = $readyDevices[$choice - 1].Serial
    } else {
        Write-Host "Invalid selection." -ForegroundColor Red
        exit 1
    }
}

$devModel    = ((Invoke-AdbShell "getprop ro.product.model") -join "").Trim()
$devBrand    = ((Invoke-AdbShell "getprop ro.product.brand") -join "").Trim()
$androidVer  = ((Invoke-AdbShell "getprop ro.build.version.release") -join "").Trim()
$secPatch    = ((Invoke-AdbShell "getprop ro.build.version.security_patch") -join "").Trim()
$bootState   = ((Invoke-AdbShell "getprop ro.boot.verifiedbootstate") -join "").Trim().ToLower()
$flashLocked = ((Invoke-AdbShell "getprop ro.boot.flash.locked") -join "").Trim()
$verityMode  = ((Invoke-AdbShell "getprop ro.boot.veritymode") -join "").Trim().ToLower()

Write-Log "Connected Device   : $devBrand $devModel ($($script:DeviceSerial))" -Color Green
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
        $fRes = [ApkForensics]::Analyze($localApk, $script:AospTestKeySha256)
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
