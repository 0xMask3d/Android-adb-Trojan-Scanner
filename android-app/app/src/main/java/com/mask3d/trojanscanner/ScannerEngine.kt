package com.mask3d.trojanscanner

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.view.accessibility.AccessibilityManager
import kotlinx.coroutines.delay
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import kotlin.math.ln

class ScannerEngine(private val context: Context) {

    companion object {
        // Official app stores (not treated as sideloaded)
        private val TRUSTED_INSTALLERS = setOf(
            "com.android.vending",
            "com.sec.android.app.samsungapps",
            "com.amazon.venezia",
            "com.heytap.market",
            "com.oppo.market",
            "com.oneplus.appmarket",
            "com.xiaomi.mipicks",
            "com.xiaomi.discover",
            "com.vivo.appstore",
            "com.huawei.appmarket",
            "com.google.android.feedback"
        )

        // Trusted open-source, patched & power-user apps (never flagged for benign sideload/mod traits)
        private val TRUSTED_PACKAGE_PREFIXES = listOf(
            "app.morphe.",             // Morphe Manager & Morphe patched apps (YT, YT Music, Reddit, etc.)
            "app.revanced.",           // ReVanced Manager, ReVanced patched apps & ReVanced GmsCore
            "com.mgoogle.android.gms", // MicroG / GmsCore
            "org.microg.",             // MicroG
            "com.termux",              // Termux & add-ons
            "com.radolyn.ayugram",     // AyuGram
            "org.telegram.messenger",  // Official Telegram direct APK
            "org.thunderdog.challegram",
            "org.fdroid.",             // F-Droid
            "com.aurora.",             // Aurora Store / Droid
            "dev.imranr.obtainium",    // Obtainium
            "moe.shizuku.",            // Shizuku
            "com.liskovsoft.",         // SmartTube
            "eu.sisik.hackendebug",    // Bugjaeger
            "com.brave.browser",
            "org.mozilla.",
            "org.videolan.vlc",
            "com.x8bit.bitwarden",
            "keepass2android.",
            "com.kunzisoft.keepass",
            "com.topjohnwu.magisk",
            "me.weishu.kernelsu",
            "com.whatsapp",
            "com.spotify.music",
            "com.google.android."
        )

        // High-risk Indian Banking / Govt / Telecom scam lure keywords
        private data class LureRule(val keyword: String, val officialPrefixes: List<String>)

        private val SCAM_LURE_RULES = listOf(
            LureRule("mparivahan", listOf("com.nic.mparivahan")),
            LureRule("parivahan", listOf("com.nic.mparivahan", "in.gov.parivahan")),
            LureRule("echallan", listOf("com.nic.mparivahan", "in.gov.")),
            LureRule("e-challan", listOf("com.nic.mparivahan", "in.gov.")),
            LureRule("rto challan", listOf("com.nic.mparivahan")),
            LureRule("traffic fine", listOf("com.nic.mparivahan")),
            LureRule("myjio", listOf("com.jio.myjio")),
            LureRule("telegram premium", listOf("org.telegram.")),
            LureRule("google iptv", emptyList()),
            LureRule("pm kisan", listOf("com.nic.project.pmkisan")),
            LureRule("pmkisan", listOf("com.nic.project.pmkisan")),
            LureRule("yono sbi", listOf("com.sbi.lotusintouch", "com.sbi.SBIFreedomPlus")),
            LureRule("sbi yono", listOf("com.sbi.lotusintouch", "com.sbi.SBIFreedomPlus")),
            LureRule("hdfc bank", listOf("com.snapwork.hdfc")),
            LureRule("icici imobile", listOf("com.csam.icici.bank.imobile")),
            LureRule("maadhaar", listOf("in.gov.uidai.mAadhaarPlus")),
            LureRule("aadhaar", listOf("in.gov.uidai.")),
            LureRule("digilocker", listOf("com.digilocker.android")),
            LureRule("kyc update", emptyList()),
            LureRule("fastag", listOf("com.ihmcl.", "com.paytm.", "com.npci."))
        )

        // Well-known public AOSP testkey SHA-256 fingerprint
        private const val AOSP_TESTKEY_SHA256 =
            "A40DA80A59D170CAA950CF15C18C454D47A39B26989D8B640ECD745BA71BF5DC"

        // Image extensions checked for fake-image encrypted payload spoofing
        private val IMAGE_EXTENSIONS = setOf(".png", ".jpg", ".jpeg", ".webp", ".gif")

        // Legitimate compressed/binary asset paths & extensions excluded from raw entropy alerts
        private val SKIP_ENTROPY_EXTENSIONS = setOf(
            ".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".svg",
            ".mp3", ".mp4", ".m4a", ".ogg", ".wav", ".webm", ".aac", ".flac",
            ".ttf", ".otf", ".woff", ".woff2", ".so", ".dex", ".arsc",
            ".gz", ".zip", ".jar", ".xz", ".zst", ".br", ".7z", ".lz4", ".bz2",
            ".imy", ".whl", ".pyc", ".tflite", ".onnx", ".pt", ".pb", ".bin",
            ".wasm", ".pak", ".unity3d", ".bundle", ".db", ".sqlite", ".realm",
            ".pdf", ".epub"
        )

        private val SAFE_ASSET_FOLDERS = listOf(
            "assets/chaquopy/",
            "assets/flutter_assets/",
            "assets/dexopt/",
            "assets/webkit/",
            "assets/chromium",
            "assets/fonts/",
            "assets/locales/",
            "assets/www/"
        )

        // High-confidence trojan class markers seen in Indian banking trojan droppers
        private val TROJAN_DEX_MARKERS = listOf(
            "LSvcGuard;",
            "/SvcGuard;"
        )
    }

    suspend fun runFullScan(
        vtApiKey: String?,
        onLog: suspend (String, String) -> Unit,
        onProgress: suspend (Int, String) -> Unit
    ): ScanSummary {
        val startMs = System.currentTimeMillis()
        val pm = context.packageManager

        onProgress(5, "PASS 1/4: Reading installed apps...")
        onLog("==========================================", "#00E5FF")
        onLog("  ANDROID TROJAN & DROPPER SCANNER v1.1", "#00E5FF")
        onLog("  Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE})", "#94A3B8")
        onLog("==========================================", "#00E5FF")
        delay(180)

        // ------------------------------------------------------------------
        // PASS 1: Enumerate user-installed apps & identify sideloaded/whitelisted apps
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 1/4] Reading user apps & install sources...", "#00E5FF")

        val allPackages = getInstalledPackagesCompat(pm)
        val userPackages = allPackages.filter { pkg ->
            val appInfo = pkg.applicationInfo ?: return@filter false
            if (pkg.packageName == context.packageName) return@filter false
            (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) == 0
        }

        val sideloadedPackages = mutableSetOf<String>()
        val installerMap = mutableMapOf<String, String>()
        var whitelistedCount = 0

        for (pkg in userPackages) {
            val installer = getInstallerPackageCompat(pm, pkg.packageName)
            val isTrustedStore = installer != null && TRUSTED_INSTALLERS.contains(installer)
            if (!isTrustedStore) {
                sideloadedPackages.add(pkg.packageName)
            }
            if (isWhitelistedPackage(pkg.packageName)) {
                whitelistedCount++
            }
            installerMap[pkg.packageName] = friendlyInstallerName(installer)
        }

        onLog("  -> User apps scanned   : ${userPackages.size}", "#E2E8F0")
        onLog("  -> Sideloaded apps     : ${sideloadedPackages.size} (not flagged unless malicious)", "#94A3B8")
        if (whitelistedCount > 0) {
            onLog("  -> Known safe mods/FOSS: $whitelistedCount (Morphe / ReVanced / trusted)", "#00E676")
        }
        onProgress(22, "PASS 2/4: Checking active Accessibility hooks...")
        delay(180)

        // ------------------------------------------------------------------
        // PASS 2: Active Accessibility Services Audit
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 2/4] Auditing active Accessibility spyware hooks...", "#00E5FF")

        val activeAccessibilityPkgs = getActiveAccessibilityPackages()
        if (activeAccessibilityPkgs.isEmpty()) {
            onLog("  -> Active Accessibility services: NONE", "#00E676")
        } else {
            onLog("  -> Active Accessibility services: ${activeAccessibilityPkgs.size}", "#FFAB00")
            for (accPkg in activeAccessibilityPkgs) {
                val tag = when {
                    isWhitelistedPackage(accPkg) -> "Trusted"
                    sideloadedPackages.contains(accPkg) -> "SIDELOADED!"
                    else -> "Play Store / System"
                }
                val col = if (tag == "SIDELOADED!") "#FF5252" else "#CBD5E1"
                onLog("     * $accPkg [$tag]", col)
            }
        }
        onProgress(38, "PASS 3/4: Deep APK forensic inspection...")
        delay(180)

        // ------------------------------------------------------------------
        // PASS 3: High-Precision Forensic Inspection (Only Real Trojan Signals)
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 3/4] Running deep APK forensics (AXML, Embedded APKs, SvcGuard, Lures)...", "#00E5FF")

        val mutableFindings = mutableListOf<AppFinding>()
        val vtCandidateQueue = mutableListOf<Pair<AppFinding, Int>>()
        val totalToInspect = userPackages.size.coerceAtLeast(1)

        userPackages.forEachIndexed { idx, pkg ->
            val appInfo = pkg.applicationInfo ?: return@forEachIndexed
            val pkgName = pkg.packageName
            val appName = try {
                pm.getApplicationLabel(appInfo).toString()
            } catch (_: Exception) {
                pkgName
            }

            val isSideloaded = sideloadedPackages.contains(pkgName)
            val isWhitelisted = isWhitelistedPackage(pkgName)
            val hasActiveAcc = activeAccessibilityPkgs.contains(pkgName)

            val perms = pkg.requestedPermissions?.toSet() ?: emptySet()
            val hasInstallPerm = perms.contains("android.permission.REQUEST_INSTALL_PACKAGES")
            val hasQueryAll = perms.contains("android.permission.QUERY_ALL_PACKAGES")
            val hasInternet = perms.contains("android.permission.INTERNET")
            val hasSmsPerm = perms.contains("android.permission.READ_SMS") ||
                perms.contains("android.permission.RECEIVE_SMS")
            val hasOverlayPerm = perms.contains("android.permission.SYSTEM_ALERT_WINDOW")
            val declaresAccService = pkg.services?.any {
                it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
            } == true
            val declaresDeviceAdmin = pkg.receivers?.any {
                it.permission == "android.permission.BIND_DEVICE_ADMIN"
            } == true

            val needsDeepInspection = isSideloaded || hasActiveAcc
            if (!needsDeepInspection) {
                return@forEachIndexed
            }

            var score = 0
            val reasons = mutableListOf<String>()

            // Inspect APK internals on disk (proof we actually read inside the APK!)
            var sha256 = ""
            var isMorpheOrRevancedPatched = isWhitelisted
            val sourceDir = appInfo.sourceDir
            var apkForensics = ApkForensicResult(0, emptyList(), false)

            if (!sourceDir.isNullOrBlank() && File(sourceDir).canRead()) {
                apkForensics = inspectApkFile(
                    sourcePath = sourceDir,
                    isSideloaded = isSideloaded,
                    isWhitelisted = isWhitelisted,
                    hasDropperPerms = hasInstallPerm && hasQueryAll
                )
                if (apkForensics.looksLikePatchedMod) {
                    isMorpheOrRevancedPatched = true
                }
            }

            // Always apply confirmed trojan DEX markers (SvcGuard) & malformed AXML even if whitelisted
            score += apkForensics.addedScore
            reasons.addAll(apkForensics.findings)

            // Skip benign sideload heuristics for whitelisted FOSS / Morphe / ReVanced apps
            if (!isMorpheOrRevancedPatched) {
                // 1. Sideloaded app with ACTIVE Accessibility Service ON (classic screen/OTP spyware)
                if (isSideloaded && hasActiveAcc) {
                    score += 75
                    reasons.add("ACTIVE Accessibility Service ON on a sideloaded app (can read screen & steal bank OTPs)")
                }

                // 2. Indian Govt / Banking / Telecom Scam Lure Impersonation
                val lureWarning = checkScamLureImpersonation(appName, pkgName, isSideloaded)
                if (lureWarning != null) {
                    score += 55
                    reasons.add(lureWarning)
                }

                // 3. Sideloaded SMS / OTP Stealer Combination
                if (isSideloaded && hasSmsPerm && hasInternet) {
                    score += 40
                    reasons.add("Sideloaded app requests SMS + Internet access (can silently forward bank OTPs)")
                    if (declaresAccService) {
                        score += 25
                        reasons.add("Also contains an Accessibility Service hook")
                    }
                    if (declaresDeviceAdmin) {
                        score += 25
                        reasons.add("Also requests Device Admin (malware uses this to block uninstall)")
                    }
                    if (hasOverlayPerm) {
                        score += 15
                        reasons.add("Also requests Screen Overlay (can draw fake bank login screens)")
                    }
                } else if (isSideloaded && declaresDeviceAdmin && (declaresAccService || hasInstallPerm)) {
                    score += 35
                    reasons.add("Sideloaded app combines Device Admin with install/Accessibility hooks")
                }

                // 4. Public AOSP TestKey Certificate (only risky when paired with dropper/SMS/lure/AXML)
                val certIssue = checkSigningCert(pkg)
                if (certIssue != null && isSideloaded) {
                    val hasRiskyBehavior = hasSmsPerm || declaresAccService || declaresDeviceAdmin ||
                        (hasInstallPerm && hasQueryAll) || score > 0
                    if (hasRiskyBehavior) {
                        score += 35
                        reasons.add(certIssue)
                    }
                }

                // 5. Stage-1 Dropper permission combo ONLY adds context when paired with real evidence
                if (isSideloaded && hasInstallPerm && hasQueryAll && score >= 35) {
                    score += 15
                    reasons.add("Also holds Stage-1 Dropper permissions (can scan banking apps & install hidden APKs)")
                }
            }

            // Compute SHA-256 for flagged apps (or top suspicious sideloaded apps if VirusTotal key provided)
            val shouldHashForVt = !vtApiKey.isNullOrBlank() && isSideloaded && !isMorpheOrRevancedPatched &&
                (score >= 30 || hasSmsPerm || declaresAccService || (hasInstallPerm && hasQueryAll))

            if ((score >= 50 || shouldHashForVt) && !sourceDir.isNullOrBlank() && File(sourceDir).canRead()) {
                sha256 = computeFileSha256(File(sourceDir))
            }

            val level = when {
                score >= 75 -> RiskLevel.CRITICAL
                score >= 50 -> RiskLevel.HIGH
                else -> RiskLevel.SAFE
            }

            if (level != RiskLevel.SAFE) {
                val finding = AppFinding(
                    appName = appName,
                    packageName = pkgName,
                    installerLabel = installerMap[pkgName] ?: "Unknown",
                    isSideloaded = isSideloaded,
                    hasActiveAccessibility = hasActiveAcc,
                    riskScore = score,
                    riskLevel = level,
                    reasons = reasons,
                    sha256 = sha256
                )
                mutableFindings.add(finding)
                val color = if (level == RiskLevel.CRITICAL) "#FF5252" else "#FF7043"
                onLog("  [${level.name}] $appName ($pkgName) — Score: $score", color)
            } else if (shouldHashForVt && sha256.isNotEmpty()) {
                // Keep as candidate for optional VirusTotal verification without false-flagging offline
                val candidate = AppFinding(
                    appName = appName,
                    packageName = pkgName,
                    installerLabel = installerMap[pkgName] ?: "Unknown",
                    isSideloaded = isSideloaded,
                    hasActiveAccessibility = hasActiveAcc,
                    riskScore = score,
                    riskLevel = RiskLevel.SAFE,
                    reasons = reasons,
                    sha256 = sha256
                )
                vtCandidateQueue.add(candidate to score)
            }

            val pct = 38 + ((idx + 1) * 42 / totalToInspect)
            onProgress(pct.coerceAtMost(80), "PASS 3/4: Auditing $appName...")
        }

        if (mutableFindings.isEmpty()) {
            onLog("  -> No trojan or dropper indicators found offline.", "#00E676")
        }

        // ------------------------------------------------------------------
        // PASS 4: VPN Check + Optional VirusTotal API v3 Verification
        // ------------------------------------------------------------------
        onProgress(84, "PASS 4/4: Checking VPN & cloud verification...")
        onLog("", "#94A3B8")
        onLog("[PASS 4/4] Checking active VPN tunnel & VirusTotal status...", "#00E5FF")

        val vpnActive = isVpnActive()
        if (vpnActive) {
            onLog("  [i] Active VPN detected — make sure it is a VPN you turned on yourself.", "#FFAB00")
        } else {
            onLog("  -> Active VPN tunnel : None detected", "#00E676")
        }

        var vtCheckedCount = 0
        val cleanKey = vtApiKey?.trim().orEmpty()
        if (cleanKey.isNotEmpty()) {
            val allToCheck = (mutableFindings.filter { it.sha256.isNotEmpty() } +
                vtCandidateQueue.sortedByDescending { it.second }.map { it.first })
                .distinctBy { it.packageName }
                .take(4)

            if (allToCheck.isEmpty()) {
                onLog("  -> VirusTotal: No unverified sideloaded apps needed cloud check.", "#00E676")
            } else {
                onLog("  -> VirusTotal: Verifying ${allToCheck.size} APK hash(es) with 70+ AV engines...", "#00E5FF")
                for ((i, item) in allToCheck.withIndex()) {
                    onProgress(86 + (i * 3), "VirusTotal (${i + 1}/${allToCheck.size}): ${item.appName}")
                    val vt = VirusTotalClient.lookupSha256(item.sha256, cleanKey)
                    vtCheckedCount++

                    when (vt.status) {
                        VtStatus.FOUND -> {
                            val updatedReasons = item.reasons.toMutableList()
                            var updatedScore = item.riskScore
                            val summaryText: String

                            if (vt.malicious >= 3) {
                                updatedScore += 90
                                updatedReasons.add(0, "VirusTotal CONFIRMED MALWARE: ${vt.malicious}/${vt.totalEngines} security engines flagged it")
                                summaryText = "MALICIOUS (${vt.malicious}/${vt.totalEngines} engines)"
                            } else if (vt.malicious in 1..2) {
                                updatedScore += 35
                                updatedReasons.add("VirusTotal low-confidence warning (${vt.malicious}/${vt.totalEngines} engines)")
                                summaryText = "Low-confidence flag (${vt.malicious}/${vt.totalEngines} engines)"
                            } else {
                                summaryText = "Clean on VirusTotal (0/${vt.totalEngines} engines)"
                            }

                            val newLevel = when {
                                updatedScore >= 75 -> RiskLevel.CRITICAL
                                updatedScore >= 50 -> RiskLevel.HIGH
                                else -> RiskLevel.SAFE
                            }

                            val existingIdx = mutableFindings.indexOfFirst { it.packageName == item.packageName }
                            if (existingIdx >= 0) {
                                mutableFindings[existingIdx] = item.copy(
                                    riskScore = updatedScore,
                                    riskLevel = newLevel,
                                    reasons = updatedReasons,
                                    vtSummary = summaryText
                                )
                            } else if (newLevel != RiskLevel.SAFE) {
                                mutableFindings.add(
                                    item.copy(
                                        riskScore = updatedScore,
                                        riskLevel = newLevel,
                                        reasons = updatedReasons,
                                        vtSummary = summaryText
                                    )
                                )
                            }

                            val vtColor = if (vt.malicious >= 3) "#FF5252" else if (vt.malicious > 0) "#FFAB00" else "#00E676"
                            onLog("     * ${item.appName}: $summaryText", vtColor)
                        }
                        VtStatus.NOT_FOUND -> {
                            val existingIdx = mutableFindings.indexOfFirst { it.packageName == item.packageName }
                            if (existingIdx >= 0) {
                                mutableFindings[existingIdx] = item.copy(
                                    vtSummary = "Not yet in VirusTotal DB (fresh/unknown APK)"
                                )
                            }
                            onLog("     * ${item.appName}: Not in VirusTotal DB yet", "#94A3B8")
                        }
                        VtStatus.UNAUTHORIZED -> {
                            onLog("  [!] VirusTotal API key was rejected (401). Showing offline results.", "#FF5252")
                            break
                        }
                        VtStatus.RATE_LIMITED -> {
                            onLog("  [!] VirusTotal free rate limit reached. Showing results gathered so far.", "#FFAB00")
                            break
                        }
                        VtStatus.ERROR -> {
                            onLog("     * ${item.appName}: VT lookup skipped (${vt.message})", "#94A3B8")
                        }
                    }
                }
            }
        } else {
            onLog("  -> VirusTotal: Skipped (Offline Scan Mode)", "#94A3B8")
        }

        val sortedFindings = mutableFindings
            .filter { it.riskLevel != RiskLevel.SAFE }
            .sortedByDescending { it.riskScore }

        val criticalCount = sortedFindings.count { it.riskLevel == RiskLevel.CRITICAL }
        val highCount = sortedFindings.count { it.riskLevel == RiskLevel.HIGH }

        val overall = when {
            criticalCount > 0 -> RiskLevel.CRITICAL
            highCount > 0 -> RiskLevel.HIGH
            else -> RiskLevel.SAFE
        }

        val durationSec = (System.currentTimeMillis() - startMs) / 1000.0
        onLog("", "#94A3B8")
        onLog("==========================================", "#00E5FF")
        val verdictColor = when (overall) {
            RiskLevel.CRITICAL -> "#FF5252"
            RiskLevel.HIGH -> "#FF7043"
            RiskLevel.SAFE -> "#00E676"
        }
        onLog("  SCAN COMPLETE in ${String.format(Locale.US, "%.1f", durationSec)}s — VERDICT: ${overall.name}", verdictColor)
        onLog("==========================================", "#00E5FF")
        onProgress(100, "Scan Complete")
        delay(220)

        return ScanSummary(
            totalUserApps = userPackages.size,
            sideloadedCount = sideloadedPackages.size,
            whitelistedCount = whitelistedCount,
            activeAccessibilityCount = activeAccessibilityPkgs.size,
            vpnActive = vpnActive,
            criticalCount = criticalCount,
            highCount = highCount,
            overallVerdict = overall,
            findings = sortedFindings,
            scanDurationSec = durationSec,
            vtCheckedCount = vtCheckedCount
        )
    }

    private fun isWhitelistedPackage(pkgName: String): Boolean {
        val lower = pkgName.lowercase(Locale.US)
        return TRUSTED_PACKAGE_PREFIXES.any { lower == it || lower.startsWith(it) }
    }

    private fun checkScamLureImpersonation(appName: String, pkgName: String, isSideloaded: Boolean): String? {
        if (!isSideloaded) return null
        val nameLower = appName.lowercase(Locale.US)
        val pkgLower = pkgName.lowercase(Locale.US)
        for (rule in SCAM_LURE_RULES) {
            if (nameLower.contains(rule.keyword) || pkgLower.contains(rule.keyword.replace(" ", ""))) {
                val isOfficial = rule.officialPrefixes.any { pkgLower.startsWith(it.lowercase(Locale.US)) }
                if (!isOfficial) {
                    return "Fake app lure: pretends to be (${appName}) but was installed outside Play Store with unofficial package ($pkgName)"
                }
            }
        }
        return null
    }

    private data class ApkForensicResult(
        val addedScore: Int,
        val findings: List<String>,
        val looksLikePatchedMod: Boolean
    )

    private fun inspectApkFile(
        sourcePath: String,
        isSideloaded: Boolean,
        isWhitelisted: Boolean,
        hasDropperPerms: Boolean
    ): ApkForensicResult {
        var score = 0
        val notes = mutableListOf<String>()
        var detectedModSignature = false

        try {
            ZipFile(sourcePath).use { zip ->
                // Check if APK contains Morphe or ReVanced patch metadata (so user-renamed Morphe apps stay whitelisted)
                if (zip.getEntry("assets/morphe/") != null ||
                    zip.getEntry("assets/revanced/") != null ||
                    zip.getEntry("META-INF/MORPHE.SF") != null ||
                    zip.getEntry("META-INF/REVANCED.SF") != null
                ) {
                    detectedModSignature = true
                }

                // 1. Check AndroidManifest.xml for intentional AXML corruption (anti-apktool banking dropper evasion)
                val manifestEntry = zip.getEntry("AndroidManifest.xml")
                if (manifestEntry != null && isSideloaded && !isWhitelisted) {
                    val manifestBytes = zip.getInputStream(manifestEntry).use { it.readBytes() }
                    if (isAxmlMalformed(manifestBytes)) {
                        score += 55
                        notes.add("Corrupted AndroidManifest.xml structure (anti-analysis evasion used by banking droppers)")
                    }
                }

                var foundDisguisedImage = false
                var foundEncryptedAsset = false
                var foundEmbeddedApk = false
                var foundSvcGuard = false

                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val nameLower = entry.name.lowercase(Locale.US)

                    // Check DEX files for high-confidence banking trojan markers (SvcGuard) & Morphe patch class markers
                    if (nameLower.startsWith("classes") && nameLower.endsWith(".dex") && entry.size <= 16_000_000L) {
                        if (!foundSvcGuard && streamContainsMarker(zip, entry, TROJAN_DEX_MARKERS)) {
                            foundSvcGuard = true
                            score += 80
                            notes.add("Confirmed banking trojan background service (SvcGuard) found inside app code")
                        }
                        if (!detectedModSignature && isSideloaded && streamContainsMarker(zip, entry, listOf("Lapp/morphe/", "Lapp/revanced/"))) {
                            detectedModSignature = true
                        }
                    }

                    // Skip asset heuristics for trusted/modded apps
                    if (!isSideloaded || isWhitelisted || detectedModSignature) continue

                    // Check assets/ for real hidden APKs, disguised fake images, or encrypted dropper blobs
                    if (nameLower.startsWith("assets/") && entry.size >= 32_768L) {
                        if (SAFE_ASSET_FOLDERS.any { nameLower.startsWith(it) }) continue

                        val sample = readSampleBytes(zip, entry, 131_072)
                        if (sample.size < 16) continue

                        val isZipHeader = sample[0] == 0x50.toByte() &&
                            sample[1] == 0x4B.toByte() &&
                            sample[2] == 0x03.toByte() &&
                            sample[3] == 0x04.toByte()

                        // Only flag ZIP inside assets if it ACTUALLY contains an Android APK (AndroidManifest.xml or classes.dex)!
                        if (isZipHeader) {
                            if (!foundEmbeddedApk && zipEntryContainsAndroidApk(zip, entry)) {
                                foundEmbeddedApk = true
                                score += 75
                                notes.add("Hidden Stage-2 APK payload embedded inside assets (${entry.name})")
                            }
                            // Do NOT double-count normal ZIP asset bundles (like Chaquopy/Python) as encrypted blobs!
                            continue
                        }

                        val entropy = shannonEntropy(sample)
                        val ext = nameLower.substringAfterLast('/', "").let { fn ->
                            val dot = fn.lastIndexOf('.')
                            if (dot >= 0) fn.substring(dot) else ""
                        }

                        // Disguised image extension whose header isn't a real image + high entropy
                        if (!foundDisguisedImage && IMAGE_EXTENSIONS.contains(ext) && !hasValidImageMagic(sample) && entropy >= 7.90) {
                            foundDisguisedImage = true
                            score += 55
                            notes.add(
                                "Disguised encrypted payload pretending to be an image (${entry.name}, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0)"
                            )
                        } else if (!foundEncryptedAsset && hasDropperPerms && !SKIP_ENTROPY_EXTENSIONS.contains(ext) && entropy >= 7.96) {
                            foundEncryptedAsset = true
                            score += 40
                            notes.add(
                                "High-entropy encrypted dropper payload inside assets (${entry.name}, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0)"
                            )
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Skip unreadable APKs safely
        }

        // If SvcGuard was found, never allow mod marker to hide it!
        val effectiveMod = detectedModSignature && notes.none { it.contains("SvcGuard") }
        return ApkForensicResult(score, notes, effectiveMod)
    }

    private fun zipEntryContainsAndroidApk(outerZip: ZipFile, innerEntry: ZipEntry): Boolean {
        return try {
            var hasManifest = false
            var hasDex = false
            ZipInputStream(outerZip.getInputStream(innerEntry)).use { zis ->
                var count = 0
                while (count < 400) {
                    val sub = zis.nextEntry ?: break
                    val subName = sub.name
                    if (subName == "AndroidManifest.xml") hasManifest = true
                    if (subName == "classes.dex") hasDex = true
                    if (hasManifest || hasDex) return true
                    count++
                }
            }
            false
        } catch (_: Exception) {
            false
        }
    }

    private fun isAxmlMalformed(bytes: ByteArray): Boolean {
        if (bytes.size < 16) return true
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val resType = buf.short.toInt() and 0xFFFF
        val headerSize = buf.short.toInt() and 0xFFFF
        val declaredSize = buf.int.toLong() and 0xFFFFFFFFL

        if (resType != 0x0003) return true
        if (headerSize != 0x0008) return true
        if (declaredSize < 16 || declaredSize > bytes.size + 1024L) return true

        val nextType = buf.short.toInt() and 0xFFFF
        if (nextType != 0x0001 && nextType != 0x0180) return true
        return false
    }

    private fun hasValidImageMagic(b: ByteArray): Boolean {
        if (b.size < 12) return false
        if (b[0] == 0x89.toByte() && b[1] == 0x50.toByte() && b[2] == 0x4E.toByte() && b[3] == 0x47.toByte()) return true
        if (b[0] == 0xFF.toByte() && b[1] == 0xD8.toByte() && b[2] == 0xFF.toByte()) return true
        if (b[0] == 0x47.toByte() && b[1] == 0x49.toByte() && b[2] == 0x46.toByte() && b[3] == 0x38.toByte()) return true
        if (b[0] == 0x52.toByte() && b[1] == 0x49.toByte() && b[2] == 0x46.toByte() && b[3] == 0x46.toByte() &&
            b[8] == 0x57.toByte() && b[9] == 0x45.toByte() && b[10] == 0x42.toByte() && b[11] == 0x50.toByte()
        ) return true
        return false
    }

    private fun shannonEntropy(data: ByteArray): Double {
        if (data.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (byte in data) {
            counts[byte.toInt() and 0xFF]++
        }
        var entropy = 0.0
        val len = data.size.toDouble()
        for (c in counts) {
            if (c > 0) {
                val p = c / len
                entropy -= p * (ln(p) / ln(2.0))
            }
        }
        return entropy
    }

    private fun readSampleBytes(zip: ZipFile, entry: ZipEntry, maxBytes: Int): ByteArray {
        zip.getInputStream(entry).use { input ->
            val buf = ByteArray(maxBytes)
            var total = 0
            while (total < maxBytes) {
                val read = input.read(buf, total, maxBytes - total)
                if (read <= 0) break
                total += read
            }
            return if (total == maxBytes) buf else buf.copyOf(total)
        }
    }

    private fun streamContainsMarker(zip: ZipFile, entry: ZipEntry, markers: List<String>): Boolean {
        val markerBytes = markers.map { it.toByteArray(Charsets.US_ASCII) }
        val maxLen = markerBytes.maxOfOrNull { it.size } ?: return false
        val chunkSize = 65_536
        val buffer = ByteArray(chunkSize + maxLen)
        var carry = 0

        zip.getInputStream(entry).use { input ->
            while (true) {
                val read = input.read(buffer, carry, chunkSize)
                if (read <= 0) break
                val total = carry + read
                for (needle in markerBytes) {
                    if (indexOfBytes(buffer, total, needle) >= 0) {
                        return true
                    }
                }
                carry = minOf(maxLen - 1, total)
                if (carry > 0) {
                    System.arraycopy(buffer, total - carry, buffer, 0, carry)
                }
            }
        }
        return false
    }

    private fun indexOfBytes(haystack: ByteArray, length: Int, needle: ByteArray): Int {
        if (needle.isEmpty() || length < needle.size) return -1
        val limit = length - needle.size
        outer@ for (i in 0..limit) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun checkSigningCert(pkg: PackageInfo): String? {
        try {
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pkg.signingInfo ?: return null
                if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
            } else {
                @Suppress("DEPRECATION")
                pkg.signatures
            } ?: return null

            val md = MessageDigest.getInstance("SHA-256")
            val cf = CertificateFactory.getInstance("X.509")

            for (sig in signatures) {
                val raw = sig.toByteArray()
                val shaHex = md.digest(raw).joinToString("") { "%02X".format(it) }
                if (shaHex == AOSP_TESTKEY_SHA256) {
                    return "Signed with generic public Android test key (commonly used by fake banking trojan APKs)"
                }
                val cert = cf.generateCertificate(ByteArrayInputStream(raw)) as? X509Certificate
                val subject = cert?.subjectX500Principal?.name.orEmpty()
                if (subject.contains("CN=Android Debug", ignoreCase = true)) {
                    return "Signed with a generic Android Debug certificate"
                }
            }
        } catch (_: Exception) {
            // Ignore malformed cert errors
        }
        return null
    }

    private fun computeFileSha256(file: File): String {
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { fis ->
                val buf = ByteArray(65_536)
                while (true) {
                    val read = fis.read(buf)
                    if (read <= 0) break
                    md.update(buf, 0, read)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }

    private fun getActiveAccessibilityPackages(): Set<String> {
        val result = mutableSetOf<String>()
        try {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            val enabled = am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                ?: emptyList()
            for (svc in enabled) {
                val pkg = svc.resolveInfo?.serviceInfo?.packageName
                if (!pkg.isNullOrBlank()) {
                    result.add(pkg)
                }
            }
        } catch (_: Exception) {
            // Safe fallback
        }
        return result
    }

    private fun isVpnActive(): Boolean {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return false
            val active = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Exception) {
            false
        }
    }

    @Suppress("DEPRECATION")
    private fun getInstalledPackagesCompat(pm: PackageManager): List<PackageInfo> {
        val flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                PackageManager.GET_SIGNATURES
            }

        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getInstalledPackages(flags)
        }
    }

    @Suppress("DEPRECATION")
    private fun getInstallerPackageCompat(pm: PackageManager, pkgName: String): String? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(pkgName).installingPackageName
            } else {
                pm.getInstallerPackageName(pkgName)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun friendlyInstallerName(installerPkg: String?): String {
        return when (installerPkg) {
            null, "" -> "Unknown / Sideloaded APK"
            "com.android.vending" -> "Google Play Store"
            "com.sec.android.app.samsungapps" -> "Samsung Galaxy Store"
            "com.whatsapp", "com.whatsapp.w4b" -> "WhatsApp (Sideloaded)"
            "org.telegram.messenger", "org.telegram.messenger.web" -> "Telegram (Sideloaded)"
            "com.android.chrome" -> "Chrome Browser (Sideloaded)"
            "com.google.android.packageinstaller", "com.android.packageinstaller" -> "Manual APK Install (Sideloaded)"
            else -> "Sideloaded via $installerPkg"
        }
    }
}
