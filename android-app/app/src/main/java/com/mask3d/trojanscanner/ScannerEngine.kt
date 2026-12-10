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
        private val SYSTEM_PARTITION_PREFIXES = listOf(
            "/system/",
            "/system_ext/",
            "/product/",
            "/vendor/",
            "/odm/",
            "/apex/",
            "/oem/",
            "/cust/",
            "/preload/",
            "/my_"
        )

        private val TRUSTED_INSTALLERS = setOf(
            "com.android.vending",
            "com.google.android.feedback",
            "com.google.android.packageinstaller.managed",
            "com.oplus.sau",
            "com.oplus.ota",
            "com.oplus.romupdate",
            "com.heytap.market",
            "com.oppo.market",
            "com.oneplus.appmarket",
            "com.nearme.gamecenter",
            "com.xiaomi.mipicks",
            "com.xiaomi.discover",
            "com.xiaomi.market",
            "com.miui.global.packageinstaller.system",
            "com.miui.rom",
            "com.sec.android.app.samsungapps",
            "com.sec.android.preloadinstaller",
            "com.samsung.android.app.omcagent",
            "com.samsung.android.scloud",
            "com.vivo.appstore",
            "com.bbk.appstore",
            "com.iqoo.secure",
            "com.vivo.easyshare",
            "com.huawei.appmarket",
            "com.hihonor.appmarket",
            "com.motorola.ccc.ota",
            "com.nothing.updater",
            "com.transsion.phoenix",
            "com.transsion.plat.appupdate",
            "com.amazon.venezia"
        )

        private val MANUFACTURER_OEM_PREFIXES: Map<List<String>, List<String>> = mapOf(
            listOf("oneplus", "oppo", "realme") to listOf(
                "com.oneplus.", "com.oplus.", "com.oppo.", "com.coloros.",
                "com.heytap.", "com.realme.", "com.nearme.", "com.finshell.", "net.oneplus."
            ),
            listOf("xiaomi", "redmi", "poco") to listOf(
                "com.miui.", "com.xiaomi.", "com.mi.", "com.redmi.", "com.poco.",
                "com.milink.", "com.mfashiongallery.", "com.duokan."
            ),
            listOf("samsung") to listOf(
                "com.samsung.", "com.sec.android.", "com.sec.app.", "com.osp.app.signin"
            ),
            listOf("vivo", "iqoo") to listOf(
                "com.vivo.", "com.bbk.", "com.iqoo."
            ),
            listOf("google") to listOf(
                "com.google.android."
            ),
            listOf("nothing", "cmf") to listOf(
                "com.nothing."
            ),
            listOf("motorola", "lenovo") to listOf(
                "com.motorola.", "com.lenovo."
            ),
            listOf("huawei", "honor") to listOf(
                "com.huawei.", "com.hihonor."
            ),
            listOf("tecno", "infinix", "itel", "transsion") to listOf(
                "com.transsion.", "com.tecno.", "com.infinix.", "com.itel.", "com.rlk."
            ),
            listOf("asus") to listOf(
                "com.asus."
            ),
            listOf("sony") to listOf(
                "com.sonymobile.", "com.sonyericsson.", "com.sony."
            ),
            listOf("nokia", "hmd") to listOf(
                "com.hmdglobal.", "com.evenwell."
            ),
            listOf("lava", "micromax") to listOf(
                "com.lava."
            )
        )

        private val TRUSTED_PACKAGE_PREFIXES = listOf(
            "app.morphe.",
            "app.revanced.",
            "com.mgoogle.android.gms",
            "org.microg.",
            "com.termux",
            "com.radolyn.ayugram",
            "org.telegram.messenger",
            "org.thunderdog.challegram",
            "org.fdroid.",
            "com.aurora.",
            "dev.imranr.obtainium",
            "moe.shizuku.",
            "com.liskovsoft.",
            "eu.sisik.hackendebug",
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

        private const val AOSP_TESTKEY_SHA256 =
            "A40DA80A59D170CAA950CF15C18C454D47A39B26989D8B640ECD745BA71BF5DC"

        private val IMAGE_EXTENSIONS = setOf(".png", ".jpg", ".jpeg", ".webp", ".gif")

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
        val cleanKey = vtApiKey?.trim().orEmpty()
        val vtEnabled = cleanKey.isNotEmpty()

        onProgress(5, "PASS 1/4: Identifying system & OEM keys...")
        onLog("==========================================", "#00E5FF")
        onLog("  ANDROID TROJAN & DROPPER SCANNER v1.3.2", "#00E5FF")
        onLog("  Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE})", "#94A3B8")
        onLog("  Mode  : ${if (vtEnabled) "Offline Forensics + VirusTotal API v3" else "100% Offline Forensics"}", "#94A3B8")
        onLog("==========================================", "#00E5FF")
        delay(150)

        // ------------------------------------------------------------------
        // PASS 1: Harvest genuine OEM system signing certs + classify user apps
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 1/4] Verifying OEM system keys & inventorying installed apps...", "#00E5FF")

        val allPackages = getInstalledPackagesCompat(pm)

        val systemCertSha256Set = mutableSetOf<String>()
        for (pkg in allPackages) {
            val appInfo = pkg.applicationInfo ?: continue
            if (isCoreSystemApp(appInfo)) {
                val certs = getCertFingerprints(pkg)
                for (cert in certs) {
                    if (!cert.isTestOrDebug) {
                        systemCertSha256Set.add(cert.sha256)
                    }
                }
            }
        }

        val deviceOemPrefixes = getCurrentDeviceOemPrefixes()
        val userPackages = mutableListOf<PackageInfo>()
        var oemSkippedCount = 0

        for (pkg in allPackages) {
            val appInfo = pkg.applicationInfo ?: continue
            val pkgName = pkg.packageName
            if (pkgName == context.packageName) continue

            if (isCoreSystemApp(appInfo)) {
                continue
            }

            val certs = getCertFingerprints(pkg)
            val isPlatformSigned = try {
                pm.checkSignatures("android", pkgName) == PackageManager.SIGNATURE_MATCH
            } catch (_: Exception) {
                false
            }
            val matchesSystemCert = certs.any { !it.isTestOrDebug && systemCertSha256Set.contains(it.sha256) }

            if (isPlatformSigned || matchesSystemCert) {
                oemSkippedCount++
                continue
            }

            val installer = getInstallerPackageCompat(pm, pkgName)
            val hasTestKey = certs.any { it.isTestOrDebug }
            if (!hasTestKey && isManufacturerPreloadApp(pkgName, installer, deviceOemPrefixes)) {
                oemSkippedCount++
                continue
            }

            userPackages.add(pkg)
        }

        val sideloadedPackages = mutableSetOf<String>()
        val installerMap = mutableMapOf<String, String>()
        val scannedUserAppNames = mutableListOf<String>()
        var whitelistedCount = 0

        for (pkg in userPackages) {
            val appInfo = pkg.applicationInfo
            val label = if (appInfo != null) {
                try { pm.getApplicationLabel(appInfo).toString() } catch (_: Exception) { pkg.packageName }
            } else {
                pkg.packageName
            }
            val installer = getInstallerPackageCompat(pm, pkg.packageName)
            val isTrustedStore = installer != null && TRUSTED_INSTALLERS.contains(installer)
            if (!isTrustedStore) {
                sideloadedPackages.add(pkg.packageName)
            }
            if (isWhitelistedPackage(pkg.packageName)) {
                whitelistedCount++
            }
            val friendly = friendlyInstallerName(installer)
            installerMap[pkg.packageName] = friendly
            scannedUserAppNames.add("$label (${pkg.packageName}) [$friendly]")
        }

        onLog("  > Total packages checked    : ${allPackages.size}", "#E2E8F0")
        onLog("  > OEM system certs verified : ${systemCertSha256Set.size} keys", "#00E676")
        if (oemSkippedCount > 0) {
            onLog("  > Preloaded OEM apps skipped: $oemSkippedCount (verified system/vendor)", "#00E676")
        }
        onLog("  > User apps audited         : ${userPackages.size}", "#E2E8F0")
        onLog("  > Store verified user apps  : ${userPackages.size - sideloadedPackages.size}", "#00E676")
        onLog("  > Sideloaded user apps      : ${sideloadedPackages.size}", "#FFAB00")
        if (whitelistedCount > 0) {
            onLog("  > Trusted mods or FOSS      : $whitelistedCount (Morphe, ReVanced, FOSS)", "#00E676")
        }

        onProgress(20, "PASS 2/4: Checking active Accessibility hooks...")
        delay(150)

        // ------------------------------------------------------------------
        // PASS 2: Active Accessibility Services Audit
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 2/4] Auditing active Accessibility services & hidden hooks...", "#00E5FF")

        val activeAccessibilityPkgs = getActiveAccessibilityPackages()
        if (activeAccessibilityPkgs.isEmpty()) {
            onLog("  > Active Accessibility services: NONE", "#00E676")
        } else {
            onLog("  > Active Accessibility services: ${activeAccessibilityPkgs.size}", "#FFAB00")
            for (accPkg in activeAccessibilityPkgs) {
                val tag = when {
                    isWhitelistedPackage(accPkg) -> "Trusted"
                    sideloadedPackages.contains(accPkg) -> "SIDELOADED!"
                    else -> "Store / System"
                }
                val col = if (tag == "SIDELOADED!") "#FF5252" else "#CBD5E1"
                onLog("     * $accPkg [$tag]", col)
            }
        }
        onProgress(35, "PASS 3/4: Deep APK forensic inspection...")
        delay(150)

        // ------------------------------------------------------------------
        // PASS 3: Deep Forensic Inspection + Per-App Logging
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 3/4] Running deep APK forensics on user & sideloaded apps...", "#00E5FF")
        onLog("  > Parts inspected per APK: AndroidManifest.xml (AXML), classes.dex (SvcGuard), assets/ (entropy & nested APKs), signing cert, permissions & lure names", "#94A3B8")

        val auditedMap = mutableMapOf<String, AppFinding>()
        val vtPriorityCandidates = mutableListOf<Pair<AppFinding, Int>>()
        val totalToInspect = userPackages.size.coerceAtLeast(1)

        val allRelevantPackages = (userPackages + allPackages.filter { pkg ->
            pkg.packageName != context.packageName &&
                activeAccessibilityPkgs.contains(pkg.packageName) &&
                userPackages.none { it.packageName == pkg.packageName }
        })

        var deepApkScannedCount = 0

        allRelevantPackages.forEachIndexed { idx, pkg ->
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

            if (!isSideloaded && !hasActiveAcc) {
                return@forEachIndexed
            }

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

            var score = 0
            val reasons = mutableListOf<String>()

            var sha256 = ""
            var isMorpheOrRevancedPatched = isWhitelisted
            val sourceDir = appInfo.sourceDir
            var apkForensics = ApkForensicResult(0, emptyList(), false, 0, 0)

            if (!sourceDir.isNullOrBlank() && File(sourceDir).canRead()) {
                deepApkScannedCount++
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

            score += apkForensics.addedScore
            reasons.addAll(apkForensics.findings)

            if (!isMorpheOrRevancedPatched) {
                if (isSideloaded && hasActiveAcc) {
                    score += 75
                    reasons.add("ACTIVE Accessibility Service ON on a sideloaded app (can read screen and steal bank OTPs)")
                }

                val lureWarning = checkScamLureImpersonation(appName, pkgName, isSideloaded)
                if (lureWarning != null) {
                    score += 55
                    reasons.add(lureWarning)
                }

                if (isSideloaded && hasSmsPerm && hasInternet) {
                    score += 40
                    reasons.add("Sideloaded app requests SMS and Internet access (can silently forward bank OTPs)")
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
                    reasons.add("Sideloaded app combines Device Admin with install or Accessibility hooks")
                }

                val certIssue = checkSigningCert(pkg)
                if (certIssue != null && isSideloaded) {
                    val hasRiskyBehavior = hasSmsPerm || declaresAccService || declaresDeviceAdmin ||
                        (hasInstallPerm && hasQueryAll) || score > 0
                    if (hasRiskyBehavior) {
                        score += 35
                        reasons.add(certIssue)
                    }
                }

                if (isSideloaded && hasInstallPerm && hasQueryAll && score >= 35) {
                    score += 15
                    reasons.add("Also holds Stage 1 Dropper permissions (can scan banking apps and install hidden APKs)")
                }
            }

            // Compute SHA256 whenever VirusTotal mode is active on sideloaded apps, or on flagged apps
            if ((score >= 50 || (vtEnabled && isSideloaded)) && !sourceDir.isNullOrBlank() && File(sourceDir).canRead()) {
                sha256 = computeFileSha256(File(sourceDir))
            }

            val level = when {
                score >= 75 -> RiskLevel.CRITICAL
                score >= 50 -> RiskLevel.HIGH
                else -> RiskLevel.SAFE
            }

            val badgeType = when {
                level == RiskLevel.CRITICAL -> AppBadgeType.TROJAN_RISK
                level == RiskLevel.HIGH -> AppBadgeType.SUSPICIOUS
                hasActiveAcc -> AppBadgeType.ACCESSIBILITY_ACTIVE
                isMorpheOrRevancedPatched -> AppBadgeType.TRUSTED_MOD
                else -> AppBadgeType.SIDELOADED
            }

            val displayReasons = if (reasons.isNotEmpty()) {
                reasons
            } else if (hasActiveAcc) {
                listOf("Accessibility Service is currently ON for this app. Tap Uninstall to open App Info or review in Accessibility Settings.")
            } else if (isMorpheOrRevancedPatched) {
                listOf("Installed outside Play Store, verified as a trusted open source or patched app. No trojan hooks detected.")
            } else {
                listOf("Installed outside Play Store. No banking trojan hooks or dropper payloads detected.")
            }

            val item = AppFinding(
                appName = appName,
                packageName = pkgName,
                installerLabel = installerMap[pkgName] ?: "Official Store / System",
                isSideloaded = isSideloaded,
                isWhitelisted = isMorpheOrRevancedPatched,
                hasActiveAccessibility = hasActiveAcc,
                riskScore = score,
                riskLevel = level,
                badgeType = badgeType,
                reasons = displayReasons,
                sha256 = sha256
            )

            auditedMap[pkgName] = item

            // Log every inspected sideloaded or accessibility app so the user sees what was actually scanned
            val partsNote = "DEX:${apkForensics.dexCount}, Assets:${apkForensics.assetsChecked}"
            if (level != RiskLevel.SAFE) {
                val color = if (level == RiskLevel.CRITICAL) "#FF5252" else "#FF7043"
                onLog("  [${level.name}] $appName ($pkgName) | Score: $score | $partsNote", color)
            } else {
                val statusTag = if (isMorpheOrRevancedPatched) "CLEAN/TRUSTED" else "CLEAN"
                onLog("  [$statusTag] $appName ($pkgName) | $partsNote", "#94A3B8")
            }

            if (vtEnabled && sha256.isNotEmpty()) {
                val vtRank = score +
                    (if (!isMorpheOrRevancedPatched) 20 else 0) +
                    (if (hasSmsPerm || declaresAccService || declaresDeviceAdmin) 15 else 0) +
                    (if (hasInstallPerm && hasQueryAll) 10 else 0)
                vtPriorityCandidates.add(item to vtRank)
            }

            val pct = 35 + (((idx + 1).coerceAtMost(totalToInspect)) * 43 / totalToInspect)
            onProgress(pct.coerceAtMost(78), "PASS 3/4: Auditing $appName...")
        }

        onLog("  > Deep APK archives unpacked & checked: $deepApkScannedCount", "#00E676")
        if (auditedMap.values.none { it.riskLevel != RiskLevel.SAFE }) {
            onLog("  > Offline forensic verdict: 0 trojan or dropper indicators found.", "#00E676")
        }

        // ------------------------------------------------------------------
        // PASS 4: VPN Check + VirusTotal API v3 Verification (Always connects when key provided)
        // ------------------------------------------------------------------
        onProgress(80, "PASS 4/4: Checking VPN & VirusTotal API...")
        onLog("", "#94A3B8")
        onLog("[PASS 4/4] Checking active VPN tunnel & VirusTotal API v3...", "#00E5FF")

        val vpnActive = isVpnActive()
        if (vpnActive) {
            onLog("  [i] Active VPN detected. Make sure it is a VPN you enabled yourself.", "#FFAB00")
        } else {
            onLog("  > Active VPN tunnel : None detected", "#00E676")
        }

        val vtRecords = mutableListOf<VtCheckRecord>()
        var vtCheckedCount = 0
        var vtConnectionStatus = "OFFLINE MODE (VirusTotal not used)"

        if (vtEnabled) {
            // Pick up to 4 APKs (free VirusTotal public API allows 4 lookups/minute)
            val allToCheck = vtPriorityCandidates
                .sortedByDescending { it.second }
                .map { it.first }
                .distinctBy { it.packageName }
                .take(4)
                .toMutableList()

            // Fallback: if 0 sideloaded apps exist on the phone, still verify VT API with 1 user app hash
            if (allToCheck.isEmpty() && userPackages.isNotEmpty()) {
                val samplePkg = userPackages.firstOrNull { !it.applicationInfo?.sourceDir.isNullOrBlank() }
                val sampleInfo = samplePkg?.applicationInfo
                if (samplePkg != null && sampleInfo != null && File(sampleInfo.sourceDir).canRead()) {
                    val sampleHash = computeFileSha256(File(sampleInfo.sourceDir))
                    if (sampleHash.isNotEmpty()) {
                        val sampleName = try { pm.getApplicationLabel(sampleInfo).toString() } catch (_: Exception) { samplePkg.packageName }
                        allToCheck.add(
                            AppFinding(
                                appName = sampleName,
                                packageName = samplePkg.packageName,
                                installerLabel = installerMap[samplePkg.packageName] ?: "Official Store",
                                isSideloaded = false,
                                isWhitelisted = false,
                                hasActiveAccessibility = false,
                                riskScore = 0,
                                riskLevel = RiskLevel.SAFE,
                                badgeType = AppBadgeType.TRUSTED_MOD,
                                reasons = listOf("Verified store app used for VirusTotal API connectivity test."),
                                sha256 = sampleHash
                            )
                        )
                    }
                }
            }

            if (allToCheck.isEmpty()) {
                vtConnectionStatus = "SKIPPED (no readable APK files available to hash)"
                onLog("  > VirusTotal API v3: $vtConnectionStatus", "#FFAB00")
            } else {
                onLog("  > Connecting to VirusTotal API v3 (https://www.virustotal.com/api/v3/files/)...", "#00E5FF")
                onLog("  > Submitting ${allToCheck.size} APK SHA256 hash(es) (free API cap: 4 per scan, no APK files uploaded)...", "#94A3B8")

                var anyConnected = false
                var authFailed = false
                var rateLimited = false
                var networkFailed = false

                for ((i, item) in allToCheck.withIndex()) {
                    onProgress(82 + (i * 4), "VirusTotal (${i + 1}/${allToCheck.size}): ${item.appName}")
                    val vt = VirusTotalClient.lookupSha256(item.sha256, cleanKey)
                    vtCheckedCount++

                    when (vt.status) {
                        VtStatus.FOUND -> {
                            anyConnected = true
                            val updatedReasons = item.reasons.toMutableList()
                            var updatedScore = item.riskScore
                            val summaryText: String

                            if (vt.malicious >= 3) {
                                updatedScore += 90
                                updatedReasons.add(0, "VirusTotal CONFIRMED MALWARE: ${vt.malicious}/${vt.totalEngines} security engines flagged it")
                                summaryText = "MALICIOUS (${vt.malicious}/${vt.totalEngines} engines)"
                            } else if (vt.malicious in 1..2) {
                                updatedScore += 35
                                updatedReasons.add("VirusTotal low confidence warning (${vt.malicious}/${vt.totalEngines} engines)")
                                summaryText = "Low confidence flag (${vt.malicious}/${vt.totalEngines} engines)"
                            } else {
                                summaryText = "Clean on VirusTotal (0/${vt.totalEngines} engines)"
                            }

                            val newLevel = when {
                                updatedScore >= 75 -> RiskLevel.CRITICAL
                                updatedScore >= 50 -> RiskLevel.HIGH
                                else -> RiskLevel.SAFE
                            }
                            val newBadge = when {
                                newLevel == RiskLevel.CRITICAL -> AppBadgeType.TROJAN_RISK
                                newLevel == RiskLevel.HIGH -> AppBadgeType.SUSPICIOUS
                                else -> item.badgeType
                            }

                            if (auditedMap.containsKey(item.packageName)) {
                                auditedMap[item.packageName] = item.copy(
                                    riskScore = updatedScore,
                                    riskLevel = newLevel,
                                    badgeType = newBadge,
                                    reasons = updatedReasons,
                                    vtSummary = summaryText
                                )
                            }

                            vtRecords.add(
                                VtCheckRecord(
                                    appName = item.appName,
                                    packageName = item.packageName,
                                    sha256 = item.sha256,
                                    httpCode = vt.httpCode,
                                    statusLabel = "FOUND (HTTP 200)",
                                    malicious = vt.malicious,
                                    suspicious = vt.suspicious,
                                    harmless = vt.harmless,
                                    undetected = vt.undetected,
                                    totalEngines = vt.totalEngines,
                                    flaggedVendors = vt.flaggedVendors,
                                    detailMessage = vt.message
                                )
                            )

                            val vtColor = if (vt.malicious >= 3) "#FF5252" else if (vt.malicious > 0) "#FFAB00" else "#00E676"
                            onLog("     * [HTTP 200] ${item.appName} (${item.packageName})", vtColor)
                            onLog("       SHA256 : ${item.sha256}", "#94A3B8")
                            onLog("       Result : ${vt.message}", vtColor)
                            if (vt.flaggedVendors.isNotEmpty()) {
                                onLog("       Flagged: ${vt.flaggedVendors.take(5).joinToString(", ")}", "#FFAB00")
                            }
                        }
                        VtStatus.NOT_FOUND -> {
                            anyConnected = true
                            val notFoundSummary = "Connected (HTTP 404: hash not yet in VirusTotal DB)"
                            if (auditedMap.containsKey(item.packageName)) {
                                auditedMap[item.packageName] = item.copy(vtSummary = notFoundSummary)
                            }
                            vtRecords.add(
                                VtCheckRecord(
                                    appName = item.appName,
                                    packageName = item.packageName,
                                    sha256 = item.sha256,
                                    httpCode = vt.httpCode,
                                    statusLabel = "NOT IN DB (HTTP 404)",
                                    malicious = 0,
                                    suspicious = 0,
                                    harmless = 0,
                                    undetected = 0,
                                    totalEngines = 0,
                                    flaggedVendors = emptyList(),
                                    detailMessage = "Hash not yet indexed in VirusTotal database"
                                )
                            )
                            onLog("     * [HTTP 404] ${item.appName} (${item.packageName})", "#00E5FF")
                            onLog("       SHA256 : ${item.sha256}", "#94A3B8")
                            onLog("       Result : Connected OK, hash not yet in VirusTotal database", "#94A3B8")
                        }
                        VtStatus.UNAUTHORIZED -> {
                            authFailed = true
                            vtRecords.add(
                                VtCheckRecord(
                                    appName = item.appName,
                                    packageName = item.packageName,
                                    sha256 = item.sha256,
                                    httpCode = vt.httpCode,
                                    statusLabel = "AUTH FAILED (HTTP ${vt.httpCode})",
                                    malicious = 0,
                                    suspicious = 0,
                                    harmless = 0,
                                    undetected = 0,
                                    totalEngines = 0,
                                    flaggedVendors = emptyList(),
                                    detailMessage = vt.message
                                )
                            )
                            onLog("  [!] VirusTotal API key rejected (HTTP ${vt.httpCode}). Showing offline results.", "#FF5252")
                            break
                        }
                        VtStatus.RATE_LIMITED -> {
                            anyConnected = true
                            rateLimited = true
                            vtRecords.add(
                                VtCheckRecord(
                                    appName = item.appName,
                                    packageName = item.packageName,
                                    sha256 = item.sha256,
                                    httpCode = vt.httpCode,
                                    statusLabel = "RATE LIMITED (HTTP 429)",
                                    malicious = 0,
                                    suspicious = 0,
                                    harmless = 0,
                                    undetected = 0,
                                    totalEngines = 0,
                                    flaggedVendors = emptyList(),
                                    detailMessage = vt.message
                                )
                            )
                            onLog("  [!] VirusTotal free rate limit reached (HTTP 429). Showing results gathered so far.", "#FFAB00")
                            break
                        }
                        VtStatus.ERROR -> {
                            networkFailed = true
                            vtRecords.add(
                                VtCheckRecord(
                                    appName = item.appName,
                                    packageName = item.packageName,
                                    sha256 = item.sha256,
                                    httpCode = vt.httpCode,
                                    statusLabel = "ERROR (HTTP ${vt.httpCode})",
                                    malicious = 0,
                                    suspicious = 0,
                                    harmless = 0,
                                    undetected = 0,
                                    totalEngines = 0,
                                    flaggedVendors = emptyList(),
                                    detailMessage = vt.message
                                )
                            )
                            onLog("     * [ERROR] ${item.appName}: ${vt.message}", "#FF5252")
                        }
                    }
                }

                vtConnectionStatus = when {
                    authFailed -> "AUTH FAILED (Invalid VirusTotal API key)"
                    anyConnected && rateLimited -> "CONNECTED (Rate limit reached after $vtCheckedCount lookups)"
                    anyConnected -> "CONNECTED to VirusTotal API v3 ($vtCheckedCount APK hashes checked)"
                    networkFailed -> "CONNECTION FAILED (Check internet access)"
                    else -> "CONNECTED ($vtCheckedCount lookups completed)"
                }
                val statusCol = if (anyConnected) "#00E676" else "#FF5252"
                onLog("  > VirusTotal API status: $vtConnectionStatus", statusCol)
            }
        } else {
            onLog("  > VirusTotal API v3: Skipped (Offline Scan Mode)", "#94A3B8")
        }

        val allAudited = auditedMap.values.toList()
        val sortedFindings = allAudited
            .filter { it.riskLevel != RiskLevel.SAFE }
            .sortedByDescending { it.riskScore }

        val sortedSideloaded = allAudited
            .filter { it.isSideloaded }
            .sortedWith(
                compareByDescending<AppFinding> { it.riskScore }
                    .thenBy { it.isWhitelisted }
                    .thenBy { it.appName.lowercase(Locale.US) }
            )

        val sortedAccessibility = allAudited
            .filter { it.hasActiveAccessibility }
            .sortedWith(
                compareByDescending<AppFinding> { it.riskScore }
                    .thenByDescending { it.isSideloaded }
                    .thenBy { it.appName.lowercase(Locale.US) }
            )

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
        onLog("  SCAN COMPLETE in ${String.format(Locale.US, "%.1f", durationSec)}s | VERDICT: ${overall.name}", verdictColor)
        onLog("==========================================", "#00E5FF")
        onProgress(100, "Scan Complete")
        delay(200)

        return ScanSummary(
            totalUserApps = userPackages.size,
            sideloadedCount = sortedSideloaded.size,
            oemSkippedCount = oemSkippedCount,
            whitelistedCount = whitelistedCount,
            activeAccessibilityCount = sortedAccessibility.size,
            vpnActive = vpnActive,
            criticalCount = criticalCount,
            highCount = highCount,
            overallVerdict = overall,
            findings = sortedFindings,
            sideloadedApps = sortedSideloaded,
            accessibilityApps = sortedAccessibility,
            scannedUserAppNames = scannedUserAppNames.sorted(),
            scanDurationSec = durationSec,
            vtModeEnabled = vtEnabled,
            vtConnectionStatus = vtConnectionStatus,
            vtCheckedCount = vtCheckedCount,
            vtRecords = vtRecords
        )
    }

    private fun isCoreSystemApp(appInfo: ApplicationInfo): Boolean {
        val isSystemFlag = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val isUpdatedSystem = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        if (isSystemFlag || isUpdatedSystem) return true

        val src = appInfo.sourceDir.orEmpty()
        return SYSTEM_PARTITION_PREFIXES.any { src.startsWith(it) }
    }

    private fun getCurrentDeviceOemPrefixes(): List<String> {
        val mfr = "${Build.MANUFACTURER} ${Build.BRAND}".lowercase(Locale.US)
        val matched = mutableListOf<String>()
        for ((brands, prefixes) in MANUFACTURER_OEM_PREFIXES) {
            if (brands.any { mfr.contains(it) }) {
                matched.addAll(prefixes)
            }
        }
        return matched
    }

    private fun isManufacturerPreloadApp(
        pkgName: String,
        installer: String?,
        deviceOemPrefixes: List<String>
    ): Boolean {
        if (deviceOemPrefixes.isEmpty()) return false
        val pkgLower = pkgName.lowercase(Locale.US)
        val matchesOwnBrand = deviceOemPrefixes.any { pkgLower.startsWith(it) }
        if (!matchesOwnBrand) return false

        return installer.isNullOrBlank() || TRUSTED_INSTALLERS.contains(installer)
    }

    private data class CertInfo(
        val sha256: String,
        val isTestOrDebug: Boolean
    )

    private fun getCertFingerprints(pkg: PackageInfo): List<CertInfo> {
        val results = mutableListOf<CertInfo>()
        try {
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pkg.signingInfo ?: return results
                if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
            } else {
                @Suppress("DEPRECATION")
                pkg.signatures
            } ?: return results

            val md = MessageDigest.getInstance("SHA-256")
            val cf = CertificateFactory.getInstance("X.509")

            for (sig in signatures) {
                val raw = sig.toByteArray()
                val shaHex = md.digest(raw).joinToString("") { "%02X".format(it) }
                var isDebugOrTest = (shaHex == AOSP_TESTKEY_SHA256)
                if (!isDebugOrTest) {
                    val cert = cf.generateCertificate(ByteArrayInputStream(raw)) as? X509Certificate
                    val subject = cert?.subjectX500Principal?.name.orEmpty()
                    if (subject.contains("CN=Android Debug", ignoreCase = true)) {
                        isDebugOrTest = true
                    }
                }
                results.add(CertInfo(shaHex, isDebugOrTest))
            }
        } catch (_: Exception) {
            // Ignore malformed cert
        }
        return results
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
                    return "Fake app lure: pretends to be ($appName) but was installed outside Play Store with unofficial package ($pkgName)"
                }
            }
        }
        return null
    }

    private data class ApkForensicResult(
        val addedScore: Int,
        val findings: List<String>,
        val looksLikePatchedMod: Boolean,
        val dexCount: Int,
        val assetsChecked: Int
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
        var dexCount = 0
        var assetsChecked = 0

        try {
            ZipFile(sourcePath).use { zip ->
                if (zip.getEntry("assets/morphe/") != null ||
                    zip.getEntry("assets/revanced/") != null ||
                    zip.getEntry("META-INF/MORPHE.SF") != null ||
                    zip.getEntry("META-INF/REVANCED.SF") != null
                ) {
                    detectedModSignature = true
                }

                val manifestEntry = zip.getEntry("AndroidManifest.xml")
                if (manifestEntry != null && isSideloaded && !isWhitelisted) {
                    val manifestBytes = zip.getInputStream(manifestEntry).use { it.readBytes() }
                    if (isAxmlMalformed(manifestBytes)) {
                        score += 55
                        notes.add("Corrupted AndroidManifest.xml structure (anti analysis evasion used by banking droppers)")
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

                    if (nameLower.startsWith("classes") && nameLower.endsWith(".dex") && entry.size <= 16_000_000L) {
                        dexCount++
                        if (!foundSvcGuard && streamContainsMarker(zip, entry, TROJAN_DEX_MARKERS)) {
                            foundSvcGuard = true
                            score += 80
                            notes.add("Confirmed banking trojan background service (SvcGuard) found inside app code")
                        }
                        if (!detectedModSignature && isSideloaded && streamContainsMarker(zip, entry, listOf("Lapp/morphe/", "Lapp/revanced/"))) {
                            detectedModSignature = true
                        }
                    }

                    if (!isSideloaded || isWhitelisted || detectedModSignature) continue

                    if (nameLower.startsWith("assets/") && entry.size >= 32_768L) {
                        if (SAFE_ASSET_FOLDERS.any { nameLower.startsWith(it) }) continue
                        assetsChecked++

                        val sample = readSampleBytes(zip, entry, 131_072)
                        if (sample.size < 16) continue

                        val isZipHeader = sample[0] == 0x50.toByte() &&
                            sample[1] == 0x4B.toByte() &&
                            sample[2] == 0x03.toByte() &&
                            sample[3] == 0x04.toByte()

                        if (isZipHeader) {
                            if (!foundEmbeddedApk && zipEntryContainsAndroidApk(zip, entry)) {
                                foundEmbeddedApk = true
                                score += 75
                                notes.add("Hidden Stage 2 APK payload embedded inside assets (${entry.name})")
                            }
                            continue
                        }

                        val entropy = shannonEntropy(sample)
                        val ext = nameLower.substringAfterLast('/', "").let { fn ->
                            val dot = fn.lastIndexOf('.')
                            if (dot >= 0) fn.substring(dot) else ""
                        }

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
                                "High entropy encrypted dropper payload inside assets (${entry.name}, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0)"
                            )
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Skip unreadable APKs safely
        }

        val effectiveMod = detectedModSignature && notes.none { it.contains("SvcGuard") }
        return ApkForensicResult(score, notes, effectiveMod, dexCount, assetsChecked)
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
        val certs = getCertFingerprints(pkg)
        for (c in certs) {
            if (c.sha256 == AOSP_TESTKEY_SHA256) {
                return "Signed with generic public Android test key (commonly used by fake banking trojan APKs)"
            }
            if (c.isTestOrDebug) {
                return "Signed with a generic Android Debug certificate"
            }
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
                val info = pm.getInstallSourceInfo(pkgName)
                info.installingPackageName ?: info.initiatingPackageName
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
            "com.oplus.sau", "com.oplus.ota" -> "OEM System Updater"
            "com.xiaomi.mipicks", "com.xiaomi.discover" -> "Xiaomi GetApps"
            "com.vivo.appstore", "com.bbk.appstore" -> "Vivo AppStore"
            "com.heytap.market", "com.oppo.market", "com.oneplus.appmarket" -> "OEM App Market"
            "com.whatsapp", "com.whatsapp.w4b" -> "WhatsApp (Sideloaded)"
            "org.telegram.messenger", "org.telegram.messenger.web" -> "Telegram (Sideloaded)"
            "com.android.chrome" -> "Chrome Browser (Sideloaded)"
            "com.google.android.packageinstaller", "com.android.packageinstaller" -> "Manual APK Install (Sideloaded)"
            else -> "Sideloaded via $installerPkg"
        }
    }
}
