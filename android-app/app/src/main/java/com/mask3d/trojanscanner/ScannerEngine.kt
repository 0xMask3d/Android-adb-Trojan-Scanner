package com.mask3d.trojanscanner

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.provider.Settings
import android.view.Display
import android.view.accessibility.AccessibilityManager
import kotlinx.coroutines.delay
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Calendar
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import kotlin.math.ln

class ScannerEngine(private val context: Context) {

    companion object {
        private const val APP_VERSION_LABEL = "v1.4.1"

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

        private val TRUSTED_PATCHER_INSTALLERS = setOf(
            "app.morphe.manager",
            "app.revanced.manager",
            "app.revanced.manager.flutter",
            "app.rvx.manager"
        )

        private val KNOWN_LEGIT_VPN_PREFIXES = listOf(
            "com.wireguard.",
            "ch.protonvpn.",
            "net.mullvad.",
            "com.cloudflare.",
            "com.tailscale.",
            "org.adaway",
            "com.nordvpn.",
            "com.expressvpn.",
            "com.surfshark.",
            "com.windscribe.",
            "app.ninjavpn.",
            "org.blokada.",
            "net.openvpn.",
            "com.adguard."
        )

        private val KNOWN_BACKGROUND_HELPER_PREFIXES = listOf(
            "app.morphe.",
            "app.revanced.",
            "com.mgoogle.android.gms",
            "org.microg.",
            "moe.shizuku.",
            "com.termux",
            "com.topjohnwu.magisk",
            "me.weishu.kernelsu",
            "org.fdroid."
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
            // Traffic & Vehicle lures
            LureRule("mparivahan", listOf("com.nic.mparivahan")),
            LureRule("parivahan", listOf("com.nic.mparivahan", "in.gov.parivahan")),
            LureRule("echallan", listOf("com.nic.mparivahan", "in.gov.")),
            LureRule("e challan", listOf("com.nic.mparivahan", "in.gov.")),
            LureRule("rto challan", listOf("com.nic.mparivahan")),
            LureRule("traffic fine", listOf("com.nic.mparivahan")),
            LureRule("vahan", listOf("com.nic.", "in.gov.")),
            // Telecom & Media lures
            LureRule("myjio", listOf("com.jio.myjio")),
            LureRule("telegram premium", listOf("org.telegram.")),
            LureRule("google iptv", emptyList()),
            // Banking, Cards & KYC lures
            LureRule("yono sbi", listOf("com.sbi.lotusintouch", "com.sbi.SBIFreedomPlus")),
            LureRule("sbi yono", listOf("com.sbi.lotusintouch", "com.sbi.SBIFreedomPlus")),
            LureRule("hdfc bank", listOf("com.snapwork.hdfc")),
            LureRule("icici imobile", listOf("com.csam.icici.bank.imobile")),
            LureRule("axis mobile", listOf("com.axis.mobile")),
            LureRule("canara bank", listOf("com.canarabank.")),
            LureRule("pnb one", listOf("com.Version1")),
            LureRule("kyc update", emptyList()),
            LureRule("pan update", emptyList()),
            LureRule("pan card", emptyList()),
            LureRule("reward point", emptyList()),
            LureRule("card protection", emptyList()),
            LureRule("cpp plan", emptyList()),
            LureRule("card limit", emptyList()),
            LureRule("card activation", emptyList()),
            LureRule("customer care", emptyList()),
            LureRule("customer support", emptyList()),
            // Government & Welfare lures
            LureRule("pm kisan", listOf("com.nic.project.pmkisan")),
            LureRule("pmkisan", listOf("com.nic.project.pmkisan")),
            LureRule("pmay", listOf("in.gov.", "com.nic.")),
            LureRule("epfo", listOf("com.epfo.", "in.gov.umang")),
            LureRule("maadhaar", listOf("in.gov.uidai.mAadhaarPlus")),
            LureRule("aadhaar", listOf("in.gov.uidai.")),
            LureRule("digilocker", listOf("com.digilocker.android")),
            LureRule("fastag", listOf("com.ihmcl.", "com.paytm.", "com.npci.")),
            // Wedding invitation / Utility bill / Courier lures
            LureRule("wedding invitation", emptyList()),
            LureRule("wedding card", emptyList()),
            LureRule("shaadi card", emptyList()),
            LureRule("invitation card", emptyList()),
            LureRule("electricity bill", emptyList()),
            LureRule("power bill", emptyList()),
            LureRule("kseb", listOf("com.kseb.", "in.kseb.")),
            LureRule("bescom", listOf("com.bescom.", "in.co.bescom.")),
            LureRule("msedcl", listOf("com.msedcl.")),
            LureRule("gas kyc", emptyList()),
            LureRule("indane gas", listOf("cx.indianoil.")),
            LureRule("india post", listOf("com.cept.", "in.gov.indiapost.")),
            LureRule("indiapost", listOf("com.cept.", "in.gov.indiapost.")),
            LureRule("dtdc", listOf("com.dtdc.")),
            LureRule("bluedart", listOf("com.bluedart.")),
            LureRule("courier track", emptyList()),
            // Fake OS / Browser Update droppers
            LureRule("system update", emptyList()),
            LureRule("security patch", emptyList()),
            LureRule("chrome update", listOf("com.android.chrome")),
            LureRule("play protect", listOf("com.android.vending", "com.google.android.gms"))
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

        private val DYNAMIC_DEX_MARKERS = listOf(
            "Ldalvik/system/DexClassLoader;",
            "Ldalvik/system/InMemoryDexClassLoader;"
        )
    }

    // ------------------------------------------------------------------
    // Live Device Security Posture (Zero Permissions, refreshed onResume & Scan)
    // ------------------------------------------------------------------
    fun collectDevicePosture(): DevicePosture {
        val patch = resolveSecurityPatchLevel()
        val patchOutdated = isSecurityPatchOutdated(patch)

        val usbAdbEnabled = try {
            val g = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, -1)
            if (g != -1) {
                g == 1
            } else {
                @Suppress("DEPRECATION")
                Settings.Secure.getInt(context.contentResolver, Settings.Secure.ADB_ENABLED, 0) == 1
            }
        } catch (_: Exception) {
            false
        }

        val wifiAdbEnabled = try {
            Settings.Global.getInt(context.contentResolver, "adb_wifi_enabled", 0) == 1
        } catch (_: Exception) {
            false
        }

        val activeDisplayMap = linkedMapOf<Int, String>()
        try {
            val dm = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            val allDisplays = dm?.displays ?: emptyArray()
            val presDisplays = dm?.getDisplays(DisplayManager.DISPLAY_CATEGORY_PRESENTATION) ?: emptyArray()
            for (d in (allDisplays.toList() + presDisplays.toList())) {
                if (d.displayId == Display.DEFAULT_DISPLAY) continue
                if (!d.isValid) continue
                if (d.state == Display.STATE_OFF) continue
                val rawName = d.name?.takeIf { it.isNotBlank() } ?: "Display #${d.displayId}"
                val isPrivate = (d.flags and Display.FLAG_PRIVATE) != 0
                val isPresentation = (d.flags and Display.FLAG_PRESENTATION) != 0
                val tag = when {
                    isPresentation -> "$rawName (Cast/HDMI)"
                    isPrivate -> "$rawName (Virtual)"
                    else -> rawName
                }
                activeDisplayMap[d.displayId] = tag
            }
        } catch (_: Exception) {
            // Safe fallback
        }

        return DevicePosture(
            securityPatch = patch,
            patchOutdated = patchOutdated,
            adbEnabled = usbAdbEnabled,
            wifiAdbEnabled = wifiAdbEnabled,
            virtualDisplays = activeDisplayMap.values.toList()
        )
    }

    private fun resolveSecurityPatchLevel(): String {
        val direct = Build.VERSION.SECURITY_PATCH.orEmpty().trim()
        if (direct.isNotBlank()) return direct
        return try {
            val sp = Class.forName("android.os.SystemProperties")
            val getMethod = sp.getMethod("get", String::class.java, String::class.java)
            val prop = getMethod.invoke(null, "ro.build.version.security_patch", "") as? String
            prop?.trim()?.ifBlank { "Unknown" } ?: "Unknown"
        } catch (_: Exception) {
            "Unknown"
        }
    }

    private fun isSecurityPatchOutdated(patchStr: String): Boolean {
        return try {
            val parts = patchStr.split("-")
            if (parts.size < 2) return false
            val pYear = parts[0].toInt()
            val pMonth = parts[1].toInt()
            val now = Calendar.getInstance()
            val nowYear = now.get(Calendar.YEAR)
            val nowMonth = now.get(Calendar.MONTH) + 1
            val diffMonths = (nowYear - pYear) * 12 + (nowMonth - pMonth)
            diffMonths > 6
        } catch (_: Exception) {
            false
        }
    }

    // ------------------------------------------------------------------
    // MODE A: Full 4-Pass Device Scan
    // ------------------------------------------------------------------
    suspend fun runFullScan(
        vtApiKey: String?,
        skipVtFlag: AtomicBoolean,
        onLog: suspend (String, String) -> Unit,
        onProgress: suspend (Int, String) -> Unit,
        onVtWaitVisible: suspend (Boolean) -> Unit
    ): ScanSummary {
        val startMs = System.currentTimeMillis()
        val pm = context.packageManager
        val cleanKey = vtApiKey?.trim().orEmpty()
        val vtEnabled = cleanKey.isNotEmpty()
        val posture = collectDevicePosture()

        onProgress(5, "PASS 1/4: Checking device posture & OEM keys...")
        onLog("==========================================", "#00E5FF")
        onLog("  ANDROID TROJAN & DROPPER SCANNER $APP_VERSION_LABEL", "#00E5FF")
        onLog("  Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE})", "#94A3B8")
        onLog("  Mode  : ${if (vtEnabled) "Offline Forensics + VirusTotal API v3" else "100% Offline Forensics"}", "#94A3B8")
        onLog("==========================================", "#00E5FF")
        delay(120)

        // ------------------------------------------------------------------
        // PASS 1: Device Posture + OEM Certs + App Inventory
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 1/4] Device posture, virtual displays & OEM system keys...", "#00E5FF")
        val patchCol = if (posture.patchOutdated) "#FFAB00" else "#00E676"
        val patchNote = if (posture.patchOutdated) " (older than 6 months)" else " (up to date)"
        onLog("  > Security Patch Level  : ${posture.securityPatch}$patchNote", patchCol)
        val debugLabel = when {
            posture.adbEnabled && posture.wifiAdbEnabled -> "USB + Wireless ADB ENABLED (turn off if unused)"
            posture.adbEnabled -> "USB Debugging ENABLED (turn off if unused)"
            posture.wifiAdbEnabled -> "Wireless Debugging ENABLED (turn off if unused)"
            else -> "OFF"
        }
        onLog(
            "  > USB / Wireless Debug  : $debugLabel",
            if (posture.adbEnabled || posture.wifiAdbEnabled) "#FFAB00" else "#00E676"
        )
        if (posture.virtualDisplays.isEmpty()) {
            onLog("  > Active Mirror / Cast  : None detected", "#00E676")
        } else {
            onLog(
                "  [i] Active non-default display detected: ${posture.virtualDisplays.joinToString(", ")}",
                "#FFAB00"
            )
            onLog("      Make sure you intentionally started casting or screen sharing.", "#FFAB00")
        }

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
        val rawInstallerMap = mutableMapOf<String, String?>()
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
            rawInstallerMap[pkg.packageName] = installer
            val isTrustedStore = installer != null && TRUSTED_INSTALLERS.contains(installer)
            if (!isTrustedStore) {
                sideloadedPackages.add(pkg.packageName)
            }
            if (isWhitelistedPackage(pkg.packageName) || isTrustedPatcherInstaller(installer)) {
                whitelistedCount++
            }
            val friendly = friendlyInstallerName(installer)
            installerMap[pkg.packageName] = friendly
            scannedUserAppNames.add("$label (${pkg.packageName}) [$friendly]")
        }

        onLog("  > Total packages checked: ${allPackages.size}", "#E2E8F0")
        onLog("  > OEM system certs      : ${systemCertSha256Set.size} verified keys", "#00E676")
        if (oemSkippedCount > 0) {
            onLog("  > OEM preloads skipped  : $oemSkippedCount (verified system/vendor)", "#00E676")
        }
        onLog("  > User apps audited     : ${userPackages.size}", "#E2E8F0")
        onLog("  > Store verified apps   : ${userPackages.size - sideloadedPackages.size}", "#00E676")
        onLog("  > Sideloaded apps       : ${sideloadedPackages.size}", "#FFAB00")
        if (whitelistedCount > 0) {
            onLog("  > Trusted mods or FOSS  : $whitelistedCount (Morphe, ReVanced, FOSS)", "#00E676")
        }

        onProgress(18, "PASS 2/4: Checking Accessibility & Device Admins...")
        delay(120)

        // ------------------------------------------------------------------
        // PASS 2: Active Accessibility Services & Active Device Admins
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 2/4] Auditing active Accessibility hooks & Device Admins...", "#00E5FF")

        val activeAccessibilityPkgs = getActiveAccessibilityPackages()
        val activeDeviceAdminPkgs = getActiveDeviceAdminPackages()

        if (activeAccessibilityPkgs.isEmpty()) {
            onLog("  > Active Accessibility  : NONE", "#00E676")
        } else {
            onLog("  > Active Accessibility  : ${activeAccessibilityPkgs.size}", "#FFAB00")
            for (accPkg in activeAccessibilityPkgs) {
                val tag = when {
                    isWhitelistedPackage(accPkg) || isTrustedPatcherInstaller(rawInstallerMap[accPkg]) -> "Trusted"
                    sideloadedPackages.contains(accPkg) -> "SIDELOADED!"
                    else -> "Store / System"
                }
                val col = if (tag == "SIDELOADED!") "#FF5252" else "#CBD5E1"
                onLog("     * $accPkg [$tag]", col)
            }
        }

        val activeUserAdmins = activeDeviceAdminPkgs.filter { pkgName ->
            userPackages.any { it.packageName == pkgName }
        }.toSet()

        if (activeUserAdmins.isEmpty()) {
            onLog("  > Active User Admins    : NONE", "#00E676")
        } else {
            onLog("  > Active User Admins    : ${activeUserAdmins.size}", "#FFAB00")
            for (admPkg in activeUserAdmins) {
                val tag = if (sideloadedPackages.contains(admPkg)) "SIDELOADED!" else "Store"
                val col = if (tag == "SIDELOADED!") "#FF5252" else "#CBD5E1"
                onLog("     * $admPkg [$tag]", col)
            }
        }

        onProgress(30, "PASS 3/4: Deep APK forensic inspection...")
        delay(120)

        // ------------------------------------------------------------------
        // PASS 3: Deep Forensic Inspection + Expanded Trojan Rules
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 3/4] Running deep APK forensics on sideloaded & hooked apps...", "#00E5FF")
        onLog("  > Inspected: AXML Manifest, classes.dex (SvcGuard & DexClassLoader), assets/, hidden icons, Notification Listeners, Call/USSD, NFC, Fake VPN & Scam Lures", "#94A3B8")

        val auditedMap = mutableMapOf<String, AppFinding>()
        val vtPriorityCandidates = mutableListOf<Pair<AppFinding, Int>>()
        val totalToInspect = userPackages.size.coerceAtLeast(1)

        val allRelevantPackages = (userPackages + allPackages.filter { pkg ->
            pkg.packageName != context.packageName &&
                (activeAccessibilityPkgs.contains(pkg.packageName) || activeDeviceAdminPkgs.contains(pkg.packageName)) &&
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

            val rawInstaller = rawInstallerMap[pkgName]
            val isSideloaded = sideloadedPackages.contains(pkgName)
            val installedByTrustedPatcher = isTrustedPatcherInstaller(rawInstaller)
            val isWhitelisted = isWhitelistedPackage(pkgName) || installedByTrustedPatcher
            val hasActiveAcc = activeAccessibilityPkgs.contains(pkgName)
            val hasActiveAdmin = activeDeviceAdminPkgs.contains(pkgName)

            if (!isSideloaded && !hasActiveAcc && !hasActiveAdmin) {
                return@forEachIndexed
            }

            val perms = pkg.requestedPermissions?.toSet() ?: emptySet()
            val hasInstallPerm = perms.contains("android.permission.REQUEST_INSTALL_PACKAGES")
            val hasQueryAll = perms.contains("android.permission.QUERY_ALL_PACKAGES")
            val hasInternet = perms.contains("android.permission.INTERNET")
            val hasSmsPerm = perms.contains("android.permission.READ_SMS") ||
                perms.contains("android.permission.RECEIVE_SMS")
            val hasCallPerm = perms.contains("android.permission.CALL_PHONE") ||
                perms.contains("android.permission.PROCESS_OUTGOING_CALLS")
            val hasNfcPerm = perms.contains("android.permission.NFC")
            val hasBootPerm = perms.contains("android.permission.RECEIVE_BOOT_COMPLETED")
            val hasOverlayPerm = perms.contains("android.permission.SYSTEM_ALERT_WINDOW")

            val declaresAccService = pkg.services?.any {
                it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
            } == true
            val declaresNotifListener = pkg.services?.any {
                it.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
            } == true
            val declaresVpnService = pkg.services?.any {
                it.permission == "android.permission.BIND_VPN_SERVICE"
            } == true
            val declaresNfcService = pkg.services?.any {
                it.permission == "android.permission.BIND_NFC_SERVICE"
            } == true
            val declaresDeviceAdmin = pkg.receivers?.any {
                it.permission == "android.permission.BIND_DEVICE_ADMIN"
            } == true

            val isLauncherless = isSideloaded &&
                pm.getLaunchIntentForPackage(pkgName) == null &&
                !isKnownBackgroundHelper(pkgName)

            var score = 0
            val reasons = mutableListOf<String>()

            var sha256 = ""
            var isMorpheOrRevancedPatched = isWhitelisted
            val sourceDir = appInfo.sourceDir
            var apkForensics = ApkForensicResult(0, emptyList(), false, false, false, 0, 0)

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
                if (apkForensics.foundSvcGuard) {
                    isMorpheOrRevancedPatched = false
                }
                sha256 = computeFileSha256(File(sourceDir))
            }

            score += apkForensics.addedScore
            reasons.addAll(apkForensics.findings)

            if (!isMorpheOrRevancedPatched) {
                if (isSideloaded && hasActiveAcc) {
                    score += 75
                    reasons.add("ACTIVE Accessibility Service ON on a sideloaded app (can read screen and steal bank OTPs)")
                }

                if (isSideloaded && hasActiveAdmin) {
                    score += 60
                    reasons.add("ACTIVE Device Administrator ON on a sideloaded app (malware uses this to block uninstall)")
                }

                val lureWarning = checkScamLureImpersonation(appName, pkgName, isSideloaded)
                if (lureWarning != null) {
                    score += 55
                    reasons.add(lureWarning)
                }

                // Launcherless hidden icon trojan rule
                val hasRiskyHiddenHooks = hasActiveAcc || hasActiveAdmin || declaresAccService ||
                    declaresDeviceAdmin || hasSmsPerm || declaresNotifListener ||
                    (hasInstallPerm && hasQueryAll) || (hasOverlayPerm && hasInternet)
                if (isLauncherless && hasRiskyHiddenHooks) {
                    score += 45
                    reasons.add("Hidden launcherless app (no home screen icon) combined with sensitive hooks")
                }

                // SMS + Internet OTP stealer
                if (isSideloaded && hasSmsPerm && hasInternet) {
                    score += 40
                    reasons.add("Sideloaded app requests SMS and Internet access (can silently forward bank OTPs)")
                    if (hasCallPerm) {
                        score += 25
                        reasons.add("Also requests Call / USSD permissions alongside SMS (call forwarding hijack pattern)")
                    }
                    if (declaresAccService) {
                        score += 25
                        reasons.add("Also contains an Accessibility Service hook")
                    }
                    if (declaresDeviceAdmin) {
                        score += 25
                        reasons.add("Also requests Device Admin to block uninstall")
                    }
                    if (hasOverlayPerm) {
                        score += 15
                        reasons.add("Also requests Screen Overlay (can draw fake bank login screens)")
                    }
                } else if (isSideloaded && declaresDeviceAdmin && (declaresAccService || hasInstallPerm)) {
                    score += 35
                    reasons.add("Sideloaded app combines Device Admin with install or Accessibility hooks")
                }

                // Notification Listener OTP stealer
                if (isSideloaded && declaresNotifListener && hasInternet) {
                    score += 35
                    reasons.add("Sideloaded app declares Notification Listener with Internet (can silently capture OTP popups)")
                }

                // NFC Ghost Tapping / Relay fraud
                if (isSideloaded && (hasNfcPerm || declaresNfcService) && hasInternet && (hasActiveAcc || declaresAccService || hasSmsPerm)) {
                    score += 50
                    reasons.add("NFC card relay risk: combines NFC access with Internet and Accessibility or SMS hooks")
                }

                // Fake VPN / Play Protect blocker
                if (isSideloaded && declaresVpnService && !isKnownLegitVpn(pkgName) &&
                    (hasActiveAcc || declaresAccService || declaresDeviceAdmin || (hasInstallPerm && hasQueryAll))
                ) {
                    score += 45
                    reasons.add("Suspicious VPN service paired with Accessibility, Admin, or dropper permissions (Play Protect blocking pattern)")
                }

                // Dynamic DEX Loading + Boot Persistence
                if (isSideloaded && apkForensics.usesDynamicDex && (apkForensics.hasSuspiciousAsset || (hasBootPerm && (hasSmsPerm || declaresAccService)))) {
                    score += 35
                    reasons.add("Uses dynamic runtime DEX loading (DexClassLoader) paired with hidden payload or boot persistence")
                } else if (isSideloaded && hasBootPerm && (hasSmsPerm || declaresAccService) && score >= 35) {
                    score += 10
                    reasons.add("Registers silent startup on reboot (RECEIVE_BOOT_COMPLETED)")
                }

                val certIssue = checkSigningCert(pkg)
                if (certIssue != null && isSideloaded) {
                    val hasRiskyBehavior = hasSmsPerm || declaresAccService || declaresDeviceAdmin ||
                        declaresNotifListener || (hasInstallPerm && hasQueryAll) || score > 0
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

            val level = when {
                score >= 75 -> RiskLevel.CRITICAL
                score >= 50 -> RiskLevel.HIGH
                else -> RiskLevel.SAFE
            }

            val badgeType = when {
                level == RiskLevel.CRITICAL -> AppBadgeType.TROJAN_RISK
                level == RiskLevel.HIGH -> AppBadgeType.SUSPICIOUS
                hasActiveAcc -> AppBadgeType.ACCESSIBILITY_ACTIVE
                hasActiveAdmin -> AppBadgeType.DEVICE_ADMIN_ACTIVE
                isMorpheOrRevancedPatched -> AppBadgeType.TRUSTED_MOD
                else -> AppBadgeType.SIDELOADED
            }

            val displayReasons = if (reasons.isNotEmpty()) {
                reasons
            } else if (hasActiveAcc) {
                listOf("Accessibility Service is currently ON for this app. Review in Accessibility Settings if unexpected.")
            } else if (hasActiveAdmin) {
                listOf("Device Administrator is currently ON for this app. Disable it before uninstalling if unexpected.")
            } else if (isMorpheOrRevancedPatched) {
                listOf("Verified trusted mod or open source app. No banking trojan hooks or dropper payloads detected.")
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
                hasActiveDeviceAdmin = hasActiveAdmin,
                declaresDeviceAdmin = declaresDeviceAdmin,
                riskScore = score,
                riskLevel = level,
                badgeType = badgeType,
                reasons = displayReasons,
                sha256 = sha256
            )

            auditedMap[pkgName] = item

            val partsNote = "DEX:${apkForensics.dexCount}, Assets:${apkForensics.assetsChecked}"
            if (level != RiskLevel.SAFE) {
                val color = if (level == RiskLevel.CRITICAL) "#FF5252" else "#FF7043"
                onLog("  [${level.name}] $appName ($pkgName) | Score: $score | $partsNote", color)
            } else {
                val statusTag = if (isMorpheOrRevancedPatched) "CLEAN/TRUSTED" else "CLEAN"
                onLog("  [$statusTag] $appName ($pkgName) | $partsNote", "#94A3B8")
            }

            // Smart VirusTotal filtering: always include flagged apps; skip locally patched Morphe/ReVanced clean apps
            if (vtEnabled && sha256.isNotEmpty()) {
                val skipLocalPatch = installedByTrustedPatcher && level == RiskLevel.SAFE && !apkForensics.foundSvcGuard
                if (!skipLocalPatch && (level != RiskLevel.SAFE || !isMorpheOrRevancedPatched)) {
                    val vtRank = score +
                        (if (isSideloaded) 20 else 0) +
                        (if (hasSmsPerm || declaresAccService || declaresDeviceAdmin || declaresNotifListener) 15 else 0) +
                        (if (hasInstallPerm && hasQueryAll) 10 else 0)
                    vtPriorityCandidates.add(item to vtRank)
                }
            }

            val pct = 30 + (((idx + 1).coerceAtMost(totalToInspect)) * 45 / totalToInspect)
            onProgress(pct.coerceAtMost(75), "PASS 3/4: Auditing $appName...")
        }

        onLog("  > Deep APK archives unpacked & checked: $deepApkScannedCount", "#00E676")
        if (auditedMap.values.none { it.riskLevel != RiskLevel.SAFE }) {
            onLog("  > Offline forensic verdict: 0 trojan or dropper indicators found.", "#00E676")
        }

        // ------------------------------------------------------------------
        // PASS 4: VPN Check + VirusTotal Batch of 4 with 60s Cooldown
        // ------------------------------------------------------------------
        onProgress(78, "PASS 4/4: Checking VPN & VirusTotal API...")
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
            val allToCheck = vtPriorityCandidates
                .sortedByDescending { it.second }
                .map { it.first }
                .distinctBy { it.packageName }
                .toMutableList()

            // Fallback: if all sideloaded apps were Morphe/ReVanced or 0 sideloaded exist, verify VT connectivity with 1 app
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
                                reasons = listOf("Verified app used to confirm VirusTotal API connectivity."),
                                sha256 = sampleHash
                            )
                        )
                    }
                }
            }

            if (allToCheck.isEmpty()) {
                vtConnectionStatus = "SKIPPED (no readable APK files available)"
                onLog("  > VirusTotal API v3: $vtConnectionStatus", "#FFAB00")
            } else {
                val totalVt = allToCheck.size
                val totalBatches = (totalVt + 3) / 4
                onLog("  > Connecting to VirusTotal API v3 (https://www.virustotal.com/api/v3/files/)...", "#00E5FF")
                onLog("  > Eligible APKs to verify: $totalVt ($totalBatches batch(es) of up to 4; locally patched Morphe/ReVanced apps skipped)", "#94A3B8")

                var anyConnected = false
                var authFailed = false
                var rateLimited = false
                var skippedByUser = false
                var networkFailed = false

                if (totalVt > 4) {
                    onVtWaitVisible(true)
                }

                loop@ for ((i, item) in allToCheck.withIndex()) {
                    if (skipVtFlag.get()) {
                        skippedByUser = true
                        onLog("  [i] User tapped SKIP VT WAIT. Showing results collected so far.", "#FFAB00")
                        break@loop
                    }

                    // Batch of 4: pause 60 seconds before starting batch 2, 3, etc.
                    if (i > 0 && i % 4 == 0) {
                        val nextBatch = (i / 4) + 1
                        onLog("  > Free API batch limit (4/min) reached. Cooling down 60s before batch $nextBatch/$totalBatches...", "#FFAB00")
                        for (sec in 60 downTo 1) {
                            if (skipVtFlag.get()) {
                                skippedByUser = true
                                onLog("  [i] Cooldown skipped by user. Jumping to results...", "#FFAB00")
                                break@loop
                            }
                            onProgress(
                                80 + ((i * 18) / totalVt),
                                "VirusTotal Batch $nextBatch/$totalBatches in ${sec}s... (tap SKIP VT WAIT anytime)"
                            )
                            delay(1000)
                        }
                    }

                    onProgress(
                        80 + (((i + 1) * 18) / totalVt).coerceAtMost(18),
                        "VirusTotal (${i + 1}/$totalVt): ${item.appName}"
                    )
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
                            break@loop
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
                            onLog("  [!] VirusTotal rate limit hit (HTTP 429). Showing results collected so far.", "#FFAB00")
                            break@loop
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

                onVtWaitVisible(false)

                vtConnectionStatus = when {
                    authFailed -> "AUTH FAILED (Invalid VirusTotal API key)"
                    skippedByUser -> "CONNECTED ($vtCheckedCount/$totalVt checked, remaining skipped)"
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
        delay(180)

        return ScanSummary(
            isStandaloneApkScan = false,
            totalUserApps = userPackages.size,
            sideloadedCount = sortedSideloaded.size,
            oemSkippedCount = oemSkippedCount,
            whitelistedCount = whitelistedCount,
            activeAccessibilityCount = sortedAccessibility.size,
            activeDeviceAdminCount = activeUserAdmins.size,
            vpnActive = vpnActive,
            posture = posture,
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

    // ------------------------------------------------------------------
    // MODE B: Standalone "SCAN APK" (Zero Storage Permissions, Pure Memory Stream)
    // ------------------------------------------------------------------
    suspend fun scanStandaloneApk(
        apkUri: Uri,
        vtApiKey: String?,
        onLog: suspend (String, String) -> Unit,
        onProgress: suspend (Int, String) -> Unit
    ): ScanSummary {
        val startMs = System.currentTimeMillis()
        val posture = collectDevicePosture()
        val displayName = resolveUriFileName(apkUri)
        val cleanKey = vtApiKey?.trim().orEmpty()
        val vtEnabled = cleanKey.isNotEmpty()

        onProgress(10, "Opening APK stream in memory...")
        onLog("==========================================", "#FFB300")
        onLog("  STANDALONE APK FORENSIC AUDIT $APP_VERSION_LABEL", "#FFB300")
        onLog("  File : $displayName", "#E2E8F0")
        onLog("  Mode : Zero Storage Write (Memory Stream)", "#94A3B8")
        onLog("==========================================", "#FFB300")
        delay(100)

        // Pass 1: Compute SHA-256 & validate ZIP header
        var sha256 = ""
        var fileSizeBytes = 0L
        var validZipHeader = false
        try {
            val md = MessageDigest.getInstance("SHA-256")
            context.contentResolver.openInputStream(apkUri)?.use { input ->
                val buf = ByteArray(65_536)
                var firstChunk = true
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    if (firstChunk && read >= 4) {
                        validZipHeader = buf[0] == 0x50.toByte() &&
                            buf[1] == 0x4B.toByte() &&
                            buf[2] == 0x03.toByte() &&
                            buf[3] == 0x04.toByte()
                        firstChunk = false
                    }
                    fileSizeBytes += read
                    md.update(buf, 0, read)
                }
            }
            sha256 = md.digest().joinToString("") { "%02x".format(it) }
        } catch (e: Exception) {
            onLog("  [!] Failed to read selected file: ${e.localizedMessage}", "#FF5252")
        }

        val sizeMb = String.format(Locale.US, "%.2f", fileSizeBytes / (1024.0 * 1024.0))
        onLog("  > Size   : $sizeMb MB", "#E2E8F0")
        onLog("  > SHA256 : ${if (sha256.isNotEmpty()) sha256 else "Unavailable"}", "#94A3B8")

        var score = 0
        val reasons = mutableListOf<String>()
        var dexCount = 0
        var assetsChecked = 0
        var hasManifest = false
        var usesDynamicDex = false
        var hasSuspiciousAsset = false
        var hasSms = false
        var hasInternet = false
        var hasCall = false
        var hasNfc = false
        var hasBoot = false
        var hasAcc = false
        var hasAdmin = false
        var hasNotif = false
        var hasVpn = false
        var hasInstall = false
        var hasQueryAll = false
        var hasOverlay = false

        if (!validZipHeader) {
            score += 60
            reasons.add("File does not have a valid APK / ZIP header. Do not install corrupted or disguised files.")
            onLog("  [!] Invalid APK ZIP signature!", "#FF5252")
        } else {
            onProgress(35, "Unpacking APK archive in memory...")
            onLog("", "#94A3B8")
            onLog("[INSPECTING APK ARCHIVE]", "#00E5FF")

            var foundSvcGuard = false
            var foundEmbeddedApk = false
            var foundDisguisedImage = false
            var foundEncryptedAsset = false

            try {
                context.contentResolver.openInputStream(apkUri)?.use { rawIn ->
                    ZipInputStream(rawIn).use { zis ->
                        while (true) {
                            val entry = zis.nextEntry ?: break
                            if (entry.isDirectory) continue
                            val name = entry.name
                            val nameLower = name.lowercase(Locale.US)

                            if (name == "AndroidManifest.xml") {
                                hasManifest = true
                                val manifestBytes = readStreamBounded(zis, 2_000_000)
                                if (isAxmlMalformed(manifestBytes)) {
                                    score += 55
                                    reasons.add("Corrupted AndroidManifest.xml header (anti analysis dropper evasion)")
                                    onLog("  [!] Malformed AndroidManifest.xml AXML header detected!", "#FF5252")
                                } else {
                                    onLog("  > AndroidManifest.xml : Valid AXML structure", "#00E676")
                                }
                                val axmlText = extractPrintableAxmlStrings(manifestBytes)
                                hasSms = axmlText.contains("READ_SMS") || axmlText.contains("RECEIVE_SMS")
                                hasInternet = axmlText.contains("permission.INTERNET")
                                hasCall = axmlText.contains("CALL_PHONE") || axmlText.contains("PROCESS_OUTGOING_CALLS")
                                hasNfc = axmlText.contains("permission.NFC") || axmlText.contains("BIND_NFC_SERVICE")
                                hasBoot = axmlText.contains("RECEIVE_BOOT_COMPLETED")
                                hasAcc = axmlText.contains("BIND_ACCESSIBILITY_SERVICE")
                                hasAdmin = axmlText.contains("BIND_DEVICE_ADMIN")
                                hasNotif = axmlText.contains("BIND_NOTIFICATION_LISTENER_SERVICE")
                                hasVpn = axmlText.contains("BIND_VPN_SERVICE")
                                hasInstall = axmlText.contains("REQUEST_INSTALL_PACKAGES")
                                hasQueryAll = axmlText.contains("QUERY_ALL_PACKAGES")
                                hasOverlay = axmlText.contains("SYSTEM_ALERT_WINDOW")
                            } else if (nameLower.startsWith("classes") && nameLower.endsWith(".dex")) {
                                dexCount++
                                val dexResult = scanDexStream(zis, 16_000_000)
                                if (dexResult.hasSvcGuard && !foundSvcGuard) {
                                    foundSvcGuard = true
                                    score += 85
                                    reasons.add("Confirmed banking trojan background service (SvcGuard) found inside $name")
                                    onLog("  [CRITICAL] SvcGuard banking trojan marker found in $name!", "#FF5252")
                                }
                                if (dexResult.hasDynamicDex) {
                                    usesDynamicDex = true
                                }
                            } else if (nameLower.startsWith("assets/") && !SAFE_ASSET_FOLDERS.any { nameLower.startsWith(it) }) {
                                val sample = readStreamBounded(zis, 131_072)
                                if (sample.size >= 32_768) {
                                    assetsChecked++
                                    val isZip = sample[0] == 0x50.toByte() &&
                                        sample[1] == 0x4B.toByte() &&
                                        sample[2] == 0x03.toByte() &&
                                        sample[3] == 0x04.toByte()
                                    if (isZip) {
                                        if (!foundEmbeddedApk && byteArrayZipLooksLikeApk(sample)) {
                                            foundEmbeddedApk = true
                                            hasSuspiciousAsset = true
                                            score += 75
                                            reasons.add("Hidden Stage 2 APK payload embedded inside $name")
                                            onLog("  [CRITICAL] Embedded Stage 2 APK detected: $name", "#FF5252")
                                        }
                                    } else {
                                        val entropy = shannonEntropy(sample)
                                        val ext = nameLower.substringAfterLast('/', "").let { fn ->
                                            val dot = fn.lastIndexOf('.')
                                            if (dot >= 0) fn.substring(dot) else ""
                                        }
                                        if (!foundDisguisedImage && IMAGE_EXTENSIONS.contains(ext) && !hasValidImageMagic(sample) && entropy >= 7.90) {
                                            foundDisguisedImage = true
                                            hasSuspiciousAsset = true
                                            score += 55
                                            reasons.add("Disguised encrypted payload pretending to be an image ($name, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0)")
                                            onLog("  [HIGH] Disguised encrypted image payload: $name", "#FF7043")
                                        } else if (!foundEncryptedAsset && !SKIP_ENTROPY_EXTENSIONS.contains(ext) && entropy >= 7.96) {
                                            foundEncryptedAsset = true
                                            hasSuspiciousAsset = true
                                            score += 40
                                            reasons.add("High entropy encrypted dropper asset ($name, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0)")
                                            onLog("  [HIGH] High entropy asset: $name", "#FF7043")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                onLog("  [!] Stream inspection warning: ${e.localizedMessage}", "#FFAB00")
            }

            onLog("  > DEX files checked   : $dexCount", "#E2E8F0")
            onLog("  > Large assets audited: $assetsChecked", "#E2E8F0")
            if (!hasManifest) {
                score += 40
                reasons.add("Missing AndroidManifest.xml inside APK archive")
            }

            // Filename scam lure check
            val lureHit = checkScamLureImpersonation(displayName.removeSuffix(".apk"), displayName, true)
            if (lureHit != null) {
                score += 50
                reasons.add("Suspicious scam filename lure ($displayName). Official government, bank, utility, or courier apps should only be installed from Google Play Store.")
            }

            // Dangerous permission combinations inside the APK
            if (hasSms && hasInternet) {
                score += 40
                reasons.add("Requests SMS + Internet permissions (can intercept and forward bank OTPs)")
                if (hasCall) {
                    score += 25
                    reasons.add("Also requests Call / USSD access (call forwarding hijack pattern)")
                }
            }
            if (hasAcc && (hasInternet || hasSms || hasOverlay)) {
                score += 45
                reasons.add("Declares Accessibility Service hook (can read screen content and tap buttons automatically)")
            }
            if (hasAdmin && (hasAcc || hasSms || hasInstall)) {
                score += 35
                reasons.add("Declares Device Administrator (commonly used by banking trojans to block uninstall)")
            }
            if (hasNotif && hasInternet) {
                score += 35
                reasons.add("Declares Notification Listener + Internet (can silently harvest bank OTP notifications)")
            }
            if (hasNfc && hasInternet && (hasAcc || hasSms)) {
                score += 50
                reasons.add("NFC card relay risk: requests NFC + Internet + Accessibility or SMS")
            }
            if (hasVpn && (hasAcc || hasAdmin || (hasInstall && hasQueryAll))) {
                score += 45
                reasons.add("Declares VPN service alongside Accessibility, Admin, or dropper permissions")
            }
            if (hasInstall && hasQueryAll) {
                score += 35
                reasons.add("Holds Stage 1 Dropper permissions (QUERY_ALL_PACKAGES + REQUEST_INSTALL_PACKAGES)")
            }
            if (usesDynamicDex && (hasSuspiciousAsset || (hasBoot && (hasSms || hasAcc)))) {
                score += 35
                reasons.add("Uses dynamic runtime DEX loading (DexClassLoader) with hidden payload or boot persistence")
            }
        }

        // Optional VirusTotal lookup if user already saved a key
        val vtRecords = mutableListOf<VtCheckRecord>()
        var vtCheckedCount = 0
        var vtConnectionStatus = "OFFLINE MODE (Tap VIRUSTOTAL SCAN once to save a free key for APK cloud checks)"
        var vtSummaryText: String? = null

        if (vtEnabled && sha256.isNotEmpty()) {
            onProgress(75, "Checking APK hash on VirusTotal API v3...")
            onLog("", "#94A3B8")
            onLog("[VIRUSTOTAL API v3 CHECK]", "#00E5FF")
            val vt = VirusTotalClient.lookupSha256(sha256, cleanKey)
            vtCheckedCount = 1
            when (vt.status) {
                VtStatus.FOUND -> {
                    if (vt.malicious >= 3) {
                        score += 90
                        reasons.add(0, "VirusTotal CONFIRMED MALWARE: ${vt.malicious}/${vt.totalEngines} engines flagged this APK")
                        vtSummaryText = "MALICIOUS (${vt.malicious}/${vt.totalEngines} engines)"
                    } else if (vt.malicious in 1..2) {
                        score += 35
                        reasons.add("VirusTotal low confidence flag (${vt.malicious}/${vt.totalEngines} engines)")
                        vtSummaryText = "Low confidence flag (${vt.malicious}/${vt.totalEngines} engines)"
                    } else {
                        vtSummaryText = "Clean on VirusTotal (0/${vt.totalEngines} engines)"
                    }
                    vtConnectionStatus = "CONNECTED (HTTP 200: ${vt.message})"
                    vtRecords.add(
                        VtCheckRecord(
                            appName = displayName,
                            packageName = "Standalone APK",
                            sha256 = sha256,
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
                    val col = if (vt.malicious >= 3) "#FF5252" else if (vt.malicious > 0) "#FFAB00" else "#00E676"
                    onLog("  > [HTTP 200] ${vt.message}", col)
                    if (vt.flaggedVendors.isNotEmpty()) {
                        onLog("  > Flagged by: ${vt.flaggedVendors.take(5).joinToString(", ")}", "#FFAB00")
                    }
                }
                VtStatus.NOT_FOUND -> {
                    vtSummaryText = "Connected (HTTP 404: hash not yet in VirusTotal DB)"
                    vtConnectionStatus = "CONNECTED (HTTP 404: hash not yet in VirusTotal DB)"
                    vtRecords.add(
                        VtCheckRecord(
                            appName = displayName,
                            packageName = "Standalone APK",
                            sha256 = sha256,
                            httpCode = 404,
                            statusLabel = "NOT IN DB (HTTP 404)",
                            malicious = 0, suspicious = 0, harmless = 0, undetected = 0, totalEngines = 0,
                            flaggedVendors = emptyList(),
                            detailMessage = "Hash not yet indexed in VirusTotal database"
                        )
                    )
                    onLog("  > [HTTP 404] Connected OK, hash not yet in VirusTotal database.", "#00E5FF")
                }
                else -> {
                    vtConnectionStatus = "VirusTotal: ${vt.message}"
                    onLog("  [!] ${vt.message}", "#FFAB00")
                }
            }
        }

        val level = when {
            score >= 75 -> RiskLevel.CRITICAL
            score >= 50 -> RiskLevel.HIGH
            else -> RiskLevel.SAFE
        }

        val finalReasons = if (reasons.isNotEmpty()) {
            reasons
        } else {
            listOf("No corrupted manifest headers, embedded Stage 2 APKs, SvcGuard markers, or dangerous banking trojan permission combinations found in this APK.")
        }

        val apkFinding = AppFinding(
            appName = displayName,
            packageName = "Standalone APK ($sizeMb MB)",
            installerLabel = "Local File (Not Installed)",
            isSideloaded = true,
            isWhitelisted = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = false,
            declaresDeviceAdmin = hasAdmin,
            isStandaloneApk = true,
            riskScore = score,
            riskLevel = level,
            badgeType = when (level) {
                RiskLevel.CRITICAL -> AppBadgeType.TROJAN_RISK
                RiskLevel.HIGH -> AppBadgeType.SUSPICIOUS
                RiskLevel.SAFE -> AppBadgeType.APK_FILE
            },
            reasons = finalReasons,
            sha256 = sha256,
            vtSummary = vtSummaryText
        )

        val durationSec = (System.currentTimeMillis() - startMs) / 1000.0
        onLog("", "#94A3B8")
        onLog("==========================================", "#FFB300")
        onLog("  APK AUDIT COMPLETE in ${String.format(Locale.US, "%.1f", durationSec)}s | VERDICT: ${level.name}", "#00E676")
        onLog("==========================================", "#FFB300")
        onProgress(100, "APK Scan Complete")
        delay(120)

        return ScanSummary(
            isStandaloneApkScan = true,
            totalUserApps = 1,
            sideloadedCount = 1,
            oemSkippedCount = 0,
            whitelistedCount = 0,
            activeAccessibilityCount = 0,
            activeDeviceAdminCount = 0,
            vpnActive = isVpnActive(),
            posture = posture,
            criticalCount = if (level == RiskLevel.CRITICAL) 1 else 0,
            highCount = if (level == RiskLevel.HIGH) 1 else 0,
            overallVerdict = level,
            findings = listOf(apkFinding),
            sideloadedApps = listOf(apkFinding),
            accessibilityApps = emptyList(),
            scannedUserAppNames = listOf("$displayName [Standalone APK]"),
            scanDurationSec = durationSec,
            vtModeEnabled = vtEnabled,
            vtConnectionStatus = vtConnectionStatus,
            vtCheckedCount = vtCheckedCount,
            vtRecords = vtRecords
        )
    }

    private fun resolveUriFileName(uri: Uri): String {
        try {
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && cursor.moveToFirst()) {
                    val name = cursor.getString(idx)
                    if (!name.isNullOrBlank()) return name
                }
            }
        } catch (_: Exception) {
            // Fallback below
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "selected.apk"
    }

    private fun readStreamBounded(input: java.io.InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16_384)
        var total = 0
        while (total < maxBytes) {
            val toRead = minOf(buf.size, maxBytes - total)
            val read = input.read(buf, 0, toRead)
            if (read <= 0) break
            out.write(buf, 0, read)
            total += read
        }
        return out.toByteArray()
    }

    private fun extractPrintableAxmlStrings(bytes: ByteArray): String {
        // Extracts both ASCII and UTF-16LE runs from binary AXML string pool
        val sb = StringBuilder(bytes.size / 4)
        for (b in bytes) {
            val c = b.toInt() and 0xFF
            if (c in 32..126) {
                sb.append(c.toChar())
            } else if (c != 0) {
                sb.append(' ')
            }
        }
        return sb.toString()
    }

    private data class DexScanResult(
        val hasSvcGuard: Boolean,
        val hasDynamicDex: Boolean
    )

    private fun scanDexStream(input: java.io.InputStream, maxBytes: Int): DexScanResult {
        val svcBytes = TROJAN_DEX_MARKERS.map { it.toByteArray(Charsets.US_ASCII) }
        val dynBytes = DYNAMIC_DEX_MARKERS.map { it.toByteArray(Charsets.US_ASCII) }
        val maxLen = (svcBytes + dynBytes).maxOfOrNull { it.size } ?: 32
        val chunkSize = 65_536
        val buffer = ByteArray(chunkSize + maxLen)
        var carry = 0
        var totalRead = 0
        var foundSvc = false
        var foundDyn = false

        while (totalRead < maxBytes) {
            val read = input.read(buffer, carry, minOf(chunkSize, maxBytes - totalRead))
            if (read <= 0) break
            totalRead += read
            val total = carry + read
            if (!foundSvc) {
                for (needle in svcBytes) {
                    if (indexOfBytes(buffer, total, needle) >= 0) {
                        foundSvc = true
                        break
                    }
                }
            }
            if (!foundDyn) {
                for (needle in dynBytes) {
                    if (indexOfBytes(buffer, total, needle) >= 0) {
                        foundDyn = true
                        break
                    }
                }
            }
            if (foundSvc && foundDyn) break
            carry = minOf(maxLen - 1, total)
            if (carry > 0) {
                System.arraycopy(buffer, total - carry, buffer, 0, carry)
            }
        }
        return DexScanResult(foundSvc, foundDyn)
    }

    private fun byteArrayZipLooksLikeApk(sample: ByteArray): Boolean {
        return try {
            ZipInputStream(ByteArrayInputStream(sample)).use { zis ->
                var count = 0
                while (count < 200) {
                    val sub = zis.nextEntry ?: break
                    if (sub.name == "AndroidManifest.xml" || sub.name == "classes.dex") return true
                    count++
                }
            }
            false
        } catch (_: Exception) {
            false
        }
    }

    // ------------------------------------------------------------------
    // Shared Helpers
    // ------------------------------------------------------------------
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

    private fun isTrustedPatcherInstaller(installer: String?): Boolean {
        if (installer.isNullOrBlank()) return false
        return TRUSTED_PATCHER_INSTALLERS.contains(installer.lowercase(Locale.US))
    }

    private fun isKnownLegitVpn(pkgName: String): Boolean {
        val lower = pkgName.lowercase(Locale.US)
        return KNOWN_LEGIT_VPN_PREFIXES.any { lower.startsWith(it) }
    }

    private fun isKnownBackgroundHelper(pkgName: String): Boolean {
        val lower = pkgName.lowercase(Locale.US)
        return KNOWN_BACKGROUND_HELPER_PREFIXES.any { lower == it || lower.startsWith(it) }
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
        val nameLower = appName.lowercase(Locale.US).replace("-", " ").replace("_", " ")
        val pkgLower = pkgName.lowercase(Locale.US)
        for (rule in SCAM_LURE_RULES) {
            if (nameLower.contains(rule.keyword) || pkgLower.contains(rule.keyword.replace(" ", ""))) {
                val isOfficial = rule.officialPrefixes.any { pkgLower.startsWith(it.lowercase(Locale.US)) }
                if (!isOfficial) {
                    return "Fake app lure: pretends to be ($appName) outside Play Store with unofficial package ($pkgName)"
                }
            }
        }
        return null
    }

    private data class ApkForensicResult(
        val addedScore: Int,
        val findings: List<String>,
        val looksLikePatchedMod: Boolean,
        val foundSvcGuard: Boolean,
        val usesDynamicDex: Boolean,
        val dexCount: Int,
        val assetsChecked: Int,
        val hasSuspiciousAsset: Boolean = false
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
        var foundSvcGuard = false
        var usesDynamicDex = false
        var hasSuspiciousAsset = false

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
                        if (!usesDynamicDex && isSideloaded && !isWhitelisted && streamContainsMarker(zip, entry, DYNAMIC_DEX_MARKERS)) {
                            usesDynamicDex = true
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
                                hasSuspiciousAsset = true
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
                            hasSuspiciousAsset = true
                            score += 55
                            notes.add(
                                "Disguised encrypted payload pretending to be an image (${entry.name}, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0)"
                            )
                        } else if (!foundEncryptedAsset && hasDropperPerms && !SKIP_ENTROPY_EXTENSIONS.contains(ext) && entropy >= 7.96) {
                            foundEncryptedAsset = true
                            hasSuspiciousAsset = true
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

        val effectiveMod = detectedModSignature && !foundSvcGuard
        return ApkForensicResult(
            addedScore = score,
            findings = notes,
            looksLikePatchedMod = effectiveMod,
            foundSvcGuard = foundSvcGuard,
            usesDynamicDex = usesDynamicDex,
            dexCount = dexCount,
            assetsChecked = assetsChecked,
            hasSuspiciousAsset = hasSuspiciousAsset
        )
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

    private fun getActiveDeviceAdminPackages(): Set<String> {
        val result = mutableSetOf<String>()
        try {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            val admins = dpm?.activeAdmins ?: emptyList()
            for (comp in admins) {
                if (comp.packageName.isNotBlank()) {
                    result.add(comp.packageName)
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
            "app.morphe.manager" -> "Morphe Manager (Trusted Patcher)"
            "app.revanced.manager", "app.revanced.manager.flutter" -> "ReVanced Manager (Trusted Patcher)"
            "com.whatsapp", "com.whatsapp.w4b" -> "WhatsApp (Sideloaded)"
            "org.telegram.messenger", "org.telegram.messenger.web" -> "Telegram (Sideloaded)"
            "com.android.chrome" -> "Chrome Browser (Sideloaded)"
            "com.google.android.packageinstaller", "com.android.packageinstaller" -> "Manual APK Install (Sideloaded)"
            else -> "Sideloaded via $installerPkg"
        }
    }
}
