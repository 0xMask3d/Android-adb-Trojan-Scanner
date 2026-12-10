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
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Calendar
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipInputStream
import kotlin.math.ln

class ScannerEngine(private val context: Context) {

    companion object {
        private const val APP_VERSION_LABEL = "v1.4.4"
        private const val MARKER_XOR_KEY = 0x5A

        private fun decodeMarker(encoded: IntArray): ByteArray {
            val out = ByteArray(encoded.size)
            for (i in encoded.indices) {
                out[i] = (encoded[i] xor MARKER_XOR_KEY).toByte()
            }
            return out
        }

        // Runtime-decoded DEX markers so literal signatures NEVER appear inside our own classes.dex
        private val TROJAN_DEX_MARKER_BYTES: List<ByteArray> by lazy {
            listOf(
                decodeMarker(intArrayOf(22, 9, 44, 57, 29, 47, 59, 40, 62, 97)),
                decodeMarker(intArrayOf(117, 9, 44, 57, 29, 47, 59, 40, 62, 97))
            )
        }

        private val TELEGRAM_BOT_MARKER_BYTES: List<ByteArray> by lazy {
            listOf(
                decodeMarker(intArrayOf(59, 42, 51, 116, 46, 63, 54, 63, 61, 40, 59, 55, 116, 53, 40, 61, 117, 56, 53, 46))
            )
        }

        private val DYNAMIC_DEX_MARKER_BYTES: List<ByteArray> by lazy {
            listOf(
                decodeMarker(intArrayOf(22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40, 97)),
                decodeMarker(intArrayOf(22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 19, 52, 23, 63, 55, 53, 40, 35, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40, 97))
            )
        }

        private val MOD_DEX_MARKER_BYTES: List<ByteArray> by lazy {
            listOf(
                "Lapp/morphe/".toByteArray(Charsets.US_ASCII),
                "Lapp/revanced/".toByteArray(Charsets.US_ASCII)
            )
        }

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
            "de.blinkt.openvpn",
            "org.strongswan.",
            "com.adguard.",
            "com.celzero.bravedns",
            "eu.faircode.netguard",
            "org.torproject.",
            "net.kollnig.",
            "com.v2ray.",
            "app.hiddify.",
            "io.nekohasekai.",
            "com.github.kr328.clash",
            "com.metacubex."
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

        // Tier 1 hard forensic proof (BadPack ZIP tampering, SvcGuard, Embedded Stage 2 APK,
        // Telegram Bot C2, Malformed AXML, VirusTotal >= 3) STILL runs on every package even if listed here.
        private val TRUSTED_PACKAGE_PREFIXES = listOf(
            "app.morphe.",
            "app.revanced.",
            "com.mgoogle.android.gms",
            "org.microg.",
            "com.termux",
            "com.radolyn.ayugram",
            "org.telegram.messenger",
            "org.thunderdog.challegram",
            "org.thoughtcrime.securesms",
            "im.molly.",
            "org.fdroid.",
            "com.looker.droidify",
            "com.machiav3lli.fdroid",
            "com.aurora.",
            "dev.imranr.obtainium",
            "app.accrescent.",
            "moe.shizuku.",
            "com.liskovsoft.",
            "eu.sisik.hackendebug",
            "com.brave.browser",
            "org.cromite.",
            "org.mozilla.",
            "org.videolan.vlc",
            "com.x8bit.bitwarden",
            "keepass2android.",
            "com.kunzisoft.keepass",
            "com.topjohnwu.magisk",
            "me.weishu.kernelsu",
            "com.whatsapp",
            "com.spotify.music",
            "com.google.android.",
            "com.adguard.",
            "com.celzero.bravedns",
            "eu.faircode.netguard",
            "org.adaway",
            "org.blokada.",
            "org.torproject.",
            "net.kollnig.",
            "com.v2ray.",
            "app.hiddify.",
            "io.nekohasekai.",
            "com.wireguard.",
            "ch.protonvpn.",
            "net.mullvad.",
            "com.cloudflare.",
            "com.tailscale.",
            "org.kde.kdeconnect_tp",
            "nodomain.freeyourgadget.gadgetbridge",
            "io.github.sds100.keymapper",
            "net.typeblog.shelter",
            "com.oasisfeng.island",
            "eu.thedarken.sdm",
            "de.nulide.findmydevice",
            "net.dinglisch.android.taskerm",
            "com.arlosoft.macrodroid",
            "com.llamalab.automate",
            "io.github.muntashirakon.AppManager",
            "com.mask3d.trojanscanner"
        )

        private data class LureRule(val keyword: String, val officialPrefixes: List<String>)

        private val SCAM_LURE_RULES = listOf(
            // Traffic & Vehicle lures
            LureRule("mparivahan", listOf("com.nic.mparivahan")),
            LureRule("parivahan", listOf("com.nic.mparivahan", "in.gov.parivahan")),
            LureRule("echallan", listOf("com.nic.mparivahan", "in.gov.parivahan")),
            LureRule("e challan", listOf("com.nic.mparivahan", "in.gov.parivahan")),
            LureRule("rto challan", listOf("com.nic.mparivahan")),
            LureRule("traffic fine", listOf("com.nic.mparivahan")),
            LureRule("vahan", listOf("com.nic.mparivahan", "in.gov.parivahan")),
            // Telecom & Media lures
            LureRule("myjio", listOf("com.jio.myjio")),
            LureRule("telegram premium", listOf("org.telegram.")),
            LureRule("google iptv", emptyList()),
            // Banking, Cards & KYC lures
            LureRule("yono sbi", listOf("com.sbi.lotusintouch", "com.sbi.sbifreedomplus")),
            LureRule("sbi yono", listOf("com.sbi.lotusintouch", "com.sbi.sbifreedomplus")),
            LureRule("hdfc bank", listOf("com.snapwork.hdfc")),
            LureRule("icici imobile", listOf("com.csam.icici.bank.imobile")),
            LureRule("axis mobile", listOf("com.axis.mobile")),
            LureRule("canara bank", listOf("com.canarabank.mobility")),
            LureRule("pnb one", listOf("com.version1")),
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
            LureRule("pmay", listOf("in.gov.pmay", "com.nic.pmay")),
            LureRule("epfo", listOf("in.gov.umang.negd.g2c")),
            LureRule("maadhaar", listOf("in.gov.uidai.maadhaarplus")),
            LureRule("aadhaar", listOf("in.gov.uidai.")),
            LureRule("digilocker", listOf("com.digilocker.android")),
            LureRule("fastag", listOf("com.ihmcl.", "com.paytm.", "in.org.npci.", "com.phonepe.", "com.snapwork.hdfc", "com.csam.icici.", "com.axis.mobile", "com.sbi.")),
            // Wedding invitation / Utility bill / Courier lures
            LureRule("wedding invitation", emptyList()),
            LureRule("wedding card", emptyList()),
            LureRule("shaadi card", emptyList()),
            LureRule("invitation card", emptyList()),
            LureRule("electricity bill", emptyList()),
            LureRule("power bill", emptyList()),
            LureRule("kseb", listOf("com.kseb.ksebapp", "in.kseb.ksebapp", "in.gov.kseb")),
            LureRule("bescom", listOf("com.bescom.mithra", "in.co.bescom.mithra")),
            LureRule("msedcl", listOf("com.msedcl.app")),
            LureRule("gas kyc", emptyList()),
            LureRule("indane gas", listOf("cx.indianoil.in")),
            LureRule("india post", listOf("com.cept.postinfo", "in.gov.indiapost.postinfo")),
            LureRule("indiapost", listOf("com.cept.postinfo", "in.gov.indiapost.postinfo")),
            LureRule("dtdc", listOf("com.dtdc.my")),
            LureRule("bluedart", listOf("com.bluedart.android")),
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
            ".gz", ".zip", ".jar", ".xz", ".zst", ".br", ".7z", ".lz4", ".bz2", ".lzma",
            ".imy", ".whl", ".pyc", ".tflite", ".onnx", ".pt", ".pb", ".bin",
            ".wasm", ".pak", ".unity3d", ".bundle", ".db", ".sqlite", ".realm",
            ".pdf", ".epub", ".dat", ".idx", ".flt", ".crx", ".dic", ".mmdb"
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
    // MODE A: Full 4-Pass Device Scan (Zero-False-Positive 2-Tier + BadPack Engine)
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

        onLog("", "#94A3B8")
        onLog("[PASS 2/4] Auditing active Accessibility hooks & Device Admins...", "#00E5FF")

        val activeAccessibilityPkgs = getActiveAccessibilityPackages()
        val activeDeviceAdminPkgs = getActiveDeviceAdminPackages()
        val activeNotifListenerPkgs = getActiveNotificationListenerPackages()

        if (activeAccessibilityPkgs.isEmpty()) {
            onLog("  > Active Accessibility  : NONE", "#00E676")
        } else {
            onLog("  > Active Accessibility  : ${activeAccessibilityPkgs.size}", "#FFAB00")
            for (accPkg in activeAccessibilityPkgs) {
                val tag = when {
                    isWhitelistedPackage(accPkg) || isTrustedPatcherInstaller(rawInstallerMap[accPkg]) -> "Trusted"
                    sideloadedPackages.contains(accPkg) -> "Sideloaded"
                    else -> "Store / System"
                }
                val col = if (tag == "Sideloaded") "#FFAB00" else "#CBD5E1"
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
                val tag = if (sideloadedPackages.contains(admPkg)) "Sideloaded" else "Store"
                val col = if (tag == "Sideloaded") "#FFAB00" else "#CBD5E1"
                onLog("     * $admPkg [$tag]", col)
            }
        }

        onProgress(30, "PASS 3/4: Deep 2-tier APK & BadPack forensics...")
        delay(120)

        onLog("", "#94A3B8")
        onLog("[PASS 3/4] Running 2-tier APK forensics (raw ZIP BadPack parser + kill-chains)...", "#00E5FF")
        onLog("  > Tier 1 Proof : BadPack ZIP header/path tampering, corrupted AXML, embedded Stage 2 APKs (Manifest+DEX), SvcGuard, Telegram Bot C2", "#94A3B8")
        onLog("  > Tier 2 Chains: Active takeover hooks, hidden launcherless trojans, OTP/Call hijacks, NFC relay, Fake VPN, Scam Lures", "#94A3B8")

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
            val hasActiveNotif = activeNotifListenerPkgs.contains(pkgName)

            if (!isSideloaded && !hasActiveAcc && !hasActiveAdmin) {
                return@forEachIndexed
            }

            val perms = pkg.requestedPermissions?.toSet() ?: emptySet()
            val hasInstallPerm = perms.contains("android.permission.REQUEST_INSTALL_PACKAGES")
            val hasQueryAll = perms.contains("android.permission.QUERY_ALL_PACKAGES")
            val hasInternet = perms.contains("android.permission.INTERNET")
            val hasSmsRead = perms.contains("android.permission.READ_SMS") ||
                perms.contains("android.permission.RECEIVE_SMS")
            val hasSmsSend = perms.contains("android.permission.SEND_SMS")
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
            val declaresAutofillService = pkg.services?.any {
                it.permission == "android.permission.BIND_AUTOFILL_SERVICE"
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
            var isTrustedOrPatched = isWhitelisted
            val sourceDir = appInfo.sourceDir
            var apkForensics = ApkForensicResult()

            if (!sourceDir.isNullOrBlank() && File(sourceDir).canRead()) {
                deepApkScannedCount++
                apkForensics = inspectApkFileRaw(sourcePath = sourceDir)
                if (apkForensics.looksLikePatchedMod) {
                    isTrustedOrPatched = true
                }
                sha256 = computeFileSha256(File(sourceDir))
            }

            // --------------------------------------------------------------
            // TIER 1: Hard Forensic Proof (Runs even if package name is spoofed!)
            // --------------------------------------------------------------
            if (apkForensics.badPackFindings.isNotEmpty() && isSideloaded) {
                isTrustedOrPatched = false
                score += 85
                reasons.addAll(apkForensics.badPackFindings)
            }

            if (apkForensics.foundSvcGuard) {
                isTrustedOrPatched = false
                score += 90
                reasons.add("Confirmed banking trojan background service marker found inside classes.dex")
            }

            if (apkForensics.embeddedApkName != null) {
                isTrustedOrPatched = false
                score += 85
                reasons.add("Hidden Stage 2 APK payload (AndroidManifest + classes.dex) embedded inside ${apkForensics.embeddedApkName}")
            }

            if (apkForensics.foundTelegramBotC2 && (hasSmsRead || declaresAccService || hasActiveAcc || declaresNotifListener)) {
                isTrustedOrPatched = false
                score += 85
                reasons.add("Hardcoded Telegram Bot API C2 channel combined with SMS or Accessibility hooks (classic OTP stealer)")
            }

            val hasAnySensitiveCap = hasInstallPerm || hasSmsRead || hasSmsSend ||
                declaresAccService || hasActiveAcc || declaresDeviceAdmin || hasActiveAdmin ||
                declaresNotifListener || hasOverlayPerm || declaresVpnService || isLauncherless

            if (apkForensics.malformedManifest && isSideloaded) {
                if (hasAnySensitiveCap) {
                    isTrustedOrPatched = false
                    score += 65
                    reasons.add("Corrupted AndroidManifest.xml AXML header paired with sensitive permissions (banking dropper evasion)")
                } else {
                    score += 25
                }
            }

            // --------------------------------------------------------------
            // TIER 2: Strict Multi-Signal Trojan Kill-Chains (Zero False Positives)
            // --------------------------------------------------------------
            if (isSideloaded && !isTrustedOrPatched) {
                val lureWarning = checkScamLureImpersonation(appName, pkgName, true)
                val certs = getCertFingerprints(pkg)
                val hasAospTestKey = certs.any { it.sha256 == AOSP_TESTKEY_SHA256 }
                val hasAnyTestCert = certs.any { it.isTestOrDebug }
                val certIssue = checkSigningCert(pkg)
                val legitVpn = isKnownLegitVpn(pkgName)

                if (apkForensics.disguisedImageDetail != null &&
                    (hasInstallPerm || declaresAccService || hasActiveAcc || declaresDeviceAdmin || hasSmsRead || isLauncherless || lureWarning != null)
                ) {
                    score += 55
                    reasons.add("Disguised encrypted payload pretending to be an image (${apkForensics.disguisedImageDetail}) paired with sensitive hooks")
                }

                // Kill-Chain 1: Scam Lure Impersonation + Dangerous Capability
                if (lureWarning != null) {
                    val lureHasDanger = hasInstallPerm || hasSmsRead || declaresAccService || hasActiveAcc ||
                        declaresDeviceAdmin || hasActiveAdmin || declaresNotifListener ||
                        hasOverlayPerm || hasAnyTestCert || isLauncherless ||
                        apkForensics.malformedManifest || apkForensics.badPackFindings.isNotEmpty()
                    if (lureHasDanger) {
                        score += 65
                        reasons.add(lureWarning)
                        if ((hasInstallPerm && hasQueryAll) || declaresAccService || declaresDeviceAdmin || (hasSmsRead && hasInternet) || hasAospTestKey) {
                            score += 15
                        }
                    }
                }

                // Kill-Chain 1b: Public AOSP TestKey + Dropper / Spyware permissions (even without scam filename)
                if (hasAospTestKey && hasInstallPerm && hasInternet &&
                    (hasQueryAll || isLauncherless || declaresAccService || declaresDeviceAdmin || hasSmsRead)
                ) {
                    score += 65
                    reasons.add("Signed with public AOSP TestKey and holds silent app-installer / spyware permissions (banking dropper pattern)")
                }

                // Kill-Chain 2: Active Accessibility Takeover
                if (hasActiveAcc) {
                    val accCorroborators = mutableListOf<String>()
                    if (hasSmsRead && hasInternet) accCorroborators.add("SMS + Internet")
                    if (hasActiveAdmin || declaresDeviceAdmin) accCorroborators.add("Device Admin")
                    if (isLauncherless) accCorroborators.add("Hidden Icon")
                    if (lureWarning != null) accCorroborators.add("Scam Lure")
                    if (hasAnyTestCert) accCorroborators.add("AOSP TestKey")
                    if (declaresVpnService && !legitVpn) accCorroborators.add("Suspicious VPN")
                    if (hasOverlayPerm && hasInternet && !declaresAutofillService) accCorroborators.add("Screen Overlay")

                    if (accCorroborators.size >= 2) {
                        score += 80
                        reasons.add("ACTIVE Accessibility Service on a sideloaded app combined with ${accCorroborators.joinToString(", ")} (remote banking takeover pattern)")
                    } else if (accCorroborators.size == 1) {
                        if (accCorroborators[0] == "Screen Overlay") {
                            score += 60
                            reasons.add("ACTIVE Accessibility Service paired with Screen Overlay + Internet on a non-autofill sideloaded app")
                        } else {
                            score += 80
                            reasons.add("ACTIVE Accessibility Service on a sideloaded app combined with ${accCorroborators[0]}")
                        }
                    }
                }

                // Kill-Chain 2b: Active Device Admin + Trojan Corroborator
                if (hasActiveAdmin) {
                    val adminCorrob = (hasSmsRead && hasInternet) || declaresAccService || hasActiveAcc ||
                        isLauncherless || (hasOverlayPerm && hasInternet) || lureWarning != null ||
                        hasAnyTestCert || (declaresVpnService && !legitVpn)
                    if (adminCorrob) {
                        score += 65
                        reasons.add("ACTIVE Device Administrator on a sideloaded app paired with spyware or phishing hooks (uninstall blocker)")
                    }
                }

                // Kill-Chain 3: Hidden Launcherless App + Active/Banking Hooks
                if (isLauncherless) {
                    val hiddenStrong = hasActiveAcc || hasActiveAdmin || (hasSmsRead && hasInternet) ||
                        (declaresAccService && hasInternet) || (declaresDeviceAdmin && hasInternet) ||
                        (hasActiveNotif && hasInternet) ||
                        (declaresNotifListener && hasInternet && (hasBootPerm || hasAnyTestCert || hasOverlayPerm)) ||
                        (hasInstallPerm && hasInternet && hasAospTestKey)
                    if (hiddenStrong) {
                        score += 65
                        reasons.add("Hidden launcherless app (no home screen icon) combined with active or banking spyware hooks")
                        if (hasSmsRead || declaresAccService || hasActiveAcc || declaresDeviceAdmin || hasActiveAdmin) {
                            score += 15
                        }
                    }
                }

                // Kill-Chain 4: OTP / Call Forwarding / USSD Stealer
                if (hasSmsRead && hasInternet) {
                    val hasStealthOrTakeover = declaresAccService || hasActiveAcc ||
                        declaresDeviceAdmin || hasActiveAdmin || isLauncherless ||
                        lureWarning != null || hasAnyTestCert ||
                        (hasOverlayPerm && (hasCallPerm || hasSmsSend))
                    if (hasStealthOrTakeover) {
                        score += 55
                        reasons.add("Sideloaded app combines SMS + Internet with stealth or takeover hooks (OTP exfiltration pattern)")
                        if (hasCallPerm) {
                            score += 20
                            reasons.add("Also requests Call / USSD permissions alongside SMS (call forwarding hijack pattern)")
                        }
                        if (hasSmsSend) {
                            score += 10
                            reasons.add("Also requests SEND_SMS (silent OTP forwarding capability)")
                        }
                        if (declaresAccService || declaresDeviceAdmin) {
                            score += 15
                        }
                    }
                }

                // Kill-Chain 5: Fake VPN / Play Protect Blocker
                if (declaresVpnService && !legitVpn) {
                    val vpnTrojanPair = hasActiveAcc || declaresAccService ||
                        hasActiveAdmin || declaresDeviceAdmin ||
                        (hasSmsRead && hasInternet) || isLauncherless || lureWarning != null
                    if (vpnTrojanPair) {
                        score += 65
                        reasons.add("Suspicious VPN service paired with Accessibility, Device Admin, SMS, or stealth hooks (Play Protect blocker pattern)")
                    }
                }

                // Kill-Chain 6: NFC Ghost-Tapping Card Relay
                if ((hasNfcPerm || declaresNfcService) && hasInternet &&
                    (hasActiveAcc || declaresAccService || hasSmsRead || isLauncherless || lureWarning != null || (hasOverlayPerm && hasAnyTestCert))
                ) {
                    score += 65
                    reasons.add("NFC card relay risk: combines NFC access with Internet and Accessibility, SMS, or stealth hooks")
                }

                // Kill-Chain 7: Notification Listener OTP Stealer
                if ((hasActiveNotif || declaresNotifListener) && hasInternet &&
                    (isLauncherless || lureWarning != null || hasAnyTestCert || declaresAccService || hasActiveAcc || declaresDeviceAdmin || hasActiveAdmin)
                ) {
                    score += 55
                    reasons.add("Notification Listener with Internet paired with stealth or takeover hooks (OTP notification capture)")
                }

                // Corroboration-ONLY boosters
                if (certIssue != null && score >= 50) {
                    score += 15
                    reasons.add(certIssue)
                }
                if (apkForensics.usesDynamicDex && (apkForensics.hasHighEntropyAsset || (hasBootPerm && (hasSmsRead || declaresAccService))) && score >= 50) {
                    score += 20
                    reasons.add("Uses dynamic runtime DEX loading (DexClassLoader) alongside encrypted assets or boot persistence")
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
                isTrustedOrPatched -> AppBadgeType.TRUSTED_MOD
                else -> AppBadgeType.SIDELOADED
            }

            val displayReasons = if (reasons.isNotEmpty()) {
                reasons.distinct()
            } else if (hasActiveAcc) {
                listOf("Accessibility Service is currently ON for this app. No banking trojan kill-chain found; review in Accessibility Settings if unexpected.")
            } else if (hasActiveAdmin) {
                listOf("Device Administrator is currently ON for this app. No banking trojan kill-chain found; disable before uninstalling if unexpected.")
            } else if (isTrustedOrPatched) {
                listOf("Verified trusted mod or open source app. No banking trojan hooks or dropper payloads detected.")
            } else {
                listOf("Installed outside Play Store. No banking trojan hooks or dropper payloads detected.")
            }

            val item = AppFinding(
                appName = appName,
                packageName = pkgName,
                installerLabel = installerMap[pkgName] ?: "Official Store / System",
                isSideloaded = isSideloaded,
                isWhitelisted = isTrustedOrPatched,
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
                val statusTag = if (isTrustedOrPatched) "CLEAN/TRUSTED" else "CLEAN"
                onLog("  [$statusTag] $appName ($pkgName) | $partsNote", "#94A3B8")
            }

            if (vtEnabled && sha256.isNotEmpty()) {
                val skipLocalPatch = installedByTrustedPatcher && level == RiskLevel.SAFE &&
                    !apkForensics.foundSvcGuard && apkForensics.badPackFindings.isEmpty()
                if (!skipLocalPatch && (level != RiskLevel.SAFE || !isTrustedOrPatched)) {
                    val vtRank = score +
                        (if (isSideloaded) 20 else 0) +
                        (if (hasSmsRead || declaresAccService || declaresDeviceAdmin || declaresNotifListener) 15 else 0) +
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
                                summaryText = "Low-confidence vendor noise (${vt.malicious}/${vt.totalEngines} engines, not counted as trojan)"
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
                                    malicious = 0, suspicious = 0, harmless = 0, undetected = 0, totalEngines = 0,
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
                                    malicious = 0, suspicious = 0, harmless = 0, undetected = 0, totalEngines = 0,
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
                                    malicious = 0, suspicious = 0, harmless = 0, undetected = 0, totalEngines = 0,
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
                                    malicious = 0, suspicious = 0, harmless = 0, undetected = 0, totalEngines = 0,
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
    // MODE B: Standalone "SCAN APK" (Raw Tolerant ZIP + BadPack + Certs, Zero Permissions)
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
        onLog("  Mode : Zero Storage Write (Raw Tolerant ZIP Engine)", "#94A3B8")
        onLog("==========================================", "#FFB300")
        delay(100)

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
        var malformedManifest = false
        var foundSvcGuard = false
        var foundTelegramBotC2 = false
        var usesDynamicDex = false
        var hasHighEntropyAsset = false
        var foundEmbeddedApkName: String? = null
        var disguisedImageDetail: String? = null
        var looksLikePatchedMod = false
        var axmlText = ""
        val badPackFindings = mutableListOf<String>()
        var hasAospTestKey = false
        var hasDebugCert = false

        var hasSmsRead = false
        var hasSmsSend = false
        var hasInternet = false
        var hasCall = false
        var hasNfc = false
        var hasBoot = false
        var hasAcc = false
        var hasAdmin = false
        var hasNotif = false
        var hasVpn = false
        var hasAutofill = false
        var hasInstall = false
        var hasQueryAll = false
        var hasOverlay = false

        if (!validZipHeader) {
            score += 60
            reasons.add("File does not have a valid APK / ZIP header. Do not install corrupted or disguised files.")
            onLog("  [!] Invalid APK ZIP signature!", "#FF5252")
        } else {
            onProgress(35, "Auditing raw ZIP structure & BadPack headers...")
            onLog("", "#94A3B8")
            onLog("[INSPECTING APK ARCHIVE (RAW ZIP PARSER)]", "#00E5FF")

            var usedRawChannel = false
            try {
                context.contentResolver.openFileDescriptor(apkUri, "r")?.use { pfd ->
                    FileInputStream(pfd.fileDescriptor).use { fis ->
                        val channel = fis.channel
                        val archive = RawApkZipReader.parse(channel)
                        if (archive.validZip && !archive.isZip64) {
                            usedRawChannel = true
                            badPackFindings.addAll(archive.badPackFindings)
                            for (bp in archive.badPackFindings) {
                                onLog("  [CRITICAL] $bp", "#FF5252")
                            }

                            // Inspect APK signing certificates (v1 + v2/v3)
                            val certCheck = RawApkZipReader.inspectSigningCertificates(
                                channel = channel,
                                archive = archive,
                                aospTestKeySha256 = AOSP_TESTKEY_SHA256
                            )
                            hasAospTestKey = certCheck.hasAospTestKey
                            hasDebugCert = certCheck.hasAndroidDebugCert
                            if (hasAospTestKey) {
                                onLog("  [!] Signing Certificate : Public AOSP TestKey (reused by banking trojan droppers)", "#FFAB00")
                            } else if (hasDebugCert) {
                                onLog("  [i] Signing Certificate : Generic Android Debug key", "#FFAB00")
                            }

                            for (entry in archive.entries) {
                                if (entry.isDirectory) continue
                                val name = entry.name
                                val nameLower = name.lowercase(Locale.US)

                                if (nameLower.startsWith("assets/morphe/") ||
                                    nameLower.startsWith("assets/revanced/") ||
                                    name == "META-INF/MORPHE.SF" ||
                                    name == "META-INF/REVANCED.SF"
                                ) {
                                    looksLikePatchedMod = true
                                }

                                if (name == "AndroidManifest.xml" && !hasManifest) {
                                    hasManifest = true
                                    val manifestBytes = RawApkZipReader.readEntryBytes(channel, entry, 8_000_000)
                                    val wasTruncated = manifestBytes.size >= 8_000_000
                                    if (!wasTruncated && isAxmlMalformed(manifestBytes)) {
                                        malformedManifest = true
                                        onLog("  [!] Malformed AndroidManifest.xml AXML header detected!", "#FF5252")
                                    } else {
                                        onLog("  > AndroidManifest.xml : Valid AXML structure", "#00E676")
                                    }
                                    axmlText = extractPrintableAxmlStrings(manifestBytes)
                                    hasSmsRead = axmlText.contains("permission.READ_SMS") || axmlText.contains("permission.RECEIVE_SMS")
                                    hasSmsSend = axmlText.contains("permission.SEND_SMS")
                                    hasInternet = axmlText.contains("permission.INTERNET")
                                    hasCall = axmlText.contains("permission.CALL_PHONE") || axmlText.contains("permission.PROCESS_OUTGOING_CALLS")
                                    hasNfc = axmlText.contains("permission.NFC") || axmlText.contains("permission.BIND_NFC_SERVICE")
                                    hasBoot = axmlText.contains("permission.RECEIVE_BOOT_COMPLETED")
                                    hasAcc = axmlText.contains("permission.BIND_ACCESSIBILITY_SERVICE")
                                    hasAdmin = axmlText.contains("permission.BIND_DEVICE_ADMIN")
                                    hasNotif = axmlText.contains("permission.BIND_NOTIFICATION_LISTENER_SERVICE")
                                    hasVpn = axmlText.contains("permission.BIND_VPN_SERVICE")
                                    hasAutofill = axmlText.contains("permission.BIND_AUTOFILL_SERVICE")
                                    hasInstall = axmlText.contains("permission.REQUEST_INSTALL_PACKAGES")
                                    hasQueryAll = axmlText.contains("permission.QUERY_ALL_PACKAGES")
                                    hasOverlay = axmlText.contains("permission.SYSTEM_ALERT_WINDOW")
                                } else if (nameLower.startsWith("classes") && nameLower.endsWith(".dex") && entry.uncompSize <= 16_000_000L) {
                                    dexCount++
                                    RawApkZipReader.streamEntry(channel, entry, 16_000_000) { dexIn ->
                                        val dexResult = scanDexStream(dexIn, 16_000_000)
                                        if (dexResult.hasSvcGuard) foundSvcGuard = true
                                        if (dexResult.hasTelegramBotC2) foundTelegramBotC2 = true
                                        if (dexResult.hasDynamicDex) usesDynamicDex = true
                                        if (dexResult.hasModSignature) looksLikePatchedMod = true
                                    }
                                } else if (nameLower.startsWith("assets/") && !SAFE_ASSET_FOLDERS.any { nameLower.startsWith(it) }) {
                                    val approxSize = maxOf(entry.uncompSize, entry.compSize)
                                    if (approxSize >= 32_768L) {
                                        val sample = RawApkZipReader.readEntryBytes(channel, entry, 131_072)
                                        if (sample.size >= 32_768) {
                                            assetsChecked++
                                            val isZip = sample[0] == 0x50.toByte() &&
                                                sample[1] == 0x4B.toByte() &&
                                                sample[2] == 0x03.toByte() &&
                                                sample[3] == 0x04.toByte()
                                            if (isZip) {
                                                if (foundEmbeddedApkName == null && byteArrayZipLooksLikeApk(sample)) {
                                                    foundEmbeddedApkName = name
                                                    onLog("  [CRITICAL] Embedded Stage 2 APK (Manifest+DEX) detected: $name", "#FF5252")
                                                }
                                            } else {
                                                val entropy = shannonEntropy(sample)
                                                val ext = nameLower.substringAfterLast('/', "").let { fn ->
                                                    val dot = fn.lastIndexOf('.')
                                                    if (dot >= 0) fn.substring(dot) else ""
                                                }
                                                if (disguisedImageDetail == null && IMAGE_EXTENSIONS.contains(ext) && !hasValidImageMagic(sample) && entropy >= 7.90) {
                                                    disguisedImageDetail = "$name, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0"
                                                } else if (!SKIP_ENTROPY_EXTENSIONS.contains(ext) && entropy >= 7.96) {
                                                    hasHighEntropyAsset = true
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                onLog("  [i] Seekable raw reader fallback: ${e.localizedMessage}", "#94A3B8")
            }

            // Fallback ONLY if a non-seekable content provider or ZIP64 prevented FileChannel reading
            if (!usedRawChannel) {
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
                                    val manifestBytes = readStreamBounded(zis, 8_000_000)
                                    if (manifestBytes.size < 8_000_000 && isAxmlMalformed(manifestBytes)) {
                                        malformedManifest = true
                                    }
                                    axmlText = extractPrintableAxmlStrings(manifestBytes)
                                    hasSmsRead = axmlText.contains("permission.READ_SMS") || axmlText.contains("permission.RECEIVE_SMS")
                                    hasSmsSend = axmlText.contains("permission.SEND_SMS")
                                    hasInternet = axmlText.contains("permission.INTERNET")
                                    hasCall = axmlText.contains("permission.CALL_PHONE") || axmlText.contains("permission.PROCESS_OUTGOING_CALLS")
                                    hasNfc = axmlText.contains("permission.NFC") || axmlText.contains("permission.BIND_NFC_SERVICE")
                                    hasBoot = axmlText.contains("permission.RECEIVE_BOOT_COMPLETED")
                                    hasAcc = axmlText.contains("permission.BIND_ACCESSIBILITY_SERVICE")
                                    hasAdmin = axmlText.contains("permission.BIND_DEVICE_ADMIN")
                                    hasNotif = axmlText.contains("permission.BIND_NOTIFICATION_LISTENER_SERVICE")
                                    hasVpn = axmlText.contains("permission.BIND_VPN_SERVICE")
                                    hasAutofill = axmlText.contains("permission.BIND_AUTOFILL_SERVICE")
                                    hasInstall = axmlText.contains("permission.REQUEST_INSTALL_PACKAGES")
                                    hasQueryAll = axmlText.contains("permission.QUERY_ALL_PACKAGES")
                                    hasOverlay = axmlText.contains("permission.SYSTEM_ALERT_WINDOW")
                                } else if (nameLower.startsWith("classes") && nameLower.endsWith(".dex")) {
                                    dexCount++
                                    val dexResult = scanDexStream(zis, 16_000_000)
                                    if (dexResult.hasSvcGuard) foundSvcGuard = true
                                    if (dexResult.hasTelegramBotC2) foundTelegramBotC2 = true
                                    if (dexResult.hasDynamicDex) usesDynamicDex = true
                                    if (dexResult.hasModSignature) looksLikePatchedMod = true
                                }
                            }
                        }
                    }
                } catch (e: Exception) {
                    val msg = e.localizedMessage.orEmpty()
                    if (msg.contains("Invalid zip entry path", ignoreCase = true) ||
                        msg.contains("encrypted", ignoreCase = true) ||
                        msg.contains("unsupported compression", ignoreCase = true)
                    ) {
                        badPackFindings.add("BadPack evasion triggered Android ZipPathValidator: $msg")
                        onLog("  [CRITICAL] BadPack ZipPathValidator evasion: $msg", "#FF5252")
                    } else {
                        onLog("  [!] Stream inspection warning: $msg", "#FFAB00")
                    }
                }
            }

            onLog("  > DEX files checked   : $dexCount", "#E2E8F0")
            onLog("  > Large assets audited: $assetsChecked", "#E2E8F0")

            val axmlLower = axmlText.lowercase(Locale.US)
            val isSelfApk = axmlLower.contains(context.packageName.lowercase(Locale.US))
            val isKnownTrustedApk = isSelfApk || looksLikePatchedMod ||
                TRUSTED_PACKAGE_PREFIXES.any { prefix -> axmlLower.contains(prefix.lowercase(Locale.US)) }
            val isLegitVpnApk = KNOWN_LEGIT_VPN_PREFIXES.any { prefix -> axmlLower.contains(prefix.lowercase(Locale.US)) }

            if (isSelfApk) {
                onLog("  > Recognized Package  : Android Trojan Scanner (${context.packageName})", "#00E676")
            }

            if (!hasManifest && badPackFindings.isEmpty()) {
                score += 40
                reasons.add("Missing AndroidManifest.xml inside APK archive")
            }

            // TIER 1: Hard Forensic Proof (NO hash blocklist! Pure generic forensic detection)
            if (badPackFindings.isNotEmpty() && !isSelfApk) {
                score += 85
                reasons.addAll(badPackFindings)
            }

            if (foundSvcGuard && !isSelfApk) {
                score += 90
                reasons.add("Confirmed banking trojan background service marker found inside classes.dex")
                onLog("  [CRITICAL] Banking trojan DEX marker found!", "#FF5252")
            }

            if (foundEmbeddedApkName != null && !isSelfApk) {
                score += 85
                reasons.add("Hidden Stage 2 APK payload (AndroidManifest + classes.dex) embedded inside $foundEmbeddedApkName")
            }

            if (foundTelegramBotC2 && !isSelfApk && (hasSmsRead || hasAcc || hasNotif)) {
                score += 85
                reasons.add("Hardcoded Telegram Bot API C2 channel combined with SMS or Accessibility hooks")
                onLog("  [CRITICAL] Telegram Bot API OTP exfiltration pattern found!", "#FF5252")
            }

            val hasAnySensitiveCap = hasInstall || hasSmsRead || hasSmsSend ||
                hasAcc || hasAdmin || hasNotif || hasOverlay || hasVpn
            if (malformedManifest && !isSelfApk) {
                if (hasAnySensitiveCap) {
                    score += 65
                    reasons.add("Corrupted AndroidManifest.xml AXML header paired with sensitive permissions (dropper evasion)")
                } else {
                    score += 25
                }
            }

            // TIER 2: Strict Multi-Signal Kill-Chains (Zero False Positives on Legit APKs)
            if (!isKnownTrustedApk && !isSelfApk) {
                val cleanBaseName = displayName.removeSuffix(".apk").removeSuffix(".APK")
                val lureHit = checkScamLureImpersonation(cleanBaseName, axmlText, true)
                val hasAnyTestCert = hasAospTestKey || hasDebugCert

                if (disguisedImageDetail != null && (hasInstall || hasAcc || hasAdmin || hasSmsRead || lureHit != null)) {
                    score += 55
                    reasons.add("Disguised encrypted payload pretending to be an image ($disguisedImageDetail) paired with sensitive permissions")
                }

                if (lureHit != null) {
                    val lureHasDanger = hasInstall || hasSmsRead || hasAcc || hasAdmin || hasNotif ||
                        hasOverlay || malformedManifest || hasAnyTestCert || badPackFindings.isNotEmpty()
                    if (lureHasDanger) {
                        score += 65
                        reasons.add("Suspicious scam lure APK ($displayName) requesting risky permissions or using dropper tricks. Install official apps only from Google Play Store.")
                        if ((hasInstall && hasQueryAll) || hasAcc || hasAdmin || (hasSmsRead && hasInternet) || hasAospTestKey) {
                            score += 15
                        }
                    }
                }

                if (hasAospTestKey && hasInstall && hasInternet && (hasQueryAll || hasAcc || hasAdmin || hasSmsRead)) {
                    score += 65
                    reasons.add("Signed with generic public AOSP TestKey and holds silent app-installer / dropper permissions")
                }

                if (hasSmsRead && hasInternet) {
                    val hasStealthOrTakeover = hasAcc || hasAdmin || lureHit != null || hasAnyTestCert || (hasOverlay && (hasCall || hasSmsSend))
                    if (hasStealthOrTakeover) {
                        score += 55
                        reasons.add("Requests SMS + Internet paired with Accessibility, Device Admin, overlay, or scam lure (OTP stealer pattern)")
                        if (hasCall) score += 20
                        if (hasSmsSend) score += 10
                        if (hasAcc || hasAdmin) score += 15
                    }
                }

                if (hasAcc && hasInternet && !hasAutofill) {
                    if (hasAdmin || hasSmsRead || hasOverlay) {
                        score += 65
                        reasons.add("Declares Accessibility Service paired with Device Admin, SMS, or Screen Overlay + Internet (remote takeover pattern)")
                    }
                }

                if (hasVpn && !isLegitVpnApk && (hasAcc || hasAdmin || (hasSmsRead && hasInternet) || lureHit != null)) {
                    score += 65
                    reasons.add("Declares VPN service alongside Accessibility, Device Admin, or SMS hooks (Play Protect blocker pattern)")
                }

                if (hasNfc && hasInternet && (hasAcc || hasSmsRead || lureHit != null)) {
                    score += 65
                    reasons.add("NFC card relay risk: requests NFC + Internet + Accessibility or SMS hooks")
                }

                if (hasNotif && hasInternet && (hasAcc || hasAdmin || lureHit != null || hasAnyTestCert)) {
                    score += 55
                    reasons.add("Declares Notification Listener + Internet paired with Accessibility, Device Admin, or scam lure")
                }

                if (hasAospTestKey && score >= 50) {
                    score += 15
                    reasons.add("Signed with generic public Android AOSP TestKey (commonly reused by banking trojan droppers)")
                }

                if (usesDynamicDex && (hasHighEntropyAsset || (hasBoot && (hasSmsRead || hasAcc))) && score >= 50) {
                    score += 20
                    reasons.add("Uses dynamic runtime DEX loading (DexClassLoader) alongside encrypted assets or boot persistence")
                }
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
                        vtSummaryText = "Low-confidence vendor noise (${vt.malicious}/${vt.totalEngines} engines, not counted as trojan)"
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
            reasons.distinct()
        } else {
            listOf("No BadPack ZIP tampering, corrupted manifest headers, embedded Stage 2 APKs, banking trojan DEX markers, or confirmed trojan kill-chains found in this APK.")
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
        val verdictCol = when (level) {
            RiskLevel.CRITICAL -> "#FF5252"
            RiskLevel.HIGH -> "#FF7043"
            RiskLevel.SAFE -> "#00E676"
        }
        onLog("  APK AUDIT COMPLETE in ${String.format(Locale.US, "%.1f", durationSec)}s | VERDICT: ${level.name}", verdictCol)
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
        val hasTelegramBotC2: Boolean,
        val hasDynamicDex: Boolean,
        val hasModSignature: Boolean
    )

    private fun scanDexStream(input: java.io.InputStream, maxBytes: Int): DexScanResult {
        val svcBytes = TROJAN_DEX_MARKER_BYTES
        val tgBytes = TELEGRAM_BOT_MARKER_BYTES
        val dynBytes = DYNAMIC_DEX_MARKER_BYTES
        val modBytes = MOD_DEX_MARKER_BYTES
        val maxLen = (svcBytes + tgBytes + dynBytes + modBytes).maxOfOrNull { it.size } ?: 40
        val chunkSize = 65_536
        val buffer = ByteArray(chunkSize + maxLen)
        var carry = 0
        var totalRead = 0
        var foundSvc = false
        var foundTg = false
        var foundDyn = false
        var foundMod = false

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
            if (!foundTg) {
                for (needle in tgBytes) {
                    if (indexOfBytes(buffer, total, needle) >= 0) {
                        foundTg = true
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
            if (!foundMod) {
                for (needle in modBytes) {
                    if (indexOfBytes(buffer, total, needle) >= 0) {
                        foundMod = true
                        break
                    }
                }
            }
            if (foundSvc && foundTg && foundDyn && foundMod) break
            carry = minOf(maxLen - 1, total)
            if (carry > 0) {
                System.arraycopy(buffer, total - carry, buffer, 0, carry)
            }
        }
        return DexScanResult(foundSvc, foundTg, foundDyn, foundMod)
    }

    // Strictly requires BOTH AndroidManifest.xml AND classes.dex so normal .jar plugins never false-positive
    private fun byteArrayZipLooksLikeApk(sample: ByteArray): Boolean {
        return try {
            var hasManifest = false
            var hasDex = false
            ZipInputStream(ByteArrayInputStream(sample)).use { zis ->
                var count = 0
                while (count < 250) {
                    val sub = zis.nextEntry ?: break
                    if (sub.name == "AndroidManifest.xml") hasManifest = true
                    if (sub.name == "classes.dex") hasDex = true
                    if (hasManifest && hasDex) return true
                    count++
                }
            }
            false
        } catch (_: Exception) {
            // Also check raw ASCII filenames inside nested BadPack APK sample if ZipPathValidator tripped
            val text = extractPrintableAxmlStrings(sample)
            text.contains("AndroidManifest.xml") && text.contains("classes.dex")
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

    private fun checkScamLureImpersonation(appName: String, pkgOrManifest: String, isSideloaded: Boolean): String? {
        if (!isSideloaded) return null
        val nameNorm = appName.lowercase(Locale.US)
            .replace(Regex("[^a-z0-9]+"), " ")
            .trim()
        val paddedName = " $nameNorm "
        val pkgLower = pkgOrManifest.lowercase(Locale.US)
        val pkgTokens = pkgLower.split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }.toSet()

        for (rule in SCAM_LURE_RULES) {
            val kw = rule.keyword
            val kwCompact = kw.replace(" ", "")
            val nameHit = paddedName.contains(" $kw ")
            val pkgHit = if (kwCompact.length <= 5) {
                pkgTokens.contains(kwCompact)
            } else {
                pkgLower.contains(kwCompact)
            }
            if (nameHit || pkgHit) {
                val isOfficial = rule.officialPrefixes.any { off ->
                    val o = off.lowercase(Locale.US)
                    pkgLower == o || pkgLower.startsWith(o) || pkgLower.contains(o)
                }
                if (!isOfficial) {
                    return "Fake app lure: pretends to be ($appName) outside Play Store with unofficial package"
                }
            }
        }
        return null
    }

    private data class ApkForensicResult(
        val badPackFindings: List<String> = emptyList(),
        val malformedManifest: Boolean = false,
        val foundSvcGuard: Boolean = false,
        val foundTelegramBotC2: Boolean = false,
        val usesDynamicDex: Boolean = false,
        val embeddedApkName: String? = null,
        val disguisedImageDetail: String? = null,
        val hasHighEntropyAsset: Boolean = false,
        val looksLikePatchedMod: Boolean = false,
        val dexCount: Int = 0,
        val assetsChecked: Int = 0
    )

    /**
     * Raw Tolerant APK Inspector for installed apps (never crashes on Android 14-17 ZipPathValidator).
     */
    private fun inspectApkFileRaw(sourcePath: String): ApkForensicResult {
        val badPackFindings = mutableListOf<String>()
        var malformedManifest = false
        var foundSvcGuard = false
        var foundTelegramBotC2 = false
        var usesDynamicDex = false
        var embeddedApkName: String? = null
        var disguisedImageDetail: String? = null
        var hasHighEntropyAsset = false
        var detectedModSignature = false
        var dexCount = 0
        var assetsChecked = 0

        try {
            RandomAccessFile(sourcePath, "r").use { raf ->
                val channel = raf.channel
                val archive = RawApkZipReader.parse(channel)
                if (!archive.validZip || archive.isZip64) {
                    return ApkForensicResult()
                }
                badPackFindings.addAll(archive.badPackFindings)

                for (entry in archive.entries) {
                    if (entry.isDirectory) continue
                    val name = entry.name
                    val nameLower = name.lowercase(Locale.US)

                    if (nameLower.startsWith("assets/morphe/") ||
                        nameLower.startsWith("assets/revanced/") ||
                        name == "META-INF/MORPHE.SF" ||
                        name == "META-INF/REVANCED.SF"
                    ) {
                        detectedModSignature = true
                    }

                    if (name == "AndroidManifest.xml" && entry.uncompSize <= 8_000_000L) {
                        val manifestBytes = RawApkZipReader.readEntryBytes(channel, entry, 8_000_000)
                        if (manifestBytes.isNotEmpty() && manifestBytes.size < 8_000_000 && isAxmlMalformed(manifestBytes)) {
                            malformedManifest = true
                        }
                    } else if (nameLower.startsWith("classes") && nameLower.endsWith(".dex") && entry.uncompSize <= 16_000_000L) {
                        dexCount++
                        RawApkZipReader.streamEntry(channel, entry, 16_000_000) { dexIn ->
                            val dexResult = scanDexStream(dexIn, 16_000_000)
                            if (dexResult.hasSvcGuard) foundSvcGuard = true
                            if (dexResult.hasTelegramBotC2) foundTelegramBotC2 = true
                            if (dexResult.hasDynamicDex) usesDynamicDex = true
                            if (dexResult.hasModSignature) detectedModSignature = true
                        }
                    } else if (nameLower.startsWith("assets/") && maxOf(entry.uncompSize, entry.compSize) >= 32_768L) {
                        if (SAFE_ASSET_FOLDERS.any { nameLower.startsWith(it) }) continue
                        val sample = RawApkZipReader.readEntryBytes(channel, entry, 131_072)
                        if (sample.size < 32_768) continue
                        assetsChecked++

                        val isZipHeader = sample[0] == 0x50.toByte() &&
                            sample[1] == 0x4B.toByte() &&
                            sample[2] == 0x03.toByte() &&
                            sample[3] == 0x04.toByte()

                        if (isZipHeader) {
                            if (embeddedApkName == null && byteArrayZipLooksLikeApk(sample)) {
                                embeddedApkName = name
                            }
                            continue
                        }

                        val entropy = shannonEntropy(sample)
                        val ext = nameLower.substringAfterLast('/', "").let { fn ->
                            val dot = fn.lastIndexOf('.')
                            if (dot >= 0) fn.substring(dot) else ""
                        }

                        if (disguisedImageDetail == null && IMAGE_EXTENSIONS.contains(ext) && !hasValidImageMagic(sample) && entropy >= 7.90) {
                            disguisedImageDetail = "$name, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0"
                        } else if (!SKIP_ENTROPY_EXTENSIONS.contains(ext) && entropy >= 7.96) {
                            hasHighEntropyAsset = true
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Skip unreadable APKs safely
        }

        val effectiveMod = detectedModSignature && !foundSvcGuard && embeddedApkName == null && badPackFindings.isEmpty()
        return ApkForensicResult(
            badPackFindings = badPackFindings,
            malformedManifest = malformedManifest,
            foundSvcGuard = foundSvcGuard,
            foundTelegramBotC2 = foundTelegramBotC2,
            usesDynamicDex = usesDynamicDex,
            embeddedApkName = embeddedApkName,
            disguisedImageDetail = disguisedImageDetail,
            hasHighEntropyAsset = hasHighEntropyAsset,
            looksLikePatchedMod = effectiveMod,
            dexCount = dexCount,
            assetsChecked = assetsChecked
        )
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

    private fun getActiveNotificationListenerPackages(): Set<String> {
        val result = mutableSetOf<String>()
        try {
            val flat = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners").orEmpty()
            for (entry in flat.split(":")) {
                val pkg = entry.substringBefore("/").trim()
                if (pkg.isNotBlank()) {
                    result.add(pkg)
                }
            }
        } catch (_: Exception) {
            // Safe fallback on restricted ROMs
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
