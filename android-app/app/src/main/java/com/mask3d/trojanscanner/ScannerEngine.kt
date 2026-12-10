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
import kotlin.math.ln

class ScannerEngine(private val context: Context) {

    companion object {
        // Known official app stores (not treated as sideloaded)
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

        // Well-known public AOSP testkey SHA-256 fingerprint
        private const val AOSP_TESTKEY_SHA256 =
            "A40DA80A59D170CAA950CF15C18C454D47A39B26989D8B640ECD745BA71BF5DC"

        // Media extensions checked for magic-byte spoofing
        private val IMAGE_EXTENSIONS = setOf(".png", ".jpg", ".jpeg", ".webp", ".gif")

        // Legitimate already-compressed formats skipped for raw entropy check
        private val SKIP_ENTROPY_EXTENSIONS = setOf(
            ".png", ".jpg", ".jpeg", ".webp", ".gif",
            ".mp3", ".mp4", ".m4a", ".ogg", ".wav", ".webm", ".aac",
            ".ttf", ".otf", ".woff", ".woff2", ".so", ".dex", ".arsc",
            ".gz", ".zip", ".jar", ".xz", ".zst", ".br"
        )

        // High-confidence trojan class markers observed in Indian banking trojan droppers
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
        onLog("  ANDROID TROJAN & DROPPER SCANNER v1.0", "#00E5FF")
        onLog("  Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE})", "#94A3B8")
        onLog("==========================================", "#00E5FF")
        delay(220)

        // ------------------------------------------------------------------
        // PASS 1: Enumerate user-installed apps & sideload status
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 1/4] Scanning user apps & install sources...", "#00E5FF")

        val allPackages = getInstalledPackagesCompat(pm)
        // Exclude stock/preinstalled system apps (sideloaded trojans never have FLAG_SYSTEM)
        val userPackages = allPackages.filter { pkg ->
            val appInfo = pkg.applicationInfo ?: return@filter false
            if (pkg.packageName == context.packageName) return@filter false
            (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) == 0
        }

        val sideloadedPackages = mutableSetOf<String>()
        val installerMap = mutableMapOf<String, String>()

        for (pkg in userPackages) {
            val installer = getInstallerPackageCompat(pm, pkg.packageName)
            val isTrusted = installer != null && TRUSTED_INSTALLERS.contains(installer)
            if (!isTrusted) {
                sideloadedPackages.add(pkg.packageName)
            }
            installerMap[pkg.packageName] = friendlyInstallerName(installer)
        }

        onLog("  -> User apps found : ${userPackages.size}", "#E2E8F0")
        if (sideloadedPackages.isEmpty()) {
            onLog("  -> Sideloaded apps : 0 (All from official stores)", "#00E676")
        } else {
            onLog("  -> Sideloaded apps : ${sideloadedPackages.size} (Will inspect deeply)", "#FFAB00")
        }
        onProgress(22, "PASS 2/4: Checking active Accessibility hooks...")
        delay(220)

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
                val tag = if (sideloadedPackages.contains(accPkg)) "SIDELOADED!" else "Store/System"
                val col = if (sideloadedPackages.contains(accPkg)) "#FF5252" else "#CBD5E1"
                onLog("     * $accPkg [$tag]", col)
            }
        }
        onProgress(38, "PASS 3/4: Deep APK forensic inspection...")
        delay(220)

        // ------------------------------------------------------------------
        // PASS 3: Deep Forensic Inspection (Permissions, Certs, AXML, Entropy, DEX)
        // ------------------------------------------------------------------
        onLog("", "#94A3B8")
        onLog("[PASS 3/4] Running deep APK forensics (Entropy, AXML, Keys, SvcGuard)...", "#00E5FF")

        val mutableFindings = mutableListOf<AppFinding>()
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
            val hasActiveAcc = activeAccessibilityPkgs.contains(pkgName)
            val perms = pkg.requestedPermissions?.toSet() ?: emptySet()

            val hasInstallPerm = perms.contains("android.permission.REQUEST_INSTALL_PACKAGES")
            val hasQueryAll = perms.contains("android.permission.QUERY_ALL_PACKAGES")
            val hasSmsPerm = perms.contains("android.permission.READ_SMS") ||
                perms.contains("android.permission.RECEIVE_SMS")
            val hasOverlayPerm = perms.contains("android.permission.SYSTEM_ALERT_WINDOW")
            val declaresAccService = pkg.services?.any {
                it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
            } == true
            val declaresDeviceAdmin = pkg.receivers?.any {
                it.permission == "android.permission.BIND_DEVICE_ADMIN"
            } == true

            val needsDeepInspection = isSideloaded || hasActiveAcc || (hasInstallPerm && hasQueryAll)
            if (!needsDeepInspection) {
                return@forEachIndexed
            }

            var score = 0
            val reasons = mutableListOf<String>()

            if (isSideloaded) {
                score += 12
                reasons.add("Installed outside Play Store (${installerMap[pkgName]})")
            }

            if (hasActiveAcc && isSideloaded) {
                score += 65
                reasons.add("ACTIVE Accessibility Service ON (can read screen & steal bank OTPs)")
            } else if (hasActiveAcc) {
                reasons.add("Has active Accessibility Service enabled (verify you trust this app)")
            }

            if (isSideloaded && hasInstallPerm && hasQueryAll) {
                score += 32
                reasons.add("Stage-1 Dropper permission combo: can scan banking apps & install hidden APKs")
            } else if (isSideloaded && hasInstallPerm) {
                score += 15
                reasons.add("Can prompt to install other APK files (REQUEST_INSTALL_PACKAGES)")
            }

            if (isSideloaded && hasSmsPerm) {
                score += 32
                reasons.add("Requests SMS access (can intercept bank OTP messages)")
            }

            if (isSideloaded && declaresAccService && !hasActiveAcc) {
                score += 18
                reasons.add("Contains Accessibility Service hook (currently off)")
            }

            if (isSideloaded && declaresDeviceAdmin) {
                score += 24
                reasons.add("Requests Device Admin (malware uses this to block uninstall)")
            }

            if (isSideloaded && hasOverlayPerm && (hasSmsPerm || declaresAccService || hasInstallPerm)) {
                score += 14
                reasons.add("Can draw fake login screens over banking apps (Overlay permission)")
            }

            // Signing certificate check (AOSP public testkey / debug key)
            val certIssue = checkSigningCert(pkg)
            if (certIssue != null) {
                score += if (isSideloaded) 35 else 15
                reasons.add(certIssue)
            }

            // Deep APK Zip analysis (AXML corruption, High-entropy assets, Embedded APK, SvcGuard)
            var sha256 = ""
            val sourceDir = appInfo.sourceDir
            if (!sourceDir.isNullOrBlank() && File(sourceDir).canRead()) {
                val apkForensics = inspectApkFile(sourceDir, isSideloaded)
                score += apkForensics.addedScore
                reasons.addAll(apkForensics.findings)
                if (isSideloaded || score >= 25) {
                    sha256 = computeFileSha256(File(sourceDir))
                }
            }

            val level = when {
                score >= 70 -> RiskLevel.CRITICAL
                score >= 42 -> RiskLevel.HIGH
                isSideloaded || score >= 18 -> RiskLevel.MEDIUM
                else -> RiskLevel.SAFE
            }

            if (level != RiskLevel.SAFE) {
                mutableFindings.add(
                    AppFinding(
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
                )

                val color = when (level) {
                    RiskLevel.CRITICAL -> "#FF5252"
                    RiskLevel.HIGH -> "#FF7043"
                    RiskLevel.MEDIUM -> "#FFAB00"
                    RiskLevel.SAFE -> "#00E676"
                }
                onLog("  [${level.name}] $appName ($pkgName) — Score: $score", color)
            }

            val pct = 38 + ((idx + 1) * 42 / totalToInspect)
            onProgress(pct.coerceAtMost(80), "PASS 3/4: Auditing $appName...")
        }

        if (mutableFindings.isEmpty()) {
            onLog("  -> No suspicious sideloaded APKs or dropper artifacts found.", "#00E676")
        }

        // ------------------------------------------------------------------
        // PASS 4: VPN Check + Optional VirusTotal API v3 Cloud Lookup
        // ------------------------------------------------------------------
        onProgress(84, "PASS 4/4: Checking VPN & cloud threat intelligence...")
        onLog("", "#94A3B8")
        onLog("[PASS 4/4] Checking active VPN tunnel & VirusTotal status...", "#00E5FF")

        val vpnActive = isVpnActive()
        if (vpnActive) {
            onLog("  [!] Active VPN detected — verify you turned it on yourself.", "#FFAB00")
            onLog("      (Banking trojans like SvcGuard use fake VPNs to block Play Protect)", "#94A3B8")
        } else {
            onLog("  -> Active VPN tunnel : None detected", "#00E676")
        }

        var vtCheckedCount = 0
        val cleanKey = vtApiKey?.trim().orEmpty()
        if (cleanKey.isNotEmpty()) {
            val candidates = mutableFindings
                .filter { it.sha256.isNotEmpty() }
                .sortedByDescending { it.riskScore }
                .take(4)

            if (candidates.isEmpty()) {
                onLog("  -> VirusTotal: No suspicious APK hashes needed lookup.", "#00E676")
            } else {
                onLog("  -> VirusTotal: Checking top ${candidates.size} suspicious APK hash(es)...", "#00E5FF")
                for ((i, finding) in candidates.withIndex()) {
                    onProgress(86 + (i * 3), "VirusTotal check (${i + 1}/${candidates.size}): ${finding.appName}")
                    val vt = VirusTotalClient.lookupSha256(finding.sha256, cleanKey)
                    vtCheckedCount++

                    when (vt.status) {
                        VtStatus.FOUND -> {
                            val updatedReasons = finding.reasons.toMutableList()
                            var updatedScore = finding.riskScore
                            val summaryText = if (vt.malicious > 0) {
                                updatedScore += 80
                                updatedReasons.add(0, "VirusTotal CONFIRMED MALWARE: ${vt.malicious}/${vt.totalEngines} engines flagged it")
                                "MALICIOUS (${vt.malicious}/${vt.totalEngines} engines)"
                            } else if (vt.suspicious > 0) {
                                updatedScore += 25
                                updatedReasons.add("VirusTotal flagged suspicious (${vt.suspicious} engines)")
                                "Suspicious (${vt.suspicious}/${vt.totalEngines} engines)"
                            } else {
                                "Clean on VirusTotal (0/${vt.totalEngines} engines)"
                            }

                            val newLevel = when {
                                updatedScore >= 70 -> RiskLevel.CRITICAL
                                updatedScore >= 42 -> RiskLevel.HIGH
                                else -> finding.riskLevel
                            }

                            val idxInList = mutableFindings.indexOfFirst { it.packageName == finding.packageName }
                            if (idxInList >= 0) {
                                mutableFindings[idxInList] = finding.copy(
                                    riskScore = updatedScore,
                                    riskLevel = newLevel,
                                    reasons = updatedReasons,
                                    vtSummary = summaryText
                                )
                            }

                            val vtColor = if (vt.malicious > 0) "#FF5252" else "#00E676"
                            onLog("     * ${finding.appName}: $summaryText", vtColor)
                        }
                        VtStatus.NOT_FOUND -> {
                            val idxInList = mutableFindings.indexOfFirst { it.packageName == finding.packageName }
                            if (idxInList >= 0) {
                                mutableFindings[idxInList] = finding.copy(
                                    vtSummary = "Not found in VirusTotal database (fresh/private APK)"
                                )
                            }
                            onLog("     * ${finding.appName}: Not in VirusTotal DB (fresh or custom APK)", "#FFAB00")
                        }
                        VtStatus.UNAUTHORIZED -> {
                            onLog("  [!] VirusTotal API key was rejected (401). Continuing with offline results.", "#FF5252")
                            break
                        }
                        VtStatus.RATE_LIMITED -> {
                            onLog("  [!] VirusTotal free rate limit reached. Stopping cloud lookups.", "#FFAB00")
                            break
                        }
                        VtStatus.ERROR -> {
                            onLog("     * ${finding.appName}: VT lookup skipped (${vt.message})", "#94A3B8")
                        }
                    }
                }
            }
        } else {
            onLog("  -> VirusTotal: Skipped (Offline Scan Mode)", "#94A3B8")
        }

        val sortedFindings = mutableFindings.sortedByDescending { it.riskScore }
        val criticalCount = sortedFindings.count { it.riskLevel == RiskLevel.CRITICAL }
        val highCount = sortedFindings.count { it.riskLevel == RiskLevel.HIGH }
        val mediumCount = sortedFindings.count { it.riskLevel == RiskLevel.MEDIUM }

        val overall = when {
            criticalCount > 0 -> RiskLevel.CRITICAL
            highCount > 0 -> RiskLevel.HIGH
            mediumCount > 0 -> RiskLevel.MEDIUM
            else -> RiskLevel.SAFE
        }

        val durationSec = (System.currentTimeMillis() - startMs) / 1000.0
        onLog("", "#94A3B8")
        onLog("==========================================", "#00E5FF")
        val verdictColor = when (overall) {
            RiskLevel.CRITICAL -> "#FF5252"
            RiskLevel.HIGH -> "#FF7043"
            RiskLevel.MEDIUM -> "#FFAB00"
            RiskLevel.SAFE -> "#00E676"
        }
        onLog("  SCAN COMPLETE in ${String.format(Locale.US, "%.1f", durationSec)}s — VERDICT: ${overall.name}", verdictColor)
        onLog("==========================================", "#00E5FF")
        onProgress(100, "Scan Complete")
        delay(260)

        return ScanSummary(
            totalUserApps = userPackages.size,
            sideloadedCount = sideloadedPackages.size,
            activeAccessibilityCount = activeAccessibilityPkgs.size,
            vpnActive = vpnActive,
            criticalCount = criticalCount,
            highCount = highCount,
            mediumCount = mediumCount,
            overallVerdict = overall,
            findings = sortedFindings,
            scanDurationSec = durationSec,
            vtCheckedCount = vtCheckedCount
        )
    }

    private data class ApkForensicResult(
        val addedScore: Int,
        val findings: List<String>
    )

    private fun inspectApkFile(sourcePath: String, isSideloaded: Boolean): ApkForensicResult {
        var score = 0
        val notes = mutableListOf<String>()

        try {
            ZipFile(sourcePath).use { zip ->
                val manifestEntry = zip.getEntry("AndroidManifest.xml")
                if (manifestEntry != null) {
                    val manifestBytes = zip.getInputStream(manifestEntry).use { it.readBytes() }
                    if (isAxmlMalformed(manifestBytes)) {
                        score += 40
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

                    if (!foundSvcGuard && nameLower.startsWith("classes") && nameLower.endsWith(".dex") && entry.size <= 16_000_000L) {
                        if (streamContainsMarker(zip, entry, TROJAN_DEX_MARKERS)) {
                            foundSvcGuard = true
                            score += 65
                            notes.add("Known banking trojan background service marker (SvcGuard) found inside code")
                        }
                    }

                    if (isSideloaded && nameLower.startsWith("assets/") && entry.size >= 32_768L) {
                        val sample = readSampleBytes(zip, entry, 131_072)
                        if (sample.size >= 16) {
                            if (!foundEmbeddedApk &&
                                sample[0] == 0x50.toByte() &&
                                sample[1] == 0x4B.toByte() &&
                                sample[2] == 0x03.toByte() &&
                                sample[3] == 0x04.toByte() &&
                                !nameLower.endsWith(".zip") &&
                                !nameLower.endsWith(".jar")
                            ) {
                                foundEmbeddedApk = true
                                score += 45
                                notes.add("Hidden APK/ZIP payload embedded inside assets (${entry.name})")
                            }

                            val entropy = shannonEntropy(sample)
                            val ext = nameLower.substringAfterLast('/', "").let { fn ->
                                val dot = fn.lastIndexOf('.')
                                if (dot >= 0) fn.substring(dot) else ""
                            }

                            if (!foundDisguisedImage && IMAGE_EXTENSIONS.contains(ext) && !hasValidImageMagic(sample) && entropy >= 7.85) {
                                foundDisguisedImage = true
                                score += 45
                                notes.add(
                                    "Disguised encrypted payload pretending to be an image (${entry.name}, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0)"
                                )
                            } else if (!foundEncryptedAsset && !SKIP_ENTROPY_EXTENSIONS.contains(ext) && entropy >= 7.92) {
                                foundEncryptedAsset = true
                                score += 35
                                notes.add(
                                    "Encrypted high-entropy dropper asset detected (${entry.name}, entropy ${String.format(Locale.US, "%.2f", entropy)}/8.0)"
                                )
                            }
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Skip unreadable APKs safely
        }

        return ApkForensicResult(score, notes)
    }

    private fun isAxmlMalformed(bytes: ByteArray): Boolean {
        if (bytes.size < 16) return true
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val resType = buf.short.toInt() and 0xFFFF
        val headerSize = buf.short.toInt() and 0xFFFF
        val declaredSize = buf.int.toLong() and 0xFFFFFFFFL

        if (resType != 0x0003) return true
        if (headerSize != 0x0008) return true
        if (declaredSize < 16 || declaredSize > bytes.size + 64L) return true

        val nextType = buf.short.toInt() and 0xFFFF
        if (nextType != 0x0001) return true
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
                    return "Signed with generic public Android test key (common in fake trojan APKs)"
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
