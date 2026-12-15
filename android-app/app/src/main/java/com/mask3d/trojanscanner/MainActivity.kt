package com.mask3d.trojanscanner

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.hardware.display.DisplayManager
import android.os.Handler
import android.os.Looper
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : AppCompatActivity() {

    companion object {
        private const val PREFS_NAME = "trojan_scanner_prefs"
        private const val KEY_VT_API = "vt_api_key"
        private const val VT_API_URL = "https://www.virustotal.com/gui/my-apikey"
        private const val PRIVACY_POLICY_URL =
            "https://github.com/hunter-pkg/Android-adb-Trojan-Scanner/blob/main/PRIVACY_POLICY.md"
        private const val GITHUB_RELEASES_URL =
            "https://github.com/hunter-pkg/Android-adb-Trojan-Scanner/releases/latest"
    }

    private enum class ResultTab {
        SIDELOAD,
        ACCESSIBILITY,
        THREATS
    }

    private lateinit var rootContainer: View
    private lateinit var rootScroll: ScrollView
    private lateinit var rootContent: LinearLayout

    private lateinit var tvVersionBadge: TextView
    private lateinit var layoutUpdateBanner: LinearLayout
    private lateinit var tvUpdateBannerVersion: TextView
    private lateinit var tvUpdateBannerSubtitle: TextView
    private lateinit var btnUpdateInfo: ImageView
    private lateinit var btnUpdateAction: MaterialButton
    private lateinit var btnUpdateDismiss: ImageView

    private lateinit var cardSetup: View
    private lateinit var layoutVtBox: View
    private lateinit var cardTerminal: View
    private lateinit var layoutResults: View

    private lateinit var btnScanApk: MaterialButton
    private lateinit var btnOfflineScan: MaterialButton
    private lateinit var btnVirusTotalScan: MaterialButton

    private lateinit var etVtKey: EditText
    private lateinit var tvSavedKeyHint: TextView
    private lateinit var btnGetKeyHome: MaterialButton
    private lateinit var btnPasteKey: MaterialButton
    private lateinit var btnStartVtScan: MaterialButton

    private lateinit var tvSecurityPosture: TextView
    private lateinit var btnSafeModeHome: MaterialButton
    private lateinit var btnCheckUpdates: MaterialButton

    private lateinit var progressScan: ProgressBar
    private lateinit var tvScanPhase: TextView
    private lateinit var btnSkipVtWait: MaterialButton
    private lateinit var scrollTerminal: ScrollView
    private lateinit var tvTerminal: TextView

    private lateinit var cardVerdict: View
    private lateinit var tvVerdictTitle: TextView
    private lateinit var tvVerdictSubtitle: TextView
    private lateinit var cardVtSummary: LinearLayout
    private lateinit var tvVtSummaryTitle: TextView
    private lateinit var tvVtSummaryBody: TextView

    private lateinit var layoutStatRow: LinearLayout
    private lateinit var tvStatHint: TextView
    private lateinit var boxStatApps: LinearLayout
    private lateinit var boxStatSideload: LinearLayout
    private lateinit var boxStatAcc: LinearLayout
    private lateinit var boxStatThreats: LinearLayout

    private lateinit var tvStatApps: TextView
    private lateinit var tvStatSideload: TextView
    private lateinit var tvStatAcc: TextView
    private lateinit var tvStatThreats: TextView

    private lateinit var tvFindingsHeader: TextView
    private lateinit var containerFindings: LinearLayout
    private lateinit var btnToggleLog: MaterialButton
    private lateinit var btnCopyReport: MaterialButton
    private lateinit var btnShareReport: MaterialButton
    private lateinit var btnSafeModeResults: MaterialButton
    private lateinit var btnScanAgain: MaterialButton

    private val terminalBuilder = SpannableStringBuilder()
    private val plainLogLines = mutableListOf<String>()
    private val skipVtFlag = AtomicBoolean(false)
    private var lastSummary: ScanSummary? = null
    private var activeTab: ResultTab = ResultTab.THREATS
    private var latestReleaseUrl: String = GITHUB_RELEASES_URL
    private var userScrolledLogUp: Boolean = false
    private var lastPosture: DevicePosture? = null
    private var displayListenerRegistered: Boolean = false
    private var activeScanJob: Job? = null
    private var isScanning: Boolean = false
    private var scanSessionId: Int = 0
    private var cancelScanDialog: AlertDialog? = null
    private var latestUpdateResult: GitHubUpdateResult? = null
    private var updateBannerDismissed: Boolean = false
    private var isCheckingUpdates: Boolean = false
    private val mainHandler = Handler(Looper.getMainLooper())

    private val displayListener = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(displayId: Int) {
            runOnUiThread { loadVersionAndPosture() }
        }
        override fun onDisplayRemoved(displayId: Int) {
            runOnUiThread { loadVersionAndPosture() }
        }
        override fun onDisplayChanged(displayId: Int) {
            runOnUiThread { loadVersionAndPosture() }
        }
    }

    private val apkFilePicker = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            startStandaloneApkScan(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        setupEdgeToEdgeInsets()
        bindViews()
        setupTerminalNestedScrolling()
        loadVersionAndPosture()
        loadSavedApiKey()
        setupClickListeners()
        setupBackNavigation()
        showSetupScreen()
        checkForUpdates(userInitiated = false)
    }

    override fun onDestroy() {
        mainHandler.removeCallbacksAndMessages(null)
        cancelScanDialog?.dismiss()
        cancelScanDialog = null
        activeScanJob?.cancel()
        activeScanJob = null
        super.onDestroy()
    }

    override fun onResume() {
        super.onResume()
        loadVersionAndPosture()
        refreshResultsForUninstalledApps()
        if (layoutResults.visibility == View.VISIBLE && lastSummary != null) {
            mainHandler.postDelayed({ refreshResultsForUninstalledApps() }, 350L)
        }
        try {
            if (!displayListenerRegistered) {
                val dm = getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
                dm?.registerDisplayListener(displayListener, Handler(Looper.getMainLooper()))
                displayListenerRegistered = true
            }
        } catch (_: Exception) {
            // Safe fallback
        }
    }

    override fun onPause() {
        super.onPause()
        try {
            if (displayListenerRegistered) {
                val dm = getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
                dm?.unregisterDisplayListener(displayListener)
                displayListenerRegistered = false
            }
        } catch (_: Exception) {
            // Safe fallback
        }
    }

    private fun setupEdgeToEdgeInsets() {
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        val outer = findViewById<View>(R.id.rootContainer)
        val extraTop = (8 * resources.displayMetrics.density).toInt()
        val extraBottom = (12 * resources.displayMetrics.density).toInt()

        ViewCompat.setOnApplyWindowInsetsListener(outer) { v, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime()
            )
            v.setPadding(bars.left, bars.top + extraTop, bars.right, bars.bottom + extraBottom)
            insets
        }
    }

    private fun bindViews() {
        rootContainer = findViewById(R.id.rootContainer)
        rootScroll = findViewById(R.id.rootScroll)
        rootContent = findViewById(R.id.rootContent)

        tvVersionBadge = findViewById(R.id.tvVersionBadge)
        layoutUpdateBanner = findViewById(R.id.layoutUpdateBanner)
        tvUpdateBannerVersion = findViewById(R.id.tvUpdateBannerVersion)
        tvUpdateBannerSubtitle = findViewById(R.id.tvUpdateBannerSubtitle)
        btnUpdateInfo = findViewById(R.id.btnUpdateInfo)
        btnUpdateAction = findViewById(R.id.btnUpdateAction)
        btnUpdateDismiss = findViewById(R.id.btnUpdateDismiss)

        cardSetup = findViewById(R.id.cardSetup)
        layoutVtBox = findViewById(R.id.layoutVtBox)
        cardTerminal = findViewById(R.id.cardTerminal)
        layoutResults = findViewById(R.id.layoutResults)

        btnScanApk = findViewById(R.id.btnScanApk)
        btnOfflineScan = findViewById(R.id.btnOfflineScan)
        btnVirusTotalScan = findViewById(R.id.btnVirusTotalScan)

        etVtKey = findViewById(R.id.etVtKey)
        tvSavedKeyHint = findViewById(R.id.tvSavedKeyHint)
        btnGetKeyHome = findViewById(R.id.btnGetKeyHome)
        btnPasteKey = findViewById(R.id.btnPasteKey)
        btnStartVtScan = findViewById(R.id.btnStartVtScan)

        tvSecurityPosture = findViewById(R.id.tvSecurityPosture)
        btnSafeModeHome = findViewById(R.id.btnSafeModeHome)
        btnCheckUpdates = findViewById(R.id.btnCheckUpdates)

        progressScan = findViewById(R.id.progressScan)
        tvScanPhase = findViewById(R.id.tvScanPhase)
        btnSkipVtWait = findViewById(R.id.btnSkipVtWait)
        scrollTerminal = findViewById(R.id.scrollTerminal)
        tvTerminal = findViewById(R.id.tvTerminal)

        cardVerdict = findViewById(R.id.cardVerdict)
        tvVerdictTitle = findViewById(R.id.tvVerdictTitle)
        tvVerdictSubtitle = findViewById(R.id.tvVerdictSubtitle)
        cardVtSummary = findViewById(R.id.cardVtSummary)
        tvVtSummaryTitle = findViewById(R.id.tvVtSummaryTitle)
        tvVtSummaryBody = findViewById(R.id.tvVtSummaryBody)

        layoutStatRow = findViewById(R.id.layoutStatRow)
        tvStatHint = findViewById(R.id.tvStatHint)
        boxStatApps = findViewById(R.id.boxStatApps)
        boxStatSideload = findViewById(R.id.boxStatSideload)
        boxStatAcc = findViewById(R.id.boxStatAcc)
        boxStatThreats = findViewById(R.id.boxStatThreats)

        tvStatApps = findViewById(R.id.tvStatApps)
        tvStatSideload = findViewById(R.id.tvStatSideload)
        tvStatAcc = findViewById(R.id.tvStatAcc)
        tvStatThreats = findViewById(R.id.tvStatThreats)

        tvFindingsHeader = findViewById(R.id.tvFindingsHeader)
        containerFindings = findViewById(R.id.containerFindings)
        btnToggleLog = findViewById(R.id.btnToggleLog)
        btnCopyReport = findViewById(R.id.btnCopyReport)
        btnShareReport = findViewById(R.id.btnShareReport)
        btnSafeModeResults = findViewById(R.id.btnSafeModeResults)
        btnScanAgain = findViewById(R.id.btnScanAgain)
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun setupTerminalNestedScrolling() {
        scrollTerminal.setOnTouchListener { v, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE -> {
                    v.parent?.requestDisallowInterceptTouchEvent(true)
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    v.parent?.requestDisallowInterceptTouchEvent(false)
                }
            }
            false
        }

        scrollTerminal.setOnScrollChangeListener { _, _, scrollY, _, _ ->
            val child = scrollTerminal.getChildAt(0) ?: return@setOnScrollChangeListener
            val distanceFromBottom = (child.bottom - (scrollTerminal.height + scrollY))
            userScrolledLogUp = distanceFromBottom > 60
        }
    }

    private fun getInstalledVersionName(): String {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(
                    packageName,
                    android.content.pm.PackageManager.PackageInfoFlags.of(0L)
                ).versionName ?: "1.4.4"
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, 0).versionName ?: "1.4.4"
            }
        } catch (_: Exception) {
            "1.4.4"
        }
    }

    private fun loadVersionAndPosture() {
        val ver = getInstalledVersionName()
        tvVersionBadge.text = "v$ver (Installed)"

        val posture = ScannerEngine(this).collectDevicePosture()
        lastPosture = posture
        val adbText = when {
            posture.adbEnabled && posture.wifiAdbEnabled -> "USB+WiFi On"
            posture.adbEnabled -> "On"
            posture.wifiAdbEnabled -> "WiFi On"
            else -> "Off"
        }
        val dispText = if (posture.virtualDisplays.isEmpty()) {
            "None"
        } else {
            "${posture.virtualDisplays.size} Active"
        }
        tvSecurityPosture.text =
            "Patch: ${posture.securityPatch} • USB Debug: $adbText • Virtual Displays: $dispText"

        val hasAlert = posture.adbEnabled || posture.wifiAdbEnabled || posture.virtualDisplays.isNotEmpty()
        tvSecurityPosture.setTextColor(
            if (hasAlert) Color.parseColor("#FFAB00")
            else ContextCompat.getColor(this, R.color.text_secondary)
        )
    }

    private fun loadSavedApiKey() {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val saved = prefs.getString(KEY_VT_API, "").orEmpty()
        if (saved.isNotBlank()) {
            etVtKey.setText(saved)
            tvSavedKeyHint.visibility = View.VISIBLE
            tvSavedKeyHint.text = "Saved VirusTotal API key loaded. Tap Save & Scan to run."
        } else {
            tvSavedKeyHint.visibility = View.GONE
        }
    }

    private fun setupClickListeners() {
        btnUpdateAction.setOnClickListener {
            val targetUrl = latestUpdateResult?.apkDownloadUrl?.ifBlank { latestReleaseUrl } ?: latestReleaseUrl
            openUrlInBrowser(targetUrl)
        }

        btnUpdateInfo.setOnClickListener {
            showUpdateInfoDialog()
        }

        btnUpdateDismiss.setOnClickListener {
            updateBannerDismissed = true
            layoutUpdateBanner.visibility = View.GONE
        }

        btnScanApk.setOnClickListener {
            try {
                apkFilePicker.launch(
                    arrayOf("application/vnd.android.package-archive", "application/octet-stream", "*/*")
                )
            } catch (_: Exception) {
                Toast.makeText(this, "Could not open file picker.", Toast.LENGTH_SHORT).show()
            }
        }

        btnOfflineScan.setOnClickListener {
            startDeviceScan(vtApiKey = null)
        }

        btnVirusTotalScan.setOnClickListener {
            layoutVtBox.visibility = if (layoutVtBox.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            if (layoutVtBox.visibility == View.VISIBLE && etVtKey.text.toString().trim().isNotEmpty()) {
                tvSavedKeyHint.visibility = View.VISIBLE
            }
        }

        findViewById<android.view.View>(R.id.btnPrivacyPolicy).setOnClickListener {
            openUrlInBrowser(PRIVACY_POLICY_URL)
        }

        btnGetKeyHome.setOnClickListener {
            openUrlInBrowser(VT_API_URL)
        }

        btnPasteKey.setOnClickListener {
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val clipText = clipboard?.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
            if (!clipText.isNullOrBlank()) {
                etVtKey.setText(clipText)
                Toast.makeText(this, "API key pasted!", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(this, "Clipboard is empty. Copy your key first.", Toast.LENGTH_SHORT).show()
            }
        }

        btnStartVtScan.setOnClickListener {
            val key = etVtKey.text.toString().trim()
            if (key.length < 20) {
                Toast.makeText(this, "Paste a valid VirusTotal API key first.", Toast.LENGTH_LONG).show()
                return@setOnClickListener
            }
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_VT_API, key)
                .apply()
            startDeviceScan(vtApiKey = key)
        }

        tvSecurityPosture.setOnClickListener {
            showLivePostureDialog()
        }

        btnSafeModeHome.setOnClickListener {
            showSafeModeGuideDialog()
        }

        btnSafeModeResults.setOnClickListener {
            showSafeModeGuideDialog()
        }

        btnCheckUpdates.setOnClickListener {
            checkForUpdates(userInitiated = true)
        }

        btnSkipVtWait.setOnClickListener {
            skipVtFlag.set(true)
            btnSkipVtWait.isEnabled = false
            btnSkipVtWait.text = "SKIPPING..."
        }

        cardVtSummary.setOnClickListener {
            if (cardTerminal.visibility != View.VISIBLE) {
                cardTerminal.visibility = View.VISIBLE
                btnToggleLog.text = "HIDE CMD LOG"
            }
        }

        boxStatApps.setOnClickListener {
            openAndroidAllAppsSettings()
        }

        boxStatSideload.setOnClickListener {
            val summary = lastSummary ?: return@setOnClickListener
            selectResultTab(summary, ResultTab.SIDELOAD)
        }

        boxStatAcc.setOnClickListener {
            val summary = lastSummary ?: return@setOnClickListener
            selectResultTab(summary, ResultTab.ACCESSIBILITY)
        }

        boxStatThreats.setOnClickListener {
            val summary = lastSummary ?: return@setOnClickListener
            selectResultTab(summary, ResultTab.THREATS)
        }

        btnToggleLog.setOnClickListener {
            if (cardTerminal.visibility == View.VISIBLE) {
                cardTerminal.visibility = View.GONE
                btnToggleLog.text = "SHOW CMD LOG"
            } else {
                cardTerminal.visibility = View.VISIBLE
                btnToggleLog.text = "HIDE CMD LOG"
            }
        }

        btnCopyReport.setOnClickListener {
            copySummaryToClipboard()
        }

        btnShareReport.setOnClickListener {
            shareSummaryReport()
        }

        btnScanAgain.setOnClickListener {
            showSetupScreen()
        }
    }

    private fun checkForUpdates(userInitiated: Boolean) {
        if (isCheckingUpdates) return
        isCheckingUpdates = true
        if (userInitiated) {
            updateBannerDismissed = false
            btnCheckUpdates.isEnabled = false
            btnCheckUpdates.text = "Checking GitHub..."
        }
        val installedVer = getInstalledVersionName()

        lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    GitHubUpdateChecker.checkLatestRelease(installedVer)
                }
                if (result.success && result.updateAvailable) {
                    latestUpdateResult = result
                    latestReleaseUrl = result.releaseUrl
                    val versionLine = if (result.apkSizeLabel.isNotBlank()) {
                        "${result.latestVersion} • ${result.apkSizeLabel}"
                    } else {
                        result.latestVersion
                    }
                    tvUpdateBannerVersion.text = versionLine
                    tvUpdateBannerSubtitle.text = "Update available"
                    if (!updateBannerDismissed || userInitiated) {
                        layoutUpdateBanner.visibility = View.VISIBLE
                    }
                    if (userInitiated) {
                        Toast.makeText(
                            this@MainActivity,
                            "New release ${result.latestVersion} found!",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                } else if (result.success) {
                    latestUpdateResult = null
                    layoutUpdateBanner.visibility = View.GONE
                    if (userInitiated) {
                        Toast.makeText(this@MainActivity, result.message, Toast.LENGTH_SHORT).show()
                    }
                } else if (userInitiated) {
                    Toast.makeText(
                        this@MainActivity,
                        "Update check failed: ${result.message}",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            } finally {
                isCheckingUpdates = false
                if (userInitiated) {
                    btnCheckUpdates.isEnabled = true
                    btnCheckUpdates.text = "Check for Updates"
                }
            }
        }
    }

    private fun showUpdateInfoDialog() {
        val res = latestUpdateResult ?: return
        val titleText = if (res.apkSizeLabel.isNotBlank()) {
            "Update ${res.latestVersion} (${res.apkSizeLabel})"
        } else {
            "Update ${res.latestVersion}"
        }
        val notesClean = res.releaseNotes
            .replace(Regex("""(?m)^#+\s*"""), "")
            .replace("**", "")
            .trim()
            .ifBlank {
                "A newer version of Android Trojan Scanner (${res.latestVersion}) is ready to download from GitHub Releases."
            }

        AlertDialog.Builder(this)
            .setTitle(titleText)
            .setMessage(notesClean)
            .setPositiveButton("UPDATE") { _, _ ->
                val targetUrl = res.apkDownloadUrl.ifBlank { res.releaseUrl }
                openUrlInBrowser(targetUrl)
            }
            .setNeutralButton("RELEASE PAGE") { _, _ ->
                openUrlInBrowser(res.releaseUrl)
            }
            .setNegativeButton("CLOSE", null)
            .show()
    }

    private fun isPackageInstalled(pkgName: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(
                    pkgName,
                    android.content.pm.PackageManager.PackageInfoFlags.of(0L)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(pkgName, 0)
            }
            true
        } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
            false
        } catch (_: Exception) {
            true
        }
    }

    private fun refreshResultsForUninstalledApps() {
        val summary = lastSummary ?: return
        if (summary.isStandaloneApkScan || layoutResults.visibility != View.VISIBLE) return

        val trackedPackages = linkedSetOf<String>()
        summary.findings.forEach { trackedPackages.add(it.packageName) }
        summary.sideloadedApps.forEach { trackedPackages.add(it.packageName) }
        summary.accessibilityApps.forEach { trackedPackages.add(it.packageName) }

        val removedPackages = trackedPackages.filterNot { isPackageInstalled(it) }.toSet()
        if (removedPackages.isEmpty()) return

        val newFindings = summary.findings.filterNot { removedPackages.contains(it.packageName) }
        val newSideloaded = summary.sideloadedApps.filterNot { removedPackages.contains(it.packageName) }
        val newAccessibility = summary.accessibilityApps.filterNot { removedPackages.contains(it.packageName) }
        val newScannedNames = summary.scannedUserAppNames.filterNot { entry ->
            removedPackages.any { pkg -> entry.contains("($pkg)") }
        }

        val removedAdminCount = (summary.findings + summary.sideloadedApps + summary.accessibilityApps)
            .distinctBy { it.packageName }
            .count { removedPackages.contains(it.packageName) && it.hasActiveDeviceAdmin }

        val newCritical = newFindings.count { it.riskLevel == RiskLevel.CRITICAL }
        val newHigh = newFindings.count { it.riskLevel == RiskLevel.HIGH }
        val newOverall = when {
            newCritical > 0 -> RiskLevel.CRITICAL
            newHigh > 0 -> RiskLevel.HIGH
            else -> RiskLevel.SAFE
        }
        val newTotalApps = (summary.totalUserApps - removedPackages.size)
            .coerceAtLeast(newSideloaded.size)

        val updatedSummary = summary.copy(
            totalUserApps = newTotalApps,
            sideloadedCount = newSideloaded.size,
            activeAccessibilityCount = newAccessibility.size,
            activeDeviceAdminCount = (summary.activeDeviceAdminCount - removedAdminCount).coerceAtLeast(0),
            criticalCount = newCritical,
            highCount = newHigh,
            overallVerdict = newOverall,
            findings = newFindings,
            sideloadedApps = newSideloaded,
            accessibilityApps = newAccessibility,
            scannedUserAppNames = newScannedNames
        )

        lastSummary = updatedSummary
        val savedTab = activeTab
        val savedLogVisible = cardTerminal.visibility == View.VISIBLE
        renderResults(
            summary = updatedSummary,
            targetTab = savedTab,
            scrollToTop = false,
            keepLogVisibility = savedLogVisible
        )

        val label = if (removedPackages.size == 1) {
            "Uninstalled app removed from results."
        } else {
            "${removedPackages.size} uninstalled apps removed from results."
        }
        Toast.makeText(this, label, Toast.LENGTH_SHORT).show()
    }

    private fun showLivePostureDialog() {
        loadVersionAndPosture()
        val p = lastPosture ?: ScannerEngine(this).collectDevicePosture()
        val patchStatus = if (p.patchOutdated) "Older than 6 months" else "Up to date"
        val usbStatus = if (p.adbEnabled) "ON (Turn off in Developer Options if not in use)" else "OFF"
        val wifiStatus = if (p.wifiAdbEnabled) "ON (Turn off in Developer Options if not in use)" else "OFF"
        val displayStatus = if (p.virtualDisplays.isEmpty()) {
            "None detected"
        } else {
            p.virtualDisplays.joinToString("\n  • ", prefix = "\n  • ")
        }
        val msg = """
Live readings directly from your device:

• Android Security Patch: ${p.securityPatch} ($patchStatus)
• USB Debugging (ADB): $usbStatus
• Wireless Debugging: $wifiStatus
• Active Virtual / Cast Displays: $displayStatus
        """.trimIndent()

        AlertDialog.Builder(this)
            .setTitle("Live Device Security Posture")
            .setMessage(msg)
            .setPositiveButton("OK", null)
            .setNeutralButton("DEVELOPER OPTIONS") { _, _ ->
                try {
                    startActivity(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
                } catch (_: Exception) {
                    openAndroidAllAppsSettings()
                }
            }
            .show()
    }

    private fun showSafeModeGuideDialog() {
        val message = """
If a banking trojan blocks you from tapping Uninstall or closes Settings automatically, restart into Android Safe Mode:

1. Hold the Power button (or Power + Volume Up on newer phones) until the power menu appears.
2. Press and hold "Power off" or "Restart" on screen until "Reboot to safe mode" pops up, then tap OK.
3. Wait for your phone to boot with "Safe mode" shown in the bottom corner (all third party trojans are disabled here).
4. Open Settings > Security > Device Admin Apps and turn OFF any suspicious app.
5. Open Settings > Apps, find the suspicious app, and tap Uninstall.
6. Restart your phone normally to exit Safe Mode.
        """.trimIndent()

        AlertDialog.Builder(this)
            .setTitle("Safe Mode Trojan Removal Guide")
            .setMessage(message)
            .setPositiveButton("GOT IT", null)
            .setNeutralButton("OPEN DEVICE ADMIN") { _, _ ->
                openDeviceAdminSettings()
            }
            .show()
    }

    private fun openUrlInBrowser(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Exception) {
            Toast.makeText(this, "No browser found to open link.", Toast.LENGTH_SHORT).show()
        }
    }

    private fun openAndroidAllAppsSettings() {
        val candidates = listOf(
            Intent(Settings.ACTION_APPLICATION_SETTINGS),
            Intent(Settings.ACTION_MANAGE_ALL_APPLICATIONS_SETTINGS),
            Intent(Settings.ACTION_SETTINGS)
        )
        for (intent in candidates) {
            try {
                startActivity(intent)
                return
            } catch (_: Exception) {
                // Try next fallback
            }
        }
    }

    private fun openDeviceAdminSettings() {
        val candidates = listOf(
            Intent().setClassName("com.android.settings", "com.android.settings.DeviceAdminSettings"),
            Intent(Settings.ACTION_SECURITY_SETTINGS),
            Intent(Settings.ACTION_SETTINGS)
        )
        for (intent in candidates) {
            try {
                startActivity(intent)
                return
            } catch (_: Exception) {
                // Try next fallback
            }
        }
    }

    private fun openAppInfoPage(packageName: String) {
        try {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:$packageName")
            }
            startActivity(intent)
        } catch (_: Exception) {
            openAndroidAllAppsSettings()
        }
    }

    private fun setupBackNavigation() {
        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    when {
                        isScanning -> showCancelScanDialog()
                        layoutResults.visibility == View.VISIBLE -> showSetupScreen()
                        cardTerminal.visibility == View.VISIBLE -> showSetupScreen()
                        layoutVtBox.visibility == View.VISIBLE -> {
                            layoutVtBox.visibility = View.GONE
                        }
                        else -> finish()
                    }
                }
            }
        )
    }

    private fun showCancelScanDialog() {
        if (cancelScanDialog?.isShowing == true) return
        val dialog = AlertDialog.Builder(this)
            .setTitle("Cancel Scan?")
            .setMessage("A scan is currently in progress. Do you want to cancel the scan and return to the home screen, or continue scanning?")
            .setPositiveButton("CANCEL SCAN") { _, _ ->
                cancelActiveScanAndGoHome()
            }
            .setNegativeButton("CONTINUE SCANNING", null)
            .create()
        dialog.setOnDismissListener {
            if (cancelScanDialog === dialog) {
                cancelScanDialog = null
            }
        }
        cancelScanDialog = dialog
        dialog.show()
    }

    private fun cancelActiveScanAndGoHome() {
        scanSessionId++
        isScanning = false
        skipVtFlag.set(true)
        activeScanJob?.cancel()
        activeScanJob = null
        cancelScanDialog?.dismiss()
        cancelScanDialog = null
        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        btnSkipVtWait.visibility = View.GONE
        showSetupScreen()
    }

    private fun showSetupScreen() {
        cancelScanDialog?.dismiss()
        cancelScanDialog = null
        rootContent.gravity = Gravity.TOP
        cardSetup.visibility = View.VISIBLE
        layoutVtBox.visibility = View.GONE
        cardTerminal.visibility = View.GONE
        layoutResults.visibility = View.GONE
        loadVersionAndPosture()
        loadSavedApiKey()
        rootScroll.post { rootScroll.scrollTo(0, 0) }
    }

    private fun prepareTerminalForScan(): Int {
        activeScanJob?.cancel()
        activeScanJob = null
        cancelScanDialog?.dismiss()
        cancelScanDialog = null
        val mySession = ++scanSessionId
        isScanning = true

        terminalBuilder.clear()
        plainLogLines.clear()
        userScrolledLogUp = false
        skipVtFlag.set(false)
        tvTerminal.text = ""
        progressScan.progress = 0
        tvScanPhase.text = "Initializing scanner..."
        btnSkipVtWait.visibility = View.GONE
        btnSkipVtWait.isEnabled = true
        btnSkipVtWait.text = "SKIP VT WAIT & SHOW RESULTS"

        rootContent.gravity = Gravity.TOP
        cardSetup.visibility = View.GONE
        layoutResults.visibility = View.GONE
        cardTerminal.visibility = View.VISIBLE
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        return mySession
    }

    private fun startDeviceScan(vtApiKey: String?) {
        val mySession = prepareTerminalForScan()

        activeScanJob = lifecycleScope.launch {
            try {
                val engine = ScannerEngine(this@MainActivity)
                val summary = withContext(Dispatchers.IO) {
                    engine.runFullScan(
                        vtApiKey = vtApiKey,
                        skipVtFlag = skipVtFlag,
                        onLog = { line, colorHex ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isScanning) {
                                    appendTerminalLine(line, colorHex)
                                }
                            }
                        },
                        onProgress = { pct, phase ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isScanning) {
                                    progressScan.progress = pct
                                    tvScanPhase.text = phase
                                }
                            }
                        },
                        onVtWaitVisible = { visible ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isScanning) {
                                    btnSkipVtWait.visibility = if (visible) View.VISIBLE else View.GONE
                                }
                            }
                        }
                    )
                }
                if (isActive && scanSessionId == mySession && isScanning) {
                    isScanning = false
                    cancelScanDialog?.dismiss()
                    cancelScanDialog = null
                    lastSummary = summary
                    renderResults(summary)
                }
            } catch (_: CancellationException) {
                // Scan cancelled by user via Back button
            } finally {
                if (scanSessionId == mySession) {
                    isScanning = false
                    activeScanJob = null
                    cancelScanDialog?.dismiss()
                    cancelScanDialog = null
                    window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    btnSkipVtWait.visibility = View.GONE
                }
            }
        }
    }

    private fun startStandaloneApkScan(apkUri: Uri) {
        val mySession = prepareTerminalForScan()
        val savedKey = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_VT_API, "")
            .orEmpty()
            .takeIf { it.length >= 20 }

        activeScanJob = lifecycleScope.launch {
            try {
                val engine = ScannerEngine(this@MainActivity)
                val summary = withContext(Dispatchers.IO) {
                    engine.scanStandaloneApk(
                        apkUri = apkUri,
                        vtApiKey = savedKey,
                        onLog = { line, colorHex ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isScanning) {
                                    appendTerminalLine(line, colorHex)
                                }
                            }
                        },
                        onProgress = { pct, phase ->
                            withContext(Dispatchers.Main) {
                                if (scanSessionId == mySession && isScanning) {
                                    progressScan.progress = pct
                                    tvScanPhase.text = phase
                                }
                            }
                        }
                    )
                }
                if (isActive && scanSessionId == mySession && isScanning) {
                    isScanning = false
                    cancelScanDialog?.dismiss()
                    cancelScanDialog = null
                    lastSummary = summary
                    renderResults(summary)
                }
            } catch (_: CancellationException) {
                // Scan cancelled by user via Back button
            } finally {
                if (scanSessionId == mySession) {
                    isScanning = false
                    activeScanJob = null
                    cancelScanDialog?.dismiss()
                    cancelScanDialog = null
                    window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                }
            }
        }
    }

    private fun appendTerminalLine(line: String, colorHex: String) {
        plainLogLines.add(line)
        val start = terminalBuilder.length
        terminalBuilder.append(line).append("\n")
        val parsedColor = try {
            Color.parseColor(colorHex)
        } catch (_: Exception) {
            Color.WHITE
        }
        terminalBuilder.setSpan(
            ForegroundColorSpan(parsedColor),
            start,
            terminalBuilder.length,
            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
        )
        tvTerminal.text = terminalBuilder
        if (!userScrolledLogUp) {
            scrollTerminal.post {
                scrollTerminal.fullScroll(View.FOCUS_DOWN)
            }
        }
    }

    private fun renderResults(
        summary: ScanSummary,
        targetTab: ResultTab = ResultTab.THREATS,
        scrollToTop: Boolean = true,
        keepLogVisibility: Boolean = false
    ) {
        if (!keepLogVisibility) {
            cardTerminal.visibility = View.GONE
            btnToggleLog.text = "SHOW CMD LOG"
        }
        layoutResults.visibility = View.VISIBLE

        if (summary.isStandaloneApkScan) {
            layoutStatRow.visibility = View.GONE
            tvStatHint.visibility = View.GONE
            when (summary.overallVerdict) {
                RiskLevel.CRITICAL -> {
                    cardVerdict.setBackgroundResource(R.drawable.bg_badge_critical)
                    tvVerdictTitle.text = "HIGH RISK: TROJAN APK DETECTED!"
                    tvVerdictSubtitle.text =
                        "Do NOT install this APK file. Strong banking trojan or dropper indicators were found."
                }
                RiskLevel.HIGH -> {
                    cardVerdict.setBackgroundResource(R.drawable.bg_badge_high)
                    tvVerdictTitle.text = "WARNING: SUSPICIOUS APK FILE"
                    tvVerdictSubtitle.text =
                        "Suspicious permissions or payload traits found. Only install if you fully trust the source."
                }
                RiskLevel.SAFE -> {
                    cardVerdict.setBackgroundResource(R.drawable.bg_badge_safe)
                    tvVerdictTitle.text = "APK LOOKS SAFE"
                    tvVerdictSubtitle.text =
                        "No banking trojan markers, malformed manifests, or hidden dropper payloads detected in this APK."
                }
            }
        } else {
            layoutStatRow.visibility = View.VISIBLE
            tvStatHint.visibility = View.VISIBLE
            when (summary.overallVerdict) {
                RiskLevel.CRITICAL -> {
                    cardVerdict.setBackgroundResource(R.drawable.bg_badge_critical)
                    tvVerdictTitle.text = "HIGH RISK: TROJAN DETECTED!"
                    tvVerdictSubtitle.text =
                        "Strong banking trojan or dropper signs found (${summary.criticalCount} critical). Inspect and uninstall flagged apps below."
                }
                RiskLevel.HIGH -> {
                    cardVerdict.setBackgroundResource(R.drawable.bg_badge_high)
                    tvVerdictTitle.text = "WARNING: SUSPICIOUS APP FOUND"
                    tvVerdictSubtitle.text =
                        "Suspicious permissions or dropper traits detected. Check the flagged apps below and uninstall any you do not recognize."
                }
                RiskLevel.SAFE -> {
                    cardVerdict.setBackgroundResource(R.drawable.bg_badge_safe)
                    tvVerdictTitle.text = "PHONE LOOKS SAFE"
                    tvVerdictSubtitle.text =
                        "No banking trojans, active Accessibility spyware hooks, or hidden dropper payloads found across ${summary.totalUserApps} user apps."
                }
            }
        }

        // Compact VirusTotal Summary Card
        if (summary.vtModeEnabled) {
            cardVtSummary.visibility = View.VISIBLE
            val cleanCnt = summary.vtRecords.count { it.httpCode == 200 && it.malicious == 0 }
            val flaggedCnt = summary.vtRecords.count { it.httpCode == 200 && it.malicious > 0 }
            val notDbCnt = summary.vtRecords.count { it.httpCode == 404 }
            tvVtSummaryTitle.text = "VirusTotal API v3 • ${summary.vtCheckedCount} Checked"
            tvVtSummaryBody.text =
                "${summary.vtConnectionStatus}\nClean: $cleanCnt • Flagged: $flaggedCnt • Not in DB: $notDbCnt (tap to view CMD log)"
        } else {
            cardVtSummary.visibility = View.GONE
        }

        tvStatApps.text = summary.totalUserApps.toString()
        tvStatSideload.text = summary.sideloadedCount.toString()
        tvStatAcc.text = summary.activeAccessibilityCount.toString()
        tvStatThreats.text = (summary.criticalCount + summary.highCount).toString()

        selectResultTab(summary, targetTab)
        if (scrollToTop) {
            rootScroll.post { rootScroll.scrollTo(0, 0) }
        }
    }

    private fun selectResultTab(summary: ScanSummary, tab: ResultTab) {
        activeTab = tab

        boxStatApps.setBackgroundResource(R.drawable.bg_card)
        boxStatSideload.setBackgroundResource(
            if (tab == ResultTab.SIDELOAD) R.drawable.bg_card_selected else R.drawable.bg_card
        )
        boxStatAcc.setBackgroundResource(
            if (tab == ResultTab.ACCESSIBILITY) R.drawable.bg_card_selected else R.drawable.bg_card
        )
        boxStatThreats.setBackgroundResource(
            if (tab == ResultTab.THREATS) R.drawable.bg_card_selected else R.drawable.bg_card
        )

        val itemsToDisplay: List<AppFinding> = if (summary.isStandaloneApkScan) {
            tvFindingsHeader.text = "APK Forensic Details"
            summary.findings
        } else {
            when (tab) {
                ResultTab.SIDELOAD -> {
                    tvFindingsHeader.text = "Sideloaded Apps (${summary.sideloadedApps.size})"
                    summary.sideloadedApps
                }
                ResultTab.ACCESSIBILITY -> {
                    tvFindingsHeader.text = "Active Accessibility Apps (${summary.accessibilityApps.size})"
                    summary.accessibilityApps
                }
                ResultTab.THREATS -> {
                    if (summary.findings.isEmpty()) {
                        tvFindingsHeader.text = "0 threats found. Tap any box above to inspect apps."
                    } else {
                        tvFindingsHeader.text = "Detected Threats (${summary.findings.size})"
                    }
                    summary.findings
                }
            }
        }

        containerFindings.removeAllViews()

        if (itemsToDisplay.isEmpty()) {
            if (tab == ResultTab.SIDELOAD) {
                tvFindingsHeader.text = "0 sideloaded apps found. All user apps came from official stores."
            } else if (tab == ResultTab.ACCESSIBILITY) {
                tvFindingsHeader.text = "0 apps have Accessibility Service turned ON."
            }
            return
        }

        val inflater = LayoutInflater.from(this)
        for (appItem in itemsToDisplay) {
            val card = inflater.inflate(R.layout.item_app_finding, containerFindings, false)
            bindFindingCard(card, appItem)
            containerFindings.addView(card)
        }
    }

    private fun bindFindingCard(card: View, finding: AppFinding) {
        val tvBadge = card.findViewById<TextView>(R.id.tvRiskBadge)
        val tvName = card.findViewById<TextView>(R.id.tvAppName)
        val tvPkg = card.findViewById<TextView>(R.id.tvPackageName)
        val tvInstaller = card.findViewById<TextView>(R.id.tvInstaller)
        val tvReasons = card.findViewById<TextView>(R.id.tvReasons)
        val tvVt = card.findViewById<TextView>(R.id.tvVtResult)
        val btnUninstall = card.findViewById<MaterialButton>(R.id.btnUninstall)
        val btnAccessibility = card.findViewById<MaterialButton>(R.id.btnAccessibility)
        val btnDeviceAdmin = card.findViewById<MaterialButton>(R.id.btnDeviceAdmin)
        val btnViewVt = card.findViewById<MaterialButton>(R.id.btnViewVt)
        val btnCopyHash = card.findViewById<MaterialButton>(R.id.btnCopyHash)

        tvName.text = finding.appName
        tvPkg.text = finding.packageName
        tvInstaller.text = "Source: ${finding.installerLabel}"

        when (finding.badgeType) {
            AppBadgeType.TROJAN_RISK -> {
                tvBadge.text = "TROJAN RISK"
                tvBadge.setBackgroundResource(R.drawable.bg_badge_critical)
            }
            AppBadgeType.SUSPICIOUS -> {
                tvBadge.text = "SUSPICIOUS"
                tvBadge.setBackgroundResource(R.drawable.bg_badge_high)
            }
            AppBadgeType.TRUSTED_MOD -> {
                tvBadge.text = "TRUSTED"
                tvBadge.setBackgroundResource(R.drawable.bg_badge_safe)
            }
            AppBadgeType.SIDELOADED -> {
                tvBadge.text = "SIDELOADED"
                tvBadge.setBackgroundResource(R.drawable.bg_badge_neutral)
            }
            AppBadgeType.ACCESSIBILITY_ACTIVE -> {
                tvBadge.text = "ACCESS. ON"
                tvBadge.setBackgroundResource(R.drawable.bg_badge_high)
            }
            AppBadgeType.DEVICE_ADMIN_ACTIVE -> {
                tvBadge.text = "ADMIN ON"
                tvBadge.setBackgroundResource(R.drawable.bg_badge_high)
            }
            AppBadgeType.APK_FILE -> {
                tvBadge.text = "APK SAFE"
                tvBadge.setBackgroundResource(R.drawable.bg_badge_safe)
            }
        }

        tvReasons.text = finding.reasons.joinToString("\n") { "• $it" }

        if (!finding.vtSummary.isNullOrBlank()) {
            tvVt.visibility = View.VISIBLE
            tvVt.text = "VirusTotal: ${finding.vtSummary}"
            val colorRes = if (finding.vtSummary.startsWith("MALICIOUS")) {
                R.color.risk_critical
            } else {
                R.color.accent_cyan
            }
            tvVt.setTextColor(ContextCompat.getColor(this, colorRes))
        } else {
            tvVt.visibility = View.GONE
        }

        if (finding.isStandaloneApk) {
            btnUninstall.visibility = View.GONE
        } else {
            btnUninstall.visibility = View.VISIBLE
            btnUninstall.setOnClickListener {
                openAppInfoPage(finding.packageName)
            }
        }

        if (finding.hasActiveAccessibility) {
            btnAccessibility.visibility = View.VISIBLE
            btnAccessibility.setOnClickListener {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
        } else {
            btnAccessibility.visibility = View.GONE
        }

        if (finding.hasActiveDeviceAdmin || (finding.declaresDeviceAdmin && finding.riskLevel != RiskLevel.SAFE)) {
            btnDeviceAdmin.visibility = View.VISIBLE
            btnDeviceAdmin.setOnClickListener {
                openDeviceAdminSettings()
            }
        } else {
            btnDeviceAdmin.visibility = View.GONE
        }

        if (finding.sha256.isNotBlank()) {
            btnViewVt.visibility = View.VISIBLE
            btnCopyHash.visibility = View.VISIBLE
            btnViewVt.setOnClickListener {
                openUrlInBrowser("https://www.virustotal.com/gui/file/${finding.sha256}")
            }
            btnCopyHash.setOnClickListener {
                val cb = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cb?.setPrimaryClip(ClipData.newPlainText("APK SHA256", finding.sha256))
                Toast.makeText(this, "SHA256 copied!", Toast.LENGTH_SHORT).show()
            }
        } else {
            btnViewVt.visibility = View.GONE
            btnCopyHash.visibility = View.GONE
        }
    }

    private fun buildFullReportText(summary: ScanSummary): String {
        val ver = getInstalledVersionName()
        return buildString {
            appendLine("=== Android Trojan Scanner v$ver Full Report ===")
            appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE})")
            appendLine("Security Patch: ${summary.posture.securityPatch} | USB Debug: ${if (summary.posture.adbEnabled) "ON" else "OFF"} | WiFi Debug: ${if (summary.posture.wifiAdbEnabled) "ON" else "OFF"}")
            appendLine("Virtual Displays / Mirroring: ${if (summary.posture.virtualDisplays.isEmpty()) "NONE" else summary.posture.virtualDisplays.joinToString(", ")}")
            appendLine("Verdict: ${summary.overallVerdict.name} | Duration: ${String.format(Locale.US, "%.1f", summary.scanDurationSec)}s")
            if (!summary.isStandaloneApkScan) {
                appendLine("User Apps: ${summary.totalUserApps} | OEM Preloads Skipped: ${summary.oemSkippedCount} | Sideloaded: ${summary.sideloadedCount} | Threats: ${summary.findings.size}")
                appendLine("Active Accessibility: ${summary.activeAccessibilityCount} | Active User Admins: ${summary.activeDeviceAdminCount} | VPN Active: ${if (summary.vpnActive) "YES" else "NO"}")
            }
            appendLine("VirusTotal API: ${summary.vtConnectionStatus}")
            appendLine()

            if (summary.vtModeEnabled) {
                appendLine("=== VirusTotal API v3 Lookup Details ===")
                if (summary.vtRecords.isEmpty()) {
                    appendLine("No lookups performed.")
                } else {
                    for (rec in summary.vtRecords) {
                        appendLine("* ${rec.appName} (${rec.packageName})")
                        appendLine("  Status : ${rec.statusLabel}")
                        appendLine("  SHA256 : ${rec.sha256}")
                        appendLine("  Details: ${rec.detailMessage}")
                        if (rec.flaggedVendors.isNotEmpty()) {
                            appendLine("  Vendors: ${rec.flaggedVendors.joinToString(", ")}")
                        }
                    }
                }
                appendLine()
            }

            appendLine("=== Detected Threats (${summary.findings.size}) ===")
            if (summary.findings.isEmpty()) {
                appendLine("No trojans or droppers found.")
            } else {
                for (f in summary.findings) {
                    appendLine("[${f.riskLevel.name}] ${f.appName} (${f.packageName}) | Score: ${f.riskScore}")
                    appendLine("  Source: ${f.installerLabel}")
                    if (f.sha256.isNotBlank()) appendLine("  SHA256: ${f.sha256}")
                    f.reasons.forEach { appendLine("  * $it") }
                    if (!f.vtSummary.isNullOrBlank()) appendLine("  * VirusTotal: ${f.vtSummary}")
                }
            }
            appendLine()

            if (!summary.isStandaloneApkScan) {
                appendLine("=== Sideloaded Apps Inspected (${summary.sideloadedApps.size}) ===")
                if (summary.sideloadedApps.isEmpty()) {
                    appendLine("None.")
                } else {
                    for (s in summary.sideloadedApps) {
                        val vtPart = if (!s.vtSummary.isNullOrBlank()) " | VT: ${s.vtSummary}" else ""
                        appendLine("* ${s.appName} (${s.packageName}) | ${s.installerLabel} | ${s.badgeType.name}$vtPart")
                    }
                }
                appendLine()

                appendLine("=== All User Apps Audited (${summary.scannedUserAppNames.size}) ===")
                for (u in summary.scannedUserAppNames) {
                    appendLine("* $u")
                }
                appendLine()
            }

            appendLine("=== Live Forensic Console Log ===")
            for (line in plainLogLines) {
                appendLine(line)
            }
        }
    }

    private fun copySummaryToClipboard() {
        val summary = lastSummary ?: return
        val report = buildFullReportText(summary)
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        clipboard?.setPrimaryClip(ClipData.newPlainText("Trojan Scan Report", report))
        Toast.makeText(this, "Full scan report copied to clipboard!", Toast.LENGTH_SHORT).show()
    }

    private fun shareSummaryReport() {
        val summary = lastSummary ?: return
        val report = buildFullReportText(summary)
        val shareIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Android Trojan Scanner Report")
            putExtra(Intent.EXTRA_TEXT, report)
        }
        startActivity(Intent.createChooser(shareIntent, "Share Scan Report"))
    }
}
