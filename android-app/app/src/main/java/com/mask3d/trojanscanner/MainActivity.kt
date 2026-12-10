package com.mask3d.trojanscanner

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    companion object {
        private const val PREFS_NAME = "trojan_scanner_prefs"
        private const val KEY_VT_API = "vt_api_key"
        private const val VT_API_URL = "https://www.virustotal.com/gui/my-apikey"
    }

    private lateinit var rootScroll: ScrollView
    private lateinit var rootContent: LinearLayout

    private lateinit var cardSetup: View
    private lateinit var layoutVtBox: View
    private lateinit var cardTerminal: View
    private lateinit var layoutResults: View

    private lateinit var etVtKey: EditText
    private lateinit var tvSavedKeyHint: TextView
    private lateinit var btnNoOffline: MaterialButton
    private lateinit var btnYesVt: MaterialButton
    private lateinit var btnGetKeyHome: MaterialButton
    private lateinit var btnPasteKey: MaterialButton
    private lateinit var btnStartVtScan: MaterialButton

    private lateinit var progressScan: ProgressBar
    private lateinit var tvScanPhase: TextView
    private lateinit var scrollTerminal: ScrollView
    private lateinit var tvTerminal: TextView

    private lateinit var cardVerdict: View
    private lateinit var tvVerdictTitle: TextView
    private lateinit var tvVerdictSubtitle: TextView
    private lateinit var tvStatApps: TextView
    private lateinit var tvStatSideload: TextView
    private lateinit var tvStatAcc: TextView
    private lateinit var tvStatThreats: TextView
    private lateinit var tvFindingsHeader: TextView
    private lateinit var containerFindings: LinearLayout
    private lateinit var btnToggleLog: MaterialButton
    private lateinit var btnCopyReport: MaterialButton
    private lateinit var btnScanAgain: MaterialButton

    private val terminalBuilder = SpannableStringBuilder()
    private val plainLogLines = mutableListOf<String>()
    private var lastSummary: ScanSummary? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        setupEdgeToEdgeInsets()
        bindViews()
        loadSavedApiKey()
        setupClickListeners()
        showSetupScreen()
    }

    private fun setupEdgeToEdgeInsets() {
        // Keep status bar & navigation bar icons white on our dark background
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        val scroll = findViewById<View>(R.id.rootScroll)
        val extraTop = (12 * resources.displayMetrics.density).toInt()
        val extraBottom = (16 * resources.displayMetrics.density).toInt()

        ViewCompat.setOnApplyWindowInsetsListener(scroll) { v, insets ->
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
        rootScroll = findViewById(R.id.rootScroll)
        rootContent = findViewById(R.id.rootContent)

        cardSetup = findViewById(R.id.cardSetup)
        layoutVtBox = findViewById(R.id.layoutVtBox)
        cardTerminal = findViewById(R.id.cardTerminal)
        layoutResults = findViewById(R.id.layoutResults)

        etVtKey = findViewById(R.id.etVtKey)
        tvSavedKeyHint = findViewById(R.id.tvSavedKeyHint)
        btnNoOffline = findViewById(R.id.btnNoOffline)
        btnYesVt = findViewById(R.id.btnYesVt)
        btnGetKeyHome = findViewById(R.id.btnGetKeyHome)
        btnPasteKey = findViewById(R.id.btnPasteKey)
        btnStartVtScan = findViewById(R.id.btnStartVtScan)

        progressScan = findViewById(R.id.progressScan)
        tvScanPhase = findViewById(R.id.tvScanPhase)
        scrollTerminal = findViewById(R.id.scrollTerminal)
        tvTerminal = findViewById(R.id.tvTerminal)

        cardVerdict = findViewById(R.id.cardVerdict)
        tvVerdictTitle = findViewById(R.id.tvVerdictTitle)
        tvVerdictSubtitle = findViewById(R.id.tvVerdictSubtitle)
        tvStatApps = findViewById(R.id.tvStatApps)
        tvStatSideload = findViewById(R.id.tvStatSideload)
        tvStatAcc = findViewById(R.id.tvStatAcc)
        tvStatThreats = findViewById(R.id.tvStatThreats)
        tvFindingsHeader = findViewById(R.id.tvFindingsHeader)
        containerFindings = findViewById(R.id.containerFindings)
        btnToggleLog = findViewById(R.id.btnToggleLog)
        btnCopyReport = findViewById(R.id.btnCopyReport)
        btnScanAgain = findViewById(R.id.btnScanAgain)
    }

    private fun loadSavedApiKey() {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val saved = prefs.getString(KEY_VT_API, "").orEmpty()
        if (saved.isNotBlank()) {
            etVtKey.setText(saved)
            tvSavedKeyHint.visibility = View.VISIBLE
            tvSavedKeyHint.text = "Saved VirusTotal API key loaded. Just tap Start Scan!"
        } else {
            tvSavedKeyHint.visibility = View.GONE
        }
    }

    private fun setupClickListeners() {
        // 1-Tap NO: Start 100% offline scan right away
        btnNoOffline.setOnClickListener {
            startScan(vtApiKey = null)
        }

        // 1-Tap YES: Show simple paste box for VirusTotal key
        btnYesVt.setOnClickListener {
            layoutVtBox.visibility = if (layoutVtBox.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            val current = etVtKey.text.toString().trim()
            if (current.isNotEmpty()) {
                tvSavedKeyHint.visibility = View.VISIBLE
            }
        }

        // 1-Tap Get VirusTotal API Key link button right on the first screen
        btnGetKeyHome.setOnClickListener {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(VT_API_URL))
            startActivity(intent)
        }

        // 1-Tap PASTE from clipboard
        btnPasteKey.setOnClickListener {
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val clipText = clipboard?.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
            if (!clipText.isNullOrBlank()) {
                etVtKey.setText(clipText)
                Toast.makeText(this, "API key pasted!", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(this, "Clipboard is empty — copy your key first", Toast.LENGTH_SHORT).show()
            }
        }

        // Save key & launch scan with VirusTotal enabled
        btnStartVtScan.setOnClickListener {
            val key = etVtKey.text.toString().trim()
            if (key.length < 20) {
                Toast.makeText(this, "Paste a valid VirusTotal API key, or tap NO for offline scan", Toast.LENGTH_LONG).show()
                return@setOnClickListener
            }
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_VT_API, key)
                .apply()
            startScan(vtApiKey = key)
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

        btnScanAgain.setOnClickListener {
            showSetupScreen()
        }
    }

    private fun showSetupScreen() {
        rootContent.gravity = Gravity.CENTER
        cardSetup.visibility = View.VISIBLE
        layoutVtBox.visibility = View.GONE
        cardTerminal.visibility = View.GONE
        layoutResults.visibility = View.GONE
        loadSavedApiKey()
        rootScroll.post { rootScroll.scrollTo(0, 0) }
    }

    private fun startScan(vtApiKey: String?) {
        terminalBuilder.clear()
        plainLogLines.clear()
        tvTerminal.text = ""
        progressScan.progress = 0
        tvScanPhase.text = "Initializing scanner..."

        rootContent.gravity = Gravity.CENTER
        cardSetup.visibility = View.GONE
        layoutResults.visibility = View.GONE
        cardTerminal.visibility = View.VISIBLE

        lifecycleScope.launch {
            val engine = ScannerEngine(this@MainActivity)
            val summary = withContext(Dispatchers.IO) {
                engine.runFullScan(
                    vtApiKey = vtApiKey,
                    onLog = { line, colorHex ->
                        withContext(Dispatchers.Main) {
                            appendTerminalLine(line, colorHex)
                        }
                    },
                    onProgress = { pct, phase ->
                        withContext(Dispatchers.Main) {
                            progressScan.progress = pct
                            tvScanPhase.text = phase
                        }
                    }
                )
            }
            lastSummary = summary
            renderResults(summary)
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
        scrollTerminal.post {
            scrollTerminal.fullScroll(View.FOCUS_DOWN)
        }
    }

    private fun renderResults(summary: ScanSummary) {
        rootContent.gravity = if (summary.findings.isEmpty()) Gravity.CENTER else Gravity.TOP
        cardTerminal.visibility = View.GONE
        btnToggleLog.text = "SHOW CMD LOG"
        layoutResults.visibility = View.VISIBLE

        when (summary.overallVerdict) {
            RiskLevel.CRITICAL -> {
                cardVerdict.setBackgroundResource(R.drawable.bg_badge_critical)
                tvVerdictTitle.text = "HIGH RISK — TROJAN DETECTED!"
                tvVerdictSubtitle.text =
                    "Strong banking trojan or dropper signs found (${summary.criticalCount} critical). Review and uninstall suspicious apps immediately."
            }
            RiskLevel.HIGH -> {
                cardVerdict.setBackgroundResource(R.drawable.bg_badge_high)
                tvVerdictTitle.text = "WARNING — SUSPICIOUS APP FOUND"
                tvVerdictSubtitle.text =
                    "Suspicious permissions or dropper traits detected. Check the flagged apps below and uninstall any you do not recognize."
            }
            RiskLevel.SAFE -> {
                cardVerdict.setBackgroundResource(R.drawable.bg_badge_safe)
                tvVerdictTitle.text = "PHONE LOOKS SAFE"
                tvVerdictSubtitle.text =
                    "No banking trojans, active Accessibility spyware hooks, or hidden dropper payloads were found across ${summary.totalUserApps} apps."
            }
        }

        tvStatApps.text = summary.totalUserApps.toString()
        tvStatSideload.text = summary.sideloadedCount.toString()
        tvStatAcc.text = summary.activeAccessibilityCount.toString()
        tvStatThreats.text = (summary.criticalCount + summary.highCount).toString()

        containerFindings.removeAllViews()
        if (summary.findings.isEmpty()) {
            tvFindingsHeader.text = "0 threats found — your sideloaded & trusted apps look clean."
        } else {
            tvFindingsHeader.text = "Detected Threats (${summary.findings.size})"
            val inflater = LayoutInflater.from(this)
            for (finding in summary.findings) {
                val card = inflater.inflate(R.layout.item_app_finding, containerFindings, false)
                bindFindingCard(card, finding)
                containerFindings.addView(card)
            }
        }
        rootScroll.post { rootScroll.scrollTo(0, 0) }
    }

    private fun bindFindingCard(card: View, finding: AppFinding) {
        val tvBadge = card.findViewById<TextView>(R.id.tvRiskBadge)
        val tvName = card.findViewById<TextView>(R.id.tvAppName)
        val tvPkg = card.findViewById<TextView>(R.id.tvPackageName)
        val tvInstaller = card.findViewById<TextView>(R.id.tvInstaller)
        val tvReasons = card.findViewById<TextView>(R.id.tvReasons)
        val tvVt = card.findViewById<TextView>(R.id.tvVtResult)
        val btnUninstall = card.findViewById<MaterialButton>(R.id.btnUninstall)
        val btnAppInfo = card.findViewById<MaterialButton>(R.id.btnAppInfo)
        val btnAccessibility = card.findViewById<MaterialButton>(R.id.btnAccessibility)

        tvName.text = finding.appName
        tvPkg.text = finding.packageName
        tvInstaller.text = "Source: ${finding.installerLabel}"

        when (finding.riskLevel) {
            RiskLevel.CRITICAL -> {
                tvBadge.text = "TROJAN RISK"
                tvBadge.setBackgroundResource(R.drawable.bg_badge_critical)
            }
            RiskLevel.HIGH -> {
                tvBadge.text = "SUSPICIOUS"
                tvBadge.setBackgroundResource(R.drawable.bg_badge_high)
            }
            RiskLevel.SAFE -> {
                tvBadge.text = "SAFE"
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

        btnUninstall.setOnClickListener {
            val intent = Intent(Intent.ACTION_DELETE, Uri.parse("package:${finding.packageName}"))
            startActivity(intent)
        }

        btnAppInfo.setOnClickListener {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:${finding.packageName}")
            }
            startActivity(intent)
        }

        if (finding.hasActiveAccessibility) {
            btnAccessibility.visibility = View.VISIBLE
            btnAccessibility.setOnClickListener {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
        } else {
            btnAccessibility.visibility = View.GONE
        }
    }

    private fun copySummaryToClipboard() {
        val summary = lastSummary ?: return
        val report = buildString {
            appendLine("=== Android Trojan Scanner v1.1 Report ===")
            appendLine("Verdict: ${summary.overallVerdict.name}")
            appendLine("User Apps: ${summary.totalUserApps} | Sideloaded: ${summary.sideloadedCount} | Threats: ${summary.findings.size}")
            appendLine("Active Accessibility: ${summary.activeAccessibilityCount} | VPN Active: ${if (summary.vpnActive) "YES" else "NO"}")
            appendLine()
            if (summary.findings.isEmpty()) {
                appendLine("No trojans or droppers found.")
            } else {
                for (f in summary.findings) {
                    appendLine("[${f.riskLevel.name}] ${f.appName} (${f.packageName})")
                    appendLine("  Source: ${f.installerLabel}")
                    f.reasons.forEach { appendLine("  - $it") }
                    if (!f.vtSummary.isNullOrBlank()) appendLine("  - VirusTotal: ${f.vtSummary}")
                    appendLine()
                }
            }
        }
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        clipboard?.setPrimaryClip(ClipData.newPlainText("Trojan Scan Report", report))
        Toast.makeText(this, "Clean report copied to clipboard!", Toast.LENGTH_SHORT).show()
    }
}
