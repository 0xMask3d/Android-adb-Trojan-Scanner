package com.mask3d.trojanscanner

enum class RiskLevel {
    CRITICAL,
    HIGH,
    MEDIUM,
    SAFE
}

data class AppFinding(
    val appName: String,
    val packageName: String,
    val installerLabel: String,
    val isSideloaded: Boolean,
    val hasActiveAccessibility: Boolean,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val reasons: List<String>,
    val sha256: String,
    val vtSummary: String? = null
)

data class ScanSummary(
    val totalUserApps: Int,
    val sideloadedCount: Int,
    val activeAccessibilityCount: Int,
    val vpnActive: Boolean,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int,
    val overallVerdict: RiskLevel,
    val findings: List<AppFinding>,
    val scanDurationSec: Double,
    val vtCheckedCount: Int
)
