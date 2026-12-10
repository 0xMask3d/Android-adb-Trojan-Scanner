package com.mask3d.trojanscanner

enum class RiskLevel {
    CRITICAL,
    HIGH,
    SAFE
}

enum class AppBadgeType {
    TROJAN_RISK,
    SUSPICIOUS,
    TRUSTED_MOD,
    SIDELOADED,
    ACCESSIBILITY_ACTIVE
}

data class AppFinding(
    val appName: String,
    val packageName: String,
    val installerLabel: String,
    val isSideloaded: Boolean,
    val isWhitelisted: Boolean,
    val hasActiveAccessibility: Boolean,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val badgeType: AppBadgeType,
    val reasons: List<String>,
    val sha256: String,
    val vtSummary: String? = null
)

data class ScanSummary(
    val totalUserApps: Int,
    val sideloadedCount: Int,
    val oemSkippedCount: Int,
    val whitelistedCount: Int,
    val activeAccessibilityCount: Int,
    val vpnActive: Boolean,
    val criticalCount: Int,
    val highCount: Int,
    val overallVerdict: RiskLevel,
    val findings: List<AppFinding>,
    val sideloadedApps: List<AppFinding>,
    val accessibilityApps: List<AppFinding>,
    val scanDurationSec: Double,
    val vtCheckedCount: Int
)
