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
    ACCESSIBILITY_ACTIVE,
    DEVICE_ADMIN_ACTIVE,
    APK_FILE
}

data class VtCheckRecord(
    val appName: String,
    val packageName: String,
    val sha256: String,
    val httpCode: Int,
    val statusLabel: String,
    val malicious: Int,
    val suspicious: Int,
    val harmless: Int,
    val undetected: Int,
    val totalEngines: Int,
    val flaggedVendors: List<String>,
    val detailMessage: String
)

data class DevicePosture(
    val securityPatch: String,
    val patchOutdated: Boolean,
    val adbEnabled: Boolean,
    val wifiAdbEnabled: Boolean,
    val virtualDisplays: List<String>
)

data class AppFinding(
    val appName: String,
    val packageName: String,
    val installerLabel: String,
    val isSideloaded: Boolean,
    val isWhitelisted: Boolean,
    val hasActiveAccessibility: Boolean,
    val hasActiveDeviceAdmin: Boolean = false,
    val declaresDeviceAdmin: Boolean = false,
    val isStandaloneApk: Boolean = false,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val badgeType: AppBadgeType,
    val reasons: List<String>,
    val sha256: String,
    val vtSummary: String? = null
)

data class ScanSummary(
    val isStandaloneApkScan: Boolean = false,
    val totalUserApps: Int,
    val sideloadedCount: Int,
    val oemSkippedCount: Int,
    val whitelistedCount: Int,
    val activeAccessibilityCount: Int,
    val activeDeviceAdminCount: Int,
    val vpnActive: Boolean,
    val posture: DevicePosture,
    val criticalCount: Int,
    val highCount: Int,
    val overallVerdict: RiskLevel,
    val findings: List<AppFinding>,
    val sideloadedApps: List<AppFinding>,
    val accessibilityApps: List<AppFinding>,
    val scannedUserAppNames: List<String>,
    val scanDurationSec: Double,
    val vtModeEnabled: Boolean,
    val vtConnectionStatus: String,
    val vtCheckedCount: Int,
    val vtRecords: List<VtCheckRecord>
)
