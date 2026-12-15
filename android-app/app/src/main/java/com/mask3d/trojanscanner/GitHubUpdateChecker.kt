package com.mask3d.trojanscanner

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

data class GitHubUpdateResult(
    val success: Boolean,
    val updateAvailable: Boolean,
    val latestVersion: String,
    val releaseUrl: String,
    val message: String,
    val apkDownloadUrl: String = "",
    val apkSizeLabel: String = "",
    val releaseNotes: String = ""
)

object GitHubUpdateChecker {

    private const val LATEST_RELEASE_API =
        "https://api.github.com/repos/hunter-pkg/Android-adb-Trojan-Scanner/releases/latest"
    private const val FALLBACK_RELEASES_URL =
        "https://github.com/hunter-pkg/Android-adb-Trojan-Scanner/releases/latest"

    fun checkLatestRelease(installedVersion: String): GitHubUpdateResult {
        var conn: HttpURLConnection? = null
        return try {
            val url = URL(LATEST_RELEASE_API)
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 6000
                readTimeout = 6000
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "Android-Trojan-Scanner")
            }

            val code = conn.responseCode
            if (code != 200) {
                return GitHubUpdateResult(
                    success = false,
                    updateAvailable = false,
                    latestVersion = "",
                    releaseUrl = FALLBACK_RELEASES_URL,
                    message = "GitHub returned HTTP $code"
                )
            }

            val bodyText = BufferedReader(InputStreamReader(conn.inputStream)).use { reader ->
                reader.readText()
            }
            val json = JSONObject(bodyText)
            val rawTag = json.optString("tag_name", "").trim()
            val htmlUrl = json.optString("html_url", FALLBACK_RELEASES_URL)
                .ifBlank { FALLBACK_RELEASES_URL }
            val releaseNotes = json.optString("body", "").trim()

            if (rawTag.isBlank()) {
                return GitHubUpdateResult(
                    success = false,
                    updateAvailable = false,
                    latestVersion = "",
                    releaseUrl = htmlUrl,
                    message = "No published release found yet."
                )
            }

            var apkUrl = ""
            var apkSizeLabel = ""
            val assets = json.optJSONArray("assets")
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.optJSONObject(i) ?: continue
                    val name = asset.optString("name", "")
                    if (name.endsWith(".apk", ignoreCase = true)) {
                        apkUrl = asset.optString("browser_download_url", "").trim()
                        val sizeBytes = asset.optLong("size", 0L)
                        if (sizeBytes > 0L) {
                            apkSizeLabel = formatSize(sizeBytes)
                        }
                        break
                    }
                }
            }

            val displayTag = if (rawTag.startsWith("v", ignoreCase = true)) rawTag else "v$rawTag"
            val newer = isNewerVersion(rawTag, installedVersion)
            val installedClean = installedVersion.trim().removePrefix("v").removePrefix("V")

            GitHubUpdateResult(
                success = true,
                updateAvailable = newer,
                latestVersion = displayTag,
                releaseUrl = htmlUrl,
                message = if (newer) {
                    "Update available: $displayTag"
                } else {
                    "You are on the latest version (v$installedClean)."
                },
                apkDownloadUrl = apkUrl.ifBlank { htmlUrl },
                apkSizeLabel = apkSizeLabel,
                releaseNotes = releaseNotes
            )
        } catch (e: Exception) {
            GitHubUpdateResult(
                success = false,
                updateAvailable = false,
                latestVersion = "",
                releaseUrl = FALLBACK_RELEASES_URL,
                message = e.localizedMessage ?: "Network unavailable"
            )
        } finally {
            conn?.disconnect()
        }
    }

    private fun formatSize(bytes: Long): String {
        val kb = bytes / 1024.0
        val mb = kb / 1024.0
        return if (mb >= 1.0) {
            String.format(Locale.US, "%.1f MB", mb)
        } else {
            String.format(Locale.US, "%.0f KB", kb.coerceAtLeast(1.0))
        }
    }

    internal fun isNewerVersion(latestRaw: String, installedRaw: String): Boolean {
        val latestCore = latestRaw.trim().removePrefix("v").removePrefix("V").substringBefore("-").substringBefore("+")
        val installedCore = installedRaw.trim().removePrefix("v").removePrefix("V").substringBefore("-").substringBefore("+")

        val latestParts = latestCore.split(".").map { it.toIntOrNull() ?: 0 }
        val installedParts = installedCore.split(".").map { it.toIntOrNull() ?: 0 }
        val maxLen = maxOf(latestParts.size, installedParts.size)

        for (i in 0 until maxLen) {
            val l = latestParts.getOrElse(i) { 0 }
            val c = installedParts.getOrElse(i) { 0 }
            if (l != c) return l > c
        }
        return false
    }
}
