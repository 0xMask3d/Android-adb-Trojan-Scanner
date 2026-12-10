package com.mask3d.trojanscanner

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

data class UpdateCheckResult(
    val success: Boolean,
    val updateAvailable: Boolean,
    val latestVersion: String = "",
    val releaseUrl: String = "https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest",
    val message: String = ""
)

object GitHubUpdateChecker {

    private const val API_URL =
        "https://api.github.com/repos/0xMask3d/Android-adb-Trojan-Scanner/releases/latest"
    private const val FALLBACK_URL =
        "https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest"

    fun checkLatestRelease(currentVersion: String): UpdateCheckResult {
        var conn: HttpURLConnection? = null
        return try {
            val url = URL(API_URL)
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 10_000
                readTimeout = 10_000
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "AndroidTrojanScanner/$currentVersion")
            }

            val code = conn.responseCode
            if (code != 200) {
                return UpdateCheckResult(
                    success = false,
                    updateAvailable = false,
                    message = "GitHub returned HTTP $code"
                )
            }

            val body = BufferedReader(InputStreamReader(conn.inputStream)).use { it.readText() }
            val json = JSONObject(body)
            val tagName = json.optString("tag_name", "").trim()
            val htmlUrl = json.optString("html_url", FALLBACK_URL).ifBlank { FALLBACK_URL }

            if (tagName.isBlank()) {
                return UpdateCheckResult(
                    success = false,
                    updateAvailable = false,
                    message = "No release tag found"
                )
            }

            val newer = isRemoteNewer(currentVersion, tagName)
            UpdateCheckResult(
                success = true,
                updateAvailable = newer,
                latestVersion = if (tagName.startsWith("v", ignoreCase = true)) tagName else "v$tagName",
                releaseUrl = htmlUrl,
                message = if (newer) "Update available: $tagName" else "You are on the latest version (v$currentVersion)"
            )
        } catch (e: Exception) {
            UpdateCheckResult(
                success = false,
                updateAvailable = false,
                message = e.localizedMessage ?: "Could not reach GitHub"
            )
        } finally {
            conn?.disconnect()
        }
    }

    private fun isRemoteNewer(currentRaw: String, remoteRaw: String): Boolean {
        val cur = parseSemVer(currentRaw)
        val rem = parseSemVer(remoteRaw)
        val maxLen = maxOf(cur.size, rem.size)
        for (i in 0 until maxLen) {
            val c = cur.getOrElse(i) { 0 }
            val r = rem.getOrElse(i) { 0 }
            if (r > c) return true
            if (r < c) return false
        }
        return false
    }

    private fun parseSemVer(raw: String): List<Int> {
        val cleaned = raw.trim().removePrefix("v").removePrefix("V").substringBefore("-")
        return cleaned.split(".").map { it.filter(Char::isDigit).toIntOrNull() ?: 0 }
    }
}
