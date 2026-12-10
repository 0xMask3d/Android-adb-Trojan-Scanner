package com.mask3d.trojanscanner

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

data class VtLookupResult(
    val status: VtStatus,
    val malicious: Int = 0,
    val suspicious: Int = 0,
    val totalEngines: Int = 0,
    val message: String = ""
)

enum class VtStatus {
    FOUND,
    NOT_FOUND,
    UNAUTHORIZED,
    RATE_LIMITED,
    ERROR
}

object VirusTotalClient {

    fun lookupSha256(sha256: String, apiKey: String): VtLookupResult {
        var conn: HttpURLConnection? = null
        return try {
            val url = URL("https://www.virustotal.com/api/v3/files/$sha256")
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 12_000
                readTimeout = 12_000
                setRequestProperty("x-apikey", apiKey.trim())
                setRequestProperty("Accept", "application/json")
            }

            when (val code = conn.responseCode) {
                200 -> {
                    val body = BufferedReader(InputStreamReader(conn.inputStream)).use { it.readText() }
                    val root = JSONObject(body)
                    val stats = root
                        .optJSONObject("data")
                        ?.optJSONObject("attributes")
                        ?.optJSONObject("last_analysis_stats")

                    if (stats != null) {
                        val malicious = stats.optInt("malicious", 0)
                        val suspicious = stats.optInt("suspicious", 0)
                        val harmless = stats.optInt("harmless", 0)
                        val undetected = stats.optInt("undetected", 0)
                        val total = malicious + suspicious + harmless + undetected
                        VtLookupResult(
                            status = VtStatus.FOUND,
                            malicious = malicious,
                            suspicious = suspicious,
                            totalEngines = total,
                            message = "$malicious/$total engines flagged malicious"
                        )
                    } else {
                        VtLookupResult(VtStatus.ERROR, message = "Unexpected VirusTotal JSON format")
                    }
                }
                404 -> VtLookupResult(VtStatus.NOT_FOUND, message = "Unknown hash (not yet in VirusTotal)")
                401, 403 -> VtLookupResult(VtStatus.UNAUTHORIZED, message = "Invalid VirusTotal API key")
                429 -> VtLookupResult(VtStatus.RATE_LIMITED, message = "Free API rate limit reached")
                else -> VtLookupResult(VtStatus.ERROR, message = "HTTP $code from VirusTotal")
            }
        } catch (e: Exception) {
            VtLookupResult(VtStatus.ERROR, message = e.localizedMessage ?: "Network error")
        } finally {
            conn?.disconnect()
        }
    }
}
