package com.mask3d.trojanscanner

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

data class VtLookupResult(
    val status: VtStatus,
    val httpCode: Int = 0,
    val malicious: Int = 0,
    val suspicious: Int = 0,
    val harmless: Int = 0,
    val undetected: Int = 0,
    val totalEngines: Int = 0,
    val fileType: String = "",
    val flaggedVendors: List<String> = emptyList(),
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
                connectTimeout = 15_000
                readTimeout = 15_000
                setRequestProperty("x-apikey", apiKey.trim())
                setRequestProperty("Accept", "application/json")
            }

            when (val code = conn.responseCode) {
                200 -> {
                    val body = BufferedReader(InputStreamReader(conn.inputStream)).use { it.readText() }
                    val root = JSONObject(body)
                    val attrs = root
                        .optJSONObject("data")
                        ?.optJSONObject("attributes")
                    val stats = attrs?.optJSONObject("last_analysis_stats")
                    val resultsObj = attrs?.optJSONObject("last_analysis_results")
                    val typeDesc = attrs?.optString("type_description", "").orEmpty()

                    val vendors = mutableListOf<String>()
                    if (resultsObj != null) {
                        val keys = resultsObj.keys()
                        while (keys.hasNext()) {
                            val vendor = keys.next()
                            val entry = resultsObj.optJSONObject(vendor) ?: continue
                            val cat = entry.optString("category", "")
                            if (cat == "malicious" || cat == "suspicious") {
                                val resName = entry.optString("result", cat)
                                vendors.add("$vendor ($resName)")
                            }
                        }
                    }

                    if (stats != null) {
                        val malicious = stats.optInt("malicious", 0)
                        val suspicious = stats.optInt("suspicious", 0)
                        val harmless = stats.optInt("harmless", 0)
                        val undetected = stats.optInt("undetected", 0)
                        val total = malicious + suspicious + harmless + undetected
                        VtLookupResult(
                            status = VtStatus.FOUND,
                            httpCode = code,
                            malicious = malicious,
                            suspicious = suspicious,
                            harmless = harmless,
                            undetected = undetected,
                            totalEngines = total,
                            fileType = typeDesc,
                            flaggedVendors = vendors,
                            message = "$malicious malicious, $suspicious suspicious, $harmless harmless, $undetected undetected (total $total engines)"
                        )
                    } else {
                        VtLookupResult(
                            status = VtStatus.ERROR,
                            httpCode = code,
                            message = "Unexpected VirusTotal JSON format"
                        )
                    }
                }
                404 -> VtLookupResult(
                    status = VtStatus.NOT_FOUND,
                    httpCode = code,
                    message = "Connected to VirusTotal API v3 (HTTP 404). Hash not yet in VirusTotal database."
                )
                401, 403 -> VtLookupResult(
                    status = VtStatus.UNAUTHORIZED,
                    httpCode = code,
                    message = "VirusTotal rejected the API key (HTTP $code). Check your key."
                )
                429 -> VtLookupResult(
                    status = VtStatus.RATE_LIMITED,
                    httpCode = code,
                    message = "Connected to VirusTotal API v3, free quota rate limit reached (HTTP 429)."
                )
                else -> VtLookupResult(
                    status = VtStatus.ERROR,
                    httpCode = code,
                    message = "HTTP $code response from VirusTotal"
                )
            }
        } catch (e: Exception) {
            VtLookupResult(
                status = VtStatus.ERROR,
                httpCode = 0,
                message = e.localizedMessage ?: "Network connection error"
            )
        } finally {
            conn?.disconnect()
        }
    }
}
