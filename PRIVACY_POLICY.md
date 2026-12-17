# Privacy Policy for Android Trojan Scanner

**Last Updated:** December 2026  
**Package ID:** `com.mask3d.trojanscanner`  
**Repository:** https://github.com/0xMask3d/Android-adb-Trojan-Scanner

Android Trojan Scanner is an open source, standalone forensic security utility designed with strict user privacy in mind.

## 1. Data Collection & Storage
* **Zero Personal Data Collected:** The app does not collect, store, sell, or transmit your name, email, contacts, SMS messages, call logs, location, advertising IDs, device identifiers, or installed app lists to the developer or any third party analytics service.
* **Zero Ads or Telemetry:** There are no ad SDKs, crash reporters, behavioral trackers, or telemetry libraries compiled into the app.
* **Zero Storage Writes:** Standalone `SCAN APK` audits stream files purely in memory using Android's built in document picker (`ACTION_OPEN_DOCUMENT`) without requesting storage permissions or writing temporary copies to disk.
* **Local API Key Storage:** If you choose to enter your own VirusTotal API key, it is stored locally on your device inside the app's private Android `SharedPreferences` and is never sent anywhere except directly to VirusTotal's official API endpoint when you run a VirusTotal lookup.

## 2. Network Requests
All 4 pass offline scans (`OFFLINE SCAN`) and standalone APK forensic checks (`SCAN APK`) run completely locally on your device. The app only makes network connections in two specific cases:

1. **GitHub Releases Update Check:** On app launch (and whenever you manually tap **Check for Updates**), the app performs a lightweight, anonymous, read only HTTPS `GET` request to the public GitHub Releases API (`https://api.github.com/repos/0xMask3d/Android-adb-Trojan-Scanner/releases/latest`) to check if a newer version is available and display the top **Update available** banner. No personal data, app lists, or device identifiers are included in this request. If the device is offline, the check fails silently without interrupting offline scanning.
2. **Optional VirusTotal API v3 Hash Lookup:** Only if you explicitly paste your own free VirusTotal API key and tap **VIRUSTOTAL SCAN** (or scan a standalone `.apk` file after saving a key), the app sends only the cryptographic **SHA256 hash** of eligible APK files to `https://www.virustotal.com/api/v3/files/{sha256}`. Actual APK files, app data, and personal files are never uploaded. Your use of VirusTotal is subject to [VirusTotal's Privacy Policy](https://cloud.google.com/terms/secops/privacy-notice).

## 3. Permissions Used
Android Trojan Scanner requests **zero dangerous runtime permissions** (no permission popups):
* `QUERY_ALL_PACKAGES`: Required solely on device to audit installed apps, signing certificates, declared Accessibility Services, Device Administrators, and APK internals for banking trojans and droppers.
* `INTERNET` and `ACCESS_NETWORK_STATE`: Used only for the optional VirusTotal SHA256 lookup, active VPN status check, and GitHub Releases version check described above.

## 4. External Links
Tapping **VIEW ON VT**, **Get Free Key**, or **Update** opens the corresponding official VirusTotal or GitHub URL in your device's web browser.

## 5. Developer Contact, Grievance Officer & Open Source Transparency
For privacy questions, compliance inquiries, or grievance redressal regarding Android Trojan Scanner, you can contact the developer directly:
* **Developer Email:** Rt070945@gmail.com
* **Grievance Officer Email:** Rt070945@gmail.com
* **GitHub Issues:** https://github.com/0xMask3d/Android-adb-Trojan-Scanner/issues

Because Android Trojan Scanner is open source under the MIT License, you can inspect the complete source code at any time on [GitHub](https://github.com/0xMask3d/Android-adb-Trojan-Scanner).
