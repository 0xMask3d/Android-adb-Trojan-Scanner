# Privacy Policy for Android Trojan Scanner

**Last Updated:** December 2026  
**Package ID:** `com.mask3d.trojanscanner`

Android Trojan Scanner is a free, open source security utility designed to run offline on your device without tracking you or collecting personal information.

## 1. Zero Personal Data Collection
* Android Trojan Scanner does **not** collect, store, sell, or transmit your name, email address, phone number, contacts, SMS messages, device identifiers, location, or installed app lists to the developer or any third party server.
* The app contains **zero advertisements**, **zero analytics SDKs**, and **zero crash reporting trackers**.

## 2. Zero Runtime Permissions & Zero Storage Writes
* Android Trojan Scanner requests **no runtime permissions** (no storage, contacts, SMS, camera, microphone, or location popups).
* Installed app inspections (`OFFLINE SCAN`) run completely locally on your device using standard read only Android package queries and live system service status checks.
* Standalone `.apk` file audits (`SCAN APK`) use Android's system document picker (`ACTION_OPEN_DOCUMENT`) so the app only reads the single file you explicitly select, directly in memory, without requesting broad storage access or saving copies to disk.
* Live Device Security Posture readings (Android security patch date, USB/Wireless Debugging flags, and active virtual or cast displays) are checked locally on device and never sent anywhere.
* Scan reports and console logs exist only in temporary memory until you choose to copy them to your clipboard (`COPY REPORT`) or share them via Android's share sheet (`SHARE`).

## 3. Optional User Initiated Network Requests
The app makes **zero background network connections on startup**. Network access is used **only** when you explicitly trigger one of these two optional actions:

1. **VirusTotal API v3 Lookup (`VIRUSTOTAL SCAN` or `SCAN APK` with a saved key):**
   * Only triggered if you paste your own VirusTotal API key (saved locally inside your phone's private app preferences and removable anytime by clearing app data).
   * Sends **only** the SHA256 cryptographic hash of eligible APK files to `https://www.virustotal.com/api/v3/files/<sha256>`.
   * Never uploads your APK files, personal data, or full app list.
   * Usage of VirusTotal is subject to VirusTotal's own Privacy Policy.

2. **On Demand Update Check (`Check for Updates`):**
   * Only triggered when you manually tap **Check for Updates** on the home screen.
   * Sends a simple read only HTTPS GET request to GitHub's public Releases API (`https://api.github.com/repos/0xMask3d/Android-adb-Trojan-Scanner/releases/latest`) to compare the latest release tag against your installed version.
   * If you tap the **Update Available** banner or **VIEW ON VT**, your device's web browser opens the external GitHub or VirusTotal page directly.

## 4. Open Source Transparency
All source code is publicly auditable at:
https://github.com/0xMask3d/Android-adb-Trojan-Scanner

## 5. Contact
If you have questions about this Privacy Policy, open an issue on the GitHub repository:
https://github.com/0xMask3d/Android-adb-Trojan-Scanner/issues
