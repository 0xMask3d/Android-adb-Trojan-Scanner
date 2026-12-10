# Privacy Policy for Android Trojan Scanner

**Last updated:** December 10, 2026  
**Developer:** 0xMask3d  
**Package ID:** `com.mask3d.trojanscanner`  
**Source Code:** https://github.com/0xMask3d/Android-adb-Trojan-Scanner

## 1. Overview
Android Trojan Scanner is a free, open source security auditing app designed to detect banking trojans, hidden launcherless apps, active Accessibility spyware hooks, and dropper payloads on Android devices. We respect your privacy and do not collect, store, sell, or share any personal data.

## 2. Data Processed On Your Device
To perform a local security audit, the app reads the following information strictly inside device memory while a scan is running:
* **Installed Applications (`QUERY_ALL_PACKAGES`):** Used solely to list user installed apps, verify official OEM system certificates, inspect app permissions, and analyze installed APK archives locally for trojan indicators.
* **Active Accessibility Services:** Checked locally to identify sideloaded apps that hold active screen reading or uninstall blocking hooks.
* **Network State (`ACCESS_NETWORK_STATE`):** Checked locally to detect whether a VPN tunnel is currently active.

None of this information is saved to device storage, logged to a remote server, or shared with third parties. All scan results remain in temporary memory and clear when you close the app.

## 3. Optional VirusTotal Hash Lookup
Offline scans make zero network connections. If you explicitly choose to enter your own VirusTotal API key and start a cloud check:
* Your VirusTotal API key is stored only in private local app preferences on your device (`allowBackup="false"`).
* The app computes the SHA-256 hash of up to 4 suspicious sideloaded APK files and queries VirusTotal (`https://www.virustotal.com/api/v3/files/<sha256>`) using HTTPS.
* **No APK files, full app lists, device identifiers, or personal files are ever uploaded.**

## 4. Third Party Services & Analytics
Android Trojan Scanner contains **no advertisements, no analytics trackers, no crash reporting SDKs, and no proprietary tracking libraries**.

## 5. Contact
For privacy questions, bug reports, or security feedback, open an issue on GitHub:  
https://github.com/0xMask3d/Android-adb-Trojan-Scanner/issues
