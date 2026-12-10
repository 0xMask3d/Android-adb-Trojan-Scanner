# Android Trojan Scanner

A lightweight, open source forensic scanner for Android built to detect banking trojans, fake scam APKs, hidden launcherless apps, active Accessibility spyware hooks, Device Admin locks, and two stage droppers without root, Shizuku, a PC, or runtime permission popups.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Android 7.0+](https://img.shields.io/badge/Android-7.0%2B-blue.svg)](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest)

## Download

Get the latest permanently signed standalone APK from **[GitHub Releases](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest)**.

* Package ID: `com.mask3d.trojanscanner`
* Minimum Android version: Android 7.0 (API 24)
* Runtime permissions requested: **None (0 popups)**
* Telemetry / Ads / Trackers: **None**

## What It Detects

1. **Standalone APK Inspection (`SCAN APK`)**
   * Pick any downloaded `.apk` file using Android's system document picker with zero storage permissions.
   * Streams the file directly in memory (writes nothing to storage) to check for malformed `AndroidManifest.xml` headers, embedded Stage 2 APKs, disguised encrypted payloads, `SvcGuard` banking trojan code, dynamic DEX loaders, dangerous permission combos, scam filename lures, and optional VirusTotal SHA256 verification.

2. **4 Pass On Device Forensic Engine (`OFFLINE SCAN`)**
   * **Pass 1 (Device Posture & OEM Keys):** Checks Android security patch age, USB Debugging (ADB) status, active non default virtual displays / screen mirroring sessions, and harvests genuine OEM system certificates across OnePlus, Xiaomi, Redmi, POCO, Samsung, Vivo, Oppo, Realme, Nothing, Motorola, and Pixel to avoid false alarms on built in apps.
   * **Pass 2 (Active Hooks):** Audits active Accessibility Services and active Device Administrators that trojans use to read OTPs or block uninstallation.
   * **Pass 3 (Deep APK Forensics):** Unpacks and inspects sideloaded APKs for:
     * Malformed `AndroidManifest.xml` (AXML anti analysis evasion)
     * Embedded Stage 2 APKs and high entropy encrypted payloads inside `assets/`
     * `SvcGuard` trojan markers and dynamic runtime DEX loading (`DexClassLoader` / `InMemoryDexClassLoader`)
     * Hidden launcherless apps (no home screen icon) paired with sensitive hooks
     * Notification Listener OTP stealers (`BIND_NOTIFICATION_LISTENER_SERVICE`)
     * Call forwarding & USSD hijack combos (`CALL_PHONE` + SMS + Internet)
     * NFC card relay / ghost tapping malware (`NFC` + Internet + Accessibility/SMS)
     * Fake VPN / Play Protect blockers (`BIND_VPN_SERVICE` + Admin/Accessibility/Dropper permissions)
     * Expanded Indian scam lures (fake mParivahan, eChallan, MyJio, IPTV, Wedding Invitations, Electricity Bills, Courier Tracking, EPFO, PAN, Credit Card Protection Plans, Bank KYC, and fake System Updates)
   * **Pass 4 (VPN & Optional VirusTotal API v3):** Reports active VPN tunnels and optionally verifies APK SHA256 hashes against VirusTotal.

3. **Smart VirusTotal API v3 Integration (`VIRUSTOTAL SCAN`)**
   * Runs 100% offline by default.
   * If you paste your own free VirusTotal API key, the scanner verifies only APK SHA256 hashes (never uploads your APK files).
   * Automatically runs up to 4 hashes immediately; if more than 4 unknown APKs need checking, it uses automatic batches of 4 with a live 60 second cooldown timer (respecting VirusTotal's free 4 requests/minute cap) and includes a **Skip VT Wait** button anytime.
   * Skips locally patched Morphe / ReVanced installs from wasting VirusTotal slots unless offline forensics flag suspicious code.

## Results Dashboard & Removal Tools

* **Interactive 4 Box Dashboard:** Tap **Apps** to open System App Settings, or inspect **Sideload**, **Access.**, and **Threats** with direct **App Info**, **Accessibility**, **Device Admin**, **View on VT**, and **Copy SHA256** actions on every card.
* **Scrollable Live CMD Console:** Read the complete step by step forensic console log during scans and on the results screen.
* **Full Report Copy & Share:** Tap **Copy Report** or **Share** to export the complete verdict, VirusTotal engine breakdown, audited app lists, and console log with zero files written to disk.
* **Offline Safe Mode Guide:** Step by step instructions built right into the app for removing trojans that actively block uninstallation.
* **On Demand Update Check:** Tap **Check for Updates** on the home screen to check GitHub Releases without any automatic background network calls on launch.

## Privacy Policy

Android Trojan Scanner is offline by default, requests zero runtime permissions, displays no ads, contains no analytics, and writes zero scan logs to device storage. Optional network calls occur only when you explicitly run a VirusTotal scan (sending SHA256 hashes only) or tap **Check for Updates**. Read the full [Privacy Policy](PRIVACY_POLICY.md).

## Building From Source

```bash
cd android-app
gradle assembleRelease
```

Reproducible build metadata (`dependenciesInfo`) is disabled in `android-app/app/build.gradle.kts` for F-Droid compatibility.

## License

Released under the [MIT License](LICENSE).
