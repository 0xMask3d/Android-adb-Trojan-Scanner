# Android Trojan Scanner

A standalone, open source Android forensic scanner built to detect banking trojans, fake scam APKs, BadPack armored droppers, hidden launcherless apps, active Accessibility spyware hooks, Device Admin uninstall blockers, and two stage droppers without root, Shizuku, a PC, or runtime permission popups.

[![Version](https://img.shields.io/badge/Version-v1.4.4-00E5FF.svg)](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest)
[![Android 7.0+](https://img.shields.io/badge/Android-7.0%2B-00E676.svg)](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-FFB300.svg)](LICENSE)

## Download

Get the latest permanently signed standalone APK from **[GitHub Releases](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest)**.

* **Current Version:** `v1.4.4` (`versionCode 11`)
* **Package ID:** `com.mask3d.trojanscanner`
* **Minimum Android Version:** Android 7.0 (API 24)
* **Runtime Permissions Requested:** None (0 permission popups)
* **Telemetry, Ads, or Trackers:** None
* **Distribution:** Direct GitHub Releases APK, PhonePe Appstore (Indus), and F-Droid packaging request (`fdroid/rfp#4970`)

## Scan Modes on the Home Screen

1. **`VIRUSTOTAL SCAN` (Amber):** Runs the full 4 pass offline forensic audit and then verifies eligible sideloaded APK SHA256 hashes against VirusTotal API v3 using your own free VirusTotal API key. No APK files are ever uploaded.
2. **`OFFLINE SCAN` (Green):** Runs the complete 4 pass on device forensic engine 100% offline with zero scan network traffic.
3. **`SCAN APK` (Cyan):** Opens Android's built in file picker (`ACTION_OPEN_DOCUMENT`) with zero storage permissions so you can inspect any downloaded `.apk` file directly in memory before installing it.

Below and above the scan buttons, the home screen displays:
* **Automatic Top Update Banner:** Checks GitHub Releases silently on launch (fails quietly when offline) and pins a compact top bar whenever a newer version is published, showing the version tag, APK file size, a release notes info button (`i`), a direct **`Update`** download button, and a dismiss button (`X`).
* **Audit Capabilities Grid:** Quick overview of active offline detection engines.
* **Live Device Security Posture Strip:** Auto refreshes on launch, resume, and display changes to show your Android Security Patch level, USB and Wireless Debugging (ADB) status, and active Cast/HDMI or Virtual Displays. Tap the strip anytime for a live breakdown and a shortcut to Developer Options.
* **Safe Mode Trojan Removal Guide:** Offline step by step instructions for removing banking trojans that actively block Uninstall or close Settings.
* **Check for Updates:** Manual button to re-check GitHub Releases or restore a dismissed update banner anytime.

## How It Works

### Standalone `SCAN APK` Audit (Zero Storage Permissions)
When you receive a suspicious `.apk` file via WhatsApp, Telegram, or a browser:
* The file is streamed purely in memory via a raw tolerant ZIP reader (`RawApkZipReader`) without writing anything to storage or requesting storage access.
* Computes the file's SHA256 hash and audits raw ZIP Local File Headers and Central Directory structures so Android 14+ `ZipPathValidator` errors never blind the scanner.
* Detects **BadPack** anti analysis evasion (poisoned ZIP paths like `/AndroidManifest.xml///.png`, root decoy manifest collisions, fake password encryption flags, unsupported compression methods, tampered `STORED` sizes, and Local vs Central Directory header mismatches) while still extracting the real entries underneath.
* Inspects `AndroidManifest.xml` for corrupted AXML headers used by droppers to break static analyzers.
* Inspects APK signing certificates across **v1** (`META-INF` RSA/DSA/EC) and **v2/v3** (`APK Signing Block`) to catch public AOSP TestKey droppers prior to installation.
* Scans `classes*.dex` for confirmed banking trojan markers (`SvcGuard`), hardcoded Telegram Bot API C2 channels, and dynamic runtime DEX loaders (`DexClassLoader` / `InMemoryDexClassLoader`).
* Unpacks and analyzes `assets/` for hidden Stage 2 APKs (strictly requiring both `AndroidManifest.xml` and `classes.dex`), disguised images with mismatched magic bytes, and high entropy encrypted payloads.
* Audits requested permission combinations (SMS + Internet, Call/USSD hijack, Accessibility, Device Admin, Notification Listener, NFC relay, Fake VPN, and Stage 1 dropper permissions) and checks the filename against known scam lures using zero hardcoded hash blocklists.
* If you have previously saved a VirusTotal API key in the app, automatically checks the APK's SHA256 hash on VirusTotal API v3 as well.

### 4 Pass On Device Forensic Engine (`OFFLINE SCAN` / `VIRUSTOTAL SCAN`)
* **Pass 1 (Device Posture & Universal OEM Verification):**
  * Checks Android Security Patch age (flags patches older than 6 months), USB Debugging, Wireless Debugging, and active non default virtual or cast displays (screen mirroring audit).
  * Harvests genuine platform and system signing keys directly from your ROM across OnePlus, OPPO, Realme, Xiaomi, Redmi, POCO, Samsung, Vivo, iQOO, Google Pixel, Nothing, Motorola, Huawei, Honor, Transsion, Asus, Sony, Nokia, and Lava so genuine preloaded OEM apps are skipped instead of causing false alarms.
* **Pass 2 (Active Privilege Hooks):**
  * Audits currently enabled Accessibility Services and active Device Administrators that banking trojans abuse to read OTPs, tap buttons, or lock out uninstallation.
* **Pass 3 (2 Tier Deep APK & BadPack Forensics):**
  * Uses a 2 tier zero false positive detection model (**Tier 1 Hard Forensic Proof** + **Tier 2 Multi Signal Kill Chains**) verified across 110 scenarios (80 legitimate apps with 0 false positives, 30 real trojans detected cleanly with zero hardcoded hash blocklists).
  * Unpacks installed sideloaded APKs with `RawApkZipReader` and inspects:
    * BadPack ZIP header and path tampering (poisoned entry paths, decoy manifests, fake encryption bits, unsupported compression methods, header mismatches)
    * Corrupted `AndroidManifest.xml` AXML structure
    * Embedded Stage 2 APKs (requiring both `AndroidManifest.xml` and `classes.dex`) and high entropy encrypted payloads inside `assets/`
    * `SvcGuard` background trojan markers, hardcoded Telegram Bot API C2 channels, and dynamic runtime DEX loading (`DexClassLoader` / `InMemoryDexClassLoader`) with `RECEIVE_BOOT_COMPLETED` persistence
    * Hidden launcherless apps (apps hiding their home screen icon) combined with sensitive hooks
    * Notification Listener OTP stealers (`BIND_NOTIFICATION_LISTENER_SERVICE` + `INTERNET`)
    * Call forwarding and USSD hijack combos (`CALL_PHONE` / `PROCESS_OUTGOING_CALLS` + SMS + `INTERNET`)
    * NFC ghost tapping / card relay fraud (`NFC` / `BIND_NFC_SERVICE` + `INTERNET` + Accessibility or SMS)
    * Fake VPN Play Protect blockers (`BIND_VPN_SERVICE` + Admin, Accessibility, or SMS hooks)
    * Generic public AOSP TestKey and Android Debug signing certificates
    * Expanded Indian and global scam lures: fake `mParivahan`, `eChallan`, `MyJio`, `Google IPTV`, Wedding Invitations / Shaadi Cards, Electricity Bills (`KSEB`, `BESCOM`, `MSEDCL`, Gas KYC), Courier Tracking (`India Post`, `DTDC`, `BlueDart`), `EPFO`, `PAN`, `PMAY`, `PM Kisan`, Credit Card Protection Plans (`CPP`), Bank KYC (`YONO SBI`, `HDFC`, `ICICI`, `Axis`, `Canara`, `PNB`), and fake System / Security / Chrome Updates
* **Pass 4 (VPN Audit & Smart VirusTotal Batching):**
  * Reports active VPN tunnels so you can confirm you enabled them yourself.
  * When running `VIRUSTOTAL SCAN`, verifies eligible sideloaded APK SHA256 hashes against VirusTotal API v3:
    * Checks up to 4 hashes immediately with zero delay.
    * When more than 4 eligible APKs need verification, automatically runs batches of 4 with a live 60 second cooldown timer (matching VirusTotal's free public API cap of 4 requests/minute), keeps the screen awake, and displays a **`SKIP VT WAIT & SHOW RESULTS`** button anytime.
    * Requires 3+ engine consensus on VirusTotal to flag malware (1 to 2 engine vendor noise is shown as informational only) and skips clean locally patched Morphe and ReVanced installs unless offline forensics find actual trojan proof.

## Results Dashboard & Removal Tools

* **Interactive 4 Box Dashboard:** Tap **Apps** to jump to Android App Settings, or switch between **Sideload**, **Access.**, and **Threats** to inspect every audited app.
* **Live Uninstall Auto Refresh:** Tap **APP INFO** on any flagged app and uninstall it; the moment you return to Android Trojan Scanner, the uninstalled app disappears automatically from all lists, all four stat counters recalculate, and the top verdict card flips to green **`PHONE LOOKS SAFE`** once zero threats remain.
* **Smart Back Navigation:** Pressing Back on scan results returns cleanly to the Home screen instead of closing the app, and pressing Back during an active scan shows a **Cancel Scan?** confirmation dialog so scans are never aborted accidentally.
* **Per App Action Shortcuts:** Every app card includes direct **APP INFO** (uninstall), **VIEW ON VT** (opens the full VirusTotal report in your browser), **COPY SHA256**, plus **ACCESSIBILITY** and **DEVICE ADMIN** shortcuts whenever relevant.
* **Scrollable Live CMD Console:** Scroll freely up and down through the full forensic log both during active scans and after tapping **SHOW CMD LOG** on the results screen.
* **Full Report Copy & Share:** Tap **COPY REPORT** or **SHARE** to export the complete verdict, device posture, VirusTotal HTTP status and engine breakdown, detected threats, inspected sideloaded apps, all audited user apps, and the entire console log without writing any files to storage.

## Recent Changes

See [CHANGELOG.md](CHANGELOG.md) for the complete version history.

* **`v1.4.4` (`versionCode 11`):** Added `RawApkZipReader` for BadPack anti analysis evasion detection in both `SCAN APK` and `OFFLINE SCAN` (bypassing Android 14+ `ZipPathValidator` crashes), added v1/v2/v3 APK signing certificate inspection (AOSP TestKey) to `SCAN APK`, added Back navigation returning to Home from results and a Cancel Scan confirmation dialog during active scans, added live auto removal of uninstalled apps from scan results, and added an automatic top **Update available** banner on launch with version, APK size, release notes popup, and direct download.
* **`v1.4.3` (`versionCode 10`):** Rebuilt detection engine into a 2 tier zero false positive model (Hard Forensic Proof + Multi Signal Kill Chains) verified across 101 scenarios, fixed SCAN APK self detection via runtime decoded DEX markers, eliminated false positives on AdGuard and legitimate FOSS/VPN/updater apps, and added Telegram Bot C2 OTP stealer detection.
* **`v1.4.2` (`versionCode 9`):** Fixed clipped text on the Safe Mode Removal Guide button on the scan results screen and improved multi line button height and padding across all screen sizes and font scales.
* **`v1.4.1` (`versionCode 8`):** New shield launcher and header icon across all densities and adaptive icon launchers, reworked home screen layout (`VIRUSTOTAL SCAN`, `OFFLINE SCAN`, centered `SCAN APK`, green capability dots), and upgraded live Device Security Posture strip with auto refresh, Wireless Debugging detection, active display filtering, and tap to inspect dialog.
* **`v1.4.0` (`versionCode 7`):** Added zero permission `SCAN APK` memory scanner, fixed scrollable live CMD console, added VirusTotal batch of 4 scanning with 60s cooldown and Morphe/ReVanced filtering, added launcherless hidden app detection, active Device Admin, Notification Listener OTP, Screen Mirroring, Call/USSD, NFC relay, Fake VPN, dynamic DEX loading, expanded Indian scam lures, Share Report, View on VT, Copy SHA256, Safe Mode guide, and GitHub update check.
* **`v1.3.2` (`versionCode 6`):** Full copyable forensic scan log, guaranteed VirusTotal API v3 connection reporting with HTTP codes and engine counts, and cleaner UI copy.

## Privacy Policy

Android Trojan Scanner requests zero runtime permissions, contains no ads, trackers, or analytics, and writes nothing to device storage. All `OFFLINE SCAN` and `SCAN APK` forensic checks run locally on your device. Network requests are strictly limited to:
* A lightweight, anonymous read only GET request to the public GitHub Releases API on app launch (or when tapping **Check for Updates**) to check whether a newer release is available (fails silently when offline; sends no device or personal data).
* Optional SHA256 hash lookups against VirusTotal API v3 only when you supply your own free API key and start a **VirusTotal Scan** (or scan an APK after saving a key). No APK files are ever uploaded.

Read the full [Privacy Policy](PRIVACY_POLICY.md).

## Building From Source

```bash
cd android-app
gradle assembleRelease
```

Reproducible build metadata (`dependenciesInfo`) is disabled in `android-app/app/build.gradle.kts` (`includeInApk = false`, `includeInBundle = false`).

## License

Released under the [MIT License](LICENSE).
