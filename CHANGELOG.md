# Changelog

All notable changes to **Android Trojan Scanner** (`com.mask3d.trojanscanner`) are documented in this file.

## v1.4.4 (versionCode 11)
* Added `RawApkZipReader`, a zero write raw tolerant ZIP forensic parser used in both `SCAN APK` and `OFFLINE SCAN` so poisoned ZIP entries never trigger Android 14+ `ZipPathValidator` aborts.
* Added Tier 1 generic BadPack evasion detection: poisoned ZIP paths (leading `/`, `..`, control chars), root level decoy `AndroidManifest.xml` / `classes.dex` / `resources.arsc` collisions, fake ZIP encryption flags, unsupported compression methods, tampered `STORED` sizes, and Local vs Central Directory header mismatches.
* Added v1 (`META-INF` RSA, DSA, EC) and v2/v3 (`APK Signing Block`) certificate inspection to `SCAN APK` to flag public AOSP TestKey droppers prior to installation.
* Fixed Back button and swipe back navigation: pressing Back on scan results returns to Home instead of closing the app, and pressing Back during an active scan shows a Cancel Scan confirmation dialog.
* Added live uninstall auto refresh: returning from App Info after uninstalling a flagged or sideloaded app immediately removes it from all result tabs, recalculates all 4 stat counters, and switches the verdict banner to `PHONE LOOKS SAFE` once zero threats remain.
* Added an automatic top `Update available` banner on app launch showing the latest GitHub release tag, APK file size, a release notes info popup (`i`), a direct `Update` download button, and a dismiss button (`X`), failing silently when offline.
* Verified across 110 scenarios (80 legitimate apps with 0 false positives, 30 real trojans detected cleanly through generic forensics with zero hardcoded hash blocklists).

## v1.4.3 (versionCode 10)
* Fixed `SCAN APK` self detection bug by XOR encoding DEX trojan markers at compile time (decoded only in memory at runtime) and recognizing `com.mask3d.trojanscanner`.
* Rebuilt the detection engine into a 2 tier zero false positive model (Tier 1 Hard Forensic Proof + Tier 2 Multi Signal Kill Chains) verified across 101 test scenarios.
* Eliminated false positives on AdGuard, RethinkDNS, NetGuard, Orbot, v2rayNG, Obtainium, Droid-ify, Neo Store, Cromite, Signal, KDE Connect, Bitwarden, and sideloaded games.
* Tightened embedded Stage 2 APK detection to strictly require both `AndroidManifest.xml` and `classes.dex` inside nested asset archives so normal `.jar` plugins never trigger false alerts.
* Added Tier 1 detection for hardcoded Telegram Bot API C2 channels paired with SMS or Accessibility hooks.
* Changed 1 to 2 engine VirusTotal vendor noise to informational only (requires 3+ engine consensus to flag as malware).
* Switched scam lure matching to word boundary token checks and exact official package IDs.

## v1.4.2 (versionCode 9)
* Fixed clipped button text on the Safe Mode Removal Guide button on the scan results screen.
* Updated Safe Mode and Skip VT Wait buttons to use `wrap_content` height with minimum height and vertical padding so multi line labels remain fully visible on every screen size and font scale.
* Synced GitHub README, Privacy Policy, Changelog, Fastlane store metadata, and GitHub Actions release notes.

## v1.4.1 (versionCode 8)
* Replaced the launcher icon across all densities (`mdpi` through `xxxhdpi`), round icons, Android 8+ adaptive icon layers, in app header icon, and Fastlane store icon with the new shield graphic.
* Reworked the home screen layout: full width amber `VIRUSTOTAL SCAN` (top), full width green `OFFLINE SCAN` (middle), centered cyan `SCAN APK` (bottom), and bright green status dots on all 6 Audit Capabilities cards.
* Upgraded the live Device Security Posture strip to refresh automatically on resume and real time display changes (`DisplayManager.DisplayListener`), checking Android security patch level, USB Debugging, Wireless Debugging, and valid active Cast/HDMI or Virtual Displays, plus a tap to inspect dialog with a shortcut to Developer Options.

## v1.4.0 (versionCode 7)
* Added `SCAN APK` mode using Android's system document picker (`ACTION_OPEN_DOCUMENT`) with zero storage permissions to audit downloaded `.apk` files purely in memory.
* Fixed nested scroll locking so the live CMD forensic console scrolls smoothly during active scans and after tapping `SHOW CMD LOG` on the results screen.
* Added automatic VirusTotal API v3 batch of 4 scanning with a live 60 second cooldown timer, screen wake lock, `SKIP VT WAIT & SHOW RESULTS` button, and smart skipping of clean locally patched Morphe/ReVanced installs.
* Added real hidden launcherless app detection, active Device Administrator auditing (`DEVICE ADMIN` shortcut button), Notification Listener OTP stealer checks, Active Screen Mirroring / Virtual Display checks, Call Forwarding / USSD hijack checks, NFC card relay checks, Fake VPN Play Protect blocker checks, dynamic `DexClassLoader` + boot persistence checks, and expanded Indian scam lure rules.
* Added compact clickable VirusTotal summary card, `VIEW ON VT`, `COPY SHA256`, `SHARE` report, offline `Safe Mode Trojan Removal Guide`, and on demand `Check for Updates` (F-Droid compliant with zero background network calls on startup).

## v1.3.2 (versionCode 6)
* Included the complete forensic console log, audited app lists, and VirusTotal lookup breakdown when tapping `COPY REPORT`.
* Added explicit VirusTotal API v3 connection status, queried SHA256 hashes, HTTP response codes, engine counts, and flagging vendor names.
* Added per app Pass 3 console logging showing inspected DEX counts and asset counts.
* Cleaned up UI strings across the dashboard.

## v1.3.1 (versionCode 5)
* Configured permanent release signing keystore support via GitHub Actions secrets for stable in place app updates.
* Disabled `dependenciesInfo` in `build.gradle.kts` for F-Droid reproducible builds.
* Added MIT `LICENSE`, `PRIVACY_POLICY.md`, and F-Droid Fastlane metadata under `fastlane/metadata/android/en-US/`.

## v1.3.0 (versionCode 4)
* Introduced interactive 4 box results dashboard (`Apps`, `Sideload`, `Access.`, `Threats`) with direct `App Info` uninstall shortcuts.
* Added universal OEM system certificate harvesting to eliminate false positives on preloaded system and vendor apps.
