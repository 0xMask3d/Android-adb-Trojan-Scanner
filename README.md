<div align="center">

# 🛡️ Android Trojan & Dropper Scanner

**Standalone Android Forensic App & PC ADB Audit Suite**  
*Detect fake mParivahan, MyJio, Telegram Premium, and Google IPTV banking trojans, hidden launcher-less apps, Accessibility spyware hooks, and encrypted Stage-2 droppers.*

[![Latest APK Release](https://img.shields.io/github/v/release/0xMask3d/Android-adb-Trojan-Scanner?label=Download%20APK&color=00E5FF&style=for-the-badge)](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest)
[![Build APK](https://img.shields.io/github/actions/workflow/status/0xMask3d/Android-adb-Trojan-Scanner/build-apk.yml?label=GitHub%20Actions%20Build&style=for-the-badge)](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/actions)
[![Android 7.0+](https://img.shields.io/badge/Android-7.0%2B%20(No%20Root)-00C853?style=for-the-badge)](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest)

</div>

---

## 📱 1. Standalone Android APK (Recommended — No PC, No Root, No Runtime Permissions)

Check an Android phone in seconds directly on the device—**no PC, no USB cable, no Root, no Shizuku, no Developer Options, and no runtime permission popups** required.

> **[⬇️ Download Latest APK (`Android-Trojan-Scanner-v1.3.0.apk`)](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest)**  
> *Every release APK is compiled and signed transparently from [`android-app/`](./android-app) via [GitHub Actions](./.github/workflows/build-apk.yml) alongside its SHA-256 checksum.*

### Why Standard Antivirus Scanners Miss Modern Banking Trojans
Recent banking trojan campaigns circulating via WhatsApp, Telegram, and SMS (disguised as **mParivahan / e-Challan**, **MyJio**, **Telegram Premium**, **Google IPTV**, **YONO SBI**, **PM Kisan**, or **KYC updates**) typically use a **two-stage dropper architecture**:
1. **Harmless-Looking Stage-1 Dropper:** The initial APK avoids high-signal permissions like `READ_SMS` or `BIND_ACCESSIBILITY_SERVICE` upfront, requesting only `INTERNET`, `QUERY_ALL_PACKAGES`, and `REQUEST_INSTALL_PACKAGES`.
2. **Encrypted High-Entropy Payloads:** The real Stage-2 trojan is hidden inside `assets/` with Shannon entropy near **7.99 / 8.0** (often disguised with `.png` or `.jpg` extensions), appearing as random encrypted data to static AV scanners.
3. **Intentional `AndroidManifest.xml` Corruption:** Attackers deliberately malform binary AXML chunk headers so reverse-engineering tools like `apktool` and `androguard` crash during static inspection while Android's native package installer still installs the APK normally.
4. **Launcher-Less Stealth & Uninstall Blocking:** Once Stage-2 installs, it hides its home-screen icon so it only appears inside **Settings → All Apps**, acquires **Accessibility Service** and **Device Administrator** privileges, and intercepts screen events—forcing you back to the home screen whenever you try to open App Info or tap **Uninstall**.

---

### 🔍 What the Android App Checks (4 Forensic Passes)

| Pass | Forensic Check | What It Catches |
| :--- | :--- | :--- |
| **1** | **Cryptographic OEM Key & Partition Verification** | Harvests the device's genuine system-partition signing certificates (`checkSignatures("android", pkg)` plus `/system`, `/product`, `/vendor`, `/odm`, `/apex`) and verifies OEM updaters across OnePlus, Xiaomi/Redmi/POCO, Samsung, Vivo, Oppo, Realme, Nothing, Motorola, and Pixel—reducing false positives on preloaded OEM utilities and trusted FOSS/patched apps (Morphe, ReVanced, MicroG, Termux, F-Droid). |
| **2** | **Hidden App & Active Trojan Hook Audit** | Queries the full `PackageManager` registry—exposing **hidden apps with no home-screen icon**—and audits live `AccessibilityManager` bindings to catch sideloaded apps with active **Accessibility spyware hooks**, `BIND_DEVICE_ADMIN` persistence locks, and `SYSTEM_ALERT_WINDOW` screen-overlay traps. |
| **3** | **Binary APK Archive & DEX Forensics** | Reads installed `.apk` archives directly on-device to detect **malformed binary `AndroidManifest.xml` headers**, **embedded Stage-2 APKs** (`AndroidManifest.xml` / `classes.dex` inside nested ZIPs), **fake-image encrypted payloads** (magic-byte mismatch + Shannon entropy `≥ 7.90`), **public AOSP `testkey` certificates**, **`SvcGuard` DEX class markers**, and **Indian banking/govt/telecom scam lures**. |
| **4** | **VPN Tunnel & Optional VirusTotal v3 Lookup** | Detects active VPN tunnels and—only if you tap **YES** and provide your own free VirusTotal API key—verifies suspicious APK SHA-256 hashes against 70+ security engines. |

---

### 🎛️ App Highlights & Interactive 4-Box Dashboard

* **Zero-Typing Tap-Only Flow:** Tap **NO — START QUICK OFFLINE SCAN** for an instant offline audit, or tap **YES — I HAVE A VIRUSTOTAL API KEY** (with a direct **Get VirusTotal API →** link and 1-tap **PASTE KEY** button).
* **Live CMD-Style Forensic Console:** Streams real-time pass-by-pass scan logs with a full **COPY REPORT** option.
* **4 Interactive Result Boxes:**
  * **`Apps ↗`:** Opens Android's **All Installed Apps** system screen directly (useful for inspecting hidden apps without launcher icons).
  * **`Sideload`:** Lists apps installed outside official stores, each with a dedicated **UNINSTALL (APP INFO)** button.
  * **`Access.`:** Lists apps with active **Accessibility Service** permissions turned ON, each with its own **UNINSTALL (APP INFO)** button.
  * **`Threats`:** Lists detected trojans and droppers with forensic evidence, risk scores, and individual **UNINSTALL (APP INFO)** buttons.

### 🔒 Privacy & Permission Design
* **No Runtime Permission Prompts:** Declares only install-time manifest capabilities (`QUERY_ALL_PACKAGES`, `ACCESS_NETWORK_STATE`, and `INTERNET` for optional VirusTotal hash lookups). Does not ask for SMS, Storage, Camera, Contacts, or Accessibility permissions.
* **No Scan Logs Written to Storage:** Scan logs and app lists stay in memory (`android:allowBackup="false"`).
* **No Cloud File Uploads:** Offline scans make no network requests. When VirusTotal is enabled, **no `.apk` files, app lists, or personal data are uploaded**—only the SHA-256 hash of up to 4 suspicious sideloaded APKs is queried.

---

## 🚨 Important: If a Trojan Blocks You From Uninstalling It (Boot Into Safe Mode)

If a banking trojan is already active with **Accessibility Service** and **Device Administrator** permissions enabled, **tapping Uninstall or opening Device Admin settings may fail** because the malware watches your screen and forces your phone back to the home screen.

To remove a locked-in trojan cleanly:

1. **Boot Into Android Safe Mode** *(temporarily freezes downloaded/sideloaded apps and disables their Accessibility and overlay hooks)*:
   * **Most Android phones (OnePlus, Pixel, Motorola, Nothing, Xiaomi/Redmi):** Hold the **Power** button (or **Power + Volume Up**) until the power menu appears → **press and hold `Power off` or `Restart`** on screen → tap **OK** when **`Reboot to safe mode`** pops up.
   * **Samsung Galaxy:** Hold **Power + Volume Down** → press and hold **Power off** → tap **Safe mode**.
   * **Hardware button fallback (if the screen is hijacked):** Force-restart the phone; as soon as the manufacturer boot logo appears, **press and hold `Volume Down`** until Android finishes booting with **`Safe mode`** shown in the bottom-left corner.
2. **Revoke Device Administrator Access:**
   * Open **Settings → Security & privacy → More security settings → Device admin apps** (or search **`Device admin`** in Settings).
   * Find the suspicious/unrecognized app and tap **Deactivate**.
3. **Uninstall the Hidden Trojan:**
   * Open **Settings → Apps → See all apps** (or run **Trojan Scanner** and tap **`Sideload`** / **`Threats`** → **UNINSTALL (APP INFO)**).
   * Locate the hidden app (even if it had no home-screen icon) and tap **Uninstall**.
4. **Restart Normally & Secure Your Accounts:**
   * Reboot the phone normally to exit Safe Mode.
   * **If you entered banking/UPI PINs or received SMS OTPs while the trojan was installed:** Disconnect from Wi-Fi/mobile data, back up essential photos/contacts, perform a **full factory reset**, and change your banking/UPI/email passwords from a clean device.

---

## 💻 2. Optional PC Companion: Windows ADB Forensic Audit Script

Prefer not to install an APK, or want deeper system-level inspection (`dumpsys` VPN routing tables for `10.99.x.x` Play Protect blackholes, hidden `appops`, and background services)? Use the plain-text Windows PowerShell script over USB or Wireless ADB:

* **Pure PowerShell Script:** [`Android_Trojan_Scanner.ps1`](./Android_Trojan_Scanner.ps1) *(plain-text, no binary dependencies)*
* **Legacy Batch Wrapper:** [`Android_Trojan_Scanner.bat`](./Android_Trojan_Scanner.bat)

### Quick Run (Windows)
1. Install [Android SDK Platform-Tools (`adb`)](https://developer.android.com/tools/releases/platform-tools) and enable **USB Debugging** on your Android device.
2. Download [`Android_Trojan_Scanner.ps1`](./Android_Trojan_Scanner.ps1) and run in PowerShell:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Android_Trojan_Scanner.ps1
   ```

---

## 🛠️ Building the APK Yourself

You can verify or compile the Android app directly from [`android-app/`](./android-app) using JDK 17 and Gradle 8.13:

```bash
cd android-app
gradle assembleRelease
```

The signed release APK is output to `android-app/app/build/outputs/apk/release/app-release.apk`.

---

## ⚠️ Disclaimer
This tool is provided for educational and defensive security auditing purposes. Always verify flagged findings carefully before uninstalling applications.
