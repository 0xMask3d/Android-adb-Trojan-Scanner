# Android ADB Trojan & Spyware Scanner

A single-file, zero-setup Windows ADB forensic audit tool that inspects Android phones over **USB or Wireless ADB** for banking trojans, fake challan/e-challan droppers, OTP hijackers, Play Protect VPN blackholes, and stalkerware.

> **Important: This is NOT an antivirus.**
> This tool is a **forensic triage and behavioral audit script**, not a real-time antivirus or signature scanner. It does not stay installed on your phone, does not block threats in real time, and cannot guarantee 100% immunity against every possible threat. Use it as a fast second opinion to inspect sideloaded apps and verify that no hidden malware hooks are active on your device.

---

## Download

Choose whichever version fits your workflow (both are 100% readable plain text):

- **Recommended (v5.1 Pure PowerShell - Sandbox Verified Clean):** **[Download Android_Trojan_Scanner.ps1 (Latest)](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest/download/Android_Trojan_Scanner.ps1)**
  - Uses only built-in signed Windows `.NET` classes (no inline C# compilation, no execution-policy bypass inside the file) and auto-masks device serial numbers in logs/screenshots.
- **Legacy 1-Click Wrapper (v5 Batch + PowerShell):** **[View / Download Android_Trojan_Scanner.bat](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/blob/main/Android_Trojan_Scanner.bat)**
  - Double-click `.bat` launcher kept for convenience. *(Note: automated sandboxes may flag `.bat` files that invoke PowerShell or compile inline C# as generic heuristics.)*
- **All Releases:** **[Releases Page](https://github.com/0xMask3d/Android-adb-Trojan-Scanner/releases/latest)**

### Security Verification (`Android_Trojan_Scanner.ps1` v5.1.0)
- **SHA-256:** `7fc3f99e9b5854b2d66552e85e82c455d0c8ac6bf350556d07906882d12503a2`
- **VirusTotal (0 detections):** [View Scan Report](https://www.virustotal.com/gui/file/7fc3f99e9b5854b2d66552e85e82c455d0c8ac6bf350556d07906882d12503a2/detection)
- **Hybrid Analysis / CrowdStrike Sandbox (Clean, 0/100):** [View Sandbox Report](https://www.hybrid-analysis.com/sample/7fc3f99e9b5854b2d66552e85e82c455d0c8ac6bf350556d07906882d12503a2)

---

## How It Works

Unlike on-device security apps that run inside the same restricted sandbox as malware, this tool uses **ADB (Android Debug Bridge)** to query Android's OS services directly from your PC, then runs local static analysis on sideloaded APKs.

It runs **4 local verification passes** (100% offline-capable), followed by an optional online check:

1. **Pass 1 - Live OS Privileges, Hooks & System Apps**
   Skips official Google Play Store (`com.android.vending`) and OEM store apps to avoid banking/UPI false alarms. Audits all sideloaded apps, sideload-updated system apps, and non-core system hooks for:
   - Active or bound **Accessibility Services** (used by banking trojans to read screens, log UPI/lockscreen PINs, and auto-tap)
   - **Device Admin / Device Owner** locks (used to block uninstallation)
   - **Notification Listeners** (used to steal OTPs/2FA codes)
   - High-risk AppOps: **SMS access** (`READ_SMS`/`RECEIVE_SMS`/`SEND_SMS`), **Call/USSD hijacking** (`CALL_PHONE`), **Draw Over Other Apps** (`SYSTEM_ALERT_WINDOW`), **Install Unknown Apps**, and **Screen Capture** (`PROJECT_MEDIA`)
   - Hidden/iconless sideloaded apps and active background services

2. **Pass 2 - Device Integrity & Play Protect VPN Blackhole Check**
   - Checks **Android Verified Boot** (`ro.boot.verifiedbootstate`), bootloader lock state, and `su`/Magisk presence to confirm whether `/system` is read-only or modifiable.
   - Inspects `ip addr`, `ip route`, and `dumpsys connectivity` for local dummy VPN blackholes (such as `10.99.0.1` / `SvcGuard`) that silently cut off Google Play Services (`com.google.android.gms`) and Play Store (`com.android.vending`) from Google Play Protect.
   - Flags rogue global HTTP proxies or disabled Play Protect settings.

3. **Pass 3 - Deep Static APK Forensics (Locally on Your PC)**
   Temporarily pulls each sideloaded or flagged APK to your PC's temp folder, inspects the binary, and deletes the temp copy immediately:
   - **SHA-256 Hashing:** Matches against known confirmed dropper IOCs and generates clickable VirusTotal links.
   - **Real v1 / v2 / v3 / v3.1 Signing Certificate Parsing:** Extracts X.509 certificate details directly from the APK Signing Block to detect public **AOSP Test Keys** (`android@android.com`) or `Android Debug` certificates.
   - **Binary `AndroidManifest.xml` (AXML) Validation:** Walks compiled AXML headers, chunks, and StringPools to catch ARSCLib anti-analysis corruption tricks that crash standard automated scanners.
   - **Encrypted Dropper Payload Detection:** Computes Shannon entropy on opaque files inside `assets/` and `res/raw/` (ignoring benign Android ART `baseline.prof` profiles, ML `.model` files, and payment SDKs) to spot hidden second-stage encrypted payloads.
   - **DEX Bytecode Scan & Dormant Trojan Profiles:** Scans `classes*.dex` for hardcoded blackhole patterns (`10.99.0.1` / `SvcGuard`) and checks *requested* permissions to flag banking-trojan bundles even before permissions are granted.

4. **Pass 4 - Persistence Re-Verification**
   Pauses briefly and re-queries live Accessibility Services, VPN routes, and running services to catch evasive malware that toggles hooks mid-scan.

5. **Optional Online Enrichment (Automatically Skipped When Offline)**
   - **Zero-Key Stalkerware Feed:** Downloads [AssoEchap/stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) at startup to match known spyware by both package name and SHA-1 signing certificate.
   - **Optional VirusTotal Auto-Check:** If Yellow or Red apps are found while online, you can paste a free VirusTotal API key (or press **Enter** to skip). Only the 64-character SHA-256 hash is sent, never your APK files. Verified clean apps (`0` detections across 20+ engines) are automatically removed from the Yellow list, while confirmed malware (`2+` detections) is promoted to **RED**.

---

## Requirements

- Windows 10 or Windows 11 (uses built-in PowerShell 5.1+ and `.NET` Framework, zero external dependencies)
- [Android SDK Platform-Tools (`adb`)](https://developer.android.com/tools/releases/platform-tools) in your system `PATH` or placed in the same folder as the script
- USB Debugging or Wireless Debugging enabled on your Android phone
- *(Optional)* A free [VirusTotal API key](https://www.virustotal.com/) to auto-verify Yellow apps

---

## How to Run

1. Enable **USB Debugging** or **Wireless Debugging** under **Settings -> Developer options** on your phone.
2. Connect your phone via USB, or connect wirelessly (`adb pair IP:PORT` then `adb connect IP:PORT`). The script can also walk you through wireless pairing if no device is connected yet.
3. Run the scanner:
   - **Pure PowerShell (`Android_Trojan_Scanner.ps1` - Recommended):**
     Press the **Windows key**, type **`cmd`**, open **Command Prompt**, and paste this command (no `cd` needed if the file is in your `Downloads` folder):
```cmd
powershell -ExecutionPolicy Bypass -File "%USERPROFILE%\Downloads\Android_Trojan_Scanner.ps1"
```
     *(If you saved the file in another folder, type `powershell -ExecutionPolicy Bypass -File ` with a trailing space, drag and drop `Android_Trojan_Scanner.ps1` into the Command Prompt window, and press **Enter**.)*
   - **Legacy Batch (`Android_Trojan_Scanner.bat`):** Double-click `Android_Trojan_Scanner.bat` (runs under standard user privileges, no Admin required).
4. Review your color-coded verdict:
   - **GREEN (`NO TROJAN FOUND - YOU ARE ALL SAFE`):** Zero trojan indicators detected across all 4 passes.
   - **RED (`!!! TROJAN FOUND !!!`):** Displays the App Name, Package Name, Service Name, SHA-256, and exact trigger reasons.
   - **YELLOW (Hidden behind a `[Y/N]` prompt):** Sideloaded apps that are *not* trojans, listed with elevated permissions for manual sanity-checking.
5. At the final prompt, choose Option **`1`**, **`2`**, or **`3`** to automatically turn **OFF** Wireless Debugging, USB Debugging, or Developer Options on your phone.

*(v5.1 `.ps1` automatically masks hardware serial numbers and wireless ADB IPs in terminal output and `trojan_scan_report.txt` for safer screenshot sharing.)*
4. Review your color-coded verdict:
   - **GREEN (`NO TROJAN FOUND - YOU ARE ALL SAFE`):** Zero trojan indicators detected across all 4 passes.
   - **RED (`!!! TROJAN FOUND !!!`):** Displays the App Name, Package Name, Service Name, SHA-256, and exact trigger reasons.
   - **YELLOW (Hidden behind a `[Y/N]` prompt):** Sideloaded apps that are *not* trojans, listed with elevated permissions for manual sanity-checking.
5. At the final prompt, choose Option **`1`**, **`2`**, or **`3`** to automatically turn **OFF** Wireless Debugging, USB Debugging, or Developer Options on your phone.

*(v5.1 `.ps1` automatically masks hardware serial numbers and wireless ADB IPs in terminal output and `trojan_scan_report.txt` for safer screenshot sharing.)*
## Limitations & Disclaimer

- **Not a replacement for an antivirus:** A `GREEN` result means no known trojan/stalkerware IOCs or high-risk behavioral/static red flags were found across the 4 passes.
- **Zero-permission phishing apps:** A brand-new WebView app that asks for zero dangerous permissions and only loads a fake login/card page cannot be reliably separated from a normal browser wrapper offline.
- **Play Store apps are skipped:** Official Play Store installs (`com.android.vending`) are excluded from static scanning to prevent false alarms on banking and UPI apps.
- **Rooted devices:** If a rooted phone has a kernel/Magisk rootkit hiding apps from Android's own `pm`/`dumpsys` commands, no non-root ADB scan can fully trust OS output. Always verify the **Verified Boot** line at the top of the report.

Provided as-is under the MIT License for educational and personal device auditing purposes.
