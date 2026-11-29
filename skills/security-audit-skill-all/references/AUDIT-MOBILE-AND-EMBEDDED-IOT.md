# AUDIT MODULE: MOBILE & EMBEDDED IOT SYSTEMS
### Defensive Security Audit Manual for Android, iOS, Cross-Platform Mobile, and Embedded IoT Devices

> **Auditor Scope Mandate:** Perform all binary, manifest, firmware, and device assessments using read-only static inspection, offline artifact extraction, and configuration audits. Never include or execute offensive bypass hooks, brute-force attacks, or destructive hardware/flash writes.

---

## 0. SEVERITY & TAXONOMY CONVENTIONS

- **Severity Tiers:** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`
- **Taxonomy Mapping:** Each finding category maps to 2–3 high-level parent weakness classes or tactics (e.g., `Broken Access Control`, `Injection`, `Cryptographic Failure`, `Insecure Design`, `Security Misconfiguration`, `Information Disclosure`, `Tampering`, `Defense Evasion`).
- **Primary Standards:** `OWASP MASVS v2 / MASTG`, `NIST SP 800-163`, `OWASP IoT Top 10`, `NIST SP 800-213 / 8259`, `ETSI EN 303 645`.

---

## 1. ANDROID SECURITY AUDIT (`OWASP MASVS / MASTG`)

### 1.1 `AndroidManifest.xml` Static Inspection

Unpack APK assets read-only (`apktool d --no-res -s target.apk -o out_dir` or `apkanalyzer manifest print target.apk`) and verify manifest attributes:

| Manifest Flag / Element | Unsafe Configuration | Security Impact | Taxonomy | Severity | Required Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`android:exported`** | `true` (explicit or implicit via `<intent-filter>`) without caller permission | Unauthorized third-party apps invoke Activity, Service, or Receiver | `Broken Access Control`, `Privilege Escalation` | **HIGH** | Set `android:exported="false"` on internal components; guard necessary IPC with `signature` permissions |
| **`android:debuggable`** | `true` in release build | Exposes runtime process inspection and app sandbox access via `adb` | `Security Misconfiguration`, `Information Disclosure` | **HIGH** | Remove `android:debuggable` or enforce `false` in release Gradle build variants |
| **`android:allowBackup`** | `true` or omitted without strict `dataExtractionRules` | Permits extraction of app databases and preferences over `adb` / cloud backup | `Information Disclosure`, `Security Misconfiguration` | **MEDIUM** | Set `android:allowBackup="false"` and configure restrictive `android:dataExtractionRules` (API 31+) |
| **`android:usesCleartextTraffic`** | `true` (or omitted on `targetSdk < 28`) | Allows unencrypted HTTP transport exposing tokens and PII | `Cryptographic Failure`, `Security Misconfiguration` | **HIGH** | Set `android:usesCleartextTraffic="false"` and enforce HTTPS via `network_security_config.xml` |
| **Custom `<permission>`** | `android:protectionLevel="normal"` or `"dangerous"` | Any installed app can acquire permission to access sensitive IPC | `Broken Access Control`, `Privilege Escalation` | **HIGH** | Use `android:protectionLevel="signature"` for intra-vendor / trusted app IPC |
| **`android:taskAffinity`** | Non-empty custom/default affinity with `singleTask` launch mode | Allows rogue apps to hijack task back-stack navigation | `Insecure Design`, `Defense Evasion` | **MEDIUM** | Set `android:taskAffinity=""` on exported/launch activities unless cross-app affinity is explicitly required |

### 1.2 Component, IPC & WebView Sink -> Safe Replacement Table

**Taxonomy:** `Injection`, `Broken Access Control`, `Insecure Design`

| Component / Surface | Unsafe API Sink | Safe Defensive Replacement | Severity |
| :--- | :--- | :--- | :--- |
| **`ContentProvider` SQL Query** | `db.rawQuery("SELECT * FROM users WHERE id=" + uri.getLastPathSegment(), null)` | Parameterized query: `db.query("users", ALLOWED_COLS, "id = ?", new String[]{id}, null, null, null)` + strict `projectionMap` allowlist | **CRITICAL** |
| **`ContentProvider.openFile()`** | `new File(baseDir, uri.getLastPathSegment())` without canonical path validation | Check `File target = new File(baseDir, name).getCanonicalFile();` and assert `target.getPath().startsWith(baseDir.getCanonicalPath() + File.separator)` | **HIGH** |
| **Deep Links / App Links** | Custom URI scheme (`myapp://callback`) handling OAuth tokens or privileged actions without verification | Use HTTPS App Links (`android:autoVerify="true"`) backed by verified `/.well-known/assetlinks.json` (`package_name` + `sha256_cert_fingerprints`) | **HIGH** |
| **`PendingIntent` Creation** | `PendingIntent.getActivity(ctx, 0, new Intent("ACTION_VIEW"), PendingIntent.FLAG_MUTABLE)` | Explicit `Intent` (`ComponentName` / `setPackage`) + `PendingIntent.FLAG_IMMUTABLE` (only use `FLAG_MUTABLE` with explicit `Intent` for inline reply/bubbles) | **HIGH** |
| **WebView JavaScript & File Access** | `settings.setJavaScriptEnabled(true)` paired with `setAllowFileAccess(true)` / `setAllowUniversalAccessFromFileURLs(true)` | Explicitly set `setAllowFileAccess(false)`, `setAllowFileAccessFromFileURLs(false)`, `setAllowUniversalAccessFromFileURLs(false)`; serve local assets via `WebViewAssetLoader` | **HIGH** |
| **WebView `@JavascriptInterface`** | Exposing sensitive native bridge methods on unvalidated pages or `minSdk < 17` | Enforce `minSdk >= 21`, restrict bridge methods to minimal domain actions, and validate `webView.getUrl()` origin (`https` + exact allowlisted host) before invocation | **CRITICAL** |
| **WebView Navigation & TLS Errors** | Missing `shouldOverrideUrlLoading` allowlist or calling `handler.proceed()` in `onReceivedSslError` | Enforce strict `https://` host allowlist in `shouldOverrideUrlLoading`; always call `handler.cancel()` inside `onReceivedSslError` | **CRITICAL** |

```sh
# Read-only decompilation & static sink inventory on Android APK sources
jadx -d src_out target.apk
grep -rnE "setAllowFileAccess\(true\)|handler\.proceed\(|FLAG_MUTABLE|rawQuery\(|JavascriptInterface" src_out/
```

### 1.3 Keystore, Biometric Crypto Binding & Network Security Config

Verify release `res/xml/network_security_config.xml` and Keystore usage:

```xml
<!-- SAFE NETWORK SECURITY CONFIG (res/xml/network_security_config.xml) -->
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors><certificates src="system" /></trust-anchors>
  </base-config>
  <domain-config>
    <domain includeSubdomains="true">api.example.com</domain>
    <pin-set expiration="2027-01-01">
      <pin digest="SHA-256">PRIMARY_SPKI_PIN_BASE64==</pin>
      <pin digest="SHA-256">BACKUP_SPKI_PIN_BASE64==</pin>
    </pin-set>
  </domain-config>
</network-security-config>
```

```kotlin
// SAFE HARDWARE-BACKED KEYSTORE + BIOMETRIC CRYPTO BINDING
val spec = KeyGenParameterSpec.Builder("vault_key", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setUserAuthenticationRequired(true)
    .setInvalidatedByBiometricEnrollment(true)
    .setIsStrongBoxBacked(true) // Fallback gracefully to TEE if StrongBox unavailable
    .build()
// Pass unlocked Cipher via BiometricPrompt.CryptoObject(cipher) rather than boolean-only callback
```

- [ ] **Sensitive Storage & Logs:** Search decompiled Java/Kotlin for plaintext writes to `getSharedPreferences`, `openOrCreateDatabase`, `Environment.getExternalStorageDirectory`, or `Log.d`/`Log.v` logging tokens/PII. Require `EncryptedSharedPreferences` (`MasterKey` AES256-GCM) or SQLCipher with hardware-backed keys, and strip debug logs via R8 (`-assumenosideeffects`).
- [ ] **Key Attestation:** Confirm `setAttestationChallenge(...)` is verified server-side for high-assurance client credentials.
- [ ] **R8/ProGuard & Integrity Verification:** Verify `minifyEnabled true` and `shrinkResources true` in release `build.gradle`, and confirm server-side verification of Google Play Integrity API verdicts plus defensive runtime tamper/debugger detection telemetry.

### 1.4 Static Firebase / BaaS Configuration Audit (`firebase-apk-scanner` Offline Extraction)
*(Inspect statically from repo configs, `google-services.json`, `strings.xml`, `firestore.rules`, `storage.rules`, and `database.rules.json` ONLY — **NEVER send unauthorized live probes to external production Firebase endpoints**; mark deployed backend rule state `needs_validation` for owner verification.)*
- **Realtime Database & Firestore Rules in Repo:** Flag `".read": true`, `".write": true`, or permissive `allow read, write: if request.auth != null;` where open/anonymous signup is enabled (meaning ANY anonymous internet user satisfies `request.auth != null` — **HIGH–CRITICAL**). Enforce strict per-owner/tenant `request.auth.uid == resource.data.ownerId` AND app-check/provider constraints.
- **Firebase Storage, Cloud Functions & Remote Config Exposure:** Inspect client bundles (`google-services.json`, `firebase_options.dart`) and server rule files for missing Storage path-owner ACLs, unauthenticated Cloud Function triggers, or secrets placed inside public Firebase Remote Config parameters. Reject excuses like *"API key is public anyway"* or *"It's only read-only"*.

---

## 2. iOS SECURITY AUDIT (`OWASP MASVS / MASTG`)

### 2.1 `Info.plist` & Entitlements Inspection

Run read-only inspection against the unpacked `.ipa` (`Payload/<App>.app`):

```sh
plutil -p Payload/<App>.app/Info.plist
codesign -d --entitlements :- Payload/<App>.app
security cms -D -i Payload/<App>.app/embedded.mobileprovision
```

| Artifact / Key | Audit Check | Risky Setting | Taxonomy | Severity | Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`NSAppTransportSecurity`** | Inspect ATS policy and domain exceptions | `NSAllowsArbitraryLoads = true`, `NSAllowsArbitraryLoadsInWebContent = true`, or broad `NSExceptionAllowsInsecureHTTPLoads` | `Cryptographic Failure`, `Security Misconfiguration` | **HIGH** | Remove global ATS overrides; enforce `TLS 1.2+/1.3` with Forward Secrecy and narrow, documented exceptions if strictly justified |
| **`CFBundleURLTypes` vs. `Associated Domains`** | Inspect URL scheme registration vs. `com.apple.developer.associated-domains` | OAuth redirects or sensitive deep links handled via unclaimed custom schemes (`myapp://`) | `Broken Access Control`, `Insecure Design` | **HIGH** | Migrate sensitive links to Universal Links (`applinks:domain.com`) verified via HTTPS `/.well-known/apple-app-site-association` |
| **`keychain-access-groups` & App Groups** | Inspect shared group identifiers in entitlements | Overly broad wildcard or shared groups across unrelated third-party/vendor apps | `Broken Access Control`, `Information Disclosure` | **MEDIUM** | Scope `keychain-access-groups` and `com.apple.security.application-groups` strictly to necessary first-party extensions |
| **`get-task-allow`** | Inspect production entitlements | `get-task-allow = true` in distributed enterprise/ad-hoc binary | `Security Misconfiguration`, `Tampering` | **HIGH** | Sign distribution builds solely with App Store/Enterprise profiles where `get-task-allow` is absent/`false` |

### 2.2 Keychain Attributes, Data Protection, `WKWebView` & `LAContext`

| Audit Surface | Unsafe Pattern / Sink | Safe Defensive Replacement | Taxonomy | Severity |
| :--- | :--- | :--- | :--- | :--- |
| **Keychain Accessibility** | `kSecAttrAccessibleAlways`, `kSecAttrAccessibleAlwaysThisDeviceOnly`, or `AfterFirstUnlock` for interactive secrets | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or `WhenPasscodeSetThisDeviceOnly` + `SecAccessControl`) | `Cryptographic Failure`, `Information Disclosure` | **HIGH** |
| **Local File & Backup Protection** | Storing tokens/PII in `UserDefaults.standard` or files without `NSFileProtectionComplete` | Write secrets to Keychain; set `FileProtectionType.complete` (`NSFileProtectionComplete`) + `isExcludedFromBackupKey = true` on sensitive files | `Information Disclosure`, `Cryptographic Failure` | **HIGH** |
| **Pasteboard & App Switcher** | Copying passwords/OTPs to global `UIPasteboard.general` indefinitely; leaving PII visible in snapshot | Use `setItems(..., options: [.localOnly: true, .expirationDate: ...])` and mask sensitive views in `sceneWillResignActive` | `Information Disclosure` | **LOW** |
| **`WKWebView` Message Handlers** | `WKUserContentController` handler executing native actions without inspecting `message.frameInfo.securityOrigin` | Verify `message.frameInfo.isMainFrame`, `securityOrigin.protocol == "https"`, and exact `securityOrigin.host` allowlist; disable `javaScriptCanOpenWindowsAutomatically` | `Broken Access Control`, `Injection` | **CRITICAL** |
| **`LAContext` Biometric Auth** | `context.evaluatePolicy(...) { success, _ in if success { unlockApp() } }` (boolean gate only) | Bind Keychain item or Secure Enclave key to `SecAccessControlCreateWithFlags(..., .biometryCurrentSet, ...)` and pass evaluated `LAContext` via `kSecUseAuthenticationContext` | `Broken Access Control`, `Defense Evasion` | **HIGH** |

```swift
// SAFE WKWebView ORIGIN-SCOPED MESSAGE HANDLER & LAContext KEYCHAIN BINDING
func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
    let origin = message.frameInfo.securityOrigin
    guard message.frameInfo.isMainFrame, origin.protocol == "https", origin.host == "app.example.com" else { return }
    // Process strictly validated message payload
}

let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)!
let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: "api_token",
                            kSecAttrAccessControl as String: access, kSecUseAuthenticationContext as String: context]
```

### 2.3 Mach-O Binary Hardening Verification (`otool`)

```sh
# 1. Verify Position Independent Executable (PIE / ASLR) flag is present
otool -hv Payload/<App>.app/<Binary>

# 2. Verify Automatic Reference Counting (ARC) and Stack Canaries symbols
otool -Iv Payload/<App>.app/<Binary> | grep -E "objc_release|objc_retain|__stack_chk_guard|__stack_chk_fail"

# 3. Verify FairPlay / App Store binary encryption status (cryptid 1 in App Store builds)
otool -l Payload/<App>.app/<Binary> | grep -A 4 LC_ENCRYPTION_INFO
```

| Hardening Control | Expected `otool` Signal | Severity if Missing | Xcode Build Remediation |
| :--- | :--- | :--- | :--- |
| **PIE (ASLR)** | `PIE` present in `otool -hv` header flags | **MEDIUM** | Enable `Generate Position-Dependent Executable = NO` (`-fPIE`) |
| **Stack Canaries** | `___stack_chk_guard` and `___stack_chk_fail` imported | **MEDIUM** | Set C/Obj-C compiler flags to `-fstack-protector-all` |
| **ARC Memory Safety** | `_objc_retain` / `_objc_release` symbols present | **LOW** | Set `CLANG_ENABLE_OBJC_ARC = YES` |
| **App Attest** | Server-side validation of `DCAppAttestService` assertions | **MEDIUM** | Enforce App Attest key attestation + assertion verification on critical APIs |

---

## 3. CROSS-PLATFORM MOBILE QUICK CHECKS (FLUTTER, REACT NATIVE, .NET MAUI)

**Taxonomy:** `Broken Access Control`, `Cryptographic Failure`, `Information Disclosure`

| Framework | Native Bridge / Channel Audit | Bundle & Asset Secret Audit | Secure Storage Plugin Check |
| :--- | :--- | :--- | :--- |
| **Flutter / Dart** | Inspect `MethodChannel` / `EventChannel` handlers in Kotlin/Swift; validate method names, argument types, and permissions on native host side | Inspect `assets/flutter_assets/` and strings inside `libapp.so` / `App.framework` for embedded API secrets or private keys | Require `flutter_secure_storage` (`encryptedSharedPreferences: true`, iOS `first_unlock_this_device` or `unlocked_this_device`); flag `shared_preferences` for secrets |
| **React Native** | Audit `@ReactMethod` / TurboModule methods in Java/Obj-C/Swift for unvalidated file paths, SQL queries, or WebView bridge exposure | Inspect `assets/index.android.bundle` / `main.jsbundle` for hardcoded OAuth client secrets, bearer tokens, or staging credentials | Require `react-native-keychain` (`ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY`); flag plaintext `AsyncStorage` for tokens/PII |
| **.NET MAUI** | Audit `[JSInvokable]` targets and `HybridWebView` / `WebView` JS bridges for origin allowlisting and strict argument validation | Inspect `assemblies.blob` / `.dll` resources for embedded symmetric keys, connection strings, or signing secrets | Require `Microsoft.Maui.Storage.SecureStorage.Default`; flag `Preferences.Default` for sensitive credentials |

```sh
# Read-only secret grep across unpacked cross-platform bundles
grep -rnEI "(api[_-]?key|client[_-]?secret|BEGIN (RSA|EC|PRIVATE) KEY|password\s*[:=])" assets/flutter_assets/ assets/index.android.bundle
```

### 3.1 Mobile Lifecycle, Deep-Link Handoff & Pending-Action Integrity
- **Deep-Link & Callback Handoff Binding:** Audit custom URI schemes, Android App Links (`assetlinks.json`), and iOS Universal Links (`apple-app-site-association`) for duplicate query params, path normalization mismatches, and stale/replayed OAuth/SSO/magic-link callbacks landing in the wrong profile/account or app; enforce single-use PKCE `state`, exact scheme/host/path matching, and foreground account verification.
- **File-Open, Share-Intent & Clipboard Trust:** Verify document handlers, Share Extensions/Receivers, drag-drop, and clipboard importers inspect MIME/magic bytes, sender trust where supported, canonical filenames, and explicit user confirmation prior to overwriting data or executing imports.
- **Account Switch, Logout & Device-Restore Isolation:** Confirm logout/profile switch purges local SQLite/Realm caches, Keychain/Keystore items, WebView `WKWebsiteDataStore`/`CookieManager`, background download jobs, home-screen widgets, and queued push notifications; exclude sensitive local secrets from OS cloud/iTunes/ADB backups (`android:allowBackup="false"`, Keychain `ThisDeviceOnly`).
- **Pending-Action & Biometric Prompt Binding:** Bind notification quick actions, deep-linked approvals, and `BiometricPrompt` / `LAContext` cryptographic keys directly to canonical operation ID, resource, active session, and expiry—preventing background/stale confirmations from mutating newly switched accounts.

---

## 4. EMBEDDED & IOT SYSTEMS AUDIT

### 4.1 Physical Debug Port Verification (UART, JTAG, SWD)

**Taxonomy:** `Broken Access Control`, `Privilege Escalation`, `Information Disclosure`

| Interface / Component | Read-Only Verification Procedure | Unsafe Condition | Severity | Required Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **UART Serial Console** | Inspect 3–5 pin PCB headers; verify `GND`/`VCC` (`1.8V`/`3.3V`) via multimeter and attach RX-only logic analyzer / UART adapter | Active bootloader prompt (`bootdelay > 0`) or unauthenticated `ttyS0`/`ttyAMA0` root shell | **HIGH** | Set `CONFIG_BOOTDELAY=-2` (`bootdelay=0`), enforce kernel `console=null`, remove shell from `/etc/inittab`, disable TX/RX pads in prod |
| **JTAG / SWD Debug** | Inspect 10/20-pin headers or test pads and read silicon fuse / read-out protection registers | Unlocked JTAG/SWD permitting SRAM/flash dump or runtime CPU halt | **HIGH** | Blow MCU/SoC debug lock fuses (STM32 `RDP Level 2`, ARM `DAP` disable, ESP32 `DIS_DOWNLOAD_MODE` + `JTAG` disable eFuses) |
| **External SPI / eMMC Flash** | Inspect board schematic and bootloader config for flash encryption status | Sensitive keys, Wi-Fi PSKs, or proprietary firmware stored unencrypted on external SPI NOR/NAND | **MEDIUM** | Enable hardware inline flash encryption (AES-XTS) tied to device-unique eFuse keys + Secure Boot |

### 4.2 Firmware Unpacking & Static Secret Inventory (`binwalk`)

**Taxonomy:** `Information Disclosure`, `Cryptographic Failure`, `Injection`

```sh
# 1. Non-destructive firmware structure & entropy inventory
binwalk -B firmware.bin

# 2. Extract embedded filesystems safely (no symlink traversal outside extraction root)
binwalk -e --preserve-symlinks firmware.bin

# 3. Read-only grep for static private keys, hardcoded passwords, and unsafe C command sinks
grep -rnEI "(BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY|password\s*[:=]|api[_-]?key\s*[:=]|psk\s*[:=])" _firmware.bin.extracted/
```

- [ ] **Credential & Service Hygiene:** Audit `/etc/shadow`, `/etc/passwd`, web CGI configs, and device TLS stores for shared fleet root hashes, embedded CA/device private keys in plaintext flash, and legacy cleartext daemons (`telnetd`, unauthenticated HTTP/UPnP admin interfaces). **Severity:** **CRITICAL** if fleet-wide private keys or default root credentials exist.
- [ ] **Embedded CGI / Daemon Input Sinks:** Inspect web/IPC binaries for `system()`, `popen()`, or `sprintf()` command/buffer sinks handling untrusted inputs -> replace with `execve()`/`posix_spawn()` using explicit argument vectors and `snprintf()` bounds checking.

### 4.3 Secure OTA Update Verification Checklist

**Taxonomy:** `Tampering`, `Cryptographic Failure`, `Insecure Design`

| OTA Control | Verification Criteria | Failure Condition | Severity | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **Pre-Flash Cryptographic Signature** | Verify firmware manifest & image signature verified prior to flash write / A-B slot switch | Hash-only (`MD5`/`SHA-256`/`CRC32`) validation or signature checked only in user-space after unpack | **CRITICAL** | Enforce asymmetric `ECDSA P-256`, `Ed25519`, or `RSA-PSS` signature verification anchored in immutable BootROM/OTP public key |
| **Anti-Rollback Protection** | Inspect bootloader & eFuse/OTP security version counters | Signed vulnerable older firmware builds can be re-flashed without rejection | **HIGH** | Maintain monotonic hardware eFuse/OTP rollback counters incremented upon verified boot |
| **Transport & Image Confidentiality** | Inspect OTA client URLs, TLS verification flags, and encryption wrappers | Cleartext `HTTP`, disabled TLS certificate validation (`InsecureSkipVerify`), or unencrypted proprietary IP | **HIGH** | Enforce `HTTPS` (`TLS 1.2+/1.3`) with certificate/CA pinning and authenticated firmware encryption (`AES-GCM`) |

### 4.4 IoT Protocol Security Verification

**Taxonomy:** `Cryptographic Failure`, `Broken Access Control`, `Insecure Design`

| IoT Protocol & Port | Read-Only Audit Verification Check | Unsafe Configuration | Severity | Required Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **MQTT** (`1883/tcp` vs `8883/tcp`) | Inspect broker config (`mosquitto.conf`, ACL files) and device client TLS settings | Cleartext `1883/tcp`, `allow_anonymous true`, or wildcard `#` topic subscribe/publish across devices | **CRITICAL** | Enforce `8883/tcp` (`TLS 1.2+/1.3`) with `mTLS` or per-device credentials, `allow_anonymous false`, and strict per-device topic ACLs |
| **CoAP** (`5683/udp` vs `5684/udp`) | Inspect `coap` / `coaps` endpoints, DTLS cipher configuration, and multicast rules | Unencrypted `coap://` (`5683/udp`) or unauthenticated multicast control commands | **HIGH** | Enforce `coaps://` (`5684/udp` DTLS 1.2/1.3) with per-device PSK or ECDSA certificates, replay protection, and authenticated unicast control |
| **BLE GATT** | Inspect pairing requirements, GATT characteristic security permissions, and MAC addressing | Legacy `Just Works` pairing or unencrypted read/write on sensitive GATT characteristics | **HIGH** | Enforce `LE Secure Connections` (`Numeric Comparison` / `Passkey`), `ENC + MITM` GATT permissions, and Resolvable Private Addresses (`RPA`) |
| **Matter / Thread / Zigbee** | Inspect commissioning flow, Trust Center link keys, and device attestation configs | Zigbee using default `ZigBeeAlliance09` key without install codes; indefinite Matter PASE window; unencrypted frames | **HIGH** | Require Matter `DAC`/`PAI` attestation + `CASE` sessions, Thread `AES-128-CCM` + `J-PAKE`, and Zigbee per-device `Install Codes` + Trust Center key rotation |

```sh
# Passive PCAP & Mosquitto broker configuration read-only checks
grep -rnE "^(listener|allow_anonymous|require_certificate|acl_file|tls_version)" /etc/mosquitto/
tshark -r iot_capture.pcap -Y "mqtt || coap" -T fields -e ip.src -e ip.dst -e tcp.dstport -e udp.dstport | sort -u
```

- [ ] **MQTT Broker ACLs:** Confirm `allow_anonymous false`, per-client certificate CN/username topic binding (`pattern readwrite devices/%c/#`), and disabled unauthenticated port `1883/tcp`.
- [ ] **CoAP DTLS:** Confirm `coaps://` enforces DTLS replay window checks and rejects unauthenticated multicast state changes.
- [ ] **BLE GATT & Privacy:** Confirm sensitive characteristics require bonded encrypted links (`ENC + MITM`) and disable static public MAC advertising when privacy is required.
- [ ] **Matter / Thread / Zigbee:** Confirm commissioning windows auto-expire, Zigbee installs derive per-device link keys via Install Codes, and Matter controllers verify full `DAC`/`PAI` attestation chains.

---

## 5. MODERN MANAGED ENDPOINTS, WORKPLACE & EDGE HARDWARE AUDITING

Expand endpoint and peripheral scope across modern fleet & office devices using read-only configuration/MDM policy inspection:

| Device / Endpoint Class | Key Security Risks | Required Hardened Baseline | Severity |
| :--- | :--- | :--- | :---: |
| **Enterprise MDM Endpoints (`Intune` / `Jamf` / `ChromeOS` / `Android Enterprise`)** | Unmanaged BYOD enrolled into prod SSO without compliance gate, disabled disk encryption, stale OS patch compliance | Conditional Access device compliance (`BitLocker`/`FileVault`, PIN/biometric, current OS version, verified boot) | **HIGH** |
| **NAS Appliances (`Synology DSM` / `QNAP QTS` / `TrueNAS`)** | WAN-exposed QuickConnect/myQNAPcloud UPnP port forwarding, default `admin` active, SMBv1, mutable backups | Block WAN admin access behind VPN, disable `admin` + UPnP, enforce MFA + SMBv3 encryption + immutable WORM snapshots | **HIGH–CRITICAL** |
| **IP Cameras, NVRs & Smart Displays** | Unauthenticated `rtsp://` / ONVIF streams, shared default creds, flat VLAN bridging corporate workstations | Dedicated isolated IoT/Camera VLAN with deny-to-LAN ACLs, per-device strong creds, signed OTA firmware verification | **HIGH** |
| **Enterprise Printers / MFPs** | Legacy SMBv1 `Scan-to-Folder` storing domain service password, unauthenticated IPP/HTTP WebUI/SNMP RW | Disable SMBv1/Telnet, use dedicated least-privilege scan account + SNMPv3/TLS IPP, lock WebUI behind admin creds | **MEDIUM–HIGH** |
| **Edge AI / SBC Nodes (`Raspberry Pi` / `Jetson`)** | Default vendor creds, unauthenticated Docker/Jupyter/Ray ports (`:8888`, `:8265`), unencrypted SD model/key storage | Disable password SSH/default users, bind local AI runtimes to authenticated TLS proxies, isolate edge VLAN egress | **HIGH** |
