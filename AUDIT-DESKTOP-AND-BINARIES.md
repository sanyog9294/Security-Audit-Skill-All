# AUDIT MODULE: DESKTOP APPLICATIONS & NATIVE BINARIES
### Defensive AI Agent Audit Manual for Native C/C++/Rust/Go Binaries, Electron/Tauri, JVM Desktop, COM/DLL Isolation, Code Signing & Installers

> **Audit Scope:** Strictly defensive binary inspection, compilation flag verification, ACL auditing, and static source review across Linux ELF, Windows PE, macOS Mach-O, Hybrid Desktop frameworks, JVM Desktop apps, and software installers. Never inject live system hooks or overwrite binaries in production environments.

---

## 0. AUDIT TAXONOMY & SEVERITY MODEL

- **Parent Weakness / Tactic Mapping:** Map each finding to at most 2–3 high-level parent classes (`Memory Corruption`, `Privilege Escalation`, `Broken Access Control`, `Supply Chain Compromise`, `Injection`, `Defense Evasion`, `Cryptographic Failure`).
- **Qualitative Severity Scale:**
  - **CRITICAL:** Unauthenticated or cross-boundary arbitrary code execution, elevated installer/service binary overwrite, or missing NX/DEP combined with reachable memory unsafety.
  - **HIGH:** Local privilege escalation via writable DLL/COM/installer paths, unsigned privileged binaries, dangerous Electron/Tauri/WebView2 host bridges, or reachable unsafe FFI/deserialization.
  - **MEDIUM:** Partial compilation hardening gaps (missing PIE/CFG/RELRO), missing timestamping on valid code signatures, or excessive macOS entitlements without direct escalation path.
  - **LOW / INFORMATIONAL:** Hardening advisories, debug symbol retention in non-sensitive contexts, or defense-in-depth opportunities.

---

## 1. BINARY COMPILATION HARDENING & MITIGATION AUDIT

### 1.1 Linux ELF Binary Hardening (`checksec` / `readelf`)
Verify every shipped ELF executable and shared library (`.so`) enforces modern memory protections:

```sh
checksec --file=/path/to/binary
# Alternative read-only checks without checksec:
readelf -l /path/to/binary | grep -E "GNU_STACK|GNU_RELRO"
readelf -s /path/to/binary | grep "__stack_chk_fail"
```

| Mitigation | Required Build Flag | Defect Condition | Qualitative Severity |
| :--- | :--- | :--- | :--- |
| **NX / DEP** | `-Wl,-z,noexecstack` | `GNU_STACK` flagged `RWE` (executable stack) | **CRITICAL** |
| **Stack Canary** | `-fstack-protector-strong` / `-all` | Missing `__stack_chk_fail` in native binaries | **HIGH** |
| **PIE (ASLR)** | `-fPIE -pie` | `ET_EXEC` fixed base address (Non-PIE) | **MEDIUM** |
| **Full RELRO** | `-Wl,-z,relro,-z,now` | Missing `BIND_NOW` / writable GOT entries | **MEDIUM** |
| **FORTIFY_SOURCE** | `-D_FORTIFY_SOURCE=2` or `3` with `-O2+` | Unchecked legacy libc copy symbols linked directly | **MEDIUM** |
| **Shadow Stack / CFI** | `-fcf-protection=full` / `-fsanitize=cfi` | Unprotected indirect call/return targets | **LOW** |

### 1.2 Windows PE Binary Hardening (`dumpbin` / `pesec`)
Inspect Windows `.exe` and `.dll` headers using Visual Studio `dumpbin /headers` or `Get-PESecurity` (read-only):

```powershell
dumpbin /headers "C:\Program Files\TargetApp\app.exe" | Select-String "DLL characteristics|NX compatible|Dynamic base|High entropy|Guard|Control Flow"
```

- **Required Flags in `DLL characteristics`:**
  - `Dynamic base` (`/DYNAMICBASE`) — ASLR enabled (**HIGH** if absent).
  - `High entropy VA` (`/HIGHENTROPYVA`) — 64-bit high-entropy ASLR (**MEDIUM** if absent on x64).
  - `NX compatible` (`/NXCOMPAT`) — DEP enabled (**CRITICAL** if absent).
  - `/GS` security cookie check (**HIGH** if disabled).
  - `/GUARD:CF` (Control Flow Guard) and `/CETCOMPAT` (Hardware-enforced Stack Protection) (**MEDIUM** if absent on internet-facing native apps).

---

## 2. MEMORY SAFETY & NATIVE SOURCE AUDIT

**Parent Weakness Classes:** `Memory Corruption`, `Input Validation`

### 2.1 Spatial & Temporal Memory Safety Sinks -> Safe Alternatives
| Vulnerability Family | Unsafe C/C++ Pattern | Safe Replacement / Mitigation | Severity |
| :--- | :--- | :--- | :--- |
| **Unbounded Buffers** | `strcpy`, `strcat`, `gets`, `sprintf`, `vsprintf`, `scanf("%s")` | `snprintf`, `strlcpy`/`strcpy_s`, `fgets`, `std::string`, `std::span` | **HIGH–CRITICAL** |
| **Format String Flaws** | `printf(user_str)`, `syslog(prio, user_str)`, `fprintf(f, user_str)` | Explicit static format literal: `printf("%s", user_str)` | **CRITICAL** |
| **Integer Wrap-Around** | `malloc(count * sizeof(T))` without overflow guard | Checked arithmetic (`std::ckd_mul` C23, `__builtin_mul_overflow`, SafeInt) | **HIGH** |
| **Temporal Safety (UAF / Double Free)** | Manual `free()`/`delete` with non-nulled/aliased raw pointers | RAII smart pointers (`std::unique_ptr`), pointer nulling, ASan/MSan CI gates | **CRITICAL** |

### 2.2 Compiler Sanitizer Verification in Build Pipelines
Verify CI builds execute unit/fuzz suites under dynamic sanitizers:
- AddressSanitizer & UndefinedBehaviorSanitizer: `-fsanitize=address,undefined -fno-omit-frame-pointer`
- Control-Flow Integrity: `-fsanitize=cfi` with LTO (`-flto`)

---

## 3. ELECTRON, TAURI & HYBRID DESKTOP AUDIT

**Parent Weakness Classes:** `Broken Access Control`, `Execution`, `Injection`

### 3.1 Electron Configuration & IPC Audit
Inspect `BrowserWindow` instantiation (`main.js` / `main.ts`) and `preload.js` bridges:

| Electron Setting | Vulnerable Configuration | Hardened Baseline | Severity |
| :--- | :--- | :--- | :--- |
| `nodeIntegration` | `true` | `false` (strictly disabled in renderers) | **CRITICAL** |
| `contextIsolation` | `false` | `true` | **HIGH** |
| `sandbox` | `false` | `true` | **HIGH** |
| `enableRemoteModule` | `true` | Omitted / `false` | **HIGH** |
| `webSecurity` | `false` | `true` | **HIGH** |
| `allowRunningInsecureContent` | `true` | `false` | **MEDIUM** |
| Navigation Guards | Missing `will-navigate` / `setWindowOpenHandler` | Deny untrusted origins; open external links via validated `https://` allowlist | **HIGH** |
| DevTools Flag | Shipped `--remote-debugging-port` enabled | Disable remote debug flags & strip `ELECTRON_RUN_AS_NODE` via Electron Fuses | **HIGH** |

- **Preload `contextBridge` Audit:** Inspect every method exposed via `contextBridge.exposeInMainWorld(...)` and every `ipcMain.handle(...)` listener. Ensure:
  1. Zero raw OS execution (`child_process`), arbitrary filesystem writes, or raw IPC event forwarders are exposed.
  2. Every `ipcMain` handler validates `event.senderFrame.url` origin before performing privileged actions.

### 3.2 Tauri Desktop Security Audit (`tauri.conf.json` / Capabilities)
- Inspect `capabilities/*.json` (Tauri v2) or `allowlist` (Tauri v1) for wildcard permissions:
  - Flag `shell:allow-execute` without strict binary/argument regex allowlists (**CRITICAL**).
  - Flag broad `fs:allow-*` scopes covering `$HOME` or `/` instead of `$APPDATA` / `$APPLOCALDATA` (**HIGH**).
  - Flag `withGlobalTauri: true` when rendering untrusted remote URLs and verify strict CSP in `tauri.conf.json`.

---

## 4. WINDOWS DLL SEARCH ORDER & SIDE-LOADING AUDIT

**Parent Weakness Classes:** `Privilege Escalation`, `Defense Evasion`

### 4.1 Code & Manifest Inspection
Native Windows binaries calling `LoadLibrary("foo.dll")` or delay-loaded DLLs search application, working, and system directories unless constrained.
- **Source Checks:**
  - Verify executables call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` or `LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` early in `main()`/`WinMain()`.
  - Verify `LoadLibraryEx` uses `LOAD_LIBRARY_SEARCH_*` flags rather than raw `LoadLibrary`.
  - Inspect embedded `.manifest` files (`mt.exe` / XML) for explicit DLL resolution controls.

### 4.2 Filesystem ACL & Registry Audit (Read-Only)
```powershell
# Verify application installation directory denies write/modify access to standard Users
icacls "C:\Program Files\TargetApp"

# Verify SafeDllSearchMode is enabled (1 or absent = enabled)
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name "SafeDllSearchMode" -ErrorAction SilentlyContinue
```
- **Finding Condition:** Missing safe search flags combined with non-admin write permissions on installation directories, user-writable `PATH` entries evaluated by elevated services, or unverified delay-loaded system extensions (**HIGH**).

---

## 5. COM / DCOM & IPC SECURITY AUDIT

**Parent Weakness Classes:** `Privilege Escalation`, `Broken Access Control`

- **COM Search Shadowing (`HKCU` vs `HKLM`):** Elevated processes resolving CLSIDs via `HKCR` check `HKCU\Software\Classes\CLSID` before `HKLM`. Verify elevated COM clients specify `CLSCTX_LOCAL_SERVER` / strict activation flags, or run under integrity-isolated protection, and check AppID launch permissions:
```powershell
# Read-only inspection of custom application AppID registrations and ACL presence
Get-ChildItem "HKLM:\SOFTWARE\Classes\AppID" -ErrorAction SilentlyContinue |
  ForEach-Object { Get-ItemProperty $_.PSPath } |
  Select-Object PSChildName, '(default)', LaunchPermission, AccessPermission
```
- **Named Pipes & Local IPC:** Inspect Windows `CreateNamedPipe` / `.NET NamedPipeServerStream` and POSIX Unix Domain Sockets (`/tmp/*.sock`):
  - Ensure explicit restrictive DACLs (`PipeSecurity`) or POSIX `chmod 0600` inside root/user-owned directories (`/run/<app>/`), never `/tmp` with world-writable permissions.
  - Ensure server processes authenticate connecting client identities (`ImpersonateNamedPipeClient` / `SO_PEERCRED` / macOS `auditToken`) strictly for authorization rather than trusting PID checks (which are subject to TOCTOU races).

---

## 6. CODE SIGNING, TIMESTAMPING & INTEGRITY VERIFICATION

**Parent Weakness Classes:** `Supply Chain Compromise`, `Tampering`

Every distributed desktop executable, shared library, driver, and auto-update bundle must carry valid cryptographic signatures anchored to a trusted root with RFC 3161 timestamps.

### 6.1 Cross-Platform Verification Commands (Read-Only)
```powershell
# Windows: Verify Authenticode signature, full chain, revocation, and timestamp
Get-AuthenticodeSignature "C:\Program Files\TargetApp\app.exe" | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
signtool verify /pa /all "C:\Program Files\TargetApp\app.exe"
```
```sh
# macOS: Verify code signature, Hardened Runtime flags, entitlements, and Gatekeeper notarization
codesign -vvv --deep --strict "/Applications/TargetApp.app"
codesign -d --entitlements - "/Applications/TargetApp.app"
spctl --assess --type execute --verbose "/Applications/TargetApp.app"

# Linux: Verify package repository & binary signatures
rpm -K package.rpm
dpkg-sig --verify package.deb
```

- **Audit Failures to Flag:**
  - Unsigned shipped binaries or helper tools (**HIGH** for privileged helpers, **MEDIUM** otherwise).
  - Self-signed or revoked certificates, or missing RFC 3161 countersignature timestamps (**MEDIUM**).
  - Auto-updater clients downloading binaries without validating both HTTPS TLS certificates AND verifying the cryptographic Authenticode/GPG/Ed25519 signature + publisher Subject/Thumbprint **before** launching the installer (**CRITICAL**).

---

## 7. SOFTWARE INSTALLER SECURITY AUDIT

**Parent Weakness Classes:** `Privilege Escalation`, `Execution`

Installers frequently execute with `SYSTEM` or Administrator (`UAC`) privileges while reading assets or running commands in lower-privileged user contexts.

| Installer Platform | High-Risk Audit Pattern | Secure Remediation Pattern | Severity |
| :--- | :--- | :--- | :--- |
| **MSI (WiX)** | Custom Actions set to elevated `Impersonate="no"` running scripts from `%TEMP%` or unquoted paths | Isolate temporary staging into admin-ACL `C:\Windows\Temp` or use built-in declarative WiX tables instead of script Custom Actions; validate with `ICE` rules | **HIGH** |
| **NSIS / InnoSetup** | Extracting companion DLLs/tools into world-writable `$TEMP` subdirectories alongside elevated installers | Extract into exclusive admin-owned temporary directories, set `SetDefaultDllDirectories` early, quote all `ExecWait` parameters | **HIGH** |
| **Elevated Bootstrapper** | Loading optional plugins, language packs, or `.exe` helpers from current working directory (`Downloads`) | Load companion installers strictly from verified full paths or embedded resources after signature validation | **HIGH** |
| **Uninstaller** | Spawning `cmd.exe /c` cleanup with unsanitized install paths or deleting user-controlled symlinks | Invoke direct Win32/native file APIs, resolve reparse points/junctions safely, avoid shell interpreters | **HIGH** |

---

## 8. MACOS MACH-O & SANDBOX HARDENING AUDIT

**Parent Weakness Classes:** `Defense Evasion`, `Privilege Escalation`

- **Hardened Runtime & Library Validation:** Confirm `flags=0x10000(runtime)` appears in `codesign -dv` output and verify Apple notarization passes cleanly.
- **Dangerous Entitlements Check:** Flag any unnecessary presence of:
  - `com.apple.security.cs.disable-library-validation` (**HIGH** — allows loading arbitrary unsigned dylibs)
  - `com.apple.security.cs.allow-dyld-environment-variables` (**HIGH** — re-enables `DYLD_INSERT_LIBRARIES`)
  - `com.apple.security.cs.allow-unsigned-executable-memory` / `allow-jit` (justify explicitly for V8/JIT runtimes only)
  - `com.apple.security.get-task-allow` enabled in release builds (**HIGH** — permits debugger attachment).
- **XPC Privileged Helpers:** Inspect `SMJobBless` / `SMAppService` helper daemons (`LaunchDaemons`); verify they validate client identity via `auditToken` code-signing requirements (`SecCodeCheckValidity`), never raw `processIdentifier` (PID).

---

## 9. JVM DESKTOP & PACKAGED RUNTIME AUDIT

**Parent Weakness Classes:** `Execution`, `Supply Chain Compromise`, `Injection`

- **Classpath Hijacking:** Inspect launcher `.bat`/`.sh`/`.ini` scripts for relative wildcard classpaths (`-cp ./*`) or user-writable plugin folders; pin explicit read-only JAR paths and signed JAR manifests (`jarsigner -verify -strict`).
- **RMI & JNDI Exposure:** Verify desktop apps do not bind unauthenticated Java RMI ports on non-loopback addresses, apply `ObjectInputFilter` allowlists on any RMI/serialized streams, and reject user-supplied URIs into `InitialContext.lookup()` (`com.sun.jndi.ldap.object.trustURLCodebase=false`).
- **Bundled JRE Currency:** Inspect `release` metadata inside bundled JRE/JDK directories for outdated runtime security patches.

---

## 10. MODERN SYSTEMS BINARIES (RUST, GO, C++)

**Parent Weakness Classes:** `Memory Corruption`, `Concurrency Flaws`

- **Rust Binaries & Dependencies:** Run `rg -n "\bunsafe\b" src/` and `cargo geiger` (audit dependency `unsafe` footprint). Confirm every `unsafe` block documents explicit safety invariants covering raw pointer alignment, slice lengths, FFI ownership, and `Send`/`Sync` thread safety. Verify CI validates FFI code with `cargo miri test` where supported.
- **Go Binaries:** Audit `import "C"` (`cgo`) wrappers and `unsafe.Pointer` conversions (`go vet`), confirm memory shared across C boundaries obeys Go pointer-passing rules (`runtime.Pinner`), and verify CI executes concurrency suites under the race detector (`go test -race ./...`).

---

## 10B. FFI / ABI CONTRACTS, KERNEL INTERFACES & LOCAL IPC CORRELATION

**Parent Weakness Classes / Tactics:** `Memory Corruption`, `Privilege Escalation`, `Race Condition`

- **FFI & ABI Contract Table:** For every `extern "C"`, `cgo`, `JNI`, Python `ctypes`/`cffi`/N-API, or Rust/C++ bridge, verify side-by-side:
  1. **Unit & Ownership Clarity:** Bytes vs. elements, NUL-termination headroom, allocation/free ownership across allocator heaps, null/zero-length handling, and pinning across callbacks (`runtime.Pinner`).
  2. **Layout, Alignment & Unwind Safety:** Identical `#[repr(C)]` / packing / alignment / enum width across targets; forbid C++ exceptions or Rust panics unwinding across `extern "C"` boundaries (`catch_unwind` at FFI edge); verify live callbacks/threads are drained before `dlclose`/plugin unload.
- **JIT Consistency & Sanitizer Blind Spots:** Compare validator, interpreter, and JIT/optimized native paths on identical small boundary inputs; note where hand-written assembly, custom slab allocators, or foreign libs escape ASan/MSan/TSan instrumentation.
- **Kernel Driver & Privileged User-Copy Double-Fetch:** Verify drivers/syscalls/ioctls copy user-mode request headers once into kernel memory rather than re-reading mutable user pointers (`TOCTOU` after size check), enforce balanced refcount teardown + observer draining, and check per-resource authorization on device nodes/admin sockets.
- **IPC Peer Identity vs. Correlation & Descriptor Safety:**
  - Authenticate local Unix sockets / named pipes / XPC / Binder via OS peer credentials (`SO_PEERCRED`, `auditToken`, `GetNamedPipeClientProcessId`) and bind resource authorization strictly to the verified peer UID/PID/signature—never trust PIDs/paths/account IDs inside IPC payloads.
  - Ensure IPC request/correlation IDs are CSPRNG-bound per authenticated peer/session so one local client cannot hijack or cancel another client's operation; enforce `FD_CLOEXEC` / `bInheritHandle = FALSE` and non-world-writable socket directories (`0700` parent, atomic creation).
- **Helper / Installer Descriptor-Relative File Access:** Privileged updaters/installers operating on paths readable/writable by standard users MUST open handles with no-follow (`O_NOFOLLOW`/`FILE_FLAG_OPEN_REPARSE_POINT`) and verify target ownership/signatures via descriptor-relative (`openat`/`fstat`) APIs to prevent symlink/junction TOCTOU.

---

## 11. DESKTOP AUDIT VERIFICATION CHECKLIST

- [ ] **Mitigations:** NX/DEP, ASLR/PIE, Stack Canaries, RELRO/CFG enabled across all native binaries and shared libraries.
- [ ] **DLL / COM / Installers:** Installation folders ACL-locked, safe DLL search directories configured, installer temp paths ACL-isolated, elevated COM hardened.
- [ ] **Code Signing:** Valid non-revoked Authenticode / `codesign` signatures with RFC 3161 timestamps and macOS Hardened Runtime + notarization verified.
- [ ] **Hybrid Frameworks:** Electron `nodeIntegration=false`, `contextIsolation=true`, `sandbox=true`; Tauri/WebView2 bridges strictly allowlisted and origin-gated.
- [ ] **IPC & Updaters:** Named pipes/sockets ACL-restricted, XPC validates `auditToken`, updaters enforce TLS + signature verification prior to execution.
