# AUDIT MODULE: .NET & MANAGED CODE ECOSYSTEM
### Defensive AI Agent Audit Manual for C#, F#, VB.NET, WinForms, WPF, Blazor, ASP.NET Core, Minimal APIs, .NET MAUI & EF Core

> **Audit Scope:** Exhaustive static and configuration audit procedures for `.NET` applications targeting desktop, server, web, and mobile platforms. Focuses strictly on dangerous sink identification, safe framework replacements, read-only NuGet/CLI verification, and remediation architecture.

---

## 0. TAXONOMY, INTAKE & PACKAGE INVENTORY

- **Parent Weakness Classes:** `Insecure Deserialization`, `Injection`, `Broken Access Control`, `Cryptographic Failure`, `Input Validation`, `Execution`, `Supply Chain Compromise`.
- **NuGet Vulnerability & Deprecated Package Audit (Read-Only):**
  ```sh
  dotnet list package --vulnerable --include-transitive
  dotnet list package --deprecated
  ```
- **Target Framework Currency:** Inspect `<TargetFramework>` in `*.csproj` / `*.fsproj` / `*.vbproj`. Flag end-of-life runtimes (`.NET Framework < 4.8`, `.NET Core <= 3.1`, `.NET 5/6/7`, out-of-support `.NET 8/9+` STS once EOL) as **MEDIUM–HIGH**.

---

## 1. UNSAFE DESERIALIZATION & POLYMORPHIC TYPE RESOLUTION

Polymorphic binary and JSON deserializers instantiate arbitrary types embedded in untrusted payloads, enabling full code execution during object hydration.

### 1.1 Dangerous Deserializer Sink -> Safe Replacement Table
| Dangerous Sink / Setting | Vulnerable Behavior | Safe Replacement | Severity |
| :--- | :--- | :--- | :--- |
| `BinaryFormatter.Deserialize` | Arbitrary gadget instantiation; obsolete across modern .NET | `System.Text.Json.JsonSerializer` with strict sealed DTO types (or Protobuf / MessagePack contract mode) | **CRITICAL** |
| `SoapFormatter` / `NetDataContractSerializer` / `LosFormatter` / `ObjectStateFormatter` | Unrestricted CLR type metadata resolution | `System.Text.Json` or `DataContractSerializer` with explicit static `KnownTypes` | **CRITICAL** |
| `Newtonsoft.Json` with `TypeNameHandling != None` | Embeds `$type` metadata allowing unintended runtime instantiation | `TypeNameHandling = TypeNameHandling.None` (default), or migrate to `System.Text.Json`; if polymorphism is required, use strict `ISerializationBinder` allowlist | **CRITICAL** |
| `JavaScriptSerializer(new SimpleTypeResolver())` | Resolves arbitrary types from `__type` property | Use `System.Text.Json` with compile-time source-generated DTOs | **CRITICAL** |
| `XmlSerializer(typeof(T))` / `XamlReader.Load` | Dangerous if `typeof(T)` is attacker-controlled or raw XAML parses untrusted markup | Pin compile-time `T`; disable DTD (`DtdProcessing.Prohibit`); avoid `XamlReader.Load` on untrusted input | **HIGH** |

- **Grep Targets:** `BinaryFormatter|SoapFormatter|NetDataContractSerializer|ObjectStateFormatter|LosFormatter|SimpleTypeResolver|TypeNameHandling|JavaScriptSerializer|XamlReader\.Load`

---

## 2. DPAPI, CRYPTOGRAPHY, RANDOMNESS & CREDENTIAL HYGIENE

### 2.1 DPAPI Scope & Entropy Audit
- **LocalMachine vs CurrentUser:** `ProtectedData.Protect(data, entropy, DataProtectionScope.LocalMachine)` permits **any** local OS account on that host to decrypt stored credentials. User-specific secrets (SSH passphrases, API tokens, cookies) MUST use `DataProtectionScope.CurrentUser` (or ASP.NET Core `IDataProtector` with certificate-encrypted key rings in server clusters) (**HIGH** if multi-user/server exposure, **MEDIUM** in single-user contexts).
- **Static Hardcoded Entropy:** Flag literal byte-array entropy fields (`Encoding.UTF8.GetBytes("StaticAppSalt")`) documented as sole secrecy guarantees (**LOW–MEDIUM** depending on deployment threat model; note DPAPI key isolation comes primarily from OS user credentials, not static entropy).

### 2.2 General .NET Cryptography & Certificate Validation
- **Insecure PRNG:** Flag `new Random()` used for tokens, nonces, passwords, or keys (**HIGH**); replace with `RandomNumberGenerator.Fill(span)` or `RandomNumberGenerator.GetInt32(...)`.
- **Legacy Hashes / Ciphers:** Flag `MD5.Create()`, `SHA1.Create()`, `DES`, `TripleDES`, `RC2`, `CipherMode.ECB` in security contexts (**MEDIUM–HIGH**); enforce `SHA256`/`SHA512`, `AesGcm` (`System.Security.Cryptography.AesGcm`), or `ChaCha20Poly1305`.
- **Password Hashing:** Verify `Rfc2898DeriveBytes` (`SHA256`/`SHA512`, high iteration count), `PasswordHasher<T>`, or `Argon2id` via audited libraries (`Konscious.Security.Cryptography`).
- **Timing Side-Channels:** Flag `==` or `SequenceEqual` on HMACs/API keys (**MEDIUM**); enforce `CryptographicOperations.FixedTimeEquals(a, b)`.
- **TLS Certificate Bypass:** Flag `ServerCertificateCustomValidationCallback = (_, _, _, _) => true` or `ServicePointManager.ServerCertificateValidationCallback += ...` unconditionally returning `true` (**HIGH–CRITICAL**); verify proper `SslPolicyErrors.None` or pinned SPKI hash verification.

---

## 3. PROCESS EXECUTION & OS COMMAND INJECTION

**Parent Weakness Classes:** `Injection`, `Execution`

```csharp
// UNSAFE SINK: Shell execution or concatenated command arguments allow metacharacter/quote injection
var psi = new ProcessStartInfo("cmd.exe", $"/c robocopy {src} {dst}") { UseShellExecute = true };
Process.Start(psi);

// SAFE REPLACEMENT: Disable shell execution and bind each argument individually via ArgumentList
var safePsi = new ProcessStartInfo("robocopy") { UseShellExecute = false };
safePsi.ArgumentList.Add(validatedSrc);
safePsi.ArgumentList.Add(validatedDst);
Process.Start(safePsi);
```

- **PowerShell Hosting (`System.Management.Automation`):** Flag `PowerShell.Create().AddScript(userInput)`; enforce `.AddCommand("CommandName").AddParameter("Param", value)` with typed parameters and Restricted/Constrained Language Mode (**CRITICAL**).
- **Grep Targets:** `Process\.Start|ProcessStartInfo|UseShellExecute\s*=\s*true|AddScript\(|cmd\.exe|powershell`

---

## 4. PATH TRAVERSAL & FILESYSTEM SAFETY IN .NET

**Parent Weakness Classes:** `Input Validation`, `Broken Access Control`

### 4.1 The `Path.Combine` Root-Override Trap
`Path.Combine(baseDir, userPath)` silently discards `baseDir` whenever `userPath` begins with `/`, `\`, `C:\`, or UNC `\\server\share`.

```csharp
// SAFE CANONICAL CONTAINMENT PATTERN:
public static string ResolveSafeChildPath(string baseDir, string untrustedRelativePath)
{
    if (string.IsNullOrWhiteSpace(untrustedRelativePath) || Path.IsPathFullyQualified(untrustedRelativePath))
        throw new ArgumentException("Absolute paths are forbidden.");

    // Reject Windows Alternate Data Streams (:) and reserved device names (CON, PRN, NUL, COM1, LPT1)
    if (untrustedRelativePath.Contains(':'))
        throw new ArgumentException("Invalid path character.");

    string fullBase = Path.GetFullPath(baseDir)
        .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
        + Path.DirectorySeparatorChar;
    string fullTarget = Path.GetFullPath(Path.Combine(fullBase, untrustedRelativePath));

    if (!fullTarget.StartsWith(fullBase, StringComparison.OrdinalIgnoreCase))
        throw new UnauthorizedAccessException("Path escapes root boundary.");

    return fullTarget;
}
```

- **Archive Extraction (Zip Slip):** Inspect `ZipArchiveEntry.FullName` loops (`ZipFile.ExtractToDirectory` or custom loops); ensure every entry validates `ResolveSafeChildPath` AND tracks uncompressed byte totals to prevent zip bombs (**HIGH**).
- **Symlink / Junction Safety:** Verify file opens on privileged Windows/Linux paths check `FileAttributes.ReparsePoint` (`LinkTarget`) before overwriting targets (**MEDIUM–HIGH**).

---

## 5. ASSEMBLY LOADING, REFLECTION & LATE BINDING

**Parent Weakness Classes:** `Execution`, `Supply Chain Compromise`

- **Dangerous Sinks:**
  - `Assembly.LoadFrom(path)` / `Assembly.LoadFile(path)` / `Assembly.UnsafeLoadFrom(path)` with non-admin-writable paths or user inputs (**CRITICAL**).
  - `Type.GetType(userTypeName)` paired with `Activator.CreateInstance(...)` or `ObjectHandle` (**HIGH–CRITICAL**).
  - VB.NET `Interaction.CallByName` / late-binding (`Option Strict Off`) with untrusted member names (**HIGH**).
  - F# Type Providers referencing untrusted design-time external schemas/endpoints during CI builds (**MEDIUM**).
- **Safe Alternative:** Maintain an explicit compile-time `IReadOnlyDictionary<string, Func<IService>>` or `FrozenDictionary` factory map and verify Authenticode signatures before loading optional plugins from read-only folders.

---

## 6. WINFORMS, WPF, WEBVIEW2 & .NET MAUI CLIENT SECURITY

**Parent Weakness Classes:** `Injection`, `Broken Access Control`

| UI Control / API | Risk Condition | Safe Audit Requirement | Severity |
| :--- | :--- | :--- | :--- |
| **`WebBrowser` (WinForms/WPF)** | Legacy IE ActiveX rendering engine, `ObjectForScripting = this` | Replace immediately with `WebView2` (`CoreWebView2`); disable scripting bridge on untrusted origins | **HIGH** |
| **`CoreWebView2` (`WebView2`)** | `AddHostObjectToScript` exposed to dynamic or HTTP URLs; `AreDevToolsEnabled = true` in prod; permissive `NavigationStarting` | Gate bridges behind HTTPS exact-origin checks, validate JSON `WebMessageReceived`, disable `AreHostObjectsAllowed` when unused | **HIGH** |
| **Clipboard & Drag-Drop** | Trusting serialized `.NET` objects from `Clipboard.GetData` or executing dragged paths/URIs | Parse clipboard inputs strictly as `TextDataFormat.UnicodeText`; validate file paths & protocols on drop | **MEDIUM–HIGH** |
| **WPF `FlowDocument` / RichText** | Loading untrusted RTF/XAML blobs directly into `TextRange.Load` or `XamlReader` | Reject untrusted XAML streams; sanitize RTF/HTML via strict plain-text fallback | **HIGH** |
| **.NET MAUI** | Storing tokens in plain `Preferences` instead of `SecureStorage`; insecure `WebView` `Navigating` events | Require `SecureStorage` (Android Keystore / iOS Keychain) and strict origin filtering in `WebView` | **MEDIUM–HIGH** |

---

## 7. ASP.NET CORE, MINIMAL APIS & BLAZOR SECURITY

**Parent Weakness Classes:** `Broken Access Control`, `Injection`, `Insecure Configuration`

### 7.1 Pipeline Ordering, Auth & Endpoints Audit
- **Middleware Order (`Program.cs`):** Verify exact chain: `UseExceptionHandler` -> `UseHsts` -> `UseHttpsRedirection` -> `UseRouting` -> `UseCors` -> `UseAuthentication` -> `UseAuthorization` -> endpoint mappings. Placing `UseAuthorization` before `UseAuthentication` breaks identity enforcement (**CRITICAL**).
- **Fallback Policy:** Verify `builder.Services.AddAuthorization(o => o.FallbackPolicy = o.DefaultPolicy)` or confirm every Controller / Minimal API (`MapGet`, `MapPost`) / Blazor `@attribute [Authorize]` explicitly enforces authorization (**HIGH**).
- **CSRF Protection:** Verify `[ValidateAntiForgeryToken]` / `AutoValidateAntiforgeryTokenAttribute` on MVC forms and `.DisableAntiforgery()` is NOT added blindly on Minimal API form handlers without bearer-token-only auth (**MEDIUM–HIGH**).
- **Open Redirects & Mass Assignment:**
  - Verify `Redirect(...)` uses `Url.IsLocalUrl(returnUrl)` or `LocalRedirect(returnUrl)`.
  - Verify Controllers bind explicit request DTO `record` classes rather than EF Core domain entities (prevent `[Bind]` over-posting) (**HIGH**).
- **Cookies & Headers:** Confirm `CookiePolicyOptions` enforces `HttpOnly = true`, `Secure = CookieSecurePolicy.Always`, `SameSite = SameSiteMode.Lax/Strict`, and `DataProtection` keys are persisted & encrypted at rest across multi-instance deployments.
- **Kestrel Limits:** Audit `MaxRequestBodySize`, header limits, and rate limiting (`AddRateLimiter`).

### 7.2 Blazor (Server, WebAssembly, Static SSR) & Razor Audit
- **Raw HTML Rendering:** Flag `@((MarkupString)userInput)` and `@Html.Raw(userInput)` (**HIGH** XSS); sanitize via vetted HTML sanitizer (`HtmlSanitizer`) only when rich HTML is mandatory.
- **Blazor WASM Client Trust:** Verify security checks, role authorization, and secrets live exclusively on server APIs—never assume hidden WASM UI routes protect backend data (**HIGH**).
- **Blazor Server Circuit State:** Audit `@rendermode InteractiveServer` components for authorization re-verification inside stateful event callbacks and SignalR message size throttling (`MaximumReceiveMessageSize`).

---

## 8. ENTITY FRAMEWORK CORE, DAPPER & ADO.NET DATA ACCESS

**Parent Weakness Classes:** `Injection`

| Data Access API | Unsafe Pattern (Flag) | Safe Alternative | Severity |
| :--- | :--- | :--- | :--- |
| **EF Core Raw SQL** | `FromSqlRaw($"SELECT ... WHERE name = '{x}'")` or `ExecuteSqlRaw("..." + x)` | Use `FromSqlInterpolated($"... WHERE name = {x}")` (auto-parameterized!) or `SqlParameter` | **CRITICAL** |
| **ADO.NET** | `new SqlCommand("SELECT ... " + userInput, conn)` | `cmd.Parameters.Add("@p", SqlDbType.NVarChar, 100).Value = userInput` | **CRITICAL** |
| **Dapper** | `conn.Query($"SELECT * FROM Orders ORDER BY {sortCol}")` | Bind values via `@Param`; map dynamic column/sort names strictly via allowlist dictionary | **HIGH–CRITICAL** |
| **Connection Strings** | Plaintext DB passwords checked into `appsettings.json` | Managed Identity / Integrated Auth, Azure Key Vault, or `dotnet user-secrets` in dev | **HIGH** |

---

## 9. .NET AUDIT SUMMARY CHECKLIST

- [ ] `dotnet list package --vulnerable` clean; modern supported `.NET` LTS runtime configured.
- [ ] Zero `BinaryFormatter`, `TypeNameHandling != None`, or unvalidated `Type.GetType` / `Assembly.LoadFrom` sinks.
- [ ] `Path.Combine` replaced with canonical root-containment verification rejecting qualified roots & `:` ADS streams.
- [ ] `ProcessStartInfo` uses `UseShellExecute = false` + `ArgumentList`.
- [ ] DPAPI secrets scoped to `CurrentUser` (or server DataProtection with key encryption); `RandomNumberGenerator` used everywhere.
- [ ] EF Core/Dapper/ADO.NET SQL queries fully parameterized; ASP.NET middleware ordered cleanly with explicit DTOs and `[Authorize]`.
