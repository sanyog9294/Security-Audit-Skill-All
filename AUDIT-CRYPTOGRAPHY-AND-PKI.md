# AUDIT MODULE: CRYPTOGRAPHY, TLS & PKI ARCHITECTURE
### Defensive AI Agent Audit Manual for Transport Security, Key Management, PRNGs, Cryptographic Code & Post-Quantum Readiness

> **Audit Scope:** Read-only protocol/certificate inspection, configuration verification, and static cryptographic API review across TLS endpoints, PKI chains, data-at-rest encryption, password storage, CSPRNG usage, and Post-Quantum Cryptography (PQC) transition readiness.

---

## 0. TAXONOMY & SEVERITY MODEL

- **Parent Weakness Classes / Tactics:** `Cryptographic Failure`, `Insecure Configuration`, `Information Disclosure`, `Tampering`.
- **Qualitative Severity Tiers:**
  - **CRITICAL:** Unauthenticated transport of credentials/session tokens over cleartext, broken/custom cipher implementations, hard-coded production private keys, or disabled TLS certificate validation on security boundaries.
  - **HIGH:** Legacy TLS 1.0/1.1 or weak ciphers (`RC4`, `3DES`, `EXPORT`, `NULL`), unsalted/MD5/SHA-1 password hashing, ECB encryption mode, nonce reuse in AEAD/stream ciphers, or predictable PRNGs in token generation.
  - **MEDIUM:** Missing HSTS preloading, suboptimal RSA `<2048` / weak DH parameters, non-constant-time HMAC/token verification, or absence of crypto-agility / PQC inventory on long-lived secrets.
  - **LOW / INFORMATIONAL:** Missing OCSP stapling optimization or short-term key rotation automation enhancements.

---

## 1. TRANSPORT LAYER SECURITY (TLS) & PROTOCOL AUDIT

### 1.1 Read-Only Endpoint Diagnostic Commands
```sh
# Enumerate supported TLS versions, cipher suites, HSTS, and certificate validity
testssl.sh --warnings batch https://target.example.com:443
sslyze --regular target.example.com:443

# Quick OpenSSL check for TLS 1.3 and PQC hybrid key-exchange support
openssl s_client -connect target.example.com:443 -tls1_3 -brief
openssl s_client -connect target.example.com:443 -groups X25519MLKEM768 -brief
```

### 1.2 Protocol & Cipher Suite Baseline Matrix
| Parameter | Secure Baseline Requirement | Non-Compliant Condition (Flag) | Severity |
| :--- | :--- | :--- | :--- |
| **Protocol Versions** | TLS `1.3` preferred; TLS `1.2` permitted only with AEAD + PFS | SSLv2, SSLv3, TLS `1.0`, TLS `1.1` enabled | **HIGH** |
| **Cipher Suites** | TLS 1.3 AEAD suites; TLS 1.2 `ECDHE-*` with `AES_128_GCM` / `AES_256_GCM` / `CHACHA20_POLY1305` | `RC4`, `3DES`, `DES`, `NULL`, `EXPORT`, `ANON`, static RSA key exchange (non-PFS), CBC-SHA1 | **MEDIUM–HIGH** |
| **Transport Enforcement** | `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` | Plaintext HTTP accepting sensitive logins/APIs or missing `HSTS` | **MEDIUM–HIGH** |
| **Internal mTLS** | Mutual TLS (`client-cert` verification) between backend microservices, brokers & DBs | Unauthenticated internal plaintext or server-only TLS without client identity | **HIGH** |
| **Client Cert Validation** | Full X.509 chain, expiry, EKU, and SAN hostname validation enforced | Hostname verification disabled (`InsecureSkipVerify: true`, `verify=False`, `=> true`) | **CRITICAL** |

---

## 2. CERTIFICATE CHAIN & PKI LIFECYCLE AUDIT

Inspect served certificate chains and internal Private CAs (`openssl x509 -in cert.pem -noout -text`):
- **Key Algorithm & Strength:** RSA `>= 2048` bits (`3072`/`4096` for Root/Intermediate CAs), ECC `P-256`/`P-384` or `Ed25519`/`Ed448`. Reject RSA `< 2048` and custom unvetted curves (**HIGH**).
- **Signature Algorithm:** Must use `SHA-256`, `SHA-384`, or `SHA-512`; reject `MD5` or `SHA-1` leaf/intermediate signatures (**HIGH**).
- **Validity & Revocation:** Confirm leaf validity lifetimes conform to modern short-lived policy (`<= 398` days; ideally `< 90` days automated via ACME/SPIFFE), OCSP stapling is active, CRL/OCSP responders remain reachable, and Certificate Transparency SCTs are present for public CAs (**LOW–MEDIUM**).
- **Private Key Storage:** Confirm `.key` files carry `0600` root/service-only permissions (HSM/KMS-backed for CAs & code signing) and never exist in source control, container build layers, or world-readable backups (**CRITICAL**).

---

## 3. PASSWORD HASHING & KEY DERIVATION AUDIT

**Audit Rule:** User passwords and key-derived secrets MUST use memory-hard, salted Password-Based Key Derivation Functions with tuned work factors—never fast cryptographic hashes.

| Algorithm | Compliance Status | Required Minimum Parameters | Severity if Non-Compliant |
| :--- | :--- | :--- | :--- |
| **`Argon2id`** | **Recommended** | `memory >= 19 MiB` (or `46 MiB` / `64 MiB`), `iterations >= 2`, `parallelism = 1` (OWASP baseline), 16-byte CSPRNG salt | **MEDIUM** if below floor |
| **`scrypt`** | **Compliant** | `N >= 2^17` (or `2^16` constrained), `r = 8`, `p = 1`, unique 16-byte salt | **MEDIUM** |
| **`bcrypt`** | **Compliant** | `cost >= 10` (prefer `12`), pre-hash truncation `< 72` bytes guarded cleanly | **MEDIUM** |
| **`PBKDF2-HMAC-SHA256` / `SHA512`** | **Legacy-Acceptable** (FIPS contexts) | `>= 600,000` iterations (`SHA256`) / `>= 210,000` (`SHA512`), 16-byte random salt | **MEDIUM** |
| **`MD5` / `SHA-1` / Raw `SHA-256` / Plaintext** | **FORBIDDEN** | Unacceptable regardless of salt or pepper | **CRITICAL–HIGH** |

---

## 4. SYMMETRIC ENCRYPTION, NONCES & SECRET COMPARISON AUDIT

Inspect application source code for cryptographic API misuse:
- **Enforce Authenticated Encryption (AEAD):** Require `AES-256-GCM`, `ChaCha20-Poly1305`, or `AES-SIV` (`AES-GCM-SIV`). Reject `ECB` mode (**HIGH**), unauthenticated `CBC` without Encrypt-then-MAC HMAC-SHA256 verification (**HIGH** — padding oracle exposure), and `PKCS#1 v1.5` encryption padding where `RSA-OAEP-SHA256` is available (**HIGH**).
- **Nonce / IV Uniqueness:** Verify every encryption call generates a fresh 96-bit (`GCM`) or 192-bit (`XChaCha20`) CSPRNG nonce—or strictly monotonic counter under key-rotation caps—never hardcoded zero/static IVs or reused nonces across ciphertexts (**CRITICAL–HIGH**).
- **Hardcoded Secrets & Key Management:** Grep repositories for embedded symmetric keys, static JWT secrets, IV byte literals, and private PEM headers; require KMS / Envelope Encryption (DEK encrypted by rotated KEK).
- **Constant-Time Verification:** Flag standard equality operators (`==`, `===`, `.equals()`, `strcmp`) verifying HMACs, webhook signatures, password-reset tokens, or API digests (**MEDIUM**). Enforce constant-time helpers (`crypto.timingSafeEqual`, `hmac.compare_digest`, `subtle.ConstantTimeCompare`, `MessageDigest.isEqual`, `CryptographicOperations.FixedTimeEquals`).

---

## 5. RANDOMNESS (CSPRNG) AUDIT ACROSS RUNTIMES

Flag **CRITICAL–HIGH** wherever non-cryptographic PRNGs generate session IDs, OTPs, CSRF tokens, password resets, UUIDv1/v4-weak tokens, IVs, or cryptographic keys:

| Ecosystem | Vulnerable PRNG (Flag) | Required CSPRNG Alternative |
| :--- | :--- | :--- |
| **JavaScript / TypeScript** | `Math.random()` | `crypto.randomBytes()`, `crypto.randomUUID()`, Web Crypto `crypto.getRandomValues()` |
| **Python** | `random.random()`, `random.choice()`, `random.randint()` | `secrets.token_bytes()`, `secrets.token_urlsafe()`, `os.urandom()` |
| **Java / Kotlin** | `java.util.Random`, `Math.random()` | `java.security.SecureRandom` (`getInstanceStrong()` or OS default CSPRNG) |
| **C# / .NET** | `new System.Random()` | `System.Security.Cryptography.RandomNumberGenerator` |
| **Go** | `math/rand`, `math/rand/v2` | `crypto/rand` |
| **PHP** | `rand()`, `mt_rand()`, `uniqid()`, `str_shuffle()` | `random_bytes()`, `random_int()` |
| **Ruby** | `rand`, `Random.rand` | `SecureRandom.hex()`, `SecureRandom.random_bytes()` |
| **Rust / C / C++** | `rand::rngs::SmallRng`, C `rand()`/`srand()` | `rand::rngs::OsRng` / `getrandom`, OS CSPRNG (`BCryptGenRandom`, `getentropy()`, `arc4random_buf()`) |

---

## 6. POST-QUANTUM CRYPTOGRAPHY (PQC) READINESS AUDIT

Assess organizational resilience against **Harvest-Now, Decrypt-Later** threats on data requiring multi-year confidentiality:
1. **Cryptographic Inventory (CBOM):** Catalog all public-key algorithms (RSA, ECDH, ECDSA, EdDSA, DH) across TLS terminators, VPNs, code signing, data-at-rest wrapping, and HSMs.
2. **Crypto-Agility Check:** Verify cryptographic providers, key sizes, and protocol configurations are decoupled from hardcoded constants (database column widths, fixed-byte buffer assumptions) so key encapsulation and signatures can upgrade seamlessly without schema breakage (**MEDIUM** if brittle).
3. **NIST PQC Standard Alignment:** Verify migration roadmaps track **FIPS 203 (`ML-KEM`)** for hybrid key establishment (e.g., TLS 1.3 `X25519MLKEM768`), **FIPS 204 (`ML-DSA`)** and **FIPS 205 (`SLH-DSA`)** for digital signatures, and require `AES-256` + `SHA-384`/`SHA-512` for high-sensitivity symmetric/hash margins.

---

## 6B. COMPILER TIMING SIDE-CHANNELS, MEMORY ZEROIZATION & INDISTINGUISHABILITY DEFENCES

### 6B.1 Compiler-Induced Timing Side-Channels (`constant-time-analysis`)
*(Adapted from Trail of Bits `constant-time-analysis` — static compiler-output inspection without leaking secrets or live timing tests.)*
- **Why Source Review Alone Misses Timing Leaks:** Optimizing compilers turn constant-time-looking source expressions into variable-time hardware instructions or branches (`O0` vs `O2` vs `Os`/`Oz` across `x86_64` `IDIV` / `arm64` `SDIV` / `riscv64`). Strength reduction for constant divisors (`key / CONSTANT`) can silently vanish under `-Os`/`-Oz`.
- **What to Inspect Across Compilation Outputs:**
  - **C / C++ / Go / Rust / Swift:** Inspect emitted LLVM IR / assembly (`-S` / `go tool objdump`) for integer division/modulo (`/`, `%`), secret-dependent conditional branches (`cmov` regressions at lower opt levels), secret-indexed lookup tables (S-boxes), and variable-time encoding helpers inside `sign`, `verify`, `decrypt`, and `derive_key`.
  - **Managed / Interpreted Runtimes:** Audit JVM/Kotlin (`if_icmpeq`, `idiv`) and .NET CIL branches; in PHP inspect Zend opcodes (`VLD`), Ruby `YARV`, and JS/TS V8 named functions — remembering bytecode checks miss JIT-introduced timing variance (**flag cleanly as `needs_validation` if runtime profiling lies out of scope**).
  - **Fix Rule:** Prefer explicit bitwise masking and fixed-shape multiply-shift arithmetic over division, and verify emitted assembly across every shipped compiler + target arch + opt-level (`O0`..`Oz`).

### 6B.2 Secret Memory Zeroization Audit (`zeroize-audit`)
- **Compiler Dead-Store Elimination (DSE):** Standard `memset(key, 0, len)` before `free()` or stack return is routinely deleted by `-O1`/`-O2` compilers because the buffer is "dead" afterward (**HIGH**).
- **Safe Language Idioms & Traps:**
  - **C / C++:** Require `explicit_bzero`, `memset_s`, `SecureZeroMemory`, or `OPENSSL_cleanse`; audit LLVM IR/assembly across `-O0`/`-O1`/`-O2`, checking **error/early-return paths**, **stack spills / register retention**, and **loop unrolling** omissions.
  - **Rust:** Prefer `zeroize::ZeroizeOnDrop`; beware `Copy` structs, reallocating `Vec`/`String` copies leaving stale secret bytes in old heap chunks, and LLVM unwind/panic paths dropping copies unwiped.
  - **Go / JVM / Python:** Go GC can copy stack frames—zero `[]byte` explicitly with `runtime.KeepAlive(buf)`; in JVM/Python/`.NET`, avoid immutable `String` / `str` / `bytes` for keys and passwords (use `char[]`/`byte[]` or `bytearray`/`SecureString` pinned buffers wiped in `finally`).

### 6B.3 Indistinguishability & Decoy Response Defences
*(Adapted from Netresearch `indistinguishability-defences` — prevent silent lookup oracles on dummy/decoy records.)*
1. **Never Derive Published Shape From Published Bytes:** If an endpoint returns dummy IDs/records for nonexistent subjects, deriving length/shape/transport flags from leading bytes of the *published* dummy ID lets attackers distinguish decoys from real records in one request. Derive selectors and IDs independently using domain-separated HMAC labels (`label || "|selectors"` vs `label || "|id"`).
2. **Never Stretch Decoy Tokens Using Their Own Published Prefix:** Derive every output block independently from the secret key (`HMAC(key, label || block_idx)`), never chaining hashes over previously published output bytes.
3. **Verify Oracle Uniformity Against Unfixed Baseline:** Write differential verification reading endpoint responses purely from the caller's external view, and confirm the test fails against pre-fix code before accepting it.

---

## 7. CRYPTOGRAPHY & PKI AUDIT CHECKLIST

- [ ] TLS 1.2/1.3 only, AEAD+PFS ciphers active, legacy SSL/TLS/RC4/3DES/CBC-SHA1 disabled, HSTS enforced.
- [ ] Certificate validation strictly active everywhere (zero trust-all bypasses); keys `>= 2048`-bit RSA / `>= 256`-bit ECC with SHA-256+.
- [ ] Passwords hashed via `Argon2id` / `scrypt` / `bcrypt` / high-iteration `PBKDF2`; zero fast hashes.
- [ ] AEAD encryption (`AES-GCM`/`ChaCha20-Poly1305`) with unique CSPRNG nonces; zero ECB or static IVs.
- [ ] OS CSPRNG used for every token/secret; constant-time comparison applied to MAC/token checks; PQC/CBOM inventory tracked.
