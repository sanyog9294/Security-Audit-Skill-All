# AUDIT MODULE: WEB APPLICATIONS, APIS & EDGE INFRASTRUCTURE
### Strict Defensive AI Agent Audit Manual for Web Targets, REST/GraphQL/gRPC APIs, and Edge Proxies

> **Operational Mandate:** Perform strictly **defensive, non-destructive** security audits. Focus on architectural trust boundaries, unsafe API sinks, safe code alternatives, read-only configuration verification commands, and defense-in-depth remediation controls. Never execute destructive mutations, denial-of-service floods, or weaponized exploit payloads.

### Qualitative Severity Reference

| Severity Tier | Definition & Blast Radius |
| :--- | :--- |
| **CRITICAL** | Unauthenticated remote code execution, systemic authentication bypass, cross-tenant data compromise, or full administrative takeover. |
| **HIGH** | Authenticated privilege escalation, sensitive data/PII exposure, arbitrary internal network pivoting, or material financial/business-logic tampering. |
| **MEDIUM** | Conditional client-side execution, single-scope defense bypass requiring user interaction, or weak cryptographic/session hygiene. |
| **LOW** | Defense-in-depth gaps, minor information leakage, or missing hardening headers without an immediate exploit path. |
| **INFORMATIONAL** | Architectural observations, deprecated protocol warnings, or hygiene improvements with minimal direct security impact. |

---

## 1. PASSIVE RECON, HTTP SECURITY HEADERS & TLS BASELINE

**Parent Weakness Classes / Tactics:** `Security Misconfiguration`, `Initial Access`, `Exfiltration`  
**Typical Severity:** `INFORMATIONAL` to `HIGH` (depending on exposed endpoints or missing transport enforcement)

### 1.1 Read-Only Discovery & Architecture Profiling
Execute passive, read-only inspection commands against the target endpoint and local source tree:

```bash
# Inspect response headers, redirects, and server fingerprint leaks
curl -sSI https://target.example.com

# Check public discovery & security contact files (read-only)
curl -sS https://target.example.com/robots.txt
curl -sS https://target.example.com/sitemap.xml
curl -sS https://target.example.com/.well-known/security.txt

# Verify TLS handshake, negotiated protocol, cipher suite, and certificate chain
openssl s_client -connect target.example.com:443 -servername target.example.com -tls1_2 </dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code"
openssl s_client -connect target.example.com:443 -servername target.example.com -tls1_3 </dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return code"
```

- **White-Box Route & Schema Inventory:** Search local repositories for route declarations and exposed API specs:
  - Express / Node.js: `rg -n "app\.(get|post|put|patch|delete|use)|router\."`
  - Python (FastAPI / Flask / Django): `rg -n "@(app|router)\.|path\(|re_path\("`
  - Java Spring / Go / ASP.NET: `rg -n "@(RequestMapping|GetMapping|PostMapping)|http\.Handle|\[Http(Get|Post|Put|Delete)\]|Map(Get|Post)"`
  - Exposed API Specs: Verify whether `openapi.json`, `swagger.json`, `/swagger-ui`, or `/actuator` are intentionally public or inadvertently exposed in production.
- **Server Fingerprint Suppression:** Flag leaks in `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, and verbose proxy `Via` banners; strip them at the edge proxy or application middleware.

### 1.2 HTTP Security Headers Matrix

| Header | Required Defensive Baseline | Primary Mitigation Goal |
| :--- | :--- | :--- |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains; preload` | Prevents SSL stripping and plaintext HTTP downgrade. |
| `Content-Security-Policy` | `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'` | Restricts script/resource origins and framing surfaces. |
| `X-Content-Type-Options` | `nosniff` | Disables browser MIME-type sniffing on untrusted assets. |
| `X-Frame-Options` | `DENY` or `SAMEORIGIN` (legacy fallback to CSP `frame-ancestors`) | Mitigates clickjacking via unauthorized iframe embedding. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` or `no-referrer` | Prevents URL query tokens/PII from leaking in `Referer`. |
| `Permissions-Policy` | `geolocation=(), camera=(), microphone=(), payment=()` | Disables privileged browser hardware/sensor APIs by default. |
| `Cross-Origin-Opener-Policy` | `same-origin` | Isolates browsing context group against cross-origin window leaks. |
| `Cross-Origin-Embedder-Policy` | `require-corp` (or `credentialless` where compatible) | Enables cross-origin isolation for high-risk shared memory APIs. |
| `Cross-Origin-Resource-Policy` | `same-origin` or `same-site` | Blocks unauthorized cross-origin embedding of sensitive responses. |

### 1.3 TLS & Transport Baseline Checklist
- [ ] **Protocol Enforcement:** Support **TLS 1.2** and **TLS 1.3** exclusively; explicitly reject SSLv3, TLS 1.0, and TLS 1.1.
- [ ] **Cipher Hygiene:** Permit only forward-secret AEAD suites (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `ECDHE-*-AES*-GCM-SHA*`); disable RC4, 3DES, NULL, export ciphers, and static RSA key exchange.
- [ ] **Certificate & PKI Checks:** Verify valid CA chain, exact Subject Alternative Name (SAN) coverage, non-expired validity window, OCSP stapling enabled, and HTTP-to-HTTPS `301`/`308` permanent redirect on port 80.

---

## 2. INJECTION FLAWS (SQLi, NoSQLi, OS COMMAND, SSTI, XXE, LDAP/XPATH)

**Parent Weakness Classes / Tactics:** `Injection`, `Initial Access`, `Privilege Escalation`  
**Typical Severity:** `HIGH` to `CRITICAL`

### 2.1 Unsafe Sink -> Safe Replacement Reference

| Injection Class | Unsafe Sink Pattern (Flag in Audit) | Safe Replacement Pattern (Enforce) |
| :--- | :--- | :--- |
| **SQLi (Python)** | `cursor.execute(f"SELECT * FROM users WHERE id = {uid}")` | `cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))` |
| **SQLi (Node / Prisma)** | `prisma.$queryRawUnsafe(\`SELECT * FROM items WHERE k='${k}'\`)` | `prisma.$queryRaw\`SELECT * FROM items WHERE k=${k}\`` (tagged template) |
| **SQLi (Java JDBC)** | `stmt.executeQuery("SELECT * FROM orders WHERE id=" + id)` | `PreparedStatement ps = conn.prepareStatement("SELECT * FROM orders WHERE id=?"); ps.setString(1, id);` |
| **SQLi (PHP PDO / C#)** | `PDO::query("SELECT ... " . $id)` / `new SqlCommand("SELECT ... " + id)` | `$stmt = $pdo->prepare("SELECT ... WHERE id = :id");` / `cmd.Parameters.Add("@id", SqlDbType.Int).Value = id;` |
| **SQLi (Dynamic Identifiers)** | Interpolating user-controlled `sortBy` / `orderDir` in SQL | Map input through a strict static allowlist dictionary (`SORT_COLS.get(col, "created_at")`). |
| **NoSQLi (MongoDB)** | `db.users.findOne(req.body)` or `{ $where: userJs }` | Validate scalar types via Zod/Pydantic (`String(req.body.user)`), forbid `$`-prefixed keys, disable `$where`. |
| **OS Command (Python)** | `subprocess.run(f"convert {filename}", shell=True)` | `subprocess.run(["convert", validated_path], shell=False, check=True)` |
| **OS Command (Node.js)** | `child_process.exec(\`ping -c 1 ${host}\`)` | `child_process.execFile("/bin/ping", ["-c", "1", validatedHost])` |
| **OS Command (Java)** | `Runtime.getRuntime().exec("sh -c " + userCmd)` | `new ProcessBuilder(List.of("/usr/bin/tool", validatedArg)).start()` |
| **SSTI (Jinja2 / Twig / FreeMarker)** | `render_template_string(in)` / `createTemplate($in)` / `new Template(name, new StringReader(in), cfg)` | Load static template files (`render_template("view.html", data=in)`) with auto-escaping and sandboxed evaluation enabled. |
| **XXE (Java)** | `DocumentBuilderFactory.newInstance()` with default DTD settings | Set `disallow-doctype-decl=true`, `external-general-entities=false`, `setExpandEntityReferences(false)`, `ACCESS_EXTERNAL_DTD=""`. |
| **XXE (Python `lxml` / PHP)** | `lxml.etree.XMLParser()` defaults / `LIBXML_NOENT` flag | Set `resolve_entities=False, no_network=True, dtd_validation=False` (or use `defusedxml`); remove `LIBXML_NOENT`. |
| **LDAP / XPath** | `filter = "(uid=" + user + ")"` / `"//user[@name='" + u + "']"` | Escape per RFC 4515 (`ldap3.utils.conv.escape_filter_chars`) / bind XPath variables via `XPathVariableResolver`. |

### 2.2 Read-Only Verification Procedures
- **White-Box Sink Grep:** Search repositories for raw query builders, shell execution, dynamic template compilation, and permissive XML parser factories (`rg -n "queryRawUnsafe|Sequelize\.literal|FromSqlRaw|shell=True|render_template_string|LIBXML_NOENT|DocumentBuilderFactory"`).
- **SQL & NoSQL Verification:**
  - Inspect ORM usage for raw escape hatches (`raw()`, `extra()`, `Sequelize.literal()`, `FromSqlRaw()`, `$queryRawUnsafe`).
  - In authorized test environments, verify strict type rejection: submit non-numeric strings to integer ID parameters and JSON operator objects (`{"$ne": null}`) where scalar strings are expected; confirm `400 Bad Request` schema validation errors rather than database syntax traces or altered boolean record counts.
  - Perform read-only boolean differential checks in authorized staging by verifying whether benign equivalent conditions vs non-matching conditions produce consistent, error-free application handling without leaking SQL grammar errors.
- **OS Command & SSTI Verification:**
  - Trace every request input entering process spawners or template compilers.
  - For SSTI, confirm in authorized staging whether a benign arithmetic marker (e.g., `7*7` inside template braces) renders literally as text rather than evaluating to `49`.
- **XXE & LDAP/XPath Verification:**
  - Audit XML parser instantiation globally to confirm `DOCTYPE` declarations and external DTD/entity resolution are disabled prior to parsing.
  - Submit benign XML containing an unused `<!DOCTYPE>` header in authorized testing and verify the parser immediately rejects DTDs with a hard validation error.

---

## 3. ACCESS CONTROL (IDOR/BOLA, BFLA, MULTI-TENANT ISOLATION, PATH TRAVERSAL & SSRF)

**Parent Weakness Classes / Tactics:** `Broken Access Control`, `Privilege Escalation`, `Server-Side Request Forgery`  
**Typical Severity:** `HIGH` to `CRITICAL`

### 3.1 Object-Level Authorization (IDOR / BOLA)
- **Audit Pattern:** Identify resource paths or payloads accepting object identifiers (`/api/v1/invoices/{id}`, `?accountId=`).
- **Verification Protocol:**
  1. Authenticate as **User A** (low privilege, Tenant 1) and retrieve User A's resource (`200 OK`).
  2. Authenticate as **User B** (low privilege, Tenant 1 or Tenant 2) and request the identical identifier belonging to User A.
  3. Confirm the server returns `403 Forbidden` or `404 Not Found` rather than `200 OK` with User A's record.
- **Remediation:** Enforce ownership predicates directly inside the repository/ORM query (`WHERE id = :id AND owner_id = :session_user_id`), and pair with non-sequential UUIDv4/ULID identifiers.

### 3.2 Function-Level Authorization (BFLA)
- **Audit Pattern:** Verify whether administrative actions (`POST /api/admin/*`, `DELETE /api/users/*`, `PATCH /api/roles`, or alternate HTTP methods `PUT`/`PATCH`/`DELETE` on user endpoints) validate caller role/capability server-side.
- **Remediation:** Apply deny-by-default authorization middleware/decorators on every controller or route group; check explicit role/permission claims rather than relying on UI menu hiding or client flags.

### 3.3 Multi-Tenant Isolation Audit
- **Trust Boundary Rule:** `tenant_id` / `org_id` MUST be extracted exclusively from the verified server-side session or signed identity token—never from client headers (`X-Tenant-ID`), query parameters, or JSON body fields.
- **Verification Checklist:**
  - [ ] Database queries filter by `tenant_id` (enforced via PostgreSQL Row-Level Security or mandatory ORM tenant scopes).
  - [ ] Shared caches (Redis keys), background job payloads, search indexes, and object storage prefixes (`s3://bucket/{tenant_id}/...`) include the verified tenant identifier.
  - [ ] Bulk export, webhook, and reporting endpoints enforce tenant scoping identically to interactive CRUD APIs.

### 3.4 Path Traversal & File Reference Containment

| Unsafe Sink | Safe Replacement |
| :--- | :--- |
| `open(os.path.join(UPLOAD_DIR, req.args["file"]))` | Map opaque file IDs via DB lookup, or verify canonical prefix containment: `target = Path(BASE, name).resolve(); assert target.is_relative_to(BASE.resolve())`. |
| `res.sendFile(path.join(__dirname, "files", req.params.name))` | `const safe = path.basename(req.params.name);` then validate `path.resolve(ROOT, safe).startsWith(ROOT + path.sep)`. |

### 3.5 Server-Side Request Forgery (SSRF) & Egress Trust Boundaries
*(Preserved & Hardened from Core Egress Checks)*
- **Unsafe Sinks:** `requests.get(url)`, `urllib.request.urlopen(url)`, `fetch(url)`, `axios.get(url)`, `HttpClient.send()`, `curl_exec()` accepting user-controlled URLs (`?webhook=`, `?avatarUrl=`, `?feed=`, PDF/HTML renderers).
- **Read-Only Audit Checks:**
  - Verify whether URL parameters restrict schemes solely to `https:` (rejecting `http:`, `file:`, `gopher:`, `ftp:`, `dict:`).
  - Confirm outbound fetchers resolve DNS immediately before connecting and reject loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), and carrier-grade NAT (`100.64.0.0/10`)—re-validating across any followed HTTP redirects or disabling redirects altogether.
  - Inspect cloud instance configuration to confirm **IMDSv2** (`HttpTokens: required`) or equivalent metadata header enforcement is active on compute workloads.

---

## 4. AUTH, SESSION, JWT & SAML SECURITY AUDIT

**Parent Weakness Classes / Tactics:** `Authentication Failure`, `Cryptographic Failure`, `Privilege Escalation`  
**Typical Severity:** `HIGH` to `CRITICAL`

### 4.1 Session Management & Cookie Flags
- **Cookie Verification (`Set-Cookie`):**
  - [ ] `HttpOnly` set on all session/refresh cookies (blocks client-side JS access).
  - [ ] `Secure` set on all sensitive cookies (prevents cleartext HTTP transmission).
  - [ ] `SameSite=Lax` or `SameSite=Strict` configured for CSRF resilience (`SameSite=None` only when strictly required and paired with anti-CSRF tokens).
  - [ ] `__Host-` prefix applied where applicable (`Secure`, `Path=/`, no `Domain` attribute).
- **Lifecycle Controls:** Regenerate session IDs immediately upon login and privilege elevation; enforce server-side session revocation on logout, password change, and MFA disablement; set strict idle and absolute expirations.

### 4.2 JSON Web Token (JWT) Audit
- **Verification Checklist:**
  - [ ] **Algorithm Pinning:** Server explicitly sets an allowlist of expected algorithms (`algorithms=["RS256"]` or `["EdDSA"]`) in verification options—never trusting the token's unverified `alg` header.
  - [ ] **`alg: none` Rejection:** Verify unsigned tokens with `"alg": "none"` and empty signatures are universally rejected (`401 Unauthorized`).
  - [ ] **Key Confusion Prevention:** Never pass an RSA/ECDSA public key string into an HMAC verification function; enforce key-type matching (`kty` == `RSA`/`OKP`).
  - [ ] **Header `kid` / `jku` / `x5u` Isolation:** Reject inline `jwk`, remote `jku`, and `x5u` headers in untrusted tokens; map `kid` strictly via an in-memory map of pre-trusted JWKS keys (never file paths or SQL queries).
  - [ ] **Claim & Secret Validation:** Validate `exp`, `nbf`, `iss`, and `aud`; rotate signing keys via versioned JWKS; verify HMAC secrets use ≥256-bit cryptographically random entropy (no hardcoded defaults).

```python
# UNSAFE: Trusting header algorithm or skipping audience/expiration verification
jwt.decode(token, PUBLIC_KEY, options={"verify_signature": False})

# SAFE: Explicit asymmetric algorithm allowlist + strict claims validation
jwt.decode(
    token,
    TRUSTED_RSA_PUBLIC_KEY,
    algorithms=["RS256"],
    audience="https://api.target.example.com",
    issuer="https://auth.target.example.com",
    options={"require": ["exp", "iss", "aud", "sub"]},
)
```

### 4.3 SAML 2.0 Security Audit
- **XML Canonicalization & Signature Scope:**
  - [ ] Verify XML Signature validation executes **before** XPath/DOM extraction of `<NameID>` or `<Attribute>` elements, using **Exclusive XML Canonicalization (`xml-exc-c14n#`)**.
  - [ ] Confirm the signed reference URI explicitly covers the exact `<Assertion>` or `<Response>` element consumed by the application (preventing XML Signature Wrapping).
  - [ ] **Single-Assertion & Comment Hygiene:** Reject responses containing multiple `<Assertion>` blocks or unsigned assertions; strip/reject XML comments inside `<NameID>` before normalizing identity strings.
  - [ ] **Assertion Claim Validation:** Strictly verify `Issuer`, `AudienceRestriction`, `Recipient`, `InResponseTo` (against pending SP request ID), `NotBefore` / `NotOnOrAfter` clock-skew bounds, and store assertion `ID` values in a replay cache until expiration.

---

## 5. FILE UPLOAD & MEDIA PROCESSING AUDIT

**Parent Weakness Classes / Tactics:** `Insecure Design`, `Security Misconfiguration`, `Broken Access Control`  
**Typical Severity:** `HIGH` to `CRITICAL`

### 5.1 Upload Pipeline Defense Matrix

| Pipeline Stage | Audit Requirement & Unsafe Anti-Pattern | Required Remediation Control |
| :--- | :--- | :--- |
| **Type Verification** | Flag reliance on client `Content-Type` header or filename extension alone. | Inspect server-side magic bytes (`python-magic`, `file-type`, Apache Tika) against a strict allowlist (e.g., PNG/JPEG/PDF only); exclude active markup (`SVG`, `HTML`, `XML`) unless sanitized or sandboxed. |
| **Filename & Storage** | Flag saving files under user-supplied names or inside static webroot (`/var/www/public/uploads`). | Generate server-side UUIDv4 filenames; store outside executable webroot or in private cloud object storage (S3/GCS with public ACL disabled). |
| **Download Serving** | Flag serving user uploads inline on the primary application domain. | Serve from an isolated cookieless sandbox domain (`usercontent.example-cdn.com`) with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`. |
| **Media & EXIF Hygiene** | Flag storing raw uploaded images containing embedded GPS/EXIF metadata or polyglot trailers. | Decode and re-encode images server-side via Pillow, `libvips`, or `sharp` to strip EXIF/XMP metadata and normalize pixel buffers. |
| **Archive Extraction** | Flag `zipfile.extractall()` / `tarfile.extractall()` or unguarded path concatenation (`Zip Slip`). | Canonicalize every member path and assert `resolved.is_relative_to(dest_dir)`; block symlinks/hardlinks; enforce maximum entry count and decompressed byte limits. |

```python
# SAFE: Zip extraction with Zip Slip path containment and decompression ratio guard
def safe_extract_zip(zip_path: Path, dest_dir: Path, max_bytes: int = 50_000_000) -> None:
    base = dest_dir.resolve()
    total_size = 0
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("Symlink entries are prohibited")
            target = (base / info.filename).resolve()
            if not target.is_relative_to(base):
                raise ValueError("Path traversal detected in archive entry")
            total_size += info.file_size
            if total_size > max_bytes:
                raise ValueError("Archive exceeds maximum uncompressed size limit")
        zf.extractall(base)
```

---

## 6. HTTP REQUEST DESYNCHRONIZATION & PROXY ALIGNMENT AUDIT

**Parent Weakness Classes / Tactics:** `Security Misconfiguration`, `Insecure Design`, `Defense Evasion`  
**Typical Severity:** `HIGH` to `CRITICAL`

### 6.1 Proxy-to-Origin Framing Alignment Checks
- **Protocol Downgrade Inspection:** Identify multi-tier architectures where an edge CDN/load balancer terminates **HTTP/2** (or HTTP/3) and downgrades requests to **HTTP/1.1** toward backend origins.
- **Ambiguous Framing Rejection:**
  - [ ] Verify edge proxies and origin servers strictly reject requests containing **both** `Content-Length` and `Transfer-Encoding` (`400 Bad Request`).
  - [ ] Verify duplicate `Content-Length` headers, malformed `Transfer-Encoding` tokens (whitespace padding, obs-fold line continuations, non-standard capitalization/chunk extensions), and bare `\n` / `\r` line endings are rejected per **RFC 9110** and **RFC 9112**.
  - [ ] Verify backend keep-alive connection pooling is disabled for mismatched HTTP/2-to-HTTP/1.1 hops, OR upgrade upstream proxy-to-origin links to end-to-end **HTTP/2**.

### 6.2 Read-Only Configuration Inspection Commands

```bash
# Audit Nginx / HAProxy / Envoy proxy configs for HTTP/2 upstream & header validation
rg -n "proxy_http_version|underscores_in_headers|ignore_invalid_headers|chunked_transfer_encoding" /etc/nginx/
rg -n "option http-use-htx|tune\.h2|http-request deny" /etc/haproxy/
rg -n "http2_protocol_options|headers_with_underscores_action|stream_error_on_invalid_http_messaging" /etc/envoy/
```

- **Remediation Controls:** Enable Envoy `REJECT_REQUEST` on invalid HTTP messaging and header underscores; use HAProxy HTX strict HTTP parsing; configure AWS ALB/CloudFront `desync_mitigation_mode = strictest`; ensure reverse proxies drop ambiguous hop-by-hop headers before forwarding.

---

## 7. RACE CONDITION & CONCURRENCY / TOCTOU AUDIT

**Parent Weakness Classes / Tactics:** `Insecure Design`, `Broken Access Control`, `Impact`  
**Typical Severity:** `MEDIUM` to `CRITICAL` (High/Critical on financial, quota, or auth state)

### 7.1 High-Risk Concurrency Surfaces
Audit every multi-step **Read -> Validate -> Mutate** workflow for Time-of-Check to Time-of-Use (TOCTOU) gaps:
- Financial transfers, wallet withdrawals, and refund issuance.
- Single-use coupon, referral credit, and gift card redemptions.
- Login, OTP, and MFA failed-attempt lockouts (read counter, increment separately).
- Email verification, password reset token consumption, and invite acceptance.
- Temporary file creation or file-permission checks prior to I/O.

### 7.2 Unsafe Check-Then-Act -> Atomic Safe Patterns

| Surface | Unsafe Non-Atomic Pattern | Safe Atomic Remediation |
| :--- | :--- | :--- |
| **Balance / Quota** | `bal = SELECT balance ...; if bal >= amt: UPDATE balance = bal - amt` | Single atomic conditional SQL: `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance;` |
| **Multi-Table Workflow** | Reading state in app memory, modifying across 2–3 queries without locks | Wrap in `SERIALIZABLE` transaction or acquire pessimistic row lock (`SELECT ... FOR UPDATE`) before validation. |
| **Optimistic CAS** | Blind `UPDATE orders SET status = 'PAID' WHERE id = ?` | Versioned compare-and-set: `UPDATE orders SET status = 'PAID', version = version + 1 WHERE id = ? AND status = 'PENDING' AND version = ?`. |
| **API Retries / Double Spend** | Re-executing `POST /transfers` on concurrent client retries | Require client `Idempotency-Key` backed by a `UNIQUE` DB constraint on `(user_id, idempotency_key)` storing first outcome. |
| **Rate / MFA Counters** | `count = redis.get(k); if count < 5: redis.set(k, count+1)` | Atomic `INCR` + `EXPIRE` inside a single Redis Lua script returning the updated count. |
| **Temp File TOCTOU** | `if not os.path.exists(p): open(p, "w")` | Use `tempfile.NamedTemporaryFile(dir=safe_dir, delete=False)` or `os.open(p, os.O_CREAT \| os.O_EXCL \| os.O_WRONLY, 0o600)`. |

---

## 8. GRAPHQL API SECURITY AUDIT

**Parent Weakness Classes / Tactics:** `Broken Access Control`, `Security Misconfiguration`, `Insecure Design`  
**Typical Severity:** `MEDIUM` to `HIGH`

### 8.1 Production Hardening Checklist
- [ ] **Introspection Disabled:** Verify `{ __schema { types { name } } }` and `{ __type(name: "User") { fields { name } } }` are rejected in production (`introspection: false`), and GraphiQL / Apollo Sandbox UIs are disabled outside dev.
- [ ] **Field Suggestions Suppressed:** Disable auto-suggestion hints ("Did you mean ...") in production error formatters if schema topology is sensitive.
- [ ] **Depth & Complexity Bounding:** Enforce query depth limits (e.g., `maxDepth <= 8–10`) and weighted query complexity/cost calculation (`graphql-depth-limit`, `graphql-validation-complexity`) to block circular self-referencing nested queries (`author -> posts -> author -> ...`).
- [ ] **Batching & Alias Caps:** Restrict or disable JSON query arrays (`[{query: ...}, ...]`) and cap maximum field aliases per operation (`maxAliases`) to prevent single-request brute-force or amplification.
- [ ] **Pagination Bounds:** Require bounded `first`/`last`/`limit` arguments (e.g., max `100` items per connection) across all list resolvers.
- [ ] **Resolver-Level Authorization:** Enforce object- and field-level permissions inside every resolver or domain service—never assume route-level auth middleware on `/graphql` protects individual nested types or sensitive fields (`user.ssn`, `order.internalNotes`).
- [ ] **Persisted Queries:** For first-party SPAs/mobile clients, enforce Allowlisted Persisted Queries (APQ with strict registry mode) so arbitrary ad-hoc queries are rejected at the gateway.

---

## 9. GRPC & WEBSOCKET SECURITY AUDIT

**Parent Weakness Classes / Tactics:** `Broken Access Control`, `Security Misconfiguration`, `Authentication Failure`  
**Typical Severity:** `MEDIUM` to `HIGH`

### 9.1 gRPC Security Audit
- **Reflection Service Exposure:** Verify `grpc.reflection.v1` / `v1alpha` is disabled in production builds (read-only check: `grpcurl -plaintext` / `grpcurl` `list` must fail with `Unimplemented` or `PermissionDenied`).
- **Transport & East-West Identity:** Enforce **TLS** on external gRPC endpoints and **mTLS** with SPIFFE/workload certificates between internal microservices—reject plaintext `InsecureChannelCredentials` in production.
- **Per-RPC Interceptors:** Confirm every unary and streaming RPC passes through server authentication/authorization interceptors validating token claims and method-level ACLs (`grpc.UnaryServerInterceptor`, `grpc.StreamServerInterceptor`).
- **Protobuf Bounds & Message Caps:** Enforce strict schema validation (`protovalidate` / `protoc-gen-validate`) on string lengths, repeated field counts, and numeric ranges; set explicit `MaxRecvMsgSize` and RPC deadlines/timeouts.

### 9.2 WebSocket Security Audit
- **Origin Header Validation (CSWSH Prevention):** Inspect the HTTP `Upgrade: websocket` handshake handler to confirm strict allowlist matching of the `Origin` header (`origin === "https://app.example.com"`). Never skip `Origin` checks when cookie authentication is used (Cross-Site WebSocket Hijacking).
- **Handshake Auth Binding:** Prefer short-lived, single-use connection tickets or explicit CSRF tokens bound to the session alongside `SameSite` cookies during upgrade.
- **Per-Message Authorization & Lifecycle:** Re-validate caller permissions and session revocation state on incoming message frames (not solely at initial socket connect), since long-lived sockets outlive session logouts or role downgrades.
- **Message Framing Controls:** Bound maximum frame/payload sizes (`maxPayload`), parse JSON strictly, and apply per-connection and per-user message rate limits.

---

## 10. OAUTH 2.0 / 2.1 & OIDC AUDIT

**Parent Weakness Classes / Tactics:** `Authentication Failure`, `Broken Access Control`, `Credential Access`  
**Typical Severity:** `HIGH` to `CRITICAL`

### 10.1 Protocol & Token Validation Checklist
- [ ] **Mandatory PKCE (`S256`):** Enforce Proof Key for Code Exchange (`code_challenge_method=S256`) on all authorization code clients; reject `plain` code challenge methods and non-PKCE downgrades.
- [ ] **Legacy Flow Removal:** Disable Implicit Grant (`response_type=token`, `id_token token`) and Resource Owner Password Credentials (`grant_type=password`).
- [ ] **CSRF `state` & OIDC `nonce`:** Generate high-entropy cryptographic `state` and `nonce` values bound to an `HttpOnly`, `SameSite` client session cookie; reject callbacks lacking exact match.
- [ ] **Exact `redirect_uri` Matching:** Validate `redirect_uri` using exact string equality against pre-registered URIs—prohibit wildcards (`https://*.example.com/*`), open-redirect endpoints on allowed domains, and path-prefix matching.
- [ ] **Refresh Token Protection:** Enforce sender-constrained tokens (**DPoP** or **mTLS**) where supported, or single-use **Refresh Token Rotation** with automatic token-family revocation upon reuse detection.
- [ ] **ID Token Verification:** Verify signature via provider JWKS, and strictly check `iss`, `aud` (matching client ID), `azp` (when multiple audiences exist), `exp`, `iat`, and `nonce`.
- [ ] **Device Authorization Grant (`RFC 8628`):** Where device-code flows are enabled, verify the user verification UI displays the requesting application name, origin IP/geolocation context, and explicit phishing warnings against entering codes provided by third parties; enforce strict polling intervals (`slow_down`) and short code TTLs (`<= 10 min`).

---

## 11. HOST HEADER, CACHE POISONING & WEB CACHE DECEPTION AUDIT

**Parent Weakness Classes / Tactics:** `Security Misconfiguration`, `Insecure Design`, `Exfiltration`  
**Typical Severity:** `MEDIUM` to `HIGH`

### 11.1 Host Header Trust & Link Generation
- **Audit Target:** Search codebase and server configs for `req.headers.host`, `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, and `X-Original-URL` feeding password-reset links, magic links, OAuth callback URLs, or `<script src>` paths.
- **Remediation:**
  - Pin canonical application origin (`APP_BASE_URL=https://app.example.com`) from trusted server configuration—never construct security-sensitive links from request `Host` headers.
  - Enforce strict server-level `VirtualHost` / `ALLOWED_HOSTS` / `server_name` allowlists returning `400` or `421` for unrecognized `Host` values.

### 11.2 Web Cache Poisoning Audit
- **Audit Procedure:** Compare CDN/proxy cache keys (`Host + URI + Query`) against headers or parameters that dynamically modify application output:
  - Unkeyed headers: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`.
  - Unkeyed query parameters (marketing trackers `utm_*`, `fbclid`) when CDN strips them from the cache key before forwarding to the origin.
- **Remediation:** Strip untrusted forwarding headers at the edge CDN/WAF; ensure any header influencing response representation is either ignored or explicitly included in `Vary` / cache keys; avoid reflecting query parameters in cached HTML/redirects.

### 11.3 Web Cache Deception Audit
- **Audit Procedure:** Test path-normalization alignment between CDN caching rules and origin routing:
  - Confirm authenticated endpoints (e.g., `/api/me`, `/account/settings`) do not match origin wildcard routes when suffixed with static-looking segments (`/account/settings/nonexistent.css`) that could trigger CDN extension-based caching.
- **Remediation:**
  - Emit `Cache-Control: private, no-store` on every authenticated or user-specific response.
  - Configure CDN rules to cache strictly by explicit static path prefixes (`/assets/*`) AND valid static `Content-Type` headers—never by URL file extension alone.
  - Reject ambiguous path suffixes on API/application routes with strict `404 Not Found` at the origin.

---

## 12. MASS ASSIGNMENT / OVER-POSTING AUDIT

**Parent Weakness Classes / Tactics:** `Broken Access Control`, `Privilege Escalation`  
**Typical Severity:** `HIGH` to `CRITICAL`

### 12.1 Unsafe Model Binding -> Explicit DTO / Allowlist Patterns

| Framework | Unsafe Mass Assignment Pattern | Safe Explicit Allowlist / DTO Pattern |
| :--- | :--- | :--- |
| **Express / NestJS** | `await User.update(req.body, { where: { id } })` | Validate through Zod `.pick({...})` or NestJS `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })`. |
| **FastAPI / SQLAlchemy** | `db.query(User).filter(...).update(payload.dict())` | Bind dedicated `UserUpdateSchema` (excluding `role`, `is_admin`, `tenant_id`) and copy fields explicitly. |
| **Ruby on Rails** | `User.create(params[:user])` or `permit!` | `params.require(:user).permit(:display_name, :email)` (never permit `:role`, `:admin`, `:account_id`). |
| **Django / DRF** | `Meta: fields = '__all__'` in `ModelSerializer` | Define explicit `fields = ['display_name', 'bio']` and mark sensitive fields `read_only_fields`. |
| **Java Spring Boot** | `@PostMapping` binding request directly to JPA `@Entity User` | Accept an immutable DTO `record UpdateProfileDto(String displayName)` or configure `@InitBinder` `setAllowedFields(...)`. |
| **ASP.NET Core** | `public async Task<IActionResult> Edit(UserEntity model)` | Accept explicit `UpdateProfileRequest` DTO/ViewModel or apply `[Bind("DisplayName,Email")]`; validate `ModelState`. |

- **Audit Checklist:** Inspect every `create`/`update`/`patch` controller touching fields such as `role`, `roles`, `isAdmin`, `isVerified`, `planTier`, `credits`, `balance`, `tenantId`, or `ownerId`.

---

## 13. SUBDOMAIN TAKEOVER & DNS HYGIENE AUDIT

**Parent Weakness Classes / Tactics:** `Security Misconfiguration`, `Initial Access`, `Impact`  
**Typical Severity:** `MEDIUM` to `HIGH`

### 13.1 Read-Only DNS & Cloud Lifecycle Verification
```bash
# Audit DNS CNAME, A/AAAA, NS, MX, and CAA records (read-only)
dig +short CNAME sub.target.example.com
dig +short A sub.target.example.com
dig +short CAA target.example.com
dig +dnssec target.example.com
```

- **Dangling Record Surfaces to Audit:**
  - `CNAME` records pointing to deprovisioned S3 buckets (`*.s3.amazonaws.com`), Azure App Services / Blob / Traffic Manager (`*.azurewebsites.net`, `*.trafficmanager.net`), CloudFront distributions, GitHub Pages (`*.github.io`), Heroku, Fastly, or Netlify/Vercel projects returning unclaimed-host responses.
  - Dangling `NS` delegations pointing to expired DNS zones, or stale `A`/`AAAA` records pointing to released elastic/ephemeral cloud IPs.
- **Remediation & Lifecycle Controls:**
  - [ ] Enforce Infrastructure-as-Code decommissioning order: **remove DNS records first**, then delete the target cloud bucket, app, or IP allocation.
  - [ ] Configure DNS **CAA** records restricting certificate issuance to authorized Certificate Authorities only.
  - [ ] Enable **DNSSEC** and audit wildcard records (`*.example.com`) to prevent unintended subdomain resolution.

---

## 14. BUSINESS LOGIC & STATE MACHINE INTEGRITY AUDIT

**Parent Weakness Classes / Tactics:** `Insecure Design`, `Broken Access Control`, `Impact`  
**Typical Severity:** `MEDIUM` to `CRITICAL`

### 14.1 Domain Logic Verification Checklist
- [ ] **Authoritative Server Calculation:** Verify prices, unit rates, taxes, shipping fees, coupon discounts, and currency conversions are computed exclusively server-side from authoritative catalog records—never trust client-supplied `price`, `total`, `discountRate`, or `fee` fields.
- [ ] **Tamper-Proof Workflow State:** Store multi-step state (checkout step, KYC verification status, MFA completion state) inside server-side session/database records or signed/encrypted tokens—never rely on hidden form fields, unsigned cookies, or query parameters (`?step=confirm`, `?mfaPassed=true`).
- [ ] **Monotonic State Machine Transitions:** Enforce an explicit allowed-transition map on the server (e.g., `CREATED -> AUTHORIZED -> CAPTURED -> REFUNDED`), rejecting backward transitions, skipped states, or duplicate completion events.
- [ ] **Numeric & Boundary Invariants:** Enforce strict positive domain validation (`quantity >= 1`, `quantity <= MAX_CART_QTY`, integer currency minor units/cents or fixed-point `Decimal` math) to prevent negative-quantity credits, rounding-to-zero micro-transactions, and integer overflow.
- [ ] **Threshold & Approval Controls:** Verify cumulative limits (daily transfer caps, refund amounts never exceeding original captured payment, single-use promo eligibility across account aliases).

---

## 15. API RATE LIMITING, BRUTE-FORCE & BOT RESILIENCE AUDIT

**Parent Weakness Classes / Tactics:** `Insecure Design`, `Authentication Failure`, `Impact`  
**Typical Severity:** `MEDIUM` to `HIGH`

### 15.1 Throttling & Identity Extraction Controls
- **Trusted Proxy IP Extraction:**
  - Verify the application and gateway parse `X-Forwarded-For` from the **rightmost untrusted hop** using an explicit trusted proxy CIDR/hop-count (`app.set("trust proxy", 1)` in Express; `real_ip_header X-Forwarded-For` + `set_real_ip_from` in Nginx; `xff_num_trusted_hops` in Envoy).
  - Never allow clients to override rate-limit identity using arbitrary `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, or `True-Client-IP` headers from untrusted internet peers.
- **Pre-Throttle Route Normalization:** Normalize case, trailing slashes, URL-encoded path segments, dot segments, and HTTP method-override headers (`X-HTTP-Method-Override`) **before** matching rate-limit policy keys.
- **Distributed Atomic Store:** Back rate limiters with an atomic centralized store (Redis token-bucket or sliding-window log) rather than per-pod in-memory maps that scale linearly with worker replicas.
- **Multi-Dimensional Keying:** Enforce independent quotas by **IP**, **account/email/username**, **tenant ID**, and **API key** on high-risk endpoints (login, OTP/MFA verification, password reset, registration, and heavy export/search routes).
- **Safe Failure Mode:** Verify authentication and OTP verification endpoints fail closed (or escalate to step-up challenge/temporary lock) if the rate-limit store becomes unreachable.

---

## 16. CLIENT-SIDE SECURITY: XSS, CSP, CORS, `postMessage`, DOM CLOBBERING & SERVICE WORKERS

**Parent Weakness Classes / Tactics:** `Injection`, `Security Misconfiguration`, `Broken Access Control`  
**Typical Severity:** `MEDIUM` to `HIGH`

### 16.1 Cross-Site Scripting (XSS) & Safe DOM Sinks

| Unsafe Client Sink | Safe Replacement Control |
| :--- | :--- |
| `el.innerHTML = userStr` / `el.outerHTML = ...` | `el.textContent = userStr`, or `el.innerHTML = DOMPurify.sanitize(userStr)` when rich HTML is explicitly required. |
| `document.write(...)` / `eval(...)` / `new Function(...)` | Replace with safe DOM node creation (`document.createElement` + `textContent`) and structured JSON parsing (`JSON.parse`). |
| React `dangerouslySetInnerHTML` / Vue `v-html` / Angular `bypassSecurityTrustHtml` | Rely on default framework JSX/template text binding; sanitize strictly with `DOMPurify` + Trusted Types if HTML rendering is mandatory. |
| `a.href = userUrl` / `window.location = userUrl` | Parse via `new URL(userUrl, origin)` and strictly assert `parsed.protocol === "https:" \|\| parsed.protocol === "http:"` (rejecting `javascript:` / `data:` / `vbscript:`). |

- **Safe Verification:** Inspect responses in authorized testing to verify HTML/attribute/JS metacharacters (`<`, `>`, `"`, `'`) in benign canary inputs are contextually encoded rather than rendered as unescaped markup.

### 16.2 Content Security Policy (CSP) Hardening
- [ ] Eliminate `'unsafe-inline'`, `'unsafe-eval'`, `data:`, and broad `*` wildcards in `script-src` and `default-src`.
- [ ] Adopt cryptographic per-response nonces (`script-src 'nonce-<random>' 'strict-dynamic'`) or SHA-256 hashes.
- [ ] Enforce `object-src 'none'`, `base-uri 'self'`, `frame-ancestors 'none'` (or explicit parent allowlist), and `require-trusted-types-for 'script'` for DOM sink protection.

### 16.3 Cross-Origin Resource Sharing (CORS) Audit
- **Read-Only Header Check:**
  ```bash
  curl -sSI -H "Origin: https://untrusted.example" https://target.example.com/api/me
  curl -sSI -H "Origin: null" https://target.example.com/api/me
  ```
- **Failure Conditions:**
  - Flag dynamic reflection of arbitrary `Origin` headers paired with `Access-Control-Allow-Credentials: true`.
  - Flag trusting `Origin: null` (reachable from sandboxed iframes and local files).
  - Flag flawed regex/substring origin checks (e.g., `origin.endsWith("example.com")` or missing dot/anchor boundaries).
- **Remediation:** Validate `Origin` against an exact set of static, normalized HTTPS origins (`ALLOWED_ORIGINS.has(origin)`); omit `Access-Control-Allow-Credentials` on public unauthenticated endpoints.

### 16.4 `window.postMessage` Audit
- **Sender Verification:** Every `window.addEventListener("message", handler)` MUST check `event.origin === "https://trusted-partner.example"` (exact origin comparison—never substring checks) and validate `event.data` schema before acting.
- **Outbound Target Scoping:** Calls to `targetWindow.postMessage(payload, targetOrigin)` MUST specify an exact HTTPS origin rather than `"*"` whenever sensitive tokens or user state are transmitted.

### 16.5 DOM Clobbering & Client Prototype Hygiene
- **Audit Target:** Identify client scripts reading unguarded globals (`window.appConfig`, `document.currentForm`, `window.isDebug`) that HTML elements with matching `id` or `name` attributes can shadow inside user-authored HTML/Markdown.
- **Remediation:** Store application configuration in frozen module-scoped constants (`Object.freeze(...)`), sanitize user HTML with `DOMPurify` (`SANITIZE_DOM: true`, `SANITIZE_NAMED_PROPS: true`), and check object keys safely using `Object.hasOwn(obj, key)` rather than prototype lookups.

### 16.6 Service Worker Hygiene
- [ ] Register Service Workers with the narrowest possible path `scope` (e.g., `/app/` rather than `/`) and never derive script URLs or `importScripts()` targets from query parameters.
- [ ] Serve Service Worker files with strict `Content-Type: application/javascript`, short `Cache-Control` revalidation headers, and strict CSP.
- [ ] Never store authenticated API responses, tokens, or PII inside browser `CacheStorage`; explicitly purge Service Worker caches and `IndexedDB` upon logout; guard `Service-Worker-Allowed` headers strictly against attacker-controlled upload/redirect routes.

### 16.7 XS-Leaks, Cross-Tab Auth State, Passkey Registration & Account-Linking Collisions
- **XS-Leaks & Cross-Origin State Oracles:** Audit endpoints handling ambient cookies for cross-origin discriminators (`Content-Length` / `200` vs `404` / redirect count / `timing` / frame-count changes) leaking confidential record existence; require `Cross-Origin-Opener-Policy: same-origin` (`COOP`), `Cross-Origin-Resource-Policy: same-origin` (`CORP`), `Framing` guards, and uniform status/redirect responses on authenticated lookup routes.
- **Cross-Tab Storage & `BroadcastChannel` Confusion:** Check `window` `storage` listeners, `BroadcastChannel`, and `SharedWorker` handlers for account/session-ID binding so stale background tabs after logout/account switch cannot overwrite active tokens or mix tenant state.
- **WebAuthn / Passkey Binding:** Verify registration binds `challenge`, `rpId`, exact expected `origin`, authenticated `user.id`/`userHandle`, algorithm allowlist, and policy `userVerification` to the initiating session; verify assertion checks `credentialId` membership, cryptographic signature, `rpIdHash`, and `UV` flag (treating `signCount` regression checks strictly where configured).
- **Account Linking, IdP Collisions & API-Key / mTLS Transitions:** Require fresh active session + step-up authentication + verified ownership + single-use session-bound callback `state` when linking IdPs, passkeys, or emails (especially across invite-acceptance and unlinking paths). Distinguish publishable keys from scoped secret keys in source, validate mTLS revoked/expired certificate branches fail closed rather than falling back silently to unauthenticated defaults, and mark unavailable deployed edge/IdP settings as **`needs_validation`**.

---

## 17. INSECURE DESERIALIZATION AUDIT

**Parent Weakness Classes / Tactics:** `Software & Data Integrity Failure`, `Injection`, `Privilege Escalation`  
**Typical Severity:** `HIGH` to `CRITICAL`

### 17.1 Native Deserializer Sink -> Safe Schema Replacement

| Ecosystem | Unsafe Native Deserializer (Flag) | Safe Schema / Replacement Control |
| :--- | :--- | :--- |
| **Java** | `ObjectInputStream.readObject()`, `XMLDecoder`, Jackson `enableDefaultTyping()`, SnakeYAML `new Yaml().load()` | Use `JSON` via Jackson with polymorphic typing disabled; use SnakeYAML `new Yaml(new SafeConstructor(...))`; enforce `ObjectInputFilter` allowlists if legacy binary protocols exist. |
| **Python** | `pickle.loads()`, `cPickle`, `shelve`, `marshal.loads()`, `yaml.load(data)` | Use `json.loads()` validated by Pydantic/marshmallow; use `yaml.safe_load(data)`. |
| **PHP** | `unserialize($input)`, file functions accepting unvalidated `phar://` streams | Use `json_decode($input, true, 512, JSON_THROW_ON_ERROR)`; if strictly legacy, pass `['allowed_classes' => false]` and block `phar://` wrappers. |
| **.NET** | `BinaryFormatter`, `NetDataContractSerializer`, `LosFormatter`, Newtonsoft `TypeNameHandling != None` | Migrate to `System.Text.Json` with concrete DTO types; enforce `TypeNameHandling.None` (or strict `SerializationBinder`). |
| **Node.js / Ruby** | `node-serialize`, `js-yaml` unsafe load, Ruby `Marshal.load()`, `YAML.load()` | Use `JSON.parse()` + Zod/Ajv schema validation; use `YAML.safe_load()` / `js-yaml` `JSON_SCHEMA`. |

- **Signed Token Integrity:** If server-issued state blobs must traverse client storage, protect them with authenticated encryption (AES-GCM / ChaCha20-Poly1305) or HMAC-SHA256 using rotating server keys—never rely on Base64 encoding or unsigned serialized objects.

---

## 18. COMPREHENSIVE VERIFICATION & SEVERITY REFERENCE TABLE

### 18.1 Master Domain Audit Matrix

| Sec | Domain | Parent Weakness Classes / Tactics (Max 2–3) | Primary Audit Verification / Source Check | Core Remediation Control | Severity Range |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | Headers, Recon & TLS | `Security Misconfiguration`, `Initial Access`, `Exfiltration` | `curl -sSI`, `openssl s_client`, router & API spec grep | Strict security headers, strip server banners, TLS 1.2/1.3 AEAD only | `INFORMATIONAL` – `HIGH` |
| **2** | Injection Flaws | `Injection`, `Initial Access`, `Privilege Escalation` | Grep string-concatenated sinks; benign syntax/boolean differential checks | Parameterized queries, `shell=False` args, static templates, DTD disabled | `HIGH` – `CRITICAL` |
| **3** | Access Control & SSRF | `Broken Access Control`, `Privilege Escalation`, `Server-Side Request Forgery` | Dual-account BOLA/BFLA diff; tenant & `path.resolve` audit; egress check | DB-layer ownership/tenant scopes, canonical path containment, IMDSv2 + IP filtering | `HIGH` – `CRITICAL` |
| **4** | Auth, Session, JWT & SAML | `Authentication Failure`, `Cryptographic Failure`, `Privilege Escalation` | Cookie flags, JWT `alg` allowlist & `kid` lookup, SAML C14N & single assertion | `HttpOnly; Secure; SameSite`, pinned asymmetric JWT, signed full-assertion SAML | `HIGH` – `CRITICAL` |
| **5** | File Upload & Media | `Insecure Design`, `Security Misconfiguration`, `Broken Access Control` | Check magic-byte parsing, upload webroot isolation, archive `Zip Slip` guards | Magic-byte allowlist, UUID names, sandboxed CDN + `attachment`, EXIF strip | `HIGH` – `CRITICAL` |
| **6** | Request Desynchronization | `Security Misconfiguration`, `Insecure Design`, `Defense Evasion` | Inspect CDN-to-origin HTTP/2->1.1 hops; `CL`+`TE` & `obs-fold` proxy rules | End-to-end HTTP/2 or strict RFC 9110/9112 parser rejection at edge & origin | `HIGH` – `CRITICAL` |
| **7** | Race Conditions / TOCTOU | `Insecure Design`, `Broken Access Control`, `Impact` | Audit check-then-act flows in billing, promos, MFA counters, temp files | Atomic `UPDATE ... WHERE`, `SELECT FOR UPDATE`, `Idempotency-Key`, Redis Lua | `MEDIUM` – `CRITICAL` |
| **8** | GraphQL APIs | `Broken Access Control`, `Security Misconfiguration`, `Insecure Design` | Prod introspection check, depth/cost limits, alias/batch caps, resolver auth | Disable introspection/GraphiQL, bound depth & cost, per-resolver authz, APQ | `MEDIUM` – `HIGH` |
| **9** | gRPC & WebSockets | `Broken Access Control`, `Security Misconfiguration`, `Authentication Failure` | `grpcurl` reflection check, mTLS & interceptors; WS `Origin` & frame checks | Disable reflection, `protovalidate`, strict WS `Origin`, per-frame authz & limits | `MEDIUM` – `HIGH` |
| **10** | OAuth 2.0 / 2.1 & OIDC | `Authentication Failure`, `Broken Access Control`, `Credential Access` | Verify PKCE `S256`, `state`/`nonce`, exact `redirect_uri`, token rotation | Enforce OAuth 2.1 PKCE `S256`, DPoP/rotating refresh tokens, ID token validation | `HIGH` – `CRITICAL` |
| **11** | Host & Cache Security | `Security Misconfiguration`, `Insecure Design`, `Exfiltration` | Check `Host`/`X-Forwarded-Host` links; unkeyed headers; CDN suffix rules | Canonical `APP_BASE_URL`, `ALLOWED_HOSTS`, `Cache-Control: private, no-store` | `MEDIUM` – `HIGH` |
| **12** | Mass Assignment | `Broken Access Control`, `Privilege Escalation` | Audit body-to-ORM binding on `role`, `isAdmin`, `balance`, `tenantId` | Explicit DTO schemas / framework allowlists (`permit`, `whitelist: true`) | `HIGH` – `CRITICAL` |
| **13** | Subdomain & DNS Hygiene | `Security Misconfiguration`, `Initial Access`, `Impact` | Read-only `dig` checks for dangling `CNAME`/`A`/`NS` pointing to cloud hosts | Remove DNS records prior to cloud resource deletion; enforce `CAA` & DNSSEC | `MEDIUM` – `HIGH` |
| **14** | Business Logic & State | `Insecure Design`, `Broken Access Control`, `Impact` | Audit price/discount origin, unsigned client flags, state transitions, bounds | Server-side calculation, monotonic state machine, positive domain checks | `MEDIUM` – `CRITICAL` |
| **15** | Rate Limiting & Bot Defense | `Insecure Design`, `Authentication Failure`, `Impact` | Audit `X-Forwarded-For` trust depth, route normalization, distributed counters | Rightmost-untrusted-hop IP parsing, pre-throttle normalization, Redis limits | `MEDIUM` – `HIGH` |
| **16** | Client-Side Security | `Injection`, `Security Misconfiguration`, `Broken Access Control` | Trace DOM sinks, CSP `unsafe-*`, CORS `Origin`, `postMessage`, SW scope | Contextual encoding, Trusted Types, strict CSP nonces, exact CORS/Origin | `MEDIUM` – `HIGH` |
| **17** | Insecure Deserialization | `Software & Data Integrity Failure`, `Injection`, `Privilege Escalation` | Grep native binary/YAML/pickle/unserialize sinks across all modules | Typed JSON schemas (`SafeLoader`, `System.Text.Json`), HMAC/AEAD signing | `HIGH` – `CRITICAL` |

### 18.2 Final AI Agent Audit Sign-Off Checklist
Before finalizing any finding in an audit report, verify all five evidence gates:
- [ ] **Concrete Artifact:** Exact source file + line range, configuration directive, or non-destructive read-only HTTP response captured.
- [ ] **Verified Trust Boundary:** Unsanitized input or privilege crossing directly demonstrated without guesswork.
- [ ] **Mapped Taxonomy:** Assigned at most 2–3 high-level parent weakness classes / tactics and one qualitative severity tier (`CRITICAL`–`INFORMATIONAL`).
- [ ] **Safe Verification Only:** Zero destructive mutations, zero weaponized exploit payloads, and zero denial-of-service probes executed.
- [ ] **Minimal Actionable Fix:** Exact safe code replacement, schema rule, or configuration patch provided.
