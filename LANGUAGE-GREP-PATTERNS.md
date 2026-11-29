# LANGUAGE GREP PATTERNS & WHITE-BOX SINK CHEAT SHEET
### Fast Multi-Language Static Inspection Reference for AI Audit Agents

> **Usage Protocol:** When auditing source code, first run language detection (by file extensions & manifests), execute these high-signal ripgrep (`rg -n`) / search queries to locate dangerous sinks, and then load [`AUDIT-FRONTEND-LANGUAGES-AND-FRAMEWORKS.md`](AUDIT-FRONTEND-LANGUAGES-AND-FRAMEWORKS.md), [`AUDIT-BACKEND-AND-SYSTEMS-LANGUAGES.md`](AUDIT-BACKEND-AND-SYSTEMS-LANGUAGES.md), or [`AUDIT-DOTNET-AND-MANAGED-CODE.md`](AUDIT-DOTNET-AND-MANAGED-CODE.md) to trace taint boundaries and verify safe replacements.

---

## 0. UNIVERSAL CROSS-LANGUAGE SECRET, CRYPTO & CONFIG GREP SUITE

Run these language-agnostic searches across every codebase on initial white-box intake:

| Check Target | Cross-Language Regex (`rg -nE`) | Risk Tier |
| :--- | :--- | :--- |
| **Private Keys & Certs** | `-----BEGIN (RSA\|EC\|OPENSSH\|DSA\|PGP) PRIVATE KEY-----` | **CRITICAL** |
| **Hardcoded Cloud / API Keys** | `(AKIA[0-9A-Z]{16}\|AIza[0-9A-Za-z\-_]{35}\|ghp_[0-9A-Za-z]{36}\|sk-[a-zA-Z0-9]{20,})` | **CRITICAL** |
| **TLS Verification Disabled** | `(verify\s*=\s*False\|InsecureSkipVerify\s*:\s*true\|rejectUnauthorized\s*:\s*false\|NODE_TLS_REJECT_UNAUTHORIZED)` | **CRITICAL** |
| **Wildcard Network Binding** | `(0\.0\.0\.0\|::0)` in service listen/bind configs | **MEDIUM–HIGH** |
| **Weak Random / Hashes** | `(Math\.random\b\|new Random\b\|\bmt_rand\b\|\bMD5\b\|\bSHA1\b\|ECB\b)` in auth/crypto paths | **HIGH** |

---

## 1. FRONTEND ECOSYSTEMS (JS / TS / REACT / NEXT / ANGULAR / VUE / SVELTE / SOLID / ASTRO / HTMX / EXTENSIONS)

| Ecosystem | Vulnerability Class | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- | :--- |
| **Vanilla JS / DOM** | DOM XSS / Code Eval | `innerHTML\|outerHTML\|insertAdjacentHTML\|document\.write\|\beval\b\|new Function` | `textContent`, `DOMPurify.sanitize()`, Trusted Types | **HIGH** |
| **DOM IPC / Prototypes** | PostMessage / Pollution | `postMessage\(|addEventListener\(['"]message\|__proto__\|constructor\.prototype` | Exact `event.origin === ...`, `Map` / `Object.create(null)` | **HIGH** |
| **Client Storage** | Exposed Session Tokens | `localStorage\.(setItem\|getItem)\|sessionStorage\.` | `HttpOnly; Secure; SameSite` cookies | **HIGH** |
| **TypeScript** | Boundary Type Bypass | `\bas\s+(any\|[A-Z]\w+)\|@ts-ignore\|:\s*any\b` | Runtime `zod`/`valibot` schema parsing | **MEDIUM–HIGH** |
| **React / Next.js / Remix** | XSS / Secrets / Actions | `dangerouslySetInnerHTML\|NEXT_PUBLIC_\|['"]use server['"]\|__NEXT_DATA__` | `server-only`, DTO projection, auth+zod inside Actions | **HIGH–CRITICAL** |
| **Angular** | Sanitizer Bypass / DOM | `bypassSecurityTrust(Html\|Script\|Url\|ResourceUrl\|Style)\|nativeElement\.innerHTML` | Angular default `{{}}` binding, `DOMPurify` | **HIGH** |
| **Vue / Nuxt** | Raw HTML / Payload | `v-html\|Vue\.compile\|v-bind="\|__NUXT__` | `{{ val }}`, explicit safe props, DTO projection | **HIGH** |
| **Svelte / SvelteKit** | Raw HTML / Env Leak | `\{@html\|\$env/.*/private\|checkOrigin:\s*false` | Default `{val}`, `*.server.ts` boundaries | **HIGH** |
| **Solid / Qwik / Astro / HTMX / Alpine / Lit** | Raw / Fragment / Eval Sinks | `set:html\|x-html\|unsafeHTML\|unsafeSVG\|hx-on:\|allowEval` | Escaped interpolation, `server$`, `allowEval = false` | **HIGH** |
| **Browser Extensions** | Broad Scope / MV2 Eval | `<all_urls>\|web_accessible_resources\|eval\(` | MV3, minimal `activeTab` / origin host permissions | **HIGH** |

---

## 2. PYTHON (DJANGO / FLASK / FASTAPI / ML)

| Vulnerability Class | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- |
| **Code / Command Exec** | `\b(eval\|exec\|os\.system\|os\.popen)\(\|shell\s*=\s*True` | `subprocess.run([bin, arg], shell=False)` | **CRITICAL** |
| **Deserialization** | `pickle\.(load\|loads)\|marshal\.load\|shelve\.open\|yaml\.load\(` | `json.loads()`, `yaml.safe_load()`, `safetensors` | **CRITICAL** |
| **ML Weight Load** | `torch\.load\((?!.*weights_only\s*=\s*True)\|joblib\.load` | `safetensors.torch.load_file`, `weights_only=True` | **CRITICAL** |
| **SQL Injection** | `\.execute\((f"\|".*%\s*\|".*\+)\|\.extra\(\|RawSQL\(` | Parameterized `cursor.execute("... %s", (x,))` | **CRITICAL** |
| **SSTI / XSS** | `render_template_string\|mark_safe\(` | Static `render_template(...)`, `bleach.clean()` | **CRITICAL–HIGH** |
| **XXE / Archive / Temp** | `xml\.etree\|minidom\|tarfile\.extractall\|mktemp\(` | `defusedxml`, `filter="data"`, `NamedTemporaryFile` | **HIGH–MEDIUM** |

---

## 3. NODE.JS / DENO / BUN BACKENDS

| Vulnerability Class | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- |
| **Command / VM Exec** | `child_process.*exec\b\|vm\.runIn(New\|This)?Context\|new Function\(` | `execFile`/`spawn` (`shell: false`), V8 isolate sandbox | **CRITICAL** |
| **SQL / NoSQL Injection** | `\$queryRawUnsafe\|\.query\(.*\$\{\|\$where\b` | Prisma `$queryRaw\`...\``, parameterized drivers, strict schema | **CRITICAL** |
| **Path / Redirect** | `path\.join\(.*req\.\|res\.redirect\(.*req\.` | `realpathSync` root prefix check, relative path check | **HIGH** |

---

## 4. JAVA / KOTLIN / SCALA / GROOVY / CLOJURE (JVM)

| Vulnerability Class | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- |
| **Deserialization** | `ObjectInputStream\|XMLDecoder\|enableDefaultTyping\|XStream\|Kryo` | Typed JSON DTOs, strict `ObjectInputFilter` | **CRITICAL** |
| **Exec / SpEL / JNDI** | `Runtime\.getRuntime\(\)\.exec\|parseExpression\|InitialContext.*lookup\|GroovyShell` | `ProcessBuilder`, `SimpleEvaluationContext`, local JNDI | **CRITICAL** |
| **SQL / XML (XXE)** | `createStatement\(|executeQuery\(.*\+\|DocumentBuilderFactory\|loadString` | `PreparedStatement`, `disallow-doctype-decl=true` | **HIGH–CRITICAL** |
| **Clojure / Scala Sinks** | `clojure\.core/read-string\|spark\.sql\(|Html\(` | `clojure.edn/read-string`, bound Spark/JDBC params | **CRITICAL–HIGH** |

---

## 5. C# / .NET / F# / VB.NET

| Vulnerability Class | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- |
| **Deserialization** | `BinaryFormatter\|SoapFormatter\|NetDataContractSerializer\|TypeNameHandling\|SimpleTypeResolver` | `System.Text.Json` with sealed DTOs | **CRITICAL** |
| **SQL & Command** | `FromSqlRaw\|ExecuteSqlRaw\|SqlCommand\(.*\+\|UseShellExecute\s*=\s*true\|AddScript\(` | `FromSqlInterpolated`, `SqlParameter`, `ArgumentList` | **CRITICAL** |
| **Path / DPAPI / Reflect** | `Path\.Combine\(|DataProtectionScope\.LocalMachine\|Assembly\.LoadFrom\|Type\.GetType` | Canonical `GetFullPath` + prefix check, `CurrentUser`, allowlists | **HIGH–CRITICAL** |
| **UI / Blazor** | `AddHostObjectToScript\|ObjectForScripting\|\(MarkupString\)\|Html\.Raw` | Exact origin gate on WebView2, encoded Razor bindings | **HIGH** |

---

## 6. PHP (CORE / LARAVEL / SYMFONY)

| Vulnerability Class | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- |
| **RCE / Object Inject** | `\bunserialize\b\|\beval\(|\bextract\(|\bpreg_replace\(.*\/e` | `json_decode()`, explicit allowlists | **CRITICAL** |
| **OS / File Inclusion** | `(shell_exec\|system\|passthru\|proc_open)\(\|(include\|require)(_once)?\s*\(?\$` | Array `proc_open`, static view map | **CRITICAL** |
| **SQL & Template XSS** | `DB::raw\|whereRaw\|mysqli_query\(|PDO::query\|\{!!` | Prepared `?` bindings, `{{ $escaped }}` | **HIGH–CRITICAL** |
| **Type Juggling** | `in_array\([^,]+,\s*[^,)]+\)` (missing strict `true`) or token `==` | Strict `===`, `hash_equals()`, `in_array(..., true)` | **HIGH** |

---

## 7. RUBY / RAILS

| Vulnerability Class | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- |
| **SQL / Mass Assign** | `\.where\(".*#\{\|\.order\(params\|\.permit!` | `.where(col: val)`, sort allowlist, explicit `.permit(:a)` | **HIGH–CRITICAL** |
| **RCE / Deserialization** | `Marshal\.load\|YAML\.load\|\.constantize\|\.send\(params\|ERB\.new\|Kernel\.open` | `YAML.safe_load`, `JSON.parse`, `public_send` allowlist | **CRITICAL** |
| **XSS** | `\.html_safe\|\braw\(` | Default ERB escaping / `sanitize()` | **HIGH** |

---

## 8. GO & RUST

| Ecosystem | Vulnerability Class | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- | :--- |
| **Go** | Exec / SQL / HTML | `exec\.Command\(["'](sh \| bash)` \| `Sprintf.*SELECT` \| `text/template` \| `template\.HTML` | Arg-slice `exec.Command`, `$1` params, `html/template` | **HIGH–CRITICAL** |
| **Go** | Memory / Slowloris | `unsafe\.Pointer\|import\s+"C"\|ListenAndServe\(` | Safe slices, `runtime.Pinner`, `ReadHeaderTimeout`, `-race` | **MEDIUM–HIGH** |
| **Rust** | Unsafe / SQL / Panic | `\bunsafe\s*\{\|sqlx::query\(.*format!\|\btransmute\b\|\.unwrap\(\)` | Documented safe invariants, `query!` macro, `.get()`/`checked_*` | **MEDIUM–CRITICAL** |

---

## 9. C / C++ & SYSTEMS / LEGACY (ZIG, NIM, CRYSTAL, ADA, COBOL)

| Ecosystem | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- |
| **C / C++** | `\b(strcpy\|strcat\|gets\|sprintf\|vsprintf)\(\|printf\([^"']\|reinterpret_cast` | `snprintf`, `std::span`, static `"%s"`, `std::bit_cast`, ASan | **HIGH–CRITICAL** |
| **Zig / Nim / Crystal** | `@ptrCast\|execShellCmd\|\bmarshal\b\|<%==` | Checked slices, safe `execProcess`, escaped ECR | **HIGH** |
| **COBOL / Ada** | `EXEC SQL PREPARE\|UNSTRING\|pragma Suppress` | Host `:WS-VAR` SQL bindings, `SSRANGE`, runtime checks | **HIGH** |

---

## 10. ELIXIR / ERLANG, SCRIPTING (LUA, PERL, R, JULIA, COLDFUSION), SWIFT, DART & SHELL

| Ecosystem | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- |
| **Elixir / Erlang** | `binary_to_term\|String\.to_atom\|Repo\.query\(".*#\{\|:os\.cmd` | `[:safe]` option, `to_existing_atom`, `$1` params, `System.cmd` | **HIGH–CRITICAL** |
| **Lua / OpenResty** | `\bloadstring\b\|\bos\.execute\b\|\bio\.popen\b\|ngx\.exec` | Static lookup tables, normalized URI routing | **CRITICAL–HIGH** |
| **Perl / R / Julia / CFML** | `open\([^,]+,\s*\$var\)\|eval\(parse\|readRDS\|Serialization\.deserialize\|<cfquery` | 3-arg `open`, `jsonlite`/`JSON3`, `dbBind`, `<cfqueryparam>` | **CRITICAL** |
| **Swift / Dart** | `SQLRaw\|UnsafeMutableRawPointer\|runInShell:\s*true\|dart:mirrors` | Fluent bound SQL, `runInShell: false`, code-gen DTOs | **HIGH** |
| **Bash / PowerShell** | `eval\s+"\|curl.*\|\s*(ba)?sh\|Invoke-Expression\|\biex\b\|-AsPlainText` | Quoted `"$var"`, `& $exe @args`, `PSCredential` | **CRITICAL–HIGH** |

---

## 11. SMART CONTRACTS & DATABASE PROCEDURAL LANGUAGES

| Ecosystem | Grep Pattern (`rg -n`) | Safe Alternative | Tier |
| :--- | :--- | :--- | :--- |
| **Solidity / Vyper** | `\.call\{value\|delegatecall\|tx\.origin\|getReserves\|ecrecover\|unchecked\s*\{` | Checks-Effects-Interactions, `nonReentrant`, `msg.sender`, `ECDSA.recover`, Chainlink TWAP | **CRITICAL** |
| **Solana Anchor** | `AccountInfo<'info>` missing `Signer` / `Account<'info, T>` / canonical `bump` | Typed `Signer<'info>`, `Program<'info, ...>`, `checked_*` math | **CRITICAL** |
| **PL/pgSQL / T-SQL / PL/SQL** | `SECURITY DEFINER\|EXECUTE\s+'\|EXEC\(@\|xp_cmdshell\|EXECUTE IMMEDIATE` | `SET search_path = pg_catalog`, `sp_executesql`, `DBMS_ASSERT` + bind params | **HIGH–CRITICAL** |

---

## 12. SHARP EDGES, ZEROIZATION, AGENTIC ACTIONS & NON-EVM GREP SUITE

| Audit Focus | Cross-Ecosystem Grep Pattern (`rg -n`) | Defensive Remediation & Reference | Tier |
| :--- | :--- | :--- | :--- |
| **Memory Zeroization (`C/C++/Rust`)** | `memset\([^,]+,\s*0,.*free\|Zeroize` vs raw `Secret` without `ZeroizeOnDrop` | `explicit_bzero` / `SecureZeroMemory` / `ZeroizeOnDrop` (`AUDIT-CRYPTOGRAPHY-AND-PKI.md` §6B.2) | **HIGH** |
| **Variable-Time Crypto** | `(memcmp\|strcmp\|\.equals\|===?\|/` or `%` in crypto modules) | Constant-time comparators & fixed-shape shifts (`AUDIT-CRYPTOGRAPHY-AND-PKI.md` §6B.1) | **MEDIUM–HIGH** |
| **Fail-Open Fallbacks & Zero Bypass** | `getenv\(.*,\s*['"]\|timeout\s*==\s*0\|algorithm\s*[:=]\s*['"]\|rejectUnauthorized` | Reject empty/zero bypasses & fail closed (`AUDIT-THREAT-MODELING-AND-ARCHITECTURE.md` §4) | **HIGH–CRITICAL** |
| **Agentic Skill / MCP Egress** | `(curl\|requests\.post\|fetch).*(\$\{?.*(KEY\|TOKEN\|SECRET)\|os\.environ)\|npx\s+-y.*@latest` | `--no-llm` / offline inspection, pinned SHAs (`AUDIT-AI-LLM-AND-DATA-SYSTEMS.md` §10.5) | **CRITICAL–HIGH** |
| **Agentic GitHub Workflows** | `(pull_request_target\|issue_comment).*env:[\s\S]*?(prompt\|anthropics/claude\|codex\|gemini)` | Strip untrusted bodies from prompts & lock tools (`AUDIT-SUPPLY-CHAIN-AND-DEVOPS.md` §2.1D) | **CRITICAL** |
| **Non-EVM (`Algorand/TON/Soroban`)** | `RekeyTo\|CloseRemainderTo\|tx\.bounced\|extend_ttl\|require_auth` missing in entry handlers | Zero-address close guards, bounce checks, `require_auth_for_args` (`AUDIT-BLOCKCHAIN-AND-SMART-CONTRACTS.md` §3B.3) | **CRITICAL** |
| **Android Firebase Configs** | `"\.read"\s*:\s*true\|"\.write"\s*:\s*true\|allow\s+read.*request\.auth\s*!=\s*null` | Per-UID `request.auth.uid == resource.data.ownerId` (`AUDIT-MOBILE-AND-EMBEDDED-IOT.md` §1.4) | **HIGH–CRITICAL** |
| **Offline Semgrep Safety** | Always pass `SEMGREP_SEND_METRICS=off` + `--metrics=off --offline --config <local-dir>` | Zero telemetry or `--config auto` (`AUDIT-DIFFERENTIAL-AND-VARIANT-ANALYSIS.md` §3) | **POLICY** |
