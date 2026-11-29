# AUDIT MODULE: ALL BACKEND, SYSTEMS, JVM, BEAM, FUNCTIONAL, SCRIPTING, SMART CONTRACT & DATA LANGUAGES
### Exhaustive Defensive AI Agent Audit Manual Across Every Server-Side, Systems, Scripting, Legacy & Database Language Ecosystem

> **Audit Scope:** Language-by-language white-box audit handbook covering ALL backend, systems, JVM, .NET, BEAM, functional, scripting, legacy mainframe, shell automation, smart-contract, and database/query languages. Every language section provides target frameworks, dangerous code sinks, verified safe alternatives, runtime/concurrency hazards, and severity guidance.

---

## 0. BACKEND AUDIT TAXONOMY & INVARIANTS

1. **Interpreter Isolation:** Never concatenate untrusted inputs into SQL, NoSQL, LDAP, OS shell, XML, template engines, or runtime `eval` parsers.
2. **Serialization & Type Boundaries:** Restrict wire formats to inert data schemas (JSON/Protobuf + strict validators); reject arbitrary object/code hydration.
3. **Authorization & Atomicity:** Enforce session/tenant checks at the data-access boundary and execute balance/quota/state updates atomically.
4. **Parent Weakness Classes:** `Injection`, `Insecure Deserialization`, `Broken Access Control`, `Memory Corruption`, `Cryptographic Failure`, `Denial of Service`, `Concurrency Flaws`, `Arithmetic Error`.

---

## 1. PYTHON (DJANGO, FLASK, FASTAPI, TORNADO, CELERY, SQLALCHEMY)

| Flaw Class | Dangerous Sink (Audit Grep) | Safe Defensive Alternative | Severity |
| :--- | :--- | :--- | :--- |
| **Code Execution** | `eval()`, `exec()`, `compile()` on user data | Static action dispatch dicts or `ast.literal_eval()` for strict literals | **CRITICAL** |
| **OS Command** | `os.system()`, `os.popen()`, `subprocess.*(..., shell=True)` | `subprocess.run(["bin", arg], shell=False, check=True)` | **CRITICAL** |
| **Deserialization** | `pickle.loads`, `marshal.loads`, `shelve`, `jsonpickle`, `torch.load(..., weights_only=False)`, `yaml.load()` | `json.loads()`, `yaml.safe_load()`, `safetensors`, `torch.load(..., weights_only=True)` | **CRITICAL** |
| **SSTI & HTML** | Jinja2 `render_template_string(user_str)`, Django `mark_safe()`, `\|safe`, `format_html` with interpolated input | `render_template("file.html", var=x)` (auto-escaped), `bleach.clean()` | **CRITICAL–HIGH** |
| **SQL Injection** | `cursor.execute(f"...")`, `%` formatting, Django `.extra()` / `RawSQL` | `cursor.execute("SELECT ... WHERE id = %s", (uid,))`, parameterized ORM / SQLAlchemy `text(...).bindparams()` | **CRITICAL** |
| **Path / Archive** | `open(os.path.join(base, user))`, `tarfile.extractall()` / `zipfile.extractall()` | `Path(p).resolve()`, verify `is_relative_to(base)`, `tarfile.extractall(..., filter="data")` (Py 3.12+) | **HIGH** |
| **XML & Temp Files** | `xml.etree.ElementTree`, `minidom`, `lxml` default `resolve_entities=True`, `tempfile.mktemp()` | `defusedxml`, `lxml.etree.XMLParser(resolve_entities=False)`, `tempfile.NamedTemporaryFile()` | **HIGH–MEDIUM** |
| **Async / PRNG** | `random.*` for secrets/tokens; blocking sync I/O inside `async def` FastAPI routes | `secrets.token_urlsafe()`, `hmac.compare_digest()`; offload sync CPU/I/O via threadpools | **HIGH–MEDIUM** |

---

## 2. JAVASCRIPT / TYPESCRIPT BACKENDS (NODE.JS, DENO, BUN — EXPRESS, FASTIFY, NESTJS, PRISMA, TYPEORM)

- **Dangerous Sinks:** `child_process.exec`/`execSync` (**CRITICAL** -> `execFile`/`spawn` with `shell: false` + arg array); `eval()`/`new Function()`/`vm.runInNewContext()` (Node `vm` is **not** a security sandbox -> isolate untrusted code in separate V8 isolates/containers); recursive object merges lacking `__proto__` guards (**HIGH** Prototype Pollution); `prisma.$queryRawUnsafe()` / SQL template concatenation (**CRITICAL** -> `prisma.$queryRaw\`...\`` tagged templates or parameterized builders); `path.join` without post-`realpathSync` root prefix verification (**HIGH**); regex backtracking (**MEDIUM** ReDoS -> `re2`).
- **Runtime Traps:** Express `trust proxy` misconfiguration bypassing rate-limit IP keys; blocking synchronous calls (`readFileSync`, sync crypto) starving single-threaded event loops; Deno overly broad `--allow-all` flags instead of scoped `--allow-net=<host>` / `--allow-read=<dir>`; Bun `FFI` unsafe native calls without bounds checks (**HIGH–CRITICAL**).

---

## 3. JAVA & JVM ENTERPRISE (SPRING BOOT/SECURITY, JAKARTA EE, QUARKUS, MICRONAUT, HIBERNATE)

| Flaw Class | Dangerous Sink (Audit Grep) | Safe Defensive Alternative | Severity |
| :--- | :--- | :--- | :--- |
| **Deserialization** | `ObjectInputStream.readObject()`, `XMLDecoder`, `XStream` default, Jackson `enableDefaultTyping()` / `activateDefaultTyping` | JSON DTOs without polymorphic typing, strict `ObjectInputFilter` + allowlists, safe XStream permissions | **CRITICAL** |
| **EL & Log Sinks** | Spring SpEL `SpelExpressionParser.parseExpression(input)`, OGNL/MVEL eval, unpatched Log4j2 lookups | Simple evaluation context (`SimpleEvaluationContext`) or avoid dynamic expression parsing; patch runtime dependencies | **CRITICAL** |
| **OS Command** | `Runtime.getRuntime().exec(singleCmdString)` | `new ProcessBuilder("bin", arg1, arg2)` (no shell invocation) | **CRITICAL** |
| **SQLi & JNDI** | JDBC `Statement.executeQuery("..." + input)`, Hibernate HQL string concat, `InitialContext.lookup(userUri)` | `PreparedStatement` with `?` bindings, static Hibernate named/typed queries, `trustURLCodebase=false` + local JNDI allowlist | **CRITICAL** |
| **XML (XXE)** | `DocumentBuilderFactory` / `SAXParserFactory` / `TransformerFactory` lacking DTD disable | Set `disallow-doctype-decl=true`, disable external general/parameter entities & XInclude | **HIGH** |
| **Spring Security** | `permitAll()` order conflicts, missing CSRF on cookie sessions, trailing-slash/path normalization auth drift | Explicit method-level `@PreAuthorize` enforcement, `SecurityFilterChain` deny-by-default fallback | **HIGH** |

---

## 4. JVM POLYGLOT LANGUAGES (KOTLIN, SCALA, GROOVY, CLOJURE)

- **Kotlin (`Ktor`, `Spring Boot Kotlin`):** Beware Java interop platform types (`String!`) triggering unhandled null exceptions; verify `kotlinx.coroutines` propagates security `ThreadLocal` / `ReactorContext` properly (`SecurityContext` coroutine context element) so background async tasks don't lose or cross user identities; enforce strict `kotlinx.serialization` DTOs and parameterized JDBC/Exposed queries (**HIGH**).
- **Scala (`Play`, `Akka/Pekko`, `Spark`):** Flag `scala.xml.XML.loadString` XXE risks (**HIGH**), Play `Html(userInput)` raw XSS sinks (**HIGH**), Spark `spark.sql(s"... $user")` SQL interpolation (**CRITICAL**), and Kryo/Java native object deserialization without class registration (`setRegistrationRequired(true)`) (**CRITICAL**).
- **Groovy (`Grails`, `Jenkins Pipelines`):** Flag `Eval.me`, `GroovyShell.evaluate`, `@Grab` dynamic Maven loading inside untrusted scripts, and Groovy GString SQL trap `sql.rows("SELECT ... WHERE x = $var")` (GString interpolation MUST use explicit `$` placeholder `Sql` parameterization list overload or `?`) (**CRITICAL**).
- **Clojure (`Ring`, `Compojure`, `Luminus`):** Flag `clojure.core/read-string` on untrusted data (`*read-eval*` arbitrary execution vector — **CRITICAL** -> MUST use `clojure.edn/read-string`!); check JDBC `["SELECT ..." param]` vector binding vs concatenated strings; confirm Ring cookie session secret strength and HTTP-only flags (**HIGH**).

---

## 5. .NET ECOSYSTEM (C#, F#, VB.NET)

Covered exhaustively in [`AUDIT-DOTNET-AND-MANAGED-CODE.md`](AUDIT-DOTNET-AND-MANAGED-CODE.md):
- **Key Sinks Across C#, F# & VB.NET:** `BinaryFormatter` / `TypeNameHandling != None` (**CRITICAL**), `Path.Combine` qualified-root bypass (**HIGH**), `ProcessStartInfo` with `UseShellExecute = true` (**HIGH**), EF Core `FromSqlRaw` string interpolation (**CRITICAL**), DPAPI `LocalMachine` scope misuse (**HIGH**), F# external design-time Type Providers on untrusted sources (**MEDIUM**), VB.NET `CallByName` / `Option Strict Off` late-binding reflection (**HIGH**).

---

## 6. GO (GOLANG — `NET/HTTP`, GIN, ECHO, FIBER, GRPC-GO, GORM)

| Flaw Class | Dangerous Sink (Audit Grep) | Safe Defensive Alternative | Severity |
| :--- | :--- | :--- | :--- |
| **Command Exec** | `exec.Command("sh", "-c", "cmd " + input)` | Direct binary + argument slice: `exec.Command("cmd", arg1, arg2)` | **CRITICAL** |
| **SQL Injection** | `db.Query(fmt.Sprintf("... %s", x))`, `gormDB.Where(fmt.Sprintf(...))` | Positional placeholders `db.Query("... $1", x)`, GORM struct/placeholder filters `Where("col = ?", x)` | **CRITICAL** |
| **Template XSS** | Using `text/template` instead of `html/template`, or wrapping untrusted strings in `template.HTML(x)` | Import `html/template` exclusively for HTML outputs; eliminate untrusted `template.HTML` casts | **HIGH** |
| **Path & Archives** | `filepath.Join(base, userPath)` (note: `filepath.Clean` collapses `..` relative to root if poorly checked), `http.ServeFile` | Strip prefix, `filepath.Abs` + verify `strings.HasPrefix(target, cleanBase + string(os.PathSeparator))`; check Zip Slip | **HIGH** |
| **Memory & Races** | `unsafe.Pointer`, `uintptr` math, `cgo` raw memory aliasing; unguarded shared `map` / struct writes | Validate with `go vet`, eliminate unnecessary `unsafe`/`cgo`, enforce `go test -race ./...` in CI | **HIGH** |
| **Slowloris & TLS** | `http.ListenAndServe` using default `&http.Server{}` without `ReadHeaderTimeout` / `IdleTimeout`; `InsecureSkipVerify: true` | Explicitly set `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `MaxHeaderBytes`; enforce `MinVersion: tls.VersionTLS12` | **MEDIUM–CRITICAL** |

---

## 7. RUST (ACTIX-WEB, AXUM, ROCKET, TOKIO, SQLX, DIESEL)

- **Unsafe Code & FFI (`unsafe { ... }`):** Audit every `unsafe` block and FFI `extern "C"` interface (`rg -n "\bunsafe\b" src/` and `cargo geiger` for dependencies). Verify pointer validity, lifetime soundness, slice length bounds, `std::mem::transmute` elimination, and `Send`/`Sync` safety proofs (**HIGH**).
- **Integer Overflow in Release Builds:** Rust debug builds panic on overflow, whereas `--release` builds silently wrap two's-complement arithmetic! Flag security/billing math missing `.checked_add()` / `.checked_mul()` / `.saturating_sub()` (**MEDIUM–HIGH**).
- **SQL & Path Sinks:** Flag dynamic SQL strings built via `format!` passed into `sqlx::query(&sql)` or Diesel `.sql_query()` (**CRITICAL** -> use compile-time checked `sqlx::query!` / bound `$1` parameters); check path handling (`Path::join` discards base if argument is absolute -> check `!path.is_absolute()` + canonical containment) (**HIGH**).
- **Availability / Panic DoS:** Audit request handlers for `.unwrap()` / `.expect()` on untrusted input parses or indexing `slice[i]` without `.get(i)`, plus synchronous blocking loops inside `tokio` async tasks (**MEDIUM**).

---

## 8. C & C++ (FASTCGI, CROW, DROGON, QT, NATIVE DAEMONS)

- **Memory & Numeric Traps:** Replace unbounded `strcpy`/`strcat`/`gets`/`sprintf`/`memcpy` with `snprintf`/`strlcpy`/`std::string`/`std::span`; pass static format strings (`"%s"`) to `printf`/`syslog`; enforce checked multiplication before heap allocations (`calloc` overflow check / `std::ckd_mul`); pair RAII (`std::unique_ptr`, `std::vector`) and build with `-fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,relro,-z,now -fPIE -pie` + AddressSanitizer/UBSan CI gates (**HIGH–CRITICAL**). See [`AUDIT-DESKTOP-AND-BINARIES.md`](AUDIT-DESKTOP-AND-BINARIES.md).

---

## 9. PHP (LARAVEL, SYMFONY, WORDPRESS, DRUPAL)

| Flaw Class | Dangerous Sink (Audit Grep) | Safe Defensive Alternative | Severity |
| :--- | :--- | :--- | :--- |
| **Object Injection** | `unserialize($userInput)` | `json_decode($input, true, 512, JSON_THROW_ON_ERROR)`, or `['allowed_classes' => false]` | **CRITICAL** |
| **Code & File Inclusion** | `eval()`, `assert()`, `preg_replace('/.../e')`, `include($page)`, `require($page)`, `extract($_POST)` | Explicit route/view allowlist dictionary; remove `extract()` and `eval()` completely | **CRITICAL** |
| **OS Command** | `system()`, `exec()`, `shell_exec()`, `passthru()`, `proc_open()`, backticks | Static command maps + `escapeshellarg()` + `proc_open(['bin', $arg])` (PHP 7.4+ array bypasses shell) | **CRITICAL** |
| **SQL Injection** | `mysqli_query("..." . $x)`, PDO interpolation, Laravel `DB::raw`, `whereRaw("..." . $x)` | PDO/Eloquent prepared `?` bindings; strict sort-column allowlists | **CRITICAL** |
| **Type Juggling** | Loose comparisons `==`, `!=`, `strcmp()`, `in_array($val, $arr)` without strict `true` | Strict `===`, `!==`, `hash_equals()` for MAC/HMAC checks, `in_array(..., true)` | **HIGH** |
| **Laravel / Twig / Blade** | Blade `{!! $var !!}`, Symphony raw filter `\|raw`, weak/shared `APP_KEY` enabling cookie forgery | Standard escaped `{{ $var }}`, HTMLPurifier when rich HTML required, unique KMS-managed `APP_KEY` | **HIGH** |
| **PHP CMS & Legacy Traps (`TYPO3` / `WordPress` / `Drupal`)** | Unprepared `$wpdb->query`/`QueryBuilder` without `createNamedParameter`, PHP `in_array`/`switch` loose juggling, `extract()`, `libxml_disable_entity_loader(false)`/`LIBXML_NOENT`, exposed PHP/stack traces & unescaped `$form` handlers | Enforce `QueryBuilder` prepared parameters, `$wpdb->prepare()`, `array_key_exists` + strict `===`, default libxml no-XXE flags, and generic sanitized error responses | **HIGH–CRITICAL** |

---

## 10. RUBY (RUBY ON RAILS, SINATRA, RACK, ACTIVERECORD)

- **SQL & Mass Assignment:** Flag `Model.where("name = '#{params[:q]}'")`, `.order(params[:sort])`, and Strong Parameters `.permit!` (**CRITICAL–HIGH** -> `.where(name: params[:q])`, sort allowlists, explicit `.permit(:field1, :field2)`).
- **Code Execution & Deserialization:** Flag `eval`, `instance_eval`, `send(params[:m])`, `.constantize`, `Marshal.load`, unsafe `YAML.load` (pre-Psych 4), `ERB.new(userStr)`, and Kernel `open("|...")` pipe trap (**CRITICAL** -> `YAML.safe_load`, `JSON.parse`, `public_send` guarded by strict allowlist, `File.open` / `URI.open`).
- **XSS:** Flag `.html_safe` and `raw()` on user inputs (**HIGH**). Run `brakeman` static security scanner in CI.

---

## 11. ELIXIR & ERLANG (BEAM VM — PHOENIX, LIVEVIEW, ECTO)

| Flaw Class | Dangerous Sink (Audit Grep) | Safe Defensive Alternative | Severity |
| :--- | :--- | :--- | :--- |
| **Unsafe Term Decode** | `:erlang.binary_to_term(payload)` without `[:safe]` | `:erlang.binary_to_term(payload, [:safe])` or JSON / Protobuf schemas | **CRITICAL** |
| **Atom Table Exhaustion** | `String.to_atom(input)`, `:erlang.list_to_atom(x)`, dynamic atom interpolation `:"#{x}"` | `String.to_existing_atom/1` (inside `rescue`), or use binary string map keys | **HIGH (DoS)** |
| **SQL & OS Command** | `Ecto.Adapters.SQL.query(Repo, "... #{x}")`, `:os.cmd(...)`, `Code.eval_string` | Parameterized `$1` queries (`Repo.query("... $1", [x])`), `System.cmd("bin", [args])` | **CRITICAL** |
| **Phoenix & LiveView Auth** | `Phoenix.HTML.raw(val)`; enforcing auth ONLY in HTTP plug/LiveView `mount` without re-checking inside `handle_event`/`handle_info` callbacks | Standard `<%= val %>` HEEx escaping; verify user permissions inside every `mount`, `handle_params`, AND `handle_event` via `on_mount` hooks | **HIGH** |

---

## 12. SYSTEMS & EMERGING COMPILED LANGUAGES (ZIG, NIM, CRYSTAL, D, ADA/SPARK, COBOL, FORTRAN)

- **Zig:** Audit manual slice lengths, `@ptrCast`/`@alignCast` alignment invariants, unchecked `@intCast` integer truncation, C-ABI `@cImport` buffers, and `DebugAllocator`/`GeneralPurposeAllocator` leak detection in tests (**HIGH**).
- **Nim:** Flag `execShellCmd` (invokes shell -> use `execProcess` with `poUsePath` and explicit `args`), `cast[...]`, `marshal` module deserialization of untrusted JSON/streams, and `addr`/`unsafeAddr` aliasing (**HIGH–CRITICAL**).
- **Crystal & D:** Audit Crystal `ECR` raw `<%== %>` XSS sinks, SQLite/PG string interpolation, and `Process.run(shell: true)` (**HIGH**); in D, audit `@trusted`/`@system` escape hatches around `@safe` code and raw C bindings (**MEDIUM–HIGH**).
- **Ada / SPARK:** Verify runtime range/index checks are NOT globally suppressed via `pragma Suppress (All_Checks)` in release profiles; audit `Unchecked_Conversion` / `Unchecked_Access` FFI interfaces (**HIGH**).
- **COBOL / PL/I / Fortran (Mainframe & Scientific):** Audit COBOL DB2 `EXEC SQL PREPARE` dynamic concatenation (require host variables `:WS-VAR`), missing transaction-level RACF/CICS authorization checks, `STRING`/`UNSTRING` or table-subscript overruns lacking `ON OVERFLOW` / `SSRANGE` compiler checks, fixed-field numeric truncation, and C/JNI native bridges (**HIGH–CRITICAL**).

---

## 13. SCRIPTING, FUNCTIONAL & SPECIALIZED BACKENDS (PERL, HASKELL, OCAML, LUA, R, JULIA, COLDFUSION, SWIFT, DART)

| Language / Framework | Dangerous Sinks / Traps | Safe Defensive Replacement | Severity |
| :--- | :--- | :--- | :--- |
| **Perl (CGI / Mojolicious)** | Two-argument `open(FH, $file)` (trailing `\|` executes OS command!), `eval $str`, `s///e` regex eval, missing `-T` taint checks, DBI string SQL | Three-arg `open(my $fh, '<', $file)`, parameterized DBI `?` placeholders, zero string `eval` | **CRITICAL** |
| **Haskell (Yesod / Servant)** | `System.IO.Unsafe.unsafePerformIO`, `System.Process.shell` / `callCommand`, `Yesod.Core.preEscapedToMarkup` | Safe typed IO boundaries, `System.Process.proc "bin" [args]`, Hamlet auto-escaped templates | **HIGH** |
| **OCaml (Dream / Opam)** | `Marshal.from_bytes` / `Marshal.from_string` (type-unsafe memory corruption & crashes!), `Sys.command`, `Obj.magic` | Typed Yojson / ATD / Protobuf parsers, `Unix.create_process`, avoid `Obj.magic` | **CRITICAL** |
| **Lua / OpenResty / Nginx** | `loadstring()` / `load()`, `os.execute()`, `io.popen()`, OpenResty `ngx.exec` internal redirect header smuggling, unvalidated Redis Lua `KEYS`/`ARGV` | Disable dynamic `load` on user strings, sandbox environments (`setfenv` minimal stdlib), strict URI normalization before `ngx` routing | **CRITICAL–HIGH** |
| **R (Shiny / Plumber)** | `eval(parse(text = user_input))`, `readRDS()` / `load()` on untrusted `.rds`/`.RData`, `paste0()` SQL queries, formula `as.formula(user)` executing expressions | `jsonlite::fromJSON`, DBI `sqlInterpolate()`/`dbBind()`, strict column-name allowlist before formula creation | **CRITICAL** |
| **Julia (Genie.jl / HTTP.jl)** | `Serialization.deserialize` (arbitrary code execution), `Meta.parse` + `eval`, backtick ``run(`sh -c $x`)`` | `JSON3.read`, parameterized DB drivers, direct command vector interpolation ``run(`bin $safeArg`)`` without `sh -c` | **CRITICAL** |
| **ColdFusion / CFML** | `Evaluate()`, `DE()`, `<cfquery>` without `<cfqueryparam>`, dynamic `<cfinclude template="#var#">`, unscoped `FORM`/`URL` variables | Mandatory `<cfqueryparam>` on all SQL bindings, explicit template allowlists, strict variable scoping | **CRITICAL–HIGH** |
| **Swift (Vapor / Hummingbird)** | Vapor `SQLRaw` string interpolation, `UnsafeMutableRawPointer` buffer parsing, `Process` launching shells | Fluent parameterized queries (`\(... )` SQLKit safe binding), safe `Data`/`Span` bounds, direct binary args | **HIGH** |
| **Dart (Dart Frog / Shelf)** | `Process.run('cmd', args, runInShell: true)`, dynamic `dart:mirrors` reflection, SQL string concatenation | `runInShell: false` (default), compiled DTO serialization (`json_serializable`), parameterized SQL | **HIGH** |

---

## 14. SHELL, INFRASTRUCTURE SCRIPTING & AUTOMATION (BASH, SH, ZSH, POWERSHELL, BATCH, TCL)

| Shell Runtime | Dangerous Sinks / Anti-Patterns | Safe Defensive Pattern | Severity |
| :--- | :--- | :--- | :--- |
| **Bash / POSIX sh / Zsh** | Unquoted `$var` word-splitting/globbing, `eval "$var"`, unvalidated paths in `rm -rf $dir/*`, fixed `/tmp/out` symlink races, `curl ... \| bash`, `IFS` tampering | Quote every expansion `"$var"`, pass `"--"` option terminator before file args, use `mktemp`, pin signed artifact hashes | **HIGH–CRITICAL** |
| **PowerShell** | `Invoke-Expression` (`iex`), `Add-Type` dynamic C# compilation from strings, plain `-AsPlainText` secrets in scripts, unconstrained remoting endpoints | Parameterized cmdlet splatting `@params` (never `iex`), `& $exe @args`, `PSCredential` / SecretManagement, Constrained Language Mode | **CRITICAL–HIGH** |
| **Windows Batch (`cmd.exe`)** | Unvalidated `%1` / `!var!` containing `& \| > ^` meta-characters re-parsed by `cmd` command chaining | Validate strictly against narrow `[a-zA-Z0-9_-]+` regex or migrate scripts to PowerShell / Python | **HIGH** |
| **Tcl** | Unbraced `expr $user_input` or `eval $str` triggering nested `[command]` evaluation; `exec sh -c` | Always wrap `expr { ... }`, pass lists cleanly (`list ...`), invoke `exec $bin $arg` with `--` cleanly | **HIGH** |

---

## 15. SMART CONTRACT LANGUAGES (SOLIDITY, VYPER, MOVE, RUST/ANCHOR SOLANA, CAIRO)

| Smart Contract Stack | Critical Audit Vectors (Inspect Every Contract) | Required Safe Guard | Severity |
| :--- | :--- | :--- | :--- |
| **Solidity / Vyper (EVM)** | Reentrancy on external `.call`; spot AMM oracle valuation (`getReserves`); `delegatecall` storage mismatch & uninitialized UUPS `_disableInitializers()`; `tx.origin`; unchecked `unchecked {}` & rounding-to-user-favor; malleable `ecrecover`; missing EIP-712 chain/nonce | Checks-Effects-Interactions + `nonReentrant`; TWAP/Chainlink + staleness checks; EIP-1967 proxies + `SafeERC20` + `ECDSA.recover` | **CRITICAL** |
| **Rust / Anchor (Solana)** | Missing `Signer<'info>` validation; missing `Account<'info, T>` owner check (type cosplay); non-canonical PDA bump acceptance; integer truncation; arbitrary Cross-Program Invocation (CPI) target ID acceptance; account close/revival dust drains | Anchor `#[account(...)]` constraints, `Program<'info, ExpectedProg>` typed checks, canonical `bump`, `checked_*` math | **CRITICAL** |
| **Move (Sui / Aptos)** | Broken capability/witness object `copy`/`drop`/`store` abilities letting assets be forged or dropped; public entry capability leakage | Enforce strict `key` / `store` abilities (zero `copy`/`drop` on coin/capability resources); verify signer ownership | **CRITICAL** |
| **Cairo (Starknet)** | Felt252 prime-field arithmetic wraparound when treating `felt252` like bounded uint; L1-to-L2 handler missing `from_address` check | Use checked `u128`/`u256` types cleanly; assert exact `from_address` on `#[l1_handler]` | **HIGH–CRITICAL** |

---

## 16. DATABASE PROCEDURAL, QUERY & SCHEMA LANGUAGES (PL/PGSQL, T-SQL, PL/SQL, MYSQL, MQL, CYPHER, GRAPHQL)

| Data Language | Dangerous Sinks / Privilege Traps | Safe Defensive Pattern | Severity |
| :--- | :--- | :--- | :--- |
| **PostgreSQL (`PL/pgSQL`)** | `EXECUTE 'SELECT ... ' \|\| arg` concat; `SECURITY DEFINER` function missing `SET search_path = pg_catalog, <schema>`; pooler session var `SET app.tenant` leak | `EXECUTE format('... %I ...', col) USING val`; `SECURITY DEFINER SET search_path = ...`; `SET LOCAL` + `DISCARD ALL` | **HIGH–CRITICAL** |
| **SQL Server (`T-SQL`)** | `EXEC(@sqlString)` concatenation; enabled `xp_cmdshell`; `WITH EXECUTE AS OWNER` on untrusted DBs | `EXEC sp_executesql @stmt, N'@p NVARCHAR(100)', @p = @userVal`; disable `xp_cmdshell` | **CRITICAL–HIGH** |
| **Oracle (`PL/SQL`)** | `EXECUTE IMMEDIATE '...' \|\| var`, `DBMS_SQL` concatenation; `AUTHID DEFINER` shadowing | `DBMS_ASSERT` for identifier validation + `USING :bindVar`; default `AUTHID CURRENT_USER` | **CRITICAL–HIGH** |
| **MySQL / MariaDB Stored Routines** | Dynamic `PREPARE stmt FROM CONCAT(...)`; `SQL SECURITY DEFINER` broad grants; `LOAD DATA LOCAL INFILE` enabled | Parameterized `?` `USING @var`; restrict `LOCAL INFILE` on clients & servers | **HIGH** |
| **MongoDB (MQL) & Neo4j (`Cypher`) & GraphQL** | Passing raw JSON objects containing `$where`/`$regex`/`$lookup`; interpolated `MATCH (u {name: '` + x + `'})` Cypher strings; resolvers skipping per-field `@auth` checks | Validate scalar DTOs (`zod`), set `javascriptEnabled: false`, bind Cypher `$param` maps, check auth inside every resolver | **HIGH** |
