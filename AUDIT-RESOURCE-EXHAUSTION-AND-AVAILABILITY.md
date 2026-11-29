# RESOURCE EXHAUSTION, AMPLIFICATION & AVAILABILITY AUDIT
### Source-Reviewable Algorithmic DoS, Resource Leaks, Quota Bypass & Recovery Cascading Analysis (`AUDIT-RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`)

> **Use When:** Untrusted HTTP requests, RPC/queue messages, uploaded files, query parameters, regexes, AI/agent loops, or tenant workloads can amplify CPU, memory, disk, file descriptors, database connections, worker slots, queue depth, or paid API spend—or trigger fatal crashes/deadlocks in shared processes.
> **Domain Code:** `AVA` | **Critical Safety Guardrail:** **NEVER stress-test, saturate, flood, or benchmark availability against live or shared services.** Verify solely through code-level complexity/bound analysis, small isolated boundary fixtures (`n = 10, 20, 40`), mocked downstream calls, and deterministic local cancellation tests.

---

## 0. CORE DISCIPLINE & TAXONOMY

Every confirmed `AVA` finding requires an **untrusted input-to-cost path**, a **missing effective bound** (across API gateway, parser, runtime, DB, and tenant quotas), and **non-self shared impact** (degrading other tenants, shared worker pools, safety functions, or operator-owned compute/API spend). Self-limiting slowdown confined to a caller's own local CLI process is **not** a service vulnerability.

- **Primary Weakness Classes (max 2–3 per finding):** `Denial of Service`, `Resource Exhaustion`, `Algorithmic Complexity`, `Unchecked Allocation`, `Deadlock / Race Condition`, `Improper Cleanup`, `Fail-Open Recovery`.
- **Severity Calibration (`AUDIT-CORE-METHODOLOGY.md`):**
  - **CRITICAL:** Unauthenticated single or tiny bounded request reliably crashes/deadlocks shared multi-tenant service or exhausts cluster-wide critical storage/quota without auto-recovery.
  - **HIGH:** Unauthenticated or low-privilege request causes persistent worker starvation, OOM kill, queue head-of-line halt, or severe unbounded paid API/compute amplification affecting unrelated users.
  - **MEDIUM:** Authenticated/tenant-scoped amplification requiring repeated bounded calls or bypassed per-tenant quota without persistent global outage.
  - **LOW / INFORMATIONAL:** Missing defensive secondary limits already mitigated by upstream gateway caps (`needs_validation` if upstream caps live outside repo).

---

## 1. COMPUTATIONAL & ALGORITHMIC AMPLIFICATION

### 1.1 Superlinear Parsing, Matching & Evaluation (`ReDoS` & Complexity Bombs)
- **Flaw:** Attacker-controlled strings reach backtracking regex engines (`RegExp`, Python `re`, .NET default `Regex`, Java `Pattern` without linear timeout), deeply nested JSON/YAML/XML/GraphQL/AST parsers, recursive template/formula evaluators, user-controlled graph traversal, or non-randomized hash maps/sorts degrading to $O(n^2)$ or $O(2^n)$.
- **Audit Steps:**
  1. Grep regexes with nested quantifiers `(a+)+`, `(a|aa)+`, overlapping alternations, or dynamically constructed `new RegExp(userInput)`.
  2. Check JSON/XML/YAML/CSV/GraphQL parsers for max recursion depth, alias expansion (YAML `&anchor`/`*alias`, XML entity expansion), and query-AST node caps.
  3. Derive worst-case time complexity on the largest payload allowed by upstream body limits.
- **Safe Replacements:** Linear-time regex engines (`re2`, .NET `RegexOptions.NonBacktracking` + explicit `TimeSpan` timeout), bounded parser depth/token/node limits, randomized SipHash/SwissTable maps, iterative bounded traversals.

### 1.2 Decompression & Representation Amplification
- **Flaw:** Size checks occur on compressed bytes (`.zip`, `.gz`, `.br`, `.zstd`, HTTP `Content-Encoding`) or compact containers (`.svg`, `.pdf`, `.png`/pixel dimensions, `.xlsx`, font tables, sparse matrices/JSON blobs) rather than post-expansion bytes, uncompressed dimensions, or total extracted file count.
- **Safe Replacements:** Enforce byte caps inside streaming decompressor readers (`io.LimitReader` / `CountingInputStream`) AFTER decompression; validate image `width * height * bpp` from header metadata before pixel buffer allocation; limit archive entry count, nesting depth, and total unpacked size.

### 1.3 Database & Downstream Query Amplification
- **Flaw:** One bounded API/GraphQL request triggers full-table scans, Cartesian joins, missing-limit aggregations, unbounded `IN (...)` / `$or` filter arrays, unauthenticated regex search queries (`$regex`), deep GraphQL relation fan-out (N+1 x N+1), or unbounded offset/limit pagination (`limit=9999999`).
- **Safe Replacements:** Enforce strict server-side maximum page size (prefer cursor pagination), query complexity/depth cost analyzers, indexed mandatory predicates, statement timeouts (`statement_timeout`, `max_execution_time`), and `DataLoader` batching limits.

---

## 2. RESOURCE ACCUMULATION, LEAKS & DETACHED WORK

### 2.1 Unbounded Buffering & High-Cardinality State Explosion
- **Flaw:** Request bodies buffered fully in memory before size validation, out-of-order HTTP/2/WebSocket/QUIC frames held indefinitely, unbounded `multipart` file counts, unbounded cache keys / Prometheus metric labels driven by request paths/headers, or unbounded in-memory session/subscription maps without LRU eviction or TTL.
- **Audit Check:** Compare **per-item limit** against **aggregate limit** (e.g., 10,000 tiny 1-byte chunks/items evading a 1 KB message check can still exhaust process heap or DB rows). Check disconnect/partial-parse/timeout cleanup hooks.

### 2.2 File Descriptor, Handle, Subprocess & Temp-File Leaks
- **Flaw:** Error, exception, early return, timeout, or partial parse branches skip `close()` / `dispose()` / `finally` / `defer` / `using` / `waitpid()`, leaking sockets, OS file descriptors, DB cursors, child processes, timers, or temporary upload directories until host limits (`EMFILE`/`ENFILE`) fail requests globally.
- **Audit Pattern:** Trace every `open`, `spawn`, `CreateFile`, `HttpResponse`, `DbConnection`, and temp directory across exception/error-return paths; demonstrate deterministic leak growth over 10–50 tiny local error iterations.

### 2.3 Detached Work After Cancellation or Disconnect
- **Flaw:** Client HTTP timeout, TCP disconnect, user cancellation, or late auth rejection aborts the handler response while background DB queries, regex scans, LLM streaming completions, file transcoding, or worker tasks run uncancelled without propagated `Context` / `CancellationToken` / `AbortSignal` or wall-clock deadlines.
- **Safe Replacement:** Propagate request cancellation tokens (`ctx.Done()`, `req.signal`, `CancellationToken`) end-to-end into SQL drivers, HTTP clients, SDKs, subprocess groups, and async workers with hard absolute deadlines.

---

## 3. QUOTA, ACCOUNTING & SCHEDULER EXHAUSTION

### 3.1 Pre-Authentication Work Imbalance
- **Flaw:** Expensive operations—large body parsing, JSON/protobuf decoding, Argon2/bcrypt key derivation, asymmetric signature verification on giant tokens, decompression, or external JWKS/webhook lookups—execute **before** authentication, signature check, or earliest byte/rate caps.
- **Safe Replacement:** Gate pre-auth requests with tiny header/body size ceilings, rapid header validation, constant-size token length caps, and rate/concurrency buckets prior to heavy CPU or cryptographic operations.

### 3.2 Quota-Accounting Scope & Reset Bypasses
- **Flaw:** Rate limits or tenant spend budgets key on attacker-controlled values (`X-Forwarded-For`, unnormalized URL path casing/trailing slashes, query parameters, mutable client IDs), suffer read-modify-write distributed races on Redis counters, wrap on integer overflow, reset on reconnect/token refresh, or allow one sub-account to burn another principal's pool.
- **Safe Replacement:** Key strictly on verified edge peer IP or immutable authenticated `tenant_id`, normalize routes prior to metering, use atomic server-side Lua/Redis token buckets, and enforce per-tenant AND global circuit ceilings.

### 3.3 Worker, Pool & Priority Starvation
- **Flaw:** Untrusted/low-priority requests hold shared mutexes/DB transactions across slow external I/O, block single-threaded event loops (`fs.readFileSync`, CPU loops in Node/Python async workers), saturate shared thread/connection pools without separate bulkheads, or abuse priority queues without aging/fairness.
- **Safe Replacement:** Isolate slow/untrusted workloads into dedicated worker bulkheads (`Semaphore` / isolated queue partitions), forbid synchronous I/O inside async loops, and never hold locks or DB transactions across network calls.

---

## 4. FAILURE CASCADES, POISON RECORDS & UNSAFE RECOVERY

### 4.1 Reachable Fatal Errors, Panics & Deadlocks
- **Flaw:** Untrusted input hits array panic (`unwrap()`/`.expect()` in Rust, nil-pointer dereference in Go, uncaught fatal exception in Node, `assert()`/`abort()` in C/C++) or triggers inconsistent multi-lock acquisition order (deadlock/livelock) on a shared process.
- **Audit Scope Rule:** Even if a supervisor restarts crashed workers, measure startup recovery window, crash-loop churn, and shared state corruption (`needs_validation` only if supervisor isolation lives outside repo).

### 4.2 Synchronized Retry Storms & Fail-Open Cache Collapse
- **Flaw:** Downstream timeouts trigger immediate or exponential retries **without randomized jitter, total retry budget caps, or circuit breakers**, multiplying incident load exponentially; or cache expiry triggers concurrent thundering-herd DB rebuilds without request coalescing (`singleflight`).

### 4.3 Poison-Record Head-of-Line Blocking & Unsafe Recovery Rollback
- **Flaw:** A single malformed queue message, corrupted migration row, or oversized tenant event fails deterministically at offset `K` and triggers infinite redelivery instead of bounded DLQ quarantine—halting all subsequent tenants sharing that partition/worker. Likewise, crash recovery reloads unbounded in-memory state or re-ingests the poison payload directly.
- **Safe Replacement:** Bounded retry counts + Dead-Letter Queue quarantine with per-tenant/per-partition error isolation; idempotent crash recovery enforcing current quota & payload bounds before re-enqueueing.

---

## 5. INPUT-TO-RESOURCE TRACE TABLE & BOUNDED PROOF RULES

When auditing any target path, build this table before classifying findings:

| Trace Column | Concrete Value Required |
| :--- | :--- |
| **Untrusted Entry & Size** | Shortest/smallest accepted input (`bytes`, items, depth) & auth requirement |
| **Pre-Auth vs Post-Auth Work** | CPU/crypto/alloc/IO executed before auth & size gates reject |
| **Amplification Factor / Retention** | Asymptotic growth curve ($O(n^2)$, $O(2^n)$), expansion ratio, or per-call leaked handle |
| **Enforced Upstream/Runtime Bounds** | Gateway body limit, timeout, parser depth, tenant quota, bulkhead pool (check outside repo -> `needs_validation`) |
| **Shared Blast Radius & Recovery** | Single request, tenant partition, shared worker pool, global DB/API spend, or permanent poison halt |

### Validation Gate Checklist (`AVA`)
1. Confirm no source-visible gateway/framework/DB/pool limit prevents the growth curve; if deployed gateway or autoscaling limits live outside repo, classify as **`needs_validation`** with exact owner check.
2. Demonstrate growth only via small bounded local inputs (e.g., lengths 8, 16, 24 with strict timeout) or unit-level leak counts (e.g., checking open FDs after 20 malformed inputs in an isolated test harness).
3. Prioritize findings by: **Unauthenticated -> Low attacker cost -> Superlinear/Persistent leak -> Cross-tenant/Global blast radius -> Poor auto-recovery**.
