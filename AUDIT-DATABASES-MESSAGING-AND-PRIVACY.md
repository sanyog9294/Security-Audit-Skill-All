# AUDIT MODULE: DATABASES, SEARCH, MESSAGING & PRIVACY GOVERNANCE
### Defensive AI Agent Audit Manual for Relational/NoSQL Engines, Caches, Search/Vector Stores, Event Brokers & Data Protection (GDPR/HIPAA/CCPA)

> **Audit Scope:** Read-only database, cache, broker, and privacy compliance inspection procedures. Never run destructive `DROP`/`TRUNCATE`/`DELETE` queries or export bulk sensitive PII/PHI datasets during audit verification.

---

## 0. TAXONOMY & SEVERITY MODEL

- **Parent Weakness Classes / Tactics:** `Broken Access Control`, `Injection`, `Cryptographic Failure`, `Information Disclosure`, `Privacy Violation`, `State Desynchronization`.
- **Qualitative Severity Tiers:**
  - **CRITICAL:** Unauthenticated internet/LAN exposure of database/cache/search engines (`0.0.0.0`), plaintext unencrypted backup buckets, or cross-tenant Row-Level Security bleed.
  - **HIGH:** `SECURITY DEFINER` missing `search_path`, unauthenticated broker topics, missing pre-filter tenant scoping in Vector DBs, incomplete deletion violating right-to-erasure across downstream stores, or PII/credentials in shared application logs.
  - **MEDIUM:** Missing EXIF stripping on user uploads, tracking scripts firing prior to consent/`Sec-GPC`, unredacted session-replay inputs, or deterministic search index frequency leakage.
  - **LOW / INFORMATIONAL:** Missing automated table retention TTLs or hardening advisories.

---

## 1. RELATIONAL DATABASE ENGINE AUDIT (POSTGRESQL, MSSQL, MYSQL, ORACLE)

### 1.1 Read-Only PostgreSQL Hardening Inspection Queries
```sql
-- 1. Identify SECURITY DEFINER functions lacking an explicit pinned search_path
SELECT n.nspname AS schema_name, p.proname AS func_name, p.proconfig
FROM pg_proc p JOIN pg_namespace n ON p.pronamespace = n.oid
WHERE p.prosecdef = true AND (p.proconfig IS NULL OR NOT (array_to_string(p.proconfig, ',') LIKE '%search_path=%'));

-- 2. Verify Row-Level Security (RLS) enforcement & SSL requirements
SELECT schemaname, tablename, rowsecurity FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema');
SHOW ssl;
```
- **Checks Across RDBMS Engines:**
  - **PostgreSQL:** Audit `pg_hba.conf` (`reject`/`scram-sha-256` with `hostssl`; zero `trust` auth), enforce `FORCE ROW LEVEL SECURITY` on multi-tenant tables, configure connection poolers (PgBouncer) with `server_reset_query = DISCARD ALL`, and require `SET LOCAL` per transaction (**HIGH–CRITICAL**).
  - **SQL Server (`MSSQL`):** Check `xp_cmdshell` and `Ole Automation Procedures` (`SELECT name, value_in_use FROM sys.configurations`), audit `EXECUTE AS` module signing, enforce TLS `Force Encryption`, prefer Windows/Managed Identity auth (**HIGH–CRITICAL**).
  - **MySQL / MariaDB:** Audit `local_infile = OFF`, `require_secure_transport = ON`, inspect `mysql.user` host bindings (`'%'` wildcards), verify least-privilege schema grants (**HIGH**).
  - **Oracle:** Audit `EXECUTE IMMEDIATE` procedures for `DBMS_ASSERT` + `:bind` usage, default `AUTHID CURRENT_USER`, restrict `UTL_HTTP`/`UTL_FILE` network egress grants (**HIGH**).

---

## 2. NOSQL, IN-MEMORY CACHES & SHARED CDN AUDIT

| Engine / Layer | Misconfiguration / Risk Condition (Flag) | Required Defensive Control | Severity |
| :--- | :--- | :--- | :--- |
| **Redis / Valkey** | `protected-mode no`, `bind 0.0.0.0`, no ACL passwords, unrestricted `CONFIG`/`SAVE`/`FLUSHALL`/`EVAL` | Bind loopback/private VPC + TLS, dedicated ACL users (`-@dangerous`), static Lua functions with `lua-time-limit` | **CRITICAL** |
| **MongoDB** | Missing `--auth`, `javascriptEnabled: true`, raw JSON request objects passed into `.find()` / `$where` / `$lookup` | Enforce SCRAM-SHA-256 + TLS/X.509, set `javascriptEnabled: false`, validate flat primitives (`zod`) before query construction | **CRITICAL** |
| **Memcached / Varnish / CDN** | Exposed UDP/TCP ports without SASL/firewalling; URL-only cache keys missing `Tenant-ID`/`Host` separation | Bind private network with firewalling; scope cache keys per tenant/auth; set `Cache-Control: private, no-store` on user routes | **HIGH–CRITICAL** |

---

## 3. SEARCH ENGINES, VECTOR DATABASES & DATA WAREHOUSES

- **Elasticsearch / OpenSearch:** Confirm security plugin (`xpack.security.enabled: true` / OpenSearch Security) + TLS + RBAC active on HTTP port `9200` and transport `9300`; set `script.allowed_types: stored` to block untrusted inline Painless script execution (**CRITICAL–HIGH**).
- **Vector Databases (`pgvector`, Pinecone, Qdrant, Weaviate, Milvus):** Verify tenant isolation is applied **BEFORE** top-k Approximate Nearest Neighbor similarity ranking (mandatory server-derived `tenant_id` pre-filters or isolated per-tenant collections/indexes), never post-filtered or built via user-concatenated filter strings (**HIGH**).
- **Cloud Data Warehouses (`Snowflake`, `BigQuery`, `ClickHouse`):** Audit `CREATE STAGE` / `EXTERNAL FUNCTION` / `url()` table-function permissions to prevent unauthorized data egress; apply VPC Service Controls / Network Policies and column-level dynamic data masking on PII columns (**HIGH**).

---

## 4. EVENT STREAMING & MESSAGE BROKER AUDIT (KAFKA, RABBITMQ, NATS, MQTT)

```sh
# Read-only Kafka ACL and broker configuration inspection
kafka-acls.sh --bootstrap-server <broker:9093> --list
grep -E "^(listeners|security\.inter\.broker\.protocol|allow\.everyone\.if\.no\.acl\.found)" server.properties

# Read-only RabbitMQ user/vhost/permission inventory
rabbitmqctl list_users
rabbitmqctl list_permissions -p /
```
- **Audit Baseline:** Disable `allow.everyone.if.no.acl.found` and anonymous/guest defaults; require TLS + SASL (`SCRAM-SHA-512` / mTLS) for clients AND inter-broker links; eliminate wildcard topic permissions (`*`, `#`, `>`) in favor of least-privilege per-service read/write topic ACLs (**HIGH**).

---

## 5. PRIVACY, DATA PROTECTION & COMPLIANCE AUDIT (GDPR / HIPAA / CCPA)

| Privacy Control Domain | White-Box / Config Defect Pattern | Required Remediation Control | Severity |
| :--- | :--- | :--- | :--- |
| **Log & Crash Redaction** | Unmasked request bodies, auth tokens, SSNs, or emails written to `logger.*` or crash trackers (`Sentry`) | Allowlist logged attributes, deploy automated PII/token redaction filters, keep tokens out of URL query strings (`Referrer-Policy: no-referrer`) | **HIGH** |
| **Session Replay & Telemetry** | Frontend replay SDKs recording unmasked inputs (`maskAllInputs: false`) or sensitive DOM panels | Enable strict input/text masking (`maskAllInputs: true`, `blockClass`) by default | **HIGH** |
| **EXIF / Metadata Scrubbing** | Serving user images/PDFs directly without stripping EXIF GPS coordinates & author tags | Server-side re-encoding / metadata strip (`sharp` without `.withMetadata()`, `exiftool -all=`) before persistence | **MEDIUM** |
| **Right-to-Erasure & Backups** | Soft-delete SQL flags omitting cascading deletes in caches, search indexes, data lakes, & unencrypted snapshots | Event-driven erasure propagation + per-user/tenant DEK cryptographic erasure; enforce KMS CMK encryption on all DB/WAL backups | **HIGH** |
| **Data Residency & Consent** | Multi-region replication outside authorized sovereign boundaries; analytics/pixels ignoring consent or `Sec-GPC: 1` | Enforce org-policy/SCP geo-fencing (`aws:RequestedRegion`), gate non-essential trackers strictly behind verified consent state | **MEDIUM–HIGH** |
| **Retention & Anonymization** | Infinite retention tables without TTLs; differential privacy APIs lacking cumulative epsilon budget tracking | Enforce lifecycle/partition TTLs; enforce DP budget ledgers and quasi-identifier coarsening ($k$-anonymity) | **MEDIUM–HIGH** |

---

## 4B. RPC, STREAMING & MESSAGE-BROKER SEMANTICS AUDIT

**Parent Weakness Classes / Tactics:** `Broken Access Control`, `State Desynchronization`, `Improper Input Validation`

- **Unary vs. Streaming / Gateway Interceptor Parity:** Verify authentication, authorization, and `tenant_id` extraction apply uniformly across unary RPCs, server/client/bidirectional streams, gRPC reflection/health services, REST-transcoded gateways, and compatibility aliases (**HIGH** if streaming messages skip per-item auth after handshake).
- **Channel Peer Identity vs. Claimed Application Principal:** Never treat internal network location, mTLS peer identity, or forwarded envelope headers as sufficient when request bodies declare a user/tenant/sender field—deterministically bind channel identity to authorized tenants and reject body spoofing.
- **Framing, Union/Enum Defaults & Canonicalization Disagreement:** Compare generated/custom wire bindings, duplicate/unknown fields, compression limits, and `switch`/`default` enum zero-values to verify consumers do not assign unintended privileges or accept divergent values from proxy/producer parsers.
- **Broker Delivery, Outbox & Idempotency Contracts:**
  - Validate correlation/reply IDs (`reply_to`, webhook callbacks, cancellation IDs) against authenticated requester + tenant + active operation so peers cannot hijack or cancel unrelated jobs.
  - Inspect Dead-Letter Queues (`DLQ`), error topics, and retry views for unredacted cross-tenant payloads or tokens exposed to lower-trust operators.
  - Reject unsigned/unauthenticated "control plane" events (admin migrations, provider callbacks) embedded on shared data queues without cryptographic signature + topic/account/audience verification.
  - Require tenant-scoped idempotency keys, sequence/version monotonicity (preventing stale revoked memberships from overwriting current ACLs), transactional outbox ordering (commit before reliable ack / idempotent consumer retry), and atomic compensating guards across multi-consumer workflows.

---

## 5B. DATA ISOLATION, DERIVED COPIES & LIFECYCLE CONTRACTS AUDIT

**Parent Weakness Classes / Tactics:** `Broken Access Control`, `Information Disclosure`, `State Desynchronization`

| Lifecycle / Isolation Surface | High-Risk Flaw Mechanism | Mandatory Verification & Safe Control |
| :--- | :--- | :--- |
| **Composite Keys & Namespaces** | Cache keys, object storage paths, unique constraints, search doc IDs, or deduplication keys omit `tenant_id` / environment prefix | Trace Redis/memcached keys, S3/GCS paths, and global DB unique indexes across two dummy tenants; prepend authenticated `tenant_id` |
| **Policy vs. Raw/Admin Client Drift** | ORM default scopes or PostgreSQL RLS disagree with raw SQL joins, views, aggregates, background workers, or `unscoped` service clients | Audit every `unscoped`/`bypassRLS`/background query to confirm explicit tenant scoping survives across background jobs and error fallbacks |
| **Signed Reference & Blob Overreach** | Pre-signed object URLs, attachment IDs, or share links survive ACL downgrades or grant list/overwrite/namespace breadth beyond intent | Bind signed URLs to exact object key, HTTP method (`GET`/`PUT`), version, tenant scope, and short expiry; proxy auth-sensitive downloads |
| **Derived Data ACL Drift** | Primary record permission changes/deletes omit synchronous or bounded invalidation on Elasticsearch/vector indexes, CDN caches, thumbnails, previews, RSS, or analytics exports | Trace one private record through create -> ACL revoke -> delete across search, cache, thumbnails, and export views; enforce query-time ACL filtering |
| **Oracles & Aggregate Leaks** | Search/filter/sort parameters, `COUNT(*)`, unique constraint errors, notifications, or timing differences allow cross-tenant record inference | Disable sorting/filtering on unauthorized private columns and return generic conflict/not-found errors |
| **Export, Import, Restore & Migration** | Bulk exports skip per-row/field ACLs or include soft-deleted data; imports/restores overwrite owners/ACLs or bypass current policy; legacy/backfill rows lack tenant/ACL defaults | Apply field/row DTO projections inside export iterators; revalidate owner, schema, uniqueness, and revoked roles during import/restore/migration |
| **Deletion Tombstone & Retry Overrun** | Soft-delete/revocation completes in primary DB while queued retries, DLQ replays, or analytics jobs recreate or expose the deleted entity | Propagate monotonic version tombstones checked idempotently by async consumers prior to mutating derived stores |

---

## 6. SAFE QUERY, POOLING & PRIVACY CODE PATTERNS

```sql
-- SAFE POSTGRESQL SECURITY DEFINER FUNCTION TEMPLATE:
CREATE OR REPLACE FUNCTION app.get_tenant_summary(p_tenant_id uuid)
RETURNS TABLE(item_count bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app
AS $$
BEGIN
    RETURN QUERY SELECT COUNT(*) FROM app.items WHERE tenant_id = p_tenant_id;
END;
$$;
```

```javascript
// SAFE VECTOR DB & PRIVACY HYGIENE (Node.js / TypeScript):
// 1. Always inject server-derived tenant_id into pre-filter metadata constraints:
const results = await vectorIndex.query({
  vector: queryEmbedding,
  topK: 10,
  filter: { tenant_id: { $eq: authenticatedSession.tenantId } },
});

// 2. Strip uploaded image EXIF/GPS metadata & allowlist structured logs:
const cleanBuffer = await sharp(uploadedBytes).rotate().toBuffer(); // omits .withMetadata()
logger.info("Media uploaded", { userId: req.user.id, bytes: cleanBuffer.length });
```

### Final Database, Messaging & Privacy Checklist
- [ ] RDBMS `SECURITY DEFINER` / `EXECUTE AS` routines pin `search_path` / use parameterized `sp_executesql` / `DBMS_ASSERT`.
- [ ] PostgreSQL multi-tenant RLS enabled with `FORCE ROW LEVEL SECURITY`, `SET LOCAL` per transaction, and PgBouncer `DISCARD ALL`.
- [ ] Redis/MongoDB/Elasticsearch disable anonymous network access and unsafe inline dynamic server scripting (`javascriptEnabled: false`).
- [ ] Kafka/RabbitMQ/MQTT enforce TLS + SASL/mTLS and explicit per-service topic ACLs with zero wildcards.
- [ ] Logs, crash reports, and replay tools redact tokens/PII; EXIF stripped; backups KMS-encrypted; deletion cascades cleanly.
