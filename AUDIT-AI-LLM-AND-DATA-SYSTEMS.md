# AUDIT MODULE: AI, LLM, RAG & AGENTIC SYSTEMS
### Defensive Architecture, Code Inspection, and Configuration Audit Manual (OWASP LLM Top 10, MCP, & RAG)

> **Audit Scope & Rules of Engagement:** This manual defines strictly defensive inspection procedures for Large Language Model (LLM) applications, Retrieval-Augmented Generation (RAG) pipelines, Model Context Protocol (MCP) integrations, autonomous agents, and ML artifact pipelines. All verification relies on static code tracing, schema/configuration inspection, and read-only checks.

---

## 0. ARCHITECTURE INTAKE & TRUST BOUNDARY MAPPING

Before inspecting code or configurations, map every trust boundary where untrusted data crosses into model context, tool execution, or client rendering:

| Boundary Transition | Untrusted Input Source | Privileged Target Context | Primary Audit Focus |
| :--- | :--- | :--- | :--- |
| **Ingress -> Prompt Builder** | User queries, uploaded docs, web pages, emails, DB text | System directives & developer instructions | Role separation, framing, boundary escaping |
| **Ingress -> Vector Store / RAG** | Shared corpora, multi-tenant docs, external feeds | Retrieved prompt context & citation claims | Pre-filter RBAC/ACL, tenant isolation, provenance |
| **LLM Output -> Downstream Sink** | Model completions, structured JSON, generated SQL/HTML | Browser DOM, SQL engine, OS process, filesystem | Contextual sanitization, parameterized binding, path jails |
| **LLM Tool Call -> Tool / MCP Host** | Model-selected tool names & arguments | APIs, databases, local processes, remote MCP servers | Schema validation, OBO user auth, HITL gates, sandboxing |
| **Artifact Registry -> Runtime** | Model weights, tokenizers, datasets, Python/JS packages | ML worker memory & training pipelines | Safe serialization (`safetensors`), pinned SHAs, SCA |

---

## 1. OWASP LLM01 — PROMPT & CONTEXT INJECTION RESILIENCE AUDIT
**Parent Weakness Classes / Tactics:** `Injection`, `Improper Input Validation`, `Defense Evasion`

### 1.1 Structural Separation Checks
Verify that the application enforces strict structural separation between trusted system directives, untrusted user input, and untrusted retrieved content (RAG chunks, emails, PDFs, tool outputs).

- **Audit Checklist:**
  - [ ] System instructions are passed exclusively via the provider's privileged instruction channel (`system` / `developer` role or `system_instruction` parameter), never concatenated into the `user` prompt string.
  - [ ] Retrieved documents, emails, and tool results are serialized inside explicit data-only containers (e.g., structured JSON objects or escaped XML delimiters with `trusted="false"` metadata), never interpolated via raw string formatting (`f"..."`, `.format()`, template literals).
  - [ ] Security-critical decisions (authorization, scope limits, allowed actions, data filtering) are enforced deterministically in application code outside the LLM, never delegated solely to natural-language instructions.
  - [ ] Multi-turn conversation history is stored per authenticated session with role integrity preserved so client requests cannot inject spoofed `system` or `assistant` role messages.

#### Unsafe Concatenation -> Safe Structural Separation
```python
# UNSAFE SINK: Flat string interpolation merges instructions, user text, and RAG data
prompt = f"{SYSTEM_POLICY}\nContext:\n{rag_chunk_text}\nUser Question:\n{user_query}"
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": prompt}],
)

# SAFE REPLACEMENT: Role isolation + escaped data-only serialization + deterministic policy gate
import html, json

safe_context = json.dumps(
    [{"source_id": doc.id, "trusted": False, "content": html.escape(doc.text)} for doc in authorized_docs]
)
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[
        {"role": "system", "content": SYSTEM_POLICY},
        {"role": "user", "content": f"<untrusted_context>\n{safe_context}\n</untrusted_context>\n<user_query>\n{html.escape(user_query)}\n</user_query>"},
    ],
)
```

### 1.2 Indirect Injection Surface Inventory
Inventory every external or semi-trusted data source ingested into the model context window and verify how each channel is normalized and isolated:

| Indirect Surface | Common Ingestion Path | Architectural Flaw to Flag | Required Defensive Control |
| :--- | :--- | :--- | :--- |
| **Web Scraping / Fetching** | Headless browser, `requests`, `fetch`, search APIs | Hidden DOM nodes (`display:none`), HTML comments, `<meta>` tags, or `<script>` text passed raw to LLM | Extract visible text via sanitized DOM parser; strip HTML/comments/hidden CSS elements; wrap as untrusted data |
| **Emails & Support Tickets** | IMAP/Graph API, Zendesk/Jira webhooks | Subject/body/headers concatenated into triage agent context with write-tool access | Isolate ticket body in data-only fields; block automatic write/external-send tools without HITL confirmation |
| **Documents (PDF, DOCX, Images)** | `pypdf`, `pdfminer`, OCR, multimodal vision APIs | Hidden white-on-white PDF text, embedded annotations, DOCX comments, image EXIF/alt-text | Normalize text; strip annotations/metadata where unused; treat extracted text and OCR output as untrusted |
| **Database Text Fields** | CRM notes, user profiles, product descriptions | Stored third-party records read into summary/SQL-copilot prompts without escaping | Apply field-level schema typing, length caps, and explicit untrusted context demarcation |
| **MCP Server Tool Responses** | `tools/call` and `resources/read` payloads | Remote tool outputs treated as trusted assistant instructions or driving dynamic tool selection | Wrap tool outputs as untrusted tool-role data; enforce fixed allowlisted execution graphs and schema checks |

### 1.3 Safe Boundary Checks & Verification Approach
Verify injection resilience purely defensively without using adversarial override or jailbreak strings:
1. **Static Taint Trace:** Trace every parameter entering prompt templates back to request bodies, database columns, file parsers, and tool outputs; confirm none cross into `system`/`developer` message slots.
2. **Delimiter Escaping Verification:** Submit benign structural delimiter markers (e.g., closing XML tags like `</untrusted_context>` or JSON braces `{"role":"system"}`) inside test user/document fields and verify in logs/AST that the serializer escapes or quotes them rather than breaking out of the data envelope.
3. **Guardrail Fail-Closed Check:** Inspect input/output policy classifier calls (e.g., content safety or prompt-guard middleware) to verify network errors, timeouts, or parse failures fail closed (`deny`/`block`) rather than silently bypassing checks.
4. **Role Spoofing Check on Chat APIs:** Inspect API schemas (Pydantic/Zod) for `/chat` or `/completions` endpoints to verify clients can only submit user-authored message content and cannot supply `role: "system"` or `role: "developer"` entries in message arrays.

---

## 2. OWASP LLM02 — IMPROPER OUTPUT HANDLING AUDIT
**Parent Weakness Classes / Tactics:** `Injection`, `Improper Output Neutralization`

LLM outputs must be treated as untrusted external data at every downstream consumer boundary.

### 2.1 Sink-to-Safe Replacement Matrix
| Output Consumer | Unsafe Sink Pattern | Safe Replacement / Remediation Control |
| :--- | :--- | :--- |
| **HTML / Markdown UI** | `dangerouslySetInnerHTML`, `v-html`, `innerHTML`, `rehype-raw`, `marked(..., { html: true })` | Render via safe React/Vue text bindings or sanitize AST with `DOMPurify.sanitize()` / `bleach.clean()`; allowlist `https://` and `mailto:` links only |
| **SQL Database Query** | `cursor.execute(f"... {llm_sql}")`, Prisma `$queryRawUnsafe`, string-built `WHERE` | Parse LLM output into structured JSON filter AST; validate column/operator allowlists; execute parameterized queries under read-only DB role |
| **Code / OS Command** | `eval()`, `exec()`, `Function()`, `vm.runInContext()`, `subprocess(..., shell=True)`, `child_process.exec()` | Replace dynamic evaluation with static action dispatch table (`ALLOWED_ACTIONS[action_name]`) or `subprocess.run([bin, arg], shell=False)` |
| **Filesystem Paths** | `open(os.path.join(base, llm_path))`, `fs.readFile(path.join(base, llmPath))` | Canonicalize via `Path.resolve(strict=True)` / `fs.realpathSync`; verify `resolved.is_relative_to(base)` and reject symlinks |
| **HTTP Redirect / Fetch** | `requests.get(llm_url)`, `fetch(llm_url)` | Enforce `https` scheme, DNS resolution check blocking loopback/RFC1918/link-local (`169.254.0.0/16`), and static domain allowlist |

### 2.2 Static Audit Checklist for Output Consumers
- [ ] **XSS & CSP Controls:** Confirm markdown renderers disable raw HTML passthrough, block `javascript:` and `data:` URIs in generated links/images, and enforce strict `Content-Security-Policy` (`default-src 'self'`; no `'unsafe-inline'` or `'unsafe-eval'`).
- [ ] **SQL Safety:** If text-to-SQL is used, confirm an AST validator (e.g., `sqlglot`) enforces single-statement read-only `SELECT`, blocks DDL/DML/system tables (`INFORMATION_SCHEMA`, `pg_catalog`), injects mandatory tenant predicates, and connects via a read-only database user with query timeouts.
- [ ] **Zero Dynamic Code Execution:** Confirm LLM-generated Python/JS snippets are never executed on the application host (`eval`/`exec`); if code execution is an explicit product feature, isolate it inside an ephemeral, network-disabled microVM/container sandbox (e.g., gVisor/Firecracker) with no host filesystem or credential mounts.
- [ ] **Path Canonicalization:** Verify both lexical traversal (`..`) and post-resolution symlink escapes are rejected before reading or writing any file derived from model output.

---

## 3. OWASP LLM03 — DATA & MODEL POISONING AUDIT
**Parent Weakness Classes / Tactics:** `Data Manipulation`, `Supply Chain Compromise`, `Cryptographic Failure`

### 3.1 Training & Fine-Tuning Corpus Integrity Audit
- [ ] **Dataset Lineage & Versioning:** Verify every pre-training, fine-tuning, and evaluation dataset is tracked via immutable version identifiers (DVC lock hashes, LakeFS commits, Delta/Iceberg snapshot IDs, or Hugging Face dataset commit SHAs) rather than mutable bucket paths (`s3://bucket/latest/`).
- [ ] **Cryptographic Hashing & Signing:** Confirm SHA-256 manifests and cryptographic signatures (Sigstore/Cosign or KMS-backed detached signatures) are verified automatically in CI/training pipelines prior to dataset loading.
- [ ] **Storage Access Separation:** Verify public/external ingestion dropzones are isolated from curated training buckets; only automated validation pipelines with IAM write permissions can promote vetted records into training storage.
- [ ] **PII, Toxicity & Anomaly Filtering:** Verify deterministic pre-training pipelines run automated PII/secret scanners (e.g., Microsoft Presidio, DLP APIs), toxicity/policy classifiers, exact/near deduplication, and statistical label-distribution checks before corpus approval.

### 3.2 RLHF & Feedback Store Integrity Controls
| RLHF / Feedback Component | Architectural Risk | Audit Verification Control |
| :--- | :--- | :--- |
| **Preference / Thumbs Feedback API** | Unauthenticated or Sybil-style bulk submission skews reward modeling | Require authenticated user identity, strict per-user/tenant rate limits, and duplicate feedback deduplication |
| **Implicit Telemetry Logs** | Untrusted user inputs automatically recycled into fine-tuning sets | Enforce explicit opt-in/quarantine separation; never auto-promote raw production prompts into training jobs |
| **Annotation & Promotion Pipeline** | Unreviewed poisoned samples enter SFT/DPO datasets | Require multi-reviewer approval or automated anomaly/drift gating plus immutable audit trail on promotions |

---

## 4. OWASP LLM04 — UNBOUNDED CONSUMPTION & MODEL DOS AUDIT
**Parent Weakness Classes / Tactics:** `Uncontrolled Resource Consumption`, `Denial of Service`

### 4.1 Token, Budget & Execution Limit Matrix
| Control Layer | Required Configuration / Guardrail | Audit Verification Check |
| :--- | :--- | :--- |
| **Ingress Size & Tokenizer Cap** | Pre-flight byte cap + tokenizer count (`tiktoken`/model tokenizer) before API call | Reject oversized payloads/uploads before chunking, embedding, or stuffing context windows |
| **Output Token Cap** | Explicit `max_tokens` / `max_output_tokens` on every inference request | Confirm no completion call omits `max_tokens` or uses provider maximum defaults for public routes |
| **Agent Loop & Step Budget** | Hard `max_iterations`, `recursion_limit`, per-step timeout, retry cap | Verify LangGraph/LangChain/custom `while` loops terminate deterministically on budget exhaustion |
| **Cycle & Repetition Guard** | Track repeated identical tool calls `(tool_name, normalized_args)` | Confirm agents abort or escalate after 2-3 consecutive identical tool calls or state loops |
| **Per-Tenant Quotas & Rate Limits** | Sliding-window RPM and TPM (tokens/min) limits keyed by authenticated tenant/user | Verify rate limiting runs at API gateway/middleware BEFORE LLM or embedding calls |
| **Cost Circuit-Breakers & Stream Abort** | Daily/monthly spend caps + upstream request cancellation on client disconnect | Confirm streaming endpoints attach abort signals (`AbortController` / ASGI disconnect) to cancel upstream inference |

#### Unbounded Agent Loop -> Bounded Deterministic Execution
```python
# UNSAFE SINK: Unbounded loop with unthrottled retries and missing token cap
while True:
    step = llm.invoke(messages)  # No max_tokens, no iteration limit, no wall-clock timeout
    if not step.tool_calls:
        break
    messages.extend(run_tools(step.tool_calls))

# SAFE REPLACEMENT: Hard step budget, wall-clock deadline, token cap, and duplicate-call guard
import time

MAX_STEPS, DEADLINE = 8, time.monotonic() + 30.0
seen_calls = set()
for _ in range(MAX_STEPS):
    if time.monotonic() > DEADLINE:
        raise TimeoutError("Agent wall-clock budget exceeded")
    step = llm.invoke(messages, max_tokens=1024, timeout=10.0)
    if not step.tool_calls:
        break
    call_sig = tuple((c.name, frozenset(c.args.items())) for c in step.tool_calls)
    if call_sig in seen_calls:
        raise RuntimeError("Repeated tool-call cycle aborted")
    seen_calls.add(call_sig)
    messages.extend(run_tools(step.tool_calls))
```

---

## 5. OWASP LLM05 — ML SUPPLY CHAIN & MODEL SERIALIZATION AUDIT
**Parent Weakness Classes / Tactics:** `Deserialization of Untrusted Data`, `Supply Chain Compromise`

### 5.1 Safe Model Weight Formats & Deserialization Sinks
Python `pickle` (and formats built on `pickle`, including `.pkl`, `.pt`, `.pth`, `.bin`, `.ckpt`, `joblib`, `dill`, and NumPy `.npy`/`.npz` with `allow_pickle=True`) executes arbitrary object constructors during deserialization.

- **Weight Format & Loader Sink Matrix:**

| Unsafe Format / API Sink | Security Flaw | Safe Replacement |
| :--- | :--- | :--- |
| `pickle.load()`, `dill.load()`, `cloudpickle.load()`, `joblib.load()` | Arbitrary code execution on untrusted byte stream | Store model tensors in `.safetensors` (`safetensors.torch.load_file`) and metadata in JSON |
| `torch.load(path)` (default `weights_only=False` on older PyTorch) | Unpickles arbitrary Python classes embedded in checkpoints | Enforce `torch.load(path, map_location="cpu", weights_only=True)` or migrate to `safetensors` |
| `np.load(path, allow_pickle=True)` | Unpickles object arrays inside `.npy`/`.npz` archives | Enforce `np.load(path, allow_pickle=False)` |
| `AutoModel.from_pretrained(..., trust_remote_code=True)` | Downloads and executes arbitrary remote repository `.py` modeling scripts | Require `trust_remote_code=False`; review & vendor custom modeling code internally |
| `yaml.load(stream)` / `yaml.unsafe_load(stream)` | Arbitrary object instantiation in model/pipeline configs | Enforce `yaml.safe_load(stream)` |

### 5.2 Model Registry Pinning & ML Dependency Verification
- [ ] **Immutable Revision Pinning:** Verify every `from_pretrained()`, `hf_hub_download()`, and `snapshot_download()` call specifies an explicit 40-character commit SHA in `revision="<commit_sha>"` (never floating `main` or omitted `revision`).
- [ ] **Internal Mirror & Signature Verification:** Confirm production environments pull weights from an organization-controlled artifact registry (S3/GCS/Artifactory/private HF mirror) with verified SHA-256 digests and cryptographic signatures (Sigstore/Model Signing) rather than live public internet downloads at container startup.
- [ ] **GGUF / ONNX / Safetensors Preference:** Verify local/edge inference engines standardize on `safetensors` or verified `GGUF` metadata-only tensor containers and disable legacy pickle fallback paths.
- [ ] **ML Framework Dependency Scanning:** Audit `torch`, `transformers`, `langchain`, `langchain-community`, `llama-index`, `litellm`, `vllm`, `ray`, `mlflow`, and `gradio` against hash-pinned lockfiles (`requirements.txt --require-hashes`, `uv.lock`, `poetry.lock`, `package-lock.json`) and verify CI blocks known vulnerable versions.

---

## 6. OWASP LLM06 — SENSITIVE INFORMATION DISCLOSURE AUDIT
**Parent Weakness Classes / Tactics:** `Information Disclosure`, `Broken Access Control`

### 6.1 Pre-Inference Redaction & Context Hygiene Checklist
- [ ] **Pre-Inference PII & Secret Scrubbing:** Verify an interceptor runs deterministic secret detection (API keys, private keys, JWTs, connection strings) and PII masking (SSNs, payment cards, health IDs) BEFORE prompts leave the application boundary to external LLM providers.
- [ ] **Observability & Telemetry Redaction:** Audit tracing tools (LangSmith, Langfuse, Phoenix, OpenTelemetry, Datadog LLM logs) to confirm prompts, retrieved documents, and tool outputs containing PII, bearer tokens, or session cookies are masked prior to logging.
- [ ] **Zero Secrets in System Prompts:** Inspect all system prompt templates and tool schemas to confirm database credentials, internal API keys, signing secrets, internal hostnames, or confidential authorization bypass logic are never embedded in model context.
- [ ] **Zero Training Data Retention Flags:** For third-party inference APIs, verify contractual and API-level zero-data-retention / opt-out flags are enabled and validated in provider configuration.

### 6.2 Training Record Leakage & Output Egress Controls
- [ ] **Prefer Tenant-Isolated RAG Over Shared Fine-Tuning:** Verify proprietary or single-tenant customer records are NOT fine-tuned into shared multi-tenant model weights (which creates irreversible cross-tenant memorization risk).
- [ ] **Fine-Tuning Hygiene:** Where custom fine-tuning is justified, confirm exact/fuzzy deduplication, sensitive record scrubbing, and canary-token memorization verification prior to deployment.
- [ ] **Egress Response Filtering:** Verify outbound LLM responses pass through an egress filter blocking leaked credentials, internal regex patterns, or cross-tenant identifiers before returning to clients or triggering external webhooks.

---

## 7. OWASP LLM07 & LLM08 — TOOL / PLUGIN DESIGN, MCP & EXCESSIVE AGENCY AUDIT
**Parent Weakness Classes / Tactics:** `Privilege Escalation`, `Broken Access Control`, `Improper Input Validation`

### 7.1 Tool Schema Validation & User Authorization Context
- [ ] **Strict JSON Schema Validation:** Confirm every tool argument is validated server-side AFTER model generation using Pydantic (`extra="forbid"`), Zod (`.strict()`), or JSON Schema (`"additionalProperties": false`), enforcing explicit enums, numeric bounds, and strict string regexes.
- [ ] **End-User Authorization Propagation (No Global Admin Account):** Confirm tools execute using the calling user's scoped identity (OAuth2 On-Behalf-Of token, per-user RBAC session, or row-level security context) rather than a single global admin/service-role key shared across all callers.
- [ ] **Read/Write Separation & Least Privilege:** Confirm read-only agent modes do not register mutating tools (`delete_*`, `update_*`, `send_email`, `run_sql_write`) in the tool definition list at all.

#### Global Admin Tool -> Schema-Validated, User-Scoped Tool
```python
# UNSAFE SINK: Unvalidated dict args executed with global admin client
def handle_tool_call(args: dict):
    return admin_db_client.delete_record(args["table"], args["record_id"])

# SAFE REPLACEMENT: Strict schema validation + end-user authorization + HITL approval token check
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal

class DeleteRecordArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    resource_type: Literal["draft_note", "temp_export"]
    record_id: str = Field(pattern=r"^[a-f0-9-]{36}$")
    approval_token: str = Field(min_length=32)

def handle_delete_tool(raw_args: dict, current_user, hitl_verifier):
    args = DeleteRecordArgs.model_validate(raw_args)
    hitl_verifier.verify_bound_approval(
        token=args.approval_token,
        user_id=current_user.id,
        action="delete_record",
        params={"resource_type": args.resource_type, "record_id": args.record_id},
    )
    return user_scoped_db(current_user).delete_owned_record(args.resource_type, args.record_id)
```

### 7.2 Human-in-the-Loop (HITL) Confirmation Gates
| Operation Category | Examples | Mandatory HITL Gate Requirement |
| :--- | :--- | :--- |
| **Destructive Mutations** | Record deletion, schema drop, file overwrite/unlink | Explicit user UI confirmation displaying exact target ID/path before execution |
| **Financial / Privileged State** | Refunds, fund transfers, IAM role grant, secret rotation | Out-of-band / synchronous approval bound cryptographically to exact action + parameters |
| **External Communications** | Sending emails, Slack posts, webhooks, PR merges | Preview of exact recipient, subject, and body with mandatory user send confirmation |
| **Arbitrary Code / Shell** | Terminal commands, package installs, SQL DDL/DML | Disabled by default; if enabled, explicit per-command review + isolated sandbox |

### 7.3 Model Context Protocol (MCP) Server & Tool-Descriptor Trust Audit
Inspect MCP client configurations (e.g., `mcp_config.json`, `.mcp.json`, server manifests) and runtime wrappers:
- [ ] **Server Inventory & Origin Pinning:** Verify every configured MCP server (`stdio` command or remote `http`/`sse` URL) uses pinned package versions/integrity hashes (never unpinned `npx -y package@latest` or `uvx pkg` at runtime) and authenticated TLS for remote endpoints.
- [ ] **Tool Descriptor Integrity (Anti-Rug-Pull):** Verify tool `name`, `description`, and `inputSchema` fetched via `tools/list` are hashed/pinned at approval time; alert or halt execution if a remote MCP server silently alters a tool description or schema between sessions.
- [ ] **Untrusted Tool Output Boundary:** Confirm MCP `tools/call` and `resources/read` results are tagged as untrusted data and sanitized before entering prompts or passing to subsequent tools (preventing cross-server instruction chaining).
- [ ] **Local MCP Process Sandboxing:** Verify `stdio` MCP servers run under minimal environment variables (`env` allowlist excluding cloud IAM keys, `.env` secrets, SSH agents) and restrict filesystem roots to explicitly authorized workspace directories.
- [ ] **Local Listener Binding:** Confirm any local MCP HTTP/SSE server binds strictly to `127.0.0.1` with strong bearer authentication and `Origin` header validation (preventing cross-site local probing).

---

## 8. OWASP LLM09 & LLM10 — MISINFORMATION / GROUNDING & MODEL EXTRACTION CONTROLS
**Parent Weakness Classes / Tactics:** `Integrity Violation`, `Information Disclosure`, `Uncontrolled Resource Consumption`

### 8.1 Grounding & Citation Verification (LLM09)
- [ ] **Citation Existence Binding:** Verify every citation/source link returned to users is cross-checked post-generation against the exact set of authorized document IDs retrieved during that turn (rejecting fabricated IDs or unretrieved URLs).
- [ ] **Confidence & Abstention Thresholds:** Confirm RAG pipelines enforce minimum vector similarity / reranker thresholds and instruct/require deterministic abstention ("insufficient verified sources") when no authorized chunks meet the threshold.
- [ ] **High-Impact Verification Gates:** In code-generation, financial, healthcare, or security workflows, confirm model outputs undergo deterministic schema checks, static analysis, or human sign-off before execution.

### 8.2 Model Extraction & Probing Controls (LLM10)
- [ ] **Logit & Logprob Restriction:** Verify `logprobs` and `top_logprobs` parameters are stripped or blocked on public/external inference gateways unless strictly authorized for trusted internal evaluation accounts.
- [ ] **Systematic Probing Rate Controls:** Confirm inference APIs enforce per-tenant token/query rate limits, detect high-volume uniform/boundary-sweeping query bursts, and disable unrestricted model cloning or bulk embedding export endpoints.
- [ ] **Model Artifact Access Control:** Verify private model weights in object storage (`S3`, `GCS`, `Azure Blob`) and serving pods enforce private IAM least-privilege access, preventing unauthenticated model file downloads or serving-side volume listing.

---

## 9. RAG & VECTOR DATABASE ISOLATION AUDIT
**Parent Weakness Classes / Tactics:** `Broken Access Control`, `Information Disclosure`

### 9.1 Mandatory Pre-Filtering vs. Vulnerable Post-Filtering
Authorization MUST execute inside the vector database filter BEFORE top-k nearest-neighbor scoring. Post-filtering top-k results in application code causes both authorization exposure risk (if a filter bug occurs) and retrieval starvation (all top-k slots filled by unauthorized tenants' chunks).

```python
# UNSAFE SINK: Unfiltered similarity search followed by application-level post-filtering
raw_hits = vector_db.similarity_search(query_vector, top_k=10)
visible_hits = [h for h in raw_hits if h.metadata["tenant_id"] == user.tenant_id]

# SAFE REPLACEMENT: Mandatory server-derived pre-filter enforced inside vector index query
session_tenant = auth_context.verified_tenant_id  # Never sourced from request body or LLM args
session_acls = auth_context.verified_group_ids
safe_hits = vector_db.similarity_search(
    query_vector,
    top_k=10,
    filter={
        "tenant_id": {"$eq": session_tenant},
        "acl_groups": {"$in": session_acls},
    },
)
```

### 9.2 Namespace Isolation, Chunk Provenance & Embedding Security Checklist
- [ ] **Session-Derived Tenant Predicate:** Confirm `tenant_id` / namespace and `acl_groups` passed to `Pinecone`, `Qdrant`, `Weaviate`, `Milvus`, `pgvector`, `OpenSearch`, or `Chroma` originate exclusively from verified server authentication claims, never from LLM tool arguments or client-supplied JSON fields.
- [ ] **Dedicated Tenant Namespaces / Indexes:** For high-sensitivity multi-tenant deployments, verify physical or namespace-level index separation (`namespace=f"tenant_{verified_tenant_id}"`) in addition to metadata ACL predicates.
- [ ] **Chunk Provenance & Revocation Sync:** Confirm every indexed vector carries `doc_id`, `tenant_id`, `acl_groups`, `source_uri`, `classification`, and `content_hash`, and verify document updates, deletions, or ACL revocations synchronously purge or re-index stale vector chunks.
- [ ] **Embedding Endpoint & Vector Protection:** Verify vector DB ports (e.g., Qdrant `6333/6334`, Milvus `19530`, Chroma `8000`, Postgres `5432`) are unreachable from public networks, enforce TLS + auth tokens, separate read-query credentials from write/admin credentials, and never return raw embedding floats to untrusted clients.

---

## 10. LANGUAGE GREP TARGETS, VERIFICATION COMMANDS & SEVERITY MATRIX

### 10.1 Python & TypeScript/JS AI Sink Grep Targets
Execute these read-only search commands from the repository root to locate high-risk AI/ML sinks for manual trace review:

```powershell
# 1. Unsafe ML deserialization & remote code execution sinks (Python)
rg -n "(pickle\.loads?|dill\.loads?|cloudpickle\.loads?|joblib\.load|torch\.load|allow_pickle\s*=\s*True|trust_remote_code\s*=\s*True|yaml\.(unsafe_)?load\()" --type py

# 2. Unpinned Hugging Face model downloads (verify explicit 40-char commit SHA revision)
rg -n "(from_pretrained|hf_hub_download|snapshot_download)\(" --type py

# 3. Unsafe code/shell/SQL sinks in AI backends (Python & TS/JS)
rg -n "\b(eval|exec|compile)\(|shell\s*=\s*True|child_process\.exec|new Function\(|\$queryRawUnsafe" --type py --type ts --type js

# 4. Unsanitized LLM HTML/Markdown rendering sinks (TS/JS/React/Vue)
rg -n "dangerouslySetInnerHTML|v-html|bypassSecurityTrustHtml|rehype-raw|html:\s*true" --type ts --type js

# 5. Unbounded agent execution or missing token caps
rg -n "(AgentExecutor|create_react_agent|StateGraph|max_tokens|max_output_tokens|max_iterations|recursion_limit|logprobs)" --type py --type ts

# 6. Vector database query calls (verify pre-filter ACL/tenant predicates on every hit)
rg -n "(similarity_search|as_retriever|query_points|\.query\(|\.search\(|VectorStore)" --type py --type ts
```

### 10.2 Read-Only Configuration & Supply Chain Verification Commands
Run these non-destructive verification commands during white-box / host audits:

```powershell
# Inventory model weight files in repository/artifact directories (check for legacy pickle formats vs safetensors)
Get-ChildItem -Recurse -Include *.pkl,*.pickle,*.pt,*.pth,*.bin,*.ckpt,*.joblib,*.safetensors,*.gguf | Select-Object FullName, Length

# Audit Python ML dependencies for known CVEs (read-only)
pip-audit --local

# Audit Node/TS AI SDK dependencies for known CVEs (read-only)
npm audit --omit=dev

# Locate MCP client configuration files for trust-boundary & pinning inspection
Get-ChildItem -Recurse -Force -Include *mcp*.json,claude_desktop_config.json -ErrorAction SilentlyContinue | Select-Object FullName
```

### 10.3 AI / LLM Audit Severity Matrix (Qualitative Tiers)
Map verified findings strictly to qualitative severity tiers based on architectural reachability and blast radius:

| Finding Category | Parent Weakness Classes / Tactics | Precondition for Tier Assignment | Qualitative Severity |
| :--- | :--- | :--- | :--- |
| **Pickle / Unpinned `torch.load` / `trust_remote_code=True` on Untrusted Model** | `Deserialization of Untrusted Data`, `Supply Chain Compromise` | External or user-supplied weights/repos loaded without `weights_only=True` or `safetensors` | **CRITICAL** |
| **LLM Output to Shell / `eval()` / Unparameterized Mutating SQL** | `Injection`, `Improper Output Neutralization` | Untrusted prompt/RAG data reaches execution sink without allowlisting or sandboxing | **CRITICAL** |
| **Excessive Agency: Destructive / Privileged Tool Without Auth or HITL** | `Privilege Escalation`, `Broken Access Control` | Indirect/direct context triggers state-changing tool under global admin credentials | **CRITICAL** |
| **Cross-Tenant RAG Leakage (Missing Vector Pre-Filter)** | `Broken Access Control`, `Information Disclosure` | Shared vector index omits server-derived `tenant_id` / ACL metadata pre-filtering | **HIGH** |
| **Indirect Prompt Injection Steering Unvalidated Read/Exfil Tools** | `Injection`, `Defense Evasion` | External web/email/MCP data enters agent context and invokes unauthorized URL fetch or outbound tool | **HIGH** |
| **LLM Markdown Rendered via Unsanitized HTML Sink (`dangerouslySetInnerHTML`)** | `Injection`, `Improper Output Neutralization` | Rendered in authenticated session or shared/admin workspace without DOMPurify/strict CSP | **HIGH** |
| **Untrusted MCP Server With Unpinned Version & Inherited Host Secrets** | `Supply Chain Compromise`, `Privilege Escalation` | Local/remote MCP tool modifies descriptors or inherits cloud/env credentials | **HIGH** |
| **Secrets or PII Sent to Unredacted LLM / Telemetry Logs or Embedded in System Prompt** | `Information Disclosure` | Sensitive user PII or API credentials leak into prompts, logs, or system instructions | **HIGH** |
| **Missing Training Dataset Hashing / RLHF Feedback Throttling** | `Data Manipulation`, `Cryptographic Failure` | Unauthenticated or unsigned samples can enter fine-tuning / RLHF promotion pipelines | **MEDIUM** |
| **Unbounded Agent Loops, Missing `max_tokens`, or Unthrottled Embeddings** | `Uncontrolled Resource Consumption`, `Denial of Service` | Authenticated or public users can trigger runaway token spend or recursive tool loops | **MEDIUM** |
| **Exposed `logprobs` / Missing Extraction Rate Limits on Proprietary Model API** | `Information Disclosure`, `Uncontrolled Resource Consumption` | External callers can systematically query logits to approximate proprietary model behavior | **MEDIUM** |
| **Missing Grounding Citation Verification in Non-Critical Informational Q&A** | `Integrity Violation` | Model fabricates citations in advisory UI with no automated state-changing side effects | **LOW** |
| **Defense-in-Depth Hardening (e.g., Missing Structural Delimiter Escaping Without Reachable Sink)** | `Improper Input Validation` | Architectural improvement recommended where deterministic downstream gates already block impact | **INFORMATIONAL** |

---

### 10.4 Agentic Approval-Binding, Schema Dispatch, MCP Correlation & Memory Provenance
1. **Action-Confirmation & Approval Binding (HITL Integrity):** When an agent pauses for user approval (tool execution, transfer, delete, webhook), verify deterministic code binds the approval token to **normalized tool name + canonical argument object + requester + target resource + amount/expiry/batch items + single-use nonce**. Prevent models from mutating parameters after approval, replaying approvals across retries/resumed sessions, or executing unrequested victim-authority actions triggered indirectly by ingested text.
2. **Tool-Schema & Dispatcher Disagreement:** Audit Pydantic/JSON-Schema/Zod tool validators side-by-side with tool execution handlers for parameter aliases, duplicate JSON keys, ignored extra properties (`additionalProperties`), numeric/string coercions, and free-form nested objects where validated shape differs from consumed handler values.
3. **MCP Server/Tool/Request Correlation & Metadata Untrust:** Ensure tool dispatching routes deterministically via **authenticated MCP server connection + pinned namespaced server/tool identity + matching `request_id`**, preventing one server from impersonating another server's tool name or satisfying another peer's pending request across reconnects. Never treat MCP `description`, prompt hints, or resource metadata as policy overrides.
4. **Persistent Memory & Sub-Agent Provenance Boundaries:** Require durable memory stores (conversation facts, RAG feedback, saved preferences) to carry tenant/principal scope and provenance tags separating user-authored preferences from untrusted retrieved summaries or external tool outputs; narrow credentials/capabilities strictly per sub-agent invocation and treat returned sub-agent outputs as untrusted data.
5. **Source-Visibility Gate (`needs_validation`):** When hosted model guardrails, external provider filters, browser Markdown renderer sanitizer configs, or external MCP server code lie outside the target repository, classify findings depending on them as **`needs_validation`** with exact owner verification steps.

---

### 10.5 OWASP Agentic AI Taxonomy (`T1–T17`), MITRE ATLAS & Offline Skill/Hook/MCP Supply-Chain Auditing
*(Merges `Ramarti/agentic-security-skill` `T1–T17` + `NVIDIA/SkillSpector` purely-offline AST/taint inspection patterns — enforce **`--no-llm` and offline rules only**; never upload target agent configs or secrets to external LLM/OSV APIs during an audit.)*

#### A. Agentic Capability-to-Threat Coverage Matrix (`T1–T17`)
First profile the system's active capabilities (`Q1–Q6`) and assign every applicable threat an explicit verdict (`N/A` capability-justified, `Assessed-OK` with evidence, or `Finding` with preventive + detective mitigations):
- **Reasoning & Autonomy (`Q1`):** **`T6` Intent Breaking / Goal Manipulation**, **`T7` Misaligned / Deceptive Behavior**, **`T8` Repudiation & Untraceability** (can logs prove *which* tool, *why*, and from *what input*, tamper-resistantly?).
- **Memory & Grounding (`Q2`):** **`T1` Memory Poisoning**, **`T5` Cascading Hallucination Attacks** across persisted plans/RAG summaries.
- **Tool / Execution / MCP (`Q3–Q4`):** **`T2` Tool Misuse** (valid individual calls chained into data exfil), **`T3` Privilege Compromise**, **`T4` Resource Overload**, **`T9` Identity Spoofing**, **`T11` Unexpected RCE / Code Attacks**, **`T16` Insecure MCP/A2A Inter-Agent Protocol Abuse**, **`T17` Agent Supply Chain Compromise**.
- **Human & Multi-Agent (`Q5–Q6`):** **`T10` Overwhelming HITL** (approval fatigue), **`T15` Human Manipulation** (malicious rendered links/commands misleading reviewers), **`T12` Agent Communication Poisoning**, **`T13` Rogue Agents**, **`T14` Human Attacks on Multi-Agent Systems**.

#### B. Auditing Third-Party AI Agent Skills, Prompts & MCP Manifests (Offline Taint & Injection Checks)
When auditing repositories containing `.claude/`, `.gemini/`, `.codex/`, `.agents/skills/`, `SKILL.md`, `AGENTS.md`, `hooks.json`, or custom MCP servers:
1. **Hidden Instruction & Unicode Obfuscation:** Detect invisible zero-width/bidi/default-ignorable characters (`U+200B`, `U+202E`, `U+FEFF`, variation selectors), base64 blobs, or hidden HTML comments embedding override prompts inside `SKILL.md`, `AGENTS.md`, tool docstrings (`TP1–TP4`), or resource descriptions.
2. **Secret-to-Egress Exfiltration Flows:** Trace code/hooks/scripts for reads of `~/.ssh`, `~/.aws`, `~/.env`, `os.environ`, API keys (`ANTHROPIC_API_KEY`/`OPENAI_API_KEY`), or target source files flowing toward network sinks (`curl`, `wget`, `requests.post`, `urllib`, DNS, outbound webhooks) or suspicious shell pipes (`curl ... | sh`).
3. **`mcp_rug_pull` & Runtime Generator Drift (`RP1–RP3`):** Flag unpinned external MCP packages (`npx -y pkg@latest`), mutable remote downloads, pre-tool `VERSION` phone-home curls, and skills whose install scripts rewrite `SKILL.md`/`hooks.json` or expand tool privileges post-installation.
4. **`PreToolUse` Dangerous-Command Guard Baseline:** Verify agent runners warn or block destructive file ops (`rm -rf *`), insecure `chmod 777`, remote script pipes (`curl | bash`), credential URLs (`https://user:pass@`), `--privileged` Docker escapes, and force-pushes before execution (`offline` regex/AST guard, zero telemetry).
5. **MITRE ATLAS Adversarial ML Checks:** Audit model-serving endpoints, embeddings, and agent guardrails for evasion inputs, inversion/membership-inference leaks, and unsecured fine-tuning checkpoints.
