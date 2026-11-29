# AUDIT MODULE: SOFTWARE SUPPLY CHAIN & DEVOPS
### Defensive AI Agent Audit Manual for Package Ecosystems, CI/CD Pipelines, Artifact Provenance, Containers, and IaC

---

## OPERATING PRINCIPLES FOR AUDIT AGENTS

1. **Read-Only Verification First:** Validate configurations, lockfiles, workflow definitions, container manifests, and IaC state settings using passive inspection and read-only CLI queries. Never mutate production registries, trigger destructive pipeline runs, or publish placeholder packages to public registries.
2. **Evidence Standard:** Every confirmed finding must cite the exact file path and line range (or API configuration endpoint), the insecure architectural pattern or sink, the impacted security boundary, and the verified remediation control.
3. **Taxonomy & Severity Discipline:** Classify findings using at most 2–3 high-level parent weakness classes or tactics (e.g., *Injection*, *Broken Access Control*, *Privilege Escalation*, *Cryptographic Failure*, *Credential Exposure*, *Insecure Configuration*, *Defense Evasion*, *Insufficient Integrity Verification*) and qualitative severity tiers (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`).

---

## 1. DEPENDENCY & PACKAGE ECOSYSTEM AUDIT

### 1.1 Internal Namespace Scoping & Registry Pinning

Mixed public/private resolution without explicit namespace scoping allows a public registry package with a higher version number to override an internal dependency (*Untrusted Dependency Resolution*, *Insufficient Integrity Verification* — **CRITICAL**).

| Ecosystem | Config / Manifest Targets | Unsafe Resolution Pattern (Sink) | Required Defensive Control (Safe Replacement) |
| :--- | :--- | :--- | :--- |
| **npm** | `.npmrc`, `package.json` | Unscoped internal package names (`auth-core`) or missing `@org:registry` mapping in `.npmrc` | Scope internal packages (`@org/auth-core`), bind `@org:registry=https://pkg.internal/npm/`, and disable fallback resolution |
| **PyPI / uv** | `pip.conf`, `pyproject.toml`, `uv.toml` | Using `extra-index-url` alongside public PyPI (queries both indexes and picks highest version) | Use a single curated `index-url` proxy or `uv` explicit index binding (`explicit = true` per private package) |
| **NuGet** | `NuGet.Config` | Multiple `<packageSources>` entries without `<packageSourceMapping>` | Prepend `<clear />`, define `<packageSourceMapping>` pinning internal prefixes (`Company.*`) exclusively to the private feed |
| **Maven / Gradle** | `settings.xml`, `pom.xml`, `settings.gradle` | Unscoped `<repositories>` list or `http://` repository URLs; missing `verification-metadata.xml` | Enforce HTTPS, configure Gradle `exclusiveContent` / `includeGroup` repository filters, and route via Nexus/Artifactory virtual groups with priority rules |
| **Go** | `go.mod`, `go.sum`, CI env | Private module domains missing from `GOPRIVATE`, or `GOSUMDB=off` globally | Set `GOPRIVATE=git.internal.example/*` (implies `GONOPROXY`/`GONOSUMDB` for private paths only) while keeping `GOSUMDB` active for public modules |
| **Cargo** | `.cargo/config.toml`, `Cargo.toml` | Relying on implicit crates.io fallback or missing explicit `registry = "internal"` on private crates | Declare `[registries.internal]`, set `registry = "internal"` in `[package]`/`[dependencies]`, or override `[source.crates-io]` with a vetted mirror |
| **RubyGems** | `Gemfile`, `.gemrc` | Multiple top-level `source 'https://...'` statements in `Gemfile` | Declare one primary `source` and wrap private gems inside scoped `source 'https://gems.internal' do ... end` blocks |
| **Composer** | `composer.json`, `auth.json` | Private `repositories` without `exclude` / `canonical` ordering, or `"secure-http": false` | Set `"canonical": true` on private repositories (or `exclude` internal packages from `packagist.org`) and keep `"secure-http": true` |

**Sink -> Safe Replacement (Python `pip` / `uv` & NuGet):**

```ini
# UNSAFE SINK (pip.conf): extra-index-url merges public PyPI and private index namespaces
[global]
index-url = https://pypi.org/simple
extra-index-url = https://artifacts.internal.example/pypi/simple

# SAFE REPLACEMENT (uv in pyproject.toml): explicit index pinning per internal package
[[tool.uv.index]]
name = "internal"
url = "https://artifacts.internal.example/pypi/simple"
explicit = true

[tool.uv.sources]
internal-auth = { index = "internal" }
```

```xml
<!-- UNSAFE SINK (NuGet.Config): multiple feeds without packageSourceMapping -->
<packageSources>
  <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  <add key="internal" value="https://pkgs.internal.example/nuget/v3/index.json" />
</packageSources>

<!-- SAFE REPLACEMENT (NuGet.Config): cleared sources + strict prefix mapping -->
<packageSources>
  <clear />
  <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  <add key="internal" value="https://pkgs.internal.example/nuget/v3/index.json" />
</packageSources>
<packageSourceMapping>
  <packageSource key="internal">
    <package pattern="Corp.*" />
  </packageSource>
  <packageSource key="nuget.org">
    <package pattern="*" />
  </packageSource>
</packageSourceMapping>
```

**Read-Only Verification Commands:**

```bash
# Inspect npm registry scoping & lifecycle script settings
rg -n "registry|ignore-scripts|always-auth" .npmrc ~/.npmrc 2>/dev/null
npm config list

# Detect dangerous extra-index-url or insecure HTTP repositories across manifests
rg -n "extra-index-url|--extra-index-url|secure-http.*false|http://" pip.conf pyproject.toml uv.toml composer.json settings.xml build.gradle* 2>/dev/null

# Verify NuGet packageSourceMapping presence
rg -n "packageSourceMapping|<clear" NuGet.Config nuget.config 2>/dev/null

# Verify Go private module scoping and checksum database enforcement
go env GOPRIVATE GONOPROXY GONOSUMDB GOPROXY

# Read-only public registry lookup for potentially unclaimed internal package names (never publish)
npm view "@org/internal-pkg" version 2>&1 || true
curl -sS -o /dev/null -w "%{http_code}\n" "https://pypi.org/pypi/<internal-pkg-name>/json"
```

### 1.2 Typosquatting & Abandoned-Package Governance Checks

Unvetted dependencies, recently transferred maintainer accounts, or automatic install-time lifecycle hooks introduce arbitrary code execution during developer or CI installs (*Untrusted Dependency Resolution*, *Execution* — **HIGH**).

- **Lifecycle Hook Inspection:** Verify `.npmrc` sets `ignore-scripts=true` where build scripts are unneeded; audit `preinstall`, `install`, and `postinstall` scripts in `package.json` and `package-lock.json`, `setup.py` / `pyproject.toml` custom build backends, `build.rs` in Cargo, and Composer plugins (`allow-plugins`).
- **Package Hygiene & Provenance:** Flag packages with zero recent releases paired with sudden maintainer transfer, missing source-repository links, deprecated/yanked status, or Levenshtein-close typos of popular libraries.
- **Verification Commands:**

```bash
# Flag install lifecycle scripts in Node lockfiles/manifests
rg -n '"(pre|post)?install"\s*:' package.json package-lock.json 2>/dev/null

# Check npm deprecation/maintainer metadata (read-only)
npm view <package> maintainers time.modified deprecated repository.url

# Inspect Python wheels vs raw sdists and deprecated/yanked status
pip list --outdated --format=json
```

### 1.3 Software Composition Analysis (SCA), Version Currency, EOL & SBOM Verification

Missing vulnerability scanning, uninventoried transitive dependencies, or End-of-Life (EOL) runtimes/libraries mask known critical flaws (*Insufficient Integrity Verification*, *Outdated / Unsupported Component* — **HIGH**). Execute the dedicated runtime, dependency, container, and EOL triage rules in **[`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md`](AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md)** (including `python scripts/check_versions_eol.py`) alongside native ecosystem tooling:

| Check | Read-Only Verification Command | Audit Pass Criteria |
| :--- | :--- | :--- |
| **Node.js SCA** | `npm audit --omit=dev --audit-level=high` | Zero unmitigated `HIGH` or `CRITICAL` advisories in production dependencies |
| **Python SCA** | `pip-audit -r requirements.txt --strict` (or `pip-audit --locked`) | Zero known CVEs; all dependencies pinned with hashes or lockfile |
| **.NET SCA** | `dotnet list package --vulnerable --include-transitive` | Zero vulnerable direct or transitive NuGet packages |
| **Go SCA** | `govulncheck ./...` | Zero reachable vulnerable symbols in call graph |
| **Rust SCA** | `cargo audit --deny warnings` | Zero RustSec advisories or unmaintained-crate warnings |
| **Ruby / PHP SCA** | `bundle audit check --update` / `composer audit` | Zero active advisories in `Gemfile.lock` / `composer.lock` |
| **SBOM Generation & Validation** | `syft dir:. -o cyclonedx-json=sbom.cdx.json && cyclonedx validate --input-file sbom.cdx.json` | Valid CycloneDX or SPDX SBOM covering all ecosystem manifests & containers |
| **SBOM Vuln Scan** | `grype sbom:sbom.cdx.json --fail-on high` (or `trivy sbom sbom.cdx.json`) | Deterministic vulnerability report tied to immutable build artifact |

### 1.4 Lockfile Enforcement & Hash Pinning Checks

Floating version constraints (`^`, `~`, `*`, `>=`) or CI builds that run mutating install commands (`npm install`) instead of frozen lockfile installs defeat reproducible builds (*Insufficient Integrity Verification* — **HIGH**).

| Ecosystem | Unsafe CI Command (Sink) | Enforced Lockfile & Hash Command (Safe Replacement) |
| :--- | :--- | :--- |
| **npm** | `npm install` | `npm ci --ignore-scripts` (verifies `package-lock.json` SHA-512 integrity hashes) |
| **Python (`pip` / `uv`)** | `pip install -r requirements.txt` | `pip install --require-hashes --no-deps -r requirements.txt` or `uv sync --locked --no-editable` |
| **NuGet / .NET** | `dotnet restore` | `dotnet restore --locked-mode` (`RestoreLockedMode=true` + `packages.lock.json`) |
| **Go** | `go build` without verification | `go mod verify && go build -mod=readonly ./...` (`go.sum` SHA-256 verification) |
| **Cargo** | `cargo build` | `cargo build --locked --offline` (or `--frozen` with `Cargo.lock` committed) |
| **Ruby / Composer** | `bundle install` / `composer update` | `bundle install --frozen` / `composer install --no-dev --no-interaction` |

```bash
# Audit repo for missing lockfiles or .gitignore rules excluding lockfiles
rg -n "package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|uv\.lock|go\.sum|composer\.lock|Gemfile\.lock|packages\.lock\.json" .gitignore 2>/dev/null

# Verify requirements files contain cryptographic hashes
rg -n -- "--hash=sha256:" requirements*.txt 2>/dev/null
```

---

## 2. CI/CD PIPELINE SECURITY AUDIT

### 2.1 GitHub Actions Security Audit

Workflow misconfigurations allow external contributors to execute arbitrary scripts inside privileged runner contexts, access `GITHUB_TOKEN` write scopes, or exfiltrate deployment secrets (*Injection*, *Privilege Escalation*, *Credential Exposure* — **CRITICAL**).

#### A. Script Injection via Expression Interpolation
Directly interpolating untrusted event fields (`github.event.issue.title`, `github.event.pull_request.title`, `github.event.pull_request.body`, `github.event.comment.body`, `github.head_ref`, `github.event.commits.*.message`) inside `run:` blocks allows shell metacharacters to break out of quotes before execution.

```yaml
# UNSAFE SINK (.github/workflows/ci.yml): direct expression expansion inside shell script
- name: Inspect PR metadata
  run: echo "Reviewing PR: ${{ github.event.pull_request.title }} (${{ github.head_ref }})"

# SAFE REPLACEMENT: bind untrusted context to environment variables and quote variable expansions
- name: Inspect PR metadata
  env:
    PR_TITLE: ${{ github.event.pull_request.title }}
    HEAD_REF: ${{ github.head_ref }}
  run: printf 'Reviewing PR: %s (%s)\n' "$PR_TITLE" "$HEAD_REF"
```

#### B. `pull_request_target` & `workflow_run` Privilege Boundary Flaws
- **`pull_request_target` + Untrusted Checkout:** Because `pull_request_target` runs in the base repository context with read/write `GITHUB_TOKEN` and repository secrets, checking out `ref: ${{ github.event.pull_request.head.sha }}` (or `head.ref`) and executing build/test scripts runs untrusted fork code with privileged credentials (**CRITICAL**).
- **`workflow_run` Artifact Poisoning:** Workflows triggered by `workflow_run` downloading artifacts uploaded by an untrusted `pull_request` workflow and executing them or passing unvalidated artifact filenames/contents into privileged steps (**HIGH**).
- **Safe Pattern:** Use standard `pull_request` (read-only token, no secrets) for untrusted code builds; split privileged commenting/labeling into a minimal `workflow_run` job that treats downloaded artifacts strictly as untrusted data without shell execution or `eval`.

#### C. Third-Party Action Pinning, Least-Privilege Permissions, OIDC & Runner Isolation
| Audit Control | Vulnerable Configuration (Sink) | Required Hardened Control (Safe Replacement) | Severity |
| :--- | :--- | :--- | :--- |
| **Action Pinning** | `uses: actions/checkout@v4` or `@main` (mutable tag/branch) | `uses: actions/checkout@<40-char-commit-sha> # v4.2.2` | **HIGH** |
| **Token Scope** | Missing top-level `permissions:` block (inherits org/repo default read-write) | Top-level `permissions: {}` or `permissions: read-all` / `contents: read`; elevate per job only | **HIGH** |
| **Cloud Auth** | Static keys (`AWS_ACCESS_KEY_ID`, `GCP_SA_KEY`) in `${{ secrets.* }}` | OIDC `id-token: write` scoped to job + trust policy restricting `sub` to exact repo/branch/env | **HIGH** |
| **Self-Hosted Runners** | `runs-on: self-hosted` on public repos or fork-triggered workflows | Ephemeral cloud runners (`--ephemeral`), dedicated private-repo runner groups, egress firewalling | **CRITICAL** |

**Read-Only GitHub Actions Audit Commands:**

```bash
# 1. Detect direct ${{ ... }} interpolation inside workflow run blocks
rg -n -U "run:\s*\|?[^\n]*\$\{\{\s*(github\.event\.|github\.head_ref|steps\..*\.outputs)" .github/workflows/

# 2. Flag pull_request_target / workflow_run triggers and PR head checkouts
rg -n "pull_request_target|workflow_run|pull_request\.head\.(sha|ref)" .github/workflows/

# 3. Detect unpinned third-party actions (not pinned to a 40-hex-character commit SHA)
rg -n "uses:\s*[^#\s]+@(?![0-9a-f]{40}\b)" .github/workflows/

# 4. Check workflows missing top-level least-privilege permissions or using self-hosted runners
rg -L "^permissions:" .github/workflows/*.yml .github/workflows/*.yaml 2>/dev/null
rg -n "runs-on:\s*.*self-hosted" .github/workflows/

# 5. Inspect repository default GITHUB_TOKEN permissions only during explicit authorized GitHub org audits (skip during strictly offline audits!)
# gh api repos/{owner}/{repo}/actions/permissions/workflow
```

#### D. Agentic AI GitHub Actions Auditor (`agentic-actions-auditor` Offline YAML Audit)
*(Adapted from Trail of Bits `agentic-actions-auditor` — inspect local `.github/workflows/*.yml`, reusable workflows, and composite `action.yml` files strictly offline without invoking remote `gh api` unless explicitly authorized.)*
1. **External Trigger + Agent Prompt Injection:** Flag workflows running Claude Code Action, Gemini CLI, Codex, or AI PR/Issue triage bots triggered on `pull_request_target`, `issue_comment`, `issues`, `discussion_comment`, or fork `pull_request` where untrusted titles, bodies, commit messages, or diff texts reach the agent prompt.
2. **`env:` Intermediary Prompt Injection:** Never stop at grepping `${{ ... }}` inside `prompt:`! Trace GitHub event fields written into workflow/step `env:` blocks (`PR_BODY: ${{ github.event.pull_request.body }}`) and subsequently read into agent prompts or runner instructions.
3. **Disguised `allowed_tools` & Sandbox Bypasses:** Reject `"we limited allowed_tools"` if `Bash`, `echo` (subshell expansion `$(env)`), `git`, or file writers remain callable alongside untrusted prompts, or if sandbox configs use `--yolo`, `danger-full-access`, or `Bash(*)`, exposing `${{ secrets.* }}` and `GITHUB_TOKEN`.
4. **Wildcard Actor Allowlists & Cross-File Reusable Actions:** Audit `user_allowlist` / `sender` checks for missing exact login/role gating and trace every referenced `./.github/actions/*` composite action cleanly.

### 2.2 GitLab CI Audit

Improper CI/CD variable scoping or shared runner access exposes protected deployment credentials to untrusted merge requests (*Broken Access Control*, *Credential Exposure* — **HIGH**).

- **Protected & Masked Variable Scoping:** Ensure sensitive variables (`DEPLOY_TOKEN`, signing keys, cloud credentials) have `protected: true` (available only on protected branches/tags), `masked: true` (redacted in job logs), and `raw: true` (disable variable expansion when literal characters exist). Prefer GitLab OIDC `id_tokens:` over static variables.
- **Unprotected Runner Isolation:** Verify shared/untagged runners cannot process protected jobs and protected runners require explicit `tags:` and `protected: true`. Prevent fork merge-request pipelines from triggering jobs on runners configured with privileged Docker-in-Docker (`privileged = true`) or internal network access.
- **Read-Only Verification Commands:**

```bash
# Inspect GitLab CI for inline secrets, privileged services, or unprotected tagless jobs
rg -n "id_tokens:|DOCKER_TLS_CERTDIR|privileged|tags:|rules:|only:|except:" .gitlab-ci.yml

# Query GitLab project CI/CD variable protection flags (read-only; redacts values)
glab api "projects/:id/variables" | jq '.[] | {key, protected, masked, raw, environment_scope}'
```

### 2.3 Jenkins & Build Agent Audit

Unrestricted Groovy script execution, unsafe credential interpolation, or persistent shared workspaces compromise the entire build controller and connected cloud accounts (*Injection*, *Privilege Escalation*, *Broken Access Control* — **CRITICAL**).

```groovy
// UNSAFE SINK (Jenkinsfile): Groovy double-quoted string interpolates secret before shell execution
withCredentials([string(credentialsId: 'prod-api-key', variable: 'API_KEY')]) {
  sh "curl -H 'Authorization: Bearer ${API_KEY}' https://internal.example/deploy"
}

// SAFE REPLACEMENT: single-quoted shell command resolves variable strictly inside subprocess environment
withCredentials([string(credentialsId: 'prod-api-key', variable: 'API_KEY')]) {
  sh 'curl -H "Authorization: Bearer $API_KEY" https://internal.example/deploy'
}
```

- **Script Console & Sandbox Controls:** Verify `/script` console and `In-process Script Approval` are restricted solely to `Overall/Administer`; confirm `Agent -> Controller Security` (formerly Agent-to-Controller Access Control) is enforced and unapproved pipeline methods are denied.
- **Plugin CVE Audit:** Cross-reference installed plugin versions against Jenkins Security Advisories using read-only CLI/API inspection.
- **Ephemeral Clean Workspaces:** Require single-use ephemeral container/Kubernetes pod agents or explicit `cleanWs()` inside `post { always { cleanWs() } }`, and disable concurrent builds sharing identical filesystem paths.

```bash
# Audit Jenkinsfiles for unsafe Groovy interpolation inside withCredentials blocks
rg -n -U 'withCredentials[\s\S]{0,300}sh\s+"[^"]*\$\{' Jenkinsfile* pipelines/ 2>/dev/null

# Read-only plugin inventory check via Jenkins CLI
java -jar jenkins-cli.jar -s https://jenkins.internal.example/ list-plugins
```

---

## 3. ARTIFACT PROVENANCE, CODE SIGNING & SLSA VERIFICATION

### 3.1 SLSA v1.0 Build Level Verification

Unsigned build outputs or provenance generated inside mutable user-controlled build steps fail to guarantee artifact integrity (*Insufficient Integrity Verification*, *Defense Evasion* — **HIGH**).

| SLSA v1.0 Build Level | Architectural Requirement | Audit Verification Criteria |
| :--- | :--- | :--- |
| **Build L1** | Scripted build process + machine-readable provenance exists | Provenance JSON (`https://slsa.dev/provenance/v1`) documents `buildDefinition` (`externalParameters`, `resolvedDependencies`) |
| **Build L2** | Hosted/managed build platform generates & cryptographically signs provenance | Provenance signed by trusted platform identity (e.g., GitHub Actions OIDC + Sigstore Fulcio/Rekor) outside tenant script control |
| **Build L3** | Isolated, ephemeral, non-forgeable build environment | Single-use runner per build; tenant code cannot access signing key or tamper with sibling builds or provenance generator |

**Read-Only Provenance & Signature Verification Commands:**

```bash
# Verify container image signature and keyless OIDC issuer/identity via Sigstore Cosign
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github\.com/<org>/<repo>/\.github/workflows/release\.yml@refs/tags/v" \
  ghcr.io/<org>/<image>@sha256:<digest>

# Verify SLSA v1.0 provenance attestation attached to an image or binary artifact
cosign verify-attestation \
  --type https://slsa.dev/provenance/v1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github\.com/<org>/<repo>/" \
  ghcr.io/<org>/<image>@sha256:<digest>

slsa-verifier verify-artifact ./release-binary.tar.gz \
  --provenance-path ./release-binary.tar.gz.intoto.jsonl \
  --source-uri github.com/<org>/<repo>
```

### 3.2 Git Commit Signing & Branch Protection Policy Audit

Unsigned commits and permissive branch settings allow unauthorized code merges, history rewrites, or bypass of mandatory CI security gates (*Broken Access Control*, *Insufficient Integrity Verification* — **HIGH**).

- **Commit & Tag Signatures:** Verify GPG, SSH, or keyless Sigstore `gitsign` signatures across release tags and protected branch commits.
- **Branch Protection & Rulesets:** Confirm `main` / release branches enforce PR approvals (`>= 2` reviewers for production repos), `dismiss_stale_reviews`, `require_code_owner_reviews`, `required_signatures`, strict status checks, `enforce_admins`, and disabled force-pushes/deletions.

```bash
# Inspect commit and tag cryptographic signature status in local clone
git log -n 20 --show-signature
git tag -v <release-tag>

# Audit GitHub branch protection & repository rulesets (read-only)
gh api repos/{owner}/{repo}/branches/main/protection
gh api repos/{owner}/{repo}/rulesets
```

### 3.3 Secret Scanning & Repository History Hygiene

Hardcoded API keys, private keys, or cloud credentials committed to current trees or buried in past commits persist even after deletion in subsequent commits (*Credential Exposure* — **CRITICAL**).

- **Working Tree & Full Git History Audit:** Scan both the live working tree (including untracked `.env`, test fixtures, Terraform state files) and full Git history (`--all`, tags, reflogs).
- **Platform Push Protection:** Confirm repository-level secret scanning and push protection are enabled to block accidental commits upstream.

```bash
# Scan untracked/working tree files without mutating repository
gitleaks detect --source . --no-git --redact

# Scan complete Git commit history across all branches and tags
gitleaks git --log-opts="--all" --redact
trufflehog git file://. --only-verified --json

# Check GitHub repository secret scanning & push protection state (read-only)
gh api repos/{owner}/{repo} --jq '.security_and_analysis'
```

---

## 4. CONTAINER & REGISTRY HARDENING AUDIT

### 4.1 Dockerfile & Image Build Inspection

Running containers as root, referencing mutable tags, or passing secrets via `ARG`/`ENV` leaks credentials in image layers and expands container breakout impact (*Privilege Escalation*, *Credential Exposure*, *Insecure Configuration* — **HIGH**).

| Inspection Check | Unsafe Dockerfile Pattern (Sink) | Hardened Standard (Safe Replacement) |
| :--- | :--- | :--- |
| **Non-Root Execution** | Missing `USER` directive (defaults to `UID 0`) or leaving `USER root` active | Explicitly create and switch to non-root UID/GID (`USER 65532:65532`) before `ENTRYPOINT` |
| **Build Secret Hygiene** | `ARG NPM_TOKEN` / `ENV API_KEY=...` or `COPY . .` copying `.env` / `.git` | Use `.dockerignore` and BuildKit `RUN --mount=type=secret,id=npmrc` without persisting secrets in layers |
| **Immutable Base Image** | `FROM python:3.12` or `FROM node:20-alpine` (mutable tag) | `FROM cgr.dev/chainguard/python@sha256:<64-hex-digest>` or official slim/distroless pinned by `@sha256:` |
| **Minimal Runtime Stage** | Single-stage full OS image shipping compilers, `curl`, shells, and package managers | Multi-stage build copying compiled artifacts only into `distroless` or stripped runtime image |
| **Layer & Package Hygiene** | Unverified remote install scripts piped directly to shell or uncleaned `apt`/`apk` caches | Verify package checksums/signatures; clean cache in same `RUN` layer; run `hadolint` |

**Sink -> Safe Replacement (Dockerfile):**

```dockerfile
# UNSAFE SINK: mutable tag, secret leaked in ARG/history, full OS tools, runs as root
FROM node:20
ARG NPM_TOKEN
WORKDIR /app
COPY . .
RUN npm install
CMD ["node", "server.js"]

# SAFE REPLACEMENT: digest-pinned multi-stage build, BuildKit secret mount, distroless non-root runtime
FROM node:20-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000 AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci --omit=dev --ignore-scripts
COPY src/ ./src/

FROM gcr.io/distroless/nodejs20-debian12@sha256:1111111111111111111111111111111111111111111111111111111111111111
WORKDIR /app
COPY --from=builder --chown=65532:65532 /app /app
USER 65532:65532
CMD ["src/server.js"]
```

**Read-Only Container Verification Commands:**

```bash
# Lint Dockerfiles for security and best-practice violations
hadolint Dockerfile

# Inspect built image history & runtime user (detect leaked build secrets or UID 0)
docker history --no-trunc <image>
docker inspect --format '{{.Config.User}} | {{.Config.Env}}' <image>

# Scan container image for OS/library CVEs and misconfigurations
trivy image --severity HIGH,CRITICAL --exit-code 1 <image>
grype <image> --fail-on high
```

### 4.2 Container Registry Policy Audit

Permissive registry settings allow tag overwriting, unsigned deployment bypass, or anonymous artifact leakage (*Broken Access Control*, *Insufficient Integrity Verification* — **HIGH**).

- **Signature Verification Enforcement:** Verify admission controllers (Kyverno, OPA Gatekeeper, Cloud Binary Authorization) reject unsigned images or mutable tags not resolved to `@sha256:` digests.
- **Mutable Tag Protection:** Confirm tag immutability is enabled on production repositories (e.g., AWS ECR `image_tag_mutability = "IMMUTABLE"`, GCP Artifact Registry immutable tags, ACR tag lock) so `v1.4.2` cannot be silently overwritten.
- **Private Pull Authentication & RBAC:** Ensure production clusters pull via short-lived workload identity (IRSA / Workload Identity Federation) rather than long-lived static `.docker/config.json` pull secrets; verify private visibility and automated vulnerability scan-on-push policies.

```bash
# Read-only check of AWS ECR repository tag immutability & scan configuration
aws ecr describe-repositories --query 'repositories[*].{Name:repositoryName,Mutability:imageTagMutability,ScanOnPush:imageScanningConfiguration.scanOnPush}'

# Read-only check of GCP Artifact Registry repository format & immutability flags
gcloud artifacts repositories describe <repo> --location=<region> --format=json
```

---

## 5. INFRASTRUCTURE-AS-CODE (TERRAFORM, PULUMI, CLOUDFORMATION, ANSIBLE) AUDIT

### 5.1 Encrypted Remote State Backend & Secret Hygiene

Committed `.tfstate` files, unencrypted remote backends, or plaintext IaC secrets expose cloud tokens, database passwords, and private keys (*Credential Exposure*, *Cryptographic Failure* — **CRITICAL**).

- **Git State & Variable Leakage Check:** Scan repositories and commit history for `.tfstate`, `.tfstate.backup`, `terraform.tfvars`, `.pulumi/` local state files, and unencrypted Ansible variable files.
- **Backend Encryption, KMS & Locking Verification:**
  - **Terraform:** Remote state stored in private versioned bucket with KMS encryption (`encrypt = true`, `kms_key_id`), strict IAM RBAC, and state locking (`use_lockfile = true` or DynamoDB lock table / GCS object lock).
  - **Pulumi:** Cloud or self-managed backend using a KMS secrets provider (`awskms://`, `gcpkms://`, `azurekeyvault://`) rather than default passphrase or plaintext stack configs.
  - **CloudFormation:** Sensitive parameters marked `NoEcho: true` with zero hardcoded default secrets; prefer dynamic references (`{{resolve:secretsmanager:...}}`); enable termination protection and drift detection.
  - **Ansible:** Sensitive variables encrypted via Ansible Vault (`$ANSIBLE_VAULT;`), `no_log: true` enforced on credential-handling tasks, and `host_key_checking = True` preserved in `ansible.cfg`.

### 5.2 Pinned Provider, Module & Collection Sources

Unpinned Terraform modules (`?ref=main`), floating provider ranges, or missing `.terraform.lock.hcl` allow upstream compromise to inject unauthorized infrastructure changes (*Untrusted Dependency Resolution*, *Insufficient Integrity Verification* — **HIGH**).

```hcl
# UNSAFE SINK (Terraform): floating module branch, unpinned provider, unencrypted local state
module "vpc" {
  source = "git::https://github.com/org/terraform-aws-vpc.git?ref=main"
}

# SAFE REPLACEMENT (Terraform): KMS-encrypted remote state, SHA-pinned module, pessimistic provider constraint
terraform {
  required_version = "~> 1.9.0"
  backend "s3" {
    bucket       = "org-prod-tfstate"
    key          = "network/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    kms_key_id   = "arn:aws:kms:us-east-1:111122223333:key/example-key-id"
    use_lockfile = true
  }
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

module "vpc" {
  source = "git::https://github.com/org/terraform-aws-vpc.git?ref=0123456789abcdef0123456789abcdef01234567"
}
```

| IaC Tool | Unsafe Dependency Pattern (Sink) | Required Pinning & Integrity Control (Safe Replacement) |
| :--- | :--- | :--- |
| **Terraform** | Floating Git `ref=main`, unversioned registry module, `.terraform.lock.hcl` ignored | Commit `.terraform.lock.hcl` with checksum hashes; pin module `version` or full 40-char Git SHA `ref=` |
| **Pulumi** | Unpinned provider SDK dependencies in `package.json` / `requirements.txt` | Enforce lockfiles (`package-lock.json`, `uv.lock`, `go.sum`) for Pulumi provider plugins |
| **CloudFormation** | Nested stack `TemplateURL` pointing to unversioned S3 key | Reference S3 versioned object URLs or checksum-validated pipeline artifacts |
| **Ansible** | Unpinned `requirements.yml` roles/collections from Galaxy | Pin exact `version: "x.y.z"` and verify Galaxy GPG signatures / tarball SHA-256 digests |

### 5.3 Static IaC Scanning & Verification Commands

```bash
# Detect accidental state files or unencrypted secrets committed to Git
git ls-files | rg "\.tfstate|terraform\.tfvars$|\.auto\.tfvars$|\.pulumi/"
rg -n "host_key_checking\s*=\s*[Ff]alse|no_log:\s*false" ansible.cfg playbooks/ roles/ 2>/dev/null

# Verify Pulumi KMS secretsprovider & CloudFormation secret parameter hygiene
rg -n "secretsprovider:" Pulumi.*.yaml 2>/dev/null
rg -n "NoEcho:\s*true|resolve:secretsmanager|resolve:ssm-secure" templates/ cloudformation/ 2>/dev/null

# Verify Ansible Vault encryption headers exist on sensitive var files
head -n 1 group_vars/*/vault*.yml host_vars/*/vault*.yml 2>/dev/null

# Verify Terraform dependency lockfile presence and unpinned Git refs
test -f .terraform.lock.hcl && echo "Lockfile present" || echo "MISSING .terraform.lock.hcl"
rg -n "source\s*=.*\?ref=(main|master|v[0-9]+)" *.tf modules/ 2>/dev/null

# Multi-framework static security analysis (read-only, strictly offline/zero-telemetry)
trivy config . --severity HIGH,CRITICAL --skip-db-update
checkov -d . --framework terraform cloudformation ansible dockerfile --compact --skip-download
tfsec .
cfn-lint templates/*.yaml
ansible-lint playbooks/
```

### 5.4 Offline Telemetry-Safe Scanner Mandates & Audit-Log Compliance (`CloudTrail` / `SOC2` / `ISO 27001`)
- **Zero Outbound Leak During Audits:** Enforce `--metrics=off --offline` (`SEMGREP_SEND_METRICS=off`) on Semgrep, `--no-verification` on `trufflehog` (or prefer pure-local `gitleaks` so discovered credentials are NEVER sent to third-party provider verification APIs), and `--skip-db-update` / offline lockfile inspection rather than contacting external package/vulnerability APIs during private source audits.
- **Cloud Audit Logging & Compliance Controls (`BagelHole` / SOC2 / ISO 27001):** Verify multi-region immutable audit trails (AWS `CloudTrail` with log-file validation + KMS + S3 Object Lock, Azure `Activity Log` / `Monitor` diagnostic exports, GCP `Cloud Audit Logs` `DATA_READ`/`DATA_WRITE` enabled for sensitive buckets/KMS), separated log-archive accounts, tamper-evident alert pipelines, and mapped control evidence without live production log mutation.

---

## 6. SEVERITY MAPPING & REMEDIATION CHECKLIST

### 6.1 Supply Chain & DevOps Severity Matrix

| Finding Category | Primary Weakness Classes / Tactics | Qualitative Severity | Primary Remediation Control |
| :--- | :--- | :--- | :--- |
| **Dependency Confusion (Unscoped Internal Packages)** | Untrusted Dependency Resolution, Insufficient Integrity Verification | **CRITICAL** | Enforce scoped namespaces, `packageSourceMapping`, explicit registry pinning, and `GOPRIVATE` |
| **CI/CD Script Injection (`run:` Interpolation)** | Injection, Credential Exposure | **CRITICAL** | Bind untrusted GitHub/GitLab expressions via `env:` variables and quote expansions |
| **`pull_request_target` + Untrusted PR Checkout** | Broken Access Control, Privilege Escalation | **CRITICAL** | Isolate untrusted PR builds in read-only `pull_request` jobs without secrets |
| **Exposed Cloud / VCS Secrets in Git History or `.tfstate`** | Credential Exposure, Cryptographic Failure | **CRITICAL** | Revoke/rotate keys immediately, scrub history, enforce KMS-encrypted remote backends and push protection |
| **Public Repo Self-Hosted Runner / Exposed Jenkins Console** | Privilege Escalation, Broken Access Control | **CRITICAL** | Decommission non-ephemeral shared runners; enforce RBAC, sandboxing, and ephemeral container agents |
| **Unpinned Actions / Floating Modules / Missing Lockfiles** | Insufficient Integrity Verification, Untrusted Dependency Resolution | **HIGH** | Pin Actions & IaC modules to 40-char commit SHAs; require `--locked` / `npm ci` / `--require-hashes` |
| **Over-Privileged `GITHUB_TOKEN` or Static Cloud CI Keys** | Broken Access Control, Credential Exposure | **HIGH** | Default `permissions: read-all` or `{}`; replace static cloud secrets with short-lived OIDC federation |
| **Root Container `USER` or Secrets in Image History** | Privilege Escalation, Credential Exposure | **HIGH** | Multi-stage digest-pinned builds with non-root `USER`, `.dockerignore`, and BuildKit secret mounts |
| **Missing SLSA Provenance / Unsigned Artifacts or Commits** | Insufficient Integrity Verification, Defense Evasion | **MEDIUM** | Generate SLSA v1.0 provenance, sign via Sigstore `cosign`, enforce signed commits and tag immutability |
| **Unpinned Image `:latest` / Missing `HEALTHCHECK` or SBOM** | Insecure Configuration, Defense Evasion | **MEDIUM** | Pin base images by `@sha256:` digest, generate CycloneDX/SPDX SBOMs, and enforce admission policies |
| **Verbose CI Logs or Missing Deprecated-Package Alerts** | Information Disclosure, Insecure Configuration | **LOW** | Mask CI variables, silence unnecessary debug telemetry, and enable automated SCA / Dependabot alerts |

### 6.2 End-to-End Agent Audit Checklist

- [ ] **Package Scoping & Registries:** Confirmed private packages use scoped namespaces and explicit feed mappings (`.npmrc`, `NuGet.Config`, `uv`/`pip.conf`, `GOPRIVATE`, Gradle `exclusiveContent`, `.cargo/config.toml`, `Gemfile`, `composer.json`).
- [ ] **Lockfiles & Hashes:** Verified committed lockfiles (`package-lock.json`, `uv.lock`, `go.sum`, `Cargo.lock`, `packages.lock.json`) and strict CI install flags (`npm ci`, `--require-hashes`, `--locked`, `--frozen`, `-mod=readonly`).
- [ ] **SCA, Version Currency & EOL:** Extracted runtimes/frameworks/libraries via [`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md`](AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md) (`scripts/check_versions_eol.py`), executed ecosystem outdated/vulnerability scans (`npm audit`, `npm outdated`, `pip-audit`, `dotnet list package --vulnerable --outdated --deprecated`, `govulncheck`, `cargo audit`), checked EOL/EOSL lifecycles, and verified SBOM generation (`syft`, `grype`/`trivy`).
- [ ] **CI/CD Injection & Triggers:** Audited all `.github/workflows/`, `.gitlab-ci.yml`, and `Jenkinsfile` files for expression/string interpolation sinks, `pull_request_target` checkouts, and `workflow_run` artifact consumption.
- [ ] **CI/CD Identity & Isolation:** Confirmed full 40-char SHA pinning for third-party Actions, top-level least-privilege `permissions:`, OIDC cloud federation replacing static secrets, masked/protected GitLab variables, and ephemeral isolated runners.
- [ ] **Provenance & Signing:** Verified SLSA v1.0 provenance and Cosign signatures on release artifacts/images, signed Git commits/tags, and enforced repository branch protection rulesets.
- [ ] **Secret Hygiene:** Executed `gitleaks` / `trufflehog` across both working tree and full commit history and verified platform secret-scanning push protection.
- [ ] **Containers & Registries:** Audited Dockerfiles for digest-pinned minimal base images, non-root `USER`, clean multi-stage builds without secret leakage, Trivy/Grype clean results, immutable registry tags, and admission signature checks.
- [ ] **IaC & State Security:** Verified KMS-encrypted remote state backends with locking, zero `.tfstate`/secrets tracked in Git, committed `.terraform.lock.hcl` with SHA-pinned modules, and clean `trivy config` / `checkov` / `tfsec` scans.

### 6.3 Artifact Provenance Continuity, Codegen & Release-Handoff Verification
1. **Build-to-Promotion Digest Binding:** Trace every copy, repackage, multi-arch merge, attestation, and promotion step from CI build output to published release; ensure stages hand off **immutable `@sha256:` content digests**, never mutable tags, filenames, or branch/release labels subject to race substitution.
2. **Generated-Source & Vendored Codegen Provenance:** Audit protocol-buffer, OpenAPI/GraphQL codegen, vendored tarballs, documentation snippets, and pre-built assets so generators run deterministically from reviewed sources and cannot inject hidden runtime code outside code review.
3. **Cache, Artifact & Workspace Trust Mixing:** Verify unprivileged workflows (`pull_request`, fork jobs, dependency bots) NEVER populate caches, GitHub Actions artifacts, or shared self-hosted workspaces restored by higher-privilege deploy/signing jobs.
4. **Build-Context & Package-Leak Hygiene:** Audit `.dockerignore`, `.npmignore`, `MANIFEST.in`, `.goreleaser.yaml`, and container build contexts to confirm `.git/`, `.env`, `.npmrc`, internal hostnames, test fixtures, or dev keys do not leak into distributed artifacts.
5. **Updater Metadata & Rollback Atomicity:** Confirm application/extension auto-updaters verify cryptographic signatures **over version, channel, target architecture, expiry, and rollback monotonic counter** bound atomically to the payload digest—and fail closed on key revocation, partial downloads, or network errors (marking hosted registry/signing-key checks **`needs_validation`** when absent from source).
