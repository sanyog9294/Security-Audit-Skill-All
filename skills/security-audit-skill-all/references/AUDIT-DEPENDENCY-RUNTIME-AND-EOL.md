# AUDIT MODULE: SOFTWARE CURRENCY, RUNTIMES, OS PACKAGES, EOL & CVEs
### Deterministic Version Extraction, Latest-Release Comparison, End-of-Life (EOL/EOSL) Detection & Privacy-Safe Vulnerability Correlation (`AUDIT-DEPENDENCY-RUNTIME-AND-EOL.md`)

> **Audit Scope:** Mandatory component currency, End-of-Life (EOL / End-of-Security-Support), and known CVE auditing across **all programming language runtimes, frameworks, declared/transitive libraries, container base images, CI/CD runner/toolchain images, IaC/Helm providers, databases, and host OS installed packages**.
>
> **Core Integrity Mandate:** Never invent "latest versions", EOL dates, or CVE IDs from LLM memory. Every version currency or vulnerability claim MUST be backed by deterministic manifest/lockfile/host extraction AND either (a) a local/offline database/cache (`data/eol-baseline.json`, `osv-scanner --offline`, `trivy --skip-db-update`, local `apt`/`dnf`/`winget`/`brew` cache), OR (b) explicit operator opt-in public-metadata-only verification (`--allow-online`). Otherwise record the exact observed component version and classify currency verification as **`needs_validation`**.

---

## 0. TAXONOMY, VERDICT LOGIC & PRIVACY BOUNDARY

- **Domain Code:** `SUP` (Software Supply Chain / Dependencies / Runtimes) and `OS` (Host OS Packages & Kernel Currency)
- **Parent Weakness Classes / Tactics:** `Outdated / Unsupported Component`, `Known Vulnerable Component`, `Insufficient Integrity Verification`, `Insecure Configuration`
- **Two-Mode Privacy Gate (Zero Source / Secret / Private-Namespace Exfiltration):**
  1. **Default Offline Mode (Zero Outbound Egress):** Extract exact component versions statically from manifests/lockfiles/Dockerfiles/CI YAML (or read-only host package commands) and match against bundled/cached [`data/eol-baseline.json`](../../../data/eol-baseline.json), offline OSV/Trivy DBs (`osv-scanner --offline`, `trivy --skip-db-update`), or local OS package managers.
  2. **Explicit Opt-In Public Metadata Mode (`--allow-online`):** Permitted **only** when authorized for public open-source ecosystems. Strip **all** source code, file paths, secrets, internal scopes (`@corp/*`, `Corp.*`), private registry URLs, VCS SSH/HTTPS Git dependencies, and unrecognized private package names before querying ONLY sanitized `(product/ecosystem, public_package, version)` tuples against public advisory/lifecycle metadata (`endoflife.date/api/v1`, `api.osv.dev/v1/querybatch`, or official public registries).

---

## 1. UNIVERSAL RUNTIME, FRAMEWORK & DEPENDENCY EXTRACTION MATRIX

Every target audit MUST inventory declared, pinned, and runtime versions across all present layers:

| Stack / Ecosystem | Version & Manifest Extraction Targets | Deterministic Local Outdated / CVE Commands | Lifecycle / EOL Tracking Targets |
| :--- | :--- | :--- | :--- |
| **Node.js / JS / TS** | `package.json` (`engines.node`, `dependencies`, `devDependencies`), `.nvmrc`, `.node-version`, `.tool-versions`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lockb` | `npm audit --omit=dev --json` \| `npm outdated --json` \| `pnpm audit` | `nodejs`, React, Next.js, Angular, Vue, Nuxt, Express/Fastify |
| **Python** | `pyproject.toml` (`requires-python`), `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `.python-version`, `runtime.txt` | `pip-audit --local -f json` \| `pip list --outdated --format=json` | `python`, Django, Flask, FastAPI, NumPy/Pillow/Cryptography |
| **.NET / C# / F#** | `*.csproj` / `Directory.Build.props` (`<TargetFramework>`, `<PackageReference>`), `global.json`, `packages.lock.json`, `packages.config`, `*.runtimeconfig.json`, `dotnet --info` | `dotnet list package --vulnerable --include-transitive` \| `--outdated` \| `--deprecated` | `dotnet` (.NET 6/7/8/9/10), `dotnetfx` (.NET Framework 4.x) |
| **Java / Kotlin / JVM** | `pom.xml`, `build.gradle`, `build.gradle.kts`, `gradle.lockfile`, `.java-version`, `.sdkmanrc` | `mvn dependency:tree` + `dependency-check` \| `./gradlew dependencyCheckAnalyze` | `java` / `openjdk` / Eclipse Temurin, Spring Boot, Struts, Log4j |
| **Go** | `go.mod` (`go`, `toolchain`, `require`), `go.sum`, `go version` | `govulncheck ./...` \| `go list -m -u all` | `go` release cycle (current & N-1 minor releases only supported) |
| **Rust** | `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | `cargo audit --deny warnings` \| `cargo outdated` | `rust` toolchain + RustSec unmaintained/yanked crates |
| **PHP** | `composer.json` (`require.php`), `composer.lock`, `.php-version` | `composer audit --format=json` \| `composer outdated --direct` | `php`, Laravel, Symfony, WordPress/TYPO3/Drupal |
| **Ruby** | `Gemfile`, `Gemfile.lock`, `.ruby-version` | `bundle audit check` \| `bundle outdated` | `ruby`, Ruby on Rails |
| **Mobile / Desktop Native** | `pubspec.yaml` / `pubspec.lock` (Flutter/Dart), `Podfile.lock`, `Package.swift`, `vcpkg.json`, `conanfile.*`, `electron` version in `package.json`, vendored DLLs/PE headers | `flutter pub outdated` \| `osv-scanner --recursive .` \| `trivy fs --skip-db-update .` | `flutter`, `dart`, `electron`, Chromium/CEF ABI, OpenSSL/zlib |
| **Containers & CI/CD** | `Dockerfile` (`FROM`), `docker-compose.yml` (`image:`), Helm `Chart.yaml`, `.github/workflows/*.yml` (`runs-on:`, `actions/*`, `setup-*` inputs) | `trivy config --skip-db-update .` \| `trivy image --skip-db-update <img:tag>` \| `syft` + `grype` | `alpine`, `ubuntu`, `debian`, GitHub-hosted runner OS (`ubuntu-20.04` EOL), base DB tags (`postgres`, `mysql`, `redis`, `mongo`) |
| **Terraform / IaC / K8s** | `*.tf` (`required_version`, `required_providers`), `.terraform.lock.hcl`, `Chart.yaml` (`appVersion`), K8s `serverVersion` | `terraform version`, `kubectl version`, `trivy config --skip-db-update .` | `terraform`, `kubernetes` (N-2 minor version support), Ingress/CNI controllers |

### 1.1 Automated Extraction Script (`scripts/check_versions_eol.py`)
- **Lifecycle / OS & Infra Baselines (`data/eol-baseline.json`):** `python`, `nodejs`, `dotnet`, `dotnetfx`, `php`, `ruby`, `openjdk`, `go`, `django`, `nextjs`, `ubuntu`, `debian`, `alpine`, `rhel`, `rocky-linux`, `fedora`, `linux-kernel`, `windows-server`, `windows-11`, `windows-10`, `macos`, `postgresql`, `mysql`, `mariadb`, `mongodb`, `redis`, `kubernetes`.
- **Supported Lockfiles & Manifests (`scripts/check_versions_eol.py`):** `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `*.csproj`, `Directory.Build.props`, `packages.config`, `packages.lock.json`, `global.json`, `go.mod`, `Cargo.toml`, `Cargo.lock`, `pom.xml`, `build.gradle*`, `composer.json`, `composer.lock`, `Gemfile.lock`, `pubspec.lock`, `Dockerfile*`, `*compose*.yml`, `Chart.yaml`, `*.tf`, `.github/workflows/*.yml`, `--os-snapshot`, `--osv-json`, and `--host-os`.

Run the built-in zero-dependency extractor on any audited repository (or live host with `--host-os`):

```bash
# Default 100% offline repository runtime + manifest/container/CI currency check
python "<PLUGIN_ROOT>/scripts/check_versions_eol.py" --target "<TARGET_DIR>" --out-json "<SCRATCH>/eol-inventory.json" --out-md "<SCRATCH>/eol-table.md"

# Optional read-only local host OS + runtime check (no outbound traffic)
python "<PLUGIN_ROOT>/scripts/check_versions_eol.py" --target "<TARGET_DIR>" --host-os --out-json "<SCRATCH>/eol-inventory.json"

# Explicit opt-in public metadata check (strictly strips private scopes/URLs/code; sends ONLY public product/package+version)
python "<PLUGIN_ROOT>/scripts/check_versions_eol.py" --target "<TARGET_DIR>" --allow-online --out-json "<SCRATCH>/eol-inventory.json"
```

---

## 2. HOST OPERATING SYSTEM & INSTALLED PACKAGE CURRENCY AUDIT

When auditing a host server, workstation, container, or VM image (Linux, Windows, macOS), read-only package currency MUST be verified alongside kernel & TLS runtime versions:

### 2.1 Linux (`Debian` / `Ubuntu` / `RHEL` / `Rocky` / `Alma` / `Alpine`)
```sh
# OS Release & Kernel Currency
cat /etc/os-release
uname -r -m

# Debian / Ubuntu: list pending security/package updates (offline against local apt cache; never runs apt upgrade)
apt list --upgradable 2>/dev/null
dpkg-query -W -f='${Package}\t${Version}\n' | head -n 50

# RHEL / Fedora / Rocky / Alma: read-only update & advisory check
dnf check-update 2>/dev/null || yum check-update 2>/dev/null
dnf updateinfo list security --available 2>/dev/null || true

# Alpine Linux: inspect out-of-date APK packages against local index
apk version -l '<' 2>/dev/null

# Critical security runtime versions (OpenSSL, OpenSSH, sudo, glibc, polkit, systemd)
openssl version; ssh -V; sudo --version | head -n 1; ldd --version | head -n 1
```

### 2.2 Windows Server & Workstation (Read-Only PowerShell)
```powershell
# OS Build, Caption & Installed Security Hotfixes
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID, Description, InstalledOn

# Installed .NET Runtimes & SDKs
dotnet --info 2>$null
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full\' -ErrorAction SilentlyContinue |
  Get-ItemPropertyValue -Name Release -ErrorAction SilentlyContinue

# Local upgradable applications via WinGet (read-only list) & installed software inventory
winget upgrade --source winget 2>$null
Get-Package | Select-Object Name, Version, ProviderName | Sort-Object Name
```

### 2.3 macOS Host (Read-Only)
```sh
sw_vers
uname -r -m
softwareupdate --list --no-scan 2>/dev/null || true
brew outdated --json=v2 2>/dev/null || true
```

---

## 3. TRIAGE & SEVERITY CALIBRATION RULES (EOL vs OUTDATED vs CVE)

Never assign inflated `CRITICAL` / `HIGH` ratings merely because a minor library version lags by a patch release without CVEs. Calibrate every currency finding against **lifecycle support status**, **CVE reachability**, and **network exposure**:

| Component Condition | Lifecycle / Vulnerability Criteria | Qualitative Severity Tier | Required Evidence |
| :--- | :--- | :---: | :--- |
| **Actively Exploited / Reachable RCE or Auth-Bypass CVE** | Known `CRITICAL` CVE or CISA KEV in reachable production dependency, exposed web framework, or internet-facing service | **`CRITICAL`** | Exact lockfile/SBOM version + verified CVE/OSV range + call-path or runtime banner + fixed version |
| **EOL OS, Runtime, Framework, Container Base or Database** | Past vendor EOL/EOSL date (zero security patches emitted) for OS (`Ubuntu 18.04/20.04`, `CentOS 7`, `Windows Server 2012`), runtime (`Python 3.8`, `Node 16/18`, `.NET 6/7`, `PHP 7.x/8.0`, `Java 8` unsupported build), or DB | **`HIGH`** *(escalate to `CRITICAL` if internet-exposed + known unpatched RCE)* | Extracted target version + verified EOL date from `data/eol-baseline.json`, `xeol`, or vendor lifecycle table |
| **Reachable High-Severity CVE in Dependency / OS Package** | Actively supported branch running unpatched `HIGH` CVE version in production code (`OpenSSL`, `sudo`, `glibc`, Spring, Django, Rails, NuGet/npm) | **`HIGH`** | Exact installed/locked version + advisory fix range (`>= x.y.z`) |
| **Outdated / EOL CI Runner, Dev-Only Tool, or Medium CVE** | Deprecated CI runner (`ubuntu-20.04`), EOL build/dev dependency not shipped to prod, or reachable `MEDIUM` CVE / non-exposed package | **`MEDIUM`** | Workflow/manifest line + version/advisory proof |
| **Maintenance / Security-Only Phase or Lagging Supported Minor/Patch (Zero Known CVEs)** | Component still receives vendor patches (e.g., Security Support Only) or is slightly behind latest stable with `0` active CVEs | **`LOW` / `INFORMATIONAL`** | Version delta vs latest supported release + recommended upgrade target |
| **Unverified Currency / Offline Without Advisory DB** | Target component version extracted, **but** no local CVE/EOL DB or online opt-in available to confirm currency | **`needs_validation`** *(NO severity)* | Exact blocker (`Offline audit mode; local OSV/Trivy DB absent`) + concrete local validation command |

---

## 4. ANTI-HALLUCINATION & REPORTING CHECKLIST

- [ ] **Exact Extraction First:** Every reported component cites the exact manifest/lockfile (`package-lock.json`, `go.mod`, `*.csproj`, `Dockerfile`, `windows-build.yml`), vendored binary metadata, or OS package output (`dpkg-query`, `rpm -qa`, `Get-HotFix`).
- [ ] **Distinguish Declared Constraint vs Resolved Lock Version:** State clearly when a manifest allows floating ranges (`^`, `~`, `*`) vs when the pinned lockfile or runtime locks a vulnerable version.
- [ ] **Verify Latest Version & EOL Date Deterministically:** Cite the verified local catalog (`data/eol-baseline.json`), `osv-scanner`/`trivy`/`xeol` DB timestamp, native CLI (`dotnet list package --vulnerable`, `pip-audit`, `npm audit`), or explicit `--allow-online` query timestamp—never guess from memory.
- [ ] **Populate Section 3B of `REPORT-TEMPLATE.md`:** Record every audited runtime, framework, key dependency, container base, CI image, and OS layer in the standardized **Software Currency, EOL & CVE Inventory Matrix**.
