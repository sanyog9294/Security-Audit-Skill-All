#!/usr/bin/env python3
"""
Software Currency, Runtime, Framework, Package Ecosystem (npm/NuGet/PyPI/Go/Cargo/Maven/Composer/Ruby/Gradle/Dart/CocoaPods),
IaC/Containers/CI, Host OS (Windows/Linux Server & Desktop) & EOL/CVE Inventory Checker
Part of Security-Audit-Skill-All (v3.0+).

Strictly read-only and offline-by-default (zero outbound egress unless
--allow-online or --refresh-eol-db is explicitly passed by the operator).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SCRIPT_DIR = Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent
DEFAULT_BASELINE_PATH = ROOT_DIR / "data" / "eol-baseline.json"
SKIP_DIRS = {
    ".git",
    "node_modules",
    "bin",
    "obj",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    "target",
    "vendor",
}
PRIVATE_PKG_PATTERNS = (
    re.compile(r"^@[a-z0-9_-]+/", re.I),
    re.compile(r"(?:^|[._/:-])(corp|internal|private|intranet|local|localhost|acme)(?:[._/:-]|$)", re.I),
    re.compile(r"^(?:10\.|127\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)", re.I),
    re.compile(r"(git\+|ssh://|https?://|file:|\.\./|\./)", re.I),
)
PUBLIC_GO_HOSTS = (
    "github.com/",
    "golang.org/",
    "gopkg.in/",
    "google.golang.org/",
    "k8s.io/",
    "sigs.k8s.io/",
    "go.uber.org/",
    "go.etcd.io/",
    "rsc.io/",
    "dario.cat/",
)
MAX_MANIFEST_BYTES = 10 * 1024 * 1024
MAX_HTTP_BYTES = 5 * 1024 * 1024
OSV_BATCH_SIZE = 200


def parse_semver_tuple(raw: str) -> Optional[Tuple[int, ...]]:
    """Extract zero-padded 3-part numeric version tuple cleanly from semver/constraint strings."""
    m = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", raw or "")
    if not m:
        return None
    return tuple(int(g) if g is not None else 0 for g in m.groups())


def _is_prerelease(raw: str) -> bool:
    return bool(re.search(r"\d+-(?:alpha|beta|rc|dev|pre|snapshot)[A-Za-z0-9.-]*", raw or "", re.I))


def _compare_versions(detected: str, latest: str) -> int:
    """Compare two version strings (-1 if detected < latest, 0 if equal, 1 if detected > latest)."""
    win_det = re.match(r"^(\d{2})h([12])$", detected.strip(), re.I)
    win_lat = re.match(r"^(\d{2})h([12])$", latest.strip(), re.I)
    if win_det and win_lat:
        a = (int(win_det.group(1)), int(win_det.group(2)))
        b = (int(win_lat.group(1)), int(win_lat.group(2)))
        return -1 if a < b else (1 if a > b else 0)
    a_t = parse_semver_tuple(detected)
    b_t = parse_semver_tuple(latest)
    if a_t and b_t:
        if a_t != b_t:
            return -1 if a_t < b_t else 1
        a_pre, b_pre = _is_prerelease(detected), _is_prerelease(latest)
        if a_pre != b_pre:
            return -1 if a_pre else 1
        return 0
    return 0 if detected.lower() == latest.lower() else -1


def parse_version_cycle(raw_version: str, product: str) -> str:
    """Normalize a raw version constraint/tag into an EOL cycle identifier."""
    cleaned = raw_version.strip().lstrip("vV~^=<>! ")
    if product == "dotnetfx":
        m = re.match(r"^net(\d)(\d)(\d)?$", cleaned, re.I)
        if m:
            parts = [m.group(1), m.group(2)]
            if m.group(3):
                parts.append(m.group(3))
            return ".".join(parts)
        m3 = re.match(r"^(\d+\.\d+\.\d+)", cleaned)
        if m3:
            return m3.group(1)
    if product == "dotnet":
        m = re.match(r"^net(\d+)\.(\d+)", cleaned, re.I)
        if m:
            return f"{m.group(1)}.{m.group(2)}"
        m2 = re.match(r"^(\d+)\.(\d+)", cleaned)
        if m2:
            return f"{m2.group(1)}.{m2.group(2)}"
    if product in ("windows-10", "windows-11", "windows-server"):
        m_win = re.search(r"(20\d\d(?:[-\s]+r2)?|\d{2}h[12])", cleaned, re.I)
        if m_win:
            return re.sub(r"\s+", "-", m_win.group(1).lower())
    if product == "postgresql":
        m_pg = re.match(r"^(\d+)(?:\.(\d+))?", cleaned)
        if m_pg:
            return m_pg.group(1) if int(m_pg.group(1)) >= 10 or not m_pg.group(2) else f"{m_pg.group(1)}.{m_pg.group(2)}"
    if product in ("nodejs", "debian", "rhel", "rocky-linux", "fedora", "nextjs", "openjdk", "macos"):
        m = re.match(r"^(\d+)", cleaned, re.I)
        if m:
            return m.group(1).lower()
    m = re.match(r"^(\d+\.\d+)", cleaned)
    if m:
        return m.group(1)
    m_single = re.match(r"^(\d+)", cleaned)
    return m_single.group(1) if m_single else cleaned


def load_baseline(path: Path = DEFAULT_BASELINE_PATH) -> Dict[str, Any]:
    """Load local offline EOL/LTS baseline database."""
    if not path.exists():
        return {"products": {}, "generated_at": None}
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def is_public_package_name(name: str, ecosystem: Optional[str] = None, private_prefixes: Tuple[str, ...] = ()) -> bool:
    """Reject scoped/internal/URI package strings so private dependencies never leak."""
    if not name or len(name) > 120:
        return False
    lowered = name.lower()
    if any(lowered.startswith(pref.lower()) for pref in private_prefixes if pref):
        return False
    for rx in PRIVATE_PKG_PATTERNS:
        if rx.search(name):
            return False
    if ecosystem == "Maven":
        if not re.match(r"^[A-Za-z0-9._-]+:[A-Za-z0-9._-]+$", name):
            return False
        group_id, artifact_id = name.lower().split(":", 1)
        tokens = re.split(r"[._-]", f"{group_id}.{artifact_id}")
        return not any(tok in ("internal", "corp", "private", "intranet", "local", "acme") for tok in tokens)
    if ecosystem == "Go":
        if not re.match(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+$", name):
            return False
        return lowered.startswith(PUBLIC_GO_HOSTS)
    if ecosystem == "Packagist":
        return bool(re.match(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$", name))
    return bool(re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", name))


def _mk_item(
    name: str,
    eol_product: Optional[str],
    category: str,
    version: str,
    source_file: str,
    line: int,
    ecosystem: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "component": name,
        "eol_product": eol_product,
        "category": category,
        "ecosystem": ecosystem,
        "detected_version": version.strip(),
        "source_file": source_file,
        "line": line,
    }


def evaluate_eol(
    product: str,
    version_raw: str,
    baseline: Dict[str, Any],
    ref_date: Optional[date] = None,
) -> Dict[str, Any]:
    """Compare extracted version/cycle against local EOL baseline."""
    today = ref_date or datetime.now(timezone.utc).date()
    pdata = baseline.get("products", {}).get(product)
    if not pdata:
        return {
            "latest_cycle": None,
            "eol_date": None,
            "eol_status": "NEEDS_VALIDATION",
            "verdict": "needs_validation",
            "severity": None,
        }

    cycle_id = parse_version_cycle(version_raw, product)
    latest_cycle = str(pdata.get("latest_cycle") or "")
    matched = next(
        (e for e in pdata.get("cycles", []) if str(e.get("cycle", "")).lower() == cycle_id.lower()),
        None,
    )
    if not matched:
        return {
            "latest_cycle": latest_cycle or None,
            "eol_date": None,
            "eol_status": "NEEDS_VALIDATION",
            "verdict": "needs_validation",
            "severity": None,
        }

    eol_str = matched.get("eol")
    if eol_str is True:
        return {
            "latest_cycle": latest_cycle,
            "eol_date": None,
            "eol_status": "EOL",
            "verdict": "confirmed",
            "severity": "high",
        }
    if eol_str is None or eol_str is False:
        is_older = bool(latest_cycle) and _compare_versions(cycle_id, latest_cycle) < 0
        return {
            "latest_cycle": latest_cycle,
            "eol_date": None,
            "eol_status": "SUPPORTED_OS_BOUND",
            "verdict": "covered",
            "severity": "informational" if is_older else None,
        }

    if date.fromisoformat(eol_str) < today:
        return {
            "latest_cycle": latest_cycle,
            "eol_date": eol_str,
            "eol_status": "EOL",
            "verdict": "confirmed",
            "severity": "high",
        }
    if latest_cycle and _compare_versions(cycle_id, latest_cycle) < 0:
        return {
            "latest_cycle": latest_cycle,
            "eol_date": eol_str,
            "eol_status": "SUPPORTED_OUTDATED",
            "verdict": "confirmed",
            "severity": "low",
        }
    return {
        "latest_cycle": latest_cycle,
        "eol_date": eol_str,
        "eol_status": "SUPPORTED",
        "verdict": "covered",
        "severity": None,
    }


def _is_safe_manifest_file(fpath: Path, target_resolved: Path) -> bool:
    """Reject symlinks, paths escaping target_dir, and oversized files."""
    try:
        if fpath.is_symlink():
            return False
        resolved = fpath.resolve()
        if not resolved.is_relative_to(target_resolved):
            return False
        st = fpath.stat()
        return fpath.is_file() and st.st_size <= MAX_MANIFEST_BYTES
    except OSError:
        return False


def extract_repository_inventory(target_dir: Path, max_libs: int = 800) -> List[Dict[str, Any]]:
    """Extract runtimes, frameworks, lockfiles/manifests, containers, IaC, and CI targets statically."""
    target_resolved = target_dir.resolve()
    priority_items: List[Dict[str, Any]] = []
    lock_items: List[Dict[str, Any]] = []

    for root, dirs, files in os.walk(target_resolved, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        rel_root = Path(root).relative_to(target_resolved)

        for fname in sorted(files):
            fpath = Path(root) / fname
            if not _is_safe_manifest_file(fpath, target_resolved):
                continue
            rel_path = (rel_root / fname).as_posix()

            try:
                if fname == "package.json":
                    _parse_package_json(fpath, rel_path, priority_items)
                elif fname == "package-lock.json":
                    _parse_package_lock(fpath, rel_path, lock_items)
                elif fname == "yarn.lock":
                    _parse_yarn_lock(fpath, rel_path, lock_items)
                elif fname == "pnpm-lock.yaml":
                    _parse_pnpm_lock(fpath, rel_path, lock_items)
                elif fname == "pyproject.toml":
                    _parse_pyproject(fpath, rel_path, priority_items)
                elif fname in ("poetry.lock", "uv.lock"):
                    _parse_py_toml_lock(fpath, rel_path, lock_items)
                elif fname == "Pipfile.lock":
                    _parse_pipfile_lock(fpath, rel_path, lock_items)
                elif fname.startswith("requirements") and fname.endswith(".txt"):
                    _parse_requirements(fpath, rel_path, priority_items)
                elif fname.endswith(".csproj") or fname == "Directory.Build.props":
                    _parse_csproj(fpath, rel_path, priority_items)
                elif fname == "packages.config":
                    _parse_packages_config(fpath, rel_path, priority_items)
                elif fname == "packages.lock.json":
                    _parse_nuget_lock(fpath, rel_path, lock_items)
                elif fname == "global.json":
                    _parse_global_json(fpath, rel_path, priority_items)
                elif fname == "go.mod":
                    _parse_go_mod(fpath, rel_path, priority_items)
                elif fname == "Cargo.toml":
                    _parse_cargo_toml(fpath, rel_path, priority_items)
                elif fname == "Cargo.lock":
                    _parse_cargo_lock(fpath, rel_path, lock_items)
                elif fname == "pom.xml":
                    _parse_pom_xml(fpath, rel_path, priority_items)
                elif fname in ("build.gradle", "build.gradle.kts"):
                    _parse_gradle(fpath, rel_path, priority_items)
                elif fname == "composer.json":
                    _parse_composer_json(fpath, rel_path, priority_items)
                elif fname == "composer.lock":
                    _parse_composer_lock(fpath, rel_path, lock_items)
                elif fname == "Gemfile.lock":
                    _parse_gemfile_lock(fpath, rel_path, lock_items)
                elif fname == "pubspec.lock":
                    _parse_pubspec_lock(fpath, rel_path, lock_items)
                elif fname == "Dockerfile" or fname.startswith("Dockerfile."):
                    _parse_dockerfile(fpath, rel_path, priority_items)
                elif re.match(r"^(docker-)?compose.*\.ya?ml$", fname, re.I):
                    _parse_compose_yaml(fpath, rel_path, priority_items)
                elif fname == "Chart.yaml":
                    _parse_helm_chart(fpath, rel_path, priority_items)
                elif fname.endswith(".tf"):
                    _parse_terraform(fpath, rel_path, priority_items)
                elif fname.endswith((".yml", ".yaml")) and ".github/workflows" in rel_path:
                    _parse_gh_workflow(fpath, rel_path, priority_items)
                elif fname in (".python-version", ".nvmrc", ".node-version", ".ruby-version", ".java-version"):
                    lines = fpath.read_text(encoding="utf-8", errors="replace").strip().splitlines()
                    if lines:
                        val = lines[0].strip()
                        prod = "python" if "python" in fname else ("nodejs" if "nvm" in fname or "node" in fname else ("ruby" if "ruby" in fname else "openjdk"))
                        priority_items.append(_mk_item(prod, prod, "runtime", val, rel_path, 1))
            except Exception as exc:
                priority_items.append(_mk_item(f"{fname} (parse error)", None, "manifest_parse_error", str(type(exc).__name__), rel_path, 1))
                continue

    combined = priority_items[:max_libs]
    remaining = max(0, max_libs - len(combined))
    combined.extend(lock_items[:remaining])
    if len(priority_items) + len(lock_items) > max_libs and combined:
        notice_name = "inventory-truncated" if len(priority_items) >= max_libs else "lockfile-inventory-truncated"
        combined[-1] = _mk_item(
            notice_name,
            None,
            "inventory_notice",
            f"{len(priority_items) + len(lock_items)} total > cap {max_libs}",
            ".",
            1,
        )
    return combined


def _parse_package_json(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    node_eng = (data.get("engines") or {}).get("node")
    if isinstance(node_eng, str) and node_eng.strip():
        items.append(_mk_item("nodejs", "nodejs", "runtime", node_eng, rel, 1))
    for section in ("dependencies", "devDependencies"):
        for pkg, ver in (data.get(section) or {}).items():
            if not isinstance(ver, str):
                continue
            eol_p = "nextjs" if pkg == "next" else None
            cat = "framework" if pkg in ("next", "react", "vue", "@angular/core", "express", "svelte") else "library"
            items.append(_mk_item(pkg, eol_p, cat, ver, rel, 1, ecosystem="npm"))


def _parse_package_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    seen = set()
    for path_key, meta in (data.get("packages") or {}).items():
        if not path_key or not isinstance(meta, dict) or not meta.get("version"):
            continue
        name = meta.get("name") or path_key.split("node_modules/")[-1]
        if name and (name, meta["version"]) not in seen:
            seen.add((name, meta["version"]))
            items.append(_mk_item(name, "nextjs" if name == "next" else None, "lockfile_package", str(meta["version"]), rel, 1, ecosystem="npm"))
    if not seen:
        for name, meta in (data.get("dependencies") or {}).items():
            if isinstance(meta, dict) and meta.get("version"):
                items.append(_mk_item(name, "nextjs" if name == "next" else None, "lockfile_package", str(meta["version"]), rel, 1, ecosystem="npm"))


def _parse_yarn_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    cur_pkg = None
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if line and not line.startswith((" ", "#")) and line.endswith(":"):
            header = line.rstrip(":").strip().strip('"').split(",")[0].strip().strip('"')
            cur_pkg = header[:header.rfind("@")] if "@" in header[1:] else header
        elif cur_pkg and line.strip().startswith("version"):
            m = re.search(r'version\s+"?([^"\s]+)"?', line)
            if m:
                items.append(_mk_item(cur_pkg, "nextjs" if cur_pkg == "next" else None, "lockfile_package", m.group(1), rel, idx, ecosystem="npm"))
            cur_pkg = None


def _parse_pnpm_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.match(r"^\s{2,6}'?/?(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)[/@](\d+\.\d+\.\d+[^(':\s]*)", line)
        if m:
            pkg, ver = m.group(1), m.group(2)
            items.append(_mk_item(pkg, "nextjs" if pkg == "next" else None, "lockfile_package", ver, rel, idx, ecosystem="npm"))


def _parse_pyproject(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    text = fpath.read_text(encoding="utf-8", errors="replace")
    for idx, line in enumerate(text.splitlines(), 1):
        m = re.search(r'requires-python\s*=\s*["\']([^"\']+)["\']', line)
        if m:
            items.append(_mk_item("python", "python", "runtime", m.group(1), rel, idx))
        m_dep = re.match(r'^\s*["\']([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9.*_-]*)', line)
        if m_dep:
            pkg, ver = m_dep.group(1), m_dep.group(2)
            items.append(_mk_item(pkg, "django" if pkg.lower() == "django" else None, "library", ver, rel, idx, ecosystem="PyPI"))


def _parse_py_toml_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    name, ver = None, None
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        s = line.strip()
        if s == "[[package]]":
            name, ver = None, None
        elif s.startswith("name = "):
            name = s.split("=", 1)[1].strip().strip('"\'')
        elif s.startswith("version = ") and name:
            ver = s.split("=", 1)[1].strip().strip('"\'')
            items.append(_mk_item(name, "django" if name.lower() == "django" else None, "lockfile_package", ver, rel, idx, ecosystem="PyPI"))


def _parse_pipfile_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    for sec in ("default", "develop"):
        for pkg, meta in (data.get(sec) or {}).items():
            ver = (meta or {}).get("version", "")
            if ver:
                items.append(_mk_item(pkg, "django" if pkg.lower() == "django" else None, "lockfile_package", ver, rel, 1, ecosystem="PyPI"))


def _parse_requirements(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        clean = line.split("#", 1)[0].strip()
        if not clean or clean.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9.*_-]*)", clean)
        if m:
            pkg, ver = m.group(1), m.group(2)
            items.append(_mk_item(pkg, "django" if pkg.lower() == "django" else None, "library", ver, rel, idx, ecosystem="PyPI"))


def _parse_csproj(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    raw = fpath.read_text(encoding="utf-8", errors="replace")
    for idx, line in enumerate(raw.splitlines(), 1):
        m_tf = re.search(r"<TargetFramework(?:s)?>(.*?)</TargetFramework(?:s)?>", line)
        if m_tf:
            for tf in m_tf.group(1).split(";"):
                tf = tf.strip()
                if not tf:
                    continue
                if re.match(r"^net\d+\.\d+", tf, re.I):
                    items.append(_mk_item(".NET", "dotnet", "runtime", tf, rel, idx))
                elif re.match(r"^net\d{2,3}$", tf, re.I) or tf.lower().startswith("v4."):
                    items.append(_mk_item(".NET Framework", "dotnetfx", "runtime", tf, rel, idx))
        m_v = re.search(r"<TargetFrameworkVersion>(.*?)</TargetFrameworkVersion>", line)
        if m_v:
            items.append(_mk_item(".NET Framework", "dotnetfx", "runtime", m_v.group(1), rel, idx))
    try:
        root = ET.fromstring(raw)
        for elem in root.iter():
            if elem.tag.endswith("PackageReference"):
                inc = elem.attrib.get("Include") or elem.attrib.get("Update")
                ver = elem.attrib.get("Version")
                if not ver:
                    for ch in elem:
                        if ch.tag.endswith("Version") and ch.text:
                            ver = ch.text.strip()
                if inc and ver:
                    items.append(_mk_item(inc, None, "library", ver, rel, 1, ecosystem="NuGet"))
    except ET.ParseError:
        pass


def _parse_packages_config(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    root = ET.fromstring(fpath.read_text(encoding="utf-8", errors="replace"))
    for elem in root.iter("package"):
        pid, ver = elem.attrib.get("id"), elem.attrib.get("version")
        if pid and ver:
            items.append(_mk_item(pid, None, "library", ver, rel, 1, ecosystem="NuGet"))


def _parse_nuget_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    seen = set()
    for _, pkgs in (data.get("dependencies") or {}).items():
        if not isinstance(pkgs, dict):
            continue
        for name, meta in pkgs.items():
            ver = meta.get("resolved") if isinstance(meta, dict) else None
            if name and ver and (name, ver) not in seen:
                seen.add((name, ver))
                items.append(_mk_item(name, None, "lockfile_package", ver, rel, 1, ecosystem="NuGet"))


def _parse_global_json(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    ver = (data.get("sdk") or {}).get("version")
    if isinstance(ver, str) and ver.strip():
        items.append(_mk_item(".NET SDK", "dotnet", "runtime", ver, rel, 1))


def _parse_go_mod(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        s = line.strip()
        m = re.match(r"^go\s+(\d+\.\d+(?:\.\d+)?)", s)
        if m:
            items.append(_mk_item("go", "go", "runtime", m.group(1), rel, idx))
        m_req = re.match(r"^(?:require\s+)?([^\s/]+/[^\s]+)\s+v([0-9][^\s]+)", s)
        if m_req:
            items.append(_mk_item(m_req.group(1), None, "library", m_req.group(2), rel, idx, ecosystem="Go"))


def _parse_cargo_toml(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    in_deps = False
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        s = line.strip()
        if s.startswith("["):
            in_deps = s in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]")
            continue
        if in_deps and "=" in s and not s.startswith("#"):
            m = re.match(r'^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"', s)
            if m:
                items.append(_mk_item(m.group(1), None, "library", m.group(2), rel, idx, ecosystem="crates.io"))


def _parse_cargo_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    name, ver = None, None
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        s = line.strip()
        if s == "[[package]]":
            name, ver = None, None
        elif s.startswith("name = "):
            name = s.split("=", 1)[1].strip().strip('"')
        elif s.startswith("version = ") and name:
            ver = s.split("=", 1)[1].strip().strip('"')
            items.append(_mk_item(name, None, "lockfile_package", ver, rel, idx, ecosystem="crates.io"))


def _parse_pom_xml(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    root = ET.fromstring(fpath.read_text(encoding="utf-8", errors="replace"))
    for elem in root.iter():
        if elem.tag.endswith("dependency"):
            gid = aid = ver = None
            for ch in elem:
                tag = ch.tag.split("}")[-1]
                if tag == "groupId" and ch.text:
                    gid = ch.text.strip()
                elif tag == "artifactId" and ch.text:
                    aid = ch.text.strip()
                elif tag == "version" and ch.text:
                    ver = ch.text.strip()
            if gid and aid and ver and not ver.startswith("${"):
                items.append(_mk_item(f"{gid}:{aid}", None, "library", ver, rel, 1, ecosystem="Maven"))


def _parse_gradle(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.search(r"""['"]([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):(\d+[^'"]+)['"]""", line)
        if m:
            items.append(_mk_item(m.group(1), None, "library", m.group(2), rel, idx, ecosystem="Maven"))


def _parse_composer_json(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    for pkg, ver in (data.get("require") or {}).items():
        if pkg == "php" and isinstance(ver, str):
            items.append(_mk_item("php", "php", "runtime", ver, rel, 1))
        elif isinstance(ver, str) and "/" in pkg:
            items.append(_mk_item(pkg, None, "library", ver, rel, 1, ecosystem="Packagist"))


def _parse_composer_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    for pkg in (data.get("packages") or []):
        if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
            items.append(_mk_item(pkg["name"], None, "lockfile_package", str(pkg["version"]), rel, 1, ecosystem="Packagist"))


def _parse_gemfile_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    in_specs = False
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and not line.startswith(" "):
            in_specs = False
            continue
        if in_specs and re.match(r"^\s{4}[A-Za-z0-9._-]+\s+\([^)]+\)$", line):
            name, ver = line.strip()[:-1].split(" (", 1)
            items.append(_mk_item(name, None, "lockfile_package", ver, rel, idx, ecosystem="RubyGems"))


def _parse_pubspec_lock(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    cur_pkg = None
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m_pkg = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m_pkg:
            cur_pkg = m_pkg.group(1)
        elif cur_pkg:
            m_ver = re.match(r'^\s+version:\s*"?([^"\s]+)"?', line)
            if m_ver:
                items.append(_mk_item(cur_pkg, None, "lockfile_package", m_ver.group(1), rel, idx, ecosystem="Pub"))
                cur_pkg = None


def _match_image_product(image_ref: str) -> Optional[str]:
    if ":" not in image_ref:
        return None
    repo = image_ref.split(":", 1)[0].split("/")[-1].lower()
    aliases = {"node": "nodejs", "postgres": "postgresql", "mongo": "mongodb", "eclipse-temurin": "openjdk", "temurin": "openjdk"}
    known = ("python", "ubuntu", "debian", "alpine", "mysql", "mariadb", "redis", "php", "ruby")
    return aliases.get(repo, repo if repo in known else None)


def _parse_dockerfile(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", line, re.I)
        if m and ":" in m.group(1):
            img = m.group(1)
            tag = img.split(":", 1)[1].split("@", 1)[0]
            items.append(_mk_item(img, _match_image_product(img), "container_base", tag, rel, idx))


def _parse_compose_yaml(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.match(r'^\s*image:\s*["\']?([^\s"\']+)["\']?', line)
        if m and ":" in m.group(1):
            img = m.group(1)
            tag = img.split(":", 1)[1].split("@", 1)[0]
            items.append(_mk_item(img, _match_image_product(img), "container_base", tag, rel, idx))


def _parse_helm_chart(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.match(r'^appVersion:\s*["\']?([^"\'\s]+)', line)
        if m:
            items.append(_mk_item("helm-chart-app", None, "devops_helm", m.group(1), rel, idx))


def _parse_terraform(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.search(r'required_version\s*=\s*"([^"]+)"', line)
        if m:
            items.append(_mk_item("terraform", None, "iac_tool", m.group(1), rel, idx))


def _parse_gh_workflow(fpath: Path, rel: str, items: List[Dict[str, Any]]) -> None:
    for idx, line in enumerate(fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m_run = re.search(r"runs-on:\s*([A-Za-z0-9_.-]+)", line)
        if m_run:
            runner = m_run.group(1)
            m_ub = re.match(r"^ubuntu-(\d+\.\d+)$", runner, re.I)
            if m_ub:
                items.append(_mk_item(f"GitHub Runner ({runner})", "ubuntu", "ci_runner", m_ub.group(1), rel, idx))
            elif runner.lower().endswith("-latest"):
                items.append(_mk_item(f"GitHub Runner ({runner})", None, "ci_runner", "floating-latest", rel, idx))
        m_use = re.search(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([^\s#]+)", line)
        if m_use and not re.match(r"^[0-9a-f]{40}$", m_use.group(2)):
            items.append(_mk_item(f"Action ({m_use.group(1)})", None, "ci_action", m_use.group(2), rel, idx))


def _safe_which(binary_name: str, excluded_dirs: Optional[List[Path]] = None) -> Optional[str]:
    """Resolve binary from trusted PATH entries only, excluding CWD and target directories."""
    blocked = [Path.cwd().resolve()]
    for d in excluded_dirs or []:
        try:
            blocked.append(d.resolve())
        except OSError:
            pass
    clean_entries: List[str] = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        cleaned = entry.strip()
        if not cleaned or cleaned in (".", ".."):
            continue
        try:
            resolved_entry = Path(cleaned).resolve()
        except OSError:
            continue
        if any(resolved_entry == b or resolved_entry.is_relative_to(b) for b in blocked):
            continue
        clean_entries.append(cleaned)
    prev_flag = os.environ.get("NoDefaultCurrentDirectoryInExePath")
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    try:
        candidate = shutil.which(binary_name, path=os.pathsep.join(clean_entries)) if clean_entries else None
    finally:
        if prev_flag is None:
            os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
        else:
            os.environ["NoDefaultCurrentDirectoryInExePath"] = prev_flag
    if not candidate:
        return None
    try:
        resolved_bin = Path(candidate).resolve()
    except OSError:
        return None
    if any(resolved_bin == b or resolved_bin.is_relative_to(b) for b in blocked):
        return None
    return str(resolved_bin)


def collect_host_os_inventory(excluded_dirs: Optional[List[Path]] = None) -> List[Dict[str, Any]]:
    """Read-only host OS, kernel, desktop/server build & runtime snapshot."""
    items: List[Dict[str, Any]] = []
    sys_name = platform.system()

    if sys_name == "Windows":
        win_info = _inspect_windows_host_readonly()
        prod = win_info.get("eol_product")
        items.append(_mk_item(win_info.get("name", "Windows"), prod, "host_os", win_info.get("version", platform.release()), "host://windows-registry", 1))
    elif sys_name == "Linux":
        if os.path.exists("/etc/os-release"):
            text = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace")
            id_m = re.search(r'^ID="?([a-z0-9_-]+)"?', text, re.M)
            ver_m = re.search(r'^VERSION_ID="?([0-9.]+)"?', text, re.M)
            if id_m and ver_m:
                dist = id_m.group(1)
                dist_alias = {"rocky": "rocky-linux"}
                eol_p = dist_alias.get(dist, dist if dist in ("ubuntu", "debian", "alpine", "rhel", "fedora") else None)
                items.append(_mk_item(dist, eol_p, "host_os", ver_m.group(1), "/etc/os-release", 1))
        items.append(_mk_item("linux-kernel", "linux-kernel", "host_kernel", platform.release(), "host://uname", 1))
    elif sys_name == "Darwin":
        items.append(_mk_item("macOS", "macos", "host_os", platform.mac_ver()[0] or platform.release(), "host://sw_vers", 1))
    else:
        items.append(_mk_item(f"OS ({sys_name})", None, "host_os", platform.release(), "host://os", 1))

    items.append(_mk_item("python", "python", "host_runtime", platform.python_version(), "host://python", 1))
    node_bin = _safe_which("node", excluded_dirs=excluded_dirs)
    if node_bin:
        try:
            r = subprocess.run([node_bin, "-v"], capture_output=True, text=True, timeout=5)
            if r.returncode == 0 and r.stdout.strip():
                items.append(_mk_item("nodejs", "nodejs", "host_runtime", r.stdout.strip(), "host://node", 1))
        except Exception:
            pass
    return items


def _inspect_windows_host_readonly() -> Dict[str, Optional[str]]:
    """Read HKLM CurrentVersion cleanly via winreg without modifying state."""
    try:
        import winreg  # type: ignore
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            pname = str(winreg.QueryValueEx(key, "ProductName")[0])
            try:
                disp = str(winreg.QueryValueEx(key, "DisplayVersion")[0])
            except OSError:
                disp = ""
            build = str(winreg.QueryValueEx(key, "CurrentBuild")[0])
        is_win11 = int(build) >= 22000 if build.isdigit() else ("11" in pname)
        if "Server" in pname:
            return {"name": pname, "eol_product": "windows-server", "version": pname}
        eol_p = "windows-11" if is_win11 else "windows-10"
        return {"name": "Windows 11" if is_win11 else "Windows 10", "eol_product": eol_p, "version": f"{disp or 'unknown'} (Build {build})"}
    except Exception:
        return {"name": f"Windows {platform.release()}", "eol_product": None, "version": platform.release()}


def parse_os_snapshot(path: Path) -> List[Dict[str, Any]]:
    """Ingest pre-captured read-only OS package outputs (dpkg -l, rpm -qa, winget list)."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
        return []
    items: List[Dict[str, Any]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("Name ", "---", "Listing ")):
            continue
        if s.startswith("ii  "):
            parts = s.split()
            if len(parts) >= 3:
                items.append(_mk_item(parts[1], None, "host_package", parts[2], path.name, idx, ecosystem="Debian"))
            continue
        m_rpm = re.match(r"^([A-Za-z0-9._+-]+)-(\d[A-Za-z0-9._]*-[A-Za-z0-9._]+)\.(?:x86_64|aarch64|noarch|i686|s390x|ppc64le)$", s)
        if m_rpm:
            items.append(_mk_item(m_rpm.group(1), None, "host_package", m_rpm.group(2), path.name, idx, ecosystem="RPM"))
            continue
        m_wg = re.match(r"^.+?\s{2,}([A-Za-z0-9._-]+\.[A-Za-z0-9._-]+)\s+(\d+(?:\.\d+)+(?:\S*)?)", s)
        if m_wg:
            items.append(_mk_item(m_wg.group(1), None, "host_package", m_wg.group(2), path.name, idx, ecosystem="winget"))
    return items


def load_offline_osv_json(path: Path) -> Dict[str, List[str]]:
    """Load local offline `osv-scanner --format json` results cleanly."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
        return {}
    vulns: Dict[str, List[str]] = {}
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    for res in data.get("results", []):
        for pkg_entry in res.get("packages", []):
            pinfo = pkg_entry.get("package") or {}
            key = f"{pinfo.get('name')}@{pinfo.get('version')}"
            ids = [v.get("id") for v in pkg_entry.get("vulnerabilities", []) if v.get("id")]
            if ids:
                vulns.setdefault(key, []).extend(ids)
    return vulns


def _norm_osv_version(raw_ver: str) -> str:
    return re.sub(r"^[^0-9]*", "", raw_ver or "").split("+", 1)[0].strip()


def query_osv_batch_public(items: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Opt-in public OSV.dev batch CVE query for verified open-source packages only."""
    queries, idx_map = [], []
    for i, it in enumerate(items):
        eco, name = it.get("ecosystem"), it.get("component")
        ver = _norm_osv_version(it.get("detected_version", ""))
        if not eco or not name or not ver or not re.match(r"^\d+\.\d+", ver):
            continue
        if not is_public_package_name(name, eco):
            continue
        queries.append({"package": {"ecosystem": eco, "name": name}, "version": ver})
        idx_map.append(i)
    if not queries:
        return {}

    results: Dict[str, List[str]] = {}
    for start in range(0, len(queries), OSV_BATCH_SIZE):
        chunk = queries[start : start + OSV_BATCH_SIZE]
        chunk_idx = idx_map[start : start + OSV_BATCH_SIZE]
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps({"queries": chunk}).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "Security-Audit-Skill-All/3.0.3"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8"))
            for pos, res in enumerate(payload.get("results", [])):
                vulns = [v.get("id") for v in res.get("vulns", []) if v.get("id")]
                if vulns and pos < len(chunk_idx):
                    item = items[chunk_idx[pos]]
                    key = f"{item['component']}@{item['detected_version']}"
                    results[key] = vulns
    return results


def query_latest_public_version(ecosystem: str, name: str) -> Optional[str]:
    """Opt-in latest version lookup against public npm / PyPI / NuGet / crates.io metadata only."""
    if not is_public_package_name(name, ecosystem):
        return None
    urls = {
        "npm": f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='')}/latest",
        "PyPI": f"https://pypi.org/pypi/{urllib.parse.quote(name, safe='')}/json",
        "NuGet": f"https://api.nuget.org/v3-flatcontainer/{urllib.parse.quote(name.lower(), safe='')}/index.json",
        "crates.io": f"https://crates.io/api/v1/crates/{urllib.parse.quote(name, safe='')}",
    }
    url = urls.get(ecosystem)
    if not url:
        return None
    req = urllib.request.Request(url, headers={"User-Agent": "Security-Audit-Skill-All/3.0.3"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8"))
    if ecosystem == "npm":
        v = data.get("version")
        return str(v) if v else None
    if ecosystem == "PyPI":
        v = (data.get("info") or {}).get("version")
        return str(v) if v else None
    if ecosystem == "NuGet":
        vers = data.get("versions") or []
        return str(vers[-1]) if vers and vers[-1] else None
    if ecosystem == "crates.io":
        cr = data.get("crate") or {}
        v = cr.get("max_stable_version") or cr.get("newest_version")
        return str(v) if v else None
    return None


def analyze_inventory(
    items: List[Dict[str, Any]],
    baseline: Dict[str, Any],
    allow_online: bool = False,
    osv_map_override: Optional[Dict[str, List[str]]] = None,
    ref_date: Optional[date] = None,
) -> List[Dict[str, Any]]:
    """Enrich extracted inventory with local EOL assessment and optional public/offline OSV advisories."""
    osv_map: Dict[str, List[str]] = dict(osv_map_override or {})
    latest_cache: Dict[Tuple[str, str], Optional[str]] = {}
    osv_online_failed = False
    if allow_online:
        try:
            for k, v in query_osv_batch_public(items).items():
                osv_map.setdefault(k, []).extend(v)
        except Exception:
            osv_online_failed = True

    enriched: List[Dict[str, Any]] = []
    for it in items:
        row = dict(it)
        if it.get("eol_product"):
            ev = evaluate_eol(it["eol_product"], it["detected_version"], baseline, ref_date=ref_date)
        else:
            ev = {
                "latest_cycle": None,
                "eol_date": None,
                "eol_status": "NEEDS_VALIDATION",
                "verdict": "needs_validation",
                "severity": None,
            }
        if allow_online and it.get("ecosystem") and not ev.get("latest_cycle"):
            ckey = (it["ecosystem"], it["component"])
            if ckey not in latest_cache:
                try:
                    latest_cache[ckey] = query_latest_public_version(*ckey)
                except Exception:
                    latest_cache[ckey] = None
            if latest_cache[ckey]:
                ev["latest_cycle"] = latest_cache[ckey]
                cmp_res = _compare_versions(it["detected_version"], latest_cache[ckey])
                if cmp_res < 0:
                    ev["eol_status"] = "OUTDATED"
                    if ev["verdict"] == "needs_validation":
                        ev["verdict"] = "confirmed"
                        ev["severity"] = "low"
                else:
                    ev["eol_status"] = "UP_TO_DATE"
                    ev["verdict"] = "covered"
                    ev["severity"] = None

        raw_key = f"{it['component']}@{it['detected_version']}"
        norm_key = f"{it['component']}@{_norm_osv_version(it['detected_version'])}"
        cves = sorted(set(osv_map.get(raw_key, []) + osv_map.get(norm_key, [])))
        if cves:
            ev["verdict"] = "confirmed"
            ev["severity"] = "high"
        elif osv_online_failed and ev["verdict"] == "covered":
            ev["verdict"] = "needs_validation"
            ev["severity"] = None
            ev["eol_status"] = f"{ev['eol_status']} (OSV online lookup failed)"
        row.update(ev)
        row["known_cves"] = cves
        enriched.append(row)
    return enriched


def _md_cell(value: Any) -> str:
    return str(value or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")


def render_markdown_table(rows: List[Dict[str, Any]]) -> str:
    """Render standardized Section 3B Markdown inventory table."""
    lines = [
        "| Component | Ecosystem / Category | Detected Version | Latest / LTS | EOL Status (Date) | Known CVEs | Verdict | Severity | Source |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in rows:
        eco_cat = f"{_md_cell(r['ecosystem'])} ({_md_cell(r['category'])})" if r.get("ecosystem") else _md_cell(r["category"])
        latest = _md_cell(r.get("latest_cycle")) if r.get("latest_cycle") else "— *(unverified)*"
        eol_info = f"{_md_cell(r['eol_status'])} ({_md_cell(r['eol_date'])})" if r.get("eol_date") else _md_cell(r.get("eol_status", "NEEDS_VALIDATION"))
        cves = ", ".join(_md_cell(c) for c in (r.get("known_cves") or [])) or (
            "None in offline DB" if r["verdict"] != "needs_validation" else "Check skipped / incomplete"
        )
        sev = f"**`{r['severity'].upper()}`**" if r.get("severity") else "— *(No severity)*"
        lines.append(
            f"| `{_md_cell(r['component'])}` | {eco_cat} | `{_md_cell(r['detected_version'])}` | {latest} | {eol_info} | {cves} | `{_md_cell(r['verdict'])}` | {sev} | `{_md_cell(r['source_file'])}:{int(r['line'])}` |"
        )
    return "\n".join(lines) + "\n"


def refresh_eol_baseline(path: Path = DEFAULT_BASELINE_PATH) -> None:
    """Explicit maintainer action: update existing cycles from endoflife.date v1 public API."""
    baseline = load_baseline(path)
    for slug, info in baseline.get("products", {}).items():
        if slug == "dotnetfx" or not re.match(r"^[a-z0-9-]+$", slug):
            continue
        safe_slug = urllib.parse.quote(slug, safe="")
        req = urllib.request.Request(f"https://endoflife.date/api/{safe_slug}.json", headers={"User-Agent": "Security-Audit-Skill-All/3.0.3"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            cycles = json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8"))
        if isinstance(cycles, list) and cycles:
            info["latest_cycle"] = str(cycles[0].get("cycle", info.get("latest_cycle")))
            info["cycles"] = [
                {
                    "cycle": str(c.get("cycle")),
                    "eol": True if c.get("eol") is True else (c.get("eol") if isinstance(c.get("eol"), str) else None),
                    "lts": bool(c.get("lts", False)),
                }
                for c in cycles
                if isinstance(c, dict) and c.get("cycle") is not None
            ]
    baseline["generated_at"] = datetime.now(timezone.utc).date().isoformat()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract software/OS versions & check EOL/CVE status cleanly offline-first.")
    parser.add_argument("--target", type=Path, help="Target repository directory to inventory.")
    parser.add_argument("--host-os", action="store_true", help="Include read-only local host OS/desktop/server & runtime inventory.")
    parser.add_argument("--os-snapshot", type=Path, help="Optional pre-captured dpkg -l / rpm -qa / winget list snapshot file.")
    parser.add_argument("--osv-json", type=Path, help="Optional local offline `osv-scanner --format json` output.")
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE_PATH, help="Path to local EOL baseline JSON.")
    parser.add_argument("--allow-online", action="store_true", help="Opt-in public-metadata OSV & latest version query (excludes private packages).")
    parser.add_argument("--refresh-eol-db", action="store_true", help="Refresh local data/eol-baseline.json from endoflife.date and exit.")
    parser.add_argument("--out-json", type=Path, help="Optional JSON output path.")
    parser.add_argument("--out-md", type=Path, help="Optional Markdown table output path.")
    args = parser.parse_args()

    if args.refresh_eol_db:
        refresh_eol_baseline(args.baseline)
        print(f"Refreshed EOL baseline at {args.baseline}")
        return 0
    if not args.target and not args.host_os and not args.os_snapshot:
        parser.error("Provide --target <dir>, --host-os, and/or --os-snapshot <file>")

    items: List[Dict[str, Any]] = []
    excluded: List[Path] = []
    if args.target:
        resolved_target = args.target.resolve()
        excluded.append(resolved_target)
        items.extend(extract_repository_inventory(resolved_target))
    if args.host_os:
        items.extend(collect_host_os_inventory(excluded_dirs=excluded))
    if args.os_snapshot:
        items.extend(parse_os_snapshot(args.os_snapshot))

    osv_map = load_offline_osv_json(args.osv_json) if args.osv_json else None
    rows = analyze_inventory(items, load_baseline(args.baseline), allow_online=args.allow_online, osv_map_override=osv_map)
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    md_text = render_markdown_table(rows)
    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md_text, encoding="utf-8")
    else:
        print(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
