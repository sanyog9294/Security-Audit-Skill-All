import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_versions_eol as cve_mod  # noqa: E402


class TestCheckVersionsEol(unittest.TestCase):
    def setUp(self):
        self.baseline = cve_mod.load_baseline()
        self.ref_today = date(2026, 11, 29)

    def test_private_package_filter_blocks_internal_names(self):
        self.assertFalse(cve_mod.is_public_package_name("@mycorp/auth-core", "npm"))
        self.assertFalse(cve_mod.is_public_package_name("corp.internal.sdk", "NuGet"))
        self.assertFalse(cve_mod.is_public_package_name("git+ssh://git.internal/repo", "npm"))
        self.assertFalse(cve_mod.is_public_package_name("gitlab.internal.corp/team/service", "Go"))
        self.assertFalse(cve_mod.is_public_package_name("com.internal.corp:auth-core", "Maven"))
        self.assertFalse(cve_mod.is_public_package_name("com.example:internal", "Maven"))
        self.assertFalse(cve_mod.is_public_package_name("company-internal-sdk", "npm"))
        self.assertEqual(cve_mod._norm_osv_version(">=1.2.3+internal.sha"), "1.2.3")
        self.assertTrue(cve_mod.is_public_package_name("Newtonsoft.Json", "NuGet"))
        self.assertTrue(cve_mod.is_public_package_name("express", "npm"))
        self.assertTrue(cve_mod.is_public_package_name("org.apache.logging.log4j:log4j-core", "Maven"))

    def test_eol_desktop_server_and_runtime_evaluation(self):
        self.assertEqual(cve_mod.evaluate_eol("python", "3.9.18", self.baseline, ref_date=self.ref_today)["eol_status"], "EOL")
        self.assertEqual(cve_mod.evaluate_eol("python", "3.15.0", self.baseline, ref_date=self.ref_today)["eol_status"], "SUPPORTED")
        self.assertEqual(cve_mod.evaluate_eol("dotnetfx", "v4.8", self.baseline, ref_date=self.ref_today)["eol_status"], "SUPPORTED_OS_BOUND")
        self.assertEqual(cve_mod.evaluate_eol("dotnet", "net8.0", self.baseline, ref_date=self.ref_today)["eol_status"], "EOL")
        self.assertEqual(cve_mod.evaluate_eol("dotnet", "net11.0", self.baseline, ref_date=self.ref_today)["eol_status"], "SUPPORTED")
        self.assertEqual(cve_mod.evaluate_eol("postgresql", "13.14", self.baseline, ref_date=self.ref_today)["eol_status"], "EOL")
        self.assertEqual(cve_mod.evaluate_eol("windows-server", "Windows Server 2012 R2 Standard", self.baseline, ref_date=self.ref_today)["eol_status"], "EOL")
        self.assertEqual(cve_mod.evaluate_eol("windows-10", "22h2", self.baseline, ref_date=self.ref_today)["eol_status"], "EOL")
        self.assertEqual(cve_mod.evaluate_eol("windows-11", "25h2 (Build 26200)", self.baseline, ref_date=self.ref_today)["eol_status"], "SUPPORTED")
        self.assertEqual(cve_mod.evaluate_eol("ruby", "3.2.5", self.baseline, ref_date=self.ref_today)["eol_status"], "EOL")
        self.assertEqual(cve_mod.evaluate_eol("fedora", "42", self.baseline, ref_date=self.ref_today)["eol_status"], "EOL")
        self.assertEqual(cve_mod.evaluate_eol("openjdk", "17", self.baseline, ref_date=self.ref_today)["eol_status"], "EOL")
        self.assertEqual(cve_mod._compare_versions("2.0", "2.0.0"), 0)
        bool_base = {"products": {"demo": {"latest_cycle": "2.0", "cycles": [{"cycle": "1.0", "eol": True, "lts": False}, {"cycle": "2.0", "eol": False, "lts": False}]}}}
        self.assertEqual(cve_mod.evaluate_eol("demo", "1.0", bool_base, ref_date=self.ref_today)["eol_status"], "EOL")
        self.assertEqual(cve_mod.evaluate_eol("demo", "2.0", bool_base, ref_date=self.ref_today)["eol_status"], "SUPPORTED_OS_BOUND")

    def test_snapshot_rpm_winget_and_priority_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snap = root / "pkgs.txt"
            snap.write_text(
                "openssl-1.1.1k-9.el8.x86_64\n"
                "Name         Id                 Version   Available\n"
                "----------------------------------------------------\n"
                "Git          Git.Git            2.47.1    2.48.0\n",
                encoding="utf-8",
            )
            parsed = {(r["ecosystem"], r["component"], r["detected_version"]) for r in cve_mod.parse_os_snapshot(snap)}
            self.assertIn(("RPM", "openssl", "1.1.1k-9.el8"), parsed)
            self.assertIn(("winget", "Git.Git", "2.47.1"), parsed)

            pkgs = {f"node_modules/pkg-{i}": {"version": "1.0.0"} for i in range(50)}
            (root / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": pkgs}), encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
            inv = cve_mod.extract_repository_inventory(root, max_libs=10)
            self.assertTrue(any(r["component"] == "python:3.12" for r in inv))
            self.assertTrue(any(r["component"] == "lockfile-inventory-truncated" for r in inv))

            (root / "requirements.txt").write_text("\n".join(f"pkg{i}==1.0.0" for i in range(15)), encoding="utf-8")
            inv_prio = cve_mod.extract_repository_inventory(root, max_libs=10)
            self.assertEqual(len(inv_prio), 10)
            self.assertTrue(any(r["component"] == "inventory-truncated" for r in inv_prio))

    def test_safe_which_blocks_cwd_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shim = root / "node.cmd"
            shim.write_text("@echo hacked\r\n", encoding="utf-8")
            prev_cwd = Path.cwd()
            import os
            os.chdir(root)
            try:
                resolved = cve_mod._safe_which("node", excluded_dirs=[root])
                if resolved:
                    self.assertFalse(Path(resolved).resolve().is_relative_to(root.resolve()))
            finally:
                os.chdir(prev_cwd)

    def test_extracts_polyglot_lockfiles_iac_containers_and_os_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(json.dumps({"engines": {"node": "18.20.0"}, "dependencies": {"next": "14.2.0"}}), encoding="utf-8")
            (root / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.20"}}}), encoding="utf-8")
            (root / "yarn.lock").write_text('"minimist@^1.2.5":\n  version "1.2.5"\n', encoding="utf-8")
            (root / "pnpm-lock.yaml").write_text("packages:\n  /axios@1.6.0:\n    resolution: {}\n", encoding="utf-8")
            (root / "App.csproj").write_text(
                '<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>'
                '<ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1" /></ItemGroup></Project>',
                encoding="utf-8",
            )
            (root / "packages.config").write_text('<packages><package id="System.Text.Json" version="6.0.0" /></packages>', encoding="utf-8")
            (root / "uv.lock").write_text('[[package]]\nname = "requests"\nversion = "2.31.0"\n', encoding="utf-8")
            (root / "Gemfile.lock").write_text("GEM\n  specs:\n    rails (7.0.8)\n", encoding="utf-8")
            (root / "docker-compose.yml").write_text("services:\n  db:\n    image: postgres:13\n", encoding="utf-8")
            (root / "main.tf").write_text('terraform {\n  required_version = ">= 1.5.0"\n}\n', encoding="utf-8")
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text("jobs:\n  test:\n    runs-on: ubuntu-20.04\n    steps:\n      - uses: actions/checkout@v4\n", encoding="utf-8")

            snap = root / "dpkg.txt"
            snap.write_text("ii  openssl  1.1.1f-1ubuntu2.22  amd64\n", encoding="utf-8")

            osv_file = root / "osv.json"
            osv_file.write_text(json.dumps({"results": [{"packages": [{"package": {"name": "lodash", "version": "4.17.20"}, "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm"}]}]}]}), encoding="utf-8")

            items = cve_mod.extract_repository_inventory(root) + cve_mod.parse_os_snapshot(snap)
            osv_map = cve_mod.load_offline_osv_json(osv_file)
            rows = cve_mod.analyze_inventory(items, self.baseline, allow_online=False, osv_map_override=osv_map, ref_date=self.ref_today)
            idx = {(r["component"], r["detected_version"]): r for r in rows}

            self.assertEqual(idx[("lodash", "4.17.20")]["known_cves"], ["GHSA-35jh-r3h4-6jhm"])
            self.assertEqual(idx[("lodash", "4.17.20")]["severity"], "high")
            self.assertIn(("minimist", "1.2.5"), idx)
            self.assertIn(("axios", "1.6.0"), idx)
            self.assertIn(("requests", "2.31.0"), idx)
            self.assertIn(("rails", "7.0.8"), idx)
            self.assertEqual(idx[("postgres:13", "13")]["eol_status"], "EOL")
            self.assertIn(("terraform", ">= 1.5.0"), idx)
            self.assertIn(("Action (actions/checkout)", "v4"), idx)
            self.assertIn(("openssl", "1.1.1f-1ubuntu2.22"), idx)

    def test_host_os_readonly_returns_valid_table(self):
        rows = cve_mod.analyze_inventory(cve_mod.collect_host_os_inventory(), self.baseline, allow_online=False, ref_date=self.ref_today)
        self.assertTrue(any(r["category"] == "host_runtime" for r in rows))
        self.assertTrue(any(r["category"] in ("host_os", "host_kernel") for r in rows))
        md = cve_mod.render_markdown_table(rows)
        self.assertIn("| Component | Ecosystem / Category |", md)


if __name__ == "__main__":
    unittest.main()
