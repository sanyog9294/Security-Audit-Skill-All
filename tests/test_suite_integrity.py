import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import generate_pdf_report as pdf_mod  # noqa: E402


class TestSuiteIntegrityAndPdf(unittest.TestCase):
    def test_pdf_inline_protects_code_and_links_from_badges(self):
        out = pdf_mod.format_inline("`HIGH_RISK` and [HIGH link](https://example.com/HIGH) and [`HIGH`](https://example.com) and **HIGH**")
        self.assertIn("<code>HIGH_RISK</code>", out)
        self.assertIn('<a href="https://example.com/HIGH">HIGH link</a>', out)
        self.assertIn('<a href="https://example.com"><code>HIGH</code></a>', out)
        self.assertNotIn("TOK0", out)
        self.assertIn('<span class="badge badge-high">HIGH</span>', out)

    def test_pdf_blocks_unsafe_link_schemes_and_wraps_lists(self):
        self.assertIn('href="#"', pdf_mod.format_inline("[xss](javascript:alert(1))"))
        self.assertIn('href="#"', pdf_mod.format_inline("[proto](//evil.com/leak)"))
        self.assertIn('href="#"', pdf_mod.format_inline("[smb](file://server/share)"))
        self.assertIn('href="#"', pdf_mod.format_inline(r"[unc](file:///\\evil.com\share)"))
        self.assertIn('href="#"', pdf_mod.format_inline("[five](file://///evil.com/share)"))
        self.assertIn('href="file:///D:/repo/a.md"', pdf_mod.format_inline("[local](file:///D:/repo/a.md)"))
        html_out = pdf_mod.markdown_to_html("- alpha\n- beta\n\n1. first\n2. second\n\n```python\nunclosed\n")
        self.assertIn("<ul>\n<li>alpha</li>\n<li>beta</li>\n</ul>", html_out)
        self.assertIn("<ol>\n<li>first</li>\n<li>second</li>\n</ol>", html_out)
        self.assertIn("unclosed", html_out)
        ok, path = pdf_mod.generate_pdf(".", input_file="__nonexistent_audit_report__.md")
        self.assertFalse(ok)
        self.assertIsNone(path)

    def test_pdf_table_css_allows_multipage_pagination(self):
        styled = pdf_mod.build_styled_html("<p>ok</p>", "Proj", "2026")
        self.assertNotIn("table { width: 100%; border-collapse: collapse; font-size: 8.5pt; margin: 0; page-break-inside: avoid;", styled)
        self.assertIn("thead { display: table-header-group; }", styled)

    def test_encyclopedia_continuity_and_manifest_version_parity(self):
        enc = (ROOT / "skills" / "security-audit-skill-all" / "references" / "Universal_Cybersecurity_Attack_Encyclopedia.md").read_text(encoding="utf-8")
        nums = [int(m.group(1)) for m in re.finditer(r"(?m)^(\d+)\.\s+\*\*", enc)]
        missing = [i for i in range(1, 533) if i not in nums]
        self.assertEqual(missing, [])

        versions = {
            json.loads((ROOT / rel).read_text(encoding="utf-8"))["version"]
            for rel in ("package.json", "plugin.json", ".claude-plugin/plugin.json", ".codex-plugin/plugin.json")
        }
        for mrel in (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json"):
            versions.add(json.loads((ROOT / mrel).read_text(encoding="utf-8"))["plugins"][0]["version"])
        self.assertEqual(len(versions), 1)
        self.assertEqual(next(iter(versions)), "3.0.3")
        idx_ver = re.search(r'version:\s*"([^"]+)"', (ROOT / "index.js").read_text(encoding="utf-8")).group(1)
        self.assertEqual(idx_ver, "3.0.3")

        for rel in ("install.sh", "uninstall.sh"):
            sh_txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn('("${tail_parts[@]}")', sh_txt, msg=f"Unsafe unguarded empty array expansion in {rel}")
            self.assertNotIn('in "${tail_parts[@]}"', sh_txt, msg=f"Unsafe unguarded empty array loop in {rel}")
        self.assertIn('leaf_canon="$(canon_dir "${p}")"', (ROOT / "uninstall.sh").read_text(encoding="utf-8"))

        for rel in ("plugin.json", ".codex-plugin/plugin.json", "docs/INSTALL.md", ".opencode/INSTALL.md"):
            self.assertNotIn("your-org", (ROOT / rel).read_text(encoding="utf-8"), msg=f"Squattable your-org in {rel}")

    def test_no_stale_524_or_broken_root_links(self):
        for rel in (
            "skills/security-audit-skill-all/SKILL.md",
            "README.md",
            "skills/security-audit-skill-all/references/CROSS-REFERENCE-MATRIX.md",
            ".codex-plugin/plugin.json",
            ".gemini/commands/security-audit-skill-all.toml",
            ".opencode/commands/security-audit-skill-all.md",
            "commands/security-audit-skill-all.md",
        ):
            self.assertNotIn("524", (ROOT / rel).read_text(encoding="utf-8"), msg=f"Stale 524 in {rel}")

        broken = []
        md_files = list(ROOT.glob("*.md")) + list((ROOT / "docs").glob("*.md")) + list((ROOT / "skills" / "security-audit-skill-all").rglob("*.md"))
        for md in sorted(md_files):
            txt = md.read_text(encoding="utf-8")
            for m in re.finditer(r"\[[^\]]+\]\(([^)#:\s]+)\)", txt):
                tgt = m.group(1)
                if tgt.startswith(("http", "file:", "#")):
                    continue
                if not (md.parent / tgt).resolve().exists():
                    broken.append((md.relative_to(ROOT).as_posix(), tgt))
        self.assertEqual(broken, [])


if __name__ == "__main__":
    unittest.main()
