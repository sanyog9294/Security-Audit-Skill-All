#!/usr/bin/env python3
"""
Security Audit PDF Report Generator
Part of the Universal 'security-audit-skill-all' plugin (/security-audit-skill-all).
Converts security audit markdown/findings into an executive-grade A4 PDF report:
<ProjectName>_Security_Audit_Report_YYYY-MM-DD_HH-mm-ss.pdf
"""

import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path


SAFE_LINK_PREFIXES = ("http://", "https://", "file:///", "#")
MAX_MARKDOWN_BYTES = 10 * 1024 * 1024


def find_browser_executable(excluded_dirs=None):
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c

    blocked = [Path.cwd().resolve()]
    for d in excluded_dirs or []:
        if d:
            try:
                blocked.append(Path(d).resolve())
            except OSError:
                pass
    clean_entries = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        cleaned = entry.strip()
        if not cleaned or cleaned in (".", ".."):
            continue
        try:
            resolved = Path(cleaned).resolve()
        except OSError:
            continue
        if any(resolved == b or resolved.is_relative_to(b) for b in blocked):
            continue
        clean_entries.append(cleaned)
    safe_path = os.pathsep.join(clean_entries)
    prev_flag = os.environ.get("NoDefaultCurrentDirectoryInExePath")
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    try:
        for name in ["msedge.exe", "msedge", "chrome.exe", "chrome", "google-chrome", "chromium"]:
            p = shutil.which(name, path=safe_path) if safe_path else None
            if p and os.path.isfile(p):
                resolved_p = Path(p).resolve()
                if not any(resolved_p == b or resolved_p.is_relative_to(b) for b in blocked):
                    return str(resolved_p)
    finally:
        if prev_flag is None:
            os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
        else:
            os.environ["NoDefaultCurrentDirectoryInExePath"] = prev_flag
    return None


def _safe_href(raw_url):
    trimmed = html.unescape(raw_url).strip()
    lowered = trimmed.lower()
    if lowered.startswith("file:///") and len(trimmed) > 8 and trimmed[8] in ("/", "\\"):
        return "#"
    is_single_slash_rel = trimmed.startswith("/") and not trimmed.startswith("//")
    if (
        any(lowered.startswith(p) for p in SAFE_LINK_PREFIXES)
        or is_single_slash_rel
        or re.match(r"^[A-Za-z0-9._-]+(?:/|#|$)", trimmed)
    ):
        return html.escape(trimmed, quote=True)
    return "#"


def format_inline(text):
    """Escape inline Markdown safely, protecting code spans and URLs before badge highlighting."""
    escaped = html.escape(text.replace("\x00", ""))
    tokens = []

    def stash(fragment):
        key = f"\x00TOK{len(tokens)}\x00"
        tokens.append(fragment)
        return key

    escaped = re.sub(r"`([^`]+)`", lambda m: stash(f"<code>{m.group(1)}</code>"), escaped)
    escaped = re.sub(
        r"\[([^\]]+)\]\(([^)]+)\)",
        lambda m: stash(f'<a href="{_safe_href(m.group(2))}">{m.group(1)}</a>'),
        escaped,
    )

    escaped = re.sub(r"\*\*\*(.*?)\*\*\*", r"<b><i>\1</i></b>", escaped)
    escaped = re.sub(r"\*\*(.*?)\*\*", r"<b>\1</b>", escaped)
    escaped = re.sub(r"\*(.*?)\*", r"<i>\1</i>", escaped)

    escaped = re.sub(r"\b(CRITICAL)\b", r'<span class="badge badge-critical">\1</span>', escaped)
    escaped = re.sub(r"\b(HIGH)\b", r'<span class="badge badge-high">\1</span>', escaped)
    escaped = re.sub(r"\b(MEDIUM)\b", r'<span class="badge badge-medium">\1</span>', escaped)
    escaped = re.sub(r"\b(LOW)\b", r'<span class="badge badge-low">\1</span>', escaped)
    escaped = re.sub(r"\b(PASSED|SECURE|RESOLVED)\b", r'<span class="badge badge-pass">\1</span>', escaped)

    for idx in range(len(tokens) - 1, -1, -1):
        escaped = escaped.replace(f"\x00TOK{idx}\x00", tokens[idx])
    return escaped


def markdown_to_html(md_text):
    """Lightweight Markdown-to-HTML converter supporting tables, nested/ordered lists, and Mermaid cards."""
    lines = md_text.splitlines()
    html_lines = []
    in_code_block = False
    code_lang = ""
    code_buf = []
    in_table = False
    table_header = True
    list_type = None  # "ul" or "ol"

    def close_list():
        nonlocal list_type
        if list_type:
            html_lines.append(f"</{list_type}>")
            list_type = None

    def close_table():
        nonlocal in_table, table_header
        if in_table:
            in_table = False
            table_header = True
            html_lines.append("</tbody></table></div>")

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if stripped.startswith("```"):
            close_list()
            close_table()
            if not in_code_block:
                in_code_block = True
                code_lang = stripped[3:].strip().lower()
                code_buf = []
            else:
                in_code_block = False
                escaped_code = html.escape("\n".join(code_buf))
                if code_lang == "mermaid":
                    html_lines.append(
                        f'<div class="diagram-card"><div class="diagram-title">Architecture / Remediation Flow</div><pre>{escaped_code}</pre></div>'
                    )
                else:
                    html_lines.append(f'<pre><code class="language-{html.escape(code_lang, quote=True)}">{escaped_code}</code></pre>')
            i += 1
            continue

        if in_code_block:
            code_buf.append(line)
            i += 1
            continue

        if "|" in line and stripped.startswith("|") and stripped.endswith("|"):
            close_list()
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if all(set(c).issubset({"-", ":", " "}) for c in cells):
                table_header = False
                i += 1
                continue
            if not in_table:
                in_table = True
                table_header = True
                html_lines.append('<div class="table-container"><table>')
            tag = "th" if table_header else "td"
            if table_header:
                html_lines.append("<thead><tr>" + "".join(f"<{tag}>{format_inline(c)}</{tag}>" for c in cells) + "</tr></thead><tbody>")
                table_header = False
            else:
                html_lines.append("<tr>" + "".join(f"<{tag}>{format_inline(c)}</{tag}>" for c in cells) + "</tr>")
            i += 1
            continue
        close_table()

        m_ol = re.match(r"^\s*\d+\.\s+(.*)$", line)
        if stripped.startswith("- ") or stripped.startswith("* "):
            if list_type != "ul":
                close_list()
                list_type = "ul"
                html_lines.append("<ul>")
            html_lines.append(f"<li>{format_inline(stripped[2:].strip())}</li>")
            i += 1
            continue
        if m_ol:
            if list_type != "ol":
                close_list()
                list_type = "ol"
                html_lines.append("<ol>")
            html_lines.append(f"<li>{format_inline(m_ol.group(1).strip())}</li>")
            i += 1
            continue
        close_list()

        if line.startswith("# "):
            html_lines.append(f"<h1>{format_inline(line[2:].strip())}</h1>")
        elif line.startswith("## "):
            html_lines.append(f"<h2>{format_inline(line[3:].strip())}</h2>")
        elif line.startswith("### "):
            html_lines.append(f"<h3>{format_inline(line[4:].strip())}</h3>")
        elif line.startswith("#### "):
            html_lines.append(f"<h4>{format_inline(line[5:].strip())}</h4>")
        elif stripped in ("---", "***"):
            html_lines.append("<hr/>")
        elif stripped.startswith(">"):
            blockquote_text = stripped.lstrip(">").strip()
            html_lines.append(f"<blockquote>{format_inline(blockquote_text)}</blockquote>")
        elif stripped:
            html_lines.append(f"<p>{format_inline(line)}</p>")
        else:
            html_lines.append("")

        i += 1

    if in_code_block:
        escaped_code = html.escape("\n".join(code_buf))
        if code_lang == "mermaid":
            html_lines.append(
                f'<div class="diagram-card"><div class="diagram-title">Architecture / Remediation Flow</div><pre>{escaped_code}</pre></div>'
            )
        else:
            html_lines.append(f'<pre><code class="language-{html.escape(code_lang, quote=True)}">{escaped_code}</code></pre>')
    close_list()
    close_table()
    return "\n".join(html_lines)


def build_styled_html(body_html, project_name, timestamp_str):
    safe_proj = html.escape(project_name)
    safe_ts = html.escape(timestamp_str)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>{safe_proj} - Security Audit Report</title>
<style>
    @page {{
        size: A4;
        margin: 18mm 16mm 18mm 16mm;
        @bottom-right {{
            content: "Page " counter(page);
            font-size: 8pt;
            color: #64748b;
        }}
    }}
    body {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
        color: #1e293b;
        background-color: #ffffff;
        line-height: 1.55;
        font-size: 10pt;
        margin: 0;
        padding: 0;
    }}
    .header-banner {{
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
        color: #ffffff;
        padding: 22px 26px;
        border-radius: 8px;
        margin-bottom: 24px;
    }}
    .header-banner h1 {{
        color: #f8fafc;
        margin: 0 0 6px 0;
        font-size: 19pt;
        font-weight: 800;
        letter-spacing: -0.5px;
    }}
    .header-meta {{
        display: flex;
        flex-wrap: wrap;
        gap: 16px;
        margin-top: 10px;
        font-size: 9pt;
        color: #cbd5e1;
    }}
    .header-meta span {{
        display: inline-block;
        background: rgba(255, 255, 255, 0.1);
        padding: 4px 10px;
        border-radius: 4px;
        border: 1px solid rgba(255, 255, 255, 0.15);
    }}
    h1 {{ font-size: 15pt; color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; margin-top: 24px; margin-bottom: 12px; page-break-after: avoid; }}
    h2 {{ font-size: 12.5pt; color: #1e293b; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin-top: 20px; margin-bottom: 10px; page-break-after: avoid; }}
    h3 {{ font-size: 11pt; color: #334155; margin-top: 14px; margin-bottom: 8px; page-break-after: avoid; }}
    p, li {{ color: #334155; font-size: 9.5pt; }}
    ul, ol {{ margin-top: 4px; margin-bottom: 12px; padding-left: 22px; }}
    li {{ margin-bottom: 4px; }}
    code {{ background-color: #f1f5f9; color: #0f172a; font-family: "Consolas", "Courier New", monospace; padding: 2px 5px; border-radius: 4px; font-size: 8.5pt; border: 1px solid #e2e8f0; }}
    pre {{ background-color: #0f172a; color: #f8fafc; padding: 12px 14px; border-radius: 6px; overflow-x: auto; font-size: 8.5pt; font-family: "Consolas", "Courier New", monospace; line-height: 1.45; margin: 12px 0; page-break-inside: avoid; }}
    pre code {{ background: transparent; color: inherit; padding: 0; border: none; }}
    .diagram-card {{ border: 1px solid #cbd5e1; border-radius: 6px; background: #f8fafc; padding: 10px 12px; margin: 12px 0; page-break-inside: avoid; }}
    .diagram-title {{ font-size: 8.5pt; font-weight: 700; color: #0f172a; margin-bottom: 6px; }}
    .table-container {{ width: 100%; margin: 14px 0; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 8.5pt; margin: 0; }}
    thead {{ display: table-header-group; }}
    tr {{ page-break-inside: avoid; }}
    th {{ background-color: #f1f5f9; color: #0f172a; font-weight: 700; text-align: left; padding: 8px 10px; border: 1px solid #cbd5e1; }}
    td {{ padding: 7px 10px; border: 1px solid #e2e8f0; color: #334155; vertical-align: top; word-break: break-word; }}
    tbody tr:nth-child(even) {{ background-color: #f8fafc; }}
    blockquote {{ border-left: 4px solid #3b82f6; background-color: #eff6ff; color: #1e40af; padding: 8px 14px; margin: 12px 0; border-radius: 0 4px 4px 0; font-size: 9pt; }}
    hr {{ border: none; border-top: 1px solid #e2e8f0; margin: 20px 0; }}
    .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 7.5pt; font-weight: 700; letter-spacing: 0.5px; text-transform: uppercase; }}
    .badge-critical {{ background-color: #fee2e2; color: #b91c1c; border: 1px solid #fca5a5; }}
    .badge-high {{ background-color: #ffedd5; color: #c2410c; border: 1px solid #fdba74; }}
    .badge-medium {{ background-color: #fef3c7; color: #b45309; border: 1px solid #fcd34d; }}
    .badge-low {{ background-color: #e0f2fe; color: #0369a1; border: 1px solid #7dd3fc; }}
    .badge-pass {{ background-color: #dcfce7; color: #15803d; border: 1px solid #86efac; }}
    .footer-note {{ margin-top: 35px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: 8pt; color: #94a3b8; text-align: center; page-break-inside: avoid; }}
</style>
</head>
<body>
<div class="header-banner">
    <h1>Security Vulnerability &amp; Audit Report</h1>
    <div style="font-size: 11pt; color: #94a3b8; font-weight: 500;">
        Deep-Inspection Security Assessment &amp; Remediation Plan
    </div>
    <div class="header-meta">
        <span><b>Target Project:</b> {safe_proj}</span>
        <span><b>Generated:</b> {safe_ts}</span>
        <span><b>Engine:</b> Security Audit Skill All (/security-audit-skill-all)</span>
        <span><b>Classification:</b> Confidential / Technical Report</span>
    </div>
</div>
{body_html}
<div class="footer-note">
    Generated automatically by Universal Security Audit Skill Suite (/security-audit-skill-all).<br/>
    This document contains defensive vulnerability findings, root cause proofs, and remediation recommendations.
</div>
</body>
</html>
"""


def generate_pdf(target_dir, md_content=None, input_file=None, output_pdf=None):
    target_dir = os.path.abspath(target_dir)
    project_name = os.path.basename(target_dir) or "Project"
    now = datetime.now()
    timestamp_file = now.strftime("%Y-%m-%d_%H-%M-%S")
    timestamp_display = now.strftime("%B %d, %Y at %I:%M:%S %p")

    if not output_pdf:
        output_pdf = os.path.join(target_dir, f"{project_name}_Security_Audit_Report_{timestamp_file}.pdf")
    else:
        output_pdf = os.path.abspath(output_pdf)
    os.makedirs(os.path.dirname(output_pdf), exist_ok=True)

    if input_file is not None:
        if not os.path.isfile(input_file):
            print(f"Error: Input Markdown file not found: {input_file}", file=sys.stderr)
            return False, None
        if os.path.getsize(input_file) > MAX_MARKDOWN_BYTES:
            print(f"Error: Input Markdown file exceeds {MAX_MARKDOWN_BYTES} bytes limit.", file=sys.stderr)
            return False, None
        with open(input_file, "r", encoding="utf-8", errors="replace") as f:
            md_content = f.read()
    elif not md_content:
        if not sys.stdin.isatty():
            md_content = sys.stdin.read(MAX_MARKDOWN_BYTES + 1)
            if len(md_content) > MAX_MARKDOWN_BYTES:
                print(f"Error: Stdin Markdown input exceeds {MAX_MARKDOWN_BYTES} bytes limit.", file=sys.stderr)
                return False, None
        else:
            md_content = f"# Security Audit Report for {project_name}\n\nNo report text provided."

    body_html = markdown_to_html(md_content)
    full_html = build_styled_html(body_html, project_name, timestamp_display)

    browser = find_browser_executable(excluded_dirs=[target_dir])
    if not browser:
        print("Error: Neither Microsoft Edge nor Google Chrome was found to print the PDF.", file=sys.stderr)
        return False, None

    try:
        with tempfile.TemporaryDirectory(prefix="rdp_pdf_") as tmp_dir:
            temp_html_path = os.path.join(tmp_dir, f"report_{timestamp_file}.html")
            with open(temp_html_path, "w", encoding="utf-8") as f:
                f.write(full_html)
            cmd = [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--run-all-compositor-stages-before-draw",
                "--no-pdf-header-footer",
                f"--print-to-pdf={output_pdf}",
                temp_html_path,
            ]
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
        if os.path.exists(output_pdf) and os.path.getsize(output_pdf) > 0:
            print(f"SUCCESS: Security Audit PDF Report created at:\n{output_pdf}")
            return True, output_pdf
        print(f"Error: PDF was not generated. Return code: {res.returncode}", file=sys.stderr)
        return False, None
    except Exception as e:
        print(f"Execution error while creating PDF: {e}", file=sys.stderr)
        return False, None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Convert Security Audit report to executive PDF.")
    parser.add_argument("--target-dir", default=os.getcwd(), help="Target project root directory")
    parser.add_argument("--input-file", default=None, help="Path to input markdown file")
    parser.add_argument("--output-pdf", default=None, help="Explicit output PDF file path")
    args = parser.parse_args()

    success, _ = generate_pdf(args.target_dir, input_file=args.input_file, output_pdf=args.output_pdf)
    sys.exit(0 if success else 1)
