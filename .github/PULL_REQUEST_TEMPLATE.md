## Summary

Describe the changes introduced in this PR and why they are needed.

## Change Type

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] Security hardening (fix or defense-in-depth improvement)
- [ ] Audit domain / language rule update
- [ ] Documentation or maintainer tooling update

## Verification Checklist

- [ ] `node --test validators/*.test.cjs` passes cleanly
- [ ] `python -m unittest discover -s tests -v` passes cleanly
- [ ] `python -m py_compile scripts/check_versions_eol.py scripts/generate_pdf_report.py` succeeds
- [ ] On POSIX changes: `bash -n install.sh uninstall.sh` passes cleanly
- [ ] Version parity updated cleanly across all manifests (if releasing a new version)
- [ ] No generated audit reports (`*_Security_Audit_Report_*`), `__pycache__/`, or credentials are included
