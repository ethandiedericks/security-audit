# security-audit

`owasp-top10-2025-audit` is a publishable skill and scanner for auditing web application and API repositories against the OWASP Top 10:2025.

## Contents

- `skills/owasp-top10-2025-audit/`: skill definition, OWASP 2025 reference material, and deterministic scanner
- `tests/`: fixture repositories and smoke tests for the scanner

## Run The Scanner

```bash
python skills/owasp-top10-2025-audit/scripts/audit_owasp_2025.py <repo>
python skills/owasp-top10-2025-audit/scripts/audit_owasp_2025.py <parent-dir> --discover-repos
```

## Validate

```bash
python C:\Users\diede\.codex\skills\.system\skill-creator\scripts\quick_validate.py skills/owasp-top10-2025-audit
python tests/test_owasp_top10_2025_audit.py
npx skills add . --list
```
