---
name: owasp-top10-2025-audit
description: Audit web application and API repositories against the OWASP Top 10:2025 using a hybrid workflow that combines deterministic repository scanning with manual review prompts for design, logging, alerting, authentication, configuration, and exceptional-condition risks. Use when Codex needs to review one repo or multiple repos before release, investigate auth/config/dependency issues, harden a service, compare findings to A01-A10, or produce an evidence-backed remediation report.
---

# OWASP Top 10 2025 Audit

Audit codebases against the exact OWASP Top 10:2025 categories. Use the bundled scanner for deterministic evidence, then use the reference checklist to cover design and operational gaps that static analysis cannot prove.

## Quick Start

Run the scanner against a single repository:

```bash
python skills/owasp-top10-2025-audit/scripts/audit_owasp_2025.py <target>
```

Run it against a parent directory that contains multiple repositories:

```bash
python skills/owasp-top10-2025-audit/scripts/audit_owasp_2025.py <target> --discover-repos
```

Write machine-readable output:

```bash
python skills/owasp-top10-2025-audit/scripts/audit_owasp_2025.py <target> --format json --output report.json
```

## Workflow

1. Scope the audit target. Use a repo root for one codebase, or a parent directory with `--discover-repos` for bulk review.
2. Run the deterministic scanner first. Treat every result as evidence-backed but heuristic unless the code path is unambiguous.
3. Read [references/owasp-top10-2025.md](references/owasp-top10-2025.md) when mapping findings to categories, writing narrative, or performing manual review.
4. Distinguish between:
   - deterministic findings: the scanner found concrete code or config evidence
   - manual review findings: the scanner cannot prove absence or presence, so human review is still required
5. Produce a prioritized report grouped by `A01` through `A10`.
6. If the user asks for fixes, remediate the highest-severity findings first, then re-run the scanner.

## Audit Standards

- Use the exact 2025 category names:
  - `A01 Broken Access Control`
  - `A02 Security Misconfiguration`
  - `A03 Software Supply Chain Failures`
  - `A04 Cryptographic Failures`
  - `A05 Injection`
  - `A06 Insecure Design`
  - `A07 Authentication Failures`
  - `A08 Software or Data Integrity Failures`
  - `A09 Security Logging and Alerting Failures`
  - `A10 Mishandling of Exceptional Conditions`
- Do not fall back to the 2021 names or ordering.
- Do not claim that a category is secure merely because the scanner did not match a pattern.
- Prefer path-level evidence, short code snippets, and remediation steps over generic checklist prose.
- Treat A06, A09, and A10 as hybrid categories by default: always include manual review guidance even when deterministic findings are sparse.

## What The Scanner Covers

The scanner is strongest at repo-visible signals such as:

- source code patterns for injection, unsafe deserialization, weak cryptography, insecure randomness, missing timeouts, and swallowed exceptions
- manifests and lockfile hygiene
- CI/CD workflow pinning and unsafe pipeline patterns
- Docker, Kubernetes, and environment configuration red flags
- route patterns that suggest missing authorization or missing throttling around sensitive flows
- secret leakage and sensitive logging patterns

The scanner is intentionally conservative about absence-based claims. For example, it can suggest that a login flow lacks obvious throttling controls, but it cannot prove the service has no compensating control elsewhere.

## How To Use The Results

For each finding, preserve:

- `category`
- `severity`
- `confidence`
- `paths`
- `evidence`
- `why_it_matters`
- `remediation`
- `manual_review_required`

When you summarize the audit, separate:

- confirmed code/config findings that should be fixed
- manual-review questions that need a human owner, design review, or runtime validation

## References

Read [references/owasp-top10-2025.md](references/owasp-top10-2025.md) when you need:

- category-specific audit intent
- signals to look for in code and configuration
- manual review prompts for design-heavy categories
- remediation direction aligned with OWASP Top 10:2025

## Example Triggers

- "Audit this repo against the OWASP Top 10 2025."
- "Review these services for auth, supply chain, and logging issues before release."
- "Find Broken Access Control and Injection risks in this API."
- "Run a security hardening pass on these repos and give me prioritized remediation steps."
