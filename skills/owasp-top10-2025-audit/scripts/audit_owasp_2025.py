#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Iterable


CATEGORY_TITLES = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
CATEGORY_ORDER = tuple(CATEGORY_TITLES)
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".idea",
    ".vscode",
    "node_modules",
    "dist",
    "build",
    "coverage",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    "tmp",
    "temp",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".venv",
    "venv",
    "vendor",
    "target",
    "bin",
    "obj",
}
TEXT_SUFFIXES = {
    ".py",
    ".pyw",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".example",
    ".txt",
    ".sql",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".java",
    ".kt",
    ".kts",
    ".go",
    ".rb",
    ".php",
    ".cs",
    ".tf",
    ".tfvars",
    ".properties",
}
ALLOWED_FILENAMES = {
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "npm-shrinkwrap.json",
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "Pipfile",
    "Pipfile.lock",
    ".env",
    ".env.example",
    ".npmrc",
    "settings.py",
    "serverless.yml",
}
REPO_MARKERS = {
    ".git",
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "poetry.lock",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    ".github",
    "pom.xml",
    "go.mod",
}
AUTH_KEYWORDS = {
    "auth",
    "authorize",
    "authorization",
    "permission",
    "permissions",
    "rbac",
    "role",
    "roles",
    "scope",
    "scopes",
    "jwt_required",
    "login_required",
    "require_auth",
    "requireauth",
    "require_role",
    "current_user",
    "depends(auth",
    "middleware.auth",
}
RATE_LIMIT_KEYWORDS = {
    "ratelimit",
    "rate_limit",
    "rate limit",
    "throttle",
    "slowapi",
    "flask-limiter",
    "express-rate-limit",
    "limit_req",
    "bucket4j",
    "@throttle",
}
SIGNATURE_KEYWORDS = {
    "signature",
    "x-signature",
    "x-hub-signature",
    "hmac",
    "compare_digest",
    "timingsafeequal",
    "webhook_secret",
}
SECURITY_RANDOMNESS_KEYWORDS = {
    "token",
    "nonce",
    "reset",
    "otp",
    "secret",
    "session",
    "password",
    "invite",
    "verify",
}
MAX_FILE_BYTES = 1_000_000
HIGH_RISK_ROUTE_RE = re.compile(
    r"/(?:login|signin|logout|reset|forgot|password|mfa|verify|transfer|payment|checkout|upload|admin)\b",
    re.IGNORECASE,
)
SENSITIVE_ROUTE_RE = re.compile(
    r"/(?:admin|internal|manage|config|debug|users?/[:<][^/]+|accounts?/[:<][^/]+|tenants?/[:<][^/]+)",
    re.IGNORECASE,
)
ROUTE_PATTERNS = (
    re.compile(
        r"(?:app|router)\.(?:get|post|put|patch|delete)\(\s*['\"](?P<route>[^'\"]+)['\"](?P<rest>[^\n]*)",
        re.IGNORECASE,
    ),
    re.compile(
        r"@(?:app|router|bp|blueprint)\.(?:route|get|post|put|patch|delete)\(\s*['\"](?P<route>[^'\"]+)['\"](?P<rest>[^\n]*)",
        re.IGNORECASE,
    ),
)


@dataclass(frozen=True)
class RegexRule:
    id: str
    category: str
    title: str
    severity: str
    confidence: float
    why_it_matters: str
    remediation: str
    patterns: tuple[str, ...]
    path_keywords: tuple[str, ...] = ()
    flags: int = re.IGNORECASE | re.MULTILINE


@dataclass(frozen=True)
class Finding:
    id: str
    category: str
    title: str
    severity: str
    confidence: float
    paths: list[str]
    evidence: list[str]
    why_it_matters: str
    remediation: str
    manual_review_required: bool


TEXT_RULES = (
    RegexRule(
        id="A02-debug-enabled",
        category="A02",
        title="Debug mode or verbose exception handling enabled",
        severity="high",
        confidence=0.82,
        why_it_matters="Debug settings and verbose exception propagation commonly expose internal state, stack traces, and unsafe behavior in production paths.",
        remediation="Disable debug mode outside local development and route all unhandled exceptions through a hardened production error handler.",
        patterns=(
            r"\bDEBUG\s*=\s*True\b",
            r"\bapp\.debug\s*=\s*True\b",
            r"\bFLASK_DEBUG\s*=\s*[\"']?1\b",
            r"\bDEBUG_PROPAGATE_EXCEPTIONS\s*=\s*True\b",
            r"\bNODE_ENV\s*[:=]\s*[\"']development[\"']",
        ),
    ),
    RegexRule(
        id="A02-permissive-cors",
        category="A02",
        title="Permissive CORS configuration",
        severity="high",
        confidence=0.86,
        why_it_matters="Wildcard or broadly trusted origins can expand who can drive authenticated browser requests into your application.",
        remediation="Restrict CORS to approved origins and methods, avoid wildcard origins for authenticated APIs, and keep origin allowlists environment-specific.",
        patterns=(
            r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*[\"']",
            r"\borigin\s*:\s*[\"']\*[\"']",
            r"\bCORS_ALLOW_ALL_ORIGINS\s*=\s*True\b",
            r"\ballow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]",
        ),
    ),
    RegexRule(
        id="A02-default-credentials",
        category="A02",
        title="Default credentials or weak default secrets in repo-visible configuration",
        severity="high",
        confidence=0.78,
        why_it_matters="Default credentials and weak defaults often survive into deployed environments and are heavily targeted during opportunistic attacks.",
        remediation="Remove default credentials from committed configuration, require environment-specific secrets, and fail startup when required secrets are absent.",
        patterns=(
            r"\b(admin|root|default)_(password|passwd|pwd)\s*[:=]\s*[\"']?(admin|password|changeme|123456)[\"']?",
            r"\b(password|passwd|pwd)\s*[:=]\s*[\"']?(admin|password|changeme|123456)[\"']?",
        ),
        path_keywords=(".env", "config", "settings", "values", "yaml", "yml", "toml"),
    ),
    RegexRule(
        id="A02-exposed-debug-endpoints",
        category="A02",
        title="Debug, admin, or internal tooling endpoint exposed in code",
        severity="medium",
        confidence=0.69,
        why_it_matters="Operational and debug endpoints often surface privileged functionality or sensitive telemetry that should not be internet-facing.",
        remediation="Remove unnecessary tooling endpoints from production builds or protect them with strong network and authentication controls.",
        patterns=(r"/(?:debug|internal|actuator|swagger|graphql-playground|test)\b",),
    ),
    RegexRule(
        id="A02-insecure-runtime-privileges",
        category="A02",
        title="Container or orchestration config runs with broad privileges",
        severity="high",
        confidence=0.8,
        why_it_matters="Over-privileged containers and workloads increase the blast radius of an application compromise.",
        remediation="Drop unnecessary privileges, avoid root execution, disable privilege escalation, and apply least-privilege runtime settings.",
        patterns=(
            r"\bprivileged\s*:\s*true\b",
            r"\ballowPrivilegeEscalation\s*:\s*true\b",
            r"\bhostNetwork\s*:\s*true\b",
            r"\brunAsUser\s*:\s*0\b",
            r"^\s*USER\s+root\b",
        ),
        path_keywords=("docker", "compose", "deployment", "values", "chart", "yaml", "yml"),
    ),
    RegexRule(
        id="A04-hardcoded-crypto-material",
        category="A04",
        title="Hardcoded cryptographic secret or private key material",
        severity="high",
        confidence=0.88,
        why_it_matters="Committed secrets collapse key separation and make rotation, revocation, and incident response materially harder.",
        remediation="Move secrets into a dedicated secret manager, rotate any exposed values, and fail builds when secret scanning catches repo-visible key material.",
        patterns=(
            r"\b(SECRET_KEY|JWT_SECRET|ENCRYPTION_KEY|PRIVATE_KEY|API_SECRET)\b\s*[:=]\s*[\"'][^\"'\n]{8,}[\"']",
            r"-----BEGIN (?:RSA|EC|OPENSSH|DSA )?PRIVATE KEY-----",
        ),
    ),
    RegexRule(
        id="A04-weak-hash",
        category="A04",
        title="Weak or obsolete hash primitive in security-sensitive code",
        severity="high",
        confidence=0.91,
        why_it_matters="MD5 and SHA1 are no longer appropriate for modern security-sensitive use cases such as password storage, signatures, or integrity enforcement.",
        remediation="Replace weak primitives with modern password hashing and integrity primitives from maintained libraries.",
        patterns=(
            r"\bmd5\s*\(",
            r"\bsha1\s*\(",
            r"\bhashlib\.md5\b",
            r"\bhashlib\.sha1\b",
            r"createHash\(\s*[\"'](?:md5|sha1)[\"']",
        ),
    ),
    RegexRule(
        id="A04-static-iv-or-nonce",
        category="A04",
        title="Static IV or nonce assignment",
        severity="medium",
        confidence=0.7,
        why_it_matters="Static IVs and nonces can break confidentiality or integrity guarantees even when a modern cipher is used.",
        remediation="Generate IVs and nonces uniquely per operation with a cryptographically secure RNG and store or transmit them alongside ciphertext as needed.",
        patterns=(r"\b(?:iv|nonce)\b\s*[:=]\s*(?:Buffer\.from\(|[rbf]?['\"])[^,\n]{4,}",),
    ),
    RegexRule(
        id="A04-insecure-cipher",
        category="A04",
        title="Insecure cipher or cipher mode referenced in code",
        severity="high",
        confidence=0.83,
        why_it_matters="Deprecated ciphers and ECB mode are not suitable for modern application security.",
        remediation="Remove insecure ciphers and modes and use maintained, authenticated encryption APIs from standard libraries.",
        patterns=(
            r"\bMODE_ECB\b",
            r"\bRC4\b",
            r"\bDES\b",
            r"createCipher\(",
            r"Cipher\.getInstance\(\s*[\"'][^\"']*ECB",
        ),
    ),
    RegexRule(
        id="A05-dynamic-evaluation",
        category="A05",
        title="Dynamic code evaluation sink present",
        severity="critical",
        confidence=0.9,
        why_it_matters="Dynamic code evaluation expands any input-handling mistake into code execution or arbitrary behavior inside the process.",
        remediation="Remove dynamic evaluation from request-driven paths and replace it with explicit parsing, allowlists, or dedicated interpreters.",
        patterns=(r"\beval\s*\(", r"\bnew Function\s*\(", r"\bexecScript\s*\("),
    ),
    RegexRule(
        id="A05-command-execution",
        category="A05",
        title="Shell or command execution sink present",
        severity="critical",
        confidence=0.93,
        why_it_matters="OS command execution becomes command injection when untrusted input can influence the command, arguments, or shell expansion context.",
        remediation="Avoid shell execution for request data, use structured APIs instead of shell commands, and pass arguments as explicit arrays without shell interpretation.",
        patterns=(
            r"child_process\.(?:exec|execSync)\s*\(",
            r"\bos\.system\s*\(",
            r"subprocess\.(?:run|Popen|call)\([^)\n]*shell\s*=\s*True",
        ),
    ),
    RegexRule(
        id="A05-unsafe-html-sink",
        category="A05",
        title="Unsafe HTML rendering sink",
        severity="high",
        confidence=0.74,
        why_it_matters="Unsafe HTML sinks can turn untrusted content into browser-side code execution or privilege misuse.",
        remediation="Render untrusted content through safe templating or sanitization primitives, and avoid direct HTML sinks for request-driven data.",
        patterns=(r"\bdangerouslySetInnerHTML\b", r"\binnerHTML\s*=", r"\bv-html\s*=", r"\brender_template_string\s*\("),
    ),
    RegexRule(
        id="A08-unsafe-deserialization",
        category="A08",
        title="Unsafe deserialization or unsafe loader in code path",
        severity="critical",
        confidence=0.9,
        why_it_matters="Unsafe deserialization can execute code, mutate trusted object state, or bypass expected validation boundaries.",
        remediation="Use safe loaders or safer wire formats, validate decoded structures strictly, and reject untrusted serialized objects by default.",
        patterns=(
            r"\bpickle\.loads\s*\(",
            r"\byaml\.load\s*\(",
            r"\bBinaryFormatter\b",
            r"\bObjectInputStream\b",
            r"\bunserialize\s*\(",
            r"\bjsonpickle\.decode\s*\(",
        ),
    ),
    RegexRule(
        id="A08-curl-pipe-shell",
        category="A08",
        title="Remote script download piped directly to a shell",
        severity="high",
        confidence=0.95,
        why_it_matters="Piping remote content directly into a shell trusts both transport and artifact integrity without an explicit verification boundary.",
        remediation="Download artifacts explicitly, verify checksums or signatures, and execute only after verification and review.",
        patterns=(r"\bcurl\b[^\n|]*\|\s*(?:bash|sh)\b", r"\bwget\b[^\n|]*\|\s*(?:bash|sh)\b"),
    ),
    RegexRule(
        id="A09-sensitive-logging",
        category="A09",
        title="Sensitive value logged directly",
        severity="high",
        confidence=0.84,
        why_it_matters="Logging credentials, tokens, and session material can turn observability systems into a secondary secret store.",
        remediation="Redact or hash sensitive values before logging and keep security events distinct from secret-bearing payloads.",
        patterns=(
            r"\bconsole\.(?:log|error|warn)\([^)\n]*(?:password|token|secret|authorization|cookie)",
            r"\blogger\.\w+\([^)\n]*(?:password|token|secret|authorization|cookie)",
            r"\bprint\([^)\n]*(?:password|token|secret|authorization|cookie)",
        ),
    ),
    RegexRule(
        id="A10-stack-trace-exposure",
        category="A10",
        title="Detailed exception data or stack traces exposed",
        severity="high",
        confidence=0.82,
        why_it_matters="Stack traces and raw exception data leak internal control flow, libraries, and sensitive state that help attackers refine follow-on attacks.",
        remediation="Return generic error responses to users, centralize structured error handling, and keep detailed traces in protected internal telemetry only.",
        patterns=(r"\berr\.stack\b", r"\btraceback\.print_exc\s*\(", r"\bdisplay_errors\s*=\s*On\b"),
    ),
    RegexRule(
        id="A07-insecure-cookie-settings",
        category="A07",
        title="Session cookie protections disabled in configuration",
        severity="high",
        confidence=0.88,
        why_it_matters="Weak cookie settings can expose session material to client-side script access, mixed transport, or cross-site request abuse.",
        remediation="Require Secure, HttpOnly, and appropriately strict SameSite settings for session cookies, especially on authenticated routes.",
        patterns=(
            r"\bSESSION_COOKIE_SECURE\s*=\s*False\b",
            r"\bSESSION_COOKIE_HTTPONLY\s*=\s*False\b",
            r"\bCSRF_COOKIE_SECURE\s*=\s*False\b",
        ),
    ),
)

MANUAL_REVIEW_TEMPLATES = (
    (
        "A06",
        "A06-manual-review",
        "Manual review required: abuse cases and control design",
        "info",
        1.0,
        "Static analysis cannot prove whether high-risk workflows were threat-modeled or protected with the right business and abuse-case controls.",
        [
            "Review login, reset, transfer, checkout, upload, admin, and invite flows for abuse-case coverage.",
            "Verify which actions require throttling, replay protection, approval steps, or re-authentication.",
            "Confirm that trust boundaries do not rely on hidden fields, client state, or unsigned workflow data.",
        ],
    ),
    (
        "A09",
        "A09-manual-review",
        "Manual review required: event coverage, correlation, and alerting",
        "info",
        1.0,
        "The repository alone cannot prove that security-relevant events are logged, correlated, retained, and alerted on with operational ownership.",
        [
            "Confirm logging and alerting for auth failures, access denials, privilege changes, webhook failures, and admin actions.",
            "Verify request, user, session, and service correlation fields exist and are usable during incident response.",
            "Review redaction rules so tokens, cookies, passwords, and secrets never leave the process boundary in plaintext logs.",
        ],
    ),
    (
        "A10",
        "A10-manual-review",
        "Manual review required: failure modes, rollback, and fail-closed behavior",
        "info",
        1.0,
        "Static analysis cannot fully prove how the system behaves under malformed input, timeouts, resource exhaustion, partial failures, or downstream dependency faults.",
        [
            "Exercise timeout, retry, rollback, and cleanup behavior for critical workflows.",
            "Verify partial failures do not bypass authorization, accounting, or auditing guarantees.",
            "Review whether downstream faults fail closed instead of defaulting to permissive or inconsistent state.",
        ],
    ),
)


def is_text_file(path: Path) -> bool:
    if path.name in ALLOWED_FILENAMES:
        return True
    return path.suffix.lower() in TEXT_SUFFIXES


def qualifies_as_repo(path: Path) -> bool:
    if not path.is_dir():
        return False
    return any((path / marker).exists() for marker in REPO_MARKERS)


def discover_repositories(target: Path) -> list[Path]:
    if target.is_file():
        return [target.parent.resolve()]
    if qualifies_as_repo(target):
        return [target.resolve()]
    repositories: list[Path] = []
    for candidate in target.rglob("*"):
        if candidate.is_dir() and candidate.name not in EXCLUDED_DIRS and qualifies_as_repo(candidate):
            repositories.append(candidate.resolve())
    return sorted(set(repositories)) or [target.resolve()]


def relative_path(path: Path, root: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        try:
            return path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None
    except OSError:
        return None


def line_number(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def line_text(content: str, line_no: int) -> str:
    lines = content.splitlines()
    return lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else ""


class FindingCollector:
    def __init__(self) -> None:
        self._items: list[Finding] = []
        self._seen: set[tuple[str, tuple[str, ...], bool]] = set()

    def add(self, finding: Finding) -> None:
        key = (finding.id, tuple(finding.paths), finding.manual_review_required)
        if key in self._seen:
            return
        self._seen.add(key)
        self._items.append(finding)

    @property
    def items(self) -> list[Finding]:
        return sorted(
            self._items,
            key=lambda finding: (
                SEVERITY_ORDER[finding.severity],
                CATEGORY_ORDER.index(finding.category),
                finding.id,
                finding.paths,
            ),
        )


def add_finding(
    collector: FindingCollector,
    *,
    finding_id: str,
    category: str,
    title: str,
    severity: str,
    confidence: float,
    paths: Iterable[str],
    evidence: Iterable[str],
    why_it_matters: str,
    remediation: str,
    manual_review_required: bool = False,
) -> None:
    clean_paths = [path for path in dict.fromkeys(paths) if path]
    clean_evidence = [entry.strip() for entry in dict.fromkeys(evidence) if entry.strip()]
    collector.add(
        Finding(
            id=finding_id,
            category=category,
            title=title,
            severity=severity,
            confidence=round(confidence, 2),
            paths=clean_paths,
            evidence=clean_evidence[:5],
            why_it_matters=why_it_matters,
            remediation=remediation,
            manual_review_required=manual_review_required,
        )
    )


def collect_file_cache(root: Path) -> dict[Path, str]:
    file_cache: dict[Path, str] = {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        if not is_text_file(path):
            continue
        content = read_text(path)
        if content is not None:
            file_cache[path] = content
    return file_cache


def scan_regex_rules(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    for rule in TEXT_RULES:
        for path, content in file_cache.items():
            rel_path = relative_path(path, root)
            rel_lower = rel_path.lower()
            if rule.path_keywords and not any(keyword in rel_lower for keyword in rule.path_keywords):
                continue
            hits: list[tuple[int, str]] = []
            for pattern in rule.patterns:
                for match in re.finditer(pattern, content, rule.flags):
                    hit_line = line_number(content, match.start())
                    snippet = line_text(content, hit_line)
                    if rule.id == "A08-unsafe-deserialization" and "SafeLoader" in snippet:
                        continue
                    hits.append((hit_line, snippet))
            if not hits:
                continue
            unique_hits: list[tuple[int, str]] = []
            seen = set()
            for hit_line, snippet in hits:
                key = (hit_line, snippet)
                if key in seen:
                    continue
                seen.add(key)
                unique_hits.append((hit_line, snippet))
            add_finding(
                collector,
                finding_id=rule.id,
                category=rule.category,
                title=rule.title,
                severity=rule.severity,
                confidence=rule.confidence,
                paths=[f"{rel_path}:{hit_line}" for hit_line, _ in unique_hits[:3]],
                evidence=[snippet for _, snippet in unique_hits[:3]],
                why_it_matters=rule.why_it_matters,
                remediation=rule.remediation,
            )


def scan_package_json(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    package_path = root / "package.json"
    if package_path not in file_cache:
        return
    try:
        package_data = json.loads(file_cache[package_path])
    except json.JSONDecodeError:
        return

    floating_dependencies: list[str] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        entries = package_data.get(section, {})
        if not isinstance(entries, dict):
            continue
        for name, version in entries.items():
            if not isinstance(version, str):
                continue
            stripped = version.strip()
            if stripped.startswith(("workspace:", "file:", "link:")):
                continue
            if (
                stripped.startswith(("^", "~", ">", "<", "*"))
                or stripped in {"latest", "next", "canary"}
                or " - " in stripped
                or "||" in stripped
            ):
                floating_dependencies.append(f"{name}: {version}")
    if floating_dependencies:
        add_finding(
            collector,
            finding_id="A03-floating-npm-dependencies",
            category="A03",
            title="Floating npm dependency versions",
            severity="medium",
            confidence=0.88,
            paths=["package.json"],
            evidence=floating_dependencies[:5],
            why_it_matters="Loose dependency ranges make builds less reproducible and increase the chance of silently consuming unreviewed upstream changes.",
            remediation="Pin production dependencies to reviewed versions and let lockfiles control exact resolution changes.",
        )

    lifecycle_scripts: list[str] = []
    scripts = package_data.get("scripts", {})
    if isinstance(scripts, dict):
        for name, command in scripts.items():
            if name in {"preinstall", "postinstall", "prepare"}:
                lifecycle_scripts.append(f"{name}: {command}")
    if lifecycle_scripts:
        add_finding(
            collector,
            finding_id="A03-install-hooks",
            category="A03",
            title="Dependency lifecycle hooks execute code during install",
            severity="medium",
            confidence=0.84,
            paths=["package.json"],
            evidence=lifecycle_scripts,
            why_it_matters="Install-time hooks execute automatically during dependency resolution and widen the trust boundary of the build pipeline.",
            remediation="Remove unnecessary lifecycle hooks, review any remaining hooks as privileged pipeline code, and prefer explicit build steps.",
        )

    lockfiles = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "npm-shrinkwrap.json", "bun.lockb"}
    if not any((root / lockfile).exists() for lockfile in lockfiles):
        add_finding(
            collector,
            finding_id="A03-missing-node-lockfile",
            category="A03",
            title="Node manifest present without a lockfile",
            severity="medium",
            confidence=0.9,
            paths=["package.json"],
            evidence=["No package lockfile was found next to package.json."],
            why_it_matters="Without a lockfile, dependency resolution can drift between builds and consume different transitive packages without a code change.",
            remediation="Commit a lockfile for the chosen package manager and treat dependency resolution changes as reviewed source changes.",
        )


def scan_python_dependencies(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    requirements = root / "requirements.txt"
    if requirements in file_cache:
        unpinned: list[str] = []
        for raw_line in file_cache[requirements].splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith(("-", "--")):
                continue
            if any(prefix in line for prefix in ("git+", "http://", "https://", "file:")):
                continue
            if "==" not in line:
                unpinned.append(line)
        if unpinned:
            add_finding(
                collector,
                finding_id="A03-unpinned-python-dependencies",
                category="A03",
                title="Python requirements contain unpinned dependencies",
                severity="medium",
                confidence=0.86,
                paths=["requirements.txt"],
                evidence=unpinned[:5],
                why_it_matters="Range-based or floating Python dependencies reduce build reproducibility and widen exposure to unreviewed upstream changes.",
                remediation="Pin reviewed versions in requirements files or rely on a lockfile-driven workflow for deployable environments.",
            )

    pyproject = root / "pyproject.toml"
    if pyproject in file_cache:
        unpinned_lines: list[str] = []
        for raw_line in file_cache[pyproject].splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if re.search(r"=\s*[\"'][^\"']*(\^|>=|<=|~=|>|<|\*)[^\"']*[\"']", line):
                unpinned_lines.append(line)
        if unpinned_lines:
            add_finding(
                collector,
                finding_id="A03-unpinned-pyproject-dependencies",
                category="A03",
                title="pyproject dependency ranges are not tightly pinned",
                severity="medium",
                confidence=0.72,
                paths=["pyproject.toml"],
                evidence=unpinned_lines[:5],
                why_it_matters="Broad version ranges reduce reproducibility and make supply-chain review harder.",
                remediation="Pin deployable dependencies or adopt a lockfile workflow that produces deterministic artifacts.",
            )


def scan_workflows(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        if not rel_path.startswith(".github/workflows/"):
            continue

        if "pull_request_target" in content:
            add_finding(
                collector,
                finding_id="A08-pull-request-target",
                category="A08",
                title="Workflow uses pull_request_target",
                severity="high",
                confidence=0.8,
                paths=[rel_path],
                evidence=["pull_request_target"],
                why_it_matters="pull_request_target can expose privileged workflow context to untrusted pull request content when paired with unsafe checkout or execution logic.",
                remediation="Use safer event types where possible, review privileged token exposure carefully, and isolate any untrusted checkout or script execution.",
            )

        mutable_refs: list[str] = []
        weak_refs: list[str] = []
        for raw_line in content.splitlines():
            line = raw_line.strip()
            match = re.search(r"uses:\s*([^\s@]+)@([^\s]+)", line)
            if not match:
                continue
            ref = match.group(2)
            if re.fullmatch(r"[0-9a-fA-F]{40}", ref):
                continue
            if ref.lower() in {"main", "master", "head"}:
                mutable_refs.append(line)
            else:
                weak_refs.append(line)
        if mutable_refs:
            add_finding(
                collector,
                finding_id="A03-mutable-github-actions",
                category="A03",
                title="GitHub Actions workflow references mutable branches",
                severity="high",
                confidence=0.9,
                paths=[rel_path],
                evidence=mutable_refs[:5],
                why_it_matters="Mutable workflow references can change behavior without a repository code change and undermine build provenance.",
                remediation="Pin GitHub Actions to reviewed commit SHAs and update them through explicit dependency review.",
            )
        if weak_refs:
            add_finding(
                collector,
                finding_id="A03-unpinned-github-actions",
                category="A03",
                title="GitHub Actions workflow is not pinned to commit SHAs",
                severity="medium",
                confidence=0.79,
                paths=[rel_path],
                evidence=weak_refs[:5],
                why_it_matters="Version tags are safer than branches but are still mutable compared with immutable commit SHAs.",
                remediation="Pin workflow actions to commit SHAs and document update cadence for those pinned references.",
            )


def scan_sql_injection(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    js_template = re.compile(r"(?i)(SELECT|UPDATE|DELETE|INSERT)[^\n`]*\$\{[^}]+\}")
    js_concat = re.compile(r"(?i)(SELECT|UPDATE|DELETE|INSERT)[^\n]*(\+\s*(?:req|request)\.)")
    py_fstring = re.compile(r"(?i)f[\"'][^\"']*(SELECT|UPDATE|DELETE|INSERT)[^\"']*\{[^}]+\}")
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        hits: list[tuple[int, str]] = []
        for pattern in (js_template, js_concat, py_fstring):
            for match in pattern.finditer(content):
                hit_line = line_number(content, match.start())
                hits.append((hit_line, line_text(content, hit_line)))
        if hits:
            add_finding(
                collector,
                finding_id="A05-sql-string-construction",
                category="A05",
                title="SQL query built with string interpolation or concatenation",
                severity="critical",
                confidence=0.88,
                paths=[f"{rel_path}:{entry[0]}" for entry in hits[:3]],
                evidence=[entry[1] for entry in hits[:3]],
                why_it_matters="Building SQL with request-driven string construction is a classic path to injection and data exfiltration.",
                remediation="Use parameterized queries or ORM parameter binding for all untrusted values, including identifiers selected from allowlists.",
            )


def scan_idor_patterns(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    patterns = (
        re.compile(
            r"(?:findById|findOne|findUnique|findFirst|updateOne|deleteOne)\([^\n]*(?:req|request)\.(?:params|query|body)\.(?:id|userId|accountId|tenantId)",
            re.IGNORECASE,
        ),
        re.compile(
            r"(?:get|filter|filter_by)\([^\n]*(?:id|user_id|account_id|tenant_id)\s*=\s*request\.(?:args|form|json)",
            re.IGNORECASE,
        ),
    )
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        hits: list[tuple[int, str]] = []
        for pattern in patterns:
            for match in pattern.finditer(content):
                hit_line = line_number(content, match.start())
                hits.append((hit_line, line_text(content, hit_line)))
        if hits:
            add_finding(
                collector,
                finding_id="A01-request-scoped-object-lookup",
                category="A01",
                title="Request-controlled identifier used in direct object lookup",
                severity="high",
                confidence=0.75,
                paths=[f"{rel_path}:{entry[0]}" for entry in hits[:3]],
                evidence=[entry[1] for entry in hits[:3]],
                why_it_matters="Directly resolving objects from caller-controlled identifiers is a common precursor to object-level authorization failures.",
                remediation="Bind object access to actor ownership or tenant scope and centralize authorization around record fetch and mutation paths.",
            )


def scan_unprotected_routes(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        lines = content.splitlines()
        findings: list[tuple[int, str]] = []
        for route_pattern in ROUTE_PATTERNS:
            for match in route_pattern.finditer(content):
                route = match.group("route")
                rest = match.group("rest") or ""
                if not SENSITIVE_ROUTE_RE.search(route):
                    continue
                hit_line = line_number(content, match.start())
                window_start = max(0, hit_line - 3)
                window_end = min(len(lines), hit_line + 2)
                context = "\n".join(lines[window_start:window_end]).lower()
                if any(keyword in rest.lower() or keyword in context for keyword in AUTH_KEYWORDS):
                    continue
                findings.append((hit_line, line_text(content, hit_line)))
        if findings:
            add_finding(
                collector,
                finding_id="A01-privileged-route-without-authz-signal",
                category="A01",
                title="Sensitive route lacks an obvious server-side authorization guard",
                severity="high",
                confidence=0.61,
                paths=[f"{rel_path}:{entry[0]}" for entry in findings[:3]],
                evidence=[entry[1] for entry in findings[:3]],
                why_it_matters="Privileged or tenant-scoped routes require explicit server-side authorization, even when the client hides those actions.",
                remediation="Attach reusable authorization middleware or dependency checks to sensitive routes and keep authorization decisions server-side.",
            )


def scan_insecure_randomness(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    patterns = (
        re.compile(r"\bMath\.random\s*\(", re.IGNORECASE),
        re.compile(r"\brandom\.(?:random|randint)\s*\(", re.IGNORECASE),
    )
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        lines = content.splitlines()
        hits: list[tuple[int, str]] = []
        for index, raw_line in enumerate(lines, start=1):
            lower_line = raw_line.lower()
            if not any(pattern.search(raw_line) for pattern in patterns):
                continue
            context = lower_line
            if index > 1:
                context = f"{lines[index - 2].lower()} {context}"
            if any(keyword in context for keyword in SECURITY_RANDOMNESS_KEYWORDS):
                hits.append((index, raw_line.strip()))
        if hits:
            add_finding(
                collector,
                finding_id="A04-insecure-randomness",
                category="A04",
                title="Predictable randomness used for security-sensitive value generation",
                severity="high",
                confidence=0.83,
                paths=[f"{rel_path}:{entry[0]}" for entry in hits[:3]],
                evidence=[entry[1] for entry in hits[:3]],
                why_it_matters="Predictable randomness weakens tokens, reset links, nonces, and other security material that must resist guessing.",
                remediation="Use a cryptographically secure RNG for tokens, reset material, nonces, and any value that gates authorization or identity.",
            )


def scan_long_lived_tokens(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    patterns = (
        re.compile(r"expiresIn\s*:\s*[\"']?(?:30d|60d|90d|180d|365d|1y|31536000)", re.IGNORECASE),
        re.compile(r"timedelta\(\s*days\s*=\s*(?:30|60|90|180|365)\s*\)", re.IGNORECASE),
        re.compile(r"maxAge\s*:\s*(?:2592000000|7776000000|31536000000)", re.IGNORECASE),
    )
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        hits: list[tuple[int, str]] = []
        for pattern in patterns:
            for match in pattern.finditer(content):
                hit_line = line_number(content, match.start())
                hits.append((hit_line, line_text(content, hit_line)))
        if hits:
            add_finding(
                collector,
                finding_id="A07-long-lived-tokens",
                category="A07",
                title="Long-lived authentication token or session configuration",
                severity="high",
                confidence=0.8,
                paths=[f"{rel_path}:{entry[0]}" for entry in hits[:3]],
                evidence=[entry[1] for entry in hits[:3]],
                why_it_matters="Long-lived sessions and tokens widen the replay window after theft and reduce the effectiveness of logout and revocation.",
                remediation="Shorten token lifetimes, rotate sessions on login, and use refresh or re-authentication flows for long-lived user presence instead of persistent bearer tokens.",
            )


def scan_cookie_usage(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    pattern = re.compile(r"res\.cookie\((?P<body>.{0,220})\)", re.IGNORECASE | re.DOTALL)
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        findings: list[tuple[int, str]] = []
        for match in pattern.finditer(content):
            body = match.group("body")
            lower_body = body.lower()
            if "httponly" in lower_body and "secure" in lower_body and "samesite" in lower_body:
                continue
            hit_line = line_number(content, match.start())
            findings.append((hit_line, line_text(content, hit_line)))
        if findings:
            add_finding(
                collector,
                finding_id="A07-cookie-flags-missing",
                category="A07",
                title="Session cookie set without all common hardening flags",
                severity="medium",
                confidence=0.66,
                paths=[f"{rel_path}:{entry[0]}" for entry in findings[:3]],
                evidence=[entry[1] for entry in findings[:3]],
                why_it_matters="Session cookies usually require Secure, HttpOnly, and appropriate SameSite settings to reduce theft and cross-site abuse risk.",
                remediation="Set Secure, HttpOnly, and context-appropriate SameSite flags on authenticated cookies and verify the framework does not silently weaken them.",
            )


def scan_high_risk_flows(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    repository_text = "\n".join(content.lower() for content in file_cache.values())
    has_throttling_signal = any(keyword in repository_text for keyword in RATE_LIMIT_KEYWORDS)
    high_risk_auth_paths: list[str] = []
    high_risk_workflow_paths: list[str] = []
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        for route_pattern in ROUTE_PATTERNS:
            for match in route_pattern.finditer(content):
                route = match.group("route")
                if not HIGH_RISK_ROUTE_RE.search(route):
                    continue
                marker = f"{rel_path}:{line_number(content, match.start())}"
                if re.search(r"/(?:login|signin|reset|forgot|password|mfa|verify)\b", route, re.IGNORECASE):
                    high_risk_auth_paths.append(marker)
                else:
                    high_risk_workflow_paths.append(marker)
    if high_risk_auth_paths and not has_throttling_signal:
        add_finding(
            collector,
            finding_id="A07-auth-flows-without-throttling-signal",
            category="A07",
            title="Authentication or recovery flows lack obvious throttling signals",
            severity="medium",
            confidence=0.53,
            paths=high_risk_auth_paths[:5],
            evidence=["Login, reset, or MFA routes were found, but no obvious rate-limiting library or throttle signal was detected in the repo."],
            why_it_matters="Authentication flows are common targets for brute force, enumeration, and recovery abuse, and static code often only partially reveals those controls.",
            remediation="Add explicit throttling or lockout controls for login and recovery flows and keep those controls visible in code or configuration review artifacts.",
        )
    if high_risk_workflow_paths and not has_throttling_signal:
        add_finding(
            collector,
            finding_id="A06-high-risk-workflows-without-abuse-controls",
            category="A06",
            title="High-risk workflow lacks obvious abuse-control signals",
            severity="medium",
            confidence=0.47,
            paths=high_risk_workflow_paths[:5],
            evidence=["A high-risk route was found, but the repo did not expose obvious throttling or abuse-control signals nearby."],
            why_it_matters="Design-heavy controls such as throttling, replay protection, approvals, and idempotency are critical for risky workflows but are easy to omit.",
            remediation="Review the affected workflow for abuse cases and add explicit rate limits, replay defenses, approval steps, or reconciliation controls where needed.",
        )


def scan_webhook_integrity(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        lower_content = content.lower()
        if "/webhook" not in lower_content and "webhook" not in lower_content and "callback" not in lower_content:
            continue
        if any(keyword in lower_content for keyword in SIGNATURE_KEYWORDS):
            continue
        add_finding(
            collector,
            finding_id="A08-webhook-without-signature-signal",
            category="A08",
            title="Webhook or callback handler lacks an obvious integrity verification signal",
            severity="medium",
            confidence=0.45,
            paths=[rel_path],
            evidence=["Webhook or callback handling code was found, but no signature or HMAC verification signal was detected in the same file."],
            why_it_matters="Webhook handlers often trust data from outside the application trust boundary and should verify authenticity before acting on it.",
            remediation="Verify webhook and callback authenticity with a signed secret or equivalent integrity control before processing payload contents.",
        )


def scan_exception_handling(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    empty_catch = re.compile(r"catch\s*\([^)]*\)\s*\{\s*\}", re.IGNORECASE | re.DOTALL)
    fail_open_catch = re.compile(r"catch\s*\([^)]*\)\s*\{\s*return\s+(?:true|next\(\)|None)", re.IGNORECASE | re.DOTALL)
    python_except = re.compile(r"except(?:\s+[^\n:]+)?:\s*\n\s*(pass|return\s+True|return\s+None)", re.IGNORECASE)
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        empty_hits: list[tuple[int, str]] = []
        fail_open_hits: list[tuple[int, str]] = []
        for pattern, bucket in ((empty_catch, empty_hits), (fail_open_catch, fail_open_hits), (python_except, fail_open_hits)):
            for match in pattern.finditer(content):
                hit_line = line_number(content, match.start())
                bucket.append((hit_line, line_text(content, hit_line)))
        if empty_hits:
            add_finding(
                collector,
                finding_id="A10-empty-exception-handler",
                category="A10",
                title="Empty exception handler swallows exceptional conditions",
                severity="high",
                confidence=0.86,
                paths=[f"{rel_path}:{entry[0]}" for entry in empty_hits[:3]],
                evidence=[entry[1] for entry in empty_hits[:3]],
                why_it_matters="Empty handlers conceal failure modes and can leave the system in unsafe, partially applied, or unobservable states.",
                remediation="Handle the failure explicitly, log enough context for investigation, and fail closed when the exception affects authorization, integrity, or state correctness.",
            )
        if fail_open_hits:
            add_finding(
                collector,
                finding_id="A10-fail-open-exception-path",
                category="A10",
                title="Exception path appears to fail open or return success",
                severity="high",
                confidence=0.81,
                paths=[f"{rel_path}:{entry[0]}" for entry in fail_open_hits[:3]],
                evidence=[entry[1] for entry in fail_open_hits[:3]],
                why_it_matters="Returning success or permissive state after an exception can bypass intended control flow and violate fail-closed assumptions.",
                remediation="Treat exceptions as failure conditions, preserve invariants, and return an explicit error unless the fallback path is intentionally and safely designed.",
            )


def scan_timeout_usage(root: Path, file_cache: dict[Path, str], collector: FindingCollector) -> None:
    patterns = (
        re.compile(r"\brequests\.(?:get|post|put|delete|patch)\((?P<body>[^\n]*)\)", re.IGNORECASE),
        re.compile(r"\bhttpx\.(?:get|post|put|delete|patch)\((?P<body>[^\n]*)\)", re.IGNORECASE),
        re.compile(r"\baxios\.(?:get|post|put|delete|patch)\((?P<body>[^\n]*)\)", re.IGNORECASE),
    )
    for path, content in file_cache.items():
        rel_path = relative_path(path, root)
        hits: list[tuple[int, str]] = []
        for pattern in patterns:
            for match in pattern.finditer(content):
                body = match.group("body")
                if "timeout" in body.lower():
                    continue
                hit_line = line_number(content, match.start())
                hits.append((hit_line, line_text(content, hit_line)))
        if hits:
            add_finding(
                collector,
                finding_id="A10-http-without-timeout",
                category="A10",
                title="Outbound HTTP call without an explicit timeout",
                severity="medium",
                confidence=0.77,
                paths=[f"{rel_path}:{entry[0]}" for entry in hits[:3]],
                evidence=[entry[1] for entry in hits[:3]],
                why_it_matters="Missing timeouts can turn dependency failures into thread or worker exhaustion and prolong partial-failure states.",
                remediation="Set explicit connect and read timeouts on outbound calls and pair them with retry or circuit-breaker behavior appropriate for the workflow.",
            )


def add_manual_review_findings(collector: FindingCollector) -> None:
    for category, finding_id, title, severity, confidence, why, prompts in MANUAL_REVIEW_TEMPLATES:
        add_finding(
            collector,
            finding_id=finding_id,
            category=category,
            title=title,
            severity=severity,
            confidence=confidence,
            paths=[],
            evidence=prompts,
            why_it_matters=why,
            remediation="Assign these prompts to an engineer or security reviewer and document the outcome alongside any deterministic findings.",
            manual_review_required=True,
        )


def summarize_findings(findings: list[Finding]) -> dict[str, dict[str, int]]:
    by_severity = Counter(finding.severity for finding in findings)
    by_category = Counter(finding.category for finding in findings)
    return {
        "by_severity": {key: by_severity.get(key, 0) for key in SEVERITY_ORDER},
        "by_category": {key: by_category.get(key, 0) for key in CATEGORY_ORDER},
    }


def build_markdown_report(report: dict) -> str:
    lines: list[str] = []
    lines.append("# OWASP Top 10:2025 Audit Report")
    lines.append("")
    lines.append(f"Generated: {report['generated_at']}")
    lines.append(f"Targets scanned: {len(report['targets'])}")
    lines.append("")

    overall_findings = [finding for target in report["targets"] for finding in target["findings"]]
    summary = summarize_findings([Finding(**finding) for finding in overall_findings])
    lines.append("## Executive Summary")
    lines.append("")
    lines.append("- Findings by severity: " + ", ".join(f"{severity}={count}" for severity, count in summary["by_severity"].items()))
    lines.append("- Categories touched: " + ", ".join(category for category, count in summary["by_category"].items() if count))
    lines.append("- Manual review categories always included: A06, A09, A10")
    lines.append("")

    prioritized = sorted(
        (Finding(**finding) for finding in overall_findings if finding["severity"] != "info"),
        key=lambda finding: (SEVERITY_ORDER[finding.severity], CATEGORY_ORDER.index(finding.category), finding.id),
    )
    lines.append("## Remediation Priorities")
    lines.append("")
    if prioritized:
        for finding in prioritized[:10]:
            path_display = finding.paths[0] if finding.paths else "manual review"
            lines.append(f"- [{finding.severity}] {finding.category} {finding.title} ({path_display})")
    else:
        lines.append("- No deterministic findings were produced.")
    lines.append("")

    for category in CATEGORY_ORDER:
        lines.append(f"## {category} {CATEGORY_TITLES[category]}")
        lines.append("")
        category_entries = []
        for target in report["targets"]:
            findings = [Finding(**finding) for finding in target["findings"] if finding["category"] == category]
            if findings:
                category_entries.append((target["repo_path"], findings))
        if not category_entries:
            lines.append("- No findings recorded.")
            lines.append("")
            continue
        for repo_path, findings in category_entries:
            lines.append(f"### {repo_path}")
            lines.append("")
            for finding in findings:
                lines.append(f"- [{finding.severity}] {finding.title} (confidence {finding.confidence:.2f})")
                if finding.paths:
                    lines.append(f"  Paths: {', '.join(finding.paths)}")
                if finding.evidence:
                    lines.append(f"  Evidence: {' | '.join(finding.evidence)}")
                lines.append(f"  Why: {finding.why_it_matters}")
                lines.append(f"  Remediation: {finding.remediation}")
                if finding.manual_review_required:
                    lines.append("  Manual review required: yes")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def scan_repository(root: Path) -> dict:
    file_cache = collect_file_cache(root)
    collector = FindingCollector()
    scan_regex_rules(root, file_cache, collector)
    scan_package_json(root, file_cache, collector)
    scan_python_dependencies(root, file_cache, collector)
    scan_workflows(root, file_cache, collector)
    scan_sql_injection(root, file_cache, collector)
    scan_idor_patterns(root, file_cache, collector)
    scan_unprotected_routes(root, file_cache, collector)
    scan_insecure_randomness(root, file_cache, collector)
    scan_long_lived_tokens(root, file_cache, collector)
    scan_cookie_usage(root, file_cache, collector)
    scan_high_risk_flows(root, file_cache, collector)
    scan_webhook_integrity(root, file_cache, collector)
    scan_exception_handling(root, file_cache, collector)
    scan_timeout_usage(root, file_cache, collector)
    add_manual_review_findings(collector)
    findings = [asdict(finding) for finding in collector.items]
    return {
        "repo_path": str(root.resolve()),
        "summary": summarize_findings([Finding(**finding) for finding in findings]),
        "findings": findings,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit repositories against OWASP Top 10:2025 heuristics.")
    parser.add_argument("target", help="Repository path or parent directory to scan.")
    parser.add_argument("--discover-repos", action="store_true", help="Recursively discover repository-like directories below the target and scan each one.")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format.")
    parser.add_argument("--output", help="Optional output file path. When omitted, the report is written to stdout.")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Target does not exist: {target}", file=sys.stderr)
        return 1
    repositories = discover_repositories(target) if args.discover_repos else [target if target.is_dir() else target.parent]
    report = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "target": str(target),
        "targets": [scan_repository(repo.resolve()) for repo in repositories],
    }
    rendered = json.dumps(report, indent=2) if args.format == "json" else build_markdown_report(report)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
        if not rendered.endswith("\n"):
            sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
