# OWASP Top 10:2025 Reference

This skill is aligned to the official OWASP Top 10:2025 list and uses the 2025 names and ordering. Use this file when you need category intent, audit cues, and manual review prompts while interpreting scanner output or writing a final audit report.

## A01 Broken Access Control

**What it means**
Access control fails when a user can act outside the permissions intended for them. In practice this includes missing authorization checks, tenant or ownership bypasses, direct object reference flaws, privileged routes without enforcement, and metadata tampering that changes effective privilege.

**Audit cues**

- Route handlers that expose `/admin`, `/internal`, `/manage`, `/users/:id`, `/accounts/:id`, or tenant-scoped resources without obvious server-side authz checks.
- ORM or query calls that fetch or mutate records directly from request-controlled identifiers without ownership or tenant filters.
- Client-only checks such as `isAdmin` or hidden buttons that are not backed by server enforcement.
- CORS or proxy behavior that expands access to trusted APIs from untrusted origins.

**Manual review prompts**

- Can a standard user access another user's record by changing identifiers in requests?
- Are object-level authorization rules enforced in one reusable place instead of reimplemented ad hoc?
- Do privileged workflows fail closed when authorization state is missing or stale?

**Remediation direction**
Enforce deny-by-default authorization in trusted server-side code, centralize policy enforcement, bind every record operation to actor ownership or role checks, keep privileged endpoints server-guarded, and log repeated authorization failures.

## A02 Security Misconfiguration

**What it means**
Security misconfiguration is insecure setup across the application stack, cloud controls, containers, frameworks, or error handling. The category is about unsafe defaults and drift, not only application code.

**Audit cues**

- Debug mode, verbose errors, sample apps, or exposed admin/test tooling.
- Permissive CORS, weak cookie defaults, disabled security headers, or insecure framework settings.
- Default credentials, static secrets in env templates, or overly broad cloud/container privileges.
- Runtime configs that differ between environments without a repeatable hardening baseline.

**Manual review prompts**

- Is there a repeatable secure baseline for dev, test, and production?
- Are cloud storage, service accounts, network boundaries, and container privileges reviewed as part of release?
- Are stack traces intercepted centrally before they reach end users?

**Remediation direction**
Standardize hardened defaults, remove unnecessary features and sample surfaces, lock down cloud and container settings, intercept verbose errors centrally, and verify secure headers and settings automatically across environments.

## A03 Software Supply Chain Failures

**What it means**
This category covers compromises or weak controls in the way software is built, fetched, updated, and distributed. It is broader than vulnerable dependencies alone.

**Audit cues**

- Floating or weakly pinned dependency versions in `package.json`, `requirements.txt`, `pyproject.toml`, or image tags.
- Missing lockfiles, unpinned GitHub Actions, mutable container tags, or untrusted registries.
- Install hooks that execute code during dependency resolution.
- CI/CD workflows that fetch or run artifacts without provenance, review, or signature checks.

**Manual review prompts**

- Are all production artifacts traceable back to reviewed source and a controlled build?
- Are internal and third-party package sources approved and monitored?
- Is there a process for dependency updates, advisory intake, and emergency rollback?

**Remediation direction**
Pin dependencies and build actions tightly, prefer immutable references, keep lockfiles under version control, review pipeline changes like production code, and maintain provenance and change tracking for the software pipeline.

## A04 Cryptographic Failures

**What it means**
Cryptographic failures include missing encryption, weak or obsolete algorithms, bad key management, poor randomness, insecure IV or nonce handling, and secret exposure through code or configuration.

**Audit cues**

- Hardcoded cryptographic keys, JWT secrets, private keys, or encryption passwords.
- Use of `MD5`, `SHA1`, `DES`, `RC4`, ECB mode, or predictable PRNGs for security material.
- Static IVs or nonces, homemade crypto, or password hashing with weak work factors.
- Sensitive data sent or stored without strong transport and storage controls.

**Manual review prompts**

- Where are keys created, stored, rotated, revoked, and audited?
- Is all sensitive data in transit protected with modern TLS and strict validation?
- Are password and token secrets stored with appropriate derivation and work factors?

**Remediation direction**
Use standard modern primitives and libraries, move key material out of source control, require high-entropy randomness for security material, rotate and scope secrets properly, and remove weak algorithms and modes.

## A05 Injection

**What it means**
Injection occurs when untrusted input reaches an interpreter as code or commands. SQL, NoSQL, OS command, LDAP, template, and browser-side injection all fit the same underlying failure pattern.

**Audit cues**

- SQL or ORM queries built with concatenation, interpolation, or request parameters in query structure.
- `eval`, `exec`, shell execution, or dynamic function construction that touches untrusted input.
- Unsafe template rendering, unsanitized HTML sinks, or direct assignment to `innerHTML`.
- LDAP, search, or expression-language strings built from request data.

**Manual review prompts**

- Are all interpreter boundaries enumerated and defended with parameterization or strict allowlists?
- Are stored procedures, ORM filters, and search backends treated as interpreter boundaries too?
- Are client-side rendering paths protected against HTML and script injection?

**Remediation direction**
Parameterize interpreter calls, enforce allowlists for structural input, escape in the correct output context, remove dynamic code execution from request paths, and test untrusted inputs across all interpreters.

## A06 Insecure Design

**What it means**
Insecure design is about missing or ineffective control design. It is not the same as a coding defect. The problem exists when threat modeling, business rules, abuse-case analysis, and trust-boundary design never happened or were ineffective.

**Audit cues**

- Money movement, file upload, password reset, admin, invite, and provisioning flows with no obvious abuse controls.
- High-risk workflows without rate limits, approval checks, idempotency, segregation of duties, or replay protection.
- Designs that trust client state, hidden fields, unsigned workflow state, or unverifiable callbacks.

**Manual review prompts**

- What are the top abuse cases for this workflow, and where are they blocked?
- Which business operations must be rate-limited, two-person approved, or reconciled?
- Which state transitions must fail closed, be idempotent, or require re-authentication?

**Remediation direction**
Threat-model the workflow before coding, define control objectives for risky state changes, use secure-by-default patterns, and add compensating controls such as throttling, reconciliation, approvals, and replay protection where required.

## A07 Authentication Failures

**What it means**
Authentication failures let attackers be treated as legitimate users. This includes weak login and recovery flows, missing MFA, poor token lifecycle control, weak session handling, and failure to resist automated attacks.

**Audit cues**

- Login or recovery flows with no obvious throttling or lockout signals.
- Long-lived JWTs, weak session expiry, session IDs in URLs, or cookies missing `Secure`, `HttpOnly`, or `SameSite`.
- Hardcoded or default credentials, predictable reset tokens, or weak password handling.
- Fallbacks that bypass MFA or accept weak recovery evidence.

**Manual review prompts**

- Are failed authentication attempts logged, rate-limited, and alerted on?
- Is MFA enforced for privileged users and sensitive operations?
- Are session rotation, idle timeout, logout invalidation, and token revocation tested?

**Remediation direction**
Use hardened auth/session frameworks, require strong credential and recovery flows, limit automated attacks, keep tokens short-lived, rotate sessions on login, and remove default credentials from builds and environments.

## A08 Software or Data Integrity Failures

**What it means**
This category is about trusting code or data that has not been verified. It is lower-level than A03: the problem is often integrity verification at the artifact or payload boundary itself.

**Audit cues**

- Unsafe deserialization, dynamic object mutation from untrusted input, or unsigned serialized state.
- `curl | bash`, `wget | sh`, remote code download without checksums or signatures, or auto-update flows without verification.
- Webhooks, callbacks, or pipeline inputs accepted without signature or integrity validation.
- CI/CD behaviors that trust unverified artifacts, scripts, or external sources.

**Manual review prompts**

- Are inbound webhooks, callbacks, and serialized state signed and verified before use?
- Are update artifacts, plugins, and extensions verified for source authenticity and integrity?
- Can a lower-trust system feed data into a higher-trust decision without validation?

**Remediation direction**
Use signatures or equivalent integrity checks for code and critical data, distrust remote artifacts by default, verify webhook and callback authenticity, and eliminate unsafe deserialization and trust-boundary assumptions.

## A09 Security Logging and Alerting Failures

**What it means**
This category covers failures to capture, retain, correlate, and act on security-relevant events. Logging without alerting or incident response value is not enough.

**Audit cues**

- Missing logs for auth failures, privilege changes, admin actions, access-control denials, and integrity check failures.
- Sensitive secrets written to logs or observability tools.
- Exceptions swallowed without logging or logging with no actor/request context.
- No obvious link from important security events to alerting, escalation, or incident handling.

**Manual review prompts**

- Which events trigger alerts, and who owns the response?
- Can you correlate a suspicious request across user, session, request ID, service, and downstream dependencies?
- Are sensitive values redacted before logs leave the process boundary?

**Remediation direction**
Log security-relevant events with enough context for investigation, redact secrets, define alerts for abnormal auth and admin activity, and make sure log volume, retention, and routing support incident response.

## A10 Mishandling of Exceptional Conditions

**What it means**
This new 2025 category covers failures to prevent, detect, and safely handle unusual conditions such as bad input, resource exhaustion, privilege problems, network faults, unexpected return values, and partial failures.

**Audit cues**

- Empty catches, broad `except` blocks, silent failures, or error handlers that return success.
- Detailed stack traces or internal state sent to users.
- Requests without timeouts, retries without backoff, or resource cleanup skipped after failure.
- Multi-step workflows that can partially commit on failure instead of rolling back or failing closed.

**Manual review prompts**

- What happens when downstream services time out, return malformed data, or partially fail?
- Which workflows must roll back atomically rather than leave partial state behind?
- Do exception paths preserve authorization, accounting, and audit correctness, or do they fail open?

**Remediation direction**
Handle failures at the point they occur, use global exception handling as backup rather than the primary control, fail closed on ambiguous state, set timeouts and cleanup paths, and alert on repeated exceptional conditions that may indicate attack activity.
