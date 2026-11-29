# Security Policy

## Intended use
WebVuln Hunter is for systems you own or have explicit written authorization to assess. Localhost training mode is the recommended environment.

## Controls present in this source archive
- PBKDF2-HMAC-SHA256 password hashing with per-password random salts.
- Signed session cookies; `SECRET_KEY` must be at least 32 characters and `ADMIN_PASSWORD` at least 12 characters at startup. Session contents are not encrypted; secret-bearing values are kept out of the cookie.
- CSRF validation on state-changing browser forms.
- In-process login and MFA throttling.
- Per-request account/role reload and session-version invalidation after password changes.
- Optional TOTP MFA, encrypted TOTP secrets, one-time recovery-code digests, and read-only API keys stored as SHA-256 digests with expiry/revocation.
- Admin, Analyst, and Viewer role checks.
- Restrictive response headers and same-origin Content Security Policy.
- Remote target registration disabled by default; localhost lab mode is loopback-restricted. Remote DNS answers must all be globally routable; registered base URLs reject query strings and fragments.
- DNS validation and IP-pinned HTTP transport, with redirects disabled and TLS certificate verification enabled.
- Bounded same-origin GET-only crawling with scope and excluded-path enforcement.
- Best-effort evidence redaction and SHA-256 integrity hashes, with additional output-time redaction for findings, notes, retests and reports.
- One-time API keys and MFA recovery codes are returned in non-cacheable authenticated responses rather than stored in session cookies.

## Known limitations and residual risks
- Assessment jobs run in-process; process termination can interrupt work. A durable distributed queue is not implemented.
- Login throttling is process-local and resets on restart; it is not a distributed rate limiter.
- Remote assessments require `ALLOW_REMOTE_TARGETS=true` and an authorization reference. Application checks do not replace host/container egress firewall rules or independent DNS/egress security review.
- Evidence redaction is pattern-based and may miss unusual secret formats. Review evidence before sharing.
- `SESSION_HTTPS_ONLY` defaults to `false` for local HTTP development. Set it to `true` behind HTTPS before any production exposure.
- PostgreSQL URL support and driver configuration exist, but live PostgreSQL integration has not yet been demonstrated by a run in this environment. A CI service-container job is provided but has not run here.
- The scanner reports passive indicators, not confirmed SQLi, XSS, CSRF, IDOR, or other exploitability. Active validation, authenticated crawling, differential access-control testing, upload testing, and component CVE matching are not implemented.
- CVSS numeric scoring depends on the external `cvss==3.6` package. The package was unavailable in the current offline environment, so real-library score verification is incomplete. The application must fail closed rather than invent a score.
- This is not an independent penetration test, security certification, or production-readiness assessment.

## Deployment checklist
1. Generate a unique secret with `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
2. Set a unique strong `ADMIN_PASSWORD` and `SECRET_KEY` in the environment.
3. Set `SESSION_HTTPS_ONLY=true` behind HTTPS.
4. Keep `ALLOW_REMOTE_TARGETS=false` unless remote assessment is explicitly authorized and network egress is restricted.
5. Restrict access to the database, evidence, backups, and report exports.
6. Back up the database before applying migrations.
7. Review all evidence and reports before sharing them.

## Reporting security issues
Do not include live credentials, session tokens, or sensitive customer data in issue reports. Reproduce issues only in an authorized isolated environment.
