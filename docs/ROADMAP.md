# Roadmap / Continuation Checklist

## Stage 1 - foundation (current release)
- [x] FastAPI + SQLAlchemy + SQLite bootstrap
- [x] Login, password hashing, CSRF, basic throttling
- [x] Target registration and localhost scope gate
- [x] Passive HTTP rules and evidence persistence
- [x] Finding workflow and dashboard
- [x] HTML / JSON / PDF exports
- [x] Initial tests and docs

## Stage 2 - next engineering pass
- [x] Move assessment execution to FastAPI background tasks with cancellation and progress polling (single-process deployment; durable distributed queue remains future work)
- [x] Add Alembic schema migrations and legacy SQLite upgrade path
- [ ] Add PostgreSQL integration suite
- [x] Add analyst role, user administration, optional TOTP MFA, and audit viewer
- [x] Require operator-supplied strong startup secrets and document secure cookie production setting
- [x] Add per-request DNS validation and IP-pinned HTTP transport; redirects remain disabled (host/container egress firewall still recommended)
- [x] Add TLS certificate metadata, trust/hostname verification, negotiated protocol/cipher observations, and conservative findings
- [x] Add bounded same-origin URL inventory crawler constrained by scope and exclusions
- [x] Add finding analyst notes, retest records, references, framework mapping
- [x] Add read-only API key authentication and per-user key revocation (OAuth and write scopes remain future work)
- [ ] Add report templates, evidence attachment support, report HTML escaping review

## Stage 3 - controlled validation labs
- [x] Add passive reflected-input and CSRF-form indicators; extend the localhost fixture with a no-op form exercise
- [ ] Build isolated vulnerable training fixtures for SQLi, reflected/stored XSS, CSRF, auth/session, and IDOR
- [ ] Add non-destructive, explicit opt-in validation with per-check safety policies
- [ ] Add differential authorization tests using two lab accounts
- [x] Add CVSS v4 vector parser and preserve source provenance; numeric scoring integrated in v0.9.0
- [ ] Add component inventory and advisory matching with confidence controls
- [ ] Add upload validation, screenshots, and structured request/response evidence

## Stage 4 - professional release
- [ ] Full test matrix, fuzzing, dependency scanning, threat model, external review
- [ ] Accessibility review and UI polish
- [ ] Signed release artifacts, reproducible packaging, GitHub Actions CI
- [ ] Complete portfolio demo walkthrough and sanitized sample report

## v0.3.0 checkpoint
- [x] DNS A/AAAA resolution and public/loopback address classification
- [x] DNS-pinned HTTP transport preserving Host and SNI
- [x] TLS certificate metadata and verification observations
- [x] TLS expired-certificate, verification, legacy-protocol, and weak-cipher indicators
- [x] Network security documentation and tests
- [ ] Host/container egress firewall policy and deployment profile
- [ ] Full TLS server cipher-suite enumeration (not inferred from one negotiated suite)


## v0.4.0 checkpoint
- [x] Modular passive detection package for database error disclosure, reflected query input, and CSRF form indicators
- [x] Apply passive detections to bounded in-scope HTML pages returned by the GET-only crawler
- [x] Ensure query parameter values are not copied into detection evidence
- [x] Add unit and end-to-end integration coverage for the new rules
- [ ] Implement isolated, opt-in active validation with test-only payloads and safety policy enforcement
- [ ] Add differential authorization testing with two synthetic lab identities
- [x] Implement CVSS v4.0 vector parsing, provenance, and numeric scoring integration (full reference-set verification remains pending)


## v0.5.0 checkpoint
- [x] Finding-specific analyst notes with author and timestamp
- [x] Retest history with Passed / Failed / Inconclusive outcomes
- [x] Evidence-explained OWASP and MITRE ATT&CK mapping records
- [x] CVSS v4.0 vector parser, canonicalization, and source provenance
- [x] Authenticated investigation API
- [ ] PostgreSQL integration suite (RBAC, MFA, and read-only API keys are implemented)


## v0.6.0 delivered
- [x] Admin / Analyst / Viewer role enforcement
- [x] Admin user management and account disablement
- [x] Audit log viewer

## v0.7.0 delivered
- [x] Optional TOTP MFA with encrypted secret storage and one-time recovery codes
- [x] Five-minute MFA login challenge and verification throttling
- [x] API key creation, hash-only storage, one-time display, last-used tracking, and revocation
- [x] Read-only API key authentication limited to `/api/v1/*` routes
- [ ] PostgreSQL integration test against a live server
- [ ] Backup / restore workflow
- [ ] OAuth, API write scopes, and administrator-enforced MFA policy


## v0.8.0 delivered
- [x] Self-service password change with session invalidation via session-version counter
- [x] API key expiry selection and server-side expiration enforcement
- [x] PostgreSQL psycopg 3 connection URL normalization in app and Alembic configuration (live server integration still pending)
- [x] Offline SQLite backup/restore utility with integrity checks and pre-restore safety backup
- [ ] Live PostgreSQL CI service integration test
- [ ] PostgreSQL backup/restore automation via pg_dump / pg_restore orchestration


## v0.9.0 in progress / implementation notes
- [x] Integrate the Red Hat Product Security CVSS v4.0 Python library.
- [x] Add score, severity, and metric-group nomenclature to finding detail and investigation API.
- [x] Correct optional metric validation and canonical ordering against FIRST Table 23.
- [x] Add known published-vector score tests and severity-boundary tests.
- [ ] Run scoring tests with `cvss==3.6` installed in an online or provisioned CI environment.
- [ ] Validate against the complete FIRST CVSS v4.0 reference vector set.
