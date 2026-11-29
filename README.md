# WebVuln Hunter

**Current release: v1.0.0**

**Advanced Web Application Security Assessment Platform**

WebVuln Hunter is a safe-by-default, self-hosted platform for recording authorized targets, running a small passive HTTP assessment, tracking findings, preserving redacted evidence, and exporting assessment reports.
## v1.0.0 release hardening

- Strict CVSS v4.0 vector validation, including exact metric order and rejection of edge whitespace and malformed components.
- Fail-closed CVSS scoring integration; numeric scores are not guessed when the reference dependency is unavailable.
- Evidence-to-finding ownership checks, expanded secret redaction, and SHA-256 evidence references.
- HTML, JSON and PDF reports include impact, evidence references, timestamps, retest history, scope and limitations; invalid stored CVSS vectors do not produce a displayed score.
- MFA setup material is encrypted in the database; one-time recovery codes and API keys are not placed in signed session cookies.
- SQLite foreign-key enforcement, safe target-history deletion, strict target metadata validation and globally routable remote DNS policy.
- Local regression suite: 84 passed, 2 skipped. The two skipped tests require `cvss==3.6`, which could not be installed in the offline release environment.

## CVSS v4.0 scoring

- Calculates CVSS v4.0 scores using the Red Hat Product Security `cvss` reference library (`cvss==3.6`).
- Displays numeric score, qualitative severity, vector, and metric-group nomenclature (CVSS-B / BT / BE / BTE).
- Preserves analyst-entered source/provenance and records score calculation in the audit log.
- Uses FIRST's CVSS v4.0 severity bands and specification metric ordering.
- The score is only as reliable as the analyst-selected metric values; passive scanner observations do not automatically determine CVSS metrics.

The scoring library is an external runtime dependency. Install it with `pip install -r requirements.txt`. Its license is LGPL-3.0-or-later; review license obligations before redistributing modified library code. WebVuln Hunter does not bundle or modify that library.

> **Important:** This is an early functional portfolio release, not a replacement for Burp Suite, OWASP ZAP, a manual penetration test, or a certified scanner. The implemented scanner is deliberately passive and limited. A clean scan does not prove that an application is secure.

## Current capabilities
- FastAPI application with SQLAlchemy; SQLite is the tested default, with PostgreSQL URL/driver configuration available (live PostgreSQL integration remains unverified).
- Session-based login, PBKDF2-SHA256 password hashing, CSRF tokens, basic login throttling, and authenticated JSON API.
- Target inventory with owner, authorization reference, allowed and excluded path metadata, and localhost lab mode.
- Scope gate: lab mode permits loopback targets only. Remote assessments are disabled by default; if enabled, only public DNS/IP destinations and an authorization reference are accepted.
- Passive HTTP checks for response availability, common security headers, cookie attributes, server banner disclosure, passive database-error indicators, unescaped reflected-query indicators, state-changing forms without recognizable CSRF token indicators, CORS wildcard + credentials, robots.txt, sitemap.xml, and page metadata.
- Bounded same-origin URL inventory crawler with scope/exclusion enforcement, GET-only behavior, no form submission, and no redirect following.
- In-process background assessments with progress polling and cancellation requests.
- Findings with severity, confidence, internal risk score, CVSS v4.0 score/vector/provenance, remediation, and analyst status.
- Redacted evidence storage with SHA-256 integrity hashes.
- Dashboard metrics from the database; target, finding, and assessment pages.
- HTML, JSON, and PDF reports.
- OpenAPI docs at `/docs`.

## Not implemented yet (do not represent these as supported)
Confirmed/active SQLi/XSS/CSRF validation (current rules are passive indicators only); authenticated crawling; access-control differential testing; file upload tests; component CVE matching; full TLS grading; screenshots;  retest automation; live PostgreSQL integration testing; durable distributed job queue; complete report branding and report signatures. These are explicitly tracked in `docs/ROADMAP.md`.

## Quick start (Kali / Ubuntu / Windows)
Python 3.11+ recommended.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
cp .env.example .env  # Windows: copy .env.example .env
```
Edit `.env` and set a long random `SECRET_KEY` and a unique `ADMIN_PASSWORD`. Environment variables are read directly by the app; load the file into your shell (for example `set -a; source .env; set +a` on bash) before startup.

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000`. Initial username/password come from `ADMIN_USERNAME` and `ADMIN_PASSWORD`. The first user is created at database initialization. Do not expose this service publicly without HTTPS, secure-cookie configuration, a strong secret, and a production deployment review.

## Run tests
```bash
pytest -q
```

## Safe lab walkthrough
1. Start a local training web application you own on `127.0.0.1` (for example, a deliberately vulnerable app in an isolated container).
2. Sign in to WebVuln Hunter.
3. Register `http://127.0.0.1:PORT`, enter the lab owner, and leave **Localhost training mode** checked.
4. Add permitted paths and exclusions. The passive assessment inventories same-origin links within the configured scope and page budget. It does not submit forms or follow redirects.
5. Run a passive assessment and review the findings/evidence.
6. Export HTML, JSON, or PDF reports.

## Configuration
See `.env.example`. Remote scanning is disabled by default. `ALLOW_REMOTE_TARGETS=true` is a server-side operator decision and must only be enabled after legal authorization and network controls are in place. Do not rely on a checkbox as legal authorization.

## Security and limitations
See `SECURITY.md`, `docs/ARCHITECTURE.md`, and `docs/DETECTION_RULES.md`. Findings are observations, not automatic proof. Evidence redaction is best-effort and must be reviewed before sharing reports.


### Assessment execution
Assessments execute as in-process background tasks and expose live progress at `/api/v1/assessments/{id}/status`. Analysts can request cancellation from the assessment page. For multi-worker production deployments, use a durable external job queue. Database schema upgrades are managed with Alembic (`alembic upgrade head`).


### Scope-safe URL inventory
The passive crawler is restricted to the registered origin, configured path allowlist/exclusions, and `MAX_PAGES_PER_ASSESSMENT`. It issues GET requests only, does not submit forms, and does not follow redirects.


## v0.3.0 network security additions
See [Network Security](docs/NETWORK_SECURITY.md) for DNS-pinned request handling, TLS certificate metadata, limitations, and safe deployment guidance. Install the updated dependency set with `pip install -r requirements.txt`.


## v0.4.0 passive OWASP indicators
The scanner now applies modular passive response rules to in-scope HTML pages discovered by the bounded crawler: database error disclosure, reflected query input indicators, and state-changing forms without a recognizable hidden CSRF token. These checks do not inject payloads or submit forms. See `docs/DETECTION_RULES.md` for confidence, limitations, and remediation guidance.


## v0.5.0 investigation features

- Finding-specific analyst notes with author and timestamp.
- Retest records with Passed / Failed / Inconclusive outcomes and controlled status transitions.
- Evidence-based OWASP and MITRE ATT&CK mapping records; mappings are never inferred automatically.
- CVSS v4.0 base/optional vector syntax validation with source provenance. This version deliberately does **not** calculate CVSS scores; the score remains unset until a verified scoring implementation is integrated.
- Authenticated investigation API: `GET /api/v1/findings/{id}/investigation`.

See [Investigation Center documentation](docs/INVESTIGATION_CENTER.md) for workflow and CVSS limitations.


## v0.6.0 access control

- Roles: **Admin** (user administration and audit viewer), **Analyst** (authorized target and finding workflows), and **Viewer** (read-only access).
- Role and active-account state are reloaded from the database on every authenticated request, so role changes and account disablement take effect without trusting stale session claims.
- User administration protects the last active administrator and prevents self-demotion/deactivation.
- Audit viewer supports username/action filters and shows up to 300 latest matching events.
- MFA and API key features were added in v0.7.0; live PostgreSQL integration testing remains pending.


See [Role-Based Access Control](docs/RBAC.md) for the Admin, Analyst, and Viewer permission model and user-management safeguards.


## v0.7.0 account security

- Optional authenticator-based TOTP MFA with encrypted-at-rest secrets, a five-minute login challenge, throttling, and eight one-time recovery codes.
- Self-service API key creation and revocation. Raw keys are displayed once; only SHA-256 digests are stored. Keys support 30/90/180/365-day expiry.
- API keys are deliberately read-only and accepted only by `/api/v1/*` endpoints. They inherit the owner's current role and active-account state.
- Manage MFA and API keys at **Account → Security**. See [Account Security](docs/ACCOUNT_SECURITY.md) for enrollment, key usage, and key-rotation cautions.


## v0.9.0 account and database operations

- Users can change their own password; session-version invalidation signs out other active browser sessions for that account.
- API keys require a selected 30, 90, 180, or 365-day expiry. Expired keys are rejected during authentication.
- PostgreSQL connection URLs are normalized to the psycopg 3 SQLAlchemy dialect. Configure `DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:5432/DBNAME`. The driver is included in `requirements.txt`, but a live PostgreSQL server test has not been run in this environment.
- Offline SQLite backup/restore utility: `python tools/db_maintenance.py backup backups/webvuln.db` and `python tools/db_maintenance.py restore backups/webvuln.db`. Set `DATABASE_URL` first if the database is not the default. Stop the application before restore. Restore validates the source, creates a pre-restore safety backup, and verifies the restored file. PostgreSQL backups should use `pg_dump` / `pg_restore`; this utility intentionally refuses non-SQLite URLs.

See [Database Operations](docs/DATABASE_OPERATIONS.md) for details.

## Release documentation

See [Release Report](RELEASE_REPORT.md), [Source Audit](AUDIT_REPORT.md), and [Test Results](TEST_RESULTS.md) for the verification scope and outstanding limitations of v1.0.0.
