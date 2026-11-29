# WebVuln Hunter — Source Audit

**Audited archive:** `WebVuln-Hunter-v0.9.0-audit1.zip`  
**Application version:** `0.9.0` (confirmed in `app/main.py` and `/health`)  
**Audit date:** 2026-11-28  
**Disposition:** functional security-assessment baseline; not yet a verified production-ready v1.0.0 release.

## Archive and structure

The uploaded ZIP contains 95 entries. It includes the FastAPI application, SQLAlchemy models, six Alembic revision files (`0001`–`0006`), HTML templates, CSS/JavaScript, service modules, tests, documentation, a GitHub Actions workflow, and Dependabot configuration. No database file, `.env` secret file, private key, or certificate was found in the archive.

## Architecture

- FastAPI application and routes: `app/main.py`
- Configuration and database: `app/core/config.py`, `app/core/database.py`
- Authentication / CSRF / password hashing: `app/core/security.py`
- SQLAlchemy entities: `app/models/entities.py`
- Database migrations: `migrations/`
- Assessment scanner, passive detection, crawler and network controls: `app/services/`
- CVSS v4 validation/scoring: `app/services/cvss4.py`
- Evidence and report generation: `app/services/evidence.py`, `app/services/reports.py`
- UI: `app/templates/`, `app/static/`
- Tests: `tests/`
- CI / dependency updates: `.github/workflows/tests.yml`, `.github/dependabot.yml`

## Feature inventory

| Area | Observed state |
|---|---|
| Authentication | Implemented: signed sessions, PBKDF2 password hashes, CSRF checks, login throttling |
| Account security | Implemented: MFA/TOTP, recovery codes, password change, API key expiry/revocation |
| RBAC | Implemented: Admin, Analyst and Viewer checks |
| Target authorization | Implemented with explicit remote-target configuration and authorization reference |
| Scope controls | Implemented: include/exclude paths, same-origin bounded crawler |
| Network safety | DNS resolution/pinning, private-address blocking for remote targets, TLS inspection, redirects disabled |
| Detection | Passive-only checks; not an active exploit scanner |
| Findings | Severity, confidence, endpoint, technical observation, impact, remediation and analyst status |
| Investigation | Notes, retests, framework mappings and CVSS provenance |
| Evidence | Redaction, SHA-256, timestamps, assessment/finding linkage |
| Reports | JSON, HTML and PDF; evidence/retest/impact fields expanded in this audit work |
| Database | SQLite supported; PostgreSQL driver/config and CI job present, live PostgreSQL unverified |
| Background jobs | FastAPI in-process background tasks; not durable across process restarts |
| CI | SQLite and PostgreSQL workflows are present; remote workflow execution not observed |

## Confirmed issues and limitations

1. The CVSS parser previously stripped leading/trailing whitespace and therefore accepted malformed input. This audit pass changed it to reject edge whitespace and added regression tests.
2. Finding-linked evidence was not checked against the supplied assessment ID by the evidence helper. This audit pass added existence and ownership validation.
3. Original reports omitted impact, finding-linked evidence references, evidence hashes/timestamps and retest history. This audit pass expanded JSON report data and HTML/PDF rendering.
4. Signed session cookies are not encrypted. The original MFA setup secret, recovery codes and new API keys were stored in the cookie session. This audit pass moved pending MFA setup secret storage to encrypted database state and returns one-time values only in non-cacheable authenticated responses.
5. Login throttling is held in process memory and is not shared across multiple workers or hosts.
6. Assessment work uses in-process background tasks and can be lost on process termination.
7. PostgreSQL behavior, concurrent workloads, production deployment and external security testing remain unverified.
8. Target deletion now explicitly removes evidence, notes, retests, mappings, findings and assessments in FK-safe order while retaining audit logs. SQLite connections enforce foreign keys.
9. The initial migration uses current ORM metadata via `create_all`, while later revisions are partly conditional. Fresh-install migration history is therefore not a fully incremental schema evolution. Review before relying on downgrade semantics for production data.
10. The uploaded `AUDIT_REPORT.md` and `TEST_RESULTS.md` were stale relative to the actual archive inventory and this audit run; they have been replaced with current results.

## Initial baseline

With the repository's test-only environment defaults:
- Python compilation: passed.
- Tests: 60 passed, 2 skipped, 0 failed.
- The two skipped tests require `cvss==3.6`, unavailable in the local environment.
- PostgreSQL and remote GitHub Actions were not executed.

## Audit-pass changes

- Strict CVSS v4 leading/trailing whitespace rejection.
- Remote target validation now requires all resolved addresses to be globally routable, rejecting special-use and shared-address ranges; registered base URLs reject query strings and fragments. Audit/error details are redacted before persistence.
- Target metadata, URL lengths, malformed host/port values and path-only scope patterns are validated before persistence.
- Regression tests for spaces, tabs and newlines at vector boundaries, empty/malformed components and missing scoring dependency fail-closed behavior.
- Evidence helper validates assessment existence, finding existence and finding/assessment ownership; common Authorization, Cookie, credential, AWS access-key, JWT and PEM private-key patterns are redacted. Finding observations are redacted before persistence and at presentation; analyst notes, retest details and report values receive output-time redaction.
- Reports now include impact, linked evidence type/hash/timestamp, retest records, target/scope metadata and limitations; CVSS values are only emitted when both stored vector and score validate, with FIRST nomenclature.
- Removed secret-bearing values from signed session cookies; account-security responses use no-store caching headers.
- Added explicit FK-safe target-history deletion and enabled SQLite foreign-key enforcement.
- HTML report content is escaped; PDF report includes evidence register and retest information.
- Added focused evidence/report regression tests.

## Remaining release blockers

- Install `cvss==3.6` and execute both reference-vector scoring tests against the real library.
- Verify against the full FIRST CVSS v4.0 reference vector set.
- Execute PostgreSQL migrations and CRUD tests on a live PostgreSQL service.
- Review target deletion and foreign-key behavior with PostgreSQL enforcement enabled.
- Complete broader input validation, operational logging, UI accessibility and deployment hardening reviews.
- Execute CI remotely and obtain an independent security review before any production-readiness claim.
