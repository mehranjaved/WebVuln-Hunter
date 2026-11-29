# WebVuln Hunter v1.0.0 — Release Report

**Release date:** 2026-11-29  
**Source archive:** uploaded original `WebVuln-Hunter(1).zip`  
**Upgraded application version:** `1.0.0`  
**Release disposition:** packaged from the original project architecture; local verification completed with explicitly disclosed external-test limitations; PostgreSQL and hosted CI remain unverified.

## Project preservation

This release continues the uploaded FastAPI / SQLAlchemy / Alembic application. It retains the original models, routes, services, templates, static assets, migrations, documentation and test suite. No architecture replacement or clean-room rebuild was performed.

## Principal changes

- CVSS v4.0 vectors reject invalid ordering, duplicate/unknown metrics, malformed/empty components and leading/trailing whitespace.
- Numeric CVSS scoring remains delegated to the pinned Red Hat Product Security `cvss==3.6` library. Scoring fails closed if the dependency is unavailable; no score is inferred from passive findings.
- Evidence records validate assessment/finding ownership, use SHA-256 digests and redact common secret formats.
- Finding observations are redacted before storage; legacy finding, note, retest and report content receives output-time redaction.
- HTML, JSON and PDF reports include target/scope information, impact, remediation, CVSS metadata, evidence type/hash/timestamp, retest history and limitations.
- Signed session cookies no longer contain pending MFA secrets, one-time recovery codes or raw API keys. One-time values are delivered in non-cacheable authenticated responses.
- SQLite connections enforce foreign keys; target deletion removes dependent evidence and investigation records in FK-safe order while preserving audit logs.
- Target metadata and URL authorities are validated; remote DNS answers must all be globally routable.
- Added PostgreSQL database-URL normalization regression tests.
- Hardened GitHub Actions with concurrency control, pip caching, job timeouts, and explicit SQLite/PostgreSQL migration steps.
- Updated README, SECURITY policy, audit report, test results, changelog, installation notes, `.gitignore`, CI permissions and release documentation.

## Local verification (2026-11-29)

| Check | Result |
|---|---|
| Python compilation | Passed |
| Automated tests | 87 passed |
| Skipped tests | 2 |
| Failed tests | 0 |
| Fresh SQLite Alembic upgrade | Passed |
| Alembic current revision | `0006_password_key_expiry` (head) |
| SQLite foreign-key enforcement | Passed |
| HTML/PDF report regression tests | Passed |
| Evidence ownership/redaction tests | Passed |
| Session secret handling tests | Passed |
| Target scope and remote IP policy tests | Passed |

## Limitations and tests not performed

1. `pip install cvss==3.6` was attempted but blocked by package-index DNS/network failure. Two tests that require the real CVSS library were skipped. The mock integration test, parser, severity and fail-closed tests passed, but they do not replace scoring verification with the actual dependency.
2. The full FIRST CVSS v4.0 reference vector dataset was not run. FIRST Table 23 ordering and severity bands are reflected in the implementation, but full scorer compliance is not claimed.
3. PostgreSQL integration was not run. `psycopg[binary]>=3.2,<4` could not be installed because package-index DNS failed, and no PostgreSQL service was available. The PostgreSQL GitHub Actions job is configured but has not been remotely executed.
4. GitHub Actions CI was not run remotely.
5. Python 3.11 was not available locally. Local verification used Python 3.13.5.
6. No independent penetration test, external security review, or production deployment exercise was performed.
7. Assessment jobs remain in-process background tasks and are not durable across process restarts. Login throttling remains process-local.
8. Evidence redaction is pattern-based and best-effort. Review evidence and reports before sharing them.
9. The migration chain's initial revision uses current ORM metadata with `create_all`; review downgrade and legacy upgrade behavior carefully and always back up databases before migration.

## Responsible-use statement

Use WebVuln Hunter only for systems you own or have explicit written authorization to assess. Remote assessments remain disabled by default. The scanner performs bounded passive checks and GET-only inventory; it does not perform destructive tests or automated exploitation. A clean result is not proof that a target is secure.

## References

- FIRST CVSS v4.0 Specification: https://www.first.org/cvss/v4.0/specification-document
- Red Hat Product Security CVSS Python library: https://github.com/RedHatProductSecurity/cvss


## Exact verification run

On Python 3.13.5, `python -m pytest -q` collected 89 tests and reported **87 passed, 2 skipped, 0 failed**. `python -m compileall -q app migrations tests tools` exited successfully. A fresh temporary SQLite database migrated through Alembic to `0006_password_key_expiry (head)`. PostgreSQL URL normalization tests passed; the workflow now runs explicit migrations in both database jobs before pytest. Installing `cvss==3.6` was attempted but blocked by DNS/package-index unavailability; PostgreSQL services and hosted GitHub Actions could not be executed in this environment.
