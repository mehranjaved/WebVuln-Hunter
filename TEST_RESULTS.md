# Test Results — WebVuln Hunter audit pass

Date: 2026-11-29  
Input: uploaded original `WebVuln-Hunter(1).zip`  
Source archive application version: `0.9.0`
Upgraded source version: `1.0.0`  
Environment: Python 3.13.5; package-index/network unavailable for the missing CVSS dependency.

## Latest local verification performed for this release package

| Check | Result | Detail |
|---|---:|---|
| Python compilation | PASS | `python -m compileall -q app migrations tests tools` (exit code 0) |
| Automated tests | PASS | 87 passed |
| CVSS dependency install | BLOCKED | `pip install cvss==3.6` failed because package-index DNS resolution was unavailable |
| PostgreSQL driver install | BLOCKED | `pip install 'psycopg[binary]>=3.2,<4'` failed because package-index DNS resolution was unavailable |
| Skipped tests | 2 | Two real-library CVSS scoring tests; `cvss` module absent |
| Failed tests | 0 | Latest complete run |
| CVSS whitespace regression | PASS | Leading/trailing spaces, tabs and newlines rejected |
| CVSS malformed components | PASS | Empty components, missing separators and extra delimiters rejected |
| CVSS missing dependency | PASS | Scoring fails closed with a clear unavailable-dependency error |
| Target input validation | PASS | URL authority, metadata lengths, query/fragment rejection and path-only scope patterns validated |
| Remote IP allowlist | PASS | Only globally routable addresses accepted; CGNAT, documentation and link-local ranges rejected |
| CVSS report integrity | PASS | Invalid stored vectors suppress numeric scores; valid vectors include severity/nomenclature |
| Evidence ownership checks | PASS | Cross-assessment and missing finding references rejected |
| Session secret handling | PASS | MFA setup, recovery codes and API keys are absent from signed session cookies |
| Target history deletion | PASS | Dependent evidence and finding history are removed; audit logs remain |
| Report regression tests | PASS | HTML/PDF include evidence references, impact, retests, CVSS metadata and escaped content |
| PDF generation | PASS | Generated output begins with the PDF signature |
| Alembic current | PASS | Local SQLite database reports `0006_password_key_expiry (head)` |
| Fresh SQLite migration | PASS | `alembic upgrade head` completed against a new temporary SQLite database |
| SQLite FK enforcement | PASS | Application SQLite engine enables `PRAGMA foreign_keys=ON` |
| PostgreSQL integration | NOT RUN | No PostgreSQL client/service/container runtime is available in this environment; external CI job has not been run |
| GitHub Actions | NOT RUN | No remote workflow execution evidence |
| Python 3.11 run | NOT RUN | Only Python 3.13.5 was available locally; workflow configuration targets Python 3.11 |
| Full FIRST CVSS reference set | NOT RUN | Not available/executed |
| Independent penetration test | NOT RUN | Not performed |

## CVSS dependency limitation

`cvss==3.6` is pinned in `requirements.txt`, but the package was not installed in this environment. The two tests that require the real library were skipped. The wrapper's mocked integration test and parser/severity tests ran, but these do not replace verification against the real reference library.

## Notes

An early test attempt supplied temporary environment credentials that overrode the test fixture defaults and caused four authentication-related failures. The suite was rerun with the repository's intended test environment and passed 60 tests with 2 skips before changes. After the audit-pass changes and new regression tests, the latest complete run passed 84 tests with 2 skips and 0 failures.


## Verification note (2026-11-29)

The complete local command `python -m pytest -q` collected 89 tests and finished with **87 passed, 2 skipped, 0 failed** on Python 3.13.5. The skipped tests explicitly require the real `cvss` module. A fresh temporary SQLite database was migrated to `0006_password_key_expiry (head)` successfully. The `cvss==3.6` installation attempt was blocked by unavailable DNS/package-index connectivity. PostgreSQL and hosted GitHub Actions were not available for execution in this session.


## Follow-up release hardening (2026-11-29)

- Added unit coverage for legacy PostgreSQL URL normalization (`postgres://` and `postgresql://` to `postgresql+psycopg://`).
- Updated GitHub Actions with concurrency cancellation, pip caching, job timeouts, and explicit fresh SQLite / PostgreSQL Alembic migration steps before test execution.
- Re-ran compilation and the full local suite: **87 passed, 2 skipped, 0 failed**.
- Re-ran a fresh temporary SQLite migration independently: Alembic reached `0006_password_key_expiry (head)`.
- The two CVSS reference-library tests remain skipped at the user's request. PostgreSQL service execution and hosted GitHub Actions remain external checks; this environment has no PostgreSQL client/service or working package-index DNS.
