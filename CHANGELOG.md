# Changelog

## [1.0.0] - 2026-11-28
### Added
- Finalized strict target authorization metadata and path-scope validation.
- Expanded HTML, JSON and PDF assessment reporting with linked evidence, hashes, timestamps, impact, retests, CVSS nomenclature, scope and limitations.
- Added explicit evidence ownership, redaction, target deletion and database integrity protections.
- Added regression coverage for CVSS malformed vectors, report integrity, session secret handling, target scope validation and SQLite foreign keys.

### Security
- Removed one-time API keys, recovery codes and pending MFA setup secrets from signed session cookies.
- Enforced globally routable IP address checks for remote target DNS answers.
- Redacted evidence, finding observations, audit details and report output.
- Enabled SQLite foreign-key enforcement and explicit dependent-record deletion.

### Verification
- Python compilation passed.
- 84 tests passed, 2 skipped, 0 failed.
- The two skipped tests require `cvss==3.6`; package installation was blocked by package-index DNS failure.
- Fresh SQLite Alembic upgrade passed. PostgreSQL integration and remote CI were not executed in this environment.
- This release is not a claim of independent penetration testing or production certification.

## [0.9.0-audit2] - 2026-11-28
### Fixed
- Reject leading and trailing whitespace in CVSS v4.0 vectors instead of silently normalizing malformed input.
- Validate that evidence references an existing assessment and, when finding-linked, that the finding belongs to that assessment.
- Expand JSON, HTML and PDF reports with impact, evidence type/SHA-256/timestamps, retest history, assessment scope and limitations.
- Escape report content for HTML and PDF output.
- Expand evidence redaction for common Cookie, Authorization, credential, AWS access-key, JWT and PEM private-key patterns; redact finding observations before persistence.
- Remove MFA setup secrets, recovery codes and one-time API keys from signed session cookies; keep setup material encrypted in the database and send one-time values in non-cacheable responses.
- Enable SQLite foreign-key enforcement and delete target-related records in explicit FK-safe order.

### Added
- CVSS edge-whitespace, empty-component and malformed-component regression cases; missing scoring dependency fails closed.
- Evidence ownership and report-content regression tests.
- Updated source audit and test-results documents to match the actual uploaded archive and current verification.

### Verification
- Python compilation passed.
- 84 tests passed, 2 skipped, 0 failed.
- Two real-library CVSS tests remain skipped because `cvss==3.6` could not be installed in the offline environment.
- PostgreSQL and remote CI remain unverified.

## [0.9.0-audit1] - 2026-11-28
### Fixed
- CVSS v4.0 vector parser now rejects invalid metric ordering instead of silently canonicalizing malformed input, matching FIRST Table 23.
- Added regression tests for Base and optional metric ordering.
- Replaced stale security-policy statements with controls and limitations verified against this source archive.
### Added
- GitHub Actions SQLite and PostgreSQL service-container test jobs. These workflows are configured but have not executed in this environment.
### Verification
- Local compile: passed. Local tests: 60 passed, 2 skipped. The two skips require the unavailable `cvss==3.6` runtime package.

## [0.9.0] - 2026-11-28
### Added
- CVSS v4.0 numeric score calculation through the Red Hat Product Security `cvss` library (pinned to 3.6).
- FIRST severity mapping and CVSS-B / CVSS-BT / CVSS-BE / CVSS-BTE nomenclature.
- Finding detail and authenticated investigation API now expose calculated score metadata.
- Expanded CVSS v4.0 optional metric validation and specification ordering.
### Security / correctness
- Scoring fails closed when the calculation dependency is unavailable or returns inconsistent severity metadata.
- No score is inferred from passive scanner findings; the analyst must provide a vector and source provenance.
### Not verified in this build environment
- The `cvss==3.6` dependency could not be installed in the offline build environment; scoring integration tests are included but require installing project requirements.


## v0.4.0 - 2026-11-25
- Added modular passive OWASP-adjacent response detection rules for database error disclosure, unescaped reflected query input, and state-changing forms without recognizable CSRF token fields.
- Applied passive detections to in-scope HTML pages found by the bounded GET-only crawler.
- Avoided storing reflected query parameter values in detection observations.
- Expanded unit and end-to-end integration tests.
- Updated detection rule documentation, README, and roadmap.

## v0.3.0
- Added DNS A/AAAA resolution and public/loopback address classification.
- Added DNS-pinned HTTP transport preserving Host and TLS SNI.
- Added TLS certificate metadata and verification observations.
- Added bounded same-origin URL inventory crawler constrained by scope and exclusions.

## v0.2.0
- Added background assessment execution, progress polling, cancellation, Alembic migrations, and network hardening.

## v0.1.0
- Initial functional application foundation with authentication, target management, passive checks, evidence, reports, and tests.


## [0.5.0] - 2026-11-25
### Added
- Finding analyst notes, retest history, and framework mapping records.
- CVSS v4.0 vector syntax validation and provenance storage without fabricating a score.
- Authenticated finding investigation API and expanded investigation UI.
- Alembic migration `0003_investigation_center`.


## [0.6.0] - 2026-11-26
### Added
- Database-backed Admin, Analyst, and Viewer role enforcement.
- Admin user creation, role changes, and account activation controls.
- Protection against disabling/demoting the last active administrator or the current administrator.
- Filterable read-only audit log viewer.
### Security
- Active account and role are revalidated against the database on every authenticated request.
- New accounts use the existing PBKDF2 password hashing implementation and require 12+ character passwords.
### Not included
- MFA, API key authentication, PostgreSQL live-server validation, and automated database backup/restore.


## [0.7.0] - 2026-11-26
### Added
- Optional RFC 6238 TOTP MFA with encrypted secrets, five-minute pending login challenges, verification throttling, and one-time recovery codes.
- Self-service API key creation and revocation with hash-only storage, one-time secret display, last-used tracking, and a per-account active-key cap.
- Read-only Bearer API-key authentication for `/api/v1/*` endpoints; keys inherit the owner's live role and active status.
- Account Security page and operational security documentation.
### Security
- Recovery codes are stored as digests and consumed once.
- API keys cannot access browser write routes or perform scan mutations.
- TOTP secrets are encrypted using a key derived from `SECRET_KEY`; key stability requirements are documented.


## [0.8.0] - 2026-11-26
### Added
- Self-service password change with current-password verification, confirmation, and session-version invalidation.
- API key expiry selection (30/90/180/365 days) and server-side expiration enforcement.
- PostgreSQL psycopg 3 URL normalization for the application engine and Alembic migrations.
- Offline SQLite backup/restore CLI with integrity checks and pre-restore safety copies.
### Security
- Existing sessions without a session-version claim are invalidated after a password change.
- Restore refuses non-SQLite database URLs and requires the application to be stopped.
### Not verified
- Live PostgreSQL integration is not claimed; no PostgreSQL server was available for this test run.


### Release hardening — 2026-11-29

- Add PostgreSQL URL normalization regression tests.
- Run explicit Alembic migration smoke tests in both SQLite and PostgreSQL GitHub Actions jobs.
- Add CI concurrency control, dependency caching, and job timeouts.
- Latest local verification: 87 passed, 2 skipped, 0 failed; the two CVSS-library tests remain intentionally skipped pending the user's local dependency verification.
