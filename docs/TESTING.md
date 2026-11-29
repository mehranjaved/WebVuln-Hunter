# Testing

Run `python -m pytest -q` from the project root. The current suite covers password hashing, risk arithmetic, evidence redaction and integrity, path scope matching, target URL validation, authentication, dashboard/API access, target create/edit, assessment status and cancellation, background assessment execution, passive scan persistence, PDF generation, and bounded crawler scope enforcement.

The integration suite starts ephemeral loopback HTTP fixtures and executes the actual passive assessment service. The crawler test uses a controlled HTTPX mock transport to verify same-origin enforcement, excluded paths, and page-budget limits.

This is a unit/integration suite, not a penetration test or production security certification. Active SQLi/XSS/CSRF validation, MFA, granular role separation, PostgreSQL deployment, remote DNS pinning, and durable multi-worker job execution remain future work. The local `lab/vulnerable_demo.py` fixture is intentionally insecure and must be bound only to loopback.

## v0.3.0 network test additions
- Mixed public/private DNS answer sets are rejected.
- Lab DNS must resolve exclusively to loopback addresses.
- DNS-pinned transport connects to the validated loopback IP while preserving the original HTTP Host header and URL.
- Assessment integration persists DNS/TLS network evidence.

Latest recorded run: `pytest -q` -> **22 passed**; `python -m compileall -q app tests lab` -> passed.
