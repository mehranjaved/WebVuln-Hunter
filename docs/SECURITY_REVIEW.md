# WebVuln Hunter Security Review

Review date: 2026-11-25  
Scope: source-level review of the 0.2.0 development build and its automated tests. This is not an independent penetration test.

## Implemented controls

- Startup refuses to run without a configured 32+ character `SECRET_KEY` and 12+ character `ADMIN_PASSWORD`; insecure built-in credential defaults were removed.
- Passwords are stored using the configured password hashing helper, not plaintext.
- Browser routes require authenticated sessions; state-changing forms use CSRF tokens.
- Login attempts are rate-limited in-process.
- Security response headers and a restrictive same-origin Content Security Policy are applied.
- Remote targets are disabled by default; remote registration requires an authorization reference and public DNS resolution.
- Background jobs revalidate target authorization immediately before execution.
- HTTP clients disable environment proxy inheritance, do not follow redirects, and use certificate verification.
- The crawler is GET-only, same-origin, bounded by a page budget, and constrained by scope/exclusions.
- Evidence redacts common secrets and stores a SHA-256 digest of the redacted content.
- HTML report values are escaped before interpolation.

## Known risks and limitations

- The background job runner is in-process. Process termination can lose queued work; use a durable queue before multi-worker production deployment.
- DNS is revalidated before scanning, but the HTTP transport does not pin the validated IP address. A DNS rebinding/time-of-check-time-of-use risk remains for remote assessments. Keep remote scanning disabled unless the environment is controlled.
- RBAC currently has a role field but no complete analyst/admin permission matrix.
- Login throttling is process-local and resets on restart; production deployments need shared rate limiting.
- Session cookie `Secure` is configurable and must be enabled behind HTTPS in production.
- No MFA, API token lifecycle, PostgreSQL hardening validation, or independent security review is included yet.
- Active exploit validation is intentionally not implemented in this release.

## Deployment requirements

1. Generate a unique secret: `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
2. Set a unique strong `ADMIN_PASSWORD`; never use test credentials.
3. Set `SESSION_HTTPS_ONLY=true` behind HTTPS.
4. Keep `ALLOW_REMOTE_TARGETS=false` unless authorized remote assessments are explicitly required.
5. Restrict network egress at the host/container firewall and back up the database.
6. Do not expose the development server directly to the public internet.


## v0.3.0 network review
- Per-request DNS resolution is validated before connection and the HTTP transport connects to the validated IP, retaining the original Host header and TLS SNI.
- Mixed public/private DNS answer sets are rejected. Lab mode accepts loopback-only resolution.
- Redirect following remains disabled.
- TLS metadata is collected through a socket connected to the resolved IP; certificate trust/hostname verification is reported separately from metadata collection.
- Residual risk: deploy with host/container egress firewall controls. This application-level control is not a replacement for network segmentation.
