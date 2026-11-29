# Account Security (v0.8.0)

## Authenticator MFA

- MFA uses RFC 6238 TOTP with 30-second steps and a ±1-step clock-skew window.
- Enrollment starts from **Account → Security**. Add the displayed Base32 secret to a TOTP-compatible authenticator, then confirm with a current six-digit code.
- The application encrypts the TOTP secret with Fernet. Its encryption key is derived from `SECRET_KEY` using HKDF-SHA256 with a dedicated context string; the plaintext secret is not stored in the database.
- Eight one-time recovery codes are generated at enrollment. They are stored as SHA-256 digests, displayed once, and marked used after successful authentication.
- Password login for an MFA-enabled account creates a five-minute pending challenge. Verification attempts share the existing per-IP five-minute throttling bucket (maximum eight attempts).
- Disabling MFA requires the current password and a valid authenticator code. Disabling MFA deletes remaining recovery codes.

**Operational caution:** changing `SECRET_KEY` makes previously encrypted TOTP secrets undecryptable. Back up the key securely and keep it stable; users must re-enroll MFA if the key is lost or rotated. Ensure system time is synchronized. The secret and recovery codes must never be committed to source control or support tickets.

## API keys

- Users create and revoke keys under **Account → Security**.
- The full secret is shown only once. The database stores a SHA-256 digest and a short display prefix, never the raw key.
- Keys use `Authorization: Bearer <key>` and are accepted only by the `/api/v1/*` read-only JSON endpoints.
- API keys cannot perform browser form actions, create targets, launch scans, modify findings, or administer users.
- Keys inherit the current role and active-account state of their owner. Disabling the account or revoking the key blocks its next API request.
- Each account may have at most 10 non-revoked keys. Last-used timestamps are recorded.
- Every new key must be assigned a 30, 90, 180, or 365-day lifetime. Expired keys are rejected by the API authentication check.

Example:

```bash
curl -H 'Authorization: Bearer wvh_REPLACE_WITH_YOUR_KEY' \
  http://127.0.0.1:8000/api/v1/dashboard
```

Use HTTPS outside localhost. Treat API keys as passwords: store them in a secret manager or environment variable, never in Git, browser code, or logs. Revoke compromised or unused keys promptly.

## Password changes

- Users can change passwords from the Account Security page after verifying the current password and confirming a new password of at least 12 characters.
- When MFA is enabled, a valid current authenticator code is also required.
- A per-user session-version counter is incremented, invalidating existing browser sessions at their next authenticated request. Sign in again with the new password.

## Current boundaries

OAuth, API write scopes, automatic expiry notifications, administrator-enforced MFA policy, and external identity-provider integration are not implemented. MFA is optional per account in this release. A live PostgreSQL server integration test and automated backup/restore workflow remain future work.
