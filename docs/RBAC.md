# Role-Based Access Control

WebVuln Hunter v0.6.0 provides three application roles:

| Role | Read access | Assessment and finding changes | User administration / audit viewer |
|---|---|---|---|
| Admin | Yes | Yes | Yes |
| Analyst | Yes | Yes | No |
| Viewer | Yes | No | No |

## Enforcement

- The application reloads the account from the database on each authenticated request. Role changes and account disablement therefore apply to an already-open session on its next request.
- Disabled or deleted accounts are rejected and their session is cleared.
- Mutating target, assessment, and finding routes require Admin or Analyst.
- User creation, role changes, and audit-log viewing require Admin.
- New accounts require a 12-character minimum password and are stored using the existing PBKDF2 password hashing helper.
- The last active administrator cannot be demoted or disabled. An administrator cannot demote or disable their own account through this UI.
- User creation and account changes are written to the audit log. Passwords are never included in audit details.

## Current limitations

- There is no self-service password change/reset flow yet. Admin-created credentials must be delivered securely out of band.
- MFA, recovery codes, API keys, granular per-target permissions, and immutable external audit storage are not implemented.
- This is application-level RBAC, not a replacement for operating-system, database, reverse-proxy, or network access controls.
