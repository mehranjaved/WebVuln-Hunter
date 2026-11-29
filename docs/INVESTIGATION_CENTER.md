# Finding Investigation Center (v0.5.0)

Each finding now supports:

- Analyst notes with author and UTC timestamp.
- Retest records: `Passed`, `Failed`, or `Inconclusive`.
- Status transitions on retest: Passed -> `Retested`; Failed -> `Remediation Required`; Inconclusive leaves the current status unchanged.
- Evidence-explained framework mappings for OWASP and MITRE ATT&CK. The application does not automatically assert a mapping.
- CVSS v4.0 vector syntax validation, canonicalization, and source/provenance storage.
- Authenticated JSON endpoint: `GET /api/v1/findings/{finding_id}/investigation`.

All write actions require an authenticated session and CSRF token. Text is rendered through Jinja autoescaping. Notes and mapping explanations are length-limited.

## CVSS limitation

The current implementation validates vector syntax and stores the source note. It deliberately leaves `cvss_score` unset. A validated vector is not the same as a computed score. Integrate and independently test a verified CVSS v4.0 scoring implementation before displaying a numeric CVSS score.
