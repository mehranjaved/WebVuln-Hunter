# Implemented Detection Rules

All rules below are passive observations from HTTP responses already fetched by the bounded GET-only crawler. No form is submitted and no attack payload is injected. A potential indicator is not a confirmed vulnerability.

| Rule ID | Observation | Severity | Confidence | Notes |
|---|---|---:|---:|---|
| `HDR-STRICT_TRANSPORT_SECURITY` | HSTS absent on HTTPS response | Low | Medium | Header absence only; HTTP response excluded |
| `HDR-CONTENT_SECURITY_POLICY` | CSP absent | Medium | Medium | Does not prove exploitable XSS |
| `HDR-X_CONTENT_TYPE_OPTIONS` | nosniff absent | Low | High | Configuration observation |
| `HDR-REFERRER_POLICY` | Referrer-Policy absent | Low | High | Configuration observation |
| `HDR-X_FRAME_OPTIONS` | Legacy frame header absent | Low | Medium | CSP `frame-ancestors` suppresses this observation |
| `COOKIE-ATTRIBUTES` | Set-Cookie missing recommended attributes | Medium | High | Cookie values are redacted; contextual review required |
| `CORS-WILDCARD-CREDENTIALS` | Wildcard ACAO with credentials true | Medium | High | Browser behavior and response context still matter |
| `INFO-SERVER-BANNER` | Server response banner present | Informational | High | Version is not inferred |
| `INJ-DB-ERROR-DISCLOSURE` | Recognizable database error signature | Medium | Medium | Database error disclosure only; not proof of SQLi |
| `XSS-REFLECTED-INPUT-UNESCAPED` | Existing metacharacter-bearing query value reflected verbatim | Medium | Low | Passive indicator; no payload injected; parameter values omitted from evidence |
| `CSRF-STATE-CHANGING-FORM-NO-TOKEN` | POST/PUT/PATCH/DELETE form lacks recognizable hidden token | Medium | Low | Other defenses may exist; no form submitted |

The scanner also records HTTP status, page title, content type, robots.txt, sitemap.xml, network/TLS metadata, and bounded same-origin URL inventory.

## Explicitly not implemented

Confirmed SQL injection, stored/reflected XSS execution, CSRF exploit validation, IDOR/access-control differential testing, authentication brute-force or bypass checks, file-upload exploitation, dependency CVE matching, and SSRF exploit tests are not implemented. These require dedicated isolated labs, explicit opt-in, test accounts, and per-check safety policies.
