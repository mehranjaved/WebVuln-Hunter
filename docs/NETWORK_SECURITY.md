# Network Security and Reconnaissance (v0.3.0)

## Implemented

- A/AAAA address collection through the system resolver.
- Rejection of mixed or non-global DNS answers for remote assessment targets; each resolved address must satisfy Python's global-address classification, including rejection of shared-address, documentation and link-local ranges.
- Lab mode requires every resolved address to be loopback.
- A DNS-pinned HTTPX transport resolves each request hostname immediately before connection, validates the complete answer set, and connects to the selected validated IP instead of allowing the HTTP socket layer to resolve the name again.
- The original HTTP `Host` header and TLS SNI hostname are retained while connecting to the pinned address.
- HTTP redirects remain disabled. A redirect is evidence only; it is not followed automatically.
- TLS metadata collection: negotiated protocol, cipher, certificate SHA-256, subject, issuer, serial, validity dates, SAN DNS names, and a separate trust/hostname verification result.
- Findings are created for certificate verification failures, expired certificates, deprecated negotiated TLS protocols, and selected weak cipher families.

## Important limitations

- DNS answers are checked per request, but this is not a substitute for a hardened outbound network boundary. Run the application in a restricted container/VM with egress controls.
- The scanner does not follow redirects, resolve arbitrary subresources, submit forms, or perform active exploit payload testing.
- Certificate verification failures are observations. A local self-signed training certificate can produce an expected finding; interpret it in the context of the lab.
- Cipher classification is deliberately conservative and does not constitute a complete cryptographic configuration audit. A single negotiated cipher does not enumerate every server-supported suite.
- DNS records are observed resolver answers, not authoritative zone enumeration. No brute-force subdomain discovery is performed.
- TLS inspection is performed only for HTTPS targets. HTTP targets record TLS as not applicable.

## Operational guidance

1. Use a dedicated virtual environment.
2. Keep `ALLOW_REMOTE_TARGETS=false` unless there is written authorization and a controlled egress environment.
3. For authorized remote work, restrict outbound traffic at the host/container firewall to the approved destination IP ranges and ports.
4. Never run this service as root or expose its management interface to the public internet.
5. Preserve the network evidence with the assessment report; do not treat a clean passive scan as proof that an application is secure.
