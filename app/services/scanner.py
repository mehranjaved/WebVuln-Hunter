import asyncio, ssl, socket, re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
import httpx
from sqlalchemy.orm import Session
from app.core.config import settings
from app.models import Assessment, Finding, Evidence, Target
from app.services.evidence import store_evidence, redact
from app.services.risk import calculate_risk
from app.services.scope import path_in_scope
from app.services.crawler import crawl_inventory
from app.services.network import DNSPinnedTransport, inspect_target_network
from app.services.detections import analyze_passive_response

SECURITY_HEADERS={
 'Strict-Transport-Security':('Missing HSTS','Low','Medium','Enable HSTS on HTTPS hosts after confirming all subdomains support HTTPS.'),
 'Content-Security-Policy':('Missing Content Security Policy','Medium','Medium','Deploy a restrictive Content-Security-Policy and test it in report-only mode first.'),
 'X-Content-Type-Options':('Missing nosniff header','Low','High','Set X-Content-Type-Options: nosniff.'),
 'Referrer-Policy':('Missing Referrer-Policy','Low','High','Set a privacy-preserving Referrer-Policy such as strict-origin-when-cross-origin.'),
 'X-Frame-Options':('Missing clickjacking protection header','Low','Medium','Use frame-ancestors in CSP; optionally add X-Frame-Options for legacy clients.')}

def add_finding(db, assessment, target, rule, title, category, severity, confidence, endpoint, description, observation, remediation, impact):
    # Persist the same redacted observation in both the finding and evidence
    # record so UI/API/report paths cannot bypass evidence redaction.
    safe_observation = redact(str(observation))[:100_000]
    f=Finding(assessment_id=assessment.id,rule_id=rule,title=title,category=category,severity=severity,confidence=confidence,status='New',endpoint=endpoint,description=description,observation=safe_observation,evidence=safe_observation,remediation=remediation,impact=impact,risk_score=calculate_risk(severity,confidence))
    db.add(f); db.flush(); store_evidence(db,assessment.id,'http_observation',safe_observation,f.id)
    return f

def _checkpoint(db: Session, assessment: Assessment, progress: int, message: str):
    db.refresh(assessment)
    if assessment.cancel_requested:
        assessment.status='cancelled'; assessment.progress_message='Cancelled by analyst'; assessment.completed_at=datetime.now(timezone.utc); db.commit()
        return False
    assessment.progress=max(0,min(100,progress)); assessment.progress_message=message; db.commit()
    return True

async def run_assessment(db: Session, assessment: Assessment, target: Target):
    assessment.status='running'; assessment.progress=1; assessment.progress_message='Preparing authorized passive assessment'; db.commit()
    base=target.base_url.rstrip('/')+'/'
    try:
        network_info = await asyncio.to_thread(inspect_target_network, target.base_url, allow_loopback=target.lab_mode, timeout=min(settings.request_timeout, 4.0))
        store_evidence(db, assessment.id, 'network_dns_tls', __import__('json').dumps(network_info, indent=2, sort_keys=True))
        tls_info = network_info.get('tls', {})
        tls_endpoint = target.base_url
        if tls_info.get('tls') == 'connected':
            verification = tls_info.get('certificate_verification', '')
            cert = tls_info.get('certificate', {})
            if verification != 'valid':
                add_finding(db, assessment, target, 'TLS-CERT-VERIFY', 'TLS certificate verification failed', 'Cryptographic Failures', 'Medium', 'High', tls_endpoint,
                    'The TLS certificate could not be validated for trust and hostname.', verification,
                    'Install a certificate issued by a trusted CA, ensure the SAN matches the target hostname, and renew expired certificates.',
                    'Users may receive browser warnings or be exposed to interception if they ignore certificate errors.')
            if cert.get('expired') is True:
                add_finding(db, assessment, target, 'TLS-CERT-EXPIRED', 'TLS certificate is expired', 'Cryptographic Failures', 'Medium', 'High', tls_endpoint,
                    'The observed TLS certificate is past its not-after date.', f"Certificate not-after: {cert.get('not_after')}",
                    'Renew the certificate and deploy the replacement before the expiry date.',
                    'Expired certificates break trust validation and can cause service disruption.')
            protocol = tls_info.get('negotiated_version', '')
            if protocol in ('TLSv1', 'TLSv1.1', 'SSLv3'):
                add_finding(db, assessment, target, 'TLS-LEGACY-PROTOCOL', 'Legacy TLS protocol negotiated', 'Cryptographic Failures', 'Medium', 'High', tls_endpoint,
                    'The server negotiated a deprecated TLS protocol.', f'Negotiated protocol: {protocol}',
                    'Disable SSLv3, TLS 1.0 and TLS 1.1; require TLS 1.2 or TLS 1.3.',
                    'Legacy protocols may lack modern cryptographic protections.')
            cipher = tls_info.get('cipher', '') or ''
            if any(token in cipher.upper() for token in ('RC4', '3DES', 'DES-', 'NULL', 'EXPORT', 'ANON')):
                add_finding(db, assessment, target, 'TLS-WEAK-CIPHER', 'Potentially weak TLS cipher negotiated', 'Cryptographic Failures', 'Medium', 'Medium', tls_endpoint,
                    'The TLS handshake negotiated a cipher from a legacy or weak cipher family.', f'Negotiated cipher: {cipher}',
                    'Remove legacy and weak cipher suites; prefer modern AEAD suites such as AES-GCM or ChaCha20-Poly1305.',
                    'Weak cipher suites can reduce confidentiality and integrity protections.')
        async with httpx.AsyncClient(transport=DNSPinnedTransport(allow_loopback=target.lab_mode, verify=True), timeout=settings.request_timeout, follow_redirects=False, trust_env=False, headers={'User-Agent':'WebVulnHunter/1.0 (authorized passive assessment)'}) as client:
            if not _checkpoint(db,assessment,8,'DNS validated and pinned; requesting target root page'): return
            response=await client.get(base)
            original_url=response.extensions.get('webvuln_original_url')
            if original_url:
                endpoint=original_url
            endpoint=str(response.url)
            store_evidence(db,assessment.id,'response_metadata',f'Status: {response.status_code}\nURL: {endpoint}\nHeaders:\n'+'\n'.join(f'{k}: {v}' for k,v in response.headers.items()))
            if not _checkpoint(db,assessment,28,'Analyzing HTTP security headers'): return
            for header,(title,severity,confidence,fix) in SECURITY_HEADERS.items():
                csp=response.headers.get('content-security-policy','').lower()
                has_frame_ancestors='frame-ancestors' in csp
                missing=(header.lower() not in {x.lower() for x in response.headers})
                if header=='X-Frame-Options' and has_frame_ancestors: missing=False
                if missing and (header!='Strict-Transport-Security' or response.url.scheme=='https'):
                    add_finding(db,assessment,target,'HDR-'+header.upper().replace('-','_'),title,'Security Misconfiguration',severity,confidence,endpoint,f'The response does not include {header}.',f'HTTP {response.status_code}; response header {header} absent.',fix,'Missing browser security controls can increase exposure to common web attacks.')
            if not _checkpoint(db,assessment,48,'Checking passive information disclosure indicators'): return
            # Passive OWASP-adjacent rules inspect only the response already fetched.
            # No payloads are injected and no forms are submitted.
            for detection in analyze_passive_response(endpoint, response.text[:500000], response.headers.get('content-type', '')):
                add_finding(db, assessment, target, detection['rule_id'], detection['title'],
                    detection['category'], detection['severity'], detection['confidence'], endpoint,
                    detection['description'], detection['observation'], detection['remediation'], detection['impact'])

            server=response.headers.get('server')
            if server:
                add_finding(db,assessment,target,'INFO-SERVER-BANNER','Server banner disclosure','Information Disclosure','Informational','High',endpoint,'The server response exposes a Server header.',f'Server: {server}','Reduce unnecessary server banner detail.','Detailed version banners can help attackers fingerprint infrastructure.')
            if not _checkpoint(db,assessment,62,'Reviewing cookies and cross-origin policy'): return
            for cookie in response.headers.get_list('set-cookie'):
                low=cookie.lower(); issues=[]
                if 'httponly' not in low: issues.append('HttpOnly')
                if 'secure' not in low and response.url.scheme=='https': issues.append('Secure')
                if 'samesite' not in low: issues.append('SameSite')
                if issues:
                    add_finding(db,assessment,target,'COOKIE-ATTRIBUTES','Cookie missing security attributes','Session Management','Medium','High',endpoint,'A Set-Cookie response omits one or more recommended security attributes.',f'Cookie attributes missing: {", ".join(issues)}. Cookie value redacted.','Set HttpOnly, Secure (for HTTPS), and an appropriate SameSite policy.','Weak cookie attributes can increase session theft or cross-site request risks.')
            cors=response.headers.get('access-control-allow-origin')
            if cors=='*' and response.headers.get('access-control-allow-credentials','').lower()=='true':
                add_finding(db,assessment,target,'CORS-WILDCARD-CREDENTIALS','Potentially unsafe CORS policy','Security Misconfiguration','Medium','High',endpoint,'The response combines wildcard origin with credential allowance.',f'Access-Control-Allow-Origin: {cors}; Access-Control-Allow-Credentials: true','Use an explicit allowlist of trusted origins and avoid credentialed wildcard policies.','Overly broad cross-origin access can expose sensitive responses.')
            if not _checkpoint(db,assessment,76,'Inspecting robots.txt and sitemap'): return
            robots_url=urljoin(base,'robots.txt')
            if path_in_scope(urlparse(robots_url).path,target.scope_paths,target.excluded_paths):
                robots=await client.get(robots_url)
            else:
                robots=None
            if robots is not None and robots.status_code==200:
                body=robots.text[:12000]
                store_evidence(db,assessment.id,'robots_txt',f'Status: {robots.status_code}\n{body}')
            # Do not crawl links or submit forms. Sitemap is fetched only as a single passive document.
            sitemap_url=urljoin(base,'sitemap.xml')
            if path_in_scope(urlparse(sitemap_url).path,target.scope_paths,target.excluded_paths):
                sitemap=await client.get(sitemap_url)
            else:
                sitemap=None
            if sitemap is not None and sitemap.status_code==200: store_evidence(db,assessment.id,'sitemap',f'Status: {sitemap.status_code}\n{sitemap.text[:12000]}')
            if not _checkpoint(db,assessment,86,'Building bounded in-scope URL inventory'): return
            inventory=await crawl_inventory(client,base,response,target.scope_paths,target.excluded_paths,settings.max_pages)
            # Apply passive rules to discovered in-scope HTML pages as well as the root.
            # The crawler only issues bounded GETs; it never submits discovered forms.
            for page in inventory:
                if page.get('url') == endpoint or not page.get('_body_excerpt'):
                    continue
                for detection in analyze_passive_response(page['url'], page['_body_excerpt'], page.get('content_type', '')):
                    add_finding(db, assessment, target, detection['rule_id'], detection['title'],
                        detection['category'], detection['severity'], detection['confidence'], page['url'],
                        detection['description'], detection['observation'], detection['remediation'], detection['impact'])
            store_evidence(db,assessment.id,'url_inventory','\n'.join(f"{x['status']} | {x['url']} | {x.get('title','')} | {x.get('content_type','')}" for x in inventory))
            if not _checkpoint(db,assessment,95,'Recording page inventory and evidence'): return
            title=''
            match=re.search(r'<title[^>]*>(.*?)</title>',response.text[:200000],re.I|re.S)
            if match: title=re.sub(r'\s+',' ',match.group(1)).strip()[:200]
            store_evidence(db,assessment.id,'page_inventory',f'URL: {endpoint}\nStatus: {response.status_code}\nTitle: {title}\nContent-Type: {response.headers.get("content-type","")}\nPages inventoried: {len(inventory)}')
        db.commit(); db.refresh(assessment)
        if assessment.cancel_requested:
            assessment.status='cancelled'; assessment.progress_message='Cancelled by analyst'
        else:
            assessment.status='completed'; assessment.progress=100; assessment.progress_message='Assessment completed'
        assessment.completed_at=datetime.now(timezone.utc); db.commit()
    except Exception as exc:
        db.rollback(); assessment=db.get(Assessment,assessment.id); assessment.status='failed'; assessment.error=f'{type(exc).__name__}: {redact(str(exc))[:500]}'; assessment.progress_message='Assessment failed'; assessment.completed_at=datetime.now(timezone.utc); db.commit()
