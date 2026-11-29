import asyncio
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from app.services.network import DNSPinnedTransport, resolve_target, inspect_target_network


def test_remote_dns_rejects_private_or_mixed_answer_sets(monkeypatch):
    def fake_getaddrinfo(host, port, type):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', port)),
        ]
    monkeypatch.setattr(socket, 'getaddrinfo', fake_getaddrinfo)
    with pytest.raises(ValueError, match='non-public'):
        resolve_target('attacker-controlled.example', 443, allow_loopback=False)
    with pytest.raises(ValueError, match='exclusively to loopback'):
        resolve_target('mixed.example', 443, allow_loopback=True)


def test_lab_dns_must_be_loopback(monkeypatch):
    def fake_getaddrinfo(host, port, type):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', port))]
    monkeypatch.setattr(socket, 'getaddrinfo', fake_getaddrinfo)
    assert resolve_target('lab.local', 80, allow_loopback=True) == ['127.0.0.1']


def test_dns_pinned_transport_keeps_original_host_and_reaches_loopback():
    seen = {}
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen['host'] = self.headers.get('Host')
            seen['path'] = self.path
            self.send_response(200); self.end_headers(); self.wfile.write(b'pinned-ok')
        def log_message(self, *args): pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    async def run():
        transport = DNSPinnedTransport(allow_loopback=True)
        async with httpx.AsyncClient(transport=transport, follow_redirects=False) as client:
            response = await client.get(f'http://localhost:{server.server_port}/check')
            return response
    try:
        response = asyncio.run(run())
        assert response.status_code == 200
        assert response.text == 'pinned-ok'
        assert response.url.host == 'localhost'
        assert seen['host'] == f'localhost:{server.server_port}'
        assert seen['path'] == '/check'
        assert response.extensions['webvuln_pinned_ip'] in ('127.0.0.1', '::1')
    finally:
        server.shutdown(); thread.join(timeout=2); server.server_close()


def test_network_inspection_records_loopback_dns():
    info = inspect_target_network('http://127.0.0.1:8080', allow_loopback=True)
    assert info['dns_addresses'] == ['127.0.0.1']
    assert info['address_classification'] == ['loopback']
    assert info['dns_pinning'] == 'enabled_per_request'
    assert info['tls']['tls'] == 'not_applicable_http'


def test_tls_inspection_parses_certificate_and_reports_untrusted_cert(tmp_path):
    import datetime
    import ipaddress
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from app.services.network import inspect_tls

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
        .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / 'cert.pem', tmp_path / 'key.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen(4); listener.settimeout(4)
    port = listener.getsockname()[1]
    def serve():
        for _ in range(2):
            try:
                conn, _ = listener.accept()
                try:
                    with context.wrap_socket(conn, server_side=True):
                        pass
                except ssl.SSLError:
                    pass
            except socket.timeout:
                break
        listener.close()
    thread = threading.Thread(target=serve, daemon=True); thread.start()
    try:
        result = inspect_tls('localhost', port, ['127.0.0.1'], timeout=3)
        assert result['tls'] == 'connected'
        assert result['certificate']['subject'] == 'CN=localhost'
        assert 'localhost' in result['certificate']['san_dns']
        assert result['certificate']['expired'] is False
        assert result['certificate_verification'].startswith('failed:')
        assert result['negotiated_version'] in ('TLSv1.2', 'TLSv1.3')
        assert len(result['certificate_sha256']) == 64
    finally:
        thread.join(timeout=5)


def test_passive_web_detection_rules_are_non_destructive_and_redact_values():
    from app.services.detections import analyze_passive_response

    html = '''<html><body>
      <form method="POST" action="/transfer"><input name="amount" value="1"></form>
      <p>Search: <tag>marker</p>
      <pre>ORA-00933: SQL command not properly ended</pre>
    </body></html>'''
    findings = analyze_passive_response('http://localhost/search?q=%3Ctag%3Emarker', html, 'text/html')
    rules = {item['rule_id'] for item in findings}
    assert 'CSRF-STATE-CHANGING-FORM-NO-TOKEN' in rules
    assert 'XSS-REFLECTED-INPUT-UNESCAPED' in rules
    assert 'INJ-DB-ERROR-DISCLOSURE' in rules
    assert all('marker' not in item['observation'] for item in findings)


def test_csrf_form_with_recognized_hidden_token_is_not_flagged():
    from app.services.detections import analyze_passive_response
    html = '<form method="post"><input type="hidden" name="csrf_token" value="redacted"></form>'
    findings = analyze_passive_response('http://localhost/form', html, 'text/html')
    assert not any(item['rule_id'] == 'CSRF-STATE-CHANGING-FORM-NO-TOKEN' for item in findings)


def test_plain_text_response_does_not_run_html_rules():
    from app.services.detections import analyze_passive_response
    findings = analyze_passive_response('http://localhost/?q=%3Cscript%3E', '<script>hi</script>', 'text/plain')
    assert not any(item['rule_id'].startswith(('XSS-', 'CSRF-')) for item in findings)



@pytest.mark.parametrize('address', ['100.64.0.1', '192.0.2.1', '169.254.10.20'])
def test_remote_dns_rejects_non_global_special_ranges(monkeypatch, address):
    def fake_getaddrinfo(host, port, type):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, port))]
    monkeypatch.setattr(socket, 'getaddrinfo', fake_getaddrinfo)
    with pytest.raises(ValueError, match='non-public'):
        resolve_target('special-range.example', 443, allow_loopback=False)
