"""DNS-aware network inspection and DNS-pinned HTTP transport.

The transport resolves the hostname for every request, rejects mixed/private
answer sets for remote targets, and connects to the selected IP while retaining
HTTP Host and TLS SNI for the authorized hostname. Redirects remain disabled by
callers and must be revalidated before any future follow-up request.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx


def _resolve(host: str, port: int) -> list[str]:
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = sorted({item[4][0].split('%')[0] for item in records})
    if not addresses:
        raise OSError('Hostname returned no A/AAAA addresses')
    return addresses


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return ip.is_global


def resolve_target(host: str, port: int, *, allow_loopback: bool = False) -> list[str]:
    addresses = _resolve(host, port)
    parsed = [ipaddress.ip_address(item) for item in addresses]
    if allow_loopback:
        if not all(ip.is_loopback for ip in parsed):
            raise ValueError('Lab target DNS must resolve exclusively to loopback addresses')
    elif not all(_is_public(item) for item in addresses):
        raise ValueError('Remote target DNS includes a non-public address; request blocked')
    return addresses


class DNSPinnedTransport(httpx.AsyncBaseTransport):
    """Connect to the exact validated IP rather than resolving again in socket code."""
    def __init__(self, *, allow_loopback: bool, verify: bool = True):
        self.allow_loopback = allow_loopback
        self.inner = httpx.AsyncHTTPTransport(verify=verify, trust_env=False, retries=0)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        port = request.url.port or (443 if request.url.scheme == 'https' else 80)
        addresses = await asyncio.to_thread(resolve_target, host, port, allow_loopback=self.allow_loopback)
        ip = addresses[0]
        original_host = host
        default_port = (request.url.scheme == 'https' and port == 443) or (request.url.scheme == 'http' and port == 80)
        host_header = original_host if default_port else f'{original_host}:{port}'
        headers = request.headers.copy()
        headers['host'] = host_header
        extensions = dict(request.extensions)
        if request.url.scheme == 'https':
            extensions['sni_hostname'] = original_host.encode('ascii')
        pinned_url = request.url.copy_with(host=ip)
        pinned_request = httpx.Request(
            method=request.method,
            url=pinned_url,
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        response = await self.inner.handle_async_request(pinned_request)
        response.extensions['webvuln_original_url'] = str(request.url)
        response.extensions['webvuln_pinned_ip'] = ip
        response._request = request
        return response

    async def aclose(self) -> None:
        await self.inner.aclose()


def inspect_tls(host: str, port: int, addresses: list[str], timeout: float = 4.0) -> dict:
    """Collect certificate/protocol metadata through a DNS-pinned TLS socket."""
    result: dict = {'hostname': host, 'port': port, 'addresses': addresses, 'tls': 'not_tested'}
    if not addresses:
        result['tls'] = 'unavailable_no_dns'
        return result
    errors = []
    for address in addresses:
        raw = None
        wrapped = None
        try:
            raw = socket.create_connection((address, port), timeout=timeout)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            wrapped = context.wrap_socket(raw, server_hostname=host)
            der = wrapped.getpeercert(binary_form=True)
            result.update({
                'tls': 'connected',
                'negotiated_version': wrapped.version(),
                'cipher': wrapped.cipher()[0] if wrapped.cipher() else None,
                'cipher_protocol': wrapped.cipher()[1] if wrapped.cipher() else None,
                'certificate_sha256': __import__('hashlib').sha256(der).hexdigest() if der else None,
            })
            if der:
                try:
                    from cryptography import x509
                    from cryptography.hazmat.primitives import hashes
                    cert = x509.load_der_x509_certificate(der)
                    result['certificate'] = {
                        'subject': cert.subject.rfc4514_string(),
                        'issuer': cert.issuer.rfc4514_string(),
                        'serial_number': format(cert.serial_number, 'x'),
                        'not_before': cert.not_valid_before_utc.isoformat(),
                        'not_after': cert.not_valid_after_utc.isoformat(),
                        'expired': cert.not_valid_after_utc < datetime.now(timezone.utc),
                        'san_dns': cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)[:50]
                            if any(ext.oid == x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME for ext in cert.extensions) else [],
                    }
                except ImportError:
                    result['certificate_parse'] = 'cryptography dependency unavailable'
                except Exception as exc:
                    result['certificate_parse'] = f'{type(exc).__name__}: {str(exc)[:160]}'
            # Verify trust and hostname separately, still against the same pinned IP.
            try:
                raw2 = socket.create_connection((address, port), timeout=timeout)
                with ssl.create_default_context().wrap_socket(raw2, server_hostname=host):
                    result['certificate_verification'] = 'valid'
            except Exception as verify_exc:
                result['certificate_verification'] = f'failed: {type(verify_exc).__name__}: {str(verify_exc)[:160]}'
            return result
        except Exception as exc:
            errors.append(f'{address}: {type(exc).__name__}: {str(exc)[:160]}')
        finally:
            if wrapped:
                wrapped.close()
            elif raw:
                raw.close()
    result['tls'] = 'connection_failed'
    result['errors'] = errors
    return result


def inspect_target_network(url: str, *, allow_loopback: bool, timeout: float = 4.0) -> dict:
    parsed = urlsplit(url)
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    addresses = resolve_target(parsed.hostname or '', port, allow_loopback=allow_loopback)
    result = {'hostname': parsed.hostname, 'port': port, 'dns_addresses': addresses,
              'address_classification': ['loopback' if ipaddress.ip_address(a).is_loopback else 'public' for a in addresses],
              'dns_pinning': 'enabled_per_request'}
    if parsed.scheme == 'https':
        result['tls'] = inspect_tls(parsed.hostname or '', port, addresses, timeout)
    else:
        result['tls'] = {'tls': 'not_applicable_http'}
    return result
