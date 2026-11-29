import ipaddress, socket
from urllib.parse import urlparse
from fastapi import HTTPException
from app.core.config import settings


def validate_target_url(url: str, lab_mode: bool, authorization_ref: str):
    try:
        p=urlparse(url)
        port=p.port
    except ValueError:
        raise HTTPException(400, 'Target URL contains an invalid host or port')
    if p.scheme not in ('http','https') or not p.hostname or p.username or p.password or p.query or p.fragment:
        raise HTTPException(400, 'Target must be an HTTP(S) URL without embedded credentials, query, or fragment')
    host=p.hostname.lower().rstrip('.')
    try:
        addresses={ipaddress.ip_address(host)} if _is_ip(host) else {ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host, port or (443 if p.scheme=='https' else 80), type=socket.SOCK_STREAM)}
    except (OSError, ValueError): raise HTTPException(400, 'Target hostname could not be safely resolved')
    loopback=all(x.is_loopback for x in addresses)
    if not (lab_mode and loopback) and port not in (None,80,443,8000,8080,8443):
        raise HTTPException(400, 'Target port is not in the permitted remote assessment port set')
    if lab_mode and not loopback:
        raise HTTPException(403, 'Lab mode only permits localhost/loopback targets')
    if not lab_mode:
        if not settings.allow_remote_targets or not authorization_ref.strip():
            raise HTTPException(403, 'Remote assessment is disabled or authorization reference is missing')
        if not all(x.is_global for x in addresses):
            raise HTTPException(403, 'Remote targets resolving to non-public addresses are blocked')
    return p


def validate_target_metadata(name: str, owner: str, authorization_ref: str,
                             scope_paths: str, excluded_paths: str):
    """Validate bounded target metadata and path-only scope declarations."""
    name = (name or '').strip()
    owner = (owner or '').strip()
    authorization_ref = (authorization_ref or '').strip()
    scope_paths = (scope_paths or '/').strip() or '/'
    excluded_paths = (excluded_paths or '').strip()

    if not name or len(name) > 120:
        raise HTTPException(400, 'Target name must contain 1-120 characters')
    if not owner or len(owner) > 160:
        raise HTTPException(400, 'Target owner must contain 1-160 characters')
    if len(authorization_ref) > 300:
        raise HTTPException(400, 'Authorization reference must be no longer than 300 characters')
    if len(scope_paths) > 4000 or len(excluded_paths) > 4000:
        raise HTTPException(400, 'Scope and exclusion declarations must be no longer than 4000 characters')

    for label, declaration in (('scope', scope_paths), ('excluded path', excluded_paths)):
        for raw in declaration.splitlines():
            pattern = raw.strip()
            if not pattern:
                continue
            if (not pattern.startswith('/') or pattern.startswith('//') or '://' in pattern or '?' in pattern
                    or '#' in pattern or '\\\\' in pattern or '\\x00' in pattern):
                raise HTTPException(400, f'Each {label} pattern must be a local URL path beginning with /')

    return {
        'name': name,
        'owner': owner,
        'authorization_ref': authorization_ref,
        'scope_paths': scope_paths,
        'excluded_paths': excluded_paths,
    }

def _is_ip(host):
    try: ipaddress.ip_address(host); return True
    except ValueError: return False

def path_in_scope(path: str, scope_text: str, excluded_text: str='') -> bool:
    import fnmatch
    scopes=[x.strip() for x in scope_text.splitlines() if x.strip()] or ['/']
    excluded=[x.strip() for x in excluded_text.splitlines() if x.strip()]
    if any(fnmatch.fnmatch(path, pat) for pat in excluded): return False
    return any(fnmatch.fnmatch(path, pat) or path == pat or path.startswith(pat.rstrip('/')+'/') or pat=='/' for pat in scopes)
