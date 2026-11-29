import hashlib, hmac, secrets
from fastapi import Request, HTTPException, status
from starlette.middleware.sessions import SessionMiddleware

_ITERATIONS = 310_000

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, _ITERATIONS)
    return f'pbkdf2_sha256${_ITERATIONS}${salt.hex()}${digest.hex()}'

def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, iterations, salt_hex, digest_hex = encoded.split('$')
        if scheme != 'pbkdf2_sha256': return False
        candidate = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt_hex), int(iterations)).hex()
        return hmac.compare_digest(candidate, digest_hex)
    except (ValueError, TypeError): return False

def csrf_token(request: Request) -> str:
    token = request.session.get('csrf')
    if not token:
        token = secrets.token_urlsafe(32); request.session['csrf'] = token
    return token

def require_csrf(request: Request, token: str | None):
    expected = request.session.get('csrf', '')
    if not token or not expected or not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=403, detail='CSRF validation failed')

def current_user(request: Request):
    user = request.session.get('user')
    if not user: raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail='Authentication required')
    return user
