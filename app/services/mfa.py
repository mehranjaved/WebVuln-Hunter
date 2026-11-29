"""RFC 6238 TOTP helpers and authenticated secret encryption."""
import base64, hashlib, hmac, secrets, struct, time
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')


def totp_code(secret: str, at: int | None = None, step: int = 30) -> str:
    raw = base64.b32decode(secret + '=' * ((8 - len(secret) % 8) % 8), casefold=True)
    counter = int((time.time() if at is None else at) // step)
    digest = hmac.new(raw, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0f
    value = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7fffffff
    return f'{value % 1_000_000:06d}'


def verify_totp(secret: str, code: str, at: int | None = None, window: int = 1) -> bool:
    if not code or len(code) != 6 or not code.isdigit():
        return False
    current = int(time.time() if at is None else at)
    return any(hmac.compare_digest(totp_code(secret, current + delta * 30), code) for delta in range(-window, window + 1))


def _fernet(secret_key: str) -> Fernet:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'webvuln-hunter-mfa-v1').derive(secret_key.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_secret(secret: str, secret_key: str) -> str:
    return _fernet(secret_key).encrypt(secret.encode()).decode()


def decrypt_secret(ciphertext: str, secret_key: str) -> str:
    try:
        return _fernet(secret_key).decrypt(ciphertext.encode()).decode()
    except (InvalidToken, ValueError) as exc:
        raise ValueError('MFA secret cannot be decrypted with the current SECRET_KEY') from exc


def generate_recovery_codes(count: int = 8) -> list[str]:
    return [secrets.token_hex(10).upper() for _ in range(count)]


def recovery_digest(code: str) -> str:
    return hashlib.sha256(code.replace('-', '').strip().upper().encode()).hexdigest()
