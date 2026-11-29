import re
import sqlite3
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient
from app.main import app
from app.core.database import SessionLocal
from app.core.security import hash_password
from app.models import User, ApiKey
from tools.db_maintenance import backup, restore, integrity

PASSWORD = 'V08-ExistingPassword!2026'
NEW_PASSWORD = 'V08-NewPassword!2026'

def csrf(client, path):
    response = client.get(path)
    assert response.status_code == 200
    return re.search(r'name="csrf" value="([^"]+)"', response.text).group(1)

def ensure_user(username):
    with SessionLocal() as db:
        user = db.query(User).filter_by(username=username).first()
        if not user:
            user = User(username=username, password_hash=hash_password(PASSWORD), role='viewer', is_active=True)
            db.add(user)
        else:
            user.password_hash = hash_password(PASSWORD)
            user.role = 'viewer'; user.is_active = True; user.mfa_enabled = False
            user.session_version = 0
        db.commit()

def login(client, username):
    token = csrf(client, '/login')
    return client.post('/login', data={'username': username, 'password': PASSWORD, 'csrf': token}, follow_redirects=False)

def test_password_change_invalidates_other_sessions():
    username = 'v08_password_user'; ensure_user(username)
    with TestClient(app) as first, TestClient(app) as second:
        assert login(first, username).status_code == 303
        assert login(second, username).status_code == 303
        token = csrf(first, '/account/security')
        response = first.post('/account/password', data={
            'current_password': PASSWORD, 'new_password': NEW_PASSWORD,
            'confirm_password': NEW_PASSWORD, 'csrf': token,
        }, follow_redirects=False)
        assert response.status_code == 303 and response.headers['location'] == '/login'
        assert second.get('/account/security').status_code == 401
        with SessionLocal() as db:
            user = db.query(User).filter_by(username=username).one()
            assert user.session_version == 1

def test_api_key_expiration_is_enforced():
    username = 'v08_expiry_user'; ensure_user(username)
    with TestClient(app) as client:
        assert login(client, username).status_code == 303
        token = csrf(client, '/account/security')
        response = client.post('/account/api-keys', data={'name':'expires soon','expiry_days':'30','csrf':token}, follow_redirects=False)
        assert response.status_code == 200
        match = re.search(r'(wvh_[A-Za-z0-9_-]+)', response.text)
        assert match
        raw = match.group(1)
        with SessionLocal() as db:
            key = db.query(ApiKey).filter_by(prefix=raw[:12]).one()
            assert key.expires_at is not None
            key.expires_at = datetime.now(timezone.utc) - timedelta(days=1)
            db.commit()
        assert client.get('/api/v1/dashboard', headers={'Authorization':f'Bearer {raw}'}).status_code == 401

def test_sqlite_backup_restore_and_pre_restore_safety_copy(tmp_path):
    live = tmp_path / 'live.db'; saved = tmp_path / 'saved.db'
    with sqlite3.connect(live) as db:
        db.execute('CREATE TABLE sample (value TEXT)')
        db.execute("INSERT INTO sample VALUES ('before')")
    backup(live, saved); integrity(saved)
    with sqlite3.connect(live) as db:
        db.execute("UPDATE sample SET value='after'")
    safety = restore(saved, live)
    assert safety and safety.exists()
    with sqlite3.connect(live) as db:
        assert db.execute('SELECT value FROM sample').fetchone()[0] == 'before'
    integrity(live); integrity(safety)

def test_postgresql_url_normalization():
    from app.core.database import normalize_database_url
    assert normalize_database_url('postgres://u:p@host/db') == 'postgresql+psycopg://u:p@host/db'
    assert normalize_database_url('postgresql://u:p@host/db') == 'postgresql+psycopg://u:p@host/db'
    assert normalize_database_url('sqlite:///./test.db') == 'sqlite:///./test.db'

def test_password_change_requires_mfa_when_enabled():
    from app.services.mfa import new_totp_secret, encrypt_secret, totp_code
    from app.core.config import settings
    username = 'v08_mfa_password_user'; ensure_user(username)
    secret = new_totp_secret()
    with SessionLocal() as db:
        user = db.query(User).filter_by(username=username).one()
        user.mfa_enabled = True
        user.mfa_secret_encrypted = encrypt_secret(secret, settings.secret_key)
        db.commit()
    with TestClient(app) as client:
        token = csrf(client, '/login')
        response = client.post('/login', data={'username':username,'password':PASSWORD,'csrf':token}, follow_redirects=False)
        assert response.status_code == 303 and response.headers['location'] == '/login/mfa'
        token = csrf(client, '/login/mfa')
        response = client.post('/login/mfa', data={'code':totp_code(secret),'csrf':token}, follow_redirects=False)
        assert response.status_code == 303
        token = csrf(client, '/account/security')
        payload = {'current_password':PASSWORD,'new_password':NEW_PASSWORD,'confirm_password':NEW_PASSWORD,'csrf':token}
        assert client.post('/account/password', data=payload).status_code == 403
        payload['mfa_code'] = totp_code(secret)
        assert client.post('/account/password', data=payload, follow_redirects=False).status_code == 303
