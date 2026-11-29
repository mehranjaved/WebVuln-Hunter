import re, time
from fastapi.testclient import TestClient
from app.main import app
from app.core.database import SessionLocal
from app.core.security import hash_password
from app.models import User, ApiKey, RecoveryCode
from app.services.mfa import new_totp_secret, totp_code, verify_totp, encrypt_secret, decrypt_secret, recovery_digest
from app.core.config import settings

PASSWORD='MfaUserPassword!2026'

def csrf(client, path):
    response=client.get(path)
    assert response.status_code == 200
    return re.search(r'name="csrf" value="([^"]+)"',response.text).group(1)

def test_totp_and_encrypted_secret_round_trip():
    # RFC 6238 SHA-1 test vector at Unix time 59.
    assert totp_code('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',at=59)=='287082'
    secret=new_totp_secret()
    code=totp_code(secret,at=1_700_000_000)
    assert verify_totp(secret,code,at=1_700_000_000)
    assert not verify_totp(secret,'000000',at=1_700_000_000)
    encrypted=encrypt_secret(secret,settings.secret_key)
    assert secret not in encrypted
    assert decrypt_secret(encrypted,settings.secret_key)==secret

def test_mfa_login_and_one_time_recovery_code():
    secret=new_totp_secret(); recovery='A1B2C3D4E5'
    with SessionLocal() as db:
        user=db.query(User).filter_by(username='mfa_test_user').first()
        if not user:
            user=User(username='mfa_test_user',password_hash=hash_password(PASSWORD),role='viewer',is_active=True)
            db.add(user); db.flush()
        user.password_hash=hash_password(PASSWORD); user.is_active=True; user.mfa_enabled=True
        user.mfa_secret_encrypted=encrypt_secret(secret,settings.secret_key)
        db.query(RecoveryCode).filter_by(user_id=user.id).delete()
        db.add(RecoveryCode(user_id=user.id,code_hash=recovery_digest(recovery))); db.commit()
    with TestClient(app) as client:
        token=csrf(client,'/login')
        response=client.post('/login',data={'username':'mfa_test_user','password':PASSWORD,'csrf':token},follow_redirects=False)
        assert response.status_code==303 and response.headers['location']=='/login/mfa'
        mfa_token=csrf(client,'/login/mfa')
        response=client.post('/login/mfa',data={'code':recovery,'csrf':mfa_token},follow_redirects=False)
        assert response.status_code==303 and response.headers['location']=='/'
        security_page=client.get('/account/security')
        assert security_page.status_code==200
        assert security_page.headers.get('cache-control') == 'no-store'
    with SessionLocal() as db:
        row=db.query(RecoveryCode).filter_by(code_hash=recovery_digest(recovery)).one()
        assert row.used_at is not None

def test_api_key_is_read_only_and_revocation_takes_effect():
    with SessionLocal() as db:
        user=db.query(User).filter_by(username='api_key_test_user').first()
        if not user:
            user=User(username='api_key_test_user',password_hash=hash_password(PASSWORD),role='viewer',is_active=True)
            db.add(user); db.commit()
        else:
            user.password_hash=hash_password(PASSWORD); user.role='viewer'; user.is_active=True; user.mfa_enabled=False; db.commit()
    with TestClient(app) as client:
        token=csrf(client,'/login')
        response=client.post('/login',data={'username':'api_key_test_user','password':PASSWORD,'csrf':token},follow_redirects=False)
        assert response.status_code==303
        token=csrf(client,'/account/security')
        response=client.post('/account/api-keys',data={'name':'test integration','csrf':token},follow_redirects=False)
        assert response.status_code==200
        assert 'Copy this key now' in response.text
        match=re.search(r'(wvh_[A-Za-z0-9_-]+)',response.text)
        assert match, page.text
        raw=match.group(1)
        assert raw not in client.cookies.get('session','')
        assert response.headers.get('cache-control') == 'no-store'
        assert client.get('/api/v1/dashboard',headers={'Authorization':f'Bearer {raw}'}).status_code==200
        with TestClient(app) as key_client:
            assert key_client.get('/api/v1/dashboard',headers={'Authorization':f'Bearer {raw}'}).status_code==200
            assert key_client.get('/targets',headers={'Authorization':f'Bearer {raw}'}).status_code==401
        with SessionLocal() as db:
            key=db.query(ApiKey).filter_by(prefix=raw[:12]).one(); key_id=key.id
            assert key.last_used_at is not None
        token=csrf(client,'/account/security')
        response=client.post(f'/account/api-keys/{key_id}/revoke',data={'csrf':token},follow_redirects=False)
        assert response.status_code==303
        assert client.get('/api/v1/dashboard',headers={'Authorization':f'Bearer {raw}'}).status_code==401

def test_mfa_login_accepts_current_totp_code():
    secret=new_totp_secret()
    with SessionLocal() as db:
        user=db.query(User).filter_by(username='mfa_totp_user').first()
        if not user:
            user=User(username='mfa_totp_user',password_hash=hash_password(PASSWORD),role='viewer',is_active=True)
            db.add(user); db.flush()
        user.password_hash=hash_password(PASSWORD); user.is_active=True; user.mfa_enabled=True
        user.mfa_secret_encrypted=encrypt_secret(secret,settings.secret_key); db.commit()
    with TestClient(app) as client:
        token=csrf(client,'/login')
        response=client.post('/login',data={'username':'mfa_totp_user','password':PASSWORD,'csrf':token},follow_redirects=False)
        assert response.status_code==303 and response.headers['location']=='/login/mfa'
        token=csrf(client,'/login/mfa')
        response=client.post('/login/mfa',data={'code':totp_code(secret),'csrf':token},follow_redirects=False)
        assert response.status_code==303 and response.headers['location']=='/'
        assert client.get('/account/security').status_code==200



def test_mfa_setup_and_one_time_secrets_are_not_stored_in_session_cookie():
    username='mfa_setup_cookie_test'
    with SessionLocal() as db:
        user=db.query(User).filter_by(username=username).first()
        if not user:
            user=User(username=username,password_hash=hash_password(PASSWORD),role='viewer',is_active=True)
            db.add(user)
        user.password_hash=hash_password(PASSWORD)
        user.is_active=True
        user.mfa_enabled=False
        user.mfa_secret_encrypted=None
        db.query(RecoveryCode).filter_by(user_id=user.id).delete() if user.id else None
        db.commit()

    with TestClient(app) as client:
        token=csrf(client,'/login')
        response=client.post('/login',data={'username':username,'password':PASSWORD,'csrf':token},follow_redirects=False)
        assert response.status_code==303
        token=csrf(client,'/account/security')
        response=client.post('/account/mfa/setup',data={'csrf':token},follow_redirects=False)
        assert response.status_code==303
        page=client.get('/account/security')
        secret_match=re.search(r'<pre class="code">([A-Z2-7]+)</pre>',page.text)
        assert secret_match, page.text
        secret=secret_match.group(1)
        cookie=client.cookies.get('session','')
        assert secret not in cookie
        with SessionLocal() as db:
            user=db.query(User).filter_by(username=username).one()
            assert user.mfa_secret_encrypted and secret not in user.mfa_secret_encrypted
        token=re.search(r'name="csrf" value="([^"]+)"',page.text).group(1)
        enabled=client.post('/account/mfa/enable',data={'code':totp_code(secret),'csrf':token},follow_redirects=False)
        assert enabled.status_code==200
        codes=re.findall(r'^[A-Z0-9]{20}$',enabled.text,re.M)
        assert codes
        cookie=client.cookies.get('session','')
        assert all(code not in cookie for code in codes)
