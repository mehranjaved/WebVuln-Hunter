import re
from fastapi.testclient import TestClient
from app.main import app
from app.core.database import SessionLocal
from app.models import User
from app.core.security import hash_password

PASSWORD = 'ChangeThisImmediately!2026'

def login(client, username='admin', password=PASSWORD):
    if username == 'admin':
        with SessionLocal() as db:
            admin = db.query(User).filter_by(username='admin').first()
            if admin:
                admin.password_hash = hash_password(PASSWORD); admin.is_active = True; admin.role = 'admin'; db.commit()
                from app.core.security import verify_password
                assert verify_password(PASSWORD, admin.password_hash)
    page = client.get('/login')
    token = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    return client.post('/login', data={'username': username, 'password': password, 'csrf': token})

def csrf(client, path='/admin/users'):
    page = client.get(path)
    assert page.status_code == 200
    return re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)

def test_admin_can_create_users_and_view_audit():
    with SessionLocal() as db:
        old = db.query(User).filter_by(username='rbac_viewer').first()
        if old: db.delete(old); db.commit()
    with TestClient(app) as client:
        assert login(client).status_code == 200
        token = csrf(client)
        response = client.post('/admin/users', data={'username':'rbac_viewer','password':'ViewerPassword!2026','role':'viewer','csrf':token})
        assert response.status_code == 200 and 'rbac_viewer' in response.text
        assert client.get('/admin/users').status_code == 200
        assert client.get('/admin/audit').status_code == 200
        with SessionLocal() as db:
            user = db.query(User).filter_by(username='rbac_viewer').one()
            assert user.role == 'viewer' and user.is_active

def test_viewer_cannot_write_and_role_change_applies_without_relogin():
    with SessionLocal() as db:
        user = db.query(User).filter_by(username='rbac_viewer').first()
        if not user:
            user = User(username='rbac_viewer', password_hash=hash_password('ViewerPassword!2026'), role='viewer', is_active=True)
            db.add(user); db.commit()
        else:
            user.password_hash = hash_password('ViewerPassword!2026'); user.role = 'viewer'; user.is_active = True; db.commit()
        user_id = user.id
    with TestClient(app) as client:
        assert login(client, 'rbac_viewer', 'ViewerPassword!2026').status_code == 200
        assert client.get('/targets').status_code == 200
        token = csrf(client, '/targets')
        denied = client.post('/targets', data={'name':'Nope','base_url':'http://127.0.0.1:8000','owner':'test','authorization_ref':'LOCAL LAB','lab_mode':'true','csrf':token})
        assert denied.status_code == 403
        # Promote in the database; existing session should pick up the fresh role on next request.
        with SessionLocal() as db:
            db.get(User, user_id).role = 'analyst'; db.commit()
        assert client.get('/targets').status_code == 200
        token = csrf(client, '/targets')
        import socket
        sock = socket.socket(); sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]; sock.close()
        allowed = client.post('/targets', data={'name':'Analyst Lab','base_url':f'http://127.0.0.1:{port}','owner':'test','authorization_ref':'LOCAL LAB','lab_mode':'true','csrf':token})
        assert allowed.status_code == 200 and 'Analyst Lab' in allowed.text

def test_disabled_account_is_rejected_on_next_request():
    with SessionLocal() as db:
        user = db.query(User).filter_by(username='rbac_viewer').one()
        user.is_active = True; user.role = 'viewer'; db.commit(); uid = user.id
    with TestClient(app) as client:
        assert login(client, 'rbac_viewer', 'ViewerPassword!2026').status_code == 200
        with SessionLocal() as db:
            db.get(User, uid).is_active = False; db.commit()
        assert client.get('/targets').status_code == 401

def test_admin_cannot_remove_the_last_active_admin():
    with SessionLocal() as db:
        admin = db.query(User).filter_by(username='admin').one()
        admin.role = 'admin'; admin.is_active = True; db.commit(); admin_id = admin.id
    with TestClient(app) as client:
        assert login(client).status_code == 200
        token = csrf(client)
        response = client.post(f'/admin/users/{admin_id}/update', data={'role':'analyst','is_active':'true','csrf':token})
        assert response.status_code == 400
        with SessionLocal() as db:
            admin = db.get(User, admin_id)
            assert admin.role == 'admin' and admin.is_active
