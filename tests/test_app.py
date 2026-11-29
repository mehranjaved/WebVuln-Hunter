import re, socket
from fastapi.testclient import TestClient
from app.main import app

def csrf_from(client):
    response=client.get('/login')
    return re.search(r'name="csrf" value="([^"]+)"',response.text).group(1)

def test_health_and_auth_gate():
    with TestClient(app) as client:
        health=client.get('/health').json()
        assert health['status']=='ok'
        assert health['version']=='1.0.0'
        assert client.get('/').status_code in (401,)

def test_login_and_dashboard():
    with TestClient(app) as client:
        token=csrf_from(client)
        response=client.post('/login',data={'username':'admin','password':'ChangeThisImmediately!2026','csrf':token},follow_redirects=True)
        assert response.status_code==200
        assert 'Security Dashboard' in response.text
        assert client.get('/api/v1/dashboard').status_code==200

def test_target_create_edit_and_inventory():
    with TestClient(app) as client:
        token=csrf_from(client)
        client.post('/login',data={'username':'admin','password':'ChangeThisImmediately!2026','csrf':token})
        page=client.get('/targets')
        token=re.search(r'name="csrf" value="([^"]+)"',page.text).group(1)
        sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
        base_url=f'http://127.0.0.1:{port}'
        created=client.post('/targets',data={'name':'My Local Lab','base_url':base_url,'owner':'Me','authorization_ref':'LOCAL LAB','scope_paths':'/','excluded_paths':'/logout','lab_mode':'true','csrf':token},follow_redirects=True)
        assert created.status_code==200 and 'My Local Lab' in created.text
        target_data=client.get('/api/v1/targets').json()
        created_target=next(t for t in target_data if t['url']==base_url)
        assert created_target['lab_mode'] is True
        token=re.search(r'name="csrf" value="([^"]+)"',created.text).group(1)
        edited=client.post(f"/targets/{created_target['id']}/edit",data={'name':'Updated Local Lab','base_url':base_url,'owner':'Me','authorization_ref':'LOCAL LAB','scope_paths':'/app','excluded_paths':'/logout','lab_mode':'true','csrf':token},follow_redirects=True)
        assert edited.status_code==200 and 'Updated Local Lab' in edited.text

def test_assessment_status_api_and_cancellation():
    from app.core.database import SessionLocal
    from app.models import Target, Assessment
    with SessionLocal() as db:
        sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
        target=Target(name='Cancellation Lab',base_url=f'http://127.0.0.1:{port}',owner='Test',authorization_ref='LOCAL LAB',lab_mode=True)
        db.add(target); db.commit()
        assessment=Assessment(target_id=target.id,status='queued',progress=0,progress_message='Queued')
        db.add(assessment); db.commit(); assessment_id=assessment.id
    with TestClient(app) as client:
        token=csrf_from(client)
        client.post('/login',data={'username':'admin','password':'ChangeThisImmediately!2026','csrf':token})
        status=client.get(f'/api/v1/assessments/{assessment_id}/status')
        assert status.status_code==200 and status.json()['status']=='queued'
        page=client.get(f'/assessments/{assessment_id}')
        token=re.search(r'name="csrf" value="([^"]+)"',page.text).group(1)
        response=client.post(f'/assessments/{assessment_id}/cancel',data={'csrf':token},follow_redirects=False)
        assert response.status_code==303
        status=client.get(f'/api/v1/assessments/{assessment_id}/status').json()
        assert status['cancel_requested'] is True
        assert status['message']=='Cancellation requested'

def test_assessment_route_uses_background_execution_and_completes():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    from app.core.database import SessionLocal
    from app.models import Target, Assessment
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header('Content-Type','text/html'); self.end_headers(); self.wfile.write(b'<title>Background Lab</title>')
        def log_message(self,*args): pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try:
        with SessionLocal() as db:
            target=Target(name='Background Lab',base_url=f'http://127.0.0.1:{server.server_port}',owner='Test',authorization_ref='LOCAL LAB',lab_mode=True)
            db.add(target); db.commit(); target_id=target.id
        with TestClient(app) as client:
            token=csrf_from(client)
            client.post('/login',data={'username':'admin','password':'ChangeThisImmediately!2026','csrf':token})
            page=client.get('/targets'); token=re.search(r'name="csrf" value="([^"]+)"',page.text).group(1)
            response=client.post(f'/targets/{target_id}/assess',data={'csrf':token},follow_redirects=False)
            assert response.status_code==303
            assessment_id=int(response.headers['location'].rsplit('/',1)[1])
            status=client.get(f'/api/v1/assessments/{assessment_id}/status').json()
            assert status['status']=='completed'
            assert status['progress']==100
    finally:
        server.shutdown(); thread.join(timeout=2); server.server_close()
