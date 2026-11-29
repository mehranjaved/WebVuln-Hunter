import re, socket
from fastapi.testclient import TestClient
from app.main import app
from app.core.database import SessionLocal
from app.models import Target, Assessment, Finding, AnalystNote, RetestRecord, FrameworkMapping


def login(client):
    from app.core.security import hash_password
    from app.core.database import SessionLocal
    from app.models import User
    with SessionLocal() as db:
        admin=db.query(User).filter_by(username='admin').first()
        if admin: admin.password_hash=hash_password('ChangeThisImmediately!2026'); db.commit()
    login_page=client.get('/login')
    token=re.search(r'name="csrf" value="([^"]+)"',login_page.text).group(1)
    response=client.post('/login',data={'username':'admin','password':'ChangeThisImmediately!2026','csrf':token},follow_redirects=True)
    assert response.status_code==200 and 'Security Dashboard' in response.text

def make_finding():
    sock=socket.socket(); sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
    with SessionLocal() as db:
        target=Target(name='Investigation Test Lab',base_url=f'http://127.0.0.1:{port}',owner='QA',authorization_ref='LOCAL LAB',lab_mode=True)
        db.add(target); db.commit()
        assessment=Assessment(target_id=target.id,status='completed',profile='passive')
        db.add(assessment); db.commit()
        finding=Finding(assessment_id=assessment.id,rule_id='TEST-001',title='Test finding',category='Security Misconfiguration',severity='Low',confidence='High',status='New',endpoint=target.base_url,description='Test',observation='Observed',evidence='Evidence',remediation='Fix',impact='Impact',risk_score=2.5)
        db.add(finding); db.commit(); return finding.id

def test_investigation_workflow_and_authenticated_api(monkeypatch):
    from app import main as app_main
    from app.services.cvss4 import parse_cvss4_vector

    def deterministic_scoring_stub(vector):
        parsed = parse_cvss4_vector(vector)
        return {**parsed, 'score': 10.0, 'severity': 'Critical',
                'nomenclature': 'CVSS-B', 'score_status': 'calculated'}

    monkeypatch.setattr(app_main, 'calculate_cvss4_score', deterministic_scoring_stub)
    finding_id=make_finding()
    with TestClient(app) as client:
        login(client)
        page=client.get(f'/findings/{finding_id}')
        assert page.status_code==200 and 'Retest history' in page.text
        token=re.search(r'name="csrf" value="([^"]+)"',page.text).group(1)
        vector='CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H'
        saved=client.post(f'/findings/{finding_id}/cvss4',data={'csrf':token,'vector':vector,'source':'QA vector review'},follow_redirects=False)
        assert saved.status_code==303, saved.text[:1000]
        page=client.get(f'/findings/{finding_id}')
        token=re.search(r'name="csrf" value="([^"]+)"',page.text).group(1)
        assert client.post(f'/findings/{finding_id}/notes',data={'csrf':token,'body':'Reproduced in isolated test fixture'},follow_redirects=False).status_code==303
        assert client.post(f'/findings/{finding_id}/retests',data={'csrf':token,'outcome':'Passed','notes':'Patch verified in test fixture'},follow_redirects=False).status_code==303
        assert client.post(f'/findings/{finding_id}/mappings',data={'csrf':token,'framework':'OWASP','reference':'A05:2021','explanation':'Relevant because the observed issue is a security misconfiguration.'},follow_redirects=False).status_code==303
        data=client.get(f'/api/v1/findings/{finding_id}/investigation').json()
        assert data['cvss']['vector']==vector and data['cvss']['score']==10.0
        assert data['cvss']['severity']=='Critical' and data['cvss']['nomenclature']=='CVSS-B'
        assert len(data['notes'])==1 and len(data['retests'])==1 and len(data['mappings'])==1
        assert data['status']=='Retested'

def test_investigation_endpoints_require_authentication():
    with TestClient(app) as client:
        assert client.get('/api/v1/findings/999999/investigation').status_code==401
