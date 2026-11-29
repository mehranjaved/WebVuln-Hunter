import asyncio, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.core.database import Base
from app.models import Target, Assessment, Finding, Evidence
from app.services.scanner import run_assessment
from app.services.reports import report_data, pdf_report

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/':
            body=b"<html><head><title>Integration Lab</title></head><body>You have an error in your SQL syntax; check MySQL documentation<form method='POST' action='/no-op'><input name='comment'></form><a href='/search?q=%3Ctag%3E'>search</a></body></html>"
        elif self.path.startswith('/search'):
            from urllib.parse import urlsplit, parse_qs
            value=parse_qs(urlsplit(self.path).query).get('q',[''])[0]
            body=f'<html><title>Search</title><p>{value}</p></html>'.encode()
        else:
            body=b'User-agent: *\nDisallow: /private'
        self.send_response(200); self.send_header('Content-Type','text/html'); self.send_header('Server','Fixture/1.0')
        self.send_header('Set-Cookie','sid=synthetic-value; Path=/')
        self.send_header('Access-Control-Allow-Origin','*'); self.send_header('Access-Control-Allow-Credentials','true')
        self.end_headers(); self.wfile.write(body)
    def log_message(self,*args): pass

def test_passive_scan_persists_findings_evidence_and_report():
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    engine=create_engine('sqlite://',connect_args={'check_same_thread':False},poolclass=StaticPool)
    Base.metadata.create_all(engine); Session=sessionmaker(bind=engine,expire_on_commit=False)
    try:
        with Session() as db:
            target=Target(name='Fixture',base_url=f'http://127.0.0.1:{server.server_port}',owner='Test',authorization_ref='LOCAL LAB',lab_mode=True)
            db.add(target); db.commit(); assessment=Assessment(target_id=target.id); db.add(assessment); db.commit(); db.refresh(assessment)
            asyncio.run(run_assessment(db,assessment,target))
            assert assessment.status=='completed', assessment.error
            findings=db.query(Finding).filter_by(assessment_id=assessment.id).all()
            assert any(f.rule_id=='CORS-WILDCARD-CREDENTIALS' for f in findings)
            assert any(f.rule_id=='COOKIE-ATTRIBUTES' for f in findings)
            assert any(f.rule_id=='INJ-DB-ERROR-DISCLOSURE' and f.confidence=='Medium' for f in findings)
            assert any(f.rule_id=='CSRF-STATE-CHANGING-FORM-NO-TOKEN' for f in findings)
            assert any(f.rule_id=='XSS-REFLECTED-INPUT-UNESCAPED' for f in findings)
            evidence=db.query(Evidence).filter_by(assessment_id=assessment.id).all()
            assert any(e.kind == 'network_dns_tls' for e in evidence)
            assert evidence and all(len(e.sha256)==64 for e in evidence)
            assert all('synthetic-value' not in e.content_redacted for e in evidence)
            data=report_data(db,assessment.id)
            assert data['summary']['Medium'] >= 1
            assert pdf_report(data).startswith(b'%PDF')
    finally:
        server.shutdown(); thread.join(timeout=2); server.server_close(); engine.dispose()

def test_scanner_honors_cancellation_before_network_request():
    engine=create_engine('sqlite://',connect_args={'check_same_thread':False},poolclass=StaticPool)
    Base.metadata.create_all(engine); Session=sessionmaker(bind=engine,expire_on_commit=False)
    try:
        with Session() as db:
            target=Target(name='Cancel Fixture',base_url='http://127.0.0.1:9',owner='Test',authorization_ref='LOCAL LAB',lab_mode=True)
            db.add(target); db.commit()
            assessment=Assessment(target_id=target.id,status='queued',cancel_requested=True)
            db.add(assessment); db.commit(); db.refresh(assessment)
            asyncio.run(run_assessment(db,assessment,target))
            assert assessment.status=='cancelled'
            assert assessment.progress_message=='Cancelled by analyst'
            assert assessment.completed_at is not None
    finally:
        engine.dispose()

def test_crawler_stays_same_origin_scope_and_page_budget():
    import httpx
    from app.services.crawler import crawl_inventory
    requests=[]
    def handler(request):
        requests.append(str(request.url))
        if request.url.path=='/':
            body='<title>Root</title><a href="/safe">safe</a><a href="/admin">excluded</a><a href="https://example.org/out">external</a>'
        else:
            body='<title>Safe Page</title><a href="/safe/child">child</a><a href="/safe/grandchild">grandchild</a>'
        return httpx.Response(200,headers={'content-type':'text/html'},text=body,request=request)
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler),follow_redirects=False) as client:
            root=await client.get('http://example.test/')
            return await crawl_inventory(client,'http://example.test/',root,'/','/admin*',3)
    inventory=asyncio.run(run())
    assert len(inventory)==3
    assert all('example.test' in item['url'] for item in inventory)
    assert all('/admin' not in item['url'] for item in inventory)
    assert all('example.org' not in url for url in requests)
    assert inventory[0]['title']=='Root'
