from contextlib import asynccontextmanager
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
import asyncio, json, time, secrets, hashlib
from fastapi import FastAPI, Request, Depends, Form, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse, RedirectResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import func, text, or_
from alembic import command
from alembic.config import Config
from pathlib import Path
from app.core.config import settings
from app.core.database import Base, engine, get_db, SessionLocal
from app.core.security import hash_password, verify_password, csrf_token, require_csrf, current_user
from app.models import User, Target, Assessment, Finding, Evidence, AuditLog, AnalystNote, RetestRecord, FrameworkMapping, RecoveryCode, ApiKey
from app.services.scope import validate_target_url, validate_target_metadata
from app.services.scanner import run_assessment
from app.services.reports import report_data, pdf_report, html_report as render_html_report
from app.services.evidence import redact
from app.services.cleanup import delete_target_history
from app.services.cvss4 import calculate_cvss4_score, cvss4_severity, cvss4_nomenclature, parse_cvss4_vector, CVSSVectorError, CVSSScoringUnavailable
from app.services.mfa import new_totp_secret, totp_code, verify_totp, encrypt_secret, decrypt_secret, generate_recovery_codes, recovery_digest

APP_VERSION = '1.0.0'

def execute_assessment_job(assessment_id: int, target_id: int):
    with SessionLocal() as job_db:
        assessment=job_db.get(Assessment,assessment_id); target=job_db.get(Target,target_id)
        if not assessment or not target: return
        try:
            validate_target_url(target.base_url,target.lab_mode,target.authorization_ref)
        except HTTPException as exc:
            assessment.status='failed'; assessment.error=f'Target authorization revalidation failed: {exc.detail}'
            assessment.progress_message='Target blocked by authorization revalidation'; assessment.completed_at=datetime.now(timezone.utc); job_db.commit(); return
        asyncio.run(run_assessment(job_db,assessment,target))

@asynccontextmanager
async def lifespan(app):
    if len(settings.secret_key) < 32 or settings.secret_key == 'dev-only-change-me':
        raise RuntimeError('SECRET_KEY must be configured with at least 32 characters before startup')
    if len(settings.admin_password) < 12:
        raise RuntimeError('ADMIN_PASSWORD must be configured with at least 12 characters before startup')
    migration_config=Config(str(Path(__file__).resolve().parent.parent / 'alembic.ini'))
    command.upgrade(migration_config,'head')
    with SessionLocal() as db:
        if not db.query(User).filter_by(username=settings.admin_username).first():
            db.add(User(username=settings.admin_username,password_hash=hash_password(settings.admin_password),role='admin')); db.commit()
    yield

app=FastAPI(title=settings.app_name,version=APP_VERSION,description='Authorized, safe-by-default web application security assessment platform',lifespan=lifespan)
app.add_middleware(SessionMiddleware,secret_key=settings.secret_key,same_site='lax',https_only=settings.session_https_only,max_age=3600)
app.mount('/static',StaticFiles(directory='app/static'),name='static')

@app.middleware('http')
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    response.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    return response
templates=Jinja2Templates(directory='app/templates')
login_attempts=defaultdict(deque)

def audit(db,user,action,detail=''):
    safe_detail=redact(str(detail or ''))[:1000]
    db.add(AuditLog(username=user,action=action,detail=safe_detail)); db.commit()

def page(request, name, **context):
    response = templates.TemplateResponse(request,name,{'user':request.session.get('user'),'csrf':csrf_token(request),**context})
    if name == 'account_security.html':
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Pragma'] = 'no-cache'
    return response

def authorize(request: Request, db: Session, allowed_roles=None):
    """Reload account state from DB so stale cookie roles cannot retain privileges."""
    session_user = current_user(request)
    # Signed Starlette sessions are readable by the client. Drop any legacy
    # secret-bearing fields from cookies issued by earlier application builds.
    for legacy_key in ('mfa_setup_secret', 'new_api_key', 'new_recovery_codes'):
        request.session.pop(legacy_key, None)
    user = db.get(User, session_user.get('id'))
    if not user or not user.is_active or session_user.get('session_version', 0) != user.session_version:
        request.session.clear()
        raise HTTPException(status_code=401, detail='Account is inactive or no longer exists')
    request.session['user'] = {'id': user.id, 'username': user.username, 'role': user.role, 'session_version': user.session_version}
    if allowed_roles and user.role not in allowed_roles:
        raise HTTPException(status_code=403, detail='Insufficient role permissions')
    return {'id': user.id, 'username': user.username, 'role': user.role}

@app.get('/health')
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text('SELECT 1'))
        return {'status':'ok','version':APP_VERSION,'database':'ok','database_dialect':engine.dialect.name}
    except Exception:
        raise HTTPException(503,'Database health check failed')

@app.get('/login',response_class=HTMLResponse)
def login_page(request:Request):
    if request.session.get('user'): return RedirectResponse('/',303)
    return page(request,'login.html',error=None)

@app.post('/login')
def login(request:Request,username:str=Form(...),password:str=Form(...),csrf:str=Form(...),db:Session=Depends(get_db)):
    require_csrf(request,csrf); now=time.time(); bucket=login_attempts[request.client.host if request.client else 'unknown']
    while bucket and now-bucket[0]>300: bucket.popleft()
    if len(bucket)>=8: raise HTTPException(429,'Too many login attempts. Try again in five minutes.')
    user=db.query(User).filter_by(username=username).first()
    if not user or not user.is_active or not verify_password(password,user.password_hash):
        bucket.append(now); return page(request,'login.html',error='Invalid credentials')
    bucket.clear(); request.session.clear()
    if user.mfa_enabled:
        request.session['pending_mfa_user_id'] = user.id
        request.session['pending_mfa_started'] = now
        csrf_token(request)
        return RedirectResponse('/login/mfa',303)
    request.session['user']={'id':user.id,'username':user.username,'role':user.role,'session_version':user.session_version}; csrf_token(request); audit(db,user.username,'login'); return RedirectResponse('/',303)

@app.get('/login/mfa', response_class=HTMLResponse)
def login_mfa_page(request: Request):
    if not request.session.get('pending_mfa_user_id'):
        return RedirectResponse('/login',303)
    return page(request,'login_mfa.html',error=None)

@app.post('/login/mfa')
def login_mfa(request: Request, code: str = Form(...), csrf: str = Form(...), db: Session = Depends(get_db)):
    require_csrf(request,csrf)
    now=time.time(); bucket=login_attempts[request.client.host if request.client else 'unknown']
    while bucket and now-bucket[0]>300: bucket.popleft()
    if len(bucket)>=8: raise HTTPException(429,'Too many verification attempts. Try again in five minutes.')
    user_id = request.session.get('pending_mfa_user_id')
    started = request.session.get('pending_mfa_started',0)
    if not started or now-started>300:
        request.session.clear(); raise HTTPException(401,'MFA challenge expired; sign in again')
    user = db.get(User,user_id) if user_id else None
    if not user or not user.is_active or not user.mfa_enabled or not user.mfa_secret_encrypted:
        request.session.clear(); raise HTTPException(401,'MFA login session expired')
    secret = decrypt_secret(user.mfa_secret_encrypted,settings.secret_key)
    valid = verify_totp(secret,code)
    if not valid:
        digest = recovery_digest(code)
        recovery = db.query(RecoveryCode).filter_by(user_id=user.id,code_hash=digest,used_at=None).first()
        if recovery:
            recovery.used_at = datetime.now(timezone.utc); db.commit(); valid = True
    if not valid:
        bucket.append(now)
        raise HTTPException(401,'Invalid authenticator or recovery code')
    bucket.clear()
    request.session.clear(); request.session['user']={'id':user.id,'username':user.username,'role':user.role,'session_version':user.session_version}; csrf_token(request)
    audit(db,user.username,'login_mfa_verified')
    return RedirectResponse('/',303)

@app.post('/logout')
def logout(request:Request,csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db); require_csrf(request,csrf); audit(db,user['username'],'logout'); request.session.clear(); return RedirectResponse('/login',303)

@app.get('/',response_class=HTMLResponse)
def dashboard(request:Request,db:Session=Depends(get_db)):
    authorize(request,db)
    counts={s:db.query(Finding).filter_by(severity=s).count() for s in ['Critical','High','Medium','Low','Informational']}
    recent=db.query(Assessment).order_by(Assessment.started_at.desc()).limit(8).all()
    totals={'targets':db.query(Target).count(),'assessments':db.query(Assessment).count(),'findings':db.query(Finding).count(),'completed':db.query(Assessment).filter_by(status='completed').count(),'failed':db.query(Assessment).filter_by(status='failed').count()}
    return page(request,'dashboard.html',counts=counts,totals=totals,recent=recent)

@app.get('/targets',response_class=HTMLResponse)
def targets_page(request:Request,db:Session=Depends(get_db)):
    authorize(request,db); return page(request,'targets.html',targets=db.query(Target).order_by(Target.id.desc()).all(),error=None)

@app.post('/targets')
def create_target(request:Request,name:str=Form(...),base_url:str=Form(...),owner:str=Form(...),authorization_ref:str=Form(''),scope_paths:str=Form('/'),excluded_paths:str=Form(''),lab_mode:bool=Form(False),csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf)
    if not base_url or len(base_url.strip()) > 500: raise HTTPException(400,'Target URL must contain 1-500 characters')
    base_url=base_url.strip()
    fields=validate_target_metadata(name,owner,authorization_ref,scope_paths,excluded_paths)
    validate_target_url(base_url,lab_mode,fields['authorization_ref'])
    if db.query(Target).filter_by(base_url=base_url.rstrip('/')).first(): raise HTTPException(409,'Target already exists')
    target=Target(name=fields['name'],base_url=base_url.rstrip('/'),owner=fields['owner'],authorization_ref=fields['authorization_ref'] or 'LOCAL LAB',scope_paths=fields['scope_paths'],excluded_paths=fields['excluded_paths'],lab_mode=lab_mode)
    db.add(target); db.commit(); audit(db,user['username'],'target_created',target.base_url); return RedirectResponse('/targets',303)

@app.post('/targets/{target_id}/edit')
def edit_target(target_id:int,request:Request,name:str=Form(...),base_url:str=Form(...),owner:str=Form(...),authorization_ref:str=Form(''),scope_paths:str=Form('/'),excluded_paths:str=Form(''),lab_mode:bool=Form(False),csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf); target=db.get(Target,target_id)
    if not target: raise HTTPException(404,'Target not found')
    if not base_url or len(base_url.strip()) > 500: raise HTTPException(400,'Target URL must contain 1-500 characters')
    base_url=base_url.strip()
    fields=validate_target_metadata(name,owner,authorization_ref,scope_paths,excluded_paths)
    validate_target_url(base_url,lab_mode,fields['authorization_ref'])
    duplicate=db.query(Target).filter(Target.base_url==base_url.rstrip('/'),Target.id!=target_id).first()
    if duplicate: raise HTTPException(409,'Another target already uses this URL')
    target.name=fields['name']; target.base_url=base_url.rstrip('/'); target.owner=fields['owner']; target.authorization_ref=fields['authorization_ref'] or 'LOCAL LAB'; target.scope_paths=fields['scope_paths']; target.excluded_paths=fields['excluded_paths']; target.lab_mode=lab_mode
    db.commit(); audit(db,user['username'],'target_updated',target.base_url); return RedirectResponse('/targets',303)

@app.post('/targets/{target_id}/delete')
def delete_target(target_id:int,request:Request,csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf); t=db.get(Target,target_id)
    if not t: raise HTTPException(404,'Target not found')
    delete_target_history(db,t); db.commit(); audit(db,user['username'],'target_deleted',str(target_id)); return RedirectResponse('/targets',303)

@app.post('/targets/{target_id}/assess')
def assess(target_id:int,request:Request,background_tasks:BackgroundTasks,csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf); t=db.get(Target,target_id)
    if not t: raise HTTPException(404,'Target not found')
    validate_target_url(t.base_url,t.lab_mode,t.authorization_ref)
    a=Assessment(target_id=t.id,profile='passive',status='queued',progress=0,progress_message='Queued for background execution'); db.add(a); db.commit(); db.refresh(a)
    background_tasks.add_task(execute_assessment_job,a.id,t.id)
    audit(db,user['username'],'assessment_queued',f'assessment={a.id} target={t.base_url}'); return RedirectResponse(f'/assessments/{a.id}',303)

@app.get('/api/v1/assessments/{assessment_id}/status')
def api_assessment_status(assessment_id:int,request:Request,db:Session=Depends(get_db)):
    authorize_api(request,db); a=db.get(Assessment,assessment_id)
    if not a: raise HTTPException(404,'Assessment not found')
    return {'id':a.id,'status':a.status,'progress':a.progress,'message':a.progress_message,'cancel_requested':a.cancel_requested,'error':a.error}

@app.post('/assessments/{assessment_id}/cancel')
def cancel_assessment(assessment_id:int,request:Request,csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf); a=db.get(Assessment,assessment_id)
    if not a: raise HTTPException(404,'Assessment not found')
    if a.status in ('queued','running'):
        a.cancel_requested=True; a.progress_message='Cancellation requested'; db.commit()
        audit(db,user['username'],'assessment_cancel_requested',str(assessment_id))
    return RedirectResponse(f'/assessments/{assessment_id}',303)

@app.get('/assessments/{assessment_id}',response_class=HTMLResponse)
def assessment_detail(assessment_id:int,request:Request,db:Session=Depends(get_db)):
    authorize(request,db); a=db.get(Assessment,assessment_id)
    if not a: raise HTTPException(404,'Assessment not found')
    return page(request,'assessment.html',assessment=a,findings=db.query(Finding).filter_by(assessment_id=a.id).all(),evidence=db.query(Evidence).filter_by(assessment_id=a.id).all())

@app.get('/findings',response_class=HTMLResponse)
def findings_page(request:Request,severity:str='',status:str='',q:str='',from_date:str='',to_date:str='',sort:str='newest',db:Session=Depends(get_db)):
    authorize(request,db); query=db.query(Finding)
    if severity in ['Critical','High','Medium','Low','Informational']: query=query.filter_by(severity=severity)
    if status in ['New','Confirmed','False Positive','Remediation Required','Fixed','Retested']: query=query.filter_by(status=status)
    if q: query=query.filter(Finding.title.ilike(f'%{q[:80]}%'))
    from datetime import date
    try:
        if from_date: query=query.filter(func.date(Finding.created_at)>=date.fromisoformat(from_date).isoformat())
        if to_date: query=query.filter(func.date(Finding.created_at)<=date.fromisoformat(to_date).isoformat())
    except ValueError: raise HTTPException(400,'Dates must use YYYY-MM-DD format')
    ordering={'newest':Finding.created_at.desc(),'oldest':Finding.created_at.asc(),'risk':Finding.risk_score.desc()}.get(sort,Finding.created_at.desc())
    return page(request,'findings.html',findings=query.order_by(ordering).limit(200).all(),severity=severity,status=status,q=q,from_date=from_date,to_date=to_date,sort=sort)

@app.get('/findings/{finding_id}',response_class=HTMLResponse)
def finding_detail(finding_id:int,request:Request,db:Session=Depends(get_db)):
    authorize(request,db); f=db.get(Finding,finding_id)
    if not f: raise HTTPException(404,'Finding not found')
    if f.cvss_score is not None:
        try:
            parse_cvss4_vector(f.cvss_vector)
            cvss4_severity(f.cvss_score)
        except CVSSVectorError:
            f.cvss_score=None
    # Redact legacy records at presentation time as well as at ingestion.
    f.endpoint=redact(f.endpoint or '')
    f.description=redact(f.description or '')
    f.observation=redact(f.observation or '')
    f.evidence=redact(f.evidence or '')
    f.impact=redact(f.impact or '')
    f.remediation=redact(f.remediation or '')
    evidence=db.query(Evidence).filter_by(finding_id=f.id).all()
    for item in evidence:
        item.content_redacted=redact(item.content_redacted or '')
    notes=db.query(AnalystNote).filter_by(finding_id=f.id).order_by(AnalystNote.created_at.desc()).all()
    retests=db.query(RetestRecord).filter_by(finding_id=f.id).order_by(RetestRecord.created_at.desc()).all()
    mappings=db.query(FrameworkMapping).filter_by(finding_id=f.id).all()
    for note in notes: note.body=redact(note.body or '')
    for retest in retests: retest.notes=redact(retest.notes or '')
    for mapping in mappings: mapping.explanation=redact(mapping.explanation or '')
    return page(request,'finding.html',finding=f,evidence=evidence,notes=notes,retests=retests,mappings=mappings)

@app.post('/findings/{finding_id}/status')
def update_finding(finding_id:int,request:Request,status:str=Form(...),csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf)
    if status not in ['New','Confirmed','False Positive','Remediation Required','Fixed','Retested']: raise HTTPException(400,'Invalid status')
    f=db.get(Finding,finding_id)
    if not f: raise HTTPException(404,'Finding not found')
    f.status=status; db.commit(); audit(db,user['username'],'finding_status_updated',f'{finding_id}:{status}'); return RedirectResponse(f'/findings/{finding_id}',303)

@app.post('/findings/{finding_id}/notes')
def add_finding_note(finding_id:int,request:Request,body:str=Form(...),csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf)
    finding=db.get(Finding,finding_id)
    if not finding: raise HTTPException(404,'Finding not found')
    body=body.strip()
    if not body or len(body)>10000: raise HTTPException(400,'Note must contain 1-10000 characters')
    db.add(AnalystNote(finding_id=finding_id,author=user['username'],body=body)); db.commit()
    audit(db,user['username'],'finding_note_added',str(finding_id))
    return RedirectResponse(f'/findings/{finding_id}',303)

@app.post('/findings/{finding_id}/retests')
def add_finding_retest(finding_id:int,request:Request,outcome:str=Form(...),notes:str=Form(...),csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf)
    finding=db.get(Finding,finding_id)
    if not finding: raise HTTPException(404,'Finding not found')
    if outcome not in {'Passed','Failed','Inconclusive'}: raise HTTPException(400,'Invalid retest outcome')
    notes=notes.strip()
    if not notes or len(notes)>10000: raise HTTPException(400,'Retest notes must contain 1-10000 characters')
    db.add(RetestRecord(finding_id=finding_id,tester=user['username'],outcome=outcome,notes=notes))
    if outcome=='Passed': finding.status='Retested'
    elif outcome=='Failed': finding.status='Remediation Required'
    db.commit(); audit(db,user['username'],'finding_retested',f'{finding_id}:{outcome}')
    return RedirectResponse(f'/findings/{finding_id}',303)

@app.post('/findings/{finding_id}/mappings')
def add_framework_mapping(finding_id:int,request:Request,framework:str=Form(...),reference:str=Form(...),explanation:str=Form(...),csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf)
    finding=db.get(Finding,finding_id)
    if not finding: raise HTTPException(404,'Finding not found')
    if framework not in {'OWASP','MITRE ATT&CK'}: raise HTTPException(400,'Unsupported framework')
    reference=reference.strip(); explanation=explanation.strip()
    if not reference or len(reference)>120 or not explanation or len(explanation)>4000: raise HTTPException(400,'Invalid mapping details')
    db.add(FrameworkMapping(finding_id=finding_id,framework=framework,reference=reference,explanation=explanation)); db.commit()
    audit(db,user['username'],'framework_mapping_added',f'{finding_id}:{framework}:{reference}')
    return RedirectResponse(f'/findings/{finding_id}',303)

@app.post('/findings/{finding_id}/cvss4')
def save_cvss4_vector(finding_id:int,request:Request,vector:str=Form(...),source:str=Form(...),csrf:str=Form(...),db:Session=Depends(get_db)):
    user=authorize(request,db,{'admin','analyst'}); require_csrf(request,csrf)
    finding=db.get(Finding,finding_id)
    if not finding: raise HTTPException(404,'Finding not found')
    try: parsed=calculate_cvss4_score(vector)
    except CVSSScoringUnavailable as exc: raise HTTPException(503,str(exc))
    except CVSSVectorError as exc: raise HTTPException(400,str(exc))
    source=source.strip()
    if not source or len(source)>300: raise HTTPException(400,'Provide a short source/provenance note (max 300 characters)')
    finding.cvss_vector=parsed['vector']; finding.cvss_source=source
    finding.cvss_score=parsed['score']
    db.commit(); audit(db,user['username'],'cvss4_score_calculated',f'{finding_id}:{parsed["score"]}:{parsed["nomenclature"]}')
    return RedirectResponse(f'/findings/{finding_id}',303)

@app.get('/api/v1/findings/{finding_id}/investigation')
def api_finding_investigation(finding_id:int,request:Request,db:Session=Depends(get_db)):
    authorize_api(request,db); finding=db.get(Finding,finding_id)
    if not finding: raise HTTPException(404,'Finding not found')
    cvss_score=None; cvss_severity_value=None; cvss_nomenclature_value=None
    if finding.cvss_vector and finding.cvss_score is not None:
        try:
            parse_cvss4_vector(finding.cvss_vector)
            cvss_severity_value=cvss4_severity(finding.cvss_score)
            cvss_nomenclature_value=cvss4_nomenclature(finding.cvss_vector)
            cvss_score=round(float(finding.cvss_score),1)
        except CVSSVectorError:
            pass
    return {
        'id':finding.id,'status':finding.status,'cvss':{
            'version':'4.0','vector':finding.cvss_vector,'source':redact(finding.cvss_source or ''),
            'score':cvss_score,'severity':cvss_severity_value,'nomenclature':cvss_nomenclature_value
        },
        'notes':[{'author':n.author,'body':redact(n.body or ''),'created_at':n.created_at.isoformat()} for n in db.query(AnalystNote).filter_by(finding_id=finding_id).order_by(AnalystNote.created_at.desc()).all()],
        'retests':[{'tester':r.tester,'outcome':r.outcome,'notes':redact(r.notes or ''),'created_at':r.created_at.isoformat()} for r in db.query(RetestRecord).filter_by(finding_id=finding_id).order_by(RetestRecord.created_at.desc()).all()],
        'mappings':[{'framework':m.framework,'reference':m.reference,'explanation':redact(m.explanation or '')} for m in db.query(FrameworkMapping).filter_by(finding_id=finding_id).all()]
    }

@app.get('/reports/{assessment_id}.json')
def json_report(assessment_id:int,request:Request,db:Session=Depends(get_db)):
    authorize(request,db)
    try: data=report_data(db,assessment_id)
    except ValueError: raise HTTPException(404,'Assessment not found')
    return JSONResponse(data,headers={'Content-Disposition':f'attachment; filename=webvuln-assessment-{assessment_id}.json'})

@app.get('/reports/{assessment_id}.html',response_class=HTMLResponse)
def html_report_route(assessment_id:int,request:Request,db:Session=Depends(get_db)):
    authorize(request,db)
    try: data=report_data(db,assessment_id)
    except ValueError: raise HTTPException(404,'Assessment not found')
    body=render_html_report(data)
    return HTMLResponse(body,headers={'Content-Disposition':f'attachment; filename=webvuln-assessment-{assessment_id}.html'})

@app.get('/reports/{assessment_id}.pdf')
def download_pdf(assessment_id:int,request:Request,db:Session=Depends(get_db)):
    authorize(request,db)
    try: data=report_data(db,assessment_id)
    except ValueError: raise HTTPException(404,'Assessment not found')
    return Response(pdf_report(data),media_type='application/pdf',headers={'Content-Disposition':f'attachment; filename=webvuln-assessment-{assessment_id}.pdf'})

# API keys are read-only and accepted only by versioned JSON API routes.
def authorize_api(request: Request, db: Session):
    auth = request.headers.get('authorization','')
    if auth.startswith('Bearer '):
        raw = auth[7:].strip()
        if len(raw) < 40 or len(raw) > 200:
            raise HTTPException(401,'Invalid API key')
        digest = hashlib.sha256(raw.encode()).hexdigest()
        key = db.query(ApiKey).filter_by(key_hash=digest,revoked_at=None).first()
        user = db.get(User,key.user_id) if key else None
        expiry = key.expires_at if key else None
        if expiry and expiry.tzinfo is None: expiry = expiry.replace(tzinfo=timezone.utc)
        if not key or not user or not user.is_active or (expiry and expiry <= datetime.now(timezone.utc)):
            raise HTTPException(401,'Invalid or revoked API key')
        key.last_used_at = datetime.now(timezone.utc); db.commit()
        return {'id':user.id,'username':user.username,'role':user.role,'auth':'api_key'}
    return authorize(request,db)

# Authenticated JSON API: browser session authentication is intentionally reused.
@app.get('/api/v1/dashboard')
def api_dashboard(request:Request,db:Session=Depends(get_db)):
    authorize_api(request,db); return {'targets':db.query(Target).count(),'assessments':db.query(Assessment).count(),'findings':db.query(Finding).count(),'severity':{s:db.query(Finding).filter_by(severity=s).count() for s in ['Critical','High','Medium','Low','Informational']}}

@app.get('/api/v1/targets')
def api_targets(request:Request,db:Session=Depends(get_db)):
    authorize_api(request,db); return [{'id':t.id,'name':t.name,'url':t.base_url,'owner':t.owner,'lab_mode':t.lab_mode} for t in db.query(Target).all()]

@app.get('/api/v1/assessments/{assessment_id}')
def api_assessment(assessment_id:int,request:Request,db:Session=Depends(get_db)):
    authorize_api(request,db); a=db.get(Assessment,assessment_id)
    if not a: raise HTTPException(404,'Assessment not found')
    return {'id':a.id,'status':a.status,'target_id':a.target_id,'findings':[{'id':f.id,'title':f.title,'severity':f.severity,'status':f.status} for f in a.findings]}


@app.get('/admin/users', response_class=HTMLResponse)
def admin_users(request: Request, db: Session = Depends(get_db)):
    authorize(request, db, {'admin'})
    return page(request, 'admin_users.html', users=db.query(User).order_by(User.id.asc()).all(), error=None)

@app.post('/admin/users')
def create_user(request: Request, username: str = Form(...), password: str = Form(...), role: str = Form(...), csrf: str = Form(...), db: Session = Depends(get_db)):
    actor = authorize(request, db, {'admin'}); require_csrf(request, csrf)
    username = username.strip()
    if not username or len(username) > 80 or not username.replace('_','').replace('-','').isalnum():
        raise HTTPException(400, 'Username must be 1-80 characters using letters, numbers, _ or -')
    if len(password) < 12 or len(password) > 256:
        raise HTTPException(400, 'Password must be 12-256 characters')
    if role not in {'admin','analyst','viewer'}: raise HTTPException(400, 'Invalid role')
    if db.query(User).filter_by(username=username).first(): raise HTTPException(409, 'Username already exists')
    db.add(User(username=username, password_hash=hash_password(password), role=role, is_active=True)); db.commit()
    audit(db, actor['username'], 'user_created', f'{username}:{role}')
    return RedirectResponse('/admin/users', 303)

@app.post('/admin/users/{user_id}/update')
def update_user(user_id: int, request: Request, role: str = Form(...), is_active: str = Form('false'), csrf: str = Form(...), db: Session = Depends(get_db)):
    actor = authorize(request, db, {'admin'}); require_csrf(request, csrf)
    target = db.get(User, user_id)
    if not target: raise HTTPException(404, 'User not found')
    if role not in {'admin','analyst','viewer'}: raise HTTPException(400, 'Invalid role')
    active = is_active.lower() in {'true','1','on','yes'}
    if target.id == actor['id'] and (role != 'admin' or not active):
        raise HTTPException(400, 'You cannot demote or deactivate your own account')
    if target.role == 'admin' and (role != 'admin' or not active):
        remaining = db.query(User).filter(User.role == 'admin', User.is_active.is_(True), User.id != target.id).count()
        if remaining == 0: raise HTTPException(400, 'At least one active administrator must remain')
    target.role = role; target.is_active = active; db.commit()
    audit(db, actor['username'], 'user_updated', f'{target.username}:{role}:active={active}')
    return RedirectResponse('/admin/users', 303)

@app.get('/admin/audit', response_class=HTMLResponse)
def admin_audit(request: Request, q: str = '', username: str = '', db: Session = Depends(get_db)):
    authorize(request, db, {'admin'})
    query = db.query(AuditLog)
    if username: query = query.filter(AuditLog.username == username[:80])
    if q: query = query.filter(AuditLog.action.ilike(f'%{q[:80]}%'))
    logs = query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(300).all()
    return page(request, 'admin_audit.html', logs=logs, q=q, username=username)


@app.get('/account/security', response_class=HTMLResponse)
def account_security(request: Request, db: Session = Depends(get_db)):
    actor = authorize(request,db); user = db.get(User,actor['id'])
    keys = db.query(ApiKey).filter_by(user_id=user.id).order_by(ApiKey.created_at.desc()).all()
    # Remove legacy plaintext secrets from older signed-cookie sessions. Session
    # cookies are integrity-protected, not encrypted, so never place secrets in them.
    for legacy_key in ('mfa_setup_secret', 'new_api_key', 'new_recovery_codes'):
        request.session.pop(legacy_key, None)
    setup_secret = None
    if not user.mfa_enabled and user.mfa_secret_encrypted:
        setup_secret = decrypt_secret(user.mfa_secret_encrypted, settings.secret_key)
    return page(request,'account_security.html',mfa_enabled=user.mfa_enabled,keys=keys,now=datetime.now(timezone.utc),setup_secret=setup_secret,new_key=None,recovery_codes=None)

@app.post('/account/mfa/setup')
def account_mfa_setup(request: Request, csrf: str = Form(...), db: Session = Depends(get_db)):
    actor=authorize(request,db); require_csrf(request,csrf); user=db.get(User,actor['id'])
    if user.mfa_enabled: raise HTTPException(409,'MFA is already enabled')
    secret=new_totp_secret()
    user.mfa_secret_encrypted=encrypt_secret(secret,settings.secret_key)
    db.commit()
    audit(db,user.username,'mfa_setup_started')
    return RedirectResponse('/account/security',303)

@app.post('/account/mfa/enable')
def account_mfa_enable(request: Request, code: str = Form(...), csrf: str = Form(...), db: Session = Depends(get_db)):
    actor=authorize(request,db); require_csrf(request,csrf); user=db.get(User,actor['id'])
    secret=decrypt_secret(user.mfa_secret_encrypted,settings.secret_key) if user.mfa_secret_encrypted and not user.mfa_enabled else None
    if not secret or not verify_totp(secret,code): raise HTTPException(400,'Invalid authenticator code; setup has not been enabled')
    user.mfa_enabled=True
    codes=generate_recovery_codes()
    db.query(RecoveryCode).filter_by(user_id=user.id).delete()
    db.add_all([RecoveryCode(user_id=user.id,code_hash=recovery_digest(c)) for c in codes]); db.commit()
    audit(db,user.username,'mfa_enabled')
    keys=db.query(ApiKey).filter_by(user_id=user.id).order_by(ApiKey.created_at.desc()).all()
    return page(request,'account_security.html',mfa_enabled=True,keys=keys,now=datetime.now(timezone.utc),setup_secret=None,new_key=None,recovery_codes=codes)

@app.post('/account/mfa/disable')
def account_mfa_disable(request: Request, password: str = Form(...), code: str = Form(...), csrf: str = Form(...), db: Session = Depends(get_db)):
    actor=authorize(request,db); require_csrf(request,csrf); user=db.get(User,actor['id'])
    if not verify_password(password,user.password_hash): raise HTTPException(403,'Password verification failed')
    if not user.mfa_enabled or not user.mfa_secret_encrypted: raise HTTPException(409,'MFA is not enabled')
    secret=decrypt_secret(user.mfa_secret_encrypted,settings.secret_key)
    if not verify_totp(secret,code): raise HTTPException(400,'Invalid authenticator code')
    user.mfa_enabled=False; user.mfa_secret_encrypted=None; db.query(RecoveryCode).filter_by(user_id=user.id).delete(); db.commit()
    audit(db,user.username,'mfa_disabled')
    return RedirectResponse('/account/security',303)

@app.post('/account/api-keys')
def create_api_key(request: Request, name: str = Form(...), expiry_days: int = Form(90), csrf: str = Form(...), db: Session = Depends(get_db)):
    actor=authorize(request,db); require_csrf(request,csrf); name=name.strip()
    if not name or len(name)>80: raise HTTPException(400,'API key name must be 1-80 characters')
    if expiry_days not in {30, 90, 180, 365}: raise HTTPException(400,'Expiry must be 30, 90, 180 or 365 days')
    if db.query(ApiKey).filter(ApiKey.user_id==actor['id'], ApiKey.revoked_at.is_(None), or_(ApiKey.expires_at.is_(None), ApiKey.expires_at>datetime.now(timezone.utc))).count() >= 10:
        raise HTTPException(409,'Maximum of 10 active API keys per account')
    raw='wvh_'+secrets.token_urlsafe(36); prefix=raw[:12]; digest=hashlib.sha256(raw.encode()).hexdigest()
    db.add(ApiKey(user_id=actor['id'],name=name,prefix=prefix,key_hash=digest,expires_at=datetime.now(timezone.utc)+timedelta(days=expiry_days))); db.commit()
    audit(db,actor['username'],'api_key_created',name)
    user=db.get(User,actor['id'])
    keys=db.query(ApiKey).filter_by(user_id=user.id).order_by(ApiKey.created_at.desc()).all()
    setup_secret=decrypt_secret(user.mfa_secret_encrypted,settings.secret_key) if user.mfa_secret_encrypted and not user.mfa_enabled else None
    return page(request,'account_security.html',mfa_enabled=user.mfa_enabled,keys=keys,now=datetime.now(timezone.utc),setup_secret=setup_secret,new_key=raw,recovery_codes=None)

@app.post('/account/password')
def change_password(request: Request, current_password: str = Form(...), new_password: str = Form(...), confirm_password: str = Form(...), mfa_code: str = Form(''), csrf: str = Form(...), db: Session = Depends(get_db)):
    actor=authorize(request,db); require_csrf(request,csrf); user=db.get(User,actor['id'])
    if not verify_password(current_password,user.password_hash): raise HTTPException(403,'Current password is incorrect')
    if user.mfa_enabled:
        if not user.mfa_secret_encrypted or not verify_totp(decrypt_secret(user.mfa_secret_encrypted,settings.secret_key),mfa_code):
            raise HTTPException(403,'A valid authenticator code is required to change this password')
    if len(new_password)<12 or len(new_password)>256: raise HTTPException(400,'New password must be 12-256 characters')
    if new_password != confirm_password: raise HTTPException(400,'New password confirmation does not match')
    if verify_password(new_password,user.password_hash): raise HTTPException(400,'Choose a password different from the current password')
    user.password_hash=hash_password(new_password); user.session_version += 1; db.commit()
    audit(db,user.username,'password_changed'); request.session.clear()
    return RedirectResponse('/login',303)

@app.post('/account/api-keys/{key_id}/revoke')
def revoke_api_key(key_id: int, request: Request, csrf: str = Form(...), db: Session = Depends(get_db)):
    actor=authorize(request,db); require_csrf(request,csrf)
    key=db.query(ApiKey).filter_by(id=key_id,user_id=actor['id'],revoked_at=None).first()
    if not key: raise HTTPException(404,'API key not found')
    key.revoked_at=datetime.now(timezone.utc); db.commit(); audit(db,actor['username'],'api_key_revoked',key.name)
    return RedirectResponse('/account/security',303)
