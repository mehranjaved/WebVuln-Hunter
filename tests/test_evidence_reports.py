import hashlib

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.models import Assessment, Evidence, Finding, RetestRecord, Target
from app.services.evidence import store_evidence
from app.services.reports import html_report, pdf_report, report_data


@pytest.fixture
def db():
    engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
    @event.listens_for(engine, 'connect')
    def enable_foreign_keys(connection, record):
        cursor = connection.cursor()
        cursor.execute('PRAGMA foreign_keys=ON')
        cursor.close()
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    with Session() as session:
        yield session
    engine.dispose()


def make_assessment(db, name):
    target = Target(name=name, base_url='http://127.0.0.1/' + name.lower(), owner='Test',
                    authorization_ref='LOCAL LAB', lab_mode=True)
    db.add(target)
    db.flush()
    assessment = Assessment(target_id=target.id, status='completed', profile='passive')
    db.add(assessment)
    db.flush()
    return assessment


def make_finding(db, assessment, title):
    finding = Finding(assessment_id=assessment.id, rule_id='TEST', title=title,
        category='Test', severity='Low', confidence='High', status='New',
        endpoint='http://127.0.0.1/', description='Description',
        observation='password=topsecret', evidence='password=topsecret',
        remediation='Rotate exposed credential', impact='Credential disclosure',
        risk_score=1.0)
    db.add(finding)
    db.flush()
    return finding


def test_evidence_rejects_missing_or_cross_assessment_finding(db):
    first = make_assessment(db, 'First')
    second = make_assessment(db, 'Second')
    finding = make_finding(db, first, 'Finding')
    with pytest.raises(ValueError, match='belong to'):
        store_evidence(db, second.id, 'test', 'safe content', finding.id)
    with pytest.raises(ValueError, match='does not exist'):
        store_evidence(db, first.id, 'test', 'safe content', 99999)


def test_evidence_is_redacted_hashed_and_included_in_reports(db):
    assessment = make_assessment(db, 'Report target')
    finding = make_finding(db, assessment, 'Evidence-backed finding')
    evidence = store_evidence(db, assessment.id, 'http_observation',
                              'Authorization: Bearer abc123\npassword=secret-value', finding.id)
    db.add(RetestRecord(finding_id=finding.id, tester='Analyst', outcome='Passed',
                        notes='password=secret-retest'))
    db.commit()

    assert 'abc123' not in evidence.content_redacted
    assert 'secret-value' not in evidence.content_redacted
    assert evidence.sha256 == hashlib.sha256(evidence.content_redacted.encode()).hexdigest()

    data = report_data(db, assessment.id)
    exported = data['findings'][0]
    assert exported['impact'] == 'Credential disclosure'
    assert exported['evidence'][0]['id'] == evidence.id
    assert exported['evidence'][0]['sha256'] == evidence.sha256
    assert exported['retests'][0]['outcome'] == 'Passed'
    assert 'secret-retest' not in exported['retests'][0]['notes']
    assert evidence.sha256 in html_report(data)
    assert b'%PDF' in pdf_report(data)
    assert b'abc123' not in pdf_report(data)



def test_secret_redaction_covers_headers_and_persisted_findings(db):
    from app.services.evidence import redact
    from app.services.scanner import add_finding

    assessment = make_assessment(db, 'Redaction')
    target = db.get(Target, assessment.target_id)
    finding = add_finding(
        db, assessment, target, 'TEST-REDACT', 'Redaction test', 'Test',
        'Low', 'High', 'http://127.0.0.1/redact', 'Description',
        'Cookie: sessionid=secret-cookie-value\\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz\\npassword=secret-password',
        'Fix it', 'Potential secret disclosure',
    )
    assert 'secret-cookie-value' not in finding.observation
    assert 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz' not in finding.observation
    assert 'secret-password' not in finding.observation
    assert '[REDACTED]' in finding.observation

    aws_key = 'AKIA' + 'A' * 16
    assert aws_key not in redact('aws_access_key=' + aws_key)
    assert 'secret-cookie-value' not in redact('Cookie: sessionid=secret-cookie-value')



def test_target_deletion_removes_assessment_children_and_preserves_audit_log(db):
    from app.models import AnalystNote, AuditLog, FrameworkMapping
    from app.services.cleanup import delete_target_history

    assessment = make_assessment(db, 'Delete target')
    target = db.get(Target, assessment.target_id)
    finding = make_finding(db, assessment, 'Delete finding')
    store_evidence(db, assessment.id, 'assessment_note', 'safe evidence')
    store_evidence(db, assessment.id, 'finding_note', 'safe evidence', finding.id)
    db.add(AnalystNote(finding_id=finding.id, author='Analyst', body='note'))
    db.add(RetestRecord(finding_id=finding.id, tester='Analyst', outcome='Passed', notes='retest'))
    db.add(FrameworkMapping(finding_id=finding.id, framework='OWASP', reference='A01', explanation='mapping'))
    db.add(AuditLog(username='admin', action='target_created', detail='history'))
    db.commit()

    delete_target_history(db, target)
    db.commit()

    assert db.get(Target, target.id) is None
    assert db.query(Assessment).filter_by(id=assessment.id).count() == 0
    assert db.query(Finding).filter_by(id=finding.id).count() == 0
    assert db.query(Evidence).filter_by(assessment_id=assessment.id).count() == 0
    assert db.query(AnalystNote).filter_by(finding_id=finding.id).count() == 0
    assert db.query(RetestRecord).filter_by(finding_id=finding.id).count() == 0
    assert db.query(FrameworkMapping).filter_by(finding_id=finding.id).count() == 0
    assert db.query(AuditLog).filter_by(action='target_created').count() == 1



def test_reports_only_publish_cvss_when_vector_and_score_are_valid(db):
    assessment = make_assessment(db, 'CVSS report')
    finding = make_finding(db, assessment, '<script>alert(1)</script>')
    finding.cvss_vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N'
    finding.cvss_score = 9.9
    finding.cvss_source = 'FIRST reference example'
    db.commit()

    data = report_data(db, assessment.id)
    exported = data['findings'][0]
    assert exported['cvss_score'] == 9.9
    assert exported['cvss_severity'] == 'Critical'
    assert exported['cvss_nomenclature'] == 'CVSS-B'
    html = html_report(data)
    assert '<script>' not in html
    assert '&lt;script&gt;' in html

    finding.cvss_vector = 'malformed-vector'
    db.commit()
    invalid = report_data(db, assessment.id)['findings'][0]
    assert invalid['cvss_score'] is None
    assert invalid['cvss_severity'] is None
    assert invalid['cvss_status'] == 'invalid_or_incomplete_stored_score'
