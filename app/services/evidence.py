import hashlib, json, re
from sqlalchemy.orm import Session
from app.models import Assessment, Evidence, Finding

_SECRET_PATTERNS = [
    (re.compile(r'(?im)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s,;]+'), r'\1[REDACTED]'),
    (re.compile(r'(?i)((?:password|passwd|token|api[_-]?key|secret|client_secret|access_token|refresh_token)\s*[=:]\s*)[^\s&;,]+'), r'\1[REDACTED]'),
    (re.compile(r'(?im)(set-cookie\s*:\s*[^=;]+=)[^;\r\n]+'), r'\1[REDACTED]'),
    (re.compile(r'(?im)(cookie\s*:\s*)([^\r\n]+)'), r'\1[REDACTED]'),
    (re.compile(r'(?i)\bAKIA[0-9A-Z]{16}\b'), '[REDACTED_AWS_ACCESS_KEY]'),
    (re.compile(r'(?s)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'), '[REDACTED_PRIVATE_KEY]'),
    (re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b'), '[REDACTED_JWT]'),
]
def redact(value: str) -> str:
    for pattern,repl in _SECRET_PATTERNS: value=pattern.sub(repl,value)
    return value

def store_evidence(db: Session, assessment_id: int, kind: str, content: str, finding_id=None):
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise ValueError('Evidence assessment does not exist')
    if finding_id is not None:
        finding = db.get(Finding, finding_id)
        if finding is None:
            raise ValueError('Evidence finding does not exist')
        if finding.assessment_id != assessment_id:
            raise ValueError('Evidence finding must belong to the supplied assessment')
    if not isinstance(kind, str) or not kind.strip() or len(kind) > 50:
        raise ValueError('Evidence kind must contain 1-50 characters')
    if not isinstance(content, str):
        raise ValueError('Evidence content must be text')
    safe=redact(content)[:100_000]
    digest=hashlib.sha256(safe.encode('utf-8')).hexdigest()
    item=Evidence(assessment_id=assessment_id,finding_id=finding_id,kind=kind.strip(),content_redacted=safe,sha256=digest)
    db.add(item); db.flush(); return item
