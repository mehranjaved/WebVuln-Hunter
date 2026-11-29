import hashlib
import pytest
from app.services.risk import calculate_risk
from app.services.evidence import redact
from app.services.scope import path_in_scope
from app.core.security import hash_password, verify_password

def test_password_hash_and_verify():
    encoded=hash_password('CorrectHorseBatteryStaple!')
    assert encoded != 'CorrectHorseBatteryStaple!'
    assert verify_password('CorrectHorseBatteryStaple!',encoded)
    assert not verify_password('wrong',encoded)

def test_risk_score_is_transparent_and_bounded():
    assert calculate_risk('Critical','High') == 10
    assert calculate_risk('High','Medium') == 6
    assert calculate_risk('Low','Low') == 1.25

def test_redaction_removes_common_secrets():
    safe=redact('Authorization: Bearer abc123\npassword=hunter2\nSet-Cookie: sid=private; HttpOnly')
    assert 'abc123' not in safe and 'hunter2' not in safe and 'private' not in safe
    assert '[REDACTED]' in safe

def test_scope_matching_and_exclusions():
    assert path_in_scope('/app/profile','/app')
    assert not path_in_scope('/admin','/app')
    assert not path_in_scope('/app/delete/1','/app','/app/delete*')

def test_scope_exclusion_wins_over_allow_rule():
    assert not path_in_scope('/app/private/export','/app','/app/private/*')

def test_scope_allowlist_supports_wildcards():
    assert path_in_scope('/api/v1/health','/api/*')
    assert not path_in_scope('/private/admin','/api/*')
