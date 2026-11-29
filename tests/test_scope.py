import pytest
from fastapi import HTTPException
from app.services.scope import validate_target_url, validate_target_metadata

def test_localhost_lab_target_allowed():
    p=validate_target_url('http://127.0.0.1:8000',True,'LOCAL LAB')
    assert p.hostname=='127.0.0.1'

def test_lab_mode_rejects_public_target():
    with pytest.raises(HTTPException): validate_target_url('https://example.com',True,'')

def test_invalid_scheme_rejected():
    with pytest.raises(HTTPException): validate_target_url('file:///etc/passwd',True,'')



@pytest.mark.parametrize('url', ['http://127.0.0.1:99999', 'http://[::1'])
def test_malformed_target_authority_is_rejected(url):
    with pytest.raises(HTTPException):
        validate_target_url(url, True, 'LOCAL LAB')


def test_target_metadata_requires_path_only_scope_patterns():
    fields = validate_target_metadata(' Lab ', ' Owner ', '', '/app\\n/api*', '/logout')
    assert fields['name'] == 'Lab'
    assert fields['scope_paths'] == '/app\\n/api*'
    with pytest.raises(HTTPException):
        validate_target_metadata('Lab', 'Owner', '', 'https://evil.example/', '')
    with pytest.raises(HTTPException):
        validate_target_metadata('Lab', 'Owner', '', '//evil.example/path', '')



@pytest.mark.parametrize('url', [
    'http://127.0.0.1/?token=secret',
    'http://127.0.0.1/#fragment',
])
def test_target_base_url_rejects_query_and_fragment(url):
    with pytest.raises(HTTPException, match='query, or fragment'):
        validate_target_url(url, True, 'LOCAL LAB')
