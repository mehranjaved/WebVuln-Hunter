import pytest
from app.services.cvss4 import parse_cvss4_vector, CVSSVectorError

VALID = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H'

def test_cvss4_base_vector_is_parsed_and_score_not_fabricated():
    result = parse_cvss4_vector(VALID)
    assert result['version'] == '4.0'
    assert result['metrics']['AV'] == 'N'
    assert result['score'] is None
    assert result['score_status'] == 'not_calculated'
    assert result['vector'].startswith('CVSS:4.0/')

def test_cvss4_optional_metrics_are_preserved():
    result = parse_cvss4_vector(VALID + '/E:A/CR:H')
    assert result['metrics']['E'] == 'A'
    assert result['metrics']['CR'] == 'H'

def test_cvss4_rejects_missing_base_metric():
    with pytest.raises(CVSSVectorError, match='Missing required'):
        parse_cvss4_vector('CVSS:4.0/AV:N/AC:L')

def test_cvss4_rejects_invalid_metric_value():
    with pytest.raises(CVSSVectorError, match='Invalid value'):
        parse_cvss4_vector(VALID.replace('AV:N','AV:Z'))

def test_cvss4_rejects_duplicate_and_unknown_metrics():
    with pytest.raises(CVSSVectorError, match='Duplicate'):
        parse_cvss4_vector(VALID + '/AV:N')
    with pytest.raises(CVSSVectorError, match='Unknown'):
        parse_cvss4_vector(VALID + '/ZZ:X')


def test_cvss4_optional_metrics_use_first_order_and_extended_values():
    vector = VALID + '/E:A/CR:H/IR:M/AR:L/MAV:N/MAC:L/MAT:P/MPR:N/MUI:A/MVC:H/MVI:L/MVA:N/MSC:H/MSI:S/MSA:L/S:P/AU:Y/R:A/V:C/RE:H/U:Amber'
    result = parse_cvss4_vector(vector)
    keys = list(result['metrics'])
    assert keys.index('E') < keys.index('CR') < keys.index('MAV') < keys.index('S') < keys.index('U')
    assert result['metrics']['V'] == 'C'
    assert result['metrics']['MSI'] == 'S'
    assert result['vector'].endswith('/S:P/AU:Y/R:A/V:C/RE:H/U:Amber')


@pytest.mark.parametrize(('score', 'severity'), [
    (0.0, 'None'), (0.1, 'Low'), (3.9, 'Low'),
    (4.0, 'Medium'), (6.9, 'Medium'), (7.0, 'High'),
    (8.9, 'High'), (9.0, 'Critical'), (10.0, 'Critical'),
])
def test_cvss4_severity_boundaries(score, severity):
    from app.services.cvss4 import cvss4_severity
    assert cvss4_severity(score) == severity


def test_cvss4_rejects_out_of_range_severity_score():
    from app.services.cvss4 import cvss4_severity
    with pytest.raises(CVSSVectorError):
        cvss4_severity(10.1)


def test_cvss4_calculator_matches_published_redhat_example():
    pytest.importorskip('cvss')
    from app.services.cvss4 import calculate_cvss4_score
    vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N'
    result = calculate_cvss4_score(vector)
    assert result['score'] == 9.9
    assert result['severity'] == 'Critical'
    assert result['nomenclature'] == 'CVSS-B'
    assert result['score_status'] == 'calculated'


def test_cvss4_calculator_matches_first_faq_example():
    pytest.importorskip('cvss')
    from app.services.cvss4 import calculate_cvss4_score
    vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N'
    result = calculate_cvss4_score(vector)
    assert result['score'] == 8.7
    assert result['severity'] == 'High'



def test_cvss4_nomenclature_tracks_selected_metric_groups():
    from app.services.cvss4 import cvss4_nomenclature
    assert cvss4_nomenclature(VALID) == 'CVSS-B'
    assert cvss4_nomenclature(VALID + '/E:A') == 'CVSS-BT'
    assert cvss4_nomenclature(VALID + '/CR:H') == 'CVSS-BE'
    assert cvss4_nomenclature(VALID + '/E:A/CR:H') == 'CVSS-BTE'


def test_cvss4_calculator_wrapper_uses_reference_api(monkeypatch):
    import sys
    from types import SimpleNamespace
    from app.services.cvss4 import calculate_cvss4_score

    class FakeCVSS4:
        def __init__(self, vector):
            self.vector = vector
        def scores(self):
            return (9.9,)
        def severities(self):
            return ('Critical',)

    monkeypatch.setitem(sys.modules, 'cvss', SimpleNamespace(CVSS4=FakeCVSS4))
    result = calculate_cvss4_score(VALID)
    assert result['score'] == 9.9
    assert result['severity'] == 'Critical'
    assert result['score_status'] == 'calculated'


def test_cvss4_rejects_invalid_metric_ordering():
    # FIRST Table 23 requires AV before AC; a consumer must reject, not silently
    # canonicalize, a malformed vector string.
    malformed = VALID.replace('/AV:N/AC:L', '/AC:L/AV:N')
    with pytest.raises(CVSSVectorError, match='Invalid metric ordering'):
        parse_cvss4_vector(malformed)

def test_cvss4_rejects_optional_metric_ordering_regression():
    malformed = VALID + '/CR:H/E:A'
    with pytest.raises(CVSSVectorError, match='Invalid metric ordering'):
        parse_cvss4_vector(malformed)



@pytest.mark.parametrize('vector', [' ' + VALID, VALID + ' ', '\t' + VALID, VALID + '\n'])
def test_cvss4_rejects_leading_or_trailing_whitespace(vector):
    with pytest.raises(CVSSVectorError, match='leading or trailing whitespace'):
        parse_cvss4_vector(vector)



@pytest.mark.parametrize('vector', [VALID + '/', VALID + '//E:A', VALID + '/AV', VALID + '/AV:N:EXTRA'])
def test_cvss4_rejects_empty_or_malformed_components(vector):
    with pytest.raises(CVSSVectorError):
        parse_cvss4_vector(vector)


def test_cvss4_scoring_fails_closed_when_dependency_is_missing(monkeypatch):
    import sys
    from app.services.cvss4 import calculate_cvss4_score, CVSSScoringUnavailable
    monkeypatch.setitem(sys.modules, 'cvss', None)
    with pytest.raises(CVSSScoringUnavailable):
        calculate_cvss4_score(VALID)
