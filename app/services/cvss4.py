"""CVSS v4.0 vector validation, scoring integration, and severity helpers.

Numeric scoring delegates to the Red Hat Product Security CVSS reference
library. WebVuln Hunter does not implement an approximate scoring formula.
"""

BASE = {
    'AV': {'N','A','L','P'}, 'AC': {'L','H'}, 'AT': {'N','P'},
    'PR': {'N','L','H'}, 'UI': {'N','P','A'},
    'VC': {'H','L','N'}, 'VI': {'H','L','N'}, 'VA': {'H','L','N'},
    'SC': {'H','L','N'}, 'SI': {'S','H','L','N'}, 'SA': {'S','H','L','N'},
}
OPTIONAL = {
    'E': {'X','A','P','U'}, 'CR': {'X','H','M','L'}, 'IR': {'X','H','M','L'}, 'AR': {'X','H','M','L'},
    'MAV': {'X','N','A','L','P'}, 'MAC': {'X','L','H'}, 'MAT': {'X','N','P'},
    'MPR': {'X','N','L','H'}, 'MUI': {'X','N','P','A'},
    'MVC': {'X','N','L','H'}, 'MVI': {'X','N','L','H'}, 'MVA': {'X','N','L','H'},
    'MSC': {'X','N','L','H'}, 'MSI': {'X','N','L','H','S'}, 'MSA': {'X','N','L','H','S'},
    'S': {'X','N','P'}, 'AU': {'X','N','Y'}, 'R': {'X','A','U','I'},
    'V': {'X','D','C'}, 'RE': {'X','L','M','H'}, 'U': {'X','Clear','Green','Amber','Red'},
}
OPTIONAL_ORDER = (
    'E', 'CR', 'IR', 'AR', 'MAV', 'MAC', 'MAT', 'MPR', 'MUI',
    'MVC', 'MVI', 'MVA', 'MSC', 'MSI', 'MSA',
    'S', 'AU', 'R', 'V', 'RE', 'U',
)
# FIRST CVSS v4.0 Specification, Table 23: every metric must appear in
# this exact order. Missing optional metrics are allowed; reordering is not.
METRIC_ORDER = tuple(BASE) + OPTIONAL_ORDER
THREAT_METRICS = {'E'}
ENVIRONMENTAL_METRICS = {
    'CR', 'IR', 'AR', 'MAV', 'MAC', 'MAT', 'MPR', 'MUI',
    'MVC', 'MVI', 'MVA', 'MSC', 'MSI', 'MSA',
}

class CVSSVectorError(ValueError):
    pass


class CVSSScoringUnavailable(CVSSVectorError):
    """Raised when the required CVSS scoring dependency is not installed."""


def parse_cvss4_vector(vector: str) -> dict:
    if not isinstance(vector, str) or len(vector) > 512:
        raise CVSSVectorError('Vector must be a string no longer than 512 characters')
    if vector != vector.strip():
        raise CVSSVectorError('Vector must not contain leading or trailing whitespace')
    parts = vector.split('/')
    if not parts or parts[0] != 'CVSS:4.0':
        raise CVSSVectorError('Vector must start with CVSS:4.0/')
    metrics = {}
    supplied_order = []
    for item in parts[1:]:
        if item.count(':') != 1:
            raise CVSSVectorError(f'Invalid metric component: {item[:30]}')
        key, value = item.split(':', 1)
        if key in metrics:
            raise CVSSVectorError(f'Duplicate metric: {key}')
        allowed = BASE.get(key, OPTIONAL.get(key))
        if allowed is None:
            raise CVSSVectorError(f'Unknown CVSS v4.0 metric: {key}')
        if value not in allowed:
            raise CVSSVectorError(f'Invalid value for {key}: {value}')
        metrics[key] = value
        supplied_order.append(key)
    expected_order = sorted(supplied_order, key=METRIC_ORDER.index)
    if supplied_order != expected_order:
        raise CVSSVectorError('Invalid metric ordering; use FIRST CVSS v4.0 Table 23 order')
    missing = sorted(set(BASE) - set(metrics))
    if missing:
        raise CVSSVectorError('Missing required base metrics: ' + ', '.join(missing))
    # Canonical order follows FIRST CVSS v4.0 Specification, Table 23.
    ordered = {key: metrics[key] for key in BASE}
    ordered.update({key: metrics[key] for key in OPTIONAL_ORDER if key in metrics})
    normalized = 'CVSS:4.0/' + '/'.join(f'{k}:{v}' for k, v in ordered.items())
    return {'version':'4.0','vector':normalized,'metrics':ordered,'score':None,
            'severity':None,'nomenclature':None,'score_status':'not_calculated',
            'note':'Vector syntax validated; numeric scoring has not yet been requested.'}


def cvss4_severity(score: float) -> str:
    """Map a CVSS v4.0 numeric score to FIRST qualitative severity."""
    if not isinstance(score, (int, float)) or isinstance(score, bool) or not 0.0 <= score <= 10.0:
        raise CVSSVectorError('CVSS score must be a number from 0.0 to 10.0')
    if score == 0.0:
        return 'None'
    if score < 4.0:
        return 'Low'
    if score < 7.0:
        return 'Medium'
    if score < 9.0:
        return 'High'
    return 'Critical'


def cvss4_nomenclature(vector: str) -> str:
    metrics = parse_cvss4_vector(vector)['metrics']
    has_threat = any(metrics.get(key, 'X') != 'X' for key in THREAT_METRICS)
    has_environmental = any(metrics.get(key, 'X') != 'X' for key in ENVIRONMENTAL_METRICS)
    if has_threat and has_environmental:
        return 'CVSS-BTE'
    if has_threat:
        return 'CVSS-BT'
    if has_environmental:
        return 'CVSS-BE'
    return 'CVSS-B'


def calculate_cvss4_score(vector: str) -> dict:
    """Calculate a CVSS v4.0 score using the Red Hat CVSS reference library.

    The library is an explicit runtime dependency. If it is unavailable, fail
    closed rather than returning a fabricated or incomplete score.
    """
    parsed = parse_cvss4_vector(vector)
    try:
        from cvss import CVSS4
    except ImportError as exc:
        raise CVSSScoringUnavailable(
            'CVSS scoring dependency is unavailable. Install project requirements (cvss==3.6).'
        ) from exc
    try:
        calculator = CVSS4(parsed['vector'])
        scores = calculator.scores()
        severities = calculator.severities()
        score = float(scores[0])
        severity = str(severities[0])
    except Exception as exc:
        raise CVSSVectorError(f'CVSS v4.0 scoring failed: {type(exc).__name__}') from exc
    expected_severity = cvss4_severity(score)
    if severity != expected_severity:
        raise CVSSVectorError('CVSS library severity did not match FIRST severity boundaries')
    metrics = parsed['metrics']
    nomenclature = cvss4_nomenclature(parsed['vector'])
    return {
        **parsed,
        'score': round(score, 1),
        'severity': severity,
        'nomenclature': nomenclature,
        'score_status': 'calculated',
        'note': 'Score calculated by the Red Hat CVSS v4.0 reference library; display this score with its vector.',
    }
