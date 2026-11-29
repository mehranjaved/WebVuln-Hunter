"""Non-destructive OWASP-adjacent response analysis.

These rules inspect responses already obtained by the passive scanner. They do
not submit forms, inject payloads, authenticate, or attempt exploitation.
All results are indicators requiring analyst validation.
"""
from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlsplit
import re

SQL_ERROR_PATTERNS = (
    ("MySQL", re.compile(r"SQL syntax.*?MySQL|mysql_fetch_(?:array|assoc|row)", re.I | re.S)),
    ("Oracle", re.compile(r"ORA-\d{5}", re.I)),
    ("PostgreSQL", re.compile(r"PostgreSQL.*?ERROR|pg_query\(\).*?ERROR", re.I | re.S)),
    ("SQLite", re.compile(r"SQLite(?:3)?::Exception|SQLite/JDBCDriver|sqlite3?\.OperationalError", re.I)),
    ("Microsoft SQL Server", re.compile(r"Microsoft OLE DB Provider for SQL Server|\[SQL Server\]", re.I)),
)

TOKEN_NAME = re.compile(r"(?:csrf|xsrf|authenticity|requestverification|_token)", re.I)
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


class FormInspector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag, attrs):
        attrs = {str(k).lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        if tag == "form":
            if self._current is not None:
                self.forms.append(self._current)
            self._current = {"method": (attrs.get("method") or "get").upper(), "has_token": False}
        elif tag == "input" and self._current is not None:
            name = attrs.get("name", "")
            if attrs.get("type", "").lower() == "hidden" and TOKEN_NAME.search(name):
                self._current["has_token"] = True

    def handle_endtag(self, tag):
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None

    def finish(self):
        if self._current is not None:
            self.forms.append(self._current)
            self._current = None
        return self.forms


def detect_database_errors(body: str) -> list[dict]:
    sample = (body or "")[:200_000]
    return [{"rule_id": "INJ-DB-ERROR-DISCLOSURE", "title": "Database error details exposed",
             "category": "Injection Indicator", "severity": "Medium", "confidence": "Medium",
             "description": "A recognizable database error signature appears in the response. This is not proof of SQL injection.",
             "observation": f"Database-specific error signature observed: {vendor}. No test payload was sent.",
             "remediation": "Return generic client-facing errors and retain diagnostics server-side. Use parameterized database queries.",
             "impact": "Database error details can disclose implementation information and aid further attacks."}
            for vendor, pattern in SQL_ERROR_PATTERNS if pattern.search(sample)]


def detect_reflected_query_input(url: str, body: str) -> list[dict]:
    """Flag metacharacter-bearing query values reflected without HTML escaping.

    This is strictly passive: it only inspects the URL and response already
    fetched. Values are never copied into evidence to avoid leaking secrets.
    """
    findings = []
    sample = (body or "")[:500_000]
    for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=False):
        if len(value) < 2 or not any(ch in value for ch in '<>"\''):
            continue
        if value in sample and value != value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;"):
            findings.append({
                "rule_id": "XSS-REFLECTED-INPUT-UNESCAPED", "title": "Potential unescaped reflected input",
                "category": "Cross-Site Scripting Indicator", "severity": "Medium", "confidence": "Low",
                "description": "A query parameter containing HTML-significant characters appears verbatim in the response. Context and browser behavior have not been validated.",
                "observation": f"Query parameter '{name[:80]}' appears unescaped in the response. Parameter value intentionally omitted.",
                "remediation": "Apply context-aware output encoding and use safe templating defaults. Validate in an isolated lab before confirming XSS.",
                "impact": "If the reflection is interpreted as markup or script in a browser context, it may enable cross-site scripting.",
            })
    return findings


def detect_csrf_form_indicators(body: str) -> list[dict]:
    parser = FormInspector()
    try:
        parser.feed((body or "")[:500_000])
        forms = parser.finish()
    except Exception:
        return []
    unsafe = [form for form in forms if form["method"] in STATE_CHANGING and not form["has_token"]]
    if not unsafe:
        return []
    methods = sorted({form["method"] for form in unsafe})
    return [{
        "rule_id": "CSRF-STATE-CHANGING-FORM-NO-TOKEN", "title": "State-changing form has no visible CSRF token",
        "category": "CSRF Protection Indicator", "severity": "Medium", "confidence": "Low",
        "description": "A state-changing HTML form does not contain a recognizable hidden anti-CSRF token field. Other defenses may exist outside the markup.",
        "observation": f"Observed {len(unsafe)} state-changing form(s) without a recognizable hidden token; methods: {', '.join(methods)}.",
        "remediation": "Use unpredictable, session-bound CSRF tokens and validate them server-side. Also configure SameSite cookies and verify Origin/Referer where appropriate.",
        "impact": "If no other CSRF defenses exist, a victim's browser may be induced to submit unwanted authenticated actions.",
    }]


def analyze_passive_response(url: str, body: str, content_type: str = "text/html") -> list[dict]:
    """Run passive response rules and return normalized potential findings."""
    findings = detect_database_errors(body)
    if "html" in (content_type or "").lower():
        findings.extend(detect_reflected_query_input(url, body))
        findings.extend(detect_csrf_form_indicators(body))
    # Avoid duplicate records when a page contains multiple signatures in one category.
    unique = {}
    for finding in findings:
        unique.setdefault(finding["rule_id"], finding)
    return list(unique.values())
