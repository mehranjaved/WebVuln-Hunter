"""Assessment report data and PDF rendering.

Reports use only persisted assessment, finding, evidence, and retest records.
Evidence content is already redacted at ingestion; report rendering escapes it
again for the target output format.
"""
import io
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
from sqlalchemy.orm import Session

from app.models import Assessment, Evidence, Finding, RetestRecord, Target
from app.services.evidence import redact
from app.services.cvss4 import CVSSVectorError, cvss4_nomenclature, cvss4_severity, parse_cvss4_vector


def _iso(value):
    return value.isoformat() if value else None



def _cvss_metadata(vector, score):
    result = {'score': None, 'severity': None, 'nomenclature': None, 'status': 'not_calculated'}
    if score is None:
        if vector:
            try:
                parse_cvss4_vector(vector)
                result['status'] = 'vector_valid_score_not_calculated'
            except CVSSVectorError:
                result['status'] = 'invalid_vector'
        return result
    try:
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise CVSSVectorError('Invalid stored score type')
        severity = cvss4_severity(score)
        parsed = parse_cvss4_vector(vector)
        nomenclature = cvss4_nomenclature(parsed['vector'])
    except (CVSSVectorError, TypeError):
        result['status'] = 'invalid_or_incomplete_stored_score'
        return result
    result.update({'score': round(float(score), 1), 'severity': severity,
                   'nomenclature': nomenclature, 'status': 'calculated'})
    return result

def report_data(db: Session, assessment_id: int):
    assessment = db.get(Assessment, assessment_id)
    if not assessment:
        raise ValueError('Assessment not found')
    target = db.get(Target, assessment.target_id)
    if not target:
        raise ValueError('Assessment target not found')

    findings = (
        db.query(Finding)
        .filter_by(assessment_id=assessment.id)
        .order_by(Finding.id.asc())
        .all()
    )
    evidence = (
        db.query(Evidence)
        .filter_by(assessment_id=assessment.id)
        .order_by(Evidence.created_at.asc(), Evidence.id.asc())
        .all()
    )
    evidence_by_finding = {}
    for item in evidence:
        if item.finding_id is not None:
            evidence_by_finding.setdefault(item.finding_id, []).append({
                'id': item.id,
                'type': item.kind,
                'sha256': item.sha256,
                'created_at': _iso(item.created_at),
                'content_redacted': redact(item.content_redacted or ''),
            })

    finding_data = []
    for finding in findings:
        retests = (
            db.query(RetestRecord)
            .filter_by(finding_id=finding.id)
            .order_by(RetestRecord.created_at.asc(), RetestRecord.id.asc())
            .all()
        )
        cvss = _cvss_metadata(finding.cvss_vector, finding.cvss_score)
        finding_data.append({
            'id': finding.id,
            'rule_id': finding.rule_id,
            'title': finding.title,
            'severity': finding.severity,
            'confidence': finding.confidence,
            'status': finding.status,
            'endpoint': redact(finding.endpoint or ''),
            'description': redact(finding.description or ''),
            'observation': redact(finding.observation or ''),
            'impact': redact(finding.impact or ''),
            'remediation': redact(finding.remediation or ''),
            'risk_score': finding.risk_score,
            'cvss_score': cvss['score'],
            'cvss_severity': cvss['severity'],
            'cvss_nomenclature': cvss['nomenclature'],
            'cvss_status': cvss['status'],
            'cvss_vector': finding.cvss_vector,
            'cvss_source': redact(finding.cvss_source or ''),
            'created_at': _iso(finding.created_at),
            'evidence': evidence_by_finding.get(finding.id, []),
            'retests': [{
                'tester': retest.tester,
                'outcome': retest.outcome,
                'notes': redact(retest.notes or ''),
                'created_at': _iso(retest.created_at),
            } for retest in retests],
        })

    summary = {
        severity: sum(f.severity == severity for f in findings)
        for severity in ['Critical', 'High', 'Medium', 'Low', 'Informational']
    }
    return {
        'assessment': {
            'id': assessment.id,
            'status': assessment.status,
            'profile': assessment.profile,
            'started_at': _iso(assessment.started_at),
            'completed_at': _iso(assessment.completed_at),
            'error': redact(assessment.error or '') or None,
        },
        'target': {
            'name': target.name,
            'url': redact(target.base_url or ''),
            'owner': target.owner,
            'authorization_ref': redact(target.authorization_ref or ''),
            'scope_paths': target.scope_paths,
            'excluded_paths': target.excluded_paths,
            'lab_mode': target.lab_mode,
        },
        'summary': summary,
        'evidence': [{
            'id': item.id,
            'finding_id': item.finding_id,
            'type': item.kind,
            'sha256': item.sha256,
            'created_at': _iso(item.created_at),
            'content_redacted': redact(item.content_redacted or ''),
        } for item in evidence],
        'findings': finding_data,
        'limitations': [
            'Results reflect bounded passive checks only; they are not proof that the target is free of vulnerabilities.',
            'Only explicitly authorized targets and paths should be assessed.',
            'CVSS scores are included only when calculated by the configured CVSS v4 reference library.',
        ],
    }


def pdf_report(data):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, rightMargin=42, leftMargin=42,
        topMargin=42, bottomMargin=42,
        title=f"WebVuln Hunter Assessment {data['assessment']['id']}",
        author='WebVuln Hunter',
    )
    styles = getSampleStyleSheet()
    small = ParagraphStyle('Small', parent=styles['BodyText'], fontSize=8, leading=10)
    story = [
        Paragraph('WebVuln Hunter Assessment Report', styles['Title']),
        Paragraph(escape(data['target']['name']), styles['Heading1']),
        Paragraph(
            f"Target: {escape(data['target']['url'])}<br/>"
            f"Owner: {escape(data['target']['owner'] or 'Not provided')}<br/>"
            f"Authorization reference: {escape(data['target']['authorization_ref'] or 'Not provided')}<br/>"
            f"Included scope: {escape(data['target']['scope_paths'] or '/')}<br/>"
            f"Excluded paths: {escape(data['target']['excluded_paths'] or 'None')}<br/>"
            f"Assessment #{data['assessment']['id']} · Status: {escape(data['assessment']['status'])} · "
            f"Profile: {escape(data['assessment']['profile'])}",
            styles['BodyText'],
        ),
        Paragraph(
            f"Started: {escape(data['assessment']['started_at'] or 'Unknown')} · "
            f"Completed: {escape(data['assessment']['completed_at'] or 'Not completed')}",
            small,
        ),
        Spacer(1, 12),
        Paragraph('Executive Summary', styles['Heading2']),
    ]
    for severity, count in data['summary'].items():
        story.append(Paragraph(f'{escape(severity)}: {count}', styles['BodyText']))
    story.append(Paragraph('Findings', styles['Heading1']))
    if not data['findings']:
        story.append(Paragraph('No findings were recorded for this assessment.', styles['BodyText']))

    for finding in data['findings']:
        score = finding['cvss_score']
        cvss = f"{score:.1f}" if isinstance(score, (int, float)) else 'Not calculated'
        cvss_details = (
            f" · {escape(finding['cvss_severity'])} · {escape(finding['cvss_nomenclature'])}"
            if finding.get('cvss_severity') and finding.get('cvss_nomenclature') else ''
        )
        vector = finding['cvss_vector'] or 'Not provided'
        parts = [
            Paragraph(f"#{finding['id']} · {escape(finding['severity'])} · {escape(finding['title'])}", styles['Heading2']),
            Paragraph(
                f"Status: {escape(finding['status'])} · Confidence: {escape(finding['confidence'])} · "
                f"CVSS v4.0: {cvss}{cvss_details}<br/>Endpoint: {escape(finding['endpoint'] or '')}<br/>"
                f"Vector: {escape(vector)}<br/>CVSS source: {escape(finding['cvss_source'] or 'Not provided')}",
                small,
            ),
        ]
        for heading, key in (
            ('Technical description', 'description'),
            ('Observed evidence', 'observation'),
            ('Potential impact', 'impact'),
            ('Remediation', 'remediation'),
        ):
            value = finding.get(key) or 'Not provided'
            parts.extend([Paragraph(heading, styles['Heading3']), Paragraph(escape(value).replace('\n', '<br/>'), styles['BodyText'])])

        parts.append(Paragraph('Evidence references', styles['Heading3']))
        if finding['evidence']:
            for item in finding['evidence']:
                parts.append(Paragraph(
                    f"Evidence #{item['id']} · Type: {escape(item['type'])} · "
                    f"SHA-256: {escape(item['sha256'])} · Timestamp: {escape(item['created_at'] or 'Unknown')}",
                    small,
                ))
        else:
            parts.append(Paragraph('No finding-linked evidence was recorded.', small))

        parts.append(Paragraph('Verification / retest history', styles['Heading3']))
        if finding['retests']:
            for retest in finding['retests']:
                parts.append(Paragraph(
                    f"{escape(retest['outcome'])} · {escape(retest['tester'])} · "
                    f"{escape(retest['created_at'] or 'Unknown')}<br/>{escape(retest['notes']).replace(chr(10), '<br/>')}",
                    small,
                ))
        else:
            parts.append(Paragraph('No retest has been recorded.', small))
        story.append(KeepTogether(parts))
        story.append(Spacer(1, 12))

    story.append(Paragraph('Assessment Evidence Register', styles['Heading1']))
    if data['evidence']:
        rows = [['ID', 'Finding', 'Type', 'SHA-256', 'Captured']]
        for item in data['evidence']:
            rows.append([
                str(item['id']),
                str(item['finding_id'] or 'Assessment'),
                Paragraph(escape(item['type']), small),
                Paragraph(escape(item['sha256']), small),
                Paragraph(escape(item['created_at'] or 'Unknown'), small),
            ])
        table = Table(rows, colWidths=[28, 48, 78, 210, 100], repeatRows=1)
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e8edf4')),
            ('GRID', (0, 0), (-1, -1), 0.35, colors.HexColor('#b8c2cf')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('FONTSIZE', (0, 0), (-1, -1), 7),
            ('PADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(table)
    else:
        story.append(Paragraph('No evidence was recorded.', styles['BodyText']))

    story.append(Paragraph('Limitations and Disclaimer', styles['Heading1']))
    for limitation in data['limitations']:
        story.append(Paragraph('• ' + escape(limitation), small))
    doc.build(story)
    return buf.getvalue()


def html_report(data):
    """Render a self-contained, escaped HTML report from report_data()."""
    def esc(value):
        return escape(str(value if value is not None else ''))

    finding_sections = []
    for finding in data['findings']:
        evidence_rows = ''.join(
            '<tr><td>' + esc(item['id']) + '</td><td>' + esc(item['type']) +
            '</td><td><code>' + esc(item['sha256']) + '</code></td><td>' +
            esc(item['created_at'] or 'Unknown') + '</td></tr>'
            for item in finding['evidence']
        ) or '<tr><td colspan=\"4\">No finding-linked evidence recorded.</td></tr>'
        retest_rows = ''.join(
            '<li><b>' + esc(item['outcome']) + '</b> · ' + esc(item['tester']) +
            ' · ' + esc(item['created_at'] or 'Unknown') + '<p>' + esc(item['notes']) + '</p></li>'
            for item in finding['retests']
        ) or '<li>No retest recorded.</li>'
        score = finding['cvss_score']
        score_text = f'{score:.1f}' if isinstance(score, (int, float)) else 'Not calculated'
        finding_sections.append(
            '<section class=\"finding\"><h3>#' + esc(finding['id']) + ' · ' +
            esc(finding['severity']) + ' · ' + esc(finding['title']) + '</h3>' +
            '<p><b>Status:</b> ' + esc(finding['status']) +
            ' · <b>Confidence:</b> ' + esc(finding['confidence']) +
            ' · <b>CVSS v4.0:</b> ' + esc(score_text) +
            ((' · ' + esc(finding['cvss_severity']) + ' · ' + esc(finding['cvss_nomenclature'])) if finding.get('cvss_severity') else '') + '</p>' +
            '<p><b>Endpoint:</b> ' + esc(finding['endpoint']) + '</p>' +
            '<p><b>Vector:</b> <code>' + esc(finding['cvss_vector'] or 'Not provided') +
            '</code> · <b>Source:</b> ' + esc(finding['cvss_source'] or 'Not provided') + '</p>' +
            '<h4>Technical description</h4><p>' + esc(finding['description']) + '</p>' +
            '<h4>Observed evidence</h4><pre>' + esc(finding['observation']) + '</pre>' +
            '<h4>Potential impact</h4><p>' + esc(finding['impact']) + '</p>' +
            '<h4>Remediation</h4><p>' + esc(finding['remediation']) + '</p>' +
            '<h4>Evidence references</h4><table><thead><tr><th>ID</th><th>Type</th><th>SHA-256</th><th>Timestamp</th></tr></thead><tbody>' +
            evidence_rows + '</tbody></table><h4>Verification / retest history</h4><ul>' +
            retest_rows + '</ul></section>'
        )

    severity_rows = ''.join('<li>' + esc(severity) + ': ' + esc(count) + '</li>' for severity, count in data['summary'].items())
    limitation_rows = ''.join('<li>' + esc(item) + '</li>' for item in data['limitations'])
    body = """<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<title>WebVuln Hunter Assessment Report</title>
<style>
body{font:15px/1.55 system-ui,sans-serif;max-width:1100px;margin:36px auto;padding:0 20px;color:#172033}
h1,h2,h3{line-height:1.2}header,.finding{border:1px solid #d8dee8;border-radius:10px;padding:20px;margin:18px 0}
table{border-collapse:collapse;width:100%;table-layout:fixed;overflow-wrap:anywhere}
th,td{border:1px solid #cbd3df;padding:8px;text-align:left;vertical-align:top}
th{background:#eef2f7}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:12px;border-radius:6px}
code{overflow-wrap:anywhere}.muted{color:#526174}
@media print{body{margin:0;max-width:none}.finding{break-inside:avoid}}
</style></head><body>"""
    body += '<h1>WebVuln Hunter Assessment Report</h1><header><h2>' + esc(data['target']['name']) + '</h2>'
    body += '<p><b>Target:</b> ' + esc(data['target']['url']) + '<br><b>Owner:</b> ' + esc(data['target']['owner'])
    body += '<br><b>Authorization reference:</b> ' + esc(data['target']['authorization_ref'])
    body += '<br><b>Assessment:</b> #' + esc(data['assessment']['id']) + ' · ' + esc(data['assessment']['status'])
    body += '<br><b>Started:</b> ' + esc(data['assessment']['started_at'] or 'Unknown')
    body += ' · <b>Completed:</b> ' + esc(data['assessment']['completed_at'] or 'Not completed') + '</p>'
    body += '<h3>Executive summary</h3><ul>' + severity_rows + '</ul></header><h2>Findings</h2>'
    body += ''.join(finding_sections) if finding_sections else '<p>No findings were recorded.</p>'
    body += '<h2>Limitations and disclaimer</h2><ul>' + limitation_rows + '</ul>'
    body += '<p class=\"muted\">For authorized security assessment use only.</p></body></html>'
    return body
