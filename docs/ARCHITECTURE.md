# Architecture

- `app/main.py`: FastAPI composition, HTML routes, API routes, authentication flow, middleware.
- `app/core`: environment settings, SQLAlchemy engine/session, password and CSRF helpers.
- `app/models`: SQLAlchemy entities (users, targets, assessments, findings, evidence, audit log).
- `app/services/scope.py`: URL/network boundary validation and path scope matching.
- `app/services/scanner.py`: asynchronous passive HTTP assessment and rule-to-finding mapping.
- `app/services/evidence.py`: redaction and SHA-256 integrity digest.
- `app/services/risk.py`: transparent internal triage score.
- `app/services/reports.py`: report data contract and PDF rendering.
- `app/templates`, `app/static`: responsive server-rendered interface.
- `tests`: unit and application smoke tests.

FastAPI is used for its ASGI support and generated OpenAPI docs. SQLAlchemy 2.x keeps persistence portable. SQLite keeps local setup simple. Assessment requests enqueue an in-process FastAPI background task. Each task opens its own SQLAlchemy session, revalidates target authorization immediately before scanning, reports progress through the assessment status API, and checks cancellation between network phases. The crawler is bounded by a hard page budget, remains on the exact target origin, and enforces included and excluded paths. This is suitable for a single-process local deployment; production multi-worker deployments should replace it with a durable queue such as Celery or RQ. Alembic manages schema evolution, including upgrades from the first SQLite schema.
