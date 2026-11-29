# API Documentation

FastAPI generates interactive OpenAPI documentation at `/docs` and the schema at `/openapi.json`. All `/api/v1/*` endpoints require an authenticated browser session in the current release.

## Read endpoints
- `GET /api/v1/dashboard` - aggregate target, assessment, finding, and severity counts.
- `GET /api/v1/targets` - registered target inventory.
- `GET /api/v1/assessments/{assessment_id}` - assessment and finding summary.
- `GET /api/v1/assessments/{assessment_id}/status` - status, progress, message, cancellation flag, and error.

## Browser workflows
- `POST /targets` - create an authorized target (CSRF-protected form).
- `POST /targets/{target_id}/assess` - enqueue a passive assessment (CSRF-protected form).
- `POST /assessments/{assessment_id}/cancel` - request cancellation (CSRF-protected form).
- `POST /findings/{finding_id}/status` - update finding workflow status (CSRF-protected form).

The API currently has read-only JSON endpoints and relies on the authenticated session cookie. API keys, OAuth, granular RBAC, and a versioned write API are not implemented yet. Do not treat the current API as a production integration contract.


The assessment detail page uses the status endpoint to poll progress. Cancellation is requested through the CSRF-protected browser form at `POST /assessments/{id}/cancel`.
