# User Guide

## Sign in
Use the initial administrator credentials configured through environment variables. The application has no built-in production password; configure a unique `ADMIN_PASSWORD` and strong `SECRET_KEY` before startup. The current release provisions one initial admin; a user-management interface is not yet included.

## Register an asset
Open Targets, provide a descriptive name, exact base URL, owner, authorization reference, allowed paths, and exclusions. Keep localhost training mode enabled for local labs. Remote targets are disabled unless the operator enables them in server configuration.

## Run an assessment
Select **Run passive assessment**. The assessment is queued as an in-process background task. Its detail page displays progress and supports a cancellation request. The scanner requests the target base page, and if in scope, `robots.txt` and `sitemap.xml`. It also inventories same-origin HTML links within the configured page budget. It does not authenticate, fuzz parameters, submit forms, follow redirects, or execute exploit payloads.

## Review findings
Open Findings or an assessment detail page. A finding's severity is a rule-level assessment; confidence describes how directly the observation supports it. Internal risk is `severity base × confidence factor`, with Critical 10, High 8, Medium 5, Low 2.5, Informational 0.5; confidence High 1.0, Medium 0.75, Low 0.5. This is a triage aid, not CVSS.

Update finding workflow status only after analyst review. `Confirmed` should be used only after independent validation.

## Export reports
Assessment detail provides HTML, JSON, and PDF downloads. Review reports for secrets and customer-sensitive information before external distribution.

## Operational notes
The current job runner is in-process and intended for a single-process local deployment. Queued jobs are not durable across a process crash. Do not expose the application publicly; use a production ASGI deployment, HTTPS, secure cookies, a durable job queue, shared rate limiting, and network egress controls before any production use.
