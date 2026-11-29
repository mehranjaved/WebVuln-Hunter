# CVSS v4.0 scoring

WebVuln Hunter validates the analyst-provided CVSS v4.0 vector, calculates its
numeric score through the Red Hat Product Security `cvss` Python library
(`cvss==3.6`), and stores the normalized vector, score, and source/provenance.

## How it works

1. An Admin or Analyst enters a complete CVSS v4.0 vector and a source note on
   the finding detail page.
2. The application validates required Base metrics and optional metric values.
   It rejects vectors whose metric ordering does not exactly follow FIRST CVSS v4.0 Specification,
   Table 23; malformed ordering is not silently normalized.
3. The application delegates scoring to `cvss.CVSS4`; it does not use an
   approximate local formula.
4. The score is checked against FIRST severity boundaries and stored alongside
   the vector and source note.
5. The authenticated investigation API exposes score, severity, vector,
   source, and metric-group nomenclature.

## Score nomenclature

- `CVSS-B`: Base metrics only.
- `CVSS-BT`: Base plus an explicitly selected Threat metric.
- `CVSS-BE`: Base plus one or more explicitly selected Environmental metrics.
- `CVSS-BTE`: Base plus explicitly selected Threat and Environmental metrics.

Supplemental metrics do not affect the numeric score and do not change this
nomenclature. Omitted optional metrics are treated as Not Defined.

## Severity bands

| Score | Rating |
|---:|---|
| 0.0 | None |
| 0.1–3.9 | Low |
| 4.0–6.9 | Medium |
| 7.0–8.9 | High |
| 9.0–10.0 | Critical |

## Important limitations

- Scores are based on analyst-selected metrics. Passive scanner observations
  do not automatically determine a CVSS vector.
- A score is meaningful only when the vector and its source/provenance are
  reviewed and retained with it.
- The Red Hat library is an external LGPL-3.0-or-later dependency and is not
  vendored into this repository.
- The current local build environment could not install the dependency because
  package-index network access was unavailable. Scoring integration tests
  therefore require `pip install -r requirements.txt` in an online or
  pre-provisioned environment.
- The full FIRST reference vector set has not yet been run against this build. The local parser now explicitly rejects out-of-order metrics, as required by Table 23.
  Do not describe the scorer as fully validated until that release gate passes.

## References

- FIRST CVSS v4.0 Specification: https://www.first.org/cvss/v4.0/specification-document
- FIRST CVSS v4.0 FAQ: https://www.first.org/cvss/v4.0/faq
- Red Hat Product Security Python library: https://pypi.org/project/cvss/
