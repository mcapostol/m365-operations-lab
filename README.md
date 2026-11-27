# M365 Operations Review Lab

A small, dependency-free reference implementation for turning a sanitized Microsoft 365 posture snapshot into a deterministic, reviewable finding register.

The repository demonstrates an engineering approach to operational work across Microsoft Entra ID, Intune, and Defender for Endpoint:

- validate inputs before drawing conclusions;
- encode review criteria as transparent rules;
- prioritize identity and endpoint risk consistently;
- separate observation from remediation;
- keep a human approval boundary around tenant changes.

Portfolio owner: **Cristian Marius Apostol**.

## What runs

```bash
python3 src/m365_posture.py samples/tenant_snapshot.json
python3 -m unittest discover -s tests -v
```

The analyzer uses only the Python standard library. It reads a local JSON file and writes a Markdown or JSON report to standard output. It never authenticates to a tenant and never changes cloud resources.

## Review model

```text
authorized read-only export
          │
          ▼
sanitize and minimize fields
          │
          ▼
schema validation ──► fail closed on ambiguous input
          │
          ▼
deterministic rules ─► severity + evidence key + next step
          │
          ▼
human validation ───► separately approved remediation
```

Current example rules cover:

| Area | Example signal | Priority |
|---|---|---|
| Entra ID | privileged identity without a registered MFA method | Critical |
| Entra ID | emergency access count differs from local policy | High |
| Intune | device unmanaged or non-compliant | High |
| Defender | device not onboarded | Critical |
| Defender | protection signatures older than local policy | Medium |

Rules are review signals, not universal compliance statements. Thresholds live in each snapshot so the output remains tied to an explicit policy assumption.

## Design decisions

- **Offline by default:** the public sample contains no authentication, secrets, tenant identifiers, or live collection code.
- **Fail closed:** malformed policy thresholds stop the run instead of producing a misleading score.
- **No opaque score:** the report exposes individual observations and next steps; remediation priority remains reviewable.
- **Evidence without personal data:** synthetic resource IDs are enough to demonstrate traceability.
- **Change separation:** collection, assessment, approval, and remediation are distinct activities.

## Repository map

```text
src/m365_posture.py          analyzer and report renderer
samples/tenant_snapshot.json synthetic input
samples/sample-report.md       example deterministic output
tests/test_m365_posture.py   targeted unit and CLI tests
RUNBOOK.md                   safe operational workflow
SECURITY.md                  data-handling boundary
```

## Scope and limitations

This is a clean public reference implementation, not a copy of a client's tenant configuration or operational tooling. It does not claim certification, attest compliance, query Microsoft Graph, verify Conditional Access evaluation, or execute remediation. A production review must use authorized data, current Microsoft documentation, organizational policy, and qualified human review.

