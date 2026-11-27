# Read-only posture review runbook

## Purpose

Produce a reproducible findings register while keeping data collection and remediation outside this public sample.

## 1. Confirm authorization

- Record the tenant scope, review owner, approved systems, and review window.
- Define the policy thresholds before examining the output.
- Treat every remediation as a separate change request.

## 2. Minimize permissions

For live work, start with reporting APIs and the smallest documented read permissions that cover the approved scope. Do not request write permissions for a posture review. Use a dedicated identity, time-bound access where available, and an approval record. Permission names and API behavior must be checked against current Microsoft documentation before use.

This repository intentionally contains no live collector because collection requirements vary by tenant, licensing, consent model, and engagement authorization.

## 3. Minimize the data

Transform authorized exports into the local schema before analysis:

- replace display names and object IDs with engagement-local evidence keys;
- omit e-mail addresses, host names, IP addresses, tokens, and user content;
- include only fields required by a configured rule;
- store the source export in the approved evidence system, not in Git.

Never commit a real tenant snapshot to this repository.

## 4. Validate and analyze

```bash
python3 -m unittest discover -s tests -v
python3 src/m365_posture.py path/to/sanitized-snapshot.json > posture-review.md
```

The analyzer exits with code `2` on malformed JSON or unsupported schema. Do not bypass validation to obtain a report.

## 5. Review findings

For every finding:

1. Verify the source record and its collection time.
2. Check exceptions, reporting latency, licensing, and platform eligibility.
3. Identify an accountable owner.
4. Record the decision: remediate, accept, investigate, or false positive.
5. Create a separately authorized change with rollback and verification steps.

## 6. Close the review

- Retain only the approved evidence set.
- Remove local working copies according to the engagement retention policy.
- Document unresolved risks and their owners.
- Re-run the same version of the analyzer after remediation and compare individual findings, not only totals.

## Recovery and safety

The analyzer is read-only and stateless. If a run is interrupted, discard its partial output and run it again from the same sanitized snapshot. No tenant rollback is applicable because this repository performs no tenant changes.
