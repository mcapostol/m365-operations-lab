# Security and data handling

## Public repository boundary

Only synthetic data belongs in this repository. Do not submit:

- tenant IDs, domains, object IDs, e-mail addresses, host names, or IP addresses;
- access tokens, certificates, secrets, configuration exports, or screenshots;
- device inventories, user content, security incidents, or customer findings.

## Reporting a problem

Open a GitHub issue for defects that contain no sensitive information. For a suspected credential or data exposure, do not open a public issue: remove public access through the repository host, rotate affected credentials through the owning service, preserve an authorized incident record, and notify the responsible owner.

## Design boundary

The analyzer performs no network calls and has no write path to Microsoft 365. That boundary is intentional. Live collection and remediation require separate authorization, least-privilege access, current platform documentation, audit logging, and change control.
