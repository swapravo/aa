# Organizational security policies

Every commit and every scanner run is checked against these policies. The compliance checker (`compliance.py`) sends the full text of every policy here, together with the code, to the model over OpenRouter, so editing a file in this folder changes what is enforced on the next run.

| ID | Policy | Severity |
|---|---|---|
| POL-01 | [Encryption of data at rest](POL-01-encryption-at-rest.md) | critical |
| POL-02 | [Encryption in transit](POL-02-encryption-in-transit.md) | critical |
| POL-03 | [Secrets management](POL-03-secrets-management.md) | critical |
| POL-04 | [Authentication and authorization on every endpoint](POL-04-access-control.md) | critical |
| POL-05 | [Input validation and safe interpreters](POL-05-input-handling.md) | high |
| POL-06 | [Logging hygiene and audit trail](POL-06-logging-and-audit.md) | high |
| POL-07 | [Approved cryptography and password storage](POL-07-approved-cryptography.md) | high |
| POL-08 | [Data retention and deletion](POL-08-data-retention.md) | medium |
| POL-09 | [Dependencies and supply chain](POL-09-supply-chain.md) | medium |
| POL-10 | [Secure configuration and deployment](POL-10-secure-configuration.md) | high |

Severity guide: critical blocks a release; high must be fixed before the next release; medium is tracked and fixed within 30 days.
