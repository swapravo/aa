# POL-02: Encryption in transit

Policy ID: POL-02
Severity: critical

## Policy
All network traffic carrying company or customer data must use TLS 1.2 or later with certificate verification.

## Requirements
- External and internal service calls use https:// (or the TLS variant of the protocol).
- Certificate verification is never disabled.
- Database, cache and message-broker connections require TLS (e.g. `sslmode=require`, `ssl=True`).
- Servers redirect HTTP to HTTPS and send HSTS.

## Violations (what reviewers and the checker flag)
- `requests.get(url, verify=False)` or an `ssl` context with `CERT_NONE` / `check_hostname = False`.
- Calling an `http://` URL that carries credentials, tokens or personal data.
- A database URL without TLS options for a non-local host.
- Downgrading to TLS 1.0/1.1 or allowing SSLv3.

## Compliant pattern
Every outbound client uses https URLs and default (verifying) TLS settings; connection strings for remote hosts set TLS.

## How to report
Cite this policy as POL-02. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
