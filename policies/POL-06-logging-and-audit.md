# POL-06: Logging hygiene and audit trail

Policy ID: POL-06
Severity: high

## Policy
Logs must not contain personal data or secrets, and security-relevant actions must leave an audit record.

## Requirements
- Never log passwords, tokens, full card numbers, national IDs, health data or full request bodies containing personal data. Mask or omit them.
- Write an audit event (who, what, which record, when, outcome) for: login and logout, failed logins, permission or role changes, data exports, bulk or record deletion, and changes to security settings.
- Error responses to clients never include stack traces, SQL or internal paths.

## Violations (what reviewers and the checker flag)
- `log.info(f'login {username} {password}')` or logging a whole request/user object.
- A delete, export or role-change function with no audit log call.
- Returning `str(exception)` or a traceback in an HTTP response.

## Compliant pattern
Sensitive fields are redacted before logging, and an audit helper is called in security-relevant operations.

## How to report
Cite this policy as POL-06. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
