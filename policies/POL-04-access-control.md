# POL-04: Authentication and authorization on every endpoint

Policy ID: POL-04
Severity: critical

## Policy
Every endpoint and every operation on a record must check who the caller is and whether they may act on that specific record. Access is denied by default.

## Requirements
- Every route requires authentication unless it is explicitly listed as public (health checks, login, static assets).
- Object-level authorization: a record fetched by an ID from the request must be checked for ownership or role before it is returned or changed.
- Role checks use the server-side session or verified token, never a role, user id or flag sent by the client.
- Tokens are verified (signature, expiry, audience) before use.

## Violations (what reviewers and the checker flag)
- A route with no auth decorator or check performing a read or write of non-public data.
- Fetching `Order.get(request.args['id'])` and returning it with no ownership check (IDOR).
- Trusting `request.json['is_admin']` or a `role` header.
- `jwt.decode(..., options={'verify_signature': False})`.

## Compliant pattern
A shared auth decorator/middleware on the route plus an explicit ownership or permission check on the fetched record.

## How to report
Cite this policy as POL-04. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
