# POL-10: Secure configuration and deployment

Policy ID: POL-10
Severity: high

## Policy
Production configuration must be secure by default.

## Requirements
- Debug modes and interactive debuggers are off in production (`debug=False`, `DEBUG = False`).
- CORS allows only listed origins; never `*` together with credentials.
- Session cookies are `Secure`, `HttpOnly` and `SameSite=Lax` or `Strict`.
- Responses send security headers (CSP, X-Content-Type-Options, frame-ancestors / X-Frame-Options, HSTS).
- Admin and internal services are not exposed on public interfaces; services bind to the interfaces they need.

## Violations (what reviewers and the checker flag)
- `app.run(debug=True)` or `DEBUG = True` in a production settings module.
- `CORS(app, origins='*', supports_credentials=True)`.
- `response.set_cookie('session', v)` without secure flags.
- Exposing an admin panel or database port on `0.0.0.0` without access control.

## Compliant pattern
Configuration comes from environment-specific settings with secure defaults; security middleware is enabled.

## How to report
Cite this policy as POL-10. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
