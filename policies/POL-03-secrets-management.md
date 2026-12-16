# POL-03: Secrets management

Policy ID: POL-03
Severity: critical

## Policy
Secrets are never stored in source code, configuration files in the repository, container images or logs.

## Requirements
- API keys, passwords, tokens, private keys and connection strings come from the environment or the approved secret manager at run time.
- `.env` files and key files are git-ignored and never committed.
- Secrets are never written to logs, error messages, URLs or analytics events.
- A secret that was ever committed is treated as leaked: rotate it, then remove it.

## Violations (what reviewers and the checker flag)
- String literals that look like passwords, API keys, tokens or private keys.
- Secrets placed in URL query strings.
- Logging a request, header or config object that contains a secret.
- Copying `.env` or key files into a container image.

## Compliant pattern
Code reads secrets via `os.environ` / the secret-manager client and redacts them in logs.

## How to report
Cite this policy as POL-03. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
