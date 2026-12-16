# POL-05: Input validation and safe interpreters

Policy ID: POL-05
Severity: high

## Policy
All external input is validated against an explicit schema, and is never passed to an interpreter (SQL, shell, template, deserializer, path) without the safe API for that interpreter.

## Requirements
- Validate type, length, range and format of every field from requests, files, queues and third-party APIs.
- SQL uses bound parameters or the ORM; shell commands use argument lists without `shell=True`; templates auto-escape; file paths are confined to an allowed directory.
- Deserialize untrusted data only with safe formats (JSON, `yaml.safe_load`); never `pickle`, `marshal` or `yaml.load` on input.
- Only allow-listed fields may be assigned from a request body to a model (no mass assignment).

## Violations (what reviewers and the checker flag)
- String-built SQL with request data.
- `subprocess.run(cmd, shell=True)` or `os.system` with input.
- `pickle.loads` on a cookie, upload or message.
- `setattr(user, k, v)` for every key in the request body.

## Compliant pattern
Input passes through a schema/validator (pydantic, marshmallow, explicit checks) before use, and each sink uses its safe API.

## How to report
Cite this policy as POL-05. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
