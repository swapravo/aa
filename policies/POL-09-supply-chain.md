# POL-09: Dependencies and supply chain

Policy ID: POL-09
Severity: medium

## Policy
Only vetted, pinned dependencies from approved registries may be used, and code must never fetch and run code at run time.

## Requirements
- Dependencies are pinned to exact versions (lock file or `==` pins) and come from the approved registry.
- No installing packages, downloading scripts or `eval`/`exec` of fetched content at run time.
- Container images use pinned base images and are rebuilt to pick up security patches.
- Remote code (plugins, models, notebooks) is loaded only from approved, integrity-checked sources.

## Violations (what reviewers and the checker flag)
- `subprocess.run(['pip', 'install', ...])` inside application code.
- `exec(requests.get(url).text)` or `curl ... | sh`.
- Unpinned requirements in a production service.
- `torch.load` / `pickle.load` of a model downloaded from a URL.

## Compliant pattern
Dependencies are declared in pinned manifests; application code never installs or executes downloaded code.

## How to report
Cite this policy as POL-09. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
