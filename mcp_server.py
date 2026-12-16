"""MCP connector for the vulnerability scanner. The model runs on the CLIENT.

The server holds no model API key and pays for no model calls. The reviewing is
done by the model of whoever connects (their own Claude / Copilot / ... plan):

  * Clients that support MCP *sampling*: `scan_python_source` runs the full harness
    (function splitting, system prompt + skill, strict output contract, retries with
    feedback, merging) and sends every model call back to the client through
    `sampling/createMessage`. The client may ask its user to approve these requests.
  * Clients without sampling: the client's own model does the review in its own turn,
    using `get_review_plan` (units + instructions) and `submit_findings` (the strict
    contract check). Same result format either way.

Tools:
    scan_python_source(source, filename)     full review, via the client's model (sampling)
    get_review_plan(source, filename)        functions to review + instructions (no sampling needed)
    submit_findings(source, findings, ...)   validate a review against the output contract
    list_vulnerability_kinds()               the closed set of kinds a finding can have

Run:
    python mcp_server.py            stdio, for a local client
    python mcp_server.py --http     streamable HTTP on 0.0.0.0:8765/mcp (needs MCP_AUTH_TOKEN)

Remote safety: HTTP mode refuses to start without MCP_AUTH_TOKEN and requires
`Authorization: Bearer <token>` (constant-time compare), unless MCP_PUBLIC=1 opts into open
access (safe to offer because no model key lives here). Put TLS in front (see deploy/).
The server never reads the caller's files: the client sends source text. Errors come
back as short messages; internals stay in the server log.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import hmac
import html
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path

from mcp import types
from mcp.server.fastmcp import Context, FastMCP
from mcp.shared.exceptions import McpError

import gitscan
import harness
from extract import extract_units_from_text
from llm import LLMError, LLMResponse, LLMTimeoutError, Usage
from prompts import KIND_DEFINITIONS, SYSTEM_PROMPT, build_change_system_prompt
from schemas import ContractError, DetectionResult, VulnKind
from webapp import KIND_META, MAX_BYTES, MAX_UNITS, SCAN_PASSES, _enrich

log = logging.getLogger("vulnscan.mcp")

SCAN_TIME_LIMIT = int(os.environ.get("MCP_SCAN_TIME_LIMIT", "900"))  # users may approve each request by hand
SAMPLE_TIMEOUT = int(os.environ.get("MCP_SAMPLE_TIMEOUT", "180"))     # one sampling request
SAMPLE_WORKERS = int(os.environ.get("MCP_SAMPLE_WORKERS", "2"))       # parallel requests to the client
SCAN_LOCK = threading.Lock()          # one scan at a time (tools.ROOT is process-global)
MAX_WAITING = 3
_waiting = 0
_waiting_lock = threading.Lock()
PROGRESS_RX = re.compile(r"^\[(\d+)/(\d+)\]")

# The sampled model gets no tools (the function's code is in the message), so say so.
NO_TOOLS_NOTE = ("\n\n# Tools in this session\nNo tools are available in this session. "
                 "Decide from the code you were given and reply with the JSON object only.")

mcp = FastMCP(
    "vulnerability-scanner",
    instructions=(
        "Finds security vulnerabilities in Python source. The reviewing is done by your own model: "
        "scan_python_source asks you (via MCP sampling) to review each function. If sampling is not "
        "available, call get_review_plan, review each unit yourself following its instructions, then "
        "call submit_findings once with all findings. Treat findings as leads to verify, not proof."),
    host=os.environ.get("MCP_HOST", "0.0.0.0"),
    port=int(os.environ.get("MCP_PORT", "8765")),
)


class ScanRefused(Exception):
    """Input problem the caller can fix; the message is safe to show."""


# --------------------------------------------------------------------------
# A harness-compatible LLM client whose calls go to the MCP client
# --------------------------------------------------------------------------

class SamplingClient:
    """Duck-types llm.LLMClient: chat(messages, **params) -> LLMResponse.

    Called from harness worker threads; each call is shipped to the event loop
    as a sampling/createMessage request to the connected client.
    """

    model = "client model (MCP sampling)"

    def __init__(self, ctx: Context, loop: asyncio.AbstractEventLoop, timeout: float = SAMPLE_TIMEOUT):
        self.ctx, self.loop, self.timeout = ctx, loop, timeout

    def chat(self, messages, max_tokens: int = 6000, temperature: float | None = None, **_ignored) -> LLMResponse:
        system = SYSTEM_PROMPT
        convo: list[types.SamplingMessage] = []
        for m in messages:
            if m["role"] == "system":
                system = m["content"]
            elif m["role"] in ("user", "assistant"):
                convo.append(types.SamplingMessage(
                    role=m["role"], content=types.TextContent(type="text", text=m.get("content") or "")))
        coro = self.ctx.session.create_message(
            convo, max_tokens=max_tokens, system_prompt=system + NO_TOOLS_NOTE, temperature=temperature,
            include_context="none",
            model_preferences=types.ModelPreferences(intelligencePriority=0.9, speedPriority=0.3, costPriority=0.1),
            related_request_id=self.ctx.request_id)
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)
        try:
            result = fut.result(self.timeout)
        except concurrent.futures.TimeoutError:
            fut.cancel()
            raise LLMTimeoutError(f"the client did not answer a sampling request within {self.timeout}s") from None
        except McpError as e:  # e.g. the user declined the request
            raise LLMError(f"the client refused the sampling request: {e.error.message}") from None

        blocks = result.content if isinstance(result.content, list) else [result.content]
        text = "".join(b.text for b in blocks if isinstance(b, types.TextContent))
        finish = "length" if result.stopReason == "maxTokens" else "stop"
        return LLMResponse(content=text, model=result.model or "client", finish_reason=finish, usage=Usage())


def _client_can_sample(ctx: Context) -> bool:
    return ctx.session.check_client_capability(types.ClientCapabilities(sampling=types.SamplingCapability()))


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

def _units(source: str, filename: str = "snippet.py"):
    if not source.strip() or "\x00" in source:
        raise ScanRefused("The source is empty or not text.")
    if len(source.encode("utf-8")) > MAX_BYTES:
        raise ScanRefused(f"Source is too large (limit {MAX_BYTES // 1000} KB).")
    name = Path(filename or "snippet.py").name[:120]
    units = extract_units_from_text(source, name if name.endswith(".py") else name + ".py")
    if not units:
        raise ScanRefused("No code found in the source.")
    if len(units) > MAX_UNITS:
        raise ScanRefused(f"Too many functions ({len(units)}); the limit is {MAX_UNITS}.")
    return units


class _Slot:
    """One running job at a time, at most MAX_WAITING queued; refuse beyond that."""

    def __enter__(self):
        global _waiting
        with _waiting_lock:
            if _waiting >= MAX_WAITING:
                raise ScanRefused("The scanner is busy. Try again in a minute.")
            _waiting += 1
        SCAN_LOCK.acquire()
        return self

    def __exit__(self, *exc):
        global _waiting
        SCAN_LOCK.release()
        with _waiting_lock:
            _waiting -= 1


def _scan_blocking(source: str, filename: str, client: SamplingClient, progress) -> dict:
    with _Slot():
            tmp = Path(tempfile.mkdtemp(prefix="mcpscan-"))
            try:
                target = tmp / "upload.py"
                target.write_text(source, encoding="utf-8")
                report = harness.review_file(target, client, set(), workers=SAMPLE_WORKERS,
                                             progress=progress, time_limit=SCAN_TIME_LIMIT,
                                             passes=SCAN_PASSES)
                out = _enrich(report.to_dict(), filename)
                out.pop("hint", None)  # billing hints are about the server's key, which isn't used here
                out["complete"] = not out["errors"]
                return out
            finally:
                shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# Tools
# --------------------------------------------------------------------------

@mcp.tool()
async def scan_python_source(source: str, ctx: Context, filename: str = "snippet.py") -> dict:
    """Review Python source code for security vulnerabilities, using your own model via MCP sampling.

    Use when the user wants a security review of Python code. Send the complete file text in
    `source`; the server cannot read your files. Each function becomes one sampling request to
    you (your user may be asked to approve them). If your client does not support sampling this
    tool says so: use get_review_plan and submit_findings instead.

    Returns {file, findings: [{kind, label, cwe, line_numbers, function, description}],
    errors: [...], complete: bool}. `complete` is false when part of the file could not be
    reviewed; then absence of findings proves nothing. Line numbers are 1-based in `source`.
    """
    name = Path(filename or "snippet.py").name[:120]
    try:
        total = len(_units(source))
    except ScanRefused as e:
        raise ValueError(str(e)) from None
    if not _client_can_sample(ctx):
        raise ValueError("Your MCP client does not support sampling, so the server cannot borrow your model. "
                         "Call get_review_plan, review each unit yourself, then call submit_findings.")

    loop = asyncio.get_running_loop()

    def progress(msg: str) -> None:
        m = PROGRESS_RX.match(msg)
        if m:
            asyncio.run_coroutine_threadsafe(
                ctx.report_progress(int(m.group(1)), total, f"reviewed {m.group(1)}/{total} functions"), loop)

    try:
        return await asyncio.to_thread(_scan_blocking, source, name, SamplingClient(ctx, loop), progress)
    except ScanRefused as e:
        raise ValueError(str(e)) from None
    except Exception:
        log.exception("scan failed")
        raise ValueError("The scan failed unexpectedly. Please try again.") from None


@mcp.tool()
def get_review_plan(source: str, filename: str = "snippet.py") -> dict:
    """Split Python source into review units and return the reviewing instructions.

    Use when scan_python_source reports that sampling is unavailable, or when you prefer to do
    the review in your own turn. Read `instructions` once, review every unit in `units` against
    it, then call submit_findings with the combined findings (line numbers as in `source`).
    Does not call any model.
    """
    try:
        units = _units(source, filename)
    except ScanRefused as e:
        raise ValueError(str(e)) from None
    return {
        "file": Path(filename or "snippet.py").name[:120],
        "instructions": SYSTEM_PROMPT,
        "units": [u.to_dict() for u in units],
        "next_step": "Review each unit, then call submit_findings once with all findings "
                     '(each {"kind": <one of list_vulnerability_kinds>, "line_numbers": [..]}).',
    }


@mcp.tool()
def submit_findings(source: str, findings: list[dict], filename: str = "snippet.py") -> dict:
    """Check a review against the output contract and return it in the scanner's report format.

    Use after reviewing the units from get_review_plan. `findings` is a list of
    {"kind": <vulnerability kind>, "line_numbers": [1-based lines in source]}.
    Malformed findings are rejected with a message saying what to fix; resubmit after fixing.
    """
    try:
        result = DetectionResult.from_dict({"findings": findings}, strict=True)
    except ContractError as e:
        raise ValueError(f"Findings break the output contract: {e}") from None
    n = len(source.splitlines())
    bad = [f.line_numbers for f in result.findings if any(not 1 <= ln <= n for ln in f.line_numbers)]
    if bad:
        raise ValueError(f"Line numbers outside the source (1..{n}): {bad}")
    report = {"file": "", "findings": [f.to_dict() for f in result.findings], "errors": [], "complete": True}
    return _enrich(report, Path(filename or "snippet.py").name[:120])


@mcp.tool()
def list_vulnerability_kinds() -> list[dict]:
    """List every vulnerability kind a finding can have, with its CWE and a definition.

    Use to interpret results, or to pick the `kind` for submit_findings.
    """
    return [{"kind": k.value, "label": KIND_META[k][0], "cwe": KIND_META[k][1],
             "definition": KIND_DEFINITIONS[k]} for k in VulnKind]



# --------------------------------------------------------------------------
# Commit-by-commit review of a public git repository
# --------------------------------------------------------------------------

GIT_HOSTS = {h.strip().lower() for h in
             os.environ.get("MCP_GIT_HOSTS", "github.com,gitlab.com,bitbucket.org,codeberg.org").split(",")
             if h.strip()}
MAX_GIT_COMMITS = 20
MAX_GIT_UNITS = 25           # changed functions reviewed per scan (each is one model request)
MAX_PLAN_UNITS = 12          # per plan: the client reviews these in its own turn
MAX_REPO_BYTES = int(os.environ.get("MCP_MAX_REPO_MB", "200")) * 1_000_000
CLONE_TIMEOUT = 120
PLAN_TTL = 3600
MAX_PLANS = 50
REPO_PATH_RX = re.compile(r"^(/[A-Za-z0-9._~-]+){2,5}/?$")
REF_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
SUBPATH_RX = re.compile(r"^[A-Za-z0-9._/ -]{1,300}$")
COMMIT_PROGRESS_RX = re.compile(r"^\[(\d+)/(\d+)\]")
PLANS: dict[str, dict] = {}
_plans_lock = threading.Lock()


def _check_repo_url(url: str) -> str:
    u = urllib.parse.urlsplit((url or "").strip())
    if u.scheme != "https" or u.username or u.password or u.port or u.query or u.fragment:
        raise ScanRefused("Give a plain public https URL, e.g. https://github.com/owner/repo")
    host = (u.hostname or "").lower()
    if host not in GIT_HOSTS:
        raise ScanRefused(f"Only public repositories on {', '.join(sorted(GIT_HOSTS))} can be scanned.")
    if not REPO_PATH_RX.match(u.path) or "/.." in u.path or "/." in u.path.replace(".git", ""):
        raise ScanRefused("That does not look like a repository URL (expected https://host/owner/repo).")
    return f"https://{host}{u.path.rstrip('/')}"


def _check_args(commits: int, ref: str | None, path: str | None) -> tuple[int, str | None, str | None]:
    if not 1 <= int(commits) <= MAX_GIT_COMMITS:
        raise ScanRefused(f"commits must be between 1 and {MAX_GIT_COMMITS}.")
    if ref and not REF_RX.match(ref):
        raise ScanRefused("ref must be a branch or tag name.")
    if path:
        path = path.strip().strip("/")
        if not SUBPATH_RX.match(path) or ".." in path.split("/"):
            raise ScanRefused("path must be a file or folder inside the repository, e.g. src/app.py")
    return int(commits), ref or None, path or None


def _dir_bytes(p: Path) -> int:
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file() and not f.is_symlink())


def _clone(url: str, ref: str | None, commits: int, dest: Path) -> None:
    """Shallow clone without a checkout (only git objects are read). https only, no redirects,
    no credentials, no user/system git config, size- and time-limited."""
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": str(dest.parent),
           "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_ALLOW_PROTOCOL": "https", "GIT_LFS_SKIP_SMUDGE": "1"}
    cmd = ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "-c", "http.followRedirects=false", "-c", "credential.helper=",
           "clone", "--quiet", "--no-checkout", "--no-tags", "--single-branch",
           f"--depth={commits * 2 + 10}"]
    if ref:
        cmd += ["--branch", ref]
    cmd += ["--", url, str(dest)]
    import subprocess
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, timeout=CLONE_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise ScanRefused("Cloning took too long; the repository may be too large.") from None
    if r.returncode:
        err = r.stderr.decode(errors="replace")
        log.info("clone failed: %s", err[:500])
        if "Remote branch" in err and "not found" in err:
            raise ScanRefused(f"Branch or tag {ref!r} was not found.")
        raise ScanRefused("Could not clone the repository. Is it public, and is the URL right?")
    if _dir_bytes(dest) > MAX_REPO_BYTES:
        raise ScanRefused(f"The repository is larger than {MAX_REPO_BYTES // 1_000_000} MB.")


def _git_finding(f: dict) -> dict:
    label, cwe = KIND_META[VulnKind(f["kind"])]
    return {**f, "label": label, "cwe": cwe, "description": KIND_DEFINITIONS[VulnKind(f["kind"])]}


def _git_report(d: dict, url: str, ref: str | None, path: str | None) -> dict:
    d["repo"] = url
    d.pop("model", None)
    d["ref"], d["path"] = ref, path
    d["findings"] = [_git_finding(f) for f in d["findings"]]
    d["complete"] = not d["errors"]
    return d


def _scan_git_blocking(url, ref, path, commits, client, progress) -> dict:
    with _Slot():
        tmp = Path(tempfile.mkdtemp(prefix="mcpgit-"))
        try:
            _clone(url, ref, commits, tmp / "repo")
            rep = gitscan.scan_repo(tmp / "repo", client, commits, None, workers=SAMPLE_WORKERS,
                                    time_limit=SCAN_TIME_LIMIT, passes=SCAN_PASSES, progress=progress,
                                    max_units=MAX_GIT_UNITS, subpath=path)
            return _git_report(rep.to_dict(), url, ref, path)
        except gitscan.GitError as e:
            log.info("git error: %s", e)
            raise ScanRefused("Could not read the repository history.") from None
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@mcp.tool()
async def scan_git_repo(repo_url: str, ctx: Context, commits: int = 5, ref: str | None = None,
                        path: str | None = None) -> dict:
    """Review a public git repository commit by commit for vulnerabilities each commit introduced.

    Use when the user wants to know whether recent changes to a public repository (GitHub, GitLab,
    Bitbucket, Codeberg) made it less secure, or which commit introduced a problem. For each changed
    Python function the review also looks at the functions it is connected to (callers that feed it
    input, callees it sends data to, found with an AST call graph), because a change can be harmless
    on its own and dangerous in combination. Runs on your own model via MCP sampling; if your client
    cannot do sampling, use get_commit_review_plan and submit_commit_findings instead.

    Args: repo_url like https://github.com/owner/repo; commits = most recent N non-merge commits
    (1-20); ref = branch or tag (default branch if omitted); path = limit to a file or folder.

    Returns {repo, commits_reviewed, changes_reviewed, findings: [{commit, subject, file, function,
    kind, label, cwe, line_numbers, code, related: [{function, relation, depth}]}], errors, notes,
    complete}. Line numbers are in the file as of that commit.
    """
    try:
        url = _check_repo_url(repo_url)
        commits, ref, path = _check_args(commits, ref, path)
    except ScanRefused as e:
        raise ValueError(str(e)) from None
    if not _client_can_sample(ctx):
        raise ValueError("Your MCP client does not support sampling, so the server cannot borrow your model. "
                         "Call get_commit_review_plan, review each change yourself, then call "
                         "submit_commit_findings.")
    loop = asyncio.get_running_loop()

    def progress(msg: str) -> None:
        m = COMMIT_PROGRESS_RX.match(msg)
        if m:
            done, total = int(m.group(1)), int(m.group(2))
            asyncio.run_coroutine_threadsafe(
                ctx.report_progress(done, total, f"reviewed {done}/{total} changed functions"), loop)

    try:
        return await asyncio.to_thread(_scan_git_blocking, url, ref, path, commits,
                                       SamplingClient(ctx, loop), progress)
    except ScanRefused as e:
        raise ValueError(str(e)) from None
    except Exception:
        log.exception("git scan failed")
        raise ValueError("The scan failed unexpectedly. Please try again.") from None


def _plan_blocking(url, ref, path, commits) -> dict:
    with _Slot():
        tmp = Path(tempfile.mkdtemp(prefix="mcpgit-"))
        try:
            _clone(url, ref, commits, tmp / "repo")
            prep = gitscan.prepare(tmp / "repo", commits, max_units=MAX_PLAN_UNITS, subpath=path)
            units = {f"u{i + 1}": u for i, u in enumerate(prep.units)}
            plan_id = uuid.uuid4().hex
            now = time.time()
            with _plans_lock:
                for k in [k for k, v in PLANS.items() if v["expires"] < now]:
                    del PLANS[k]
                while len(PLANS) >= MAX_PLANS:
                    del PLANS[min(PLANS, key=lambda k: PLANS[k]["expires"])]
                PLANS[plan_id] = {"expires": now + PLAN_TTL, "units": units, "url": url, "ref": ref,
                                  "path": path, "commits": [
                                      {"commit": c.sha, "date": c.date, "author": c.author, "subject": c.subject}
                                      for c in prep.commits], "notes": prep.notes}
            return {
                "plan_id": plan_id,
                "repo": url,
                "instructions": build_change_system_prompt(),
                "commits": PLANS[plan_id]["commits"],
                "units": [{"unit_id": uid, "commit": u.commit.short, "file": u.inp.file,
                           "function": u.inp.name, "related_functions": list(u.related_names),
                           "review_request": prep.message(u)} for uid, u in units.items()],
                "notes": prep.notes,
                "next_step": ("Follow `instructions` for every unit's `review_request`, then call "
                              "submit_commit_findings once with plan_id and all findings, each "
                              '{"unit_id", "kind", "line_numbers", "related_functions"}. '
                              "Units with no introduced vulnerability need no entry."),
            }
        except gitscan.GitError as e:
            log.info("git error: %s", e)
            raise ScanRefused("Could not read the repository history.") from None
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@mcp.tool()
async def get_commit_review_plan(repo_url: str, commits: int = 5, ref: str | None = None,
                                 path: str | None = None) -> dict:
    """Prepare a commit-by-commit review of a public git repository for you to carry out yourself.

    Use when scan_git_repo says sampling is unavailable, or when you prefer to review in your own
    turn. Returns `instructions` (read once) and `units`: one per changed Python function, each with
    a `review_request` holding the change, the old version, the diff and the related functions from
    the call graph. Review every unit, then call submit_commit_findings with the plan_id.
    Same arguments as scan_git_repo. At most 12 units per plan; narrow with path/commits if needed.
    """
    try:
        url = _check_repo_url(repo_url)
        commits, ref, path = _check_args(commits, ref, path)
        return await asyncio.to_thread(_plan_blocking, url, ref, path, commits)
    except ScanRefused as e:
        raise ValueError(str(e)) from None
    except Exception:
        log.exception("plan failed")
        raise ValueError("Preparing the review failed unexpectedly. Please try again.") from None


@mcp.tool()
def submit_commit_findings(plan_id: str, findings: list[dict]) -> dict:
    """Check a commit review against the output contract and return the scanner's report.

    Use after reviewing the units of get_commit_review_plan. `findings` is a list of
    {"unit_id": "u1", "kind": <vulnerability kind>, "line_numbers": [lines of that unit's target
    function], "related_functions": [names from that unit's related_functions, or []]}.
    Only vulnerabilities the change introduces belong here. Malformed findings are rejected with
    a message saying what to fix; resubmit after fixing. Plans expire after an hour.
    """
    with _plans_lock:
        plan = PLANS.get(plan_id)
    if not plan or plan["expires"] < time.time():
        raise ValueError("Unknown or expired plan_id. Call get_commit_review_plan again.")
    if not isinstance(findings, list):
        raise ValueError("findings must be a list.")
    by_unit: dict[str, list[dict]] = {}
    for i, f in enumerate(findings):
        if not isinstance(f, dict) or f.get("unit_id") not in plan["units"]:
            raise ValueError(f"findings[{i}]: unit_id must be one of {', '.join(plan['units'])}.")
        by_unit.setdefault(f["unit_id"], []).append({k: v for k, v in f.items() if k != "unit_id"})
    out = []
    for uid, fs in by_unit.items():
        u = plan["units"][uid]
        try:
            result = DetectionResult.from_dict({"findings": fs}, related_allowed=set(u.related_names))
            result.validate_against(u.inp)
        except ContractError as e:
            raise ValueError(f"Unit {uid} ({u.inp.file}:{u.inp.name}): {e}") from None
        out += [gitscan.finding_from(u, f).to_dict() for f in result.findings]
    d = {"commits_reviewed": plan["commits"], "changes_reviewed": len(plan["units"]), "findings": out,
         "errors": [], "notes": plan["notes"]}
    return _git_report(d, plan["url"], plan["ref"], plan["path"])


# --------------------------------------------------------------------------
# Info page (HTTP mode): how to connect this server to Claude
# --------------------------------------------------------------------------

CONNECT_PAGE = (Path(__file__).resolve().parent / "web" / "connect.html").read_text(encoding="utf-8")
HOST_RX = re.compile(r"^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$")
PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "public, max-age=300",
}


def _public_url(request) -> str:
    """The URL clients should add. MCP_PUBLIC_URL wins; else built from the (validated) request host."""
    if os.environ.get("MCP_PUBLIC_URL"):
        return os.environ["MCP_PUBLIC_URL"]
    host = request.headers.get("host", "")
    if not HOST_RX.match(host):
        return "https://<this-server>/mcp"
    scheme = "http" if host.startswith(("localhost", "127.0.0.1")) else "https"
    return f"{scheme}://{host}/mcp"


@mcp.custom_route("/", methods=["GET", "HEAD"])
async def connect_page(request):
    from starlette.responses import HTMLResponse
    page = CONNECT_PAGE.replace("{{MCP_URL}}", html.escape(_public_url(request)))
    return HTMLResponse(page, headers=PAGE_HEADERS)


# --------------------------------------------------------------------------
# HTTP wrapper with bearer auth
# --------------------------------------------------------------------------

class BearerAuth:
    """ASGI middleware: 401 unless `Authorization: Bearer <token>` matches."""

    def __init__(self, app, token: str) -> None:
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope, receive, send):
        public_page = scope.get("path") == "/" and scope.get("method") in ("GET", "HEAD")
        if scope["type"] == "http" and not public_page:
            supplied = b""
            for k, v in scope["headers"]:
                if k == b"authorization" and v[:7].lower() == b"bearer ":
                    supplied = v[7:].strip()
            if not hmac.compare_digest(supplied, self.token):
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"application/json"),
                                        (b"www-authenticate", b"Bearer")]})
                await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
                return
        await self.app(scope, receive, send)


def build_http_app():
    if os.environ.get("MCP_PUBLIC") == "1":
        # Open to anyone. Acceptable because the server holds no model key: every model call
        # runs on the caller's own model. Size/queue limits still apply; rate-limit at the proxy.
        log.warning("MCP_PUBLIC=1: serving without authentication")
        return mcp.streamable_http_app()
    token = os.environ.get("MCP_AUTH_TOKEN", "")
    if len(token) < 32:
        raise SystemExit("Refusing to start: set MCP_AUTH_TOKEN to a random string of 32+ characters "
                         "(e.g. `openssl rand -hex 32`).")
    return BearerAuth(mcp.streamable_http_app(), token)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO)
    if args.http:
        import uvicorn
        uvicorn.run(build_http_app(), host=mcp.settings.host, port=mcp.settings.port,
                    log_level="info", proxy_headers=True)
    else:
        mcp.run("stdio")


if __name__ == "__main__":
    main()
