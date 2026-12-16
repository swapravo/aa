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
from pathlib import Path

from mcp import types
from mcp.server.fastmcp import Context, FastMCP
from mcp.shared.exceptions import McpError

import harness
from extract import extract_units
from llm import LLMError, LLMResponse, LLMTimeoutError, Usage
from prompts import KIND_DEFINITIONS, SYSTEM_PROMPT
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

def _units(source: str):
    if not source.strip() or "\x00" in source:
        raise ScanRefused("The source is empty or not text.")
    if len(source.encode("utf-8")) > MAX_BYTES:
        raise ScanRefused(f"Source is too large (limit {MAX_BYTES // 1000} KB).")
    with tempfile.TemporaryDirectory(prefix="mcpunits-") as d:
        probe = Path(d) / "upload.py"
        probe.write_text(source, encoding="utf-8")
        units = extract_units(probe, root=d)
    if not units:
        raise ScanRefused("No code found in the source.")
    if len(units) > MAX_UNITS:
        raise ScanRefused(f"Too many functions ({len(units)}); the limit is {MAX_UNITS}.")
    return units


def _scan_blocking(source: str, filename: str, client: SamplingClient, progress) -> dict:
    global _waiting
    with _waiting_lock:
        if _waiting >= MAX_WAITING:
            raise ScanRefused("The scanner is busy. Try again in a minute.")
        _waiting += 1
    try:
        with SCAN_LOCK:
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
    finally:
        with _waiting_lock:
            _waiting -= 1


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
        units = _units(source)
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
