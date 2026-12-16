"""MCP connector for the vulnerability scanner.

Tools exposed to an MCP client (Claude, etc.):
    scan_python_source(source, filename)  review Python source, return findings
    list_vulnerability_kinds()            the closed set of kinds a finding can have

Run:
    python mcp_server.py                      stdio, for a local client
    python mcp_server.py --http               streamable HTTP on 0.0.0.0:8765/mcp (needs MCP_AUTH_TOKEN)

Remote safety:
  * HTTP mode refuses to start without MCP_AUTH_TOKEN and requires `Authorization: Bearer <token>`
    on every request (constant-time compare). Put TLS in front of it (see deploy/).
  * The server never reads files from its own disk: the client sends source text.
  * Same size / function-count limits as the web page; one scan at a time (tools.ROOT is global).
  * Errors are returned as short messages; internals stay in the server log.
"""

from __future__ import annotations

import argparse
import asyncio
import hmac
import logging
import os
import re
import shutil
import tempfile
import threading
from pathlib import Path

import harness
from extract import extract_units
from llm import LLMClient, LLMError
from prompts import KIND_DEFINITIONS
from schemas import VulnKind
from webapp import KIND_META, MAX_BYTES, MAX_UNITS, MODEL, SCAN_PASSES, SCAN_TIME_LIMIT, _enrich

from mcp.server.fastmcp import Context, FastMCP

log = logging.getLogger("vulnscan.mcp")

SCAN_LOCK = threading.Lock()          # one scan at a time
MAX_WAITING = 3                       # scans allowed to queue behind the running one
_waiting = 0
_waiting_lock = threading.Lock()
PROGRESS_RX = re.compile(r"^\[(\d+)/(\d+)\]")

mcp = FastMCP(
    "vulnerability-scanner",
    instructions=(
        "Finds security vulnerabilities in Python source using an LLM review agent. "
        "Call scan_python_source with the full source text; it returns findings with a kind, "
        "CWE and line numbers. Treat findings as leads to verify, not proof. "
        "A scan can take up to a few minutes."),
    host=os.environ.get("MCP_HOST", "0.0.0.0"),
    port=int(os.environ.get("MCP_PORT", "8765")),
)


class ScanRefused(Exception):
    """Input problem the caller can fix; the message is safe to show."""


def _validate(source: str) -> int:
    if not source.strip() or "\x00" in source:
        raise ScanRefused("The source is empty or not text.")
    if len(source.encode("utf-8")) > MAX_BYTES:
        raise ScanRefused(f"Source is too large (limit {MAX_BYTES // 1000} KB).")
    with tempfile.TemporaryDirectory(prefix="mcpcount-") as d:
        probe = Path(d) / "upload.py"
        probe.write_text(source, encoding="utf-8")
        total = len(extract_units(probe, root=d))
    if total == 0:
        raise ScanRefused("No code found in the source.")
    if total > MAX_UNITS:
        raise ScanRefused(f"Too many functions ({total}); the limit is {MAX_UNITS}.")
    return total


def _scan_blocking(source: str, filename: str, progress) -> dict:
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
                client = LLMClient(model=MODEL, timeout=60, max_retries=2, backoff_base=1.0)
                report = harness.review_file(target, client, harness.READ_ONLY_TOOLS, workers=4,
                                             progress=progress, time_limit=SCAN_TIME_LIMIT,
                                             passes=SCAN_PASSES)
                return _enrich(report.to_dict(), filename)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
    finally:
        with _waiting_lock:
            _waiting -= 1


@mcp.tool()
async def scan_python_source(source: str, ctx: Context, filename: str = "snippet.py") -> dict:
    """Review Python source code for security vulnerabilities.

    Use when the user wants a security review of Python code they have pasted or opened.
    Send the complete file text in `source`; the server cannot read your files.

    Returns {file, findings: [{kind, label, cwe, line_numbers, function, description}],
    errors: [...], complete: bool, hint?: str}. `complete` is false when part of the file
    could not be reviewed (model errors, time limit); then absence of findings proves nothing.
    Line numbers refer to the submitted source (1-based).
    """
    name = Path(filename or "snippet.py").name[:120]
    try:
        total = _validate(source)
        LLMClient(model=MODEL)  # fails fast if no API key is configured
    except ScanRefused as e:
        raise ValueError(str(e)) from None
    except LLMError:
        raise ValueError("The server has no model API key configured.") from None

    loop = asyncio.get_running_loop()

    def progress(msg: str) -> None:
        m = PROGRESS_RX.match(msg)
        if m:
            asyncio.run_coroutine_threadsafe(
                ctx.report_progress(int(m.group(1)), total, f"reviewed {m.group(1)}/{total} functions"),
                loop)

    try:
        return await asyncio.to_thread(_scan_blocking, source, name, progress)
    except ScanRefused as e:
        raise ValueError(str(e)) from None
    except Exception:
        log.exception("scan failed")
        raise ValueError("The scan failed unexpectedly. Please try again.") from None


@mcp.tool()
def list_vulnerability_kinds() -> list[dict]:
    """List every vulnerability kind a finding can have, with its CWE and a definition.

    Use to interpret results or to explain what the scanner does and does not look for.
    """
    return [{"kind": k.value, "label": KIND_META[k][0], "cwe": KIND_META[k][1],
             "definition": KIND_DEFINITIONS[k]} for k in VulnKind]


# --------------------------------------------------------------------------
# HTTP wrapper with bearer auth
# --------------------------------------------------------------------------

class BearerAuth:
    """ASGI middleware: 401 unless `Authorization: Bearer <token>` matches."""

    def __init__(self, app, token: str) -> None:
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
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
