"""Web front end for the vulnerability harness.

    .venv/bin/uvicorn webapp:app --host 127.0.0.1 --port 8000

Upload a Python file; it is reviewed in the background by harness.review_file
and the findings are listed on the page.

    GET  /                    the one-page UI
    GET  /api/info            model, limits, whether an API key is configured
    GET  /api/sample          the bundled sample file (examples/vulnerable.py)
    POST /api/scan            multipart upload (field "file") -> 202 {"job_id"}
    GET  /api/jobs/{job_id}   status, live progress, and the result when done

Design notes
  * A scan takes about a minute, so the upload returns a job id straight away
    and the page polls for progress instead of holding one request open.
  * Scans run one at a time (a single worker thread). The harness points the
    file tools at the folder being reviewed through a module global, so two
    concurrent scans would see each other's files. The queue is capped.
  * The uploaded file is untrusted. It is written alone into its own temp
    directory (the only thing the model's read-only tools can see), never
    executed, and deleted afterwards. The page renders it with textContent
    only, under a strict Content-Security-Policy.
  * Each scan sends the file's code to the model provider through OpenRouter.
    The page says so.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

import harness
from extract import extract_units
from llm import LLMClient, LLMError
from prompts import KIND_DEFINITIONS
from schemas import VulnKind

log = logging.getLogger("webapp")

BASE = Path(__file__).resolve().parent
WEB_DIR = BASE / "web"
SAMPLE = BASE / "examples" / "vulnerable.py"

MAX_BYTES = 200_000       # largest upload
MAX_UNITS = 80            # functions per file; keeps one upload from burning the whole budget
MAX_PENDING = 5           # queued + running scans
JOB_TTL_SECONDS = 3600
SCAN_PASSES = int(os.environ.get("VULNSCAN_PASSES", "1"))  # review each function this many times and combine (costs scale with it)
SCAN_TIME_LIMIT = 300     # seconds; one slow model call must not block the queue forever
MODEL = harness.DEFAULT_MODEL

KIND_META = {  # label and CWE shown on the page
    VulnKind.SQL_INJECTION: ("SQL injection", "CWE-89"),
    VulnKind.COMMAND_INJECTION: ("Command injection", "CWE-78"),
    VulnKind.XSS: ("Cross-site scripting", "CWE-79"),
    VulnKind.PATH_TRAVERSAL: ("Path traversal", "CWE-22"),
    VulnKind.SSRF: ("Server-side request forgery", "CWE-918"),
    VulnKind.OPEN_REDIRECT: ("Open redirect", "CWE-601"),
    VulnKind.XXE: ("XML external entities", "CWE-611"),
    VulnKind.INSECURE_DESERIALIZATION: ("Unsafe deserialisation", "CWE-502"),
    VulnKind.HARDCODED_SECRET: ("Hardcoded secret", "CWE-798"),
    VulnKind.WEAK_CRYPTO: ("Weak cryptography", "CWE-327"),
    VulnKind.MISSING_AUTH: ("Missing or broken authorisation", "CWE-862"),
    VulnKind.RACE_CONDITION: ("Race condition", "CWE-362"),
    VulnKind.BUFFER_OVERFLOW: ("Buffer overflow", "CWE-120"),
    VulnKind.USE_AFTER_FREE: ("Use after free", "CWE-416"),
    VulnKind.OTHER: ("Other security flaw", ""),
}


# --------------------------------------------------------------------------
# Jobs
# --------------------------------------------------------------------------

@dataclass
class Job:
    id: str
    filename: str
    total: int
    status: str = "queued"            # queued | running | done | error
    done: int = 0
    log: list[str] = field(default_factory=list)
    result: dict | None = None
    error: str | None = None
    created: float = field(default_factory=time.time)


JOBS: dict[str, Job] = {}
JOBS_LOCK = threading.Lock()
WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")
PROGRESS_RX = re.compile(r"^\[(\d+)/(\d+)\]")


def _purge_old_jobs() -> None:
    cutoff = time.time() - JOB_TTL_SECONDS
    for jid in [j.id for j in JOBS.values() if j.created < cutoff and j.status in ("done", "error")]:
        del JOBS[jid]


def _enrich(report: dict, filename: str) -> dict:
    """Add display fields to the harness report and swap in the uploaded name."""
    report["file"] = filename
    problems = " ".join(e["error"] for e in report["errors"])
    if "[402]" in problems or "credits" in problems.lower():
        report["hint"] = ("The model provider refused requests because the OpenRouter account is out of "
                          "credits. Add credits and scan again.")
    elif "[429]" in problems:
        report["hint"] = "The model provider is rate limiting requests. Wait a minute and scan again."
    for f in report["findings"]:
        label, cwe = KIND_META[VulnKind(f["kind"])]
        f.update(label=label, cwe=cwe, description=KIND_DEFINITIONS[VulnKind(f["kind"])])
    return report


def _run_job(job: Job, source: str) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="vulscan-"))
    try:
        job.status = "running"
        target = tmp / "upload.py"
        target.write_text(source, encoding="utf-8")

        def progress(msg: str) -> None:
            job.log.append(msg[:300])
            del job.log[:-300]
            m = PROGRESS_RX.match(msg)
            if m:
                job.done = int(m.group(1))

        client = LLMClient(model=MODEL, timeout=60, max_retries=2, backoff_base=1.0)
        report = harness.review_file(target, client, harness.READ_ONLY_TOOLS, workers=4,
                                     progress=progress, time_limit=SCAN_TIME_LIMIT, passes=SCAN_PASSES)
        job.result = _enrich(report.to_dict(), job.filename)
        job.done = job.total
        job.status = "done"
    except Exception:  # never leak internals to the page
        log.exception("scan %s failed", job.id)
        job.error = "The scan failed unexpectedly. Please try again."
        job.status = "error"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# App
# --------------------------------------------------------------------------

app = FastAPI(title="Vulnerability scanner", docs_url=None, redoc_url=None, openapi_url=None)

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
    return response


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


@app.get("/api/info")
def info() -> dict:
    try:
        LLMClient(model=MODEL)
        configured = True
    except LLMError:
        configured = False
    return {"model": MODEL, "max_bytes": MAX_BYTES, "max_functions": MAX_UNITS,
            "api_key_configured": configured}


@app.get("/api/sample")
def sample() -> PlainTextResponse:
    return PlainTextResponse(SAMPLE.read_text(encoding="utf-8"))


@app.post("/api/scan", status_code=202)
async def scan(file: UploadFile = File(...)) -> dict:
    name = Path(file.filename or "upload.py").name[:120]
    if not name.lower().endswith(".py"):
        raise HTTPException(400, "Please upload a Python file (.py).")

    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, f"File is too large (limit {MAX_BYTES // 1000} KB).")
    try:
        source = data.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "The file is not valid UTF-8 text.") from None
    if "\x00" in source or not source.strip():
        raise HTTPException(400, "The file is empty or not a text file.")

    try:
        LLMClient(model=MODEL)
    except LLMError:
        raise HTTPException(503, "The server has no OpenRouter API key configured.") from None

    with tempfile.TemporaryDirectory(prefix="vulcount-") as d:  # count units before queueing
        probe = Path(d) / "upload.py"
        probe.write_text(source, encoding="utf-8")
        total = len(extract_units(probe, root=d))
    if total == 0:
        raise HTTPException(400, "No code found in the file.")
    if total > MAX_UNITS:
        raise HTTPException(413, f"Too many functions ({total}); the limit is {MAX_UNITS}.")

    with JOBS_LOCK:
        _purge_old_jobs()
        if sum(j.status in ("queued", "running") for j in JOBS.values()) >= MAX_PENDING:
            raise HTTPException(429, "The scanner is busy. Try again in a minute.")
        job = Job(id=uuid.uuid4().hex, filename=name, total=total)
        JOBS[job.id] = job
    WORKER.submit(_run_job, job, source)
    return {"job_id": job.id, "total": total}


@app.get("/api/jobs/{job_id}")
def job_status(job_id: str) -> dict:
    job = JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "Unknown or expired scan.")
    ahead = sum(1 for j in JOBS.values()
                if j.status == "queued" and j.created < job.created) if job.status == "queued" else 0
    return {"status": job.status, "filename": job.filename, "done": job.done, "total": job.total,
            "queued_ahead": ahead, "log": job.log[-60:], "result": job.result, "error": job.error}


app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")
