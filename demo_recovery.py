"""Show how llm.py recovers from rate limits, flaky networks and timeouts.

Every scenario makes REAL calls to OpenRouter. Failures are injected in
front of the real network call (by wrapping urlopen), so the first few
attempts fail the way they would in the wild, and the retry that gets
through hits the real API.

    python3 demo_recovery.py   # key from .env or OPENROUTER_API_KEY
"""

import email.message
import http.client
import io
import json
import logging
import os
import socket
import time
import urllib.error
import urllib.request

import llm
from llm import LLMAPIError, LLMClient, LLMConnectionError, LLMError, LLMTimeoutError

logging.basicConfig(level=logging.WARNING, format="    %(asctime)s.%(msecs)03d  %(message)s",
                    datefmt="%H:%M:%S")

REAL_URLOPEN = urllib.request.urlopen
PROMPT = "Reply with exactly: recovered OK"
# Free model by default so the demo costs nothing; override with DEMO_MODEL.
MODEL = os.environ.get("DEMO_MODEL", "nvidia/nemotron-3.5-lightning:free")


# -- fault injection ----------------------------------------------------------

def http_error(code, message, headers=None):
    hdrs = email.message.Message()
    for k, v in (headers or {}).items():
        hdrs[k] = v
    body = json.dumps({"error": {"message": message, "code": code}}).encode()
    return urllib.error.HTTPError(llm.OPENROUTER_URL, code, message, hdrs, io.BytesIO(body))


class FakeOK:
    """A 200 response whose body is an OpenRouter error object."""
    def __init__(self, body): self.body = json.dumps(body).encode()
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def read(self): return self.body


def inject(faults):
    """Make the next len(faults) attempts fail with these, then go real."""
    queue = list(faults)
    attempts = {"n": 0}

    def flaky_urlopen(req, timeout=None):
        attempts["n"] += 1
        if queue:
            fault = queue.pop(0)
            if isinstance(fault, FakeOK):
                return fault
            raise fault
        return REAL_URLOPEN(req, timeout=timeout)

    llm.urllib.request.urlopen = flaky_urlopen
    return attempts


def restore():
    llm.urllib.request.urlopen = REAL_URLOPEN


def run(title, faults, **client_kw):
    print(f"\n=== {title} ===")
    attempts = inject(faults)
    client = LLMClient(model=MODEL, backoff_base=0.5, **client_kw)
    t0 = time.monotonic()
    try:
        r = client.chat(PROMPT, max_tokens=400, temperature=0)
        print(f"  RECOVERED after {attempts['n']} attempt(s) in {time.monotonic() - t0:.1f}s")
        print(f"  -> {r.content.strip()!r}  [{r.model}, {r.usage.total_tokens} tokens]")
    except LLMError as e:
        print(f"  GAVE UP after {attempts['n']} attempt(s) in {time.monotonic() - t0:.1f}s")
        print(f"  -> {type(e).__name__}: {e}")
    finally:
        restore()


# -- scenarios ----------------------------------------------------------------

if __name__ == "__main__":
    run("1. Baseline: clean call", [])

    run("2. Rate limited twice (429 + Retry-After: 2s)", [
        http_error(429, "Rate limit exceeded", {"Retry-After": "2"}),
        http_error(429, "Rate limit exceeded",
                   {"X-RateLimit-Reset": str(int((time.time() + 1.5) * 1000))}),
    ])

    run("3. Intermittent network: refused, DNS fail, reset, dropped mid-response", [
        urllib.error.URLError(ConnectionRefusedError(61, "Connection refused")),
        urllib.error.URLError(socket.gaierror(8, "nodename nor servname provided")),
        ConnectionResetError(54, "Connection reset by peer"),
        http.client.RemoteDisconnected("Remote end closed connection without response"),
    ])

    run("4. Read timeouts twice, then a fast response", [
        socket.timeout("timed out"),
        urllib.error.URLError(socket.timeout("timed out")),
    ])

    run("5. Upstream provider error hidden inside an HTTP 200, then 503", [
        FakeOK({"error": {"message": "Upstream provider returned error", "code": 502}}),
        http_error(503, "Service temporarily unavailable"),
    ])

    run("6. Outage longer than the retry budget (max_retries=2)", [
        urllib.error.URLError(OSError(51, "Network is unreachable")),
    ] * 5, max_retries=2)

    # These two use no injection: the failure is genuine.
    run("7. REAL timeout: 50 ms is too short for any real LLM call (max_retries=1)",
        [], timeout=0.05, max_retries=1)

    print("\n=== 8. REAL bad key: 401 is not retried ===")
    t0 = time.monotonic()
    try:
        LLMClient(api_key="sk-or-v1-invalid", model=MODEL).chat(PROMPT, max_tokens=5)
    except LLMAPIError as e:
        print(f"  FAILED FAST in {time.monotonic() - t0:.1f}s, retryable={e.retryable}")
        print(f"  -> {e}")
