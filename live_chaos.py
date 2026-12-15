"""Watch llm.py hit real errors and recover from them, live.

A small "chaos proxy" runs on 127.0.0.1 between llm.py and OpenRouter.
llm.py is used unmodified; it just talks to the proxy. For each request
the proxy either breaks it for real on the socket (TCP reset, hang-up,
stall past the timeout, 429, 503, error-in-a-200) or forwards it to the
real OpenRouter API and relays the answer back.

The API key is read from .env (OPENROUTER_API_KEY=...) or the environment.

    python3 live_chaos.py              # scripted scenarios, one per error type
    python3 live_chaos.py --chaos 10   # 10 calls with random faults
    python3 live_chaos.py --model openai/gpt-4o-mini
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import random
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from llm import OPENROUTER_URL, LLMClient, LLMError

logging.getLogger("llm").setLevel(logging.ERROR)  # we print our own retry lines

# -- terminal colours ----------------------------------------------------------

TTY = sys.stdout.isatty()
def c(code, s): return f"\033[{code}m{s}\033[0m" if TTY else s
RED, GREEN, YELLOW, CYAN, DIM, BOLD = (lambda s, k=k: c(k, s) for k in ("31", "32", "33", "36", "2", "1"))

T0 = time.monotonic()
def stamp(): return DIM(f"[{time.monotonic() - T0:6.2f}s]")
def say(*a): print(stamp(), *a, flush=True)


# -- the chaos proxy -----------------------------------------------------------

FAULTS = {
    "reset":   "TCP connection reset (RST)",
    "hangup":  "server hangs up without replying",
    "stall":   "server stalls past the client timeout",
    "429":     "429 rate limited (Retry-After: 3)",
    "503":     "503 service unavailable",
    "200err":  "HTTP 200 carrying an upstream 502 error",
}


class ChaosProxy:
    def __init__(self, stall_seconds: float):
        self.plan: list[str] = []          # faults for the next requests, in order
        self.random_rate = 0.0             # chance of a random fault when plan is empty
        self.stall_seconds = stall_seconds
        self.lock = threading.Lock()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                fault = proxy.next_fault()
                if fault:
                    say(RED("  proxy  ✗"), f"injecting: {FAULTS[fault]}")
                    return proxy.break_request(self, fault)
                say(CYAN("  proxy  →"), "forwarding to openrouter.ai ...")
                proxy.forward(self, body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/api/v1/chat/completions"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def next_fault(self) -> str | None:
        with self.lock:
            if self.plan:
                f = self.plan.pop(0)
                return None if f == "ok" else f
        if random.random() < self.random_rate:
            return random.choice(list(FAULTS))
        return None

    def break_request(self, h: BaseHTTPRequestHandler, fault: str):
        if fault == "reset":
            # SO_LINGER 0 makes close() send RST instead of a graceful FIN.
            h.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            h.connection.close()
            h.close_connection = True
        elif fault == "hangup":
            h.connection.shutdown(socket.SHUT_RDWR)
            h.close_connection = True
        elif fault == "stall":
            time.sleep(self.stall_seconds)
            h.close_connection = True
        elif fault == "429":
            self.reply(h, 429, {"error": {"message": "Rate limit exceeded", "code": 429}},
                       {"Retry-After": "3"})
        elif fault == "503":
            self.reply(h, 503, {"error": {"message": "Service unavailable", "code": 503}})
        elif fault == "200err":
            self.reply(h, 200, {"error": {"message": "Upstream provider returned error", "code": 502}})

    @staticmethod
    def reply(h, status, payload, headers=None):
        data = json.dumps(payload).encode()
        h.send_response(status)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            h.send_header(k, v)
        h.end_headers()
        h.wfile.write(data)

    def forward(self, h: BaseHTTPRequestHandler, body: bytes):
        req = urllib.request.Request(OPENROUTER_URL, data=body, method="POST", headers={
            "Authorization": h.headers["Authorization"],
            "Content-Type": "application/json",
        })
        passthrough = {}
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                status, data = r.status, r.read()
                hdrs = r.headers
        except urllib.error.HTTPError as e:
            status, data, hdrs = e.code, e.read(), e.headers
        except Exception as e:  # real network trouble on the proxy's side
            say(RED("  proxy  ✗"), f"real upstream failure: {e!r}")
            return self.reply(h, 502, {"error": {"message": f"proxy upstream: {e}", "code": 502}})
        for k in ("Retry-After", "X-RateLimit-Reset"):
            if hdrs.get(k):
                passthrough[k] = hdrs[k]
        colour = GREEN if status == 200 else RED
        say(colour(f"  proxy  ←"), f"openrouter answered {status}" + (" (REAL error)" if status != 200 else ""))
        h.send_response(status)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(data)))
        for k, v in passthrough.items():
            h.send_header(k, v)
        h.end_headers()
        h.wfile.write(data)


# -- live client hooks ---------------------------------------------------------

def on_retry(attempt: int, err: LLMError, delay: float):
    say(YELLOW("  client ↻"), f"{type(err).__name__}: {str(err)[:90]}")
    say(YELLOW("  client ↻"), f"retry {attempt} - backing off {delay:.1f}s")


def countdown_sleep(delay: float):
    end = time.monotonic() + delay
    while (left := end - time.monotonic()) > 0:
        if TTY:
            bar = "█" * int(left * 4)
            print(f"\r{stamp()} {DIM('  waiting')} {left:4.1f}s {DIM(bar)}\033[K", end="", flush=True)
        time.sleep(min(0.1, left))
    if TTY:
        print("\r\033[K", end="", flush=True)


def call(client: LLMClient, prompt: str):
    say(BOLD("  client →"), f"chat({prompt!r})")
    t = time.monotonic()
    try:
        # Generous budget: reasoning models spend tokens thinking before they answer.
        r = client.chat(prompt, max_tokens=800, temperature=0)
        text = r.content.strip()[:100] or f"(no text, finish_reason={r.finish_reason})"
        say(GREEN(BOLD("  ✓ RECOVERED" if client._retried else "  ✓ OK")),
            f"{text!r}  {DIM(f'{time.monotonic() - t:.1f}s, {r.usage.total_tokens} tok')}")
        return True
    except LLMError as e:
        say(RED(BOLD("  ✗ GAVE UP")), f"{type(e).__name__}: {str(e)[:120]}")
        return False


# -- main ----------------------------------------------------------------------

SCENARIOS = [
    ("Clean call, no faults",                       []),
    ("Rate limited, twice",                         ["429", "429"]),
    ("Network flapping: reset, hang-up, reset",     ["reset", "hangup", "reset"]),
    ("Server stalls past our timeout",              ["stall"]),
    ("Provider errors: 503, then error inside 200", ["503", "200err"]),
    ("Everything at once",                          ["reset", "429", "stall", "503", "hangup"]),
    ("Long outage: more failures than retries",     ["reset"] * 10),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default=os.environ.get("DEMO_MODEL", "nvidia/nemotron-3.5-lightning:free"))
    ap.add_argument("--chaos", type=int, metavar="N", help="run N calls with random faults instead of scenarios")
    ap.add_argument("--rate", type=float, default=0.6, help="fault probability per attempt in --chaos mode")
    ap.add_argument("--timeout", type=float, default=15.0, help="client timeout per attempt (s)")
    ap.add_argument("--retries", type=int, default=5)
    args = ap.parse_args()

    if not os.environ.get("OPENROUTER_API_KEY"):
        sys.exit("Set OPENROUTER_API_KEY in .env or the environment first.")

    proxy = ChaosProxy(stall_seconds=args.timeout + 2)

    class LiveClient(LLMClient):
        _retried = False
        def chat(self, *a, **kw):
            self._retried = False
            return super().chat(*a, **kw)

    client = LiveClient(model=args.model, url=proxy.url, timeout=args.timeout,
                        max_retries=args.retries, backoff_base=0.5, backoff_max=8)
    def hook(*a):
        client._retried = True
        on_retry(*a)
    client.on_retry = hook
    client.sleep = countdown_sleep

    print(BOLD(f"\nLive chaos demo  ·  model {args.model}  ·  timeout {args.timeout}s  ·  "
               f"max {args.retries} retries  ·  proxy {proxy.url}\n"))

    ok = 0
    if args.chaos:
        proxy.random_rate = args.rate
        for i in range(1, args.chaos + 1):
            print(BOLD(f"\n── call {i}/{args.chaos} ──"))
            ok += call(client, f"Reply with exactly: call {i} done")
        total = args.chaos
    else:
        for i, (title, plan) in enumerate(SCENARIOS, 1):
            print(BOLD(f"\n── {i}. {title} ──"))
            proxy.plan = list(plan)
            ok += call(client, "Reply with exactly: recovered OK")
            proxy.plan = []
        total = len(SCENARIOS)

    print(BOLD(f"\n{ok}/{total} calls succeeded."))


if __name__ == "__main__":
    main()
