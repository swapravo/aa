"""Minimal Gemini API client (stdlib only) for File Search stores and grounded generation.

    client = GeminiClient()                       # GEMINI_API_KEY from .env / environment
    store = client.create_store("org-policies")
    op = client.upload_to_store(store["name"], Path("policies/POL-01.md"), "POL-01", {"policy_id": "POL-01"})
    client.wait(op)
    reply = client.generate("gemini-...", system, user_text, stores=[store["name"]])

Retries 429 / 5xx / timeouts with exponential backoff and jitter (honours Retry-After).
GEMINI_BASE_URL overrides the endpoint (used by the offline tests).
"""

from __future__ import annotations

import json
import os
import random
import re
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

import llm  # noqa: F401  (loads .env into the environment)

BASE = os.environ.get("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com").rstrip("/")
RETRYABLE = {408, 429, 500, 502, 503, 504}


class GeminiError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, body: str = ""):
        super().__init__(message)
        self.status, self.body = status, body


@dataclass
class Citation:
    title: str            # document display name, e.g. "POL-01 Encryption of data at rest"
    text: str             # retrieved chunk text (may be partial)
    metadata: dict = field(default_factory=dict)


@dataclass
class GeminiReply:
    text: str
    model: str
    finish_reason: str | None
    citations: list[Citation]
    usage: dict
    raw: dict = field(repr=False, default_factory=dict)


def _quota_exhausted(code: int, text: str) -> bool:
    """A 429 for a daily quota will not clear by waiting seconds: fail at once instead of retrying."""
    return code == 429 and bool(re.search(r"PerDay|per day|daily", text, re.I))


def _retry_delay(text: str) -> float | None:
    """Gemini puts the wait for per-minute limits in the error body: "retryDelay": "37s"."""
    m = re.search(r'"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"', text)
    return min(float(m.group(1)), 60.0) if m else None


class GeminiClient:
    def __init__(self, api_key: str | None = None, timeout: float = 120, max_retries: int = 4,
                 backoff_base: float = 1.5, base_url: str | None = None):
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if not self.api_key:
            raise GeminiError("No Gemini API key: set GEMINI_API_KEY in .env or the environment.")
        self.timeout, self.max_retries, self.backoff_base = timeout, max_retries, backoff_base
        self.base = (base_url or BASE).rstrip("/")

    # ------------------------------------------------------------ transport

    def _call(self, method: str, url: str, body: bytes | None = None, headers: dict | None = None,
              want_headers: bool = False):
        hdrs = {"x-goog-api-key": self.api_key, **(headers or {})}
        last: Exception | None = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    data = r.read()
                    parsed = json.loads(data) if data.strip() else {}
                    return (parsed, dict(r.headers)) if want_headers else parsed
            except urllib.error.HTTPError as e:
                text = e.read().decode(errors="replace")
                msg = _error_message(text) or e.reason
                last = GeminiError(f"Gemini API {method} {url.split('?')[0].replace(self.base, '')} "
                                   f"failed [{e.code}]: {msg}", e.code, text)
                if e.code not in RETRYABLE or attempt == self.max_retries or _quota_exhausted(e.code, text):
                    raise last from None
                wait = _retry_after(e.headers) or _retry_delay(text) or self._backoff(attempt)
            except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError) as e:
                last = GeminiError(f"Gemini API unreachable: {e}")
                if attempt == self.max_retries:
                    raise last from None
                wait = self._backoff(attempt)
            time.sleep(wait)
        raise last or GeminiError("request failed")

    def _backoff(self, attempt: int) -> float:
        return random.uniform(0, min(30.0, self.backoff_base * 2 ** attempt))

    def _json(self, method: str, path: str, payload: dict | None = None, query: str = ""):
        body = json.dumps(payload).encode() if payload is not None else None
        hdrs = {"Content-Type": "application/json"} if body is not None else {}
        return self._call(method, f"{self.base}/v1beta/{path}{query}", body, hdrs)

    # ------------------------------------------------------------ stores

    def create_store(self, display_name: str) -> dict:
        return self._json("POST", "fileSearchStores", {"displayName": display_name})

    def get_store(self, name: str) -> dict:
        return self._json("GET", name)

    def list_stores(self) -> list[dict]:
        out, token = [], ""
        while True:
            d = self._json("GET", "fileSearchStores", query=f"?pageSize=20{'&pageToken=' + token if token else ''}")
            out += d.get("fileSearchStores", [])
            token = d.get("nextPageToken", "")
            if not token:
                return out

    def list_documents(self, store: str) -> list[dict]:
        out, token = [], ""
        while True:
            d = self._json("GET", f"{store}/documents", query=f"?pageSize=20{'&pageToken=' + token if token else ''}")
            out += d.get("documents", [])
            token = d.get("nextPageToken", "")
            if not token:
                return out

    def delete_document(self, name: str) -> None:
        self._json("DELETE", name, query="?force=true")

    def delete_store(self, name: str) -> None:
        self._json("DELETE", name, query="?force=true")

    def upload_to_store(self, store: str, path: Path, display_name: str,
                        metadata: dict[str, str] | None = None, mime_type: str = "text/plain") -> dict:
        """Upload a file straight into a store (resumable upload protocol). Returns the operation."""
        data = Path(path).read_bytes()
        meta = {"displayName": display_name, "mimeType": mime_type,
                "customMetadata": [{"key": k, "stringValue": str(v)} for k, v in (metadata or {}).items()]}
        start, headers = self._call(
            "POST", f"{self.base}/upload/v1beta/{store}:uploadToFileSearchStore",
            json.dumps(meta).encode(),
            {"X-Goog-Upload-Protocol": "resumable", "X-Goog-Upload-Command": "start",
             "X-Goog-Upload-Header-Content-Length": str(len(data)),
             "X-Goog-Upload-Header-Content-Type": mime_type, "Content-Type": "application/json"},
            want_headers=True)
        upload_url = {k.lower(): v for k, v in headers.items()}.get("x-goog-upload-url")
        if not upload_url:
            raise GeminiError(f"upload start returned no upload URL: {json.dumps(start)[:300]}")
        return self._call("POST", upload_url, data,
                          {"Content-Length": str(len(data)), "X-Goog-Upload-Offset": "0",
                           "X-Goog-Upload-Command": "upload, finalize"})

    def wait(self, operation: dict, timeout: float = 300, poll: float = 2.0) -> dict:
        """Poll a long-running operation until done; raise on its error."""
        deadline = time.monotonic() + timeout
        op = operation
        while not op.get("done"):
            if time.monotonic() > deadline:
                raise GeminiError(f"operation {op.get('name')} did not finish in {timeout}s")
            time.sleep(poll)
            op = self._json("GET", op["name"])
        if "error" in op:
            raise GeminiError(f"operation failed: {op['error'].get('message', op['error'])}")
        return op

    # ------------------------------------------------------------ models

    def list_models(self) -> list[dict]:
        out, token = [], ""
        while True:
            d = self._json("GET", "models", query=f"?pageSize=100{'&pageToken=' + token if token else ''}")
            out += d.get("models", [])
            token = d.get("nextPageToken", "")
            if not token:
                return out

    def generate(self, model: str, system: str, messages: list[dict] | str, stores: list[str] | None = None,
                 temperature: float = 0.0, max_output_tokens: int = 4096) -> GeminiReply:
        """messages: a user string, or [{"role": "user"|"model", "text": ...}, ...]."""
        if isinstance(messages, str):
            messages = [{"role": "user", "text": messages}]
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": m["role"], "parts": [{"text": m["text"]}]} for m in messages],
            "generationConfig": {"temperature": temperature, "maxOutputTokens": max_output_tokens},
        }
        if stores:
            body["tools"] = [{"fileSearch": {"fileSearchStoreNames": stores}}]
        model_path = model if model.startswith("models/") else f"models/{model}"
        d = self._json("POST", f"{model_path}:generateContent", body)
        cands = d.get("candidates") or []
        if not cands:
            reason = (d.get("promptFeedback") or {}).get("blockReason")
            raise GeminiError(f"Gemini returned no candidates{f' (blocked: {reason})' if reason else ''}")
        c = cands[0]
        text = "".join(p.get("text", "") for p in (c.get("content") or {}).get("parts", []) if not p.get("thought"))
        return GeminiReply(text, d.get("modelVersion", model), c.get("finishReason"),
                           _citations(c.get("groundingMetadata") or {}), d.get("usageMetadata", {}), d)


def _citations(gm: dict) -> list[Citation]:
    out = []
    for ch in gm.get("groundingChunks", []) or []:
        rc = ch.get("retrievedContext") or ch.get("fileSearch") or {}
        meta = {}
        for m in rc.get("customMetadata", []) or []:
            meta[m.get("key")] = m.get("stringValue", m.get("numericValue"))
        out.append(Citation(rc.get("title") or rc.get("displayName") or rc.get("uri") or "",
                            rc.get("text") or "", meta))
    return out


def _error_message(text: str) -> str:
    try:
        return json.loads(text).get("error", {}).get("message", "")[:400]
    except (ValueError, AttributeError):
        return text[:200]


def _retry_after(headers) -> float | None:
    try:
        v = headers.get("Retry-After") if headers else None
        return min(60.0, float(v)) if v else None
    except (TypeError, ValueError):
        return None
