"""Minimal OpenRouter chat-completions client.

Standard library only. Reads the API key from the OPENROUTER_API_KEY
environment variable unless one is passed in.

    from llm import chat
    resp = chat("Say hi in five words.")
    print(resp.content)
"""

from __future__ import annotations

import http.client
import json
import logging
import os
import random
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Any, Callable

log = logging.getLogger(__name__)


def load_dotenv(path: str | None = None) -> None:
    """Load KEY=VALUE lines from a .env file into os.environ.
    Variables already set in the environment win. Looks in the current
    directory, then next to this file."""
    candidates = [path] if path else [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
    ]
    for p in candidates:
        if not p or not os.path.isfile(p):
            continue
        with open(p) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.removeprefix("export ").partition("=")
                value = value.strip().strip("'\"")
                os.environ.setdefault(key.strip(), value)
        return


load_dotenv()

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_MODEL = "anthropic/claude-sonnet-4.5"

# Status codes worth retrying: request timeout, rate limit, server-side errors.
RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504, 520, 522, 524, 529}


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------

class LLMError(Exception):
    """Base class for every error raised by this module."""


class LLMTimeoutError(LLMError):
    """The request timed out (after all retries)."""


class LLMConnectionError(LLMError):
    """Network failure reaching OpenRouter (after all retries)."""


class LLMAPIError(LLMError):
    """OpenRouter (or the upstream provider) returned an error."""

    def __init__(self, message: str, status: int | None = None,
                 body: Any = None, retry_after: float | None = None):
        super().__init__(f"[{status}] {message}" if status else message)
        self.status = status
        self.body = body
        self.retry_after = retry_after

    @property
    def retryable(self) -> bool:
        return self.status in RETRYABLE_STATUS


class LLMResponseError(LLMError):
    """The response came back but could not be parsed."""


# --------------------------------------------------------------------------
# Response
# --------------------------------------------------------------------------

@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cost: float | None = None  # USD, when OpenRouter reports it


@dataclass
class LLMResponse:
    content: str
    model: str
    finish_reason: str | None
    usage: Usage
    id: str | None = None
    tool_calls: list[dict] = field(default_factory=list)
    reasoning: str | None = None
    raw: dict = field(default_factory=dict, repr=False)


def parse_response(data: Any) -> LLMResponse:
    """Turn an OpenRouter chat-completions JSON body into an LLMResponse."""
    if not isinstance(data, dict):
        raise LLMResponseError(f"Expected a JSON object, got {type(data).__name__}")

    # OpenRouter can return HTTP 200 with an error object (e.g. upstream failure).
    if "error" in data:
        err = data["error"] or {}
        code = err.get("code") if isinstance(err, dict) else None
        msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
        raise LLMAPIError(msg, status=code if isinstance(code, int) else None, body=data)

    choices = data.get("choices")
    if not choices or not isinstance(choices, list):
        raise LLMResponseError(f"Response has no choices: {json.dumps(data)[:500]}")

    choice = choices[0] or {}
    if choice.get("error"):  # per-choice error (mid-generation provider failure)
        err = choice["error"]
        raise LLMAPIError(err.get("message", str(err)), status=err.get("code"), body=data)

    message = choice.get("message") or {}
    content = message.get("content")
    if isinstance(content, list):  # some providers return content parts
        content = "".join(p.get("text", "") for p in content if isinstance(p, dict))

    u = data.get("usage") or {}
    usage = Usage(
        prompt_tokens=u.get("prompt_tokens") or 0,
        completion_tokens=u.get("completion_tokens") or 0,
        total_tokens=u.get("total_tokens") or 0,
        cost=u.get("cost"),
    )

    return LLMResponse(
        content=content or "",
        model=data.get("model", ""),
        finish_reason=choice.get("finish_reason"),
        usage=usage,
        id=data.get("id"),
        tool_calls=message.get("tool_calls") or [],
        reasoning=message.get("reasoning"),
        raw=data,
    )


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------

def _parse_retry_after(value: str | None) -> float | None:
    """Retry-After can be seconds or an HTTP date."""
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        return max(0.0, parsedate_to_datetime(value).timestamp() - time.time())
    except (TypeError, ValueError):
        return None


def _rate_limit_wait(headers: Any) -> float | None:
    """How long the server asked us to wait: Retry-After, else
    X-RateLimit-Reset (OpenRouter sends a Unix timestamp in milliseconds)."""
    if headers is None:
        return None
    wait = _parse_retry_after(headers.get("Retry-After"))
    if wait is not None:
        return wait
    reset = headers.get("X-RateLimit-Reset")
    if reset:
        try:
            ts = float(reset)
            if ts > 1e12:  # milliseconds
                ts /= 1000
            return max(0.0, ts - time.time())
        except ValueError:
            pass
    return None


class LLMClient:
    def __init__(
        self,
        api_key: str | None = None,
        model: str = DEFAULT_MODEL,
        timeout: float = 60.0,        # seconds per attempt (connect + read)
        max_retries: int = 4,         # retries after the first attempt
        backoff_base: float = 1.0,    # first retry waits ~this many seconds
        backoff_max: float = 30.0,    # cap on any single wait
        url: str = OPENROUTER_URL,
        app_name: str | None = None,  # shows up in OpenRouter dashboards
        app_url: str | None = None,
        on_retry: Callable[[int, LLMError, float], None] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.api_key = api_key or os.environ.get("OPENROUTER_API_KEY")
        if not self.api_key:
            raise LLMError("No API key: pass api_key or set OPENROUTER_API_KEY")
        self.model = model
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.url = url
        self.app_name = app_name
        self.app_url = app_url
        # on_retry(attempt_number, error, delay) is called before each wait;
        # sleep is swappable so callers can show progress or tests can skip waits.
        self.on_retry = on_retry
        self.sleep = sleep

    # -- public -------------------------------------------------------------

    def chat(
        self,
        messages: str | list[dict],
        *,
        model: str | None = None,
        system: str | None = None,
        timeout: float | None = None,
        **params: Any,
    ) -> LLMResponse:
        """Send a chat completion. Extra kwargs (temperature, max_tokens,
        tools, response_format, ...) go straight into the request body."""
        if isinstance(messages, str):
            messages = [{"role": "user", "content": messages}]
        if system:
            messages = [{"role": "system", "content": system}, *messages]

        body = {"model": model or self.model, "messages": messages, **params}
        data = self._post_with_retries(body, timeout or self.timeout)
        return parse_response(data)

    # -- internals ----------------------------------------------------------

    def _backoff(self, attempt: int, retry_after: float | None) -> float:
        """Exponential backoff with full jitter, honouring Retry-After."""
        exp = min(self.backoff_max, self.backoff_base * (2 ** attempt))
        delay = random.uniform(0, exp)
        if retry_after is not None:
            delay = max(delay, min(retry_after, self.backoff_max))
        return delay

    def _post_with_retries(self, body: dict, timeout: float) -> dict:
        last_exc: LLMError | None = None

        for attempt in range(self.max_retries + 1):
            retry_after = None
            try:
                data = self._post(body, timeout)
                # A 200 carrying a retryable error object is also worth retrying.
                err = data.get("error") if isinstance(data, dict) else None
                if isinstance(err, dict) and err.get("code") in RETRYABLE_STATUS:
                    raise LLMAPIError(err.get("message", "upstream error"),
                                      status=err["code"], body=data)
                return data

            except LLMTimeoutError as e:
                last_exc = e
            except LLMConnectionError as e:
                last_exc = e
            except LLMAPIError as e:
                if not e.retryable:
                    raise
                last_exc = e
                retry_after = e.retry_after

            if attempt == self.max_retries:
                break
            delay = self._backoff(attempt, retry_after)
            log.warning("LLM call failed (%s); retry %d/%d in %.1fs",
                        last_exc, attempt + 1, self.max_retries, delay)
            if self.on_retry:
                self.on_retry(attempt + 1, last_exc, delay)
            self.sleep(delay)

        assert last_exc is not None
        raise last_exc

    def _post(self, body: dict, timeout: float) -> dict:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        if self.app_url:
            headers["HTTP-Referer"] = self.app_url
        if self.app_name:
            headers["X-Title"] = self.app_name

        req = urllib.request.Request(
            self.url, data=json.dumps(body).encode(), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                payload = json.loads(raw)
                msg = (payload.get("error") or {}).get("message") or raw.decode(errors="replace")
            except (ValueError, AttributeError):
                payload, msg = raw.decode(errors="replace"), raw.decode(errors="replace")
            raise LLMAPIError(
                msg[:500], status=e.code, body=payload,
                retry_after=_rate_limit_wait(e.headers),
            ) from e
        except (TimeoutError, socket.timeout) as e:
            raise LLMTimeoutError(f"Request timed out after {timeout}s") from e
        except urllib.error.URLError as e:
            # DNS failure, connection refused, network unreachable, TLS reset...
            if isinstance(e.reason, (TimeoutError, socket.timeout)):
                raise LLMTimeoutError(f"Request timed out after {timeout}s") from e
            raise LLMConnectionError(f"Connection error: {e.reason}") from e
        except http.client.HTTPException as e:
            # Server dropped the connection mid-response (RemoteDisconnected,
            # IncompleteRead, BadStatusLine...).
            raise LLMConnectionError(f"Connection dropped: {e!r}") from e
        except (ConnectionError, OSError) as e:
            raise LLMConnectionError(f"Connection error: {e}") from e

        try:
            return json.loads(raw)
        except ValueError as e:
            raise LLMResponseError(
                f"Response was not JSON: {raw[:500].decode(errors='replace')}"
            ) from e


# --------------------------------------------------------------------------
# Convenience
# --------------------------------------------------------------------------

_default_client: LLMClient | None = None


def chat(messages: str | list[dict], **kwargs: Any) -> LLMResponse:
    """One-shot call using a shared client built from OPENROUTER_API_KEY."""
    global _default_client
    if _default_client is None:
        _default_client = LLMClient()
    return _default_client.chat(messages, **kwargs)


if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO)
    prompt = " ".join(sys.argv[1:]) or "Say hello in one short sentence."
    r = chat(prompt)
    print(r.content)
    print(f"\n[{r.model} | {r.finish_reason} | {r.usage.total_tokens} tokens"
          + (f" | ${r.usage.cost:.6f}" if r.usage.cost is not None else "") + "]")
