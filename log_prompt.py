#!/usr/bin/env python3
"""Claude Code UserPromptSubmit hook: append each prompt to PROMPTS.md.

Reads the hook JSON from stdin ({"prompt": "...", ...}). Secrets that look
like API keys are redacted first, because PROMPTS.md is committed to a
public repo. Never blocks or alters the prompt; always exits 0.
"""

import json
import re
import sys
from datetime import datetime
from pathlib import Path

LOG = Path(__file__).resolve().parent / "PROMPTS.md"

SECRET = re.compile(
    r"sk-or-v1-[A-Za-z0-9]+|sk-ant-[A-Za-z0-9_\-]+|sk-[A-Za-z0-9]{20,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|AQ\.Ab[0-9A-Za-z_\-]{20,}|"
    r"(?i:(?:api[_-]?key|token|secret|password)\s*[=:]\s*)\S+"
)


def redact(text: str) -> str:
    return SECRET.sub(lambda m: "[REDACTED]" if "=" not in m.group() and ":" not in m.group()
                      else re.split(r"([=:]\s*)", m.group(), maxsplit=1)[0] + "=[REDACTED]", text)


def append(prompt: str) -> None:
    if not LOG.exists():
        LOG.write_text("# Prompt log\n\nEvery prompt passed to Claude in this project, in order. "
                       "API keys are redacted.\n")
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    body = redact(prompt).strip().replace("\n", "\n> ")
    with LOG.open("a") as f:
        f.write(f"\n### {stamp}\n\n> {body}\n")


if __name__ == "__main__":
    try:
        prompt = json.load(sys.stdin).get("prompt", "")
        if prompt.strip():
            append(prompt)
    except Exception as e:  # logging must never get in the way
        print(f"log_prompt: {e}", file=sys.stderr)
    sys.exit(0)
