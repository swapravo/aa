#!/usr/bin/env python3
"""Claude Code Stop hook: commit and push whatever changed after each reply.

Runs when Claude finishes responding to a prompt. The repo is public, so
before anything is committed the staged changes are scanned for secrets; if
one is found, nothing is committed or pushed and the working tree is left
as it was. This script never blocks Claude: it always exits 0 and reports
problems on stderr.

    python3 autopush.py             # commit + push if there are changes
    python3 autopush.py --dry-run   # show what it would do
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent
ATTRIBUTION = "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"

SECRET_PATTERNS = [
    r"sk-or-v1-[A-Za-z0-9]{16,}", r"sk-ant-[A-Za-z0-9_\-]{16,}", r"\bsk-[A-Za-z0-9]{32,}",
    r"gh[pousr]_[A-Za-z0-9]{30,}", r"github_pat_[A-Za-z0-9_]{30,}", r"\bAKIA[0-9A-Z]{16}\b",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"\bAIza[0-9A-Za-z_\-]{30,}", r"\bAQ\.Ab[0-9A-Za-z_\-]{20,}", r"xox[baprs]-[A-Za-z0-9-]{10,}",
]
SECRET_RX = re.compile("|".join(SECRET_PATTERNS))
FORBIDDEN_FILES = re.compile(r"(^|/)(\.env(\..*)?|id_rsa|id_ed25519|.*\.pem|.*\.p12|credentials\.json)$")


def git(*args: str, check: bool = True, env: dict | None = None) -> str:
    r = subprocess.run(["git", *args], cwd=REPO, text=True, capture_output=True,
                       env={**os.environ, **(env or {})}, timeout=90)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {(r.stderr or r.stdout).strip()}")
    return r.stdout


def env_secret_values() -> list[str]:
    """Actual values from .env: anything in the diff equal to one of them is a leak."""
    p = REPO / ".env"
    vals = []
    if p.is_file():
        for line in p.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                v = line.split("=", 1)[1].strip().strip("'\"")
                if len(v) >= 8:
                    vals.append(v)
    return vals


def find_leaks() -> list[str]:
    """Scan what is staged. Returns human-readable problems (never the secret itself)."""
    problems = []
    for name in git("diff", "--cached", "--name-only").splitlines():
        if FORBIDDEN_FILES.search(name):
            problems.append(f"{name}: file type that usually holds secrets")
    added = [l[1:] for l in git("diff", "--cached", "-U0").splitlines()
             if l.startswith("+") and not l.startswith("+++")]
    blob = "\n".join(added)
    for m in SECRET_RX.finditer(blob):
        problems.append(f"text matching a secret pattern ({m.group()[:8]}...)")
    for v in env_secret_values():
        if v in blob:
            problems.append("a value from .env appears in the staged changes")
    return sorted(set(problems))


def commit_message() -> str:
    """Subject from your latest logged prompt (already redacted), plus changed files."""
    subject = "Auto-commit"
    log = REPO / "PROMPTS.md"
    if log.is_file():
        prompts = re.findall(r"^### .*\n\n((?:>.*\n?)+)", log.read_text(), re.M)
        if prompts:
            first = next((l[1:].strip() for l in prompts[-1].splitlines() if l[1:].strip()), "")
            if first:
                subject = f"Auto-commit after prompt: {first[:60]}{'...' if len(first) > 60 else ''}"
    files = git("diff", "--cached", "--name-status").splitlines()
    shown = "\n".join(f"- {f.replace(chr(9), ' ')}" for f in files[:20])
    more = f"\n- ... and {len(files) - 20} more" if len(files) > 20 else ""
    return f"{subject}\n\n{shown}{more}\n\n{ATTRIBUTION}\n"


def push() -> None:
    gh = shutil.which("gh") or "/opt/homebrew/bin/gh"
    # One-off credential helper through the gh login; no git config is changed.
    git("-c", "credential.helper=", "-c", f"credential.helper=!{gh} auth git-credential",
        "push", "-u", "origin", "HEAD", env={"GIT_TERMINAL_PROMPT": "0"})


def main() -> int:
    dry = "--dry-run" in sys.argv
    try:
        sys.stdin.close()  # hook JSON on stdin is not needed
    except Exception:
        pass
    try:
        if git("rev-parse", "--is-inside-work-tree", check=False).strip() != "true":
            return 0
        git("add", "-A")
        if not git("diff", "--cached", "--name-only").strip():
            print("autopush: nothing to commit", file=sys.stderr)
            return 0

        leaks = find_leaks()
        if leaks:
            git("reset", "-q")  # unstage; leave the files themselves alone
            print("autopush: BLOCKED, nothing committed or pushed:\n  - " + "\n  - ".join(leaks),
                  file=sys.stderr)
            return 0

        msg = commit_message()
        if dry:
            git("reset", "-q")
            print("autopush (dry run) would commit:\n" + msg, file=sys.stderr)
            return 0

        subprocess.run(["git", "commit", "-q", "-F", "-"], cwd=REPO, input=msg, text=True,
                       capture_output=True, check=True)
        print("autopush: committed " + git("rev-parse", "--short", "HEAD").strip(), file=sys.stderr)
        if "origin" not in git("remote").split():
            print("autopush: no 'origin' remote, not pushed", file=sys.stderr)
            return 0
        push()
        print("autopush: pushed", file=sys.stderr)
    except subprocess.CalledProcessError as e:
        print(f"autopush: commit failed: {(e.stderr or '').strip()}", file=sys.stderr)
    except Exception as e:
        print(f"autopush: {e}", file=sys.stderr)  # committed work stays local; retried next time
    return 0


if __name__ == "__main__":
    sys.exit(main())
