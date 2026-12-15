"""Plain Python toolset: read, write/edit, search/find, run commands.

These are ordinary functions. There are deliberately no tool descriptions,
JSON schemas or dispatch layer yet; those get added on top later.

File tools are confined to a root directory (default: the current working
directory). Paths may be relative to it or absolute, but must resolve
inside it. Every failure raises ToolError with a message fit to show a model.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shlex
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path

ROOT = Path.cwd().resolve()
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache", ".pytest_cache"}
MAX_READ_BYTES = 1_000_000      # refuse to read bigger files whole
MAX_OUTPUT_CHARS = 20_000       # per stream from run_command


class ToolError(Exception):
    """A tool could not do what was asked."""


def set_root(path: str | os.PathLike) -> Path:
    """Change the directory the file tools are confined to."""
    global ROOT
    p = Path(path).resolve()
    if not p.is_dir():
        raise ToolError(f"not a directory: {path}")
    ROOT = p
    return ROOT


def _resolve(path: str | os.PathLike) -> Path:
    p = Path(path)
    p = (p if p.is_absolute() else ROOT / p).resolve()
    if p != ROOT and ROOT not in p.parents:
        raise ToolError(f"path is outside the root ({ROOT}): {path}")
    return p


def _rel(p: Path) -> str:
    return str(p.relative_to(ROOT)) if p != ROOT else "."


def _read_text(p: Path) -> str:
    if not p.exists():
        raise ToolError(f"no such file: {_rel(p)}")
    if not p.is_file():
        raise ToolError(f"not a file: {_rel(p)}")
    if p.stat().st_size > MAX_READ_BYTES:
        raise ToolError(f"file too large ({p.stat().st_size} bytes); read a line range instead")
    data = p.read_bytes()
    if b"\x00" in data[:8192]:
        raise ToolError(f"binary file: {_rel(p)}")
    return data.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------
# 1. Read
# --------------------------------------------------------------------------

def read_file(path: str, start_line: int = 1, end_line: int | None = None,
              numbered: bool = True) -> str:
    """Return the file's text, or lines start_line..end_line (1-based, inclusive).
    With numbered=True each line is prefixed with its real line number."""
    lines = _read_text(_resolve(path)).splitlines()
    if start_line < 1:
        raise ToolError("start_line must be >= 1")
    end = len(lines) if end_line is None else min(end_line, len(lines))
    if start_line > max(end, 1) and lines:
        raise ToolError(f"start_line {start_line} is past the end ({len(lines)} lines)")
    chunk = lines[start_line - 1:end]
    if not numbered:
        return "\n".join(chunk)
    width = len(str(end))
    return "\n".join(f"{start_line + i:>{width}}\t{t}" for i, t in enumerate(chunk))


# --------------------------------------------------------------------------
# 2. Write / edit
# --------------------------------------------------------------------------

def write_file(path: str, content: str) -> str:
    """Create or overwrite a file (parent directories are created)."""
    p = _resolve(path)
    if p.is_dir():
        raise ToolError(f"is a directory: {_rel(p)}")
    existed = p.exists()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return f"{'overwrote' if existed else 'created'} {_rel(p)} ({len(content.encode())} bytes)"


def edit_file(path: str, old: str, new: str, replace_all: bool = False) -> str:
    """Replace exact text. `old` must occur exactly once unless replace_all=True,
    so an edit can never silently land in the wrong place."""
    if old == new:
        raise ToolError("old and new are identical")
    if not old:
        raise ToolError("old must not be empty (use write_file to create content)")
    p = _resolve(path)
    text = _read_text(p)
    count = text.count(old)
    if count == 0:
        raise ToolError(f"text not found in {_rel(p)}")
    if count > 1 and not replace_all:
        raise ToolError(f"text occurs {count} times in {_rel(p)}; add context to make it unique "
                        f"or pass replace_all=True")
    p.write_text(text.replace(old, new) if replace_all else text.replace(old, new, 1),
                 encoding="utf-8")
    return f"edited {_rel(p)} ({count if replace_all else 1} replacement{'s' if replace_all and count != 1 else ''})"


# --------------------------------------------------------------------------
# 3. Search / find
# --------------------------------------------------------------------------

@dataclass
class Match:
    path: str
    line: int
    text: str


def _walk_files(base: Path, glob: str | None):
    if base.is_file():
        yield base
        return
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if glob is None or fnmatch.fnmatch(name, glob):
                yield Path(dirpath) / name


def search_text(pattern: str, path: str = ".", glob: str | None = None,
                regex: bool = True, ignore_case: bool = False,
                max_results: int = 100) -> list[Match]:
    """Find lines matching pattern in files under path (grep-like).
    glob filters file names, e.g. "*.py". Binary and oversized files are skipped."""
    base = _resolve(path)
    if not base.exists():
        raise ToolError(f"no such path: {path}")
    try:
        rx = re.compile(pattern if regex else re.escape(pattern), re.I if ignore_case else 0)
    except re.error as e:
        raise ToolError(f"bad regex: {e}") from e

    out: list[Match] = []
    for f in _walk_files(base, glob):
        try:
            if f.stat().st_size > MAX_READ_BYTES:
                continue
            data = f.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:8192]:
            continue
        for n, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            if rx.search(line):
                out.append(Match(_rel(f), n, line.strip()[:300]))
                if len(out) >= max_results:
                    return out
    return out


def find_files(pattern: str, path: str = ".", max_results: int = 200) -> list[str]:
    """Find files by name or path glob, e.g. "*.py" or "tests/*.py"."""
    base = _resolve(path)
    if not base.is_dir():
        raise ToolError(f"not a directory: {path}")
    out: list[str] = []
    for f in _walk_files(base, None):
        rel = _rel(f)
        if fnmatch.fnmatch(f.name, pattern) or fnmatch.fnmatch(rel, pattern):
            out.append(rel)
            if len(out) >= max_results:
                break
    return out


# --------------------------------------------------------------------------
# 4. Run commands
# --------------------------------------------------------------------------

@dataclass
class CommandResult:
    returncode: int | None      # None if it timed out
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def _clip(s: str) -> tuple[str, bool]:
    if len(s) <= MAX_OUTPUT_CHARS:
        return s, False
    half = MAX_OUTPUT_CHARS // 2
    return f"{s[:half]}\n... [{len(s) - MAX_OUTPUT_CHARS} chars cut] ...\n{s[-half:]}", True


def run_command(command: str, timeout: float = 30.0, cwd: str | None = None,
                shell: bool = False) -> CommandResult:
    """Run a command and capture its output.

    By default `command` is split like a shell would (quotes work) but run
    without a shell, so no pipes/redirects/expansion. Pass shell=True for those.
    On timeout the whole process group is killed. A non-zero exit code is a
    normal result, not an exception; only failing to start raises ToolError.
    """
    workdir = _resolve(cwd) if cwd else ROOT
    try:
        args = command if shell else shlex.split(command)
    except ValueError as e:
        raise ToolError(f"cannot parse command: {e}") from e
    if not args:
        raise ToolError("empty command")

    try:
        proc = subprocess.Popen(
            args, cwd=workdir, shell=shell, text=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except (FileNotFoundError, PermissionError, OSError) as e:
        raise ToolError(f"could not start command: {e}") from e

    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate()

    out, t1 = _clip(out or "")
    err, t2 = _clip(err or "")
    return CommandResult(None if timed_out else proc.returncode, out, err, timed_out, t1 or t2)
