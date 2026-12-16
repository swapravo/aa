"""Commit-by-commit vulnerability review of a git repository.

For every commit (oldest first) the changed Python functions are found from the
diff, and each one is reviewed together with the functions it is connected to
in that commit's snapshot of the project: its callers (who feed it input and use
its output) and callees (where it gets data from or sends data to), found with
the AST call graph in callgraph.py. The model is asked one question per changed
function: does THIS change create or enable a vulnerability, given how data
flows between these functions?

    python gitscan.py PATH [--commits 10 | --range A..B] [--model ...] [--json]

PATH may be a repository, a folder inside one, or a file (then only commits
touching that file are reviewed). Git is read with plumbing commands only
(log, diff --no-ext-diff --no-textconv, ls-tree, cat-file), so nothing in the
repository's own configuration (diff drivers, hooks) is executed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from callgraph import CallGraph, FuncNode, Related
from extract import extract_units_from_text
from harness import DEFAULT_MODEL, UnitReport, analyze_unit_passes
from llm import LLMClient
from prompts import build_change_system_prompt
from schemas import CodeLine, FunctionInput

MAX_FILES = 3000              # Python files read per snapshot
MAX_FILE_BYTES = 300_000
MAX_UNITS_PER_COMMIT = 30
MAX_CONTEXT_FUNCS = 8         # related functions shown per change
MAX_CONTEXT_LINES = 80        # lines shown per related function
GIT_TIMEOUT = 60
HUNK_RX = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class GitError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# git plumbing
# --------------------------------------------------------------------------

def _git(repo: str | Path, *args: str, input: bytes | None = None) -> bytes:
    cmd = ["git", "-C", str(repo), "-c", "core.fsmonitor=false", "-c", "core.quotepath=off", *args]
    try:
        r = subprocess.run(cmd, input=input, capture_output=True, timeout=GIT_TIMEOUT,
                           env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat"})
    except FileNotFoundError:
        raise GitError("git is not installed") from None
    except subprocess.TimeoutExpired:
        raise GitError(f"git {args[0]} timed out") from None
    if r.returncode:
        raise GitError(f"git {args[0]} failed: {r.stderr.decode(errors='replace').strip()[:300]}")
    return r.stdout


def find_repo(path: str | Path) -> Path | None:
    """The top of the git work tree containing path, or None if it is not in one
    (or git is not installed)."""
    p = Path(path).resolve()
    start = p if p.is_dir() else p.parent
    try:
        out = _git(start, "rev-parse", "--show-toplevel").decode().strip()
    except GitError:
        return None
    return Path(out) if out else None


@dataclass
class Commit:
    sha: str
    parent: str | None       # first parent; None for a root commit
    author: str
    date: str
    subject: str

    @property
    def short(self) -> str:
        return self.sha[:10]


def list_commits(repo: Path, max_commits: int = 10, rev_range: str | None = None,
                 paths: list[str] | None = None) -> list[Commit]:
    """Non-merge commits, oldest first. rev_range like 'main..feature' or 'v1.0..HEAD'."""
    args = ["log", "--no-merges", "--format=%H%x1f%P%x1f%an%x1f%ad%x1f%s", "--date=short"]
    if max_commits:
        args.append(f"-n{max_commits}")
    if rev_range:
        if rev_range.startswith("-"):
            raise GitError("invalid revision range")
        args.append(rev_range)
    args.append("--")
    args += paths or []
    try:
        out = _git(repo, *args).decode(errors="replace")
    except GitError as e:
        if "does not have any commits" in str(e) or "unknown revision" in str(e) and not rev_range:
            return []
        raise
    commits = []
    for line in out.splitlines():
        sha, parents, author, date, subject = (line.split("\x1f") + [""] * 5)[:5]
        commits.append(Commit(sha, parents.split()[0] if parents.strip() else None, author, date, subject))
    return list(reversed(commits))


@dataclass
class FileChange:
    path: str                    # path after the commit
    old_path: str | None         # path before (None if added)
    added: set[int] = field(default_factory=set)      # new-side lines added/modified
    deletions: set[int] = field(default_factory=set)  # new-side anchors of pure deletions
    hunks: list[tuple[int, int, str]] = field(default_factory=list)  # (new start, new end, hunk text)

    @property
    def touched(self) -> set[int]:
        return self.added | self.deletions


def changed_python_files(repo: Path, c: Commit, paths: list[str] | None = None) -> list[FileChange]:
    base = ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "-M"]
    rng = [c.parent, c.sha] if c.parent else ["--root", c.sha]
    if not c.parent:
        base = ["diff-tree", "-r", "--no-ext-diff", "--no-textconv", "--no-color", "-M"]
    status = _git(repo, *base, "--name-status", *rng, "--", *(paths or [])).decode(errors="replace")
    changes = []
    for line in status.splitlines():
        parts = line.split("\t")
        code = parts[0][:1]
        if code == "D" or len(parts) < 2:
            continue
        new = parts[-1]
        old = parts[1] if code == "R" else (None if code == "A" else new)
        if not new.endswith(".py"):
            continue
        fc = FileChange(new, old)
        diff_paths = [old, new] if old and old != new else [new]
        patch = _git(repo, *base, "-U0", *rng, "--", *diff_paths).decode(errors="replace")
        _parse_hunks(patch, fc)
        changes.append(fc)
    return changes


def _parse_hunks(patch: str, fc: FileChange) -> None:
    cur: list[str] | None = None
    start = end = 0
    for line in patch.splitlines():
        m = HUNK_RX.match(line)
        if m:
            if cur is not None:
                fc.hunks.append((start, end, "\n".join(cur)))
            old_n = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            new_n = int(m.group(4)) if m.group(4) is not None else 1
            if new_n:
                fc.added.update(range(new_start, new_start + new_n))
                start, end = new_start, new_start + new_n - 1
            else:  # pure deletion: the removed lines sat right after new-side line new_start
                anchor = max(new_start, 1)
                if old_n:
                    fc.deletions.add(anchor)
                start = end = anchor
            cur = [line]
        elif cur is not None and line[:1] in "+- \\" and not line.startswith(("+++", "---")):
            cur.append(line)
    if cur is not None:
        fc.hunks.append((start, end, "\n".join(cur)))


class Snapshot:
    """Python sources of the project at one commit. Pass the same `cache` dict for every
    commit of one scan so unchanged files are read once; it is not kept between scans."""

    _lock = threading.Lock()

    def __init__(self, repo: Path, sha: str, cache: dict[str, str] | None = None):
        self.repo, self.sha = repo, sha
        self._blob_cache = cache if cache is not None else {}
        listing = _git(repo, "ls-tree", "-r", "-l", "-z", sha).decode(errors="replace")
        entries = []
        for rec in listing.split("\0"):
            if not rec:
                continue
            meta, path = rec.split("\t", 1)
            mode, typ, blob, size = meta.split()
            if typ == "blob" and path.endswith(".py") and size != "-" and int(size) <= MAX_FILE_BYTES:
                entries.append((path, blob))
        self.truncated = len(entries) > MAX_FILES
        entries = entries[:MAX_FILES]
        self.blobs = dict(entries)
        self._fetch([b for _, b in entries])
        self.sources = {p: self._blob_cache[b] for p, b in entries}
        self.graph = CallGraph.build(self.sources)

    def _fetch(self, blobs: list[str]) -> None:
        with self._lock:
            need = [b for b in dict.fromkeys(blobs) if b not in self._blob_cache]
        if not need:
            return
        out = _git(self.repo, "cat-file", "--batch", input=("\n".join(need) + "\n").encode())
        pos = 0
        for b in need:
            nl = out.index(b"\n", pos)
            header = out[pos:nl].split()
            size = int(header[2])
            data = out[nl + 1: nl + 1 + size]
            pos = nl + 1 + size + 1
            with self._lock:
                self._blob_cache[b] = data.decode("utf-8", errors="replace")


def file_at(repo: Path, sha: str, path: str) -> str | None:
    try:
        return _git(repo, "show", f"{sha}:{path}").decode("utf-8", errors="replace")
    except GitError:
        return None


# --------------------------------------------------------------------------
# Building the change-review units
# --------------------------------------------------------------------------

@dataclass
class ChangeUnit:
    commit: Commit
    inp: FunctionInput           # target function, new version
    node: FuncNode
    changed: list[int]           # target lines added/modified/deletion anchors
    old_version: list[CodeLine] | None
    hunks: list[str]
    related: list[Related]
    related_names: dict[str, Related]   # "path:Name" -> Related
    imports: list[str]

    @property
    def label(self) -> str:
        return f"{self.commit.short} {self.inp.file}:{self.inp.name}"


def _display(r: Related) -> str:
    return f"{r.node.path}:{r.node.name}"


def _imports(text: str) -> list[str]:
    return [l.strip() for l in text.splitlines() if l.startswith(("import ", "from "))][:30]


def _trivial(lines: list[str]) -> bool:
    return all(not l.strip() or l.strip().startswith("#") for l in lines)


def build_units(repo: Path, c: Commit, paths: list[str] | None = None, cache: dict[str, str] | None = None
                ) -> tuple[list[ChangeUnit], list[str], dict[str, str]]:
    """Change units for one commit, notes about anything skipped, and the snapshot's sources."""
    notes: list[str] = []
    changes = changed_python_files(repo, c, paths)
    if not changes:
        return [], notes, {}
    snap = Snapshot(repo, c.sha, cache)
    if snap.truncated:
        notes.append(f"{c.short}: only the first {MAX_FILES} Python files were used for the call graph")
    if snap.graph.skipped:
        notes.append(f"{c.short}: could not parse {', '.join(snap.graph.skipped[:5])}")
    units: list[ChangeUnit] = []
    for fc in changes:
        text = snap.sources.get(fc.path)
        if text is None:
            notes.append(f"{c.short}: {fc.path} skipped (too large or unreadable)")
            continue
        lines = text.splitlines()
        new_units = {u.name: u for u in extract_units_from_text(text, fc.path)}
        old_text = file_at(repo, c.parent, fc.old_path) if c.parent and fc.old_path else None
        old_units = {u.name: u for u in extract_units_from_text(old_text, fc.old_path)} if old_text else {}

        by_node: dict[str, set[int]] = {}
        for ln in sorted(fc.touched):
            node = snap.graph.node_at(fc.path, ln)
            if node:
                by_node.setdefault(node.qualname, set()).add(ln)
        for q, touched in by_node.items():
            node = snap.graph.nodes[q]
            inp = new_units.get(node.name)
            if inp is None:
                continue
            in_unit = sorted(touched & set(inp.line_numbers))
            added_text = [lines[n - 1] for n in in_unit if n in fc.added and n <= len(lines)]
            has_deletion = bool(touched & fc.deletions)
            if not in_unit or (_trivial(added_text) and not has_deletion):
                continue  # whitespace/comment-only change
            related = snap.graph.related(q, depth=2, limit=MAX_CONTEXT_FUNCS)
            old = old_units.get(node.name)
            hunks = [h for (a, b, h) in fc.hunks if a <= inp.lines[-1].line and b >= inp.lines[0].line]
            units.append(ChangeUnit(c, inp, node, in_unit, old.lines if old else None, hunks,
                                    related, {_display(r): r for r in related}, _imports(text)))
    if len(units) > MAX_UNITS_PER_COMMIT:
        notes.append(f"{c.short}: {len(units)} changed functions, only the first {MAX_UNITS_PER_COMMIT} reviewed")
        units = units[:MAX_UNITS_PER_COMMIT]
    return units, notes, snap.sources


def _numbered(lines: list[CodeLine] | list[tuple[int, str]], limit: int | None = None) -> str:
    rows = [(l.line, l.text) if isinstance(l, CodeLine) else l for l in lines]
    if limit and len(rows) > limit:
        half = limit // 2
        rows = rows[:half] + [(0, f"... {len(rows) - limit} lines not shown ...")] + rows[-half:]
    return "\n".join(f"{n:>5} | {t}" if n else f"      | {t}" for n, t in rows)


def build_change_message(u: ChangeUnit, sources: dict[str, str] | None = None) -> str:
    c = u.commit
    return "\n".join([
        f"Review this change and reply following the output contract for change review mode.\n",
        f"Commit {c.short} by {c.author} on {c.date}: {c.subject!r}",
        f"File: {u.inp.file}",
        "",
        "## Target function after the commit",
        f"```json\n{u.inp.to_json()}\n```",
        change_context(u, sources),
    ])


def change_context(u: ChangeUnit, sources: dict[str, str] | None = None) -> str:
    """Everything about the change except the target itself: changed lines, old version,
    diff, imports and the related functions from the call graph."""
    c = u.commit
    parts = [
        f"Commit {c.short} by {c.author} on {c.date}: {c.subject!r}",
        f"Lines of the target changed by this commit: {u.changed}",
        "",
        "## Target function before the commit",
        (f"```\n{_numbered(u.old_version)}\n```" if u.old_version
         else "(did not exist before this commit: it is new, or was renamed)"),
        "",
        "## Diff of the change (zero context)",
        "```diff\n" + ("\n".join(u.hunks) or "(no textual hunk)") + "\n```",
    ]
    if u.imports:
        parts += ["", f"## Imports of {u.inp.file}", "```python\n" + "\n".join(u.imports) + "\n```"]
    parts += ["", "## Related functions (same snapshot, from the call graph)"]
    if not u.related:
        parts.append("(none found: no project function calls the target, and it calls none)")
    for name, r in u.related_names.items():
        via = r.via.split(":", 1)[1]
        if r.relation == "caller":
            how = (f"caller: calls {'the target' if r.depth == 1 else via} at line(s) {r.call_lines} of {r.node.path}; "
                   "it passes data in and uses what comes back")
        else:
            how = (f"callee: called by {'the target' if r.depth == 1 else via} at line(s) {r.call_lines} of "
                   f"{u.inp.file if r.depth == 1 else 'the caller'}; data goes to it and comes back from it")
        if r.guessed:
            how += " (link guessed from a unique method name)"
        parts += [f"### {name}", f"{how}. Depth {r.depth}.",
                  f"```\n{_numbered([(n, _line(r.node, n, sources)) for n in r.node.lines], MAX_CONTEXT_LINES)}\n```"]
    return "\n".join(parts)


def _line(node: FuncNode, n: int, sources: dict[str, str] | None) -> str:
    text = (sources or {}).get(node.path, "")
    rows = text.splitlines()
    return rows[n - 1] if 0 < n <= len(rows) else ""


# --------------------------------------------------------------------------
# Running the review
# --------------------------------------------------------------------------

@dataclass
class ChangeFinding:
    commit: str
    subject: str
    file: str
    function: str
    kind: str
    line_numbers: list[int]
    code: list[CodeLine]
    related: list[dict]          # [{"function", "relation", "depth"}]

    def to_dict(self) -> dict:
        return {"commit": self.commit, "subject": self.subject, "file": self.file,
                "function": self.function, "kind": self.kind, "line_numbers": self.line_numbers,
                "code": [{"line": c.line, "text": c.text} for c in self.code], "related": self.related}


@dataclass
class GitScanReport:
    repo: str
    model: str
    commits: list[Commit]
    units: list[tuple[ChangeUnit, UnitReport]]
    findings: list[ChangeFinding]
    notes: list[str]
    seconds: float
    compliance: "object | None" = None     # compliance.ComplianceReport when policies were checked

    @property
    def errors(self) -> list[tuple[ChangeUnit, UnitReport]]:
        return [(u, r) for u, r in self.units if r.error]

    @property
    def exit_code(self) -> int:
        """0 clean, 1 introduced vulnerability or critical/high policy violation, 2 incomplete."""
        codes = [2 if self.errors else (1 if self.findings else 0)]
        if self.compliance is not None:
            codes.append(self.compliance.exit_code)
        return 2 if 2 in codes else max(codes)

    def to_dict(self) -> dict:
        return {
            "repo": self.repo, "model": self.model,
            "commits_reviewed": [{"commit": c.sha, "date": c.date, "author": c.author, "subject": c.subject}
                                 for c in self.commits],
            "changes_reviewed": len(self.units),
            "findings": [f.to_dict() for f in self.findings],
            "errors": [{"commit": u.commit.sha, "function": f"{u.inp.file}:{u.inp.name}", "error": r.error}
                       for u, r in self.errors],
            "notes": self.notes,
            "seconds": round(self.seconds, 1),
            **({"compliance": self.compliance.to_dict()} if self.compliance is not None else {}),
        }


@dataclass
class Prepared:
    repo: Path
    commits: list[Commit]
    units: list[ChangeUnit]
    notes: list[str]
    sources: dict[str, dict[str, str]]   # commit sha -> {path: text}

    def message(self, u: ChangeUnit) -> str:
        return build_change_message(u, self.sources.get(u.commit.sha))


def prepare(path: str | Path, max_commits: int = 10, rev_range: str | None = None,
            progress=lambda m: None, max_units: int | None = None,
            subpath: str | None = None) -> Prepared:
    """Find the commits and the changed functions to review (no model calls).
    `subpath` (repo-relative) limits the review to a file or folder without it having to
    exist on disk (e.g. a clone without a checkout). Raises GitError if path is not in a repo."""
    p = Path(path).resolve()
    repo = find_repo(p)
    if repo is None:
        raise GitError(f"{p} is not inside a git repository")
    if subpath:
        paths = [subpath.strip("/")]
    else:
        paths = None if p == repo else [str(p.relative_to(repo)) or "."]
    commits = list_commits(repo, max_commits, rev_range, paths)
    progress(f"git: {repo} — reviewing {len(commits)} commit(s)" + (f" touching {paths[0]}" if paths else ""))

    units: list[ChangeUnit] = []
    notes: list[str] = []
    sources_by_commit: dict[str, dict[str, str]] = {}
    cache: dict[str, str] = {}
    for c in commits:
        if max_units is not None and len(units) >= max_units:
            notes.append(f"stopped at {max_units} changed functions; later commits were not reviewed")
            break
        try:
            cu, n, sources = build_units(repo, c, paths, cache)
        except GitError as e:
            notes.append(f"{c.short}: skipped ({e})")
            continue
        notes += n
        if cu:
            sources_by_commit[c.sha] = sources
        units += cu
        progress(f"  {c.short} {c.subject[:60]!r}: {len(cu)} changed function(s)")
    if max_units is not None:
        units = units[:max_units]
    return Prepared(repo, commits, units, notes, sources_by_commit)


def finding_from(u: ChangeUnit, f) -> "ChangeFinding":
    text = {l.line: l.text for l in u.inp.lines}
    rel = [{"function": name, "relation": u.related_names[name].relation,
            "depth": u.related_names[name].depth} for name in f.related_functions]
    return ChangeFinding(u.commit.sha, u.commit.subject, u.inp.file, u.inp.name, f.kind.value,
                         f.line_numbers, [CodeLine(n, text.get(n, "")) for n in f.line_numbers], rel)


def scan_repo(path: str | Path, client: LLMClient, max_commits: int = 10, rev_range: str | None = None,
              workers: int = 2, max_tokens: int = 6000, use_skill: bool = True, passes: int = 1,
              time_limit: float | None = None, progress=lambda m: None,
              max_units: int | None = None, subpath: str | None = None,
              compliance=None, security: bool = True) -> GitScanReport:
    """Review every commit in range. Raises GitError if path is not in a git repository.

    compliance: a compliance.ComplianceChecker to also check each change against the
    organization's policies; security=False skips the vulnerability review (client may be None)."""
    t0 = time.monotonic()
    deadline = t0 + time_limit if time_limit else None
    prep = prepare(path, max_commits, rev_range, progress, max_units, subpath)
    repo, commits, units, notes = prep.repo, prep.commits, prep.units, prep.notes

    system = build_change_system_prompt(use_skill)
    lock, counter = threading.Lock(), [0]

    def work(u: ChangeUnit) -> UnitReport:
        msgs = [{"role": "system", "content": system},
                {"role": "user", "content": prep.message(u)}]
        rep = analyze_unit_passes(client, u.inp, set(), passes, max_tokens=max_tokens, use_skill=use_skill,
                                  deadline=deadline, messages=msgs, related_allowed=set(u.related_names))
        with lock:
            counter[0] += 1
            n = counter[0]
        res = (f"ERROR: {rep.error[:80]}" if rep.error else
               ", ".join(f"{f.kind.value}@{f.line_numbers}" for f in rep.findings) or "no new vulnerability")
        progress(f"[{n}/{len(units)}] {u.label} -> {res}  [{rep.seconds:.0f}s]")
        return rep

    reports: list[UnitReport] = []
    if security:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            reports = list(pool.map(work, units))

    comp = None
    if compliance is not None:
        comp = compliance.check_units([(u.inp, change_context(u, prep.sources.get(u.commit.sha))) for u in units],
                                      progress=progress,
                                      time_limit=max(1.0, deadline - time.monotonic()) if deadline else None)
        comp.labels = {i: {"commit": u.commit.sha, "subject": u.commit.subject} for i, u in enumerate(units)}

    findings = [finding_from(u, f) for u, rep in zip(units, reports) for f in rep.findings]
    return GitScanReport(str(repo), client.model if security else "-", commits, list(zip(units, reports)),
                         findings, notes, time.monotonic() - t0, comp)


def format_git_report(rep: GitScanReport) -> str:
    out = []
    if rep.units or rep.compliance is None:
        out.append(f"\n{rep.repo}: {len(rep.commits)} commit(s), {len(rep.units)} changed function(s) reviewed "
                   f"with {rep.model} in {rep.seconds:.0f}s, {len(rep.findings)} vulnerability(ies) introduced\n")
    for i, f in enumerate(rep.findings, 1):
        out.append(f"[{i}] {f.kind}  introduced in {f.commit[:10]} {f.subject[:60]!r}")
        out.append(f"    {f.file}:{f.function}  line(s) {', '.join(map(str, f.line_numbers))}")
        out += [f"      {c.line:>4} | {c.text}" for c in f.code]
        for r in f.related:
            out.append(f"    via {r['relation']} {r['function']}" + (f" (depth {r['depth']})" if r["depth"] > 1 else ""))
        out.append("")
    for n in rep.notes:
        out.append(f"note: {n}")
    for u, r in rep.errors:
        out.append(f"!! could not review {u.label}: {r.error}")
    if rep.errors:
        out.append("!! commit review is incomplete: some introduced vulnerabilities may be missing.")
    if rep.compliance is not None:
        from compliance import format_compliance
        out.append(format_compliance(rep.compliance, "Policy compliance of these commits"))
    return "\n".join(out)


def compliance_checker(disabled: bool = False, required: bool = False, log=lambda m: print(m, file=sys.stderr)):
    """The policy checker when it is set up (store synced, Gemini key present), else None."""
    if disabled:
        return None
    import compliance
    if not compliance.is_configured():
        if required:
            sys.exit("Policy compliance is not set up: add GEMINI_API_KEY to .env and run `python compliance.py sync`.")
        log("policy compliance: not set up (no Gemini store/key), skipped")
        return None
    try:
        return compliance.ComplianceChecker()
    except Exception as e:  # never let the policy check break the vulnerability scan
        log(f"policy compliance: unavailable ({e}), skipped")
        return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Find vulnerabilities introduced commit by commit.")
    ap.add_argument("path", help="repository, folder or file inside a git repository")
    ap.add_argument("--commits", type=int, default=10, help="most recent N commits (default 10; 0 = all)")
    ap.add_argument("--range", dest="rev_range", help="revision range instead, e.g. main..feature")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--passes", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=120, help="seconds per model call attempt")
    ap.add_argument("--time-limit", type=float, default=None)
    ap.add_argument("--no-skill", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-compliance", action="store_true", help="skip the organizational policy check")
    ap.add_argument("--compliance-only", action="store_true", help="only check policies, not vulnerabilities")
    args = ap.parse_args(argv)
    checker = compliance_checker(args.no_compliance, required=args.compliance_only)
    security = not args.compliance_only
    client = None
    if security:
        if not os.environ.get("OPENROUTER_API_KEY"):
            sys.exit("Set OPENROUTER_API_KEY in .env or the environment.")
        client = LLMClient(model=args.model, timeout=args.timeout, max_retries=4, backoff_base=1.0)
    try:
        rep = scan_repo(args.path, client, args.commits, args.rev_range, args.workers,
                        use_skill=not args.no_skill, passes=args.passes, time_limit=args.time_limit,
                        progress=lambda m: print(m, file=sys.stderr, flush=True),
                        compliance=checker, security=security)
    except GitError as e:
        sys.exit(str(e))
    print(json.dumps(rep.to_dict(), indent=2) if args.json else format_git_report(rep))
    return rep.exit_code


if __name__ == "__main__":
    sys.exit(main())
