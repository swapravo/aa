#!/usr/bin/env python3
"""Vulnerability-finding harness: give it a file, get back every bug it finds.

    python3 harness.py examples/vulnerable.py
    python3 harness.py app.py --model openai/gpt-4o-mini --workers 4
    python3 harness.py app.py --json > report.json
    python3 harness.py examples/vulnerable.py --expected examples/vulnerable.expected.json

Pipeline:
    file --extract--> units (one per function + module-level code)
         --agent loop per unit--> system prompt + function JSON -> model
               model may call read-only tools (read_file, search_text, find_files)
               every reply is parsed against the I/O contracts; a malformed reply
               is sent back to the model with feedback, up to a limit
         --> DetectionResult per unit
    all units --> deduplicated findings with code excerpts --> report

Exit status: 0 no findings, 1 findings, 2 analysis incomplete (a unit failed).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import registry
import tools
from extract import extract_units
from llm import LLMClient, LLMError
from parsing import MalformedOutputError, call_llm
from prompts import build_messages
from schemas import CodeLine, DetectionResult, Finding, FunctionInput

DEFAULT_MODEL = os.environ.get("HARNESS_MODEL", "deepseek/deepseek-v4-pro")
READ_ONLY_TOOLS = {"read_file", "search_text", "find_files"}


# --------------------------------------------------------------------------
# Agent loop: one unit
# --------------------------------------------------------------------------

@dataclass
class UnitReport:
    name: str
    first_line: int
    last_line: int
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    tool_calls: int = 0
    rejected_replies: int = 0
    seconds: float = 0.0


def analyze_unit(client: LLMClient, inp: FunctionInput, allowed_tools: set[str],
                 max_tool_rounds: int = 6, max_rejections: int = 3,
                 max_tokens: int = 6000, use_skill: bool = True, deadline: float | None = None,
                 temperature: float = 0.0, log=lambda msg: None,
                 messages: list[dict] | None = None,
                 related_allowed: set[str] | None = None) -> UnitReport:
    """Review one function. Never raises: failures come back in UnitReport.error.

    `messages` replaces the default system+function prompt (used by change review);
    `related_allowed` lets findings name those related functions (see schemas)."""
    t0 = time.monotonic()
    rep = UnitReport(inp.name or "?", inp.lines[0].line, inp.lines[-1].line)
    messages = list(messages) if messages else build_messages(inp, use_skill)
    rounds, budget_notice_sent = 0, False

    def done(error: str | None = None) -> UnitReport:
        rep.error, rep.seconds = error, time.monotonic() - t0
        return rep

    while True:
        if deadline is not None and time.monotonic() > deadline:
            return done("the scan's time limit was reached before this function was reviewed")
        out_of_rounds = rounds >= max_tool_rounds
        if out_of_rounds and not budget_notice_sent:
            messages.append({"role": "user", "content":
                "Tool budget used up. Give your final answer now, as the JSON object only."})
            budget_notice_sent = True
        try:
            turn, resp = call_llm(client, messages, inp,
                                  allowed_tools=set() if out_of_rounds else allowed_tools,
                                  related_allowed=related_allowed,
                                  max_tokens=max_tokens, temperature=temperature)
        except MalformedOutputError as e:
            rep.rejected_replies += 1
            log(f"reply rejected ({rep.rejected_replies}/{max_rejections}): {e.problems[0][:100]}")
            if rep.rejected_replies > max_rejections:
                return done(f"model kept breaking the output contract; last problem: {e.problems[0]}")
            messages += [{"role": "assistant", "content": e.reply or "(no usable reply)"},
                         {"role": "user", "content": e.feedback()}]
            continue
        except LLMError as e:
            return done(f"LLM call failed: {type(e).__name__}: {e}")

        if turn.is_final:
            rep.findings = turn.result.findings
            return done()

        rounds += 1
        messages.append({"role": "assistant", "content": resp.content or "",
                         "tool_calls": [c.raw for c in turn.tool_calls]})
        for call in turn.tool_calls:
            rep.tool_calls += 1
            log(f"tool {call.name}({json.dumps(call.arguments)[:80]})")
            messages.append(registry.invoke_tool_call(call.raw))


def merge_findings(passes: list[list[Finding]]) -> list[Finding]:
    """Union of several reviews of the same function. Findings of the same kind
    whose lines overlap are one bug seen twice, so they are merged into one."""
    merged: list[Finding] = []
    for f in (f for p in passes for f in p):
        for i, m in enumerate(merged):
            if m.kind == f.kind and set(m.line_numbers) & set(f.line_numbers):
                merged[i] = Finding(m.kind, sorted(set(m.line_numbers) | set(f.line_numbers)),
                                    sorted(set(m.related_functions) | set(f.related_functions)))
                break
        else:
            merged.append(Finding(f.kind, list(f.line_numbers), list(f.related_functions)))
    return merged


def analyze_unit_passes(client: LLMClient, inp: FunctionInput, allowed_tools: set[str], passes: int = 1,
                        **kw) -> UnitReport:
    """Review a function `passes` times and combine. The first pass is deterministic
    (temperature 0); later passes sample a little so they can notice different things.
    A pass that fails is ignored as long as another succeeds."""
    reps = [analyze_unit(client, inp, allowed_tools, temperature=0.0 if i == 0 else 0.5, **kw)
            for i in range(max(1, passes))]
    ok = [r for r in reps if not r.error]
    out = reps[0]
    out.findings = merge_findings([r.findings for r in ok])
    out.error = None if ok else reps[0].error
    out.tool_calls = sum(r.tool_calls for r in reps)
    out.rejected_replies = sum(r.rejected_replies for r in reps)
    out.seconds = sum(r.seconds for r in reps)
    return out


# --------------------------------------------------------------------------
# File level
# --------------------------------------------------------------------------

@dataclass
class ReportedFinding:
    kind: str
    line_numbers: list[int]
    function: str
    code: list[CodeLine]

    def to_dict(self) -> dict:
        return {"kind": self.kind, "line_numbers": self.line_numbers, "function": self.function,
                "code": [{"line": c.line, "text": c.text} for c in self.code]}


@dataclass
class FileReport:
    file: str
    model: str
    units: list[UnitReport]
    findings: list[ReportedFinding]
    seconds: float

    @property
    def errors(self) -> list[UnitReport]:
        return [u for u in self.units if u.error]

    @property
    def exit_code(self) -> int:
        return 2 if self.errors else (1 if self.findings else 0)

    def to_dict(self) -> dict:
        return {
            "file": self.file, "model": self.model,
            "functions_reviewed": len(self.units),
            "findings": [f.to_dict() for f in self.findings],
            "errors": [{"function": u.name, "error": u.error} for u in self.errors],
            "stats": {"seconds": round(self.seconds, 1),
                      "tool_calls": sum(u.tool_calls for u in self.units),
                      "rejected_replies": sum(u.rejected_replies for u in self.units)},
        }


def review_file(path: str | Path, client: LLMClient, allowed_tools: set[str] = READ_ONLY_TOOLS,
                workers: int = 2, max_tool_rounds: int = 6, max_tokens: int = 6000,
                progress=lambda msg: None, verbose: bool = False,
                use_skill: bool = True, time_limit: float | None = None,
                passes: int = 1) -> FileReport:
    path = Path(path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"no such file: {path}")
    t0 = time.monotonic()
    deadline = t0 + time_limit if time_limit else None
    tools.set_root(path.parent)  # the model's read-only tools can see the file's folder
    units = extract_units(path, root=path.parent)
    source = {i + 1: t for i, t in enumerate(path.read_text(errors="replace").splitlines())}
    lock, counter = threading.Lock(), [0]

    def work(inp: FunctionInput) -> UnitReport:
        log = (lambda m: progress(f"    {inp.name}: {m}")) if verbose else (lambda m: None)
        rep = analyze_unit_passes(client, inp, allowed_tools, passes, max_tool_rounds=max_tool_rounds,
                                  max_tokens=max_tokens, use_skill=use_skill, deadline=deadline, log=log)
        with lock:
            counter[0] += 1
            n = counter[0]
        result = (f"ERROR: {rep.error[:80]}" if rep.error else
                  ", ".join(f"{f.kind.value}@{f.line_numbers}" for f in rep.findings) or "clean")
        progress(f"[{n}/{len(units)}] {rep.name} (lines {rep.first_line}-{rep.last_line}) "
                 f"-> {result}  [{rep.seconds:.0f}s]")
        return rep

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        reports = list(pool.map(work, units))

    seen, findings = set(), []
    for rep in reports:
        for f in rep.findings:
            key = (f.kind, tuple(f.line_numbers))
            if key in seen:
                continue
            seen.add(key)
            findings.append(ReportedFinding(
                f.kind.value, f.line_numbers, rep.name,
                [CodeLine(n, source.get(n, "")) for n in f.line_numbers]))
    findings.sort(key=lambda f: f.line_numbers[0])
    return FileReport(path.name, client.model, reports, findings, time.monotonic() - t0)


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _ranges(nums: list[int]) -> str:
    nums = sorted(set(nums))
    out, start, prev = [], nums[0], nums[0]
    for n in nums[1:] + [None]:
        if n is None or n != prev + 1:
            out.append(str(start) if start == prev else f"{start}-{prev}")
            start = n
        prev = n
    return ", ".join(out)


def format_report(rep: FileReport) -> str:
    out = [f"\n{rep.file}: {len(rep.units)} unit(s) reviewed with {rep.model} in {rep.seconds:.0f}s, "
           f"{len(rep.findings)} finding(s)\n"]
    for i, f in enumerate(rep.findings, 1):
        out.append(f"[{i}] {f.kind}   line {_ranges(f.line_numbers)}   in {f.function}")
        out += [f"      {c.line:>4} | {c.text}" for c in f.code]
        out.append("")
    for u in rep.errors:
        out.append(f"!! could not review {u.name} (lines {u.first_line}-{u.last_line}): {u.error}")
    if rep.errors:
        out.append("!! analysis is incomplete: findings above may be missing some bugs.")
    return "\n".join(out)


def score(rep: FileReport, expected: DetectionResult) -> str:
    """Compare against an answer key. A hit = same kind and at least one shared line."""
    found = [(f.kind, set(f.line_numbers)) for f in rep.findings]
    used, missed = set(), []
    for e in expected.findings:
        hit = next((i for i, (k, ls) in enumerate(found)
                    if i not in used and k == e.kind.value and ls & set(e.line_numbers)), None)
        if hit is None:
            missed.append(e)
        else:
            used.add(hit)
    tp, fn, fp = len(used), len(missed), len(found) - len(used)
    prec = tp / (tp + fp) if tp + fp else 1.0
    rec = tp / (tp + fn) if tp + fn else 1.0
    lines = [f"Against the answer key: {tp} found, {fn} missed, {fp} false alarm(s)  "
             f"(precision {prec:.0%}, recall {rec:.0%})"]
    lines += [f"  MISSED      {e.kind.value} line {_ranges(e.line_numbers)}" for e in missed]
    lines += [f"  FALSE ALARM {found[i][0]} line {_ranges(sorted(found[i][1]))}"
              for i in range(len(found)) if i not in used]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Find security vulnerabilities in a file or project. If the path is inside a git "
                    "repository, recent commits are also reviewed one by one for vulnerabilities they introduce.")
    ap.add_argument("path", help="a file to review, or a folder inside a git repository (commit review only)")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--workers", type=int, default=2, help="functions reviewed in parallel (default 2)")
    ap.add_argument("--max-tool-rounds", type=int, default=6, help="tool-use rounds per function")
    ap.add_argument("--timeout", type=float, default=120, help="seconds per model call attempt")
    ap.add_argument("--allow-run", action="store_true", help="also let the model call run_command")
    ap.add_argument("--passes", type=int, default=1, help="review each function this many times and combine (default 1)")
    ap.add_argument("--time-limit", type=float, default=None, help="stop starting new work after this many seconds")
    ap.add_argument("--no-skill", action="store_true", help="leave the vulnerability-review skill out of the prompt")
    ap.add_argument("--json", action="store_true", help="print the report as JSON")
    ap.add_argument("--expected", metavar="FILE", help="answer key (output-contract JSON) to score against")
    ap.add_argument("-v", "--verbose", action="store_true", help="show tool calls and rejected replies")
    ap.add_argument("--no-git", action="store_true", help="skip the commit-by-commit review")
    ap.add_argument("--commits", type=int, default=5, help="recent commits to review when in a git repo (default 5; 0 = all)")
    ap.add_argument("--range", dest="rev_range", help="review this revision range instead, e.g. main..feature")
    ap.add_argument("--no-compliance", action="store_true", help="skip the organizational policy check")
    args = ap.parse_args(argv)

    if not os.environ.get("OPENROUTER_API_KEY"):
        sys.exit("Set OPENROUTER_API_KEY in .env or the environment.")
    allowed = READ_ONLY_TOOLS | ({"run_command"} if args.allow_run else set())
    client = LLMClient(model=args.model, timeout=args.timeout, max_retries=4, backoff_base=1.0)

    def progress(msg: str) -> None:
        print(msg, file=sys.stderr, flush=True)

    import gitscan  # imported here: gitscan imports this module

    target = Path(args.path)
    if not target.exists():
        sys.exit(f"no such file or folder: {target}")
    repo = None if args.no_git else gitscan.find_repo(target)
    if target.is_dir() and repo is None:
        sys.exit("A folder can only be reviewed commit by commit, and it is not inside a git repository "
                 "(or git is missing). Pass a file to review it whole.")

    checker = gitscan.compliance_checker(args.no_compliance, log=progress)
    rep = comp = None
    if target.is_file():
        rep = review_file(target, client, allowed, args.workers, args.max_tool_rounds,
                          progress=progress, verbose=args.verbose, use_skill=not args.no_skill,
                          time_limit=args.time_limit, passes=args.passes)
        if checker:
            comp = checker.check_file(target, progress=progress, time_limit=args.time_limit)
    git_rep = None
    if repo is not None:
        progress(f"git repository found at {repo}: reviewing commits one by one")
        try:
            git_rep = gitscan.scan_repo(target, client, args.commits, args.rev_range, args.workers,
                                        use_skill=not args.no_skill, passes=args.passes,
                                        time_limit=args.time_limit, progress=progress, compliance=checker)
        except gitscan.GitError as e:
            progress(f"commit review skipped: {e}")
    elif not args.no_git:
        progress("not a git repository: commit review skipped")

    if args.json:
        out = rep.to_dict() if rep else {}
        if comp:
            out["compliance"] = comp.to_dict()
        if git_rep:
            out["git"] = git_rep.to_dict()
        print(json.dumps(out, indent=2))
    else:
        if rep:
            print(format_report(rep))
        if comp:
            from compliance import format_compliance
            print(format_compliance(comp))
        if git_rep:
            print(gitscan.format_git_report(git_rep))
    if args.expected and rep:
        key = DetectionResult.from_json(Path(args.expected).read_text())
        print(("\n" if not args.json else "") + score(rep, key), file=sys.stderr if args.json else sys.stdout)
    codes = [r.exit_code for r in (rep, comp, git_rep) if r]
    return 2 if 2 in codes else max(codes, default=0)


if __name__ == "__main__":
    sys.exit(main())
