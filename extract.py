"""Split a source file into reviewable units, each a FunctionInput.

Python files are split with the ast module: one unit per function or method
(decorators included), plus one "<module>" unit holding the module-level
code (globals, constants, script bodies, class attributes) that sits outside
any function. Hardcoded secrets usually live there, so it must be reviewed.

Every unit keeps the real line numbers of the original file, so findings can
be mapped straight back to it. Other languages are not parsed: a small file
is reviewed whole, a large one in overlapping windows.
"""

from __future__ import annotations

import ast
from pathlib import Path

from schemas import CodeLine, FunctionInput

LANGUAGES = {
    ".py": "python", ".js": "javascript", ".ts": "typescript", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".go": "go", ".java": "java", ".php": "php",
    ".rb": "ruby", ".rs": "rust", ".cs": "csharp", ".sh": "bash",
}
MAX_WHOLE_FILE_LINES = 250
WINDOW, OVERLAP = 150, 25


def _unit(name: str, numbers: list[int], lines: list[str], file: str,
          language: str | None) -> FunctionInput:
    return FunctionInput(lines=[CodeLine(n, lines[n - 1]) for n in numbers],
                         name=name, file=file, language=language)


def _is_docstring(node: ast.stmt) -> bool:
    return (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str))


def _python_units(text: str, lines: list[str], file: str) -> list[FunctionInput]:
    tree = ast.parse(text)
    functions: list[tuple[str, int, int]] = []   # (qualified name, first line, last line)
    module_level: list[ast.stmt] = []            # statements that sit outside any function

    def visit(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                first = min([node.lineno] + [d.lineno for d in node.decorator_list])
                functions.append((prefix + node.name, first, node.end_lineno or node.lineno))
            elif isinstance(node, ast.ClassDef):
                visit(node.body, f"{prefix}{node.name}.")
            elif not isinstance(node, (ast.Import, ast.ImportFrom)) and not _is_docstring(node):
                module_level.append(node)

    visit(tree.body, "")

    units = [_unit(name, list(range(a, b + 1)), lines, file, "python") for name, a, b in functions]
    covered = {n for _, a, b in functions for n in range(a, b + 1)}
    if module_level:
        rest = [n for n in range(1, len(lines) + 1) if n not in covered and lines[n - 1].strip()]
        units.append(_unit("<module>", rest, lines, file, "python"))
    return sorted(units, key=lambda u: u.lines[0].line)


def _generic_units(lines: list[str], file: str, language: str | None) -> list[FunctionInput]:
    if len(lines) <= MAX_WHOLE_FILE_LINES:
        return [_unit("<file>", list(range(1, len(lines) + 1)), lines, file, language)]
    units, start, step = [], 1, WINDOW - OVERLAP
    while start <= len(lines):
        end = min(start + WINDOW - 1, len(lines))
        units.append(_unit(f"<lines {start}-{end}>", list(range(start, end + 1)), lines, file, language))
        if end == len(lines):
            break
        start += step
    return units


def extract_units(path: str | Path, root: str | Path | None = None) -> list[FunctionInput]:
    """Read a file and return the units to review. `file` is relative to root."""
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    file = str(p.resolve().relative_to(Path(root).resolve())) if root else p.name
    return extract_units_from_text(text, file)


def extract_units_from_text(text: str, file: str) -> list[FunctionInput]:
    """Same as extract_units, for source that is not on disk (e.g. a file at a git commit).
    `file` is the name to record and decides the language by its suffix."""
    lines = text.splitlines()
    if not any(l.strip() for l in lines):
        return []
    language = LANGUAGES.get(Path(file).suffix.lower())
    if language == "python":
        try:
            return _python_units(text, lines, file)
        except SyntaxError:
            pass  # not valid Python (or a newer syntax): review it as plain text
    return _generic_units(lines, file, language)
