"""Input and output contracts for the vulnerability detector.

INPUT  (what we send the model): one function, with a line number on every line.

    {
      "name": "get_user",
      "file": "app/db.py",
      "language": "python",
      "lines": [
        {"line": 10, "text": "def get_user(conn, name):"},
        {"line": 11, "text": "    q = \\"SELECT * FROM users WHERE name = '\\" + name + \\"'\\""},
        {"line": 12, "text": "    return conn.execute(q)"}
      ]
    }

OUTPUT (what the model must return): the kind of vulnerability and the lines.

    {
      "findings": [
        {"kind": "sql_injection", "line_numbers": [11, 12]}
      ]
    }

No findings is a valid answer: {"findings": []}.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class ContractError(ValueError):
    """Input or output JSON does not match the contract."""


# --------------------------------------------------------------------------
# Input contract
# --------------------------------------------------------------------------

@dataclass
class CodeLine:
    line: int   # line number in the original file
    text: str   # the source text of that line, without the trailing newline


@dataclass
class FunctionInput:
    lines: list[CodeLine]
    name: str | None = None
    file: str | None = None
    language: str | None = None

    def __post_init__(self):
        if not self.lines:
            raise ContractError("lines must not be empty")
        nums = [l.line for l in self.lines]
        if nums != sorted(set(nums)):
            raise ContractError("line numbers must be unique and in ascending order")

    # -- construction --------------------------------------------------------

    @classmethod
    def from_source(cls, source: str, start_line: int = 1, **meta: Any) -> "FunctionInput":
        """Build from raw function text; start_line is the file line of its first line."""
        return cls(
            lines=[CodeLine(start_line + i, t) for i, t in enumerate(source.splitlines())],
            **meta,
        )

    @classmethod
    def from_dict(cls, d: dict) -> "FunctionInput":
        try:
            return cls(
                lines=[CodeLine(int(l["line"]), str(l["text"])) for l in d["lines"]],
                name=d.get("name"), file=d.get("file"), language=d.get("language"),
            )
        except (KeyError, TypeError, ValueError) as e:
            raise ContractError(f"bad input: {e!r}") from e

    @classmethod
    def from_json(cls, s: str) -> "FunctionInput":
        return cls.from_dict(_loads(s))

    # -- views ---------------------------------------------------------------

    @property
    def line_numbers(self) -> set[int]:
        return {l.line for l in self.lines}

    def to_dict(self) -> dict:
        d = asdict(self)
        meta = {k: d[k] for k in ("name", "file", "language") if d[k] is not None}
        return {**meta, "lines": d["lines"]}

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


# --------------------------------------------------------------------------
# Output contract
# --------------------------------------------------------------------------

class VulnKind(str, Enum):
    SQL_INJECTION = "sql_injection"
    COMMAND_INJECTION = "command_injection"
    XSS = "xss"
    PATH_TRAVERSAL = "path_traversal"
    SSRF = "ssrf"
    OPEN_REDIRECT = "open_redirect"
    XXE = "xxe"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    MISSING_AUTH = "missing_auth"
    RACE_CONDITION = "race_condition"
    BUFFER_OVERFLOW = "buffer_overflow"
    USE_AFTER_FREE = "use_after_free"
    OTHER = "other"


@dataclass
class Finding:
    kind: VulnKind
    line_numbers: list[int]

    def __post_init__(self):
        if not isinstance(self.kind, VulnKind):
            try:
                self.kind = VulnKind(self.kind)
            except ValueError:
                allowed = ", ".join(k.value for k in VulnKind)
                raise ContractError(f"unknown kind {self.kind!r}; allowed: {allowed}") from None
        if not self.line_numbers:
            raise ContractError("a finding needs at least one line number")
        if not all(isinstance(n, int) and not isinstance(n, bool) for n in self.line_numbers):
            raise ContractError(f"line_numbers must be integers: {self.line_numbers!r}")
        self.line_numbers = sorted(set(self.line_numbers))

    def to_dict(self) -> dict:
        return {"kind": self.kind.value, "line_numbers": self.line_numbers}


@dataclass
class DetectionResult:
    findings: list[Finding] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict, strict: bool = True) -> "DetectionResult":
        """strict=True also rejects keys the contract does not define."""
        if not isinstance(d, dict) or not isinstance(d.get("findings"), list):
            raise ContractError('output must be an object with a "findings" list')
        if strict and set(d) != {"findings"}:
            raise ContractError(f'unexpected top-level keys {sorted(set(d) - {"findings"})}; '
                                'the only allowed key is "findings"')
        out = []
        for i, f in enumerate(d["findings"]):
            if not isinstance(f, dict):
                raise ContractError(f"findings[{i}] must be an object")
            if strict and set(f) != {"kind", "line_numbers"}:
                raise ContractError(f'findings[{i}] must have exactly "kind" and "line_numbers", '
                                    f"got {sorted(f)}")
            try:
                ln = f["line_numbers"]
                if not isinstance(ln, list):
                    raise ContractError("line_numbers must be a list")
                out.append(Finding(f["kind"], ln))
            except KeyError as e:
                raise ContractError(f"findings[{i}] is missing {e}") from e
            except ContractError as e:
                raise ContractError(f"findings[{i}]: {e}") from e
        return cls(out)

    @classmethod
    def from_json(cls, s: str, strict: bool = True) -> "DetectionResult":
        """Parse model output. Tolerates a ```json fenced block around the JSON."""
        return cls.from_dict(_loads(_strip_fences(s)), strict)

    def validate_against(self, inp: FunctionInput) -> "DetectionResult":
        """Reject findings that point at lines the function does not contain."""
        valid = inp.line_numbers
        for f in self.findings:
            bad = [n for n in f.line_numbers if n not in valid]
            if bad:
                raise ContractError(
                    f"{f.kind.value}: lines {bad} are outside the function "
                    f"({min(valid)}-{max(valid)})")
        return self

    def to_dict(self) -> dict:
        return {"findings": [f.to_dict() for f in self.findings]}

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _loads(s: str) -> Any:
    try:
        return json.loads(s)
    except json.JSONDecodeError as e:
        raise ContractError(f"not valid JSON: {e}") from e


def _strip_fences(s: str) -> str:
    s = s.strip()
    if s.startswith("```"):
        s = s.split("\n", 1)[1] if "\n" in s else ""
        s = s.rsplit("```", 1)[0]
    return s.strip()
