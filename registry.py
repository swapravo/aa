"""Tool descriptions and the invoker.

Every tool is described in four parts:

    1. about         what the tool is
    2. when_to_use   when the model should (and should not) reach for it
    3. input_schema  JSON Schema for the arguments
    4. output_schema JSON Schema for the `result` the tool returns

The invoker is the only way tools get called. It validates arguments against
input_schema, runs the function, validates the return value against
output_schema, and always answers with the same envelope:

    {"ok": true,  "result": <matches output_schema>}
    {"ok": false, "error": {"type": "...", "message": "..."}}

Error types: unknown_tool, invalid_arguments, tool_error (the tool ran and
refused, e.g. file not found), internal_error (a bug: crash or output that
breaks the contract).

    python3 registry.py            # print the full tool documentation
"""

from __future__ import annotations

import dataclasses
import inspect
import json
from dataclasses import dataclass
from typing import Any, Callable

import tools
from tools import ToolError

MAX_CONTENT_CHARS = 60_000  # cap on the JSON sent back to the model per call


# --------------------------------------------------------------------------
# Spec and outcome
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class ToolSpec:
    name: str
    about: str
    when_to_use: str
    input_schema: dict
    output_schema: dict
    fn: Callable

    @property
    def description(self) -> str:
        """The text the model sees: parts 1, 2 and 4 (part 3 is the parameters)."""
        return (f"{self.about}\n\nUse when: {self.when_to_use}\n\n"
                f"Returns: {self.output_schema.get('description', '')}")

    def to_openai(self) -> dict:
        """OpenAI / OpenRouter function-calling format."""
        return {"type": "function", "function": {
            "name": self.name,
            "description": self.description,
            "parameters": self.input_schema,
        }}


@dataclass
class ToolOutcome:
    ok: bool
    result: Any = None
    error_type: str | None = None
    error_message: str | None = None

    def to_dict(self) -> dict:
        if self.ok:
            return {"ok": True, "result": self.result}
        return {"ok": False, "error": {"type": self.error_type, "message": self.error_message}}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


def _fail(kind: str, message: str) -> ToolOutcome:
    return ToolOutcome(False, error_type=kind, error_message=message)


# --------------------------------------------------------------------------
# Minimal JSON Schema validator (type, enum, minimum, required, properties,
# additionalProperties, items). Enough for these contracts, no dependencies.
# --------------------------------------------------------------------------

def _is_type(v: Any, t: str) -> bool:
    return {
        "string": lambda: isinstance(v, str),
        "integer": lambda: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda: isinstance(v, (int, float)) and not isinstance(v, bool),
        "boolean": lambda: isinstance(v, bool),
        "null": lambda: v is None,
        "array": lambda: isinstance(v, list),
        "object": lambda: isinstance(v, dict),
    }[t]()


def validate(value: Any, schema: dict, path: str = "$") -> list[str]:
    """Return a list of problems; empty means valid."""
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(value, t) for t in types):
            return [f"{path}: expected {' or '.join(types)}, got {type(value).__name__}"]
    errs: list[str] = []
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: must be one of {schema['enum']}")
    if "minimum" in schema and isinstance(value, (int, float)) and value < schema["minimum"]:
        errs.append(f"{path}: must be >= {schema['minimum']}")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for k in schema.get("required", []):
            if k not in value:
                errs.append(f"{path}: missing required '{k}'")
        for k, v in value.items():
            if k in props:
                errs += validate(v, props[k], f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unexpected argument '{k}'")
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            errs += validate(item, schema["items"], f"{path}[{i}]")
    return errs


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------

REGISTRY: dict[str, ToolSpec] = {}


def _obj(properties: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": properties, "required": required or [],
            "additionalProperties": False}


def register(spec: ToolSpec) -> ToolSpec:
    """Add a tool, refusing a spec that disagrees with the function it wraps."""
    params = inspect.signature(spec.fn).parameters
    declared = set(spec.input_schema["properties"])
    if declared != set(params):
        raise ValueError(f"{spec.name}: schema params {sorted(declared)} != "
                         f"function params {sorted(params)}")
    needed = {n for n, p in params.items() if p.default is inspect.Parameter.empty}
    if needed != set(spec.input_schema["required"]):
        raise ValueError(f"{spec.name}: 'required' does not match the function's "
                         f"parameters without defaults {sorted(needed)}")
    REGISTRY[spec.name] = spec
    return spec


_STR = {"type": "string"}

register(ToolSpec(
    name="read_file",
    about="Reads a text file from the workspace and returns its contents, with every "
          "line prefixed by its real line number and a tab.",
    when_to_use="you need to see code or text before reasoning about it or editing it, or "
                "to look at a line range that search_text pointed you to. Do not use it "
                "to find which file something is in (use search_text or find_files), or "
                "for binary files. Files over 1 MB can only be read by line range.",
    input_schema=_obj({
        "path": {**_STR, "description": "File path, relative to the workspace root."},
        "start_line": {"type": "integer", "minimum": 1, "description": "First line to return (1-based). Default 1."},
        "end_line": {"type": ["integer", "null"], "minimum": 1, "description": "Last line to return, inclusive. Default: end of file."},
        "numbered": {"type": "boolean", "description": "Prefix each line with its line number. Default true."},
    }, ["path"]),
    output_schema={"type": "string", "description":
        "a string: the requested lines, formatted '<line number><TAB><text>' one per line "
        "(or plain text when numbered=false). Empty string for an empty file."},
    fn=tools.read_file,
))

register(ToolSpec(
    name="write_file",
    about="Creates a file, or completely replaces an existing file, with the given content. "
          "Missing parent folders are created.",
    when_to_use="you are creating a new file, or rewriting a file from scratch. Do not use "
                "it for a small change to an existing file: it discards everything already "
                "there, so use edit_file instead.",
    input_schema=_obj({
        "path": {**_STR, "description": "File path, relative to the workspace root."},
        "content": {**_STR, "description": "The full new contents of the file."},
    }, ["path", "content"]),
    output_schema={"type": "string", "description":
        "a one-line confirmation string, e.g. 'created src/a.py (31 bytes)' or 'overwrote ...'."},
    fn=tools.write_file,
))

register(ToolSpec(
    name="edit_file",
    about="Replaces an exact piece of text in an existing file with new text.",
    when_to_use="you want to change part of an existing file, such as fixing a vulnerable "
                "line. Read the file first and copy the old text exactly, including "
                "whitespace. The old text must appear exactly once (add surrounding lines "
                "to make it unique) unless replace_all is true. Do not use it to create "
                "files (use write_file).",
    input_schema=_obj({
        "path": {**_STR, "description": "File path, relative to the workspace root."},
        "old": {**_STR, "description": "Exact text to replace. Must be non-empty."},
        "new": {**_STR, "description": "Replacement text. May be empty to delete the old text."},
        "replace_all": {"type": "boolean", "description": "Replace every occurrence instead of requiring exactly one. Default false."},
    }, ["path", "old", "new"]),
    output_schema={"type": "string", "description":
        "a one-line confirmation string, e.g. 'edited src/a.py (1 replacement)'."},
    fn=tools.edit_file,
))

register(ToolSpec(
    name="search_text",
    about="Searches the contents of files for lines matching a pattern, like grep. Returns "
          "the file, line number and text of each match.",
    when_to_use="you need to find where something is used or defined, or hunt for risky "
                "patterns such as 'eval(', 'subprocess', 'password' or string-built SQL. "
                "Use it before read_file when you do not know which file or line to look "
                "at. Do not use it to find files by name (use find_files).",
    input_schema=_obj({
        "pattern": {**_STR, "description": "Regular expression (or literal text if regex=false)."},
        "path": {**_STR, "description": "File or folder to search, relative to the workspace root. Default '.'."},
        "glob": {"type": ["string", "null"], "description": "Only search files whose name matches, e.g. '*.py'."},
        "regex": {"type": "boolean", "description": "Treat pattern as a regular expression. Default true."},
        "ignore_case": {"type": "boolean", "description": "Case-insensitive match. Default false."},
        "max_results": {"type": "integer", "minimum": 1, "description": "Stop after this many matches. Default 100."},
    }, ["pattern"]),
    output_schema={"type": "array", "description":
        "an array of matches, each {path, line, text}; path is relative to the workspace "
        "root, line is 1-based, text is the stripped matching line. An empty array means no match.",
        "items": _obj({"path": _STR, "line": {"type": "integer"}, "text": _STR},
                      ["path", "line", "text"])},
    fn=tools.search_text,
))

register(ToolSpec(
    name="find_files",
    about="Finds files by name or path pattern (like 'find') and returns their paths.",
    when_to_use="you need to discover what files exist, e.g. all '*.py' files or "
                "'tests/*.py', before reading or searching them. Do not use it to look "
                "inside files (use search_text).",
    input_schema=_obj({
        "pattern": {**_STR, "description": "Glob matched against the file name or the relative path, e.g. '*.py'."},
        "path": {**_STR, "description": "Folder to search under. Default '.'."},
        "max_results": {"type": "integer", "minimum": 1, "description": "Stop after this many paths. Default 200."},
    }, ["pattern"]),
    output_schema={"type": "array", "description":
        "an array of file path strings relative to the workspace root; empty if none match.",
        "items": _STR},
    fn=tools.find_files,
))

register(ToolSpec(
    name="run_command",
    about="Runs a command on the machine and returns its exit code, stdout and stderr. "
          "Runs without a shell by default, so no pipes, redirects or wildcards.",
    when_to_use="you need to run something other tools cannot do: tests, linters, "
                "static analysers (e.g. 'bandit -r .'), git, or a script. A non-zero exit "
                "code is a normal result to read, not a failure of the tool. Do not use it "
                "to read, write or search files when read_file, edit_file or search_text "
                "can do the job. Only set shell=true when you truly need pipes or redirects.",
    input_schema=_obj({
        "command": {**_STR, "description": "The command line, e.g. 'python3 -m pytest -x'."},
        "timeout": {"type": "number", "minimum": 0.1, "description": "Seconds before the command is killed. Default 30."},
        "cwd": {"type": ["string", "null"], "description": "Working directory inside the workspace. Default: the workspace root."},
        "shell": {"type": "boolean", "description": "Run through the shell (enables pipes/redirects). Default false."},
    }, ["command"]),
    output_schema={**_obj({
        "returncode": {"type": ["integer", "null"], "description": "Exit code; null if it timed out."},
        "stdout": _STR,
        "stderr": _STR,
        "timed_out": {"type": "boolean"},
        "truncated": {"type": "boolean", "description": "True if stdout or stderr was cut for length."},
    }, ["returncode", "stdout", "stderr", "timed_out", "truncated"]),
        "description": "an object {returncode, stdout, stderr, timed_out, truncated}. "
                       "returncode 0 means success."},
    fn=tools.run_command,
))


# --------------------------------------------------------------------------
# Invoker
# --------------------------------------------------------------------------

def _jsonable(x: Any) -> Any:
    if dataclasses.is_dataclass(x) and not isinstance(x, type):
        return {k: _jsonable(v) for k, v in dataclasses.asdict(x).items()}
    if isinstance(x, (list, tuple)):
        return [_jsonable(i) for i in x]
    return x


def invoke(name: str, arguments: dict | None = None) -> ToolOutcome:
    """Run a tool by name. Never raises: every failure becomes a ToolOutcome."""
    spec = REGISTRY.get(name)
    if spec is None:
        return _fail("unknown_tool", f"no tool named '{name}'. Available: {', '.join(REGISTRY)}")

    args = {} if arguments is None else arguments
    problems = validate(args, spec.input_schema, "arguments")
    if problems:
        return _fail("invalid_arguments", "; ".join(problems))

    try:
        result = _jsonable(spec.fn(**args))
    except ToolError as e:
        return _fail("tool_error", str(e))
    except Exception as e:  # a bug in a tool must not kill the agent loop
        return _fail("internal_error", f"{name} crashed: {type(e).__name__}: {e}")

    problems = validate(result, spec.output_schema, "result")
    if problems:
        return _fail("internal_error", f"{name} broke its output contract: {'; '.join(problems)}")
    return ToolOutcome(True, result)


def invoke_tool_call(call: dict) -> dict:
    """Handle one model tool call (OpenAI format) and build the reply message.

    call: {"id": "...", "function": {"name": "...", "arguments": "<JSON string>"}}
    returns: {"role": "tool", "tool_call_id": "...", "content": "<envelope JSON>"}
    """
    fn = call.get("function") or {}
    raw = fn.get("arguments")
    try:
        args = json.loads(raw) if isinstance(raw, str) and raw.strip() else (raw or {})
        outcome = invoke(fn.get("name", ""), args) if isinstance(args, dict) else \
            _fail("invalid_arguments", "arguments must be a JSON object")
    except json.JSONDecodeError as e:
        outcome = _fail("invalid_arguments", f"arguments are not valid JSON: {e}")

    content = outcome.to_json()
    if len(content) > MAX_CONTENT_CHARS:
        content = _fail("tool_error", f"result too large ({len(content)} chars); narrow the "
                        "request (line range, tighter pattern, smaller max_results)").to_json()
    return {"role": "tool", "tool_call_id": call.get("id", ""), "content": content}


def openai_tools() -> list[dict]:
    """The tools list to pass to llm.chat(..., tools=openai_tools())."""
    return [s.to_openai() for s in REGISTRY.values()]


# --------------------------------------------------------------------------
# Documentation
# --------------------------------------------------------------------------

def describe() -> str:
    out = []
    for s in REGISTRY.values():
        out.append(f"## {s.name}\n\n"
                   f"1. About: {s.about}\n\n2. Use when: {s.when_to_use}\n\n"
                   f"3. Input:\n```json\n{json.dumps(s.input_schema, indent=2)}\n```\n\n"
                   f"4. Output (the `result` field):\n```json\n"
                   f"{json.dumps(s.output_schema, indent=2)}\n```\n")
    return "\n".join(out)


if __name__ == "__main__":
    print(describe())
