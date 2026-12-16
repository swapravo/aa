"""Project-wide call graph for Python, built from the AST.

Answers "how are these two functions related?" for change review: for a function
that changed, who feeds it input (its callers, which also consume what it returns)
and where it fetches input from or sends output to (its callees).

Nodes match the review units of extract.py: every top-level function and class
method (decorators included) is a node; nested functions belong to the function
that contains them; each module's top-level code is a "<module>" node.

Call resolution is static and best effort, in this order:
  name()            def in the same module, imported name (from x import f as name),
                    or a class (resolves to its __init__)
  self.m() / cls.m()  method of the enclosing class, then of its in-project bases
  mod.f() / Cls.m() an imported module or a known class
  obj.m()           a method name that exists exactly once in the project ("by-name")
Calls that cannot be resolved (library calls, dynamic dispatch) are ignored, so the
graph under-approximates; "by-name" edges are marked as guesses.
"""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
from pathlib import PurePosixPath


@dataclass
class CallSite:
    target: str      # qualified name of the callee node
    line: int        # line of the call in the caller
    how: str         # direct | import | self | class | typed | by-name


@dataclass
class FuncNode:
    qualname: str    # "<module>:<name>", e.g. "app.views:Store.search"
    module: str
    path: str
    name: str        # "Store.search", "download", "<module>"
    lines: list[int] # source lines the node owns (contiguous for functions)
    params: list[str] = field(default_factory=list)
    calls: list[CallSite] = field(default_factory=list)

    @property
    def first(self) -> int:
        return self.lines[0]

    @property
    def last(self) -> int:
        return self.lines[-1]


@dataclass
class Related:
    node: FuncNode
    relation: str    # "caller" (feeds input to / uses output of the target) | "callee"
    depth: int       # 1 = direct
    via: str         # qualname of the node it connects through
    call_lines: list[int]  # call-site lines (in the caller)
    guessed: bool    # resolved only by a unique method name


def module_name(path: str) -> str:
    p = PurePosixPath(path)
    parts = list(p.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


class _ModuleInfo:
    def __init__(self, path: str, tree: ast.Module, n_lines: int):
        self.path, self.tree, self.n_lines = path, tree, n_lines
        self.module = module_name(path)
        self.package = self.module if path.endswith("__init__.py") else self.module.rpartition(".")[0]
        self.aliases: dict[str, str] = {}     # local name -> dotted target
        self.classes: dict[str, list[str]] = {}  # class name -> base names (as written)
        self.funcs: dict[str, ast.AST] = {}   # "f" / "Cls.m" -> def node


class CallGraph:
    def __init__(self) -> None:
        self.nodes: dict[str, FuncNode] = {}
        self.modules: dict[str, _ModuleInfo] = {}
        self._callers: dict[str, list[tuple[str, int, str]]] = {}
        self.skipped: list[str] = []   # files that did not parse

    # ------------------------------------------------------------ building

    @classmethod
    def build(cls, sources: dict[str, str]) -> "CallGraph":
        """sources: {repo-relative path: text} for the Python files of one snapshot."""
        g = cls()
        for path, text in sources.items():
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError):
                g.skipped.append(path)
                continue
            g._index(_ModuleInfo(path, tree, len(text.splitlines())))
        method_index: dict[str, list[str]] = {}
        for q, n in g.nodes.items():
            if "." in n.name:
                method_index.setdefault(n.name.rsplit(".", 1)[1], []).append(q)
        for m in g.modules.values():
            g._resolve_calls(m, method_index)
        for q, n in g.nodes.items():
            for c in n.calls:
                g._callers.setdefault(c.target, []).append((q, c.line, c.how))
        return g

    def _index(self, m: _ModuleInfo) -> None:
        self.modules[m.module] = m
        covered: set[int] = set()

        def add(name: str, node: ast.AST) -> None:
            first = min([node.lineno] + [d.lineno for d in node.decorator_list])
            lines = list(range(first, (node.end_lineno or node.lineno) + 1))
            covered.update(lines)
            a = node.args
            params = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]
            params += [x.arg for x in (a.vararg, a.kwarg) if x]
            m.funcs[name] = node
            self.nodes[f"{m.module}:{name}"] = FuncNode(f"{m.module}:{name}", m.module, m.path, name, lines, params)

        def visit(body, prefix: str) -> None:
            for node in body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    add(prefix + node.name, node)
                elif isinstance(node, ast.ClassDef):
                    m.classes[prefix + node.name] = [_dotted(b) for b in node.bases if _dotted(b)]
                    visit(node.body, f"{prefix}{node.name}.")
                elif isinstance(node, ast.Import):
                    for a in node.names:
                        if a.asname:
                            m.aliases[a.asname] = a.name
                        else:  # "import a.b" binds "a"
                            top = a.name.split(".")[0]
                            m.aliases[top] = top
                elif isinstance(node, ast.ImportFrom):
                    base = self._absolute(m, node.module, node.level)
                    for a in node.names:
                        if a.name != "*":
                            m.aliases[a.asname or a.name] = f"{base}.{a.name}" if base else a.name

        visit(m.tree.body, "")
        rest = [n for n in range(1, m.n_lines + 1) if n not in covered]
        if rest:
            self.nodes[f"{m.module}:<module>"] = FuncNode(f"{m.module}:<module>", m.module, m.path,
                                                          "<module>", rest)

    @staticmethod
    def _absolute(m: _ModuleInfo, module: str | None, level: int) -> str:
        if not level:
            return module or ""
        base = m.package.split(".") if m.package else []
        base = base[: len(base) - (level - 1)] if level > 1 else base
        return ".".join(p for p in base + ([module] if module else []) if p)

    def _find_module(self, dotted: str) -> str | None:
        """Exact module, else a unique module whose name ends with it (src/ layouts)."""
        if dotted in self.modules:
            return dotted
        hits = [k for k in self.modules if k.endswith("." + dotted)]
        return hits[0] if len(hits) == 1 else None

    def _resolve_dotted(self, dotted: str) -> str | None:
        """'pkg.mod.func' / 'pkg.mod.Cls.meth' / 'pkg.mod.Cls' -> node qualname."""
        parts = dotted.split(".")
        for i in range(len(parts) - 1, 0, -1):
            mod = self._find_module(".".join(parts[:i]))
            if mod:
                return self._in_module(mod, ".".join(parts[i:]))
        return None

    def _in_module(self, mod: str, name: str) -> str | None:
        m = self.modules[mod]
        if name in m.funcs:
            return f"{mod}:{name}"
        if name in m.classes:  # calling a class runs its __init__
            return f"{mod}:{name}.__init__" if f"{name}.__init__" in m.funcs else None
        if name in m.aliases:  # re-exported name (from .x import f in __init__.py)
            target = m.aliases[name]
            return None if target == f"{mod}.{name}" else self._resolve_dotted(target)
        return None

    def _method(self, mod: str, cls: str, meth: str, seen=None) -> str | None:
        seen = seen or set()
        if (mod, cls) in seen:
            return None
        seen.add((mod, cls))
        m = self.modules[mod]
        if f"{cls}.{meth}" in m.funcs:
            return f"{mod}:{cls}.{meth}"
        for base in m.classes.get(cls, []):
            where = self._class_home(m, base)
            if where:
                hit = self._method(where[0], where[1], meth, seen)
                if hit:
                    return hit
        return None

    def _class_home(self, m: _ModuleInfo, name: str) -> tuple[str, str] | None:
        """Where a class name used in module m is defined: (module, class)."""
        if name in m.classes:
            return m.module, name
        target = m.aliases.get(name.split(".")[0])
        if target:
            dotted = target + name[len(name.split(".")[0]):]
            parts = dotted.split(".")
            for i in range(len(parts) - 1, 0, -1):
                mod = self._find_module(".".join(parts[:i]))
                if mod and ".".join(parts[i:]) in self.modules[mod].classes:
                    return mod, ".".join(parts[i:])
        return None

    def _resolve_calls(self, m: _ModuleInfo, method_index: dict[str, list[str]]) -> None:
        def owner_of(line: int) -> str:
            for name, node in m.funcs.items():
                n = self.nodes[f"{m.module}:{name}"]
                if n.first <= line <= n.last:
                    return name
            return "<module>"

        # local variable types: `x = SomeClass(...)` inside a function (or at module level)
        var_types: dict[str, dict[str, tuple[str, str]]] = {}
        for a in (n for n in ast.walk(m.tree) if isinstance(n, ast.Assign)):
            if (len(a.targets) == 1 and isinstance(a.targets[0], ast.Name)
                    and isinstance(a.value, ast.Call) and _dotted(a.value.func)):
                home = self._class_home(m, _dotted(a.value.func))
                if home:
                    var_types.setdefault(owner_of(a.lineno), {})[a.targets[0].id] = home

        for call in (n for n in ast.walk(m.tree) if isinstance(n, ast.Call)):
            owner = owner_of(call.lineno)
            caller_q = f"{m.module}:{owner}"
            if caller_q not in self.nodes:
                continue
            cls = owner.rsplit(".", 1)[0] if "." in owner else None
            f = call.func
            if (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)
                    and f.value.id in var_types.get(owner, {})):
                home = var_types[owner][f.value.id]
                target, how = self._method(home[0], home[1], f.attr), "typed"
            else:
                target, how = self._resolve_call(m, f, cls, method_index)
            if target and target != caller_q and target in self.nodes:
                self.nodes[caller_q].calls.append(CallSite(target, call.lineno, how))

    def _resolve_call(self, m, func, cls, method_index) -> tuple[str | None, str]:
        if isinstance(func, ast.Name):
            n = func.id
            if n in m.funcs or n in m.classes:
                return self._in_module(m.module, n), "direct"
            if n in m.aliases:
                return self._resolve_dotted(m.aliases[n]), "import"
            return None, ""
        if isinstance(func, ast.Attribute):
            meth, base = func.attr, func.value
            if isinstance(base, ast.Name) and base.id in ("self", "cls") and cls:
                return self._method(m.module, cls, meth), "self"
            dotted = _dotted(base)
            if dotted:
                head = dotted.split(".")[0]
                if head in m.aliases:
                    hit = self._resolve_dotted(f"{m.aliases[head]}{dotted[len(head):]}.{meth}")
                    if hit:
                        return hit, "import"
                home = self._class_home(m, dotted)
                if home:
                    return self._method(home[0], home[1], meth), "class"
            cands = method_index.get(meth, [])
            if len(cands) == 1 and not meth.startswith("__"):
                return cands[0], "by-name"
        return None, ""

    # ------------------------------------------------------------ queries

    def callees(self, q: str) -> list[CallSite]:
        return list(self.nodes[q].calls) if q in self.nodes else []

    def callers(self, q: str) -> list[tuple[str, int, str]]:
        """[(caller qualname, call line, how)]"""
        return list(self._callers.get(q, []))

    def node_at(self, path: str, line: int) -> FuncNode | None:
        """The node that owns a line of a file (a function, else the module node)."""
        best = None
        for n in self.nodes.values():
            if n.path == path and line in n.lines and n.name != "<module>":
                if best is None or len(n.lines) < len(best.lines):
                    best = n
        if best:
            return best
        mod = self.nodes.get(f"{module_name(path)}:<module>")
        return mod if mod and line in mod.lines else None

    def related(self, q: str, depth: int = 2, limit: int = 8) -> list[Related]:
        """Callers and callees of q up to `depth` hops, nearest first, at most `limit`.

        Callers are walked upward (who feeds data in, all the way to an entry point);
        callees downward (where data goes: sinks, sanitisers, stores)."""
        out: list[Related] = []
        seen = {q}
        for relation in ("caller", "callee"):
            frontier = deque([(q, 0)])
            while frontier:
                cur, d = frontier.popleft()
                if d >= depth:
                    continue
                if relation == "caller":
                    edges = {}
                    for c, line, how in self.callers(cur):
                        edges.setdefault(c, ([], how))[0].append(line)
                else:
                    edges = {}
                    for cs in self.callees(cur):
                        edges.setdefault(cs.target, ([], cs.how))[0].append(cs.line)
                for nxt, (lines, how) in edges.items():
                    if nxt in seen:
                        continue
                    seen.add(nxt)
                    out.append(Related(self.nodes[nxt], relation, d + 1, cur, sorted(lines), how == "by-name"))
                    frontier.append((nxt, d + 1))
        out.sort(key=lambda r: (r.depth, r.guessed, r.relation != "caller"))
        return out[:limit]


def _dotted(expr: ast.AST) -> str | None:
    parts = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if isinstance(expr, ast.Name):
        parts.append(expr.id)
        return ".".join(reversed(parts))
    return None
