"""Python: what a name stands for across a project's files.

A call is followed when names, imports, annotations or a variable's class lead
to one function of the project. A variable is an agent when an agent library
made it. Everything is looked up once and remembered, because a small planted
file can make the same question come back millions of times.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

from scanner.analyzers._agent_code import AGENT_MAKERS, bound_in, functions_of, walk
from scanner.analyzers._agent_common import label
from scanner.analyzers._agent_path_model import product_code
from scanner.analyzers._base import AnalyzerContext, _cached_ast
from scanner.analyzers._model_access import _callee

# Modules whose `Agent`, `Crew` or `create_..._agent` is an agent. `from app.models import Agent` is not.
AGENT_LIBRARY_RE = re.compile(
    r"(?:agents|pydantic_ai|langgraph\w*|langchain\w*|crewai|smolagents|agno|phi|autogen\w*|ag2|google\.adk|strands|semantic_kernel|llama_index"
    r"|claude_agent_sdk|deepagents|browser_use|swarm|dspy|haystack|agent_framework|camel|controlflow|marvin|griptape|qwen_agent|livekit)(?:\.|$)"
)
TEAMS = frozenset({
    "Crew", "Team", "RoundRobinGroupChat", "SelectorGroupChat", "MagenticOneGroupChat", "GroupChatManager", "AgentGroupChat", "AgentWorkflow",
    "create_supervisor", "create_swarm",
})
# These run tools whatever they are given, or run what the model writes.
ALWAYS_ACT = frozenset({"CodeAgent", "ClaudeSDKClient", "create_deep_agent", "UserProxyAgent"})
_MAKERS = AGENT_MAKERS | TEAMS | ALWAYS_ACT | {"ReAct", "from_tools", "from_agent_and_tools"}
_CREATES_RE = re.compile(r"create_\w{1,60}_agent")
_WRAPS = frozenset({"compile", "with_config", "bind", "with_retry", "with_fallbacks", "configure"})
_RUNNERS = frozenset({"Runner", "InMemoryRunner"})  # google.adk: `Runner(agent=root_agent)`
# LangGraph's own tool loop: a compiled graph with a node that runs the tools the model named.
_TOOL_GRAPH_RE = re.compile(r"\b(?:ToolNode|bind_tools)\s*\(")
_DEFINED_RE = re.compile(r"^[ \t]*(?:async[ \t]+)?def[ \t]+(\w{1,80})", re.MULTILINE)
_REGISTERS_RE = re.compile(
    r"\b(\w{1,60})\s*\.\s*(?:tool\b|tool_plain\b|toolset\b|add_\w{0,30}tools?\b|register\w{0,40}\s*\(|tools\s*(?:\.\s*(?:append|extend)|\+?=)|handoffs\s*\+?=)"
)
# Too common to say which function is meant when the object is unknown.
_COMMON_NAMES = frozenset({
    "run", "get", "post", "put", "delete", "main", "call", "invoke", "execute", "send", "create", "start", "stop", "stream", "process", "query",
    "handle", "update", "add", "save", "load", "read", "write", "open", "close", "init", "setup", "reset", "search", "find", "list", "set", "push",
    "append", "emit", "print", "log", "info", "json", "text", "parse", "generate", "complete", "commit", "connect", "filter", "format", "copy",
})
_MAX_DEPTH = 6


@dataclass(eq=False)
class Unit:
    """A function, or a file's own code (``name`` is then empty)."""

    path: str
    name: str
    node: ast.AST
    nodes: list[ast.AST]
    calls: list[ast.Call] = field(default_factory=list)
    owner: str = ""  # the class it is a method of
    seen: dict[str, Any] = field(default_factory=dict, repr=False)  # answers about this function, worked out once

    @property
    def line(self) -> int:
        return getattr(self.node, "lineno", 1)

    @property
    def params(self) -> list[ast.arg]:
        arguments = getattr(self.node, "args", None)
        if not isinstance(arguments, ast.arguments):
            return []
        every = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
        return every[1:] if every and every[0].arg in ("self", "cls") else every

    @property
    def decorators(self) -> list[ast.expr]:
        return list(getattr(self.node, "decorator_list", ()))

    @property
    def shown(self) -> str:
        return f"{label(self.name, 'a function')}()" if self.name else self.path


Made = tuple[ast.Call, str]  # the call that made an agent, and its file


def last_of(name: str) -> str:
    return name.rpartition(".")[2]


def called(call: ast.Call) -> str:
    """``Agent`` for ``Agent(...)`` and for ``Agent[Deps, str](...)``."""
    func = call.func
    return _callee(func.value if isinstance(func, ast.Subscript) and isinstance(func.value, (ast.Name, ast.Attribute)) else func)


def root_of(node: ast.AST) -> str:
    """``body`` for ``body["text"].strip()``."""
    for _ in range(24):
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            break
    return node.id if isinstance(node, ast.Name) else ""


def name_of(node: ast.AST | None) -> str:
    """``bot`` for ``bot`` and for ``self.bot``."""
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""


def keyword_of(call: ast.Call, *names: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg in names), None)


def strings_in(node: ast.AST) -> list[str]:
    return [n.value for n in walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


class _File:
    """One file taken apart."""

    def __init__(self, path: str, tree: ast.Module | None) -> None:
        self.units: list[Unit] = []
        self.by_name: dict[str, list[Unit]] = {}
        self.imports: dict[str, tuple[str, str]] = {}
        self.bindings: dict[str, list[ast.expr]] = {}
        self.annotations: dict[str, list[ast.expr]] = {}
        self.classes: dict[str, list[ast.expr]] = {}  # name → bases
        self.readable = tree is not None
        if tree is None:
            return
        folder = path.split("/")[:-1]
        owners: dict[int, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                self.classes.setdefault(node.name, node.bases)
                owners.update((id(m), node.name) for m in node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)))
            elif isinstance(node, ast.arg) and node.annotation is not None:
                self.annotations.setdefault(node.arg, []).append(node.annotation)
        for name, owner, nodes in functions_of(tree):
            nodes.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
            unit = Unit(path, name, owner, nodes, [n for n in nodes if isinstance(n, ast.Call)], owners.get(id(owner), ""))
            self.units.append(unit)
            self.by_name.setdefault(name, []).append(unit)
            for node in nodes:
                self._read(node, folder)

    def _read(self, node: ast.AST, folder: list[str]) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                self.imports[alias.asname or alias.name.split(".")[0]] = (alias.name if alias.asname else alias.name.split(".")[0], "")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                module = ".".join([*folder[:len(folder) - node.level + 1], *([module] if module else [])])
            for alias in node.names:
                self.imports[alias.asname or alias.name] = (module, alias.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.withitem)):
            for target, value in bound_in(node):
                if name_of(target):
                    self.bindings.setdefault(name_of(target), []).append(value)
            if isinstance(node, ast.AnnAssign) and name_of(node.target):
                self.annotations.setdefault(name_of(node.target), []).append(node.annotation)


class Project:
    """The product's Python files; each is taken apart only when a path leads to it."""

    def __init__(self, ctx: AnalyzerContext) -> None:
        self.ctx = ctx
        self.sources = product_code(ctx, (".py",))
        self._files: dict[str, _File] = {}
        self._modules: dict[str, str] = {}
        self._defined: dict[str, list[str]] | None = None
        self._targets: dict[int, Unit | None] = {}
        self._types: dict[tuple[str, str], tuple[str, str] | None] = {}
        self._made: dict[tuple[str, str], Made | None] = {}
        self._made_in: dict[int, Made | None] = {}
        self._callers: dict[str, dict[int, list[tuple[Unit, ast.Call]]]] = {}
        self._graphs: dict[str, bool] = {}
        self._registers: dict[str, list[str]] | None = None
        self._locals: dict[int, dict[str, list[ast.expr]]] = {}
        for path in sorted(self.sources):
            parts = path[:-3].split("/")
            if parts[-1] == "__init__":
                parts.pop()
            for start in range(len(parts)):
                self._modules.setdefault(".".join(parts[start:]), path)

    def file(self, path: str) -> _File:
        if path not in self._files:
            self._files[path] = _File(path, _cached_ast(self.ctx, path, self.sources.get(path, "")))
        return self._files[path]

    def units(self, path: str) -> list[Unit]:
        return self.file(path).units

    def imports(self, path: str) -> dict[str, tuple[str, str]]:
        """``{"agent": ("app.agent", "agent")}`` for ``from app.agent import agent``."""
        return self.file(path).imports

    def bindings(self, path: str) -> dict[str, list[ast.expr]]:
        """Every value a name or attribute is given anywhere in the file."""
        return self.file(path).bindings

    def file_of(self, module: str) -> str:
        return self._modules.get(module, "")

    # ── Functions ──

    def unit(self, path: str, name: str, owner: str = "") -> Unit | None:
        """The function of that name: the class's own when ``owner`` has one, otherwise one outside classes first."""
        found = self.file(path).by_name.get(name, [])
        return next((u for u in found if u.owner == owner), found[0] if found else None)

    def _method(self, path: str, owner: str, name: str, depth: int = 0) -> Unit | None:
        """A method of a class, or of a class it is based on."""
        own = next((u for u in self.file(path).by_name.get(name, []) if u.owner == owner), None)
        for base in self.file(path).classes.get(owner, [])[:4] if own is None and depth < 3 else ():
            home = self._class(path, name_of(base))
            own = own or (self._method(*home, name, depth + 1) if home else None)
        return own

    def resolve(self, path: str, func: ast.expr, owner: str = "", near: Unit | None = None) -> Unit | None:
        """The project function a call reaches, when names and imports lead there. ``owner``: the class the call is written in."""
        if isinstance(func, ast.Name):
            own = self.unit(path, func.id)
            if own and own.name:
                return own
            module, original = self.imports(path).get(func.id, ("", ""))
            home = self.file_of(module) if original else ""
            found = self.unit(home, original) if home and home != path else None
            if home and home != path and found is None and original in self.imports(home):  # through a package's __init__
                return self.resolve(home, ast.Name(id=original))
            return found
        if not isinstance(func, ast.Attribute):
            return None
        base = func.value
        name = name_of(base)
        if name in ("self", "cls") and isinstance(base, ast.Name):
            return self._method(path, owner, func.attr) or self.unit(path, func.attr, owner)
        kind = self._type_of_value(path, base, 0, near)
        if kind:
            return self._method(*kind, func.attr)
        module, original = self.imports(path).get(name, ("", ""))
        if module and isinstance(base, ast.Name):
            home = (self.file_of(f"{module}.{original}") if original else "") or ("" if original else self.file_of(module))
            return self.unit(home, func.attr) if home else None
        return self._only_one_named(func.attr) if not module else None

    def _only_one_named(self, name: str) -> Unit | None:
        """``self.service.answer(q)`` with an unknown service: the one function called ``answer`` in the project, if there is one."""
        if name in _COMMON_NAMES or len(name) < 5:
            return None
        if self._defined is None:
            self._defined = {}
            for path, content in self.sources.items():
                for match in _DEFINED_RE.finditer(content):
                    self._defined.setdefault(match.group(1), []).append(path)
        paths = self._defined.get(name, [])
        found = self.unit(paths[0], name) if len(paths) == 1 else None
        return found if found and found.owner else None

    def target(self, unit: Unit, call: ast.Call) -> Unit | None:
        """The project function that a call written in ``unit`` reaches."""
        if id(call) not in self._targets:
            self._targets[id(call)] = self.resolve(unit.path, call.func, unit.owner, unit)
        return self._targets[id(call)]

    def callers(self, unit: Unit) -> list[tuple[Unit, ast.Call]]:
        """Each function that calls ``unit``, with its first call."""
        if not unit.name:
            return []
        if unit.name not in self._callers:
            by_target: dict[int, list[tuple[Unit, ast.Call]]] = {}
            for path, content in self.sources.items():
                for other in self.units(path) if unit.name in content else ():
                    seen: set[int] = set()
                    for call in other.calls:
                        target = self.target(other, call) if last_of(_callee(call.func)) == unit.name else None
                        if target is not None and target is not other and id(target) not in seen:
                            seen.add(id(target))
                            by_target.setdefault(id(target), []).append((other, call))
            self._callers[unit.name] = by_target
        return self._callers[unit.name].get(id(unit), [])

    def adds_tools_to(self, name: str) -> list[str]:
        """Files with ``@name.tool`` or ``name.tools.append(...)``."""
        if self._registers is None:
            self._registers = {}
            for path, content in self.sources.items():
                for owner in {match.group(1) for match in _REGISTERS_RE.finditer(content)}:
                    self._registers.setdefault(owner, []).append(path)
        return self._registers.get(name, [])

    # ── Classes ──

    def _class(self, path: str, name: str, depth: int = 0) -> tuple[str, str] | None:
        """``(file, class)`` that a class name leads to."""
        if not name or depth > _MAX_DEPTH:
            return None
        if name in self.file(path).classes:
            return path, name
        module, original = self.imports(path).get(name, ("", ""))
        home = self.file_of(module) if original else ""
        return self._class(home, original, depth + 1) if home and home != path else None

    def _type_of(self, path: str, name: str, depth: int = 0) -> tuple[str, str] | None:
        """The project class a variable holds: ``bot = Bot()``, ``bot: Bot``, ``from app.deps import bot``."""
        if (path, name) in self._types:
            return self._types[path, name]
        if not name or depth > _MAX_DEPTH:
            return None
        self._types[path, name] = None  # a cycle has no answer
        found = next((c for a in self.file(path).annotations.get(name, [])[:6] if (c := self._annotated(path, a))), None)
        for value in self.bindings(path).get(name, [])[:4] if found is None else ():
            found = found or self._type_of_value(path, value, depth + 1)
        module, original = self.imports(path).get(name, ("", ""))
        home = self.file_of(module) if original and found is None else ""
        if home and home != path:
            found = self._type_of(home, original, depth + 1)
        self._types[path, name] = found
        return found

    def _annotated(self, path: str, annotation: ast.expr) -> tuple[str, str] | None:
        """The project class in ``Bot``, ``Bot | None``, ``Annotated[Bot, Depends(...)]`` or ``"Bot"``."""
        for node in walk(annotation):
            name = node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else name_of(node)
            found = self._class(path, name) if name.isidentifier() else None
            if found:
                return found
        return None

    def _type_of_value(self, path: str, value: ast.expr, depth: int, near: Unit | None = None) -> tuple[str, str] | None:
        if depth > _MAX_DEPTH:
            return None
        if isinstance(value, ast.Await):
            value = value.value
        if isinstance(value, (ast.Name, ast.Attribute)):
            own = next((p for p in near.params if p.arg == value.id), None) if near and isinstance(value, ast.Name) else None
            if own is not None and own.annotation is not None:
                return self._annotated(path, own.annotation)
            return self._type_of(path, name_of(value), depth)
        if not isinstance(value, ast.Call):
            return None
        made = self._class(path, _callee(value.func).split(".")[-1]) if name_of(value.func)[:1].isupper() else None
        if made:
            return made
        if last_of(_callee(value.func)) == "Depends" and value.args:  # `bot = Depends(get_bot)`
            maker = self.resolve(path, value.args[0])
        else:
            maker = self.resolve(path, value.func) if isinstance(value.func, ast.Name) else None
        if maker is None or not maker.name:
            return None
        returns = getattr(maker.node, "returns", None)
        found = self._annotated(maker.path, returns) if returns is not None else None
        for node in maker.nodes if found is None else ():
            if isinstance(node, ast.Return) and node.value is not None:
                found = found or self._type_of_value(maker.path, node.value, depth + 1)
        return found

    # ── Agents ──

    def from_agent_library(self, path: str, name: str, depth: int = 0) -> bool:
        """Whether ``name`` is imported from an agent library, or is a class built on one of its agents."""
        root = name.split(".")[0]
        own = self._class(path, root)
        if own:
            bases = self.file(own[0]).classes[own[1]]
            return depth < 3 and any(
                (last_of(_callee(b)) in _MAKERS or last_of(_callee(b)).endswith("Agent")) and self.from_agent_library(own[0], _callee(b), depth + 1)
                for b in bases[:6]
            )
        module, original = self.imports(path).get(root, self.imports(path).get("*", ("", "")))
        if not AGENT_LIBRARY_RE.match(module):
            return False
        home = self.file_of(module)
        if not home or home == path:
            return True
        defined = self.file(home)  # the project has an `agents` module of its own: does it define this?
        return original not in defined.classes and original not in defined.by_name and original not in defined.bindings

    def makes_agent(self, path: str, call: ast.Call) -> bool:
        name = called(call)
        last = last_of(name)
        if not (last in _MAKERS or _CREATES_RE.fullmatch(last) or (last[:1].isupper() and self._class(path, last))):
            return False
        return self.from_agent_library(path, name)

    def maker(self, path: str, node: ast.AST | None, near: Unit | None = None, depth: int = 0) -> Made | None:
        """The call that made this agent, and its file: ``writer`` leads to ``Agent(name="writer")``."""
        if node is None or depth > _MAX_DEPTH:
            return None
        if isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, (ast.BoolOp, ast.IfExp)):
            parts = node.values if isinstance(node, ast.BoolOp) else [node.body, node.orelse]
            return next((m for part in parts[:4] if (m := self.maker(path, part, near, depth + 1))), None)
        if isinstance(node, ast.Call):
            return self._maker_of_call(path, node, near, depth)
        name = name_of(node)
        if not name:
            return None
        if near is not None:  # a local variable hides one of the same name elsewhere in the file
            local = self._local(near).get(name)
            if local:
                return next((m for value in local[:4] if (m := self.maker(path, value, None, depth + 1))), None)
        if (path, name) in self._made:
            return self._made[path, name]
        self._made[path, name] = None  # a cycle has no answer
        module, original = self.imports(path).get(name, ("", ""))
        home = self.file_of(module) if original else ""
        found = next((m for value in self.bindings(path).get(name, [])[:4] if (m := self.maker(path, value, None, depth + 1))), None)
        if found is None and home and home != path:
            found = self.maker(home, ast.Name(id=original), None, depth + 1)
        self._made[path, name] = found
        return found

    def _local(self, unit: Unit) -> dict[str, list[ast.expr]]:
        """What the function itself binds each name to."""
        if id(unit) not in self._locals:
            found: dict[str, list[ast.expr]] = {}
            for node in unit.nodes if unit.name else ():
                for target, value in bound_in(node) if isinstance(node, (ast.Assign, ast.AnnAssign, ast.withitem)) else ():
                    found.setdefault(name_of(target), []).append(value)
            self._locals[id(unit)] = found
        return self._locals[id(unit)]

    def _maker_of_call(self, path: str, call: ast.Call, near: Unit | None, depth: int) -> Made | None:
        if self.makes_agent(path, call):
            return call, path
        last = last_of(_callee(call.func))
        if last in _RUNNERS and self.from_agent_library(path, _callee(call.func)):
            return self.maker(path, keyword_of(call, "agent"), near, depth + 1)
        if last in _WRAPS and isinstance(call.func, ast.Attribute):
            inner = self.maker(path, call.func.value, near, depth + 1)
            return inner or ((call, path) if last == "compile" and self._is_tool_graph(path) else None)
        factory = self.resolve(path, call.func, near.owner if near else "", near)
        if factory is None or not factory.name:
            return None
        if id(factory) not in self._made_in:  # `agent = build_agent(config)`
            self._made_in[id(factory)] = None
            self._made_in[id(factory)] = next(
                (m for n in factory.nodes if isinstance(n, ast.Return) and n.value and (m := self.maker(factory.path, n.value, factory, depth + 1))), None
            )
        return self._made_in[id(factory)]

    def _is_tool_graph(self, path: str) -> bool:
        if path not in self._graphs:
            source = self.sources[path]
            self._graphs[path] = "StateGraph" in source and bool(_TOOL_GRAPH_RE.search(source) or any(dispatches(step) for step in self.steps(path)))
        return self._graphs[path]

    def steps(self, path: str) -> list[Unit]:
        """The functions a graph runs: ``graph.add_node("write", write)``."""
        given = [call.args[-1] for unit in self.units(path) for call in unit.calls if last_of(_callee(call.func)) == "add_node" and call.args]
        return [step for value in given if (step := self.resolve(path, value)) and step.name]


# ─── A tool the model named is started ──────────────────────────────────

NAMES_A_TOOL = frozenset({
    "tool_calls", "tool_use", "toolUse", "function_call", "function_calls", "function_call_output", "tool_result", "toolResult", "call_tool",
    "requires_action",
})
_LISTS_REQUESTS = frozenset({"tool_calls", "function_calls"})
_ARGUMENTS = frozenset({"input", "arguments", "args"})
# Calls that take a tool request without starting anything.
_ONLY_KEEPS_RE = re.compile(
    r"append|extend|print|str|repr|len|isinstance|getattr|hasattr|dumps|loads|dict|list|yield|\w*(?:log|audit|track|record|trace|emit|notify|render|format|display|debug|info)\w*",
    re.IGNORECASE,
)


_EXECUTES_RE = re.compile(r"(?:^|_)(?:execute|exec|dispatch|run|call|invoke|handle|process|perform|do)(?:_|$)", re.IGNORECASE)


def _part(node: ast.AST) -> str:
    """``input`` for ``block.input`` and for ``block["input"]``."""
    if isinstance(node, ast.Attribute):
        return node.attr
    key = node.slice.value if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) else ""
    return key if isinstance(key, str) else ""


def starts_tools(unit: Unit) -> list[ast.Call]:
    """Calls that start the tool the model named: ``HANDLERS[b.name](**b.input)``, ``run_tool(b.name, b.input)``, ``self.execute(call)``."""
    if "starts" not in unit.seen:
        unit.seen["starts"] = _starts_tools(unit)
    found: list[ast.Call] = unit.seen["starts"]
    return found


def _starts_tools(unit: Unit) -> list[ast.Call]:
    requests = {
        inner.id for node in unit.nodes if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension))
        and any(_part(n) in _LISTS_REQUESTS for n in walk(node.iter))
        for inner in walk(node.target) if isinstance(inner, ast.Name)
    }
    out = []
    for call in unit.calls:
        name = last_of(_callee(call.func))
        given = [*call.args, *(k.value for k in call.keywords)]
        if isinstance(call.func, ast.Subscript) and any(_part(n) == "name" for n in walk(call.func.slice)):
            out.append(call)
        elif not name or name[:1].isupper() or _ONLY_KEEPS_RE.fullmatch(name):
            continue  # `Invoice(**block.input)` gives the answer a shape
        elif any(_part(n) in _ARGUMENTS for g in given for n in walk(g)):
            out.append(call)
        elif any(isinstance(g, ast.Name) and g.id in requests for g in given) and _EXECUTES_RE.search(name):  # `self.execute(call)`
            out.append(call)
        elif len(given) > 1 and any(_part(g) == "name" for g in given):  # `registry.dispatch(call.function.name, args)`
            out.append(call)
    return out


def _picks_by_name(unit: Unit) -> bool:
    """``if call.name == "refund"``, ``match block: case ToolUse(name="refund")``, ``self.tools[call.name]``, ``getattr(handlers, call.name)``."""
    for node in unit.nodes:
        if isinstance(node, ast.Compare) and _part(node.left) == "name" and any(isinstance(c, ast.Constant) for c in node.comparators):
            return True
        if isinstance(node, ast.MatchClass) and "name" in node.kwd_attrs:
            return True
        if isinstance(node, ast.Subscript) and _part(node.slice) == "name":
            return True
        if isinstance(node, ast.Call) and last_of(_callee(node.func)) in ("get", "getattr") and any(_part(a) == "name" for a in node.args):
            return True
    return False


def names_a_tool(unit: Unit) -> bool:
    if "names" not in unit.seen:
        unit.seen["names"] = _names_a_tool(unit)
    return bool(unit.seen["names"])


def _names_a_tool(unit: Unit) -> bool:
    return any(
        (isinstance(n, ast.Attribute) and n.attr in NAMES_A_TOOL) or (isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value in NAMES_A_TOOL)
        for n in unit.nodes
    )


def dispatches(unit: Unit) -> bool:
    """Whether this function starts the tools a model asked for."""
    if "dispatches" not in unit.seen:
        unit.seen["dispatches"] = names_a_tool(unit) and (bool(starts_tools(unit)) or _picks_by_name(unit))
    return bool(unit.seen["dispatches"])
