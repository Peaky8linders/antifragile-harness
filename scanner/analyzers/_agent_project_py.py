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
_RUNNERS = frozenset({"Runner", "InMemoryRunner", "RealtimeRunner"})  # google.adk: `Runner(agent=root_agent)`
# LangGraph's own tool loop: a compiled graph with a node that runs the tools the model named.
_TOOL_GRAPH_RE = re.compile(r"\b(?:ToolNode|bind_tools)\s*\(")
_PROPERTIES = frozenset({"property", "cached_property"})
_SUBCLASS_RE = re.compile(r"^[ \t]*class[ \t]+(\w{1,80})[ \t]*\(([^)\n]{1,200})\)", re.MULTILINE)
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
        self.top: dict[str, list[ast.expr]] = {}  # the same for names of the file itself and attributes, not for locals
        self.calls: dict[str, list[tuple[Unit, ast.Call]]] = {}  # by the last part of what is called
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
            for call in unit.calls:
                self.calls.setdefault(last_of(_callee(call.func)), []).append((unit, call))
            for node in nodes:
                self._read(node, folder, not name)

    def _read(self, node: ast.AST, folder: list[str], top: bool) -> None:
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
                    if top or isinstance(target, ast.Attribute):
                        self.top.setdefault(name_of(target), []).append(value)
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
        self._made: dict[tuple[str, str], list[Made]] = {}
        self._made_in: dict[int, list[Made]] = {}
        self._subclasses: dict[str, list[tuple[str, str]]] | None = None
        self.handovers: dict[str, dict[int, int]] = {}  # file → agent → line where it is told whom to hand over to
        self.kinds: dict[int, str] = {}  # call → what it makes, by the library's own name; "" when it makes no agent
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
        return self._only_one_named(func.attr, name) if not module and self._is_unknown(path, base, near) else None

    def _is_unknown(self, path: str, base: ast.expr, near: Unit | None) -> bool:
        """Whether nothing says what an object is. ``title: str`` and ``pool = Pool()`` say it, ``self.service = service`` does not."""
        if not isinstance(base, (ast.Name, ast.Attribute)):
            return False
        name = name_of(base)
        if isinstance(base, ast.Name) and near and any(p.arg == name for p in near.params):
            return all(p.annotation is None for p in near.params if p.arg == name)
        if self.file(path).annotations.get(name):
            return False
        return all(isinstance(value, ast.Name) and value.id not in self.file(path).annotations for value in self.bindings(path).get(name, []))

    def _only_one_named(self, name: str, receiver: str) -> Unit | None:
        """``self.service.answer(q)`` with an unknown service: the one method ``answer`` of the project, when its class sounds like a service."""
        if name in _COMMON_NAMES or len(name) < 5:
            return None
        if self._defined is None:
            self._defined = {}
            for path, content in self.sources.items():
                for match in _DEFINED_RE.finditer(content):
                    self._defined.setdefault(match.group(1), []).append(path)
        paths = self._defined.get(name, [])
        found = self.unit(paths[0], name) if len(paths) == 1 else None
        if found is None or not found.owner:
            return None
        words = [w.lower() for w in re.findall(r"[A-Z][a-z]+|[a-z]{3,}", found.owner)]
        return found if any(len(w) > 2 and w in receiver.lower() for w in words) else None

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
            seen: set[tuple[int, int]] = set()
            for path, content in self.sources.items():
                for other, call in self.file(path).calls.get(unit.name, []) if unit.name in content else ():
                    target = self.target(other, call)
                    if target is not None and target is not other and (id(other), id(target)) not in seen:
                        seen.add((id(other), id(target)))
                        by_target.setdefault(id(target), []).append((other, call))
            self._callers[unit.name] = by_target
        found = list(self._callers[unit.name].get(id(unit), []))
        for path, base in self._bases(unit.path, unit.owner) if unit.owner else ():  # called through the class it is based on
            above = next((u for u in self.file(path).by_name.get(unit.name, []) if u.owner == base), None)
            found += self._callers[unit.name].get(id(above), []) if above else []
        return found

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

    def _bases(self, path: str, owner: str, depth: int = 0) -> list[tuple[str, str]]:
        """The project's classes that a class is based on."""
        direct = [home for base in self.file(path).classes.get(owner, [])[:4] if (home := self._class(path, name_of(base)))]
        return [*direct, *(above for home in direct for above in (self._bases(*home, depth + 1) if depth < 3 else []))]

    def _built_on(self, path: str, owner: str) -> list[tuple[str, str]]:
        """The project's classes that are based on a class."""
        if self._subclasses is None:
            self._subclasses = {}
            for file, content in self.sources.items():
                for match in _SUBCLASS_RE.finditer(content):
                    for base in match.group(2).split(","):
                        self._subclasses.setdefault(base.strip().split(".")[-1], []).append((file, match.group(1)))
        return [(file, name) for file, name in self._subclasses.get(owner, [])[:20] if (path, owner) in self._bases(file, name)]

    def dependency(self, unit: Unit, param: ast.arg) -> Unit | None:
        """``get_bot`` for ``bot = Depends(get_bot)`` and ``bot: Annotated[Bot, Depends(get_bot)]``, also behind an alias."""
        arguments = getattr(unit.node, "args", None)
        defaults = getattr(arguments, "defaults", [])
        named = [*getattr(arguments, "posonlyargs", []), *getattr(arguments, "args", [])]
        default = dict(zip([p.arg for p in reversed(named)], reversed(defaults), strict=False)).get(param.arg)
        keyword = dict(zip([p.arg for p in getattr(arguments, "kwonlyargs", [])], getattr(arguments, "kw_defaults", []), strict=False)).get(param.arg)
        for path, given in [(unit.path, default), (unit.path, keyword), *self._written_out(unit.path, param.annotation)]:
            for node in walk(given) if given is not None else ():
                if isinstance(node, ast.Call) and last_of(_callee(node.func)) in ("Depends", "Security") and node.args:
                    return self.resolve(path, node.args[0])
        return None

    def _written_out(self, path: str, annotation: ast.expr | None) -> list[tuple[str, ast.expr]]:
        """An annotation, and what it stands for when it is an alias: ``BotDep = Annotated[Bot, Depends(get_bot)]``."""
        if annotation is None:
            return []
        out = [(path, annotation)]
        name = name_of(annotation)
        module, original = self.imports(path).get(name, ("", ""))
        home = self.file_of(module) if original else ""
        out += [(path, value) for value in self.file(path).top.get(name, [])[:2] if name]
        out += [(home, value) for value in self.file(home).top.get(original, [])[:2]] if home else []
        return out

    def _type_of(self, path: str, name: str, depth: int = 0) -> tuple[str, str] | None:
        """The project class a variable holds: ``bot = Bot()``, ``bot: Bot``, ``from app.deps import bot``."""
        if (path, name) in self._types:
            return self._types[path, name]
        if not name or depth > _MAX_DEPTH:
            return None
        self._types[path, name] = None  # a cycle has no answer
        found = next((c for a in self.file(path).annotations.get(name, [])[:6] if (c := self.annotated(path, a))), None)
        for value in self.bindings(path).get(name, [])[:4] if found is None else ():
            found = found or self._type_of_value(path, value, depth + 1)
        module, original = self.imports(path).get(name, ("", ""))
        home = self.file_of(module) if original and found is None else ""
        if home and home != path:
            found = self._type_of(home, original, depth + 1)
        self._types[path, name] = found
        return found

    def annotated(self, path: str, annotation: ast.expr) -> tuple[str, str] | None:
        """The project class in ``Bot``, ``Bot | None``, ``Annotated[Bot, Depends(...)]`` or ``"Bot"``."""
        for home, written in self._written_out(path, annotation):
            for node in walk(written):
                name = node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else name_of(node)
                found = self._class(home, name) if name.isidentifier() else None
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
            if own is not None and near is not None:
                given = self.annotated(path, own.annotation) if own.annotation is not None else None
                provider = self.dependency(near, own) if given is None else None
                if given or provider or own.annotation is not None:
                    return given or (self._type_returned(provider, depth + 1) if provider else None)
            found = self._type_of(path, name_of(value), depth)
            if found is None and isinstance(value, ast.Attribute):  # `container.bot`: the class says what `bot` is
                holder = self._type_of_value(path, value.value, depth + 1, near)
                found = self._type_of(holder[0], value.attr, depth + 1) if holder else None
            return found
        if not isinstance(value, ast.Call):
            return None
        made = self._class(path, _callee(value.func).split(".")[-1]) if name_of(value.func)[:1].isupper() else None
        if made:
            return made
        maker = self.resolve(path, value.func) if isinstance(value.func, ast.Name) else None
        return self._type_returned(maker, depth + 1) if maker is not None and maker.name else None

    def _type_returned(self, unit: Unit, depth: int) -> tuple[str, str] | None:
        """The project class a function returns."""
        returns = getattr(unit.node, "returns", None)
        found = self.annotated(unit.path, returns) if returns is not None else None
        for node in unit.nodes if found is None and depth <= _MAX_DEPTH else ():
            if isinstance(node, ast.Return) and node.value is not None:
                found = found or self._type_of_value(unit.path, node.value, depth + 1)
        return found

    # ── Agents ──

    def origin(self, path: str, name: str, depth: int = 0) -> tuple[str, str]:
        """``("agents", "Agent")`` for a name from a library, also behind an alias or the project's own re-export.

        ``("", "")`` when the project defines it itself, or nothing says where it is from.
        """
        root, _, rest = name.partition(".")
        file = self.file(path)
        module, original = file.imports.get(root, ("", ""))
        if not module and "*" in file.imports and root not in file.classes and root not in file.by_name and root not in file.bindings:
            module, original = file.imports["*"][0], root
        if not module:
            return "", ""
        if not original:  # `import agents as sdk`: `sdk.Agent`
            return module, rest
        full = f"{original}.{rest}" if rest else original
        inner = self.file_of(f"{module}.{original}")
        if inner and rest and inner != path and depth < 5:  # `from app import llm`: `llm.Agent`
            return self.origin(inner, rest, depth + 1)
        home = self.file_of(module)
        if home and home != path and depth < 5:
            there = self.file(home)
            if original in there.classes or original in there.by_name or original in there.bindings:
                return "", ""
            if original in there.imports or "*" in there.imports:
                return self.origin(home, full, depth + 1)
        return module, full  # a library; the project may have a module of the same name that does not define this

    def kind_of(self, path: str, call: ast.Call) -> str:
        """What a call makes, by the library's own name: ``create_react_agent`` for ``make(...)``; "" when it is no agent."""
        if id(call) not in self.kinds:
            name = called(call)
            own = self._class(path, last_of(name)) if last_of(name)[:1].isupper() else None
            if own:
                self.kinds[id(call)] = f"class {own[1]}" if self._is_agent_class(*own) else ""
            else:
                module, original = self.origin(path, name) if name else ("", "")
                last = last_of(original)
                known = last in _MAKERS or bool(_CREATES_RE.fullmatch(last)) or (last[:1].isupper() and last.endswith("Agent"))
                self.kinds[id(call)] = last if known and AGENT_LIBRARY_RE.match(module) else ""
        return self.kinds[id(call)]

    def _is_agent_class(self, path: str, name: str, depth: int = 0) -> bool:
        """A class of the project that is built on an agent of a library."""
        for base in self.file(path).classes.get(name, [])[:6]:
            above = self._class(path, name_of(base))
            if above and above != (path, name):
                if depth < 3 and self._is_agent_class(*above, depth + 1):
                    return True
                continue
            module, original = self.origin(path, _callee(base))
            if AGENT_LIBRARY_RE.match(module) and (last_of(original) in _MAKERS or last_of(original).endswith("Agent")):
                return True
        return False

    def makes_agent(self, path: str, call: ast.Call) -> bool:
        return bool(self.kind_of(path, call))

    def maker(self, path: str, node: ast.AST | None, near: Unit | None = None) -> Made | None:
        return next(iter(self.makers(path, node, near)), None)

    def makers(self, path: str, node: ast.AST | None, near: Unit | None = None, depth: int = 0) -> list[Made]:
        """The calls that made this agent, with their files. ``power if admin else safe`` has two."""
        if node is None or depth > _MAX_DEPTH:
            return []
        if isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, (ast.BoolOp, ast.IfExp)):
            return self._all(path, node.values if isinstance(node, ast.BoolOp) else [node.body, node.orelse], near, depth)
        if isinstance(node, ast.Call):
            return self._makers_of_call(path, node, near, depth)
        if isinstance(node, ast.Subscript):  # `AGENTS[kind]`
            key = node.slice.value if isinstance(node.slice, ast.Constant) else None
            for table in self.bindings(path).get(name_of(node.value), [])[:2]:
                if isinstance(table, ast.Dict):
                    chosen = [v for k, v in zip(table.keys, table.values, strict=True) if key is None or (isinstance(k, ast.Constant) and k.value == key)]
                    return self._all(path, chosen, None, depth)
            return []
        name = name_of(node)
        if not name:
            return []
        if near is not None:
            param = next((p for p in near.params if p.arg == name), None) if isinstance(node, ast.Name) else None
            provider = self.dependency(near, param) if param else None
            if provider:
                return self._returned(provider, depth)
            local = self._local(near).get(name) if isinstance(node, ast.Name) else None
            if local:  # a local variable hides one of the same name elsewhere in the file
                return self._all(path, local, near if depth < 2 else None, depth)
        if isinstance(node, ast.Attribute):
            inside = self._makers_inside(path, node, near, depth)
            if inside:
                return inside
        if (path, name) not in self._made:
            self._made[path, name] = []  # a cycle has no answer
            file = self.file(path)
            found = self._all(path, file.top.get(name) or file.bindings.get(name, []), None, depth)
            module, original = file.imports.get(name, ("", ""))
            home = self.file_of(module) if original else ""
            if not found and home and home != path:
                found = self.makers(home, ast.Name(id=original), None, depth + 1)
            self._made[path, name] = found
        return self._made[path, name]

    def _all(self, path: str, values: list[ast.expr], near: Unit | None, depth: int) -> list[Made]:
        found = {id(m[0]): m for value in values[:6] for m in self.makers(path, value, near, depth + 1)}
        return list(found.values())[:6]

    def _makers_inside(self, path: str, node: ast.Attribute, near: Unit | None, depth: int) -> list[Made]:
        """``self.agent`` when it is a property, ``container.bot`` for ``container = Container(bot=Agent(...))``."""
        base = node.value
        if name_of(base) in ("self", "cls"):
            unit = self._method(path, near.owner, node.attr) if near else self.unit(path, node.attr)
            return self._returned(unit, depth) if unit and any(last_of(_callee(d)) in _PROPERTIES for d in unit.decorators) else []
        for value in self.bindings(path).get(name_of(base), [])[:3] if name_of(base) else ():
            given = keyword_of(value, node.attr) if isinstance(value, ast.Call) else None
            if given is not None:
                return self.makers(path, given, None, depth + 1)
        holder = self._type_of_value(path, base, 0, near)
        return self.makers(holder[0], ast.Name(id=node.attr), None, depth + 1) if holder and holder[0] != path else []

    def _makers_of_call(self, path: str, call: ast.Call, near: Unit | None, depth: int) -> list[Made]:
        if self.makes_agent(path, call):
            return [(call, path)]
        last = last_of(_callee(call.func))
        if last in _RUNNERS and AGENT_LIBRARY_RE.match(self.origin(path, _callee(call.func))[0]):
            given = keyword_of(call, "agent", "starting_agent") or (call.args[0] if call.args else None)
            return self.makers(path, given, near, depth + 1)
        if last in _WRAPS and isinstance(call.func, ast.Attribute):
            inner = self.makers(path, call.func.value, near, depth + 1)
            if not inner and last == "compile" and self._is_tool_graph(path):
                self.kinds[id(call)] = "compile"
                return [(call, path)]
            return inner
        factory = self.resolve(path, call.func, near.owner if near else "", near)
        return self._returned(factory, depth) if factory is not None and factory.name else []

    def _returned(self, unit: Unit, depth: int) -> list[Made]:
        """The agents a function returns: ``agent = build_agent(config)``. An abstract method asks the classes that fill it in."""
        if id(unit) not in self._made_in:
            self._made_in[id(unit)] = []
            values = [n.value for n in unit.nodes if isinstance(n, (ast.Return, ast.Yield)) and n.value is not None]
            found = self._all(unit.path, values, unit, depth)
            for path, name in self._built_on(unit.path, unit.owner) if not found and unit.owner else ():
                filled = next((u for u in self.file(path).by_name.get(unit.name, []) if u.owner == name), None)
                found += self._returned(filled, depth + 1) if filled else []
            self._made_in[id(unit)] = found[:6]
        return self._made_in[id(unit)]

    def _local(self, unit: Unit) -> dict[str, list[ast.expr]]:
        """What the function itself binds each name to."""
        if id(unit) not in self._locals:
            found: dict[str, list[ast.expr]] = {}
            for node in unit.nodes if unit.name else ():
                for target, value in bound_in(node) if isinstance(node, (ast.Assign, ast.AnnAssign, ast.withitem)) else ():
                    if isinstance(target, ast.Name):
                        found.setdefault(target.id, []).append(value)
            self._locals[id(unit)] = found
        return self._locals[id(unit)]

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
    r"append|extend|print|str|repr|len|isinstance|getattr|hasattr|dumps|loads|dict|list|yield|\w{0,60}(?:log|audit|track|record|trace|emit|notify|render|format|display|debug|info)\w{0,60}",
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
    """``if call.name == "refund": refund()``, ``match block: case ToolUse(name="refund")``, ``self.tools[call.name]``, ``getattr(handlers, call.name)``."""
    for node in unit.nodes:
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare) and _part(node.test.left) == "name":
            started = (last_of(_callee(n.func)) for part in node.body for n in walk(part) if isinstance(n, ast.Call))
            if any(isinstance(c, ast.Constant) for c in node.test.comparators) and any(name and not _ONLY_KEEPS_RE.fullmatch(name) for name in started):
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
