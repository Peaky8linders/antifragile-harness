"""Python: follow the calls from where a run starts to the agent.

This reads names and calls; it does not prove data flow. A call is followed when
its target can be found through the file's own functions and imports. Whatever
is not found stays an open question (see ``_agent_metrics_py``).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from scanner.analyzers._agent_code import AGENT_MAKERS, RUNS, functions_of
from scanner.analyzers._agent_common import label
from scanner.analyzers._agent_path_model import product_code, ways_in
from scanner.analyzers._base import AnalyzerContext, _cached_ast
from scanner.analyzers._model_access import _PY_MODEL_CALLS, _callee

_WORTH_READING_RE = re.compile(
    r"tool_use|tool_calls|function_?call|\bRunner\b|kickoff|claude_agent_sdk|call_tool|AgentExecutor|ToolNode|bind_tools|GroupChat|AgentWorkflow"
    r"|\b\w{0,40}Agent\s*\(|\bcreate_\w{0,40}(?:agent|supervisor|swarm)\s*\("
)
_RUNS_SOMETHING_RE = re.compile(r"\.(?:" + "|".join(sorted(RUNS | {"query"})) + r")\s*\(")
_MODEL_FIELDS = frozenset({"messages", "input", "inputs", "contents", "prompt", "system", "instructions"})
_NAMES_A_TOOL = frozenset({
    "tool_calls", "tool_use", "toolUse", "function_call", "function_calls", "function_call_output", "tool_result", "toolResult", "call_tool",
})
_LISTS_REQUESTS = frozenset({"tool_calls", "function_calls"})
_ARGUMENTS = frozenset({"input", "arguments", "args"})
TEAMS = frozenset({
    "Crew", "RoundRobinGroupChat", "SelectorGroupChat", "MagenticOneGroupChat", "GroupChatManager", "AgentGroupChat", "AgentWorkflow",
    "create_supervisor", "create_swarm",
})
_MAKERS = AGENT_MAKERS | TEAMS | {"ClaudeSDKClient"}
HANDS_OVER_TO = frozenset({"handoffs", "sub_agents", "subagents", "managed_agents"})
# LangGraph's own tool loop: a compiled graph with a node that runs the tools the model named.
_TOOL_GRAPH_RE = re.compile(r"\b(?:ToolNode|bind_tools)\s*\(")
_MAX_CALLERS = 200
_MAX_WALK = 600

_ROUTES = frozenset({"post", "get", "put", "patch", "delete", "route", "websocket", "api_route", "api_view"})
_BOT_EVENTS = frozenset({"event", "message", "message_handler", "on_message", "slash_command"})
_BOT_RECEIVER_RE = re.compile(r"^(?:app|bot|client|dp|router|cl|chainlit|slack_app|tree|application)$")
_ROUTE_RE = re.compile(r"/[\w/{}<>:.\-]{0,80}")


@dataclass(eq=False)
class Unit:
    """A function, or a file's own code (``name`` is then empty)."""

    path: str
    name: str
    node: ast.AST
    nodes: list[ast.AST]
    calls: list[ast.Call] = field(default_factory=list)
    owner: str = ""  # the class it is a method of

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
    def shown(self) -> str:
        return f"{label(self.name, 'a function')}()" if self.name else self.path


@dataclass(eq=False)
class Site:
    """Where an agent runs: the call, what it is given, and the call that made the agent."""

    unit: Unit
    call: ast.Call
    given: list[ast.expr]
    maker: ast.Call | None = None
    maker_path: str = ""
    loop: list[Unit] = field(default_factory=list)  # where a loop written by hand starts the tools


Chain = list[tuple[Unit, ast.Call]]


def last_of(name: str) -> str:
    return name.rpartition(".")[2]


def walk(node: ast.AST) -> Iterator[ast.AST]:
    """``ast.walk`` with an end: a planted expression can be as long as the file."""
    for count, inner in enumerate(ast.walk(node)):
        if count > _MAX_WALK:
            return
        yield inner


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


def keyword_of(call: ast.Call, *names: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg in names), None)


def strings_in(node: ast.AST) -> list[str]:
    return [n.value for n in walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


class Project:
    """The product's Python files; each is taken apart only when a path leads to it."""

    def __init__(self, ctx: AnalyzerContext) -> None:
        self.ctx = ctx
        self.sources = product_code(ctx, (".py",))
        self._units: dict[str, list[Unit]] = {}
        self._by_name: dict[str, dict[str, list[Unit]]] = {}
        self._imports: dict[str, dict[str, tuple[str, str]]] = {}
        self._bindings: dict[str, dict[str, list[ast.expr]]] = {}
        self._modules: dict[str, str] = {}
        self._callers: dict[int, list[tuple[Unit, ast.Call]]] = {}
        for path in sorted(self.sources):
            parts = path[:-3].split("/")
            if parts[-1] == "__init__":
                parts.pop()
            for start in range(len(parts)):
                self._modules.setdefault(".".join(parts[start:]), path)

    def units(self, path: str) -> list[Unit]:
        if path not in self._units:
            self._take_apart(path)
        return self._units[path]

    def unit(self, path: str, name: str, owner: str = "") -> Unit | None:
        """The function of that name: the class's own when ``owner`` has one, otherwise one outside classes first."""
        self.units(path)
        found = self._by_name[path].get(name, [])
        return next((u for u in found if u.owner == owner), found[0] if found else None)

    def imports(self, path: str) -> dict[str, tuple[str, str]]:
        """``{"agent": ("app.agent", "agent")}`` for ``from app.agent import agent``."""
        self.units(path)
        return self._imports[path]

    def bindings(self, path: str) -> dict[str, list[ast.expr]]:
        """Every value a name or attribute is given anywhere in the file."""
        self.units(path)
        return self._bindings[path]

    def _take_apart(self, path: str) -> None:
        self._units[path], self._by_name[path], self._imports[path], self._bindings[path] = [], {}, {}, {}
        tree = _cached_ast(self.ctx, path, self.sources.get(path, ""))
        if tree is None:
            return
        folder = path.split("/")[:-1]
        classes = {
            id(method): node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)
            for method in node.body if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for name, owner, nodes in functions_of(tree):
            nodes.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
            unit = Unit(path, name, owner, nodes, [n for n in nodes if isinstance(n, ast.Call)], classes.get(id(owner), ""))
            self._units[path].append(unit)
            self._by_name[path].setdefault(name, []).append(unit)
            for node in nodes:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self._imports[path][alias.asname or alias.name.split(".")[0]] = (alias.name, "")
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    if node.level:
                        base = folder[:len(folder) - node.level + 1]
                        module = ".".join([*base, *([module] if module else [])])
                    for alias in node.names:
                        self._imports[path][alias.asname or alias.name] = (module, alias.name)
                elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                        bound = target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else ""
                        if bound:
                            self._bindings[path].setdefault(bound, []).append(node.value)
                elif isinstance(node, ast.withitem) and isinstance(node.optional_vars, ast.Name):
                    self._bindings[path].setdefault(node.optional_vars.id, []).append(node.context_expr)

    def file_of(self, module: str) -> str:
        return self._modules.get(module, "")

    def home_of(self, path: str, name: str) -> str:
        """The project file an imported name comes from."""
        module, original = self.imports(path).get(name, ("", ""))
        if not module:
            return ""
        return (self.file_of(f"{module}.{original}") if original else "") or self.file_of(module)

    def resolve(self, path: str, func: ast.expr, owner: str = "") -> Unit | None:
        """The project function a call reaches, when names and imports lead there. ``owner``: the class the call is written in."""
        if isinstance(func, ast.Name):
            own = self.unit(path, func.id)
            if own:
                return own
            module, original = self.imports(path).get(func.id, ("", ""))
            home = self.file_of(module) if original else ""
            return self.unit(home, original) if home else None
        if not isinstance(func, ast.Attribute):
            return None
        base = func.value
        name = base.id if isinstance(base, ast.Name) else base.attr if isinstance(base, ast.Attribute) else ""
        if name in ("self", "cls"):
            return self.unit(path, func.attr, owner)
        home, made_by = self.home_of(path, name), ""
        if not home:
            for value in [base] if isinstance(base, ast.Call) else self.bindings(path).get(name, [])[:3]:  # `Bot().answer(q)`, `bot = Bot()`
                if isinstance(value, ast.Call):
                    made_by = _callee(value.func).split(".")[0]
                    home = self.home_of(path, made_by) or (path if made_by[:1].isupper() and self.unit(path, func.attr) else "")
                    if home:
                        break
        return self.unit(home, func.attr, made_by) if home else None

    def target(self, unit: Unit, call: ast.Call) -> Unit | None:
        """The project function that a call written in ``unit`` reaches."""
        return self.resolve(unit.path, call.func, unit.owner)

    def maker(self, path: str, node: ast.expr, depth: int = 0) -> tuple[ast.Call, str] | None:
        """The call that made this agent, and its file: ``writer`` leads to ``Agent(name="writer")``."""
        if depth > 4:
            return None
        if isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, ast.Call):
            last = last_of(_callee(node.func))
            if last in _MAKERS:
                return node, path
            if last in ("compile", "with_config", "bind") and isinstance(node.func, ast.Attribute):
                inner = self.maker(path, node.func.value, depth + 1)
                graph = last == "compile" and "StateGraph" in self.sources[path] and _TOOL_GRAPH_RE.search(self.sources[path])
                return inner or ((node, path) if graph else None)
            factory = self.resolve(path, node.func)  # `agent = build_agent(config)`
            for step in factory.nodes if factory and factory.name else ():
                made = self.maker(factory.path, step.value, depth + 1) if factory and isinstance(step, ast.Return) and step.value else None
                if made:
                    return made
            return None
        name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""
        module, original = self.imports(path).get(name, ("", ""))
        home = self.file_of(module) if original else ""
        places = [(path, value) for value in self.bindings(path).get(name, [])[:4]]
        if home and home != path:
            places += [(home, value) for value in self.bindings(home).get(original, [])[:4]]
        for where, value in places:
            found = self.maker(where, value, depth + 1)
            if found:
                return found
        return None

    def callers(self, unit: Unit) -> list[tuple[Unit, ast.Call]]:
        if not unit.name:
            return []
        if id(unit) in self._callers:
            return self._callers[id(unit)]
        found: list[tuple[Unit, ast.Call]] = []
        for path, content in self.sources.items():
            if unit.name not in content:
                continue
            for other in self.units(path):
                if other is unit:
                    continue
                for call in other.calls:
                    if last_of(_callee(call.func)) == unit.name and self.target(other, call) is unit:
                        found.append((other, call))
                        break
            if len(found) > _MAX_CALLERS:
                break
        self._callers[id(unit)] = found
        return found


# ─── Where agents run ───────────────────────────────────────────────────


# Calls that take a tool request without starting anything.
_ONLY_KEEP = frozenset({"append", "extend", "print", "str", "repr", "len", "isinstance", "getattr", "hasattr", "dumps", "info", "debug"})


def starts_tools(unit: Unit) -> list[ast.Call]:
    """Calls that start the tool the model named: ``HANDLERS[b.name](**b.input)``, ``run_tool(b.name, b.input)``, ``self.execute(call)``."""
    requests = {
        inner.id for node in unit.nodes if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension))
        and any(isinstance(n, ast.Attribute) and n.attr in _LISTS_REQUESTS for n in walk(node.iter))
        for inner in walk(node.target) if isinstance(inner, ast.Name)
    }
    out = []
    for call in unit.calls:
        given = [*call.args, *(k.value for k in call.keywords)]
        by_name = isinstance(call.func, ast.Subscript) and any(isinstance(n, ast.Attribute) and n.attr == "name" for n in walk(call.func.slice))
        whole = any(isinstance(g, ast.Name) and g.id in requests for g in given) and last_of(_callee(call.func)) not in _ONLY_KEEP
        if by_name or whole or any(_part(n) in _ARGUMENTS for g in given for n in walk(g)):
            out.append(call)
    return out


def _part(node: ast.AST) -> str:
    """``input`` for ``block.input`` and for ``block["input"]``."""
    if isinstance(node, ast.Attribute):
        return node.attr
    key = node.slice.value if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) else ""
    return key if isinstance(key, str) else ""


def _names_a_tool(unit: Unit) -> bool:
    return any(
        (isinstance(n, ast.Attribute) and n.attr in _NAMES_A_TOOL) or (isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value in _NAMES_A_TOOL)
        for n in unit.nodes
    )


def _asks_a_model(unit: Unit) -> list[ast.Call]:
    """Calls that give a model text; the ones that also give it tools come first."""
    asks = [
        c for c in unit.calls
        if keyword_of(c, "tools") is not None and last_of(_callee(c.func)) not in _MAKERS
        or (last_of(_callee(c.func)) in _PY_MODEL_CALLS and any(k.arg is None or k.arg in _MODEL_FIELDS for k in c.keywords))
    ]
    return sorted(asks, key=lambda c: keyword_of(c, "tools") is None)


def _forced(call: ast.Call) -> bool:
    """``tool_choice={"type": "tool", "name": "invoice"}``: the tool only gives the answer its shape."""
    choice = keyword_of(call, "tool_choice")
    return isinstance(choice, ast.Dict) and any(isinstance(k, ast.Constant) and k.value in ("name", "function") for k in choice.keys)


def _raw_loop(project: Project, unit: Unit) -> Site | None:
    """A loop written by hand around a model call; its steps can be in functions it calls."""
    helpers = list(_called(project, unit))
    parts = [unit, *(helper for helper, _call in helpers)]
    loop = [part for part in parts if starts_tools(part)]
    if not loop or not any(_names_a_tool(part) for part in parts):
        return None
    asks = _asks_a_model(unit)
    if asks:
        given = [k.value for c in asks for k in c.keywords if k.arg is None or k.arg in _MODEL_FIELDS]
        return Site(unit, asks[0], [*given, *(asks[0].args if last_of(_callee(asks[0].func)) not in _PY_MODEL_CALLS else [])], loop=loop)
    for helper, call in helpers:
        inner = _asks_a_model(helper)
        if inner and keyword_of(inner[0], "tools") is not None:
            return Site(unit, inner[0] if _forced(inner[0]) else call, [*call.args, *(k.value for k in call.keywords)], loop=loop)
    return None


def _called(project: Project, unit: Unit) -> Iterator[tuple[Unit, ast.Call]]:
    for call in unit.calls[:200]:
        target = project.target(unit, call)
        if target and target.name and target is not unit:
            yield target, call


def _framework_run(project: Project, unit: Unit, call: ast.Call) -> Site | None:
    """``Runner.run(agent, q)``, ``agent.invoke(...)``, ``Crew(...).kickoff()``, ``query(prompt=...)``."""
    name = _callee(call.func)
    last = last_of(name)
    if last == "query" and project.imports(unit.path).get(name.split(".")[0], ("", ""))[0].startswith("claude_agent_sdk"):
        return Site(unit, call, [*call.args, *(k.value for k in call.keywords if k.arg == "prompt")])
    if not (isinstance(call.func, ast.Attribute) and (last in RUNS or last == "query")):
        return None
    handed = keyword_of(call, "agent", "starting_agent")
    for number, value in enumerate([call.func.value, *call.args[:1], *([handed] if handed is not None else [])]):
        made = project.maker(unit.path, value)
        if made and (last == "query") == (last_of(_callee(made[0].func)) == "ClaudeSDKClient"):
            given = [g for g in [*call.args, *(k.value for k in call.keywords)] if g is not value]
            if number == 0 and isinstance(value, ast.Call):  # `Crew(tasks=[...]).kickoff()`
                given += [k.value for k in value.keywords]
            return Site(unit, call, given, *made)
    return None


def find_sites(project: Project) -> tuple[list[Site], set[str]]:
    """Where agents run, and the files whose model calls turned out to be no agent."""
    sites: list[Site] = []
    settled: set[str] = set()
    made: list[tuple[str, Unit, ast.Call]] = []
    below: set[int] = set()  # agents that another one hands over to, or uses as a tool
    worth = [path for path, content in project.sources.items() if _WORTH_READING_RE.search(content)]
    # An agent made in one file is often run in another that never says "agent".
    running_it = [path for path, content in project.sources.items() if worth and _RUNS_SOMETHING_RE.search(content)]
    for path in dict.fromkeys([*worth, *running_it]):
        units = project.units(path)
        loops = [site for unit in units if (site := _raw_loop(project, unit))]
        for site in loops:
            if _forced(site.call):
                settled.add(path)
            elif not any(other is not site and any(other.unit is part for part, _call in _called(project, site.unit)) for other in loops):
                sites.append(site)  # otherwise the function it calls is the loop
        team = any(last_of(_callee(call.func)) in TEAMS for unit in units for call in unit.calls)
        for unit in units:
            for call in unit.calls:
                last = last_of(_callee(call.func))
                if last in _MAKERS:
                    made.append((path, unit, call))
                    if team and last not in TEAMS:
                        below.add(id(call))
                    for keyword in call.keywords:
                        if keyword.arg in HANDS_OVER_TO | {"agents", "tools"}:
                            for inner in walk(keyword.value):
                                other_agent = project.maker(path, inner) if isinstance(inner, (ast.Name, ast.Attribute, ast.Call)) else None
                                if other_agent:
                                    below.add(id(other_agent[0]))
                running = _framework_run(project, unit, call)
                if running:
                    sites.append(running)
    run = {id(site.maker) for site in sites if site.maker is not None}
    for path, unit, call in made:  # started by its framework, as Google's ADK does with `root_agent`, or by code not found here
        if id(call) not in run and id(call) not in below:
            sites.append(Site(unit if unit.name else Unit(path, "", call, []), call, [], call, path))
    return sites, settled


# ─── The ways in ────────────────────────────────────────────────────────


def is_command_line(unit: Unit) -> bool:
    """``@app.command()`` of Typer or Click; Slack's ``@app.command("/ship")`` and a Discord bot's are typed by people elsewhere."""
    for decorator in getattr(unit.node, "decorator_list", ()):
        receiver, _, last = _callee(decorator).rpartition(".")
        if last == "command" and last_of(receiver) not in ("bot", "client", "tree", "dp", "router", "slack_app"):
            given = decorator.args[0] if isinstance(decorator, ast.Call) and decorator.args else None
            return not (isinstance(given, ast.Constant) and str(given.value).startswith("/"))
    return False


def handler_name(project: Project, unit: Unit) -> str:
    """``"POST /chat"`` for a route, the function's name for a bot or widget handler, ``""`` for others."""
    if not unit.name:
        return ""
    for decorator in getattr(unit.node, "decorator_list", ()):
        receiver, _, last = _callee(decorator).rpartition(".")
        if last in _ROUTES and (receiver or last == "api_view"):
            given = decorator.args[0] if isinstance(decorator, ast.Call) and decorator.args else None
            address = given.value if isinstance(given, ast.Constant) else ""
            listed = keyword_of(decorator, "methods") if isinstance(decorator, ast.Call) else None
            methods = strings_in(listed) if listed is not None else []
            verb = (methods[0] if methods else "") if last in ("route", "api_route", "api_view") else last
            if isinstance(address, str) and _ROUTE_RE.fullmatch(address):
                return f"{label(verb.upper(), '')} {address}".strip()
            return unit.shown
        if last in _BOT_EVENTS and _BOT_RECEIVER_RE.match(last_of(receiver)):
            return unit.shown
        if last == "command" and not is_command_line(unit):
            return unit.shown
    if unit.name in ("lambda_handler", "on_message"):
        return unit.shown
    if unit.params and unit.params[0].arg == "request" and any(isinstance(n, ast.Attribute) and n.attr in ("POST", "body") for n in unit.nodes):
        return unit.shown  # a Django view
    for other in project.units(unit.path):  # gr.ChatInterface(fn=answer)
        for call in other.calls:
            if last_of(_callee(call.func)) in ("ChatInterface", "submit", "click") and any(
                isinstance(v, ast.Name) and v.id == unit.name for v in [*call.args[:1], *(k.value for k in call.keywords if k.arg == "fn")]
            ):
                return unit.shown
    return ""


def chains_to(project: Project, site: Site) -> list[Chain]:
    return ways_in(site.unit, site.call, project.callers, lambda unit: bool(handler_name(project, unit)))


def matched_arguments(target: Unit, call: ast.Call) -> Iterator[tuple[str, ast.expr]]:
    """Which argument of ``call`` fills which parameter of ``target``."""
    names = [p.arg for p in target.params]
    for name, value in zip(names, call.args, strict=False):
        yield name, value.value if isinstance(value, ast.Starred) else value
    for keyword in call.keywords:
        if keyword.arg in names:
            yield str(keyword.arg), keyword.value
