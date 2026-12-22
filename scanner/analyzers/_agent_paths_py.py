"""Python: where agents run, and the ways in.

This reads names and calls; it does not prove data flow. What looks like an
agent but cannot be followed is listed as an open place, never passed over.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from scanner.analyzers._agent_code import RUNS, Held, holders, names_used, walk
from scanner.analyzers._agent_common import label
from scanner.analyzers._agent_path_model import Place, ways_in
from scanner.analyzers._agent_project_py import (
    TEAMS,
    Made,
    Project,
    Unit,
    dispatches,
    keyword_of,
    last_of,
    name_of,
    names_a_tool,
    starts_tools,
    strings_in,
)
from scanner.analyzers._model_access import _PY_MODEL_CALLS, _callee

_WORTH_READING_RE = re.compile(
    r"tool_use|tool_calls|toolUse|function_?call|functions\s*=|tools\s*=|\bRunner\b|kickoff|claude_agent_sdk|call_tool|requires_action|StateGraph"
    r"|\bAgent|Agent\b|\bcreate_\w{0,40}(?:agent|supervisor|swarm)\s*\(|_agent\s*\(|\bTeam\b|ReAct|GroupChat|AgentWorkflow|\bexec\s*\(|\beval\s*\("
    r"|subprocess|os\.system"
)
RUN_CALLS = RUNS | {
    "chat", "achat", "get_response", "invoke_stream", "invoke_async", "stream_async", "stream_events", "astream_events", "run_stream_events",
    "run_stream_sync", "run_live", "batch", "abatch", "print_response", "aprint_response", "a_initiate_chat", "reply",
}
_RUNS_SOMETHING_RE = re.compile(r"\.(?:" + "|".join(sorted(RUN_CALLS | {"query"})) + r")\s*\(")
MODEL_FIELDS = frozenset({"messages", "input", "inputs", "contents", "prompt", "system", "instructions"})
# Arguments of an agent's run that hold text. `deps`, `config` and `context` hold ids and settings.
_RUN_FIELDS = MODEL_FIELDS | {
    "message", "user_prompt", "user_msg", "user_message", "user_input", "task", "tasks", "query", "question", "text", "new_message", "content", "msg",
    "message_history", "chat_history", "history", "goal",
}
_TOOL_FIELDS = ("tools", "functions", "plugins", "toolsets", "builtin_tools")
_SETTINGS = ("config", "generation_config", "toolConfig", "tool_config")
_HOSTED_RE = re.compile(r"(?:web_search|web_fetch|code_execution|code_interpreter|file_search|mcp$|google_search|url_context)")
_SDK_LOOPS = frozenset({"tool_runner", "run_tools"})  # the SDK calls the model and the tools in turn
# A conversation the provider keeps: the tools were named when it was set up.
_SESSIONS = frozenset({
    "create_and_poll", "submit_tool_outputs", "submit_tool_outputs_and_poll", "submit_tool_outputs_stream", "send_message", "send_message_async",
    "send_message_stream",
})
# What an answer is made of. `if block.type == "text"` reads it, `if plan.action == "refund"` obeys it.
SHAPE_RE = re.compile(
    r"(?!.{0,60}(?:action|intent|command|route|next|decision|tool|operation))"
    r"(?:.{0,60}_)?(?:type|kind|role|status|reason|event|object|level|language|lang|format|mode|state|index|id)|.{0,60}(?:Type|Kind|Reason|Status|State|Id)",
)
# `if label == "spam": count()` sorts, `if intent == "refund": ...` and `if answer == "yes": send()` act.
_ROUTES_RE = re.compile(r"action|intent|command|route|next|decision|tool|operation|step|task|agent|goto|function|method|choice", re.IGNORECASE)
_ACTS_RE = re.compile(
    r"(?:send|delete|remove|refund|pay|transfer|cancel|create|update|post|publish|deploy|execute|run|approve|reject|close|open|book|order|charge"
    r"|grant|revoke|merge|push|write|call|notify|escalate|submit|invite|ban|block)(?:_|$|[A-Z])"
)
HANDS_OVER_TO = frozenset({"handoffs", "sub_agents", "subagents", "managed_agents", "can_handoff_to"})
_MAX_CALLS = 200

_RUNS_SQL = frozenset({"execute", "executescript", "read_sql", "read_sql_query", "run_sql"})

_ROUTES = frozenset({"post", "get", "put", "patch", "delete", "route", "websocket", "api_route", "api_view"})
_BOT_EVENTS = frozenset({"event", "message", "message_handler", "on_message", "slash_command"})
_BOT_RECEIVER_RE = re.compile(r"^(?:app|bot|client|dp|router|cl|chainlit|slack_app|tree|application)$")
_ROUTE_RE = re.compile(r"/[\w/{}<>:.\-]{0,80}", re.ASCII)
_BY_REFERENCE_RE = re.compile(
    r"\b(?:add_api_route|add_url_rule|add_route|add_api_websocket_route|add_post|add_get|\w{0,40}Route|re_path|path|ChatInterface|submit|click"
    r"|\w{0,40}Handler|add_handler|register_message_handler)\s*\("
)
_ADDRESSED = frozenset({
    "add_api_route", "add_url_rule", "add_route", "add_api_websocket_route", "add_post", "add_get", "Route", "WebSocketRoute", "APIRoute", "path", "re_path",
})
_REQUEST_READS = frozenset({"POST", "GET", "body", "data", "json"})


@dataclass(eq=False)
class Site:
    """Where an agent runs: the call, what it is given, and the call that made the agent."""

    unit: Unit
    call: ast.Call
    given: list[ast.expr]
    maker: ast.Call | None = None
    maker_path: str = ""
    loop: list[Unit] = field(default_factory=list)  # where a loop written by hand starts the tools
    made_by: str = ""  # what made it, by the library's own name: `Agent`, `create_react_agent`, `compile` for a graph

    @property
    def agent(self) -> str:
        """Tells this agent from others: what made it, or the function that is its loop."""
        return str(id(self.maker) if self.maker is not None else id(self.unit))

    @property
    def place(self) -> tuple[str, int]:
        return self.unit.path, self.call.lineno


Chain = list[tuple[Unit, ast.Call]]


# ─── What a model call is given ─────────────────────────────────────────


def _setting(project: Project, path: str, value: ast.expr | None) -> ast.expr | None:
    """A value, or what the name of a value is bound to."""
    if isinstance(value, (ast.Name, ast.Attribute)):
        return next(iter(project.bindings(path).get(name_of(value), [])), value)
    return value


def tools_given(project: Project, path: str, call: ast.Call) -> list[ast.expr]:
    """What a call names as tools, also inside ``config=`` (Gemini) and ``toolConfig=`` (Bedrock)."""
    found = [value for name in _TOOL_FIELDS if (value := keyword_of(call, name)) is not None]
    for name in _SETTINGS:
        value = _setting(project, path, keyword_of(call, name))
        if name in ("toolConfig", "tool_config") and value is not None:
            found.append(value)
        elif isinstance(value, ast.Call):
            found += [inner for key in _TOOL_FIELDS if (inner := keyword_of(value, key)) is not None]
        elif isinstance(value, ast.Dict):
            found += [v for k, v in zip(value.keys, value.values, strict=True) if isinstance(k, ast.Constant) and k.value in _TOOL_FIELDS]
    return [value for value in found if not isinstance(value, ast.Constant) and not (isinstance(value, (ast.List, ast.Tuple)) and not value.elts)]


def _asks_a_model(project: Project, unit: Unit) -> list[ast.Call]:
    """Calls that give a model text; the ones that also give it tools come first."""
    with_tools = [
        c for c in unit.calls
        if (tools_given(project, unit.path, c) or _has_tools_bound(project, unit.path, c)) and not project.makes_agent(unit.path, c)
    ]
    known = set(map(id, with_tools))
    others = [
        c for c in unit.calls
        if id(c) not in known and last_of(_callee(c.func)) in _PY_MODEL_CALLS and any(k.arg is None or k.arg in MODEL_FIELDS for k in c.keywords)
    ]
    return [*with_tools, *others]


def _has_tools_bound(project: Project, path: str, call: ast.Call) -> bool:
    """LangChain: ``llm.invoke(messages)`` after ``llm = ChatOpenAI().bind_tools(tools)``."""
    if last_of(_callee(call.func)) not in ("invoke", "ainvoke", "stream", "astream") or not isinstance(call.func, ast.Attribute):
        return False
    made = _setting(project, path, call.func.value)
    return isinstance(made, ast.Call) and last_of(_callee(made.func)) == "bind_tools"


def _run_by_the_provider(given: list[ast.expr]) -> bool:
    """``tools=[{"type": "web_search_20250305"}]``: the provider runs the tool the model picks."""
    return any(_HOSTED_RE.match(text) for value in given for text in strings_in(value))


def _forced(project: Project, path: str, call: ast.Call) -> bool:
    """``tool_choice={"type": "tool", "name": "invoice"}``: the tool only gives the answer its shape."""
    choice = _setting(project, path, keyword_of(call, "tool_choice", "function_call"))
    return isinstance(choice, ast.Dict) and any(isinstance(k, ast.Constant) and k.value in ("name", "function") for k in choice.keys)


def _model_text(call: ast.Call) -> list[ast.expr]:
    named = [k.value for k in call.keywords if k.arg is None or k.arg in MODEL_FIELDS]
    return named or list(call.args)


# ─── Where agents run ───────────────────────────────────────────────────


class Finder:
    """Every place in the project where an agent runs, and what looks like one but cannot be followed."""

    def __init__(self, project: Project, model_files: frozenset[str]) -> None:
        self.project, self.model_files = project, model_files
        self.sites: list[Site] = []
        self.known: set[str] = set()  # files whose agents, or whose lack of one, are settled
        self.open: list[tuple[Unit, int]] = []
        self._explained: set[int] = set()  # functions that belong to an agent that was found
        self._helpers: dict[int, list[tuple[Unit, ast.Call]]] = {}
        self._asks: dict[int, list[ast.Call]] = {}

    def find(self) -> None:
        project = self.project
        worth = [path for path, content in project.sources.items() if path in self.model_files or _WORTH_READING_RE.search(content)]
        # An agent made in one file is often run in another that never says "agent".
        running = [path for path, content in project.sources.items() if worth and _RUNS_SOMETHING_RE.search(content)]
        elsewhere = self._read_loops([unit for path in worth for unit in project.units(path)])
        self._read_agents(list(dict.fromkeys([*worth, *running])))
        for site in elsewhere if self.model_files else ():
            if id(site.unit) not in self._explained:
                self.sites.append(site)
                self._explained.add(id(site.unit))
        for path in worth:
            for unit in project.units(path):
                line = self._looks_like_one(unit) if id(unit) not in self._explained else 0
                if line:
                    self.open.append((unit, line))

    def called_by(self, unit: Unit) -> list[tuple[Unit, ast.Call]]:
        """The project functions a function calls."""
        if id(unit) not in self._helpers:
            found = [(t, c) for c in unit.calls[:_MAX_CALLS] if (t := self.project.target(unit, c)) and t.name and t is not unit]
            self._helpers[id(unit)] = found
        return self._helpers[id(unit)]

    def asks(self, unit: Unit) -> list[ast.Call]:
        if id(unit) not in self._asks:
            self._asks[id(unit)] = _asks_a_model(self.project, unit)
        return self._asks[id(unit)]

    # Loops written by hand

    def _read_loops(self, units: list[Unit]) -> list[Site]:
        """Finds the loops; returns the functions that start tools for a model that is asked somewhere else."""
        full: list[Site] = []
        partial: list[Site] = []
        for unit in units:
            site = self._loop(unit) or self._sdk_loop(unit) or self._runs_what_it_writes(unit)
            if site is not None:
                (full if site.given else partial).append(site)
        parts = {id(site): {id(helper) for helper, _call in self.called_by(site.unit)} for site in full}
        loops = {id(site.unit) for site in full}
        for site in full:
            if _forced(self.project, site.unit.path, site.call):
                self._explained |= {id(site.unit), *parts[id(site)]}
                self.known.add(site.unit.path)
            elif not parts[id(site)] & loops or (dispatches(site.unit) and self.asks(site.unit)):  # otherwise the function it calls is the loop
                self.sites.append(site)
                self._explained |= {id(site.unit), *(id(unit) for unit in site.loop)}
        return [site for site in partial if not any(id(site.unit) in helpers for helpers in parts.values())]

    def _loop(self, unit: Unit) -> Site | None:
        """A model call, and code that starts the tool it asked for; the steps can be in functions this one calls."""
        parts = [unit, *(helper for helper, _call in self.called_by(unit))]
        if not any(names_a_tool(part) for part in parts):
            return None
        loop = [part for part in parts if dispatches(part) or (names_a_tool(unit) and starts_tools(part))]
        if not loop:
            return None
        asks = self.asks(unit)
        if asks:
            return Site(unit, asks[0], [text for call in asks for text in _model_text(call)], loop=loop)
        for helper, call in self.called_by(unit):
            inner = self.asks(helper)
            if inner and tools_given(self.project, helper.path, inner[0]):
                shaped = _forced(self.project, helper.path, inner[0])
                return Site(unit, inner[0] if shaped else call, [*call.args, *(k.value for k in call.keywords)], loop=loop)
        if not dispatches(unit):
            return None
        session = next((c for c in unit.calls if last_of(_callee(c.func)) in _SESSIONS), None)
        return Site(unit, session, [], loop=[unit]) if session else None

    def _sdk_loop(self, unit: Unit) -> Site | None:
        """``client.beta.messages.tool_runner(tools=[...])``, and Gemini given Python functions, which it calls itself."""
        for call in unit.calls:
            last = last_of(_callee(call.func))
            if last in _SDK_LOOPS and tools_given(self.project, unit.path, call):
                return Site(unit, call, _model_text(call))
            if last in _PY_MODEL_CALLS and _run_by_the_provider(tools_given(self.project, unit.path, call)):
                return Site(unit, call, _model_text(call))
            made = call
            if last.startswith("send_message") and isinstance(call.func, ast.Attribute):  # chat = client.chats.create(config=...)
                behind = _setting(self.project, unit.path, call.func.value)
                made = behind if isinstance(behind, ast.Call) else call
            elif not last.startswith("generate_content"):
                continue
            given = tools_given(self.project, unit.path, made)
            if keyword_of(made, "config") is not None and any(isinstance(n, ast.Name) and not n.id.isupper() for value in given for n in walk(value)):
                return Site(unit, call, _model_text(call), *((made, unit.path) if made is not call else ()))
        return None

    def _runs_what_it_writes(self, unit: Unit) -> Site | None:
        """``exec(answer)``, ``subprocess.run(plan["command"], shell=True)``, ``TOOLS[action](...)``."""
        asks = [(c, _model_text(c)) for c in self.asks(unit)]
        asks += [(c, [*c.args, *(k.value for k in c.keywords)]) for helper, c in self.called_by(unit) if self.asks(helper)]
        if not asks:
            return None
        held = holders(unit.nodes, {id(call): "model" for call, _text in asks})
        for call in unit.calls:
            name = _callee(call.func)
            first = call.args[0] if call.args else None
            if isinstance(call.func, ast.Subscript):
                chosen: ast.expr | None = call.func.slice
            elif last_of(name) in _RUNS_SQL:  # `db.execute(sql)`; what is only a value goes in a second argument
                chosen = first if isinstance(first, (ast.Name, ast.Attribute, ast.Subscript)) else None
            elif name in ("exec", "eval", "os.system") or name.startswith("subprocess."):
                chosen = first.elts[0] if isinstance(first, (ast.List, ast.Tuple)) and first.elts else first
            else:
                continue
            if chosen is not None and not isinstance(chosen, (ast.JoinedStr, ast.Constant)) and held.of(names_used(chosen)):
                return Site(unit, asks[0][0], [text for _call, texts in asks for text in texts], loop=[unit])
        return None

    # Agents of a library

    def _read_agents(self, paths: list[str]) -> None:
        project = self.project
        made: list[tuple[Unit, ast.Call]] = []
        below: set[int] = set()  # agents that another one hands over to, or uses as a tool
        for path in paths:
            here = [(unit, call) for unit in project.units(path) for call in unit.calls if project.makes_agent(path, call)]
            team = any(project.kind_of(path, call) in TEAMS for _unit, call in here)
            for unit, call in here:
                made.append((unit, call))
                self.known.add(path)
                if team and project.kind_of(path, call) not in TEAMS:
                    below.add(id(call))
                for keyword in call.keywords:
                    if keyword.arg in HANDS_OVER_TO | {"agent", "agents", "tools", "members", "participants"}:
                        for inner in walk(keyword.value):
                            others = project.makers(path, inner, unit) if isinstance(inner, (ast.Name, ast.Attribute, ast.Call)) else []
                            below |= {id(other[0]) for other in others if other[0] is not call}
            for unit in project.units(path):
                for call in unit.calls:
                    self.sites += self._run(unit, call)
        run = {id(site.maker) for site in self.sites if site.maker is not None}
        for unit, call in made:  # started by its framework, as Google's ADK does with `root_agent`, or by code not found here
            if id(call) not in run and id(call) not in below:
                kind = project.kind_of(unit.path, call)
                self.sites.append(Site(unit if unit.name else Unit(unit.path, "", call, []), call, [], call, unit.path, made_by=kind))
        for site in self.sites:
            if site.made_by == "compile":
                self._explained |= {id(step) for step in project.steps(site.maker_path)}

    def _run(self, unit: Unit, call: ast.Call) -> list[Site]:
        """``Runner.run(agent, q)``, ``agent.invoke(...)``, ``Crew(...).kickoff()``, ``agent(q)``, ``query(prompt=...)``: one site per agent it can be."""
        project, name = self.project, _callee(call.func)
        last = last_of(name)
        module, original = project.origin(unit.path, name) if last not in RUN_CALLS and "." not in name else ("", "")
        if (module or project.origin(unit.path, name)[0] if last == "query" else module).startswith("claude_agent_sdk") and (original or last) == "query":
            return [Site(unit, call, [*call.args, *(k.value for k in call.keywords if k.arg == "prompt")])]
        text = [k.value for k in call.keywords if k.arg in _RUN_FIELDS]
        if last not in RUN_CALLS and last != "query":  # an agent called like a function
            if not (name_of(call.func) or isinstance(call.func, ast.Subscript)) or project.makes_agent(unit.path, call):
                return []
            return [self._site(unit, call, [*call.args[:1], *text], made) for made in project.makers(unit.path, call.func, unit)]
        if not isinstance(call.func, ast.Attribute):
            return []
        handed = keyword_of(call, "agent", "starting_agent")
        for number, value in enumerate([call.func.value, *call.args[:1], *([handed] if handed is not None else [])]):
            found = [m for m in project.makers(unit.path, value, unit) if (last == "query") == (project.kinds.get(id(m[0])) == "ClaudeSDKClient")]
            if found:
                return [self._site(unit, call, [*(call.args[1:2] if number == 1 else call.args[:1]), *text], made) for made in found]
        return []

    def _site(self, unit: Unit, call: ast.Call, given: list[ast.expr], made: Made) -> Site:
        maker, path = made
        if any(inner is maker for inner in unit.calls):  # `Crew(tasks=[...]).kickoff()`, `Agent(task=text).run()`
            given = [*given, *(k.value for k in maker.keywords if k.arg in _RUN_FIELDS)]
        return Site(unit, call, given, maker, path, made_by=self.project.kinds.get(id(maker), ""))

    # What cannot be followed

    def _looks_like_one(self, unit: Unit) -> int:
        """The line of something that looks like an agent's step, 0 when there is none."""
        project = self.project
        if self.model_files and unit.calls and dispatches(unit):
            return next(iter(starts_tools(unit) or unit.calls)).lineno
        used = {id(site.maker) for site in self.sites}
        for call in unit.calls:
            if id(call) not in used and last_of(_callee(call.func)) in _PY_MODEL_CALLS and tools_given(project, unit.path, call) and not project.makes_agent(unit.path, call):
                return 0 if _forced(project, unit.path, call) else call.lineno
        asks = {id(c): "model" for c in self.asks(unit)}
        held = holders(unit.nodes, asks) if asks else None
        return self._obeys(unit, held) if held else 0

    @staticmethod
    def _obeys(unit: Unit, held: Held) -> int:
        """The line where a word of the model picks the branch: ``if plan.action == "refund": refund()`` ... ``elif``."""
        seen: dict[str, set[str]] = {}
        first: dict[str, int] = {}
        for node in unit.nodes:
            if isinstance(node, ast.Match) and held.of(names_used(node.subject)) and _ROUTES_RE.search(word_in(node.subject)):
                return node.lineno
            test = node.test if isinstance(node, ast.If) else None
            if not (isinstance(test, ast.Compare) and isinstance(test.ops[0], ast.Eq) and isinstance(test.comparators[0], ast.Constant)):
                continue
            word = word_in(test.left)
            if not word or SHAPE_RE.fullmatch(word) or not held.of(names_used(test.left)):
                continue
            calls = [last_of(_callee(i.func)) for part in node.body for i in walk(part) if isinstance(i, ast.Call)]  # type: ignore[attr-defined]
            if calls and (_ROUTES_RE.search(word) or any(_ACTS_RE.match(name) for name in calls)):
                seen.setdefault(word, set()).add(str(test.comparators[0].value)[:80])
                first.setdefault(word, node.lineno)  # type: ignore[attr-defined]
                if len(seen[word]) > 1:
                    return first[word]
        return 0


def word_in(node: ast.expr) -> str:
    """``action`` for ``plan.action``, ``plan["action"]`` and ``action``; "" for anything longer."""
    if isinstance(node, ast.Subscript):
        return node.slice.value if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) else ""
    return name_of(node)


def open_places(finder: Finder, explained: set[int]) -> list[Place]:
    """One place per file, its first. ``explained``: functions that a path went through."""
    found: dict[str, Place] = {}
    for unit, line in finder.open:
        if id(unit) in explained:
            continue
        if unit.path not in found or line < found[unit.path].line:
            found[unit.path] = Place(unit.path, line)
    return list(found.values())


# ─── The ways in ────────────────────────────────────────────────────────


def is_command_line(unit: Unit) -> bool:
    """``@app.command()`` of Typer or Click; Slack's ``@app.command("/ship")`` and a Discord bot's are typed by people elsewhere."""
    for decorator in unit.decorators:
        receiver, _, last = _callee(decorator).rpartition(".")
        if last == "command" and last_of(receiver) not in ("bot", "client", "tree", "dp", "router", "slack_app"):
            given = decorator.args[0] if isinstance(decorator, ast.Call) and decorator.args else None
            return not (isinstance(given, ast.Constant) and str(given.value).startswith("/"))
    return False


class WaysIn:
    """Routes, bot handlers and jobs, and the calls that lead from them to an agent."""

    def __init__(self, project: Project) -> None:
        self.project = project
        self._referred: dict[int, str] | None = None
        self._names: dict[int, str] = {}
        self._chains: dict[int, list[Chain]] = {}

    def handler(self, unit: Unit) -> str:
        """``"POST /chat"`` for a route, the function's name for a bot or widget handler, ``""`` for others."""
        if id(unit) not in self._names:
            self._names[id(unit)] = self._handler(unit) if unit.name else ""
        return self._names[id(unit)]

    def _handler(self, unit: Unit) -> str:
        for decorator in unit.decorators:
            receiver, _, last = _callee(decorator).rpartition(".")
            if last in _ROUTES and (receiver or last == "api_view"):
                given = decorator.args[0] if isinstance(decorator, ast.Call) and decorator.args else None
                listed = keyword_of(decorator, "methods") if isinstance(decorator, ast.Call) else None
                return _shown(last, given, listed) or unit.shown
            if last in _BOT_EVENTS and _BOT_RECEIVER_RE.match(last_of(receiver)):
                return unit.shown
            if last == "command" and not is_command_line(unit):
                return unit.shown
        referred = self._by_reference().get(id(unit), "")
        if referred or unit.name in ("lambda_handler", "on_message"):
            return referred or unit.shown
        first = unit.params[0].arg if unit.params else ""
        reads = first == "request" and any(isinstance(n, ast.Attribute) and n.attr in _REQUEST_READS and name_of(n.value) == first for n in unit.nodes)
        return unit.shown if reads else ""  # a Django view, or a plain ASGI handler

    def _by_reference(self) -> dict[int, str]:
        """Handlers named in a call: ``add_api_route("/chat", chat)``, ``MessageHandler(filters.TEXT, on_text)``."""
        if self._referred is not None:
            return self._referred
        self._referred = {}
        for path, content in self.project.sources.items():
            for unit in self.project.units(path) if _BY_REFERENCE_RE.search(content) else ():
                for call in unit.calls:
                    last = last_of(_callee(call.func))
                    if not _BY_REFERENCE_RE.fullmatch(f"{last}("):
                        continue
                    for value in [*call.args[:4], *(k.value for k in call.keywords if k.arg in ("fn", "view_func", "endpoint", "handler", "callback"))]:
                        target = self.project.resolve(path, value, unit.owner, unit) if isinstance(value, (ast.Name, ast.Attribute)) else None
                        if target is None or not target.name:
                            continue
                        shown = ""
                        if last in _ADDRESSED:
                            verb = {"add_post": "post", "add_get": "get"}.get(last, "")
                            shown = _shown(verb, call.args[0] if call.args else None, keyword_of(call, "methods"))
                        self._referred.setdefault(id(target), shown or target.shown)
        return self._referred

    def chains(self, site: Site) -> Iterator[Chain]:
        """Every way to the agent, as calls: from a handler, or from a function nobody else calls."""
        if id(site.unit) not in self._chains:
            self._chains[id(site.unit)] = ways_in(site.unit, site.call, self.project.callers, lambda unit: bool(self.handler(unit)))
        for chain in self._chains[id(site.unit)]:
            yield [*chain[:-1], (site.unit, site.call)]


def _shown(verb: str, address: ast.expr | None, methods: ast.expr | None) -> str:
    """``POST /chat``, or "" when the address is not plain enough to show."""
    if not (isinstance(address, ast.Constant) and isinstance(address.value, str)):
        return ""
    named = strings_in(methods) if methods is not None else []
    if verb in ("", "route", "api_route", "api_view"):
        verb = named[0] if named else ""
    where = "/" + address.value.lstrip("/")
    return f"{label(verb.upper(), '')} {where}".strip() if _ROUTE_RE.fullmatch(where) else ""


def matched_arguments(target: Unit, call: ast.Call) -> Iterator[tuple[str, ast.expr]]:
    """Which argument of ``call`` fills which parameter of ``target``."""
    names = [p.arg for p in target.params]
    for name, value in zip(names, call.args, strict=False):
        yield name, value.value if isinstance(value, ast.Starred) else value
    for keyword in call.keywords:
        if keyword.arg in names:
            yield str(keyword.arg), keyword.value
