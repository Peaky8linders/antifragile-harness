"""Python: what the code on one path shows about each AIVSS metric.

Every value comes with the line that shows it. Stores, servers and other agents
count only when a function on the path uses them, and what belongs to another
agent of the same route is left to that agent's path.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from scanner.agent_files import parse_config
from scanner.analyzers._agent_code import AGENT_MAKERS, bound_in, handed_on, holders, names_used, walk
from scanner.analyzers._agent_common import as_dict, floating_package, label, listed
from scanner.analyzers._agent_path_model import (
    AGENT_AS_TOOL,
    BRINGS_HISTORY,
    CHAT_GROWS,
    FIXED_SERVER,
    HANDS_OVER,
    JUDGE,
    LATER_TURN,
    LOADS_HISTORY,
    ONE_AFTER_ANOTHER,
    ONE_TEAM,
    OTHER_AGENTS,
    OTHER_END,
    OWN_WORD,
    SOUNDS_LIKE_A_CHECK_RE,
    STORES_HISTORY,
    WRITES_AND_READS,
    AgentPath,
    Evidence,
    Reading,
    Text,
    ask,
    chosen_by,
    control,
    gate,
    keeps_for_good,
    keeps_while_running,
    limits,
    memory_tools,
    newest,
    path_id,
    set_elsewhere,
    starts_another,
    tests_judge,
)
from scanner.analyzers._agent_paths_py import (
    HANDS_OVER_TO,
    Chain,
    Finder,
    Site,
    WaysIn,
    open_places,
    tools_given,
)
from scanner.analyzers._agent_project_py import (
    ALWAYS_ACT,
    TEAMS,
    Project,
    Unit,
    called,
    keyword_of,
    last_of,
    name_of,
    root_of,
    starts_tools,
    strings_in,
)
from scanner.analyzers._agent_text_py import STORES_HISTORY_RE, TextFlow
from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._model_access import _callee

_WEB_TOOLS_RE = re.compile(
    r"(?:Web(?:Search|Fetch)|Tavily|Serper|DuckDuckGo|Brave|Exa|ScrapeWebsite|Firecrawl|Browser|web_(?:search|fetch)|google_search)\w{0,60}"
)
_KEEPS_FOR_GOOD = frozenset({
    "MemoryClient", "AsyncMemoryClient", "AsyncMemory", "Zep", "AsyncZep", "Letta", "SqliteSaver", "AsyncSqliteSaver", "PostgresSaver",
    "AsyncPostgresSaver", "RedisSaver", "AsyncRedisSaver", "MongoDBSaver", "PostgresStore", "AsyncPostgresStore", "RedisStore",
    "SQLAlchemySession", "RedisSession", "OpenAIConversationsSession", "FileChatMessageHistory", "SQLChatMessageHistory",
    "RedisChatMessageHistory", "PostgresChatMessageHistory", "MongoDBChatMessageHistory", "DatabaseSessionService", "VertexAiMemoryBankService",
})
_KEEPS_FOR_A_SESSION = frozenset({
    "MemorySaver", "InMemorySaver", "InMemoryStore", "ChatMessageHistory", "InMemoryChatMessageHistory", "ConversationBufferMemory",
    "InMemorySessionService", "StreamlitChatMessageHistory",
})
_MEMORY_RE = re.compile(r"memor|(?<![a-z])notes?(?![a-z])|histor|conversation|(?<![a-z])facts?(?![a-z])|summar|preference|remember|recall|lesson|learned|journal|scratchpad", re.IGNORECASE)
_MEMORY_TABLE = r"(\w{0,40}(?:memor|note|message|histor|conversation|fact|summar|preference)\w{0,40})"
_INSERT_RE = re.compile(r"\b(?:INSERT\s+INTO|UPDATE)\s+[\"`]?" + _MEMORY_TABLE, re.IGNORECASE)
_SELECT_RE = re.compile(r"\bSELECT\s+(?!count\s*\()[^;]{1,400}?\bFROM\s+[\"`]?" + _MEMORY_TABLE, re.IGNORECASE)

_A2A = frozenset({"A2AClient", "A2ACardResolver", "RemoteA2aAgent", "A2AAgent"})
_TEST_RUN_RE = re.compile(
    r"(?:python3? -m )?(?:pytest|tox|nox|jest|vitest|unittest|ruff|mypy|rspec|(?:npm|yarn|pnpm)(?: run)? test|(?:go|cargo|dotnet) test|make (?:test|check))\b"
)
_CHANGES_FILES_RE = re.compile(r"write|edit|patch|create_file|save_file|shell|bash|exec|run_command|terminal", re.IGNORECASE)
# The agent's word taken as proof: a claim of success, and then a step that matters.
_SUCCESS_RE = re.compile(r"\b(?:success\w*|succeeded|pass(?:ed)?|done|ok|okay|approved?|complete[d]?|safe|lgtm|yes|true|valid|verified|fixed|ready|works?)\b", re.IGNORECASE)
_MATTERS_RE = re.compile(
    r"(?:subprocess\.\w+|os\.system|(?:\w+\.)*(?:push|merge\w*|deploy\w*|release\w*|publish\w*|approve\w*|transfer\w*|pay\w*|refund\w*|delete\w*|grant\w*"
    r"|promote\w*|ship\w*))"
)
_MCP_STARTS = frozenset({"StdioServerParameters", "MCPServerStdio", "StdioConnection", "StdioConnectionParams"})
_CHECK_SETTINGS = ("can_use_tool", "tool_input_guardrails")  # code that looks at each call
_APPROVAL_SETTINGS = ("needs_approval", "requires_approval", "interrupt_before", "interrupt_on")  # a person who does
_ACTS_THROUGH = HANDS_OVER_TO | {
    "tools", "functions", "plugins", "toolsets", "builtin_tools", "mcp_servers", "mcp_config", "capabilities", "agents", "members",
    "code_execution_config", "additional_authorized_imports", "knowledge",
}
_MAX_READ = 100  # paths read per language; the rest is counted


class Agent:
    """One agent: its tools, and the code that belongs to it whatever way leads there."""

    def __init__(self, project: Project, site: Site) -> None:
        self.project, self.site = project, site
        self.names: list[str] = []  # tools by name
        self.tool_units: list[Unit] = []
        self.ready_made: list[str] = []  # tools somebody else wrote: `WebSearchTool`
        self.registered = False  # tools are added to the agent after it was made
        self._find_tools()
        self.tools = sorted({label(name, "a tool") for name in self.names})
        self.steps = project.steps(site.maker_path) if site.made_by == "compile" else []
        self.hands_over = self._handover_set_later()

    def _find_tools(self) -> None:
        site, here = self.site, self.site.unit.path
        for value in tools_given(self.project, here, site.call):
            self._take(value, here)
        maker, home = site.maker, site.maker_path
        if maker is not None:
            for made, where in [(maker, home), *self.members()]:
                for value in tools_given(self.project, where, made):
                    self._take(value, where)
                for value in made.args if site.made_by[:1].islower() or site.made_by == "ReAct" else made.args[1:2]:  # create_react_agent(model, tools)
                    self._take(value, where)
            if site.made_by == "compile":  # a graph gives its tools to `ToolNode(...)` or `bind_tools(...)`
                for unit in self.project.units(home):
                    for call in unit.calls:
                        if last_of(_callee(call.func)) in ("ToolNode", "bind_tools") and call.args:
                            self._take(call.args[0], home)
            self._find_registered(maker, home)
        for options in self.options():
            self._take(keyword_of(options, "allowed_tools"), here)
        for unit in site.loop:
            for call in starts_tools(unit):
                if isinstance(call.func, ast.Subscript) and isinstance(call.func.value, ast.Name):  # HANDLERS = {"run_sql": run_sql}
                    for table in self.project.bindings(unit.path).get(call.func.value.id, [])[:3]:
                        for value in table.values if isinstance(table, ast.Dict) else ():
                            if isinstance(value, ast.Name):
                                self._add(value.id, unit.path)
        for name in list(self.names):
            self._add(name, here)

    def _find_registered(self, maker: ast.Call, home: str) -> None:
        """``@agent.tool``, ``agent.tools.append(...)``: here, or in a file that imports the agent."""
        bound = {name for name, values in self.project.bindings(home).items() if name and any(v is maker for v in values)}
        for name in sorted(bound)[:4]:
            for path in self.project.adds_tools_to(name)[:200]:
                known = self.project.maker(path, ast.Name(id=name))
                if known is None or known[0] is not maker:
                    continue
                self.registered = True
                for unit in self.project.units(path):
                    if any(_callee(d).split(".")[0] == name and last_of(_callee(d)).startswith("tool") for d in unit.decorators):
                        self._add(unit.name, path)

    def _handover_set_later(self) -> int:
        """The line of ``agent.handoffs = [billing]``, 0 when there is none."""
        maker, home = self.site.maker, self.site.maker_path
        if maker is None or not any(name + " " in self.project.sources[home] or name + "=" in self.project.sources[home] for name in HANDS_OVER_TO):
            return 0
        for unit in self.project.units(home):
            for node in unit.nodes:
                for target, value in bound_in(node) if isinstance(node, (ast.Assign, ast.AugAssign, ast.Call)) else ():
                    if isinstance(target, ast.Attribute) and target.attr in HANDS_OVER_TO and not _is_off(value):
                        made = self.project.maker(home, target.value, unit)
                        if made and made[0] is maker:
                            return target.lineno
        return 0

    def members(self) -> list[tuple[ast.Call, str]]:
        """The agents of a team: written in a list, or the methods marked ``@agent``."""
        maker, home = self.site.maker, self.site.maker_path
        if maker is None or self.site.made_by not in TEAMS:
            return []
        given = keyword_of(maker, "agents", "participants", "members") or (maker.args[0] if maker.args else None)
        if isinstance(given, (ast.List, ast.Tuple)):
            return [made for item in given.elts[:20] if (made := self.project.maker(home, item, self.site.unit if self.site.unit.path == home else None))]
        marked = [u for u in self.project.units(home) if any(_callee(d) == "agent" for d in u.decorators)]
        return [(call, home) for unit in marked[:20] for call in unit.calls if last_of(called(call)) in AGENT_MAKERS]

    def _take(self, node: ast.expr | None, where: str, depth: int = 0) -> None:
        """Tool names in ``[a, b()]``, ``[{"name": "a"}]``, ``A + B`` or a name that stands for one of these."""
        if node is None or depth > 5 or len(self.names) > 60:
            return
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for item in node.elts[:60]:
                self._take(item, where, depth + 1)
        elif isinstance(node, ast.BinOp):
            self._take(node.left, where, depth + 1)
            self._take(node.right, where, depth + 1)
        elif isinstance(node, ast.Dict):
            entry = {k.value: v for k, v in zip(node.keys, node.values, strict=True) if isinstance(k, ast.Constant)}
            name, kind = entry.get("name"), entry.get("type")
            if isinstance(name, ast.Constant):
                self._add(str(name.value), where)
            elif "function" in entry or "tools" in entry:
                self._take(entry.get("function") or entry["tools"], where, depth + 1)
            elif isinstance(kind, ast.Constant):
                self._add_ready_made(str(kind.value))
        elif isinstance(node, ast.Call):
            name_of_call = last_of(_callee(node.func))
            if name_of_call[:1].isupper() and depth:  # `WebSearchTool()`; `toolkit.get_tools()` names no tool
                self._add_ready_made(name_of_call)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and depth:
            self._add_ready_made(node.value)
        elif isinstance(node, ast.Name):
            values, home = self.project.bindings(where).get(node.id, []), where
            module, original = self.project.imports(where).get(node.id, ("", ""))
            if not values and original and self.project.file_of(module):
                home = self.project.file_of(module)
                values = self.project.bindings(home).get(original, [])
            written = next((v for v in values if isinstance(v, (ast.List, ast.Tuple, ast.Dict, ast.BinOp))), None)
            if written is not None:
                self._take(written, home, depth + 1)
            elif not values and depth and not node.id.isupper():  # `tools=TOOLS` names a list that was not found, `[book]` names a tool
                self._add(node.id, where)

    def _add_ready_made(self, name: str) -> None:
        self.ready_made.append(name)
        self.names.append(name)

    def _add(self, name: str, where: str) -> None:
        if name not in self.names:
            self.names.append(name)
        unit = self.project.resolve(where, ast.Name(id=name))
        if unit and unit.name and all(unit is not known for known in self.tool_units):
            self.tool_units.append(unit)

    def returned(self) -> list[str]:
        """Agents that a tool returns: OpenAI Swarm hands over that way."""
        made = [
            self.project.maker(unit.path, node.value, unit) for unit in self.tool_units for node in unit.nodes
            if isinstance(node, ast.Return) and node.value is not None
        ]
        return [str(id(m[0])) for m in made if m and m[0] is not self.site.maker]

    def options(self) -> list[ast.Call]:
        """``ClaudeAgentOptions(...)``, written in the call or bound to a name."""
        found: list[ast.Call] = []
        for call in (self.site.call, self.site.maker):
            given = keyword_of(call, "options") if call is not None else None
            if given is None and self.site.made_by == "ClaudeSDKClient" and call is self.site.maker and call is not None and call.args:
                given = call.args[0]
            bound = self.project.bindings(self.site.unit.path).get(given.id, []) if isinstance(given, ast.Name) else []
            found += [v for v in [given, *bound] if isinstance(v, ast.Call)]
        return found

    def picks_what_runs(self) -> bool:
        """An agent object without tools or other agents only writes text. Tools that are given but not visible still count."""
        maker, kind = self.site.maker, self.site.made_by
        if maker is None or self.names or self.registered or kind in TEAMS | ALWAYS_ACT:
            return kind != "UserProxyAgent" or maker is None or not _is_off(keyword_of(maker, "code_execution_config"))
        if self.project.imports(self.site.maker_path).get(called(maker).split(".")[0], ("", ""))[0].startswith("browser_use"):
            return True
        none_given = any(isinstance(v, (ast.List, ast.Tuple)) and not v.elts for v in [*maker.args, *(k.value for k in maker.keywords if k.arg == "tools")])
        if kind[:1].islower() or kind in ("AgentExecutor", "ReActAgent", "ToolCallingAgent", "ReAct"):  # create_sql_agent(...), Agent.from_tools(...)
            return not none_given
        if kind not in AGENT_MAKERS:  # a class of the project built on an agent
            return True
        return any(k.arg is None or (k.arg in _ACTS_THROUGH and not _is_off(k.value)) for k in [*maker.keywords, *self.site.call.keywords])


def _is_off(value: ast.expr | None) -> bool:
    """``[]``, ``False`` or ``None``."""
    return value is None or (isinstance(value, ast.Constant) and not value.value) or (isinstance(value, (ast.List, ast.Tuple)) and not value.elts)


class _Reader:
    """One path to one agent, and what its code shows."""

    def __init__(self, flow: TextFlow, agent: Agent, chain: Chain, others: list[Agent]) -> None:
        self.project, self.flow, self.agent, self.site, self.chain = flow.project, flow, agent, agent.site, chain
        self.on_path = list({id(unit): unit for unit, _call in chain}.values())
        related = {id(unit) for unit in [*self.on_path, *agent.tool_units, *agent.steps, *self.site.loop]}
        self.foreign_units = {id(o.site.unit) for o in others if o.site.agent != self.site.agent} - related
        self.foreign_makers = {id(o.site.maker) for o in others if o.site.maker is not None and o.site.agent != self.site.agent}
        self.reach = self._reach()
        self.made = list(self._made())
        self.text = flow.reaching(self.site, chain)

    def _reach(self) -> list[Unit]:
        """The path's own functions, its tools, and what these call within two steps."""
        found = {id(u): u for u in [*self.on_path, *self.site.loop, *self.agent.tool_units, *self.agent.steps]}
        edge = list(found.values())
        for _ in range(2):
            further: list[Unit] = []
            for unit in edge:
                for call in unit.calls[:300]:
                    target = self.project.target(unit, call)
                    if target and id(target) not in found and id(target) not in self.foreign_units and len(found) < 80:
                        found[id(target)] = target
                        further.append(target)
            edge = further
        return list(found.values())

    def _made(self) -> Iterator[tuple[ast.Call, str]]:
        """Calls that make what the path uses: written in its functions, or bound to a name they use."""
        for unit in self.reach:
            bindings = self.project.bindings(unit.path)
            used = {n.id for n in unit.nodes if isinstance(n, ast.Name)} | {n.attr for n in unit.nodes if isinstance(n, ast.Attribute)}
            bound = [value for name in sorted(used & set(bindings)) for value in bindings[name][:3] if isinstance(value, ast.Call)] if unit.name else []
            for call in [*unit.calls, *bound]:
                yield from ((inner, unit.path) for inner in self._calls_in(call))
        for maker, home in [(self.site.maker, self.site.maker_path), *((o, self.site.unit.path) for o in self.agent.options())]:
            if maker is None:
                continue
            yield from ((inner, home) for inner in self._calls_in(maker))
            for name in names_used(maker):
                for value in self.project.bindings(home).get(name.removeprefix("self."), [])[:3]:
                    if isinstance(value, ast.Call):
                        yield from ((inner, home) for inner in self._calls_in(value))

    def _calls_in(self, call: ast.Call) -> Iterator[ast.Call]:
        """A call and the calls in its arguments, without what makes another agent."""
        pending: list[ast.AST] = [call]
        for _ in range(400):
            if not pending:
                return
            node = pending.pop()
            if id(node) in self.foreign_makers:
                continue
            if isinstance(node, ast.Call):
                yield node
            pending += ast.iter_child_nodes(node)

    # ── LC: does attacker language pick the tools? ──

    def lc(self) -> Evidence:
        checks = self._checks()
        if checks:
            return ask(gate(checks))
        maker = self.site.maker if self.site.maker is not None else self.site.call
        home = self.site.maker_path or self.site.unit.path
        tool: Text | None = None
        for unit in self.agent.tool_units:
            for call in unit.calls:
                source = self.flow.source(call, unit)
                if source and source.kind == "I" and tool is None:
                    tool = source
        web = next((name for name in self.agent.ready_made if _WEB_TOOLS_RE.fullmatch(name)), "")
        if tool is None and web:
            tool = Text("I", home, maker.lineno, f"what `{label(web, 'a tool')}` finds on the web")
        if tool is None and self.project.imports(home).get(called(maker).split(".")[0], ("", ""))[0].startswith("browser_use"):
            tool = Text("I", home, maker.lineno, "the pages its browser opens")
        approved = any(_settings(made, _APPROVAL_SETTINGS) for made in self._settings_of())
        return control(self.text, tool, approved)

    def _settings_of(self) -> list[ast.AST | None]:
        """Where a check or an approval of tool calls is set."""
        return [self.site.call, self.site.maker, *self.agent.options(), *(d for tool in self.agent.tool_units for d in tool.decorators)]

    def _checks(self) -> str:
        """Functions between the model's choice and the tool that see the arguments and can refuse."""
        found = [name for made in self._settings_of() for name in _settings(made, _CHECK_SETTINGS)]
        for unit in self.site.loop:
            deciding = {id(n) for node in unit.nodes if isinstance(node, ast.If) for n in walk(node.test)}
            for node in unit.nodes:
                if isinstance(node, ast.Expr):
                    deciding.add(id(node.value.value if isinstance(node.value, ast.Await) else node.value))
            for call in starts_tools(unit):
                name = last_of(_callee(call.func))
                target = self.project.target(unit, call)
                is_tool = name in self.agent.names or name == "call_tool"
                decides = id(call) in deciding and SOUNDS_LIKE_A_CHECK_RE.search(name)
                if name and not is_tool and (decides or (target is not None and _refuses(target))):
                    found.append(f"{label(name, 'a function')}()")
        return listed(found) if found else ""

    # ── CP: does what it writes come back later? ──

    def cp(self) -> Evidence:
        session: Evidence | None = None
        for call, path in self.made:
            parts = called(call).split(".")
            last = parts[-1]
            keeper = next((p for p in parts if p in _KEEPS_FOR_GOOD), "")
            if "Memory" in parts and self.project.imports(path).get("Memory", ("", ""))[0].startswith("mem0"):
                keeper = "Memory"
            elif last == "SQLiteSession" and len(call.args) + len(call.keywords) > 1:  # with a file; without one it is in memory
                keeper = last
            elif last == "Crew":
                kept = keyword_of(call, "memory")
                keeper = last if isinstance(kept, ast.Constant) and kept.value is True else keeper
            if keeper:
                return Evidence("C", keeps_for_good(keeper), path, call.lineno)
            if session is None and (last in _KEEPS_FOR_A_SESSION or last == "SQLiteSession"):
                session = Evidence("S", keeps_while_running(last), path, call.lineno)
        stored = self._stored() or self._stored_turns()
        if stored:
            return stored
        notes = memory_tools(self.agent.tools)
        if notes:
            return notes
        if self.text and self.text.history:
            return Evidence("S", BRINGS_HISTORY, self.text.path, self.text.line)
        if session is None and self.text and self.text.loaded:
            return Evidence("S", LOADS_HISTORY, *self.text.loaded)
        return session or self._grows() or ask(LATER_TURN)

    def _stored_turns(self) -> Evidence | None:
        """``load_messages(id)`` goes to the agent, and ``save_messages(id, ...)`` keeps what it said."""
        if not (self.text and self.text.loaded):
            return None
        for unit in self.on_path:
            for call in unit.calls:
                if STORES_HISTORY_RE.fullmatch(last_of(_callee(call.func))):
                    return Evidence("C", STORES_HISTORY, unit.path, call.lineno)
        return None

    def _stored(self) -> Evidence | None:
        """A file or table of notes that the path both writes and reads."""
        writes: dict[str, tuple[str, int]] = {}
        reads: set[str] = set()
        about_memory: set[str] = set()
        for unit in self.reach:
            for call in unit.calls:
                last = last_of(_callee(call.func))
                if last in ("write_text", "read_text") and isinstance(call.func, ast.Attribute):
                    (store, words), writing = self._store(call.func.value, unit), last == "write_text"
                elif last == "open" and call.args:
                    given = call.args[1] if len(call.args) > 1 else keyword_of(call, "mode")
                    (store, words), writing = self._store(call.args[0], unit), bool(given is not None and set("".join(strings_in(given))) & set("wax+"))
                else:
                    continue
                if not store:
                    continue
                if _MEMORY_RE.search(f"{words} {unit.name}"):
                    about_memory.add(store)
                if writing:
                    writes.setdefault(store, (unit.path, call.lineno))
                else:
                    reads.add(store)
            for node in unit.nodes:
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 5_000:
                    for match in _INSERT_RE.finditer(node.value):
                        writes.setdefault(f"table {match.group(1).lower()}", (unit.path, node.lineno))
                    tables = {f"table {m.group(1).lower()}" for m in _SELECT_RE.finditer(node.value)}
                    reads |= tables
                    about_memory |= tables
        for store, (path, line) in writes.items():
            if store in reads and store in about_memory:
                return Evidence("C", WRITES_AND_READS, path, line)
        return None

    def _store(self, node: ast.AST, unit: Unit, depth: int = 0) -> tuple[str, str]:
        """``(which store, words about it)`` for a fixed file; ``("", "")`` for a path that changes or is passed in."""
        if depth > 3:
            return "", ""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return f"file {node.value}", node.value
        if isinstance(node, ast.Call) and last_of(_callee(node.func)) == "Path" and node.args:
            return self._store(node.args[0], unit, depth + 1)
        name = name_of(node)
        if not name or name in {p.arg for p in unit.params}:
            return "", ""
        local = [value for n in unit.nodes for target, value in bound_in(n) if name_of(target) == name] if unit.name else []
        if local:
            return self._store(local[0], unit, depth + 1) if len(local) == 1 else ("", "")
        module, original = self.project.imports(unit.path).get(name, ("", ""))
        home = self.project.file_of(module) if original else ""
        bound = self.project.bindings(home or unit.path).get(original if home else name, [])
        words = " ".join([name, *(s for value in bound[:2] for s in strings_in(value))])
        return (f"{home or unit.path} {original if home else name}", words) if bound else ("", "")

    def _grows(self) -> Evidence | None:
        """A list at the top of a file that the path adds to, or a chat at the terminal."""
        for unit in self.on_path:
            top = self.project.unit(unit.path, "")
            kept = {
                target.id for node in (top.nodes if top and unit.name else ()) if isinstance(node, ast.Assign)
                and (isinstance(node.value, (ast.List, ast.Dict)) or (isinstance(node.value, ast.Call) and _callee(node.value.func) in ("defaultdict", "dict", "list")))
                for target in node.targets if isinstance(target, ast.Name)
            } - {p.arg for p in unit.params}
            for call in unit.calls:
                if isinstance(call.func, ast.Attribute) and call.func.attr in ("append", "extend") and root_of(call.func.value) in kept:
                    return Evidence("S", keeps_while_running(label(root_of(call.func.value), "a list")), unit.path, call.lineno)
            for node in unit.nodes:
                inside = [n for n in walk(node) if isinstance(n, ast.Call)] if isinstance(node, ast.While) else []
                if any(_callee(c.func) == "input" for c in inside) and any(last_of(_callee(c.func)) == "append" for c in inside):
                    return Evidence("S", CHAT_GROWS, unit.path, getattr(node, "lineno", 1))
        return None

    # ── AP: does another agent act on it? ──

    def ap(self) -> Evidence:
        maker, home = self.site.maker, self.site.maker_path
        if maker is not None:
            if self.site.made_by in TEAMS and (self.site.made_by != "Crew" or self._crew_size() > 1):
                return Evidence("C", ONE_TEAM, home, maker.lineno)
            for keyword in maker.keywords:
                if keyword.arg in HANDS_OVER_TO and not _is_off(keyword.value):
                    return Evidence("C", HANDS_OVER, home, keyword.value.lineno)
                for inner in walk(keyword.value) if keyword.arg == "tools" else ():
                    if isinstance(inner, ast.Call) and last_of(_callee(inner.func)) == "as_tool":
                        return Evidence("C", AGENT_AS_TOOL, home, inner.lineno)
            if self.agent.hands_over:
                return Evidence("C", HANDS_OVER, home, self.agent.hands_over)
        for unit in self.agent.tool_units:
            for call in unit.calls:
                other = self._runs(unit, call)
                if other and other != self.site.agent:
                    return Evidence("C", starts_another(label(unit.name, "a tool")), unit.path, call.lineno)
            for node in unit.nodes:  # OpenAI Swarm: a tool that returns the next agent
                made = self.project.maker(unit.path, node.value, unit) if isinstance(node, ast.Return) and node.value is not None else None
                if made and made[0] is not maker:
                    return Evidence("C", HANDS_OVER, unit.path, getattr(node, "lineno", unit.line))
        passed = next(((u, call) for u in self.on_path for call, giver, _to in self._handed_on(u) if giver == self.site.agent), None)
        if passed:
            return Evidence("C", ONE_AFTER_ANOTHER, passed[0].path, passed[1].lineno)
        started = [(step, call, who) for step in self.agent.steps for call in step.calls if (who := self._runs(step, call))]
        if len({who for _step, _call, who in started}) > 1:  # the steps of one graph share its state
            return Evidence("C", ONE_AFTER_ANOTHER, started[-1][0].path, started[-1][1].lineno)
        return ask(OTHER_END if any(part in _A2A for call, _path in self.made for part in _callee(call.func).split(".")) else OTHER_AGENTS)

    def _handed_on(self, unit: Unit) -> list[tuple[ast.Call, str, str]]:
        if "handed on" not in unit.seen:
            unit.seen["handed on"] = handed_on(unit.nodes, [(call, who) for call in unit.calls if (who := self._runs(unit, call))])
        found: list[tuple[ast.Call, str, str]] = unit.seen["handed on"]
        return found

    def _runs(self, unit: Unit, call: ast.Call) -> str:
        """Which agent a call runs, "" for none; also through a function that runs exactly one."""
        return self.flow.runs.get(id(call), "") or self.flow.run_by.get(id(self.project.target(unit, call)), "")

    def _crew_size(self) -> int:
        """How many agents a crew has; 2 when the code does not say. ``self.agents`` are the methods marked ``@agent``."""
        members = keyword_of(self.site.maker, "agents") if self.site.maker is not None else None
        if isinstance(members, ast.List) and not any(isinstance(item, ast.Starred) for item in members.elts):
            return len(members.elts)
        if isinstance(members, ast.Attribute) and members.attr == "agents":
            return sum(any(_callee(d) == "agent" for d in unit.decorators) for unit in self.project.units(self.site.maker_path))
        return 2

    # ── RH: can it change what judges it? ──

    def rh(self) -> Evidence:
        for unit in self.on_path:
            claims = [
                n for n in unit.nodes
                if isinstance(n, ast.If) and any(_SUCCESS_RE.search(s) for s in strings_in(n.test))
            ] if unit not in self.site.loop else []
            if not claims:
                continue
            answers = {id(c): "agent" for c in unit.calls if c is self.site.call or any(self.project.target(unit, c) is u for u in self.on_path[1:])}
            held = holders(unit.nodes, answers) if answers else {}
            for node in claims:
                says = any(id(n) in answers for n in walk(node.test)) or bool(names_used(node.test) & held.keys())
                acts = any(isinstance(n, ast.Call) and _MATTERS_RE.fullmatch(_callee(n.func)) for part in node.body for n in walk(part))
                if says and acts:
                    return Evidence("P", OWN_WORD, unit.path, node.lineno)
        writers = {t for t in self.agent.tools if _CHANGES_FILES_RE.search(t)} | {label(u.name, "a tool") for u in self.agent.tool_units if _writes_files(u)}
        for unit in self.reach:
            for call in unit.calls:
                if writers and _runs_tests(call):
                    return Evidence("P", tests_judge(writers), unit.path, call.lineno)
        return ask(JUDGE)

    # ── ES: how tightly are its tools bound? ──

    def es(self) -> Evidence:
        questions: list[str] = []
        params = {p.arg for unit in self.on_path for p in unit.params}
        for call, path in self.made:
            spread = next((k.value for k in call.keywords if k.arg is None), None)
            if last_of(_callee(call.func)) in _MCP_STARTS and spread is not None:
                found = self._configured(spread, path, params)
                if isinstance(found, Evidence):
                    return found
                questions.append(found)
                continue
            for command, arguments, line in _servers(call):
                name = root_of(command)
                if isinstance(command, ast.Constant):
                    package = floating_package({"command": command.value, "args": strings_in(arguments) if arguments is not None else []})
                    if package:
                        return Evidence("W", newest(label(package, "a package")), path, line)
                    questions.append(FIXED_SERVER)
                elif name in params:
                    return Evidence("W", chosen_by(label(name, "a parameter")), path, line)
                else:
                    questions.append(set_elsewhere(label(name, "a setting")))
        if questions:
            return ask(questions[0])
        return ask(limits(listed(self.agent.tools[:3]) if self.agent.tools else "its tools"))

    def _configured(self, node: ast.expr, path: str, params: set[str]) -> Evidence | str:
        """``StdioServerParameters(**SERVER)``: from a configuration file, or from the caller."""
        name = root_of(node)
        for value in [node, *self.project.bindings(path).get(name, [])[:3]]:
            words = strings_in(value)
            config = next((f for f in self.project.ctx.files for w in words if w.endswith("mcp.json") and f.endswith(w.lstrip("./"))), "")
            if not config:
                continue
            text = self.project.ctx.files[config]
            parsed = as_dict(parse_config(config, text))
            servers = as_dict(parsed.get("mcpServers") or parsed.get("servers"))
            chosen = [as_dict(server) for key, server in servers.items() if key in words] or [as_dict(server) for server in servers.values()]
            for server in chosen:
                package = floating_package(server)
                if package:
                    line = text.count("\n", 0, max(0, text.find(package))) + 1
                    return Evidence("W", newest(label(package, "a package")), config, line)
            return FIXED_SERVER
        if name in params:
            return Evidence("W", chosen_by(label(name, "a parameter")), path, getattr(node, "lineno", 1))
        return set_elsewhere(label(name, "a setting"))


# ─── Small readers ──────────────────────────────────────────────────────


def _settings(made: ast.AST | None, names: tuple[str, ...]) -> list[str]:
    """Which of these settings a call switches on."""
    return [str(k.arg) for k in (made.keywords if isinstance(made, ast.Call) else ()) if k.arg in names and not _is_off(k.value)]


def _servers(call: ast.Call) -> Iterator[tuple[ast.expr, ast.expr | None, int]]:
    """``(command, arguments, line)`` for each MCP server a call describes."""
    starts = last_of(_callee(call.func)) in _MCP_STARTS
    command = keyword_of(call, "command") if starts else None
    if command is not None:
        yield command, keyword_of(call, "args"), call.lineno
        return
    if starts or any(k.arg in ("mcp_servers", "connections") for k in call.keywords) or last_of(_callee(call.func)) == "MultiServerMCPClient":
        for node in walk(call):
            if isinstance(node, ast.Dict):
                entry = {k.value: v for k, v in zip(node.keys, node.values, strict=True) if isinstance(k, ast.Constant)}
                if "command" in entry:
                    yield entry["command"], entry.get("args"), node.lineno


def _runs_tests(call: ast.Call) -> bool:
    name = _callee(call.func)
    if name == "pytest.main":
        return True
    return (name.startswith("subprocess.") or name == "os.system") and bool(call.args) and bool(_TEST_RUN_RE.match(" ".join(strings_in(call.args[0])[:6])))


def _writes_files(unit: Unit) -> bool:
    for call in unit.calls:
        name = _callee(call.func)
        if last_of(name) in ("write_text", "write_bytes") or (name == "open" and len(call.args) > 1 and set("".join(strings_in(call.args[1]))) & set("wa")):
            return True
    return False


def _refuses(unit: Unit) -> bool:
    """A function that stops on a condition about what it was given."""
    names = {p.arg for p in unit.params}
    return any(
        isinstance(node, ast.If) and any(isinstance(n, ast.Name) and n.id in names for n in walk(node.test))
        and any(isinstance(n, ast.Raise) for part in node.body for n in walk(part))
        for node in unit.nodes
    )


# ─── All paths ──────────────────────────────────────────────────────────


def read_python(ctx: AnalyzerContext, model_files: frozenset[str]) -> Reading:
    """One path per way in and agent. An agent that only another agent starts belongs to that path."""
    project = Project(ctx)
    finder, ways = Finder(project, model_files), WaysIn(project)
    finder.find()
    flow = TextFlow(project, ways)
    agents: dict[str, Agent] = {}
    for site in finder.sites:
        if site.agent not in agents:
            agents[site.agent] = Agent(project, site)
    handed_over = {agent for one in agents.values() for agent in one.returned()}
    acting = [
        site for site in finder.sites
        if agents[site.agent].picks_what_runs() and not (site.call is site.maker and site.agent in handed_over)
    ]
    flow.runs = {id(site.call): site.agent for site in acting}
    by_unit: dict[int, set[str]] = {}
    for site in acting:
        by_unit.setdefault(id(site.unit), set()).add(site.agent)
    flow.run_by = {unit: next(iter(who)) for unit, who in by_unit.items() if len(who) == 1}
    inside = {id(unit) for site in acting for unit in agents[site.agent].tool_units}

    ways_to: dict[tuple[str, str, str], tuple[Site, Chain]] = {}
    received: dict[int, set[str]] = {}  # function → agents that are given another agent's answer in it
    for site in acting:
        for chain in ways.chains(site):
            entry = chain[0][0]
            if id(entry) not in inside and len(ways_to) < 100_000:
                ways_to.setdefault((entry.path, ways.handler(entry) or entry.shown, site.agent), (site, chain))
        if id(site.unit) not in received:
            runs = [(call, flow.runs[id(call)]) for call in site.unit.calls if id(call) in flow.runs]
            received[id(site.unit)] = {to for _call, _giver, to in handed_on(site.unit.nodes, runs)}
    ordered = sorted(ways_to.items(), key=lambda item: not ways.handler(item[1][1][0][0]))
    others = list(agents.values())
    paths: list[AgentPath] = []
    entered: set[tuple[str, str]] = set()
    skipped = 0
    for (path, name, who), (site, chain) in ordered:
        if (path, name) in entered and who in received.get(id(site.unit), set()):
            skipped += 1  # the next step of an agent that already has this path
            continue
        if len(paths) >= _MAX_READ:
            break
        entered.add((path, name))
        reader = _Reader(flow, agents[who], chain, others if len(others) < 200 else [])
        paths.append(AgentPath(
            path_id=path_id(path, name), entry=name, file_path=path, line=chain[0][0].line, tools=reader.agent.tools[:12],
            metrics={"LC": reader.lc(), "CP": reader.cp(), "AP": reader.ap(), "RH": reader.rh(), "ES": reader.es()}, agent=site.place,
        ))
    return Reading(paths, max(0, len(ordered) - skipped - len(paths)), open_places(finder), finder.known)
