"""Python: what the code on one path shows about each AIVSS metric.

Every value comes with the line that shows it. Text is followed through
assignments and arguments along the path; stores, servers and other agents count
only when a function on the path uses them.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import replace

from scanner.agent_files import parse_config
from scanner.analyzers._agent_code import AGENT_MAKERS, RUNS
from scanner.analyzers._agent_common import as_dict, floating_package, label, listed
from scanner.analyzers._agent_path_model import (
    AGENT_AS_TOOL,
    BRINGS_HISTORY,
    CHAT_GROWS,
    FIXED_SERVER,
    HANDS_OVER,
    JUDGE,
    LATER_TURN,
    ONE_AFTER_ANOTHER,
    ONE_TEAM,
    OTHER_AGENTS,
    OTHER_END,
    OWN_WORD,
    SOUNDS_LIKE_A_CHECK_RE,
    WRITES_AND_READS,
    AgentPath,
    Evidence,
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
    stronger,
    tests_judge,
)
from scanner.analyzers._agent_paths_py import (
    HANDS_OVER_TO,
    TEAMS,
    Chain,
    Project,
    Site,
    Unit,
    chains_to,
    find_sites,
    handler_name,
    is_command_line,
    keyword_of,
    last_of,
    matched_arguments,
    root_of,
    starts_tools,
    strings_in,
    walk,
)
from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._model_access import _HISTORY_WORD_RE, _callee

# ─── Where text comes from ──────────────────────────────────────────────

_WIDGETS = frozenset({"chat_input", "text_input", "text_area", "receive_text", "receive_json"})
_TERMINAL_CALLS = frozenset({"input", "parse_args", "Prompt.ask", "typer.prompt", "click.prompt"})
_REQUEST_PARTS = frozenset({"json", "form", "args", "values", "data", "POST", "GET", "body", "query_params"})
_NOT_TEXT_RE = re.compile(
    r"\b(?:int|float|bool|UUID\w*|date|datetime|Session|AsyncSession|Depends|Security|BackgroundTasks|Response|User|Settings)\b"
)
_NOT_THE_MESSAGE = frozenset({"say", "ack", "ctx", "context", "db", "session", "response", "user", "current_user", "background_tasks"})
_READS_OTHERS_RE = re.compile(
    r"(?:read|get|fetch|search|list|load|scrape|crawl|browse|open)_?(?:\w{1,30}_)?(?:inbox|e?mails?|tickets?|issues?|comments?|reviews?|web"
    r"|web_?pages?|pages?|urls?|site|website|attachments?|pull_requests?|news|tweets?|posts?)",
    re.IGNORECASE,
)
# `load_report(key)`: what comes back is what was stored, not what the caller typed.
_LOOKUP_RE = re.compile(r"(?:get|find|load|fetch|select|query|lookup|retrieve|search|similarity_search|read|open|exists|count|delete)(?:_\w{1,60})?")
_HTTP_RE = re.compile(r"requests|httpx|http|session|client|aiohttp|urllib|web", re.IGNORECASE)
_INDEX_READS = frozenset({
    "similarity_search", "similarity_search_with_score", "get_relevant_documents", "aget_relevant_documents", "as_retriever", "retrieve",
})
_WEB_TOOLS_RE = re.compile(
    r"(?:Web(?:Search|Fetch)|Tavily|Serper|DuckDuckGo|Brave|Exa|ScrapeWebsite|Firecrawl|Browser|web_(?:search|fetch)|google_search)\w{0,60}"
)

# ─── What keeps text for later ──────────────────────────────────────────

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
_MEMORY_TABLE = r"(\w{0,40}(?:memor|note|message|histor|conversation|fact|summar|preference)\w{0,40})"
_INSERT_RE = re.compile(r"\b(?:INSERT\s+INTO|UPDATE)\s+[\"`]?" + _MEMORY_TABLE, re.IGNORECASE)
_SELECT_RE = re.compile(r"\bFROM\s+[\"`]?" + _MEMORY_TABLE, re.IGNORECASE)

_A2A = frozenset({"A2AClient", "A2ACardResolver", "RemoteA2aAgent", "A2AAgent"})
_TEST_RUN_RE = re.compile(
    r"(?:python3? -m )?(?:pytest|tox|nox|jest|vitest|unittest|ruff|mypy|rspec|(?:npm|yarn|pnpm)(?: run)? test|(?:go|cargo|dotnet) test|make (?:test|check))\b"
)
_CHANGES_FILES_RE = re.compile(r"write|edit|patch|create_file|save_file|shell|bash|exec|run_command|terminal", re.IGNORECASE)
_ACTS_RE = re.compile(
    r"(?:subprocess\.\w+|os\.system|(?:\w+\.)*(?:commit|push|merge|execute|deploy\w*|release\w*|publish\w*|send\w*|delete\w*|approve\w*|transfer\w*"
    r"|pay\w*|post|put))"
)
_MCP_STARTS = frozenset({"StdioServerParameters", "MCPServerStdio", "StdioConnection", "StdioConnectionParams"})
_ACTS_THROUGH = frozenset({
    "tools", "toolsets", "builtin_tools", "mcp_servers", "mcp_config", "capabilities", "agents", "additional_authorized_imports",
}) | HANDS_OVER_TO


class _Reader:
    """One path and what its code shows."""

    def __init__(self, project: Project, site: Site, chain: Chain) -> None:
        self.project, self.site, self.chain = project, site, chain
        self.on_path = [unit for unit, _call in chain]
        self.names: list[str] = []  # tools by name
        self.tool_units: list[Unit] = []
        self.ready_made: list[str] = []  # tools somebody else wrote: `WebSearchTool`
        self._find_tools()
        self.tools = sorted({label(name, "a tool") for name in self.names})
        self.reach = self._reach()
        self.text = self._text()

    # ── the agent's tools ──

    def _find_tools(self) -> None:
        here = self.site.unit.path
        self._take(keyword_of(self.site.call, "tools"), here)
        maker, home = self.site.maker, self.site.maker_path
        if maker is not None:
            self._take(keyword_of(maker, "tools"), home)
            if maker.args[1:]:  # create_react_agent(model, tools)
                self._take(maker.args[1], home)
            for member, where in self._members():
                self._take(keyword_of(member, "tools"), where)
            if last_of(_callee(maker.func)) == "compile":  # a graph gives its tools to `ToolNode(...)` or `bind_tools(...)`
                for unit in self.project.units(home):
                    for call in unit.calls:
                        if last_of(_callee(call.func)) in ("ToolNode", "bind_tools") and call.args:
                            self._take(call.args[0], home)
            bound = {name.split(".")[0] for name, values in self.project.bindings(home).items() if any(v is maker for v in values)}
            for unit in self.project.units(home):  # @agent.tool
                for decorator in getattr(unit.node, "decorator_list", ()):
                    owner, _, last = _callee(decorator).rpartition(".")
                    if owner in bound and last in ("tool", "tool_plain"):
                        self._add(unit.name, home)
        for options in self._options():
            self._take(keyword_of(options, "allowed_tools"), here)
        for call in (call for unit in self.site.loop for call in starts_tools(unit)):
            if isinstance(call.func, ast.Subscript) and isinstance(call.func.value, ast.Name):  # HANDLERS = {"run_sql": run_sql}
                for table in self.project.bindings(here).get(call.func.value.id, [])[:3]:
                    for value in table.values if isinstance(table, ast.Dict) else ():
                        if isinstance(value, ast.Name):
                            self._add(value.id, here)
            elif isinstance(call.func, ast.Name) and call.func.id in self.names:
                self._add(call.func.id, here)
        for name in list(self.names):
            self._add(name, here)

    def _members(self) -> list[tuple[ast.Call, str]]:
        """The agents of a team: written in a list, or the methods marked ``@agent``."""
        maker, home = self.site.maker, self.site.maker_path
        if maker is None or last_of(_callee(maker.func)) not in TEAMS:
            return []
        given = keyword_of(maker, "agents", "participants") or (maker.args[0] if maker.args else None)
        if isinstance(given, (ast.List, ast.Tuple)):
            return [made for item in given.elts[:20] if (made := self.project.maker(home, item))]
        marked = [u for u in self.project.units(home) if any(_callee(d) == "agent" for d in getattr(u.node, "decorator_list", ()))]
        return [(call, home) for unit in marked[:20] for call in unit.calls if last_of(_callee(call.func)) in AGENT_MAKERS]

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
            elif "function" in entry:
                self._take(entry["function"], where, depth + 1)
            elif isinstance(kind, ast.Constant):
                self.ready_made.append(str(kind.value))
                self.names.append(str(kind.value))
        elif isinstance(node, ast.Call):
            name_of_call = last_of(_callee(node.func))
            if name_of_call != "as_tool":
                self.ready_made.append(name_of_call)
                self.names.append(name_of_call)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            self.ready_made.append(node.value)
            self.names.append(node.value)
        elif isinstance(node, ast.Name):
            values, home = self.project.bindings(where).get(node.id, []), where
            module, original = self.project.imports(where).get(node.id, ("", ""))
            if not values and original and self.project.file_of(module):
                home = self.project.file_of(module)
                values = self.project.bindings(home).get(original, [])
            written = next((v for v in values if isinstance(v, (ast.List, ast.Tuple, ast.Dict, ast.BinOp))), None)
            if written is not None:
                self._take(written, home, depth + 1)
            elif not values and depth:  # `tools=TOOLS` names a list that was not found, `[book]` names a tool
                self._add(node.id, where)

    def _add(self, name: str, where: str) -> None:
        if name not in self.names:
            self.names.append(name)
        unit = self.project.resolve(where, ast.Name(id=name))
        if unit and unit.name and all(unit is not known for known in self.tool_units):
            self.tool_units.append(unit)

    def _options(self) -> list[ast.Call]:
        """``ClaudeAgentOptions(...)``, written in the call or bound to a name."""
        found: list[ast.Call] = []
        for call in (self.site.call, self.site.maker):
            given = keyword_of(call, "options") if call is not None else None
            if given is None and call is not None and last_of(_callee(call.func)) == "ClaudeSDKClient" and call.args:
                given = call.args[0]
            bound = self.project.bindings(self.site.unit.path).get(given.id, []) if isinstance(given, ast.Name) else []
            found += [v for v in [given, *bound] if isinstance(v, ast.Call)]
        return found

    def picks_what_runs(self) -> bool:
        """An agent object without tools or other agents only writes text. A CodeAgent also runs what it writes."""
        maker = self.site.maker
        if maker is None or self.names or last_of(_callee(maker.func)) in TEAMS | {"CodeAgent", "ClaudeSDKClient", "create_deep_agent"}:
            return True
        return any(
            k.arg is None or (k.arg in _ACTS_THROUGH and not (isinstance(k.value, (ast.List, ast.Tuple)) and not k.value.elts))
            for k in [*maker.keywords, *self.site.call.keywords]
        )

    # ── what the path uses ──

    def _reach(self) -> list[Unit]:
        """The path's own functions, its tools, and what these call within two steps."""
        found: list[Unit] = []
        for unit in [*self.on_path, *self.site.loop, *self.tool_units, *self._steps()]:
            if all(unit is not known for known in found):
                found.append(unit)
        edge = list(found)
        for _ in range(2):
            further: list[Unit] = []
            for unit in edge:
                for call in unit.calls[:300]:
                    target = self.project.target(unit, call)
                    if target and len(found) < 80 and all(target is not known for known in found):
                        found.append(target)
                        further.append(target)
            edge = further
        return found

    def _steps(self) -> list[Unit]:
        """The functions a graph runs: ``graph.add_node("write", write)``."""
        maker, home = self.site.maker, self.site.maker_path
        if maker is None or last_of(_callee(maker.func)) != "compile":
            return []
        given = [
            call.args[-1] for unit in self.project.units(home) for call in unit.calls
            if last_of(_callee(call.func)) == "add_node" and call.args
        ]
        return [step for value in given if (step := self.project.resolve(home, value)) and step.name]

    def _made(self) -> Iterator[tuple[ast.Call, str]]:
        """Calls that make what the path uses: written in its functions, or bound to a name they use."""
        for unit in self.reach:
            for call in unit.calls:
                yield call, unit.path
            bindings = self.project.bindings(unit.path)
            used = {n.id for n in unit.nodes if isinstance(n, ast.Name)} | {n.attr for n in unit.nodes if isinstance(n, ast.Attribute)}
            for name in sorted(used & set(bindings)):
                for value in bindings[name][:3]:
                    for inner in walk(value) if isinstance(value, ast.Call) else ():
                        if isinstance(inner, ast.Call):
                            yield inner, unit.path
        for maker, home in [(self.site.maker, self.site.maker_path), *((o, self.site.unit.path) for o in self._options())]:
            for inner in walk(maker) if maker is not None else ():
                if isinstance(inner, ast.Call):
                    yield inner, home
                elif isinstance(inner, ast.Name):
                    for value in self.project.bindings(home).get(inner.id, [])[:3]:
                        if isinstance(value, ast.Call):
                            yield value, home

    # ── text on its way to the agent ──

    def _source(self, call: ast.Call, unit: Unit) -> Text | None:
        name = _callee(call.func)
        receiver, _, last = name.rpartition(".")
        here = (unit.path, call.lineno)
        if last in _WIDGETS:
            return Text("D", *here, "what people type")
        if name in _TERMINAL_CALLS or last == "parse_args":
            return Text("T", *here, "the terminal")
        address = call.args[0] if call.args else keyword_of(call, "url")
        fixed = isinstance(address, ast.Constant) or (isinstance(address, ast.Name) and address.id.isupper())
        asks_a_server = last in ("get", "request", "fetch", "stream") and bool(receiver) and bool(_HTTP_RE.search(receiver))
        if (asks_a_server or last == "urlopen") and address is not None and not fixed:
            return Text("I", *here, "a page it fetches")
        if last in ("inner_text", "text_content", "inner_html") or (last == "content" and receiver.endswith("page")):
            return Text("I", *here, "a page it opens")
        if _READS_OTHERS_RE.fullmatch(last):
            return Text("I", *here, f"what `{label(last, 'a function')}()` reads")
        if last in _INDEX_READS or (last in ("invoke", "ainvoke") and "retriev" in receiver.lower()):
            return Text("S", *here, "a search over documents")
        return None

    def _kind(self, node: ast.AST, known: dict[str, Text], unit: Unit) -> Text | None:
        """The strongest kind of text in an expression."""
        found: Text | None = None
        for inner in _carried(node):
            text: Text | None = None
            if isinstance(inner, ast.Name):
                text = known.get(inner.id)
            elif isinstance(inner, ast.Call):
                text = self._source(inner, unit)
            if isinstance(inner, ast.Attribute) and root_of(inner) in ("request", "req") and inner.attr in _REQUEST_PARTS:
                text = Text("D", unit.path, inner.lineno, "a request")
            elif isinstance(inner, ast.Attribute) and inner.attr == "argv" and root_of(inner) == "sys":
                text = Text("T", unit.path, inner.lineno, "the terminal")
            if isinstance(inner, (ast.Subscript, ast.Attribute)):
                base = known.get(root_of(inner))
                key = inner.attr if isinstance(inner, ast.Attribute) else inner.slice.value if isinstance(inner.slice, ast.Constant) else ""
                if base and base.kind == "D" and isinstance(key, str) and _HISTORY_WORD_RE.fullmatch(key):
                    text = replace(base, history=True)
            found = stronger(found, text)
        return found

    def _spread(self, unit: Unit, known: dict[str, Text]) -> dict[str, Text]:
        """``known`` names, and every name inside ``unit`` that their text is passed on to."""
        known = dict(known)
        for _ in range(3):
            before = dict(known)
            for node in unit.nodes:
                targets: list[ast.expr] = []
                value: ast.expr | None = None
                if isinstance(node, ast.Assign):
                    targets, value = node.targets, node.value
                elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                    targets, value = [node.target], node.value
                elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                    targets, value = [node.target], node.iter
                elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                    targets, value = [node.optional_vars], node.context_expr
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("append", "extend", "insert") and node.args:
                    targets, value = [node.func.value], node.args[-1]
                text = self._kind(value, known, unit) if value is not None else None
                for target in targets if text else ():
                    for inner in walk(target):
                        if isinstance(inner, ast.Name) and (best := stronger(known.get(inner.id), text)):
                            known[inner.id] = best
            if known == before:
                break
        return known

    def _handed_in(self, unit: Unit) -> dict[str, Text]:
        """What people send to a route, a bot handler or a widget's function."""
        if is_command_line(unit):
            return {p.arg: Text("T", unit.path, unit.line, "the terminal") for p in unit.params}
        if not handler_name(self.project, unit):
            return {}
        out: dict[str, Text] = {}
        arguments = getattr(unit.node, "args", None)
        defaults = dict(zip([p.arg for p in reversed(unit.params)], reversed(getattr(arguments, "defaults", [])), strict=False))
        for param in unit.params:
            default = defaults.get(param.arg)
            provided = isinstance(default, ast.Call) and last_of(_callee(default.func)) in ("Depends", "Security")
            words = " ".join(n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else "" for n in walk(param.annotation)) if param.annotation else ""
            if not provided and not _NOT_TEXT_RE.search(words) and param.arg not in _NOT_THE_MESSAGE:
                out[param.arg] = Text("D", unit.path, unit.line, "a request", bool(_HISTORY_WORD_RE.fullmatch(param.arg)))
        return out

    def _text(self) -> Text | None:
        """The strongest kind of text that reaches the agent along the path."""
        entry = self.chain[0][0]
        known = self._handed_in(entry)
        for (unit, call), (target, _next) in zip(self.chain, self.chain[1:], strict=False):
            known = self._spread(unit, known)
            passed: dict[str, Text] = {}
            for param, value in matched_arguments(target, call):
                text = self._kind(value, known, unit)
                if text:
                    passed[param] = text
            known = passed
        known = self._spread(self.site.unit, known)
        found: Text | None = None
        for value in self.site.given:
            found = stronger(found, self._kind(value, known, self.site.unit))
        if found and found.kind == "D" and found.path == entry.path:
            return replace(found, line=self.chain[0][1].lineno)  # where the entry hands it on
        return found

    # ── LC: does attacker language pick the tools? ──

    def lc(self) -> Evidence:
        checks = self._checks()
        if checks:
            return ask(gate(checks))
        maker = self.site.maker if self.site.maker is not None else self.site.call
        tool: Text | None = None
        for unit in self.tool_units:
            for call in unit.calls:
                source = self._source(call, unit)
                if source and source.kind == "I" and tool is None:
                    tool = source
        web = next((name for name in self.ready_made if _WEB_TOOLS_RE.fullmatch(name)), "")
        if tool is None and web:
            tool = Text("I", self.site.maker_path or self.site.unit.path, maker.lineno, f"what `{label(web, 'a tool')}` finds on the web")
        return control(self.text, tool)

    def _checks(self) -> str:
        """Functions between the model's choice and the tool that see the arguments and can refuse."""
        found: list[str] = []
        for unit in self.site.loop:
            deciding = {id(n) for node in unit.nodes if isinstance(node, ast.If) for n in walk(node.test)}
            for node in unit.nodes:
                if isinstance(node, ast.Expr):
                    deciding.add(id(node.value.value if isinstance(node.value, ast.Await) else node.value))
            for call in starts_tools(unit):
                name = last_of(_callee(call.func))
                target = self.project.target(unit, call)
                is_tool = name in self.names or name == "call_tool"
                decides = id(call) in deciding and SOUNDS_LIKE_A_CHECK_RE.search(name)
                if name and not is_tool and (decides or (target is not None and _refuses(target))):
                    found.append(f"{label(name, 'a function')}()")
        for made in [self.site.call, self.site.maker, *self._options()]:
            found += _asks_first(made)
        for tool in self.tool_units:
            for decorator in getattr(tool.node, "decorator_list", ()):
                found += _asks_first(decorator)
        return listed(found) if found else ""

    # ── CP: does what it writes come back later? ──

    def cp(self) -> Evidence:
        session: Evidence | None = None
        for call, path in self._made():
            parts = _callee(call.func).split(".")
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
        stored = self._stored()
        if stored:
            return stored
        notes = memory_tools(self.tools)
        if notes:
            return notes
        if self.text and self.text.history:
            return Evidence("S", BRINGS_HISTORY, self.text.path, self.text.line)
        return session or self._grows() or ask(LATER_TURN)

    def _stored(self) -> Evidence | None:
        """A file or table that the path both writes and reads."""
        writes: dict[str, tuple[str, int]] = {}
        reads: set[str] = set()
        for unit in self.reach:
            for call in unit.calls:
                last = last_of(_callee(call.func))
                if last in ("write_text", "read_text") and isinstance(call.func, ast.Attribute):
                    store, writing = _store(call.func.value, unit), last == "write_text"
                elif last == "open" and call.args:
                    given = call.args[1] if len(call.args) > 1 else keyword_of(call, "mode")
                    store, writing = _store(call.args[0], unit), bool(given is not None and set("".join(strings_in(given))) & set("wax+"))
                else:
                    continue
                if store and writing:
                    writes.setdefault(store, (unit.path, call.lineno))
                elif store:
                    reads.add(store)
            for node in unit.nodes:
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 5_000:
                    inserted = [m.group(1).lower() for m in _INSERT_RE.finditer(node.value)]
                    for table in inserted:
                        writes.setdefault(f"table {table}", (unit.path, node.lineno))
                    if not inserted:
                        reads |= {f"table {m.group(1).lower()}" for m in _SELECT_RE.finditer(node.value)}
        for store, (path, line) in writes.items():
            if store in reads:
                return Evidence("C", WRITES_AND_READS, path, line)
        return None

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
                    shown = label(root_of(call.func.value), "a list")
                    return Evidence("S", keeps_while_running(shown), unit.path, call.lineno)
            for node in unit.nodes:
                inside = [n for n in walk(node) if isinstance(n, ast.Call)] if isinstance(node, ast.While) else []
                if any(_callee(c.func) == "input" for c in inside) and any(last_of(_callee(c.func)) == "append" for c in inside):
                    return Evidence("S", CHAT_GROWS, unit.path, getattr(node, "lineno", 1))
        return None

    # ── AP: does another agent act on it? ──

    def ap(self) -> Evidence:
        maker, home = self.site.maker, self.site.maker_path
        if maker is not None:
            last = last_of(_callee(maker.func))
            members = keyword_of(maker, "agents")
            if last in TEAMS and (last != "Crew" or self._crew_size(members, home) > 1):
                return Evidence("C", ONE_TEAM, home, maker.lineno)
            for keyword in maker.keywords:
                value = keyword.value
                empty = isinstance(value, ast.Constant) or (isinstance(value, (ast.List, ast.Tuple)) and not value.elts)
                if keyword.arg in HANDS_OVER_TO and not empty:
                    return Evidence("C", HANDS_OVER, home, value.lineno)
                for inner in walk(value) if keyword.arg == "tools" else ():
                    if isinstance(inner, ast.Call) and last_of(_callee(inner.func)) == "as_tool":
                        return Evidence("C", AGENT_AS_TOOL, home, inner.lineno)
        for unit in self.tool_units:
            for call in unit.calls:
                other = self._runs_agent(unit, call)
                if other is not None and other is not maker:
                    return Evidence("C", starts_another(label(unit.name, 'a tool')), unit.path, call.lineno)
        steps = self._steps()
        together = [Unit(home, "", steps[0].node, [], [call for step in steps for call in step.calls])] if steps else []
        for unit in [*self.on_path, *together]:
            started: list[tuple[ast.Call, int]] = []
            for call in unit.calls:
                other = self._runs_agent(unit, call)
                if other is not None and all(other is not known for known, _line in started):
                    started.append((other, call.lineno))
            if len(started) > 1:
                return Evidence("C", ONE_AFTER_ANOTHER, unit.path, started[-1][1])
        if any(part in _A2A for call, _path in self._made() for part in _callee(call.func).split(".")):
            return ask(OTHER_END)
        return ask(OTHER_AGENTS)

    def _crew_size(self, members: ast.expr | None, home: str) -> int:
        """How many agents a crew has; 2 when the code does not say. ``self.agents`` are the methods marked ``@agent``."""
        if isinstance(members, ast.List) and not any(isinstance(item, ast.Starred) for item in members.elts):
            return len(members.elts)
        if isinstance(members, ast.Attribute) and members.attr == "agents":
            return sum(any(_callee(d) == "agent" for d in getattr(unit.node, "decorator_list", ())) for unit in self.project.units(home))
        return 2

    def _runs_agent(self, unit: Unit, call: ast.Call) -> ast.Call | None:
        if not (isinstance(call.func, ast.Attribute) and call.func.attr in RUNS):
            return None
        for value in (call.func.value, *call.args[:1]):
            made = self.project.maker(unit.path, value)
            if made:
                return made[0]
        return None

    # ── RH: can it change what judges it? ──

    def rh(self) -> Evidence:
        for unit in self.on_path:
            answers = {
                target.id for node in unit.nodes if isinstance(node, ast.Assign) and self._asks_agent(node.value, unit)
                for target in node.targets if isinstance(target, ast.Name)
            }
            for node in unit.nodes:
                if not isinstance(node, ast.If) or not strings_in(node.test):
                    continue
                says = self._asks_agent(node.test, unit) or any(isinstance(n, ast.Name) and n.id in answers for n in walk(node.test))
                acts = any(isinstance(n, ast.Call) and _ACTS_RE.fullmatch(_callee(n.func)) for part in node.body for n in walk(part))
                if says and acts and not starts_tools(unit):
                    return Evidence("P", OWN_WORD, unit.path, node.lineno)
        writers = {t for t in self.tools if _CHANGES_FILES_RE.search(t)} | {label(u.name, "a tool") for u in self.tool_units if _writes_files(u)}
        for unit in self.reach:
            for call in unit.calls:
                if writers and _runs_tests(call):
                    return Evidence("P", tests_judge(writers), unit.path, call.lineno)
        return ask(JUDGE)

    def _asks_agent(self, node: ast.AST, unit: Unit) -> bool:
        """Whether an expression holds the agent's answer."""
        for inner in walk(node):
            if inner is self.site.call:
                return True
            if isinstance(inner, ast.Call):
                target = self.project.target(unit, inner)
                if target is not None and any(target is known for known in self.on_path[1:]):
                    return True
        return False

    # ── ES: how tightly are its tools bound? ──

    def es(self) -> Evidence:
        questions: list[str] = []
        params = {p.arg for unit in self.on_path for p in unit.params}
        for call, path in self._made():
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
        return ask(limits(listed(self.tools[:3]) if self.tools else "its tools"))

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


def _carried(node: ast.AST) -> Iterator[ast.AST]:
    """The parts of an expression whose text ends up in its value: not the key of a lookup."""
    pending = [node]
    for _ in range(600):
        if not pending:
            return
        inner = pending.pop(0)
        yield inner
        if isinstance(inner, ast.Call) and _LOOKUP_RE.fullmatch(last_of(_callee(inner.func))):
            pending.append(inner.func)
        else:
            pending += ast.iter_child_nodes(inner)


def _asks_first(made: ast.AST | None) -> list[str]:
    """Settings that put a check or a person before a tool call."""
    names = ("can_use_tool", "tool_input_guardrails", "interrupt_before", "interrupt_on", "needs_approval", "requires_approval")
    return [
        str(k.arg) for k in (made.keywords if isinstance(made, ast.Call) else ())
        if k.arg in names and not (isinstance(k.value, ast.Constant) and not k.value.value)
    ]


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


def _store(node: ast.AST, unit: Unit) -> str:
    """A fixed place text can be kept in: a constant name or path, never one that is passed in."""
    if isinstance(node, ast.Name):
        return "" if node.id in {p.arg for p in unit.params} else f"name {node.id}"
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return f"file {node.value}"
    if isinstance(node, ast.Call) and last_of(_callee(node.func)) == "Path" and node.args:
        return _store(node.args[0], unit)
    return ""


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


def python_paths(ctx: AnalyzerContext) -> tuple[list[AgentPath], set[str]]:
    """One path per place where a run starts, and the files whose model calls turned out to be no agent."""
    project = Project(ctx)
    sites, settled = find_sites(project)
    readers = [_Reader(project, site, chain) for site in sites for chain in chains_to(project, site)[:200]]
    inside = {id(unit) for reader in readers for unit in reader.tool_units}
    paths: dict[tuple[str, str], AgentPath] = {}
    for reader in readers:
        entry = reader.chain[0][0]
        name = handler_name(project, entry) or entry.shown
        if not reader.picks_what_runs():
            settled |= {reader.site.unit.path, reader.site.maker_path}
            continue
        if id(entry) in inside or (entry.path, name) in paths:
            continue  # an agent only another agent starts belongs to that path; one start is one path
        paths[entry.path, name] = AgentPath(
            path_id=path_id(entry.path, name),
            entry=name, file_path=entry.path, line=entry.line, tools=reader.tools[:12],
            metrics={"LC": reader.lc(), "CP": reader.cp(), "AP": reader.ap(), "RH": reader.rh(), "ES": reader.es()},
        )
    return list(paths.values()), settled
