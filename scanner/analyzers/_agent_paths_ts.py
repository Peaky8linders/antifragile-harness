"""TypeScript and JavaScript: where agents run, and what looks like one but cannot be followed.

An agent is a call that gives a model tools and code that starts the tool it
asked for, an agent object of a library, or a model's words run as they are.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from scanner.analyzers._agent_path_model import Place, ways_in
from scanner.analyzers._agent_paths_py import _ROUTES_RE
from scanner.analyzers._agent_project_py import _ONLY_KEEPS_RE
from scanner.analyzers._agent_project_ts import TYPES, Project, Site, Span, Unit, names_between
from scanner.analyzers._model_access import _JS_MODEL_CALL_RE

_WORTH_READING_RE = re.compile(
    r"\b(?:generateText|streamText|generateObject|ToolNode|\w{0,40}Agent|claude-agent-sdk|claude-code"
    r"|tool_calls|tool_use|toolUse|functionCalls?|function_call|callTool|toolRunner|runTools|getAgent)\b"
)
_AGENT_LIBRARY_RE = re.compile(
    r"(?:@openai/agents|@mastra/|@voltagent/|@google/adk|@strands-agents/|@langchain/|langchain|deepagents|beeai-framework|ai$|@ai-sdk/|llamaindex|@llamaindex/)"
)
_CLAUDE_SDK = frozenset({"@anthropic-ai/claude-agent-sdk", "@anthropic-ai/claude-code"})
_MAKER_NAME_RE = re.compile(r"\w{0,40}Agent|AgentExecutor|ToolNode|create\w{0,30}Agent")
_MAKER_RE = re.compile(
    rf"(?<![\w$.])(?:new\s+((?:[\w$]{{1,40}}\s*\.\s*)?[\w$]{{1,60}})|((?:[\w$]{{1,40}}\s*\.\s*)?[\w$]{{1,60}}))\s*{TYPES}(\()"
)
_SDK_CALL_RE = re.compile(rf"(?<![\w$])(?:generateText|streamText)\s*{TYPES}(\()|\.\s*(?:toolRunner|runTools)\s*{TYPES}(\()")
_ASKS_RE = re.compile(rf"(?:{_JS_MODEL_CALL_RE.pattern}|\.\s*createChatCompletion\s*\()")
_SERVES_RE = re.compile(r"(?<![\w$.])(?:createAgentUIStreamResponse|createAgentUIStream|pipeAgentUIStreamToResponse)\s*(\()")
_RUNS_IT_RE = re.compile(
    r"(?<![\w$.])((?:this\s*\.\s*)?[A-Za-z_$][\w$]{0,60})\s*\.\s*(?:generate|stream|invoke|run|generateText|streamText|generateLegacy|streamLegacy|call)"
    rf"\s*{TYPES}(\()"
)
_RUN_FUNCTION_RE = re.compile(rf"(?<![\w$])(?:run|query)\s*{TYPES}(\()")
_REGISTRY_RE = re.compile(r"\bgetAgent(?:ById)?\s*\(\s*['\"`]([\w$-]{1,60})['\"`]")
_NAMES_A_TOOL_RE = re.compile(r"\b(?:tool_calls|tool_use|toolUse|toolCalls|functionCalls?|function_call|callTool)\b")
_X = r"[\w$.?!]{1,80}"
# `runTool(block.name, block.input)`: group 1 is the function. Others: a lookup, a branch or a protocol call by the name the model gave.
STARTS_TOOL_RE = re.compile(r"(?<![\w$.])([\w$]{1,60}(?:\s*\.\s*[\w$]{1,60}){0,3})\s*\(\s*[^();]{0,80}\.name\s*!?\s*,")
_PICKS_RE = re.compile(
    rf"\[\s*{_X}\.name\s*!?\s*\]|\.\s*get\s*\(\s*{_X}\.name\s*!?\s*\)|\bswitch\s*\(\s*{_X}\.name\s*\)|\.name\s*===?\s*['\"`]|\.\s*callTool\s*\("
)
_TAKES_NAME_RE = re.compile(r"\{[^{}]{0,80}\bname\b[^{}]{0,80}\}\s*=\s*[\w$]")
_BY_NAME_RE = re.compile(r"\[\s*name\s*\]")
_RUNS_TEXT_RE = re.compile(
    r"(?:(?<![\w$.])(?:exec|execSync|eval|spawn|spawnSync|execa|execaCommand|new\s+Function|vm\s*\.\s*run\w{0,30})"
    r"|\b(?:db|sql|pool|client|conn|connection|prisma|knex|database)\s*\.\s*(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe))\s*\(\s*([A-Za-z_$][\w$]{0,60})\s*(?:[.\[][^,()]{0,60})?[,)]"
    r"|\[\s*([A-Za-z_$][\w$]{0,60})\s*(?:\.\s*[\w$]{1,60}\s*)?\]\s*\("
)
_BRANCH_RE = re.compile(r"\b(switch|if)\s*\(\s*([A-Za-z_$][\w$]{0,60})\s*(?:\.\s*([\w$]{1,60})\s*)?(?:\)|===?\s*['\"`])")
_HOSTED_RE = re.compile(r"\btype\s*:\s*['\"`](?:web_search|web_fetch|code_execution|code_interpreter|file_search|mcp|google_search|url_context)|\bgoogleSearch\b")
_FORCED_RE = re.compile(r"\{[^{}]{0,200}\b(?:name|toolName|function)\s*:")
_NOTHING_RE = re.compile(r"\{\s*\}|\[\s*\]|undefined|null")
_TEXT_FIELDS = ("messages", "uiMessages", "prompt", "input", "contents", "system", "instructions", "message")
_TOOL_FIELDS = ("tools", "functions", "allowedTools", "toolkits")
_MAX_SITES = 60  # per file


class Finder:
    """Every place in the project where an agent runs, and what looks like one but cannot be followed."""

    def __init__(self, project: Project, model_files: frozenset[str]) -> None:
        self.project, self.model_files = project, model_files
        self.sites: list[Site] = []
        self.known: set[str] = set()  # files whose agents, or whose lack of one, are settled
        self.open: list[Place] = []
        self._run: set[Span] = set()  # makers that some code runs
        self._below: set[Span] = set()  # makers that another agent hands over to
        self._maker_names_of: dict[str, set[str]] = {}
        self._unclear: list[tuple[Unit, Place]] = []  # options that were not found may name tools

    def find(self) -> None:
        contents = self.project.contents
        worth = [p for p, content in contents.items() if p in self.model_files or _WORTH_READING_RE.search(content)]
        for path in worth:
            self._read_calls(path)
        loose = [*self._unclear, *(place for path in worth for place in self._read_loops(path))]
        makers = [maker for path in worth for maker in self._makers(path)]
        for path in contents if makers else ():
            if path in worth or _RUNS_IT_RE.search(contents[path]) or "run" in contents[path] or _SERVES_RE.search(contents[path]):
                self._read_runs(path)
        for maker in makers:
            self.known.add(maker.path)
            for key, value in self._object(maker).items():
                if key in ("handoffs", "agents", "subAgents", "tools"):
                    for behind in self.project.follow([value], 1)[1:]:
                        other = self.maker_in(behind)
                        if other and other != maker:
                            self._below.add(other)
        for maker in makers:
            if maker not in self._run | self._below:
                self.sites.append(self.agent_at(maker))
        explained = {id(site.unit) for site in self.sites}
        first: dict[str, Place] = {}
        for unit, place in loose:
            if id(unit) not in explained and (place.path not in first or place < first[place.path]):
                first[place.path] = place
        self.open = list(first.values())

    # ── What a call is given ──

    def _object(self, call: Span) -> dict[str, Span]:
        """The fields of a call's first argument that is an object."""
        for start, end in self.project.get(call.path).arguments(call.start)[:3]:
            fields = self.project.fields_of(Span(call.path, start, end))
            if fields:
                return fields
        return {}

    def _tools(self, fields: dict[str, Span]) -> list[Span]:
        """What an object names as tools, also in ``options`` (Claude Agent SDK) and ``config`` (Gemini)."""
        found = [fields[key] for key in _TOOL_FIELDS if key in fields]
        for key in ("options", "config"):
            inner = self.project.fields_of(fields[key]) if key in fields else {}
            found += [inner[name] for name in _TOOL_FIELDS if name in inner]
        return [span for span in found if not _NOTHING_RE.fullmatch(self.project.code(span).strip())]

    def _forced(self, fields: dict[str, Span]) -> bool:
        """``tool_choice: { type: 'tool', name: 'invoice' }``: the tool only gives the answer its shape."""
        choice = fields.get("tool_choice") or fields.get("toolChoice")
        if choice is None:
            return False
        inner = self.project.fields_of(choice)
        return any(key in inner for key in ("name", "toolName", "function")) or bool(_FORCED_RE.match(self.project.code(choice).strip()))

    def _given(self, argument: Span) -> list[Span]:
        """The text in an argument: its text fields when it is an object, otherwise all of it."""
        fields = self.project.fields_of(argument)
        named = [fields[key] for key in _TEXT_FIELDS if key in fields]
        return named or [argument]

    def _site(self, unit: Unit, call: Span, given: list[Span], made: Span, kind: str = "") -> Site:
        fields = self._object(made)
        tools = self._tools(fields)
        source = self.project.get(made.path)
        if re.search(r"\bToolNode\s*$", source.code[max(0, made.start - 40):made.start]):
            tools += [Span(made.path, start, end) for start, end in source.arguments(made.start)[:1]]  # `new ToolNode(tools)`
        if kind == "agent":
            agent: tuple = (made.path, made.start)
        elif kind == "loop":
            agent = (unit.path, id(unit))
        else:  # `if (stream) return streamText({ tools })`, `return generateText({ tools })`: one agent
            agent = (unit.path, id(unit), "|".join(" ".join(self.project.code(tool).split())[:400] for tool in tools))
        return Site(unit, call, given, made, tools, kind, agent)

    def agent_at(self, maker: Span) -> Site:
        """An agent that is made but not run by itself."""
        return self._site(Unit(maker.path, None, self.project.line(maker)), maker, [], maker, "agent")

    def _call(self, path: str, opener: int) -> Span:
        return Span(path, opener, self.project.get(path).file.close(opener))

    # ── Calls of an SDK that runs the tools itself ──

    def _read_calls(self, path: str) -> None:
        source, project = self.project.get(path), self.project
        for match in _first(_SDK_CALL_RE.finditer(source.code)):
            call = self._call(path, match.start(1) if match.group(1) else match.start(2))
            arguments = source.arguments(call.start)
            fields = self._object(call)
            unit = project.unit_at(path, call.start)
            if self._forced(fields):
                self.known.add(path)
            elif arguments and self._tools(fields):
                self.sites.append(self._site(unit, call, self._given(Span(path, *arguments[0])), call))
            elif "..." in fields and not self._callers_give_no_tools(unit, fields["..."]):
                self._unclear.append((unit, Place(path, project.line(call))))
        if project.library_of(path, "query") in _CLAUDE_SDK:
            for match in _first(_RUN_FUNCTION_RE.finditer(source.code)):
                call = self._call(path, match.start(1))
                arguments = source.arguments(call.start)
                if source.code.startswith("query", match.start()) and arguments:
                    self.sites.append(self._site(project.unit_at(path, call.start), call, self._given(Span(path, *arguments[0])), call, "claude"))

    def _callers_give_no_tools(self, unit: Unit, options: Span) -> bool:
        """``gen(opts)`` passes its options on: every caller has to be seen, and none may name tools."""
        name = self.project.code(options).strip()
        position = next((n for n, names in enumerate(unit.function.params) if name in names), -1) if unit.function else -1
        calls = self.project.callers(unit) if position >= 0 else []
        for _caller, call in calls:
            arguments = self.project.get(call.path).arguments(call.start)
            fields = self.project.fields_of(Span(call.path, *arguments[position])) if len(arguments) > position else {}
            if not fields or "..." in fields or self._tools(fields):
                return False
        return bool(calls)

    # ── Loops written by hand ──

    def _read_loops(self, path: str) -> list[tuple[Unit, Place]]:
        """Adds the loops of a file; returns what looks like a part of one."""
        source, project = self.project.get(path), self.project
        loose: list[tuple[Unit, Place]] = []
        asked: dict[int, tuple[Unit, list[Span]]] = {}
        for match in _first(_ASKS_RE.finditer(source.code)):
            if re.match(r"(?:generateText|streamText)\b", match.group(0)):
                continue
            unit = project.unit_at(path, match.end() - 1)
            asked.setdefault(id(unit), (unit, []))[1].append(self._call(path, match.end() - 1))
        for match in _first(re.finditer(r"(?<![\w$])(?:generateText|streamText|generateObject|streamObject)\s*(\()", source.code)):
            unit = project.unit_at(path, match.start(1))
            asked.setdefault(id(unit), (unit, []))[1].append(self._call(path, match.start(1)))
        parts_of_loops: set[Span] = set()
        for unit, calls in asked.values():
            body = unit.body or Span(path, 0, len(source.code))
            parts = [body, *(s for s in project.follow([body], 1)[1:] if unit.function)]
            with_tools = [(call, fields) for call in calls if self._tools(fields := self._object(call))]
            sdk = any(site.unit is unit for site in self.sites)
            loops = [part for part in parts if self._dispatches(part)]
            given = [span for call in calls for start, end in source.arguments(call.start)[:1] for span in self._given(Span(path, start, end))]
            if with_tools and all(self._forced(fields) for _call, fields in with_tools):
                self.known.add(path)
                parts_of_loops |= set(loops)
            elif loops and not sdk:
                call = with_tools[0][0] if with_tools else calls[0]
                self.sites.append(self._site(unit, call, given, call, "loop"))
                parts_of_loops |= set(loops)
            elif with_tools and not sdk and any(_HOSTED_RE.search(self.project.get(t.path).text, t.start, t.end) for _c, f in with_tools for t in self._tools(f)):
                self.sites.append(self._site(unit, with_tools[0][0], given, with_tools[0][0]))  # the provider runs the tool the model picks
            elif with_tools and not sdk:
                loose.append((unit, Place(path, project.line(with_tools[0][0]))))
            elif not sdk and unit.function:
                self._read_answer(unit, calls, given, loose)
        for function in source.file.functions if _NAMES_A_TOOL_RE.search(source.text) and self.model_files else ():
            span = Span(path, *function.body)
            if (function.name or function.params_span[0] in source.handlers) and span not in parts_of_loops and self._dispatches(span):
                unit = project.unit(path, function)
                loose.append((unit, Place(path, project.line(span))))
        return loose

    def _dispatches(self, span: Span) -> bool:
        """Whether a piece of code starts the tool a model asked for."""
        source = self.project.get(span.path)
        if not _NAMES_A_TOOL_RE.search(source.text, span.start, span.end):
            return False
        if _PICKS_RE.search(source.code, span.start, span.end):
            return True
        if _TAKES_NAME_RE.search(source.code, span.start, span.end) and _BY_NAME_RE.search(source.code, span.start, span.end):
            return True  # `const { name } = call; handlers[name](...)`
        return any(not _ONLY_KEEPS_RE.fullmatch(m.group(1).split(".")[-1].strip()) for m in STARTS_TOOL_RE.finditer(source.code, span.start, span.end))

    def _read_answer(self, unit: Unit, calls: list[Span], given: list[Span], loose: list[tuple[Unit, Place]]) -> None:
        """A model's words that run as they are (``exec(text)``), or that pick a branch (``switch (object.action)``)."""
        source, body = self.project.get(unit.path), unit.body
        if body is None:
            return
        held: set[str] = set()
        values = names_between(source, body.start, body.end)
        for _ in range(2):
            for _position, start, name in values:
                end = source.end_of(start)
                if any(start <= call.start < end for call in calls) or any(n in held for n, _at in self.project.names_in(Span(unit.path, start, end))):
                    held.add(name)
        for match in _RUNS_TEXT_RE.finditer(source.code, body.start, body.end):
            if (match.group(1) or match.group(2)) in held:
                self.sites.append(self._site(unit, calls[0], given, calls[0], "loop"))
                return
        branches = [
            m for m in _BRANCH_RE.finditer(source.code, body.start, body.end)
            if m.group(2) in held and _ROUTES_RE.search(m.group(3) or m.group(2)) and (m.group(1) == "switch" or not m.group(0).endswith(")"))
        ]
        if len(branches) > 1 or any(m.group(1) == "switch" for m in branches):
            loose.append((unit, Place(unit.path, source.line_of(branches[0].start()))))

    # ── Agent objects of a library ──

    def _makers(self, path: str) -> Iterator[Span]:
        """``new Agent({...})`` of an agent library: the span of its arguments."""
        yield from self._made_between(path, 0, len(self.project.get(path).code))

    def _made_between(self, path: str, start: int, end: int) -> Iterator[Span]:
        source = self.project.get(path)
        names = self._maker_names(path)
        for match in _MAKER_RE.finditer(source.code, start, end) if names else ():
            name = "".join((match.group(1) or match.group(2)).split())
            if name in names or (match.group(2) and name.endswith(".create") and name[:-7] in names):
                yield self._call(path, match.start(3))

    def _maker_names(self, path: str) -> set[str]:
        """What this file calls the agents of a library: ``Agent``, ``OAgent`` for an alias, ``agents.Agent`` for a namespace."""
        if path not in self._maker_names_of:
            source, names = self.project.get(path), set()
            for local in source.imports:
                library, original = self.project.origin(path, local)
                if _AGENT_LIBRARY_RE.match(library):
                    if _MAKER_NAME_RE.fullmatch(original):
                        names.add(local)
                    elif original == "*":
                        names |= {f"{local}.{m}" for m in set(re.findall(rf"\b{re.escape(local)}\s*\.\s*([\w$]{{1,60}})", source.code)) if _MAKER_NAME_RE.fullmatch(m)}
            self._maker_names_of[path] = names
        return self._maker_names_of[path]

    def maker_in(self, span: Span, hops: int = 0) -> Span | None:
        """The agent a value holds: ``new Agent(...)``, ``mastra.getAgent('x')``, ``buildAgent()``."""
        source = self.project.get(span.path)
        made = next(self._made_between(span.path, span.start, min(span.end, span.start + 4_000)), None)
        if made:
            return made
        registered = _REGISTRY_RE.search(source.text, span.start, min(span.end, span.start + 400))
        for path, content in self.project.contents.items() if registered else ():
            if registered and registered.group(1) in content:
                for value in self.project.value_of(path, registered.group(1)):
                    found = self.maker_in(value, 3)
                    if found:
                        return found
        if hops < 3 and span.end - span.start < 1_500:  # `const agent = buildAgent(env)`, `const app = graph.compile()`
            for name, at in self.project.names_in(span)[:12 if hops else 4]:
                for value in self.project.value_of(span.path, name, at):
                    found = self.maker_in(value, hops + 1)
                    if found:
                        return found
        return None

    def _read_runs(self, path: str) -> None:
        """``run(agent, q)``, ``agent.generate(q)`` and ``createAgentUIStreamResponse({ agent })`` where the name leads to an agent."""
        source, project = self.project.get(path), self.project
        found: list[tuple[int, str, int, int]] = []  # call, name, where the name is, argument with the text
        for match in _RUNS_IT_RE.finditer(source.code):
            found.append((match.start(2), re.sub(r"^this\s*\.\s*", "", match.group(1)), match.start(1), 0))
        aliases = [local for local in source.imports if local not in ("run", "query") and project.origin(path, local)[1] == "run"]
        openers = [match.start(1) for match in _RUN_FUNCTION_RE.finditer(source.code)]  # `run(bot, q)`, `runner.run(bot, q)`
        for opener in [*openers, *(at for local in aliases for at in source.calls.get(local, []))]:
            arguments = source.arguments(opener)
            word = re.fullmatch(r"\s*(?:this\s*\.\s*)?([A-Za-z_$][\w$]{0,60})\s*", source.code[slice(*arguments[0])]) if arguments else None
            if word:
                found.append((opener, word.group(1), arguments[0][0], 1))
        for match in _SERVES_RE.finditer(source.code):
            fields = self._object(self._call(path, match.start(1)))
            if "agent" in fields:
                found.append((match.start(1), project.code(fields["agent"]).strip(), fields["agent"].start, 0))
        makers: dict[str, Span | None] = {}
        for opener, name, at, number in found[:_MAX_SITES * 4]:
            key = f"{name}@{id(project.unit_at(path, at))}"
            if key not in makers:
                values = project.value_of(path, name, at) or project.injected(path, name)
                makers[key] = next((m for value in values if (m := self.maker_in(value))), None)
            maker = makers[key]
            if maker is None:
                continue
            self._run.add(maker)
            arguments = source.arguments(opener)
            given = self._given(Span(path, *arguments[number])) if len(arguments) > number else []
            self.sites.append(self._site(project.unit_at(path, opener), self._call(path, opener), given, maker, "agent"))


def _first(matches: Iterator[re.Match[str]]) -> Iterator[re.Match[str]]:
    for count, match in enumerate(matches):
        if count > _MAX_SITES:
            return
        yield match


def chains_to(project: Project, site: Site) -> list[list[tuple[Unit, Span]]]:
    return ways_in(site.unit, site.call, project.callers, lambda unit: unit.entry is not None)
