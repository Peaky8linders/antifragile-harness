"""TypeScript and JavaScript: where agents run, what they are made of, and the ways in.

There is no parser here (see ``_js_flow``). A name is followed to its value in
the same file or through an import, and everything an agent uses is found by
following the names in the text that makes it.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field

from scanner.analyzers._agent_common import label
from scanner.analyzers._agent_path_model import product_code, ways_in
from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._js_flow import (
    _KEYWORDS,
    _MAX_SOURCE_CHARS,
    JS_EXTENSIONS,
    _expression_end,
    _File,
    _Function,
    resolve_import,
    split_strings,
    strip_comments,
)
from scanner.analyzers._model_access import _JS_MODEL_CALL_RE

_SITE_WORDS_RE = re.compile(
    r"\b(?:generateText|streamText|ToolNode|new\s+\w{0,40}Agent|create\w{0,30}Agent|claude-agent-sdk|claude-code|tool_calls|tool_use|toolUse|functionCalls?"
    r"|function_call|callTool)\b"
)
_AGENT_LIBRARY_RE = re.compile(
    r"(?:@openai/agents|@mastra/|@voltagent/|@google/adk|@strands-agents/|@langchain/|langchain|deepagents|beeai-framework|ai$|@ai-sdk/|llamaindex|@llamaindex/)"
)
_CLAUDE_SDK = frozenset({"@anthropic-ai/claude-agent-sdk", "@anthropic-ai/claude-code"})
_TYPES = r"(?:<[^<>(){};]{0,80}>\s*)?"
_MAKER_RE = re.compile(rf"(?<![\w$.])(?:new\s+(\w{{0,40}}Agent|AgentExecutor|ToolNode)|(create\w{{0,30}}Agent))\s*{_TYPES}(\()")
_SDK_CALL_RE = re.compile(rf"(?<![\w$])(?:generateText|streamText)\s*{_TYPES}(\()")
_RUNS_IT_RE = re.compile(
    rf"(?<![\w$.])((?:this\s*\.\s*)?[A-Za-z_$][\w$]{{0,60}})\s*\.\s*(?:generate|stream|invoke|run|generateText|streamText|generateLegacy|streamLegacy|call)\s*{_TYPES}(\()"
)
_RUN_FUNCTION_RE = re.compile(rf"(?<![\w$.])(?:run|query)\s*{_TYPES}(\()")
_REGISTRY_RE = re.compile(r"\bgetAgent(?:ById)?\s*\(\s*['\"`]([\w$-]{1,60})['\"`]")
# `handlers[c.function.name](...)`, `runTool(block.name, block.input)`, `client.callTool({ name: ... })`
STARTS_TOOL_RE = re.compile(
    r"\[\s*[\w$.?!]{1,80}\.name\s*\]|(?<![\w$.])([\w$]{1,60}(?:\s*\.\s*[\w$]{1,60}){0,3})\s*\(\s*[^();]{0,80}\.name\s*,[^;]{0,200}?\.(?:input|args|arguments)\b"
    r"|\.\s*callTool\s*\("
)
_NAME_RE = re.compile(r"(?<![\w$.])(?:this\s*\.\s*)?([A-Za-z_$][\w$]{0,60})")
_FORCED_RE = re.compile(r"\{[^{}]{0,200}\b(?:name|toolName|function)\s*:")
_FIELD_KEY_RE = re.compile(r"\s*(?:async\s+|get\s+)?['\"]?([A-Za-z_$][\w$-]{0,80})['\"]?\s*(\?\s*:|:|\(|$|=)")
_TEXT_FIELDS = ("messages", "prompt", "input", "contents", "system", "instructions", "message")

_IMPORT_RE = re.compile(r"\bimport\s+([^;'\"]{1,1000}?)\s*\bfrom\s*['\"]([^'\"\n]{1,200})['\"]")
_REQUIRE_RE = re.compile(
    r"\b(?:const|let|var)\s+(\{[^{}]{0,500}\}|[A-Za-z_$][\w$]{0,60})\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*['\"]([^'\"\n]{1,200})['\"]"
)
_REEXPORT_RE = re.compile(r"\bexport\s*(\{[^{}]{0,1000}\}|\*)\s*from\s*['\"]([^'\"\n]{1,200})['\"]")
_DEFAULT_RE = re.compile(r"\bexport\s+default\s+(?:async\s+)?")
_ALIAS_RE = re.compile(r"^(?:@/|~/|\$lib/|src/)")

_FILE_ROUTE_RE = re.compile(r"(?:^|/)(?:app|routes)/((?:[^/]+/)*)(?:route|\+server)\.[cm]?[jt]sx?$")
_PAGE_ROUTE_RE = re.compile(r"(?:^|/)pages/(api/.+?)(?:/index)?\.[cm]?[jt]sx?$")
_VERBS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_ROUTED_RE = re.compile(r"(?<![\w$])[\w$]{1,40}\s*\.\s*(get|post|put|patch|delete|all)\s*(\()\s*['\"`](/[^'\"`\s]{0,120})['\"`]\s*,")
_EVENT_RE = re.compile(
    r"(?:\b(?:app|bot|slack|slackApp)\s*\.\s*(?:message|event|command|hears|action)"
    r"|\b[\w$]{1,40}\s*\.\s*on\s*\(\s*['\"](?:message\w{0,20}|text|chat\w{0,20}|app_mention|interactionCreate)['\"]\s*,|\.\s*(?:mutation|query|subscription))\s*(\(?)"
)
_WRAPPED_RE = re.compile(r"\s*[\w$.]{1,60}\s*\(\s*")
_FUNCTION_START_RE = re.compile(r"\s*(?:async\b\s*)?(?:function\b[^(]{0,60})?")
_SERVER_ACTIONS_RE = re.compile(r"\A\s*['\"]use server['\"]")
_ADDRESS_RE = re.compile(r"/[\w/{}\[\]:.*\-]{0,100}")
_MAX_SITES = 60  # per file
_MAX_NAMES = 300  # looked up in one piece of code
_MAX_WORDS = 2_000  # read in one piece of code: more than a long function has
_MAX_PIECES = 120  # pieces of code followed from one path


@dataclass(frozen=True)
class Span:
    """A piece of one file."""

    path: str
    start: int
    end: int

    def holds(self, other: Span) -> bool:
        return self.path == other.path and self.start <= other.start and other.end <= self.end


@dataclass(eq=False)
class Unit:
    """A function a call can reach, or (``function`` is None) a file's own code."""

    path: str
    function: _Function | None
    line: int
    entry: str | None = None  # "" for a handler without an address, None when it is no handler

    @property
    def shown(self) -> str:
        return self.entry or (f"{label(self.function.name, 'a function')}()" if self.function and self.function.name else self.path)


@dataclass(eq=False)
class Site:
    """Where an agent runs: the call, the text it is given, and the code that makes the agent."""

    unit: Unit
    call: Span
    given: list[Span]
    made: Span  # the object that names its tools
    tools: list[Span] = field(default_factory=list)
    sdk: str = ""


class SourceFile:
    def __init__(self, path: str, content: str) -> None:
        self.path = path
        self.text = strip_comments(content)
        self.file = _File(content, self.text, split_strings(self.text)[0])
        self.code = self.file.code
        self.functions: dict[str, _Function] = {}
        for function in self.file.functions:
            if function.name:
                self.functions.setdefault(function.name, function)
        self.values = sorted(
            (position, start, name) for (name, _scope), entries in self.file.values.items() for position, start in entries
        )
        self.imports: dict[str, tuple[str, str]] = {}
        self.stars: list[str] = []
        for pattern in (_IMPORT_RE, _REQUIRE_RE, _REEXPORT_RE):
            for match in pattern.finditer(self.text):
                self._read_import(match.group(1), match.group(2))
        self.handlers = self._read_handlers()

    def _read_import(self, clause: str, specifier: str) -> None:
        names, brace, rest = clause.partition("{")
        first = names.replace("type ", "").strip(" ,\n\t")
        if first == "*":
            self.stars.append(specifier)
        elif first:
            self.imports[first.rpartition(" ")[2]] = (specifier, "*" if first.startswith("*") else "default")
        for item in rest.partition("}")[0].split(",") if brace else ():
            words = re.findall(r"[\w$]+", item.replace(":", " as "))
            words = words[1:] if words[:1] == ["type"] and len(words) > 1 else words
            if words:
                self.imports[words[-1]] = (specifier, words[0])

    def end_of(self, start: int) -> int:
        return _expression_end(self.text, start, self.file.pairs)

    def arguments(self, opener: int) -> list[tuple[int, int]]:
        """Where each argument of the call, or each item of the object or list, at ``opener`` is."""
        close, pairs, text = min(self.file.close(opener), len(self.text)), self.file.pairs, self.code
        out: list[tuple[int, int]] = []
        start = at = opener + 1
        while at < close and len(out) < 200:
            if text[at] in "([{" and at in pairs:
                at = pairs[at] + 1
                continue
            if text[at] == ",":
                out.append((start, at))
                start = at + 1
            at += 1
        if self.code[start:close].strip():
            out.append((start, close))
        return out

    def fields(self, opener: int) -> dict[str, tuple[int, int]]:
        """``{ messages, tools: x }`` → where the value of each key is; a shorthand is its own value."""
        found: dict[str, tuple[int, int]] = {}
        for start, end in self.arguments(opener):
            key = _FIELD_KEY_RE.match(self.text, start, end)
            if key and key.group(2) in (":", "("):
                found.setdefault(key.group(1), (key.end() if key.group(2) == ":" else start, end))
            elif key and not key.group(2):
                found.setdefault(key.group(1), (start, end))
            elif self.code[start:end].lstrip().startswith("..."):
                found[f"...{len(found)}"] = (start + self.code[start:end].index("...") + 3, end)
        return found

    def object_at(self, start: int, end: int) -> int:
        """The ``{`` an expression starts with, or -1."""
        while start < end and self.code[start] in " \t\r\n(":
            start += 1
        return start if start < end and self.code[start] == "{" else -1

    # ── Handlers written in place: app.post('/ask', async (req, res) => ...) ──

    def _read_handlers(self) -> dict[int | str, str]:
        """Entry names by where the handler's parameters start, or by the handler's own name."""
        found: dict[int | str, str] = {}
        for count, match in enumerate(_ROUTED_RE.finditer(self.text)):
            if count > 400:
                break
            address = match.group(3)
            shown = f"{match.group(1).upper()} {address}" if _ADDRESS_RE.fullmatch(address) else ""
            self._handler_in(match.start(2), shown, found)
        for count, match in enumerate(_EVENT_RE.finditer(self.text)):
            if count > 400:
                break
            opener = match.end() - 1 if match.group(1) else self.text.rfind("(", match.start(), match.end())
            if opener > 0:
                self._handler_in(opener, "", found)
        return found

    def _handler_in(self, opener: int, shown: str, found: dict[int | str, str]) -> None:
        for start, end in self.arguments(opener)[-3:]:
            wrapped = _WRAPPED_RE.match(self.code, start, end)
            for at in (start, wrapped.end() if wrapped else start):
                begin = _FUNCTION_START_RE.match(self.code, at, end)
                found.setdefault(begin.end() if begin else at, shown)
            name = self.code[start:end].strip().rpartition(".")[2]
            if re.fullmatch(r"[A-Za-z_$][\w$]{0,60}", name):
                found.setdefault(name, shown)


class Project:
    """The product's JavaScript and TypeScript files; each is read only when a path leads to it."""

    def __init__(self, ctx: AnalyzerContext) -> None:
        self.contents = {path: content for path, content in product_code(ctx, JS_EXTENSIONS).items() if len(content) <= _MAX_SOURCE_CHARS}
        self.known = set(self.contents)
        self._files: dict[str, SourceFile] = {}
        self._units: dict[tuple[str, int], Unit] = {}
        self._callers: dict[int, list[tuple[Unit, Span]]] = {}
        self._names: dict[Span, list[tuple[str, int]]] = {}
        self._endings: dict[str, str] = {}
        for path in sorted(self.known, key=lambda p: (p.count("/"), p)):
            parts = re.sub(r"(?:/index)?\.\w+$", "", path).split("/")
            for start in range(len(parts)):
                self._endings.setdefault("/".join(parts[start:]), path)

    def get(self, path: str) -> SourceFile:
        if path not in self._files:
            self._files[path] = SourceFile(path, self.contents[path])
        return self._files[path]

    def target(self, path: str, specifier: str) -> str:
        """The project file an import names: ``./agent``, ``@/lib/agent``."""
        if specifier.startswith("."):
            return resolve_import(path, specifier, self.known) or ""
        if _ALIAS_RE.match(specifier):
            return self._endings.get(re.sub(r"\.\w{2,3}$", "", _ALIAS_RE.sub("", specifier)), "")
        return ""

    # ── What a name stands for ──

    def value_of(self, path: str, name: str, at: int | None = None, hops: int = 0) -> list[Span]:
        """The code behind a name: the value it is bound to, or the function's body; also through imports."""
        source = self.get(path)
        found: list[Span] = []
        for function, _position, start in source.file._bindings(name, len(source.text) if at is None else at)[:6]:
            if function is not None:
                return []  # a parameter: its value comes from the caller
            found.append(Span(path, start, source.end_of(start)))
        if name in source.imports and hops <= 3:  # also `const { a } = require('./a')`
            specifier, original = source.imports[name]
            target = self.target(path, specifier)
            return self._exported(target, original, hops + 1) if target else []
        if not found and at is not None:  # declared further down, at the top of the file
            found = [Span(path, start, source.end_of(start)) for _position, start in source.file.values.get((name, -1), ())[:3]]
        if name in source.functions and not found:
            found.append(Span(path, *source.functions[name].body))
        return found

    def _exported(self, path: str, name: str, hops: int) -> list[Span]:
        source = self.get(path)
        if name == "*":
            return []
        if name == "default":
            default = _DEFAULT_RE.search(source.code)
            if not default:
                return []
            word = _NAME_RE.match(source.code, default.end())
            end = source.end_of(default.end())
            if word and word.group(0) == source.code[default.end():end].strip():
                return self.value_of(path, word.group(1), None, hops)
            return [Span(path, default.end(), end)]
        found = self.value_of(path, name, None, hops)
        for specifier in source.stars[:10] if not found and hops < 4 else ():
            target = self.target(path, specifier)
            found = found or (self._exported(target, name, hops + 1) if target else [])
        return found

    def names_in(self, span: Span) -> list[tuple[str, int]]:
        """Each name used in a piece of code, once, without object keys."""
        if span not in self._names:
            self._names[span] = list(self._read_names(span))
        return self._names[span]

    def _read_names(self, span: Span) -> Iterator[tuple[str, int]]:
        code = self.get(span.path).code
        seen: set[str] = set()
        for count, match in enumerate(_NAME_RE.finditer(code, span.start, span.end)):
            if count > _MAX_WORDS:
                return
            name = match.group(1)
            if name in seen or name in _KEYWORDS:
                continue
            if code[match.end():match.end() + 3].lstrip().startswith(":") and code[max(0, match.start() - 60):match.start()].rstrip()[-1:] in ("{", ","):
                continue
            seen.add(name)
            yield name, match.start()
            if len(seen) > _MAX_NAMES:
                return

    def follow(self, spans: list[Span], steps: int = 4) -> list[Span]:
        """``spans`` and the code behind every name in them, step by step."""
        found = list(dict.fromkeys(spans))
        known = {(s.path, s.start) for s in found}
        edge = list(found)
        for _ in range(steps):
            further: list[Span] = []
            for span in edge:
                for name, at in self.names_in(span):
                    for value in self.value_of(span.path, name, at):
                        if (value.path, value.start) not in known and len(found) < _MAX_PIECES:
                            known.add((value.path, value.start))
                            found.append(value)
                            further.append(value)
            edge = further
        return found

    def library_of(self, path: str, name: str) -> str:
        """The package a name is imported from, "" when it is the project's own."""
        specifier = self.get(path).imports.get(name.rpartition(" ")[2], ("", ""))[0]
        return "" if specifier.startswith(".") or _ALIAS_RE.match(specifier) else specifier

    # ── Functions and who calls them ──

    def unit_at(self, path: str, at: int) -> Unit:
        for function in self.get(path).file._chain(at)[:40]:
            if function.name or function.params_span[0] in self.get(path).handlers:
                return self.unit(path, function)
        return self.unit(path, None)

    def unit(self, path: str, function: _Function | None) -> Unit:
        key = (path, function.params_span[0] if function else -1)
        if key not in self._units:
            line = self.get(path).file.line_of(key[1]) if function else 1
            self._units[key] = Unit(path, function, line, self._entry_name(path, function) if function else None)
        return self._units[key]

    def _entry_name(self, path: str, function: _Function) -> str | None:
        source = self.get(path)
        handler = source.handlers.get(function.params_span[0])
        if handler is not None:
            return handler
        routed = _FILE_ROUTE_RE.search(path)
        if routed and function.name in _VERBS:
            parts = [p for p in routed.group(1).split("/") if p and not re.fullmatch(r"\(.*\)|@.*", p)]
            address = "/" + "/".join(parts)
            return f"{function.name} {address}" if _ADDRESS_RE.fullmatch(address) else ""
        page = _PAGE_ROUTE_RE.search(path)
        if page and function.name in ("handler", "default", source.imports.get("default", ("", ""))[1]):
            return f"/{page.group(1)}" if _ADDRESS_RE.fullmatch(f"/{page.group(1)}") else ""
        if function.name in ("onChatMessage", "onMessage") or (function.name in ("handler", "fetch") and function.params):
            return ""
        if function.name and _SERVER_ACTIONS_RE.match(source.text) and function.parent is None and function.params:
            return ""
        if function.name:
            for other, content in self.contents.items():
                if function.name in content and (other == path or self._imports_from(other, function.name, path)):
                    named = self.get(other).handlers.get(function.name)
                    if named is not None:
                        return named
        return None

    def _imports_from(self, path: str, name: str, origin: str) -> bool:
        """Whether ``name`` in ``path`` may be the one ``origin`` defines."""
        source = self.get(path)
        if name in source.imports:
            return any(span.path == origin for span in self.value_of(path, name))
        return any(self.target(path, specifier) == origin for specifier, _original in source.imports.values())

    def callers(self, unit: Unit) -> list[tuple[Unit, Span]]:
        if unit.function is None or not unit.function.name:
            return []
        if id(unit) in self._callers:
            return self._callers[id(unit)]
        name, own = unit.function.name, unit.function
        call = re.compile(rf"(?<![\w$]){re.escape(name)}\s*{_TYPES}(\()")
        found: dict[int, tuple[Unit, Span]] = {}
        for path, content in self.contents.items():
            if name not in content or not (path == unit.path or self._imports_from(path, name, unit.path)):
                continue
            source = self.get(path)
            for count, match in enumerate(call.finditer(source.code)):
                if count > 100 or len(found) > 200:
                    break
                opener = match.start(1)
                if path == unit.path and (opener == own.params_span[0] or own.encloses(opener)):
                    continue  # its own definition, or a call to itself
                caller = self.unit_at(path, opener)
                found.setdefault(id(caller), (caller, Span(path, opener, source.file.close(opener))))
        self._callers[id(unit)] = list(found.values())
        return self._callers[id(unit)]


# ─── Where agents run ───────────────────────────────────────────────────


class _Finder:
    def __init__(self, project: Project) -> None:
        self.project = project
        self.sites: list[Site] = []
        self.run: set[tuple[str, int]] = set()  # makers that some code runs
        self.below: set[tuple[str, int]] = set()  # makers that another agent hands over to
        self.settled: set[str] = set()  # files whose model calls turned out to be no agent

    def find(self) -> list[Site]:
        worth = [p for p, content in self.project.contents.items() if _SITE_WORDS_RE.search(content) or "getAgent" in content]
        makers: list[Span] = []
        for path in worth:
            self._calls(path)
            makers += list(self._makers(path))
        importing = [p for p in self.project.contents if makers and (p in worth or _RUNS_IT_RE.search(self.project.contents[p]) or "run(" in self.project.contents[p])]
        for path in importing:
            self._runs(path)
        for maker in makers:
            source = self.project.get(maker.path)
            for key, (start, end) in source.fields(source.object_at(maker.start + 1, maker.end)).items() if source.object_at(maker.start + 1, maker.end) >= 0 else ():
                if key in ("handoffs", "agents", "subAgents", "tools"):
                    for value in self.project.follow([Span(maker.path, start, end)], 1)[1:]:
                        other = self._maker_in(value)
                        if other and other != maker:
                            self.below.add((other.path, other.start))
        for maker in makers:
            if (maker.path, maker.start) not in self.run | self.below:
                unit = Unit(maker.path, None, self.project.get(maker.path).file.line_of(maker.start))
                self.sites.append(self._site(unit, maker, [], maker))
        return self.sites

    def _makers(self, path: str) -> Iterator[Span]:
        """``new Agent({...})`` of an agent library: the span of its arguments."""
        source = self.project.get(path)
        for count, match in enumerate(_MAKER_RE.finditer(source.code)):
            if count > _MAX_SITES:
                return
            if _AGENT_LIBRARY_RE.match(self.project.library_of(path, match.group(1) or match.group(2))):
                yield Span(path, match.start(3), source.file.close(match.start(3)))

    def _maker_in(self, span: Span, hops: int = 0) -> Span | None:
        """The agent a value holds: ``new Agent(...)``, ``mastra.getAgent('x')``, ``buildAgent()``."""
        source = self.project.get(span.path)
        for match in _MAKER_RE.finditer(source.code, span.start, min(span.end, span.start + 4_000)):
            if _AGENT_LIBRARY_RE.match(self.project.library_of(span.path, match.group(1) or match.group(2))):
                return Span(span.path, match.start(3), source.file.close(match.start(3)))
        registered = _REGISTRY_RE.search(source.text, span.start, min(span.end, span.start + 400))
        if registered:
            for path, content in self.project.contents.items():
                if registered.group(1) in content and _MAKER_RE.search(content):
                    for value in self.project.value_of(path, registered.group(1)):
                        found = self._maker_in(value, 3)
                        if found:
                            return found
        if hops < 3 and span.end - span.start < 1_500:  # `const agent = buildAgent(env)`, `const app = graph.compile()`
            for name, at in self.project.names_in(span)[:12 if hops else 4]:
                for value in self.project.value_of(span.path, name, at):
                    found = self._maker_in(value, hops + 1)
                    if found:
                        return found
        return None

    def _site(self, unit: Unit, call: Span, given: list[Span], made: Span, sdk: str = "") -> Site:
        source = self.project.get(made.path)
        tools: list[Span] = []
        arguments = source.arguments(made.start)
        for start, end in arguments[:3]:
            opener = source.object_at(start, end)
            fields = source.fields(opener) if opener >= 0 else {}
            tools += [Span(made.path, *fields[key]) for key in ("tools", "allowedTools", "toolkits") if key in fields]
            if opener < 0 and re.search(r"\bToolNode\s*$", source.code[max(0, made.start - 40):made.start]):
                tools.append(Span(made.path, start, end))  # `new ToolNode(tools)`
            options = source.object_at(*fields["options"]) if "options" in fields else -1
            if options >= 0:
                inner = source.fields(options)
                tools += [Span(made.path, *inner[key]) for key in ("tools", "allowedTools") if key in inner]
        return Site(unit, call, given, made, tools, sdk)

    def _given(self, path: str, start: int, end: int) -> list[Span]:
        """The text in an argument: its text fields when it is an object, otherwise all of it."""
        source = self.project.get(path)
        opener = source.object_at(start, end)
        fields = source.fields(opener) if opener >= 0 else {}
        named = [Span(path, *fields[key]) for key in _TEXT_FIELDS if key in fields]
        named += [Span(path, *value) for key, value in fields.items() if key.startswith("...")]
        return named or [Span(path, start, end)]

    def _calls(self, path: str) -> None:
        """``generateText({ tools })``, ``query({ prompt })`` and loops written by hand."""
        source, project = self.project.get(path), self.project
        for count, match in enumerate(_SDK_CALL_RE.finditer(source.code)):
            if count > _MAX_SITES:
                break
            call = Span(path, match.start(1), source.file.close(match.start(1)))
            arguments = source.arguments(call.start)
            opener = source.object_at(*arguments[0]) if arguments else -1
            fields = source.fields(opener) if opener >= 0 else {}
            tools = source.code[slice(*fields["tools"])].strip() if "tools" in fields else ""
            if tools and self._forced(path, fields):
                self.settled.add(path)
            elif tools and not re.fullmatch(r"\{\s*\}|\[\s*\]|undefined|null", tools):
                self.sites.append(self._site(project.unit_at(path, call.start), call, self._given(path, *arguments[0]), call))
        if project.library_of(path, "query") in _CLAUDE_SDK:
            for match in _RUN_FUNCTION_RE.finditer(source.code):
                arguments = source.arguments(match.start(1))
                if source.code.startswith("query", match.start()) and arguments and len(self.sites) < 2_000:
                    call = Span(path, match.start(1), source.file.close(match.start(1)))
                    self.sites.append(self._site(project.unit_at(path, call.start), call, self._given(path, *arguments[0]), call, "claude"))
        if not STARTS_TOOL_RE.search(source.code):
            return
        for count, match in enumerate(_JS_MODEL_CALL_RE.finditer(source.code)):
            if count > _MAX_SITES:
                break
            call = Span(path, match.end() - 1, source.file.close(match.end() - 1))
            arguments = source.arguments(call.start)
            opener = source.object_at(*arguments[0]) if arguments else -1
            unit = project.unit_at(path, call.start)
            body = unit.function.body if unit.function else (0, len(source.code))
            fields = source.fields(opener) if opener >= 0 else {}
            if "tools" in fields and STARTS_TOOL_RE.search(source.code, *body):
                if self._forced(path, fields):
                    self.settled.add(path)
                elif all(site.unit is not unit for site in self.sites):
                    self.sites.append(self._site(unit, call, self._given(path, *arguments[0]), call))

    def _forced(self, path: str, fields: dict[str, tuple[int, int]]) -> bool:
        """``tool_choice: { type: 'tool', name: 'invoice' }``: the tool only gives the answer its shape."""
        choice = fields.get("tool_choice") or fields.get("toolChoice")
        return bool(choice and _FORCED_RE.match(self.project.get(path).code[slice(*choice)].strip()))

    def _runs(self, path: str) -> None:
        """``run(agent, q)`` and ``agent.generate(q)`` where the name leads to an agent."""
        source, project = self.project.get(path), self.project
        found: list[tuple[int, str, int, int]] = []  # call, name, where the name is, argument with the text
        for match in _RUNS_IT_RE.finditer(source.code):
            found.append((match.start(2), re.sub(r"^this\s*\.\s*", "", match.group(1)), match.start(1), 0))
        for match in _RUN_FUNCTION_RE.finditer(source.code):
            arguments = source.arguments(match.start(1))
            name = source.code[slice(*arguments[0])].strip() if arguments else ""
            if re.fullmatch(r"[A-Za-z_$][\w$]{0,60}", name):
                found.append((match.start(1), name, arguments[0][0], 1))
        for opener, name, at, number in found[:_MAX_SITES * 4]:
            maker = next((m for value in project.value_of(path, name, at) if (m := self._maker_in(value))), None)
            if maker is None:
                continue
            self.run.add((maker.path, maker.start))
            arguments = source.arguments(opener)
            given = self._given(path, *arguments[number]) if len(arguments) > number else []
            call = Span(path, opener, source.file.close(opener))
            self.sites.append(self._site(project.unit_at(path, opener), call, given, maker))


def find_sites(project: Project) -> tuple[list[Site], set[str]]:
    """Where agents run, and the files whose model calls turned out to be no agent."""
    finder = _Finder(project)
    return finder.find(), finder.settled


def chains_to(project: Project, site: Site) -> list[list[tuple[Unit, Span]]]:
    return ways_in(site.unit, site.call, project.callers, lambda unit: unit.entry is not None)


def names_between(source: SourceFile, start: int, end: int) -> list[tuple[int, int, str]]:
    """``(position, value start, name)`` for every name given a value in a piece of code."""
    low = bisect_left(source.values, (start, -1, ""))
    high = bisect_left(source.values, (end, -1, ""))
    return source.values[low:min(high, low + 400)]
