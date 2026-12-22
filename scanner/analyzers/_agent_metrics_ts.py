"""TypeScript and JavaScript: what the code on one path shows about each AIVSS metric.

The counterpart of ``_agent_metrics_py``. "On the path" means: in the functions
between the entry and the agent, in the code that makes the agent, or behind a
name used there.
"""

from __future__ import annotations

import re
from dataclasses import replace

from scanner.analyzers._agent_common import floating_package, label, listed
from scanner.analyzers._agent_path_model import (
    AGENT_AS_TOOL,
    BRINGS_HISTORY,
    FIXED_SERVER,
    HANDS_OVER,
    JUDGE,
    LATER_TURN,
    LOADS_HISTORY,
    ONE_AFTER_ANOTHER,
    OTHER_AGENTS,
    OTHER_END,
    STORES_HISTORY,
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
    set_elsewhere,
    starts_another,
    stronger,
    tests_judge,
)
from scanner.analyzers._agent_paths_ts import (
    STARTS_TOOL_RE,
    Project,
    Site,
    Span,
    Unit,
    chains_to,
    find_sites,
    names_between,
)
from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._js_flow import _LIBRARY_CALL_RE
from scanner.analyzers._model_access import _HISTORY_WORD_RE

# ─── Where text comes from ──────────────────────────────────────────────

# A name with the members read from it (`body.messages`), or a member call (`.get(`).
_WORD_RE = re.compile(r"(?<![\w$])(\.\s*)?((?:this\s*\.\s*)?[A-Za-z_$][\w$]{0,60})(\s*(?:<[^<>(){};]{0,60}>\s*)?\()?")
_MEMBERS_RE = re.compile(r"(?:\s*[?!]?\.\s*[\w$]{1,60}|\s*\[[^\]\n]{0,60}\]){1,8}")
_LOOKUP_RE = re.compile(r"(?:get|find|load|fetch|select|query|lookup|retrieve|search|read|open|exists|count|delete|similaritySearch)(?:[A-Z]\w{0,60})?")
_READS_OTHERS_RE = re.compile(
    r"(?:read|get|fetch|search|list|load|scrape|crawl|browse|open)(?:[A-Z]\w{0,30})?(?:Inbox|E?[Mm]ails?|Tickets?|Issues?|Comments?|Reviews?|Web|Web[Pp]ages?|Pages?"
    r"|Urls?|URLs?|Site|Website|Attachments?|PullRequests?|News|Tweets?|Posts?)|innerText|textContent|innerHTML"
)
_READS_INDEX = frozenset({"similaritySearch", "similaritySearchWithScore", "getRelevantDocuments", "asRetriever"})
_LOADS_HISTORY_RE = re.compile(r"(?:get|load|fetch|find|read)\w{0,30}(?:Messages|Chat|ChatHistory|History|Conversation|Thread)(?:By\w{0,30})?")
_STORES_HISTORY_RE = re.compile(r"(?<![\w$])((?:save|insert|store|append|add|upsert|persist)\w{0,30}(?:Messages?|Chat|ChatHistory|History|Conversation|Thread))\s*\(")
_TERMINAL_RE = re.compile(r"\bprocess\s*\.\s*(?:argv|stdin)\b|\brl\s*\.\s*question\b|\breadline\b|\bprompts\s*\(|\binquirer\b")
_NOT_THE_MESSAGE = frozenset({"res", "response", "reply", "next", "say", "ack", "respond", "env", "client", "ctx", "context", "session", "user", "db", "logger"})
_WEB_TOOL_RE = re.compile(
    r"\b(web_?[sS]earch\w{0,30}|google_?[sS]earch\w{0,20}|web_?[fF]etch\w{0,30}|WebSearch|WebFetch|urlContext|tavily\w{0,30}|Tavily\w{0,30}|firecrawl\w{0,30}|exaSearch)\b"
)

# ─── What keeps text for later, other agents, servers ───────────────────

_KEEPS_RE = re.compile(
    r"\bnew\s+(MemoryClient|ZepClient|Memory|LibSQLStore|PostgresStore|UpstashStore|RedisStore|SqliteSaver|PostgresSaver|RedisSaver|MongoDBSaver)\s*\("
    r"|\b(SqliteSaver|PostgresSaver|RedisSaver|MongoDBSaver)\s*\.\s*from\w{2,20}\s*\("
)
_KEEPS_SESSION_RE = re.compile(r"\bnew\s+(MemorySaver|InMemorySaver|InMemoryStore|InMemoryChatMessageHistory|ChatMessageHistory|BufferMemory|MemorySession)\s*\(")
_A2A_RE = re.compile(r"\bA2AClient\b|\bA2ACardResolver\b")
_COMMAND_RE = re.compile(r"(?<![\w$.])(command|fullCommand)\s*:")
_ASKS_FIRST_RE = re.compile(r"(?<![\w$.])(canUseTool|needsApproval|requireApproval|toolInputGuardrails|interruptBefore|interruptOn)\s*(?::\s*(?!false\b)|\()")
_TEST_RUN_RE = re.compile(
    r"\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|execaCommand|execAsync)\s*\(\s*(['\"`])([^'\"`\n]{1,80})\1(?:\s*,\s*\[([^\]]{0,200})\])?"
)
_TEST_COMMAND_RE = re.compile(r"(?:npx )?(?:jest|vitest|mocha|tsc|eslint|playwright|pytest|(?:npm|yarn|pnpm|bun)(?: run)? (?:test|lint|typecheck)|(?:go|cargo) test)\b")
_WRITES_RE = re.compile(r"\b(?:writeFile|writeFileSync|appendFile|exec|execSync|spawn|execa)\s*\(")
_CHANGES_FILES_RE = re.compile(r"write|edit|patch|createFile|saveFile|shell|bash|exec|runCommand|terminal", re.IGNORECASE)
_NOT_A_CHECK_RE = re.compile(r"(?:console|logger|log|messages|results?|events?|res|stream|writer)\b.*|push|emit|log|print|send|write", re.IGNORECASE)
_TOOL_NAME_RE = re.compile(r"\bname\s*:\s*['\"`]([^'\"`\n]{1,80})['\"`]")
_RUNS_AN_AGENT_RE = re.compile(r"\.\s*(?:asTool)\s*\(")


class _Reader:
    """One path and what its code shows."""

    def __init__(self, project: Project, site: Site, chain: list[tuple[Unit, Span]], sites: list[Site]) -> None:
        self.project, self.site, self.chain, self.sites = project, site, chain, sites
        self.on_path = [unit for unit, _call in chain]
        self.tool_code = [s for s in project.follow(site.tools, 3) if not (s.path == site.call.path and s.holds(site.call))]
        self.tools = self._tool_names()
        bodies = [Span(u.path, *u.function.body) for u in self.on_path if u.function]
        self.code = project.follow([site.call, site.made, *bodies, *self.tool_code])
        self.text = self._text()

    def _find(self, pattern: re.Pattern[str], spans: list[Span], strings: bool = False) -> tuple[re.Match[str], Span] | None:
        for span in spans:
            source = self.project.get(span.path)
            found = pattern.search(source.text if strings else source.code, span.start, span.end)
            if found:
                return found, span
        return None

    def _line(self, path: str, at: int) -> int:
        return self.project.get(path).file.line_of(at)

    # ── the agent's tools ──

    def _tool_names(self) -> list[str]:
        names: list[str] = []

        def take(span: Span, depth: int = 0) -> None:
            source = self.project.get(span.path)
            code = source.code[span.start:span.end]
            lead = span.start + len(code) - len(code.lstrip())
            if depth > 4 or len(names) > 60 or lead >= span.end:
                return
            if source.code[lead] == "{":
                for key, (start, end) in source.fields(lead).items():
                    if key.startswith("..."):
                        take(Span(span.path, start, end), depth + 1)
                    else:
                        names.append(key)
            elif source.code[lead] == "[":
                for start, end in source.arguments(lead):
                    item = source.object_at(start, end)
                    named = _TOOL_NAME_RE.search(source.text, item, end) if item >= 0 else None
                    word = re.fullmatch(r"\s*([A-Za-z_$][\w$]{0,60})\s*", source.code[start:end])
                    made = re.match(r"\s*(?:[\w$]{1,60}\s*\.\s*){0,4}([A-Za-z_$][\w$]{0,60})\s*\(", source.code[start:end])
                    quoted = re.fullmatch(r"\s*['\"`]([^'\"`\n]{1,80})['\"`]\s*", source.text[start:end])
                    found = named or word or made or quoted
                    if found and found.group(1) != "asTool":
                        names.append(found.group(1))
                    elif code[lead - span.start:].startswith("...", start - lead):
                        take(Span(span.path, start + 3, end), depth + 1)
            else:
                name = re.match(r"([A-Za-z_$][\w$]{0,60})\s*$", source.code[lead:span.end])
                for behind in self.project.value_of(span.path, name.group(1), lead)[:2] if name else ():
                    take(behind, depth + 1)

        for span in self.site.tools:
            take(span)
        return sorted({label(name, "a tool") for name in names})

    # ── text on its way to the agent ──

    def _kind(self, span: Span, known: dict[str, Text]) -> Text | None:
        """The strongest kind of text in an expression."""
        source = self.project.get(span.path)
        code = source.code
        found: Text | None = None
        after = span.start
        for count, word in enumerate(_WORD_RE.finditer(code, span.start, span.end)):
            if count > 2_000:
                break
            if word.start() < after:
                continue
            name, calls = re.sub(r"\s", "", word.group(2)).removeprefix("this."), word.group(3)
            here = (span.path, source.file.line_of(word.start()))
            text: Text | None = None
            if not word.group(1):
                text = known.get(name)
                members = _MEMBERS_RE.match(code, word.end(2), span.end) if text else None
                if text and text.kind == "D" and members and any(_HISTORY_WORD_RE.fullmatch(m) for m in re.findall(r"[\w$]+", members.group(0))):
                    text = replace(text, history=True)
            if calls:
                if name in _READS_INDEX or (name == "invoke" and "retriev" in code[max(span.start, word.start() - 40):word.start()].lower()):
                    text = Text("S", *here, "a search over documents")
                elif _LOADS_HISTORY_RE.fullmatch(name):
                    text = None
                elif _READS_OTHERS_RE.fullmatch(name):
                    text = Text("I", *here, f"what `{label(name, 'a function')}()` reads")
                if _LOOKUP_RE.fullmatch(name):  # `loadReport(id)`: what comes back is what was stored
                    after = source.file.close(word.end() - 1)
            found = stronger(found, text)
        fetched = self._fetch_in(span)
        if fetched:
            found = stronger(found, fetched)
        if found is None and _TERMINAL_RE.search(code, span.start, span.end):
            return Text("T", span.path, source.file.line_of(span.start), "the terminal")
        return found

    def _fetch_in(self, span: Span) -> Text | None:
        """A page at an address that the code does not fix."""
        source = self.project.get(span.path)
        for count, call in enumerate(_LIBRARY_CALL_RE.finditer(source.code, span.start, span.end)):
            if count > 20:
                break
            arguments = source.arguments(call.end() - 1)
            address = source.text[slice(*arguments[0])].strip()[:2_000] if arguments else ""
            if address and source.file.origin(address, call.start()) == "input":
                return Text("I", span.path, source.file.line_of(call.start()), "a page it fetches")
        return None

    def _spread(self, unit: Unit, known: dict[str, Text]) -> dict[str, Text]:
        """``known`` names, and every name inside ``unit`` that their text is passed on to."""
        source = self.project.get(unit.path)
        known = dict(known)
        start, end = unit.function.body if unit.function else (0, 0)
        values = names_between(source, start, end)
        pushes = [(m.start(), m.end() - 1, m.group(1)) for m in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s*\.\s*push\s*\(", source.code[start:end])][:100]
        for _ in range(3):
            before = dict(known)
            for position, value, name in values:
                text = self._kind(Span(unit.path, value, min(source.end_of(value), value + 8_000)), known)
                if text and text.kind == "D" and not source.code.startswith(name, position) and _HISTORY_WORD_RE.fullmatch(name):
                    text = replace(text, history=True)  # `const { messages } = await req.json()`
                best = stronger(known.get(name), text)
                if best:
                    known[name] = best
            for _at, opener, name in pushes:
                best = stronger(known.get(name), self._kind(Span(unit.path, start + opener, source.file.close(start + opener)), known))
                if best:
                    known[name] = best
            if known == before:
                break
        return known

    def _handed_in(self, unit: Unit) -> dict[str, Text]:
        """What people send to a route or a bot."""
        if unit.entry is None or unit.function is None:
            return {}
        text = Text("D", unit.path, unit.line, "a request")
        known: dict[str, Text] = {}
        for number, names in enumerate(unit.function.params[:4]):
            for name in names:
                if name not in _NOT_THE_MESSAGE or (number == 0 and len(names) == 1):
                    known[name] = replace(text, history=bool(_HISTORY_WORD_RE.fullmatch(name)))
        if unit.function.name == "onChatMessage":
            known["messages"] = replace(text, history=True)
        return known

    def _text(self) -> Text | None:
        """The strongest kind of text that reaches the agent along the path."""
        entry = self.chain[0][0]
        known = self._handed_in(entry)
        for (unit, call), (target, _next) in zip(self.chain, self.chain[1:], strict=False):
            known = self._spread(unit, known)
            source = self.project.get(call.path)
            passed: dict[str, Text] = {}
            for names, (start, end) in zip(target.function.params if target.function else (), source.arguments(call.start), strict=False):
                opener = source.object_at(start, end)
                fields = source.fields(opener) if opener >= 0 and len(names) > 1 else {}
                for name in names:
                    span = Span(call.path, *fields[name]) if name in fields else Span(call.path, start, end)
                    text = self._kind(span, known) if name in fields or not fields else None
                    if text:
                        passed[name] = text
            known = passed
        known = self._spread(self.site.unit, known)
        found: Text | None = None
        for span in self.site.given:
            found = stronger(found, self._kind(span, known))
        if found and found.kind == "D" and found.path == entry.path:
            return replace(found, line=self._line(entry.path, self.chain[0][1].start))
        return found

    # ── LC ──

    def lc(self) -> Evidence:
        checks = self._checks()
        if checks:
            return ask(gate(checks))
        tool = next((t for span in self.tool_code if (t := self._fetch_in(span))), None)
        if tool is None:
            web = self._find(_WEB_TOOL_RE, self.site.tools, strings=self.site.sdk == "claude")
            if web:
                match, span = web
                tool = Text("I", span.path, self._line(span.path, match.start()), f"what `{label(match.group(1), 'a tool')}` finds on the web")
        return control(self.text, tool)

    def _checks(self) -> str:
        found = []
        setting = self._find(_ASKS_FIRST_RE, [self.site.call, self.site.made, *self.tool_code])
        if setting:
            found.append(setting[0].group(1))
        function = self.site.unit.function
        if function and not self.site.sdk:
            code = self.project.get(self.site.unit.path).code
            for call in STARTS_TOOL_RE.finditer(code, *function.body):
                name = re.sub(r"\s", "", call.group(1) or "")
                before = code[max(0, call.start() - 40):call.start()].rstrip().removesuffix("await").rstrip()
                if name and before[-1:] in (";", "{", "}", "") and not _NOT_A_CHECK_RE.fullmatch(name):
                    found.append(f"{label(name.rpartition('.')[2], 'a function')}()")
        return listed(found) if found else ""

    # ── CP ──

    def cp(self) -> Evidence:
        for span in self.code:
            source = self.project.get(span.path)
            for match in _KEEPS_RE.finditer(source.code, span.start, span.end):
                keeper = match.group(1) or match.group(2)
                if keeper != "Memory" or self.project.library_of(span.path, "Memory").startswith(("@mastra/", "mem0")):
                    return Evidence("C", keeps_for_good(keeper), span.path, self._line(span.path, match.start()))
        loaded = self._find(re.compile(rf"(?<![\w$])({_LOADS_HISTORY_RE.pattern})\s*\("), self.code[:20])
        stored = self._find(_STORES_HISTORY_RE, self.code[:20])
        if loaded and stored:
            match, span = stored
            return Evidence("C", STORES_HISTORY, span.path, self._line(span.path, match.start()))
        notes = memory_tools(self.tools)
        if notes:
            return notes
        if self.text and self.text.history:
            return Evidence("S", BRINGS_HISTORY, self.text.path, self.text.line)
        session = self._find(_KEEPS_SESSION_RE, self.code)
        if session:
            match, span = session
            return Evidence("S", keeps_while_running(match.group(1)), span.path, self._line(span.path, match.start()))
        if loaded:
            match, span = loaded
            return Evidence("S", LOADS_HISTORY, span.path, self._line(span.path, match.start()))
        return ask(LATER_TURN)

    # ── AP ──

    def ap(self) -> Evidence:
        made = self.project.get(self.site.made.path)
        for start, end in made.arguments(self.site.made.start)[:3]:
            opener = made.object_at(start, end)
            fields = made.fields(opener) if opener >= 0 else {}
            options = made.object_at(*fields["options"]) if "options" in fields else -1
            fields |= made.fields(options) if options >= 0 else {}
            for key in ("handoffs", "agents", "subAgents"):
                value = made.code[slice(*fields[key])].strip() if key in fields else ""
                if value and not re.fullmatch(r"\{\s*\}|\[\s*\]|undefined|null", value):
                    return Evidence("C", HANDS_OVER, made.path, self._line(made.path, fields[key][0]))
        as_tool = self._find(_RUNS_AN_AGENT_RE, self.site.tools)
        if as_tool:
            match, span = as_tool
            return Evidence("C", AGENT_AS_TOOL, span.path, self._line(span.path, match.start()))
        for span in self.tool_code:
            for other in self.sites:
                if other is not self.site and span.path == other.call.path and span.holds(other.call) and other.made != self.site.made:
                    name = next((t for t in self.tools if any(v == span for v in self.project.value_of(self.site.made.path, t))), "")
                    note = starts_another(name) if name else AGENT_AS_TOOL
                    return Evidence("C", note, span.path, self._line(span.path, other.call.start))
        for unit in self.on_path:
            here = {(s.made.path, s.made.start): s for s in self.sites if s.unit is unit and s.made != s.call}
            if len(here) > 1:
                last = max(here.values(), key=lambda s: s.call.start)
                return Evidence("C", ONE_AFTER_ANOTHER, unit.path, self._line(unit.path, last.call.start))
        return ask(OTHER_END if self._find(_A2A_RE, self.code) else OTHER_AGENTS)

    # ── RH ──

    def rh(self) -> Evidence:
        writers = {t for t in self.tools if _CHANGES_FILES_RE.search(t)}
        if not writers and self._find(_WRITES_RE, self.tool_code):
            writers = set(self.tools[:3])
        for span in self.code if writers else ():
            source = self.project.get(span.path)
            for match in _TEST_RUN_RE.finditer(source.text, span.start, span.end):
                command = " ".join([match.group(2), *re.findall(r"['\"`]([^'\"`\n]{1,60})['\"`]", match.group(3) or "")])
                if _TEST_COMMAND_RE.match(command):
                    return Evidence("P", tests_judge(writers), span.path, self._line(span.path, match.start()))
        return ask(JUDGE)

    # ── ES ──

    def es(self) -> Evidence:
        questions: list[str] = []
        for span in self.code:
            source = self.project.get(span.path)
            for match in _COMMAND_RE.finditer(source.code, span.start, span.end):
                opener = self._opening(source.code, match.start())
                fields = source.fields(opener) if opener >= 0 else {}
                if match.group(1) not in fields or not ("args" in fields or match.group(1) == "fullCommand"):
                    continue
                if not re.search(r"mcp|Stdio", source.text[max(0, opener - 400):opener], re.IGNORECASE):
                    continue
                start, end = fields[match.group(1)]
                written = re.fullmatch(r"\s*(['\"`])([^'\"`\n]{1,200})\1\s*", source.text[start:end])
                line = self._line(span.path, match.start())
                if written:
                    words = written.group(2).split()
                    if "args" in fields:
                        words += re.findall(r"['\"`]([^'\"`\n]{1,200})['\"`]", source.text[slice(*fields["args"])])
                    package = floating_package({"command": words[0], "args": words[1:]}) if words else None
                    if package:
                        return Evidence("W", newest(label(package, "a package")), span.path, line)
                    questions.append(FIXED_SERVER)
                    continue
                name = label("".join(re.findall(r"[\w$.]+", source.code[start:end])[:1]), "a setting")
                if source.file.origin(source.text[start:end], match.start()) == "input":
                    return Evidence("W", chosen_by(name), span.path, line)
                questions.append(set_elsewhere(name))
        if questions:
            return ask(questions[0])
        return ask(limits(listed(self.tools[:3]) if self.tools else "its tools"))

    @staticmethod
    def _opening(code: str, at: int) -> int:
        """The ``{`` of the object that holds position ``at``."""
        depth = 0
        for position in range(at - 1, max(-1, at - 4_000), -1):
            if code[position] in ")]}":
                depth += 1
            elif code[position] in "([{":
                if depth == 0:
                    return position if code[position] == "{" else -1
                depth -= 1
        return -1


def typescript_paths(ctx: AnalyzerContext) -> tuple[list[AgentPath], set[str]]:
    """One path per place where a run starts, and the files whose model calls turned out to be no agent."""
    project = Project(ctx)
    sites, settled = find_sites(project)
    readers = [_Reader(project, site, chain, sites) for site in sites for chain in chains_to(project, site)[:200]]
    inside = [span for reader in readers for span in reader.tool_code]
    paths: dict[tuple[str, str], AgentPath] = {}
    for reader in readers:
        entry = reader.chain[0][0]
        start = Span(entry.path, *entry.function.body) if entry.function else reader.chain[0][1]
        name = entry.shown
        if not _picks_what_runs(reader):
            settled |= {reader.site.call.path, reader.site.made.path}
            continue
        if (entry.path, name) in paths or any(span.holds(start) for span in inside):
            continue  # an agent only another agent starts belongs to that path; one start is one path
        paths[entry.path, name] = AgentPath(
            path_id=re.sub(r"[^\w./-]+", "-", f"{entry.path}:{name}").strip("-")[:120],
            entry=name, file_path=entry.path, line=entry.line, tools=reader.tools[:12],
            metrics={"LC": reader.lc(), "CP": reader.cp(), "AP": reader.ap(), "RH": reader.rh(), "ES": reader.es()},
        )
    return list(paths.values()), settled


def _picks_what_runs(reader: _Reader) -> bool:
    """An agent object without tools or other agents only writes text."""
    if reader.site.sdk == "claude" or reader.site.tools:
        return True
    source = reader.project.get(reader.site.made.path)
    for start, end in source.arguments(reader.site.made.start)[:3]:
        opener = source.object_at(start, end)
        fields = source.fields(opener) if opener >= 0 else {}
        if opener < 0 or any(key.startswith("...") or key in ("handoffs", "agents", "subAgents", "mcpServers", "toolsets", "workflows") for key in fields):
            return True
    return False
