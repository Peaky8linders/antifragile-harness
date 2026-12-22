"""TypeScript and JavaScript: what the code on one path shows about each AIVSS metric.

The counterpart of ``_agent_metrics_py``. "On the path" means: in the functions
between the entry and the agent, in the code that makes the agent, or behind a
name used there, and never in what makes another agent.
"""

from __future__ import annotations

import re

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
    SOUNDS_LIKE_A_CHECK_RE,
    STORES_HISTORY,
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
from scanner.analyzers._agent_paths_ts import STARTS_TOOL_RE, Finder, chains_to
from scanner.analyzers._agent_project_ts import Project, Site, Span, Unit, names_between
from scanner.analyzers._agent_text_ts import STORES_HISTORY_RE, TextFlow
from scanner.analyzers._base import AnalyzerContext

_WEB_TOOL_RE = re.compile(
    r"\b(web_?[sS]earch\w{0,30}|google_?[sS]earch\w{0,20}|web_?[fF]etch\w{0,30}|WebSearch|WebFetch|urlContext|tavily\w{0,30}|Tavily\w{0,30}|firecrawl\w{0,30}|exaSearch)\b"
)
_HOSTED_WEB_RE = re.compile(r"\btype\s*:\s*['\"`](web_(?:search|fetch)\w{0,30})['\"`]")
_KEEPS_RE = re.compile(
    r"\bnew\s+(MemoryClient|ZepClient|Memory|LibSQLStore|PostgresStore|UpstashStore|RedisStore|SqliteSaver|PostgresSaver|RedisSaver|MongoDBSaver)\s*\("
    r"|\b(SqliteSaver|PostgresSaver|RedisSaver|MongoDBSaver)\s*\.\s*from\w{2,20}\s*\("
)
_KEEPS_SESSION_RE = re.compile(
    r"\bnew\s+(MemorySaver|InMemorySaver|InMemoryStore|InMemoryChatMessageHistory|ChatMessageHistory|BufferMemory|MemorySession)\s*\("
)
_A2A_RE = re.compile(r"\bA2AClient\b|\bA2ACardResolver\b")
_COMMAND_RE = re.compile(r"(?<![\w$.])(command|fullCommand)\s*:")
_CHECK_SETTING_RE = re.compile(r"(?<![\w$.])(canUseTool|toolInputGuardrails)\s*(?::\s*(?!false\b)|\()")
_APPROVAL_RE = re.compile(r"(?<![\w$.])(?:needsApproval|requireApproval|interruptBefore|interruptOn)\s*(?::\s*(?!false\b)|\()")
_TEST_RUN_RE = re.compile(
    r"\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|execaCommand|execAsync)\s*\(\s*(['\"`])([^'\"`\n]{1,80})\1(?:\s*,\s*\[([^\]]{0,200})\])?"
)
_TEST_COMMAND_RE = re.compile(r"(?:npx )?(?:jest|vitest|mocha|tsc|eslint|playwright|pytest|(?:npm|yarn|pnpm|bun)(?: run)? (?:test|lint|typecheck)|(?:go|cargo) test)\b")
_WRITES_RE = re.compile(r"\b(?:writeFile|writeFileSync|appendFile|exec|execSync|spawn|execa)\s*\(")
_CHANGES_FILES_RE = re.compile(r"write|edit|patch|createFile|saveFile|shell|bash|exec|runCommand|terminal", re.IGNORECASE)
_TOOL_NAME_RE = re.compile(r"\bname\s*:\s*['\"`]([^'\"`\n]{1,80})['\"`]")
_AS_TOOL_RE = re.compile(r"\.\s*asTool\s*\(")
_RETURNS_RE = re.compile(r"=>\s*\(?\s*\{(?=\s*(?:\}|\.\.\.|['\"\w$]+\s*[:,(}]))|\breturn\s*\(?\s*\{")
_NOTHING_RE = re.compile(r"\{\s*\}|\[\s*\]|undefined|null")
_OTHERS_KEYS = ("handoffs", "agents", "subAgents")
_MAX_READ = 100  # paths read per language; the rest is counted


class Agent:
    """One agent: its tools and the code behind them, whatever way leads there."""

    def __init__(self, project: Project, site: Site) -> None:
        self.project, self.site = project, site
        self.fields: dict[str, Span] = {}
        for start, end in project.get(site.made.path).arguments(site.made.start)[:3]:
            self.fields.update(project.fields_of(Span(site.made.path, start, end)))
        for key in ("options", "config"):
            self.fields.update(project.fields_of(self.fields[key]) if key in self.fields else {})
        self.tool_code = [s for s in project.follow(site.tools, 3) if not s.holds(site.call)]
        self.tools = self._tool_names()
        self.family: list[Agent] = []  # agents it hands work to: their tools and servers are on the same path

    def _tool_names(self) -> list[str]:
        names: list[str] = []

        def take(span: Span, depth: int = 0) -> None:
            source = self.project.get(span.path)
            code = source.code[span.start:span.end]
            lead = span.start + len(code) - len(code.lstrip())
            if depth > 4 or len(names) > 60 or lead >= span.end:
                return
            if source.code[lead] == "{":
                for key, start, end in source.fields(lead):
                    if key == "...":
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
                    elif source.code[start:end].lstrip().startswith("..."):
                        take(Span(span.path, start + source.code[start:end].index("...") + 3, end), depth + 1)
            else:
                name = re.match(r"(?:await\s+)?([A-Za-z_$][\w$]{0,60})\s*(\(|$)", source.code[lead:span.end])
                for behind in self.project.value_of(span.path, name.group(1), lead)[:2] if name else ():
                    returned = _RETURNS_RE.search(source.code if behind.path == span.path else self.project.get(behind.path).code, behind.start, behind.end)
                    if name and name.group(2) == "(" and returned:  # `tools: buildTools(session)`
                        take(Span(behind.path, returned.end() - 1, behind.end), depth + 1)
                    elif name and name.group(2) != "(":
                        take(behind, depth + 1)

        for span in self.site.tools:
            take(span)
        return sorted({label(name, "a tool") for name in names})

    def linked(self, finder: Finder) -> list[Span]:
        """The agents it hands over to or has as a tool."""
        values = [self.fields[key] for key in (*_OTHERS_KEYS, "tools") if key in self.fields]
        behind = [span for value in values for span in self.project.follow([value], 1)]
        return [made for span in behind if (made := finder.maker_in(span)) and made != self.site.made]

    def picks_what_runs(self) -> bool:
        """An agent object without tools or other agents only writes text."""
        if self.site.kind != "agent" or self.site.tools:
            return True
        return not self.fields or any(key in self.fields for key in ("...", *_OTHERS_KEYS, "mcpServers", "toolsets", "workflows"))


class _Reader:
    """One path to one agent, and what its code shows."""

    def __init__(self, flow: TextFlow, agent: Agent, chain: list[tuple[Unit, Span]], sites: list[Site], receives: dict[int, list[tuple[Site, Site]]]) -> None:
        self.project, self.flow, self.agent, self.site, self.chain = flow.project, flow, agent, agent.site, chain
        self.sites, self.receives = sites, receives
        self.on_path = list({id(unit): unit for unit, _call in chain}.values())
        everyone = [agent, *agent.family]
        ours = {one.site.agent for one in everyone}
        self.tools = sorted({tool for one in everyone for tool in one.tools})
        self.tool_code = [span for one in everyone for span in one.tool_code]
        self.tool_values = [span for one in everyone for span in one.site.tools]
        others = [s for s in sites if s.agent not in ours and s.call != self.site.call] if len(sites) < 200 else []
        bodies = [unit.body for unit in self.on_path if unit.body]
        mine = [*(span for one in everyone for span in (one.site.made, one.site.call)), *self.tool_code]
        self.foreign = tuple(dict.fromkeys(
            span for s in others for span in (s.made, s.call) if not any(own.holds(span) or span.holds(own) for own in mine)
        ))
        self.bodies = bodies
        self.code = self.project.follow([self.site.call, *(one.site.made for one in everyone), *bodies, *self.tool_code], 4, self.foreign)
        self.text = flow.reaching(self.site, chain)

    def _find(self, pattern: re.Pattern[str], spans: list[Span], strings: bool = False) -> tuple[re.Match[str], Span] | None:
        for span in spans:
            source = self.project.get(span.path)
            for found in pattern.finditer(source.text if strings else source.code, span.start, span.end):
                if not any(f.path == span.path and f.start <= found.start() < f.end for f in self.foreign):
                    return found, span
        return None

    def _line(self, path: str, at: int) -> int:
        return self.project.get(path).line_of(at)

    def _evidence(self, value: str, note: str, found: tuple[re.Match[str], Span]) -> Evidence:
        match, span = found
        return Evidence(value, note, span.path, self._line(span.path, match.start()))

    # ── LC ──

    def lc(self) -> Evidence:
        checks = self._checks()
        if checks:
            return ask(gate(checks))
        tool = next((t for span in self.tool_code if (t := self.flow.fetch_in(span))), None)
        web = None
        if tool is None:
            web = self._find(_WEB_TOOL_RE, self.tool_values, strings=self.site.kind == "claude")
            web = web or self._find(_HOSTED_WEB_RE, self.tool_values, strings=True)
        if web:
            match, span = web
            tool = Text("I", span.path, self._line(span.path, match.start()), f"what `{label(match.group(1), 'a tool')}` finds on the web")
        return control(self.text, tool, bool(self._find(_APPROVAL_RE, [self.site.call, self.site.made, *self.tool_code])))

    def _checks(self) -> str:
        found = []
        setting = self._find(_CHECK_SETTING_RE, [self.site.call, self.site.made, *self.tool_code])
        if setting:
            found.append(setting[0].group(1))
        body = self.site.unit.body
        if body and self.site.kind == "loop":
            code = self.project.get(body.path).code
            for call in STARTS_TOOL_RE.finditer(code, body.start, body.end):
                name = re.sub(r"\s", "", call.group(1) or "")
                before = code[max(0, call.start() - 40):call.start()].rstrip().removesuffix("await").rstrip()
                if name and before[-1:] in (";", "{", "}", "") and SOUNDS_LIKE_A_CHECK_RE.search(name):
                    found.append(f"{label(name.rpartition('.')[2], 'a function')}()")
        return listed(found) if found else ""

    # ── CP ──

    def cp(self) -> Evidence:
        for span in self.code:
            source = self.project.get(span.path)
            for match in _KEEPS_RE.finditer(source.code, span.start, span.end):
                keeper = match.group(1) or match.group(2)
                if any(f.path == span.path and f.start <= match.start() < f.end for f in self.foreign):
                    continue
                if keeper != "Memory" or self.project.library_of(span.path, "Memory").startswith(("@mastra/", "mem0")):
                    return self._evidence("C", keeps_for_good(keeper), (match, span))
        stored = self._find(STORES_HISTORY_RE, self.bodies) if self.text and self.text.loaded else None
        if stored:
            return self._evidence("C", STORES_HISTORY, stored)
        notes = memory_tools(self.tools)
        if notes:
            return notes
        if self.text and self.text.history:
            return Evidence("S", BRINGS_HISTORY, self.text.path, self.text.line)
        session = self._find(_KEEPS_SESSION_RE, self.code)
        if session:
            return self._evidence("S", keeps_while_running(session[0].group(1)), session)
        if self.text and self.text.loaded:
            return Evidence("S", LOADS_HISTORY, *self.text.loaded)
        return ask(LATER_TURN)

    # ── AP ──

    def ap(self) -> Evidence:
        for key in _OTHERS_KEYS:
            value = self.agent.fields.get(key)
            if value and not _NOTHING_RE.fullmatch(self.project.code(value).strip()):
                return Evidence("C", HANDS_OVER, value.path, self.project.line(value))
        as_tool = self._find(_AS_TOOL_RE, self.site.tools)
        if as_tool:
            return self._evidence("C", AGENT_AS_TOOL, as_tool)
        for span in self.tool_code:
            for other in self.sites:
                if other.agent != self.site.agent and span.holds(other.call):
                    name = next((t for t in self.tools if any(v == span for v in self.project.value_of(self.site.made.path, t))), "")
                    return Evidence("C", starts_another(name) if name else AGENT_AS_TOOL, span.path, self.project.line(other.call))
        for unit in self.on_path:
            passed = next((to for giver, to in self.receives.get(id(unit), []) if giver.agent == self.site.agent), None)
            if passed:
                return Evidence("C", ONE_AFTER_ANOTHER, unit.path, self.project.line(passed.call))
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
                    return self._evidence("P", tests_judge(writers), (match, span))
        return ask(JUDGE)

    # ── ES ──

    def es(self) -> Evidence:
        questions: list[str] = []
        for span in self.code:
            source = self.project.get(span.path)
            for match in _COMMAND_RE.finditer(source.code, span.start, span.end):
                opener = _opening(source.code, match.start())
                fields = {key: (start, end) for key, start, end in source.fields(opener)} if opener >= 0 else {}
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


def _handed_on(project: Project, unit: Unit, sites: list[Site]) -> list[tuple[Site, Site]]:
    """``(giver, receiver)`` for each agent in a function that is given the answer of another one."""
    body = unit.body
    if body is None or len({s.agent for s in sites}) < 2:
        return []
    source = project.get(unit.path)
    held: dict[str, set[int]] = {}
    values = [(name, Span(unit.path, start, source.end_of(start))) for _at, start, name in names_between(source, body.start, body.end)]
    for _ in range(2):
        for name, value in values:
            whose = {n for n, site in enumerate(sites) if value.holds(site.call)}
            whose = whose.union(*(held.get(used, ()) for used, _at in project.names_in(value)))
            if whose:
                held.setdefault(name, set()).update(whose)
    out = []
    for receiver in sites:
        whose = set().union(*(held.get(used, ()) for span in receiver.given for used, _at in project.names_in(span)))
        out += [(sites[n], receiver) for n in sorted(whose) if sites[n].agent != receiver.agent]
    return out


def _connect(project: Project, finder: Finder, agents: dict[tuple, Agent], receives: dict[int, list[tuple[Site, Site]]]) -> None:
    """Gives each agent the agents its work reaches."""
    handed: dict[tuple, list[tuple]] = {}
    for pairs in receives.values():
        for giver, to in pairs:
            handed.setdefault(giver.agent, []).append(to.agent)
    direct: dict[tuple, list[Agent]] = {}
    for first in list(agents.values()):
        known, edge = {first.site.agent}, [first]
        while edge and len(first.family) < 12:
            one = edge.pop(0)
            if one.site.agent not in direct:
                direct[one.site.agent] = [agents[who] for who in handed.get(one.site.agent, []) if who in agents]
                for made in one.linked(finder) if one.site.kind == "agent" else ():
                    site = finder.agent_at(made)
                    if site.agent not in agents:
                        agents[site.agent] = Agent(project, site)
                    direct[one.site.agent].append(agents[site.agent])
            for other in direct[one.site.agent]:
                if other.site.agent not in known:
                    known.add(other.site.agent)
                    first.family.append(other)
                    edge.append(other)


def read_typescript(ctx: AnalyzerContext, model_files: frozenset[str]) -> Reading:
    """One path per way in and agent. An agent that only another agent starts belongs to that path."""
    project = Project(ctx)
    finder = Finder(project, model_files)
    finder.find()
    agents: dict[tuple, Agent] = {}
    for site in finder.sites:
        if site.agent not in agents:
            agents[site.agent] = Agent(project, site)
    acting = [site for site in finder.sites if agents[site.agent].picks_what_runs()]
    inside = [span for who in {site.agent for site in acting} for span in agents[who].tool_code]
    in_files: dict[str, list[Span]] = {}
    for span in inside:
        in_files.setdefault(span.path, []).append(span)
    by_unit: dict[int, list[Site]] = {}
    for site in acting:
        by_unit.setdefault(id(site.unit), []).append(site)
    receives = {id(sites[0].unit): _handed_on(project, sites[0].unit, sites[:40]) for sites in by_unit.values()}

    _connect(project, finder, agents, receives)
    chains: dict[int, list[list[tuple[Unit, Span]]]] = {}
    ways_to: dict[tuple[str, str, tuple], tuple[Site, list[tuple[Unit, Span]]]] = {}
    for site in acting:
        if id(site.unit) not in chains:
            chains[id(site.unit)] = chains_to(project, site)
        for found in chains[id(site.unit)]:
            chain = [*found[:-1], (site.unit, site.call)]
            entry = chain[0][0]
            start = entry.body or chain[0][1]
            if len(ways_to) < 100_000 and not any(span.holds(start) for span in in_files.get(entry.path, ())):
                ways_to.setdefault((entry.path, entry.shown, site.agent), (site, chain))
    ordered = sorted(ways_to.items(), key=lambda item: item[1][1][0][0].entry is None)
    flow = TextFlow(project)
    paths: list[AgentPath] = []
    entered: set[tuple[str, str]] = set()
    skipped = 0
    for (path, name, who), (site, chain) in ordered:
        if (path, name) in entered and any(to.agent == who for _giver, to in receives.get(id(site.unit), [])):
            skipped += 1  # the next step of an agent that already has this path
            continue
        if len(paths) >= _MAX_READ:
            break
        entered.add((path, name))
        reader = _Reader(flow, agents[who], chain, acting, receives)
        paths.append(AgentPath(
            path_id=path_id(path, name), entry=name, file_path=path, line=chain[0][0].line, tools=reader.tools[:12],
            metrics={"LC": reader.lc(), "CP": reader.cp(), "AP": reader.ap(), "RH": reader.rh(), "ES": reader.es()},
            agent=(site.call.path, project.line(site.call)),
        ))
    followed = {place for site, chain in ways_to.values() for place in (site.made.path, site.call.path, *(unit.path for unit, _call in chain))}
    followed |= {place for site in finder.sites for place in (site.made.path, site.call.path)}
    return Reading(paths, max(0, len(ordered) - skipped - len(paths)), finder.open, finder.known | followed)
