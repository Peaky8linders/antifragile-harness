"""TypeScript and JavaScript: whose text reaches an agent.

The counterpart of ``_agent_text_py``. Each expression is read once and
remembered, because hundreds of routes can lead to one agent.
"""

from __future__ import annotations

import re
from dataclasses import replace

from scanner.analyzers._agent_common import label
from scanner.analyzers._agent_path_model import HISTORY_RE, Parts, Text, spread, stronger, strongest
from scanner.analyzers._agent_project_ts import Project, Site, Span, Unit, names_between
from scanner.analyzers._agent_text_py import ELSEWHERE_RE
from scanner.analyzers._js_flow import _KEYWORDS, _LIBRARY_CALL_RE

# A name with the members read from it (`body.messages`), or a member call (`.get(`).
_WORD_RE = re.compile(r"(?<![\w$])(\.\s*)?((?:this\s*\.\s*)?[A-Za-z_$][\w$]{0,60})(\s*(?:<[^<>(){};]{0,60}>\s*)?\()?")
_MEMBERS_RE = re.compile(r"(?:\s{0,40}[?!]?\.\s{0,40}[\w$]{1,60}|\s{0,40}\[[^\]\n]{0,60}\]){1,8}")
_LOOKUP_RE = re.compile(r"(?:get|find|load|fetch|select|query|lookup|retrieve|search|read|open|exists|count|delete|similaritySearch)(?:[A-Z]\w{0,60})?")
_BY_OTHERS = r"(?:Inbox|Unread\w{0,20}|E?[Mm]ails?|Tickets?|Issues?|Comments?|Reviews?|Attachments?|PullRequests?|News|Tweets?|Posts?)"
_READS_OTHERS_RE = re.compile(
    rf"(?:get|list|search|find)(?:[A-Z]\w{{0,30}})?{_BY_OTHERS}"
    rf"|(?:read|fetch|load|scrape|crawl|browse|open|download|visit)(?:[A-Z]\w{{0,30}})?(?:{_BY_OTHERS}|Web|Web[Pp]ages?|Pages?|Urls?|URLs?|Site|Website)"
    r"|innerText|textContent|innerHTML"
)
_READS_INDEX = frozenset({"similaritySearch", "similaritySearchWithScore", "getRelevantDocuments", "asRetriever"})
_ELSEWHERE = r"(?!\w{0,60}(?:Unread|Inbox|Mail|Gmail|Slack|Sms|Latest|New))"
LOADS_HISTORY_RE = re.compile(_ELSEWHERE + r"(?:get|load|fetch|find|read|list)\w{0,30}?(?:Messages|Chat|ChatHistory|History|Conversation|Thread)(?:(?:By|For)\w{0,30})?")
STORES_HISTORY_RE = re.compile(
    r"(?<![\w$])" + _ELSEWHERE + r"((?:save|insert|store|append|add|upsert|persist)\w{0,30}?(?:Messages?|Chat|ChatHistory|History|Conversation|Thread))\s*\("
)
_TERMINAL_RE = re.compile(r"\bprocess\s*\.\s*(?:argv|stdin)\b|\brl\s*\.\s*question\b|\breadline\b|\bprompts\s*\(|\binquirer\b")
_NOT_THE_MESSAGE = frozenset({
    "res", "response", "reply", "next", "say", "ack", "respond", "env", "client", "ctx", "context", "session", "user", "db", "logger",
})
_PUSH_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s*(?:\.\s*[\w$]{1,60}\s*)?\.\s*push\s*\(")


class TextFlow:
    """Follows text through one project."""

    def __init__(self, project: Project) -> None:
        self.project = project
        self._parts: dict[Span, Parts] = {}
        self._steps: dict[int, list[tuple[set[str], Parts]]] = {}

    def parts(self, span: Span) -> Parts:
        if span in self._parts:
            return self._parts[span]
        source = self.project.get(span.path)
        code, found = source.code, Parts()
        after = span.start
        for count, word in enumerate(_WORD_RE.finditer(code, span.start, span.end)):
            if count > 2_000:
                break
            if word.start() < after:
                continue
            name = "".join(word.group(2).split()).removeprefix("this.")
            here = (span.path, source.line_of(word.start()))
            member = bool(word.group(1)) and code[max(0, word.start() - 1):word.start()] != "."  # `...earlier` is a name
            if not member and name not in _KEYWORDS:
                members = _MEMBERS_RE.match(code, word.end(2), span.end)
                read = re.findall(r"[\w$]+", members.group(0)) if members else []
                found.names.append((name, any(HISTORY_RE.fullmatch(m) for m in read)))
            if word.group(3):
                if name in _READS_INDEX or (name == "invoke" and "retriev" in code[max(span.start, word.start() - 40):word.start()].lower()):
                    found.texts.append(Text("S", *here, "a search over documents"))
                elif LOADS_HISTORY_RE.fullmatch(name):
                    theirs = ELSEWHERE_RE.search(source.imports.get(name, ("", ""))[0])
                    kind = Text("I", *here, f"what `{label(name, 'a function')}()` reads") if theirs else Text("H", *here, "the earlier conversation", loaded=here)
                    found.texts.append(kind)
                elif _READS_OTHERS_RE.fullmatch(name):
                    found.texts.append(Text("I", *here, f"what `{label(name, 'a function')}()` reads"))
                if _LOOKUP_RE.fullmatch(name):  # `loadReport(id)`: what comes back is what was stored
                    after = source.file.close(word.end() - 1)
        fetched = self.fetch_in(span)
        if fetched:
            found.texts.append(fetched)
        if _TERMINAL_RE.search(code, span.start, span.end):
            found.texts.append(Text("T", span.path, source.line_of(span.start), "the terminal"))
        found.names = list(dict.fromkeys(found.names))
        self._parts[span] = found
        return found

    def fetch_in(self, span: Span) -> Text | None:
        """A page at an address that the code does not fix."""
        source = self.project.get(span.path)
        for count, call in enumerate(_LIBRARY_CALL_RE.finditer(source.code, span.start, span.end)):
            if count > 20:
                break
            arguments = source.arguments(call.end() - 1)
            address = source.text[slice(*arguments[0])].strip()[:2_000] if arguments else ""
            if address and source.file.origin(address, call.start()) == "input":
                return Text("I", span.path, source.line_of(call.start()), "a page it fetches")
        return None

    def _spread(self, unit: Unit, known: dict[str, Text]) -> dict[str, Text]:
        """``known`` names, and every name inside ``unit`` that their text is passed on to."""
        if id(unit) not in self._steps:
            self._steps[id(unit)] = self._read_steps(unit)
        return spread(self._steps[id(unit)], known)

    def _read_steps(self, unit: Unit) -> list[tuple[set[str], Parts]]:
        body = unit.body
        if body is None:
            return []
        source = self.project.get(unit.path)
        steps = []
        for position, start, name in names_between(source, body.start, body.end):
            parts = self.parts(Span(unit.path, start, min(source.end_of(start), start + 8_000)))
            if HISTORY_RE.fullmatch(name) and not source.code.startswith(name, position):  # `const { messages } = await req.json()`
                parts = Parts([(held, True) for held, _turns in parts.names], parts.texts)
            steps.append(({name}, parts))
        for count, push in enumerate(_PUSH_RE.finditer(source.code, body.start, body.end)):
            if count > 100:
                break
            steps.append(({push.group(1)}, self.parts(Span(unit.path, push.end(), source.file.close(push.end() - 1)))))
        return steps

    def _handed_in(self, unit: Unit) -> dict[str, Text]:
        """What people send to a route or a bot."""
        if unit.entry is None or unit.function is None:
            return {}
        text = Text("D", unit.path, unit.line, "a request")
        known: dict[str, Text] = {}
        for number, names in enumerate(unit.function.params[:4]):
            for name in names:
                if name not in _NOT_THE_MESSAGE or (number == 0 and len(names) == 1):
                    known[name] = replace(text, history=bool(HISTORY_RE.fullmatch(name)))
        if unit.function.name == "onChatMessage":
            known["messages"] = replace(text, history=True)
        return known

    def reaching(self, site: Site, chain: list[tuple[Unit, Span]]) -> Text | None:
        """The strongest kind of text that reaches the agent along the path."""
        entry = chain[0][0]
        known = self._handed_in(entry)
        for (unit, call), (target, _next) in zip(chain, chain[1:], strict=False):
            known = self._spread(unit, known)
            source = self.project.get(call.path)
            passed: dict[str, Text] = {}
            for names, (start, end) in zip(target.function.params if target.function else (), source.arguments(call.start), strict=False):
                whole = Span(call.path, start, end)
                fields = self.project.fields_of(whole) if len(names) > 1 else {}
                for name in names:
                    text = strongest(self.parts(fields.get(name, whole)), known) if name in fields or not fields else None
                    if text:
                        passed[name] = text
            known = passed
        known = self._spread(site.unit, known)
        found: Text | None = None
        for span in site.given:
            found = stronger(found, strongest(self.parts(span), known))
        if found and found.kind == "D" and found.path == entry.path:
            return replace(found, line=self.project.line(chain[0][1]))
        return found
