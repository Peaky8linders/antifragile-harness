"""Python: whose text reaches an agent.

Text is followed through assignments and arguments, from what people send, pages
the code fetches or a terminal, to what the agent is given. The parts of each
expression are read once and remembered: hundreds of routes can lead to one agent.
"""

from __future__ import annotations

import ast
import re
from dataclasses import replace

from scanner.analyzers._agent_code import bound_in, handed_on, roots_used, walk
from scanner.analyzers._agent_common import label
from scanner.analyzers._agent_path_model import HISTORY_RE, Parts, Text, spread, stronger, strongest
from scanner.analyzers._agent_paths_py import Chain, Site, WaysIn, is_command_line, matched_arguments
from scanner.analyzers._agent_project_py import Project, Unit, keyword_of, last_of, name_of, root_of
from scanner.analyzers._js_flow import URL_WORD_RE, prefix_fixes_host
from scanner.analyzers._model_access import _callee

_WIDGETS = frozenset({"chat_input", "text_input", "text_area", "receive_text", "receive_json"})
_TERMINAL_CALLS = frozenset({"input", "parse_args", "Prompt.ask", "typer.prompt", "click.prompt"})
_REQUEST_PARTS = frozenset({"json", "form", "args", "values", "data", "POST", "GET", "body", "query_params", "get_json", "get_data"})
_NOT_TEXT_RE = re.compile(
    r"\b(?:int|float|bool|UUID\w*|date|datetime|Session|AsyncSession|Depends|Security|BackgroundTasks|Response|User|Settings|Literal)\b"
)
_NOT_THE_MESSAGE = frozenset({"say", "ack", "ctx", "context", "db", "session", "response", "user", "current_user", "background_tasks"})
_BY_OTHERS = r"(?:inbox|e?mails?|unread\w*|tickets?|issues?|comments?|reviews?|attachments?|pull_requests?|news|tweets?|posts?)"
_READS_OTHERS_RE = re.compile(
    rf"(?:get|list|search|find)_?(?:\w{{1,30}}_)?{_BY_OTHERS}"
    rf"|(?:read|fetch|load|scrape|crawl|browse|open|download|visit)_?(?:\w{{1,30}}_)?(?:{_BY_OTHERS}|web|web_?pages?|pages?|urls?|site|website)",
    re.IGNORECASE,
)
# Where other people write: what `get_thread()` of such a module returns is their text, not the agent's memory.
ELSEWHERE_RE = re.compile(r"zendesk|gmail|slack|intercom|freshdesk|helpscout|twilio|outlook|mail|imap|hubspot|jira|github|linear|discord|telegram", re.IGNORECASE)
_HTTP_NAMES_RE = re.compile(r"(?:\w{1,30}_)?(?:http|client|session)", re.IGNORECASE)
# `load_report(key)`: what comes back is what was stored, not what the caller typed.
_LOOKUP_RE = re.compile(r"(?:get|find|load|fetch|select|query|lookup|retrieve|search|similarity_search|read|open|exists|count|delete)(?:_\w{1,60})?")
_HTTP_MODULES = frozenset({"requests", "httpx", "aiohttp", "urllib", "urllib3", "curl_cffi", "cloudscraper"})
_INDEX_READS = frozenset({
    "similarity_search", "similarity_search_with_score", "get_relevant_documents", "aget_relevant_documents", "as_retriever", "retrieve",
})
_ELSEWHERE = r"(?!\w{0,60}(?:unread|inbox|mail|slack|sms|new_|latest))"
_ABOUT = r"(?:_(?:by|for|from|of|to)_\w{1,30})?"
LOADS_HISTORY_RE = re.compile(
    _ELSEWHERE + r"(?:get|load|fetch|find|read|list)_(?:\w{1,30}_)?(?:messages|chat|history|conversation|thread)" + _ABOUT, re.IGNORECASE
)
STORES_HISTORY_RE = re.compile(
    _ELSEWHERE + r"(?:save|insert|store|append|add|upsert|persist)_(?:\w{1,30}_)?(?:messages?|chat|history|conversation|turns?)" + _ABOUT, re.IGNORECASE
)


class TextFlow:
    """Follows text through one project."""

    def __init__(self, project: Project, ways: WaysIn) -> None:
        self.project, self.ways = project, ways
        self._parts: dict[int, Parts] = {}
        self._steps: dict[int, list[tuple[set[str], Parts]]] = {}
        self._clients: dict[tuple[str, str], bool] = {}
        self._runs: dict[int, str] = {}  # call → the agents it can run, as `a,b`
        self._run_by: dict[int, str] = {}  # function → the same, when it has one such call

    # ── Whose answer goes to whom ──

    def know(self, sites: list[Site]) -> None:
        """Remembers which call runs which agent; one call can run either of two."""
        found: dict[int, set[str]] = {}
        for site in sites:
            found.setdefault(id(site.call), set()).add(site.agent)
        self._runs = {call: ",".join(sorted(who)) for call, who in found.items()}
        by_unit: dict[int, set[str]] = {}
        for site in sites:
            by_unit.setdefault(id(site.unit), set()).add(self._runs[id(site.call)])
        self._run_by = {unit: next(iter(who)) for unit, who in by_unit.items() if len(who) == 1}

    def agents_of(self, unit: Unit, call: ast.Call) -> str:
        """Which agents a call can run, "" for none; also through a function that runs one."""
        return self._runs.get(id(call), "") or self._run_by.get(id(self.project.target(unit, call)), "")

    def handed_on(self, unit: Unit) -> list[tuple[ast.Call, str, str]]:
        """``(run, giver, receiver)`` for each agent that a function gives the answer of another one."""
        if "handed on" not in unit.seen:
            unit.seen["handed on"] = handed_on(unit.nodes, [(call, who) for call in unit.calls if (who := self.agents_of(unit, call))])
        found: list[tuple[ast.Call, str, str]] = unit.seen["handed on"]
        return found

    # ── Where text comes from ──

    def source(self, call: ast.Call, unit: Unit) -> Text | None:
        name = _callee(call.func)
        receiver, _, last = name.rpartition(".")
        here = (unit.path, call.lineno)
        if last in _WIDGETS:
            return Text("D", *here, "what people type")
        if name in _TERMINAL_CALLS or last == "parse_args":
            return Text("T", *here, "the terminal")
        if self._fetches(call, unit, receiver, last):
            return Text("I", *here, "a page it fetches")
        if last in ("inner_text", "text_content", "inner_html") or (last == "content" and receiver.endswith("page")):
            return Text("I", *here, "a page it opens")
        if _READS_OTHERS_RE.fullmatch(last):
            return Text("I", *here, f"what `{label(last, 'a function')}()` reads")
        if last in _INDEX_READS or (last in ("invoke", "ainvoke") and "retriev" in receiver.lower()):
            return Text("S", *here, "a search over documents")
        if LOADS_HISTORY_RE.fullmatch(last):
            module = self.project.imports(unit.path).get(name.split(".")[0], ("", ""))[0]
            if ELSEWHERE_RE.search(f"{module} {receiver}"):
                return Text("I", *here, f"what `{label(last, 'a function')}()` reads")
            return Text("H", *here, "the earlier conversation", loaded=here)
        return None

    def _fetches(self, call: ast.Call, unit: Unit, receiver: str, last: str) -> bool:
        """An HTTP request to an address the code does not fix."""
        address = call.args[0] if call.args else keyword_of(call, "url")
        if address is None or last not in ("get", "request", "fetch", "stream", "urlopen", "goto") or self._fixed(address):
            return False
        if last == "urlopen":
            return True
        owner = receiver.split(".")[-1]
        if self._is_client(unit.path, owner):
            return True  # otherwise a dict or a database can have a `get` too
        return bool(_HTTP_NAMES_RE.fullmatch(owner)) and any(URL_WORD_RE.search(n) for n in roots_used(address))

    def _is_client(self, path: str, name: str) -> bool:
        """``httpx``, or ``client`` when ``client = httpx.Client()``. A database session has a ``get`` too."""
        if (path, name) not in self._clients:
            module = self.project.imports(path).get(name, ("", ""))[0]
            made = [root_of(value) for value in self.project.bindings(path).get(name, [])[:4] if isinstance(value, ast.Call)]
            roots = [module.split(".")[0], *(self.project.imports(path).get(r, (r, ""))[0].split(".")[0] for r in made)]
            self._clients[path, name] = any(root in _HTTP_MODULES for root in roots)
        return self._clients[path, name]

    @staticmethod
    def _fixed(address: ast.expr) -> bool:
        """``"https://api.example.org"``, ``API``, ``f"{API}/stock/{sku}"``: whoever fills in the rest does not choose the host."""
        for _ in range(12):
            if isinstance(address, ast.BinOp):
                address = address.left
            elif isinstance(address, ast.JoinedStr) and address.values:
                address = address.values[0]
                if isinstance(address, ast.Constant):
                    return prefix_fixes_host(str(address.value))
            elif isinstance(address, ast.FormattedValue):
                address = address.value
            else:
                break
        return isinstance(address, ast.Constant) or name_of(address).isupper() or name_of(address) in ("base_url", "api_url", "BASE")

    # ── Expressions ──

    def parts(self, node: ast.AST, unit: Unit) -> Parts:
        if id(node) in self._parts:
            return self._parts[id(node)]
        found = Parts()
        for inner in self._carried(node, unit):
            if isinstance(inner, ast.Name) and inner.id not in ("self", "cls"):
                found.names.append((inner.id, False))
            elif isinstance(inner, ast.Call):
                text = self.source(inner, unit)
                if text:
                    found.texts.append(text)
            elif isinstance(inner, (ast.Attribute, ast.Subscript)):
                self._read_member(inner, unit, found)
        found.names = list(dict.fromkeys(found.names))
        self._parts[id(node)] = found
        return found

    def _carried(self, node: ast.AST, unit: Unit) -> list[ast.AST]:
        """The parts of an expression whose text ends up in its value: not the key of a lookup, not a number."""
        pending: list[ast.AST] = [node]
        out: list[ast.AST] = []
        while pending and len(out) < 600:
            inner = pending.pop()
            if isinstance(inner, ast.Attribute) and self._holds_no_text(inner, unit):
                continue
            out.append(inner)
            if isinstance(inner, ast.Call) and _LOOKUP_RE.fullmatch(last_of(_callee(inner.func))):
                pending.append(inner.func)
            else:
                pending += ast.iter_child_nodes(inner)
        return out

    def _holds_no_text(self, node: ast.Attribute, unit: Unit) -> bool:
        """``body.order_id`` when the class of ``body`` says ``order_id: int``."""
        param = next((p for p in unit.params if p.arg == node.value.id), None) if isinstance(node.value, ast.Name) else None
        if param is None or param.annotation is None:
            return False
        kind = self.project.annotated(unit.path, param.annotation)
        given = self.project.file(kind[0]).annotations.get(node.attr, []) if kind else []
        return bool(given) and all(_NOT_TEXT_RE.search(ast.unparse(a) if len(list(walk(a))) < 20 else "") for a in given)

    @staticmethod
    def _read_member(node: ast.Attribute | ast.Subscript, unit: Unit, found: Parts) -> None:
        root = root_of(node)
        key = node.attr if isinstance(node, ast.Attribute) else node.slice.value if isinstance(node.slice, ast.Constant) else ""
        if isinstance(node, ast.Attribute):
            if root in ("request", "req") and node.attr in _REQUEST_PARTS:
                found.texts.append(Text("D", unit.path, node.lineno, "a request"))
            elif root == "sys" and node.attr == "argv":
                found.texts.append(Text("T", unit.path, node.lineno, "the terminal"))
            elif root in ("self", "cls") and isinstance(node.value, ast.Name):
                found.names.append((f"self.{node.attr}", False))
        if root and isinstance(key, str) and HISTORY_RE.fullmatch(key):
            found.names.append((root, True))

    def spread(self, unit: Unit, known: dict[str, Text]) -> dict[str, Text]:
        """``known`` names, and every name inside ``unit`` that their text is passed on to."""
        if id(unit) not in self._steps:
            steps = [(roots_used(target), self.parts(value, unit)) for node in unit.nodes for target, value in bound_in(node)]
            self._steps[id(unit)] = [(targets, parts) for targets, parts in steps if targets and (parts.names or parts.texts)][:2_000]
        return spread(self._steps[id(unit)], known)

    # ── Along a path ──

    def _handed_in(self, unit: Unit) -> dict[str, Text]:
        """What people send to a route, a bot handler or a widget's function."""
        if is_command_line(unit):
            return {p.arg: Text("T", unit.path, unit.line, "the terminal") for p in unit.params}
        if not self.ways.handler(unit):
            return {}
        out: dict[str, Text] = {}
        arguments = getattr(unit.node, "args", None)
        defaults = dict(zip([p.arg for p in reversed(unit.params)], reversed(getattr(arguments, "defaults", [])), strict=False))
        for param in unit.params:
            default = defaults.get(param.arg)
            provided = isinstance(default, ast.Call) and last_of(_callee(default.func)) in ("Depends", "Security")
            words = {name_of(n) for n in walk(param.annotation)} - {""} if param.annotation is not None else set()
            if not provided and not _NOT_TEXT_RE.search(" ".join(sorted(words))) and param.arg not in _NOT_THE_MESSAGE:
                turns = bool(HISTORY_RE.fullmatch(param.arg)) and ("str" not in words or bool(words & {"list", "List", "Sequence"}))
                out[param.arg] = Text("D", unit.path, unit.line, "a request", turns)
        return out

    def reaching(self, site: Site, chain: Chain) -> Text | None:
        """The strongest kind of text that reaches the agent along the path."""
        entry = chain[0][0]
        known = self._handed_in(entry)
        for (unit, call), (target, _next) in zip(chain, chain[1:], strict=False):
            known = self.spread(unit, known)
            passed: dict[str, Text] = {}
            for param, value in matched_arguments(target, call):
                text = strongest(self.parts(value, unit), known)
                if text:
                    passed[param] = text
            known = passed
        known = self.spread(site.unit, known)
        found: Text | None = None
        for value in site.given:
            found = stronger(found, strongest(self.parts(value, site.unit), known))
        if found and found.kind == "D" and found.path == entry.path:
            return replace(found, line=chain[0][1].lineno)  # where the entry hands it on
        return found
