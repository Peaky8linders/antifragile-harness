"""TypeScript and JavaScript: what a name stands for across a project's files.

There is no parser here (see ``_js_flow``). A name is followed to its value in
the same file or through an import, a call to the function it reaches, and an
object literal to its fields, also through ``...spread`` and variables.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field

from scanner.analyzers._agent_common import label
from scanner.analyzers._agent_path_model import product_code
from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._js_flow import (
    _KEYWORDS,
    _MAX_SOURCE_CHARS,
    JS_EXTENSIONS,
    _bound_names,
    _expression_end,
    _File,
    _Function,
    resolve_import,
    split_strings,
    strip_comments,
)

TYPES = r"(?:<[^<>(){};]{0,80}>\s*)?"
_NAME_RE = re.compile(r"(?<![\w$.])(?:this\s*\.\s*)?([A-Za-z_$][\w$]{0,60})")
_SPACE_RE = re.compile(r"\s*")
_ONE_NAME_RE = re.compile(r"(?:this\s{0,20}\.\s{0,20})?([A-Za-z_$][\w$]{0,60})")
_CALLED_RE = re.compile(rf"(?<![\w$])([A-Za-z_$][\w$]{{0,60}})\s{{0,20}}{TYPES}(\()")
_FIELD_KEY_RE = re.compile(r"(?:async\s{1,20}|get\s{1,20})?['\"]?([A-Za-z_$][\w$-]{0,80})['\"]?\s*(\?\s{0,20}:|:|\(|$|=)")

_FROM_RE = re.compile(r"\bfrom\s{0,20}['\"]([^'\"\n]{1,200})['\"]")
_MAX_CLAUSE = 2_000
_REQUIRE_RE = re.compile(
    r"\b(?:const|let|var)\s+(\{[^{}]{0,500}\}|[A-Za-z_$][\w$]{0,60})\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*['\"]([^'\"\n]{1,200})['\"]"
)
_REEXPORT_RE = re.compile(r"\bexport\s*(\{[^{}]{0,1000}\}|\*)\s*from\s*['\"]([^'\"\n]{1,200})['\"]")
_DEFAULT_RE = re.compile(r"\bexport\s+default\s+(?:async\s+)?")
_ALIAS_RE = re.compile(r"^(?:@/|~/|\$lib/|src/)")

_SCOPED_RE = re.compile(r"(@[\w.-]{1,60}/[\w.-]{1,60})")
_INJECTED = r"@Inject\(\s*['\"`]?([\w.-]{1,60})['\"`]?\s*\)\s*(?:(?:private|public|protected|readonly)\s+){0,3}"

_FILE_ROUTE_RE = re.compile(r"(?:^|/)(?:app|routes)/((?:[^/]+/)*)(?:route|\+server)\.[cm]?[jt]sx?$")
_PAGE_ROUTE_RE = re.compile(r"(?:^|/)pages/(api/.+?)(?:/index)?\.[cm]?[jt]sx?$")
_VERBS = "GET|POST|PUT|PATCH|DELETE"
_WRAPPED_ROUTE_RE = re.compile(rf"\bexport\s+const\s+({_VERBS})\s*(?::[^=\n]{{1,80}})?=\s*[\w$.]{{1,60}}\s*(\()")
_ROUTED_RE = re.compile(r"(?<![\w$])[\w$]{1,40}\s*\.\s*(get|post|put|patch|delete|all)\s*(\()\s*['\"`](/[^'\"`\s]{0,120})['\"`]\s*,")
_ROUTE_OBJECT_RE = re.compile(r"\.\s*route\s*\(\s*(\{)")
_EVENT_RE = re.compile(
    r"(?:\b(?:app|bot|slack|slackApp)\s*\.\s*(?:message|event|command|hears|action)"
    r"|\b[\w$]{1,40}\s*\.\s*on\s*\(\s*['\"](?:message\w{0,20}|text|chat\w{0,20}|app_mention|interactionCreate)['\"]\s*,"
    r"|\b[\w$]{1,40}\s*\.\s*on\s*\(\s*Events\s*\.\s*(?:Message|Interaction)Create\s*,|\.\s*(?:mutation|query|subscription))\s*(\(?)"
)
_DECORATORS = r"(?:@\w{1,40}(?:\([^()]{0,200}\))?\s*)"
_NEST_RE = re.compile(
    rf"@(Get|Post|Put|Patch|Delete|All|Sse|SubscribeMessage|MessagePattern)\(\s*(?:['\"`]([^'\"`\n]{{0,100}})['\"`])?\s*\)\s*{_DECORATORS}{{0,8}}"
    r"(?:(?:public|private|protected|async)\s+){0,3}[A-Za-z_$][\w$]{0,60}\s*(\()"
)
_CONTROLLER_RE = re.compile(r"@Controller\(\s*(?:['\"`]([^'\"`\n]{0,100})['\"`])?")
_WRAPPED_RE = re.compile(r"[\w$.]{1,60}\s{0,40}\(\s*")
_FUNCTION_START_RE = re.compile(r"(?:async\b\s*)?(?:function\b[^(]{0,60})?")
_SERVER_ACTIONS_RE = re.compile(r"\A\s*['\"]use server['\"]")
_ADDRESS_RE = re.compile(r"/[\w/{}\[\]:.*\-]{0,100}", re.ASCII)
_MAX_WORDS = 2_000  # read in one piece of code: more than a long function has
_MAX_NAMES = 300  # looked up in one piece of code
_MAX_PIECES = 120  # pieces of code followed from one path
_MAX_HANDLERS = 400  # per file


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

    @property
    def body(self) -> Span | None:
        return Span(self.path, *self.function.body) if self.function else None


def _routes(address: str) -> str:
    """``/api/chat`` for the folders of a file route: ``(group)`` and ``@slot`` are not part of the address."""
    parts = [p for p in address.split("/") if p and not re.fullmatch(r"\(.*\)|@.*", p)]
    return "/" + "/".join(parts)


class SourceFile:
    def __init__(self, path: str, content: str) -> None:
        self.path = path
        self.text = strip_comments(content)
        self.file = _File(content, self.text, split_strings(self.text)[0])
        self.code = self.file.code
        self.functions: dict[str, _Function] = {}
        for function in self.file.functions:
            if "@" in self.code[slice(*function.params_span)]:  # `create(@Body() body: ChatDto)`
                given = [re.sub(_DECORATORS, "", self.text[s:e]).strip() for s, e in self.arguments(function.params_span[0])]
                function.params = [_bound_names(piece) for piece in given]
                function.names = frozenset(name for names in function.params for name in names)
            if function.name:
                self.functions.setdefault(function.name, function)
        self.values = sorted(
            (position, start, name) for (name, _scope), entries in self.file.values.items() for position, start in entries
        )
        self.imports: dict[str, tuple[str, str]] = {}
        self.stars: list[str] = []
        for match in _FROM_RE.finditer(self.text):
            start = self.text.rfind("import", max(0, match.start() - _MAX_CLAUSE), match.start())
            clause = self.text[start + 6:match.start()] if start >= 0 else ";"
            if not re.search(r"[;'\"]", clause):
                self._read_import(" ".join(clause.split()), match.group(1))
        for pattern in (_REQUIRE_RE, _REEXPORT_RE):
            for match in pattern.finditer(self.text):
                self._read_import(match.group(1), match.group(2))
        self.calls: dict[str, list[int]] = {}  # name → where it is called
        defined = {function.params_span[0] for function in self.file.functions}
        for match in _CALLED_RE.finditer(self.code):
            if match.start(2) not in defined:  # `ask(dto) {` defines it
                self.calls.setdefault(match.group(1), []).append(match.start(2))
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

    def line_of(self, at: int) -> int:
        return self.file.line_of(at)

    def arguments(self, opener: int) -> list[tuple[int, int]]:
        """Where each argument of the call, or each item of the object or list, at ``opener`` is."""
        close, pairs, code = min(self.file.close(opener), len(self.text)), self.file.pairs, self.code
        out: list[tuple[int, int]] = []
        start = at = opener + 1
        while at < close and len(out) < 200:
            if code[at] in "([{" and at in pairs:
                at = pairs[at] + 1
                continue
            if code[at] == ",":
                out.append((start, at))
                start = at + 1
            at += 1
        if code[start:close].strip():
            out.append((start, close))
        return out

    def fields(self, opener: int) -> list[tuple[str, int, int]]:
        """``{ messages, tools: x }`` → each key with where its value is; a shorthand is its own value, ``...x`` has the key ``...``."""
        found: list[tuple[str, int, int]] = []
        for start, end in self.arguments(opener):
            start = self.skip(start, end)
            key = _FIELD_KEY_RE.match(self.text, start, end)
            if key and key.group(2) in (":", "("):
                found.append((key.group(1), key.end() if key.group(2) == ":" else start, end))
            elif key and not key.group(2):
                found.append((key.group(1), start, end))
            elif self.code[start:end].lstrip().startswith("..."):
                found.append(("...", start + self.code[start:end].index("...") + 3, end))
        return found

    def skip(self, start: int, end: int) -> int:
        """The first character that is no space."""
        space = _SPACE_RE.match(self.code, start, end)
        return space.end() if space else start

    def object_at(self, start: int, end: int) -> int:
        """The ``{`` an expression starts with, or -1."""
        while start < end and self.code[start] in " \t\r\n(":
            start += 1
        return start if start < end and self.code[start] == "{" else -1

    # ── Handlers ──

    def _read_handlers(self) -> dict[int | str, str]:
        """Entry names by where the handler's parameters start, or by the handler's own name."""
        found: dict[int | str, str] = {}
        for match in _some(_ROUTED_RE.finditer(self.text)):
            address = match.group(3)
            self._handler_in(match.start(2), f"{match.group(1).upper()} {address}" if _ADDRESS_RE.fullmatch(address) else "", found)
        routed = _FILE_ROUTE_RE.search(self.path)
        for match in _some(_WRAPPED_ROUTE_RE.finditer(self.code)) if routed else ():  # export const POST = withAuth(async (req) => ...)
            address = _routes(routed.group(1)) if routed else ""
            self._handler_in(match.start(2), f"{match.group(1)} {address}" if _ADDRESS_RE.fullmatch(address) else "", found)
        for match in _some(_EVENT_RE.finditer(self.text)):
            opener = match.end() - 1 if match.group(1) else self.text.rfind("(", match.start(), match.end())
            if opener > 0:
                self._handler_in(opener, "", found)
        for match in _some(_ROUTE_OBJECT_RE.finditer(self.code)):  # fastify.route({ method: 'POST', url: '/ask', handler })
            fields = {key: (start, end) for key, start, end in self.fields(match.start(1))}
            if "handler" in fields and "url" in fields:
                verb, address = (self.text[slice(*fields[key])].strip().strip("'\"`") if key in fields else "" for key in ("method", "url"))
                shown = f"{verb} {address}" if verb in _VERBS.split("|") and _ADDRESS_RE.fullmatch(address) else ""
                begin = _FUNCTION_START_RE.match(self.code, self.skip(*fields["handler"]), fields["handler"][1])
                found.setdefault(begin.end() if begin else fields["handler"][0], shown)
        controller = _CONTROLLER_RE.search(self.text)
        for match in _some(_NEST_RE.finditer(self.text)) if controller or "@SubscribeMessage" in self.text else ():
            address = _routes(f"{controller.group(1) or ''}/{match.group(2) or ''}") if controller else ""
            verb = match.group(1).upper()
            plain = _ADDRESS_RE.fullmatch(address) and verb in _VERBS.split("|")
            found.setdefault(match.start(3), f"{verb} {address}" if plain else "")
        return found

    def _handler_in(self, opener: int, shown: str, found: dict[int | str, str]) -> None:
        for first, end in self.arguments(opener)[-3:]:
            start = self.skip(first, end)
            wrapped = _WRAPPED_RE.match(self.code, start, end)
            for at in (start, wrapped.end() if wrapped else start):
                begin = _FUNCTION_START_RE.match(self.code, at, end)
                found.setdefault(begin.end() if begin else at, shown)
            name = self.code[start:end].strip().rpartition(".")[2]
            if re.fullmatch(r"[A-Za-z_$][\w$]{0,60}", name):
                found.setdefault(name, shown)


def _some(matches: Iterator[re.Match[str]]) -> Iterator[re.Match[str]]:
    for count, match in enumerate(matches):
        if count > _MAX_HANDLERS:
            return
        yield match


class Project:
    """The product's JavaScript and TypeScript files; each is read only when a path leads to it."""

    def __init__(self, ctx: AnalyzerContext) -> None:
        self.packages = {  # `@acme/ai` → the folder of that package in a monorepo
            name.group(1): path.rpartition("/")[0] for path, content in product_code(ctx, ("package.json",)).items()
            if (name := re.search(r'"name"\s*:\s*"([^"\n]{1,100})"', content[:4_000]))
        }
        self.contents = {path: content for path, content in product_code(ctx, JS_EXTENSIONS).items() if len(content) <= _MAX_SOURCE_CHARS}
        self.known = set(self.contents)
        self._files: dict[str, SourceFile] = {}
        self._units: dict[tuple[str, int], Unit] = {}
        self._callers: dict[int, list[tuple[Unit, Span]]] = {}
        self._names: dict[Span, list[tuple[str, int]]] = {}
        self._fields: dict[Span, dict[str, Span]] = {}
        self._endings: dict[str, str] = {}
        for path in sorted(self.known, key=lambda p: (p.count("/"), p)):
            parts = re.sub(r"(?:/index)?\.\w+$", "", path).split("/")
            for start in range(len(parts)):
                self._endings.setdefault("/".join(parts[start:]), path)

    def get(self, path: str) -> SourceFile:
        if path not in self._files:
            self._files[path] = SourceFile(path, self.contents[path])
        return self._files[path]

    def code(self, span: Span) -> str:
        return self.get(span.path).code[span.start:span.end]

    def line(self, span: Span) -> int:
        return self.get(span.path).line_of(span.start)

    def target(self, path: str, specifier: str) -> str:
        """The project file an import names: ``./agent``, ``@/lib/agent``."""
        if specifier.startswith("."):
            return resolve_import(path, specifier, self.known) or ""
        if _ALIAS_RE.match(specifier):
            return self._endings.get(re.sub(r"\.\w{2,3}$", "", _ALIAS_RE.sub("", specifier)), "")
        return self._package(specifier)

    def _package(self, specifier: str) -> str:
        """A package of the same repository: ``@acme/ai`` in ``packages/ai/src/index.ts``."""
        scoped = _SCOPED_RE.match(specifier)
        name = scoped.group(1) if scoped else specifier.partition("/")[0]
        folder, inner = self.packages.get(name), specifier[len(name):].strip("/")
        places = [folder] if folder else [f"{group}/{name.partition('/')[2]}" for group in ("packages", "libs")] if scoped else []
        for place in places:
            for ending in (f"{place}/src/{inner}", f"{place}/{inner}") if inner else (f"{place}/src", place, f"{place}/src/main", f"{place}/lib"):
                found = self._endings.get(ending.strip("/"), "")
                if found:
                    return found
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
            if count > _MAX_WORDS or len(seen) > _MAX_NAMES:
                return
            name = match.group(1)
            if name in seen or name in _KEYWORDS:
                continue
            if code[match.end():match.end() + 3].lstrip().startswith(":") and code[max(0, match.start() - 60):match.start()].rstrip()[-1:] in ("{", ","):
                continue
            seen.add(name)
            yield name, match.start()

    def follow(self, spans: list[Span], steps: int = 4, skip: tuple[Span, ...] = ()) -> list[Span]:
        """``spans`` and the code behind every name in them, step by step; not into code that holds a span to ``skip``."""
        found = list(dict.fromkeys(spans))
        known = {(s.path, s.start) for s in found}
        edge = list(found)
        for _ in range(steps):
            further: list[Span] = []
            for span in edge:
                for name, at in self.names_in(span):
                    for value in self.value_of(span.path, name, at):
                        if (value.path, value.start) in known or len(found) >= _MAX_PIECES or any(value.holds(other) for other in skip):
                            continue
                        known.add((value.path, value.start))
                        found.append(value)
                        further.append(value)
            edge = further
        return found

    def fields_of(self, span: Span, depth: int = 0) -> dict[str, Span]:
        """The fields of an object: written there, behind a variable, or spread in from one. ``...`` marks a part that was not found."""
        if span in self._fields:
            return self._fields[span]
        self._fields[span] = {}
        source, found = self.get(span.path), {}
        opener = source.object_at(span.start, span.end)
        if opener >= 0:
            for key, start, end in source.fields(opener):
                inner = Span(span.path, start, end)
                if key != "...":
                    found[key] = inner
                elif depth < 4:
                    found.update(self.fields_of(inner, depth + 1))
        else:
            start = source.skip(span.start, span.end)
            name = _ONE_NAME_RE.fullmatch(source.code, start, max(start, start + len(source.code[start:span.end].rstrip())))
            values = self.value_of(span.path, name.group(1), span.start) if name and depth < 4 else []
            for value in values[:2]:
                found.update(self.fields_of(value, depth + 1))
            if not values and self.code(span).strip():
                found["..."] = span
        self._fields[span] = found
        return found

    def origin(self, path: str, name: str, hops: int = 0) -> tuple[str, str]:
        """``("@openai/agents", "Agent")`` for an imported name, also behind an alias or the project's own re-export."""
        source = self.get(path)
        specifier, original = source.imports.get(name, ("", ""))
        if not specifier:
            for star in source.stars[:10] if hops else ():  # export * from '@openai/agents'
                target = self.target(path, star)
                found = self.origin(target, name, hops + 1) if target and hops < 5 else ("", "") if target else (star, name)
                if found[0]:
                    return found
            return "", ""
        target = self.target(path, specifier)
        if not target:
            return ("", "") if specifier.startswith(".") or _ALIAS_RE.match(specifier) else (specifier, original)
        return self.origin(target, original, hops + 1) if hops < 5 and target != path else ("", "")

    def library_of(self, path: str, name: str) -> str:
        """The package a name is imported from, "" when it is the project's own."""
        return self.origin(path, name)[0]

    def injected(self, path: str, name: str) -> list[Span]:
        """What Nest puts into ``@Inject('AGENT') private agent: Agent``: the provider's ``useFactory`` or ``useValue``."""
        token = re.search(rf"{_INJECTED}{re.escape(name)}\b", self.get(path).text)
        found: list[Span] = []
        for other, content in self.contents.items() if token else ():
            if token and token.group(1) in content and "provide" in content:
                source = self.get(other)
                for match in re.finditer(rf"\bprovide\s*:\s*['\"`]?{re.escape(token.group(1))}\b", source.text):
                    opener = source.text.rfind("{", max(0, match.start() - 400), match.start())
                    fields = {key: Span(other, start, end) for key, start, end in source.fields(opener)} if opener >= 0 else {}
                    found += [fields[key] for key in ("useFactory", "useValue") if key in fields]
        return found[:3]

    # ── Functions and who calls them ──

    def unit_at(self, path: str, at: int) -> Unit:
        for function in self.get(path).file._chain(at)[:40]:
            if function.name or function.params_span[0] in self.get(path).handlers:
                return self.unit(path, function)
        return self.unit(path, None)

    def unit(self, path: str, function: _Function | None) -> Unit:
        key = (path, function.params_span[0] if function else -1)
        if key not in self._units:
            line = self.get(path).line_of(key[1]) if function else 1
            self._units[key] = Unit(path, function, line, self._entry_name(path, function) if function else None)
        return self._units[key]

    def _entry_name(self, path: str, function: _Function) -> str | None:
        source = self.get(path)
        handler = source.handlers.get(function.params_span[0])
        if handler is not None:
            return handler
        routed = _FILE_ROUTE_RE.search(path)
        if routed and function.name in _VERBS.split("|"):
            address = _routes(routed.group(1))
            return f"{function.name} {address}" if _ADDRESS_RE.fullmatch(address) else ""
        page = _PAGE_ROUTE_RE.search(path)
        if page and function.name in ("handler", "default"):
            return f"/{page.group(1)}" if _ADDRESS_RE.fullmatch(f"/{page.group(1)}") else ""
        if function.name in ("onChatMessage", "onMessage") or (function.name in ("handler", "fetch") and function.params):
            return ""
        if function.name in _VERBS.split("|") and function.params:
            return ""
        if function.name and _SERVER_ACTIONS_RE.match(source.text) and function.parent is None and function.params:
            return ""
        for other, content in self.contents.items() if function.name else ():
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
        found: dict[int, tuple[Unit, Span]] = {}
        for path, content in self.contents.items():
            called = [name] if name in content else []
            if name in content or "import" in content:  # `import { run as start }`: called by another name
                source = self.get(path) if path != unit.path and ("as " + name in content or name + " as" in content) else None
                called += [local for local, (_spec, original) in source.imports.items() if original == name and local != name] if source else []
            if not called or not (path == unit.path or any(self._imports_from(path, one, unit.path) for one in called)):
                continue
            source = self.get(path)
            for opener in (at for one in called for at in source.calls.get(one, [])):
                if len(found) > 200:
                    break
                if path == unit.path and (opener == own.params_span[0] or own.encloses(opener)):
                    continue  # its own definition, or a call to itself
                caller = self.unit_at(path, opener)
                found.setdefault(id(caller), (caller, Span(path, opener, source.file.close(opener))))
        self._callers[id(unit)] = list(found.values())
        return self._callers[id(unit)]


def names_between(source: SourceFile, start: int, end: int) -> list[tuple[int, int, str]]:
    """``(position, value start, name)`` for every name given a value in a piece of code."""
    low = bisect_left(source.values, (start, -1, ""))
    high = bisect_left(source.values, (end, -1, ""))
    return source.values[low:min(high, low + 400)]


@dataclass(eq=False)
class Site:
    """Where an agent runs: the call, the text it is given, and the code that makes the agent."""

    unit: Unit
    call: Span
    given: list[Span]
    made: Span  # the arguments that name its tools
    tools: list[Span] = field(default_factory=list)
    kind: str = ""  # "loop" for one written by hand, "claude" for the Claude Agent SDK, "agent" for an agent object
    agent: tuple = ()  # tells this agent from others
