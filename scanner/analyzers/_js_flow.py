"""Where does the URL of a JavaScript HTTP call come from?

The SSRF check for JavaScript and TypeScript used one text pattern: an HTTP call
whose first argument is a variable. That reported `fetch(apiUrl)` where `apiUrl`
is a constant three lines up, and it missed `http.get(url)`, `client.get(url)`,
`axios({ url })` and every call made in a helper module.

There is no JavaScript parser here and none is needed for this question. This
module strips comments, finds each HTTP call, takes the expression that names
the address, and follows it back to where it was bound until it reaches
something whose origin is known:

* **input**: a parameter of a function that encloses the call, or a value read
  from one (`args.url`, `request.params.arguments.url`). The caller can choose
  the host. Callers are not traced: a wrapper's parameter is an input whoever
  calls it. The one exception is the element of a callback over a fixed list
  (`FEEDS.map(url => fetch(url))`).
* **fixed**: a string or template whose fixed start already names the host
  (`https://api.example.org/${id}`, `/pages/${id}`), a template that starts
  with a constant, an ALL_CAPS constant, an environment or config value. The
  caller cannot. A fixed start that stops before the host ends
  (`https://${host}/x`, `"https://" + host`) leaves the host to what follows.
* **unknown**: anything else, such as a name imported from another module.

Only *input* is reported. Scope is approximated, not parsed: a name is an input
when any of its bindings visible where it is used is one (a parameter of an
enclosing function, or a `const`/`let`/`var`/assignment in an enclosing
function or at top level). Block scopes are not told apart. When no binding is
visible, a parameter of any function in the file still counts: a misread scope
must not hide an input.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass
from typing import Literal

Origin = Literal["input", "fixed", "unknown"]

JS_EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")
_MAX_SOURCE_CHARS = 400_000
_MAX_DEPTH = 4  # steps followed from an address back to its source
_MAX_UNWRAP = 8  # parentheses peeled off one expression

_IDENT = r"[A-Za-z_$][\w$]*"
# TypeScript type arguments between a name and its `(`: `get<Page>(`, `got<Record<string, X>>(`.
# Spans are bounded: a crafted file must not make each `<` read on to the end.
_TYPE_ARGS = r"(?:\s{0,40}<[^(){};]{0,300}>)?"
_CALL_OPEN = _TYPE_ARGS + r"\s{0,40}\("
_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "await", "new", "typeof", "function",
    "async", "const", "let", "var", "else", "do", "try", "throw", "in", "of", "void", "delete",
    "yield", "case", "default", "class", "extends", "import", "export", "from", "as", "this",
    "true", "false", "null", "undefined", "string", "number", "boolean", "any", "unknown", "never",
})

# Libraries whose call is an HTTP request whatever it is called on.
_LIBRARY_CALL_RE = re.compile(
    r"(?<![\w$.])(?:"
    r"(?:(?:globalThis|window|self)\s*\.\s*)?fetch"
    r"|(?:axios|got|ky|needle|superagent|undici|request)(?:\s*\.\s*(?:get|post|put|delete|patch|head|request|fetch|stream))?"
    r"|https?\s*\.\s*(?:get|request)"
    r")" + _CALL_OPEN
)
# A method on something named like an HTTP client: needs an address-like input.
_HANDLE_CALL_RE = re.compile(
    r"(?<![\w$])((?:this\s*\.\s*)?[\w$.]{0,120}(?:client|http|api|session|agent|axios)[\w$]{0,60})"
    r"\s{0,40}\??\.\s{0,40}(?:get|post|put|delete|patch|head|request|fetch)" + _CALL_OPEN,
    re.IGNORECASE,
)
# Words that make an input read like an address. Shared with the Python check.
URL_WORD_RE = re.compile(r"url|uri|endpoint|link|href|host|domain|address|site|page|target", re.IGNORECASE)

# Values that come from configuration, not from a caller. Shared with the Python check.
CONFIG_ROOTS = frozenset({"process", "config", "cfg", "settings", "env", "options", "opts", "Deno", "Bun"})
_PASSTHROUGH = frozenset({"request", "req"})  # `fetch(request)`: forward the incoming request as it is

# Bindings: declarations, destructuring, assignments and `for (const x of xs)`.
_DECLARATION_RE = re.compile(rf"\b(?:const|let|var)\s+({_IDENT})\s*(?::[^=;\n]{{1,300}}?)?=(?!=)\s*")
_DESTRUCTURE_RE = re.compile(r"\b(?:const|let|var)\s+\{([^}]{0,4000})\}\s*(?::[^=;\n]{1,300}?)?=(?!=)\s*")
_ASSIGNMENT_RE = re.compile(rf"(?<![\w$.])({_IDENT})\s*=(?![=>])")
_FOR_OF_RE = re.compile(rf"\bfor\s*(?:await\s*)?\(\s*(?:const|let|var)\s+({_IDENT})\s+of\b\s*")

# Functions: `function f(`, methods `f(...) {`, arrows `(...) =>` and `x =>`.
_FUNCTION_RE = re.compile(rf"\bfunction\b\s{{0,20}}\*?\s{{0,20}}({_IDENT})?{_CALL_OPEN}")
_METHOD_RE = re.compile(
    # Blank lines are not read here: the last of them starts the same match.
    rf"(?:^|[\n;{{,])[^\S\n]*(?:(?:public|private|protected|static|async|override)[^\S\n]{{1,20}}){{0,4}}({_IDENT}){_CALL_OPEN}"
)
_SINGLE_ARROW_RE = re.compile(rf"(?<![\w$.])({_IDENT})\s*=>\s*")
_OPEN_PAREN_RE = re.compile(r"\(")
_BODY_AFTER_PARAMS_RE = re.compile(r"\)\s*(?::[^;{}()=\n]+?)?\{")
_ARROW_AFTER_PARAMS_RE = re.compile(r"\)\s*(?::[^=;{}\n]+?)?=>\s*")
# The name a function expression or arrow is bound to: `const f = async <T>(`.
_BOUND_NAME_RE = re.compile(
    rf"\b(?:const|let|var)\s+({_IDENT})\s*(?::[^=;\n]+?)?=\s*(?:async\b\s*)?"
    rf"(?:function\b\s*\*?\s*(?:{_IDENT})?\s*)?(?:<[^(){{}};]*>\s*)?$"
)
# An arrow handed to an array method: its first parameter is an element of the receiver.
_ITERATED_BY_RE = re.compile(
    rf"({_IDENT}(?:\s*\??\.\s*{_IDENT})*)\s*\??\.\s*(?:map|flatMap|forEach|filter|some|every|find)\s*\(\s*(?:async\b\s*)?$"
)
_PARAMETER_MODIFIERS_RE = re.compile(r"^(?:\.\.\.|(?:public|private|protected|readonly|override)\s+)+")

# Just before a call, these make it an expression, never a method definition:
# `!dry ? await fetch(url) : { ok: false }` is not `fetch(url): T {`.
_EXPRESSION_BEFORE_RE = re.compile(
    r"(?:[?:=(!&|+\-*/%<>\[]|\b(?:await|return|yield|typeof|void|new|throw|in|of|case|delete))[ \t]*$"
)

_IDENT_RE = re.compile(_IDENT)
# A parameter list read as an argument list: `fetch(url: string)`, `fetch(...args: string[])`.
_TYPED_NAME_RE = re.compile(rf"^(?:\.\.\.)?{_IDENT}\??\s*:(?!:)")

_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")


def prefix_fixes_host(prefix: str) -> bool:
    """True when the fixed text a URL starts with already decides its host.

    `https://api.example.org/` and `/pages/` do. `https://`, `https://api.`, `//`
    and the empty string do not: what comes next names the host, or part of it.
    Even `https://api.example.org` followed by `@evil.test` is a request to
    evil.test, so the host is fixed only once the text has reached its path.
    Shared with the Python check.
    """
    scheme = _SCHEME_RE.match(prefix)
    rest = prefix[scheme.end():] if scheme else prefix
    if not rest:
        return False
    if not rest.startswith("//"):
        return True  # a path under a base the caller does not choose, or a URL with no host
    return bool(re.search(r"[/?#]", rest[2:]))


# A `/` opens a regular expression, not a division, after one of these: `x = /a/`,
# `f(/a/)`, `return /a/.test(s)`. After a name, a number or `)` it divides.
_REGEX_AFTER_CHARS = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_AFTER_WORDS = frozenset({
    "return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "yield", "await",
})
_TRAILING_WORD_RE = re.compile(rf"{_IDENT}$")


def _opens_regex(source: str, position: int) -> bool:
    """True when the `/` at ``position`` starts a regular-expression literal."""
    j = position - 1
    while j >= 0 and source[j] in " \t\r\n":
        j -= 1
    if source[j:position] == "<" or (source[j:j + 1] == "}" and source.startswith("/>", position)):
        return False  # JSX: `</p>`, and `/>` after `{...props}`
    if j < 0 or source[j] in _REGEX_AFTER_CHARS:
        return True
    word = _TRAILING_WORD_RE.search(source, max(0, j - 15), j + 1)
    return bool(word and word.group(0) in _REGEX_AFTER_WORDS)


_REGEX_LITERAL_RE = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])*/", re.DOTALL)
_MAX_REGEX_CHARS = 2_000


def _regex_end(source: str, start: int) -> int:
    """Index just past the regular-expression literal whose `/` is at ``start``; -1 if it is not one.

    A `/` inside a class (`[/]`) or escaped (`\\/`) does not close it, and a line
    break means the `/` was a division after all. The length is bounded because
    each `/` of a line of thousands of `/[` read on to the end of that line.
    """
    literal = _REGEX_LITERAL_RE.match(source, start, start + _MAX_REGEX_CHARS)
    return literal.end() if literal else -1


def strip_comments(source: str) -> str:
    """Blank out comments and the bodies of regular expressions, keeping strings, templates and line breaks.

    A regex body is blanked because its characters are not code: the `//` in
    `/^https?:\\/\\//` is not a comment and the `` ` `` in /`/g opens no template.
    Templates nest through `${...}`, so the `</li>` in
    `` `<ul>${items.map((s) => `<li>${s}</li>`)}</ul>` `` stays template text.
    """
    out: list[str] = []
    i, n = 0, len(source)
    quote = ""  # the open string's quote; "`" in a template's text
    braces: list[int] = []  # one entry per open `${`: the `{` depth inside it
    while i < n:
        ch = source[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if quote == "`" and source.startswith("${", i):
                out.append("{")
                braces.append(0)
                quote = ""
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote != "`"):
                quote = ""
            i += 1
            continue
        if braces and ch in "{}":
            out.append(ch)
            if ch == "{":
                braces[-1] += 1
            elif braces[-1]:
                braces[-1] -= 1
            else:
                braces.pop()
                quote = "`"  # the `}` of `${...}`: back in the template's text
            i += 1
        elif ch in "\"'`":
            quote = ch
            out.append(ch)
            i += 1
        elif source.startswith("//", i):
            end = source.find("\n", i)
            end = n if end == -1 else end
            out.append(" " * (end - i))
            i = end
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            end = n if end == -1 else end + 2
            out.append("".join(c if c == "\n" else " " for c in source[i:end]))
            i = end
        elif ch == "/" and _opens_regex(source, i) and (end := _regex_end(source, i)) != -1:
            out.append("/" + " " * (end - i - 2) + "/")
            i = end
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def blank_strings(text: str) -> str:
    """Blank the inside of every string and template, keeping length and line breaks.

    Calls are looked for in this text, so `"call fetch(url) to load it"` is not
    a call. Arguments are then read from the unblanked text at the same offsets.
    """
    out: list[str] = []
    i, n = 0, len(text)
    quote = ""
    while i < n:
        ch = text[i]
        if not quote:
            out.append(ch)
            if ch in "\"'`":
                quote = ch
        elif ch == "\\" and i + 1 < n:
            out.append("  ")
            i += 2
            continue
        elif ch == quote or (ch == "\n" and quote != "`"):
            out.append(ch)
            quote = ""
        else:
            out.append("\n" if ch == "\n" else " ")
        i += 1
    return "".join(out)


@dataclass(frozen=True)
class JsString:
    """A string or template literal: where its quotes are, and its text with each `${...}` emptied."""

    start: int
    end: int
    text: str


_QUOTED_RE = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"", re.DOTALL)
_CODE_STOP_RE = re.compile(r"[\"'`{}]")
_TEMPLATE_STOP_RE = re.compile(r"\\|`|\$\{")


def _follows_a_word(text: str, position: int) -> bool:
    """True for the quote in `Don't`, false for the one in minified `return'x'`."""
    word = _TRAILING_WORD_RE.search(text, max(0, position - 15), position)
    return bool(word and word.group(0) not in _KEYWORDS | _REGEX_AFTER_WORDS)


def split_strings(text: str) -> tuple[str, list[JsString]]:
    """The code of ``text`` with its strings blanked, and those strings in order of their end.

    ``text`` has been through :func:`strip_comments`. Unlike :func:`blank_strings`
    this keeps the code inside `${...}`, because a call made there is a call. An
    apostrophe in JSX text (`Don't`) is not a string: it follows a letter, or has
    no partner on its line.
    """
    out: list[str] = []
    strings: list[JsString] = []
    templates: list[tuple[int, list[str]]] = []  # start and text of each open template
    braces: list[int] = []  # one entry per open `${`: the `{` depth inside it
    unpaired = {"'": 0, '"': 0}  # up to where a quote is known to have no partner
    i, n = 0, len(text)

    def blank(chunk: str) -> str:
        return "".join("\n" if c == "\n" else " " for c in chunk)

    while i < n:
        in_template = len(templates) > len(braces)
        stop = (_TEMPLATE_STOP_RE if in_template else _CODE_STOP_RE).search(text, i)
        at = stop.start() if stop else n
        chunk = text[i:at]
        out.append(blank(chunk) if in_template else chunk)
        if in_template:
            templates[-1][1].append(chunk)
        if stop is None:
            break
        mark, i = stop.group(0), stop.end()
        if mark == "\\":
            templates[-1][1].append(text[at:at + 2])
            out.append(blank(text[at:at + 2]))
            i = at + 2
        elif mark == "${":
            templates[-1][1].append("${}")
            out.append("  ")
            braces.append(0)
        elif mark == "`" and in_template:
            start, parts = templates.pop()
            strings.append(JsString(start, i, "".join(parts)))
            out.append(mark)
        elif mark == "`":
            templates.append((at, []))
            out.append(mark)
        elif mark == "'" and _follows_a_word(text, at):
            out.append(mark)
        elif mark in "\"'":
            quoted = _QUOTED_RE.match(text, at) if at >= unpaired[mark] else None
            if quoted is None:
                if at >= unpaired[mark]:  # nor has any later one on this line: do not look again
                    newline = text.find("\n", at)
                    unpaired[mark] = n if newline == -1 else newline
                out.append(mark)
                continue
            i = quoted.end()
            strings.append(JsString(at, i, text[at + 1:i - 1]))
            out.append(mark + blank(text[at + 1:i - 1]) + mark)
        elif braces and mark == "}" and not braces[-1]:
            braces.pop()  # the `}` of `${...}`: back in the template's text
            out.append(" ")
        else:
            if braces:
                braces[-1] += 1 if mark == "{" else -1
            out.append(mark)
    strings += [JsString(start, n, "".join(parts)) for start, parts in templates]
    return "".join(out), strings


def _balanced(text: str, start: int, stop_at_comma: bool, pairs: dict[int, int] | None = None) -> int:
    """Index where the bracketed run that begins at ``start`` ends.

    ``start`` is just after an opening bracket. With ``stop_at_comma`` the run
    also ends at a top-level comma (one argument); otherwise at the closing
    bracket (the whole list). ``pairs`` (see :func:`_bracket_pairs`) lets it step
    over inner brackets: walking through them made calls in calls quadratic.
    """
    depth = 0
    quote = ""
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote != "`"):
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            if pairs is not None and i in pairs:
                i = pairs[i] + 1
                continue
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif ch == "," and depth == 0 and stop_at_comma:
            return i
        i += 1
    return n


_MAX_ARGUMENT_CHARS = 8_000


def _split_arguments(text: str, start: int, pairs: dict[int, int] | None = None) -> tuple[list[str], int]:
    """The arguments of a call whose ``(`` is just before ``start``, and the index of its ``)``."""
    arguments: list[str] = []
    position = start
    while True:
        end = min(_balanced(text, position, stop_at_comma=True, pairs=pairs), len(text))
        arguments.append(text[position:min(end, position + _MAX_ARGUMENT_CHARS)].strip())
        if end >= len(text) or text[end] != ",":
            return arguments, end
        position = end + 1


def _bracket_pairs(text: str) -> dict[int, int]:
    """Each opening bracket's closer, found in one pass; an unclosed one runs to the end.

    Matching each bracket by scanning forward from it was quadratic: a file of
    3,000 nested parentheses took 13 seconds.
    """
    pairs: dict[int, int] = {}
    stack: list[int] = []
    quote = ""
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote != "`"):
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            stack.append(i)
        elif ch in ")]}" and stack:
            pairs[stack.pop()] = i
        i += 1
    for opener in stack:
        pairs[opener] = n
    return pairs


def _bound_names(parameter: str) -> set[str]:
    """The names one parameter binds: `url`, `url = x`, `url: string`, `{ url, page: p }`, `[a, b]`, `...rest`."""
    parameter = _PARAMETER_MODIFIERS_RE.sub("", parameter.strip())
    if parameter[:1] in ("{", "["):
        inner = parameter[1:_balanced(parameter, 1, stop_at_comma=False)]
        names: set[str] = set()
        for part in _split_arguments(inner, 0)[0]:
            target = part.split("=")[0]
            target = target.split(":")[-1] if ":" in target else target  # `{ url: target }` binds `target`
            names.update(n for n in _IDENT_RE.findall(target) if n not in _KEYWORDS)
        return names
    match = _IDENT_RE.match(parameter)
    return {match.group(0)} if match and match.group(0) not in _KEYWORDS else set()


def _is_typed_parameter(argument: str) -> bool:
    """True when an "argument" is a typed parameter: `url: string`, `{ url }: Options`.

    Only the pattern's own closing bracket may be followed by the type: in
    `{ headers: token ? { a } : {} }` the `} :` is a conditional inside an object.
    """
    if argument[:1] in ("{", "["):
        rest = argument[_balanced(argument, 1, stop_at_comma=False) + 1:].lstrip()
        return rest.startswith(":") and not rest.startswith("::")
    return bool(_TYPED_NAME_RE.match(argument))


@dataclass
class _Function:
    """A function, method or arrow: the names it binds and where its body is."""

    name: str  # what callers call it; "" when anonymous
    standalone: bool  # called by its bare name (a function or a bound arrow), not a method
    params: list[set[str]]
    params_span: tuple[int, int]
    body: tuple[int, int]
    names: frozenset[str] = frozenset()
    parent: _Function | None = None  # the innermost function whose body holds this one

    def __post_init__(self) -> None:
        self.names = frozenset(name for names in self.params for name in names)

    def index_of(self, name: str) -> int:
        return next(i for i, names in enumerate(self.params) if name in names)

    def encloses(self, position: int) -> bool:
        return self.body[0] <= position < self.body[1]


class _File:
    """One source file: its functions and bindings, enough to trace a name."""

    def __init__(self, source: str, text: str | None = None, code: str | None = None) -> None:
        self.text = strip_comments(source) if text is None else text
        self.code = blank_strings(self.text) if code is None else code
        self.raw_lines = source.split("\n")
        self.line_starts = [0, *(match.end() for match in re.finditer("\n", self.text))]
        self.pairs = _bracket_pairs(self.text)
        self.functions = self._functions()
        self.by_body = sorted(self.functions, key=lambda function: function.body[0])
        self.body_starts = [function.body[0] for function in self.by_body]
        self.scope_of = {id(function): index for index, function in enumerate(self.by_body)}
        self._link_parents()
        self.all_params = frozenset(name for function in self.functions for name in function.names)
        self.standalone = {function.name: function for function in self.functions if function.standalone}
        self.values = self._values()
        self._expressions: dict[int, str] = {}
        self._memo: dict[tuple[str, int, int], Origin] = {}

    def line_of(self, position: int) -> int:
        return bisect_right(self.line_starts, position)

    def close(self, opener: int) -> int:
        return self.pairs.get(opener, len(self.text))

    # ── What the file binds ──

    def _functions(self) -> list[_Function]:
        text, code = self.text, self.code
        found: dict[int, _Function] = {}

        def bound_name(at: int) -> str:
            match = _BOUND_NAME_RE.search(code, max(0, at - 200), at)
            return match.group(1) if match else ""

        def add(opener: int, name: str, standalone: bool, body: tuple[int, int]) -> None:
            pieces, close = _split_arguments(text, opener + 1, self.pairs)
            params = [_bound_names(piece) for piece in pieces]
            found.setdefault(opener, _Function(name, standalone and bool(name), params, (opener, close + 1), body))

        for match in _FUNCTION_RE.finditer(code):
            opener = match.end() - 1
            after = _BODY_AFTER_PARAMS_RE.match(text, self.close(opener))
            if not after:
                continue  # an overload signature has no body
            name = bound_name(match.start()) or (match.group(1) or "")
            add(opener, name, True, (after.end() - 1, self.close(after.end() - 1)))
        for match in _METHOD_RE.finditer(code):
            if match.group(1) in _KEYWORDS:
                continue
            opener = match.end() - 1
            after = _BODY_AFTER_PARAMS_RE.match(text, self.close(opener))
            if after:
                add(opener, match.group(1), False, (after.end() - 1, self.close(after.end() - 1)))
        # Last arrow first: the body of `a => b => c` is the arrow after it, whose end is known by then.
        arrows: list[tuple[int, int, str]] = []
        for match in _OPEN_PAREN_RE.finditer(code):
            after = _ARROW_AFTER_PARAMS_RE.match(text, self.close(match.start()))
            if after:
                arrows.append((match.start(), after.end(), ""))
        for match in _SINGLE_ARROW_RE.finditer(code):
            if match.group(1) not in _KEYWORDS:
                arrows.append((match.start(1), match.end(), match.group(1)))
        ends: dict[int, int] = {}
        for at, body_start, parameter in sorted(arrows, reverse=True):
            body = (body_start, ends[body_start]) if body_start in ends else self._arrow_body(body_start)
            ends[at] = body[1]
            if parameter:
                name = bound_name(at)
                found.setdefault(at, _Function(name, bool(name), [{parameter}], (at, at + len(parameter)), body))
            else:
                add(at, bound_name(at), True, body)
        return sorted(found.values(), key=lambda function: function.params_span[0])

    def _arrow_body(self, start: int) -> tuple[int, int]:
        if self.text.startswith("{", start):
            return start, self.close(start)
        return start, _expression_end(self.text, start, self.pairs)

    def _link_parents(self) -> None:
        """Give each function the innermost function whose body holds it."""
        open_bodies: list[_Function] = []
        for function in self.by_body:
            while open_bodies and open_bodies[-1].body[1] <= function.body[0]:
                open_bodies.pop()
            function.parent = open_bodies[-1] if open_bodies else None
            open_bodies.append(function)

    def _chain(self, position: int) -> list[_Function]:
        """The functions whose bodies hold ``position``, innermost first."""
        index = bisect_right(self.body_starts, position) - 1
        function = self.by_body[index] if index >= 0 else None
        chain: list[_Function] = []
        while function is not None:
            if function.encloses(position):
                chain.append(function)
            function = function.parent
        return chain

    def _values(self) -> dict[tuple[str, int], list[tuple[int, int]]]:
        """Every (position, value start) a name is given a value at, keyed by (name, scope).

        The scope is the innermost function the value is given in (its index in
        ``by_body``), or -1 at top level. A lookup reads only the scopes that
        enclose it, so many handlers that each declare `url` stay cheap.
        """
        code = self.code
        found: list[tuple[str, int, int]] = []
        # Parameter lists and destructuring patterns: `url = x` in them is a default, not an assignment.
        blocked = bytearray(len(code))

        def block(start: int, end: int) -> None:
            end = min(end, len(code))
            if end > start:
                blocked[start:end] = b"\x01" * (end - start)

        for function in self.functions:
            block(*function.params_span)
        declared: set[int] = set()
        for match in _DECLARATION_RE.finditer(code):
            found.append((match.group(1), match.start(1), match.end()))
            declared.add(match.start(1))
        for match in _DESTRUCTURE_RE.finditer(code):
            block(match.start(), match.end())
            for part in match.group(1).split(","):
                # `{ url }`, `{ url: target }`, `{ url = "x" }`: the bound name is the last one.
                names = _IDENT_RE.findall(part.split("=")[0])
                if names:
                    found.append((names[-1], match.start(), match.end()))
        for match in _FOR_OF_RE.finditer(code):
            found.append((match.group(1), match.start(1), match.end()))
        for match in _ASSIGNMENT_RE.finditer(code):
            at = match.start(1)
            if at in declared or blocked[at] or match.group(1) in _KEYWORDS:
                continue
            found.append((match.group(1), at, match.end()))
        values: dict[tuple[str, int], list[tuple[int, int]]] = {}
        for name, position, value_start in found:
            chain = self._chain(position)
            scope = self.scope_of[id(chain[0])] if chain else -1
            values.setdefault((name, scope), []).append((position, value_start))
        for entries in values.values():
            entries.sort()
        return values

    def _value(self, start: int) -> str:
        if start not in self._expressions:
            self._expressions[start] = _expression(self.text, start, self.pairs)
        return self._expressions[start]

    def _bindings(self, name: str, at: int) -> list[tuple[_Function | None, int, int]]:
        """The bindings of ``name`` in scope at ``at``: (function it is a parameter of, or None; position; value start)."""
        chain = self._chain(at)
        bindings: list[tuple[_Function | None, int, int]] = [
            (function, function.params_span[0], -1) for function in chain if name in function.names
        ]
        for scope in [*(self.scope_of[id(function)] for function in chain), -1]:
            for position, value_start in self.values.get((name, scope), ()):
                if position >= at:
                    break
                bindings.append((None, position, value_start))
        return bindings

    # ── Origin of an expression ──

    def origin(self, expression: str, at: int, depth: int = 0) -> Origin:
        """Where the value of ``expression``, read at position ``at``, comes from."""
        key = (expression, at, depth)
        if key not in self._memo:
            self._memo[key] = "unknown"  # a cycle reads as unknown
            self._memo[key] = self._origin(expression.strip(), at, depth)
        return self._memo[key]

    def _origin(self, expression: str, at: int, depth: int) -> Origin:
        for _ in range(_MAX_UNWRAP):
            if not (expression.startswith("(") and _balanced(expression, 1, stop_at_comma=False) == len(expression) - 1):
                break
            expression = expression[1:-1].strip()
        if not expression or depth > _MAX_DEPTH:
            return "unknown"
        if expression.startswith("await "):
            return self.origin(expression[6:], at, depth)
        if expression[0] in "\"'`":
            prefix, follower = _fixed_start(expression)
            if follower is None or prefix_fixes_host(prefix):
                return "fixed"
            return self.origin(follower, at, depth + 1)
        if expression[0] == "[":  # an array literal: fixed only when every element is
            elements = {self.origin(element, at, depth + 1) for element in _split_arguments(expression, 1)[0] if element}
            if "input" in elements:
                return "input"
            return "fixed" if elements == {"fixed"} else "unknown"
        wrapped = re.match(rf"(?:new\s+)?({_IDENT}(?:\s*\.\s*{_IDENT})*){_TYPE_ARGS}\s*\(", expression)
        if wrapped:
            arguments, _end = _split_arguments(expression, wrapped.end())
            callee = wrapped.group(1).replace(" ", "")
            if callee == "URL" and len(arguments) > 1:
                # new URL(path, base): the base decides, unless the first argument reads like
                # a whole address (`url`, `href`, `target`): an absolute one replaces the base.
                if URL_WORD_RE.search(arguments[0]) and self.origin(arguments[0], at, depth + 1) == "input":
                    return "input"
                return self.origin(arguments[1], at, depth + 1)
            if callee in {"URL", "String", "encodeURI", "decodeURI", "Request"} and arguments:
                return self.origin(arguments[0], at, depth + 1)
            # url.trim(), args.get("url"), params.url.toString()
            return self.origin(callee.rsplit(".", 1)[0], at, depth + 1) if "." in callee else "unknown"
        leading = re.match(rf"({_IDENT})((?:\s*\??\.\s*{_IDENT}|\s*\[[^\]]*\])*)", expression)
        if not leading:
            return "unknown"
        root, rest = leading.group(1), leading.group(2).strip()
        if root == "this":
            member = re.match(rf"\s*\.\s*({_IDENT})", leading.group(2))
            return "fixed" if member and member.group(1).lower() in {"config", "options", "settings", "baseurl"} else "unknown"
        if root in _PASSTHROUGH and not rest and expression == root:
            return "fixed"
        bindings = self._bindings(root, at)
        if bindings:
            # Every visible binding counts, not only the nearest:
            # `let t = args.url; if (!t) t = DEFAULT;` still sends the input.
            found: set[Origin] = set()
            for function, position, value_start in bindings:
                if function is not None:
                    result = self._parameter_origin(function, root, depth)
                else:
                    result = self.origin(self._value(value_start), position, depth + 1)
                if result == "input":
                    return "input"
                found.add(result)
            return "fixed" if found == {"fixed"} else "unknown"
        # Not bound where it is used: configuration, a constant, or an import.
        if root in CONFIG_ROOTS or (root == "import" and rest.startswith(".meta")) or re.fullmatch(r"[A-Z][A-Z0-9_]*", root):
            return "fixed"
        # A parameter of some function in the file still counts: when a return type
        # or a line break hides the real scope, missing the input is the worse error.
        return "input" if root in self.all_params else "unknown"

    def _parameter_origin(self, function: _Function, name: str, depth: int) -> Origin:
        """A parameter is an input, except the element of a callback over a fixed list."""
        if not function.name and function.index_of(name) == 0:
            start = function.params_span[0]
            iterated = _ITERATED_BY_RE.search(self.code, max(0, start - 200), start)
            if iterated:  # `FEEDS.map(url => fetch(url))`
                receiver = self.text[iterated.start(1):iterated.end(1)]
                if self.origin(receiver, iterated.start(1), depth + 1) == "fixed":
                    return "fixed"
        return "input"

    def wording(self, expression: str, at: int) -> str:
        """The expression plus the values it leads back to, for the address-word test."""
        leading = _IDENT_RE.match(expression.strip())
        bindings = self._bindings(leading.group(0), at) if leading else []
        return " ".join([expression, *(self._value(start) for function, _at, start in bindings if function is None)])


def _fixed_start(expression: str) -> tuple[str, str | None]:
    """The fixed text a string or template expression starts with, and the expression right after it.

    `` `https://${host}/x` `` gives ("https://", "host"), `"https://" + host`
    gives ("https://", "host"), and a plain `"https://x.org"` gives
    ("https://x.org", None): nothing follows it.
    """
    quote = expression[0]
    i, n = 1, len(expression)
    while i < n:
        ch = expression[i]
        if ch == "\\":
            i += 2
            continue
        if quote == "`" and expression.startswith("${", i):
            end = _balanced(expression, i + 2, stop_at_comma=False)
            return expression[1:i], expression[i + 2:end]
        if ch == quote:
            rest = expression[i + 1:].lstrip()
            return expression[1:i], (rest[1:] if rest.startswith("+") else None)
        i += 1
    return expression[1:], None


def _property(literal: str, name: str) -> str:
    """The value an object literal gives ``name`` at its top level: `{ url: x }` -> `x`, `{ url }` -> `url`."""
    body = literal[1:_balanced(literal, 1, stop_at_comma=False)]
    for part in _split_arguments(body, 0)[0]:
        key, colon, value = part.partition(":")
        if key.strip().strip("\"'") == name:
            return value.strip() if colon else name
    return ""


def _is_definition(text: str, close_paren: int) -> bool:
    """True when the ``)`` at ``close_paren`` ends a parameter list, not a call."""
    return bool(_BODY_AFTER_PARAMS_RE.match(text, close_paren))


def _in_expression(code: str, at: int) -> bool:
    """True when what precedes ``at`` on its line makes a call there an expression."""
    return bool(_EXPRESSION_BEFORE_RE.search(code, max(0, at - 16), at))


_CHAINED_RE = re.compile(r"\s{1,200}\??\.\s{0,10}[A-Za-z_$]")  # `flow` on one line, `.compile()` on the next


def _expression_end(text: str, start: int, pairs: dict[int, int] | None = None) -> int:
    """Index where the expression that starts at ``start`` ends: its statement's end, or a closing bracket."""
    depth = 0
    quote = ""
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote != "`"):
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            if pairs is not None and i in pairs:
                i = pairs[i] + 1
                continue
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch in ";,":
            break
        elif depth == 0 and ch == "\n":
            j = i - 1
            while j >= start and text[j] in " \t\r":
                j -= 1
            if (j < start or text[j] not in "=+.?:(") and not _CHAINED_RE.match(text, i):
                break  # the line does not continue the expression
        i += 1
    return min(i, n)


def _expression(text: str, start: int, pairs: dict[int, int] | None = None) -> str:
    """The expression that starts at ``start``, up to the end of its statement."""
    return text[start:min(_expression_end(text, start, pairs), start + _MAX_ARGUMENT_CHARS)].strip()


def _address_argument(arguments: list[str], callee: str) -> str:
    """The argument that names the address: `{ url: x }`, the second of `request(method, url)`, or the first."""
    if not arguments or not arguments[0]:
        return ""
    first = arguments[0]
    if first.startswith("{"):
        return _property(first, "url")
    if callee.endswith(".request") and len(arguments) > 1 and first[:1] in "\"'":
        return arguments[1]
    return first


def ssrf_line(source: str) -> tuple[int, str] | None:
    """(line number, source line) of the first HTTP call whose address is chosen by an input."""
    if len(source) > _MAX_SOURCE_CHARS:
        return None  # a bundle or generated file: not something a person wrote or will fix
    text = strip_comments(source)
    code = blank_strings(text)
    candidates = sorted(
        [(match.start(), match.end(), True, match.group(0)) for match in _LIBRARY_CALL_RE.finditer(code)]
        + [(match.start(), match.end(), False, match.group(0)) for match in _HANDLE_CALL_RE.finditer(code)]
    )
    if not candidates:
        return None
    file = _File(source, text, code)
    for start, after_paren, is_library, call in candidates:
        if _LIBRARY_CALL_RE.match(code, after_paren):
            continue  # `fetch(fetch(...))`: the address is another call's answer, not an input
        arguments, close = _split_arguments(text, after_paren, file.pairs)
        if _is_definition(text, close) and not _in_expression(code, start):
            continue  # `async fetch(request) {` declares a handler
        if any(_is_typed_parameter(argument) for argument in arguments):
            continue  # `fetch(url: string): Promise<Response>;` declares a signature
        callee = re.sub(r"\s+", "", call).split("<", 1)[0].rstrip("(")
        if is_library and callee in file.standalone:
            continue  # this file's own `request(path)`: the requests it makes are checked where they are
        address = _address_argument(arguments, callee)
        if not address or file.origin(address, start) != "input":
            continue
        # `cacheClient.get(key)` is not a request: a handle that is only named
        # like an HTTP client needs an input that reads like an address.
        if not is_library and not URL_WORD_RE.search(file.wording(address, start)):
            continue
        line = file.line_of(start)
        raw = file.raw_lines[line - 1].strip() if 0 < line <= len(file.raw_lines) else ""
        return line, raw[:200]
    return None


_IMPORT_SPECIFIER_RE = re.compile(r"""(?:\bfrom|\brequire\s*\(|\bimport\s*\(|\bimport)\s*['"](\.{1,2}/[^'"]+)['"]""")


def resolve_import(path: str, specifier: str, known_paths: set[str]) -> str | None:
    """The project file that a relative import in ``path`` names, or None."""
    parts = path.split("/")[:-1]
    for piece in specifier.split("/"):
        if piece == "..":
            if parts:
                parts.pop()
        elif piece not in {".", ""}:
            parts.append(piece)
    base = "/".join(p for p in parts if p)
    # TypeScript sources are imported as `./x.js`; try the source spellings too.
    stem = re.sub(r"\.(?:[cm]?js|jsx)$", "", base)
    options = [base, *(f"{stem}{ext}" for ext in JS_EXTENSIONS), *(f"{stem}/index{ext}" for ext in JS_EXTENSIONS)]
    return next((option for option in options if option in known_paths), None)


def local_imports(path: str, source: str, known_paths: set[str]) -> list[str]:
    """Project files that ``path`` imports by a relative specifier (`./http`, `../lib/net.js`)."""
    found: list[str] = []
    for specifier in _IMPORT_SPECIFIER_RE.findall(strip_comments(source)):
        match = resolve_import(path, specifier, known_paths)
        if match and match != path and match not in found:
            found.append(match)
    return found
