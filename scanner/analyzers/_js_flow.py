"""Where does the URL of a JavaScript HTTP call come from?

The SSRF check for JavaScript and TypeScript used one text pattern: an HTTP call
whose first argument is a variable. That reported `fetch(apiUrl)` where `apiUrl`
is a constant three lines up, and it missed `http.get(url)`, `client.get(url)`,
`axios({ url })` and every call made in a helper module.

There is no JavaScript parser here and none is needed for this question. This
module strips comments, finds each HTTP call, takes the expression that names
the address, and follows it back through the file's own declarations until it
reaches something whose origin is known:

* **input**: a parameter of some function in the file, or a value read from one
  (`args.url`, `request.params.arguments.url`). The caller can choose the host.
* **fixed**: a string, a template that starts with fixed text or a constant, an
  ALL_CAPS constant, an environment or config value. The caller cannot.
* **unknown**: anything else, such as a name imported from another module.

Only *input* is reported. It is deliberately a file-level approximation:
parameter names are collected from every function in the file, not per scope.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Literal

Origin = Literal["input", "fixed", "unknown"]

JS_EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")
_MAX_SOURCE_CHARS = 400_000

_IDENT = r"[A-Za-z_$][\w$]*"
_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "await", "new", "typeof", "function",
    "async", "const", "let", "var", "else", "do", "try", "throw", "in", "of", "void", "delete",
    "yield", "case", "default", "class", "extends", "import", "export", "from", "as", "this",
    "true", "false", "null", "undefined", "string", "number", "boolean", "any", "unknown", "never",
})

# Libraries whose call is an HTTP request whatever it is called on.
_LIBRARY_CALL_RE = re.compile(
    r"(?<![\w$.])(?:"
    r"fetch"
    r"|(?:axios|got|ky|needle|superagent|undici|request)(?:\s*\.\s*(?:get|post|put|delete|patch|head|request|fetch|stream))?"
    r"|https?\s*\.\s*(?:get|request)"
    r")\s*\("
)
# A method on something named like an HTTP client: needs an address-like input.
_HANDLE_CALL_RE = re.compile(
    r"(?<![\w$])((?:this\s*\.\s*)?[\w$.]*(?:client|http|api|session|agent|axios)[\w$]*)"
    r"\s*\.\s*(?:get|post|put|delete|patch|head|request|fetch)\s*\(",
    re.IGNORECASE,
)
_URL_WORD_RE = re.compile(r"url|uri|endpoint|link|href|host|domain|address|site|page|target", re.IGNORECASE)

# Values that come from configuration, not from a caller.
_CONFIG_ROOTS = frozenset({"process", "config", "cfg", "settings", "env", "options", "opts", "Deno", "Bun"})
_PASSTHROUGH = frozenset({"request", "req"})  # `fetch(request)`: forward the incoming request as it is

_DECLARATION_RE = re.compile(rf"\b(?:const|let|var)\s+({_IDENT})\s*(?::[^=;\n]+?)?=(?!=)\s*")
_DESTRUCTURE_RE = re.compile(r"\b(?:const|let|var)\s+\{([^}]*)\}\s*(?::[^=;\n]+?)?=(?!=)\s*")
_FUNCTION_PARAMS_RE = re.compile(rf"\bfunction\s*\*?\s*(?:{_IDENT})?\s*\(")
_METHOD_RE = re.compile(rf"(?:^|[\n;{{,])\s*(?:(?:public|private|protected|static|async|override)\s+)*({_IDENT})\s*\(")
_SINGLE_ARROW_RE = re.compile(rf"(?<![\w$.])({_IDENT})\s*=>")
_IDENT_RE = re.compile(_IDENT)
_URL_PROPERTY_RE = re.compile(r"(?:^|[,{])\s*url\s*(?::\s*|(?=\s*[,}]))")


def strip_comments(source: str) -> str:
    """Blank out `//` and `/* */` comments, keeping strings, templates and line breaks."""
    out: list[str] = []
    i, n = 0, len(source)
    quote = ""
    while i < n:
        ch = source[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote != "`"):
                quote = ""
            i += 1
            continue
        if ch in "\"'`":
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


def _balanced(text: str, start: int, stop_at_comma: bool) -> int:
    """Index where the bracketed run that begins at ``start`` ends.

    ``start`` is just after an opening bracket. With ``stop_at_comma`` the run
    also ends at a top-level comma (one argument); otherwise at the closing
    bracket (the whole list).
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
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif ch == "," and depth == 0 and stop_at_comma:
            return i
        i += 1
    return n


def _split_arguments(text: str, start: int) -> tuple[list[str], int]:
    """The arguments of a call whose ``(`` is just before ``start``, and the index of its ``)``."""
    arguments: list[str] = []
    position = start
    while True:
        end = _balanced(text, position, stop_at_comma=True)
        arguments.append(text[position:end].strip())
        if end >= len(text) or text[end] != ",":
            return arguments, end
        position = end + 1


class _File:
    """One source file: its parameters and declarations, enough to trace a name."""

    def __init__(self, source: str) -> None:
        self.text = strip_comments(source)
        self.raw_lines = source.split("\n")
        self.line_starts = [0]
        for match in re.finditer("\n", self.text):
            self.line_starts.append(match.end())
        self.params = self._parameters()
        self.declared = self._declarations()

    def line_of(self, position: int) -> int:
        return bisect_right(self.line_starts, position)

    def _parameters(self) -> set[str]:
        """Every name bound as a parameter by any function, method or arrow in the file."""
        text = self.text
        names: set[str] = set()

        def take(start: int) -> int:
            end = _balanced(text, start, stop_at_comma=False)
            names.update(n for n in _IDENT_RE.findall(_without_defaults(text[start:end])) if n not in _KEYWORDS)
            return end

        for match in _FUNCTION_PARAMS_RE.finditer(text):
            take(match.end())
        for match in _METHOD_RE.finditer(text):
            if match.group(1) in _KEYWORDS:
                continue
            if _is_definition(text, _balanced(text, match.end(), stop_at_comma=False)):
                take(match.end())
        for match in re.finditer(r"\(", text):
            end = _balanced(text, match.end(), stop_at_comma=False)
            if re.match(r"\)\s*(?::[^=;{}\n]+?)?=>", text[end:]):
                take(match.end())
        for match in _SINGLE_ARROW_RE.finditer(text):
            if match.group(1) not in _KEYWORDS:
                names.add(match.group(1))
        return names

    def _declarations(self) -> dict[str, str]:
        """First right-hand side of each `const`/`let`/`var` name, destructured names included."""
        text = self.text
        declared: dict[str, str] = {}
        for match in _DECLARATION_RE.finditer(text):
            declared.setdefault(match.group(1), _expression(text, match.end()))
        for match in _DESTRUCTURE_RE.finditer(text):
            value = _expression(text, match.end())
            for part in match.group(1).split(","):
                # `{ url }`, `{ url: target }`, `{ url = "x" }`: the bound name is the last one.
                names = _IDENT_RE.findall(part.split("=")[0])
                if names:
                    declared.setdefault(names[-1], value)
        return declared

    # ── Origin of an expression ──

    def origin(self, expression: str, depth: int = 0) -> Origin:
        expression = expression.strip()
        while expression.startswith("(") and _balanced(expression, 1, stop_at_comma=False) == len(expression) - 1:
            expression = expression[1:-1].strip()
        if not expression or depth > 4:
            return "unknown"
        if expression.startswith("await "):
            return self.origin(expression[6:], depth)
        if expression[0] in "\"'":
            return "fixed"
        if expression[0] == "`":
            if not expression.startswith("`${"):
                return "fixed"  # starts with fixed text: the scheme and host are written out
            end = _balanced(expression, 3, stop_at_comma=False)
            return self.origin(expression[3:end], depth + 1)
        wrapped = re.match(rf"(?:new\s+)?({_IDENT}(?:\s*\.\s*{_IDENT})*)\s*\(", expression)
        if wrapped:
            arguments, _end = _split_arguments(expression, wrapped.end())
            callee = wrapped.group(1).replace(" ", "")
            if callee == "URL" and len(arguments) > 1:
                return self.origin(arguments[1], depth + 1)  # new URL(path, base): the base names the host
            if callee in {"URL", "String", "encodeURI", "decodeURI", "Request"} and arguments:
                return self.origin(arguments[0], depth + 1)
            # url.trim(), args.get("url"), params.url.toString()
            return self.origin(callee.rsplit(".", 1)[0], depth + 1) if "." in callee else "unknown"
        leading = re.match(rf"({_IDENT})((?:\s*\??\.\s*{_IDENT}|\s*\[[^\]]*\])*)", expression)
        if not leading:
            return "unknown"
        root, rest = leading.group(1), leading.group(2).strip()
        if root == "this":
            member = re.match(rf"\s*\.\s*({_IDENT})", leading.group(2))
            return "fixed" if member and member.group(1).lower() in {"config", "options", "settings", "baseurl"} else "unknown"
        if root in _CONFIG_ROOTS or (root == "import" and rest.startswith(".meta")):
            return "fixed"
        if re.fullmatch(r"[A-Z][A-Z0-9_]*", root):
            return "fixed"
        if root in _PASSTHROUGH and not rest and expression == root:
            return "fixed"
        if root in self.params:
            return "input"
        value = self.declared.get(root)
        if value is not None and value.strip() != expression:
            return self.origin(value, depth + 1)
        return "unknown"

    def wording(self, expression: str) -> str:
        """The expression plus the declaration it leads back to, for the address-word test."""
        leading = _IDENT_RE.match(expression.strip())
        value = self.declared.get(leading.group(0), "") if leading else ""
        return f"{expression} {value}"


def _without_defaults(parameters: str) -> str:
    """Parameter list text with default values removed (`timeout = 30`, `{ a = fn(x) }`)."""
    return re.sub(r"=(?!>)[^,)}\]]*", "", parameters)


def _is_definition(text: str, close_paren: int) -> bool:
    """True when the ``)`` at ``close_paren`` ends a parameter list, not a call."""
    return bool(re.match(r"\)\s*(?::[^;{}()=\n]+?)?\{", text[close_paren:]))


def _expression(text: str, start: int) -> str:
    """The expression that starts at ``start``, up to the end of its statement."""
    depth = 0
    quote = ""
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (ch == ";" or ch == "," or (ch == "\n" and not text[start:i].rstrip().endswith(("=", "+", ".", "?", ":", "(")))):
            break
        i += 1
    return text[start:i].strip()


def _address_argument(arguments: list[str], callee: str) -> str:
    """The argument that names the address: `{ url: x }`, the second of `request(method, url)`, or the first."""
    if not arguments or not arguments[0]:
        return ""
    first = arguments[0]
    if first.startswith("{"):
        body = first[1:_balanced(first, 1, stop_at_comma=False)]
        match = _URL_PROPERTY_RE.search(body)
        if not match:
            return ""
        value = _expression(body, match.end())
        return value or "url"
    if callee.endswith(".request") and len(arguments) > 1 and first[:1] in "\"'":
        return arguments[1]
    return first


def ssrf_line(source: str) -> tuple[int, str] | None:
    """(line number, source line) of the first HTTP call whose address is chosen by an input."""
    if len(source) > _MAX_SOURCE_CHARS:
        return None  # a bundle or generated file: not something a person wrote or will fix
    file = _File(source)
    text = file.text
    candidates: list[tuple[int, int, bool, str]] = []
    code = blank_strings(text)
    for match in _LIBRARY_CALL_RE.finditer(code):
        candidates.append((match.start(), match.end(), True, match.group(0)))
    for match in _HANDLE_CALL_RE.finditer(code):
        candidates.append((match.start(), match.end(), False, match.group(0)))
    for start, after_paren, is_library, call in sorted(candidates):
        arguments, close = _split_arguments(text, after_paren)
        if _is_definition(text, close):
            continue  # `async fetch(request) {` declares a handler
        callee = re.sub(r"\s+", "", call[:-1])
        address = _address_argument(arguments, callee)
        if not address or file.origin(address) != "input":
            continue
        # `cacheClient.get(key)` is not a request: a handle that is only named
        # like an HTTP client needs an input that reads like an address.
        if not is_library and not _URL_WORD_RE.search(file.wording(address)):
            continue
        line = file.line_of(start)
        raw = file.raw_lines[line - 1].strip() if 0 < line <= len(file.raw_lines) else ""
        return line, raw[:200]
    return None


_IMPORT_SPECIFIER_RE = re.compile(r"""(?:\bfrom|\brequire\s*\(|\bimport\s*\(|\bimport)\s*['"](\.{1,2}/[^'"]+)['"]""")


def local_imports(path: str, source: str, known_paths: set[str]) -> list[str]:
    """Project files that ``path`` imports by a relative specifier (`./http`, `../lib/net.js`)."""
    folder = path.rsplit("/", 1)[0] if "/" in path else ""
    found: list[str] = []
    for specifier in _IMPORT_SPECIFIER_RE.findall(strip_comments(source)):
        parts = [p for p in folder.split("/") if p]
        for piece in specifier.split("/"):
            if piece == "..":
                if parts:
                    parts.pop()
            elif piece not in {".", ""}:
                parts.append(piece)
        base = "/".join(parts)
        # TypeScript sources are imported as `./x.js`; try the source spellings too.
        stem = re.sub(r"\.(?:[cm]?js|jsx)$", "", base)
        options = [base, *(f"{stem}{ext}" for ext in JS_EXTENSIONS), *(f"{stem}/index{ext}" for ext in JS_EXTENSIONS)]
        match = next((option for option in options if option in known_paths), None)
        if match and match != path and match not in found:
            found.append(match)
    return found
