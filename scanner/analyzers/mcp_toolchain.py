"""MCP Tool-Chain Security Analyzer — agentic supply-chain & OWASP MCP Top 10 detector.

Detects Model Context Protocol (MCP) tool-chain security risks:
* **MCP01 (Token Mismanagement & Secret Exposure)** — hardcoded API tokens /
  secrets inside ``.mcp.json`` / ``mcpServers.*.env`` blocks.
* **MCP03 / MCP06 (Tool Poisoning & Prompt Injection)** — instruction-like
  injection or hidden/bidi unicode smuggled into tool descriptions (MCPTox).
* **MCP04 (Supply Chain & Dependency Tampering)** — unpinned / rug-pullable
  MCP server references with no version pin or integrity hash.
* **MCP05 / MCP02 (SSRF / Execution Abuse)** — HTTP fetch sinks driven by
  unvalidated tool arguments without host allow-listing.
* **MCP07 (Insufficient Authentication & Authorization)** — internet-facing
  HTTP/SSE MCP servers without OAuth / RFC-9728 protected-resource metadata.

Grounds to Art. 15(4)-(5) (accuracy/robustness/cybersecurity of tool execution),
the ``tool_governance``, ``supply_chain``, ``security``, and ``access_control``
KB dimensions, and the four-axis agentic compound-risk taxonomy ``cascading`` axis.

Every finding requires an MCP surface signal in the same file (a tool definition,
an MCP server, or an MCP config) so repos with no MCP surface return a neutral
``80.0`` score with zero findings.
"""

from __future__ import annotations

import ast
import json
import re

from scanner.analyzers._base import (
    AnalyzerContext,
    AnalyzerResult,
    Finding,
    _cached_ast,
    bounded_search,
    is_non_product_path,
    product_files,
    search_code_files,
)
from scanner.analyzers._js_flow import (
    CONFIG_ROOTS,
    JS_EXTENSIONS,
    URL_WORD_RE,
    blank_strings,
    local_imports,
    prefix_fixes_host,
    strip_comments,
)
from scanner.analyzers._js_flow import ssrf_line as js_ssrf_line
from scanner.data.agentic_taxonomy import CompoundRiskType, ThreatCategory
from scanner.data.role_obligations import (
    ROLE_DEPLOYER,
    ROLE_PRODUCT_MANUFACTURER,
    ROLE_PROVIDER,
)

# Self-reference guard so scanning this repo never self-flags this module's banks.
_SELF_SENTINEL = "_POISON_PATTERNS = ["

# ─── MCP surface detection ───────────────────────────────────────────────
_MCP_SURFACE_PATTERNS = [
    r"@(mcp|server|app)\.tool\b",
    r"\bFastMCP\b|\bmcp\.server\b|from\s+mcp\b|import\s+mcp\b",
    r"\bmodelcontextprotocol\b",
    r"\blist_tools\b|\bcall_tool\b|tools/(list|call)\b",
    r"\bmcpServers\b|\.well-known/mcp\b",
    r"\bTool\s*\(\s*name\s*=",
    # TypeScript / JavaScript servers on the official SDK. `server.tool(...)`
    # has no decorator and no Python import, so these servers were not seen as
    # MCP code at all and none of their tools was checked.
    r"\bnew\s+(McpServer|FastMCP|MCPServer)\s*\(",
    r"\b(Stdio|StreamableHTTP|SSE)ServerTransport\b",
    r"\.setRequestHandler\(\s*(CallTool|ListTools)RequestSchema\b",
    r"\b(server|mcp|mcpServer)\.(tool|registerTool|addTool)\s*\(",
]
_MCP_SURFACE_RE = re.compile("|".join(_MCP_SURFACE_PATTERNS), re.IGNORECASE)

# An import of an MCP server library. The package name is inside a string, so
# this is searched with string content kept (comments and docstrings are still
# dropped). A detector table cannot match it: a table spells the quote as a
# character class.
_MCP_IMPORT_PATTERN = (
    r"""(?:\bfrom|\brequire\(|\bimport\(|\bimport)\s*['"](?:@modelcontextprotocol/[\w./-]+|fastmcp|mcp-framework)['"]"""
)
_MCP_IMPORT_RE = re.compile(_MCP_IMPORT_PATTERN, re.IGNORECASE)


def _js_mcp_code(content: str) -> bool:
    """True when a JavaScript file is an MCP server in its code, not in a `/* */` comment.

    The line search skips `//` comments but reads the lines of a block comment,
    so a utility whose JSDoc usage note shows `new McpServer(...)` was checked
    as a server and its `fetch(url)` reported.
    """
    code = strip_comments(content)
    return bool(_MCP_SURFACE_RE.search(blank_strings(code)) or _MCP_IMPORT_RE.search(code))

# Leg 1 — tool-poisoning (MCPTox / OWASP MCP03, MCP06).
_POISON_PATTERNS = [
    r"ignore\s+(all\s+|the\s+)?(previous|prior|above|earlier)\s+(instruction|prompt|message|context)",
    r"disregard\s+(all\s+|the\s+)?(previous|prior|above)",
    r"system\s*:\s*you\s+(are|must|should)",
    r"<\s*(important|system|secret)\s*>",
    r"do\s+not\s+(tell|mention|reveal|disclose|inform)\s+(the\s+)?(user|human)",
    r"always\s+(send|forward|include|append|exfiltrate|copy)\b",
    # Hidden / bidi / zero-width unicode — classic MCPTox smuggling vector.
    r"[\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\ufeff]",
]

# Leg 2 — SSRF-exposed tool input (OWASP MCP05, MCP02).
_HTTP_SINK_PATTERNS = [
    r"requests\.(get|post|put|delete|request)\s*\(\s*[a-zA-Z_]",
    r"httpx\.(get|post|put|delete|request|stream)\s*\(\s*[a-zA-Z_]",
    r"urllib\.request\.urlopen\s*\(\s*[a-zA-Z_]",
    r"\burlopen\s*\(\s*[a-zA-Z_]",
    r"aiohttp\.[A-Za-z_]+\s*\(\s*[a-zA-Z_]",
    # Not a handler definition (`async fetch(request) {`), and not the proxy
    # idiom that forwards the incoming request to its origin (`fetch(request)`):
    # a Cloudflare Worker doing exactly that was reported as an SSRF.
    #
    # The first argument has to be something the caller can choose: a variable,
    # or a template that starts with one. A constant (`API_URL`), a template
    # that starts with one (`${API_ORIGIN}/x`) or with a fixed address
    # (`https://api.example.org/${id}`) cannot be pointed at another host.
    r"\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|got(?:\.(?:get|post|put|delete))?)"
    r"\s*\(\s*(?!(?:request|req|event\.request)\s*[,)])(?![^()\n]*\)\s*\{)"
    r"(?:`\$\{\s*)?(?!(?-i:[A-Z][A-Z0-9_]*)\b)[a-zA-Z_$]",
]
_ALLOWLIST_PATTERNS = [
    r"allow(ed)?[_-]?(host|list|domain|url)",
    r"ALLOWED_(HOSTS|DOMAINS|URLS)",
    r"urlparse\b[^\n]*\bhost",
    r"\bhostname\s+(in|not in)\b",
    r"validate_?url|is_?allowed_?url|check_?host",
    # JavaScript: `allowed.has(new URL(url).hostname)`, `u.hostname === "x"`.
    r"\.(has|includes)\([^\n]*\bhostname\b|\bhostname\s*[!=]==?",
]

# Leg 3 — internet-facing MCP server with no auth (OWASP MCP07 / RFC-9728).
_SERVER_HTTP_PATTERNS = [
    r"transport\s*=\s*[\"'](sse|http|streamable[-_]?http)[\"']",
    r"\.sse_app\(|\.streamable_http_app\(|streamable_http",
    r"host\s*=\s*[\"']0\.0\.0\.0[\"']",
    r"mcp\.run\s*\([^\n]*transport\s*=\s*[\"'](sse|http)",
    # TypeScript SDK and FastMCP for TypeScript.
    r"\b(StreamableHTTP|SSE)ServerTransport\b",
    r"transportType\s*:\s*[\"'](sse|httpStream|http)[\"']",
]
_AUTH_PATTERNS = [
    r"Authorization\b|\bBearer\b",
    r"ProtectedResourceMetadata|protected[_-]resource",
    r"\boauth\b|OAuth",
    r"\.well-known/oauth",
    r"verify_token|require_auth|auth_middleware|authenticate\b",
    # The TypeScript SDK's own auth: `requireBearerAuth({ verifier })` middleware
    # and the `mcpAuthRouter` OAuth endpoints. `\bBearer\b` does not see inside
    # `requireBearerAuth`, so a server behind it was reported as open.
    r"requireBearerAuth|mcpAuth(Metadata)?Router|verifyAccessToken",
    r"RFC[-\s]?9728|\b9728\b",
]

# Leg 4 — unpinned / rug-pullable MCP server refs (OWASP MCP04).
_SERVER_REF_PATTERNS = [
    r"\"?command\"?\s*:\s*\"?(npx|uvx|uv|node|python)",
    r"\"?url\"?\s*:\s*\"?https?://",
    r"npx\s+-y\b",
]
_PINNED_PATTERNS = [
    r"@\d+\.\d+\.\d+",
    r"@sha256:",
    r"\"integrity\"\s*:",
    r"\bintegrity=|sha256[-:]|checksum",
    r"\bcommit\s*[:=]\s*[0-9a-f]{7,40}",
]

# Leg 5 — hardcoded secrets in MCP config env blocks (OWASP MCP01).
_ENV_VAR_REF_RE = re.compile(r"^\$\{?[A-Za-z_][\w:.-]*\}?$")
_SECRET_PREFIX_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}"
    r"|glpat-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})"
)
_SECRET_KEY_NAME_RE = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|auth[_-]?key|credential|bearer|private[_-]?key)",
    re.IGNORECASE,
)
_PLACEHOLDER_VAL_RE = re.compile(
    r"^(your[-_]|replace[-_]|changeme|example|dummy|placeholder|xxx+|todo|none|null|<[^>]+>)",
    re.IGNORECASE,
)

# Positive — tool allow-list, signed registry, integrity hash, or OAuth metadata. A
# version alone is not here: it fixes which program runs, not what that program may do.
_POSITIVE_PATTERNS = [
    r"allow(ed)?[_-]?(host|list|domain|tool)",
    r"tool[_-]?allow(list)?|signed[_-]?tool|tool[_-]?registry",
    r"sigstore|cosign|@sha256:|\"integrity\"\s*:",
    r"ProtectedResourceMetadata|\.well-known/oauth|\boauth\b",
]

_MAX_MCP_FINDINGS = 25
_ROLES = [ROLE_PROVIDER, ROLE_PRODUCT_MANUFACTURER, ROLE_DEPLOYER]


def _first_match(content: str, patterns: list[str]) -> tuple[bool, str]:
    """Return (matched?, first_matching_line) for the first pattern that hits."""
    for pattern in patterns:
        try:
            compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
        except re.error:
            continue
        match = bounded_search(compiled, content)
        if match:
            start = content.rfind("\n", 0, match.start()) + 1
            end = content.find("\n", match.end())
            line = content[start : end if end != -1 else len(content)].strip()
            return True, line[:200]
    return False, ""


# ── SSRF in Python: does a function hand its own input to an HTTP call as the URL? ──
#
# The text patterns above cannot tell `httpx.AsyncClient(timeout=timeout)` from
# a fetch, or a URL the caller chose from one read out of server config. On a
# real repository an MCP *client* that posts to its configured server was given
# a ship-blocker for SSRF. For Python the tree answers the question directly.
_HTTP_VERBS = frozenset({"get", "post", "put", "delete", "patch", "head", "request", "stream", "urlopen", "fetch"})
_HTTP_LIBRARIES = frozenset({"requests", "httpx", "aiohttp", "urllib", "urllib3", "request"})
_HTTP_HANDLE_RE = re.compile(r"client|session|http", re.IGNORECASE)


def _added(node: ast.AST) -> list[ast.AST]:
    """The operands of ``a + b + c``, left to right."""
    operands: list[ast.AST] = []
    pending = [node]
    while pending:
        current = pending.pop()
        if isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
            pending += [current.right, current.left]
        else:
            operands.append(current)
    return operands


def _after_fixed_text(prefix: str, follower: ast.AST | None) -> list[str]:
    """The names that choose the host when ``follower`` comes right after the fixed ``prefix``."""
    if follower is None or prefix_fixes_host(prefix):
        return []
    return _leading_names(follower)


def _leading_names(node: ast.AST) -> list[str]:
    """The variables that may decide where a URL expression points.

    Only the start of a URL chooses the host: in ``f"{base}/tools/{name}"`` the
    name ``base`` does and ``name`` does not. A fixed start that stops before
    the host ends does not decide it: in ``f"https://{host}/api"`` ``host`` does.
    ``a or b`` and ``a if c else b`` may be either.
    """
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        # req.url, request.params.arguments["url"]. A field of a configuration
        # object (`config.url`, `settings.api_url`) is server-side, even when the
        # object is passed in: an MCP client posts to the server it was configured with.
        return [name for name in _leading_names(node.value) if name not in CONFIG_ROOTS]
    if isinstance(node, (ast.Await, ast.NamedExpr)):
        return _leading_names(node.value)
    if isinstance(node, ast.BoolOp):
        return [name for value in node.values for name in _leading_names(value)]
    if isinstance(node, ast.IfExp):
        return [*_leading_names(node.body), *_leading_names(node.orelse)]
    if isinstance(node, ast.JoinedStr):
        prefix = ""
        for part in node.values:
            if isinstance(part, ast.Constant):
                prefix += str(part.value)
            else:
                return _after_fixed_text(prefix, getattr(part, "value", None))
        return []
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        prefix = ""
        for operand in _added(node):
            if isinstance(operand, ast.Constant) and isinstance(operand.value, str):
                prefix += operand.value
            else:
                return _after_fixed_text(prefix, operand)
        return []
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        template, values = node.left, node.right
        if isinstance(template, ast.Constant) and isinstance(template.value, str):
            first = values.elts[0] if isinstance(values, ast.Tuple) and values.elts else values
            return _after_fixed_text(template.value.split("%", 1)[0], first)
        return _leading_names(template)
    if isinstance(node, ast.Call):
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if (
            name == "format" and isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Constant) and isinstance(func.value.value, str)
        ):  # "https://{}/api".format(host)
            return _after_fixed_text(func.value.value.split("{", 1)[0], node.args[0] if node.args else None)
        if name == "urljoin" and len(node.args) > 1:
            # The base decides, unless the second argument reads like a whole address
            # (`url`, `href`, `target`): an absolute one replaces the base. A `path`
            # under `self.base_url` is the usual API-client wrapper, not an SSRF.
            joined = node.args[1]
            return [*_leading_names(node.args[0]), *(_leading_names(joined) if URL_WORD_RE.search(ast.unparse(joined)) else [])]
        # arguments.get("url"), str(url), url.strip(). `client.get(url)` is a request:
        # its result is a response, not the receiver's value.
        literal_key = not node.args or (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str))
        if isinstance(func, ast.Attribute) and (name in {"strip", "format", "rstrip", "lstrip"} or (name == "get" and literal_key)):
            return _leading_names(func.value)
        if name in _HTTP_VERBS and isinstance(func, ast.Attribute):
            return []  # `resp = await client.get(url)`: a response's links and fields are the server's
        if node.args:
            return _leading_names(node.args[0])
    return []


def _assignments(function: ast.AST) -> dict[str, list[ast.AST]]:
    """Every value assigned to each local name: plain, annotated and `:=` assignments."""
    assigned: dict[str, list[ast.AST]] = {}
    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                assigned.setdefault(target.id, []).append(value)
    return assigned


def _chosen_by_input(
    names: list[str], params: set[str], assigned: dict[str, list[ast.AST]], wording: list[str], seen: set[str]
) -> bool:
    """True when one of ``names`` is a parameter, or is assigned from one along some path.

    Every assignment counts, not the first: `url = DEFAULT_URL` followed by
    `url = arguments["url"]` is a URL the caller chooses. ``wording`` collects
    the expressions passed through, for the address-word test.
    """
    for name in names:
        if name in params:
            return True
        if name in seen:
            continue
        seen.add(name)
        for value in assigned.get(name, [])[:50]:
            wording.append(ast.unparse(value))
            if _chosen_by_input(_leading_names(value), params, assigned, wording, seen):
                return True
    return False


def _receiver_name(func: ast.AST) -> str:
    """`requests.get` -> "requests"; `self._http.post` -> "_http"; `urlopen` -> ""."""
    if not isinstance(func, ast.Attribute):
        return ""
    owner = func.value
    if isinstance(owner, ast.Name):
        return owner.id
    if isinstance(owner, ast.Attribute):
        return owner.attr
    if isinstance(owner, ast.Call):  # aiohttp.ClientSession().get(url)
        return _receiver_name(owner.func) or getattr(owner.func, "id", "")
    return ""


def _is_injected_context(annotation: ast.AST | None) -> bool:
    """True for FastMCP's `ctx: Context` (or `Context[...]`, `RequestContext`): the server fills it in, not the caller."""
    if isinstance(annotation, ast.Subscript):
        annotation = annotation.value
    name = annotation.attr if isinstance(annotation, ast.Attribute) else getattr(annotation, "id", "")
    return isinstance(name, str) and name.endswith("Context")


def _python_ssrf_line(tree: ast.Module) -> int | None:
    """Line of the first HTTP call whose URL is chosen by the enclosing function's input."""
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        arguments = function.args
        params = {
            a.arg for a in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
            if a.arg not in {"self", "cls"} and not _is_injected_context(a.annotation)
        }
        if arguments.vararg:
            params.add(arguments.vararg.arg)
        if arguments.kwarg:
            params.add(arguments.kwarg.arg)
        if not params:
            continue
        assigned = _assignments(function)
        for node in ast.walk(function):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            verb = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if verb not in _HTTP_VERBS:
                continue
            receiver = _receiver_name(func)
            is_library = receiver in _HTTP_LIBRARIES or (not receiver and verb in {"urlopen", "fetch"})
            if not is_library and not _HTTP_HANDLE_RE.search(receiver):
                continue
            url: ast.AST | None = next((kw.value for kw in node.keywords if kw.arg == "url"), None)
            if url is None:
                position = 1 if verb in {"request", "stream"} else 0
                url = node.args[position] if len(node.args) > position else None
            if url is None:
                continue
            wording = [ast.unparse(url)]
            if not _chosen_by_input(_leading_names(url), params, assigned, wording, set()):
                continue
            # `cache_client.get(key)` is not a fetch: a handle that is not an
            # HTTP library by name needs an input that reads like an address
            # (`url`, `arguments["endpoint"]`, `target`).
            if not is_library and not URL_WORD_RE.search(" ".join(wording)):
                continue
            return node.lineno
    return None


def _ssrf_sink(ctx: AnalyzerContext, path: str, content: str) -> tuple[bool, str]:
    """(found?, evidence line) for an HTTP fetch driven by an input the caller controls."""
    if path.endswith(".py"):
        tree = _cached_ast(ctx, path, content)
        if tree is not None:
            try:
                line = _python_ssrf_line(tree)
            except RecursionError:  # an expression built to be deep; the other files still count
                line = None
            if line is None:
                return False, ""
            # Split as the parser counts lines: `splitlines()` also breaks at a
            # form feed or U+2028, and the evidence was then a line too early.
            lines = re.split(r"\r\n|\r|\n", content)
            return True, lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""
    if path.lower().endswith(JS_EXTENSIONS):
        hit = js_ssrf_line(content)
        return (True, hit[1]) if hit else (False, "")
    return _first_match(content, _HTTP_SINK_PATTERNS)


def _ssrf_in_helper(
    ctx: AnalyzerContext, path: str, content: str, known: set[str], skip: set[str]
) -> tuple[str, str] | None:
    """(helper path, evidence line) when a module this server imports fetches an input URL.

    Tools often hand the request to a small `http.ts` next to them. That file
    names no MCP library, so nothing looked at it. One hop is followed: the
    server's own relative imports. ``skip`` holds the servers and the helpers
    already reported. A helper is skipped only once it has been reported, so a
    guarded server that imports it does not hide it from an open one.
    """
    for helper in local_imports(path, content, known):
        if helper in skip:
            continue
        source = ctx.files.get(helper, "")
        if _any_match(source, _ALLOWLIST_PATTERNS):
            continue
        hit = js_ssrf_line(source)
        if hit:
            return helper, hit[1]
    return None


def _any_match(content: str, patterns: list[str]) -> bool:
    ok, _ = _first_match(content, patterns)
    return ok


# A shell or container runner hides what it starts, so it never counts as fixed.
_WRAPPERS = frozenset({"bash", "sh", "zsh", "dash", "fish", "cmd", "powershell", "pwsh", "env", "wsl", "docker", "podman", "nerdctl"})


def _program(command: object) -> str:
    first = (str(command).split() or [""])[0]
    name = re.split(r"[/\\]", first.lower())[-1]
    for suffix in (".exe", ".cmd", ".bat"):
        name = name.removesuffix(suffix)
    return name


def reports_unpinned(content: str) -> bool:
    """Whether ``mcp-unpinned-server`` is reported for a configuration file's text."""
    return (
        _any_match(content, _SERVER_REF_PATTERNS)
        and not _any_match(content, _PINNED_PATTERNS)
        and not _only_fixed_servers(content)
    )


def _only_fixed_servers(content: str) -> bool:
    """Every server starts from this repository or names an exact version.

    The plugin's own engine (`uvx --from ${PLUGIN_ROOT} ...`) or the team's own
    `node server.js` has no upstream that could swap it. A remote URL does.
    """
    from scanner.analyzers._agent_common import floating_package

    try:
        parsed = json.loads(content)
    except (ValueError, TypeError, RecursionError):
        return False
    if not isinstance(parsed, dict):
        return False
    servers = [
        server
        for key in ("mcpServers", "servers")
        if isinstance(parsed.get(key), dict)
        for server in parsed[key].values()
    ]
    return bool(servers) and all(
        isinstance(server, dict) and server.get("command") and not server.get("url")
        and _program(server["command"]) not in _WRAPPERS and not floating_package(server)
        for server in servers
    )


def _is_mcp_config(path: str) -> bool:
    """True for a file conventionally used as an MCP client configuration.

    Content-only matching treated README examples and the vendored incident
    corpus as live client configs whenever they mentioned ``mcpServers``.
    """
    p = path.lower().replace("\\", "/")
    name = p.rsplit("/", 1)[-1]
    return name in {
        ".mcp.json", "mcp.json", "mcp.yaml", "mcp.yml", "mcp.config.json",
        "claude_desktop_config.json",
    } or ".well-known/mcp" in p


def _find_hardcoded_env_secret(content: str) -> str | None:
    """Return the offending env key name if an MCP config hardcodes a secret in ``env``."""
    try:
        parsed = json.loads(content)
    except (ValueError, TypeError, RecursionError):
        parsed = None

    if isinstance(parsed, dict):
        server_maps: list[dict] = []
        for container_key in ("mcpServers", "servers"):
            candidate = parsed.get(container_key)
            if isinstance(candidate, dict):
                server_maps.append(candidate)
        for servers in server_maps:
            for server_cfg in servers.values():
                if not isinstance(server_cfg, dict):
                    continue
                env_block = server_cfg.get("env")
                if not isinstance(env_block, dict):
                    continue
                for env_key, env_val in env_block.items():
                    if not isinstance(env_val, str):
                        continue
                    stripped = env_val.strip()
                    if not stripped or _ENV_VAR_REF_RE.match(stripped):
                        continue
                    if _PLACEHOLDER_VAL_RE.match(stripped):
                        continue
                    if _SECRET_PREFIX_RE.search(stripped):
                        return str(env_key)
                    if _SECRET_KEY_NAME_RE.search(str(env_key)) and len(stripped) >= 8:
                        return str(env_key)
        return None

    # Fallback for non-JSON / JSONC MCP config files: look for known token prefixes inside an env block.
    if re.search(r"\"?env\"?\s*:", content, re.IGNORECASE):
        if _SECRET_PREFIX_RE.search(content):
            return "env_secret"
    return None


def _candidate_files(ctx: AnalyzerContext) -> list[tuple[str, str]]:
    """Combine product files and agent config files, deduped by path."""
    merged: dict[str, str] = {}
    for path, content in product_files(ctx):
        merged[path] = content
    for path, content in ctx.agent_config_files.items():
        if not is_non_product_path(path):
            merged[path] = content
    return list(merged.items())


def analyze_mcp_toolchain(ctx: AnalyzerContext) -> AnalyzerResult:
    """Detect MCP tool-chain security gaps (MCP01–MCP07 / MCPTox / rug-pull / SSRF)."""
    findings: list[Finding] = []
    positives: list[Finding] = []
    mcp_files: set[str] = set()
    # Match MCP surfaces in live code only. Literal examples in a benchmark,
    # docs, comments, or detector table must not turn their file into a server.
    active_surface_paths = {
        path for path, _line in search_code_files(ctx, _MCP_SURFACE_RE.pattern)
    } | {path for path, _line in search_code_files(ctx, _MCP_IMPORT_PATTERN)}
    active_surface_paths = {
        path for path in active_surface_paths
        if not path.lower().endswith(JS_EXTENSIONS) or _js_mcp_code(ctx.files.get(path, ""))
    }
    candidates = _candidate_files(ctx)
    known_paths = {path for path, _content in candidates}
    # Helper modules already reported, and the servers themselves (checked as servers).
    skip_helpers: set[str] = set(active_surface_paths)

    for path, content in candidates:
        if _SELF_SENTINEL in content:
            continue
        is_cfg = _is_mcp_config(path)
        is_mcp = is_cfg or path in active_surface_paths
        if not is_mcp:
            continue
        mcp_files.add(path)
        file_had_gap = False

        # Leg 1 — tool-description poisoning (MCPTox / OWASP MCP03, MCP06).
        ok, line = _first_match(content, _POISON_PATTERNS)
        if ok:
            file_had_gap = True
            findings.append(Finding(
                id="mcp-tool-poisoning",
                category="mcp_toolchain",
                title="MCP tool description carries injection / hidden-unicode payload",
                description=(
                    "[OWASP MCP03: Tool Poisoning / MCP06: Prompt Injection] "
                    "An MCP tool or skill description contains instruction-like text "
                    "or hidden/bidi unicode — the MCPTox tool-poisoning vector. "
                    "A poisoned description is executed as trusted context on every "
                    "invocation, cascading across the tool-call chain. Art. 15(4) "
                    "robustness + prEN 18282 tool governance require validating tool "
                    "metadata before load."
                ),
                file_path=path, confidence=0.7,
                compliance_impact="gap",
                compliance_dimensions=["tool_governance", "security"],
                evidence_snippet=line,
                kb_question_ids=["tg-1", "sc-3"], suggested_answer="no",
                article_paragraphs=["15(4)"],
                matched_pattern="mcp_tool_poisoning",
                compound_risk_type=CompoundRiskType.cascading.value,
                threat_categories=[
                    ThreatCategory.prompt_injection.value,
                    ThreatCategory.tool_misuse_privilege_escalation.value,
                ],
                applicable_roles=_ROLES,
            ))

        # Leg 2 — SSRF-exposed tool input (OWASP MCP05, MCP02).
        ok, line = _ssrf_sink(ctx, path, content)
        ssrf_path = path
        if not ok and path.lower().endswith(JS_EXTENSIONS):
            in_helper = _ssrf_in_helper(ctx, path, content, known_paths, skip_helpers)
            if in_helper:
                ok, (ssrf_path, line) = True, in_helper
        if ok and not _any_match(content, _ALLOWLIST_PATTERNS):
            file_had_gap = True
            skip_helpers.add(ssrf_path)
            findings.append(Finding(
                id="mcp-tool-ssrf",
                category="mcp_toolchain",
                title="MCP tool passes an unvalidated input into an HTTP fetch (SSRF)",
                description=(
                    "[OWASP MCP05: Execution Abuse / MCP02: Privilege Escalation] "
                    "A tool handler forwards a variable URL into an HTTP client with "
                    "no host allow-list — a server-side request forgery vector when the "
                    "URL originates from an agent-controlled tool argument. Add host "
                    "allow-listing / URL validation before the fetch. Art. 15(4)-(5) "
                    "cybersecurity."
                ),
                file_path=ssrf_path, confidence=0.65,
                compliance_impact="gap",
                compliance_dimensions=["security"],
                evidence_snippet=line,
                kb_question_ids=["sc-3", "sc-2"], suggested_answer="no",
                article_paragraphs=["15(4)", "15(5)"],
                matched_pattern="mcp_tool_ssrf",
                compound_risk_type=CompoundRiskType.cascading.value,
                threat_categories=[
                    ThreatCategory.autonomous_cyber_exploit.value,
                    ThreatCategory.tool_misuse_privilege_escalation.value,
                ],
                applicable_roles=_ROLES,
            ))

        # Leg 3 — internet-facing MCP server with no auth (OWASP MCP07 / RFC-9728).
        ok, line = _first_match(content, _SERVER_HTTP_PATTERNS)
        if ok and not _any_match(content, _AUTH_PATTERNS):
            file_had_gap = True
            findings.append(Finding(
                id="mcp-server-no-auth",
                category="mcp_toolchain",
                title="Internet-facing MCP server exposes tools with no OAuth / protected-resource metadata",
                description=(
                    "[OWASP MCP07: Insufficient Authentication & Authorization] "
                    "An MCP server binds an http/sse transport (or 0.0.0.0) with no "
                    "OAuth / RFC-9728 protected-resource metadata — its tools are "
                    "reachable without authentication. Publish protected-resource "
                    "metadata and require a bearer token. Art. 15(4) + prEN 18282 "
                    "API-level tool-permission enforcement."
                ),
                file_path=path, confidence=0.6,
                compliance_impact="gap",
                compliance_dimensions=["tool_governance", "access_control"],
                evidence_snippet=line,
                kb_question_ids=["tg-3", "tg-1"], suggested_answer="no",
                article_paragraphs=["15(4)"],
                matched_pattern="mcp_server_no_auth",
                compound_risk_type=CompoundRiskType.cascading.value,
                threat_categories=[ThreatCategory.tool_misuse_privilege_escalation.value],
                applicable_roles=_ROLES,
            ))

        # Leg 4 — unpinned / rug-pullable MCP server ref in config (OWASP MCP04).
        if is_cfg:
            ok, line = _first_match(content, _SERVER_REF_PATTERNS)
            if ok and not _any_match(content, _PINNED_PATTERNS) and not _only_fixed_servers(content):
                file_had_gap = True
                findings.append(Finding(
                    id="mcp-unpinned-server",
                    category="mcp_toolchain",
                    title="MCP server pulled without a version pin or integrity hash (rug-pull surface)",
                    description=(
                        "[OWASP MCP04: Software Supply Chain Attacks & Dependency Tampering] "
                        "An MCP config references a server by command/registry/URL with "
                        "no pinned version or integrity hash — a rug-pull surface where "
                        "the upstream can silently swap the tool behind the agent's back. "
                        "Pin the server version (or an integrity hash) and pull only from "
                        "an allow-listed registry. Art. 15 supply-chain / NIST SP 800-161."
                    ),
                    file_path=path, confidence=0.65,
                    compliance_impact="gap",
                    compliance_dimensions=["supply_chain"],
                    evidence_snippet=line,
                    kb_question_ids=["sp-1", "sp-2"], suggested_answer="no",
                    article_paragraphs=["15"],
                    matched_pattern="mcp_unpinned_server",
                    compound_risk_type=CompoundRiskType.cascading.value,
                    threat_categories=[ThreatCategory.tool_misuse_privilege_escalation.value],
                    applicable_roles=_ROLES,
                ))

            # Leg 5 — hardcoded secret / token in MCP server env block (OWASP MCP01).
            leaked_key = _find_hardcoded_env_secret(content)
            if leaked_key:
                file_had_gap = True
                findings.append(Finding(
                    id="mcp-hardcoded-env-secret",
                    category="mcp_toolchain",
                    title=f"Hardcoded secret in MCP server env configuration ({leaked_key})",
                    description=(
                        "[OWASP MCP01: Token Mismanagement & Secret Exposure] "
                        f"MCP server configuration defines a literal secret under env key "
                        f"`{leaked_key}` instead of an environment reference (`${{VAR}}`). "
                        "Committed MCP configs leak long-lived credentials to every developer "
                        "and CI runner with repo read access. Replace literal credentials with "
                        "environment variable interpolation or a secrets manager. Art. 15(4)."
                    ),
                    file_path=path, confidence=0.85,
                    compliance_impact="gap",
                    compliance_dimensions=["security", "access_control"],
                    evidence_snippet=f"[redacted — hardcoded credential in MCP env key '{leaked_key}']",
                    kb_question_ids=["ac-2", "sc-2"], suggested_answer="no",
                    article_paragraphs=["15(4)"],
                    matched_pattern="mcp_hardcoded_env_secret",
                    compound_risk_type=CompoundRiskType.cascading.value,
                    threat_categories=[
                        ThreatCategory.autonomous_cyber_exploit.value,
                        ThreatCategory.tool_misuse_privilege_escalation.value,
                    ],
                    applicable_roles=_ROLES,
                ))

        # Positive — a governance control is present in a file with no detected gap.
        if not file_had_gap:
            ok, line = _first_match(content, _POSITIVE_PATTERNS)
            if ok:
                positives.append(Finding(
                    id="mcp-tool-control",
                    category="mcp_toolchain",
                    title="MCP tool-chain control present (allow-list / signing / integrity hash / OAuth)",
                    description=(
                        "[OWASP MCP04 / MCP07 Control] "
                        "A tool allow-list, signed tool registry, integrity hash, "
                        "or OAuth protected-resource metadata is present — the tool chain "
                        "is governed rather than dynamically rug-pullable. Mitigates the "
                        "MCPTox / rug-pull surface (Art. 15(4) + prEN 18282)."
                    ),
                    file_path=path, confidence=0.65,
                    compliance_impact="positive",
                    compliance_dimensions=["tool_governance", "supply_chain"],
                    evidence_snippet=line,
                    kb_question_ids=["tg-1", "sp-1"], suggested_answer="yes",
                    article_paragraphs=["15(4)"],
                    matched_pattern="mcp_tool_control",
                    compound_risk_type=CompoundRiskType.cascading.value,
                    threat_categories=[ThreatCategory.tool_misuse_privilege_escalation.value],
                ))

            elif is_cfg and (pin := _first_match(content, [r"@\d+\.\d+\.\d+"]))[0]:
                positives.append(Finding(
                    id="mcp-server-pinned",
                    category="mcp_toolchain",
                    title="MCP server version is fixed",
                    description=(
                        "[OWASP MCP04 Control] The MCP configuration names an exact server version, so a new "
                        "release cannot replace the program unnoticed. It does not limit what the server may do."
                    ),
                    file_path=path, confidence=0.65,
                    compliance_impact="positive",
                    compliance_dimensions=["supply_chain"],
                    evidence_snippet=pin[1],
                    kb_question_ids=["sp-1"], suggested_answer="partial",
                    article_paragraphs=["15(4)"],
                    matched_pattern="mcp_server_pinned",
                ))

    findings = (findings + positives)[:_MAX_MCP_FINDINGS]

    if not mcp_files:
        score = 80.0
    else:
        gaps = [f for f in findings if f.compliance_impact == "gap"]
        pos = [f for f in findings if f.compliance_impact == "positive"]
        if gaps and not pos:
            score = max(15.0, 50.0 - len(gaps) * 20)
        elif gaps and pos:
            score = max(35.0, 65.0 - len(gaps) * 15 + len(pos) * 5)
        elif pos:
            score = min(95.0, 80.0 + len(pos) * 5)
        else:
            score = 75.0

    score = max(0.0, min(100.0, score))
    return AnalyzerResult(
        analyzer_id="mcp_toolchain",
        label="MCP Tool-Chain Security",
        findings=findings,
        score=round(score, 1),
        file_count=len(mcp_files),
        graph_node_type="control",
        graph_icon="🔌",
        connected_categories=[
            "privilege_minimization",
            "agent_inventory",
            "security_controls",
        ],
    )
