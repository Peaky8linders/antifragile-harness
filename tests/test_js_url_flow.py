"""In JavaScript, an SSRF finding needs an address that an input chooses.

The JavaScript check was one text pattern: an HTTP call whose first argument is
a variable. It reported `fetch(apiUrl)` where `apiUrl` is a constant declared
three lines up, and it missed `http.get(url)`, `client.get(url)`,
`axios({ url })` and any request made by a helper module the server imports.
"""

from __future__ import annotations

import time

import pytest

from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._js_flow import local_imports, ssrf_line, strip_comments
from scanner.analyzers.mcp_toolchain import analyze_mcp_toolchain

HEADER = 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nconst server = new McpServer({ name: "web", version: "1.0.0" });\n'


def _tool(body: str, params: str = "{ url }") -> str:
    return f'{HEADER}server.tool("t", {{}}, async ({params}) => {{\n{body}\n}});\n'


def _ssrf(files: dict[str, str]) -> list[str]:
    result = analyze_mcp_toolchain(AnalyzerContext(files=files, file_list=sorted(files)))
    return [f.file_path for f in result.findings if f.id == "mcp-tool-ssrf"]


# ─── Requests an input can redirect ─────────────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [
        "  return fetch(url);",
        "  const target = url.trim();\n  return fetch(target);",
        "  const { href } = new URL(url);\n  return fetch(href);",
        "  return fetch(new URL(url));",
        "  return fetch(new Request(url));",
        "  return axios({ url, method: 'GET' });",
        "  return axios.request({ method: 'GET', url: url });",
        "  return axios.request('GET', url);",
        "  return https.get(url, (res) => res.pipe(out));",
        "  return undici.request(url);",
        "  return ky.get(`${url}/robots.txt`);",
        "  return this.httpClient.get(url);",
        "  const res = await (\n    fetch(url)\n  );\n  return res;",
        # An absolute input replaces the base: `new URL("https://evil.test/", BASE)`.
        "  return fetch(new URL(url, API_ORIGIN));",
        # TypeScript type arguments between the name and the call.
        "  return axios.get<Page>(url);",
        "  return this.http.get<Page>(url);",
        "  return got<Record<string, unknown>>(url);",
        # The request is in one branch of a conditional.
        "  return dry ? { ok: false } : await fetch(url);",
        "  return !dry ? await fetch(url) : { ok: false };",
    ],
)
def test_a_request_to_an_address_from_the_tool_input_is_reported(body: str) -> None:
    assert ssrf_line(_tool(body)) is not None


def test_an_address_read_from_the_arguments_object_is_reported() -> None:
    assert ssrf_line(_tool("  const endpoint = args.params.endpoint;\n  return apiClient.post(endpoint, {});", "args"))
    assert ssrf_line(_tool("  return fetch(request.params.arguments.url);", "request"))


def test_the_reported_line_is_the_line_of_the_call() -> None:
    source = _tool("  // fetch(url) in a comment is not a call\n  const page = 1;\n  return fetch(url);")
    line, text = ssrf_line(source) or (0, "")
    assert source.split("\n")[line - 1].strip() == text == "return fetch(url);"


# ─── Requests it cannot ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [
        '  const apiUrl = "https://api.example.org/v1";\n  return fetch(apiUrl);',
        "  const base = process.env.API_BASE;\n  return fetch(`${base}/pages/${url}`);",
        "  return fetch(`${config.apiBase}/pages/${url}`);",
        "  return fetch(`https://api.example.org/pages/${url}`);",
        "  return fetch(new URL(`/pages/${url}`, 'https://api.example.org'));",
        "  return axios({ url: API_URL, params: { q: url } });",
        "  return fetch(importedEndpoint);",
        "  return cacheClient.get(url_key_of(url));",
        "  // return fetch(url);\n  return 'disabled';",
        '  const note = "call fetch(url) to load it";\n  return note;',
    ],
)
def test_a_request_to_a_fixed_or_configured_address_is_not_reported(body: str) -> None:
    assert ssrf_line(_tool(body)) is None


def test_a_cache_or_store_lookup_on_a_client_is_not_a_request() -> None:
    assert ssrf_line(_tool("  return redisClient.get(key);", "{ key }")) is None
    assert ssrf_line(_tool("  return sessionStore.get(id);", "{ id }")) is None


def test_declaring_a_fetch_handler_is_not_calling_fetch() -> None:
    worker = "export default {\n  async fetch(request, env) {\n    return fetch(request);\n  },\n};\n"
    assert ssrf_line(worker) is None
    typed = "class Proxy {\n  async fetch(url: string): Promise<Response> {\n    return fetch(BASE + url);\n  }\n}\n"
    assert ssrf_line(typed) is None


def test_a_generated_bundle_is_skipped() -> None:
    assert ssrf_line(_tool("  return fetch(url);") + "x" * 400_001) is None


# ─── Comments and strings ───────────────────────────────────────────────────


def test_comments_are_blanked_and_strings_are_kept() -> None:
    source = 'const a = "https://x.org/a"; // trailing\n/* block\n   two */ const b = `c // not a comment`;\n'
    stripped = strip_comments(source)
    assert "https://x.org/a" in stripped and "c // not a comment" in stripped
    assert "trailing" not in stripped and "block" not in stripped
    assert stripped.count("\n") == source.count("\n") and len(stripped) == len(source)


# ─── A request made by a module the server imports ──────────────────────────

SERVER_USING_HELPER = (
    HEADER
    + 'import { getPage } from "./lib/http.js";\n'
    + 'server.tool("fetch_page", {}, async ({ url }) => ({ content: [{ type: "text", text: await getPage(url) }] }));\n'
)
HELPER = "export async function getPage(url: string): Promise<string> {\n  const res = await fetch(url);\n  return res.text();\n}\n"


def test_a_helper_module_that_fetches_its_argument_is_reported_where_the_fetch_is() -> None:
    assert _ssrf({"src/server.ts": SERVER_USING_HELPER, "src/lib/http.ts": HELPER}) == ["src/lib/http.ts"]


def test_an_allowlist_in_the_helper_or_the_server_clears_it() -> None:
    guarded = HELPER.replace("  const res", "  if (!ALLOWED_HOSTS.has(new URL(url).hostname)) throw new Error('no');\n  const res")
    assert _ssrf({"src/server.ts": SERVER_USING_HELPER, "src/lib/http.ts": guarded}) == []
    server = SERVER_USING_HELPER + "const allowedHosts = new Set(['docs.example.org']);\n"
    assert _ssrf({"src/server.ts": server, "src/lib/http.ts": HELPER}) == []


def test_a_module_the_server_does_not_import_is_left_alone() -> None:
    assert _ssrf({"src/server.ts": HEADER, "src/lib/http.ts": HELPER}) == []
    assert _ssrf({"web/app.ts": 'import { getPage } from "./lib/http";\n', "web/lib/http.ts": HELPER}) == []


def test_relative_imports_resolve_to_project_files() -> None:
    known = {"src/lib/http.ts", "src/util/index.ts", "shared/net.mjs", "src/server.ts"}
    source = (
        'import a from "./lib/http.js";\nconst b = require("./util");\nconst c = await import("../shared/net.mjs");\n'
        'import d from "zod";\nimport e from "./missing";\n// import f from "./lib/commented";\n'
    )
    assert local_imports("src/server.ts", source, known) == ["src/lib/http.ts", "src/util/index.ts", "shared/net.mjs"]


def test_a_helper_shared_with_a_guarded_server_is_still_reported_for_an_open_one() -> None:
    guarded = SERVER_USING_HELPER + "const allowedHosts = new Set(['docs.example.org']);\n"
    files = {"src/a.ts": guarded, "src/b.ts": SERVER_USING_HELPER, "src/lib/http.ts": HELPER}
    assert _ssrf(files) == ["src/lib/http.ts"]
    # Two open servers on one helper: reported once, where the fetch is.
    files = {"src/a.ts": SERVER_USING_HELPER, "src/b.ts": SERVER_USING_HELPER, "src/lib/http.ts": HELPER}
    assert _ssrf(files) == ["src/lib/http.ts"]


# ─── The host is chosen by whatever comes right after the scheme ────────────


@pytest.mark.parametrize(
    ("body", "params"),
    [
        ("  return fetch(`https://${host}/api`);", "{ host }"),
        ('  return fetch("https://" + host + "/api");', "{ host }"),
        ("  return fetch('http://' + domain);", "{ domain }"),
        ("  return fetch(`https://${sub}.example.com/x`);", "{ sub }"),
        ("  return fetch(`//${host}/x`);", "{ host }"),
        # `https://api.example.org` + `@evil.test` is a request to evil.test.
        ("  return fetch(`https://api.example.org${path}`);", "{ path }"),
    ],
)
def test_an_input_that_names_the_host_after_a_fixed_scheme_is_reported(body: str, params: str) -> None:
    assert ssrf_line(_tool(body, params)) is not None


@pytest.mark.parametrize(
    "body",
    [
        "  return fetch(`https://api.example.org/pages/${url}`);",
        "  return fetch(`https://api.example.org?q=${url}`);",
        '  return fetch("https://api.example.org/pages/" + url);',
        "  return fetch(`/pages/${url}`);",
        "  return fetch('/pages/' + url);",
    ],
)
def test_an_input_after_a_fixed_host_or_in_a_relative_path_is_not_reported(body: str) -> None:
    assert ssrf_line(_tool(body)) is None


# ─── Things that look like a call but are not ───────────────────────────────


@pytest.mark.parametrize(
    "declaration",
    [
        "interface Fetcher {\n  fetch(url: string): Promise<Response>;\n}\n",
        "declare function fetch(input: string, init?: RequestInit): Promise<Response>;\n",
        "abstract class Base {\n  abstract fetch(url?: string): Promise<string>;\n}\n",
        "type Loader = { request({ url }: Options): Promise<string> };\n",
    ],
)
def test_a_typescript_signature_is_not_a_request(declaration: str) -> None:
    assert ssrf_line(_tool("  return { content: [] };") + declaration) is None


def test_regular_expression_literals_do_not_hide_the_code_after_them() -> None:
    # A scheme check is not a host allowlist: the request is still reported.
    same_line = "  if (!/^https?:\\/\\//.test(url)) throw new Error('bad'); return fetch(url);"
    assert ssrf_line(_tool(same_line)) is not None
    # A backtick or a quote inside a regex does not open a string.
    assert ssrf_line(_tool("  const s = String(url).replace(/`/g, '');\n  return fetch(url);")) is not None
    assert ssrf_line(_tool("  const q = url.replace(/[\"']/g, '');\n  return fetch(url);")) is not None


def test_division_is_not_a_regular_expression() -> None:
    source = "const half = total / 2; // half of it\nconst rate = a / b / c;\n"
    stripped = strip_comments(source)
    assert "total / 2;" in stripped and "a / b / c" in stripped and "half of it" not in stripped
    assert len(stripped) == len(source)


def test_a_regular_expression_body_is_blanked_but_keeps_its_length() -> None:
    source = 'const re = /["\'`]\\/\\//g; const u = "https://x.org";\n'
    stripped = strip_comments(source)
    assert len(stripped) == len(source) and "https://x.org" in stripped
    assert '"\'`' not in stripped[: stripped.index("; const u")]


@pytest.mark.parametrize(
    "body",
    [
        "  return globalThis.fetch(url);",
        "  return window.fetch(url);",
        "  return httpClient?.get(url);",
    ],
)
def test_fetch_on_the_global_object_and_optional_calls_are_requests(body: str) -> None:
    assert ssrf_line(_tool(body)) is not None


# ─── A name means what it is bound to where it is used ──────────────────────


def test_the_bindings_in_scope_decide() -> None:
    # Another handler's `const url` does not fix this one's.
    two_handlers = (
        HEADER
        + 'server.tool("a", {}, async () => { const url = `${API_BASE}/status`; return fetch(url); });\n'
        + 'server.tool("b", {}, async (args) => { const url = args.url; return fetch(url); });\n'
    )
    assert ssrf_line(two_handlers) is not None
    # Any assignment in scope counts: a later one, or an earlier one a fallback follows.
    assert ssrf_line(_tool("  let t = DEFAULT;\n  t = args.url;\n  return fetch(t);", "args")) is not None
    assert ssrf_line(_tool("  let t = args.url;\n  if (!t) t = DEFAULT;\n  return fetch(t);", "args")) is not None
    # A parameter called `url` somewhere else does not make this constant an input.
    elsewhere = HEADER + 'const names = list.map(url => url.name);\nserver.tool("s", {}, async () => { const url = "https://api.example.org/status"; return fetch(url); });\n'
    assert ssrf_line(elsewhere) is None


@pytest.mark.parametrize("params", ["opts", "options", "config", "settings"])
def test_a_parameter_named_like_configuration_is_still_an_input(params: str) -> None:
    assert ssrf_line(_tool(f"  return fetch({params}.url);", params)) is not None


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        ('server.tool("s", {}, async ({ urls }) => Promise.all(urls.map(url => fetch(url))));\n', True),
        ('server.tool("s", {}, async ({ urls }) => { for (const u of urls) { await fetch(u); } });\n', True),
        ('const FEEDS = ["https://a.example.org/rss"];\nserver.tool("s", {}, async () => Promise.all(FEEDS.map(url => fetch(url))));\n', False),
        # A receiver that cannot be resolved keeps the element an input.
        ('server.tool("s", {}, async ({ urls }) => { const list = Array.isArray(urls) ? urls : [urls]; return Promise.all(list.map(u => fetch(u))); });\n', True),
    ],
)
def test_list_elements_are_followed_to_the_list(source: str, reported: bool) -> None:
    assert (ssrf_line(HEADER + source) is not None) is reported


def test_a_module_level_configuration_object_is_not_an_input() -> None:
    source = HEADER + 'import config from "./config.js";\nfunction setup(config) { return config; }\nserver.tool("s", {}, async ({ id }) => fetch(`${config.apiBase}/items/${id}`));\n'
    assert ssrf_line(source) is None


# ─── A wrapper's parameter is an input: callers are not traced ──────────────


@pytest.mark.parametrize(
    "server",
    [
        # The tool input reaches the wrapper through a schema parse.
        'const FetchArgs = z.object({ url: z.string() });\n'
        'async function fetchPage(url) { const res = await fetch(url); return res.text(); }\n'
        'server.setRequestHandler(CallToolRequestSchema, async (request) => {\n'
        '  const args = FetchArgs.parse(request.params.arguments);\n  return fetchPage(args.url);\n});\n',
        # The whole request is handed to a named handler.
        'async function handleToolCall(request) {\n  const { arguments: args } = request.params;\n'
        '  return fetch(String(args?.url));\n}\n'
        'server.setRequestHandler(CallToolRequestSchema, (request) => handleToolCall(request));\n',
        # Called from a template literal, next to a fixed call.
        'async function getText(url) { const res = await fetch(url); return res.text(); }\n'
        'getText(`${API}/status`);\n'
        'server.tool("t", {}, async ({ url }) => ({ content: [{ type: "text", text: `${await getText(url)}` }] }));\n',
    ],
)
def test_a_wrapper_parameter_is_an_input_whoever_calls_it(server: str) -> None:
    assert ssrf_line(HEADER + server) is not None


def test_a_wrapper_whose_callers_are_unknown_is_reported() -> None:
    source = HEADER + "async function getPage(url) {\n  return (await fetch(url)).text();\n}\ngetPage(`${BASE}/x`);\nexport { getPage };\n"
    assert ssrf_line(source) is not None


def test_a_local_function_named_like_a_library_is_not_the_library() -> None:
    source = _tool("  return request(`/pages/${url}`);") + "const request = async (path) => fetch(`${BASE}${path}`);\n"
    assert ssrf_line(source) is None


@pytest.mark.parametrize(
    "server",
    [
        'import { getJson as fetchJson } from "./lib/http.js";\nserver.tool("p", {}, async ({ url }) => fetchJson(url));\n',
        'import * as http from "./lib/http.js";\nserver.tool("p", {}, async ({ url }) => http.getJson(url));\n',
    ],
)
def test_a_helper_imported_under_another_name_is_still_checked(server: str) -> None:
    helper = 'const BASE = "https://api.example.org";\nexport async function getJson(url: string) {\n  const res = await fetch(url);\n  return res.json();\n}\nexport const status = () => getJson(`${BASE}/status`);\n'
    assert _ssrf({"src/server.ts": HEADER + server, "src/lib/http.ts": helper}) == ["src/lib/http.ts"]


@pytest.mark.parametrize(
    "source",
    [
        "async function fetchJson<T>(url: string): Promise<T> {\n  return (await fetch(url)).json();\n}\nexport { fetchJson };\n",
        "class Api {\n  private async request<T>(endpoint: string): Promise<T> {\n    return (await fetch(endpoint)).json();\n  }\n}\n",
        # An object type in the return type is not the body.
        "export async function fetchPage(url: string): Promise<{ status: number; body: string }> {\n"
        "  const res = await fetch(url);\n  return { status: res.status, body: await res.text() };\n}\n",
    ],
)
def test_parameters_of_generic_functions_and_methods_are_inputs(source: str) -> None:
    assert ssrf_line(source) is not None


# ─── Lexing the call ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [
        "  return fetch(url, { headers: token ? { Authorization: `Bearer ${token}` } : {} });",
        "  return fetch(url, { [method]: true });",
    ],
)
def test_an_object_argument_with_a_conditional_or_a_computed_key_is_not_a_signature(body: str) -> None:
    assert ssrf_line(_tool(body, "{ url, token, method }")) is not None


def test_a_closing_tag_in_a_nested_template_is_not_a_regular_expression() -> None:
    body = (
        "  const list = `<ul>${SOURCES.map((s) => `<li>${s}</li>`).join(\"\")}</ul>`;\n"
        "  const res = await fetch(url);\n  return { content: [{ type: \"text\", text: list + (await res.text()) }] };"
    )
    assert ssrf_line(_tool(body)) is not None


# ─── Bounded time on hostile and large input ────────────────────────────────


def test_deeply_nested_dense_and_many_tool_files_are_fast() -> None:
    # Bounds are generous for slow CI runners; the quadratic and cubic versions took 13 s and 23 s.
    nested = _tool("  return fetch(" + "(" * 3000 + "url" + ")" * 3000 + ");")
    started = time.perf_counter()
    ssrf_line(nested)
    assert time.perf_counter() - started < 2.0
    dense = _tool("\n".join(f"  const v{i} = f(g(h({i}), k({i})), m(n({i})));" for i in range(6000)) + "\n  return fetch(url);")
    started = time.perf_counter()
    assert ssrf_line(dense) is not None
    assert time.perf_counter() - started < 6.0
    tools = HEADER + 'const BASE = "https://api.example.org/v1";\n' + "".join(
        f'server.tool("t{i}", {{}}, async ({{ id }}) => {{\n  const url = `${{BASE}}/items/${{id}}`;\n'
        f"  const res = await fetch(url);\n  return {{ content: [{{ type: \"text\", text: await res.text() }}] }};\n}});\n"
        for i in range(800)
    )
    started = time.perf_counter()
    assert ssrf_line(tools) is None
    assert time.perf_counter() - started < 6.0


def test_blanking_strings_keeps_offsets() -> None:
    from scanner.analyzers._js_flow import blank_strings

    source = "const a = \"fetch(url)\"; const b = `x ${y}\nz`; fetch(u, 'k\\'s');\n"
    blanked = blank_strings(source)
    assert len(blanked) == len(source) and blanked.count("\n") == source.count("\n")
    assert blanked.count("fetch(") == 1 and blanked.index("fetch(u") == source.rindex("fetch(u")
