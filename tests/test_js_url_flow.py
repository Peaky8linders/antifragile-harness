"""In JavaScript, an SSRF finding needs an address that an input chooses.

The JavaScript check was one text pattern: an HTTP call whose first argument is
a variable. It reported `fetch(apiUrl)` where `apiUrl` is a constant declared
three lines up, and it missed `http.get(url)`, `client.get(url)`,
`axios({ url })` and any request made by a helper module the server imports.
"""

from __future__ import annotations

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
        "  return fetch(new URL(url, API_ORIGIN));",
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


def test_blanking_strings_keeps_offsets() -> None:
    from scanner.analyzers._js_flow import blank_strings

    source = "const a = \"fetch(url)\"; const b = `x ${y}\nz`; fetch(u, 'k\\'s');\n"
    blanked = blank_strings(source)
    assert len(blanked) == len(source) and blanked.count("\n") == source.count("\n")
    assert blanked.count("fetch(") == 1 and blanked.index("fetch(u") == source.rindex("fetch(u")
