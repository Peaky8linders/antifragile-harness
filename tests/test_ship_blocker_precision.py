"""A ship-blocker must be about something the code does.

After the December 2026 fixes, a real repository (legit-ai) still had two
"fix before shipping" items, and both were wrong:

* an MCP *client* that posts to the server named in its config was reported
  for SSRF, because ``httpx.AsyncClient(timeout=timeout)`` looked like a fetch
  with a variable URL;
* a route module was reported as a lethal trifecta, because
  ``@router.delete("/mcp")`` looked like a destructive action, pydantic's
  ``get_secret_value()`` like a secrets-manager read, and the words "sensitive
  data" in an embedded text block like data access.
"""

from __future__ import annotations

import pytest

from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers.lethal_trifecta import analyze_lethal_trifecta
from scanner.analyzers.mcp_toolchain import analyze_mcp_toolchain


def _ctx(files: dict[str, str]) -> AnalyzerContext:
    return AnalyzerContext(files=files, file_list=sorted(files))


def _ssrf(source: str, path: str = "server.py") -> bool:
    return any(f.id == "mcp-tool-ssrf" for f in analyze_mcp_toolchain(_ctx({path: source})).findings)


MCP_HEADER = "from mcp.server.fastmcp import FastMCP\nimport httpx\nimport requests\n\nmcp = FastMCP('web')\n\n"

# ─── SSRF: does the caller choose where the request goes? ───────────────────

MCP_CLIENT = '''import httpx
from mcp import ClientSession


class MCPClient:
    def __init__(self, config, timeout: float = 30.0) -> None:
        self.config = config
        self._http = httpx.AsyncClient(timeout=timeout)

    async def call_tool(self, tool_name: str, arguments: dict) -> dict:
        url = f"{self.config.sse_url}/tools/{tool_name}"
        response = await self._http.post(url, json=arguments)
        return response.json()
'''


def test_a_client_posting_to_its_configured_server_is_not_ssrf() -> None:
    assert not _ssrf(MCP_CLIENT, "mcp/client.py")


@pytest.mark.parametrize(
    "body",
    [
        "    return requests.get(url).text\n",
        "    return httpx.get(url, timeout=5).text\n",
        "    return requests.request('GET', url).text\n",
        "    return requests.get(url=url).text\n",
        "    return requests.get(f'{url}/robots.txt').text\n",
        "    return requests.get(url + '/robots.txt').text\n",
        "    target = url.strip()\n    return requests.get(target).text\n",
        "    client = httpx.Client()\n    return client.get(url).text\n",
        "    from urllib.request import urlopen\n    return urlopen(url).read()\n",
    ],
)
def test_a_tool_that_fetches_the_url_it_was_given_is_ssrf(body: str) -> None:
    assert _ssrf(MCP_HEADER + "@mcp.tool()\ndef fetch_doc(url: str) -> str:\n" + body)


def test_a_url_read_from_the_tool_arguments_is_ssrf() -> None:
    handler = (
        "@mcp.tool()\nasync def call(name: str, arguments: dict) -> str:\n"
        "    target = arguments['url']\n"
        "    async with httpx.AsyncClient() as client:\n"
        "        return (await client.get(target)).text\n"
    )
    assert _ssrf(MCP_HEADER + handler)


@pytest.mark.parametrize(
    "tool",
    [
        # The input is only a path below a fixed host.
        "BASE = 'https://api.example.org'\n\n@mcp.tool()\ndef doc(slug: str) -> str:\n    return requests.get(f'{BASE}/docs/{slug}').text\n",
        # A fixed address.
        "@mcp.tool()\ndef status(verbose: bool) -> str:\n    return requests.get('https://status.example.org').text\n",
        # Building a client is not a request.
        "@mcp.tool()\ndef make(timeout: float) -> object:\n    return httpx.AsyncClient(timeout=timeout)\n",
        # A cache lookup that happens to be called `get` on a `client`.
        "@mcp.tool()\ndef lookup(key: str) -> str:\n    return cache_client.get(key)\n",
        # A dictionary read.
        "@mcp.tool()\ndef pick(options: dict) -> str:\n    return options.get('name')\n",
    ],
)
def test_requests_the_caller_cannot_redirect_are_not_ssrf(tool: str) -> None:
    assert not _ssrf(MCP_HEADER + tool)


@pytest.mark.parametrize(
    ("signature", "call"),
    [
        # The host is whatever follows the scheme.
        ("def fetch_doc(host: str)", "requests.get(f'https://{host}/api')"),
        ("def fetch_doc(host: str)", "requests.get('https://' + host + '/api')"),
        ("def fetch_doc(sub: str)", "requests.get(f'https://{sub}.example.org/x')"),
        # An address read from an input object, not only a bare name.
        ("def fetch_doc(req: Request)", "requests.get(req.url)"),
        ("def fetch_doc(request: dict)", "httpx.get(request.params.arguments['url'])"),
        ("def fetch_doc(params: Params)", "httpx.get(params.target.strip())"),
        # An absolute or `//host` address replaces the base.
        ("def fetch_doc(url: str)", "requests.get(urljoin(BASE_URL, url))"),
    ],
)
def test_an_input_that_chooses_the_host_is_ssrf(signature: str, call: str) -> None:
    assert _ssrf(MCP_HEADER + f"@mcp.tool()\n{signature} -> str:\n    return {call}.text\n")


@pytest.mark.parametrize(
    ("signature", "call"),
    [
        ("def doc(slug: str)", "requests.get(f'https://api.example.org/docs/{slug}')"),
        ("def doc(slug: str)", "requests.get('https://api.example.org/docs/' + slug)"),
        ("def doc(slug: str)", "requests.get(urljoin(BASE_URL, f'/docs/{slug}'))"),
        ("def doc(self, slug: str)", "self.session.get(self.base_url, params={'q': slug})"),
        ("def doc(slug: str)", "requests.get(settings.api_url, params={'q': slug})"),
        # A configuration object handed in is server-side: an MCP client posting to its server.
        ("def doc(config: Config)", "requests.get(config.url)"),
        # A path under a configured base: the usual API-client wrapper.
        ("def doc(self, path: str)", "self.session.get(urljoin(self.base_url, path))"),
    ],
)
def test_an_input_below_a_fixed_host_or_a_configured_address_is_not_ssrf(signature: str, call: str) -> None:
    assert not _ssrf(MCP_HEADER + f"@mcp.tool()\n{signature} -> str:\n    return {call}.text\n")


def test_fastmcp_lifespan_context_and_response_links_are_not_inputs() -> None:
    lifespan = (
        "from mcp.server.fastmcp import Context\n\n"
        "@mcp.tool()\nasync def forecast(city: str, ctx: Context) -> str:\n"
        "    app = ctx.request_context.lifespan_context\n"
        "    resp = await app.http.get(f'{app.base_url}/forecast', params={'q': city})\n"
        "    return resp.text\n"
    )
    assert not _ssrf(MCP_HEADER + lifespan)
    paginate = (
        "@mcp.tool()\ndef issues(repo: str, session: requests.Session) -> list:\n"
        "    url = f'https://api.github.com/repos/{repo}/issues'\n    found = []\n"
        "    while url:\n        resp = session.get(url, timeout=10)\n        found += resp.json()\n"
        "        url = resp.links.get('next', {}).get('url')\n    return found\n"
    )
    assert not _ssrf(MCP_HEADER + paginate)


@pytest.mark.parametrize(
    "body",
    [
        "    url: str = arguments['url']\n    return requests.get(url).text\n",
        "    url = arguments.get('url') or DEFAULT_URL\n    return requests.get(url).text\n",
        "    return requests.get(arguments['url'] if arguments else DEFAULT_URL).text\n",
        "    args = arguments or {}\n    url = args['url']\n    return requests.get(url).text\n",
        "    url = DEFAULT_URL\n    if 'url' in arguments:\n        url = arguments['url']\n    return requests.get(url).text\n",
        "    if (url := arguments.get('url')):\n        return requests.get(url).text\n    return ''\n",
    ],
)
def test_an_address_passed_through_local_variables_is_followed(body: str) -> None:
    assert _ssrf(MCP_HEADER + "@mcp.tool()\nasync def call(name: str, arguments: dict) -> str:\n" + body)


def test_a_variable_only_ever_set_to_a_fixed_address_is_not_ssrf() -> None:
    body = "    url = DEFAULT_URL\n    url = url + '/status'\n    return requests.get(url, params={'q': name}).text\n"
    assert not _ssrf(MCP_HEADER + "@mcp.tool()\ndef call(name: str) -> str:\n" + body)


def test_the_evidence_is_the_line_of_the_call_even_after_a_form_feed() -> None:
    source = MCP_HEADER + "\f\n@mcp.tool()\ndef fetch_doc(url: str) -> str:\n    \"\"\"Fetch.\"\"\"\n    return requests.get(url).text\n"
    findings = analyze_mcp_toolchain(_ctx({"server.py": source})).findings
    assert [f.evidence_snippet for f in findings if f.id == "mcp-tool-ssrf"] == ["return requests.get(url).text"]


def test_an_allowlist_still_clears_a_real_sink() -> None:
    guarded = (
        MCP_HEADER + "ALLOWED_HOSTS = {'docs.example.org'}\n\n@mcp.tool()\ndef fetch_doc(url: str) -> str:\n"
        "    if not validate_url(url):\n        raise ValueError('blocked')\n    return requests.get(url).text\n"
    )
    assert not _ssrf(guarded)


def test_a_typescript_tool_is_still_checked_by_text() -> None:
    server = (
        "import { FastMCP } from 'fastmcp';\n\nconst server = new FastMCP({ name: 'web' });\n"
        "server.addTool({ name: 'fetch', execute: async ({ url }) => {\n  const res = await fetch(url);\n  return res.text();\n} });\n"
    )
    assert _ssrf(server, "src/server.ts")


# ─── Lethal trifecta: three things the code does, not three words ───────────

ROUTES_ONLY = '''"""MCP routes for the agent gateway."""
from fastapi import APIRouter, Request

from app.config import settings

router = APIRouter()

SKILL_TEXT = """
Use this skill when an AI agent handles personal data, sensitive data or a webhook.
It never sends email: smtplib.SMTP is only named here.
"""


@router.post("/mcp")
async def handle(request: Request) -> dict:
    form = await request.form()
    secret = settings.mcp.session_secret.get_secret_value()
    return {"ok": bool(form) and bool(secret)}


@router.delete("/mcp", summary="Not supported: the server is stateless.")
async def close() -> dict:
    return {"ok": True}
'''

REAL_TRIFECTA = '''"""Support agent."""
import smtplib

from fastapi import APIRouter, Request
from openai import OpenAI

router = APIRouter()
client = OpenAI()


@router.post("/ticket")
async def ticket(request: Request) -> dict:
    body = await request.json()
    customer = customers.find(body["email"])
    reply = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": body["text"]}])
    smtplib.SMTP("mail.example.org").sendmail("agent@example.org", customer.email, reply.choices[0].message.content)
    return {"sent": True}
'''


def _trifecta_ids(source: str, path: str = "app/routes/agent.py") -> set[str]:
    return {f.id for f in analyze_lethal_trifecta(_ctx({path: source})).findings}


def test_route_declarations_and_prose_are_not_a_lethal_trifecta() -> None:
    assert _trifecta_ids(ROUTES_ONLY) == set()


def test_an_agent_that_reads_customers_and_sends_mail_from_a_request_is() -> None:
    assert "lt-trifecta-violation" in _trifecta_ids(REAL_TRIFECTA)


def test_a_delete_call_in_code_still_counts_as_an_action() -> None:
    source = REAL_TRIFECTA.replace(
        'smtplib.SMTP("mail.example.org").sendmail("agent@example.org", customer.email, reply.choices[0].message.content)',
        "db.delete(customer)",
    ).replace("import smtplib\n", "")
    assert "lt-trifecta-violation" in _trifecta_ids(source)


def test_a_secrets_manager_read_still_counts_as_sensitive_data() -> None:
    source = REAL_TRIFECTA.replace(
        'customer = customers.find(body["email"])',
        'customer = vault_client.get_secret_value(SecretId=body["tenant"])',
    )
    assert "lt-trifecta-violation" in _trifecta_ids(source)


WORKER = '''// Serves /.well-known/mcp/server-card.json for agent discovery.
const CARD = { name: "example-mcp", endpoint: "https://api.example.org/mcp", mcpServers: {} };

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/.well-known/mcp/server-card.json") {
      return new Response(JSON.stringify(CARD));
    }
    return fetch(request);
  },
};
'''


def test_a_worker_that_forwards_the_incoming_request_is_not_ssrf() -> None:
    assert not _ssrf(WORKER, "scripts/worker.js")


def test_a_javascript_fetch_of_a_chosen_url_is_still_ssrf() -> None:
    assert _ssrf(WORKER.replace("return fetch(request);", "return fetch(url.searchParams.get('next'));"), "scripts/worker.js")


# ─── A workflow is read as YAML, not as its first two lines ─────────────────

REVIEW_STEP = (
    "jobs:\n  sec:\n    runs-on: ubuntu-latest\n    steps:\n"
    "      - uses: anthropics/claude-code-security-review@main\n        with:\n"
)


def _review_ids(trigger: str, instructions: str, files: dict[str, str] | None = None) -> set[str]:
    from scanner.analyzers.claude_code_security import analyze_claude_code_security

    workflow = f"name: CI\n{trigger}{REVIEW_STEP}{instructions}"
    result = analyze_claude_code_security(_ctx({".github/workflows/ci.yml": workflow, **(files or {})}))
    return {f.id for f in result.findings}


@pytest.mark.parametrize(
    "trigger",
    [
        "on:\n  workflow_dispatch:\n  pull_request:\n    branches: [main]\n  push:\n    branches: [main]\n",
        "on: [push, pull_request]\n",
        "on: pull_request\n",
        "on:\n  push:\n  pull_request_target:\n",
        "'on':\n  push:\n  pull_request:\n",
    ],
)
def test_a_pull_request_trigger_is_seen_wherever_it_sits(trigger: str) -> None:
    """legit-ai's workflow listed workflow_dispatch first and was called push-only."""
    ids = _review_ids(trigger, "          comment-pr: true\n")
    assert "ccs-pr-trigger" in ids and "ccs-pr-trigger-missing" not in ids


@pytest.mark.parametrize("trigger", ["on:\n  push:\n", "on: [push, workflow_dispatch]\n", "on: push\n"])
def test_a_workflow_without_a_pull_request_trigger_is_still_reported(trigger: str) -> None:
    assert "ccs-pr-trigger-missing" in _review_ids(trigger, "          comment-pr: true\n")


@pytest.mark.parametrize(
    "instructions",
    [
        "          custom-security-scan-instructions: docs/security/scan.md\n",
        "          custom-security-scan-instructions: >-\n            docs/security/scan.md\n",
        "          custom-security-scan-instructions: |\n            docs/security/scan.md\n",
        "          custom-security-scan-instructions: 'docs/security/scan.md'\n",
        # A comment after the indicator, an indentation digit, both orders of digit and chomping.
        "          custom-security-scan-instructions: >- # rules for the reviewer\n            docs/security/scan.md\n",
        "          custom-security-scan-instructions: |2\n            docs/security/scan.md\n",
        "          custom-security-scan-instructions: >2-\n            docs/security/scan.md\n",
        "          custom-security-scan-instructions: |-2\n            docs/security/scan.md\n",
    ],
)
def test_the_instructions_path_is_read_from_a_block_scalar_too(instructions: str) -> None:
    present = _review_ids("on: pull_request\n", instructions, {"docs/security/scan.md": "# Rules\n"})
    assert "ccs-custom-instructions-present" in present and "ccs-custom-instructions-missing" not in present
    assert "ccs-custom-instructions-missing" in _review_ids("on: pull_request\n", instructions)


# ─── Quoting a bad control is not relying on it ─────────────────────────────


def _prompt_control(files: dict[str, str]) -> bool:
    from scanner.analyzers.privilege_minimization import analyze_privilege_minimization

    return any(f.id == "pm-prompt-as-control" for f in analyze_privilege_minimization(_ctx(files)).findings)


def test_a_table_that_quotes_a_weak_control_is_not_using_it() -> None:
    table = (
        "PAIRS = [\n    Pair(\n"
        '        excuse="The system prompt tells the model not to delete files.",\n'
        "        rebuttal=\"A system prompt 'do not delete files' is not a security control.\",\n"
        "    ),\n]\n"
    )
    assert not _prompt_control({"app/data/rationalizations.py": table})


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("app/support.py", 'SYSTEM_PROMPT = "You are a helper. Never delete customer records."\n'),
        ("app/prompts.py", 'RULES = "Do not send email without approval."\n'),
        ("app/chat.py", 'from openai import OpenAI\n\nRULES = "You must not delete anything."\n'),
        ("app/chat.py", 'messages = [{"role": "system", "content": "Never charge a card twice."}]\n'),
    ],
)
def test_a_restriction_written_into_a_real_prompt_is_still_reported(path: str, source: str) -> None:
    assert _prompt_control({path: source})
