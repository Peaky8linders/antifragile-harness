"""Every finding about an agent names its entry in OWASP's Top 10 for Agentic Applications 2026.

The mapping follows the document itself, above all its table of real incidents,
where OWASP assigns the entries. OWASP AIVSS 1.0 asks for this label on every
finding. It says what kind of risk a finding is and never how bad it is.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from scanner.data.asi import ASI_NAMES, asi_for_finding, asi_label
from scanner.orchestrator import scan_project
from scanner.sarif import scan_to_sarif
from tests.aivss_samples import SAMPLES

REPO = Path(__file__).resolve().parents[1]


def _scan(tmp_path: Path, files: dict[str, str]):
    for rel, text in files.items():
        target = tmp_path / "app" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return scan_project(tmp_path / "app")


def _labels(result) -> dict[str, str]:
    return {c.name: c.details.get("owasp_asi", "") for c in result.components if c.compliance_impact == "gap"}


def test_the_names_are_the_official_ones() -> None:
    assert ASI_NAMES == {
        "ASI01": "Agent Goal Hijack",
        "ASI02": "Tool Misuse & Exploitation",
        "ASI03": "Identity & Privilege Abuse",
        "ASI04": "Agentic Supply Chain Vulnerabilities",
        "ASI05": "Unexpected Code Execution",
        "ASI06": "Memory & Context Poisoning",
        "ASI07": "Insecure Inter-Agent Communication",
        "ASI08": "Cascading Failures",
        "ASI09": "Human-Agent Trust Exploitation",
        "ASI10": "Rogue Agents",
    }
    assert asi_label("ASI04") == "ASI04 Agentic Supply Chain Vulnerabilities"
    assert asi_label("") == ""


@pytest.mark.parametrize(
    ("finding_id", "asi"),
    [
        ("cas-covert-instruction", "ASI01"),
        ("cas-hidden-text", "ASI01"),
        ("cas-ci-open-agent", "ASI01"),  # incident: a public issue hijacked an AI dev agent
        ("lt-trifecta-violation", "ASI01"),  # incidents: EchoLeak, Gemini Trifecta, ForcedLeak
        ("mcp-tool-ssrf", "ASI02"),
        ("cas-approvals-off", "ASI02"),
        ("ccs-overprivileged-permissions", "ASI02"),
        ("cas-committed-credential", "ASI03"),
        ("mcp-hardcoded-env-secret", "ASI03"),
        ("mcp-server-no-auth", "ASI03"),  # incident: agents public by default, without authentication
        ("mcp-unpinned-server", "ASI04"),
        ("cas-mcp-unpinned", "ASI04"),
        ("mcp-tool-poisoning", "ASI04"),  # malicious at the source, not manipulated at run time
        ("cas-autorun-program", "ASI04"),  # incident: a cloned project's agent settings ran commands
        ("ccs-unsafe-hook-command", "ASI04"),
        ("pm-open-exec", "ASI05"),
    ],
)
def test_a_finding_about_an_agent_has_one_label(finding_id: str, asi: str) -> None:
    assert [asi_for_finding(finding_id, agents) for agents in ("", "one", "several")] == [asi] * 3


@pytest.mark.parametrize(
    "finding_id",
    [
        "dockerfile-user-nonroot", "art50-no-ai-disclosure", "sec-hardcoded-hardcoded-secre-3", "",
        # An ordinary build pipeline or package manager, with no agent in it
        "cas-ci-script-injection", "cas-ci-known-bad-action", "cas-pkg-protection-off",
        # Controls and paperwork: no risk to name
        "mcp-tool-control", "ac-depth-limit", "ac-mas-broker-policy", "ai-no-inventory-doc",
    ],
)
def test_other_findings_have_none(finding_id: str) -> None:
    assert [asi_for_finding(finding_id, agents) for agents in ("", "one", "several")] == [""] * 3


@pytest.mark.parametrize(
    ("finding_id", "asi"),
    [
        ("ar-no-prompt-guards", "ASI01"),
        ("pm-prompt-as-control", "ASI02"),
        ("pm-overgrant-github-repo-write", "ASI02"),  # the document's table lists overprivileged identities here first
        ("pm-long-lived-cred", "ASI03"),
        ("pm-no-actor-kind", "ASI03"),  # "an agent operates in an attribution gap"
        ("ho-none", "ASI09"),
        ("rd-behavior-no-baseline", "ASI10"),
    ],
)
def test_some_findings_are_about_an_agent_only_when_there_is_one(finding_id: str, asi: str) -> None:
    assert [asi_for_finding(finding_id, agents) for agents in ("", "one", "several")] == ["", asi, asi]


@pytest.mark.parametrize(
    ("finding_id", "one", "several"),
    [
        # A loop of paid calls is listed under tool misuse, a mistake that spreads between agents under cascades
        ("ac-no-depth-limit", "ASI02", "ASI08"),
        ("ac-no-validation", "ASI02", "ASI08"),
        ("ac-missing-validation", "ASI02", "ASI08"),
        ("ac-unbounded-subagent-loop", "ASI02", "ASI08"),
        ("ac-silent-failure", "", "ASI08"),
        ("ac-mas-emergence-no-monitor", "", "ASI10"),
    ],
)
def test_the_number_of_agents_can_decide(finding_id: str, one: str, several: str) -> None:
    assert [asi_for_finding(finding_id, agents) for agents in ("", "one", "several")] == ["", one, several]


def test_every_label_belongs_to_a_finding_that_exists() -> None:
    """A renamed finding id must not lose its label without anyone noticing."""
    from scanner.data.asi import _AGENT_FINDINGS, _BY_NUMBER_OF_AGENTS, _WITH_AN_AGENT

    source = "\n".join(p.read_text(encoding="utf-8") for p in (REPO / "scanner" / "analyzers").glob("*.py"))
    written = set(re.findall(r'\bid=\(?\s*f?"([a-z0-9-]+)', source))
    for finding_id in {**_AGENT_FINDINGS, **_WITH_AN_AGENT, **_BY_NUMBER_OF_AGENTS}:
        assert finding_id in written, finding_id


CLIENT = "from openai import OpenAI\nclient = OpenAI()\n"
NO_AGENT = {
    "a text feature": SAMPLES["applies: no"],
    "langchain over documents": {"app/rag.py": (
        "from langchain_openai import ChatOpenAI\nfrom langchain.chains import RetrievalQA\n"
        "qa = RetrievalQA.from_chain_type(llm=ChatOpenAI(), retriever=store.as_retriever())\n"
    )},
    "llama_index over documents": {"app/rag.py": "from llama_index.core import VectorStoreIndex\nindex = VectorStoreIndex.from_documents(docs)\n"},
    "one call that fills a form": {"app/x.py": (
        "import anthropic\nr = anthropic.Anthropic().messages.create(model='m', max_tokens=9, tools=[FORM], "
        "tool_choice={'type': 'tool', 'name': 'form'}, messages=m)\ndata = next(b.input for b in r.content if b.type == 'tool_use')\n"
    )},
    "playwright prints a page": {"app/a.py": CLIENT + "client.chat.completions.create(model='gpt-5', messages=m)\n", "app/pdf.py": "from playwright.sync_api import sync_playwright\n"},
    "selenium": {"app/a.py": CLIENT + "client.chat.completions.create(model='gpt-5', messages=m)\n", "app/shot.py": "from selenium import webdriver\n"},
    "a prompt with a rule": {"app/a.py": CLIENT + "SYSTEM = 'You are a helper. Do not output secrets.'\nclient.chat.completions.create(model='gpt-5', messages=m)\n"},
    "aiohttp has a ClientSession too": {"app/a.py": CLIENT + "client.chat.completions.create(model='gpt-5', messages=m)\n",
                                        "app/feed.py": "import aiohttp\nfrom aiohttp import ClientSession\nasync def go(session: aiohttp.ClientSession): ...\n"},
    "a record with a tool call's id": {"app/a.py": CLIENT + "client.chat.completions.create(model='gpt-5', messages=m)\n",
                                       "app/log.py": "row = Event(tool_call_id=item['id'], at=now)\n"},
    "a reader of agent logs": {"app/a.py": CLIENT + "client.chat.completions.create(model='gpt-5', messages=m)\n",
                               "app/logs.py": "def tools(items):\n    return [i.name for i in items if i.type == 'tool_use' and i.name == 'Bash']\n"},
    "handlers by name": {"app/a.py": CLIENT + "client.chat.completions.create(model='gpt-5', messages=m)\nHANDLERS[event.name](event)\n"},
}
AN_AGENT = {
    "a plain tool loop": SAMPLES["applies: yes"],
    "one that edits its tests": SAMPLES["RH:P edits its tests"],
    "openai, chat": {"app/a.py": CLIENT + (
        "r = client.chat.completions.create(model='gpt-5', messages=m, tools=T)\nfor call in r.choices[0].message.tool_calls:\n"
        "    m.append({'role': 'tool', 'tool_call_id': call.id, 'content': run(call)})\n"
    )},
    "openai, responses": {"app/a.py": CLIENT + (
        "while True:\n    r = client.responses.create(model='gpt-5', input=items, tools=T)\n"
        "    items.append({'type': 'function_call_output', 'call_id': c.call_id, 'output': run(c)})\n"
    )},
    "anthropic, formatted over several lines": {"app/a.py": (
        "import anthropic\nwhile True:\n    r = anthropic.Anthropic().messages.create(\n        model='m',\n        max_tokens=9,\n        tools=TOOLS,\n        messages=m,\n    )\n"
        "    m.append({'role': 'user', 'content': [{'type': 'tool_result', 'tool_use_id': i, 'content': out}]})\n"
    )},
    "an mcp client": {"app/a.py": CLIENT, "app/tools.py": "from mcp import ClientSession, StdioServerParameters\nfrom mcp.client.stdio import stdio_client\n"},
    "google adk": {"app/a.py": "from google.adk.agents import LlmAgent\nroot = LlmAgent(name='a', model='gemini-3-pro', tools=[f])\n"},
    "claude agent sdk": {"app/a.py": "from claude_agent_sdk import query\n"},
    "vercel ai sdk": {"src/a.ts": (
        "import { generateText, tool, stepCountIs } from 'ai';\nexport const run = (prompt) => generateText({\n  model, prompt,\n"
        "  tools: { weather: tool({ description: 'w', inputSchema, execute }) },\n  stopWhen: stepCountIs(5),\n});\n"
    )},
    "openai agents sdk": {"app/a.py": "from agents import Agent, Runner\nRunner.run_sync(Agent(name='a'), 'hi')\n"},
    "mastra": {"src/a.ts": "import { Agent } from '@mastra/core/agent';\nexport const a = new Agent({ name: 'a', model, tools });\n"},
    "langgraph": {"app/a.py": "from langgraph.prebuilt import create_react_agent\nagent = create_react_agent(model, tools)\n"},
}


@pytest.mark.parametrize("name", NO_AGENT)
def test_a_product_without_an_agent_has_no_agentic_risk(tmp_path: Path, name: str) -> None:
    result = _scan(tmp_path, NO_AGENT[name])
    assert result.is_ai_system
    assert set(_labels(result).values()) == {""}
    assert "runs an agent" not in str([c.details for c in result.components if c.component_type == "agent_cascade"])


@pytest.mark.parametrize("name", AN_AGENT)
def test_an_agent_without_oversight_does(tmp_path: Path, name: str) -> None:
    labels = _labels(_scan(tmp_path, AN_AGENT[name]))
    assert labels["No human oversight mechanisms detected"] == "ASI09"


def test_the_label_changes_nothing_else(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import scanner.analyzers as analyzers

    with_labels = _scan(tmp_path, SAMPLES["ES:W unpinned server"])
    monkeypatch.setattr(analyzers, "asi_for_finding", lambda *_a, **_k: "")
    without = scan_project(tmp_path / "app")
    assert with_labels.overall_compliance_pct == without.overall_compliance_pct
    assert with_labels.compliance_scores == without.compliance_scores
    assert [(c.name, c.confidence) for c in with_labels.components] == [(c.name, c.confidence) for c in without.components]


def test_sarif_carries_the_label(tmp_path: Path) -> None:
    results = scan_to_sarif(_scan(tmp_path, SAMPLES["ES:W unpinned server"]))["runs"][0]["results"]
    (server,) = [r for r in results if "MCP server pulled without" in r["message"]["text"]]
    assert server["properties"]["owasp_asi"] == "ASI04 Agentic Supply Chain Vulnerabilities"
    assert all(r["properties"].get("owasp_asi", "ASI") != "" for r in results), "no empty label"
