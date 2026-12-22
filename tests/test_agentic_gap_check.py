"""Two results that misled, found when the engine was run on the OWASP AIVSS samples.

A single agent was told about its "multi-agent system", and a pinned version was
credited as control over an MCP server's tools. A pin fixes which program runs;
it does not limit what that program may do.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from scanner.baseline import diff_baseline, save_baseline
from scanner.orchestrator import scan_project
from scanner.sarif import scan_to_sarif
from tests.aivss_samples import SAMPLES
from tests.test_asi_labels import AN_AGENT

LOOP = SAMPLES["applies: yes"]
FORMER_LIMIT = "No cascade depth limit in multi-agent system"
FORMER_CHECK = "No inter-step validation in multi-agent system"


def _scan(tmp_path: Path, files: dict[str, str]):
    for rel, text in files.items():
        target = tmp_path / "app" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return scan_project(tmp_path / "app")


def _titles(result, analyzer: str = "agent_cascade") -> set[str]:
    return {c.name for c in result.components if c.component_type == analyzer}


def test_one_agent_is_not_called_a_multi_agent_system(tmp_path: Path) -> None:
    result = _scan(tmp_path, LOOP)
    found = [c for c in result.components if c.component_type == "agent_cascade"]
    text = " ".join(f"{c.name} {({**c.details, 'former_title': ''})}" for c in found).lower()
    assert {"No step limit found for the agent or chain", "No check found between agent or chain steps"} <= _titles(result)
    assert "multi-agent" not in text and "sub-agent" not in text


@pytest.mark.parametrize(
    "files",
    [
        SAMPLES["AP:C planner and worker"],
        {"app/a.py": "from agents import Agent, Runner\nbilling = Agent(name='b')\nfront = Agent(name='f', handoffs=[billing])\nRunner.run_sync(front, 'hi')\n"},
        {"app/a.py": "from langgraph_supervisor import create_supervisor\nimport langgraph\nflow = create_supervisor([a, b], model=m)\n"},
        {"src/a.ts": "import { Agent } from '@openai/agents';\nexport const front = new Agent({ name: 'f', handoffs: [billing] });\n"},
        {"app/a.py": "from agents import Agent, Runner\nRunner.run_sync(Agent(name='f', handoffs=SPECIALISTS), 'hi')\n"},
        {"app/a.py": "from agents import Agent, Runner\nAgent(name='f', tools=[translator.as_tool(tool_name='t', tool_description='d')])\n"},
        {"app/a.py": "import openai\nfrom semantic_kernel.agents import AgentGroupChat\nchat = AgentGroupChat(agents=[a, b])\nimport langgraph\n"},
    ],
    ids=["crewai", "handoffs", "supervisor", "typescript handoffs", "handoffs from a constant", "an agent as a tool", "a group chat"],
)
def test_agents_that_work_together_still_are(tmp_path: Path, files: dict[str, str]) -> None:
    assert {FORMER_LIMIT, FORMER_CHECK} <= _titles(_scan(tmp_path, files))


@pytest.mark.parametrize(
    "extra",
    [
        "import agentops\n", "from crewai_tools import SerperDevTool\n", "sub_agents = []\n", "handoffs = None\n", "sub_agents: list[str]\n",
        "from semantic_kernel.agents import ChatCompletionAgent\nagent = ChatCompletionAgent(name='a')\n",
    ],
)
def test_none_of_these_makes_one_agent_several(tmp_path: Path, extra: str) -> None:
    titles = _titles(_scan(tmp_path, {**LOOP, "app/extra.py": extra}))
    assert "No step limit found for the agent or chain" in titles
    assert not any("multi-agent" in title.lower() for title in titles), titles


@pytest.mark.parametrize("limit", ["max_turns=5", "UsageLimits(request_limit=5)", "max_steps = 8"])
def test_a_limit_is_seen(tmp_path: Path, limit: str) -> None:
    assert "No step limit found for the agent or chain" not in _titles(_scan(tmp_path, {**LOOP, "app/limit.py": f"x = run({limit})\n"}))


SERVER = "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n\n@mcp.tool()\ndef add(a: int, b: int) -> int:\n    return a + b\n"


def test_a_server_that_only_offers_tools_has_no_loop_to_limit(tmp_path: Path) -> None:
    assert _titles(_scan(tmp_path, {"server.py": SERVER, "app.py": "import openai\n"})) == set()


@pytest.mark.parametrize("extra", ["from mcp import types\n", "from mcp.types import TextContent\n"])
def test_the_order_of_its_imports_decides_nothing(tmp_path: Path, extra: str) -> None:
    files = {"server.py": extra + SERVER, "tools/notes.py": extra, "app.py": "import openai\n"}
    assert _titles(_scan(tmp_path, files)) == set()


@pytest.mark.parametrize("name", [n for n in AN_AGENT if n != "one that edits its tests"])
def test_an_agent_next_to_a_server_keeps_its_gaps(tmp_path: Path, name: str) -> None:
    """They must not look fixed."""
    result = _scan(tmp_path, {**AN_AGENT[name], "server.py": SERVER})
    found = [c for c in result.components if c.component_type == "agent_cascade" and "step limit" in c.name or c.name.endswith("chain steps")]
    assert found or name == "vercel ai sdk"  # its stepCountIs(5) is a limit


def test_a_client_of_other_servers_does(tmp_path: Path) -> None:
    files = {"server.py": SERVER, "client.py": "from mcp import ClientSession, StdioServerParameters\n", "app.py": "import openai\n"}
    assert "No step limit found for the agent or chain" in _titles(_scan(tmp_path, files))


def test_the_label_follows_the_number_of_agents(tmp_path: Path) -> None:
    def label(result, title: str) -> str:
        return next(c.details["owasp_asi"] for c in result.components if c.name == title)

    assert label(_scan(tmp_path / "one", LOOP), "No step limit found for the agent or chain") == "ASI02"
    assert label(_scan(tmp_path / "many", SAMPLES["AP:C planner and worker"]), FORMER_LIMIT) == "ASI08"


# ─── A new title is not a new finding ───────────────────────────────────────


@pytest.mark.parametrize("title", ["cascade depth limit", FORMER_LIMIT, "No step limit"])
def test_an_exception_written_for_the_former_title_still_holds(tmp_path: Path, title: str) -> None:
    rule = f'[[suppress]]\ntitle = "{title}"\nreason = "Bounded by the queue"\n'
    result = _scan(tmp_path, {**LOOP, ".antifragile-harness.toml": rule})
    assert "No step limit found for the agent or chain" not in _titles(result)
    assert [s.reason for s in result.suppressed_findings] == ["Bounded by the queue"]


def test_an_exception_holds_when_one_agent_becomes_several_and_back(tmp_path: Path) -> None:
    for wording in ("No step limit found", FORMER_LIMIT):
        rule = f'[[suppress]]\ntitle = "{wording}"\nreason = "Bounded by the queue"\n'
        for number, extra in enumerate(({}, {"app/crew.py": "import crewai\n"})):
            result = _scan(tmp_path / f"{number}{wording[3:7]}", {**LOOP, **extra, ".antifragile-harness.toml": rule})
            assert len(result.suppressed_findings) == 1, (wording, extra)


def test_one_agent_becoming_several_is_no_new_gap(tmp_path: Path) -> None:
    before = save_baseline(_scan(tmp_path, LOOP), tmp_path / "baseline.json")
    several = _scan(tmp_path, {"app/agent.py": LOOP["app/agent.py"] + "# handed over\nhandoffs = [billing]\n"})
    assert FORMER_LIMIT in _titles(several)
    assert diff_baseline(several, before)["new_gaps"] == []


def test_a_baseline_from_before_does_not_report_it_as_new(tmp_path: Path) -> None:
    result = _scan(tmp_path, LOOP)
    before = result.model_copy(deep=True)
    for component in before.components:  # what 0.21.2 wrote
        component.name = component.details.pop("former_title", component.name)
    assert FORMER_LIMIT in {c.name for c in before.components}
    diff = diff_baseline(result, save_baseline(before, tmp_path / "baseline.json"))
    assert (diff["new_gaps"], diff["fixed_gaps"]) == ([], [])


def test_a_code_scanning_alert_keeps_its_rule(tmp_path: Path) -> None:
    results = scan_to_sarif(_scan(tmp_path, LOOP))["runs"][0]["results"]
    (hit,) = [r for r in results if r["message"]["text"].startswith("No step limit found for the agent or chain")]
    assert hit["ruleId"] == "eu-ai-act/agent-cascade/no-cascade-depth-limit-in-multi-agent-system"


# ─── A pin is not control over the tools ────────────────────────────────────


def test_a_pinned_version_alone_is_no_tool_control(tmp_path: Path) -> None:
    found = [c for c in _scan(tmp_path, SAMPLES["ES:M pinned server"]).components if c.component_type == "mcp_toolchain"]
    assert [(c.name, c.compliance_impact, c.compliance_dimensions) for c in found] == [
        ("MCP server version is fixed", "positive", ["supply_chain"]),
    ], "credit for the supply chain, none for control over the tools"


@pytest.mark.parametrize(
    "extra",
    ["ALLOWED_TOOLS = {'search'}\n", "ProtectedResourceMetadata(resource='x')\n"],
    ids=["allow-list", "oauth"],
)
def test_real_control_is_still_credited(tmp_path: Path, extra: str) -> None:
    server = "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n" + extra
    titles = _titles(_scan(tmp_path, {"server.py": server, "app.py": "import openai\n"}), "mcp_toolchain")
    assert any(title.startswith("MCP tool-chain control present") for title in titles)
