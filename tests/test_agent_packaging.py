"""One repository, installable in several coding agents.

Skills are shared as they are. Each agent wants its own manifest and its own
MCP file with its own path variable, so these tests keep every copy in step
with the Claude Code plugin: same name, same version, same engine command.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from scanner.agent_files import collect_coding_agent_files
from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers.coding_agent_security import analyze_coding_agent_security
from scanner.analyzers.mcp_toolchain import analyze_mcp_toolchain

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
ENGINE = ["--system-certs", "--python", ">=3.14", "--from"]

# (manifest, its MCP file and key path, the plugin-folder variable that agent expands)
MANIFESTS = [
    (".claude-plugin/plugin.json", ".claude-plugin/plugin.json", "${CLAUDE_PLUGIN_ROOT}"),
    ("gemini-extension.json", "gemini-extension.json", "${extensionPath}"),
    (".antigravity-plugin/plugin.json", "mcp_config.json", "${PLUGIN_ROOT}"),
    ("plugin.json", "mcp.json", "${PLUGIN_ROOT}"),
    (".cursor-plugin/plugin.json", ".cursor-plugin/mcp.json", "${CURSOR_PLUGIN_ROOT}"),
]


def load(rel: str) -> dict:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


@pytest.mark.parametrize(("manifest", "mcp_file", "variable"), MANIFESTS)
def test_every_agent_gets_the_same_plugin_and_engine(manifest: str, mcp_file: str, variable: str) -> None:
    data = load(manifest)
    assert data["name"] == "antifragile-harness"
    assert data["version"] == VERSION
    (server,) = load(mcp_file)["mcpServers"].values()
    assert server["command"] == "uvx"
    assert server["args"] == [*ENGINE, variable, "antifragile-scan-mcp"]


def test_the_portable_manifest_follows_the_agent_plugins_schema() -> None:
    """Codex and Copilot read the root plugin.json and mcp.json in this format."""
    plugin, mcp = load("plugin.json"), load("mcp.json")
    assert plugin["$schema"] == "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
    allowed = {"$schema", "name", "version", "description", "author", "homepage", "repository", "license", "keywords"}
    assert set(plugin) <= allowed
    assert set(mcp) == {"$schema", "mcpServers"} and mcp["$schema"].endswith("/1.0.0/mcp.schema.json")
    assert all(server["type"] == "stdio" for server in mcp["mcpServers"].values())


def test_the_antigravity_manifest_follows_its_published_schema() -> None:
    """https://antigravity.google/schemas/v1/plugin.json allows no other fields."""
    manifest = load(".antigravity-plugin/plugin.json")
    allowed = {
        "$schema", "name", "displayName", "description", "version", "disabled", "logo", "suggestedPrompts",
        "skills", "author", "homepage", "repository", "license", "keywords", "extensions",
    }
    assert set(manifest) - allowed == set()
    # An agent-plugins.org $schema here would make Antigravity read mcp.json instead of mcp_config.json.
    assert manifest["$schema"] == "https://antigravity.google/schemas/v1/plugin.json"


def test_cursor_points_at_the_shared_skills_and_its_own_mcp_file() -> None:
    cursor = load(".cursor-plugin/plugin.json")
    assert (ROOT / cursor["skills"]).is_dir() and (ROOT / cursor["mcpServers"]).is_file()


def test_codex_finds_the_plugin_in_its_catalogue() -> None:
    (entry,) = load(".agents/plugins/marketplace.json")["plugins"]
    assert entry["name"] == "antifragile-harness" and entry["source"] == {"source": "local", "path": "./"}


def test_the_harness_does_not_flag_its_own_packaging() -> None:
    files = collect_coding_agent_files(ROOT)
    texts = {p: t for p, t in files.texts.items() if "/" not in p or p.startswith((".claude-plugin/", ".cursor-plugin/", ".antigravity-plugin/", ".agents/"))}
    ctx = AnalyzerContext(files={p: t for p, t in texts.items() if p.endswith("mcp.json")}, coding_agent_files=files.model_copy(update={"texts": texts}))
    gaps = [f.id for result in (analyze_coding_agent_security(ctx), analyze_mcp_toolchain(ctx)) for f in result.findings if f.compliance_impact == "gap"]
    assert gaps == []
