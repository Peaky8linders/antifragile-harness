"""Coding agent security: is it safe to open these repositories with an agent?

Separate from the EU AI Act scan: no score, no article and no AI in the product
needed. It answers one question for one checkout or a folder of them: can
opening this with Claude Code, Gemini CLI, Codex, Cursor, Copilot or VS Code,
or letting an agent work on its issues in CI, run something nobody reviewed?

It runs three checks the full scan has too:

* :mod:`scanner.analyzers.coding_agent_security` for every agent's settings and
  instruction files, the CI workflows and the package manager settings,
* the Claude Code permission and hook findings of
  :mod:`scanner.analyzers.claude_code_security`,
* the configuration findings of :mod:`scanner.analyzers.mcp_toolchain`.

Offline and read-only. It never starts an agent, a hook or a script it reads.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from scanner.agent_files import CodingAgentFiles, collect_coding_agent_files
from scanner.analyzers._base import AnalyzerContext, Finding
from scanner.analyzers.claude_code_security import analyze_claude_code_security
from scanner.analyzers.coding_agent_security import analyze_coding_agent_security
from scanner.analyzers.mcp_toolchain import _is_mcp_config, analyze_mcp_toolchain

DISCLAIMER = (
    "Read from the files in each folder; nothing is started and nothing is sent anywhere. "
    "An empty list means none of these checks matched. It does not mean the repository is safe."
)
NOT_CHECKED = [
    "Other branches. The 2026 worms also committed to branches nobody was looking at.",
    "Settings in your home folder (`~/.claude`, `~/.gemini`, `~/.codex`) and what is installed on this computer.",
    "Settings on the code host: branch rules, the default permissions of the CI token, who may approve a run.",
    "What a remote MCP server does today, and whether a pinned package version is itself malicious.",
    "The product's own source code. The full scan and a security review do that.",
]
# Findings of the two older analyzers that are about configuration. Their other
# findings need the whole source tree, or are advice about review workflows.
_CONFIGURATION_IDS = frozenset({
    "ccs-overprivileged-permissions", "ccs-unrestricted-mcp-autoapprove", "ccs-unsafe-hook-command",
    "mcp-hardcoded-env-secret", "mcp-unpinned-server",
})
_FIX_NOW_IDS = _CONFIGURATION_IDS - {"mcp-unpinned-server"}
_LOOK_ONCE_IDS = frozenset({"cas-autorun-listed", "cas-endpoint-confirm", "cas-not-checked", "cas-check-stopped"})

# (label, folders and file names that show the agent is used here)
_AGENTS: tuple[tuple[str, frozenset[str], frozenset[str]], ...] = (
    ("Claude Code", frozenset({".claude"}), frozenset({"claude.md", "claude.local.md"})),
    ("Gemini CLI", frozenset({".gemini"}), frozenset({"gemini.md", "gemini-extension.json"})),
    ("Codex", frozenset({".codex"}), frozenset()),
    ("Cursor / Grok Build", frozenset({".cursor", ".grok"}), frozenset({".cursorrules"})),
    ("GitHub Copilot", frozenset(), frozenset({"copilot-instructions.md"})),
    ("VS Code", frozenset({".vscode"}), frozenset()),
    ("Windsurf", frozenset({".windsurf"}), frozenset({".windsurfrules"})),
    ("Kiro", frozenset({".kiro"}), frozenset()),
    ("Qwen Code", frozenset({".qwen"}), frozenset()),
    ("agents that read AGENTS.md or .agents", frozenset({".agents", ".agent", "_agents", "_agent"}), frozenset({"agents.md", "agents.override.md"})),
)


class AgentSecurityItem(BaseModel):
    """One thing to do, in plain words."""

    id: str
    title: str
    file_path: str
    line: int | None = None
    what_to_do: str
    effort: str = ""

    @property
    def place(self) -> str:
        return f"{self.file_path}:{self.line}" if self.line else self.file_path


class RepositoryAgentSecurity(BaseModel):
    """What one folder shows."""

    name: str
    agents: list[str] = Field(default_factory=list)
    files_read: int = 0
    fix_now: list[AgentSecurityItem] = Field(default_factory=list)
    next_steps: list[AgentSecurityItem] = Field(default_factory=list)
    # Normal features worth one look, and files that could not be read.
    look_once: list[AgentSecurityItem] = Field(default_factory=list)


class AgentSecurityReport(BaseModel):
    """Result of one run. ``measured_at`` makes it a dated record."""

    measured_at: str
    scanner_version: str = ""
    root_name: str = ""
    repositories: list[RepositoryAgentSecurity] = Field(default_factory=list)
    not_checked: list[str] = Field(default_factory=lambda: list(NOT_CHECKED))
    disclaimer: str = DISCLAIMER

    @property
    def needing_a_fix(self) -> int:
        return sum(bool(r.fix_now) for r in self.repositories)


def _agents_in(files: CodingAgentFiles) -> list[str]:
    folders: set[str] = set()
    names: set[str] = set()
    for path in files.texts:
        *parts, name = path.lower().split("/")
        folders.update(parts)
        names.add(name)
    return [label for label, dirs, docs in _AGENTS if folders & dirs or names & docs]


def _findings(root: Path, files: CodingAgentFiles) -> Iterator[Finding]:
    from scanner.orchestrator import agent_config_files

    configs = {path: text for path, text in files.texts.items() if _is_mcp_config(path)}
    ctx = AnalyzerContext(
        files=configs,
        file_list=list(configs),
        agent_config_files=agent_config_files(root, files),
        coding_agent_files=files,
    )
    yield from analyze_coding_agent_security(ctx).findings
    for analyze in (analyze_claude_code_security, analyze_mcp_toolchain):
        yield from (f for f in analyze(ctx).findings if f.id in _CONFIGURATION_IDS)


def _item(finding: Finding) -> AgentSecurityItem:
    from scanner.founder_triage import _specific_advice

    advice = _specific_advice(finding.title.lower()) if finding.compliance_impact == "gap" else None
    text = finding.description
    # The coding-agent findings already say what they found and what to do. The
    # older ones are written for an auditor, so their founder advice is shown.
    if advice is not None and not finding.id.startswith("cas-"):
        text = f"{advice.problem[:1].upper()}{advice.problem[1:]} {advice.fix}"
    return AgentSecurityItem(
        id=finding.id,
        title=finding.title,
        file_path=finding.file_path,
        line=finding.line_number,
        what_to_do=text,
        effort=advice.effort if advice else "",
    )


def repository_agent_security(root: Path | str) -> RepositoryAgentSecurity:
    """Check one folder. It does not have to be a git checkout."""
    root_path = Path(root).resolve()
    files = collect_coding_agent_files(root_path)
    status = RepositoryAgentSecurity(name=root_path.name, agents=_agents_in(files), files_read=len(files.texts))
    rank = {"critical": 0, "high": 1}
    for finding in sorted(_findings(root_path, files), key=lambda f: rank.get(f.severity, 2)):
        if finding.compliance_impact == "gap":
            urgent = finding.severity in rank or finding.id in _FIX_NOW_IDS
            (status.fix_now if urgent else status.next_steps).append(_item(finding))
        elif finding.compliance_impact == "neutral":
            (status.look_once if finding.id in _LOOK_ONCE_IDS else status.next_steps).append(_item(finding))
    return status


def _checked(folder: Path) -> RepositoryAgentSecurity:
    """One repository whose files stop the check must not lose the report for the others."""
    try:
        return repository_agent_security(folder)
    except Exception:  # its message may come from a planted file: never shown
        return RepositoryAgentSecurity(name=folder.name, look_once=[AgentSecurityItem(
            id="cas-check-stopped",
            title="This repository could not be checked",
            file_path="",
            line=None,
            what_to_do=(
                "The check stopped on a file it did not expect, so nothing here was checked. Read its agent "
                "files yourself once, and please report it."
            ),
        )])


def agent_security(root: Path | str, *, now: datetime | None = None) -> AgentSecurityReport:
    """Check the folder itself, or every git checkout directly under it."""
    from scanner import __version__
    from scanner.review_coverage import find_repositories

    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise ValueError(f"Not a directory: {root_path}")
    try:
        folders = find_repositories(root_path)
    except ValueError:
        folders = [root_path]  # a downloaded archive has no git history and can carry the same files
    measured = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    return AgentSecurityReport(
        measured_at=measured.isoformat(),
        scanner_version=__version__,
        root_name=root_path.name,
        repositories=[_checked(folder) for folder in folders],
    )


# ─── Text ───────────────────────────────────────────────────────────────


def _grouped(repositories: list[RepositoryAgentSecurity], field: str) -> list[tuple[AgentSecurityItem, list[str]]]:
    """Each item once with the repositories it applies to, most widespread first.

    Texts that name a repository's own files differ, so those stay separate.
    """
    groups: dict[tuple[str, str], tuple[AgentSecurityItem, list[str]]] = {}
    for repo in repositories:
        for item in getattr(repo, field):
            names = groups.setdefault((item.id, item.what_to_do), (item, []))[1]
            if repo.name not in names:
                names.append(repo.name)
    return sorted(groups.values(), key=lambda group: (-len(group[1]), group[0].id))


def format_agent_security(report: AgentSecurityReport) -> str:
    """Markdown: what to fix before opening or shipping, then next steps shared by repositories."""
    total = len(report.repositories)
    noun = "repository" if total == 1 else "repositories"
    day = datetime.fromisoformat(report.measured_at)
    lines = [
        "# Coding agent security check",
        "",
        f"Checked on {day.day} {day:%B %Y}: {total} {noun} under `{report.root_name}`.",
        "",
        f"**Something to fix now in {report.needing_a_fix} of {total} {noun}**",
        "",
        report.disclaimer,
        "",
    ]
    if total > 1:
        ordered = sorted(report.repositories, key=lambda r: (-len(r.fix_now), r.name.lower()))
        lines += ["| Repository | Fix now | Next steps | Agent files read |", "|---|---|---|---|"]
        lines += [f"| `{r.name}` | {len(r.fix_now)} | {len(r.next_steps)} | {r.files_read} |" for r in ordered]
    else:
        for repo in report.repositories:
            used = f", with settings for {', '.join(repo.agents)}" if repo.agents else ""
            lines.append(f"Agent files read: {repo.files_read}{used}.")

    lines += ["", "## Fix now", ""]
    urgent = [(repo, item) for repo in report.repositories for item in repo.fix_now]
    if not urgent:
        lines.append("Nothing matched.")
    for number, (repo, item) in enumerate(urgent, start=1):
        where = f"`{item.place}`" + (f" in `{repo.name}`" if total > 1 else "")
        effort = f" ({item.effort})" if item.effort else ""
        lines += [f"{number}. **{item.title}**{effort}, {where}", f"   {item.what_to_do}"]

    for heading, field in (("Next steps", "next_steps"), ("Worth one look", "look_once")):
        groups = _grouped(report.repositories, field)
        if groups:
            lines += ["", f"## {heading}", ""]
        for item, names in groups:
            where = "In " + ", ".join(f"`{n}`" for n in names) if total > 1 else f"`{item.place}`"
            lines.append(f"- **{item.title}.** {item.what_to_do} {where}.")
    lines += ["", "## Not checked", ""]
    lines += [f"- {item}" for item in report.not_checked]
    return "\n".join(lines)


__all__ = [
    "DISCLAIMER",
    "NOT_CHECKED",
    "AgentSecurityItem",
    "AgentSecurityReport",
    "RepositoryAgentSecurity",
    "agent_security",
    "format_agent_security",
    "repository_agent_security",
]
