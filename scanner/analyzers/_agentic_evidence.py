"""Which paths lead to an agent, and what the code shows about each.

Input for an OWASP AIVSS 1.0 rating (see ``scanner.agent_risk``), not a rating.
AIVSS applies to a path only when a model decides the next step and its output
selects what runs (section 3.4); a model that writes text for a person is
outside it.
"""

from __future__ import annotations

import re

from scanner.analyzers._agent_metrics_py import python_paths
from scanner.analyzers._agent_metrics_ts import typescript_paths
from scanner.analyzers._agent_path_model import (
    JUDGE,
    LATER_TURN,
    OTHER_AGENTS,
    WHO_WRITES,
    AgentPath,
    Applicability,
    Evidence,
    ask,
    limits,
    product_code,
)
from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._model_access import model_access
from scanner.analyzers.agent_cascade import _running_agent

MAX_PATHS = 25
_MCP_ONLY_RE = re.compile(r"\bmcp\b|\bStdioServerParameters\b")
_GRAPH_RE = re.compile(r"^\s*(?:from|import)\s+langgraph|@langchain/langgraph")
_GRAPH_DECIDES_RE = re.compile(r"add_conditional_edges|addConditionalEdges|\bCommand\s*\(|ToolNode|bind_?[tT]ools")


def agent_paths(ctx: AnalyzerContext) -> tuple[Applicability, list[AgentPath]]:
    """Whether AIVSS applies, with the reason, and every path that leads to an agent."""
    paths: list[AgentPath] = []
    settled: set[str] = set()
    for read in (python_paths, typescript_paths):
        try:
            found, no_agent = read(ctx)
        except RecursionError:  # code nested to break readers; the question below still gets asked
            continue
        paths += found
        settled |= no_agent
    paths.sort(key=lambda p: (p.file_path, p.line, p.entry))
    if not paths:
        return _not_followed(ctx, settled) or (_does_not_apply(ctx), [])
    seen: dict[str, int] = {}
    for path in paths:
        seen[path.path_id] = seen.get(path.path_id, 0) + 1
        if seen[path.path_id] > 1:
            path.path_id += f"-{seen[path.path_id]}"
    where = "1 place" if len(paths) == 1 else f"{len(paths)} places"
    reason = f"A run can start in {where} and reach a model whose output selects which tool runs next."
    if len(paths) > MAX_PATHS:
        reason += f" The first {MAX_PATHS} are listed, {len(paths) - MAX_PATHS} more are not."
    return Applicability(True, reason), paths[:MAX_PATHS]


def _not_followed(ctx: AnalyzerContext, settled: set[str]) -> tuple[Applicability, list[AgentPath]] | None:
    """An agent framework used in a way the readers do not know. Silence would read as "no agent"."""
    code = product_code(ctx, ("",))
    for path, line in _running_agent(ctx):
        if path not in code or path in settled or _MCP_ONLY_RE.search(line):
            continue
        if _GRAPH_RE.search(line) and not any(_GRAPH_DECIDES_RE.search(content) for content in code.values()):
            continue  # a fixed sequence of steps: no model output picks the next one
        shown = line.strip()[:80]
        number = next((n for n, text in enumerate(code[path].splitlines(), 1) if shown and shown in text), 1)
        questions = {"LC": WHO_WRITES, "CP": LATER_TURN, "AP": OTHER_AGENTS, "RH": JUDGE, "ES": limits("its tools")}
        found = AgentPath(path, path, path, number, [], {metric: ask(note) for metric, note in questions.items()})
        reason = (
            f"`{path}` uses an agent framework, but the way from an entry point to the agent could not be followed. "
            "If no model output picks the next step there, AIVSS does not apply."
        )
        return Applicability(True, reason, followed=False), [found]
    return None


def _does_not_apply(ctx: AnalyzerContext) -> Applicability:
    uses = model_access(ctx).uses
    if not uses:
        return Applicability(False, "No call to a language model was found.")
    files = list(dict.fromkeys(use.path for use in uses))
    more = f" and {len(files) - 3} more files" if len(files) > 3 else ""
    return Applicability(
        False,
        f"A model is used in {', '.join(f'`{f}`' for f in files[:3])}{more}, but no model output selects what runs next in the code that was read.",
    )


__all__ = ["MAX_PATHS", "AgentPath", "Applicability", "Evidence", "agent_paths"]
