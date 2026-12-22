"""Which paths lead to an agent, and what the code shows about each.

Input for an OWASP AIVSS 1.0 rating (see ``scanner.agent_risk``), not a rating.
AIVSS applies to a path only when a model decides the next step and its output
selects what runs (section 3.4); a model that writes text for a person is
outside it. What looks like an agent but cannot be followed is always named:
silence would read as "no agent".
"""

from __future__ import annotations

import re
from collections.abc import Callable

from scanner.analyzers._agent_metrics_py import read_python
from scanner.analyzers._agent_metrics_ts import read_typescript
from scanner.analyzers._agent_path_model import (
    AgentPath,
    Applicability,
    Evidence,
    Place,
    Reading,
    exposure,
    product_code,
)
from scanner.analyzers._base import AnalyzerContext, _cached_ast
from scanner.analyzers._js_flow import JS_EXTENSIONS
from scanner.analyzers._model_access import _OTHER_LANGUAGES, model_access
from scanner.analyzers.agent_cascade import _running_agent

MAX_PATHS = 25
_MCP_ONLY_RE = re.compile(r"\bmcp\b|\bStdioServerParameters\b")
_GRAPH_RE = re.compile(r"^\s*(?:from|import)\s+langgraph|@langchain/langgraph")
_GRAPH_DECIDES_RE = re.compile(r"add_conditional_edges|addConditionalEdges|\bCommand\s*\(|ToolNode|bind_?[tT]ools")
# `from agents import function_tool`: a tool, not an agent.
_ONLY_TOOLS_RE = re.compile(r"\bimport\s*[({]?\s*(?:type\s+)?(?:(?:function_tool|tool|RunContext\w*|ToolCallItem|createTool|z|BaseTool|Task|\w*Saver|\w*Session|\w*Hooks|\w*Result|\w*Error)\b\s*,?\s*)+[)}]?\s*(?:from\b.*)?$")
# What the readers do not follow in files they can read.
_UNKNOWN_SHAPE_RE = re.compile(r"\bStateGraph\b|\bbeta\s*\.\s*(?:threads|assistants)\b")
_REQUESTS_TOOL_RE = re.compile(r"tool_?calls|tool_?use|function_?call", re.IGNORECASE)
# `run(b.Name, b.Input)`, `handlers[call.name]`, `switch call.Function.Name`
_STARTS_IT_RE = re.compile(r"\.name\s*,\s*&?[\w.]{0,60}\.(?:input|arguments|args)\b|\[\s*[\w.]{1,60}\.name\s*\]|\b(?:switch|match|when|case)\b[^\n]{0,60}\.name\b", re.IGNORECASE)


def agent_paths(ctx: AnalyzerContext) -> tuple[Applicability, list[AgentPath]]:
    """Whether AIVSS applies, with the reason, and the paths that lead to an agent, the most exposed first."""
    uses = model_access(ctx).uses
    model_files = frozenset(use.path for use in uses)
    readings = [_read(language, ctx, model_files) for language in (read_python, read_typescript)]
    paths = sorted((path for reading in readings for path in reading.paths), key=exposure)
    total = len(paths) + sum(reading.more for reading in readings)
    not_followed = _not_followed(ctx, readings, model_files)
    seen: dict[str, int] = {}
    for path in paths:
        seen[path.path_id] = seen.get(path.path_id, 0) + 1
        if seen[path.path_id] > 1:
            path.path_id += f"-{seen[path.path_id]}"
    reasons = []
    if paths:
        where = "1 way" if total == 1 else f"{total} ways"
        reasons.append(f"The code has {where} into a model whose output selects which tool runs next.")
        if total > MAX_PATHS:
            reasons.append(f"The {MAX_PATHS} most exposed are listed, {total - MAX_PATHS} more are not.")
    if not_followed:
        files = ", ".join(f"`{place.path}`" for place in not_followed[:3])
        more = f" and {len(not_followed) - 3} more files" if len(not_followed) > 3 else ""
        reasons.append(f"{'Also, ' if paths else ''}{files}{more} may run an agent, but the way to it could not be followed.")
    if not reasons:
        return Applicability(False, _no_agent([use.path for use in uses])), []
    return Applicability(True, " ".join(reasons), not_followed), paths[:MAX_PATHS]


def _read(language: Callable[[AnalyzerContext, frozenset[str]], Reading], ctx: AnalyzerContext, model_files: frozenset[str]) -> Reading:
    try:
        return language(ctx, model_files)
    except RecursionError:  # code nested to break readers; what it runs is then named below
        return Reading()


def _not_followed(ctx: AnalyzerContext, readings: list[Reading], model_files: frozenset[str]) -> list[Place]:
    """Files that look like they run an agent, without a path that explains them."""
    found = {place.path: place for reading in readings for place in reading.open}
    known = {path for reading in readings for path in reading.known}
    code = product_code(ctx, ("",))
    graphs = any(_GRAPH_DECIDES_RE.search(content) for content in code.values())
    for path, line in _running_agent(ctx):
        content = code.get(path)
        if content is None or path in found or path in known or _MCP_ONLY_RE.search(line) or _ONLY_TOOLS_RE.search(line):
            continue
        if _GRAPH_RE.search(line) and not graphs:
            continue  # a fixed sequence of steps: no model output picks the next one
        readable = path.lower().endswith(JS_EXTENSIONS) or (path.lower().endswith(".py") and _cached_ast(ctx, path, content) is not None)
        if readable and not _UNKNOWN_SHAPE_RE.search(content):
            continue
        found[path] = Place(path, _line_of(content, line))
    for path in sorted(model_files):  # a language that is not read
        content = code.get(path, "")
        asked = _REQUESTS_TOOL_RE.search(content) if path.lower().endswith(_OTHER_LANGUAGES) else None
        if asked and path not in found and _STARTS_IT_RE.search(content):
            found[path] = Place(path, content.count("\n", 0, asked.start()) + 1)
    return sorted(found.values())


def _line_of(content: str, line: str) -> int:
    shown = line.strip()[:80]
    return next((n for n, text in enumerate(content.splitlines(), 1) if shown and shown in text), 1)


def _no_agent(model_files: list[str]) -> str:
    if not model_files:
        return "No call to a language model was found."
    files = list(dict.fromkeys(model_files))
    more = f" and {len(files) - 3} more files" if len(files) > 3 else ""
    return (
        f"No agent was found in the Python, TypeScript and JavaScript that was read. A model is used in "
        f"{', '.join(f'`{f}`' for f in files[:3])}{more}, but no model output selects what runs next there."
    )


__all__ = ["MAX_PATHS", "AgentPath", "Applicability", "Evidence", "Place", "agent_paths"]
