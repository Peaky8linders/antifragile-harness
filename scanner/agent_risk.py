"""A worksheet for rating an agent with OWASP AIVSS 1.0.

AIVSS raises the CVSS score of a weakness when a model decides what runs next.
This module prepares the agent half of such a rating: every way into an agent,
what the code shows about it with the line, and one question for each thing the
code cannot show. It gives a range, never a rating: OWASP wants a person to
confirm the values, and the CVSS vector belongs to a weakness, not to a path.

Offline and read-only. Separate from the EU AI Act scan and its scores.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import BaseModel, Field

from scanner.aivss import AgenticMetrics, BandRow, band_table, class_range, vector
from scanner.analyzers._agent_common import label
from scanner.analyzers._agentic_evidence import AgentPath, agent_paths
from scanner.data.aivss_tables import CALCULATOR, NAME, PUBLISHED, SOURCE, VERSION

_REASSESS_AFTER = timedelta(days=30)
_METRICS = {
    "LC": "Who can steer it",
    "CP": "What it remembers",
    "AP": "Other agents",
    "RH": "Cheating its own checks",
    "ES": "How free its tools are",
}
# What the code shows is the least that is true. A memory seen in one session may outlast it,
# the next agent may work for another customer, and somebody may have seen it cheat.
_AT_LEAST = {("CP", "S"), ("AP", "C"), ("RH", "P")}
_LOWER = {
    "LC": "Check every tool call in your own code before it runs: may this person do this, to this record? A filter on the text is not enough.",
    "CP": "Do not let the agent read back what it wrote for another user or an earlier session, or clear it in between.",
    "AP": "Pass fixed fields between agents instead of free text, and let the agent that receives them check the person's rights itself.",
    "RH": "Keep tests, graders and logs where the agent cannot write, and read success from the system itself, not from the agent's answer.",
    "ES": "Fix the version of each MCP server and give it narrow credentials. AIVSS keeps the class as it is, but less can go wrong.",
}
NOT_CHECKED = [
    "Whether there is a weakness on these paths. AIVSS rates one: take a gap of the full scan, a test result or a CVE, and write its CVSS v4.0 vector.",
    "What is set outside this repository: hosted agents, tools and prompts in a dashboard, and what the credentials allow.",
    "Whether anybody has seen the agent cheat its checks. That takes test runs a person looked at.",
    "Code in other languages than Python, TypeScript and JavaScript.",
]


class MetricFinding(BaseModel):
    """One metric of one path: the value with its line, or ``X`` with the question to answer."""

    metric: str
    value: str
    note: str
    file_path: str = ""
    line: int = 0

    @property
    def place(self) -> str:
        return f"{self.file_path}:{self.line}" if self.line else self.file_path


class PathRisk(BaseModel):
    """One way into an agent."""

    path_id: str
    entry: str
    file_path: str
    line: int
    tools: list[str] = Field(default_factory=list)
    vector: str
    class_min: str
    class_max: str
    metrics: list[MetricFinding]
    bands: list[BandRow]

    @property
    def place(self) -> str:
        return f"{self.file_path}:{self.line}"

    @property
    def shown(self) -> list[MetricFinding]:
        return [m for m in self.metrics if m.value != "X"]


class AgentRiskReport(BaseModel):
    """Result of one run. ``measured_at`` makes it a dated record."""

    measured_at: str
    scanner_version: str = ""
    root_name: str = ""
    standard: str = f"{NAME} {VERSION}"
    applies: bool
    reason: str
    followed: bool = True  # False: an agent framework is used in a way the reader could not follow
    paths: list[PathRisk] = Field(default_factory=list)
    not_checked: list[str] = Field(default_factory=lambda: list(NOT_CHECKED))


def _path_risk(path: AgentPath) -> PathRisk:
    seen = AgenticMetrics.model_validate({name: e.value for name, e in path.metrics.items()})
    worst = AgenticMetrics.model_validate({name: "X" if (name, e.value) in _AT_LEAST else e.value for name, e in path.metrics.items()})
    return PathRisk(
        path_id=path.path_id, entry=path.entry, file_path=path.file_path, line=path.line, tools=path.tools,
        vector=vector(seen), class_min=class_range(seen)[0], class_max=class_range(worst)[1],
        metrics=[MetricFinding(metric=name, value=e.value, note=e.note, file_path=e.file_path, line=e.line) for name, e in path.metrics.items()],
        bands=[BandRow(band=low.band, low=low.low, high=high.high) for low, high in zip(band_table(seen), band_table(worst), strict=True)],
    )


def _most_exposed_first(path: PathRisk) -> tuple:
    steered = {m.metric: m.value for m in path.metrics}["LC"]
    return -int(path.class_min[1]), {"D": 0, "I": 1}.get(steered, 2), -len(path.shown), path.file_path, path.line


def agent_risk(root: Path | str, *, now: datetime | None = None) -> AgentRiskReport:
    """Read one project and prepare its AIVSS worksheet."""
    from scanner import __version__
    from scanner.orchestrator import build_analyzer_context

    root_path = Path(root).resolve()
    applicability, paths = agent_paths(build_analyzer_context(root_path))
    measured = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    return AgentRiskReport(
        measured_at=measured.isoformat(), scanner_version=__version__, root_name=label(root_path.name, "this project"),
        applies=applicability.applies, reason=applicability.reason, followed=applicability.followed,
        paths=sorted((_path_risk(path) for path in paths), key=_most_exposed_first),
    )


# ─── Text ───────────────────────────────────────────────────────────────


def _day(moment: datetime) -> str:
    return f"{moment.day} {moment:%B %Y}"


def _class(path: PathRisk) -> str:
    return path.class_min if path.class_min == path.class_max else f"{path.class_min} to {path.class_max}"


def _numbers(numbers: list[int], total: int) -> str:
    """Which paths a line is about; nothing when it is all of them."""
    if len(numbers) == total:
        return ""
    return f" (path{'s' if len(numbers) > 1 else ''} {', '.join(map(str, numbers))})"


def _evidence(report: AgentRiskReport) -> list[str]:
    lines: list[str] = []
    for number, path in enumerate(report.paths, start=1):
        lines += ["", f"{number}. `{path.entry}`, `{path.place}`, Effect Class {_class(path)}", f"   `{path.vector}`"]
        lines += [f"   - **{_METRICS[m.metric]}, {m.metric}:{m.value}.** {m.note} `{m.place}`" for m in path.shown]
        if path.tools:
            lines.append(f"   - Tools: {', '.join(f'`{tool}`' for tool in path.tools)}")
        if not path.shown:
            lines.append("   - No line settles a value. The questions below do.")
    return lines


def _questions(report: AgentRiskReport) -> list[str]:
    asked: dict[tuple[str, str], list[int]] = {}
    for metric in _METRICS:
        for number, path in enumerate(report.paths, start=1):
            for finding in path.metrics:
                if finding.metric == metric and finding.value == "X":
                    asked.setdefault((metric, finding.note), []).append(number)
    return [
        f"- **{_METRICS[metric]} ({metric})**{_numbers(numbers, len(report.paths))}: {note}" for (metric, note), numbers in asked.items()
    ]


def _bands(report: AgentRiskReport) -> list[str]:
    kinds: dict[str, tuple[PathRisk, list[int]]] = {}
    for number, path in enumerate(report.paths, start=1):
        kinds.setdefault(_class(path), (path, []))[1].append(number)
    lines = ["The range a weakness on these paths gets today. Your answers narrow it."]
    for shown, (path, numbers) in kinds.items():
        lines += ["", f"**Effect Class {shown}**{_numbers(numbers, len(report.paths))}", "", "| CVSS v4.0 of the weakness | With the agent |", "|---|---|"]
        for band in path.bands:
            low = "unchanged" if band.low is None else f"{band.low:.1f}"
            high = "unchanged" if band.high is None else f"{band.high:.1f}"
            both = f"{low}, up to {high}" if band.low is None else f"{low} to {high}"
            lines.append(f"| {band.band} | {low if low == high else both} |")
    return lines


def format_agent_risk(report: AgentRiskReport) -> str:
    """Markdown: the answer first, then evidence, questions, and what the answers would change."""
    published = datetime.fromisoformat(PUBLISHED)
    lines = [f"# Agent risk worksheet ({report.standard})", "", f"Checked `{report.root_name}` on {_day(datetime.fromisoformat(report.measured_at))}.", ""]
    if not report.applies:
        lines += [
            f"**{NAME} does not apply.** {report.reason}", "",
            "It rates weaknesses in agents: products where a model decides which tool or step runs next. Rate a weakness here with CVSS alone.",
        ]
        return "\n".join(lines)
    count = len(report.paths)
    if report.followed:
        lines.append(f"**{count} agent path{'s' if count > 1 else ''} to rate.** {report.reason}")
    else:
        lines.append(f"**An agent framework is used.** {report.reason}")
    lines += [
        "",
        "This is the agent half of a rating: what your code shows, and what only you can answer. Effect Class A0 leaves the CVSS score of a "
        "weakness as it is, A1 and A2 raise it. Nothing was started or sent anywhere.",
        "", "## What the code shows", *_evidence(report),
        "", "## Still open", "", "Answer these and the range gets smaller. If nobody knows, leave it open: open never means safe.", "", *_questions(report),
        "", "## What it does to a CVSS score", "", *_bands(report),
    ]
    shown = {m.metric for path in report.paths for m in path.shown}
    if shown:
        lines += ["", "## What would lower this", "", *(f"- **{_METRICS[m]} ({m})**: {_LOWER[m]}" for m in _METRICS if m in shown)]
    lines += [
        "", "## Not checked", "", *(f"- {item}" for item in report.not_checked), "",
        f"Draft for {report.standard} ({_day(published)}). A person confirms the values and adds the CVSS v4.0 vector at {CALCULATOR}.",
    ]
    return "\n".join(lines)


# ─── OWASP's own input format ───────────────────────────────────────────


def _risk_category(values: dict[str, str]) -> str:
    """The OWASP agentic risk that the evidence points at; tool misuse when it points nowhere."""
    if values["LC"] in ("D", "I"):
        return "ASI01"
    for metric, value, risk in (("ES", "W", "ASI04"), ("CP", "C", "ASI06"), ("AP", "C", "ASI07"), ("RH", "P", "ASI10")):
        if values[metric] == value:
            return risk
    return "ASI02"


def draft_inputs(report: AgentRiskReport) -> list[dict]:
    """One input for OWASP's calculator per path, with the CVSS vector left for a person to write.

    ``aivss-assessment-input-v1.0.json`` wants "unknown" rather than a missing
    field, and a date to look again whenever a metric is open.
    """
    if not report.followed:
        return []  # a draft states that a model selects the actions, and that was not seen
    again = (datetime.fromisoformat(report.measured_at) + _REASSESS_AFTER).date().isoformat()
    drafts = []
    for path in report.paths:
        values = {m.metric: m.value for m in path.metrics}
        tools = f" Tools named in the code: {', '.join(path.tools)}." if path.tools else ""
        drafts.append({
            "finding_id": f"agent-path-{hashlib.sha256(path.path_id.encode()).hexdigest()[:10]}",
            "path_id": path.path_id,
            "title": f"Agent path from {path.entry}",
            "risk_category": _risk_category(values),
            "cvss_vector": "",
            "aivss_vector": path.vector,
            "reassess_by": again,
            "include_decision": False,
            "agentic_applicability": {
                "model_directed_goal_pursuit": True,
                "action_selection_or_sequencing": True,
                "rationale": f"A model's output selects which tool runs next.{tools}",
                "evidence_refs": [path.place],
            },
            "metric_evidence": {
                m.metric: {"rationale": m.note if m.value != "X" else f"Open: {m.note}", "evidence_refs": [m.place or path.place]}
                for m in path.metrics
            },
            "assessed_system": {
                "agent_name": report.root_name,
                **dict.fromkeys(
                    ("agent_version", "model_name", "model_version", "harness_name", "harness_version", "runtime_configuration", "deployment_configuration"),
                    "unknown",
                ),
            },
            "lifecycle": {"stage": "pre_release", "automation_human_approval_required": True, "human_approved": False},
            "provenance": {
                "assessor": None, "assessor_kind": "scanner", "tool": "antifragile-harness", "tool_version": report.scanner_version or None,
                "assessed_at": report.measured_at, "model_assigned": False, "human_confirmed": False,
            },
        })
    return drafts


def write_drafts(report: AgentRiskReport, folder: Path) -> tuple[list[Path], list[Path]]:
    """Write each draft to its own file; ``(written, kept)``. A file that is there may be finished by hand: it is kept."""
    import json
    import re

    written: list[Path] = []
    kept: list[Path] = []
    folder.mkdir(parents=True, exist_ok=True)
    for draft in draft_inputs(report):
        name = re.sub(r"[^\w.-]+", "-", draft["path_id"], flags=re.ASCII).strip("-.")[:80]
        target = folder / f"{name}-{draft['finding_id'].rpartition('-')[2]}.json"
        if target.exists():
            kept.append(target)
            continue
        target.write_text(json.dumps(draft, indent=2) + "\n", encoding="utf-8")
        written.append(target)
    return written, kept


__all__ = [
    "NOT_CHECKED", "SOURCE", "AgentRiskReport", "MetricFinding", "PathRisk", "agent_risk", "draft_inputs", "format_agent_risk", "write_drafts",
]
