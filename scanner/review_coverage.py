"""Review coverage: agent review and threat model across a set of repositories.

Separate from the EU AI Act scan: no dimension, no KB question and no score is
touched. It answers one question for a folder of git checkouts: in how many of
them does an agent review run on pull requests, and in how many is the threat
model still current.

The metric it tracks is quoted from Anthropic's article "Seven security projects
for defenders to start now" (18 December 2026): "the share of repositories with
a required agent review and a current threat model".

What a checkout can show, and what this module reports:

* **Agent review.** A workflow in the repository's own ``.github/workflows``
  that runs a known review action on pull requests. A reviewer's config file
  (CodeRabbit, Qodo Merge) is reported separately and never counted: it shows
  intent, not that the app is installed.
* **Threat model.** A threat model document, and how far its last commit is
  behind the repository's latest change.

What it cannot show is whether the review is *required* before a merge: that is
set in the host's branch rules. The report says so on every run.

Offline: it reads files and local git history. Nothing is sent anywhere.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections.abc import Iterable, Mapping
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from scanner.analyzers._base import is_non_product_path
from scanner.analyzers.claude_code_security import _runs_on_pull_request

METRIC = "the share of repositories with a required agent review and a current threat model"
SOURCE = 'Anthropic, "Seven security projects for defenders to start now", 18 December 2026'
SOURCE_URL = "https://claude.com/resources/articles/seven-security-projects-defenders-start-now"

DEFAULT_MAX_AGE_DAYS = 90

DISCLAIMER = (
    "Read from local checkouts and their git history; nothing is sent anywhere. This is a "
    "baseline to track over time, not an audit result. The metric is quoted from an article by "
    "Anthropic, and this tool is not affiliated with Anthropic."
)

NOT_CHECKED = [
    "Whether the review is required before a merge. That is set in the host's branch rules, "
    "which a checkout does not contain.",
    "Whether a reviewer installed as an app on the host is active. A config file in the "
    "repository shows intent, not installation.",
    "Whether the threat model was updated in the same pull request as each change that affects "
    "it. The check compares dates only.",
    "What the review finds, and whether its findings are acted on.",
    "Threat models kept outside the repository, or in a format other than a text document.",
]

ReviewState = Literal["on_pull_requests", "workflow_not_on_pull_requests", "app_config_only", "not_found"]
ThreatModelState = Literal["current", "stale", "age_unknown", "missing"]

REVIEW_LABELS: dict[str, str] = {
    "on_pull_requests": "Runs on pull requests",
    "workflow_not_on_pull_requests": "Workflow present, not on pull requests",
    "app_config_only": "Reviewer configured, installation not visible",
    "not_found": "Not found",
}
THREAT_MODEL_LABELS: dict[str, str] = {
    "current": "Current",
    "stale": "Stale",
    "age_unknown": "Present, age unknown",
    "missing": "Not found",
}

# Review actions a workflow can run, by the reference in its `uses:` line.
_WORKFLOW_REVIEWERS: tuple[tuple[str, str], ...] = (
    ("Claude Security plugin", r"anthropics/claude-plugins-official/plugins/claude-security\b"),
    ("Claude Code security review action", r"anthropics/claude-code-security-review\b"),
    ("Claude Code action", r"anthropics/claude-code-action\b"),
    ("Qodo PR-Agent", r"(?:qodo-ai|codium-ai)/pr-agent\b"),
)
# Config files of reviewers that run as an app on the host, at the repository root.
_APP_CONFIGS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CodeRabbit", re.compile(r"^\.coderabbit\.ya?ml$", re.IGNORECASE)),
    ("Qodo Merge", re.compile(r"^\.pr_agent\.toml$", re.IGNORECASE)),
)
# GitHub runs only the workflows in the repository's own `.github/workflows`.
_ROOT_WORKFLOW_RE = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)
_THREAT_MODEL_NAME_RE = re.compile(r"^threat[-_ ]?model(?:ing)?\.(?:md|rst|txt|adoc)$", re.IGNORECASE)
# Where teams keep the document. `.claude-security/` is where the Claude Security
# plugin saves the one it drafts.
_THREAT_MODEL_DIRS = ("", "docs", "doc", "security", "docs/security", ".github", ".claude", ".claude-security")

_MAX_READ_BYTES = 1024 * 1024
_GIT_TIMEOUT_SECONDS = 20.0


class ReviewEvidence(BaseModel):
    """One file that points at an agent review."""

    tool: str
    file_path: str
    kind: Literal["workflow", "app_config"]
    on_pull_request: bool = False


class RepositoryStatus(BaseModel):
    """What one repository shows."""

    name: str
    review: ReviewState
    review_evidence: list[ReviewEvidence] = Field(default_factory=list)
    threat_model: ThreatModelState
    threat_model_path: str = ""
    # ISO dates (UTC) of the last commit to the threat model, and to anything else.
    threat_model_changed: str = ""
    repository_changed: str = ""
    # Days between the two. None when the threat model has no commit to date it by.
    days_behind: int | None = None

    @property
    def has_both(self) -> bool:
        return self.review == "on_pull_requests" and self.threat_model == "current"


class ReviewCoverageReport(BaseModel):
    """Result of one run. ``measured_at`` makes it a dated baseline."""

    metric: str = METRIC
    source: str = SOURCE
    source_url: str = SOURCE_URL
    measured_at: str
    scanner_version: str = ""
    root_name: str = ""
    threat_model_max_age_days: int = DEFAULT_MAX_AGE_DAYS
    total: int
    with_review: int
    with_current_threat_model: int
    with_both: int
    required_status: Literal["not_checked"] = "not_checked"
    repositories: list[RepositoryStatus] = Field(default_factory=list)
    # Filled when the run is compared with an earlier one.
    changes: list[str] = Field(default_factory=list)
    not_checked: list[str] = Field(default_factory=lambda: list(NOT_CHECKED))
    disclaimer: str = DISCLAIMER


# ─── Agent review ───────────────────────────────────────────────────────


def _norm(path: str) -> str:
    rel = path.replace("\\", "/")
    return rel[2:] if rel.startswith("./") else rel


def detect_review(
    workflows: Mapping[str, str], root_files: Iterable[str]
) -> tuple[ReviewState, list[ReviewEvidence]]:
    """Classify a repository's agent review from its workflows and root file names.

    ``workflows`` maps a repository-relative path to the file's text. Only an
    uncommented ``uses:`` line counts, and only in a workflow GitHub would run.
    """
    evidence: list[ReviewEvidence] = []
    for path in sorted(workflows):
        rel = _norm(path)
        if not _ROOT_WORKFLOW_RE.match(rel):
            continue
        content = workflows[path]
        for tool, reference in _WORKFLOW_REVIEWERS:
            if re.search(rf"^[ \t]*(?:-[ \t]*)?uses[ \t]*:[ \t]*['\"]?{reference}", content, re.MULTILINE | re.IGNORECASE):
                evidence.append(ReviewEvidence(
                    tool=tool, file_path=rel, kind="workflow", on_pull_request=_runs_on_pull_request(content),
                ))
    for name in sorted(root_files):
        rel = _norm(name)
        for tool, pattern in _APP_CONFIGS:
            if pattern.match(rel):
                evidence.append(ReviewEvidence(tool=tool, file_path=rel, kind="app_config"))

    workflow_evidence = [e for e in evidence if e.kind == "workflow"]
    if any(e.on_pull_request for e in workflow_evidence):
        return "on_pull_requests", evidence
    if workflow_evidence:
        return "workflow_not_on_pull_requests", evidence
    if evidence:
        return "app_config_only", evidence
    return "not_found", evidence


# ─── Threat model ───────────────────────────────────────────────────────


def find_threat_model(paths: Iterable[str]) -> str:
    """The repository's threat model document, or ``""``. The shallowest path wins."""
    found = [
        rel
        for rel in (_norm(p) for p in paths)
        if _THREAT_MODEL_NAME_RE.match(rel.rsplit("/", 1)[-1]) and not is_non_product_path(rel)
    ]
    return min(found, key=lambda rel: (rel.count("/"), rel.lower()), default="")


def threat_model_state(
    model_changed: date | None, repository_changed: date | None, max_age_days: int
) -> tuple[ThreatModelState, int | None]:
    """Current when the document changed no more than ``max_age_days`` before the rest."""
    if model_changed is None:
        return "age_unknown", None
    behind = max(0, (repository_changed - model_changed).days) if repository_changed else 0
    return ("current" if behind <= max_age_days else "stale"), behind


# ─── Reading a checkout ─────────────────────────────────────────────────


def _read_small(path: Path) -> str:
    """Text of a regular file under the size cap; ``""`` for anything else."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_READ_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _file_names(folder: Path) -> list[str]:
    try:
        return sorted(p.name for p in folder.iterdir() if p.is_file() and not p.is_symlink())
    except OSError:
        return []


def _last_change(repo: Path, *pathspec: str) -> date | None:
    """UTC date of the last commit touching ``pathspec``, from local history only."""
    git = shutil.which("git")
    if git is None:
        return None
    try:
        # Resolved executable, fixed arguments, no shell; read-only on local history.
        proc = subprocess.run(
            [git, "--no-pager", "log", "-1", "--format=%cI", "--", *pathspec],
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=_GIT_TIMEOUT_SECONDS,
            check=False,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    stamp = proc.stdout.strip()
    if proc.returncode != 0 or not stamp:
        return None
    try:
        return datetime.fromisoformat(stamp).astimezone(UTC).date()
    except ValueError:
        return None


def repository_status(repo: Path | str, *, max_age_days: int = DEFAULT_MAX_AGE_DAYS) -> RepositoryStatus:
    """Read one checkout."""
    root = Path(repo).resolve()
    workflow_dir = root / ".github" / "workflows"
    workflows = {
        f".github/workflows/{name}": _read_small(workflow_dir / name)
        for name in _file_names(workflow_dir)
        if name.lower().endswith((".yml", ".yaml"))
    }
    review, evidence = detect_review(workflows, _file_names(root))

    candidates = [
        f"{folder}/{name}" if folder else name
        for folder in _THREAT_MODEL_DIRS
        for name in _file_names(root / folder if folder else root)
    ]
    model_path = find_threat_model(candidates)
    if not model_path:
        return RepositoryStatus(name=root.name, review=review, review_evidence=evidence, threat_model="missing")

    model_changed = _last_change(root, model_path)
    repository_changed = _last_change(root, ".", f":(exclude){model_path}") if model_changed else None
    state, behind = threat_model_state(model_changed, repository_changed, max_age_days)
    return RepositoryStatus(
        name=root.name,
        review=review,
        review_evidence=evidence,
        threat_model=state,
        threat_model_path=model_path,
        threat_model_changed=model_changed.isoformat() if model_changed else "",
        repository_changed=repository_changed.isoformat() if repository_changed else "",
        days_behind=behind,
    )


def find_repositories(root: Path | str) -> list[Path]:
    """``root`` itself when it is a git checkout, else the checkouts directly under it."""
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise ValueError(f"Not a directory: {root_path}")
    if (root_path / ".git").exists():
        return [root_path]
    found = sorted(
        (p for p in root_path.iterdir() if p.is_dir() and (p / ".git").exists()),
        key=lambda p: p.name.lower(),
    )
    if not found:
        raise ValueError(f"No git repository at {root_path} or directly under it.")
    return found


def review_coverage(
    root: Path | str,
    *,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    now: datetime | None = None,
) -> ReviewCoverageReport:
    """Measure every repository at or directly under ``root``. Offline and read-only."""
    from scanner import __version__

    if max_age_days < 0:
        raise ValueError("The threat model window cannot be negative.")
    root_path = Path(root).resolve()
    repositories = [repository_status(repo, max_age_days=max_age_days) for repo in find_repositories(root_path)]
    measured = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    return ReviewCoverageReport(
        measured_at=measured.isoformat(),
        scanner_version=__version__,
        root_name=root_path.name,
        threat_model_max_age_days=max_age_days,
        total=len(repositories),
        with_review=sum(r.review == "on_pull_requests" for r in repositories),
        with_current_threat_model=sum(r.threat_model == "current" for r in repositories),
        with_both=sum(r.has_both for r in repositories),
        repositories=repositories,
    )


# ─── Comparison and text ────────────────────────────────────────────────


def compare_review_coverage(previous: ReviewCoverageReport, current: ReviewCoverageReport) -> list[str]:
    """What changed between two runs, repository by repository."""
    lines = [
        f"Both in place: {previous.with_both} of {previous.total} on {previous.measured_at[:10]}, "
        f"{current.with_both} of {current.total} on {current.measured_at[:10]}."
    ]
    before = {r.name: r for r in previous.repositories}
    after = {r.name: r for r in current.repositories}
    for name in sorted(before.keys() | after.keys(), key=str.lower):
        if name not in before:
            lines.append(f"`{name}`: new in this run.")
        elif name not in after:
            lines.append(f"`{name}`: not in this run.")
        else:
            old, new = before[name], after[name]
            if old.review != new.review:
                lines.append(
                    f"`{name}`: agent review went from {REVIEW_LABELS[old.review]} to {REVIEW_LABELS[new.review]}."
                )
            if old.threat_model != new.threat_model:
                lines.append(
                    f"`{name}`: threat model went from {THREAT_MODEL_LABELS[old.threat_model]} "
                    f"to {THREAT_MODEL_LABELS[new.threat_model]}."
                )
    if len(lines) == 1:
        lines.append("No repository changed.")
    return lines


def _share(count: int, total: int) -> str:
    return f"{count} of {total} ({round(100 * count / total)}%)" if total else "0 of 0"


def _review_cell(repo: RepositoryStatus) -> str:
    label = REVIEW_LABELS[repo.review]
    if not repo.review_evidence:
        return label
    shown = ", ".join(f"{e.tool}, `{e.file_path}`" for e in repo.review_evidence)
    return f"{label} ({shown})"


def _threat_model_cell(repo: RepositoryStatus) -> str:
    label = THREAT_MODEL_LABELS[repo.threat_model]
    if repo.threat_model == "missing":
        return label
    if repo.threat_model == "age_unknown":
        return f"{label} (`{repo.threat_model_path}`, no commit to date it by)"
    behind = f"{repo.days_behind} days behind the repository's latest change"
    return f"{label} (`{repo.threat_model_path}`, changed {repo.threat_model_changed}, {behind})"


def format_review_coverage(report: ReviewCoverageReport) -> str:
    """Markdown rendering: one page a team can keep and compare."""
    measured = report.measured_at[:16].replace("T", " ")
    noun = "repository" if report.total == 1 else "repositories"
    lines = [
        "# Agent review and threat model coverage",
        "",
        f"Measured {measured} UTC across {report.total} {noun} under `{report.root_name}`.",
        "",
        f"**Both in place: {_share(report.with_both, report.total)}**",
        "",
        f"- Agent review runs on pull requests: {_share(report.with_review, report.total)}",
        f"- Threat model current: {_share(report.with_current_threat_model, report.total)}",
        "- Required before a merge: not checked",
        "",
        f'The metric tracked is "{report.metric}" ({report.source}, {report.source_url}).',
        f'"Current" here means the threat model changed no more than {report.threat_model_max_age_days} '
        "days before the repository's latest change.",
        "",
        report.disclaimer,
        "",
        "## Repositories",
        "",
        "| Repository | Agent review | Threat model |",
        "|---|---|---|",
    ]
    lines.extend(
        f"| `{repo.name}` | {_review_cell(repo)} | {_threat_model_cell(repo)} |" for repo in report.repositories
    )
    if report.changes:
        lines.extend(["", "## Since the previous run", ""])
        lines.extend(f"- {change}" for change in report.changes)
    lines.extend(["", "## Not checked", ""])
    lines.extend(f"- {item}" for item in report.not_checked)
    return "\n".join(lines)


__all__ = [
    "DEFAULT_MAX_AGE_DAYS",
    "METRIC",
    "NOT_CHECKED",
    "REVIEW_LABELS",
    "SOURCE",
    "SOURCE_URL",
    "THREAT_MODEL_LABELS",
    "RepositoryStatus",
    "ReviewCoverageReport",
    "ReviewEvidence",
    "compare_review_coverage",
    "detect_review",
    "find_repositories",
    "find_threat_model",
    "format_review_coverage",
    "repository_status",
    "review_coverage",
    "threat_model_state",
]
